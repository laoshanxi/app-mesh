package trigger

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/xid"

	"github.com/laoshanxi/app-mesh/src/apps/workflow/internal/engine"
	"github.com/laoshanxi/app-mesh/src/apps/workflow/internal/expression"
	"github.com/laoshanxi/app-mesh/src/apps/workflow/internal/logger"
	"github.com/laoshanxi/app-mesh/src/apps/workflow/internal/models"
	"github.com/laoshanxi/app-mesh/src/apps/workflow/internal/secrets"
	"github.com/laoshanxi/app-mesh/src/apps/workflow/internal/tlsconf"
	"github.com/laoshanxi/app-mesh/src/apps/workflow/internal/workdir"
	appmesh "github.com/laoshanxi/app-mesh/src/sdk/go"
)

const scanInterval = 30 * time.Second

// Consecutive non-auth scan failures before renewing the control capability; auth failures
// bypass this entirely (see scan).
const scanFailsBeforeControlRefresh = 3

// Scan 401s that each followed a successful control refresh: a fresh capability
// cannot be stale, so this many rejections mean the process was superseded.
const authRejectionEscalation = 3

// Ceiling on the backoff between failed control-capability requests.
const controlRefreshMaxBackoff = 5 * time.Minute

// Deadline for daemon calls made from the Run loop. They share one goroutine, so any of
// them hanging stalls the whole trigger service.
const scanRequestTimeout = 20 * time.Second

// CapabilityRequestTimeout bounds local Engine capability issuance.
const CapabilityRequestTimeout = scanRequestTimeout

// CapabilityLifetime is the Engine-enforced maximum. Runs renew one minute
// before expiry, so workflow duration is not limited to five minutes.
const CapabilityLifetime = 5 * time.Minute
const CapabilityRefreshMargin = time.Minute

var runCapabilityOperations = []string{
	"app-run-async",
	"app-view",
	"app-output-view",
	"app-delete",
	"app-run-task",
	"app-subscribe",
	"label-view",
}

type CapabilityIssuer func(ctx context.Context, workflowID, runID string,
	operations []string) (appmesh.WorkflowCapability, error)

type Service struct {
	client       *appmesh.AppMeshClient
	clusterNodes []string
	serverURI    string
	registry     *Registry
	runMgr       *RunManager
	events       *EventListener
	checkpoint   *Checkpoint
	wdir         *workdir.Manager
	processUUID  string
	sched        *ScheduleDispatcher
	// persistedSchedule holds the last accounted schedule instants loaded at
	// startup; consumed once by reset, then only written through WriteScheduleState.
	persistedSchedule map[string]time.Time

	mu          sync.Mutex
	cancelFns   map[string]context.CancelFunc
	activeSteps map[string]*engine.ActiveSteps // runID → active steps tracker
	runDone     map[string]chan struct{}       // runID → closed after run goroutine unwinds

	// callerToken is the most recent human caller's Dex bearer (memory only, like
	// engine.Options.CallerToken); cross-node app_event subscriptions reuse it.
	callerToken atomic.Value // string

	issueCapability CapabilityIssuer
	refreshControl  func(context.Context) error
	fatal           func(reason string)

	// stateMu guards the scan/control-refresh bookkeeping touched by both the
	// scan goroutine and task-RPC goroutines (ControlCapabilityRejected). It is
	// never held across a daemon call; controlRefreshRunning makes the refresh
	// single-flight so concurrent 401s cannot each hit the Engine.
	stateMu               sync.Mutex
	scanFails             int  // consecutive scan failures
	authRejections        int  // scan 401s that survived a successful control refresh
	controlRefreshRunning bool // a capability refresh is in flight

	// Backoff for repeated Engine capability issuance failures.
	controlRefreshFails    int
	controlRefreshCooldown time.Time // no further attempts before this instant
}

func NewService(client *appmesh.AppMeshClient, serverURI string, clusterNodes []string, workflowDir string) *Service {
	wdir := workdir.NewManager(workflowDir, 10)
	s := &Service{
		client:       client,
		clusterNodes: clusterNodes,
		serverURI:    serverURI,
		registry:     NewRegistry(),
		runMgr:       NewRunManager(),
		cancelFns:    make(map[string]context.CancelFunc),
		activeSteps:  make(map[string]*engine.ActiveSteps),
		runDone:      make(map[string]chan struct{}),
		checkpoint:   NewCheckpoint(wdir),
		wdir:         wdir,
	}
	s.events = NewEventListener(client, s.registry, s.triggerRun)
	s.events.SetClusterRouting(clusterNodes, serverURI, s.currentCallerToken)
	s.sched = NewScheduleDispatcher()
	return s
}

// noteCallerToken remembers the caller's bearer for cross-node event
// subscriptions; it is never persisted (ADR 0006/0009).
func (s *Service) noteCallerToken(token string) {
	if token != "" {
		s.callerToken.Store(token)
	}
}

func (s *Service) currentCallerToken() string {
	if v, ok := s.callerToken.Load().(string); ok {
		return v
	}
	return ""
}

func (s *Service) Run(ctx context.Context) {
	logger.Info("TRIGGER service started (goroutine mode, TCP transport)")

	stale := s.checkpoint.RecoverStale(s.wdir.BaseDir())
	if len(stale) > 0 {
		logger.Info(fmt.Sprintf("TRIGGER found %d stale run(s), resuming...", len(stale)))
		s.scan()
		for _, rec := range stale {
			wf := s.registry.Get(rec.Workflow)
			if wf == nil {
				logger.Error("TRIGGER cannot resume workflow '" + rec.Workflow + "': not found")
				continue
			}
			s.resumeRun(wf, rec.RunID, rec.Source, rec.Actor, rec.Inputs)
		}
	}

	// Reconcile index entries left in "running"/"pending" state by a prior crash:
	// if no checkpoint or checkpoint marked complete, mark the index entry accordingly.
	s.reconcileIndex()

	// Load persisted lastScheduleTime once: schedules re-base from their last
	// completed period across restarts instead of silently skipping it.
	s.persistedSchedule = s.wdir.ReadScheduleStates()

	scanTicker := time.NewTicker(scanInterval)
	defer scanTicker.Stop()

	s.scan()
	s.events.SyncSubscriptions()
	s.dispatchSchedules()

	for {
		select {
		case <-ctx.Done():
			s.events.Cleanup()
			logger.Info("TRIGGER service stopped")
			return
		case <-scanTicker.C:
			s.scan()
			s.events.SyncSubscriptions()
			s.dispatchSchedules()
		}
	}
}

// dispatchSchedules reconciles schedule state with the registry and fires due
// schedules. Runs execute under the Engine-issued run capability (automatic trigger),
// so no caller bearer exists or is needed. Tick cadence equals scanInterval — a
// schedule may fire up to one scan late, never early, and missed periods are skipped.
func (s *Service) dispatchSchedules() {
	s.sched.reset(s.registry.All(), time.Now(), s.persistedSchedule)
	tracked := s.sched.tracked()
	n := s.sched.tick(time.Now(), func(wf *models.Workflow, source string, last time.Time) {
		logger.Info(fmt.Sprintf("TRIGGER schedule fired: workflow '%s' (%s)", wf.Name, source))
		// Account the fire before starting the run, so a crash mid-run cannot re-fire it.
		if err := s.wdir.WriteScheduleState(wf.Name, last); err != nil {
			logger.Warn(fmt.Sprintf("TRIGGER schedule: cannot persist state for '%s': %v", wf.Name, err))
		}
		s.triggerRun(wf, source, nil)
	})
	if tracked > 0 || n > 0 {
		logger.Info(fmt.Sprintf("TRIGGER schedule: %d tracked, dispatched %d run(s)", tracked, n))
	}
}

// Wdir returns the workdir manager for API access.
func (s *Service) Wdir() *workdir.Manager { return s.wdir }

// SyncTriggers re-arms app_event subscriptions for the current registry state.
// Registration and removal call it directly so a trigger is armed at once; the
// Run loop keeps its periodic call as the safety net. Known narrow race: an event
// fired between daemon-side registration and this subscribe RPC is lost (the
// daemon keeps no replay buffer); closing it needs daemon-side event replay.
func (s *Service) SyncTriggers() {
	s.events.SyncSubscriptions()
}

// Checkpoint returns the checkpoint manager for API access.
func (s *Service) Checkpoint() *Checkpoint { return s.checkpoint }

// Registry returns the workflow registry for API access.
func (s *Service) Registry() *Registry { return s.registry }

// SetCapabilityIssuer installs the local Engine capability issuance callback.
func (s *Service) SetCapabilityIssuer(fn CapabilityIssuer) {
	s.issueCapability = fn
}

// SetControlRefresh renews the process-bound registry/event capability.
func (s *Service) SetControlRefresh(fn func(context.Context) error) {
	s.refreshControl = fn
}

// SetFatalHandler installs the terminal handler for unrecoverable engine states.
func (s *Service) SetFatalHandler(fn func(reason string)) {
	s.fatal = fn
}

// SetProcessUUID binds temporary step metadata and renewed capabilities to the
// current App Mesh-managed Workflow process instance.
func (s *Service) SetProcessUUID(processUUID string) {
	s.processUUID = processUUID
}

// resolveExecCredential issues the run-scoped Engine capability that every run
// — manual, automatic, or recovered — executes under. The caller's Dex bearer
// authenticates the trigger, authorizes shared-Dex cross-node forwarding, and
// (for message steps with forward_token) supplies the payload identity. A user
// bearer cannot be renewed without persisting
// user credentials (forbidden by ADR 0006/0009), so a manual run longer than
// the access-token TTL would die mid-run with 401s. The capability instead is
// bound to this workflow/run/owner and current managed process and is renewed
// for the whole run lifetime (see startCapabilityRenewal).
func (s *Service) resolveExecCredential(ctx context.Context, workflowID, runID string) (string,
	appmesh.WorkflowCapability, error) {
	if s.issueCapability == nil {
		return "", appmesh.WorkflowCapability{}, fmt.Errorf("workflow capability issuer is unavailable")
	}
	requestCtx, cancel := context.WithTimeout(ctx, CapabilityRequestTimeout)
	defer cancel()
	capability, err := s.issueCapability(requestCtx, workflowID, runID, runCapabilityOperations)
	if err != nil {
		return "", appmesh.WorkflowCapability{}, fmt.Errorf("issue workflow run capability: %w", err)
	}
	owner := s.registry.Owner(workflowID)
	if owner == "" || capability.OwnerPrincipalID != owner {
		return "", appmesh.WorkflowCapability{},
			fmt.Errorf("Engine capability owner does not match the registered workflow owner")
	}
	if s.processUUID == "" || capability.ProcessUUID != s.processUUID {
		return "", appmesh.WorkflowCapability{}, fmt.Errorf("Engine capability is not bound to the current Workflow process")
	}
	return capability.Capability, capability, nil
}

// stepDataToState converts the engine's generic step-data shape into the typed
// StepState for checkpoints (shared by the per-job and per-step write paths).
func stepDataToState(data map[string]any) StepState {
	exitCode, _ := data["exit_code"].(int)
	var outputs map[string]string
	if o, ok := data["outputs"].(map[string]string); ok {
		outputs = o
	}
	return StepState{
		Stdout:   fmt.Sprintf("%v", data["stdout"]),
		ExitCode: exitCode,
		Status:   fmt.Sprintf("%v", data["status"]),
		Response: fmt.Sprintf("%v", data["response"]),
		Outputs:  outputs,
	}
}

// stepStateToAny serializes a checkpointed StepState into the engine's
// generic step-data shape used by RecoveredSteps and the OnJobDone callback.
func stepStateToAny(ss StepState) map[string]any {
	return map[string]any{
		"stdout":    ss.Stdout,
		"exit_code": ss.ExitCode,
		"status":    ss.Status,
		"response":  ss.Response,
		"outputs":   ss.Outputs,
	}
}

// loadRecoveredSteps reads per-job step state from the checkpoint for the given
// jobs and returns both the typed map (for caller's bookkeeping) and the engine's
// generic shape.
func (s *Service) loadRecoveredSteps(wfName, runID string,
	jobs []string) (map[string]map[string]StepState, map[string]map[string]map[string]any) {
	saved := make(map[string]map[string]StepState)
	recovered := make(map[string]map[string]map[string]any)
	for _, jobName := range jobs {
		cpSteps := s.checkpoint.GetJobSteps(wfName, runID, jobName)
		if len(cpSteps) == 0 {
			continue
		}
		saved[jobName] = cpSteps
		jobSteps := make(map[string]map[string]any, len(cpSteps))
		for stepName, ss := range cpSteps {
			jobSteps[stepName] = stepStateToAny(ss)
		}
		recovered[jobName] = jobSteps
	}
	return saved, recovered
}

// recoverState assembles what a resumed run needs from the checkpoint: terminal
// jobs, per-step completions inside unfinished jobs, and the saved step data for
// both (the engine restores those results and skips re-executing them).
func (s *Service) recoverState(wfName, runID string) (completedJobs map[string]string,
	completedSteps map[string]map[string]bool, savedSteps map[string]map[string]StepState,
	recovered map[string]map[string]map[string]any) {
	completedJobs = s.checkpoint.CompletedJobs(wfName, runID)
	completedSteps = s.checkpoint.CompletedSteps(wfName, runID)
	names := make(map[string]bool, len(completedJobs)+len(completedSteps))
	var jobs []string
	for name := range completedJobs {
		names[name] = true
		jobs = append(jobs, name)
	}
	for name := range completedSteps {
		if !names[name] {
			jobs = append(jobs, name)
		}
	}
	savedSteps, recovered = s.loadRecoveredSteps(wfName, runID, jobs)
	return completedJobs, completedSteps, savedSteps, recovered
}

// reconcileIndex syncs runs.json with checkpoint state for crash recovery.
// Index entries left as "running"/"pending" but whose checkpoint is gone or
// already marked terminal are updated; running entries with terminal checkpoints
// inherit the checkpoint's final status.
func (s *Service) reconcileIndex() {
	for name := range s.registry.All() {
		runs := s.wdir.ListRuns(name)
		for _, r := range runs {
			if r.Status != "running" && r.Status != "pending" {
				continue
			}
			rec := s.checkpoint.GetRunRecord(name, r.RunID)
			if rec == nil {
				s.wdir.UpdateRunInIndex(name, r.RunID, "cancelled", 0)
				logger.Info(fmt.Sprintf("RECONCILE marked %s/%s as cancelled (no checkpoint)", name, r.RunID))
				continue
			}
			if rec.Status != "running" {
				s.wdir.UpdateRunInIndex(name, r.RunID, rec.Status, 0)
				logger.Info(fmt.Sprintf("RECONCILE synced %s/%s index to %s (checkpoint terminal)", name, r.RunID,
					rec.Status))
			}
		}
	}
}

// isAuthError reports whether the daemon rejected our token. Only 401 counts: a 403
// means the credential is fine but the permission is missing, so re-logging in would
// just replay the same denial.
func isAuthError(err error) bool {
	var apiErr *appmesh.APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusUnauthorized
}

// IsAuthError reports whether a daemon call was rejected for an expired or
// otherwise invalid internal capability (HTTP 401).
func IsAuthError(err error) bool { return isAuthError(err) }

func (s *Service) scan() {
	err := ScanWorkflows(s.client, s.registry)
	if err == nil {
		s.stateMu.Lock()
		s.scanFails = 0
		s.authRejections = 0
		s.stateMu.Unlock()
		return
	}

	// A rejected capability does not heal by waiting, so refresh on the first 401.
	// Other failures (daemon restarting, connection reset) usually do heal, so they
	// keep the consecutive-failure grace period.
	if isAuthError(err) && s.refreshControl != nil {
		if s.refreshControlCapability("capability rejected") {
			s.noteAuthRejectionAfterRefresh()
		}
		return
	}

	s.stateMu.Lock()
	s.scanFails++
	scanFails := s.scanFails
	s.stateMu.Unlock()
	if scanFails >= scanFailsBeforeControlRefresh && s.refreshControl != nil {
		s.refreshControlCapability("scan failed consecutively")
	}
}

// refreshControlCapability reacquires the narrow registry/event capability and
// reports whether a fresh capability was installed. Only one refresh runs at a
// time, and the state lock is never held across the daemon call.
func (s *Service) refreshControlCapability(reason string) bool {
	if s.refreshControl == nil {
		return false
	}
	// Check the cooldown before touching scanFails: resetting it on a suppressed attempt
	// would restart the three-strike count, so the non-auth path could never fire again
	// while a cooldown is active.
	s.stateMu.Lock()
	if s.controlRefreshRunning || time.Now().Before(s.controlRefreshCooldown) {
		s.stateMu.Unlock()
		return false
	}
	s.controlRefreshRunning = true
	s.scanFails = 0
	s.stateMu.Unlock()

	logger.Info("attempting workflow control capability refresh: " + reason)
	ctx, cancel := context.WithTimeout(context.Background(), CapabilityRequestTimeout)
	err := s.refreshControl(ctx)
	cancel()

	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	s.controlRefreshRunning = false
	if err != nil {
		s.controlRefreshFails++
		backoff := scanInterval << min(s.controlRefreshFails-1, 5)
		if backoff > controlRefreshMaxBackoff {
			backoff = controlRefreshMaxBackoff
		}
		s.controlRefreshCooldown = time.Now().Add(backoff)
		logger.Error(fmt.Sprintf("workflow control capability refresh failed (attempt %d, next try in %s): %s",
			s.controlRefreshFails, backoff, err.Error()))
		return false
	}
	s.controlRefreshFails = 0
	s.controlRefreshCooldown = time.Time{}
	logger.Info("workflow control capability refresh succeeded")
	return true
}

// noteAuthRejectionAfterRefresh counts scan 401s on a just-refreshed capability;
// sustained rejection means this process was superseded and must restart.
func (s *Service) noteAuthRejectionAfterRefresh() {
	s.stateMu.Lock()
	s.authRejections++
	authRejections := s.authRejections
	if authRejections >= authRejectionEscalation {
		s.authRejections = 0
	}
	s.stateMu.Unlock()
	if authRejections < authRejectionEscalation {
		return
	}
	const msg = "workflow control capability rejected after successful renewal (process superseded)"
	if s.fatal != nil {
		s.fatal(msg)
		return
	}
	logger.Error(msg)
}

// ControlCapabilityRejected lets task-RPC handlers react to a 401 from a
// control-capability call immediately instead of waiting for the renewal
// ticker or the next scan. Rate-limited by the shared cooldown; reports
// whether a fresh capability was installed.
func (s *Service) ControlCapabilityRejected() bool {
	return s.refreshControlCapability("task RPC saw capability rejected")
}

// triggerRun creates an automatic event run. Cron remains an external trigger
// (ADR 0004). The run executes under a short-lived, run-scoped Engine capability
// rather than an OAuth service identity.
func (s *Service) triggerRun(wf *models.Workflow, source string, inputs map[string]string) (string, string) {
	runID, status, err := s.triggerRunToken(wf, source, inputs, "", "internal:workflow-trigger")
	if err != nil {
		return runID, "failure" // the run goroutine already logged why it cannot start
	}
	return runID, status
}

// concurrencyGroup substitutes the group template at trigger time, where only
// inputs exist; other context references are an author error, not a literal.
func concurrencyGroup(wf *models.Workflow, inputs map[string]string) (string, error) {
	ectx := expression.NewContext()
	if inputs != nil {
		ectx.Inputs = inputs
	}
	ectx.Strict = true
	return expression.SubstituteForJobChecked(wf.Concurrency.Group, ectx, "")
}

// triggerRunToken creates a run and returns its ID, status ("running"/"pending"),
// and why an immediately started run could not start (capability issuance).
// token is the caller's Dex access token (empty for automatic triggers). It is held in
// memory only for shared-Dex cross-node forwarding and forward_token message identity —
// never as the local execution credential, which every run obtains from the Engine as a
// run-scoped capability (see resolveExecCredential). actor is the immutable Principal ID recorded for audit
// (`internal:workflow-trigger` for automatic triggers).
func (s *Service) triggerRunToken(wf *models.Workflow, source string, inputs map[string]string, token,
	actor string) (string, string, error) {
	runID := xid.New().String()
	s.noteCallerToken(token)
	group := ""
	cancelInProgress := false
	if wf.Concurrency != nil {
		var err error
		group, err = concurrencyGroup(wf, inputs)
		if err != nil {
			reason := fmt.Errorf("workflow %q run %s: concurrency group: %w", wf.Name, runID, err)
			logger.Error("TRIGGER " + reason.Error())
			return runID, "failure", reason
		}
		cancelInProgress = wf.Concurrency.CancelInProgress
	}

	if group != "" {
		ok, toCancel := s.runMgr.TryStart(group, runID, cancelInProgress)
		if !ok {
			s.runMgr.Enqueue(group, runID, wf.Name, source, inputs, token, actor)
			s.wdir.AddRunToIndex(wf.Name, workdir.RunIndex{
				RunID: runID, Workflow: wf.Name, Status: "pending",
				Source: source, Actor: actor, StartedAt: workdir.NowTimestamp(), Inputs: inputs,
			})
			logger.Info(fmt.Sprintf("TRIGGER workflow '%s' run=%s queued (group=%s)", wf.Name, runID, group))
			return runID, "pending", nil
		}
		for _, id := range toCancel {
			s.cancelRun(id)
		}
	} else {
		s.runMgr.MarkRunning("", runID)
	}

	if err := s.startRun(wf, runID, group, source, inputs, token, actor); err != nil {
		return runID, "failure", err
	}
	return runID, "running", nil
}

func (s *Service) startRun(wf *models.Workflow, runID, group, source string, inputs map[string]string, token, actor string) error {
	jobNames := make([]string, 0, len(wf.Jobs))
	for name := range wf.Jobs {
		jobNames = append(jobNames, name)
	}
	s.checkpoint.SaveRunning(wf.Name, runID, source, actor, inputs, jobNames)

	s.wdir.AddRunToIndex(wf.Name, workdir.RunIndex{
		RunID: runID, Workflow: wf.Name, Status: "running",
		Source: source, Actor: actor, StartedAt: workdir.NowTimestamp(), Inputs: inputs,
	})
	s.wdir.CleanOldRuns(wf.Name)

	return s.launchRun(wf, runID, group, source, inputs, nil, nil, nil, token)
}

func (s *Service) resumeRun(wf *models.Workflow, runID, source, actor string, inputs map[string]string) {
	logger.Info(fmt.Sprintf("TRIGGER resuming workflow '%s' run=%s", wf.Name, runID))

	// Terminal jobs plus per-step completions inside unfinished jobs (an LLM message
	// step that already ran must not be charged twice on recovery).
	completedJobs, completedSteps, savedSteps, recoveredSteps := s.recoverState(wf.Name, runID)
	logger.Info(fmt.Sprintf("TRIGGER resume: %d completed job(s), %d job(s) with completed steps",
		len(completedJobs), len(completedSteps)))

	// Build a single atomic checkpoint with both pending and completed jobs,
	// so a crash between write and update cannot lose completed state.
	s.checkpoint.SaveRunningWithCompleted(wf.Name, runID, source, actor, inputs, wf.Jobs, completedJobs, savedSteps)

	// Ensure index entry exists (the prior crash may have happened before AddRunToIndex).
	s.wdir.AddRunToIndex(wf.Name, workdir.RunIndex{
		RunID: runID, Workflow: wf.Name, Status: "running",
		Source: source, Actor: actor, StartedAt: workdir.NowTimestamp(), Inputs: inputs,
	})

	// Restore concurrency group from workflow definition.
	// Use TryStart (not MarkRunning) so that if another stale run for the
	// same group was already resumed, this one is queued instead of running
	// in parallel — preserving the concurrency=1 guarantee.
	group := ""
	if wf.Concurrency != nil {
		var err error
		group, err = concurrencyGroup(wf, inputs)
		if err != nil {
			// Terminal, like a failed capability: record why and close the run so
			// RecoverStale does not retry it forever. Running without the group
			// would silently violate the concurrency guarantee.
			msg := fmt.Sprintf("concurrency group: %v", err)
			logger.Error(fmt.Sprintf("TRIGGER resume workflow '%s' run=%s aborted: %s", wf.Name, runID, msg))
			s.checkpoint.MarkCompleteError(wf.Name, runID, msg)
			s.checkpoint.MarkComplete(wf.Name, runID, "failure")
			s.wdir.UpdateRunInIndex(wf.Name, runID, "failure", 0)
			return
		}
	}
	if group != "" {
		ok, _ := s.runMgr.TryStart(group, runID, false)
		if !ok {
			s.runMgr.Enqueue(group, runID, wf.Name, source, inputs, "", actor)
			// Demote index entry to pending since this resumed run is queued.
			s.wdir.UpdateRunInIndex(wf.Name, runID, "pending", 0)
			logger.Info(fmt.Sprintf("TRIGGER resume: workflow '%s' run=%s queued (group=%s busy)", wf.Name, runID, group))
			return
		}
	} else {
		s.runMgr.MarkRunning("", runID)
	}
	// Caller tokens are never persisted. Recovered runs request a fresh capability
	// bound to this same workflow/run and its current Engine-owned owner metadata.
	s.launchRun(wf, runID, group, source, inputs, completedJobs, completedSteps, recoveredSteps, "")
}

func (s *Service) launchRun(wf *models.Workflow, runID, group, source string, inputs map[string]string,
	completedJobs map[string]string, completedSteps map[string]map[string]bool,
	recoveredSteps map[string]map[string]map[string]any, token string) error {
	ctx, cancel := context.WithCancel(context.Background())
	active := engine.NewActiveSteps(s.client, s.serverURI)

	done := make(chan struct{})
	s.mu.Lock()
	s.cancelFns[runID] = cancel
	s.activeSteps[runID] = active
	s.runDone[runID] = done
	s.mu.Unlock()

	// Create per-run logger.
	flowLogPath := s.wdir.FlowLogPath(wf.Name, runID)
	runLog, err := logger.NewRunLogger(flowLogPath, true)
	if err != nil {
		logger.Error("failed to create run logger: " + err.Error())
		runLog = nil
	}

	logger.Info(fmt.Sprintf("TRIGGER starting workflow '%s' run=%s source=%s", wf.Name, runID, source))

	// Issued before the goroutine so a caller that cannot run — typically the
	// owner missing a capability operation — fails the trigger at once.
	execToken, capability, credErr := s.resolveExecCredential(ctx, wf.Name, runID)

	go func() {
		defer func() {
			s.mu.Lock()
			delete(s.runDone, runID)
			s.mu.Unlock()
			close(done)
		}()
		var (
			finalStatus    = "failure"
			dur            float64
			callerTCP      *appmesh.AppMeshClientTCP
			stopCapability func()
		)
		defer func() {
			if r := recover(); r != nil {
				logger.Error(fmt.Sprintf("workflow '%s' run=%s panicked: %v", wf.Name, runID, r))
			}
			cancel()
			if stopCapability != nil {
				stopCapability()
			}
			if callerTCP != nil {
				callerTCP.CloseConnection()
			}
			if runLog != nil {
				runLog.Close()
			}

			s.checkpoint.MarkComplete(wf.Name, runID, finalStatus)
			s.wdir.UpdateRunInIndex(wf.Name, runID, finalStatus, dur)

			s.mu.Lock()
			delete(s.cancelFns, runID)
			delete(s.activeSteps, runID)
			s.mu.Unlock()

			// Promote queued runs. Complete() has already registered `next` in
			// the concurrency group (to keep the group non-empty across the gap),
			// so each `next` must be either launched or released via another
			// Complete() call — otherwise the group stays occupied forever.
			for next := s.runMgr.Complete(group, runID); next != nil; {
				nextWf := s.registry.Get(next.wfName)
				if nextWf == nil {
					// Workflow disappeared between enqueue and dequeue. Finalize it
					// and release its slot, promoting the following queued run.
					s.checkpoint.MarkComplete(next.wfName, next.runID, "cancelled")
					s.wdir.UpdateRunInIndex(next.wfName, next.runID, "cancelled", 0)
					logger.Error(fmt.Sprintf("TRIGGER dequeued run=%s but workflow '%s' no longer exists", next.runID,
						next.wfName))
					next = s.runMgr.Complete(group, next.runID)
					continue
				}
				// If this is a resumed run (checkpoint already exists with completed
				// jobs), don't overwrite it — preserve progress through the dequeue.
				existing := s.checkpoint.GetRunRecord(next.wfName, next.runID)
				var nextCompleted map[string]string
				var nextSteps map[string]map[string]bool
				var nextRecovered map[string]map[string]map[string]any
				if existing != nil && len(existing.Jobs) > 0 {
					nextCompleted, nextSteps, _, nextRecovered = s.recoverState(next.wfName, next.runID)
				} else {
					jobNames := make([]string, 0, len(nextWf.Jobs))
					for name := range nextWf.Jobs {
						jobNames = append(jobNames, name)
					}
					s.checkpoint.SaveRunning(nextWf.Name, next.runID, next.source, next.actor, next.inputs, jobNames)
				}
				s.wdir.UpdateRunInIndex(nextWf.Name, next.runID, "running", 0)
				s.launchRun(nextWf, next.runID, group, next.source, next.inputs, nextCompleted, nextSteps,
					nextRecovered, next.token)
				break
			}
		}()

		if inputs == nil {
			inputs = make(map[string]string)
		}

		if credErr != nil {
			msg := fmt.Sprintf("run=%s cannot start: %v", runID, credErr)
			logger.Error("TRIGGER " + msg)
			if runLog != nil {
				runLog.Error(msg)
			}
			s.checkpoint.MarkCompleteError(wf.Name, runID, credErr.Error())
			return // defer marks the run failed and promotes the queue
		}

		// Execution-scoped client for steps; control-plane work stays on the engine client.
		// This connection carries the run capability, so it must verify the daemon
		// certificate (fail closed) like every credential-bearing client.
		execClient := s.client
		execOption := appmesh.Option{
			AppMeshURI: s.serverURI,
			JWTToken:   execToken,
		}
		tlsconf.Apply(&execOption)
		if c, err := appmesh.NewTCPClient(execOption); err == nil {
			// Parallel jobs in a run share this client; enable the demuxer so their
			// concurrent step calls can't cross-wire responses on the shared socket.
			c.EnableConcurrency()
			callerTCP = c
			execClient = c.AppMeshClient
			active.SetClient(execClient)
		} else {
			msg := fmt.Sprintf("run=%s: execution client failed: %v", runID, err)
			logger.Error("TRIGGER " + msg)
			if runLog != nil {
				runLog.Error(msg)
			}
			s.checkpoint.MarkCompleteError(wf.Name, runID, err.Error())
			return
		}
		// Renewal failure after the last good capability has expired aborts the
		// run explicitly (credentialExpired) instead of letting every step die
		// with an unrelated 401.
		var credentialExpired atomic.Bool
		stopCapability = s.startCapabilityRenewal(ctx, execClient, wf.Name, runID,
			capability.OwnerPrincipalID, capability.ExpiresAt, func(reason error) {
				credentialExpired.Store(true)
				msg := fmt.Sprintf("run=%s aborted: run credential expired and cannot be renewed: %v", runID, reason)
				logger.Error("TRIGGER " + msg)
				if runLog != nil {
					runLog.Error(msg)
				}
				s.checkpoint.MarkCompleteError(wf.Name, runID, "run credential expired and cannot be renewed: "+
					reason.Error())
				cancel()
			})

		start := time.Now()
		var log logger.Log
		if runLog != nil {
			log = runLog
		}

		code, _ := engine.RunWithContext(ctx, wf, execClient, inputs, runID, 0,
			s.engineOptions(wf, runID, token, log, active, completedJobs, completedSteps, recoveredSteps))

		dur = time.Since(start).Seconds()
		// Trust the engine's exit code first. Only label as cancelled when
		// the engine actually failed AND the context was cancelled — a late
		// cancel after a successful return must not mislabel the run. A run
		// aborted because its credential expired and could not be renewed is
		// a failure with its own recorded reason, not a cancellation.
		switch {
		case code == 0:
			finalStatus = "success"
		case credentialExpired.Load():
			finalStatus = "failure"
		case ctx.Err() != nil:
			finalStatus = "cancelled"
		default:
			finalStatus = "failure"
			logger.Info(fmt.Sprintf("TRIGGER workflow '%s' run=%s failed (exit %d)", wf.Name, runID, code))
		}
	}()

	return credErr
}

// engineOptions assembles the engine.Options every run — fresh, resumed, or promoted
// from a concurrency queue — executes with. The checkpoint callbacks are the recovery
// contract: OnJobDone records terminal job state, OnStepPersist records each step's
// terminal result for step-granular resume. Extracted from launchRun so tests exercise
// the one production wiring instead of copying it.
func (s *Service) engineOptions(wf *models.Workflow, runID, token string, log logger.Log,
	active *engine.ActiveSteps, completedJobs map[string]string, completedSteps map[string]map[string]bool,
	recoveredSteps map[string]map[string]map[string]any) engine.Options {
	return engine.Options{
		ClusterNodes: s.clusterNodes,
		ServerURI:    s.serverURI,
		// Only a human caller's Dex bearer may cross a node boundary or enter an
		// explicit message payload. Internal capabilities stay on the local Engine.
		CallerToken:     token,
		CompletedJobs:   completedJobs,
		CompletedSteps:  completedSteps,
		RecoveredSteps:  recoveredSteps,
		Log:             log,
		ActiveSteps:     active,
		WorkflowBaseDir: s.wdir.BaseDir(),
		// Explicit capability identity: the daemon validates temporary App
		// metadata against exactly these values (issued in resolveExecCredential).
		WorkflowProcessUUID:  s.processUUID,
		CapabilityWorkflowID: wf.Name,
		CapabilityRunID:      runID,
		// Sub-workflow calls are confined to workflows the run owner registered
		// (the capability issuer already verified owner == registry owner).
		OwnerPrincipal: s.registry.Owner(wf.Name),
		WorkflowOwner:  s.registry.Owner,
		OnJobDone: func(jobName, status, targetHost string, steps map[string]map[string]any) {
			cpSteps := make(map[string]StepState, len(steps))
			for name, data := range steps {
				cpSteps[name] = stepDataToState(data)
			}
			s.checkpoint.UpdateJob(wf.Name, runID, jobName, status, targetHost, cpSteps)
		},
		OnStepDone: func(jobName, stepName, stdout string) {
			s.wdir.WriteStepLog(wf.Name, runID, jobName, stepName, stdout)
		},
		OnStepPersist: func(jobName, stepName string, data map[string]any) {
			s.checkpoint.UpdateStep(wf.Name, runID, jobName, stepName, stepDataToState(data))
		},
		StepLogPathFn: func(jobName, stepName string) string {
			return s.wdir.StepLogPath(wf.Name, runID, jobName, stepName)
		},
		// Daemon-backed crypto; step Apps still derive their OS user from the run owner.
		SecretBroker: secrets.NewSDKBroker(s.client),
	}
}

// startCapabilityRenewal keeps long runs alive without a long-lived
// credential. Every renewal repeats the pre-shared-key HMAC proof at the
// Engine issuance endpoint. Transient failures retry about once a second while the
// current capability is still usable; once the last good capability has
// expired and renewal still cannot recover, onExpired is invoked (the run is
// aborted with an explicit failure) and the loop stops. The returned stop
// function is synchronous so the execution client cannot be closed while a
// renewal is in flight.
func (s *Service) startCapabilityRenewal(parent context.Context, client *appmesh.AppMeshClient,
	workflowID, runID, ownerPrincipalID string, initialExpiresAt int64, onExpired func(error)) func() {
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	go func() {
		defer close(done)
		// goodUntil is when the LAST SUCCESSFULLY INSTALLED capability stops
		// working — distinct from the retry schedule, so a failed attempt never
		// extends the run's real deadline.
		goodUntil := time.Unix(initialExpiresAt, 0)
		retry := time.Duration(0)
		fail := func(format string, args ...any) bool {
			err := fmt.Errorf(format, args...)
			if time.Now().After(goodUntil) {
				logger.Error(fmt.Sprintf("run=%s workflow capability expired and renewal cannot recover: %v", runID, err))
				if onExpired != nil {
					onExpired(err)
				}
				return true
			}
			logger.Error(fmt.Sprintf("run=%s workflow capability renewal failed (retrying): %v", runID, err))
			return false
		}
		for {
			wait := time.Until(goodUntil.Add(-CapabilityRefreshMargin))
			if retry > 0 {
				wait = retry
				retry = 0
			}
			if wait < time.Second {
				wait = time.Second
			}
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}

			requestCtx, requestCancel := context.WithTimeout(ctx, CapabilityRequestTimeout)
			capability, err := s.issueCapability(requestCtx, workflowID, runID, runCapabilityOperations)
			requestCancel()
			if err != nil {
				if fail("issue workflow run capability: %w", err) {
					return
				}
				retry = time.Second
				continue
			}
			if capability.OwnerPrincipalID != ownerPrincipalID {
				if fail("Engine capability owner changed from %s to %s", ownerPrincipalID, capability.OwnerPrincipalID) {
					return
				}
				retry = time.Second
				continue
			}
			if capability.ProcessUUID != s.processUUID {
				if fail("Engine capability process changed; refusing replacement") {
					return
				}
				retry = time.Second
				continue
			}
			client.SetToken(capability.Capability)
			goodUntil = time.Unix(capability.ExpiresAt, 0)
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

func (s *Service) cancelRun(runID string) {
	s.mu.Lock()
	cancel, ok := s.cancelFns[runID]
	active := s.activeSteps[runID]
	s.mu.Unlock()
	if ok {
		// Cancel context first so no new steps can register via OnAppStart,
		// then KillAll to clean up any already-registered apps.
		cancel()
		if active != nil {
			active.KillAll()
		}
		logger.Info(fmt.Sprintf("TRIGGER cancelled run=%s", runID))
	}
}

func (s *Service) TriggerManual(wfName string, inputs map[string]string, token, actor string) (string, string, error) {
	wf := s.registry.Get(wfName)
	if wf == nil {
		return "", "", fmt.Errorf("workflow '%s' not found", wfName)
	}
	// Reject a missing required input at trigger time (the run never starts),
	// like a GitHub Actions dispatch; defaults are applied here so the run
	// record shows the effective inputs.
	inputs, err := models.ApplyInputDefaults(wf, inputs)
	if err != nil {
		return "", "", err
	}
	return s.triggerRunToken(wf, "manual", inputs, token, actor)
}

// CancelByWorkflow cancels all active runs for a workflow
// and drains any queued runs to prevent dequeue after removal.
func (s *Service) CancelByWorkflow(wfName string) {
	// Drain concurrency queue so cancelled goroutines cannot dequeue new runs.
	// Update each drained run's index entry to "cancelled" so it doesn't sit
	// as "pending" forever (reconcileIndex only runs at startup).
	for _, runID := range s.runMgr.DrainQueueByWorkflow(wfName) {
		s.wdir.UpdateRunInIndex(wfName, runID, "cancelled", 0)
	}

	// Snapshot active run IDs and done channels without holding mu during ListRuns.
	s.mu.Lock()
	activeDone := make(map[string]chan struct{}, len(s.cancelFns))
	for runID := range s.cancelFns {
		activeDone[runID] = s.runDone[runID]
	}
	s.mu.Unlock()

	var toCancel []string
	var waitChs []chan struct{}
	for _, r := range s.wdir.ListRuns(wfName) {
		if ch, ok := activeDone[r.RunID]; ok {
			toCancel = append(toCancel, r.RunID)
			if ch != nil {
				waitChs = append(waitChs, ch)
			}
		}
	}
	for _, id := range toCancel {
		s.cancelRun(id)
	}
	if len(waitChs) > 0 {
		timer := time.NewTimer(10 * time.Second)
		defer timer.Stop()
		for _, ch := range waitChs {
			select {
			case <-ch:
			case <-timer.C:
				return
			}
		}
	}
}

// CancelByRunID cancels a running workflow by its run ID. A run still queued
// on its concurrency group has no cancel context yet, so it is removed from
// the queue and finalized directly.
func (s *Service) CancelByRunID(runID string) error {
	s.mu.Lock()
	_, ok := s.cancelFns[runID]
	s.mu.Unlock()
	if ok {
		s.cancelRun(runID)
		return nil
	}
	if wfName, queued := s.runMgr.RemoveQueued(runID); queued {
		s.checkpoint.MarkComplete(wfName, runID, "cancelled")
		s.wdir.UpdateRunInIndex(wfName, runID, "cancelled", 0)
		logger.Info(fmt.Sprintf("TRIGGER cancelled queued run=%s", runID))
		return nil
	}
	return fmt.Errorf("run '%s' not found or not running", runID)
}
