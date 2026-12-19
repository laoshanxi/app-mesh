package appmesh

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Sentinel errors returned by WaitForRun and Wait/WaitContext to disambiguate
// non-EXIT terminations from real (possibly negative) process exit codes (e.g. -SIGINT = -2).
var (
	ErrTransportDisconnected = errors.New("transport disconnected before exit")
	ErrAppRemoved            = errors.New("app removed before exit")
	// ErrWaitTimeout is wrapped by Wait/WaitContext errors when the wait deadline
	// expires or the context is cancelled before the process exits.
	ErrWaitTimeout = errors.New("wait timed out before process exit")
	// ErrSubscriptionNotSupported is returned by Subscribe/Unsubscribe and by
	// RegisterApp with subscribe events when the underlying transport has no event
	// demuxer (plain HTTP): the subscription would never deliver any callback.
	ErrSubscriptionNotSupported = errors.New("event subscriptions require a TCP or WSS transport")
)

const (
	EventURI = "/appmesh/event"

	// EventTypeDisconnected is a synthetic event_type pushed to every registered
	// callback when the demuxer stops or the underlying transport disconnects.
	// This lets long-running waits (e.g. wait_for_run) unblock instead of
	// hanging forever.
	EventTypeDisconnected = "__disconnected__"
)

// AppEvent represents a server-push event notification.
type AppEvent struct {
	SubscriptionID string          `json:"subscription_id"`
	EventType      string          `json:"event_type"`
	AppName        string          `json:"app_name"`
	Timestamp      int64           `json:"timestamp"`
	Sequence       uint64          `json:"sequence"`
	Data           json.RawMessage `json:"data"`
}

// EventCallback is invoked when a subscribed event arrives.
type EventCallback func(event AppEvent)

// MessageDemuxer reads messages from a transport connection and routes them
// to either pending request channels (by UUID) or event subscription callbacks.
// Event callbacks are dispatched serially via a single worker goroutine, so
// per-subscription event ordering is preserved.
type MessageDemuxer struct {
	mu       sync.Mutex
	pending  map[string]chan *Response // uuid -> response channel
	eventCBs map[string]EventCallback  // subscription_id -> callback
	// Events that arrive between server-side subscription and the client
	// registering its callback (e.g. atomic register_app(subscribe_events) on a fast
	// app, whose output is pushed before register_app returns). Held per subID and
	// flushed on registerEventCallback so no events are lost.
	eventBufs map[string][]AppEvent
	started   bool
	stopCh    chan struct{}
	readMsg   func() ([]byte, error) // transport-specific read function

	// Unbounded dispatch queue (slice + cond): enqueue never blocks, so a slow
	// callback can never stall the socket reader (SDKContract rule). Memory is
	// bounded upstream by the pre-registration buffer caps and event volume.
	qMu   sync.Mutex
	qCond *sync.Cond
	queue []dispatchTask
}

// Bound the pre-registration event buffer (atomic-subscribe race window) so a
// subscription whose callback never registers cannot grow memory without limit.
const (
	maxBufferedSubs         = 64
	maxBufferedEventsPerSub = 1000
)

type dispatchTask struct {
	cb    EventCallback
	event AppEvent
	stop  bool // sentinel: dispatchWorker exits after draining all earlier tasks
}

func newMessageDemuxer(readMsg func() ([]byte, error)) *MessageDemuxer {
	d := &MessageDemuxer{
		pending:   make(map[string]chan *Response),
		eventCBs:  make(map[string]EventCallback),
		eventBufs: make(map[string][]AppEvent),
		stopCh:    make(chan struct{}),
		readMsg:   readMsg,
	}
	d.qCond = sync.NewCond(&d.qMu)
	return d
}

// enqueueTask appends a task to the dispatch queue. Never blocks, so it is
// safe to call from the readLoop and while holding d.mu.
func (d *MessageDemuxer) enqueueTask(task dispatchTask) {
	d.qMu.Lock()
	d.queue = append(d.queue, task)
	d.qMu.Unlock()
	d.qCond.Signal()
}

// start begins the background reader and dispatch goroutines.
func (d *MessageDemuxer) start() {
	d.mu.Lock()
	if d.started {
		d.mu.Unlock()
		return
	}
	d.started = true
	d.mu.Unlock()

	go d.readLoop()
	go d.dispatchWorker()
}

// dispatchWorker invokes event callbacks serially in arrival order.
// One slow callback delays subsequent events but never the socket reader.
// It exits only on the stop sentinel enqueued by stop(), draining all earlier
// tasks first so a terminal event (e.g. the final EXIT read just before a
// transport error) is delivered before the DISCONNECTED broadcast.
func (d *MessageDemuxer) dispatchWorker() {
	for {
		d.qMu.Lock()
		for len(d.queue) == 0 {
			d.qCond.Wait()
		}
		task := d.queue[0]
		d.queue = d.queue[1:]
		d.qMu.Unlock()

		if task.stop {
			return
		}
		func() {
			defer func() {
				if r := recover(); r != nil {
					logf("dispatchWorker: callback panic: %v", r)
				}
			}()
			task.cb(task.event)
		}()
	}
}

// isRunning reports whether the demuxer read loop is still active. A stopped
// demuxer stays attached to the requester, so requesters must not register new
// pending requests on it (nothing would ever deliver to, or close, the channel).
func (d *MessageDemuxer) isRunning() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.started
}

// stop terminates the background reader.
func (d *MessageDemuxer) stop() {
	d.mu.Lock()
	if !d.started {
		d.mu.Unlock()
		return
	}
	close(d.stopCh)
	d.started = false

	// Snapshot callbacks + pending under lock, then release before invoking
	type cbEntry struct {
		subID string
		cb    EventCallback
	}
	snapshot := make([]cbEntry, 0, len(d.eventCBs))
	for subID, cb := range d.eventCBs {
		snapshot = append(snapshot, cbEntry{subID, cb})
	}
	pendingCopy := d.pending
	d.pending = make(map[string]chan *Response)
	d.eventBufs = make(map[string][]AppEvent) // drop events buffered for never-registered subs
	d.mu.Unlock()

	// Close pending channels (outside lock)
	for _, ch := range pendingCopy {
		close(ch)
	}

	// Broadcast disconnect through the dispatch queue (behind any already-queued
	// events, preserving arrival order), then a stop sentinel so dispatchWorker
	// drains everything before exiting. Callbacks stay serialized on the worker
	// goroutine — never invoked on the stopping goroutine.
	for _, e := range snapshot {
		d.enqueueTask(dispatchTask{cb: e.cb, event: AppEvent{SubscriptionID: e.subID,
			EventType: EventTypeDisconnected}})
	}
	d.enqueueTask(dispatchTask{stop: true})
}

// registerRequest creates a channel for a pending request identified by UUID.
func (d *MessageDemuxer) registerRequest(uuid string) chan *Response {
	ch := make(chan *Response, 1)
	d.mu.Lock()
	d.pending[uuid] = ch
	d.mu.Unlock()
	return ch
}

// unregisterRequest removes a pending request channel.
func (d *MessageDemuxer) unregisterRequest(uuid string) {
	d.mu.Lock()
	delete(d.pending, uuid)
	d.mu.Unlock()
}

// registerEventCallback registers a callback for a subscription ID, flushing any
// events that arrived before registration (atomic-subscribe race).
func (d *MessageDemuxer) registerEventCallback(subID string, cb EventCallback) {
	d.mu.Lock()
	d.eventCBs[subID] = cb
	buffered := d.eventBufs[subID]
	delete(d.eventBufs, subID)
	// Enqueue under the lock so buffered events precede later live events;
	// enqueueTask never blocks, so holding d.mu here cannot deadlock.
	for _, event := range buffered {
		d.enqueueTask(dispatchTask{cb: cb, event: event})
	}
	d.mu.Unlock()
}

// unregisterEventCallback removes a callback for a subscription ID.
func (d *MessageDemuxer) unregisterEventCallback(subID string) {
	d.mu.Lock()
	delete(d.eventCBs, subID)
	delete(d.eventBufs, subID)
	d.mu.Unlock()
}

// readLoop continuously reads messages and routes them.
func (d *MessageDemuxer) readLoop() {
	for {
		select {
		case <-d.stopCh:
			return
		default:
		}

		data, err := d.readMsg()
		if err != nil {
			// Connection error — stop() handles broadcast + cleanup
			d.stop()
			return
		}
		if len(data) == 0 {
			// Zero-length frame: not a message, keep reading (the Python SDK
			// treats falsy reads the same way).
			continue
		}

		resp := &Response{}
		if err := resp.Deserialize(data); err != nil {
			logf("readLoop: drop undecodable message (%d bytes): %v", len(data), err)
			continue
		}

		if resp.RequestURI == EventURI {
			d.dispatchEvent(resp)
		} else {
			d.dispatchResponse(resp)
		}
	}
}

// dispatchEvent routes an event push to the matching subscription callback.
func (d *MessageDemuxer) dispatchEvent(resp *Response) {
	var event AppEvent
	if err := json.Unmarshal(resp.Body, &event); err != nil {
		logf("dispatchEvent: drop malformed event JSON (%d bytes): %v", len(resp.Body), err)
		return
	}

	subID := event.SubscriptionID
	if subID == "" {
		if v, ok := resp.Headers[headerSubscriptionId]; ok {
			subID = v
		}
	}

	d.mu.Lock()
	cb, ok := d.eventCBs[subID]
	if (!ok || cb == nil) && subID != "" {
		// No callback yet: buffer the event so an atomic register_app(subscribe_events)
		// on a fast app does not lose output pushed before the client registers.
		d.bufferEventLocked(subID, event)
		d.mu.Unlock()
		return
	}
	d.mu.Unlock()

	if !ok || cb == nil {
		return
	}
	// Enqueue for serial dispatch. Order matters — STDOUT dedup by byte-position
	// in WaitForRun assumes events arrive in the order the daemon emitted them.
	d.enqueueTask(dispatchTask{cb: cb, event: event})
}

// bufferEventLocked holds an event whose callback has not registered yet.
// The caller must hold d.mu. Bounded: caps distinct buffered subIDs and uses
// drop-oldest per subID so a never-registered subscription cannot grow memory
// without limit.
func (d *MessageDemuxer) bufferEventLocked(subID string, event AppEvent) {
	buf, exists := d.eventBufs[subID]
	if !exists && len(d.eventBufs) >= maxBufferedSubs {
		return // cap distinct unregistered subs to bound memory
	}
	if len(buf) >= maxBufferedEventsPerSub {
		buf = buf[1:] // drop oldest
	}
	d.eventBufs[subID] = append(buf, event)
}

// dispatchResponse routes a request response to the matching pending channel.
func (d *MessageDemuxer) dispatchResponse(resp *Response) {
	d.mu.Lock()
	ch, ok := d.pending[resp.UUID]
	if ok {
		delete(d.pending, resp.UUID)
	}
	d.mu.Unlock()

	if ok && ch != nil {
		ch <- resp
	}
}

// SubscribeOption configures a subscription request.
type SubscribeOption struct {
	AppName string   // App name, or empty/"*" for all apps
	Events  []string // Event types: "START", "EXIT", "STDOUT", "HEALTH", "STATUS", "REMOVED"
}

// SubscriptionResult contains the server's response to a subscribe request.
type SubscriptionResult struct {
	SubscriptionID string   `json:"subscription_id"`
	AppName        string   `json:"app_name"`
	Events         []string `json:"events"`
}

// Subscribe registers for events on a named app (or all apps if AppName is empty/"*").
// Callbacks are dispatched serially, preserving per-subscription event order.
// Requires a subscription-capable transport (TCP/WSS); over plain HTTP it fails
// with ErrSubscriptionNotSupported.
func (r *AppMeshClient) Subscribe(opt SubscribeOption, callback EventCallback) (*SubscriptionResult, error) {
	return r.SubscribeContext(context.Background(), opt, callback)
}

// SubscribeContext is Subscribe bounded by ctx. ctx bounds only the subscribe call,
// not the lifetime of the subscription.
func (r *AppMeshClient) SubscribeContext(ctx context.Context, opt SubscribeOption,
	callback EventCallback) (*SubscriptionResult, error) {
	subscriber, ok := r.req.(subscribableRequester)
	if !ok {
		return nil, fmt.Errorf("subscribe: %w", ErrSubscriptionNotSupported)
	}
	// Once the server installs a subscription, a matching event can precede the
	// subscribe response. Start the sole reader before issuing the request.
	subscriber.enableDemuxer()

	apiPath := "/appmesh/apps/subscribe"
	if opt.AppName != "" && opt.AppName != "*" {
		apiPath = fmt.Sprintf("/appmesh/apps/%s/subscribe", opt.AppName)
	}

	queries := url.Values{}
	if len(opt.Events) > 0 {
		queries.Set("events", strings.Join(opt.Events, ","))
	}

	status, raw, _, err := r.req.SendContext(ctx, http.MethodPost, apiPath, queries, r.withNamespace(nil), nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("subscribe failed with status %d: %s", status, string(raw))
	}

	var result SubscriptionResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, fmt.Errorf("failed to parse subscribe response: %w", err)
	}
	if result.SubscriptionID == "" {
		return nil, fmt.Errorf("server returned empty subscription_id")
	}

	// Register after parsing the server-issued ID; events received in the race
	// window are held by the demuxer's bounded pre-registration buffer.
	if callback != nil {
		if d := subscriber.getDemuxer(); d != nil {
			d.registerEventCallback(result.SubscriptionID, callback)
		}
	}

	return &result, nil
}

// Unsubscribe removes a subscription by ID. Requires a subscription-capable
// transport (TCP/WSS); over plain HTTP it fails with ErrSubscriptionNotSupported.
func (r *AppMeshClient) Unsubscribe(subscriptionID string) error {
	return r.UnsubscribeContext(context.Background(), subscriptionID)
}

// UnsubscribeContext is Unsubscribe bounded by ctx.
func (r *AppMeshClient) UnsubscribeContext(ctx context.Context, subscriptionID string) error {
	subscriber, ok := r.req.(subscribableRequester)
	if !ok {
		return fmt.Errorf("unsubscribe: %w", ErrSubscriptionNotSupported)
	}

	queries := url.Values{}
	queries.Set("subscription_id", subscriptionID)

	status, raw, _, err := r.req.SendContext(ctx, http.MethodDelete, "/appmesh/apps/subscribe", queries,
		r.withNamespace(nil), nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK && status != http.StatusNotFound {
		return fmt.Errorf("unsubscribe failed with status %d: %s", status, string(raw))
	}

	// Unregister from demuxer (no-op if transport is closed or demuxer not enabled).
	if d := subscriber.getDemuxer(); d != nil {
		d.unregisterEventCallback(subscriptionID)
	}

	return nil
}

// RegisterEventCallback attaches a callback to an existing subscription ID —
// primarily the SubscriptionID returned by RegisterApp with subscribe events (atomic
// register_app(subscribe_events), mirroring the Python SDK's register_app(callback=...)).
// Events the daemon pushed before registration are held by the demuxer's bounded
// pre-registration buffer and flushed to the callback in arrival order, ahead of
// any later live event, so none are lost. Requires a subscription-capable
// transport (TCP/WSS); over plain HTTP it fails with ErrSubscriptionNotSupported.
func (r *AppMeshClient) RegisterEventCallback(subscriptionID string, callback EventCallback) error {
	if subscriptionID == "" {
		return fmt.Errorf("subscription ID is required")
	}
	if callback == nil {
		return fmt.Errorf("event callback is required")
	}
	subscriber, ok := r.req.(subscribableRequester)
	if !ok {
		return fmt.Errorf("register event callback: %w", ErrSubscriptionNotSupported)
	}
	// The demuxer must own the read side; without it the synchronous request
	// path could consume a pushed event frame as if it were a response.
	subscriber.enableDemuxer()
	if d := subscriber.getDemuxer(); d != nil {
		d.registerEventCallback(subscriptionID, callback)
		return nil
	}
	return fmt.Errorf("register event callback: event demuxer unavailable")
}

// registeredRunBase resolves the topic a registered-application run publishes
// its START/EXIT events under: the base name behind the instance's
// engine-generated _<index> suffix, when a live registration answers. Empty for
// an ad-hoc run, whose instance name is the topic itself.
func registeredRunBase(client *AppMeshClient, instanceName string) string {
	idx := strings.LastIndex(instanceName, "_")
	if idx <= 0 || !allDigits(instanceName[idx+1:]) {
		return ""
	}
	candidate := instanceName[:idx]
	if _, err := client.GetApp(candidate); err != nil {
		return ""
	}
	return candidate
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// WaitForRun waits for an asynchronous application run to complete using
// subscribe-based streaming instead of polling. It subscribes the run instance
// name for STDOUT/REMOVED (plus START/EXIT, which an ad-hoc run publishes
// there) and — when the run targets a registered application — the base
// application's name for START/EXIT: the process events of an on-demand run
// instance are published under the base name while stdout keeps the instance
// name. It then backfills any output emitted before the subscription took
// effect. Stdout is deduplicated by byte position to handle overlap between
// the backfill and live events.
//
// EXIT association: the base topic is shared by concurrent sibling runs, so the
// wait binds its own pid from the START that matches the run's ProcUid and
// accepts only a base-topic EXIT whose pid matches; an EXIT on the instance
// topic is ours by definition. An unattributable EXIT never wakes the wait
// directly; it triggers a ProcUid-pinned output probe that reports an exit
// code only once this run's process finished.
//
// Return values:
//   - (&code, nil):                  process exited normally (code may be negative for signal kills)
//   - (nil, nil):                    timeout or context cancelled
//   - (nil, ErrAppRemoved):          app removed before EXIT observed
//   - (nil, ErrTransportDisconnected): TCP/WSS connection lost
//   - (nil, err):                    subscribe failed
//
// WaitForRun requires a subscription-capable transport (TCP/WSS); Wait and
// WaitContext are the HTTP-polling equivalents usable on any transport.
func (r *AppMeshClient) WaitForRun(ctx context.Context, run *AppRun, stdoutHandler OutputHandler,
	timeout time.Duration) (*int, error) {
	if run == nil || run.AppName == "" {
		return nil, fmt.Errorf("invalid async run")
	}

	var (
		exitCode       *int       // set on EXIT
		waitErr        error      // first non-EXIT termination reason
		disconnected   bool       // transport-dead flag (set even if waitErr is already populated)
		deliveredUntil int64      // next-byte offset already delivered to handler
		boundPID       int        // our process pid, bound by a matching START event
		mu             sync.Mutex // guards all of the above except boundPID (demuxer-goroutine only)
		done           = make(chan struct{})
		doneOnce       sync.Once
	)

	signalDone := func() { doneOnce.Do(func() { close(done) }) }

	setExit := func(code int) {
		mu.Lock()
		if exitCode == nil && waitErr == nil {
			exitCode = &code
		}
		mu.Unlock()
		signalDone()
	}

	setErr := func(e error) {
		mu.Lock()
		if exitCode == nil && waitErr == nil {
			waitErr = e
		}
		mu.Unlock()
		signalDone()
	}

	// deliver passes the not-yet-seen portion of chunk to the handler,
	// using byte-position dedup to bridge backfill ↔ live events.
	deliver := func(chunk string, pos int64) {
		if len(chunk) == 0 {
			return
		}
		mu.Lock()
		end := pos + int64(len(chunk))
		if end <= deliveredUntil {
			mu.Unlock()
			return
		}
		startPos := pos
		if pos < deliveredUntil {
			chunk = chunk[deliveredUntil-pos:]
			startPos = deliveredUntil
		}
		deliveredUntil = end
		mu.Unlock()

		if stdoutHandler != nil {
			stdoutHandler(chunk, startPos)
		}
	}

	probeOutput := func() {
		// Settle an unattributable EXIT against our ProcUid-pinned output; runs
		// off the demuxer goroutine so event dispatch keeps flowing.
		ao := r.GetAppOutput(run.AppName, 0, 0, 0, run.ProcUid, 0)
		if ao.HTTPBody != "" {
			deliver(ao.HTTPBody, 0)
		}
		if ao.ExitCode != nil {
			mu.Lock()
			if exitCode == nil && waitErr == nil {
				exitCode = ao.ExitCode
			}
			mu.Unlock()
			signalDone()
		}
	}

	onEvent := func(event AppEvent) {
		switch event.EventType {
		case "STDOUT":
			var data struct {
				Output   string `json:"output"`
				Position int64  `json:"position"`
			}
			if err := json.Unmarshal(event.Data, &data); err != nil {
				logf("WaitForRun: drop malformed STDOUT payload for app %s: %v", event.AppName, err)
				return
			}
			deliver(data.Output, data.Position)

		case "START":
			// START carries pid + process_uuid: bind our pid for EXIT attribution.
			var data struct {
				PID         int    `json:"pid"`
				ProcessUUID string `json:"process_uuid"`
			}
			if json.Unmarshal(event.Data, &data) == nil && run.ProcUid != "" &&
				data.ProcessUUID == run.ProcUid && data.PID > 0 {
				boundPID = data.PID
			}

		case "EXIT":
			var data struct {
				PID      int  `json:"pid"`
				ExitCode *int `json:"exit_code"`
			}
			_ = json.Unmarshal(event.Data, &data)
			// An EXIT on the instance topic is unambiguously ours (the daemon
			// publishes registered-run exits on the shared base topic only);
			// a base-topic EXIT needs the pid bound by a matching START.
			if event.AppName != run.AppName && !(data.PID > 0 && data.PID == boundPID) {
				// Not attributable: no pid binding yet, or a sibling's EXIT on
				// the base topic — confirm against our pinned output first
				// instead of waking on it directly.
				go probeOutput()
				return
			}
			if data.ExitCode == nil {
				setErr(fmt.Errorf("EXIT event for %s carried no exit_code", event.AppName))
				return
			}
			setExit(*data.ExitCode)

		case "REMOVED":
			setErr(ErrAppRemoved)

		case EventTypeDisconnected:
			// Always mark disconnected (even if waitErr already set) so the
			// defer below skips Unsubscribe on a dead connection.
			mu.Lock()
			disconnected = true
			switch {
			case exitCode != nil:
				// Exit already reported — leave it alone, the process finished
				// successfully (or with a normal code) before the transport died.
			case waitErr == nil:
				waitErr = ErrTransportDisconnected
			default:
				// Wrap the existing reason so callers using errors.Is can still
				// detect ErrTransportDisconnected (race: REMOVED/malformed-EXIT
				// arrived just before the transport dropped).
				waitErr = fmt.Errorf("%w (also: %w)", waitErr, ErrTransportDisconnected)
			}
			mu.Unlock()
			signalDone()
		}
	}

	sub, err := r.Subscribe(SubscribeOption{
		AppName: run.AppName,
		Events:  []string{"STDOUT", "START", "EXIT", "REMOVED"},
	}, onEvent)
	if err != nil {
		logf("WaitForRun: subscribe failed for %s: %v", run.AppName, err)
		return nil, fmt.Errorf("subscribe: %w", err)
	}

	// The process events of a registered-application run publish under the base
	// name (stdout keeps the instance name), so subscribe that topic too;
	// best-effort: a vanished registration cascades REMOVED on the instance name.
	baseSubscriptionID := ""
	if baseTopic := registeredRunBase(r, run.AppName); baseTopic != "" {
		if baseSub, baseErr := r.Subscribe(SubscribeOption{
			AppName: baseTopic,
			Events:  []string{"START", "EXIT"},
		}, onEvent); baseErr != nil {
			logf("WaitForRun: base event subscription for %s failed: %v", baseTopic, baseErr)
		} else {
			baseSubscriptionID = baseSub.SubscriptionID
		}
	}

	defer func() {
		mu.Lock()
		disc := disconnected
		exited := exitCode != nil
		mu.Unlock()
		// On disconnect the demuxer is stopped; calling Unsubscribe would
		// register a request channel that never gets a response.
		if disc {
			return
		}
		if sub.SubscriptionID != "" {
			_ = r.Unsubscribe(sub.SubscriptionID)
		}
		if baseSubscriptionID != "" {
			_ = r.Unsubscribe(baseSubscriptionID)
		}
		// Best-effort delete of the temporary run app on a real exit (as in
		// WaitContext); skipped on REMOVED/timeout (app gone or possibly still running).
		if exited {
			_, _ = r.DeleteApp(run.AppName)
		}
	}()

	// Backfill: fetch output emitted before the subscribe took effect, and
	// detect a process that already exited.
	backfill := r.GetAppOutput(run.AppName, 0, 0, 0, run.ProcUid, 0)
	if backfill.Error != nil {
		logf("WaitForRun: backfill failed for %s: %v", run.AppName, backfill.Error)
	}
	if backfill.HTTPBody != "" {
		deliver(backfill.HTTPBody, 0)
	}
	if backfill.ExitCode != nil {
		setExit(*backfill.ExitCode)
	}

	// Wait for completion, timeout, or context cancellation.
	if timeout <= 0 {
		select {
		case <-done:
		case <-ctx.Done():
		}
	} else {
		select {
		case <-done:
		case <-time.After(timeout):
		case <-ctx.Done():
		}
	}

	// Exit backfill: the daemon-side output file is final before the exit is
	// published, so one positional read guarantees the handler saw every byte
	// even if some STDOUT event was missed between subscribe and exit. Must run
	// before the deferred delete removes the temporary run app.
	mu.Lock()
	pos := deliveredUntil
	exited := exitCode != nil
	mu.Unlock()
	if exited {
		for i := 0; i < 16; i++ {
			ao := r.GetAppOutputContext(ctx, run.AppName, pos, 0, 1<<20, run.ProcUid, 0)
			if ao.Error != nil || len(ao.HTTPBody) == 0 {
				break
			}
			deliver(ao.HTTPBody, pos)
			if ao.OutputPosition == nil || *ao.OutputPosition <= pos || int64(len(ao.HTTPBody)) < 1<<20 {
				break
			}
			pos = *ao.OutputPosition
		}
	}

	mu.Lock()
	defer mu.Unlock()
	return exitCode, waitErr
}

// EnableConcurrency makes this client's transport safe for concurrent use by multiple
// goroutines. It starts the response demuxer, which correlates each reply to its request
// by UUID; without it a TCP/WSS connection shared across goroutines uses a synchronous
// send-then-read that can cross-wire responses (e.g. one call's reply consumed by an
// unrelated call, so both callers get the wrong response). No-op on transports without
// multiplexing (HTTP) and idempotent (Subscribe also enables it on demand).
func (r *AppMeshClient) EnableConcurrency() {
	if sub, ok := r.req.(subscribableRequester); ok {
		sub.enableDemuxer()
	}
}

// subscribableRequester is implemented by transports that support event subscriptions.
type subscribableRequester interface {
	enableDemuxer()
	getDemuxer() *MessageDemuxer
}
