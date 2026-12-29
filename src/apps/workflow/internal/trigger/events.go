package trigger

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/laoshanxi/app-mesh/src/apps/workflow/internal/logger"
	"github.com/laoshanxi/app-mesh/src/apps/workflow/internal/models"
	"github.com/laoshanxi/app-mesh/src/apps/workflow/internal/tlsconf"
	appmesh "github.com/laoshanxi/app-mesh/src/sdk/go"
)

const subscribeMaxBackoffFactor = 8

type subscription struct {
	subID  string
	client *appmesh.AppMeshClientTCP
}

// EventListener subscribes to App Mesh events and dispatches to matching workflows.
type EventListener struct {
	client       *appmesh.AppMeshClient
	registry     *Registry
	runCallback  func(wf *models.Workflow, source string, inputs map[string]string) (string, string)
	clusterNodes []string
	serverURI    string
	// forwardToken supplies the transient caller Dex bearer used to probe remote
	// nodes and subscribe there (the same credential cross-node app steps use).
	// It may legitimately return "" — cross-node subscriptions then stay pending.
	forwardToken func() string

	mu            sync.Mutex
	subscriptions map[string]*subscription // app name → subscription
	generation    uint64                   // incremented on disconnect; subscribes from old generations are discarded
	failStreak    map[string]int           // app name → consecutive subscribe failures
	nextAttempt   map[string]time.Time     // app name → earliest retry time (failure backoff)
	lastFired     map[string]time.Time     // workflow|app|event → last dispatch (same-source merge)
	// passMu serializes whole SyncSubscriptions passes: two concurrent passes
	// would subscribe the same app twice and fire its workflows twice per event.
	passMu sync.Mutex
}

func NewEventListener(client *appmesh.AppMeshClient, registry *Registry,
	cb func(*models.Workflow, string, map[string]string) (string, string)) *EventListener {
	return &EventListener{
		client:        client,
		registry:      registry,
		runCallback:   cb,
		subscriptions: make(map[string]*subscription),
		failStreak:    make(map[string]int),
		nextAttempt:   make(map[string]time.Time),
		lastFired:     make(map[string]time.Time),
	}
}

// SetClusterRouting installs the cluster topology and the transient caller-bearer
// provider that cross-node subscriptions need (mirrors cross-node app steps).
func (el *EventListener) SetClusterRouting(clusterNodes []string, serverURI string, forwardToken func() string) {
	el.clusterNodes = clusterNodes
	el.serverURI = serverURI
	el.forwardToken = forwardToken
}

// SyncSubscriptions updates subscriptions to match current workflow triggers.
func (el *EventListener) SyncSubscriptions() {
	el.passMu.Lock()
	defer el.passMu.Unlock()

	needed := make(map[string]bool)
	for _, wf := range el.registry.All() {
		if wf.On != nil && wf.On.AppEvent != nil {
			needed[wf.On.AppEvent.App] = true
		}
	}

	el.mu.Lock()
	current := make(map[string]*subscription, len(el.subscriptions))
	for k, v := range el.subscriptions {
		current[k] = v
	}
	el.mu.Unlock()
	now := time.Now()

	for appName := range needed {
		if _, ok := current[appName]; ok {
			continue
		}
		if !el.due(appName, now) {
			continue
		}
		el.subscribe(appName)
	}

	for appName, sub := range current {
		if needed[appName] {
			continue
		}
		el.unsubscribe(appName, sub)
	}
}

func (el *EventListener) due(appName string, now time.Time) bool {
	el.mu.Lock()
	defer el.mu.Unlock()
	if now.Before(el.nextAttempt[appName]) {
		return false
	}
	delete(el.nextAttempt, appName)
	return true
}

func (el *EventListener) noteFailure(appName string) {
	el.mu.Lock()
	defer el.mu.Unlock()
	el.failStreak[appName]++
	backoff := scanInterval << min(el.failStreak[appName]-1, 5)
	if backoff > scanInterval*subscribeMaxBackoffFactor {
		backoff = scanInterval * subscribeMaxBackoffFactor
	}
	el.nextAttempt[appName] = time.Now().Add(backoff)
}

func (el *EventListener) noteSuccess(appName string) {
	el.mu.Lock()
	defer el.mu.Unlock()
	delete(el.failStreak, appName)
	delete(el.nextAttempt, appName)
}

func (el *EventListener) eventOptions(appName string) appmesh.SubscribeOption {
	return appmesh.SubscribeOption{
		AppName: appName,
		Events:  []string{"START", "EXIT", "HEALTH", "STATUS", "REMOVED"},
	}
}

func (el *EventListener) install(appName string, gen uint64, sub *subscription, remote bool) bool {
	el.mu.Lock()
	stale := el.generation != gen
	if !stale {
		el.subscriptions[appName] = sub
	}
	el.mu.Unlock()
	if stale {
		ctx, cancel := context.WithTimeout(context.Background(), scanRequestTimeout)
		client := el.client
		if sub.client != nil {
			client = sub.client.AppMeshClient
		}
		_ = client.UnsubscribeContext(ctx, sub.subID)
		cancel()
		return false
	}
	scope := "local"
	if remote {
		scope = "remote"
	}
	logger.Info("TRIGGER subscribed to " + scope + " app '" + appName + "' (sub_id=" + sub.subID + ")")
	return true
}

func (el *EventListener) subscribe(appName string) {
	el.mu.Lock()
	gen := el.generation
	el.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), scanRequestTimeout)
	subID, err := func() (string, error) {
		sub, err := el.client.SubscribeContext(ctx, el.eventOptions(appName), el.onEvent)
		if err != nil {
			return "", err
		}
		return sub.SubscriptionID, nil
	}()
	cancel()
	if err == nil {
		el.noteSuccess(appName)
		el.install(appName, gen, &subscription{subID: subID}, false)
		return
	}

	if el.tryRemoteSubscribe(appName, gen, err) {
		el.noteSuccess(appName)
		return
	}
	el.noteFailure(appName)
}

func isAppMissing(err error) bool {
	var apiErr *appmesh.APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode == http.StatusNotFound
	}
	return strings.Contains(err.Error(), "status 404")
}

func (el *EventListener) tryRemoteSubscribe(appName string, gen uint64, localErr error) bool {
	if !isAppMissing(localErr) {
		return false
	}
	token := ""
	if el.forwardToken != nil {
		token = el.forwardToken()
	}
	if token == "" || len(el.clusterNodes) == 0 {
		logger.Warn("TRIGGER app '" + appName + "' is not on this node; cross-node subscription needs a caller " +
			"Dex bearer (any manual run/trigger) and -cluster-nodes: " + localErr.Error())
		return false
	}

	for _, node := range el.clusterNodes {
		probeOption := appmesh.Option{AppMeshURI: el.serverURI, ForwardTo: node, JWTToken: token}
		tlsconf.Apply(&probeOption)
		probe, err := appmesh.NewTCPClient(probeOption)
		if err != nil {
			continue
		}
		probe.EnableConcurrency()
		_, viewErr := probe.AppMeshClient.GetApp(appName)
		if viewErr != nil {
			probe.CloseConnection()
			continue
		}
		subCtx, subCancel := context.WithTimeout(context.Background(), scanRequestTimeout)
		sub, err := probe.AppMeshClient.SubscribeContext(subCtx, el.eventOptions(appName), el.onEvent)
		subCancel()
		if err != nil {
			logger.Error("TRIGGER failed to subscribe to app '" + appName + "' on node " + node + ": " + err.Error())
			probe.CloseConnection()
			continue
		}
		if el.install(appName, gen, &subscription{subID: sub.SubscriptionID, client: probe}, true) {
			return true
		}
		probe.CloseConnection()
		return false
	}
	return false
}

func (el *EventListener) unsubscribe(appName string, sub *subscription) {
	if err := el.unsubscribeBounded(sub); err != nil {
		logger.Error("failed to unsubscribe from app '" + appName + "': " + err.Error())
		return
	}

	el.mu.Lock()
	delete(el.subscriptions, appName)
	el.mu.Unlock()
}

func (el *EventListener) unsubscribeBounded(sub *subscription) error {
	ctx, cancel := context.WithTimeout(context.Background(), scanRequestTimeout)
	defer cancel()
	err := el.client.UnsubscribeContext(ctx, sub.subID)
	if sub.client != nil {
		sub.client.CloseConnection()
	}
	return err
}

func (el *EventListener) onEvent(event appmesh.AppEvent) {
	if event.EventType == "__disconnected__" {
		logger.Error("event connection disconnected, will reconnect on next scan")
		el.mu.Lock()
		subs := el.subscriptions
		el.subscriptions = make(map[string]*subscription)
		el.generation++
		el.mu.Unlock()
		for _, sub := range subs {
			if sub.client != nil {
				sub.client.CloseConnection()
			}
		}
		return
	}

	workflows := el.registry.WatchingApp(event.AppName, event.EventType)
	for _, wf := range workflows {
		ae := wf.On.AppEvent
		if ae.Condition != "" {
			if !evalEventCondition(ae.Condition, event.Data) {
				continue
			}
		}
		if !el.markFired(wf.Name, event.AppName, event.EventType) {
			continue
		}
		el.runCallback(wf, "app_event:"+event.AppName+":"+event.EventType, nil)
	}
}

func (el *EventListener) markFired(workflow, appName, eventType string) bool {
	key := workflow + "|" + appName + "|" + eventType
	now := time.Now()
	el.mu.Lock()
	defer el.mu.Unlock()
	if now.Sub(el.lastFired[key]) < scanInterval {
		logger.Warn("TRIGGER merged app_event " + appName + ":" + eventType + " for workflow '" + workflow +
			"' (same source fired within one scan interval)")
		return false
	}
	el.lastFired[key] = now
	return true
}

func evalEventCondition(condition string, data json.RawMessage) bool {
	var vars map[string]any
	if err := json.Unmarshal(data, &vars); err != nil {
		return false
	}

	exitCode := 0
	if v, ok := vars["exit_code"]; ok {
		exitCode = toInt(v)
	} else if v, ok := vars["return_code"]; ok {
		exitCode = toInt(v)
	}

	expr := condition
	expr = replaceVar(expr, "exit_code", strconv.Itoa(exitCode))
	expr = replaceVar(expr, "return_code", strconv.Itoa(exitCode))

	return evalSimple(expr)
}

func replaceVar(expr, name, value string) string {
	result := ""
	for len(expr) > 0 {
		idx := indexOf(expr, name)
		if idx < 0 {
			result += expr
			break
		}
		result += expr[:idx] + value
		expr = expr[idx+len(name):]
	}
	return result
}

func indexOf(s, sub string) int {
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			if i > 0 && isAlnum(s[i-1]) {
				continue
			}
			end := i + len(sub)
			if end < len(s) && isAlnum(s[end]) {
				continue
			}
			return i
		}
	}
	return -1
}

func isAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func evalSimple(expr string) bool {
	for _, op := range []string{"==", "!="} {
		if idx := findOp(expr, op); idx >= 0 {
			left := trimAll(expr[:idx])
			right := trimAll(expr[idx+len(op):])
			li, lErr := strconv.Atoi(left)
			ri, rErr := strconv.Atoi(right)
			if lErr == nil && rErr == nil {
				if op == "==" {
					return li == ri
				}
				return li != ri
			}
			if op == "==" {
				return left == right
			}
			return left != right
		}
	}
	return false
}

func findOp(s, op string) int {
	for i := 0; i <= len(s)-len(op); i++ {
		if s[i:i+len(op)] == op {
			if op == "==" && i > 0 && s[i-1] == '!' {
				continue
			}
			return i
		}
	}
	return -1
}

func trimAll(s string) string {
	result := make([]byte, 0, len(s))
	for i := range len(s) {
		if s[i] != ' ' {
			result = append(result, s[i])
		}
	}
	return string(result)
}

func toInt(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case string:
		i, _ := strconv.Atoi(n)
		return i
	}
	return 0
}

// Cleanup unsubscribes from all events.
func (el *EventListener) Cleanup() {
	el.mu.Lock()
	subs := make(map[string]*subscription, len(el.subscriptions))
	for k, v := range el.subscriptions {
		subs[k] = v
	}
	el.subscriptions = make(map[string]*subscription)
	el.mu.Unlock()

	for _, sub := range subs {
		_ = el.unsubscribeBounded(sub)
	}
}
