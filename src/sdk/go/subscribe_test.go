package appmesh

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAppEventDeserialization(t *testing.T) {
	raw := `{"subscription_id":"sub123","event_type":"EXIT","app_name":"myapp","timestamp":1714000000,` +
		`"sequence":42,"data":{"exit_code":1,"pid":12345}}`
	var event AppEvent
	err := json.Unmarshal([]byte(raw), &event)
	require.NoError(t, err)
	assert.Equal(t, "sub123", event.SubscriptionID)
	assert.Equal(t, "EXIT", event.EventType)
	assert.Equal(t, "myapp", event.AppName)
	assert.Equal(t, int64(1714000000), event.Timestamp)
	assert.Equal(t, uint64(42), event.Sequence)
	assert.NotEmpty(t, event.Data)
}

func TestMessageDemuxerRouting(t *testing.T) {
	// Create a channel-based mock reader
	msgCh := make(chan []byte, 10)
	readFn := func() ([]byte, error) {
		data, ok := <-msgCh
		if !ok {
			return nil, fmt.Errorf("closed")
		}
		return data, nil
	}

	demuxer := newMessageDemuxer(readFn)
	demuxer.start()
	defer demuxer.stop()

	// Test: event callback routing
	var receivedEvent AppEvent
	var wg sync.WaitGroup
	wg.Add(1)
	demuxer.registerEventCallback("sub-test", func(event AppEvent) {
		if event.EventType == EventTypeDisconnected {
			return // stop() broadcasts Disconnected; only count the real event
		}
		receivedEvent = event
		wg.Done()
	})

	// Simulate a server-push event message
	eventBody := `{"subscription_id":"sub-test","event_type":"START","app_name":"test-app","timestamp":1714000000,` +
		`"sequence":1,"data":{"pid":9999}}`
	resp := &Response{
		UUID:        "evt-uuid-1",
		RequestURI:  EventURI,
		HTTPStatus:  200,
		BodyMsgType: "application/json",
		Body:        []byte(eventBody),
		Headers:     map[string]string{"X-Subscription-Id": "sub-test"},
	}
	buf, err := resp.Serialize()
	require.NoError(t, err)
	msgCh <- buf

	// Wait for event delivery
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		assert.Equal(t, "sub-test", receivedEvent.SubscriptionID)
		assert.Equal(t, "START", receivedEvent.EventType)
		assert.Equal(t, "test-app", receivedEvent.AppName)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for event callback")
	}
}

// Conformance: S7 (partial) — pending waiter registered before the response
// arrives is routed by UUID; see docs/source/SDKContract.md.
func TestMessageDemuxerRequestResponse(t *testing.T) {
	msgCh := make(chan []byte, 10)
	readFn := func() ([]byte, error) {
		data, ok := <-msgCh
		if !ok {
			return nil, fmt.Errorf("closed")
		}
		return data, nil
	}

	demuxer := newMessageDemuxer(readFn)
	demuxer.start()
	defer demuxer.stop()

	// Register a pending request
	reqUUID := "req-uuid-123"
	ch := demuxer.registerRequest(reqUUID)

	// Simulate server response for this request
	resp := &Response{
		UUID:       reqUUID,
		RequestURI: "/appmesh/apps/test",
		HTTPStatus: 200,
		Body:       []byte(`{"name":"test"}`),
		Headers:    map[string]string{},
	}
	buf, err := resp.Serialize()
	require.NoError(t, err)
	msgCh <- buf

	// Should receive on the channel
	select {
	case result := <-ch:
		require.NotNil(t, result)
		assert.Equal(t, reqUUID, result.UUID)
		assert.Equal(t, 200, result.HTTPStatus)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for response")
	}
}

// Conformance: S2 (demuxer) — transport EOF wakes pending request waiters
// (closed channel) and broadcasts EventTypeDisconnected to every registered
// event callback; see docs/source/SDKContract.md.
func TestMessageDemuxerDisconnectBroadcast(t *testing.T) {
	msgCh := make(chan []byte, 10)
	readFn := func() ([]byte, error) {
		data, ok := <-msgCh
		if !ok {
			return nil, fmt.Errorf("connection closed")
		}
		return data, nil
	}

	demuxer := newMessageDemuxer(readFn)
	demuxer.start()

	eventCh := make(chan AppEvent, 1)
	demuxer.registerEventCallback("sub-disc", func(event AppEvent) {
		eventCh <- event
	})
	pending := demuxer.registerRequest("req-disc")

	close(msgCh) // transport EOF

	select {
	case event := <-eventCh:
		assert.Equal(t, EventTypeDisconnected, event.EventType)
		assert.Equal(t, "sub-disc", event.SubscriptionID)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for disconnect broadcast")
	}

	select {
	case resp, ok := <-pending:
		assert.Nil(t, resp)
		assert.False(t, ok, "pending channel should be closed on disconnect")
	case <-time.After(2 * time.Second):
		t.Fatal("pending waiter not woken on disconnect")
	}
}

// A dropped message must be logged, not silently discarded: a malformed event
// frame otherwise makes WaitForAsyncRun hang until timeout with no diagnostics.
func TestMessageDemuxerLogsDroppedMalformedMessages(t *testing.T) {
	logs := make(chan string, 4)
	SetLogger(func(format string, args ...any) { logs <- fmt.Sprintf(format, args...) })
	defer SetLogger(nil)

	msgCh := make(chan []byte, 10)
	readFn := func() ([]byte, error) {
		data, ok := <-msgCh
		if !ok {
			return nil, fmt.Errorf("closed")
		}
		return data, nil
	}
	demuxer := newMessageDemuxer(readFn)
	demuxer.start()
	defer demuxer.stop()

	expectLog := func(context string) {
		t.Helper()
		select {
		case msg := <-logs:
			assert.Contains(t, msg, context)
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for %s drop log", context)
		}
	}

	// Frame that does not decode as a Response at all.
	msgCh <- []byte("not-a-msgpack-frame")
	expectLog("readLoop:")

	// Event frame whose JSON body cannot be parsed into an AppEvent.
	resp := &Response{RequestURI: EventURI, HTTPStatus: 200, Body: []byte("{not-json")}
	buf, err := resp.Serialize()
	require.NoError(t, err)
	msgCh <- buf
	expectLog("dispatchEvent:")
}

// fakeWaitRequester scripts the request/response half of WaitForAsyncRun while
// a real MessageDemuxer (fed through msgCh) delivers server-push events.
type fakeWaitRequester struct {
	demuxer *MessageDemuxer
	actions []string
}

func (f *fakeWaitRequester) Send(method string, apiPath string, queries url.Values, headers map[string]string,
	body io.Reader) (int, []byte, http.Header, error) {
	return f.SendContext(context.Background(), method, apiPath, queries, headers, body)
}

func (f *fakeWaitRequester) SendContext(ctx context.Context, method string, apiPath string, queries url.Values,
	headers map[string]string, body io.Reader) (int, []byte, http.Header, error) {
	f.actions = append(f.actions, "request")
	switch {
	case method == http.MethodPut && strings.HasPrefix(apiPath, "/appmesh/apps/"):
		return http.StatusOK, []byte(`{"name":"atomic-app","subscription_id":"sub-add"}`), http.Header{}, nil
	case method == http.MethodPost && strings.HasSuffix(apiPath, "/subscribe"):
		return http.StatusOK, []byte(`{"subscription_id":"sub-wait","app_name":"waitapp",` +
			`"events":["STDOUT","EXIT","REMOVED"]}`), http.Header{}, nil
	default:
		// Backfill output (no data, process still running), unsubscribe, delete.
		return http.StatusOK, []byte(""), http.Header{}, nil
	}
}

func (f *fakeWaitRequester) Close()                          {}
func (f *fakeWaitRequester) handleTokenUpdate(string)        {}
func (f *fakeWaitRequester) setToken(string)                 {}
func (f *fakeWaitRequester) getAccessToken() string          { return "" }
func (f *fakeWaitRequester) setTokenProvider(TokenProvider)  {}
func (f *fakeWaitRequester) getTokenProvider() TokenProvider { return nil }
func (f *fakeWaitRequester) setForwardTo(string)             {}
func (f *fakeWaitRequester) getForwardTo() string            { return "" }
func (f *fakeWaitRequester) setRequestSigner(*requestSigner) {}
func (f *fakeWaitRequester) enableDemuxer()                  { f.actions = append(f.actions, "demuxer") }
func (f *fakeWaitRequester) getDemuxer() *MessageDemuxer     { return f.demuxer }

// newWaitHarness wires an AppMeshClient to a scripted requester and a live
// demuxer whose transport is the returned channel (close = EOF).
func newWaitHarness() (*AppMeshClient, chan []byte) {
	msgCh := make(chan []byte, 10)
	readFn := func() ([]byte, error) {
		data, ok := <-msgCh
		if !ok {
			return nil, fmt.Errorf("connection closed")
		}
		return data, nil
	}
	demuxer := newMessageDemuxer(readFn)
	demuxer.start()
	return &AppMeshClient{req: &fakeWaitRequester{demuxer: demuxer}}, msgCh
}

// pushEvent frames an event push for subID onto the mock transport.
func pushEvent(t *testing.T, msgCh chan []byte, subID string, eventType string, data string) {
	t.Helper()
	body := fmt.Sprintf(`{"subscription_id":"%s","event_type":"%s","app_name":"waitapp","timestamp":0,`+
		`"sequence":1,"data":%s}`, subID, eventType, data)
	resp := &Response{
		UUID:        "evt-" + eventType,
		RequestURI:  EventURI,
		HTTPStatus:  200,
		BodyMsgType: "application/json",
		Body:        []byte(body),
	}
	buf, err := resp.Serialize()
	require.NoError(t, err)
	msgCh <- buf
}

// Conformance: S6 — a negative exit code (signal kill, e.g. -2 = SIGINT) is
// returned as the exit code, never conflated with an error sentinel; see
// docs/source/SDKContract.md.
func TestWaitForAsyncRunNegativeExitCode(t *testing.T) {
	client, msgCh := newWaitHarness()

	// The pre-registration buffer makes this safe even if the event is read
	// before WaitForAsyncRun registers its callback.
	pushEvent(t, msgCh, "sub-wait", "EXIT", `{"exit_code":-2}`)

	code, err := client.WaitForAsyncRun(context.Background(), &AppRun{AppName: "waitapp", ProcUid: "proc-1"}, nil,
		5*time.Second)
	require.NoError(t, err)
	require.NotNil(t, code)
	assert.Equal(t, -2, *code)
}

// Conformance: S2 — transport disconnect mid-WaitForAsyncRun unblocks the wait
// promptly with ErrTransportDisconnected instead of hanging; see
// docs/source/SDKContract.md.
func TestWaitForAsyncRunDisconnectUnblocks(t *testing.T) {
	client, msgCh := newWaitHarness()

	go func() {
		// Let the wait subscribe and block first, then kill the transport.
		time.Sleep(100 * time.Millisecond)
		close(msgCh)
	}()

	start := time.Now()
	code, err := client.WaitForAsyncRun(context.Background(), &AppRun{AppName: "waitapp", ProcUid: "proc-1"}, nil,
		30*time.Second)
	require.ErrorIs(t, err, ErrTransportDisconnected)
	assert.Nil(t, code)
	assert.Less(t, time.Since(start), 10*time.Second, "disconnect must unblock the wait, not run into the timeout")
}

func TestSubscribeOptionPath(t *testing.T) {
	// Test: specific app path
	opt := SubscribeOption{AppName: "myapp", Events: []string{"START", "STDOUT"}}
	assert.Equal(t, "myapp", opt.AppName)
	assert.Len(t, opt.Events, 2)

	// Test: wildcard path
	opt2 := SubscribeOption{AppName: "*"}
	assert.Equal(t, "*", opt2.AppName)

	// Test: empty means wildcard
	opt3 := SubscribeOption{}
	assert.Empty(t, opt3.AppName)
}

func TestEventRequestsEnableDemuxerBeforeSend(t *testing.T) {
	addRequester := &fakeWaitRequester{}
	addClient := &AppMeshClient{req: addRequester}
	added, err := addClient.AddApp(Application{Name: "atomic-app"}, "START", "EXIT")
	require.NoError(t, err)
	require.NotNil(t, added)
	assert.Equal(t, []string{"demuxer", "request"}, addRequester.actions)

	subscribeRequester := &fakeWaitRequester{}
	subscribeClient := &AppMeshClient{req: subscribeRequester}
	_, err = subscribeClient.Subscribe(SubscribeOption{AppName: "waitapp", Events: []string{"START"}}, nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"demuxer", "request"}, subscribeRequester.actions)
}

// Subscribe/Unsubscribe and add-app-with-subscribe-events require a transport
// with an event demuxer (TCP/WSS). Over plain HTTP the subscription POST would
// succeed but no callback could ever fire, so the calls fail fast instead.
func TestSubscribeRequiresEventCapableTransport(t *testing.T) {
	client, fake := newFakeClient(http.StatusOK, `{"subscription_id":"sub-1"}`)

	_, err := client.Subscribe(SubscribeOption{AppName: "app1", Events: []string{"START"}}, func(AppEvent) {})
	require.ErrorIs(t, err, ErrSubscriptionNotSupported)

	err = client.Unsubscribe("sub-1")
	require.ErrorIs(t, err, ErrSubscriptionNotSupported)

	_, err = client.AddApp(Application{Name: "app1"}, "START")
	require.ErrorIs(t, err, ErrSubscriptionNotSupported)

	err = client.RegisterEventCallback("sub-1", func(AppEvent) {})
	require.ErrorIs(t, err, ErrSubscriptionNotSupported)

	assert.Empty(t, fake.sent, "no request may be sent when the transport cannot deliver events")

	// AddApp without subscribe events stays transport-agnostic.
	_, err = client.AddApp(Application{Name: "app1"})
	require.NoError(t, err)
	assert.Len(t, fake.sent, 1)
}

func TestRegisterEventCallbackValidatesArgs(t *testing.T) {
	client, _ := newWaitHarness()
	require.Error(t, client.RegisterEventCallback("", func(AppEvent) {}))
	require.Error(t, client.RegisterEventCallback("sub-1", nil))
}

// Conformance: S4 — atomic AddApp(subscribe_events) on a fast app: events pushed
// before the callback is attached via RegisterEventCallback are buffered per
// subID and flushed in arrival order on registration, ahead of later live
// events; none are lost. See docs/source/SDKContract.md.
func TestAddAppCallbackFlushesBufferedEvents(t *testing.T) {
	client, msgCh := newWaitHarness()
	demux := client.req.(subscribableRequester).getDemuxer()

	// A START pushed before the add-app response (fast app): dispatchEvent is
	// synchronous, so the event is deterministically buffered under "sub-add"
	// before any callback exists.
	resp := &Response{
		UUID:        "evt-buffered",
		RequestURI:  EventURI,
		HTTPStatus:  200,
		BodyMsgType: "application/json",
		Body: []byte(`{"subscription_id":"sub-add","event_type":"START","app_name":"atomic-app",` +
			`"timestamp":0,"sequence":1,"data":{"pid":4242}}`),
	}
	demux.dispatchEvent(resp)

	added, err := client.AddApp(Application{Name: "atomic-app"}, "START", "EXIT")
	require.NoError(t, err)
	require.Equal(t, "sub-add", added.SubscriptionID)

	received := make(chan AppEvent, 2)
	require.NoError(t, client.RegisterEventCallback(added.SubscriptionID, func(e AppEvent) {
		received <- e
	}))

	// A live event after registration must be delivered after the buffered one.
	pushEvent(t, msgCh, "sub-add", "EXIT", `{"exit_code":0}`)

	select {
	case first := <-received:
		assert.Equal(t, "START", first.EventType, "buffered event must flush first")
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for buffered START event")
	}
	select {
	case second := <-received:
		assert.Equal(t, "EXIT", second.EventType, "live event must follow the buffered flush")
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for live EXIT event")
	}
}

func TestResponseDeserialize(t *testing.T) {
	resp := &Response{
		UUID:        "test-uuid",
		RequestURI:  "/appmesh/event",
		HTTPStatus:  200,
		BodyMsgType: "application/json",
		Body:        []byte(`{"key":"value"}`),
		Headers:     map[string]string{"X-Test": "yes"},
	}
	buf, err := resp.Serialize()
	require.NoError(t, err)
	require.NotEmpty(t, buf)

	var decoded Response
	err = decoded.Deserialize(buf)
	require.NoError(t, err)
	assert.Equal(t, "test-uuid", decoded.UUID)
	assert.Equal(t, "/appmesh/event", decoded.RequestURI)
	assert.Equal(t, 200, decoded.HTTPStatus)
	assert.Equal(t, "yes", decoded.Headers["X-Test"])
}
