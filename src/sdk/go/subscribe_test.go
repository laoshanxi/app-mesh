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

	var receivedEvent AppEvent
	var wg sync.WaitGroup
	wg.Add(1)
	demuxer.registerEventCallback("sub-test", func(event AppEvent) {
		if event.EventType == EventTypeDisconnected {
			return
		}
		receivedEvent = event
		wg.Done()
	})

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

	reqUUID := "req-uuid-123"
	ch := demuxer.registerRequest(reqUUID)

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

	select {
	case result := <-ch:
		require.NotNil(t, result)
		assert.Equal(t, reqUUID, result.UUID)
		assert.Equal(t, 200, result.HTTPStatus)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for response")
	}
}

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

	close(msgCh)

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

	msgCh <- []byte("not-a-msgpack-frame")
	expectLog("readLoop:")

	resp := &Response{RequestURI: EventURI, HTTPStatus: 200, Body: []byte("{not-json")}
	buf, err := resp.Serialize()
	require.NoError(t, err)
	msgCh <- buf
	expectLog("dispatchEvent:")
}

type fakeWaitRequester struct {
	demuxer *MessageDemuxer
	mu      sync.Mutex
	actions []string
}

// record is safe for concurrent callers: WaitForRun's output probe runs on its
// own goroutine alongside the waiter's setup requests.
func (f *fakeWaitRequester) record(action string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.actions = append(f.actions, action)
}

func (f *fakeWaitRequester) Send(method string, apiPath string, queries url.Values, headers map[string]string,
	body io.Reader) (int, []byte, http.Header, error) {
	return f.SendContext(context.Background(), method, apiPath, queries, headers, body)
}

func (f *fakeWaitRequester) SendContext(ctx context.Context, method string, apiPath string, queries url.Values,
	headers map[string]string, body io.Reader) (int, []byte, http.Header, error) {
	f.record("request")
	switch {
	case method == http.MethodPut && strings.HasPrefix(apiPath, "/appmesh/apps/"):
		return http.StatusOK, []byte(`{"name":"atomic-app","subscription_id":"sub-add"}`), http.Header{}, nil
	case method == http.MethodPost && strings.HasSuffix(apiPath, "/subscribe"):
		return http.StatusOK, []byte(`{"subscription_id":"sub-wait","app_name":"waitapp",` +
			`"events":["STDOUT","EXIT","REMOVED"]}`), http.Header{}, nil
	default:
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
func (f *fakeWaitRequester) enableDemuxer()                  { f.record("demuxer") }
func (f *fakeWaitRequester) getDemuxer() *MessageDemuxer     { return f.demuxer }

func newWaitHarness() (*AppMeshClient, chan []byte) {
	demuxer, msgCh := newWaitDemuxer()
	return &AppMeshClient{req: &fakeWaitRequester{demuxer: demuxer}}, msgCh
}

// newWaitDemuxer returns a started demuxer fed from the returned channel.
func newWaitDemuxer() (*MessageDemuxer, chan []byte) {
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
	return demuxer, msgCh
}

func pushEvent(t *testing.T, msgCh chan []byte, subID string, eventType string, data string) {
	t.Helper()
	pushTopicEvent(t, msgCh, subID, "waitapp", eventType, data)
}

func pushTopicEvent(t *testing.T, msgCh chan []byte, subID string, appName string, eventType string, data string) {
	t.Helper()
	body := fmt.Sprintf(`{"subscription_id":"%s","event_type":"%s","app_name":"%s","timestamp":0,`+
		`"sequence":1,"data":%s}`, subID, eventType, appName, data)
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

func TestWaitForRunNegativeExitCode(t *testing.T) {
	client, msgCh := newWaitHarness()

	pushEvent(t, msgCh, "sub-wait", "EXIT", `{"exit_code":-2}`)

	code, err := client.WaitForRun(context.Background(), &AppRun{AppName: "waitapp", ProcUid: "proc-1"}, nil,
		5*time.Second)
	require.NoError(t, err)
	require.NotNil(t, code)
	assert.Equal(t, -2, *code)
}

func TestWaitForRunDisconnectUnblocks(t *testing.T) {
	client, msgCh := newWaitHarness()

	go func() {
		time.Sleep(100 * time.Millisecond)
		close(msgCh)
	}()

	start := time.Now()
	code, err := client.WaitForRun(context.Background(), &AppRun{AppName: "waitapp", ProcUid: "proc-1"}, nil,
		30*time.Second)
	require.ErrorIs(t, err, ErrTransportDisconnected)
	assert.Nil(t, code)
	assert.Less(t, time.Since(start), 10*time.Second, "disconnect must unblock the wait, not run into the timeout")
}

// fakeRegisteredRunRequester answers the registeredRunBase probe so WaitForRun
// also subscribes the base application topic of the run instance.
type fakeRegisteredRunRequester struct {
	fakeWaitRequester
}

func (f *fakeRegisteredRunRequester) SendContext(ctx context.Context, method string, apiPath string,
	queries url.Values, headers map[string]string, body io.Reader) (int, []byte, http.Header, error) {
	if method == http.MethodGet && apiPath == "/appmesh/apps/waitapp" {
		return http.StatusOK, []byte(`{"name":"waitapp"}`), http.Header{}, nil
	}
	return f.fakeWaitRequester.SendContext(ctx, method, apiPath, queries, headers, body)
}

func newRegisteredRunHarness() (*AppMeshClient, chan []byte) {
	demuxer, msgCh := newWaitDemuxer()
	return &AppMeshClient{req: &fakeRegisteredRunRequester{
		fakeWaitRequester: fakeWaitRequester{demuxer: demuxer}}}, msgCh
}

// Base-topic EXIT association: the START matching the run's ProcUid binds the pid,
// and only the bound pid's EXIT on the shared base topic resolves the wait.
func TestWaitForRunBaseTopicExitBinding(t *testing.T) {
	const procUid = "proc-reg-1"

	cases := []struct {
		name         string
		timeout      time.Duration
		events       [][3]string // base-topic app name, event type, JSON data
		wantCode     int
		wantResolved bool
	}{
		{
			name:    "matching START binds the pid whose EXIT resolves",
			timeout: 5 * time.Second,
			events: [][3]string{
				{"waitapp", "START", `{"pid":4242,"process_uuid":"proc-reg-1"}`},
				{"waitapp", "EXIT", `{"pid":9999,"exit_code":5}`},
				{"waitapp", "EXIT", `{"pid":4242,"exit_code":7}`},
			},
			wantCode:     7,
			wantResolved: true,
		},
		{
			name:    "a sibling EXIT with an unbound pid never resolves",
			timeout: 300 * time.Millisecond,
			events: [][3]string{
				{"waitapp", "START", `{"pid":4242,"process_uuid":"proc-reg-1"}`},
				{"waitapp", "EXIT", `{"pid":9999,"exit_code":5}`},
			},
		},
		{
			name:    "without a binding START a base EXIT only probes output",
			timeout: 300 * time.Millisecond,
			events: [][3]string{
				{"waitapp", "EXIT", `{"pid":4242,"exit_code":3}`},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, msgCh := newRegisteredRunHarness()
			for _, event := range tc.events {
				pushTopicEvent(t, msgCh, "sub-wait", event[0], event[1], event[2])
			}

			code, err := client.WaitForRun(context.Background(), &AppRun{AppName: "waitapp_1", ProcUid: procUid},
				nil, tc.timeout)
			require.NoError(t, err)
			if !tc.wantResolved {
				assert.Nil(t, code, "an unattributed base EXIT must not resolve the wait")
				return
			}
			require.NotNil(t, code)
			assert.Equal(t, tc.wantCode, *code)
		})
	}
}

func TestSubscribeOptionPath(t *testing.T) {
	opt := SubscribeOption{AppName: "myapp", Events: []string{"START", "STDOUT"}}
	assert.Equal(t, "myapp", opt.AppName)
	assert.Len(t, opt.Events, 2)

	opt2 := SubscribeOption{AppName: "*"}
	assert.Equal(t, "*", opt2.AppName)

	opt3 := SubscribeOption{}
	assert.Empty(t, opt3.AppName)
}

func TestEventRequestsEnableDemuxerBeforeSend(t *testing.T) {
	addRequester := &fakeWaitRequester{}
	addClient := &AppMeshClient{req: addRequester}
	added, err := addClient.RegisterApp(Application{Name: "atomic-app"}, "START", "EXIT")
	require.NoError(t, err)
	require.NotNil(t, added)
	assert.Equal(t, []string{"demuxer", "request"}, addRequester.actions)

	subscribeRequester := &fakeWaitRequester{}
	subscribeClient := &AppMeshClient{req: subscribeRequester}
	_, err = subscribeClient.Subscribe(SubscribeOption{AppName: "waitapp", Events: []string{"START"}}, nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"demuxer", "request"}, subscribeRequester.actions)
}

func TestSubscribeRequiresEventCapableTransport(t *testing.T) {
	client, fake := newFakeClient(http.StatusOK, `{"subscription_id":"sub-1"}`)

	_, err := client.Subscribe(SubscribeOption{AppName: "app1", Events: []string{"START"}}, func(AppEvent) {})
	require.ErrorIs(t, err, ErrSubscriptionNotSupported)

	err = client.Unsubscribe("sub-1")
	require.ErrorIs(t, err, ErrSubscriptionNotSupported)

	_, err = client.RegisterApp(Application{Name: "app1"}, "START")
	require.ErrorIs(t, err, ErrSubscriptionNotSupported)

	err = client.RegisterEventCallback("sub-1", func(AppEvent) {})
	require.ErrorIs(t, err, ErrSubscriptionNotSupported)

	assert.Empty(t, fake.sent, "no request may be sent when the transport cannot deliver events")

	_, err = client.RegisterApp(Application{Name: "app1"})
	require.NoError(t, err)
	assert.Len(t, fake.sent, 1)
}

func TestRegisterEventCallbackValidatesArgs(t *testing.T) {
	client, _ := newWaitHarness()
	require.Error(t, client.RegisterEventCallback("", func(AppEvent) {}))
	require.Error(t, client.RegisterEventCallback("sub-1", nil))
}

func TestRegisterAppCallbackFlushesBufferedEvents(t *testing.T) {
	client, msgCh := newWaitHarness()
	demux := client.req.(subscribableRequester).getDemuxer()

	resp := &Response{
		UUID:        "evt-buffered",
		RequestURI:  EventURI,
		HTTPStatus:  200,
		BodyMsgType: "application/json",
		Body: []byte(`{"subscription_id":"sub-add","event_type":"START","app_name":"atomic-app",` +
			`"timestamp":0,"sequence":1,"data":{"pid":4242}}`),
	}
	demux.dispatchEvent(resp)

	added, err := client.RegisterApp(Application{Name: "atomic-app"}, "START", "EXIT")
	require.NoError(t, err)
	require.Equal(t, "sub-add", added.SubscriptionID)

	received := make(chan AppEvent, 2)
	require.NoError(t, client.RegisterEventCallback(added.SubscriptionID, func(e AppEvent) {
		received <- e
	}))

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
