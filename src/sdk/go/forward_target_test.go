package appmesh

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/coder/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vmihailenco/msgpack/v5"
)

// isWSUpgrade mirrors gorilla's IsWebSocketUpgrade for the test stand-ins.
func isWSUpgrade(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
}

// Option.ForwardTo must reach every transport, not only HTTP: NewTCPClient and
// NewWSSClient hand a prebuilt requester to the shared constructor, and dropping
// the option there made workflow jobs with node_label run on the local node while
// the run record named the remote one.
func TestConstructorKeepsForwardToForEveryTransport(t *testing.T) {
	base := url.URL{Scheme: "https", Host: "gateway.local:6062"}
	requesters := map[string]Requester{
		"tcp":  &TCPRequester{TCPConnection: NewTCPConnection(), baseURL: base},
		"wss":  &WSSRequester{WSSConnection: NewWSSConnection(), baseURL: base},
		"http": nil,
	}
	for name, r := range requesters {
		c, err := newHTTPClientWithRequester(Option{ForwardTo: "appmesh_slave1", InsecureSkipVerify: true}, r)
		require.NoError(t, err, name)
		assert.Equal(t, "appmesh_slave1", c.getForwardTo(), "%s requester must carry Option.ForwardTo", name)
	}
}

// A WSS upload is two hops (control + data request), a download goes straight to its
// data request; every request still sent must carry the forwarding target.
func TestWSSFileDataChannelCarriesForwardTarget(t *testing.T) {
	var mu sync.Mutex
	controlTargets := map[string]string{} // framed control request URI -> X-Target-Host
	controlCount := 0                     // framed control requests received
	dataTargets := map[string]string{}    // "METHOD path" -> X-Target-Host
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isWSUpgrade(r) {
			mu.Lock()
			dataTargets[r.Method+" "+r.URL.Path] = r.Header.Get(headerTargetHost)
			mu.Unlock()
			_, _ = w.Write([]byte("file-bytes"))
			return
		}
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"appmesh-ws"}})
		if err != nil {
			return
		}
		defer conn.Close(websocket.StatusNormalClosure, "")
		for {
			mt, data, err := conn.Read(r.Context())
			if err != nil {
				return
			}
			if mt != websocket.MessageBinary {
				continue
			}
			var sent Request
			resp := &Response{RequestURI: "/reply", HTTPStatus: http.StatusOK, Body: []byte("{}"),
				Headers: map[string]string{}}
			if err := msgpack.Unmarshal(data, &sent); err == nil {
				resp.UUID = sent.UUID
				mu.Lock()
				controlCount++
				controlTargets[sent.RequestURI] = sent.Headers[headerTargetHost]
				mu.Unlock()
			}
			buf, err := resp.Serialize()
			if err != nil {
				return
			}
			if err := conn.Write(r.Context(), websocket.MessageBinary, buf); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	u, err := url.Parse("ws://" + srv.Listener.Addr().String())
	require.NoError(t, err)
	wssReq := &WSSRequester{WSSConnection: NewWSSConnection(), baseURL: *u}
	defer wssReq.Close()
	c := &AppMeshClientWSS{AppMeshClient: &AppMeshClient{req: wssReq}, wssReq: wssReq}
	c.SetToken("token")
	c.updateForwardTo("appmesh_slave1")

	dir := t.TempDir()
	local := filepath.Join(dir, "got.txt")
	require.NoError(t, c.DownloadFile("/tmp/remote.txt", local, false))
	got, err := os.ReadFile(local)
	require.NoError(t, err)
	assert.Equal(t, "file-bytes", string(got))

	src := filepath.Join(dir, "put.txt")
	require.NoError(t, os.WriteFile(src, []byte("payload"), 0o600))
	require.NoError(t, c.UploadFile(src, "/tmp/remote-put.txt", false))

	want := "appmesh_slave1" // sent as given: the server resolves its own service port
	mu.Lock()
	defer mu.Unlock()
	// Download no longer sends a control request; it must not fall back to a
	// non-forwarded hop. Both control requests share the one canonical file
	// route ("/appmesh/files"); the HTTP method selects the arm.
	assert.Equal(t, 1, controlCount, "only the upload sends a control request")
	assert.Equal(t, want, controlTargets[restPathFiles], "upload control request")
	// The /ws data requests share one path too, so the arm is the method.
	assert.Equal(t, want, dataTargets[http.MethodGet+" /appmesh/files/ws"], "download data request")
	assert.Equal(t, want, dataTargets[http.MethodPost+" /appmesh/files/ws"], "upload data request")
}
