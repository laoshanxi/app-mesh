package appmesh

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vmihailenco/msgpack/v5"
)

func newWSEchoServer(t *testing.T, connections *int32) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"appmesh-ws"}})
		if err != nil {
			return
		}
		defer conn.Close(websocket.StatusNormalClosure, "")
		atomic.AddInt32(connections, 1)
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
}

func TestFileTransferSucceedsWhileDemuxerActive(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()

	var (
		mu          sync.Mutex
		uploaded    []byte
		seenHeaders []map[string]string
		conns       int32
	)
	uploadDone := make(chan struct{})
	payload := []byte("downloaded-bytes-12345")
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			atomic.AddInt32(&conns, 1)
			go func(conn net.Conn) {
				defer conn.Close()
				for {
					frame := readPipeFrame(conn)
					if frame == nil {
						return
					}
					var req Request
					if err := msgpack.Unmarshal(frame, &req); err != nil {
						return
					}
					mu.Lock()
					seenHeaders = append(seenHeaders, req.Headers)
					mu.Unlock()
					switch {
					case req.HTTPMethod == http.MethodGet && req.RequestURI == restPathFiles:
						resp := &Response{
							UUID:       req.UUID,
							RequestURI: req.RequestURI,
							HTTPStatus: http.StatusOK,
							Headers:    map[string]string{headerRecvFileSocket: "true"},
						}
						buf, err := resp.Serialize()
						if err != nil {
							return
						}
						writePipeFrame(conn, buf)
						writePipeFrame(conn, payload[:10])
						writePipeFrame(conn, payload[10:])
						writePipeFrame(conn, []byte{})
						return
					case req.HTTPMethod == http.MethodPost && req.RequestURI == restPathFiles:
						resp := &Response{
							UUID:       req.UUID,
							RequestURI: req.RequestURI,
							HTTPStatus: http.StatusOK,
							Headers:    map[string]string{headerSendFileSocket: "true"},
						}
						buf, err := resp.Serialize()
						if err != nil {
							return
						}
						writePipeFrame(conn, buf)
						var rec []byte
						for {
							chunk := readPipeFrame(conn)
							if len(chunk) == 0 {
								break
							}
							rec = append(rec, chunk...)
						}
						mu.Lock()
						uploaded = rec
						mu.Unlock()
						close(uploadDone)
						return
					default:
						return
					}
				}
			}(conn)
		}
	}()

	client, err := NewTCPClient(Option{
		AppMeshURI:     ln.Addr().String(),
		PlainTransport: true,
		JWTToken:       "ephemeral-tok",
		ForwardTo:      "10.0.0.2:6062",
	})
	require.NoError(t, err)
	defer client.CloseConnection()

	client.tcpReq.enableDemuxer()
	require.True(t, client.hasActiveDemuxer())

	dir := t.TempDir()
	dst := filepath.Join(dir, "dl.bin")
	require.NoError(t, client.DownloadFileContext(context.Background(), "/remote/file", dst, false))
	got, err := os.ReadFile(dst)
	require.NoError(t, err)
	assert.Equal(t, payload, got)

	src := filepath.Join(dir, "ul.bin")
	upData := []byte("uploaded-bytes-67890")
	require.NoError(t, os.WriteFile(src, upData, 0o644))
	require.NoError(t, client.UploadFileContext(context.Background(), src, "/remote/up", false))
	select {
	case <-uploadDone:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not finish receiving upload")
	}

	mu.Lock()
	assert.Equal(t, upData, uploaded)
	require.Len(t, seenHeaders, 2)
	for _, h := range seenHeaders {
		assert.Equal(t, "Bearer ephemeral-tok", h[headerAuthorization])
		assert.Equal(t, "10.0.0.2:6062", h[headerTargetHost])
	}
	mu.Unlock()

	assert.True(t, client.hasActiveDemuxer(), "demuxer must stay running")
	assert.Equal(t, int32(3), atomic.LoadInt32(&conns), "primary + 2 ephemeral connections")
}

func TestMessageDemuxerSkipsZeroLengthFrames(t *testing.T) {
	logs := make(chan string, 4)
	SetLogger(func(format string, args ...any) { logs <- fmt.Sprintf(format, args...) })
	defer SetLogger(nil)

	msgCh := make(chan []byte, 10)
	defer close(msgCh)
	readFn := func() ([]byte, error) {
		data, ok := <-msgCh
		if !ok {
			return nil, io.EOF
		}
		return data, nil
	}
	demuxer := newMessageDemuxer(readFn)
	demuxer.start()
	defer demuxer.stop()

	received := make(chan AppEvent, 1)
	demuxer.registerEventCallback("sub-zero", func(event AppEvent) {
		if event.EventType != EventTypeDisconnected {
			received <- event
		}
	})

	msgCh <- []byte{}
	pushEvent(t, msgCh, "sub-zero", "START", `{"pid":1}`)

	select {
	case event := <-received:
		assert.Equal(t, "START", event.EventType)
	case <-time.After(2 * time.Second):
		t.Fatal("event after zero-length frame was not delivered")
	}
	select {
	case msg := <-logs:
		t.Fatalf("zero-length frame must not be logged as undecodable, got: %s", msg)
	default:
	}
}

func TestTCPConnectionFramingErrorClosesConnection(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()

	conn := NewTCPConnection()
	conn.muConn.Lock()
	conn.conn = client
	conn.muConn.Unlock()
	require.True(t, conn.Connected())

	go func() {
		var header [8]byte
		binary.BigEndian.PutUint32(header[:4], 0xDEADBEEF)
		binary.BigEndian.PutUint32(header[4:], 4)
		_, _ = server.Write(header[:])
		_, _ = server.Write([]byte("junk"))
	}()

	_, err := conn.ReadMessage()
	require.Error(t, err)
	assert.False(t, conn.Connected(), "framing error must close the connection")

	err = conn.SendMessage(context.Background(), []byte("x"))
	require.Error(t, err, "send on the closed connection must fail fast")
}

func readPipeFrame(r io.Reader) []byte {
	var header [8]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil
	}
	length := binary.BigEndian.Uint32(header[4:])
	if length == 0 {
		return []byte{}
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil
	}
	return body
}

func writePipeFrame(w io.Writer, payload []byte) {
	var header [8]byte
	binary.BigEndian.PutUint32(header[:4], tcpMessageMagic)
	binary.BigEndian.PutUint32(header[4:], uint32(len(payload)))
	_, _ = w.Write(header[:])
	_, _ = w.Write(payload)
}

func TestTCPRequester401RefreshRetry(t *testing.T) {
	client, server := net.Pipe()
	_ = server.SetDeadline(time.Now().Add(10 * time.Second))
	_ = client.SetDeadline(time.Now().Add(10 * time.Second))
	defer server.Close()

	conn := NewTCPConnection()
	conn.muConn.Lock()
	conn.conn = client
	conn.muConn.Unlock()

	req := &TCPRequester{TCPConnection: conn, baseURL: url.URL{Scheme: "https", Host: "pipe.local:6062"}}
	provider := &fakeRefreshProvider{token: "stale-token"}
	req.setTokenProvider(provider)

	var authHeaders []string
	done := make(chan struct{})
	go func() {
		defer close(done)
		statuses := []int{http.StatusUnauthorized, http.StatusOK}
		for i, status := range statuses {
			frame := readPipeFrame(server)
			if frame == nil {
				return
			}
			var sent Request
			if err := msgpack.Unmarshal(frame, &sent); err == nil {
				authHeaders = append(authHeaders, sent.Headers["Authorization"])
			}
			resp := &Response{
				UUID:        sent.UUID,
				RequestURI:  "/appmesh/apps/test",
				HTTPStatus:  status,
				Body:        []byte("{}"),
				Headers:     map[string]string{},
				BodyMsgType: "application/json",
			}
			buf, err := resp.Serialize()
			if err != nil {
				return
			}
			writePipeFrame(server, buf)
			_ = i
		}
	}()

	status, _, _, err := req.Send(http.MethodGet, "/appmesh/apps/test", nil, nil, nil)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, 1, provider.refreshCount, "401 must trigger exactly one refresh")

	require.Len(t, authHeaders, 2)
	assert.Equal(t, "Bearer stale-token", authHeaders[0])
	assert.Equal(t, "Bearer fresh-token", authHeaders[1], "the replay must carry the refreshed bearer")
}

// Regression: enableDemuxer while a legacy direct read is between send and recv.
// The demuxer reader must let the legacy read drain instead of consuming its
// response frame (an unregistered UUID would be dropped, hanging the caller).
func TestEnableDemuxerWaitsForInFlightLegacyRead(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()

	conn := NewTCPConnection()
	conn.muConn.Lock()
	conn.conn = client
	conn.muConn.Unlock()
	req := &TCPRequester{TCPConnection: conn, baseURL: url.URL{Scheme: "https", Host: "pipe.local:6062"}}
	defer req.Close()

	// The server reads the request header, then pauses before the body: the
	// legacy send stays blocked and its read has not taken the socket yet, so
	// the upgrade runs in exactly the window the reader must not win.
	releaseBody := make(chan struct{})
	sawHeader := make(chan struct{})
	serverErr := make(chan error, 1)
	serveOne := func(body []byte, seq string) error {
		var sent Request
		if err := msgpack.Unmarshal(body, &sent); err != nil {
			return err
		}
		resp := &Response{UUID: sent.UUID, RequestURI: sent.RequestURI, HTTPStatus: http.StatusOK,
			Body: []byte(seq), Headers: map[string]string{}, BodyMsgType: "application/json"}
		buf, err := resp.Serialize()
		if err != nil {
			return err
		}
		writePipeFrame(server, buf)
		return nil
	}
	go func() {
		var header [8]byte
		if _, err := io.ReadFull(server, header[:]); err != nil {
			serverErr <- err
			return
		}
		reqBody := make([]byte, binary.BigEndian.Uint32(header[4:]))
		close(sawHeader)
		<-releaseBody
		if _, err := io.ReadFull(server, reqBody); err != nil {
			serverErr <- err
			return
		}
		if err := serveOne(reqBody, `{"seq":1}`); err != nil {
			serverErr <- err
			return
		}
		frame := readPipeFrame(server)
		if frame == nil {
			serverErr <- fmt.Errorf("server: connection closed before the second request")
			return
		}
		if err := serveOne(frame, `{"seq":2}`); err != nil {
			serverErr <- err
			return
		}
		serverErr <- nil
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	type sendResult struct {
		status int
		body   []byte
		err    error
	}
	legacyRes := make(chan sendResult, 1)
	go func() {
		status, body, _, err := req.SendContext(ctx, http.MethodGet, "/appmesh/apps/legacy", nil, nil, nil)
		legacyRes <- sendResult{status, body, err}
	}()

	select {
	case <-sawHeader:
	case err := <-serverErr:
		t.Fatalf("server failed before the legacy request was sent: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("legacy request never reached the server")
	}

	req.enableDemuxer()
	require.True(t, req.getDemuxer().isRunning())
	close(releaseBody)

	var legacy sendResult
	select {
	case legacy = <-legacyRes:
	case <-time.After(5 * time.Second):
		t.Fatal("legacy request hung: the demuxer reader consumed its response frame")
	}
	require.NoError(t, legacy.err, "the legacy read in flight during enableDemuxer must still get its response")
	assert.Equal(t, http.StatusOK, legacy.status)
	assert.Equal(t, `{"seq":1}`, string(legacy.body), "the legacy read must get its own response")

	status, body, _, err := req.SendContext(ctx, http.MethodGet, "/appmesh/apps/demux", nil, nil, nil)
	require.NoError(t, err, "requests after the upgrade must work through the demuxer")
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, `{"seq":2}`, string(body))

	if err := <-serverErr; err != nil {
		t.Fatalf("server failed: %v", err)
	}
}

func TestWSSRequesterKeepsLiveSessionOnTokenRotation(t *testing.T) {
	var connections int32
	srv := newWSEchoServer(t, &connections)
	defer srv.Close()

	u, err := url.Parse("http://" + srv.Listener.Addr().String())
	require.NoError(t, err)

	wssReq := &WSSRequester{WSSConnection: NewWSSConnection(), baseURL: *u}
	defer wssReq.Close()
	provider := &fakeRefreshProvider{token: "token-a"}
	wssReq.setTokenProvider(provider)

	status, _, _, err := wssReq.Send(http.MethodGet, "/appmesh/apps/test", nil, nil, nil)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, int32(1), atomic.LoadInt32(&connections))

	provider.mu.Lock()
	provider.token = "token-b"
	provider.mu.Unlock()

	status, _, _, err = wssReq.Send(http.MethodGet, "/appmesh/apps/test", nil, nil, nil)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, int32(1), atomic.LoadInt32(&connections), "token rotation must not re-dial a live session")
	assert.Equal(t, 0, provider.refreshCount)
}

// Framed-transport variant of the signed-401 gate: the WWW-Authenticate challenge
// travels in the Response headers map, and only an invalid_token challenge may
// spend the single-use refresh token.
func TestTCPRequesterSigned401RefreshGate(t *testing.T) {
	newSignedFramedPair := func(t *testing.T) (*TCPRequester, net.Conn, *fakeRefreshProvider) {
		t.Helper()
		client, server := net.Pipe()
		_ = server.SetDeadline(time.Now().Add(10 * time.Second))
		_ = client.SetDeadline(time.Now().Add(10 * time.Second))

		conn := NewTCPConnection()
		conn.muConn.Lock()
		conn.conn = client
		conn.muConn.Unlock()

		req := &TCPRequester{TCPConnection: conn, baseURL: url.URL{Scheme: "https", Host: "pipe.local:6062"}}
		signer, err := newRequestSigner("key-1", "secret-1")
		require.NoError(t, err)
		req.setRequestSigner(signer)
		provider := &fakeRefreshProvider{token: "stale-token"}
		req.setTokenProvider(provider)
		return req, server, provider
	}

	serveFrames := func(t *testing.T, server net.Conn, responses []*Response, authHeaders *[]string) {
		t.Helper()
		done := make(chan struct{})
		go func() {
			defer close(done)
			for _, want := range responses {
				frame := readPipeFrame(server)
				if frame == nil {
					return
				}
				var sent Request
				if err := msgpack.Unmarshal(frame, &sent); err == nil {
					*authHeaders = append(*authHeaders, sent.Headers["Authorization"])
				}
				want.UUID = sent.UUID
				buf, err := want.Serialize()
				if err != nil {
					return
				}
				writePipeFrame(server, buf)
			}
		}()
		t.Cleanup(func() { <-done })
	}

	t.Run("invalid_token challenge refreshes once and replays", func(t *testing.T) {
		req, server, provider := newSignedFramedPair(t)
		defer server.Close()

		var authHeaders []string
		responses := []*Response{
			{RequestURI: "/appmesh/apps/test", HTTPStatus: http.StatusUnauthorized, Body: []byte("{}"),
				Headers:     map[string]string{"WWW-Authenticate": `Bearer error="invalid_token"`},
				BodyMsgType: "application/json"},
			{RequestURI: "/appmesh/apps/test", HTTPStatus: http.StatusOK, Body: []byte("{}"),
				Headers: map[string]string{}, BodyMsgType: "application/json"},
		}
		serveFrames(t, server, responses, &authHeaders)

		status, _, _, err := req.Send(http.MethodGet, "/appmesh/apps/test", nil, nil, nil)
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, status)
		assert.Equal(t, 1, provider.refreshCount, "the challenge must allow exactly one refresh")

		require.Len(t, authHeaders, 2)
		assert.Equal(t, "Bearer stale-token", authHeaders[0])
		assert.Equal(t, "Bearer fresh-token", authHeaders[1], "the replay must carry the refreshed bearer")
	})

	t.Run("missing challenge keeps the refresh token unspent", func(t *testing.T) {
		req, server, provider := newSignedFramedPair(t)
		defer server.Close()

		var authHeaders []string
		responses := []*Response{
			{RequestURI: "/appmesh/apps/test", HTTPStatus: http.StatusUnauthorized, Body: []byte("{}"),
				Headers: map[string]string{}, BodyMsgType: "application/json"},
		}
		serveFrames(t, server, responses, &authHeaders)

		status, _, _, err := req.Send(http.MethodGet, "/appmesh/apps/test", nil, nil, nil)
		require.NoError(t, err)
		assert.Equal(t, http.StatusUnauthorized, status, "a bare 401 on a signed request must surface as-is")
		assert.Equal(t, 0, provider.refreshCount, "a bare 401 on a signed request must not trigger a refresh")
		assert.Len(t, authHeaders, 1, "without a challenge the request must not be replayed")
	})
}
