package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vmihailenco/msgpack/v5"

	"github.com/laoshanxi/app-mesh/src/agent/pkg/config"
	appmesh "github.com/laoshanxi/app-mesh/src/sdk/go"
)

// Framed-protocol daemon stand-in mirroring the daemon's length-prefixed
// msgpack channel, with fault knobs for the stale-connection and file-transfer
// behaviors the REST fixes must survive.

const testFrameMagic = uint32(0x07C707F8)

type framedRequest struct {
	req  appmesh.Request
	conn net.Conn
}

// framedDaemonConfig controls how the fake daemon answers.
type framedDaemonConfig struct {
	// failFirstRequest closes the first accepted connection right after
	// reading its first request, without replying (idle-close signature).
	failFirstRequest bool
	// failFirstWait delays that close, so the client's send has completed and
	// it is already waiting for the reply (a post-send failure).
	failFirstWait time.Duration
	// uploadFailAfterBytes closes the connection mid-upload once this many
	// body bytes arrived (0 = serve the whole transfer).
	uploadFailAfterBytes int
	uploadAckStatus      int
	uploadAckBody        string
	uploadNoAck          bool
	uploadHoldAfterEOF   time.Duration
	principalBody        string
	// downloadReplyStatus/Body, when set, replace the generic OK answer for
	// /appmesh/files downloads (e.g. the daemon's uniform 404 for a missing or
	// non-regular target) without arming any socket transfer.
	downloadReplyStatus int
	downloadReplyBody   string
}

type framedDaemon struct {
	t        *testing.T
	cfg      framedDaemonConfig
	addr     net.Addr
	mu       sync.Mutex
	requests []framedRequest
	uploaded int
	conns    int
}

func newFramedDaemon(t *testing.T, cfg framedDaemonConfig) *framedDaemon {
	t.Helper()
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	address := probe.Addr().String()
	probe.Close()

	certServer := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(certServer.Close)
	ln, err := tls.Listen("tcp", address, certServer.TLS)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	d := &framedDaemon{t: t, cfg: cfg, addr: ln.Addr()}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			d.mu.Lock()
			d.conns++
			fail := d.cfg.failFirstRequest && d.conns == 1
			d.mu.Unlock()
			go d.serve(conn, fail)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return d
}

func (d *framedDaemon) serve(conn net.Conn, failFirst bool) {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	for {
		payload, err := readTestFrame(reader)
		if err != nil {
			return
		}
		var req appmesh.Request
		if err := msgpack.Unmarshal(payload, &req); err != nil {
			return
		}
		d.mu.Lock()
		d.requests = append(d.requests, framedRequest{req: req, conn: conn})
		if _, isUpload := req.Headers[HTTPHeaderKeyXSendFileSocket]; isUpload {
			d.mu.Unlock()
			d.serveUpload(conn, req)
			return
		}
		d.mu.Unlock()

		if failFirst {
			// Idle-close signature: connection dies before any answer.
			time.Sleep(d.cfg.failFirstWait)
			return
		}
		if req.RequestURI == RestPathDownload && d.cfg.downloadReplyStatus != 0 {
			resp := appmesh.Response{
				UUID:        req.UUID,
				RequestURI:  req.RequestURI,
				HTTPStatus:  d.cfg.downloadReplyStatus,
				BodyMsgType: "application/json",
				Body:        []byte(d.cfg.downloadReplyBody),
				Headers:     map[string]string{},
			}
			if data, err := resp.Serialize(); err == nil {
				_ = writeTestFrame(conn, data)
			}
			continue
		}
		body := []byte(`{"status":"ok"}`)
		if req.RequestURI == "/appmesh/principals/self" && d.cfg.principalBody != "" {
			body = []byte(d.cfg.principalBody)
		}
		resp := appmesh.Response{
			UUID:        req.UUID,
			RequestURI:  req.RequestURI,
			HTTPStatus:  http.StatusOK,
			BodyMsgType: "application/json",
			Body:        body,
			Headers:     map[string]string{},
		}
		data, err := resp.Serialize()
		if err != nil {
			return
		}
		if err := writeTestFrame(conn, data); err != nil {
			return
		}
	}
}

func (d *framedDaemon) serveUpload(conn net.Conn, req appmesh.Request) {
	// Arm the transfer like the daemon's precheck reply.
	resp := appmesh.Response{
		UUID:        req.UUID,
		RequestURI:  req.RequestURI,
		HTTPStatus:  http.StatusOK,
		BodyMsgType: "application/json",
		Body:        []byte(`{"status":"armed"}`),
		Headers:     map[string]string{HTTPHeaderKeyXSendFileSocket: req.Headers[HTTPHeaderKeyXSendFileSocket]},
	}
	data, err := resp.Serialize()
	if err != nil {
		return
	}
	if err := writeTestFrame(conn, data); err != nil {
		return
	}

	reader := bufio.NewReader(conn)
	total := 0
	for {
		payload, err := readTestFrame(reader)
		if err != nil {
			return // peer hangup: transfer incomplete
		}
		if len(payload) == 0 {
			d.mu.Lock()
			d.uploaded = total
			d.mu.Unlock()
			if d.cfg.uploadHoldAfterEOF > 0 {
				time.Sleep(d.cfg.uploadHoldAfterEOF)
			}
			if req.Headers[HTTPHeaderKeyXFileUploadAck] == "true" && !d.cfg.uploadNoAck {
				ackStatus := d.cfg.uploadAckStatus
				if ackStatus == 0 {
					ackStatus = http.StatusOK
				}
				ackBody := d.cfg.uploadAckBody
				if ackBody == "" {
					ackBody = `{"message":"ok"}`
				}
				ack := appmesh.Response{
					UUID:        req.UUID,
					RequestURI:  req.RequestURI,
					HTTPStatus:  ackStatus,
					BodyMsgType: "application/json",
					Body:        []byte(ackBody),
					Headers:     map[string]string{},
				}
				if ackData, err := ack.Serialize(); err == nil {
					_ = writeTestFrame(conn, ackData)
				}
			}
			return // EOF marker: complete
		}
		total += len(payload)
		if d.cfg.uploadFailAfterBytes > 0 && total >= d.cfg.uploadFailAfterBytes {
			return // daemon dies mid-transfer, dropping the connection
		}
	}
}

func (d *framedDaemon) uploadBytes() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.uploaded
}

func (d *framedDaemon) requestCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.requests)
}

func (d *framedDaemon) requestMethod(index int) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if index < 0 || index >= len(d.requests) {
		return ""
	}
	return d.requests[index].req.HTTPMethod
}

func (d *framedDaemon) requestUUID(index int) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if index < 0 || index >= len(d.requests) {
		return ""
	}
	return d.requests[index].req.UUID
}

func readTestFrame(reader *bufio.Reader) ([]byte, error) {
	var header [8]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, err
	}
	if binary.BigEndian.Uint32(header[:4]) != testFrameMagic {
		return nil, fmt.Errorf("bad magic")
	}
	body := make([]byte, binary.BigEndian.Uint32(header[4:]))
	if len(body) == 0 {
		return []byte{}, nil
	}
	if _, err := io.ReadFull(reader, body); err != nil {
		return nil, err
	}
	return body, nil
}

func writeTestFrame(conn net.Conn, payload []byte) error {
	var header [8]byte
	binary.BigEndian.PutUint32(header[:4], testFrameMagic)
	binary.BigEndian.PutUint32(header[4:], uint32(len(payload)))
	if _, err := conn.Write(header[:]); err != nil {
		return err
	}
	if len(payload) == 0 {
		return nil
	}
	_, err := conn.Write(payload)
	return err
}

// mountLocalDaemon points the agent's local-daemon globals and staging
// directory at test-local locations.
func mountLocalDaemon(t *testing.T, d *framedDaemon) {
	t.Helper()
	resetConnectionState(t)
	localTCPAddr = d.addr
	localWSSAddr = strings.TrimPrefix(d.addr.String(), "tcp://")
	savedTemp := tempDirBase
	tempDirBase = t.TempDir()
	t.Cleanup(func() { tempDirBase = savedTemp })
}

func newAgentRequest(t *testing.T, method, target string, body io.ReadCloser, headers map[string]string) *http.Request {
	t.Helper()
	req := httptest.NewRequest(method, target, body)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return req
}

// TestHandleAppMeshRequestRetriesStalePooledLocalConnection pins that the
// first request on a daemon-idle-closed pooled connection transparently
// re-dials instead of answering 502.
func TestHandleAppMeshRequestRetriesStalePooledLocalConnection(t *testing.T) {
	d := newFramedDaemon(t, framedDaemonConfig{failFirstRequest: true})
	mountLocalDaemon(t, d)

	// Pool the connection the daemon will kill before any request is served.
	if _, err := getLocalConnection(); err != nil {
		t.Fatalf("eager connect: %v", err)
	}

	recorder := httptest.NewRecorder()
	HandleAppMeshRequest(recorder, newAgentRequest(t, http.MethodGet, "https://agent/appmesh/config", nil, nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("first request after stale close: got %d (%s), want 200", recorder.Code, recorder.Body.String())
	}
	if n := d.requestCount(); n != 2 {
		t.Fatalf("daemon saw %d requests, want the original plus one retry", n)
	}
	if first, retry := d.requestUUID(0), d.requestUUID(1); first == retry {
		t.Fatalf("retry reused the lost attempt's UUID %q", first)
	}

	// The replacement connection keeps serving subsequent requests.
	recorder = httptest.NewRecorder()
	HandleAppMeshRequest(recorder, newAgentRequest(t, http.MethodGet, "https://agent/appmesh/config", nil, nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("follow-up request: got %d, want 200", recorder.Code)
	}
}

// TestStaleLocalConnectionDoesNotReplayNonIdempotent pins the retry rule: a
// request the daemon may already have executed (it received the POST and only
// the reply was lost) is never replayed; the agent answers 502 instead.
func TestStaleLocalConnectionDoesNotReplayNonIdempotent(t *testing.T) {
	d := newFramedDaemon(t, framedDaemonConfig{failFirstRequest: true, failFirstWait: 200 * time.Millisecond})
	mountLocalDaemon(t, d)

	// Pool the connection the daemon will kill before any request is served.
	if _, err := getLocalConnection(); err != nil {
		t.Fatalf("eager connect: %v", err)
	}

	body := io.NopCloser(strings.NewReader(`{"name":"demo"}`))
	recorder := httptest.NewRecorder()
	HandleAppMeshRequest(recorder,
		newAgentRequest(t, http.MethodPost, "https://agent/appmesh/apps/demo", body, nil))
	if recorder.Code != http.StatusBadGateway {
		t.Fatalf("lost POST reply answered %d (%s), want 502", recorder.Code, recorder.Body.String())
	}
	if n := d.requestCount(); n != 1 {
		t.Fatalf("daemon saw %d POST attempts, want exactly 1", n)
	}
	if got := d.requestMethod(0); got != http.MethodPost {
		t.Fatalf("daemon saw method %q, want POST", got)
	}
}

// TestClientCancellationDoesNotEvictPooledLocalConnection pins that a client
// abort fails only its own request: evicting the shared pooled connection would
// close every other in-flight request on it.
func TestClientCancellationDoesNotEvictPooledLocalConnection(t *testing.T) {
	d := newFramedDaemon(t, framedDaemonConfig{})
	mountLocalDaemon(t, d)

	conn, err := getLocalConnection()
	if err != nil {
		t.Fatalf("eager connect: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := newAgentRequest(t, http.MethodGet, "https://agent/appmesh/config", nil, nil).WithContext(ctx)
	recorder := httptest.NewRecorder()
	HandleAppMeshRequest(recorder, req)

	if recorder.Code != http.StatusBadGateway {
		t.Fatalf("canceled request answered %d (%s), want 502", recorder.Code, recorder.Body.String())
	}
	if n := d.requestCount(); n != 0 {
		t.Fatalf("daemon received %d requests for a canceled client request", n)
	}
	if pooled, ok := remoteConnections.Load(conn.key); !ok || pooled != conn {
		t.Fatal("client cancellation evicted the pooled connection")
	}
	select {
	case <-conn.closed:
		t.Fatal("client cancellation closed the pooled connection")
	default:
	}
}

// TestRefreshLocalConnectionDoesNotEvictReplacement pins the CAS guard: a
// stale failure must never close the connection a concurrent retry replaced.
func TestRefreshLocalConnectionDoesNotEvictReplacement(t *testing.T) {
	resetConnectionState(t)

	key := "tcp://127.0.0.1:6062"
	stale := &Connection{key: key, messageConnection: appmesh.NewTCPConnection(),
		pending: make(map[string]chan *Response), closed: make(chan struct{})}
	replacement := &Connection{key: key, messageConnection: appmesh.NewTCPConnection(),
		pending: make(map[string]chan *Response), closed: make(chan struct{})}

	remoteConnections.Store(key, stale)
	refreshLocalConnection(stale)
	if _, ok := remoteConnections.Load(key); ok {
		t.Fatalf("stale connection not evicted")
	}
	select {
	case <-stale.closed:
	default:
		t.Fatalf("stale connection not closed")
	}

	remoteConnections.Store(key, replacement)
	refreshLocalConnection(stale) // stale already replaced: must be a no-op
	if pooled, ok := remoteConnections.Load(key); !ok || pooled != replacement {
		t.Fatalf("replacement evicted by a stale failure")
	}
	select {
	case <-replacement.closed:
		t.Fatalf("replacement closed by a stale failure")
	default:
	}
}

// TestForwardPrecheckRetriesStalePooledLocalConnection pins that the bearer
// precheck of a forwarded request survives a daemon-idle-closed pooled
// connection (it answered 503 before the retry existed).
func TestForwardPrecheckRetriesStalePooledLocalConnection(t *testing.T) {
	d := newFramedDaemon(t, framedDaemonConfig{failFirstRequest: true})
	mountLocalDaemon(t, d)

	if _, err := getLocalConnection(); err != nil {
		t.Fatalf("eager connect: %v", err)
	}

	req := newAgentRequest(t, http.MethodGet, "https://agent/appmesh/principals/self", nil,
		map[string]string{HTTPHeaderKeyXTargetHost: "http://127.0.0.1:1", HTTPHeaderKeyAuthorization: "Bearer test-token"})
	recorder := httptest.NewRecorder()
	HandleAppMeshRequest(recorder, req)

	// The fake daemon answers the retried precheck without the host-forward
	// permission, so the capability gate (not a transport failure) responds.
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("forwarded precheck after stale close: got %d (%s), want 403", recorder.Code, recorder.Body.String())
	}
}

// TestUploadTransferFailureFailsLoud pins that a daemon transfer lost
// mid-upload answers 502 instead of committing the staged 200.
func TestUploadTransferFailureFailsLoud(t *testing.T) {
	d := newFramedDaemon(t, framedDaemonConfig{uploadFailAfterBytes: 64 * 1024})
	mountLocalDaemon(t, d)

	body := strings.Repeat("a", 512*1024)
	req := newAgentRequest(t, http.MethodPost, "https://agent"+RestPathUpload, io.NopCloser(strings.NewReader(body)),
		map[string]string{HTTPHeaderKeyFilePath: "/opt/appmesh/work/share/fixa-upload.bin"})
	recorder := httptest.NewRecorder()
	HandleAppMeshRequest(recorder, req)

	if recorder.Code != http.StatusBadGateway {
		t.Fatalf("dropped transfer answered %d (%s), want 502", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), "failed to store the file") {
		t.Fatalf("502 body %q does not carry the transfer failure reason", recorder.Body.String())
	}
	if got := d.uploadBytes(); got != 0 {
		t.Fatalf("daemon committed %d bytes for a dropped transfer", got)
	}
}

// TestUploadTransferSuccessKeeps200 pins the working small-upload path stays
// byte-complete with a 200 answer.
func TestUploadTransferSuccessKeeps200(t *testing.T) {
	d := newFramedDaemon(t, framedDaemonConfig{})
	mountLocalDaemon(t, d)

	body := strings.Repeat("a", 512*1024)
	req := newAgentRequest(t, http.MethodPost, "https://agent"+RestPathUpload, io.NopCloser(strings.NewReader(body)),
		map[string]string{HTTPHeaderKeyFilePath: "/opt/appmesh/work/share/fixa-upload-ok.bin"})
	recorder := httptest.NewRecorder()
	HandleAppMeshRequest(recorder, req)

	if recorder.Code != http.StatusOK {
		t.Fatalf("complete transfer answered %d (%s), want 200", recorder.Code, recorder.Body.String())
	}
	if got := d.uploadBytes(); got != len(body) {
		t.Fatalf("daemon stored %d bytes, want %d", got, len(body))
	}
}

// TestRelayStreamRequestStreamsIncrementally pins that SSE answers pass
// through the agent chunk by chunk, not buffered until completion.
func TestRelayStreamRequestStreamsIncrementally(t *testing.T) {
	resetConnectionState(t)

	engine := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher := w.(http.Flusher)
		_, _ = w.Write([]byte("event: partial\n\n"))
		flusher.Flush()
		time.Sleep(300 * time.Millisecond)
		_, _ = w.Write([]byte("event: final\n\n"))
	}))
	t.Cleanup(engine.Close)

	savedWSS := localWSSAddr
	savedVerify := config.ConfigData.REST.SSL.VerifyServer
	localWSSAddr = strings.TrimPrefix(engine.URL, "https://")
	config.ConfigData.REST.SSL.VerifyServer = false
	t.Cleanup(func() { localWSSAddr, config.ConfigData.REST.SSL.VerifyServer = savedWSS, savedVerify })

	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		relayStreamRequest(w, r)
	}))
	t.Cleanup(relay.Close)

	start := time.Now()
	resp, err := http.Post(relay.URL, "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatalf("relay request: %v", err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("stream content type %q", ct)
	}

	firstEvent := make(chan struct{})
	go func() {
		buf := make([]byte, 64)
		for {
			n, err := resp.Body.Read(buf)
			if n > 0 && strings.Contains(string(buf[:n]), "partial") {
				close(firstEvent)
				return
			}
			if err != nil {
				close(firstEvent)
				return
			}
		}
	}()
	select {
	case <-firstEvent:
		if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
			t.Fatalf("first chunk arrived after %v: stream is buffered, not incremental", elapsed)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("stream never delivered the first chunk")
	}
	rest, err := io.ReadAll(resp.Body)
	if err != nil || !strings.Contains(string(rest), "final") {
		t.Fatalf("stream truncated: %v %q", err, string(rest))
	}
}

// TestFlushCopiedForwardedBodyStillWorks pins plain (non-streaming) forwarded
// bodies stay intact with the flushing writer in place.
func TestFlushCopiedForwardedBodyStillWorks(t *testing.T) {
	payload := strings.Repeat("x", 128*1024)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(payload))
	}))
	t.Cleanup(upstream.Close)

	target, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatalf("parse upstream: %v", err)
	}
	savedVerify := config.ConfigData.REST.SSL.VerifyServer
	config.ConfigData.REST.SSL.VerifyServer = false
	t.Cleanup(func() { config.ConfigData.REST.SSL.VerifyServer = savedVerify })

	recorder := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "https://agent/appmesh/logo.svg", nil)
	forwardWithClient(recorder, req, target, upstream.Client())
	if recorder.Code != http.StatusOK || recorder.Body.String() != payload {
		t.Fatalf("forwarded body broken: code=%d len=%d", recorder.Code, recorder.Body.Len())
	}
}

// newClientCertificate writes a self-signed client certificate/key pair for
// mutual-TLS tests and returns their paths.
func newClientCertificate(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "agent-test-client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create client certificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal client key: %v", err)
	}

	dir := t.TempDir()
	certPath := filepath.Join(dir, "client.pem")
	keyPath := filepath.Join(dir, "client-key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write client certificate: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write client key: %v", err)
	}
	return certPath, keyPath
}

// TestRelayStreamRequestPresentsClientCertificate pins the SSE relay's mutual
// TLS: with REST.SSL.VerifyClient the daemon's REST listener requires a client
// certificate, which the shared delegate client never presents.
func TestRelayStreamRequestPresentsClientCertificate(t *testing.T) {
	resetConnectionState(t)

	engine := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("event: relayed\n\n"))
	}))
	engine.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	engine.StartTLS()
	t.Cleanup(engine.Close)

	certPath, keyPath := newClientCertificate(t)
	ssl := &config.ConfigData.REST.SSL
	savedEnabled := ssl.SSLEnabled
	savedCert, savedKey := ssl.SSLClientCertificateFile, ssl.SSLClientCertificateKeyFile
	savedWSS := localWSSAddr
	enabled := true
	ssl.SSLEnabled = &enabled
	ssl.SSLClientCertificateFile, ssl.SSLClientCertificateKeyFile = certPath, keyPath
	localWSSAddr = strings.TrimPrefix(engine.URL, "https://")
	t.Cleanup(func() {
		ssl.SSLEnabled = savedEnabled
		ssl.SSLClientCertificateFile, ssl.SSLClientCertificateKeyFile = savedCert, savedKey
		localWSSAddr = savedWSS
	})

	recorder := httptest.NewRecorder()
	relayStreamRequest(recorder,
		httptest.NewRequest(http.MethodGet, "https://agent/appmesh/apps/demo/output/stream", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("relay with a client certificate: got %d (%s), want 200", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), "relayed") {
		t.Fatalf("relay body %q does not carry the streamed event", recorder.Body.String())
	}
}

// TestNewStreamRelayClientPlainTransportSkipsCertificateMaterial pins that a
// plaintext deployment, whose install carries no certificate files, still
// builds its relay client.
func TestNewStreamRelayClientPlainTransportSkipsCertificateMaterial(t *testing.T) {
	ssl := &config.ConfigData.REST.SSL
	savedEnabled := ssl.SSLEnabled
	savedCert, savedKey := ssl.SSLClientCertificateFile, ssl.SSLClientCertificateKeyFile
	disabled := false
	ssl.SSLEnabled = &disabled
	ssl.SSLClientCertificateFile = filepath.Join(t.TempDir(), "missing.pem")
	ssl.SSLClientCertificateKeyFile = filepath.Join(t.TempDir(), "missing-key.pem")
	t.Cleanup(func() {
		ssl.SSLEnabled = savedEnabled
		ssl.SSLClientCertificateFile, ssl.SSLClientCertificateKeyFile = savedCert, savedKey
	})

	client, err := newStreamRelayClient()
	if err != nil {
		t.Fatalf("plaintext relay client: %v", err)
	}
	client.CloseIdleConnections()
}

func TestUploadAckConflictReturns409(t *testing.T) {
	const conflictBody = `{"message":"file already exists"}`
	d := newFramedDaemon(t, framedDaemonConfig{
		uploadAckStatus: http.StatusConflict,
		uploadAckBody:   conflictBody,
	})
	mountLocalDaemon(t, d)

	body := strings.Repeat("b", 64*1024)
	req := newAgentRequest(t, http.MethodPost, "https://agent"+RestPathUpload, io.NopCloser(strings.NewReader(body)),
		map[string]string{HTTPHeaderKeyFilePath: "/opt/appmesh/work/share/conflict.bin"})
	recorder := httptest.NewRecorder()
	HandleAppMeshRequest(recorder, req)

	if recorder.Code != http.StatusConflict {
		t.Fatalf("conflict upload answered %d (%s), want 409", recorder.Code, recorder.Body.String())
	}
	if ct := recorder.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	if recorder.Body.String() != conflictBody {
		t.Fatalf("body = %q, want %q", recorder.Body.String(), conflictBody)
	}
}

func TestUploadAckTimeoutReturns502(t *testing.T) {
	saved := uploadAckTimeout
	uploadAckTimeout = 100 * time.Millisecond
	t.Cleanup(func() { uploadAckTimeout = saved })

	d := newFramedDaemon(t, framedDaemonConfig{
		uploadNoAck:        true,
		uploadHoldAfterEOF: 500 * time.Millisecond,
	})
	mountLocalDaemon(t, d)

	req := newAgentRequest(t, http.MethodPost, "https://agent"+RestPathUpload, io.NopCloser(strings.NewReader("payload")),
		map[string]string{HTTPHeaderKeyFilePath: "/opt/appmesh/work/share/timeout.bin"})
	recorder := httptest.NewRecorder()
	HandleAppMeshRequest(recorder, req)

	if recorder.Code != http.StatusBadGateway {
		t.Fatalf("timed-out upload ACK answered %d (%s), want 502", recorder.Code, recorder.Body.String())
	}
}

func TestForwardForbiddenReturnsJSON(t *testing.T) {
	d := newFramedDaemon(t, framedDaemonConfig{principalBody: `{"permissions":["app-view"]}`})
	mountLocalDaemon(t, d)

	req := newAgentRequest(t, http.MethodGet, "https://agent/appmesh/config", nil,
		map[string]string{HTTPHeaderKeyXTargetHost: "https://peer.example:6060", HTTPHeaderKeyAuthorization: "Bearer tok"})
	recorder := httptest.NewRecorder()
	HandleAppMeshRequest(recorder, req)

	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", recorder.Code)
	}
	if ct := recorder.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	const want = `{"message":"Permission denied"}`
	if recorder.Body.String() != want {
		t.Fatalf("body = %q, want %q", recorder.Body.String(), want)
	}
}

func TestForwardSchemeEnforcement(t *testing.T) {
	if _, err := parseForwardTargetURL("http://peer.example:6060", true); err == nil {
		t.Fatal("expected http target rejected when SSL enabled")
	}
	u, err := parseForwardTargetURL("peer.example:6060", true)
	if err != nil || u.Scheme != "https" {
		t.Fatalf("bare host with SSL enabled: url=%v err=%v", u, err)
	}
	u, err = parseForwardTargetURL("peer.example:6060", false)
	if err != nil || u.Scheme != "http" {
		t.Fatalf("bare host with SSL disabled: url=%v err=%v", u, err)
	}

	d := newFramedDaemon(t, framedDaemonConfig{principalBody: `{"permissions":["host-forward"]}`})
	mountLocalDaemon(t, d)
	ssl := &config.ConfigData.REST.SSL
	savedEnabled := ssl.SSLEnabled
	enabled := true
	ssl.SSLEnabled = &enabled
	t.Cleanup(func() { ssl.SSLEnabled = savedEnabled })

	req := newAgentRequest(t, http.MethodGet, "https://agent/appmesh/config", nil,
		map[string]string{HTTPHeaderKeyXTargetHost: "http://peer.example:6060", HTTPHeaderKeyAuthorization: "Bearer tok"})
	recorder := httptest.NewRecorder()
	HandleAppMeshRequest(recorder, req)

	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("http target with SSL enabled: got %d (%s), want 400", recorder.Code, recorder.Body.String())
	}
	if ct := recorder.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
}

func TestForwardSSRFGuard(t *testing.T) {
	configureDelegateTLS(t, func(ssl *appmesh.SSLConfig) {
		ssl.VerifyServer = false
		ssl.SSLClientCertificateFile = ""
		ssl.SSLClientCertificateKeyFile = ""
	})
	blocked := []string{
		"127.0.0.1:6060",
		"[::1]:6060",
		"[::ffff:127.0.0.1]:6060",
		"169.254.169.254:80",
		"[::ffff:169.254.169.254]:80",
		"[fe80::1]:6060",
		"[fe80::1%en0]:6060",
		"224.0.0.1:6060",
		"[ff02::1]:6060",
		"0.0.0.0:6060",
		"[::]:6060",
	}
	for _, addr := range blocked {
		if err := forwardDialControl("tcp", addr, nil); err == nil {
			t.Fatalf("forwardDialControl allowed blocked target %s", addr)
		}
	}
	allowed := []string{"10.0.0.2:6060", "192.0.2.10:6060", "[2001:db8::1]:6060"}
	for _, addr := range allowed {
		if err := forwardDialControl("tcp", addr, nil); err != nil {
			t.Fatalf("forwardDialControl rejected valid target %s: %v", addr, err)
		}
	}

	reached := false
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)
	target, _ := url.Parse(upstream.URL)

	recorder := httptest.NewRecorder()
	ForwardAppMeshRequest(recorder, httptest.NewRequest(http.MethodGet, "https://agent/appmesh/config", nil), target)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("loopback HTTP forward got %d (%s), want 400", recorder.Code, recorder.Body.String())
	}
	if reached {
		t.Fatal("loopback HTTP forward reached target server")
	}

	d := newFramedDaemon(t, framedDaemonConfig{principalBody: `{"permissions":["host-forward"]}`})
	mountLocalDaemon(t, d)
	req := newAgentRequest(t, http.MethodGet, "https://agent/appmesh/config", nil,
		map[string]string{HTTPHeaderKeyXTargetHost: "https://127.0.0.1:6062", HTTPHeaderKeyAuthorization: "Bearer tok"})
	recorder = httptest.NewRecorder()
	HandleAppMeshRequest(recorder, req)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("loopback TCP forward got %d (%s), want 400", recorder.Code, recorder.Body.String())
	}

	// inet_aton-equivalent encodings of loopback must be rejected on the host
	// text itself, before any resolver can turn them into a dial target.
	encoded := []string{"0x7f000001:6060", "2130706433:6060", "127.1:6060", "0177.0.0.1:6060",
		"[::ffff:7f00:1]:6060"}
	for _, addr := range encoded {
		recorder := httptest.NewRecorder()
		HandleAppMeshRequest(recorder, newAgentRequest(t, http.MethodGet, "https://agent/appmesh/config", nil,
			map[string]string{HTTPHeaderKeyXTargetHost: addr, HTTPHeaderKeyAuthorization: "Bearer tok"}))
		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("encoded loopback forward %s got %d (%s), want 400", addr, recorder.Code, recorder.Body.String())
		}
	}

	names := []string{"peer.example", "0x7f000001.example", "10.example", "260.example", "127.0.0.256.example"}
	for _, host := range names {
		if err := checkForwardHost(host); err != nil {
			t.Fatalf("checkForwardHost rejected hostname %s: %v", host, err)
		}
	}
}

func TestParseIPv4Literal(t *testing.T) {
	equal := map[string]string{
		"0x7f000001":   "127.0.0.1",
		"2130706433":   "127.0.0.1",
		"127.1":        "127.0.0.1",
		"0177.0.0.1":   "127.0.0.1",
		"0x7f.1":       "127.0.0.1",
		"127.0.1":      "127.0.0.1",
		"0x7f.0x0.0.1": "127.0.0.1",
		"10.0.248.2":   "10.0.248.2",
		"192.168.1.1":  "192.168.1.1",
	}
	for text, want := range equal {
		addr, ok := parseIPv4Literal(text)
		if !ok || addr.String() != want {
			t.Fatalf("parseIPv4Literal(%q) = %v,%v want %s", text, addr, ok, want)
		}
	}
	for _, text := range []string{"", "127.", "127..1", ".1", "0x", "08.1.1.1", "127.0.0.1.5", "1.2.3.4.5.6", "4294967296"} {
		if addr, ok := parseIPv4Literal(text); ok {
			t.Fatalf("parseIPv4Literal(%q) accepted as %s", text, addr)
		}
	}
}

func TestTransportTimeoutsAndLongRunningRouting(t *testing.T) {
	configureDelegateTLS(t, func(ssl *appmesh.SSLConfig) {
		ssl.VerifyServer = false
		ssl.SSLClientCertificateFile = ""
		ssl.SSLClientCertificateKeyFile = ""
	})
	tr := newAgentTransport(&tls.Config{MinVersion: tls.VersionTLS12})
	if tr.TLSHandshakeTimeout != 10*time.Second || tr.ExpectContinueTimeout != time.Second {
		t.Fatalf("unexpected transport timeouts: tls=%v expect=%v", tr.TLSHandshakeTimeout, tr.ExpectContinueTimeout)
	}
	ctrlTr := getDelegateClientForTest(t, false).Transport.(*http.Transport)
	longTr := getDelegateClientForTest(t, true).Transport.(*http.Transport)
	if ctrlTr.ResponseHeaderTimeout != 30*time.Second {
		t.Fatalf("control-plane ResponseHeaderTimeout = %v, want 30s", ctrlTr.ResponseHeaderTimeout)
	}
	if longTr.ResponseHeaderTimeout != 0 {
		t.Fatalf("long-running ResponseHeaderTimeout = %v, want 0", longTr.ResponseHeaderTimeout)
	}

	proxy, _, err := newAuthReverseProxy()
	if err != nil {
		t.Fatalf("newAuthReverseProxy: %v", err)
	}
	authTr := proxy.(*httputil.ReverseProxy).Transport.(*http.Transport)
	if authTr.ResponseHeaderTimeout != 30*time.Second {
		t.Fatalf("auth proxy ResponseHeaderTimeout = %v, want 30s", authTr.ResponseHeaderTimeout)
	}

	cases := []struct {
		method, path string
		want         bool
	}{
		{http.MethodPost, "/appmesh/apps/run?sync=1", true},
		{http.MethodGet, "/appmesh/apps/run", false},
		{http.MethodGet, "/appmesh/apps/worker1/task", true},
		{http.MethodPut, "/appmesh/apps/worker1/task", true},
		{http.MethodPost, "/appmesh/files", true},
		{http.MethodGet, "/appmesh/files", true},
		{http.MethodGet, "/appmesh/apps/demo/output/stream", true},
		{http.MethodPost, "/appmesh/apps/demo/task/stream", true},
		{http.MethodGet, "/appmesh/apps", false},
		{http.MethodGet, "/appmesh/apps/task", false},
		{http.MethodGet, "/appmesh/apps/a/b/task", false},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, "https://agent"+tc.path, nil)
		if got := isLongRunningForwardRequest(req); got != tc.want {
			t.Fatalf("isLongRunningForwardRequest(%s %s) = %v, want %v", tc.method, tc.path, got, tc.want)
		}
	}
}

func TestRejectedUploadBodyDrain(t *testing.T) {
	makeResp := func(status int) *Response {
		r := &Response{}
		r.RequestURI = RestPathUpload
		r.HTTPStatus = status
		r.BodyMsgType = "application/json"
		r.Body = []byte(`{"message":"denied"}`)
		return r
	}

	// 403 within 16 MiB drains body completely.
	payload := bytes.Repeat([]byte("z"), 512*1024)
	bodyReader := bytes.NewReader(payload)
	req := httptest.NewRequest(http.MethodPost, "https://agent"+RestPathUpload, io.NopCloser(bodyReader))
	req.ContentLength = int64(len(payload))
	rec := httptest.NewRecorder()
	if err := makeResp(http.StatusForbidden).writeToHTTPResponse(rec, req); err != nil {
		t.Fatalf("writeToHTTPResponse: %v", err)
	}
	if rec.Code != http.StatusForbidden || bodyReader.Len() != 0 {
		t.Fatalf("403 upload drain failed: code=%d unread=%d", rec.Code, bodyReader.Len())
	}

	// 401 does not drain.
	bodyReader = bytes.NewReader(payload)
	req = httptest.NewRequest(http.MethodPost, "https://agent"+RestPathUpload, io.NopCloser(bodyReader))
	req.ContentLength = int64(len(payload))
	_ = makeResp(http.StatusUnauthorized).writeToHTTPResponse(httptest.NewRecorder(), req)
	if bodyReader.Len() != len(payload) {
		t.Fatalf("401 upload unexpectedly drained: unread=%d", bodyReader.Len())
	}

	// Expect: 100-continue does not drain.
	bodyReader = bytes.NewReader(payload)
	req = httptest.NewRequest(http.MethodPost, "https://agent"+RestPathUpload, io.NopCloser(bodyReader))
	req.ContentLength = int64(len(payload))
	req.Header.Set("Expect", "100-continue")
	_ = makeResp(http.StatusForbidden).writeToHTTPResponse(httptest.NewRecorder(), req)
	if bodyReader.Len() != len(payload) {
		t.Fatalf("Expect: 100-continue upload unexpectedly drained: unread=%d", bodyReader.Len())
	}

	// ContentLength > 16 MiB or unknown (-1) does not drain.
	for _, cl := range []int64{maxDrainUploadBytes + 1, -1} {
		bodyReader = bytes.NewReader(payload)
		req = httptest.NewRequest(http.MethodPost, "https://agent"+RestPathUpload, io.NopCloser(bodyReader))
		req.ContentLength = cl
		_ = makeResp(http.StatusForbidden).writeToHTTPResponse(httptest.NewRecorder(), req)
		if bodyReader.Len() != len(payload) {
			t.Fatalf("ContentLength=%d unexpectedly drained: unread=%d", cl, bodyReader.Len())
		}
	}
}

func TestForwardWithClientHeadersAndCopyError(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "a=1")
		w.Header().Add("Set-Cookie", "b=2")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(upstream.Close)
	target, _ := url.Parse(upstream.URL)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "https://agent/appmesh/login", nil)
	forwardWithClient(rec, req, target, upstream.Client())
	cookies := rec.Header().Values("Set-Cookie")
	if len(cookies) != 2 || cookies[0] != "a=1" || cookies[1] != "b=2" {
		t.Fatalf("Set-Cookie headers = %v, want [a=1 b=2]", cookies)
	}

	// Truncated upstream body panics with http.ErrAbortHandler instead of calling HTTPError.
	truncating := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("short"))
		if hj, ok := w.(http.Hijacker); ok {
			if c, _, err := hj.Hijack(); err == nil {
				c.Close()
			}
		}
	}))
	t.Cleanup(truncating.Close)
	truncTarget, _ := url.Parse(truncating.URL)

	var recovered any
	func() {
		defer func() { recovered = recover() }()
		forwardWithClient(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "https://agent/appmesh/x", nil),
			truncTarget, truncating.Client())
	}()
	if recovered != http.ErrAbortHandler {
		t.Fatalf("truncated body recovered %v, want http.ErrAbortHandler", recovered)
	}
}

func TestDeleteFileSuccessProxiesPlainJSON(t *testing.T) {
	// The daemon's DELETE answer is plain JSON, not an armed file transfer:
	// routing it through HandleRESTFile turned the success body into a 500.
	resp := &Response{}
	resp.RequestURI = RestPathDownload
	resp.HTTPStatus = http.StatusOK
	resp.BodyMsgType = "application/json"
	resp.Body = []byte(`{"message":"success"}`)
	req := httptest.NewRequest(http.MethodDelete, "https://agent"+RestPathDownload, nil)
	rec := httptest.NewRecorder()
	if err := resp.writeToHTTPResponse(rec, req); err != nil {
		t.Fatalf("writeToHTTPResponse: %v", err)
	}
	if rec.Code != http.StatusOK || rec.Body.String() != `{"message":"success"}` {
		t.Fatalf("DELETE success mangled: code=%d body=%q", rec.Code, rec.Body.String())
	}
}

// TestDirectoryDownloadAnswers400Not404 pins the openapi download contract on
// the agent face: a directory must answer 400 "Path is not a regular file"
// (same as the engine faces), not the daemon's uniform 404 "file not found",
// while a genuinely missing target keeps the daemon's 404. Classification runs
// after the daemon's answer, so the permission and file-jail checks stay the
// gate for any existence disclosure.
func TestDirectoryDownloadAnswers400Not404(t *testing.T) {
	root := t.TempDir()
	subDir := filepath.Join(root, "t5-fdir")
	if err := os.Mkdir(subDir, 0700); err != nil {
		t.Fatalf("create directory: %v", err)
	}
	missing := filepath.Join(root, "t5-missing.txt")

	d := newFramedDaemon(t, framedDaemonConfig{
		downloadReplyStatus: http.StatusNotFound,
		downloadReplyBody:   `{"message":"file not found"}`,
	})
	mountLocalDaemon(t, d)

	cases := []struct {
		name       string
		filePath   string
		wantStatus int
		wantBody   string
	}{
		{"directory answers the contract 400", subDir, http.StatusBadRequest, `{"message":"Path is not a regular file"}`},
		{"missing file keeps the daemon 404", missing, http.StatusNotFound, `{"message":"file not found"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := newAgentRequest(t, http.MethodGet, "https://agent"+RestPathDownload, nil,
				map[string]string{HTTPHeaderKeyFilePath: url.PathEscape(tc.filePath)})
			rec := httptest.NewRecorder()
			HandleAppMeshRequest(rec, req)

			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body: %s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if got := strings.TrimSpace(rec.Body.String()); got != tc.wantBody {
				t.Fatalf("body = %q, want %q", got, tc.wantBody)
			}
			if rec.Code == http.StatusBadRequest {
				if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
					t.Fatalf("Content-Type = %q, want application/json", ct)
				}
				// The upgrade happens on the daemon's answer, never speculatively:
				// the daemon (permission + jail checks) must have been asked first.
				if n := d.requestCount(); n != 1 {
					t.Fatalf("daemon saw %d requests, want the forwarded download precheck", n)
				}
			}
		})
	}
}
