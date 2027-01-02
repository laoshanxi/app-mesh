package appmesh

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"

	"go.uber.org/atomic"
)

// Requester sends REST requests over a client transport (HTTP, TCP, or WebSocket).
type Requester interface {
	Send(method string, apiPath string, queries url.Values, headers map[string]string, body io.Reader) (int, []byte,
		http.Header, error)
	SendContext(ctx context.Context, method string, apiPath string, queries url.Values, headers map[string]string,
		body io.Reader) (int, []byte, http.Header, error)
	Close()

	handleTokenUpdate(token string)
	setToken(token string)
	getAccessToken() string
	setTokenProvider(provider TokenProvider)
	getTokenProvider() TokenProvider
	setForwardTo(forwardTo string)
	getForwardTo() string
	setRequestSigner(signer *requestSigner)
}

type tokenState struct {
	forwardingHost atomic.String
	token          atomic.String
	requestSigner  atomic.Pointer[requestSigner]
	tokenProviderHolder
	refreshMu sync.Mutex
}

func (s *tokenState) handleTokenUpdate(token string) {
	s.token.Store(token)
}

func (s *tokenState) setToken(token string) {
	s.token.Store(token)
	s.setTokenProvider(nil)
}

func (s *tokenState) getAccessToken() string {
	if provider := s.getTokenProvider(); provider != nil {
		token, err := provider.AccessToken()
		if err != nil {
			return ""
		}
		return strings.TrimSpace(token)
	}
	return s.token.Load()
}

// refreshRejectedToken serializes concurrent 401 refreshes: if another request
// already rotated the token while this one waited, the rotated token is reused
// instead of refreshing again.
func (s *tokenState) refreshRejectedToken(provider TokenProvider, rejectedToken string) (string, error) {
	s.refreshMu.Lock()
	newToken, err := provider.AccessToken()
	if err == nil && newToken != "" && strings.TrimSpace(newToken) != rejectedToken {
	} else {
		newToken, err = provider.RefreshAccessToken(rejectedToken)
	}
	s.refreshMu.Unlock()
	if err != nil {
		return "", fmt.Errorf("token provider failed to refresh a rejected access token: %w", err)
	}
	newToken = strings.TrimSpace(newToken)
	if newToken == "" {
		return "", fmt.Errorf("token provider returned an empty access token on refresh")
	}
	return newToken, nil
}

func (s *tokenState) setForwardTo(forwardTo string) {
	s.forwardingHost.Store(forwardTo)
}

func (s *tokenState) getForwardTo() string {
	return s.forwardingHost.Load()
}

func (s *tokenState) setRequestSigner(signer *requestSigner) {
	if signer == nil || signer.keyID == "" {
		s.requestSigner.Store(nil)
		return
	}
	s.requestSigner.Store(signer)
}

func (s *tokenState) getRequestSigner() *requestSigner {
	return s.requestSigner.Load()
}

type HTTPRequester struct {
	httpClient *HTTPConnection
	baseURL    url.URL

	tokenState
}

func (h *HTTPRequester) Send(method string, apiPath string, queries url.Values, headers map[string]string,
	body io.Reader) (int, []byte, http.Header, error) {
	return h.SendContext(context.Background(), method, apiPath, queries, headers, body)
}

// SendContext performs the REST request; ctx cancels it. With a refresh-capable
// TokenProvider attached and no caller-set Authorization header, a 401 triggers
// exactly one token refresh and request replay; a second 401 is returned like
// any other status and surfaces as an *APIError.
func (h *HTTPRequester) SendContext(ctx context.Context, method string, apiPath string, queries url.Values,
	headers map[string]string, body io.Reader) (int, []byte, http.Header, error) {
	_, callerAuth := headers[headerAuthorization]
	provider := h.getTokenProvider()
	refreshable := provider != nil && provider.CanRefresh() && !callerAuth

	token := ""
	if !callerAuth {
		var err error
		token, err = h.resolveAccessToken()
		if err != nil {
			return 0, nil, nil, err
		}
	}
	// Snapshot: a signed request refreshes on 401 only when the server pins the
	// failure on the bearer (shouldRefreshOnUnauthorized).
	signed := h.getRequestSigner() != nil

	// Buffer the body only when a 401 refresh-retry may replay it; streaming
	// bodies (e.g. the file-upload pipe) are not replayable and retry nothing.
	var bodyBytes []byte
	replayable := false
	if refreshable {
		if body == nil {
			replayable = true
		} else {
			switch body.(type) {
			case *bytes.Buffer, *bytes.Reader, *strings.Reader:
				var err error
				bodyBytes, err = io.ReadAll(body)
				if err != nil {
					return 0, nil, nil, fmt.Errorf("failed to buffer request body: %w", err)
				}
				replayable = true
			}
		}
	}

	sendBody := body
	if bodyBytes != nil {
		sendBody = bytes.NewReader(bodyBytes)
	}
	resp, err := h.doContext(ctx, method, apiPath, queries, headers, sendBody, token)
	if err != nil {
		return 0, nil, nil, err
	}

	if resp.StatusCode == http.StatusUnauthorized && replayable &&
		shouldRefreshOnUnauthorized(signed, resp.Header.Get("WWW-Authenticate")) {
		resp.Body.Close()
		var retryBody io.Reader
		if body != nil {
			retryBody = bytes.NewReader(bodyBytes)
		}
		resp, err = h.retryWithRefreshedToken(ctx, provider, token, method, apiPath, queries, headers, retryBody)
		if err != nil {
			if resp == nil {
				return 0, nil, nil, err
			}
			return resp.StatusCode, nil, resp.Header, err
		}
	}

	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, nil, resp.Header, fmt.Errorf("failed to read response body: %w", err)
	}

	return resp.StatusCode, data, resp.Header, nil
}

func (h *HTTPRequester) retryWithRefreshedToken(ctx context.Context, provider TokenProvider, rejectedToken string,
	method string, apiPath string, queries url.Values, headers map[string]string, body io.Reader) (*http.Response,
	error) {
	newToken, err := h.refreshRejectedToken(provider, rejectedToken)
	if err != nil {
		return nil, err
	}
	return h.doContext(ctx, method, apiPath, queries, headers, body, newToken)
}

func (h *HTTPRequester) resolveAccessToken() (string, error) {
	if provider := h.getTokenProvider(); provider != nil {
		token, err := provider.AccessToken()
		if err != nil {
			return "", fmt.Errorf("token provider failed to supply an access token: %w", err)
		}
		return strings.TrimSpace(token), nil
	}
	return h.token.Load(), nil
}

func (h *HTTPRequester) getStream(apiPath string, queries url.Values, headers map[string]string) (int, io.ReadCloser,
	http.Header, error) {
	token := ""
	if _, callerAuth := headers[headerAuthorization]; !callerAuth {
		var err error
		token, err = h.resolveAccessToken()
		if err != nil {
			return 0, nil, nil, err
		}
	}
	resp, err := h.doContext(context.Background(), http.MethodGet, apiPath, queries, headers, nil, token)
	if err != nil {
		return 0, nil, nil, err
	}
	return resp.StatusCode, resp.Body, resp.Header, nil
}

func (h *HTTPRequester) sseRequest(ctx context.Context, method string, apiPath string, queries url.Values,
	headers map[string]string, body []byte) (int, io.ReadCloser, http.Header, error) {
	if h.httpClient == nil {
		return 0, nil, nil, fmt.Errorf("http client is nil")
	}
	token := ""
	if _, callerAuth := headers[headerAuthorization]; !callerAuth {
		var err error
		token, err = h.resolveAccessToken()
		if err != nil {
			return 0, nil, nil, err
		}
	}
	forwarded := false
	if _, set := headers[headerTargetHost]; !set {
		forwarded = h.forwardingHost.Load() != ""
	} else if headers[headerTargetHost] != "" {
		forwarded = true
	}
	req, err := h.buildRequest(ctx, method, apiPath, queries, headers, bytes.NewReader(body), token)
	if err != nil {
		return 0, nil, nil, err
	}
	streamClient := *h.httpClient.Client
	streamClient.Timeout = 0
	resp, err := streamClient.Do(req)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("request failed: %w", err)
	}
	if resp.StatusCode == http.StatusBadRequest && forwarded {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		return 0, nil, nil, newAPIErrorText(opForPath(apiPath), resp.StatusCode, string(raw),
			fmt.Sprintf("%s failed with status %d: %s; the endpoint %s does not stream through node forwarding"+
				" (X-Target-Host): use the agent REST listener (default port 6060) as AppMeshURI",
				opForPath(apiPath), resp.StatusCode, strings.TrimSpace(string(raw)), h.baseURL.Redacted()))
	}
	return resp.StatusCode, resp.Body, resp.Header, nil
}

func opForPath(apiPath string) string {
	if strings.HasSuffix(apiPath, "/task/stream") {
		return "run task stream"
	}
	return "follow output"
}

func (h *HTTPRequester) doContext(ctx context.Context, method string, apiPath string, queries url.Values,
	headers map[string]string, body io.Reader, token string) (*http.Response, error) {
	if h.httpClient == nil {
		return nil, fmt.Errorf("http client is nil")
	}
	req, err := h.buildRequest(ctx, method, apiPath, queries, headers, body, token)
	if err != nil {
		return nil, err
	}

	resp, err := h.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}

	return resp, nil
}

func (h *HTTPRequester) buildRequest(ctx context.Context, method string, apiPath string, queries url.Values,
	headers map[string]string, body io.Reader, token string) (*http.Request, error) {
	// Snapshot the signer once: query encoding and signing below must observe
	// the same toggle state under a concurrent signing toggle.
	signer := h.getRequestSigner()

	u := h.baseURL
	u.Path = path.Join(u.Path, apiPath)
	if queries != nil {
		if signer != nil {
			// The server percent-decodes the query with '+' kept literal, so a
			// signed request must not rely on '+'-for-space: the decoded values
			// the server verifies must equal the values signed here.
			u.RawQuery = encodeQueryPercentOnly(queries)
		} else {
			u.RawQuery = queries.Encode()
		}
	}

	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, err
	}

	if _, hasAuth := headers[headerAuthorization]; !hasAuth {
		if token != "" {
			req.Header.Set(headerAuthorization, headerBearerSpace+token)
		}
	}

	// A caller-supplied X-Target-Host overrides the client-wide forward target
	// for this request only ("" disables forwarding). Sent as given: a bare host
	// is resolved to the server's own service port (a client-side port may not
	// exist on the target).
	forwardingHost, forwardOverridden := headers[headerTargetHost]
	if !forwardOverridden {
		forwardingHost = h.forwardingHost.Load()
	}
	if forwardingHost != "" {
		req.Header.Set(headerTargetHost, forwardingHost)
	}

	req.Header.Set(userAgentHeaderName, userAgent)

	for k, v := range headers {
		if k == headerTargetHost {
			continue
		}
		req.Header.Set(k, v)
	}
	// Fresh per-request nonce for server-side replay protection, sent even when
	// request signing is disabled.
	if req.Header.Get(headerNonce) == "" {
		req.Header.Set(headerNonce, newRequestNonce())
	}
	// The transport transparently resends an idempotent request that failed on a
	// reused connection (same headers, same nonce -> daemon rejects a replay).
	req.Close = true

	if err := signHTTPRequest(req, queries, signer); err != nil {
		return nil, err
	}

	return req, nil
}

func (h *HTTPRequester) Close() {
	if h.httpClient != nil {
		h.httpClient.CloseIdleConnections()
	}
}

func waitDemuxResponse(ctx context.Context, ch chan *Response, demux *MessageDemuxer) (*Response, error) {
	select {
	case resp, ok := <-ch:
		if !ok || resp == nil {
			return nil, fmt.Errorf("connection closed while waiting for response")
		}
		return resp, nil
	case <-demux.stopCh:
		// A register may race with stop() and land in the fresh pending map,
		// leaving ch open forever; drain a response delivered just before the stop.
		select {
		case resp, ok := <-ch:
			if ok && resp != nil {
				return resp, nil
			}
		default:
		}
		return nil, fmt.Errorf("connection closed while waiting for response")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// TCPRequester performs REST-like requests over a persistent TCP framing connection.
type TCPRequester struct {
	*TCPConnection
	baseURL url.URL

	tokenState
	psk       []byte
	demuxerMu sync.Mutex
	demuxer   *MessageDemuxer
	// legacyReads counts in-flight legacy direct reads; the demuxer reader must
	// let them drain first (their replies are unregistered and would be dropped).
	legacyReads sync.WaitGroup

	connectAddr      net.Addr
	plainTransport   bool
	sslClientCert    string
	sslClientCertKey string
	sslCAFile        string

	restBase url.URL
	// agentBase is the agent REST listener (Option.AgentPort) that forwarded SSE
	// side channels dial: the main listener does not relay X-Target-Host on streams.
	agentBase url.URL
}

// Send performs a REST-like request over TCP.
func (t *TCPRequester) Send(method, apiPath string, queries url.Values, headers map[string]string, body io.Reader) (int,
	[]byte, http.Header, error) {
	return t.SendContext(context.Background(), method, apiPath, queries, headers, body)
}

// SendContext performs the REST-like request over TCP; ctx cancels the send and,
// when the demuxer is active (EnableConcurrency/Subscribe), the response wait.
// In legacy synchronous mode the blocking read is not cancelable; use Close() to
// abort. With a refresh-capable TokenProvider attached and no caller-set
// Authorization header, a 401 triggers exactly one refresh and request replay.
func (t *TCPRequester) SendContext(ctx context.Context, method, apiPath string, queries url.Values,
	headers map[string]string, body io.Reader) (int, []byte, http.Header, error) {
	u := t.baseURL
	u.Path = path.Join(u.Path, apiPath)
	if queries != nil {
		u.RawQuery = queries.Encode()
	}

	// Buffer the body only when a 401 refresh-retry may replay it.
	_, callerAuth := headers[headerAuthorization]
	provider := t.getTokenProvider()
	refreshable := provider != nil && provider.CanRefresh() && !callerAuth
	var bodyBytes []byte
	if refreshable && body != nil {
		var err error
		bodyBytes, err = io.ReadAll(body)
		if err != nil {
			return 0, nil, nil, fmt.Errorf("failed to buffer request body: %w", err)
		}
	}

	resp, err := t.sendWithRetry(ctx, method, u, queries, headers, body, bodyBytes, refreshable, provider)
	if err != nil {
		if resp != nil {
			return resp.HTTPStatus, resp.Body, toHTTPHeader(resp.Headers), err
		}
		return 0, nil, nil, err
	}

	return resp.HTTPStatus, resp.Body, toHTTPHeader(resp.Headers), nil
}

func toHTTPHeader(headers map[string]string) http.Header {
	out := make(http.Header)
	for key, value := range headers {
		out.Add(key, value)
	}
	return out
}

func hydrateFramedRequest(data *Request, req *http.Request, clientAddress string) error {
	data.RequestURI = req.URL.Path
	data.HTTPMethod = req.Method
	data.ClientAddress = clientAddress
	for key, values := range req.Header {
		if len(values) > 0 {
			data.Headers[key] = values[0]
		}
	}
	for key, values := range req.URL.Query() {
		if len(values) > 0 {
			data.Query[key] = values[0]
		}
	}

	// The upload arm is (POST, /appmesh/files): GET and DELETE share the path,
	// so the method selects the arm.
	isUploadArm := data.HTTPMethod == http.MethodPost && data.RequestURI == restPathFiles
	if !isUploadArm && req.Body != nil {
		bodyBytes, err := io.ReadAll(req.Body)
		if err != nil {
			return err
		}
		if len(bodyBytes) > 0 {
			data.Body = bodyBytes
		}
	}
	return nil
}

func sendFramedRequest(ctx context.Context, demux *MessageDemuxer, uuid string, buf []byte,
	send func(context.Context, []byte) error, readResponse func() ([]byte, error)) (*Response, error) {
	if demux != nil && demux.isRunning() {
		ch := demux.registerRequest(uuid)
		defer demux.unregisterRequest(uuid)

		if err := send(ctx, buf); err != nil {
			return nil, err
		}

		return waitDemuxResponse(ctx, ch, demux)
	}

	if err := send(ctx, buf); err != nil {
		return nil, err
	}

	respData, err := readResponse()
	if err != nil {
		return nil, err
	}

	respMsg := &Response{}
	if err := respMsg.Deserialize(respData); err != nil {
		return nil, err
	}
	return respMsg, nil
}

func framedHeaderGet(headers map[string]string, name string) string {
	if v, ok := headers[name]; ok {
		return v
	}
	for k, v := range headers {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}

func idempotentMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

func replayableRequest(ctx context.Context, method string, body io.Reader, bodyBytes []byte) bool {
	if ctx.Err() != nil {
		return false
	}
	if !idempotentMethod(method) {
		return false
	}
	return body == nil || bodyBytes != nil
}

func (t *TCPRequester) sendWithRetry(ctx context.Context, method string, u url.URL, queries url.Values,
	headers map[string]string, body io.Reader, bodyBytes []byte, refreshable bool, provider TokenProvider) (*Response,
	error) {
	signed := t.getRequestSigner() != nil
	transportRetried := false
	authRetried := false
	for {
		bodyReader := body
		if bodyBytes != nil {
			bodyReader = bytes.NewReader(bodyBytes)
		}
		req, err := http.NewRequestWithContext(ctx, method, u.String(), bodyReader)
		if err != nil {
			return nil, err
		}

		_, hasAuth := headers[headerAuthorization]
		token := t.getAccessToken()
		if !hasAuth && token != "" {
			req.Header.Set(headerAuthorization, headerBearerSpace+token)
		}

		// A caller-supplied X-Target-Host header overrides the client-wide forward
		// target for this request only ("" disables forwarding). Sent as given: a bare
		// host is resolved to the server's own service port.
		forwardingHost, forwardOverridden := headers[headerTargetHost]
		if !forwardOverridden {
			forwardingHost = t.forwardingHost.Load()
		}
		if forwardingHost != "" {
			req.Header.Set(headerTargetHost, forwardingHost)
		}
		req.Header.Set(userAgentHeaderName, userAgentTCP)
		for k, v := range headers {
			if k == headerTargetHost {
				continue
			}
			req.Header.Set(k, v)
		}

		wasConnected := t.TCPConnection.Connected()
		resp, err := t.request(req)
		if err != nil {
			// The server idle-closes pooled connections and the transport closes
			// itself on the first I/O error, so a connection live before and dead
			// after the send was stale: replay idempotent requests once.
			if !transportRetried && wasConnected && !t.TCPConnection.Connected() &&
				replayableRequest(req.Context(), method, body, bodyBytes) {
				transportRetried = true
				continue
			}
			return nil, err
		}
		if resp.HTTPStatus == http.StatusUnauthorized && refreshable && !authRetried &&
			shouldRefreshOnUnauthorized(signed, framedHeaderGet(resp.Headers, "WWW-Authenticate")) {
			if newToken, rerr := t.refreshRejectedToken(provider, token); rerr != nil {
				return resp, rerr
			} else if newToken != token {
				authRetried = true
				continue
			}
			return resp, nil
		}
		return resp, nil
	}
}

func (t *TCPRequester) Close() {
	t.demuxerMu.Lock()
	if t.demuxer != nil {
		t.demuxer.stop()
		t.demuxer = nil
	}
	t.demuxerMu.Unlock()
	if t.TCPConnection != nil {
		t.TCPConnection.Close()
	}
}

func (t *TCPRequester) request(req *http.Request) (*Response, error) {
	if err := t.ensureConnected(); err != nil {
		return nil, err
	}
	data := NewRequest()
	if err := hydrateFramedRequest(data, req, t.ClientAddress()); err != nil {
		return nil, err
	}
	data.Headers[userAgentHeaderName] = userAgentTCP

	if err := applyProcessProof(data, t.psk); err != nil {
		return nil, err
	}
	applyRequestSignature(data, t.getRequestSigner())

	buf, err := data.Serialize()
	if err != nil {
		return nil, err
	}

	demux, legacyDone := t.resolveRequestRoute()
	if legacyDone != nil {
		defer legacyDone()
	}

	return sendFramedRequest(req.Context(), demux, data.UUID, buf, t.SendMessage,
		func() ([]byte, error) { return t.ReadMessageContext(req.Context()) })
}

func (t *TCPRequester) enableDemuxer() {
	t.demuxerMu.Lock()
	defer t.demuxerMu.Unlock()
	// Replace a stopped demuxer instead of keeping it: after stop() (any readLoop
	// error, e.g. a server restart) every later request would silently fall back
	// to the uncancelable legacy read path for the life of the process.
	if t.demuxer != nil && t.demuxer.isRunning() {
		return
	}
	if err := t.ensureConnected(); err != nil {
		logf("enableDemuxer: connect failed: %v", err)
		return
	}
	t.demuxer = newMessageDemuxer(t.gatedRead)
	t.demuxer.start()
}

func (t *TCPRequester) ensureConnected() error {
	if t.TCPConnection.Connected() {
		return nil
	}
	if t.connectAddr == nil {
		return fmt.Errorf("not connected")
	}
	if t.plainTransport {
		return t.ConnectPlain(t.connectAddr)
	}
	return t.Connect(t.connectAddr, t.sslClientCert, t.sslClientCertKey, t.sslCAFile)
}

func (t *TCPRequester) getDemuxer() *MessageDemuxer {
	t.demuxerMu.Lock()
	defer t.demuxerMu.Unlock()
	return t.demuxer
}

// resolveRequestRoute returns the running demuxer for this request, or counts
// it as an in-flight legacy direct read so the demuxer reader waits for it.
func (t *TCPRequester) resolveRequestRoute() (*MessageDemuxer, func()) {
	t.demuxerMu.Lock()
	defer t.demuxerMu.Unlock()
	if t.demuxer != nil && t.demuxer.isRunning() {
		return t.demuxer, nil
	}
	t.legacyReads.Add(1)
	return nil, t.legacyReads.Done
}

// gatedRead keeps the demuxer reader from consuming frames while legacy direct
// reads resolved before the upgrade are still between send and recv.
func (t *TCPRequester) gatedRead() ([]byte, error) {
	t.legacyReads.Wait()
	return t.TCPConnection.ReadMessage()
}

func (t *TCPRequester) newEphemeralRequester() *TCPRequester {
	ep := &TCPRequester{
		TCPConnection:    NewTCPConnection(),
		baseURL:          t.baseURL,
		psk:              t.psk,
		connectAddr:      t.connectAddr,
		plainTransport:   t.plainTransport,
		sslClientCert:    t.sslClientCert,
		sslClientCertKey: t.sslClientCertKey,
		sslCAFile:        t.sslCAFile,
	}
	if provider := t.getTokenProvider(); provider != nil {
		ep.setTokenProvider(provider)
	} else if token := t.token.Load(); token != "" {
		ep.setToken(token)
	}
	ep.setForwardTo(t.getForwardTo())
	ep.setRequestSigner(t.getRequestSigner())
	return ep
}

// WSSRequester handles REST-like requests over a WSS transport.
type WSSRequester struct {
	*WSSConnection
	baseURL url.URL

	tokenState
	psk       []byte
	demuxerMu sync.Mutex
	demuxer   *MessageDemuxer
	// legacyReads counts in-flight legacy direct reads; the demuxer reader must
	// let them drain first (their replies are unregistered and would be dropped).
	legacyReads    sync.WaitGroup
	connectMu      sync.Mutex
	connectedToken string
	sslClientCert  string
	sslClientKey   string
	sslCAFile      string

	agentBase url.URL
}

// ensureConnected (re)establishes the WebSocket before a request is sent.
// A live session survives token rotations (the upgrade pinned its principal;
// closing it would kill the demuxer reader and every active subscription), so
// the refreshed bearer applies on the next natural reconnect. A session
// established without a bearer is rebuilt once a token becomes available.
func (w *WSSRequester) ensureConnected() error {
	token := w.getAccessToken()
	// Snapshot demuxer state before connectMu: enableDemuxer holds demuxerMu
	// while calling in here (connectMu), so connectMu must never wait on demuxerMu.
	demuxerActive := false
	if d := w.getDemuxer(); d != nil && d.isRunning() {
		demuxerActive = true
	}
	w.connectMu.Lock()
	defer w.connectMu.Unlock()
	if w.WSSConnection.Connected() {
		if w.connectedToken != "" || token == "" || demuxerActive {
			return nil
		}
		// Anonymous session with a bearer now available: rebuild it. A running
		// demuxer (checked above) defers this to the next natural reconnect —
		// closing the socket would broadcast a spurious disconnect to every
		// active subscription.
		w.WSSConnection.Close()
	}
	if err := w.WSSConnection.Connect(&w.baseURL, w.sslClientCert, w.sslClientKey, w.sslCAFile, token); err != nil {
		return err
	}
	w.connectedToken = token
	return nil
}

// Send performs the request over WSS.
func (w *WSSRequester) Send(method string, apiPath string, queries url.Values, headers map[string]string,
	body io.Reader) (int, []byte, http.Header, error) {
	return w.SendContext(context.Background(), method, apiPath, queries, headers, body)
}

// SendContext performs the request over WSS; ctx cancels the send and, when the
// demuxer is active (EnableConcurrency/Subscribe), the response wait. In legacy
// synchronous mode the blocking read is not cancelable; use Close() to abort.
// With a refresh-capable TokenProvider attached and no caller-set Authorization
// header, a 401 triggers exactly one refresh and request replay.
func (w *WSSRequester) SendContext(ctx context.Context, method string, apiPath string, queries url.Values,
	headers map[string]string, body io.Reader) (int, []byte, http.Header, error) {
	u := w.baseURL
	u.Path = path.Join(u.Path, apiPath)
	if queries != nil {
		u.RawQuery = queries.Encode()
	}

	_, callerAuth := headers[headerAuthorization]
	provider := w.getTokenProvider()
	refreshable := provider != nil && provider.CanRefresh() && !callerAuth
	var bodyBytes []byte
	if refreshable && body != nil {
		var err error
		bodyBytes, err = io.ReadAll(body)
		if err != nil {
			return 0, nil, nil, fmt.Errorf("failed to buffer request body: %w", err)
		}
	}

	resp, err := w.sendWithRetry(ctx, method, u, queries, headers, body, bodyBytes, refreshable, provider)
	if err != nil {
		if resp != nil {
			return resp.HTTPStatus, resp.Body, toHTTPHeader(resp.Headers), err
		}
		return 0, nil, nil, err
	}

	return resp.HTTPStatus, resp.Body, toHTTPHeader(resp.Headers), nil
}

func (w *WSSRequester) sendWithRetry(ctx context.Context, method string, u url.URL, queries url.Values,
	headers map[string]string, body io.Reader, bodyBytes []byte, refreshable bool, provider TokenProvider) (*Response,
	error) {
	signed := w.getRequestSigner() != nil
	for attempt := 0; ; attempt++ {
		bodyReader := body
		if bodyBytes != nil {
			bodyReader = bytes.NewReader(bodyBytes)
		}
		req, err := http.NewRequestWithContext(ctx, method, u.String(), bodyReader)
		if err != nil {
			return nil, err
		}

		token := w.getAccessToken()

		// A caller-supplied X-Target-Host header overrides the client-wide forward
		// target for this request only ("" disables forwarding). Sent as given: a bare
		// host is resolved to the server's own service port.
		forwardingHost, forwardOverridden := headers[headerTargetHost]
		if !forwardOverridden {
			forwardingHost = w.forwardingHost.Load()
		}
		if forwardingHost != "" {
			req.Header.Set(headerTargetHost, forwardingHost)
			// The target receives a new TCP request and validates the bearer again.
			// The gateway checks that it resolves to the WSS session principal.
			if _, hasAuth := headers[headerAuthorization]; !hasAuth && token != "" {
				req.Header.Set(headerAuthorization, headerBearerSpace+token)
			}
		}
		req.Header.Set(userAgentHeaderName, userAgentWSS)
		for k, v := range headers {
			if k == headerTargetHost {
				continue
			}
			req.Header.Set(k, v)
		}

		resp, err := w.request(req)
		if err != nil {
			return nil, err
		}
		if resp.HTTPStatus == http.StatusUnauthorized && refreshable && attempt == 0 &&
			shouldRefreshOnUnauthorized(signed, framedHeaderGet(resp.Headers, "WWW-Authenticate")) {
			if newToken, rerr := w.refreshRejectedToken(provider, token); rerr != nil {
				return resp, rerr
			} else if newToken != token {
				continue
			}
			return resp, nil
		}
		return resp, nil
	}
}

func (w *WSSRequester) Close() {
	w.demuxerMu.Lock()
	if w.demuxer != nil {
		w.demuxer.stop()
		w.demuxer = nil
	}
	w.demuxerMu.Unlock()
	if w.WSSConnection != nil {
		w.WSSConnection.Close()
	}
}

func (w *WSSRequester) request(req *http.Request) (*Response, error) {
	if err := w.ensureConnected(); err != nil {
		return nil, err
	}
	data := NewRequest()
	if err := hydrateFramedRequest(data, req, w.ClientAddress()); err != nil {
		return nil, err
	}
	data.Headers[userAgentHeaderName] = userAgentWSS

	if err := applyProcessProof(data, w.psk); err != nil {
		return nil, err
	}
	applyRequestSignature(data, w.getRequestSigner())

	buf, err := data.Serialize()
	if err != nil {
		return nil, err
	}

	demux, legacyDone := w.resolveRequestRoute()
	if legacyDone != nil {
		defer legacyDone()
	}

	return sendFramedRequest(req.Context(), demux, data.UUID, buf, w.SendMessage, w.ReadMessage)
}

func (w *WSSRequester) enableDemuxer() {
	w.demuxerMu.Lock()
	if w.demuxer != nil && w.demuxer.isRunning() {
		w.demuxerMu.Unlock()
		return
	}
	w.demuxerMu.Unlock()

	// Connect WITHOUT holding demuxerMu: ensureConnected takes demuxerMu via
	// getDemuxer and sync.Mutex is not reentrant. Connect before starting the
	// reader so the demuxer's first frames read a live socket.
	if err := w.ensureConnected(); err != nil {
		logf("enableDemuxer: connect failed: %v", err)
		return
	}

	w.demuxerMu.Lock()
	defer w.demuxerMu.Unlock()
	// Re-check: another enableDemuxer may have connected while the lock was released.
	if w.demuxer != nil && w.demuxer.isRunning() {
		return
	}
	w.demuxer = newMessageDemuxer(w.gatedRead)
	w.demuxer.start()
}

func (w *WSSRequester) getDemuxer() *MessageDemuxer {
	w.demuxerMu.Lock()
	defer w.demuxerMu.Unlock()
	return w.demuxer
}

// resolveRequestRoute returns the running demuxer for this request, or counts
// it as an in-flight legacy direct read so the demuxer reader waits for it.
func (w *WSSRequester) resolveRequestRoute() (*MessageDemuxer, func()) {
	w.demuxerMu.Lock()
	defer w.demuxerMu.Unlock()
	if w.demuxer != nil && w.demuxer.isRunning() {
		return w.demuxer, nil
	}
	w.legacyReads.Add(1)
	return nil, w.legacyReads.Done
}

// gatedRead keeps the demuxer reader from consuming frames while legacy direct
// reads resolved before the upgrade are still between send and recv.
func (w *WSSRequester) gatedRead() ([]byte, error) {
	w.legacyReads.Wait()
	return w.WSSConnection.ReadMessage()
}
