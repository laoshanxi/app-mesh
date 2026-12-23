// client_http.go
package appmesh

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"go.uber.org/atomic"
)

// AppMeshClient interacts with App Mesh REST APIs.
type AppMeshClient struct {
	req              Requester
	sslClientCert    string // Client SSL certificate file.
	sslClientCertKey string // Client SSL certificate key file.
	sslCAFile        string // Trusted CA file/dir.
	namespace        atomic.String
}

// Option for NewHttpClient
type Option struct {
	AppMeshURI string // URI of the App Mesh server; use "https://127.0.0.1:6060" for HTTP or "127.0.0.1:6062" for TCP.
	// The target host to which all requests will be forwarded; with this set, AppMeshURI will act as a proxy to
	// forward requests, the streaming calls (RunTaskStream, FollowOutput, RunAppStream) included:
	// TCP/WSS dial the agent REST listener (AgentPort) for a forwarded stream; an
	// AppMeshURI on the engine's own listener fails with a 400.
	ForwardTo string

	// Namespace is sent as X-AppMesh-Namespace on every request; empty leaves
	// the header off (the server defaults to "default").
	Namespace string

	// Path to the client certificate file (PEM format), leave empty to disable client authentication.
	SSLClientCertificateFile string
	// Path to the client certificate private key (PEM format), leave empty to disable client authentication.
	SSLClientCertificateKeyFile string

	// SSLTrustedCA controls server certificate verification:
	//   - nil: auto-discover CA (APPMESH_CA, APPMESH_WORK_DIR, APPMESH_HOME, platform defaults), else system trust store
	//   - File path: custom CA file or directory; a missing/unreadable path is a hard error
	//   - Empty string (""): disables verification (legacy form of InsecureSkipVerify)
	// When a CA file/dir is used, system CAs are not included; combine bundles if needed.
	SSLTrustedCA *string

	// InsecureSkipVerify disables server certificate verification (testing only; same as SSLTrustedCA = "").
	InsecureSkipVerify bool

	// PlainTransport dials the TCP frame port without TLS (daemon SSL.SSLEnabled=false).
	PlainTransport bool

	JWTToken string // Access token set directly without a network call.

	// TokenProvider supplies and refreshes access tokens (see token_provider.go).
	// An explicitly set provider wins over JWTToken; refresh credentials stay
	// private to the provider and only access tokens cross into the client.
	TokenProvider TokenProvider

	// PSK is the managed-process pre-shared key read from Engine-provided shared
	// memory (see ReadPSKFromSHM). Over the TCP and WSS transports, requests
	// marked with HeaderProcessProof carry an X-Request-HMAC signature of their
	// UUID to prove this process; marked requests that would be forwarded are
	// rejected instead of signed.
	PSK []byte

	// RequestSignatureKeyID and RequestSignatureSecret enable opt-in HMAC
	// request signing on every transport (see Security.md, "Request replay
	// protection and signatures"). Each request then carries X-Request-Key,
	// X-Timestamp, X-Nonce and X-Signature headers. The key pair comes from
	// POST /appmesh/security/apikeys, which returns the secret exactly once.
	// The signature is an integrity layer on top of the bearer token, not a
	// replacement for it. An empty key ID keeps signing off.
	RequestSignatureKeyID  string
	RequestSignatureSecret string

	// HTTPTimeout is the overall timeout for http.Client requests; honored when non-zero.
	HTTPTimeout time.Duration

	// RestPort is the daemon REST listener port for the TCP transport's SSE
	// side channel (SSE cannot ride the framed protocol); 0 uses port 6063.
	// HTTP and WSS already talk to the REST listener.
	RestPort int

	// AgentPort is the agent REST listener port on the same host that the TCP and
	// WSS transports dial for a forwarded SSE side channel; 0 uses port 6060. The
	// engine listener answers X-Target-Host on a stream route with 400.
	AgentPort int
}

// NewHTTPClient builds an HTTP-backed client for App Mesh REST APIs.
// It does not authenticate. Obtain an access token separately and call SetToken,
// or attach a refresh-capable provider via Option.TokenProvider / SetTokenProvider.
func NewHTTPClient(options Option) (*AppMeshClient, error) {
	return newHTTPClientWithRequester(options, nil)
}
func newHTTPClientWithRequester(options Option, r Requester) (*AppMeshClient, error) {
	clientCertFile := options.SSLClientCertificateFile
	clientCertKeyFile := options.SSLClientCertificateKeyFile
	var caFile string
	if options.InsecureSkipVerify {
		// Explicit insecure mode: an empty CA path signals skip-verify to the transports.
		caFile = ""
	} else if options.SSLTrustedCA != nil {
		// Legacy form: an explicit empty CA path ("") also disables verification.
		caFile = *options.SSLTrustedCA
	} else {
		caFile = resolveDefaultCAFile()
	}

	baseURL := options.AppMeshURI
	if baseURL == "" {
		baseURL = DefaultHTTPURI
	}
	parsed, err := ParseURL(baseURL)
	if err != nil {
		return nil, err
	}

	var req Requester
	if r != nil {
		req = r
	} else {
		httpClient, err := newHTTPConnection(clientCertFile, clientCertKeyFile, caFile)
		if err != nil {
			return nil, err
		}
		if options.HTTPTimeout > 0 {
			httpClient.Timeout = options.HTTPTimeout
		}

		req = &HTTPRequester{
			baseURL:    *parsed,
			httpClient: httpClient,
		}
	}
	// Applies to every transport: a TCP/WSS requester arrives here without the option.
	req.setForwardTo(options.ForwardTo)
	// A partial API-key pair is a misconfiguration; enabling requires both halves.
	if options.RequestSignatureKeyID != "" || options.RequestSignatureSecret != "" {
		signer, err := newRequestSigner(options.RequestSignatureKeyID, options.RequestSignatureSecret)
		if err != nil {
			return nil, err
		}
		req.setRequestSigner(signer)
	}

	c := &AppMeshClient{
		req:              req,
		sslClientCert:    clientCertFile,
		sslClientCertKey: clientCertKeyFile,
		sslCAFile:        caFile,
	}
	c.SetNamespace(options.Namespace)

	if options.TokenProvider != nil {
		// An explicitly configured provider wins over a static JWTToken.
		c.SetTokenProvider(options.TokenProvider)
	} else if options.JWTToken != "" {
		c.SetToken(options.JWTToken)
	}

	return c, nil
}

// SetNamespace sets the default namespace sent as X-AppMesh-Namespace on
// subsequent requests. An empty value leaves the header off.
func (r *AppMeshClient) SetNamespace(namespace string) {
	r.namespace.Store(namespace)
}

// Namespace returns the namespace sent on requests, or an empty string.
func (r *AppMeshClient) Namespace() string {
	return r.namespace.Load()
}

// withNamespace returns headers with X-AppMesh-Namespace attached when a
// namespace is configured and the caller did not set the header explicitly.
func (r *AppMeshClient) withNamespace(headers map[string]string) map[string]string {
	namespace := r.namespace.Load()
	if namespace == "" {
		return headers
	}
	for key := range headers {
		if strings.EqualFold(key, headerNamespace) {
			return headers
		}
	}
	out := make(map[string]string, len(headers)+1)
	for key, value := range headers {
		out[key] = value
	}
	out[headerNamespace] = namespace
	return out
}

// SetTokenProvider attaches a provider that supplies and refreshes access
// tokens. The provider wins over any token set with SetToken; a later SetToken
// replaces it with a static, non-refreshing token (mirroring the Python SDK's
// set_bearer_token). On the HTTP transport a 401 then triggers exactly one
// RefreshAccessToken call and request replay.
func (r *AppMeshClient) SetTokenProvider(provider TokenProvider) {
	r.req.setTokenProvider(provider)
}

// SetToken attaches a caller-owned access token in memory, replacing any
// attached TokenProvider with this static token. Engine validates it
// when an API request is made; the SDK never sends credentials or refresh tokens.
func (r *AppMeshClient) SetToken(token string) {
	r.req.setToken(strings.TrimSpace(token))
}

// ClearToken removes the locally attached bearer (and any attached provider)
// without contacting Engine or the authentication service.
func (r *AppMeshClient) ClearToken() {
	r.req.setToken("")
}

// WithRequestSignature enables (or, with an empty keyID, disables) opt-in HMAC
// request signing on every transport: each request then carries X-Request-Key,
// X-Timestamp, X-Nonce and X-Signature headers over an HMAC-SHA256 of the
// canonical request string (see Security.md, "Request replay protection and
// signatures"). The key pair comes from POST /appmesh/security/apikeys; the
// secret is kept in memory only and never logged. The signature is an
// integrity layer on top of the bearer token, not a replacement for it.
// An empty key ID disables signing; an empty secret is an error.
func (r *AppMeshClient) WithRequestSignature(keyID, secret string) error {
	if keyID == "" {
		r.req.setRequestSigner(nil)
		return nil
	}
	signer, err := newRequestSigner(keyID, secret)
	if err != nil {
		return err
	}
	r.req.setRequestSigner(signer)
	return nil
}

// GetToken returns the current in-memory access token.
func (r *AppMeshClient) GetToken() string {
	return r.req.getAccessToken()
}

// GetAuthConfig returns the public OAuth/OIDC configuration advertised by Engine.
func (r *AppMeshClient) GetAuthConfig() (map[string]interface{}, error) {
	code, raw, _, err := r.get("/appmesh/auth/config", nil, nil)
	if err != nil {
		return nil, fmt.Errorf("get auth config request failed: %w", err)
	}
	if code != http.StatusOK {
		return nil, newAPIError("get auth config", code, string(raw))
	}
	result := map[string]interface{}{}
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, fmt.Errorf("failed to unmarshal auth config: %w", err)
	}
	return result, nil
}

// GetCurrentPrincipal returns the verified principal represented by the bearer.
func (r *AppMeshClient) GetCurrentPrincipal() (map[string]interface{}, error) {
	code, raw, _, err := r.get("/appmesh/principals/self", nil, nil)
	if err != nil {
		return nil, fmt.Errorf("get current principal request failed: %w", err)
	}
	if code != http.StatusOK {
		return nil, newAPIError("get current principal", code, string(raw))
	}
	result := map[string]interface{}{}
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, fmt.Errorf("failed to unmarshal current principal: %w", err)
	}
	return result, nil
}

// ListLabels retrieves all available labels from the server.
func (r *AppMeshClient) ListLabels() (Labels, error) {
	code, raw, _, err := r.get("/appmesh/labels", nil, nil)
	if err != nil {
		return nil, fmt.Errorf("view labels request failed: %w", err)
	}
	if code != http.StatusOK {
		return nil, newAPIError("list labels", code, string(raw))
	}
	labels := Labels{}
	if err := json.Unmarshal(raw, &labels); err != nil {
		return nil, fmt.Errorf("failed to unmarshal labels: %w", err)
	}
	return labels, nil
}

// GetHostResources retrieves system resource information (CPU, memory, disk)
// as the daemon's raw JSON document (schema is daemon-owned).
func (r *AppMeshClient) GetHostResources() (map[string]interface{}, error) {
	code, raw, _, err := r.get("/appmesh/resources", nil, nil)
	if err != nil {
		return nil, fmt.Errorf("view host resources request failed: %w", err)
	}
	if code != http.StatusOK {
		return nil, newAPIError("view host resources", code, string(raw))
	}
	res := map[string]interface{}{}
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, fmt.Errorf("failed to unmarshal host resources: %w", err)
	}
	return res, nil
}

// ListApps returns all applications visible to the current user.
func (r *AppMeshClient) ListApps() ([]Application, error) {
	return r.ListAppsContext(context.Background())
}

// ListAppsContext is ListApps bounded by ctx. Prefer it on a single-threaded control
// loop: over TCP a dropped reply otherwise blocks until the connection breaks.
func (r *AppMeshClient) ListAppsContext(ctx context.Context) ([]Application, error) {
	code, raw, _, err := r.req.SendContext(ctx, http.MethodGet, "/appmesh/apps", nil, r.withNamespace(nil), nil)
	if err != nil {
		return nil, fmt.Errorf("view all apps request failed: %w", err)
	}
	if code != http.StatusOK {
		return nil, newAPIError("list apps", code, string(raw))
	}
	apps := []Application{}
	if err := json.Unmarshal(raw, &apps); err != nil {
		return nil, fmt.Errorf("failed to unmarshal applications: %w", err)
	}
	return apps, nil
}

// GetApp returns detailed information about a specific application.
func (r *AppMeshClient) GetApp(appName string) (*Application, error) {
	if appName == "" {
		return nil, fmt.Errorf("application name is required")
	}

	path := fmt.Sprintf("/appmesh/apps/%s", appName)
	code, raw, _, err := r.get(path, nil, nil)
	if err != nil {
		return nil, fmt.Errorf("view app request failed: %w", err)
	}
	if code == http.StatusOK {
		var app Application
		if err := json.Unmarshal(raw, &app); err != nil {
			return nil, fmt.Errorf("failed to unmarshal application: %w", err)
		}
		return &app, nil
	}
	return nil, newAPIError("view app", code, string(raw))
}

// CheckAppHealth checks the health status of an application.
// It returns true when the application is healthy (daemon health value "0").
func (r *AppMeshClient) CheckAppHealth(appName string) (bool, error) {
	if appName == "" {
		return false, fmt.Errorf("application name is required")
	}

	code, raw, _, err := r.get(fmt.Sprintf("/appmesh/apps/%s/health", appName), nil, nil)
	if err != nil {
		return false, fmt.Errorf("check app health request failed: %w", err)
	}
	if code != http.StatusOK {
		return false, newAPIError("check app health", code, string(raw))
	}
	return strings.TrimSpace(string(raw)) == "0", nil
}

// GetAppOutput fetches incremental stdout/stderr from a running or completed application.
// OutputPosition is the next cursor to read from, and ExitCode is populated once the process
// has finished. maxSize caps the read buffer in bytes (wire query "stdout_maxsize"). timeout
// controls how long the server may long-poll for new output.
// AppOutput.Error is non-nil on transport failure or any non-200 HTTP status.
func (r *AppMeshClient) GetAppOutput(appName string, stdoutPosition int64, stdoutIndex int, maxSize int,
	processUuid string, timeout int) AppOutput {
	return r.GetAppOutputContext(context.Background(), appName, stdoutPosition, stdoutIndex, maxSize, processUuid,
		timeout)
}

// GetAppOutputContext is GetAppOutput with a caller-supplied context controlling cancellation.
func (r *AppMeshClient) GetAppOutputContext(ctx context.Context, appName string, stdoutPosition int64, stdoutIndex int,
	maxSize int, processUuid string, timeout int) AppOutput {
	return r.getAppOutput(ctx, appName, stdoutPosition, stdoutIndex, maxSize, processUuid, timeout, nil)
}

// getAppOutput implements the output fetch; extraHeaders allows per-request
// X-Target-Host overrides without mutating shared client state.
func (r *AppMeshClient) getAppOutput(ctx context.Context, appName string, stdoutPosition int64, stdoutIndex int,
	maxSize int, processUuid string, timeout int, extraHeaders Headers) AppOutput {
	if appName == "" {
		return AppOutput{
			Error:       fmt.Errorf("application name is required"),
			HTTPSuccess: false,
		}
	}

	q := url.Values{}
	q.Set("stdout_position", strconv.FormatInt(stdoutPosition, 10))
	q.Set("stdout_index", strconv.Itoa(stdoutIndex))
	q.Set("stdout_maxsize", strconv.Itoa(maxSize))
	q.Set("process_uuid", processUuid)
	q.Set("timeout", strconv.Itoa(timeout))

	code, body, hdr, err := r.req.SendContext(ctx, http.MethodGet, fmt.Sprintf("/appmesh/apps/%s/output", appName), q,
		r.withNamespace(extraHeaders), nil)
	if err == nil && code != http.StatusOK {
		err = newAPIError("get app output", code, string(body))
	}
	resp := AppOutput{
		Error:       err,
		HTTPSuccess: code == http.StatusOK,
		HTTPBody:    string(body),
	}

	if exitStr := hdr.Get(headerExitCode); exitStr != "" {
		if ec, err := strconv.Atoi(exitStr); err == nil {
			resp.ExitCode = &ec
		}
	}
	if posStr := hdr.Get(headerOutputPosition); posStr != "" {
		if pos, err := strconv.ParseInt(posStr, 10, 64); err == nil {
			resp.OutputPosition = &pos
		}
	}
	return resp
}

// EnableApp starts or enables the specified application.
func (r *AppMeshClient) EnableApp(appName string) (bool, error) {
	if appName == "" {
		return false, fmt.Errorf("application name is required")
	}

	code, raw, _, err := r.post(fmt.Sprintf("/appmesh/apps/%s/enable", appName), nil, nil, nil)
	if err != nil {
		return false, fmt.Errorf("enable app request failed: %w", err)
	}
	if code != http.StatusOK {
		return false, newAPIError("enable app", code, string(raw))
	}
	return true, nil
}

// DisableApp stops or disables the specified application.
func (r *AppMeshClient) DisableApp(appName string) (bool, error) {
	if appName == "" {
		return false, fmt.Errorf("application name is required")
	}

	code, raw, _, err := r.post(fmt.Sprintf("/appmesh/apps/%s/disable", appName), nil, nil, nil)
	if err != nil {
		return false, fmt.Errorf("disable app request failed: %w", err)
	}
	if code != http.StatusOK {
		return false, newAPIError("disable app", code, string(raw))
	}
	return true, nil
}

// DeleteApp deletes an application from the system.
// A 404 (app does not exist) is not an error: it returns (false, nil) so callers can
// distinguish "removed now" from "was already absent". Any other non-2xx status is an error.
func (r *AppMeshClient) DeleteApp(appName string) (bool, error) {
	return r.deleteApp(context.Background(), appName, nil)
}

// DeleteAppContext is DeleteApp bounded by ctx.
func (r *AppMeshClient) DeleteAppContext(ctx context.Context, appName string) (bool, error) {
	return r.deleteApp(ctx, appName, nil)
}

// deleteApp implements DeleteApp; extraHeaders allows per-request
// X-Target-Host overrides without mutating shared client state.
func (r *AppMeshClient) deleteApp(ctx context.Context, appName string, extraHeaders Headers) (bool, error) {
	if appName == "" {
		return false, fmt.Errorf("application name is required")
	}

	code, _, _, err := r.req.SendContext(ctx, http.MethodDelete, fmt.Sprintf("/appmesh/apps/%s", appName), nil,
		r.withNamespace(extraHeaders), nil)
	if err != nil {
		return false, fmt.Errorf("remove app request failed: %w", err)
	}

	switch code {
	case http.StatusOK, http.StatusNoContent:
		return true, nil
	case http.StatusNotFound:
		return false, nil
	default:
		return false, newAPIErrorText("delete app", code, "", fmt.Sprintf("unexpected status %d when deleting app %q",
			code, appName))
	}
}

// RegisterApp registers a new application or updates an existing one.
// Optional subscribeEvents specifies event types to subscribe atomically with registration,
// ensuring no events are missed. Pass event names like "START", "EXIT", "STDOUT",
// or "ALL" for all events. Requires a TCP or WSS connection; on HTTP (which has no
// event demuxer) passing subscribeEvents fails with ErrSubscriptionNotSupported.
// When subscribeEvents is set, the returned Application.SubscriptionID will be non-empty;
// attach an EventCallback to it with RegisterEventCallback (events pushed before
// registration are buffered and flushed in order on registration).
func (r *AppMeshClient) RegisterApp(app Application, subscribeEvents ...string) (*Application, error) {
	if app.Name == "" {
		return nil, fmt.Errorf("application name is required")
	}

	body, err := json.Marshal(app)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal application %q: %w", app.Name, err)
	}

	var params url.Values
	if len(subscribeEvents) > 0 {
		// START may be pushed before the add-app response. Give the demuxer
		// ownership of the persistent connection before sending the atomic request.
		sub, ok := r.req.(subscribableRequester)
		if !ok {
			return nil, fmt.Errorf("add app with subscribe events: %w", ErrSubscriptionNotSupported)
		}
		sub.enableDemuxer()
		params = url.Values{}
		params.Set("subscribe_events", strings.Join(subscribeEvents, ","))
	}

	code, raw, err := r.put(fmt.Sprintf("/appmesh/apps/%s", app.Name), params, nil, body)
	if err != nil {
		return nil, fmt.Errorf("add app request failed: %w", err)
	}
	if code == http.StatusOK {
		var outApp Application
		if err := json.Unmarshal(raw, &outApp); err != nil {
			return nil, fmt.Errorf("failed to unmarshal application response: %w", err)
		}
		return &outApp, nil
	}
	return nil, newAPIError("add app", code, string(raw))
}

// RunTask sends a payload to a running application instance and waits for its response.
// A non-positive timeout falls back to 300 seconds.
func (r *AppMeshClient) RunTask(appName string, payload string, timeout int) (string, error) {
	return r.RunTaskContext(context.Background(), appName, payload, timeout)
}

// RunTaskContext is RunTask with a caller-supplied context controlling cancellation.
func (r *AppMeshClient) RunTaskContext(ctx context.Context, appName string, payload string, timeout int) (string, error) {
	if appName == "" {
		return "", fmt.Errorf("application name is required")
	}

	if timeout <= 0 {
		timeout = 300
	}
	q := url.Values{}
	q.Set("timeout", strconv.Itoa(timeout))
	code, raw, _, err := r.req.SendContext(ctx, http.MethodPost, fmt.Sprintf("/appmesh/apps/%s/task", appName), q,
		r.withNamespace(nil), bytes.NewBufferString(payload))
	if err != nil {
		return "", fmt.Errorf("run task request failed: %w", err)
	}
	if code == http.StatusOK {
		return string(raw), nil
	}
	return "", newAPIError("run task", code, string(raw))
}

// CancelTask cancels a running task for the specified application.
// It returns (true, nil) when a task existed and was cancelled (200). It returns
// (false, nil) when no task was pending (208 Already Reported) or the application
// does not exist (404) — neither is an error, matching the Python SDK. Any other
// non-200 status is reported as an APIError.
func (r *AppMeshClient) CancelTask(appName string) (bool, error) {
	if appName == "" {
		return false, fmt.Errorf("application name is required")
	}

	code, raw, err := r.delete(fmt.Sprintf("/appmesh/apps/%s/task", appName), nil)
	if err != nil {
		return false, fmt.Errorf("cancel task request failed: %w", err)
	}
	switch code {
	case http.StatusOK:
		return true, nil
	case http.StatusAlreadyReported, http.StatusNotFound:
		return false, nil
	default:
		return false, newAPIError("cancel task", code, string(raw))
	}
}

// RunAppNowait starts an application asynchronously and returns a handle for monitoring.
// The returned AppRun captures the current forward target so Wait can keep polling the same
// cluster node even if the client forwarding setting changes later.
func (r *AppMeshClient) RunAppNowait(app Application, maxTime int, lifecycle int) (*AppRun, error) {
	return r.runAppNowait(context.Background(), app, maxTime, lifecycle)
}

// runAppNowait implements RunAppNowait bounded by ctx (shared with RunAppStreamContext).
func (r *AppMeshClient) runAppNowait(ctx context.Context, app Application, maxTime int, lifecycle int) (*AppRun, error) {
	if app.Name == "" {
		return nil, fmt.Errorf("application name is required")
	}

	appJson, err := json.Marshal(app)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal application: %w", err)
	}
	q := url.Values{}
	q.Set("timeout", fmt.Sprintf("%d", maxTime))
	q.Set("lifecycle", fmt.Sprintf("%d", lifecycle))
	code, raw, _, err := r.req.SendContext(ctx, http.MethodPost, "/appmesh/apps/run", q,
		withJSONContentType(r.withNamespace(nil), appJson), bytes.NewBuffer(appJson))
	if err != nil {
		return nil, fmt.Errorf("run app async request failed: %w", err)
	}
	if code == http.StatusOK {
		var resp map[string]interface{}
		if err := json.Unmarshal(raw, &resp); err != nil {
			return nil, fmt.Errorf("failed to unmarshal async run response: %w", err)
		}
		name, ok := resp["name"].(string)
		if !ok || name == "" {
			return nil, fmt.Errorf("async run response missing app name: %s", string(raw))
		}
		proc, _ := resp["process_uuid"].(string)
		return &AppRun{AppName: name, ProcUid: proc, ForwardTo: r.getForwardTo()}, nil
	}
	return nil, newAPIError("run async", code, string(raw))
}

// Wait polls output for an asynchronous application run until it finishes or times out
// (timeoutSeconds <= 0 waits forever). On success it best-effort removes the temporary run
// app and returns the process exit code. On timeout/cancellation it returns 0 with an
// error wrapping ErrWaitTimeout; the exit code is only meaningful when err is nil.
// Safe for concurrent use: it polls the node captured at RunAppNowait via a per-request
// forwarding override. Works on any transport; for TCP/WSS streaming see WaitForRun.
func (r *AppMeshClient) Wait(asyncRun *AppRun, stdoutHandler OutputHandler, timeoutSeconds int) (int, error) {
	ctx := context.Background()
	var cancel context.CancelFunc
	if timeoutSeconds > 0 {
		ctx, cancel = context.WithTimeout(ctx, time.Duration(timeoutSeconds)*time.Second)
		defer cancel()
	}
	return r.WaitContext(ctx, asyncRun, stdoutHandler)
}

// WaitContext is Wait with a caller-supplied context controlling timeout/cancellation.
func (r *AppMeshClient) WaitContext(ctx context.Context, asyncRun *AppRun, stdoutHandler OutputHandler) (int, error) {
	if asyncRun == nil || asyncRun.ProcUid == "" {
		return 0, fmt.Errorf("invalid async run object")
	}

	// Poll the node the run was started on (captured at RunAppNowait) via a per-request
	// X-Target-Host override; an empty ForwardTo explicitly disables forwarding for
	// these requests regardless of the client-wide setting.
	forwardHeaders := Headers{headerTargetHost: asyncRun.ForwardTo}

	lastPos := int64(0)
	interval := 1 * time.Second
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return 0, fmt.Errorf("%w: %v", ErrWaitTimeout, ctx.Err())
		case <-ticker.C:
			out := r.getAppOutput(ctx, asyncRun.AppName, lastPos, 0, 10240, asyncRun.ProcUid, int(interval.Seconds()),
				forwardHeaders)
			if out.HTTPBody != "" && stdoutHandler != nil {
				stdoutHandler(out.HTTPBody, lastPos)
			}
			if out.OutputPosition != nil {
				lastPos = *out.OutputPosition
			}
			if out.ExitCode != nil {
				// best-effort cleanup on the same node
				_, _ = r.deleteApp(context.Background(), asyncRun.AppName, forwardHeaders)
				return *out.ExitCode, nil
			}
			if !out.HTTPSuccess {
				return 0, fmt.Errorf("failed to get app output: %v", out.Error)
			}
		}
	}
}

// SyncRunOptions tunes the synchronous run calls (RunAppCheckedContext and
// RunAppWithContext). The zero value matches the behavior of the option-less calls.
type SyncRunOptions struct {
	// MaxOutputBytes caps the collected output (<= 0: unlimited). When exceeded an
	// error is returned instead of a truncated result and the run stays readable for 600 seconds.
	MaxOutputBytes int64
}

// Sync run paging: the daemon returns at most one page per response and keeps a
// truncated run readable for a retention window so the client can read the rest.
const (
	syncRunOutputPageBytes           = 5 * 1024 * 1024
	syncRunTruncatedRetentionSeconds = 600
)

// RunApp runs an application synchronously and returns the exit code plus collected stdout.
// A reply the daemon reports truncated (X-Output-Truncated) is completed from the
// run's remaining pages, and the run instance is removed.
// The exit code is derived from the X-Exit-Code response header when present; when the
// server omits the header, 0 is returned and is indistinguishable from a real exit code 0.
// Use RunAppChecked to tell the two cases apart, or RunAppWithContext to cap the output.
func (r *AppMeshClient) RunApp(app Application, maxTime int, lifecycle int) (int, string, error) {
	return r.RunAppWithContext(context.Background(), app, maxTime, lifecycle, SyncRunOptions{})
}

// RunAppWithContext is RunApp bounded by ctx and tuned by opts.
func (r *AppMeshClient) RunAppWithContext(ctx context.Context, app Application, maxTime int, lifecycle int,
	opts SyncRunOptions) (int, string, error) {
	exit, out, _, err := r.RunAppCheckedContext(ctx, app, maxTime, lifecycle, opts)
	return exit, out, err
}

// RunAppChecked runs an application synchronously like RunApp, but reports
// whether the exit code is authoritative: ok is true when the server returned a
// X-Exit-Code header (matching the Python SDK, where a missing header yields None).
func (r *AppMeshClient) RunAppChecked(app Application, maxTime int, lifecycle int) (exitCode int, stdout string,
	ok bool, err error) {
	return r.RunAppCheckedContext(context.Background(), app, maxTime, lifecycle, SyncRunOptions{})
}

// RunAppCheckedContext is RunAppChecked bounded by ctx and tuned by opts.
// A truncated reply (X-Output-Truncated, X-App-Name, X-Output-Position) is completed
// from the run's output endpoint, decoded once with the reply's charset, and the run is
// deleted best-effort. A daemon without these headers takes the single-response path.
func (r *AppMeshClient) RunAppCheckedContext(ctx context.Context, app Application, maxTime int, lifecycle int,
	opts SyncRunOptions) (exitCode int, stdout string, ok bool, err error) {
	appJson, err := json.Marshal(app)
	if err != nil {
		return 0, "", false, fmt.Errorf("failed to marshal application: %w", err)
	}
	q := url.Values{}
	q.Set("timeout", fmt.Sprintf("%d", maxTime))
	q.Set("lifecycle", fmt.Sprintf("%d", lifecycle))
	// One run endpoint serves both variants; sync=1 selects the blocking one.
	q.Set("sync", "1")
	code, raw, hdr, err := r.post("/appmesh/apps/run", q, nil, appJson)
	if err != nil {
		return 0, "", false, fmt.Errorf("run app sync request failed: %w", err)
	}
	if ec := hdr.Get(headerExitCode); ec != "" {
		if v, err2 := strconv.Atoi(ec); err2 == nil {
			exitCode, ok = v, true
		}
	}
	if code == http.StatusOK {
		if runName := hdr.Get("X-App-Name"); runName != "" && hdr.Get("X-Output-Truncated") == "1" {
			stdout, err = r.readTruncatedRunOutput(ctx, raw, hdr, runName, opts.MaxOutputBytes)
			if err != nil {
				return exitCode, "", ok, err
			}
			return exitCode, stdout, ok, nil
		}
		if opts.MaxOutputBytes > 0 && int64(len(raw)) > opts.MaxOutputBytes {
			return exitCode, "", ok, fmt.Errorf("run app sync output exceeds MaxOutputBytes=%d (%d bytes)",
				opts.MaxOutputBytes, len(raw))
		}
		return exitCode, string(raw), ok, nil
	}
	stdout = string(raw)
	return exitCode, stdout, ok, newAPIError("sync run", code, stdout)
}

// readTruncatedRunOutput pages from a full sync run reply: the position advances by
// raw bytes, a short page ends the output, and an exceeded maxOutputBytes keeps the run.
func (r *AppMeshClient) readTruncatedRunOutput(ctx context.Context, first []byte, hdr http.Header, runName string,
	maxOutputBytes int64) (string, error) {
	position, err := strconv.ParseInt(hdr.Get(headerOutputPosition), 10, 64)
	if err != nil {
		return "", fmt.Errorf("truncated sync run reply carries no valid %s header: %v", headerOutputPosition, err)
	}
	content := make([]byte, 0, len(first)+syncRunOutputPageBytes)
	content = append(content, first...)
	// The ceiling is checked before paging and after every page, the short final one included.
	overCeiling := func() error {
		if maxOutputBytes > 0 && int64(len(content)) > maxOutputBytes {
			return fmt.Errorf("run app sync output exceeds MaxOutputBytes=%d; the rest stays readable on "+
				"application '%s' for %d seconds", maxOutputBytes, runName, syncRunTruncatedRetentionSeconds)
		}
		return nil
	}
	if err := overCeiling(); err != nil {
		return "", err
	}
	for {
		q := url.Values{}
		q.Set("stdout_position", strconv.FormatInt(position, 10))
		pageCode, page, _, err := r.req.SendContext(ctx, http.MethodGet, fmt.Sprintf("/appmesh/apps/%s/output", runName), q,
			r.withNamespace(nil), nil)
		if err == nil && pageCode != http.StatusOK {
			err = newAPIError("get app output", pageCode, string(page))
		}
		if err != nil {
			return "", fmt.Errorf("failed to read sync run output at position %d: %w", position, err)
		}
		content = append(content, page...)
		position += int64(len(page))
		if err := overCeiling(); err != nil {
			return "", err
		}
		if len(page) < syncRunOutputPageBytes {
			break
		}
	}
	// best-effort cleanup, independent of the caller's context
	if _, err := r.deleteApp(context.Background(), runName, nil); err != nil {
		logf("failed to remove sync run application '%s': %v", runName, err)
	}
	return decodeSyncRunOutput(content, hdr.Get("Content-Type"))
}

// decodeSyncRunOutput converts concatenated output bytes to text with the charset
// of the Content-Type header; absent, UTF-8 and US-ASCII are returned as is.
func decodeSyncRunOutput(content []byte, contentType string) (string, error) {
	if contentType == "" {
		return string(content), nil
	}
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return "", fmt.Errorf("run app sync reply has an invalid Content-Type %q: %v", contentType, err)
	}
	if !strings.HasPrefix(mediaType, "text/") {
		return string(content), nil
	}
	switch strings.ToLower(params["charset"]) {
	case "", "utf-8", "utf8", "us-ascii":
		return string(content), nil
	}
	return "", fmt.Errorf("run app sync output charset %q is not supported", params["charset"])
}

// UploadFile uploads a local file to the remote server.
// When applyFileAttributes is true, local POSIX mode/owner/group metadata is sent in headers
// so the server can recreate permissions when supported.
// Optional UploadOptions replace an existing remote file; without them an
// existing destination answers 409 Conflict.
func (r *AppMeshClient) UploadFile(localFile, remoteFile string, applyFileAttributes bool, opts ...UploadOptions) error {
	// Default the remote filename to the local file's base name when omitted.
	if remoteFile == "" {
		remoteFile = filepath.Base(localFile)
	}
	if localFile == "" {
		return fmt.Errorf("local file path is required")
	}

	f, err := os.Open(localFile)
	if err != nil {
		return fmt.Errorf("failed to open local file: %w", err)
	}
	defer f.Close()

	// Plain-HTTP transport: POST streams the raw file bytes as the body.
	headers := map[string]string{headerFilePath: escapeRemoteFilePath(remoteFile)}
	applyUploadOptions(headers, opts)
	// POSIX metadata headers; the server recreates permissions and ownership.
	if applyFileAttributes {
		attrs, err := fileAttributes(localFile)
		if err != nil {
			return fmt.Errorf("failed to read file attributes of %q: %w", localFile, err)
		}
		for key, value := range attrs {
			headers[key] = value
		}
	}

	code, raw, respHdr, err := r.req.Send(http.MethodPost, "/appmesh/files", nil, r.withNamespace(headers), f)
	if err != nil {
		return fmt.Errorf("upload file request failed: %w", err)
	}
	if code != http.StatusOK && code != http.StatusCreated {
		return newAPIError("upload", code, string(raw))
	}
	// A 200 JSON status reply means a legacy daemon stored nothing.
	if code == http.StatusOK && strings.Contains(strings.ToLower(respHdr.Get("Content-Type")), "json") &&
		strings.Contains(string(raw), "\"message\"") {
		return fmt.Errorf("file upload is not supported by this server surface (legacy reply without storage)")
	}
	return nil
}

// DownloadFile downloads a remote file to local path.
// When applyFileAttributes is true, POSIX mode/owner/group metadata from response headers is
// applied locally on a best-effort basis.
func (r *AppMeshClient) DownloadFile(remoteFile, localFile string, applyFileAttributes bool) error {
	// Default the local filename to the remote file's base name when omitted.
	if localFile == "" {
		localFile = filepath.Base(remoteFile)
	}
	if remoteFile == "" {
		return fmt.Errorf("remote file path is required")
	}

	// Plain-HTTP transport: GET answers the file bytes.
	headers := map[string]string{headerFilePath: escapeRemoteFilePath(remoteFile)}
	code, body, respHdr, err := r.getStream("/appmesh/files", nil, headers)
	if err != nil {
		return fmt.Errorf("download request failed: %w", err)
	}
	defer body.Close()
	// A JSON reply without Content-Disposition is a legacy placeholder, not content.
	if code == http.StatusOK && respHdr.Get("Content-Disposition") == "" &&
		strings.Contains(strings.ToLower(respHdr.Get("Content-Type")), "json") {
		return fmt.Errorf("file download is not supported by this server surface (legacy reply without content)")
	}
	if code != http.StatusOK {
		raw, _ := io.ReadAll(body) // error responses are small
		return newAPIError("download", code, string(raw))
	}
	out, err := os.Create(localFile)
	if err != nil {
		return fmt.Errorf("failed to create local file: %w", err)
	}
	defer out.Close()
	if _, err := io.Copy(out, body); err != nil {
		return fmt.Errorf("failed to write file data: %w", err)
	}

	if applyFileAttributes {
		_ = ApplyFileAttributes(localFile, respHdr)
	}

	return nil
}

// GetConfig retrieves the current App Mesh configuration as the daemon's raw
// JSON document (schema is daemon-owned).
func (r *AppMeshClient) GetConfig() (map[string]interface{}, error) {
	code, raw, _, err := r.get("/appmesh/config", nil, nil)
	if err != nil {
		return nil, fmt.Errorf("view config request failed: %w", err)
	}
	if code != http.StatusOK {
		return nil, newAPIError("view config", code, string(raw))
	}
	cfg := map[string]interface{}{}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("failed to unmarshal config: %w", err)
	}
	return cfg, nil
}

// SetConfig updates the App Mesh configuration and returns the new configuration.
// Input and return value are the daemon's raw JSON config document (see GetConfig).
func (r *AppMeshClient) SetConfig(config map[string]interface{}) (map[string]interface{}, error) {
	if config == nil {
		return nil, fmt.Errorf("config JSON is required")
	}

	body, err := json.Marshal(config)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal config: %w", err)
	}
	code, raw, err := r.put("/appmesh/config", nil, nil, body)
	if err != nil {
		return nil, fmt.Errorf("set config request failed: %w", err)
	}
	if code == http.StatusOK {
		out := map[string]interface{}{}
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, fmt.Errorf("failed to unmarshal config response: %w", err)
		}
		return out, nil
	}
	return nil, newAPIError("set config", code, string(raw))
}

// SetLogLevel updates the application log level and returns the new level.
func (r *AppMeshClient) SetLogLevel(level string) (string, error) {
	if level == "" {
		return "", fmt.Errorf("log level is required")
	}

	cfg := map[string]interface{}{
		"BaseConfig": map[string]interface{}{
			"LogLevel": level,
		},
	}
	body, err := json.Marshal(cfg)
	if err != nil {
		return "", fmt.Errorf("failed to marshal log level config: %w", err)
	}
	code, raw, err := r.put("/appmesh/config", nil, nil, body)
	if err != nil {
		return "", fmt.Errorf("set log level request failed: %w", err)
	}
	if code == http.StatusOK {
		resp := map[string]interface{}{}
		if err := json.Unmarshal(raw, &resp); err != nil {
			return "", fmt.Errorf("failed to unmarshal set log level response: %w", err)
		}
		baseCfg, ok := resp["BaseConfig"].(map[string]interface{})
		if !ok {
			return "", fmt.Errorf("set log level response missing BaseConfig: %s", string(raw))
		}
		newLevel, ok := baseCfg["LogLevel"].(string)
		if !ok {
			return "", fmt.Errorf("set log level response missing BaseConfig.LogLevel: %s", string(raw))
		}
		return newLevel, nil
	}
	return "", newAPIError("set log level", code, string(raw))
}

// GetMetrics retrieves Prometheus metrics text from the server.
func (r *AppMeshClient) GetMetrics() (string, error) {
	code, raw, _, err := r.get("/appmesh/metrics", nil, nil)
	if err != nil {
		return "", fmt.Errorf("get metrics request failed: %w", err)
	}
	if code == http.StatusOK {
		return string(raw), nil
	}
	return "", newAPIError("get metrics", code, string(raw))
}

// ListPrincipals returns App Mesh authorization overlays keyed by immutable principal ID.
func (r *AppMeshClient) ListPrincipals() (map[string]interface{}, error) {
	code, raw, _, err := r.get("/appmesh/principals", nil, nil)
	if err != nil {
		return nil, fmt.Errorf("list principals request failed: %w", err)
	}
	if code != http.StatusOK {
		return nil, newAPIError("list principals", code, string(raw))
	}
	principals := map[string]interface{}{}
	if err := json.Unmarshal(raw, &principals); err != nil {
		return nil, fmt.Errorf("failed to unmarshal principals: %w", err)
	}
	return principals, nil
}

// UpdatePrincipal creates or replaces an App Mesh authorization overlay. It does
// not create or modify an identity-provider account.
func (r *AppMeshClient) UpdatePrincipal(principalID string, policy map[string]interface{}) (bool, error) {
	if strings.TrimSpace(principalID) == "" || policy == nil {
		return false, fmt.Errorf("principal ID and policy are required")
	}
	body, err := json.Marshal(policy)
	if err != nil {
		return false, fmt.Errorf("failed to marshal principal policy: %w", err)
	}
	code, raw, _, err := r.patch("/appmesh/principals/"+url.PathEscape(principalID), nil, nil, body)
	if err != nil {
		return false, fmt.Errorf("update principal request failed: %w", err)
	}
	if code != http.StatusOK {
		return false, newAPIError("update principal", code, string(raw))
	}
	return true, nil
}

// DeletePrincipal removes only the Engine authorization overlay.
func (r *AppMeshClient) DeletePrincipal(principalID string) (bool, error) {
	if strings.TrimSpace(principalID) == "" {
		return false, fmt.Errorf("principal ID is required")
	}
	code, raw, _, err := r.req.Send(http.MethodDelete, "/appmesh/principals/"+url.PathEscape(principalID), nil,
		r.withNamespace(nil), nil)
	if err != nil {
		return false, fmt.Errorf("delete principal request failed: %w", err)
	}
	if code != http.StatusNoContent && code != http.StatusOK {
		return false, newAPIError("delete principal", code, string(raw))
	}
	return true, nil
}

// GetEffectivePermissions returns effective permissions for the current principal.
func (r *AppMeshClient) GetEffectivePermissions() ([]string, error) {
	code, raw, _, err := r.get("/appmesh/principals/self/permissions", nil, nil)
	if err != nil {
		return nil, fmt.Errorf("get effective permissions request failed: %w", err)
	}
	if code != http.StatusOK {
		return nil, newAPIError("get effective permissions", code, string(raw))
	}
	var permissions []string
	if err := json.Unmarshal(raw, &permissions); err != nil {
		return nil, fmt.Errorf("failed to unmarshal effective permissions: %w", err)
	}
	return permissions, nil
}

// ListPermissions retrieves all available permissions in the system.
func (r *AppMeshClient) ListPermissions() ([]string, error) {
	code, raw, _, err := r.get("/appmesh/permissions", nil, nil)
	if err != nil {
		return nil, fmt.Errorf("view permissions request failed: %w", err)
	}
	if code != http.StatusOK {
		return nil, newAPIError("view permissions", code, string(raw))
	}
	var perms []string
	if err := json.Unmarshal(raw, &perms); err != nil {
		return nil, fmt.Errorf("failed to unmarshal permissions: %w", err)
	}
	return perms, nil
}

// ListRoles retrieves all roles with their permission definitions.
// The returned map has role names as keys and slices of permission strings as values.
func (r *AppMeshClient) ListRoles() (map[string][]string, error) {
	code, raw, _, err := r.get("/appmesh/roles", nil, nil)
	if err != nil {
		return nil, fmt.Errorf("view roles request failed: %w", err)
	}
	if code != http.StatusOK {
		return nil, newAPIError("list roles", code, string(raw))
	}
	roles := map[string][]string{}
	if err := json.Unmarshal(raw, &roles); err != nil {
		return nil, fmt.Errorf("failed to unmarshal roles: %w", err)
	}
	return roles, nil
}

// UpdateRole creates or updates a role with specified permissions.
func (r *AppMeshClient) UpdateRole(roleName string, rolePerm []string) (bool, error) {
	if roleName == "" {
		return false, fmt.Errorf("role name is required")
	}

	body, err := json.Marshal(rolePerm)
	if err != nil {
		return false, fmt.Errorf("failed to marshal role permissions: %w", err)
	}
	code, _, err := r.put(fmt.Sprintf("/appmesh/roles/%s", roleName), nil, nil, body)
	if err != nil {
		return false, fmt.Errorf("update role request failed: %w", err)
	}
	if code != http.StatusOK {
		return false, newAPIErrorText("update role", code, "", fmt.Sprintf("update role failed with status %d", code))
	}
	return true, nil
}

// DeleteRole removes a role from the system.
func (r *AppMeshClient) DeleteRole(roleName string) (bool, error) {
	if roleName == "" {
		return false, fmt.Errorf("role name is required")
	}

	code, _, err := r.delete(fmt.Sprintf("/appmesh/roles/%s", roleName), nil)
	if err != nil {
		return false, fmt.Errorf("delete role request failed: %w", err)
	}
	if code != http.StatusOK {
		return false, newAPIErrorText("delete role", code, "", fmt.Sprintf("delete role failed with status %d", code))
	}
	return true, nil
}

// UpdateLabel creates or updates a label with the specified name and value.
func (r *AppMeshClient) UpdateLabel(labelName string, labelValue string) (bool, error) {
	if labelName == "" {
		return false, fmt.Errorf("label name is required")
	}

	q := url.Values{}
	q.Set("value", labelValue)
	code, raw, err := r.put(fmt.Sprintf("/appmesh/labels/%s", url.PathEscape(labelName)), q, nil, nil)
	if err != nil {
		return false, fmt.Errorf("update label request failed: %w", err)
	}
	if code != http.StatusOK {
		return false, newAPIError("update label", code, string(raw))
	}
	return true, nil
}

// DeleteLabel removes a label from the system.
func (r *AppMeshClient) DeleteLabel(labelName string) (bool, error) {
	if labelName == "" {
		return false, fmt.Errorf("label name is required")
	}

	code, raw, err := r.delete(fmt.Sprintf("/appmesh/labels/%s", url.PathEscape(labelName)), nil)
	if err != nil {
		return false, fmt.Errorf("delete label request failed: %w", err)
	}
	if code != http.StatusOK {
		return false, newAPIError("delete label", code, string(raw))
	}
	return true, nil
}

// Close the client and release resources.
func (r *AppMeshClient) Close() {
	r.req.Close()
}

// getForwardTo returns the current forward target host in a thread-safe manner.
func (r *AppMeshClient) getForwardTo() string {
	return r.req.getForwardTo()
}

// updateForwardTo sets the forward target host in a thread-safe manner.
func (r *AppMeshClient) updateForwardTo(host string) {
	r.req.setForwardTo(host)
}

func (r *AppMeshClient) get(path string, params url.Values, headers map[string]string) (int, []byte, http.Header, error) {
	return r.req.Send(http.MethodGet, path, params, r.withNamespace(headers), nil)
}

// streamingRequester is implemented by transports that can stream a response body (HTTP).
type streamingRequester interface {
	getStream(apiPath string, queries url.Values, headers map[string]string) (int, io.ReadCloser, http.Header, error)
}

// getStream performs a GET request returning the response body as a stream when the
// transport supports it (HTTP); other transports fall back to the buffered response.
// The caller must close the returned body.
func (r *AppMeshClient) getStream(path string, params url.Values, headers map[string]string) (int, io.ReadCloser,
	http.Header, error) {
	if s, ok := r.req.(streamingRequester); ok {
		return s.getStream(path, params, r.withNamespace(headers))
	}
	code, raw, hdr, err := r.req.Send(http.MethodGet, path, params, r.withNamespace(headers), nil)
	if err != nil {
		return code, nil, hdr, err
	}
	return code, io.NopCloser(bytes.NewReader(raw)), hdr, nil
}

// withJSONContentType returns headers with Content-Type: application/json set
// for a non-empty JSON body, so the daemon does not have to sniff the body.
// A caller-supplied Content-Type (e.g. multipart upload) is left untouched.
func withJSONContentType(headers map[string]string, body []byte) map[string]string {
	if len(body) == 0 || headers["Content-Type"] != "" {
		return headers
	}
	withCT := make(map[string]string, len(headers)+1)
	for k, v := range headers {
		withCT[k] = v
	}
	withCT["Content-Type"] = "application/json"
	return withCT
}

func (r *AppMeshClient) put(path string, params url.Values, headers map[string]string, body []byte) (int, []byte, error) {
	code, raw, _, err := r.req.Send(http.MethodPut, path, params,
		withJSONContentType(r.withNamespace(headers), body), bytes.NewBuffer(body))
	return code, raw, err
}

func (r *AppMeshClient) post(path string, params url.Values, headers map[string]string, body []byte) (int, []byte,
	http.Header, error) {
	return r.req.Send(http.MethodPost, path, params,
		withJSONContentType(r.withNamespace(headers), body), bytes.NewBuffer(body))
}

// patch issues a PATCH request (http.MethodPatch), e.g. the principal overlay
// update; the body is sent as JSON when non-empty.
func (r *AppMeshClient) patch(path string, params url.Values, headers map[string]string, body []byte) (int, []byte,
	http.Header, error) {
	return r.req.Send(http.MethodPatch, path, params,
		withJSONContentType(r.withNamespace(headers), body), bytes.NewBuffer(body))
}

func (r *AppMeshClient) delete(path string, params url.Values) (int, []byte, error) {
	code, raw, _, err := r.req.Send(http.MethodDelete, path, params, r.withNamespace(nil), nil)
	return code, raw, err
}
