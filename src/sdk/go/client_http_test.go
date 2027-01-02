package appmesh

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func requireBearerToken(t *testing.T) string {
	t.Helper()
	token := os.Getenv("APPMESH_BEARER_TOKEN")
	if token == "" {
		t.Skip("APPMESH_BEARER_TOKEN is required for live integration tests")
	}
	return token
}

func TestBearerTokenIsInMemoryOnly(t *testing.T) {
	client, err := NewHTTPClient(Option{InsecureSkipVerify: true})
	require.NoError(t, err)
	defer client.Close()

	require.Empty(t, client.GetToken())
	client.SetToken("test-only-placeholder")
	require.Equal(t, "test-only-placeholder", client.GetToken())
	client.ClearToken()
	require.Empty(t, client.GetToken())

	httpRequester, ok := client.req.(*HTTPRequester)
	require.True(t, ok)
	require.Nil(t, httpRequester.httpClient.Jar, "bearer-only clients must not retain cookies")
}

type fakeRequester struct {
	status int
	body   string
	header http.Header
	sent   []fakeSentRequest
}

type fakeSentRequest struct {
	method  string
	path    string
	queries map[string]string
	header  map[string]string
	body    string
}

func (f *fakeRequester) capture(method string, apiPath string, queries url.Values, headers map[string]string,
	body string) {
	copied := make(map[string]string, len(headers))
	for k, v := range headers {
		copied[k] = v
	}
	queryCopy := make(map[string]string, len(queries))
	for k := range queries {
		queryCopy[k] = queries.Get(k)
	}
	f.sent = append(f.sent, fakeSentRequest{method: method, path: apiPath, queries: queryCopy, header: copied,
		body: body})
}

func (f *fakeRequester) Send(method string, apiPath string, queries url.Values, headers map[string]string,
	body io.Reader) (int, []byte, http.Header, error) {
	return f.SendContext(context.Background(), method, apiPath, queries, headers, body)
}

func (f *fakeRequester) SendContext(ctx context.Context, method string, apiPath string, queries url.Values,
	headers map[string]string, body io.Reader) (int, []byte, http.Header, error) {
	var raw []byte
	if body != nil {
		raw, _ = io.ReadAll(body)
	}
	f.capture(method, apiPath, queries, headers, string(raw))
	if f.header == nil {
		return f.status, []byte(f.body), http.Header{}, nil
	}
	return f.status, []byte(f.body), f.header, nil
}

func (f *fakeRequester) Close()                          {}
func (f *fakeRequester) handleTokenUpdate(string)        {}
func (f *fakeRequester) setToken(string)                 {}
func (f *fakeRequester) getAccessToken() string          { return "" }
func (f *fakeRequester) setTokenProvider(TokenProvider)  {}
func (f *fakeRequester) getTokenProvider() TokenProvider { return nil }
func (f *fakeRequester) setForwardTo(string)             {}
func (f *fakeRequester) getForwardTo() string            { return "" }
func (f *fakeRequester) setRequestSigner(*requestSigner) {}

func newFakeClient(status int, body string) (*AppMeshClient, *fakeRequester) {
	fake := &fakeRequester{status: status, body: body}
	return &AppMeshClient{req: fake}, fake
}

func TestRunAppNowaitRequiresNameInResponse(t *testing.T) {
	for _, body := range []string{
		`{"process_uuid":"proc-1"}`,
		`{"name":123,"process_uuid":"proc-1"}`,
	} {
		client, _ := newFakeClient(http.StatusOK, body)
		run, err := client.RunAppNowait(Application{Name: "app1"}, 60, 0)
		require.Error(t, err, "body %s must not produce a runnable AppRun", body)
		assert.Nil(t, run)
		assert.Contains(t, err.Error(), "missing app name")
	}

	client, _ := newFakeClient(http.StatusOK, `{"name":"app-123","process_uuid":"proc-1"}`)
	run, err := client.RunAppNowait(Application{Name: "app1"}, 60, 0)
	require.NoError(t, err)
	require.NotNil(t, run)
	assert.Equal(t, "app-123", run.AppName)
	assert.Equal(t, "proc-1", run.ProcUid)
}

func TestSetLogLevelSuccessIsNotAnError(t *testing.T) {
	client, _ := newFakeClient(http.StatusOK, `{"BaseConfig":{"LogLevel":"DEBUG"}}`)
	level, err := client.SetLogLevel("DEBUG")
	require.NoError(t, err)
	assert.Equal(t, "DEBUG", level)

	for _, body := range []string{`{}`, `{"BaseConfig":{"LogLevel":1}}`} {
		client, _ := newFakeClient(http.StatusOK, body)
		_, err := client.SetLogLevel("DEBUG")
		require.Error(t, err, "body %s must not parse as a confirmed level", body)
		var apiErr *APIError
		assert.False(t, errors.As(err, &apiErr), "a 200 response must not be reported as an APIError: %v", err)
	}

	client, _ = newFakeClient(http.StatusBadRequest, `{"error":"bad level"}`)
	_, err = client.SetLogLevel("DEBUG")
	require.Error(t, err)
	var apiErr *APIError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusBadRequest, apiErr.StatusCode)
}

func TestCancelTaskStatusSemantics(t *testing.T) {
	client, _ := newFakeClient(http.StatusOK, "")
	cancelled, err := client.CancelTask("app1")
	require.NoError(t, err)
	assert.True(t, cancelled)

	for _, status := range []int{http.StatusAlreadyReported, http.StatusNotFound} {
		client, _ := newFakeClient(status, "")
		cancelled, err := client.CancelTask("app1")
		require.NoError(t, err, "status %d must not be an error", status)
		assert.False(t, cancelled)
	}

	client, _ = newFakeClient(http.StatusInternalServerError, "boom")
	cancelled, err = client.CancelTask("app1")
	require.Error(t, err)
	assert.False(t, cancelled)
	var apiErr *APIError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusInternalServerError, apiErr.StatusCode)
}

func TestRunAppExitCodePresence(t *testing.T) {
	client, fake := newFakeClient(http.StatusOK, "out")
	fake.header = http.Header{"X-Exit-Code": []string{"3"}}
	exit, out, err := client.RunApp(Application{Name: "app1"}, 10, 20)
	require.NoError(t, err)
	assert.Equal(t, 3, exit)
	assert.Equal(t, "out", out)

	client, fake = newFakeClient(http.StatusOK, "out")
	fake.header = http.Header{"X-Exit-Code": []string{"0"}}
	exit, _, ok, err := client.RunAppChecked(Application{Name: "app1"}, 10, 20)
	require.NoError(t, err)
	assert.True(t, ok, "an explicit 0 exit code must be reported as present")
	assert.Equal(t, 0, exit)

	client, _ = newFakeClient(http.StatusOK, "out")
	exit, out, ok, err = client.RunAppChecked(Application{Name: "app1"}, 10, 20)
	require.NoError(t, err)
	assert.False(t, ok, "a missing X-Exit-Code header must not be conflated with exit code 0")
	assert.Equal(t, 0, exit)
	assert.Equal(t, "out", out)

	client, _ = newFakeClient(http.StatusOK, "out")
	exit, _, err = client.RunApp(Application{Name: "app1"}, 10, 20)
	require.NoError(t, err)
	assert.Equal(t, 0, exit, "RunApp keeps its legacy zero-default behavior")
}

func TestJSONBodyContentType(t *testing.T) {
	client, fake := newFakeClient(http.StatusOK, `{"name":"app1"}`)
	_, err := client.RegisterApp(Application{Name: "app1"})
	require.NoError(t, err)
	require.Len(t, fake.sent, 1)
	assert.Equal(t, http.MethodPut, fake.sent[0].method)
	assert.Equal(t, "application/json", fake.sent[0].header["Content-Type"])

	client, fake = newFakeClient(http.StatusOK, `{"BaseConfig":{"LogLevel":"INFO"}}`)
	_, err = client.SetLogLevel("INFO")
	require.NoError(t, err)
	require.Len(t, fake.sent, 1)
	assert.Equal(t, http.MethodPut, fake.sent[0].method)
	assert.Equal(t, "application/json", fake.sent[0].header["Content-Type"])

	client, fake = newFakeClient(http.StatusOK, "result")
	_, err = client.RunTask("app1", `{"any":"payload"}`, 5)
	require.NoError(t, err)
	require.Len(t, fake.sent, 1)
	assert.Equal(t, "", fake.sent[0].header["Content-Type"])

	client, fake = newFakeClient(http.StatusOK, "")
	_, err = client.EnableApp("app1")
	require.NoError(t, err)
	require.Len(t, fake.sent, 1)
	assert.Equal(t, "", fake.sent[0].header["Content-Type"])
}

func TestRegisterAppOmitsUnsetEnabled(t *testing.T) {
	cmd := "echo hi"
	wire, err := json.Marshal(Application{Name: "app1", Command: &cmd})
	require.NoError(t, err)
	assert.NotContains(t, string(wire), "enabled", "an unset Enabled must stay off the wire: %s", wire)

	decodeEnabled := func(wire []byte) *bool {
		var fields map[string]interface{}
		require.NoError(t, json.Unmarshal(wire, &fields))
		value, present := fields["enabled"]
		if !present {
			return nil
		}
		require.IsType(t, false, value)
		enabled := value.(bool)
		return &enabled
	}

	disabled := false
	wire, err = json.Marshal(Application{Name: "app1", Command: &cmd, Enabled: &disabled})
	require.NoError(t, err)
	if value := decodeEnabled(wire); value == nil || *value {
		t.Fatal("an explicit Enabled=false must serialize as false")
	}

	enabled := true
	wire, err = json.Marshal(Application{Name: "app1", Command: &cmd, Enabled: &enabled})
	require.NoError(t, err)
	if value := decodeEnabled(wire); value == nil || !*value {
		t.Fatal("an explicit Enabled=true must serialize as true")
	}
}

type fakeRefreshProvider struct {
	mu           sync.Mutex
	token        string
	refreshCount int
	rejected     []string
}

func (f *fakeRefreshProvider) AccessToken() (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.token, nil
}

func (f *fakeRefreshProvider) CanRefresh() bool { return true }

func (f *fakeRefreshProvider) RefreshAccessToken(rejectedToken string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.refreshCount++
	f.rejected = append(f.rejected, rejectedToken)
	f.token = "fresh-token"
	return f.token, nil
}

func (f *fakeRefreshProvider) Clear() {}

func TestTokenProviderRefreshesOn401(t *testing.T) {
	var mu sync.Mutex
	var authHeaders []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		authHeaders = append(authHeaders, r.Header.Get("Authorization"))
		attempt := len(authHeaders)
		mu.Unlock()
		if attempt == 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"BaseConfig":{"LogLevel":"DEBUG"}}`))
	}))
	defer server.Close()

	provider := &fakeRefreshProvider{token: "stale-token"}
	client, err := NewHTTPClient(Option{AppMeshURI: server.URL, TokenProvider: provider})
	require.NoError(t, err)
	defer client.Close()

	level, err := client.SetLogLevel("DEBUG")
	require.NoError(t, err)
	assert.Equal(t, "DEBUG", level)

	provider.mu.Lock()
	defer provider.mu.Unlock()
	assert.Equal(t, 1, provider.refreshCount, "refresh must happen exactly once")
	assert.Equal(t, []string{"stale-token"}, provider.rejected)

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, authHeaders, 2)
	assert.Equal(t, "Bearer stale-token", authHeaders[0])
	assert.Equal(t, "Bearer fresh-token", authHeaders[1])
}

func TestStaticTokenProviderDoesNotRetryOn401(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()

	provider, err := NewStaticTokenProvider("static-token")
	require.NoError(t, err)
	client, err := NewHTTPClient(Option{AppMeshURI: server.URL, TokenProvider: provider})
	require.NoError(t, err)
	defer client.Close()

	_, err = client.ListLabels()
	require.Error(t, err)
	var apiErr *APIError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusUnauthorized, apiErr.StatusCode)
	assert.Equal(t, 1, requests, "a static provider must not trigger a retry")
}

type failingRefreshProvider struct{ token string }

func (f *failingRefreshProvider) AccessToken() (string, error) { return f.token, nil }
func (f *failingRefreshProvider) CanRefresh() bool             { return true }
func (f *failingRefreshProvider) RefreshAccessToken(rejectedToken string) (string, error) {
	return "", errors.New("refresh token rejected (invalid_grant)")
}
func (f *failingRefreshProvider) Clear() {}

func TestTokenProviderRefreshFailureReturnsError(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()

	client, err := NewHTTPClient(Option{AppMeshURI: server.URL,
		TokenProvider: &failingRefreshProvider{token: "stale-token"}})
	require.NoError(t, err)
	defer client.Close()

	_, err = client.ListLabels()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid_grant")
	assert.Equal(t, 1, requests, "a failed refresh must not replay the request")
}

func TestNewStaticTokenProviderRejectsEmptyToken(t *testing.T) {
	for _, token := range []string{"", "   "} {
		provider, err := NewStaticTokenProvider(token)
		require.Error(t, err, "token %q must be rejected", token)
		assert.Nil(t, provider)
	}

	provider, err := NewStaticTokenProvider("  padded-token  ")
	require.NoError(t, err)
	token, err := provider.AccessToken()
	require.NoError(t, err)
	assert.Equal(t, "padded-token", token)
	assert.False(t, provider.CanRefresh())

	provider.Clear()
	_, err = provider.AccessToken()
	require.Error(t, err, "a cleared provider must not yield a token")
}

func TestSetTokenReplacesProvider(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()

	provider := &fakeRefreshProvider{token: "stale-token"}
	client, err := NewHTTPClient(Option{AppMeshURI: server.URL, TokenProvider: provider})
	require.NoError(t, err)
	defer client.Close()

	client.SetToken("static-token")
	_, err = client.ListLabels()
	require.Error(t, err)
	var apiErr *APIError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusUnauthorized, apiErr.StatusCode)
	assert.Equal(t, 1, requests)
	assert.Equal(t, 0, provider.refreshCount)
}

func httpSigner(t *testing.T, c *AppMeshClient) *requestSigner {
	t.Helper()
	hr, ok := c.req.(*HTTPRequester)
	require.True(t, ok, "expected an HTTP-transport requester")
	return hr.getRequestSigner()
}

func TestWithRequestSignatureRejectsIncompleteCredentials(t *testing.T) {
	client, err := NewHTTPClient(Option{InsecureSkipVerify: true})
	require.NoError(t, err)
	defer client.Close()

	err = client.WithRequestSignature(testKeyID, "")
	require.Error(t, err, "an empty secret must not enable signing")
	assert.Nil(t, httpSigner(t, client))

	require.NoError(t, client.WithRequestSignature(testKeyID, testSecret))
	require.NotNil(t, httpSigner(t, client))

	require.NoError(t, client.WithRequestSignature("", ""))
	assert.Nil(t, httpSigner(t, client), "an empty key ID must disable signing")
}

func TestNewHTTPClientRejectsPartialSignatureOption(t *testing.T) {
	_, err := NewHTTPClient(Option{InsecureSkipVerify: true, RequestSignatureKeyID: testKeyID})
	require.Error(t, err, "key ID without secret must fail construction")

	_, err = NewHTTPClient(Option{InsecureSkipVerify: true, RequestSignatureSecret: testSecret})
	require.Error(t, err, "secret without key ID must fail construction")

	client, err := NewHTTPClient(Option{InsecureSkipVerify: true, RequestSignatureKeyID: testKeyID,
		RequestSignatureSecret: testSecret})
	require.NoError(t, err, "a complete pair must construct")
	defer client.Close()
	require.NotNil(t, httpSigner(t, client))
}

func TestUploadFileOverwriteHeader(t *testing.T) {
	src := filepath.Join(t.TempDir(), "local.txt")
	require.NoError(t, os.WriteFile(src, []byte("payload"), 0o600))

	client, fake := newFakeClient(http.StatusOK, `{"status":"success"}`)

	require.NoError(t, client.UploadFile(src, "/remote/file.txt", false, UploadOptions{Overwrite: true}))
	require.NotEmpty(t, fake.sent)
	assert.Equal(t, "true", fake.sent[0].header["X-File-Overwrite"])

	fake.sent = nil
	require.NoError(t, client.UploadFile(src, "/remote/file.txt", false))
	require.NotEmpty(t, fake.sent)
	_, present := fake.sent[0].header["X-File-Overwrite"]
	assert.False(t, present, "default upload must not send the overwrite header")
}

func TestResolveDefaultCAFileWith(t *testing.T) {
	makeEnv := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}
	makeExists := func(paths ...string) func(string) bool {
		set := make(map[string]bool, len(paths))
		for _, p := range paths {
			set[p] = true
		}
		return func(p string) bool { return set[p] }
	}

	t.Run("APPMESH_CA wins and trims whitespace without probing", func(t *testing.T) {
		got := resolveDefaultCAFileWith(
			makeEnv(map[string]string{
				"APPMESH_CA":       "  /custom/ca.pem \t",
				"APPMESH_WORK_DIR": "/work",
				"APPMESH_HOME":     "/home",
			}),
			false,
			makeExists("/work/ssl/ca.pem"),
		)
		assert.Equal(t, "/custom/ca.pem", got)
	})

	t.Run("whitespace-only APPMESH_CA falls through to APPMESH_WORK_DIR", func(t *testing.T) {
		workCA := filepath.Join("/work", "ssl", "ca.pem")
		got := resolveDefaultCAFileWith(
			makeEnv(map[string]string{
				"APPMESH_CA":       "   ",
				"APPMESH_WORK_DIR": " /work ",
				"APPMESH_HOME":     "/home",
			}),
			false,
			makeExists(workCA, filepath.Join("/home", "work", "ssl", "ca.pem")),
		)
		assert.Equal(t, workCA, got)
	})

	t.Run("APPMESH_HOME work/ssl/ca.pem precedes ssl/ca.pem", func(t *testing.T) {
		homeWorkCA := filepath.Join("/home", "work", "ssl", "ca.pem")
		homeLegacyCA := filepath.Join("/home", "ssl", "ca.pem")
		env := makeEnv(map[string]string{"APPMESH_HOME": " /home "})
		assert.Equal(t, homeWorkCA, resolveDefaultCAFileWith(env, false, makeExists(homeWorkCA, homeLegacyCA)))
		assert.Equal(t, homeLegacyCA, resolveDefaultCAFileWith(env, false, makeExists(homeLegacyCA)))
	})

	t.Run("Unix platform default ordering", func(t *testing.T) {
		env := makeEnv(nil)
		assert.Equal(t, "/opt/appmesh/work/ssl/ca.pem",
			resolveDefaultCAFileWith(env, false, makeExists("/opt/appmesh/work/ssl/ca.pem", "/opt/appmesh/ssl/ca.pem")))
		assert.Equal(t, "/opt/appmesh/ssl/ca.pem",
			resolveDefaultCAFileWith(env, false, makeExists("/opt/appmesh/ssl/ca.pem")))
	})

	t.Run("Windows platform default ordering", func(t *testing.T) {
		env := makeEnv(nil)
		assert.Equal(t, "c:/local/appmesh/work/ssl/ca.pem",
			resolveDefaultCAFileWith(env, true, makeExists("c:/local/appmesh/work/ssl/ca.pem", "c:/local/appmesh/ssl/ca.pem")))
		assert.Equal(t, "c:/local/appmesh/ssl/ca.pem",
			resolveDefaultCAFileWith(env, true, makeExists("c:/local/appmesh/ssl/ca.pem")))
	})

	t.Run("falls back to system trust store when none exist", func(t *testing.T) {
		got := resolveDefaultCAFileWith(makeEnv(nil), false, makeExists())
		assert.Equal(t, caSystemTrust, got)
	})
}

func TestDefaultCADiscoveryDynamicAndFailClosed(t *testing.T) {
	missingCA := filepath.Join(t.TempDir(), "does-not-exist.pem")
	t.Setenv("APPMESH_CA", " "+missingCA+" ")
	t.Setenv("APPMESH_WORK_DIR", "")
	t.Setenv("APPMESH_HOME", "")

	_, err := NewHTTPClient(Option{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "CA path not found")

	c1, err := NewHTTPClient(Option{InsecureSkipVerify: true})
	require.NoError(t, err)
	defer c1.Close()
	assert.Equal(t, InsecureCAPath, c1.sslCAFile)

	empty := ""
	_, err = NewHTTPClient(Option{SSLTrustedCA: &empty})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "CA path not found")
	blank := "   "
	_, err = NewHTTPClient(Option{SSLTrustedCA: &blank})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "CA path not found")
	c2, err := NewHTTPClient(Option{SSLTrustedCA: &empty, InsecureSkipVerify: true})
	require.NoError(t, err)
	defer c2.Close()
	assert.Equal(t, InsecureCAPath, c2.sslCAFile)

	otherMissing := filepath.Join(t.TempDir(), "other-missing.pem")
	t.Setenv("APPMESH_CA", otherMissing)
	assert.Equal(t, otherMissing, resolveDefaultCAFile())
}

func TestEmptySSLTrustedCAFallsBackToAutoDiscovery(t *testing.T) {
	t.Setenv("APPMESH_CA", "")
	t.Setenv("APPMESH_WORK_DIR", "")
	t.Setenv("APPMESH_HOME", "")
	for _, ca := range []string{"", "  "} {
		value := ca
		c, err := NewHTTPClient(Option{SSLTrustedCA: &value})
		require.NoError(t, err)
		assert.Equal(t, resolveDefaultCAFile(), c.sslCAFile)
		assert.NotEqual(t, "", c.sslCAFile, "empty CA must not disable verification")
		c.Close()
	}
}

func TestExplicitSSLTrustedCAOutranksDefaultDiscovery(t *testing.T) {
	t.Setenv("APPMESH_CA", filepath.Join(t.TempDir(), "env-missing.pem"))
	explicit := filepath.Join(t.TempDir(), "explicit-missing.pem")
	_, err := NewHTTPClient(Option{SSLTrustedCA: &explicit})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "CA path not found: "+explicit)
}

func TestLowLevelEmptyCAPathUsesAutoDiscoveryAndSentinelSkips(t *testing.T) {
	t.Setenv("APPMESH_CA", filepath.Join(t.TempDir(), "missing.pem"))
	t.Setenv("APPMESH_WORK_DIR", "")
	t.Setenv("APPMESH_HOME", "")
	_, err := newClientTLSConfig("", "", "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "CA path not found")
	conf, err := newClientTLSConfig(InsecureCAPath, "", "")
	require.NoError(t, err)
	assert.True(t, conf.InsecureSkipVerify)
}

// A signed request's 401 must not spend the single-use refresh token unless the
// response carries a WWW-Authenticate challenge blaming the bearer
// (shouldRefreshOnUnauthorized).
func TestSignedRequest401RefreshGate(t *testing.T) {
	newSignedClient := func(t *testing.T, serverURL string) (*AppMeshClient, *fakeRefreshProvider) {
		t.Helper()
		provider := &fakeRefreshProvider{token: "stale-token"}
		client, err := NewHTTPClient(Option{AppMeshURI: serverURL, TokenProvider: provider,
			RequestSignatureKeyID: "key-1", RequestSignatureSecret: "secret-1"})
		require.NoError(t, err)
		return client, provider
	}

	t.Run("invalid_token challenge refreshes once and replays", func(t *testing.T) {
		var mu sync.Mutex
		var authHeaders []string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			authHeaders = append(authHeaders, r.Header.Get("Authorization"))
			mu.Unlock()
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer server.Close()

		client, provider := newSignedClient(t, server.URL)
		defer client.Close()

		_, err := client.SetLogLevel("DEBUG")
		require.Error(t, err)
		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		assert.Equal(t, http.StatusUnauthorized, apiErr.StatusCode, "a second 401 must surface")

		provider.mu.Lock()
		defer provider.mu.Unlock()
		assert.Equal(t, 1, provider.refreshCount, "the challenge must allow exactly one refresh")
		assert.Equal(t, []string{"stale-token"}, provider.rejected)

		mu.Lock()
		defer mu.Unlock()
		require.Len(t, authHeaders, 2)
		assert.Equal(t, "Bearer stale-token", authHeaders[0])
		assert.Equal(t, "Bearer fresh-token", authHeaders[1], "the replay must carry the refreshed bearer")
	})

	t.Run("missing challenge keeps the refresh token unspent", func(t *testing.T) {
		var mu sync.Mutex
		requests := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			requests++
			mu.Unlock()
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer server.Close()

		client, provider := newSignedClient(t, server.URL)
		defer client.Close()

		_, err := client.SetLogLevel("DEBUG")
		require.Error(t, err)
		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		assert.Equal(t, http.StatusUnauthorized, apiErr.StatusCode)

		provider.mu.Lock()
		defer provider.mu.Unlock()
		assert.Equal(t, 0, provider.refreshCount, "a bare 401 on a signed request must not trigger a refresh")

		mu.Lock()
		defer mu.Unlock()
		assert.Equal(t, 1, requests, "without a challenge the request must not be replayed")
	})
}

// The transport resends an idempotent request verbatim when a reused connection
// fails; Connection: close keeps each nonce-carrying request off the pool.
func TestSignedRequestsSendConnectionClose(t *testing.T) {
	var mu sync.Mutex
	connections := map[string]string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		connections[r.Method] = r.Header.Get("Connection")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodPut {
			_, _ = w.Write([]byte(`{"BaseConfig":{"LogLevel":"DEBUG"}}`))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer server.Close()

	client, err := NewHTTPClient(Option{AppMeshURI: server.URL,
		RequestSignatureKeyID: "key-1", RequestSignatureSecret: "secret-1"})
	require.NoError(t, err)
	defer client.Close()

	_, err = client.SetLogLevel("DEBUG")
	require.NoError(t, err)
	_, err = client.ListLabels()
	require.NoError(t, err)

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, "close", connections[http.MethodGet], "the nonce-carrying GET must not ride a pooled connection")
	assert.Equal(t, "close", connections[http.MethodPut], "the nonce-carrying PUT must not ride a pooled connection")
}
