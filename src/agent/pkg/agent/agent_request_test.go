package agent

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// TestNewRequestFromHTTPPassesBodyThrough asserts the proxy forwards request
// bodies byte-for-byte: HTML entities are valid payload data (query strings in
// metadata, literal text) and must reach the daemon unmodified.
func TestNewRequestFromHTTPPassesBodyThrough(t *testing.T) {
	body := `{"command":"echo a&amp;b","metadata":"https://host/path?a=1&b=2","text":"x &#65;&lt; y"}`

	req := httptest.NewRequest(http.MethodPost, "/appmesh/apps/run", strings.NewReader(body))
	r, err := newRequestFromHTTP(req)
	if err != nil {
		t.Fatalf("newRequestFromHTTP failed: %v", err)
	}
	if string(r.Body) != body {
		t.Fatalf("request body was rewritten: got %q, want %q", string(r.Body), body)
	}
}

// TestNewRequestFromHTTPKeepsEncodedRequestURI pins the signature-hop
// fidelity: the frame's request_uri must stay byte-identical to the
// percent-encoded path the client put on the wire (a kept %2F, lowercase hex
// untouched, %20 for space), because the daemon verifies request signatures
// over exactly those bytes — the decoded req.URL.Path would 401 every signed
// request carrying escapes.
func TestNewRequestFromHTTPKeepsEncodedRequestURI(t *testing.T) {
	const rawPath = "/appmesh/apps/%e4%b8%ad%2Fname%20x"
	req := httptest.NewRequest(http.MethodGet, rawPath+"?k=%2Fv", nil)
	r, err := newRequestFromHTTP(req)
	if err != nil {
		t.Fatalf("newRequestFromHTTP failed: %v", err)
	}
	if r.RequestURI != rawPath {
		t.Fatalf("frame request_uri = %q, want the wire-encoded path %q", r.RequestURI, rawPath)
	}

	// A path without escapes passes through unchanged as well.
	req = httptest.NewRequest(http.MethodGet, "/appmesh/apps", nil)
	r, err = newRequestFromHTTP(req)
	if err != nil {
		t.Fatalf("newRequestFromHTTP failed: %v", err)
	}
	if r.RequestURI != "/appmesh/apps" {
		t.Fatalf("frame request_uri = %q, want %q", r.RequestURI, "/appmesh/apps")
	}
}

// TestForwardAppMeshRequestKeepsEncodedTarget asserts the HTTP forward hop
// rebuilds the target URL from the request's original encoding: the target
// daemon verifies signatures over the encoded path bytes, and no trailing "?"
// is appended when the query is empty.
func TestForwardAppMeshRequestKeepsEncodedTarget(t *testing.T) {
	got := make(chan string, 1)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.RequestURI
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	targetURL, err := url.Parse(target.URL)
	if err != nil {
		t.Fatalf("parse target URL: %v", err)
	}

	cases := []struct{ name, raw string }{
		{"encoded path and query kept", "/appmesh/apps/%e4%b8%ad%2Fa%20b?k=%2Fv&x=1"},
		{"no query adds no trailing question mark", "/appmesh/apps/%e4%b8%ad"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.raw, strings.NewReader("{}"))
			forwardWithClient(httptest.NewRecorder(), req, targetURL, target.Client())
			select {
			case forwarded := <-got:
				if forwarded != tc.raw {
					t.Fatalf("forwarded target = %q, want the raw request target %q", forwarded, tc.raw)
				}
			default:
				t.Fatal("the forward never reached the target server")
			}
		})
	}
}

// Direct clients get X-Forwarded-Host overwritten; forwarded peers keep the entry-pinned host.
func TestNewRequestFromHTTPForwardedHost(t *testing.T) {
	cases := []struct {
		name, forwarded, supplied, want string
	}{
		{"direct client value is overwritten", "", "forged.example", "agent.example:6060"},
		{"forwarded request keeps the entry-pinned host", "1", "ui.example", "ui.example"},
		{"forwarded request without the header gets this hop's host", "1", "", "agent.example:6060"},
		{"marker other than 1 is not trusted", "true", "forged.example", "agent.example:6060"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "https://agent.example:6060/appmesh/apps/a/task", strings.NewReader("{}"))
			if tc.forwarded != "" {
				req.Header.Set(HTTPHeaderKeyAppmeshForwarded, tc.forwarded)
			}
			if tc.supplied != "" {
				req.Header.Set("X-Forwarded-Host", tc.supplied)
			}
			r, err := newRequestFromHTTP(req)
			if err != nil {
				t.Fatalf("newRequestFromHTTP failed: %v", err)
			}
			if got := r.Headers["X-Forwarded-Host"]; got != tc.want {
				t.Fatalf("X-Forwarded-Host = %q, want %q", got, tc.want)
			}
		})
	}
}

// The forward marker survives the strip; the route marker does not.
func TestStripInternalClientProofKeepsForwardMarker(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/appmesh/apps/a/task", strings.NewReader("{}"))
	req.Header.Set(HTTPHeaderKeyAppmeshForwarded, "1")
	req.Header.Set(HTTPHeaderKeyAppmeshRoute, "route-1")
	stripInternalClientProof(req)
	if got := req.Header.Get(HTTPHeaderKeyAppmeshForwarded); got != "1" {
		t.Fatalf("forward marker = %q, want it preserved for the CSRF host pin", got)
	}
	if got := req.Header.Get(HTTPHeaderKeyAppmeshRoute); got != "" {
		t.Fatalf("route marker survived stripInternalClientProof: %q", got)
	}
}

// TestLocalProcessProof pins who may carry worker process proof through the
// agent: only a loopback caller, and never through a forwarded target.
func TestLocalProcessProof(t *testing.T) {
	const key = "  process-key-1  "
	cases := []struct {
		name, remote, want string
	}{
		{"ipv4 loopback", "127.0.0.1:5000", "process-key-1"},
		{"other 127/8 address", "127.9.8.7:5000", "process-key-1"},
		{"ipv6 loopback", "[::1]:5000", "process-key-1"},
		{"v4-mapped loopback", "[::ffff:127.0.0.1]:5000", "process-key-1"},
		{"remote ipv4", "10.1.2.3:5000", ""},
		{"remote ipv6", "[fd00::1]:5000", ""},
		{"unparseable peer", "localhost:5000", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/appmesh/apps/wk/task", nil)
			req.RemoteAddr = tc.remote
			req.Header.Set(HTTPHeaderKeyAppmeshProcess, key)
			if got := localProcessProof(req); got != tc.want {
				t.Fatalf("localProcessProof = %q, want %q", got, tc.want)
			}
			stripInternalClientProof(req)
			if got := req.Header.Get(HTTPHeaderKeyAppmeshProcess); got != "" {
				t.Fatalf("client header survived stripInternalClientProof: %q", got)
			}
		})
	}
}

// TestLocalProcessProofDroppedWithoutHeader covers a loopback caller that
// sends no proof: nothing is invented for it.
func TestLocalProcessProofDroppedWithoutHeader(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/appmesh/apps/wk/task", nil)
	if got := localProcessProof(req); got != "" {
		t.Fatalf("localProcessProof = %q, want empty", got)
	}
	req.Header.Set(HTTPHeaderKeyAppmeshProcess, "   ")
	if got := localProcessProof(req); got != "" {
		t.Fatalf("blank proof became %q, want empty", got)
	}
}
