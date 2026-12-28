package agent

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAuthRelayRoute(t *testing.T) {
	router := http.NewServeMux()
	RegisterAuthRelayRoutes(router)

	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/oauth/callback?code=x&state=y", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected %d for /oauth/callback, got %d", http.StatusOK, recorder.Code)
	}
	if contentType := recorder.Header().Get("Content-Type"); contentType != "text/html; charset=utf-8" {
		t.Fatalf("expected text/html content type, got %q", contentType)
	}
	csp := recorder.Header().Get("Content-Security-Policy")
	wantCSP := "default-src 'none'; script-src 'sha256-" + authRelayScriptHash + "'; frame-ancestors 'none'"
	if csp != wantCSP {
		t.Fatalf("expected relay CSP %q, got %q", wantCSP, csp)
	}
	body := recorder.Body.String()
	scriptStart := strings.Index(body, "<script>")
	scriptEnd := strings.Index(body, "</script>")
	if scriptStart < 0 || scriptEnd < scriptStart {
		t.Fatal("relay page script element not found")
	}
	digest := sha256.Sum256([]byte(body[scriptStart+len("<script>") : scriptEnd]))
	if got := base64.StdEncoding.EncodeToString(digest[:]); got != authRelayScriptHash {
		t.Fatalf("authRelayScriptHash is stale: script content hashes to %q, constant says %q", got,
			authRelayScriptHash)
	}
	if location := recorder.Header().Get("Location"); location != "" {
		t.Fatalf("expected no Location header, got %q", location)
	}
	if !strings.Contains(body, `payload.o`) {
		t.Fatal("the relay page must decode the target origin from the state parameter")
	}
	if !strings.Contains(body, `target.origin + "/oauth/callback" + window.location.search`) {
		t.Fatal("the relay page must redirect to the fixed /oauth/callback path with the original query string")
	}
	if !strings.Contains(body, `"The sign-in link is not valid. Start the sign-in again from the App Mesh page."`) {
		t.Fatal("the relay page must render a static error message for an invalid callback")
	}

	recorder = httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/oauth/callback.bak", nil))
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for a non-callback path, got %d", recorder.Code)
	}
}
