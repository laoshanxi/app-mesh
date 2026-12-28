package agent

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAuthLogoRoute(t *testing.T) {
	router := http.NewServeMux()
	RegisterAuthLogoRoutes(router, "/auth")

	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/auth/logo.svg", nil))
	if recorder.Code != http.StatusMovedPermanently {
		t.Fatalf("expected %d for /auth/logo.svg, got %d", http.StatusMovedPermanently, recorder.Code)
	}
	if location := recorder.Header().Get("Location"); location != "/appmesh/logo.svg" {
		t.Fatalf("expected redirect to /appmesh/logo.svg, got %q", location)
	}

	recorder = httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/auth/theme/favicon.png", nil))
	if recorder.Code != http.StatusMovedPermanently {
		t.Fatalf("expected %d for /auth/theme/favicon.png, got %d", http.StatusMovedPermanently, recorder.Code)
	}
	if location := recorder.Header().Get("Location"); location != "/appmesh/favicon.png" {
		t.Fatalf("expected redirect to /appmesh/favicon.png, got %q", location)
	}

	recorder = httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/auth/logo.svg.bak", nil))
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for a non-logo path, got %d", recorder.Code)
	}
	recorder = httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/auth/theme/logo.png", nil))
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for a non-favicon theme path, got %d", recorder.Code)
	}
}
