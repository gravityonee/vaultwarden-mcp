package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestBearerAuthAndSecurityHeadersMiddleware(t *testing.T) {
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := securityHeadersMiddleware(bearerAuthMiddleware("secret-token", false, okHandler))

	reqNoAuth := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	recNoAuth := httptest.NewRecorder()
	h.ServeHTTP(recNoAuth, reqNoAuth)
	if recNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", recNoAuth.Code)
	}
	if recNoAuth.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", recNoAuth.Header().Get("Cache-Control"))
	}

	reqBad := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	reqBad.Header.Set("Authorization", "Bearer wrong")
	recBad := httptest.NewRecorder()
	h.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong token, got %d", recBad.Code)
	}

	reqGood := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	reqGood.Header.Set("Authorization", "Bearer secret-token")
	recGood := httptest.NewRecorder()
	h.ServeHTTP(recGood, reqGood)
	if recGood.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid token, got %d", recGood.Code)
	}
	if recGood.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("expected X-Content-Type-Options: nosniff, got %q", recGood.Header().Get("X-Content-Type-Options"))
	}
}
