package app

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func requireSecurityHeaders(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
	}
}

func TestErrorFormatAndResponseHeadersWithoutDB(t *testing.T) {
	srv := newServer(DefaultConfig(), nil, discardLogger())

	rec := doAPI(t, srv, http.MethodGet, "/api/v1/not-exist", nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown route status = %d", rec.Code)
	}
	requireSecurityHeaders(t, rec)
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q", ct)
	}
	var env apiErrorEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode error body: %v (%s)", err, rec.Body.String())
	}
	if env.Error.Code != "not_found" || env.Error.Message == "" {
		t.Fatalf("unexpected error envelope: %+v", env)
	}

	rec = doAPI(t, srv, http.MethodGet, "/api/v1/me", nil, nil)
	requireAPIError(t, rec, http.StatusUnauthorized, "unauthorized")
	requireSecurityHeaders(t, rec)

	rec = doAPI(t, srv, http.MethodHead, "/api/v1/me", nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("HEAD /me status = %d", rec.Code)
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("HEAD response body len = %d, want 0", rec.Body.Len())
	}
	requireSecurityHeaders(t, rec)

	rec = doAPI(t, srv, http.MethodPost, "/api/v1/auth/register", []byte("{"), map[string]string{"Content-Type": "application/json"})
	requireAPIError(t, rec, http.StatusBadRequest, "invalid_request")
	requireSecurityHeaders(t, rec)

	rec = httptest.NewRecorder()
	writeError(rec, http.StatusConflict, "revision_conflict", "版本冲突", map[string]any{"currentRevision": 2})
	if rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("writeError Content-Type = %q", rec.Header().Get("Content-Type"))
	}
	var conflict struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
			Details struct {
				CurrentRevision int64 `json:"currentRevision"`
			} `json:"details"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &conflict); err != nil {
		t.Fatalf("decode conflict: %v", err)
	}
	if conflict.Error.Code != "revision_conflict" || conflict.Error.Details.CurrentRevision != 2 {
		t.Fatalf("unexpected conflict payload: %+v", conflict)
	}

	rec = doAPI(t, srv, http.MethodGet, "/api/v1/health", nil, nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("health without store status = %d", rec.Code)
	}
	requireSecurityHeaders(t, rec)
	var health map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil || health["status"] != "unavailable" {
		t.Fatalf("health unavailable body = %s, err=%v", rec.Body.String(), err)
	}
}

func TestRegisterLoginValidationWithoutDB(t *testing.T) {
	srv := newServer(DefaultConfig(), nil, discardLogger())

	rec := doAPI(t, srv, http.MethodPost, "/api/v1/auth/register",
		mustJSON(t, map[string]string{"username": "x", "password": "secret-pass-1"}),
		map[string]string{"Content-Type": "application/json"})
	requireAPIError(t, rec, http.StatusBadRequest, "invalid_username")

	rec = doAPI(t, srv, http.MethodPost, "/api/v1/auth/register",
		mustJSON(t, map[string]string{"username": "alice", "password": "short"}),
		map[string]string{"Content-Type": "application/json"})
	requireAPIError(t, rec, http.StatusBadRequest, "invalid_password")

	rec = doAPI(t, srv, http.MethodPost, "/api/v1/auth/register",
		mustJSON(t, map[string]string{"username": "alice"}),
		map[string]string{"Content-Type": "application/json"})
	requireAPIError(t, rec, http.StatusBadRequest, "invalid_request")

	big := []byte(`{"username":"alice","password":"` + strings.Repeat("a", 17000) + `"}`)
	rec = doAPI(t, srv, http.MethodPost, "/api/v1/auth/register", big, map[string]string{"Content-Type": "application/json"})
	requireAPIError(t, rec, http.StatusBadRequest, "invalid_request")

	rec = doAPI(t, srv, http.MethodPost, "/api/v1/auth/login", []byte("not-json"), map[string]string{"Content-Type": "application/json"})
	requireAPIError(t, rec, http.StatusBadRequest, "invalid_request")

	rec = doAPI(t, srv, http.MethodPost, "/api/v1/auth/login",
		mustJSON(t, map[string]string{"username": "alice"}),
		map[string]string{"Content-Type": "application/json"})
	requireAPIError(t, rec, http.StatusBadRequest, "invalid_request")
}

func TestRateLimitedUnit(t *testing.T) {
	cfg := DefaultConfig()
	cfg.LoginRateLimit = RateLimit{Max: 1, Window: time.Minute}
	cfg.RegisterRateLimit = RateLimit{Max: 2, Window: time.Hour}
	srv := newServer(cfg, nil, discardLogger())

	headers := map[string]string{"Content-Type": "application/json", "X-Real-IP": "203.0.113.10"}
	rec := doAPI(t, srv, http.MethodPost, "/api/v1/auth/login", []byte("{"), headers)
	requireAPIError(t, rec, http.StatusBadRequest, "invalid_request")
	rec = doAPI(t, srv, http.MethodPost, "/api/v1/auth/login", []byte("{"), headers)
	requireAPIError(t, rec, http.StatusTooManyRequests, "rate_limited")
	headers["X-Real-IP"] = "203.0.113.11"
	rec = doAPI(t, srv, http.MethodPost, "/api/v1/auth/login", []byte("{"), headers)
	requireAPIError(t, rec, http.StatusBadRequest, "invalid_request")

	headers = map[string]string{"Content-Type": "application/json", "X-Real-IP": "198.51.100.1"}
	body := mustJSON(t, map[string]string{"username": "x", "password": "secret-pass-1"})
	rec = doAPI(t, srv, http.MethodPost, "/api/v1/auth/register", body, headers)
	requireAPIError(t, rec, http.StatusBadRequest, "invalid_username")
	rec = doAPI(t, srv, http.MethodPost, "/api/v1/auth/register", body, headers)
	requireAPIError(t, rec, http.StatusBadRequest, "invalid_username")
	rec = doAPI(t, srv, http.MethodPost, "/api/v1/auth/register", body, headers)
	requireAPIError(t, rec, http.StatusTooManyRequests, "rate_limited")
}

func TestLoggingRedactsCredentials(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	srv := newServer(DefaultConfig(), nil, logger)

	const secretPassword = "super-secret-password-123"
	rec := doAPI(t, srv, http.MethodPost, "/api/v1/auth/register",
		mustJSON(t, map[string]string{"username": "x", "password": secretPassword}),
		map[string]string{"Content-Type": "application/json"})
	requireAPIError(t, rec, http.StatusBadRequest, "invalid_username")

	rec = doAPI(t, srv, http.MethodGet, "/api/v1/me", nil, map[string]string{"Authorization": "Basic secret-token-value"})
	requireAPIError(t, rec, http.StatusUnauthorized, "unauthorized")

	logs := buf.String()
	if !strings.Contains(logs, "/api/v1/auth/register") {
		t.Fatalf("expected request log entry, got %q", logs)
	}
	for _, forbidden := range []string{secretPassword, "secret-token-value", "Authorization", "Bearer"} {
		if strings.Contains(logs, forbidden) {
			t.Fatalf("logs leaked %q: %s", forbidden, logs)
		}
	}
}

func TestRecoveryMiddleware(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	h := securityHeadersMiddleware(recoveryMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("boom-secret")
	}), logger))
	req := httptest.NewRequest(http.MethodGet, "/boom", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d", rec.Code)
	}
	requireAPIError(t, rec, http.StatusInternalServerError, "internal_error")
	if strings.Contains(buf.String(), "boom-secret") {
		t.Fatalf("panic value logged: %s", buf.String())
	}
}
