package app

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	itNoteID   = "11111111-1111-4111-8111-111111111111"
	itMemoryID = "22222222-2222-4222-8222-222222222222"
)

type apiErrorEnvelope struct {
	Error struct {
		Code    string          `json:"code"`
		Message string          `json:"message"`
		Details json.RawMessage `json:"details"`
	} `json:"error"`
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return b
}

func doAPI(t *testing.T, srv *Server, method, path string, body []byte, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req := httptest.NewRequest(method, path, reader)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	return rec
}

func decodeResponse(t *testing.T, rec *httptest.ResponseRecorder, v any) {
	t.Helper()
	if err := json.Unmarshal(rec.Body.Bytes(), v); err != nil {
		t.Fatalf("decode response: %v; status=%d body=%s", err, rec.Code, rec.Body.String())
	}
}

func requireAPIError(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int, wantCode string) apiErrorEnvelope {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, wantStatus, rec.Body.String())
	}
	requireSecurityHeaders(t, rec)
	var env apiErrorEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode error response: %v; body=%s", err, rec.Body.String())
	}
	if env.Error.Code != wantCode {
		t.Fatalf("error code = %q, want %q; body=%s", env.Error.Code, wantCode, rec.Body.String())
	}
	if env.Error.Message == "" {
		t.Fatalf("error message is empty; body=%s", rec.Body.String())
	}
	return env
}

func integrationConfig(t *testing.T) Config {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL 未设置，跳过 PostgreSQL 集成测试")
	}
	cfg := DefaultConfig()
	cfg.DatabaseURL = dsn
	cfg.LoginRateLimit = RateLimit{Max: 1_000_000, Window: time.Hour}
	cfg.RegisterRateLimit = RateLimit{Max: 1_000_000, Window: time.Hour}
	return cfg
}

func integrationServer(t *testing.T, mutate func(*Config)) (*Server, Config) {
	t.Helper()
	return integrationServerWithLogger(t, mutate, discardLogger())
}

func integrationServerWithLogger(t *testing.T, mutate func(*Config), logger *slog.Logger) (*Server, Config) {
	t.Helper()
	cfg := integrationConfig(t)
	if mutate != nil {
		mutate(&cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("invalid test config: %v", err)
	}
	srv, err := New(context.Background(), cfg, logger)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(srv.Close)
	return srv, cfg
}

func newIntegrationServerFromConfig(t *testing.T, cfg Config) *Server {
	t.Helper()
	srv, err := New(context.Background(), cfg, discardLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(srv.Close)
	return srv
}

var usernameSequence atomic.Uint64

func uniqueUsername() string {
	var r [6]byte
	if _, err := rand.Read(r[:]); err != nil {
		panic(err)
	}
	return fmt.Sprintf("u%x%x", r[:], usernameSequence.Add(1))
}

func itRegister(t *testing.T, srv *Server, username, password string) userResponse {
	t.Helper()
	rec := doAPI(t, srv, http.MethodPost, "/api/v1/auth/register",
		mustJSON(t, map[string]string{"username": username, "password": password}),
		map[string]string{"Content-Type": "application/json"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("register status = %d; body=%s", rec.Code, rec.Body.String())
	}
	requireSecurityHeaders(t, rec)
	var resp struct {
		User userResponse `json:"user"`
	}
	decodeResponse(t, rec, &resp)
	return resp.User
}

func itLogin(t *testing.T, srv *Server, username, password string) (string, string, userResponse) {
	t.Helper()
	rec := doAPI(t, srv, http.MethodPost, "/api/v1/auth/login",
		mustJSON(t, map[string]string{"username": username, "password": password}),
		map[string]string{"Content-Type": "application/json"})
	if rec.Code != http.StatusOK {
		t.Fatalf("login status = %d; body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Token     string       `json:"token"`
		ExpiresAt string       `json:"expiresAt"`
		User      userResponse `json:"user"`
	}
	decodeResponse(t, rec, &resp)
	return resp.Token, resp.ExpiresAt, resp.User
}

func itEmptyManifest(t *testing.T) []byte {
	t.Helper()
	return mustJSON(t, map[string]any{
		"formatVersion":  1,
		"dnoteVersion":   "0.6.53",
		"exportedAt":     "2026-12-24T00:00:00Z",
		"notes":          []any{},
		"noteProcessing": []any{},
		"memories":       []any{},
		"attachments":    []any{},
	})
}

func itFullManifest(t *testing.T, noteID, filename, sha string, size int64, title string) []byte {
	t.Helper()
	return mustJSON(t, map[string]any{
		"formatVersion": 1,
		"dnoteVersion":  "0.6.53",
		"exportedAt":    "2026-12-24T00:00:00Z",
		"notes": []any{
			map[string]any{
				"id":          noteID,
				"attachments": []any{filename},
				"title":       title,
				"content":     "<p>hello</p>",
				"extra":       map[string]any{"nested": []any{1, 2, 3}, "flag": true},
			},
		},
		"noteProcessing": []any{
			map[string]any{
				"noteId":           noteID,
				"extractedHash":    "hash-1",
				"extractedAt":      "2026-12-24T00:00:00Z",
				"extractorVersion": 1,
				"lastError":        "",
				"lastAttemptAt":    "2026-12-24T00:00:00Z",
			},
		},
		"memories": []any{
			map[string]any{
				"id":         itMemoryID,
				"noteId":     noteID,
				"kind":       "fact",
				"title":      "记忆标题",
				"content":    "记忆内容",
				"eventTime":  "2026-12-24T00:00:00Z",
				"keywords":   []any{"k1", "k2"},
				"sourceHash": "src-1",
				"createdAt":  "2026-12-24T00:00:00Z",
			},
		},
		"attachments": []any{
			map[string]any{
				"noteId":   noteID,
				"filename": filename,
				"sha256":   sha,
				"size":     size,
			},
		},
	})
}

func itPutBlob(t *testing.T, srv *Server, token string, data []byte) *httptest.ResponseRecorder {
	t.Helper()
	sha := sha256Hex(data)
	return doAPI(t, srv, http.MethodPut, "/api/v1/blobs/"+sha, data, map[string]string{
		"Authorization": "Bearer " + token,
		"Content-Type":  "application/octet-stream",
	})
}

func itPutSnapshot(t *testing.T, srv *Server, token string, base int64, raw []byte) *httptest.ResponseRecorder {
	t.Helper()
	return doAPI(t, srv, http.MethodPut, "/api/v1/sync/snapshot", raw, map[string]string{
		"Authorization":         "Bearer " + token,
		"Content-Type":          "application/json",
		"X-Dnote-Base-Revision": strconv.FormatInt(base, 10),
	})
}

func itRequireDetailsRevision(t *testing.T, env apiErrorEnvelope, want int64) {
	t.Helper()
	var details struct {
		CurrentRevision int64 `json:"currentRevision"`
	}
	if err := json.Unmarshal(env.Error.Details, &details); err != nil {
		t.Fatalf("decode conflict details: %v; raw=%s", err, string(env.Error.Details))
	}
	if details.CurrentRevision != want {
		t.Fatalf("currentRevision = %d, want %d", details.CurrentRevision, want)
	}
}

func TestIntegrationMigrateIdempotentAndHealth(t *testing.T) {
	srv, _ := integrationServer(t, nil)
	ctx := context.Background()
	if err := Migrate(ctx, srv.store.pool); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	if err := Migrate(ctx, srv.store.pool); err != nil {
		t.Fatalf("third Migrate: %v", err)
	}
	var tableCount int
	if err := srv.store.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM information_schema.tables
		 WHERE table_schema = current_schema()
		   AND table_name IN ('users', 'sessions', 'snapshots', 'blobs')`,
	).Scan(&tableCount); err != nil {
		t.Fatalf("query tables: %v", err)
	}
	if tableCount != 4 {
		t.Fatalf("table count = %d, want 4", tableCount)
	}

	rec := doAPI(t, srv, http.MethodGet, "/api/v1/health", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("health status = %d; body=%s", rec.Code, rec.Body.String())
	}
	requireSecurityHeaders(t, rec)
	var health map[string]string
	decodeResponse(t, rec, &health)
	if health["status"] != "ok" {
		t.Fatalf("health body = %s", rec.Body.String())
	}

	cfg := integrationConfig(t)
	srvDown, err := New(ctx, cfg, discardLogger())
	if err != nil {
		t.Fatalf("New srvDown: %v", err)
	}
	srvDown.store.pool.Close()
	rec = doAPI(t, srvDown, http.MethodGet, "/api/v1/health", nil, nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("health down status = %d", rec.Code)
	}
	var down map[string]string
	decodeResponse(t, rec, &down)
	if down["status"] != "unavailable" {
		t.Fatalf("health down body = %s", rec.Body.String())
	}
}

func TestIntegrationAuthFlow(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	srv, _ := integrationServerWithLogger(t, nil, logger)

	const password = "secret-pass-1"
	const wrongPassword = "wrong-pass-1"
	rawUsername := strings.ToUpper(uniqueUsername())
	normalized := strings.ToLower(rawUsername)

	rec := doAPI(t, srv, http.MethodPost, "/api/v1/auth/register",
		mustJSON(t, map[string]string{"username": "ab", "password": password}),
		map[string]string{"Content-Type": "application/json"})
	requireAPIError(t, rec, http.StatusBadRequest, "invalid_username")

	rec = doAPI(t, srv, http.MethodPost, "/api/v1/auth/register",
		mustJSON(t, map[string]string{"username": uniqueUsername(), "password": "short"}),
		map[string]string{"Content-Type": "application/json"})
	requireAPIError(t, rec, http.StatusBadRequest, "invalid_password")

	for _, body := range [][]byte{
		[]byte("{"),
		[]byte(`{"username":"alice"}`),
		[]byte(`{"username":1,"password":"secret-pass-1"}`),
		[]byte(`{"username":"alice","password":"` + strings.Repeat("a", 17000) + `"}`),
	} {
		rec = doAPI(t, srv, http.MethodPost, "/api/v1/auth/register", body, map[string]string{"Content-Type": "application/json"})
		requireAPIError(t, rec, http.StatusBadRequest, "invalid_request")
	}
	rec = doAPI(t, srv, http.MethodPost, "/api/v1/auth/login", []byte("{"), map[string]string{"Content-Type": "application/json"})
	requireAPIError(t, rec, http.StatusBadRequest, "invalid_request")

	user := itRegister(t, srv, rawUsername, password)
	if user.Username != normalized {
		t.Fatalf("registered username = %q, want %q", user.Username, normalized)
	}
	if !ValidUUID(user.ID) {
		t.Fatalf("user id = %q, not UUID", user.ID)
	}
	if _, err := time.Parse(time.RFC3339, user.CreatedAt); err != nil {
		t.Fatalf("createdAt = %q: %v", user.CreatedAt, err)
	}

	rec = doAPI(t, srv, http.MethodPost, "/api/v1/auth/register",
		mustJSON(t, map[string]string{"username": rawUsername, "password": password}),
		map[string]string{"Content-Type": "application/json"})
	requireAPIError(t, rec, http.StatusConflict, "username_taken")

	rec = doAPI(t, srv, http.MethodPost, "/api/v1/auth/login",
		mustJSON(t, map[string]string{"username": rawUsername, "password": wrongPassword}),
		map[string]string{"Content-Type": "application/json"})
	wrongEnv := requireAPIError(t, rec, http.StatusUnauthorized, "invalid_credentials")
	if wrongEnv.Error.Message != "账号或密码错误" {
		t.Fatalf("wrong credential message = %q", wrongEnv.Error.Message)
	}

	rec = doAPI(t, srv, http.MethodPost, "/api/v1/auth/login",
		mustJSON(t, map[string]string{"username": uniqueUsername(), "password": password}),
		map[string]string{"Content-Type": "application/json"})
	noUserEnv := requireAPIError(t, rec, http.StatusUnauthorized, "invalid_credentials")
	if noUserEnv.Error.Message != wrongEnv.Error.Message {
		t.Fatalf("nonexistent user message %q differs from wrong password %q", noUserEnv.Error.Message, wrongEnv.Error.Message)
	}

	token, expiresAt, loginUser := itLogin(t, srv, rawUsername, password)
	tokenPattern := regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	if !tokenPattern.MatchString(token) {
		t.Fatalf("token = %q does not match 43-char base64url", token)
	}
	if loginUser != user {
		t.Fatalf("login user = %+v, want %+v", loginUser, user)
	}
	expiresTime, err := time.Parse(time.RFC3339, expiresAt)
	if err != nil {
		t.Fatalf("expiresAt = %q: %v", expiresAt, err)
	}
	if expiresTime.Before(time.Now().Add(719*time.Hour)) || expiresTime.After(time.Now().Add(721*time.Hour)) {
		t.Fatalf("expiresAt = %v, want about 720h ahead", expiresTime)
	}

	rec = doAPI(t, srv, http.MethodGet, "/api/v1/me", nil, map[string]string{"Authorization": "Bearer " + token})
	if rec.Code != http.StatusOK {
		t.Fatalf("me status = %d; body=%s", rec.Code, rec.Body.String())
	}
	requireSecurityHeaders(t, rec)
	var me struct {
		User userResponse `json:"user"`
	}
	decodeResponse(t, rec, &me)
	if me.User != user {
		t.Fatalf("me user = %+v, want %+v", me.User, user)
	}

	for _, header := range []string{"", "Bearer invalid-token", "Basic abc", "Bearer"} {
		headers := map[string]string{}
		if header != "" {
			headers["Authorization"] = header
		}
		rec = doAPI(t, srv, http.MethodGet, "/api/v1/me", nil, headers)
		requireAPIError(t, rec, http.StatusUnauthorized, "unauthorized")
	}

	rec = doAPI(t, srv, http.MethodPost, "/api/v1/auth/logout", nil, map[string]string{"Authorization": "Bearer " + token})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("logout status = %d; body=%s", rec.Code, rec.Body.String())
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("logout body len = %d", rec.Body.Len())
	}
	requireSecurityHeaders(t, rec)

	rec = doAPI(t, srv, http.MethodGet, "/api/v1/me", nil, map[string]string{"Authorization": "Bearer " + token})
	requireAPIError(t, rec, http.StatusUnauthorized, "unauthorized")

	token2, _, _ := itLogin(t, srv, normalized, password)
	if token2 == token {
		t.Fatal("second login returned same token")
	}
	_, err = srv.store.pool.Exec(context.Background(),
		`UPDATE sessions SET expires_at = $1 WHERE token_hash = $2`,
		time.Now().UTC().Add(-time.Hour), HashToken(token2))
	if err != nil {
		t.Fatalf("expire session: %v", err)
	}
	rec = doAPI(t, srv, http.MethodGet, "/api/v1/me", nil, map[string]string{"Authorization": "Bearer " + token2})
	requireAPIError(t, rec, http.StatusUnauthorized, "unauthorized")

	logs := logBuf.String()
	if !strings.Contains(logs, "/api/v1/auth/register") {
		t.Fatalf("expected request logs, got %q", logs)
	}
	for _, forbidden := range []string{password, wrongPassword, token, token2, "Authorization", "Bearer"} {
		if strings.Contains(logs, forbidden) {
			t.Fatalf("logs leaked %q: %s", forbidden, logs)
		}
	}
}

func TestIntegrationRateLimiting(t *testing.T) {
	srv, _ := integrationServer(t, func(cfg *Config) {
		cfg.LoginRateLimit = RateLimit{Max: 2, Window: time.Minute}
		cfg.RegisterRateLimit = RateLimit{Max: 2, Window: time.Hour}
	})
	username := uniqueUsername()
	const password = "secret-pass-1"

	registerFrom := func(ip string, body []byte) *httptest.ResponseRecorder {
		return doAPI(t, srv, http.MethodPost, "/api/v1/auth/register", body, map[string]string{
			"Content-Type": "application/json",
			"X-Real-IP":    ip,
		})
	}
	loginFrom := func(ip, user, pass string) *httptest.ResponseRecorder {
		return doAPI(t, srv, http.MethodPost, "/api/v1/auth/login",
			mustJSON(t, map[string]string{"username": user, "password": pass}),
			map[string]string{"Content-Type": "application/json", "X-Real-IP": ip})
	}

	body := mustJSON(t, map[string]string{"username": username, "password": password})
	rec := registerFrom("203.0.113.10", body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("register 1 status = %d; body=%s", rec.Code, rec.Body.String())
	}
	rec = registerFrom("203.0.113.10", body)
	requireAPIError(t, rec, http.StatusConflict, "username_taken")
	rec = registerFrom("203.0.113.10", body)
	requireAPIError(t, rec, http.StatusTooManyRequests, "rate_limited")

	rec = registerFrom("203.0.113.11", mustJSON(t, map[string]string{"username": "x", "password": password}))
	requireAPIError(t, rec, http.StatusBadRequest, "invalid_username")

	rec = loginFrom("198.51.100.20", username, "wrong-pass-1")
	requireAPIError(t, rec, http.StatusUnauthorized, "invalid_credentials")
	rec = loginFrom("198.51.100.20", username, password)
	if rec.Code != http.StatusOK {
		t.Fatalf("login 2 status = %d; body=%s", rec.Code, rec.Body.String())
	}
	rec = loginFrom("198.51.100.20", username, password)
	requireAPIError(t, rec, http.StatusTooManyRequests, "rate_limited")

	rec = loginFrom("198.51.100.21", username, password)
	if rec.Code != http.StatusOK {
		t.Fatalf("login from other IP status = %d; body=%s", rec.Code, rec.Body.String())
	}
}

func TestIntegrationUserIsolation(t *testing.T) {
	srv, _ := integrationServer(t, nil)
	const password = "secret-pass-1"

	aliceName := uniqueUsername()
	bobName := uniqueUsername()
	alice := itRegister(t, srv, aliceName, password)
	bob := itRegister(t, srv, bobName, password)
	if alice.ID == bob.ID {
		t.Fatal("two users got same id")
	}
	aliceToken, _, _ := itLogin(t, srv, aliceName, password)
	bobToken, _, _ := itLogin(t, srv, bobName, password)

	data := []byte("alice-private-attachment")
	sha := sha256Hex(data)
	rec := itPutBlob(t, srv, aliceToken, data)
	if rec.Code != http.StatusCreated {
		t.Fatalf("alice upload status = %d; body=%s", rec.Code, rec.Body.String())
	}

	rec = doAPI(t, srv, http.MethodGet, "/api/v1/sync/status", nil, map[string]string{"Authorization": "Bearer " + aliceToken})
	if rec.Code != http.StatusOK {
		t.Fatalf("alice status = %d", rec.Code)
	}
	var aliceStatus statusResponse
	decodeResponse(t, rec, &aliceStatus)
	if aliceStatus.Revision != 0 || aliceStatus.HasSnapshot || aliceStatus.UpdatedAt != "" ||
		aliceStatus.SHA256 != "" || aliceStatus.Counts != (ManifestCounts{}) ||
		aliceStatus.BlobBytes != int64(len(data)) {
		t.Fatalf("alice initial status = %+v", aliceStatus)
	}

	raw := itFullManifest(t, itNoteID, "image.png", sha, int64(len(data)), "v1")
	rec = itPutSnapshot(t, srv, aliceToken, 0, raw)
	if rec.Code != http.StatusOK {
		t.Fatalf("alice snapshot status = %d; body=%s", rec.Code, rec.Body.String())
	}

	rec = doAPI(t, srv, http.MethodGet, "/api/v1/sync/status", nil, map[string]string{"Authorization": "Bearer " + bobToken})
	var bobStatus statusResponse
	decodeResponse(t, rec, &bobStatus)
	if rec.Code != http.StatusOK || bobStatus.Revision != 0 || bobStatus.HasSnapshot ||
		bobStatus.BlobBytes != 0 || bobStatus.Counts != (ManifestCounts{}) {
		t.Fatalf("bob initial status = %d %+v", rec.Code, bobStatus)
	}

	rec = doAPI(t, srv, http.MethodGet, "/api/v1/sync/snapshot", nil, map[string]string{"Authorization": "Bearer " + bobToken})
	requireAPIError(t, rec, http.StatusNotFound, "no_snapshot")

	rec = doAPI(t, srv, http.MethodGet, "/api/v1/blobs/"+sha, nil, map[string]string{"Authorization": "Bearer " + bobToken})
	requireAPIError(t, rec, http.StatusNotFound, "blob_not_found")

	rec = doAPI(t, srv, http.MethodHead, "/api/v1/blobs/"+sha, nil, map[string]string{"Authorization": "Bearer " + bobToken})
	if rec.Code != http.StatusNotFound || rec.Body.Len() != 0 {
		t.Fatalf("bob HEAD blob = %d bodylen=%d", rec.Code, rec.Body.Len())
	}

	rec = itPutSnapshot(t, srv, bobToken, 0, raw)
	requireAPIError(t, rec, http.StatusBadRequest, "missing_blob")

	rec = itPutBlob(t, srv, bobToken, data)
	if rec.Code != http.StatusCreated {
		t.Fatalf("bob upload same content status = %d; body=%s", rec.Code, rec.Body.String())
	}
	rec = doAPI(t, srv, http.MethodGet, "/api/v1/blobs/"+sha, nil, map[string]string{"Authorization": "Bearer " + bobToken})
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), data) {
		t.Fatalf("bob GET blob = %d body=%q", rec.Code, rec.Body.String())
	}

	rec = doAPI(t, srv, http.MethodGet, "/api/v1/sync/status", nil, map[string]string{"Authorization": "Bearer " + aliceToken})
	var aliceStatus2 statusResponse
	decodeResponse(t, rec, &aliceStatus2)
	if aliceStatus2.Revision != 1 || !aliceStatus2.HasSnapshot || aliceStatus2.BlobBytes != int64(len(data)) {
		t.Fatalf("alice status after bob actions = %+v", aliceStatus2)
	}
	rec = doAPI(t, srv, http.MethodGet, "/api/v1/sync/snapshot", nil, map[string]string{"Authorization": "Bearer " + aliceToken})
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), raw) {
		t.Fatalf("alice GET snapshot = %d body=%q", rec.Code, rec.Body.String())
	}
}

func TestIntegrationBlobs(t *testing.T) {
	srv, _ := integrationServer(t, func(cfg *Config) {
		cfg.MaxBlobBytes = 64
	})
	username := uniqueUsername()
	const password = "secret-pass-1"
	itRegister(t, srv, username, password)
	token, _, _ := itLogin(t, srv, username, password)
	auth := map[string]string{"Authorization": "Bearer " + token}

	data := []byte("hello-blob")
	sha := sha256Hex(data)
	upperSHA := strings.ToUpper(sha)

	rec := doAPI(t, srv, http.MethodPut, "/api/v1/blobs/not-a-sha", data, auth)
	requireAPIError(t, rec, http.StatusBadRequest, "invalid_sha256")
	rec = doAPI(t, srv, http.MethodPut, "/api/v1/blobs/"+upperSHA, data, auth)
	requireAPIError(t, rec, http.StatusBadRequest, "invalid_sha256")
	rec = doAPI(t, srv, http.MethodGet, "/api/v1/blobs/"+upperSHA, nil, auth)
	requireAPIError(t, rec, http.StatusBadRequest, "invalid_sha256")
	rec = doAPI(t, srv, http.MethodHead, "/api/v1/blobs/"+"bad", nil, auth)
	if rec.Code != http.StatusBadRequest || rec.Body.Len() != 0 {
		t.Fatalf("HEAD invalid sha = %d bodylen=%d", rec.Code, rec.Body.Len())
	}
	rec = doAPI(t, srv, http.MethodPut, "/api/v1/blobs/"+sha, data, nil)
	requireAPIError(t, rec, http.StatusUnauthorized, "unauthorized")

	rec = doAPI(t, srv, http.MethodPut, "/api/v1/blobs/"+sha, data, auth)
	if rec.Code != http.StatusCreated {
		t.Fatalf("PUT blob status = %d; body=%s", rec.Code, rec.Body.String())
	}
	var created blobResponse
	decodeResponse(t, rec, &created)
	if created.SHA256 != sha || created.Size != int64(len(data)) {
		t.Fatalf("created blob = %+v", created)
	}
	rec = doAPI(t, srv, http.MethodPut, "/api/v1/blobs/"+sha, data, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("duplicate PUT blob status = %d; body=%s", rec.Code, rec.Body.String())
	}
	decodeResponse(t, rec, &created)
	if created.Size != int64(len(data)) {
		t.Fatalf("duplicate blob = %+v", created)
	}

	rec = doAPI(t, srv, http.MethodPut, "/api/v1/blobs/"+sha, []byte("other"), auth)
	requireAPIError(t, rec, http.StatusBadRequest, "hash_mismatch")

	rec = doAPI(t, srv, http.MethodGet, "/api/v1/blobs/"+sha, nil, auth)
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), data) {
		t.Fatalf("GET blob = %d body=%q", rec.Code, rec.Body.String())
	}
	requireSecurityHeaders(t, rec)
	if rec.Header().Get("Content-Type") != "application/octet-stream" ||
		rec.Header().Get("Content-Length") != strconv.Itoa(len(data)) ||
		rec.Header().Get("X-Dnote-Sha256") != sha {
		t.Fatalf("GET blob headers = %v", rec.Header())
	}

	rec = doAPI(t, srv, http.MethodHead, "/api/v1/blobs/"+sha, nil, auth)
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatalf("HEAD blob = %d bodylen=%d", rec.Code, rec.Body.Len())
	}
	if rec.Header().Get("Content-Length") != strconv.Itoa(len(data)) ||
		rec.Header().Get("X-Dnote-Sha256") != sha {
		t.Fatalf("HEAD blob headers = %v", rec.Header())
	}
	requireSecurityHeaders(t, rec)

	missingSHA := sha256Hex([]byte("missing"))
	rec = doAPI(t, srv, http.MethodGet, "/api/v1/blobs/"+missingSHA, nil, auth)
	requireAPIError(t, rec, http.StatusNotFound, "blob_not_found")
	rec = doAPI(t, srv, http.MethodHead, "/api/v1/blobs/"+missingSHA, nil, auth)
	if rec.Code != http.StatusNotFound || rec.Body.Len() != 0 {
		t.Fatalf("HEAD missing blob = %d bodylen=%d", rec.Code, rec.Body.Len())
	}

	bigData := bytes.Repeat([]byte("a"), 65)
	rec = itPutBlob(t, srv, token, bigData)
	requireAPIError(t, rec, http.StatusRequestEntityTooLarge, "blob_too_large")

	maxData := bytes.Repeat([]byte("b"), 64)
	rec = itPutBlob(t, srv, token, maxData)
	if rec.Code != http.StatusCreated {
		t.Fatalf("max-size blob status = %d; body=%s", rec.Code, rec.Body.String())
	}
}

func TestIntegrationBlobAndSnapshotQuota(t *testing.T) {
	t.Run("blob quota includes snapshot compressed size", func(t *testing.T) {
		blobData := bytes.Repeat([]byte("A"), 100)
		blobSHA := sha256Hex(blobData)
		raw := itFullManifest(t, itNoteID, "image.png", blobSHA, int64(len(blobData)), "quota")
		gz, err := compressManifest(raw)
		if err != nil {
			t.Fatalf("compressManifest: %v", err)
		}
		quota := int64(len(blobData)) + int64(len(gz)) + 50
		srv, _ := integrationServer(t, func(cfg *Config) {
			cfg.MaxBlobBytes = 200
			cfg.PerUserQuotaBytes = quota
		})
		username := uniqueUsername()
		const password = "secret-pass-1"
		itRegister(t, srv, username, password)
		token, _, _ := itLogin(t, srv, username, password)

		rec := itPutBlob(t, srv, token, blobData)
		if rec.Code != http.StatusCreated {
			t.Fatalf("blob A status = %d; body=%s", rec.Code, rec.Body.String())
		}
		rec = itPutSnapshot(t, srv, token, 0, raw)
		if rec.Code != http.StatusOK {
			t.Fatalf("snapshot status = %d; body=%s", rec.Code, rec.Body.String())
		}
		var snap putSnapshotResponse
		decodeResponse(t, rec, &snap)
		if snap.BlobBytes != int64(len(blobData)) {
			t.Fatalf("snapshot blobBytes = %d, want %d", snap.BlobBytes, len(blobData))
		}

		tooBig := bytes.Repeat([]byte("B"), 51)
		rec = itPutBlob(t, srv, token, tooBig)
		requireAPIError(t, rec, http.StatusRequestEntityTooLarge, "quota_exceeded")

		exact := bytes.Repeat([]byte("C"), 50)
		rec = itPutBlob(t, srv, token, exact)
		if rec.Code != http.StatusCreated {
			t.Fatalf("exact quota blob status = %d; body=%s", rec.Code, rec.Body.String())
		}
		rec = itPutBlob(t, srv, token, blobData)
		if rec.Code != http.StatusOK {
			t.Fatalf("idempotent existing blob over quota status = %d; body=%s", rec.Code, rec.Body.String())
		}
		rec = doAPI(t, srv, http.MethodGet, "/api/v1/sync/status", nil, map[string]string{"Authorization": "Bearer " + token})
		var status statusResponse
		decodeResponse(t, rec, &status)
		if status.BlobBytes != int64(len(blobData)+len(exact)) {
			t.Fatalf("status blobBytes = %d, want %d", status.BlobBytes, len(blobData)+len(exact))
		}
	})

	t.Run("snapshot quota exceeded rolls back cleanup", func(t *testing.T) {
		blobData := bytes.Repeat([]byte("D"), 100)
		blobSHA := sha256Hex(blobData)
		raw := itFullManifest(t, itNoteID, "image.png", blobSHA, int64(len(blobData)), "quota-fail")
		gz, err := compressManifest(raw)
		if err != nil {
			t.Fatalf("compressManifest: %v", err)
		}
		quota := int64(len(blobData)) + int64(len(gz)) - 1
		if quota < int64(len(blobData)) {
			t.Fatalf("unexpected compressed size %d", len(gz))
		}
		srv, _ := integrationServer(t, func(cfg *Config) {
			cfg.MaxBlobBytes = 200
			cfg.PerUserQuotaBytes = quota
		})
		username := uniqueUsername()
		const password = "secret-pass-1"
		itRegister(t, srv, username, password)
		token, _, _ := itLogin(t, srv, username, password)

		rec := itPutBlob(t, srv, token, blobData)
		if rec.Code != http.StatusCreated {
			t.Fatalf("blob status = %d; body=%s", rec.Code, rec.Body.String())
		}
		rec = itPutSnapshot(t, srv, token, 0, raw)
		requireAPIError(t, rec, http.StatusRequestEntityTooLarge, "quota_exceeded")

		rec = doAPI(t, srv, http.MethodHead, "/api/v1/blobs/"+blobSHA, nil, map[string]string{"Authorization": "Bearer " + token})
		if rec.Code != http.StatusOK {
			t.Fatalf("blob after failed snapshot HEAD = %d", rec.Code)
		}
		rec = doAPI(t, srv, http.MethodGet, "/api/v1/sync/snapshot", nil, map[string]string{"Authorization": "Bearer " + token})
		requireAPIError(t, rec, http.StatusNotFound, "no_snapshot")
		rec = doAPI(t, srv, http.MethodGet, "/api/v1/sync/status", nil, map[string]string{"Authorization": "Bearer " + token})
		var status statusResponse
		decodeResponse(t, rec, &status)
		if status.Revision != 0 || status.HasSnapshot || status.BlobBytes != int64(len(blobData)) {
			t.Fatalf("status after failed snapshot = %+v", status)
		}
	})
}

func TestIntegrationSnapshots(t *testing.T) {
	srv, _ := integrationServer(t, nil)
	username := uniqueUsername()
	const password = "secret-pass-1"
	user := itRegister(t, srv, username, password)
	token, _, _ := itLogin(t, srv, username, password)
	auth := map[string]string{"Authorization": "Bearer " + token}

	rec := doAPI(t, srv, http.MethodGet, "/api/v1/sync/status", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("initial status = %d; body=%s", rec.Code, rec.Body.String())
	}
	requireSecurityHeaders(t, rec)
	var initial statusResponse
	decodeResponse(t, rec, &initial)
	if initial.Revision != 0 || initial.HasSnapshot || initial.UpdatedAt != "" || initial.SHA256 != "" ||
		initial.Counts != (ManifestCounts{}) || initial.BlobBytes != 0 {
		t.Fatalf("initial status = %+v", initial)
	}

	rec = doAPI(t, srv, http.MethodGet, "/api/v1/sync/snapshot", nil, auth)
	requireAPIError(t, rec, http.StatusNotFound, "no_snapshot")

	emptyRaw := itEmptyManifest(t)
	rec = doAPI(t, srv, http.MethodPut, "/api/v1/sync/snapshot", emptyRaw, map[string]string{
		"Authorization": "Bearer " + token,
		"Content-Type":  "application/json",
	})
	requireAPIError(t, rec, http.StatusBadRequest, "invalid_base_revision")
	for _, badBase := range []string{"-1", "abc", "1.0", " 0", "+1", "9223372036854775808"} {
		rec = doAPI(t, srv, http.MethodPut, "/api/v1/sync/snapshot", emptyRaw, map[string]string{
			"Authorization":         "Bearer " + token,
			"Content-Type":          "application/json",
			"X-Dnote-Base-Revision": badBase,
		})
		requireAPIError(t, rec, http.StatusBadRequest, "invalid_base_revision")
	}

	rec = itPutSnapshot(t, srv, token, 0, []byte("{"))
	requireAPIError(t, rec, http.StatusBadRequest, "invalid_request")

	invalidManifests := [][]byte{
		mustJSON(t, map[string]any{
			"formatVersion": 2, "notes": []any{}, "noteProcessing": []any{}, "memories": []any{}, "attachments": []any{},
		}),
		mustJSON(t, map[string]any{
			"formatVersion":  1,
			"notes":          []any{map[string]any{"id": itNoteID}, map[string]any{"id": itNoteID}},
			"noteProcessing": []any{},
			"memories":       []any{},
			"attachments":    []any{},
		}),
		mustJSON(t, map[string]any{
			"formatVersion":  1,
			"notes":          []any{map[string]any{"id": itNoteID}},
			"noteProcessing": []any{},
			"memories": []any{map[string]any{
				"id": itMemoryID, "noteId": itNoteID, "kind": "bogus", "title": "", "content": "",
				"eventTime": "", "keywords": []any{}, "sourceHash": "", "createdAt": "",
			}},
			"attachments": []any{},
		}),
		mustJSON(t, map[string]any{
			"formatVersion":  1,
			"notes":          []any{map[string]any{"id": itNoteID, "attachments": []any{"other.png"}}},
			"noteProcessing": []any{},
			"memories":       []any{},
			"attachments": []any{map[string]any{
				"noteId": itNoteID, "filename": "image.png", "sha256": testSHA, "size": 1,
			}},
		}),
	}
	for _, raw := range invalidManifests {
		rec = itPutSnapshot(t, srv, token, 0, raw)
		requireAPIError(t, rec, http.StatusBadRequest, "invalid_snapshot")
	}

	missingData := []byte("never-uploaded")
	missingSHA := sha256Hex(missingData)
	missingRaw := itFullManifest(t, itNoteID, "image.png", missingSHA, int64(len(missingData)), "missing")
	rec = itPutSnapshot(t, srv, token, 1, missingRaw)
	env := requireAPIError(t, rec, http.StatusConflict, "revision_conflict")
	itRequireDetailsRevision(t, env, 0)
	rec = itPutSnapshot(t, srv, token, 0, missingRaw)
	requireAPIError(t, rec, http.StatusBadRequest, "missing_blob")

	data := bytes.Repeat([]byte("snapshot-data-"), 100)
	sha := sha256Hex(data)
	rec = itPutBlob(t, srv, token, data)
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload blob status = %d; body=%s", rec.Code, rec.Body.String())
	}

	rawV1 := itFullManifest(t, itNoteID, "image.png", sha, int64(len(data)), "title-v1")
	rec = itPutSnapshot(t, srv, token, 0, rawV1)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT snapshot v1 status = %d; body=%s", rec.Code, rec.Body.String())
	}
	requireSecurityHeaders(t, rec)
	var snapV1 putSnapshotResponse
	decodeResponse(t, rec, &snapV1)
	if snapV1.Revision != 1 || snapV1.SHA256 != sha256Hex(rawV1) ||
		snapV1.Counts != (ManifestCounts{Notes: 1, NoteProcessing: 1, Memories: 1, Attachments: 1}) ||
		snapV1.BlobBytes != int64(len(data)) {
		t.Fatalf("snapshot v1 response = %+v", snapV1)
	}
	if _, err := time.Parse(time.RFC3339, snapV1.UpdatedAt); err != nil {
		t.Fatalf("snapshot updatedAt = %q: %v", snapV1.UpdatedAt, err)
	}

	rec = doAPI(t, srv, http.MethodGet, "/api/v1/sync/status", nil, auth)
	var statusV1 statusResponse
	decodeResponse(t, rec, &statusV1)
	if rec.Code != http.StatusOK || statusV1.Revision != 1 || !statusV1.HasSnapshot ||
		statusV1.UpdatedAt != snapV1.UpdatedAt || statusV1.SHA256 != snapV1.SHA256 ||
		statusV1.Counts != snapV1.Counts || statusV1.BlobBytes != snapV1.BlobBytes {
		t.Fatalf("status v1 = %d %+v", rec.Code, statusV1)
	}

	rec = doAPI(t, srv, http.MethodGet, "/api/v1/sync/snapshot", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET snapshot status = %d; body=%s", rec.Code, rec.Body.String())
	}
	requireSecurityHeaders(t, rec)
	if !bytes.Equal(rec.Body.Bytes(), rawV1) {
		t.Fatal("GET snapshot body differs from uploaded manifest")
	}
	if rec.Header().Get("Content-Type") != "application/json" ||
		rec.Header().Get("X-Dnote-Revision") != "1" ||
		rec.Header().Get("X-Dnote-Sha256") != sha256Hex(rawV1) ||
		rec.Header().Get("X-Dnote-Updated-At") != snapV1.UpdatedAt ||
		rec.Header().Get("Content-Length") != strconv.Itoa(len(rawV1)) {
		t.Fatalf("GET snapshot headers = %v", rec.Header())
	}

	meta, gz, err := srv.store.GetSnapshotData(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("GetSnapshotData: %v", err)
	}
	if meta.RawSize != int64(len(rawV1)) || meta.CompressedSize != int64(len(gz)) ||
		meta.SHA256 != sha256Hex(rawV1) {
		t.Fatalf("stored snapshot meta = %+v, gz len=%d", meta, len(gz))
	}
	if len(gz) < 2 || gz[0] != 0x1f || gz[1] != 0x8b {
		t.Fatalf("stored snapshot not gzip: %x", gz[:min(2, len(gz))])
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatalf("gzip open stored snapshot: %v", err)
	}
	unzipped, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("gzip read stored snapshot: %v", err)
	}
	if !bytes.Equal(unzipped, rawV1) {
		t.Fatal("stored gzip decompressed content mismatch")
	}

	rec = itPutSnapshot(t, srv, token, 0, rawV1)
	env = requireAPIError(t, rec, http.StatusConflict, "revision_conflict")
	itRequireDetailsRevision(t, env, 1)

	rawV2 := itFullManifest(t, itNoteID, "image.png", sha, int64(len(data)), "title-v2")
	rec = itPutSnapshot(t, srv, token, 1, rawV2)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT snapshot v2 status = %d; body=%s", rec.Code, rec.Body.String())
	}
	var snapV2 putSnapshotResponse
	decodeResponse(t, rec, &snapV2)
	if snapV2.Revision != 2 || snapV2.SHA256 != sha256Hex(rawV2) || snapV2.BlobBytes != int64(len(data)) {
		t.Fatalf("snapshot v2 response = %+v", snapV2)
	}
	rec = doAPI(t, srv, http.MethodHead, "/api/v1/blobs/"+sha, nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("referenced blob HEAD after v2 = %d", rec.Code)
	}
	rec = doAPI(t, srv, http.MethodGet, "/api/v1/sync/snapshot", nil, auth)
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), rawV2) ||
		rec.Header().Get("X-Dnote-Revision") != "2" {
		t.Fatalf("GET snapshot v2 = %d rev=%s", rec.Code, rec.Header().Get("X-Dnote-Revision"))
	}

	rawV3 := itEmptyManifest(t)
	rec = itPutSnapshot(t, srv, token, 2, rawV3)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT snapshot v3 status = %d; body=%s", rec.Code, rec.Body.String())
	}
	var snapV3 putSnapshotResponse
	decodeResponse(t, rec, &snapV3)
	if snapV3.Revision != 3 || snapV3.BlobBytes != 0 || snapV3.Counts != (ManifestCounts{}) {
		t.Fatalf("snapshot v3 response = %+v", snapV3)
	}
	rec = doAPI(t, srv, http.MethodHead, "/api/v1/blobs/"+sha, nil, auth)
	if rec.Code != http.StatusNotFound || rec.Body.Len() != 0 {
		t.Fatalf("unreferenced blob HEAD after cleanup = %d bodylen=%d", rec.Code, rec.Body.Len())
	}
	rec = doAPI(t, srv, http.MethodGet, "/api/v1/sync/snapshot", nil, auth)
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), rawV3) ||
		rec.Header().Get("X-Dnote-Revision") != "3" {
		t.Fatalf("GET snapshot v3 = %d rev=%s", rec.Code, rec.Header().Get("X-Dnote-Revision"))
	}
	rec = doAPI(t, srv, http.MethodGet, "/api/v1/sync/status", nil, auth)
	var statusV3 statusResponse
	decodeResponse(t, rec, &statusV3)
	if statusV3.Revision != 3 || statusV3.BlobBytes != 0 || statusV3.Counts != (ManifestCounts{}) {
		t.Fatalf("status v3 = %+v", statusV3)
	}
}

func TestIntegrationConcurrentSnapshotConflict(t *testing.T) {
	srv, _ := integrationServer(t, nil)
	username := uniqueUsername()
	const password = "secret-pass-1"
	itRegister(t, srv, username, password)
	token, _, _ := itLogin(t, srv, username, password)

	rawA := mustJSON(t, map[string]any{
		"formatVersion": 1, "dnoteVersion": "a", "notes": []any{}, "noteProcessing": []any{}, "memories": []any{}, "attachments": []any{},
	})
	rawB := mustJSON(t, map[string]any{
		"formatVersion": 1, "dnoteVersion": "b", "notes": []any{}, "noteProcessing": []any{}, "memories": []any{}, "attachments": []any{},
	})
	send := func(raw []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPut, "/api/v1/sync/snapshot", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Dnote-Base-Revision", "0")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}
	recs := make([]*httptest.ResponseRecorder, 2)
	var wg sync.WaitGroup
	for i, raw := range [][]byte{rawA, rawB} {
		wg.Add(1)
		go func(i int, raw []byte) {
			defer wg.Done()
			recs[i] = send(raw)
		}(i, raw)
	}
	wg.Wait()

	okCount := 0
	conflictCount := 0
	for _, rec := range recs {
		switch rec.Code {
		case http.StatusOK:
			okCount++
			var resp putSnapshotResponse
			decodeResponse(t, rec, &resp)
			if resp.Revision != 1 {
				t.Fatalf("concurrent success revision = %d", resp.Revision)
			}
		case http.StatusConflict:
			conflictCount++
			env := requireAPIError(t, rec, http.StatusConflict, "revision_conflict")
			itRequireDetailsRevision(t, env, 1)
		default:
			t.Fatalf("unexpected concurrent status = %d body=%s", rec.Code, rec.Body.String())
		}
	}
	if okCount != 1 || conflictCount != 1 {
		t.Fatalf("ok=%d conflict=%d, want 1 each", okCount, conflictCount)
	}
	rec := doAPI(t, srv, http.MethodGet, "/api/v1/sync/status", nil, map[string]string{"Authorization": "Bearer " + token})
	var status statusResponse
	decodeResponse(t, rec, &status)
	if status.Revision != 1 || !status.HasSnapshot {
		t.Fatalf("status after concurrent updates = %+v", status)
	}
}

func TestIntegrationPersistenceAcrossRestart(t *testing.T) {
	cfg := integrationConfig(t)
	srv1 := newIntegrationServerFromConfig(t, cfg)
	username := uniqueUsername()
	const password = "secret-pass-1"
	user := itRegister(t, srv1, username, password)
	token, _, _ := itLogin(t, srv1, username, password)

	data := []byte("persistent-blob-data")
	sha := sha256Hex(data)
	rec := itPutBlob(t, srv1, token, data)
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload status = %d; body=%s", rec.Code, rec.Body.String())
	}
	raw := itFullManifest(t, itNoteID, "image.png", sha, int64(len(data)), "persist")
	rec = itPutSnapshot(t, srv1, token, 0, raw)
	if rec.Code != http.StatusOK {
		t.Fatalf("snapshot status = %d; body=%s", rec.Code, rec.Body.String())
	}

	srv2 := newIntegrationServerFromConfig(t, cfg)
	auth := map[string]string{"Authorization": "Bearer " + token}
	rec = doAPI(t, srv2, http.MethodGet, "/api/v1/me", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("me after restart = %d; body=%s", rec.Code, rec.Body.String())
	}
	var me struct {
		User userResponse `json:"user"`
	}
	decodeResponse(t, rec, &me)
	if me.User != user {
		t.Fatalf("me after restart = %+v, want %+v", me.User, user)
	}
	rec = doAPI(t, srv2, http.MethodGet, "/api/v1/sync/status", nil, auth)
	var status statusResponse
	decodeResponse(t, rec, &status)
	if status.Revision != 1 || !status.HasSnapshot || status.SHA256 != sha256Hex(raw) ||
		status.BlobBytes != int64(len(data)) {
		t.Fatalf("status after restart = %+v", status)
	}
	rec = doAPI(t, srv2, http.MethodGet, "/api/v1/sync/snapshot", nil, auth)
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), raw) {
		t.Fatalf("snapshot after restart = %d bodylen=%d", rec.Code, rec.Body.Len())
	}
	rec = doAPI(t, srv2, http.MethodGet, "/api/v1/blobs/"+sha, nil, auth)
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), data) {
		t.Fatalf("blob after restart = %d body=%q", rec.Code, rec.Body.String())
	}
	itLogin(t, srv2, username, password)
}

func TestIntegrationRequestLimitsAndSessionExpiration(t *testing.T) {
	srv, _ := integrationServer(t, func(cfg *Config) {
		cfg.MaxSnapshotBytes = 32
		cfg.MaxBlobBytes = 16
	})
	username := uniqueUsername()
	const password = "secret-pass-1"
	itRegister(t, srv, username, password)
	token, _, _ := itLogin(t, srv, username, password)
	auth := map[string]string{"Authorization": "Bearer " + token}

	rec := doAPI(t, srv, http.MethodPut, "/api/v1/sync/snapshot", []byte("0123456789012345678901234567890123"), map[string]string{
		"Authorization":         "Bearer " + token,
		"X-Dnote-Base-Revision": "0",
	})
	requireAPIError(t, rec, http.StatusRequestEntityTooLarge, "snapshot_too_large")

	rec = itPutBlob(t, srv, token, []byte("01234567890123456"))
	requireAPIError(t, rec, http.StatusRequestEntityTooLarge, "blob_too_large")

	rec = doAPI(t, srv, http.MethodPost, "/api/v1/auth/register",
		[]byte(`{"username":"alice","password":"`+strings.Repeat("a", 17000)+`"}`),
		map[string]string{"Content-Type": "application/json"})
	requireAPIError(t, rec, http.StatusBadRequest, "invalid_request")

	_, err := srv.store.pool.Exec(context.Background(),
		`UPDATE sessions SET expires_at = $1 WHERE token_hash = $2`,
		time.Now().UTC().Add(-time.Minute), HashToken(token))
	if err != nil {
		t.Fatalf("expire session: %v", err)
	}
	rec = doAPI(t, srv, http.MethodGet, "/api/v1/me", nil, auth)
	requireAPIError(t, rec, http.StatusUnauthorized, "unauthorized")
}
