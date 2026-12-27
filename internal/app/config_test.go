package app

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.ListenAddr != "127.0.0.1:18080" {
		t.Fatalf("ListenAddr = %q", cfg.ListenAddr)
	}
	if cfg.MaxSnapshotBytes != 64<<20 {
		t.Fatalf("MaxSnapshotBytes = %d", cfg.MaxSnapshotBytes)
	}
	if cfg.MaxBlobBytes != 10<<20 {
		t.Fatalf("MaxBlobBytes = %d", cfg.MaxBlobBytes)
	}
	if cfg.PerUserQuotaBytes != 1<<30 {
		t.Fatalf("PerUserQuotaBytes = %d", cfg.PerUserQuotaBytes)
	}
	if cfg.SessionTTL != 720*time.Hour {
		t.Fatalf("SessionTTL = %v", cfg.SessionTTL)
	}
	if cfg.LoginRateLimit != (RateLimit{Max: 60, Window: time.Minute}) {
		t.Fatalf("LoginRateLimit = %+v", cfg.LoginRateLimit)
	}
	if cfg.RegisterRateLimit != (RateLimit{Max: 10, Window: time.Hour}) {
		t.Fatalf("RegisterRateLimit = %+v", cfg.RegisterRateLimit)
	}
	if cfg.UpdateDir != DefaultUpdateDir {
		t.Fatalf("UpdateDir = %q", cfg.UpdateDir)
	}
}

func TestLoadConfig(t *testing.T) {
	clearEnv := func(t *testing.T) {
		for _, name := range []string{
			"DATABASE_URL", "DNOTE_LISTEN_ADDR", "DNOTE_MAX_SNAPSHOT_BYTES",
			"DNOTE_MAX_BLOB_BYTES", "DNOTE_PER_USER_QUOTA_BYTES",
			"DNOTE_SESSION_TTL_HOURS", "DNOTE_LOGIN_RATE_LIMIT", "DNOTE_REGISTER_RATE_LIMIT",
			"DNOTE_UPDATE_DIR",
		} {
			t.Setenv(name, "")
		}
	}

	t.Run("requires database url", func(t *testing.T) {
		clearEnv(t)
		if _, err := LoadConfig(); err == nil {
			t.Fatal("expected error when DATABASE_URL is missing")
		}
	})

	t.Run("defaults", func(t *testing.T) {
		clearEnv(t)
		t.Setenv("DATABASE_URL", "postgres://user:pass@localhost/db")
		cfg, err := LoadConfig()
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		def := DefaultConfig()
		def.DatabaseURL = "postgres://user:pass@localhost/db"
		if cfg != def {
			t.Fatalf("cfg = %+v, want %+v", cfg, def)
		}
	})

	t.Run("overrides", func(t *testing.T) {
		clearEnv(t)
		t.Setenv("DATABASE_URL", "postgres://localhost/db")
		t.Setenv("DNOTE_LISTEN_ADDR", "127.0.0.1:19090")
		t.Setenv("DNOTE_MAX_SNAPSHOT_BYTES", "1024")
		t.Setenv("DNOTE_MAX_BLOB_BYTES", "512")
		t.Setenv("DNOTE_PER_USER_QUOTA_BYTES", "2048")
		t.Setenv("DNOTE_SESSION_TTL_HOURS", "1")
		t.Setenv("DNOTE_LOGIN_RATE_LIMIT", "5/s")
		t.Setenv("DNOTE_REGISTER_RATE_LIMIT", "3/min")
		t.Setenv("DNOTE_UPDATE_DIR", "custom-updates")
		cfg, err := LoadConfig()
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		if cfg.ListenAddr != "127.0.0.1:19090" || cfg.MaxSnapshotBytes != 1024 ||
			cfg.MaxBlobBytes != 512 || cfg.PerUserQuotaBytes != 2048 ||
			cfg.SessionTTL != time.Hour ||
			cfg.LoginRateLimit != (RateLimit{Max: 5, Window: time.Second}) ||
			cfg.RegisterRateLimit != (RateLimit{Max: 3, Window: time.Minute}) ||
			cfg.UpdateDir != "custom-updates" {
			t.Fatalf("unexpected cfg: %+v", cfg)
		}
	})

	invalidCases := []struct {
		name string
		env  string
		val  string
	}{
		{"snapshot bytes", "DNOTE_MAX_SNAPSHOT_BYTES", "-1"},
		{"blob bytes", "DNOTE_MAX_BLOB_BYTES", "abc"},
		{"quota", "DNOTE_PER_USER_QUOTA_BYTES", "0"},
		{"session ttl", "DNOTE_SESSION_TTL_HOURS", "-5"},
		{"session ttl overflow", "DNOTE_SESSION_TTL_HOURS", "999999999999999999"},
		{"login limit format", "DNOTE_LOGIN_RATE_LIMIT", "60"},
		{"register limit unit", "DNOTE_REGISTER_RATE_LIMIT", "10/century"},
	}
	for _, tc := range invalidCases {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			clearEnv(t)
			t.Setenv("DATABASE_URL", "postgres://localhost/db")
			t.Setenv(tc.env, tc.val)
			if _, err := LoadConfig(); err == nil {
				t.Fatalf("expected error for %s=%q", tc.env, tc.val)
			}
		})
	}
}

func TestParseRateLimit(t *testing.T) {
	cases := []struct {
		raw  string
		want RateLimit
		ok   bool
	}{
		{"60/min", RateLimit{60, time.Minute}, true},
		{" 10 / hour ", RateLimit{10, time.Hour}, true},
		{"5/seconds", RateLimit{5, time.Second}, true},
		{"2/days", RateLimit{2, 24 * time.Hour}, true},
		{"0/min", RateLimit{}, false},
		{"-1/min", RateLimit{}, false},
		{"60/unknown", RateLimit{}, false},
		{"60/min/sec", RateLimit{}, false},
		{"", RateLimit{}, false},
	}
	for _, tc := range cases {
		got, err := ParseRateLimit(tc.raw)
		if tc.ok {
			if err != nil || got != tc.want {
				t.Fatalf("ParseRateLimit(%q) = %+v, %v; want %+v", tc.raw, got, err, tc.want)
			}
		} else if err == nil {
			t.Fatalf("ParseRateLimit(%q) expected error, got %+v", tc.raw, got)
		}
	}
}

func TestClientIP(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "192.0.2.10:12345"
	if got := clientIP(req); got != "192.0.2.10" {
		t.Fatalf("clientIP = %q", got)
	}
	req.Header.Set("X-Real-IP", "203.0.113.9")
	if got := clientIP(req); got != "203.0.113.9" {
		t.Fatalf("clientIP with X-Real-IP = %q", got)
	}
	req.Header.Set("X-Real-IP", "not-an-ip")
	if got := clientIP(req); got != "192.0.2.10" {
		t.Fatalf("clientIP with invalid X-Real-IP = %q", got)
	}
	req.RemoteAddr = "[2001:db8::1]:443"
	req.Header.Set("X-Real-IP", "")
	if got := clientIP(req); got != "2001:db8::1" {
		t.Fatalf("clientIP ipv6 = %q", got)
	}
	req.RemoteAddr = "198.51.100.7"
	if got := clientIP(req); got != "198.51.100.7" {
		t.Fatalf("clientIP no port = %q", got)
	}
}

func TestDecodeCredentials(t *testing.T) {
	cases := []struct {
		name string
		body string
		u    string
		p    string
		ok   bool
	}{
		{"valid", `{"username":"Alice","password":"secret-pass-1"}`, "Alice", "secret-pass-1", true},
		{"missing password", `{"username":"alice"}`, "", "", false},
		{"missing username", `{"password":"secret-pass-1"}`, "", "", false},
		{"wrong type", `{"username":1,"password":"secret-pass-1"}`, "", "", false},
		{"null field", `{"username":null,"password":"secret-pass-1"}`, "", "", false},
		{"array", `[]`, "", "", false},
		{"null", `null`, "", "", false},
		{"empty", ``, "", "", false},
		{"trailing", `{"username":"a","password":"b"} {}`, "", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u, p, ok := decodeCredentials([]byte(tc.body))
			if ok != tc.ok || u != tc.u || p != tc.p {
				t.Fatalf("decodeCredentials(%q) = %q, %q, %v", tc.body, u, p, ok)
			}
		})
	}
}

func TestReadBodyLimited(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader([]byte("12345")))
	data, err := readBodyLimited(req, 5)
	if err != nil || string(data) != "12345" {
		t.Fatalf("exact limit failed: %q, %v", data, err)
	}

	req = httptest.NewRequest(http.MethodPost, "/", bytes.NewReader([]byte("123456")))
	req.ContentLength = -1
	if _, err := readBodyLimited(req, 5); !errors.Is(err, errBodyTooLarge) {
		t.Fatalf("expected errBodyTooLarge, got %v", err)
	}

	req = httptest.NewRequest(http.MethodPost, "/", bytes.NewReader([]byte("1234")))
	req.ContentLength = 100
	if _, err := readBodyLimited(req, 5); !errors.Is(err, errBodyTooLarge) {
		t.Fatalf("expected errBodyTooLarge for oversized ContentLength, got %v", err)
	}

	req = httptest.NewRequest(http.MethodPost, "/", nil)
	req.Body = nil
	data, err = readBodyLimited(req, 5)
	if err != nil || len(data) != 0 {
		t.Fatalf("nil body failed: %q, %v", data, err)
	}
}

func TestReadBlobBody(t *testing.T) {
	req := httptest.NewRequest(http.MethodPut, "/", bytes.NewReader([]byte("abc")))
	data, err := readBlobBody(req, 3)
	if err != nil || string(data) != "abc" {
		t.Fatalf("exact limit failed: %q, %v", data, err)
	}
	req = httptest.NewRequest(http.MethodPut, "/", bytes.NewReader([]byte("abcd")))
	req.ContentLength = -1
	if _, err := readBlobBody(req, 3); !errors.Is(err, errBodyTooLarge) {
		t.Fatalf("expected errBodyTooLarge, got %v", err)
	}
	req = httptest.NewRequest(http.MethodPut, "/", io.NopCloser(strings.NewReader("abc")))
	req.ContentLength = -1
	if data, err := readBlobBody(req, 10); err != nil || string(data) != "abc" {
		t.Fatalf("chunked body failed: %q, %v", data, err)
	}
}
