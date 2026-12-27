package app

import (
	"bytes"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func writeUpdateFile(t *testing.T, root, rel string, content []byte) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
}

func TestLatestUpdateManifest(t *testing.T) {
	root := t.TempDir()
	manifest := []byte(`{"version":"0.6.53","channel":"stable","platform":"windows","arch":"x64","package":{"url":"https://8.141.113.19/downloads/DNote-0.6.53-windows-x64.zip","size":123,"sha256":"` + string(bytes.Repeat([]byte("a"), 64)) + `"}}`)
	writeUpdateFile(t, root, "latest/windows/x64/stable.json", manifest)

	cfg := DefaultConfig()
	cfg.UpdateDir = root
	srv := newServer(cfg, nil, discardLogger())

	rec := doAPI(t, srv, http.MethodGet,
		"/api/v1/update/latest?platform=windows&arch=x64&channel=stable", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	requireSecurityHeaders(t, rec)
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q", ct)
	}
	if !bytes.Equal(rec.Body.Bytes(), manifest) {
		t.Fatalf("body = %s, want %s", rec.Body.String(), manifest)
	}

	// Missing platform/arch/channel combination.
	rec = doAPI(t, srv, http.MethodGet,
		"/api/v1/update/latest?platform=linux&arch=amd64&channel=stable", nil, nil)
	requireAPIError(t, rec, http.StatusNotFound, "update_not_found")

	// Missing and invalid parameters.
	rec = doAPI(t, srv, http.MethodGet, "/api/v1/update/latest", nil, nil)
	requireAPIError(t, rec, http.StatusBadRequest, "invalid_request")
	rec = doAPI(t, srv, http.MethodGet,
		"/api/v1/update/latest?platform=..&arch=x64&channel=stable", nil, nil)
	requireAPIError(t, rec, http.StatusBadRequest, "invalid_request")
	rec = doAPI(t, srv, http.MethodGet,
		"/api/v1/update/latest?platform=WINDOWS&arch=x64&channel=stable", nil, nil)
	requireAPIError(t, rec, http.StatusBadRequest, "invalid_request")

	// Invalid JSON manifest is rejected instead of being served.
	writeUpdateFile(t, root, "latest/linux/amd64/stable.json", []byte("not-json"))
	rec = doAPI(t, srv, http.MethodGet,
		"/api/v1/update/latest?platform=linux&arch=amd64&channel=stable", nil, nil)
	requireAPIError(t, rec, http.StatusInternalServerError, "internal_error")
}

func TestDownloadUpdatePackage(t *testing.T) {
	root := t.TempDir()
	content := []byte("DNote update package bytes")
	writeUpdateFile(t, root, "downloads/DNote-0.6.53-windows-x64.zip", content)

	cfg := DefaultConfig()
	cfg.UpdateDir = root
	srv := newServer(cfg, nil, discardLogger())

	rec := doAPI(t, srv, http.MethodGet, "/downloads/DNote-0.6.53-windows-x64.zip", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	requireSecurityHeaders(t, rec)
	if ct := rec.Header().Get("Content-Type"); ct != "application/octet-stream" {
		t.Fatalf("Content-Type = %q", ct)
	}
	if !bytes.Equal(rec.Body.Bytes(), content) {
		t.Fatalf("body = %q, want %q", rec.Body.Bytes(), content)
	}

	// HEAD returns headers without body.
	rec = doAPI(t, srv, http.MethodHead, "/downloads/DNote-0.6.53-windows-x64.zip", nil, nil)
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatalf("HEAD status=%d bodyLen=%d", rec.Code, rec.Body.Len())
	}
	if got := rec.Header().Get("Content-Length"); got != "26" {
		t.Fatalf("HEAD Content-Length = %q, want 26", got)
	}

	// Missing file.
	rec = doAPI(t, srv, http.MethodGet, "/downloads/missing.zip", nil, nil)
	requireAPIError(t, rec, http.StatusNotFound, "not_found")

	// Hidden files and path separators are rejected.
	rec = doAPI(t, srv, http.MethodGet, "/downloads/.secret", nil, nil)
	requireAPIError(t, rec, http.StatusBadRequest, "invalid_request")
	rec = doAPI(t, srv, http.MethodGet, "/downloads/sub%2Ffile.zip", nil, nil)
	if rec.Code == http.StatusOK {
		t.Fatalf("encoded path separator must not download file")
	}
}
