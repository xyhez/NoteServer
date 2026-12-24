package app

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"
)

const (
	testNoteID   = "11111111-1111-4111-8111-111111111111"
	testMemoryID = "22222222-2222-4222-8222-222222222222"
	testSHA      = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

func TestNormalizeUsername(t *testing.T) {
	valid := map[string]string{
		"alice":                 "alice",
		"Alice_1":               "alice_1",
		"abc":                   "abc",
		strings.Repeat("a", 32): strings.Repeat("a", 32),
		"a0._-z":                "a0._-z",
		"USER.NAME-01":          "user.name-01",
	}
	for raw, want := range valid {
		got, ok := NormalizeUsername(raw)
		if !ok || got != want {
			t.Fatalf("NormalizeUsername(%q) = %q, %v; want %q", raw, got, ok, want)
		}
	}
	invalid := []string{
		"",
		"ab",
		strings.Repeat("a", 33),
		"_abc",
		"-abc",
		".abc",
		"a bc",
		"abc!",
		"张三abc",
		"abc中文",
	}
	for _, raw := range invalid {
		if got, ok := NormalizeUsername(raw); ok {
			t.Fatalf("NormalizeUsername(%q) accepted as %q", raw, got)
		}
	}
}

func TestValidatePassword(t *testing.T) {
	valid := []string{
		"12345678",
		strings.Repeat("a", 128),
		strings.Repeat("密", 3), // 9 字节
		" 1234567",             // 8 字节且不做裁剪
	}
	for _, p := range valid {
		if !ValidatePassword(p) {
			t.Fatalf("ValidatePassword rejected %q (len=%d)", p, len(p))
		}
	}
	invalid := []string{
		"1234567",
		strings.Repeat("a", 129),
		strings.Repeat("密", 2), // 6 字节
	}
	for _, p := range invalid {
		if ValidatePassword(p) {
			t.Fatalf("ValidatePassword accepted %q (len=%d)", p, len(p))
		}
	}
}

func TestIdentifiers(t *testing.T) {
	if !ValidUUID(testNoteID) || !ValidUUID(strings.ToUpper(testNoteID)) {
		t.Fatal("ValidUUID rejected canonical UUID")
	}
	if norm, ok := NormalizeUUID(strings.ToUpper(testNoteID)); !ok || norm != testNoteID {
		t.Fatalf("NormalizeUUID = %q, %v", norm, ok)
	}
	for _, s := range []string{"", "not-a-uuid", "11111111111141118111111111111111", "11111111-1111-4111-8111-11111111111g"} {
		if ValidUUID(s) {
			t.Fatalf("ValidUUID accepted %q", s)
		}
	}

	if !ValidSHA256(testSHA) {
		t.Fatal("ValidSHA256 rejected lowercase hex")
	}
	for _, s := range []string{"", strings.ToUpper(testSHA), testSHA[:63], testSHA + "a"} {
		if ValidSHA256(s) {
			t.Fatalf("ValidSHA256 accepted %q", s)
		}
	}

	validNames := []string{"a", "A", "a.png", "file-01_2.TXT", "0" + strings.Repeat("a", 127)}
	for _, s := range validNames {
		if !ValidAttachmentFilename(s) {
			t.Fatalf("ValidAttachmentFilename rejected %q", s)
		}
	}
	invalidNames := []string{"", "_a", ".a", "-a", "a/b", "a b", "a" + strings.Repeat("b", 128), "中文.png"}
	for _, s := range invalidNames {
		if ValidAttachmentFilename(s) {
			t.Fatalf("ValidAttachmentFilename accepted %q", s)
		}
	}
}

func TestParseBaseRevision(t *testing.T) {
	valid := map[string]int64{"0": 0, "1": 1, "2": 2, "9223372036854775807": 1<<63 - 1}
	for raw, want := range valid {
		got, err := ParseBaseRevision(raw)
		if err != nil || got != want {
			t.Fatalf("ParseBaseRevision(%q) = %d, %v", raw, got, err)
		}
	}
	for _, raw := range []string{"", "-1", "abc", "1.0", " 1", "1 ", "+1", "1e2", "9223372036854775808"} {
		if _, err := ParseBaseRevision(raw); err == nil {
			t.Fatalf("ParseBaseRevision(%q) accepted", raw)
		}
	}
}

func validManifestBytes(t *testing.T) []byte {
	t.Helper()
	manifest := map[string]any{
		"formatVersion": 1,
		"dnoteVersion":  "0.6.53",
		"exportedAt":    "2026-12-24T00:00:00Z",
		"notes": []any{
			map[string]any{
				"id":          testNoteID,
				"attachments": []any{"image.png"},
				"title":       123, // 其余字段允许任意 JSON 透传
				"nested":      map[string]any{"arr": []any{1, 2, 3}},
			},
		},
		"noteProcessing": []any{
			map[string]any{
				"noteId":           testNoteID,
				"extractedHash":    "hash",
				"extractedAt":      "2026-12-24T00:00:00Z",
				"extractorVersion": 1.5,
				"lastError":        "",
				"lastAttemptAt":    "2026-12-24T00:00:00Z",
			},
		},
		"memories": []any{
			map[string]any{
				"id":         testMemoryID,
				"noteId":     testNoteID,
				"kind":       "fact",
				"title":      "title",
				"content":    "content",
				"eventTime":  "2026-12-24T00:00:00Z",
				"keywords":   []any{"k1", "k2"},
				"sourceHash": "src",
				"createdAt":  "2026-12-24T00:00:00Z",
			},
		},
		"attachments": []any{
			map[string]any{
				"noteId":   testNoteID,
				"filename": "image.png",
				"sha256":   testSHA,
				"size":     int64(123),
			},
		},
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	return data
}

func TestValidateManifestValid(t *testing.T) {
	raw := validManifestBytes(t)
	validated, err := ValidateManifest(raw, 1024)
	if err != nil {
		t.Fatalf("ValidateManifest: %v", err)
	}
	wantCounts := ManifestCounts{Notes: 1, NoteProcessing: 1, Memories: 1, Attachments: 1}
	if validated.Counts != wantCounts {
		t.Fatalf("counts = %+v", validated.Counts)
	}
	if len(validated.Attachments) != 1 {
		t.Fatalf("attachments = %+v", validated.Attachments)
	}
	a := validated.Attachments[0]
	if a.NoteID != testNoteID || a.Filename != "image.png" || a.SHA256 != testSHA || a.Size != 123 {
		t.Fatalf("attachment = %+v", a)
	}

	// 可选字段 dnoteVersion / exportedAt 缺失，且 notes 不含 attachments 也应允许。
	raw2 := []byte(`{"formatVersion":1,"notes":[{"id":"` + testNoteID + `"}],"noteProcessing":[],"memories":[],"attachments":[]}`)
	validated2, err := ValidateManifest(raw2, 1024)
	if err != nil {
		t.Fatalf("minimal manifest rejected: %v", err)
	}
	if validated2.Counts.Notes != 1 || len(validated2.Attachments) != 0 {
		t.Fatalf("minimal validated = %+v", validated2)
	}

	// 四个数组均为空也是合法快照。
	emptyRaw := []byte(`{"formatVersion":1,"notes":[],"noteProcessing":[],"memories":[],"attachments":[]}`)
	emptyValidated, err := ValidateManifest(emptyRaw, 1024)
	if err != nil {
		t.Fatalf("empty manifest rejected: %v", err)
	}
	if emptyValidated.Counts != (ManifestCounts{}) || len(emptyValidated.Attachments) != 0 {
		t.Fatalf("empty validated = %+v", emptyValidated)
	}

	// size=0 与 size=maxBlobBytes 都应允许。
	for _, size := range []int64{0, 1024} {
		raw3 := []byte(`{"formatVersion":1,"notes":[{"id":"` + testNoteID + `","attachments":["a"]}],"noteProcessing":[],"memories":[],"attachments":[{"noteId":"` + testNoteID + `","filename":"a","sha256":"` + testSHA + `","size":` + jsonInt(size) + `}]}`)
		if _, err := ValidateManifest(raw3, 1024); err != nil {
			t.Fatalf("size %d rejected: %v", size, err)
		}
	}
}

func jsonInt(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestValidateManifestErrors(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		code string
	}{
		{"empty", "", "invalid_request"},
		{"malformed json", "{", "invalid_request"},
		{"top array", "[]", "invalid_snapshot"},
		{"missing formatVersion", `{"notes":[],"noteProcessing":[],"memories":[],"attachments":[]}`, "invalid_snapshot"},
		{"formatVersion 2", `{"formatVersion":2,"notes":[],"noteProcessing":[],"memories":[],"attachments":[]}`, "invalid_snapshot"},
		{"formatVersion string", `{"formatVersion":"1","notes":[],"noteProcessing":[],"memories":[],"attachments":[]}`, "invalid_snapshot"},
		{"dnoteVersion number", `{"formatVersion":1,"dnoteVersion":1,"notes":[],"noteProcessing":[],"memories":[],"attachments":[]}`, "invalid_snapshot"},
		{"missing notes", `{"formatVersion":1,"noteProcessing":[],"memories":[],"attachments":[]}`, "invalid_snapshot"},
		{"missing noteProcessing", `{"formatVersion":1,"notes":[],"memories":[],"attachments":[]}`, "invalid_snapshot"},
		{"missing memories", `{"formatVersion":1,"notes":[],"noteProcessing":[],"attachments":[]}`, "invalid_snapshot"},
		{"missing attachments", `{"formatVersion":1,"notes":[],"noteProcessing":[],"memories":[]}`, "invalid_snapshot"},
		{"notes null", `{"formatVersion":1,"notes":null,"noteProcessing":[],"memories":[],"attachments":[]}`, "invalid_snapshot"},
		{"notes object", `{"formatVersion":1,"notes":{},"noteProcessing":[],"memories":[],"attachments":[]}`, "invalid_snapshot"},
		{"note not object", `{"formatVersion":1,"notes":[1],"noteProcessing":[],"memories":[],"attachments":[]}`, "invalid_snapshot"},
		{"note missing id", `{"formatVersion":1,"notes":[{}],"noteProcessing":[],"memories":[],"attachments":[]}`, "invalid_snapshot"},
		{"note invalid id", `{"formatVersion":1,"notes":[{"id":"bad"}],"noteProcessing":[],"memories":[],"attachments":[]}`, "invalid_snapshot"},
		{"duplicate note id", `{"formatVersion":1,"notes":[{"id":"` + testNoteID + `"},{"id":"` + strings.ToUpper(testNoteID) + `"}],"noteProcessing":[],"memories":[],"attachments":[]}`, "invalid_snapshot"},
		{"note attachments not array", `{"formatVersion":1,"notes":[{"id":"` + testNoteID + `","attachments":"a.png"}],"noteProcessing":[],"memories":[],"attachments":[]}`, "invalid_snapshot"},
		{"note attachments item not string", `{"formatVersion":1,"notes":[{"id":"` + testNoteID + `","attachments":[1]}],"noteProcessing":[],"memories":[],"attachments":[]}`, "invalid_snapshot"},
		{"note attachments bad filename", `{"formatVersion":1,"notes":[{"id":"` + testNoteID + `","attachments":["../a.png"]}],"noteProcessing":[],"memories":[],"attachments":[]}`, "invalid_snapshot"},
		{"note attachments duplicate filename", `{"formatVersion":1,"notes":[{"id":"` + testNoteID + `","attachments":["a.png","a.png"]}],"noteProcessing":[],"memories":[],"attachments":[]}`, "invalid_snapshot"},
		{"note attachment missing manifest entry", `{"formatVersion":1,"notes":[{"id":"` + testNoteID + `","attachments":["a.png"]}],"noteProcessing":[],"memories":[],"attachments":[]}`, "invalid_snapshot"},
		{"processing not object", `{"formatVersion":1,"notes":[{"id":"` + testNoteID + `"}],"noteProcessing":[null],"memories":[],"attachments":[]}`, "invalid_snapshot"},
		{"processing unknown note", `{"formatVersion":1,"notes":[],"noteProcessing":[{"noteId":"` + testNoteID + `","extractedHash":"","extractedAt":"","extractorVersion":0,"lastError":"","lastAttemptAt":""}],"memories":[],"attachments":[]}`, "invalid_snapshot"},
		{"processing duplicate", `{"formatVersion":1,"notes":[{"id":"` + testNoteID + `"}],"noteProcessing":[{"noteId":"` + testNoteID + `","extractedHash":"","extractedAt":"","extractorVersion":0,"lastError":"","lastAttemptAt":""},{"noteId":"` + testNoteID + `","extractedHash":"","extractedAt":"","extractorVersion":0,"lastError":"","lastAttemptAt":""}],"memories":[],"attachments":[]}`, "invalid_snapshot"},
		{"processing version string", `{"formatVersion":1,"notes":[{"id":"` + testNoteID + `"}],"noteProcessing":[{"noteId":"` + testNoteID + `","extractedHash":"","extractedAt":"","extractorVersion":"0","lastError":"","lastAttemptAt":""}],"memories":[],"attachments":[]}`, "invalid_snapshot"},
		{"processing missing field", `{"formatVersion":1,"notes":[{"id":"` + testNoteID + `"}],"noteProcessing":[{"noteId":"` + testNoteID + `","extractedHash":"","extractedAt":"","extractorVersion":0,"lastError":""}],"memories":[],"attachments":[]}`, "invalid_snapshot"},
		{"memory kind invalid", `{"formatVersion":1,"notes":[{"id":"` + testNoteID + `"}],"noteProcessing":[],"memories":[{"id":"` + testMemoryID + `","noteId":"` + testNoteID + `","kind":"unknown","title":"","content":"","eventTime":"","keywords":[],"sourceHash":"","createdAt":""}],"attachments":[]}`, "invalid_snapshot"},
		{"memory unknown note", `{"formatVersion":1,"notes":[],"noteProcessing":[],"memories":[{"id":"` + testMemoryID + `","noteId":"` + testNoteID + `","kind":"fact","title":"","content":"","eventTime":"","keywords":[],"sourceHash":"","createdAt":""}],"attachments":[]}`, "invalid_snapshot"},
		{"memory duplicate id", `{"formatVersion":1,"notes":[{"id":"` + testNoteID + `"}],"noteProcessing":[],"memories":[{"id":"` + testMemoryID + `","noteId":"` + testNoteID + `","kind":"fact","title":"","content":"","eventTime":"","keywords":[],"sourceHash":"","createdAt":""},{"id":"` + testMemoryID + `","noteId":"` + testNoteID + `","kind":"fact","title":"","content":"","eventTime":"","keywords":[],"sourceHash":"","createdAt":""}],"attachments":[]}`, "invalid_snapshot"},
		{"memory keywords not array", `{"formatVersion":1,"notes":[{"id":"` + testNoteID + `"}],"noteProcessing":[],"memories":[{"id":"` + testMemoryID + `","noteId":"` + testNoteID + `","kind":"fact","title":"","content":"","eventTime":"","keywords":"k","sourceHash":"","createdAt":""}],"attachments":[]}`, "invalid_snapshot"},
		{"memory keywords item not string", `{"formatVersion":1,"notes":[{"id":"` + testNoteID + `"}],"noteProcessing":[],"memories":[{"id":"` + testMemoryID + `","noteId":"` + testNoteID + `","kind":"fact","title":"","content":"","eventTime":"","keywords":[1],"sourceHash":"","createdAt":""}],"attachments":[]}`, "invalid_snapshot"},
		{"attachment unknown note", `{"formatVersion":1,"notes":[],"noteProcessing":[],"memories":[],"attachments":[{"noteId":"` + testNoteID + `","filename":"a.png","sha256":"` + testSHA + `","size":1}]}`, "invalid_snapshot"},
		{"attachment filename invalid", `{"formatVersion":1,"notes":[{"id":"` + testNoteID + `","attachments":["a.png"]}],"noteProcessing":[],"memories":[],"attachments":[{"noteId":"` + testNoteID + `","filename":"../a.png","sha256":"` + testSHA + `","size":1}]}`, "invalid_snapshot"},
		{"attachment sha invalid", `{"formatVersion":1,"notes":[{"id":"` + testNoteID + `","attachments":["a.png"]}],"noteProcessing":[],"memories":[],"attachments":[{"noteId":"` + testNoteID + `","filename":"a.png","sha256":"` + strings.ToUpper(testSHA) + `","size":1}]}`, "invalid_snapshot"},
		{"attachment not in note", `{"formatVersion":1,"notes":[{"id":"` + testNoteID + `","attachments":["b.png"]}],"noteProcessing":[],"memories":[],"attachments":[{"noteId":"` + testNoteID + `","filename":"a.png","sha256":"` + testSHA + `","size":1}]}`, "invalid_snapshot"},
		{"attachment duplicate", `{"formatVersion":1,"notes":[{"id":"` + testNoteID + `","attachments":["a.png"]}],"noteProcessing":[],"memories":[],"attachments":[{"noteId":"` + testNoteID + `","filename":"a.png","sha256":"` + testSHA + `","size":1},{"noteId":"` + testNoteID + `","filename":"a.png","sha256":"` + testSHA + `","size":1}]}`, "invalid_snapshot"},
		{"attachment size negative", `{"formatVersion":1,"notes":[{"id":"` + testNoteID + `","attachments":["a.png"]}],"noteProcessing":[],"memories":[],"attachments":[{"noteId":"` + testNoteID + `","filename":"a.png","sha256":"` + testSHA + `","size":-1}]}`, "invalid_snapshot"},
		{"attachment size too big", `{"formatVersion":1,"notes":[{"id":"` + testNoteID + `","attachments":["a.png"]}],"noteProcessing":[],"memories":[],"attachments":[{"noteId":"` + testNoteID + `","filename":"a.png","sha256":"` + testSHA + `","size":1025}]}`, "invalid_snapshot"},
		{"attachment size fractional", `{"formatVersion":1,"notes":[{"id":"` + testNoteID + `","attachments":["a.png"]}],"noteProcessing":[],"memories":[],"attachments":[{"noteId":"` + testNoteID + `","filename":"a.png","sha256":"` + testSHA + `","size":1.5}]}`, "invalid_snapshot"},
		{"attachment same sha diff size", `{"formatVersion":1,"notes":[{"id":"` + testNoteID + `","attachments":["a.png","b.png"]}],"noteProcessing":[],"memories":[],"attachments":[{"noteId":"` + testNoteID + `","filename":"a.png","sha256":"` + testSHA + `","size":1},{"noteId":"` + testNoteID + `","filename":"b.png","sha256":"` + testSHA + `","size":2}]}`, "invalid_snapshot"},
		{"attachment missing size", `{"formatVersion":1,"notes":[{"id":"` + testNoteID + `","attachments":["a.png"]}],"noteProcessing":[],"memories":[],"attachments":[{"noteId":"` + testNoteID + `","filename":"a.png","sha256":"` + testSHA + `"}]}`, "invalid_snapshot"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ValidateManifest([]byte(tc.raw), 1024)
			if err == nil {
				t.Fatal("expected validation error")
			}
			var verr *ManifestValidationError
			if !asValidationError(err, &verr) {
				t.Fatalf("unexpected error type %T: %v", err, err)
			}
			if verr.Code != tc.code {
				t.Fatalf("code = %q, want %q (%s)", verr.Code, tc.code, verr.Message)
			}
		})
	}
}

func asValidationError(err error, target **ManifestValidationError) bool {
	verr, ok := err.(*ManifestValidationError)
	if ok {
		*target = verr
	}
	return ok
}

func TestCompressAndShaHelpers(t *testing.T) {
	raw := bytes.Repeat([]byte(`{"data":"重复内容"}`), 100)
	gz, err := compressManifest(raw)
	if err != nil {
		t.Fatalf("compressManifest: %v", err)
	}
	if len(gz) < 2 || gz[0] != 0x1f || gz[1] != 0x8b {
		t.Fatalf("not gzip data: %x", gz[:min(2, len(gz))])
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	got, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("gzip read: %v", err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatal("gzip roundtrip mismatch")
	}
	if sha256Hex([]byte("abc")) != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatalf("sha256Hex mismatch")
	}
	if got := formatTime(time.Date(2026, 1, 1, 0, 0, 0, 0, time.FixedZone("x", 8*3600))); got != "2025-12-31T16:00:00Z" {
		t.Fatalf("formatTime = %q", got)
	}
}
