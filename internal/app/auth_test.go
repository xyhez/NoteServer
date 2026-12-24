package app

import (
	"encoding/base64"
	"regexp"
	"testing"
)

func TestGenerateTokenAndHash(t *testing.T) {
	pattern := regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	token1, hash1, err := GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	if len(token1) != 43 || !pattern.MatchString(token1) {
		t.Fatalf("unexpected token: %q", token1)
	}
	raw, err := base64.RawURLEncoding.DecodeString(token1)
	if err != nil || len(raw) != 32 {
		t.Fatalf("token decoded len = %d, err=%v", len(raw), err)
	}
	if len(hash1) != 64 || hash1 != HashToken(token1) {
		t.Fatalf("unexpected token hash: %q", hash1)
	}
	token2, hash2, err := GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken second: %v", err)
	}
	if token1 == token2 || hash1 == hash2 {
		t.Fatal("tokens should be random and distinct")
	}
	if HashToken("abc") != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatalf("HashToken(abc) = %q", HashToken("abc"))
	}
}

func TestParseBearerToken(t *testing.T) {
	cases := []struct {
		header string
		token  string
		ok     bool
	}{
		{"Bearer abc", "abc", true},
		{"bearer abc", "abc", true},
		{"BEARER   abc  ", "abc", true},
		{"", "", false},
		{"Bearer", "", false},
		{"Bearer   ", "", false},
		{"Basic abc", "", false},
		{"Bearer a b", "", false},
		{"Bearer\tabc", "", false},
	}
	for _, tc := range cases {
		token, ok := parseBearerToken(tc.header)
		if ok != tc.ok || token != tc.token {
			t.Fatalf("parseBearerToken(%q) = %q, %v; want %q, %v", tc.header, token, ok, tc.token, tc.ok)
		}
	}
}
