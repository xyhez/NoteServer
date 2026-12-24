package app

import (
	"encoding/base64"
	"strings"
	"testing"

	"golang.org/x/crypto/argon2"
)

func TestHashPasswordFormatAndVerify(t *testing.T) {
	const password = "secret-pass-1"
	hash, err := HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatalf("unexpected hash prefix: %q", hash)
	}
	parts := strings.Split(hash, "$")
	if len(parts) != 6 {
		t.Fatalf("hash parts = %d", len(parts))
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) != 16 {
		t.Fatalf("salt len = %d, err=%v", len(salt), err)
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(key) != 32 {
		t.Fatalf("key len = %d, err=%v", len(key), err)
	}
	if !VerifyPassword(password, hash) {
		t.Fatal("VerifyPassword rejected correct password")
	}
	if VerifyPassword("wrong-password", hash) {
		t.Fatal("VerifyPassword accepted wrong password")
	}
	hash2, err := HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword second: %v", err)
	}
	if hash == hash2 {
		t.Fatal("random salt did not change hash")
	}
}

func TestVerifyPasswordMalformed(t *testing.T) {
	valid, err := HashPassword("secret-pass-1")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	parts := strings.Split(valid, "$")
	cases := []string{
		"",
		"plain",
		"$argon2i$v=19$m=19456,t=2,p=1$" + parts[4] + "$" + parts[5],
		"$argon2id$v=18$m=19456,t=2,p=1$" + parts[4] + "$" + parts[5],
		"$argon2id$v=19$m=0,t=2,p=1$" + parts[4] + "$" + parts[5],
		"$argon2id$v=19$m=19456,t=0,p=1$" + parts[4] + "$" + parts[5],
		"$argon2id$v=19$m=19456,t=2,p=0$" + parts[4] + "$" + parts[5],
		"$argon2id$v=19$m=19456,t=2$" + parts[4] + "$" + parts[5],
		"$argon2id$v=19$m=99999999,t=2,p=1$" + parts[4] + "$" + parts[5],
		"$argon2id$v=19$m=19456,t=2,p=1$!!!$" + parts[5],
		"$argon2id$v=19$m=19456,t=2,p=1$" + parts[4] + "$!!!",
		valid + "$extra",
	}
	for _, encoded := range cases {
		if VerifyPassword("secret-pass-1", encoded) {
			t.Fatalf("VerifyPassword accepted malformed hash %q", encoded)
		}
	}
}

func TestVerifyPasswordParsesCustomParams(t *testing.T) {
	salt := []byte("12345678")
	key := argon2.IDKey([]byte("another-password"), salt, 1, 64, 1, 16)
	encoded := "$argon2id$v=19$m=64,t=1,p=1$" + base64.RawStdEncoding.EncodeToString(salt) + "$" + base64.RawStdEncoding.EncodeToString(key)
	if !VerifyPassword("another-password", encoded) {
		t.Fatal("VerifyPassword did not parse custom argon2 parameters")
	}
	if VerifyPassword("bad-password", encoded) {
		t.Fatal("VerifyPassword accepted wrong password for custom params")
	}
}

func TestDummyPasswordHash(t *testing.T) {
	if !strings.HasPrefix(dummyPasswordHash, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatalf("unexpected dummy hash format: %q", dummyPasswordHash)
	}
	if !VerifyPassword("dnote-dummy-password", dummyPasswordHash) {
		t.Fatal("dummy hash should verify fixed password")
	}
	if VerifyPassword("wrong", dummyPasswordHash) {
		t.Fatal("dummy hash accepted wrong password")
	}
}
