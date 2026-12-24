package app

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	argon2Memory  uint32 = 19456
	argon2Time    uint32 = 2
	argon2Threads uint8  = 1
	argon2SaltLen        = 16
	argon2KeyLen  uint32 = 32
	argon2Version        = 19
)

// dummyPasswordHash 用于用户名不存在时的等价耗时校验，参数与真实密码一致。
var dummyPasswordHash = func() string {
	salt := []byte("dnote-dummy-salt")
	key := argon2.IDKey([]byte("dnote-dummy-password"), salt, argon2Time, argon2Memory, argon2Threads, argon2KeyLen)
	return encodeArgon2id(salt, key)
}()

// HashPassword 使用随机盐生成 Argon2id 密码哈希。
func HashPassword(password string) (string, error) {
	salt := make([]byte, argon2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("生成密码盐失败: %w", err)
	}
	key := argon2.IDKey([]byte(password), salt, argon2Time, argon2Memory, argon2Threads, argon2KeyLen)
	return encodeArgon2id(salt, key), nil
}

func encodeArgon2id(salt, key []byte) string {
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2Version, argon2Memory, argon2Time, argon2Threads,
		b64.EncodeToString(salt), b64.EncodeToString(key))
}

// VerifyPassword 解析存储的 Argon2id 哈希并用常量时间比较。
func VerifyPassword(password, encoded string) bool {
	params, salt, expected, err := parseArgon2id(encoded)
	if err != nil {
		return false
	}
	actual := argon2.IDKey([]byte(password), salt, params.time, params.memory, params.threads, uint32(len(expected)))
	return subtle.ConstantTimeCompare(actual, expected) == 1
}

type argon2Params struct {
	memory  uint32
	time    uint32
	threads uint8
}

func parseArgon2id(encoded string) (argon2Params, []byte, []byte, error) {
	var params argon2Params
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return params, nil, nil, errors.New("密码哈希格式不是 argon2id")
	}
	if parts[2] != "v=19" {
		return params, nil, nil, errors.New("不支持的 argon2 版本")
	}

	fields := strings.Split(parts[3], ",")
	if len(fields) != 3 {
		return params, nil, nil, errors.New("argon2 参数格式错误")
	}
	values := make(map[string]string, 3)
	for _, field := range fields {
		kv := strings.SplitN(field, "=", 2)
		if len(kv) != 2 {
			return params, nil, nil, errors.New("argon2 参数格式错误")
		}
		values[kv[0]] = kv[1]
	}
	m, err := parseArgon2Uint(values["m"], 32)
	if err != nil || m == 0 || m > 1<<20 {
		return params, nil, nil, errors.New("argon2 memory 参数无效")
	}
	t, err := parseArgon2Uint(values["t"], 32)
	if err != nil || t == 0 || t > 64 {
		return params, nil, nil, errors.New("argon2 time 参数无效")
	}
	p, err := parseArgon2Uint(values["p"], 8)
	if err != nil || p == 0 || p > 64 {
		return params, nil, nil, errors.New("argon2 threads 参数无效")
	}
	params.memory = uint32(m)
	params.time = uint32(t)
	params.threads = uint8(p)

	b64 := base64.RawStdEncoding
	salt, err := b64.DecodeString(parts[4])
	if err != nil || len(salt) == 0 || len(salt) > 64 {
		return params, nil, nil, errors.New("argon2 盐无效")
	}
	key, err := b64.DecodeString(parts[5])
	if err != nil || len(key) == 0 || len(key) > 128 {
		return params, nil, nil, errors.New("argon2 哈希无效")
	}
	return params, salt, key, nil
}

func parseArgon2Uint(raw string, bitSize int) (uint64, error) {
	if raw == "" || strings.ContainsAny(raw, "+-") {
		return 0, errors.New("无效数字")
	}
	return strconv.ParseUint(raw, 10, bitSize)
}
