package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const tokenRandomBytes = 32

// GenerateToken 生成 32 字节随机数的 base64url（无填充）token 及其 SHA-256 十六进制摘要。
func GenerateToken() (string, string, error) {
	raw := make([]byte, tokenRandomBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", "", fmt.Errorf("生成 token 失败: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	return token, HashToken(token), nil
}

// HashToken 返回 token 的 SHA-256 十六进制摘要。
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

type authContextKey struct{}

type authInfo struct {
	User      User
	TokenHash string
}

func authFromContext(ctx context.Context) authInfo {
	info, _ := ctx.Value(authContextKey{}).(authInfo)
	return info
}

func parseBearerToken(header string) (string, bool) {
	header = strings.TrimSpace(header)
	const prefix = "bearer "
	if len(header) <= len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return "", false
	}
	token := strings.TrimSpace(header[len(prefix):])
	if token == "" || len(token) > 512 || strings.ContainsAny(token, " \t\r\n") {
		return "", false
	}
	return token, true
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, ok := parseBearerToken(r.Header.Get("Authorization"))
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "未登录或登录已过期")
			return
		}
		tokenHash := HashToken(token)
		user, err := s.store.GetUserByTokenHash(r.Context(), tokenHash, s.now().UTC())
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusUnauthorized, "unauthorized", "未登录或登录已过期")
			return
		}
		if err != nil {
			s.logger.Error("校验会话失败", "err", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "服务器内部错误")
			return
		}
		ctx := context.WithValue(r.Context(), authContextKey{}, authInfo{User: user, TokenHash: tokenHash})
		next(w, r.WithContext(ctx))
	}
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if !s.registerLimiter.Allow(clientIP(r)) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "请求过于频繁，请稍后再试")
		return
	}
	body, err := readBodyLimited(r, maxJSONBodyBytes)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			writeError(w, http.StatusBadRequest, "invalid_request", "请求体超过 16 KiB 上限")
		} else {
			writeError(w, http.StatusBadRequest, "invalid_request", "请求体读取失败")
		}
		return
	}
	usernameRaw, password, ok := decodeCredentials(body)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_request", "请求体必须为包含 username 和 password 的 JSON 对象")
		return
	}
	username, ok := NormalizeUsername(usernameRaw)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_username", "用户名必须为 3-32 位小写字母、数字或 _ . -，且以字母或数字开头")
		return
	}
	if !ValidatePassword(password) {
		writeError(w, http.StatusBadRequest, "invalid_password", "密码长度必须为 8 到 128 字节")
		return
	}
	passwordHash, err := HashPassword(password)
	if err != nil {
		s.logger.Error("生成密码哈希失败", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "服务器内部错误")
		return
	}
	now := s.now().UTC().Truncate(time.Second)
	user, err := s.store.CreateUser(r.Context(), username, passwordHash, now)
	if errors.Is(err, ErrUsernameTaken) {
		writeError(w, http.StatusConflict, "username_taken", "用户名已被占用")
		return
	}
	if err != nil {
		s.logger.Error("创建用户失败", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "服务器内部错误")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"user": toUserResponse(user)})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.loginLimiter.Allow(clientIP(r)) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "请求过于频繁，请稍后再试")
		return
	}
	body, err := readBodyLimited(r, maxJSONBodyBytes)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			writeError(w, http.StatusBadRequest, "invalid_request", "请求体超过 16 KiB 上限")
		} else {
			writeError(w, http.StatusBadRequest, "invalid_request", "请求体读取失败")
		}
		return
	}
	usernameRaw, password, ok := decodeCredentials(body)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_request", "请求体必须为包含 username 和 password 的 JSON 对象")
		return
	}
	username := strings.ToLower(usernameRaw)
	user, passwordHash, err := s.store.GetUserByUsername(r.Context(), username)
	if errors.Is(err, ErrNotFound) {
		// 对不存在的用户执行等价耗时校验，避免通过耗时枚举用户名。
		_ = VerifyPassword(password, dummyPasswordHash)
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "账号或密码错误")
		return
	}
	if err != nil {
		s.logger.Error("查询用户失败", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "服务器内部错误")
		return
	}
	if !VerifyPassword(password, passwordHash) {
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "账号或密码错误")
		return
	}
	token, tokenHash, err := GenerateToken()
	if err != nil {
		s.logger.Error("生成会话令牌失败", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "服务器内部错误")
		return
	}
	now := s.now().UTC().Truncate(time.Second)
	expiresAt := now.Add(s.cfg.SessionTTL).Truncate(time.Second)
	if err := s.store.CreateSession(r.Context(), user.ID, tokenHash, expiresAt, now); err != nil {
		s.logger.Error("创建会话失败", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "服务器内部错误")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"token":     token,
		"expiresAt": formatTime(expiresAt),
		"user":      toUserResponse(user),
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	auth := authFromContext(r.Context())
	if err := s.store.DeleteSession(r.Context(), auth.User.ID, auth.TokenHash); err != nil {
		s.logger.Error("删除会话失败", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "服务器内部错误")
		return
	}
	writeNoContent(w)
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	auth := authFromContext(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"user": toUserResponse(auth.User)})
}
