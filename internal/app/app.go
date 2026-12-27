package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

var errBodyTooLarge = errors.New("请求体过大")

// Server 持有配置、数据库存储与 HTTP 处理器。
type Server struct {
	cfg             Config
	store           *Store
	logger          *slog.Logger
	loginLimiter    *RateLimiter
	registerLimiter *RateLimiter
	snapshotLimiter *RateLimiter
	snapshotSlot    chan struct{}
	blobSlots       chan struct{}
	handler         http.Handler
	now             func() time.Time
}

// New 连接 PostgreSQL、执行幂等迁移并构造服务。
func New(ctx context.Context, cfg Config, logger *slog.Logger) (*Server, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	poolCfg, err := pgxpool.ParseConfig(cfg.DatabaseURL)
	if err != nil {
		return nil, fmt.Errorf("解析数据库配置失败")
	}
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, fmt.Errorf("创建数据库连接池失败: %w", err)
	}
	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("数据库不可用: %w", err)
	}
	if err := Migrate(ctx, pool); err != nil {
		pool.Close()
		return nil, err
	}
	return newServer(cfg, NewStore(pool), logger), nil
}

func newServer(cfg Config, store *Store, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	s := &Server{
		cfg:             cfg,
		store:           store,
		logger:          logger,
		loginLimiter:    NewRateLimiter(cfg.LoginRateLimit.Max, cfg.LoginRateLimit.Window),
		registerLimiter: NewRateLimiter(cfg.RegisterRateLimit.Max, cfg.RegisterRateLimit.Window),
		snapshotLimiter: NewRateLimiter(60, time.Minute),
		snapshotSlot:    make(chan struct{}, 1),
		blobSlots:       make(chan struct{}, 2),
		now:             time.Now,
	}
	s.handler = s.buildHandler()
	return s
}

func (s *Server) Handler() http.Handler { return s.handler }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.handler.ServeHTTP(w, r)
}

func (s *Server) Close() {
	if s != nil && s.store != nil && s.store.pool != nil {
		s.store.pool.Close()
	}
}

// Run 启动 HTTP 服务，并在 ctx 取消时优雅退出。
func (s *Server) Run(ctx context.Context) error {
	srv := &http.Server{
		Addr:              s.cfg.ListenAddr,
		Handler:           s.handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Minute,
		WriteTimeout:      15 * time.Minute,
		IdleTimeout:       120 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ListenAndServe()
	}()
	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			_ = srv.Close()
			return fmt.Errorf("优雅退出失败: %w", err)
		}
		err := <-errCh
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}

func (s *Server) buildHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	mux.HandleFunc("POST /api/v1/auth/register", s.handleRegister)
	mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/v1/auth/logout", s.requireAuth(s.handleLogout))
	mux.HandleFunc("GET /api/v1/me", s.requireAuth(s.handleMe))
	mux.HandleFunc("GET /api/v1/sync/status", s.requireAuth(s.handleGetSyncStatus))
	mux.HandleFunc("PUT /api/v1/sync/snapshot", s.requireAuth(s.handlePutSnapshot))
	mux.HandleFunc("GET /api/v1/sync/snapshot", s.requireAuth(s.handleGetSnapshot))
	mux.HandleFunc("HEAD /api/v1/blobs/{sha256}", s.requireAuth(s.handleHeadBlob))
	mux.HandleFunc("PUT /api/v1/blobs/{sha256}", s.requireAuth(s.handlePutBlob))
	mux.HandleFunc("GET /api/v1/blobs/{sha256}", s.requireAuth(s.handleGetBlob))
	mux.HandleFunc("GET /api/v1/update/latest", s.handleLatestUpdate)
	mux.HandleFunc("GET /downloads/{name}", s.handleDownload)
	mux.HandleFunc("/", s.handleNotFound)

	var h http.Handler = mux
	h = securityHeadersMiddleware(h)
	h = suppressHeadBodyMiddleware(h)
	h = loggingMiddleware(h, s.logger)
	h = recoveryMiddleware(h, s.logger)
	return h
}

func securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r)
	})
}

type headResponseWriter struct {
	http.ResponseWriter
}

func (w headResponseWriter) Write(p []byte) (int, error) {
	return len(p), nil
}

func (w headResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func suppressHeadBodyMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w = headResponseWriter{ResponseWriter: w}
		}
		next.ServeHTTP(w, r)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (w *statusRecorder) WriteHeader(status int) {
	if !w.wrote {
		w.status = status
		w.wrote = true
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusRecorder) Write(p []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

func (w *statusRecorder) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func loggingMiddleware(next http.Handler, logger *slog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		logger.Info("http 请求",
			"method", r.Method,
			"path", r.URL.Path,
			"status", rec.status,
			"duration_ms", time.Since(start).Milliseconds(),
			"client_ip", clientIP(r),
		)
	})
}

func recoveryMiddleware(next http.Handler, logger *slog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				logger.Error("请求处理发生 panic", "method", r.Method, "path", r.URL.Path)
				writeError(w, http.StatusInternalServerError, "internal_error", "服务器内部错误")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

type errorResponse struct {
	Error errorDetail `json:"error"`
}

type errorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Details any    `json:"details,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code, message string, details ...any) {
	detail := errorDetail{Code: code, Message: message}
	if len(details) > 0 && details[0] != nil {
		detail.Details = details[0]
	}
	writeJSON(w, status, errorResponse{Error: detail})
}

func writeNoContent(w http.ResponseWriter) {
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleNotFound(w http.ResponseWriter, r *http.Request) {
	writeError(w, http.StatusNotFound, "not_found", "接口不存在")
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if s.store == nil || s.store.pool == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.store.Ping(ctx); err != nil {
		s.logger.Warn("健康检查数据库不可用", "err", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func readBodyLimited(r *http.Request, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, errBodyTooLarge
	}
	if r.ContentLength > maxBytes {
		return nil, errBodyTooLarge
	}
	if r.Body == nil {
		return []byte{}, nil
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, errBodyTooLarge
	}
	return data, nil
}

type credentialsRequest struct {
	Username *string `json:"username"`
	Password *string `json:"password"`
}

func decodeCredentials(body []byte) (username, password string, ok bool) {
	if len(bytes.TrimSpace(body)) == 0 {
		return "", "", false
	}
	var req credentialsRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return "", "", false
	}
	if req.Username == nil || req.Password == nil {
		return "", "", false
	}
	return *req.Username, *req.Password, true
}

func clientIP(r *http.Request) string {
	if realIP := strings.TrimSpace(r.Header.Get("X-Real-IP")); realIP != "" {
		if ip := net.ParseIP(realIP); ip != nil {
			return ip.String()
		}
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		if ip := net.ParseIP(host); ip != nil {
			return ip.String()
		}
		return host
	}
	if ip := net.ParseIP(r.RemoteAddr); ip != nil {
		return ip.String()
	}
	return r.RemoteAddr
}

func formatTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}

type userResponse struct {
	ID        string `json:"id"`
	Username  string `json:"username"`
	CreatedAt string `json:"createdAt"`
}

func toUserResponse(u User) userResponse {
	return userResponse{
		ID:        u.ID,
		Username:  u.Username,
		CreatedAt: formatTime(u.CreatedAt),
	}
}
