package app

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultListenAddr        = "127.0.0.1:18080"
	DefaultMaxSnapshotBytes  = int64(64 << 20) // 64 MiB
	DefaultMaxBlobBytes      = int64(10 << 20) // 10 MiB
	DefaultPerUserQuotaBytes = int64(1 << 30)  // 1 GiB
	DefaultSessionTTL        = 720 * time.Hour // 30 天
	DefaultUpdateDir         = "updates"
)

// RateLimit 表示一个固定时间窗口内允许的最大请求次数。
type RateLimit struct {
	Max    int
	Window time.Duration
}

// Config 是服务端运行配置，全部来自环境变量。
type Config struct {
	DatabaseURL       string
	ListenAddr        string
	MaxSnapshotBytes  int64
	MaxBlobBytes      int64
	PerUserQuotaBytes int64
	SessionTTL        time.Duration
	LoginRateLimit    RateLimit
	RegisterRateLimit RateLimit
	UpdateDir         string
}

// DefaultConfig 返回协议规定的默认配置（不含 DATABASE_URL）。
func DefaultConfig() Config {
	return Config{
		ListenAddr:        DefaultListenAddr,
		MaxSnapshotBytes:  DefaultMaxSnapshotBytes,
		MaxBlobBytes:      DefaultMaxBlobBytes,
		PerUserQuotaBytes: DefaultPerUserQuotaBytes,
		SessionTTL:        DefaultSessionTTL,
		LoginRateLimit:    RateLimit{Max: 60, Window: time.Minute},
		RegisterRateLimit: RateLimit{Max: 10, Window: time.Hour},
		UpdateDir:         DefaultUpdateDir,
	}
}

// LoadConfig 从环境变量读取并校验配置。
// 支持的环境变量：
//   - DATABASE_URL（必填）
//   - DNOTE_LISTEN_ADDR（默认 127.0.0.1:18080）
//   - DNOTE_MAX_SNAPSHOT_BYTES（默认 64 MiB）
//   - DNOTE_MAX_BLOB_BYTES（默认 10 MiB）
//   - DNOTE_PER_USER_QUOTA_BYTES（默认 1 GiB）
//   - DNOTE_SESSION_TTL_HOURS（默认 720）
//   - DNOTE_LOGIN_RATE_LIMIT（默认 60/min）
//   - DNOTE_REGISTER_RATE_LIMIT（默认 10/hour）
//   - DNOTE_UPDATE_DIR（默认 updates，相对进程工作目录）
func LoadConfig() (Config, error) {
	cfg := DefaultConfig()

	cfg.DatabaseURL = strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if cfg.DatabaseURL == "" {
		return Config{}, fmt.Errorf("环境变量 DATABASE_URL 未设置")
	}

	if v := strings.TrimSpace(os.Getenv("DNOTE_LISTEN_ADDR")); v != "" {
		cfg.ListenAddr = v
	}

	var err error
	if cfg.UpdateDir, err = parseEnvUpdateDir("DNOTE_UPDATE_DIR", cfg.UpdateDir); err != nil {
		return Config{}, err
	}
	if cfg.MaxSnapshotBytes, err = parseEnvPositiveInt64("DNOTE_MAX_SNAPSHOT_BYTES", cfg.MaxSnapshotBytes); err != nil {
		return Config{}, err
	}
	if cfg.MaxBlobBytes, err = parseEnvPositiveInt64("DNOTE_MAX_BLOB_BYTES", cfg.MaxBlobBytes); err != nil {
		return Config{}, err
	}
	if cfg.PerUserQuotaBytes, err = parseEnvPositiveInt64("DNOTE_PER_USER_QUOTA_BYTES", cfg.PerUserQuotaBytes); err != nil {
		return Config{}, err
	}

	hours, err := parseEnvPositiveInt64("DNOTE_SESSION_TTL_HOURS", 720)
	if err != nil {
		return Config{}, err
	}
	const maxDuration = time.Duration(1<<63 - 1)
	if hours > int64(maxDuration/time.Hour) {
		return Config{}, fmt.Errorf("环境变量 DNOTE_SESSION_TTL_HOURS 超出范围")
	}
	cfg.SessionTTL = time.Duration(hours) * time.Hour

	if v := strings.TrimSpace(os.Getenv("DNOTE_LOGIN_RATE_LIMIT")); v != "" {
		cfg.LoginRateLimit, err = ParseRateLimit(v)
		if err != nil {
			return Config{}, fmt.Errorf("环境变量 DNOTE_LOGIN_RATE_LIMIT 无效: %w", err)
		}
	}
	if v := strings.TrimSpace(os.Getenv("DNOTE_REGISTER_RATE_LIMIT")); v != "" {
		cfg.RegisterRateLimit, err = ParseRateLimit(v)
		if err != nil {
			return Config{}, fmt.Errorf("环境变量 DNOTE_REGISTER_RATE_LIMIT 无效: %w", err)
		}
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate 检查配置的数值约束。
func (c Config) Validate() error {
	if strings.TrimSpace(c.DatabaseURL) == "" {
		return fmt.Errorf("DATABASE_URL 不能为空")
	}
	if strings.TrimSpace(c.ListenAddr) == "" {
		return fmt.Errorf("监听地址不能为空")
	}
	if c.MaxSnapshotBytes <= 0 {
		return fmt.Errorf("DNOTE_MAX_SNAPSHOT_BYTES 必须为正整数")
	}
	if c.MaxBlobBytes <= 0 {
		return fmt.Errorf("DNOTE_MAX_BLOB_BYTES 必须为正整数")
	}
	if c.PerUserQuotaBytes <= 0 {
		return fmt.Errorf("DNOTE_PER_USER_QUOTA_BYTES 必须为正整数")
	}
	if c.SessionTTL <= 0 {
		return fmt.Errorf("DNOTE_SESSION_TTL_HOURS 必须为正整数")
	}
	if c.LoginRateLimit.Max <= 0 || c.LoginRateLimit.Window <= 0 {
		return fmt.Errorf("DNOTE_LOGIN_RATE_LIMIT 无效")
	}
	if c.RegisterRateLimit.Max <= 0 || c.RegisterRateLimit.Window <= 0 {
		return fmt.Errorf("DNOTE_REGISTER_RATE_LIMIT 无效")
	}
	if strings.TrimSpace(c.UpdateDir) == "" {
		return fmt.Errorf("DNOTE_UPDATE_DIR 不能为空")
	}
	return nil
}

func parseEnvUpdateDir(name, def string) (string, error) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def, nil
	}
	return v, nil
}

func parseEnvPositiveInt64(name string, def int64) (int64, error) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("环境变量 %s 必须为正整数", name)
	}
	return n, nil
}

// ParseRateLimit 解析形如 "60/min"、"10/hour" 的限流配置。
func ParseRateLimit(raw string) (RateLimit, error) {
	parts := strings.Split(strings.TrimSpace(raw), "/")
	if len(parts) != 2 {
		return RateLimit{}, fmt.Errorf("格式应为 <次数>/<周期>，例如 60/min")
	}
	max, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil || max <= 0 {
		return RateLimit{}, fmt.Errorf("次数必须为正整数")
	}
	var window time.Duration
	switch strings.ToLower(strings.TrimSpace(parts[1])) {
	case "s", "sec", "second", "seconds":
		window = time.Second
	case "min", "minute", "minutes":
		window = time.Minute
	case "h", "hour", "hours":
		window = time.Hour
	case "d", "day", "days":
		window = 24 * time.Hour
	default:
		return RateLimit{}, fmt.Errorf("不支持的周期 %q", parts[1])
	}
	return RateLimit{Max: max, Window: window}, nil
}
