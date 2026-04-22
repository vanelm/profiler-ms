package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds all profiler-specific configuration parsed from environment variables.
type Config struct {
	// HTTP
	HTTPPort string
	AppEnv   string // development, staging, production

	// PostgreSQL
	PGDSN string

	// DHCP Listener
	DHCPEnabled bool
	DHCPListen  string // e.g. ":6767"
	DHCPMode    string // "proactive" (default) or "conservative"

	// Fingerbank
	FBAPIKey       string
	FBCloudMode    CloudMode // auto, true, false
	FBSyncCron     string    // cron expression
	FBDBPath       string    // BadgerDB directory
	FBSeedDB       string    // optional: path to a packaged SQLite seed file
	FBCloudEnabled bool      // resolved: should cloud API be used?
	TLSSkipVerify  bool      // skip TLS verification for outbound HTTP (corporate proxy)

	// Docs
	EnableDocs bool

	// Redis (optional — graceful degradation when host is empty)
	RedisHost     string
	RedisPort     string
	RedisPassword string
	RedisDB       int
	RedisTTL      time.Duration
}

// CloudMode controls when the Fingerbank cloud API fallback is active.
type CloudMode int

const (
	CloudModeAuto CloudMode = iota // enable cloud when API key is set
	CloudModeOn                    // always enable (requires API key)
	CloudModeOff                   // never use cloud
)

// Load reads all URSA_PROFILER_* and related env vars into a Config.
func Load() (*Config, error) {
	c := &Config{
		HTTPPort:      envDefault("PROFILER_HTTP_PORT", "8080"),
		AppEnv:        envAppEnv("APP_ENV", "development"),
		PGDSN:         strings.TrimSpace(os.Getenv("URSA_PG_DSN")),
		DHCPEnabled:   envBool("URSA_PROFILER_DHCP_ENABLED", true),
		DHCPListen:    envDefault("URSA_PROFILER_DHCP_LISTEN", ":6767"),
		DHCPMode:      envDefault("URSA_PROFILER_DHCP_MODE", "proactive"),
		FBAPIKey:      strings.TrimSpace(os.Getenv("URSA_PROFILER_FB_API_KEY")),
		FBSyncCron:    envDefault("URSA_PROFILER_FB_SYNC_CRON", "0 3 * * *"),
		FBDBPath:      envDefault("URSA_PROFILER_FB_DB_PATH", "./data/fingerbank"),
		FBSeedDB:      strings.TrimSpace(os.Getenv("URSA_PROFILER_FB_SEED_DB")),
		TLSSkipVerify: envBool("URSA_PROFILER_TLS_SKIP_VERIFY", false),
		EnableDocs:    envBool("URSA_ENABLE_DOCS", true),

		// Redis
		RedisHost:     strings.TrimSpace(os.Getenv("URSA_REDIS_HOST")),
		RedisPort:     envDefault("URSA_REDIS_PORT", "6379"),
		RedisPassword: strings.TrimSpace(os.Getenv("URSA_REDIS_PASSWORD")),
		RedisDB:       envInt("URSA_REDIS_DB", 0),
		RedisTTL:      envDuration("URSA_PROFILER_REDIS_TTL", 24*time.Hour),
	}

	// Parse cloud mode
	mode, err := parseCloudMode(envDefault("URSA_PROFILER_FB_CLOUD_ENABLED", "auto"))
	if err != nil {
		return nil, fmt.Errorf("URSA_PROFILER_FB_CLOUD_ENABLED: %w", err)
	}
	c.FBCloudMode = mode

	// Resolve effective cloud-enabled flag
	switch c.FBCloudMode {
	case CloudModeAuto:
		c.FBCloudEnabled = c.FBAPIKey != ""
	case CloudModeOn:
		c.FBCloudEnabled = true
	case CloudModeOff:
		c.FBCloudEnabled = false
	}

	// Disable docs in production unless explicitly enabled
	if c.AppEnv == "production" {
		c.EnableDocs = envBool("URSA_ENABLE_DOCS", false)
	}

	return c, nil
}

func parseCloudMode(s string) (CloudMode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "auto", "":
		return CloudModeAuto, nil
	case "true", "1", "yes", "on":
		return CloudModeOn, nil
	case "false", "0", "no", "off":
		return CloudModeOff, nil
	default:
		return CloudModeAuto, fmt.Errorf("invalid value %q (want auto|true|false)", s)
	}
}

func envDefault(key, fallback string) string {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	return v
}

func envBool(key string, fallback bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	switch v {
	case "":
		return fallback
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}

func envAppEnv(key, fallback string) string {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	switch v {
	case "development", "staging", "production":
		return v
	default:
		return fallback
	}
}

func envInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}

func envDuration(key string, fallback time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return fallback
	}
	return d
}
