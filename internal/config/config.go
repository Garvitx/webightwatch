package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

type Config struct {
	HTTPAddr          string
	BaseURL           string
	DatabaseURL       string
	SessionSecret     string
	DemoMode          bool
	LogLevel          string
	BootstrapAdmin    string
	BootstrapPass     string
	TrustProxy        bool
	StaticDirOverride string
}

func FromEnv() (*Config, error) {
	c := &Config{
		HTTPAddr:          getEnv("WW_HTTP_ADDR", "127.0.0.1:8088"),
		BaseURL:           getEnv("WW_BASE_URL", ""),
		DatabaseURL:       getEnv("WW_DATABASE_URL", os.Getenv("DATABASE_URL")),
		SessionSecret:     os.Getenv("WW_SESSION_SECRET"),
		DemoMode:          getEnvBool("WW_DEMO_MODE", false),
		LogLevel:          getEnv("WW_LOG_LEVEL", "info"),
		BootstrapAdmin:    os.Getenv("WW_BOOTSTRAP_ADMIN_USER"),
		BootstrapPass:     os.Getenv("WW_BOOTSTRAP_ADMIN_PASS"),
		TrustProxy:        getEnvBool("WW_TRUST_PROXY", true),
		StaticDirOverride: os.Getenv("WW_STATIC_DIR"),
	}
	if c.DatabaseURL == "" {
		return nil, fmt.Errorf("WW_DATABASE_URL is required")
	}
	if c.SessionSecret == "" {
		return nil, fmt.Errorf("WW_SESSION_SECRET is required (32+ random bytes recommended)")
	}
	if len(c.SessionSecret) < 16 {
		return nil, fmt.Errorf("WW_SESSION_SECRET must be at least 16 characters")
	}
	return c, nil
}

func getEnv(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func getEnvBool(key string, def bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	if v == "" {
		return def
	}
	switch v {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	return def
}

func GetEnvInt(key string, def int) int {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}
