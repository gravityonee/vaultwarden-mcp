package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds validated runtime configuration loaded from environment variables.
type Config struct {
	BaseURL                string
	ClientID               string
	ClientSecret           string
	Email                  string
	Password               string
	MasterPassword         string
	DeviceID               string
	Transport              string
	HTTPAddr               string
	HTTPBearerToken        string
	AllowUnauthenticated   bool
	AllowDestructive       bool
	TLSInsecureSkipVerify  bool
	RequestTimeout         time.Duration
	LogLevel               string
}

// Load reads configuration from environment variables and validates trust-boundary settings.
func Load() (*Config, error) {
	cfg := &Config{
		BaseURL:               strings.TrimRight(strings.TrimSpace(os.Getenv("VW_BASE_URL")), "/"),
		ClientID:              strings.TrimSpace(os.Getenv("VW_CLIENT_ID")),
		ClientSecret:          strings.TrimSpace(os.Getenv("VW_CLIENT_SECRET")),
		Email:                 strings.TrimSpace(os.Getenv("VW_EMAIL")),
		Password:              os.Getenv("VW_PASSWORD"),
		MasterPassword:        os.Getenv("VW_MASTER_PASSWORD"),
		DeviceID:              strings.TrimSpace(os.Getenv("VW_DEVICE_ID")),
		Transport:             strings.ToLower(strings.TrimSpace(envOr("MCP_TRANSPORT", "stdio"))),
		HTTPAddr:              envOr("MCP_HTTP_ADDR", ":8080"),
		HTTPBearerToken:       os.Getenv("MCP_HTTP_BEARER_TOKEN"),
		AllowUnauthenticated:  parseBoolEnv("MCP_HTTP_ALLOW_UNAUTHENTICATED", false),
		AllowDestructive:      parseBoolEnv("VW_ALLOW_DESTRUCTIVE", true),
		TLSInsecureSkipVerify: parseBoolEnv("VW_TLS_INSECURE_SKIP_VERIFY", false),
		LogLevel:              strings.ToLower(strings.TrimSpace(envOr("LOG_LEVEL", "info"))),
	}

	timeoutSec, err := parseIntEnv("VW_TIMEOUT_SECONDS", 30)
	if err != nil || timeoutSec <= 0 {
		return nil, fmt.Errorf("invalid VW_TIMEOUT_SECONDS: must be a positive integer")
	}
	cfg.RequestTimeout = time.Duration(timeoutSec) * time.Second

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Validate enforces required fields and fail-closed security defaults.
func (c *Config) Validate() error {
	if c.BaseURL == "" {
		return errors.New("VW_BASE_URL is required")
	}
	u, err := url.Parse(c.BaseURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("VW_BASE_URL must be a valid http or https URL")
	}

	hasAPIKey := c.ClientID != "" && c.ClientSecret != ""
	hasPassword := c.Email != "" && c.Password != ""
	if !hasAPIKey && !hasPassword {
		return errors.New("authentication requires either VW_CLIENT_ID+VW_CLIENT_SECRET or VW_EMAIL+VW_PASSWORD")
	}

	if c.MasterPassword == "" {
		if c.Password != "" {
			c.MasterPassword = c.Password
		} else {
			return errors.New("VW_MASTER_PASSWORD is required when using API key authentication")
		}
	}

	switch c.Transport {
	case "stdio", "http":
	default:
		return fmt.Errorf("unsupported MCP_TRANSPORT %q: must be 'stdio' or 'http'", c.Transport)
	}

	if c.Transport == "http" && c.HTTPBearerToken == "" && !c.AllowUnauthenticated {
		return errors.New("MCP_HTTP_BEARER_TOKEN is required in http transport mode (set MCP_HTTP_ALLOW_UNAUTHENTICATED=true only for trusted local testing)")
	}

	return nil
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func parseBoolEnv(key string, fallback bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fallback
	}
	return b
}

func parseIntEnv(key string, fallback int) (int, error) {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback, nil
	}
	return strconv.Atoi(v)
}
