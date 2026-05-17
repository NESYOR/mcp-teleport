package teleport

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config holds connection parameters for the Teleport cluster.
type Config struct {
	// TELEPORT_PROXY
	ProxyAddr string `yaml:"proxy_addr" json:"proxy_addr"`
	// TELEPORT_AUTH
	AuthAddr string `yaml:"auth_addr" json:"auth_addr"`
	// TELEPORT_IDENTITY_FILE
	IdentityFile string `yaml:"identity_file" json:"identity_file"`
	// TELEPORT_TSH_PROFILE
	TSHProfile string `yaml:"tsh_profile" json:"tsh_profile"`
	// TELEPORT_TIMEOUT_SECONDS (default 10, min 1, max 60)
	TimeoutSeconds int `yaml:"timeout_seconds" json:"timeout_seconds"`
	// MaxOutputBytes caps subprocess stdout (default 4 MB)
	MaxOutputBytes int64 `yaml:"max_output_bytes" json:"max_output_bytes"`
	// TELEPORT_INSECURE
	Insecure bool `yaml:"insecure" json:"insecure"`
}

// LoadConfig reads a YAML or JSON config from path (if non-empty), then
// overlays environment variables, and applies defaults.
func LoadConfig(path string) (Config, error) {
	var cfg Config

	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return cfg, fmt.Errorf("read config %s: %w", path, err)
		}
		ext := strings.ToLower(filepath.Ext(path))
		switch ext {
		case ".yaml", ".yml":
			if err := yaml.Unmarshal(data, &cfg); err != nil {
				return cfg, fmt.Errorf("parse yaml config: %w", err)
			}
		case ".json":
			if err := json.Unmarshal(data, &cfg); err != nil {
				return cfg, fmt.Errorf("parse json config: %w", err)
			}
		default:
			// Try YAML first, then JSON.
			if err := yaml.Unmarshal(data, &cfg); err != nil {
				if err2 := json.Unmarshal(data, &cfg); err2 != nil {
					return cfg, fmt.Errorf("parse config (tried yaml: %v, json: %v)", err, err2)
				}
			}
		}
	}

	// Environment variable overlay.
	if v := os.Getenv("TELEPORT_PROXY"); v != "" {
		cfg.ProxyAddr = v
	}
	if v := os.Getenv("TELEPORT_AUTH"); v != "" {
		cfg.AuthAddr = v
	}
	if v := os.Getenv("TELEPORT_IDENTITY_FILE"); v != "" {
		cfg.IdentityFile = v
	}
	if v := os.Getenv("TELEPORT_TSH_PROFILE"); v != "" {
		cfg.TSHProfile = v
	}
	if v := os.Getenv("TELEPORT_INSECURE"); v == "true" || v == "1" {
		cfg.Insecure = true
	}
	if v := os.Getenv("TELEPORT_TIMEOUT_SECONDS"); v != "" {
		var n int
		if _, err := fmt.Sscan(v, &n); err == nil {
			cfg.TimeoutSeconds = n
		}
	}

	// Apply defaults.
	if cfg.TimeoutSeconds == 0 {
		cfg.TimeoutSeconds = 10
	}
	if cfg.MaxOutputBytes == 0 {
		cfg.MaxOutputBytes = 4 * 1024 * 1024
	}

	// Clamp to [1, 60].
	if cfg.TimeoutSeconds > 60 {
		cfg.TimeoutSeconds = 60
	}
	if cfg.TimeoutSeconds < 1 {
		return cfg, fmt.Errorf("timeout_seconds must be at least 1, got %d", cfg.TimeoutSeconds)
	}

	return cfg, nil
}
