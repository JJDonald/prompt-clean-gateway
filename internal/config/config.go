package config

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var profileNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

// GatewayConfig is the top-level JSON configuration file for prompt-clean-gateway.
type GatewayConfig struct {
	Listen                string          `json:"listen"`
	AdminListen           string          `json:"adminListen"`
	AllowNonLoopbackAdmin bool            `json:"allowNonLoopbackAdmin,omitempty"`
	AdminKey              string          `json:"adminKey,omitempty"`
	MaxBodyBytes          int64           `json:"maxBodyBytes"`
	ReloadIntervalSeconds int             `json:"reloadIntervalSeconds"`
	Timeouts              TimeoutsConfig  `json:"timeouts"`
	Debug                 DebugConfig     `json:"debug"`
	Profiles              []ProfileConfig `json:"profiles"`
}

// TimeoutsConfig controls reverse proxy upstream transport timeouts.
type TimeoutsConfig struct {
	DialSeconds           int `json:"dialSeconds"`
	ResponseHeaderSeconds int `json:"responseHeaderSeconds"`
	IdleConnSeconds       int `json:"idleConnSeconds"`
}

// DebugConfig controls the in-memory ring-buffer debug toggle (off by default, never writes to disk).
type DebugConfig struct {
	Enabled         bool `json:"enabled"`
	BufferSize      int  `json:"bufferSize"`
	MaxSnippetChars int  `json:"maxSnippetChars"`
}

// ProfileConfig binds a URL path prefix to an upstream and a Parrot-compatible rules file.
type ProfileConfig struct {
	Name                        string `json:"name"`
	PathPrefix                  string `json:"pathPrefix"`
	StripPrefix                 *bool  `json:"stripPrefix,omitempty"`
	Upstream                    string `json:"upstream"`
	Provider                    string `json:"provider,omitempty"`
	ChannelKey                  string `json:"channelKey,omitempty"`
	ChannelName                 string `json:"channelName,omitempty"`
	RulesFile                   string `json:"rulesFile,omitempty"`
	ToolMappingFile             string `json:"toolMappingFile,omitempty"`
	ToolSchemaInToolDescription bool   `json:"toolSchemaInToolDescription,omitempty"`
	CleanToolSchemaExamples     bool   `json:"cleanToolSchemaExamples,omitempty"`
	Passthrough                 bool   `json:"passthrough,omitempty"`

	// Resolved internal fields (populated by Load)
	UpstreamURL             *url.URL `json:"-"`
	ResolvedRulesFile       string   `json:"-"`
	ResolvedToolMappingFile string   `json:"-"`
	ShouldStripPrefix       bool     `json:"-"`
}

// Load reads, defaults, and validates GatewayConfig from disk.
func Load(path string) (*GatewayConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	var cfg GatewayConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}
	baseDir := filepath.Dir(path)
	if err := normalizeAndValidate(&cfg, baseDir); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// NormalizeAndValidate validates an in-memory GatewayConfig (used by Load and tests).
func NormalizeAndValidate(cfg *GatewayConfig, baseDir string) error {
	return normalizeAndValidate(cfg, baseDir)
}

func normalizeAndValidate(cfg *GatewayConfig, baseDir string) error {
	if strings.TrimSpace(cfg.Listen) == "" {
		cfg.Listen = "127.0.0.1:22130"
	}
	if strings.TrimSpace(cfg.AdminListen) == "" {
		cfg.AdminListen = "127.0.0.1:22131"
	}
	if envKey := strings.TrimSpace(os.Getenv("CLEAN_GW_ADMIN_KEY")); envKey != "" && cfg.AdminKey == "" {
		cfg.AdminKey = envKey
	}
	if !cfg.AllowNonLoopbackAdmin {
		if err := ensureLoopbackAddr(cfg.AdminListen); err != nil {
			return fmt.Errorf("adminListen %q must be loopback (set allowNonLoopbackAdmin=true to override): %w", cfg.AdminListen, err)
		}
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = 32 * 1024 * 1024
	}
	if cfg.ReloadIntervalSeconds == 0 {
		cfg.ReloadIntervalSeconds = 2
	}
	if cfg.Timeouts.DialSeconds <= 0 {
		cfg.Timeouts.DialSeconds = 10
	}
	if cfg.Timeouts.ResponseHeaderSeconds <= 0 {
		cfg.Timeouts.ResponseHeaderSeconds = 600
	}
	if cfg.Timeouts.IdleConnSeconds <= 0 {
		cfg.Timeouts.IdleConnSeconds = 90
	}
	if cfg.Debug.BufferSize <= 0 {
		cfg.Debug.BufferSize = 50
	}
	if cfg.Debug.MaxSnippetChars <= 0 {
		cfg.Debug.MaxSnippetChars = 4000
	}
	if len(cfg.Profiles) == 0 {
		return fmt.Errorf("config must define at least one profile")
	}

	seenNames := make(map[string]struct{}, len(cfg.Profiles))
	seenPrefixes := make(map[string]struct{}, len(cfg.Profiles))
	for i := range cfg.Profiles {
		p := &cfg.Profiles[i]
		p.Name = strings.TrimSpace(p.Name)
		if !profileNameRe.MatchString(p.Name) {
			return fmt.Errorf("profiles[%d].name %q must match %s", i, p.Name, profileNameRe.String())
		}
		if _, dup := seenNames[p.Name]; dup {
			return fmt.Errorf("duplicate profile name %q", p.Name)
		}
		seenNames[p.Name] = struct{}{}

		p.PathPrefix = normalizePathPrefix(p.PathPrefix)
		if _, dup := seenPrefixes[p.PathPrefix]; dup {
			return fmt.Errorf("duplicate profile pathPrefix %q", p.PathPrefix)
		}
		seenPrefixes[p.PathPrefix] = struct{}{}

		if p.StripPrefix != nil {
			p.ShouldStripPrefix = *p.StripPrefix
		} else {
			p.ShouldStripPrefix = p.PathPrefix != "/"
		}

		u, err := url.Parse(strings.TrimSpace(p.Upstream))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("profiles[%d].upstream %q must be a valid http(s) URL", i, p.Upstream)
		}
		p.UpstreamURL = u

		p.Provider = strings.ToLower(strings.TrimSpace(p.Provider))
		p.RulesFile = strings.TrimSpace(p.RulesFile)
		if p.RulesFile != "" {
			if filepath.IsAbs(p.RulesFile) {
				p.ResolvedRulesFile = p.RulesFile
			} else {
				p.ResolvedRulesFile = filepath.Join(baseDir, p.RulesFile)
			}
		}
		p.ToolMappingFile = strings.TrimSpace(p.ToolMappingFile)
		if p.ToolMappingFile != "" {
			if filepath.IsAbs(p.ToolMappingFile) {
				p.ResolvedToolMappingFile = p.ToolMappingFile
			} else {
				p.ResolvedToolMappingFile = filepath.Join(baseDir, p.ToolMappingFile)
			}
		}
	}
	return nil
}

func normalizePathPrefix(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || s == "/" {
		return "/"
	}
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	s = strings.TrimRight(s, "/")
	if s == "" {
		return "/"
	}
	return s
}

func ensureLoopbackAddr(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("host %q is not loopback", host)
	}
	return nil
}
