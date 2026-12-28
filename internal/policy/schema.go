package policy

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/wirefuse/wirefuse/internal/secrets"
	"gopkg.in/yaml.v3"
)

const (
	DefaultMaxBodyBytes = 10 << 20 // 10 MiB
	DefaultApprovalTTL  = 5 * time.Minute
)

// Config is the root YAML policy document for WireFuse.
type Config struct {
	Version  int                     `yaml:"version"`
	Defaults DefaultsConfig          `yaml:"defaults"`
	Secrets  map[string]secrets.Spec `yaml:"secrets,omitempty"`
	Services []ServiceRule           `yaml:"services"`
}

// DefaultsConfig defines global fail-closed defaults.
type DefaultsConfig struct {
	UnmatchedHost string `yaml:"unmatched_host"` // "deny" (default) or "passthrough"
	ApprovalTTL   string `yaml:"approval_ttl"`   // e.g. "5m"
	ApprovalMode  string `yaml:"approval_mode"`  // "hold" (default) or "async"
	MaxBodyBytes  int64  `yaml:"max_body_bytes"`
}

// ServiceRule defines matching, credential injection, semantic extraction, and
// financial guardrails for an upstream API endpoint.
type ServiceRule struct {
	Name       string         `yaml:"name"`
	Host       string         `yaml:"host"`
	Port       *int           `yaml:"port,omitempty"`
	PathPrefix string         `yaml:"path_prefix,omitempty"`
	Methods    []string       `yaml:"methods"`
	Inject     InjectConfig   `yaml:"inject,omitempty"`
	Extract    *ExtractConfig `yaml:"extract,omitempty"`
	Rules      GuardrailRules `yaml:"rules,omitempty"`
}

// InjectConfig specifies zero-secret credential injection targets.
type InjectConfig struct {
	Headers          map[string]string `yaml:"headers,omitempty"`
	Query            map[string]string `yaml:"query,omitempty"`
	BodySubstitution bool              `yaml:"body_substitution,omitempty"`
}

// ExtractConfig instructs WireFuse how to parse financial semantics from the
// request payload.
type ExtractConfig struct {
	Format        string `yaml:"format"` // "json" or "form"
	Amount        string `yaml:"amount,omitempty"`
	AmountScale   int64  `yaml:"amount_scale,omitempty"` // default 1; use 100 when payload is major units (dollars)
	Payee         string `yaml:"payee,omitempty"`
	Currency      string `yaml:"currency,omitempty"`
	RequireAmount *bool  `yaml:"require_amount,omitempty"`
}

// GuardrailRules defines deterministic financial/action controls.
type GuardrailRules struct {
	PayeeDenylist        []string `yaml:"payee_denylist,omitempty"`
	PayeeAllowlist       []string `yaml:"payee_allowlist,omitempty"`
	UnlistedPayeeAction  string   `yaml:"unlisted_payee_action,omitempty"` // "escalate" (default) or "deny"
	AutoAllowMax         *int64   `yaml:"auto_allow_max,omitempty"`
	EscalateAbove        *int64   `yaml:"escalate_above,omitempty"`
	HardDenyAbove        *int64   `yaml:"hard_deny_above,omitempty"`
	DailyLimit           *int64   `yaml:"daily_limit,omitempty"`
	MaxRequestsPerMinute int      `yaml:"max_requests_per_minute,omitempty"`
	AlwaysEscalate       bool     `yaml:"always_escalate,omitempty"`
}

// LoadFile reads, parses strictly (rejecting unknown YAML fields), normalizes,
// and validates a WireFuse YAML policy file.
func LoadFile(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("policy: read %s: %w", path, err)
	}
	return Parse(raw)
}

// Parse strictly decodes YAML bytes into a validated Config.
func Parse(raw []byte) (*Config, error) {
	var cfg Config
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("policy: decode YAML: %w", err)
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// ApprovalTTLDuration parses Defaults.ApprovalTTL (already validated).
func (c *Config) ApprovalTTLDuration() time.Duration {
	if c == nil || c.Defaults.ApprovalTTL == "" {
		return DefaultApprovalTTL
	}
	d, err := time.ParseDuration(c.Defaults.ApprovalTTL)
	if err != nil || d <= 0 {
		return DefaultApprovalTTL
	}
	return d
}

// NormalizeAndValidate applies fail-closed defaults and validates all fields.
func (c *Config) NormalizeAndValidate() error {
	if c == nil {
		return errors.New("policy: config is nil")
	}
	if c.Version == 0 {
		c.Version = 1
	}
	if c.Version != 1 {
		return fmt.Errorf("policy: unsupported version %d (must be 1)", c.Version)
	}

	if c.Defaults.UnmatchedHost == "" {
		c.Defaults.UnmatchedHost = "deny"
	}
	if c.Defaults.UnmatchedHost != "deny" && c.Defaults.UnmatchedHost != "passthrough" {
		return fmt.Errorf("policy: defaults.unmatched_host must be 'deny' or 'passthrough', got %q", c.Defaults.UnmatchedHost)
	}

	if c.Defaults.ApprovalMode == "" {
		c.Defaults.ApprovalMode = "hold"
	}
	if c.Defaults.ApprovalMode != "hold" && c.Defaults.ApprovalMode != "async" {
		return fmt.Errorf("policy: defaults.approval_mode must be 'hold' or 'async', got %q", c.Defaults.ApprovalMode)
	}

	if c.Defaults.ApprovalTTL == "" {
		c.Defaults.ApprovalTTL = DefaultApprovalTTL.String()
	} else {
		d, err := time.ParseDuration(c.Defaults.ApprovalTTL)
		if err != nil || d <= 0 {
			return fmt.Errorf("policy: invalid defaults.approval_ttl %q", c.Defaults.ApprovalTTL)
		}
	}

	if c.Defaults.MaxBodyBytes <= 0 {
		c.Defaults.MaxBodyBytes = DefaultMaxBodyBytes
	}

	seenNames := make(map[string]struct{}, len(c.Services))
	for i := range c.Services {
		svc := &c.Services[i]
		svc.Name = strings.TrimSpace(svc.Name)
		if svc.Name == "" {
			return fmt.Errorf("policy: services[%d].name is required", i)
		}
		if _, dup := seenNames[svc.Name]; dup {
			return fmt.Errorf("policy: duplicate service name %q", svc.Name)
		}
		seenNames[svc.Name] = struct{}{}

		svc.Host = strings.ToLower(strings.TrimSpace(svc.Host))
		if svc.Host == "" {
			return fmt.Errorf("policy: service %q host is required", svc.Name)
		}
		if svc.Port != nil && (*svc.Port < 1 || *svc.Port > 65535) {
			return fmt.Errorf("policy: service %q port %d out of range", svc.Name, *svc.Port)
		}
		if svc.PathPrefix == "" {
			svc.PathPrefix = "/"
		}
		if !strings.HasPrefix(svc.PathPrefix, "/") {
			return fmt.Errorf("policy: service %q path_prefix %q must start with '/'", svc.Name, svc.PathPrefix)
		}
		if len(svc.Methods) == 0 {
			return fmt.Errorf("policy: service %q must explicitly declare allowed methods (fail-closed)", svc.Name)
		}
		for j, m := range svc.Methods {
			svc.Methods[j] = strings.ToUpper(strings.TrimSpace(m))
			if svc.Methods[j] == "" {
				return fmt.Errorf("policy: service %q contains empty method", svc.Name)
			}
		}

		if svc.Extract != nil {
			svc.Extract.Format = strings.ToLower(strings.TrimSpace(svc.Extract.Format))
			if svc.Extract.Format != "json" && svc.Extract.Format != "form" {
				return fmt.Errorf("policy: service %q extract.format must be 'json' or 'form', got %q", svc.Name, svc.Extract.Format)
			}
			if svc.Extract.AmountScale == 0 {
				svc.Extract.AmountScale = 1
			}
			if svc.Extract.AmountScale < 1 {
				return fmt.Errorf("policy: service %q extract.amount_scale must be >= 1", svc.Name)
			}
		}

		r := &svc.Rules
		if r.UnlistedPayeeAction == "" {
			r.UnlistedPayeeAction = "escalate"
		}
		if r.UnlistedPayeeAction != "escalate" && r.UnlistedPayeeAction != "deny" {
			return fmt.Errorf("policy: service %q rules.unlisted_payee_action must be 'escalate' or 'deny'", svc.Name)
		}
		if r.AutoAllowMax != nil && *r.AutoAllowMax < 0 {
			return fmt.Errorf("policy: service %q rules.auto_allow_max cannot be negative", svc.Name)
		}
		if r.EscalateAbove != nil && *r.EscalateAbove < 0 {
			return fmt.Errorf("policy: service %q rules.escalate_above cannot be negative", svc.Name)
		}
		if r.HardDenyAbove != nil && *r.HardDenyAbove < 0 {
			return fmt.Errorf("policy: service %q rules.hard_deny_above cannot be negative", svc.Name)
		}
		if r.DailyLimit != nil && *r.DailyLimit < 0 {
			return fmt.Errorf("policy: service %q rules.daily_limit cannot be negative", svc.Name)
		}
		if r.MaxRequestsPerMinute < 0 {
			return fmt.Errorf("policy: service %q rules.max_requests_per_minute cannot be negative", svc.Name)
		}
		if r.HasAmountRules() && (svc.Extract == nil || svc.Extract.Amount == "") {
			return fmt.Errorf("policy: service %q configures amount rules without extract.amount", svc.Name)
		}
		if (len(r.PayeeAllowlist) > 0 || len(r.PayeeDenylist) > 0) && (svc.Extract == nil || svc.Extract.Payee == "") {
			return fmt.Errorf("policy: service %q configures payee rules without extract.payee", svc.Name)
		}
	}
	return nil
}

// HasAmountRules reports whether any numeric spending guardrail is configured.
func (r *GuardrailRules) HasAmountRules() bool {
	return r.AutoAllowMax != nil || r.EscalateAbove != nil || r.HardDenyAbove != nil || r.DailyLimit != nil
}
