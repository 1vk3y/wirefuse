package policy

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/1vk3y/wirefuse/internal/secrets"
	"gopkg.in/yaml.v3"
)

const (
	DefaultMaxBodyBytes = 10 << 20 // 10 MiB
	DefaultApprovalTTL  = 5 * time.Minute
)

// Config is the root YAML policy document for WireFuse.
type Config struct {
	Version          int                     `yaml:"version"`
	Defaults         DefaultsConfig          `yaml:"defaults"`
	Secrets          map[string]secrets.Spec `yaml:"secrets,omitempty"`
	Agents           []AgentConfig           `yaml:"agents,omitempty"`
	Services         []ServiceRule           `yaml:"services"`
	strictSecretRefs bool
}

// AgentConfig declares an authenticated AI agent principal for multi-agent
// Proxy-Authorization isolation (v0.3.0). When Config.Agents is non-empty,
// every proxied request MUST authenticate with a declared, enabled agent token.
type AgentConfig struct {
	ID          string `yaml:"id"`
	TokenSecret string `yaml:"token_secret"`
	Disabled    bool   `yaml:"disabled,omitempty"`
}

// DefaultsConfig defines global fail-closed defaults.
type DefaultsConfig struct {
	UnmatchedHost string `yaml:"unmatched_host"`        // "deny" (default) or "passthrough"
	Enforcement   string `yaml:"enforcement,omitempty"` // "enforce" (default) or "shadow"
	ApprovalTTL   string `yaml:"approval_ttl"`          // e.g. "5m"
	ApprovalMode  string `yaml:"approval_mode"`         // "hold" (default) or "async"
	MaxBodyBytes  int64  `yaml:"max_body_bytes"`
}

// TLSConfig configures per-service upstream mTLS client certificate injection
// and/or an optional custom upstream CA bundle (v0.3.0).
type TLSConfig struct {
	ClientCertFile string `yaml:"client_cert_file,omitempty"`
	ClientKeyFile  string `yaml:"client_key_file,omitempty"`
	CAFile         string `yaml:"ca_file,omitempty"`
}

// SignConfig configures proxy-side dynamic cryptographic request signing
// computed right before upstream dispatch (v0.3.0).
type SignConfig struct {
	Type string `yaml:"type"` // "hmac" or "aws_sigv4"

	// Generic HMAC signing options (type == "hmac").
	Secret              string `yaml:"secret,omitempty"`
	Algorithm           string `yaml:"algorithm,omitempty"`             // "sha256" (default) or "sha512"
	Encoding            string `yaml:"encoding,omitempty"`              // "hex" (default) or "base64"
	Header              string `yaml:"header,omitempty"`                // output header name (exclusive with query_param)
	QueryParam          string `yaml:"query_param,omitempty"`           // OR output query parameter name
	HeaderPrefix        string `yaml:"header_prefix,omitempty"`         // optional header value prefix (e.g. "sha256=")
	TimestampHeader     string `yaml:"timestamp_header,omitempty"`      // optional auto-injected timestamp header
	TimestampQueryParam string `yaml:"timestamp_query_param,omitempty"` // optional auto-injected timestamp query param
	TimestampFormat     string `yaml:"timestamp_format,omitempty"`      // "unix" (default), "unix_ms", or "rfc3339"
	NonceHeader         string `yaml:"nonce_header,omitempty"`          // optional auto-injected CSPRNG hex nonce header
	PayloadTemplate     string `yaml:"payload_template,omitempty"`      // template over validated request fields

	// AWS Signature Version 4 options (type == "aws_sigv4").
	AccessKeySecret    string `yaml:"access_key_secret,omitempty"`
	SecretKeySecret    string `yaml:"secret_key_secret,omitempty"`
	SessionTokenSecret string `yaml:"session_token_secret,omitempty"`
	Region             string `yaml:"region,omitempty"`
	Service            string `yaml:"service,omitempty"`

	// Optional extension parameters for custom registered sign.type handlers
	// (disallowed on built-in "hmac" and "aws_sigv4" signers).
	Params map[string]string `yaml:"params,omitempty"`
}

// ServiceRule defines matching, credential injection, semantic extraction, and
// financial guardrails for an upstream API endpoint.
type ServiceRule struct {
	Name              string         `yaml:"name"`
	Host              string         `yaml:"host"`
	Port              *int           `yaml:"port,omitempty"`
	AllowInsecureHTTP bool           `yaml:"allow_insecure_http,omitempty"`
	Enforcement       string         `yaml:"enforcement,omitempty"` // "enforce" (default) or "shadow" (dry-run)
	Agents            []string       `yaml:"agents,omitempty"`      // optional principal allowlist when Config.Agents is set
	PathPrefix        string         `yaml:"path_prefix,omitempty"`
	Methods           []string       `yaml:"methods"`
	TLS               *TLSConfig     `yaml:"tls,omitempty"`
	Inject            InjectConfig   `yaml:"inject,omitempty"`
	Sign              *SignConfig    `yaml:"sign,omitempty"`
	Extract           *ExtractConfig `yaml:"extract,omitempty"`
	Rules             GuardrailRules `yaml:"rules,omitempty"`
}

// IsShadow reports whether this service runs in dry-run shadow mode.
func (s *ServiceRule) IsShadow() bool {
	return s != nil && s.Enforcement == "shadow"
}

// HasInject reports whether this service injects any credentials.
func (s *ServiceRule) HasInject() bool {
	if s == nil {
		return false
	}
	return len(s.Inject.Headers) > 0 || len(s.Inject.Query) > 0 || s.Inject.BodySubstitution
}

// InjectConfig specifies zero-secret credential injection targets.
type InjectConfig struct {
	Headers          map[string]string `yaml:"headers,omitempty"`
	Query            map[string]string `yaml:"query,omitempty"`
	BodySubstitution bool              `yaml:"body_substitution,omitempty"`
	// AllowedSecrets restricts which {{VAULT:KEY}} placeholders may be expanded
	// during body_substitution (required when body_substitution is true to
	// prevent cross-service secret exfiltration).
	AllowedSecrets []string `yaml:"allowed_secrets,omitempty"`
}

// AllowedSecretSet returns the explicit set of secret keys permitted for body
// substitution on this service.
func (ic *InjectConfig) AllowedSecretSet() map[string]struct{} {
	if ic == nil || len(ic.AllowedSecrets) == 0 {
		return nil
	}
	out := make(map[string]struct{}, len(ic.AllowedSecrets))
	for _, k := range ic.AllowedSecrets {
		k = strings.TrimSpace(k)
		if k != "" {
			out[k] = struct{}{}
		}
	}
	return out
}

// ExtractConfig instructs WireFuse how to parse financial semantics from the
// request payload.
type ExtractConfig struct {
	Format               string   `yaml:"format"` // "json", "form", or "graphql"
	Amount               string   `yaml:"amount,omitempty"`
	AmountScale          int64    `yaml:"amount_scale,omitempty"`      // default 1; power of 10 (e.g. 100 for major USD -> cents)
	MinorUnitDigits      *int     `yaml:"minor_unit_digits,omitempty"` // optional display decimal digits (e.g. 2 for Stripe cents)
	Payee                string   `yaml:"payee,omitempty"`
	Currency             string   `yaml:"currency,omitempty"`
	CurrencyDefault      string   `yaml:"currency_default,omitempty"`
	RequireAmount        *bool    `yaml:"require_amount,omitempty"`
	GraphQLOperations    []string `yaml:"graphql_operations,omitempty"`     // optional allowlist of GraphQL operation names
	GraphQLRootFields    []string `yaml:"graphql_root_fields,omitempty"`    // optional allowlist of GraphQL root mutation/query field names
	GraphQLDenyMutations bool     `yaml:"graphql_deny_mutations,omitempty"` // optional read-only enforcement for GraphQL
}

// CurrencyLimit defines per-currency amount thresholds and rolling 24h cap for
// multi-currency endpoints (v0.3.0).
type CurrencyLimit struct {
	AutoAllowMax  *int64 `yaml:"auto_allow_max,omitempty"`
	EscalateAbove *int64 `yaml:"escalate_above,omitempty"`
	HardDenyAbove *int64 `yaml:"hard_deny_above,omitempty"`
	DailyLimit    *int64 `yaml:"daily_limit,omitempty"`
}

// GuardrailRules defines deterministic financial/action controls.
type GuardrailRules struct {
	PayeeDenylist        []string                 `yaml:"payee_denylist,omitempty"`
	PayeeAllowlist       []string                 `yaml:"payee_allowlist,omitempty"`
	UnlistedPayeeAction  string                   `yaml:"unlisted_payee_action,omitempty"` // "escalate" (default) or "deny"
	AutoAllowMax         *int64                   `yaml:"auto_allow_max,omitempty"`
	EscalateAbove        *int64                   `yaml:"escalate_above,omitempty"`
	HardDenyAbove        *int64                   `yaml:"hard_deny_above,omitempty"`
	DailyLimit           *int64                   `yaml:"daily_limit,omitempty"`
	AllowedCurrencies    []string                 `yaml:"allowed_currencies,omitempty"`
	CurrencyLimits       map[string]CurrencyLimit `yaml:"currency_limits,omitempty"`
	BaseCurrency         string                   `yaml:"base_currency,omitempty"`
	FXRatesToBase        map[string]string        `yaml:"fx_rates_to_base,omitempty"`
	MaxRequestsPerMinute int                      `yaml:"max_requests_per_minute,omitempty"`
	AlwaysEscalate       bool                     `yaml:"always_escalate,omitempty"`

	parsedFXRates map[string]FXRate // normalized in NormalizeAndValidate
}

// SignTypeValidator validates a custom services[].sign configuration for a
// caller-registered sign.type (paired with a matching signing.SignerRegistry).
// Returning a non-nil error rejects the policy fail-closed.
type SignTypeValidator func(svcName string, cfg *SignConfig, declaredSecrets map[string]secrets.Spec, strict bool) error

// ParseOptions configures optional extension validators during strict policy
// parsing. Zero value enforces WireFuse's strict built-in allowlists only.
type ParseOptions struct {
	// CustomSignValidators enables explicit non-built-in services[].sign.type
	// values (keyed case-insensitively) with mandatory schema validation.
	CustomSignValidators map[string]SignTypeValidator
}

// LoadFile reads, parses strictly (rejecting unknown YAML fields and
// multi-document streams), normalizes, and validates a WireFuse YAML policy file.
func LoadFile(path string) (*Config, error) {
	return LoadFileWithOptions(path, ParseOptions{})
}

// LoadFileWithOptions behaves like LoadFile while applying opts (such as
// custom SignTypeValidators paired with a custom signing.SignerRegistry).
func LoadFileWithOptions(path string, opts ParseOptions) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("policy: read %s: %w", path, err)
	}
	return ParseWithOptions(raw, opts)
}

// Parse strictly decodes a single YAML document into a validated Config.
func Parse(raw []byte) (*Config, error) {
	return ParseWithOptions(raw, ParseOptions{})
}

// ParseWithOptions strictly decodes a single YAML document into a validated
// Config using opts for any custom registered sign.type validators.
func ParseWithOptions(raw []byte, opts ParseOptions) (*Config, error) {
	var cfg Config
	cfg.strictSecretRefs = true
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("policy: decode YAML: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, errors.New("policy: multiple YAML documents in one policy file are not allowed")
		}
		return nil, fmt.Errorf("policy: trailing YAML document error: %w", err)
	}
	if err := cfg.NormalizeAndValidateWithOptions(opts); err != nil {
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

// NormalizeAndValidate applies fail-closed defaults and validates all fields,
// static secret references, glob patterns, numeric threshold invariants, and
// route conflicts.
func (c *Config) NormalizeAndValidate() error {
	return c.NormalizeAndValidateWithOptions(ParseOptions{})
}

// NormalizeAndValidateWithOptions behaves like NormalizeAndValidate while
// permitting explicit custom sign.type validators provided in opts.
func (c *Config) NormalizeAndValidateWithOptions(opts ParseOptions) error {
	if c == nil {
		return errors.New("policy: config is nil")
	}
	normSignValidators, err := normalizeCustomSignValidators(opts.CustomSignValidators)
	if err != nil {
		return err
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

	c.Defaults.Enforcement = strings.ToLower(strings.TrimSpace(c.Defaults.Enforcement))
	if c.Defaults.Enforcement == "" {
		c.Defaults.Enforcement = "enforce"
	}
	if c.Defaults.Enforcement != "enforce" && c.Defaults.Enforcement != "shadow" {
		return fmt.Errorf("policy: defaults.enforcement must be 'enforce' or 'shadow', got %q", c.Defaults.Enforcement)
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

	// Validate declared secret specs statically so `policy check` catches malformed entries.
	for secName, spec := range c.Secrets {
		if strings.TrimSpace(secName) == "" {
			return errors.New("policy: secret name cannot be empty")
		}
		if (strings.TrimSpace(spec.FromEnv) == "") == (strings.TrimSpace(spec.FromFile) == "") {
			return fmt.Errorf("policy: secret %q must set exactly one of from_env or from_file", secName)
		}
	}

	// Validate declared multi-agent principals (v0.3.0).
	declaredAgents := make(map[string]struct{}, len(c.Agents))
	for i := range c.Agents {
		ag := &c.Agents[i]
		ag.ID = strings.TrimSpace(ag.ID)
		if !isValidAgentID(ag.ID) {
			return fmt.Errorf("policy: agents[%d].id %q must be 1-64 chars of [a-zA-Z0-9._-]", i, ag.ID)
		}
		if _, dup := declaredAgents[ag.ID]; dup {
			return fmt.Errorf("policy: duplicate agent id %q", ag.ID)
		}
		declaredAgents[ag.ID] = struct{}{}
		ag.TokenSecret = strings.TrimSpace(ag.TokenSecret)
		if ag.TokenSecret == "" {
			return fmt.Errorf("policy: agent %q token_secret is required", ag.ID)
		}
		if (c.strictSecretRefs || len(c.Secrets) > 0) && !secretDeclared(c.Secrets, ag.TokenSecret) {
			return fmt.Errorf("policy: agent %q token_secret references undeclared secret %q", ag.ID, ag.TokenSecret)
		}
	}

	seenNames := make(map[string]struct{}, len(c.Services))
	for i := range c.Services {
		svc := &c.Services[i]
		svc.Name = strings.TrimSpace(svc.Name)
		if svc.Name == "" {
			return fmt.Errorf("policy: services[%d].name is required", i)
		}
		if strings.Contains(svc.Name, "|") {
			return fmt.Errorf("policy: service name %q cannot contain reserved delimiter '|'", svc.Name)
		}
		if _, dup := seenNames[svc.Name]; dup {
			return fmt.Errorf("policy: duplicate service name %q", svc.Name)
		}
		seenNames[svc.Name] = struct{}{}

		if len(svc.Agents) > 0 {
			if len(c.Agents) == 0 {
				return fmt.Errorf("policy: service %q declares agents allowlist without top-level agents configuration (fail-closed)", svc.Name)
			}
			seenSvcAgents := make(map[string]struct{}, len(svc.Agents))
			for j, aid := range svc.Agents {
				aid = strings.TrimSpace(aid)
				if aid == "" {
					return fmt.Errorf("policy: service %q has empty entry in agents", svc.Name)
				}
				if _, ok := declaredAgents[aid]; !ok {
					return fmt.Errorf("policy: service %q references undeclared agent %q", svc.Name, aid)
				}
				if _, dup := seenSvcAgents[aid]; dup {
					return fmt.Errorf("policy: service %q lists duplicate agent %q", svc.Name, aid)
				}
				seenSvcAgents[aid] = struct{}{}
				svc.Agents[j] = aid
			}
		}

		svc.Host = strings.ToLower(strings.TrimSpace(svc.Host))
		if svc.Host == "" {
			return fmt.Errorf("policy: service %q host is required", svc.Name)
		}
		if svc.Port != nil && (*svc.Port < 1 || *svc.Port > 65535) {
			return fmt.Errorf("policy: service %q port %d out of range", svc.Name, *svc.Port)
		}
		svc.Enforcement = strings.ToLower(strings.TrimSpace(svc.Enforcement))
		if svc.Enforcement == "" {
			svc.Enforcement = c.Defaults.Enforcement
		}
		if svc.Enforcement != "enforce" && svc.Enforcement != "shadow" {
			return fmt.Errorf("policy: service %q enforcement must be 'enforce' or 'shadow', got %q", svc.Name, svc.Enforcement)
		}
		if svc.PathPrefix == "" {
			svc.PathPrefix = "/"
		}
		if !strings.HasPrefix(svc.PathPrefix, "/") {
			return fmt.Errorf("policy: service %q path_prefix %q must start with '/'", svc.Name, svc.PathPrefix)
		}
		if _, err := ValidateAndNormalizePath(svc.PathPrefix, ""); err != nil {
			return fmt.Errorf("policy: service %q invalid path_prefix %q: %w", svc.Name, svc.PathPrefix, err)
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

		// Enforce secret scoping for body_substitution (prevents cross-service secret exfiltration).
		if svc.Inject.BodySubstitution && len(svc.Inject.AllowedSecrets) == 0 {
			return fmt.Errorf("policy: service %q enables inject.body_substitution without declaring inject.allowed_secrets (fail-closed)", svc.Name)
		}
		for j, k := range svc.Inject.AllowedSecrets {
			svc.Inject.AllowedSecrets[j] = strings.TrimSpace(k)
			if svc.Inject.AllowedSecrets[j] == "" {
				return fmt.Errorf("policy: service %q has empty entry in inject.allowed_secrets", svc.Name)
			}
		}
		// Validate secret references statically whenever a secrets map is declared
		// or explicitly requested via Parse() (strict file validation).
		if err := validateServiceSecretRefs(svc, c.Secrets, c.strictSecretRefs); err != nil {
			return err
		}

		// Validate upstream mTLS configuration (v0.3.0).
		if svc.TLS != nil {
			if err := validateServiceTLS(svc); err != nil {
				return err
			}
		}

		// Validate proxy-side dynamic request signing configuration (v0.3.0 / v0.4.0).
		if svc.Sign != nil {
			if err := validateServiceSign(svc, c.Secrets, c.strictSecretRefs, normSignValidators); err != nil {
				return err
			}
		}

		if svc.Extract != nil {
			svc.Extract.Format = strings.ToLower(strings.TrimSpace(svc.Extract.Format))
			if svc.Extract.Format != "json" && svc.Extract.Format != "form" && svc.Extract.Format != "graphql" {
				return fmt.Errorf("policy: service %q extract.format must be 'json', 'form', or 'graphql', got %q", svc.Name, svc.Extract.Format)
			}
			if svc.Extract.Format != "graphql" && (len(svc.Extract.GraphQLOperations) > 0 || len(svc.Extract.GraphQLRootFields) > 0 || svc.Extract.GraphQLDenyMutations) {
				return fmt.Errorf("policy: service %q graphql_* extraction options require extract.format='graphql'", svc.Name)
			}
			for j, op := range svc.Extract.GraphQLOperations {
				op = strings.TrimSpace(op)
				if op == "" {
					return fmt.Errorf("policy: service %q extract.graphql_operations contains empty operation name", svc.Name)
				}
				svc.Extract.GraphQLOperations[j] = op
			}
			for j, rf := range svc.Extract.GraphQLRootFields {
				rf = strings.TrimSpace(rf)
				if rf == "" {
					return fmt.Errorf("policy: service %q extract.graphql_root_fields contains empty field name", svc.Name)
				}
				svc.Extract.GraphQLRootFields[j] = rf
			}
			if svc.Extract.Format == "graphql" {
				hasInspectedFields := svc.Extract.Amount != "" || svc.Extract.Payee != "" || svc.Extract.Currency != ""
				if hasInspectedFields && !svc.Extract.GraphQLDenyMutations && len(svc.Extract.GraphQLRootFields) == 0 {
					return fmt.Errorf("policy: service %q GraphQL policy inspecting fields requires extract.graphql_root_fields to pin the root mutation field (fail-closed)", svc.Name)
				}
				for _, pair := range []struct{ label, path string }{
					{"amount", svc.Extract.Amount},
					{"payee", svc.Extract.Payee},
					{"currency", svc.Extract.Currency},
				} {
					if pair.path == "" {
						continue
					}
					if !strings.HasPrefix(pair.path, "args.") || strings.HasSuffix(pair.path, ".") || len(pair.path) <= len("args.") {
						return fmt.Errorf("policy: service %q GraphQL extract.%s (%q) must use schema-bound 'args.<arg_path>' (e.g. 'args.input.amount') instead of client-controlled 'variables.*' so inspected fields bind deterministically to the mutation's actual arguments", svc.Name, pair.label, pair.path)
					}
				}
			}
			if svc.Extract.AmountScale == 0 {
				svc.Extract.AmountScale = 1
			}
			if _, pow10 := exactPowerOfTen(svc.Extract.AmountScale); !pow10 {
				return fmt.Errorf("policy: service %q extract.amount_scale must be a power of 10 (1, 10, 100, ...), got %d", svc.Name, svc.Extract.AmountScale)
			}
			if svc.Extract.MinorUnitDigits != nil && (*svc.Extract.MinorUnitDigits < 0 || *svc.Extract.MinorUnitDigits > 9) {
				return fmt.Errorf("policy: service %q extract.minor_unit_digits must be between 0 and 9", svc.Name)
			}
			svc.Extract.CurrencyDefault = strings.ToUpper(strings.TrimSpace(svc.Extract.CurrencyDefault))
			if svc.Extract.CurrencyDefault != "" && !isValidCurrencyCode(svc.Extract.CurrencyDefault) {
				return fmt.Errorf("policy: service %q extract.currency_default %q must be 2-12 uppercase alphanumeric chars", svc.Name, svc.Extract.CurrencyDefault)
			}
		}

		r := &svc.Rules
		if r.UnlistedPayeeAction == "" {
			r.UnlistedPayeeAction = "escalate"
		}
		if r.UnlistedPayeeAction != "escalate" && r.UnlistedPayeeAction != "deny" {
			return fmt.Errorf("policy: service %q rules.unlisted_payee_action must be 'escalate' or 'deny'", svc.Name)
		}
		if err := validateLimitThresholds(svc.Name, "", r.AutoAllowMax, r.EscalateAbove, r.HardDenyAbove, r.DailyLimit); err != nil {
			return err
		}
		if r.MaxRequestsPerMinute < 0 {
			return fmt.Errorf("policy: service %q rules.max_requests_per_minute cannot be negative", svc.Name)
		}
		if err := validateMultiCurrencyRules(svc); err != nil {
			return err
		}
		if r.HasAmountRules() && (svc.Extract == nil || svc.Extract.Amount == "") {
			return fmt.Errorf("policy: service %q configures amount rules without extract.amount", svc.Name)
		}
		if (len(r.PayeeAllowlist) > 0 || len(r.PayeeDenylist) > 0) && (svc.Extract == nil || svc.Extract.Payee == "") {
			return fmt.Errorf("policy: service %q configures payee rules without extract.payee", svc.Name)
		}
		for _, pat := range r.PayeeAllowlist {
			if _, err := path.Match(strings.ToLower(strings.TrimSpace(pat)), ""); err != nil {
				return fmt.Errorf("policy: service %q invalid payee_allowlist glob %q: %w", svc.Name, pat, err)
			}
		}
		for _, pat := range r.PayeeDenylist {
			if _, err := path.Match(strings.ToLower(strings.TrimSpace(pat)), ""); err != nil {
				return fmt.Errorf("policy: service %q invalid payee_denylist glob %q: %w", svc.Name, pat, err)
			}
		}
	}

	// Reject ambiguous duplicate routes with overlapping methods, effective ports, and agents.
	for i := 0; i < len(c.Services); i++ {
		for j := i + 1; j < len(c.Services); j++ {
			a, b := &c.Services[i], &c.Services[j]
			if a.Host == b.Host && a.PathPrefix == b.PathPrefix && effectivePortsOverlap(a, b) && methodsOverlap(a.Methods, b.Methods) && agentsOverlap(a.Agents, b.Agents) {
				return fmt.Errorf("policy: ambiguous overlapping services %q and %q share host=%s path_prefix=%s with overlapping ports, methods, and agents", a.Name, b.Name, a.Host, a.PathPrefix)
			}
		}
	}
	return nil
}

func validateServiceSecretRefs(svc *ServiceRule, declared map[string]secrets.Spec, strict bool) error {
	if !strict && len(declared) == 0 {
		return nil
	}
	for hk, tmpl := range svc.Inject.Headers {
		for _, ref := range secrets.PlaceholderKeys(tmpl) {
			if _, ok := declared[ref]; !ok {
				return fmt.Errorf("policy: service %q inject.headers[%q] references undeclared secret %q", svc.Name, hk, ref)
			}
		}
	}
	for qk, tmpl := range svc.Inject.Query {
		for _, ref := range secrets.PlaceholderKeys(tmpl) {
			if _, ok := declared[ref]; !ok {
				return fmt.Errorf("policy: service %q inject.query[%q] references undeclared secret %q", svc.Name, qk, ref)
			}
		}
	}
	for _, ref := range svc.Inject.AllowedSecrets {
		if _, ok := declared[ref]; !ok {
			return fmt.Errorf("policy: service %q inject.allowed_secrets references undeclared secret %q", svc.Name, ref)
		}
	}
	return nil
}

// HasAmountRules reports whether any numeric spending guardrail is configured.
func (r *GuardrailRules) HasAmountRules() bool {
	return r.AutoAllowMax != nil || r.EscalateAbove != nil || r.HardDenyAbove != nil || r.DailyLimit != nil || len(r.CurrencyLimits) > 0
}

// HasDailyLimit reports whether the service configures either a single daily_limit
// or any per-currency daily_limit.
func (r *GuardrailRules) HasDailyLimit() bool {
	if r.DailyLimit != nil {
		return true
	}
	for _, cl := range r.CurrencyLimits {
		if cl.DailyLimit != nil {
			return true
		}
	}
	return false
}

// FXRateFor returns the parsed FX rate converting cur into BaseCurrency.
func (r *GuardrailRules) FXRateFor(cur string) (FXRate, bool) {
	if r == nil || len(r.parsedFXRates) == 0 {
		return FXRate{}, false
	}
	rate, ok := r.parsedFXRates[strings.ToUpper(strings.TrimSpace(cur))]
	return rate, ok
}

// ErrIncompatibleLedgerUnit is returned when a hot reload attempts to change
// the monetary accounting unit (format, amount field, amount_scale, or currency
// semantics) of a service that has an active or configured enforced daily spend
// ledger, which would mix incompatible units in state.json.
var ErrIncompatibleLedgerUnit = errors.New("policy: incompatible ledger accounting unit across reload")

// ServiceAccountingUnit returns a canonical identifier describing how one minor
// ledger unit is computed for svc. Returns "" if svc does not extract amounts.
// Note: minor_unit_digits is display-only and intentionally excluded here; the
// unit identity captures format, amount field, amount_scale, and currency/base semantics.
func ServiceAccountingUnit(svc *ServiceRule) string {
	if svc == nil || svc.Extract == nil || strings.TrimSpace(svc.Extract.Amount) == "" {
		return ""
	}
	scale := svc.Extract.AmountScale
	if scale <= 0 {
		scale = 1
	}
	base := fmt.Sprintf("fmt=%s|amt=%s|scale=%d|cur=%s|curdef=%s",
		strings.ToLower(strings.TrimSpace(svc.Extract.Format)),
		strings.TrimSpace(svc.Extract.Amount),
		scale,
		strings.TrimSpace(svc.Extract.Currency),
		strings.ToUpper(strings.TrimSpace(svc.Extract.CurrencyDefault)),
	)
	if svc.Rules.BaseCurrency != "" {
		base += "|base=" + svc.Rules.BaseCurrency
	} else if len(svc.Rules.AllowedCurrencies) > 0 && len(svc.Rules.CurrencyLimits) == 0 {
		allowed := append([]string(nil), svc.Rules.AllowedCurrencies...)
		sort.Strings(allowed)
		base += "|allowcur=" + strings.Join(allowed, ",")
	}
	return base
}

// ServiceCurrencyAccountingUnit returns the canonical accounting unit for a
// specific currency bucket under rules.currency_limits.
func ServiceCurrencyAccountingUnit(svc *ServiceRule, currency string) string {
	base := ServiceAccountingUnit(svc)
	if base == "" {
		return ""
	}
	cur := strings.ToUpper(strings.TrimSpace(currency))
	if cur == "" {
		return base
	}
	return base + "|curval=" + cur
}

// EnforcedServiceUnits returns the map of ledger unit scope -> canonical
// accounting unit for every enforced service in cfg that configures a daily_limit
// (either single-currency/FX under svc.Name or per-currency under svc.Name|cur=XXX).
func EnforcedServiceUnits(cfg *Config) map[string]string {
	units := make(map[string]string)
	if cfg == nil {
		return units
	}
	for i := range cfg.Services {
		svc := &cfg.Services[i]
		if svc.IsShadow() {
			continue
		}
		if len(svc.Rules.CurrencyLimits) > 0 {
			for cur, cl := range svc.Rules.CurrencyLimits {
				if cl.DailyLimit == nil {
					continue
				}
				if u := ServiceCurrencyAccountingUnit(svc, cur); u != "" {
					units[FormatLedgerKey(svc.Name, "", cur)] = u
				}
			}
			continue
		}
		if svc.Rules.DailyLimit == nil {
			continue
		}
		if u := ServiceAccountingUnit(svc); u != "" {
			units[svc.Name] = u
		}
	}
	return units
}

// EnforcedLedgerSpecs builds the full per-service authoritative ledger schema
// (daily-limit mode, per-currency vs single-currency, per-agent vs anonymous,
// velocity mode, and allowed unit scopes) for every enforced service in cfg
// (V030-P0-01, V030-P1-02, V030-P2-10).
func EnforcedLedgerSpecs(cfg *Config) map[string]ServiceLedgerSpec {
	specs := make(map[string]ServiceLedgerSpec)
	if cfg == nil {
		return specs
	}
	perAgent := len(cfg.Agents) > 0
	for i := range cfg.Services {
		svc := &cfg.Services[i]
		if svc.IsShadow() {
			continue
		}
		hasVel := svc.Rules.MaxRequestsPerMinute > 0
		hasDaily := svc.Rules.HasDailyLimit()
		if !hasDaily && !hasVel {
			continue
		}
		spec := ServiceLedgerSpec{
			HasDailyLimit:    hasDaily,
			PerCurrency:      len(svc.Rules.CurrencyLimits) > 0,
			PerAgent:         perAgent,
			EnforceAgentMode: true,
			HasVelocity:      hasVel,
			ScopeUnits:       make(map[string]string),
		}
		if spec.PerCurrency {
			for cur, cl := range svc.Rules.CurrencyLimits {
				if cl.DailyLimit == nil {
					continue
				}
				if u := ServiceCurrencyAccountingUnit(svc, cur); u != "" {
					spec.ScopeUnits[FormatLedgerKey(svc.Name, "", cur)] = u
				}
			}
		} else if svc.Rules.DailyLimit != nil {
			if u := ServiceAccountingUnit(svc); u != "" {
				spec.ScopeUnits[svc.Name] = u
			}
		}
		specs[svc.Name] = spec
	}
	return specs
}

// ConfigRequiresStatefulBackend reports whether cfg declares any enforced
// (non-shadow) service that requires a durable StateBackend for daily_limit or
// max_requests_per_minute enforcement (fixes V040-P1-04).
func ConfigRequiresStatefulBackend(cfg *Config) bool {
	if cfg == nil {
		return false
	}
	for i := range cfg.Services {
		svc := &cfg.Services[i]
		if svc.IsShadow() {
			continue
		}
		if svc.Rules.MaxRequestsPerMinute > 0 || svc.Rules.HasDailyLimit() {
			return true
		}
	}
	return false
}

// CheckReloadLedgerCompatibility verifies in sorted O(K log K + E + S log S)
// time (eliminating O(S * K) repeated ledger scans) that hot-reloading from
// oldCfg to newCfg will not mix incompatible monetary accounting units,
// silently switch between single-currency and per-currency ledger schemas, or
// silently orphan active spend/velocity buckets across anonymous <-> multi-agent
// transitions (V030-P0-01, V030-P1-02, V030-P2-10).
func CheckReloadLedgerCompatibility(oldCfg, newCfg *Config, state StateBackend) error {
	if newCfg == nil {
		return errors.New("policy: new config is nil")
	}
	if isNilStateBackend(state) {
		state = nil
	}
	if state == nil && ConfigRequiresStatefulBackend(newCfg) {
		return errors.New("policy: state backend is required (got nil) for enforced daily_limit or max_requests_per_minute rules")
	}
	oldUnits := EnforcedServiceUnits(oldCfg)
	newSpecs := EnforcedLedgerSpecs(newCfg)
	newUnits := EnforcedServiceUnits(newCfg)

	scopes := make([]string, 0, len(newUnits))
	for scope := range newUnits {
		scopes = append(scopes, scope)
	}
	sort.Strings(scopes)

	for _, scope := range scopes {
		newUnit := newUnits[scope]
		oldUnit := oldUnits[scope]
		if oldUnit != "" && oldUnit != newUnit {
			return fmt.Errorf("%w: ledger scope %q changed accounting unit (%s -> %s); use a new service name or drain and reset state before changing units",
				ErrIncompatibleLedgerUnit, scope, oldUnit, newUnit)
		}
	}

	if state != nil {
		if err := state.CheckSpecsCompatibility(newSpecs, oldUnits); err != nil {
			return err
		}
	}
	return nil
}

func secretDeclared(declared map[string]secrets.Spec, key string) bool {
	_, ok := declared[key]
	return ok
}

func isValidAgentID(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	for _, ch := range id {
		isAlphaNum := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
		if !isAlphaNum && ch != '.' && ch != '_' && ch != '-' {
			return false
		}
	}
	return true
}

func isValidCurrencyCode(cur string) bool {
	if len(cur) < 2 || len(cur) > 12 {
		return false
	}
	for _, ch := range cur {
		if !((ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')) {
			return false
		}
	}
	return true
}

func validateLimitThresholds(svcName, curLabel string, autoAllowMax, escalateAbove, hardDenyAbove, dailyLimit *int64) error {
	prefix := fmt.Sprintf("policy: service %q rules", svcName)
	if curLabel != "" {
		prefix = fmt.Sprintf("policy: service %q rules.currency_limits[%q]", svcName, curLabel)
	}
	if autoAllowMax != nil && *autoAllowMax < 0 {
		return fmt.Errorf("%s.auto_allow_max cannot be negative", prefix)
	}
	if escalateAbove != nil && *escalateAbove < 0 {
		return fmt.Errorf("%s.escalate_above cannot be negative", prefix)
	}
	if hardDenyAbove != nil && *hardDenyAbove < 0 {
		return fmt.Errorf("%s.hard_deny_above cannot be negative", prefix)
	}
	if dailyLimit != nil && *dailyLimit < 0 {
		return fmt.Errorf("%s.daily_limit cannot be negative", prefix)
	}
	if autoAllowMax != nil && hardDenyAbove != nil && *autoAllowMax > *hardDenyAbove {
		return fmt.Errorf("%s.auto_allow_max (%d) exceeds hard_deny_above (%d)", prefix, *autoAllowMax, *hardDenyAbove)
	}
	if escalateAbove != nil && hardDenyAbove != nil && *escalateAbove > *hardDenyAbove {
		return fmt.Errorf("%s.escalate_above (%d) exceeds hard_deny_above (%d)", prefix, *escalateAbove, *hardDenyAbove)
	}
	if autoAllowMax != nil && escalateAbove != nil && *autoAllowMax > *escalateAbove {
		return fmt.Errorf("%s.auto_allow_max (%d) exceeds escalate_above (%d)", prefix, *autoAllowMax, *escalateAbove)
	}
	return nil
}

func validateMultiCurrencyRules(svc *ServiceRule) error {
	r := &svc.Rules
	dynamicCurrency := svc.Extract != nil && strings.TrimSpace(svc.Extract.Currency) != ""
	hasMulti := len(r.AllowedCurrencies) > 0 || len(r.CurrencyLimits) > 0 || r.BaseCurrency != "" || len(r.FXRatesToBase) > 0
	if !hasMulti && !dynamicCurrency {
		return nil
	}
	if hasMulti && (svc.Extract == nil || (strings.TrimSpace(svc.Extract.Currency) == "" && strings.TrimSpace(svc.Extract.CurrencyDefault) == "")) {
		return fmt.Errorf("policy: service %q configures currency rules without extract.currency or extract.currency_default (fail-closed)", svc.Name)
	}

	if len(r.AllowedCurrencies) > 0 {
		seen := make(map[string]struct{}, len(r.AllowedCurrencies))
		norm := make([]string, 0, len(r.AllowedCurrencies))
		for _, c := range r.AllowedCurrencies {
			cu := strings.ToUpper(strings.TrimSpace(c))
			if !isValidCurrencyCode(cu) {
				return fmt.Errorf("policy: service %q rules.allowed_currencies invalid currency %q", svc.Name, c)
			}
			if _, dup := seen[cu]; !dup {
				seen[cu] = struct{}{}
				norm = append(norm, cu)
			}
		}
		r.AllowedCurrencies = norm
	}

	if len(r.CurrencyLimits) > 0 && (r.BaseCurrency != "" || len(r.FXRatesToBase) > 0) {
		return fmt.Errorf("policy: service %q cannot combine rules.currency_limits with rules.base_currency / rules.fx_rates_to_base", svc.Name)
	}

	// Fail closed whenever numeric amount rules are combined with either:
	//  - multiple allowed_currencies without currency_limits or base_currency + fx_rates_to_base, OR
	//  - dynamic request currency extraction (extract.currency) without an explicit
	//    currency accounting mode (single allowed_currencies entry, currency_limits,
	//    or base_currency + fx_rates_to_base) (V030-P1-03).
	if r.HasAmountRules() && len(r.CurrencyLimits) == 0 && r.BaseCurrency == "" {
		if len(r.AllowedCurrencies) > 1 {
			return fmt.Errorf("policy: service %q allows multiple currencies (%s) with amount rules without rules.currency_limits or rules.base_currency + rules.fx_rates_to_base (fail-closed)",
				svc.Name, strings.Join(r.AllowedCurrencies, ","))
		}
		if dynamicCurrency && len(r.AllowedCurrencies) == 0 {
			return fmt.Errorf("policy: service %q dynamically extracts extract.currency (%q) with numeric amount rules without an explicit currency accounting mode; declare a single rules.allowed_currencies entry, rules.currency_limits, or rules.base_currency + rules.fx_rates_to_base (fail-closed)",
				svc.Name, svc.Extract.Currency)
		}
	}

	if len(r.CurrencyLimits) > 0 {
		if r.AutoAllowMax != nil || r.EscalateAbove != nil || r.HardDenyAbove != nil || r.DailyLimit != nil {
			return fmt.Errorf("policy: service %q cannot combine top-level amount limits with rules.currency_limits", svc.Name)
		}
		normLimits := make(map[string]CurrencyLimit, len(r.CurrencyLimits))
		for rawCur, cl := range r.CurrencyLimits {
			cu := strings.ToUpper(strings.TrimSpace(rawCur))
			if !isValidCurrencyCode(cu) {
				return fmt.Errorf("policy: service %q rules.currency_limits invalid currency %q", svc.Name, rawCur)
			}
			if _, dup := normLimits[cu]; dup {
				return fmt.Errorf("policy: service %q rules.currency_limits duplicate currency %q", svc.Name, cu)
			}
			if cl.AutoAllowMax == nil && cl.EscalateAbove == nil && cl.HardDenyAbove == nil && cl.DailyLimit == nil {
				return fmt.Errorf("policy: service %q rules.currency_limits[%q] must set at least one limit", svc.Name, cu)
			}
			if err := validateLimitThresholds(svc.Name, cu, cl.AutoAllowMax, cl.EscalateAbove, cl.HardDenyAbove, cl.DailyLimit); err != nil {
				return err
			}
			normLimits[cu] = cl
		}
		r.CurrencyLimits = normLimits
	}

	if r.BaseCurrency != "" || len(r.FXRatesToBase) > 0 {
		r.BaseCurrency = strings.ToUpper(strings.TrimSpace(r.BaseCurrency))
		if !isValidCurrencyCode(r.BaseCurrency) {
			return fmt.Errorf("policy: service %q rules.base_currency %q must be a valid currency code when fx_rates_to_base is set", svc.Name, r.BaseCurrency)
		}
		if len(r.FXRatesToBase) == 0 {
			return fmt.Errorf("policy: service %q rules.base_currency requires rules.fx_rates_to_base", svc.Name)
		}
		parsed := make(map[string]FXRate, len(r.FXRatesToBase)+1)
		normRaw := make(map[string]string, len(r.FXRatesToBase)+1)
		for rawCur, rateStr := range r.FXRatesToBase {
			cu := strings.ToUpper(strings.TrimSpace(rawCur))
			if !isValidCurrencyCode(cu) {
				return fmt.Errorf("policy: service %q rules.fx_rates_to_base invalid currency %q", svc.Name, rawCur)
			}
			if _, dup := parsed[cu]; dup {
				return fmt.Errorf("policy: service %q rules.fx_rates_to_base duplicate currency %q", svc.Name, cu)
			}
			fx, err := ParseFXRate(rateStr)
			if err != nil {
				return fmt.Errorf("policy: service %q rules.fx_rates_to_base[%q]: %w", svc.Name, cu, err)
			}
			if cu == r.BaseCurrency && !fx.IsExactOne() {
				return fmt.Errorf("policy: service %q rules.fx_rates_to_base[%q] for base_currency must equal 1, got %q", svc.Name, cu, rateStr)
			}
			parsed[cu] = fx
			normRaw[cu] = fx.Raw
		}
		if _, ok := parsed[r.BaseCurrency]; !ok {
			parsed[r.BaseCurrency] = FXRate{Raw: "1", Numerator: 1, Denominator: 1}
			normRaw[r.BaseCurrency] = "1"
		}
		r.FXRatesToBase = normRaw
		r.parsedFXRates = parsed
	}
	return nil
}

func validateServiceTLS(svc *ServiceRule) error {
	t := svc.TLS
	t.ClientCertFile = strings.TrimSpace(t.ClientCertFile)
	t.ClientKeyFile = strings.TrimSpace(t.ClientKeyFile)
	t.CAFile = strings.TrimSpace(t.CAFile)
	if svc.AllowInsecureHTTP {
		return fmt.Errorf("policy: service %q cannot set tls alongside allow_insecure_http: true", svc.Name)
	}
	if (t.ClientCertFile == "") != (t.ClientKeyFile == "") {
		return fmt.Errorf("policy: service %q tls must set both client_cert_file and client_key_file together", svc.Name)
	}
	if t.ClientCertFile == "" && t.CAFile == "" {
		return fmt.Errorf("policy: service %q tls must configure client_cert_file/client_key_file and/or ca_file", svc.Name)
	}
	return nil
}

var validSignTemplateTokens = map[string]struct{}{
	"timestamp":      {},
	"nonce":          {},
	"method":         {},
	"host":           {},
	"path":           {},
	"escaped_path":   {},
	"query":          {},
	"path_and_query": {},
	"request_uri":    {},
	"body":           {},
	"body_sha256":    {},
}

// ParseSignTemplateTokens validates tmpl and returns the set of normalized
// token names referenced inside {{...}} placeholders (shared by schema
// validation and runtime HMAC signing to eliminate whitespace discrepancies,
// V030-P2-02).
func ParseSignTemplateTokens(tmpl string) (map[string]bool, error) {
	if tmpl == "" {
		return nil, errors.New("payload_template is required")
	}
	used := make(map[string]bool)
	rest := tmpl
	for {
		start := strings.Index(rest, "{{")
		if start < 0 {
			if strings.Contains(rest, "}}") {
				return nil, errors.New("unmatched '}}' in payload_template")
			}
			return used, nil
		}
		if strings.Contains(rest[:start], "}}") {
			return nil, errors.New("unmatched '}}' in payload_template")
		}
		rest = rest[start+2:]
		end := strings.Index(rest, "}}")
		if end < 0 {
			return nil, errors.New("unclosed '{{' in payload_template")
		}
		tok := strings.TrimSpace(rest[:end])
		if _, ok := validSignTemplateTokens[tok]; !ok {
			return nil, fmt.Errorf("unknown payload_template token {{%s}}", tok)
		}
		used[tok] = true
		rest = rest[end+2:]
	}
}

// normalizeCustomSignValidators defensively copies and canonicalizes caller
// CustomSignValidators once upfront, rejecting empty keys, built-in overrides,
// nil functions, and distinct keys that collide after TrimSpace+ToLower so
// policy parsing is 100% deterministic (fixes V040-P2-05).
func normalizeCustomSignValidators(raw map[string]SignTypeValidator) (map[string]SignTypeValidator, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	norm := make(map[string]SignTypeValidator, len(raw))
	seenOrig := make(map[string]string, len(raw))
	for _, origKey := range keys {
		canon := strings.ToLower(strings.TrimSpace(origKey))
		if canon == "" {
			return nil, errors.New("policy: CustomSignValidators contains empty sign type key")
		}
		if canon == "hmac" || canon == "aws_sigv4" {
			return nil, fmt.Errorf("policy: CustomSignValidators cannot override built-in sign type %q", canon)
		}
		fn := raw[origKey]
		if fn == nil {
			return nil, fmt.Errorf("policy: CustomSignValidators[%q] has nil validator function", origKey)
		}
		if prev, dup := seenOrig[canon]; dup {
			return nil, fmt.Errorf("policy: duplicate CustomSignValidators keys %q and %q normalize to %q", prev, origKey, canon)
		}
		seenOrig[canon] = origKey
		norm[canon] = fn
	}
	return norm, nil
}

func validateServiceSign(svc *ServiceRule, declared map[string]secrets.Spec, strict bool, customValidators map[string]SignTypeValidator) error {
	sc := svc.Sign
	sc.Type = strings.ToLower(strings.TrimSpace(sc.Type))
	checkSec := func(field, ref string) error {
		if !strict && len(declared) == 0 {
			return nil
		}
		if !secretDeclared(declared, ref) {
			return fmt.Errorf("policy: service %q sign.%s references undeclared secret %q", svc.Name, field, ref)
		}
		return nil
	}

	switch sc.Type {
	case "hmac":
		if len(sc.Params) > 0 {
			return fmt.Errorf("policy: service %q sign(type=hmac) cannot set custom params", svc.Name)
		}
		if sc.AccessKeySecret != "" || sc.SecretKeySecret != "" || sc.SessionTokenSecret != "" || sc.Region != "" || sc.Service != "" {
			return fmt.Errorf("policy: service %q sign(type=hmac) cannot set aws_sigv4 fields", svc.Name)
		}
		sc.Secret = strings.TrimSpace(sc.Secret)
		if sc.Secret == "" {
			return fmt.Errorf("policy: service %q sign.secret is required for type=hmac", svc.Name)
		}
		if err := checkSec("secret", sc.Secret); err != nil {
			return err
		}
		sc.Algorithm = strings.ToLower(strings.TrimSpace(sc.Algorithm))
		if sc.Algorithm == "" {
			sc.Algorithm = "sha256"
		}
		if sc.Algorithm != "sha256" && sc.Algorithm != "sha512" {
			return fmt.Errorf("policy: service %q sign.algorithm must be 'sha256' or 'sha512', got %q", svc.Name, sc.Algorithm)
		}
		sc.Encoding = strings.ToLower(strings.TrimSpace(sc.Encoding))
		if sc.Encoding == "" {
			sc.Encoding = "hex"
		}
		if sc.Encoding != "hex" && sc.Encoding != "base64" {
			return fmt.Errorf("policy: service %q sign.encoding must be 'hex' or 'base64', got %q", svc.Name, sc.Encoding)
		}
		sc.Header = strings.TrimSpace(sc.Header)
		sc.QueryParam = strings.TrimSpace(sc.QueryParam)
		if (sc.Header == "") == (sc.QueryParam == "") {
			return fmt.Errorf("policy: service %q sign(type=hmac) must set exactly one of header or query_param", svc.Name)
		}
		sc.TimestampHeader = strings.TrimSpace(sc.TimestampHeader)
		sc.TimestampQueryParam = strings.TrimSpace(sc.TimestampQueryParam)
		sc.TimestampFormat = strings.ToLower(strings.TrimSpace(sc.TimestampFormat))
		if sc.TimestampFormat == "" {
			sc.TimestampFormat = "unix"
		}
		if sc.TimestampFormat != "unix" && sc.TimestampFormat != "unix_ms" && sc.TimestampFormat != "rfc3339" {
			return fmt.Errorf("policy: service %q sign.timestamp_format must be 'unix', 'unix_ms', or 'rfc3339', got %q", svc.Name, sc.TimestampFormat)
		}
		sc.NonceHeader = strings.TrimSpace(sc.NonceHeader)

		// Detect header & query parameter collisions (case-insensitive for HTTP headers, V030-P2-02).
		usedHeaders := make(map[string]string)
		addHeader := func(field, name string) error {
			if name == "" {
				return nil
			}
			canon := http.CanonicalHeaderKey(name)
			if prev, dup := usedHeaders[canon]; dup {
				return fmt.Errorf("policy: service %q sign.%s (%q) conflicts with %s (canonical header %q)", svc.Name, field, name, prev, canon)
			}
			usedHeaders[canon] = "sign." + field
			return nil
		}
		for hk := range svc.Inject.Headers {
			usedHeaders[http.CanonicalHeaderKey(hk)] = fmt.Sprintf("inject.headers[%q]", hk)
		}
		if err := addHeader("header", sc.Header); err != nil {
			return err
		}
		if err := addHeader("timestamp_header", sc.TimestampHeader); err != nil {
			return err
		}
		if err := addHeader("nonce_header", sc.NonceHeader); err != nil {
			return err
		}

		usedQuery := make(map[string]string)
		for qk := range svc.Inject.Query {
			usedQuery[qk] = fmt.Sprintf("inject.query[%q]", qk)
		}
		addQuery := func(field, name string) error {
			if name == "" {
				return nil
			}
			if prev, dup := usedQuery[name]; dup {
				return fmt.Errorf("policy: service %q sign.%s (%q) conflicts with %s", svc.Name, field, name, prev)
			}
			usedQuery[name] = "sign." + field
			return nil
		}
		if err := addQuery("query_param", sc.QueryParam); err != nil {
			return err
		}
		if err := addQuery("timestamp_query_param", sc.TimestampQueryParam); err != nil {
			return err
		}

		usedTokens, err := ParseSignTemplateTokens(sc.PayloadTemplate)
		if err != nil {
			return fmt.Errorf("policy: service %q sign: %w", svc.Name, err)
		}
		if usedTokens["nonce"] && sc.NonceHeader == "" {
			return fmt.Errorf("policy: service %q sign.payload_template references {{nonce}} without setting sign.nonce_header", svc.Name)
		}
	case "aws_sigv4":
		if len(sc.Params) > 0 {
			return fmt.Errorf("policy: service %q sign(type=aws_sigv4) cannot set custom params", svc.Name)
		}
		if sc.Secret != "" || sc.Algorithm != "" || sc.Encoding != "" || sc.Header != "" || sc.QueryParam != "" || sc.HeaderPrefix != "" || sc.TimestampHeader != "" || sc.TimestampQueryParam != "" || sc.TimestampFormat != "" || sc.NonceHeader != "" || sc.PayloadTemplate != "" {
			return fmt.Errorf("policy: service %q sign(type=aws_sigv4) cannot set hmac-only fields", svc.Name)
		}
		sc.AccessKeySecret = strings.TrimSpace(sc.AccessKeySecret)
		sc.SecretKeySecret = strings.TrimSpace(sc.SecretKeySecret)
		sc.SessionTokenSecret = strings.TrimSpace(sc.SessionTokenSecret)
		sc.Region = strings.TrimSpace(sc.Region)
		sc.Service = strings.TrimSpace(sc.Service)
		if sc.AccessKeySecret == "" || sc.SecretKeySecret == "" {
			return fmt.Errorf("policy: service %q sign(type=aws_sigv4) requires access_key_secret and secret_key_secret", svc.Name)
		}
		if sc.Region == "" || sc.Service == "" {
			return fmt.Errorf("policy: service %q sign(type=aws_sigv4) requires region and service", svc.Name)
		}
		if err := checkSec("access_key_secret", sc.AccessKeySecret); err != nil {
			return err
		}
		if err := checkSec("secret_key_secret", sc.SecretKeySecret); err != nil {
			return err
		}
		if sc.SessionTokenSecret != "" {
			if err := checkSec("session_token_secret", sc.SessionTokenSecret); err != nil {
				return err
			}
		}
	default:
		if sc.Type == "" {
			return fmt.Errorf("policy: service %q sign.type must be 'hmac' or 'aws_sigv4', got %q", svc.Name, sc.Type)
		}
		validator := customValidators[sc.Type]
		if validator == nil {
			return fmt.Errorf("policy: service %q sign.type must be 'hmac' or 'aws_sigv4', got %q", svc.Name, sc.Type)
		}
		if err := validator(svc.Name, sc, declared, strict); err != nil {
			return fmt.Errorf("policy: service %q custom sign(type=%s): %w", svc.Name, sc.Type, err)
		}
	}
	return nil
}

func agentsOverlap(a, b []string) bool {
	// Empty Agents list acts as wildcard matching every principal.
	if len(a) == 0 || len(b) == 0 {
		return true
	}
	for _, x := range a {
		for _, y := range b {
			if x == y {
				return true
			}
		}
	}
	return false
}

func effectivePorts(s *ServiceRule) []int {
	if s.Port != nil {
		return []int{*s.Port}
	}
	if s.AllowInsecureHTTP || !isSensitiveService(s) {
		return []int{443, 80}
	}
	return []int{443}
}

func effectivePortsOverlap(a, b *ServiceRule) bool {
	pa := effectivePorts(a)
	pb := effectivePorts(b)
	for _, x := range pa {
		for _, y := range pb {
			if x == y {
				return true
			}
		}
	}
	return false
}

func methodsOverlap(a, b []string) bool {
	for _, ma := range a {
		for _, mb := range b {
			if ma == "*" || mb == "*" || ma == mb {
				return true
			}
		}
	}
	return false
}
