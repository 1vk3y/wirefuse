package policy

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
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
	Services         []ServiceRule           `yaml:"services"`
	strictSecretRefs bool
}

// DefaultsConfig defines global fail-closed defaults.
type DefaultsConfig struct {
	UnmatchedHost string `yaml:"unmatched_host"`        // "deny" (default) or "passthrough"
	Enforcement   string `yaml:"enforcement,omitempty"` // "enforce" (default) or "shadow"
	ApprovalTTL   string `yaml:"approval_ttl"`          // e.g. "5m"
	ApprovalMode  string `yaml:"approval_mode"`         // "hold" (default) or "async"
	MaxBodyBytes  int64  `yaml:"max_body_bytes"`
}

// ServiceRule defines matching, credential injection, semantic extraction, and
// financial guardrails for an upstream API endpoint.
type ServiceRule struct {
	Name              string         `yaml:"name"`
	Host              string         `yaml:"host"`
	Port              *int           `yaml:"port,omitempty"`
	AllowInsecureHTTP bool           `yaml:"allow_insecure_http,omitempty"`
	Enforcement       string         `yaml:"enforcement,omitempty"` // "enforce" (default) or "shadow" (dry-run)
	PathPrefix        string         `yaml:"path_prefix,omitempty"`
	Methods           []string       `yaml:"methods"`
	Inject            InjectConfig   `yaml:"inject,omitempty"`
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
	Format          string `yaml:"format"` // "json" or "form"
	Amount          string `yaml:"amount,omitempty"`
	AmountScale     int64  `yaml:"amount_scale,omitempty"`      // default 1; power of 10 (e.g. 100 for major USD -> cents)
	MinorUnitDigits *int   `yaml:"minor_unit_digits,omitempty"` // optional display decimal digits (e.g. 2 for Stripe cents)
	Payee           string `yaml:"payee,omitempty"`
	Currency        string `yaml:"currency,omitempty"`
	CurrencyDefault string `yaml:"currency_default,omitempty"`
	RequireAmount   *bool  `yaml:"require_amount,omitempty"`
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

// LoadFile reads, parses strictly (rejecting unknown YAML fields and
// multi-document streams), normalizes, and validates a WireFuse YAML policy file.
func LoadFile(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("policy: read %s: %w", path, err)
	}
	return Parse(raw)
}

// Parse strictly decodes a single YAML document into a validated Config.
func Parse(raw []byte) (*Config, error) {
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

// NormalizeAndValidate applies fail-closed defaults and validates all fields,
// static secret references, glob patterns, numeric threshold invariants, and
// route conflicts.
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

		if svc.Extract != nil {
			svc.Extract.Format = strings.ToLower(strings.TrimSpace(svc.Extract.Format))
			if svc.Extract.Format != "json" && svc.Extract.Format != "form" {
				return fmt.Errorf("policy: service %q extract.format must be 'json' or 'form', got %q", svc.Name, svc.Extract.Format)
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
		if r.AutoAllowMax != nil && r.HardDenyAbove != nil && *r.AutoAllowMax > *r.HardDenyAbove {
			return fmt.Errorf("policy: service %q rules.auto_allow_max (%d) exceeds hard_deny_above (%d)", svc.Name, *r.AutoAllowMax, *r.HardDenyAbove)
		}
		if r.EscalateAbove != nil && r.HardDenyAbove != nil && *r.EscalateAbove > *r.HardDenyAbove {
			return fmt.Errorf("policy: service %q rules.escalate_above (%d) exceeds hard_deny_above (%d)", svc.Name, *r.EscalateAbove, *r.HardDenyAbove)
		}
		if r.AutoAllowMax != nil && r.EscalateAbove != nil && *r.AutoAllowMax > *r.EscalateAbove {
			return fmt.Errorf("policy: service %q rules.auto_allow_max (%d) exceeds escalate_above (%d)", svc.Name, *r.AutoAllowMax, *r.EscalateAbove)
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

	// Reject ambiguous duplicate routes with overlapping methods and effective ports.
	for i := 0; i < len(c.Services); i++ {
		for j := i + 1; j < len(c.Services); j++ {
			a, b := &c.Services[i], &c.Services[j]
			if a.Host == b.Host && a.PathPrefix == b.PathPrefix && effectivePortsOverlap(a, b) && methodsOverlap(a.Methods, b.Methods) {
				return fmt.Errorf("policy: ambiguous overlapping services %q and %q share host=%s path_prefix=%s with overlapping ports and methods", a.Name, b.Name, a.Host, a.PathPrefix)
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
	return r.AutoAllowMax != nil || r.EscalateAbove != nil || r.HardDenyAbove != nil || r.DailyLimit != nil
}

// ErrIncompatibleLedgerUnit is returned when a hot reload attempts to change
// the monetary accounting unit (format, amount field, amount_scale, or currency
// semantics) of a service that has an active or configured enforced daily spend
// ledger, which would mix incompatible units in state.json.
var ErrIncompatibleLedgerUnit = errors.New("policy: incompatible ledger accounting unit across reload")

// ServiceAccountingUnit returns a canonical identifier describing how one minor
// ledger unit is computed for svc. Returns "" if svc does not extract amounts.
// Note: minor_unit_digits is display-only and intentionally excluded here; the
// unit identity captures format, amount field, amount_scale, and currency semantics.
func ServiceAccountingUnit(svc *ServiceRule) string {
	if svc == nil || svc.Extract == nil || strings.TrimSpace(svc.Extract.Amount) == "" {
		return ""
	}
	scale := svc.Extract.AmountScale
	if scale <= 0 {
		scale = 1
	}
	return fmt.Sprintf("fmt=%s|amt=%s|scale=%d|cur=%s|curdef=%s",
		strings.ToLower(strings.TrimSpace(svc.Extract.Format)),
		strings.TrimSpace(svc.Extract.Amount),
		scale,
		strings.TrimSpace(svc.Extract.Currency),
		strings.ToUpper(strings.TrimSpace(svc.Extract.CurrencyDefault)),
	)
}

// EnforcedServiceUnits returns the map of service name -> canonical accounting
// unit for every enforced service in cfg that configures a daily_limit.
func EnforcedServiceUnits(cfg *Config) map[string]string {
	units := make(map[string]string)
	if cfg == nil {
		return units
	}
	for i := range cfg.Services {
		svc := &cfg.Services[i]
		if svc.Rules.DailyLimit == nil || svc.IsShadow() {
			continue
		}
		if u := ServiceAccountingUnit(svc); u != "" {
			units[svc.Name] = u
		}
	}
	return units
}

// CheckReloadLedgerCompatibility verifies that hot-reloading from oldCfg to
// newCfg will not mix incompatible monetary accounting units in state for any
// service with enforced daily spend tracking (or active persisted 24h entries).
func CheckReloadLedgerCompatibility(oldCfg, newCfg *Config, state *StateStore) error {
	if newCfg == nil {
		return errors.New("policy: new config is nil")
	}
	oldByName := make(map[string]*ServiceRule)
	if oldCfg != nil {
		for i := range oldCfg.Services {
			svc := &oldCfg.Services[i]
			oldByName[svc.Name] = svc
		}
	}

	for i := range newCfg.Services {
		newSvc := &newCfg.Services[i]
		if newSvc.Rules.DailyLimit == nil || newSvc.IsShadow() {
			continue
		}
		newUnit := ServiceAccountingUnit(newSvc)
		var oldEnforcedUnit string
		if oldSvc, ok := oldByName[newSvc.Name]; ok && oldSvc.Rules.DailyLimit != nil && !oldSvc.IsShadow() {
			oldEnforcedUnit = ServiceAccountingUnit(oldSvc)
			if oldEnforcedUnit != newUnit {
				return fmt.Errorf("%w: service %q changed accounting unit (%s -> %s); use a new service name or drain and reset state before changing units",
					ErrIncompatibleLedgerUnit, newSvc.Name, oldEnforcedUnit, newUnit)
			}
		}
		if state != nil {
			if err := state.CheckServiceUnitCompatibility(newSvc.Name, newUnit, oldEnforcedUnit); err != nil {
				return err
			}
		}
	}
	return nil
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
