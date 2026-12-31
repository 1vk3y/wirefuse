package secrets

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
)

var (
	placeholderRE = regexp.MustCompile(`\{\{VAULT:([A-Z][A-Z0-9_]*)\}\}`)

	// ErrSecretNotAllowed is returned when a template references a secret key
	// outside the service's explicitly permitted secret scope.
	ErrSecretNotAllowed = errors.New("secrets: referenced secret key is not permitted for this service")
)

// Spec declares where a secret is loaded from. Exactly one source must be set.
type Spec struct {
	FromEnv  string `yaml:"from_env,omitempty"`
	FromFile string `yaml:"from_file,omitempty"`
}

// Store holds real upstream credentials strictly inside the WireFuse process.
// Agents only ever see placeholders such as {{VAULT:BANK_H2H_TOKEN}}.
type Store struct {
	values   map[string]string
	redactor *Redactor
}

// NewFromMap constructs a Store from an explicit map (used by tests and demo).
func NewFromMap(m map[string]string) *Store {
	cp := make(map[string]string, len(m))
	for k, v := range m {
		if v != "" {
			cp[k] = v
		}
	}
	st := &Store{values: cp}
	st.redactor = NewRedactor(st.AllValues())
	return st
}

// Load reads secrets from environment variables or mode-0600 files.
// Fails closed if any declared secret is missing, empty, or world-readable.
func Load(specs map[string]Spec) (*Store, error) {
	vals := make(map[string]string, len(specs))
	for name, spec := range specs {
		if (spec.FromEnv == "") == (spec.FromFile == "") {
			return nil, fmt.Errorf("secrets: %q must set exactly one of from_env or from_file", name)
		}
		if spec.FromEnv != "" {
			val := strings.TrimSpace(os.Getenv(spec.FromEnv))
			if val == "" {
				return nil, fmt.Errorf("secrets: env var %q for secret %q is unset or empty", spec.FromEnv, name)
			}
			vals[name] = val
			continue
		}
		info, err := os.Stat(spec.FromFile)
		if err != nil {
			return nil, fmt.Errorf("secrets: stat file for %q: %w", name, err)
		}
		if err := checkSecretFilePermissions(name, spec.FromFile, info); err != nil {
			return nil, err
		}
		raw, err := os.ReadFile(spec.FromFile)
		if err != nil {
			return nil, fmt.Errorf("secrets: read file for %q: %w", name, err)
		}
		val := strings.TrimSpace(string(raw))
		if val == "" {
			return nil, fmt.Errorf("secrets: file %q for %q is empty", spec.FromFile, name)
		}
		vals[name] = val
	}
	st := &Store{values: vals}
	st.redactor = NewRedactor(st.AllValues())
	return st, nil
}

// CheckPrivateFilePermissions verifies that path refers to a regular file with
// strict owner-only permissions (0600 on Unix; regular non-directory file on
// Windows). Reused by secret loading and upstream mTLS client key validation.
func CheckPrivateFilePermissions(name, path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("secrets: stat file for %q: %w", name, err)
	}
	return checkSecretFilePermissions(name, path, info)
}

// Resolve fetches a secret by key name.
func (s *Store) Resolve(key string) (string, bool) {
	if s == nil {
		return "", false
	}
	v, ok := s.values[key]
	return v, ok
}

// Redactor returns the precompiled immutable Redactor covering all loaded secrets.
func (s *Store) Redactor() *Redactor {
	if s == nil {
		return nil
	}
	return s.redactor
}

// RenderTemplate substitutes every {{VAULT:KEY}} placeholder in tmpl.
// It returns the rendered string and the list of secret values injected.
func (s *Store) RenderTemplate(tmpl string) (string, []string, error) {
	return s.RenderTemplateScoped(tmpl, nil)
}

// RenderTemplateScoped substitutes every {{VAULT:KEY}} placeholder in tmpl
// while enforcing that every referenced key is present in allowed (when allowed
// is non-nil). Used to prevent cross-service secret exfiltration in body
// substitution.
func (s *Store) RenderTemplateScoped(tmpl string, allowed map[string]struct{}) (string, []string, error) {
	if s == nil {
		if placeholderRE.MatchString(tmpl) {
			return "", nil, errors.New("secrets: store is nil")
		}
		return tmpl, nil, nil
	}
	var injected []string
	var missing []string
	var forbidden []string
	rendered := placeholderRE.ReplaceAllStringFunc(tmpl, func(match string) string {
		sub := placeholderRE.FindStringSubmatch(match)
		if len(sub) != 2 {
			return match
		}
		key := sub[1]
		if allowed != nil {
			if _, permitted := allowed[key]; !permitted {
				forbidden = append(forbidden, key)
				return match
			}
		}
		val, ok := s.values[key]
		if !ok {
			missing = append(missing, key)
			return match
		}
		injected = append(injected, val)
		return val
	})
	if len(forbidden) > 0 {
		return "", nil, fmt.Errorf("%w: %s", ErrSecretNotAllowed, strings.Join(forbidden, ", "))
	}
	if len(missing) > 0 {
		return "", nil, fmt.Errorf("secrets: missing secret key(s): %s", strings.Join(missing, ", "))
	}
	return rendered, injected, nil
}

// AllValues returns all loaded secret values sorted longest-first for redaction.
func (s *Store) AllValues() []string {
	if s == nil || len(s.values) == 0 {
		return nil
	}
	out := make([]string, 0, len(s.values))
	for _, v := range s.values {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		return len(out[i]) > len(out[j])
	})
	return out
}

// ContainsPlaceholder reports whether s contains a {{VAULT:...}} token.
func ContainsPlaceholder(s string) bool {
	return placeholderRE.MatchString(s)
}

// PlaceholderKeys returns the deduplicated list of {{VAULT:KEY}} names in s.
func PlaceholderKeys(s string) []string {
	matches := placeholderRE.FindAllStringSubmatch(s, -1)
	if len(matches) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(matches))
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		if len(m) != 2 {
			continue
		}
		if _, ok := seen[m[1]]; !ok {
			seen[m[1]] = struct{}{}
			out = append(out, m[1])
		}
	}
	return out
}
