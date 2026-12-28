package secrets

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
)

var placeholderRE = regexp.MustCompile(`\{\{VAULT:([A-Z][A-Z0-9_]*)\}\}`)

// Spec declares where a secret is loaded from. Exactly one source must be set.
type Spec struct {
	FromEnv  string `yaml:"from_env,omitempty"`
	FromFile string `yaml:"from_file,omitempty"`
}

// Store holds real upstream credentials strictly inside the WireFuse process.
// Agents only ever see placeholders such as {{VAULT:BANK_H2H_TOKEN}}.
type Store struct {
	values map[string]string
}

// NewFromMap constructs a Store from an explicit map (used by tests and demo).
func NewFromMap(m map[string]string) *Store {
	cp := make(map[string]string, len(m))
	for k, v := range m {
		if v != "" {
			cp[k] = v
		}
	}
	return &Store{values: cp}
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
		if info.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("secrets: file %q for %q has unsafe permissions %#o (must be 0600)", spec.FromFile, name, info.Mode().Perm())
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
	return &Store{values: vals}, nil
}

// Resolve fetches a secret by key name.
func (s *Store) Resolve(key string) (string, bool) {
	if s == nil {
		return "", false
	}
	v, ok := s.values[key]
	return v, ok
}

// RenderTemplate substitutes every {{VAULT:KEY}} placeholder in tmpl.
// It returns the rendered string and the list of secret values injected.
func (s *Store) RenderTemplate(tmpl string) (string, []string, error) {
	if s == nil {
		if placeholderRE.MatchString(tmpl) {
			return "", nil, errors.New("secrets: store is nil")
		}
		return tmpl, nil, nil
	}
	var injected []string
	var missing []string
	rendered := placeholderRE.ReplaceAllStringFunc(tmpl, func(match string) string {
		sub := placeholderRE.FindStringSubmatch(match)
		if len(sub) != 2 {
			return match
		}
		val, ok := s.values[sub[1]]
		if !ok {
			missing = append(missing, sub[1])
			return match
		}
		injected = append(injected, val)
		return val
	})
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
