package secrets

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestFiveLayerRedaction(t *testing.T) {
	sec := "sk_live_Bank+Secret/999999=="
	b64 := base64.StdEncoding.EncodeToString([]byte(sec))
	urlEsc := url.QueryEscape(sec)
	twoThirds := sec[:(len(sec)*2)/3]
	masked := sec[:4] + "********" + sec[len(sec)-4:]

	payload := strings.Join([]string{
		"exact=" + sec,
		"url=" + urlEsc,
		"b64=" + b64,
		"prefix=" + twoThirds,
		"masked=" + masked,
	}, "\n")

	out, changed := RedactBytes([]byte(payload), []string{sec})
	if !changed {
		t.Fatal("expected redaction to trigger")
	}
	s := string(out)
	for name, leak := range map[string]string{
		"exact":  sec,
		"url":    urlEsc,
		"b64":    b64,
		"prefix": twoThirds,
		"masked": masked,
	} {
		if strings.Contains(s, leak) {
			t.Fatalf("layer %s leaked secret into output: %s", name, s)
		}
	}
	if strings.Count(s, RedactedMarker) < 5 {
		t.Fatalf("expected >= 5 redaction markers, got output:\n%s", s)
	}
}

func TestRedactHeaders(t *testing.T) {
	sec := "sk_live_REAL_HEADER_SECRET_12345"
	h := http.Header{}
	h.Set("X-Debug-Echo", "Bearer "+sec)
	h.Set("X-Safe", "ok")
	if !RedactHeaders(h, []string{sec}) {
		t.Fatal("expected header redaction")
	}
	if strings.Contains(h.Get("X-Debug-Echo"), sec) {
		t.Fatalf("secret leaked in header: %s", h.Get("X-Debug-Echo"))
	}
	if h.Get("X-Safe") != "ok" {
		t.Fatalf("unrelated header altered: %s", h.Get("X-Safe"))
	}
}

func TestRenderTemplateFailClosed(t *testing.T) {
	store := NewFromMap(map[string]string{"KEY_A": "secret_value_123"})
	rendered, used, err := store.RenderTemplate("Bearer {{VAULT:KEY_A}}")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rendered != "Bearer secret_value_123" || len(used) != 1 {
		t.Fatalf("unexpected render result: %q %v", rendered, used)
	}
	if _, _, err := store.RenderTemplate("Bearer {{VAULT:MISSING_KEY}}"); err == nil {
		t.Fatal("expected error for missing secret key")
	}
}

func TestRedactorEncodingVariantsAndPrecompiledReuse(t *testing.T) {
	sec := "sk_live_Bank+Secret/999999=="
	lowerURL := strings.ReplaceAll(strings.ToLower(url.QueryEscape(sec)), "sk_live_bank", "sk_live_Bank")
	// Replace only the %XX hex sequences to lowercase while preserving secret case:
	lowerURL = lowercasePercentHex(url.QueryEscape(sec))
	jsonSlash := strings.ReplaceAll(sec, "/", `\/`)
	rawURLB64 := base64.RawURLEncoding.EncodeToString([]byte(sec))

	store := NewFromMap(map[string]string{"BANK": sec})
	redactor := store.Redactor()

	payload := strings.Join([]string{
		"lower_url=" + lowerURL,
		"json_slash=" + jsonSlash,
		"raw_url_b64=" + rawURLB64,
	}, "\n")
	out, changed := redactor.RedactBytes([]byte(payload))
	if !changed {
		t.Fatal("expected precompiled redactor to scrub encoding variants")
	}
	s := string(out)
	for name, leak := range map[string]string{
		"lower_url":   lowerURL,
		"json_slash":  jsonSlash,
		"raw_url_b64": rawURLB64,
	} {
		if strings.Contains(s, leak) {
			t.Fatalf("variant %s leaked into output:\n%s", name, s)
		}
	}

	// Verify precompiled Redactor avoids per-header regex recompilation allocations.
	allocs := testing.AllocsPerRun(20, func() {
		h := http.Header{
			"X-A": {"clean-1"}, "X-B": {"clean-2"}, "X-C": {"clean-3"},
			"X-D": {"clean-4"}, "X-E": {"clean-5"}, "X-F": {"clean-6"},
		}
		redactor.RedactHeaders(h)
	})
	if allocs > 50 {
		t.Fatalf("expected low allocations for precompiled Redactor on clean headers, got %.1f", allocs)
	}
}

func TestRenderTemplateScopedBlocksCrossServiceSecrets(t *testing.T) {
	store := NewFromMap(map[string]string{
		"BANK_KEY": "sk_live_bank_master",
		"LOW_KEY":  "sk_low_webhook",
	})
	allowed := map[string]struct{}{"LOW_KEY": {}}

	rendered, used, err := store.RenderTemplateScoped(`{"token":"{{VAULT:LOW_KEY}}"}`, allowed)
	if err != nil || !strings.Contains(rendered, "sk_low_webhook") || len(used) != 1 {
		t.Fatalf("expected allowed key to render, got rendered=%q used=%v err=%v", rendered, used, err)
	}

	if _, _, err := store.RenderTemplateScoped(`{"steal":"{{VAULT:BANK_KEY}}"}`, allowed); err == nil {
		t.Fatal("expected ErrSecretNotAllowed when referencing another service's secret")
	}
}
