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
