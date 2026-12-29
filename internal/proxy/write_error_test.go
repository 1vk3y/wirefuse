package proxy

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/wirefuse/wirefuse/internal/ca"
	"github.com/wirefuse/wirefuse/internal/policy"
)

type failingDeadlineRW struct {
	hdr        http.Header
	status     int
	writeErr   error
	deadlineOk bool
}

func (f *failingDeadlineRW) Header() http.Header         { return f.hdr }
func (f *failingDeadlineRW) WriteHeader(code int)        { f.status = code }
func (f *failingDeadlineRW) Write(_ []byte) (int, error) { return 0, f.writeErr }
func (f *failingDeadlineRW) SetWriteDeadline(_ time.Time) error {
	f.deadlineOk = true
	return nil
}

// TestProxyJSONErrorLogsWriteFailure verifies Codex RC-P3-01 / RC-P3-02:
// proxy-entry writeJSONError sets a write deadline and logs Write failures.
func TestProxyJSONErrorLogsWriteFailure(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	cfg := &policy.Config{Version: 1, Defaults: policy.DefaultsConfig{UnmatchedHost: "deny"}}
	_ = cfg.NormalizeAndValidate()
	st, _ := policy.OpenState("")
	epCA, _ := ca.NewEphemeral()
	srv := New("127.0.0.1:0", Options{
		CA:     epCA,
		Engine: policy.NewEngine(cfg, st),
		Logger: logger,
	})

	rw := &failingDeadlineRW{hdr: make(http.Header), writeErr: io.ErrShortWrite}
	req := httptest.NewRequest(http.MethodGet, "/direct-not-proxy", nil)
	srv.dispatch(rw, req)

	if !rw.deadlineOk {
		t.Fatal("RC-P3-01 REGRESSION: writeJSONError did not set write deadline")
	}
	if rw.status != http.StatusBadRequest {
		t.Fatalf("expected 400 INVALID_PROXY_REQUEST, got %d", rw.status)
	}
	logged := logBuf.String()
	if !strings.Contains(logged, "downstream proxy JSON error write failed") || !strings.Contains(logged, "INVALID_PROXY_REQUEST") || !strings.Contains(logged, "short write") {
		t.Fatalf("RC-P3-01 REGRESSION: write failure not logged with code and err: %s", logged)
	}
}
