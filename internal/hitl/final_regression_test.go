package hitl

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestAsyncSingleTicketOwnershipAcrossTwoConcurrentCallers reproduces Codex F-P0-01:
// 20 independent async approvals with two competing callers MUST yield strictly
// 20 total Approved=true outcomes (NEVER 40!).
func TestAsyncSingleTicketOwnershipAcrossTwoConcurrentCallers(t *testing.T) {
	const rounds = 20
	var totalApproved atomic.Int32

	for i := 0; i < rounds; i++ {
		intent := fmt.Sprintf("sha256:%064d", i+1)
		var gate *Gate
		secondDone := make(chan Outcome, 1)

		gate = NewGate(time.Minute, "async", NotifierFunc(func(_ context.Context, tk Ticket) error {
			// Operator approves ticket immediately during Notify...
			if _, err := gate.Approve(tk.ID, "instant-approve"); err != nil {
				return err
			}
			// ...and a second caller concurrently races to consume the exact same ticket!
			go func() {
				secondDone <- gate.Authorize(context.Background(), Request{
					RequestID:  fmt.Sprintf("req_b_%d", i),
					Service:    "bank",
					IntentHash: intent,
					ApprovalID: tk.ID,
				})
			}()
			time.Sleep(2 * time.Millisecond)
			return nil
		}))

		outA := gate.Authorize(context.Background(), Request{
			RequestID:  fmt.Sprintf("req_a_%d", i),
			Service:    "bank",
			IntentHash: intent,
		})
		outB := <-secondDone

		roundApproved := 0
		if outA.Approved {
			roundApproved++
			totalApproved.Add(1)
		}
		if outB.Approved {
			roundApproved++
			totalApproved.Add(1)
		}
		if roundApproved != 1 {
			t.Fatalf("F-P0-01 REGRESSION (round %d): expected strictly 1 Approved caller, got %d (outA=%+v, outB=%+v)", i, roundApproved, outA, outB)
		}
		// Loser MUST receive ErrGrantConsumed!
		loser := outA
		if outA.Approved {
			loser = outB
		}
		if !errors.Is(loser.Err, ErrGrantConsumed) {
			t.Fatalf("round %d: expected loser to get ErrGrantConsumed, got %+v", i, loser)
		}
		gate.Close()
	}

	if got := totalApproved.Load(); got != rounds {
		t.Fatalf("F-P0-01 REGRESSION: expected %d total Approved outcomes across %d tickets, got %d", rounds, rounds, got)
	}
}

// TestEnableAsyncNotifyConcurrentWithCloseNoRace reproduces Codex F-P1-01 under -race.
func TestEnableAsyncNotifyConcurrentWithCloseNoRace(t *testing.T) {
	for i := 0; i < 40; i++ {
		g := NewGate(time.Minute, "async", nil)
		var start sync.WaitGroup
		start.Add(1)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			start.Wait()
			g.EnableAsyncNotify(4, 16)
		}()
		go func() {
			defer wg.Done()
			start.Wait()
			g.Close()
		}()
		start.Done()
		wg.Wait()
		g.Close()
	}
}

// TestAuditOrderingCreationDecisionAndExpirationInterleave reproduces Codex F-P1-02:
//  1. A ticket cannot be decided before APPROVAL_CREATED audit finishes.
//  2. Expiring clock while APPROVAL_APPROVED audit is in progress MUST NOT emit a
//     contradictory APPROVAL_EXPIRED event.
func TestAuditOrderingCreationDecisionAndExpirationInterleave(t *testing.T) {
	// Part 1: creation audit must finish before ticket becomes visible/decidable.
	var mu sync.Mutex
	var events []string
	createEntered := make(chan struct{})
	releaseCreate := make(chan struct{})

	g1 := NewGate(time.Minute, "async", nil)
	g1.SetAuditSink(func(ev string, _ Ticket) error {
		if ev == "APPROVAL_CREATED" {
			close(createEntered)
			<-releaseCreate
		}
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
		return nil
	})

	authDone := make(chan Outcome, 1)
	go func() {
		authDone <- g1.Authorize(context.Background(), Request{
			Service:    "bank",
			IntentHash: "sha256:ord1" + strings.Repeat("0", 60),
		})
	}()

	<-createEntered
	// While APPROVAL_CREATED is still in flight, ticket MUST NOT be visible in ListPending!
	if p := g1.ListPending(); len(p) != 0 {
		t.Fatalf("F-P1-02 REGRESSION: unpublished ticket visible during APPROVAL_CREATED audit: %+v", p)
	}
	close(releaseCreate)
	out := <-authDone
	if !out.Pending {
		t.Fatalf("expected pending after creation, got %+v", out)
	}
	if _, err := g1.Deny(out.Ticket.ID, "ops"); err != nil {
		t.Fatalf("Deny: %v", err)
	}
	mu.Lock()
	got1 := append([]string(nil), events...)
	mu.Unlock()
	if len(got1) != 2 || got1[0] != "APPROVAL_CREATED" || got1[1] != "APPROVAL_DENIED" {
		t.Fatalf("F-P1-02 REGRESSION: unexpected audit order: %v", got1)
	}

	// Part 2: clock expires while APPROVAL_APPROVED audit is blocked -> must NOT emit APPROVAL_EXPIRED!
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	g2 := NewGate(time.Minute, "async", nil)
	g2.now = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	var events2 []string
	var ev2Mu sync.Mutex
	approveEntered := make(chan struct{})
	releaseApprove := make(chan struct{})
	g2.SetAuditSink(func(ev string, _ Ticket) error {
		if ev == "APPROVAL_APPROVED" {
			close(approveEntered)
			<-releaseApprove
		}
		ev2Mu.Lock()
		events2 = append(events2, ev)
		ev2Mu.Unlock()
		return nil
	})

	o2 := g2.Authorize(context.Background(), Request{
		Service:    "bank",
		IntentHash: "sha256:ord2" + strings.Repeat("0", 60),
	})
	approveRes := make(chan error, 1)
	go func() {
		_, err := g2.Approve(o2.Ticket.ID, "ops")
		approveRes <- err
	}()

	<-approveEntered
	// Advance clock past TTL and invoke ListPending (which runs pruneLocked)!
	nowMu.Lock()
	now = now.Add(5 * time.Minute)
	nowMu.Unlock()
	_ = g2.ListPending()

	close(releaseApprove)
	if err := <-approveRes; err != nil {
		t.Fatalf("Approve during clock advance failed: %v", err)
	}
	ev2Mu.Lock()
	got2 := append([]string(nil), events2...)
	ev2Mu.Unlock()
	for _, ev := range got2 {
		if ev == "APPROVAL_EXPIRED" {
			t.Fatalf("F-P1-02 REGRESSION: contradictory APPROVAL_EXPIRED emitted during APPROVAL_APPROVED: %v", got2)
		}
	}
}

// TestSlackFastHTTPACKWithSlowRetryableCardUpdateAndCloseStopsRun verifies
// F-P1-05 (HTTP ACK < 3s even when chat.update stalls), F-P2-03 (automatic
// bounded retry after failed card update), F-P1-04 (Close() terminates Run()),
// and F-P2-06 (oversized >4 MiB API response rejected instead of truncated).
func TestSlackFastHTTPACKWithSlowRetryableCardUpdateAndCloseStopsRun(t *testing.T) {
	const botToken = "xoxb-FAST-ACK"
	const appToken = "xapp-FAST-ACK"
	const secret = "slack_secret_fast_ack"

	var updateCalls atomic.Int32
	var oversizedNext atomic.Bool
	releaseOpen := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/apps.connections.open" {
			// Hold connection open until client cancels (or test teardown) to test Close() stopping Run().
			select {
			case <-r.Context().Done():
			case <-releaseOpen:
			}
			return
		}
		if oversizedNext.Load() {
			oversizedNext.Store(false)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"channel":"C1","ts":"1.1","pad":"` + strings.Repeat("a", 4<<20+64) + `"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/chat.postMessage":
			_, _ = w.Write([]byte(`{"ok":true,"channel":"C_OPS","ts":"1700.001"}`))
		case "/chat.update":
			n := updateCalls.Add(1)
			time.Sleep(250 * time.Millisecond)
			if n == 1 {
				// First update fails -> background worker MUST retry automatically!
				_, _ = w.Write([]byte(`{"ok":false,"error":"ratelimited"}`))
				return
			}
			_, _ = w.Write([]byte(`{"ok":true,"channel":"C_OPS","ts":"1700.001"}`))
		}
	}))
	defer func() {
		close(releaseOpen)
		srv.Close()
	}()

	gate := NewGate(time.Minute, "async", nil)
	bot, err := NewSlackBot(gate, SlackConfig{
		BotToken:          botToken,
		AppToken:          appToken,
		SigningSecret:     secret,
		AllowedChannelIDs: []string{"C_OPS"},
		APIBaseURL:        srv.URL,
		HTTPClient:        srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewSlackBot: %v", err)
	}
	gate.SetNotifier(bot)

	// 1. Verify oversized >4 MiB API response returns an explicit error (F-P2-06).
	oversizedNext.Store(true)
	if err := bot.Notify(context.Background(), Ticket{ID: "apr_big", IntentHash: "sha256:1234567890abcdef", ExpiresAt: time.Now().Add(time.Minute)}); err == nil {
		t.Fatal("F-P2-06 REGRESSION: expected error on >4 MiB Slack API response")
	}

	// 2. Post real card and invoke HTTP Interactivity callback while chat.update takes 250ms & fails first attempt.
	out := gate.Authorize(context.Background(), Request{
		Service:    "bank",
		IntentHash: "sha256:fast" + strings.Repeat("0", 60),
	})
	cbSrv := httptest.NewServer(bot.InteractionHandler())
	defer cbSrv.Close()

	payloadJSON, _ := json.Marshal(map[string]any{
		"type":    "block_actions",
		"user":    map[string]any{"id": "U1", "username": "ops"},
		"channel": map[string]any{"id": "C_OPS"},
		"actions": []map[string]any{{
			"action_id": "wirefuse_approve",
			"value":     "wf:approve:" + out.Ticket.ID + ":" + intentShortTag(out.Ticket.IntentHash),
		}},
	})
	formBody := url.Values{"payload": {string(payloadJSON)}}.Encode()
	tsStr := strconv.FormatInt(time.Now().Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("v0:" + tsStr + ":" + formBody))
	sig := "v0=" + hex.EncodeToString(mac.Sum(nil))

	req, _ := http.NewRequest(http.MethodPost, cbSrv.URL, strings.NewReader(formBody))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Slack-Request-Timestamp", tsStr)
	req.Header.Set("X-Slack-Signature", sig)

	start := time.Now()
	resp, err := http.DefaultClient.Do(req)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("HTTP callback: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || elapsed > 150*time.Millisecond {
		t.Fatalf("F-P1-05 REGRESSION: Slack HTTP ACK blocked by slow chat.update: status=%d elapsed=%v", resp.StatusCode, elapsed)
	}

	// Wait for background worker to retry and succeed on attempt #2 (F-P2-03).
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && updateCalls.Load() < 2 {
		time.Sleep(20 * time.Millisecond)
	}
	if updateCalls.Load() < 2 {
		t.Fatalf("F-P2-03 REGRESSION: expected automatic retry of failed chat.update, calls=%d", updateCalls.Load())
	}

	// 3. Verify SlackBot.Close() alone cleanly stops Run(context.Background()) (F-P1-04).
	runDone := make(chan error, 1)
	go func() {
		runDone <- bot.Run(context.Background())
	}()
	time.Sleep(30 * time.Millisecond)
	bot.Close()
	select {
	case err := <-runDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled when Close() stops Run(), got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("F-P1-04 REGRESSION: SlackBot.Close() did not stop Run()")
	}
}

// TestWebSocketProxyHTTPHTTPSCancelAndRFC6455Validation verifies F-P1-04 & F-P2-01.
func TestWebSocketProxyHTTPHTTPSCancelAndRFC6455Validation(t *testing.T) {
	// 1. Backend WS server that echoes one message.
	wsBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj := w.(http.Hijacker)
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		accept := computeWSAccept(r.Header.Get("Sec-WebSocket-Key"))
		_, _ = fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
		_ = rw.Flush()
		_ = writeUnmaskedServerFrame(conn, 0x1, []byte(`{"hello":"via-proxy"}`))
		time.Sleep(50 * time.Millisecond)
	}))
	defer wsBackend.Close()
	wsURL := "ws" + strings.TrimPrefix(wsBackend.URL, "http") + "/link"

	// 2. HTTPS corporate CONNECT proxy (verifies TLS-to-proxy before CONNECT!).
	httpsProxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "connect only", http.StatusMethodNotAllowed)
			return
		}
		up, err := net.DialTimeout("tcp", r.Host, 2*time.Second)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hj := w.(http.Hijacker)
		cc, _, err := hj.Hijack()
		if err != nil {
			_ = up.Close()
			return
		}
		_, _ = io.WriteString(cc, "HTTP/1.1 200 Connection Established\r\n\r\n")
		go func() { _, _ = io.Copy(up, cc); _ = up.Close() }()
		go func() { _, _ = io.Copy(cc, up); _ = cc.Close() }()
	}))
	defer httpsProxy.Close()

	ws, err := dialWebSocket(context.Background(), wsURL, &tls.Config{InsecureSkipVerify: true}, httpsProxy.URL)
	if err != nil {
		t.Fatalf("F-P1-04 REGRESSION: dialWebSocket via HTTPS proxy failed: %v", err)
	}
	msg, err := ws.ReadTextMessage(context.Background())
	_ = ws.Close()
	if err != nil || string(msg) != `{"hello":"via-proxy"}` {
		t.Fatalf("unexpected message via HTTPS proxy: msg=%q err=%v", string(msg), err)
	}

	// 3. Stalled CONNECT proxy must abort immediately on context cancellation (<100ms)!
	stallLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen stall: %v", err)
	}
	defer func() { _ = stallLn.Close() }()
	go func() {
		c, err := stallLn.Accept()
		if err == nil {
			defer func() { _ = c.Close() }()
			time.Sleep(5 * time.Second)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = dialWebSocket(ctx, wsURL, nil, "http://"+stallLn.Addr().String())
	if err == nil || time.Since(start) > 250*time.Millisecond {
		t.Fatalf("F-P1-04 REGRESSION: stalled CONNECT dial ignored context cancellation: err=%v elapsed=%v", err, time.Since(start))
	}

	// 4. RFC 6455 frame validation rejects invalid UTF-8 and non-zero RSV bits.
	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close(); _ = c2.Close() }()
	clientWS := &wsConn{conn: c1, br: bufio.NewReader(c1)}
	go func() {
		// Send frame with RSV1 bit set (0xC1 = FIN | RSV1 | Text).
		_, _ = c2.Write([]byte{0xC1, 0x02, 'o', 'k'})
	}()
	if _, err := clientWS.ReadTextMessage(context.Background()); err == nil {
		t.Fatal("F-P2-01 REGRESSION: expected error on non-zero WebSocket RSV bits")
	}
}

// TestOversizedSingleTicketFieldsBoundedInTelegramAndSlack reproduces Codex F-P2-04.
func TestOversizedSingleTicketFieldsBoundedInTelegramAndSlack(t *testing.T) {
	huge := Ticket{
		ID:            "apr_huge_1234567890abcdef",
		Service:       strings.Repeat("svc_", 100),
		Method:        "POST",
		Host:          "api.bank.example.com:443",
		Path:          "/" + strings.Repeat("segment/", 600),
		IntentHash:    "sha256:" + strings.Repeat("a", 64),
		AmountDisplay: "250.00",
		Currency:      "USD",
		Payee:         strings.Repeat("payee_", 200),
		Reason:        strings.Repeat("reason ", 500),
		ExpiresAt:     time.Now().Add(5 * time.Minute),
	}

	pages := paginatePendingTelegram([]Ticket{huge})
	for i, p := range pages {
		if len(p) > 4096 {
			t.Fatalf("F-P2-04 REGRESSION: Telegram /pending page %d exceeded 4096 bytes (%d)", i, len(p))
		}
	}
	if card := formatTicketCard(huge); len(card) > 4096 {
		t.Fatalf("F-P2-04 REGRESSION: Telegram ticket card exceeded 4096 bytes (%d)", len(card))
	}

	blocks := buildSlackTicketBlocks(huge, "")
	for _, b := range blocks {
		if fields, ok := b["fields"].([]map[string]any); ok {
			for _, f := range fields {
				if txt, _ := f["text"].(string); len(txt) > 2000 {
					t.Fatalf("F-P2-04 REGRESSION: Slack section field exceeded 2000 chars (%d)", len(txt))
				}
			}
		}
	}
}

// TestWebSocketTLSCancelAfterHandshakeNoRace reproduces Codex RC-P1-01 under -race:
// cancelling context right after TLS handshake finishes on BOTH direct wss://
// AND HTTPS corporate CONNECT proxies MUST NOT trigger any Go data race.
func TestWebSocketTLSCancelAfterHandshakeNoRace(t *testing.T) {
	// Subtest 1: Direct wss:// server completes TLS handshake then stalls HTTP Upgrade.
	t.Run("WSSUpgradeCancelAfterTLSHandshake", func(t *testing.T) {
		tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {}))
		defer tlsSrv.Close()
		tlsCfg := &tls.Config{Certificates: tlsSrv.TLS.Certificates}

		ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
		if err != nil {
			t.Fatalf("tls.Listen: %v", err)
		}
		defer func() { _ = ln.Close() }()

		handshakeDone := make(chan struct{}, 32)
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer func() { _ = conn.Close() }()
					tc := conn.(*tls.Conn)
					if err := tc.Handshake(); err != nil {
						return
					}
					select {
					case handshakeDone <- struct{}{}:
					default:
					}
					// Read request bytes then stall Upgrade response so caller cancels.
					buf := make([]byte, 512)
					_, _ = conn.Read(buf)
					time.Sleep(2 * time.Second)
				}(c)
			}
		}()

		wssURL := "wss://" + ln.Addr().String() + "/link"
		for i := 0; i < 15; i++ {
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() {
				_, err := dialWebSocket(ctx, wssURL, &tls.Config{InsecureSkipVerify: true}, "")
				done <- err
			}()
			select {
			case <-handshakeDone:
			case <-time.After(2 * time.Second):
				cancel()
				t.Fatalf("iter %d: TLS handshake did not complete", i)
			}
			cancel()
			select {
			case err := <-done:
				if err == nil {
					t.Fatalf("iter %d: expected cancellation error", i)
				}
			case <-time.After(500 * time.Millisecond):
				t.Fatalf("RC-P1-01 REGRESSION (iter %d): wss dial did not cancel promptly", i)
			}
		}
	})

	// Subtest 2: HTTPS corporate CONNECT proxy completes TLS handshake then stalls CONNECT response.
	t.Run("HTTPSProxyConnectCancelAfterTLSHandshake", func(t *testing.T) {
		tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {}))
		defer tlsSrv.Close()
		tlsCfg := &tls.Config{Certificates: tlsSrv.TLS.Certificates}

		ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
		if err != nil {
			t.Fatalf("tls.Listen: %v", err)
		}
		defer func() { _ = ln.Close() }()

		handshakeDone := make(chan struct{}, 32)
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer func() { _ = conn.Close() }()
					tc := conn.(*tls.Conn)
					if err := tc.Handshake(); err != nil {
						return
					}
					select {
					case handshakeDone <- struct{}{}:
					default:
					}
					buf := make([]byte, 512)
					_, _ = conn.Read(buf)
					time.Sleep(2 * time.Second)
				}(c)
			}
		}()

		proxyURL := "https://" + ln.Addr().String()
		for i := 0; i < 15; i++ {
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() {
				_, err := dialWebSocket(ctx, "ws://example.invalid:80/link", &tls.Config{InsecureSkipVerify: true}, proxyURL)
				done <- err
			}()
			select {
			case <-handshakeDone:
			case <-time.After(2 * time.Second):
				cancel()
				t.Fatalf("iter %d: proxy TLS handshake did not complete", i)
			}
			cancel()
			select {
			case err := <-done:
				if err == nil {
					t.Fatalf("iter %d: expected cancellation error", i)
				}
			case <-time.After(500 * time.Millisecond):
				t.Fatalf("RC-P1-01 REGRESSION (iter %d): HTTPS proxy CONNECT did not cancel promptly", i)
			}
		}
	})
}

// TestHoldTimeoutDecisionAuditFailureAndCloseNeverHangs reproduces Codex RC-P1-02:
// 1. TTL + slow failing decision audit + Gate.Close MUST release hold waiter promptly with waiters=0 (no ListPending needed).
// 2. TTL + slow failing decision audit (gate open) MUST expire and release hold waiter promptly with APPROVAL_EXPIRED audit.
// 3. Approved grant consumed past TTL MUST emit APPROVAL_EXPIRED audit and decision listener.
func TestHoldTimeoutDecisionAuditFailureAndCloseNeverHangs(t *testing.T) {
	t.Run("TTLAndCloseDuringFailingDecisionAudit", func(t *testing.T) {
		for iter := 0; iter < 5; iter++ {
			g := NewGate(60*time.Millisecond, "hold", nil)
			auditEntered := make(chan struct{})
			releaseAudit := make(chan struct{})
			g.SetAuditSink(func(ev string, _ Ticket) error {
				if ev == "APPROVAL_APPROVED" {
					close(auditEntered)
					<-releaseAudit
					return io.ErrShortWrite
				}
				return nil
			})

			authDone := make(chan Outcome, 1)
			go func() {
				authDone <- g.Authorize(context.Background(), Request{
					RequestID:  fmt.Sprintf("req_hang_%d", iter),
					Service:    "bank",
					IntentHash: fmt.Sprintf("sha256:hang%060d", iter),
				})
			}()

			var tkID string
			deadline := time.Now().Add(time.Second)
			for time.Now().Before(deadline) {
				if p := g.ListPending(); len(p) == 1 {
					tkID = p[0].ID
					break
				}
				time.Sleep(2 * time.Millisecond)
			}
			if tkID == "" {
				t.Fatalf("iter %d: ticket not created", iter)
			}

			approveDone := make(chan error, 1)
			go func() {
				_, err := g.Approve(tkID, "ops")
				approveDone <- err
			}()
			<-auditEntered

			// Let TTL elapse AND close Gate while APPROVAL_APPROVED audit is blocked.
			time.Sleep(80 * time.Millisecond)
			g.Close()
			close(releaseAudit)

			if err := <-approveDone; !errors.Is(err, ErrAuditFailed) {
				t.Fatalf("iter %d: expected ErrAuditFailed, got %v", iter, err)
			}

			// Waiter MUST exit immediately WITHOUT calling ListPending()!
			select {
			case out := <-authDone:
				if out.Approved {
					t.Fatalf("iter %d: waiter must not be approved after failed audit", iter)
				}
			case <-time.After(300 * time.Millisecond):
				t.Fatalf("RC-P1-02 REGRESSION (iter %d): hold waiter permanently blocked after TTL+Close+audit failure", iter)
			}

			g.mu.Lock()
			tk := g.byID[tkID]
			waiters := 0
			status := Status("")
			if tk != nil {
				waiters = tk.waiters
				status = tk.Status
			}
			g.mu.Unlock()
			if waiters != 0 || status == StatusPending {
				t.Fatalf("RC-P1-02 REGRESSION (iter %d): expected waiters=0 and non-pending status, got waiters=%d status=%s", iter, waiters, status)
			}
		}
	})

	t.Run("TTLOnlyDuringFailingDecisionAuditExpiresCleanly", func(t *testing.T) {
		g := NewGate(60*time.Millisecond, "hold", nil)
		defer g.Close()
		auditEntered := make(chan struct{})
		releaseAudit := make(chan struct{})
		var evMu sync.Mutex
		var events []string
		g.SetAuditSink(func(ev string, _ Ticket) error {
			if ev == "APPROVAL_APPROVED" {
				close(auditEntered)
				<-releaseAudit
				return io.ErrShortWrite
			}
			evMu.Lock()
			events = append(events, ev)
			evMu.Unlock()
			return nil
		})

		authDone := make(chan Outcome, 1)
		go func() {
			authDone <- g.Authorize(context.Background(), Request{
				RequestID:  "req_ttl_fail",
				Service:    "bank",
				IntentHash: "sha256:ttlf" + strings.Repeat("0", 60),
			})
		}()

		var tkID string
		for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
			if p := g.ListPending(); len(p) == 1 {
				tkID = p[0].ID
				break
			}
			time.Sleep(2 * time.Millisecond)
		}
		go func() { _, _ = g.Approve(tkID, "ops") }()
		<-auditEntered
		time.Sleep(80 * time.Millisecond)
		close(releaseAudit)

		select {
		case out := <-authDone:
			if !errors.Is(out.Err, ErrApprovalTimeout) {
				t.Fatalf("expected ErrApprovalTimeout, got %+v", out)
			}
		case <-time.After(300 * time.Millisecond):
			t.Fatal("RC-P1-02 REGRESSION: hold waiter blocked after TTL + failing audit")
		}
		evMu.Lock()
		joined := strings.Join(events, ",")
		evMu.Unlock()
		if !strings.Contains(joined, "APPROVAL_EXPIRED") {
			t.Fatalf("expected APPROVAL_EXPIRED audit, got %v", events)
		}
	})

	t.Run("ConsumeExpiredApprovedEmitsAuditAndListener", func(t *testing.T) {
		now := time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)
		var nowMu sync.Mutex
		g := NewGate(time.Minute, "async", nil)
		g.now = func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return now
		}
		var evMu sync.Mutex
		var audits []string
		var listenerStatuses []Status
		g.SetAuditSink(func(ev string, _ Ticket) error {
			evMu.Lock()
			audits = append(audits, ev)
			evMu.Unlock()
			return nil
		})
		g.AddDecisionListener(func(tk Ticket) {
			evMu.Lock()
			listenerStatuses = append(listenerStatuses, tk.Status)
			evMu.Unlock()
		})

		intent := "sha256:expc" + strings.Repeat("0", 60)
		o1 := g.Authorize(context.Background(), Request{Service: "bank", IntentHash: intent})
		if _, err := g.Approve(o1.Ticket.ID, "ops"); err != nil {
			t.Fatalf("Approve: %v", err)
		}
		// Advance clock past TTL without calling ListPending first, then consume directly via ApprovalID.
		nowMu.Lock()
		now = now.Add(2 * time.Minute)
		nowMu.Unlock()

		o2 := g.Authorize(context.Background(), Request{Service: "bank", IntentHash: intent, ApprovalID: o1.Ticket.ID})
		if !errors.Is(o2.Err, ErrGrantExpired) {
			t.Fatalf("expected ErrGrantExpired, got %+v", o2)
		}
		evMu.Lock()
		auditStr := strings.Join(audits, ",")
		gotListeners := append([]Status(nil), listenerStatuses...)
		evMu.Unlock()
		if !strings.Contains(auditStr, "APPROVAL_EXPIRED") {
			t.Fatalf("RC-P1-02 REGRESSION: expired approved consumption did not emit APPROVAL_EXPIRED audit: %v", audits)
		}
		foundExpiredListener := false
		for _, st := range gotListeners {
			if st == StatusExpired {
				foundExpiredListener = true
			}
		}
		if !foundExpiredListener {
			t.Fatalf("RC-P1-02 REGRESSION: expired approved consumption did not notify listeners: %v", gotListeners)
		}
	})
}

// TestConcurrentAuthorizeSameIntentDeduplicatesCreation reproduces Codex RC-P2-01:
// concurrent Authorize calls for the exact same IntentHash while APPROVAL_CREATED
// audit is still in flight MUST emit strictly 1 APPROVAL_CREATED audit and publish
// strictly 1 Pending ticket with the same ID.
func TestConcurrentAuthorizeSameIntentDeduplicatesCreation(t *testing.T) {
	const workers = 5
	intent := "sha256:dedup" + strings.Repeat("0", 59)

	var createdCount atomic.Int32
	createEntered := make(chan struct{})
	releaseCreate := make(chan struct{})

	g := NewGate(time.Minute, "async", nil)
	defer g.Close()
	g.SetAuditSink(func(ev string, _ Ticket) error {
		if ev == "APPROVAL_CREATED" {
			if createdCount.Add(1) == 1 {
				close(createEntered)
				<-releaseCreate
			}
		}
		return nil
	})

	outcomes := make([]Outcome, workers)
	var wg sync.WaitGroup
	wg.Add(workers)
	go func() {
		defer wg.Done()
		outcomes[0] = g.Authorize(context.Background(), Request{RequestID: "req_0", Service: "bank", IntentHash: intent})
	}()
	<-createEntered
	for i := 1; i < workers; i++ {
		i := i
		go func() {
			defer wg.Done()
			outcomes[i] = g.Authorize(context.Background(), Request{RequestID: fmt.Sprintf("req_%d", i), Service: "bank", IntentHash: intent})
		}()
	}
	time.Sleep(25 * time.Millisecond)
	close(releaseCreate)
	wg.Wait()

	if got := createdCount.Load(); got != 1 {
		t.Fatalf("RC-P2-01 REGRESSION: expected strictly 1 APPROVAL_CREATED audit, got %d", got)
	}
	pending := g.ListPending()
	if len(pending) != 1 {
		t.Fatalf("RC-P2-01 REGRESSION: expected strictly 1 pending ticket, got %d", len(pending))
	}
	wantID := pending[0].ID
	for i, o := range outcomes {
		if !o.Pending || o.Ticket.ID != wantID {
			t.Fatalf("RC-P2-01 REGRESSION: caller %d got %+v, want pending ticket %s", i, o, wantID)
		}
	}
}

// TestTelegramDefersNotifyUntilReadyAndFlushesOnlyStillPending reproduces Codex RC-P1-03:
// before startup DrainOldUpdatesOnStart completes, TelegramBot.Notify MUST NOT send
// interactive cards (avoiding lost button clicks). Once Ready(), only still-pending
// tickets are flushed and post-ready button clicks succeed.
func TestTelegramDefersNotifyUntilReadyAndFlushesOnlyStillPending(t *testing.T) {
	const botToken = "77777:READY_DEFER_TOKEN"
	const chatID int64 = 9001

	blockDrain := make(chan struct{})
	var drainEnteredOnce sync.Once
	drainEntered := make(chan struct{})

	var mu sync.Mutex
	var sentTexts []string
	var pendingUpdates []tgUpdate
	var drainDone bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")

		switch {
		case strings.HasSuffix(r.URL.Path, "/getUpdates"):
			offset := int64(0)
			if v, ok := body["offset"].(float64); ok {
				offset = int64(v)
			}
			if offset == -1 {
				drainEnteredOnce.Do(func() { close(drainEntered) })
				<-blockDrain
				mu.Lock()
				drainDone = true
				mu.Unlock()
				// Return stale update_id=153 so next poll starts at offset 154.
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok":     true,
					"result": []tgUpdate{{UpdateID: 153}},
				})
				return
			}
			mu.Lock()
			var matched []tgUpdate
			for _, u := range pendingUpdates {
				if u.UpdateID >= offset {
					matched = append(matched, u)
				}
			}
			pendingUpdates = nil
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": matched})

		case strings.HasSuffix(r.URL.Path, "/sendMessage"):
			mu.Lock()
			txt, _ := body["text"].(string)
			sentTexts = append(sentTexts, txt)
			msgID := int64(len(sentTexts) + 10)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"message_id": msgID}})

		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": true})
		}
	}))
	defer srv.Close()

	gate := NewGate(time.Minute, "async", nil)
	defer gate.Close()
	bot, err := NewTelegramBot(gate, TelegramConfig{
		Token:                  botToken,
		AllowedChatIDs:         []int64{chatID},
		BaseURL:                srv.URL,
		PollTimeout:            50 * time.Millisecond,
		DrainOldUpdatesOnStart: true,
		HTTPClient:             srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewTelegramBot: %v", err)
	}
	defer bot.Close()
	gate.SetNotifier(bot)

	runCtx, runCancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- bot.Run(runCtx) }()
	defer func() {
		runCancel()
		<-runDone
	}()

	<-drainEntered

	// Create 2 tickets while Telegram startup drain is STILL blocked.
	oKeep := gate.Authorize(context.Background(), Request{
		Service: "bank", Method: "POST", Host: "api.bank.test:443", Path: "/v1/transfer",
		IntentHash: "sha256:keep" + strings.Repeat("1", 60), AmountDisplay: "250.00", Currency: "USD",
	})
	oDrop := gate.Authorize(context.Background(), Request{
		Service: "bank", Method: "POST", Host: "api.bank.test:443", Path: "/v1/transfer",
		IntentHash: "sha256:drop" + strings.Repeat("2", 60), AmountDisplay: "350.00", Currency: "USD",
	})

	// BEFORE Ready(): ZERO Telegram cards may be sent!
	mu.Lock()
	preReadyCount := len(sentTexts)
	mu.Unlock()
	if preReadyCount != 0 {
		t.Fatalf("RC-P1-03 REGRESSION: sent %d interactive cards BEFORE Telegram Ready()", preReadyCount)
	}

	// Operator denies oDrop via CLI/Web UI while Telegram is still starting up -> MUST NOT be sent after Ready()!
	if _, err := gate.Deny(oDrop.Ticket.ID, "cli-before-ready"); err != nil {
		t.Fatalf("Deny oDrop: %v", err)
	}

	// Unblock startup drain and wait for Ready() + deferred flush.
	close(blockDrain)
	select {
	case <-bot.Ready():
	case <-time.After(2 * time.Second):
		t.Fatal("Telegram bot did not become Ready after drain unblocked")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(sentTexts)
		mu.Unlock()
		if n >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(40 * time.Millisecond)

	mu.Lock()
	gotSent := append([]string(nil), sentTexts...)
	wasDrained := drainDone
	mu.Unlock()
	if !wasDrained || len(gotSent) != 1 || !strings.Contains(gotSent[0], oKeep.Ticket.ID) || strings.Contains(gotSent[0], oDrop.Ticket.ID) {
		t.Fatalf("RC-P1-03 REGRESSION: expected only oKeep (%s) sent after Ready, got %d msgs: %v", oKeep.Ticket.ID, len(gotSent), gotSent)
	}

	// Now operator clicks Approve on oKeep with update_id=154 (> drained 153) -> MUST succeed!
	mu.Lock()
	pendingUpdates = append(pendingUpdates, tgUpdate{
		UpdateID: 154,
		CallbackQuery: &tgCallbackQuery{
			ID:      "cb_post_ready",
			From:    &tgUser{ID: 55, Username: "cfo"},
			Message: &tgMessage{MessageID: 11, Chat: tgChat{ID: chatID}},
			Data:    fmt.Sprintf("wf:approve:%s:%s", oKeep.Ticket.ID, intentShortTag(oKeep.Ticket.IntentHash)),
		},
	})
	mu.Unlock()

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if tk, ok := gate.Get(oKeep.Ticket.ID); ok && tk.Status == StatusApproved {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	tk, _ := gate.Get(oKeep.Ticket.ID)
	t.Fatalf("RC-P1-03 REGRESSION: post-ready button click did not approve ticket; status=%s", tk.Status)
}

// TestSlackSlowAuditHTTPACKUnderBudgetAndAuditBeforePublish reproduces Codex RC-P1-04:
// when APPROVAL_APPROVED audit takes 600ms (> HTTPACKBudget), Slack InteractionHandler
// MUST return HTTP 200 within budget WITHOUT publishing Approved early, remain idempotent
// on duplicate clicks, and publish Approved once audit completes.
func TestSlackSlowAuditHTTPACKUnderBudgetAndAuditBeforePublish(t *testing.T) {
	const secret = "slack_slow_audit_secret"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"channel":"C_OPS","ts":"1.1"}`))
	}))
	defer srv.Close()

	auditEntered := make(chan struct{})
	releaseAudit := make(chan struct{})
	gate := NewGate(time.Minute, "async", nil)
	defer gate.Close()
	gate.SetAuditSink(func(ev string, _ Ticket) error {
		if ev == "APPROVAL_APPROVED" {
			close(auditEntered)
			<-releaseAudit
		}
		return nil
	})

	bot, err := NewSlackBot(gate, SlackConfig{
		BotToken:          "xoxb-SLOW-AUDIT",
		SigningSecret:     secret,
		AllowedChannelIDs: []string{"C_OPS"},
		APIBaseURL:        srv.URL,
		HTTPACKBudget:     120 * time.Millisecond,
		HTTPClient:        srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewSlackBot: %v", err)
	}
	defer bot.Close()

	out := gate.Authorize(context.Background(), Request{
		Service:    "bank",
		IntentHash: "sha256:slck" + strings.Repeat("9", 60),
	})
	cbSrv := httptest.NewServer(bot.InteractionHandler())
	defer cbSrv.Close()

	sendClick := func() (*http.Response, time.Duration, string) {
		payloadJSON, _ := json.Marshal(map[string]any{
			"type":    "block_actions",
			"user":    map[string]any{"id": "U_CFO", "username": "cfo"},
			"channel": map[string]any{"id": "C_OPS"},
			"actions": []map[string]any{{
				"action_id": "wirefuse_approve",
				"value":     "wf:approve:" + out.Ticket.ID + ":" + intentShortTag(out.Ticket.IntentHash),
			}},
		})
		formBody := url.Values{"payload": {string(payloadJSON)}}.Encode()
		tsStr := strconv.FormatInt(time.Now().Unix(), 10)
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte("v0:" + tsStr + ":" + formBody))
		sig := "v0=" + hex.EncodeToString(mac.Sum(nil))

		req, _ := http.NewRequest(http.MethodPost, cbSrv.URL, strings.NewReader(formBody))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Slack-Request-Timestamp", tsStr)
		req.Header.Set("X-Slack-Signature", sig)

		start := time.Now()
		resp, err := http.DefaultClient.Do(req)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("post click: %v", err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, elapsed, string(b)
	}

	resp1, elapsed1, body1 := sendClick()
	if resp1.StatusCode != http.StatusOK || elapsed1 > 400*time.Millisecond {
		t.Fatalf("RC-P1-04 REGRESSION: Slack HTTP ACK blocked on slow audit: status=%d elapsed=%v body=%s", resp1.StatusCode, elapsed1, body1)
	}
	<-auditEntered

	// CRITICAL: Audit has NOT completed yet -> ticket MUST STILL be StatusPending!
	if tk, ok := gate.Get(out.Ticket.ID); !ok || tk.Status != StatusPending {
		t.Fatalf("RC-P1-04 REGRESSION: ticket published before audit completed! status=%s", tk.Status)
	}

	// Duplicate click while first decision audit is still in flight -> fast idempotent 200 in_progress!
	resp2, elapsed2, body2 := sendClick()
	if resp2.StatusCode != http.StatusOK || elapsed2 > 100*time.Millisecond || !strings.Contains(body2, "in_progress") {
		t.Fatalf("RC-P1-04 REGRESSION: duplicate click not handled idempotently: status=%d elapsed=%v body=%s", resp2.StatusCode, elapsed2, body2)
	}

	// Release slow audit -> background worker completes Approve cleanly!
	close(releaseAudit)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if tk, ok := gate.Get(out.Ticket.ID); ok && tk.Status == StatusApproved {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	tk, _ := gate.Get(out.Ticket.ID)
	t.Fatalf("RC-P1-04 REGRESSION: ticket did not become approved after audit finished: status=%s", tk.Status)
}

// TestCardSyncPersistentFailureDoesNotExceedFourAttempts reproduces Codex RC-P2-03:
// when chat.update / editMessageText persistently fails after a bot button click,
// total update attempts MUST NOT exceed 4 (1 initial + 3 retries), never 8.
func TestCardSyncPersistentFailureDoesNotExceedFourAttempts(t *testing.T) {
	t.Run("SlackCardRetryBudgetCappedAt4", func(t *testing.T) {
		var updateCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/chat.postMessage":
				_, _ = w.Write([]byte(`{"ok":true,"channel":"C_OPS","ts":"1.1"}`))
			case "/chat.update":
				updateCalls.Add(1)
				_, _ = w.Write([]byte(`{"ok":false,"error":"ratelimited"}`))
			}
		}))
		defer srv.Close()

		gate := NewGate(time.Minute, "async", nil)
		defer gate.Close()
		bot, err := NewSlackBot(gate, SlackConfig{
			BotToken:          "xoxb-CAP4",
			SigningSecret:     "sec_cap4",
			AllowedChannelIDs: []string{"C_OPS"},
			APIBaseURL:        srv.URL,
			HTTPClient:        srv.Client(),
		})
		if err != nil {
			t.Fatalf("NewSlackBot: %v", err)
		}
		defer bot.Close()
		gate.SetNotifier(bot)

		out := gate.Authorize(context.Background(), Request{
			Service:    "bank",
			IntentHash: "sha256:cap4" + strings.Repeat("a", 60),
		})
		payloadJSON, _ := json.Marshal(map[string]any{
			"type":    "block_actions",
			"user":    map[string]any{"id": "U1", "username": "ops"},
			"channel": map[string]any{"id": "C_OPS"},
			"actions": []map[string]any{{
				"action_id": "wirefuse_approve",
				"value":     "wf:approve:" + out.Ticket.ID + ":" + intentShortTag(out.Ticket.IntentHash),
			}},
		})
		bot.dispatchInteractiveAsync(payloadJSON)

		// 150ms + 300ms + 600ms = 1.05s total retry window; wait 1.5s to ensure initial 4 attempts finish.
		time.Sleep(1500 * time.Millisecond)
		if got := updateCalls.Load(); got != 4 {
			t.Fatalf("RC-P2-03 REGRESSION (Slack): expected exactly 4 chat.update attempts (1+3 retries), got %d", got)
		}

		// Trigger a SECOND click on the exact same ticket version (V-P2-02) -> retry budget MUST NOT reset!
		bot.dispatchInteractiveAsync(payloadJSON)
		time.Sleep(400 * time.Millisecond)
		bot.Close()
		if got := updateCalls.Load(); got != 4 {
			t.Fatalf("V-P2-02 REGRESSION (Slack): repeat click reset same-version card sync budget; got %d attempts, want 4", got)
		}
	})

	t.Run("TelegramCardRetryBudgetCappedAt4", func(t *testing.T) {
		var editCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case strings.HasSuffix(r.URL.Path, "/sendMessage"):
				_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":42}}`))
			case strings.HasSuffix(r.URL.Path, "/editMessageText"):
				editCalls.Add(1)
				_, _ = w.Write([]byte(`{"ok":false,"error_code":429,"description":"Too Many Requests"}`))
			default:
				_, _ = w.Write([]byte(`{"ok":true,"result":true}`))
			}
		}))
		defer srv.Close()

		gate := NewGate(time.Minute, "async", nil)
		defer gate.Close()
		bot, err := NewTelegramBot(gate, TelegramConfig{
			Token:          "88888:CAP4_TG",
			AllowedChatIDs: []int64{1001},
			BaseURL:        srv.URL,
			HTTPClient:     srv.Client(),
		})
		if err != nil {
			t.Fatalf("NewTelegramBot: %v", err)
		}
		defer bot.Close()
		gate.SetNotifier(bot)

		out := gate.Authorize(context.Background(), Request{
			Service:    "bank",
			IntentHash: "sha256:tgc4" + strings.Repeat("b", 60),
		})
		bot.handleCallbackQuery(context.Background(), &tgCallbackQuery{
			ID:      "cb_cap4",
			From:    &tgUser{ID: 77, Username: "ops"},
			Message: &tgMessage{MessageID: 42, Chat: tgChat{ID: 1001}},
			Data:    fmt.Sprintf("wf:approve:%s:%s", out.Ticket.ID, intentShortTag(out.Ticket.IntentHash)),
		})

		time.Sleep(1500 * time.Millisecond)
		if got := editCalls.Load(); got != 4 {
			t.Fatalf("RC-P2-03 REGRESSION (Telegram): expected exactly 4 editMessageText attempts (1+3 retries), got %d", got)
		}

		// Trigger a SECOND click on the exact same ticket version (V-P2-02) -> retry budget MUST NOT reset!
		bot.handleCallbackQuery(context.Background(), &tgCallbackQuery{
			ID:      "cb_cap4_repeat",
			From:    &tgUser{ID: 77, Username: "ops"},
			Message: &tgMessage{MessageID: 42, Chat: tgChat{ID: 1001}},
			Data:    fmt.Sprintf("wf:approve:%s:%s", out.Ticket.ID, intentShortTag(out.Ticket.IntentHash)),
		})
		time.Sleep(400 * time.Millisecond)
		bot.Close()
		if got := editCalls.Load(); got != 4 {
			t.Fatalf("V-P2-02 REGRESSION (Telegram): repeat click reset same-version card sync budget; got %d attempts, want 4", got)
		}
	})
}

// TestOversizedCurrencyMethodAndFallbackPreserveAmountAndBounds reproduces Codex RC-P2-05
// and verifies RC-P2-04 Web UI single-in-flight sequential polling contract.
func TestOversizedCurrencyMethodAndFallbackPreserveAmountAndBounds(t *testing.T) {
	adversarial := Ticket{
		ID:            "apr_adv_" + strings.Repeat("x", 100),
		Service:       strings.Repeat("<svc&>", 300),
		Method:        strings.Repeat("CUSTOM_METHOD_", 40),
		Host:          strings.Repeat("host&<>.", 200),
		Path:          "/" + strings.Repeat("p<a>&/", 800),
		IntentHash:    "sha256:" + strings.Repeat("c", 64),
		AmountDisplay: "121.45",
		Currency:      strings.Repeat("MEGA_CURRENCY_", 100),
		Payee:         strings.Repeat("<payee&>", 300),
		Reason:        strings.Repeat("<reason&> ", 500),
		ExpiresAt:     time.Now().Add(5 * time.Minute),
	}

	// 1. FormatAmountWithCurrency MUST ALWAYS preserve the actual numeric amount!
	formattedAmt := FormatAmountWithCurrency(adversarial.AmountDisplay, adversarial.Currency)
	if !strings.Contains(formattedAmt, "121.45") {
		t.Fatalf("RC-P2-05 REGRESSION: FormatAmountWithCurrency hid actual amount: %q", formattedAmt)
	}

	// 2. Telegram card and /pending pages MUST preserve "121.45" and stay strictly <= 4096 chars!
	tgCard := formatTicketCard(adversarial)
	if !strings.Contains(tgCard, "121.45") {
		t.Fatalf("RC-P2-05 REGRESSION: Telegram card hid amount 121.45")
	}
	if len([]rune(tgCard)) > 4096 || len(tgCard) > 4096 {
		t.Fatalf("RC-P2-05 REGRESSION: Telegram card exceeded 4096 chars (bytes=%d runes=%d)", len(tgCard), len([]rune(tgCard)))
	}
	for i, page := range paginatePendingTelegram([]Ticket{adversarial}) {
		if !strings.Contains(page, "121.45") {
			t.Fatalf("RC-P2-05 REGRESSION: Telegram /pending page %d hid amount 121.45", i)
		}
		if len([]rune(page)) > 4096 || len(page) > 4096 {
			t.Fatalf("RC-P2-05 REGRESSION: Telegram /pending page %d exceeded 4096 chars (bytes=%d)", i, len(page))
		}
	}

	// 3. Slack fallback text and Block Kit sections MUST preserve "121.45" and obey Slack limits!
	fallback := buildSlackFallbackText(adversarial)
	if !strings.Contains(fallback, "121.45") || len([]rune(fallback)) > maxSlackFallbackRunes {
		t.Fatalf("RC-P2-05 REGRESSION: Slack fallback invalid (len=%d): %q", len([]rune(fallback)), fallback)
	}
	foundAmtBlock := false
	for _, b := range buildSlackTicketBlocks(adversarial, "") {
		if fields, ok := b["fields"].([]map[string]any); ok {
			for _, f := range fields {
				txt, _ := f["text"].(string)
				if len([]rune(txt)) > maxSlackSectionRunes {
					t.Fatalf("RC-P2-05 REGRESSION: Slack section field exceeded 2000 runes (%d)", len([]rune(txt)))
				}
				if strings.Contains(txt, "121.45") {
					foundAmtBlock = true
				}
			}
		}
		if txtObj, ok := b["text"].(map[string]any); ok {
			txt, _ := txtObj["text"].(string)
			if len([]rune(txt)) > maxSlackSectionRunes {
				t.Fatalf("RC-P2-05 REGRESSION: Slack section text exceeded 2000 runes (%d)", len([]rune(txt)))
			}
		}
	}
	if !foundAmtBlock {
		t.Fatal("RC-P2-05 REGRESSION: Slack Block Kit card hid actual amount 121.45")
	}

	// 4. Web UI must use sequential single-in-flight setTimeout polling instead of overlapping setInterval (RC-P2-04).
	if strings.Contains(approvalUIHTML, "setInterval(loadPending") {
		t.Fatal("RC-P2-04 REGRESSION: Web UI still uses overlapping setInterval polling")
	}
	if !strings.Contains(approvalUIHTML, "lastAppliedSeq") || !strings.Contains(approvalUIHTML, "scheduleNextPoll") {
		t.Fatal("RC-P2-04 REGRESSION: Web UI missing single-in-flight sequential polling safeguards")
	}
}

func makeSignedSlackClickReq(t *testing.T, urlStr, secret, ticketID, intentHash, action string) *http.Request {
	t.Helper()
	payloadJSON, _ := json.Marshal(map[string]any{
		"type":    "block_actions",
		"user":    map[string]any{"id": "U_CFO", "username": "cfo"},
		"channel": map[string]any{"id": "C_OPS"},
		"actions": []map[string]any{{
			"action_id": "wirefuse_" + action,
			"value":     fmt.Sprintf("wf:%s:%s:%s", action, ticketID, intentShortTag(intentHash)),
		}},
	})
	formBody := url.Values{"payload": {string(payloadJSON)}}.Encode()
	tsStr := strconv.FormatInt(time.Now().Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("v0:" + tsStr + ":" + formBody))
	sig := "v0=" + hex.EncodeToString(mac.Sum(nil))

	req, _ := http.NewRequest(http.MethodPost, urlStr, strings.NewReader(formBody))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Slack-Request-Timestamp", tsStr)
	req.Header.Set("X-Slack-Signature", sig)
	return req
}

// TestSlackCloseDrainsAllAcceptedQueuedDecisionsAndBoundedShutdownReportsDrops
// reproduces Codex V-P1-01:
//  1. All 12 HTTP-200-acknowledged approvals (4 active + 8 queued) MUST complete
//     when Close() runs and audit finishes (0 lost decisions, 0 pending).
//  2. Bounded Shutdown(ctx) timing out MUST drain unstarted queued tasks,
//     increment FailedDecisions(), and return a non-nil timeout error.
func TestSlackCloseDrainsAllAcceptedQueuedDecisionsAndBoundedShutdownReportsDrops(t *testing.T) {
	t.Run("CloseDrainsAll12AcceptedDecisions", func(t *testing.T) {
		const secret = "slack_drain_12_sec"
		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"channel":"C_OPS","ts":"1.1"}`))
		}))
		defer apiSrv.Close()

		var inAudit atomic.Int32
		fourEntered := make(chan struct{})
		releaseAudit := make(chan struct{})
		var fourOnce sync.Once

		gate := NewGate(time.Minute, "async", nil)
		defer gate.Close()
		gate.SetAuditSink(func(ev string, _ Ticket) error {
			if ev == "APPROVAL_APPROVED" {
				if inAudit.Add(1) == slackDecisionWorkers {
					fourOnce.Do(func() { close(fourEntered) })
				}
				<-releaseAudit
			}
			return nil
		})

		bot, err := NewSlackBot(gate, SlackConfig{
			BotToken:          "xoxb-DRAIN12",
			SigningSecret:     secret,
			AllowedChannelIDs: []string{"C_OPS"},
			APIBaseURL:        apiSrv.URL,
			HTTPACKBudget:     30 * time.Millisecond,
			HTTPClient:        apiSrv.Client(),
		})
		if err != nil {
			t.Fatalf("NewSlackBot: %v", err)
		}
		cbSrv := httptest.NewServer(bot.InteractionHandler())
		defer cbSrv.Close()

		const total = 12
		tickets := make([]Ticket, total)
		for i := 0; i < total; i++ {
			out := gate.Authorize(context.Background(), Request{
				Service:    "bank",
				IntentHash: fmt.Sprintf("sha256:drn%061d", i),
			})
			tickets[i] = out.Ticket
		}

		for i := 0; i < total; i++ {
			req := makeSignedSlackClickReq(t, cbSrv.URL, secret, tickets[i].ID, tickets[i].IntentHash, "approve")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("click %d: %v", i, err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("click %d: expected HTTP 200, got %d", i, resp.StatusCode)
			}
		}
		<-fourEntered

		closeDone := make(chan struct{})
		go func() {
			bot.Close()
			close(closeDone)
		}()

		// Wait until Phase 1 stops accepting new admissions.
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			extra := gate.Authorize(context.Background(), Request{Service: "bank", IntentHash: "sha256:extra" + strings.Repeat("0", 59)})
			req := makeSignedSlackClickReq(t, cbSrv.URL, secret, extra.Ticket.ID, extra.Ticket.IntentHash, "approve")
			resp, _ := http.DefaultClient.Do(req)
			if resp != nil {
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusServiceUnavailable {
					break
				}
			}
			time.Sleep(5 * time.Millisecond)
		}

		// Now release audit -> Close() MUST drain ALL 12 admitted decisions!
		close(releaseAudit)
		select {
		case <-closeDone:
		case <-time.After(3 * time.Second):
			t.Fatal("V-P1-01 REGRESSION: bot.Close() timed out draining 12 accepted decisions")
		}

		approved := 0
		for _, tk := range tickets {
			got, ok := gate.Get(tk.ID)
			if !ok || got.Status != StatusApproved {
				t.Fatalf("V-P1-01 REGRESSION: accepted ticket %s lost on Close(); status=%s", tk.ID, got.Status)
			}
			approved++
		}
		if approved != total || len(bot.decisionCh) != 0 || bot.FailedDecisions() != bot.ClosedRejectedDecisions() {
			t.Fatalf("V-P1-01 REGRESSION: approved=%d/%d queued=%d failed=%d closedRejects=%d",
				approved, total, len(bot.decisionCh), bot.FailedDecisions(), bot.ClosedRejectedDecisions())
		}
	})

	t.Run("BoundedShutdownTimeoutReportsAndCountsDroppedQueuedTasks", func(t *testing.T) {
		const secret = "slack_drain_timeout_sec"
		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"channel":"C_OPS","ts":"1.1"}`))
		}))
		defer apiSrv.Close()

		var inAudit atomic.Int32
		fourEntered := make(chan struct{})
		releaseAudit := make(chan struct{})
		var fourOnce sync.Once

		gate := NewGate(time.Minute, "async", nil)
		defer gate.Close()
		gate.SetAuditSink(func(ev string, _ Ticket) error {
			if ev == "APPROVAL_APPROVED" {
				if inAudit.Add(1) == slackDecisionWorkers {
					fourOnce.Do(func() { close(fourEntered) })
				}
				<-releaseAudit
			}
			return nil
		})

		bot, err := NewSlackBot(gate, SlackConfig{
			BotToken:          "xoxb-DRAINTO",
			SigningSecret:     secret,
			AllowedChannelIDs: []string{"C_OPS"},
			APIBaseURL:        apiSrv.URL,
			HTTPACKBudget:     20 * time.Millisecond,
			HTTPClient:        apiSrv.Client(),
		})
		if err != nil {
			t.Fatalf("NewSlackBot: %v", err)
		}
		cbSrv := httptest.NewServer(bot.InteractionHandler())
		defer cbSrv.Close()

		for i := 0; i < 10; i++ {
			out := gate.Authorize(context.Background(), Request{
				Service:    "bank",
				IntentHash: fmt.Sprintf("sha256:dto%061d", i),
			})
			req := makeSignedSlackClickReq(t, cbSrv.URL, secret, out.Ticket.ID, out.Ticket.IntentHash, "approve")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("click %d: %v", i, err)
			}
			_ = resp.Body.Close()
		}
		<-fourEntered

		sCtx, sCancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer sCancel()
		serr := bot.Shutdown(sCtx)
		if serr == nil || !strings.Contains(serr.Error(), "dropped_queued=6") {
			close(releaseAudit)
			t.Fatalf("V-P1-01 REGRESSION: expected timeout error with dropped_queued=6, got %v", serr)
		}
		if got := bot.FailedDecisions(); got != 6 {
			close(releaseAudit)
			t.Fatalf("V-P1-01 REGRESSION: expected FailedDecisions=6, got %d", got)
		}
		close(releaseAudit)
		bot.Close()
	})
}

// TestSlackSocketModeWithholdsACKWhenDecisionQueueSaturated reproduces Codex V-P1-02:
// when decisionCh is saturated (4 active + 256 queued), Socket Mode MUST NOT ACK
// the 261st interactive envelope; once drained and retried, it MUST ACK and approve!
func TestSlackSocketModeWithholdsACKWhenDecisionQueueSaturated(t *testing.T) {
	const botToken = "xoxb-SM-SAT"
	const appToken = "xapp-SM-SAT"

	var inAudit atomic.Int32
	fourEntered := make(chan struct{})
	releaseAudit := make(chan struct{})
	var fourOnce sync.Once

	gate := NewGate(time.Minute, "async", nil)
	gate.maxPending = 512
	gate.maxActive = 512
	defer gate.Close()
	gate.SetAuditSink(func(ev string, _ Ticket) error {
		if ev == "APPROVAL_APPROVED" {
			if inAudit.Add(1) == slackDecisionWorkers {
				fourOnce.Do(func() { close(fourEntered) })
			}
			<-releaseAudit
		}
		return nil
	})

	const totalPre = slackDecisionWorkers + slackDecisionQueueSize // 260
	for i := 0; i < totalPre; i++ {
		_ = gate.Authorize(context.Background(), Request{
			Service:    "bank",
			IntentHash: fmt.Sprintf("sha256:sat%061d", i),
		})
	}
	targetOut := gate.Authorize(context.Background(), Request{
		Service:    "bank",
		IntentHash: "sha256:sat_target" + strings.Repeat("9", 54),
	})

	sendOverflowCh := make(chan string, 4)
	acksMu := sync.Mutex{}
	acks := make(map[string]int)
	wsConnected := make(chan struct{})

	var wsSrv *httptest.Server
	wsSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/apps.connections.open":
			w.Header().Set("Content-Type", "application/json")
			wsURL := "ws" + strings.TrimPrefix(wsSrv.URL, "http") + "/link"
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "url": wsURL})
		case "/link":
			hj := w.(http.Hijacker)
			conn, rw, err := hj.Hijack()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			accept := computeWSAccept(r.Header.Get("Sec-WebSocket-Key"))
			_, _ = fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
			_ = rw.Flush()
			close(wsConnected)

			// Reader goroutine records ACKs sent by SlackBot.
			readDone := make(chan struct{})
			go func() {
				defer close(readDone)
				for {
					op, data, err := readMaskedClientFrame(rw.Reader)
					if err != nil {
						return
					}
					if op == 0x1 {
						var ack struct {
							EnvelopeID string `json:"envelope_id"`
						}
						if json.Unmarshal(data, &ack) == nil && ack.EnvelopeID != "" {
							acksMu.Lock()
							acks[ack.EnvelopeID]++
							acksMu.Unlock()
						}
					}
				}
			}()

			for envID := range sendOverflowCh {
				envPayload, _ := json.Marshal(map[string]any{
					"envelope_id": envID,
					"type":        "interactive",
					"payload": map[string]any{
						"type":    "block_actions",
						"user":    map[string]any{"id": "U_CFO", "username": "cfo"},
						"channel": map[string]any{"id": "C_OPS"},
						"actions": []map[string]any{{
							"action_id": "wirefuse_approve",
							"value":     fmt.Sprintf("wf:approve:%s:%s", targetOut.Ticket.ID, intentShortTag(targetOut.Ticket.IntentHash)),
						}},
					},
				})
				_ = writeUnmaskedServerFrame(conn, 0x1, envPayload)
			}
			<-readDone
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"channel":"C_OPS","ts":"1.1"}`))
		}
	}))
	defer wsSrv.Close()

	bot, err := NewSlackBot(gate, SlackConfig{
		BotToken:          botToken,
		AppToken:          appToken,
		AllowedChannelIDs: []string{"C_OPS"},
		APIBaseURL:        wsSrv.URL,
		HTTPClient:        wsSrv.Client(),
	})
	if err != nil {
		t.Fatalf("NewSlackBot: %v", err)
	}

	// Fill the 4 workers FIRST and wait until all 4 are confirmed blocked in audit,
	// THEN fill all 256 buffer slots of decisionCh deterministically (260 total).
	pending := gate.ListPending()
	var fillers []Ticket
	for _, tk := range pending {
		if tk.ID != targetOut.Ticket.ID {
			fillers = append(fillers, tk)
		}
	}
	for i := 0; i < slackDecisionWorkers; i++ {
		if _, err := bot.enqueueDecision(slackDecisionTask{action: "approve", ticketID: fillers[i].ID, actor: "filler"}); err != nil {
			t.Fatalf("fill worker %d: %v", i, err)
		}
	}
	<-fourEntered
	for i := slackDecisionWorkers; i < len(fillers); i++ {
		if _, err := bot.enqueueDecision(slackDecisionTask{action: "approve", ticketID: fillers[i].ID, actor: "filler"}); err != nil {
			t.Fatalf("fill queue %d: %v", i, err)
		}
	}

	runCtx, runCancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- bot.Run(runCtx) }()
	<-wsConnected

	// Send 261st interactive envelope while queue is 100% full -> MUST NOT BE ACKED!
	sendOverflowCh <- "env_overflow_261"
	time.Sleep(100 * time.Millisecond)

	acksMu.Lock()
	ackWhileFull := acks["env_overflow_261"]
	acksMu.Unlock()
	if ackWhileFull != 0 {
		close(releaseAudit)
		close(sendOverflowCh)
		runCancel()
		<-runDone
		bot.Close()
		t.Fatalf("V-P1-02 REGRESSION: Socket Mode ACKed interactive envelope while decision queue was full (acks=%d)", ackWhileFull)
	}
	if tk, _ := gate.Get(targetOut.Ticket.ID); tk.Status != StatusPending {
		t.Fatalf("expected target ticket still pending while full, got %s", tk.Status)
	}

	// Release audit so queue drains, then Slack retries the unacknowledged envelope -> MUST ACK & Approve!
	close(releaseAudit)
	drainDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(drainDeadline) && len(bot.decisionCh) > 0 {
		time.Sleep(10 * time.Millisecond)
	}

	sendOverflowCh <- "env_retry_261"
	retryDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(retryDeadline) {
		acksMu.Lock()
		gotAck := acks["env_retry_261"]
		acksMu.Unlock()
		if tk, ok := gate.Get(targetOut.Ticket.ID); ok && tk.Status == StatusApproved && gotAck == 1 {
			close(sendOverflowCh)
			runCancel()
			<-runDone
			bot.Close()
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	close(sendOverflowCh)
	runCancel()
	<-runDone
	bot.Close()
	t.Fatal("V-P1-02 REGRESSION: retried Socket Mode envelope was not ACKed and approved after queue drained")
}

// TestSlackHTTPACKNotBlockedByOtherExpiredTicketAudit reproduces Codex V-P1-03:
// even if another expired ticket's APPROVAL_EXPIRED audit blocks for 900ms,
// Slack InteractionHandler MUST ACK within HTTPACKBudget (uses zero-I/O Gate.Peek)
// and still complete both audits cleanly in the background worker.
func TestSlackHTTPACKNotBlockedByOtherExpiredTicketAudit(t *testing.T) {
	const secret = "slack_exp_audit_sec"
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"channel":"C_OPS","ts":"1.1"}`))
	}))
	defer apiSrv.Close()

	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	gate := NewGate(time.Minute, "async", nil)
	gate.now = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	defer gate.Close()

	expiredTicket := gate.Authorize(context.Background(), Request{
		Service:    "bank",
		IntentHash: "sha256:exp_other" + strings.Repeat("1", 55),
	}).Ticket

	// Advance 2m so expiredTicket is expired, then create fresh activeTicket.
	nowMu.Lock()
	now = now.Add(2 * time.Minute)
	nowMu.Unlock()
	activeTicket := gate.Authorize(context.Background(), Request{
		Service:    "bank",
		IntentHash: "sha256:active_now" + strings.Repeat("2", 54),
	}).Ticket
	// Wait — Authorize above pruned expiredTicket before auditSink was installed!
	// Create a second ticket that will expire AFTER auditSink is installed!
	_ = expiredTicket
	toExpire := activeTicket
	nowMu.Lock()
	now = now.Add(30 * time.Second)
	nowMu.Unlock()
	targetTicket := gate.Authorize(context.Background(), Request{
		Service:    "bank",
		IntentHash: "sha256:target_now" + strings.Repeat("3", 54),
	}).Ticket

	// Advance 40s: toExpire is now expired (70s > 60s), targetTicket is still valid (40s < 60s).
	nowMu.Lock()
	now = now.Add(40 * time.Second)
	nowMu.Unlock()

	var expAuditHit atomic.Int32
	releaseExpAudit := make(chan struct{})
	gate.SetAuditSink(func(ev string, tk Ticket) error {
		if ev == "APPROVAL_EXPIRED" && tk.ID == toExpire.ID {
			expAuditHit.Add(1)
			<-releaseExpAudit
		}
		return nil
	})

	bot, err := NewSlackBot(gate, SlackConfig{
		BotToken:          "xoxb-EXP-ACK",
		SigningSecret:     secret,
		AllowedChannelIDs: []string{"C_OPS"},
		APIBaseURL:        apiSrv.URL,
		HTTPACKBudget:     120 * time.Millisecond,
		HTTPClient:        apiSrv.Client(),
	})
	if err != nil {
		t.Fatalf("NewSlackBot: %v", err)
	}
	cbSrv := httptest.NewServer(bot.InteractionHandler())
	defer cbSrv.Close()

	start := time.Now()
	req := makeSignedSlackClickReq(t, cbSrv.URL, secret, targetTicket.ID, targetTicket.IntentHash, "approve")
	resp, err := http.DefaultClient.Do(req)
	elapsed := time.Since(start)
	if err != nil {
		close(releaseExpAudit)
		bot.Close()
		t.Fatalf("click: %v", err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK || elapsed > 350*time.Millisecond {
		close(releaseExpAudit)
		bot.Close()
		t.Fatalf("V-P1-03 REGRESSION: Slack HTTP ACK blocked by other ticket's APPROVAL_EXPIRED audit: status=%d elapsed=%v", resp.StatusCode, elapsed)
	}

	// Target ticket MUST NOT be approved while background audit is still blocked!
	if tk, ok := gate.Peek(targetTicket.ID); !ok || tk.Status != StatusPending {
		close(releaseExpAudit)
		bot.Close()
		t.Fatalf("V-P1-03 REGRESSION: target ticket published early: status=%s", tk.Status)
	}

	close(releaseExpAudit)
	bot.Close()

	if expAuditHit.Load() != 1 {
		t.Fatalf("expected background worker to emit APPROVAL_EXPIRED for %s, got %d", toExpire.ID, expAuditHit.Load())
	}
	if tk, ok := gate.Peek(targetTicket.ID); !ok || tk.Status != StatusApproved {
		t.Fatalf("expected target ticket approved after audit released, got %s", tk.Status)
	}
}

// TestGateAuditSuccessRechecksCloseAndCallerCancel reproduces Codex V-P1-04:
//  1. Gate.Close() during APPROVAL_APPROVED audit -> audit succeeds -> MUST NOT
//     publish Approved or allow hold waiter to consume.
//  2. Hold caller ctx cancel during APPROVAL_APPROVED audit -> audit succeeds ->
//     MUST transition to StatusCancelled (NOT leave a consumable Approved grant).
func TestGateAuditSuccessRechecksCloseAndCallerCancel(t *testing.T) {
	t.Run("GateCloseDuringSucceedingApprovalAudit", func(t *testing.T) {
		g := NewGate(time.Minute, "hold", nil)
		auditEntered := make(chan struct{})
		releaseAudit := make(chan struct{})
		var evMu sync.Mutex
		var events []string
		g.SetAuditSink(func(ev string, _ Ticket) error {
			if ev == "APPROVAL_APPROVED" {
				close(auditEntered)
				<-releaseAudit
			}
			evMu.Lock()
			events = append(events, ev)
			evMu.Unlock()
			return nil
		})

		authDone := make(chan Outcome, 1)
		go func() {
			authDone <- g.Authorize(context.Background(), Request{
				RequestID:  "req_close_succ",
				Service:    "bank",
				IntentHash: "sha256:clss" + strings.Repeat("0", 60),
			})
		}()

		var tkID string
		for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
			if p := g.ListPending(); len(p) == 1 {
				tkID = p[0].ID
				break
			}
			time.Sleep(2 * time.Millisecond)
		}

		approveRes := make(chan error, 1)
		go func() {
			_, err := g.Approve(tkID, "ops")
			approveRes <- err
		}()
		<-auditEntered

		g.Close()
		close(releaseAudit)

		if err := <-approveRes; !errors.Is(err, ErrGateClosed) {
			t.Fatalf("V-P1-04 REGRESSION: expected ErrGateClosed from Approve after Close(), got %v", err)
		}
		out := <-authDone
		if out.Approved {
			t.Fatalf("V-P1-04 REGRESSION: hold waiter consumed approval after Gate.Close()! %+v", out)
		}
		evMu.Lock()
		joined := strings.Join(events, ",")
		evMu.Unlock()
		if !strings.Contains(joined, "APPROVAL_CANCELLED") {
			t.Fatalf("expected explanatory APPROVAL_CANCELLED audit, got %v", events)
		}
	})

	t.Run("CallerCancelDuringSucceedingApprovalAuditLeavesNoConsumableGrant", func(t *testing.T) {
		g := NewGate(time.Minute, "hold", nil)
		defer g.Close()
		auditEntered := make(chan struct{})
		releaseAudit := make(chan struct{})
		var evMu sync.Mutex
		var events []string
		g.SetAuditSink(func(ev string, _ Ticket) error {
			if ev == "APPROVAL_APPROVED" {
				close(auditEntered)
				<-releaseAudit
			}
			evMu.Lock()
			events = append(events, ev)
			evMu.Unlock()
			return nil
		})

		intent := "sha256:ccnl" + strings.Repeat("1", 60)
		ctx1, cancel1 := context.WithCancel(context.Background())
		auth1Done := make(chan Outcome, 1)
		go func() {
			auth1Done <- g.Authorize(ctx1, Request{RequestID: "req_1", Service: "bank", IntentHash: intent})
		}()

		var tkID string
		for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
			if p := g.ListPending(); len(p) == 1 {
				tkID = p[0].ID
				break
			}
			time.Sleep(2 * time.Millisecond)
		}

		approveRes := make(chan error, 1)
		go func() {
			_, err := g.Approve(tkID, "ops")
			approveRes <- err
		}()
		<-auditEntered

		// Caller cancels while audit is running!
		cancel1()
		out1 := <-auth1Done
		if out1.Approved || !errors.Is(out1.Err, context.Canceled) {
			t.Fatalf("expected caller 1 canceled, got %+v", out1)
		}

		// Audit finishes successfully -> MUST cancel ticket instead of leaving Approved grant!
		close(releaseAudit)
		if err := <-approveRes; !errors.Is(err, context.Canceled) {
			t.Fatalf("V-P1-04 REGRESSION: expected context.Canceled from Approve after caller cancel, got %v", err)
		}
		if tk, ok := g.Get(tkID); !ok || tk.Status != StatusCancelled {
			t.Fatalf("V-P1-04 REGRESSION: expected ticket StatusCancelled, got %s", tk.Status)
		}

		// Subsequent request with the SAME intent MUST NOT silently consume the cancelled ticket!
		ctx2, cancel2 := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer cancel2()
		out2 := g.Authorize(ctx2, Request{RequestID: "req_2", Service: "bank", IntentHash: intent})
		if out2.Approved {
			t.Fatalf("V-P1-04 REGRESSION: subsequent request consumed grant from cancelled hold request! %+v", out2)
		}
	})
}

// TestConcurrentCreationWaitersBindToFirstTicketOnImmediateDecision reproduces Codex V-P2-01:
// 12 concurrent callers sharing one IntentHash while APPROVAL_CREATED is gated MUST
// NEVER create a second ticket when the first ticket is immediately approved or denied during Notify.
func TestConcurrentCreationWaitersBindToFirstTicketOnImmediateDecision(t *testing.T) {
	for _, action := range []string{"approve", "deny"} {
		t.Run("Immediate_"+action, func(t *testing.T) {
			for round := 0; round < 10; round++ {
				intent := fmt.Sprintf("sha256:imm_%s_%054d", action[:3], round)
				var createdCount atomic.Int32
				createEntered := make(chan struct{})
				releaseCreate := make(chan struct{})
				var notifiedOnce sync.Once

				var gate *Gate
				gate = NewGate(time.Minute, "async", NotifierFunc(func(_ context.Context, tk Ticket) error {
					notifiedOnce.Do(func() {
						if action == "approve" {
							_, _ = gate.Approve(tk.ID, "instant")
						} else {
							_, _ = gate.Deny(tk.ID, "instant")
						}
					})
					return nil
				}))
				gate.SetAuditSink(func(ev string, _ Ticket) error {
					if ev == "APPROVAL_CREATED" {
						if createdCount.Add(1) == 1 {
							close(createEntered)
							<-releaseCreate
						}
					}
					return nil
				})

				const callers = 12
				outcomes := make([]Outcome, callers)
				var wg sync.WaitGroup
				wg.Add(callers)
				go func() {
					defer wg.Done()
					outcomes[0] = gate.Authorize(context.Background(), Request{RequestID: "r0", Service: "bank", IntentHash: intent})
				}()
				<-createEntered
				for i := 1; i < callers; i++ {
					i := i
					go func() {
						defer wg.Done()
						outcomes[i] = gate.Authorize(context.Background(), Request{RequestID: fmt.Sprintf("r%d", i), Service: "bank", IntentHash: intent})
					}()
				}
				time.Sleep(15 * time.Millisecond)
				close(releaseCreate)
				wg.Wait()
				gate.Close()

				if got := createdCount.Load(); got != 1 {
					t.Fatalf("V-P2-01 REGRESSION (%s round %d): expected strictly 1 ticket created, got %d", action, round, got)
				}
				byID, _ := gate.IndexSizes()
				if byID != 1 {
					t.Fatalf("V-P2-01 REGRESSION (%s round %d): expected byID=1, got %d", action, round, byID)
				}
				approved := 0
				for _, o := range outcomes {
					if o.Approved {
						approved++
					}
				}
				if action == "approve" && approved != 1 {
					t.Fatalf("V-P2-01 REGRESSION (approve round %d): expected strictly 1 Approved caller, got %d", round, approved)
				}
				if action == "deny" && approved != 0 {
					t.Fatalf("V-P2-01 REGRESSION (deny round %d): expected 0 Approved callers, got %d", round, approved)
				}
			}
		})
	}
}

// TestTelegramAsyncDeferredFlushDoesNotBlockPollingAndReportsOverflow reproduces Codex V-P2-03:
//  1. A slow 2nd deferred sendMessage MUST NOT block PollOnce from approving the 1st card before its TTL expires.
//  2. Overflowing the 256-entry pre-Ready deferred buffer MUST return an error and increment DroppedDeferredNotifications().
func TestTelegramAsyncDeferredFlushDoesNotBlockPollingAndReportsOverflow(t *testing.T) {
	t.Run("SlowSecondDeferredCardDoesNotBlockFirstCardClick", func(t *testing.T) {
		const botToken = "66666:ASYNC_FLUSH_TG"
		const chatID int64 = 7777

		blockDrain := make(chan struct{})
		drainEntered := make(chan struct{})
		var drainOnce sync.Once
		firstSent := make(chan struct{})
		var firstOnce sync.Once
		releaseSecondSend := make(chan struct{})

		var mu sync.Mutex
		var sendIdx int
		var pendingUpdates []tgUpdate

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			w.Header().Set("Content-Type", "application/json")

			switch {
			case strings.HasSuffix(r.URL.Path, "/getUpdates"):
				offset := int64(0)
				if v, ok := body["offset"].(float64); ok {
					offset = int64(v)
				}
				if offset == -1 {
					drainOnce.Do(func() { close(drainEntered) })
					<-blockDrain
					_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": []tgUpdate{{UpdateID: 10}}})
					return
				}
				mu.Lock()
				var matched []tgUpdate
				for _, u := range pendingUpdates {
					if u.UpdateID >= offset {
						matched = append(matched, u)
					}
				}
				pendingUpdates = nil
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": matched})

			case strings.HasSuffix(r.URL.Path, "/sendMessage"):
				mu.Lock()
				sendIdx++
				idx := sendIdx
				mu.Unlock()
				if idx == 1 {
					_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"message_id": 101}})
					firstOnce.Do(func() { close(firstSent) })
					return
				}
				// Second deferred card stalls 1.2s (longer than 800ms ticket TTL!).
				select {
				case <-releaseSecondSend:
				case <-time.After(1200 * time.Millisecond):
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"message_id": 102}})

			default:
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": true})
			}
		}))
		defer func() {
			close(releaseSecondSend)
			srv.Close()
		}()

		gate := NewGate(800*time.Millisecond, "async", nil)
		defer gate.Close()
		bot, err := NewTelegramBot(gate, TelegramConfig{
			Token:                  botToken,
			AllowedChatIDs:         []int64{chatID},
			BaseURL:                srv.URL,
			PollTimeout:            50 * time.Millisecond,
			DrainOldUpdatesOnStart: true,
			HTTPClient:             srv.Client(),
		})
		if err != nil {
			t.Fatalf("NewTelegramBot: %v", err)
		}
		defer bot.Close()
		gate.SetNotifier(bot)

		runCtx, runCancel := context.WithCancel(context.Background())
		runDone := make(chan error, 1)
		go func() { runDone <- bot.Run(runCtx) }()
		defer func() {
			runCancel()
			<-runDone
		}()

		<-drainEntered
		t1 := gate.Authorize(context.Background(), Request{Service: "bank", IntentHash: "sha256:df1" + strings.Repeat("1", 61)}).Ticket
		_ = gate.Authorize(context.Background(), Request{Service: "bank", IntentHash: "sha256:df2" + strings.Repeat("2", 61)}).Ticket

		close(blockDrain)
		<-firstSent

		// Immediately enqueue Approve click for t1 while t2's sendMessage is stalled for 1.2s!
		mu.Lock()
		pendingUpdates = append(pendingUpdates, tgUpdate{
			UpdateID: 11,
			CallbackQuery: &tgCallbackQuery{
				ID:      "cb_fast_1",
				From:    &tgUser{ID: 55, Username: "cfo"},
				Message: &tgMessage{MessageID: 101, Chat: tgChat{ID: chatID}},
				Data:    fmt.Sprintf("wf:approve:%s:%s", t1.ID, intentShortTag(t1.IntentHash)),
			},
		})
		mu.Unlock()

		// Must be approved well within 600ms (BEFORE t1's 800ms TTL and BEFORE t2's 1.2s stall finishes!).
		deadline := time.Now().Add(600 * time.Millisecond)
		for time.Now().Before(deadline) {
			if tk, ok := gate.Get(t1.ID); ok && tk.Status == StatusApproved {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		tk, _ := gate.Get(t1.ID)
		t.Fatalf("V-P2-03 REGRESSION: slow 2nd deferred send blocked polling for 1st card; t1 status=%s", tk.Status)
	})

	t.Run("DeferredQueueOverflowObservable", func(t *testing.T) {
		gate := NewGate(time.Minute, "async", nil)
		defer gate.Close()
		bot, err := NewTelegramBot(gate, TelegramConfig{
			Token:                  "66666:OVERFLOW_TG",
			AllowedChatIDs:         []int64{1001},
			DrainOldUpdatesOnStart: true,
		})
		if err != nil {
			t.Fatalf("NewTelegramBot: %v", err)
		}
		defer bot.Close()

		var overflowErr error
		for i := 0; i < maxDeferredTelegramNotify+1; i++ {
			err := bot.Notify(context.Background(), Ticket{ID: fmt.Sprintf("apr_ovf_%d", i)})
			if i == maxDeferredTelegramNotify {
				overflowErr = err
			}
		}
		if overflowErr == nil {
			t.Fatal("V-P2-03 REGRESSION: 257th pre-ready Notify did not report deferred queue overflow error")
		}
		if got := bot.DroppedDeferredNotifications(); got != 1 {
			t.Fatalf("V-P2-03 REGRESSION: expected DroppedDeferredNotifications=1, got %d", got)
		}
	})
}

// TestHoldZeroDelayCancelAndSingleCoreNeverLeavesConsumableGrant reproduces Codex S-P1-01:
// cancelling a hold caller's ctx and IMMEDIATELY releasing APPROVAL_APPROVED audit (with ZERO
// sleep and WITHOUT waiting for the waiter goroutine to be scheduled — both multi-core and
// GOMAXPROCS=1) MUST NEVER publish a consumable Approved grant for subsequent requests.
func TestHoldZeroDelayCancelAndSingleCoreNeverLeavesConsumableGrant(t *testing.T) {
	runRounds := func(t *testing.T, rounds int) {
		t.Helper()
		for i := 0; i < rounds; i++ {
			g := NewGate(time.Minute, "hold", nil)
			auditEntered := make(chan struct{})
			releaseAudit := make(chan struct{})
			var enteredOnce sync.Once
			g.SetAuditSink(func(ev string, _ Ticket) error {
				if ev == "APPROVAL_APPROVED" {
					enteredOnce.Do(func() { close(auditEntered) })
					<-releaseAudit
				}
				return nil
			})

			intent := fmt.Sprintf("sha256:zd%062d", i)
			ctx1, cancel1 := context.WithCancel(context.Background())
			auth1Done := make(chan Outcome, 1)
			go func() {
				auth1Done <- g.Authorize(ctx1, Request{RequestID: fmt.Sprintf("req1_%d", i), Service: "bank", IntentHash: intent})
			}()

			var tkID string
			for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
				if p := g.ListPending(); len(p) == 1 {
					tkID = p[0].ID
					break
				}
				time.Sleep(time.Millisecond)
			}
			if tkID == "" {
				g.Close()
				t.Fatalf("round %d: pending ticket not created", i)
			}

			approveDone := make(chan error, 1)
			go func() {
				_, err := g.Approve(tkID, "ops")
				approveDone <- err
			}()
			<-auditEntered

			// ZERO-DELAY INTERLEAVING: cancel ctx1 and IMMEDIATELY release audit on the very next statement!
			cancel1()
			close(releaseAudit)

			approveErr := <-approveDone
			out1 := <-auth1Done
			if out1.Approved {
				g.Close()
				t.Fatalf("S-P1-01 REGRESSION (round %d): cancelled caller 1 got Approved=true", i)
			}
			if !errors.Is(approveErr, context.Canceled) {
				g.Close()
				t.Fatalf("S-P1-01 REGRESSION (round %d): Approve succeeded after caller cancel (err=%v)", i, approveErr)
			}
			if tk, ok := g.Peek(tkID); !ok || tk.Status != StatusCancelled {
				g.Close()
				t.Fatalf("S-P1-01 REGRESSION (round %d): expected StatusCancelled, got %s", i, tk.Status)
			}

			// Subsequent identical-intent request MUST NOT consume the cancelled hold ticket!
			ctx2, cancel2 := context.WithTimeout(context.Background(), 20*time.Millisecond)
			out2 := g.Authorize(ctx2, Request{RequestID: fmt.Sprintf("req2_%d", i), Service: "bank", IntentHash: intent})
			cancel2()
			g.Close()
			if out2.Approved {
				t.Fatalf("S-P1-01 REGRESSION (round %d): subsequent request consumed orphan grant from cancelled hold request! %+v", i, out2)
			}
		}
	}

	t.Run("ZeroDelayCancelMultiCore50Rounds", func(t *testing.T) {
		runRounds(t, 50)
	})

	t.Run("ZeroDelayCancelSingleCoreGOMAXPROCS1", func(t *testing.T) {
		prev := runtime.GOMAXPROCS(1)
		defer runtime.GOMAXPROCS(prev)
		runRounds(t, 50)
	})

	t.Run("MultiWaiterSecondaryCancelPreservesPrimaryAndPrimaryCancelCancelsAll", func(t *testing.T) {
		// Case 1: Secondary waiter cancels while primary is still alive -> primary MUST still succeed!
		g1 := NewGate(time.Minute, "hold", nil)
		defer g1.Close()
		intent1 := "sha256:mw_sec" + strings.Repeat("1", 58)
		outPrimary := make(chan Outcome, 1)
		go func() {
			outPrimary <- g1.Authorize(context.Background(), Request{RequestID: "req_primary", Service: "bank", IntentHash: intent1})
		}()
		var tkID string
		for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
			if p := g1.ListPending(); len(p) == 1 {
				tkID = p[0].ID
				break
			}
			time.Sleep(2 * time.Millisecond)
		}
		secCtx, secCancel := context.WithCancel(context.Background())
		outSec := make(chan Outcome, 1)
		go func() {
			outSec <- g1.Authorize(secCtx, Request{RequestID: "req_sec", Service: "bank", IntentHash: intent1, ApprovalID: tkID})
		}()
		time.Sleep(15 * time.Millisecond)
		secCancel()
		secRes := <-outSec
		if secRes.Approved || !errors.Is(secRes.Err, context.Canceled) {
			t.Fatalf("expected secondary waiter canceled, got %+v", secRes)
		}
		if _, err := g1.Approve(tkID, "ops"); err != nil {
			t.Fatalf("Approve after secondary cancel failed: %v", err)
		}
		primRes := <-outPrimary
		if !primRes.Approved {
			t.Fatalf("expected primary waiter to succeed after secondary cancelled, got %+v", primRes)
		}

		// Case 2: Primary waiter cancels with ZERO delay while secondary is alive -> ticket cancelled and BOTH exit non-approved!
		g2 := NewGate(time.Minute, "hold", nil)
		defer g2.Close()
		auditEntered := make(chan struct{})
		releaseAudit := make(chan struct{})
		g2.SetAuditSink(func(ev string, _ Ticket) error {
			if ev == "APPROVAL_APPROVED" {
				close(auditEntered)
				<-releaseAudit
			}
			return nil
		})
		intent2 := "sha256:mw_pri" + strings.Repeat("2", 58)
		priCtx, priCancel := context.WithCancel(context.Background())
		outP2 := make(chan Outcome, 1)
		go func() {
			outP2 <- g2.Authorize(priCtx, Request{RequestID: "req_pri2", Service: "bank", IntentHash: intent2})
		}()
		var tkID2 string
		for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
			if p := g2.ListPending(); len(p) == 1 {
				tkID2 = p[0].ID
				break
			}
			time.Sleep(2 * time.Millisecond)
		}
		outS2 := make(chan Outcome, 1)
		go func() {
			outS2 <- g2.Authorize(context.Background(), Request{RequestID: "req_sec2", Service: "bank", IntentHash: intent2, ApprovalID: tkID2})
		}()
		time.Sleep(15 * time.Millisecond)
		appDone := make(chan error, 1)
		go func() {
			_, err := g2.Approve(tkID2, "ops")
			appDone <- err
		}()
		<-auditEntered
		priCancel()
		close(releaseAudit)
		if err := <-appDone; !errors.Is(err, context.Canceled) {
			t.Fatalf("expected primary zero-delay cancel to abort approval, got %v", err)
		}
		if p2 := <-outP2; p2.Approved {
			t.Fatalf("primary must not be approved: %+v", p2)
		}
		if s2 := <-outS2; s2.Approved {
			t.Fatalf("secondary must not be approved after primary cancelled: %+v", s2)
		}
	})
}

type blockingRoundTripper struct {
	blockCh chan struct{}
	entered chan struct{}
	once    sync.Once
}

func (b *blockingRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	if strings.HasSuffix(r.URL.Path, "/chat.update") {
		b.once.Do(func() { close(b.entered) })
		// Deliberately ignore r.Context() to test Shutdown(ctx) card-worker deadline!
		<-b.blockCh
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
		}, nil
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(strings.NewReader(`{"ok":true,"channel":"C_OPS","ts":"1.1"}`)),
	}, nil
}

// TestSlackShutdownHonorsDeadlineDuringSlowCardSyncAndUnrelatedExpiry reproduces Codex S-P2-01.
func TestSlackShutdownHonorsDeadlineDuringSlowCardSyncAndUnrelatedExpiry(t *testing.T) {
	t.Run("UnrelatedSlowExpiryAuditDoesNotStallCardSyncOrShutdown", func(t *testing.T) {
		now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
		var nowMu sync.Mutex
		gate := NewGate(time.Minute, "async", nil)
		gate.now = func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return now
		}
		defer gate.Close()

		toExpire := gate.Authorize(context.Background(), Request{Service: "bank", IntentHash: "sha256:s2_exp" + strings.Repeat("1", 58)}).Ticket
		nowMu.Lock()
		now = now.Add(30 * time.Second)
		nowMu.Unlock()
		active := gate.Authorize(context.Background(), Request{Service: "bank", IntentHash: "sha256:s2_act" + strings.Repeat("2", 58)}).Ticket

		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"channel":"C_OPS","ts":"1.1"}`))
		}))
		defer apiSrv.Close()

		bot, err := NewSlackBot(gate, SlackConfig{
			BotToken:          "xoxb-S2-EXP",
			SigningSecret:     "sec_s2",
			AllowedChannelIDs: []string{"C_OPS"},
			APIBaseURL:        apiSrv.URL,
			HTTPClient:        apiSrv.Client(),
		})
		if err != nil {
			t.Fatalf("NewSlackBot: %v", err)
		}
		if err := bot.Notify(context.Background(), active); err != nil {
			t.Fatalf("Notify: %v", err)
		}

		// Approve active FIRST, THEN advance clock so toExpire is expired and install 300ms expiry audit!
		if _, err := gate.Approve(active.ID, "ops"); err != nil {
			t.Fatalf("Approve: %v", err)
		}
		nowMu.Lock()
		now = now.Add(40 * time.Second)
		nowMu.Unlock()
		gate.SetAuditSink(func(ev string, tk Ticket) error {
			if ev == "APPROVAL_EXPIRED" && tk.ID == toExpire.ID {
				time.Sleep(300 * time.Millisecond)
			}
			return nil
		})

		sCtx, sCancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer sCancel()
		start := time.Now()
		err = bot.Shutdown(sCtx)
		elapsed := time.Since(start)
		if err != nil || elapsed > 100*time.Millisecond {
			t.Fatalf("S-P2-01 REGRESSION: Slack Shutdown stalled on unrelated expiration audit: err=%v elapsed=%v", err, elapsed)
		}
	})

	t.Run("BlockedCardWorkerReturnsDeadlineExceededWithinShutdownBudget", func(t *testing.T) {
		gate := NewGate(time.Minute, "async", nil)
		defer gate.Close()
		rt := &blockingRoundTripper{blockCh: make(chan struct{}), entered: make(chan struct{})}
		bot, err := NewSlackBot(gate, SlackConfig{
			BotToken:          "xoxb-S2-BLK",
			SigningSecret:     "sec_s2_blk",
			AllowedChannelIDs: []string{"C_OPS"},
			APIBaseURL:        "https://slack.invalid/api",
			HTTPClient:        &http.Client{Transport: rt},
		})
		if err != nil {
			t.Fatalf("NewSlackBot: %v", err)
		}
		out := gate.Authorize(context.Background(), Request{Service: "bank", IntentHash: "sha256:s2_blk" + strings.Repeat("3", 58)})
		if err := bot.Notify(context.Background(), out.Ticket); err != nil {
			t.Fatalf("Notify: %v", err)
		}
		if _, err := gate.Approve(out.Ticket.ID, "ops"); err != nil {
			t.Fatalf("Approve: %v", err)
		}
		<-rt.entered

		sCtx, sCancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer sCancel()
		start := time.Now()
		serr := bot.Shutdown(sCtx)
		elapsed := time.Since(start)
		close(rt.blockCh)
		bot.Close()

		if !errors.Is(serr, context.DeadlineExceeded) {
			t.Fatalf("S-P2-01 REGRESSION: expected DeadlineExceeded when card worker exceeds Shutdown budget, got %v", serr)
		}
		if elapsed > 120*time.Millisecond {
			t.Fatalf("S-P2-01 REGRESSION: Shutdown exceeded 40ms budget significantly (%v)", elapsed)
		}
	})
}

// TestSlackSocketModeClosingRejectionCountsFailureAndWithholdsACK reproduces Codex S-P3-01.
func TestSlackSocketModeClosingRejectionCountsFailureAndWithholdsACK(t *testing.T) {
	gate := NewGate(time.Minute, "async", nil)
	defer gate.Close()
	out := gate.Authorize(context.Background(), Request{
		Service:    "bank",
		IntentHash: "sha256:s3_cls" + strings.Repeat("4", 58),
	})

	wsConnected := make(chan struct{})
	sendEnv := make(chan struct{})
	var ackCount atomic.Int32
	var wsSrv *httptest.Server
	wsSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/apps.connections.open":
			w.Header().Set("Content-Type", "application/json")
			wsURL := "ws" + strings.TrimPrefix(wsSrv.URL, "http") + "/link"
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "url": wsURL})
		case "/link":
			hj := w.(http.Hijacker)
			conn, rw, err := hj.Hijack()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			accept := computeWSAccept(r.Header.Get("Sec-WebSocket-Key"))
			_, _ = fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
			_ = rw.Flush()
			close(wsConnected)

			go func() {
				for {
					op, _, err := readMaskedClientFrame(rw.Reader)
					if err != nil {
						return
					}
					if op == 0x1 {
						ackCount.Add(1)
					}
				}
			}()

			<-sendEnv
			envPayload, _ := json.Marshal(map[string]any{
				"envelope_id": "env_closing_1",
				"type":        "interactive",
				"payload": map[string]any{
					"type":    "block_actions",
					"user":    map[string]any{"id": "U_CFO", "username": "cfo"},
					"channel": map[string]any{"id": "C_OPS"},
					"actions": []map[string]any{{
						"action_id": "wirefuse_approve",
						"value":     fmt.Sprintf("wf:approve:%s:%s", out.Ticket.ID, intentShortTag(out.Ticket.IntentHash)),
					}},
				},
			})
			_ = writeUnmaskedServerFrame(conn, 0x1, envPayload)
			time.Sleep(100 * time.Millisecond)
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer wsSrv.Close()

	bot, err := NewSlackBot(gate, SlackConfig{
		BotToken:          "xoxb-S3",
		AppToken:          "xapp-S3",
		AllowedChannelIDs: []string{"C_OPS"},
		APIBaseURL:        wsSrv.URL,
		HTTPClient:        wsSrv.Client(),
	})
	if err != nil {
		t.Fatalf("NewSlackBot: %v", err)
	}

	// Simulate closing state (accepting=false) while keeping the WebSocket read active
	// via runSocketSession directly to test the exact S-P3-01 closing-reject branch.
	sessCtx, sessCancel := context.WithCancel(context.Background())
	defer sessCancel()
	sessDone := make(chan error, 1)
	go func() { sessDone <- bot.runSocketSession(sessCtx) }()
	<-wsConnected

	bot.mu.Lock()
	bot.accepting = false
	bot.mu.Unlock()
	close(sendEnv)

	select {
	case err := <-sessDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled on closing rejection, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("runSocketSession did not exit after closing rejection")
	}

	// Restore accepting=true briefly only for clean Shutdown close of channel, then Close().
	bot.mu.Lock()
	bot.accepting = true
	bot.mu.Unlock()
	bot.Close()

	if ackCount.Load() != 0 {
		t.Fatalf("S-P3-01 REGRESSION: expected 0 ACK on closing rejection, got %d", ackCount.Load())
	}
	if tk, _ := gate.Peek(out.Ticket.ID); tk.Status != StatusPending {
		t.Fatalf("S-P3-01 REGRESSION: ticket must remain pending on closing rejection, got %s", tk.Status)
	}
	if bot.FailedDecisions() < 1 || bot.ClosedRejectedDecisions() < 1 {
		t.Fatalf("S-P3-01 REGRESSION: closing rejection did not increment failure counters (failed=%d closedRejects=%d)",
			bot.FailedDecisions(), bot.ClosedRejectedDecisions())
	}
}

// TestPostPublishPrimaryCancelRevokesHoldForSecondaryExplicitIDAndAsyncNotify
// reproduces Codex's remaining S-P1-01 multi-waiter post-publish consumption race:
// once a hold ticket has transitioned to StatusApproved (published) and the primary
// requester's context is cancelled BEFORE consumption:
//  1. A live registered secondary waiter MUST NOT consume the grant (both GOMAXPROCS=1 & 4, with EnableAsyncNotify).
//  2. An external caller supplying explicit ApprovalID MUST NOT consume the grant.
//  3. Exactly ONE APPROVAL_CANCELLED audit event is emitted.
//  4. async-mode normal single-use retries continue to work cleanly.
func TestPostPublishPrimaryCancelRevokesHoldForSecondaryExplicitIDAndAsyncNotify(t *testing.T) {
	runPostPublishSecondary := func(t *testing.T, rounds int, procs int) {
		t.Helper()
		prev := runtime.GOMAXPROCS(procs)
		defer runtime.GOMAXPROCS(prev)

		for i := 0; i < rounds; i++ {
			g := NewGate(time.Minute, "hold", nil)
			g.EnableAsyncNotify(4, 256)

			var cancelAudits atomic.Int32
			g.SetAuditSink(func(ev string, _ Ticket) error {
				if ev == "APPROVAL_CANCELLED" {
					cancelAudits.Add(1)
				}
				return nil
			})

			intent := fmt.Sprintf("sha256:pp%d_%058d", procs, i)
			priCtx, priCancel := context.WithCancel(context.Background())

			// Mint hold ticket via Authorize with primary waiter.
			priDone := make(chan Outcome, 1)
			go func() {
				priDone <- g.Authorize(priCtx, Request{RequestID: fmt.Sprintf("pri_%d", i), Service: "bank", IntentHash: intent})
			}()

			var tkID string
			for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
				if p := g.ListPending(); len(p) == 1 {
					tkID = p[0].ID
					break
				}
				time.Sleep(time.Millisecond)
			}
			if tkID == "" {
				priCancel()
				g.Close()
				t.Fatalf("round %d: pending ticket not created", i)
			}

			// Register live secondary waiter on the same pending hold ticket.
			secDone := make(chan Outcome, 1)
			go func() {
				secDone <- g.Authorize(context.Background(), Request{
					RequestID:  fmt.Sprintf("sec_%d", i),
					Service:    "bank",
					IntentHash: intent,
					ApprovalID: tkID,
				})
			}()
			for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
				g.mu.Lock()
				n := 0
				if tk := g.byID[tkID]; tk != nil {
					n = len(tk.holdWaiters)
				}
				g.mu.Unlock()
				if n == 2 {
					break
				}
				time.Sleep(time.Millisecond)
			}

			// Publish StatusApproved under g.mu AND cancel primaryCtx BEFORE releasing g.mu
			// so StatusApproved is guaranteed published and unconsumed at the instant primaryCtx cancels,
			// then let the live secondary waiter race to consume!
			g.mu.Lock()
			tk := g.byID[tkID]
			if !g.transitionPendingLocked(tk, StatusApproved, "ops", g.now().UTC()) {
				g.mu.Unlock()
				priCancel()
				g.Close()
				t.Fatalf("round %d: failed to publish StatusApproved", i)
			}
			priCancel()
			g.mu.Unlock()

			outSec := <-secDone
			outPri := <-priDone
			g.Close()

			if outSec.Approved {
				t.Fatalf("S-P1-01 REGRESSION (procs=%d round=%d): secondary waiter consumed grant after primary cancelled! %+v", procs, i, outSec)
			}
			if outPri.Approved {
				t.Fatalf("S-P1-01 REGRESSION (procs=%d round=%d): cancelled primary consumed grant! %+v", procs, i, outPri)
			}
			if got := cancelAudits.Load(); got != 1 {
				t.Fatalf("S-P1-01 REGRESSION (procs=%d round=%d): expected strictly 1 APPROVAL_CANCELLED audit, got %d", procs, i, got)
			}
		}
	}

	t.Run("RegisteredSecondary_GOMAXPROCS1_AsyncNotify", func(t *testing.T) {
		runPostPublishSecondary(t, 50, 1)
	})
	t.Run("RegisteredSecondary_GOMAXPROCS4_AsyncNotify", func(t *testing.T) {
		runPostPublishSecondary(t, 50, 4)
	})

	t.Run("ExplicitApprovalIDCallerBlockedAfterPublishAndCancel", func(t *testing.T) {
		for i := 0; i < 50; i++ {
			g := NewGate(time.Minute, "hold", nil)
			var cancelAudits atomic.Int32
			g.SetAuditSink(func(ev string, _ Ticket) error {
				if ev == "APPROVAL_CANCELLED" {
					cancelAudits.Add(1)
				}
				return nil
			})

			intent := fmt.Sprintf("sha256:expid%059d", i)
			priCtx, priCancel := context.WithCancel(context.Background())
			priDone := make(chan Outcome, 1)
			go func() {
				priDone <- g.Authorize(priCtx, Request{RequestID: fmt.Sprintf("pri_e_%d", i), Service: "bank", IntentHash: intent})
			}()

			var tkID string
			for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
				if p := g.ListPending(); len(p) == 1 {
					tkID = p[0].ID
					break
				}
				time.Sleep(time.Millisecond)
			}

			// Publish StatusApproved, cancel primaryCtx while holding g.mu, then have an external
			// caller carrying explicit ApprovalID race to consume!
			g.mu.Lock()
			tk := g.byID[tkID]
			if !g.transitionPendingLocked(tk, StatusApproved, "ops", g.now().UTC()) {
				g.mu.Unlock()
				priCancel()
				g.Close()
				t.Fatalf("round %d: transition failed", i)
			}
			priCancel()
			g.mu.Unlock()

			extOut := g.Authorize(context.Background(), Request{
				RequestID:  fmt.Sprintf("ext_%d", i),
				Service:    "bank",
				IntentHash: intent,
				ApprovalID: tkID,
			})
			priOut := <-priDone
			g.Close()

			if extOut.Approved {
				t.Fatalf("S-P1-01 REGRESSION (round %d): external explicit-ApprovalID caller consumed cancelled hold grant!", i)
			}
			if priOut.Approved {
				t.Fatalf("S-P1-01 REGRESSION (round %d): cancelled primary consumed grant!", i)
			}
			if got := cancelAudits.Load(); got != 1 {
				t.Fatalf("S-P1-01 REGRESSION (round %d): expected strictly 1 APPROVAL_CANCELLED audit, got %d", i, got)
			}
		}
	})

	t.Run("UnregisteredExplicitApprovalIDCannotHijackLiveHoldGrant", func(t *testing.T) {
		g := NewGate(time.Minute, "hold", nil)
		defer g.Close()
		intent := "sha256:nohijack" + strings.Repeat("7", 56)

		// Pause primary waiter under g.mu right after StatusApproved so external caller tests consumeApprovedLocked first.
		priDone := make(chan Outcome, 1)
		go func() {
			priDone <- g.Authorize(context.Background(), Request{RequestID: "pri_live", Service: "bank", IntentHash: intent})
		}()
		var tkID string
		for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
			if p := g.ListPending(); len(p) == 1 {
				tkID = p[0].ID
				break
			}
			time.Sleep(time.Millisecond)
		}

		g.mu.Lock()
		tk := g.byID[tkID]
		tk.Status = StatusApproved
		// Direct check: unregistered waiterID=0 MUST NOT consume a live hold grant!
		err, _, _ := g.consumeApprovedLocked(tk, "ext_hijacker", 0, g.now().UTC())
		if !errors.Is(err, ErrGrantExpired) {
			g.mu.Unlock()
			t.Fatalf("expected ErrGrantExpired for unregistered external hold consumer, got %v", err)
		}
		if tk.Status != StatusApproved {
			g.mu.Unlock()
			t.Fatalf("live hold ticket must remain StatusApproved for its primary waiter, got %s", tk.Status)
		}
		close(tk.done)
		g.mu.Unlock()

		priOut := <-priDone
		if !priOut.Approved || priOut.Ticket.ConsumedByRequestID != "pri_live" {
			t.Fatalf("expected live primary waiter to consume its own hold grant, got %+v", priOut)
		}
	})

	t.Run("AsyncModeSingleUseRetryRemainsIntact", func(t *testing.T) {
		for i := 0; i < 20; i++ {
			g := NewGate(time.Minute, "async", nil)
			intent := fmt.Sprintf("sha256:asyncok%057d", i)
			o1 := g.Authorize(context.Background(), Request{RequestID: "a1", Service: "bank", IntentHash: intent})
			if !o1.Pending {
				t.Fatalf("round %d: expected pending", i)
			}
			if _, err := g.Approve(o1.Ticket.ID, "ops"); err != nil {
				t.Fatalf("round %d: Approve: %v", i, err)
			}
			req2 := Request{RequestID: "a2", Service: "bank", IntentHash: intent}
			if i%2 == 0 {
				req2.ApprovalID = o1.Ticket.ID
			}
			o2 := g.Authorize(context.Background(), req2)
			if !o2.Approved {
				t.Fatalf("round %d: expected async retry Approved, got %+v", i, o2)
			}
			o3 := g.Authorize(context.Background(), Request{RequestID: "a3", Service: "bank", IntentHash: intent, ApprovalID: o1.Ticket.ID})
			if o3.Approved || !errors.Is(o3.Err, ErrGrantConsumed) {
				t.Fatalf("round %d: expected ErrGrantConsumed on replay, got %+v", i, o3)
			}
			g.Close()
		}
	})
}

func TestV020P102HotReloadDoesNotDriftExistingTicketModeOrTTL(t *testing.T) {
	t.Run("HoldToAsyncDuringCreateAuditAndRejoin", func(t *testing.T) {
		g := NewGate(2*time.Minute, "hold", nil)
		defer g.Close()

		auditEntered := make(chan struct{})
		releaseAudit := make(chan struct{})
		var enteredOnce sync.Once
		g.SetAuditSink(func(ev string, _ Ticket) error {
			if ev == "APPROVAL_CREATED" {
				enteredOnce.Do(func() {
					close(auditEntered)
					<-releaseAudit
				})
			}
			return nil
		})

		intent := "sha256:hold2async000000000000000000000000000000000000000000000000000001"
		priDone := make(chan Outcome, 1)
		go func() {
			priDone <- g.Authorize(context.Background(), Request{RequestID: "req_pri", Service: "bank", IntentHash: intent})
		}()

		<-auditEntered
		// Hot-reload Gate defaults from hold/2m -> async/5m while ticket is mid-creation!
		g.UpdateDefaults(5*time.Minute, "async")
		close(releaseAudit)

		// Wait until ticket is published.
		var tk Ticket
		for dl := time.Now().Add(2 * time.Second); time.Now().Before(dl); {
			if p := g.ListPending(); len(p) == 1 {
				tk = p[0]
				break
			}
			time.Sleep(time.Millisecond)
		}
		if tk.ID == "" {
			t.Fatal("ticket was not published")
		}
		if ttl := tk.ExpiresAt.Sub(tk.CreatedAt); ttl != 2*time.Minute {
			t.Fatalf("existing ticket TTL drifted: got %v, want 2m", ttl)
		}

		// Primary MUST still be waiting in hold mode (not returned Pending).
		select {
		case out := <-priDone:
			t.Fatalf("V020-P1-02 REGRESSION: hold ticket creator returned early after reload to async: %+v", out)
		case <-time.After(30 * time.Millisecond):
		}

		// Secondary caller joining the same pending hold ticket MUST also obey t.mode ("hold"), not g.mode ("async")!
		secCtx, secCancel := context.WithCancel(context.Background())
		secDone := make(chan Outcome, 1)
		go func() {
			secDone <- g.Authorize(secCtx, Request{RequestID: "req_sec", Service: "bank", IntentHash: intent, ApprovalID: tk.ID})
		}()
		select {
		case out := <-secDone:
			secCancel()
			t.Fatalf("V020-P1-02 REGRESSION: rejoiner on hold ticket got async Pending after reload: %+v", out)
		case <-time.After(30 * time.Millisecond):
		}
		secCancel()
		<-secDone

		// Approve -> primary completes and consumes its hold grant cleanly!
		if _, err := g.Approve(tk.ID, "ops"); err != nil {
			t.Fatalf("Approve: %v", err)
		}
		outPri := <-priDone
		if !outPri.Approved {
			t.Fatalf("expected primary hold caller to receive Approved, got %+v", outPri)
		}

		// Brand-new intent MUST use reloaded async/5m defaults!
		outNew := g.Authorize(context.Background(), Request{RequestID: "req_new", Service: "bank", IntentHash: "sha256:newintent000000000000000000000000000000000000000000000000000002"})
		if !outNew.Pending {
			t.Fatalf("expected new ticket to use reloaded async mode, got %+v", outNew)
		}
		if ttl := outNew.Ticket.ExpiresAt.Sub(outNew.Ticket.CreatedAt); ttl != 5*time.Minute {
			t.Fatalf("expected new ticket TTL=5m, got %v", ttl)
		}
	})

	t.Run("AsyncToHoldDuringCreateAuditAndRejoin", func(t *testing.T) {
		g := NewGate(2*time.Minute, "async", nil)
		defer g.Close()

		auditEntered := make(chan struct{})
		releaseAudit := make(chan struct{})
		var enteredOnce sync.Once
		g.SetAuditSink(func(ev string, _ Ticket) error {
			if ev == "APPROVAL_CREATED" {
				enteredOnce.Do(func() {
					close(auditEntered)
					<-releaseAudit
				})
			}
			return nil
		})

		intent := "sha256:async2hold000000000000000000000000000000000000000000000000000003"
		priDone := make(chan Outcome, 1)
		go func() {
			priDone <- g.Authorize(context.Background(), Request{RequestID: "req_a1", Service: "bank", IntentHash: intent})
		}()

		<-auditEntered
		// Hot-reload Gate defaults from async/2m -> hold/5m during creation audit!
		g.UpdateDefaults(5*time.Minute, "hold")
		close(releaseAudit)

		// Creator MUST still return async Pending promptly (NOT block in hold mode!).
		var outPri Outcome
		select {
		case outPri = <-priDone:
		case <-time.After(2 * time.Second):
			t.Fatal("V020-P1-02 REGRESSION: async ticket creator blocked in hold mode after reload!")
		}
		if !outPri.Pending {
			t.Fatalf("expected Pending=true for async ticket, got %+v", outPri)
		}

		// Re-joining the same pending async ticket MUST also return Pending promptly!
		rejoinDone := make(chan Outcome, 1)
		go func() {
			rejoinDone <- g.Authorize(context.Background(), Request{RequestID: "req_a2", Service: "bank", IntentHash: intent, ApprovalID: outPri.Ticket.ID})
		}()
		select {
		case outRejoin := <-rejoinDone:
			if !outRejoin.Pending {
				t.Fatalf("expected rejoin on async ticket to return Pending, got %+v", outRejoin)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("V020-P1-02 REGRESSION: rejoin on existing async ticket blocked in hold mode after reload!")
		}
	})
}

func TestV020P204GateStatsExcludesExpiredTicketsWithoutSideEffects(t *testing.T) {
	base := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	cur := base
	g := NewGate(2*time.Minute, "async", nil)
	g.now = func() time.Time { return cur }
	defer g.Close()

	var auditCount atomic.Int32
	g.SetAuditSink(func(_ string, _ Ticket) error {
		auditCount.Add(1)
		return nil
	})

	o1 := g.Authorize(context.Background(), Request{RequestID: "r1", Service: "bank", IntentHash: "sha256:stats00000000000000000000000000000000000000000000000000000000001"})
	o2 := g.Authorize(context.Background(), Request{RequestID: "r2", Service: "bank", IntentHash: "sha256:stats00000000000000000000000000000000000000000000000000000000002"})
	if !o1.Pending || !o2.Pending {
		t.Fatalf("expected pending tickets: %+v %+v", o1, o2)
	}
	if _, err := g.Approve(o2.Ticket.ID, "ops"); err != nil {
		t.Fatalf("Approve: %v", err)
	}

	p, a, _ := g.Stats()
	if p != 1 || a != 2 {
		t.Fatalf("before expiry Stats() = (%d, %d), want (1, 2)", p, a)
	}

	// Advance past TTL and call Stats() WITHOUT calling ListPending().
	auditsBefore := auditCount.Load()
	cur = base.Add(3 * time.Minute)
	p2, a2, _ := g.Stats()
	if p2 != 0 || a2 != 0 {
		t.Fatalf("V020-P2-04 REGRESSION: expired tickets still counted in Stats() = (%d, %d), want (0, 0)", p2, a2)
	}
	if got := auditCount.Load(); got != auditsBefore {
		t.Fatalf("Stats() must be pure read-only with zero audit side effects: before=%d after=%d", auditsBefore, got)
	}
}
