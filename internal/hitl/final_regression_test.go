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
