package hitl

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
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
	"testing"
	"time"
)

type mockSlackServer struct {
	t        *testing.T
	botToken string
	appToken string
	server   *httptest.Server
	wsURL    string

	mu            sync.Mutex
	postedMsgs    []map[string]any
	updatedMsgs   []map[string]any
	receivedACKs  []string
	pongReceived  bool
	nextTS        int
	failNextAPI   bool
	wsOutbound    chan wsServerMsg
	wsConnectedCh chan struct{}
}

type wsServerMsg struct {
	opcode  byte
	payload []byte
}

func newMockSlackServer(t *testing.T, botToken, appToken string) *mockSlackServer {
	t.Helper()
	m := &mockSlackServer{
		t:             t,
		botToken:      botToken,
		appToken:      appToken,
		wsOutbound:    make(chan wsServerMsg, 16),
		wsConnectedCh: make(chan struct{}, 4),
	}
	m.server = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.server.Close)
	m.wsURL = "ws" + strings.TrimPrefix(m.server.URL, "http") + "/ws"
	return m
}

func (m *mockSlackServer) handle(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/ws" {
		m.handleWS(w, r)
		return
	}

	raw, _ := io.ReadAll(r.Body)
	var req map[string]any
	_ = json.Unmarshal(raw, &req)
	auth := r.Header.Get("Authorization")

	m.mu.Lock()
	if m.failNextAPI {
		m.failNextAPI = false
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":false,"error":"simulated failure leaking ` + m.botToken + ` and ` + m.appToken + `"}`))
		return
	}
	m.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/apps.connections.open":
		if auth != "Bearer "+m.appToken {
			_, _ = w.Write([]byte(`{"ok":false,"error":"invalid_auth"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "url": m.wsURL})

	case "/chat.postMessage":
		if auth != "Bearer "+m.botToken {
			_, _ = w.Write([]byte(`{"ok":false,"error":"invalid_auth"}`))
			return
		}
		m.mu.Lock()
		m.nextTS++
		ts := fmt.Sprintf("1700000000.%06d", m.nextTS)
		m.postedMsgs = append(m.postedMsgs, req)
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "channel": req["channel"], "ts": ts})

	case "/chat.update":
		if auth != "Bearer "+m.botToken {
			_, _ = w.Write([]byte(`{"ok":false,"error":"invalid_auth"}`))
			return
		}
		m.mu.Lock()
		m.updatedMsgs = append(m.updatedMsgs, req)
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "channel": req["channel"], "ts": req["ts"]})

	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"ok":false,"error":"unknown_method"}`))
	}
}

func (m *mockSlackServer) handleWS(w http.ResponseWriter, r *http.Request) {
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		http.Error(w, "bad websocket upgrade", http.StatusBadRequest)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "no hijack", http.StatusInternalServerError)
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()

	accept := computeWSAccept(key)
	_, _ = fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
	_ = rw.Flush()

	select {
	case m.wsConnectedCh <- struct{}{}:
	default:
	}

	// Reader goroutine: reads masked client frames (Pong & envelope ACKs).
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		br := bufio.NewReader(conn)
		for {
			op, data, err := readMaskedClientFrame(br)
			if err != nil {
				return
			}
			switch op {
			case 0xA: // Pong
				m.mu.Lock()
				m.pongReceived = true
				m.mu.Unlock()
			case 0x1: // Text ACK
				var ack struct {
					EnvelopeID string `json:"envelope_id"`
				}
				if json.Unmarshal(data, &ack) == nil && ack.EnvelopeID != "" {
					m.mu.Lock()
					m.receivedACKs = append(m.receivedACKs, ack.EnvelopeID)
					m.mu.Unlock()
				}
			case 0x8: // Close
				return
			}
		}
	}()

	for {
		select {
		case <-readDone:
			return
		case msg, ok := <-m.wsOutbound:
			if !ok {
				return
			}
			if err := writeUnmaskedServerFrame(conn, msg.opcode, msg.payload); err != nil {
				return
			}
		}
	}
}

func writeUnmaskedServerFrame(conn net.Conn, opcode byte, payload []byte) error {
	hdr := []byte{0x80 | (opcode & 0x0F)}
	n := len(payload)
	switch {
	case n < 126:
		hdr = append(hdr, byte(n))
	case n <= 65535:
		hdr = append(hdr, 126, byte(n>>8), byte(n))
	default:
		hdr = append(hdr, 127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		hdr = append(hdr, ext[:]...)
	}
	if _, err := conn.Write(hdr); err != nil {
		return err
	}
	if n > 0 {
		_, err := conn.Write(payload)
		return err
	}
	return nil
}

func readMaskedClientFrame(br *bufio.Reader) (byte, []byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return 0, nil, err
	}
	op := hdr[0] & 0x0F
	masked := hdr[1]&0x80 != 0
	if !masked {
		return 0, nil, errors.New("RFC 6455 violation: client frame must be masked")
	}
	n := uint64(hdr[1] & 0x7F)
	switch n {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return 0, nil, err
		}
		n = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return 0, nil, err
		}
		n = binary.BigEndian.Uint64(ext[:])
	}
	var mask [4]byte
	if _, err := io.ReadFull(br, mask[:]); err != nil {
		return 0, nil, err
	}
	payload := make([]byte, n)
	if n > 0 {
		if _, err := io.ReadFull(br, payload); err != nil {
			return 0, nil, err
		}
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return op, payload, nil
}

func TestNewSlackBotFailClosedValidation(t *testing.T) {
	g := NewGate(time.Minute, "hold", nil)
	if _, err := NewSlackBot(nil, SlackConfig{BotToken: "xoxb-1", AppToken: "xapp-1", AllowedChannelIDs: []string{"C1"}}); err == nil {
		t.Fatal("expected error for nil gate")
	}
	if _, err := NewSlackBot(g, SlackConfig{AppToken: "xapp-1", AllowedChannelIDs: []string{"C1"}}); err == nil {
		t.Fatal("expected error for missing bot token")
	}
	if _, err := NewSlackBot(g, SlackConfig{BotToken: "xoxb-1", AllowedChannelIDs: []string{"C1"}}); err == nil {
		t.Fatal("expected error when neither app_token nor signing_secret is configured")
	}
	if _, err := NewSlackBot(g, SlackConfig{BotToken: "xoxb-1", AppToken: "xapp-1"}); err == nil {
		t.Fatal("expected fail-closed error when AllowedChannelIDs is empty")
	}
}

func TestSlackSocketModeEndToEndWithRFC6455HandshakeAndAuthGuards(t *testing.T) {
	const botToken = "xoxb-TEST-BOT-SECRET"
	const appToken = "xapp-TEST-APP-SECRET"
	mockSlack := newMockSlackServer(t, botToken, appToken)
	gate := NewGate(5*time.Second, "hold", nil)

	bot, err := NewSlackBot(gate, SlackConfig{
		BotToken:          botToken,
		AppToken:          appToken,
		AllowedChannelIDs: []string{"C_FINANCE", "C_AUDIT"},
		AllowedUserIDs:    []string{"U_ALICE"},
		APIBaseURL:        mockSlack.server.URL,
		HTTPClient:        mockSlack.server.Client(),
	})
	if err != nil {
		t.Fatalf("NewSlackBot: %v", err)
	}
	gate.SetNotifier(bot)

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() {
		runDone <- bot.Run(ctx)
	}()

	select {
	case <-mockSlack.wsConnectedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("Slack Socket Mode failed to establish WebSocket connection")
	}

	// Send WebSocket Ping -> verify client answers with masked Pong.
	mockSlack.wsOutbound <- wsServerMsg{opcode: 0x9, payload: []byte("ping-1")}

	// Launch hold-mode Authorize.
	amt := int64(25000)
	outcomeCh := make(chan Outcome, 1)
	go func() {
		outcomeCh <- gate.Authorize(ctx, Request{
			Service:       "bank-h2h-transfer",
			Method:        "POST",
			Host:          "api.bank.example.com:443",
			Path:          "/v1/transfer",
			IntentHash:    "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
			AmountMinor:   &amt,
			AmountDisplay: "250.00",
			Payee:         "vendor_new",
			Currency:      "USD",
			Reason:        "amount 250.00 exceeds auto-allow threshold",
		})
	}()

	// Wait until Notify posts cards to both authorized Slack channels.
	var ticketID, approveVal string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mockSlack.mu.Lock()
		n := len(mockSlack.postedMsgs)
		if n == 2 {
			blocks := mockSlack.postedMsgs[0]["blocks"].([]any)
			actions := blocks[len(blocks)-1].(map[string]any)
			elems := actions["elements"].([]any)
			approveVal = elems[0].(map[string]any)["value"].(string)
			parts := strings.Split(approveVal, ":")
			ticketID = parts[2]
		}
		mockSlack.mu.Unlock()
		if ticketID != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if ticketID == "" {
		t.Fatal("expected Slack Block Kit cards to be posted to 2 channels")
	}

	sendAction := func(envID, chID, uID, val string) {
		env, _ := json.Marshal(map[string]any{
			"envelope_id": envID,
			"type":        "interactive",
			"payload": map[string]any{
				"type":    "block_actions",
				"user":    map[string]any{"id": uID, "username": "user_" + uID},
				"channel": map[string]any{"id": chID},
				"actions": []map[string]any{{"action_id": "wirefuse_approve", "value": val}},
			},
		})
		mockSlack.wsOutbound <- wsServerMsg{opcode: 0x1, payload: env}
	}

	// 1. Unauthorized user in allowed channel -> MUST be rejected!
	sendAction("env_1", "C_FINANCE", "U_ATTACKER", approveVal)
	// 2. Authorized user in unauthorized channel -> MUST be rejected!
	sendAction("env_2", "C_RANDOM", "U_ALICE", approveVal)
	// 3. Tampered intent tag -> MUST be rejected!
	parts := strings.Split(approveVal, ":")
	sendAction("env_3", "C_FINANCE", "U_ALICE", strings.Join([]string{parts[0], parts[1], parts[2], "000000000000"}, ":"))

	select {
	case out := <-outcomeCh:
		t.Fatalf("unauthorized/tampered Slack clicks unexpectedly approved gate: %+v", out)
	case <-time.After(60 * time.Millisecond):
	}

	// 4. Legitimate authorized click by U_ALICE in C_FINANCE -> approves & wakes gate!
	sendAction("env_4", "C_FINANCE", "U_ALICE", approveVal)

	select {
	case out := <-outcomeCh:
		if !out.Approved || out.Err != nil {
			t.Fatalf("expected Approved outcome, got %+v", out)
		}
		if !strings.Contains(out.Ticket.DecisionNote, "slack:@user_U_ALICE") {
			t.Fatalf("expected Slack actor in DecisionNote, got %q", out.Ticket.DecisionNote)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Slack Socket Mode approval")
	}

	// Verify ACKs, Pong, and chat.update across BOTH channels.
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mockSlack.mu.Lock()
		updated := len(mockSlack.updatedMsgs)
		acks := len(mockSlack.receivedACKs)
		pong := mockSlack.pongReceived
		mockSlack.mu.Unlock()
		if updated == 2 && acks >= 4 && pong {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	mockSlack.mu.Lock()
	updatedCount := len(mockSlack.updatedMsgs)
	ackCount := len(mockSlack.receivedACKs)
	pongOK := mockSlack.pongReceived
	mockSlack.mu.Unlock()
	if updatedCount != 2 || ackCount < 4 || !pongOK {
		t.Fatalf("expected 2 chat.update, >=4 ACKs, and Pong; got updates=%d acks=%d pong=%v", updatedCount, ackCount, pongOK)
	}

	cancel()
	select {
	case err := <-runDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled on SlackBot.Run shutdown, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SlackBot.Run did not exit promptly on cancel")
	}
}

func TestSlackInteractivitySignatureReplayAndDeny(t *testing.T) {
	const botToken = "xoxb-CB-TOKEN"
	const signingSecret = "slack_signing_secret_xyz"
	mockSlack := newMockSlackServer(t, botToken, "")

	now := time.Date(2026, 12, 28, 17, 0, 0, 0, time.UTC)
	gate := NewGate(5*time.Minute, "async", nil)
	bot, err := NewSlackBot(gate, SlackConfig{
		BotToken:          botToken,
		SigningSecret:     signingSecret,
		AllowedChannelIDs: []string{"C_OPS"},
		APIBaseURL:        mockSlack.server.URL,
		HTTPClient:        mockSlack.server.Client(),
	})
	if err != nil {
		t.Fatalf("NewSlackBot: %v", err)
	}
	bot.now = func() time.Time { return now }
	gate.SetNotifier(bot)

	out := gate.Authorize(context.Background(), Request{
		Service:    "stripe-refunds",
		Method:     "POST",
		Host:       "api.stripe.com:443",
		Path:       "/v1/refunds",
		IntentHash: "sha256:11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff",
	})
	if !out.Pending {
		t.Fatalf("expected pending ticket, got %+v", out)
	}

	cbSrv := httptest.NewServer(bot.InteractionHandler())
	defer cbSrv.Close()

	payloadJSON, _ := json.Marshal(map[string]any{
		"type":    "block_actions",
		"user":    map[string]any{"id": "U_CFO", "username": "cfo"},
		"channel": map[string]any{"id": "C_OPS"},
		"actions": []map[string]any{{
			"action_id": "wirefuse_deny",
			"value":     "wf:deny:" + out.Ticket.ID + ":" + intentShortTag(out.Ticket.IntentHash),
		}},
	})
	formBody := url.Values{"payload": {string(payloadJSON)}}.Encode()

	sign := func(ts int64, body, secret string) string {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte("v0:" + strconv.FormatInt(ts, 10) + ":" + body))
		return "v0=" + hex.EncodeToString(mac.Sum(nil))
	}

	postCB := func(ts int64, sig string) int {
		req, _ := http.NewRequest(http.MethodPost, cbSrv.URL, strings.NewReader(formBody))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if ts != 0 {
			req.Header.Set("X-Slack-Request-Timestamp", strconv.FormatInt(ts, 10))
		}
		if sig != "" {
			req.Header.Set("X-Slack-Signature", sig)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("postCB: %v", err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	// 1. Missing signature -> 401
	if st := postCB(now.Unix(), ""); st != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing sig, got %d", st)
	}
	// 2. Wrong secret -> 401
	if st := postCB(now.Unix(), sign(now.Unix(), formBody, "wrong_secret")); st != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong sig, got %d", st)
	}
	// 3. Stale timestamp (> 5m old replay) -> 401
	oldTS := now.Add(-6 * time.Minute).Unix()
	if st := postCB(oldTS, sign(oldTS, formBody, signingSecret)); st != http.StatusUnauthorized {
		t.Fatalf("expected 401 for replayed stale timestamp, got %d", st)
	}
	// 4. Valid signed request -> 200 and ticket denied!
	if st := postCB(now.Unix(), sign(now.Unix(), formBody, signingSecret)); st != http.StatusOK {
		t.Fatalf("expected 200 for valid signed Slack callback, got %d", st)
	}
	got, ok := gate.Get(out.Ticket.ID)
	if !ok || got.Status != StatusDenied {
		t.Fatalf("expected ticket %s denied via Slack callback, got ok=%v status=%s", out.Ticket.ID, ok, got.Status)
	}
}

func TestSlackRedactsTokensInErrorsAndApprovalUISecurityHeaders(t *testing.T) {
	const botToken = "xoxb-SUPER-SECRET-BOT"
	const appToken = "xapp-SUPER-SECRET-APP"
	mockSlack := newMockSlackServer(t, botToken, appToken)
	mockSlack.failNextAPI = true

	gate := NewGate(time.Minute, "async", nil)
	gate.SetAdminToken("admin_tok_123")
	bot, err := NewSlackBot(gate, SlackConfig{
		BotToken:          botToken,
		AppToken:          appToken,
		AllowedChannelIDs: []string{"C1"},
		APIBaseURL:        mockSlack.server.URL,
		HTTPClient:        mockSlack.server.Client(),
	})
	if err != nil {
		t.Fatalf("NewSlackBot: %v", err)
	}
	err = bot.Notify(context.Background(), Ticket{
		ID:         "apr_err",
		IntentHash: "sha256:abcdef0123456789",
		ExpiresAt:  time.Now().Add(time.Minute),
	})
	if err == nil {
		t.Fatal("expected error from failing mock Slack API")
	}
	if strings.Contains(err.Error(), botToken) || strings.Contains(err.Error(), appToken) {
		t.Fatalf("CRITICAL: Slack token leaked in error: %s", err.Error())
	}

	// Verify embedded zero-dependency Web Approval Console (/ui) headers & auth boundary.
	srv := httptest.NewServer(gate.AdminHandler())
	defer srv.Close()

	rUI, err := http.Get(srv.URL + "/ui")
	if err != nil {
		t.Fatalf("GET /ui: %v", err)
	}
	bodyUI, _ := io.ReadAll(rUI.Body)
	_ = rUI.Body.Close()
	if rUI.StatusCode != http.StatusOK || !strings.Contains(string(bodyUI), "WireFuse Approval Console") {
		t.Fatalf("unexpected /ui response: %d", rUI.StatusCode)
	}
	if !strings.Contains(rUI.Header.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatalf("missing strict CSP header on /ui: %q", rUI.Header.Get("Content-Security-Policy"))
	}
	if rUI.Header.Get("X-Frame-Options") != "DENY" || rUI.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("missing clickjacking/cache headers on /ui: xfo=%q cc=%q", rUI.Header.Get("X-Frame-Options"), rUI.Header.Get("Cache-Control"))
	}
	// API endpoint MUST remain protected by Bearer Token even though /ui HTML is served.
	rAPI, err := http.Get(srv.URL + "/v1/approvals")
	if err != nil {
		t.Fatalf("GET /v1/approvals: %v", err)
	}
	_ = rAPI.Body.Close()
	if rAPI.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on /v1/approvals without bearer token, got %d", rAPI.StatusCode)
	}
}
