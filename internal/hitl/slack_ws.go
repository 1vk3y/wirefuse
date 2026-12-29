package hitl

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	wsGUID           = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	maxWSFrameBytes  = 4 << 20 // 4 MiB cap against memory exhaustion
	wsDialTotalLimit = 15 * time.Second
)

// wsConn is a minimal, RFC 6455 compliant pure-stdlib WebSocket client used
// exclusively for Slack Socket Mode (keeping WireFuse at 1 external dependency).
type wsConn struct {
	conn      net.Conn
	br        *bufio.Reader
	writeMu   sync.Mutex
	closeOnce sync.Once
}

func dialWebSocket(ctx context.Context, rawURL string, tlsCfg *tls.Config, proxyURL string) (*wsConn, error) {
	dialCtx, cancel := withMaxDialBudget(ctx, wsDialTotalLimit)
	defer cancel()

	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("ws: parse URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "ws" && scheme != "wss" {
		return nil, fmt.Errorf("ws: unsupported scheme %q", u.Scheme)
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if scheme == "wss" {
			port = "443"
		} else {
			port = "80"
		}
	}
	targetAddr := net.JoinHostPort(host, port)

	dialer := &net.Dialer{Timeout: wsDialTotalLimit, KeepAlive: 30 * time.Second}
	var baseConn net.Conn
	if strings.TrimSpace(proxyURL) != "" {
		baseConn, err = dialViaHTTPConnect(dialCtx, dialer, proxyURL, targetAddr, tlsCfg)
	} else {
		baseConn, err = dialer.DialContext(dialCtx, "tcp", targetAddr)
	}
	if err != nil {
		if dialCtx.Err() != nil {
			return nil, fmt.Errorf("ws: dial %s: %w", targetAddr, dialCtx.Err())
		}
		return nil, fmt.Errorf("ws: dial %s: %w", targetAddr, err)
	}

	// Keep baseConn strictly immutable for the AfterFunc closure and synchronize
	// ownership handoff so TLS wrapping and cancellation can never race (fixes RC-P1-01).
	var cancelMu sync.Mutex
	handedOff := false
	stopCancel := context.AfterFunc(dialCtx, func() {
		cancelMu.Lock()
		defer cancelMu.Unlock()
		if handedOff {
			return
		}
		_ = baseConn.SetDeadline(time.Now())
		_ = baseConn.Close()
	})
	defer func() {
		cancelMu.Lock()
		wasHandedOff := handedOff
		handedOff = true
		cancelMu.Unlock()
		stopCancel()
		if !wasHandedOff {
			_ = baseConn.Close()
		}
	}()

	if deadline, ok := dialCtx.Deadline(); ok {
		_ = baseConn.SetDeadline(deadline)
	}

	activeConn := baseConn
	if scheme == "wss" {
		cfg := cloneTLSConfigForHost(tlsCfg, host)
		tlsConn := tls.Client(baseConn, cfg)
		if err := tlsConn.HandshakeContext(dialCtx); err != nil {
			if dialCtx.Err() != nil {
				return nil, fmt.Errorf("ws: tls handshake: %w", dialCtx.Err())
			}
			return nil, fmt.Errorf("ws: tls handshake: %w", err)
		}
		activeConn = tlsConn
	}

	var keyBytes [16]byte
	_, _ = rand.Read(keyBytes[:])
	secKey := base64.StdEncoding.EncodeToString(keyBytes[:])
	expectedAccept := computeWSAccept(secKey)

	reqURI := u.RequestURI()
	if reqURI == "" {
		reqURI = "/"
	}
	hostHdr := host
	if (scheme == "wss" && port != "443") || (scheme == "ws" && port != "80") {
		hostHdr = targetAddr
	}

	handshakeReq := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		reqURI, hostHdr, secKey,
	)

	if _, err := io.WriteString(activeConn, handshakeReq); err != nil {
		if dialCtx.Err() != nil {
			return nil, fmt.Errorf("ws: write upgrade request: %w", dialCtx.Err())
		}
		return nil, fmt.Errorf("ws: write upgrade request: %w", err)
	}

	br := bufio.NewReaderSize(activeConn, 16*1024)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		if dialCtx.Err() != nil {
			return nil, fmt.Errorf("ws: read upgrade response: %w", dialCtx.Err())
		}
		return nil, fmt.Errorf("ws: read upgrade response: %w", err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusSwitchingProtocols {
		return nil, fmt.Errorf("ws: expected HTTP 101 Switching Protocols, got %d", resp.StatusCode)
	}
	if !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") {
		return nil, errors.New("ws: missing Upgrade: websocket header")
	}
	if !headerContainsToken(resp.Header, "Connection", "upgrade") {
		return nil, errors.New("ws: missing Connection: Upgrade header")
	}
	if resp.Header.Get("Sec-WebSocket-Accept") != expectedAccept {
		return nil, errors.New("ws: invalid Sec-WebSocket-Accept")
	}

	// Synchronously transfer ownership before clearing dial deadline.
	cancelMu.Lock()
	handedOff = true
	stopped := stopCancel()
	cancelMu.Unlock()
	if !stopped || dialCtx.Err() != nil {
		_ = baseConn.Close()
		if dialCtx.Err() != nil {
			return nil, dialCtx.Err()
		}
		return nil, context.Canceled
	}
	_ = activeConn.SetDeadline(time.Time{})

	return &wsConn{
		conn: activeConn,
		br:   br,
	}, nil
}

func dialViaHTTPConnect(ctx context.Context, dialer *net.Dialer, proxyRawURL, targetAddr string, tlsCfg *tls.Config) (net.Conn, error) {
	pu, err := url.Parse(strings.TrimSpace(proxyRawURL))
	if err != nil {
		return nil, fmt.Errorf("invalid proxy URL: %w", err)
	}
	pScheme := strings.ToLower(pu.Scheme)
	if pScheme != "http" && pScheme != "https" {
		return nil, fmt.Errorf("unsupported proxy scheme %q (expected http or https)", pu.Scheme)
	}
	proxyHost := pu.Hostname()
	proxyPort := pu.Port()
	if proxyPort == "" {
		if pScheme == "https" {
			proxyPort = "443"
		} else {
			proxyPort = "80"
		}
	}
	proxyAddr := net.JoinHostPort(proxyHost, proxyPort)

	baseConn, err := dialer.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}

	// Keep baseConn strictly immutable for the AfterFunc closure and synchronize
	// ownership handoff so proxy TLS wrapping and cancellation cannot race (fixes RC-P1-01).
	var cancelMu sync.Mutex
	handedOff := false
	stopCancel := context.AfterFunc(ctx, func() {
		cancelMu.Lock()
		defer cancelMu.Unlock()
		if handedOff {
			return
		}
		_ = baseConn.SetDeadline(time.Now())
		_ = baseConn.Close()
	})
	defer func() {
		cancelMu.Lock()
		wasHandedOff := handedOff
		handedOff = true
		cancelMu.Unlock()
		stopCancel()
		if !wasHandedOff {
			_ = baseConn.Close()
		}
	}()

	if deadline, ok := ctx.Deadline(); ok {
		_ = baseConn.SetDeadline(deadline)
	}

	activeConn := baseConn
	// Support HTTPS corporate proxies by completing TLS to the proxy BEFORE sending CONNECT (fixes F-P1-04).
	if pScheme == "https" {
		proxyTLS := cloneTLSConfigForHost(tlsCfg, proxyHost)
		tConn := tls.Client(baseConn, proxyTLS)
		if err := tConn.HandshakeContext(ctx); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, fmt.Errorf("proxy tls handshake: %w", err)
		}
		activeConn = tConn
	}

	var authHeader string
	if pu.User != nil {
		creds := base64.StdEncoding.EncodeToString([]byte(pu.User.String()))
		authHeader = "Proxy-Authorization: Basic " + creds + "\r\n"
	}
	reqStr := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", targetAddr, targetAddr, authHeader)
	if _, err := io.WriteString(activeConn, reqStr); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	br := bufio.NewReader(activeConn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("proxy CONNECT rejected with HTTP %d", resp.StatusCode)
	}

	resultConn := activeConn
	if br.Buffered() > 0 {
		// Preserve any bytes already buffered past the CONNECT response headers.
		resultConn = &bufferedConn{Conn: activeConn, br: br}
	}

	cancelMu.Lock()
	handedOff = true
	stopped := stopCancel()
	cancelMu.Unlock()
	if !stopped || ctx.Err() != nil {
		_ = baseConn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, context.Canceled
	}
	return resultConn, nil
}

type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.br.Read(p)
}

func cloneTLSConfigForHost(base *tls.Config, host string) *tls.Config {
	var cfg *tls.Config
	if base == nil {
		cfg = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		cfg = base.Clone()
	}
	if cfg.ServerName == "" {
		cfg.ServerName = host
	}
	return cfg
}

func withMaxDialBudget(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= d {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, d)
}

func headerContainsToken(h http.Header, key, token string) bool {
	for _, val := range h.Values(key) {
		for _, part := range strings.Split(val, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

func computeWSAccept(key string) string {
	h := sha1.New()
	_, _ = io.WriteString(h, key)
	_, _ = io.WriteString(h, wsGUID)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// ReadTextMessage reads the next complete WebSocket text message, transparently
// answering Ping frames with masked Pong frames, enforcing RFC 6455 control
// frame and UTF-8 contracts, and terminating cleanly on Close or cancellation.
func (w *wsConn) ReadTextMessage(ctx context.Context) ([]byte, error) {
	var cancelMu sync.Mutex
	readDone := false
	stopCancel := context.AfterFunc(ctx, func() {
		cancelMu.Lock()
		defer cancelMu.Unlock()
		if readDone {
			return
		}
		_ = w.conn.SetReadDeadline(time.Now())
	})
	defer func() {
		cancelMu.Lock()
		readDone = true
		cancelMu.Unlock()
		stopCancel()
	}()

	var assembled []byte
	inFragment := false

	for {
		fin, opcode, payload, err := w.readFrame()
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}

		switch opcode {
		case 0x9: // Ping -> reply with masked Pong echoing payload
			if err := w.writeFrame(0xA, payload); err != nil {
				return nil, err
			}
			continue
		case 0xA: // Pong -> ignore
			continue
		case 0x8: // Close -> validate close frame length (RFC 6455 §5.5.1), echo close, end loop
			if len(payload) == 1 {
				return nil, errors.New("ws: invalid 1-byte close frame payload")
			}
			if len(payload) >= 2 && !utf8.Valid(payload[2:]) {
				return nil, errors.New("ws: invalid UTF-8 in close reason")
			}
			_ = w.writeFrame(0x8, nil)
			return nil, io.EOF
		case 0x1: // Text frame
			if inFragment {
				return nil, errors.New("ws: unexpected new text frame during fragmented message")
			}
			if fin {
				if !utf8.Valid(payload) {
					return nil, errors.New("ws: invalid UTF-8 in text frame")
				}
				return payload, nil
			}
			assembled = append(assembled[:0], payload...)
			inFragment = true
		case 0x0: // Continuation frame
			if !inFragment {
				return nil, errors.New("ws: unexpected continuation frame")
			}
			if len(assembled)+len(payload) > maxWSFrameBytes {
				return nil, errors.New("ws: fragmented message exceeds max size")
			}
			assembled = append(assembled, payload...)
			if fin {
				if !utf8.Valid(assembled) {
					return nil, errors.New("ws: invalid UTF-8 in fragmented text message")
				}
				return assembled, nil
			}
		default:
			return nil, fmt.Errorf("ws: unsupported opcode %#x", opcode)
		}
	}
}

func (w *wsConn) readFrame() (fin bool, opcode byte, payload []byte, err error) {
	var hdr [2]byte
	if _, err := io.ReadFull(w.br, hdr[:]); err != nil {
		return false, 0, nil, err
	}
	// RFC 6455 §5.2: RSV1-3 MUST be 0 when no extensions are negotiated.
	if hdr[0]&0x70 != 0 {
		return false, 0, nil, fmt.Errorf("ws: non-zero reserved bits %#x", hdr[0]&0x70)
	}
	fin = hdr[0]&0x80 != 0
	opcode = hdr[0] & 0x0F
	masked := hdr[1]&0x80 != 0
	length := uint64(hdr[1] & 0x7F)

	// RFC 6455 §5.5: Control frames MUST NOT be fragmented and MUST have payload <= 125 bytes.
	if opcode >= 0x8 {
		if !fin {
			return false, 0, nil, fmt.Errorf("ws: fragmented control frame opcode %#x", opcode)
		}
		if length > 125 {
			return false, 0, nil, fmt.Errorf("ws: control frame payload length %d exceeds 125", length)
		}
	}

	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(w.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(w.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
		if length&(1<<63) != 0 {
			return false, 0, nil, errors.New("ws: invalid frame length MSB set")
		}
	}
	if length > maxWSFrameBytes {
		return false, 0, nil, fmt.Errorf("ws: frame length %d exceeds limit %d", length, maxWSFrameBytes)
	}

	var maskKey [4]byte
	if masked {
		if _, err := io.ReadFull(w.br, maskKey[:]); err != nil {
			return false, 0, nil, err
		}
	}
	if length > 0 {
		payload = make([]byte, length)
		if _, err := io.ReadFull(w.br, payload); err != nil {
			return false, 0, nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= maskKey[i%4]
			}
		}
	}
	return fin, opcode, payload, nil
}

// WriteTextMessage sends a single masked RFC 6455 text frame.
func (w *wsConn) WriteTextMessage(payload []byte) error {
	return w.writeFrame(0x1, payload)
}

func (w *wsConn) writeFrame(opcode byte, payload []byte) error {
	w.writeMu.Lock()
	defer w.writeMu.Unlock()

	n := len(payload)
	header := make([]byte, 0, 14)
	header = append(header, 0x80|(opcode&0x0F))

	switch {
	case n < 126:
		header = append(header, 0x80|byte(n))
	case n <= 65535:
		header = append(header, 0x80|126, byte(n>>8), byte(n))
	default:
		header = append(header, 0x80|127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		header = append(header, ext[:]...)
	}

	var maskKey [4]byte
	_, _ = rand.Read(maskKey[:])
	header = append(header, maskKey[:]...)

	frame := make([]byte, len(header)+n)
	copy(frame, header)
	for i := 0; i < n; i++ {
		frame[len(header)+i] = payload[i] ^ maskKey[i%4]
	}
	_ = w.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := w.conn.Write(frame)
	_ = w.conn.SetWriteDeadline(time.Time{})
	return err
}

func (w *wsConn) Close() error {
	var err error
	w.closeOnce.Do(func() {
		err = w.conn.Close()
	})
	return err
}
