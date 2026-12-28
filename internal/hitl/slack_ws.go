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
)

const (
	wsGUID          = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	maxWSFrameBytes = 4 << 20 // 4 MiB cap against memory exhaustion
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

	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	var rawConn net.Conn
	if strings.TrimSpace(proxyURL) != "" {
		rawConn, err = dialViaHTTPConnect(ctx, dialer, proxyURL, targetAddr)
	} else {
		rawConn, err = dialer.DialContext(ctx, "tcp", targetAddr)
	}
	if err != nil {
		return nil, fmt.Errorf("ws: dial %s: %w", targetAddr, err)
	}

	if scheme == "wss" {
		cfg := tlsCfg
		if cfg == nil {
			cfg = &tls.Config{MinVersion: tls.VersionTLS12}
		} else {
			cfg = cfg.Clone()
		}
		if cfg.ServerName == "" {
			cfg.ServerName = host
		}
		tlsConn := tls.Client(rawConn, cfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("ws: tls handshake: %w", err)
		}
		rawConn = tlsConn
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

	if deadline, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(deadline)
	} else {
		_ = rawConn.SetDeadline(time.Now().Add(15 * time.Second))
	}
	if _, err := io.WriteString(rawConn, handshakeReq); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("ws: write upgrade request: %w", err)
	}

	br := bufio.NewReaderSize(rawConn, 16*1024)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("ws: read upgrade response: %w", err)
	}
	_ = resp.Body.Close()
	_ = rawConn.SetDeadline(time.Time{})

	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = rawConn.Close()
		return nil, fmt.Errorf("ws: expected HTTP 101 Switching Protocols, got %d", resp.StatusCode)
	}
	if !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") {
		_ = rawConn.Close()
		return nil, fmt.Errorf("ws: missing Upgrade: websocket header")
	}
	if resp.Header.Get("Sec-WebSocket-Accept") != expectedAccept {
		_ = rawConn.Close()
		return nil, errors.New("ws: invalid Sec-WebSocket-Accept")
	}

	return &wsConn{
		conn: rawConn,
		br:   br,
	}, nil
}

func dialViaHTTPConnect(ctx context.Context, dialer *net.Dialer, proxyRawURL, targetAddr string) (net.Conn, error) {
	pu, err := url.Parse(strings.TrimSpace(proxyRawURL))
	if err != nil {
		return nil, fmt.Errorf("invalid proxy URL: %w", err)
	}
	proxyAddr := pu.Host
	if _, _, err := net.SplitHostPort(proxyAddr); err != nil {
		if strings.EqualFold(pu.Scheme, "https") {
			proxyAddr = net.JoinHostPort(pu.Hostname(), "443")
		} else {
			proxyAddr = net.JoinHostPort(pu.Hostname(), "80")
		}
	}
	conn, err := dialer.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	var authHeader string
	if pu.User != nil {
		creds := base64.StdEncoding.EncodeToString([]byte(pu.User.String()))
		authHeader = "Proxy-Authorization: Basic " + creds + "\r\n"
	}
	reqStr := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", targetAddr, targetAddr, authHeader)
	if _, err := io.WriteString(conn, reqStr); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("proxy CONNECT rejected with HTTP %d", resp.StatusCode)
	}
	return conn, nil
}

func computeWSAccept(key string) string {
	h := sha1.New()
	_, _ = io.WriteString(h, key)
	_, _ = io.WriteString(h, wsGUID)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// ReadTextMessage reads the next complete WebSocket text message, transparently
// answering Ping frames with masked Pong frames and terminating cleanly on Close
// or context cancellation.
func (w *wsConn) ReadTextMessage(ctx context.Context) ([]byte, error) {
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = w.conn.SetReadDeadline(time.Now())
		case <-done:
		}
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
			_ = w.writeFrame(0xA, payload)
			continue
		case 0xA: // Pong -> ignore
			continue
		case 0x8: // Close -> echo close and end loop
			_ = w.writeFrame(0x8, nil)
			return nil, io.EOF
		case 0x1: // Text frame
			if inFragment {
				return nil, errors.New("ws: unexpected new text frame during fragmented message")
			}
			if fin {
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
				return assembled, nil
			}
		default:
			// Ignore non-text data frames or fail cleanly on unknown opcodes.
			return nil, fmt.Errorf("ws: unsupported opcode %#x", opcode)
		}
	}
}

func (w *wsConn) readFrame() (fin bool, opcode byte, payload []byte, err error) {
	var hdr [2]byte
	if _, err := io.ReadFull(w.br, hdr[:]); err != nil {
		return false, 0, nil, err
	}
	fin = hdr[0]&0x80 != 0
	opcode = hdr[0] & 0x0F
	masked := hdr[1]&0x80 != 0
	length := uint64(hdr[1] & 0x7F)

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
