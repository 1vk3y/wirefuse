package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/wirefuse/wirefuse/internal/audit"
	"github.com/wirefuse/wirefuse/internal/ca"
	"github.com/wirefuse/wirefuse/internal/hitl"
	"github.com/wirefuse/wirefuse/internal/policy"
	"github.com/wirefuse/wirefuse/internal/secrets"
)

// Options configures a transparent WireFuse MITM proxy instance.
type Options struct {
	CA                   *ca.CA
	Engine               *policy.Engine
	Secrets              *secrets.Store
	Gate                 *hitl.Gate
	Audit                *audit.ChainLogger
	Logger               *slog.Logger
	AllowPrivateUpstream bool
	UpstreamTLSConfig    *tls.Config // optional override (e.g. trusting mock TLS certs in demo/tests)
}

// Server is WireFuse's transparent HTTP_PROXY + HTTPS_PROXY (CONNECT MITM)
// outbound payment/action firewall.
type Server struct {
	ca         *ca.CA
	engine     *policy.Engine
	secrets    *secrets.Store
	gate       *hitl.Gate
	audit      *audit.ChainLogger
	logger     *slog.Logger
	upstream   *http.Transport
	httpServer *http.Server
}

// New constructs a Server bound to addr (not yet listening).
func New(addr string, opts Options) *Server {
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	tlsCfg := opts.UpstreamTLSConfig
	if tlsCfg == nil {
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	upstream := &http.Transport{
		DialContext:           SafeDialContext(opts.AllowPrivateUpstream),
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
	}

	s := &Server{
		ca:       opts.CA,
		engine:   opts.Engine,
		secrets:  opts.Secrets,
		gate:     opts.Gate,
		audit:    opts.Audit,
		logger:   logger,
		upstream: upstream,
	}
	s.httpServer = &http.Server{
		Addr:              addr,
		Handler:           http.HandlerFunc(s.dispatch),
		ReadHeaderTimeout: 10 * time.Second,
	}
	return s
}

// ListenAndServe binds addr and serves proxy traffic until Shutdown.
func (s *Server) ListenAndServe() error {
	ln, err := net.Listen("tcp", s.httpServer.Addr)
	if err != nil {
		return err
	}
	return s.Serve(ln)
}

// Serve accepts connections on ln until Shutdown.
func (s *Server) Serve(ln net.Listener) error {
	return s.httpServer.Serve(ln)
}

// Shutdown gracefully stops the proxy listener and idle upstream pools.
func (s *Server) Shutdown(ctx context.Context) error {
	s.upstream.CloseIdleConnections()
	return s.httpServer.Shutdown(ctx)
}

func (s *Server) dispatch(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		s.handleConnect(w, r)
		return
	}
	if r.URL != nil && strings.EqualFold(r.URL.Scheme, "http") && r.URL.Host != "" {
		s.handlePlainForward(w, r)
		return
	}
	writeJSONError(w, http.StatusBadRequest, "INVALID_PROXY_REQUEST", "WireFuse is a forward proxy; configure HTTP_PROXY / HTTPS_PROXY", "")
}

func (s *Server) handlePlainForward(w http.ResponseWriter, r *http.Request) {
	host := strings.ToLower(r.URL.Hostname())
	portStr := r.URL.Port()
	if portStr == "" {
		portStr = "80"
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || host == "" {
		writeJSONError(w, http.StatusBadRequest, "INVALID_TARGET", "invalid forward-proxy host or port", "")
		return
	}
	target := net.JoinHostPort(host, portStr)
	s.handlePipeline(w, r, target, host, port, false)
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	target := r.Host
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "INVALID_CONNECT_TARGET", "CONNECT target must be host:port", "")
		return
	}
	host = strings.ToLower(strings.TrimSpace(host))
	port, err := strconv.Atoi(portStr)
	if err != nil || host == "" || port < 1 || port > 65535 {
		writeJSONError(w, http.StatusBadRequest, "INVALID_CONNECT_TARGET", "invalid host or port in CONNECT target", "")
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		return
	}

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = clientConn.Close()
		return
	}

	tlsConf := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			name := hello.ServerName
			if name == "" {
				name = host
			}
			return s.ca.MintLeaf(name)
		},
	}

	tlsConn := tls.Server(clientConn, tlsConf)
	_ = tlsConn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		s.logger.Debug("mitm tls handshake failed", "host", host, "err", err)
		_ = tlsConn.Close()
		return
	}
	_ = tlsConn.SetDeadline(time.Time{})

	// Lock the tunnel's upstream target strictly to the original CONNECT
	// host:port via closure so post-tunnel Host-header smuggling is impossible.
	listener := newOneShotListener(tlsConn)
	tunnelSrv := &http.Server{
		Handler: http.HandlerFunc(func(tw http.ResponseWriter, tr *http.Request) {
			s.handlePipeline(tw, tr, target, host, port, true)
		}),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ConnState: func(_ net.Conn, st http.ConnState) {
			if st == http.StateClosed || st == http.StateHijacked {
				_ = listener.Close()
			}
		},
	}
	_ = tunnelSrv.Serve(listener)
}

type oneShotListener struct {
	conn   net.Conn
	yield  chan net.Conn
	closed chan struct{}
}

func newOneShotListener(c net.Conn) *oneShotListener {
	l := &oneShotListener{
		conn:   c,
		yield:  make(chan net.Conn, 1),
		closed: make(chan struct{}),
	}
	l.yield <- c
	return l
}

var errOneShotClosed = errors.New("proxy: one-shot listener closed")

func (l *oneShotListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.yield:
		return c, nil
	case <-l.closed:
		return nil, errOneShotClosed
	}
}

func (l *oneShotListener) Close() error {
	select {
	case <-l.closed:
	default:
		close(l.closed)
	}
	return nil
}

func (l *oneShotListener) Addr() net.Addr { return l.conn.LocalAddr() }
