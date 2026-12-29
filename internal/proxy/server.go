package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/1vk3y/wirefuse/internal/audit"
	"github.com/1vk3y/wirefuse/internal/ca"
	"github.com/1vk3y/wirefuse/internal/hitl"
	"github.com/1vk3y/wirefuse/internal/metrics"
	"github.com/1vk3y/wirefuse/internal/policy"
	"github.com/1vk3y/wirefuse/internal/secrets"
)

const (
	defaultUpstreamTimeout        = 90 * time.Second
	defaultDownstreamWriteTimeout = 30 * time.Second
)

// Options configures a transparent WireFuse MITM proxy instance.
type Options struct {
	CA                   *ca.CA
	Engine               *policy.Engine
	Secrets              *secrets.Store
	Gate                 *hitl.Gate
	Audit                *audit.ChainLogger
	Metrics              *metrics.Registry
	Logger               *slog.Logger
	AllowPrivateUpstream bool
	UpstreamTLSConfig    *tls.Config       // optional override (e.g. trusting mock TLS certs in demo/tests)
	UpstreamRoundTripper http.RoundTripper // optional override for fault-injection tests
	UpstreamTimeout      time.Duration     // end-to-end upstream send + response body budget (default 90s)
}

type runtimeState struct {
	engine  *policy.Engine
	secrets *secrets.Store
}

type activeTunnel struct {
	srv      *http.Server
	conn     net.Conn
	shutDone chan struct{}
	shutOnce sync.Once
}

func (at *activeTunnel) markShutdownDone() {
	at.shutOnce.Do(func() {
		if at.shutDone != nil {
			close(at.shutDone)
		}
	})
}

// Server is WireFuse's transparent HTTP_PROXY + HTTPS_PROXY (CONNECT MITM)
// outbound payment/action firewall.
type Server struct {
	ca              *ca.CA
	runtime         atomic.Pointer[runtimeState]
	gate            *hitl.Gate
	audit           *audit.ChainLogger
	metrics         *metrics.Registry
	logger          *slog.Logger
	upstream        http.RoundTripper
	closeIdleFn     func()
	upstreamTimeout time.Duration
	httpServer      *http.Server

	closing   atomic.Bool
	tunnelsMu sync.Mutex
	tunnels   map[*activeTunnel]struct{}
	tunnelWG  sync.WaitGroup
}

// New constructs a Server bound to addr (not yet listening).
func New(addr string, opts Options) *Server {
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	var rt http.RoundTripper
	var closeIdle func()
	if opts.UpstreamRoundTripper != nil {
		rt = opts.UpstreamRoundTripper
		closeIdle = func() {}
	} else {
		tlsCfg := opts.UpstreamTLSConfig
		if tlsCfg == nil {
			tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		tr := &http.Transport{
			DialContext:           SafeDialContext(opts.AllowPrivateUpstream),
			TLSClientConfig:       tlsCfg,
			ForceAttemptHTTP2:     false,
			DisableCompression:    true, // WireFuse controls decoding and size caps in one place.
			MaxIdleConns:          100,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 60 * time.Second,
		}
		rt = tr
		closeIdle = tr.CloseIdleConnections
	}

	upTimeout := opts.UpstreamTimeout
	if upTimeout <= 0 {
		upTimeout = defaultUpstreamTimeout
	}

	s := &Server{
		ca:              opts.CA,
		gate:            opts.Gate,
		audit:           opts.Audit,
		metrics:         opts.Metrics,
		logger:          logger,
		upstream:        rt,
		closeIdleFn:     closeIdle,
		upstreamTimeout: upTimeout,
		tunnels:         make(map[*activeTunnel]struct{}),
	}
	s.runtime.Store(&runtimeState{
		engine:  opts.Engine,
		secrets: opts.Secrets,
	})
	s.httpServer = &http.Server{
		Addr:              addr,
		Handler:           http.HandlerFunc(s.dispatch),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		IdleTimeout:       2 * time.Minute,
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

// ActiveTunnels returns the number of currently active hijacked CONNECT tunnels.
func (s *Server) ActiveTunnels() int {
	s.tunnelsMu.Lock()
	defer s.tunnelsMu.Unlock()
	return len(s.tunnels)
}

// IsClosing reports whether Shutdown has been initiated.
func (s *Server) IsClosing() bool {
	return s.closing.Load()
}

// Engine returns the currently active policy engine snapshot.
func (s *Server) Engine() *policy.Engine {
	rt := s.runtime.Load()
	if rt == nil {
		return nil
	}
	return rt.engine
}

// Reload atomically swaps the active policy engine and secret store for all
// subsequent requests. In-flight requests retain their initial snapshot so
// zero torn reads occur across concurrent reloads.
func (s *Server) Reload(engine *policy.Engine, store *secrets.Store) {
	if engine == nil {
		return
	}
	s.runtime.Store(&runtimeState{
		engine:  engine,
		secrets: store,
	})
}

func (s *Server) loadRuntime() *runtimeState {
	rt := s.runtime.Load()
	if rt == nil {
		return &runtimeState{}
	}
	return rt
}

// Shutdown gracefully stops the proxy listener, waits for all in-flight
// requests inside hijacked CONNECT tunnels to complete response delivery (only
// force-closing connections if ctx expires), and closes idle upstream pools.
func (s *Server) Shutdown(ctx context.Context) error {
	s.closing.Store(true)
	var errs []error
	if err := s.httpServer.Shutdown(ctx); err != nil {
		errs = append(errs, err)
	}

	s.tunnelsMu.Lock()
	snapshot := make([]*activeTunnel, 0, len(s.tunnels))
	for t := range s.tunnels {
		snapshot = append(snapshot, t)
	}
	s.tunnelsMu.Unlock()

	var (
		shutMu sync.Mutex
		shutWG sync.WaitGroup
	)
	for _, t := range snapshot {
		shutWG.Add(1)
		go func(at *activeTunnel) {
			defer shutWG.Done()
			defer at.markShutdownDone()
			if err := at.srv.Shutdown(ctx); err != nil {
				// Shutdown deadline expired before in-flight handler finished: force-close connection.
				_ = at.conn.Close()
				shutMu.Lock()
				errs = append(errs, err)
				shutMu.Unlock()
			}
		}(t)
	}
	shutWG.Wait()

	done := make(chan struct{})
	go func() {
		s.tunnelWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		s.tunnelsMu.Lock()
		for t := range s.tunnels {
			_ = t.conn.Close()
			t.markShutdownDone()
		}
		s.tunnelsMu.Unlock()
		errs = append(errs, ctx.Err())
		// Bound post-force-close wait so Shutdown never hangs indefinitely if a
		// misbehaving upstream ignores cancellation (fixes F-P1-03).
		select {
		case <-done:
		case <-time.After(250 * time.Millisecond):
		}
	}

	s.closeIdleFn()
	return errors.Join(errs...)
}

func (s *Server) dispatch(w http.ResponseWriter, r *http.Request) {
	if s.closing.Load() {
		s.writeJSONError(w, http.StatusServiceUnavailable, "PROXY_SHUTTING_DOWN", "WireFuse proxy is shutting down", "", nil)
		return
	}
	if r.Method == http.MethodConnect {
		s.handleConnect(w, r)
		return
	}
	if r.URL != nil && strings.EqualFold(r.URL.Scheme, "http") && r.URL.Host != "" {
		s.handlePlainForward(w, r)
		return
	}
	s.writeJSONError(w, http.StatusBadRequest, "INVALID_PROXY_REQUEST", "WireFuse is a forward proxy; configure HTTP_PROXY / HTTPS_PROXY", "", nil)
}

func (s *Server) handlePlainForward(w http.ResponseWriter, r *http.Request) {
	host := strings.ToLower(strings.TrimSpace(r.URL.Hostname()))
	portStr := r.URL.Port()
	if portStr == "" {
		portStr = "80"
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || host == "" || port < 1 || port > 65535 {
		s.writeJSONError(w, http.StatusBadRequest, "INVALID_TARGET", "invalid forward-proxy host or port", "", nil)
		return
	}
	target := net.JoinHostPort(host, portStr)
	s.handlePipeline(w, r, target, host, port, false)
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	target := r.Host
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		s.writeJSONError(w, http.StatusBadRequest, "INVALID_CONNECT_TARGET", "CONNECT target must be host:port", "", nil)
		return
	}
	host = strings.ToLower(strings.TrimSpace(host))
	port, err := strconv.Atoi(portStr)
	if err != nil || host == "" || port < 1 || port > 65535 {
		s.writeJSONError(w, http.StatusBadRequest, "INVALID_CONNECT_TARGET", "invalid host or port in CONNECT target", "", nil)
		return
	}
	canonicalTarget := net.JoinHostPort(host, portStr)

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

	// Enforce strict SNI == CONNECT host matching so untrusted clients cannot
	// coerce the local Root CA into minting leaf certificates for arbitrary
	// unrelated domains or poisoning the leaf LRU cache.
	tlsConf := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			sni := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hello.ServerName), "."))
			expected := strings.TrimSuffix(host, ".")
			if sni != "" && sni != expected {
				return nil, fmt.Errorf("proxy: TLS SNI %q does not match CONNECT host %q", hello.ServerName, host)
			}
			return s.ca.MintLeaf(host)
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
	at := &activeTunnel{conn: tlsConn, shutDone: make(chan struct{})}
	connClosed := make(chan struct{})
	var closeConnSignalOnce sync.Once
	signalConnClosed := func() {
		closeConnSignalOnce.Do(func() { close(connClosed) })
	}

	tunnelSrv := &http.Server{
		Handler: http.HandlerFunc(func(tw http.ResponseWriter, tr *http.Request) {
			s.handlePipeline(tw, tr, canonicalTarget, host, port, true)
		}),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ConnState: func(_ net.Conn, st http.ConnState) {
			if st == http.StateClosed || st == http.StateHijacked {
				_ = listener.Close()
				signalConnClosed()
			}
		},
	}
	at.srv = tunnelSrv

	if !s.registerTunnel(at) {
		_ = tlsConn.Close()
		return
	}
	defer func() {
		// Wait for graceful Server.Shutdown completion (when closing) AND for the
		// accepted connection goroutine to reach StateClosed before returning and
		// tearing down the tunnel (eliminates any Handler/defer race on shutdown).
		if s.closing.Load() {
			<-at.shutDone
		}
		if listener.wasAccepted() {
			<-connClosed
		}
		_ = listener.Close()
		_ = tlsConn.Close()
		s.unregisterTunnel(at)
	}()

	_ = tunnelSrv.Serve(listener)
}

func (s *Server) registerTunnel(at *activeTunnel) bool {
	s.tunnelsMu.Lock()
	defer s.tunnelsMu.Unlock()
	if s.closing.Load() {
		return false
	}
	s.tunnels[at] = struct{}{}
	s.tunnelWG.Add(1)
	return true
}

func (s *Server) unregisterTunnel(at *activeTunnel) {
	s.tunnelsMu.Lock()
	delete(s.tunnels, at)
	s.tunnelsMu.Unlock()
	s.tunnelWG.Done()
}

type oneShotListener struct {
	conn      net.Conn
	yield     chan net.Conn
	closed    chan struct{}
	closeOnce sync.Once
	accepted  atomic.Bool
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
		l.accepted.Store(true)
		return c, nil
	case <-l.closed:
		return nil, errOneShotClosed
	}
}

func (l *oneShotListener) wasAccepted() bool {
	return l.accepted.Load()
}

func (l *oneShotListener) Close() error {
	l.closeOnce.Do(func() {
		close(l.closed)
	})
	return nil
}

func (l *oneShotListener) Addr() net.Addr { return l.conn.LocalAddr() }
