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
	"github.com/1vk3y/wirefuse/internal/signing"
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
	AgentAuth            *AgentAuthenticator        // optional pre-validated multi-agent Proxy-Authorization authenticator
	ServiceTransports    map[string]*http.Transport // optional pre-validated per-service upstream mTLS transports
	Gate                 *hitl.Gate
	Audit                audit.AuditExporter   // optional audit exporter (typically *audit.ChainLogger)
	Signer               signing.RequestSigner // optional dynamic request signer (defaults to signing.DefaultSigner())
	Metrics              *metrics.Registry
	Logger               *slog.Logger
	AllowPrivateUpstream bool
	UpstreamTLSConfig    *tls.Config       // optional override (e.g. trusting mock TLS certs in demo/tests)
	UpstreamRoundTripper http.RoundTripper // optional override for fault-injection tests
	UpstreamTimeout      time.Duration     // end-to-end upstream send + response body budget (default 90s)
}

type runtimeState struct {
	engine            *policy.Engine
	secrets           *secrets.Store
	agentAuth         *AgentAuthenticator
	authErr           error
	serviceTransports map[string]*http.Transport
	mtlsErr           error

	refs    atomic.Int64
	retired atomic.Bool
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
	ca                   *ca.CA
	runtime              atomic.Pointer[runtimeState]
	rtMu                 sync.RWMutex
	retiredMu            sync.Mutex
	retiredRuntimes      map[*runtimeState]struct{}
	gate                 *hitl.Gate
	audit                audit.AuditExporter
	signer               signing.RequestSigner
	metrics              *metrics.Registry
	logger               *slog.Logger
	upstream             http.RoundTripper
	useCustomRT          bool
	allowPrivateUpstream bool
	upstreamTLSConfig    *tls.Config
	closeIdleFn          func()
	upstreamTimeout      time.Duration
	httpServer           *http.Server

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
	useCustomRT := opts.UpstreamRoundTripper != nil
	if useCustomRT {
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

	agentAuth := opts.AgentAuth
	var authErr error
	if agentAuth == nil && opts.Engine != nil && opts.Engine.Config() != nil && len(opts.Engine.Config().Agents) > 0 {
		agentAuth, authErr = NewAgentAuthenticator(opts.Engine.Config(), opts.Secrets)
	}

	svcTransports := opts.ServiceTransports
	var mtlsErr error
	if svcTransports == nil && !useCustomRT && opts.Engine != nil && opts.Engine.Config() != nil {
		svcTransports, mtlsErr = BuildServiceTransports(opts.Engine.Config(), opts.UpstreamTLSConfig, opts.AllowPrivateUpstream)
	}

	auditExp := opts.Audit
	if auditExp != nil && audit.IsNilExporter(auditExp) {
		// Distinguish omitted optional audit (untyped nil) from an explicitly
		// supplied typed-nil concrete exporter, which must fail closed
		// (fixes V040-P1-02).
		auditExp = audit.NewMisconfiguredExporter(fmt.Errorf("%w: typed-nil audit exporter passed to proxy.Options", audit.ErrAuditMisconfigured))
	}
	reqSigner := opts.Signer
	if signing.IsNilSigner(reqSigner) {
		reqSigner = signing.DefaultSigner()
	}

	s := &Server{
		ca:                   opts.CA,
		retiredRuntimes:      make(map[*runtimeState]struct{}),
		gate:                 opts.Gate,
		audit:                auditExp,
		signer:               reqSigner,
		metrics:              opts.Metrics,
		logger:               logger,
		upstream:             rt,
		useCustomRT:          useCustomRT,
		allowPrivateUpstream: opts.AllowPrivateUpstream,
		upstreamTLSConfig:    opts.UpstreamTLSConfig,
		closeIdleFn:          closeIdle,
		upstreamTimeout:      upTimeout,
		tunnels:              make(map[*activeTunnel]struct{}),
	}
	s.runtime.Store(&runtimeState{
		engine:            opts.Engine,
		secrets:           opts.Secrets,
		agentAuth:         agentAuth,
		authErr:           authErr,
		serviceTransports: svcTransports,
		mtlsErr:           mtlsErr,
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

// ReloadValidated builds and validates all runtime components (agent auth and
// per-service mTLS transports) BEFORE atomically swapping the active runtime.
// On any error, the previous runtime remains active untouched and any newly
// created transports are closed cleanly (fixes V030-P2-11).
func (s *Server) ReloadValidated(engine *policy.Engine, store *secrets.Store) error {
	if engine == nil {
		return errors.New("proxy: reload engine is nil")
	}
	if engine.Config() != nil && engine.State() == nil && policy.ConfigRequiresStatefulBackend(engine.Config()) {
		return errors.New("proxy: reload policy requires a non-nil StateBackend for enforced daily_limit or max_requests_per_minute rules")
	}
	var agentAuth *AgentAuthenticator
	var svcTransports map[string]*http.Transport
	if engine.Config() != nil {
		if len(engine.Config().Agents) > 0 {
			var err error
			agentAuth, err = NewAgentAuthenticator(engine.Config(), store)
			if err != nil {
				return err
			}
		}
		if !s.useCustomRT {
			var err error
			svcTransports, err = BuildServiceTransports(engine.Config(), s.upstreamTLSConfig, s.allowPrivateUpstream)
			if err != nil {
				return err
			}
		}
	}
	s.ReloadRuntime(engine, store, agentAuth, svcTransports)
	return nil
}

// Reload atomically swaps the active policy engine and secret store when all
// derived runtime components (agent auth & mTLS transports) validate cleanly.
// On failure, the previous runtime stays active untouched (fixes V030-P2-11).
func (s *Server) Reload(engine *policy.Engine, store *secrets.Store) {
	if err := s.ReloadValidated(engine, store); err != nil && s.logger != nil {
		s.logger.Error("proxy reload failed; keeping previous runtime", "err", err)
	}
}

// ReloadRuntime atomically swaps pre-validated runtime components (engine,
// secrets, agent authenticator, and per-service mTLS transports) and ensures
// retired per-service transport pools are drained both immediately and again
// once the last in-flight request holding the previous snapshot finishes
// (fixes V030-P2-05).
func (s *Server) ReloadRuntime(engine *policy.Engine, store *secrets.Store, agentAuth *AgentAuthenticator, serviceTransports map[string]*http.Transport) {
	if engine == nil {
		return
	}
	next := &runtimeState{
		engine:            engine,
		secrets:           store,
		agentAuth:         agentAuth,
		serviceTransports: serviceTransports,
	}

	s.rtMu.Lock()
	prev := s.runtime.Swap(next)
	if prev != nil {
		prev.retired.Store(true)
		if prev.refs.Load() > 0 {
			s.retiredMu.Lock()
			s.retiredRuntimes[prev] = struct{}{}
			s.retiredMu.Unlock()
		}
	}
	s.rtMu.Unlock()

	if prev != nil {
		closeServiceTransports(prev)
		// Re-check after closing in case last in-flight holder exited concurrently.
		if prev.refs.Load() == 0 {
			s.retiredMu.Lock()
			delete(s.retiredRuntimes, prev)
			s.retiredMu.Unlock()
			closeServiceTransports(prev)
		}
	}
}

func (s *Server) acquireRuntime() *runtimeState {
	s.rtMu.RLock()
	rt := s.runtime.Load()
	if rt != nil {
		rt.refs.Add(1)
	}
	s.rtMu.RUnlock()
	if rt == nil {
		return &runtimeState{}
	}
	return rt
}

func (s *Server) releaseRuntime(rt *runtimeState) {
	if rt == nil {
		return
	}
	remaining := rt.refs.Add(-1)
	if remaining == 0 && rt.retired.Load() {
		closeServiceTransports(rt)
		s.retiredMu.Lock()
		delete(s.retiredRuntimes, rt)
		s.retiredMu.Unlock()
	}
}

func closeServiceTransports(rt *runtimeState) {
	if rt == nil {
		return
	}
	for _, tr := range rt.serviceTransports {
		if tr != nil {
			tr.CloseIdleConnections()
		}
	}
}

func (s *Server) drainAllServiceTransports() {
	closeServiceTransports(s.loadRuntime())
	s.retiredMu.Lock()
	retired := make([]*runtimeState, 0, len(s.retiredRuntimes))
	for rt := range s.retiredRuntimes {
		retired = append(retired, rt)
	}
	s.retiredMu.Unlock()
	for _, rt := range retired {
		closeServiceTransports(rt)
	}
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
	s.drainAllServiceTransports()
	return errors.Join(errs...)
}

func (s *Server) authenticateProxyRequestWithRuntime(w http.ResponseWriter, r *http.Request, target string, rt *runtimeState) (string, [32]byte, bool) {
	var zero [32]byte
	if rt == nil {
		rt = s.loadRuntime()
	}
	if rt.authErr != nil {
		s.writeJSONError(w, http.StatusServiceUnavailable, "PROXY_CONFIG_ERROR", "multi-agent proxy authentication configuration failed (fail-closed)", "", nil)
		return "", zero, false
	}
	if rt.agentAuth == nil {
		return "", zero, true
	}
	agentID, digest, err := rt.agentAuth.Authenticate(r.Header.Get("Proxy-Authorization"))
	if err != nil {
		reason := "PROXY_AUTH_INVALID"
		if errors.Is(err, ErrProxyAuthRequired) {
			reason = "PROXY_AUTH_REQUIRED"
		}
		s.metrics.IncProxyAuthFailure(reason)
		if s.audit != nil {
			_, _ = s.audit.Record(audit.Event{
				EventType:  "PROXY_AUTH_FAILED",
				Method:     r.Method,
				Host:       target,
				Path:       r.URL.Path,
				Decision:   "DENY",
				Reason:     reason,
				HTTPStatus: http.StatusProxyAuthRequired,
				Note:       err.Error(),
			})
		}
		w.Header().Set("Proxy-Authenticate", `Basic realm="WireFuse"`)
		s.writeJSONError(w, http.StatusProxyAuthRequired, reason, "valid Proxy-Authorization credentials are required", "", nil)
		return "", zero, false
	}
	return agentID, digest, true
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
	// Acquire ONE runtime snapshot for the entire plain-HTTP request lifecycle
	// (Proxy-Authorization + policy evaluation + secret/mTLS dispatch) so auth
	// and policy never observe mismatched revisions across reloads (V030-P1-01).
	rt := s.acquireRuntime()
	defer s.releaseRuntime(rt)

	agentID, digest, ok := s.authenticateProxyRequestWithRuntime(w, r, target, rt)
	if !ok {
		return
	}
	s.handlePipelineWithRuntime(w, r, target, host, port, false, agentID, digest, false, rt)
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

	// Authenticate Proxy-Authorization BEFORE hijacking the TCP connection or
	// minting a TLS leaf certificate (fail-closed multi-agent isolation).
	connectRT := s.acquireRuntime()
	tunnelAgentID, tunnelDigest, ok := s.authenticateProxyRequestWithRuntime(w, r, canonicalTarget, connectRT)
	s.releaseRuntime(connectRT)
	if !ok {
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
			s.handlePipelineWithAgent(tw, tr, canonicalTarget, host, port, true, tunnelAgentID, tunnelDigest, true)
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
