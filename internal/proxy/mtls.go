package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/1vk3y/wirefuse/internal/policy"
	"github.com/1vk3y/wirefuse/internal/secrets"
)

// BuildServiceTransports constructs dedicated upstream *http.Transport instances
// for every service in cfg that configures per-service upstream mTLS client
// certificates or custom CA bundles (v0.3.0).
//
// Validation is strictly fail-closed:
//   - client_key_file MUST pass owner-only permission checks (0600 on Unix).
//   - Client certificate and private key MUST form a valid key pair whose leaf
//     certificate is currently within its [NotBefore, NotAfter] validity window.
//   - Optional ca_file MUST parse at least one valid X.509 certificate.
//   - Every per-service transport reuses SafeDialContext(allowPrivateUpstream)
//     so SSRF / DNS-rebinding defenses are never weakened.
func BuildServiceTransports(cfg *policy.Config, baseTLS *tls.Config, allowPrivateUpstream bool) (map[string]*http.Transport, error) {
	if cfg == nil {
		return nil, nil
	}
	now := time.Now()
	transports := make(map[string]*http.Transport)
	cleanup := func() {
		for _, tr := range transports {
			tr.CloseIdleConnections()
		}
	}

	for i := range cfg.Services {
		svc := &cfg.Services[i]
		if svc.TLS == nil {
			continue
		}
		var tlsCfg *tls.Config
		if baseTLS != nil {
			tlsCfg = baseTLS.Clone()
		} else {
			tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		if tlsCfg.MinVersion < tls.VersionTLS12 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}

		if svc.TLS.ClientKeyFile != "" {
			if err := secrets.CheckPrivateFilePermissions(svc.Name+" tls.client_key_file", svc.TLS.ClientKeyFile); err != nil {
				cleanup()
				return nil, fmt.Errorf("proxy: mTLS key check for service %q: %w", svc.Name, err)
			}
			cert, err := tls.LoadX509KeyPair(svc.TLS.ClientCertFile, svc.TLS.ClientKeyFile)
			if err != nil {
				cleanup()
				return nil, fmt.Errorf("proxy: load mTLS client keypair for service %q: %w", svc.Name, err)
			}
			if len(cert.Certificate) == 0 {
				cleanup()
				return nil, fmt.Errorf("proxy: mTLS client cert for service %q contains no certificates", svc.Name)
			}
			leaf, err := x509.ParseCertificate(cert.Certificate[0])
			if err != nil {
				cleanup()
				return nil, fmt.Errorf("proxy: parse mTLS client leaf certificate for service %q: %w", svc.Name, err)
			}
			if now.Before(leaf.NotBefore) {
				cleanup()
				return nil, fmt.Errorf("proxy: mTLS client certificate for service %q is not yet valid (NotBefore=%s)", svc.Name, leaf.NotBefore.UTC().Format(time.RFC3339))
			}
			if now.After(leaf.NotAfter) {
				cleanup()
				return nil, fmt.Errorf("proxy: mTLS client certificate for service %q has expired (NotAfter=%s)", svc.Name, leaf.NotAfter.UTC().Format(time.RFC3339))
			}
			cert.Leaf = leaf
			tlsCfg.Certificates = []tls.Certificate{cert}
		}

		if svc.TLS.CAFile != "" {
			caPEM, err := os.ReadFile(svc.TLS.CAFile)
			if err != nil {
				cleanup()
				return nil, fmt.Errorf("proxy: read mTLS ca_file for service %q: %w", svc.Name, err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(caPEM) {
				cleanup()
				return nil, fmt.Errorf("proxy: mTLS ca_file %q for service %q contains no valid PEM certificates", svc.TLS.CAFile, svc.Name)
			}
			tlsCfg.RootCAs = pool
		}

		transports[svc.Name] = &http.Transport{
			DialContext:           SafeDialContext(allowPrivateUpstream),
			TLSClientConfig:       tlsCfg,
			ForceAttemptHTTP2:     false,
			DisableCompression:    true,
			MaxIdleConns:          32,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 60 * time.Second,
		}
	}

	if len(transports) == 0 {
		return nil, nil
	}
	return transports, nil
}
