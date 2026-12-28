package ca

import (
	"container/list"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	defaultMaxCachedLeaves = 512
	leafValidity           = 24 * time.Hour
	leafRenewMargin        = 1 * time.Hour
	rootValidity           = 10 * 365 * 24 * time.Hour
)

type cachedLeaf struct {
	host      string
	cert      *tls.Certificate
	expiresAt time.Time
}

// CA manages an ECDSA P-256 Root CA and dynamically mints per-host TLS leaf
// certificates for transparent HTTPS CONNECT interception.
type CA struct {
	rootCert *x509.Certificate
	rootKey  *ecdsa.PrivateKey
	rootPEM  []byte

	mu        sync.Mutex
	maxLeaves int
	lru       *list.List
	byHost    map[string]*list.Element
}

// NewEphemeral generates an in-memory Root CA (ideal for tests and demo mode).
func NewEphemeral() (*CA, error) {
	cert, key, certPEM, _, err := generateRootCA()
	if err != nil {
		return nil, err
	}
	return newCA(cert, key, certPEM), nil
}

// LoadOrCreate loads ca.crt and ca.key from dir, or generates and persists a
// new Root CA with strict 0600 private key permissions.
func LoadOrCreate(dir string) (*CA, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("ca: create dir: %w", err)
	}
	certPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")

	_, certErr := os.Stat(certPath)
	keyInfo, keyErr := os.Stat(keyPath)
	if certErr == nil && keyErr == nil {
		if keyInfo.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("ca: private key %s permissions %#o are too open (must be 0600)", keyPath, keyInfo.Mode().Perm())
		}
		return loadFromFiles(certPath, keyPath)
	}
	if !errors.Is(certErr, os.ErrNotExist) || !errors.Is(keyErr, os.ErrNotExist) {
		return nil, fmt.Errorf("ca: partial CA state in %s (both ca.crt and ca.key must exist or neither)", dir)
	}

	cert, key, certPEM, keyPEM, err := generateRootCA()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return nil, fmt.Errorf("ca: write key: %w", err)
	}
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return nil, fmt.Errorf("ca: write cert: %w", err)
	}
	return newCA(cert, key, certPEM), nil
}

func newCA(cert *x509.Certificate, key *ecdsa.PrivateKey, certPEM []byte) *CA {
	return &CA{
		rootCert:  cert,
		rootKey:   key,
		rootPEM:   append([]byte(nil), certPEM...),
		maxLeaves: defaultMaxCachedLeaves,
		lru:       list.New(),
		byHost:    make(map[string]*list.Element),
	}
}

func loadFromFiles(certPath, keyPath string) (*CA, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("ca: read cert: %w", err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("ca: read key: %w", err)
	}
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil {
		return nil, errors.New("ca: invalid PEM in ca.crt")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("ca: parse cert: %w", err)
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, errors.New("ca: invalid PEM in ca.key")
	}
	key, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("ca: parse EC private key: %w", err)
	}
	return newCA(cert, key, certPEM), nil
}

func generateRootCA() (*x509.Certificate, *ecdsa.PrivateKey, []byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("ca: generate root key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "WireFuse Local MITM Root CA",
			Organization: []string{"WireFuse"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(rootValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("ca: create root cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("ca: parse generated root cert: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("ca: marshal root key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return cert, key, certPEM, keyPEM, nil
}

// RootPEM returns a defensive copy of the PEM-encoded Root CA certificate.
func (c *CA) RootPEM() []byte {
	return append([]byte(nil), c.rootPEM...)
}

// CertPool returns an x509.CertPool trusting this Root CA.
func (c *CA) CertPool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(c.rootPEM)
	return pool
}

// MintLeaf returns a cached or freshly minted TLS leaf certificate for host
// (either DNS hostname or IP literal).
func (c *CA) MintLeaf(host string) (*tls.Certificate, error) {
	host = strings.TrimSpace(strings.ToLower(host))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return nil, errors.New("ca: empty host for leaf certificate")
	}

	now := time.Now().UTC()
	c.mu.Lock()
	if elem, ok := c.byHost[host]; ok {
		entry := elem.Value.(*cachedLeaf)
		if now.Add(leafRenewMargin).Before(entry.expiresAt) {
			c.lru.MoveToFront(elem)
			cert := entry.cert
			c.mu.Unlock()
			return cert, nil
		}
		c.lru.Remove(elem)
		delete(c.byHost, host)
	}
	c.mu.Unlock()

	leafCert, expiresAt, err := c.signLeaf(host, now)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if elem, ok := c.byHost[host]; ok {
		c.lru.Remove(elem)
		delete(c.byHost, host)
	}
	elem := c.lru.PushFront(&cachedLeaf{
		host:      host,
		cert:      leafCert,
		expiresAt: expiresAt,
	})
	c.byHost[host] = elem
	for c.lru.Len() > c.maxLeaves {
		back := c.lru.Back()
		if back == nil {
			break
		}
		evicted := back.Value.(*cachedLeaf)
		c.lru.Remove(back)
		delete(c.byHost, evicted.host)
	}
	return leafCert, nil
}

func (c *CA) signLeaf(host string, now time.Time) (*tls.Certificate, time.Time, error) {
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("ca: generate leaf key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, time.Time{}, err
	}
	expiresAt := now.Add(leafValidity)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   host,
			Organization: []string{"WireFuse Leaf"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              expiresAt,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.rootCert, &leafKey.PublicKey, c.rootKey)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("ca: sign leaf for %s: %w", host, err)
	}
	parsedLeaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("ca: parse signed leaf: %w", err)
	}
	tlsCert := &tls.Certificate{
		Certificate: [][]byte{der, c.rootCert.Raw},
		PrivateKey:  leafKey,
		Leaf:        parsedLeaf,
	}
	return tlsCert, expiresAt, nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("ca: serial: %w", err)
	}
	return serial, nil
}
