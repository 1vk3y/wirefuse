package proxy

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/1vk3y/wirefuse/internal/policy"
	"github.com/1vk3y/wirefuse/internal/secrets"
)

var (
	// ErrProxyAuthRequired indicates missing Proxy-Authorization when multi-agent
	// authentication is enabled.
	ErrProxyAuthRequired = errors.New("proxy: Proxy-Authorization header is required")
	// ErrProxyAuthInvalid indicates invalid, disabled, or revoked agent credentials.
	ErrProxyAuthInvalid = errors.New("proxy: invalid or revoked agent proxy credentials")
	// ErrDuplicateAgentToken indicates two distinct agents share the same secret token.
	ErrDuplicateAgentToken = errors.New("proxy: duplicate agent token across distinct agent principals")
)

type agentPrincipal struct {
	id       string
	digest   [32]byte
	disabled bool
}

// AgentAuthenticator authenticates AI agent principals presented via standard
// HTTP Proxy-Authorization headers (Basic agent_id:token or Bearer token)
// using constant-time SHA-256 digest comparisons.
type AgentAuthenticator struct {
	byID    map[string]agentPrincipal
	entries []agentPrincipal
}

// NewAgentAuthenticator builds an immutable AgentAuthenticator from cfg.Agents
// and resolved secrets. Returns (nil, nil) when cfg.Agents is empty (anonymous
// single-agent mode for backward compatibility with v0.1/v0.2).
func NewAgentAuthenticator(cfg *policy.Config, store *secrets.Store) (*AgentAuthenticator, error) {
	if cfg == nil || len(cfg.Agents) == 0 {
		return nil, nil
	}
	if store == nil {
		return nil, errors.New("proxy: agents configured without secret store (fail-closed)")
	}

	auth := &AgentAuthenticator{
		byID:    make(map[string]agentPrincipal, len(cfg.Agents)),
		entries: make([]agentPrincipal, 0, len(cfg.Agents)),
	}
	seenDigests := make(map[[32]byte]string, len(cfg.Agents))

	for _, ag := range cfg.Agents {
		tok, ok := store.Resolve(ag.TokenSecret)
		if !ok || strings.TrimSpace(tok) == "" {
			return nil, fmt.Errorf("proxy: missing token secret %q for agent %q", ag.TokenSecret, ag.ID)
		}
		digest := sha256.Sum256([]byte(tok))
		if prevID, dup := seenDigests[digest]; dup {
			return nil, fmt.Errorf("%w: agents %q and %q share identical token", ErrDuplicateAgentToken, prevID, ag.ID)
		}
		seenDigests[digest] = ag.ID
		entry := agentPrincipal{
			id:       ag.ID,
			digest:   digest,
			disabled: ag.Disabled,
		}
		auth.byID[ag.ID] = entry
		auth.entries = append(auth.entries, entry)
	}
	return auth, nil
}

// Authenticate validates a Proxy-Authorization header value and returns the
// verified agent ID and its token SHA-256 digest (bound into CONNECT tunnels
// so token rotations or revocations on hot reload take effect immediately).
func (a *AgentAuthenticator) Authenticate(headerVal string) (string, [32]byte, error) {
	var zero [32]byte
	if a == nil {
		return "", zero, nil
	}
	raw := strings.TrimSpace(headerVal)
	if raw == "" {
		return "", zero, ErrProxyAuthRequired
	}

	sp := strings.IndexByte(raw, ' ')
	if sp <= 0 {
		return "", zero, ErrProxyAuthInvalid
	}
	scheme := strings.ToLower(strings.TrimSpace(raw[:sp]))
	param := strings.TrimSpace(raw[sp+1:])
	if param == "" {
		return "", zero, ErrProxyAuthInvalid
	}

	switch scheme {
	case "basic":
		decoded, err := base64.StdEncoding.DecodeString(param)
		if err != nil {
			return "", zero, ErrProxyAuthInvalid
		}
		cred := string(decoded)
		colon := strings.IndexByte(cred, ':')
		if colon <= 0 {
			return "", zero, ErrProxyAuthInvalid
		}
		agentID := cred[:colon]
		token := cred[colon+1:]
		if token == "" {
			return "", zero, ErrProxyAuthInvalid
		}
		gotDigest := sha256.Sum256([]byte(token))
		entry, exists := a.byID[agentID]
		// Constant-time compare even on unknown agentID to avoid timing oracle.
		cmp := subtle.ConstantTimeCompare(entry.digest[:], gotDigest[:])
		if !exists || entry.disabled || cmp != 1 {
			return "", zero, ErrProxyAuthInvalid
		}
		return entry.id, gotDigest, nil

	case "bearer":
		gotDigest := sha256.Sum256([]byte(param))
		var matched agentPrincipal
		found := false
		// Scan all entries without early exit to avoid timing leakage.
		for _, entry := range a.entries {
			if subtle.ConstantTimeCompare(entry.digest[:], gotDigest[:]) == 1 {
				matched = entry
				found = true
			}
		}
		if !found || matched.disabled {
			return "", zero, ErrProxyAuthInvalid
		}
		return matched.id, gotDigest, nil

	default:
		return "", zero, ErrProxyAuthInvalid
	}
}

// VerifyTunnelSession re-validates a previously authenticated CONNECT tunnel's
// (agentID, tokenDigest) against the current live runtime snapshot so hot-reload
// agent removals, disablements, or token rotations immediately revoke existing
// long-lived keep-alive tunnels.
func (a *AgentAuthenticator) VerifyTunnelSession(agentID string, digest [32]byte) error {
	if a == nil {
		// Auth disabled in current snapshot: allow anonymous or legacy sessions.
		return nil
	}
	if agentID == "" {
		// Tunnel was opened while auth was disabled, then hot-reloaded to require auth.
		return ErrProxyAuthRequired
	}
	entry, exists := a.byID[agentID]
	cmp := subtle.ConstantTimeCompare(entry.digest[:], digest[:])
	if !exists || entry.disabled || cmp != 1 {
		return ErrProxyAuthInvalid
	}
	return nil
}
