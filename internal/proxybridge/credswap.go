package proxybridge

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"

	"agbox/internal/proxypolicy"
)

const (
	credPlaceholderPrefix = "agbox-cred-"
	maxCredStdinBytes     = 512 * 1024
)

// CredentialBinding pairs a guest placeholder with a real host secret and its
// allowlisted HTTPS destinations and target header.
type CredentialBinding struct {
	ID          string   `json:"id"`
	EnvVar      string   `json:"env_var"`
	Placeholder string   `json:"placeholder"`
	Secret      string   `json:"secret"`
	Hosts       []string `json:"hosts"`
	Header      string   `json:"header"`
	Format      string   `json:"format,omitempty"`
}

// GeneratePlaceholder creates a random guest credential placeholder string.
func GeneratePlaceholder() (string, error) {
	var raw [24]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate credential placeholder: %w", err)
	}
	return credPlaceholderPrefix + hex.EncodeToString(raw[:]), nil
}

type compiledSwap struct {
	binding CredentialBinding
	rule    proxypolicy.CredentialSwap
}

// CredentialSwapper enforces host-side HTTPS credential substitution and response echo scrubbing.
type CredentialSwapper struct {
	mu    sync.RWMutex
	swaps []compiledSwap
}

// NewCredentialSwapper compiles a list of CredentialBindings for runtime use.
func NewCredentialSwapper(bindings []CredentialBinding) (*CredentialSwapper, error) {
	if len(bindings) == 0 {
		return &CredentialSwapper{}, nil
	}
	// Compile hosts through proxypolicy.Parse so preset:* and wildcard validation match policy rules.
	p := proxypolicy.DefaultPolicy()
	for _, b := range bindings {
		if strings.TrimSpace(b.Placeholder) == "" || b.Secret == "" {
			return nil, fmt.Errorf("credential binding %q requires non-empty placeholder and secret", b.ID)
		}
		p.CredentialSwaps = append(p.CredentialSwaps, proxypolicy.CredentialSwap{
			ID:     b.ID,
			EnvVar: b.EnvVar,
			Hosts:  b.Hosts,
			Header: b.Header,
			Format: b.Format,
		})
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("marshal credential swap rules: %w", err)
	}
	compiledPolicy, _, err := proxypolicy.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("compile credential swaps: %w", err)
	}
	swaps := make([]compiledSwap, len(bindings))
	for i := range bindings {
		swaps[i] = compiledSwap{
			binding: bindings[i],
			rule:    compiledPolicy.CredentialSwaps[i],
		}
	}
	return &CredentialSwapper{swaps: swaps}, nil
}

// Count returns the number of active host-side credential bindings.
func (cs *CredentialSwapper) Count() int {
	if cs == nil {
		return 0
	}
	cs.mu.RLock()
	defer cs.mu.RUnlock()
	return len(cs.swaps)
}

// HasHost reports whether any active credential binding targets canonHost.
func (cs *CredentialSwapper) HasHost(canonHost string) bool {
	if cs == nil {
		return false
	}
	cs.mu.RLock()
	defer cs.mu.RUnlock()
	for i := range cs.swaps {
		if cs.swaps[i].rule.MatchesHost(canonHost) {
			return true
		}
	}
	return false
}

// ApplyRequest validates placeholder placement and swaps matching HTTPS headers in-place.
// It returns swapped=true when it injects at least one credential into hdr.
func (cs *CredentialSwapper) ApplyRequest(scheme, canonHost, rawPath, rawQuery string, hdr http.Header, body []byte) (bool, error) {
	if cs == nil {
		return false, nil
	}
	cs.mu.RLock()
	defer cs.mu.RUnlock()
	if len(cs.swaps) == 0 {
		return false, nil
	}

	swapped := false
	for i := range cs.swaps {
		sw := &cs.swaps[i]
		ph := sw.binding.Placeholder
		// Never allow a placeholder in the URL path, query string, or request body.
		if strings.Contains(rawPath, ph) || strings.Contains(rawQuery, ph) || bytes.Contains(body, []byte(ph)) {
			return false, fmt.Errorf("credential placeholder %q cannot appear in URL or request body", sw.binding.ID)
		}
		targetHdr := http.CanonicalHeaderKey(sw.binding.Header)
		for k, vals := range hdr {
			canonK := http.CanonicalHeaderKey(k)
			for vi, v := range vals {
				if !strings.Contains(v, ph) {
					continue
				}
				if scheme != "https" {
					return false, fmt.Errorf("credential swap %q requires HTTPS", sw.binding.ID)
				}
				if !sw.rule.MatchesHost(canonHost) {
					return false, fmt.Errorf("credential placeholder %q rejected for host %q", sw.binding.ID, canonHost)
				}
				if canonK != targetHdr {
					return false, fmt.Errorf("credential placeholder %q rejected in header %q", sw.binding.ID, k)
				}
				if err := proxypolicy.ValidateDoubleSlashPath(rawPath); err != nil {
					return false, fmt.Errorf("credential swap %q rejected path: %w", sw.binding.ID, err)
				}
				if sw.binding.Format != "" {
					vals[vi] = strings.ReplaceAll(sw.binding.Format, "{secret}", sw.binding.Secret)
				} else {
					vals[vi] = strings.ReplaceAll(v, ph, sw.binding.Secret)
				}
				swapped = true
			}
		}
	}
	return swapped, nil
}

// ScrubResponse replaces any echoed real secret in response header values and body with its guest placeholder.
// It rejects responses that embed a secret in a header name.
func (cs *CredentialSwapper) ScrubResponse(hdr http.Header, body []byte) ([]byte, bool, error) {
	if cs == nil {
		return body, false, nil
	}
	cs.mu.RLock()
	defer cs.mu.RUnlock()
	if len(cs.swaps) == 0 {
		return body, false, nil
	}

	modified := false
	for i := range cs.swaps {
		sw := &cs.swaps[i]
		sec := sw.binding.Secret
		if len(sec) < 6 {
			continue
		}
		ph := sw.binding.Placeholder
		lowSec := strings.ToLower(sec)
		for k, vals := range hdr {
			if strings.Contains(strings.ToLower(k), lowSec) {
				return nil, false, fmt.Errorf("upstream response embedded secret %q in header name", sw.binding.ID)
			}
			for vi, v := range vals {
				if strings.Contains(v, sec) {
					vals[vi] = strings.ReplaceAll(v, sec, ph)
					modified = true
				}
			}
		}
		secBytes := []byte(sec)
		if len(body) > 0 && bytes.Contains(body, secBytes) {
			body = bytes.ReplaceAll(body, secBytes, []byte(ph))
			modified = true
		}
	}
	return body, modified, nil
}

func readCredentialBindingsStdin(r io.Reader) ([]CredentialBinding, error) {
	if r == nil {
		return nil, nil
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxCredStdinBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read credential swap stdin: %w", err)
	}
	if len(raw) > maxCredStdinBytes {
		return nil, errors.New("credential swap payload exceeds size limit")
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil, nil
	}
	var bindings []CredentialBinding
	if err := json.Unmarshal(raw, &bindings); err != nil {
		return nil, fmt.Errorf("parse credential swap payload: %w", err)
	}
	return bindings, nil
}
