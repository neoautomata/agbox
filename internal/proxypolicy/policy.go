// Package proxypolicy parses, checks, hot-reloads, and evaluates
// structured HTTP and HTTPS proxy policies.
//
// Security properties:
//   - Evaluation follows strict policy deny > policy ask > policy allow >
//     session_deny > session_allow > default_action precedence.
//   - default_action only permits "ask" or "deny" and never "allow".
//   - NormalizePath rejects traversal, backslashes, duplicate slashes, fragments,
//     matrix-parameter traversal, and encoded dot or slash segments.
//   - ClassifyIP always hard-blocks cloud metadata, 0.0.0.0/8, link-local,
//     multicast, and NAT64 addresses.
//   - Reloader opens policy files with O_NOFOLLOW, checks ownership and permissions,
//     and fails closed to DENY-ALL on any I/O, permission, symlink, or parse error.
package proxypolicy

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"agbox/internal/remoteproto"
)

const (
	// PolicyVersion is the supported proxy policy JSON schema version.
	PolicyVersion = 1

	// MaxPolicyFileBytes caps the policy JSON file size read from disk.
	MaxPolicyFileBytes = 512 * 1024

	// MaxPolicyRules caps total rules in one proxy policy file.
	MaxPolicyRules = 500

	// MaxRulePatterns caps regex patterns per rule field.
	MaxRulePatterns = 64

	// MaxPatternBytes caps each regex pattern length to bound compile memory.
	MaxPatternBytes = 1024

	// DefaultMaxRequestBodyBytes is the default per-request body cap (10 MiB).
	DefaultMaxRequestBodyBytes = 10 * 1024 * 1024

	// HardMaxRequestBodyBytes is the upper policy ceiling for request body size (64 MiB).
	HardMaxRequestBodyBytes = 64 * 1024 * 1024

	// DefaultMaxReviewResponseBytes is the default Phase 2 response review buffer cap (2 MiB).
	DefaultMaxReviewResponseBytes = 2 * 1024 * 1024

	// HardMaxReviewResponseBytes is the upper policy ceiling for Phase 2 response buffers (8 MiB).
	HardMaxReviewResponseBytes = 8 * 1024 * 1024

	// DefaultRequestTimeoutSec is the default upstream HTTP request timeout in seconds.
	DefaultRequestTimeoutSec = 300

	// DefaultAskTimeoutSec is the default interactive prompt timeout in seconds.
	DefaultAskTimeoutSec = 120

	// DefaultDetachHoldSec is how long ask requests wait for a reviewer to attach on cold start.
	DefaultDetachHoldSec = 30

	// DefaultMaxConcurrentStreams is the default concurrent proxy stream limit per sandbox.
	DefaultMaxConcurrentStreams = 32

	// HardMaxConcurrentStreams is the upper ceiling for concurrent proxy streams.
	HardMaxConcurrentStreams = 128
)

// Action names the policy decision for a proxy request.
type Action string

const (
	ActionDeny  Action = "deny"
	ActionAsk   Action = "ask"
	ActionAllow Action = "allow"
)

// ResponseReviewMode controls when Phase 2 response review triggers.
type ResponseReviewMode string

const (
	ResponseReviewOff     ResponseReviewMode = "off"
	ResponseReviewAskOnly ResponseReviewMode = "ask_only"
	ResponseReviewAlways  ResponseReviewMode = "always"
)

// TLSMode controls how the proxy handles HTTPS CONNECT requests.
type TLSMode string

const (
	TLSModeMITM        TLSMode = "mitm"
	TLSModePassthrough TLSMode = "passthrough"
)

// Policy holds one checked proxy policy document.
type Policy struct {
	Version         int                `json:"version"`
	Description     string             `json:"description,omitempty"`
	Comment         string             `json:"comment,omitempty"`
	DefaultAction   Action             `json:"default_action,omitempty"`
	ResponseReview  ResponseReviewMode `json:"response_review,omitempty"`
	AllowPrivateIPs bool               `json:"allow_private_ips,omitempty"`
	AllowLoopback   bool               `json:"allow_loopback,omitempty"`
	Limits          Limits             `json:"limits,omitempty"`
	AutoRedact      AutoRedactConfig   `json:"auto_redact,omitempty"`
	CredentialSwaps []CredentialSwap   `json:"credential_swaps,omitempty"`
	Rules           []Rule             `json:"rules,omitempty"`
}

// Limits configures per-policy proxy resource and timeout bounds.
type Limits struct {
	MaxRequestBodyBytes    int `json:"max_request_body_bytes,omitempty"`
	MaxReviewResponseBytes int `json:"max_review_response_bytes,omitempty"`
	RequestTimeoutSec      int `json:"request_timeout_sec,omitempty"`
	AskTimeoutSec          int `json:"ask_timeout_sec,omitempty"`
	DetachHoldSec          int `json:"detach_hold_sec,omitempty"`
	MaxConcurrentStreams   int `json:"max_concurrent_streams,omitempty"`
}

// AutoRedactConfig configures baseline and extra secret redaction patterns for responses.
type AutoRedactConfig struct {
	Enabled       *bool    `json:"enabled,omitempty"`
	ExtraPatterns []string `json:"extra_patterns,omitempty"`
}

// AutoRedactEnabled reports whether the policy enables baseline automatic redaction.
func (c AutoRedactConfig) AutoRedactEnabled() bool {
	if c.Enabled == nil {
		return true
	}
	return *c.Enabled
}

// PathMatcher matches canonical URL paths and optional query restrictions.
type PathMatcher struct {
	Exact          []string `json:"exact,omitempty"`
	Prefix         []string `json:"prefix,omitempty"`
	Patterns       []string `json:"patterns,omitempty"`
	ForbidPatterns []string `json:"forbid_patterns,omitempty"`
	AllowAnyPath   bool     `json:"allow_any_path,omitempty"`

	compiledPatterns []*regexp.Regexp
	compiledForbid   []*regexp.Regexp
}

type hostPattern struct {
	raw        string
	wildcard   bool
	suffix     string
	exact      string
	hasIP      bool
	ip         netip.Addr
	hasPrefix  bool
	prefix     netip.Prefix
	isCatchAll bool
}

// Rule describes one structured proxy policy rule.
type Rule struct {
	ID               string      `json:"id"`
	Description      string      `json:"description,omitempty"`
	Comment          string      `json:"comment,omitempty"`
	Action           Action      `json:"action"`
	ReviewResponse   bool        `json:"review_response,omitempty"`
	TLSMode          TLSMode     `json:"tls_mode,omitempty"`
	Schemes          []string    `json:"schemes,omitempty"`
	Hosts            []string    `json:"hosts"`
	Ports            []int       `json:"ports,omitempty"`
	Methods          []string    `json:"methods,omitempty"`
	Paths            PathMatcher `json:"paths,omitempty"`
	AllowRequestBody bool        `json:"allow_request_body,omitempty"`
	AllowPrivateIPs  bool        `json:"allow_private_ips,omitempty"`
	AllowLoopback    bool        `json:"allow_loopback,omitempty"`

	parsedHosts []hostPattern
}

// SessionRule stores one in-memory session allow or deny entry.
type SessionRule struct {
	Action     Action // ActionAllow or ActionDeny
	Scheme     string // "http", "https", or "" (any)
	Host       string // canonical host or IP
	Port       int    // 0 means default for scheme
	Method     string // uppercase HTTP method, or "" (any)
	PathPrefix string // canonical segment prefix, or "" (any path)
	AllowIP    string // optional approved private or loopback IP
}

// EvalInput holds the structured request fields for Evaluate.
type EvalInput struct {
	Scheme      string
	Method      string
	Host        string
	Port        int
	Path        string
	RawQuery    string
	HasBody     bool
	BodySize    int
	ConnectOnly bool
}

// Decision holds the outcome of evaluating a proxy request against a Policy.
type Decision struct {
	Action          Action
	RuleID          string
	RuleDescription string
	Reason          string
	ExplicitAskRule bool
	ReviewResponse  bool
	TLSMode         TLSMode
	AllowPrivateIPs bool
	AllowLoopback   bool
	ExplicitHostIP  bool
	SessionMatched  bool
}

// DefaultPolicy returns the built-in fail-closed proxy policy when no policy file exists.
func DefaultPolicy() *Policy {
	enabled := true
	return &Policy{
		Version:        PolicyVersion,
		DefaultAction:  ActionAsk,
		ResponseReview: ResponseReviewOff,
		Limits: Limits{
			MaxRequestBodyBytes:    DefaultMaxRequestBodyBytes,
			MaxReviewResponseBytes: DefaultMaxReviewResponseBytes,
			RequestTimeoutSec:      DefaultRequestTimeoutSec,
			AskTimeoutSec:          DefaultAskTimeoutSec,
			DetachHoldSec:          DefaultDetachHoldSec,
			MaxConcurrentStreams:   DefaultMaxConcurrentStreams,
		},
		AutoRedact: AutoRedactConfig{
			Enabled: &enabled,
		},
	}
}

// CanonicalizeHost checks and canonicalizes a requested hostname or IP literal.
// It rejects wildcards, userinfo, control characters, IPv6 zone IDs, and
// non-canonical IPv4 forms (octal, hex, integer, or short-form).
func CanonicalizeHost(raw string) (string, bool, error) {
	h := strings.TrimSpace(raw)
	if h == "" {
		return "", false, errors.New("host must not be empty")
	}
	for i := 0; i < len(h); i++ {
		if h[i] <= 0x20 || h[i] >= 0x7F {
			return "", false, fmt.Errorf("invalid host %q: omit whitespace, control, and non-ASCII characters", raw)
		}
	}
	if strings.ContainsAny(h, "@/?#\\*") {
		return "", false, fmt.Errorf("invalid host %q: unsupported character", raw)
	}
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	if strings.Contains(h, "%") {
		return "", false, fmt.Errorf("invalid host %q: omit IPv6 zone identifiers and percent encoding", raw)
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		addr = addr.Unmap()
		return addr.String(), true, nil
	}
	// Reject non-canonical IPv4 literals (octal, hex, decimal integer, short-form like 127.1).
	if looksLikeNonCanonicalIPv4(h) {
		return "", false, fmt.Errorf("invalid host %q: omit non-canonical IP literals", raw)
	}
	h = strings.ToLower(h)
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 {
		return "", false, fmt.Errorf("invalid host %q: out of length bounds", raw)
	}
	labels := strings.Split(h, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return "", false, fmt.Errorf("invalid host %q: invalid label length", raw)
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return "", false, fmt.Errorf("invalid host %q: label cannot start or end with '-'", raw)
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
			if !ok {
				return "", false, fmt.Errorf("invalid host %q: unsupported character %q", raw, c)
			}
		}
	}
	return h, false, nil
}

func looksLikeNonCanonicalIPv4(h string) bool {
	if strings.Contains(h, ":") {
		return true
	}
	parts := strings.Split(h, ".")
	if len(parts) == 0 || len(parts) > 4 {
		return false
	}
	allNumeric := true
	for _, p := range parts {
		if p == "" {
			return false
		}
		if strings.HasPrefix(p, "0x") || strings.HasPrefix(p, "0X") {
			if _, err := strconv.ParseUint(p[2:], 16, 64); err == nil {
				continue
			}
			allNumeric = false
			break
		}
		if _, err := strconv.ParseUint(p, 10, 64); err == nil {
			continue
		}
		allNumeric = false
		break
	}
	return allNumeric
}

// NormalizePath checks and canonicalizes a URL path to prevent parser differentials.
func NormalizePath(rawPath string) (string, error) {
	if rawPath == "" {
		return "/", nil
	}
	if !strings.HasPrefix(rawPath, "/") {
		return "", fmt.Errorf("invalid path %q: must start with '/'", rawPath)
	}
	for i := 0; i < len(rawPath); i++ {
		c := rawPath[i]
		if c < 0x20 || c == 0x7F {
			return "", fmt.Errorf("invalid path %q: omit control characters", rawPath)
		}
		if c == '#' || c == '\\' {
			return "", fmt.Errorf("invalid path %q: omit '#' and '\\'", rawPath)
		}
	}
	if strings.Contains(rawPath, "//") {
		return "", fmt.Errorf("invalid path %q: omit duplicate slashes", rawPath)
	}
	low := strings.ToLower(rawPath)
	for _, bad := range []string{"%2e", "%2f", "%5c", "%00", "%252e", "%252f", "%255c"} {
		if strings.Contains(low, bad) {
			return "", fmt.Errorf("invalid path %q: omit encoded traversal or delimiter sequences", rawPath)
		}
	}
	segs := strings.Split(rawPath, "/")
	for _, seg := range segs {
		if seg == "." || seg == ".." {
			return "", fmt.Errorf("invalid path %q: omit '.' and '..' segments", rawPath)
		}
		if idx := strings.IndexByte(seg, ';'); idx >= 0 {
			prefix := seg[:idx]
			if prefix == "." || prefix == ".." {
				return "", fmt.Errorf("invalid path %q: omit matrix-parameter traversal", rawPath)
			}
		}
	}
	return rawPath, nil
}

// SegmentPrefixMatches reports whether path matches prefix on a path-segment boundary.
func SegmentPrefixMatches(path, prefix string) bool {
	if prefix == "/" {
		return strings.HasPrefix(path, "/")
	}
	trimmed := strings.TrimSuffix(prefix, "/")
	if path == trimmed || path == trimmed+"/" {
		return true
	}
	return strings.HasPrefix(path, trimmed+"/")
}

// Parse decodes and checks a strict proxy policy JSON document.
func Parse(raw []byte) (*Policy, []string, error) {
	if len(raw) == 0 {
		return nil, nil, errors.New("proxy policy file is empty")
	}
	if len(raw) > MaxPolicyFileBytes {
		return nil, nil, fmt.Errorf("proxy policy file exceeds %d bytes", MaxPolicyFileBytes)
	}
	var p Policy
	if err := remoteproto.DecodeStrict(raw, &p); err != nil {
		return nil, nil, fmt.Errorf("parse proxy policy JSON: %w", err)
	}
	if p.Version != PolicyVersion {
		return nil, nil, fmt.Errorf("unsupported proxy policy version %d (expected %d)", p.Version, PolicyVersion)
	}
	switch p.DefaultAction {
	case "":
		p.DefaultAction = ActionAsk
	case ActionAsk, ActionDeny:
	case ActionAllow:
		return nil, nil, errors.New("proxy policy default_action cannot be 'allow' (use 'ask' or 'deny')")
	default:
		return nil, nil, fmt.Errorf("invalid default_action %q (expected 'ask' or 'deny')", p.DefaultAction)
	}
	switch p.ResponseReview {
	case "":
		p.ResponseReview = ResponseReviewOff
	case ResponseReviewOff, ResponseReviewAskOnly, ResponseReviewAlways:
	default:
		return nil, nil, fmt.Errorf("invalid response_review %q (expected 'off', 'ask_only', or 'always')", p.ResponseReview)
	}
	if err := validateLimits(&p.Limits); err != nil {
		return nil, nil, err
	}
	if _, err := remoteproto.NewRedactor(p.AutoRedact.AutoRedactEnabled(), p.AutoRedact.ExtraPatterns); err != nil {
		return nil, nil, fmt.Errorf("invalid auto_redact: %w", err)
	}
	if len(p.Rules) > MaxPolicyRules {
		return nil, nil, fmt.Errorf("proxy policy has %d rules (limit %d)", len(p.Rules), MaxPolicyRules)
	}
	if len(p.CredentialSwaps) > MaxCredentialSwaps {
		return nil, nil, fmt.Errorf("proxy policy has %d credential_swaps (limit %d)", len(p.CredentialSwaps), MaxCredentialSwaps)
	}

	var warnings []string
	seenSwapIDs := make(map[string]bool, len(p.CredentialSwaps))
	seenSwapEnvs := make(map[string]bool, len(p.CredentialSwaps))
	for i := range p.CredentialSwaps {
		if err := validateAndCompileCredentialSwap(&p.CredentialSwaps[i], i, seenSwapIDs, seenSwapEnvs); err != nil {
			return nil, nil, err
		}
	}
	seenIDs := make(map[string]bool, len(p.Rules))
	for i := range p.Rules {
		w, err := validateAndCompileRule(&p.Rules[i], i, seenIDs)
		if err != nil {
			return nil, nil, err
		}
		warnings = append(warnings, w...)
	}
	return &p, warnings, nil
}

type unifiedEnvelope struct {
	Version     int             `json:"version"`
	Description string          `json:"description,omitempty"`
	Comment     string          `json:"comment,omitempty"`
	Commands    json.RawMessage `json:"commands,omitempty"`
	Proxy       json.RawMessage `json:"proxy,omitempty"`
}

// ParseOrUnified parses either a standalone proxy policy or the proxy section of a unified policy.
func ParseOrUnified(raw []byte) (*Policy, []string, error) {
	if len(raw) == 0 {
		return nil, nil, errors.New("proxy policy file is empty")
	}
	if len(raw) > MaxPolicyFileBytes {
		return nil, nil, fmt.Errorf("proxy policy file exceeds %d bytes", MaxPolicyFileBytes)
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err == nil {
		_, hasCmd := probe["commands"]
		_, hasProxy := probe["proxy"]
		if hasCmd || hasProxy {
			var env unifiedEnvelope
			if err := remoteproto.DecodeStrict(raw, &env); err != nil {
				return nil, nil, fmt.Errorf("parse unified policy JSON: %w", err)
			}
			if env.Version != PolicyVersion {
				return nil, nil, fmt.Errorf("unsupported unified policy version %d (expected %d)", env.Version, PolicyVersion)
			}
			if len(env.Proxy) == 0 || string(bytes.TrimSpace(env.Proxy)) == "null" {
				return DefaultPolicy(), nil, nil
			}
			return Parse(env.Proxy)
		}
	}
	return Parse(raw)
}

func validateLimits(l *Limits) error {
	if l.MaxRequestBodyBytes == 0 {
		l.MaxRequestBodyBytes = DefaultMaxRequestBodyBytes
	} else if l.MaxRequestBodyBytes < 1024 || l.MaxRequestBodyBytes > HardMaxRequestBodyBytes {
		return fmt.Errorf("limits.max_request_body_bytes %d must be between 1024 and %d", l.MaxRequestBodyBytes, HardMaxRequestBodyBytes)
	}
	if l.MaxReviewResponseBytes == 0 {
		l.MaxReviewResponseBytes = DefaultMaxReviewResponseBytes
	} else if l.MaxReviewResponseBytes < 1024 || l.MaxReviewResponseBytes > HardMaxReviewResponseBytes {
		return fmt.Errorf("limits.max_review_response_bytes %d must be between 1024 and %d", l.MaxReviewResponseBytes, HardMaxReviewResponseBytes)
	}
	if l.RequestTimeoutSec == 0 {
		l.RequestTimeoutSec = DefaultRequestTimeoutSec
	} else if l.RequestTimeoutSec < 1 || l.RequestTimeoutSec > 3600 {
		return fmt.Errorf("limits.request_timeout_sec %d must be between 1 and 3600", l.RequestTimeoutSec)
	}
	if l.AskTimeoutSec == 0 {
		l.AskTimeoutSec = DefaultAskTimeoutSec
	} else if l.AskTimeoutSec < 5 || l.AskTimeoutSec > 3600 {
		return fmt.Errorf("limits.ask_timeout_sec %d must be between 5 and 3600", l.AskTimeoutSec)
	}
	if l.DetachHoldSec == 0 {
		l.DetachHoldSec = DefaultDetachHoldSec
	} else if l.DetachHoldSec < 1 || l.DetachHoldSec > 600 {
		return fmt.Errorf("limits.detach_hold_sec %d must be between 1 and 600", l.DetachHoldSec)
	}
	if l.MaxConcurrentStreams == 0 {
		l.MaxConcurrentStreams = DefaultMaxConcurrentStreams
	} else if l.MaxConcurrentStreams < 1 || l.MaxConcurrentStreams > HardMaxConcurrentStreams {
		return fmt.Errorf("limits.max_concurrent_streams %d must be between 1 and %d", l.MaxConcurrentStreams, HardMaxConcurrentStreams)
	}
	return nil
}

func parseHostPattern(raw string, action Action) (hostPattern, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return hostPattern{}, errors.New("host pattern must not be empty")
	}
	if s == "*" {
		if action == ActionAllow {
			return hostPattern{}, errors.New("allow rule cannot use wildcard host '*'")
		}
		return hostPattern{raw: s, isCatchAll: true}, nil
	}
	if strings.Contains(s, "/") {
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			return hostPattern{}, fmt.Errorf("invalid CIDR %q: %w", s, err)
		}
		if pfx.Masked() != pfx {
			return hostPattern{}, fmt.Errorf("non-canonical CIDR %q (use %s)", s, pfx.Masked())
		}
		if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
			pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96).Masked()
		}
		return hostPattern{raw: s, hasPrefix: true, prefix: pfx}, nil
	}
	if strings.HasPrefix(s, "*.") {
		base := s[2:]
		canon, isIP, err := CanonicalizeHost(base)
		if err != nil || isIP || !strings.Contains(canon, ".") {
			return hostPattern{}, fmt.Errorf("invalid wildcard host %q (expected '*.example.com')", s)
		}
		return hostPattern{raw: s, wildcard: true, suffix: "." + canon}, nil
	}
	canon, isIP, err := CanonicalizeHost(s)
	if err != nil {
		return hostPattern{}, err
	}
	if isIP {
		addr, err := netip.ParseAddr(canon)
		if err != nil {
			return hostPattern{}, fmt.Errorf("parse canonical IP %q: %w", canon, err)
		}
		return hostPattern{raw: s, exact: canon, hasIP: true, ip: addr.Unmap()}, nil
	}
	return hostPattern{raw: s, exact: canon}, nil
}

func validateAndCompileRule(r *Rule, idx int, seenIDs map[string]bool) ([]string, error) {
	label := fmt.Sprintf("rule #%d", idx+1)
	if r.ID == "" {
		return nil, fmt.Errorf("%s: missing required field 'id'", label)
	}
	if err := remoteproto.ValidateSafeToken(r.ID); err != nil {
		return nil, fmt.Errorf("%s: invalid id %q: %w", label, r.ID, err)
	}
	if seenIDs[r.ID] {
		return nil, fmt.Errorf("duplicate rule id %q", r.ID)
	}
	seenIDs[r.ID] = true
	label = fmt.Sprintf("rule %q", r.ID)

	switch r.Action {
	case ActionDeny, ActionAsk, ActionAllow:
	default:
		return nil, fmt.Errorf("%s: invalid action %q (expected 'deny', 'ask', or 'allow')", label, r.Action)
	}
	switch r.TLSMode {
	case "":
		r.TLSMode = TLSModeMITM
	case TLSModeMITM, TLSModePassthrough:
	default:
		return nil, fmt.Errorf("%s: invalid tls_mode %q (expected 'mitm' or 'passthrough')", label, r.TLSMode)
	}

	var warnings []string
	if r.TLSMode == TLSModePassthrough {
		if r.Action != ActionAllow {
			return nil, fmt.Errorf("%s: tls_mode='passthrough' is only valid on allow rules", label)
		}
		if r.ReviewResponse {
			return nil, fmt.Errorf("%s: cannot combine tls_mode='passthrough' with review_response=true", label)
		}
		if len(r.Methods) > 0 {
			return nil, fmt.Errorf("%s: cannot combine tls_mode='passthrough' with methods constraints", label)
		}
		if !r.Paths.AllowAnyPath || len(r.Paths.Exact) > 0 || len(r.Paths.Prefix) > 0 || len(r.Paths.Patterns) > 0 {
			return nil, fmt.Errorf("%s: tls_mode='passthrough' requires paths.allow_any_path=true and no path matchers", label)
		}
		warnings = append(warnings, fmt.Sprintf("%s uses tls_mode=passthrough. Path, method, and response inspection are bypassed on shared CDN or reverse-proxy IPs.", label))
	}

	if len(r.Hosts) == 0 {
		return nil, fmt.Errorf("%s: hosts must contain at least one entry", label)
	}
	expandedHosts, err := expandHostPatterns(r.Hosts, r.Action)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", label, err)
	}
	r.parsedHosts = expandedHosts

	for i, s := range r.Schemes {
		low := strings.ToLower(strings.TrimSpace(s))
		if low != "http" && low != "https" {
			return nil, fmt.Errorf("%s: invalid scheme %q (expected 'http' or 'https')", label, s)
		}
		r.Schemes[i] = low
	}

	for _, p := range r.Ports {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("%s: invalid port %d (must be 1..65535)", label, p)
		}
	}

	for i, m := range r.Methods {
		up := strings.ToUpper(strings.TrimSpace(m))
		if up == "" || remoteproto.ValidateSafeToken(up) != nil {
			return nil, fmt.Errorf("%s: invalid HTTP method %q", label, m)
		}
		r.Methods[i] = up
	}

	if len(r.Paths.Patterns) > MaxRulePatterns {
		return nil, fmt.Errorf("%s: paths.patterns exceeds limit %d", label, MaxRulePatterns)
	}
	if len(r.Paths.ForbidPatterns) > MaxRulePatterns {
		return nil, fmt.Errorf("%s: paths.forbid_patterns exceeds limit %d", label, MaxRulePatterns)
	}
	for i, ex := range r.Paths.Exact {
		norm, err := NormalizePath(ex)
		if err != nil {
			return nil, fmt.Errorf("%s: paths.exact[%d]: %w", label, i, err)
		}
		r.Paths.Exact[i] = norm
	}
	for i, pfx := range r.Paths.Prefix {
		norm, err := NormalizePath(pfx)
		if err != nil {
			return nil, fmt.Errorf("%s: paths.prefix[%d]: %w", label, i, err)
		}
		r.Paths.Prefix[i] = norm
	}

	if r.Action == ActionAllow {
		hasPathConstraint := len(r.Paths.Exact) > 0 || len(r.Paths.Prefix) > 0 || len(r.Paths.Patterns) > 0
		if !hasPathConstraint && !r.Paths.AllowAnyPath {
			return nil, fmt.Errorf("%s: allow rule must constrain paths or set paths.allow_any_path=true", label)
		}
	}

	for i, pat := range r.Paths.Patterns {
		if pat == "" || len(pat) > MaxPatternBytes {
			return nil, fmt.Errorf("%s: paths.patterns[%d] has invalid length", label, i)
		}
		re, err := regexp.Compile(`\A(?:` + pat + `)\z`)
		if err != nil {
			return nil, fmt.Errorf("%s: compile paths.patterns[%d]: %w", label, i, err)
		}
		r.Paths.compiledPatterns = append(r.Paths.compiledPatterns, re)
	}
	for i, pat := range r.Paths.ForbidPatterns {
		if pat == "" || len(pat) > MaxPatternBytes {
			return nil, fmt.Errorf("%s: paths.forbid_patterns[%d] has invalid length", label, i)
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, fmt.Errorf("%s: compile paths.forbid_patterns[%d]: %w", label, i, err)
		}
		r.Paths.compiledForbid = append(r.Paths.compiledForbid, re)
	}
	return warnings, nil
}

// DefaultPortForScheme returns 80 for http and 443 for https.
func DefaultPortForScheme(scheme string) int {
	if strings.EqualFold(scheme, "http") {
		return 80
	}
	return 443
}

// EvaluateConnect runs a pre-DNS, pre-MITM host and port check for HTTPS CONNECT.
// It denies immediately if an unconditional host deny matches, or if default_action=deny
// and no allow/ask/session rule can match that host and port.
func EvaluateConnect(p *Policy, rawHost string, port int, sessionRules []SessionRule) Decision {
	if p == nil {
		p = DefaultPolicy()
	}
	canonHost, isIP, err := CanonicalizeHost(rawHost)
	if err != nil {
		return Decision{Action: ActionDeny, Reason: err.Error()}
	}
	if port < 1 || port > 65535 {
		return Decision{Action: ActionDeny, Reason: fmt.Sprintf("invalid port %d", port)}
	}
	var parsedIP netip.Addr
	if isIP {
		var parseErr error
		parsedIP, parseErr = netip.ParseAddr(canonHost)
		if parseErr != nil {
			return Decision{Action: ActionDeny, Reason: fmt.Sprintf("invalid IP %q", canonHost)}
		}
	}

	// 1. Check unconditional host-level deny rules (no path/method restrictions).
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.Action != ActionDeny {
			continue
		}
		if !ruleMatchesScheme(r, "https") || !ruleMatchesHost(r, canonHost, isIP, parsedIP) || !ruleMatchesPort(r, "https", port) {
			continue
		}
		if len(r.Methods) == 0 && isUnconditionalPath(r.Paths) {
			return Decision{
				Action:          ActionDeny,
				RuleID:          r.ID,
				RuleDescription: r.Description,
				Reason:          "matched deny rule " + r.ID,
			}
		}
	}

	// 2. Check if an explicit ask rule matches the host/port (forces MITM, never passthrough).
	hasAskMatch := false
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.Action != ActionAsk {
			continue
		}
		if ruleMatchesScheme(r, "https") && ruleMatchesHost(r, canonHost, isIP, parsedIP) && ruleMatchesPort(r, "https", port) {
			hasAskMatch = true
			break
		}
	}

	// 3. Check if any passthrough allow rule matches (only when no ask/deny rule targets this host).
	hasDenyAny := false
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.Action == ActionDeny && ruleMatchesScheme(r, "https") && ruleMatchesHost(r, canonHost, isIP, parsedIP) && ruleMatchesPort(r, "https", port) {
			hasDenyAny = true
			break
		}
	}
	hasAllowMatch := false
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.Action != ActionAllow {
			continue
		}
		if !ruleMatchesScheme(r, "https") || !ruleMatchesHost(r, canonHost, isIP, parsedIP) || !ruleMatchesPort(r, "https", port) {
			continue
		}
		hasAllowMatch = true
		if r.TLSMode == TLSModePassthrough && !hasDenyAny && !hasAskMatch && p.ResponseReview != ResponseReviewAlways && !p.HasCredentialSwapForHost(canonHost) {
			return Decision{
				Action:          ActionAllow,
				RuleID:          r.ID,
				RuleDescription: r.Description,
				Reason:          "matched passthrough allow rule " + r.ID,
				TLSMode:         TLSModePassthrough,
				AllowPrivateIPs: p.AllowPrivateIPs || r.AllowPrivateIPs,
				AllowLoopback:   p.AllowLoopback || r.AllowLoopback,
				ExplicitHostIP:  isIP && ruleHasExplicitIPMatch(r, parsedIP),
			}
		}
	}

	// 4. Check unconditional session deny rules when no policy rule matched.
	if !hasAllowMatch && !hasAskMatch {
		for _, sr := range sessionRules {
			if sr.Action == ActionDeny && sr.Method == "" && sr.PathPrefix == "" && sessionRuleMatchesHostPort(sr, "https", canonHost, port) {
				return Decision{
					Action:         ActionDeny,
					Reason:         "matched session deny",
					SessionMatched: true,
				}
			}
		}
	}

	// 5. If default_action is deny and nothing can match, reject CONNECT before cert minting.
	if !hasAllowMatch && !hasAskMatch && p.DefaultAction == ActionDeny {
		hasSessionAllow := false
		for _, sr := range sessionRules {
			if sr.Action == ActionAllow && sessionRuleMatchesHostPort(sr, "https", canonHost, port) {
				hasSessionAllow = true
				break
			}
		}
		if !hasSessionAllow {
			return Decision{
				Action: ActionDeny,
				Reason: "default_action=deny",
			}
		}
	}

	return Decision{
		Action:  ActionAsk,
		Reason:  "proceed to MITM request inspection",
		TLSMode: TLSModeMITM,
	}
}

// Evaluate computes the policy decision for an HTTP or decrypted HTTPS request.
// Precedence: policy deny > policy ask > policy allow > session_deny > session_allow > default_action.
func Evaluate(p *Policy, req EvalInput, sessionRules []SessionRule) Decision {
	if p == nil {
		p = DefaultPolicy()
	}
	scheme := strings.ToLower(strings.TrimSpace(req.Scheme))
	if scheme != "http" && scheme != "https" {
		return Decision{Action: ActionDeny, Reason: fmt.Sprintf("unsupported scheme %q", req.Scheme)}
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" || remoteproto.ValidateSafeToken(method) != nil {
		return Decision{Action: ActionDeny, Reason: fmt.Sprintf("invalid HTTP method %q", req.Method)}
	}
	canonHost, isIP, err := CanonicalizeHost(req.Host)
	if err != nil {
		return Decision{Action: ActionDeny, Reason: err.Error()}
	}
	port := req.Port
	if port == 0 {
		port = DefaultPortForScheme(scheme)
	}
	if port < 1 || port > 65535 {
		return Decision{Action: ActionDeny, Reason: fmt.Sprintf("invalid port %d", port)}
	}
	canonPath, err := NormalizePath(req.Path)
	if err != nil {
		return Decision{Action: ActionDeny, Reason: err.Error()}
	}
	if p.Limits.MaxRequestBodyBytes > 0 && req.BodySize > p.Limits.MaxRequestBodyBytes {
		return Decision{
			Action: ActionDeny,
			Reason: fmt.Sprintf("request body %d exceeds policy limit %d", req.BodySize, p.Limits.MaxRequestBodyBytes),
		}
	}

	decodedQuery := decodeQueryForForbid(req.RawQuery)
	var parsedIP netip.Addr
	if isIP {
		var parseErr error
		parsedIP, parseErr = netip.ParseAddr(canonHost)
		if parseErr != nil {
			return Decision{Action: ActionDeny, Reason: fmt.Sprintf("invalid IP %q", canonHost)}
		}
	}

	// 1. Policy deny rules.
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.Action != ActionDeny {
			continue
		}
		if ruleMatchesRequest(r, scheme, method, canonHost, isIP, parsedIP, port, canonPath, decodedQuery) {
			return Decision{
				Action:          ActionDeny,
				RuleID:          r.ID,
				RuleDescription: r.Description,
				Reason:          "matched deny rule " + r.ID,
			}
		}
	}

	// 2. Policy ask rules.
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.Action != ActionAsk {
			continue
		}
		if ruleMatchesRequest(r, scheme, method, canonHost, isIP, parsedIP, port, canonPath, decodedQuery) {
			return Decision{
				Action:          ActionAsk,
				RuleID:          r.ID,
				RuleDescription: r.Description,
				Reason:          "matched ask rule " + r.ID,
				ExplicitAskRule: true,
				ReviewResponse:  r.ReviewResponse || p.ResponseReview == ResponseReviewAlways || p.ResponseReview == ResponseReviewAskOnly,
				TLSMode:         TLSModeMITM,
				AllowPrivateIPs: p.AllowPrivateIPs || r.AllowPrivateIPs,
				AllowLoopback:   p.AllowLoopback || r.AllowLoopback,
				ExplicitHostIP:  isIP && ruleHasExplicitIPMatch(r, parsedIP),
			}
		}
	}

	// 3. Policy allow rules.
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.Action != ActionAllow {
			continue
		}
		if (req.HasBody || req.BodySize > 0) && !r.AllowRequestBody {
			continue
		}
		if ruleMatchesRequest(r, scheme, method, canonHost, isIP, parsedIP, port, canonPath, decodedQuery) {
			return Decision{
				Action:          ActionAllow,
				RuleID:          r.ID,
				RuleDescription: r.Description,
				Reason:          "matched allow rule " + r.ID,
				ReviewResponse:  r.ReviewResponse || p.ResponseReview == ResponseReviewAlways,
				TLSMode:         r.TLSMode,
				AllowPrivateIPs: p.AllowPrivateIPs || r.AllowPrivateIPs,
				AllowLoopback:   p.AllowLoopback || r.AllowLoopback,
				ExplicitHostIP:  isIP && ruleHasExplicitIPMatch(r, parsedIP),
			}
		}
	}

	// 4. Session deny rules (override session allow and default_action).
	for _, sr := range sessionRules {
		if sr.Action != ActionDeny {
			continue
		}
		if sessionRuleMatchesRequest(sr, scheme, method, canonHost, port, canonPath) {
			return Decision{
				Action:         ActionDeny,
				Reason:         "matched session deny",
				SessionMatched: true,
			}
		}
	}

	// 5. Session allow rules.
	for _, sr := range sessionRules {
		if sr.Action != ActionAllow {
			continue
		}
		if sessionRuleMatchesRequest(sr, scheme, method, canonHost, port, canonPath) {
			return Decision{
				Action:          ActionAllow,
				Reason:          "matched session allow",
				ReviewResponse:  p.ResponseReview == ResponseReviewAlways,
				TLSMode:         TLSModeMITM,
				AllowPrivateIPs: p.AllowPrivateIPs,
				AllowLoopback:   p.AllowLoopback,
				SessionMatched:  true,
			}
		}
	}

	// 6. Default action.
	act := p.DefaultAction
	if act == "" {
		act = ActionAsk
	}
	rev := p.ResponseReview == ResponseReviewAlways
	if act == ActionAsk && p.ResponseReview == ResponseReviewAskOnly {
		rev = true
	}
	return Decision{
		Action:          act,
		Reason:          "default_action=" + string(act),
		ReviewResponse:  rev,
		TLSMode:         TLSModeMITM,
		AllowPrivateIPs: p.AllowPrivateIPs,
		AllowLoopback:   p.AllowLoopback,
	}
}

func decodeQueryForForbid(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	decoded, err := url.QueryUnescape(rawQuery)
	if err != nil {
		return rawQuery
	}
	return decoded
}

func isUnconditionalPath(pm PathMatcher) bool {
	return len(pm.Exact) == 0 && len(pm.Prefix) == 0 && len(pm.Patterns) == 0 && len(pm.ForbidPatterns) == 0
}

func ruleMatchesRequest(r *Rule, scheme, method, canonHost string, isIP bool, parsedIP netip.Addr, port int, canonPath, decodedQuery string) bool {
	if !ruleMatchesScheme(r, scheme) {
		return false
	}
	if !ruleMatchesHost(r, canonHost, isIP, parsedIP) {
		return false
	}
	if !ruleMatchesPort(r, scheme, port) {
		return false
	}
	if len(r.Methods) > 0 {
		ok := false
		for _, m := range r.Methods {
			if m == method {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return ruleMatchesPath(&r.Paths, canonPath, decodedQuery)
}

func ruleMatchesScheme(r *Rule, scheme string) bool {
	if len(r.Schemes) == 0 {
		return true
	}
	for _, s := range r.Schemes {
		if s == scheme {
			return true
		}
	}
	return false
}

func ruleMatchesPort(r *Rule, scheme string, port int) bool {
	if len(r.Ports) == 0 {
		return port == DefaultPortForScheme(scheme)
	}
	for _, p := range r.Ports {
		if p == port {
			return true
		}
	}
	return false
}

func ruleMatchesHost(r *Rule, canonHost string, isIP bool, parsedIP netip.Addr) bool {
	for _, hp := range r.parsedHosts {
		if hp.isCatchAll {
			return true
		}
		if hp.hasPrefix {
			if isIP && hp.prefix.Contains(parsedIP.Unmap()) {
				return true
			}
			continue
		}
		if hp.hasIP {
			if isIP && hp.ip == parsedIP.Unmap() {
				return true
			}
			continue
		}
		if hp.wildcard {
			if !isIP && strings.HasSuffix(canonHost, hp.suffix) && len(canonHost) > len(hp.suffix) {
				return true
			}
			continue
		}
		if !isIP && hp.exact == canonHost {
			return true
		}
	}
	return false
}

func ruleHasExplicitIPMatch(r *Rule, ip netip.Addr) bool {
	u := ip.Unmap()
	for _, hp := range r.parsedHosts {
		if hp.hasIP && hp.ip == u {
			return true
		}
		if hp.hasPrefix && hp.prefix.Contains(u) {
			return true
		}
	}
	return false
}

func ruleMatchesPath(pm *PathMatcher, canonPath, decodedQuery string) bool {
	for _, re := range pm.compiledForbid {
		if re.MatchString(canonPath) {
			return false
		}
		if decodedQuery != "" && re.MatchString(decodedQuery) {
			return false
		}
	}
	hasPositive := len(pm.Exact) > 0 || len(pm.Prefix) > 0 || len(pm.compiledPatterns) > 0
	if !hasPositive {
		return true
	}
	for _, ex := range pm.Exact {
		if canonPath == ex {
			return true
		}
	}
	for _, pfx := range pm.Prefix {
		if SegmentPrefixMatches(canonPath, pfx) {
			return true
		}
	}
	for _, re := range pm.compiledPatterns {
		if re.MatchString(canonPath) {
			return true
		}
	}
	return false
}

func sessionRuleMatchesHostPort(sr SessionRule, scheme, canonHost string, port int) bool {
	if sr.Scheme != "" && sr.Scheme != scheme {
		return false
	}
	if sr.Host != canonHost {
		return false
	}
	expectedPort := sr.Port
	if expectedPort == 0 {
		expectedPort = DefaultPortForScheme(scheme)
	}
	return port == expectedPort
}

func sessionRuleMatchesRequest(sr SessionRule, scheme, method, canonHost string, port int, canonPath string) bool {
	if !sessionRuleMatchesHostPort(sr, scheme, canonHost, port) {
		return false
	}
	if sr.Method != "" && sr.Method != method {
		return false
	}
	if sr.PathPrefix != "" && !SegmentPrefixMatches(canonPath, sr.PathPrefix) {
		return false
	}
	return true
}

// IPClass categorizes a resolved IP address for SSRF enforcement.
type IPClass string

const (
	IPClassPublic      IPClass = "public"
	IPClassPrivate     IPClass = "private"
	IPClassLoopback    IPClass = "loopback"
	IPClassHardBlocked IPClass = "hard_blocked"
)

var (
	hardBlockedPrefixes = mustParsePrefixes([]string{
		"0.0.0.0/8",
		"169.254.0.0/16",
		"100.100.100.200/32",
		"168.63.129.16/32",
		"224.0.0.0/4",
		"240.0.0.0/4",
		"::/128",
		"fe80::/10",
		"ff00::/8",
		"64:ff9b::/96",
		"64:ff9b:1::/48",
		"fd00:ec2::254/128",
	})
	privatePrefixes = mustParsePrefixes([]string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"100.64.0.0/10",
		"fc00::/7",
	})
)

func mustParsePrefixes(cidrs []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

// ClassifyIP unmaps IPv4-mapped IPv6 addresses and classifies the IP for SSRF policy.
func ClassifyIP(addr netip.Addr) IPClass {
	if !addr.IsValid() {
		return IPClassHardBlocked
	}
	u := addr.Unmap()
	for _, pfx := range hardBlockedPrefixes {
		if pfx.Contains(u) {
			return IPClassHardBlocked
		}
	}
	if u.IsLoopback() {
		return IPClassLoopback
	}
	for _, pfx := range privatePrefixes {
		if pfx.Contains(u) {
			return IPClassPrivate
		}
	}
	return IPClassPublic
}

// IsDialIPAllowed checks whether the proxy may dial a resolved IP under dec and approved session IPs.
func IsDialIPAllowed(addr netip.Addr, dec Decision, confirmedIPs map[string]bool) (bool, IPClass) {
	u := addr.Unmap()
	cls := ClassifyIP(u)
	switch cls {
	case IPClassPublic:
		return true, cls
	case IPClassHardBlocked:
		return false, cls
	case IPClassPrivate:
		if dec.AllowPrivateIPs || dec.ExplicitHostIP || confirmedIPs[u.String()] {
			return true, cls
		}
		return false, cls
	case IPClassLoopback:
		if dec.AllowLoopback || dec.ExplicitHostIP || confirmedIPs[u.String()] {
			return true, cls
		}
		return false, cls
	default:
		return false, IPClassHardBlocked
	}
}

// StarterPolicyJSON returns a safe starter proxy policy JSON document.
func StarterPolicyJSON() []byte {
	enabled := true
	p := Policy{
		Version:        PolicyVersion,
		Description:    "Starter HTTP and HTTPS proxy policy for agbox",
		Comment:        "Add allow rules for your LLM provider APIs (for example api.anthropic.com, api.openai.com, or generativelanguage.googleapis.com) when running with --net proxy.",
		DefaultAction:  ActionAsk,
		ResponseReview: ResponseReviewOff,
		Limits: Limits{
			MaxRequestBodyBytes:    DefaultMaxRequestBodyBytes,
			MaxReviewResponseBytes: DefaultMaxReviewResponseBytes,
			RequestTimeoutSec:      DefaultRequestTimeoutSec,
			AskTimeoutSec:          DefaultAskTimeoutSec,
			DetachHoldSec:          DefaultDetachHoldSec,
			MaxConcurrentStreams:   DefaultMaxConcurrentStreams,
		},
		AutoRedact: AutoRedactConfig{
			Enabled: &enabled,
		},
		Rules: []Rule{
			{
				ID:          "deny-metadata-hostnames",
				Description: "Always deny cloud metadata hostnames",
				Action:      ActionDeny,
				Hosts:       []string{"metadata.google.internal", "metadata.goog"},
				Paths:       PathMatcher{AllowAnyPath: true},
			},
			{
				ID:          "allow-github-read-example",
				Description: "Example read-only rule for GitHub API (edit or remove as needed)",
				Action:      ActionAsk,
				Schemes:     []string{"https"},
				Hosts:       []string{"api.github.com"},
				Ports:       []int{443},
				Methods:     []string{"GET", "HEAD"},
				Paths: PathMatcher{
					Prefix:         []string{"/repos/"},
					ForbidPatterns: []string{`\.env`},
				},
			},
		},
	}
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		panic(fmt.Sprintf("proxypolicy: marshal starter policy: %v", err))
	}
	return append(raw, '\n')
}

// Reloader tracks a proxy policy file on disk, hot-reloads changes, and fails closed to DENY-ALL on error.
type Reloader struct {
	mu      sync.Mutex
	path    string
	euid    int
	sleepFn func(time.Duration)

	policy    *Policy
	hash      [32]byte
	hasHash   bool
	hasStat   bool
	lastDev   uint64
	lastIno   uint64
	lastSize  int64
	lastMtime time.Time
	lastCtime time.Time
	lastMode  os.FileMode
	denyAll   bool
	lastErr   error
	warnings  []string
}

// NewReloader loads path (when non-empty) or uses DefaultPolicy when path is empty.
func NewReloader(path string, allowRoot bool) (*Reloader, []string, error) {
	_ = allowRoot
	return newReloaderWith(path, os.Geteuid(), time.Sleep)
}

func newReloaderWith(path string, euid int, sleepFn func(time.Duration)) (*Reloader, []string, error) {
	if sleepFn == nil {
		sleepFn = time.Sleep
	}
	r := &Reloader{
		path:    path,
		euid:    euid,
		sleepFn: sleepFn,
	}
	if path == "" {
		r.policy = DefaultPolicy()
		return r, nil, nil
	}
	p, warnings, hash, err := r.loadOnce()
	if err != nil {
		return nil, nil, err
	}
	r.policy = p
	r.hash = hash
	r.hasHash = true
	r.warnings = warnings
	r.recordStatLocked()
	return r, warnings, nil
}

func (r *Reloader) recordStatLocked() {
	info, err := os.Lstat(r.path)
	if err != nil {
		r.hasStat = false
		return
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		r.hasStat = false
		return
	}
	r.lastDev = uint64(st.Dev)
	r.lastIno = st.Ino
	r.lastSize = info.Size()
	r.lastMtime = info.ModTime()
	r.lastCtime = time.Unix(st.Ctim.Sec, st.Ctim.Nsec)
	r.lastMode = info.Mode()
	r.hasStat = true
}

func (r *Reloader) statUnchangedLocked() (bool, error) {
	info, err := os.Lstat(r.path)
	if err != nil {
		return false, err
	}
	if !r.hasStat || r.denyAll || !r.hasHash {
		return false, nil
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false, nil
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != r.euid || info.Mode().Perm()&0o077 != 0 {
		return false, nil
	}
	ctime := time.Unix(st.Ctim.Sec, st.Ctim.Nsec)
	if uint64(st.Dev) != r.lastDev ||
		st.Ino != r.lastIno ||
		info.Size() != r.lastSize ||
		!info.ModTime().Equal(r.lastMtime) ||
		!ctime.Equal(r.lastCtime) ||
		info.Mode() != r.lastMode {
		return false, nil
	}
	// Avoid coarse-clock mtime aliasing if the file changed within the last 50ms.
	if time.Since(ctime) < 50*time.Millisecond {
		return false, nil
	}
	return true, nil
}

// ReloadResult describes the outcome of checking the policy file for updates.
type ReloadResult struct {
	Changed   bool
	DenyAll   bool
	RuleCount int
	HashHex   string
	Warnings  []string
	Err       error
}

// CheckReload checks whether the policy file changed and reloads it atomically.
func (r *Reloader) CheckReload() ReloadResult {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.path == "" {
		return ReloadResult{RuleCount: len(r.policy.Rules)}
	}
	if unchanged, statErr := r.statUnchangedLocked(); statErr != nil {
		return r.enterDenyAllLocked(statErr)
	} else if unchanged {
		return ReloadResult{
			RuleCount: len(r.policy.Rules),
			HashHex:   fmt.Sprintf("%x", r.hash[:6]),
		}
	}
	raw, err := readCheckedPolicyFile(r.path, r.euid)
	if err != nil {
		return r.enterDenyAllLocked(err)
	}
	h := sha256.Sum256(raw)
	if r.hasHash && !r.denyAll && bytes.Equal(h[:], r.hash[:]) {
		r.recordStatLocked()
		return ReloadResult{
			RuleCount: len(r.policy.Rules),
			HashHex:   fmt.Sprintf("%x", h[:6]),
		}
	}
	p, warnings, err := ParseOrUnified(raw)
	if err != nil {
		r.sleepFn(50 * time.Millisecond)
		raw2, rErr := readCheckedPolicyFile(r.path, r.euid)
		if rErr != nil {
			return r.enterDenyAllLocked(rErr)
		}
		h = sha256.Sum256(raw2)
		p, warnings, err = ParseOrUnified(raw2)
		if err != nil {
			return r.enterDenyAllLocked(err)
		}
	}
	wasDenyAll := r.denyAll
	changed := wasDenyAll || !r.hasHash || !bytes.Equal(h[:], r.hash[:])
	r.policy = p
	r.hash = h
	r.hasHash = true
	r.denyAll = false
	r.lastErr = nil
	r.warnings = warnings
	r.recordStatLocked()
	return ReloadResult{
		Changed:   changed,
		DenyAll:   false,
		RuleCount: len(p.Rules),
		HashHex:   fmt.Sprintf("%x", h[:6]),
		Warnings:  warnings,
	}
}

func (r *Reloader) enterDenyAllLocked(err error) ReloadResult {
	changed := !r.denyAll || (r.lastErr == nil) || (r.lastErr.Error() != err.Error())
	r.denyAll = true
	r.lastErr = err
	return ReloadResult{
		Changed: changed,
		DenyAll: true,
		Err:     err,
	}
}

// Current returns the active policy or (nil, true, err) when in fail-closed DENY-ALL state.
func (r *Reloader) Current() (*Policy, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.denyAll {
		return nil, true, r.lastErr
	}
	return r.policy, false, nil
}

// Path returns the configured policy file path.
func (r *Reloader) Path() string {
	return r.path
}

// HashHex returns the short hex SHA-256 of the loaded policy file.
func (r *Reloader) HashHex() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.hasHash {
		return ""
	}
	return fmt.Sprintf("%x", r.hash[:6])
}

// FullHashHex returns the full 64-char hex SHA-256 of the loaded policy file.
func (r *Reloader) FullHashHex() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.hasHash {
		return ""
	}
	return fmt.Sprintf("%x", r.hash[:])
}

func (r *Reloader) loadOnce() (*Policy, []string, [32]byte, error) {
	raw, err := readCheckedPolicyFile(r.path, r.euid)
	if err != nil {
		return nil, nil, [32]byte{}, err
	}
	p, warnings, err := ParseOrUnified(raw)
	if err != nil {
		return nil, nil, [32]byte{}, err
	}
	return p, warnings, sha256.Sum256(raw), nil
}

// LoadCheckedFile reads, checks ownership/permissions/symlinks, and parses a proxy policy file.
func LoadCheckedFile(path string, allowRoot bool) (*Policy, []string, error) {
	_ = allowRoot
	raw, err := readCheckedPolicyFile(path, os.Geteuid())
	if err != nil {
		return nil, nil, err
	}
	return ParseOrUnified(raw)
}

// AppendLiteralRule safely appends a literal allow rule to path with O_NOFOLLOW,
// SHA-256 concurrency check, re-check, fsync, and atomic rename.
// When createIfMissing is true and path does not exist, it creates a new standalone policy file.
func AppendLiteralRule(path, expectedHashHex string, rule Rule, createIfMissing bool) (string, error) {
	if path == "" {
		return "", errors.New("policy file path must not be empty")
	}
	if rule.Action != ActionAllow {
		return "", errors.New("saved rule action must be 'allow'")
	}
	if len(rule.Paths.Patterns) > 0 {
		return "", errors.New("saved literal rule must not contain regex path patterns")
	}
	rule.AllowRequestBody = false

	euid := os.Geteuid()
	var (
		isUnified bool
		env       unifiedEnvelope
		p         *Policy
	)
	raw, err := readCheckedPolicyFile(path, euid)
	if err != nil {
		if createIfMissing && errors.Is(err, os.ErrNotExist) {
			p = DefaultPolicy()
		} else {
			return "", err
		}
	} else {
		sum := sha256.Sum256(raw)
		if expectedHashHex != "" {
			full := fmt.Sprintf("%x", sum[:])
			short := fmt.Sprintf("%x", sum[:6])
			if expectedHashHex != full && expectedHashHex != short {
				return "", errors.New("policy file changed on disk since last load")
			}
		}
		var probe map[string]json.RawMessage
		if json.Unmarshal(raw, &probe) == nil {
			_, hasCmd := probe["commands"]
			_, hasProxy := probe["proxy"]
			if hasCmd || hasProxy {
				isUnified = true
				if err := remoteproto.DecodeStrict(raw, &env); err != nil {
					return "", fmt.Errorf("parse unified policy JSON: %w", err)
				}
				if len(env.Proxy) == 0 || string(bytes.TrimSpace(env.Proxy)) == "null" {
					p = DefaultPolicy()
				} else {
					p, _, err = Parse(env.Proxy)
					if err != nil {
						return "", err
					}
				}
			}
		}
		if !isUnified {
			p, _, err = Parse(raw)
			if err != nil {
				return "", err
			}
		}
	}

	// Ensure unique rule ID.
	existing := make(map[string]bool, len(p.Rules))
	for _, r := range p.Rules {
		existing[r.ID] = true
	}
	baseID := rule.ID
	if baseID == "" {
		baseID = "saved-allow"
	}
	candID := baseID
	for n := 2; existing[candID]; n++ {
		candID = fmt.Sprintf("%s-%d", baseID, n)
	}
	rule.ID = candID
	p.Rules = append(p.Rules, rule)

	// Check the full document before writing.
	proxyBytes, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return "", err
	}
	if _, _, err := Parse(proxyBytes); err != nil {
		return "", fmt.Errorf("validate updated proxy policy: %w", err)
	}

	var outBytes []byte
	if isUnified {
		env.Proxy = json.RawMessage(proxyBytes)
		outBytes, err = json.MarshalIndent(env, "", "  ")
		if err != nil {
			return "", err
		}
	} else {
		outBytes = proxyBytes
	}
	outBytes = append(outBytes, '\n')

	if err := atomicWritePolicyFile(path, outBytes); err != nil {
		return "", err
	}
	newSum := sha256.Sum256(outBytes)
	return fmt.Sprintf("%x", newSum[:6]), nil
}

func atomicWritePolicyFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return err
	}
	tmpPath := filepath.Join(dir, fmt.Sprintf(".%s.tmp.%s", filepath.Base(path), hex.EncodeToString(suffix[:])))
	fd, err := syscall.Open(tmpPath, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return fmt.Errorf("create temporary policy file: %w", err)
	}
	f := os.NewFile(uintptr(fd), tmpPath)
	cleanup := true
	defer func() {
		if cleanup {
			_ = f.Close()          // Ignore close error during error-path cleanup.
			_ = os.Remove(tmpPath) // Ignore remove error during error-path cleanup.
		}
	}()
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("write temporary policy file: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync temporary policy file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temporary policy file: %w", err)
	}
	cleanup = false
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath) // Ignore remove error after a failed rename.
		return fmt.Errorf("replace policy file: %w", err)
	}
	dirFD, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open policy directory for sync: %w", err)
	}
	syncErr := syscall.Fsync(dirFD)
	closeErr := syscall.Close(dirFD)
	if syncErr != nil {
		return fmt.Errorf("sync policy directory: %w", syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close policy directory: %w", closeErr)
	}
	return nil
}

func readCheckedPolicyFile(path string, euid int) ([]byte, error) {
	if path == "" {
		return nil, errors.New("proxy policy file path must not be empty")
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("refusing symlinked proxy policy file %q", path)
		}
		return nil, fmt.Errorf("open proxy policy file %q: %w", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer func() {
		_ = f.Close() // Ignore close error on a read-only descriptor.
	}()

	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return nil, fmt.Errorf("stat proxy policy file %q: %w", path, err)
	}
	if (st.Mode & syscall.S_IFMT) != syscall.S_IFREG {
		return nil, fmt.Errorf("refusing non-regular proxy policy file %q", path)
	}
	if int(st.Uid) != euid {
		return nil, fmt.Errorf("proxy policy file %q owner UID %d does not match current UID %d", path, st.Uid, euid)
	}
	if st.Mode&0o022 != 0 {
		return nil, fmt.Errorf("proxy policy file %q has insecure permissions %04o (remove group and world write bits)", path, st.Mode&0o7777)
	}
	if st.Size > MaxPolicyFileBytes {
		return nil, fmt.Errorf("proxy policy file %q exceeds %d bytes", path, MaxPolicyFileBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxPolicyFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read proxy policy file %q: %w", path, err)
	}
	if len(raw) > MaxPolicyFileBytes {
		return nil, fmt.Errorf("proxy policy file %q exceeds %d bytes", path, MaxPolicyFileBytes)
	}
	return raw, nil
}
