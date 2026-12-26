package proxypolicy

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"agbox/internal/remoteproto"
)

// MaxCredentialSwaps caps the number of credential swap rules in one proxy policy.
const MaxCredentialSwaps = 64

var egressPresets = map[string][]string{
	"anthropic": {"api.anthropic.com"},
	"cargo":     {"crates.io", "index.crates.io", "static.crates.io"},
	"github": {
		"github.com",
		"api.github.com",
		"codeload.github.com",
		"objects.githubusercontent.com",
		"raw.githubusercontent.com",
		"release-assets.githubusercontent.com",
	},
	"go":       {"proxy.golang.org", "sum.golang.org"},
	"google":   {"generativelanguage.googleapis.com", "oauth2.googleapis.com"},
	"npm":      {"registry.npmjs.org", "registry.yarnpkg.com"},
	"openai":   {"api.openai.com"},
	"pypi":     {"pypi.org", "files.pythonhosted.org"},
	"rubygems": {"rubygems.org", "index.rubygems.org"},
}

var forbiddenSwapHeaders = map[string]bool{
	"host":                true,
	"connection":          true,
	"keep-alive":          true,
	"content-length":      true,
	"transfer-encoding":   true,
	"te":                  true,
	"trailer":             true,
	"upgrade":             true,
	"proxy-authorization": true,
	"proxy-connection":    true,
}

// PresetNames returns the sorted list of supported egress preset names.
func PresetNames() []string {
	names := make([]string, 0, len(egressPresets))
	for k := range egressPresets {
		names = append(names, k)
	}
	slices.Sort(names)
	return names
}

// PresetHosts returns a copy of the canonical hosts for the named preset.
func PresetHosts(name string) ([]string, bool) {
	hosts, ok := egressPresets[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return nil, false
	}
	out := make([]string, len(hosts))
	copy(out, hosts)
	return out, true
}

func expandHostPatterns(hosts []string, action Action) ([]hostPattern, error) {
	var out []hostPattern
	for _, raw := range hosts {
		s := strings.TrimSpace(raw)
		if strings.HasPrefix(s, "preset:") {
			name := strings.TrimPrefix(s, "preset:")
			expanded, ok := PresetHosts(name)
			if !ok {
				return nil, fmt.Errorf("unknown egress preset %q (available: %s)", name, strings.Join(PresetNames(), ", "))
			}
			for _, h := range expanded {
				hp, err := parseHostPattern(h, action)
				if err != nil {
					return nil, err
				}
				out = append(out, hp)
			}
			continue
		}
		hp, err := parseHostPattern(s, action)
		if err != nil {
			return nil, err
		}
		out = append(out, hp)
	}
	return out, nil
}

// CredentialSwap defines one host-side HTTPS credential swap rule.
// The guest receives a random placeholder in EnvVar, and proxybridge substitutes
// the real host secret only in Header on allowlisted HTTPS Hosts.
type CredentialSwap struct {
	ID       string   `json:"id"`
	EnvVar   string   `json:"env_var"`
	Hosts    []string `json:"hosts"`
	Header   string   `json:"header"`
	Format   string   `json:"format,omitempty"`
	Required bool     `json:"required,omitempty"`

	parsedHosts []hostPattern
}

// MatchesHost reports whether canonHost matches this credential swap's allowlist.
func (c *CredentialSwap) MatchesHost(canonHost string) bool {
	if c == nil || canonHost == "" {
		return false
	}
	parsedIP, err := netip.ParseAddr(canonHost)
	isIP := err == nil
	if isIP {
		parsedIP = parsedIP.Unmap()
	}
	return ruleMatchesHost(&Rule{parsedHosts: c.parsedHosts}, canonHost, isIP, parsedIP)
}

// HasCredentialSwapForHost reports whether any configured credential swap targets canonHost.
func (p *Policy) HasCredentialSwapForHost(canonHost string) bool {
	if p == nil || len(p.CredentialSwaps) == 0 {
		return false
	}
	for i := range p.CredentialSwaps {
		if p.CredentialSwaps[i].MatchesHost(canonHost) {
			return true
		}
	}
	return false
}

func isValidEnvVarName(name string) bool {
	if len(name) == 0 || len(name) > 128 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isLetter := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 {
			if !isLetter {
				return false
			}
		} else if !isLetter && !isDigit {
			return false
		}
	}
	return true
}

func isValidHeaderName(name string) bool {
	if len(name) == 0 || len(name) > 128 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c <= 0x20 || c >= 0x7F || c == ':' {
			return false
		}
	}
	return true
}

func validateAndCompileCredentialSwap(c *CredentialSwap, idx int, seenIDs, seenEnvs map[string]bool) error {
	label := fmt.Sprintf("credential_swaps[%d]", idx)
	if c.ID == "" {
		return fmt.Errorf("%s: missing required field 'id'", label)
	}
	if err := remoteproto.ValidateSafeToken(c.ID); err != nil {
		return fmt.Errorf("%s: invalid id %q: %w", label, c.ID, err)
	}
	if seenIDs[c.ID] {
		return fmt.Errorf("duplicate credential_swap id %q", c.ID)
	}
	seenIDs[c.ID] = true
	label = fmt.Sprintf("credential_swap %q", c.ID)

	if !isValidEnvVarName(c.EnvVar) {
		return fmt.Errorf("%s: invalid env_var %q", label, c.EnvVar)
	}
	if seenEnvs[c.EnvVar] {
		return fmt.Errorf("%s: duplicate env_var %q", label, c.EnvVar)
	}
	seenEnvs[c.EnvVar] = true

	if len(c.Hosts) == 0 {
		return fmt.Errorf("%s: hosts must contain at least one entry", label)
	}
	parsed, err := expandHostPatterns(c.Hosts, ActionAllow)
	if err != nil {
		return fmt.Errorf("%s: %w", label, err)
	}
	c.parsedHosts = parsed

	c.Header = strings.TrimSpace(c.Header)
	if !isValidHeaderName(c.Header) {
		return fmt.Errorf("%s: invalid header name %q", label, c.Header)
	}
	if forbiddenSwapHeaders[strings.ToLower(c.Header)] {
		return fmt.Errorf("%s: header %q cannot be used for credential swap", label, c.Header)
	}
	if c.Format != "" {
		if !strings.Contains(c.Format, "{secret}") {
			return fmt.Errorf("%s: format must contain '{secret}'", label)
		}
		if strings.ContainsAny(c.Format, "\r\n") {
			return fmt.Errorf("%s: format must not contain line breaks", label)
		}
	}
	return nil
}

// FieldChange describes one top-level policy field change.
type FieldChange struct {
	Field   string `json:"field"`
	Before  string `json:"before"`
	After   string `json:"after"`
	Expands bool   `json:"expands"`
}

// RuleDiff describes one added, removed, or modified proxy rule.
type RuleDiff struct {
	Kind    string `json:"kind"` // "added", "removed", "changed"
	ID      string `json:"id"`
	Summary string `json:"summary"`
	Expands bool   `json:"expands"`
}

// PolicyDiff summarizes differences between two proxy policies.
type PolicyDiff struct {
	FieldChanges  []FieldChange `json:"field_changes,omitempty"`
	RuleDiffs     []RuleDiff    `json:"rule_diffs,omitempty"`
	SwapDiffs     []RuleDiff    `json:"swap_diffs,omitempty"`
	HasChanges    bool          `json:"has_changes"`
	ExpandsAccess bool          `json:"expands_access"`
}

// DiffPolicies compares oldP and newP and reports whether newP expands access.
func DiffPolicies(oldP, newP *Policy) PolicyDiff {
	if oldP == nil {
		oldP = DefaultPolicy()
	}
	if newP == nil {
		newP = DefaultPolicy()
	}
	var diff PolicyDiff

	if oldP.DefaultAction != newP.DefaultAction {
		exp := oldP.DefaultAction == ActionDeny && newP.DefaultAction != ActionDeny
		diff.FieldChanges = append(diff.FieldChanges, FieldChange{
			Field:   "default_action",
			Before:  string(oldP.DefaultAction),
			After:   string(newP.DefaultAction),
			Expands: exp,
		})
		if exp {
			diff.ExpandsAccess = true
		}
	}
	if oldP.ResponseReview != newP.ResponseReview {
		exp := reviewRank(newP.ResponseReview) < reviewRank(oldP.ResponseReview)
		diff.FieldChanges = append(diff.FieldChanges, FieldChange{
			Field:   "response_review",
			Before:  string(oldP.ResponseReview),
			After:   string(newP.ResponseReview),
			Expands: exp,
		})
		if exp {
			diff.ExpandsAccess = true
		}
	}
	if oldP.AllowPrivateIPs != newP.AllowPrivateIPs {
		exp := !oldP.AllowPrivateIPs && newP.AllowPrivateIPs
		diff.FieldChanges = append(diff.FieldChanges, FieldChange{
			Field:   "allow_private_ips",
			Before:  fmt.Sprintf("%t", oldP.AllowPrivateIPs),
			After:   fmt.Sprintf("%t", newP.AllowPrivateIPs),
			Expands: exp,
		})
		if exp {
			diff.ExpandsAccess = true
		}
	}
	if oldP.AllowLoopback != newP.AllowLoopback {
		exp := !oldP.AllowLoopback && newP.AllowLoopback
		diff.FieldChanges = append(diff.FieldChanges, FieldChange{
			Field:   "allow_loopback",
			Before:  fmt.Sprintf("%t", oldP.AllowLoopback),
			After:   fmt.Sprintf("%t", newP.AllowLoopback),
			Expands: exp,
		})
		if exp {
			diff.ExpandsAccess = true
		}
	}
	if oldP.Limits != newP.Limits {
		exp := newP.Limits.MaxRequestBodyBytes > oldP.Limits.MaxRequestBodyBytes ||
			newP.Limits.MaxConcurrentStreams > oldP.Limits.MaxConcurrentStreams
		before, after := formatChangedLimits(oldP.Limits, newP.Limits)
		diff.FieldChanges = append(diff.FieldChanges, FieldChange{
			Field:   "limits",
			Before:  before,
			After:   after,
			Expands: exp,
		})
		if exp {
			diff.ExpandsAccess = true
		}
	}
	oldRedactEnabled := oldP.AutoRedact.AutoRedactEnabled()
	newRedactEnabled := newP.AutoRedact.AutoRedactEnabled()
	if oldRedactEnabled != newRedactEnabled || !slicesEqual(oldP.AutoRedact.ExtraPatterns, newP.AutoRedact.ExtraPatterns) {
		removedPattern := false
		for _, pat := range oldP.AutoRedact.ExtraPatterns {
			if !slices.Contains(newP.AutoRedact.ExtraPatterns, pat) {
				removedPattern = true
				break
			}
		}
		exp := (oldRedactEnabled && !newRedactEnabled) || removedPattern
		diff.FieldChanges = append(diff.FieldChanges, FieldChange{
			Field:   "auto_redact",
			Before:  formatAutoRedact(oldRedactEnabled, oldP.AutoRedact.ExtraPatterns),
			After:   formatAutoRedact(newRedactEnabled, newP.AutoRedact.ExtraPatterns),
			Expands: exp,
		})
		if exp {
			diff.ExpandsAccess = true
		}
	}

	oldRules := make(map[string]Rule, len(oldP.Rules))
	for _, r := range oldP.Rules {
		oldRules[r.ID] = r
	}
	newRules := make(map[string]Rule, len(newP.Rules))
	for _, r := range newP.Rules {
		newRules[r.ID] = r
	}

	for _, r := range newP.Rules {
		prev, existed := oldRules[r.ID]
		if !existed {
			exp := r.Action != ActionDeny
			diff.RuleDiffs = append(diff.RuleDiffs, RuleDiff{
				Kind:    "added",
				ID:      r.ID,
				Summary: fmt.Sprintf("%s hosts=%s", r.Action, strings.Join(r.Hosts, ",")),
				Expands: exp,
			})
			if exp {
				diff.ExpandsAccess = true
			}
			continue
		}
		if !rulesStructEqual(prev, r) {
			exp := actionRank(r.Action) > actionRank(prev.Action) ||
				!slicesEqual(prev.Hosts, r.Hosts) ||
				!slicesEqual(prev.Methods, r.Methods) ||
				!slicesEqual(prev.Schemes, r.Schemes) ||
				!slicesEqual(prev.Ports, r.Ports) ||
				(!prev.AllowRequestBody && r.AllowRequestBody) ||
				(prev.ReviewResponse && !r.ReviewResponse) ||
				(!prev.AllowPrivateIPs && r.AllowPrivateIPs) ||
				(!prev.AllowLoopback && r.AllowLoopback) ||
				(prev.TLSMode != r.TLSMode && r.TLSMode == TLSModePassthrough) ||
				!pathMatchersEqual(prev.Paths, r.Paths)
			diff.RuleDiffs = append(diff.RuleDiffs, RuleDiff{
				Kind:    "changed",
				ID:      r.ID,
				Summary: fmt.Sprintf("%s -> %s hosts=%s", prev.Action, r.Action, strings.Join(r.Hosts, ",")),
				Expands: exp,
			})
			if exp {
				diff.ExpandsAccess = true
			}
		}
	}
	for _, r := range oldP.Rules {
		if _, exists := newRules[r.ID]; !exists {
			exp := r.Action == ActionDeny
			diff.RuleDiffs = append(diff.RuleDiffs, RuleDiff{
				Kind:    "removed",
				ID:      r.ID,
				Summary: fmt.Sprintf("%s hosts=%s", r.Action, strings.Join(r.Hosts, ",")),
				Expands: exp,
			})
			if exp {
				diff.ExpandsAccess = true
			}
		}
	}

	oldSwaps := make(map[string]CredentialSwap, len(oldP.CredentialSwaps))
	for _, s := range oldP.CredentialSwaps {
		oldSwaps[s.ID] = s
	}
	newSwaps := make(map[string]CredentialSwap, len(newP.CredentialSwaps))
	for _, s := range newP.CredentialSwaps {
		newSwaps[s.ID] = s
	}
	for _, s := range newP.CredentialSwaps {
		prev, existed := oldSwaps[s.ID]
		if !existed {
			diff.SwapDiffs = append(diff.SwapDiffs, RuleDiff{
				Kind:    "added",
				ID:      s.ID,
				Summary: fmt.Sprintf("env=%s header=%s hosts=%s", s.EnvVar, s.Header, strings.Join(s.Hosts, ",")),
				Expands: true,
			})
			diff.ExpandsAccess = true
			continue
		}
		if prev.EnvVar != s.EnvVar || prev.Header != s.Header || prev.Format != s.Format || !slicesEqual(prev.Hosts, s.Hosts) {
			diff.SwapDiffs = append(diff.SwapDiffs, RuleDiff{
				Kind:    "changed",
				ID:      s.ID,
				Summary: fmt.Sprintf("env=%s header=%s hosts=%s", s.EnvVar, s.Header, strings.Join(s.Hosts, ",")),
				Expands: true,
			})
			diff.ExpandsAccess = true
		}
	}
	for _, s := range oldP.CredentialSwaps {
		if _, exists := newSwaps[s.ID]; !exists {
			diff.SwapDiffs = append(diff.SwapDiffs, RuleDiff{
				Kind:    "removed",
				ID:      s.ID,
				Summary: fmt.Sprintf("env=%s header=%s", s.EnvVar, s.Header),
				Expands: false,
			})
		}
	}

	diff.HasChanges = len(diff.FieldChanges) > 0 || len(diff.RuleDiffs) > 0 || len(diff.SwapDiffs) > 0
	return diff
}

// FormatDiff renders a human-readable summary of PolicyDiff.
func FormatDiff(diff PolicyDiff) string {
	if !diff.HasChanges {
		return "No policy changes.\n"
	}
	var sb strings.Builder
	for _, fc := range diff.FieldChanges {
		fmt.Fprintf(&sb, "~ %s: %s -> %s\n", fc.Field, fc.Before, fc.After)
	}
	for _, rd := range diff.RuleDiffs {
		prefix := "~"
		switch rd.Kind {
		case "added":
			prefix = "+"
		case "removed":
			prefix = "-"
		}
		fmt.Fprintf(&sb, "%s rule %s (%s)\n", prefix, rd.ID, rd.Summary)
	}
	for _, sd := range diff.SwapDiffs {
		prefix := "~"
		switch sd.Kind {
		case "added":
			prefix = "+"
		case "removed":
			prefix = "-"
		}
		fmt.Fprintf(&sb, "%s credential_swap %s (%s)\n", prefix, sd.ID, sd.Summary)
	}
	if diff.ExpandsAccess {
		sb.WriteString("Impact: expands access\n")
	} else {
		sb.WriteString("Impact: tightens or preserves access\n")
	}
	return sb.String()
}

func reviewRank(m ResponseReviewMode) int {
	switch m {
	case ResponseReviewAlways:
		return 2
	case ResponseReviewAskOnly:
		return 1
	default:
		return 0
	}
}

func actionRank(a Action) int {
	switch a {
	case ActionAllow:
		return 2
	case ActionAsk:
		return 1
	default:
		return 0
	}
}

func slicesEqual[T comparable](a, b []T) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func formatChangedLimits(oldL, newL Limits) (string, string) {
	var before, after []string
	add := func(name string, ov, nv int) {
		if ov != nv {
			before = append(before, fmt.Sprintf("%s=%d", name, ov))
			after = append(after, fmt.Sprintf("%s=%d", name, nv))
		}
	}
	add("body", oldL.MaxRequestBodyBytes, newL.MaxRequestBodyBytes)
	add("review_resp", oldL.MaxReviewResponseBytes, newL.MaxReviewResponseBytes)
	add("req_timeout", oldL.RequestTimeoutSec, newL.RequestTimeoutSec)
	add("ask_timeout", oldL.AskTimeoutSec, newL.AskTimeoutSec)
	add("detach_hold", oldL.DetachHoldSec, newL.DetachHoldSec)
	add("streams", oldL.MaxConcurrentStreams, newL.MaxConcurrentStreams)
	return strings.Join(before, " "), strings.Join(after, " ")
}

func formatAutoRedact(enabled bool, patterns []string) string {
	return fmt.Sprintf("enabled=%t extra_patterns=[%s]", enabled, strings.Join(patterns, ","))
}

func pathMatchersEqual(a, b PathMatcher) bool {
	return slicesEqual(a.Exact, b.Exact) &&
		slicesEqual(a.Prefix, b.Prefix) &&
		slicesEqual(a.Patterns, b.Patterns) &&
		slicesEqual(a.ForbidPatterns, b.ForbidPatterns) &&
		a.AllowAnyPath == b.AllowAnyPath
}

func rulesStructEqual(a, b Rule) bool {
	if a.ID != b.ID || a.Action != b.Action || a.ReviewResponse != b.ReviewResponse ||
		a.TLSMode != b.TLSMode || a.AllowRequestBody != b.AllowRequestBody ||
		a.AllowPrivateIPs != b.AllowPrivateIPs || a.AllowLoopback != b.AllowLoopback {
		return false
	}
	if !slicesEqual(a.Schemes, b.Schemes) || !slicesEqual(a.Hosts, b.Hosts) ||
		!slicesEqual(a.Ports, b.Ports) || !slicesEqual(a.Methods, b.Methods) {
		return false
	}
	return pathMatchersEqual(a.Paths, b.Paths)
}

// ValidateDoubleSlashPath rejects paths containing double slashes, encoded slashes,
// backslashes, or fullwidth slash lookalikes before injecting credentials.
func ValidateDoubleSlashPath(rawPath string) error {
	if strings.Contains(rawPath, "//") || strings.Contains(rawPath, "\\") {
		return errors.New("path contains double slash or backslash")
	}
	low := strings.ToLower(rawPath)
	if strings.Contains(low, "%2f") || strings.Contains(low, "%5c") ||
		strings.Contains(low, "%ef%bc%8f") || strings.Contains(low, "%ef%bc%bc") {
		return errors.New("path contains encoded slash or backslash")
	}
	if strings.ContainsRune(rawPath, '\uFF0F') || strings.ContainsRune(rawPath, '\uFF3C') {
		return errors.New("path contains fullwidth slash or backslash")
	}
	return nil
}
