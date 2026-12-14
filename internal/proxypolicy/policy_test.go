package proxypolicy

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCanonicalizeHost(t *testing.T) {
	valid := []struct {
		in   string
		want string
		isIP bool
	}{
		{"API.GitHub.COM.", "api.github.com", false},
		{"example.com", "example.com", false},
		{"93.184.216.34", "93.184.216.34", true},
		{"[2001:db8::1]", "2001:db8::1", true},
		{"::ffff:10.0.0.1", "10.0.0.1", true},
	}
	for _, tc := range valid {
		got, isIP, err := CanonicalizeHost(tc.in)
		if err != nil {
			t.Fatalf("CanonicalizeHost(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want || isIP != tc.isIP {
			t.Errorf("CanonicalizeHost(%q) = (%q, %v), want (%q, %v)", tc.in, got, isIP, tc.want, tc.isIP)
		}
	}

	invalid := []string{
		"",
		"*.example.com",
		"user@example.com",
		"0177.0.0.1",
		"0x7f000001",
		"2130706433",
		"127.1",
		"[fe80::1%25eth0]",
		"bad host",
		"bad\nhost",
		"-bad.example.com",
	}
	for _, in := range invalid {
		if _, _, err := CanonicalizeHost(in); err == nil {
			t.Errorf("CanonicalizeHost(%q) succeeded, expected error", in)
		}
	}
}

func TestNormalizePathAndSegmentPrefix(t *testing.T) {
	if p, err := NormalizePath(""); err != nil || p != "/" {
		t.Fatalf("NormalizePath('') = (%q, %v)", p, err)
	}
	if p, err := NormalizePath("/repos/myorg/myrepo"); err != nil || p != "/repos/myorg/myrepo" {
		t.Fatalf("NormalizePath valid failed: (%q, %v)", p, err)
	}
	badPaths := []string{
		"relative/path",
		"/repos/myorg/../other",
		"/repos/myorg/%2e%2e/other",
		"/repos/myorg/%2E%2E/other",
		"/repos/myorg/%2fother",
		"/repos/myorg/%252e%252e/other",
		"/repos/myorg/..;/other",
		"/repos/myorg//other",
		"/repos/myorg\\other",
		"/repos/myorg/%5cother",
		"/repos/myorg#frag",
		"/repos/myorg\x00evil",
	}
	for _, bp := range badPaths {
		if _, err := NormalizePath(bp); err == nil {
			t.Errorf("NormalizePath(%q) succeeded, expected error", bp)
		}
	}

	if !SegmentPrefixMatches("/repos/myorg", "/repos/myorg") {
		t.Error("expected exact segment match")
	}
	if !SegmentPrefixMatches("/repos/myorg/issues", "/repos/myorg") {
		t.Error("expected child segment match")
	}
	if SegmentPrefixMatches("/repos/myorg-evil/issues", "/repos/myorg") {
		t.Error("segment prefix must not match sibling prefix /repos/myorg-evil")
	}
}

func TestEvaluatePrecedenceAndMatchers(t *testing.T) {
	raw := []byte(`{
		"version": 1,
		"default_action": "ask",
		"rules": [
			{
				"id": "deny-evil-path",
				"action": "deny",
				"hosts": ["api.github.com"],
				"paths": {"prefix": ["/repos/myorg/secrets"]}
			},
			{
				"id": "ask-post",
				"action": "ask",
				"hosts": ["api.github.com"],
				"methods": ["POST"],
				"paths": {"allow_any_path": true}
			},
			{
				"id": "allow-github-read",
				"action": "allow",
				"schemes": ["https"],
				"hosts": ["api.github.com"],
				"ports": [443],
				"methods": ["GET", "HEAD"],
				"paths": {
					"prefix": ["/repos/myorg"],
					"forbid_patterns": ["\\.env"]
				}
			},
			{
				"id": "allow-private-cidr",
				"action": "allow",
				"hosts": ["10.20.0.0/16"],
				"ports": [8080],
				"paths": {"allow_any_path": true}
			}
		]
	}`)
	p, _, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	// Deny beats allow.
	d := Evaluate(p, EvalInput{Scheme: "https", Method: "GET", Host: "api.github.com", Port: 443, Path: "/repos/myorg/secrets/key"}, nil)
	if d.Action != ActionDeny || d.RuleID != "deny-evil-path" {
		t.Fatalf("expected deny-evil-path, got %+v", d)
	}

	// Forbid pattern checked on decoded query string too.
	d = Evaluate(p, EvalInput{Scheme: "https", Method: "GET", Host: "api.github.com", Port: 443, Path: "/repos/myorg/file", RawQuery: "name=%2eenv"}, nil)
	if d.Action != ActionAsk {
		t.Fatalf("expected forbid_patterns to block allow on query .env, got %+v", d)
	}

	// Segment boundary blocks /repos/myorg-evil.
	d = Evaluate(p, EvalInput{Scheme: "https", Method: "GET", Host: "api.github.com", Port: 443, Path: "/repos/myorg-evil/file"}, nil)
	if d.Action != ActionAsk {
		t.Fatalf("expected segment boundary to prevent allow, got %+v", d)
	}

	// Valid allow.
	d = Evaluate(p, EvalInput{Scheme: "https", Method: "GET", Host: "api.github.com", Port: 443, Path: "/repos/myorg/pulls"}, nil)
	if d.Action != ActionAllow || d.RuleID != "allow-github-read" {
		t.Fatalf("expected allow-github-read, got %+v", d)
	}

	// Explicit ask sets ExplicitAskRule and beats session allow/deny.
	sessions := []SessionRule{
		{Action: ActionAllow, Scheme: "https", Host: "api.github.com", Port: 443, Method: "POST"},
		{Action: ActionDeny, Scheme: "https", Host: "other.example.com", Port: 443},
		{Action: ActionAllow, Scheme: "https", Host: "other.example.com", Port: 443},
	}
	d = Evaluate(p, EvalInput{Scheme: "https", Method: "POST", Host: "api.github.com", Port: 443, Path: "/repos/myorg/issues"}, sessions)
	if d.Action != ActionAsk || !d.ExplicitAskRule {
		t.Fatalf("expected explicit ask rule to beat session allow, got %+v", d)
	}

	// Session deny beats session allow.
	d = Evaluate(p, EvalInput{Scheme: "https", Method: "GET", Host: "other.example.com", Port: 443, Path: "/"}, sessions)
	if d.Action != ActionDeny || !d.SessionMatched {
		t.Fatalf("expected session deny to beat session allow, got %+v", d)
	}

	// Explicit private CIDR sets ExplicitHostIP.
	d = Evaluate(p, EvalInput{Scheme: "http", Method: "GET", Host: "10.20.1.5", Port: 8080, Path: "/health"}, nil)
	if d.Action != ActionAllow || !d.ExplicitHostIP {
		t.Fatalf("expected allow with ExplicitHostIP, got %+v", d)
	}
}

func TestClassifyIPAndDialAllowed(t *testing.T) {
	cases := []struct {
		ip   string
		want IPClass
	}{
		{"93.184.216.34", IPClassPublic},
		{"10.0.0.5", IPClassPrivate},
		{"192.168.1.10", IPClassPrivate},
		{"::ffff:10.0.0.1", IPClassPrivate},
		{"127.0.0.1", IPClassLoopback},
		{"::1", IPClassLoopback},
		{"169.254.169.254", IPClassHardBlocked},
		{"::ffff:169.254.169.254", IPClassHardBlocked},
		{"100.100.100.200", IPClassHardBlocked},
		{"168.63.129.16", IPClassHardBlocked},
		{"fd00:ec2::254", IPClassHardBlocked},
		{"64:ff9b::169.254.169.254", IPClassHardBlocked},
		{"0.0.0.0", IPClassHardBlocked},
	}
	for _, tc := range cases {
		addr := netip.MustParseAddr(tc.ip)
		if got := ClassifyIP(addr); got != tc.want {
			t.Errorf("ClassifyIP(%s) = %s, want %s", tc.ip, got, tc.want)
		}
	}

	// Metadata stays hard-blocked even if AllowPrivateIPs and AllowLoopback are true.
	dec := Decision{AllowPrivateIPs: true, AllowLoopback: true}
	if ok, _ := IsDialIPAllowed(netip.MustParseAddr("169.254.169.254"), dec, map[string]bool{"169.254.169.254": true}); ok {
		t.Error("cloud metadata must remain hard-blocked")
	}
	if ok, _ := IsDialIPAllowed(netip.MustParseAddr("10.0.0.5"), Decision{}, map[string]bool{"10.0.0.5": true}); !ok {
		t.Error("confirmed private IP should be allowed")
	}
}

func TestUnifiedPolicyAndReloaderAndAppend(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	unified := `{
  "version": 1,
  "commands": {
    "version": 1,
    "default_action": "ask"
  },
  "proxy": {
    "version": 1,
    "default_action": "deny",
    "rules": [
      {
        "id": "allow-example",
        "action": "allow",
        "hosts": ["example.com"],
        "paths": {"allow_any_path": true}
      }
    ]
  }
}
`
	if err := os.WriteFile(path, []byte(unified), 0o600); err != nil {
		t.Fatal(err)
	}
	rel, _, err := newReloaderWith(path, os.Geteuid(), func(time.Duration) {})
	if err != nil {
		t.Fatalf("newReloaderWith failed: %v", err)
	}
	p, denyAll, err := rel.Current()
	if err != nil || denyAll || p.DefaultAction != ActionDeny || len(p.Rules) != 1 {
		t.Fatalf("unexpected loaded unified proxy policy: %+v denyAll=%v err=%v", p, denyAll, err)
	}

	// AppendLiteralRule preserves unified commands section and checks hash.
	newHash, err := AppendLiteralRule(path, rel.FullHashHex(), Rule{
		ID:      "saved-docs",
		Action:  ActionAllow,
		Schemes: []string{"https"},
		Hosts:   []string{"docs.example.com"},
		Ports:   []int{443},
		Methods: []string{"GET"},
		Paths:   PathMatcher{Prefix: []string{"/v1"}},
	}, false)
	if err != nil || newHash == "" {
		t.Fatalf("AppendLiteralRule failed: hash=%q err=%v", newHash, err)
	}
	res := rel.CheckReload()
	if !res.Changed || res.DenyAll || res.RuleCount != 2 {
		t.Fatalf("expected reload with 2 rules, got %+v", res)
	}
	updatedBytes, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(updatedBytes), `"commands"`) {
		t.Fatalf("expected unified commands section to be preserved: %s", string(updatedBytes))
	}

	// Corrupt file transitions to fail-closed DENY-ALL.
	if err := os.WriteFile(path, []byte("{bad json"), 0o600); err != nil {
		t.Fatal(err)
	}
	res = rel.CheckReload()
	if !res.DenyAll || res.Err == nil {
		t.Fatalf("expected DENY-ALL on corrupt policy, got %+v", res)
	}
}

func TestDefaultPolicy(t *testing.T) {
	p := DefaultPolicy()
	if p.Version != PolicyVersion {
		t.Errorf("Version = %d, want %d", p.Version, PolicyVersion)
	}
	if p.DefaultAction != ActionAsk {
		t.Errorf("DefaultAction = %q, want %q", p.DefaultAction, ActionAsk)
	}
	if p.ResponseReview != ResponseReviewOff {
		t.Errorf("ResponseReview = %q, want %q", p.ResponseReview, ResponseReviewOff)
	}
	if p.AllowPrivateIPs || p.AllowLoopback {
		t.Errorf("expected private and loopback IPs disabled by default, got private=%v loopback=%v", p.AllowPrivateIPs, p.AllowLoopback)
	}
	if p.AutoRedact.Enabled == nil || !*p.AutoRedact.Enabled {
		t.Errorf("expected AutoRedact.Enabled to default to true")
	}
	if p.Limits.MaxRequestBodyBytes != DefaultMaxRequestBodyBytes ||
		p.Limits.MaxReviewResponseBytes != DefaultMaxReviewResponseBytes ||
		p.Limits.RequestTimeoutSec != DefaultRequestTimeoutSec ||
		p.Limits.AskTimeoutSec != DefaultAskTimeoutSec ||
		p.Limits.DetachHoldSec != DefaultDetachHoldSec ||
		p.Limits.MaxConcurrentStreams != DefaultMaxConcurrentStreams {
		t.Errorf("unexpected default limits: %+v", p.Limits)
	}
}

func TestStarterPolicyJSON(t *testing.T) {
	raw := StarterPolicyJSON()
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		t.Fatalf("expected trailing newline in StarterPolicyJSON")
	}
	p, warnings, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse(StarterPolicyJSON()) failed: %v", err)
	}
	if len(warnings) != 0 {
		t.Errorf("unexpected warnings for starter policy: %v", warnings)
	}
	if p.Version != PolicyVersion || p.DefaultAction != ActionAsk {
		t.Errorf("unexpected starter policy header: version=%d default=%q", p.Version, p.DefaultAction)
	}
	d := EvaluateConnect(p, "metadata.google.internal", 443, nil)
	if d.Action != ActionDeny || d.RuleID != "deny-metadata-hostnames" {
		t.Fatalf("expected starter policy to deny metadata.google.internal, got %+v", d)
	}
}

func TestEvaluateConnect(t *testing.T) {
	// Nil policy uses DefaultPolicy and routes to MITM inspection.
	d := EvaluateConnect(nil, "example.com", 443, nil)
	if d.Action != ActionAsk || d.TLSMode != TLSModeMITM {
		t.Fatalf("nil policy CONNECT = %+v, want ask/mitm", d)
	}

	// Invalid host and out-of-range ports fail closed.
	if d := EvaluateConnect(nil, "bad host", 443, nil); d.Action != ActionDeny {
		t.Fatalf("invalid host CONNECT = %+v, want deny", d)
	}
	for _, port := range []int{0, -1, 65536} {
		if d := EvaluateConnect(nil, "example.com", port, nil); d.Action != ActionDeny {
			t.Fatalf("invalid port %d CONNECT = %+v, want deny", port, d)
		}
	}

	raw := []byte(`{
		"version": 1,
		"default_action": "deny",
		"rules": [
			{
				"id": "deny-blocked-host",
				"action": "deny",
				"hosts": ["blocked.example.com"],
				"paths": {"allow_any_path": true}
			},
			{
				"id": "passthrough-cdn",
				"action": "allow",
				"tls_mode": "passthrough",
				"hosts": ["cdn.example.com", "93.184.216.34"],
				"ports": [443],
				"paths": {"allow_any_path": true}
			},
			{
				"id": "ask-overlaps-passthrough",
				"action": "ask",
				"hosts": ["shared.example.com"],
				"ports": [443],
				"paths": {"allow_any_path": true}
			},
			{
				"id": "passthrough-shared",
				"action": "allow",
				"tls_mode": "passthrough",
				"hosts": ["shared.example.com"],
				"ports": [443],
				"paths": {"allow_any_path": true}
			}
		]
	}`)
	p, warnings, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(warnings) == 0 {
		t.Errorf("expected passthrough warning from Parse")
	}

	// Unconditional host deny rule denies CONNECT immediately.
	d = EvaluateConnect(p, "blocked.example.com", 443, nil)
	if d.Action != ActionDeny || d.RuleID != "deny-blocked-host" {
		t.Fatalf("expected deny-blocked-host, got %+v", d)
	}

	// Passthrough allow rule succeeds without MITM.
	d = EvaluateConnect(p, "cdn.example.com", 443, nil)
	if d.Action != ActionAllow || d.TLSMode != TLSModePassthrough || d.RuleID != "passthrough-cdn" {
		t.Fatalf("expected passthrough allow, got %+v", d)
	}

	// Explicit IP match sets ExplicitHostIP on passthrough allow.
	d = EvaluateConnect(p, "93.184.216.34", 443, nil)
	if d.Action != ActionAllow || d.TLSMode != TLSModePassthrough || !d.ExplicitHostIP {
		t.Fatalf("expected passthrough allow with ExplicitHostIP, got %+v", d)
	}

	// Overlapping ask rule forces MITM instead of passthrough.
	d = EvaluateConnect(p, "shared.example.com", 443, nil)
	if d.Action != ActionAsk || d.TLSMode != TLSModeMITM {
		t.Fatalf("expected ask rule to force MITM, got %+v", d)
	}

	// Unconditional session deny denies CONNECT when no policy allow or ask rule matches.
	sessionDeny := []SessionRule{
		{Action: ActionDeny, Scheme: "https", Host: "session-denied.example.com", Port: 443},
	}
	d = EvaluateConnect(p, "session-denied.example.com", 443, sessionDeny)
	if d.Action != ActionDeny || !d.SessionMatched {
		t.Fatalf("expected session deny, got %+v", d)
	}

	// Default action deny rejects unmatched hosts before cert minting.
	d = EvaluateConnect(p, "unmatched.example.com", 443, nil)
	if d.Action != ActionDeny || d.Reason != "default_action=deny" {
		t.Fatalf("expected default_action=deny, got %+v", d)
	}

	// Session allow overrides default_action=deny to proceed into MITM inspection.
	sessionAllow := []SessionRule{
		{Action: ActionAllow, Scheme: "https", Host: "unmatched.example.com", Port: 443},
	}
	d = EvaluateConnect(p, "unmatched.example.com", 443, sessionAllow)
	if d.Action != ActionAsk || d.TLSMode != TLSModeMITM {
		t.Fatalf("expected session allow to proceed to MITM, got %+v", d)
	}
}

func TestNewReloaderPathHashAndLoadCheckedFile(t *testing.T) {
	// Empty path uses DefaultPolicy with empty Path and HashHex.
	relEmpty, warnings, err := NewReloader("", false)
	if err != nil {
		t.Fatalf("NewReloader empty path failed: %v", err)
	}
	if len(warnings) != 0 {
		t.Errorf("unexpected warnings: %v", warnings)
	}
	if relEmpty.Path() != "" {
		t.Errorf("Path() = %q, want empty", relEmpty.Path())
	}
	if relEmpty.HashHex() != "" || relEmpty.FullHashHex() != "" {
		t.Errorf("expected empty hashes for in-memory default policy, got short=%q full=%q", relEmpty.HashHex(), relEmpty.FullHashHex())
	}
	if res := relEmpty.CheckReload(); res.Changed || res.DenyAll || res.Err != nil {
		t.Errorf("unexpected CheckReload result for empty path: %+v", res)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "proxy-policy.json")
	if err := os.WriteFile(path, StarterPolicyJSON(), 0o600); err != nil {
		t.Fatal(err)
	}

	rel, _, err := NewReloader(path, false)
	if err != nil {
		t.Fatalf("NewReloader(%q) failed: %v", path, err)
	}
	if rel.Path() != path {
		t.Errorf("Path() = %q, want %q", rel.Path(), path)
	}
	shortHash := rel.HashHex()
	fullHash := rel.FullHashHex()
	if len(shortHash) != 12 || len(fullHash) != 64 || !strings.HasPrefix(fullHash, shortHash) {
		t.Errorf("unexpected hashes: short=%q full=%q", shortHash, fullHash)
	}

	// Missing path fails.
	if _, _, err := NewReloader(filepath.Join(dir, "missing.json"), false); err == nil {
		t.Errorf("expected error for missing policy file")
	}

	// LoadCheckedFile succeeds on a valid 0600 file.
	p, _, err := LoadCheckedFile(path, false)
	if err != nil {
		t.Fatalf("LoadCheckedFile(%q) failed: %v", path, err)
	}
	if p == nil || len(p.Rules) != 2 {
		t.Fatalf("unexpected policy from LoadCheckedFile: %+v", p)
	}

	// LoadCheckedFile rejects empty path.
	if _, _, err := LoadCheckedFile("", false); err == nil {
		t.Errorf("expected error for empty path")
	}

	// LoadCheckedFile rejects symlinked policy file.
	linkPath := filepath.Join(dir, "link-policy.json")
	if err := os.Symlink(path, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadCheckedFile(linkPath, false); err == nil {
		t.Errorf("expected error for symlinked policy file")
	}

	// LoadCheckedFile rejects group-writable permissions.
	insecurePath := filepath.Join(dir, "insecure-policy.json")
	if err := os.WriteFile(insecurePath, StarterPolicyJSON(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(insecurePath, 0o660); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadCheckedFile(insecurePath, false); err == nil {
		t.Errorf("expected error for group-writable policy file")
	}
}

func TestParseHostPatternCIDRCanonicalAndIPv4Mapped(t *testing.T) {
	nonCanonical := []string{
		"192.168.1.5/24",
		"10.0.0.1/8",
		"2001:db8::1/32",
		"::ffff:10.0.0.1/104",
		"::ffff:10.0.0.0/80",
	}
	for _, cidr := range nonCanonical {
		raw := []byte(`{
			"version": 1,
			"rules": [{
				"id": "cidr-check",
				"action": "allow",
				"hosts": ["` + cidr + `"],
				"paths": {"allow_any_path": true}
			}]
		}`)
		if _, _, err := Parse(raw); err == nil {
			t.Errorf("Parse accepted non-canonical CIDR %q, want error", cidr)
		} else if !strings.Contains(err.Error(), "non-canonical CIDR") {
			t.Errorf("Parse(%q) err = %q, want 'non-canonical CIDR'", cidr, err)
		}
	}

	// Canonical IPv4-mapped IPv6 CIDR unmaps to IPv4 so ruleMatchesHost matches both forms.
	mappedRaw := []byte(`{
		"version": 1,
		"default_action": "deny",
		"rules": [{
			"id": "allow-mapped-v4",
			"action": "allow",
			"hosts": ["::ffff:10.20.0.0/112"],
			"ports": [8080],
			"paths": {"allow_any_path": true}
		}]
	}`)
	p, _, err := Parse(mappedRaw)
	if err != nil {
		t.Fatalf("Parse canonical IPv4-mapped CIDR failed: %v", err)
	}
	for _, host := range []string{"10.20.1.5", "::ffff:10.20.1.5"} {
		d := Evaluate(p, EvalInput{Scheme: "http", Method: "GET", Host: host, Port: 8080, Path: "/"}, nil)
		if d.Action != ActionAllow || !d.ExplicitHostIP {
			t.Errorf("Evaluate(%q) = %+v, want allow with ExplicitHostIP", host, d)
		}
	}
	outside := Evaluate(p, EvalInput{Scheme: "http", Method: "GET", Host: "10.21.1.5", Port: 8080, Path: "/"}, nil)
	if outside.Action != ActionDeny {
		t.Errorf("Evaluate(10.21.1.5) = %+v, want deny", outside)
	}
}
