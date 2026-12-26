package proxypolicy

import (
	"strings"
	"testing"
)

func TestPresetExpansionAndUnknownPreset(t *testing.T) {
	raw := `{
		"version": 1,
		"default_action": "deny",
		"rules": [
			{
				"id": "allow-registries",
				"action": "allow",
				"schemes": ["https"],
				"hosts": ["preset:npm", "preset:go", "preset:anthropic"],
				"paths": {"allow_any_path": true}
			}
		]
	}`
	p, _, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	for _, host := range []string{"registry.npmjs.org", "proxy.golang.org", "api.anthropic.com"} {
		dec := Evaluate(p, EvalInput{Scheme: "https", Method: "GET", Host: host, Port: 443, Path: "/pkg"}, nil)
		if dec.Action != ActionAllow {
			t.Errorf("host %s: got %s, want allow", host, dec.Action)
		}
	}
	dec := Evaluate(p, EvalInput{Scheme: "https", Method: "GET", Host: "evil.example", Port: 443, Path: "/"}, nil)
	if dec.Action != ActionDeny {
		t.Errorf("evil.example: got %s, want deny", dec.Action)
	}

	bad := `{"version":1,"rules":[{"id":"r1","action":"allow","hosts":["preset:doesnotexist"],"paths":{"allow_any_path":true}}]}`
	if _, _, err := Parse([]byte(bad)); err == nil || !strings.Contains(err.Error(), "unknown egress preset") {
		t.Fatalf("expected unknown preset error, got: %v", err)
	}
}

func TestCredentialSwapValidationAndForcesMITM(t *testing.T) {
	raw := `{
		"version": 1,
		"default_action": "deny",
		"credential_swaps": [
			{
				"id": "anthropic",
				"env_var": "ANTHROPIC_API_KEY",
				"hosts": ["preset:anthropic"],
				"header": "x-api-key"
			},
			{
				"id": "github",
				"env_var": "GITHUB_TOKEN",
				"hosts": ["api.github.com"],
				"header": "Authorization",
				"format": "Bearer {secret}"
			}
		],
		"rules": [
			{
				"id": "allow-anthropic",
				"action": "allow",
				"tls_mode": "passthrough",
				"schemes": ["https"],
				"hosts": ["preset:anthropic"],
				"paths": {"allow_any_path": true}
			}
		]
	}`
	p, _, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if !p.HasCredentialSwapForHost("api.anthropic.com") {
		t.Fatal("expected HasCredentialSwapForHost(api.anthropic.com) == true")
	}
	// EvaluateConnect must force MITM when a credential swap targets the host.
	dec := EvaluateConnect(p, "api.anthropic.com", 443, nil)
	if dec.TLSMode != TLSModeMITM {
		t.Fatalf("EvaluateConnect TLSMode = %s, want mitm", dec.TLSMode)
	}

	badCases := []string{
		`{"version":1,"credential_swaps":[{"id":"s1","env_var":"1BAD","hosts":["api.github.com"],"header":"Authorization"}]}`,
		`{"version":1,"credential_swaps":[{"id":"s1","env_var":"TOK","hosts":["*"],"header":"Authorization"}]}`,
		`{"version":1,"credential_swaps":[{"id":"s1","env_var":"TOK","hosts":["api.github.com"],"header":"Host"}]}`,
		`{"version":1,"credential_swaps":[{"id":"s1","env_var":"TOK","hosts":["api.github.com"],"header":"Authorization","format":"Bearer missing"}]}`,
	}
	for i, tc := range badCases {
		if _, _, err := Parse([]byte(tc)); err == nil {
			t.Errorf("case %d: expected parse error, got nil", i)
		}
	}
}

func TestDiffPoliciesAndFormat(t *testing.T) {
	oldRaw := `{
		"version": 1,
		"default_action": "deny",
		"rules": [
			{"id": "allow-gh", "action": "allow", "hosts": ["api.github.com"], "paths": {"allow_any_path": true}}
		]
	}`
	newRawTighten := `{
		"version": 1,
		"default_action": "deny",
		"rules": []
	}`
	newRawExpand := `{
		"version": 1,
		"default_action": "ask",
		"rules": [
			{"id": "allow-gh", "action": "allow", "hosts": ["api.github.com"], "paths": {"allow_any_path": true}},
			{"id": "allow-npm", "action": "allow", "hosts": ["preset:npm"], "paths": {"allow_any_path": true}}
		]
	}`
	oldP, _, err := Parse([]byte(oldRaw))
	if err != nil {
		t.Fatalf("parse old: %v", err)
	}
	tightP, _, err := Parse([]byte(newRawTighten))
	if err != nil {
		t.Fatalf("parse tight: %v", err)
	}
	expandP, _, err := Parse([]byte(newRawExpand))
	if err != nil {
		t.Fatalf("parse expand: %v", err)
	}

	dTight := DiffPolicies(oldP, tightP)
	if !dTight.HasChanges || dTight.ExpandsAccess {
		t.Fatalf("tighten diff: HasChanges=%t ExpandsAccess=%t, want true/false", dTight.HasChanges, dTight.ExpandsAccess)
	}
	if !strings.Contains(FormatDiff(dTight), "- rule allow-gh") {
		t.Fatalf("unexpected tight diff output: %s", FormatDiff(dTight))
	}

	dExpand := DiffPolicies(oldP, expandP)
	if !dExpand.HasChanges || !dExpand.ExpandsAccess {
		t.Fatalf("expand diff: HasChanges=%t ExpandsAccess=%t, want true/true", dExpand.HasChanges, dExpand.ExpandsAccess)
	}
	if !strings.Contains(FormatDiff(dExpand), "+ rule allow-npm") {
		t.Fatalf("unexpected expand diff output: %s", FormatDiff(dExpand))
	}
}

func TestValidateDoubleSlashPath(t *testing.T) {
	for _, bad := range []string{"//v1/messages", "/v1%2fsecret", "/v1%5csecret", "/v1\\secret", "/v1\uff0fsecret"} {
		if err := ValidateDoubleSlashPath(bad); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
	if err := ValidateDoubleSlashPath("/v1/messages"); err != nil {
		t.Errorf("unexpected error for valid path: %v", err)
	}
}

func TestAllPresetsExpandAndCompile(t *testing.T) {
	names := PresetNames()
	if len(names) < 9 {
		t.Fatalf("expected at least 9 presets, got %d (%v)", len(names), names)
	}
	for _, name := range names {
		hosts, ok := PresetHosts(name)
		if !ok || len(hosts) == 0 {
			t.Errorf("PresetHosts(%q) returned empty", name)
			continue
		}
		raw := `{"version":1,"default_action":"deny","rules":[{"id":"r1","action":"allow","hosts":["preset:` + name + `"],"paths":{"allow_any_path":true}}]}`
		p, _, err := Parse([]byte(raw))
		if err != nil {
			t.Errorf("Parse preset:%s failed: %v", name, err)
			continue
		}
		dec := Evaluate(p, EvalInput{Scheme: "https", Method: "GET", Host: hosts[0], Port: 443, Path: "/"}, nil)
		if dec.Action != ActionAllow {
			t.Errorf("preset:%s host %s: got %s, want allow", name, hosts[0], dec.Action)
		}
	}
}

func TestDiffPoliciesFullSurface(t *testing.T) {
	baseRaw := `{
		"version": 1,
		"default_action": "deny",
		"response_review": "always",
		"allow_private_ips": false,
		"allow_loopback": false,
		"credential_swaps": [
			{"id": "gh", "env_var": "GITHUB_TOKEN", "hosts": ["api.github.com"], "header": "Authorization"}
		],
		"rules": [
			{"id": "r1", "action": "allow", "hosts": ["api.github.com"], "paths": {"allow_any_path": true}}
		]
	}`
	baseP, _, err := Parse([]byte(baseRaw))
	if err != nil {
		t.Fatalf("parse base: %v", err)
	}

	// Identical policies produce no changes.
	same := DiffPolicies(baseP, baseP)
	if same.HasChanges || same.ExpandsAccess {
		t.Fatalf("identical diff: HasChanges=%t ExpandsAccess=%t, want false/false", same.HasChanges, same.ExpandsAccess)
	}
	if FormatDiff(same) != "No policy changes.\n" {
		t.Fatalf("unexpected FormatDiff(same): %q", FormatDiff(same))
	}

	// Changing response_review, allow_private_ips, allow_loopback, limits, and credential_swaps.
	expandedRaw := `{
		"version": 1,
		"default_action": "deny",
		"response_review": "off",
		"allow_private_ips": true,
		"allow_loopback": true,
		"limits": {"max_request_body_bytes": 20971520},
		"credential_swaps": [
			{"id": "gh", "env_var": "GITHUB_TOKEN", "hosts": ["api.github.com", "uploads.github.com"], "header": "Authorization"},
			{"id": "ant", "env_var": "ANTHROPIC_API_KEY", "hosts": ["preset:anthropic"], "header": "x-api-key"}
		],
		"rules": [
			{"id": "r1", "action": "allow", "hosts": ["api.github.com"], "paths": {"allow_any_path": true}}
		]
	}`
	expP, _, err := Parse([]byte(expandedRaw))
	if err != nil {
		t.Fatalf("parse expanded: %v", err)
	}
	d := DiffPolicies(baseP, expP)
	if !d.HasChanges || !d.ExpandsAccess {
		t.Fatalf("expected HasChanges=true ExpandsAccess=true, got %+v", d)
	}
	txt := FormatDiff(d)
	for _, want := range []string{"~ response_review", "~ allow_private_ips", "~ allow_loopback", "+ credential_swap ant", "~ credential_swap gh", "Impact: expands access"} {
		if !strings.Contains(txt, want) {
			t.Errorf("diff output missing %q:\n%s", want, txt)
		}
	}

	// Removing a credential swap tightens access.
	removedSwapRaw := `{"version":1,"default_action":"deny","response_review":"always","rules":[{"id":"r1","action":"allow","hosts":["api.github.com"],"paths":{"allow_any_path":true}}]}`
	remP, _, err := Parse([]byte(removedSwapRaw))
	if err != nil {
		t.Fatalf("parse removed swap: %v", err)
	}
	dRem := DiffPolicies(baseP, remP)
	if !dRem.HasChanges || dRem.ExpandsAccess {
		t.Fatalf("removing swap should not expand access: %+v", dRem)
	}
}
