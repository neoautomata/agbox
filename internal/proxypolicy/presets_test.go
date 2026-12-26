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
