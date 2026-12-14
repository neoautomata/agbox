package remotepolicy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestStarterPolicyValidAndEvaluates(t *testing.T) {
	p, warnings, err := Parse(StarterPolicyJSON())
	if err != nil {
		t.Fatalf("StarterPolicyJSON failed Parse: %v", err)
	}
	if len(warnings) == 0 || !strings.Contains(strings.Join(warnings, "\n"), "git") {
		t.Fatalf("expected starter policy warning for broad git prefix rule, got %v", warnings)
	}

	// Deny wins over everything.
	d := Evaluate(p, EvalInput{Executable: "/bin/rm", Args: []string{"-rf", "/"}}, nil)
	if d.Action != ActionDeny {
		t.Fatalf("expected deny for /bin/rm, got %+v", d)
	}

	// Shell interpreter denied.
	d = Evaluate(p, EvalInput{Executable: "/usr/bin/bash", Args: []string{"-c", "id"}}, nil)
	if d.Action != ActionDeny {
		t.Fatalf("expected deny for /usr/bin/bash, got %+v", d)
	}

	// Allow exact uname -a.
	d = Evaluate(p, EvalInput{Executable: "uname", Args: []string{"-a"}}, nil)
	if d.Action != ActionAllow {
		t.Fatalf("expected allow for uname -a, got %+v", d)
	}

	// Stdin blocks allow rule when allow_stdin is false.
	d = Evaluate(p, EvalInput{Executable: "uname", Args: []string{"-a"}, StdinSize: 10}, nil)
	if d.Action != ActionAsk {
		t.Fatalf("expected ask when stdin is non-empty on allow_stdin=false rule, got %+v", d)
	}

	// git status --short allowed, git -c core.sshCommand=... denied/asked (not allowed).
	d = Evaluate(p, EvalInput{Executable: "git", Args: []string{"status", "--short"}}, nil)
	if d.Action != ActionAllow {
		t.Fatalf("expected allow for git status --short, got %+v", d)
	}
	d = Evaluate(p, EvalInput{Executable: "git", Args: []string{"-c", "core.sshCommand=id", "status"}}, nil)
	if d.Action == ActionAllow {
		t.Fatalf("expected git -c bypass NOT to be allowed, got %+v", d)
	}
}

func TestPolicyBypassAndGuardrails(t *testing.T) {
	// Reject default_action=allow.
	if _, _, err := Parse([]byte(`{"version":1,"default_action":"allow"}`)); err == nil {
		t.Fatal("expected error for default_action=allow")
	}

	// Reject allow wildcard executable.
	if _, _, err := Parse([]byte(`{"version":1,"rules":[{"id":"r1","action":"allow","executables":["*"],"args":{"allow_any_args":true}}]}`)); err == nil {
		t.Fatal("expected error for wildcard allow rule")
	}

	// Reject allow rule without args constraint unless allow_any_args=true.
	if _, _, err := Parse([]byte(`{"version":1,"rules":[{"id":"r1","action":"allow","executables":["ls"]}]}`)); err == nil {
		t.Fatal("expected error for unconstrained allow rule")
	}

	// Reject interpreter/wrapper allow rules (python3.12, bwrap, env, nice).
	for _, exe := range []string{"sh", "/bin/bash", "python3.12", "perl5.38", "bwrap", "env", "nice", "runuser", "deno"} {
		if !IsInterpreterOrWrapper(exe) {
			t.Errorf("expected IsInterpreterOrWrapper(%q) == true", exe)
		}
		raw := `{"version":1,"rules":[{"id":"r1","action":"allow","executables":["` + exe + `"],"args":{"exact":["--version"]}}]}`
		if _, _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("expected allow rule for interpreter %q to be rejected by default", exe)
		}
	}

	// Anchored arg_patterns prevent suffix smuggling. CWD boundary blocks /srv/app-evil.
	raw := `{
		"version": 1,
		"default_action": "ask",
		"rules": [
			{
				"id": "deny-prod-deploy",
				"action": "deny",
				"executables": ["deploy"],
				"cwd_allow": ["/srv/prod"]
			},
			{
				"id": "allow-deploy-staging",
				"action": "allow",
				"executables": ["deploy"],
				"cwd_allow": ["/srv/app"],
				"args": {
					"prefix": ["check"],
					"arg_patterns": ["[a-z0-9-]+"],
					"max_args": 3
				}
			}
		]
	}`
	p, _, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	// Smuggled arg with flag/semicolon fails anchored arg_pattern.
	d := Evaluate(p, EvalInput{Executable: "deploy", Args: []string{"check", "ok;--evil"}, CWD: "/srv/app"}, nil)
	if d.Action == ActionAllow {
		t.Fatalf("expected unanchored arg smuggling to fail allow, got %+v", d)
	}

	// /srv/app-evil does not match /srv/app boundary.
	d = Evaluate(p, EvalInput{Executable: "deploy", Args: []string{"check", "web"}, CWD: "/srv/app-evil"}, nil)
	if d.Action == ActionAllow {
		t.Fatalf("expected /srv/app-evil NOT to match /srv/app, got %+v", d)
	}

	// Valid /srv/app/sub matches allow AND carries separate deny_cwd_scopes for /srv/prod.
	d = Evaluate(p, EvalInput{Executable: "deploy", Args: []string{"check", "web"}, CWD: "/srv/app/sub"}, nil)
	if d.Action != ActionAllow {
		t.Fatalf("expected allow for /srv/app/sub, got %+v", d)
	}
	if d.AllowCWDScope == nil || len(d.AllowCWDScope.In) != 1 || d.AllowCWDScope.In[0] != "/srv/app" {
		t.Fatalf("unexpected AllowCWDScope: %+v", d.AllowCWDScope)
	}
	if len(d.DenyCWDScopes) != 1 || len(d.DenyCWDScopes[0].In) != 1 || d.DenyCWDScopes[0].In[0] != "/srv/prod" {
		t.Fatalf("expected separate DenyCWDScopes for /srv/prod, got %+v", d.DenyCWDScopes)
	}

	// Empty CWD resolves DefaultCWD for deny rule check.
	d = Evaluate(p, EvalInput{Executable: "deploy", Args: []string{"check", "web"}, CWD: "", DefaultCWD: "/srv/prod/api"}, nil)
	if d.Action != ActionDeny {
		t.Fatalf("expected deny when default_cwd is in /srv/prod, got %+v", d)
	}

	// Relative executable rejected.
	d = Evaluate(p, EvalInput{Executable: "./deploy", Args: []string{"check"}}, nil)
	if d.Action != ActionDeny {
		t.Fatalf("expected deny for relative executable, got %+v", d)
	}

	// Exact-only session grant matches exact argv and rejects extra args.
	grants := []SessionGrant{{
		Executable:        "kubectl",
		Args:              []string{"get", "pods"},
		CWD:               "/srv/app",
		MaxExecTimeoutSec: 60,
		MaxOutputBytes:    65536,
	}}
	d = Evaluate(p, EvalInput{Executable: "kubectl", Args: []string{"get", "pods"}, CWD: "/srv/app", ExecTimeoutSec: 30}, grants)
	if d.Action != ActionAllow || !d.SessionMatched {
		t.Fatalf("expected exact session match, got %+v", d)
	}
	d = Evaluate(p, EvalInput{Executable: "kubectl", Args: []string{"get", "secrets", "-A"}, CWD: "/srv/app"}, grants)
	if d.Action == ActionAllow {
		t.Fatalf("expected non-exact args NOT to match session grant, got %+v", d)
	}
}

func TestReloaderFailClosedAndRecovery(t *testing.T) {
	dir := t.TempDir()
	polPath := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(polPath, StarterPolicyJSON(), 0o600); err != nil {
		t.Fatal(err)
	}

	rel, _, err := newReloaderWith(polPath, os.Geteuid(), func(time.Duration) {})
	if err != nil {
		t.Fatalf("newReloaderWith failed: %v", err)
	}
	if pol, denyAll, err := rel.Current(); denyAll || err != nil || pol == nil {
		t.Fatalf("expected valid initial policy, got pol=%v denyAll=%v err=%v", pol, denyAll, err)
	}

	// Unchanged file takes the hash fast-path with Changed=false.
	res := rel.CheckReload()
	if res.Changed || res.DenyAll || res.Err != nil || res.HashHex == "" {
		t.Fatalf("expected unchanged fast-path reload, got %+v", res)
	}

	// Corrupt policy -> DENY-ALL.
	if err := os.WriteFile(polPath, []byte(`{"version":1, bad json`), 0o600); err != nil {
		t.Fatal(err)
	}
	res = rel.CheckReload()
	if !res.DenyAll || !res.Changed {
		t.Fatalf("expected fail-closed DENY-ALL on syntax error, got %+v", res)
	}

	// Restore valid policy -> recovers cleanly.
	if err := os.WriteFile(polPath, StarterPolicyJSON(), 0o600); err != nil {
		t.Fatal(err)
	}
	res = rel.CheckReload()
	if res.DenyAll || !res.Changed {
		t.Fatalf("expected recovery from DENY-ALL, got %+v", res)
	}

	// Group-writable permissions -> DENY-ALL.
	if err := os.Chmod(polPath, 0o620); err != nil {
		t.Fatal(err)
	}
	res = rel.CheckReload()
	if !res.DenyAll || res.Err == nil || !strings.Contains(res.Err.Error(), "insecure permissions") {
		t.Fatalf("expected DENY-ALL on group-writable policy, got %+v", res)
	}

	// Symlinked policy rejected.
	linkPath := filepath.Join(dir, "link.json")
	if err := os.Symlink(polPath, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadCheckedFile(linkPath, false); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink rejection, got %v", err)
	}

	// Deleted file switches Reloader to fail-closed DENY-ALL.
	if err := os.Remove(polPath); err != nil {
		t.Fatal(err)
	}
	res = rel.CheckReload()
	if !res.DenyAll || res.Err == nil {
		t.Fatalf("expected DENY-ALL when policy file disappears, got %+v", res)
	}

	// Transient parse error recovers during the 50 ms retry sleep.
	retried := false
	var retryWriteErr error
	if err := os.WriteFile(polPath, StarterPolicyJSON(), 0o600); err != nil {
		t.Fatal(err)
	}
	relRetry, _, err := newReloaderWith(polPath, os.Geteuid(), func(d time.Duration) {
		retried = d == 50*time.Millisecond
		retryWriteErr = os.WriteFile(polPath, StarterPolicyJSON(), 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(polPath, []byte(`{"version":1,`), 0o600); err != nil {
		t.Fatal(err)
	}
	res = relRetry.CheckReload()
	if retryWriteErr != nil {
		t.Fatalf("retry callback write failed: %v", retryWriteErr)
	}
	if !retried || res.DenyAll {
		t.Fatalf("expected 50 ms retry to recover transient partial save, retried=%v res=%+v", retried, res)
	}

	// File removed during 50 ms retry sleep switches Reloader to DENY-ALL.
	var retryRemoveErr error
	relRetryFail, _, err := newReloaderWith(polPath, os.Geteuid(), func(time.Duration) {
		retryRemoveErr = os.Remove(polPath)
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(polPath, []byte(`{"version":1,`), 0o600); err != nil {
		t.Fatal(err)
	}
	res = relRetryFail.CheckReload()
	if retryRemoveErr != nil {
		t.Fatalf("retry callback remove failed: %v", retryRemoveErr)
	}
	if !res.DenyAll || res.Err == nil {
		t.Fatalf("expected DENY-ALL when file disappears during retry, got %+v", res)
	}
}

func TestPolicyPrecedenceCWDScopeAndGuardrails(t *testing.T) {
	// Bare allow pattern must match only bare executable, never /tmp/uname or /usr/bin/uname.
	starter, _, err := Parse(StarterPolicyJSON())
	if err != nil {
		t.Fatal(err)
	}
	if d := Evaluate(starter, EvalInput{Executable: "/tmp/uname", Args: []string{"-a"}}, nil); d.Action == ActionAllow {
		t.Fatalf("bare allow rule must reject /tmp/uname, got %+v", d)
	}
	if d := Evaluate(starter, EvalInput{Executable: "/usr/bin/uname", Args: []string{"-a"}}, nil); d.Action == ActionAllow {
		t.Fatalf("bare allow rule must reject /usr/bin/uname, got %+v", d)
	}

	// ActionAllow checks effectiveCWD against cwd_deny, fails closed when both CWD and DefaultCWD are empty,
	// and rejects empty req.CWD when cwd_allow is configured.
	cwdPol, _, err := Parse([]byte(`{
		"version": 1,
		"default_action": "deny",
		"rules": [
			{
				"id": "allow-not-secret",
				"action": "allow",
				"executables": ["ls"],
				"cwd_deny": ["/srv/secret"],
				"args": {"allow_any_args": true}
			},
			{
				"id": "allow-app-only",
				"action": "allow",
				"executables": ["stat"],
				"cwd_allow": ["/srv/app"],
				"args": {"allow_any_args": true}
			}
		]
	}`))
	if err != nil {
		t.Fatalf("Parse cwdPol failed: %v", err)
	}
	if d := Evaluate(cwdPol, EvalInput{Executable: "ls", CWD: "", DefaultCWD: "/srv/secret/sub"}, nil); d.Action != ActionDeny {
		t.Fatalf("expected deny when DefaultCWD hits cwd_deny, got %+v", d)
	}
	if d := Evaluate(cwdPol, EvalInput{Executable: "ls", CWD: "", DefaultCWD: ""}, nil); d.Action != ActionDeny {
		t.Fatalf("expected fail-closed deny when effectiveCWD is empty with cwd_deny, got %+v", d)
	}
	if d := Evaluate(cwdPol, EvalInput{Executable: "ls", CWD: "", DefaultCWD: "/srv/public"}, nil); d.Action != ActionAllow {
		t.Fatalf("expected allow when DefaultCWD is outside cwd_deny, got %+v", d)
	}
	if d := Evaluate(cwdPol, EvalInput{Executable: "stat", CWD: "", DefaultCWD: "/srv/app"}, nil); d.Action != ActionDeny {
		t.Fatalf("expected empty req.CWD rejected for allow rule with cwd_allow, got %+v", d)
	}

	// Deny rules match basenames and interpreter families (/usr/bin/rm denies /bin/rm, python3 denies python3.12).
	familyPol, _, err := Parse([]byte(`{
		"version": 1,
		"rules": [
			{"id": "deny-rm", "action": "deny", "executables": ["/usr/bin/rm"]},
			{"id": "deny-py", "action": "deny", "executables": ["python3"]},
			{"id": "deny-bash", "action": "deny", "executables": ["bash"]}
		]
	}`))
	if err != nil {
		t.Fatalf("Parse familyPol failed: %v", err)
	}
	for _, exe := range []string{"/bin/rm", "rm", "python3.12", "/usr/bin/python3m", "python3.13t", "python3.12-dbg", "/bin/bash-static"} {
		if d := Evaluate(familyPol, EvalInput{Executable: exe}, nil); d.Action != ActionDeny {
			t.Errorf("expected deny for %q, got %+v", exe, d)
		}
	}
	for _, interp := range []string{"python3m", "python3.13t", "python3.12d", "python3.12-dbg", "bash-static", "busybox-static", "nodejs"} {
		if !IsInterpreterOrWrapper(interp) {
			t.Errorf("expected IsInterpreterOrWrapper(%q) == true", interp)
		}
	}
	for _, safe := range []string{"python-config", "bashbug", "uname"} {
		if IsInterpreterOrWrapper(safe) {
			t.Errorf("expected IsInterpreterOrWrapper(%q) == false", safe)
		}
	}

	// sessionGrantMatches permits req.MaxOutputBytes == 0 and clamps Decision.MaxOutputBytes.
	grants := []SessionGrant{{
		Executable:        "kubectl",
		Args:              []string{"get", "pods"},
		CWD:               "/srv/app",
		MaxExecTimeoutSec: 60,
		MaxOutputBytes:    8192,
	}}
	d := Evaluate(DefaultPolicy(), EvalInput{Executable: "kubectl", Args: []string{"get", "pods"}, CWD: "/srv/app"}, grants)
	if d.Action != ActionAllow || !d.SessionMatched || d.MaxOutputBytes != 8192 {
		t.Fatalf("expected session match with clamped MaxOutputBytes=8192, got %+v", d)
	}
	d = Evaluate(DefaultPolicy(), EvalInput{Executable: "kubectl", Args: []string{"get", "pods"}, CWD: "/srv/app", MaxOutputBytes: 16384}, grants)
	if d.Action == ActionAllow {
		t.Fatalf("expected explicit MaxOutputBytes > grant to not match, got %+v", d)
	}

	// readCheckedPolicyFile rejects foreign owner UID.
	polFile := filepath.Join(t.TempDir(), "pol.json")
	if err := os.WriteFile(polFile, StarterPolicyJSON(), 0o600); err != nil {
		t.Fatal(err)
	}
	fakeEUID := os.Geteuid() + 1
	if fakeEUID == 0 {
		fakeEUID = 1000
	}
	if _, err := readCheckedPolicyFile(polFile, fakeEUID); err == nil || !strings.Contains(err.Error(), "owner UID") {
		t.Fatalf("expected owner UID rejection for mismatched caller UID, got %v", err)
	}

	// Empty exact: [] cannot combine with prefix, arg_patterns, or allow_any_args.
	for _, badArgs := range []string{
		`{"exact":[],"prefix":["status"]}`,
		`{"exact":[],"arg_patterns":["a"]}`,
		`{"exact":[],"allow_any_args":true}`,
	} {
		raw := `{"version":1,"rules":[{"id":"r1","action":"allow","executables":["ls"],"args":` + badArgs + `}]}`
		if _, _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("expected error for conflicting empty exact with %s", badArgs)
		}
	}

	// ValidateExecutable and ValidateCWD reject unsafe paths and accept clean inputs.
	exeCases := []struct {
		in      string
		wantErr bool
	}{
		{"uname", false},
		{"/usr/bin/uname", false},
		{"g++", false},
		{"", true},
		{".", true},
		{"..", true},
		{"/", true},
		{"./foo", true},
		{"dir/foo", true},
		{`dir\foo`, true},
		{"/usr/bin/../bin/ls", true},
		{"/usr/bin/", true},
		{"ls -a", true},
		{"ls\x00", true},
		{"ls\x7f", true},
		{"bad$exe", true},
	}
	for _, tc := range exeCases {
		if err := ValidateExecutable(tc.in); (err != nil) != tc.wantErr {
			t.Errorf("ValidateExecutable(%q) err=%v, wantErr=%v", tc.in, err, tc.wantErr)
		}
	}
	cwdCases := []struct {
		in      string
		wantErr bool
	}{
		{"", false},
		{"/", false},
		{"/srv/app", false},
		{"relative/dir", true},
		{"/srv/../etc", true},
		{"/srv/app\x00", true},
		{"/srv/app\x7f", true},
	}
	for _, tc := range cwdCases {
		if err := ValidateCWD(tc.in); (err != nil) != tc.wantErr {
			t.Errorf("ValidateCWD(%q) err=%v, wantErr=%v", tc.in, err, tc.wantErr)
		}
	}
	if d := Evaluate(DefaultPolicy(), EvalInput{Executable: "."}, nil); d.Action != ActionDeny {
		t.Fatalf("expected deny for executable '.', got %+v", d)
	}

	// Duplicate rule IDs rejected.
	if _, _, err := Parse([]byte(`{"version":1,"rules":[{"id":"dup","action":"deny","executables":["rm"]},{"id":"dup","action":"ask","executables":["ls"]}]}`)); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("expected duplicate rule id error, got %v", err)
	}

	// Ask rules beat allow rules, per_run_output_review modes, allow_stdin, and MaxStdinBytes.
	modePol, warnings, err := Parse([]byte(`{
		"version": 1,
		"default_action": "deny",
		"per_run_output_review": "ask_only",
		"limits": {"max_stdin_bytes": 16},
		"rules": [
			{"id": "ask-cat-etc", "action": "ask", "executables": ["cat"], "args": {"arg_patterns": ["/etc/.*"]}},
			{"id": "allow-cat-stdin", "action": "allow", "executables": ["cat"], "allow_stdin": true, "args": {"allow_any_args": true}},
			{"id": "allow-tar", "action": "allow", "executables": ["tar"], "args": {"allow_any_args": true}}
		]
	}`))
	if err != nil {
		t.Fatalf("Parse modePol failed: %v", err)
	}
	if len(warnings) == 0 || !strings.Contains(strings.Join(warnings, "\n"), "tar") {
		t.Fatalf("expected GTFOBins warning for tar allow_any_args, got %v", warnings)
	}
	if d := Evaluate(modePol, EvalInput{Executable: "cat", Args: []string{"/etc/hosts"}}, nil); d.Action != ActionAsk || !d.OutputReview || d.RuleID != "ask-cat-etc" {
		t.Fatalf("expected ask rule to beat allow rule with OutputReview=true, got %+v", d)
	}
	if d := Evaluate(modePol, EvalInput{Executable: "cat", Args: []string{"/tmp/x"}, StdinSize: 8}, nil); d.Action != ActionAllow || d.OutputReview {
		t.Fatalf("expected allow_stdin=true rule to allow 8-byte stdin without output review, got %+v", d)
	}
	if d := Evaluate(modePol, EvalInput{Executable: "cat", Args: []string{"/tmp/x"}, StdinSize: 17}, nil); d.Action != ActionDeny {
		t.Fatalf("expected stdin > max_stdin_bytes to be denied, got %+v", d)
	}
	if d := Evaluate(modePol, EvalInput{Executable: "whoami"}, nil); d.Action != ActionDeny {
		t.Fatalf("expected default_action=deny for unmatched executable, got %+v", d)
	}
}

func TestAskRuleCWDScopesEnforcedOnAutoAllowAndSessionGrants(t *testing.T) {
	pol, _, err := Parse([]byte(`{
		"version": 1,
		"default_action": "ask",
		"rules": [
			{
				"id": "deny-secrets",
				"action": "deny",
				"executables": ["deploy"],
				"cwd_allow": ["/srv/secrets"]
			},
			{
				"id": "ask-prod",
				"action": "ask",
				"executables": ["deploy"],
				"cwd_allow": ["/srv/prod"]
			},
			{
				"id": "ask-outside-safe",
				"action": "ask",
				"executables": ["sync"],
				"cwd_deny": ["/srv/safe"]
			},
			{
				"id": "allow-deploy-broad",
				"action": "allow",
				"executables": ["deploy"],
				"cwd_allow": ["/srv/app"],
				"args": {"allow_any_args": true}
			},
			{
				"id": "allow-sync-safe",
				"action": "allow",
				"executables": ["sync"],
				"cwd_allow": ["/srv/safe"],
				"args": {"allow_any_args": true}
			}
		]
	}`))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	// Broader allow rule carries both deny and ask CWD scopes so remote symlinks into /srv/prod fail closed.
	d := Evaluate(pol, EvalInput{Executable: "deploy", Args: []string{"check"}, CWD: "/srv/app"}, nil)
	if d.Action != ActionAllow {
		t.Fatalf("expected ActionAllow for /srv/app, got %+v", d)
	}
	if len(d.DenyCWDScopes) != 2 {
		t.Fatalf("expected 2 DenyCWDScopes (deny + ask), got %+v", d.DenyCWDScopes)
	}
	if len(d.DenyCWDScopes[0].In) != 1 || d.DenyCWDScopes[0].In[0] != "/srv/secrets" {
		t.Fatalf("expected first scope /srv/secrets, got %+v", d.DenyCWDScopes[0])
	}
	if len(d.DenyCWDScopes[1].In) != 1 || d.DenyCWDScopes[1].In[0] != "/srv/prod" {
		t.Fatalf("expected second scope /srv/prod from ask rule, got %+v", d.DenyCWDScopes[1])
	}

	// Ask rule using cwd_deny also propagates into DenyCWDScopes on allow.
	d = Evaluate(pol, EvalInput{Executable: "sync", Args: []string{"status"}, CWD: "/srv/safe"}, nil)
	if d.Action != ActionAllow {
		t.Fatalf("expected ActionAllow for sync in /srv/safe, got %+v", d)
	}
	if len(d.DenyCWDScopes) != 1 || len(d.DenyCWDScopes[0].NotIn) != 1 || d.DenyCWDScopes[0].NotIn[0] != "/srv/safe" {
		t.Fatalf("expected ask cwd_deny scope in DenyCWDScopes, got %+v", d.DenyCWDScopes)
	}

	// Direct ask match keeps only deny scopes so operator approval of /srv/prod is not blocked.
	d = Evaluate(pol, EvalInput{Executable: "deploy", Args: []string{"check"}, CWD: "/srv/prod"}, nil)
	if d.Action != ActionAsk || d.RuleID != "ask-prod" {
		t.Fatalf("expected ActionAsk on /srv/prod, got %+v", d)
	}
	if len(d.DenyCWDScopes) != 1 || d.DenyCWDScopes[0].In[0] != "/srv/secrets" {
		t.Fatalf("expected only deny rule scope on direct ActionAsk, got %+v", d.DenyCWDScopes)
	}

	// Session grant outside /srv/app and /srv/prod also carries ask CWD scopes.
	grants := []SessionGrant{{
		Executable: "deploy",
		Args:       []string{"check"},
		CWD:        "/srv/other",
	}}
	d = Evaluate(pol, EvalInput{Executable: "deploy", Args: []string{"check"}, CWD: "/srv/other"}, grants)
	if d.Action != ActionAllow || !d.SessionMatched {
		t.Fatalf("expected session grant match for /srv/other, got %+v", d)
	}
	if len(d.DenyCWDScopes) != 2 || d.DenyCWDScopes[1].In[0] != "/srv/prod" {
		t.Fatalf("expected session grant to carry ask CWD scope /srv/prod, got %+v", d.DenyCWDScopes)
	}
}

func TestParseErrorBoundariesAndAllowInterpreter(t *testing.T) {
	// Helper to build a policy JSON with > MaxPolicyRules.
	manyRules := make([]Rule, MaxPolicyRules+1)
	for i := range manyRules {
		manyRules[i] = Rule{
			ID:          fmt.Sprintf("r-%d", i),
			Action:      ActionDeny,
			Executables: []string{"rm"},
		}
	}
	manyRaw, err := json.Marshal(Policy{Version: PolicyVersion, Rules: manyRules})
	if err != nil {
		t.Fatal(err)
	}
	manyPatterns := make([]string, MaxRulePatterns+1)
	for i := range manyPatterns {
		manyPatterns[i] = "ok"
	}
	manyPatRaw, err := json.Marshal(Policy{
		Version: PolicyVersion,
		Rules: []Rule{{
			ID:          "too-many-pats",
			Action:      ActionAllow,
			Executables: []string{"ls"},
			Args:        ArgsMatcher{ArgPatterns: manyPatterns},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	manyForbidRaw, err := json.Marshal(Policy{
		Version: PolicyVersion,
		Rules: []Rule{{
			ID:          "too-many-forbid",
			Action:      ActionAllow,
			Executables: []string{"ls"},
			Args:        ArgsMatcher{AllowAnyArgs: true, ForbidArgPatterns: manyPatterns},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	longPat := strings.Repeat("a", MaxPatternBytes+1)
	errCases := []struct {
		name    string
		raw     []byte
		wantSub string
	}{
		{"empty input", nil, "empty"},
		{"oversize file", make([]byte, MaxPolicyFileBytes+1), "exceeds"},
		{"bad version", []byte(`{"version":2}`), "unsupported policy version"},
		{"invalid default_action", []byte(`{"version":1,"default_action":"maybe"}`), "invalid default_action"},
		{"invalid per_run_output_review", []byte(`{"version":1,"per_run_output_review":"sometimes"}`), "invalid per_run_output_review"},
		{"negative max_stdin_bytes", []byte(`{"version":1,"limits":{"max_stdin_bytes":-1}}`), "max_stdin_bytes"},
		{"too large max_stdin_bytes", []byte(`{"version":1,"limits":{"max_stdin_bytes":999999999}}`), "max_stdin_bytes"},
		{"too small max_output_bytes", []byte(`{"version":1,"limits":{"max_output_bytes":512}}`), "max_output_bytes"},
		{"too large max_output_bytes", []byte(`{"version":1,"limits":{"max_output_bytes":999999999}}`), "max_output_bytes"},
		{"negative max_exec_timeout_sec", []byte(`{"version":1,"limits":{"max_exec_timeout_sec":-5}}`), "max_exec_timeout_sec"},
		{"too large max_exec_timeout_sec", []byte(`{"version":1,"limits":{"max_exec_timeout_sec":3601}}`), "max_exec_timeout_sec"},
		{"too small ask_timeout_sec", []byte(`{"version":1,"limits":{"ask_timeout_sec":4}}`), "ask_timeout_sec"},
		{"too large ask_timeout_sec", []byte(`{"version":1,"limits":{"ask_timeout_sec":3601}}`), "ask_timeout_sec"},
		{"bad auto_redact regex enabled", []byte(`{"version":1,"auto_redact":{"enabled":true,"extra_patterns":["[bad"]}}`), "invalid auto_redact"},
		{"bad auto_redact regex disabled", []byte(`{"version":1,"auto_redact":{"enabled":false,"extra_patterns":["[bad"]}}`), "invalid auto_redact"},
		{"too many rules", manyRaw, "limit"},
		{"missing rule id", []byte(`{"version":1,"rules":[{"action":"deny","executables":["rm"]}]}`), "missing required field 'id'"},
		{"non-ASCII rule id", []byte("{\"version\":1,\"rules\":[{\"id\":\"r-caf\xc3\xa9\",\"action\":\"deny\",\"executables\":[\"rm\"]}]}"), "invalid id"},
		{"BiDi rule id", []byte("{\"version\":1,\"rules\":[{\"id\":\"r-\u202ebad\",\"action\":\"deny\",\"executables\":[\"rm\"]}]}"), "invalid id"},
		{"bad rule action", []byte(`{"version":1,"rules":[{"id":"r1","action":"run","executables":["ls"]}]}`), "invalid action"},
		{"empty executables", []byte(`{"version":1,"rules":[{"id":"r1","action":"deny","executables":[]}]}`), "at least one entry"},
		{"invalid executable", []byte(`{"version":1,"rules":[{"id":"r1","action":"deny","executables":["./bad"]}]}`), "invalid executable"},
		{"empty cwd_allow entry", []byte(`{"version":1,"rules":[{"id":"r1","action":"deny","executables":["rm"],"cwd_allow":[""]}]}`), "invalid cwd_allow"},
		{"relative cwd_allow entry", []byte(`{"version":1,"rules":[{"id":"r1","action":"deny","executables":["rm"],"cwd_allow":["rel"]}]}`), "invalid cwd_allow"},
		{"empty cwd_deny entry", []byte(`{"version":1,"rules":[{"id":"r1","action":"deny","executables":["rm"],"cwd_deny":[""]}]}`), "invalid cwd_deny"},
		{"traversal cwd_deny entry", []byte(`{"version":1,"rules":[{"id":"r1","action":"deny","executables":["rm"],"cwd_deny":["/srv/../etc"]}]}`), "invalid cwd_deny"},
		{"negative max_args", []byte(`{"version":1,"rules":[{"id":"r1","action":"allow","executables":["ls"],"args":{"max_args":-1}}]}`), "args.max_args"},
		{"too many arg_patterns", manyPatRaw, "args.arg_patterns exceeds limit"},
		{"too many forbid_arg_patterns", manyForbidRaw, "args.forbid_arg_patterns exceeds limit"},
		{"empty arg_patterns entry", []byte(`{"version":1,"rules":[{"id":"r1","action":"allow","executables":["ls"],"args":{"arg_patterns":[""]}}]}`), "invalid length"},
		{"oversized arg_patterns entry", []byte(`{"version":1,"rules":[{"id":"r1","action":"allow","executables":["ls"],"args":{"arg_patterns":["` + longPat + `"]}}]}`), "invalid length"},
		{"bad arg_patterns regex", []byte(`{"version":1,"rules":[{"id":"r1","action":"allow","executables":["ls"],"args":{"arg_patterns":["[bad"]}}]}`), "compile args.arg_patterns"},
		{"empty forbid_arg_patterns entry", []byte(`{"version":1,"rules":[{"id":"r1","action":"allow","executables":["ls"],"args":{"allow_any_args":true,"forbid_arg_patterns":[""]}}]}`), "invalid length"},
		{"oversized forbid_arg_patterns entry", []byte(`{"version":1,"rules":[{"id":"r1","action":"allow","executables":["ls"],"args":{"allow_any_args":true,"forbid_arg_patterns":["` + longPat + `"]}}]}`), "invalid length"},
		{"bad forbid_arg_patterns regex", []byte(`{"version":1,"rules":[{"id":"r1","action":"allow","executables":["ls"],"args":{"allow_any_args":true,"forbid_arg_patterns":["[bad"]}}]}`), "compile args.forbid_arg_patterns"},
	}
	for _, tc := range errCases {
		if _, _, err := Parse(tc.raw); err == nil || !strings.Contains(err.Error(), tc.wantSub) {
			t.Errorf("Parse(%s) err=%v, want substring %q", tc.name, err, tc.wantSub)
		}
	}

	// allow_interpreter=true succeeds with an operator warning.
	p, warnings, err := Parse([]byte(`{
		"version": 1,
		"rules": [{
			"id": "allow-py-version",
			"action": "allow",
			"executables": ["python3"],
			"allow_interpreter": true,
			"args": {"exact": ["--version"]}
		}]
	}`))
	if err != nil {
		t.Fatalf("Parse(allow_interpreter=true) failed: %v", err)
	}
	if len(warnings) == 0 || !strings.Contains(warnings[0], "python3") {
		t.Fatalf("expected interpreter override warning, got %v", warnings)
	}
	if d := Evaluate(p, EvalInput{Executable: "python3", Args: []string{"--version"}}, nil); d.Action != ActionAllow {
		t.Fatalf("expected allow for explicit allow_interpreter rule, got %+v", d)
	}
}

func TestEvaluateEdgeCasesAndSessionGrants(t *testing.T) {
	// nil policy falls back to DefaultPolicy (ask).
	if d := Evaluate(nil, EvalInput{Executable: "ls"}, nil); d.Action != ActionAsk {
		t.Fatalf("expected ActionAsk for nil policy, got %+v", d)
	}

	// Invalid CWD is denied.
	if d := Evaluate(DefaultPolicy(), EvalInput{Executable: "ls", CWD: "relative/path"}, nil); d.Action != ActionDeny {
		t.Fatalf("expected ActionDeny for relative CWD, got %+v", d)
	}

	// per_run_output_review="always", Rule.OutputReview, ArgPatterns-only, ForbidArgPatterns, MaxArgs.
	pol, _, err := Parse([]byte(`{
		"version": 1,
		"default_action": "ask",
		"per_run_output_review": "always",
		"rules": [
			{
				"id": "allow-ls-patterns",
				"action": "allow",
				"executables": ["ls"],
				"args": {
					"arg_patterns": ["-[la]+", "/tmp/[a-z]+"],
					"forbid_arg_patterns": ["secret"],
					"max_args": 2
				}
			}
		]
	}`))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if d := Evaluate(pol, EvalInput{Executable: "ls", Args: []string{"-la", "/tmp/work"}}, nil); d.Action != ActionAllow || !d.OutputReview {
		t.Fatalf("expected allow with OutputReview=true under always mode, got %+v", d)
	}
	if d := Evaluate(pol, EvalInput{Executable: "ls", Args: []string{"-la", "/tmp/secret"}}, nil); d.Action == ActionAllow {
		t.Fatalf("expected ForbidArgPatterns to block /tmp/secret, got %+v", d)
	}
	if d := Evaluate(pol, EvalInput{Executable: "ls", Args: []string{"-l", "-a", "/tmp/work"}}, nil); d.Action == ActionAllow {
		t.Fatalf("expected MaxArgs=2 to block 3 arguments, got %+v", d)
	}
	if d := Evaluate(pol, EvalInput{Executable: "ls", Args: []string{"/etc/passwd"}}, nil); d.Action == ActionAllow {
		t.Fatalf("expected unmatched ArgPatterns to fall through, got %+v", d)
	}

	// Rule.OutputReview=true overrides per_run_output_review="off".
	ruleReviewPol, _, err := Parse([]byte(`{
		"version": 1,
		"per_run_output_review": "off",
		"rules": [{
			"id": "allow-review",
			"action": "allow",
			"output_review": true,
			"executables": ["uname"],
			"args": {"exact": ["-a"]}
		}]
	}`))
	if err != nil {
		t.Fatalf("Parse ruleReviewPol failed: %v", err)
	}
	if d := Evaluate(ruleReviewPol, EvalInput{Executable: "uname", Args: []string{"-a"}}, nil); d.Action != ActionAllow || !d.OutputReview {
		t.Fatalf("expected Rule.OutputReview=true to set OutputReview, got %+v", d)
	}

	// Session grant timeout clamping and rejection boundaries.
	grants := []SessionGrant{{
		Executable:        "kubectl",
		Args:              []string{"get", "pods"},
		CWD:               "/srv/app",
		MaxExecTimeoutSec: 45,
		MaxOutputBytes:    4096,
		OutputReview:      true,
	}}
	// Request without timeout gets clamped to grant timeout 45 and carries OutputReview.
	d := Evaluate(DefaultPolicy(), EvalInput{Executable: "kubectl", Args: []string{"get", "pods"}, CWD: "/srv/app"}, grants)
	if d.Action != ActionAllow || !d.SessionMatched || d.MaxExecTimeoutSec != 45 || d.MaxOutputBytes != 4096 || !d.OutputReview {
		t.Fatalf("expected clamped session grant match, got %+v", d)
	}
	// Request exceeding grant timeout does not match session grant.
	d = Evaluate(DefaultPolicy(), EvalInput{Executable: "kubectl", Args: []string{"get", "pods"}, CWD: "/srv/app", ExecTimeoutSec: 90}, grants)
	if d.Action == ActionAllow {
		t.Fatalf("expected ExecTimeoutSec > grant limit to reject session match, got %+v", d)
	}
	// Different CWD, different executable, non-empty stdin, or interpreter never matches session grant.
	for _, req := range []EvalInput{
		{Executable: "kubectl", Args: []string{"get", "pods"}, CWD: "/srv/other"},
		{Executable: "helm", Args: []string{"get", "pods"}, CWD: "/srv/app"},
		{Executable: "kubectl", Args: []string{"get", "pods"}, CWD: "/srv/app", StdinSize: 1},
		{Executable: "python3", Args: []string{"-V"}, CWD: "/srv/app"},
	} {
		interpGrants := append(grants, SessionGrant{Executable: "python3", Args: []string{"-V"}, CWD: "/srv/app"})
		if d := Evaluate(DefaultPolicy(), req, interpGrants); d.Action == ActionAllow {
			t.Errorf("expected session grant rejection for %+v, got %+v", req, d)
		}
	}

	// IsPathWithin edge cases.
	if IsPathWithin("", "/srv") || IsPathWithin("/srv", "") || IsPathWithin("rel", "/srv") || !IsPathWithin("/srv/app", "/") {
		t.Fatal("unexpected IsPathWithin boundary behavior")
	}
}

func TestNewReloaderAndReadCheckedFileBoundaries(t *testing.T) {
	// NewReloader with empty path returns DefaultPolicy and empty Path().
	defaultRel, warnings, err := NewReloader("", false)
	if err != nil || len(warnings) != 0 {
		t.Fatalf("NewReloader('') failed: warnings=%v err=%v", warnings, err)
	}
	if defaultRel.Path() != "" {
		t.Fatalf("expected empty Path(), got %q", defaultRel.Path())
	}
	res := defaultRel.CheckReload()
	if res.Changed || res.DenyAll || res.Err != nil {
		t.Fatalf("expected no-op CheckReload for empty path, got %+v", res)
	}

	// NewReloader with valid file loads policy and exposes Path().
	dir := t.TempDir()
	polPath := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(polPath, StarterPolicyJSON(), 0o600); err != nil {
		t.Fatal(err)
	}
	fileRel, warnings, err := NewReloader(polPath, false)
	if err != nil {
		t.Fatalf("NewReloader(valid) failed: %v", err)
	}
	if fileRel.Path() != polPath || len(warnings) == 0 {
		t.Fatalf("unexpected NewReloader(valid): path=%q warnings=%v", fileRel.Path(), warnings)
	}
	if _, _, err := NewReloader(filepath.Join(dir, "missing.json"), false); err == nil {
		t.Fatal("expected NewReloader on missing file to fail")
	}

	// readCheckedPolicyFile rejects empty path, directory, FIFO, and oversized file.
	if _, err := readCheckedPolicyFile("", os.Geteuid()); err == nil {
		t.Fatal("expected error for empty policy path")
	}
	if _, err := readCheckedPolicyFile(dir, os.Geteuid()); err == nil || !strings.Contains(err.Error(), "non-regular") {
		t.Fatalf("expected non-regular error for directory, got %v", err)
	}
	fifoPath := filepath.Join(dir, "policy.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo failed: %v", err)
	}
	if _, err := readCheckedPolicyFile(fifoPath, os.Geteuid()); err == nil || !strings.Contains(err.Error(), "non-regular") {
		t.Fatalf("expected non-regular error for FIFO, got %v", err)
	}
	bigPath := filepath.Join(dir, "huge.json")
	if err := os.WriteFile(bigPath, make([]byte, MaxPolicyFileBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readCheckedPolicyFile(bigPath, os.Geteuid()); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected oversize error for >MaxPolicyFileBytes file, got %v", err)
	}

	// AutoRedactConfig.AutoRedactEnabled defaults to true when nil and honors explicit false.
	var cfg AutoRedactConfig
	if !cfg.AutoRedactEnabled() {
		t.Fatal("expected nil AutoRedactConfig.Enabled to default to true")
	}
	off := false
	cfg.Enabled = &off
	if cfg.AutoRedactEnabled() {
		t.Fatal("expected explicit false AutoRedactConfig.Enabled to return false")
	}
}

func TestParseOrUnifiedAndStreamingPolicyRules(t *testing.T) {
	// ParseOrUnified rejects empty and oversize inputs.
	if _, _, err := ParseOrUnified(nil); err == nil {
		t.Error("expected error for empty ParseOrUnified input")
	}
	if _, _, err := ParseOrUnified(make([]byte, MaxPolicyFileBytes+1)); err == nil {
		t.Error("expected error for oversize ParseOrUnified input")
	}

	// ParseOrUnified accepts a standalone policy.
	standalone := []byte(`{"version": 1, "default_action": "deny"}`)
	if p, _, err := ParseOrUnified(standalone); err != nil || p.DefaultAction != ActionDeny {
		t.Fatalf("ParseOrUnified(standalone) = (%+v, %v), want deny", p, err)
	}

	// ParseOrUnified returns DefaultPolicy when unified commands section is omitted or null.
	for _, raw := range [][]byte{
		[]byte(`{"version": 1, "proxy": {"version": 1, "default_action": "ask"}}`),
		[]byte(`{"version": 1, "commands": null, "proxy": {"version": 1}}`),
	} {
		p, _, err := ParseOrUnified(raw)
		if err != nil {
			t.Fatalf("ParseOrUnified(%s) failed: %v", string(raw), err)
		}
		if p.DefaultAction != ActionAsk {
			t.Errorf("ParseOrUnified(%s) default_action = %q, want ask", string(raw), p.DefaultAction)
		}
	}

	// ParseOrUnified rejects unsupported unified version and unknown top-level fields.
	if _, _, err := ParseOrUnified([]byte(`{"version": 2, "commands": {"version": 1}}`)); err == nil {
		t.Error("expected error for unified version 2")
	}
	if _, _, err := ParseOrUnified([]byte(`{"version": 1, "commands": {"version": 1}, "extra": true}`)); err == nil {
		t.Error("expected error for unknown unified envelope field")
	}

	// Reject stream=true on ask and deny rules.
	for _, act := range []string{"ask", "deny"} {
		raw := []byte(`{
			"version": 1,
			"rules": [{
				"id": "bad-stream-action",
				"action": "` + act + `",
				"stream": true,
				"executables": ["pytest"]
			}]
		}`)
		if _, _, err := Parse(raw); err == nil {
			t.Errorf("expected Parse error for stream=true on %s rule", act)
		}
	}

	// Validate stream byte limit bounds.
	badLimitCases := []string{
		`{"version": 1, "limits": {"max_stream_stdin_bytes": 512}}`,
		`{"version": 1, "limits": {"max_stream_stdin_bytes": 999999999}}`,
		`{"version": 1, "limits": {"max_stream_output_bytes": 512}}`,
		`{"version": 1, "limits": {"max_stream_output_bytes": 999999999}}`,
	}
	for _, tc := range badLimitCases {
		if _, _, err := Parse([]byte(tc)); err == nil {
			t.Errorf("expected Parse error for %s", tc)
		}
	}

	// Valid custom stream limits propagate to Decision and allow_stdin gates streaming allow.
	streamPolRaw := []byte(`{
		"version": 1,
		"default_action": "ask",
		"limits": {
			"max_stream_stdin_bytes": 4096,
			"max_stream_output_bytes": 8192
		},
		"rules": [
			{
				"id": "ask-review-out",
				"action": "ask",
				"output_review": true,
				"executables": ["cat"]
			},
			{
				"id": "allow-no-stdin",
				"action": "allow",
				"stream": true,
				"allow_stdin": false,
				"executables": ["pytest"],
				"args": {"allow_any_args": true}
			},
			{
				"id": "allow-with-stdin",
				"action": "allow",
				"stream": true,
				"allow_stdin": true,
				"executables": ["go"],
				"args": {"prefix": ["test"]}
			}
		]
	}`)
	sp, _, err := Parse(streamPolRaw)
	if err != nil {
		t.Fatalf("Parse(streamPolRaw) failed: %v", err)
	}

	// allow + stream=true + allow_stdin=false must not auto-allow streaming.
	dNoStdin := Evaluate(sp, EvalInput{Executable: "pytest", Args: []string{"-q"}, Stream: true}, nil)
	if dNoStdin.Action != ActionAsk || dNoStdin.Stream {
		t.Errorf("allow_stdin=false streaming decision = %+v, want ask without stream", dNoStdin)
	}
	// Non-streaming request without stdin still matches allow-no-stdin.
	dNonStream := Evaluate(sp, EvalInput{Executable: "pytest", Args: []string{"-q"}, Stream: false}, nil)
	if dNonStream.Action != ActionAllow || dNonStream.Stream {
		t.Errorf("non-streaming decision = %+v, want allow without stream", dNonStream)
	}

	// allow + stream=true + allow_stdin=true auto-allows streaming with configured limits.
	dWithStdin := Evaluate(sp, EvalInput{Executable: "go", Args: []string{"test", "./..."}, Stream: true}, nil)
	if dWithStdin.Action != ActionAllow || !dWithStdin.Stream {
		t.Errorf("allow_stdin=true streaming decision = %+v, want allow+stream", dWithStdin)
	}
	if dWithStdin.MaxStreamStdinBytes != 4096 || dWithStdin.MaxStreamOutputBytes != 8192 {
		t.Errorf("stream limits = (%d, %d), want (4096, 8192)", dWithStdin.MaxStreamStdinBytes, dWithStdin.MaxStreamOutputBytes)
	}

	// Ask rule with output_review=true denies streaming with active-voice reason.
	dAskConflict := Evaluate(sp, EvalInput{Executable: "cat", Args: []string{"file"}, Stream: true}, nil)
	if dAskConflict.Action != ActionDeny || !strings.Contains(dAskConflict.Reason, "do not combine streaming with output review") {
		t.Errorf("ask+output_review streaming decision = %+v, want deny with active-voice reason", dAskConflict)
	}
}
