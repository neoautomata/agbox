package remotedaemon

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"agbox/internal/remotepolicy"
	"agbox/internal/remoteproto"

	"golang.org/x/sys/unix"
)

// closeIgnoreTestErr closes a test pipe, socket, or rejected connection during cleanup.
// The helper ignores close errors because teardown runs after assertions finish.
func closeIgnoreTestErr(c io.Closer) {
	if c != nil {
		// Teardown ignores close errors after test assertions finish.
		_ = c.Close()
	}
}

// closeTestFD closes a test file descriptor after an assertion or failed expectation.
// The helper ignores close errors because tests handle prior descriptor checks directly.
func closeTestFD(fd int) {
	// Teardown ignores close errors on test file descriptors.
	_ = unix.Close(fd)
}

func TestValidatePassEnvAndSanitizePATH(t *testing.T) {
	for _, bad := range []string{"LD_PRELOAD", "LD_AUDIT", "PATH", "PWD", "IFS", "BASH_ENV", "PYTHONPATH", "NODE_OPTIONS", "GIT_SSH_COMMAND", "FOO=bar", "1BAD", ""} {
		if err := ValidatePassEnv(bad); err == nil {
			t.Errorf("expected ValidatePassEnv(%q) to fail", bad)
		}
	}
	for _, ok := range []string{"KUBECONFIG", "AWS_REGION", "MY_APP_ENV"} {
		if err := ValidatePassEnv(ok); err != nil {
			t.Errorf("expected ValidatePassEnv(%q) to pass, got %v", ok, err)
		}
	}

	// SanitizePATH strips relative, '.', and world-writable directories.
	tmp := t.TempDir()
	wwDir := filepath.Join(tmp, "world-writable")
	if err := os.Mkdir(wwDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(wwDir, 0o777); err != nil {
		t.Fatal(err)
	}

	safeDir := filepath.Join(tmp, "safe-bin")
	if err := os.Mkdir(safeDir, 0o700); err != nil {
		t.Fatal(err)
	}

	got := SanitizePATH(".:relative:"+wwDir+":"+safeDir, false, os.Geteuid())
	if strings.Contains(got, wwDir) || strings.Contains(got, "relative") {
		t.Fatalf("SanitizePATH retained unsafe entry: %q", got)
	}
	if !strings.Contains(got, safeDir) {
		t.Fatalf("SanitizePATH dropped safe user dir: %q", got)
	}

	strict := SanitizePATH(safeDir, true, os.Geteuid())
	if strings.Contains(strict, safeDir) {
		t.Fatalf("strict SanitizePATH should not include custom dir: %q", strict)
	}
}

func TestLookPathInIgnoresHostPATH(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "mytool")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho ok\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	// Present in dir -> found when dir is in sanitizedPATH, NOT found when omitted even if in host PATH.
	t.Setenv("PATH", dir)
	if got, err := LookPathIn(dir, "mytool"); err != nil || got != bin {
		t.Fatalf("LookPathIn(%q, mytool) = (%q, %v)", dir, got, err)
	}
	if _, err := LookPathIn("/usr/bin:/bin", "mytool"); err == nil {
		t.Fatal("LookPathIn must ignore os.Getenv(PATH)")
	}
}

func TestPinCWDAndSymlinkEscape(t *testing.T) {
	base := t.TempDir()
	allowed := filepath.Join(base, "allowed")
	secret := filepath.Join(base, "secret")
	if err := os.MkdirAll(allowed, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(secret, 0o700); err != nil {
		t.Fatal(err)
	}
	escapeLink := filepath.Join(allowed, "link-to-secret")
	if err := os.Symlink(secret, escapeLink); err != nil {
		t.Fatal(err)
	}

	// Symlink inside allowed pointing to secret must fail allowCWD check.
	if fd, _, err := PinCWD(escapeLink, allowed, []string{allowed}, nil, nil); err == nil {
		closeTestFD(fd)
		t.Fatal("expected symlink escape outside allowCWD to be rejected")
	}

	// Valid dir inside allowed passes and matches canonical path.
	fd, canon, err := PinCWD(allowed, allowed, []string{allowed}, nil, nil)
	if err != nil {
		t.Fatalf("PinCWD(allowed) failed: %v", err)
	}
	if err := unix.Close(fd); err != nil {
		t.Fatalf("close pinned fd: %v", err)
	}
	if canon == "" {
		t.Fatal("expected non-empty canonical cwd")
	}

	// Separate deny_cwd_scopes rejects secret even if allowCWD is empty.
	deny := []remoteproto.CWDScope{{In: []string{secret}}}
	if fd, _, err := PinCWD(escapeLink, allowed, nil, nil, deny); err == nil {
		closeTestFD(fd)
		t.Fatal("expected symlink target in deny_cwd_scopes to be rejected")
	}
}

func TestExecuteCommandIsolationNoNewPrivsAndSetsid(t *testing.T) {
	wd := t.TempDir()
	cfg := ExecConfig{
		SanitizedPATH:  SanitizePATH("", true, os.Geteuid()),
		DefaultCWD:     wd,
		AllowCWD:       []string{wd},
		MaxOutputBytes: 4096,
		MaxStdinBytes:  1024,
		ExecTimeout:    10 * time.Second,
		AllowNewPrivs:  false,
	}

	// Verify PR_SET_NO_NEW_PRIVS (NoNewPrivs: 1) in /proc/self/status and /dev/tty detachment.
	resp := ExecuteCommand(context.Background(), cfg, remoteproto.ExecRequest{
		ReqID:      "req-1",
		Executable: "/bin/sh",
		Args:       []string{"-c", "grep '^NoNewPrivs:' /proc/self/status; if (exec </dev/tty) 2>/dev/null; then echo HAS_TTY; else echo NO_TTY; fi; pwd"},
		CWD:        wd,
	})
	if resp.Status != remoteproto.StatusCompleted || resp.ExitCode != 0 {
		t.Fatalf("unexpected resp: %+v", resp)
	}
	outBytes, err := base64.StdEncoding.DecodeString(resp.StdoutB64)
	if err != nil {
		t.Fatalf("decode stdout: %v", err)
	}
	out := string(outBytes)
	if !strings.Contains(out, "NoNewPrivs:\t1") {
		t.Errorf("expected NoNewPrivs: 1 in child /proc/self/status, got %q", out)
	}
	if !strings.Contains(out, "NO_TTY") {
		t.Errorf("expected /dev/tty detached via Setsid, got %q", out)
	}

	// Verify stdin delivery and timeout enforcement.
	resp2 := ExecuteCommand(context.Background(), cfg, remoteproto.ExecRequest{
		ReqID:      "req-2",
		Executable: "cat",
		StdinB64:   base64.StdEncoding.EncodeToString([]byte("hello-stdin\n")),
	})
	out2, err := base64.StdEncoding.DecodeString(resp2.StdoutB64)
	if err != nil {
		t.Fatalf("decode cat stdout: %v", err)
	}
	if resp2.Status != remoteproto.StatusCompleted || string(out2) != "hello-stdin\n" {
		t.Fatalf("unexpected cat stdin resp: %+v out=%q", resp2, string(out2))
	}

	resp3 := ExecuteCommand(context.Background(), cfg, remoteproto.ExecRequest{
		ReqID:          "req-3",
		Executable:     "sleep",
		Args:           []string{"5"},
		ExecTimeoutSec: 1,
	})
	if resp3.Status != remoteproto.StatusTimeout || resp3.ExitCode != remoteproto.TimeoutExitCode {
		t.Fatalf("expected timeout status, got %+v", resp3)
	}
}

func TestAllowFromIPv4MappedIPv6Unmap(t *testing.T) {
	d, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		AllowFrom:  []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
	})
	if err != nil {
		t.Fatal(err)
	}
	mapped := &net.TCPAddr{IP: net.ParseIP("::ffff:127.0.0.1"), Port: 54321}
	if _, ok := d.allowPeerIP(mapped); !ok {
		t.Fatal("expected ::ffff:127.0.0.1 to match 127.0.0.1/32 after Unmap()")
	}
	other := &net.TCPAddr{IP: net.ParseIP("::ffff:10.0.0.5"), Port: 54321}
	if _, ok := d.allowPeerIP(other); ok {
		t.Fatal("expected ::ffff:10.0.0.5 to be rejected by 127.0.0.1/32")
	}
}

func TestPinCWDCanonicalizedScopesAndUnlinkedDir(t *testing.T) {
	base := t.TempDir()
	realRoot := filepath.Join(base, "real-home")
	appDir := filepath.Join(realRoot, "app")
	secretDir := filepath.Join(realRoot, "secret")
	if err := os.MkdirAll(appDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(secretDir, 0o700); err != nil {
		t.Fatal(err)
	}
	symRoot := filepath.Join(base, "home")
	if err := os.Symlink(realRoot, symRoot); err != nil {
		t.Fatal(err)
	}

	// allowScope with symlink parent matches canonical appDir.
	allowScope := &remoteproto.CWDScope{In: []string{filepath.Join(symRoot, "app")}}
	fd, canon, err := PinCWD(appDir, appDir, nil, allowScope, nil)
	if err != nil {
		t.Fatalf("expected symlinked allowScope root to canonicalize and match: %v", err)
	}
	if err := unix.Close(fd); err != nil {
		t.Fatalf("close pinned fd: %v", err)
	}
	if canon != appDir {
		t.Fatalf("canon = %q, want %q", canon, appDir)
	}

	// denyScopes with symlink parent denies canonical secretDir even when passed directly.
	denyScopes := []remoteproto.CWDScope{{In: []string{filepath.Join(symRoot, "secret")}}}
	if fd, _, err := PinCWD(secretDir, appDir, nil, nil, denyScopes); err == nil {
		closeTestFD(fd)
		t.Fatal("expected symlinked denyScopes root to canonicalize and reject secretDir")
	}

	// Symlinked parent with NotIn-only deny scope (cwd_deny) must not false-positive on the excluded dir.
	notInDeny := []remoteproto.CWDScope{{NotIn: []string{filepath.Join(symRoot, "app")}}}
	for _, reqPath := range []string{filepath.Join(symRoot, "app"), appDir} {
		fd, gotCanon, err := PinCWD(reqPath, appDir, nil, nil, notInDeny)
		if err != nil {
			t.Fatalf("PinCWD(%q) with NotIn-only symlinked deny scope false-positived: %v", reqPath, err)
		}
		if err := unix.Close(fd); err != nil {
			t.Fatalf("close pinned fd: %v", err)
		}
		if gotCanon != appDir {
			t.Fatalf("PinCWD(%q) canon = %q, want %q", reqPath, gotCanon, appDir)
		}
	}
	if fd, _, err := PinCWD(secretDir, appDir, nil, nil, notInDeny); err == nil {
		closeTestFD(fd)
		t.Fatal("expected NotIn-only deny scope to deny non-excluded secretDir")
	}

	// Symlinked parent with both In and NotIn deny scope allows excluded dir and denies sibling.
	bothDeny := []remoteproto.CWDScope{{In: []string{symRoot}, NotIn: []string{filepath.Join(symRoot, "app")}}}
	for _, reqPath := range []string{filepath.Join(symRoot, "app"), appDir} {
		fd, _, err := PinCWD(reqPath, appDir, nil, nil, bothDeny)
		if err != nil {
			t.Fatalf("PinCWD(%q) with In+NotIn symlinked deny scope false-positived: %v", reqPath, err)
		}
		if err := unix.Close(fd); err != nil {
			t.Fatalf("close pinned fd: %v", err)
		}
	}
	if fd, _, err := PinCWD(secretDir, appDir, nil, nil, bothDeny); err == nil {
		closeTestFD(fd)
		t.Fatal("expected In+NotIn deny scope to deny secretDir")
	}

	// Integration with remotepolicy: CWD-scoped ask rule populates DenyCWDScopes for PinCWD.
	polJSON := fmt.Sprintf(`{
		"version": 1,
		"default_action": "deny",
		"rules": [
			{"id": "ask-outside-app", "action": "ask", "executables": ["echo"], "args": {"exact": ["ok"]}, "cwd_deny": [%q]},
			{"id": "allow-echo", "action": "allow", "executables": ["echo"], "args": {"exact": ["ok"]}}
		]
	}`, filepath.Join(symRoot, "app"))
	pol, _, err := remotepolicy.Parse([]byte(polJSON))
	if err != nil {
		t.Fatalf("parse policy: %v", err)
	}
	dec := remotepolicy.Evaluate(pol, remotepolicy.EvalInput{
		Executable: "echo",
		Args:       []string{"ok"},
		CWD:        filepath.Join(symRoot, "app"),
		DefaultCWD: appDir,
	}, nil)
	if dec.Action != remotepolicy.ActionAllow || len(dec.DenyCWDScopes) != 1 {
		t.Fatalf("Evaluate = %+v, want ActionAllow with 1 DenyCWDScope", dec)
	}
	fd, _, err = PinCWD(filepath.Join(symRoot, "app"), appDir, nil, dec.AllowCWDScope, dec.DenyCWDScopes)
	if err != nil {
		t.Fatalf("PinCWD with policy DenyCWDScopes failed on allowed symlinked path: %v", err)
	}
	if err := unix.Close(fd); err != nil {
		t.Fatalf("close pinned fd: %v", err)
	}
	if fd, _, err := PinCWD(secretDir, appDir, nil, dec.AllowCWDScope, dec.DenyCWDScopes); err == nil {
		closeTestFD(fd)
		t.Fatal("expected PinCWD with policy DenyCWDScopes to reject secretDir")
	}

	// Nonexistent directory is rejected.
	missingDir := filepath.Join(realRoot, "does-not-exist")
	if fd, _, err := PinCWD(missingDir, appDir, nil, nil, nil); err == nil {
		closeTestFD(fd)
		t.Fatal("expected nonexistent directory to be rejected")
	}

	// Component-wise fallback walks valid directories and rejects symlink components.
	fbFD, err := openDirNoSymlinksFallback(appDir)
	if err != nil {
		t.Fatalf("openDirNoSymlinksFallback(valid) failed: %v", err)
	}
	if err := unix.Close(fbFD); err != nil {
		t.Fatalf("close fallback fd: %v", err)
	}
	if fbFD, err := openDirNoSymlinksFallback(filepath.Join(symRoot, "app")); err == nil {
		closeTestFD(fbFD)
		t.Fatal("expected openDirNoSymlinksFallback to reject symlink component")
	}
}

func TestPinCWDDenyScopeSymlinkOutsideIn(t *testing.T) {
	base := t.TempDir()
	inDir := filepath.Join(base, "in-scope")
	outsideDir := filepath.Join(base, "outside-target")
	excludedDir := filepath.Join(base, "excluded-target")
	for _, dir := range []string{inDir, outsideDir, excludedDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	linkToOutside := filepath.Join(inDir, "to-outside")
	if err := os.Symlink(outsideDir, linkToOutside); err != nil {
		t.Fatal(err)
	}
	linkToExcluded := filepath.Join(inDir, "to-excluded")
	if err := os.Symlink(excludedDir, linkToExcluded); err != nil {
		t.Fatal(err)
	}

	denyScopes := []remoteproto.CWDScope{{
		In:    []string{inDir},
		NotIn: []string{excludedDir},
	}}

	// Symlink inside ds.In pointing outside ds.In to a target not in ds.NotIn must be denied.
	if fd, _, err := PinCWD(linkToOutside, excludedDir, nil, nil, denyScopes); err == nil {
		closeTestFD(fd)
		t.Fatal("expected symlink inside ds.In pointing outside ds.NotIn to be denied")
	}

	// Symlink inside ds.In pointing outside ds.In to a target in ds.NotIn must be allowed.
	fd, canon, err := PinCWD(linkToExcluded, excludedDir, nil, nil, denyScopes)
	if err != nil {
		t.Fatalf("expected symlink inside ds.In pointing to ds.NotIn target to be allowed: %v", err)
	}
	if err := unix.Close(fd); err != nil {
		t.Fatalf("close pinned fd: %v", err)
	}
	if canon != excludedDir {
		t.Fatalf("canon = %q, want %q", canon, excludedDir)
	}
}

func TestBuildCleanEnvSweepFDsAndExecBoundaries(t *testing.T) {
	// BuildCleanEnv excludes host secrets, blocks PWD/PATH override, and deduplicates base keys.
	fakeEnv := map[string]string{
		"HOME":        "/home/tester",
		"USER":        "tester",
		"LANG":        "en_US.UTF-8",
		"TERM":        "xterm-256color",
		"PWD":         "/evil",
		"PATH":        "/evil/bin",
		"AWS_SECRET":  "do-not-leak",
		"CUSTOM_PASS": "ok-val",
		"LOGNAME":     "tester",
	}
	env := BuildCleanEnv(ExecConfig{
		SanitizedPATH: "/usr/bin:/bin",
		PassEnv:       []string{"HOME", "USER", "LOGNAME", "LANG", "TERM", "PWD", "PATH", "CUSTOM_PASS", "CUSTOM_PASS"},
		Getenv:        func(k string) string { return fakeEnv[k] },
	}, "/srv/work")
	counts := make(map[string]int)
	vals := make(map[string]string)
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			t.Fatalf("env entry %q lacks separator", kv)
		}
		counts[k]++
		vals[k] = v
	}
	for _, k := range []string{"HOME", "USER", "LOGNAME", "LANG", "TERM", "PWD", "PATH", "CUSTOM_PASS"} {
		if counts[k] != 1 {
			t.Errorf("expected exactly 1 entry for %s, got %d (%v)", k, counts[k], env)
		}
	}
	if vals["PWD"] != "/srv/work" || vals["PATH"] != "/usr/bin:/bin" || vals["CUSTOM_PASS"] != "ok-val" {
		t.Fatalf("unexpected clean env values: %+v", vals)
	}
	if _, leaked := vals["AWS_SECRET"]; leaked {
		t.Fatal("host secret leaked into clean child env")
	}

	// SweepUnexpectedFDs sets FD_CLOEXEC on an open FD > 2.
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer closeIgnoreTestErr(pr)
	defer closeIgnoreTestErr(pw)
	if _, err := unix.FcntlInt(pr.Fd(), unix.F_SETFD, 0); err != nil {
		t.Fatal(err)
	}
	SweepUnexpectedFDs()
	flags, err := unix.FcntlInt(pr.Fd(), unix.F_GETFD, 0)
	if err != nil {
		t.Fatal(err)
	}
	if flags&unix.FD_CLOEXEC == 0 {
		t.Fatalf("expected SweepUnexpectedFDs to set FD_CLOEXEC, got flags=0x%x", flags)
	}

	// checkExecutableFile rejects non-executable files.
	nonExec := filepath.Join(t.TempDir(), "not-exec")
	if err := os.WriteFile(nonExec, []byte("hi"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkExecutableFile(nonExec); err == nil {
		t.Fatal("expected checkExecutableFile to reject mode 0600 file")
	}

	wd := t.TempDir()
	otherDir := t.TempDir()
	cfg := ExecConfig{
		SanitizedPATH:  SanitizePATH("", true, os.Geteuid()),
		DefaultCWD:     wd,
		AllowCWD:       []string{wd},
		MaxOutputBytes: 128,
		MaxStdinBytes:  1024,
		ExecTimeout:    10 * time.Second,
		AllowNewPrivs:  false,
	}

	// Disallowed CWD scope returns StatusDenied.
	respDenied := ExecuteCommand(context.Background(), cfg, remoteproto.ExecRequest{
		ReqID:      "cwd-deny",
		Executable: "/bin/sh",
		Args:       []string{"-c", "echo hi"},
		CWD:        otherDir,
	})
	if respDenied.Status != remoteproto.StatusDenied {
		t.Fatalf("expected StatusDenied for disallowed CWD, got %+v", respDenied)
	}

	// Combined stdout + stderr truncation respects MaxOutputBytes.
	respTrunc := ExecuteCommand(context.Background(), cfg, remoteproto.ExecRequest{
		ReqID:      "trunc-1",
		Executable: "/bin/sh",
		Args:       []string{"-c", "head -c 100 /dev/zero | tr '\\0' 'A'; head -c 100 /dev/zero | tr '\\0' 'B' >&2"},
		CWD:        wd,
	})
	outB, err := base64.StdEncoding.DecodeString(respTrunc.StdoutB64)
	if err != nil {
		t.Fatalf("decode stdout: %v", err)
	}
	errB, err := base64.StdEncoding.DecodeString(respTrunc.StderrB64)
	if err != nil {
		t.Fatalf("decode stderr: %v", err)
	}
	if respTrunc.Status != remoteproto.StatusCompleted || len(outB)+len(errB) > 128 || (!respTrunc.StdoutTruncated && !respTrunc.StderrTruncated) {
		t.Fatalf("expected combined output <= 128 and truncated flag, got len=%d+%d resp=%+v", len(outB), len(errB), respTrunc)
	}

	// Runaway >16 MiB drain kills the child quickly via SIGKILL.
	startDrain := time.Now()
	respDrain := ExecuteCommand(context.Background(), cfg, remoteproto.ExecRequest{
		ReqID:          "drain-kill",
		Executable:     "/bin/sh",
		Args:           []string{"-c", "dd if=/dev/zero bs=65536 count=512 2>/dev/null"},
		CWD:            wd,
		ExecTimeoutSec: 10,
	})
	if respDrain.Status != remoteproto.StatusCompleted || respDrain.ExitCode == 0 {
		t.Fatalf("expected runaway drain child to be killed with non-zero exit, got %+v", respDrain)
	}
	if time.Since(startDrain) > 5*time.Second {
		t.Fatalf("runaway drain kill took too long: %v", time.Since(startDrain))
	}

	// Grandchild holding stdout pipe open is reaped on timeout via -pid SIGKILL and WaitDelay.
	startGC := time.Now()
	respGC := ExecuteCommand(context.Background(), cfg, remoteproto.ExecRequest{
		ReqID:          "grandchild-timeout",
		Executable:     "/bin/sh",
		Args:           []string{"-c", "(sleep 30) & sleep 30"},
		CWD:            wd,
		ExecTimeoutSec: 1,
	})
	if respGC.Status != remoteproto.StatusTimeout || respGC.ExitCode != remoteproto.TimeoutExitCode {
		t.Fatalf("expected timeout status for grandchild test, got %+v", respGC)
	}
	if time.Since(startGC) > 5*time.Second {
		t.Fatalf("grandchild timeout took too long to reap: %v", time.Since(startGC))
	}
}

type testClientSession struct {
	id        remoteproto.EphemeralIdentity
	conn      *tls.Conn
	serverFP  [32]byte
	sessionID [32]byte
	sas       string
	helloR    remoteproto.HelloPayload
}

func handshakeToReveal(t *testing.T, addr string, cliID remoteproto.EphemeralIdentity, corruptReveal bool) (*testClientSession, error) {
	t.Helper()
	raw, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return nil, err
	}
	tlsConn := tls.Client(raw, remoteproto.ClientTLSConfig(cliID, nil))
	if err := tlsConn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		closeIgnoreTestErr(tlsConn)
		return nil, err
	}
	if err := tlsConn.Handshake(); err != nil {
		closeIgnoreTestErr(tlsConn)
		return nil, err
	}
	srvDER := tlsConn.ConnectionState().PeerCertificates[0].Raw
	srvFP, _, err := remoteproto.VerifyPeerEd25519Cert([][]byte{srvDER}, nil)
	if err != nil {
		closeIgnoreTestErr(tlsConn)
		return nil, err
	}
	ekm, err := remoteproto.ExportPairingEKM(tlsConn)
	if err != nil {
		closeIgnoreTestErr(tlsConn)
		return nil, err
	}
	typ, payloadR, rawHelloR, err := remoteproto.ReadFrame(tlsConn, remoteproto.PreAuthMaxFrameBytes)
	if err != nil || typ != remoteproto.FrameHello {
		closeIgnoreTestErr(tlsConn)
		return nil, io.ErrUnexpectedEOF
	}
	var helloR remoteproto.HelloPayload
	if err := remoteproto.DecodeStrict(payloadR, &helloR); err != nil {
		closeIgnoreTestErr(tlsConn)
		return nil, err
	}
	rawHelloH, err := remoteproto.WriteFrame(tlsConn, remoteproto.FrameHello, remoteproto.HelloPayload{
		ProtoVer: remoteproto.ProtocolVersion,
		Role:     "host",
	}, remoteproto.PreAuthMaxFrameBytes)
	if err != nil {
		closeIgnoreTestErr(tlsConn)
		return nil, err
	}
	tr := remoteproto.ComputeTranscript(ekm, cliID.DER, srvDER, rawHelloR, rawHelloH)
	nH, err := remoteproto.RandomBytes32()
	if err != nil {
		closeIgnoreTestErr(tlsConn)
		return nil, err
	}
	commit := remoteproto.ComputeCommit(nH, tr)
	if _, err := remoteproto.WriteFrame(tlsConn, remoteproto.FrameCommit, remoteproto.CommitPayload{
		CommitHex: hex.EncodeToString(commit[:]),
	}, remoteproto.PreAuthMaxFrameBytes); err != nil {
		closeIgnoreTestErr(tlsConn)
		return nil, err
	}
	typ, nonceRBytes, _, err := remoteproto.ReadFrame(tlsConn, remoteproto.PreAuthMaxFrameBytes)
	if err != nil || typ != remoteproto.FrameNonce {
		closeIgnoreTestErr(tlsConn)
		return nil, io.ErrUnexpectedEOF
	}
	var nonceRMsg remoteproto.NoncePayload
	if err := remoteproto.DecodeStrict(nonceRBytes, &nonceRMsg); err != nil {
		closeIgnoreTestErr(tlsConn)
		return nil, err
	}
	nR, err := remoteproto.DecodeHex32(nonceRMsg.NonceHex)
	if err != nil {
		closeIgnoreTestErr(tlsConn)
		return nil, err
	}
	revealNonce := nH
	if corruptReveal {
		revealNonce[0] ^= 0xff
	}
	if _, err := remoteproto.WriteFrame(tlsConn, remoteproto.FrameReveal, remoteproto.NoncePayload{
		NonceHex: hex.EncodeToString(revealNonce[:]),
	}, remoteproto.PreAuthMaxFrameBytes); err != nil {
		closeIgnoreTestErr(tlsConn)
		return nil, err
	}
	sas, sid := remoteproto.DeriveSASAndSession(tr, nH, nR)
	return &testClientSession{
		id:        cliID,
		conn:      tlsConn,
		serverFP:  srvFP,
		sessionID: sid,
		sas:       sas,
		helloR:    helloR,
	}, nil
}

func pairTestClient(t *testing.T, addr string, cliID remoteproto.EphemeralIdentity, accept bool) (*testClientSession, error) {
	t.Helper()
	sess, err := handshakeToReveal(t, addr, cliID, false)
	if err != nil {
		return nil, err
	}
	if !accept {
		if _, err := remoteproto.WriteFrame(sess.conn, remoteproto.FramePairReject, remoteproto.PairDecisionPayload{Reason: "mismatch"}, remoteproto.PreAuthMaxFrameBytes); err != nil {
			closeIgnoreTestErr(sess.conn)
			return nil, err
		}
		closeIgnoreTestErr(sess.conn)
		return nil, nil
	}
	if _, err := remoteproto.WriteFrame(sess.conn, remoteproto.FramePairAck, remoteproto.PairDecisionPayload{}, remoteproto.PreAuthMaxFrameBytes); err != nil {
		closeIgnoreTestErr(sess.conn)
		return nil, err
	}
	typ, _, _, err := remoteproto.ReadFrame(sess.conn, remoteproto.PreAuthMaxFrameBytes)
	if err != nil || typ != remoteproto.FramePairAck {
		closeIgnoreTestErr(sess.conn)
		return nil, io.ErrUnexpectedEOF
	}
	if err := sess.conn.SetDeadline(time.Time{}); err != nil {
		closeIgnoreTestErr(sess.conn)
		return nil, err
	}
	return sess, nil
}

func TestDaemonPairingResumeConcurrencyAndGrace(t *testing.T) {
	wd := t.TempDir()
	var outBuf, errBuf bytes.Buffer
	d, err := New(Config{
		ListenAddr:     "127.0.0.1:0",
		AllowCWD:       []string{wd},
		ReconnectGrace: 200 * time.Millisecond,
		IdleTimeout:    30 * time.Second,
		Stdout:         &outBuf,
		Stderr:         &errBuf,
		PromptConfirm: func(_ context.Context, _, _ string) (bool, error) {
			return true, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := d.Listen()
	if err != nil {
		t.Fatal(err)
	}
	serveDone := make(chan error, 1)
	serveCtx, cancelServe := context.WithCancel(context.Background())
	defer cancelServe()
	go func() { serveDone <- d.Serve(serveCtx) }()
	defer d.Close()

	cliID, err := remoteproto.GenerateEphemeralIdentity("test-broker")
	if err != nil {
		t.Fatal(err)
	}
	sess1, err := pairTestClient(t, addr.String(), cliID, true)
	if err != nil {
		t.Fatalf("initial pairing failed: %v", err)
	}

	// Single-command concurrency rejection: start slow sleep, send second EXEC_REQ concurrently -> denied.
	if _, err := remoteproto.WriteFrame(sess1.conn, remoteproto.FrameExecReq, remoteproto.ExecRequest{
		ReqID:          "slow-1",
		Executable:     "sleep",
		Args:           []string{"2"},
		CWD:            wd,
		ExecTimeoutSec: 5,
	}, remoteproto.PostAuthMaxFrameBytes); err != nil {
		t.Fatal(err)
	}
	// Poll until slow-1 claims activeCancel.
	waitDeadline := time.Now().Add(2 * time.Second)
	for {
		d.cmdMu.Lock()
		active := d.activeCancel != nil
		d.cmdMu.Unlock()
		if active {
			break
		}
		if time.Now().After(waitDeadline) {
			t.Fatal("timed out waiting for slow-1 to claim activeCancel")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := remoteproto.WriteFrame(sess1.conn, remoteproto.FrameExecReq, remoteproto.ExecRequest{
		ReqID:      "concurrent-2",
		Executable: "echo",
		Args:       []string{"hi"},
		CWD:        wd,
	}, remoteproto.PostAuthMaxFrameBytes); err != nil {
		t.Fatal(err)
	}

	// Read response for concurrent-2 (must be StatusDenied).
	if err := sess1.conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	typ, payload, _, err := remoteproto.ReadFrame(sess1.conn, remoteproto.PostAuthMaxFrameBytes)
	if err != nil || typ != remoteproto.FrameExecResp {
		t.Fatalf("expected exec_resp for concurrent-2, got typ=%q err=%v", typ, err)
	}
	var resp2 remoteproto.ExecResponse
	if err := remoteproto.DecodeStrict(payload, &resp2); err != nil || resp2.ReqID != "concurrent-2" || resp2.Status != remoteproto.StatusDenied {
		t.Fatalf("expected concurrent-2 StatusDenied, got %+v err=%v", resp2, err)
	}

	// RESUME with wrong session_id and stale seq=1 must fail.
	dialResume := func(sidHex string, seq uint64) (*tls.Conn, error) {
		raw, err := net.DialTimeout("tcp", addr.String(), 2*time.Second)
		if err != nil {
			return nil, err
		}
		tc := tls.Client(raw, remoteproto.ClientTLSConfig(cliID, &sess1.serverFP))
		if err := tc.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			closeIgnoreTestErr(tc)
			return nil, err
		}
		if err := tc.Handshake(); err != nil {
			closeIgnoreTestErr(tc)
			return nil, err
		}
		if _, err := remoteproto.WriteFrame(tc, remoteproto.FrameResume, remoteproto.ResumePayload{
			SessionIDHex: sidHex,
			ConnSeq:      seq,
		}, remoteproto.PreAuthMaxFrameBytes); err != nil {
			closeIgnoreTestErr(tc)
			return nil, err
		}
		rTyp, rPay, _, err := remoteproto.ReadFrame(tc, remoteproto.PreAuthMaxFrameBytes)
		if err != nil || rTyp != remoteproto.FrameResumeOK {
			closeIgnoreTestErr(tc)
			return nil, io.ErrUnexpectedEOF
		}
		var okMsg remoteproto.ResumeOKPayload
		if err := remoteproto.DecodeStrict(rPay, &okMsg); err != nil || okMsg.ConnSeq != seq {
			closeIgnoreTestErr(tc)
			return nil, io.ErrUnexpectedEOF
		}
		if err := tc.SetDeadline(time.Time{}); err != nil {
			closeIgnoreTestErr(tc)
			return nil, err
		}
		return tc, nil
	}

	// Note: reset IP rate limiter between deliberate failure probes in this unit test.
	if cBad, err := dialResume(strings.Repeat("0", 64), 2); err == nil {
		closeIgnoreTestErr(cBad)
		t.Fatal("expected RESUME with wrong session_id to fail")
	}
	d.rateMu.Lock()
	clear(d.rateState)
	d.rateMu.Unlock()

	if cStale, err := dialResume(hex.EncodeToString(sess1.sessionID[:]), 1); err == nil {
		closeIgnoreTestErr(cStale)
		t.Fatal("expected RESUME with stale seq=1 to fail")
	}
	d.rateMu.Lock()
	clear(d.rateState)
	d.rateMu.Unlock()

	// Valid RESUME(sid, seq=2) atomically supersedes sess1 without killing seq=2 when sess1 closes.
	conn2, err := dialResume(hex.EncodeToString(sess1.sessionID[:]), 2)
	if err != nil {
		t.Fatalf("valid RESUME(seq=2) failed: %v", err)
	}
	closeIgnoreTestErr(sess1.conn)

	// Wait longer than ReconnectGrace to prove closing stale seq=1 did NOT trigger grace expiry on seq=2.
	time.Sleep(300 * time.Millisecond)

	if _, err := remoteproto.WriteFrame(conn2, remoteproto.FrameExecReq, remoteproto.ExecRequest{
		ReqID:      "after-resume",
		Executable: "echo",
		Args:       []string{"resumed-ok"},
		CWD:        wd,
	}, remoteproto.PostAuthMaxFrameBytes); err != nil {
		t.Fatalf("write EXEC_REQ on seq=2 failed: %v", err)
	}
	if err := conn2.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	typ, payload, _, err = remoteproto.ReadFrame(conn2, remoteproto.PostAuthMaxFrameBytes)
	if err != nil || typ != remoteproto.FrameExecResp {
		t.Fatalf("expected EXEC_RESP on seq=2, got typ=%q err=%v", typ, err)
	}
	var respAfter remoteproto.ExecResponse
	if err := remoteproto.DecodeStrict(payload, &respAfter); err != nil || respAfter.Status != remoteproto.StatusCompleted {
		t.Fatalf("unexpected resp after resume: %+v err=%v", respAfter, err)
	}

	// Dropping conn2 without BYE starts ReconnectGrace and cleanly exits Serve after 200 ms.
	closeIgnoreTestErr(conn2)
	select {
	case err := <-serveDone:
		if err != nil {
			t.Fatalf("Serve returned error after grace expiry: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("expected daemon Serve to exit after ReconnectGrace expiry")
	}
}

func TestDaemonImmediateExecAfterResumeWhileCommandRunning(t *testing.T) {
	wd := t.TempDir()
	var outBuf, errBuf bytes.Buffer
	d, err := New(Config{
		ListenAddr:     "127.0.0.1:0",
		AllowCWD:       []string{wd},
		ReconnectGrace: 2 * time.Second,
		IdleTimeout:    30 * time.Second,
		Stdout:         &outBuf,
		Stderr:         &errBuf,
		PromptConfirm: func(_ context.Context, _, _ string) (bool, error) {
			return true, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := d.Listen()
	if err != nil {
		t.Fatal(err)
	}
	serveDone := make(chan error, 1)
	serveCtx, cancelServe := context.WithCancel(context.Background())
	defer cancelServe()
	go func() { serveDone <- d.Serve(serveCtx) }()
	defer d.Close()

	cliID, err := remoteproto.GenerateEphemeralIdentity("test-broker-resume")
	if err != nil {
		t.Fatal(err)
	}
	sess1, err := pairTestClient(t, addr.String(), cliID, true)
	if err != nil {
		t.Fatalf("initial pairing failed: %v", err)
	}
	defer closeIgnoreTestErr(sess1.conn)

	// Start a long-running command on seq=1 and poll until it holds activeCancel.
	if _, err := remoteproto.WriteFrame(sess1.conn, remoteproto.FrameExecReq, remoteproto.ExecRequest{
		ReqID:          "long-1",
		Executable:     "sleep",
		Args:           []string{"30"},
		CWD:            wd,
		ExecTimeoutSec: 30,
	}, remoteproto.PostAuthMaxFrameBytes); err != nil {
		t.Fatal(err)
	}
	waitDeadline := time.Now().Add(2 * time.Second)
	for {
		d.cmdMu.Lock()
		active := d.activeCancel != nil
		d.cmdMu.Unlock()
		if active {
			break
		}
		if time.Now().After(waitDeadline) {
			t.Fatal("timed out waiting for long-1 to claim activeCancel")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Resume on seq=2 while long-1 is still running on seq=1.
	raw, err := net.DialTimeout("tcp", addr.String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn2 := tls.Client(raw, remoteproto.ClientTLSConfig(cliID, &sess1.serverFP))
	defer closeIgnoreTestErr(conn2)
	if err := conn2.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := conn2.Handshake(); err != nil {
		t.Fatal(err)
	}
	if _, err := remoteproto.WriteFrame(conn2, remoteproto.FrameResume, remoteproto.ResumePayload{
		SessionIDHex: hex.EncodeToString(sess1.sessionID[:]),
		ConnSeq:      2,
	}, remoteproto.PreAuthMaxFrameBytes); err != nil {
		t.Fatal(err)
	}
	rTyp, rPay, _, err := remoteproto.ReadFrame(conn2, remoteproto.PreAuthMaxFrameBytes)
	if err != nil || rTyp != remoteproto.FrameResumeOK {
		t.Fatalf("expected RESUME_OK, got typ=%q err=%v", rTyp, err)
	}
	var okMsg remoteproto.ResumeOKPayload
	if err := remoteproto.DecodeStrict(rPay, &okMsg); err != nil || okMsg.ConnSeq != 2 {
		t.Fatalf("unexpected RESUME_OK payload: %+v err=%v", okMsg, err)
	}

	// Send EXEC_REQ immediately after RESUME_OK with no sleep.
	if _, err := remoteproto.WriteFrame(conn2, remoteproto.FrameExecReq, remoteproto.ExecRequest{
		ReqID:      "immediate-2",
		Executable: "echo",
		Args:       []string{"immediate-ok"},
		CWD:        wd,
	}, remoteproto.PostAuthMaxFrameBytes); err != nil {
		t.Fatal(err)
	}
	typ, payload, _, err := remoteproto.ReadFrame(conn2, remoteproto.PostAuthMaxFrameBytes)
	if err != nil || typ != remoteproto.FrameExecResp {
		t.Fatalf("expected EXEC_RESP on seq=2, got typ=%q err=%v", typ, err)
	}
	var resp remoteproto.ExecResponse
	if err := remoteproto.DecodeStrict(payload, &resp); err != nil {
		t.Fatalf("decode EXEC_RESP failed: %v", err)
	}
	outBytes, err := base64.StdEncoding.DecodeString(resp.StdoutB64)
	if err != nil {
		t.Fatalf("decode immediate stdout: %v", err)
	}
	if resp.ReqID != "immediate-2" || resp.Status != remoteproto.StatusCompleted || string(outBytes) != "immediate-ok\n" {
		t.Fatalf("expected immediate EXEC_REQ after RESUME to succeed, got %+v out=%q", resp, string(outBytes))
	}

	if _, err := remoteproto.WriteFrame(conn2, remoteproto.FrameBye, nil, remoteproto.PostAuthMaxFrameBytes); err != nil {
		t.Fatalf("write BYE frame: %v", err)
	}
	select {
	case err := <-serveDone:
		if err != nil {
			t.Fatalf("Serve returned error after BYE: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("expected daemon Serve to exit after BYE")
	}
}

func TestDaemonPairRejectAbortsPromptAndPromptBusySerializer(t *testing.T) {
	wd := t.TempDir()
	promptStarted := make(chan struct{}, 2)
	promptAborted := make(chan error, 2)
	var outBuf, errBuf bytes.Buffer

	d, err := New(Config{
		ListenAddr:  "127.0.0.1:0",
		AllowCWD:    []string{wd},
		IdleTimeout: 30 * time.Second,
		Stdout:      &outBuf,
		Stderr:      &errBuf,
		PromptConfirm: func(ctx context.Context, _, _ string) (bool, error) {
			promptStarted <- struct{}{}
			<-ctx.Done()
			promptAborted <- ctx.Err()
			return false, ctx.Err()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := d.Listen()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	go func() { serveDone <- d.Serve(ctx) }()
	defer func() {
		cancel()
		d.Close()
		if err := <-serveDone; err != nil {
			t.Errorf("Serve returned error: %v", err)
		}
	}()

	// Start client 1 through commit-reveal so daemon enters PromptConfirm and sets promptBusy=true.
	id1, err := remoteproto.GenerateEphemeralIdentity("c1")
	if err != nil {
		t.Fatal(err)
	}
	id2, err := remoteproto.GenerateEphemeralIdentity("c2")
	if err != nil {
		t.Fatal(err)
	}

	s1, err := handshakeToReveal(t, addr.String(), id1, false)
	if err != nil {
		t.Fatalf("handshake client 1: %v", err)
	}
	defer closeIgnoreTestErr(s1.conn)

	select {
	case <-promptStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for client 1 to reach PromptConfirm")
	}

	// Second concurrent entrant receives FramePairReject ("pairing busy") immediately.
	s2, err := handshakeToReveal(t, addr.String(), id2, false)
	if err != nil {
		t.Fatalf("handshake client 2: %v", err)
	}
	defer closeIgnoreTestErr(s2.conn)
	typ, payload, _, err := remoteproto.ReadFrame(s2.conn, remoteproto.PreAuthMaxFrameBytes)
	if err != nil || typ != remoteproto.FramePairReject {
		t.Fatalf("expected FramePairReject for busy prompt entrant, got typ=%q err=%v", typ, err)
	}
	var rej remoteproto.PairDecisionPayload
	if err := remoteproto.DecodeStrict(payload, &rej); err != nil || !strings.Contains(rej.Reason, "busy") {
		t.Fatalf("expected busy rejection payload, got %+v err=%v", rej, err)
	}

	// Client 1 sends PAIR_REJECT and aborts daemon's PromptConfirm immediately.
	startRej := time.Now()
	if _, err := remoteproto.WriteFrame(s1.conn, remoteproto.FramePairReject, remoteproto.PairDecisionPayload{Reason: "nope"}, remoteproto.PreAuthMaxFrameBytes); err != nil {
		t.Fatal(err)
	}
	select {
	case pErr := <-promptAborted:
		if pErr == nil {
			t.Fatal("expected prompt context cancellation on peer PAIR_REJECT")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("PAIR_REJECT did not abort local pairing prompt immediately")
	}
	if time.Since(startRej) > time.Second {
		t.Fatalf("PAIR_REJECT abort took too long: %v", time.Since(startRej))
	}

	// Verify confirmPairing prompt text includes user@host (uid=N), default_cwd, and root warning when uid == 0.
	var pOut bytes.Buffer
	dPrompt := &Daemon{
		cfg:     Config{Stdin: strings.NewReader("n\n"), Stdout: &pOut, Stderr: io.Discard},
		execCfg: ExecConfig{DefaultCWD: "/srv/app"},
		userStr: "root",
		hostStr: "prod-box",
		uid:     0,
	}
	confirmed, err := dPrompt.confirmPairing(context.Background(), "127.0.0.1:50000", "ABCD-EFGH-JKMN")
	if err != nil || confirmed {
		t.Fatalf("confirmPairing(\"n\\n\") = (%v, %v), want (false, nil)", confirmed, err)
	}
	promptText := pOut.String()
	for _, want := range []string{"root@prod-box (uid=0)", "[WARNING: REMOTE DAEMON IS RUNNING AS ROOT]", "/srv/app", "ABCD-EFGH-JKMN"} {
		if !strings.Contains(promptText, want) {
			t.Errorf("confirmPairing prompt missing %q: %s", want, promptText)
		}
	}
}

func TestNewConfigValidationAndAllowFromBoundaries(t *testing.T) {
	wd := t.TempDir()

	// Exceeding hard limits, bad pass-env, bad allow-cwd, invalid zero prefix, and IPv4-mapped < 96 fail closed.
	cases := []struct {
		name string
		cfg  Config
		want string
	}{
		{
			name: "max_output_exceeded",
			cfg:  Config{AllowCWD: []string{wd}, MaxOutputBytes: remoteproto.MaxOutputBytes + 1},
			want: "--max-output",
		},
		{
			name: "max_stdin_exceeded",
			cfg:  Config{AllowCWD: []string{wd}, MaxStdinBytes: remoteproto.MaxStdinBytes + 1},
			want: "--max-stdin",
		},
		{
			name: "dangerous_pass_env",
			cfg:  Config{AllowCWD: []string{wd}, PassEnv: []string{"LD_PRELOAD"}},
			want: "LD_PRELOAD",
		},
		{
			name: "missing_allow_cwd",
			cfg:  Config{AllowCWD: []string{filepath.Join(wd, "missing")}},
			want: "--allow-cwd",
		},
		{
			name: "invalid_zero_prefix",
			cfg:  Config{AllowCWD: []string{wd}, AllowFrom: []netip.Prefix{{}}},
			want: "--allow-from",
		},
		{
			name: "ipv4_mapped_below_96",
			cfg:  Config{AllowCWD: []string{wd}, AllowFrom: []netip.Prefix{netip.MustParsePrefix("::ffff:127.0.0.1/64")}},
			want: "at least 96",
		},
		{
			name: "ipv4_mapped_95",
			cfg:  Config{AllowCWD: []string{wd}, AllowFrom: []netip.Prefix{netip.MustParsePrefix("::ffff:127.0.0.1/95")}},
			want: "at least 96",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := New(tc.cfg); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("New(%s) = err %v, want substring %q", tc.name, err, tc.want)
			}
		})
	}

	// Valid IPv4-mapped >= 96 prefixes normalize cleanly.
	d, err := New(Config{
		AllowCWD: []string{wd},
		AllowFrom: []netip.Prefix{
			netip.MustParsePrefix("::ffff:127.0.0.1/104"),
			netip.MustParsePrefix("::ffff:10.0.0.1/96"),
		},
	})
	if err != nil {
		t.Fatalf("New(valid IPv4-mapped >= 96): %v", err)
	}
	if len(d.cfg.AllowFrom) != 2 || d.cfg.AllowFrom[0].String() != "127.0.0.0/8" || d.cfg.AllowFrom[1].String() != "0.0.0.0/0" {
		t.Fatalf("normalized AllowFrom = %v, want [127.0.0.0/8 0.0.0.0/0]", d.cfg.AllowFrom)
	}
}

func TestPrintBannerAndDiscoverReachableIPs(t *testing.T) {
	wd := t.TempDir()

	// Calling PrintBanner before Listen is a safe no-op.
	var noOpOut, noOpErr bytes.Buffer
	dNil, err := New(Config{ListenAddr: "127.0.0.1:0", AllowCWD: []string{wd}, Stdout: &noOpOut, Stderr: &noOpErr})
	if err != nil {
		t.Fatal(err)
	}
	dNil.PrintBanner()
	if noOpOut.Len() != 0 || noOpErr.Len() != 0 {
		t.Fatalf("expected PrintBanner before Listen to emit nothing, got out=%q err=%q", noOpOut.String(), noOpErr.String())
	}

	// Wildcard without --allow-from warns on stderr.
	var wcOut, wcErr bytes.Buffer
	dWC, err := New(Config{ListenAddr: "0.0.0.0:0", AllowCWD: []string{wd}, Stdout: &wcOut, Stderr: &wcErr})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dWC.Listen(); err != nil {
		t.Fatal(err)
	}
	defer dWC.Close()
	dWC.PrintBanner()
	if !strings.Contains(wcErr.String(), "without --allow-from") {
		t.Errorf("expected wildcard warning without --allow-from, got stderr=%q", wcErr.String())
	}
	if !strings.Contains(wcOut.String(), "Waiting for host broker connection") {
		t.Errorf("expected waiting line in banner, got stdout=%q", wcOut.String())
	}

	// Wildcard with --allow-from omits the open-interface warning.
	var wcAllowOut, wcAllowErr bytes.Buffer
	dWCAllow, err := New(Config{
		ListenAddr: "0.0.0.0:0",
		AllowCWD:   []string{wd},
		AllowFrom:  []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		Stdout:     &wcAllowOut,
		Stderr:     &wcAllowErr,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dWCAllow.Listen(); err != nil {
		t.Fatal(err)
	}
	defer dWCAllow.Close()
	dWCAllow.PrintBanner()
	if strings.Contains(wcAllowErr.String(), "without --allow-from") {
		t.Errorf("unexpected --allow-from warning when AllowFrom is set: %q", wcAllowErr.String())
	}

	// Loopback listener prints exact connect host:port without warning.
	var loOut, loErr bytes.Buffer
	dLo, err := New(Config{ListenAddr: "127.0.0.1:0", AllowCWD: []string{wd}, Stdout: &loOut, Stderr: &loErr})
	if err != nil {
		t.Fatal(err)
	}
	loAddr, err := dLo.Listen()
	if err != nil {
		t.Fatal(err)
	}
	defer dLo.Close()
	dLo.PrintBanner()
	if !strings.Contains(loOut.String(), "agbox remote connect "+loAddr.String()) {
		t.Errorf("expected loopback connect command %q in stdout: %q", loAddr.String(), loOut.String())
	}
	if loErr.Len() != 0 {
		t.Errorf("unexpected stderr on loopback banner: %q", loErr.String())
	}

	// discoverReachableIPs returns valid non-loopback, non-link-local IP strings.
	for _, s := range discoverReachableIPs() {
		ip := net.ParseIP(s)
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
			t.Errorf("discoverReachableIPs returned invalid or excluded IP %q", s)
		}
	}
}

func TestConfirmPairingAndReadLineFilePollWithPipe(t *testing.T) {
	t.Run("confirm_yes", func(t *testing.T) {
		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer closeIgnoreTestErr(pr)
		if _, err := pw.WriteString("y\n"); err != nil {
			t.Fatal(err)
		}
		if err := pw.Close(); err != nil {
			t.Fatal(err)
		}
		d := &Daemon{
			cfg:     Config{Stdin: pr, Stdout: io.Discard, Stderr: io.Discard},
			execCfg: ExecConfig{DefaultCWD: "/tmp"},
			userStr: "agent",
			hostStr: "host",
			uid:     1000,
		}
		ok, err := d.confirmPairing(context.Background(), "127.0.0.1:1234", "ABCD-EFGH-JKMN")
		if err != nil || !ok {
			t.Fatalf("confirmPairing(y) = (%v, %v), want (true, nil)", ok, err)
		}
	})

	t.Run("confirm_no", func(t *testing.T) {
		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer closeIgnoreTestErr(pr)
		if _, err := pw.WriteString("n\n"); err != nil {
			t.Fatal(err)
		}
		if err := pw.Close(); err != nil {
			t.Fatal(err)
		}
		d := &Daemon{
			cfg:     Config{Stdin: pr, Stdout: io.Discard, Stderr: io.Discard},
			execCfg: ExecConfig{DefaultCWD: "/tmp"},
			userStr: "agent",
			hostStr: "host",
			uid:     1000,
		}
		ok, err := d.confirmPairing(context.Background(), "127.0.0.1:1234", "ABCD-EFGH-JKMN")
		if err != nil || ok {
			t.Fatalf("confirmPairing(n) = (%v, %v), want (false, nil)", ok, err)
		}
	})

	t.Run("eof_without_trailing_newline", func(t *testing.T) {
		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer closeIgnoreTestErr(pr)
		if _, err := pw.WriteString("yes"); err != nil {
			t.Fatal(err)
		}
		if err := pw.Close(); err != nil {
			t.Fatal(err)
		}
		line, err := readLineFilePoll(context.Background(), int(pr.Fd()))
		if err != nil || line != "yes" {
			t.Fatalf("readLineFilePoll(eof non-empty) = (%q, %v), want (\"yes\", nil)", line, err)
		}
	})

	t.Run("closed_pipe_eof", func(t *testing.T) {
		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer closeIgnoreTestErr(pr)
		if err := pw.Close(); err != nil {
			t.Fatal(err)
		}
		line, err := readLineFilePoll(context.Background(), int(pr.Fd()))
		if err != io.EOF || line != "" {
			t.Fatalf("readLineFilePoll(empty EOF) = (%q, %v), want (\"\", io.EOF)", line, err)
		}
	})

	t.Run("context_cancel", func(t *testing.T) {
		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer closeIgnoreTestErr(pr)
		defer closeIgnoreTestErr(pw)
		ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		defer cancel()
		_, err = readLineFilePoll(ctx, int(pr.Fd()))
		if err != context.DeadlineExceeded {
			t.Fatalf("readLineFilePoll(cancel) err = %v, want DeadlineExceeded", err)
		}
	})
}

func TestDaemonSecurityRejectionsCancelPingAndIdleTimeout(t *testing.T) {
	t.Run("commit_mismatch_and_rate_limit", func(t *testing.T) {
		wd := t.TempDir()
		d, err := New(Config{
			ListenAddr:  "127.0.0.1:0",
			AllowCWD:    []string{wd},
			IdleTimeout: 30 * time.Second,
			Stdout:      io.Discard,
			Stderr:      io.Discard,
			PromptConfirm: func(_ context.Context, _, _ string) (bool, error) {
				return true, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		addr, err := d.Listen()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		serveDone := make(chan error, 1)
		go func() { serveDone <- d.Serve(ctx) }()
		defer func() {
			cancel()
			d.Close()
			if err := <-serveDone; err != nil {
				t.Errorf("Serve returned error: %v", err)
			}
		}()

		cliID, err := remoteproto.GenerateEphemeralIdentity("bad-commit")
		if err != nil {
			t.Fatal(err)
		}
		sess, err := handshakeToReveal(t, addr.String(), cliID, true)
		if err != nil {
			t.Fatalf("handshakeToReveal(corrupt): %v", err)
		}
		defer closeIgnoreTestErr(sess.conn)
		// Daemon must close the connection on Vaudenay commit mismatch.
		if err := sess.conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if typ, _, _, rErr := remoteproto.ReadFrame(sess.conn, remoteproto.PreAuthMaxFrameBytes); rErr == nil {
			t.Fatalf("expected daemon to close connection on commit mismatch, got frame %q", typ)
		}
		// Wait briefly for daemon to recordFailure, then verify rate limit rejects immediate retry.
		deadline := time.Now().Add(2 * time.Second)
		for d.checkRateLimit(netip.MustParseAddr("127.0.0.1")) {
			if time.Now().After(deadline) {
				t.Fatal("expected IP rate limiter to engage after commit mismatch")
			}
			time.Sleep(5 * time.Millisecond)
		}
		raw, err := net.DialTimeout("tcp", addr.String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer closeIgnoreTestErr(raw)
		if err := raw.SetReadDeadline(time.Now().Add(1 * time.Second)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 1)
		if _, err := raw.Read(buf); err == nil {
			t.Fatal("expected rate-limited connection to be dropped immediately")
		}
	})

	t.Run("operator_rejects_pairing", func(t *testing.T) {
		wd := t.TempDir()
		d, err := New(Config{
			ListenAddr:  "127.0.0.1:0",
			AllowCWD:    []string{wd},
			IdleTimeout: 30 * time.Second,
			Stdout:      io.Discard,
			Stderr:      io.Discard,
			PromptConfirm: func(_ context.Context, _, _ string) (bool, error) {
				return false, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		addr, err := d.Listen()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		serveDone := make(chan error, 1)
		go func() { serveDone <- d.Serve(ctx) }()
		defer func() {
			cancel()
			d.Close()
			if err := <-serveDone; err != nil {
				t.Errorf("Serve returned error: %v", err)
			}
		}()

		cliID, err := remoteproto.GenerateEphemeralIdentity("op-reject")
		if err != nil {
			t.Fatal(err)
		}
		sess, err := handshakeToReveal(t, addr.String(), cliID, false)
		if err != nil {
			t.Fatalf("handshakeToReveal: %v", err)
		}
		defer closeIgnoreTestErr(sess.conn)
		typ, payload, _, err := remoteproto.ReadFrame(sess.conn, remoteproto.PreAuthMaxFrameBytes)
		if err != nil || typ != remoteproto.FramePairReject {
			t.Fatalf("expected FramePairReject on operator rejection, got typ=%q err=%v", typ, err)
		}
		var rej remoteproto.PairDecisionPayload
		if err := remoteproto.DecodeStrict(payload, &rej); err != nil || rej.Reason != "rejected" {
			t.Fatalf("unexpected reject payload: %+v err=%v", rej, err)
		}
	})

	t.Run("ping_pong_cancel_and_foreign_cert", func(t *testing.T) {
		wd := t.TempDir()
		d, err := New(Config{
			ListenAddr:  "127.0.0.1:0",
			AllowCWD:    []string{wd},
			IdleTimeout: 30 * time.Second,
			Stdout:      io.Discard,
			Stderr:      io.Discard,
			PromptConfirm: func(_ context.Context, _, _ string) (bool, error) {
				return true, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		addr, err := d.Listen()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		serveDone := make(chan error, 1)
		go func() { serveDone <- d.Serve(ctx) }()
		defer func() {
			cancel()
			d.Close()
			if err := <-serveDone; err != nil {
				t.Errorf("Serve returned error: %v", err)
			}
		}()

		cliID, err := remoteproto.GenerateEphemeralIdentity("paired-cli")
		if err != nil {
			t.Fatal(err)
		}
		sess, err := pairTestClient(t, addr.String(), cliID, true)
		if err != nil {
			t.Fatalf("pairTestClient: %v", err)
		}
		defer closeIgnoreTestErr(sess.conn)

		// 1. FramePing -> FramePong.
		if _, err := remoteproto.WriteFrame(sess.conn, remoteproto.FramePing, nil, remoteproto.PostAuthMaxFrameBytes); err != nil {
			t.Fatal(err)
		}
		if err := sess.conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		typ, _, _, err := remoteproto.ReadFrame(sess.conn, remoteproto.PostAuthMaxFrameBytes)
		if err != nil || typ != remoteproto.FramePong {
			t.Fatalf("expected FramePong, got typ=%q err=%v", typ, err)
		}

		// 2. Foreign client cert post-pairing is rejected during TLS handshake.
		foreignID, err := remoteproto.GenerateEphemeralIdentity("foreign-cli")
		if err != nil {
			t.Fatal(err)
		}
		rawF, err := net.DialTimeout("tcp", addr.String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		tlsF := tls.Client(rawF, remoteproto.ClientTLSConfig(foreignID, &sess.serverFP))
		if err := tlsF.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			closeIgnoreTestErr(tlsF)
			t.Fatal(err)
		}
		if err := tlsF.Handshake(); err == nil {
			// TLS 1.3 delivers alert on first read if handshake returns early on client side.
			if _, _, _, rErr := remoteproto.ReadFrame(tlsF, remoteproto.PreAuthMaxFrameBytes); rErr == nil {
				t.Fatal("expected foreign client cert post-pairing to be rejected")
			}
		}
		closeIgnoreTestErr(tlsF)

		// 3. FrameCancel aborts a running command via cancelCommandByID.
		if _, err := remoteproto.WriteFrame(sess.conn, remoteproto.FrameExecReq, remoteproto.ExecRequest{
			ReqID:          "cancel-me",
			Executable:     "sleep",
			Args:           []string{"30"},
			CWD:            wd,
			ExecTimeoutSec: 30,
		}, remoteproto.PostAuthMaxFrameBytes); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(2 * time.Second)
		for {
			d.cmdMu.Lock()
			active := d.activeCmdID == "cancel-me"
			d.cmdMu.Unlock()
			if active {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("timed out waiting for cancel-me command to start")
			}
			time.Sleep(5 * time.Millisecond)
		}
		// Daemon ignores wrong ID. Matching ID cancels the command.
		if _, err := remoteproto.WriteFrame(sess.conn, remoteproto.FrameCancel, remoteproto.CancelPayload{ReqID: "other-id"}, remoteproto.PostAuthMaxFrameBytes); err != nil {
			t.Fatal(err)
		}
		if _, err := remoteproto.WriteFrame(sess.conn, remoteproto.FrameCancel, remoteproto.CancelPayload{ReqID: "cancel-me"}, remoteproto.PostAuthMaxFrameBytes); err != nil {
			t.Fatal(err)
		}
		if err := sess.conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		rTyp, rPay, _, err := remoteproto.ReadFrame(sess.conn, remoteproto.PostAuthMaxFrameBytes)
		if err != nil || rTyp != remoteproto.FrameExecResp {
			t.Fatalf("expected FrameExecResp after FrameCancel, got typ=%q err=%v", rTyp, err)
		}
		var cancelResp remoteproto.ExecResponse
		if err := remoteproto.DecodeStrict(rPay, &cancelResp); err != nil || cancelResp.ReqID != "cancel-me" || cancelResp.Status != remoteproto.StatusDenied {
			t.Fatalf("expected StatusDenied for canceled command, got %+v err=%v", cancelResp, err)
		}
	})

	t.Run("idle_timeout_and_reset", func(t *testing.T) {
		wd := t.TempDir()
		var errBuf bytes.Buffer
		d, err := New(Config{
			ListenAddr:  "127.0.0.1:0",
			AllowCWD:    []string{wd},
			IdleTimeout: 150 * time.Millisecond,
			Stdout:      io.Discard,
			Stderr:      &errBuf,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.Listen(); err != nil {
			t.Fatal(err)
		}
		serveDone := make(chan error, 1)
		go func() { serveDone <- d.Serve(context.Background()) }()
		defer d.Close()

		// Wait until idleTimer is armed, reset it once, and confirm it extends past the initial window.
		armDeadline := time.Now().Add(time.Second)
		for {
			d.idleMu.Lock()
			armed := d.idleTimer != nil
			d.idleMu.Unlock()
			if armed {
				break
			}
			if time.Now().After(armDeadline) {
				t.Fatal("idleTimer was not armed")
			}
			time.Sleep(5 * time.Millisecond)
		}
		time.Sleep(80 * time.Millisecond)
		d.resetIdleTimer()
		select {
		case err := <-serveDone:
			t.Fatalf("Serve exited prematurely after resetIdleTimer: %v", err)
		case <-time.After(80 * time.Millisecond):
		}
		select {
		case err := <-serveDone:
			if err != nil {
				t.Fatalf("Serve returned error on idle timeout: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("expected Serve to exit on idle timeout")
		}
		if !strings.Contains(errBuf.String(), "Idle timeout reached") {
			t.Errorf("expected idle timeout message on stderr, got %q", errBuf.String())
		}
	})
}

func TestExecuteCommandEdges(t *testing.T) {
	wd := t.TempDir()
	baseCfg := ExecConfig{
		SanitizedPATH:  SanitizePATH("", true, os.Geteuid()),
		DefaultCWD:     wd,
		AllowCWD:       []string{wd},
		MaxOutputBytes: 4096,
		MaxStdinBytes:  16,
		ExecTimeout:    10 * time.Second,
	}

	// 1. AllowNewPrivs: true runs child directly without locking an OS thread for prctl.
	allowNPCfg := baseCfg
	allowNPCfg.AllowNewPrivs = true
	respNP := ExecuteCommand(context.Background(), allowNPCfg, remoteproto.ExecRequest{
		ReqID:      "np-true",
		Executable: "echo",
		Args:       []string{"ok"},
		CWD:        wd,
	})
	if respNP.Status != remoteproto.StatusCompleted || respNP.ExitCode != 0 {
		t.Fatalf("AllowNewPrivs=true failed: %+v", respNP)
	}

	// 2. Missing executable returns exit code 127 with diagnostic stderr.
	respMissing := ExecuteCommand(context.Background(), baseCfg, remoteproto.ExecRequest{
		ReqID:      "missing-exe",
		Executable: "definitely-no-such-binary-agbox",
		CWD:        wd,
	})
	if respMissing.Status != remoteproto.StatusCompleted || respMissing.ExitCode != 127 {
		t.Fatalf("missing executable = %+v, want Completed exit 127", respMissing)
	}

	// 3. Invalid base64 stdin and oversized stdin return StatusDenied.
	respBadB64 := ExecuteCommand(context.Background(), baseCfg, remoteproto.ExecRequest{
		ReqID:      "bad-b64",
		Executable: "cat",
		StdinB64:   "!!!not-base64!!!",
		CWD:        wd,
	})
	if respBadB64.Status != remoteproto.StatusDenied {
		t.Fatalf("bad stdin base64 = %+v, want StatusDenied", respBadB64)
	}
	respBigStdin := ExecuteCommand(context.Background(), baseCfg, remoteproto.ExecRequest{
		ReqID:      "big-stdin",
		Executable: "cat",
		StdinB64:   base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("a"), 32)),
		CWD:        wd,
	})
	if respBigStdin.Status != remoteproto.StatusDenied {
		t.Fatalf("oversized stdin = %+v, want StatusDenied", respBigStdin)
	}

	// 4. Signaled child exit maps to 128 + signal (SIGTERM = 15 -> 143).
	respSig := ExecuteCommand(context.Background(), baseCfg, remoteproto.ExecRequest{
		ReqID:      "sig-term",
		Executable: "/bin/sh",
		Args:       []string{"-c", "kill -TERM $$"},
		CWD:        wd,
	})
	if respSig.Status != remoteproto.StatusCompleted || respSig.ExitCode != 128+int(unix.SIGTERM) {
		t.Fatalf("signaled child = %+v, want exit %d", respSig, 128+int(unix.SIGTERM))
	}

	// 5. Canceled parent context returns StatusDenied.
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(80 * time.Millisecond)
		cancel()
	}()
	respCanceled := ExecuteCommand(ctx, baseCfg, remoteproto.ExecRequest{
		ReqID:      "ctx-cancel",
		Executable: "sleep",
		Args:       []string{"10"},
		CWD:        wd,
	})
	if respCanceled.Status != remoteproto.StatusDenied {
		t.Fatalf("canceled ctx = %+v, want StatusDenied", respCanceled)
	}

	// 6. SanitizePATH returns "" when no safe directories exist.
	origDefaults := defaultTrustedPATHDirs
	defaultTrustedPATHDirs = nil
	t.Cleanup(func() { defaultTrustedPATHDirs = origDefaults })
	if got := SanitizePATH("relative:.:/nonexistent-agbox-dir", false, os.Geteuid()); got != "" {
		t.Fatalf("SanitizePATH with zero valid dirs = %q, want empty", got)
	}
	emptyPathCfg := baseCfg
	emptyPathCfg.SanitizedPATH = ""
	respNoPath := ExecuteCommand(context.Background(), emptyPathCfg, remoteproto.ExecRequest{
		ReqID:      "empty-path",
		Executable: "echo",
		Args:       []string{"hi"},
		CWD:        wd,
	})
	if respNoPath.Status != remoteproto.StatusCompleted || respNoPath.ExitCode != 127 {
		t.Fatalf("empty SanitizedPATH lookup = %+v, want exit 127", respNoPath)
	}
}
