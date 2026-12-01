package cli

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"agbox/internal/config"
	"agbox/internal/remotebridge"
	"agbox/internal/remoteproto"
)

func TestRemoteFlagParsingAndPolicyCLI(t *testing.T) {
	opts, err := parseRunArgs([]string{"--remote", "--cmd", "true"}, config.MaskStrict, nil)
	if err != nil || !opts.Remote || opts.NoRemote {
		t.Fatalf("unexpected --remote opts: %+v err=%v", opts, err)
	}
	opts2, err := parseRunArgs([]string{"--no-remote", "--cmd", "true"}, config.MaskStrict, nil)
	if err != nil || opts2.Remote || !opts2.NoRemote {
		t.Fatalf("unexpected --no-remote opts: %+v err=%v", opts2, err)
	}
	if _, err := parseRunArgs([]string{"--remote", "--no-remote", "--cmd", "true"}, config.MaskStrict, nil); err == nil {
		t.Fatal("expected --remote and --no-remote conflict to fail")
	}

	// Valid --sandbox normalizes bare names to agbox-<name>.
	connOpts, err := parseRemoteConnectArgs([]string{"--sandbox", "devbox", "127.0.0.1:9000"})
	if err != nil || connOpts.SandboxName != "agbox-devbox" {
		t.Fatalf("parseRemoteConnectArgs(--sandbox devbox) = (%+v, %v), want SandboxName=agbox-devbox", connOpts, err)
	}

	app, _, stdout, stderr := newTestApp(t)
	ctx := context.Background()

	// Help text exits 0 for remote and subcommands.
	for _, args := range [][]string{
		{"remote", "--help"},
		{"remote", "serve", "--help"},
		{"remote", "connect", "--help"},
		{"remote", "policy", "--help"},
	} {
		stdout.Reset()
		stderr.Reset()
		if rc := app.dispatch(ctx, args); rc != 0 {
			t.Fatalf("%v returned rc=%d stderr=%q", args, rc, stderr.String())
		}
		if !strings.Contains(stdout.String(), "agbox remote") {
			t.Errorf("%v help output missing header: %q", args, stdout.String())
		}
	}

	// Conflicting flags, empty --allow-from entries, and invalid --sandbox names fail closed before pairing.
	for _, bad := range [][]string{
		{"remote", "serve", "--listen", "127.0.0.1:8080", "--port", "9090"},
		{"remote", "serve", "--path", "/usr/bin", "--strict-path"},
		{"remote", "serve", "--allow-from", "not-a-cidr"},
		{"remote", "serve", "--allow-from", ","},
		{"remote", "serve", "--allow-from", "127.0.0.1,"},
		{"remote", "connect", "--policy", "/tmp/a.json", "--no-policy", "127.0.0.1:9000"},
		{"remote", "connect", "--sandbox", "agbox-base", "127.0.0.1:9000"},
		{"remote", "connect", "--sandbox", "base", "127.0.0.1:9000"},
		{"remote", "connect", "--sandbox", "../evil", "127.0.0.1:9000"},
		{"remote", "connect"},
		{"remote", "policy", "check", "--policy", "a.json", "b.json"},
	} {
		stderr.Reset()
		if rc := app.dispatch(ctx, bad); rc == 0 {
			t.Errorf("expected %v to fail", bad)
		}
	}

	// Explicit --policy pointing to a missing default path must fail closed.
	polPath := filepath.Join(app.Env.DataDir, "remote-policy.json")
	stderr.Reset()
	if rc := app.dispatch(ctx, []string{"remote", "policy", "test", "--policy", polPath, "--", "uname", "-a"}); rc == 0 {
		t.Fatal("expected remote policy test --policy <missingDefaultPath> to fail closed")
	}

	// Omitting --policy when the default file is absent falls back to DefaultPolicy.
	stdout.Reset()
	stderr.Reset()
	if rc := app.dispatch(ctx, []string{"remote", "policy", "test", "--", "uname", "-a"}); rc != 0 {
		t.Fatalf("remote policy test without default file failed: rc=%d stderr=%s", rc, stderr.String())
	}
	if !strings.Contains(stdout.String(), "ask\n") {
		t.Errorf("expected default ask verdict when default policy file is absent, got %q", stdout.String())
	}

	// Policy init, check, and test subcommands.
	stdout.Reset()
	stderr.Reset()
	if rc := app.dispatch(ctx, []string{"remote", "policy", "init"}); rc != 0 {
		t.Fatalf("remote policy init failed: rc=%d stderr=%s", rc, stderr.String())
	}
	if _, err := os.Stat(polPath); err != nil {
		t.Fatalf("expected starter policy at %s: %v", polPath, err)
	}

	stdout.Reset()
	stderr.Reset()
	if rc := app.dispatch(ctx, []string{"remote", "policy", "check"}); rc != 0 {
		t.Fatalf("remote policy check failed: rc=%d stderr=%s", rc, stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if rc := app.dispatch(ctx, []string{"remote", "policy", "test", "--", "uname", "-a"}); rc != 0 {
		t.Fatalf("remote policy test (uname -a) failed: rc=%d stderr=%s", rc, stderr.String())
	}
	if !strings.Contains(stdout.String(), "allow-uname-read") || !strings.Contains(stdout.String(), "allow\n") {
		t.Errorf("expected allow verdict for uname -a, got %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if rc := app.dispatch(ctx, []string{"remote", "policy", "test", "--", "rm", "-rf", "/"}); rc != 0 {
		t.Fatalf("remote policy test (rm -rf /) failed: rc=%d stderr=%s", rc, stderr.String())
	}
	if !strings.Contains(stdout.String(), "deny-destructive-rm") || !strings.Contains(stdout.String(), "deny\n") {
		t.Errorf("expected deny verdict for rm -rf /, got %q", stdout.String())
	}
}

func TestRemotePolicyInitExternalDirPermissionsAndAtomicForce(t *testing.T) {
	app, _, _, stderr := newTestApp(t)
	ctx := context.Background()

	extDir := filepath.Join(t.TempDir(), "shared-parent")
	if err := os.MkdirAll(extDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(extDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Writing to an external directory must not tighten pre-existing parent permissions.
	outPath := filepath.Join(extDir, "pol.json")
	if rc := app.dispatch(ctx, []string{"remote", "policy", "init", "--output", outPath}); rc != 0 {
		t.Fatalf("remote policy init --output failed: rc=%d stderr=%s", rc, stderr.String())
	}
	dirInfo, err := os.Stat(extDir)
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o755 {
		t.Fatalf("external parent dir mode changed to %04o, want 0755", dirInfo.Mode().Perm())
	}
	fileInfo, err := os.Lstat(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if fileInfo.Mode().Perm() != 0o600 {
		t.Fatalf("policy file mode = %04o, want 0600", fileInfo.Mode().Perm())
	}

	// Refuses overwrite without --force.
	stderr.Reset()
	if rc := app.dispatch(ctx, []string{"remote", "policy", "init", "--output", outPath}); rc == 0 {
		t.Fatal("expected policy init without --force to fail on existing file")
	}

	// --force atomically replaces a 0644 file with a fresh 0600 file.
	if err := os.Chmod(outPath, 0o644); err != nil {
		t.Fatal(err)
	}
	stderr.Reset()
	if rc := app.dispatch(ctx, []string{"remote", "policy", "init", "--output", outPath, "--force"}); rc != 0 {
		t.Fatalf("remote policy init --force failed: rc=%d stderr=%s", rc, stderr.String())
	}
	forcedInfo, err := os.Lstat(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if forcedInfo.Mode().Perm() != 0o600 {
		t.Fatalf("forced policy file mode = %04o, want 0600", forcedInfo.Mode().Perm())
	}

	// Rejects symlink target even with --force.
	symTarget := filepath.Join(extDir, "sym.json")
	if err := os.Symlink(outPath, symTarget); err != nil {
		t.Fatal(err)
	}
	stderr.Reset()
	if rc := app.dispatch(ctx, []string{"remote", "policy", "init", "--output", symTarget, "--force"}); rc == 0 {
		t.Fatal("expected policy init --force to reject symlink target")
	}
}

func TestRemoteBridgeRunResumeAndServiceLifecycle(t *testing.T) {
	app, runner, stdout, stderr := newTestApp(t)
	ctx := context.Background()
	if err := config.SaveFile(app.Env.ConfigFile, config.State{
		Agent:     "opencode",
		Image:     "node:24-bookworm-slim",
		Snapshot:  "agbox:v1",
		SnapCount: 1,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Default run mounts remote bridge, links agbox-remote, and merges INSTRUCTIONS.md into AGENTS.md.
	bridgeStarts := 0
	app.StartRemoteBridge = func(mntDir, _, pidFile string, _ bool) (int, error) {
		bridgeStarts++
		if err := os.MkdirAll(mntDir, 0o700); err != nil {
			return 0, err
		}
		if err := os.WriteFile(pidFile, []byte("9997\n"), 0o600); err != nil {
			return 0, err
		}
		return 9997, nil
	}
	runner.calls = nil
	if rc := app.dispatch(ctx, []string{"run", "--name", "rem1", "--persist", "--cmd", "true"}); rc != 0 {
		t.Fatalf("run --persist failed: rc=%d stderr=%s", rc, stderr.String())
	}
	if bridgeStarts != 1 {
		t.Fatalf("expected 1 bridge start, got %d", bridgeStarts)
	}
	sawRemoteVol := false
	sawGuestLink := false
	sawRulesInstr := false
	for _, c := range runner.calls {
		joined := strings.Join(c.Args, " ")
		if len(c.Args) >= 2 && c.Args[0] == "snap" && c.Args[1] == "restore" {
			if strings.Contains(joined, ":"+remotebridge.GuestMountPath+":rw,stat-virt=off") {
				sawRemoteVol = true
			}
		}
		if strings.Contains(joined, "/usr/local/bin/agbox-remote") {
			sawGuestLink = true
		}
		if strings.Contains(joined, "/home/agent/.agbox-remote/INSTRUCTIONS.md") {
			sawRulesInstr = true
		}
	}
	if !sawRemoteVol || !sawGuestLink || !sawRulesInstr {
		t.Fatalf("expected remote mount (%v), guest symlink (%v), and INSTRUCTIONS.md merge (%v)", sawRemoteVol, sawGuestLink, sawRulesInstr)
	}

	// 2. Resuming suspended rem1 with --persist --no-remote is rejected.
	runner.sandboxes = fakeMSBLS("agbox-base stopped", "agbox-rem1 stopped")
	stderr.Reset()
	if rc := app.dispatch(ctx, []string{"run", "--name", "rem1", "--persist", "--no-remote", "--cmd", "true"}); rc == 0 {
		t.Fatal("expected changing --no-remote on persistent resume to fail")
	}

	// 3. Resuming suspended rem1 remounts remote bridge and re-runs guest setup and INSTRUCTIONS.md merge.
	runner.calls = nil
	if rc := app.dispatch(ctx, []string{"resume", "agbox-rem1"}); rc != 0 {
		t.Fatalf("resume agbox-rem1 failed: rc=%d stderr=%s", rc, stderr.String())
	}
	if bridgeStarts != 2 {
		t.Fatalf("expected bridge remount on resume (total 2), got %d", bridgeStarts)
	}
	sawResumeInstr := false
	for _, c := range runner.calls {
		if strings.Contains(strings.Join(c.Args, " "), "/home/agent/.agbox-remote/INSTRUCTIONS.md") {
			sawResumeInstr = true
		}
	}
	if !sawResumeInstr {
		t.Fatal("expected resume to re-merge INSTRUCTIONS.md into AGENTS.md")
	}

	// 4. Pre-upgrade suspended sandbox (RemoteBridge=false) does NOT start the remote bridge on resume.
	legacyDir := filepath.Join(app.Env.DataDir, "run", "legacy")
	if err := os.MkdirAll(legacyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := config.SaveRunMeta(filepath.Join(legacyDir, "suspended"), config.RunMeta{
		Sandbox:      "agbox-legacy",
		Agent:        "opencode",
		Mode:         config.RunModeCmd,
		Cmd:          "true",
		MaskMode:     config.MaskStrict,
		RemoteBridge: false,
	}); err != nil {
		t.Fatal(err)
	}
	runner.sandboxes = fakeMSBLS("agbox-base stopped", "agbox-legacy stopped")
	beforeLegacy := bridgeStarts
	if rc := app.dispatch(ctx, []string{"resume", "agbox-legacy"}); rc != 0 {
		t.Fatalf("resume legacy failed: rc=%d stderr=%s", rc, stderr.String())
	}
	if bridgeStarts != beforeLegacy {
		t.Fatalf("expected legacy suspended sandbox with RemoteBridge=false not to start bridge, starts=%d", bridgeStarts)
	}

	// 5. AGBOX_REMOTE=0 disables remote bridge on run, and --remote overrides it.
	app.Env.RemoteDefault = false
	runner.sandboxes = fakeMSBLS("agbox-base stopped")
	beforeEnvOff := bridgeStarts
	if rc := app.dispatch(ctx, []string{"run", "--name", "envoff", "--cmd", "true"}); rc != 0 {
		t.Fatalf("run with RemoteDefault=false failed: rc=%d stderr=%s", rc, stderr.String())
	}
	if bridgeStarts != beforeEnvOff {
		t.Fatalf("expected RemoteDefault=false to skip bridge start, got %d -> %d", beforeEnvOff, bridgeStarts)
	}
	if rc := app.dispatch(ctx, []string{"run", "--name", "envoverride", "--remote", "--cmd", "true"}); rc != 0 {
		t.Fatalf("run --remote with RemoteDefault=false failed: rc=%d stderr=%s", rc, stderr.String())
	}
	if bridgeStarts != beforeEnvOff+1 {
		t.Fatalf("expected --remote to override RemoteDefault=false, got %d -> %d", beforeEnvOff, bridgeStarts)
	}
	app.Env.RemoteDefault = true

	// 6. run --no-rules skips AGENTS.md merge while still mounting remote bridge.
	runner.calls = nil
	beforeNoRules := bridgeStarts
	if rc := app.dispatch(ctx, []string{"run", "--name", "norules", "--no-rules", "--cmd", "true"}); rc != 0 {
		t.Fatalf("run --no-rules failed: rc=%d stderr=%s", rc, stderr.String())
	}
	if bridgeStarts != beforeNoRules+1 {
		t.Fatalf("expected --no-rules to still start remote bridge, got %d -> %d", beforeNoRules, bridgeStarts)
	}
	for _, c := range runner.calls {
		if strings.Contains(strings.Join(c.Args, " "), "/home/agent/.agbox-remote/INSTRUCTIONS.md") {
			t.Fatal("expected --no-rules to skip INSTRUCTIONS.md merge into AGENTS.md")
		}
	}

	// 7. --no-mask gracefully disables remote bridge if FUSE fails, unless --remote is explicit.
	app.StartRemoteBridge = func(_, _, _ string, _ bool) (int, error) {
		return 0, os.ErrPermission
	}
	runner.sandboxes = fakeMSBLS("agbox-base stopped")
	stderr.Reset()
	if rc := app.dispatch(ctx, []string{"run", "--name", "nomaskok", "--no-mask", "--cmd", "true"}); rc != 0 {
		t.Fatalf("expected --no-mask to warn and disable remote bridge on FUSE error, rc=%d stderr=%s", rc, stderr.String())
	}
	if !strings.Contains(stderr.String(), "Disabling remote bridge") {
		t.Errorf("expected warning about disabling remote bridge, got %q", stderr.String())
	}
	stderr.Reset()
	if rc := app.dispatch(ctx, []string{"run", "--name", "nomaskfail", "--no-mask", "--remote", "--cmd", "true"}); rc == 0 {
		t.Fatal("expected --no-mask --remote to fail closed when remote bridge fails")
	}

	// 8. DATA_DIR containing ':' fails in strict mode and warns/disables under --no-mask.
	colonDataDir := filepath.Join(t.TempDir(), "bad:data")
	if err := os.MkdirAll(colonDataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	colonCfg := filepath.Join(colonDataDir, "config")
	if err := config.SaveFile(colonCfg, config.State{
		Agent:     "opencode",
		Image:     "node:24-bookworm-slim",
		Snapshot:  "agbox:v1",
		SnapCount: 1,
	}); err != nil {
		t.Fatal(err)
	}
	origDataDir, origCfg := app.Env.DataDir, app.Env.ConfigFile
	app.Env.DataDir = colonDataDir
	app.Env.ConfigFile = colonCfg
	stderr.Reset()
	if rc := app.dispatch(ctx, []string{"run", "--name", "colonstrict", "--no-skills", "--no-rules", "--no-agent-cache", "--cmd", "true"}); rc == 0 || !strings.Contains(stderr.String(), "remote FUSE bridge") {
		t.Fatalf("expected DATA_DIR with ':' to fail on remote FUSE bridge in strict mode, rc=%d stderr=%q", rc, stderr.String())
	}
	stderr.Reset()
	if rc := app.dispatch(ctx, []string{"run", "--name", "colonnomask", "--no-mask", "--no-skills", "--no-rules", "--no-agent-cache", "--cmd", "true"}); rc != 0 {
		t.Fatalf("expected DATA_DIR with ':' to warn and disable bridge under --no-mask, rc=%d stderr=%s", rc, stderr.String())
	}
	if !strings.Contains(stderr.String(), "Disabling remote bridge") {
		t.Errorf("expected warning disabling remote bridge for bad DATA_DIR, got %q", stderr.String())
	}
	app.Env.DataDir, app.Env.ConfigFile = origDataDir, origCfg

	// 9. startDisposableVM mounts zero volumes (no remote bridge).
	runner.calls = nil
	_, _, cleanupDisp, err := app.startDisposableVM(ctx, "auth", "agbox:v1", "opencode", config.RunModeTUI, "Booting %s")
	if err != nil {
		t.Fatalf("startDisposableVM failed: %v", err)
	}
	cleanupDisp()
	for _, c := range runner.calls {
		if len(c.Args) >= 2 && c.Args[0] == "snap" && c.Args[1] == "restore" && slices.Contains(c.Args, "-v") {
			t.Errorf("expected disposable VM to mount zero volumes, got %v", c.Args)
		}
	}

	// 10. agbox status prints == remote == section.
	stdout.Reset()
	if rc := app.dispatch(ctx, []string{"status"}); rc != 0 {
		t.Fatalf("status failed: rc=%d", rc)
	}
	if !strings.Contains(stdout.String(), "== remote ==") {
		t.Errorf("expected == remote == in status output:\n%s", stdout.String())
	}
}

func TestRemoteStatusSanitizesANSIAndReportsCrashedBridge(t *testing.T) {
	app, _, stdout, stderr := newTestApp(t)
	ctx := context.Background()

	// Use a short directory under /tmp so the Unix socket path stays within sun_path limits.
	shortBase, err := os.MkdirTemp("", "agbox-st-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		// Ignore cleanup error for temporary test socket directory.
		_ = os.RemoveAll(shortBase)
	}()
	if err := os.Chmod(shortBase, 0o700); err != nil {
		t.Fatal(err)
	}
	app.Env.DataDir = shortBase
	app.Env.ConfigFile = filepath.Join(shortBase, "config")

	// Live sandbox with a running remote.sock that returns ANSI escape sequences in status fields.
	liveDir := filepath.Join(shortBase, "run", "live")
	if err := os.MkdirAll(liveDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := config.SaveRunMeta(filepath.Join(liveDir, "run.meta"), config.RunMeta{
		Sandbox:      "agbox-live",
		OwnerPID:     os.Getpid(),
		Agent:        "opencode",
		Mode:         config.RunModeCmd,
		MaskMode:     config.MaskStrict,
		RemoteBridge: true,
	}); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(liveDir, "remote.sock")
	addr, err := net.ResolveUnixAddr("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		// Ignore close error on test Unix listener cleanup.
		_ = ln.Close()
	}()
	if err := os.Chmod(sockPath, 0o600); err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, aErr := ln.AcceptUnix()
			if aErr != nil {
				return
			}
			go func(c *net.UnixConn) {
				defer func() {
					// Ignore close error on test Unix connection cleanup.
					_ = c.Close()
				}()
				typ, _, _, rErr := remoteproto.ReadFrame(c, 4096)
				if rErr != nil || typ != "bridge" {
					return
				}
				// Ignore write error on short-lived test socket.
				_, _ = remoteproto.WriteFrame(c, "status", remoteproto.BridgeStatus{
					Attached: true,
					Peer:     "127.0.0.1:9000\x1b[31m",
					RemoteID: "alice@host\x1b]0;pwn\x07",
					Policy:   "/tmp/pol\x1b[2J.json",
				}, 4096)
			}(conn)
		}
	}()

	// Running sandbox whose remote bridge crashed (no remote.sock present).
	crashedDir := filepath.Join(shortBase, "run", "crashed")
	if err := os.MkdirAll(crashedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := config.SaveRunMeta(filepath.Join(crashedDir, "run.meta"), config.RunMeta{
		Sandbox:      "agbox-crashed",
		OwnerPID:     os.Getpid(),
		Agent:        "opencode",
		Mode:         config.RunModeCmd,
		MaskMode:     config.MaskStrict,
		RemoteBridge: true,
	}); err != nil {
		t.Fatal(err)
	}

	stdout.Reset()
	stderr.Reset()
	if rc := app.dispatch(ctx, []string{"status"}); rc != 0 {
		t.Fatalf("status failed: rc=%d stderr=%s", rc, stderr.String())
	}
	// Ignore the close error when stopping the test listener loop.
	_ = ln.Close()
	<-done

	out := stdout.String()
	if strings.Contains(out, "\x1b") || strings.Contains(out, "\x07") {
		t.Fatalf("status output leaked raw ANSI or control bytes:\n%q", out)
	}
	if !strings.Contains(out, "agbox-live: connected (") {
		t.Errorf("expected agbox-live connected line in status output:\n%s", out)
	}
	if !strings.Contains(out, "agbox-crashed: error (") {
		t.Errorf("expected crashed bridge error line in status output:\n%s", out)
	}
}

func TestParseRemoteServeArgsResolveListenAndCIDR(t *testing.T) {
	// Happy path parsing all flags.
	opts, err := parseRemoteServeArgs([]string{
		"--listen", "127.0.0.1",
		"--port", "9443",
		"--allow-from", "10.0.0.0/8,127.0.0.1",
		"--allow-from", "::1",
		"--allow-cwd", "/srv/app",
		"--path", "/usr/bin:/bin",
		"--pass-env", "MY_SAFE_VAR",
		"--max-output", "512K",
		"--max-stdin", "128K",
		"--exec-timeout", "45s",
		"--idle-timeout", "2h",
		"--reconnect-grace", "30s",
		"--allow-new-privs",
		"--allow-root",
	})
	if err != nil {
		t.Fatalf("parseRemoteServeArgs full happy path failed: %v", err)
	}
	if opts.ListenAddr != "127.0.0.1:9443" || len(opts.AllowFrom) != 3 ||
		len(opts.AllowCWD) != 1 || opts.AllowCWD[0] != "/srv/app" ||
		opts.PathOverride != "/usr/bin:/bin" || len(opts.PassEnv) != 1 ||
		opts.MaxOutputBytes != 512*1024 || opts.MaxStdinBytes != 128*1024 ||
		opts.ExecTimeout != 45*time.Second || opts.IdleTimeout != 2*time.Hour ||
		opts.ReconnectGrace != 30*time.Second || !opts.AllowNewPrivs || !opts.AllowRoot {
		t.Fatalf("unexpected remoteServeOpts: %+v", opts)
	}

	// Duplicate single-valued flags and invalid values.
	badCases := []struct {
		name    string
		args    []string
		wantSub string
	}{
		{"dup listen", []string{"--listen", "127.0.0.1", "--listen", "127.0.0.2"}, "duplicate --listen"},
		{"dup port", []string{"--port", "8080", "--port", "9090"}, "duplicate --port"},
		{"dup path", []string{"--path", "/usr/bin", "--path", "/bin"}, "duplicate --path"},
		{"dup max-output", []string{"--max-output", "64K", "--max-output", "128K"}, "duplicate --max-output"},
		{"dup max-stdin", []string{"--max-stdin", "64K", "--max-stdin", "128K"}, "duplicate --max-stdin"},
		{"dup exec-timeout", []string{"--exec-timeout", "10s", "--exec-timeout", "20s"}, "duplicate --exec-timeout"},
		{"dup idle-timeout", []string{"--idle-timeout", "1h", "--idle-timeout", "2h"}, "duplicate --idle-timeout"},
		{"dup reconnect-grace", []string{"--reconnect-grace", "1m", "--reconnect-grace", "2m"}, "duplicate --reconnect-grace"},
		{"port zero", []string{"--port", "0"}, "between 1 and 65535"},
		{"port too high", []string{"--port", "70000"}, "between 1 and 65535"},
		{"port non-digits", []string{"--port", "abc"}, "between 1 and 65535"},
		{"max-output exceeds limit", []string{"--max-output", "10M"}, "exceeds hard limit"},
		{"max-output invalid", []string{"--max-output", "bad"}, "invalid"},
		{"max-stdin exceeds limit", []string{"--max-stdin", "1M"}, "exceeds hard limit"},
		{"max-stdin invalid", []string{"--max-stdin", "bad"}, "invalid"},
		{"exec-timeout bad", []string{"--exec-timeout", "notadur"}, "invalid"},
		{"idle-timeout bad", []string{"--idle-timeout", "notadur"}, "invalid"},
		{"reconnect-grace bad", []string{"--reconnect-grace", "notadur"}, "invalid"},
		{"missing allow-cwd", []string{"--allow-cwd"}, "--allow-cwd requires"},
		{"missing pass-env", []string{"--pass-env"}, "--pass-env requires"},
		{"unknown flag", []string{"--bogus"}, "unknown remote serve option"},
	}
	for _, tc := range badCases {
		_, err := parseRemoteServeArgs(tc.args)
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.wantSub)) {
			t.Errorf("%s: parseRemoteServeArgs(%v) err=%v, want substring %q", tc.name, tc.args, err, tc.wantSub)
		}
	}

	// resolveListenAddr table tests.
	listenOK := []struct {
		raw     string
		port    int
		hasPort bool
		want    string
	}{
		{"", 0, false, ":0"},
		{"", 9000, true, ":9000"},
		{"127.0.0.1", 0, false, "127.0.0.1:0"},
		{"127.0.0.1", 8443, true, "127.0.0.1:8443"},
		{"::1", 0, false, "[::1]:0"},
		{"::1", 8443, true, "[::1]:8443"},
		{"[::1]", 8443, true, "[::1]:8443"},
		{":9000", 0, false, ":9000"},
		{"127.0.0.1:", 0, false, "127.0.0.1:0"},
		{"[::1]:9000", 0, false, "[::1]:9000"},
	}
	for _, tc := range listenOK {
		got, err := resolveListenAddr(tc.raw, tc.port, tc.hasPort)
		if err != nil || got != tc.want {
			t.Errorf("resolveListenAddr(%q, %d, %v) = (%q, %v), want (%q, nil)", tc.raw, tc.port, tc.hasPort, got, err, tc.want)
		}
	}
	listenBad := []struct {
		raw     string
		port    int
		hasPort bool
	}{
		{"[[::1]]", 0, false},
		{"[::1", 0, false},
		{"::1]", 0, false},
		{"[127.0.0.1]", 0, false},
		{"127.0.0.1:abc", 0, false},
		{"127.0.0.1:99999", 0, false},
		{"not-an-ip:9000", 0, false},
		{"127.0.0.1:9000", 8080, true},
	}
	for _, tc := range listenBad {
		if got, err := resolveListenAddr(tc.raw, tc.port, tc.hasPort); err == nil {
			t.Errorf("resolveListenAddr(%q, %d, %v) = %q, want error", tc.raw, tc.port, tc.hasPort, got)
		}
	}

	// parseIPOrCIDR rejects non-canonical CIDRs and zoned IPv6 addresses.
	if pfx, err := parseIPOrCIDR("192.168.1.0/24"); err != nil || pfx != netip.MustParsePrefix("192.168.1.0/24") {
		t.Fatalf("parseIPOrCIDR canonical CIDR failed: %v, %v", pfx, err)
	}
	if _, err := parseIPOrCIDR("192.168.1.5/24"); err == nil || !strings.Contains(err.Error(), "host bits must be zero") {
		t.Errorf("expected non-canonical CIDR rejection, got %v", err)
	}
	if _, err := parseIPOrCIDR("fe80::1%eth0"); err == nil || !strings.Contains(err.Error(), "zone") {
		t.Errorf("expected zoned IPv6 rejection, got %v", err)
	}
}

func TestRemoteServeConnectPolicyAndStatusPaths(t *testing.T) {
	ctx := context.Background()

	// 1. remoteServe root guard, non-TTY error, and real loopback Listen + Banner + canceled ctx shutdown.
	app, _, stdout, stderr := newTestApp(t)
	app.GetEUID = func() int { return 0 }
	if rc := app.dispatch(ctx, []string{"remote", "serve"}); rc == 0 || !strings.Contains(stderr.String(), "do not run as root") {
		t.Fatalf("expected remote serve root guard error, rc=%d stderr=%q", rc, stderr.String())
	}
	app.GetEUID = func() int { return 1000 }
	app.IsTTY = func() bool { return false }
	stderr.Reset()
	if rc := app.dispatch(ctx, []string{"remote", "serve"}); rc == 0 || !strings.Contains(stderr.String(), "agbox requires an interactive TTY") {
		t.Fatalf("expected remote serve non-TTY error, rc=%d stderr=%q", rc, stderr.String())
	}
	app.IsTTY = func() bool { return true }
	serveCtx, cancelServe := context.WithCancel(ctx)
	cancelServe()
	stdout.Reset()
	stderr.Reset()
	if rc := app.dispatch(serveCtx, []string{"remote", "serve", "--listen", "127.0.0.1"}); rc != 0 {
		t.Fatalf("expected remote serve clean shutdown on canceled ctx, rc=%d stderr=%q", rc, stderr.String())
	}
	if !strings.Contains(stdout.String(), "127.0.0.1:") {
		t.Errorf("expected remote serve banner with loopback address, got %q", stdout.String())
	}

	// 2. parseRemoteConnectArgs all flags, duplicates, strict HOST:PORT, plus remoteConnect guards.
	connOpts, err := parseRemoteConnectArgs([]string{
		"--sandbox", "box1",
		"--policy", "/tmp/pol.json",
		"--output-review",
		"--redact-pattern", "SECRET_[0-9]+",
		"--max-output", "512K",
		"--ask-timeout", "30s",
		"--audit-log", "/tmp/audit.jsonl",
		"--allow-root",
		"example.com:9443",
	})
	if err != nil {
		t.Fatalf("parseRemoteConnectArgs full happy path failed: %v", err)
	}
	if connOpts.SandboxName != "agbox-box1" || connOpts.PolicyPath != "/tmp/pol.json" ||
		!connOpts.OutputReview || len(connOpts.ExtraRedactPatterns) != 1 ||
		connOpts.MaxOutputBytes != 512*1024 || connOpts.AskTimeout != 30*time.Second ||
		connOpts.AuditLogPath != "/tmp/audit.jsonl" || !connOpts.AllowRoot ||
		connOpts.RemoteAddr != "example.com:9443" {
		t.Fatalf("unexpected remoteConnectOpts: %+v", connOpts)
	}
	badConnect := []struct {
		args    []string
		wantSub string
	}{
		{[]string{"--sandbox", "a", "--sandbox", "b", "127.0.0.1:9000"}, "duplicate --sandbox"},
		{[]string{"--policy", "/a", "--policy", "/b", "127.0.0.1:9000"}, "duplicate --policy"},
		{[]string{"--max-output", "64K", "--max-output", "128K", "127.0.0.1:9000"}, "duplicate --max-output"},
		{[]string{"--ask-timeout", "10s", "--ask-timeout", "20s", "127.0.0.1:9000"}, "duplicate --ask-timeout"},
		{[]string{"--audit-log", "/a", "--audit-log", "/b", "127.0.0.1:9000"}, "duplicate --audit-log"},
		{[]string{":9000"}, "host must not be empty"},
		{[]string{"example.com:"}, "between 1 and 65535"},
		{[]string{"example.com:abc"}, "between 1 and 65535"},
		{[]string{"example.com:0"}, "between 1 and 65535"},
		{[]string{"example.com:99999"}, "between 1 and 65535"},
		{[]string{"--max-output", "10M", "127.0.0.1:9000"}, "exceeds hard limit"},
		{[]string{"--ask-timeout", "bad", "127.0.0.1:9000"}, "invalid"},
		{[]string{"--bogus", "127.0.0.1:9000"}, "unknown remote connect option"},
	}
	for _, tc := range badConnect {
		if _, err := parseRemoteConnectArgs(tc.args); err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.wantSub)) {
			t.Errorf("parseRemoteConnectArgs(%v) err=%v, want substring %q", tc.args, err, tc.wantSub)
		}
	}
	app.GetEUID = func() int { return 0 }
	stderr.Reset()
	if rc := app.dispatch(ctx, []string{"remote", "connect", "127.0.0.1:9000"}); rc == 0 || !strings.Contains(stderr.String(), "do not run as root") {
		t.Fatalf("expected remote connect root guard error, rc=%d stderr=%q", rc, stderr.String())
	}
	app.GetEUID = func() int { return 1000 }
	app.IsTTY = func() bool { return false }
	stderr.Reset()
	if rc := app.dispatch(ctx, []string{"remote", "connect", "127.0.0.1:9000"}); rc == 0 || !strings.Contains(stderr.String(), "agbox requires an interactive TTY") {
		t.Fatalf("expected remote connect non-TTY error, rc=%d stderr=%q", rc, stderr.String())
	}

	// 3. remotePolicy root guard, duplicates, warnings, --cwd, --stdin, unknown subcommand.
	app.GetEUID = func() int { return 0 }
	for _, sub := range [][]string{
		{"remote", "policy", "init"},
		{"remote", "policy", "check"},
		{"remote", "policy", "test", "--", "uname"},
	} {
		stderr.Reset()
		if rc := app.dispatch(ctx, sub); rc == 0 || !strings.Contains(stderr.String(), "do not run as root") {
			t.Errorf("%v as root: rc=%d stderr=%q, want root rejection", sub, rc, stderr.String())
		}
	}
	app.GetEUID = func() int { return 1000 }

	for _, badPol := range [][]string{
		{"remote", "policy", "init", "-o", "/tmp/a.json", "--output", "/tmp/b.json"},
		{"remote", "policy", "check", "--policy", "/tmp/a.json", "--policy", "/tmp/b.json"},
		{"remote", "policy", "test", "--policy", "/tmp/a.json", "--policy", "/tmp/b.json", "--", "uname"},
		{"remote", "policy", "test", "--cwd", "/a", "--cwd", "/b", "--", "uname"},
		{"remote", "policy", "unknown"},
	} {
		stderr.Reset()
		if rc := app.dispatch(ctx, badPol); rc == 0 {
			t.Errorf("expected %v to fail", badPol)
		}
	}

	// Policy with warning + cwd + stdin test.
	warnPolPath := filepath.Join(app.Env.DataDir, "warn-pol.json")
	warnJSON := `{
  "version": 1,
  "default_action": "ask",
  "rules": [
    {
      "id": "allow-broad",
      "action": "allow",
      "executables": ["bash"],
      "args": {"allow_any_args": true},
      "cwd_allow": ["/srv/app"],
      "allow_stdin": true,
      "allow_interpreter": true
    }
  ]
}`
	if err := os.WriteFile(warnPolPath, []byte(warnJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if rc := app.dispatch(ctx, []string{"remote", "policy", "check", warnPolPath}); rc != 0 {
		t.Fatalf("remote policy check positional failed: rc=%d stderr=%q", rc, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Policy OK:") || !strings.Contains(stderr.String(), "[agbox] WARN:") {
		t.Errorf("expected Policy OK and warning, stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if rc := app.dispatch(ctx, []string{"remote", "policy", "test", "--policy", warnPolPath, "--cwd", "/srv/app/sub", "--stdin", "--", "bash", "-c", "echo hi"}); rc != 0 {
		t.Fatalf("remote policy test --cwd --stdin failed: rc=%d stderr=%q", rc, stderr.String())
	}
	if !strings.Contains(stdout.String(), "allow\n") {
		t.Errorf("expected allow verdict with matching --cwd and --stdin, got %q", stdout.String())
	}

	// 4. printRemoteStatus: default_policy present, ready (no broker attached), and connected with empty policy -> policy=default.
	shortBase, err := os.MkdirTemp("", "agbox-rst-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		// Ignore cleanup error for temporary test socket directory.
		_ = os.RemoveAll(shortBase)
	}()
	if err := os.Chmod(shortBase, 0o700); err != nil {
		t.Fatal(err)
	}
	app.Env.DataDir = shortBase
	if err := os.WriteFile(filepath.Join(shortBase, "remote-policy.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}

	startStatusServer := func(dirID, sbName string, st remoteproto.BridgeStatus) func() {
		runDir := filepath.Join(shortBase, "run", dirID)
		if err := os.MkdirAll(runDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := config.SaveRunMeta(filepath.Join(runDir, "run.meta"), config.RunMeta{
			Sandbox:      sbName,
			OwnerPID:     os.Getpid(),
			RemoteBridge: true,
		}); err != nil {
			t.Fatal(err)
		}
		sock := filepath.Join(runDir, "remote.sock")
		uAddr, err := net.ResolveUnixAddr("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		ln, err := net.ListenUnix("unix", uAddr)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(sock, 0o600); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				conn, aErr := ln.AcceptUnix()
				if aErr != nil {
					return
				}
				go func(c *net.UnixConn) {
					defer func() {
						// Ignore close error on test Unix connection cleanup.
						_ = c.Close()
					}()
					if typ, _, _, rErr := remoteproto.ReadFrame(c, 4096); rErr != nil || typ != "bridge" {
						return
					}
					// Ignore write error on short-lived test socket.
					_, _ = remoteproto.WriteFrame(c, "status", st, 4096)
				}(conn)
			}
		}()
		return func() {
			// Ignore close error during test socket teardown.
			_ = ln.Close()
			<-done
		}
	}

	stopReady := startStatusServer("rdy", "agbox-rdy", remoteproto.BridgeStatus{Attached: false})
	defer stopReady()
	stopDefPol := startStatusServer("defpol", "agbox-defpol", remoteproto.BridgeStatus{
		Attached: true,
		Peer:     "127.0.0.1:9443",
		RemoteID: "bob@host",
		Policy:   "",
	})
	defer stopDefPol()

	stdout.Reset()
	app.printRemoteStatus()
	out := stdout.String()
	for _, want := range []string{
		"default_policy: " + filepath.Join(shortBase, "remote-policy.json"),
		"agbox-rdy: ready (no broker attached)",
		"agbox-defpol: connected (127.0.0.1:9443, bob@host, policy=default)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("printRemoteStatus output missing %q:\n%s", want, out)
		}
	}
}
