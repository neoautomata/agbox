package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"agbox/internal/config"
	"agbox/internal/mounttab"
	"agbox/internal/msb"
	"agbox/internal/proxypolicy"
	"agbox/internal/service"
	"agbox/internal/vcsfuse"
)

func TestProxyPolicyCLISubcommands(t *testing.T) {
	dir := t.TempDir()
	polPath := filepath.Join(dir, "proxy-policy.json")

	var out, errBuf bytes.Buffer
	app := &appRuntime{
		Env:     config.Env{DataDir: dir},
		Stdout:  &out,
		Stderr:  &errBuf,
		GetEUID: func() int { return 1000 },
	}

	// init
	if err := app.proxyMode([]string{"policy", "init", "-o", polPath}); err != nil {
		t.Fatalf("proxy policy init failed: %v", err)
	}
	info, err := os.Stat(polPath)
	if err != nil {
		t.Fatalf("expected starter policy file at %s: %v", polPath, err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected policy file mode 0600, got %04o", info.Mode().Perm())
	}

	// check
	out.Reset()
	if err := app.proxyMode([]string{"policy", "check", polPath}); err != nil {
		t.Fatalf("proxy policy check failed: %v", err)
	}
	if !strings.Contains(out.String(), "OK:") {
		t.Fatalf("expected OK output, got %q", out.String())
	}

	// test denied metadata hostname
	out.Reset()
	if err := app.proxyMode([]string{"policy", "test", "--policy", polPath, "http://metadata.google.internal/computeMetadata/v1/"}); err != nil {
		t.Fatalf("proxy policy test failed: %v", err)
	}
	if !strings.Contains(out.String(), "Decision: deny") {
		t.Fatalf("expected deny decision for metadata host, got %q", out.String())
	}
}

func TestProxyPolicyInitSecurityAndAllowRoot(t *testing.T) {
	dataDir := t.TempDir()
	outsideDir := filepath.Join(t.TempDir(), "nested", "dir")
	outsidePath := filepath.Join(outsideDir, "custom.json")

	var out, errBuf bytes.Buffer
	rootApp := &appRuntime{
		Env:     config.Env{DataDir: dataDir},
		Stdout:  &out,
		Stderr:  &errBuf,
		GetEUID: func() int { return 0 },
	}

	// --allow-root after the subcommand must be accepted.
	if err := rootApp.proxyMode([]string{"policy", "init", "--allow-root", "-o", outsidePath}); err != nil {
		t.Fatalf("proxy policy init --allow-root outside DATA_DIR failed: %v", err)
	}
	if _, err := os.Stat(outsidePath); err != nil {
		t.Fatalf("expected policy file outside DATA_DIR: %v", err)
	}

	// Symlink target must be rejected even with --force.
	target := filepath.Join(dataDir, "real.json")
	if err := os.WriteFile(target, []byte("{}"), 0o600); err != nil {
		t.Fatalf("write target file: %v", err)
	}
	symPath := filepath.Join(dataDir, "symlink.json")
	if err := os.Symlink(target, symPath); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	app := &appRuntime{
		Env:     config.Env{DataDir: dataDir},
		Stdout:  &out,
		Stderr:  &errBuf,
		GetEUID: func() int { return 1000 },
	}
	err := app.proxyMode([]string{"policy", "init", "--force", "-o", symPath})
	if err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink rejection with --force, got %v", err)
	}

	// Non-regular directory target must be rejected even with --force.
	dirTarget := filepath.Join(dataDir, "subdir")
	if err := os.Mkdir(dirTarget, 0o700); err != nil {
		t.Fatalf("mkdir target: %v", err)
	}
	err = app.proxyMode([]string{"policy", "init", "--force", "-o", dirTarget})
	if err == nil || !strings.Contains(err.Error(), "non-regular") {
		t.Fatalf("expected non-regular rejection with --force, got %v", err)
	}
}

func TestProxyPolicyUnifiedFileResolution(t *testing.T) {
	dataDir := t.TempDir()
	unifiedPath := filepath.Join(dataDir, "policy.json")
	if err := os.WriteFile(unifiedPath, proxypolicy.StarterPolicyJSON(), 0o600); err != nil {
		t.Fatalf("write unified policy: %v", err)
	}

	var out, errBuf bytes.Buffer
	app := &appRuntime{
		Env:     config.Env{DataDir: dataDir},
		Stdout:  &out,
		Stderr:  &errBuf,
		GetEUID: func() int { return 1000 },
	}

	if err := app.proxyMode([]string{"policy", "check"}); err != nil {
		t.Fatalf("proxy policy check with unified policy.json failed: %v", err)
	}
	if !strings.Contains(out.String(), unifiedPath) {
		t.Fatalf("expected check output to reference %s, got %q", unifiedPath, out.String())
	}

	out.Reset()
	if err := app.proxyMode([]string{"policy", "test", "http://metadata.google.internal/computeMetadata/v1/"}); err != nil {
		t.Fatalf("proxy policy test with unified policy.json failed: %v", err)
	}
	if !strings.Contains(out.String(), "Decision: deny") {
		t.Fatalf("expected deny decision from unified policy.json, got %q", out.String())
	}
}

func TestParseReviewArgsValidation(t *testing.T) {
	if _, err := parseReviewArgs([]string{"--sandbox", "base"}, false); err == nil {
		t.Fatal("expected --sandbox base to fail")
	}
	if _, err := parseReviewArgs([]string{"--sandbox", "agbox-base"}, false); err == nil {
		t.Fatal("expected --sandbox agbox-base to fail")
	}
	if _, err := parseReviewArgs([]string{"--no-proxy"}, false); err == nil || !strings.Contains(err.Error(), "--no-proxy") {
		t.Fatalf("expected --no-proxy without HOST:PORT to fail, got %v", err)
	}
	if _, err := parseReviewArgs([]string{"badhost"}, false); err == nil {
		t.Fatal("expected invalid host:port to fail")
	}
	if _, err := parseReviewArgs([]string{":8080"}, false); err == nil {
		t.Fatal("expected empty host in :8080 to fail")
	}
	if _, err := parseReviewArgs([]string{"example.com:+80"}, false); err == nil {
		t.Fatal("expected non-digit port +80 to fail")
	}

	opts, err := parseReviewArgs([]string{"--sandbox", "dev", "[::1]:9000"}, false)
	if err != nil {
		t.Fatalf("expected valid review args with IPv6 and short sandbox name, got %v", err)
	}
	if opts.SandboxName != "agbox-dev" {
		t.Fatalf("expected normalized sandbox agbox-dev, got %q", opts.SandboxName)
	}
	if opts.RemoteAddr != "[::1]:9000" {
		t.Fatalf("expected RemoteAddr [::1]:9000, got %q", opts.RemoteAddr)
	}
}

func TestServiceAddProxyFlagsAndRoundTrip(t *testing.T) {
	home := t.TempDir()
	dataDir := filepath.Join(home, ".local", "share", "agbox")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir dataDir: %v", err)
	}
	polPath := filepath.Join(dataDir, "custom-proxy.json")
	if err := os.WriteFile(polPath, proxypolicy.StarterPolicyJSON(), 0o600); err != nil {
		t.Fatalf("write proxy policy: %v", err)
	}

	ctl := &fakeServiceCtl{}
	var out, errBuf bytes.Buffer
	app := &appRuntime{
		Env: config.Env{
			HomeReal:      home,
			DataDir:       dataDir,
			ConfigFile:    filepath.Join(dataDir, "config"),
			MSBHome:       filepath.Join(home, ".microsandbox"),
			MaskVCS:       config.MaskStrict,
			RemoteDefault: true,
		},
		ExePath:    "/usr/local/bin/agbox",
		ServiceCtl: ctl,
		Stdout:     &out,
		Stderr:     &errBuf,
		Getenv:     func(string) string { return "" },
		GetEUID:    func() int { return 1000 },
	}

	// Case 1: --proxy, --proxy-policy, --proxy-opt-in
	err := app.serviceMode(context.Background(), []string{
		"add", "web-proxy", "--proxy", "--proxy-policy", polPath, "--proxy-opt-in", "--cmd", "sleep 60",
	})
	if err != nil {
		t.Fatalf("service add with --proxy flags failed: %v", err)
	}
	spec, err := service.LoadSpec(dataDir, "web-proxy")
	if err != nil {
		t.Fatalf("LoadSpec(web-proxy) failed: %v", err)
	}
	if !spec.Proxy || spec.NoProxy || spec.ProxyPolicy != polPath || !spec.ProxyOptIn {
		t.Fatalf("unexpected saved proxy spec: %+v", spec)
	}
	restored := runOptsFromSpec(spec, false)
	if !restored.Proxy || restored.NoProxy || restored.ProxyPolicy != polPath || !restored.ProxyOptIn {
		t.Fatalf("unexpected runOptsFromSpec result: %+v", restored)
	}

	// Case 2: --net proxy saves Proxy=true
	err = app.serviceMode(context.Background(), []string{
		"add", "net-proxy", "--net", "proxy", "--cmd", "sleep 60",
	})
	if err != nil {
		t.Fatalf("service add with --net proxy failed: %v", err)
	}
	specNet, err := service.LoadSpec(dataDir, "net-proxy")
	if err != nil {
		t.Fatalf("LoadSpec(net-proxy) failed: %v", err)
	}
	if !specNet.Proxy || !msb.HasNetProxySpec(specNet.NetSpecs) {
		t.Fatalf("expected Proxy=true and NetSpecs=[proxy], got %+v", specNet)
	}
}

func TestServiceAddProxyDefaultAndNoNetInteraction(t *testing.T) {
	home := t.TempDir()
	dataDir := filepath.Join(home, ".local", "share", "agbox")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir dataDir: %v", err)
	}

	ctl := &fakeServiceCtl{}
	var out, errBuf bytes.Buffer
	app := &appRuntime{
		Env: config.Env{
			HomeReal:      home,
			DataDir:       dataDir,
			ConfigFile:    filepath.Join(dataDir, "config"),
			MSBHome:       filepath.Join(home, ".microsandbox"),
			MaskVCS:       config.MaskStrict,
			RemoteDefault: true,
			ProxyDefault:  true,
		},
		ExePath:    "/usr/local/bin/agbox",
		ServiceCtl: ctl,
		Stdout:     &out,
		Stderr:     &errBuf,
		Getenv:     func(string) string { return "" },
		GetEUID:    func() int { return 1000 },
	}

	// AGBOX_PROXY=1 persists spec.Proxy = true by default.
	if err := app.serviceMode(context.Background(), []string{
		"add", "env-proxy", "--cmd", "sleep 60",
	}); err != nil {
		t.Fatalf("service add with AGBOX_PROXY=1 failed: %v", err)
	}
	specDefault, err := service.LoadSpec(dataDir, "env-proxy")
	if err != nil {
		t.Fatalf("LoadSpec(env-proxy) failed: %v", err)
	}
	if !specDefault.Proxy || specDefault.NoProxy {
		t.Fatalf("expected Proxy=true and NoProxy=false when AGBOX_PROXY=1, got %+v", specDefault)
	}

	// AGBOX_PROXY=1 with --no-net must keep spec.Proxy = false.
	if err := app.serviceMode(context.Background(), []string{
		"add", "env-proxy-nonet", "--no-net", "--cmd", "sleep 60",
	}); err != nil {
		t.Fatalf("service add with AGBOX_PROXY=1 and --no-net failed: %v", err)
	}
	specNoNet, err := service.LoadSpec(dataDir, "env-proxy-nonet")
	if err != nil {
		t.Fatalf("LoadSpec(env-proxy-nonet) failed: %v", err)
	}
	if specNoNet.Proxy || !specNoNet.NoNet {
		t.Fatalf("expected Proxy=false and NoNet=true when --no-net is passed, got %+v", specNoNet)
	}

	// AGBOX_PROXY=1 with --net none must keep spec.Proxy = false.
	if err := app.serviceMode(context.Background(), []string{
		"add", "env-proxy-netnone", "--net", "none", "--cmd", "sleep 60",
	}); err != nil {
		t.Fatalf("service add with AGBOX_PROXY=1 and --net none failed: %v", err)
	}
	specNetNone, err := service.LoadSpec(dataDir, "env-proxy-netnone")
	if err != nil {
		t.Fatalf("LoadSpec(env-proxy-netnone) failed: %v", err)
	}
	if specNetNone.Proxy {
		t.Fatalf("expected Proxy=false when --net none is passed, got %+v", specNetNone)
	}

	// AGBOX_PROXY=1 with --no-proxy must keep spec.Proxy = false and NoProxy = true.
	if err := app.serviceMode(context.Background(), []string{
		"add", "env-proxy-noproxy", "--no-proxy", "--cmd", "sleep 60",
	}); err != nil {
		t.Fatalf("service add with AGBOX_PROXY=1 and --no-proxy failed: %v", err)
	}
	specNoProxy, err := service.LoadSpec(dataDir, "env-proxy-noproxy")
	if err != nil {
		t.Fatalf("LoadSpec(env-proxy-noproxy) failed: %v", err)
	}
	if specNoProxy.Proxy || !specNoProxy.NoProxy {
		t.Fatalf("expected Proxy=false and NoProxy=true when --no-proxy is passed, got %+v", specNoProxy)
	}
}

func TestRunProxyDefaultAndNoNetInteraction(t *testing.T) {
	runCase := func(t *testing.T, envProxyDefault bool, args []string) (proxyStarted bool, dieWithParent bool) {
		t.Helper()
		home := t.TempDir()
		dataDir := filepath.Join(home, ".local", "share", "agbox")
		if err := os.MkdirAll(dataDir, 0o700); err != nil {
			t.Fatalf("mkdir dataDir: %v", err)
		}
		cfgFile := filepath.Join(dataDir, "config")
		if err := config.SaveFile(cfgFile, config.State{Snapshot: "agbox:v1", Agent: "opencode"}); err != nil {
			t.Fatalf("save base config: %v", err)
		}

		fakeMSB := &fakeMSBRunner{
			snapshots: "agbox:v1",
			sandboxes: "",
		}
		var out, errBuf bytes.Buffer
		app := &appRuntime{
			Env: config.Env{
				HomeReal:      home,
				DataDir:       dataDir,
				ConfigFile:    cfgFile,
				MSBHome:       filepath.Join(home, ".microsandbox"),
				MaskVCS:       config.MaskStrict,
				CPUs:          "2",
				Memory:        "2G",
				RemoteDefault: false,
				ProxyDefault:  envProxyDefault,
			},
			MSB:      fakeMSB,
			MountCtl: mounttab.OSController{},
			Stdout:   &out,
			Stderr:   &errBuf,
			Getenv:   func(string) string { return "" },
			IsTTY:    func() bool { return false },
			GetEUID:  func() int { return 1000 },
			GetEGID:  func() int { return 1000 },
			CheckKVM: func() error { return nil },
			PID:      4242,
			StartHub: func(string, string, string, []vcsfuse.HubShareConfig, bool) (int, error) {
				return 9998, nil
			},
			StartProxyBridge: func(mntDir, sockPath, policyPath, netMode string, dwp bool) (int, error) {
				proxyStarted = true
				dieWithParent = dwp
				return 9999, nil
			},
		}
		if err := app.run(context.Background(), args); err != nil {
			t.Fatalf("run(%v) failed: %v (stderr=%s)", args, err, errBuf.String())
		}
		return proxyStarted, dieWithParent
	}

	// AGBOX_PROXY=1 with --no-net must not start the proxy.
	if started, _ := runCase(t, true, []string{"--no-net", "--cmd", "true"}); started {
		t.Fatal("expected AGBOX_PROXY=1 + --no-net to skip proxy startup")
	}

	// AGBOX_PROXY=1 with --net none must not start the proxy.
	if started, _ := runCase(t, true, []string{"--net", "none", "--cmd", "true"}); started {
		t.Fatal("expected AGBOX_PROXY=1 + --net none to skip proxy startup")
	}

	// AGBOX_PROXY=1 with --no-net --proxy must start the proxy because --proxy is explicit.
	started, dwp := runCase(t, true, []string{"--no-net", "--proxy", "--cmd", "true"})
	if !started {
		t.Fatal("expected explicit --proxy to override --no-net")
	}
	if !dwp {
		t.Fatal("expected dieWithParent=true for foreground --cmd run")
	}

	// --net proxy enables proxy even when AGBOX_PROXY=0.
	if started, _ := runCase(t, false, []string{"--net", "proxy", "--cmd", "true"}); !started {
		t.Fatal("expected --net proxy to start proxy bridge")
	}
}

func TestResumeFromRunPersistRejectsProxyConflicts(t *testing.T) {
	cases := []struct {
		name      string
		meta      config.RunMeta
		opts      runOpts
		wantError string
	}{
		{
			name:      "enable-proxy-on-non-proxy-sandbox",
			meta:      config.RunMeta{Sandbox: "agbox-dev", Agent: "opencode", Mode: config.RunModeCmd, Cmd: "true", ProxyBridge: false},
			opts:      runOpts{Name: "dev", Persist: true, Proxy: true, Cmd: "true"},
			wantError: "cannot change --proxy or --no-proxy",
		},
		{
			name:      "disable-proxy-on-proxy-sandbox",
			meta:      config.RunMeta{Sandbox: "agbox-dev", Agent: "opencode", Mode: config.RunModeCmd, Cmd: "true", ProxyBridge: true},
			opts:      runOpts{Name: "dev", Persist: true, NoProxy: true, Cmd: "true"},
			wantError: "cannot change --proxy or --no-proxy",
		},
		{
			name:      "change-proxy-policy-path",
			meta:      config.RunMeta{Sandbox: "agbox-dev", Agent: "opencode", Mode: config.RunModeCmd, Cmd: "true", ProxyBridge: true, ProxyPolicy: "/tmp/old.json"},
			opts:      runOpts{Name: "dev", Persist: true, Proxy: true, ProxyPolicy: "/tmp/new.json", Cmd: "true"},
			wantError: "cannot change --proxy-policy",
		},
		{
			name:      "enable-proxy-opt-in-on-global-proxy-sandbox",
			meta:      config.RunMeta{Sandbox: "agbox-dev", Agent: "opencode", Mode: config.RunModeCmd, Cmd: "true", ProxyBridge: true, ProxyOptIn: false},
			opts:      runOpts{Name: "dev", Persist: true, Proxy: true, ProxyOptIn: true, Cmd: "true"},
			wantError: "cannot change --proxy-opt-in",
		},
		{
			name:      "disable-proxy-opt-in-on-opt-in-sandbox",
			meta:      config.RunMeta{Sandbox: "agbox-dev", Agent: "opencode", Mode: config.RunModeCmd, Cmd: "true", ProxyBridge: true, ProxyOptIn: true},
			opts:      runOpts{Name: "dev", Persist: true, Supervised: true, NetSpecs: []string{"proxy"}, Proxy: true, ProxyOptIn: false, Cmd: "true"},
			wantError: "cannot change --proxy-opt-in",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dataDir := t.TempDir()
			runDir := filepath.Join(dataDir, "run", "dev")
			if err := os.MkdirAll(runDir, 0o700); err != nil {
				t.Fatalf("mkdir runDir: %v", err)
			}
			if err := config.SaveRunMeta(filepath.Join(runDir, "suspended"), tc.meta); err != nil {
				t.Fatalf("save suspended meta: %v", err)
			}
			app := &appRuntime{
				Env:     config.Env{DataDir: dataDir, MaskVCS: config.MaskStrict},
				GetEUID: func() int { return 1000 },
			}
			err := app.resumeFromRunPersist(context.Background(), "agbox-dev", "dev", config.State{Snapshot: "agbox:v1", Agent: "opencode"}, tc.opts, true)
			if err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("expected error containing %q, got %v", tc.wantError, err)
			}
		})
	}
}

func TestRunProxyAndNetComposition(t *testing.T) {
	// --proxy composes additively with --net public.
	opts, err := parseRunArgs([]string{"--proxy", "--net", "public", "--proxy-opt-in"}, config.MaskStrict, nil)
	if err != nil {
		t.Fatalf("expected --proxy + --net public to succeed: %v", err)
	}
	if !opts.Proxy || !opts.ProxyOptIn {
		t.Fatalf("expected Proxy and ProxyOptIn true, got %+v", opts)
	}

	// --net proxy auto-enables Proxy and conflicts with --net public or --no-proxy.
	opts, err = parseRunArgs([]string{"--net", "proxy"}, config.MaskStrict, nil)
	if err != nil || !opts.Proxy {
		t.Fatalf("expected --net proxy to enable Proxy, got opts=%+v err=%v", opts, err)
	}
	if _, err := parseRunArgs([]string{"--net", "proxy", "--net", "public"}, config.MaskStrict, nil); err == nil {
		t.Fatal("expected --net proxy + --net public conflict error")
	}
	if _, err := parseRunArgs([]string{"--net", "proxy", "--no-proxy"}, config.MaskStrict, nil); err == nil {
		t.Fatal("expected --net proxy + --no-proxy conflict error")
	}

	// --net proxy + --serve uses --net-default deny + loopback ingress (not --no-net).
	restoreArgs, err := msb.BuildRestoreArgs(msb.RestoreOpts{
		Snapshot: "agbox:v1",
		Name:     "agbox-test",
		User:     "agent",
		NetSpecs: []string{"proxy"},
		Ports:    []string{"127.0.0.1:4096:3000"},
	})
	if err != nil {
		t.Fatalf("BuildRestoreArgs(--net proxy + --serve) failed: %v", err)
	}
	joined := strings.Join(restoreArgs, " ")
	if strings.Contains(joined, "--no-net") {
		t.Fatalf("expected --net-default deny instead of --no-net when --serve is active: %s", joined)
	}
	if !strings.Contains(joined, "--net-default deny") || !strings.Contains(joined, "allow:ingress@loopback:tcp:3000") {
		t.Fatalf("expected deny-egress + loopback ingress rule: %s", joined)
	}

	// agbox review --help and agbox proxy --help succeed.
	var out, errBuf bytes.Buffer
	app := &appRuntime{
		Env:     config.Env{DataDir: t.TempDir()},
		Stdout:  &out,
		Stderr:  &errBuf,
		GetEUID: func() int { return 1000 },
	}
	if code := app.dispatchParsed(context.Background(), globalOpts{Mode: "review", Rest: []string{"--help"}}); code != 0 {
		t.Fatalf("review --help exit code %d", code)
	}
	if code := app.dispatchParsed(context.Background(), globalOpts{Mode: "proxy", Rest: []string{"--help"}}); code != 0 {
		t.Fatalf("proxy --help exit code %d", code)
	}
	if !strings.Contains(runUsageText(), "--proxy-policy") || !strings.Contains(runUsageText(), "public|none|proxy|private|host|all") {
		t.Fatalf("expected runUsageText to document proxy flags and --net proxy")
	}
}

func TestParseReviewArgsRejectsNoRemoteWithAddr(t *testing.T) {
	_, err := parseReviewArgs([]string{"--no-remote", "127.0.0.1:9443"}, false)
	if err == nil || !strings.Contains(err.Error(), "cannot combine --no-remote with <HOST:PORT>") {
		t.Fatalf("expected --no-remote + <HOST:PORT> conflict, got %v", err)
	}
}

func TestProxyPolicyDuplicateFlagsAndPortValidation(t *testing.T) {
	dataDir := t.TempDir()
	polA := filepath.Join(dataDir, "a.json")
	polB := filepath.Join(dataDir, "b.json")

	var out, errBuf bytes.Buffer
	app := &appRuntime{
		Env:     config.Env{DataDir: dataDir},
		Stdout:  &out,
		Stderr:  &errBuf,
		GetEUID: func() int { return 1000 },
	}
	if err := app.proxyPolicy([]string{"init", "-o", polA}); err != nil {
		t.Fatalf("proxyPolicy init failed: %v", err)
	}

	cases := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{
			name:    "init_duplicate_output",
			args:    []string{"init", "-o", polA, "--output", polB},
			wantErr: "duplicate --output flag",
		},
		{
			name:    "check_duplicate_policy_flag",
			args:    []string{"check", "--policy", polA, "--policy", polB},
			wantErr: "duplicate policy path",
		},
		{
			name:    "check_positional_then_policy_flag",
			args:    []string{"check", polA, "--policy", polB},
			wantErr: "duplicate policy path",
		},
		{
			name:    "check_policy_flag_then_positional",
			args:    []string{"check", "--policy", polA, polB},
			wantErr: "unexpected extra argument",
		},
		{
			name:    "test_duplicate_policy_flag",
			args:    []string{"test", "--policy", polA, "--policy", polB, "https://example.com/"},
			wantErr: "duplicate --policy flag",
		},
		{
			name:    "test_duplicate_method_flag",
			args:    []string{"test", "--policy", polA, "--method", "GET", "--method", "POST", "https://example.com/"},
			wantErr: "duplicate --method flag",
		},
		{
			name:    "test_invalid_port_zero",
			args:    []string{"test", "--policy", polA, "https://example.com:0/"},
			wantErr: `invalid URL port "0"`,
		},
		{
			name:    "test_invalid_port_overflow",
			args:    []string{"test", "--policy", polA, "https://example.com:70000/"},
			wantErr: `invalid URL port "70000"`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out.Reset()
			errBuf.Reset()
			err := app.proxyPolicy(tc.args)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("proxyPolicy(%v) = %v, want error containing %q", tc.args, err, tc.wantErr)
			}
		})
	}

	out.Reset()
	errBuf.Reset()
	if err := app.proxyPolicy([]string{"test", "--policy", polA, "https://example.com:8443/"}); err != nil {
		t.Fatalf("proxyPolicy test with valid port 8443 failed: %v", err)
	}
	if !strings.Contains(out.String(), "Decision:") {
		t.Fatalf("expected Decision output, got %q", out.String())
	}
}

func TestEffectiveProxyOptIn(t *testing.T) {
	cases := []struct {
		name          string
		noNet         bool
		netSpecs      []string
		explicitOptIn bool
		wantOptIn     bool
		wantNetLabel  string
	}{
		{
			name:          "default-public-network",
			noNet:         false,
			netSpecs:      nil,
			explicitOptIn: false,
			wantOptIn:     true,
			wantNetLabel:  "public + proxy",
		},
		{
			name:          "explicit-net-public",
			noNet:         false,
			netSpecs:      []string{"public"},
			explicitOptIn: false,
			wantOptIn:     true,
			wantNetLabel:  "public + proxy",
		},
		{
			name:          "net-private",
			noNet:         false,
			netSpecs:      []string{"private"},
			explicitOptIn: false,
			wantOptIn:     true,
			wantNetLabel:  "private + proxy",
		},
		{
			name:          "net-host",
			noNet:         false,
			netSpecs:      []string{"host"},
			explicitOptIn: false,
			wantOptIn:     true,
			wantNetLabel:  "host + proxy",
		},
		{
			name:          "net-all",
			noNet:         false,
			netSpecs:      []string{"all"},
			explicitOptIn: false,
			wantOptIn:     true,
			wantNetLabel:  "all + proxy",
		},
		{
			name:          "custom-net-rule",
			noNet:         false,
			netSpecs:      []string{"allow@example.com:tcp:443"},
			explicitOptIn: false,
			wantOptIn:     true,
			wantNetLabel:  "allow@example.com:tcp:443 + proxy",
		},
		{
			name:          "net-proxy-exports-global-env",
			noNet:         false,
			netSpecs:      []string{"proxy"},
			explicitOptIn: false,
			wantOptIn:     false,
			wantNetLabel:  "proxy-only",
		},
		{
			name:          "net-proxy-with-explicit-opt-in",
			noNet:         false,
			netSpecs:      []string{"proxy"},
			explicitOptIn: true,
			wantOptIn:     true,
			wantNetLabel:  "proxy-only",
		},
		{
			name:          "no-net-with-proxy-exports-global-env",
			noNet:         true,
			netSpecs:      nil,
			explicitOptIn: false,
			wantOptIn:     false,
			wantNetLabel:  "proxy-only",
		},
		{
			name:          "no-net-with-explicit-opt-in",
			noNet:         true,
			netSpecs:      nil,
			explicitOptIn: true,
			wantOptIn:     true,
			wantNetLabel:  "proxy-only",
		},
		{
			name:          "net-none-with-proxy-exports-global-env",
			noNet:         false,
			netSpecs:      []string{"none"},
			explicitOptIn: false,
			wantOptIn:     false,
			wantNetLabel:  "proxy-only",
		},
		{
			name:          "net-deny-with-proxy-exports-global-env",
			noNet:         false,
			netSpecs:      []string{"deny"},
			explicitOptIn: false,
			wantOptIn:     false,
			wantNetLabel:  "proxy-only",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := effectiveProxyOptIn(tc.noNet, tc.netSpecs, tc.explicitOptIn); got != tc.wantOptIn {
				t.Fatalf("effectiveProxyOptIn(%v, %v, %v) = %v, want %v", tc.noNet, tc.netSpecs, tc.explicitOptIn, got, tc.wantOptIn)
			}
			if got := describeProxyNetMode(tc.noNet, tc.netSpecs); got != tc.wantNetLabel {
				t.Fatalf("describeProxyNetMode(%v, %v) = %q, want %q", tc.noNet, tc.netSpecs, got, tc.wantNetLabel)
			}
		})
	}
}

func TestRunProxyGuestEnvByNetworkMode(t *testing.T) {
	cases := []struct {
		name            string
		args            []string
		wantGlobalProxy bool
	}{
		{
			name:            "default-public-uses-opt-in",
			args:            []string{"--cmd", "true"},
			wantGlobalProxy: false,
		},
		{
			name:            "net-private-uses-opt-in",
			args:            []string{"--net", "private", "--cmd", "true"},
			wantGlobalProxy: false,
		},
		{
			name:            "net-proxy-exports-global-proxy",
			args:            []string{"--net", "proxy", "--cmd", "true"},
			wantGlobalProxy: true,
		},
		{
			name:            "net-proxy-with-opt-in-omits-global-proxy",
			args:            []string{"--net", "proxy", "--proxy-opt-in", "--cmd", "true"},
			wantGlobalProxy: false,
		},
		{
			name:            "no-net-with-proxy-exports-global-proxy",
			args:            []string{"--no-net", "--proxy", "--cmd", "true"},
			wantGlobalProxy: true,
		},
		{
			name:            "net-none-with-proxy-exports-global-proxy",
			args:            []string{"--net", "none", "--proxy", "--cmd", "true"},
			wantGlobalProxy: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			dataDir := filepath.Join(home, ".local", "share", "agbox")
			if err := os.MkdirAll(dataDir, 0o700); err != nil {
				t.Fatalf("mkdir dataDir: %v", err)
			}
			cfgFile := filepath.Join(dataDir, "config")
			if err := config.SaveFile(cfgFile, config.State{Snapshot: "agbox:v1", Agent: "opencode"}); err != nil {
				t.Fatalf("save base config: %v", err)
			}
			fakeMSB := &fakeMSBRunner{
				snapshots: "agbox:v1",
			}
			var out, errBuf bytes.Buffer
			app := &appRuntime{
				Env: config.Env{
					HomeReal:      home,
					DataDir:       dataDir,
					ConfigFile:    cfgFile,
					MSBHome:       filepath.Join(home, ".microsandbox"),
					MaskVCS:       config.MaskStrict,
					CPUs:          "2",
					Memory:        "2G",
					RemoteDefault: false,
					ProxyDefault:  true,
				},
				MSB:      fakeMSB,
				MountCtl: mounttab.OSController{},
				Stdout:   &out,
				Stderr:   &errBuf,
				Getenv:   func(string) string { return "" },
				IsTTY:    func() bool { return false },
				GetEUID:  func() int { return 1000 },
				GetEGID:  func() int { return 1000 },
				CheckKVM: func() error { return nil },
				PID:      4242,
				StartHub: func(string, string, string, []vcsfuse.HubShareConfig, bool) (int, error) {
					return 9998, nil
				},
				StartProxyBridge: func(string, string, string, string, bool) (int, error) {
					return 9999, nil
				},
			}
			if err := app.run(context.Background(), tc.args); err != nil {
				t.Fatalf("run(%v) failed: %v (stderr=%s)", tc.args, err, errBuf.String())
			}
			var proxyScript string
			for _, call := range fakeMSB.calls {
				for _, arg := range call.Args {
					if strings.Contains(arg, "/etc/agbox-env.d/05-proxy.sh") {
						proxyScript = arg
						break
					}
				}
				if proxyScript != "" {
					break
				}
			}
			if proxyScript == "" {
				t.Fatalf("expected guest proxy setup script to run for %v", tc.args)
			}
			if !strings.Contains(proxyScript, "export AGBOX_PROXY_URL=http://127.0.0.1:18080") {
				t.Fatalf("expected AGBOX_PROXY_URL in proxy setup script")
			}
			hasGlobal := strings.Contains(proxyScript, "export HTTP_PROXY=http://127.0.0.1:18080")
			if hasGlobal != tc.wantGlobalProxy {
				t.Fatalf("global HTTP_PROXY exported = %v, want %v for args %v", hasGlobal, tc.wantGlobalProxy, tc.args)
			}
			var sawProxyInstrMerge bool
			for _, call := range fakeMSB.calls {
				if strings.Contains(strings.Join(call.Args, " "), "/home/agent/.agbox-proxy/INSTRUCTIONS.md") {
					sawProxyInstrMerge = true
					break
				}
			}
			if !sawProxyInstrMerge {
				t.Fatalf("expected /home/agent/.agbox-proxy/INSTRUCTIONS.md merge into AGENTS.md for args %v", tc.args)
			}
		})
	}
}
