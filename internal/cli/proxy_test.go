package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"agbox/internal/config"
	"agbox/internal/msb"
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
	if _, err := os.Stat(polPath); err != nil {
		t.Fatalf("expected starter policy file at %s: %v", polPath, err)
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
}
