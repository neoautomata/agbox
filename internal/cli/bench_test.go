package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"agbox/internal/config"
	"agbox/internal/msb"
	"agbox/internal/vcsfuse"
)

func BenchmarkRunStartupSimulatedLatency(b *testing.B) {
	const simulatedMSBLatency = 15 * time.Millisecond
	const simulatedFUSELatency = 15 * time.Millisecond

	for i := 0; i < b.N; i++ {
		b.StopTimer()
		root := b.TempDir()
		home, err := filepath.EvalSymlinks(root)
		if err != nil {
			b.Fatalf("eval symlinks: %v", err)
		}
		dataDir := filepath.Join(home, ".local", "share", "agbox")
		msbHome := filepath.Join(home, ".microsandbox")
		if err := config.EnsurePrivateDir(dataDir); err != nil {
			b.Fatalf("data dir: %v", err)
		}
		if err := config.EnsurePrivateDir(filepath.Join(dataDir, "rules")); err != nil {
			b.Fatalf("rules dir: %v", err)
		}
		if err := config.SaveFile(filepath.Join(dataDir, "config"), config.State{
			Snapshot: "agbox:v1",
			Agent:    "opencode",
		}); err != nil {
			b.Fatalf("save base state: %v", err)
		}

		var msbCalls atomic.Int64
		runner := &fakeMSBRunner{
			sandboxes: fakeMSBLS("agbox-base stopped"),
			snapshots: "NAME        SCOPE   MIGRATION   IMAGE                    SIZE       CREATED               DIGEST\nagbox:v1    local   offline     node:24-trixie-slim    1.12 GiB   2026-11-14 14:52:01   sha256:abcd1234\n",
			handler: func(req msb.CommandRequest) (msb.CommandResult, error) {
				msbCalls.Add(1)
				time.Sleep(simulatedMSBLatency)
				if len(req.Args) >= 2 && req.Args[0] == "snap" && req.Args[1] == "ls" {
					return msb.CommandResult{Stdout: "NAME        SCOPE   MIGRATION   IMAGE                    SIZE       CREATED               DIGEST\nagbox:v1    local   offline     node:24-trixie-slim    1.12 GiB   2026-11-14 14:52:01   sha256:abcd1234\n"}, nil
				}
				if len(req.Args) >= 1 && req.Args[0] == "ls" {
					return msb.CommandResult{Stdout: fakeMSBLS("agbox-base stopped")}, nil
				}
				return msb.CommandResult{}, nil
			},
		}

		var stdout, stderr bytes.Buffer
		app := &appRuntime{
			Env: config.Env{
				HomeReal:         home,
				DataDir:          dataDir,
				ConfigFile:       filepath.Join(dataDir, "config"),
				MSBHome:          msbHome,
				CPUs:             "4",
				Memory:           "8G",
				RootDisk:         "50G",
				OpenCodeVersion:  "latest",
				AgyInstallerURL:  "https://antigravity.google/cli/install.sh",
				MaskVCS:          config.MaskStrict,
				AllowOutsideHome: false,
				RemoteDefault:    true,
				ProxyDefault:     true,
			},
			ExePath:  "/usr/local/bin/agbox",
			MSB:      runner,
			MountCtl: noopMountCtl{},
			Stdin:    strings.NewReader(""),
			Stdout:   &stdout,
			Stderr:   &stderr,
			Getenv: func(k string) string {
				if k == "ANTHROPIC_API_KEY" {
					return "sk-ant-test"
				}
				return ""
			},
			IsTTY:      func() bool { return false },
			GetEUID:    func() int { return 1000 },
			GetEGID:    func() int { return 1000 },
			RunHostCmd: func(context.Context, string, ...string) ([]byte, error) { return nil, nil },
			CheckKVM:   func() error { return nil },
			CheckFUSE:  func() error { return nil },
			PID:        10000 + i,
			StartHub: func(mntDir, _, pidFile string, _ []vcsfuse.HubShareConfig, _ bool) (int, error) {
				time.Sleep(simulatedFUSELatency)
				if err := os.MkdirAll(mntDir, 0o700); err != nil {
					return 0, err
				}
				if err := os.WriteFile(pidFile, []byte("9001\n"), 0o600); err != nil {
					return 0, err
				}
				return 9001, nil
			},
			StartRemoteBridge: func(mntDir, _, pidFile string, _ bool) (int, error) {
				time.Sleep(simulatedFUSELatency)
				if err := os.MkdirAll(mntDir, 0o700); err != nil {
					return 0, err
				}
				if err := os.WriteFile(pidFile, []byte("9002\n"), 0o600); err != nil {
					return 0, err
				}
				return 9002, nil
			},
			StartProxyBridge: func(mntDir, _, _, _ string, _ bool) (int, error) {
				time.Sleep(simulatedFUSELatency)
				if err := os.MkdirAll(mntDir, 0o700); err != nil {
					return 0, err
				}
				return 9003, nil
			},
		}

		b.StartTimer()
		err = app.run(context.Background(), []string{"--cmd", "true"})
		b.StopTimer()

		if err != nil {
			b.Fatalf("run failed: %v (stderr=%s)", err, stderr.String())
		}
		b.ReportMetric(float64(msbCalls.Load()), "msb_calls/op")
	}
}
