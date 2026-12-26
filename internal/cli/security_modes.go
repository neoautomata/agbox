package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"agbox/internal/config"
	"agbox/internal/dashboard"
	"agbox/internal/msb"
	"agbox/internal/proxybridge"
	"agbox/internal/remotebridge"
	"agbox/internal/scanner"
	"agbox/internal/service"
	"agbox/internal/tripwire"
)

func scanUsageText() string {
	return `Usage: agbox scan [options] [<DIR>]

Run an offline supply-chain, prompt-injection, and sensitive-file scan on a directory.

Options:
  --json          Print structured JSON output
  --fail-high     Exit non-zero if any high-severity finding is reported
  --allow-root    Allow running as the root user
  -h, --help      Show this help text and exit
`
}

func selfTestUsageText() string {
	return `Usage: agbox selftest [options]

Run offline security self-tests against local agbox engines with zero network calls.

Options:
  --json          Print structured JSON output
  --allow-root    Allow running as the root user
  -h, --help      Show this help text and exit
`
}

func tripwireUsageText() string {
	return `Usage: agbox tripwire [--allow-root] <status|rotate|add <TOKEN>> [--json]

Manage host decoy credential tokens planted in sandboxes to detect exfiltration.

Subcommands:
  status          Show active tripwire token count and host tokens file path
  rotate          Replace the default decoy credential pair with fresh random tokens
  add <TOKEN>     Add a custom tripwire token (8 to 256 printable ASCII characters)
`
}

func dashboardUsageText() string {
	return `Usage: agbox dashboard [options]

Open the unified terminal dashboard for sandboxes, shares, proxy bridges, and alerts.

Options:
  --once          Render one frame and exit without entering raw terminal mode
  --json          Print the live dashboard snapshot as JSON and exit
  --allow-root    Allow running as the root user
  -h, --help      Show this help text and exit
`
}

func (a *appRuntime) scanMode(args []string) error {
	var allowRoot, jsonOut, failHigh bool
	targetDir := "."
	sawDir := false
	for _, arg := range args {
		switch arg {
		case "-h", "--help":
			return errHelp
		case "--allow-root":
			allowRoot = true
		case "--json":
			jsonOut = true
		case "--fail-high":
			failHigh = true
		default:
			if strings.HasPrefix(arg, "-") {
				return fmt.Errorf("unknown scan option %q", arg)
			}
			if sawDir {
				return fmt.Errorf("unexpected extra argument %q", arg)
			}
			targetDir = arg
			sawDir = true
		}
	}
	if err := a.verifyUser(allowRoot); err != nil {
		return err
	}
	rep, err := scanner.ScanDirectory(targetDir)
	if err != nil {
		return err
	}
	if jsonOut {
		raw, mErr := json.MarshalIndent(rep, "", "  ")
		if mErr != nil {
			return mErr
		}
		a.outf("%s\n", string(raw))
	} else {
		a.outf("%s", scanner.FormatScanReport(rep))
	}
	if failHigh && rep.HighCount > 0 {
		return fmt.Errorf("scan found %d high-severity finding(s)", rep.HighCount)
	}
	return nil
}

func (a *appRuntime) selfTestMode(args []string) error {
	var allowRoot, jsonOut bool
	for _, arg := range args {
		switch arg {
		case "-h", "--help":
			return errHelp
		case "--allow-root":
			allowRoot = true
		case "--json":
			jsonOut = true
		default:
			return fmt.Errorf("unknown selftest option %q", arg)
		}
	}
	if err := a.verifyUser(allowRoot); err != nil {
		return err
	}
	rep := scanner.RunSelfTest()
	if jsonOut {
		raw, mErr := json.MarshalIndent(rep, "", "  ")
		if mErr != nil {
			return mErr
		}
		a.outf("%s\n", string(raw))
	} else {
		a.outf("%s", scanner.FormatSelfTestReport(rep))
	}
	if rep.Failed > 0 {
		return fmt.Errorf("selftest failed %d check(s)", rep.Failed)
	}
	return nil
}

func (a *appRuntime) tripwireMode(args []string) error {
	var allowRoot, jsonOut bool
	var rest []string
	for _, arg := range args {
		switch arg {
		case "-h", "--help":
			return errHelp
		case "--allow-root":
			allowRoot = true
		case "--json":
			jsonOut = true
		default:
			rest = append(rest, arg)
		}
	}
	if len(rest) == 0 {
		return errHelp
	}
	if err := a.verifyUser(allowRoot); err != nil {
		return err
	}
	tokPath := tripwire.TokensPath(a.Env.DataDir)
	switch rest[0] {
	case "status":
		if len(rest) != 1 {
			return fmt.Errorf("unexpected extra argument %q", rest[1])
		}
		toks, err := tripwire.LoadTokensFile(tokPath)
		if err != nil {
			return err
		}
		if jsonOut {
			raw, mErr := json.MarshalIndent(map[string]any{
				"tokens_path": tokPath,
				"token_count": len(toks),
			}, "", "  ")
			if mErr != nil {
				return mErr
			}
			a.outf("%s\n", string(raw))
			return nil
		}
		a.outf("Tripwire tokens file: %s (%d active token(s))\n", tokPath, len(toks))
		return nil

	case "rotate":
		if len(rest) != 1 {
			return fmt.Errorf("unexpected extra argument %q", rest[1])
		}
		id, sec, err := tripwire.GenerateDecoyAWSPair()
		if err != nil {
			return err
		}
		if err := tripwire.SaveTokensFile(tokPath, []string{id, sec}); err != nil {
			return err
		}
		if jsonOut {
			raw, mErr := json.MarshalIndent(map[string]any{
				"tokens_path": tokPath,
				"token_count": 2,
				"rotated":     true,
			}, "", "  ")
			if mErr != nil {
				return mErr
			}
			a.outf("%s\n", string(raw))
			return nil
		}
		a.outf("Rotated tripwire decoy tokens in %s (2 active tokens).\n", tokPath)
		return nil

	case "add":
		if len(rest) != 2 {
			return errors.New("tripwire add requires <TOKEN>")
		}
		tok := strings.TrimSpace(rest[1])
		if err := tripwire.ValidateToken(tok); err != nil {
			return err
		}
		existing, err := tripwire.LoadTokensFile(tokPath)
		if err != nil {
			return err
		}
		for _, e := range existing {
			if e == tok {
				if jsonOut {
					raw, mErr := json.MarshalIndent(map[string]any{
						"tokens_path": tokPath,
						"token_count": len(existing),
						"added":       false,
					}, "", "  ")
					if mErr != nil {
						return mErr
					}
					a.outf("%s\n", string(raw))
					return nil
				}
				a.outf("Tripwire token is already registered in %s.\n", tokPath)
				return nil
			}
		}
		existing = append(existing, tok)
		if err := tripwire.SaveTokensFile(tokPath, existing); err != nil {
			return err
		}
		if jsonOut {
			raw, mErr := json.MarshalIndent(map[string]any{
				"tokens_path": tokPath,
				"token_count": len(existing),
				"added":       true,
			}, "", "  ")
			if mErr != nil {
				return mErr
			}
			a.outf("%s\n", string(raw))
			return nil
		}
		a.outf("Added tripwire token to %s (%d active token(s)).\n", tokPath, len(existing))
		return nil

	default:
		return fmt.Errorf("unknown tripwire subcommand %q (expected status, rotate, or add)", rest[0])
	}
}

func (a *appRuntime) dashboardMode(ctx context.Context, args []string) error {
	var allowRoot, once, jsonOut bool
	for _, arg := range args {
		switch arg {
		case "-h", "--help":
			return errHelp
		case "--allow-root":
			allowRoot = true
		case "--once":
			once = true
		case "--json":
			jsonOut = true
		default:
			return fmt.Errorf("unknown dashboard option %q", arg)
		}
	}
	if err := a.verifyUser(allowRoot); err != nil {
		return err
	}
	if jsonOut {
		snap, err := a.buildDashboardSnapshot(ctx)
		if err != nil {
			return err
		}
		raw, mErr := json.MarshalIndent(snap, "", "  ")
		if mErr != nil {
			return mErr
		}
		a.outf("%s\n", string(raw))
		return nil
	}
	if once || a.IsTTY == nil || !a.IsTTY() {
		snap, err := a.buildDashboardSnapshot(ctx)
		if err != nil {
			return err
		}
		a.out(dashboard.Render(snap, 0, "", false))
		return nil
	}
	return dashboard.Run(ctx, dashboard.Config{
		Fetch: a.buildDashboardSnapshot,
		ToggleProxyLock: func(sandbox string, lock bool) error {
			dirID, err := runDirIDFromSandbox(sandbox)
			if err != nil {
				return err
			}
			sockPath := filepath.Join(a.Env.DataDir, "run", dirID, "proxy.sock")
			if lock {
				_, err = proxybridge.LockEgress(sockPath)
				return err
			}
			_, err = proxybridge.UnlockEgress(sockPath)
			return err
		},
		StopSandbox: func(sCtx context.Context, sandbox string) error {
			stopArgs := []string{sandbox}
			if allowRoot {
				stopArgs = []string{"--allow-root", sandbox}
			}
			return a.stop(sCtx, stopArgs)
		},
		Stdin:           a.Stdin,
		Stdout:          a.Stdout,
		RefreshInterval: 2 * time.Second,
		Color:           a.outPalette().Enabled,
	})
}

func (a *appRuntime) buildDashboardSnapshot(ctx context.Context) (dashboard.Snapshot, error) {
	now := time.Now().UTC()
	if a.Now != nil {
		now = a.Now().UTC()
	}
	snap := dashboard.Snapshot{
		Timestamp: now.Format(time.RFC3339),
		Sandboxes: []dashboard.SandboxEntry{},
	}
	if base, err := config.LoadFile(a.Env.ConfigFile); err == nil {
		snap.BaseSnapshot = base.Snapshot
		snap.BaseAgent = base.Agent
	}
	if toks, err := tripwire.LoadTokensFile(tripwire.TokensPath(a.Env.DataDir)); err == nil {
		snap.TripwireTokens = len(toks)
	}
	if a.Env.DataDir != "" {
		if entries, err := os.ReadDir(filepath.Join(a.Env.DataDir, "profiles")); err == nil {
			for _, ent := range entries {
				if ent.IsDir() {
					snap.Profiles = append(snap.Profiles, ent.Name())
				}
			}
		}
		if specs, err := service.ListSpecs(a.Env.DataDir); err == nil {
			for _, sp := range specs {
				se := dashboard.ServiceEntry{
					Name:    sp.Name,
					Active:  "unknown",
					Enabled: "unknown",
				}
				if a.ServiceCtl != nil {
					if st, sErr := a.ServiceCtl.Status(ctx, service.UnitName(sp.Name)); sErr == nil {
						if st.ActiveState != "" {
							se.Active = st.ActiveState
						}
						if st.UnitFile != "" {
							se.Enabled = st.UnitFile
						}
					}
				}
				snap.Services = append(snap.Services, se)
			}
		}
	}

	var sandboxes []msb.SandboxInfo
	if a.MSB != nil {
		if lsRes, err := a.MSB.Run(ctx, msb.CommandRequest{Args: []string{"ls"}}); err == nil {
			sandboxes = msb.ParseSandboxList(lsRes.Stdout)
		}
	}
	for _, sb := range sandboxes {
		if !isRunSandboxName(sb.Name) {
			continue
		}
		dirID, dErr := runDirIDFromSandbox(sb.Name)
		if dErr != nil {
			continue
		}
		runDir := filepath.Join(a.Env.DataDir, "run", dirID)
		state := "stopped"
		if sb.Running {
			state = "running"
		} else if hasMarker(filepath.Join(runDir, "suspended")) {
			state = "suspended"
		}
		entry := dashboard.SandboxEntry{
			Name:  sb.Name,
			State: state,
		}
		if meta, mErr := config.LoadRunMeta(filepath.Join(runDir, "run.meta")); mErr == nil {
			entry.Agent = meta.Agent
			entry.Mode = string(meta.Mode)
			entry.CPUs = meta.CPUs
			entry.Memory = meta.Memory
			entry.Shares = len(meta.Shares)
			for _, sh := range meta.Shares {
				entry.ShareNames = append(entry.ShareNames, sh.GuestName)
			}
			entry.ProxyActive = meta.ProxyBridge
			entry.RemoteActive = meta.RemoteBridge
		}
		if sb.Running {
			if pst, pErr := proxybridge.QueryStatus(filepath.Join(runDir, "proxy.sock")); pErr == nil {
				entry.ProxyActive = true
				entry.ProxyAttached = pst.Attached
				entry.ProxyLocked = pst.Locked
				entry.ProxyStreams = pst.ActiveStreams
				entry.ProxyCredSwaps = pst.CredSwapCount
			}
			if rst, rErr := remotebridge.QueryStatus(filepath.Join(runDir, "remote.sock")); rErr == nil {
				entry.RemoteActive = true
				entry.RemoteAttached = rst.Attached
			}
		}
		if alertRaw, aErr := readBoundedRegularFile(filepath.Join(runDir, "tripwire.alert"), 4096); aErr == nil {
			entry.TripwireAlert = strings.TrimSpace(string(alertRaw))
		}
		snap.Sandboxes = append(snap.Sandboxes, entry)
	}
	return snap, nil
}

func readBoundedRegularFile(path string, maxBytes int64) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer func() {
		// Ignore close error on a read-only descriptor.
		_ = f.Close()
	}()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if (st.Mode & syscall.S_IFMT) != syscall.S_IFREG {
		return nil, fmt.Errorf("refusing non-regular file %q", path)
	}
	return io.ReadAll(io.LimitReader(f, maxBytes))
}
