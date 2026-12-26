package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"agbox/internal/config"
	"agbox/internal/msb"
	"agbox/internal/proxybridge"
	"agbox/internal/proxypolicy"
	"agbox/internal/remotebroker"
	"agbox/internal/remoteproto"
)

func reviewUsageText() string {
	return `Usage: agbox review [options] [<HOST:PORT>]

Review and approve HTTP/HTTPS proxy requests and remote commands in one terminal.
When <HOST:PORT> is omitted, runs in proxy review mode. Press [n] when idle to connect a remote daemon.

Options:
  --sandbox <NAME>           Attach to sandbox NAME (waits and re-attaches automatically)
  --policy <PATH>            Load and hot-reload command or unified policy file
  --no-policy                Ignore default policy files and ask on every request
  --no-proxy                 Do not attach to the sandbox proxy.sock
  --no-remote                Do not attach to the sandbox remote.sock
  --output-review            Enable Phase 2 review for both command output and proxy responses
  --response-review          Enable Phase 2 review for every proxy response
  --redact-pattern <REGEX>   Add an extra regex for secret redaction (repeatable)
  --max-output <BYTES>       Cap combined command stdout and stderr (default: 256K, max: 2M)
  --ask-timeout <DUR>        Phase 1 and Phase 2 approval timeout (default: 120s)
  --audit-log <PATH>         Write redacted JSONL audit log (default: $DATA_DIR/remote-audit.jsonl)
  --allow-root               Allow running as the root user
  -h, --help                 Show this help text and exit
`
}

func proxyUsageText() string {
	return `Usage: agbox proxy [--allow-root] <policy|lock|unlock> [options]

Manage HTTP/HTTPS proxy policy files (default: $DATA_DIR/proxy-policy.json)
and live sandbox proxy egress lockdown.

Subcommands:
  agbox proxy policy init [-o|--output <PATH>] [-f|--force]
      Write a starter proxy policy JSON file at mode 0600.

  agbox proxy policy check [--policy <PATH> | <PATH>]
      Validate a proxy or unified policy file and report warnings.

  agbox proxy policy test [--policy <PATH>] [--method <METHOD>] <URL>
      Dry-run one HTTP or HTTPS URL against the proxy policy.

  agbox proxy policy diff [--json] <OLD_PATH> <NEW_PATH>
      Compare two proxy policy files and report access impact.

  agbox proxy policy apply [--dry-run] [--yes] [--target <PATH>] [--sandbox <NAME>] [--json] <NEW_PATH>
      Preview and atomically apply a proxy policy, revoking disallowed active streams.

  agbox proxy lock <SANDBOX>
      Lock proxy egress immediately for a running sandbox and close active streams.

  agbox proxy unlock <SANDBOX>
      Lift emergency proxy egress lockdown for a running sandbox.
`
}

type reviewOpts struct {
	RemoteAddr          string
	SandboxName         string
	PolicyPath          string
	NoPolicy            bool
	NoProxy             bool
	NoRemote            bool
	OutputReview        bool
	ResponseReview      bool
	ExtraRedactPatterns []string
	MaxOutputBytes      int
	AskTimeout          time.Duration
	AuditLogPath        string
	AllowRoot           bool
}

func parseReviewArgs(args []string, requireRemoteAddr bool) (reviewOpts, error) {
	var opts reviewOpts
	sawSandbox := false
	sawPolicy := false
	sawMaxOutput := false
	sawAskTimeout := false
	sawAuditLog := false

	for i := 0; i < len(args); i++ {
		if val, ok, err := consumeFlagValue(args, &i, "--sandbox"); ok {
			if err != nil || strings.TrimSpace(val) == "" {
				return reviewOpts{}, errors.New("--sandbox requires a sandbox name")
			}
			if sawSandbox {
				return reviewOpts{}, errors.New("duplicate --sandbox flag")
			}
			normalized := strings.TrimSpace(val)
			if !strings.HasPrefix(normalized, sandboxPrefix) {
				normalized = sandboxPrefix + normalized
			}
			validSB, vErr := validateTargetRunSandbox(normalized, "attach to")
			if vErr != nil {
				return reviewOpts{}, vErr
			}
			sawSandbox = true
			opts.SandboxName = validSB
			continue
		}
		if val, ok, err := consumeFlagValue(args, &i, "--policy"); ok {
			if err != nil || strings.TrimSpace(val) == "" {
				return reviewOpts{}, errors.New("--policy requires a file path")
			}
			if sawPolicy {
				return reviewOpts{}, errors.New("duplicate --policy flag")
			}
			sawPolicy = true
			opts.PolicyPath = strings.TrimSpace(val)
			continue
		}
		if val, ok, err := consumeFlagValue(args, &i, "--redact-pattern"); ok {
			if err != nil || val == "" {
				return reviewOpts{}, errors.New("--redact-pattern requires a non-empty regular expression")
			}
			opts.ExtraRedactPatterns = append(opts.ExtraRedactPatterns, val)
			continue
		}
		if val, ok, err := consumeFlagValue(args, &i, "--max-output"); ok {
			if err != nil {
				return reviewOpts{}, errors.New("--max-output requires a byte size")
			}
			if sawMaxOutput {
				return reviewOpts{}, errors.New("duplicate --max-output flag")
			}
			n, pErr := remoteproto.ParseByteSize(val)
			if pErr != nil || n < 1024 || n > remoteproto.MaxOutputBytes {
				return reviewOpts{}, fmt.Errorf("--max-output must be between 1024 and %d bytes", remoteproto.MaxOutputBytes)
			}
			sawMaxOutput = true
			opts.MaxOutputBytes = n
			continue
		}
		if val, ok, err := consumeFlagValue(args, &i, "--ask-timeout"); ok {
			if err != nil {
				return reviewOpts{}, errors.New("--ask-timeout requires a duration")
			}
			if sawAskTimeout {
				return reviewOpts{}, errors.New("duplicate --ask-timeout flag")
			}
			d, pErr := remoteproto.ParseDurationOrSeconds(val)
			if pErr != nil || d < 5*time.Second || d > time.Hour {
				return reviewOpts{}, errors.New("--ask-timeout must be between 5s and 1h")
			}
			sawAskTimeout = true
			opts.AskTimeout = d
			continue
		}
		if val, ok, err := consumeFlagValue(args, &i, "--audit-log"); ok {
			if err != nil || strings.TrimSpace(val) == "" {
				return reviewOpts{}, errors.New("--audit-log requires a file path")
			}
			if sawAuditLog {
				return reviewOpts{}, errors.New("duplicate --audit-log flag")
			}
			sawAuditLog = true
			opts.AuditLogPath = strings.TrimSpace(val)
			continue
		}
		arg := args[i]
		switch arg {
		case "-h", "--help":
			return reviewOpts{}, errHelp
		case "--no-policy":
			opts.NoPolicy = true
		case "--no-proxy":
			opts.NoProxy = true
		case "--no-remote":
			opts.NoRemote = true
		case "--output-review":
			opts.OutputReview = true
		case "--response-review":
			opts.ResponseReview = true
		case "--allow-root":
			opts.AllowRoot = true
		default:
			if strings.HasPrefix(arg, "-") {
				return reviewOpts{}, fmt.Errorf("unknown review flag %q", arg)
			}
			if opts.RemoteAddr != "" {
				return reviewOpts{}, fmt.Errorf("unexpected extra argument %q", arg)
			}
			opts.RemoteAddr = strings.TrimSpace(arg)
		}
	}

	if opts.PolicyPath != "" && opts.NoPolicy {
		return reviewOpts{}, errors.New("cannot combine --policy and --no-policy")
	}
	if opts.NoProxy && opts.NoRemote {
		return reviewOpts{}, errors.New("cannot combine --no-proxy and --no-remote")
	}
	if opts.NoProxy && opts.RemoteAddr == "" {
		return reviewOpts{}, errors.New("cannot use --no-proxy without <HOST:PORT>")
	}
	if opts.NoRemote && opts.RemoteAddr != "" {
		return reviewOpts{}, errors.New("cannot combine --no-remote with <HOST:PORT>")
	}
	if requireRemoteAddr && opts.RemoteAddr == "" {
		return reviewOpts{}, errors.New("missing <HOST:PORT>")
	}
	if opts.RemoteAddr != "" {
		host, portStr, err := net.SplitHostPort(opts.RemoteAddr)
		if err != nil {
			return reviewOpts{}, fmt.Errorf("invalid remote address %q (expected HOST:PORT): %w", opts.RemoteAddr, err)
		}
		if strings.TrimSpace(host) == "" {
			return reviewOpts{}, fmt.Errorf("invalid remote address %q: host must not be empty", opts.RemoteAddr)
		}
		p, pErr := strconv.Atoi(portStr)
		if pErr != nil || !isDigits(portStr) || p < 1 || p > 65535 {
			return reviewOpts{}, fmt.Errorf("invalid remote address %q: port must be an integer between 1 and 65535", opts.RemoteAddr)
		}
	}
	return opts, nil
}

func (a *appRuntime) reviewMode(ctx context.Context, args []string) error {
	opts, err := parseReviewArgs(args, false)
	if err != nil {
		return err
	}
	if err := a.verifyUser(opts.AllowRoot); err != nil {
		return err
	}
	if a.IsTTY == nil || !a.IsTTY() {
		return errors.New("agbox review requires an interactive terminal (TTY)")
	}
	if err := config.EnsurePrivateDir(a.Env.DataDir); err != nil {
		return fmt.Errorf("prepare data dir: %w", err)
	}
	// When no remote address is given, default to proxy-only until the user connects with [n].
	noRemote := opts.NoRemote
	if opts.RemoteAddr == "" && !opts.NoProxy {
		noRemote = true
	}
	broker, err := remotebroker.New(remotebroker.Config{
		RemoteAddr:          opts.RemoteAddr,
		SandboxName:         opts.SandboxName,
		DataDir:             a.Env.DataDir,
		PolicyPath:          opts.PolicyPath,
		NoPolicy:            opts.NoPolicy,
		NoProxy:             opts.NoProxy,
		NoRemote:            noRemote,
		OutputReview:        opts.OutputReview,
		ResponseReview:      opts.ResponseReview,
		ExtraRedactPatterns: opts.ExtraRedactPatterns,
		MaxOutputBytes:      opts.MaxOutputBytes,
		AskTimeout:          opts.AskTimeout,
		AuditLogPath:        opts.AuditLogPath,
		AllowRoot:           opts.AllowRoot,
		Stdin:               a.Stdin,
		Stdout:              a.Stdout,
		Stderr:              a.Stderr,
		Getenv:              a.Getenv,
		IsTTY:               a.IsTTY,
	})
	if err != nil {
		return err
	}
	return broker.Run(ctx)
}

func (a *appRuntime) proxyMode(args []string) error {
	var allowRoot bool
	var rest []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if len(rest) == 0 {
			switch arg {
			case "-h", "--help":
				return errHelp
			case "--allow-root":
				allowRoot = true
				continue
			}
		}
		rest = append(rest, arg)
	}
	if len(rest) == 0 {
		return errHelp
	}
	switch rest[0] {
	case "policy":
		tail := rest[1:]
		if allowRoot {
			tail = append([]string{"--allow-root"}, tail...)
		}
		return a.proxyPolicy(tail)
	case "lock":
		return a.proxyLockToggle(rest[1:], allowRoot, true)
	case "unlock":
		return a.proxyLockToggle(rest[1:], allowRoot, false)
	default:
		return fmt.Errorf("unknown proxy subcommand %q (expected policy, lock, or unlock)", rest[0])
	}
}

func (a *appRuntime) proxyPolicy(args []string) error {
	var allowRoot bool
	var rest []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if len(rest) == 0 {
			switch arg {
			case "-h", "--help":
				return errHelp
			case "--allow-root":
				allowRoot = true
				continue
			}
		}
		rest = append(rest, arg)
	}
	if len(rest) == 0 {
		return errHelp
	}
	sub := rest[0]
	tail := rest[1:]
	defaultPath := filepath.Join(a.Env.DataDir, "proxy-policy.json")

	switch sub {
	case "init":
		outPath := defaultPath
		sawOutput := false
		force := false
		for i := 0; i < len(tail); i++ {
			if val, ok, err := consumeFlagValue(tail, &i, "-o", "--output"); ok {
				if err != nil || strings.TrimSpace(val) == "" {
					return errors.New("--output requires a file path")
				}
				if sawOutput {
					return errors.New("duplicate --output flag")
				}
				sawOutput = true
				outPath = strings.TrimSpace(val)
				continue
			}
			switch tail[i] {
			case "-h", "--help":
				return errHelp
			case "-f", "--force":
				force = true
			case "--allow-root":
				allowRoot = true
			default:
				return fmt.Errorf("unknown proxy policy init option %q", tail[i])
			}
		}
		if err := a.verifyUser(allowRoot); err != nil {
			return err
		}
		absOut, err := filepath.Abs(outPath)
		if err != nil {
			return fmt.Errorf("resolve output path %s: %w", outPath, err)
		}
		parent := filepath.Dir(absOut)
		cleanDataDir := ""
		if a.Env.DataDir != "" {
			cleanDataDir = filepath.Clean(a.Env.DataDir)
		}
		if cleanDataDir != "" && (parent == cleanDataDir || strings.HasPrefix(parent, cleanDataDir+string(filepath.Separator))) {
			if err := config.EnsurePrivateDir(cleanDataDir); err != nil {
				return err
			}
		}
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return fmt.Errorf("create policy directory %s: %w", parent, err)
		}
		if info, err := os.Lstat(outPath); err == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				return fmt.Errorf("refusing to overwrite symlink or non-regular file %q", outPath)
			}
			if !force {
				return fmt.Errorf("proxy policy file %s already exists (pass --force to overwrite)", outPath)
			}
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("stat proxy policy file %s: %w", outPath, err)
		}
		if err := writePolicyFileAtomic(outPath, proxypolicy.StarterPolicyJSON()); err != nil {
			return fmt.Errorf("write proxy policy file %s: %w", outPath, err)
		}
		a.outf("Wrote starter proxy policy to %s (mode 0600).\n", outPath)
		return nil

	case "check":
		polPath := defaultPath
		sawPath := false
		for i := 0; i < len(tail); i++ {
			if val, ok, err := consumeFlagValue(tail, &i, "--policy"); ok {
				if err != nil || strings.TrimSpace(val) == "" {
					return errors.New("--policy requires a file path")
				}
				if sawPath {
					return errors.New("duplicate policy path")
				}
				polPath = strings.TrimSpace(val)
				sawPath = true
				continue
			}
			switch tail[i] {
			case "-h", "--help":
				return errHelp
			case "--allow-root":
				allowRoot = true
			default:
				if strings.HasPrefix(tail[i], "-") {
					return fmt.Errorf("unknown proxy policy check option %q", tail[i])
				}
				if sawPath {
					return fmt.Errorf("unexpected extra argument %q", tail[i])
				}
				polPath = tail[i]
				sawPath = true
			}
		}
		if err := a.verifyUser(allowRoot); err != nil {
			return err
		}
		if !sawPath {
			resolved, rErr := resolveProxyPolicyPath("", a.Env.DataDir, allowRoot)
			if rErr != nil {
				return rErr
			}
			if resolved != "" {
				polPath = resolved
			}
		}
		p, warnings, err := proxypolicy.LoadCheckedFile(polPath, allowRoot)
		if err != nil {
			return err
		}
		for _, w := range warnings {
			a.warnf("%s", w)
		}
		a.outf("OK: %s (%d rule(s), default=%s, response_review=%s)\n", polPath, len(p.Rules), p.DefaultAction, p.ResponseReview)
		return nil

	case "test":
		polPath := ""
		sawPolicy := false
		method := "GET"
		sawMethod := false
		var targetURL string
		for i := 0; i < len(tail); i++ {
			if val, ok, err := consumeFlagValue(tail, &i, "--policy"); ok {
				if err != nil || strings.TrimSpace(val) == "" {
					return errors.New("--policy requires a file path")
				}
				if sawPolicy {
					return errors.New("duplicate --policy flag")
				}
				sawPolicy = true
				polPath = strings.TrimSpace(val)
				continue
			}
			if val, ok, err := consumeFlagValue(tail, &i, "--method"); ok {
				if err != nil || strings.TrimSpace(val) == "" {
					return errors.New("--method requires an HTTP method")
				}
				if sawMethod {
					return errors.New("duplicate --method flag")
				}
				sawMethod = true
				method = strings.ToUpper(strings.TrimSpace(val))
				continue
			}
			switch tail[i] {
			case "-h", "--help":
				return errHelp
			case "--allow-root":
				allowRoot = true
			default:
				if strings.HasPrefix(tail[i], "-") {
					return fmt.Errorf("unknown proxy policy test option %q", tail[i])
				}
				if targetURL != "" {
					return fmt.Errorf("unexpected extra argument %q", tail[i])
				}
				targetURL = tail[i]
			}
		}
		if err := a.verifyUser(allowRoot); err != nil {
			return err
		}
		if targetURL == "" {
			return errors.New("proxy policy test requires a <URL>")
		}
		resolvedPath, err := resolveProxyPolicyPath(polPath, a.Env.DataDir, allowRoot)
		if err != nil {
			return err
		}
		var p *proxypolicy.Policy
		if resolvedPath != "" {
			var warnings []string
			p, warnings, err = proxypolicy.LoadCheckedFile(resolvedPath, allowRoot)
			if err != nil {
				return err
			}
			for _, w := range warnings {
				a.warnf("%s", w)
			}
		} else {
			p = proxypolicy.DefaultPolicy()
		}
		u, err := url.Parse(targetURL)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return fmt.Errorf("invalid URL %q", targetURL)
		}
		port := proxypolicy.DefaultPortForScheme(u.Scheme)
		if pStr := u.Port(); pStr != "" {
			parsedPort, pErr := strconv.Atoi(pStr)
			if pErr != nil || !isDigits(pStr) || parsedPort < 1 || parsedPort > 65535 {
				return fmt.Errorf("invalid URL port %q", pStr)
			}
			port = parsedPort
		}
		path := u.EscapedPath()
		if path == "" {
			path = "/"
		}
		dec := proxypolicy.Evaluate(p, proxypolicy.EvalInput{
			Scheme:   u.Scheme,
			Method:   method,
			Host:     u.Hostname(),
			Port:     port,
			Path:     path,
			RawQuery: u.RawQuery,
		}, nil)
		a.outf("Decision: %s (reason=%s, review_response=%v, tls_mode=%s)\n", dec.Action, dec.Reason, dec.ReviewResponse, dec.TLSMode)
		return nil

	case "diff":
		jsonOut := false
		var paths []string
		for i := 0; i < len(tail); i++ {
			switch tail[i] {
			case "-h", "--help":
				return errHelp
			case "--allow-root":
				allowRoot = true
			case "--json":
				jsonOut = true
			default:
				if strings.HasPrefix(tail[i], "-") {
					return fmt.Errorf("unknown proxy policy diff option %q", tail[i])
				}
				paths = append(paths, tail[i])
			}
		}
		if err := a.verifyUser(allowRoot); err != nil {
			return err
		}
		if len(paths) != 2 {
			return errors.New("proxy policy diff requires <OLD_PATH> and <NEW_PATH>")
		}
		oldP, _, err := proxypolicy.LoadCheckedFile(paths[0], allowRoot)
		if err != nil {
			return fmt.Errorf("load old policy %s: %w", paths[0], err)
		}
		newP, _, err := proxypolicy.LoadCheckedFile(paths[1], allowRoot)
		if err != nil {
			return fmt.Errorf("load new policy %s: %w", paths[1], err)
		}
		diff := proxypolicy.DiffPolicies(oldP, newP)
		if jsonOut {
			enc, mErr := json.MarshalIndent(diff, "", "  ")
			if mErr != nil {
				return mErr
			}
			a.outf("%s\n", string(enc))
			return nil
		}
		a.outf("%s", proxypolicy.FormatDiff(diff))
		return nil

	case "apply":
		dryRun := false
		yes := false
		jsonOut := false
		targetPath := defaultPath
		sawTarget := false
		sandboxName := ""
		sawSandbox := false
		var newPath string
		for i := 0; i < len(tail); i++ {
			if val, ok, err := consumeFlagValue(tail, &i, "--target"); ok {
				if err != nil || strings.TrimSpace(val) == "" {
					return errors.New("--target requires a file path")
				}
				if sawTarget {
					return errors.New("duplicate --target flag")
				}
				sawTarget = true
				targetPath = strings.TrimSpace(val)
				continue
			}
			if val, ok, err := consumeFlagValue(tail, &i, "--sandbox"); ok {
				if err != nil || strings.TrimSpace(val) == "" {
					return errors.New("--sandbox requires a sandbox name")
				}
				if sawSandbox {
					return errors.New("duplicate --sandbox flag")
				}
				sawSandbox = true
				norm := strings.TrimSpace(val)
				if !strings.HasPrefix(norm, sandboxPrefix) {
					norm = sandboxPrefix + norm
				}
				validSB, vErr := validateTargetRunSandbox(norm, "reload proxy policy on")
				if vErr != nil {
					return vErr
				}
				sandboxName = validSB
				continue
			}
			switch tail[i] {
			case "-h", "--help":
				return errHelp
			case "--allow-root":
				allowRoot = true
			case "-n", "--dry-run":
				dryRun = true
			case "-y", "--yes":
				yes = true
			case "--json":
				jsonOut = true
			default:
				if strings.HasPrefix(tail[i], "-") {
					return fmt.Errorf("unknown proxy policy apply option %q", tail[i])
				}
				if newPath != "" {
					return fmt.Errorf("unexpected extra argument %q", tail[i])
				}
				newPath = tail[i]
			}
		}
		if err := a.verifyUser(allowRoot); err != nil {
			return err
		}
		if newPath == "" {
			return errors.New("proxy policy apply requires <NEW_PATH>")
		}
		rawBytes, err := readCheckedPolicyFileBytes(newPath, allowRoot)
		if err != nil {
			return fmt.Errorf("load new policy %s: %w", newPath, err)
		}
		newP, warnings, err := proxypolicy.ParseOrUnified(rawBytes)
		if err != nil {
			return fmt.Errorf("load new policy %s: %w", newPath, err)
		}
		for _, w := range warnings {
			a.warnf("%s", w)
		}
		var oldP *proxypolicy.Policy
		if info, stErr := os.Lstat(targetPath); stErr == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				return fmt.Errorf("refusing to overwrite symlink or non-regular file %q", targetPath)
			}
			oldP, _, err = proxypolicy.LoadCheckedFile(targetPath, allowRoot)
			if err != nil {
				return fmt.Errorf("load target policy %s: %w", targetPath, err)
			}
		} else if !os.IsNotExist(stErr) {
			return fmt.Errorf("stat target policy %s: %w", targetPath, stErr)
		} else {
			oldP = proxypolicy.DefaultPolicy()
		}
		diff := proxypolicy.DiffPolicies(oldP, newP)
		if dryRun {
			if jsonOut {
				enc, mErr := json.MarshalIndent(diff, "", "  ")
				if mErr != nil {
					return mErr
				}
				a.outf("%s\n", string(enc))
				return nil
			}
			a.outf("%s", proxypolicy.FormatDiff(diff))
			return nil
		}
		if diff.ExpandsAccess && !yes {
			return errors.New("policy change expands access. Pass --yes to confirm or --dry-run to preview")
		}
		if info, stErr := os.Lstat(targetPath); stErr == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				return fmt.Errorf("refusing to overwrite symlink or non-regular file %q", targetPath)
			}
		} else if !os.IsNotExist(stErr) {
			return fmt.Errorf("stat target policy %s: %w", targetPath, stErr)
		}
		if err := os.MkdirAll(filepath.Dir(targetPath), 0o700); err != nil {
			return fmt.Errorf("create target directory: %w", err)
		}
		if err := writePolicyFileAtomic(targetPath, rawBytes); err != nil {
			return fmt.Errorf("write target policy %s: %w", targetPath, err)
		}
		if sandboxName != "" {
			dirID, dErr := runDirIDFromSandbox(sandboxName)
			if dErr == nil {
				sockPath := filepath.Join(a.Env.DataDir, "run", dirID, "proxy.sock")
				if _, rErr := proxybridge.ReloadPolicy(sockPath); rErr != nil {
					a.warnf("Policy saved, but live reload on %s failed: %v", sandboxName, rErr)
				}
			}
		}
		if jsonOut {
			enc, mErr := json.MarshalIndent(diff, "", "  ")
			if mErr != nil {
				return mErr
			}
			a.outf("%s\n", string(enc))
			return nil
		}
		a.outf("%s", proxypolicy.FormatDiff(diff))
		a.outf("Applied proxy policy to %s.\n", targetPath)
		return nil

	default:
		return fmt.Errorf("unknown proxy policy subcommand %q (expected init, check, test, diff, or apply)", sub)
	}
}

func (a *appRuntime) proxyLockToggle(args []string, allowRoot bool, lock bool) error {
	var sandbox string
	for _, arg := range args {
		switch arg {
		case "-h", "--help":
			return errHelp
		case "--allow-root":
			allowRoot = true
		default:
			if strings.HasPrefix(arg, "-") {
				return fmt.Errorf("unknown proxy lock option %q", arg)
			}
			if sandbox != "" {
				return fmt.Errorf("unexpected extra argument %q", arg)
			}
			sandbox = arg
		}
	}
	if err := a.verifyUser(allowRoot); err != nil {
		return err
	}
	if sandbox == "" {
		return errors.New("proxy lock/unlock requires a <SANDBOX> name")
	}
	if !strings.HasPrefix(sandbox, sandboxPrefix) {
		sandbox = sandboxPrefix + sandbox
	}
	validSB, err := validateTargetRunSandbox(sandbox, "toggle proxy lock on")
	if err != nil {
		return err
	}
	dirID, err := runDirIDFromSandbox(validSB)
	if err != nil {
		return err
	}
	sockPath := filepath.Join(a.Env.DataDir, "run", dirID, "proxy.sock")
	if lock {
		if _, err := proxybridge.LockEgress(sockPath); err != nil {
			return fmt.Errorf("lock proxy egress for %s: %w", validSB, err)
		}
		a.outf("Locked proxy egress for %s.\n", validSB)
		return nil
	}
	if _, err := proxybridge.UnlockEgress(sockPath); err != nil {
		return fmt.Errorf("unlock proxy egress for %s: %w", validSB, err)
	}
	a.outf("Unlocked proxy egress for %s.\n", validSB)
	return nil
}

// resolveProxyPolicyPath determines the single-source-of-truth proxy policy file for agbox run.
func resolveProxyPolicyPath(explicitPath, dataDir string, allowRoot bool) (string, error) {
	if explicitPath != "" {
		if _, _, err := proxypolicy.LoadCheckedFile(explicitPath, allowRoot); err != nil {
			return "", fmt.Errorf("invalid --proxy-policy %s: %w", explicitPath, err)
		}
		return explicitPath, nil
	}
	if dataDir == "" {
		return "", nil
	}
	unifiedPath := filepath.Join(dataDir, "policy.json")
	proxyPath := filepath.Join(dataDir, "proxy-policy.json")
	_, uErr := os.Lstat(unifiedPath)
	_, pErr := os.Lstat(proxyPath)
	if uErr == nil && pErr == nil {
		return "", fmt.Errorf("both %s and %s exist. Remove one or pass --proxy-policy explicitly", unifiedPath, proxyPath)
	}
	if uErr == nil {
		if _, _, err := proxypolicy.LoadCheckedFile(unifiedPath, allowRoot); err != nil {
			return "", fmt.Errorf("invalid unified policy %s: %w", unifiedPath, err)
		}
		return unifiedPath, nil
	}
	if pErr == nil {
		if _, _, err := proxypolicy.LoadCheckedFile(proxyPath, allowRoot); err != nil {
			return "", fmt.Errorf("invalid proxy policy %s: %w", proxyPath, err)
		}
		return proxyPath, nil
	}
	return "", nil
}

func hasNetNoneOrDenySpec(specs []string) bool {
	for _, s := range specs {
		switch strings.TrimSpace(s) {
		case "none", "deny":
			return true
		}
	}
	return false
}

func isProxyOnlyNetMode(noNet bool, netSpecs []string) bool {
	return noNet || msb.HasNetProxySpec(netSpecs) || hasNetNoneOrDenySpec(netSpecs)
}

func effectiveProxyOptIn(noNet bool, netSpecs []string, explicitOptIn bool) bool {
	if explicitOptIn {
		return true
	}
	return !isProxyOnlyNetMode(noNet, netSpecs)
}

func readCheckedPolicyFileBytes(path string, allowRoot bool) ([]byte, error) {
	if path == "" {
		return nil, errors.New("proxy policy file path must not be empty")
	}
	euid := os.Geteuid()
	if !allowRoot && euid == 0 {
		return nil, errors.New("refusing to load proxy policy file as root without --allow-root")
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("refusing symlinked proxy policy file %q", path)
		}
		return nil, fmt.Errorf("open proxy policy file %q: %w", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer func() {
		// Ignore close error on a read-only descriptor.
		_ = f.Close()
	}()

	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return nil, fmt.Errorf("stat proxy policy file %q: %w", path, err)
	}
	if (st.Mode & syscall.S_IFMT) != syscall.S_IFREG {
		return nil, fmt.Errorf("refusing non-regular proxy policy file %q", path)
	}
	if int(st.Uid) != euid {
		return nil, fmt.Errorf("proxy policy file %q owner UID %d does not match current UID %d", path, st.Uid, euid)
	}
	if st.Mode&0o022 != 0 {
		return nil, fmt.Errorf("proxy policy file %q has insecure permissions %04o (remove group and world write bits)", path, st.Mode&0o7777)
	}
	if st.Size > proxypolicy.MaxPolicyFileBytes {
		return nil, fmt.Errorf("proxy policy file %q exceeds %d bytes", path, proxypolicy.MaxPolicyFileBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(f, proxypolicy.MaxPolicyFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read proxy policy file %q: %w", path, err)
	}
	if len(raw) > proxypolicy.MaxPolicyFileBytes {
		return nil, fmt.Errorf("proxy policy file %q exceeds %d bytes", path, proxypolicy.MaxPolicyFileBytes)
	}
	return raw, nil
}

func (a *appRuntime) cleanupGuestProxy(ctx context.Context, sandbox string) error {
	_, err := a.runGuestRootScript(ctx, sandbox, "cleanup guest proxy", "sh", msb.BuildGuestProxyCleanupScript())
	return err
}

func describeProxyNetMode(noNet bool, netSpecs []string) string {
	if isProxyOnlyNetMode(noNet, netSpecs) {
		return "proxy-only"
	}
	if len(netSpecs) == 0 {
		return "public + proxy"
	}
	return strings.Join(netSpecs, ",") + " + proxy"
}
