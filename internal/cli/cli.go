// Package cli parses CLI arguments and runs agbox modes.
//
// Security properties:
//   - CheckRootExecution rejects root execution unless --allow-root or AGBOX_ALLOW_ROOT=1 is active.
//   - Every mode fails closed if any check, FUSE mount, network rule, or secret transfer fails.
//   - Default runs enforce MaskStrict VCS masking and default-deny public egress.
//   - Published --serve ports bind only to 127.0.0.1.
//   - Secret helpers stream host API keys and saved credentials over stdin into mode 0600 guest files.
//   - Guest setup mounts cached binaries, skills, and rules read-only and locks --profile disks with flock.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"agbox/internal/complete"
	"agbox/internal/config"
	"agbox/internal/hostfit"
	"agbox/internal/mounttab"
	"agbox/internal/msb"
	"agbox/internal/proxybridge"
	"agbox/internal/remotebridge"
	"agbox/internal/service"
	"agbox/internal/termcolor"
	"agbox/internal/vcsfuse"
)

// version is stamped at build time via -ldflags "-X agbox/internal/cli.version=...".
// When empty, currentVersion derives YYYY.MM.DD_HHMM[-<short_hash>] from Go VCS build info.
var version = ""

func currentVersion() string {
	bi, _ := debug.ReadBuildInfo()
	return resolveVersion(version, bi)
}

func resolveVersion(ldVersion string, bi *debug.BuildInfo) string {
	if v := strings.TrimSpace(ldVersion); v != "" {
		return v
	}
	var vcsTime, vcsRev string
	if bi != nil {
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.time":
				vcsTime = strings.TrimSpace(s.Value)
			case "vcs.revision":
				vcsRev = strings.TrimSpace(s.Value)
			}
		}
	}
	if vcsTime != "" {
		if t, err := time.Parse(time.RFC3339, vcsTime); err == nil {
			stamp := t.UTC().Format("2006.01.02_1504")
			if short := shortCommitHash(vcsRev); short != "" {
				return stamp + "-" + short
			}
			return stamp
		}
	}
	if short := shortCommitHash(vcsRev); short != "" {
		return short
	}
	return "dev"
}

func shortCommitHash(rev string) string {
	rev = strings.TrimSpace(rev)
	if rev == "" {
		return ""
	}
	for _, r := range rev {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return ""
		}
	}
	if len(rev) > 7 {
		return rev[:7]
	}
	return rev
}

var errHelp = errors.New("help requested")

type passthroughExitError struct {
	code int
	err  error
}

func (e passthroughExitError) Error() string {
	return e.err.Error()
}

func (e passthroughExitError) Unwrap() error {
	return e.err
}

func wrapPassthroughExit(res msb.CommandResult, err error) error {
	if err == nil {
		return nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return passthroughExitError{code: 128 + int(ws.Signal()), err: err}
		}
		if exitErr.ExitCode() > 0 {
			return passthroughExitError{code: exitErr.ExitCode(), err: err}
		}
	}
	if res.ExitCode > 0 {
		return passthroughExitError{code: res.ExitCode, err: err}
	}
	return err
}

func formatMSBError(prefix string, res msb.CommandResult, err error) error {
	detail := strings.TrimSpace(res.Stderr)
	if detail == "" {
		detail = strings.TrimSpace(res.Stdout)
	}
	if detail != "" {
		return fmt.Errorf("%s: %w (%s)", prefix, err, tailLines(detail, 10))
	}
	return fmt.Errorf("%s: %w", prefix, err)
}

func formatMSBStderrOnlyError(prefix string, stderr string, err error) error {
	detail := strings.TrimSpace(stderr)
	if detail != "" {
		return fmt.Errorf("%s: %w (%s)", prefix, err, tailLines(detail, 10))
	}
	return fmt.Errorf("%s: %w", prefix, err)
}

func shortSHA256(digest string) string {
	if len(digest) > 12 {
		return digest[:12]
	}
	return digest
}

func tailLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) <= n {
		return strings.Join(lines, "\n")
	}
	return strings.Join(lines[len(lines)-n:], "\n")
}

func defaultStr(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

type appRuntime struct {
	Env                       config.Env
	ExePath                   string
	MSB                       msb.Runner
	MountCtl                  mounttab.Controller
	ServiceCtl                service.Controller
	ServicePollInterval       time.Duration
	ServiceFailThreshold      int
	NotifySystemd             func(state string)
	CurrentUser               func() (string, error)
	Stdin                     io.Reader
	Stdout                    io.Writer
	Stderr                    io.Writer
	Getenv                    func(string) string
	IsTTY                     func() bool
	GetEUID                   func() int
	GetEGID                   func() int
	SupportsXattr             func(path string, isDir bool) bool
	TruncateFile              func(path string, size int64) error
	FindHostTool              func(name string) (string, bool)
	RunHostCmd                func(ctx context.Context, name string, args ...string) ([]byte, error)
	Now                       func() time.Time
	CheckKVM                  func() error
	CheckFUSE                 func() error
	CheckHostFit              func(memorySpec, diskPath, diskSpec string) error
	PID                       int
	StartFilter               func(srcDir, mntDir, pidFile string, dieWithParent bool) (int, error)
	StartHub                  func(mntDir, sockPath, pidFile string, initial []vcsfuse.HubShareConfig, dieWithParent bool) (int, error)
	StartRemoteBridge         func(mntDir, sockPath, pidFile string, dieWithParent bool) (int, error)
	StartProxyBridge          func(mntDir, sockPath, policyPath, netMode string, dieWithParent bool) (int, error)
	StartProxyBridgeWithCreds func(mntDir, sockPath, policyPath, netMode string, dieWithParent bool, creds []proxybridge.CredentialBinding) (int, error)
	WaitServeUI               func(ctx context.Context, port int, sandbox string) bool
	ProbeServeUI              func(ctx context.Context, port int) bool
	serveProbeClient          *http.Client
}

func newApp() (*appRuntime, error) {
	env, err := config.LoadEnv()
	if err != nil {
		return nil, err
	}
	// Fall back to os.Args[0] when /proc/self/exe lookup fails.
	exePath, err := os.Executable()
	if err != nil && len(os.Args) > 0 {
		exePath = os.Args[0]
	}
	// Keep exePath unchanged when symlink resolution fails.
	if resolved, rErr := filepath.EvalSymlinks(exePath); rErr == nil {
		exePath = resolved
	}
	// Leave runner nil when msb is absent so modes without msb still run.
	var runner msb.Runner
	if r, rErr := msb.NewExecRunner(""); rErr == nil {
		runner = r
	}

	app := &appRuntime{
		Env:                  env,
		ExePath:              exePath,
		MSB:                  runner,
		MountCtl:             mounttab.OSController{},
		ServiceCtl:           service.OSController{},
		ServicePollInterval:  15 * time.Second,
		ServiceFailThreshold: 3,
		CurrentUser: func() (string, error) {
			u, uErr := user.Current()
			if uErr != nil {
				return "", uErr
			}
			return u.Username, nil
		},
		Stdin:  os.Stdin,
		Stdout: os.Stdout,
		Stderr: os.Stderr,
		Getenv: os.Getenv,
		IsTTY: func() bool {
			return isFileTerminal(os.Stdin) && isFileTerminal(os.Stdout)
		},
		GetEUID:       os.Geteuid,
		GetEGID:       os.Getegid,
		SupportsXattr: supportsUserXattr,
		TruncateFile:  os.Truncate,
		FindHostTool:  findHostAdminTool,
		RunHostCmd: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, name, args...).CombinedOutput()
		},
		Now:      time.Now,
		CheckKVM: checkKVMAccess,
		PID:      os.Getpid(),
	}
	app.CheckFUSE = func() error {
		return vcsfuse.CheckHostSupport(app.Env.DataDir)
	}
	app.CheckHostFit = hostfit.CheckHostResources
	app.StartFilter = func(srcDir, mntDir, pidFile string, dieWithParent bool) (int, error) {
		return vcsfuse.StartSubprocess(app.ExePath, srcDir, mntDir, pidFile, dieWithParent)
	}
	app.StartHub = func(mntDir, sockPath, pidFile string, initial []vcsfuse.HubShareConfig, dieWithParent bool) (int, error) {
		return vcsfuse.StartHubSubprocessWithOptions(app.ExePath, mntDir, sockPath, pidFile, initial, vcsfuse.HubOptions{
			HomeReal:         app.Env.HomeReal,
			DataDir:          app.Env.DataDir,
			MSBHome:          app.Env.MSBHome,
			AllowOutsideHome: app.Env.AllowOutsideHome,
			MapGuestIDs:      true,
			GuestUID:         config.GuestUID,
			GuestGID:         config.GuestGID,
		}, dieWithParent)
	}
	app.StartRemoteBridge = func(mntDir, sockPath, pidFile string, dieWithParent bool) (int, error) {
		return remotebridge.StartSubprocess(app.ExePath, mntDir, sockPath, pidFile, dieWithParent)
	}
	app.StartProxyBridge = func(mntDir, sockPath, policyPath, netMode string, dieWithParent bool) (int, error) {
		info, err := proxybridge.StartDaemon(app.ExePath, mntDir, sockPath, policyPath, netMode, dieWithParent)
		if err != nil {
			return 0, err
		}
		return info.PID, nil
	}
	app.StartProxyBridgeWithCreds = func(mntDir, sockPath, policyPath, netMode string, dieWithParent bool, creds []proxybridge.CredentialBinding) (int, error) {
		info, err := proxybridge.StartDaemonWithCreds(app.ExePath, mntDir, sockPath, policyPath, netMode, dieWithParent, creds)
		if err != nil {
			return 0, err
		}
		return info.PID, nil
	}
	app.serveProbeClient = newServeProbeClient()
	app.WaitServeUI = app.defaultWaitServeUI
	app.ProbeServeUI = app.defaultProbeServeUI
	app.NotifySystemd = func(state string) {
		if app.Getenv != nil {
			// Ignore systemd notification errors because NOTIFY_SOCKET is optional.
			_ = service.Notify(app.Getenv("NOTIFY_SOCKET"), state)
		}
	}
	return app, nil
}

func isFileTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	return err == nil
}

func (a *appRuntime) cmdNeedsNoStdin() bool {
	if a.Stdin == nil {
		return true
	}
	if f, ok := a.Stdin.(*os.File); ok {
		if isFileTerminal(f) {
			return true
		}
		st, err := f.Stat()
		if err != nil {
			return true
		}
		if (st.Mode() & os.ModeCharDevice) != 0 {
			return true
		}
		if st.Mode().IsRegular() && st.Size() == 0 {
			return true
		}
		return false
	}
	if sized, ok := a.Stdin.(interface{ Len() int }); ok {
		return sized.Len() == 0
	}
	return false
}

func (a *appRuntime) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *appRuntime) euid() int {
	if a.GetEUID != nil {
		return a.GetEUID()
	}
	return config.GuestUID
}

func (a *appRuntime) egid() int {
	if a.GetEGID != nil {
		return a.GetEGID()
	}
	return config.GuestGID
}

func (a *appRuntime) out(text string) {
	// Ignore terminal stdout write errors for help and status text.
	_, _ = io.WriteString(a.Stdout, text)
}

func (a *appRuntime) outf(format string, args ...any) {
	// Ignore terminal stdout write errors for status and prompt messages.
	_, _ = fmt.Fprintf(a.Stdout, format, args...)
}

func (a *appRuntime) outln(args ...any) {
	// Ignore terminal stdout write errors for status and prompt messages.
	_, _ = fmt.Fprintln(a.Stdout, args...)
}

func (a *appRuntime) errf(format string, args ...any) {
	// Ignore terminal stderr write errors for diagnostic messages.
	_, _ = fmt.Fprintf(a.Stderr, format, args...)
}

func (a *appRuntime) outPalette() termcolor.Palette {
	return termcolor.New(termcolor.ShouldColor(a.Stdout, a.Getenv))
}

func (a *appRuntime) errPalette() termcolor.Palette {
	return termcolor.New(termcolor.ShouldColor(a.Stderr, a.Getenv))
}

func (a *appRuntime) logf(format string, args ...any) {
	p := a.outPalette()
	a.outf(p.Cyan("[agbox]")+" "+format+"\n", args...)
}

func (a *appRuntime) warnf(format string, args ...any) {
	p := a.errPalette()
	a.errf(p.BoldYellow("[agbox] WARN:")+" "+format+"\n", args...)
}

func (a *appRuntime) ensureMSB() error {
	if a.MSB != nil {
		return nil
	}
	r, err := msb.NewExecRunner("")
	if err != nil {
		return fmt.Errorf("missing command 'msb' (run 'agbox setup' first): %w", err)
	}
	a.MSB = r
	return nil
}

func (a *appRuntime) isRoot() bool {
	return a.GetEUID != nil && a.GetEUID() == 0
}

func (a *appRuntime) verifyUser(allowRootFlag bool) error {
	warnSrc, err := checkRootExecution(a.euid(), a.Env.AllowRoot, allowRootFlag)
	if err != nil {
		return err
	}
	if warnSrc != "" {
		a.warnf("Root mode is active (%s).", warnSrc)
	}
	return nil
}

func (a *appRuntime) requireSetup(allowRootFlag bool) error {
	if err := a.verifyUser(allowRootFlag); err != nil {
		return err
	}
	if err := a.ensureMSB(); err != nil {
		return err
	}
	kvmCheck := a.CheckKVM
	if kvmCheck == nil {
		kvmCheck = checkKVMAccess
	}
	return kvmCheck()
}

func checkKVMAccess() error {
	f, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("/dev/kvm is not accessible (%w). Run 'agbox setup'", err)
	}
	// Ignore close error after checking /dev/kvm read-write access.
	_ = f.Close()
	return nil
}

func (a *appRuntime) requireBase(ctx context.Context) (config.State, error) {
	st, err := config.LoadFile(a.Env.ConfigFile)
	if err != nil {
		if os.IsNotExist(err) {
			return config.State{}, errors.New("no base configured. Run 'agbox create-base <opencode|antigravity|both>' first")
		}
		return config.State{}, fmt.Errorf("load base config %s: %w", a.Env.ConfigFile, err)
	}
	if st.Snapshot == "" {
		return config.State{}, errors.New("no base configured. Run 'agbox create-base <opencode|antigravity|both>' first")
	}
	exists, err := msb.SnapshotExists(ctx, a.MSB, st.Snapshot)
	if err != nil {
		return config.State{}, fmt.Errorf("check base snapshot %q: %w", st.Snapshot, err)
	}
	if !exists {
		return config.State{}, fmt.Errorf("msb has no base snapshot %q. Run 'agbox create-base --force %s'", st.Snapshot, defaultStr(st.Agent, "both"))
	}
	return st, nil
}

func (a *appRuntime) runGuestRootScript(ctx context.Context, sandbox, label, shell, script string) (msb.CommandResult, error) {
	args := msb.BuildExecArgs(msb.ExecCmdOpts{
		Sandbox: sandbox,
		User:    "root",
		Stream:  true,
		NoStdin: true,
		Command: []string{shell, "-c", script},
	})
	res, err := a.MSB.Run(ctx, msb.CommandRequest{Args: args})
	if err != nil {
		return res, formatMSBError(label, res, err)
	}
	return res, nil
}

// runCoalescedGuestRootSetup runs all guest root setup scripts in one msb exec
// invocation. Each script runs in a subshell under set -eu so early exit 0 in
// one script does not skip later scripts while any failure stops immediately.
func (a *appRuntime) runCoalescedGuestRootSetup(ctx context.Context, sandbox string, scripts []string) error {
	if len(scripts) == 0 {
		return nil
	}
	var b strings.Builder
	b.WriteString("set -eu\n")
	for _, s := range scripts {
		if strings.TrimSpace(s) == "" {
			continue
		}
		b.WriteString("(\n")
		b.WriteString(s)
		if !strings.HasSuffix(s, "\n") {
			b.WriteByte('\n')
		}
		b.WriteString(")\n")
	}
	_, err := a.runGuestRootScript(ctx, sandbox, "configure guest environment in "+sandbox, "bash", b.String())
	return err
}

func stopSandboxArgs(sandbox string) []string {
	return []string{"stop", "-t", "10", sandbox}
}

func forceStopSandboxArgs(sandbox string) []string {
	return []string{"stop", "--force", sandbox}
}

func isMSBSandboxNotFound(res msb.CommandResult) bool {
	combined := strings.ToLower(res.Stderr + "\n" + res.Stdout)
	return strings.Contains(combined, "sandbox not found")
}

func isMSBStopTimeout(res msb.CommandResult) bool {
	combined := strings.ToLower(res.Stderr + "\n" + res.Stdout)
	if !strings.Contains(combined, "timed out") {
		return false
	}
	return strings.Contains(combined, "graceful stop") ||
		strings.Contains(combined, "no kill was requested") ||
		strings.Contains(combined, "shutdown completion")
}

func isMSBAlreadyStopped(res msb.CommandResult) bool {
	combined := strings.ToLower(res.Stderr + "\n" + res.Stdout)
	return strings.Contains(combined, "not running") ||
		strings.Contains(combined, "already stopped")
}

// stopSandboxGracefully requests a graceful stop first and falls back to msb stop --force
// only when msb reports a graceful-stop timeout.
func (a *appRuntime) stopSandboxGracefully(ctx context.Context, sandbox string) (msb.CommandResult, error) {
	stopRes, err := a.MSB.Run(ctx, msb.CommandRequest{Args: stopSandboxArgs(sandbox)})
	if err == nil || !isMSBStopTimeout(stopRes) {
		return stopRes, err
	}
	a.warnf("Graceful stop of %s timed out. Forcing stop.", sandbox)
	forceCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	forceRes, forceErr := a.MSB.Run(forceCtx, msb.CommandRequest{Args: forceStopSandboxArgs(sandbox)})
	if forceErr != nil && isMSBAlreadyStopped(forceRes) {
		return msb.CommandResult{}, nil
	}
	return forceRes, forceErr
}

// destroySandbox stops sandboxes with mounted ext4 profile disks before removal.
// Stopping first lets the guest kernel flush dirty ext4 pages and journals.
func (a *appRuntime) destroySandbox(ctx context.Context, sandbox string, flushProfile bool, allowConcurrentGone bool) (msb.CommandResult, error) {
	detached := context.WithoutCancel(ctx)
	stoppedOK := false
	if flushProfile {
		stopCtx, cancel := context.WithTimeout(detached, 15*time.Second)
		_, stopErr := a.MSB.Run(stopCtx, msb.CommandRequest{Args: stopSandboxArgs(sandbox)})
		cancel()
		stoppedOK = stopErr == nil
	}
	rmCtx, cancel := context.WithTimeout(detached, 15*time.Second)
	defer cancel()
	rmRes, rmErr := a.MSB.Run(rmCtx, msb.CommandRequest{Args: []string{"rm", "-f", sandbox}})
	if rmErr != nil && (stoppedOK || allowConcurrentGone) && isMSBSandboxNotFound(rmRes) {
		return msb.CommandResult{}, nil
	}
	return rmRes, rmErr
}

func (a *appRuntime) startDisposableVM(ctx context.Context, prefix, snapshot, metaAgent string, mode config.RunMode, bootLogFmt string) (context.Context, string, func(), error) {
	a.reapOrphanRuns(ctx)
	a.reapStaleFilterDirs(ctx)

	dispName := fmt.Sprintf("%s-%d", prefix, a.PID)
	dispSandbox := formatRunSandboxName(dispName, a.PID)
	runRootDir := filepath.Join(a.Env.DataDir, "run")
	dispRunDir := filepath.Join(runRootDir, dispName)
	if err := config.EnsurePrivateDir(runRootDir); err != nil {
		return nil, "", nil, err
	}
	if err := config.EnsurePrivateDir(dispRunDir); err != nil {
		return nil, "", nil, err
	}

	dispCtx, cancelDisp := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	sandboxCreated := false
	var cleanupOnce sync.Once
	cleanup := func() {
		cleanupOnce.Do(func() {
			cancelDisp()
			sandboxDestroyed := true
			if sandboxCreated {
				teardownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				rmRes, rmErr := a.MSB.Run(teardownCtx, msb.CommandRequest{Args: []string{"rm", "-f", dispSandbox}})
				cancel()
				if rmErr != nil && !isMSBSandboxNotFound(rmRes) {
					sandboxDestroyed = false
					a.warnf("Could not delete disposable sandbox %s: %v", dispSandbox, formatMSBError("msb rm", rmRes, rmErr))
				}
			}
			if sandboxDestroyed {
				if tdErr := mounttab.TeardownFilterDir(dispRunDir, a.MountCtl); tdErr != nil {
					a.warnf("Could not delete run directory %s: %v", dispRunDir, tdErr)
				}
			}
		})
	}

	meta := config.RunMeta{
		Sandbox:  dispSandbox,
		OwnerPID: a.PID,
		Agent:    metaAgent,
		Mode:     mode,
		MaskMode: config.MaskStrict,
		NoRemote: true,
	}
	if err := config.SaveRunMeta(filepath.Join(dispRunDir, "run.meta"), meta); err != nil {
		cleanup()
		return nil, "", nil, err
	}

	restoreArgs, err := msb.BuildRestoreArgs(msb.RestoreOpts{
		Snapshot: snapshot,
		Name:     dispSandbox,
		User:     config.GuestUser,
		CPUs:     a.Env.CPUs,
		Memory:   a.Env.Memory,
		NetSpecs: []string{"public"},
	})
	if err != nil {
		cleanup()
		return nil, "", nil, err
	}

	a.logf(bootLogFmt, dispSandbox)
	sandboxCreated = true
	if res, err := a.MSB.Run(dispCtx, msb.CommandRequest{Args: restoreArgs}); err != nil {
		cleanup()
		return nil, "", nil, formatMSBError("restore snapshot", res, err)
	}
	if err := a.ensureGuestUser(dispCtx, dispSandbox); err != nil {
		cleanup()
		return nil, "", nil, err
	}
	return dispCtx, dispSandbox, cleanup, nil
}

type runMetaLock struct {
	file *os.File
}

func (l *runMetaLock) unlock() {
	if l == nil || l.file == nil {
		return
	}
	// Ignore unlock error because closing the descriptor releases the flock.
	_ = syscall.Flock(int(l.file.Fd()), syscall.LOCK_UN)
	// Ignore close error because process exit releases the flock descriptor.
	_ = l.file.Close()
	l.file = nil
}

func lockRunMeta(runFilterDir string) (*runMetaLock, error) {
	info, err := os.Lstat(runFilterDir)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, fmt.Errorf("refusing non-directory run path %q", runFilterDir)
	}
	lockPath := filepath.Join(runFilterDir, "meta.lock")
	if lInfo, lErr := os.Lstat(lockPath); lErr == nil {
		if lInfo.Mode()&os.ModeSymlink != 0 || !lInfo.Mode().IsRegular() {
			return nil, fmt.Errorf("refusing non-regular run lock %q", lockPath)
		}
	}
	fd, err := syscall.Open(lockPath, syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("refusing symlinked run lock %q", lockPath)
		}
		return nil, fmt.Errorf("open run lock %s: %w", lockPath, err)
	}
	f := os.NewFile(uintptr(fd), lockPath)
	st, err := f.Stat()
	if err != nil {
		// Ignore close error because stat already failed on this descriptor.
		_ = f.Close()
		return nil, fmt.Errorf("stat run lock %s: %w", lockPath, err)
	}
	if !st.Mode().IsRegular() {
		// Ignore close error while rejecting a non-regular lock file.
		_ = f.Close()
		return nil, fmt.Errorf("refusing non-regular run lock %q", lockPath)
	}
	sysStat, ok := st.Sys().(*syscall.Stat_t)
	if !ok || int(sysStat.Uid) != os.Geteuid() {
		// Ignore close error while rejecting an unexpected lock owner.
		_ = f.Close()
		return nil, fmt.Errorf("refusing run lock %q owned by another user", lockPath)
	}
	if err := syscall.Flock(fd, syscall.LOCK_EX); err != nil {
		// Ignore close error because acquiring the flock already failed.
		_ = f.Close()
		return nil, fmt.Errorf("lock run metadata %s: %w", lockPath, err)
	}
	return &runMetaLock{file: f}, nil
}

func (a *appRuntime) dispatch(ctx context.Context, args []string) int {
	globalOpts, gErr := parseGlobalArgs(args)
	if gErr != nil {
		if errors.Is(gErr, errHelp) {
			a.out(usageText())
			return 0
		}
		a.errf("[agbox] ERROR: %v\n", gErr)
		return 1
	}
	return a.dispatchParsed(ctx, globalOpts)
}

func (a *appRuntime) dispatchParsed(ctx context.Context, globalOpts globalOpts) int {
	mode := globalOpts.Mode
	rest := globalOpts.Rest
	if globalOpts.AllowRoot {
		rest = append([]string{"--allow-root"}, rest...)
	}

	var err error
	switch mode {
	case "version":
		allowRoot, vErr := parseVersionArgs(rest)
		if vErr != nil {
			if errors.Is(vErr, errHelp) {
				a.out(usageText())
				return 0
			}
			err = vErr
		} else if uErr := a.verifyUser(allowRoot); uErr != nil {
			err = uErr
		} else {
			a.outf("agbox %s\n", currentVersion())
			return 0
		}
	case "completion":
		err = a.completion(rest)
		if errors.Is(err, errHelp) {
			a.out(completionUsageText())
			return 0
		}
	case complete.SubcommandName:
		return a.runHiddenComplete(globalOpts.Rest)
	case "setup":
		err = a.setup(ctx, rest)
	case "create-base":
		err = a.createBase(ctx, rest)
	case "edit-base":
		err = a.editBase(ctx, rest)
	case "update":
		err = a.update(ctx, rest)
		if errors.Is(err, errHelp) {
			a.out(updateUsageText())
			return 0
		}
	case "auth":
		err = a.auth(ctx, rest)
		if errors.Is(err, errHelp) {
			a.out(authUsageText())
			return 0
		}
	case "skills":
		err = a.skills(ctx, rest)
		if errors.Is(err, errHelp) {
			a.out(skillsUsageText())
			return 0
		}
	case "rules":
		err = a.rules(ctx, rest)
		if errors.Is(err, errHelp) {
			a.out(rulesUsageText())
			return 0
		}
	case "profile":
		err = a.profile(ctx, rest)
		if errors.Is(err, errHelp) {
			a.out(profileUsageText())
			return 0
		}
	case "share":
		err = a.share(ctx, rest)
		if errors.Is(err, errHelp) {
			a.out(shareUsageText())
			return 0
		}
	case "service":
		err = a.serviceMode(ctx, rest)
		if errors.Is(err, errHelp) {
			a.out(serviceUsageText())
			return 0
		}
	case service.SubcommandName:
		err = a.serviceRun(ctx, rest)
	case "remote":
		err = a.remoteMode(ctx, rest)
		if errors.Is(err, errHelp) {
			a.out(remoteUsageText())
			return 0
		}
	case "review":
		err = a.reviewMode(ctx, rest)
		if errors.Is(err, errHelp) {
			a.out(reviewUsageText())
			return 0
		}
	case "proxy":
		err = a.proxyMode(rest)
		if errors.Is(err, errHelp) {
			a.out(proxyUsageText())
			return 0
		}
	case "run":
		err = a.run(ctx, rest)
		if errors.Is(err, errHelp) {
			a.out(runUsageText())
			return 0
		}
	case "suspend":
		err = a.suspend(ctx, rest)
	case "resume":
		err = a.resume(ctx, rest)
	case "stop":
		err = a.stop(ctx, rest)
	case "remove":
		err = a.remove(ctx, rest)
	case "prune":
		err = a.prune(ctx, rest)
		if errors.Is(err, errHelp) {
			a.out(pruneUsageText())
			return 0
		}
	case "status":
		err = a.status(ctx, rest)
	case "scan":
		err = a.scanMode(rest)
		if errors.Is(err, errHelp) {
			a.out(scanUsageText())
			return 0
		}
	case "selftest":
		err = a.selfTestMode(rest)
		if errors.Is(err, errHelp) {
			a.out(selfTestUsageText())
			return 0
		}
	case "tripwire":
		err = a.tripwireMode(rest)
		if errors.Is(err, errHelp) {
			a.out(tripwireUsageText())
			return 0
		}
	case "dashboard":
		err = a.dashboardMode(ctx, rest)
		if errors.Is(err, errHelp) {
			a.out(dashboardUsageText())
			return 0
		}
	default:
		a.errf("[agbox] ERROR: unknown mode %q (try: setup version completion create-base edit-base update auth skills rules profile share service remote review proxy run suspend resume stop remove prune status scan selftest tripwire dashboard)\n", mode)
		return 1
	}

	if err != nil {
		if errors.Is(err, errHelp) {
			a.out(usageText())
			return 0
		}
		var passErr passthroughExitError
		if errors.As(err, &passErr) {
			return passErr.code
		}
		a.errf("%s %v\n", a.errPalette().BoldRed("[agbox] ERROR:"), err)
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
				return 128 + int(ws.Signal())
			}
			if exitErr.ExitCode() > 0 {
				return exitErr.ExitCode()
			}
		}
		return 1
	}
	return 0
}

// Main initializes a production appRuntime and dispatches args.
func Main(args []string) int {
	if len(args) > 0 && args[0] == complete.SubcommandName {
		// Ignore env load errors because shell completion falls back to empty defaults.
		env, _ := config.LoadEnv()
		app := &appRuntime{
			Env:    env,
			Stdout: os.Stdout,
			Stderr: os.Stderr,
		}
		return app.runHiddenComplete(args[1:])
	}
	globalOpts, err := parseGlobalArgs(args)
	if err != nil {
		if errors.Is(err, errHelp) {
			// Ignore terminal stdout write errors for help text.
			_, _ = io.WriteString(os.Stdout, usageText())
			return 0
		}
		// Ignore terminal stderr write errors for diagnostic messages.
		_, _ = fmt.Fprintf(os.Stderr, "[agbox] ERROR: %v\n", err)
		return 1
	}
	app, err := newApp()
	if err != nil {
		// Ignore terminal stderr write errors for diagnostic messages.
		_, _ = fmt.Fprintf(os.Stderr, "[agbox] ERROR: %v\n", err)
		return 1
	}
	sigs := []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP}
	if globalOpts.Mode == "remote" || globalOpts.Mode == "review" {
		sigs = []os.Signal{syscall.SIGTERM, syscall.SIGHUP}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), sigs...)
	defer cancel()
	return app.dispatchParsed(ctx, globalOpts)
}
