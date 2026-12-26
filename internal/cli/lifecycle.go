package cli

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"agbox/internal/config"
	"agbox/internal/mounttab"
	"agbox/internal/msb"
	"agbox/internal/pathsec"
	"agbox/internal/persist"
	"agbox/internal/remotebridge"
	"agbox/internal/vcsfuse"
)

func (a *appRuntime) reapOrphanRuns(ctx context.Context) {
	if a.MSB == nil {
		return
	}
	lsRes, err := a.MSB.Run(ctx, msb.CommandRequest{Args: []string{"ls"}})
	if err != nil {
		return
	}
	a.reapOrphanRunsWithList(ctx, msb.ParseSandboxList(lsRes.Stdout))
}

func (a *appRuntime) reapOrphanRunsWithList(ctx context.Context, sandboxes []msb.SandboxInfo) []msb.SandboxInfo {
	if a.MSB == nil {
		return sandboxes
	}
	remaining := make([]msb.SandboxInfo, 0, len(sandboxes))
	for _, sb := range sandboxes {
		if !isRunSandboxName(sb.Name) {
			remaining = append(remaining, sb)
			continue
		}
		dirID, dErr := runDirIDFromSandbox(sb.Name)
		if dErr != nil {
			remaining = append(remaining, sb)
			continue
		}
		runDir := filepath.Join(a.Env.DataDir, "run", dirID)
		if hasMarker(filepath.Join(runDir, "detached")) ||
			hasMarker(filepath.Join(runDir, "suspending")) ||
			hasMarker(filepath.Join(runDir, "suspended")) ||
			hasMarker(filepath.Join(runDir, "deleting")) {
			remaining = append(remaining, sb)
			continue
		}
		meta, mErr := config.LoadRunMeta(filepath.Join(runDir, "run.meta"))
		ownerPID := meta.OwnerPID
		if (mErr != nil || ownerPID <= 0) && isDigits(dirID) {
			// Ignore parse errors because isDigits verified numeric characters and zero skips reaping.
			ownerPID, _ = strconv.Atoi(dirID)
		}
		if ownerPID <= 0 || ownerPID == a.PID || isPIDAlive(ownerPID) {
			remaining = append(remaining, sb)
			continue
		}
		flushProfile := mErr == nil && meta.Profile != "" && sb.Running
		if rmRes, rmErr := a.destroySandbox(ctx, sb.Name, flushProfile, true); rmErr != nil {
			a.warnf("Could not reap orphan sandbox %s: %v", sb.Name, formatMSBError("msb rm", rmRes, rmErr))
			remaining = append(remaining, sb)
			continue
		}
		if _, sErr := os.Lstat(runDir); sErr == nil {
			if tdErr := mounttab.TeardownFilterDir(runDir, a.MountCtl); tdErr != nil {
				a.warnf("Could not delete orphan run directory %s: %v", runDir, tdErr)
			}
		}
	}
	return remaining
}

func (a *appRuntime) reapStaleFilterDirs(ctx context.Context) {
	if a.MSB == nil {
		return
	}
	lsRes, lErr := a.MSB.Run(ctx, msb.CommandRequest{Args: []string{"ls"}})
	if lErr != nil {
		return
	}
	a.reapStaleFilterDirsWithList(msb.ParseSandboxList(lsRes.Stdout))
}

func (a *appRuntime) reapStaleFilterDirsWithList(sandboxes []msb.SandboxInfo) {
	runRoot := filepath.Join(a.Env.DataDir, "run")
	entries, err := os.ReadDir(runRoot)
	if err != nil {
		return
	}
	activeSandboxes := make(map[string]bool, len(sandboxes))
	for _, sb := range sandboxes {
		activeSandboxes[sb.Name] = true
	}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		dirID := entry.Name()
		dirPath := filepath.Join(runRoot, dirID)
		if hasMarker(filepath.Join(dirPath, "detached")) ||
			hasMarker(filepath.Join(dirPath, "suspending")) ||
			hasMarker(filepath.Join(dirPath, "suspended")) ||
			hasMarker(filepath.Join(dirPath, "deleting")) {
			continue
		}
		meta, mErr := config.LoadRunMeta(filepath.Join(dirPath, "run.meta"))
		sbx := meta.Sandbox
		if sbx == "" {
			// Ignore invalid directory names because activeSandboxes skips empty sandbox names.
			sbx, _ = sandboxFromRunDirID(dirID)
		}
		if sbx != "" && activeSandboxes[sbx] {
			continue
		}
		ownerPID := meta.OwnerPID
		if (mErr != nil || ownerPID <= 0) && isDigits(dirID) {
			// Ignore parse errors because isDigits verified numeric characters and zero skips liveness checks.
			ownerPID, _ = strconv.Atoi(dirID)
		}
		if ownerPID > 0 && (ownerPID == a.PID || isPIDAlive(ownerPID)) {
			continue
		}
		if tdErr := mounttab.TeardownFilterDir(dirPath, a.MountCtl); tdErr != nil {
			a.warnf("Could not delete stale run directory %s: %v", dirPath, tdErr)
		}
	}
}

func hasMarker(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular()
}

func syncDir(dir string) error {
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), dir)
	syncErr := f.Sync()
	closeErr := f.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func writeMarkerAtomic(path, content string) error {
	dir := filepath.Dir(path)
	if err := config.EnsurePrivateDir(dir); err != nil {
		return err
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("refusing non-regular marker %q", path)
		}
	}
	tmp, err := os.CreateTemp(dir, ".marker-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			// Ignore temporary file removal errors during rollback cleanup.
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		// Ignore close error because chmod already failed on the temporary file.
		_ = tmp.Close()
		return err
	}
	if _, err := io.WriteString(tmp, content); err != nil {
		// Ignore close error because writing the temporary file already failed.
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		// Ignore close error because syncing the temporary file already failed.
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return syncDir(dir)
}

func isPIDAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func (a *appRuntime) suspend(ctx context.Context, args []string) error {
	opts, err := parseSuspendArgs(args)
	if err != nil {
		return err
	}
	if err := a.requireSetup(opts.AllowRoot); err != nil {
		return err
	}
	if err := config.EnsurePrivateDir(a.Env.DataDir); err != nil {
		return fmt.Errorf("prepare data dir: %w", err)
	}

	dirID, err := runDirIDFromSandbox(opts.Sandbox)
	if err != nil {
		return err
	}
	runFilterDir := filepath.Join(a.Env.DataDir, "run", dirID)

	lsRes, err := a.MSB.Run(ctx, msb.CommandRequest{Args: []string{"ls"}})
	if err != nil {
		return formatMSBError("list sandboxes", lsRes, err)
	}
	sb, exists := msb.FindSandbox(msb.ParseSandboxList(lsRes.Stdout), opts.Sandbox)
	if !exists {
		return fmt.Errorf("sandbox %q does not exist", opts.Sandbox)
	}

	suspendedPath := filepath.Join(runFilterDir, "suspended")
	if !sb.Running {
		if hasMarker(suspendedPath) {
			a.logf("Sandbox %s is already suspended. Run 'agbox resume %s' to restart it.", opts.Sandbox, opts.Sandbox)
			return nil
		}
		return fmt.Errorf("sandbox %q is already stopped and has no suspended state", opts.Sandbox)
	}

	if err := config.EnsurePrivateDir(runFilterDir); err != nil {
		return err
	}
	metaLock, err := lockRunMeta(runFilterDir)
	if err != nil {
		return err
	}
	defer metaLock.unlock()

	meta, err := config.LoadRunMeta(filepath.Join(runFilterDir, "run.meta"))
	if err != nil {
		return fmt.Errorf("load run metadata for %q: %w", opts.Sandbox, err)
	}
	if meta.Sandbox != opts.Sandbox {
		return fmt.Errorf("metadata sandbox mismatch in %s: got %q, want %q", runFilterDir, meta.Sandbox, opts.Sandbox)
	}

	suspendingPath := filepath.Join(runFilterDir, "suspending")
	if err := writeMarkerAtomic(suspendingPath, opts.Sandbox+"\n"); err != nil {
		return fmt.Errorf("mark suspending sandbox %q: %w", opts.Sandbox, err)
	}

	a.logf("Suspending %s...", opts.Sandbox)
	stopRes, err := a.stopSandboxGracefully(ctx, opts.Sandbox)
	if err != nil {
		if rErr := os.Remove(suspendingPath); rErr != nil && !os.IsNotExist(rErr) {
			a.warnf("Could not delete suspending marker for %s: %v", opts.Sandbox, rErr)
		}
		return formatMSBError("stop sandbox "+opts.Sandbox, stopRes, err)
	}

	meta.Continue = false
	meta.ContinueSession = ""
	saveErr := config.SaveRunMeta(suspendedPath, meta)
	if saveErr == nil {
		if rErr := os.Remove(suspendingPath); rErr != nil && !os.IsNotExist(rErr) {
			a.warnf("Could not delete suspending marker for %s: %v", opts.Sandbox, rErr)
		}
		if rErr := os.Remove(filepath.Join(runFilterDir, "detached")); rErr != nil && !os.IsNotExist(rErr) {
			a.warnf("Could not delete detached marker for %s: %v", opts.Sandbox, rErr)
		}
	}
	unmountErr := mounttab.UnmountFilterDir(runFilterDir, a.MountCtl)
	if saveErr != nil {
		if rErr := os.Remove(suspendingPath); rErr != nil && !os.IsNotExist(rErr) {
			a.warnf("Could not delete suspending marker for %s: %v", opts.Sandbox, rErr)
		}
		if unmountErr != nil {
			a.warnf("Could not unmount shares in %s: %v", runFilterDir, unmountErr)
		}
		return fmt.Errorf("save suspended metadata: %w", saveErr)
	}
	if unmountErr != nil {
		return unmountErr
	}

	a.logf("Suspended %s (root disk preserved, FUSE shares unmounted). Resume with 'agbox resume %s'.", opts.Sandbox, opts.Sandbox)
	return nil
}

func (a *appRuntime) resume(ctx context.Context, args []string) error {
	opts, err := parseResumeArgs(args)
	if err != nil {
		return err
	}
	if err := a.requireSetup(opts.AllowRoot); err != nil {
		return err
	}
	return a.resumeSandbox(ctx, opts)
}

func (a *appRuntime) resumeSandbox(ctx context.Context, opts resumeOpts) error {
	_, err := a.resumeSandboxTracked(ctx, opts)
	return err
}

func (a *appRuntime) resumeSandboxTracked(ctx context.Context, opts resumeOpts) (resumed bool, retErr error) {
	if err := config.EnsurePrivateDir(a.Env.DataDir); err != nil {
		return false, fmt.Errorf("prepare data dir: %w", err)
	}

	dirID, err := runDirIDFromSandbox(opts.Sandbox)
	if err != nil {
		return false, err
	}
	runFilterDir := filepath.Join(a.Env.DataDir, "run", dirID)
	if info, sErr := os.Lstat(runFilterDir); sErr == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return false, fmt.Errorf("refusing non-directory run path %q", runFilterDir)
		}
	}

	lsRes, err := a.MSB.Run(ctx, msb.CommandRequest{Args: []string{"ls"}})
	if err != nil {
		return false, formatMSBError("list sandboxes", lsRes, err)
	}
	sandboxes := msb.ParseSandboxList(lsRes.Stdout)
	sb, exists := msb.FindSandbox(sandboxes, opts.Sandbox)
	if !exists {
		return false, fmt.Errorf("sandbox %q does not exist", opts.Sandbox)
	}
	if sb.Running {
		return false, fmt.Errorf("sandbox %q is already running", opts.Sandbox)
	}

	suspendedPath := filepath.Join(runFilterDir, "suspended")
	meta, err := config.LoadRunMeta(suspendedPath)
	if err != nil {
		if os.IsNotExist(err) {
			return false, fmt.Errorf("sandbox %q has no suspended state to resume", opts.Sandbox)
		}
		return false, fmt.Errorf("load suspended metadata: %w", err)
	}
	if meta.Sandbox != opts.Sandbox {
		return false, fmt.Errorf("suspended metadata sandbox mismatch: got %q, want %q", meta.Sandbox, opts.Sandbox)
	}
	if meta.Profile != "" {
		if _, pErr := persist.ValidateProfileName(meta.Profile); pErr != nil {
			return false, pErr
		}
	}
	if meta.ContinueSession != "" {
		if _, sErr := persist.ValidateSessionID(meta.ContinueSession); sErr != nil {
			return false, sErr
		}
	}
	if opts.Continue || opts.ContinueSession != "" {
		if meta.Mode == config.RunModeServe || meta.Mode == config.RunModeCmd {
			return false, errors.New("cannot combine --continue or --session with --serve or --cmd")
		}
		if (meta.RemoteControl || meta.Mode == config.RunModeRemoteControl) && (opts.Detach || a.IsTTY == nil || !a.IsTTY()) {
			return false, errors.New("cannot combine --continue or --session with detached --remote-control")
		}
	}

	if meta.RemoteControl && (meta.Mode == "" || meta.Mode == config.RunModeTUI) && (opts.Detach || a.IsTTY == nil || !a.IsTTY()) {
		meta.Mode = config.RunModeRemoteControl
	}
	if meta.Mode == config.RunModeTUI && (a.IsTTY == nil || !a.IsTTY()) {
		return false, errors.New("not a TTY. Pass -d to resume a detached session, or run from an interactive terminal")
	}

	seenIdx := make(map[int]bool, len(meta.Shares))
	seenGuest := make(map[string]bool, len(meta.Shares))
	checkTargets := make([]pathsec.ShareTarget, 0, len(meta.Shares))
	for _, sh := range meta.Shares {
		if sh.Index < 0 || seenIdx[sh.Index] {
			return false, fmt.Errorf("invalid or duplicate share index %d in suspended metadata", sh.Index)
		}
		seenIdx[sh.Index] = true
		if seenGuest[sh.GuestName] {
			return false, fmt.Errorf("duplicate guest share name %q in suspended metadata", sh.GuestName)
		}
		seenGuest[sh.GuestName] = true
		if meta.WorkspaceHub {
			if _, aErr := pathsec.ValidateGuestAlias(sh.GuestName); aErr != nil {
				return false, aErr
			}
		} else if !isSafeGuestShareName(sh.GuestName) {
			return false, fmt.Errorf("invalid guest share name %q in suspended metadata", sh.GuestName)
		}
		if !sh.IsDir && sh.Masked {
			return false, fmt.Errorf("tampered share metadata: regular file %q cannot be VCS-masked", sh.GuestName)
		}
		if meta.MaskMode == config.MaskStrict && sh.IsDir && !sh.Masked && sh.VCSPolicy != config.VCSAllow && sh.VCSPolicy != config.VCSAllowHooks {
			return false, fmt.Errorf("tampered share metadata: directory share %q disables VCS masking in strict mode", sh.GuestName)
		}
		if !meta.WorkspaceHub && meta.MaskMode == config.MaskStrict && sh.IsDir && !sh.Masked {
			return false, fmt.Errorf("tampered share metadata: directory share %q is unmasked in strict mode", sh.GuestName)
		}
		effRO := sh.EffectiveReadOnly(meta.ReadOnly)
		effVCS := sh.EffectiveVCSPolicy()
		if effRO && effVCS == config.VCSAllowHooks {
			return false, fmt.Errorf("conflicting share metadata for %q: read-only share cannot enable vcs-hooks", sh.GuestName)
		}
		target, vErr := pathsec.ValidateShare(sh.HostPath, a.sharePolicy(effRO))
		if vErr != nil {
			return false, vErr
		}
		if target.IsDir != sh.IsDir {
			return false, fmt.Errorf("share type changed on host for %s", sh.HostPath)
		}
		checkTargets = append(checkTargets, target)
	}
	if err := pathsec.CheckDisjointHostPaths(checkTargets); err != nil {
		return false, err
	}

	effNoSkills := meta.NoSkills || opts.NoSkills
	effNoRules := meta.NoRules || opts.NoRules
	effNoAgentCache := meta.NoAgentCache || opts.NoAgentCache
	hasSkills, hasRules, hasAgents, _, _, _, err := a.inspectGuestReadOnlyMounts(effNoSkills, effNoRules, effNoAgentCache)
	if err != nil {
		return false, err
	}
	if hasSkills && !meta.SkillsMounted && !effNoSkills {
		a.logf("Note: agbox created %s before global skills existed. Run 'agbox stop %s' and start it again to mount them.", opts.Sandbox, opts.Sandbox)
	}
	if hasRules && !meta.RulesMounted && !effNoRules {
		a.logf("Note: agbox created %s before global rules existed. Run 'agbox stop %s' and start it again to mount them.", opts.Sandbox, opts.Sandbox)
	}
	if hasAgents && !meta.AgentsMounted && !effNoAgentCache {
		a.logf("Note: agbox created %s before cached agent binaries existed. Run 'agbox stop %s' and start it again to mount them.", opts.Sandbox, opts.Sandbox)
	}

	var profLock *persist.ProfileLock
	defer func() {
		if profLock != nil {
			// Ignore unlock error because process exit releases the profile flock.
			_ = profLock.Unlock()
		}
	}()
	if meta.Profile != "" {
		var lErr error
		profLock, lErr = persist.LockProfile(a.Env.DataDir, meta.Profile)
		if lErr != nil {
			return false, lErr
		}
		lsRes, err = a.MSB.Run(ctx, msb.CommandRequest{Args: []string{"ls"}})
		if err != nil {
			return false, formatMSBError("list sandboxes", lsRes, err)
		}
		sandboxes = msb.ParseSandboxList(lsRes.Stdout)
		sb, exists = msb.FindSandbox(sandboxes, opts.Sandbox)
		if !exists {
			return false, fmt.Errorf("sandbox %q does not exist", opts.Sandbox)
		}
		if sb.Running {
			return false, fmt.Errorf("sandbox %q is already running", opts.Sandbox)
		}
		if err := a.checkProfileNotActive(meta.Profile, opts.Sandbox, sandboxes); err != nil {
			return false, err
		}
		volName := persist.FormatProfileVolumeName(meta.Profile)
		volExists, vErr := msb.VolumeExists(ctx, a.MSB, volName)
		if vErr != nil {
			return false, vErr
		}
		if !volExists {
			return false, fmt.Errorf("profile volume %q for %s no longer exists", volName, opts.Sandbox)
		}
	}

	if err := config.EnsurePrivateDir(runFilterDir); err != nil {
		return false, err
	}

	willDetach := !opts.Supervised && ((meta.Mode == config.RunModeServe && (opts.Detach || a.IsTTY == nil || !a.IsTTY())) ||
		meta.Mode == config.RunModeRemoteControl)

	runCtx, cancelRun := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	keepAlive := false
	suspendAfter := false
	mountsActive := false
	sandboxStarted := false
	var cleanupOnce sync.Once
	cleanup := func() {
		cleanupOnce.Do(func() {
			if keepAlive ||
				hasMarker(filepath.Join(runFilterDir, "deleting")) ||
				hasMarker(filepath.Join(runFilterDir, "suspending")) ||
				(resumed && hasMarker(suspendedPath)) {
				cancelRun()
				return
			}
			if suspendAfter {
				cancelRun()
				a.suspendSandboxOnExit(opts.Sandbox, runFilterDir, meta)
				return
			}
			cancelRun()
			sandboxStopped := true
			if sandboxStarted {
				stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
				stopRes, stopErr := a.stopSandboxGracefully(stopCtx, opts.Sandbox)
				cancel()
				if stopErr != nil {
					sandboxStopped = false
					a.warnf("Could not stop sandbox %s after failed resume: %v", opts.Sandbox, formatMSBError("msb stop", stopRes, stopErr))
				}
			}
			if mountsActive && sandboxStopped {
				if uErr := mounttab.UnmountFilterDir(runFilterDir, a.MountCtl); uErr != nil {
					a.warnf("Could not unmount shares in %s: %v", runFilterDir, uErr)
				}
			}
		})
	}
	defer cleanup()

	if meta.WorkspaceHub {
		if !dataDirSupportsFilter(a.Env.DataDir) {
			return false, fmt.Errorf("DATA_DIR (%s) contains unsupported characters for FUSE mounts", a.Env.DataDir)
		}
		if a.StartHub == nil {
			return false, errors.New("FUSE Workspace Hub starter is not configured")
		}
		wsDir := filepath.Join(runFilterDir, "ws")
		wsSock := filepath.Join(runFilterDir, "ws.sock")
		wsPIDFile := filepath.Join(runFilterDir, "ws.pid")
		if err := config.EnsurePrivateDir(wsDir); err != nil {
			return false, err
		}
		initialHub := make([]vcsfuse.HubShareConfig, len(meta.Shares))
		for idx, sh := range meta.Shares {
			initialHub[idx] = vcsfuse.HubShareConfig{
				GuestName:     sh.GuestName,
				HostPath:      sh.HostPath,
				ReadOnly:      sh.EffectiveReadOnly(meta.ReadOnly),
				VCSPolicy:     sh.EffectiveVCSPolicy(),
				ExposeSecrets: sh.ExposeSecrets,
			}
		}
		mountsActive = true
		if _, fErr := a.StartHub(wsDir, wsSock, wsPIDFile, initialHub, !willDetach); fErr != nil {
			return false, fmt.Errorf("remount FUSE Workspace Hub for %s: %w", opts.Sandbox, fErr)
		}
	} else {
		for _, sh := range meta.Shares {
			if !sh.Masked {
				continue
			}
			if !dataDirSupportsFilter(a.Env.DataDir) {
				return false, fmt.Errorf("DATA_DIR (%s) contains unsupported characters for FUSE mounts", a.Env.DataDir)
			}
			if a.StartFilter == nil {
				return false, errors.New("FUSE filter starter is not configured")
			}
			mntDir := filepath.Join(runFilterDir, fmt.Sprintf("m%d", sh.Index))
			pidFile := filepath.Join(runFilterDir, fmt.Sprintf("m%d.pid", sh.Index))
			if err := config.EnsurePrivateDir(mntDir); err != nil {
				return false, err
			}
			mountsActive = true
			if _, fErr := a.StartFilter(sh.HostPath, mntDir, pidFile, !willDetach); fErr != nil {
				return false, fmt.Errorf("remount FUSE filter for %s: %w", sh.HostPath, fErr)
			}
		}
	}

	if meta.RemoteBridge {
		if !dataDirSupportsRemoteBridge(a.Env.DataDir) {
			return false, fmt.Errorf("DATA_DIR (%s) contains unsupported characters for the remote FUSE bridge", a.Env.DataDir)
		}
		if a.StartRemoteBridge == nil {
			return false, errors.New("remote FUSE bridge starter is not configured")
		}
		remoteDir := filepath.Join(runFilterDir, "remote")
		remoteSock := filepath.Join(runFilterDir, "remote.sock")
		remotePIDFile := filepath.Join(runFilterDir, "remote.pid")
		if err := config.EnsurePrivateDir(remoteDir); err != nil {
			return false, err
		}
		mountsActive = true
		if _, fErr := a.StartRemoteBridge(remoteDir, remoteSock, remotePIDFile, !willDetach); fErr != nil {
			return false, fmt.Errorf("remount remote FUSE bridge for %s: %w", opts.Sandbox, fErr)
		}
	}

	if meta.ProxyBridge {
		if !dataDirSupportsRemoteBridge(a.Env.DataDir) {
			return false, fmt.Errorf("DATA_DIR (%s) contains unsupported characters for the proxy FUSE bridge", a.Env.DataDir)
		}
		if a.StartProxyBridge == nil {
			return false, errors.New("proxy FUSE bridge starter is not configured")
		}
		proxyDir := filepath.Join(runFilterDir, "proxy")
		proxySock := filepath.Join(runFilterDir, "proxy.sock")
		if err := config.EnsurePrivateDir(proxyDir); err != nil {
			return false, err
		}
		mountsActive = true
		if _, fErr := a.StartProxyBridge(proxyDir, proxySock, meta.ProxyPolicy, "resumed", !willDetach); fErr != nil {
			return false, fmt.Errorf("remount proxy FUSE bridge for %s: %w", opts.Sandbox, fErr)
		}
	}

	a.logf("Resuming %s (%d share(s))...", opts.Sandbox, len(meta.Shares))
	startRes, err := a.MSB.Run(runCtx, msb.CommandRequest{Args: []string{"start", opts.Sandbox}})
	if err != nil {
		return false, formatMSBError("start sandbox "+opts.Sandbox, startRes, err)
	}
	sandboxStarted = true

	meta.OwnerPID = a.PID
	meta.Continue = opts.Continue
	meta.ContinueSession = opts.ContinueSession
	if err := config.SaveRunMeta(filepath.Join(runFilterDir, "run.meta"), meta); err != nil {
		return false, fmt.Errorf("write run metadata: %w", err)
	}
	if err := os.Remove(suspendedPath); err != nil && !os.IsNotExist(err) {
		return false, fmt.Errorf("clear suspended marker: %w", err)
	}
	resumed = true
	suspendAfter = true

	if err := a.ensureGuestUser(runCtx, opts.Sandbox); err != nil {
		return true, err
	}
	var rootScripts []string
	if meta.AgentsMounted && !effNoAgentCache && hasAgents {
		rootScripts = append(rootScripts, persist.BuildGuestAgentsMountScript())
	}
	if meta.SkillsMounted && !effNoSkills && hasSkills {
		rootScripts = append(rootScripts, persist.BuildGuestSkillsMountScript())
	}
	if meta.RemoteBridge {
		rootScripts = append(rootScripts, remotebridge.BuildGuestSetupScript())
	}
	if meta.ProxyBridge {
		rootScripts = append(rootScripts, msb.BuildGuestProxySetupScript(meta.ProxyOptIn))
	}
	hasRulesMount := meta.RulesMounted && !effNoRules && hasRules
	includeRemoteInstr := meta.RemoteBridge && !effNoRules
	includeProxyInstr := meta.ProxyBridge && !effNoRules
	if hasRulesMount || includeRemoteInstr || includeProxyInstr {
		rootScripts = append(rootScripts, persist.BuildGuestRulesMountScriptWithOptions(hasRulesMount, includeRemoteInstr, includeProxyInstr))
	}
	if meta.Profile != "" {
		rootScripts = append(rootScripts, persist.BuildGuestProfileMountScript())
	}
	if err := a.runCoalescedGuestRootSetup(runCtx, opts.Sandbox, rootScripts); err != nil {
		return true, err
	}
	if meta.ProxyBridge {
		a.logf("Proxy active. Attach reviewer in another terminal: agbox review --sandbox %s", opts.Sandbox)
	} else {
		if cErr := a.cleanupGuestProxy(runCtx, opts.Sandbox); cErr != nil {
			a.warnf("Could not remove stale guest proxy settings in %s: %v", opts.Sandbox, cErr)
		}
	}
	if !meta.NoAuth && !opts.NoAuth {
		if err := a.pushAuth(runCtx, opts.Sandbox, meta.Agent); err != nil {
			return true, err
		}
	}
	if err := a.pushKeys(runCtx, opts.Sandbox); err != nil {
		return true, err
	}

	detachedMarker := filepath.Join(runFilterDir, "detached")
	_, execErr := a.execSession(runCtx, opts.Sandbox, meta, willDetach, false, opts.Supervised)
	if hasMarker(filepath.Join(runFilterDir, "suspending")) ||
		hasMarker(suspendedPath) ||
		hasMarker(filepath.Join(runFilterDir, "deleting")) {
		keepAlive = true
		return true, nil
	}
	if execErr != nil {
		if opts.Supervised && runCtx.Err() != nil {
			suspendAfter = true
			return true, nil
		}
		return true, execErr
	}
	if willDetach {
		if err := writeMarkerAtomic(detachedMarker, fmt.Sprintf("%d\n", a.PID)); err != nil {
			return true, fmt.Errorf("mark detached session: %w", err)
		}
		keepAlive = true
		return true, nil
	}
	suspendAfter = true
	return true, nil
}

func (a *appRuntime) stop(ctx context.Context, args []string) error {
	name, allowRoot, err := parseStopOpts(args)
	if err != nil {
		return err
	}
	if err := a.verifyUser(allowRoot); err != nil {
		return err
	}
	if err := a.ensureMSB(); err != nil {
		return err
	}

	dirID, err := runDirIDFromSandbox(name)
	if err != nil {
		return err
	}
	runFilterDir := filepath.Join(a.Env.DataDir, "run", dirID)

	info, lstatErr := os.Lstat(runFilterDir)
	hadRunDir := lstatErr == nil && info.IsDir() && (info.Mode()&os.ModeSymlink) == 0

	hasProfile := false
	isSuspended := false
	deletingPath := filepath.Join(runFilterDir, "deleting")
	if hadRunDir {
		suspPath := filepath.Join(runFilterDir, "suspended")
		isSuspended = hasMarker(suspPath)
		if meta, mErr := config.LoadRunMeta(filepath.Join(runFilterDir, "run.meta")); mErr == nil && meta.Profile != "" {
			hasProfile = true
		} else if meta, mErr := config.LoadRunMeta(suspPath); mErr == nil && meta.Profile != "" {
			hasProfile = true
		}
		if mErr := writeMarkerAtomic(deletingPath, name+"\n"); mErr != nil {
			a.warnf("Could not write deleting marker for %s: %v", name, mErr)
		}
	}

	rmRes, rmErr := a.destroySandbox(ctx, name, hasProfile && !isSuspended, hadRunDir)
	if rmErr != nil {
		if hadRunDir {
			if rErr := os.Remove(deletingPath); rErr != nil && !os.IsNotExist(rErr) {
				a.warnf("Could not delete deleting marker for %s: %v", name, rErr)
			}
		}
		return formatMSBError("stop sandbox "+name, rmRes, rmErr)
	}
	if hadRunDir {
		if tdErr := mounttab.TeardownFilterDir(runFilterDir, a.MountCtl); tdErr != nil {
			return tdErr
		}
	}
	a.logf("Deleted %s.", name)
	return nil
}

func (a *appRuntime) remove(ctx context.Context, args []string) error {
	yes, allowRoot, err := parseRemoveOpts(args)
	if err != nil {
		return err
	}
	if err := a.verifyUser(allowRoot); err != nil {
		return err
	}

	if !yes {
		if a.IsTTY == nil || !a.IsTTY() {
			return errors.New("refusing to delete without --yes in non-interactive mode")
		}
		a.outf("This command deletes all %s* sandboxes, snapshots (%s:*), and profile volumes (%s*).\n",
			sandboxPrefix, config.SnapGroup, persist.ProfileVolumePrefix)
		a.outf("It also deletes managed systemd user services (agbox@.service and agbox@*.service), active FUSE mounts, and %s.\n",
			a.Env.DataDir)
		a.outln("It does not modify the msb binary or other sandboxes. It prunes only unused cached images.")
		a.out("Proceed? [y/N] ")
		sc := bufio.NewScanner(a.Stdin)
		if !sc.Scan() {
			return errors.New("aborted")
		}
		ans := strings.TrimSpace(strings.ToLower(sc.Text()))
		if ans != "y" && ans != "yes" {
			return errors.New("aborted")
		}
	}

	a.cleanupManagedServices(ctx)

	runRoot := filepath.Join(a.Env.DataDir, "run")
	var failedSandboxes []string
	failedRunDirIDs := make(map[string]bool)

	if mErr := a.ensureMSB(); mErr != nil {
		a.warnf("Skipping msb resource deletion because msb is unavailable: %v", mErr)
	} else {
		if lsRes, lErr := a.MSB.Run(ctx, msb.CommandRequest{Args: []string{"ls"}}); lErr != nil {
			a.warnf("Could not list sandboxes during remove: %v", formatMSBError("msb ls", lsRes, lErr))
		} else {
			for _, sb := range msb.ParseSandboxList(lsRes.Stdout) {
				if !isAgboxSandboxName(sb.Name) {
					continue
				}
				if rmRes, rmErr := a.destroySandbox(ctx, sb.Name, sb.Running, true); rmErr != nil {
					a.warnf("Could not delete sandbox %s: %v", sb.Name, formatMSBError("msb rm", rmRes, rmErr))
					failedSandboxes = append(failedSandboxes, sb.Name)
					if dirID, dErr := runDirIDFromSandbox(sb.Name); dErr == nil {
						failedRunDirIDs[dirID] = true
					}
				}
			}
		}

		if volRes, vErr := a.MSB.Run(ctx, msb.CommandRequest{Args: []string{"volume", "ls"}}); vErr != nil {
			a.warnf("Could not list volumes during remove: %v", formatMSBError("msb volume ls", volRes, vErr))
		} else {
			for _, vol := range msb.ParseVolumeList(volRes.Stdout) {
				if !persist.IsProfileVolumeName(vol) {
					continue
				}
				if rmRes, rmErr := a.MSB.Run(ctx, msb.CommandRequest{Args: []string{"volume", "rm", vol}}); rmErr != nil {
					a.warnf("Could not delete profile volume %s: %v", vol, formatMSBError("msb volume rm", rmRes, rmErr))
				}
			}
		}

		if snapRes, sErr := a.MSB.Run(ctx, msb.CommandRequest{Args: []string{"snap", "ls"}}); sErr != nil {
			a.warnf("Could not list snapshots during remove: %v", formatMSBError("msb snap ls", snapRes, sErr))
		} else {
			agboxSnaps, otherGroupSnaps := partitionGroupSnapshots(msb.ParseSnapshotList(snapRes.Stdout))
			remaining := make([]string, 0, len(otherGroupSnaps)+len(agboxSnaps))
			remaining = append(remaining, otherGroupSnaps...)
			remaining = append(remaining, agboxSnaps...)

			// msb rejects deleting the group head while another member exists in the group.
			// Switch the head once to a surviving member or the oldest target, then retry.
			removedSnaps := false
			snapRMFailed := false
			for _, snap := range agboxSnaps {
				rmRes, rmErr := a.MSB.Run(ctx, msb.CommandRequest{Args: []string{"snap", "rm", "--force", snap}})
				if rmErr != nil && isMSBCurrentHeadError(rmRes) {
					nextHead := pickNextSnapshotHead(snap, otherGroupSnaps, remaining)
					if nextHead != "" {
						headRes, headErr := a.MSB.Run(ctx, msb.CommandRequest{Args: []string{"snap", "head", nextHead}})
						if headErr != nil {
							a.warnf("Could not switch snapshot head to %s before deleting %s: %v", nextHead, snap, formatMSBError("msb snap head", headRes, headErr))
							snapRMFailed = true
							continue
						}
						rmRes, rmErr = a.MSB.Run(ctx, msb.CommandRequest{Args: []string{"snap", "rm", "--force", snap}})
					}
				}
				if rmErr != nil {
					a.warnf("Could not delete snapshot %s: %v", snap, formatMSBError("msb snap rm", rmRes, rmErr))
					snapRMFailed = true
					continue
				}
				removedSnaps = true
				remaining = slices.DeleteFunc(remaining, func(s string) bool { return s == snap })
			}
			// msb snap reindex does not prune missing SQLite rows.
			// Delete the group directory only when every agbox snapshot removal succeeded and no user member remains.
			if a.Env.MSBHome != "" && !snapRMFailed && len(otherGroupSnaps) == 0 {
				snapGroupDir := filepath.Join(a.Env.MSBHome, "snapshots", config.SnapGroup)
				if info, stErr := os.Lstat(snapGroupDir); stErr == nil {
					if info.Mode()&os.ModeSymlink != 0 {
						a.warnf("Skipping symlinked snapshot directory %s.", snapGroupDir)
					} else if rErr := os.RemoveAll(snapGroupDir); rErr != nil {
						a.warnf("Could not delete snapshot directory %s: %v", snapGroupDir, rErr)
					} else {
						removedSnaps = true
					}
				} else if !os.IsNotExist(stErr) {
					a.warnf("Could not stat snapshot directory %s: %v", snapGroupDir, stErr)
				}
			}
			if removedSnaps {
				if riRes, riErr := a.MSB.Run(ctx, msb.CommandRequest{Args: []string{"snap", "reindex"}}); riErr != nil {
					a.warnf("Could not reindex snapshots: %v", formatMSBError("msb snap reindex", riRes, riErr))
				}
			}
		}

		if prRes, prErr := a.MSB.Run(ctx, msb.CommandRequest{Args: []string{"image", "prune", "-y"}}); prErr != nil {
			a.warnf("Could not prune unused cached images: %v", formatMSBError("msb image prune", prRes, prErr))
		}
	}

	if entries, rErr := os.ReadDir(runRoot); rErr == nil {
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			if failedRunDirIDs[entry.Name()] {
				continue
			}
			dirPath := filepath.Join(runRoot, entry.Name())
			if tdErr := mounttab.TeardownFilterDir(dirPath, a.MountCtl); tdErr != nil {
				return tdErr
			}
		}
	}

	if len(failedSandboxes) > 0 {
		return fmt.Errorf("could not delete sandboxes (%s). Kept %s to protect active FUSE mounts", strings.Join(failedSandboxes, ", "), a.Env.DataDir)
	}

	if info, stErr := os.Lstat(a.Env.DataDir); stErr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to delete symlinked data dir %q", a.Env.DataDir)
		}
		if err := mounttab.TeardownFilterDir(a.Env.DataDir, a.MountCtl); err != nil {
			return err
		}
	} else if !os.IsNotExist(stErr) {
		return stErr
	}

	a.logf("Deleted agbox state (%s).", a.Env.DataDir)
	return nil
}

func (a *appRuntime) combinedPhysicalBytes() (uint64, bool) {
	msbBytes, msbErr := dirPhysicalBytes(a.Env.MSBHome)
	dataBytes, dataErr := dirPhysicalBytes(a.Env.DataDir)
	if msbErr != nil || dataErr != nil {
		return 0, false
	}
	switch {
	case isPathWithin(a.Env.DataDir, a.Env.MSBHome):
		return msbBytes, true
	case isPathWithin(a.Env.MSBHome, a.Env.DataDir):
		return dataBytes, true
	default:
		return msbBytes + dataBytes, true
	}
}

func (a *appRuntime) prune(ctx context.Context, args []string) error {
	opts, err := parsePruneArgs(args)
	if err != nil {
		return err
	}
	if err := a.verifyUser(opts.AllowRoot); err != nil {
		return err
	}

	beforeBytes, haveBefore := a.combinedPhysicalBytes()

	var activeSnap string
	if st, cErr := config.LoadFile(a.Env.ConfigFile); cErr == nil {
		activeSnap = strings.TrimSpace(st.Snapshot)
	} else if !os.IsNotExist(cErr) {
		return fmt.Errorf("load base config %s: %w", a.Env.ConfigFile, cErr)
	}

	var removedSnaps []string
	var snapRMFailed bool
	if mErr := a.ensureMSB(); mErr != nil {
		a.warnf("Skipping msb snapshot and image prune because msb is unavailable: %v", mErr)
	} else {
		if snapRes, sErr := a.MSB.Run(ctx, msb.CommandRequest{Args: []string{"snap", "ls"}}); sErr != nil {
			a.warnf("Could not list snapshots during prune: %v", formatMSBError("msb snap ls", snapRes, sErr))
		} else {
			agboxSnaps, _ := partitionGroupSnapshots(msb.ParseSnapshotList(snapRes.Stdout))
			var staleSnaps []string
			for _, snap := range agboxSnaps {
				if activeSnap != "" && snap == activeSnap {
					continue
				}
				staleSnaps = append(staleSnaps, snap)
			}
			if activeSnap == "" && len(staleSnaps) > 0 {
				a.warnf("Skipping snapshot deletion because base_snapshot is not configured in %s.", a.Env.ConfigFile)
				staleSnaps = nil
			}
			if opts.DryRun {
				if len(staleSnaps) == 0 {
					a.logf("[dry-run] No old agbox snapshots to delete (active: %s).", defaultStr(activeSnap, "none"))
				} else {
					a.logf("[dry-run] Would delete %d old snapshot(s): %s (keeping %s).", len(staleSnaps), strings.Join(staleSnaps, ", "), activeSnap)
				}
			} else {
				for _, snap := range staleSnaps {
					rmRes, rmErr := a.MSB.Run(ctx, msb.CommandRequest{Args: []string{"snap", "rm", "--force", snap}})
					if rmErr != nil && isMSBCurrentHeadError(rmRes) && activeSnap != "" {
						if headRes, headErr := a.MSB.Run(ctx, msb.CommandRequest{Args: []string{"snap", "head", activeSnap}}); headErr == nil {
							rmRes, rmErr = a.MSB.Run(ctx, msb.CommandRequest{Args: []string{"snap", "rm", "--force", snap}})
						} else {
							a.warnf("Could not switch snapshot head to %s before deleting %s: %v", activeSnap, snap, formatMSBError("msb snap head", headRes, headErr))
						}
					}
					if rmErr != nil {
						snapRMFailed = true
						a.warnf("Could not delete old snapshot %s: %v", snap, formatMSBError("msb snap rm", rmRes, rmErr))
					} else {
						removedSnaps = append(removedSnaps, snap)
					}
				}
				if len(removedSnaps) > 0 {
					a.logf("Deleted %d old snapshot(s): %s (kept %s).", len(removedSnaps), strings.Join(removedSnaps, ", "), activeSnap)
				} else if !snapRMFailed {
					a.logf("No old agbox snapshots to delete (active: %s).", defaultStr(activeSnap, "none"))
				}
			}
		}

		if opts.DryRun {
			a.logf("[dry-run] Would prune unused cached OCI images (msb image prune).")
		} else {
			if prRes, prErr := a.MSB.Run(ctx, msb.CommandRequest{Args: []string{"image", "prune", "-y"}}); prErr != nil {
				a.warnf("Could not prune unused cached images: %v", formatMSBError("msb image prune", prRes, prErr))
			} else {
				out := strings.TrimSpace(prRes.Stdout)
				if out != "" {
					a.logf("Pruned unused cached images: %s", out)
				} else {
					a.logf("Pruned unused cached images.")
				}
			}
		}
	}

	if opts.DryRun {
		a.logf("[dry-run] Would reap orphan runs and stale FUSE run directories under %s.", filepath.Join(a.Env.DataDir, "run"))
		if haveBefore {
			a.logf("[dry-run] Current physical storage usage: %s.", formatPhysicalBytes(beforeBytes))
		}
		return nil
	}

	a.reapOrphanRuns(ctx)
	a.reapStaleFilterDirs(ctx)

	afterBytes, haveAfter := a.combinedPhysicalBytes()
	if haveBefore && haveAfter {
		var reclaimed uint64
		if beforeBytes > afterBytes {
			reclaimed = beforeBytes - afterBytes
		}
		a.logf("Prune complete. Reclaimed %s (before: %s, after: %s).",
			formatPhysicalBytes(reclaimed), formatPhysicalBytes(beforeBytes), formatPhysicalBytes(afterBytes))
	} else {
		a.logf("Prune complete.")
	}
	return nil
}

func (a *appRuntime) status(ctx context.Context, args []string) error {
	opts, err := parseStatusArgs(args)
	if err != nil {
		return err
	}
	if err := a.verifyUser(opts.AllowRoot); err != nil {
		return err
	}
	if opts.JSON {
		if mErr := a.ensureMSB(); mErr != nil {
			a.warnf("Could not initialize msb for status: %v", mErr)
		}
		snap, sErr := a.buildDashboardSnapshot(ctx)
		if sErr != nil {
			return sErr
		}
		raw, mErr := json.MarshalIndent(snap, "", "  ")
		if mErr != nil {
			return mErr
		}
		a.outf("%s\n", string(raw))
		return nil
	}

	c := a.outPalette()
	a.outln(c.BoldCyan("== agbox config =="))
	a.outf("data_dir: %s\n", a.Env.DataDir)
	a.outf("mask_vcs_default: %s\n", a.Env.MaskVCS)
	if st, err := config.LoadFile(a.Env.ConfigFile); err == nil && st.Snapshot != "" {
		a.outf("base_snapshot: %s\n", c.Bold(st.Snapshot))
		a.outf("base_agent: %s\n", defaultStr(st.Agent, "both"))
		a.outf("base_image: %s\n", st.Image)
		if st.Categories != "" {
			a.outf("categories: %s\n", st.Categories)
		}
	} else if err != nil && !os.IsNotExist(err) {
		a.outf("base_snapshot: %s\n", c.BoldRed(fmt.Sprintf("error (%v)", err)))
	} else {
		a.outf("base_snapshot: %s\n", c.Yellow("not configured"))
	}

	if mErr := a.ensureMSB(); mErr != nil {
		a.warnf("Could not initialize msb for status: %v", mErr)
	}
	a.printPersistenceStatus(ctx)
	a.printServiceStatus(ctx)
	a.printRemoteStatus()

	if a.MSB != nil {
		a.outf("\n%s\n", c.BoldCyan("== sandboxes =="))
		var msbSandboxes []msb.SandboxInfo
		haveMSBList := false
		if lsRes, lErr := a.MSB.Run(ctx, msb.CommandRequest{Args: []string{"ls"}}); lErr == nil {
			a.out(lsRes.Stdout)
			msbSandboxes = msb.ParseSandboxList(lsRes.Stdout)
			haveMSBList = true
		} else {
			a.outf("error (%v)\n", formatMSBError("msb ls", lsRes, lErr))
		}
		a.printSandboxFeatureStatus(msbSandboxes, haveMSBList)
		a.outf("\n%s\n", c.BoldCyan("== snapshots =="))
		if snapRes, sErr := a.MSB.Run(ctx, msb.CommandRequest{Args: []string{"snap", "ls"}}); sErr == nil {
			a.out(snapRes.Stdout)
		} else {
			a.outf("error (%v)\n", formatMSBError("msb snap ls", snapRes, sErr))
		}
		a.outf("\n%s\n", c.BoldCyan("== storage =="))
		if dfRes, dErr := a.MSB.Run(ctx, msb.CommandRequest{Args: []string{"df"}}); dErr == nil {
			a.out(dfRes.Stdout)
		} else {
			a.outf("error (%v)\n", formatMSBError("msb df", dfRes, dErr))
		}
		a.printPhysicalStorageStatus()
	} else {
		a.outf("\n%s\n", c.BoldCyan("== sandboxes =="))
		a.printSandboxFeatureStatus(nil, false)
		a.outf("\n%s\n", c.BoldCyan("== storage =="))
		a.printPhysicalStorageStatus()
	}
	return nil
}

func (a *appRuntime) printSandboxFeatureStatus(msbSandboxes []msb.SandboxInfo, haveMSBList bool) {
	type featureLine struct {
		key  string
		text string
	}
	var lines []featureLine

	runRoot := filepath.Join(a.Env.DataDir, "run")
	if entries, err := os.ReadDir(runRoot); err == nil {
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			runDir := filepath.Join(runRoot, entry.Name())
			if hasMarker(filepath.Join(runDir, "deleting")) {
				continue
			}
			var meta config.RunMeta
			var mErr error
			suspPath := filepath.Join(runDir, "suspended")
			runMetaPath := filepath.Join(runDir, "run.meta")
			loaded := false
			if hasMarker(suspPath) {
				if suspMeta, sErr := config.LoadRunMeta(suspPath); sErr == nil && suspMeta.Sandbox != "" {
					running := false
					if haveMSBList {
						if sb, ok := msb.FindSandbox(msbSandboxes, suspMeta.Sandbox); ok && sb.Running {
							running = true
						}
					}
					if !running {
						meta = suspMeta
						loaded = true
					}
				}
			}
			if !loaded {
				meta, mErr = config.LoadRunMeta(runMetaPath)
				if mErr != nil || meta.Sandbox == "" {
					continue
				}
			}
			isPersisted := meta.Persist || meta.Profile != ""
			if !isPersisted && haveMSBList {
				if sb, ok := msb.FindSandbox(msbSandboxes, meta.Sandbox); !ok || !sb.Running {
					continue
				}
			}
			scope := "temporary"
			switch {
			case meta.Persist:
				scope = "persist"
			case meta.Profile != "":
				scope = "profile=" + meta.Profile
			}
			remoteOn := meta.RemoteBridge && !meta.NoRemote
			proxyOn := meta.ProxyBridge && !meta.NoProxy
			c := a.outPalette()
			lines = append(lines, featureLine{
				key: "0:" + meta.Sandbox,
				text: fmt.Sprintf("  %s (%s): share_hub=%s, shares=%d, remote=%s, proxy=%s",
					c.Bold(meta.Sandbox), c.Dim(scope), c.OnOff(meta.WorkspaceHub, "on", "off"), len(meta.Shares), c.OnOff(remoteOn, "on", "off"), c.OnOff(proxyOn, "on", "off")),
			})
		}
	}

	if profs, err := persist.ListProfiles(a.Env.DataDir); err == nil {
		c := a.outPalette()
		for _, pm := range profs {
			if pm.Settings == nil {
				continue
			}
			ps := pm.Settings
			maskOff := ps.MaskMode == config.MaskOff
			hubOn := !maskOff && !ps.NoShareHub
			remoteOn := ps.Remote || (!ps.NoRemote && a.Env.RemoteDefault)
			proxyOn := ps.Proxy || (!ps.NoProxy && a.Env.ProxyDefault && !ps.NoNet && !hasNetNoneOrDenySpec(ps.NetSpecs))
			lines = append(lines, featureLine{
				key: "1:" + pm.Name,
				text: fmt.Sprintf("  %s (%s): share_hub=%s, shares=%d, remote=%s, proxy=%s",
					c.Bold("profile:"+pm.Name), c.Dim("profile"), c.OnOff(hubOn, "on", "off"), len(ps.Shares), c.OnOff(remoteOn, "on", "off"), c.OnOff(proxyOn, "on", "off")),
			})
		}
	}

	if len(lines) == 0 {
		return
	}
	slices.SortFunc(lines, func(a, b featureLine) int {
		return cmp.Compare(a.key, b.key)
	})
	a.outln("features:")
	for _, l := range lines {
		a.outln(l.text)
	}
}

type devIno struct {
	dev uint64
	ino uint64
}

// dirPhysicalBytes returns physical disk usage in bytes (st_blocks * 512) for root.
// It stays on the root filesystem device, skips symlinks, and deduplicates hardlinks.
func dirPhysicalBytes(root string) (uint64, error) {
	if root == "" {
		return 0, nil
	}
	info, err := os.Lstat(root)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	rootStat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, nil
	}
	rootDev := rootStat.Dev
	seen := make(map[devIno]struct{})
	var total uint64

	// Ignore WalkDir error because the callback handles all entry errors for best-effort sizing.
	_ = filepath.WalkDir(root, func(p string, _ fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		stInfo, lErr := os.Lstat(p)
		if lErr != nil {
			return nil
		}
		st, ok := stInfo.Sys().(*syscall.Stat_t)
		if !ok {
			return nil
		}
		if st.Dev != rootDev {
			if stInfo.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		key := devIno{dev: uint64(st.Dev), ino: st.Ino}
		if _, dup := seen[key]; dup {
			return nil
		}
		seen[key] = struct{}{}
		if st.Blocks > 0 {
			total += uint64(st.Blocks) * 512
		}
		return nil
	})
	return total, nil
}

func formatPhysicalBytes(b uint64) string {
	const (
		kib = 1024
		mib = 1024 * kib
		gib = 1024 * mib
		tib = 1024 * gib
	)
	switch {
	case b >= tib:
		return fmt.Sprintf("%.1f TiB", float64(b)/float64(tib))
	case b >= gib:
		return fmt.Sprintf("%.1f GiB", float64(b)/float64(gib))
	case b >= mib:
		return fmt.Sprintf("%.1f MiB", float64(b)/float64(mib))
	case b >= kib:
		return fmt.Sprintf("%.1f KiB", float64(b)/float64(kib))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func isPathWithin(path, parent string) bool {
	if path == "" || parent == "" {
		return false
	}
	rel, err := filepath.Rel(filepath.Clean(parent), filepath.Clean(path))
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func (a *appRuntime) printPhysicalStorageStatus() {
	msbBytes, msbErr := dirPhysicalBytes(a.Env.MSBHome)
	dataBytes, dataErr := dirPhysicalBytes(a.Env.DataDir)
	if msbErr != nil || dataErr != nil {
		if msbErr != nil {
			a.outf("physical_msb_home: error (%v)\n", msbErr)
		}
		if dataErr != nil {
			a.outf("physical_data_dir: error (%v)\n", dataErr)
		}
		return
	}

	var totalBytes uint64
	switch {
	case isPathWithin(a.Env.DataDir, a.Env.MSBHome):
		totalBytes = msbBytes
	case isPathWithin(a.Env.MSBHome, a.Env.DataDir):
		totalBytes = dataBytes
	default:
		totalBytes = msbBytes + dataBytes
	}

	a.outf("physical_total: %s\n", formatPhysicalBytes(totalBytes))
	if a.Env.MSBHome != "" {
		// Ignore subdirectory sizing errors because the physical breakdown is best-effort.
		sbBytes, _ := dirPhysicalBytes(filepath.Join(a.Env.MSBHome, "sandboxes"))
		// Ignore subdirectory sizing errors because the physical breakdown is best-effort.
		snapBytes, _ := dirPhysicalBytes(filepath.Join(a.Env.MSBHome, "snapshots"))
		// Ignore subdirectory sizing errors because the physical breakdown is best-effort.
		volBytes, _ := dirPhysicalBytes(filepath.Join(a.Env.MSBHome, "volumes"))
		a.outf("physical_msb_home: %s (sandboxes: %s, snapshots: %s, volumes: %s)\n",
			formatPhysicalBytes(msbBytes),
			formatPhysicalBytes(sbBytes),
			formatPhysicalBytes(snapBytes),
			formatPhysicalBytes(volBytes))
	}
	if a.Env.DataDir != "" {
		a.outf("physical_data_dir: %s\n", formatPhysicalBytes(dataBytes))
	}
}

func isAgboxSandboxName(name string) bool {
	return name == config.BaseSandbox || isRunSandboxName(name)
}

func isAgboxSnapshotName(snap string) bool {
	if !strings.HasPrefix(snap, config.SnapGroup+":v") {
		return false
	}
	return isDigits(strings.TrimPrefix(snap, config.SnapGroup+":v"))
}

func agboxSnapshotVersion(snap string) (int, bool) {
	if !isAgboxSnapshotName(snap) {
		return 0, false
	}
	ver, err := strconv.Atoi(strings.TrimPrefix(snap, config.SnapGroup+":v"))
	if err != nil {
		return 0, false
	}
	return ver, true
}

func sortAgboxSnapshotsDesc(snaps []string) {
	slices.SortFunc(snaps, func(a, b string) int {
		va, oka := agboxSnapshotVersion(a)
		vb, okb := agboxSnapshotVersion(b)
		if oka && okb && va != vb {
			return cmp.Compare(vb, va)
		}
		if oka != okb {
			if oka {
				return -1
			}
			return 1
		}
		return cmp.Compare(b, a)
	})
}

func partitionGroupSnapshots(snaps []string) (agboxSnaps, otherGroupSnaps []string) {
	seen := make(map[string]bool, len(snaps))
	groupPrefix := config.SnapGroup + ":"
	for _, raw := range snaps {
		snap := strings.TrimSpace(raw)
		if snap == "" || seen[snap] {
			continue
		}
		seen[snap] = true
		if !strings.HasPrefix(snap, groupPrefix) {
			continue
		}
		if strings.TrimPrefix(snap, groupPrefix) == "" {
			continue
		}
		if isAgboxSnapshotName(snap) {
			agboxSnaps = append(agboxSnaps, snap)
		} else {
			otherGroupSnaps = append(otherGroupSnaps, snap)
		}
	}
	sortAgboxSnapshotsDesc(agboxSnaps)
	return agboxSnaps, otherGroupSnaps
}

func isMSBCurrentHeadError(res msb.CommandResult) bool {
	combined := strings.ToLower(res.Stderr + "\n" + res.Stdout)
	return strings.Contains(combined, "cannot remove current head")
}

func pickNextSnapshotHead(snap string, otherGroupSnaps, remaining []string) string {
	for _, candidate := range otherGroupSnaps {
		if candidate != "" && candidate != snap {
			return candidate
		}
	}
	for i := len(remaining) - 1; i >= 0; i-- {
		if remaining[i] != "" && remaining[i] != snap {
			return remaining[i]
		}
	}
	return ""
}
