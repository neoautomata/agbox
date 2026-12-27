package cli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"agbox/internal/config"
	"agbox/internal/mounttab"
	"agbox/internal/msb"
	"agbox/internal/pathsec"
	"agbox/internal/persist"
	"agbox/internal/proxybridge"
	"agbox/internal/proxypolicy"
	"agbox/internal/remotebridge"
	"agbox/internal/tripwire"
	"agbox/internal/vcsfuse"
)

func shareAccessMode(readOnly bool) string {
	if readOnly {
		return "ro"
	}
	return "rw"
}

func directShareVCSPolicy(isDir, readOnly bool) config.VCSPolicy {
	if !isDir {
		return config.VCSMask
	}
	if readOnly {
		return config.VCSAllow
	}
	return config.VCSAllowHooks
}

func (a *appRuntime) inspectGuestReadOnlyMounts(noSkills, noRules, noAgentCache bool) (mountSkills, mountRules, mountAgents bool, skillsDir, rulesDir, agentsDir string, err error) {
	skillsDir = filepath.Join(a.Env.DataDir, "skills")
	if !noSkills {
		skillNames, sErr := persist.InspectSkillsDir(skillsDir)
		if sErr != nil {
			return false, false, false, "", "", "", sErr
		}
		mountSkills = len(skillNames) > 0
	}

	rulesDir = filepath.Join(a.Env.DataDir, "rules")
	if !noRules {
		ruleNames, rErr := persist.InspectRulesDir(rulesDir)
		if rErr != nil {
			return false, false, false, "", "", "", rErr
		}
		mountRules = len(ruleNames) > 0
	}

	agentsDir = filepath.Join(a.Env.DataDir, "agents")
	if !noAgentCache {
		cachedAgents, aErr := persist.InspectAgentsDir(agentsDir)
		if aErr != nil {
			return false, false, false, "", "", "", aErr
		}
		mountAgents = len(cachedAgents) > 0
	}

	return mountSkills, mountRules, mountAgents, skillsDir, rulesDir, agentsDir, nil
}

func (a *appRuntime) run(ctx context.Context, args []string) error {
	opts, err := parseRunArgs(args, a.Env.MaskVCS, nil)
	if err != nil {
		return err
	}
	return a.runWithOpts(ctx, opts)
}

func (a *appRuntime) runWithOpts(ctx context.Context, opts runOpts) error {
	if !opts.Supervised {
		var pErr error
		opts, pErr = a.applyProfileDefaultsToRunOpts(opts)
		if pErr != nil {
			return pErr
		}
	}
	if err := msb.ValidateNetArgs(opts.NoNet, opts.NetSpecs); err != nil {
		return err
	}
	if err := a.requireSetup(opts.AllowRoot); err != nil {
		return err
	}
	if err := config.EnsurePrivateDir(a.Env.DataDir); err != nil {
		return fmt.Errorf("prepare data dir: %w", err)
	}
	runSandbox := formatRunSandboxName(opts.Name, a.PID)
	dirID, err := runDirIDFromSandbox(runSandbox)
	if err != nil {
		return err
	}

	// Run independent read-only msb queries (snap ls and ls) in parallel.
	var (
		baseState config.State
		baseErr   error
		lsRes     msb.CommandResult
		lsErr     error
		preWG     sync.WaitGroup
	)
	preWG.Add(2)
	go func() {
		defer preWG.Done()
		baseState, baseErr = a.requireBase(ctx)
	}()
	go func() {
		defer preWG.Done()
		lsRes, lsErr = a.MSB.Run(ctx, msb.CommandRequest{Args: []string{"ls"}})
	}()
	preWG.Wait()
	if baseErr != nil {
		return baseErr
	}
	if lsErr != nil {
		return formatMSBError("list sandboxes", lsRes, lsErr)
	}
	sandboxes := msb.ParseSandboxList(lsRes.Stdout)
	sandboxes = a.reapOrphanRunsWithList(ctx, sandboxes)
	a.reapStaleFilterDirsWithList(sandboxes)
	useMask := opts.MaskMode != config.MaskOff

	if sb, exists := msb.FindSandbox(sandboxes, runSandbox); exists {
		suspMarker := filepath.Join(a.Env.DataDir, "run", dirID, "suspended")
		if opts.Persist && opts.Name != "" && !sb.Running && hasMarker(suspMarker) {
			return a.resumeFromRunPersist(ctx, runSandbox, dirID, baseState, opts, useMask)
		}
		if opts.Name != "" {
			if !sb.Running && hasMarker(suspMarker) {
				return fmt.Errorf("sandbox %q is suspended. Run 'agbox resume %s' to restart it or 'agbox stop %s' to delete it", runSandbox, runSandbox, runSandbox)
			}
			return fmt.Errorf("sandbox %q already exists. Choose a different --name or stop it with 'agbox stop %s'", runSandbox, runSandbox)
		}
		if rmRes, rmErr := a.destroySandbox(ctx, runSandbox, false, true); rmErr != nil {
			return formatMSBError(fmt.Sprintf("delete existing run sandbox %q", runSandbox), rmRes, rmErr)
		}
	}

	effectiveAgent, err := selectEffectiveAgent(baseState.Agent, opts)
	if err != nil {
		return err
	}

	mountSkills, mountRules, mountAgents, skillsDir, rulesDir, agentsDir, err := a.inspectGuestReadOnlyMounts(opts.NoSkills, opts.NoRules, opts.NoAgentCache)
	if err != nil {
		return err
	}

	var profLock *persist.ProfileLock
	defer func() {
		if profLock != nil {
			// Ignore unlock error because process exit releases the profile flock.
			_ = profLock.Unlock()
		}
	}()
	var profileDiskSpecs []msb.DiskMountSpec
	if opts.Profile != "" {
		var lErr error
		profLock, lErr = persist.LockProfile(a.Env.DataDir, opts.Profile)
		if lErr != nil {
			return lErr
		}
		lsRes, err = a.MSB.Run(ctx, msb.CommandRequest{Args: []string{"ls"}})
		if err != nil {
			return formatMSBError("list sandboxes", lsRes, err)
		}
		sandboxes = msb.ParseSandboxList(lsRes.Stdout)
		if err := a.checkProfileNotActive(opts.Profile, runSandbox, sandboxes); err != nil {
			return err
		}
		volSize := defaultStr(a.Env.ProfileDisk, config.DefaultProfileDisk)
		volName, vErr := a.ensureProfileVolume(ctx, opts.Profile, volSize)
		if vErr != nil {
			return vErr
		}
		diskPath, dErr := msb.ResolveVolumeDiskPath(ctx, a.MSB, a.Env.MSBHome, volName)
		if dErr != nil {
			return dErr
		}
		profileDiskSpecs = []msb.DiskMountSpec{{
			HostPath:  diskPath,
			GuestPath: msb.GuestProfileMount,
		}}
	}

	validated, err := a.resolveRunShareTargets(opts)
	if err != nil {
		return err
	}

	var runMode config.RunMode
	switch {
	case opts.Cmd != "":
		runMode = config.RunModeCmd
	case opts.Serve:
		runMode = config.RunModeServe
	case opts.RemoteControl && (opts.Supervised || opts.Detach || a.IsTTY == nil || !a.IsTTY()):
		runMode = config.RunModeRemoteControl
	default:
		runMode = config.RunModeTUI
	}
	if runMode == config.RunModeTUI && (a.IsTTY == nil || !a.IsTTY()) {
		return errors.New("not a TTY. Use --cmd \"...\", --serve, or -d --remote-control")
	}

	port := 0
	if opts.Serve {
		port = opts.Port
		if port == 0 {
			port, err = pickFreeLoopbackPort()
			if err != nil {
				return fmt.Errorf("choose free loopback port: %w", err)
			}
		}
	}

	runRootDir := filepath.Join(a.Env.DataDir, "run")
	runFilterDir := filepath.Join(runRootDir, dirID)
	if err := config.EnsurePrivateDir(runRootDir); err != nil {
		return err
	}
	if err := config.EnsurePrivateDir(runFilterDir); err != nil {
		return err
	}

	runCtx, cancelRun := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	keepAlive := false
	suspendAfter := false
	sandboxCreated := false
	var meta config.RunMeta
	var cleanupOnce sync.Once
	cleanup := func() {
		cleanupOnce.Do(func() {
			if keepAlive ||
				hasMarker(filepath.Join(runFilterDir, "deleting")) ||
				hasMarker(filepath.Join(runFilterDir, "suspending")) ||
				hasMarker(filepath.Join(runFilterDir, "suspended")) {
				cancelRun()
				return
			}
			if suspendAfter {
				cancelRun()
				a.suspendSandboxOnExit(runSandbox, runFilterDir, meta)
				return
			}
			cancelRun()
			sandboxDestroyed := true
			if sandboxCreated {
				if rmRes, rmErr := a.destroySandbox(context.Background(), runSandbox, opts.Profile != "", true); rmErr != nil {
					sandboxDestroyed = false
					a.warnf("Could not delete sandbox %s: %v", runSandbox, formatMSBError("msb rm", rmRes, rmErr))
				}
			}
			if sandboxDestroyed {
				if tdErr := mounttab.TeardownFilterDir(runFilterDir, a.MountCtl); tdErr != nil {
					a.warnf("Could not delete run directory %s: %v", runFilterDir, tdErr)
				}
			}
		})
	}
	defer cleanup()

	// Write initial run.meta before starting FUSE so concurrent stale-directory reapers see our live OwnerPID.
	meta = config.RunMeta{
		Sandbox:         runSandbox,
		OwnerPID:        a.PID,
		Agent:           effectiveAgent,
		Mode:            runMode,
		Port:            port,
		Cmd:             opts.Cmd,
		ReadOnly:        opts.ReadOnly,
		MaskMode:        opts.MaskMode,
		Persist:         opts.Persist,
		Profile:         opts.Profile,
		RemoteControl:   opts.RemoteControl,
		Continue:        opts.Continue,
		ContinueSession: opts.ContinueSession,
		NoAuth:          opts.NoAuth,
		NoSkills:        opts.NoSkills,
		NoRules:         opts.NoRules,
		NoAgentCache:    opts.NoAgentCache,
		SkillsMounted:   mountSkills,
		RulesMounted:    mountRules,
		AgentsMounted:   mountAgents,
	}
	metaPath := filepath.Join(runFilterDir, "run.meta")
	if err := config.SaveRunMeta(metaPath, meta); err != nil {
		return fmt.Errorf("write initial run metadata: %w", err)
	}

	willDetach := !opts.Supervised && ((runMode == config.RunModeServe && !opts.Probe && (opts.Detach || a.IsTTY == nil || !a.IsTTY())) ||
		runMode == config.RunModeRemoteControl)

	var volumes []msb.VolumeSpec
	var shareRecords []config.ShareRecord
	workspaceHub := false

	// Validate all FUSE daemon prerequisites synchronously so errors fail fast,
	// then start ready daemons concurrently to overlap startup latency.
	type fuseLaunch struct {
		ready bool
		fn    func() error
		err   error
	}
	var (
		hubLaunch    fuseLaunch
		remoteLaunch fuseLaunch
		proxyLaunch  fuseLaunch

		wsDir, wsSock, wsPIDFile             string
		remoteDir, remoteSock, remotePIDFile string
		proxyDir, proxySock                  string
		proxyPolicyPath                      string
		netModeLabel                         string
		credPlaceholders                     map[string]string
		remoteAllowDisable                   bool
		proxyAllowDisable                    bool
	)

	wantHub := useMask && (len(validated) > 0 || !opts.NoShareHub)
	if wantHub {
		if !dataDirSupportsFilter(a.Env.DataDir) {
			if opts.MaskMode == config.MaskStrict || opts.ShareHub {
				return fmt.Errorf("DATA_DIR (%s) contains unsupported characters for FUSE mounts", a.Env.DataDir)
			}
			a.warnf("DATA_DIR (%s) contains characters unsupported by FUSE. Mounting shares directly without VCS masking (AGBOX_MASK_VCS=auto).", a.Env.DataDir)
		} else if a.StartHub == nil {
			if opts.MaskMode == config.MaskStrict || opts.ShareHub {
				return errors.New("FUSE Workspace Hub starter is not configured")
			}
			a.warnf("FUSE Workspace Hub starter is nil. Mounting shares directly without VCS masking (AGBOX_MASK_VCS=auto).")
		} else {
			wsDir = filepath.Join(runFilterDir, "ws")
			wsSock = filepath.Join(runFilterDir, "ws.sock")
			wsPIDFile = filepath.Join(runFilterDir, "ws.pid")
			if err := config.EnsurePrivateDir(wsDir); err != nil {
				return err
			}
			initialHub := make([]vcsfuse.HubShareConfig, len(validated))
			for idx, sh := range validated {
				initialHub[idx] = vcsfuse.HubShareConfig{
					GuestName:     sh.GuestName,
					HostPath:      sh.HostPath,
					ReadOnly:      sh.ReadOnly,
					VCSPolicy:     sh.VCSPolicy,
					ExposeSecrets: sh.ExposeSecrets,
				}
			}
			hubLaunch = fuseLaunch{
				ready: true,
				fn: func() error {
					_, fErr := a.StartHub(wsDir, wsSock, wsPIDFile, initialHub, !willDetach)
					return fErr
				},
			}
		}
	}

	explicitRemote := opts.Remote
	wantRemote := a.Env.RemoteDefault
	if opts.Remote {
		wantRemote = true
	} else if opts.NoRemote {
		wantRemote = false
	}
	if wantRemote {
		remoteAllowDisable = !explicitRemote && (opts.MaskMode == config.MaskOff || opts.MaskMode == config.MaskAuto)
		if !dataDirSupportsRemoteBridge(a.Env.DataDir) {
			if !remoteAllowDisable {
				return fmt.Errorf("DATA_DIR (%s) contains unsupported characters for the remote FUSE bridge", a.Env.DataDir)
			}
			a.warnf("DATA_DIR (%s) contains characters unsupported by the remote FUSE bridge. Disabling remote bridge for this run.", a.Env.DataDir)
		} else if a.StartRemoteBridge == nil {
			if !remoteAllowDisable {
				return errors.New("remote FUSE bridge starter is not configured")
			}
			a.warnf("Remote FUSE bridge starter is nil. Disabling remote bridge for this run.")
		} else {
			remoteDir = filepath.Join(runFilterDir, "remote")
			remoteSock = filepath.Join(runFilterDir, "remote.sock")
			remotePIDFile = filepath.Join(runFilterDir, "remote.pid")
			if err := config.EnsurePrivateDir(remoteDir); err != nil {
				return err
			}
			remoteLaunch = fuseLaunch{
				ready: true,
				fn: func() error {
					_, fErr := a.StartRemoteBridge(remoteDir, remoteSock, remotePIDFile, !willDetach)
					return fErr
				},
			}
		}
	}

	explicitProxy := opts.Proxy || opts.ProxyPolicy != "" || opts.ProxyOptIn || msb.HasNetProxySpec(opts.NetSpecs) || opts.LockNet
	netDisablesDefaultProxy := opts.NoNet || hasNetNoneOrDenySpec(opts.NetSpecs)
	wantProxy := a.Env.ProxyDefault && !netDisablesDefaultProxy
	if opts.NoProxy {
		wantProxy = false
	} else if explicitProxy {
		wantProxy = true
	}
	if wantProxy {
		proxyAllowDisable = !explicitProxy && (opts.MaskMode == config.MaskOff || opts.MaskMode == config.MaskAuto)
		if !dataDirSupportsRemoteBridge(a.Env.DataDir) {
			if !proxyAllowDisable {
				return fmt.Errorf("DATA_DIR (%s) contains unsupported characters for the proxy FUSE bridge", a.Env.DataDir)
			}
			a.warnf("DATA_DIR (%s) contains characters unsupported by the proxy FUSE bridge. Disabling proxy bridge for this run.", a.Env.DataDir)
		} else if a.StartProxyBridge == nil {
			if !proxyAllowDisable {
				return errors.New("proxy FUSE bridge starter is not configured")
			}
			a.warnf("Proxy FUSE bridge starter is nil. Disabling proxy bridge for this run.")
		} else {
			var pErr error
			proxyPolicyPath, pErr = resolveProxyPolicyPath(opts.ProxyPolicy, a.Env.DataDir, opts.AllowRoot || a.Env.AllowRoot)
			if pErr != nil {
				return pErr
			}
			var credBindings []proxybridge.CredentialBinding
			if proxyPolicyPath != "" {
				loadedPol, _, lErr := proxypolicy.LoadCheckedFile(proxyPolicyPath, opts.AllowRoot || a.Env.AllowRoot)
				if lErr != nil {
					return fmt.Errorf("load proxy policy %s: %w", proxyPolicyPath, lErr)
				}
				if len(loadedPol.CredentialSwaps) > 0 {
					credBindings, credPlaceholders, pErr = buildCredentialSwapBindings(loadedPol.CredentialSwaps, a.Getenv)
					if pErr != nil {
						return pErr
					}
				}
			}
			if len(credBindings) > 0 && a.StartProxyBridgeWithCreds == nil {
				return errors.New("proxy FUSE bridge starter with credentials is not configured")
			}
			proxyDir = filepath.Join(runFilterDir, "proxy")
			proxySock = filepath.Join(runFilterDir, "proxy.sock")
			if err := config.EnsurePrivateDir(proxyDir); err != nil {
				return err
			}
			netModeLabel = describeProxyNetMode(opts.NoNet, opts.NetSpecs)
			proxyLaunch = fuseLaunch{
				ready: true,
				fn: func() error {
					if len(credBindings) > 0 {
						_, startErr := a.StartProxyBridgeWithCreds(proxyDir, proxySock, proxyPolicyPath, netModeLabel, !willDetach, credBindings)
						return startErr
					}
					_, startErr := a.StartProxyBridge(proxyDir, proxySock, proxyPolicyPath, netModeLabel, !willDetach)
					return startErr
				},
			}
		}
	}

	var fuseWG sync.WaitGroup
	for _, launch := range []*fuseLaunch{&hubLaunch, &remoteLaunch, &proxyLaunch} {
		if !launch.ready {
			continue
		}
		l := launch
		fuseWG.Add(1)
		go func() {
			defer fuseWG.Done()
			l.err = l.fn()
		}()
	}
	fuseWG.Wait()

	if hubLaunch.ready {
		if hubLaunch.err != nil {
			if opts.MaskMode == config.MaskStrict || opts.ShareHub {
				return fmt.Errorf("FUSE Workspace Hub failed for /workspace (%w). Fix FUSE or pass --no-mask", hubLaunch.err)
			}
			a.warnf("FUSE Workspace Hub failed (%v). Mounting shares directly without VCS masking (AGBOX_MASK_VCS=auto).", hubLaunch.err)
		} else {
			workspaceHub = true
			volumes = append(volumes, msb.VolumeSpec{
				HostPath:  wsDir,
				GuestPath: msb.GuestWorkspace,
				ReadOnly:  false,
				StatVirt:  "off",
			})
			for idx, sh := range validated {
				shareRecords = append(shareRecords, config.ShareRecord{
					Index:         idx,
					HostPath:      sh.HostPath,
					GuestName:     sh.GuestName,
					IsDir:         sh.IsDir,
					Masked:        sh.IsDir && sh.VCSPolicy == config.VCSMask,
					AccessMode:    shareAccessMode(sh.ReadOnly),
					ReadOnly:      sh.ReadOnly,
					VCSPolicy:     sh.VCSPolicy,
					ExposeSecrets: sh.ExposeSecrets,
				})
			}
		}
	}

	if !workspaceHub {
		xattrFn := a.SupportsXattr
		if xattrFn == nil {
			xattrFn = supportsUserXattr
		}
		for idx, sh := range validated {
			if !isSafeGuestShareName(sh.GuestName) {
				return fmt.Errorf("share name %q contains characters unsupported by msb -v. Rename or copy without colons or commas", sh.GuestName)
			}
			var statVirt, hostPerms string
			if sh.ReadOnly {
				statVirt = "relaxed"
			} else if (a.euid() == config.GuestUID && a.egid() == config.GuestGID) || !xattrFn(sh.HostPath, sh.IsDir) {
				statVirt = "off"
			} else {
				statVirt = "relaxed"
				hostPerms = "mirror"
			}
			volumes = append(volumes, msb.VolumeSpec{
				HostPath:  sh.HostPath,
				GuestPath: msb.GuestWorkspace + "/" + sh.GuestName,
				ReadOnly:  sh.ReadOnly,
				StatVirt:  statVirt,
				HostPerms: hostPerms,
			})
			shareRecords = append(shareRecords, config.ShareRecord{
				Index:         idx,
				HostPath:      sh.HostPath,
				GuestName:     sh.GuestName,
				IsDir:         sh.IsDir,
				Masked:        false,
				AccessMode:    shareAccessMode(sh.ReadOnly),
				ReadOnly:      sh.ReadOnly,
				VCSPolicy:     directShareVCSPolicy(sh.IsDir, sh.ReadOnly),
				ExposeSecrets: sh.ExposeSecrets,
			})
		}
	}

	if mountSkills {
		volumes = append(volumes, msb.VolumeSpec{
			HostPath:  skillsDir,
			GuestPath: msb.GuestSkillsMount,
			ReadOnly:  true,
			StatVirt:  "relaxed",
		})
	}
	if mountRules {
		volumes = append(volumes, msb.VolumeSpec{
			HostPath:  rulesDir,
			GuestPath: msb.GuestRulesMount,
			ReadOnly:  true,
			StatVirt:  "relaxed",
		})
	}
	if mountAgents {
		volumes = append(volumes, msb.VolumeSpec{
			HostPath:  agentsDir,
			GuestPath: msb.GuestAgentsMount,
			ReadOnly:  true,
			StatVirt:  "relaxed",
		})
	}

	remoteBridge := false
	if remoteLaunch.ready {
		if remoteLaunch.err != nil {
			if !remoteAllowDisable {
				return fmt.Errorf("remote FUSE bridge failed for /home/agent/.agbox-remote (%w). Fix FUSE or pass --no-remote", remoteLaunch.err)
			}
			a.warnf("Remote FUSE bridge failed (%v). Disabling remote bridge for this run.", remoteLaunch.err)
		} else {
			remoteBridge = true
			volumes = append(volumes, msb.VolumeSpec{
				HostPath:  remoteDir,
				GuestPath: remotebridge.GuestMountPath,
				ReadOnly:  false,
				StatVirt:  "off",
			})
		}
	}

	proxyBridge := false
	if proxyLaunch.ready {
		if proxyLaunch.err != nil {
			if !proxyAllowDisable {
				return fmt.Errorf("proxy FUSE bridge failed for /home/agent/.agbox-proxy (%w). Fix FUSE or pass --no-proxy", proxyLaunch.err)
			}
			a.warnf("Proxy FUSE bridge failed (%v). Disabling proxy bridge for this run.", proxyLaunch.err)
		} else {
			proxyBridge = true
			volumes = append(volumes, msb.VolumeSpec{
				HostPath:  proxyDir,
				GuestPath: proxybridge.GuestMountPath,
				ReadOnly:  false,
				StatVirt:  "off",
			})
		}
	}

	cpus := defaultStr(opts.CPUs, a.Env.CPUs)
	memory := defaultStr(opts.Memory, a.Env.Memory)
	if a.CheckHostFit != nil {
		if fErr := a.CheckHostFit(memory, a.Env.DataDir, ""); fErr != nil {
			return fErr
		}
	}
	proxyOptIn := effectiveProxyOptIn(opts.NoNet, opts.NetSpecs, opts.ProxyOptIn)
	meta.WorkspaceHub = workspaceHub
	meta.RemoteBridge = remoteBridge
	meta.NoRemote = opts.NoRemote || !remoteBridge
	meta.ProxyBridge = proxyBridge
	meta.NoProxy = opts.NoProxy || !proxyBridge
	meta.ProxyPolicy = proxyPolicyPath
	meta.ProxyOptIn = proxyBridge && proxyOptIn
	meta.CPUs = cpus
	meta.Memory = memory
	meta.NoNet = opts.NoNet
	meta.NetSpecs = append([]string(nil), opts.NetSpecs...)
	meta.Shares = shareRecords
	if err := config.SaveRunMeta(metaPath, meta); err != nil {
		return fmt.Errorf("write run metadata: %w", err)
	}

	var ports []string
	if runMode == config.RunModeServe {
		ports = []string{fmt.Sprintf("127.0.0.1:%d:%d", port, config.GuestPort)}
	}
	restoreArgs, err := msb.BuildRestoreArgs(msb.RestoreOpts{
		Snapshot:   baseState.Snapshot,
		Name:       runSandbox,
		User:       config.GuestUser,
		CPUs:       cpus,
		Memory:     memory,
		NoNet:      opts.NoNet,
		NetSpecs:   opts.NetSpecs,
		Volumes:    volumes,
		DiskMounts: profileDiskSpecs,
		Ports:      ports,
	})
	if err != nil {
		return err
	}

	shareSummary := summarizeShareModes(shareRecords)
	a.logf("Restoring %s -> %s (%d share(s), %s, %s vCPU, %s)...",
		baseState.Snapshot, runSandbox, len(shareRecords), shareSummary, cpus, memory)

	sandboxCreated = true
	if res, err := a.MSB.Run(runCtx, msb.CommandRequest{Args: restoreArgs}); err != nil {
		return formatMSBError("restore snapshot", res, err)
	}

	rootScripts := []string{msb.EnsureGuestUserScript()}
	if mountAgents {
		rootScripts = append(rootScripts, persist.BuildGuestAgentsMountScript())
	}
	if mountSkills {
		rootScripts = append(rootScripts, persist.BuildGuestSkillsMountScript())
	}
	if remoteBridge {
		rootScripts = append(rootScripts, remotebridge.BuildGuestSetupScript())
	}
	if proxyBridge {
		rootScripts = append(rootScripts, msb.BuildGuestProxySetupScript(proxyOptIn))
	}
	includeRemoteInstr := remoteBridge && !opts.NoRules
	includeProxyInstr := proxyBridge && !opts.NoRules
	if mountRules || includeRemoteInstr || includeProxyInstr {
		rootScripts = append(rootScripts, persist.BuildGuestRulesMountScriptWithOptions(mountRules, includeRemoteInstr, includeProxyInstr))
	}
	if opts.Profile != "" {
		rootScripts = append(rootScripts, persist.BuildGuestProfileMountScript())
	}
	if !opts.NoTripwire && a.Env.DataDir != "" {
		twToks, twErr := tripwire.EnsureHostDecoyTokens(a.Env.DataDir)
		if twErr != nil {
			a.warnf("Could not prepare tripwire decoy tokens: %v", twErr)
		} else if len(twToks) >= 2 {
			if script := tripwire.BuildGuestDecoySetupScript(twToks[0], twToks[1]); script != "" {
				rootScripts = append(rootScripts, script)
			}
		}
	}
	if err := a.runCoalescedGuestRootSetup(runCtx, runSandbox, rootScripts); err != nil {
		return err
	}
	if proxyBridge {
		a.logf("Proxy active (%s). Attach reviewer in another terminal: agbox review --sandbox %s",
			describeProxyNetMode(opts.NoNet, opts.NetSpecs), runSandbox)
	}
	if !opts.NoAuth {
		if err := a.pushAuth(runCtx, runSandbox, effectiveAgent); err != nil {
			return err
		}
	}
	if err := a.pushKeysWithPlaceholders(runCtx, runSandbox, credPlaceholders); err != nil {
		return err
	}

	if opts.SetupCmd != "" {
		a.logf("Running setup command inside %s...", runSandbox)
		workDir := sessionWorkDir(meta.Shares)
		setupInner := fmt.Sprintf("%s cd %s && exec sh -c %s", msb.KeyLoaderPrefix, msb.ShellQuote(workDir), msb.ShellQuote(opts.SetupCmd))
		setupArgs := msb.BuildExecArgs(msb.ExecCmdOpts{
			Sandbox: runSandbox,
			User:    config.GuestUser,
			Stream:  true,
			NoStdin: true,
			Env:     msb.GuestEnvFlags(),
			Command: []string{"sh", "-c", setupInner},
		})
		res, sErr := a.MSB.Run(runCtx, msb.CommandRequest{
			Args:   setupArgs,
			Stdout: a.Stdout,
			Stderr: a.Stderr,
		})
		if sErr != nil {
			return formatMSBError("run --setup-cmd", res, sErr)
		}
		if opts.LockNet && proxyBridge {
			proxySock := filepath.Join(runFilterDir, "proxy.sock")
			if _, lErr := proxybridge.LockEgress(proxySock); lErr != nil {
				return fmt.Errorf("lock proxy egress after setup: %w", lErr)
			}
			a.logf("Locked proxy egress for %s after setup command.", runSandbox)
		}
	}

	detachedMarker := filepath.Join(runFilterDir, "detached")
	supervisedReady, execErr := a.execSession(runCtx, runSandbox, meta, willDetach, opts.Probe, opts.Supervised)
	if hasMarker(filepath.Join(runFilterDir, "suspending")) ||
		hasMarker(filepath.Join(runFilterDir, "suspended")) ||
		hasMarker(filepath.Join(runFilterDir, "deleting")) {
		return nil
	}
	if execErr != nil {
		if opts.Supervised && runCtx.Err() != nil {
			if opts.Persist {
				suspendAfter = true
			}
			return nil
		}
		if opts.Persist && !willDetach && (!opts.Supervised || supervisedReady) {
			suspendAfter = true
		}
		return execErr
	}
	if willDetach {
		if err := writeMarkerAtomic(detachedMarker, fmt.Sprintf("%d\n", a.PID)); err != nil {
			return fmt.Errorf("mark detached session: %w", err)
		}
		keepAlive = true
		return nil
	}
	if opts.Persist {
		suspendAfter = true
	}
	return nil
}

func (a *appRuntime) ensureGuestUser(ctx context.Context, sandbox string) error {
	checkArgs := msb.BuildExecArgs(msb.ExecCmdOpts{
		Sandbox: sandbox,
		User:    config.GuestUser,
		Command: []string{"true"},
	})
	if _, err := a.MSB.Run(ctx, msb.CommandRequest{Args: checkArgs}); err == nil {
		return nil
	}
	return a.provisionGuestUser(ctx, sandbox)
}

func buildCredentialSwapBindings(swaps []proxypolicy.CredentialSwap, getenv func(string) string) ([]proxybridge.CredentialBinding, map[string]string, error) {
	if len(swaps) == 0 || getenv == nil {
		return nil, nil, nil
	}
	var bindings []proxybridge.CredentialBinding
	placeholders := make(map[string]string)
	for _, sw := range swaps {
		val := getenv(sw.EnvVar)
		if val == "" {
			if sw.Required {
				return nil, nil, fmt.Errorf("required credential swap env var %q is not set", sw.EnvVar)
			}
			continue
		}
		ph, err := proxybridge.GeneratePlaceholder()
		if err != nil {
			return nil, nil, err
		}
		bindings = append(bindings, proxybridge.CredentialBinding{
			ID:          sw.ID,
			EnvVar:      sw.EnvVar,
			Placeholder: ph,
			Secret:      val,
			Hosts:       sw.Hosts,
			Header:      sw.Header,
			Format:      sw.Format,
		})
		placeholders[sw.EnvVar] = ph
	}
	return bindings, placeholders, nil
}

func (a *appRuntime) pushKeys(ctx context.Context, sandbox string) error {
	return a.pushKeysWithPlaceholders(ctx, sandbox, nil)
}

func (a *appRuntime) pushKeysWithPlaceholders(ctx context.Context, sandbox string, placeholders map[string]string) error {
	lookup := a.Getenv
	if len(placeholders) > 0 {
		orig := a.Getenv
		lookup = func(k string) string {
			if ph, ok := placeholders[k]; ok {
				return ph
			}
			if orig != nil {
				return orig(k)
			}
			return ""
		}
	}
	vars := append([]string(nil), msb.DefaultPassthroughEnvVars...)
	seen := make(map[string]bool, len(vars))
	for _, v := range vars {
		seen[v] = true
	}
	for k := range placeholders {
		if !seen[k] {
			vars = append(vars, k)
			seen[k] = true
		}
	}
	script, count := msb.FormatEnvExports(lookup, vars)
	writeCmd := fmt.Sprintf(
		"[ ! -L /home/agent ] || { echo 'agbox rejects symlinked /home/agent' >&2; exit 1; }; rm -f %s && umask 077 && cat > %s && chmod 0600 %s",
		config.GuestKeysFile, config.GuestKeysFile, config.GuestKeysFile,
	)
	execArgs := msb.BuildExecArgs(msb.ExecCmdOpts{
		Sandbox: sandbox,
		User:    config.GuestUser,
		Command: []string{"sh", "-c", writeCmd},
	})
	res, err := a.MSB.Run(ctx, msb.CommandRequest{
		Args:  execArgs,
		Stdin: strings.NewReader(script),
	})
	if err != nil {
		return formatMSBError("stream environment secrets into "+sandbox, res, err)
	}
	if count > 0 {
		a.logf("Streamed %d environment secret(s) into %s.", count, config.GuestKeysFile)
	}
	return nil
}

func (a *appRuntime) execSession(ctx context.Context, sandbox string, meta config.RunMeta, willDetach bool, probe bool, supervised bool) (bool, error) {
	workDir := sessionWorkDir(meta.Shares)
	envFlags := msb.GuestEnvFlags()

	switch meta.Mode {
	case config.RunModeCmd:
		inner := fmt.Sprintf("%s cd %s && exec sh -c %s", msb.KeyLoaderPrefix, msb.ShellQuote(workDir), msb.ShellQuote(meta.Cmd))
		noStdin := supervised || a.cmdNeedsNoStdin()
		execArgs := msb.BuildExecArgs(msb.ExecCmdOpts{
			Sandbox: sandbox,
			User:    config.GuestUser,
			Stream:  true,
			NoStdin: noStdin,
			Env:     envFlags,
			Command: []string{"sh", "-c", inner},
		})
		if supervised {
			return a.superviseCmd(ctx, sandbox, execArgs)
		}
		res, err := a.MSB.Run(ctx, msb.CommandRequest{
			Args:        execArgs,
			Stdin:       a.Stdin,
			Stdout:      a.Stdout,
			Stderr:      a.Stderr,
			Interactive: true,
		})
		return true, wrapPassthroughExit(res, err)

	case config.RunModeRemoteControl:
		startInner := fmt.Sprintf(
			"%s cd %s && agy remote-control start --name %s",
			msb.KeyLoaderPrefix, msb.ShellQuote(workDir), msb.ShellQuote(sandbox),
		)
		startArgs := msb.BuildExecArgs(msb.ExecCmdOpts{
			Sandbox: sandbox,
			User:    config.GuestUser,
			Stream:  true,
			NoStdin: true,
			Env:     envFlags,
			Command: []string{"sh", "-c", startInner},
		})
		startRes, err := a.MSB.Run(ctx, msb.CommandRequest{
			Args:   startArgs,
			Stdout: a.Stdout,
			Stderr: a.Stderr,
		})
		if err != nil {
			return false, formatMSBError("start Antigravity Remote Control", startRes, err)
		}
		statusInner := fmt.Sprintf("%s cd %s && agy remote-control status", msb.KeyLoaderPrefix, msb.ShellQuote(workDir))
		statusArgs := msb.BuildExecArgs(msb.ExecCmdOpts{
			Sandbox: sandbox,
			User:    config.GuestUser,
			Stream:  true,
			NoStdin: true,
			Env:     envFlags,
			Command: []string{"sh", "-c", statusInner},
		})
		statusRes, statusErr := a.MSB.Run(ctx, msb.CommandRequest{
			Args:   statusArgs,
			Stdout: a.Stdout,
			Stderr: a.Stderr,
		})
		a.outln("[agbox] Antigravity Remote Control active: https://antigravity.google.com")
		if supervised {
			initialHealthy := isRemoteControlStatusHealthy(statusRes.Stdout, statusRes.Stderr, statusErr)
			return a.superviseRemoteControl(ctx, sandbox, workDir, envFlags, initialHealthy)
		}
		a.outf("[agbox] Suspend: agbox suspend %s | Stop: agbox stop %s\n", sandbox, sandbox)
		return true, nil

	case config.RunModeServe:
		serveCmd := fmt.Sprintf(
			"%s cd %s && exec opencode serve --hostname 0.0.0.0 --port %d",
			msb.KeyLoaderPrefix, msb.ShellQuote(workDir), config.GuestPort,
		)
		if supervised {
			if a.Getenv == nil || a.Getenv("OPENCODE_SERVER_PASSWORD") == "" {
				a.warnf("Loopback TCP (127.0.0.1:%d) accepts connections from any local user on this host. Set OPENCODE_SERVER_PASSWORD in the service env file on multi-user systems.", meta.Port)
			}
			a.outf("[agbox] OpenCode web UI: http://127.0.0.1:%d\n", meta.Port)
			execArgs := msb.BuildExecArgs(msb.ExecCmdOpts{
				Sandbox: sandbox,
				User:    config.GuestUser,
				Stream:  true,
				NoStdin: true,
				Env:     envFlags,
				Command: []string{"sh", "-c", serveCmd},
			})
			return a.superviseServe(ctx, sandbox, meta.Port, execArgs)
		}
		if willDetach || probe {
			bgCmd := fmt.Sprintf(
				"%s cd %s && nohup opencode serve --hostname 0.0.0.0 --port %d </dev/null >/tmp/agbox-serve.log 2>&1 & pid=$!; sleep 1; kill -0 \"$pid\"",
				msb.KeyLoaderPrefix, msb.ShellQuote(workDir), config.GuestPort,
			)
			execArgs := msb.BuildExecArgs(msb.ExecCmdOpts{
				Sandbox: sandbox,
				User:    config.GuestUser,
				Stream:  true,
				NoStdin: true,
				Env:     envFlags,
				Command: []string{"sh", "-c", bgCmd},
			})
			res, err := a.MSB.Run(ctx, msb.CommandRequest{Args: execArgs})
			if err != nil {
				return false, formatMSBError("start opencode serve", res, err)
			}
			waitFn := a.WaitServeUI
			if waitFn == nil {
				waitFn = a.defaultWaitServeUI
			}
			if !waitFn(ctx, meta.Port, sandbox) {
				// Ignore log read errors because the serve readiness timeout already returns an error.
				logRes, _ := a.runGuestRootScript(ctx, sandbox, "read serve log", "sh", "tail -n 30 /tmp/agbox-serve.log 2>/dev/null || true")
				detail := strings.TrimSpace(logRes.Stdout)
				if detail != "" {
					return false, fmt.Errorf("opencode serve did not answer on http://127.0.0.1:%d (%s)", meta.Port, detail)
				}
				return false, fmt.Errorf("opencode serve did not answer on http://127.0.0.1:%d", meta.Port)
			}
			if probe {
				a.outf("[agbox] OpenCode web UI: http://127.0.0.1:%d\n", meta.Port)
				a.outf("[agbox] --probe: UI verified at http://127.0.0.1:%d.\n", meta.Port)
				return true, nil
			}
			if a.Getenv == nil || a.Getenv("OPENCODE_SERVER_PASSWORD") == "" {
				a.warnf("Loopback TCP (127.0.0.1:%d) accepts connections from any local user on this host. Set OPENCODE_SERVER_PASSWORD before 'agbox run --serve' on multi-user systems.", meta.Port)
			}
			a.outf("[agbox] OpenCode web UI: http://127.0.0.1:%d\n", meta.Port)
			a.outf("[agbox] Suspend: agbox suspend %s | Stop: agbox stop %s\n", sandbox, sandbox)
			return true, nil
		}

		if a.Getenv == nil || a.Getenv("OPENCODE_SERVER_PASSWORD") == "" {
			a.warnf("Loopback TCP (127.0.0.1:%d) accepts connections from any local user on this host. Set OPENCODE_SERVER_PASSWORD before 'agbox run --serve' on multi-user systems.", meta.Port)
		}
		a.outf("[agbox] OpenCode web UI: http://127.0.0.1:%d\n", meta.Port)
		if meta.Persist {
			a.outf("[agbox] Press Ctrl-C to stop and persist %s.\n", sandbox)
		} else {
			a.outln("[agbox] Press Ctrl-C to stop and delete this sandbox.")
		}
		execArgs := msb.BuildExecArgs(msb.ExecCmdOpts{
			Sandbox: sandbox,
			TTY:     true,
			User:    config.GuestUser,
			Env:     envFlags,
			Command: []string{"sh", "-c", serveCmd},
		})
		res, err := a.MSB.Run(ctx, msb.CommandRequest{
			Args:        execArgs,
			Interactive: true,
		})
		return true, wrapPassthroughExit(res, err)

	default:
		inner := fmt.Sprintf("%s cd %s && exec %s", msb.KeyLoaderPrefix, msb.ShellQuote(workDir), buildTUIInvokeCommand(meta))
		execArgs := msb.BuildExecArgs(msb.ExecCmdOpts{
			Sandbox: sandbox,
			TTY:     true,
			User:    config.GuestUser,
			Env:     envFlags,
			Command: []string{"sh", "-c", inner},
		})
		res, err := a.MSB.Run(ctx, msb.CommandRequest{
			Args:        execArgs,
			Interactive: true,
		})
		return true, wrapPassthroughExit(res, err)
	}
}

func newServeProbeClient() *http.Client {
	return &http.Client{
		Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (a *appRuntime) probeServeUIWithClient(ctx context.Context, client *http.Client, port int) bool {
	url := fmt.Sprintf("http://127.0.0.1:%d/doc", port)
	user := "opencode"
	pass := ""
	if a.Getenv != nil {
		user = defaultStr(a.Getenv("OPENCODE_SERVER_USERNAME"), "opencode")
		pass = a.Getenv("OPENCODE_SERVER_PASSWORD")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false
	}
	if pass != "" {
		req.SetBasicAuth(user, pass)
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	// Ignore close error after reading the HTTP status code.
	_ = resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}

func (a *appRuntime) defaultProbeServeUI(ctx context.Context, port int) bool {
	client := a.serveProbeClient
	if client == nil {
		client = newServeProbeClient()
	}
	return a.probeServeUIWithClient(ctx, client, port)
}

func (a *appRuntime) defaultWaitServeUI(ctx context.Context, port int, sandbox string) bool {
	waitCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()

	probeFn := a.ProbeServeUI
	if probeFn == nil {
		client := a.serveProbeClient
		if client == nil {
			client = newServeProbeClient()
		}
		probeFn = func(pCtx context.Context, p int) bool {
			return a.probeServeUIWithClient(pCtx, client, p)
		}
	}

	for waitCtx.Err() == nil {
		if probeFn(waitCtx, port) {
			return true
		}
		if a.MSB != nil {
			if _, pErr := a.MSB.Run(waitCtx, msb.CommandRequest{Args: []string{"ping", sandbox}}); pErr != nil {
				return false
			}
		}
		timer := time.NewTimer(time.Second)
		select {
		case <-waitCtx.Done():
			timer.Stop()
			return false
		case <-timer.C:
		}
	}
	return false
}

func (a *appRuntime) sharePolicy(readOnly bool) pathsec.Policy {
	return pathsec.Policy{
		HomeReal:         a.Env.HomeReal,
		AllowOutsideHome: a.Env.AllowOutsideHome,
		ReadOnly:         readOnly,
		Blocklist:        pathsec.DefaultBlocklist(a.Env.HomeReal, a.Env.DataDir, a.Env.MSBHome),
		VCSNames:         pathsec.DefaultVCSNames(),
	}
}

func (a *appRuntime) resolveRunShareTargets(opts runOpts) ([]pathsec.ShareTarget, error) {
	allRaw := make([]string, 0, len(opts.ShareSpecs)+len(opts.Paths))
	allRaw = append(allRaw, opts.ShareSpecs...)
	allRaw = append(allRaw, opts.Paths...)
	if len(allRaw) == 0 {
		return nil, nil
	}
	specs := make([]pathsec.ShareSpec, 0, len(allRaw))
	for _, raw := range allRaw {
		if raw == "" {
			return nil, errors.New("share path must not be empty")
		}
		sp, err := pathsec.ParseShareSpec(raw)
		if err != nil {
			return nil, err
		}
		specs = append(specs, sp)
	}
	if len(specs) == 0 {
		return nil, nil
	}
	return pathsec.ResolveShareSpecs(specs, pathsec.ResolveOpts{
		Policy:     a.sharePolicy(opts.ReadOnly),
		DefaultRO:  opts.ReadOnly,
		LockRO:     opts.LockAccess,
		DefaultVCS: opts.DefaultVCS,
		LockVCS:    opts.LockVCS,
	})
}

func isSafeGuestShareName(name string) bool {
	_, err := pathsec.ValidateGuestAlias(name)
	return err == nil
}

func summarizeShareModes(shares []config.ShareRecord) string {
	if len(shares) == 0 {
		return "no host shares"
	}
	roCount := 0
	rwCount := 0
	maskCount := 0
	vcsCount := 0
	hooksCount := 0
	for _, sh := range shares {
		if sh.ReadOnly {
			roCount++
		} else {
			rwCount++
		}
		switch sh.EffectiveVCSPolicy() {
		case config.VCSAllow:
			vcsCount++
		case config.VCSAllowHooks:
			hooksCount++
		default:
			maskCount++
		}
	}
	var parts []string
	switch {
	case roCount > 0 && rwCount == 0:
		parts = append(parts, "ro")
	case rwCount > 0 && roCount == 0:
		parts = append(parts, "rw")
	default:
		parts = append(parts, fmt.Sprintf("%d rw/%d ro", rwCount, roCount))
	}
	switch {
	case vcsCount == 0 && hooksCount == 0:
		parts = append(parts, "VCS masked")
	case maskCount == 0 && hooksCount == 0:
		parts = append(parts, "VCS allowed (hooks ro)")
	case maskCount == 0 && vcsCount == 0:
		parts = append(parts, "VCS + hooks")
	default:
		parts = append(parts, fmt.Sprintf("vcs:%d mask/%d ro-hooks/%d rw-hooks", maskCount, vcsCount, hooksCount))
	}
	return strings.Join(parts, ", ")
}

func pickFreeLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer func() {
		// Ignore close error because the OS already assigned the ephemeral port.
		_ = ln.Close()
	}()
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || addr.Port <= 0 {
		return 0, errors.New("unexpected listener address")
	}
	return addr.Port, nil
}

func supportsUserXattr(path string, _ bool) bool {
	var buf [1]byte
	_, err := unix.Getxattr(path, "user.agbox.probe", buf[:])
	return !errors.Is(err, unix.ENOTSUP) && !errors.Is(err, unix.EOPNOTSUPP)
}
