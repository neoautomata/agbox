package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"agbox/internal/config"
	"agbox/internal/msb"
	"agbox/internal/pathsec"
	"agbox/internal/persist"
	"agbox/internal/service"
	"agbox/internal/vcsfuse"
)

type serviceSetOpts struct {
	AllowRoot       bool
	Name            string
	Restart         bool
	Recreate        bool
	HasAnyChange    bool
	SetCPUs         bool
	CPUs            string
	SetMemory       bool
	Memory          string
	AddShares       []string
	RemoveShares    []string
	SetShares       []string
	ClearShares     bool
	SetRemote       bool
	Remote          bool
	NoRemote        bool
	SetShareHub     bool
	ShareHub        bool
	NoShareHub      bool
	SetProxy        bool
	Proxy           bool
	NoProxy         bool
	SetProxyPolicy  bool
	ProxyPolicy     string
	SetProxyOptIn   bool
	ProxyOptIn      bool
	SetNet          bool
	NoNet           bool
	NetSpecs        []string
	SetMaskMode     bool
	MaskMode        config.MaskMode
	SetDefaultVCS   bool
	DefaultVCS      config.VCSPolicy
	SetReadOnly     bool
	ReadOnly        bool
	SetPort         bool
	Port            int
	SetCmd          bool
	Cmd             string
	SetAgent        bool
	Agent           string
	SetEnvFile      bool
	EnvFile         string
	SetNoAuth       bool
	NoAuth          bool
	SetNoSkills     bool
	NoSkills        bool
	SetNoRules      bool
	NoRules         bool
	SetNoAgentCache bool
	NoAgentCache    bool
}

func parseServiceShowArgs(opts serviceOpts, args []string) (serviceOpts, error) {
	var pos []string
	for _, a := range args {
		switch a {
		case "-h", "--help":
			return serviceOpts{}, errHelp
		case "--allow-root":
			opts.AllowRoot = true
		default:
			if strings.HasPrefix(a, "-") {
				return serviceOpts{}, fmt.Errorf("unknown service show option: %s", a)
			}
			pos = append(pos, a)
		}
	}
	if len(pos) != 1 {
		return serviceOpts{}, errors.New("usage: agbox service show <name>")
	}
	validName, err := service.ValidateName(pos[0])
	if err != nil {
		return serviceOpts{}, err
	}
	opts.Name = validName
	return opts, nil
}

func parseServiceSetArgs(opts serviceOpts, args []string) (serviceOpts, error) {
	set := serviceSetOpts{AllowRoot: opts.AllowRoot}
	var pos []string

	sawAccess := false
	sawVCS := false
	sawRemote := false
	sawShareHub := false
	sawProxy := false
	sawProxyPolicy := false
	sawProxyOptIn := false
	sawNet := false
	sawClearNet := false
	sawEnvFile := false
	sawAuth := false
	sawSkills := false
	sawRules := false
	sawAgentCache := false

	for i := 0; i < len(args); i++ {
		if val, ok, err := consumeFlagValue(args, &i, "--cpus"); ok {
			if err != nil {
				return serviceOpts{}, errors.New("--cpus requires a positive integer or 'default'")
			}
			if set.SetCPUs {
				return serviceOpts{}, errors.New("duplicate --cpus flag")
			}
			if strings.EqualFold(val, "default") || val == "" {
				set.CPUs = ""
			} else {
				n, nErr := strconv.Atoi(val)
				if nErr != nil || !isDigits(val) || n < 1 {
					return serviceOpts{}, errors.New("--cpus must be a positive integer or 'default'")
				}
				set.CPUs = strconv.Itoa(n)
			}
			set.SetCPUs = true
			set.HasAnyChange = true
			continue
		}
		if val, ok, err := consumeFlagValue(args, &i, "--memory"); ok {
			if err != nil {
				return serviceOpts{}, errors.New("--memory requires a size (for example, 8G) or 'default'")
			}
			if set.SetMemory {
				return serviceOpts{}, errors.New("duplicate --memory flag")
			}
			if strings.EqualFold(val, "default") || val == "" {
				set.Memory = ""
			} else {
				if !config.IsValidSizeSpec(val) {
					return serviceOpts{}, fmt.Errorf("invalid --memory %q: expected a positive size in M or G or 'default'", val)
				}
				set.Memory = strings.ToUpper(val)
			}
			set.SetMemory = true
			set.HasAnyChange = true
			continue
		}
		if val, ok, err := consumeFlagValue(args, &i, "--add-share"); ok {
			if err != nil || strings.TrimSpace(val) == "" {
				return serviceOpts{}, errors.New("--add-share requires a PATH[:OPTS] value")
			}
			set.AddShares = append(set.AddShares, val)
			set.HasAnyChange = true
			continue
		}
		if val, ok, err := consumeFlagValue(args, &i, "--rm-share"); ok {
			if err != nil || strings.TrimSpace(val) == "" {
				return serviceOpts{}, errors.New("--rm-share requires a guest share name or host path")
			}
			set.RemoveShares = append(set.RemoveShares, val)
			set.HasAnyChange = true
			continue
		}
		if val, ok, err := consumeFlagValue(args, &i, "--set-share"); ok {
			if err != nil || strings.TrimSpace(val) == "" {
				return serviceOpts{}, errors.New("--set-share requires a NAME_OR_PATH:OPTS value")
			}
			set.SetShares = append(set.SetShares, val)
			set.HasAnyChange = true
			continue
		}
		if val, ok, err := consumeFlagValue(args, &i, "--proxy-policy"); ok {
			if err != nil || strings.TrimSpace(val) == "" {
				return serviceOpts{}, errors.New("--proxy-policy requires a file path")
			}
			if sawProxyPolicy {
				return serviceOpts{}, errors.New("conflicting or duplicate --proxy-policy flag")
			}
			sawProxyPolicy = true
			set.SetProxyPolicy = true
			set.ProxyPolicy = val
			set.HasAnyChange = true
			continue
		}
		if val, ok, err := consumeFlagValue(args, &i, "--net", "--net-rule"); ok {
			if err != nil || strings.TrimSpace(val) == "" {
				return serviceOpts{}, errors.New("--net requires a profile or rule value")
			}
			if set.NoNet {
				return serviceOpts{}, errors.New("conflicting options: cannot combine --no-net and --net")
			}
			if sawClearNet {
				return serviceOpts{}, errors.New("conflicting network flags")
			}
			sawNet = true
			set.SetNet = true
			set.NetSpecs = append(set.NetSpecs, val)
			set.HasAnyChange = true
			continue
		}
		if val, ok, err := consumeFlagValue(args, &i, "--port"); ok {
			if err != nil {
				return serviceOpts{}, errors.New("--port requires a TCP port number (1-65535)")
			}
			if set.SetPort {
				return serviceOpts{}, errors.New("duplicate --port flag")
			}
			p, pErr := strconv.Atoi(val)
			if pErr != nil || !isDigits(val) || p < 1 || p > 65535 {
				return serviceOpts{}, errors.New("--port must be an integer between 1 and 65535")
			}
			set.SetPort = true
			set.Port = p
			set.HasAnyChange = true
			continue
		}
		if val, ok, err := consumeFlagValue(args, &i, "--cmd"); ok {
			if err != nil || strings.TrimSpace(val) == "" {
				return serviceOpts{}, errors.New("--cmd requires a non-empty command string")
			}
			if set.SetCmd {
				return serviceOpts{}, errors.New("duplicate --cmd flag")
			}
			set.SetCmd = true
			set.Cmd = val
			set.HasAnyChange = true
			continue
		}
		if val, ok, err := consumeFlagValue(args, &i, "--agent"); ok {
			if err != nil {
				return serviceOpts{}, errors.New("--agent requires opencode or antigravity")
			}
			if set.SetAgent {
				return serviceOpts{}, errors.New("duplicate --agent flag")
			}
			if val != "opencode" && val != "antigravity" {
				return serviceOpts{}, fmt.Errorf("invalid --agent %q (expected opencode or antigravity)", val)
			}
			set.SetAgent = true
			set.Agent = val
			set.HasAnyChange = true
			continue
		}
		if val, ok, err := consumeFlagValue(args, &i, "--env-file"); ok {
			if err != nil || strings.TrimSpace(val) == "" {
				return serviceOpts{}, errors.New("--env-file requires a file path")
			}
			if sawEnvFile {
				return serviceOpts{}, errors.New("conflicting or duplicate --env-file flag")
			}
			sawEnvFile = true
			set.SetEnvFile = true
			set.EnvFile = val
			set.HasAnyChange = true
			continue
		}

		a := args[i]
		switch a {
		case "-h", "--help":
			return serviceOpts{}, errHelp
		case "--allow-root":
			set.AllowRoot = true
		case "--restart":
			set.Restart = true
		case "--recreate":
			set.Recreate = true
		case "--clear-shares":
			set.ClearShares = true
			set.HasAnyChange = true
		case "--remote":
			if sawRemote && set.NoRemote {
				return serviceOpts{}, errors.New("conflicting options: cannot combine --remote and --no-remote")
			}
			sawRemote = true
			set.SetRemote = true
			set.Remote = true
			set.NoRemote = false
			set.HasAnyChange = true
		case "--no-remote":
			if sawRemote && set.Remote {
				return serviceOpts{}, errors.New("conflicting options: cannot combine --remote and --no-remote")
			}
			sawRemote = true
			set.SetRemote = true
			set.Remote = false
			set.NoRemote = true
			set.HasAnyChange = true
		case "--share-hub":
			if sawShareHub && set.NoShareHub {
				return serviceOpts{}, errors.New("conflicting options: cannot combine --share-hub and --no-share-hub")
			}
			sawShareHub = true
			set.SetShareHub = true
			set.ShareHub = true
			set.NoShareHub = false
			set.HasAnyChange = true
		case "--no-share-hub":
			if sawShareHub && set.ShareHub {
				return serviceOpts{}, errors.New("conflicting options: cannot combine --share-hub and --no-share-hub")
			}
			sawShareHub = true
			set.SetShareHub = true
			set.ShareHub = false
			set.NoShareHub = true
			set.HasAnyChange = true
		case "--proxy":
			if sawProxy && set.NoProxy {
				return serviceOpts{}, errors.New("conflicting options: cannot combine --proxy and --no-proxy")
			}
			sawProxy = true
			set.SetProxy = true
			set.Proxy = true
			set.NoProxy = false
			set.HasAnyChange = true
		case "--no-proxy":
			if sawProxy && set.Proxy {
				return serviceOpts{}, errors.New("conflicting options: cannot combine --proxy and --no-proxy")
			}
			sawProxy = true
			set.SetProxy = true
			set.Proxy = false
			set.NoProxy = true
			set.HasAnyChange = true
		case "--clear-proxy-policy":
			if sawProxyPolicy {
				return serviceOpts{}, errors.New("conflicting or duplicate --proxy-policy flag")
			}
			sawProxyPolicy = true
			set.SetProxyPolicy = true
			set.ProxyPolicy = ""
			set.HasAnyChange = true
		case "--proxy-opt-in":
			if sawProxyOptIn && !set.ProxyOptIn {
				return serviceOpts{}, errors.New("conflicting options: cannot combine --proxy-opt-in and --no-proxy-opt-in")
			}
			sawProxyOptIn = true
			set.SetProxyOptIn = true
			set.ProxyOptIn = true
			set.HasAnyChange = true
		case "--no-proxy-opt-in":
			if sawProxyOptIn && set.ProxyOptIn {
				return serviceOpts{}, errors.New("conflicting options: cannot combine --proxy-opt-in and --no-proxy-opt-in")
			}
			sawProxyOptIn = true
			set.SetProxyOptIn = true
			set.ProxyOptIn = false
			set.HasAnyChange = true
		case "--no-net":
			if sawNet && !set.NoNet {
				return serviceOpts{}, errors.New("conflicting options: cannot combine --no-net and --net")
			}
			sawNet = true
			set.SetNet = true
			set.NoNet = true
			set.NetSpecs = nil
			set.HasAnyChange = true
		case "--clear-net":
			if sawNet {
				return serviceOpts{}, errors.New("conflicting network flags")
			}
			sawClearNet = true
			sawNet = true
			set.SetNet = true
			set.NoNet = false
			set.NetSpecs = nil
			set.HasAnyChange = true
		case "--ro":
			if sawAccess && !set.ReadOnly {
				return serviceOpts{}, errors.New("conflicting options: cannot combine --ro and --rw")
			}
			sawAccess = true
			set.SetReadOnly = true
			set.ReadOnly = true
			set.HasAnyChange = true
		case "--rw":
			if sawAccess && set.ReadOnly {
				return serviceOpts{}, errors.New("conflicting options: cannot combine --ro and --rw")
			}
			sawAccess = true
			set.SetReadOnly = true
			set.ReadOnly = false
			set.HasAnyChange = true
		case "--mask-vcs":
			if sawVCS && (set.MaskMode == config.MaskOff || (set.SetDefaultVCS && set.DefaultVCS != config.VCSMask)) {
				return serviceOpts{}, errors.New("conflicting VCS flags")
			}
			sawVCS = true
			set.SetMaskMode = true
			set.MaskMode = config.MaskStrict
			set.SetDefaultVCS = true
			set.DefaultVCS = config.VCSMask
			set.HasAnyChange = true
		case "--vcs":
			if sawVCS && (set.MaskMode == config.MaskOff || (set.SetDefaultVCS && set.DefaultVCS != config.VCSAllow)) {
				return serviceOpts{}, errors.New("conflicting VCS flags")
			}
			sawVCS = true
			set.SetMaskMode = true
			set.MaskMode = config.MaskStrict
			set.SetDefaultVCS = true
			set.DefaultVCS = config.VCSAllow
			set.HasAnyChange = true
		case "--vcs-hooks":
			if sawVCS && (set.MaskMode == config.MaskOff || (set.SetDefaultVCS && set.DefaultVCS != config.VCSAllowHooks)) {
				return serviceOpts{}, errors.New("conflicting VCS flags")
			}
			sawVCS = true
			set.SetMaskMode = true
			set.MaskMode = config.MaskStrict
			set.SetDefaultVCS = true
			set.DefaultVCS = config.VCSAllowHooks
			set.HasAnyChange = true
		case "--no-mask":
			if sawVCS && set.MaskMode != config.MaskOff {
				return serviceOpts{}, errors.New("conflicting VCS flags")
			}
			sawVCS = true
			set.SetMaskMode = true
			set.MaskMode = config.MaskOff
			set.HasAnyChange = true
		case "--clear-env-file":
			if sawEnvFile {
				return serviceOpts{}, errors.New("conflicting or duplicate --env-file flag")
			}
			sawEnvFile = true
			set.SetEnvFile = true
			set.EnvFile = ""
			set.HasAnyChange = true
		case "--auth":
			if sawAuth && set.NoAuth {
				return serviceOpts{}, errors.New("conflicting options: cannot combine --auth and --no-auth")
			}
			sawAuth = true
			set.SetNoAuth = true
			set.NoAuth = false
			set.HasAnyChange = true
		case "--no-auth":
			if sawAuth && !set.NoAuth {
				return serviceOpts{}, errors.New("conflicting options: cannot combine --auth and --no-auth")
			}
			sawAuth = true
			set.SetNoAuth = true
			set.NoAuth = true
			set.HasAnyChange = true
		case "--skills":
			if sawSkills && set.NoSkills {
				return serviceOpts{}, errors.New("conflicting options: cannot combine --skills and --no-skills")
			}
			sawSkills = true
			set.SetNoSkills = true
			set.NoSkills = false
			set.HasAnyChange = true
		case "--no-skills":
			if sawSkills && !set.NoSkills {
				return serviceOpts{}, errors.New("conflicting options: cannot combine --skills and --no-skills")
			}
			sawSkills = true
			set.SetNoSkills = true
			set.NoSkills = true
			set.HasAnyChange = true
		case "--rules":
			if sawRules && set.NoRules {
				return serviceOpts{}, errors.New("conflicting options: cannot combine --rules and --no-rules")
			}
			sawRules = true
			set.SetNoRules = true
			set.NoRules = false
			set.HasAnyChange = true
		case "--no-rules":
			if sawRules && !set.NoRules {
				return serviceOpts{}, errors.New("conflicting options: cannot combine --rules and --no-rules")
			}
			sawRules = true
			set.SetNoRules = true
			set.NoRules = true
			set.HasAnyChange = true
		case "--agent-cache":
			if sawAgentCache && set.NoAgentCache {
				return serviceOpts{}, errors.New("conflicting options: cannot combine --agent-cache and --no-agent-cache")
			}
			sawAgentCache = true
			set.SetNoAgentCache = true
			set.NoAgentCache = false
			set.HasAnyChange = true
		case "--no-agent-cache":
			if sawAgentCache && !set.NoAgentCache {
				return serviceOpts{}, errors.New("conflicting options: cannot combine --agent-cache and --no-agent-cache")
			}
			sawAgentCache = true
			set.SetNoAgentCache = true
			set.NoAgentCache = true
			set.HasAnyChange = true
		default:
			if strings.HasPrefix(a, "-") {
				return serviceOpts{}, fmt.Errorf("unknown service set option: %s", a)
			}
			pos = append(pos, a)
		}
	}

	if len(pos) != 1 {
		return serviceOpts{}, errors.New("usage: agbox service set <name> [options...]")
	}
	validName, err := service.ValidateName(pos[0])
	if err != nil {
		return serviceOpts{}, err
	}
	if set.ClearShares && (len(set.AddShares) > 0 || len(set.RemoveShares) > 0 || len(set.SetShares) > 0) {
		return serviceOpts{}, errors.New("conflicting options: cannot combine --clear-shares with --add-share, --rm-share, or --set-share")
	}
	if set.SetProxy && set.NoProxy && ((set.SetProxyPolicy && set.ProxyPolicy != "") || (set.SetProxyOptIn && set.ProxyOptIn)) {
		return serviceOpts{}, errors.New("conflicting options: cannot combine --no-proxy with --proxy-policy or --proxy-opt-in")
	}
	if set.SetMaskMode && set.MaskMode == config.MaskOff && set.SetShareHub && set.ShareHub {
		return serviceOpts{}, errors.New("conflicting options: cannot combine --no-mask and --share-hub")
	}
	if !set.HasAnyChange && !set.Recreate {
		return serviceOpts{}, errors.New("specify at least one setting to change (run 'agbox service --help')")
	}
	set.Name = validName
	opts.AllowRoot = set.AllowRoot
	opts.Name = validName
	opts.Set = &set
	return opts, nil
}

func profileSettingsFromSpec(spec service.Spec) *persist.ProfileSettings {
	return &persist.ProfileSettings{
		CPUs:         spec.CPUs,
		Memory:       spec.Memory,
		Shares:       append([]string(nil), spec.Shares...),
		ShareHub:     spec.ShareHub,
		NoShareHub:   spec.NoShareHub,
		ReadOnly:     spec.ReadOnly,
		DefaultVCS:   spec.DefaultVCS,
		MaskMode:     spec.MaskMode,
		NoNet:        spec.NoNet,
		NetSpecs:     append([]string(nil), spec.NetSpecs...),
		Remote:       spec.Remote,
		NoRemote:     spec.NoRemote,
		Proxy:        spec.Proxy,
		NoProxy:      spec.NoProxy,
		ProxyPolicy:  spec.ProxyPolicy,
		ProxyOptIn:   spec.ProxyOptIn,
		NoAuth:       spec.NoAuth,
		NoSkills:     spec.NoSkills,
		NoRules:      spec.NoRules,
		NoAgentCache: spec.NoAgentCache,
	}
}

func applyProfileSettingsToSpec(spec service.Spec, ps *persist.ProfileSettings) service.Spec {
	if ps == nil {
		return spec
	}
	spec.CPUs = ps.CPUs
	spec.Memory = ps.Memory
	spec.Shares = append([]string(nil), ps.Shares...)
	spec.ShareHub = ps.ShareHub
	spec.NoShareHub = ps.NoShareHub
	spec.ReadOnly = ps.ReadOnly
	spec.DefaultVCS = ps.DefaultVCS
	spec.MaskMode = ps.MaskMode
	spec.NoNet = ps.NoNet
	spec.NetSpecs = append([]string(nil), ps.NetSpecs...)
	spec.Remote = ps.Remote
	spec.NoRemote = ps.NoRemote
	spec.Proxy = ps.Proxy
	spec.NoProxy = ps.NoProxy
	spec.ProxyPolicy = ps.ProxyPolicy
	spec.ProxyOptIn = ps.ProxyOptIn
	spec.NoAuth = ps.NoAuth
	spec.NoSkills = ps.NoSkills
	spec.NoRules = ps.NoRules
	spec.NoAgentCache = ps.NoAgentCache
	return spec
}

func canonicalSharesFromRecords(records []config.ShareRecord, maskMode config.MaskMode, defaultRO bool) []string {
	out := make([]string, 0, len(records))
	for _, rec := range records {
		mods := []string{shareAccessMode(rec.EffectiveReadOnly(defaultRO))}
		if maskMode != config.MaskOff && rec.IsDir {
			mods = append(mods, string(rec.EffectiveVCSPolicy()))
		}
		if rec.GuestName != "" {
			mods = append(mods, "as="+rec.GuestName)
		}
		out = append(out, fmt.Sprintf("%s:%s", rec.HostPath, strings.Join(mods, ",")))
	}
	return out
}

// effectiveServiceSpec resolves runtime settings from profile or persist state when present.
func (a *appRuntime) effectiveServiceSpec(spec service.Spec) (service.Spec, string, *config.RunMeta, error) {
	source := "service spec"
	var persistMeta *config.RunMeta

	if spec.Profile != "" {
		pm, err := persist.LoadProfileMeta(a.Env.DataDir, spec.Profile)
		if err != nil {
			if !os.IsNotExist(err) {
				return service.Spec{}, "", nil, fmt.Errorf("load profile %q: %w", spec.Profile, err)
			}
		} else if pm.Settings != nil {
			spec = applyProfileSettingsToSpec(spec, pm.Settings)
			source = fmt.Sprintf("profile (%s)", spec.Profile)
		}
	}

	if spec.Persist {
		sandbox := formatRunSandboxName(spec.Name, 0)
		if dirID, err := runDirIDFromSandbox(sandbox); err == nil {
			runDir := filepath.Join(a.Env.DataDir, "run", dirID)
			suspPath := filepath.Join(runDir, "suspended")
			metaPath := filepath.Join(runDir, "run.meta")
			var meta config.RunMeta
			loaded := false
			if hasMarker(suspPath) {
				if m, mErr := config.LoadRunMeta(suspPath); mErr == nil && m.Sandbox == sandbox {
					meta = m
					loaded = true
				}
			}
			if !loaded {
				if m, mErr := config.LoadRunMeta(metaPath); mErr == nil && m.Sandbox == sandbox {
					meta = m
					loaded = true
				}
			}
			if loaded {
				persistMeta = &meta
				source = fmt.Sprintf("persist (%s)", sandbox)
				rawNoProxy := spec.NoProxy
				maskMode := meta.MaskMode
				if maskMode == "" {
					maskMode = spec.MaskMode
				}
				if maskMode == "" {
					maskMode = config.MaskStrict
				}
				defaultVCS := spec.DefaultVCS
				if defaultVCS == "" {
					defaultVCS = config.VCSMask
				}
				spec.MaskMode = maskMode
				spec.ReadOnly = meta.ReadOnly
				spec.DefaultVCS = defaultVCS
				spec.Shares = canonicalSharesFromRecords(meta.Shares, maskMode, meta.ReadOnly)
				spec.ShareHub = meta.WorkspaceHub
				spec.NoShareHub = !meta.WorkspaceHub && maskMode != config.MaskOff
				spec.Remote = meta.RemoteBridge
				spec.NoRemote = meta.NoRemote
				spec.Proxy = meta.ProxyBridge
				if meta.ProxyBridge {
					spec.NoProxy = false
				} else {
					spec.NoProxy = rawNoProxy
				}
				spec.ProxyPolicy = meta.ProxyPolicy
				spec.ProxyOptIn = meta.ProxyOptIn
			}
		}
	}

	return spec, source, persistMeta, nil
}

func enabledDisabled(enabled bool) string {
	if enabled {
		return "enabled"
	}
	return "disabled"
}

func (a *appRuntime) serviceShow(_ context.Context, opts serviceOpts) error {
	spec, err := service.LoadSpec(a.Env.DataDir, opts.Name)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("service %q does not exist", opts.Name)
		}
		return err
	}
	eff, source, _, err := a.effectiveServiceSpec(spec)
	if err != nil {
		return err
	}

	c := a.outPalette()
	a.outf("service: %s\n", c.BoldCyan(eff.Name))
	a.outf("unit: agbox@%s.service\n", eff.Name)
	a.outf("state_source: %s\n", c.Dim(source))
	a.outf("mode: %s\n", eff.Mode)
	if eff.Agent != "" {
		a.outf("agent: %s\n", eff.Agent)
	}
	if eff.Port > 0 {
		a.outf("port: %d\n", eff.Port)
	}
	if eff.Cmd != "" {
		a.outf("cmd: %s\n", eff.Cmd)
	}
	a.outf("persist: %t\n", eff.Persist)
	if eff.Profile != "" {
		a.outf("profile: %s\n", eff.Profile)
	}
	if eff.CPUs != "" {
		a.outf("cpus: %s\n", eff.CPUs)
	} else {
		a.outf("cpus: %s (default)\n", a.Env.CPUs)
	}
	if eff.Memory != "" {
		a.outf("memory: %s\n", eff.Memory)
	} else {
		a.outf("memory: %s (default)\n", a.Env.Memory)
	}
	switch {
	case eff.NoNet:
		a.outln("network: none (--no-net)")
	case len(eff.NetSpecs) > 0:
		a.outf("network: %s\n", strings.Join(eff.NetSpecs, ", "))
	default:
		a.outln("network: public (default)")
	}
	maskMode := eff.MaskMode
	if maskMode == "" {
		maskMode = config.MaskStrict
	}
	defaultVCS := eff.DefaultVCS
	if defaultVCS == "" {
		defaultVCS = config.VCSMask
	}
	a.outf("mask_mode: %s\n", maskMode)
	a.outf("default_share_access: %s\n", shareAccessMode(eff.ReadOnly))
	a.outf("default_vcs: %s\n", defaultVCS)
	shareHubOn := maskMode != config.MaskOff && !eff.NoShareHub
	a.outf("share_hub: %s\n", enabledDisabled(shareHubOn))
	remoteOn := eff.Remote || (!eff.NoRemote && a.Env.RemoteDefault)
	a.outf("remote: %s\n", enabledDisabled(remoteOn))
	proxyOn := eff.Proxy || (!eff.NoProxy && a.Env.ProxyDefault && !eff.NoNet && !hasNetNoneOrDenySpec(eff.NetSpecs))
	a.outf("proxy: %s\n", enabledDisabled(proxyOn))
	if eff.ProxyPolicy != "" {
		a.outf("proxy_policy: %s\n", eff.ProxyPolicy)
	}
	if eff.ProxyOptIn {
		a.outln("proxy_opt_in: enabled")
	}
	a.outf("auth: %s\n", enabledDisabled(!eff.NoAuth))
	a.outf("skills: %s\n", enabledDisabled(!eff.NoSkills))
	a.outf("rules: %s\n", enabledDisabled(!eff.NoRules))
	a.outf("agent_cache: %s\n", enabledDisabled(!eff.NoAgentCache))
	if eff.EnvFile != "" {
		a.outf("env_file: %s\n", eff.EnvFile)
	}
	if len(eff.Shares) == 0 {
		a.outln("shares: none")
	} else {
		a.outln("shares:")
		for _, sh := range eff.Shares {
			a.outf("  - %s\n", sh)
		}
	}
	if drifts := a.detectServiceDrift(spec); len(drifts) > 0 {
		a.outln("drift:")
		for _, d := range drifts {
			a.outf("  - %s\n", d)
		}
	}
	return nil
}

func (a *appRuntime) detectServiceDrift(rawSpec service.Spec) []string {
	configured := rawSpec
	if configured.Profile != "" {
		if pm, err := persist.LoadProfileMeta(a.Env.DataDir, configured.Profile); err == nil && pm.Settings != nil {
			configured = applyProfileSettingsToSpec(configured, pm.Settings)
		}
	}

	sandbox := formatRunSandboxName(configured.Name, 0)
	dirID, err := runDirIDFromSandbox(sandbox)
	if err != nil {
		return nil
	}
	runDir := filepath.Join(a.Env.DataDir, "run", dirID)
	suspPath := filepath.Join(runDir, "suspended")
	metaPath := filepath.Join(runDir, "run.meta")

	var meta config.RunMeta
	var hasMeta bool
	isSuspended := false
	if hasMarker(suspPath) {
		if m, mErr := config.LoadRunMeta(suspPath); mErr == nil && m.Sandbox == sandbox {
			meta = m
			hasMeta = true
			isSuspended = true
		}
	}
	if !hasMeta {
		if m, mErr := config.LoadRunMeta(metaPath); mErr == nil && m.Sandbox == sandbox {
			meta = m
			hasMeta = true
		}
	}
	if !hasMeta {
		return nil
	}

	cfgMaskMode := configured.MaskMode
	if cfgMaskMode == "" {
		cfgMaskMode = config.MaskStrict
	}
	cfgDefaultVCS := configured.DefaultVCS
	if cfgDefaultVCS == "" {
		cfgDefaultVCS = config.VCSMask
	}
	metaMaskMode := meta.MaskMode
	if metaMaskMode == "" {
		metaMaskMode = cfgMaskMode
	}

	var drifts []string

	// Compare configured shares against live Workspace Hub or recorded run/suspended metadata.
	actualRecords := meta.Shares
	if !isSuspended && meta.WorkspaceHub {
		sockPath := filepath.Join(runDir, "ws.sock")
		if _, stErr := os.Lstat(sockPath); stErr == nil {
			if live, hErr := vcsfuse.ListHubShares(sockPath); hErr == nil {
				actualRecords = shareRecordsFromHubStatus(live, metaMaskMode)
			}
		}
	}
	actualCanonical := canonicalSharesFromRecords(actualRecords, metaMaskMode, meta.ReadOnly)
	var configuredCanonical []string
	if len(configured.Shares) > 0 {
		if validated, vErr := a.resolveRunShareTargets(runOpts{
			ShareSpecs: configured.Shares,
			MaskMode:   cfgMaskMode,
			ReadOnly:   configured.ReadOnly,
			DefaultVCS: cfgDefaultVCS,
		}); vErr == nil {
			configuredCanonical = canonicalSharesFromRecords(shareRecordsFromTargets(validated, cfgMaskMode), cfgMaskMode, configured.ReadOnly)
		} else {
			configuredCanonical = append([]string(nil), configured.Shares...)
		}
	}
	slices.Sort(actualCanonical)
	slices.Sort(configuredCanonical)
	if !slices.Equal(actualCanonical, configuredCanonical) {
		drifts = append(drifts, fmt.Sprintf("shares differ between service spec and sandbox %s (run 'agbox service restart %s' to reconcile)", sandbox, configured.Name))
	}

	// Compare restart-reconcilable settings and VM-level settings.
	var restartDiffs []string
	var vmDiffs []string

	cfgProxy := configured.Proxy || (!configured.NoProxy && a.Env.ProxyDefault && !configured.NoNet && !hasNetNoneOrDenySpec(configured.NetSpecs))
	if cfgProxy && meta.ProxyBridge {
		if configured.ProxyPolicy != "" && filepath.Clean(configured.ProxyPolicy) != filepath.Clean(meta.ProxyPolicy) {
			restartDiffs = append(restartDiffs, "proxy_policy")
		}
		cfgProxyOptIn := effectiveProxyOptIn(configured.NoNet, configured.NetSpecs, configured.ProxyOptIn)
		if cfgProxyOptIn != meta.ProxyOptIn {
			restartDiffs = append(restartDiffs, "proxy_opt_in")
		}
	}
	if configured.NoAuth != meta.NoAuth {
		restartDiffs = append(restartDiffs, "auth")
	}
	if configured.NoSkills != meta.NoSkills && meta.SkillsMounted {
		restartDiffs = append(restartDiffs, "skills")
	}
	if configured.NoRules != meta.NoRules && meta.RulesMounted {
		restartDiffs = append(restartDiffs, "rules")
	}
	if configured.NoAgentCache != meta.NoAgentCache && meta.AgentsMounted {
		restartDiffs = append(restartDiffs, "agent_cache")
	}
	if len(restartDiffs) > 0 {
		drifts = append(drifts, fmt.Sprintf("settings (%s) differ from sandbox %s (run 'agbox service restart %s' to apply)",
			strings.Join(restartDiffs, ", "), sandbox, configured.Name))
	}

	if configured.Persist {
		cfgCPUs := defaultStr(configured.CPUs, a.Env.CPUs)
		if meta.CPUs != "" && cfgCPUs != meta.CPUs {
			vmDiffs = append(vmDiffs, "cpus")
		}
		cfgMemory := defaultStr(configured.Memory, a.Env.Memory)
		if meta.Memory != "" && cfgMemory != meta.Memory {
			vmDiffs = append(vmDiffs, "memory")
		}
		if (meta.CPUs != "" || meta.NoNet || len(meta.NetSpecs) > 0 || configured.NoNet || len(configured.NetSpecs) > 0) &&
			(configured.NoNet != meta.NoNet || !slices.Equal(configured.NetSpecs, meta.NetSpecs)) {
			vmDiffs = append(vmDiffs, "network")
		}
		if meta.MaskMode != "" && meta.MaskMode != cfgMaskMode {
			vmDiffs = append(vmDiffs, "mask_mode")
		}
		cfgShareHub := cfgMaskMode != config.MaskOff && !configured.NoShareHub
		if meta.MaskMode != "" && meta.WorkspaceHub != cfgShareHub {
			vmDiffs = append(vmDiffs, "share_hub")
		}
		cfgRemote := configured.Remote || (!configured.NoRemote && a.Env.RemoteDefault)
		if (meta.RemoteBridge || meta.NoRemote) && meta.RemoteBridge != cfgRemote {
			vmDiffs = append(vmDiffs, "remote")
		}
		if (meta.ProxyBridge || meta.NoProxy) && meta.ProxyBridge != cfgProxy {
			vmDiffs = append(vmDiffs, "proxy")
		}
		if configured.Port > 0 && meta.Port > 0 && configured.Port != meta.Port {
			vmDiffs = append(vmDiffs, "port")
		}
		if !configured.NoSkills && !meta.SkillsMounted {
			if names, sErr := persist.InspectSkillsDir(filepath.Join(a.Env.DataDir, "skills")); sErr == nil && len(names) > 0 {
				vmDiffs = append(vmDiffs, "skills (mount missing)")
			}
		}
		if !configured.NoRules && !meta.RulesMounted {
			if names, rErr := persist.InspectRulesDir(filepath.Join(a.Env.DataDir, "rules")); rErr == nil && len(names) > 0 {
				vmDiffs = append(vmDiffs, "rules (mount missing)")
			}
		}
		if !configured.NoAgentCache && !meta.AgentsMounted {
			if cached, aErr := persist.InspectAgentsDir(filepath.Join(a.Env.DataDir, "agents")); aErr == nil && len(cached) > 0 {
				vmDiffs = append(vmDiffs, "agent_cache (mount missing)")
			}
		}
		if len(vmDiffs) > 0 {
			drifts = append(drifts, fmt.Sprintf("VM settings (%s) differ from persistent sandbox %s (run 'agbox service set %s --recreate' or 'agbox stop %s && agbox service restart %s' to apply)",
				strings.Join(vmDiffs, ", "), sandbox, configured.Name, sandbox, configured.Name))
		}
	}

	return drifts
}

func matchShareEntry(entry, target string) bool {
	spec, err := pathsec.ParseShareSpec(entry)
	if err != nil {
		return entry == target
	}
	if spec.GuestAlias != "" && spec.GuestAlias == target {
		return true
	}
	if spec.RawPath == target || filepath.Clean(spec.RawPath) == filepath.Clean(target) {
		return true
	}
	if absTarget, aErr := filepath.Abs(target); aErr == nil {
		if filepath.Clean(spec.RawPath) == filepath.Clean(absTarget) {
			return true
		}
		if resolved, rErr := filepath.EvalSymlinks(absTarget); rErr == nil {
			if filepath.Clean(spec.RawPath) == filepath.Clean(resolved) {
				return true
			}
		}
	}
	return false
}

func updateShareEntryModifiers(entry, modsRaw string) (string, error) {
	baseSpec, err := pathsec.ParseShareSpec(entry)
	if err != nil {
		return "", fmt.Errorf("parse existing share %q: %w", entry, err)
	}
	patchSpec, err := pathsec.ParseShareSpec(baseSpec.RawPath + ":" + modsRaw)
	if err != nil {
		return "", err
	}

	ro := baseSpec.ReadOnly
	if patchSpec.HasAccessOpt {
		ro = patchSpec.ReadOnly
	}
	vcs := baseSpec.VCSPolicy
	hasVCS := baseSpec.HasVCSOpt
	if patchSpec.HasVCSOpt {
		vcs = patchSpec.VCSPolicy
		hasVCS = true
	}
	alias := baseSpec.GuestAlias
	if patchSpec.GuestAlias != "" {
		alias = patchSpec.GuestAlias
	}
	if ro && hasVCS && vcs == config.VCSAllowHooks {
		return "", fmt.Errorf("conflicting share modifiers on %q: cannot combine ro with vcs-hooks", baseSpec.RawPath)
	}

	mods := []string{shareAccessMode(ro)}
	if hasVCS {
		mods = append(mods, string(vcs))
	}
	if alias != "" {
		mods = append(mods, "as="+alias)
	}
	return fmt.Sprintf("%s:%s", baseSpec.RawPath, strings.Join(mods, ",")), nil
}

func splitSetShareArg(raw string) (target, mods string, err error) {
	lastSlash := strings.LastIndex(raw, "/")
	relColon := strings.IndexByte(raw[lastSlash+1:], ':')
	if relColon < 0 {
		return "", "", fmt.Errorf("invalid --set-share %q: expected NAME_OR_PATH:OPTS (for example, proj:rw,vcs)", raw)
	}
	colonIdx := lastSlash + 1 + relColon
	target = strings.TrimSpace(raw[:colonIdx])
	mods = strings.TrimSpace(raw[colonIdx+1:])
	if target == "" || mods == "" {
		return "", "", fmt.Errorf("invalid --set-share %q: expected NAME_OR_PATH:OPTS", raw)
	}
	return target, mods, nil
}

func (a *appRuntime) serviceSet(ctx context.Context, opts serviceOpts) error {
	set := opts.Set
	if set == nil {
		return errors.New("missing service set options")
	}

	rawSpec, err := service.LoadSpec(a.Env.DataDir, set.Name)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("service %q does not exist", set.Name)
		}
		return err
	}

	// Start from effective settings when backed by a profile or persistent sandbox.
	spec, _, persistMeta, err := a.effectiveServiceSpec(rawSpec)
	if err != nil {
		return err
	}
	vmSettingChanged := false
	sharesChanged := false

	if set.SetCPUs {
		spec.CPUs = set.CPUs
		vmSettingChanged = true
	}
	if set.SetMemory {
		spec.Memory = set.Memory
		vmSettingChanged = true
	}
	if set.SetRemote {
		spec.Remote = set.Remote
		spec.NoRemote = set.NoRemote
		vmSettingChanged = true
	}
	if set.SetShareHub {
		spec.ShareHub = set.ShareHub
		spec.NoShareHub = set.NoShareHub
		vmSettingChanged = true
	}
	if set.SetProxy {
		spec.Proxy = set.Proxy
		spec.NoProxy = set.NoProxy
		if spec.NoProxy {
			spec.ProxyPolicy = ""
			spec.ProxyOptIn = false
		}
		vmSettingChanged = true
	}
	if set.SetProxyPolicy {
		spec.ProxyPolicy = set.ProxyPolicy
		if spec.ProxyPolicy != "" {
			spec.Proxy = true
			spec.NoProxy = false
			if persistMeta != nil && !persistMeta.ProxyBridge {
				vmSettingChanged = true
			}
		}
	}
	if set.SetProxyOptIn {
		spec.ProxyOptIn = set.ProxyOptIn
		if spec.ProxyOptIn {
			spec.Proxy = true
			spec.NoProxy = false
			if persistMeta != nil && !persistMeta.ProxyBridge {
				vmSettingChanged = true
			}
		}
	}
	if set.SetNet {
		spec.NoNet = set.NoNet
		spec.NetSpecs = append([]string(nil), set.NetSpecs...)
		if !spec.NoNet && len(spec.NetSpecs) > 0 {
			if _, nErr := msb.BuildCreateArgs(msb.CreateOpts{
				Image:    "alpine",
				Name:     "validate",
				NetSpecs: spec.NetSpecs,
			}); nErr != nil {
				return nErr
			}
			if msb.HasNetProxySpec(spec.NetSpecs) {
				if set.SetProxy && set.NoProxy {
					return errors.New("conflicting options: cannot combine --net proxy and --no-proxy")
				}
				spec.Proxy = true
				spec.NoProxy = false
			}
		}
		vmSettingChanged = true
	}
	if set.SetMaskMode {
		spec.MaskMode = set.MaskMode
		if spec.MaskMode == config.MaskOff && !set.SetShareHub {
			spec.ShareHub = false
		}
		vmSettingChanged = true
	}
	if set.SetDefaultVCS {
		spec.DefaultVCS = set.DefaultVCS
	}
	if set.SetReadOnly {
		spec.ReadOnly = set.ReadOnly
	}
	if set.SetPort {
		if spec.Mode != config.RunModeServe {
			return fmt.Errorf("cannot set --port on %s service %q (only --serve services use --port)", spec.Mode, spec.Name)
		}
		spec.Port = set.Port
		vmSettingChanged = true
	}
	if set.SetCmd {
		if spec.Mode != config.RunModeCmd {
			return fmt.Errorf("cannot set --cmd on %s service %q (only --cmd services use --cmd)", spec.Mode, spec.Name)
		}
		spec.Cmd = set.Cmd
	}
	if set.SetAgent {
		spec.Agent = set.Agent
	}
	if set.SetEnvFile {
		if set.EnvFile == "" {
			spec.EnvFile = ""
		} else {
			envPath, eErr := service.ValidateEnvFile(set.EnvFile)
			if eErr != nil {
				return eErr
			}
			if _, pErr := service.ParseEnvFile(envPath); pErr != nil {
				return pErr
			}
			spec.EnvFile = envPath
		}
	}
	if set.SetNoAuth {
		spec.NoAuth = set.NoAuth
	}
	if set.SetNoSkills {
		spec.NoSkills = set.NoSkills
	}
	if set.SetNoRules {
		spec.NoRules = set.NoRules
	}
	if set.SetNoAgentCache {
		spec.NoAgentCache = set.NoAgentCache
	}

	// Apply share updates.
	updatedShares := append([]string(nil), spec.Shares...)
	if set.ClearShares {
		updatedShares = nil
		sharesChanged = true
	}
	for _, target := range set.RemoveShares {
		idx := -1
		for i, entry := range updatedShares {
			if matchShareEntry(entry, target) {
				idx = i
				break
			}
		}
		if idx < 0 {
			return fmt.Errorf("share %q not found on service %q", target, spec.Name)
		}
		updatedShares = slices.Delete(updatedShares, idx, idx+1)
		sharesChanged = true
	}
	for _, rawSet := range set.SetShares {
		target, mods, sErr := splitSetShareArg(rawSet)
		if sErr != nil {
			return sErr
		}
		idx := -1
		for i, entry := range updatedShares {
			if matchShareEntry(entry, target) {
				idx = i
				break
			}
		}
		if idx < 0 {
			return fmt.Errorf("share %q not found on service %q", target, spec.Name)
		}
		patched, pErr := updateShareEntryModifiers(updatedShares[idx], mods)
		if pErr != nil {
			return pErr
		}
		updatedShares[idx] = patched
		sharesChanged = true
	}
	if len(set.AddShares) > 0 {
		updatedShares = append(updatedShares, set.AddShares...)
		sharesChanged = true
	}

	maskMode := spec.MaskMode
	if maskMode == "" {
		maskMode = config.MaskStrict
	}
	defaultVCS := spec.DefaultVCS
	if defaultVCS == "" {
		defaultVCS = config.VCSMask
	}
	if maskMode == config.MaskOff && spec.ShareHub {
		return errors.New("conflicting options: cannot combine --no-mask and --share-hub")
	}
	if spec.NoShareHub && maskMode != config.MaskOff && len(updatedShares) > 0 {
		return errors.New("conflicting options: cannot combine --no-share-hub with shared paths unless --no-mask is set")
	}

	if sharesChanged {
		valOpts := runOpts{
			ShareSpecs: updatedShares,
			MaskMode:   maskMode,
			ReadOnly:   spec.ReadOnly,
			DefaultVCS: defaultVCS,
		}
		validated, vErr := a.resolveRunShareTargets(valOpts)
		if vErr != nil {
			return vErr
		}
		canonical := make([]string, 0, len(validated))
		for _, sh := range validated {
			mods := []string{shareAccessMode(sh.ReadOnly)}
			if maskMode != config.MaskOff && sh.IsDir {
				mods = append(mods, string(sh.VCSPolicy))
			}
			mods = append(mods, "as="+sh.GuestName)
			canonical = append(canonical, fmt.Sprintf("%s:%s", sh.HostPath, strings.Join(mods, ",")))
		}
		spec.Shares = canonical
	}

	if err := service.SaveSpec(a.Env.DataDir, spec); err != nil {
		return err
	}

	// Persist settings back to the profile when this service uses --profile.
	if spec.Profile != "" {
		pm, pErr := persist.LoadProfileMeta(a.Env.DataDir, spec.Profile)
		if pErr == nil {
			pm.Settings = profileSettingsFromSpec(spec)
			if sErr := persist.SaveProfileMeta(a.Env.DataDir, pm); sErr != nil {
				return fmt.Errorf("update profile %q settings: %w", spec.Profile, sErr)
			}
		} else if !os.IsNotExist(pErr) {
			return fmt.Errorf("load profile %q: %w", spec.Profile, pErr)
		}
	}

	// Sync updated shares into running or suspended sandbox metadata and live Workspace Hub.
	if sharesChanged {
		a.syncServiceSharesToSandbox(ctx, spec, persistMeta, maskMode, defaultVCS)
	}

	if spec.Profile != "" {
		a.logf("Updated service %q and profile %q.", spec.Name, spec.Profile)
	} else {
		a.logf("Updated service %q.", spec.Name)
	}
	if set.Recreate {
		return a.recreateServiceSandbox(ctx, spec, set.AllowRoot)
	}
	if spec.Persist && persistMeta != nil && vmSettingChanged {
		sandbox := formatRunSandboxName(spec.Name, 0)
		if set.Restart {
			a.warnf("Persistent sandbox %q will not apply VM-level changes on --restart alone. Run 'agbox service set %s --recreate' or 'agbox stop %s && agbox service restart %s'.",
				sandbox, spec.Name, sandbox, spec.Name)
		} else {
			a.logf("Persistent sandbox %q already exists. Run 'agbox service set %s --recreate' or 'agbox stop %s && agbox service restart %s' to apply VM-level changes.",
				sandbox, spec.Name, sandbox, spec.Name)
		}
	}
	if set.Restart {
		return a.serviceControl(ctx, spec.Name, "restart")
	}
	return nil
}

func (a *appRuntime) recreateServiceSandbox(ctx context.Context, spec service.Spec, allowRoot bool) error {
	ctl := a.serviceController()
	unit := service.UnitName(spec.Name)
	if err := ctl.Stop(ctx, unit); err != nil && !isSystemdUnitNotFound(err) {
		return fmt.Errorf("stop %s: %w", unit, err)
	}
	if spec.Persist {
		sandbox := formatRunSandboxName(spec.Name, 0)
		stopArgs := []string{}
		if allowRoot {
			stopArgs = append(stopArgs, "--allow-root")
		}
		stopArgs = append(stopArgs, sandbox)
		if err := a.stop(ctx, stopArgs); err != nil && !strings.Contains(err.Error(), "does not exist") {
			return fmt.Errorf("delete persistent sandbox %s: %w", sandbox, err)
		}
	}
	return a.serviceControl(ctx, spec.Name, "restart")
}

func (a *appRuntime) notifyServicesOfGlobalChange(kind string) {
	specs, err := service.ListSpecs(a.Env.DataDir)
	if err != nil || len(specs) == 0 {
		return
	}
	var needRestart []string
	var needRecreate []string
	for _, spec := range specs {
		switch kind {
		case "skills":
			if spec.NoSkills {
				continue
			}
		case "rules":
			if spec.NoRules {
				continue
			}
		case "agents":
			if spec.NoAgentCache {
				continue
			}
		}
		sandbox := formatRunSandboxName(spec.Name, 0)
		dirID, dErr := runDirIDFromSandbox(sandbox)
		if dErr != nil {
			continue
		}
		runDir := filepath.Join(a.Env.DataDir, "run", dirID)
		var meta config.RunMeta
		var hasMeta bool
		if hasMarker(filepath.Join(runDir, "suspended")) {
			if m, mErr := config.LoadRunMeta(filepath.Join(runDir, "suspended")); mErr == nil && m.Sandbox == sandbox {
				meta = m
				hasMeta = true
			}
		} else if m, mErr := config.LoadRunMeta(filepath.Join(runDir, "run.meta")); mErr == nil && m.Sandbox == sandbox {
			meta = m
			hasMeta = true
		}
		if !hasMeta {
			continue
		}
		if spec.Persist {
			mounted := false
			switch kind {
			case "skills":
				mounted = meta.SkillsMounted
			case "rules":
				mounted = meta.RulesMounted
			case "agents":
				mounted = meta.AgentsMounted
			}
			if !mounted {
				needRecreate = append(needRecreate, spec.Name)
				continue
			}
		}
		needRestart = append(needRestart, spec.Name)
	}
	if len(needRestart) > 0 {
		a.logf("Active service(s) (%s) will pick up updated %s after 'agbox service restart <name>'.", strings.Join(needRestart, ", "), kind)
	}
	if len(needRecreate) > 0 {
		a.logf("Persistent service(s) (%s) were created without a %s mount. Run 'agbox service set <name> --recreate' to attach it.", strings.Join(needRecreate, ", "), kind)
	}
}

func shareRecordsFromTargets(targets []pathsec.ShareTarget, maskMode config.MaskMode) []config.ShareRecord {
	records := make([]config.ShareRecord, 0, len(targets))
	for idx, sh := range targets {
		records = append(records, config.ShareRecord{
			Index:      idx,
			HostPath:   sh.HostPath,
			GuestName:  sh.GuestName,
			IsDir:      sh.IsDir,
			Masked:     sh.IsDir && maskMode != config.MaskOff && sh.VCSPolicy == config.VCSMask,
			AccessMode: shareAccessMode(sh.ReadOnly),
			ReadOnly:   sh.ReadOnly,
			VCSPolicy:  sh.VCSPolicy,
		})
	}
	return records
}

func shareRecordsFromHubStatus(live []vcsfuse.HubShareStatus, maskMode config.MaskMode) []config.ShareRecord {
	records := make([]config.ShareRecord, 0, len(live))
	for idx, sh := range live {
		vcsPol := sh.VCSPolicy
		if vcsPol == "" {
			vcsPol = config.VCSMask
		}
		isDir := !sh.IsFile
		records = append(records, config.ShareRecord{
			Index:      idx,
			HostPath:   sh.HostPath,
			GuestName:  sh.GuestName,
			IsDir:      isDir,
			Masked:     isDir && maskMode != config.MaskOff && vcsPol == config.VCSMask,
			AccessMode: shareAccessMode(sh.ReadOnly),
			ReadOnly:   sh.ReadOnly,
			VCSPolicy:  vcsPol,
		})
	}
	return records
}

func applyLiveHubShareDiff(sockPath string, live []vcsfuse.HubShareStatus, desired []pathsec.ShareTarget) (changed bool, err error) {
	wantByName := make(map[string]pathsec.ShareTarget, len(desired))
	for _, sh := range desired {
		wantByName[sh.GuestName] = sh
	}
	liveByName := make(map[string]vcsfuse.HubShareStatus, len(live))
	for _, sh := range live {
		liveByName[sh.GuestName] = sh
	}

	// 1. Remove shares that are no longer desired or changed host path.
	removed := make(map[string]bool)
	for _, sh := range live {
		want, keep := wantByName[sh.GuestName]
		if !keep || want.HostPath != sh.HostPath {
			if rErr := vcsfuse.RemoveHubShare(sockPath, sh.GuestName, false); rErr != nil {
				return changed, rErr
			}
			changed = true
			removed[sh.GuestName] = true
		}
	}

	// 2. Update access mode or VCS policy on surviving shares.
	for _, sh := range live {
		if removed[sh.GuestName] {
			continue
		}
		want := wantByName[sh.GuestName]
		curVCS := sh.VCSPolicy
		if curVCS == "" {
			curVCS = config.VCSMask
		}
		var roPtr *bool
		if sh.ReadOnly != want.ReadOnly {
			v := want.ReadOnly
			roPtr = &v
		}
		var vcsPtr *config.VCSPolicy
		if !sh.IsFile && curVCS != want.VCSPolicy {
			v := want.VCSPolicy
			vcsPtr = &v
		}
		if roPtr != nil || vcsPtr != nil {
			if _, sErr := vcsfuse.SetHubShare(sockPath, sh.GuestName, roPtr, vcsPtr, false); sErr != nil {
				return changed, sErr
			}
			changed = true
		}
	}

	// 3. Add new shares (or re-add shares whose host path changed).
	for _, want := range desired {
		if _, exists := liveByName[want.GuestName]; !exists || removed[want.GuestName] {
			if _, aErr := vcsfuse.AddHubShare(sockPath, vcsfuse.HubShareConfig{
				GuestName: want.GuestName,
				HostPath:  want.HostPath,
				ReadOnly:  want.ReadOnly,
				VCSPolicy: want.VCSPolicy,
			}); aErr != nil {
				return changed, aErr
			}
			changed = true
		}
	}
	return changed, nil
}

func (a *appRuntime) syncServiceSharesToSandbox(ctx context.Context, spec service.Spec, persistMeta *config.RunMeta, maskMode config.MaskMode, defaultVCS config.VCSPolicy) {
	sandbox := formatRunSandboxName(spec.Name, 0)
	if spec.Persist && persistMeta != nil && !persistMeta.WorkspaceHub {
		a.warnf("Persistent sandbox %q uses direct-mounted shares. Run 'agbox stop %s' and 'agbox service restart %s' to apply share changes.", sandbox, sandbox, spec.Name)
		return
	}
	dirID, dErr := runDirIDFromSandbox(sandbox)
	if dErr != nil {
		return
	}
	runDir := filepath.Join(a.Env.DataDir, "run", dirID)
	if _, stErr := os.Lstat(runDir); stErr != nil {
		return
	}
	metaLock, lErr := lockRunMeta(runDir)
	if lErr != nil {
		a.warnf("Could not lock run metadata for %q: %v", sandbox, lErr)
		return
	}
	defer metaLock.unlock()

	validated, vErr := a.resolveRunShareTargets(runOpts{
		ShareSpecs: spec.Shares,
		MaskMode:   maskMode,
		ReadOnly:   spec.ReadOnly,
		DefaultVCS: defaultVCS,
	})
	if vErr != nil {
		return
	}
	records := shareRecordsFromTargets(validated, maskMode)

	suspPath := filepath.Join(runDir, "suspended")
	metaPath := filepath.Join(runDir, "run.meta")
	if hasMarker(suspPath) {
		if suspMeta, sErr := config.LoadRunMeta(suspPath); sErr == nil && suspMeta.Sandbox == sandbox {
			if !suspMeta.WorkspaceHub {
				a.warnf("Persistent sandbox %q uses direct-mounted shares. Run 'agbox stop %s' and 'agbox service restart %s' to apply share changes.", sandbox, sandbox, spec.Name)
				return
			}
			suspMeta.Shares = records
			if saveErr := config.SaveRunMeta(suspPath, suspMeta); saveErr != nil {
				a.warnf("Could not update suspended run metadata %s: %v", suspPath, saveErr)
			}
		}
		return
	}

	sockPath := filepath.Join(runDir, "ws.sock")
	if _, stErr := os.Lstat(sockPath); stErr == nil {
		if live, hErr := vcsfuse.ListHubShares(sockPath); hErr == nil {
			changed, diffErr := applyLiveHubShareDiff(sockPath, live, validated)
			if diffErr != nil {
				if curLive, lErr := vcsfuse.ListHubShares(sockPath); lErr == nil {
					if liveMeta, mErr := config.LoadRunMeta(metaPath); mErr == nil && liveMeta.Sandbox == sandbox {
						liveMeta.Shares = shareRecordsFromHubStatus(curLive, maskMode)
						if saveErr := config.SaveRunMeta(metaPath, liveMeta); saveErr != nil {
							a.warnf("Could not update live run metadata %s: %v", metaPath, saveErr)
						}
					}
				}
				if changed && a.MSB != nil {
					a.dropGuestVFSCaches(ctx, sandbox)
				}
				a.warnf("Could not apply live share update on %s (%v). Run 'agbox share' with --force or 'agbox service restart %s'.", sandbox, diffErr, spec.Name)
				return
			}
			if liveMeta, mErr := config.LoadRunMeta(metaPath); mErr == nil && liveMeta.Sandbox == sandbox {
				liveMeta.Shares = records
				if saveErr := config.SaveRunMeta(metaPath, liveMeta); saveErr != nil {
					a.warnf("Could not update live run metadata %s: %v", metaPath, saveErr)
				}
			}
			if changed {
				if a.MSB != nil {
					a.dropGuestVFSCaches(ctx, sandbox)
				}
				a.logf("Applied live share changes to running sandbox %s.", sandbox)
			}
			return
		}
	}

	if liveMeta, mErr := config.LoadRunMeta(metaPath); mErr == nil && liveMeta.Sandbox == sandbox {
		if !liveMeta.WorkspaceHub {
			if spec.Persist {
				a.warnf("Persistent sandbox %q uses direct-mounted shares. Run 'agbox stop %s' and 'agbox service restart %s' to apply share changes.", sandbox, sandbox, spec.Name)
			}
			return
		}
		liveMeta.Shares = records
		if saveErr := config.SaveRunMeta(metaPath, liveMeta); saveErr != nil {
			a.warnf("Could not update persistent run metadata %s: %v", metaPath, saveErr)
		}
	}
}

// applyProfileDefaultsToRunOpts overlays saved profile settings onto unset runOpts fields.
func (a *appRuntime) applyProfileDefaultsToRunOpts(opts runOpts) (runOpts, error) {
	if opts.Profile == "" {
		return opts, nil
	}
	pm, err := persist.LoadProfileMeta(a.Env.DataDir, opts.Profile)
	if err != nil {
		if os.IsNotExist(err) {
			return opts, nil
		}
		return runOpts{}, fmt.Errorf("load profile %q: %w", opts.Profile, err)
	}
	if pm.Settings == nil {
		return opts, nil
	}
	ps := pm.Settings
	if opts.CPUs == "" && ps.CPUs != "" {
		opts.CPUs = ps.CPUs
	}
	if opts.Memory == "" && ps.Memory != "" {
		opts.Memory = ps.Memory
	}
	if len(opts.Paths) == 0 && len(opts.ShareSpecs) == 0 && len(ps.Shares) > 0 {
		opts.ShareSpecs = append([]string(nil), ps.Shares...)
	}
	if !opts.ShareHub && !opts.NoShareHub {
		opts.ShareHub = ps.ShareHub
		opts.NoShareHub = ps.NoShareHub
	}
	if !opts.Remote && !opts.NoRemote {
		opts.Remote = ps.Remote
		opts.NoRemote = ps.NoRemote
	}
	if !opts.Proxy && !opts.NoProxy && opts.ProxyPolicy == "" && !opts.ProxyOptIn {
		opts.Proxy = ps.Proxy
		opts.NoProxy = ps.NoProxy
		opts.ProxyPolicy = ps.ProxyPolicy
		opts.ProxyOptIn = ps.ProxyOptIn
	}
	if !opts.NoNet && len(opts.NetSpecs) == 0 {
		opts.NoNet = ps.NoNet
		opts.NetSpecs = append([]string(nil), ps.NetSpecs...)
	}
	if !opts.NoAuth && ps.NoAuth {
		opts.NoAuth = true
	}
	if !opts.NoSkills && ps.NoSkills {
		opts.NoSkills = true
	}
	if !opts.NoRules && ps.NoRules {
		opts.NoRules = true
	}
	if !opts.NoAgentCache && ps.NoAgentCache {
		opts.NoAgentCache = true
	}
	if opts.NoProxy && msb.HasNetProxySpec(opts.NetSpecs) {
		return runOpts{}, errors.New("conflicting options: cannot combine --no-proxy with --net proxy from profile")
	}
	if opts.MaskMode == config.MaskOff && opts.ShareHub {
		return runOpts{}, errors.New("conflicting options: cannot combine --no-mask and --share-hub")
	}
	if opts.NoShareHub && opts.MaskMode != config.MaskOff && (len(opts.Paths) > 0 || len(opts.ShareSpecs) > 0) {
		return runOpts{}, errors.New("conflicting options: cannot combine --no-share-hub with shared paths unless --no-mask is set")
	}
	return opts, nil
}
