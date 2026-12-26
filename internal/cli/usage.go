package cli

func usageText() string {
	return `Usage: agbox [--allow-root] <mode> [arguments...]

agbox runs OpenCode or Google Antigravity CLI inside an isolated Linux microVM (a sandbox).

Global options:
  --allow-root
      Allow agbox to run as the root user (or set AGBOX_ALLOW_ROOT=1).

Modes:
  agbox setup [--allow-root]
      Check host prerequisites (msb, /dev/kvm, FUSE, and a smoke-test sandbox).

  agbox version (or agbox --version)
      Print the agbox version and exit.

  agbox completion [--allow-root] bash
      Print the bash completion script to stdout.

  agbox create-base [--force] [--allow-root] [--add <categories>] <opencode|antigravity|both>
      Create the base sandbox and save snapshot agbox:vN.

  agbox edit-base [--allow-root] [--add <categories>] [--list] [--shell] [--cmd "shell"] [--no-snap] [categories...]
      Start the base sandbox to install categories or run custom updates.
      Save snapshot agbox:v<N+1> unless you pass --no-snap.

  agbox update [--allow-root] [antigravity|opencode|both|status|clear [antigravity|opencode|all]]
      Update agent binaries inside a disposable zero-share sandbox.
      Cache checked ELF binaries in $DATA_DIR/agents without rebuilding the base snapshot.

  agbox auth [--allow-root] [antigravity|opencode|status|logout [antigravity|opencode|all]]
      Sign in inside a disposable sandbox and save credentials in $DATA_DIR/auth.

  agbox skills [--allow-root] [list|add [--force] <path>|rm <name>]
      Manage global skills mounted read-only into sandboxes from $DATA_DIR/skills.

  agbox rules [--allow-root] [list|add [--force] [--name NAME] <file.md>|show [<name>]|rm <name|--all>]
      Manage global rules mounted read-only into sandboxes from $DATA_DIR/rules.

  agbox profile [--allow-root] [list|create [--size SIZE] <name>|rm [--force] <name>]
      Manage ext4 disk profiles for conversation history across ephemeral runs.

  agbox share [--allow-root] <list|add|set|rm> <sandbox> [...]
      List, attach, update, or detach /workspace shares on a running or suspended sandbox.
      agbox share add defaults to ro,mask.

  agbox service [--allow-root] <list|show|set|add|enable|disable|start|stop|restart|logs|rm|linger> [...]
      Manage systemd user services (agbox@.service) that start at boot and stay active after logout.

  agbox remote [--allow-root] <serve|connect|policy> [...]
      Run a remote command daemon, pair a host approval broker with a sandbox, or manage policy files.

  agbox review [--allow-root] [options] [<HOST:PORT>]
      Review and approve HTTP/HTTPS proxy requests and remote commands in one terminal.

  agbox proxy [--allow-root] <policy|lock|unlock> [...]
      Manage HTTP/HTTPS proxy policy files (init, check, test, diff, apply) and live egress lock.

  agbox run [options] [opencode|antigravity] [path[:opts]...]
      Restore a sandbox and mask VCS files and directories.
      Block local, private, multicast, and cloud metadata IPs by default.
      Delete the sandbox on exit unless you pass --persist or suspend it.
      Options (must precede paths):
        --name NAME          Name the sandbox agbox-NAME instead of agbox-run-PID
        --persist            Keep the named sandbox on exit. Resume it on repeat runs
        --profile NAME       Mount ext4 profile volume agbox-profile-NAME for conversations
        -c, --continue       Continue the most recent conversation in TUI mode
        -s, --session ID     Continue conversation ID in TUI mode (alias: --conversation)
        --no-auth            Skip saved login credentials from $DATA_DIR/auth
        --no-skills          Skip global skills from $DATA_DIR/skills
        --no-rules           Skip global rules from $DATA_DIR/rules
        --no-agent-cache     Skip cached agent binaries from $DATA_DIR/agents
        --remote             Require the remote FUSE bridge at /home/agent/.agbox-remote (default: enabled)
        --no-remote          Disable the remote FUSE bridge at /home/agent/.agbox-remote (not --remote-control)
        --proxy              Require the in-VM HTTP/HTTPS proxy (127.0.0.1:18080, default: enabled, fails closed)
        --no-proxy           Disable the in-VM HTTP/HTTPS proxy
        --proxy-policy PATH  Use PATH as the host proxy policy or unified policy file
        --proxy-opt-in       Export AGBOX_PROXY_URL without global HTTP_PROXY (default with direct network)
        --allow-root         Allow agbox to run as the root user
        --share PATH[:OPTS]  Share a host path with modifiers (ro,rw,mask,vcs,vcs-hooks,secrets,mask-secrets,as=NAME)
        --share-hub          Require the /workspace FUSE hub to add shares live (default: enabled when masking is active)
        --no-share-hub       Disable the empty /workspace FUSE hub when you pass no paths
        --ro / --rw          Set default share access mode (rejects conflicting modifiers)
        --mask-vcs           Mask VCS metadata inside directory shares (default)
        --vcs                Allow VCS metadata inside shares and write-protect hooks
        --vcs-hooks          Allow VCS metadata and writable hooks inside writable shares
        --no-mask            Disable the FUSE VCS filter (exposes .git to guest)
        --serve              Run 'opencode serve' and bind the web UI on 127.0.0.1
        --port N             Use fixed loopback port N for --serve
        --probe              With --serve: wait for the web UI, then exit
        --remote-control     Run 'agy' with Remote Control for https://antigravity.google.com
        -d, --detach         Keep --remote-control or --serve running in the background
        --cmd "shell"        Run one command in the sandbox and exit
        --setup-cmd "shell"  Run a setup command before the main command or agent session
        --lock-net           Lock proxy egress immediately after --setup-cmd finishes (requires --net proxy or --no-net)
        --no-tripwire        Disable planting subtle decoy credential files in the sandbox
        --no-net             Disable guest network access
        --net SPEC           Set network profile (public|none|proxy|private|host|all) or rule
        --cpus N             Override vCPU count for this run
        --memory SIZE        Override RAM size for this run (for example, 4G)

  agbox suspend [--allow-root] <sandbox>
      Stop a run sandbox, keep its root disk, and unmount host FUSE shares.

  agbox resume [--allow-root] [-d|--detach] [-c|--continue] [-s|--session ID] [--no-auth] [--no-skills] [--no-rules] [--no-agent-cache] <sandbox>
      Check shares and mount FUSE filters. Start the suspended sandbox and restart its agent.

  agbox stop [--allow-root] <sandbox>
      Delete a running or suspended run sandbox and unmount its FUSE shares.

  agbox remove [--allow-root] [-y|--yes]
      Delete all agbox-* sandboxes, snapshots, and profile volumes.
      Delete managed systemd user services (agbox@.service, agbox@*.service), FUSE mounts, and $DATA_DIR.

  agbox prune [--allow-root] [-n|--dry-run]
      Delete old unused agbox:v* snapshots, prune unused OCI images, and clean stale run directories.
      Keep the active base snapshot, agbox-base, persistent sandboxes, profiles, auth, skills, rules, and services.

  agbox status [--allow-root] [--json]
      Show base settings, persistence, services, remote bridges, sandboxes, snapshots, and disk usage.

  agbox dashboard [--allow-root] [--once] [--json]
      Open the unified terminal dashboard for sandboxes, shares, proxy bridges, and alerts.

  agbox scan [--allow-root] [--json] [--fail-high] [<DIR>]
      Run an offline supply-chain, prompt-injection, and sensitive-file scan on a directory.

  agbox selftest [--allow-root] [--json]
      Run offline security self-tests against local agbox engines.

  agbox tripwire [--allow-root] <status|rotate|add <TOKEN>> [--json]
      Manage host decoy credential tokens planted in sandboxes.
`
}

func runUsageText() string {
	return `Usage: agbox run [options] [agent] [path[:opts]...]

  --name NAME          Name the sandbox agbox-NAME instead of agbox-run-PID
  --persist            Keep the named sandbox on exit. Resume it on repeat runs
  --profile NAME       Mount ext4 profile volume agbox-profile-NAME for conversations
  -c, --continue       Continue the most recent conversation in TUI mode
  -s, --session ID     Continue conversation ID in TUI mode (alias: --conversation)
  --no-auth            Skip saved login credentials from $DATA_DIR/auth
  --no-skills          Skip global skills from $DATA_DIR/skills
  --no-rules           Skip global rules from $DATA_DIR/rules
  --no-agent-cache     Skip cached agent binaries from $DATA_DIR/agents
  --remote             Require the remote FUSE bridge at /home/agent/.agbox-remote (default: enabled)
  --no-remote          Disable the remote FUSE bridge at /home/agent/.agbox-remote (not --remote-control)
  --proxy              Require the in-VM HTTP/HTTPS proxy (127.0.0.1:18080, default: enabled, fails closed)
  --no-proxy           Disable the in-VM HTTP/HTTPS proxy
  --proxy-policy PATH  Use PATH as the host proxy policy or unified policy file
  --proxy-opt-in       Export AGBOX_PROXY_URL without global HTTP_PROXY (default with direct network)
  --allow-root         Allow agbox to run as the root user
  --share PATH[:OPTS]  Share a host path with modifiers (ro,rw,mask,vcs,vcs-hooks,secrets,mask-secrets,as=NAME)
  --share-hub          Require the /workspace FUSE hub to add shares live (default: enabled when masking is active)
  --no-share-hub       Disable the empty /workspace FUSE hub when you pass no paths
  --ro / --rw          Set default share access mode (rejects conflicting modifiers)
  --mask-vcs           Mask VCS metadata inside directory shares (default)
  --vcs                Allow VCS metadata inside shares and write-protect hooks
  --vcs-hooks          Allow VCS metadata and writable hooks inside writable shares
  --no-mask            Disable the FUSE VCS filter (exposes .git to guest)
  --serve              Run 'opencode serve' and bind the web UI on 127.0.0.1
  --port N             Use fixed loopback port N for --serve (default: random)
  --probe              With --serve: wait for the web UI, then exit
  --remote-control     Run 'agy' with Remote Control for https://antigravity.google.com
  -d, --detach         Keep --remote-control or --serve running in the background
  --cmd 'shell'        Run one command in the sandbox and exit
  --setup-cmd 'shell'  Run a setup command before the main command or agent session
  --lock-net           Lock proxy egress immediately after --setup-cmd finishes (requires --net proxy or --no-net)
  --no-tripwire        Disable planting subtle decoy credential files in the sandbox
  --no-net             Disable guest network access
  --net SPEC           Set network profile (public|none|proxy|private|host|all) or rule
  --cpus N / --memory S   Override vCPU count or RAM size for this run
  agent                opencode | antigravity (default: the base agent)
  path[:opts]...       Host directories or files mounted at /workspace/<name>
`
}

func authUsageText() string {
	return `Usage:
  agbox auth [--allow-root] [antigravity|opencode]
      Sign in inside a disposable sandbox and save credentials in $DATA_DIR/auth.
  agbox auth [--allow-root] status
      Show saved login status for antigravity and opencode.
  agbox auth [--allow-root] logout [antigravity|opencode|all]
      Delete saved login credentials from $DATA_DIR/auth.
`
}

func skillsUsageText() string {
	return `Usage:
  agbox skills [--allow-root] [list]
      List global skills stored in $DATA_DIR/skills.
  agbox skills [--allow-root] add [--force] <path>
      Check and copy a skill directory (or SKILL.md) into $DATA_DIR/skills/<name>.
  agbox skills [--allow-root] rm <name>
      Delete a global skill from $DATA_DIR/skills/<name>.
`
}

func rulesUsageText() string {
	return `Usage:
  agbox rules [--allow-root] [list]
      List global rules stored in $DATA_DIR/rules.
  agbox rules [--allow-root] add [--force] [--name NAME] <file.md>
      Check and save a Markdown rule file in $DATA_DIR/rules/<name>.md.
  agbox rules [--allow-root] show [<name>]
      Print one or all global rule files from $DATA_DIR/rules.
  agbox rules [--allow-root] rm <name|--all>
      Delete one or all global rules from $DATA_DIR/rules.
`
}

func profileUsageText() string {
	return `Usage:
  agbox profile [--allow-root] [list]
      List conversation profiles and disk volumes.
  agbox profile [--allow-root] create [--size SIZE] <name>
      Create an ext4 disk volume (agbox-profile-<name>) for --profile runs.
  agbox profile [--allow-root] rm [--force] <name>
      Delete profile disk volume agbox-profile-<name> and its metadata.
`
}

func shareUsageText() string {
	return `Usage:
  agbox share [--allow-root] list <sandbox>
      List shared directories and files on a running or suspended sandbox.

  agbox share [--allow-root] add [--ro|--rw] [--mask-vcs|--vcs|--vcs-hooks] [--as NAME] [--transient] <sandbox> <path[:opts]>
      Attach a host directory or file at /workspace/<name> on a running or suspended sandbox.
      Default: read-only with VCS masked (ro,mask) unless you pass --rw or :rw.
      Automatically syncs matching service and profile specs unless you pass --transient.

  agbox share [--allow-root] set [--ro|--rw] [--mask-vcs|--vcs|--vcs-hooks] [--force] [--transient] <sandbox> <guest-name-or-path>
      Update read-only, read-write, or VCS policy on an existing share.
      A change from rw to ro fails on open writable handles unless you pass --force.
      Automatically syncs matching service and profile specs unless you pass --transient.

  agbox share [--allow-root] rm [--force] [--transient] <sandbox> <guest-name-or-path>
      Detach a share and revoke open file descriptors on the host immediately.
      Detaching fails on open writable handles unless you pass --force.
      Automatically syncs matching service and profile specs unless you pass --transient.
`
}

func updateUsageText() string {
	return `Usage:
  agbox update [--allow-root] [antigravity|opencode|both]
      Update agent binaries inside a disposable zero-share sandbox.
      Cache checked ELF binaries in $DATA_DIR/agents for read-only sandbox mounts.
  agbox update [--allow-root] status
      Show cached agent versions and SHA-256 digests in $DATA_DIR/agents.
  agbox update [--allow-root] clear [antigravity|opencode|all]
      Delete cached agent binaries and use base snapshot binaries on new runs.
`
}

func completionUsageText() string {
	return `Usage:
  agbox completion [--allow-root] bash
      Print the bash completion script to stdout.
      Install in ~/.local/share/bash-completion/completions/agbox
      or add 'eval "$(agbox completion bash)"' to ~/.bashrc.
`
}

func serviceUsageText() string {
	return `Usage:
  agbox service [--allow-root] [list|status]
      List configured agbox systemd user services and show user linger state.

  agbox service [--allow-root] show <name>
      Show effective settings for a service (resolved from profile or persist state when present).

  agbox service [--allow-root] set <name> [options...]
      Change settings for an existing service (and its profile when --profile is set).
      Options:
        --cpus N|default         Set vCPU count or reset to host default
        --memory SIZE|default    Set RAM size or reset to host default
        --add-share PATH[:OPTS]  Add a host share (repeatable)
        --set-share TARGET:OPTS  Update modifiers on an existing share (repeatable)
        --rm-share TARGET        Remove a share by guest name or host path (repeatable)
        --clear-shares           Remove all shares
        --remote / --no-remote   Enable or disable the remote FUSE bridge
        --share-hub / --no-share-hub
                                 Enable or disable the empty /workspace FUSE hub
        --proxy / --no-proxy     Enable or disable the HTTP/HTTPS proxy bridge
        --proxy-policy PATH      Set proxy policy file (--clear-proxy-policy to clear)
        --proxy-opt-in / --no-proxy-opt-in
                                 Toggle opt-in proxy mode
        --net SPEC / --no-net / --clear-net
                                 Replace network rules, disable network, or reset to public
        --ro / --rw              Set default share access mode
        --mask-vcs / --vcs / --vcs-hooks / --no-mask
                                 Set default VCS policy or disable masking
        --port N / --cmd "shell" / --agent <agent>
                                 Update serve port, command, or agent
        --env-file PATH          Set mode 0600 env file (--clear-env-file to clear)
        --auth / --no-auth       Enable or disable saved credentials
        --skills / --no-skills   Enable or disable global skills
        --rules / --no-rules     Enable or disable global rules
        --agent-cache / --no-agent-cache
                                 Enable or disable cached agent binaries
        --restart                Restart agbox@<name>.service after saving
        --recreate               Stop, delete any --persist sandbox, and restart agbox@<name>.service

  agbox service [--allow-root] add [service-opts] <name> [run-opts] [agent] [path[:opts]...]
      Save a headless service spec in $DATA_DIR/services/<name>.json. Install agbox@.service.
      Requires --remote-control, --serve --port N, or --cmd "shell".
      Service options:
        --force              Overwrite an existing service spec with the same name
        --env-file PATH      Load passthrough secrets from a mode 0600 KEY=VALUE file at start
        --enable             Enable agbox@<name>.service at boot after adding it
        --now                With --enable: start the service immediately
        --no-linger          Skip enabling user linger in systemd-logind

  agbox service [--allow-root] enable [--now] [--no-linger] <name>
      Install agbox@.service. Enable user linger for boot without login and enable the unit.

  agbox service [--allow-root] disable [--now] <name>
      Disable agbox@<name>.service at boot. Stop it when you pass --now.

  agbox service [--allow-root] start|stop|restart <name>
      Control the running systemd user unit agbox@<name>.service.

  agbox service [--allow-root] logs [-f|--follow] [-n|--lines N] <name>
      Show journal logs for agbox@<name>.service.

  agbox service [--allow-root] rm [--force] <name>
      Stop and disable agbox@<name>.service. Delete its service spec.

  agbox service [--allow-root] linger [status|enable]
      Show or enable user linger in systemd-logind. Services then start at boot and stay active after logout.
`
}

func pruneUsageText() string {
	return `Usage: agbox prune [--allow-root] [-n|--dry-run]

Delete old unused agbox:v* snapshots (keeping the active base snapshot),
prune unused cached OCI images (msb image prune), and clean stale run directories.
Active sandboxes, suspended sandboxes, profiles, auth, skills, rules, and services stay intact.

Options:
  -n, --dry-run    Show what agbox prune would delete without removing anything
  --allow-root     Allow agbox to run as the root user
`
}
