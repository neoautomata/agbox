# agbox User Guide

This guide describes each `agbox` workflow in order. It covers installation, base setup, daily runs, share controls, conversation persistence, agent updates, and removal. A sandbox is one microVM that `agbox` starts for a run.

For architecture and security properties, see [README.md](README.md).

## Contents

1. [Install and check the host](#1-install-and-check-the-host)
1. [Create the base snapshot](#2-create-the-base-snapshot)
1. [Authenticate agents](#3-authenticate-agents)
1. [Add global skills and rules](#4-add-global-skills-and-rules)
1. [Run agents and share project directories](#5-run-agents-and-share-project-directories)
1. [Persist conversations and manage sandboxes](#6-persist-conversations-and-manage-sandboxes)
1. [Connect by web interface or Remote Control](#7-connect-by-web-interface-or-remote-control)
1. [Run approved commands on a remote machine](#8-run-approved-commands-on-a-remote-machine)
1. [Update agents and customize the base image](#9-update-agents-and-customize-the-base-image)
1. [CLI reference, environment variables, and deletion](#10-cli-reference-environment-variables-and-deletion)
1. [Troubleshooting](#11-troubleshooting)

## 1. Install and check the host

Run the installer from the repository root as your normal user:

```bash
./install.sh
```

To install as `root`, pass `--allow-root` or set `AGBOX_ALLOW_ROOT=1`:

```bash
./install.sh --allow-root
```

The installer runs these steps:

1. It rejects `root` unless you pass `--allow-root` or set `AGBOX_ALLOW_ROOT=1`.
1. It warns when the host is not Debian or Ubuntu.
1. It checks that `glibc` is version 2.28 or newer.
1. It requires the `go` toolchain (1.26 or newer) and `fusermount3` (or `fusermount`).
1. It downloads the `msb` installer to a temporary file over HTTPS (TLS 1.2 or newer) when `msb` is missing. Then it runs that file.
1. It builds a static `agbox` binary and installs it atomically. The default directory is `~/.local/bin` (`/usr/local/bin` for `root`, or `$AGBOX_INSTALL_DIR`).
1. It refuses to replace a symlink or a directory at the target path.
1. It installs `AGBOX_ENV_RULES.md` into `$DATA_DIR/rules`.
1. It installs the bash completion script unless you pass `--skip-completion`. The default directory is `${XDG_DATA_HOME:-~/.local/share}/bash-completion/completions` (`/usr/share/bash-completion/completions` for `root`, or `$AGBOX_COMPLETION_DIR`).
1. It runs `agbox setup` unless you pass `--skip-setup`.
1. It warns when the install directory is not on `PATH`.

> [!TIP]
> Pass `--skip-setup` on hosts without `/dev/kvm`, such as headless containers. Pass `--remote-only` on a remote machine to install `agbox` for `agbox remote serve` without KVM, FUSE, `msb`, rules, or setup. It still installs bash completion unless you pass `--skip-completion`. To load bash completion in `~/.bashrc`, add `eval "$(agbox completion bash)"`.

To check the host again at any time, run these commands:

```bash
agbox setup
agbox status
```

## 2. Create the base snapshot

Create a base snapshot with `opencode`, `antigravity` (`agy`), or `both`. Pass `--add` (alias `--categories`) to include developer toolchains. The category `all` installs every category.

```bash
agbox create-base --add core,go,rust,esphome both
```

Every snapshot includes `shellcheck`, `mdformat` (with `mdformat-gfm`), and standard CLI tools. It also sets `PYTHONDONTWRITEBYTECODE=1` in the guest environment. `create-base` also writes default agent settings for unattended work. It writes a settings file only when that file does not exist:

- **Antigravity (`agy`):** `toolPermission` is `"always-proceed"` (`turbo`). `queuedMessages` is `"send-immediately"`. `allowNonWorkspaceAccess` is `true`. `trustedWorkspaces` is `["/workspace"]`. The file is `/home/agent/.gemini/antigravity-cli/settings.json`. When `create-base` installs `agy`, it also installs a `Stop` retry hook (`/home/agent/.gemini/config/hooks.json` and `/home/agent/.gemini/config/scripts/retry-high-traffic.py`) that retries transient high-traffic errors.
- **OpenCode (`opencode`):** `"permission"` is `"allow"` in `/home/agent/.config/opencode/opencode.json`. Queued follow-up messages already steer an active turn by default.

When `create-base` ends, `agbox` stops `agbox-base` and saves the snapshot `agbox:v1`.

### Categories

Run `agbox edit-base --list` to print the categories. You can also read the table:

<details>
<summary>Categories and package details</summary>

| Category        | Aliases                           | Installed packages and tools                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| --------------- | --------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `core`          | `base`, `cli`                     | `build-essential`, `pkg-config`, `cmake`, `ninja-build`, `ccache`, `fuse3`, `libffi-dev`, `libssl-dev`, `libsqlite3-dev`, `sqlite3`, `ca-certificates`, `curl`, `wget`, `git`, `htop`, `ncdu`, `net-tools`, `iproute2`, `dnsutils`, `rsync`, `unzip`, `zip`, `vim`, `jq`, `ripgrep`, `fd-find`, `shellcheck`, `less`, `procps`, `psmisc`, `lsof`, `strace`, `tree`, `file`, `openssh-client`, `poppler-utils`, `qpdf`, `python3-pypdf`, `python3`, `python3-pip`, `python3-setuptools`, `python3-venv`, `python3-wheel`, `pipx`, `mypy`, `bandit`, `python3-pytest`, `python3-pytest-cov`, `uv` (`/usr/local/bin/uv`), `ruff` (through `pipx`), and `mdformat` with `mdformat-gfm` (through `pipx`). Sets `CMAKE_C_COMPILER_LAUNCHER` and `CMAKE_CXX_COMPILER_LAUNCHER` to `/usr/bin/ccache`. |
| `go`            | `golang`                          | The upstream Go toolchain in `/usr/local/go` (fallback: `golang-go`), `protobuf-compiler`, and `dlv`, `gopls`, `golangci-lint`, `goimports`, `staticcheck`, `govulncheck`, `protoc-gen-go`, and `protoc-gen-go-grpc` in `/home/agent/go/bin`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `rust`          | `cargo`, `rustup`                 | The `rustup` stable toolchain with `clippy`, `rustfmt`, `rust-analyzer`, and `rust-src`. Also `cargo-audit`, `cargo-llvm-cov`, `clang`, `lld`, `pkg-config`, `libssl-dev`, `libudev-dev`, `libusb-1.0-0-dev`, `protobuf-compiler`, and `sccache`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `esphome`       | `esp`                             | `esphome` (with `pio`, `platformio`, and `piodebuggdb` symlinked from its venv) and `esptool` through `pipx`. Also `libudev-dev`, `libusb-1.0-0-dev`, `udev`, `usbutils`, `cmake`, `ninja-build`, `gperf`, `ccache`, `dfu-util`, `picocom`, and `minicom`. Pre-warms `~/.platformio` and `~/.platformio/penv` for ESP32 and ESP32-S3 (`esp-idf` and `arduino`). Patches `espressif32` builder scripts for `ccache`. Adds PlatformIO toolchains to `PATH`. Sets `ESPHOME_DATA_DIR`, `ESPHOME_NOGITIGNORE`, and `CMAKE_*_COMPILER_LAUNCHER`.                                                                                                                                                                                                                                                    |
| `embedded-rust` | `esp-rust`                        | The `riscv32imc-unknown-none-elf` and `riscv32imac-unknown-none-elf` Rust targets. Also `espflash`, `cargo-espflash`, and `ldproxy`. Includes `rust`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `chrome`        | `browser`, `chromium`, `devtools` | `chromium`, `chromium-driver`, `xvfb`, `fonts-liberation`, `fonts-noto-color-emoji`, `libnss3`, `libatk-bridge2.0-0`, `libdrm2`, `libxkbcommon0`, and `libgbm1`. Sets headless flags (`--no-sandbox --disable-dev-shm-usage`) and `google-chrome` and `chrome` symlinks.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `hugo`          | `static-site`                     | The Hugo Extended binary (`/usr/local/bin/hugo`) with Sass and SCSS support.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `caddy`         | `xcaddy`                          | A custom `caddy` binary that `xcaddy` builds with `github.com/caddy-dns/cloudflare`, `github.com/greenpau/caddy-security`, and `github.com/mholt/caddy-l4`. Includes `go`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `audit`         | `review`, `security`, `lint`      | `clang-format`, `clang-tidy`, `cppcheck`, `mypy`, `bandit`, `python3-pytest`, `python3-pytest-cov`, `semgrep` and `ruff` (through `pipx`), `gitleaks`, `osv-scanner`, `hadolint`, `actionlint` (in `/usr/local/bin`), global `typescript` (`tsc`), `@biomejs/biome`, and `knip` (through `npm`), plus `cargo-audit` and `cargo-llvm-cov` when the image includes Rust.                                                                                                                                                                                                                                                                                                                                                                                                                        |

</details>

## 3. Authenticate agents

Save login credentials with `agbox auth`, or export API keys in your host shell.

### Saved credentials (`agbox auth`)

`agbox auth` signs in Google Antigravity (`agy`) or OpenCode OAuth providers. It never bakes credentials into a snapshot. It never shares host credential directories.

```bash
# Sign in to Antigravity inside a zero-share sandbox
agbox auth antigravity

# Sign in to OpenCode providers inside a zero-share sandbox
agbox auth opencode

# Show saved credential status
agbox auth status

# Delete saved credentials
agbox auth logout all
```

`agbox auth` runs these steps:

1. It boots a disposable `agbox-auth-<pid>` sandbox with zero host shares.
1. It runs the interactive login (`agy` or `opencode auth login`) as user `agent`.
1. It captures only allowlisted files, each under 64 KiB. The files are `antigravity-oauth-token`, `installation_id`, `antigravity_state.pbtxt`, `jetski_state.pbtxt`, and `auth.json`.
1. It saves them in `$DATA_DIR/auth/<agent>` (mode `0600`).
1. It deletes `agbox-auth-<pid>` on exit.

On each `agbox run` and `agbox resume`, `agbox` streams saved credentials over `stdin` into the sandbox (mode `0600`). Pass `--no-auth` to skip them for one run or resume.

> [!NOTE]
> You can also sign in inside `agbox run`. When a disposable run ends, `agbox` deletes the sandbox and the session token.

### Per-run API keys

Export your provider API keys in the host shell before `agbox run`:

```bash
export ANTHROPIC_API_KEY="sk-ant-..."
export GEMINI_API_KEY="AIza..."
export OPENAI_API_KEY="sk-..."

agbox run opencode ~/projects/myapp
```

`agbox` streams non-empty keys over `stdin` into `/home/agent/.agbox-keys.sh` (mode `0600`). It never puts secrets in CLI arguments. If key streaming fails, `agbox` stops.

<details>
<summary>Passthrough variables</summary>

- **Model providers:** `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, `GOOGLE_API_KEY`, `GOOGLE_GENERATIVE_AI_API_KEY`, `GROQ_API_KEY`, `OPENROUTER_API_KEY`, `MISTRAL_API_KEY`, `DEEPSEEK_API_KEY`, `COHERE_API_KEY`, `PERPLEXITY_API_KEY`, `TOGETHER_API_KEY`, `FIREWORKS_API_KEY`, `CEREBRAS_API_KEY`, `XAI_API_KEY`, `OLLAMA_HOST`
- **Cloud providers:** `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `AWS_REGION`, `AWS_PROFILE`, `VERTEX_LOCATION`, `GOOGLE_CLOUD_PROJECT`, `GOOGLE_CLOUD_LOCATION`, `AZURE_OPENAI_API_KEY`, `AZURE_OPENAI_ENDPOINT`
- **GitHub and web UI:** `GITHUB_TOKEN`, `GH_TOKEN`, `OPENCODE_SERVER_PASSWORD`, `OPENCODE_SERVER_USERNAME`
- **Terminal:** `COLORTERM`

</details>

## 4. Add global skills and rules

Global skills and rules mount read-only and apply to all projects. Shared directories can also hold project-local skills and instructions.

### Global skills (`agbox skills`)

Store reusable skills in `$DATA_DIR/skills` on the host:

```bash
# Install a skill directory (or a SKILL.md path) into $DATA_DIR/skills/<name>
agbox skills add ~/my-skills/code-review

# Replace an existing global skill
agbox skills add --force ~/my-skills/code-review

# List or delete global skills
agbox skills list
agbox skills rm code-review
```

When `$DATA_DIR/skills` holds a skill, `agbox run` mounts it read-only at `/home/agent/.agbox-skills`. Then it bind-mounts it read-only onto `/home/agent/.gemini/config/skills` and `/home/agent/.config/opencode/skills`. Guest processes, including guest `root`, cannot change the host files. Pass `--no-skills` to skip global skills for one run or resume.

### Global rules (`agbox rules`)

Store standing Markdown instructions in `$DATA_DIR/rules` on the host:

```bash
# Install a Markdown rule file into $DATA_DIR/rules/<name>.md
agbox rules add ~/my-rules/engineering-standards.md

# Save or replace a rule under a custom name
agbox rules add --force --name standards ~/my-rules/engineering-standards.md

# List or print rules
agbox rules list
agbox rules show standards

# Delete one rule or all rules
agbox rules rm standards
agbox rules rm --all
```

`./install.sh` and `agbox setup` install `AGBOX_ENV_RULES.md` into `$DATA_DIR/rules`. This default rule teaches the agent about guest privileges, VCS masking, the `/workspace` layout, and network limits. To delete it, run `agbox rules rm AGBOX_ENV_RULES`. Pass `--no-rules` to skip rules for one run or resume.

When `$DATA_DIR/rules` holds `.md` files (64 KiB maximum each), `agbox run` mounts it read-only at `/home/agent/.agbox-rules`. On each `agbox run` and `agbox resume`, `agbox` stages the rules and bind-mounts them read-only:

- Plain Markdown files and `trigger: always_on` files merge in a fixed order. `AGENTS.md` and `GEMINI.md` come first. Then `*.md` files follow in alphabetical order. The result is `/etc/agbox-global-rules/AGENTS.md` (mode `0444`).
- `agbox` bind-mounts that file read-only onto `/home/agent/.gemini/config/AGENTS.md` and `/home/agent/.config/opencode/AGENTS.md`. Both `agy` and `opencode` read it.
- Antigravity rule files with YAML frontmatter (`trigger: glob`, `model_decision`, or `manual`) go to `/etc/agbox-global-rules/rules/*.md` (mode `0444`). `agbox` bind-mounts that directory read-only onto `/home/agent/.gemini/config/rules`.
- When the remote bridge is active and `--no-rules` is absent, `agbox` merges `/home/agent/.agbox-remote/INSTRUCTIONS.md` into `/etc/agbox-global-rules/AGENTS.md`. This runs even when `$DATA_DIR/rules` is empty.
- Host edits to `$DATA_DIR/rules` apply on the next `agbox run` or `agbox resume`. You do not rebuild `agbox:vN`.
- Antigravity truncates any single rule file larger than 24,000 bytes inline. Keep each rule file concise or split large rules.

### Project skills and instructions

When you share one project directory, `agbox` starts the agent in `/workspace/<name>`. Both agents find these files through the VCS filter while `.git` and `.jj` stay masked:

- `AGENTS.md` and `GEMINI.md`
- `.agents/rules/*.md`
- `.agents/skills/<skill>/SKILL.md`
- `.opencode/skills/<skill>/SKILL.md`

When you share one directory with `antigravity` under the Workspace Hub, `agbox` passes `--add-dir /workspace`. When you share several directories with `antigravity`, `agbox` passes `--add-dir /workspace/<name>` for each directory.

## 5. Run agents and share project directories

By default, `agbox run` mounts an empty `/workspace` FUSE hub (with zero host paths attached) so you can attach shares live. Pass `--no-share-hub` to omit the empty hub when you pass zero paths.

> [!IMPORTANT]
> Place all options before the agent name and the shared paths.

### Run sessions and one-shot commands

```bash
# Run interactive OpenCode in a disposable sandbox
agbox run opencode ~/projects/myapp

# Run Antigravity in a named sandbox (agbox-myapp)
agbox run --name myapp antigravity ~/projects/myapp

# Run one shell command in a disposable sandbox
agbox run --cmd "go test ./..." ~/projects/myapp

# Run with no guest network and custom vCPU and RAM
agbox run --no-net --cpus 2 --memory 4G --cmd "cargo test" ~/projects/crate
```

With `--name <name>`, `agbox` names the sandbox `agbox-<name>` instead of `agbox-run-<pid>`. A name has 1 to 63 ASCII letters, digits, `-`, or `_`. It starts with a letter or digit. `agbox` reserves the names `base` and `run-<digits>`.

If `agbox-<name>` exists, `agbox run` fails and leaves it unchanged. One exception applies. With `--persist`, `agbox run` resumes a suspended `agbox-<name>`.

### Network profiles

Pass `--net <spec>` (alias `--net-rule`) one or more times to change network access for one run:

| Value                             | Effect                                                                                                                      |
| --------------------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| `public`                          | Default. Permits public internet only.                                                                                      |
| `none` or `--no-net`              | Disables all guest networking.                                                                                              |
| `proxy`                           | Enforces proxy-only egress through the host proxy (`127.0.0.1:18080`). Conflicts with other `--net` rules and `--no-proxy`. |
| `host`                            | Permits public internet and host services.                                                                                  |
| `private`                         | Permits public and private networks.                                                                                        |
| `allow@api.anthropic.com:tcp:443` | Permits only the listed endpoint. Accepts comma-separated rules.                                                            |
| `all`                             | Permits all outbound traffic.                                                                                               |

Every active profile except `all` keeps the deny rules for loopback, link-local, multicast, and cloud metadata ranges. The `private` profile permits private ranges. The `host` profile permits host services and keeps `allow@dns` active. It accepts explicit non-metadata IP or CIDR allow rules while cloud metadata ranges stay blocked.

> [!WARNING]
> `--net all` disables the network protections. Use it only for trusted code.

### Mix permissions across project directories

Pass modifiers as `<path>[:opts]` arguments or with repeatable `--share <path[:opts]>` flags:

```bash
# Docs read-only, shared library writable with VCS masked, main repo writable with VCS
agbox run antigravity \
  ~/projects/docs:ro \
  ~/projects/shared-lib:rw,mask \
  ~/projects/main-app:rw,vcs,as=app
```

| Modifier       | Effect                                                                                                                                                    |
| -------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ro`           | Read-only. Writes fail with `EROFS`. The filter hides write permission bits.                                                                              |
| `rw`           | Read-write. This is the default for `agbox run` unless you pass `--ro`.                                                                                   |
| `mask`         | Hides and write-protects 22 VCS names. This is the default. Alias: `mask-vcs`.                                                                            |
| `vcs`          | Allows VCS tools (`git`, `jj`, `hg`, `svn`, `bzr`, `sl`). Write-protects hooks, executable config files, and admin entries.                               |
| `vcs-hooks`    | Like `vcs`, with writable hooks. Needs a writable share.                                                                                                  |
| `secrets`      | Exposes sensitive project files such as `.env`, `*.pem`, and `*.key` inside the share.                                                                    |
| `mask-secrets` | Hides sensitive project files such as `.env`, `*.pem`, and `*.key`. This is the default.                                                                  |
| `as=<name>`    | Mounts the share at `/workspace/<name>`. Uses up to 128 characters. Rejects `.`, `..`, `:`, `,`, `/`, `\`, whitespace, control characters, and VCS names. |

`agbox` rejects conflicting options. Examples are `--ro` with `--rw`, `:ro,rw` on one share, `:ro` with `:vcs-hooks`, and `:vcs` on a single-file share.

> [!WARNING]
> `--no-mask` disables the FUSE VCS filter. The guest then sees `.git` and its hooks. Use it only for trusted agents.

### Add, change, or delete shares live (`agbox share`)

A sandbox with shares mounts a multiplexed `/workspace` Workspace Hub. A host-only Unix socket controls the hub: `$DATA_DIR/run/<id>/ws.sock` (mode `0600`). The socket checks the peer UID with `SO_PEERCRED`. You can manage shares while the sandbox runs or while it is in the suspended state:

```bash
# Start a sandbox with an empty hub
agbox run --name work --share-hub opencode

# Attach a share from another terminal (read-only, VCS masked)
agbox share add agbox-work ~/projects/docs

# Attach a writable VCS share under a custom name
agbox share add --rw --vcs --as app agbox-work ~/projects/main-app

# List shares and open file-handle counts
agbox share list agbox-work

# Make a share read-only and mask its VCS metadata
agbox share set --ro --mask-vcs agbox-work app

# Detach a share
agbox share rm agbox-work docs
```

Rules for `agbox share`:

- `agbox share add` creates a read-only share with masked VCS unless you pass `--rw` (or `:rw`). The `--vcs` flag changes only the VCS policy.
- `agbox share rm` and `agbox share set --ro` fail when the guest holds open writable descriptors.
- `agbox share set --mask-vcs` revokes open descriptors to VCS control files and hides them from listings.
- Live changes persist in `$DATA_DIR/run/<id>/run.meta` across `suspend` and `resume`. They also flush the guest VFS lookup caches.
- When a sandbox matches a service or uses `--profile`, `agbox share add|set|rm` also syncs the share list to the service spec and profile. Pass `--transient` to keep a change session-only.

> [!WARNING]
> Pass `--force` to revoke open handles at once. Open handles then fail with `ESTALE` after a detach and with `EROFS` after a downgrade.

## 6. Persist conversations and manage sandboxes

By default, `agbox run` is disposable. It deletes conversation history on exit. Use `--persist`, `--profile`, or `agbox suspend` for longer work.

| Mechanism                          | What persists                                                                   | Fresh root disk each run? | Best for                                                            |
| ---------------------------------- | ------------------------------------------------------------------------------- | ------------------------- | ------------------------------------------------------------------- |
| `--persist --name <name>`          | Full root disk, installed `apt` packages, build caches, and agent conversations | No                        | Long-lived workspaces with custom packages or warm build caches     |
| `--profile <name>`                 | Agent conversations and history on an `ext4` volume (`agbox-profile-<name>`)    | Yes                       | Clean ephemeral root disks with shared conversation history         |
| `agbox suspend` and `agbox resume` | Full root disk and recorded shares for an existing sandbox                      | No                        | Pausing an active sandbox to free host CPU, RAM, and FUSE processes |

```mermaid
stateDiagram-v2
    direction TB
    [*] --> Creating: agbox run
    Creating --> Running: Boot sandbox
    Running --> Stopped: Exit without persist
    Running --> Suspended: Suspend or exit with persist
    Running --> Detached: Run with detach
    Detached --> Suspended: Suspend
    Detached --> Stopped: Stop
    Suspended --> Running: Resume
    Suspended --> Detached: Resume with detach
    Suspended --> Stopped: Stop
    Stopped --> [*]
```

### Named persistent sandbox (`--persist`)

Use `--persist --name <name>` to keep the root disk across runs:

```bash
# The first run creates agbox-myapp and suspends it on exit
agbox run --persist --name myapp opencode ~/projects/myapp

# The next run resumes agbox-myapp and continues the latest conversation
agbox run --persist --name myapp -c opencode ~/projects/myapp

# Delete the sandbox when you finish
agbox stop agbox-myapp
```

`--persist` keeps conversation databases, artifacts, `apt` packages, and build caches in `agbox-<name>`. A stopped `agbox-<name>` uses no host CPU, RAM, or FUSE processes.

Resuming a suspended sandbox with `agbox run --persist` rejects non-default network, CPU, RAM, port, share access, or VCS mask flags. It also rejects `--remote`, `--no-remote`, `--proxy`, `--no-proxy`, `--proxy-policy`, or `--proxy-opt-in` flags that disagree with the recorded sandbox, and refuses `--profile` sandboxes.

### Conversation profile (`--profile`)

Use `--profile <name>` to keep conversations on a dedicated `ext4` disk (`agbox-profile-<name>`). Each run still boots a fresh root filesystem from `agbox:vN`:

```bash
# Optional: create a profile with a custom disk size (default: 10G)
agbox profile create --size 20G work

# Run a disposable sandbox on profile "work"
agbox run --profile work antigravity ~/projects/myapp

# Continue the latest conversation or a specific one
agbox run --profile work -c antigravity ~/projects/myapp
agbox run --profile work --conversation 1c2a8c1e-6b56-4971-8429-ad0252c024a7 antigravity ~/projects/myapp

# List or delete profiles
agbox profile list
agbox profile rm work
```

A profile name has 48 characters or fewer. `--profile` bind-mounts these guest directories from the profile disk:

- `~/.gemini/antigravity-cli`
- `~/.gemini/config/projects`
- `~/.local/share/opencode`
- `~/.local/state/opencode`

Before it mounts `~/.gemini/antigravity-cli`, `agbox` copies `bin`, `builtin`, and `updater` from the snapshot onto the profile disk. It copies `settings.json` only when that file does not exist on the profile disk. Global skills, rules, and system binaries stay on the snapshot root disk.

A host `flock` on `$DATA_DIR/profiles/.<name>.lock` stops two sandboxes from mounting one profile at the same time.

`agbox resume` also accepts `-c` (`--continue`) and `-s <ID>` (`--session <ID>` or `--conversation <ID>`).

### Suspend, resume, and delete

Suspend a sandbox to free host CPU, RAM, and FUSE processes. The root disk stays.

```bash
agbox suspend agbox-feature-auth
```

`agbox suspend` runs these steps:

1. It runs `msb stop -t 10 <sandbox>`. This stops the guest kernel and keeps the root disk.
1. It writes `$DATA_DIR/run/<id>/suspended` with the share paths and run mode, then deletes `detached`.
1. It unmounts all host FUSE filters. Zero background processes remain.

If you suspend from a second terminal, the foreground `agbox` process exits and skips `msb rm -f`.

> [!NOTE]
> `msb stop` stops the guest kernel. It does not freeze guest RAM. Files on the root disk persist. `agbox resume` starts a new agent process.

Resume a suspended sandbox to continue:

```bash
agbox resume agbox-feature-auth
```

`agbox resume` runs these steps:

1. It checks every recorded share path again with `pathsec.ValidateShare`.
1. It mounts the Workspace Hub (or the older `m*` filters) at the recorded `$DATA_DIR/run/<id>` path.
1. It runs `msb start <sandbox>` and streams current API keys and saved credentials over `stdin`.
1. It starts the recorded agent, `--serve` server, `--remote-control` daemon, or command.

Pass `-d` to detach a `--serve` or `--remote-control` sandbox on resume. If a share check, a FUSE mount, or `msb start` fails, `agbox resume` stops. The sandbox stays suspended.

Delete a running or suspended sandbox and its `$DATA_DIR/run/<id>` state:

```bash
agbox stop agbox-feature-auth
```

Run `agbox status` to show base config, `auth`, `cached_agents`, skills, rules, profiles, and `services` (with linger state). It also shows `remote` (`default_policy` and live bridges), sandboxes (with `share_hub`, share count, and `remote` feature status), snapshots, and storage (including physical disk size).

## 7. Connect by web interface or Remote Control

Instead of a terminal UI, you can serve OpenCode over local HTTP (`--serve`). You can also tunnel Antigravity to `antigravity.google.com` (`--remote-control`). Both modes accept `-d` (`--detach`) and `--persist`.

### OpenCode web interface (`--serve`)

`agbox` runs `opencode serve` in the sandbox. It binds the host port to `127.0.0.1` only.

```bash
# Start in the foreground on a random free loopback port
agbox run --serve ~/projects/myapp

# Start on the fixed host port 127.0.0.1:4096
agbox run --name web --serve --port 4096 ~/projects/myapp
```

With `-d`, `--probe`, or `agbox service`, `agbox` probes `http://127.0.0.1:<port>/doc` until the server answers. Do not combine `-d` and `--probe`.

Local host processes can connect to `127.0.0.1:<port>`. To require HTTP Basic Authentication, set `OPENCODE_SERVER_PASSWORD`. You can also set `OPENCODE_SERVER_USERNAME` (default: `opencode`):

```bash
export OPENCODE_SERVER_USERNAME="admin"
export OPENCODE_SERVER_PASSWORD="choose-a-strong-password"

# Start detached in the background
agbox run --name web -d --serve --port 4096 ~/projects/myapp
```

Suspend with `agbox suspend agbox-web`. Resume with `agbox resume -d agbox-web`. Delete with `agbox stop agbox-web`.

### Antigravity Remote Control (`--remote-control`)

Remote Control connects an `agy` session in the sandbox to `https://antigravity.google.com`. `agy` opens an outbound reverse tunnel over the default `public` profile. You need no `--port` and no inbound firewall rule.

1. Run `agbox auth antigravity` once before you start a detached Remote Control sandbox.
1. Start a named detached sandbox. Add `--persist` to keep its disk after a stop:
   ```bash
   agbox run --persist --name work -d --remote-control ~/projects/myapp
   ```
1. `agbox` starts `agy remote-control start --name agbox-work` in the sandbox. Then it returns your shell prompt.
1. Open `https://antigravity.google.com`. Select `agbox-work` in the instance switcher.
1. Suspend with `agbox suspend agbox-work`. Delete with `agbox stop agbox-work`.

Pass `--remote-control` without `-d` to keep the terminal UI open:

```bash
agbox run --remote-control ~/projects/myapp
```

Inside any interactive `agy` session, `/remote-control` and `/remote-control off` toggle Remote Control.

### Auto-start with `systemd --user` (`agbox service`)

Use `agbox service` to start headless sandboxes at boot without login. Services stay active after logout. `agbox` installs one template unit (`agbox@.service`) in `${XDG_CONFIG_HOME:-~/.config}/systemd/user`. It stores each service spec in `$DATA_DIR/services/<name>.json` (mode `0600`).

```mermaid
flowchart LR
    SD["systemd --user (agbox@.service)"] -->|"Type=notify, WatchdogSec=90s"| SUP["agbox __service-run"]
    SUP -->|"Health poll (15s)"| VM["msb microVM + FUSE Hub"]
    SUP -->|"READY=1 / WATCHDOG=1"| SD
    SUP -->|"Stop (KillMode=mixed): stop VM, flush disk, unmount FUSE"| VM
```

The supervisor sends `READY=1` after the first healthy check and `WATCHDOG=1` on each healthy poll. After 3 failed checks in a row, it exits non-zero so `systemd` restarts the unit:

- **`opencode serve` (`--serve --port N`):** Probes `http://127.0.0.1:<port>/doc`.
- **`agy remote-control` (`--remote-control`):** Runs `msb ping` and checks `agy remote-control status`.
- **Command mode (`--cmd`):** Sends `READY=1` after the sandbox starts. It runs `msb ping` every 15 seconds while the command stays active. It exits non-zero after 3 consecutive failed `msb ping` checks.

| Subcommand                    | Flags and behavior                                                                                                     |
| ----------------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| `add <name> [run-opts] ...`   | Saves a headless spec. Accepts `--force`, `--enable`, `--now`, `--no-linger`, and `--env-file PATH`.                   |
| `list`, `status`              | Lists configured services and prints `systemd-logind` user linger state.                                               |
| `show <name>`                 | Prints effective service settings from the spec and linked profile or persist state.                                   |
| `set <name> [options...]`     | Updates an existing service and its linked profile. Accepts `--cpus`, `--memory`, share, proxy, net, and `--restart`.  |
| `enable <name>`               | Installs `agbox@.service`, enables user linger (unless `--no-linger`), and enables the unit. Pass `--now` to start it. |
| `disable <name>`              | Disables `agbox@<name>.service` at boot. Pass `--now` to stop it immediately.                                          |
| `start\|stop\|restart <name>` | Starts, stops, or restarts `agbox@<name>.service`.                                                                     |
| `logs <name>`                 | Prints journal logs for `agbox@<name>.service`. Accepts `-f` (`--follow`) and `-n N` (`--lines N`).                    |
| `rm <name>`                   | Stops and disables `agbox@<name>.service`, then deletes its spec. Pass `--force` to ignore unit errors.                |
| `linger [status\|enable]`     | Prints or enables `systemd-logind` user linger for boot without login.                                                 |

```bash
# Save a persistent Remote Control service and enable it at boot
agbox service add work --persist --remote-control ~/projects/myapp
agbox service enable --now work

# Save an OpenCode web UI service with a mode 0600 secret env file
chmod 600 ~/.config/agbox-web.env
agbox service add --env-file ~/.config/agbox-web.env web --profile dev --serve --port 4096 ~/projects/myapp
agbox service enable --now web

# Inspect services, user linger state, and journal logs
agbox service list
agbox service show work
agbox service set work --cpus 8 --memory 16G --add-share ~/projects/docs:ro --restart
agbox service logs -f work
agbox service linger status

# Stop, disable, or delete a service
agbox service disable --now work
agbox service rm work
```

Rules for `agbox service`:

- Services require a headless mode: `--remote-control`, `--serve --port N`, or `--cmd "shell"`. `agbox` rejects interactive TUI runs.
- `agbox service enable` activates `systemd-logind` user linger (`loginctl enable-linger <user>`) unless you pass `--no-linger`. If polkit blocks unprivileged linger, run `sudo loginctl enable-linger <user>` once. Services then start at boot without login and survive logout.
- Saved `agbox auth` credentials stream automatically at boot. Every `--env-file` must be a regular file with mode `0600` or stricter and zero symlinks. `agbox` never writes secrets into `agbox@.service`.
- After an unclean host reboot, the supervisor recovers stopped `--persist` sandboxes and deletes stale ephemeral sandboxes before startup.
- `agbox service set` applies share edits live to a running Workspace Hub and updates `run.meta`. On supervised `--persist` restarts, `agbox` reconciles Workspace Hub shares, `--proxy-policy`, `--proxy-opt-in`, and `--auth`/`--skills`/`--rules`/`--agent-cache` toggles from the service spec. Pass `--recreate` to `agbox service set` to stop, delete the `--persist` sandbox, and restart for VM-level changes (`--cpus`, `--memory`, `--net`, `--proxy`, `--remote`, `--port`). `agbox service show` reports share, restartable, and VM-level drift.

## 8. Run approved commands on a remote machine

Use `agbox remote` to let a sandboxed agent request commands on a pre-connected remote machine under policy and human review. The guest keeps its default firewall or `--no-net`, and no remote credentials enter the microVM.

```mermaid
flowchart LR
    GUEST["Guest (agbox-remote)"] --> BRIDGE["In-Memory FUSE Bridge (remote.sock)"]
    BRIDGE --> BROKER["Host Broker (Policy + Phase 1/2 TTY)"]
    BROKER <-->|"TLS 1.3 mTLS + 60-bit SAS"| DAEMON["Remote Daemon (execve, no shell)"]
```

`agbox run` mounts the in-memory remote bridge at `/home/agent/.agbox-remote` and links `/usr/local/bin/agbox-remote` by default. Pass `--no-remote` or set `AGBOX_REMOTE=0` to disable it. Without an attached host broker, every guest `agbox-remote` call returns `exit 126` (`agbox-remote: command denied`).

### Quick workflow

1. **Install and start the daemon on the remote machine:**

   ```bash
   # On the remote machine (no KVM, msb, or FUSE required)
   ./install.sh --remote-only
   agbox remote serve --listen 192.168.1.50 --allow-from 192.168.1.10/32 --allow-cwd /srv/app
   ```

   `agbox remote serve` prints its bound `IP:PORT` and waits for pairing.

1. **Create a starter policy and connect from the host:**

   ```bash
   # On the host running the agbox sandbox
   agbox remote policy init
   agbox remote policy check
   agbox remote policy test -- uname -a
   agbox remote connect --sandbox agbox-myapp 192.168.1.50:41234
   ```

   Both terminals show a 12-character Short Authentication String (`XXXX-XXXX-XXXX`) bound to the TLS 1.3 mTLS session. Check that both codes match, then enter `y` at `Confirm match [y/N]:` on both terminals.

1. **Run structured commands from the sandbox:**

   ```bash
   agbox-remote --cwd /srv/app -- git status -s
   agbox-remote --stdin-file payload.json -- jq .data
   agbox-remote --stdin -- jq .data < payload.json
   ```

   The broker evaluates your hot-reloaded JSON policy (`deny > ask > allow > session > default`). Neither the broker nor the daemon runs a shell.

### Remote install without Go and SSH tunnels

On a remote machine without Go, cross-compile a static binary on your host and copy it over:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -buildvcs=false -trimpath -o agbox-linux-arm64 ./cmd/agbox
```

When the remote machine sits behind NAT or a firewall, run `agbox remote serve` over an SSH local forward (`-t` allocates the required TTY):

```bash
# Terminal 1 (Remote daemon over SSH tunnel)
ssh -t -L 127.0.0.1:49200:127.0.0.1:49200 user@remote \
  agbox remote serve --listen 127.0.0.1:49200 --allow-from 127.0.0.1/32

# Terminal 2 (Host broker)
agbox remote connect 127.0.0.1:49200
```

### Dynamic sandbox attachment and cancellation

- **Automatic attachment:** With no `--sandbox` flag, `agbox remote connect` attaches when 1 remote-enabled sandbox runs. If 0 run, it waits and attaches when one starts. If more than 1 run, it prompts you to pick one.
- **Named attachment:** `--sandbox` accepts `foo` or `agbox-foo`. It waits and re-attaches automatically across sandbox restarts while keeping the paired TLS link active.
- **Active cancel:** Press `Ctrl-C` during command execution to cancel only the active remote command without dropping the TLS link. Press `Ctrl-C` while idle to send `BYE` and exit cleanly.

> [!WARNING]
>
> - If the policy file becomes unreadable, world-writable, symlinked, or invalid during hot-reload, the broker switches to fail-closed `DENY-ALL` until a valid file replaces it.
> - Pass `--allow-new-privs` or `--allow-root` to `agbox remote serve` only when required. By default, the daemon runs non-root and sets `PR_SET_NO_NEW_PRIVS` on every child process.

<details>
<summary>Interactive review keys (Phase 1, Phase 2, and idle menu)</summary>

Every decision needs a letter plus Enter. Bare Enter, EOF, or timeout defaults to `[d]` Deny. `--ask-timeout` starts when a prompt appears and pauses while `$EDITOR` or `$PAGER` runs.

**Phase 1 (request review):**

| Key | Action                                                                                                                               |
| --- | ------------------------------------------------------------------------------------------------------------------------------------ |
| `a` | Approve the request as shown.                                                                                                        |
| `o` | Approve the request and enable Phase 2 output review (shown when output review is off).                                              |
| `l` | Approve a `--stream` command for live-streamed execution without Phase 2 output review.                                              |
| `s` | Approve this exact command for the session (shown only when stdin is empty and executable is not an interpreter).                    |
| `e` | Edit the request JSON in a hardened `$EDITOR` (`tmpfs` temp file, no swap or history). Re-checks policy before returning to Phase 1. |
| `i` | Edit non-empty UTF-8 stdin in `$EDITOR` and return to Phase 1.                                                                       |
| `v` | View full sanitized stdin in `$PAGER` (shown when stdin is non-empty).                                                               |
| `m` | Deny with a one-line operator note sent back to the guest.                                                                           |
| `d` | Deny with uniform `exit 126` (default on bare Enter or timeout).                                                                     |

**Phase 2 (output review, enabled with `--output-review`, policy, or `[o]`):**

| Key        | Action                                                                                                                                      |
| ---------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| `a`        | Approve and send output and exit code to the guest. When redacted, `agbox-remote` prints `the host broker redacted <N> secret pattern(s).`. |
| `v`        | View full sanitized output in `$PAGER` (shown when output is non-empty).                                                                    |
| `r`        | Redact the single non-empty UTF-8 stream in `$EDITOR` and return to Phase 2.                                                                |
| `r1`, `r2` | Redact stdout (`r1`) or stderr (`r2`) when both streams are non-empty UTF-8.                                                                |
| `x`        | Drop output streams and return only the exit code. `agbox-remote` prints `the operator dropped command output.`.                            |
| `m`        | Deny with a one-line operator note.                                                                                                         |
| `d`        | Deny and drop the entire response with uniform `exit 126` (default).                                                                        |

**Idle menu (when no request is active):**

| Key | Action                                                                               |
| --- | ------------------------------------------------------------------------------------ |
| `w` | Switch the attached sandbox.                                                         |
| `n` | Connect or disconnect a remote daemon (`HOST:PORT`) without restarting the reviewer. |
| `t` | Toggle Phase 2 output review for subsequent runs.                                    |
| `c` | List or clear temporary session approvals.                                           |
| `k` | Cancel an active live-streamed remote command.                                       |
| `q` | Send `BYE` and exit cleanly.                                                         |

</details>

<details>
<summary>CLI options for agbox remote and in-VM agbox-remote</summary>

**`agbox remote serve [options]`:**

| Option                  | Effect                                                                                                     |
| ----------------------- | ---------------------------------------------------------------------------------------------------------- |
| `--listen IP[:PORT]`    | Bind a specific IP or `IP:PORT` (default: all interfaces, ephemeral port).                                 |
| `--port PORT`           | Bind a specific port. Conflicts with `--listen IP:PORT`.                                                   |
| `--allow-from CIDR,...` | Permit only matching source IPs or CIDRs (repeatable).                                                     |
| `--allow-cwd DIR`       | Restrict remote working directories to `DIR` (repeatable, canonicalized).                                  |
| `--path DIR:...`        | Override remote `PATH` before sanitization. Conflicts with `--strict-path`.                                |
| `--strict-path`         | Limit remote `PATH` to trusted system directories only.                                                    |
| `--pass-env VAR`        | Forward safe host variable `VAR` to remote commands (repeatable, rejects `LD_*`, `PATH`, and shell hooks). |
| `--max-output BYTES`    | Cap combined stdout and stderr (default `256K`, max `2M`).                                                 |
| `--max-stdin BYTES`     | Cap stdin payload size (default `256K`, max `256K`).                                                       |
| `--exec-timeout DUR`    | Cap remote command duration (default `300s`).                                                              |
| `--idle-timeout DUR`    | Exit after idle duration (default `4h`).                                                                   |
| `--reconnect-grace DUR` | Hold pinned peer identity after TCP drop (default `5m`).                                                   |
| `--allow-new-privs`     | Disable `PR_SET_NO_NEW_PRIVS` on child processes.                                                          |
| `--allow-root`          | Allow running the daemon as `root`.                                                                        |

**`agbox remote connect [options] <HOST:PORT>`:**

| Option                   | Effect                                                                     |
| ------------------------ | -------------------------------------------------------------------------- |
| `--sandbox NAME`         | Attach to `NAME` (`foo` or `agbox-foo`) and re-attach across restarts.     |
| `--policy PATH`          | Load and hot-reload JSON policy (default: `$DATA_DIR/remote-policy.json`). |
| `--no-policy`            | Ignore `$DATA_DIR/remote-policy.json` and prompt on every command.         |
| `--no-proxy`             | Do not attach to the sandbox `proxy.sock`.                                 |
| `--output-review`        | Enable Phase 2 output review on every executed command.                    |
| `--response-review`      | Enable Phase 2 review on every proxy response.                             |
| `--redact-pattern REGEX` | Add an extra baseline secret redaction regex (repeatable).                 |
| `--max-output BYTES`     | Cap combined stdout and stderr (default `256K`, max `2M`).                 |
| `--ask-timeout DUR`      | Phase 1 and Phase 2 review timeout (default `120s`).                       |
| `--audit-log PATH`       | Write redacted JSONL audit log (default: `$DATA_DIR/remote-audit.jsonl`).  |
| `--allow-root`           | Allow running the broker as `root`.                                        |

**`agbox remote policy <init|check|test>`:**

| Subcommand                                                        | Purpose                                                                             |
| ----------------------------------------------------------------- | ----------------------------------------------------------------------------------- |
| `init [--output PATH] [--force]`                                  | Write starter policy JSON at mode `0600` (default: `$DATA_DIR/remote-policy.json`). |
| `check [--policy PATH \| PATH]`                                   | Check policy syntax, file permissions, and GTFOBins warnings.                       |
| `test [--policy PATH] [--cwd DIR] [--stdin] [--] <EXEC> [ARG...]` | Dry-run policy evaluation for one command without connecting.                       |

**In-VM `agbox-remote [options] [--] <EXECUTABLE> [ARG...]`:**

| Option or exit code  | Meaning                                                                                                                |
| -------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| `--cwd DIR`          | Absolute remote working directory.                                                                                     |
| `--exec-timeout DUR` | Requested timeout in seconds or Go duration (max `24h`, alias: `--timeout`).                                           |
| `--reason "TEXT"`    | Short explanation shown to the host operator during Phase 1 review.                                                    |
| `--stdin`            | Read opt-in stdin from a pipe, heredoc, or file redirect (max 256 KiB, rejects TTY).                                   |
| `--stdin-file PATH`  | Read opt-in stdin from a regular guest file only (rejects non-regular files, max 256 KiB).                             |
| `--stream`           | Stream stdin, stdout, and stderr in real time over pipes (no PTY). Incompatible with `--stdin-file` and output review. |
| Exit `0..255`        | Remote command exit code on completed runs.                                                                            |
| Exit `126`           | Command denied by policy or operator, or no host broker attached.                                                      |
| Exit `124`           | Approved command timed out on the remote machine.                                                                      |
| Exit `2`             | Local `agbox-remote` flag, path, or stdin size error.                                                                  |
| Exit `130` or `143`  | Cancelled locally by `SIGINT` or `SIGTERM` (also cancels remote execution).                                            |

</details>

<details>
<summary>JSON policy schema and audit log</summary>

**Policy schema (`version: 1`, unknown fields rejected):**

- **Top-level fields:** `version` (`1`), optional `description` and `comment`, `default_action` (`"ask"` or `"deny"`), `per_run_output_review` (`"off"`, `"ask_only"`, or `"always"`), `limits`, `auto_redact`, and `rules` (max 500).
- **`limits`:** `max_stdin_bytes` (default and max 256 KiB), `max_output_bytes` (default 256 KiB, max 2 MiB combined), `max_exec_timeout_sec` (default 300), and `ask_timeout_sec` (default 120).
- **`auto_redact`:** `enabled` (default `true`) and `extra_patterns` (max 100 regexes, 1024 bytes each). Baseline redaction masks PEM private keys (complete or truncated), AWS keys, provider tokens, JWTs, auth headers, cookies, and URL userinfo.
- **`rules`:** `id`, `action` (`"deny"`, `"ask"`, or `"allow"`), `output_review`, `executables` (no `"*"` in `allow`), `args` (`exact`, `prefix`, anchored `arg_patterns`, `max_args`, `forbid_arg_patterns`, or explicit `allow_any_args: true`), `cwd_allow`, `cwd_deny`, `allow_stdin` (default `false` for `allow`), and `allow_interpreter` (default `false`).
- **Precedence and guardrails:** Evaluation order is `deny > ask > allow > session > default_action`. Built-in guardrails block `allow` rules on shells, interpreters, and wrappers unless the rule sets `allow_interpreter: true`. `policy check` warns on broad GTFOBins rules (`git`, `tar`, `find`, `kubectl`, `curl`, `rsync`, `ssh`).
- **Hot-reload checks:** The broker polls every 1 second and before each request. It opens the file with `O_NOFOLLOW`, checks regular file type, size (`<= 512 KiB`), owner UID, and mode (`0600` or no group/world write). It fails closed to `DENY-ALL` on any error.

**Audit log (`$DATA_DIR/remote-audit.jsonl`):**

- Opens with `O_NOFOLLOW|O_APPEND|O_CREAT` at mode `0600` and rotates to `.1` at 10 MiB.
- Redacts secrets in logged `args` and Phase 1 `edits`.
- Records only `stdin` SHA-256 digest and byte length, never raw stdin bytes.
- Coalesces repeated identical denials into one summary entry.

</details>

### HTTP/HTTPS proxy and unified review

By default, `agbox run` enables the in-VM HTTP/HTTPS proxy (`127.0.0.1:18080`, ephemeral per-sandbox ECDSA CA). It fails closed by denying requests unless policy allows or `agbox review` approves them. When direct network access is active (such as default `--net public`), `agbox` defaults to opt-in mode and exports `AGBOX_PROXY_URL` and CA trust without global `HTTP_PROXY` or `HTTPS_PROXY` variables. When the proxy is the sole network route (`--net proxy`, `--no-net --proxy`, or `--net none --proxy`), `agbox` exports global `HTTP_PROXY` and `HTTPS_PROXY` variables unless you pass `--proxy-opt-in`. Pass `--no-proxy` or set `AGBOX_PROXY=0` to disable the proxy.

```bash
# Start a proxy-only sandbox
agbox run --name myapp --net proxy opencode ~/projects/myapp

# Review proxy requests and remote commands in one terminal
agbox review --sandbox agbox-myapp
agbox proxy policy init
agbox proxy policy test --method GET https://api.github.com/repos/foo/bar
```

`agbox review` attaches to `proxy.sock` and `remote.sock` in one terminal. Pass `<HOST:PORT>` at startup, or press `[n]` while idle to connect or disconnect a remote daemon. Press `[k]` while idle to cancel an active `--stream` command approved with `[l]`.

**Proxy review keys (Phase 1 and Phase 2):**

| Phase   | Key                | Action                                                                                               |
| ------- | ------------------ | ---------------------------------------------------------------------------------------------------- |
| Phase 1 | `a`, `o`           | Allow once (`a`), or allow once with Phase 2 response review (`o`).                                  |
| Phase 1 | `s`, `sd`, `dd`    | Allow exact path for session (`s`), allow domain for session (`sd`), or deny domain (`dd`).          |
| Phase 1 | `sp`               | Save a literal allow rule to the active policy file.                                                 |
| Phase 1 | `v`, `d`           | View full request in `$PAGER` (`v`), or deny (`d`, default).                                         |
| Phase 2 | `a`, `v`, `r`, `d` | Approve (`a`), view in `$PAGER` (`v`), redact UTF-8 body in `$EDITOR` (`r`), or deny (`d`, default). |

**Policy files and persistent resume:**

- `agbox` loads `$DATA_DIR/policy.json` (unified command and proxy policy) or `$DATA_DIR/proxy-policy.json` (proxy-only policy). If both files exist, delete one or pass `--proxy-policy PATH`.
- Resuming a suspended `--persist` sandbox rejects `--proxy`, `--no-proxy`, `--proxy-policy`, or `--proxy-opt-in` flags that differ from the recorded sandbox. Run `agbox stop <sandbox>` to change them.

## 9. Update agents and customize the base image

Use `agbox update` to refresh `agy` and `opencode` quickly. Use `agbox edit-base` to add categories or packages to the base snapshot.

### Update agent binaries (`agbox update`)

`agbox update` caches newer `agy` or `opencode` releases in `$DATA_DIR/agents`. You do not rebuild `agbox:vN`.

```bash
# Update all agents in the base image
agbox update

# Update one agent
agbox update antigravity
agbox update opencode

# Show cached versions and SHA-256 digests
agbox update status

# Revert to the binaries in the base snapshot
agbox update clear
```

`agbox update` runs these steps:

1. It boots a disposable `agbox-update-<pid>` sandbox with zero host shares, zero API keys, and zero saved credentials.
1. It runs the upstream HTTPS (TLS 1.2 or newer) installer in that sandbox and checks `--version`.
1. It streams the new binary to the host. It checks the ELF header (`\x7fELF`), the size bounds, and `st_nlink == 1`.
1. It records SHA-256 digests in `manifest.json` and seals the binary at mode `0755` in `$DATA_DIR/agents/bin`.
1. On later runs, it mounts `$DATA_DIR/agents` read-only at `/home/agent/.agbox-agents`. It bind-mounts the verified binaries read-only over the guest binary paths.

Pass `--no-agent-cache` to `agbox run` or `agbox resume` to skip the cache for one session.

### Change the base image (`agbox edit-base`)

`edit-base` changes the base sandbox and saves a new snapshot (`agbox:v<N+1>`):

```bash
# Open the interactive category selector
agbox edit-base

# List categories and packages
agbox edit-base --list

# Install categories and save a new snapshot
agbox edit-base --add chrome,hugo,caddy

# Run a command, or open a root shell, in the base sandbox
agbox edit-base --cmd "apt-get update && apt-get install -y jq"
agbox edit-base --shell
```

Pass `--no-snap` to keep edits in `agbox-base` without a new snapshot.

## 10. CLI reference, environment variables, and deletion

### Commands

Run `agbox <mode> --help` for the flags of each mode. Run `agbox --help` for the full list.

| Command                                                                                                         | Purpose                                                                                                                                                            |
| --------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `agbox setup`                                                                                                   | Checks `msb`, `/dev/kvm`, FUSE, and runs a sandbox smoke test.                                                                                                     |
| `agbox version`                                                                                                 | Prints the version. `agbox --version` does the same.                                                                                                               |
| `agbox completion bash`                                                                                         | Prints the bash completion script to `stdout`.                                                                                                                     |
| `agbox create-base [--force] [--add <categories>] <opencode\|antigravity\|both>`                                | Creates the base sandbox and saves `agbox:vN`.                                                                                                                     |
| `agbox edit-base [--add <categories>] [--list] [--shell] [--cmd "shell"] [--no-snap] [categories...]`           | Changes the base sandbox. Saves `agbox:v<N+1>` unless you pass `--no-snap`.                                                                                        |
| `agbox update [antigravity\|opencode\|both\|status\|clear [antigravity\|opencode\|all]]`                        | Caches checked agent binaries in `$DATA_DIR/agents`.                                                                                                               |
| `agbox auth [antigravity\|opencode\|status\|logout [antigravity\|opencode\|all]]`                               | Signs in inside a disposable sandbox and saves credentials.                                                                                                        |
| `agbox skills [list\|add [--force] <path>\|rm <name>]`                                                          | Manages global skills.                                                                                                                                             |
| `agbox rules [list\|add [--force] [--name NAME] <file.md>\|show [<name>]\|rm <name\|--all>]`                    | Manages global rules.                                                                                                                                              |
| `agbox profile [list\|create [--size SIZE] <name>\|rm [--force] <name>]`                                        | Manages `ext4` conversation profiles.                                                                                                                              |
| `agbox share <list\|add\|set\|rm> <sandbox> [...]`                                                              | Manages `/workspace` shares on a running or suspended sandbox.                                                                                                     |
| `agbox service <list\|show\|set\|add\|enable\|disable\|start\|stop\|restart\|logs\|rm\|linger> [...]`           | Manages `systemd --user` services (`agbox@.service`) that start at boot and stay active after logout.                                                              |
| `agbox remote <serve\|connect\|policy> [...]`                                                                   | Runs the remote command daemon, pairs a host approval broker with a sandbox, or manages policy files.                                                              |
| `agbox review [options] [<HOST:PORT>]`                                                                          | Reviews and approves HTTP/HTTPS proxy requests and remote commands in one terminal.                                                                                |
| `agbox proxy policy <init\|check\|test\|diff\|apply> [...]`                                                     | Creates, checks, dry-runs, diffs, or atomically applies HTTP/HTTPS proxy policy files.                                                                             |
| `agbox proxy <lock\|unlock> <SANDBOX>`                                                                          | Locks or unlocks live proxy egress for a running sandbox.                                                                                                          |
| `agbox run [options] [opencode\|antigravity] [path[:opts]...]`                                                  | Restores a sandbox and runs an agent or command.                                                                                                                   |
| `agbox suspend <sandbox>`                                                                                       | Stops a sandbox, keeps its root disk, and unmounts its shares.                                                                                                     |
| `agbox resume [-d] [-c] [-s\|--session ID] [--no-auth] [--no-skills] [--no-rules] [--no-agent-cache] <sandbox>` | Checks shares, mounts FUSE, starts the sandbox, and restarts its agent.                                                                                            |
| `agbox stop <sandbox>`                                                                                          | Deletes a running or suspended sandbox and unmounts its shares.                                                                                                    |
| `agbox remove [-y]`                                                                                             | Deletes all `agbox` state. See [Delete all state](#delete-all-state-agbox-remove).                                                                                 |
| `agbox prune [-n\|--dry-run]`                                                                                   | Deletes old unused `agbox:v*` snapshots (keeping the active base snapshot), prunes unused OCI images, and cleans stale run directories.                            |
| `agbox status [--json]`                                                                                         | Shows base config, `auth`, `cached_agents`, skills, rules, profiles, `services`, `remote`, sandboxes, snapshots, and storage. Pass `--json` for structured output. |
| `agbox dashboard [--once] [--json]`                                                                             | Opens the terminal dashboard for sandboxes, shares, proxy bridges, and alerts.                                                                                     |
| `agbox scan [--json] [--fail-high] [<DIR>]`                                                                     | Runs an offline supply-chain, prompt-injection, and sensitive-file scan on a directory.                                                                            |
| `agbox selftest [--json]`                                                                                       | Runs offline security self-tests against local `agbox` engines.                                                                                                    |
| `agbox tripwire <status\|rotate\|add <TOKEN>> [--json]`                                                         | Manages decoy credential tokens planted in sandboxes.                                                                                                              |

Every mode (including `version` and `--version`) rejects host `root` unless you pass `--allow-root` or set `AGBOX_ALLOW_ROOT=1`.

### `agbox run` options

Place all options before the agent name and the paths.

| Option                      | Effect                                                                                                                           |
| --------------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| `--name NAME`               | Names the sandbox `agbox-NAME` instead of `agbox-run-<pid>`.                                                                     |
| `--persist`                 | Keeps the named sandbox on exit and resumes it on a repeat run.                                                                  |
| `--profile NAME`            | Mounts the `ext4` profile `agbox-profile-NAME` for conversations.                                                                |
| `-c`, `--continue`          | Continues the latest conversation in terminal mode.                                                                              |
| `-s ID`, `--session ID`     | Continues conversation `ID`. Alias: `--conversation`.                                                                            |
| `--no-auth`                 | Skips saved credentials from `$DATA_DIR/auth`.                                                                                   |
| `--no-skills`               | Skips global skills from `$DATA_DIR/skills`.                                                                                     |
| `--no-rules`                | Skips global rules from `$DATA_DIR/rules`.                                                                                       |
| `--no-agent-cache`          | Skips cached agent binaries from `$DATA_DIR/agents`.                                                                             |
| `--remote`                  | Requires the remote FUSE bridge (enabled by default).                                                                            |
| `--no-remote`               | Disables the remote FUSE bridge (distinct from `--remote-control`).                                                              |
| `--proxy`                   | Requires the in-VM HTTP/HTTPS proxy (enabled by default, fails closed).                                                          |
| `--no-proxy`                | Disables the in-VM HTTP/HTTPS proxy.                                                                                             |
| `--proxy-policy PATH`       | Uses `PATH` as the host proxy policy or unified policy file.                                                                     |
| `--proxy-opt-in`            | Keeps proxy opt-in without global `HTTP_PROXY` or `HTTPS_PROXY` (default with direct network).                                   |
| `--share PATH[:OPTS]`       | Shares a host path. Modifiers: `ro`, `rw`, `mask`, `vcs`, `vcs-hooks`, `secrets`, `mask-secrets`, `as=NAME`.                     |
| `--share-hub`               | Requires the `/workspace` FUSE hub for live shares (enabled by default when masking is active).                                  |
| `--no-share-hub`            | Disables the empty `/workspace` FUSE hub when you pass no paths.                                                                 |
| `--ro`, `--rw`              | Sets the default share access. Rejects a conflicting modifier.                                                                   |
| `--mask-vcs`                | Masks VCS metadata in directory shares. This is the default.                                                                     |
| `--vcs`                     | Allows VCS metadata and write-protects hooks.                                                                                    |
| `--vcs-hooks`               | Allows VCS metadata and writable hooks on writable shares.                                                                       |
| `--no-mask`                 | Disables the FUSE VCS filter and exposes `.git` to the guest.                                                                    |
| `--serve`                   | Runs `opencode serve` and binds the web UI to `127.0.0.1`.                                                                       |
| `--port N`                  | Uses the fixed loopback port `N` for `--serve`. The default is random.                                                           |
| `--probe`                   | With `--serve`: waits for `/doc`, then exits. Do not combine with `-d` or `--persist`.                                           |
| `--remote-control`          | Runs `agy` with Remote Control for `antigravity.google.com`.                                                                     |
| `-d`, `--detach`            | Keeps `--serve` or `--remote-control` running in the background.                                                                 |
| `--cmd "shell"`             | Runs one command in the sandbox and exits.                                                                                       |
| `--setup-cmd "shell"`       | Runs a setup command inside the sandbox before the main command or agent session.                                                |
| `--lock-net`                | Locks proxy egress after `--setup-cmd` finishes. Requires `--setup-cmd` and proxy-only networking (`--net proxy` or `--no-net`). |
| `--no-tripwire`             | Disables planting decoy credential files in the sandbox.                                                                         |
| `--no-net`                  | Disables guest networking.                                                                                                       |
| `--net SPEC`                | Sets a network profile or rule. Repeatable. See [Network profiles](#network-profiles).                                           |
| `--cpus N`, `--memory SIZE` | Overrides the vCPU count or RAM size for this run.                                                                               |

Options also accept the `--name=NAME` form. A `--` argument ends option parsing.

> [!NOTE]
> The agent is `opencode` or `antigravity`. The default is the agent in the base snapshot.

### Environment variables

| Variable                   | Default                                                                                            | Purpose                                                                                                                                                                                                        |
| -------------------------- | -------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `AGBOX_DATA_DIR`           | `~/.local/share/agbox`                                                                             | Host directory for `config`, `auth`, `agents`, `skills`, `rules`, `profiles`, `services`, and `run/<id>`.                                                                                                      |
| `MSB_HOME`                 | `~/.microsandbox`                                                                                  | Host directory for `msb` runtime state, base snapshots, and profile volumes.                                                                                                                                   |
| `XDG_CONFIG_HOME`          | `~/.config`                                                                                        | Base directory for systemd user units (`$XDG_CONFIG_HOME/systemd/user/agbox@.service`). Must be an absolute path.                                                                                              |
| `XDG_DATA_HOME`            | `~/.local/share`                                                                                   | Base directory for default bash completion installs.                                                                                                                                                           |
| `AGBOX_INSTALL_DIR`        | `~/.local/bin` (`/usr/local/bin` for `root`)                                                       | Directory where `install.sh` installs the binary.                                                                                                                                                              |
| `AGBOX_COMPLETION_DIR`     | `~/.local/share/bash-completion/completions` (`/usr/share/bash-completion/completions` for `root`) | Directory where `install.sh` installs the bash completion script.                                                                                                                                              |
| `AGBOX_ALLOW_ROOT`         | `0`                                                                                                | Set to `1` to let `install.sh` and `agbox` run as `root`.                                                                                                                                                      |
| `AGBOX_CPUS`               | `max(4, floor(80% host CPUs))`                                                                     | Default vCPU count for `create-base` and `run`.                                                                                                                                                                |
| `AGBOX_MEMORY`             | `max(8G, floor(50% host RAM))`                                                                     | Default guest RAM size for `create-base` and `run`.                                                                                                                                                            |
| `AGBOX_ROOT_DISK`          | `50G`                                                                                              | Default sparse root disk size for `create-base` and `edit-base`.                                                                                                                                               |
| `AGBOX_PROFILE_DISK`       | `10G`                                                                                              | Default `ext4` disk size for `agbox profile create` and `run --profile`.                                                                                                                                       |
| `AGBOX_MASK_VCS`           | `strict`                                                                                           | VCS filter policy: `strict`, `auto`, or `off`.                                                                                                                                                                 |
| `AGBOX_REMOTE`             | `1`                                                                                                | Enables or disables the remote FUSE bridge on `agbox run` and `agbox service add`. Accepts `1`/`true`/`yes`/`on` or `0`/`false`/`no`/`off` and rejects invalid values.                                         |
| `AGBOX_PROXY`              | `1`                                                                                                | Enables or disables the proxy FUSE bridge on `agbox run` and `agbox service add` (fails closed by denying proxy requests). Accepts `1`/`true`/`yes`/`on` or `0`/`false`/`no`/`off` and rejects invalid values. |
| `AGBOX_ALLOW_OUTSIDE_HOME` | `0`                                                                                                | Set to `1` to allow shares outside `$HOME`. The blocklists still apply.                                                                                                                                        |
| `AGBOX_OPENCODE_VERSION`   | `latest`                                                                                           | The npm version or tag of `opencode-ai` for `create-base` and `update`.                                                                                                                                        |
| `AGBOX_AGY_INSTALLER_URL`  | `https://antigravity.google/cli/install.sh`                                                        | The `agy` installer URL for `create-base` and `update`. It must use HTTPS.                                                                                                                                     |
| `OPENCODE_SERVER_PASSWORD` | unset                                                                                              | HTTP Basic Auth password for `agbox run --serve`.                                                                                                                                                              |
| `OPENCODE_SERVER_USERNAME` | `opencode`                                                                                         | HTTP Basic Auth username for `agbox run --serve`.                                                                                                                                                              |

The values `1`, `true`, and `yes` mean `strict` for `AGBOX_MASK_VCS`. The values `0`, `false`, and `no` mean `off`.

`strict` fails when the Workspace Hub cannot start. `DATA_DIR` forbids control characters, whitespace, and backslashes for FUSE mounts. It also forbids `:` and `,` for the remote and proxy FUSE bridges.

> [!WARNING]
>
> - `AGBOX_MASK_VCS=auto` mounts shares directly with no VCS masking when the Workspace Hub cannot start. `agbox` prints a warning. `off` always mounts directly.
> - Under `--no-mask` or `AGBOX_MASK_VCS=auto`, `agbox` warns and disables the remote FUSE bridge on FUSE failure unless you pass `--remote`.
> - `AGBOX_ALLOW_OUTSIDE_HOME=1` lets you share paths outside `$HOME`. Check each path before you share it.

### Host scheduling and I/O priority

The `agbox@.service` unit sets `CPUWeight=200`, `IOWeight=200`, `IOSchedulingClass=best-effort`, `IOSchedulingPriority=0`, and `LimitNOFILE=65536`. The host `vcsfuse` daemon also requests best-effort I/O priority `0` so heavy guest CPU work does not starve `/workspace` I/O.

To raise priority further for systemd services, create a user drop-in with `systemctl --user edit agbox@.service`:

```ini
[Service]
CPUWeight=500
IOWeight=500
# Optional (requires RLIMIT_NICE or appropriate host limits):
# Nice=-5
# OOMScoreAdjust=-200
```

For interactive `agbox run` sessions on cgroup v2 hosts, wrap the command in a higher-weight user scope:

```bash
systemd-run --user --scope -p CPUWeight=500 -p IOWeight=500 -- agbox run /path/to/repo
```

### Delete all state (`agbox remove`)

> [!CAUTION]
> `agbox remove` deletes all `agbox-*` sandboxes (including named sandboxes), snapshots, and profile volumes. It also stops and disables managed systemd user units (`agbox@.service` and `agbox@*.service`), unmounts FUSE shares, and deletes `$DATA_DIR`. You cannot undo it.

```bash
# Ask for confirmation first
agbox remove

# Skip the confirmation (for automation)
agbox remove --yes
```

## 11. Troubleshooting

| Symptom or error                                                                                              | Cause                                                                                            | Fix                                                                                                                           |
| ------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------- |
| `/dev/kvm` permission denied                                                                                  | Your host user lacks read-write access to `/dev/kvm`.                                            | Add your user to the `kvm` group (`sudo usermod -aG kvm "$USER"`), then start a new login session.                            |
| `EROFS` on `/workspace` or a share                                                                            | `/workspace` itself rejects direct file creation, or the share is `:ro`.                         | Create files inside `/workspace/<name>`. Run `agbox share set --rw <sandbox> <name>` for a read-only share.                   |
| `EPERM` on `.git` or hooks                                                                                    | The default `:mask` policy blocks VCS paths, and `:vcs` blocks hooks and config files.           | Pass `:vcs` for normal Git workflows, or `:rw,vcs-hooks` when you need writable hooks.                                        |
| Share rejected (`$HOME` or blocklist)                                                                         | `pathsec.ValidateShare` blocks paths outside `$HOME` and sensitive directories or their parents. | Move or share a specific subdirectory under `$HOME`. Set `AGBOX_ALLOW_OUTSIDE_HOME=1` only for intentional non-`$HOME` paths. |
| `share rm` or `share set --ro` fails on open handles                                                          | Guest processes hold open writable file descriptors inside that share.                           | Close the guest processes first, or pass `--force` to revoke open handles immediately.                                        |
| `run --persist` rejects flags or a `--profile` sandbox                                                        | Resuming with `run --persist` forbids flag changes and refuses `--profile` sandboxes.            | Use `agbox resume <sandbox>` for an existing sandbox, or run `agbox stop <sandbox>` before recreating it.                     |
| `resume` warns about new skills, rules, or updates                                                            | `agbox` created the sandbox before those host directories held files.                            | Run `agbox stop <sandbox>` and start a new sandbox to mount the new directories.                                              |
| `service enable` linger blocked or `--env-file` rejected                                                      | Polkit blocked unprivileged `loginctl`, or the env file is a symlink or wider than mode `0600`.  | Run `sudo loginctl enable-linger "$USER"` once. Store `--env-file` as a regular file with `chmod 600`.                        |
| Antigravity truncates a global rule                                                                           | Antigravity caps inline loading at 24,000 bytes per rule file.                                   | Shorten the rule file or split it into smaller `.md` files under `$DATA_DIR/rules`.                                           |
| `agbox-remote` exits `126` (`command denied`)                                                                 | No host broker attached, or the policy or operator denied the request.                           | Start `agbox remote connect`, check `agbox status`, or test the command with `agbox remote policy test`.                      |
| `remote bridge requires a static agbox binary`                                                                | The host binary links dynamically (`PT_INTERP` present) and cannot run inside the guest.         | Rebuild with `CGO_ENABLED=0 go build ./cmd/agbox` (or run `./install.sh`), or pass `--no-remote`.                             |
| `agbox requires an interactive TTY for SAS pairing` (`serve`) or `for pairing and command review` (`connect`) | Standard input or output is not a terminal (common over plain `ssh`).                            | Run from an interactive terminal. Pass `ssh -t` when starting `agbox remote serve` over SSH.                                  |
| Broker switches policy to `DENY-ALL`                                                                          | Policy hot-reload failed on permissions, symlinks, missing file, or invalid JSON.                | Run `chmod 600` on the policy file, fix syntax errors, and check it with `agbox remote policy check`.                         |
| `remote FUSE bridge failed`                                                                                   | `/dev/fuse` or `fusermount3` failed while mounting `/home/agent/.agbox-remote`.                  | Fix FUSE access on the host, or pass `--no-remote` (or set `AGBOX_REMOTE=0`).                                                 |
