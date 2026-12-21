#!/usr/bin/env bash
# install.sh - Check host prerequisites, build agbox, and install the binary.
#
# This script checks user permissions, glibc >= 2.28, Go >= 1.26, fusermount3, and msb.
# It builds a static agbox binary, installs default rules, and runs 'agbox setup'.

set -euo pipefail

log()  { printf '[agbox-install] %s\n' "$*"; }
warn() { printf '[agbox-install] WARN: %s\n' "$*" >&2; }
die()  { printf '[agbox-install] ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage: ./install.sh [--allow-root] [--remote-only] [--skip-setup] [--skip-completion] [--help]

Options:
  --allow-root       Allow install.sh to run as root (or set AGBOX_ALLOW_ROOT=1).
  --remote-only      Install the static binary for 'agbox remote serve' (skip KVM, FUSE, msb, rules, and setup).
  --skip-setup       Skip 'agbox setup'.
  --skip-completion  Skip bash completion.
  -h, --help         Show this help message and exit.
EOF
}

SCRIPT_DIR="$(CDPATH="" cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
BUILD_TMP_DIR=""
MSB_INSTALLER_TMP=""
INSTALL_STAGE_BIN=""
INSTALL_STAGE_COMP=""

strip_trailing_slashes() {
  local p="$1"
  while [[ "${p}" != "/" && "${p}" == */ ]]; do
    p="${p%/}"
  done
  printf '%s' "${p}"
}

check_safe_dir_ancestors() {
  local cur=""
  cur="$(strip_trailing_slashes "$1")"
  [[ -n "${cur}" ]] || die "Target directory path is empty."
  while :; do
    if [[ -L "${cur}" ]]; then
      die "Refusing to use symlink directory at ${cur}."
    fi
    if [[ -e "${cur}" && ! -d "${cur}" ]]; then
      die "Refusing to use non-directory path at ${cur}."
    fi
    if [[ "${cur}" == "/" || "${cur}" == "." ]]; then
      break
    fi
    local parent=""
    parent="$(strip_trailing_slashes "$(dirname -- "${cur}")")"
    if [[ "${parent}" == "${cur}" ]]; then
      break
    fi
    cur="${parent}"
  done
}

check_safe_target_file() {
  local target=""
  target="$(strip_trailing_slashes "$1")"
  [[ ! -L "${target}" ]] || die "Refusing to overwrite symlink at ${target}."
  [[ ! -d "${target}" ]] || die "Refusing to overwrite directory at ${target}."
}

cleanup() {
  if [[ -n "${MSB_INSTALLER_TMP}" && -e "${MSB_INSTALLER_TMP}" ]]; then
    rm -f -- "${MSB_INSTALLER_TMP}"
  fi
  MSB_INSTALLER_TMP=""
  if [[ -n "${INSTALL_STAGE_BIN}" && -e "${INSTALL_STAGE_BIN}" ]]; then
    rm -f -- "${INSTALL_STAGE_BIN}"
  fi
  INSTALL_STAGE_BIN=""
  if [[ -n "${INSTALL_STAGE_COMP}" && -e "${INSTALL_STAGE_COMP}" ]]; then
    rm -f -- "${INSTALL_STAGE_COMP}"
  fi
  INSTALL_STAGE_COMP=""
  if [[ -n "${BUILD_TMP_DIR}" && -d "${BUILD_TMP_DIR}" ]]; then
    rm -rf -- "${BUILD_TMP_DIR}"
  fi
  BUILD_TMP_DIR=""
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

main() {
  local allow_root=0
  if [[ "${AGBOX_ALLOW_ROOT:-0}" == "1" ]]; then
    allow_root=1
  fi
  local skip_setup=0
  local skip_completion=0
  local remote_only=0

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --allow-root)
        allow_root=1
        shift
        ;;
      --remote-only)
        remote_only=1
        shift
        ;;
      --skip-setup)
        skip_setup=1
        shift
        ;;
      --skip-completion)
        skip_completion=1
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        die "Unknown option: $1. Run './install.sh --help'."
        ;;
    esac
  done

  local euid=""
  euid="$(id -u)"
  if [[ "${euid}" -eq 0 ]]; then
    if [[ "${allow_root}" -ne 1 ]]; then
      die "Do not run install.sh as root. Pass --allow-root or set AGBOX_ALLOW_ROOT=1 to override."
    fi
    warn "Root mode is active."
  fi

  if [[ -z "${HOME:-}" ]]; then
    # Ignore getent lookup failure because the next line fails when HOME stays empty.
    HOME="$(getent passwd "${euid}" | cut -d: -f6 || true)"
    [[ -n "${HOME}" ]] || die "HOME is not set."
    export HOME
  fi

  local install_dir=""
  if [[ -n "${AGBOX_INSTALL_DIR:-}" ]]; then
    install_dir="${AGBOX_INSTALL_DIR}"
  elif [[ "${euid}" -eq 0 ]]; then
    install_dir="/usr/local/bin"
  else
    install_dir="${HOME}/.local/bin"
  fi
  install_dir="$(strip_trailing_slashes "${install_dir}")"
  local install_bin=""
  if [[ "${install_dir}" == "/" ]]; then
    install_bin="/agbox"
  else
    install_bin="${install_dir}/agbox"
  fi
  check_safe_dir_ancestors "${install_dir}"
  check_safe_target_file "${install_bin}"

  local comp_dir=""
  local comp_file=""
  if [[ "${skip_completion}" -eq 0 ]]; then
    if [[ -n "${AGBOX_COMPLETION_DIR:-}" ]]; then
      comp_dir="${AGBOX_COMPLETION_DIR}"
    elif [[ "${euid}" -eq 0 ]]; then
      if [[ -d /usr/share/bash-completion/completions || ! -d /etc/bash_completion.d ]]; then
        comp_dir="/usr/share/bash-completion/completions"
      else
        comp_dir="/etc/bash_completion.d"
      fi
    else
      comp_dir="${XDG_DATA_HOME:-${HOME}/.local/share}/bash-completion/completions"
    fi
    comp_dir="$(strip_trailing_slashes "${comp_dir}")"
    if [[ "${comp_dir}" == "/" ]]; then
      comp_file="/agbox"
    else
      comp_file="${comp_dir}/agbox"
    fi
    check_safe_dir_ancestors "${comp_dir}"
    check_safe_target_file "${comp_file}"
  fi

  if [[ "${remote_only}" -eq 0 ]]; then
    local data_dir=""
    if [[ -n "${AGBOX_DATA_DIR:-}" ]]; then
      data_dir="${AGBOX_DATA_DIR}"
    else
      data_dir="${HOME}/.local/share/agbox"
    fi
    data_dir="$(strip_trailing_slashes "${data_dir}")"
    local rules_dir=""
    if [[ "${data_dir}" == "/" ]]; then
      rules_dir="/rules"
    else
      rules_dir="${data_dir}/rules"
    fi
    check_safe_dir_ancestors "${rules_dir}"
  fi

  if [[ "${remote_only}" -eq 0 && -f /etc/os-release ]]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    if [[ "${ID:-}" != "debian" && "${ID:-}" != "ubuntu" && "${ID_LIKE:-}" != *debian* ]]; then
      warn "Host OS is ${ID:-unknown}. agbox targets Debian and Ubuntu."
    fi
  fi

  # 1. Check the Go toolchain (1.26 or newer, required for all installs).
  if ! command -v go >/dev/null 2>&1; then
    die "Go 1.26 or newer is missing. Install Go from https://go.dev/dl/."
  fi
  local go_ver_raw=""
  local go_ver=""
  go_ver_raw="$(go version 2>/dev/null || true)"
  if [[ "${go_ver_raw}" =~ (^|[[:space:]])go([0-9]+\.[0-9]+(\.[0-9]+)?) ]]; then
    go_ver="${BASH_REMATCH[2]}"
  else
    die "install.sh requires Go 1.26 or newer (could not parse 'go version': ${go_ver_raw})."
  fi
  if [[ "$(printf '%s\n' 1.26 "${go_ver}" | sort -V | awk 'NR==1{first=$0} END{if (NR>0) print first}')" != "1.26" ]]; then
    die "install.sh requires Go 1.26 or newer (found ${go_ver}). Install Go from https://go.dev/dl/."
  fi
  log "Go toolchain: ${go_ver_raw}"

  local orig_path="${PATH}"
  if [[ "${euid}" -eq 0 ]]; then
    export PATH="${PATH}:/usr/local/bin"
  else
    export PATH="${PATH}:${HOME}/.local/bin:/usr/local/bin"
  fi

  if [[ "${remote_only}" -eq 0 ]]; then
    # 2. Check glibc 2.28 or newer (required by microsandbox).
    command -v getconf >/dev/null 2>&1 || die "getconf is missing. install.sh cannot check the glibc version."
    local gl=""
    # Ignore getconf errors because the next line fails when the glibc version is empty.
    gl="$(getconf GNU_LIBC_VERSION 2>/dev/null | awk '{print $2}' || true)"
    [[ -n "${gl}" ]] || die "install.sh requires GNU libc 2.28 or newer (getconf reports no glibc version)."
    if [[ "$(printf '%s\n' 2.28 "${gl}" | sort -V | awk 'NR==1{first=$0} END{if (NR>0) print first}')" != "2.28" ]]; then
      die "install.sh requires glibc 2.28 or newer (found ${gl})."
    fi
    log "glibc ${gl}: OK"

    if ! command -v fusermount3 >/dev/null 2>&1 && ! command -v fusermount >/dev/null 2>&1; then
      die "fusermount3 is missing. Install fuse3 with: sudo apt-get install -y fuse3"
    fi

    # 3. Install microsandbox (msb) if it is missing.
    if ! command -v msb >/dev/null 2>&1; then
      command -v curl >/dev/null 2>&1 || die "curl is missing. Install curl with: sudo apt-get install -y curl"
      log "msb is missing. Downloading the official microsandbox installer..."
      MSB_INSTALLER_TMP="$(mktemp)"
      curl --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 15 --max-time 120 -fsSL https://install.microsandbox.dev -o "${MSB_INSTALLER_TMP}" || die "curl failed to download the msb installer."
      [[ -s "${MSB_INSTALLER_TMP}" ]] || die "The downloaded msb installer is empty."
      sh "${MSB_INSTALLER_TMP}" || die "The msb installer failed."
      rm -f -- "${MSB_INSTALLER_TMP}"
      MSB_INSTALLER_TMP=""
      command -v msb >/dev/null 2>&1 || die "msb is not on PATH."
    fi
    local msb_ver=""
    # Ignore msb version errors because the log line uses "unknown" when empty.
    msb_ver="$(msb --version 2>/dev/null | awk 'NR==1{first=$0} END{if (NR>0) print first}' || true)"
    log "msb: ${msb_ver:-unknown}"
  else
    log "Remote-only install (--remote-only): skipping glibc, FUSE, and msb checks."
  fi

  # 4. Build and install the agbox binary.
  BUILD_TMP_DIR="$(mktemp -d)"
  log "Building agbox from ${SCRIPT_DIR}..."
  local build_time=""
  local commit_hash=""
  local build_version=""
  build_time="$(date -u '+%Y.%m.%d_%H%M')"
  if command -v git >/dev/null 2>&1; then
    # Ignore git errors when building outside a git checkout or with restricted ownership.
    commit_hash="$(git -C "${SCRIPT_DIR}" rev-parse --short=7 HEAD 2>/dev/null || true)"
  fi
  if [[ -n "${commit_hash}" ]]; then
    build_version="${build_time}-${commit_hash}"
  else
    build_version="${build_time}"
  fi

  (
    CDPATH="" cd -- "${SCRIPT_DIR}"
    if [[ "${euid}" -eq 0 && -z "${GOCACHE:-}" ]]; then
      local home_uid=""
      home_uid="$(stat -c '%u' -- "${HOME}" 2>/dev/null || true)"
      if [[ -n "${home_uid}" && "${home_uid}" != "0" ]]; then
        export GOCACHE="${BUILD_TMP_DIR}/gocache"
        if [[ -z "${GOMODCACHE:-}" && -n "${SUDO_USER:-}" ]]; then
          local sudo_home=""
          sudo_home="$(getent passwd "${SUDO_USER}" | cut -d: -f6 || true)"
          if [[ -n "${sudo_home}" && -d "${sudo_home}/go/pkg/mod" ]]; then
            export GOMODCACHE="${sudo_home}/go/pkg/mod"
          fi
        fi
      fi
    fi
    CGO_ENABLED=0 go build -o "${BUILD_TMP_DIR}/agbox" -buildvcs=false -trimpath -ldflags "-X agbox/internal/cli.version=${build_version}" ./cmd/agbox
  )
  check_safe_dir_ancestors "${install_dir}"
  mkdir -p -- "${install_dir}"
  check_safe_target_file "${install_bin}"
  INSTALL_STAGE_BIN="$(mktemp -- "${install_dir}/.agbox.tmp.XXXXXX")"
  install -m 0755 -- "${BUILD_TMP_DIR}/agbox" "${INSTALL_STAGE_BIN}"
  mv -fT -- "${INSTALL_STAGE_BIN}" "${install_bin}"
  INSTALL_STAGE_BIN=""
  log "Installed binary: ${install_bin}"

  if [[ "${remote_only}" -eq 0 ]]; then
    [[ -f "${SCRIPT_DIR}/AGBOX_ENV_RULES.md" ]] || die "AGBOX_ENV_RULES.md is missing in ${SCRIPT_DIR}."
    log "Installing default sandbox rules..."
    if [[ "${euid}" -eq 0 ]]; then
      "${install_bin}" rules add --allow-root --force "${SCRIPT_DIR}/AGBOX_ENV_RULES.md" >/dev/null
    else
      "${install_bin}" rules add --force "${SCRIPT_DIR}/AGBOX_ENV_RULES.md" >/dev/null
    fi
  fi

  if [[ "${skip_completion}" -eq 1 ]]; then
    log "Skipping bash completion (--skip-completion)."
  else
    check_safe_dir_ancestors "${comp_dir}"
    mkdir -p -- "${comp_dir}"
    check_safe_target_file "${comp_file}"
    INSTALL_STAGE_COMP="$(mktemp -- "${comp_dir}/.agbox.tmp.XXXXXX")"
    if [[ "${euid}" -eq 0 ]]; then
      "${install_bin}" completion --allow-root bash > "${INSTALL_STAGE_COMP}"
    else
      "${install_bin}" completion bash > "${INSTALL_STAGE_COMP}"
    fi
    chmod 0644 -- "${INSTALL_STAGE_COMP}"
    mv -fT -- "${INSTALL_STAGE_COMP}" "${comp_file}"
    INSTALL_STAGE_COMP=""
    log "Installed bash completion: ${comp_file}"
  fi

  # 5. Check host prerequisites and run the microVM smoke test.
  if [[ "${remote_only}" -eq 1 ]]; then
    log "Skipping 'agbox setup' (--remote-only)."
  elif [[ "${skip_setup}" -eq 1 ]]; then
    log "Skipping 'agbox setup' (--skip-setup)."
  else
    log "Running 'agbox setup'..."
    if [[ "${euid}" -eq 0 ]]; then
      "${install_bin}" setup --allow-root
    else
      "${install_bin}" setup
    fi
  fi

  if [[ ":${orig_path}:" != *":${install_dir}:"* ]]; then
    echo
    warn "${install_dir} is not in your PATH. Add this line to ~/.bashrc or ~/.zshrc:"
    echo "  export PATH=\"${install_dir}:\$PATH\""
  fi
}

main "$@"
