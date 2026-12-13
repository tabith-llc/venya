#!/usr/bin/env bash

# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

###############################################################################
# Venya Installer Common Library
#
# Shared functions for install-venya-core.sh and install-venya-executor.sh.
# Source this file from your installer script before using any functions.
#
# Required variables (must be set by the caller before sourcing):
#   None — all parameters are passed as function arguments.
#
# Functions provided:
#   venya_print_colors          # Define RED/GREEN/YELLOW/NC + info/warn/error
#   venya_check_root            # Exit if not root
#   venya_determine_install_dir # Set INSTALL_DIR interactively or from var
#   venya_check_existing        # Prompt to reinstall if exists
#   venya_check_no_colocation   # HARD STOP if the other component is installed
#   venya_create_user           # Create locked nologin service account (no password)
#   venya_install_system_pkgs   # apt-get install (pkg list as args)
#   venya_install_uv            # Install uv for root
#   venya_install_uv_user       # Install uv for venya user
#   venya_install_python314     # Install Python 3.14 for venya user
#   venya_download_tarball      # Download tarball (type=core|executor)
#   venya_extract_tarball       # Extract tarball to INSTALL_DIR
#   venya_create_venv           # Create Python venv + install packages
#   venya_apply_code_fixes      # Verify/patch shipped source; a dead anchor aborts (#618)
#   venya_create_directories    # Create runtime directories
#   venya_service_retry         # Retry loop for systemctl start
#   venya_verify_install        # Verify installation (file checks)
#   register_install_temp       # Add one installer temp to the single EXIT-cleanup list (#475)
###############################################################################

# --- 0. Installer temp registry (#475) ---
# WHY A LIST, AND WHY ONE TRAP: bash keeps a single EXIT trap per shell — a
# second `trap ... EXIT` REPLACES the first, so per-file traps are not a
# mechanism. The installers already had the right shape for FETCH_DIR
# (`trap 'rm -rf "$FETCH_DIR"' EXIT`) and nothing after it, which left every
# later temp to be cleaned inline on success paths only; under
# `set -euo pipefail` an abort between creation and that inline cleanup left
# the file behind (#317's CSRs, and a tarball on the order of 100 MB).
# The mechanism is therefore: a temp is REGISTERED here, and each installer
# sets exactly ONE exit trap — `trap 'cleanup_install_temps' EXIT`, placed
# right after this library is sourced — which drains this list. Inline `rm`
# calls stay where they are (they release the big files mid-install instead of
# waiting for exit); the trap is the backstop for the paths that never reach
# them.
#
# WHAT MUST NOT BE REGISTERED: a file the system still needs after the script
# exits, or one the operator is told to open after a failure. Reaping those is
# a worse bug than the leak. Known deliberate non-registrations: venya_apt's
# log (its failure branch prints "Full apt log: <path>" — the trap would
# delete the file it just named) and the executor's warm-sandbox workspace
# (created as the venya user inside its own home, retired by its own
# non-fatal rmdir).
#
# An installer that sources this library but never sets the trap
# (install-venya-cli.sh today) is unaffected: registrations simply collect in
# the list, which nothing drains, so its behaviour does not change.
INSTALL_CLEANUP_TEMPS=()

register_install_temp() {
    # usage: register_install_temp <path>
    # Adds one installer temp to the list the single EXIT trap drains.
    # Empty and duplicate values are ignored, and this never returns non-zero:
    # under `set -e` a registration must never be able to abort an install.
    local path="${1:-}"
    local seen
    if [ -z "$path" ]; then
        return 0
    fi
    # ${arr[@]+"${arr[@]}"} — the empty-array form that stays safe under
    # `set -u` on every bash the installer can meet, not only 4.4+.
    for seen in ${INSTALL_CLEANUP_TEMPS[@]+"${INSTALL_CLEANUP_TEMPS[@]}"}; do
        if [ "$seen" = "$path" ]; then
            return 0
        fi
    done
    INSTALL_CLEANUP_TEMPS+=("$path")
    return 0
}

cleanup_install_temps() {
    # This is the body of the installers' ONE EXIT trap.
    # The status the operator must see is the script's own: it is captured
    # first and restored on return, and no `exit` appears anywhere in here
    # (an `exit` inside an EXIT trap is what overwrites the real one). Every
    # removal is existence-guarded and best-effort, so a temp already cleaned
    # inline cannot turn a finished install into a failed one.
    local rc=$?
    local path
    for path in ${INSTALL_CLEANUP_TEMPS[@]+"${INSTALL_CLEANUP_TEMPS[@]}"}; do
        if [ -e "$path" ] || [ -L "$path" ]; then
            rm -rf -- "$path" 2>/dev/null || true
        fi
    done
    INSTALL_CLEANUP_TEMPS=()
    return "$rc"
}

# --- 1. Colors and logging ---

venya_print_colors() {
    RED='\033[0;31m'
    GREEN='\033[0;32m'
    YELLOW='\033[1;33m'
    NC='\033[0m'

    info()  { echo -e "${GREEN}[INFO]${NC}  $*"; }
    warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
    error() { echo -e "${RED}[ERROR]${NC} $*"; }
}

# --- Config-injection fail-closed gate (ticket #326) ---
# Shared by the core and executor installers: operator values that
# interpolate into installer-written config files must not contain
# newline/CR (splits into EXTRA config lines) or the listed characters.
venya_guard_injection() {
    # usage: venya_guard_injection LABEL VALUE [FORBIDDEN_CHAR ...]
    local label="$1" value="$2" bad
    shift 2
    case "$value" in
        *$'\n'*|*$'\r'*)
            error "$label must not contain newline/CR — it would inject extra config lines."
            exit 1 ;;
    esac
    for bad in "$@"; do
        case "$value" in
            *"$bad"*)
                error "$label must not contain the character: $bad"
                exit 1 ;;
        esac
    done
}

# --- 2. Root check ---

venya_check_root() {
    if [ "$(id -u)" -ne 0 ]; then
        error "This script must be run as root (or with sudo)."
        exit 1
    fi
}

# --- 3. Determine install directory ---

# Prompt gate (ticket skip-prompt-prints-before-check-389). Every confirmation
# caller must run this BEFORE printing its question:
#   return 0 -> VENYA_SKIP_PROMPT=yes: caller silently takes its documented
#               default (NO question line is ever printed).
#   return 1 -> interactive TTY: caller prints the question and reads, exactly
#               as before (#389 changes the TTY path not at all).
#   exit 1   -> non-TTY without the skip flag: fail loud with guidance instead
#               of consuming EOF defaults silently (the piped-idiom accident
#               class this ticket was born from).
# $1 is the question text, used ONLY in the error message — never printed here.
# This gate NEVER touches the #203/EXEC co-location hard stop below it: that
# block is a design boundary, not a confirmation, and stays prompt-free and
# un-skipable.
venya_prompt_gate() {
    if [ "${VENYA_SKIP_PROMPT:-}" = "yes" ]; then
        return 0
    fi
    if [ ! -t 0 ]; then
        error "Not a terminal and VENYA_SKIP_PROMPT is not set — refusing to answer '$1' from EOF."
        error "For an unattended run set VENYA_SKIP_PROMPT=yes (documented idiom), or run this installer interactively."
        exit 1
    fi
    return 1
}

venya_determine_install_dir() {
    local default_dir="${1:-/opt/venya}"
    INSTALL_DIR="${VENYA_INSTALL_DIR:-}"
    reply=""

    if [ -z "$INSTALL_DIR" ]; then
        if venya_prompt_gate "Install to $default_dir? [Y/n]"; then
            reply="y"
        else
            echo -n "Install to $default_dir? [Y/n] "
            read -r reply || reply=""
        fi
        if [ -z "$reply" ] || [ "$reply" = "y" ] || [ "$reply" = "Y" ]; then
            INSTALL_DIR="$default_dir"
        else
            read -rp "Enter install directory: " INSTALL_DIR
        fi
    fi

    # Ensure path ends without trailing slash
    INSTALL_DIR="${INSTALL_DIR%/}"
}

# --- 4. Check for existing installation ---

venya_check_existing() {
    reply=""
    if [ -d "$INSTALL_DIR" ] && [ -f "$INSTALL_DIR/pyproject.toml" ]; then
        warn "Existing installation found at $INSTALL_DIR"
        if venya_prompt_gate "Reinstall? [y/N]"; then
            reply="y"
        else
            echo -n "Reinstall? [y/N] "
            read -r reply || reply=""
        fi
        if [ -z "$reply" ] || [ "$reply" = "n" ] || [ "$reply" = "N" ]; then
            info "Aborted."
            exit 0
        fi
    fi
}

# --- 4b. Co-location guard (ticket installer-colocation-silent-core-kill) ---
#
# Venya's trust model puts the core (CA keys, encrypted secret store, audit DB)
# on its own protected host and treats executors as COMPROMISED by design. Both
# services run as the same `venya` uid and share /etc/venya + /opt/venya, so a
# co-located box makes executor-compromise == core-compromise by construction.
# Worse, each installer rebuilds the venv with UV_VENV_CLEAR=1
# (venya_create_venv), which deletes the OTHER component's binary
# (bin/venya-server or bin/venya-executor) and kills its service with systemd
# 203/EXEC -- silently, under the documented unattended VENYA_SKIP_PROMPT=yes
# path. Co-location is design-REJECTED, not a packaging gap.
#
# This is a HARD STOP, not a confirmation prompt: VENYA_SKIP_PROMPT=yes must NOT
# bypass it (it enforces a design boundary, not an "are you sure"). Detection is
# SYSTEM-WIDE (systemd units / config files) and NEVER keyed on $INSTALL_DIR, so
# a custom VENYA_INSTALL_DIR cannot sneak past (that knob is broken for custom
# paths anyway -- never recommend it here). Same-component re-runs are allowed:
# only the OTHER component triggers refusal, preserving installer idempotency
# (installer-rerun-no-service-restart behavior unchanged).
#
# Args: $1 = component being installed ("core" or "executor")
venya_check_no_colocation() {
    local this_component="${1:-}"
    local core_present=0 executor_present=0

    if [ -f /etc/systemd/system/venya-core.service ] \
        || systemctl cat venya-core.service >/dev/null 2>&1; then
        core_present=1
    fi
    if [ -f /etc/systemd/system/venya-executor.service ] \
        || [ -f /etc/venya/executor.toml ]; then
        executor_present=1
    fi

    local other=""
    if [ "$this_component" = "executor" ] && [ "$core_present" -eq 1 ]; then
        other="core"
    elif [ "$this_component" = "core" ] && [ "$executor_present" -eq 1 ]; then
        other="executor"
    else
        # No cross-component collision (includes the same-component re-run path).
        return 0
    fi

    error "REFUSING TO INSTALL: detected a venya ${other} installation on this host."
    cat >&2 <<EOF

  Venya core and executor must run on SEPARATE hosts; co-location is not supported.

  Why: the core is the trust anchor (CA keys, encrypted secret store, audit DB) and
  must run on its own protected host. Executors are treated as COMPROMISED by design.
  Both run as the same 'venya' user and share /etc/venya and /opt/venya, so on one
  box an executor compromise equals a core compromise -- and installing the
  ${this_component} here would wipe the live ${other} venv and kill it (systemd 203/EXEC).

  What to do: install the ${this_component} on its OWN machine. On a single physical
  host, run separate VMs -- one for core, one for the executor. A single-node
  co-located mode is not offered.

EOF
    exit 1
}

# --- 5. Create venya user ---

venya_create_user() {
    if ! id venya &>/dev/null; then
        # Service account — no interactive login, no password set anywhere (nothing to
        # leak: M-57 gone by construction). nologin shell + locked account block
        # ssh/console/PAM login. Root operates it via `sudo -u venya <cmd>` and the
        # services run as User=venya with an absolute ExecStart — neither needs a usable
        # password or a login shell.
        useradd -m -s /usr/sbin/nologin venya
        usermod -L venya
        info "Created venya user (service account: nologin + locked)"
    fi
}

# --- 6. Install system packages ---

# apt-get wrapper: waits for the dpkg/apt lock via apt's NATIVE timeout (no
# fuser/psmic bootstrap dependency — fuser is not guaranteed present at the
# first apt call on a fresh cloud image) and surfaces the output tail on failure
# instead of dying silently under `set -e`. Without this, an apt-daily /
# unattended-upgrades lock race makes apt-get exit 100 pre-transaction with zero
# diagnostics (ticket installer-apt-lock-silent-fail). On failure the log is kept
# and its path printed. Override the wait with VENYA_APT_LOCK_TIMEOUT (seconds).
# Air-gap door (#5): VENYA_LOCAL_DEB_DIR names a directory of .deb files staged
# inside the enclave. When it is set, apt never touches the network from this
# wrapper: `update` is skipped (offline there are no package lists to refresh)
# and `install` unpacks the staged set with dpkg -i, once per run — the staged
# directory IS the package plan, so the requested package names are
# informational. dpkg has no network code path, so the install leg cannot fetch;
# dpkg orders setup by dependency within one invocation (measured: a reverse-
# ordered Depends pair installs rc 0). The fail-closed guards refuse a missing
# directory or one holding no .deb. With the variable unset, every line of
# venya_apt below is the shipped code.
venya_install_local_debs() {
    if [ -n "${VENYA_LOCAL_DEB_INSTALLED:-}" ]; then
        info "Local deb set already installed this run — nothing to do."
        return 0
    fi
    if [ ! -d "$VENYA_LOCAL_DEB_DIR" ]; then
        error "VENYA_LOCAL_DEB_DIR is set to '$VENYA_LOCAL_DEB_DIR' but it is not a directory."
        exit 1
    fi
    local debs=("$VENYA_LOCAL_DEB_DIR"/*.deb)
    if [ ! -e "${debs[0]}" ]; then
        error "VENYA_LOCAL_DEB_DIR is set to '$VENYA_LOCAL_DEB_DIR' but it holds no .deb files."
        exit 1
    fi
    info "Offline mode: installing ${#debs[@]} local deb(s) from $VENYA_LOCAL_DEB_DIR with dpkg -i."
    local rc=0
    dpkg -i "${debs[@]}" || rc=$?
    if [ "$rc" -ne 0 ]; then
        error "dpkg -i of the local deb set failed (exit $rc) — the staged directory is the package plan; every dependency must be in it (#5)."
        return "$rc"
    fi
    VENYA_LOCAL_DEB_INSTALLED=1
}

venya_apt() {
    if [ -n "${VENYA_LOCAL_DEB_DIR:-}" ]; then
        case "${1:-}" in
            update)
                info "VENYA_LOCAL_DEB_DIR set — skipping apt-get update (offline: no package lists to refresh)."
                return 0
                ;;
            install)
                venya_install_local_debs
                return $?
                ;;
        esac
    fi
    local log rc=0
    log=$(mktemp /tmp/venya-apt-XXXXXX.log)
    # #475: deliberately NOT registered with INSTALL_CLEANUP_TEMPS. The failure
    # branch below prints "Full apt log: $log" for the operator to open, and the
    # single EXIT trap would delete the file it just named — cleaning that up
    # would trade a small leak for a lost diagnostic. Success removes it inline.
    apt-get -o DPkg::Lock::Timeout="${VENYA_APT_LOCK_TIMEOUT:-120}" "$@" > "$log" 2>&1 || rc=$?
    if [ "$rc" -ne 0 ]; then
        error "apt-get $* failed (exit $rc). Last 25 lines:"
        tail -25 "$log" >&2
        error "Full apt log: $log"
        return "$rc"
    fi
    rm -f "$log"
}

venya_install_system_pkgs() {
    # Args: space-separated package names
    if [ $# -eq 0 ]; then
        return
    fi
    info "Installing system packages..."
    venya_apt update -qq
    venya_apt install -y -qq "$@"
}

# --- 7. Install uv (root) ---

venya_install_uv() {
    if ! command -v uv &>/dev/null; then
        # Air-gap door (#5 option B): VENYA_UV_LOCAL_BIN names a staged uv binary
        # (the bundle's uv/uv). When set, the binary is installed from there and the
        # curl bootstrap does not run. A set path that is not a file is refused
        # fail-closed naming the class — a missing artifact must never fall through
        # to a fetch that cannot succeed offline. Unset: the shipped path.
        if [ -n "${VENYA_UV_LOCAL_BIN:-}" ]; then
            if [ ! -f "$VENYA_UV_LOCAL_BIN" ]; then
                error "VENYA_UV_LOCAL_BIN is set to '$VENYA_UV_LOCAL_BIN' but it is not a file (class: the uv binary, #5)."
                exit 1
            fi
            info "Offline mode: installing the uv binary from $VENYA_UV_LOCAL_BIN (class: uv binary)."
            install -d -m 0755 "$HOME/.local/bin"
            install -m 0755 "$VENYA_UV_LOCAL_BIN" "$HOME/.local/bin/uv"
        else
            info "Installing uv..."
            curl -LsSf https://astral.sh/uv/install.sh | sh > /dev/null 2>&1
        fi
    else
        info "uv already installed: $(uv --version)"
    fi
}

# --- 9. Install uv for venya user ---

venya_install_uv_user() {
    SU_UV_BIN="/home/venya/.local/bin/uv"
    if [ ! -f "$SU_UV_BIN" ]; then
        # Air-gap door (#5 option B): VENYA_UV_LOCAL_BIN names a staged uv binary
        # (the bundle's uv/uv). When set, it is staged venya-owned and the curl
        # bootstrap does not run; a set path that is not a file is refused
        # fail-closed naming the class. Unset: the shipped path.
        if [ -n "${VENYA_UV_LOCAL_BIN:-}" ]; then
            if [ ! -f "$VENYA_UV_LOCAL_BIN" ]; then
                error "VENYA_UV_LOCAL_BIN is set to '$VENYA_UV_LOCAL_BIN' but it is not a file (class: the uv binary, #5)."
                exit 1
            fi
            info "Offline mode: staging the uv binary for venya from $VENYA_UV_LOCAL_BIN (class: uv binary)."
            # The chain is pinned explicitly, dir by dir: install -d's INTERMEDIATE
            # dirs do not take -o/-g/-m, and under the entry umask 077 a root
            # mkdir leaves /home/venya/.local 0700 root:root — the venya user then
            # cannot traverse to the 0755 binary and the exec dies EACCES (the
            # #358 shape, measured at the gate: RC=126 on the staged uv).
            install -d -m 0755 -o venya -g venya /home/venya/.local
            install -d -m 0755 -o venya -g venya /home/venya/.local/bin
            install -o venya -g venya -m 0755 "$VENYA_UV_LOCAL_BIN" "$SU_UV_BIN"
        else
            info "Installing uv for venya user..."
            # sudo -H ensures HOME is set from passwd db (/home/venya), not preserved
            # from the invoking user (bot). Without -H, sudo may keep HOME=/home/bot.
            sudo -H -u venya bash -c "curl -LsSf https://astral.sh/uv/install.sh | sh" > /dev/null 2>&1
        fi
    fi
}

# --- 9.5. Install Python 3.14 for venya user ---

venya_install_python314() {
    SU_UV_BIN="/home/venya/.local/bin/uv"
    if [ ! -f "$SU_UV_BIN" ]; then
        error "uv binary not found at $SU_UV_BIN"
        exit 1
    fi

    # #358: the entry umask 077 makes a root mkdir -p create the parent chain
    # 0700 root:root, and the venya uv run below cannot traverse it (physically
    # proven 2026-10-02: fresh core install aborted at Python-3.14, os error 13
    # on /opt/venya/.local/share/uv/python). Explicit pins: 0750 root:venya on
    # traverse-only parents (no runtime reader of /opt/venya besides venya —
    # the shipped nginx config has no location under it; server + venv steps
    # run as venya = group), 0770 venya:venya on the managed-python leaf.
    install -d -m 0750 -g venya "$INSTALL_DIR" "$INSTALL_DIR/.local" "$INSTALL_DIR/.local/share" "$INSTALL_DIR/.local/share/uv"
    install -d -m 0770 -o venya -g venya "$INSTALL_DIR/.local/share/uv/python"

    # Air-gap door (#5 option B): VENYA_PYTHON_STAGED_DIR names a directory holding a
    # pre-staged uv-managed cpython-3.14 tree (the bundle's python/). It is copied into
    # UV_PYTHON_INSTALL_DIR here, and the `uv python install 3.14` below then finds the
    # existing managed install and fetches nothing — the shape option A's commit message
    # names ("a pre-staged managed 3.14 under UV_PYTHON_INSTALL_DIR needs no variable at
    # all"), with the staging done by the bundle builder instead of by hand. A set path
    # that is not a directory, or that holds no cpython-3.14 tree, is refused fail-closed
    # naming the class — never a silent fall-through to a download that cannot succeed
    # offline. Unset: the shipped path.
    if [ -n "${VENYA_PYTHON_STAGED_DIR:-}" ]; then
        if [ ! -d "$VENYA_PYTHON_STAGED_DIR" ]; then
            error "VENYA_PYTHON_STAGED_DIR is set to '$VENYA_PYTHON_STAGED_DIR' but it is not a directory (class: CPython interpreter, #5)."
            exit 1
        fi
        local staged_python
        # -print -quit, not `| head -1`: under set -o pipefail, head exiting early can
        # SIGPIPE find (141) and kill the script silently at the assignment (the #475
        # shape this tree already carries twice).
        staged_python=$(find "$VENYA_PYTHON_STAGED_DIR" -maxdepth 1 -type d -name 'cpython-3.14*' -print -quit)
        if [ -z "$staged_python" ]; then
            error "VENYA_PYTHON_STAGED_DIR is set to '$VENYA_PYTHON_STAGED_DIR' but it holds no cpython-3.14 tree (class: CPython interpreter, #5)."
            exit 1
        fi
        info "Offline mode: copying the pre-staged interpreter $(basename "$staged_python") into UV_PYTHON_INSTALL_DIR (class: CPython)."
        cp -a "$staged_python" "$INSTALL_DIR/.local/share/uv/python/"
        # Ownership BEFORE the `uv python install` below runs as venya: cp -a carries
        # the bundle's uid, and the managed-python mark (EXTERNALLY-MANAGED) must be
        # writable by venya when uv finds the pre-staged tree and re-marks it. The
        # function's trailing chown -R covers the same path, but it runs AFTER the uv
        # call — the write that failed (measured: os error 13 on EXTERNALLY-MANAGED)
        # happens inside it, so the chown cannot wait for it.
        chown -R venya:venya "$INSTALL_DIR/.local/share/uv/python"
    fi

    # CRITICAL: Must run as venya (sudo -H -u venya) so uv resolves its config
    # path from getpwuid(getuid()) → /home/venya, not /home/bot (the SSH login
    # user who invoked curl | sudo bash).
    #
    # cd /tmp avoids uv's current-directory config file discovery: uv checks
    # for uv.toml in the CWD first. If CWD is /home/bot (SSH user's home),
    # uv tries to stat /home/bot/uv.toml and gets Permission denied because
    # the venya user can't traverse /home/bot/ (750 bot:bot).
    #
    # UV_PYTHON_INSTALL_DIR tells uv where to find the managed Python 3.14
    # installation. UV_NO_PROGRESS + < /dev/null prevent the progress-display
    # hang in non-interactive (piped) contexts.
    # Air-gap door (#5): UV_PYTHON_INSTALL_MIRROR is uv's own variable for the
    # interpreter download source (uv python install --help: --mirror). sudo's
    # env_reset drops it on the way to the venya user, so forward it explicitly
    # when set: an operator-staged mirror (file:// path or enclave URL) then
    # serves the download instead of the internet. With the variable unset the
    # assignments below are exactly the shipped set, in the shipped order. A
    # third offline route needs no variable at all: pre-stage a uv-managed 3.14
    # under UV_PYTHON_INSTALL_DIR and the install finds it and fetches nothing.
    local -a py_install_env=(
        HOME=/home/venya
        UV_NO_PROGRESS=1
        UV_PYTHON_INSTALL_DIR="$INSTALL_DIR/.local/share/uv/python"
    )
    if [ -n "${UV_PYTHON_INSTALL_MIRROR:-}" ]; then
        info "Offline mode: interpreter downloads resolve from UV_PYTHON_INSTALL_MIRROR=$UV_PYTHON_INSTALL_MIRROR"
        py_install_env+=(UV_PYTHON_INSTALL_MIRROR="$UV_PYTHON_INSTALL_MIRROR")
    fi
    sudo -H -u venya env "${py_install_env[@]}" \
        bash -c 'cd /tmp && exec "$0" python install 3.14' "$SU_UV_BIN" < /dev/null

    chown -R venya:venya "$INSTALL_DIR/.local/share/uv/python"
    info "Python 3.14 ensured for venya user"
}

# --- 10. Download tarball ---

venya_download_tarball() {
    # Args: $1 = tarball_type (core|executor)
    local tarball_type="${1:-core}"
    if [ -z "$TARBALL_URL" ]; then
        if [ -f "/tmp/venya-${tarball_type}-install.tar.gz" ]; then
            TARBALL_URL="file:///tmp/venya-${tarball_type}-install.tar.gz"
        elif [ -f "/opt/venya-${tarball_type}-install.tar.gz" ]; then
            TARBALL_URL="file:///opt/venya-${tarball_type}-install.tar.gz"
        else
            error "No tarball found. Set VENYA_TARBALL to a URL, or place venya-${tarball_type}-install.tar.gz in /tmp/ AND set VENYA_TARBALL_SHA256 (#327)."
            exit 1
        fi
    fi

    if [[ "$TARBALL_URL" == file://* && -L "${TARBALL_URL#file://}" ]]; then
        error "Tarball source is a symlink: ${TARBALL_URL#file://} — refusing to follow it (#327)."
        exit 1
    fi
    if [[ "$TARBALL_URL" != https://* && -z "${VENYA_TARBALL_SHA256:-}" ]]; then
        error "Tarball origin '$TARBALL_URL' is not https and VENYA_TARBALL_SHA256 is not set: the .sha256 sidecar would come from the SAME (unauthenticated or attacker-writable) origin — self-attesting, not integrity (#375, #327)."
        error "Pass VENYA_TARBALL_SHA256=<sha256> — or use an https:// source."
        # #375 guidance, leg 1596: the value is printed by create-tarball-and-serve.sh on the
        # BUILD HOST's terminal, which the operator following the door is not standing in front
        # of. Name a path to the value from where they actually stand, and say plainly that the
        # sidecar fetched by hand is a corruption check on this scheme, not integrity — the
        # installer still refuses to consult it itself.
        error "To get the value from where you are: read the sidecar yourself — curl -fsSL '${TARBALL_URL}.sha256' — and treat it as a CORRUPTION check only: it crosses the same unauthenticated origin this guard refuses to self-attest, so corroborate it out-of-band (the serve run prints the same hash on the build host's terminal)."
        error "Refusing to install unverified — nothing was fetched from '$TARBALL_URL' and no tarball content was written. Earlier local steps of this installer (the uv bootstrap on the CLI path) are not rolled back."
        exit 1
    fi

    info "Downloading tarball from $TARBALL_URL..."
    # #475: the tarball is the largest temp in the install, so it is registered
    # with the single EXIT trap right here — an abort between the fetch and the
    # inline cleanup below used to leave ~100 MB behind. The call is GUARDED on
    # purpose: interlock harnesses
    # (packages/server/tests/test_installer_origin_pin_posture.py) exec THIS
    # function body standalone with only curl/info/error stubbed, so a helper
    # the library owns must stay optional here — the registration is a backstop,
    # never a precondition of the download. An installer that sources this
    # library has the registry loaded long before this runs (both installers set
    # the trap immediately after the source).
    TARBALL_FILE=$(mktemp /tmp/venya-install-XXXXXX.tar.gz)
    if command -v register_install_temp > /dev/null 2>&1; then
        register_install_temp "$TARBALL_FILE"
    fi

    if [[ "$TARBALL_URL" == file://* ]]; then
        cp "${TARBALL_URL#file://}" "$TARBALL_FILE"
    else
        curl -fsSL "$TARBALL_URL" -o "$TARBALL_FILE"
    fi

    # Integrity verification — always runs, fail-closed (user ruling 2026-09-16).
    # Threat model:
    #   - VENYA_TARBALL_SHA256 set (operator-pinned hash): full integrity AND
    #     authenticity — the pin breaks the origin trust chain. This is the
    #     real security mechanism; prefer it in any security-sensitive deploy.
    #   - Unset: the expected hash is fetched from "${TARBALL_URL}.sha256" on
    #     the SAME origin as the tarball. That is a corruption/wrong-version
    #     guardrail, NOT a security boundary — whoever controls the origin
    #     controls both files. (A piped install already grants the origin code
    #     execution, so a same-origin hash adds no attacker protection.)
    #   - Non-https origins (file://, plain http://, anything whose scheme is
    #     not https): the sidecar would be read from the SAME unauthenticated
    #     (possibly attacker-writable) origin — self-attesting. An
    #     operator-supplied VENYA_TARBALL_SHA256 pin is REQUIRED on every
    #     non-https source (#375, extending #327's file:// rule to http);
    #     guarded above, BEFORE any fetch or write, with no sidecar fallback.
    # Sidecar fetch failure or empty sidecar aborts — never install unverified.
    EXPECTED_SHA256="${VENYA_TARBALL_SHA256:-}"
    if [ -z "$EXPECTED_SHA256" ]; then
        info "VENYA_TARBALL_SHA256 not set — fetching checksum sidecar from origin..."
        SIDECAR_FILE=$(mktemp /tmp/venya-sidecar-XXXXXX.sha256)
        if command -v register_install_temp > /dev/null 2>&1; then   # #475 (same guard as TARBALL_FILE above)
            register_install_temp "$SIDECAR_FILE"
        fi
        if ! curl -fsSL "${TARBALL_URL}.sha256" -o "$SIDECAR_FILE"; then
            error "Cannot fetch checksum sidecar: ${TARBALL_URL}.sha256"
            error "Aborting — refusing to install without integrity verification."
            error "(Set VENYA_TARBALL_SHA256 explicitly to pin the expected hash.)"
            rm -f "$SIDECAR_FILE" "$TARBALL_FILE"
            exit 1
        fi
        EXPECTED_SHA256=$(awk 'NR==1 {print $1}' "$SIDECAR_FILE")
        rm -f "$SIDECAR_FILE"
        if [ -z "$EXPECTED_SHA256" ]; then
            error "Sidecar ${TARBALL_URL}.sha256 contained no hash. Aborting."
            rm -f "$TARBALL_FILE"
            exit 1
        fi
    fi

    info "Verifying tarball SHA-256..."
    # Portable: sha256sum (Linux/coreutils) or shasum (macOS/BSD).
    if command -v sha256sum > /dev/null 2>&1; then
        ACTUAL_SHA256=$(sha256sum "$TARBALL_FILE" | awk '{print $1}')
    else
        ACTUAL_SHA256=$(shasum -a 256 "$TARBALL_FILE" | awk '{print $1}')
    fi
    if [ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]; then
        error "Tarball SHA-256 mismatch!"
        error "  Expected: $EXPECTED_SHA256"
        error "  Actual:   $ACTUAL_SHA256"
        error "Possible MITM or corrupted download. Aborting."
        rm -f "$TARBALL_FILE"
        exit 1
    fi
    info "SHA-256 verified."
}

# --- 11. Extract tarball ---

# Paths inside INSTALL_DIR that a stale-file purge must never remove (#754). Each is a
# runtime or config artifact the installer manages in-tree that is NOT ref code, so it
# never confuses filename-based face identification, and each is rebuilt or rewritten by
# the installer right after extraction:
#   .venv               the virtualenv — venya_create_venv rebuilds it after extraction
#   .local              the uv-managed Python toolchain (UV_PYTHON_INSTALL_DIR)
#   .deploy-stamp       deploy-freshness stamp — rewritten by the installer after extraction
#   .env                the env/config file (#826 class) — may carry operator values
#   packages/*/target   the cargo build cache — purging forces a full Rust rebuild for no gain
# Key material, the CA and TLS are deliberately absent from this list: they live under
# /etc/venya and /var/lib/venya, OUTSIDE INSTALL_DIR, so an in-tree purge cannot reach them
# (protected by location, the #826 boundary).
venya_stale_is_protected() {
    case "$1" in
        .venv|.venv/*|.local|.local/*|.deploy-stamp|.env) return 0 ;;
        packages/*/target|packages/*/target/*) return 0 ;;
    esac
    return 1
}

venya_extract_tarball() {
    # Stale-file purge (#754): before extraction, name and remove files present in the
    # incumbent tree that the incoming tarball does not carry. tar only adds or overwrites,
    # so a file the previous release shipped and this one dropped (the ticket's measured
    # case: an alembic version file the ref lacks) survives an rc-0 load and makes
    # filename-based face identification answer the wrong face — an operator who trusts that
    # answer wipes a healthy host. The ref's file set is enumerated from THIS tarball, never
    # a hardcoded list. Protected paths are never removed; the tarball is removed only after
    # extraction; INSTALL_DIR itself is never removed.
    if [ -d "$INSTALL_DIR" ] && [ -f "$TARBALL_FILE" ]; then
        local -A ref_files=()
        local entry rel f frel removed=0
        while IFS= read -r entry; do
            case "$entry" in */) continue ;; esac   # a directory member is not a file to keep
            rel="${entry#*/}"                        # strip the top component, matching --strip-components=1
            [ -n "$rel" ] || continue
            ref_files["$rel"]=1
        done < <(tar tzf "$TARBALL_FILE")

        # Never purge on an empty or unreadable reference set — that would delete the whole
        # unprotected tree. A valid tarball lists many files, so zero is a fault, not a face.
        if [ "${#ref_files[@]}" -eq 0 ]; then
            warn "Stale-file purge (#754) skipped: the incoming tarball listed no files — refusing to purge the incumbent tree on an empty reference set."
        else
            while IFS= read -r -d '' f; do
                frel="${f#"$INSTALL_DIR"/}"
                [ -n "${ref_files[$frel]+x}" ] && continue       # the ref carries it — keep
                venya_stale_is_protected "$frel" && continue      # protected — keep
                rm -f -- "$f"
                info "Removed stale file the incoming release does not carry: $frel"
                removed=$((removed + 1))
            done < <(find "$INSTALL_DIR" -type f -print0)
            if [ "$removed" -gt 0 ]; then
                info "Stale-file purge (#754): removed $removed file(s) absent from the incoming release."
            fi
        fi
    fi

    mkdir -p "$INSTALL_DIR"
    tar xzf "$TARBALL_FILE" -C "$INSTALL_DIR" --strip-components=1
    rm -f "$TARBALL_FILE"
    chown -R venya:venya "$INSTALL_DIR"
}

# --- 12. Create Python venv ---

venya_create_venv() {
    # Args: $1 = requirements_file, $2+ = extra PATH entries
    local requirements_file="${1:-}"
    shift || true
    local extra_paths="$@"

    # Air-gap door (#5) — validated before any mutation: a VENYA_WHEELHOUSE_DIR
    # that is not a directory would fail deep inside uv with a cryptic error.
    if [ -n "${VENYA_WHEELHOUSE_DIR:-}" ] && [ ! -d "$VENYA_WHEELHOUSE_DIR" ]; then
        error "VENYA_WHEELHOUSE_DIR is set to '$VENYA_WHEELHOUSE_DIR' but it is not a directory."
        exit 1
    fi

    # Build PATH for the venya user: uv bin + cargo bin + system paths + extras
    local venv_path="/home/venya/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    if [ -n "$extra_paths" ]; then
        venv_path="$venv_path:$extra_paths"
    fi

    info "Creating Python virtual environment at $INSTALL_DIR/.venv..."

    # CRITICAL: Must run as venya (sudo -H -u venya) so uv resolves its config
    # path from getpwuid(getuid()) → /home/venya, not /home/bot (the SSH login
    # user who invoked curl | sudo bash).
    #
    # cd /tmp avoids uv's current-directory config file discovery (see
    # venya_install_python314 for details).
    #
    # --python 3.14 is explicit: uv's discovery order is not guaranteed to
    # prefer the managed Python (UV_PYTHON_INSTALL_DIR) over the distro's system
    # Python. The codebase uses compression.zstd (PEP 784,
    # Python 3.14+), so a wrong Python version would fail at runtime.
    #
    # UV_NO_PROGRESS + < /dev/null prevent the progress-display hang in
    # non-interactive (piped) contexts.
    sudo -H -u venya env \
        HOME=/home/venya \
        PATH="$venv_path" \
        UV_NO_PROGRESS=1 \
        UV_PYTHON_INSTALL_DIR="$INSTALL_DIR/.local/share/uv/python" \
        UV_PYTHON_BIN_DIR=/home/venya/.local/bin \
        UV_VENV_CLEAR=1 \
        bash -c 'cd "$1" && exec "$0" venv --python 3.14 .venv' \
            /home/venya/.local/bin/uv "$INSTALL_DIR" < /dev/null

    if [ -n "$requirements_file" ] && [ -f "$INSTALL_DIR/$requirements_file" ]; then
        info "Installing requirements from $requirements_file..."
        # Air-gap door (#5): VENYA_WHEELHOUSE_DIR names a directory of wheels
        # staged inside the enclave; uv installs from it with --find-links +
        # --no-index (uv pip install --help: --no-index ignores the registry),
        # so no registry request fires. The unset branch below is kept
        # byte-identical to the shipped call, so the paired negative can diff
        # the resolved command lines and show zero delta on the default path.
        if [ -n "${VENYA_WHEELHOUSE_DIR:-}" ]; then
            info "Offline mode: requirements resolve from local wheelhouse $VENYA_WHEELHOUSE_DIR (--no-index)."
            sudo -H -u venya env \
                HOME=/home/venya \
                PATH="$INSTALL_DIR/.venv/bin:$venv_path" \
                UV_NO_PROGRESS=1 \
                UV_NO_CACHE=1 \
                UV_PYTHON_INSTALL_DIR="$INSTALL_DIR/.local/share/uv/python" \
                bash -c 'cd "$1" && exec "$0" pip install --force-reinstall --find-links "$3" --no-index -r "$2"' \
                    /home/venya/.local/bin/uv "$INSTALL_DIR" "$requirements_file" "$VENYA_WHEELHOUSE_DIR" < /dev/null
        else
            sudo -H -u venya env \
                HOME=/home/venya \
                PATH="$INSTALL_DIR/.venv/bin:$venv_path" \
                UV_NO_PROGRESS=1 \
                UV_NO_CACHE=1 \
                UV_PYTHON_INSTALL_DIR="$INSTALL_DIR/.local/share/uv/python" \
                bash -c 'cd "$1" && exec "$0" pip install --force-reinstall -r "$2"' \
                    /home/venya/.local/bin/uv "$INSTALL_DIR" "$requirements_file" < /dev/null
        fi
    elif [ -n "$requirements_file" ]; then
        warn "Requirements file $requirements_file not found — skipping dependency install"
    fi

    # Clear stale bytecode to prevent old .py from being used with new .pyc
    info "Clearing bytecode cache..."
    sudo -H -u venya bash -c 'find "$1/.venv" -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true; find "$1/.venv" -name "*.pyc" -delete 2>/dev/null || true' _ "$INSTALL_DIR"

    chown -R venya:venya "$INSTALL_DIR/.venv"
    info "Python venv created at $INSTALL_DIR/.venv"
}

# --- 13. Apply code fixes (sed patches) ---

venya_apply_code_fixes() {
    info "Applying code fixes..."

    # #519 installer-sed-fake-success: `sed` exits 0 whether it replaced
    # 100 lines or zero, so the old unconditional info lines could claim a
    # fix that did nothing. Each fix now verifies a PATCH-SITE post-condition
    # (no file-wide pre-checks — an unrelated occurrence used to mask a
    # needed fix) and reports exactly one outcome:
    #   applied / already clean / FAILED-ANCHOR-MISSING (never a success
    #   line). Idempotent: a second run on a patched tree reports
    #   "already clean". set -euo pipefail safe: every count capture ends in
    #   `|| true` because grep exits 1 on zero matches.
    #
    # #618 dead-anchor hard abort: a FAILED-ANCHOR-MISSING used to be a [WARN]
    # the installer sailed past, which is how Fix 1 rotted unnoticed while
    # firing on every healthy install. Any dead anchor now prints [ERROR] and
    # ends the run nonzero, at the foot of this function — before the venv,
    # before migrations, before the service starts, so the only thing touched
    # is the extracted tree under $INSTALL_DIR.
    local f n_applied=0 n_clean=0 n_failed=0

    # --- Fix 1: the DB URL comes from the configured value, env is fallback ---
    # #618 re-anchor. The two literals this guard matched are gone from the
    # product: init_db now takes the URL as a parameter, so shipped source reads
    #     dependencies.py: database_url = db_url or os.environ.get("VENYA_DB_URL")
    #     app.py call-site: init_db(config.db, db_url=config.db.database_url)
    # which is the intent the old sed existed to create. No served ref carries
    # the retired env-only form (checked v0.1.0-alpha .. v0.1.0alpha16), so a
    # sed for it could never fire — the guard asserts the live shape instead and
    # touches nothing. Any other shape is a dead anchor and aborts the install.
    # The reason is named per cause (lead ruling s108): either half can be true
    # while the behavior is wrong, so a message that says "and/or" would leave
    # the next operator reading two files blind.
    local a fix1_reason=""
    f="$INSTALL_DIR/packages/server/src/server/dependencies.py"
    a="$INSTALL_DIR/packages/server/src/server/app.py"
    if [ ! -f "$f" ]; then
        fix1_reason="dependencies.py absent ($f)"
    elif ! grep -qF 'database_url = db_url or os.environ.get("VENYA_DB_URL")' "$f"; then
        fix1_reason="the db_url-with-env-fallback expression is not in dependencies.py ($f); app.py was not reached"
    elif [ ! -f "$a" ]; then
        fix1_reason="app.py absent ($a); the dependencies.py half is present, the call-site half could not be read"
    elif ! grep -qF 'init_db(config.db, db_url=config.db.database_url)' "$a"; then
        fix1_reason="app.py does not pass the configured URL — no init_db(config.db, db_url=config.db.database_url) in $a; the expression half is present, so the env value would be in charge"
    fi
    if [ -z "$fix1_reason" ]; then
        info "  Fix 1 (db URL from config): already clean"
        n_clean=$((n_clean + 1))
    else
        error "  Fix 1 (db URL from config): FAILED-ANCHOR-MISSING - $fix1_reason"
        n_failed=$((n_failed + 1))
    fi

    # --- Fix 2: init.py relative imports (from ..iam.models -> core) ---
    f="$INSTALL_DIR/packages/server/src/server/routes/init.py"
    if [ ! -f "$f" ]; then
        error "  Fix 2 (init.py imports): FAILED-ANCHOR-MISSING - file absent ($f)"
        n_failed=$((n_failed + 1))
    elif grep -qF 'from ..iam.models' "$f"; then
        sed -i 's/from \.\.iam\.models/from core.iam.models/g' "$f"
        if grep -qF 'from ..iam.models' "$f"; then
            error "  Fix 2 (init.py imports): FAILED-ANCHOR-MISSING - relative import survived the sed"
            n_failed=$((n_failed + 1))
        else
            info "  Fix 2 (init.py imports): applied"
            n_applied=$((n_applied + 1))
        fi
    elif grep -qF 'from core.iam.models' "$f"; then
        info "  Fix 2 (init.py imports): already clean"
        n_clean=$((n_clean + 1))
    else
        error "  Fix 2 (init.py imports): FAILED-ANCHOR-MISSING - neither import form present (upstream shape changed)"
        n_failed=$((n_failed + 1))
    fi

    # --- Fix 3: the seed-role flush sits between the role add and the audit id read ---
    # #718 re-anchor, ruled ("reanchor"): the guard is kept, not dropped,
    # and now watches the shape the behavior moved to. What this guard has ALWAYS
    # protected is one specific thing — a db.flush() between adding the role row and
    # reading role.id for the role_created audit field table, because an id is only
    # assigned by the flush and an unflushed row audits role_id null. The add left
    # routes/init.py for server/role_seed.py at 7c0bf43, so the old
    # `db.add(admin_role)` anchor no longer exists; the three literals below are the
    # live form of the same invariant.
    #
    # It asserts and edits nothing, the #618 Fix-1 posture: no served tarball predates
    # the move, so a sed here could never fire, and bending the product source to keep a
    # grep string alive would be guarding a line that exists only because the guard
    # demands it. The check is that SOME db.flush() lies strictly BETWEEN the add line and
    # the audit read line — the invariant itself, not line adjacency. #519 criterion 2
    # stays enforced by that window: a flush that exists only outside it (before the add,
    # or after the id is already read) cannot satisfy the guard, and a file-wide occurrence
    # away from the site must never mask a missing site flush. It is deliberately not
    # "the first flush in the file", which would abort a healthy tree over an unrelated
    # earlier flush. Reason named per cause (lead ruling s108) so the operator reads one
    # file, not two.
    #
    # STATEMENTS, NOT TEXT (#718 follow-on, an approved wording). The three
    # literals used to be matched by substring, so a commented-out site flush carried the
    # same bytes as the live one and the guard reported `already clean` on a tree that
    # flushes nothing. The flush is therefore anchored at the start of its own statement
    # (`^[[:space:]]*db\.flush\(\)`), which still matches the live line with its trailing
    # comment and still matches the #519 fixture shape at any indent depth. The add and the
    # audit read keep their substring match — the audit dict sits INSIDE a call in that
    # fixture, so a line-start anchor there would abort a healthy tree — but each drops any
    # line whose first non-space character is `#`, and each takes the first SURVIVING line
    # rather than `-m1`, because `-m1` on the raw text would let one comment hide the real
    # site below it. shortcut: a docstring line that opens with the flush call still counts
    # as a statement, upgrade when role_seed.py grows prose at line start or the check moves
    # to an AST parse in python.
    local seed n_add n_audit n_text n_total n_between fix3_reason=""
    seed="$INSTALL_DIR/packages/server/src/server/role_seed.py"
    if [ ! -f "$seed" ]; then
        fix3_reason="role_seed.py absent ($seed)"
    else
        n_add=$(grep -nF 'db.add(role)' "$seed" | grep -vE '^[0-9]+:[[:space:]]*#' | head -n1 | cut -d: -f1 || true)
        n_audit=$(grep -nF 'role_id": role.id' "$seed" | grep -vE '^[0-9]+:[[:space:]]*#' | head -n1 | cut -d: -f1 || true)
        n_text=$(grep -cF 'db.flush()' "$seed" || true)
        n_total=$(grep -cE '^[[:space:]]*db\.flush\(\)' "$seed" || true)
        if [ -z "$n_add" ]; then
            fix3_reason="the seed-role add is not in role_seed.py ($seed): no db.add(role) line to anchor on (a commented-out add adds no role)"
        elif [ -z "$n_audit" ]; then
            fix3_reason="role_seed.py audits no created id: no role_id/role.id read after the add at line $n_add in $seed (a commented-out audit reads nothing)"
        elif [ "${n_text:-0}" -eq 0 ]; then
            fix3_reason="no db.flush() anywhere in $seed, so the audit read at line $n_audit would take role.id before it exists"
        elif [ "${n_total:-0}" -eq 0 ]; then
            fix3_reason="none of the $n_text db.flush() occurrences in $seed is a statement at the head of its own line — a commented-out or inline mention does not assign ids, so the audit read at line $n_audit would take role.id before it exists"
        else
            n_between=$(grep -nE '^[[:space:]]*db\.flush\(\)' "$seed" | awk -F: -v a="$n_add" -v b="$n_audit" 'BEGIN{c=0} {if ($1+0 > a+0 && $1+0 < b+0) c++} END{print c}' || true)
            if [ "${n_between:-0}" -eq 0 ]; then
                fix3_reason="none of the $n_total db.flush() lines in $seed sits between the role add (line $n_add) and the audit id read (line $n_audit) — a flush outside that window does not make role.id exist"
            fi
        fi
    fi
    if [ -z "$fix3_reason" ]; then
        info "  Fix 3 (seed-role flush before the audit id read): already clean"
        n_clean=$((n_clean + 1))
    else
        error "  Fix 3 (seed-role flush before the audit id read): FAILED-ANCHOR-MISSING - $fix3_reason"
        n_failed=$((n_failed + 1))
    fi

    # --- Fix 4: executors.py — timezone check AT the not_after site ---
    # Patch-site-specific anchor (#519 criterion 2): the old file-wide
    # 'not_after.tzinfo' grep was satisfied by any occurrence, not the guard
    # this patch appends. The check now looks within the anchor's own lines.
    f="$INSTALL_DIR/packages/server/src/server/routes/executors.py"
    if [ ! -f "$f" ]; then
        error "  Fix 4 (executors.py heartbeat tz guard): FAILED-ANCHOR-MISSING - file absent ($f)"
        n_failed=$((n_failed + 1))
    elif ! grep -qF 'not_after = current_cert.not_after' "$f"; then
        error "  Fix 4 (executors.py heartbeat tz guard): FAILED-ANCHOR-MISSING - not_after anchor absent from $f (upstream shape changed)"
        n_failed=$((n_failed + 1))
    elif grep -A2 -F 'not_after = current_cert.not_after' "$f" | grep -qF 'not_after.tzinfo'; then
        info "  Fix 4 (executors.py heartbeat tz guard): already clean"
        n_clean=$((n_clean + 1))
    else
        sed -i '/not_after = current_cert\.not_after/a\                if not_after.tzinfo is None:\n                    not_after = not_after.replace(tzinfo=timezone.utc)' "$f"
        if grep -A2 -F 'not_after = current_cert.not_after' "$f" | grep -qF 'not_after.tzinfo'; then
            info "  Fix 4 (executors.py heartbeat tz guard): applied"
            n_applied=$((n_applied + 1))
        else
            error "  Fix 4 (executors.py heartbeat tz guard): FAILED-ANCHOR-MISSING - sed did not land the guard"
            n_failed=$((n_failed + 1))
        fi
    fi

    if [ "$n_failed" -gt 0 ]; then
        error "Code fixes summary: $n_applied applied, $n_clean already clean, $n_failed anchor-missing failure(s) (see [ERROR] lines above)"
        error "Those fixes are NOT in place on this host, and the behavior they carry is not"
        error "provable, so the install stops here — before the venv, migrations and service."
        error "Re-anchor venya_apply_code_fixes in venya-common.sh to the current source shape"
        error "(or drop the fix if upstream now carries it), then re-run the installer."
        exit 1
    fi
    info "Code fixes summary: $n_applied applied, $n_clean already clean, 0 failures"
}

# --- 14. Create directories ---

venya_create_directories() {
    mkdir -p /var/lib/venya/ca
    mkdir -p /var/lib/venya/executor
    mkdir -p /var/log/venya
    chown -R venya:venya /var/lib/venya
    chown -R venya:venya /var/log/venya
    chown -R venya:venya "$INSTALL_DIR"
    chmod 700 /var/lib/venya/ca
}

# --- 14b. Write egress allowlist ---

# Validate a bare IPv4 address: exactly four dot-separated numeric octets.
# Digits-and-dots input with an out-of-range octet fails here (loud) rather
# than masquerading as an inert hostname entry later.
# #491: the split reads into an array with a quoted expansion, so a field can
# never be word-split or pathname-expanded against the working directory — the
# verdict for one string is the same in every directory. The alphabet guard is
# what keeps `read` (which stops at the first line) from accepting a multi-line
# value that the old word-split loop rejected.
_venya_valid_ipv4() {
    local ip="$1" o count=0
    local -a octets=()
    case "$ip" in
        *[!0-9.]*) return 1 ;;
    esac
    case "$ip" in
        *.*.*.*) ;;
        *) return 1 ;;
    esac
    IFS=. read -r -a octets <<< "$ip"
    for o in "${octets[@]}"; do
        count=$((count + 1))
        case "$o" in
            ''|*[!0-9]*) return 1 ;;
        esac
        [ "${#o}" -le 3 ] || return 1
        [ "$((10#$o))" -le 255 ] || return 1
    done
    [ "$count" -eq 4 ]
}

# Validate one egress allowlist entry: IPv4 CIDR, bare IPv4, or hostname
# (conservative RFC1123 shape: alphanumeric labels, inner hyphens, dots).
venya_validate_egress_entry() {
    local entry="$1" ip prefix
    case "$entry" in
        '')
            return 1
            ;;
        */*)
            ip="${entry%%/*}"
            prefix="${entry#*/}"
            case "$prefix" in
                ''|*[!0-9]*) return 1 ;;
            esac
            [ "${#prefix}" -le 2 ] || return 1
            [ "$((10#$prefix))" -le 32 ] || return 1
            _venya_valid_ipv4 "$ip"
            ;;
        *[!0-9.]*)
            printf '%s' "$entry" | grep -Eq '^([A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$'
            ;;
        *)
            _venya_valid_ipv4 "$entry"
            ;;
    esac
}

venya_write_egress_allowlist() {
    EGRESS_ALLOWLIST="/etc/venya/egress-allowlist.txt"
    # #317 umask 077 guard: parent-script umask is inherited into common
    # helpers; pin the traverse bit the old inherited dir mode provided.
    install -d -m 0755 /etc/venya

    if [ -f "$EGRESS_ALLOWLIST" ]; then
        info "Egress allowlist already exists at $EGRESS_ALLOWLIST — not overwriting"
        return 0
    fi

    # Ruled 2026-09-23 (ticket installer-default-egress-allowlist-dev-subnet):
    # (a) teaching-empty default — Venya never guesses the operator's network.
    #     Empty file = fail-closed (all sandbox egress blocked except DNS), and
    #     the file itself teaches the mechanism.
    # (c) VENYA_EGRESS_ALLOW (comma/space-separated IPs, CIDRs, hostnames)
    #     seeds the file explicitly at install time. Invalid input ABORTS the
    #     install loudly BEFORE anything is written — a partially-applied
    #     allowlist looks configured, which is worse than empty.
    local entries=()
    local raw="${VENYA_EGRESS_ALLOW:-}"
    if [ -n "$raw" ]; then
        local normalized tokens=() entry bad=0
        normalized="$(printf '%s' "$raw" | tr ',' ' ')"
        read -r -a tokens <<< "$normalized"
        for entry in "${tokens[@]}"; do
            if venya_validate_egress_entry "$entry"; then
                entries+=("$entry")
            else
                error "VENYA_EGRESS_ALLOW: invalid entry '$entry' — expected IPv4 CIDR (e.g. 203.0.113.0/24), IPv4 address, or hostname"
                bad=1
            fi
        done
        if [ "$bad" -ne 0 ]; then
            error "VENYA_EGRESS_ALLOW contains invalid entries — aborting install; nothing was written to $EGRESS_ALLOWLIST"
            exit 1
        fi
        if [ "${#entries[@]}" -eq 0 ]; then
            error "VENYA_EGRESS_ALLOW is set but empty after parsing — aborting install (set real entries, or unset it for the fail-closed default)"
            exit 1
        fi
    fi

    {
        echo "# Venya Egress Allowlist"
        echo "# One entry per line: IP, CIDR, or hostname"
        echo "# Lines starting with # are comments. Blank lines ignored."
        echo "# Missing or empty file = fail-closed (all egress blocked except DNS)"
        if [ "${#entries[@]}" -eq 0 ]; then
            echo "#"
            echo "# EMPTY BY DESIGN — Venya never guesses your network. Add the ranges"
            echo "# or hosts your sandboxed commands must reach, one per line, e.g.:"
            echo "#   203.0.113.0/24"
            echo "#   198.51.100.7"
            echo "# Read at sandbox creation: edits apply on the next command run."
        else
            echo "#"
            echo "# Seeded from VENYA_EGRESS_ALLOW at install time."
            printf '%s\n' "${entries[@]}"
        fi
    } > "$EGRESS_ALLOWLIST"
    chmod 644 "$EGRESS_ALLOWLIST"

    if [ "${#entries[@]}" -gt 0 ]; then
        info "Egress allowlist written to $EGRESS_ALLOWLIST (${#entries[@]} entries from VENYA_EGRESS_ALLOW)"
        info "Sandbox egress: deny-by-default; listed entries + DNS allowed"
    else
        info "Egress allowlist written to $EGRESS_ALLOWLIST — EMPTY BY DESIGN (fail-closed: all sandbox egress blocked except DNS)"
        info "Venya never guesses your network. To allow traffic: edit $EGRESS_ALLOWLIST"
        info "and add your target ranges/hosts (one per line). No restart needed — the"
        info "file is read at sandbox creation, so edits apply on the next command run."
    fi
}

# --- 14c. Resolve the sandbox DNS resolver (no default — ruled D1 option (a)) ---

# Sets DNS_RESOLVER globally. Precedence: VENYA_DNS_RESOLVER env > existing
# /etc/venya/executor.toml value (re-run reuse — the installer's toml write
# OVERWRITES, so dropping the stored value would brick a working executor) >
# fail loudly with discovery guidance. Strict IPv4: a hostname resolver is
# chicken-and-egg (sandbox DNS is what this value serves).
venya_resolve_dns_resolver() {
    DNS_RESOLVER="${VENYA_DNS_RESOLVER:-}"
    DNS_RESOLVER_REUSED=0
    if [ -z "$DNS_RESOLVER" ] && [ -f /etc/venya/executor.toml ]; then
        DNS_RESOLVER="$(sed -n 's/^dns_resolver = "\(.*\)"$/\1/p' /etc/venya/executor.toml | head -1)"
        if [ -n "$DNS_RESOLVER" ]; then
            DNS_RESOLVER_REUSED=1
            info "Reusing dns_resolver from existing /etc/venya/executor.toml"
        fi
    fi
    if [ -z "$DNS_RESOLVER" ]; then
        error "VENYA_DNS_RESOLVER is required — the IP always allowed for sandbox egress (hostname targets resolve only when the hostname itself is in the egress allowlist)."
        error "Find yours with: resolvectl status   (or: grep nameserver /etc/resolv.conf)"
        error "Example: VENYA_DNS_RESOLVER=198.51.100.53"
        exit 1
    fi
    if ! _venya_valid_ipv4 "$DNS_RESOLVER"; then
        error "VENYA_DNS_RESOLVER='$DNS_RESOLVER' is not a valid IPv4 address (hostnames are not accepted — the resolver must be reachable by IP)."
        exit 1
    fi
    # #428 (shape (c), ruled 2026-10-04): a carried-forward value is the
    # only one the operator never re-asserted this run — probe it. HARD
    # placement pin: runs ONLY after _venya_valid_ipv4, so nothing but a
    # validated IPv4 ever reaches the bash -c interpolation. The explicit
    # VENYA_DNS_RESOLVER path stays unprobed (operator intent; the documented
    # bypass when this abort fires). timeout 3 caps the probe; TCP/53 needs no
    # internet — same LAN/offline constraint as everything else here.
    if [ "${DNS_RESOLVER_REUSED}" -eq 1 ]; then
        if ! timeout 3 bash -c "exec 3<>/dev/tcp/${DNS_RESOLVER}/53" 2>/dev/null; then
            error "Stored dns_resolver=${DNS_RESOLVER} in /etc/venya/executor.toml is unreachable (TCP/53 probe failed within 3s)."
            error "Fix the stored value, or re-run with an explicit resolver: VENYA_DNS_RESOLVER=<ip> (find yours: resolvectl status; or: grep nameserver /etc/resolv.conf)"
            exit 1
        fi
        info "Stored dns_resolver=${DNS_RESOLVER} reachable (TCP/53 probe OK)"
    fi
}

# --- 14c-2. Resolve the core server URL (no default — server hostname is unknown) ---

# The one check a server URL must pass, on EITHER road it arrives by: the host
# component the CORE_HOSTNAME derivation reads out of it
# (install-venya-executor.sh, the relay CN base + the /etc/hosts name) must not be
# empty. A scheme is NOT required here — the env path never required one (curl
# defaults a scheme-less argument to http), so demanding it would refuse a value
# this installer happily wrote, which is the bricked re-run #822 is about. An empty
# host is the truncated or hand-edited line, or a typed `https://`, and it is the
# shape that writes `relay_client_ids = ["-relay"]`.
#
# #828: this check used to run only on the carried-forward road, because the caller
# gated it on SERVER_URL_REUSED. A typed `VENYA_SERVER_URL="https://"` therefore
# reached the derivation unchecked and produced the same `-relay` client id the
# stored road was added to stop. The gate is gone; what remains gated on the road is
# only the WORDING of the refusal, so each operator is told which knob was wrong.
_venya_valid_server_url() {
    local host
    host="$(printf '%s' "$1" | sed -E 's#^[a-zA-Z][a-zA-Z0-9+.-]*://##; s#/.*$##; s#:.*$##')"
    [ -n "$host" ]
}

# Sets SERVER_URL globally. Precedence: VENYA_SERVER_URL env > existing
# /etc/venya/executor.toml value (re-run reuse — the installer's toml write
# OVERWRITES, so an unattended re-run of a LIVE executor otherwise stops and
# asks for a URL this machine already holds) > fail loudly with zero writes.
# An explicit env value wins and names the stored value it replaced; the URL is
# documented as not a secret (#756). Both roads take the same one check — a
# non-empty host (#828) — and both then meet the same #326 injection gate at the
# caller, which runs on SERVER_URL after this returns, so a typed value and a
# read-back one are guarded identically. No previously accepted form is refused:
# the check is "host is not empty", not "scheme is present".
venya_resolve_server_url() {
    local _server_url_stored=""
    if [ -f /etc/venya/executor.toml ]; then
        _server_url_stored="$(sed -n 's/^server_url = "\(.*\)"$/\1/p' /etc/venya/executor.toml | head -1)"
    fi

    SERVER_URL="${VENYA_SERVER_URL:-}"
    SERVER_URL_REUSED=0
    if [ -z "$SERVER_URL" ]; then
        SERVER_URL="$_server_url_stored"
        if [ -n "$SERVER_URL" ]; then
            SERVER_URL_REUSED=1
            info "VENYA_SERVER_URL unset — server_url read back from /etc/venya/executor.toml"
        fi
    elif [ -n "$_server_url_stored" ] && [ "$_server_url_stored" != "$SERVER_URL" ]; then
        info "VENYA_SERVER_URL replaces the stored server_url (existing value: $_server_url_stored)"
    fi

    if [ -z "$SERVER_URL" ]; then
        error "VENYA_SERVER_URL is required — the core server hostname cannot be guessed."
        error "Set it to your core server URL, e.g.: https://venya-core or https://198.51.100.50"
        error "A re-run over an existing install reuses the stored value on its own; nothing was written here."
        exit 1
    fi

    # #828: ungated, the shape venya_resolve_dns_resolver already used for its own
    # format check — validate every value, and gate on the road only for what to say.
    if ! _venya_valid_server_url "$SERVER_URL"; then
        if [ "${SERVER_URL_REUSED}" -eq 1 ]; then
            error "Stored server_url='$SERVER_URL' in /etc/venya/executor.toml has no host part — the core hostname cannot be read out of it."
            error "Fix the stored line, or name one for this run: VENYA_SERVER_URL=https://<core-host> (nothing was written)."
        else
            error "VENYA_SERVER_URL='$SERVER_URL' has no host part — the core hostname cannot be read out of it, and an empty host writes relay_client_ids = [\"-relay\"]."
            error "Set a full core URL: VENYA_SERVER_URL=https://<core-host>, or with a port VENYA_SERVER_URL=https://<core-host>:8443 (nothing was written)."
        fi
        exit 1
    fi
}

# --- 14d. Secret prompt with confirm-at-entry (ticket 31-confirm-at-entry) ---

# venya_read_secret_confirm <PROMPT_TEXT> <VAR_NAME>
# Reads a secret twice from the TTY (echo-off) and retries until both
# entries match and are non-empty. A mistyped single entry no longer
# becomes the stored secret — the typo is caught at the keyboard instead
# of at recovery time. TTY-only by contract: callers keep their
# non-TTY error/random branches. The value is assigned via nameref to
# <VAR_NAME> in the caller scope; it is never echoed.
venya_read_secret_confirm() {
    local _venya_prompt="$1"
    local _venya_out="$2"
    # shellcheck disable=SC2155
    local -n _venya_ref="$_venya_out"
    local _venya_first _venya_second
    while :; do
        printf '%s: ' "$_venya_prompt" >&2
        IFS= read -rs _venya_first
        printf '\n' >&2
        printf '%s (confirm): ' "$_venya_prompt" >&2
        IFS= read -rs _venya_second
        printf '\n' >&2
        if [ -z "$_venya_first" ]; then
            warn "Value cannot be empty."
            continue
        fi
        if [ "$_venya_first" != "$_venya_second" ]; then
            warn "Entries did not match — re-enter."
            continue
        fi
        _venya_ref="$_venya_first"
        return 0
    done
}

# --- 15. Service start retry loop ---

venya_service_retry() {
    # Args: $1 = service_name (e.g., venya-core, venya-executor)
    local service_name="${1:-}"
    if [ -z "$service_name" ]; then
        error "venya_service_retry requires service_name argument"
        exit 1
    fi

    # Check current state first — if already running, nothing to do.
    if systemctl is-active --quiet "${service_name}.service" 2>/dev/null; then
        info "${service_name}.service is already running"
        return 0
    fi

    # Try a single start; if that fails, enter retry loop with restarts.
    systemctl start "${service_name}.service" 2>/dev/null || true
    sleep 2

    RETRY=0
    MAX_RETRY=5
    while [ $RETRY -lt $MAX_RETRY ]; do
        if systemctl is-active --quiet "${service_name}.service" 2>/dev/null; then
            break
        fi
        RETRY=$((RETRY + 1))
        info "Service not ready, retrying ($RETRY/$MAX_RETRY)..."
        sleep 2
        systemctl restart "${service_name}.service"
    done

    if [ $RETRY -eq $MAX_RETRY ]; then
        error "${service_name}.service failed to start after $MAX_RETRY attempts"
        systemctl status "${service_name}.service" --no-pager
        exit 1
    fi

    info "${service_name}.service is running"
}

# --- 15b. Fresh-bytes service sync (ticket installer-rerun-no-service-restart) ---
# Installer re-runs swap site-packages bytes while the long-lived Python
# process keeps its old in-memory imports (Python never hot-reloads) and
# `systemctl start` is a NO-OP on a running unit — verification then probes
# the STALE process wearing a success stamp. These helpers compare the
# service start time against a deploy stamp written by the installer and
# restart-when-stale with a loud notice naming both timestamps (detection
# PROOF, not a blind restart).

venya_service_sync() {
    # Args: $1 = service name (e.g. venya-core), $2 = deploy-stamp file
    local service_name="${1:-}" stamp="${2:-}"
    if [ -z "$service_name" ] || [ -z "$stamp" ]; then
        error "venya_service_sync requires service_name and stamp arguments"
        exit 1
    fi

    if systemctl is-failed --quiet "${service_name}.service" 2>/dev/null; then
        warn "${service_name}.service is in failed state — resetting before start"
        systemctl reset-failed "${service_name}.service" 2>/dev/null || true
    fi

    if ! systemctl is-active --quiet "${service_name}.service" 2>/dev/null; then
        info "${service_name}.service is not running — starting"
        systemctl start "${service_name}.service"
        return 0
    fi

    local start_raw start_epoch stamp_epoch
    start_raw="$(systemctl show -p ActiveEnterTimestamp --value "${service_name}.service")"
    start_epoch="$(date -d "$start_raw" +%s 2>/dev/null || echo 0)"
    stamp_epoch="$(stat -c %Y "$stamp" 2>/dev/null || echo 0)"
    if [ "$start_epoch" -eq 0 ] || [ "$stamp_epoch" -eq 0 ]; then
        warn "Cannot compare timestamps (start='$start_raw' stamp='$stamp') — restarting to be safe"
        systemctl restart "${service_name}.service"
    elif [ "$start_epoch" -le "$stamp_epoch" ]; then
        warn "NOTICE: running ${service_name} process started ${start_raw} — BEFORE the bytes just deployed ($(date -d "@${stamp_epoch}"))"
        warn "RESTARTING ${service_name}.service to load the new build (re-run swaps packages under the live process; Python does not hot-reload)"
        systemctl restart "${service_name}.service"
    else
        info "${service_name}.service already runs bytes at least as new as this deploy (started ${start_raw}) — no restart needed"
    fi
}

venya_service_freshness() {
    # Args: $1 = service name, $2 = deploy-stamp file
    # Post-start verification proof: the running process must be NEWER than
    # the deployed bytes, so every probe that follows attests the new build
    # (PROCESS RULE: proof-of-new-bytes before mutating probes).
    #
    # #587: THREE outcomes, each with its own rc — the caller consumes them.
    #   0 = FRESH       the running process started at/after the deploy stamp
    #   1 = STALE       the running process provably predates these bytes
    #   2 = UNDECIDABLE a timestamp could not be read or parsed
    # 1 and 2 are deliberately NOT collapsed: a host whose clock or systemd
    # output we cannot read must not fail an install that worked, while a
    # provably stale process must stop the success claim dead.
    local service_name="${1:-}" stamp="${2:-}"
    local start_raw start_epoch stamp_epoch
    start_raw="$(systemctl show -p ActiveEnterTimestamp --value "${service_name}.service" 2>/dev/null)"
    start_epoch="$(date -d "$start_raw" +%s 2>/dev/null || echo 0)"
    stamp_epoch="$(stat -c %Y "$stamp" 2>/dev/null || echo 0)"
    if [ "$stamp_epoch" -eq 0 ]; then
        warn "PROOF-OF-FRESH-BYTES UNDECIDABLE: ${service_name} — deploy stamp '${stamp}' unreadable — freshness cannot be decided"
        return 2
    fi
    if [ "$start_epoch" -eq 0 ]; then
        warn "PROOF-OF-FRESH-BYTES UNDECIDABLE: ${service_name} start '${start_raw}' did not parse — freshness cannot be decided"
        return 2
    fi
    if [ "$start_epoch" -ge "$stamp_epoch" ]; then
        info "PROOF-OF-FRESH-BYTES: ${service_name} started ${start_raw} >= deploy stamp $(date -d "@${stamp_epoch}") — verification probes the NEW process"
        return 0
    fi
    error "PROOF-OF-FRESH-BYTES FAILED: ${service_name} start '${start_raw}' is BEFORE the deploy stamp $(date -d "@${stamp_epoch}") — the running process is NOT these bytes"
    return 1
}

# --- 16. Verify installation ---

venya_verify_install() {
    # Args: file paths to check (one per arg)
    info "Verifying installation..."
    ERRORS=0
    local check_files=("$@")

    # Common check: venya binary
    if [ ! -f "$INSTALL_DIR/.venv/bin/venya" ]; then
        error "venya binary not found at $INSTALL_DIR/.venv/bin/venya"
        ERRORS=$((ERRORS + 1))
    fi

    # Check caller-specified files
    for f in "${check_files[@]}"; do
        if [ ! -f "$f" ]; then
            error "$f not found"
            ERRORS=$((ERRORS + 1))
        fi
    done

    if [ "$ERRORS" -gt 0 ]; then
        error "Installation completed with $ERRORS error(s). Check output above."
        exit 1
    fi
    # #587: the success claim is only about files until the running service is
    # proven to BE those files. STALE (1) refuses the claim outright;
    # UNDECIDABLE (2) is not a failure — the install completed — but the claim
    # is withheld and the reason named, so a host we could not read is never
    # reported as proven, and never reported as broken either.
    case "${VENYA_FRESHNESS_RC:-0}" in
        0) : ;;
        2) warn "VERIFICATION NOT CLAIMED: the fresh-bytes proof was UNDECIDABLE on ${VENYA_FRESHNESS_SERVICE:-the service} — the install completed, but no probe above is attested against the running process."
           warn "Next: check 'systemctl show -p ActiveEnterTimestamp ${VENYA_FRESHNESS_SERVICE:-venya}.service' against the deploy stamp, then re-run this installer (it is idempotent)."
           return 0 ;;
        *) error "VERIFICATION NOT CLAIMED: the running ${VENYA_FRESHNESS_SERVICE:-the service} process predates the bytes just deployed."
           error "Do not trust probe results above. Next: systemctl status ${VENYA_FRESHNESS_SERVICE:-venya}.service, then re-run this installer (it is idempotent)."
           exit 1 ;;
    esac
    # iid 843: a claim about installed files is not a claim about a running service, and the two
    # came apart on an estate bed — the core died on every start from a key the run had just
    # preserved, and the transcript said it had verified. The success line is now gated on life.
    if ! venya_verify_alive; then
        exit 1
    fi
    info "Installation verified successfully"
}

# --- 16a. Alive proof (iid 843) ---

venya_verify_alive() {
    # Consumes VENYA_VERIFY_SERVICE (a unit name) and VENYA_VERIFY_URL (a door it serves, may be
    # empty). A caller that names no unit gets no proof: the executor face at this tip asks for the
    # claim without a door of its own and keeps the file-only check it has always had.
    #
    # Why a settle and not one sample: `Restart=always` brings a unit that cannot load its own
    # config back up briefly, so `is-active` taken inside that window answers yes while the process
    # is already gone. Measured on the estate bed behind iid 843 — NRestarts=5, then "Start request
    # repeated too quickly", with `Installation verified successfully` printed in between. Two
    # consecutive agreements, door included, is the smallest claim that survived a flap.
    local service="${VENYA_VERIFY_SERVICE:-}"
    local url="${VENYA_VERIFY_URL:-}"
    local agreed=0
    local attempt=0
    local code=""
    local curl_rc=0
    local door_unprobed=0
    if [ -z "$service" ]; then
        return 0
    fi
    while [ "$attempt" -lt 10 ]; do
        attempt=$((attempt + 1))
        sleep 2
        if ! systemctl is-active --quiet "${service}.service" 2>/dev/null; then
            agreed=0
            continue
        fi
        code=""
        curl_rc=0
        door_unprobed=0
        if [ -n "$url" ]; then
            code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$url" 2>/dev/null)" || curl_rc=$?
        fi
        if [ "$curl_rc" -eq 6 ]; then
            # The name did not resolve on this host. That is a naming fact about the box, not a
            # dead core, so the door drops out and the unit state still has to hold twice.
            door_unprobed=1
            code=""
        elif [ -n "$url" ] && [ "$code" != "200" ]; then
            agreed=0
            continue
        fi
        agreed=$((agreed + 1))
        if [ "$agreed" -ge 2 ]; then
            info "ALIVE: ${service}.service active and stayed active across a settle"
            if [ "$door_unprobed" -eq 1 ]; then
                warn "  The door $url was not probed: this host does not resolve that name (curl exit 6). Check it yourself: curl -sS $url"
            elif [ -n "$url" ]; then
                info "  and $url answered 200 on both samples"
            fi
            return 0
        fi
    done
    error "VERIFICATION NOT CLAIMED: ${service}.service did not hold an active state"
    if [ -n "$url" ]; then
        error "  last answer from $url was '${code:-no response}' (wanted 200)"
    fi
    error "  systemctl status ${service}.service:"
    systemctl status "${service}.service" --no-pager 2>&1 | sed 's/^/    /' || true
    error "  journalctl -u ${service} (last 40 lines):"
    journalctl -u "${service}" --no-pager -n 40 2>&1 | sed 's/^/    /' || true
    error "  The files were installed; the service running them is the part that is not proven. Read the lines above before the next step in this run's summary."
    return 1
}

# --- 17. Verify deployed code ---

venya_verify_deployment() {
    local tarball_type="${1:-}"
    local python_bin="$INSTALL_DIR/.venv/bin/python3.14"

    info "Verifying deployed code..."

    if [ ! -x "$python_bin" ]; then
        error "Cannot find Python executable at $python_bin"
        exit 1
    fi

    local errors=0

    # Check that core package is deployed (always required)
    if ! sudo -H -u venya "$python_bin" -c "import core" 2>/dev/null; then
        error "core package not importable"
        errors=$((errors + 1))
    fi

    # Check server package if this was a core install
    if [ "$tarball_type" = "core" ]; then
        if ! sudo -H -u venya "$python_bin" -c "import server" 2>/dev/null; then
            error "server package not importable"
            errors=$((errors + 1))
        fi

        # Verify the deployed auth.py matches the source auth.py
        local source_auth="$INSTALL_DIR/packages/server/src/server/middleware/auth.py"
        local deployed_auth
        # `|| true`: an unimportable server package is the drift condition this
        # verifier diagnoses — without it set -e kills the whole verify pass at
        # the assignment (REG_OUTPUT incident class). Empty result → the [ -f ]
        # guard below skips this check; the site-packages checks still run.
        deployed_auth=$(sudo -H -u venya "$python_bin" -c "import server; import os; print(os.path.dirname(server.__file__))" 2>/dev/null || true)/middleware/auth.py
        if [ -f "$source_auth" ] && [ -f "$deployed_auth" ]; then
            if ! diff -q "$source_auth" "$deployed_auth" >/dev/null 2>&1; then
                error "DEPLOYMENT MISMATCH: auth.py in site-packages differs from source"
                error "  Source:  $source_auth"
                error "  Deployed: $deployed_auth"
                errors=$((errors + 1))
            fi
        fi
    fi

    # Check executor package if this was an executor install
    if [ "$tarball_type" = "executor" ]; then
        local site_packages
        # -print -quit, not `| head -1`: head exiting early can SIGPIPE find
        # (141) → pipefail → set -e kills the verify pass at the assignment.
        site_packages=$(find "$INSTALL_DIR/.venv" -type d -name 'site-packages' -print -quit)
        if [ -z "$site_packages" ]; then
            error "Cannot find site-packages directory"
            errors=$((errors + 1))
        elif [ ! -d "$site_packages/executor" ]; then
            error "executor package not found in site-packages"
            errors=$((errors + 1))
        else
            # Assert the Rust extension was built for the correct Python version.
            # A missing cpython-314 tag (or a bare venya_filter.so) means the
            # extension was compiled against the wrong interpreter. (Bug B root cause.)
            local tagged_so bare_so
            tagged_so=$(find "$site_packages" -name 'venya_filter.cpython-314-*.so' -print -quit 2>/dev/null)
            bare_so=$(find "$site_packages" -name 'venya_filter.so' -not -name '*.cpython-*' -print -quit 2>/dev/null)
            if [ -n "$bare_so" ]; then
                error "DEPLOYMENT MISMATCH: bare-named venya_filter.so in site-packages (wrong-interpreter build)"
                error "  File: $bare_so"
                error "  Expected: venya_filter.cpython-314-x86_64-linux-gnu.so"
                errors=$((errors + 1))
            elif [ -z "$tagged_so" ]; then
                error "DEPLOYMENT MISMATCH: venya_filter.cpython-314-*.so not found in site-packages"
                error "  Rust extension was not built for the venv's Python 3.14"
                errors=$((errors + 1))
            fi
        fi
    fi

    if [ "$errors" -gt 0 ]; then
        error "Deployment verification FAILED with $errors error(s)"
        error "The installed code in site-packages does not match the source tarball"
        error "This is a critical failure — do not start services"
        exit 1
    fi

    info "Deployment verified — site-packages matches source tarball"
}

# --- Post-deploy: co-located user CLI build face (#796) ---

venya_warn_cli_face_mismatch() {
    # A core install replaces the tree under $INSTALL_DIR and never touches a
    # user's own CLI install (~/.local/bin/venya, a `uv` tool install), so one
    # host can carry two build faces — and `venya --version` prints the CLI's
    # own, which after an upgrade names the previous build (ticket #796).
    # This step reads both faces from the BUILD_COMMIT stamps on disk — the
    # same beside-module lookup the bundles carry, no request leaves the host —
    # and names them when they differ. It never fails the install: a CLI on an
    # older build is not a broken core. It stays silent when the two agree, and
    # it never prints a face it could not read.
    local deployed_face stamp home user cli_dir d cli_face
    stamp="$INSTALL_DIR/packages/core/src/core/BUILD_COMMIT"
    deployed_face=$(awk 'NF { print $1; exit }' "$stamp" 2>/dev/null) || deployed_face=""
    if [ -z "$deployed_face" ]; then
        # No readable face for the tree just deployed (an unstamped bundle): there
        # is nothing to compare against, and nothing worth printing.
        return 0
    fi

    user="${SUDO_USER:-}"
    if [ -n "$user" ] && [ "$user" != "root" ]; then
        home=$(getent passwd "$user" 2>/dev/null | cut -d: -f6)
        [ -n "$home" ] || home="/home/$user"
    else
        home="${HOME:-/root}"
    fi

    # First readable uv-tool layout wins (one python dir per tool venv).
    cli_dir=""
    for d in "$home"/.local/share/uv/tools/venya-cli/lib/python*/site-packages/venya_cli; do
        if [ -d "$d" ]; then
            cli_dir="$d"
            break
        fi
    done
    if [ -z "$cli_dir" ]; then
        return 0  # no co-located user CLI install — nothing to name
    fi

    cli_face=$(awk 'NF { print $1; exit }' "$cli_dir/BUILD_COMMIT" 2>/dev/null) || cli_face=""
    if [ "$cli_face" = "$deployed_face" ]; then
        return 0  # the two faces agree — silent
    fi
    if [ -n "$cli_face" ]; then
        warn "Build-face note: the user CLI for '${user:-root}' is build ${cli_face}; this install deployed ${deployed_face}."
    else
        warn "Build-face note: the user CLI for '${user:-root}' carries no readable build face; this install deployed ${deployed_face}."
    fi
    warn "  On a core host, 'venya --version' describes that client CLI, not the server tree above."
    # Name the face this operator installed from, not a fixed release URL: the directory holding the
    # tarball this run used, the same sibling form install-venya-cli.sh fetches this library from
    # (#856/report 521 — releases/latest is a different face than a LAN serve, and a note that names
    # the wrong one sends an operator to a build they did not install).
    local face_src="${TARBALL_URL:-${VENYA_TARBALL:-}}"
    local face_base="${face_src%/*}"
    if [ -z "$face_base" ] || [ "$face_base" = "$face_src" ]; then
        # No source face to name (unset, or a bare file name): the release page is the honest default.
        face_base="https://github.com/tabith-llc/venya/releases/latest/download"
    fi
    warn "  To bring the CLI onto this build: as the same user (no sudo), fetch and run install-venya-cli.sh from this install's source — for example: curl -fsSL ${face_base}/install-venya-cli.sh | VENYA_SKIP_PROMPT=yes bash"
}
