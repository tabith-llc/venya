#!/usr/bin/env bash

# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

set -euo pipefail

# #317: close every create-then-chmod window (install-venya-core.sh writes
# secrets at :454/:493/:565/:605/:807 before their chmod lands). Deliberate
# world-readables (public certs, nginx-served CA copy) all carry explicit
# chmod 644/755 lines and still win. Child processes inherit; sudo does NOT
# reset the caller umask — covered.
umask 077

###############################################################################
# Venya Core Installer
#
# Installs Venya Core on a fresh VM:
#   - venya user, system packages, Nginx, PostgreSQL
#   - Python venv, server + core packages
#   - .env, Nginx site config
#   - venya-core.service
#
# Environment variables:
#   VENYA_INSTALL_DIR   - Install location (default: /opt/venya)
#   VENYA_SKIP_PROMPT   - Set to "yes" to skip the confirmation prompt
#   VENYA_DB_PASSWORD   - PostgreSQL venya user password (prompts if unset;
#                         on re-run an explicit value must MATCH the password
#                         stored in .env's VENYA_DB_URL or the install aborts)
#   VENYA_DB_PASSPHRASE - Server encryption passphrase — NO DEFAULT, and a hard floor
#                         of 15 Unicode code points (the #573 door the core enforces at
#                         boot, mirrored here so a short value refuses BEFORE any
#                         mutation). Re-run:
#                         reused from $INSTALL_DIR/.env (an explicit env value
#                         must MATCH the stored one or the install aborts; a re-run
#                         carrying a STORED passphrase under the floor now refuses at
#                         this same pre-mutation gate — recovery is a deliberate
#                         reinstall, not a silent KEK rotation).
#                         Fresh install: prompted (interactive) or required (unattended).
#   VENYA_RECOVERY_PEPPER - Recovery-code pepper — reused from .env on re-run;
#                         strong random when unset on a fresh install.
#   VENYA_TARBALL       - Tarball URL (default: latest GitHub release asset —
#                         https://github.com/tabith-llc/venya/releases/latest/download/venya-core-install.tar.gz)
#   VENYA_TARBALL_SHA256 - Pin the expected sha256 (recommended: strict integrity).
#                         If unset, the installer fetches <tarball-url>.sha256 from the
#                         same origin as a corruption guardrail and fail-closes on error.
#                         REQUIRED (no sidecar fallback) when the tarball source is NOT
#                         https (file:// or plain http://) — #375/#327.
#   CORE_HOSTNAME      - Hostname for TLS/Nginx (default: $(hostname))
#   TLS_MODE            - Nginx TLS mode (default: internal)
###############################################################################

# --- Defaults ---
# DB_PASSPHRASE and RECOVERY_PEPPER deliberately have NO defaults — they are
# acquired below (stored-reuse on re-run > explicit env > prompt/random).
TARBALL_URL="${VENYA_TARBALL:-https://github.com/tabith-llc/venya/releases/latest/download/venya-core-install.tar.gz}"
CORE_HOSTNAME="${CORE_HOSTNAME:-$(hostname)}"
TLS_MODE="${TLS_MODE:-internal}"

# Admin mTLS
ADMIN_MTLS_ENABLED="${VENYA_ADMIN_MTLS_ENABLED:-true}"
ADMIN_IDENTITY="${VENYA_ADMIN_IDENTITY:-}"
ADMIN_CA_PASSPHRASE="${VENYA_ADMIN_CA_PASSPHRASE:-}"

# --- Source common library ---
# Direct execution: the library sits next to the script. Piped execution
# (curl | sudo bash): $0 has no directory — fetch from the tarball origin.
COMMON_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ -f "$COMMON_DIR/venya-common.sh" ]; then
    source "$COMMON_DIR/venya-common.sh"
else
    FETCH_DIR="$(mktemp -d)"
    trap 'rm -rf "$FETCH_DIR"' EXIT
    echo "Fetching shared installer library from ${TARBALL_URL%/*}/venya-common.sh" >&2
    curl -fsSL "${TARBALL_URL%/*}/venya-common.sh" -o "$FETCH_DIR/venya-common.sh" || exit 1
    # #360 (installer-common-self-fetch-unhashed): VERIFY before source. The
    # serve-time runner sed-embeds the expected sha256 into the placeholder
    # below; VENYA_COMMON_SHA256 is the operator pin and wins over it. With
    # neither (raw-checkout bytes without embedding), fall back to the origin
    # sidecar; if that is unobtainable too, abort FAIL-CLOSED — an unverified
    # library is never sourced as root (mirrors the #327 tarball guard).
    # #368: the placeholder-as-literal NEVER appears contiguous outside the
    # assignment default — the split-quote idiom below is invisible to the
    # serve-time sed, so only the ${VENYA_COMMON_SHA256:-...} default is
    # substituted and the guard cannot self-null into self-attestation.
    EXPECTED_COMMON_SHA="${VENYA_COMMON_SHA256:-__VENYA_COMMON_SHA256__}"
    if [ "$EXPECTED_COMMON_SHA" = '__VENYA''_COMMON_SHA256__' ]; then
        EXPECTED_COMMON_SHA=""
    fi
    if [ -z "$EXPECTED_COMMON_SHA" ]; then
        echo "No embedded/pinned common-library hash — fetching sidecar ${TARBALL_URL%/*}/venya-common.sh.sha256" >&2
        curl -fsSL "${TARBALL_URL%/*}/venya-common.sh.sha256" -o "$FETCH_DIR/venya-common.sh.sha256" || {
            echo "[ERROR] VENYA_COMMON_SHA256 unset and no hash sidecar at the origin — refusing to source an unverified library." >&2
            exit 1
        }
        EXPECTED_COMMON_SHA="$(awk '{print $1}' "$FETCH_DIR/venya-common.sh.sha256")"
    fi
    ACTUAL_COMMON_SHA="$(sha256sum "$FETCH_DIR/venya-common.sh" | awk '{print $1}')"
    if [ "$ACTUAL_COMMON_SHA" != "$EXPECTED_COMMON_SHA" ]; then
        echo "[ERROR] venya-common.sh SHA-256 MISMATCH — expected $EXPECTED_COMMON_SHA, got $ACTUAL_COMMON_SHA. Refusing to source." >&2
        exit 1
    fi
    echo "venya-common.sh verified (sha256 $ACTUAL_COMMON_SHA)" >&2
    source "$FETCH_DIR/venya-common.sh"
    # #475: sourcing the library installs the registry below, and the single
    # EXIT trap set after this block REPLACES the FETCH_DIR trap set above
    # (bash holds one EXIT trap per shell). Hand the directory to the list
    # here, so the pre-source trap covers the fetch and the list covers it
    # from here on.
    register_install_temp "$FETCH_DIR"
fi

# --- One EXIT trap for every temp this installer creates (#475) ---
# `set -euo pipefail` ends this script wherever it stands, so temp cleanup
# cannot live only in the inline `rm` calls the success paths reach. There is
# ONE trap, and it drains the list that venya-common.sh defines and the sites
# below fill — per-file traps would replace each other, not add up. The
# inline removals stay (they free the large files mid-install); this trap is
# what makes an abort leave nothing behind.
trap 'cleanup_install_temps' EXIT

venya_print_colors
venya_check_root
venya_check_no_colocation core
venya_determine_install_dir /opt/venya
venya_check_existing

info "Installing Venya Core to $INSTALL_DIR"

# --- Upgrade support: capture the INSTALLED version BEFORE anything is
# replaced (ticket installer-upgrade-version-guard-and-backup). The old venv
# survives until the venv rebuild, but the source tree is
# overwritten in place by venya_extract_tarball — this is the last reliable
# readout point. Empty = fresh install (or an install predating this guard).
INSTALLED_VERSION=""
if [ -x "$INSTALL_DIR/.venv/bin/python" ]; then
    INSTALLED_VERSION=$("$INSTALL_DIR/.venv/bin/python" -c \
        "from importlib.metadata import version; print(version('core'))" 2>/dev/null || true)
    [ -n "$INSTALLED_VERSION" ] && info "Installed version: $INSTALLED_VERSION"
fi

# --- Server encryption passphrase (VENYA_DB_PASSPHRASE) — NO DEFAULT ---
# The KEK protecting every encrypted DB secret derives from this value (the
# server fails fast at boot when it is missing). A published default would be
# a published KEK, and silently rotating it on re-run would orphan every
# encrypted row — so precedence is: stored value from .env wins on re-run (an
# explicit env that DISAGREES aborts loudly with state intact) > explicit env
# > TTY prompt > error when unattended. Runs before any system mutation.
#
# #570 blank-is-unset, DENY and never TRIM. A value made only of whitespace
# carries no material, so it answers the "was a passphrase supplied?" question
# exactly as unset does — prompt on a TTY, the existing error when unattended,
# no new sentence for either half. The test reads a whitespace-stripped COPY
# (`${DB_PASSPHRASE//[[:space:]]/}`); DB_PASSPHRASE itself is never rewritten, so
# a passphrase whose spaces are content stays byte-for-byte on the way to the env
# file and still opens the database it sealed. That distinction is the #554 lesson:
# trimming here would silently change what a legitimate passphrase is.
#
# Stored-blank on a re-run, stated rather than left to inference (AC4): a blank
# line already in .env is still recognised as a stored value and is PRESERVED, not
# silently replaced — replacing it would rotate the KEK and orphan every envelope
# wrapped under it, which is the very failure this ladder exists to prevent. Such an
# install is caught fail-closed one step later instead: the boot gate
# (`core/engine/backend.py` `BackendConfig`) now refuses a whitespace-only
# passphrase as not-supplied, so the core will not serve on a space-derived KEK.
# Repairing the stored blank is then a deliberate, operator-present act, not a
# side effect of re-running the installer.
DB_PASSPHRASE="${VENYA_DB_PASSPHRASE:-}"
DB_PASSPHRASE_SUPPLIED="${DB_PASSPHRASE//[[:space:]]/}"
# The #573 floor, declared ONCE on the shell plane and read by both the prompt text and
# the gate below, so what an operator is told and what is refused cannot disagree.
# Guarded against drift by packages/core/tests/test_passphrase_length_declarations_agree_675.py.
DB_PASSPHRASE_FLOOR=15
STORED_ENV_FILE="$INSTALL_DIR/.env"
STORED_DB_PASSPHRASE=""
if [ -f "$STORED_ENV_FILE" ]; then
    STORED_DB_PASSPHRASE=$(sed -n 's/^VENYA_DB__PASSPHRASE=//p' "$STORED_ENV_FILE" | head -n1)
    # #860: the writer single-quotes values; strip that one layer here so the reuse
    # path reads the operator's bytes. Legacy unquoted lines pass through unchanged.
    case "$STORED_DB_PASSPHRASE" in
        "'"*"'") STORED_DB_PASSPHRASE="${STORED_DB_PASSPHRASE#\'}"; STORED_DB_PASSPHRASE="${STORED_DB_PASSPHRASE%\'}" ;;
    esac
fi
if [ -n "$STORED_DB_PASSPHRASE" ]; then
    # #570: the LEFT half of this test asks the SUPPLIED copy, because the ruling is that a
    # whitespace-only VENYA_DB_PASSPHRASE takes the SAME path as unset. As shipped it did
    # not: one space over a stored real passphrase tripped the rotation abort and told the
    # operator their re-run would orphan encrypted rows, when nothing was being rotated —
    # the stored value is taken verbatim three lines below. The RIGHT half stays a
    # byte-for-byte comparison on both sides: this is the supplied? decision, never a
    # normalization, and a stored value whose spaces are content is still the secret that
    # opens the database. A blank line already in .env stays handled as the header above
    # describes: preserved, not replaced.
    if [ -n "$DB_PASSPHRASE_SUPPLIED" ] && [ "$DB_PASSPHRASE" != "$STORED_DB_PASSPHRASE" ]; then
        error "VENYA_DB_PASSPHRASE does not match the stored value in $STORED_ENV_FILE."
        error "Rotating it would make existing encrypted DB secrets undecryptable."
        error "Aborting — no changes made."
        exit 1
    fi
    DB_PASSPHRASE="$STORED_DB_PASSPHRASE"
    info "Existing install: reusing stored server passphrase from $STORED_ENV_FILE."
elif [ -z "$DB_PASSPHRASE_SUPPLIED" ]; then
    if [ -t 0 ] && [ "${VENYA_SKIP_PROMPT:-}" != "yes" ]; then
            venya_read_secret_confirm "Enter server encryption passphrase (at least ${DB_PASSPHRASE_FLOOR} characters; longer passphrases are accepted too)" DB_PASSPHRASE
    else
        error "VENYA_DB_PASSPHRASE is required for unattended install (stdin is not a TTY)."
        exit 1
    fi
fi

# --- #573 DB-KEK passphrase floor, checked BEFORE any mutation (refs #615) -----------
# The core refuses to BOOT on a DB passphrase under this floor; until now the installer
# checked nothing, so a short value was written, the install mutated halfway, and the
# refusal arrived at the service start. Same number, same words, asked one step earlier.
# The mirror is the constant, not a copy of the logic: MIN_PASSPHRASE_CODE_POINTS,
# packages/core/src/core/engine/backend.py:78 — the guard cell in
# packages/core/tests/test_installer_db_passphrase_floor_gate_615.py byte-compares this
# refusal against core.engine.backend.short_passphrase_refusal("VENYA_DB_PASSPHRASE"),
# so a future edit to either side trips loudly (the generated-docs interlock pattern).
#
# MAX is deliberately NOT a door here: backend.py:76 states the 64-point ceiling and never
# enforces it, and server/ca.py:101 says the same on its plane — longer is accepted and
# used, so the installer must not invent a refusal the core does not have.
#
# Whose value is measured: the FINAL DB_PASSPHRASE — env, stored-reuse, or a TTY prompt —
# not the env-supplied copy alone. A typed short passphrase and a re-run that reuses a
# stored short one both walk into the same boot door, and #615's own acceptance cells name
# both. Blank/whitespace is NOT this gate's question and stays on the shipped #570
# not-supplied path unchanged, in the same order the core asks it (materiality first,
# length second): the stripped copy decides whether a value was supplied at all.
#
# Counted in Unicode CODE POINTS, never bytes: the value goes to python3 through the
# ENVIRONMENT only (never argv, which is world-readable in /proc/*/cmdline) and is never
# echoed — the only thing this prints on failure is a sentence with no material in it.
# (The floor itself is declared once, above the first prompt, so the prompt text and this
# gate read the same number.)
if [ -n "${DB_PASSPHRASE//[[:space:]]/}" ]; then
    _db_pp_points=$(DB_PASSPHRASE="$DB_PASSPHRASE" python3 -c 'import os;print(len(os.environ["DB_PASSPHRASE"]))') \
        || { error "cannot count the server passphrase's code points (python3 unavailable) — refusing to continue, nothing written."; exit 1; }
    if [ "$_db_pp_points" -lt "$DB_PASSPHRASE_FLOOR" ]; then
        error "$(cat <<'VENYA_DB_PASSPHRASE_FLOOR_REFUSAL'
REFUSED: VENYA_DB_PASSPHRASE is set to a passphrase shorter than Venya's minimum. Nothing was written.
Why it matters: this passphrase is the only thing between a copy of this host and every
secret this deployment stores, and short passphrases are what an attacker tries first.
To fix it:
  1. Replace the value of VENYA_DB_PASSPHRASE with a passphrase of at least 15 characters.
     Spaces count as characters, but a passphrase made only of spaces counts as no passphrase.
  2. There is no rule about which characters appear — length is the only requirement, and
     Passphrases longer than 64 characters are accepted too — 64 is the length Venya guarantees to support, not a maximum it enforces.
  3. Provide the passphrase through the environment, never as a command-line argument
     (command-line values are visible to other processes on the machine).
Your existing database and its stored secrets were not modified by this refusal.
Reference: docs/BACKUPS.md (the DB + passphrase pairing, and what a backup needs to
restore) and docs/cert-rotation-runbook.md (CA file locations and rotation).
VENYA_DB_PASSPHRASE_FLOOR_REFUSAL
)"
        exit 1
    fi
    unset _db_pp_points
fi

# Remove the inert server.toml from any prior install (#665: this sits AFTER the
# #573 passphrase floor, so the floor refusal's "Nothing was written." is true on
# every path, and a refusal at the reinstall gate or the floor leaves the file in
# place). The server reads /opt/venya/.env, never this file (core-server-toml-inert).
rm -f /etc/venya/server.toml

# --- Recovery-code pepper — same stored-reuse rule: rotating it on re-run
# would silently invalidate every issued recovery code. Fresh install:
# explicit env > strong random (never human-memorized, like the CA passphrases).
RECOVERY_PEPPER="${VENYA_RECOVERY_PEPPER:-}"
STORED_RECOVERY_PEPPER=""
if [ -f "$STORED_ENV_FILE" ]; then
    STORED_RECOVERY_PEPPER=$(sed -n 's/^VENYA_RECOVERY_CODE_PEPPER=//p' "$STORED_ENV_FILE" | head -n1)
    # #860: strip the writer's quote layer, as above; legacy lines pass through.
    case "$STORED_RECOVERY_PEPPER" in
        "'"*"'") STORED_RECOVERY_PEPPER="${STORED_RECOVERY_PEPPER#\'}"; STORED_RECOVERY_PEPPER="${STORED_RECOVERY_PEPPER%\'}" ;;
    esac
fi
if [ -n "$STORED_RECOVERY_PEPPER" ]; then
    if [ -n "$RECOVERY_PEPPER" ] && [ "$RECOVERY_PEPPER" != "$STORED_RECOVERY_PEPPER" ]; then
        error "VENYA_RECOVERY_PEPPER does not match the stored value in $STORED_ENV_FILE."
        error "Rotating it would invalidate all issued recovery codes."
        error "Aborting — no changes made."
        exit 1
    fi
    RECOVERY_PEPPER="$STORED_RECOVERY_PEPPER"
    info "Existing install: reusing stored recovery pepper from $STORED_ENV_FILE."
elif [ -z "$RECOVERY_PEPPER" ]; then
    RECOVERY_PEPPER=$(openssl rand -base64 32)
    info "Fresh install: generated a random recovery pepper."
fi

# --- PostgreSQL role password (VENYA_DB_PASSWORD) ---
# Fresh install: prompted (interactive) or required (unattended) — the
# exists-guarded CREATE USER below makes the explicit env the initial
# password, nothing to compare against. Re-run: an explicit env that
# DISAGREES with the password stored in .env's VENYA_DB_URL aborts loudly
# with state intact, BEFORE any mutation — the CREATE USER exists-guard
# would otherwise leave the PG role on the old password while .env gets the
# new one, diverging server DB auth into a boot loop (ticket
# installer-db-password-rerun-mismatch). Same no-silent-rotation semantics
# as the passphrase/pepper guards above; rotation is a deliberate manual act
# named in the abort message. Raw-string comparison matches the raw URL
# write below — passwords containing @ or : break the URL at write time
# regardless (pre-existing wart, recorded in the ticket, NOT fixed here).
# Re-run reuse (ticket installer-rerun-db-password-no-reuse, option (a)):
# the stored .env is authoritative for the DB password exactly like the
# other four secrets — an unattended re-run must not demand it. Option (b)
# (skip-on-existing-DB) was investigated and rejected: the template below
# rewrites VENYA_DB_URL/VENYA_DB__DATABASE_URL on EVERY run and the
# migrations + server boot read them. Fresh installs (no stored .env)
# still prompt / require the env. An explicitly-passed value must still
# MATCH the stored one (the unchanged elif below) — no silent rotation.
if [ -z "${VENYA_DB_PASSWORD:-}" ] && [ -f "$STORED_ENV_FILE" ]; then
    # #860: the optional leading/trailing quote keeps this reading BOTH the quoted
    # writer shape and the legacy unquoted line (verified against both).
    VENYA_DB_PASSWORD=$(sed -nE "s|^VENYA_DB_URL='?postgresql://venya:(.*)@localhost/venya'?$|\1|p" "$STORED_ENV_FILE" | head -n1)
    if [ -n "$VENYA_DB_PASSWORD" ]; then
        info "Existing install: reusing stored PostgreSQL password from $STORED_ENV_FILE (VENYA_DB_URL)."
    else
        warn "Could not parse a stored password from $STORED_ENV_FILE's VENYA_DB_URL — falling through to prompt/env."
    fi
fi
if [ -z "${VENYA_DB_PASSWORD:-}" ]; then
    if [ -t 0 ] && [ "${VENYA_SKIP_PROMPT:-}" != "yes" ]; then
            venya_read_secret_confirm "Enter PostgreSQL password for venya user (no minimum length is enforced on this password — a longer one is stronger)" VENYA_DB_PASSWORD
    else
        error "VENYA_DB_PASSWORD is required for unattended install (stdin is not a TTY)."
        exit 1
    fi
elif [ -f "$STORED_ENV_FILE" ]; then
    # #860: quote-optional, as at the reuse site above — both shapes read.
    STORED_DB_PASSWORD=$(sed -nE "s|^VENYA_DB_URL='?postgresql://venya:(.*)@localhost/venya'?$|\1|p" "$STORED_ENV_FILE" | head -n1)
    if [ -n "$STORED_DB_PASSWORD" ] && [ "$VENYA_DB_PASSWORD" != "$STORED_DB_PASSWORD" ]; then
        error "VENYA_DB_PASSWORD does not match the password stored in $STORED_ENV_FILE (VENYA_DB_URL)."
        error "The PostgreSQL role keeps its original password on re-run; proceeding would"
        error "diverge .env from the role and break server DB auth. Aborting — no changes made."
        error "To continue, either:"
        error "  1. Re-run with the stored password (see VENYA_DB_URL in $STORED_ENV_FILE), or"
        error "  2. Rotate deliberately: sudo -u postgres psql -c \"ALTER USER venya WITH PASSWORD '<new>'\""
        error "     then re-run the installer with VENYA_DB_PASSWORD='<new>'."
        exit 1
    fi
fi

# --- Fail-closed config-injection gate (ticket #326) ---
# These operator values interpolate into the runtime .env (pydantic
# BaseSettings): a newline-bearing value splits into EXTRA VENYA_* lines,
# quotes/backslashes break the CORS/JSON arrays and the admin-CA python -c
# child, and a raw '@' truncates the postgresql:// userinfo (sqlalchemy
# _parse_url: password group [^@]*). None of these characters are valid in
# these fields: reject LOUD, exit 1, BEFORE any sink write.
venya_guard_injection "CORE_HOSTNAME" "$CORE_HOSTNAME" '"' '\' ' '
venya_guard_injection "VENYA_DB_PASSWORD" "$VENYA_DB_PASSWORD" '@'
venya_guard_injection "VENYA_DB_PASSPHRASE" "$DB_PASSPHRASE"
venya_guard_injection "VENYA_RECOVERY_PEPPER" "$RECOVERY_PEPPER"
if [ -n "$ADMIN_IDENTITY" ]; then
    venya_guard_injection "VENYA_ADMIN_IDENTITY" "$ADMIN_IDENTITY" '"' '\'
fi

# Ignored-knob notice (ticket core-install-silently-ignores-egress-allow-knob
# #382): VENYA_EGRESS_ALLOW seeds the EXECUTOR installer's egress allowlist —
# it is consumed only by the venya_write_egress_allowlist call in
# install-venya-executor.sh. A core run that carries it (copy-pasted executor
# recipe) drops the value silently; warn once, change nothing (fail-open UX,
# no behavior delta — shape (a), lead rec).
if [ -n "${VENYA_EGRESS_ALLOW:-}" ]; then
    warn "VENYA_EGRESS_ALLOW applies to the executor installer only — ignoring on core."
fi

# --- CA key passphrase sources, and the key check BEFORE any mutation (finding 244) ----
# Three places on a core host can hold a CA key passphrase, and one precedence reads all
# of them: the operator's explicit env value, the live EnvironmentFile, and the file the
# core uninstaller keeps beside a CA it preserves. The third exists because an uninstaller
# run that ASKED to keep the CA (VENYA_PURGE_CA=no) deletes /etc/venya in the same act — a
# preserved key whose passphrase was deleted with it is not a preserved CA. Reinstalling over
# that state minted a fresh passphrase, printed it above its own "Admin CA already exists -
# preserved", and stopped at admin-cert signing with the venv built, the config half-
# written and no unit. The check below moves that refusal in front of the service account,
# the packages, the venv and the database, so a mismatched passphrase changes nothing.
#
# The default uninstall run no longer leaves a CA standing over a dropped database (iid 751):
# it takes /var/lib/venya — the anchor and the durable revocation record beside it — down with
# the database, so a fresh install there mints a matched pair and finds no passphrase to look
# for. This precedence still answers for a kept CA, and for the CA a re-run finds on a host
# that was never uninstalled at all.
CORE_ENV_FILE="/etc/venya/venya-core.env"
CA_PRESERVED_FILE="/var/lib/venya/ca/ca-key-passphrases.env"
ROOT_CA_KEY_PATH="/var/lib/venya/ca/ca.key"
ADMIN_CA_KEY_PATH="/var/lib/venya/ca/admin-ca/admin-ca.key"

venya_ca_passphrase_source() {
    # Answer the first file that carries line name $1, or nothing (rc 1). sed extraction,
    # never source: one line is read, nothing else in the file is executed, and base64 '='
    # padding survives a prefix-only substitution. A symlink is not a secret store (#755).
    local line_name="$1" file
    for file in "$CORE_ENV_FILE" "$CA_PRESERVED_FILE"; do
        if [ -L "$file" ]; then
            # stderr, deliberately: this function's stdout IS the answer, and a notice mixed
            # into it becomes a filename to the caller (measured in the first draft of this
            # cell: sed tried to read "[WARN] /var/lib/venya/... is a symlink ...").
            warn "$file is a symlink — not reading a CA passphrase through it (#755)." >&2
            continue
        fi
        [ -f "$file" ] || continue
        if grep -q "^${line_name}=" "$file" 2> /dev/null; then
            printf '%s\n' "$file"
            return 0
        fi
    done
    return 1
}

venya_ca_passphrase_for() {
    # $1 = a value the caller already holds (an explicit env), $2 = line name. Prints the
    # first passphrase the precedence answers, empty when none of the three sources has it.
    local explicit="$1" line_name="$2" source_file
    if [ -n "$explicit" ]; then
        printf '%s\n' "$explicit"
        return 0
    fi
    source_file="$(venya_ca_passphrase_source "$line_name" || true)"
    [ -n "$source_file" ] || return 1
    sed -n "s/^${line_name}=//p" "$source_file" | head -n1
}

venya_ca_remedy_lines() {
    # $1 = the knob a re-run takes. #845: name only the roads that exist. The kept-CA passphrase file
    # is written by the core UNINSTALLER and a completing install deletes it, so on a bed that only
    # ever installed — the common case, and the one report 478 measured — "restore it" pointed at a
    # path with nothing behind it, and the operator had no way to tell before trying it.
    if [ -f "$CA_PRESERVED_FILE" ]; then
        error "Nothing else has been changed. Three ways forward:"
        error "  1. re-run with $1 set to the passphrase you kept,"
        error "  2. restore $CA_PRESERVED_FILE — the core uninstaller writes it beside a CA it keeps, or"
        error "  3. re-run the core uninstaller with VENYA_PURGE_CA=yes, then install fresh."
    else
        error "Nothing else has been changed. Two ways forward:"
        error "  1. re-run with $1 set to the passphrase you kept, or"
        error "  2. re-run the core uninstaller with VENYA_PURGE_CA=yes, then install fresh."
    fi
}

venya_ca_key_precheck() {
    # $1 plane, $2 key path, $3 candidate passphrase, $4 knob name, $5 prompt door.
    # Refuses when the key already exists and the candidate cannot open it. openssl is the
    # tool this run signs the root CA with further down, and it reads the PKCS#8 encrypted
    # key the product writes; the passphrase crosses as env to that one command, never as
    # argv. An empty candidate on a run that CAN prompt is not a refusal: finding 244 hit
    # the unattended door, and a human who is asked answers with the passphrase they kept.
    local plane="$1" key_path="$2" candidate="$3" knob="$4" prompt_door="${5:-no}"
    [ -f "$key_path" ] || return 0
    if [ -z "$candidate" ]; then
        if [ "$prompt_door" = "yes" ]; then
            info "Existing ${plane} CA key at $key_path has no stored passphrase; this run prompts for one below."
            return 0
        fi
        error "A ${plane} CA key exists at $key_path but this run has no passphrase for it."
        venya_ca_remedy_lines "$knob"
        exit 1
    fi
    if ! VENYA_CA_PROBE_PASSPHRASE="$candidate" openssl pkey -in "$key_path" \
        -passin env:VENYA_CA_PROBE_PASSPHRASE -noout > /dev/null 2>&1; then
        error "The ${plane} CA passphrase this run resolved does not open $key_path."
        error "Nothing else has been changed. Retry with the correct passphrase ($knob), or remove the CA"
        error "with the core uninstaller's VENYA_PURGE_CA=yes and let a fresh install mint a matched pair."
        if [ -f "$CA_PRESERVED_FILE" ]; then
            error "A kept CA carries its own copy: restore it from $CA_PRESERVED_FILE and re-run."
        fi
        exit 1
    fi
    info "Existing ${plane} CA key opens with the passphrase this run resolved."
}

CA_KEY_PRECHECK="$(venya_ca_passphrase_for "${VENYA_CA_KEY_PASSPHRASE:-}" VENYA_CA_KEY_PASSPHRASE || true)"
# The prompt door, measured once: the same predicate the two passphrase blocks below use to
# decide between asking and minting, so this check cannot refuse what that door would answer.
CA_PROMPT_DOOR="no"
if [ -t 0 ] && [ "${VENYA_SKIP_PROMPT:-}" != "yes" ]; then
    CA_PROMPT_DOOR="yes"
fi
venya_ca_key_precheck "root" "$ROOT_CA_KEY_PATH" "$CA_KEY_PRECHECK" "VENYA_CA_KEY_PASSPHRASE" "$CA_PROMPT_DOOR"
if [ "$ADMIN_MTLS_ENABLED" = "true" ]; then
    ADMIN_CA_KEY_PRECHECK="$(venya_ca_passphrase_for "${VENYA_ADMIN_CA_PASSPHRASE:-}" VENYA_ADMIN_CA_KEY_PASSPHRASE || true)"
    venya_ca_key_precheck "admin" "$ADMIN_CA_KEY_PATH" "$ADMIN_CA_KEY_PRECHECK" "VENYA_ADMIN_CA_PASSPHRASE" "$CA_PROMPT_DOOR"
fi

# --- Create venya service account (no password, nologin, locked) ---
venya_create_user

# --- Install system packages ---
venya_install_system_pkgs curl sudo

# --- Install Nginx (core-specific) ---
info "Installing Nginx reverse proxy..."
if ! command -v nginx &>/dev/null; then
    venya_apt install -y -qq nginx
    info "Nginx installed: $(nginx -v 2>&1)"
else
    info "Nginx already installed: $(nginx -v 2>&1)"
fi

# --- Install uv for venya user ---
venya_install_uv_user

# --- Install Python 3.14 for venya user ---
venya_install_python314

# --- Download and extract tarball ---
venya_download_tarball core

# --- Upgrade support: version guard BEFORE any mutation (ticket
# installer-upgrade-version-guard-and-backup). The incoming version is peeked
# from the tarball without extracting, so a refused downgrade leaves ZERO
# changes. Alembic migrations never reverse automatically — old code on a
# newer schema is undefined behavior, hence refuse-by-default. sort -V is a
# pragmatic PEP 440 approximation for the 0.1.0aN/bN scheme; the escape knob
# is the calibration edge for odd builds.
INCOMING_VERSION=$(tar -xzOf "$TARBALL_FILE" --wildcards '*/packages/core/pyproject.toml' 2>/dev/null \
    | sed -n 's/^version = "\(.*\)"$/\1/p' | head -n1)
if [ -z "$INCOMING_VERSION" ]; then
    warn "Could not read the core version from the tarball — skipping the version guard (sha256 verification already passed)."
elif [ -z "$INSTALLED_VERSION" ]; then
    info "Fresh install of version $INCOMING_VERSION"
elif [ "$INSTALLED_VERSION" = "$INCOMING_VERSION" ]; then
    info "Version: $INSTALLED_VERSION (same-version re-run)"
elif [ "$(printf '%s\n%s\n' "$INSTALLED_VERSION" "$INCOMING_VERSION" | sort -V | head -n1)" = "$INCOMING_VERSION" ]; then
    if [ "${VENYA_ALLOW_DOWNGRADE:-}" = "yes" ]; then
        warn "DOWNGRADE $INSTALLED_VERSION -> $INCOMING_VERSION allowed by VENYA_ALLOW_DOWNGRADE=yes."
        warn "The database schema is NOT downgraded; old code on a new schema is unsupported."
    else
        error "Refusing to downgrade: installed $INSTALLED_VERSION, tarball $INCOMING_VERSION."
        error "Alembic migrations never run in reverse automatically — old code on a newer"
        error "schema is undefined behavior. If this is deliberate: VENYA_ALLOW_DOWNGRADE=yes."
        exit 1
    fi
else
    info "Upgrade: $INSTALLED_VERSION -> $INCOMING_VERSION"
fi

# --- Pre-upgrade restore point, as a function, so the schema compare below can take it BEFORE
# it refuses (ticket installer-version-guard-face-compare-750). The body is the one this script has
# run since installer-upgrade-version-guard-and-backup: taken once, failure aborts before any
# migration, retention keeps the 3 newest. It was an inline branch of the version comparison, which
# is exactly why a same-version face skipped it; the call sites are now two and the body is one.
venya_preupgrade_backup() {
    if [ "${PREUPGRADE_BACKUP_TAKEN:-}" = "yes" ]; then
        return 0
    fi
    BACKUP_DIR="/var/backups/venya"
    mkdir -p "$BACKUP_DIR"
    chmod 700 "$BACKUP_DIR"
    BACKUP_FILE="$BACKUP_DIR/pre-upgrade-${INSTALLED_VERSION}-to-${INCOMING_VERSION}-$(date -u +%Y%m%dT%H%M%SZ).sql.gz"
    info "Backing up database before migrations -> $BACKUP_FILE"
    if ! sudo -u postgres pg_dump -d venya 2>/dev/null | gzip > "$BACKUP_FILE"; then
        error "Pre-upgrade pg_dump FAILED — aborting BEFORE migrations (no backup, no upgrade)."
        rm -f "$BACKUP_FILE"
        exit 1
    fi
    chmod 600 "$BACKUP_FILE"
    # Retention: keep the 3 newest pre-upgrade backups.
    ls -1t "$BACKUP_DIR"/pre-upgrade-*.sql.gz 2>/dev/null | tail -n +4 | while read -r old_backup; do
        rm -f "$old_backup"
    done
    info "Backup complete: $(du -h "$BACKUP_FILE" | cut -f1)"
    PREUPGRADE_BACKUP_TAKEN=yes
}

# --- Schema-face compare BEFORE any mutation (ticket installer-version-guard-face-compare-750) ---
# The version arm above asks whether two STRINGS are equal and treats "equal" as safety. Two
# different source trees can carry the same release name, so a same-version face swap walks through
# that arm into forward-only migrations — and used to walk past the restore point as well, because
# the backup keyed on INSTALLED_VERSION != INCOMING_VERSION. What the installer can read instead of
# a name is the alembic POSITION: the head the incoming tarball ships, and the stamp the live
# database stores. Both are printed on every path that decides. Refused when the stored stamp is
# neither that head nor one of its ancestors, overridable only by VENYA_ALLOW_AHEAD_SCHEMA —
# deliberately NOT VENYA_ALLOW_DOWNGRADE, which already answers the version-string question. One
# knob per question, so nobody moves a schema with an escape hatch meant for a label.
#
# READ-ONLY: nothing here runs alembic, nothing writes alembic_version, and no migration is added or
# edited. The chain is walked from the tarball's own revision files, unextracted, so a refusal
# leaves the host exactly as it was found except for the restore point it took first.
# shortcut: walks single-parent chains only — a merge revision (down_revision as a tuple) reads as
# more than one head, which warns and takes a restore point rather than refusing; upgrade when the
# product ships its first branched migration set.
if [ -z "$INSTALLED_VERSION" ]; then
    info "Schema compare: no incumbent install — fresh install, nothing to compare and no refusal."
elif [ -z "$INCOMING_VERSION" ]; then
    warn "Schema compare: the incoming version was unreadable, so the tarball's migration set was not compared either. The version guard above stepped aside for that input and this compare does the same: the run continues with no schema read, and no restore point is taken on this path."
else
    MIG_INDEX=$(tar -xzOf "$TARBALL_FILE" --wildcards '*/packages/core/alembic/versions/*.py' 2>/dev/null \
        | grep -E '^(revision|down_revision)') || MIG_INDEX=""
    STORED_STAMP=$(sudo -u postgres psql -d venya -tA -c 'select version_num from alembic_version limit 1' 2>/dev/null | head -n1) || STORED_STAMP=""
    if [ -z "$MIG_INDEX" ]; then
        warn "Schema compare: no alembic revisions readable in the tarball, so the schema face cannot be named. Not a refusal — a restore point is taken before any migration runs."
        BACKUP_REQUIRED=yes
    else
        FACES=$(printf '%s\n' "$MIG_INDEX" | awk -v stored="$STORED_STAMP" '
            /^revision/ { if (match($0, /"[^"]*"/)) { n++; rev[n] = substr($0, RSTART + 1, RLENGTH - 2) } }
            /^down_revision/ { if (match($0, /"[^"]*"/) && n > 0) { d = substr($0, RSTART + 1, RLENGTH - 2); down[rev[n]] = d; isdown[d] = 1 } }
            END {
                heads = 0; head = ""
                for (i = 1; i <= n; i++) if (!(rev[i] in isdown)) { heads++; head = rev[i] }
                if (heads != 1 || n == 0) { printf "\tunreadable\n"; exit }
                if (stored == "") { printf "%s\tnostored\n", head; exit }
                cur = head; steps = 0
                while (cur != "" && steps <= n) {
                    if (cur == stored) { printf "%s\t%s\n", head, (cur == head ? "equal" : "ancestor"); exit }
                    cur = down[cur]; steps++
                }
                printf "%s\tahead\n", head
            }')
        INCOMING_HEAD=${FACES%%$'\t'*}
        SCHEMA_VERDICT=${FACES##*$'\t'}
        info "Schema faces — incoming head: ${INCOMING_HEAD:-<unreadable>}; stored stamp: ${STORED_STAMP:-<none>}; verdict: ${SCHEMA_VERDICT:-<none>}"
        case "$SCHEMA_VERDICT" in
            equal)
                info "Stored stamp IS the incoming head: this re-run moves no schema. That is the check the version string could not make."
                ;;
            ancestor)
                BACKUP_REQUIRED=yes
                warn "Schema moves this run: stored $STORED_STAMP -> incoming $INCOMING_HEAD. A restore point is taken before any migration runs, even on a same-version re-run (#750)."
                ;;
            ahead)
                if [ "${VENYA_ALLOW_AHEAD_SCHEMA:-}" = "yes" ]; then
                    BACKUP_REQUIRED=yes
                    warn "The live database is stamped AHEAD of the incoming tarball (stored $STORED_STAMP, incoming head $INCOMING_HEAD) and VENYA_ALLOW_AHEAD_SCHEMA=yes proceeds. The schema is NOT downgraded; old code over a newer schema is unsupported."
                else
                    warn "Refusing: the live database is stamped AHEAD of the incoming tarball (stored $STORED_STAMP, incoming head $INCOMING_HEAD), while the version strings read as a routine re-run."
                    warn "The incoming code has no path to that stamp. Taking the restore point FIRST, then stopping before any change to the install."
                    venya_preupgrade_backup
                    error "Nothing was extracted, no venv was rebuilt, no migration ran. If this face swap is deliberate: VENYA_ALLOW_AHEAD_SCHEMA=yes — a knob of its own, not VENYA_ALLOW_DOWNGRADE."
                    exit 1
                fi
                ;;
            *)
                BACKUP_REQUIRED=yes
                warn "Schema compare could not name both faces (stored: ${STORED_STAMP:-<none>}; incoming head: ${INCOMING_HEAD:-<unreadable>}). Not a refusal — a restore point is taken before any migration runs."
                ;;
        esac
    fi
fi

venya_extract_tarball

# --- Apply shared code fixes (patch source BEFORE building) ---
venya_apply_code_fixes

# --- Build Python venv ---
venya_create_venv "venya-core-requirements.txt"

# --- Verify deployed code ---
venya_verify_deployment core

# --- Co-located user CLI build face (#796): names both faces when they differ,
# never fails the install, silent when they agree or nothing is readable ---
venya_warn_cli_face_mismatch

# --- Create directories ---
venya_create_directories

# --- Admin mTLS bootstrap (core-specific) ---
ADMIN_CA_DIR="/var/lib/venya/ca/admin-ca"
ADMIN_CERT_DIR="/etc/venya/admin"

if [ "$ADMIN_MTLS_ENABLED" = "true" ]; then
    info "Configuring admin mTLS..."

    # Passphrase acquisition: prompt when interactive, strong random when
    # piped/unattended. Either way the gate below tests EMPTINESS (`-z`), not
    # materiality — an all-whitespace value is truthy to `-z` and would be accepted
    # here. #570 states this plainly because the word that used to sit in this comment,
    # "validated", reads like a coverage claim about the whole tree and is not one: the
    # admin CA plane is issue 554's row (server/ca.py, cli), and the DB plane is the
    # ladder above. Nobody needs to memorize a CA key passphrase, so unattended keeps
    # the strong random default; typing is for delivery hygiene, not for replacing
    # randomness.
    #
    # Re-run idempotency (ticket installer-rerun-admin-ca-passphrase-mismatch):
    # an existing install PRESERVES the encrypted admin CA key (has_ca guard
    # below), so a re-run must reuse the passphrase already stored — regenerating the
    # credential makes the preserved key undecryptable and aborts the run at
    # sign_admin_cert. Precedence: explicit VENYA_ADMIN_CA_PASSPHRASE env (operator
    # override; a WRONG value still fails loudly at the pre-mutation key check above,
    # never silently swallowed) > stored in $CORE_ENV_FILE > stored in the file a
    # preserved CA keeps beside it (finding 244) > prompt > random. The lookup is the
    # shared venya_ca_passphrase_source above; sed extraction, not source.
    if [ -z "$ADMIN_CA_PASSPHRASE" ]; then
        ADMIN_CA_PP_SOURCE="$(venya_ca_passphrase_source VENYA_ADMIN_CA_KEY_PASSPHRASE || true)"
        if [ -n "$ADMIN_CA_PP_SOURCE" ]; then
            ADMIN_CA_PASSPHRASE=$(sed -n 's/^VENYA_ADMIN_CA_KEY_PASSPHRASE=//p' "$ADMIN_CA_PP_SOURCE" | head -n1)
            if [ -n "$ADMIN_CA_PASSPHRASE" ]; then
                info "Existing install: reusing stored admin CA passphrase from $ADMIN_CA_PP_SOURCE."
            fi
        fi
    fi
    if [ -z "$ADMIN_CA_PASSPHRASE" ]; then
        if [ -t 0 ] && [ "${VENYA_SKIP_PROMPT:-}" != "yes" ]; then
                venya_read_secret_confirm "Admin CA key passphrase (at least ${DB_PASSPHRASE_FLOOR} characters; longer passphrases are accepted too)" ADMIN_CA_PASSPHRASE
        else
            ADMIN_CA_PASSPHRASE=$(openssl rand -base64 32)
            info "Unattended install: generated a random admin CA passphrase."
        fi
    fi

    # #326 F-1: gate the finalized admin passphrase (covers explicit env +
    # stored-reuse; prompt/random are line-based). Runs BEFORE the python
    # admin-CA child and before the EnvironmentFile write.
    venya_guard_injection "ADMIN_CA_PASSPHRASE" "$ADMIN_CA_PASSPHRASE"

    # Derive default identity
    if [ -z "$ADMIN_IDENTITY" ]; then
        ADMIN_IDENTITY="admin@${CORE_HOSTNAME}"
    fi
    # Derived identity gets the same gate (#326: composition runs AFTER the
    # entry guard when VENYA_ADMIN_IDENTITY was unset).
    venya_guard_injection "ADMIN_IDENTITY" "$ADMIN_IDENTITY" '"' '\'


    # Create directories (#358: pinned parents the sudo -u venya children
    # below must traverse — bare mkdir -p under the entry umask 077 left
    # /var/lib/venya and /etc/venya 0700 root:root; the leaf pins keep the
    # old chmod 700 + chown venya semantics). The later
    # "install -d -m 0755 /etc/venya" (#317 status-quo pin) re-pins that
    # parent's mode after this block; idempotent.
    install -d -m 0750 -g venya /var/lib/venya
    # ca-dir-group-readable-mid-run-on-aborted-reinstall: the CA leaf used to ride
    # the parent pin above at 0750, and the only re-narrower was the root-CA block's
    # embedded-python chmod (os.chmod of /var/lib/venya/ca to 0o700) much later in
    # the run — so a re-run that ABORTED between the two (set -e, any of the
    # passphrase guards) parked the CA directory group-readable against
    # docs/BACKUPS.md §2 item 4 until the next completing run. Pin it tight at
    # creation here. Ordering: this stays before the $ADMIN_CA_DIR pin and before
    # the root-CA block; the block's chmod still runs every invocation and is now
    # an idempotent 0700->0700 no-op rather than the sole heal. Owner is untouched
    # by design — the chown -R venya:venya in venya_create_directories
    # (venya-common.sh, called above this block) is the ownership authority, and
    # the root-CA child runs its chmod as that owner.
    install -d -m 0700 -g venya /var/lib/venya/ca
    # #751: the durable revocation record sits beside that anchor for the same reason the anchor is
    # there at all — it has to outlive the database, and the documented uninstall now takes the two
    # of them down together rather than leaving an anchor over a dropped store. Pinned at creation
    # (owner venya, 0700, the CA leaf's own custody style) so a core's FIRST revoke writes into a
    # directory that already has the right owner and mode instead of composing one under the service
    # account mid-request. The product re-narrows the mode on every append, and a core installed by
    # an OLDER installer simply creates it on that first revoke — this pin is hygiene, not a
    # precondition.
    install -d -m 0700 -o venya -g venya /var/lib/venya/revocation
    # #606: 0700, not 0770 — install -d re-applies this mode on EVERY run and the
    # re-run path skips AdminCAManager.initialize's chmod 0700 (CA preserved), so a
    # group bit here re-widened admin-ca past BACKUPS.md §2 item 4 on every re-run.
    # venya keeps access as the OWNER (-o venya); no consumer needs the group bit.
    install -d -m 0700 -o venya -g venya "$ADMIN_CA_DIR"
    install -d -m 0750 -g venya /etc/venya
    # #610: 0700, not 0770 — install -d re-applies this mode on EVERY run and nothing
    # re-narrows /etc/venya/admin afterwards, so a group bit left the machine-plane
    # admin key dir group-writable after every re-run (same mechanism as #606, which
    # tightened the sibling $ADMIN_CA_DIR pin above). Consumers read as OWNER: the
    # sudo -u venya mint child, the banner's `sudo -u venya ... VENYA_ADMIN_KEY=...`
    # CLI path, and `venya admin cert renew`; root contexts (ssh+sudo cat, the
    # nginx-copy cp below) bypass the mode, and nothing in any installer adds a
    # member to group venya (venya-common.sh useradd is the only writer) — so the
    # group bit is load-bearing for no one.
    install -d -m 0700 -o venya -g venya "$ADMIN_CERT_DIR"

    # Generate admin CA. The passphrase crosses the sudo boundary on STDIN —
    # never via export (sudo's env_reset strips it) and never on argv (visible
    # in /proc/*/cmdline). The child reads it into VENYA_ADMIN_CA_KEY_PASSPHRASE
    # and the manager is wired to that exact var name (matches app.py runtime +
    # the startup enforcement). Path passed as a positional so nothing
    # interpolates inside the single-quoted child script.
    sudo -u venya env PATH="$INSTALL_DIR/.venv/bin:$PATH" bash -c '
        IFS= read -r VENYA_ADMIN_CA_KEY_PASSPHRASE
        export VENYA_ADMIN_CA_KEY_PASSPHRASE
        exec python -c "
from pathlib import Path
from server.ca import AdminCAManager
from server.config import CASecurityConfig
cm = AdminCAManager(Path(\"$1\"), CASecurityConfig(key_passphrase_env=\"VENYA_ADMIN_CA_KEY_PASSPHRASE\"))
if not cm.has_ca:
    cm.initialize()
    print(\"Admin CA initialized\")
else:
    print(\"Admin CA already exists - preserved\")
"
    ' _ "$ADMIN_CA_DIR" <<<"$ADMIN_CA_PASSPHRASE"

    # Mint the MACHINE-PLANE admin credential (RF-6 §6.3, §10.7 item 1; ruling 1
    # "split"). This pair is the core's own credential for its admin surface: it is
    # long-lived, its identity is hostname-shaped, and the CA writes the two-plane
    # marker as `machine` at mint (server/ca.py PLANE_MACHINE). It is NOT a person's
    # credential and it is never copied off the core — a human gets a short-lived
    # certificate through the security-key ceremony on a workstation instead
    # (`venya login <user-id>`, then `venya admin cert renew`).
    #
    # The unpack below is byte-compatible with sign_admin_cert's
    # (cert, key_pem, cert_pem) return on purpose: the caller-interlock cell
    # (packages/server/tests/test_bootstrap_mint_interlock_rf7.py) asserts this is
    # the ONE allowed call site of the key-returning mint. Retiring the human
    # handoff does NOT retire this mint.
    #
    # sign_admin_cert loads the CA key — now encrypted — so this block needs the
    # passphrase on stdin too (identical carry). $1=ca_dir $2=cert_dir $3=identity,
    # all positional.
    sudo -u venya env PATH="$INSTALL_DIR/.venv/bin:$PATH" bash -c '
        IFS= read -r VENYA_ADMIN_CA_KEY_PASSPHRASE
        export VENYA_ADMIN_CA_KEY_PASSPHRASE
        exec python -c "
import sys
from pathlib import Path
from server.ca import AdminCAManager
from server.config import CASecurityConfig
cm = AdminCAManager(Path(\"$1\"), CASecurityConfig(key_passphrase_env=\"VENYA_ADMIN_CA_KEY_PASSPHRASE\"))
cert, key_pem, cert_pem = cm.sign_admin_cert(sys.argv[1])
Path(\"$2/admin.crt\").unlink(missing_ok=True)
Path(\"$2/admin.key\").unlink(missing_ok=True)
Path(\"$2/admin.crt\").write_bytes(cert_pem)
Path(\"$2/admin.key\").write_bytes(key_pem)
Path(\"$2/admin.crt\").chmod(0o644)
Path(\"$2/admin.key\").chmod(0o600)
print(\"Admin cert generated for \" + sys.argv[1])
" "$3"
    ' _ "$ADMIN_CA_DIR" "$ADMIN_CERT_DIR" "$ADMIN_IDENTITY" <<<"$ADMIN_CA_PASSPHRASE"

    info "Admin CA ready; machine-plane admin credential minted for $ADMIN_IDENTITY (never copied off this core — see the banner at the end of the run)"

fi

# --- Install and setup PostgreSQL (core-specific) ---
# VENYA_DB_PASSWORD acquired in the secrets zone above (pre-mutation, with
# the re-run mismatch guard).
info "Installing PostgreSQL..."
venya_apt install -y -qq postgresql

info "Setting up PostgreSQL..."
systemctl start postgresql
systemctl enable postgresql

# Create the venya DB role if missing. Password is fed to psql on stdin (here-doc)
# so it never appears on any process's /proc/*/cmdline (M-59, same pattern as M-56).
# #379 auth probe (unconditional on file state; URL-parameterized): a partial wipe
# (DROP DATABASE without DROP ROLE) leaves the cluster-wide role alive on its old
# password while a fresh install carries a new one; the stored-.env mismatch guard
# above cannot see that (the .env is gone). Prove authentication BEFORE any
# mutation; rotation stays a deliberate manual act. dbname=postgres deliberately —
# the target DB may not exist yet. PGPASSWORD travels as env, never argv.
VENYA_DB_HOST=localhost           # HA re-sources this one knob
VENYA_DB_PORT=5432
if sudo -u postgres psql -tAc "SELECT 1 FROM pg_roles WHERE rolname='venya'" 2>/dev/null | grep -q 1; then
    if ! PGPASSWORD="$VENYA_DB_PASSWORD" psql "host=$VENYA_DB_HOST port=$VENYA_DB_PORT user=venya dbname=postgres" \
            -tAc 'SELECT 1' > /dev/null 2>&1; then
        error "The PostgreSQL role 'venya' exists but does not authenticate with the password this install will use."
        error "A partial wipe can leave the cluster role on its previous password; proceeding would"
        error "diverge .env from the role and break server DB auth. Aborting — no changes made."
        error "To continue, either:"
        error "  1. Re-run with the role's actual password, or"
        error "  2. Rotate deliberately: sudo -u postgres psql -c \"ALTER USER venya WITH PASSWORD '<new>'\""
        error "     then re-run the installer with VENYA_DB_PASSWORD='<new>'."
        exit 1
    fi
    info "Existing PostgreSQL role 'venya' authenticated with the supplied password — proceeding."
else
    VENYA_DB_PASSWORD_SQL=${VENYA_DB_PASSWORD//\'/\'\'}
    sudo -u postgres psql > /dev/null 2>&1 <<PSL_EOT
SET standard_conforming_strings = on;
CREATE USER venya WITH PASSWORD '$VENYA_DB_PASSWORD_SQL';
PSL_EOT
fi

sudo -u postgres psql -tAc "SELECT 1 FROM pg_database WHERE datname='venya'" 2>/dev/null | grep -q 1 || \
    sudo -u postgres psql -c "CREATE DATABASE venya OWNER venya;" > /dev/null 2>&1

# Runtime DB role (issue #66 G9 — DB-enforced append-only audit trail): the
# server connects as venya_audit via peer auth over the local socket — NO
# password, so /opt/venya/.env holds no runtime DB credential. Migrations
# still run as the owner role 'venya' over TCP (migration step below).
# Migration 031_audit_append_only_grants fails loud if this role is missing.
sudo -u postgres psql -tAc "SELECT 1 FROM pg_roles WHERE rolname='venya_audit'" 2>/dev/null | grep -q 1 || \
    sudo -u postgres psql -c "CREATE ROLE venya_audit LOGIN;" > /dev/null 2>&1

# --- Active PostgreSQL cluster resolution (issue #496) ---
# Selection used to be `ls -d /etc/postgresql/*/main | head -n1`, which takes
# the LOWEST installed version by sort order — not the cluster the server
# actually runs. On a host carrying more than one PostgreSQL major the
# venya_map peer map landed in an inactive cluster and venya-core died at
# startup on peer auth while the installer reported the step successful.
#
# Ruled shape (s77-ruling-496-recon R1-R4): resolve the ONLINE cluster from
# `pg_lsclusters` (Debian/Ubuntu packaging), fall back to the running server's
# own `SHOW config_file` when that tool is absent, and ABORT with the
# candidate list whenever resolution is not exactly one cluster — an installer
# writing a peer map must never guess its target. Diagnostics go to stderr via
# error()/warn(); the function's stdout carries the single chosen path only.
venya_resolve_pg_cluster() {
    local _root="/etc/postgresql"
    local _line="" _ver="" _cluster="" _port="" _status="" _rest=""
    local _d="" _chosen="" _cands=""
    local _online=0

    if command -v pg_lsclusters > /dev/null 2>&1; then
        # Primary (R1): the packaging tool knows each cluster's state.
        # Columns: Ver Cluster Port Status Owner Data-directory Log-file.
        local _lsc_out=""
        if ! _lsc_out=$(pg_lsclusters --no-header); then
            error "pg_lsclusters --no-header failed — cannot resolve the active PostgreSQL cluster." >&2
            return 1
        fi
        while IFS= read -r _line; do
            [ -n "$_line" ] || continue
            read -r _ver _cluster _port _status _rest <<< "$_line"
            _cands="${_cands}  ${_root}/${_ver}/${_cluster} [status: ${_status:-unknown}]"$'\n'
            if [ "$_status" = "online" ]; then
                _online=$((_online + 1))
                _chosen="${_root}/${_ver}/${_cluster}"
            fi
        done <<< "$_lsc_out"

        if [ "$_online" -gt 1 ]; then
            # R2: ambiguity is fatal, never guessed.
            error "More than one PostgreSQL cluster reports status 'online' — refusing to guess which one to configure:" >&2
            printf '%s' "$_cands" >&2
            error "Exactly one online cluster is supported; stop the others (pg_ctlcluster <ver> <cluster> stop) and re-run." >&2
            return 1
        fi
        if [ "$_online" -eq 1 ] && [ ! -d "$_chosen" ]; then
            error "pg_lsclusters reports an online cluster at '$_chosen' but that config dir is missing:" >&2
            printf '%s' "$_cands" >&2
            return 1
        fi
    else
        # R1 fallback: packaging without pg_lsclusters (non-Debian) — ask the
        # running server where its own config lives, then take that file's
        # directory. Parameter expansion, no external command, no ls parsing.
        local _cfg=""
        if ! _cfg=$(sudo -u postgres psql -tAc 'SHOW config_file'); then
            error "pg_lsclusters is absent and 'SHOW config_file' did not answer — cannot resolve the active PostgreSQL cluster." >&2
            return 1
        fi
        _cfg="${_cfg%[[:space:]]}"
        if [ -z "$_cfg" ]; then
            error "'SHOW config_file' returned no path — the server did not answer the probe." >&2
        else
            _chosen="${_cfg%/*}"
        fi
        for _d in "$_root"/*/main; do
            [ -d "$_d" ] || continue
            _cands="${_cands}  ${_d}"$'\n'
        done
    fi

    if [ -z "$_chosen" ]; then
        error "No ACTIVE PostgreSQL cluster resolved." >&2
        if [ -n "$_cands" ]; then
            error "Cluster config dirs on disk:" >&2
            printf '%s' "$_cands" >&2
        else
            error "No cluster config dirs exist under $_root." >&2
        fi
        return 1
    fi
    if [ ! -d "$_chosen" ]; then
        error "Resolved cluster config dir is missing: $_chosen" >&2
        return 1
    fi
    printf '%s\n' "$_chosen"
}

# R3: a stale venya_map marker left in a cluster the server does NOT run is a
# live foot-gun for the next resolution pass, so strip the stray markers from
# the inactive clusters after selecting. Best-effort and warn-only — cleanup
# never aborts an install (same shape as the core uninstaller's loop).
venya_strip_inactive_pg_markers() {
    local _active="$1"
    local _d
    for _d in /etc/postgresql/*/main; do
        if [ ! -d "$_d" ]; then
            continue
        fi
        if [ "$_d" = "$_active" ]; then
            continue
        fi
        if [ -f "$_d/pg_ident.conf" ]; then
            sudo -u postgres sed -i "/^venya_map venya venya_audit$/d" "$_d/pg_ident.conf" \
                || warn "pg_ident.conf marker cleanup failed in $_d — check manually."
        fi
        if [ -f "$_d/pg_hba.conf" ]; then
            sudo -u postgres sed -i "/venya_audit.*peer map=venya_map/d" "$_d/pg_hba.conf" \
                || warn "pg_hba.conf marker cleanup failed in $_d — check manually."
        fi
    done
    return 0
}

PG_MAIN_DIR=$(venya_resolve_pg_cluster) || PG_MAIN_DIR=""
if [ -z "$PG_MAIN_DIR" ]; then
    error "PostgreSQL main config dir not found — cannot install the venya_audit peer map."
    exit 1
fi
# R3 (issue #496): keep the NON-active clusters marker-free after the target
# is chosen; warn-only, the install proceeds either way.
venya_strip_inactive_pg_markers "$PG_MAIN_DIR"
# pg_ident peer map: OS user 'venya' -> DB role 'venya_audit' (marker-guarded idempotent).
# The directory passes as a POSITIONAL and the payload stays single-quoted (#677,
# the same form as this file's migration payload): a cluster name carrying a quote
# is data, never script text — nothing in it is expanded or split in the
# superuser payload.
if ! grep -q "^venya_map venya venya_audit" "$PG_MAIN_DIR/pg_ident.conf" 2>/dev/null; then
    sudo -u postgres bash -c 'echo "venya_map venya venya_audit" >> "$1/pg_ident.conf"' _ "$PG_MAIN_DIR"
fi
# pg_hba line MUST precede the default "local all all peer" (first match wins).
if ! grep -q "venya_audit.*peer map=venya_map" "$PG_MAIN_DIR/pg_hba.conf" 2>/dev/null; then
    if grep -q "^local[[:space:]]\+all[[:space:]]\+all[[:space:]]\+peer" "$PG_MAIN_DIR/pg_hba.conf"; then
        sudo -u postgres sed -i "/^local[[:space:]]\+all[[:space:]]\+all[[:space:]]\+peer/i local   venya           venya_audit                         peer map=venya_map" "$PG_MAIN_DIR/pg_hba.conf"
    else
        error "Default 'local all all peer' line not found in pg_hba.conf — insert 'local venya venya_audit peer map=venya_map' before the first matching local line manually."
    fi
fi
sudo -u postgres psql -c "SELECT pg_reload_conf();" > /dev/null 2>&1

# --- Server binds to localhost only — nginx terminates TLS ---
BIND_ADDRESS="127.0.0.1"
info "Server will bind to: $BIND_ADDRESS (Nginx handles TLS)"

# /etc/venya holds runtime files (venya-core.env, tls/). The server reads config
# from /opt/venya/.env only — server.toml was never read at runtime and is no longer
# written (core-server-toml-inert).
# #317 umask 077 guard: /etc/venya is root-owned and the venya daemon must
# traverse it (its inner dirs/files are individually protected) — pin the
# mode the old inherited 0755 provided, explicitly.
install -d -m 0755 /etc/venya

# --- Root/executor CA key passphrase (VENYA_CA_KEY_PASSPHRASE) ---
# The root CA signs executor certs, so its key must be encrypted at rest
# (SEC-001 invariant; sibling of the admin-CA fix 3667c6e). Same acquisition +
# re-run-idempotency precedence as the admin CA: explicit env (operator
# override; a WRONG value fails loudly downstream at decrypt) > stored in the
# EnvironmentFile (re-run reuse -- the encrypted ca.key is PRESERVED by the
# CA-gen guard below, so regenerating the passphrase would make it undecryptable)
# > TTY prompt > strong random. Generated BEFORE the EnvironmentFile write so it
# can be delivered there and used by the CA-gen + openssl signing below. The two
# stored sources are the live EnvironmentFile and, over a CA a previous uninstall
# preserved, the passphrase file kept beside it (finding 244) — one precedence, the
# shared venya_ca_passphrase_source above.
CA_KEY_PASSPHRASE="${VENYA_CA_KEY_PASSPHRASE:-}"
if [ -z "$CA_KEY_PASSPHRASE" ]; then
    CA_KEY_PP_SOURCE="$(venya_ca_passphrase_source VENYA_CA_KEY_PASSPHRASE || true)"
    if [ -n "$CA_KEY_PP_SOURCE" ]; then
        CA_KEY_PASSPHRASE=$(sed -n 's/^VENYA_CA_KEY_PASSPHRASE=//p' "$CA_KEY_PP_SOURCE" | head -n1)
        if [ -n "$CA_KEY_PASSPHRASE" ]; then
            info "Existing install: reusing stored root CA passphrase from $CA_KEY_PP_SOURCE."
        fi
    fi
fi
if [ -z "$CA_KEY_PASSPHRASE" ]; then
    if [ -t 0 ] && [ "${VENYA_SKIP_PROMPT:-}" != "yes" ]; then
            venya_read_secret_confirm "Root CA key passphrase (at least ${DB_PASSPHRASE_FLOOR} characters; longer passphrases are accepted too)" CA_KEY_PASSPHRASE
    else
        CA_KEY_PASSPHRASE=$(openssl rand -base64 32)
        info "Unattended install: generated a random root CA passphrase."
    fi
fi

# #326 F-1: gate the finalized root-CA passphrase (explicit env + stored
# reuse branches; prompt/random are line-based). Runs before the
# EnvironmentFile write and before every openssl/python consumer.
venya_guard_injection "CA_KEY_PASSPHRASE" "$CA_KEY_PASSPHRASE"

# --- Keys this release refuses, and the copy the operator keeps (iid 843 / leg 2099) ----------
# `iid 842` took the SIEM sender pair out of the config model, and the section keeps its
# `extra="forbid"` face (`class SiemStreamConfig` / `model_config = ConfigDict(extra="forbid")` in
# `core/siem_stream.py`). So a carried line naming either spelling is not tuning the run may keep:
# it is a boot refusal, and the run that preserved it printed a verified install over a core that
# never came up. These names are split OUT of both carriers below and left in
# `$ENV_KEYS_DROPPED_FILE`, a copy of what the run removed and nothing more.
# `server.siem_stream_runtime.REMOVED_SENDER_ENV_NAMES` is the same list in product code; the census
# cell in `packages/server/tests/test_installer_probe_and_alive_843.py` binds the two.
ENV_KEYS_REFUSED="VENYA_SIEM__CLIENT_CERT_PATH VENYA_SIEM__CLIENT_KEY_PATH"
ENV_KEYS_DROPPED_FILE="/etc/venya/venya-core-refused-keys.env"
ENV_KEYS_DROPPED=""
ENV_KEYS_DROPPED_SOURCES=""

# --- Write .env (core-specific) ---
# Operator-added config keys survive regeneration (ticket
# installer-rerun-env-custom-keys-clobbered): the template below owns
# MANAGED_ENV_KEYS only; every other line starting at column 0 with VENYA_
# in an existing .env (e.g. VENYA_SESSION__* tuning) is captured here and
# re-appended after the template blocks. The five SECRETS keep their own
# stored-reuse blocks above — this is for non-secret operator config.
MANAGED_ENV_KEYS="VENYA_HOST VENYA_DB_URL VENYA_DB__DATABASE_URL VENYA_DB__PASSPHRASE VENYA_FIDO2__RP_ID VENYA_FIDO2__RP_NAME VENYA_CORS__ORIGINS VENYA_RECOVERY_CODE_PEPPER VENYA_ADMIN_MTLS__ENABLED VENYA_ADMIN_MTLS__CA_CERT VENYA_ADMIN_MTLS__KNOWN_ADMIN_IDS VENYA_MTLS_CERT VENYA_MTLS_KEY VENYA_INNER_MTLS__ENABLED VENYA_INNER_MTLS__CERT_FILE VENYA_INNER_MTLS__KEY_FILE VENYA_INNER_MTLS__CLIENT_CA_FILE"
PRESERVED_ENV_LINES=""
if [ -f "$STORED_ENV_FILE" ]; then
    # Read the refused names out first, so the count below never reports a key this release
    # cannot start with, and the operator's line survives in the copy rather than in the unit.
    ENV_KEYS_DROPPED="$(awk -F= -v refused="$ENV_KEYS_REFUSED" '
        BEGIN { n = split(refused, f, " "); for (i = 1; i <= n; i++) drop[f[i]] = 1 }
        /^VENYA_/ && ($1 in drop)
    ' "$STORED_ENV_FILE")"
    [ -n "$ENV_KEYS_DROPPED" ] && ENV_KEYS_DROPPED_SOURCES="$STORED_ENV_FILE"
    PRESERVED_ENV_LINES=$(awk -F= -v managed="$MANAGED_ENV_KEYS" -v refused="$ENV_KEYS_REFUSED" '
        BEGIN { n = split(managed, m, " "); for (i = 1; i <= n; i++) skip[m[i]] = 1
                r = split(refused, f, " "); for (i = 1; i <= r; i++) skip[f[i]] = 1 }
        /^VENYA_/ && !($1 in skip)
    ' "$STORED_ENV_FILE")
fi
# #381: delete-then-create — a truncating > over an incumbent .env keeps its
# stale mode; the chmod 600 below remains the final-state pin.
#
# #860: every value is single-quoted, and this comment states the rule ONCE for both
# readers of this file: a POSIX shell sources it (set -a; . .env) and gets each value
# verbatim — single quotes expand nothing, so spaces, $, backticks and inner double
# quotes all arrive; pydantic's dotenv reader strips the surrounding single quotes and
# reads the SAME value, JSON arrays intact. A value added to this block takes single
# quotes. A value containing a single-quote character cannot be spelled for both
# readers in this file format — reject or re-shape it at the prompt; never write it
# unquoted (the pre-#860 RP_NAME line is the defect).
rm -f "$INSTALL_DIR/.env"
{
    printf "VENYA_HOST='127.0.0.1'\n"
    printf "VENYA_DB_URL='postgresql://venya:%s@localhost/venya'\n" "$VENYA_DB_PASSWORD"  # pragma: allowlist secret
    printf "VENYA_DB__DATABASE_URL='postgresql://venya_audit@/venya?host=/var/run/postgresql'\n"
    printf "VENYA_DB__PASSPHRASE='%s'\n" "$DB_PASSPHRASE"
    printf "VENYA_FIDO2__RP_ID='%s'\n" "$CORE_HOSTNAME"
    printf "VENYA_FIDO2__RP_NAME='Venya Core'\n"
    printf "VENYA_CORS__ORIGINS='[\"https://%s\"]'\n" "$CORE_HOSTNAME"
    printf "VENYA_RECOVERY_CODE_PEPPER='%s'\n" "$RECOVERY_PEPPER"
} > "$INSTALL_DIR/.env"

if [ "$ADMIN_MTLS_ENABLED" = "true" ]; then
    # NOTE: the admin passphrase is NOT written to .env. pydantic reads .env into
    # the settings object, not into os.environ — and ca.py/app.py read os.environ.
    # Passphrases reach the daemon via the 0640 EnvironmentFile below.
    # VENYA_ADMIN_MTLS__KNOWN_ADMIN_IDS is the MACHINE-PLANE allowlist only
    # (RF-6 §3.2, §10.7 item 4; ruling 2 "two-plane identity model"). A
    # machine-plane leaf must name one of these identities byte-for-byte; a
    # human-plane leaf is PERSON-shaped and the list does not apply to it — what
    # authorizes a human on every use is require_admin's role lookup
    # (middleware/auth.py). Seeding it from $ADMIN_IDENTITY stays: dropping it
    # fails the machine plane closed (auth.py refuses 403 on an empty list).
    {
        printf "VENYA_ADMIN_MTLS__ENABLED='true'\n"
        printf "VENYA_ADMIN_MTLS__CA_CERT='%s/admin-ca.crt'\n" "$ADMIN_CA_DIR"
        printf "VENYA_ADMIN_MTLS__KNOWN_ADMIN_IDS='[\"%s\"]'\n" "$ADMIN_IDENTITY"
    } >> "$INSTALL_DIR/.env"
fi

if [ -n "$PRESERVED_ENV_LINES" ]; then
    {
        echo "# --- operator-added keys preserved across re-run (installer) ---"
        printf '%s\n' "$PRESERVED_ENV_LINES"
    } >> "$INSTALL_DIR/.env"
    info "Preserved $(printf '%s\n' "$PRESERVED_ENV_LINES" | wc -l) operator-added .env key(s) across regeneration."
fi

# Runtime passphrase delivery: a 0640 root:venya EnvironmentFile that systemd
# (PID1, as root) reads into the service's os.environ — the only thing ca.py
# reads. Replaces the old inline Environment= injection into the 0644 unit (which
# leaked the secret to every local user). Values are unquoted base64: systemd
# strips quotes but unquoted avoids any version-dependent ambiguity, and base64
# has no systemd-special chars. The ROOT CA passphrase is ALWAYS delivered (the
# root CA is generated unconditionally and signs executor certs at runtime); the
# ADMIN CA passphrase is appended only when admin mTLS is enabled. Written before
# the CA-gen/openssl-signing below so a re-run can reuse it (idempotency above).
# #326 F-1: printf writers — values pass as ARGUMENTS (Layer 2), the
# newline/CR split that made this a systemd Environment= injection sink
# is rejected at finalization above (Layer 1; fail-closed cannot brick:
# a newline-bearing passphrase could never round-trip this file anyway).
# #381: fresh inode (chmod 0640 below stays the final-state pin)
# --- Carry the operator's own keys across this rewrite (ticket 824) ---------------
# This file is the venya-core unit's EnvironmentFile, so a key set here is a key the
# operator means: an in-place re-run wrote its own two passphrases and took everything
# else with it, in silence. The beta4 face lost VENYA_SIEM_EXPORT_ENABLED=true this way,
# and the export endpoint then told the operator to set the key the installer had just
# deleted. Same rule install-venya-executor.sh already ships for its own carrier (#738):
# read the incumbent lines BEFORE the delete, re-append them after the write. Unlike
# /opt/venya/.env, a systemd EnvironmentFile is not a pydantic namespace, so the carried
# set is every line this script does not own — comment or assignment — kept byte-for-byte, not
# filtered to a prefix: a dropped line is the defect. Blank lines are not re-emitted.
# A carrier this run cannot read is a refusal, never a rewrite: those two lines are the
# only things that open the CA private keys, so losing the file is not an acceptable
# outcome of an upgrade. Preserving the readable case is the plan (option 2); stopping on
# an unreadable or unparseable carrier is the fallback (option 4), never a silent drop.
CORE_ENV_KEYS_MANAGED="VENYA_CA_KEY_PASSPHRASE"
# The admin plane owns three keys in this file — its passphrase and the two credential pointers — and
# it owns them ONLY on the face that writes them. #845: the passphrase used to sit in the
# unconditional list while its printf stayed inside the gate, so an admin-mTLS-OFF run skipped it as
# managed and wrote nothing in its place, deleting the one value the next default run needs to open
# the admin CA key it preserved. systemd honours the LAST assignment in an EnvironmentFile (measured
# here: systemd 259, two spellings of one key, the later value is what the service received), so on
# the face that DOES write them an un-owned key would either stack this run's own line behind the
# incumbent's on every re-run or let the stale carried line win; on the face that writes nothing they
# are the operator's lines and the carrier block above keeps them byte-for-byte, which is the road
# #684 chose for the pair (#684, estate bug A of leg 1911; #845).
if [ "$ADMIN_MTLS_ENABLED" = "true" ]; then
    CORE_ENV_KEYS_MANAGED="$CORE_ENV_KEYS_MANAGED VENYA_ADMIN_CA_KEY_PASSPHRASE VENYA_ADMIN_CERT VENYA_ADMIN_KEY"
fi
CORE_ENV_CARRY_HEADER="# --- operator-added keys preserved across re-run (installer) ---"
CORE_ENV_PRESERVED=""
CORE_ENV_INERT=""
CORE_ENV_PRESERVED_COUNT=0
if [ -L /etc/venya/venya-core.env ]; then
    error "REFUSED: /etc/venya/venya-core.env is a symlink — not reading or replacing a CA passphrase carrier through it (#755)."
    error "Keys this run writes: $CORE_ENV_KEYS_MANAGED. This carrier was left exactly as found: the link and its target are both unmodified."
    error "To fix it: put a regular file at that path, or point the unit's EnvironmentFile= at the real one, then re-run."
    exit 1
fi
if [ -e /etc/venya/venya-core.env ] && { [ ! -f /etc/venya/venya-core.env ] || [ ! -r /etc/venya/venya-core.env ]; }; then
    error "REFUSED: /etc/venya/venya-core.env exists but this run cannot read it as a regular file, so its keys cannot be carried forward."
    error "Keys this run writes: $CORE_ENV_KEYS_MANAGED. This carrier was left exactly as found — no line of it was rewritten."
    error "To fix it: check its type and mode (sudo ls -l /etc/venya/venya-core.env), make it a readable regular file, then re-run."
    exit 1
fi
if [ -f /etc/venya/venya-core.env ]; then
    # The carrier's own grammar decides what is safe to carry: systemd reads NAME=value and
    # ignores blanks and #/; comments. A line that is neither is one nobody can name a key
    # for — a truncated write, pasted shell, a stray byte from a botched restore — and
    # re-emitting it under a new inode can change what the unit loads. That case stops the
    # run with the line number named; it is never carried and never dropped in silence.
    CORE_ENV_BAD_LINE="$(awk '
        /^[[:space:]]*$/ || /^[[:space:]]*[#;]/ { next }
        { line = $0; sub(/^[[:space:]]+/, "", line); sub(/^export[[:space:]]+/, "", line)
          if (index(line, "=") < 2) { print NR; exit } }
    ' /etc/venya/venya-core.env)"
    if [ -n "$CORE_ENV_BAD_LINE" ]; then
        error "REFUSED: line $CORE_ENV_BAD_LINE of /etc/venya/venya-core.env is neither a NAME=value assignment nor a comment — this run will not rewrite a CA passphrase carrier it cannot read line by line."
        error "Keys this run writes: $CORE_ENV_KEYS_MANAGED. This carrier was left exactly as found — no line of it was rewritten."
        error "To fix it: name the line (sudo sed -n '${CORE_ENV_BAD_LINE}p' /etc/venya/venya-core.env), repair it, then re-run."
        exit 1
    fi
    # Carried: every assignment and comment this script does not own, so an operator's own
    # note about a key survives with it, and an `export `-prefixed line is kept byte-for-byte
    # rather than dropped, because dropping it is the defect this block exists to close. It is
    # named separately below: systemd does not read that spelling (measured on the guest — a
    # carrier holding `export PYTHONHASHSEED=1` delivered no value at all), so counting it in
    # the Preserved line would be a promise the unit does not keep.
    # The refused names get their own pass so the carried set below stays the byte-for-byte copy
    # it has always been, and a dropped line is named in the open instead of going quietly.
    CORE_ENV_DROPPED="$(awk -v refused="${ENV_KEYS_REFUSED:-}" '
        BEGIN { n = split(refused, f, " "); for (i = 1; i <= n; i++) drop[f[i]] = 1 }
        {
            line = $0
            sub(/^[[:space:]]+/, "", line)
            sub(/^export[[:space:]]+/, "", line)
            eq = index(line, "=")
            if (eq > 1) {
                key = substr(line, 1, eq - 1)
                sub(/[[:space:]]+$/, "", key)
                if (key in drop) print
            }
        }
    ' /etc/venya/venya-core.env)"
    if [ -n "${CORE_ENV_DROPPED:-}" ]; then
        ENV_KEYS_DROPPED="${ENV_KEYS_DROPPED:+$ENV_KEYS_DROPPED
}$CORE_ENV_DROPPED"
        ENV_KEYS_DROPPED_SOURCES="${ENV_KEYS_DROPPED_SOURCES:+$ENV_KEYS_DROPPED_SOURCES }/etc/venya/venya-core.env"
    fi
    CORE_ENV_PRESERVED="$(awk -v managed="$CORE_ENV_KEYS_MANAGED" -v refused="${ENV_KEYS_REFUSED:-}" -v header="$CORE_ENV_CARRY_HEADER" '
        BEGIN { n = split(managed, m, " "); for (i = 1; i <= n; i++) skip[m[i]] = 1
                r = split(refused, f, " "); for (i = 1; i <= r; i++) drop[f[i]] = 1 }
        /^[[:space:]]*$/ { next }
        $0 == header { next }
        {
            line = $0
            sub(/^[[:space:]]+/, "", line)
            sub(/^export[[:space:]]+/, "", line)
            eq = index(line, "=")
            if (eq > 1) {
                key = substr(line, 1, eq - 1)
                sub(/[[:space:]]+$/, "", key)
                if (key in drop) next
                if (key in skip) next
            }
            print
        }
    ' /etc/venya/venya-core.env)"
    # #859: a refused name is dropped below, so this warning must not announce it as carried —
    # one name, one statement. The exclusion mirrors the carry pass's own idiom above.
    CORE_ENV_INERT="$(awk -v refused="${ENV_KEYS_REFUSED:-}" '
        BEGIN { n = split(refused, f, " "); for (i = 1; i <= n; i++) drop[f[i]] = 1 }
        /^[[:space:]]*export[[:space:]]+[A-Za-z_]/ {
            line = $0
            sub(/^[[:space:]]+/, "", line)
            sub(/^export[[:space:]]+/, "", line)
            eq = index(line, "=")
            if (eq > 1) {
                key = substr(line, 1, eq - 1)
                sub(/[[:space:]]+$/, "", key)
                if (key in drop) next
            }
            printf " %s", $0
        }' /etc/venya/venya-core.env | sed -e 's/^ //' -e 's/[[:space:]]*$//')"
    if [ -n "$CORE_ENV_INERT" ]; then
        warn "Carried as found, but systemd does not read an export-prefixed EnvironmentFile line, so this sets nothing in the service: ${CORE_ENV_INERT} — spell it NAME=value (docs/UPGRADE.md)."
    fi
fi
rm -f /etc/venya/venya-core.env
printf 'VENYA_CA_KEY_PASSPHRASE=%s\n' "$CA_KEY_PASSPHRASE" > /etc/venya/venya-core.env
if [ "$ADMIN_MTLS_ENABLED" = "true" ]; then
    printf 'VENYA_ADMIN_CA_KEY_PASSPHRASE=%s\n' "$ADMIN_CA_PASSPHRASE" >> /etc/venya/venya-core.env
    # #684 estate bug A: this same gate mints the machine-plane credential two blocks above
    # (sign_admin_cert writes $ADMIN_CERT_DIR/admin.crt at 0644 under a 0700 venya:venya dir), the
    # banner at the end of the run names that path for the CLI, and the daemon was never told it —
    # so every boot printed "VENYA_ADMIN_CERT is not set" over a file that was sitting right there.
    # The server cannot name the path (the #565 site-1 seam forbids a delivered-leaf destination in
    # packages/server/src), so the installer that chose the destination states it, where the daemon
    # reads.
    printf 'VENYA_ADMIN_CERT=%s/admin.crt\n' "$ADMIN_CERT_DIR" >> /etc/venya/venya-core.env
    # #841: the key beside it, same gate. `api_client.py` refuses either name alone, and this file is
    # also the one docs/BACKUPS.md tells an operator to source, so a lone pointer made that documented
    # shell unable to build a client. A path, not a secret; the 0640 below is what fences it.
    printf 'VENYA_ADMIN_KEY=%s/admin.key\n' "$ADMIN_CERT_DIR" >> /etc/venya/venya-core.env
fi
# Re-appended after the two managed writes and before the mode pin, so a carried line is
# covered by chmod 0640 exactly like the lines above it. The header line is excluded from
# the carried set above, so it cannot stack up across re-runs.
if [ -n "$CORE_ENV_PRESERVED" ]; then
    {
        printf '%s\n' "$CORE_ENV_CARRY_HEADER"
        printf '%s\n' "$CORE_ENV_PRESERVED"
    } >> /etc/venya/venya-core.env
    CORE_ENV_PRESERVED_COUNT=$(printf '%s\n' "$CORE_ENV_PRESERVED" | grep -cE '^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*=' || true)
    if [ "$CORE_ENV_PRESERVED_COUNT" -gt 0 ]; then
        info "Preserved $CORE_ENV_PRESERVED_COUNT operator-added EnvironmentFile key(s) across regeneration: $(printf '%s\n' "$CORE_ENV_PRESERVED" | sed -nE 's/^[[:space:]]*([A-Za-z_][A-Za-z0-9_]*)=.*/\1/p' | tr '\n' ' ')"
    fi
fi
chown root:venya /etc/venya/venya-core.env
chmod 0640 /etc/venya/venya-core.env

# Both carriers have been read by here, so this is the whole set of names the run removed rather
# than carried. It is stated once, in the open, and the lines themselves are kept: they name paths
# the operator placed, which is the only thing that lets them see what changed. Nothing else reads
# this file — it is a record, not a second carrier (finding 244 deleted the second plaintext copy
# for that reason, and this one holds no passphrase).
if [ -n "${ENV_KEYS_DROPPED:-}" ]; then
    # #859: one statement per distinct name — a name refused in BOTH carriers was printed twice;
    # the sources string already names every carrier the run read.
    ENV_KEYS_DROPPED_NAMES="$(printf '%s\n' "$ENV_KEYS_DROPPED" | sed -E 's/^[[:space:]]*(export[[:space:]]+)?([A-Za-z_][A-Za-z0-9_]*)=.*/\2/' | awk 'NF && !seen[$0]++' | tr '\n' ' ')"
    rm -f "$ENV_KEYS_DROPPED_FILE"
    printf '%s\n' "$ENV_KEYS_DROPPED" > "$ENV_KEYS_DROPPED_FILE"
    chown root:venya "$ENV_KEYS_DROPPED_FILE"
    chmod 0600 "$ENV_KEYS_DROPPED_FILE"
    warn "Removed ${ENV_KEYS_DROPPED_NAMES}from the carried keys (source: ${ENV_KEYS_DROPPED_SOURCES}) because iid 842 took them out of the config model and the section refuses an unknown name there, so carrying them would stop the service from starting. They set nothing now — an armed SIEM stream mints its own sender credential. Your lines are kept in $ENV_KEYS_DROPPED_FILE (0600 root:venya)."
fi

# Finding 244, the other half: the copy kept beside a preserved CA exists only to survive
# the uninstall that deleted /etc/venya. Now that both passphrases are in $CORE_ENV_FILE — this run
# either wrote them or carried them across as found — a second plaintext copy would be a second file
# to audit and a second file to go stale if an operator ever rotates one. The core uninstaller writes
# it again whenever it keeps a CA, so removing it here loses nothing.
if [ -L "$CA_PRESERVED_FILE" ]; then
    warn "$CA_PRESERVED_FILE is a symlink — not touching it (#755)."
elif [ -f "$CA_PRESERVED_FILE" ]; then
    rm -f "$CA_PRESERVED_FILE"
    info "Removed $CA_PRESERVED_FILE — the passphrases now live in $CORE_ENV_FILE (0640 root:venya)."
fi

# .env holds the DB password + passphrase — always root/venya-only, even without mTLS.
chmod 600 "$INSTALL_DIR/.env"
chown venya:venya "$INSTALL_DIR/.env"

info ".env written to $INSTALL_DIR/.env"

# --- Generate Venya CA (Python) and sign server cert (openssl CLI) ---
info "Generating Venya CA and signing server TLS certificate..."
mkdir -p /etc/venya/tls
chown venya:venya /etc/venya/tls

# Generate CA with Python (CAManager works for generation)
sudo -u venya env PATH="$INSTALL_DIR/.venv/bin:$PATH" \
    python -c "
import os
import sys
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from datetime import UTC, datetime, timedelta
# #893: the CA key's curve comes from the policy module, not a literal — the install venv
# carries core (venya-core-requirements.txt exports it), so the mint reads the authority.
# #891: the named base-size floor rides the same read — the NEW root mint is refused below if
# the policy names a curve under the floor.
from core.utils.algorithm_policy import mint_curve, require_anchor_floor

ca_dir = Path('/var/lib/venya/ca')
ca_dir.mkdir(parents=True, exist_ok=True)
os.chmod(str(ca_dir), 0o700)

ca_key_path = ca_dir / 'ca.key'
ca_cert_path = ca_dir / 'ca.crt'

# #505: CA existence is BOTH files, not the key file alone. A re-install on a
# host whose CA directory lost ca.crt but kept ca.key used to print 'preserved'
# and then abort at the relay-cert guard with no way to self-heal. If the key
# survives, re-issue the certificate FROM THE INCUMBENT KEY — never regenerate
# the key, because that invalidates every certificate the fleet already holds.
key_exists = ca_key_path.exists()
cert_exists = ca_cert_path.exists()


def _anchor_fingerprint(path):
    # The out-of-band anchor (the export-pack anchor answer, drafter section 2.1): the SHA-256 of the CA
    # certificate's DER, printed at the moment the operator controls the channel. This is the SAME
    # computation CAManager.compute_fingerprint performs and the same value every Governance Export Pack
    # declares as anchor_cert_sha256, and a cell in
    # packages/server/tests/test_siem_export_pack_signing_1402.py holds the two equal, so an operator's
    # recorded number and an auditor's compared number are one rule rather than two that happen to agree.
    # Reading the certificate is the whole act: no mode is changed here, and the 0700 directory keeps
    # guarding ca.key exactly as it does today (drafter section 6, adopted verbatim by the lead).
    from cryptography.x509 import load_pem_x509_certificate
    return load_pem_x509_certificate(path.read_bytes()).fingerprint(hashes.SHA256()).hex()

if key_exists and cert_exists:
    print('CA already exists - preserved; anchor fingerprint (unchanged, no new generation): ' + _anchor_fingerprint(ca_cert_path))
else:
    passphrase = sys.stdin.readline().rstrip(chr(10)).encode()
    if not passphrase:
        raise SystemExit('VENYA_CA_KEY_PASSPHRASE empty - refusing to write a plaintext CA key')
    if key_exists:
        ca_key = serialization.load_pem_private_key(ca_key_path.read_bytes(), password=passphrase)
    else:
        # #891: the named floor gates the NEW root mint — a below-floor curve is refused here,
        # by name, before any key byte exists. The gate reads the policy's mint curve at call time.
        # An incumbent key is loaded above, never re-minted, and an existing P-256 anchor keeps
        # verifying (the floor gates new mints, not reads).
        require_anchor_floor()
        ca_key = ec.generate_private_key(mint_curve())
        ca_key_path.write_bytes(ca_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(passphrase)))
        ca_key_path.chmod(0o600)
    now = datetime.now(UTC)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'Venya'),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, 'Venya Certificate Authority'),
        x509.NameAttribute(NameOID.COMMON_NAME, 'Venya Root CA'),
    ])
    ski = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
    aki = x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski)
    builder = (x509.CertificateBuilder()
        .subject_name(subject).issuer_name(issuer)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=False, key_encipherment=False, content_commitment=False, data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(ski, critical=False)
        .add_extension(aki, critical=False))
    ca_cert = builder.sign(ca_key, hashes.SHA256())
    # #381 idiom: unlink before the write so a truncating write never inherits
    # an incumbent inode's mode (no-op when the file is absent)
    ca_cert_path.unlink(missing_ok=True)
    ca_cert_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    ca_cert_path.chmod(0o644)
    print(('CA certificate re-issued from existing key' if key_exists else 'CA generated (key encrypted)') + '; anchor fingerprint (record it: this is the value a Governance Export Pack is verified against): ' + _anchor_fingerprint(ca_cert_path))
" <<<"$CA_KEY_PASSPHRASE"

# #893: the TLS key curve comes from the policy module, not a literal — one read, three uses
# below. The policy names the curve in cryptography's vocabulary; OpenSSL calls the same curve
# prime256v1 for secp256r1 and shares the name for the other two, so the expanded commands
# below are the ones this installer has always run. A policy name this installer has no
# OpenSSL name for is a refusal, never a guess.
MINT_CURVE_NAME=$(sudo -u venya env PATH="$INSTALL_DIR/.venv/bin:$PATH" \
    python -c 'from core.utils.algorithm_policy import MINT_CURVE_NAME; print(MINT_CURVE_NAME)') \
    || { error "cannot read the mint curve from the policy module — refusing to guess a TLS key curve."; exit 1; }
case "$MINT_CURVE_NAME" in
    secp256r1) MINT_CURVE_OSSL=prime256v1 ;;
    secp384r1|secp521r1) MINT_CURVE_OSSL="$MINT_CURVE_NAME" ;;
    *) error "policy names curve '$MINT_CURVE_NAME', which this installer has no OpenSSL name for — refusing to guess."; exit 1 ;;
esac

# Sign server cert with openssl CLI (cryptography 50.0.1 Rust backend bug:
# builder.sign() rejects valid ECPrivateKey from _rust.openssl.ec module)
openssl ecparam -genkey -name "$MINT_CURVE_OSSL" -noout -out /etc/venya/tls/server.key
chown venya:venya /etc/venya/tls/server.key
chmod 600 /etc/venya/tls/server.key

SERVER_CSR=$(mktemp /tmp/venya-server-XXXXXX.csr)   # #317: static /tmp name = symlink-clobber hazard
register_install_temp "$SERVER_CSR"   # #475: backstop if a sign step aborts before the rm below
openssl req -new -key /etc/venya/tls/server.key -out "$SERVER_CSR" \
    -subj "/O=Venya/CN=$CORE_HOSTNAME"

VENYA_CA_KEY_PASSPHRASE="$CA_KEY_PASSPHRASE" openssl x509 -req -in "$SERVER_CSR" \
    -CA /var/lib/venya/ca/ca.crt -CAkey /var/lib/venya/ca/ca.key \
    -passin env:VENYA_CA_KEY_PASSPHRASE \
    -CAcreateserial -out /etc/venya/tls/server.crt -days 365 \
    -extfile <(echo "subjectAltName=DNS:$CORE_HOSTNAME")

chown venya:venya /etc/venya/tls/server.crt
chmod 644 /etc/venya/tls/server.crt
rm -f "$SERVER_CSR"

info "Server TLS certificate signed with Venya CA"

# --- Relay client cert: self-provisioned from the Venya CA ---
# The core presents this client cert when calling the executor relay listener.
# CN="${CORE_HOSTNAME}-relay" is the canonical relay identity; the executor
# installer derives the same value for relay_client_ids.
# The CA key is ENCRYPTED (BestAvailableEncryption, VENYA_CA_KEY_PASSPHRASE), so
# openssl signs with -passin env:VENYA_CA_KEY_PASSPHRASE — the value travels in
# the process environment (root-readable /proc/PID/environ), NEVER on argv
# (/proc/*/cmdline is world-readable). If the CA is missing, fail the install
# here — not at the physical e2e.
if [ ! -f /var/lib/venya/ca/ca.crt ] || [ ! -f /var/lib/venya/ca/ca.key ]; then
    error "Venya CA missing at /var/lib/venya/ca (ca.crt/ca.key) — cannot sign relay client cert"
    exit 1
fi

RELAY_DIR="/etc/venya/relay"
mkdir -p "$RELAY_DIR"
chown venya:venya "$RELAY_DIR"
chmod 700 "$RELAY_DIR"

openssl ecparam -genkey -name "$MINT_CURVE_OSSL" -noout -out "$RELAY_DIR/relay-client.key"
chown venya:venya "$RELAY_DIR/relay-client.key"
chmod 600 "$RELAY_DIR/relay-client.key"

RELAY_CSR=$(mktemp /tmp/venya-relay-XXXXXX.csr)   # #317: static /tmp name = symlink-clobber hazard
register_install_temp "$RELAY_CSR"   # #475: backstop if a sign/purpose check exits before the rm below
openssl req -new -key "$RELAY_DIR/relay-client.key" \
    -out "$RELAY_CSR" \
    -subj "/O=Venya/CN=${CORE_HOSTNAME}-relay"

# SKI + AKI are non-optional: Python 3.14 ssl rejects a chain without an
# Authority Key Identifier (33bc4b4); a lenient s_client smoke masks the
# absence. EKU is clientAuth-only: the core relay cert never serves a server
# role (the executor leaf is dual-purpose by design — do not "unify").
VENYA_CA_KEY_PASSPHRASE="$CA_KEY_PASSPHRASE" openssl x509 -req -in "$RELAY_CSR" \
    -CA /var/lib/venya/ca/ca.crt -CAkey /var/lib/venya/ca/ca.key \
    -passin env:VENYA_CA_KEY_PASSPHRASE \
    -CAcreateserial -out "$RELAY_DIR/relay-client.crt" -days 365 \
    -extfile <(printf 'extendedKeyUsage=clientAuth\nsubjectAltName=DNS:%s-relay\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n' "${CORE_HOSTNAME}")

chown venya:venya "$RELAY_DIR/relay-client.crt"
chmod 644 "$RELAY_DIR/relay-client.crt"
rm -f "$RELAY_CSR"

# Self-check: fail the install loudly on a half-wired relay cert.
if ! openssl verify -CAfile /var/lib/venya/ca/ca.crt "$RELAY_DIR/relay-client.crt" >/dev/null 2>&1; then
    error "Relay client cert failed verification against the Venya CA"
    exit 1
fi
ACTUAL_RELAY_CN=$(openssl x509 -in "$RELAY_DIR/relay-client.crt" -noout -subject -nameopt multiline | sed -n 's/^ *commonName *= *//p')
if [ "$ACTUAL_RELAY_CN" != "${CORE_HOSTNAME}-relay" ]; then
    error "Relay client cert CN mismatch: expected '${CORE_HOSTNAME}-relay', got '${ACTUAL_RELAY_CN}'"
    exit 1
fi

# Purpose self-check: assert the asymmetric-EKU contract (client Yes / server
# No) at install time. `openssl verify` does NOT check EKU, so without this an
# EKU/SAN defect would surface only at the deploy stop-check, not at install.
PURPOSE_OUT=$(openssl x509 -in "$RELAY_DIR/relay-client.crt" -noout -purpose 2>/dev/null)
if ! printf '%s\n' "$PURPOSE_OUT" | grep -qE '^[[:space:]]*SSL client[[:space:]]+: Yes'; then
    error "Relay client cert purpose self-check failed: expected 'SSL client : Yes'"
    exit 1
fi
if ! printf '%s\n' "$PURPOSE_OUT" | grep -qE '^[[:space:]]*SSL server[[:space:]]+: No'; then
    error "Relay client cert purpose self-check failed: expected 'SSL server : No'"
    exit 1
fi

info "Relay client certificate signed and verified: CN=${CORE_HOSTNAME}-relay (client Yes / server No)"

# --- Inner mTLS channel keypair (#314 end-to-end-mtls-header-trust-removal) ---
# One keypair, BOTH roles: nginx presents it as a CLIENT to uvicorn
# (proxy_ssl_certificate) and uvicorn's SERVER cert is the same file (nginx
# verifies it via proxy_ssl_trusted_certificate). CN/subjectAltName identify
# the loopback channel only; no app-layer identity is asserted from it (ruled
# Q6 — uvicorn discards the inner peer after TLS verification).
INNER_DIR="/etc/venya/tls"

openssl ecparam -genkey -name "$MINT_CURVE_OSSL" -noout -out "$INNER_DIR/inner.key"
chown venya:venya "$INNER_DIR/inner.key"
chmod 600 "$INNER_DIR/inner.key"

INNER_CSR=$(mktemp /tmp/venya-inner-XXXXXX.csr)   # #317: static /tmp name = symlink-clobber hazard
register_install_temp "$INNER_CSR"   # #475: backstop if a sign/purpose check exits before the rm below
openssl req -new -key "$INNER_DIR/inner.key" \
    -out "$INNER_CSR" \
    -subj "/O=Venya/CN=${CORE_HOSTNAME}-inner"

# SKI + AKI non-optional (F1: Python 3.14 ssl rejects AKI-less chains; lenient
# s_client masks it). extfile newline-separated (F2). EKU BOTH roles (the
# relay-cert single-purpose convention deliberately does NOT carry over —
# this leaf serves and authenticates on the same loopback channel).
VENYA_CA_KEY_PASSPHRASE="$CA_KEY_PASSPHRASE" openssl x509 -req -in "$INNER_CSR" \
    -CA /var/lib/venya/ca/ca.crt -CAkey /var/lib/venya/ca/ca.key \
    -passin env:VENYA_CA_KEY_PASSPHRASE \
    -CAcreateserial -out "$INNER_DIR/inner.crt" -days 365 \
    -extfile <(printf 'extendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=DNS:localhost,DNS:%s,IP:127.0.0.1\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n' "${CORE_HOSTNAME}")

chown venya:venya "$INNER_DIR/inner.crt"
chmod 644 "$INNER_DIR/inner.crt"
rm -f "$INNER_CSR"

# F1-F4 self-checks — strict mechanism, never a lenient smoke:
if ! openssl verify -CAfile /var/lib/venya/ca/ca.crt "$INNER_DIR/inner.crt" >/dev/null 2>&1; then
    error "Inner channel cert failed verification against the Venya CA"
    exit 1
fi
ACTUAL_INNER_CN=$(openssl x509 -in "$INNER_DIR/inner.crt" -noout -subject -nameopt multiline | sed -n 's/^ *commonName *= *//p')
if [ "$ACTUAL_INNER_CN" != "${CORE_HOSTNAME}-inner" ]; then
    error "Inner channel cert CN mismatch: expected '${CORE_HOSTNAME}-inner', got '${ACTUAL_INNER_CN}'"
    exit 1
fi
PURPOSE_OUT=$(openssl x509 -in "$INNER_DIR/inner.crt" -noout -purpose 2>/dev/null)
printf '%s\n' "$PURPOSE_OUT" | grep -qE '^[[:space:]]*SSL client[[:space:]]+: Yes' || { error "Inner cert purpose: expected 'SSL client : Yes'"; exit 1; }
printf '%s\n' "$PURPOSE_OUT" | grep -qE '^[[:space:]]*SSL server[[:space:]]+: Yes' || { error "Inner cert purpose: expected 'SSL server : Yes'"; exit 1; }

# F1 application at the RUNTIME verifier (uvicorn is Python ssl, not openssl):
# loopback handshake smoke with python3 -m ssl is unavailable; the functional
# proof is the post-restart health fetch (P4's final step). Install-time this
# cell is the openssl verify above; the PYTHON-side verification smoke happens
# FLEET-WINDOW as the first nginx→uvicorn fetch (see FLEET checklist).
info "Inner mTLS keypair signed and verified: CN=${CORE_HOSTNAME}-inner (client Yes / server Yes)"

# Functional wiring: the server reads .env at runtime. The appended values are
# non-secret paths only.
cat >> "$INSTALL_DIR/.env" << EOF
VENYA_MTLS_CERT=$RELAY_DIR/relay-client.crt
VENYA_MTLS_KEY=$RELAY_DIR/relay-client.key
VENYA_INNER_MTLS__ENABLED=true
VENYA_INNER_MTLS__CERT_FILE=/etc/venya/tls/inner.crt
VENYA_INNER_MTLS__KEY_FILE=/etc/venya/tls/inner.key
VENYA_INNER_MTLS__CLIENT_CA_FILE=/var/lib/venya/ca/ca.crt
EOF

# Install Venya CA into system trust store
# Clean stale symlinks/files from previous installs
rm -f /etc/ssl/certs/venya-*.pem
# --- #641 begin: stale CA-hash cleanup, guarded ---
# The old form spliced an unquoted, error-silenced $(openssl -subject_hash)
# straight into an rm glob: when the substitution returned nothing the operand
# degraded to /etc/ssl/certs/.* and deleted every dotfile in the trust
# directory (reproduced in #641). Resolve the hash, assert it is a bare hex
# name, and clean only that. A missing/failing openssl now warns and continues;
# it no longer silently wipes and no longer dies under set -e.
# THE RULE THIS SITE EXISTS TO TEACH (ruled 2026-10-16, #641): a silenced
# command plus a destructive argument is severity HIGH — never let a value whose
# producer was told not to complain reach an rm/chmod/mv operand unchecked; test
# the value and name the reason when it is absent.
CA_SUBJECT_HASH="$(openssl x509 -in /var/lib/venya/ca/ca.crt -noout -subject_hash 2>/dev/null || true)"
if [[ ! "$CA_SUBJECT_HASH" =~ ^[0-9a-f]{1,16}$ ]]; then
    warn "CA subject hash unavailable or malformed (openssl x509 -subject_hash gave '${CA_SUBJECT_HASH:-<empty>}') — skipping the stale-hash cleanup in /etc/ssl/certs and continuing the install."
else
    rm -f "/etc/ssl/certs/${CA_SUBJECT_HASH}."*
fi
# --- #641 end ---
rm -f /usr/local/share/ca-certificates/venya-*.crt /usr/local/share/ca-certificates/venya-*.der
cp /var/lib/venya/ca/ca.crt /usr/local/share/ca-certificates/venya-root-ca.crt
chmod 644 /usr/local/share/ca-certificates/venya-root-ca.crt
update-ca-certificates > /dev/null 2>&1
info "Venya CA installed to system trust store"

# Copy CA cert to servable path for executor bootstrap
# #317 umask 077 guard: nginx WORKERS (www-data) serve this dir — the file
# inside already gets explicit chmod 644; the DIR needs the traverse bit.
mkdir -p /var/www/.well-known
chmod 755 /var/www/.well-known
cp /var/lib/venya/ca/ca.crt /var/www/.well-known/venya-ca.crt
chmod 644 /var/www/.well-known/venya-ca.crt
info "CA cert served at /.well-known/venya-ca.crt"

# --- Write Nginx config (core-specific) ---
mkdir -p /etc/nginx/ssl

# Copy Admin CA to Nginx-readable location (www-data can't traverse /var/lib/venya/ca)
if [ "$ADMIN_MTLS_ENABLED" = "true" ]; then
    cp /var/lib/venya/ca/admin-ca/admin-ca.crt /etc/nginx/ssl/client-ca.crt
    chmod 644 /etc/nginx/ssl/client-ca.crt
    ADMIN_CA_PATH="/etc/nginx/ssl/client-ca.crt"
else
    rm -f /etc/nginx/ssl/client-ca.crt
    ADMIN_CA_PATH=""
fi

# Create CA bundle: Venya Root CA + Admin CA (when admin mTLS is on).
# Nginx needs both to verify admin client certs (Admin CA) and executor certs (Root CA).
# #314 F7 (ruled Q1(b)): fail loud, scoped per admin-mTLS state — the old
# "|| true" silently produced an empty/truncated bundle when an input was missing.
if [ "$ADMIN_MTLS_ENABLED" = "true" ]; then
    if ! cat /var/lib/venya/ca/ca.crt /etc/nginx/ssl/client-ca.crt > /etc/nginx/ssl/client-ca-bundle.crt; then
        error "Failed to build /etc/nginx/ssl/client-ca-bundle.crt — client-CA inputs missing/unreadable"
        exit 1
    fi
else
    if ! cat /var/lib/venya/ca/ca.crt > /etc/nginx/ssl/client-ca-bundle.crt; then
        error "Failed to build /etc/nginx/ssl/client-ca-bundle.crt — root CA missing/unreadable"
        exit 1
    fi
fi
chmod 644 /etc/nginx/ssl/client-ca-bundle.crt

# #381: fresh inode — cat > over an incumbent vhost preserved its old mode
# (K30: re-install re-filled an incumbent 0644 inode under umask 077)
rm -f /etc/nginx/sites-available/venya
cat > /etc/nginx/sites-available/venya << EOF
server {
    listen 443 ssl;
    server_name $CORE_HOSTNAME;
    server_tokens off;

    ssl_certificate /etc/venya/tls/server.crt;
    ssl_certificate_key /etc/venya/tls/server.key;
    # GitLab #323: floor the TLS handshake at 1.2 (nginx default allows 1.0/1.1).
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_client_certificate /etc/nginx/ssl/client-ca-bundle.crt;
    ssl_verify_client optional;

    # The relay execute hop (POST /api/v1/executors/{id}/execute) can legitimately run
    # up to the server's 300s executor-relay timeout — a cold sbx agent-template pull
    # alone is ~65s. nginx's default proxy_read_timeout (60s) 504s before the server
    # responds even though the executor succeeds, so the client sees a gateway timeout
    # for a command that actually ran (and may retry -> double execution). 330s = the
    # 300s relay ceiling + 30s margin, so the server's own clean 503 "Executor timed
    # out" surfaces rather than an nginx 504 at the boundary. Set at server level so it
    # covers every proxied location without duplicating the X-Client-Cert-PEM header below
    # (ticket relay-cold-start-nginx-proxy-timeout).
    proxy_read_timeout 330s;
    proxy_send_timeout 330s;

    location /.well-known/venya-ca.crt {
        alias /var/www/.well-known/venya-ca.crt;
        default_type application/x-x509-ca-cert;
    }

    location /api/v1/health {
        proxy_pass https://127.0.0.1:8080;
        proxy_ssl_certificate /etc/venya/tls/inner.crt;
        proxy_ssl_certificate_key /etc/venya/tls/inner.key;
        proxy_ssl_trusted_certificate /var/lib/venya/ca/ca.crt;
        proxy_ssl_verify on;
        proxy_ssl_verify_depth 2;
        proxy_ssl_name localhost;
    }

    location / {
        proxy_pass https://127.0.0.1:8080;
        # Inner mTLS channel (#314): nginx authenticates to uvicorn...
        proxy_ssl_certificate /etc/venya/tls/inner.crt;
        proxy_ssl_certificate_key /etc/venya/tls/inner.key;
        proxy_ssl_trusted_certificate /var/lib/venya/ca/ca.crt;
        proxy_ssl_verify on;
        proxy_ssl_verify_depth 2;
        proxy_ssl_name localhost;
        # ...and forwards the OUTER verified client cert as HEADER CONTENT: the
        # stock nginx 1.13.5+ ssl_client_escaped_cert variable emits the PEM
        # URL-encoded. The app percent-decodes it and re-verifies it against its
        # own CA — content, never a path, so there is no filesystem/traversal
        # surface and no header is trusted as identity (crypto decision is the gate).
        proxy_set_header X-Client-Cert-PEM \$ssl_client_escaped_cert;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
    }
}
EOF
# #381: explicit mode pin (K30 posture 0600 root:root; was umask-side-effect only)
chmod 600 /etc/nginx/sites-available/venya

# Enable site, disable default
ln -sf /etc/nginx/sites-available/venya /etc/nginx/sites-enabled/venya
rm -f /etc/nginx/sites-enabled/default

info "Nginx config written (TLS mode: $TLS_MODE, admin mTLS: $([ "$ADMIN_MTLS_ENABLED" = "true" ] && echo enabled || echo disabled))"

# --- Admin mTLS bootstrap instructions ---
if [ "$ADMIN_MTLS_ENABLED" = "true" ]; then
    echo ""
    echo "==============================================================="
    echo "  ADMIN mTLS IS ENABLED"
    echo "==============================================================="
    echo "  This core holds its own machine-plane admin credential at:"
    echo "    $ADMIN_CERT_DIR/admin.crt"
    echo "    $ADMIN_CERT_DIR/admin.key (0600 — it stays on this host)"
    echo ""
    echo "  Do not copy that pair to a workstation. It names this core, not a person."
    echo "  A person's admin certificate is short-lived and is minted on the workstation"
    echo "  itself, by a security-key ceremony:"
    echo ""
    echo "    venya setup <this-core>       # one-time: the server URL and the core CA"
    echo "    venya login <your-user-id>    # a user that exists on this core, key enrolled"
    echo "    venya admin cert status       # read-local: prints time left, sends nothing"
    echo "    venya admin cert renew        # one touch mints a fresh 60-minute certificate"
    echo ""
    echo "  Check status before a long job and renew if it would expire inside your"
    echo "  window; a job that outlives its certificate fails with the same command"
    echo "  named in the refusal. On Windows the ceremony opens only from an interactive"
    echo "  desktop session, not from a remote or scheduled shell."
    echo ""
    echo "  Admin CA passphrase stored in: /etc/venya/venya-core.env (0640 root:venya)."
    echo "  The venya-core service loads it via EnvironmentFile; it is NOT in .env"
    echo "  or the unit file. On an unattended install it was randomly generated."
    echo "  To recover the passphrase later, see the break-glass procedure in"
    echo "  docs/cert-rotation-runbook.md §5 (read-back: §7 step 0; §0 is the index)."
    echo ""
    echo "  Note on the renewed pair: its key is written encrypted at rest, and the CLI"
    echo "  opens it for admin mTLS with the passphrase from"
    echo "  VENYA_ADMIN_CA_KEY_PASSPHRASE (#565 Part B). That variable must be in the"
    echo "  environment of any admin command that presents a renewed pair; with it unset,"
    echo "  empty or whitespace-only the dial refuses before anything is sent. The"
    echo "  machine-plane pair above needs no passphrase and remains the headless"
    echo "  pattern on this core. With neither credential, admin endpoints answer 403."
    echo "==============================================================="
    echo ""
fi

# --- Executor enrollment token instructions ---
echo ""
echo "==============================================================="
echo "  EXECUTOR ENROLLMENT"
echo "==============================================================="
echo ""
echo "To register an executor, mint an enrollment token. On this HEADLESS core the"
echo "CLI must use the admin-mTLS form (a plain 'venya admin ...' falls back to an"
echo "interactive FIDO2 login and dies without a workstation key):"
echo ""
echo "  sudo -u venya env PATH=\"$INSTALL_DIR/.venv/bin:\$PATH\" \\"
echo "    VENYA_ADMIN_CERT=/etc/venya/admin/admin.crt \\"
echo "    VENYA_ADMIN_KEY=/etc/venya/admin/admin.key \\"
echo "    $INSTALL_DIR/.venv/bin/venya admin executor-enroll <executor-id>"
echo ""
echo "  One-time first-use setup for that command — point the venya user's CLI at"
echo "  this core and trust its CA:"
echo "    sudo -u venya $INSTALL_DIR/.venv/bin/venya config set-server https://$CORE_HOSTNAME"
echo "    sudo mkdir -p /home/venya/.config/venya"
echo "    sudo cp /var/lib/venya/ca/ca.crt /home/venya/.config/venya/ca.crt"
echo "    sudo chown venya:venya /home/venya/.config/venya/ca.crt"
echo ""
echo "Then pass the printed token to the executor operator."
echo "The token is consumed on first use and cannot be reused."
echo "The <executor-id> must RESOLVE from this core (it is the relay dial hostname"
echo "and the client-cert SAN) — registration and relay calls fail otherwise."
echo ""
echo "  Relay: the core relay-client cert was auto-provisioned at install"
echo "  (/etc/venya/relay/relay-client.crt, CN=${CORE_HOSTNAME}-relay)."
echo "  Point the executor installer at this hostname:"
echo "    VENYA_SERVER_URL=https://${CORE_HOSTNAME}"
echo ""
echo "==============================================================="
echo ""

# Start Nginx
# Ticket #454: the restart result used to be discarded and the success line
# printed anyway, so a core install could announce a reverse proxy that is
# not running. The restart rc and the unit state are now PROVED before the
# claim, and a failure shows the config test then exits non-zero.
# The is-active idiom is copied from venya-common.sh (venya_service_retry at
# :846 and venya_service_sync at :898); the `nginx -t` call shape already
# exists at uninstall-venya-core.sh:82.
info "Starting Nginx..."
systemctl enable nginx > /dev/null 2>&1
NGINX_RESTART_RC=0
systemctl restart nginx || NGINX_RESTART_RC=$?
if [ "$NGINX_RESTART_RC" -ne 0 ] || ! systemctl is-active --quiet nginx.service 2>/dev/null; then
    error "Nginx did not come up (restart rc=$NGINX_RESTART_RC, unit not active) — config test output:"
    nginx -t 2>&1 || error "nginx -t also failed — see the config-test output above"
    exit 1
fi
info "Nginx enabled and started"

# --- Pre-upgrade database backup (tickets installer-upgrade-version-guard-and-backup,
# installer-version-guard-face-compare-750) ---
# Migrations are forward-only; the honest rollback is restore-from-backup.
# Taken on a version-CHANGING re-run, as before, and NOW ALSO when the schema compare above
# named a movement the version strings could not see: a same-version face swap whose stored
# stamp is not the incoming head moves the schema exactly as an upgrade does. The sentence this
# block used to carry — "same-version re-runs have no schema delta" — is the premise #750 exists
# to retire: the delta lives in the alembic stamp, not in the label beside it.
# Failure aborts BEFORE any migration runs — no backup, no upgrade. The ahead-refusal path in the
# compare block calls the same function first, so a refused face swap still leaves a restore point.
if [ -n "$INSTALLED_VERSION" ] && [ -n "$INCOMING_VERSION" ] &&
    { [ "$INSTALLED_VERSION" != "$INCOMING_VERSION" ] || [ "${BACKUP_REQUIRED:-no}" = "yes" ]; }; then
    venya_preupgrade_backup
fi

# --- Run database migrations (core-specific) ---
# #587: the schema must not move under a process that is still running the
# previous build. A re-run swaps packages at the top of this script and Python
# keeps the imports it loaded at its own start time, so until the fresh-bytes
# sync further down this file the live core is the OLD build — and the
# installer's own downgrade guard calls old code over a newer schema undefined
# behavior. Stop first; venya_service_sync below starts it again on the new
# bytes. The stop is announced because it is a deliberate, seconds-long outage
# on a version-changing re-run (ruled: LAND — stop before migration).
# Guarded: on a first install there is no unit yet, and `stop` there is a
# non-zero command under set -e — so a fresh install never stops and never
# aborts here.
if systemctl is-active --quiet venya-core.service 2>/dev/null; then
    warn "NOTICE: stopping venya-core.service BEFORE database migrations (#587) — the schema does not move under old code."
    warn "NOTICE: this core will not answer requests until the fresh-bytes line below restarts it."
    systemctl stop venya-core.service
fi
info "Running database migrations..."
# DB URL via stdin (here-doc): keeps $VENYA_DB_PASSWORD off every process's /proc/*/cmdline.
sudo -u venya env PATH="$INSTALL_DIR/.venv/bin:$PATH" bash -c '
  set -a; read -r VENYA_DB_URL
  cd "$1" && python -c "from core.migrations import _run_migrations; _run_migrations()"
' _ "$INSTALL_DIR" <<VENYA_EOT
postgresql://venya:$VENYA_DB_PASSWORD@localhost/venya
VENYA_EOT
info "Database migrations complete"

# --- Install systemd service (core-specific) ---
info "Installing systemd service..."
SYSTEMD_DIR="/etc/systemd/system"
# #381: delete-then-create + explicit pin (K31 0600 root:root; sed > over an
# incumbent unit file kept its stale mode)
rm -f "$SYSTEMD_DIR/venya-core.service"
sed "s|VENYA_ENV_DIR=/opt/venya|VENYA_ENV_DIR=$INSTALL_DIR|" "$INSTALL_DIR/systemd/venya-core.service" > "$SYSTEMD_DIR/venya-core.service"
chmod 600 "$SYSTEMD_DIR/venya-core.service"

# NOTE: no passphrase is injected into the unit here. The unit template carries
# EnvironmentFile=-/etc/venya/venya-core.env (0640 root:venya, written above),
# so the secret never lands in this 0600 root:root unit (#381 comment fix). The leading '-' makes
# it optional: admin-mTLS-disabled installs (no env file) still start cleanly.

systemctl daemon-reload
systemctl enable venya-core.service

# Fresh-bytes sync (ticket installer-rerun-no-service-restart): a re-run swaps
# site-packages under the LIVE process and `systemctl start` is a no-op on a
# running unit — detection (start-time vs deploy stamp) + restart with a loud
# notice, so verification below probes the NEW bytes, never the stale process.
# --- Prove the emitted config loads, BEFORE this run restarts anything (iid 843) --------------
# The carriers above drop the names this release refused on purpose. This step catches the rest:
# a key the service will not accept that this run is about to start it with, found here rather
# than in a crash loop. The file is read by the probe and never sourced — a carrier line is
# operator text, and `$(…)` inside one must not be executed by a root shell.
CORE_PROBE_PY="$INSTALL_DIR/.venv/bin/python3.14"
if [ -x "$CORE_PROBE_PY" ]; then
    CORE_PROBE_RC=0
    CORE_PROBE_OUT="$(sudo -u venya env VENYA_ENV_DIR="$INSTALL_DIR" "$CORE_PROBE_PY" - "$CORE_ENV_FILE" <<'CORE_PROBE_PY'
import sys

path = sys.argv[1]
carried = {}
try:
    with open(path, encoding="utf-8") as handle:
        for raw in handle:
            line = raw.strip()
            if not line or line[0] in "#;" or line.startswith("export "):
                continue
            name, sep, value = line.partition("=")
            name = name.strip()
            if sep and name:
                carried[name] = value.strip().strip('"').strip("'")
except OSError:
    print("UNDECIDABLE carrier-unreadable")
    raise SystemExit(2)

os_environ = __import__("os").environ
for key, value in carried.items():
    os_environ[key] = value
try:
    from pydantic import ValidationError
    from server.config import ServerConfig
except Exception:
    print("UNDECIDABLE model-unimportable")
    raise SystemExit(2)
try:
    ServerConfig()
except ValidationError as exc:
    refused = [e for e in exc.errors() if e["type"] == "extra_forbidden"]
    if not refused:
        print("UNDECIDABLE other-validation-error")
        raise SystemExit(2)
    for err in refused:
        loc = "__".join(str(part) for part in err["loc"])
        print(f"REFUSED VENYA_{loc.upper()}")
    raise SystemExit(1)
except Exception:
    print("UNDECIDABLE load-failed")
    raise SystemExit(2)
raise SystemExit(0)
CORE_PROBE_PY
)" || CORE_PROBE_RC=$?
    if [ "$CORE_PROBE_RC" -eq 1 ]; then
        error "REFUSED BEFORE RESTART: the installed config model rejects a line this run would have started the service with."
        while read -r _probe_word _probe_name; do
            [ "${_probe_name:-}" = "" ] && continue
            # file and line number only, never the value: a refused name can hold a secret.
            _probe_where="$(grep -nE "^[[:space:]]*(export[[:space:]]+)?${_probe_name}=" "$CORE_ENV_FILE" "$INSTALL_DIR/.env" 2>/dev/null | cut -d: -f1,2 | tr '\n' ' ')"
            error "  ${_probe_name} — the installed model has no such setting${_probe_where:+, written at: ${_probe_where}}"
            error "    to fix: delete or rename that line. docs/deployment-config.md lists the names this release reads; for the SIEM sender pair, iid 842 removed it and an armed stream mints its own credential."
        done <<CORE_PROBE_LINES
$(printf '%s\n' "$CORE_PROBE_OUT" | grep '^REFUSED ' || true)
CORE_PROBE_LINES
        error "  This run performed no restart past this point. If an earlier step stopped the service (the #587 pre-migration stop), start it yourself after fixing the line: sudo systemctl start venya-core"
        exit 1
    elif [ "$CORE_PROBE_RC" -ne 0 ]; then
        warn "Config-model probe NOT RUN (${CORE_PROBE_OUT:-reason unreadable}) — the install continues, and the service's own log is the next place a refused key surfaces."
    else
        info "Config-model probe: the emitted environment loads in the installed server model"
    fi
else
    warn "Config-model probe NOT RUN: no Python at $CORE_PROBE_PY to ask."
fi

touch "$INSTALL_DIR/.deploy-stamp"
venya_service_sync venya-core "$INSTALL_DIR/.deploy-stamp"

# --- Service retry ---
venya_service_retry venya-core
# #587: the outcome is consumed by the success claim below — STALE refuses it,
# UNDECIDABLE withholds it, FRESH proceeds.
VENYA_FRESHNESS_RC=0
VENYA_FRESHNESS_SERVICE=venya-core
venya_service_freshness venya-core "$INSTALL_DIR/.deploy-stamp" || VENYA_FRESHNESS_RC=$?

# --- Verification ---
# iid 843: the core is the service this run just restarted and the door above is the one its own
# nginx vhost serves, so both are named here and the claim is gated on them. The executor caller
# names neither and keeps its present file-only behaviour.
VENYA_VERIFY_SERVICE=venya-core
VENYA_VERIFY_URL="https://$CORE_HOSTNAME/api/v1/health"
venya_verify_install \
    /etc/nginx/sites-available/venya \
    /etc/systemd/system/venya-core.service

# --- Summary ---
echo ""
echo "============================================"
echo "  Venya Core installed to $INSTALL_DIR"
echo "============================================"
echo ""
echo "Manage the core server:"
echo "  systemctl start|stop|restart|status venya-core"
echo ""
echo "Nginx reverse proxy:"
echo "  Config: /etc/nginx/sites-available/venya"
echo "  TLS mode: $TLS_MODE"
echo "  Access: https://$CORE_HOSTNAME"
echo ""
if [ "$CORE_ENV_PRESERVED_COUNT" -gt 0 ]; then
    echo "Core EnvironmentFile:"
    echo "  Kept $CORE_ENV_PRESERVED_COUNT operator-added key(s) in /etc/venya/venya-core.env"
    echo "  across this run; the key names are in the Preserved line above."
    echo ""
fi
echo "Next steps:"
echo "  1. Verify health (on this host — the core installer puts the Venya CA in its system trust store, so curl and a browser here verify it): curl -sS https://$CORE_HOSTNAME/api/v1/health"
echo "     The venya CLI never reads a system trust store: it reads SSL_CERT_FILE, then the CA"
echo "     'venya setup' writes beside its config. On a workstation run 'venya setup <core>' first"
echo "     (docs/installation.md) — that is the anchor the CLI accepts."
echo "  2. Enroll admin: open https://$CORE_HOSTNAME/enroll-admin in browser"
echo "  3. Mint an executor enrollment token (command above) with the admin"
echo "     credential."
echo "  4. Install the executor with VENYA_EXECUTOR_ENROLLMENT_TOKEN=<token>."
echo "     Registration happens inside that install; the token is single-use."
echo ""
