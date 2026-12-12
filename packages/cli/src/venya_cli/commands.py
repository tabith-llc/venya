# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Command implementations for the CLI."""

import base64
import getpass
import hashlib
import json
import os
import shlex
import sys
import tempfile
from datetime import UTC
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx2
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import BestAvailableEncryption

from .api_client import (
    DEFAULT_SERVER_URL,
    APIClient,
    APIClientAuthenticationError,
    APIClientError,
    _build_ssl_context,
    cli_version,
    default_config_file,
    execution_timeout,
    tls_verify_knob_refusal,
    version_tuple,
)
from .at_rest_key import (
    acquire_server_passphrase,
    atomic_write_key,
    ensure_secret_dir,
    resolve_ca_key_path,
    restore_at_rest_bytes,
    server_passphrase_env_for,
    unwrap_at_rest,
)
from .executor_key import (
    EXECUTOR_KEY_PASSPHRASE_ENV,
    acquire_write_passphrase,
    serialize_key_encrypted,
    ssl_password_callback,
)
from .name_resolution import dial_failure_text
from .secret_holder import SecretHolder
from .siem_reconcile import cmd_siem_reconcile

# --- Version-mismatch advisory (ticket cli-version-mismatch-upgrade-nudge) ---
# Ruled design (#324 D1-D4): nudge only, never a gate; one /health fetch per
# CLI process; offline -> silent skip; the unauthenticated health fence serves
# the core version and NEVER grows (executor versions ride the authenticated
# executor lists only). Wording names the OUT-OF-DATE side and never advises
# downgrading a server.

_SERVER_VERSION_UNCHECKED = object()
_server_version_cache: Any = _SERVER_VERSION_UNCHECKED


def get_server_version(client: APIClient) -> str | None:
    """Core's dist version from the fenced /health ``version`` field, fetched
    ONCE per process (module cache). None = unknown (offline, old server
    without the field, unparseable) — every caller stays silent on None."""
    global _server_version_cache
    if _server_version_cache is _SERVER_VERSION_UNCHECKED:
        try:
            body = client.get("/api/v1/health", timeout=5.0)
            raw = body.get("version") if isinstance(body, dict) else None
            _server_version_cache = raw if isinstance(raw, str) and version_tuple(raw) else None
        except Exception:
            # D1 offline rule: a failed advisory fetch must never add a second
            # error to the run — the real command surfaces its own honest error.
            _server_version_cache = None
    return _server_version_cache  # type: ignore[return-value]


def version_advisory(client: APIClient) -> None:
    """Compare the CLI dist version to the core version once per process and
    print a one-line advisory naming the out-of-date side. Equal (PEP 440
    normalized, so 0.1.0alpha16 == 0.1.0a16) or unknown -> silence."""
    server_ver = get_server_version(client)
    cli_ver = cli_version()
    if server_ver is None:
        return
    server_vt, cli_vt = version_tuple(server_ver), version_tuple(cli_ver)
    if server_vt is None or cli_vt is None or server_vt == cli_vt:
        return
    if cli_vt < server_vt:
        print(
            f"Note: CLI version {cli_ver} is older than the core server {server_ver} — "
            "update the CLI (re-run the CLI installer).",
            file=sys.stderr,
        )
    else:
        print(
            f"Note: CLI version {cli_ver} is newer than the core server {server_ver} — "
            "the core is the out-of-date side; update the core (re-run the core installer).",
            file=sys.stderr,
        )


def _run_argv_strict_utf8_error(command_args: Any) -> int | None:
    """Return the first argv index that is not strict-UTF-8 encodable, else None.

    Ticket argv-surrogate-executes-then-crashes-audit-write #334 (posture B):
    a lone surrogate (e.g. ``\\ud800``) rides JSON and fsencode round-trips as
    a Python str, EXECUTES, and then dies on the server's completion audit
    write — side effects kept, record lost. The CLI refuses locally BEFORE any
    network: the probe is the default-strict ``encode("utf-8")``. The offending
    element's value is never echoed (argv may carry user-sensitive text) — only
    its index. Byte-faithful handling is ticketed for post-beta (#335).
    """
    for i, elem in enumerate(command_args or []):
        try:
            elem.encode("utf-8")
        except UnicodeEncodeError:
            return i
    return None


# #590: admin subcommands whose BODIES issue no HTTP request — verified by
# reading each handler (export-ca-cert/export-ca-key/split-ca-key/restore-ca-key/
# init-admin-ca/generate-admin-cert: they read and write local files and prompt
# the operator; none touches `client`). `admin revoke-executor` is deliberately
# NOT here despite the family — its body delegates to executor_cert_revoke(),
# which posts (body-verified, not name-verified). `admin cert status` is exempt
# by construction — it dispatches before the APIClient exists (RF-8a). The
# exemption is a property of the COMMAND, not of credential posture: a recovery
# operator (and a never-initialised core) has no VENYA_ADMIN_CERT/KEY, and
# demanding a FIDO2 ceremony for a zero-request command made the
# disaster-recovery path unreachable on the machine that needs it.
_ADMIN_LOCAL_NO_REQUEST = frozenset(
    {
        "export-ca-cert",
        "export-sender-ca-cert",
        "export-ca-key",
        "split-ca-key",
        "restore-ca-key",
        "init-admin-ca",
        "generate-admin-cert",
    }
)


def run_command(args: Any) -> int:
    """Run a CLI command.

    Args:
        args: Parsed argparse namespace.

    Returns:
        Exit code (0 for success, 1 for error).
    """
    # Layer-1 strict-UTF-8 gate for the run path (#334, posture B): probe
    # every captured argv element BEFORE the client exists — no session, no
    # relay, no HTTP of any kind happens with a non-encodable element.
    if getattr(args, "command", None) == "run":
        bad_index = _run_argv_strict_utf8_error(getattr(args, "command_args", None))
        if bad_index is not None:
            print(
                f"Error: argument {bad_index} is not valid UTF-8 text — a lone surrogate "
                "cannot be executed faithfully or audited losslessly. "
                "Command refused locally; nothing was sent.",
                file=sys.stderr,
            )
            return 1

    # RF-8a read-local gate (dossier §4.5): `venya admin cert status` must make NO
    # request — not even the /health version advisory fetch — and must work with the
    # private key absent. So it dispatches BEFORE the APIClient is constructed, in
    # exactly the spirit of the #334 probe above: the zero-mutation guarantee is a
    # property of the code path, not of a mock in a test.
    if (
        getattr(args, "command", None) == "admin"
        and getattr(args, "admin_command", None) == "cert"
        and getattr(args, "admin_cert_command", None) == "status"
    ):
        return cmd_admin_cert_status(args)

    # iid 882: `venya siem reconcile` is read-local in the same sense RF-8a's status check is — it
    # opens two files the operator named and prints a diff, so it dispatches BEFORE the APIClient
    # exists. A reconciliation is meant for the hour the core is unreachable or the collector is
    # suspect; a client constructor that demands an admin pair or a session would stop it answering.
    # No request is made on this path, so no ceremony can hide inside the check.
    if getattr(args, "command", None) == "siem":
        if getattr(args, "siem_command", None) != "reconcile":
            print(
                "Error: venya siem needs a subcommand — `reconcile` (see `venya siem --help`).",
                file=sys.stderr,
            )
            return 1
        return cmd_siem_reconcile(args)

    # Server URL precedence (matches the --server-url help text and the
    # revoke-admin-cert handler): explicit flag > VENYA_SERVER_URL env >
    # config.json (APIClient fallback). Empty env falls through (ticket
    # cli-server-url-env-ignored: headless guidance drove the CLI by env only,
    # which silently hit the localhost:8000 default -> Errno 111).
    # #387: the exec-family alias is dest=core_url (--core-url / --server-url)
    # — it never reached this chokepoint, so `exec register` posted the CSR to
    # the flag URL while the client's post-register verify call silently hit
    # the config/env default (Errno 111 on config-less hosts).
    server_url = (
        getattr(args, "server_url", None)
        or getattr(args, "core_url", None)
        or os.environ.get("VENYA_SERVER_URL")
        or _exec_url_from_host_config(args)  # executor.toml, else None; see file foot
    )
    # RF-8b: `admin cert renew` is the one admin command that must NOT be waved
    # through on the admin certificate — the mint it calls refuses a
    # certificate-shaped caller (RF-6 §2.2; routes/admin_certs.py::_require_human_session),
    # so the exemption is narrowed for this subcommand only and the existing
    # authenticate-with-security-key branch below establishes the session bearer the
    # route requires. Every other `admin` command keeps the headless exemption
    # byte-identically.
    # #667: the SAME resolved-subcommand keying is computed BEFORE the client is
    # constructed, because `renew` names VENYA_ADMIN_CERT/KEY as the OUTPUT paths
    # it writes — the constructor must not demand files that only this command can
    # create. The flag is existence-only, default OFF, and no other dispatch site
    # passes it; every other command keeps the refusal byte-identically.
    command = args.command
    admin_cert_renew = (
        command == "admin"
        and getattr(args, "admin_command", None) == "cert"
        and getattr(args, "admin_cert_command", None) == "renew"
    )
    client = APIClient(server_url=server_url, allow_missing_admin_pair=admin_cert_renew)

    # Authenticate if no token is available (init, setup, enroll, login,
    # recovery, config, exec are public — setup is pre-bootstrap: it exists to
    # make the first authenticated call possible). Headless admin exemption:
    # `venya admin ...` with VENYA_ADMIN_CERT/KEY configured presents the mTLS
    # client cert instead, and the server's require_admin cert-only shortcut is
    # the authority (a bad cert surfaces as its 401/403). Scoped to command ==
    # "admin" ONLY -- role-gated commands (list/store/audit/...) still require
    # FIDO2/token, matching the server, which 401s cert-only callers on
    # require_role routes.
    # #590: purely-local admin commands never reach the transport, so a
    # ceremony can neither authenticate them nor succeed on a core with an
    # empty user table (users=0 — no credential to assert). The skip is
    # decided by the command identity (_ADMIN_LOCAL_NO_REQUEST,
    # body-verified), not by has_admin_mtls — and ONLY the ceremony is
    # skipped: the APIClient construction above already ran, so
    # cert-without-key, key-without-cert and a nonexistent cert path keep
    # raising exactly as before.
    # #247: a path the operator NAMED that read as nothing leaves every later stage
    # dialing a URL nobody typed, and each of them blames the wrong subsystem — the
    # refusal calls it a FIDO2 transport problem, the mode advisory calls it the
    # filesystem root. The most likely operator response (re-run the ceremony) burns a
    # key touch and a single-use enrollment token on an input error. So the gate sits
    # where the ceremony is chosen, not at the top of dispatch: the verbs that legitimately
    # ESTABLISH a config (`init`, `setup`, `login`, `enroll`, `config set-server`, a fresh
    # role dir) are the same ones for which an absent file is the expected before-state, and
    # a purely-local admin command reads no server URL at all, so neither is stopped.
    # The remaining condition is the one that makes this an input error rather than a
    # preference: the URL about to be dialed is the built-in default, which nobody typed —
    # an operator who gave `--server-url` or VENYA_SERVER_URL supplied the value themselves
    # and keeps reaching the dial path (the paired negative this leg must not break).
    admin_local_no_request = command == "admin" and getattr(args, "admin_command", None) in _ADMIN_LOCAL_NO_REQUEST
    admin_mtls_exempt = command == "admin" and getattr(client, "has_admin_mtls", False) and not admin_cert_renew
    if admin_mtls_exempt and not client.config.access_token:
        print("Using admin mTLS certificate (VENYA_ADMIN_CERT) for authentication.")
    elif (
        command not in ("init", "setup", "enroll", "login", "recovery", "config", "exec")
        and not admin_local_no_request
        and not client.config.access_token
    ):
        if client.config.server_url == DEFAULT_SERVER_URL and isinstance(client.config.source_error, str):
            print(f"Error: {client.config.source_error}", file=sys.stderr)
            print("Nothing was sent and no security key was touched.", file=sys.stderr)
            client.close()
            return 1
        # Estate 1911 BUG B: a headless core with the documented admin block loaded has no key to touch, and
        # this branch asked for one anyway — `audit`/`list` are session-role verbs, and the server 401s a
        # cert-only caller on them (`dependencies.py`, `require_role`), so the loaded pair cannot serve this
        # verb. Say which credential IS present and what it is not, and send nothing. `admin cert renew` is
        # excluded on purpose: that verb needs a bearer, and this ceremony is how it gets one (RF-8b).
        if getattr(client, "has_admin_mtls", False) and not admin_cert_renew:
            print(
                f"Error: `venya {command}` needs a login session, not an admin certificate — "
                "VENYA_ADMIN_CERT is loaded and carries no session bearer, so nothing was sent and "
                "the security key was not asked for. Repair: run `venya login`, then re-run this "
                "command.",
                file=sys.stderr,
            )
            client.close()
            return 1
        user_id = getattr(args, "user_id", None)
        refusal = _headless_pin_ceremony_refusal(client)
        if refusal:
            print(refusal, file=sys.stderr)
            client.close()
            return 1
        try:
            print("Authenticating with security key...")
            client.authenticate(user_id=user_id)
            print("Authentication successful.")
        except APIClientAuthenticationError as e:
            print(f"Authentication failed: {e}", file=sys.stderr)
            client.close()
            return 1
        except APIClientError as e:
            print(f"Authentication failed: {e}", file=sys.stderr)
            client.close()
            return 1

    # Version-mismatch advisory: one fenced /health fetch per process, silent
    # offline, warn-only (#324 D1/D2 — no request the server would serve is blocked).
    version_advisory(client)

    try:
        if command == "init":
            return cmd_init(client, args)
        elif command == "store":
            return cmd_store(client, args)
        elif command == "get":
            return cmd_get(client, args)
        elif command == "list":
            return cmd_list(client, args)
        elif command == "delete":
            return cmd_delete(client, args)
        elif command == "update-metadata":
            return cmd_update_metadata(client, args)
        elif command == "audit":
            return cmd_audit(client, args)
        elif command == "admin":
            return cmd_admin(client, args)
        elif command == "role":
            return cmd_role(client, args)
        elif command == "credential":
            return cmd_credential(client, args)
        elif command == "enroll":
            return cmd_enroll(client, args)
        elif command == "login":
            return cmd_login(client, args)
        elif command == "recovery":
            return cmd_recovery(client, args)
        elif command == "setup":
            return cmd_setup(client, args)
        elif command == "run":
            return cmd_run(client, args)
        elif command == "exec":
            return cmd_exec_group(client, args)
        elif command == "config":
            return cmd_config(client, args)
        elif command == "agent":
            return cmd_agent(client, args)
        else:
            print(f"Unknown command: {command}", file=sys.stderr)
            return 1
    finally:
        client.close()


def _win_ceremony_hint(kind: str) -> str | None:
    """Windows platform-dialog guidance (ticket cli-windows-ceremony-guidance-ux).

    On Windows the OS-drawn dialogs own PIN/touch — and when no key is attached
    they wait for INSERTION. Terminal text written for the raw-CTAP path
    ("touch your key") contradicts what the operator sees, and dual-key flows
    (credential add: registered key for elevation, then the NEW key for
    registration) need step-scoped guidance. Returns the win32 hint for the
    ceremony kind ("assertion" | "registration" | "credential-add"), or None on
    other platforms so POSIX output stays byte-identical (truth-table tested).
    """
    if sys.platform != "win32":
        return None
    if kind == "assertion":
        return (
            "Windows: a security dialog will open — use your REGISTERED key "
            "(PIN and touch happen in the dialog, not this terminal). If it asks "
            "you to insert a key, plug in the registered one."
        )
    if kind == "registration":
        return (
            "Windows: a security dialog will open — INSERT the key you are "
            "enrolling when asked (PIN and touch happen in the dialog)."
        )
    return (
        "Windows: TWO dialogs will open, in order — FIRST verify with your "
        "REGISTERED key (elevation), THEN insert the NEW key you are enrolling "
        "when the registration dialog opens (about 60 s total)."
    )


def _headless_pin_ceremony_refusal(client: APIClient) -> str | None:
    """One-line refusal for the ceremony class a terminal-less caller cannot answer (#728).

    A clientPin-only key is asked for its PIN through the terminal; with no
    terminal attached the assertion is refused after the announcement — so the
    ordering test runs BEFORE the "Authenticating" print: one clean line that
    names the door, instead of a promise followed by a discovery. Returns None
    when a terminal is attached or the attached key is not that class, so
    every other path — a key that needs no PIN, a session token already
    present — proceeds exactly as today. Names a path and a command, never a
    value.
    """
    if sys.stdin.isatty():
        return None
    from .fido2_client import attached_key_needs_terminal_pin

    if not attached_key_needs_terminal_pin():
        return None
    return (
        "Error: this security key needs its PIN, and no terminal is attached to ask for it — "
        "nothing was sent and no security key was touched. Run `venya login <user-id>` in a "
        "terminal; the session is stored in "
        f"{client.config.config_file} (set VENYA_CONFIG to point elsewhere)."
    )


def cmd_init(client: APIClient, args: Any) -> int:
    """Bootstrap the core with mandatory FIDO2 enrollment.

    Flow:
    1. Call POST /api/v1/init → get FIDO2 challenge
    2. Perform WebAuthn registration with security key
    3. Call POST /api/v1/init/complete → get recovery code
    4. Print recovery code

    Migrations are not run here: the core installer migrates the database
    at install time, and a live server implies a migrated schema.

    If --installation-reset is set, resets core to pre-initialization state first.
    """
    from .fido2_client import (
        Fido2Auth,
        Fido2ClientError,
        Fido2NotFoundError,
        Fido2TimeoutError,
        Fido2UserInteractionRequiredError,
    )

    # Run installation reset if requested
    if getattr(args, "installation_reset", False):
        try:
            print(
                "Resetting core to pre-initialization state: this deletes every credential, "
                "enrollment token, role membership and session, every user except system, and "
                "the admin and user roles. On an initialized core it needs a signed-in admin, "
                "and there is no undo short of restoring a backup."
            )
            reset_result = client.post("/api/v1/init/reset")
            print(f"Reset complete: {reset_result.get('message', 'ok')}")
        except APIClientError as e:
            print(f"Reset failed: {e}", file=sys.stderr)
            return 1
        except Exception as e:
            print(f"Reset failed: {e}", file=sys.stderr)
            return 1

    if getattr(args, "skip_migrations", False):
        print(
            "warning: --skip-migrations is a no-op and will be removed; "
            "migrations run on the server at install time.",
            file=sys.stderr,
        )

    try:
        fido2 = Fido2Auth(client.config.server_url, ca_path=client.config.ca_path)

        print(f"Starting core initialization for user '{args.user_id}'...")
        print("Please insert your security key when prompted.\n")
        _hint = _win_ceremony_hint("registration")
        if _hint:
            print(_hint)

        result = fido2.register(user_id=args.user_id, timeout=60.0)

        print(f"Initialization complete. User '{args.user_id}' enrolled as admin.")

        # Print recovery code (printed once, never stored)
        recovery_code = result.get("recovery_code")
        if recovery_code:
            print("\n" + "=" * 50)
            print("RECOVERY CODE — Print and store securely!")
            print("This code is printed only once and never stored.")
            print("=" * 50)
            # Recovery code is always shown in full — it is only printed once
            # and is the sole disaster-recovery mechanism if all admin keys are lost.
            print(f"  {recovery_code}")
            print("=" * 50)
        return 0
    except Fido2NotFoundError as e:
        print(f"FIDO2 registration failed: {e}", file=sys.stderr)
        return 1
    except Fido2TimeoutError as e:
        print(f"FIDO2 registration timed out: {e}", file=sys.stderr)
        return 1
    except Fido2UserInteractionRequiredError as e:
        print(f"FIDO2 registration failed: {e}", file=sys.stderr)
        return 1
    except Fido2ClientError as e:
        error_text = str(e)
        if "step 1 locked" in error_text.lower():
            # #670 note 2: the server's lock message names what locked and the path
            # forward; the CLI carries it to the operator and restates the path as the
            # command line it is. The wire sentence says `wipes`, the CLI-side text says
            # `deletes` — the same split the pending-enrollment branch below uses.
            print(f"FIDO2 registration failed: {error_text}", file=sys.stderr)
            print(
                "The pending-admin slot is locked after repeated supersede churn. The path "
                "forward is a full reset — it deletes every credential, enrollment token, "
                "role membership and session, every user except system, and the admin and "
                "user roles, with no undo short of restoring a backup:",
                file=sys.stderr,
            )
            print(f"  venya init {args.user_id} --installation-reset", file=sys.stderr)
            return 1
        elif "already initialized" in error_text.lower():
            print(f"FIDO2 registration failed: {error_text}", file=sys.stderr)
            return 1
        elif "pending enrollment" in error_text.lower():
            print(f"FIDO2 registration failed: {error_text}", file=sys.stderr)
            print(
                "A pending enrollment already exists. --installation-reset clears it, and with it "
                "every credential, enrollment token, role membership and session, every user "
                "except system, and the admin and user roles — on a core with an enrolled admin "
                "that reset runs only for a signed-in admin, and there is no undo short of "
                "restoring a backup:",
                file=sys.stderr,
            )
            print(f"  venya init {args.user_id} --installation-reset", file=sys.stderr)
            return 1
        print(f"FIDO2 registration failed: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Initialization failed: {e}", file=sys.stderr)
        return 1


def cmd_store(client: APIClient, args: Any) -> int:
    """Store a secret.

    Value input, in precedence order: explicit positional argument; stdin
    (positional ``-``, or omitted value with piped stdin); hidden TTY prompt
    (omitted value with interactive stdin). The stdin/prompt paths keep the
    value out of argv — /proc/*/cmdline and shell history are not secret
    stores (ticket cli-store-stdin-help-false; same stdin-carriage discipline
    the installers use for passwords). Piped stdin is stored BYTE-EXACT —
    no trailing-newline stripping (ticket cli-store-stdin-rstrip-pem-corruption:
    the former rstrip corrupted PEM keys, which OpenSSH >= 10 refuses to load
    unterminated). ``echo pass |`` therefore stores a trailing newline —
    harmless for line-based consumers (sshpass -f, sudo -S) and output masking
    (trimmed-hash filter variant); use ``printf %s pass |`` for byte-exact
    single-line values.
    """
    value = args.value
    if value is None or value == "-":
        if value == "-" or not sys.stdin.isatty():
            value = sys.stdin.read()
        else:
            value = getpass.getpass("Secret value (input hidden): ")
        if not value:
            print(
                "Error: secret value required (provide as argument, pipe via stdin, or pass '-' to read stdin)",
                file=sys.stderr,
            )
            return 1

    # Resolve key_version_id: explicit --key-version wins, otherwise the
    # server's active key version (POST /secrets requires the field).
    key_version_id = getattr(args, "key_version", None)
    if not key_version_id:
        try:
            kv = client.get("/api/v1/key-versions/active")
            key_version_id = kv["key_version_id"]
        except APIClientError as e:
            print(
                f"Failed to resolve active key version: {e}. " "Pass --key-version explicitly (e.g. --key-version v1).",
                file=sys.stderr,
            )
            return 1

    try:
        payload = {
            "key": args.key,
            "value": value,
            # --roles accepts space- (nargs='+') AND comma-separated tokens;
            # split each like cmd_admin_create_user does, else 'a,b' reaches
            # the server as ONE role name (ticket cli-role-name-and-comma-defects).
            "roles": [r.strip() for item in args.roles for r in item.split(",")],
            "key_version_id": key_version_id,
        }

        # Parse metadata key=value pairs + --shape/--usage sugar
        meta_dict: dict[str, str] = {}
        for item in getattr(args, "metadata", None) or []:
            k, _, v = item.partition("=")
            meta_dict[k] = v
        for flag, key in (("--shape", "shape"), ("--usage", "usage")):
            val = getattr(args, key, None)
            if val is not None:
                if key in meta_dict and meta_dict[key] != val:
                    print(
                        f"Conflicting {key}: given both via '-m {key}=...' and {flag}. Use one form.",
                        file=sys.stderr,
                    )
                    return 1
                meta_dict[key] = val
        if meta_dict:
            payload["metadata"] = meta_dict

        resp = client.post(
            "/api/v1/secrets",
            json=payload,
        )
        if isinstance(resp, dict):
            for w in resp.get("metadata_warnings") or []:
                print(f"warning: {w}", file=sys.stderr)
            if resp.get("replaced"):
                print(f"Secret '{args.key}' replaced existing (id {resp.get('id')}).")
            else:
                shape_suffix = f" (shape: {meta_dict['shape']})" if "shape" in meta_dict else ""
                # #732 AC7: the fresh branch carries the id too, the way the replace branch
                # already did. The number is what the guard accepts at
                # /run/secrets/venya/<id>, so the operator has it from the first store;
                # the response already returned it. The id is a key, never a value.
                print(f"Secret '{args.key}' stored successfully (id {resp.get('id')}){shape_suffix}.")
        return 0
    except APIClientError as e:
        print(f"Failed to store secret: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Failed to store secret: {e}", file=sys.stderr)
        return 1


def cmd_get(client: APIClient, args: Any) -> int:
    """Retrieve a secret."""
    try:
        params: dict[str, Any] = {"unmask": args.unmask}
        get_kwargs: dict[str, Any] = {"params": params}
        if args.unmask:
            # Unmask is elevation-gated server-side (ticket
            # sec-secret-caller-param-plaintext-bypass): re-authenticate with
            # the security key first, same ceremony as credential add.
            # The token rides the X-Elevation-Token HEADER — the server
            # deleted the query-param transport (sec-auth-elevation-authz-
            # hardening #13) and a query token leaks into access logs
            # (ticket cli-elevation-token-query-param-transport).
            refusal = _headless_pin_ceremony_refusal(client)
            if refusal:
                print(refusal, file=sys.stderr)
                return 1
            print("Re-authenticating with security key for elevation...")
            get_kwargs["extra_headers"] = {"X-Elevation-Token": _elevate(client)}
        result = client.get(
            f"/api/v1/secrets/{quote(args.key, safe='')}",
            **get_kwargs,
        )
        if args.unmask:
            print(result.get("value", ""))
        else:
            print("\u2022" * 8)  # ••••••••
        return 0
    except APIClientError as e:
        print(f"Failed to retrieve secret: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Failed to retrieve secret: {e}", file=sys.stderr)
        return 1


def cmd_list(client: APIClient, args: Any) -> int:
    """List secrets."""
    try:
        params = {}
        if getattr(args, "prefix", None):
            params["prefix"] = args.prefix
        if getattr(args, "executor", None):
            params["executor"] = args.executor
        if getattr(args, "purpose", None):
            params["purpose"] = args.purpose
        if getattr(args, "username", None):
            params["username"] = args.username

        result = client.get("/api/v1/secrets", params=params)
        secrets = result.get("secrets", [])

        # --json: byte-exact passthrough of the API envelope (keys+metadata,
        # never values). BEFORE the empty check on purpose: an empty store
        # must still emit parseable JSON ({"secrets": []}). cmd_audit uses
        # the same ordering ({"events": []} on an empty vault, ticket
        # audit-json-empty-case-unparseable).
        if getattr(args, "json", False):
            print(json.dumps(result, indent=2))
            return 0

        if not secrets:
            print("No secrets found.")
            return 0

        for secret in secrets:
            line = f"  {secret['key']}"
            meta = secret.get("metadata")
            if meta:
                parts = []
                if meta.get("shape"):
                    parts.append(f"shape={meta['shape']}")
                if meta.get("executor"):
                    parts.append(f"executor={meta['executor']}")
                if meta.get("purpose"):
                    parts.append(f"purpose={meta['purpose']}")
                if meta.get("username"):
                    parts.append(f"username={meta['username']}")
                if parts:
                    line += f"  [{', '.join(parts)}]"
            print(line)
        return 0
    except APIClientError as e:
        print(f"Failed to list secrets: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Failed to list secrets: {e}", file=sys.stderr)
        return 1


def cmd_delete(client: APIClient, args: Any) -> int:
    """Delete a secret."""
    try:
        client.delete(f"/api/v1/secrets/{quote(args.key, safe='')}")
        print(f"Secret '{args.key}' deleted.")
        return 0
    except APIClientError as e:
        print(f"Failed to delete secret: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Failed to delete secret: {e}", file=sys.stderr)
        return 1


def cmd_update_metadata(client: APIClient, args: Any) -> int:
    """Update metadata for a secret."""
    try:
        meta_dict: dict[str, str] = {}
        for item in getattr(args, "metadata", None) or []:
            k, _, v = item.partition("=")
            meta_dict[k] = v
        for flag, key in (("--shape", "shape"), ("--usage", "usage")):
            val = getattr(args, key, None)
            if val is not None:
                if key in meta_dict and meta_dict[key] != val:
                    print(
                        f"Conflicting {key}: given both via '-m {key}=...' and {flag}. Use one form.",
                        file=sys.stderr,
                    )
                    return 1
                meta_dict[key] = val
        if not meta_dict:
            print(
                "Nothing to update: pass -m key=value, --shape, or --usage.",
                file=sys.stderr,
            )
            return 1

        resp = client.patch(f"/api/v1/secrets/{quote(args.key, safe='')}/metadata", json={"metadata": meta_dict})
        if isinstance(resp, dict):
            for w in resp.get("metadata_warnings") or []:
                print(f"warning: {w}", file=sys.stderr)
        print(f"Metadata updated for secret '{args.key}'.")
        return 0
    except APIClientError as e:
        print(f"Failed to update metadata: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Failed to update metadata: {e}", file=sys.stderr)
        return 1


def cmd_audit(client: APIClient, args: Any) -> int:
    """Query audit log."""
    try:
        params = {}
        if args.user:
            params["user"] = args.user
        if args.key:
            params["key"] = args.key
        if args.start_date:
            params["start_date"] = args.start_date
        if args.end_date:
            params["end_date"] = args.end_date
        if args.days:
            params["days"] = args.days
        if args.hours:
            params["hours"] = args.hours
        # #874: sent only when set, like the filters above — the route filters on `is not None`, so an
        # empty value on the wire would select events of the empty type and print nothing.
        if getattr(args, "event_type", None):
            params["event_type"] = args.event_type
        params["limit"] = args.limit
        params["offset"] = args.offset

        result = client.get("/api/v1/audit", params=params)
        events = result.get("events", [])

        # --json: byte-exact passthrough of the API envelope. BEFORE the
        # empty check: an empty vault must still emit parseable JSON
        # ({"events": []}) — same ordering as cmd_list (ticket
        # audit-json-empty-case-unparseable).
        if getattr(args, "json", False):
            print(json.dumps(result, indent=2))
            return 0

        if not events:
            print("No audit events found.")
            return 0

        for event in events:
            # #720: the row's identifying and outcome data, read the sibling way
            # (``venya exec audit``): a NULL column arrives as None, and ``or {}`` is the
            # shipped null-safe form — ``.get("fields", {})`` would hand None to the read
            # below and crash the listing. The column is TEXT, so json.loads can also
            # yield a string or a list; those show the row's own fields and "-" for what
            # they cannot carry, rather than crashing.
            fields = event.get("fields") or {}
            if isinstance(fields, (str, list)):
                fields = {}
            evt_executor_id = fields.get("executor_id", "-")
            print(
                f"  [{event['timestamp']}] {event['event_type']} "
                f"(user: {event.get('user_id', 'N/A')}) "
                f"id: {event['id']} executor: {evt_executor_id}"
            )
        return 0
    except APIClientError as e:
        print(f"Failed to query audit log: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Failed to query audit log: {e}", file=sys.stderr)
        return 1


def cmd_admin(client: APIClient, args: Any) -> int:
    """Admin operations."""
    admin_command = getattr(args, "admin_command", None)
    if admin_command is None:
        print("Error: admin subcommand required", file=sys.stderr)
        return 1

    if admin_command == "enroll":
        return cmd_admin_enroll(client, args)
    elif admin_command == "remove":
        return cmd_admin_remove(client, args)
    elif admin_command == "configure-user":
        return cmd_admin_configure(client, args)
    elif admin_command == "list":
        return cmd_admin_list(client, args)
    elif admin_command == "create-user":
        return cmd_admin_create_user(client, args)
    elif admin_command == "set-command-policy":
        return cmd_admin_set_policy(client, args)
    elif admin_command == "get-command-policy":
        return cmd_admin_get_policy(client, args)
    elif admin_command == "add-allowed-command":
        return cmd_admin_add_command(client, args)
    elif admin_command == "key-version":
        return cmd_admin_key_version(client, args)
    elif admin_command == "core-relay-cert":
        return cmd_admin_core_relay_cert(client, args)
    elif admin_command == "rotate-key":
        return cmd_admin_rotate_key(client, args)
    elif admin_command == "revoke-executor":
        return cmd_admin_revoke_executor(client, args)
    elif admin_command == "remove-executor":
        return cmd_admin_remove_executor(client, args)
    elif admin_command == "executor-enroll":
        return cmd_admin_executor_enroll(client, args)
    elif admin_command == "list-tokens":
        return cmd_admin_list_tokens(client, args)
    elif admin_command == "list-executor-tokens":
        return cmd_admin_list_executor_tokens(client, args)
    elif admin_command == "issue-token":
        return cmd_admin_issue_token(client, args)
    elif admin_command == "revoke-token":
        return cmd_admin_revoke_token(client, args)
    elif admin_command == "re-enroll":
        return cmd_admin_re_enroll(client, args)
    elif admin_command == "export-ca-cert":
        return cmd_admin_export_ca_cert(args)
    elif admin_command == "export-sender-ca-cert":
        return cmd_admin_export_sender_ca_cert(args)
    elif admin_command == "export-ca-key":
        return cmd_admin_export_ca_key(args)
    elif admin_command == "split-ca-key":
        return cmd_admin_split_ca_key(args)
    elif admin_command == "restore-ca-key":
        return cmd_admin_restore_ca_key(args)
    elif admin_command == "init-admin-ca":
        return cmd_admin_init_admin_ca(args)
    elif admin_command == "generate-admin-cert":
        return cmd_admin_generate_admin_cert(args)
    elif admin_command == "revoke-admin-cert":
        return cmd_admin_revoke_admin_cert(client, args)
    elif admin_command == "reissue-recovery-code":
        return cmd_admin_reissue_recovery_code(client, args)
    elif admin_command == "cert":
        return cmd_admin_cert(client, args)
    else:
        print(f"Unknown admin command: {admin_command}", file=sys.stderr)
        return 1


def cmd_admin_enroll(client: APIClient, args: Any) -> int:
    """Enroll a new user."""
    try:
        result = client.post(
            "/api/v1/admin/enroll",
            json={"user_id": args.user_id},
        )
        print(f"User '{args.user_id}' enrolled successfully.")
        if "enrollment_token" in result:
            print(f"Enrollment token: {result['enrollment_token']}")
        return 0
    except APIClientError as e:
        print(f"Enrollment failed: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Enrollment failed: {e}", file=sys.stderr)
        return 1


def cmd_admin_remove(client: APIClient, args: Any) -> int:
    """Remove a user."""
    try:
        client.delete(f"/api/v1/admin/users/{quote(args.user_id, safe='')}")
        print(f"User '{args.user_id}' removed.")
        return 0
    except APIClientError as e:
        print(f"Remove failed: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Remove failed: {e}", file=sys.stderr)
        return 1


#: The user settings `venya admin configure-user` can send, as `(argparse dest, server
#: field)` pairs. One line joins this map per setting that clears all three checks:
#: (a) `cli.py` ships the option, (b) `AdminConfigureUserRequest` declares the field, and
#: (c) some shipped code path READS that field and changes behaviour on it.
#:
#: #625 removed the one entry this map had. `--timeout` wrote `users.session_timeout`, a
#: column no expiry decision reads — the live idle window comes from the core's own
#: `session.session_timeout` / `VENYA_SESSION__SESSION_TIMEOUT`, and `create_session`
#: (`packages/core/src/core/iam/session_manager.py:139`) computes expiry from that global
#: even though the `User` row is loaded one statement earlier. So the value had no reader.
#: Checks (a) and (c) are pinned by `packages/cli/tests/test_cli_configure_user_625.py`
#: (the option is a usage error, and no `session_timeout` pair may join this map); check
#: (b) is pinned across the package boundary in the same file and again in
#: `packages/server/tests/test_admin_session_timeout_dead_write_625.py`. Empty is the
#: honest state today, and `cmd_admin_configure` refuses below rather than PUTting `{}`.
_CONFIGURE_SETTINGS: tuple[tuple[str, str], ...] = ()


def _configure_payload(args: Any) -> dict[str, Any]:
    """The settings this call asks to change, from `_CONFIGURE_SETTINGS`.

    An unset option contributes nothing, and the test is `is not None`, not truthiness:
    #625 found the shipped form (`if args.timeout:`) dropped `--timeout 0` in silence and
    then reported success anyway.
    """
    payload: dict[str, Any] = {}
    for dest, field in _CONFIGURE_SETTINGS:
        value = getattr(args, dest, None)
        if value is not None:
            payload[field] = value
    return payload


def cmd_admin_configure(client: APIClient, args: Any) -> int:
    """Configure user settings.

    #625: with no settings on offer this command refuses HERE, before any request.
    It used to PUT whatever it had, which for the shipped build meant an empty body:
    the route answered `configured: true` and wrote a `user_updated` audit row whose
    `changed_fields` was `[]` — a success claim and an audit record for a change that
    did not happen. The refusal exits non-zero and names itself.
    """
    config = _configure_payload(args)
    if not config:
        print(
            f"Configure refused for '{args.user_id}': no user setting was given, and this build offers "
            "none — `--timeout` was removed (#625) because nothing read the value it wrote. Nothing was sent.",
            file=sys.stderr,
        )
        return 1

    try:
        client.put(
            f"/api/v1/admin/users/{quote(args.user_id, safe='')}",
            json=config,
        )
        print(f"User '{args.user_id}' configured.")
        return 0
    except APIClientError as e:
        print(f"Configure failed: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Configure failed: {e}", file=sys.stderr)
        return 1


def cmd_admin_list(client: APIClient, args: Any) -> int:
    """List all users.

    #778: the admin-gate outcome, named where the operator reads it — the core's
    admin gate answers this path with 403 when the admin certificate is missing
    or does not verify against the admin CA, when it is revoked, or when the
    certificate's identity is not on this core's admin allow-list; the refusal
    detail names the failed check (the server middleware auth module's
    named-cause 403 family), and docs/deployment-config.md names the
    allow-list slot and the admin mTLS keys.
    """
    try:
        result = client.get("/api/v1/admin/users")
        users = result.get("users", [])

        if not users:
            print("No users found.")
            return 0

        if getattr(args, "json", False):
            print(json.dumps(result, indent=2))
            return 0

        # Calculate column widths
        headers = ["USER_ID", "DISPLAY_NAME", "STATUS", "AUTH_MODE", "ENROLLED_AT"]
        rows = []
        for u in users:
            rows.append(
                [
                    u.get("user_id", ""),
                    u.get("display_name") or "-",
                    u.get("status", ""),
                    u.get("auth_mode", ""),
                    u.get("enrolled_at") or "-",
                ]
            )

        widths = [len(h) for h in headers]
        for row in rows:
            for i, cell in enumerate(row):
                widths[i] = max(widths[i], len(cell))

        fmt = "  ".join(f"{{:<{w}}}" for w in widths)
        print(fmt.format(*headers))
        print(fmt.format(*["-" * w for w in widths]))
        for row in rows:
            print(fmt.format(*row))
        return 0
    except Exception as e:
        print(f"List failed: {e}", file=sys.stderr)
        return 1


def cmd_admin_create_user(client: APIClient, args: Any) -> int:
    """Create a new user and issue an enrollment token."""
    try:
        payload = {"username": args.username}
        if getattr(args, "display_name", None):
            payload["display_name"] = args.display_name
        if getattr(args, "roles", None):
            payload["roles"] = [r.strip() for r in args.roles.split(",")]

        result = client.post("/api/v1/admin/users", json=payload)

        if getattr(args, "json", False):
            print(json.dumps(result, indent=2))
            return 0

        print("User created successfully.")
        print(f"  User ID:       {result.get('user_id', '')}")
        print(f"  Status:        {result.get('status', '')}")
        token = result.get("enrollment_token", "")
        expires = result.get("expires_in_seconds", 900)
        if token:
            print(f"  Enrollment Token: {token}")
            print("    WARNING: Token is printed once and never stored.")
            print(f"    Expires in: {expires} seconds")
        return 0
    except APIClientError as e:
        print(f"Create user failed: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Create user failed: {e}", file=sys.stderr)
        return 1


def cmd_admin_set_policy(client: APIClient, args: Any) -> int:
    """Set command policy."""
    try:
        policy = {"preset": args.preset}
        # Real AdminSetCommandPolicyRequest fields only (#289: the old
        # "custom" key was silently dropped server-side). Comma/space tokens
        # flatten with the #293 idiom; each list REPLACES its stored one.
        if args.custom_allowed:
            policy["custom_allowed_commands"] = [c.strip() for item in args.custom_allowed for c in item.split(",")]
        if args.custom_dangerous:
            policy["custom_dangerous_patterns"] = [p.strip() for item in args.custom_dangerous for p in item.split(",")]

        client.post("/api/v1/admin/command-policy", json=policy)
        print(f"Command policy set to '{args.preset}'.")
        return 0
    except APIClientError as e:
        print(f"Set policy failed: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Set policy failed: {e}", file=sys.stderr)
        return 1


def cmd_admin_get_policy(client: APIClient, args: Any) -> int:
    """Get command policy."""
    try:
        result = client.get("/api/v1/admin/command-policy")
        print(json.dumps(result, indent=2))
        return 0
    except APIClientError as e:
        print(f"Get policy failed: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Get policy failed: {e}", file=sys.stderr)
        return 1


def cmd_admin_add_command(client: APIClient, args: Any) -> int:
    """Add allowed command."""
    try:
        client.post(
            "/api/v1/admin/command-policy/allowed",
            json={"command_path": args.command_path},
        )
        print(f"Command '{args.command_path}' added to allowlist.")
        return 0
    except APIClientError as e:
        print(f"Add command failed: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Add command failed: {e}", file=sys.stderr)
        return 1


def cmd_admin_key_version(client: APIClient, args: Any) -> int:
    """Key version management."""
    kv_command = getattr(args, "kv_command", None)
    if kv_command is None:
        print("Error: key-version subcommand required", file=sys.stderr)
        return 1

    if kv_command == "list":
        result = client.get("/api/v1/admin/key-versions")
        if getattr(args, "json", False):
            print(json.dumps(result, indent=2))
        else:
            print(json.dumps(result, indent=2))
    elif kv_command == "deactivate":
        version_id = getattr(args, "version_id", None)
        if not version_id:
            print("Error: version_id required", file=sys.stderr)
            return 1
        client.post(f"/api/v1/admin/key-versions/{version_id}/deactivate")
        print(f"Key version {version_id} deactivated.")
    elif kv_command == "revoke":
        version_id = getattr(args, "version_id", None)
        if not version_id:
            print("Error: version_id required", file=sys.stderr)
            return 1
        client.post(f"/api/v1/admin/key-versions/{version_id}/revoke")
        print(f"Key version {version_id} revoked.")
    elif kv_command == "rotate-status":
        result = client.get("/api/v1/admin/key-rotation/status")
        print(json.dumps(result, indent=2))
    elif kv_command == "rollback":
        job_id = getattr(args, "job_id", None)
        if not job_id:
            print("Error: job_id required", file=sys.stderr)
            return 1
        client.post(f"/api/v1/admin/key-rotation/{job_id}/rollback")
        print(f"Rotation job {job_id} rolled back.")
    else:
        print(f"Unknown key-version command: {kv_command}", file=sys.stderr)
        return 1

    return 0


def cmd_admin_rotate_key(client: APIClient, args: Any) -> int:
    """Rotate key.

    Single-KEK bookkeeping rotation — takes no parameters (#355: the former
    --new-key flag posted new_key_path, which the server model never read;
    the flag is retired with the model now validating extra="forbid").
    """
    try:
        result = client.post("/api/v1/admin/key-rotation", json={})
        print(f"Key rotation started: {result.get('job_id', 'N/A')}")
        return 0
    except APIClientError as e:
        print(f"Key rotation failed: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Key rotation failed: {e}", file=sys.stderr)
        return 1


def cmd_admin_revoke_executor(client: APIClient, args: Any) -> int:
    """Revoke executor certificate (admin command entry point).

    Delegates to executor_cert_revoke() with the admin client.
    """

    # Build a minimal args-like object with executor_id
    class _RevokeArgs:
        executor_id = args.executor_id
        cert_path = "/etc/venya/executor/executor.crt"
        serial = getattr(args, "serial", None)

    return executor_cert_revoke(_RevokeArgs(), client=client)


def cmd_admin_remove_executor(client: APIClient, args: Any) -> int:
    """Remove an executor row (admin action, ticket #391 arm (b)).

    Removal implies revocation: the server revokes the current certificate
    serial, deletes the cert and executor rows, and refuses (409) while
    execution-session history is retained. 404/409 details surface on
    stderr with a nonzero exit (user-remove precedent).
    """
    try:
        result = client.delete(f"/api/v1/admin/executors/{quote(args.executor_id, safe='')}")
        # The route reports which serial it revoked, and that is None when the row
        # carried no certificate record at all — so the parenthetical says what the
        # answer supports rather than asserting a revocation that may not have happened.
        revoked_serial = (result or {}).get("revoked_serial")
        if revoked_serial:
            print(f"Executor '{args.executor_id}' removed (current certificate revoked: {revoked_serial}).")
        else:
            print(f"Executor '{args.executor_id}' removed (no certificate record to revoke).")
        return 0
    except APIClientError as e:
        print(f"Remove failed: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Remove failed: {e}", file=sys.stderr)
        return 1


# CA source paths for the executor-enroll --output-dir bundle. Module-level
# constants = test seam (monkeypatchable); the bundle copies these into the
# output dir for offline/air-gapped executor installs.
_BUNDLE_CORE_CA = Path("/var/lib/venya/ca/ca.crt")
_BUNDLE_ADMIN_CA = Path("/var/lib/venya/ca/admin-ca/admin-ca.crt")


def cmd_admin_executor_enroll(client: APIClient, args: Any) -> int:
    """Generate an enrollment token for executor bootstrap registration."""
    try:
        output_dir = getattr(args, "output_dir", None)
        output_path = Path(output_dir) if output_dir else None
        if output_path is not None:
            # #616: the generated docs promise this command CREATES the output
            # directory ("creates token, core-server-ca.crt, admin-ca.crt"), so
            # the creation happens BEFORE the mint — a failed round trip must not
            # hold the documented directory hostage, and an un-creatable path
            # must reach the operator as a named refusal carrying the path, not
            # as an OS error string.
            if output_path.exists() and not output_path.is_dir():
                print(
                    f"Enrollment failed: --output-dir {output_dir} is an existing file, not a "
                    "directory. Nothing was minted.",
                    file=sys.stderr,
                )
                return 1
            try:
                output_path.mkdir(parents=True, exist_ok=True, mode=0o700)
            except OSError as e:
                print(
                    f"Enrollment failed: cannot create --output-dir {output_dir}: {e.strerror}. " "Nothing was minted.",
                    file=sys.stderr,
                )
                return 1
            ensure_secret_dir(output_path)

            # Stale-token defense BEFORE the mint (ticket
            # cli-executor-enroll-token-ux): a failed POST must never leave a
            # previous run's dead token on disk for `test -s` to trust.
            # Removal AFTER the POST would resurrect the bug on a crash
            # between the two.
            (output_path / "token").unlink(missing_ok=True)

        result = client.post(f"/api/v1/admin/executors/{args.executor_id}/enroll")
        # #698 AC3: a 2xx that carries no token is NOT a success. `_request` already raises on every
        # 4xx/5xx, so the only way to land here with nothing usable is an empty body (`_request`
        # returns {} when `response.content` is falsy), a missing/empty/whitespace/null field, or a
        # non-dict body. Before this check the code wrote a ZERO-BYTE token, printed the bundle block
        # and a SHA256 of nothing, and returned 0 — a directory that looks complete and nothing to
        # copy to the executor. Refuse before any write and before any success print.
        # The mkdir above and the stale-token unlink above it stay exactly where they are, on purpose
        # (#616): a failed round trip must not hold a documented directory hostage, and removal after
        # the POST would resurrect the stale-token bug. This branch therefore creates nothing.
        raw_token = result.get("enrollment_token") if isinstance(result, dict) else None
        token = raw_token.strip() if isinstance(raw_token, str) else ""
        if not token:
            target = f" --output-dir {output_dir}" if output_path is not None else " (token to stdout)"
            print(
                f"Enrollment failed: the server returned no enrollment token for '{args.executor_id}'{target}. "
                "Nothing was minted.",
                file=sys.stderr,
            )
            return 1
        expires_in = result.get("expires_in_seconds", 900) if isinstance(result, dict) else 900

        # #753: SAY WHICH — when this mint replaced previous active tokens for the
        # executor id, the output says so and how many. The installer's recovery text
        # tells the operator a fresh token replaces the last one; this line is where
        # the replacement is witnessed at the mint itself.
        revoked_previous = result.get("revoked_previous_tokens", 0) if isinstance(result, dict) else 0
        if revoked_previous:
            print(
                f"Note: {revoked_previous} previous enrollment token(s) for {args.executor_id} "
                "were revoked by this mint — the fresh token replaces them."
            )

        if output_path is not None:
            import hashlib as hashlib_mod

            token_path = output_path / "token"
            token_tmp: str | None = None
            try:
                with tempfile.NamedTemporaryFile(dir=output_path, prefix=".venya-token-", delete=False) as fd:
                    token_tmp = fd.name
                    fd.write(token.encode())
                    fd.flush()
                    os.fchmod(fd.fileno(), 0o600)
                os.replace(token_tmp, token_path)
            except BaseException:
                if token_tmp is not None:
                    try:
                        os.unlink(token_tmp)
                    except OSError:
                        pass
                raise

            core_ca_path = output_path / "core-server-ca.crt"
            if _BUNDLE_CORE_CA.exists():
                core_ca_path.write_bytes(_BUNDLE_CORE_CA.read_bytes())
                core_ca_written = True
            else:
                core_ca_written = False

            admin_ca_path = output_path / "admin-ca.crt"
            if _BUNDLE_ADMIN_CA.exists():
                admin_ca_path.write_bytes(_BUNDLE_ADMIN_CA.read_bytes())
                admin_ca_written = True
            else:
                admin_ca_written = False

            bundle_data = token.encode()
            if core_ca_written:
                bundle_data += core_ca_path.read_bytes()
            if admin_ca_written:
                bundle_data += admin_ca_path.read_bytes()
            bundle_hash = hashlib_mod.sha256(bundle_data).hexdigest()

            print(f"Generated enrollment bundle for {args.executor_id}:")
            print(f"  {token_path}")
            if core_ca_written:
                print(f"  {core_ca_path}")
            else:
                print(f"  {core_ca_path} (NOT FOUND — install core first)")
            if admin_ca_written:
                print(f"  {admin_ca_path}")
            else:
                print(f"  {admin_ca_path} (NOT FOUND)")
            if not core_ca_written:
                print()
                print("WARNING: core CA missing — bundle INCOMPLETE for offline/air-gapped install.")
                print("         Online installs fetch the CA from the server; offline installs need it pre-copied.")
            print()
            print("Bundle fingerprint (verify before copying to executor):")
            print(f"  SHA256: {bundle_hash}")
            print()
            print("To install on the executor VM:")
            print("  <executor-ssh-user> below is the account that host accepts for SSH and sudo.")
            print("  Your provisioning sets it and this command cannot see it, so it is named, not")
            print("  guessed: substitute the same value in each of the four lines.")
            print()
            print("  # 1. Stage the bundle in that account's own directory, mode 700. Not /tmp:")
            print("  #    it is world-writable, and a one-use token left there is readable by any")
            print("  #    account on the host until somebody cleans it up. The bundle was written")
            print("  #    0600 here for the same reason.")
            print(f"  ssh \"<executor-ssh-user>@{args.executor_id}\" 'install -d -m 700 ~/.venya-enroll'")
            print(f'  scp -r "{output_dir}" "<executor-ssh-user>@{args.executor_id}:.venya-enroll/"')
            print()
            print("  # 2. Install from a root shell, with the token as an environment prefix on the")
            print("  #    child. Written after `sudo`, the assignment is an argument, and arguments")
            print("  #    are readable in /proc/<pid>/cmdline for the whole install — the lifetime")
            print("  #    of a one-use token. This is the rule install-venya-executor.sh already")
            print("  #    follows for VENYA_EXECUTOR_KEY_PASSPHRASE, and the root shell is also what")
            print("  #    lets the installer prompt for the key passphrase with hidden input.")
            print(f'  ssh -t "<executor-ssh-user>@{args.executor_id}" sudo -i')
            print(f'  ENROLL_DIR="/home/<executor-ssh-user>/.venya-enroll/{output_path.name}"')
            print("  curl -fsSL http://.../install-venya-executor.sh -o install-venya-executor.sh")
            print(f'  VENYA_SERVER_URL="{client.config.server_url}" \\')
            print(f'    VENYA_EXECUTOR_ID="{args.executor_id}" \\')
            print('    VENYA_EXECUTOR_ENROLLMENT_TOKEN="$(cat "$ENROLL_DIR/token")" \\')
            if core_ca_written:
                print('    VENYA_VENYA_CA_FILE="$ENROLL_DIR/core-server-ca.crt" \\')
            print("    bash install-venya-executor.sh")
            print()
            print("  # 3. Remove the staged bundle when the install finishes.")
            print('  rm -rf "$ENROLL_DIR"')
            print()
            print(f"Note: This bundle is valid for {expires_in // 60} minutes.")
        else:
            print(f"Enrollment token for executor '{args.executor_id}':")
            print(f"  Token: {token}")
            print(f"  Expires in: {expires_in} seconds ({expires_in // 60} minutes)")
            print("Deliver this token to the executor operator out-of-band.")

        return 0
    except APIClientError as e:
        print(f"Enrollment failed: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Enrollment failed: {e}", file=sys.stderr)
        return 1


def cmd_admin_list_executor_tokens(client: APIClient, args: Any) -> int:
    """List enrollment-token occupancy for one executor — #753's read path, no psql."""
    try:
        result = client.get(f"/api/v1/admin/executors/{quote(args.executor_id, safe='')}/enrollment-tokens")
    except APIClientError as e:
        print(f"Could not list executor enrollment tokens: {e}", file=sys.stderr)
        return 1
    tokens = result.get("tokens", []) if isinstance(result, dict) else []
    if not tokens:
        print(f"No enrollment tokens recorded for {args.executor_id}.")
        return 0
    print(f"Enrollment tokens for {args.executor_id}:")
    for t in tokens:
        print(
            f"  #exec:{t.get('token_id')}  {t.get('state', '?'):<9}  "
            f"created {t.get('created_at')}  expires {t.get('expires_at')}  by {t.get('created_by')}"
        )
    return 0


def cmd_admin_list_tokens(client: APIClient, args: Any) -> int:
    """List all enrollment tokens for a user."""
    try:
        result = client.get(f"/api/v1/admin/users/{quote(args.user_id, safe='')}/enrollment-tokens")
        tokens = result.get("tokens", [])

        if not tokens:
            print("No tokens found.")
            return 0

        if getattr(args, "json", False):
            print(json.dumps(result, indent=2))
            return 0

        headers = ["ID", "STATE", "CREATED_AT", "EXPIRES_AT", "USED_AT"]
        rows = []
        for t in tokens:
            rows.append(
                [
                    # #671: the plane goes on the printed id, because the id this table hands
                    # out is a bare integer that also names a row in the executor plane, and an
                    # operator copying it into revoke-token needs the tag to mean one row.
                    f"user:{t.get('id', '')}",
                    t.get("state", ""),
                    t.get("created_at") or "-",
                    t.get("expires_at") or "-",
                    t.get("used_at") or "-",
                ]
            )

        widths = [len(h) for h in headers]
        for row in rows:
            for i, cell in enumerate(row):
                widths[i] = max(widths[i], len(cell))

        fmt = "  ".join(f"{{:<{w}}}" for w in widths)
        print(fmt.format(*headers))
        print(fmt.format(*["-" * w for w in widths]))
        for row in rows:
            print(fmt.format(*row))
        return 0
    except APIClientError as e:
        print(f"List tokens failed: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"List tokens failed: {e}", file=sys.stderr)
        return 1


def cmd_admin_issue_token(client: APIClient, args: Any) -> int:
    """Revoke old tokens and issue a new enrollment token for a user."""
    try:
        result = client.post(f"/api/v1/admin/users/{quote(args.user_id, safe='')}/enrollment-tokens")

        if getattr(args, "json", False):
            print(json.dumps(result, indent=2))
            return 0

        print(f"Token issued successfully for user '{args.user_id}'.")
        token = result.get("enrollment_token", "")
        if token:
            print(f"  Enrollment Token: {token}")
            print("    WARNING: Token is printed once and never stored.")
        print(f"  Previous tokens revoked: {result.get('previous_tokens_revoked', 0)}")
        print(f"  Expires in: {result.get('expires_in_seconds', 900)} seconds")
        return 0
    except APIClientError as e:
        print(f"Issue token failed: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Issue token failed: {e}", file=sys.stderr)
        return 1


def _token_plane_phrase(token_id: str) -> str:
    """The plane an enrollment-token id names, as operator-facing words (#671).

    The tag is the whole of the routing decision on the server, so these words read the same
    two characters the server reads. An id with no tag gets no plane: the route refuses it, and
    the text must not claim one for it.
    """
    plane = str(token_id).partition(":")[0]
    return {"user": "user enrollment", "exec": "executor enrollment"}.get(plane, "enrollment")


def cmd_admin_revoke_token(client: APIClient, args: Any) -> int:
    """Revoke one enrollment token by its plane-tagged id.

    #666: success is reported only when the core CONFIRMS a row was revoked. The route
    answers 200 with ``revoked: false`` for any id it did not touch — an unknown id, one
    already used or revoked on its plane — so here transport success is not semantic success
    and the body decides.

    #671: the id carries its plane, ``user:`` or ``exec:``, because the two token planes number
    their rows independently and a bare integer named two rows while this verb could only ever
    reach one of them. The exec plane is revocable now, so the old advice — let an executor
    token expire at its TTL — is no longer the only road.
    """
    try:
        result = client.delete(f"/api/v1/admin/enrollment-tokens/{quote(str(args.token_id), safe=':')}")
    except APIClientError as e:
        print(f"Revoke token failed: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Revoke token failed: {e}", file=sys.stderr)
        return 1

    plane = _token_plane_phrase(args.token_id)

    if result.get("revoked") is True:
        # Names the plane, not just the id: user and executor enrollment tokens are different
        # tables with independent integer id sequences, so the same number can name a row in
        # each — the tag is what makes the id mean one row, and the confirmation says which.
        print(f"{plane.capitalize()} token '{args.token_id}' revoked.")
        return 0

    print(
        f"Nothing was revoked: the core did not confirm revocation of {plane} token '{args.token_id}'.",
        file=sys.stderr,
    )
    print(
        "  The id may be unknown, or already used or revoked on its plane. Both planes are revocable "
        "by their tagged id: venya admin revoke-token user:<id> or venya admin revoke-token exec:<id>.",
        file=sys.stderr,
    )
    return 1


def cmd_admin_re_enroll(client: APIClient, args: Any) -> int:
    """Deactivate credentials, revoke tokens, and issue a new enrollment token."""
    try:
        result = client.post(f"/api/v1/admin/users/{quote(args.user_id, safe='')}/re-enroll")

        if getattr(args, "json", False):
            print(json.dumps(result, indent=2))
            return 0

        print(f"Re-enrollment initiated for user '{args.user_id}'.")
        print(f"  User ID:       {result.get('user_id', '')}")
        print(f"  Status:        {result.get('status', '')}")
        token = result.get("enrollment_token", "")
        if token:
            print(f"  Enrollment Token: {token}")
            print("    WARNING: Token is printed once and never stored.")
        print(f"  Credentials deactivated: {result.get('credentials_deactivated', 0)}")
        print(f"  Tokens revoked: {result.get('tokens_revoked', 0)}")
        print(f"  Expires in: {result.get('expires_in_seconds', 900)} seconds")
        return 0
    except APIClientError as e:
        print(f"Re-enroll failed: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Re-enroll failed: {e}", file=sys.stderr)
        return 1


def cmd_role(client: APIClient, args: Any) -> int:
    """Role management."""
    role_command = getattr(args, "role_command", None)
    if role_command is None:
        print("Error: role subcommand required", file=sys.stderr)
        return 1

    if role_command == "create":
        return cmd_role_create(client, args)
    elif role_command == "list":
        return cmd_role_list(client, args)
    elif role_command == "get":
        return cmd_role_get(client, args)
    elif role_command == "delete":
        return cmd_role_delete(client, args)
    elif role_command == "members":
        return cmd_role_members(client, args)
    elif role_command == "add-member":
        return cmd_role_add_member(client, args)
    elif role_command == "remove-member":
        return cmd_role_remove_member(client, args)
    else:
        print(f"Unknown role command: {role_command}", file=sys.stderr)
        return 1


def cmd_role_create(client: APIClient, args: Any) -> int:
    """Create a role."""
    try:
        client.post(
            "/api/v1/admin/roles",
            json={
                "name": args.name,
                "permissions": args.permissions,
                "description": args.description,
            },
        )
        print(f"Role '{args.name}' created.")
        return 0
    except APIClientError as e:
        print(f"Failed to create role: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Failed to create role: {e}", file=sys.stderr)
        return 1


def cmd_role_list(client: APIClient, args: Any) -> int:
    """List roles."""
    try:
        result = client.get("/api/v1/roles")
        roles = result.get("roles", [])

        if not roles:
            print("No roles found.")
            return 0

        if getattr(args, "json", False):
            print(json.dumps(result, indent=2))
            return 0

        for role in roles:
            print(f"  {role['id']}: {role['name']} " f"({role['permissions']})")
        return 0
    except APIClientError as e:
        print(f"Failed to list roles: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Failed to list roles: {e}", file=sys.stderr)
        return 1


def _resolve_role_id(client: APIClient, role_ref: str) -> str:
    """Resolve a role reference: an int ID passes through, a name is looked
    up in GET /api/v1/roles and matched case-folded (ticket
    cli-role-name-and-comma-defects — the help advertises "Role ID or name"
    but the /roles/{role_id} path param is int-validated, so raw names died
    at 422). Case folding mirrors the server convention: RoleManager stores
    names lowercased and matches func.lower(Role.name) == name.lower()
    (core/iam/role_manager.py). Raises APIClientError naming the failed
    lookup — never a raw 422 dump.
    """
    try:
        int(role_ref)
        return role_ref
    except ValueError:
        pass
    target = role_ref.casefold()
    result = client.get("/api/v1/roles")
    for role in result.get("roles", []):
        if str(role.get("name", "")).casefold() == target:
            return str(role["id"])
    raise APIClientError(f"role '{role_ref}' not found — no name match in the role list (check `venya role list`)")


def cmd_role_get(client: APIClient, args: Any) -> int:
    """Get role details."""
    try:
        role_id = _resolve_role_id(client, args.role_id)
        result = client.get(f"/api/v1/roles/{role_id}")
        print(json.dumps(result, indent=2))
        return 0
    except APIClientError as e:
        print(f"Failed to get role: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Failed to get role: {e}", file=sys.stderr)
        return 1


def cmd_role_delete(client: APIClient, args: Any) -> int:
    """Delete a role."""
    try:
        role_id = _resolve_role_id(client, args.role_id)
        client.delete(f"/api/v1/admin/roles/{role_id}")
        print(f"Role '{args.role_id}' deleted.")
        return 0
    except APIClientError as e:
        print(f"Failed to delete role: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Failed to delete role: {e}", file=sys.stderr)
        return 1


def cmd_role_members(client: APIClient, args: Any) -> int:
    """List role members."""
    try:
        role_id = _resolve_role_id(client, args.role_id)
        result = client.get(f"/api/v1/roles/{role_id}/members")
        members = result.get("members", [])

        if not members:
            print("No members found.")
            return 0

        if getattr(args, "json", False):
            print(json.dumps(result, indent=2))
            return 0

        for member in members:
            print(f"  {member['user_id']}")
        return 0
    except APIClientError as e:
        print(f"Failed to list members: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Failed to list members: {e}", file=sys.stderr)
        return 1


def cmd_role_add_member(client: APIClient, args: Any) -> int:
    """Add user to role."""
    try:
        role_id = _resolve_role_id(client, args.role_id)
        client.post(
            f"/api/v1/admin/roles/{role_id}/members",
            json={"user_id": args.user_id},
        )
        print(f"User '{args.user_id}' added to role '{args.role_id}'.")
        return 0
    except APIClientError as e:
        print(f"Failed to add member: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Failed to add member: {e}", file=sys.stderr)
        return 1


def cmd_role_remove_member(client: APIClient, args: Any) -> int:
    """Remove user from role."""
    try:
        role_id = _resolve_role_id(client, args.role_id)
        client.delete(f"/api/v1/admin/roles/{quote(role_id, safe='')}/members/{quote(args.user_id, safe='')}")
        print(f"User '{args.user_id}' removed from role '{args.role_id}'.")
        return 0
    except APIClientError as e:
        print(f"Failed to remove member: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Failed to remove member: {e}", file=sys.stderr)
        return 1


def cmd_recovery(client: APIClient, args: Any) -> int:
    """Break-glass recovery."""
    try:
        client.post(
            "/api/v1/recovery",
            json={
                # #367: only the declared RecoveryRequest fields cross. The
                # former --force/--confirm local no-ops retired with #377.
                "code": args.code,
                "new_user_id": args.new_user_id,
            },
        )
        print("Recovery completed successfully.")
        return 0
    except APIClientError as e:
        print(f"Recovery failed: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Recovery failed: {e}", file=sys.stderr)
        return 1


def _resolve_run_executor_id(args: Any) -> str | None:
    """The executor a ``run`` targets: the ``--executor-id`` flag if given, else the
    ``executor_id`` key in ``executor.toml``, else nothing (#712 (a)).

    Nothing here invents a value. The former ``or "default"`` fallback sent a token no
    executor is registered under, so the command died at the server with an error that
    named neither the id nor where it came from; an operator mid-incident could not tell
    a missing flag from a missing executor. Returning None is the caller's cue to refuse
    at the client, before any network.

    A present-but-unreadable toml is a WARNING on stderr, never a silent "no id": the
    same posture ``_resolve_executor_ca_bundle`` takes for the bundle in that file.
    """
    selected = getattr(args, "executor_id", None)
    # MagicMock args in the sibling suites answer EVERY attribute; a non-str means
    # "flag not given", not "an id to send" (register guards the same way, #395).
    # A stray space around a typed id is a shell artifact, not a second executor, and
    # an all-whitespace id is an absent one — it must not become an empty URL segment.
    if isinstance(selected, str):
        selected = selected.strip()
        if selected:
            return selected
    path = Path(EXECUTOR_TOML_PATH)
    if not path.exists():
        return None
    try:
        import tomllib

        with open(path, "rb") as f:
            data = tomllib.load(f)
    except (OSError, ValueError) as e:
        print(f"WARNING: cannot read {path}: {e}", file=sys.stderr)
        return None
    value = data.get("executor_id") if isinstance(data, dict) else None
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _run_exit_code(exec_result: Any) -> int | str:
    """The exit code ``venya run`` may return, or the sentence naming why it may not.

    ``.get("exit_code", 0)`` read three different replies as one success: a reply with
    no ``exit_code`` field, a reply whose ``exit_code`` is null, and a reply whose code
    is real. The first two are "the executor reported nothing" — the run's outcome is
    unknown, and an unknown outcome must not become ``$?`` 0, because the caller's next
    action is decided by that value (#922 finding 13). A code outside 0..255 cannot
    reach ``sys.exit`` intact either: Python masks it modulo 256 (or raises), so 256
    would read as success. The gate therefore requires an ``int`` in 0..255 — ``bool``
    excluded, since JSON ``true`` is not an exit code — and returns the refusal sentence
    for everything else, naming the field and the value's class. A valid code passes
    through untouched: the CLI never second-guesses the code the executor reported.
    """
    if not isinstance(exec_result, dict) or "exit_code" not in exec_result:
        return (
            "Error: the executor's reply carried no exit_code field; venya run will not "
            "report an unreported code as a success — the run's outcome is unknown."
        )
    raw = exec_result["exit_code"]
    if raw is None:
        return (
            "Error: the executor's reply carried exit_code: null; the executor reported no "
            "code, which is not the same as reporting success — the run's outcome is unknown."
        )
    if isinstance(raw, bool) or not isinstance(raw, int):
        return (
            f"Error: exit_code in the executor's reply is {type(raw).__name__} "
            f"({repr(raw)[:120]}), not an int in 0..255; venya run will not guess what a "
            "non-code value meant."
        )
    if not 0 <= raw <= 255:
        return (
            f"Error: exit_code in the executor's reply is {raw}, outside 0..255; the shell "
            "masks or rejects such a value, so venya run will not return a code it cannot carry."
        )
    return raw


def cmd_run(client: APIClient, args: Any) -> int:
    """Execute a command via the executor with secret injection and output filtering.

    Flow:
        1. Authenticate (if not already)
        2. Resolve secrets for the command
        3. Create executor session
        4. Execute command via executor daemon API
        5. Display filtered output
    """
    command_args = getattr(args, "command_args", None)
    # argparse REMAINDER captures a leading `--` separator literally (verified
    # on CPython 3.14): strip exactly one so `venya run -- cmd...` sends
    # `cmd...`. A second `--` is the user's intended command token. The
    # captured separator broke validator ssh-shape recognition (false
    # 'Dangerous pattern' rejects) and sandbox execution (`sh -c "-- ..."` →
    # 127) — ticket command-validator-sudo-inconsistency. Any future
    # REMAINDER-based command needs the same strip (invariant lives here, not
    # in argparse).
    if command_args and command_args[0] == "--":
        command_args = command_args[1:]
    # The REMAINDER argv list posts AS a list (ticket execution-command-wire-
    # unstructured-string #322, ruling Q1=A1): argument boundaries ride the wire
    # as structured data. The #319 interim per-arg shlex.quote join is deleted —
    # quoting artifacts no longer enter the wire, audit, or the echo below.
    if not command_args:
        print("Error: command required", file=sys.stderr)
        return 1

    # The id is RESOLVED, never assumed (#712 (a)): flag > executor.toml > refuse.
    executor_id = _resolve_run_executor_id(args)
    if executor_id is None:
        print(
            f"Error: no executor id was configured: pass --executor-id or set executor_id in {EXECUTOR_TOML_PATH}",
            file=sys.stderr,
        )
        return 1

    # Step 1: Collect secret keys (server resolves and wraps them)
    secret_keys = getattr(args, "secrets", None) or []
    if not secret_keys:
        print("No secrets specified. Command will run without injected credentials.")

    # Step 2: Create executor session (keys only; server-side wrapping)
    try:
        session_result = client.post(
            "/api/v1/executors/sessions",
            json={
                "executor_id": executor_id,
                "secret_keys": secret_keys,
            },
        )
        session_id = session_result["session_id"]
        print(f"Session created: {session_id}")
    except APIClientError as e:
        print(f"Failed to create session on executor={executor_id}: {e}", file=sys.stderr)
        return 1

    # Step 3: Execute command via executor
    try:
        print(f"Executing: {shlex.join(command_args)}")
        exec_result = client.post(
            f"/api/v1/executors/{executor_id}/execute",
            json={
                "session_id": session_id,
                "command": command_args,
            },
            # Last-fuse read timeout (relay 300s < nginx 330s < 340s default):
            # a cold-sandbox run (~65s template pull) must not be abandoned
            # client-side while the server completes it — ticket
            # cli-execution-timeout-cold-start-default.
            timeout=execution_timeout(),
        )
        exit_code = _run_exit_code(exec_result)
        if isinstance(exit_code, str):
            # The refusal is a CLI error in its own sentence, on the operator's channel,
            # and it names the executor the way every failure path here does (#712 AC2).
            print(f"{exit_code} (executor={executor_id})", file=sys.stderr)
            return 1
        stdout = exec_result.get("stdout", "")
        stderr = exec_result.get("stderr", "")

        # Display filtered output
        if stdout:
            print(stdout, end="" if stdout.endswith("\n") else "\n")
        if stderr:
            print(stderr, end="" if stderr.endswith("\n") else "\n", file=sys.stderr)

        masked_count = exec_result.get("masked_count", 0)
        if masked_count > 0:
            print(f"\n({masked_count} secret(s) masked in output)", file=sys.stderr)

        # A refused egress is said in its own sentence, in the operator's own channel, and
        # the returned code below is left exactly as the client reported it: this is not a
        # place where venya second-guesses the caller's own exit code. The refusal arrives as
        # a completed HTTP 403 from the sandbox proxy, so a 0 here can mean "your client was
        # answered by the proxy" rather than "the destination answered".
        if exec_result.get("egress_denied"):
            denied_host = exec_result.get("egress_denied_host") or "a destination"
            print(
                f"\nvenya: egress to {denied_host} was refused by the sandbox policy, so this "
                f"run never reached it. The exit code below is your own client's answer to that "
                f"refusal, not a delivered request; the runtime's refusal record and the account "
                f"that can read it are named in the output above.",
                file=sys.stderr,
            )

        # The answer names the executor it ran on, echoed from the caller's own
        # configured id — never inferred from the command text (#712 AC5), the same
        # shape the merged MCP face prints at server.py `run_command` (#712).
        print(f"\nCommand exited with code: {exit_code} (executor={executor_id})")
        return exit_code
    except APIClientError as e:
        print(f"Execution failed on executor={executor_id}: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Execution failed on executor={executor_id}: {e}", file=sys.stderr)
        return 1


def _https_refusal(server_url: str, *, site: str, ticket: str, detail: str = "") -> str:
    """The ONE refusal wording for a non-https core URL, as a string.

    Split out of ``_require_https_server_url`` (#521) so the sites that cannot
    "print then ``return 1``" — the FIDO2 ceremony transport and the register
    verify call, which raise into an existing handler instead — reuse the SAME
    text instead of hand-copying it. One check, one wording, no variant.
    """
    suffix = f" — {detail}" if detail else ""
    return (
        f"Error: server URL must be https:// — got '{server_url}'. Plaintext http is "
        f"not supported for {site}{suffix} (ticket {ticket})."
    )


def _require_https_server_url(server_url: str, *, site: str, ticket: str, detail: str = "") -> bool:
    """One shared https:// scheme guard for every place the CLI dials a core URL.

    Plaintext http is REJECTED — never downgraded, never warned-and-continued. That
    is the ruling on ``sec-sweep-low-informational`` #17 (2026-09-21), which
    the executor heartbeat has carried since; the renew / register / setup /
    config-write sites are being brought onto the same rule rather than inventing
    one (#497 #506 #508 #509).

    The sanctioned ``VENYA_TLS_VERIFY=false`` knob is NOT consulted here: it means
    "distrust this certificate over https", never "no TLS", so it cannot re-open
    plaintext. The check runs on the RESOLVED URL, so no source of that URL
    (flag, env, config.json, executor.toml) escapes it.

    Returns True when the URL is usable. On failure prints the refusal (the exact
    wording class the heartbeat site pinned) and returns False, so the caller only
    has to ``return 1``.
    """
    if server_url.startswith("https://"):
        return True
    print(_https_refusal(server_url, site=site, ticket=ticket, detail=detail), file=sys.stderr)
    return False


# --- Admin certificate: read-local parse + the ONE expiry refusal wording (RF-8a) ---
#
# Rule (RF-8a): one helpful expiry refusal, and one read-local lifetime check. Both
# halves read ONE file — the admin CERTIFICATE — and never the private key, never the
# network. The wording lives here, beside `_https_refusal`, because one wording is
# reused rather than copied: `venya admin cert status` and the pre-dial guard in
# `APIClient._http` print the SAME sentence rather than hand-copying two variants
# that would rot apart, and a copied pair is how the two halves would drift. The
# refusal is advice; the decision stays on the core side of the dial.


def _admin_cert_info(cert: x509.Certificate) -> dict[str, Any]:
    """The lifetime/identity readout of a parsed admin certificate.

    Split out of `_parse_admin_cert` for RF-8b: a freshly minted certificate exists
    as PEM bytes in the handler's memory before it exists as a file, and the renewal
    printout has to read the SAME fields the core just signed. One parse path, two
    carriers — never a second implementation that can rot apart from the first.
    """
    from datetime import datetime

    now = datetime.now(UTC)
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    # Floor division keeps "42 minutes remaining" honest while those minutes are
    # actually still left; a cert with 90 seconds reports 1, not 2.
    minutes_remaining = int((not_after - now).total_seconds() // 60)
    delta = now - not_after
    expired = now > not_after
    future = now < not_before

    cn = "unknown"
    for attr in cert.subject:
        if attr.oid == x509.oid.NameOID.COMMON_NAME:
            cn = attr.value
            break

    # Canonical serial form — the value an operator pastes into
    # `venya admin revoke-admin-cert --serial`. core.utils.cert_serial.canonical_serial defines it;
    # the CLI is barred from importing core (tests/test_capability_isolation.py), so this package
    # keeps its own writer `_canonical_serial_text`, and the width rule lives in one place here
    # rather than in a repeated literal. Byte-identical to the admin mint print further down, which
    # calls the same function.
    serial_hex = _canonical_serial_text(cert.serial_number)

    return {
        "identity": cn,
        "serial": serial_hex,
        "subject": cert.subject.rfc4514_string(),
        "not_before": not_before,
        "not_after": not_after,
        "minutes_remaining": minutes_remaining,
        # Whole minutes PAST not_valid_after, ceiling so a cert that died 10 seconds
        # ago does not read as "0 minutes ago". Zero when not expired.
        "minutes_expired": int((delta.total_seconds() + 59) // 60) if expired else 0,
        # Whole minutes UNTIL not_valid_before, floored. Zero when already valid.
        "minutes_until_valid": int((not_before - now).total_seconds() // 60) if future else 0,
        "expired": expired,
        "not_yet_valid": future,
    }


def _parse_admin_cert(cert_path: str) -> dict[str, Any] | None:
    """Parse the admin certificate at `cert_path` and return its lifetime metadata.

    Mirrors the shape of `_parse_executor_cert` (read-local, parse, report) with
    MINUTES replacing DAYS: the short-lived admin cert can live about an hour, so a
    `days_remaining` figure rounds to 0 and tells the operator nothing (dossier §4.5,
    ruled). Returns None when the file is missing, unreadable or not a PEM
    certificate — the caller decides how loudly to be, and an unreadable file is NOT
    an expired file, so this helper never guesses at a validity window.

    Reads ONLY the certificate. The private key is never opened: `status` must work
    with the cert file alone, and a lifetime readout has no business touching key
    material (ruled zero-mutation half of RF-8a).
    """

    from cryptography.x509 import load_pem_x509_certificate

    path = Path(cert_path)
    if not path.is_file():
        return None

    try:
        cert = load_pem_x509_certificate(path.read_bytes())
    except Exception:
        return None

    return _admin_cert_info(cert)


def admin_cert_expiry_refusal(cert_path: str, *, site: str) -> str | None:
    """The ONE expiry-refusal sentence for the admin cert on disk, or None if usable.

    Built like `_https_refusal`: one wording, every caller reuses it. Returns the
    text when the certificate is past `not_valid_after` (EXPIRED) or before
    `not_valid_before` (NOT YET VALID) as measured on THIS workstation's clock, and
    None for everything else — including a file that cannot be parsed, because an
    unreadable certificate is not an expired one and the existing TLS load path is
    the honest place for THAT error to surface (never silenced, never invented here).

    Carries the six ruled properties of dossier §4.4:
    1. names `venya admin cert renew` — the exact command, not "refresh credentials";
    2. names the file, the instant in ISO-8601 with its offset, and how long ago;
    3. expired and not-yet-valid are DIFFERENT sentences with different repairs;
    4. says nothing about what the core thinks (the server's own window is wider by
       its clock-skew tolerance on purpose — §5.7; the CLI is advising, not deciding);
    5. this function only returns text — the caller routes it to stderr and exits
       non-zero, so a script's captured stdout never changes shape;
    6. it is a refusal, not a prompt: no question, no ceremony offer, no retry.
    """
    info = _parse_admin_cert(cert_path)
    if info is None:
        return None

    not_before = info["not_before"]
    not_after = info["not_after"]

    if info["expired"]:
        return (
            f"Error: the admin certificate at {cert_path} EXPIRED at {not_after.isoformat()} "
            f"({info['minutes_expired']} minutes ago by this workstation's clock) — refusing "
            f"{site} without contacting the core. Repair: run `venya admin cert renew`, then "
            "re-run this command. On Windows that ceremony opens only from an interactive "
            "desktop session, not from a remote or scheduled shell. Order matters: renew the "
            "pair BEFORE any passphrase guidance applies — while this certificate is expired "
            "the refusal happens before the key is presented, so the passphrase door is never "
            "reached and no passphrase variable can help yet. The ceremony is interactive on "
            "every platform: a security key and, when the key needs its PIN, a terminal to "
            "type the prompt into — on Linux and macOS that terminal must be attached, "
            "because a headless or piped shell stops at 'No TTY available — cannot "
            "prompt for PIN.'"
        )

    if info["not_yet_valid"]:
        return (
            f"Error: the admin certificate at {cert_path} is NOT YET VALID — it becomes valid "
            f"at {not_before.isoformat()}, {info['minutes_until_valid']} minutes from now on "
            "this workstation's clock — refusing "
            f"{site} without contacting the core. A freshly minted certificate that is 'not yet "
            "valid' locally almost always means CLOCK SKEW: fix the clock (NTP sync) FIRST; the "
            "core judges the window by its own clock. Only once the clock is right, if this is "
            "the wrong certificate, run `venya admin cert renew`."
        )

    return None


def cmd_admin_cert_status(args: Any) -> int:
    """`venya admin cert status` — the readable lifetime of the local admin certificate.

    Dossier §4.5 (ruled addition to ruling 4b): a headless job must be able to
    pre-flight its own credential without hiding a ceremony inside the check. So this
    command reads ONE file — the admin CERTIFICATE named by ``--cert-path`` or
    ``VENYA_ADMIN_CERT`` — prints its remaining lifetime in MINUTES (the ruled unit: at
    short-cert lifetimes a `days` figure rounds to 0 and lies), and stops.

    Zero mutation, stated as three things the code never does: no HTTP request of any
    kind (the caller dispatches this BEFORE an APIClient exists — see the gate in
    ``run_command``), no FIDO2 ceremony, and no read of the private key. That last one
    is why the command works with ``VENYA_ADMIN_KEY`` unset, which is also the shape a
    locked-out operator is in: the key may be present, absent or on another machine,
    and the lifetime readout must not care.

    Three answers, per the ruled three-answers law:
      * no readable certificate -> say so, name the mint/renew path, exit non-zero;
      * readable but dying inside ``--within MINUTES`` -> "renew before starting", exit 0
        (an advisory is information, not a failure);
      * readable and comfortably valid -> print the lifetime, exit 0.
    A certificate already OUTSIDE its validity window is the first case wearing the
    second one's clothes: it prints the ONE refusal wording and exits non-zero.

    Honesty clause: every number here is computed against THIS workstation's clock, and
    the core is the authority on the real window (§5). The output says so in one line
    rather than lecturing, and a future-dated certificate is labelled as likely clock
    skew instead of printing a silently negative lifetime.

    Windows carrier line: on Windows the renew ceremony this command points at opens
    only from an interactive desktop session, not from a remote or scheduled shell.
    """
    cert_path = getattr(args, "cert_path", None) or os.environ.get("VENYA_ADMIN_CERT")
    within = getattr(args, "within", None)

    if within is not None and within < 0:
        print(
            f"Error: --within must be a non-negative number of minutes (got {within}).",
            file=sys.stderr,
        )
        return 1

    if not cert_path:
        print(
            "Error: no admin certificate to read — pass --cert-path or set VENYA_ADMIN_CERT. "
            "Repair: mint/renew one with `venya admin cert renew` (or the workstation mint path "
            "in the installer banner), then re-run this command.",
            file=sys.stderr,
        )
        return 1

    info = _parse_admin_cert(cert_path)
    if info is None:
        print(
            f"Error: no admin certificate readable at {cert_path} — the file is missing, empty "
            "or not a PEM certificate. Repair: run `venya admin cert renew`, or point "
            "VENYA_ADMIN_CERT at the certificate this workstation actually holds.",
            file=sys.stderr,
        )
        return 1

    refusal = admin_cert_expiry_refusal(cert_path, site="the certificate readout")
    if refusal is not None:
        # Expired / not-yet-valid: the ONE wording, on stderr, stdout left clean, and
        # still no network. Same sentence the pre-dial guard prints.
        print(refusal, file=sys.stderr)
        return 1

    print("Admin certificate")
    print(f"  File:             {cert_path}")
    print(f"  Identity:         {info['identity']}")
    print(f"  Serial:           {info['serial']}")
    print(f"  Subject:          {info['subject']}")
    print(f"  Valid from:       {info['not_before'].isoformat()}")
    print(f"  Expires:          {info['not_after'].isoformat()}")
    print(f"  Minutes remaining: {info['minutes_remaining']}")
    print("  Clock:            local — computed on this workstation's clock, not the core's")

    if within is not None and info["minutes_remaining"] < within:
        print(
            f"  ADVISORY: fewer than {within} minutes left — run `venya admin cert renew` "
            "before starting the job. (Advisory only: exit code is unchanged.)",
            file=sys.stderr,
        )
    print("  STATUS: OK")
    return 0


# --- RF-8b: the CSR curve list the admin CA accepts, mirrored for the client side ---
#
# `packages/server/src/server/ca.py::ACCEPTED_CSR_CURVE_LABELS` is the authority and
# `accepted_csr_curve_names()` is its reader. The CLI package is standalone (it must
# not import `server` — tests/test_capability_isolation.py keeps it that way), so the
# names are repeated HERE on purpose, exactly as the canonical-serial literal above is
# repeated, and a CLI test asserts this tuple against the server function so the two
# can never rot apart silently.
ADMIN_CSR_CURVE_NAMES: tuple[str, ...] = ("secp256r1", "secp384r1", "secp521r1")


# --- #893: the curve this CLI's own keygens mint on, mirrored from the policy authority ---
#
# `packages/core/src/core/utils/algorithm_policy.py::MINT_CURVE_NAME` is the authority for the
# curve every product keypair is built on. The CLI package is standalone and may not import
# core (tests/test_capability_isolation.py::test_no_core_imports_in_source keeps it so), so
# the name is repeated HERE on purpose, exactly as ADMIN_CSR_CURVE_NAMES above is, and a CLI
# cell asserts this mirror against the authority so the two can never rot apart silently.
# The five keygens in this file ask `_mint_curve()` instead of naming a curve: when the
# policy names another curve, the parity cell is RED and this mirror + the resolver move in
# ONE place — the proven exit path a default flip needs, instead of five literals scattered
# through this file (the bypass class #893 routes).
_MINT_CURVE_NAME: str = (
    "secp384r1"  # #891: the mirror moved with the policy flip (R-3283 D1, P-384 interim); the 893 parity cell holds the two equal.
)

#: name → constructor for the curves the product mints on — the CLI's copy of the policy's
#: CURVE_OBJECTS, kept to the accepted family. A name outside it raises; guessing is refused.
_MINT_CURVE_CONSTRUCTORS: dict[str, type[ec.EllipticCurve]] = {
    "secp256r1": ec.SECP256R1,
    "secp384r1": ec.SECP384R1,
    "secp521r1": ec.SECP521R1,
}


def _mint_curve() -> ec.EllipticCurve:
    """The curve object this CLI mints keypairs on: the mirrored name, resolved here.

    The policy module's own rule for a name it does not carry — raise, never fall back —
    kept here so the mirror cannot widen silently.
    """
    try:
        return _MINT_CURVE_CONSTRUCTORS[_MINT_CURVE_NAME]()
    except KeyError:
        raise ValueError(
            f"curve {_MINT_CURVE_NAME!r} has no entry in the CLI's mint-curve resolver; "
            "add it there — refusing to pick a curve nobody chose"
        ) from None


#: bit size per mint-curve name — the policy's own ``CURVE_BASE_SIZE_BITS`` shape, kept to the
#: accepted family. The mint prints derive their displayed curve from this map, so the words an
#: operator reads cannot drift from the curve ``_mint_curve()`` resolves (refs #893 AC3).
_MINT_CURVE_DISPLAY_BITS: dict[str, int] = {"secp256r1": 256, "secp384r1": 384, "secp521r1": 521}


def _mint_curve_display() -> str:
    """The curve name the mint prints show the operator, e.g. ``P-384``.

    Derived from ``_MINT_CURVE_NAME`` — the mirror of the policy authority — so the print always
    names the curve the key is actually generated on. A name with no bit-size entry is returned
    verbatim: the print never guesses a digit (refs #893 AC3).
    """
    bits = _MINT_CURVE_DISPLAY_BITS.get(_MINT_CURVE_NAME)
    return f"P-{bits}" if bits is not None else _MINT_CURVE_NAME


#: The admin mint gate's first words, raised core-side by ``server.ca.ADMIN_MINT_REFUSAL_MARKER`` and
#: relayed verbatim in this error text. The CLI cannot import the server, so the literal is carried
#: twice and pinned by cells on both faces: `tests/test_admin_cert_renew_mint_gate_846.py` here,
#: `tests/test_mint_gate_revocation_record_846.py` there.
_ADMIN_MINT_REFUSAL_MARKER = "Admin mint refused:"


def cmd_admin_cert_renew(client: APIClient, args: Any) -> int:
    """`venya admin cert renew` — mint a fresh short-lived admin certificate (RF-8b).

    What it does: generate an ECDSA keypair on the policy mint curve HERE, send only the CSR, and write
    the returned certificate plus the brand-new private key atomically to the paths
    the operator named. The private key never leaves this workstation and never comes
    back down the wire — `routes/admin_certs.py::sign_admin_csr`: "No private key is
    returned, and none is generated here — the keypair lives on the workstation".

    Two halves of the auth posture, both load-bearing:

    1. SESSION, NOT CERTIFICATE. The mint route refuses a certificate-shaped caller
       (RF-6 §2.2 makes the caller's existing admin certificate "not an option") and
       runs on a login session plus one spent elevation ceremony. So renew requires a
       session bearer before it touches the network — `run_command` narrows the
       headless admin-mTLS exemption for this subcommand, and that is what puts the
       bearer in place — and a renewal with no session is refused LOUDLY here rather
       than shipped as a request the core would only 403.
    2. NOTHING TO PRESENT. The transport is rebuilt without the admin pair
       (`APIClient.use_session_only_transport`), because the old leaf is not a
       credential this request can use — and when the operator renews precisely
       because that leaf expired, presenting it is what the RF-8a dial guard exists to
       refuse. Not presenting it is the answer that works whichever way the forwarded
       certificate check falls.

    Output discipline is RF-8a's: the readout on stdout ending `STATUS: OK`, every
    refusal on stderr with a non-zero code, and no private key material in either. The
    key is written ENCRYPTED with `VENYA_ADMIN_CA_KEY_PASSPHRASE` (#547a — ruled that
    the passphrase requirement extends to the admin's private key), and both the
    refusal and the success readout say so plainly. The dial that presents the pair opens
    that encrypted key with the same variable (#565 Part B), so a renewed pair is usable
    for admin mTLS wherever the variable is set.
    """
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    cert_path = getattr(args, "cert_path", None) or os.environ.get("VENYA_ADMIN_CERT")
    key_path = getattr(args, "key_path", None) or os.environ.get("VENYA_ADMIN_KEY")

    # Refusal order is the cheap one: nothing below this block opens a connection or
    # asks anyone to touch a security key.
    if not cert_path or not key_path:
        missing = "--cert-path / VENYA_ADMIN_CERT" if not cert_path else "--key-path / VENYA_ADMIN_KEY"
        print(
            f"Error: renew has nowhere to write — {missing} is not set, and this command needs "
            "BOTH output paths named together: --cert-path (or VENYA_ADMIN_CERT) for the "
            "certificate AND --key-path (or VENYA_ADMIN_KEY) for the private key. Nothing "
            "was minted, no request was sent and no ceremony was asked for.",
            file=sys.stderr,
        )
        return 1

    if not client.config.access_token:
        print(
            "Error: `venya admin cert renew` needs a login session, not an admin "
            "certificate — no session bearer is available, so nothing was sent and "
            "the security key was not asked for. Repair: run `venya login`, then "
            "re-run this command.",
            file=sys.stderr,
        )
        return 1

    # #547a: the key this command writes IS an admin private key, so it carries the
    # requirement #547 put on the CA key. It is checked HERE, ahead of the elevation
    # ceremony and the mint: burning a key touch to obtain a certificate this
    # workstation is not allowed to store would be the worse outcome, and nothing
    # below this line runs without the passphrase. (Stated precisely: the session
    # ceremony `run_command` may already have walked is RF-8b's shape, unchanged; the
    # elevation ceremony, the mint and every write are what this guard withholds.)
    leaf_passphrase = _admin_leaf_key_passphrase_or_none()
    if leaf_passphrase is None:
        print(_admin_leaf_key_no_passphrase_refusal("venya admin cert renew"), file=sys.stderr)
        return 1
    # #573: same floor on the same variable, asked before the elevation ceremony and
    # before the mint writes anything — nothing has been written at this point, so the
    # write-side sentence is true here too.
    if _passphrase_is_below_floor(leaf_passphrase):
        print(_short_passphrase_refusal("VENYA_ADMIN_CA_KEY_PASSPHRASE"), file=sys.stderr)
        return 1

    private_key: Any = None
    try:
        # Half 2, set BEFORE the first dial: the elevation calls ride this same
        # client, and none of them may carry the old pair.
        client.use_session_only_transport()

        print(f"Generating ECDSA {_mint_curve_display()} keypair on this workstation...")
        private_key = ec.generate_private_key(_mint_curve())

        # The subject is built plainly and claims NO identity — sign_admin_csr
        # discards every attribute of it and rebuilds the subject from the
        # server-derived session identity, so anything asserted here would be
        # theatre. The only thing the mint takes from the request is the public key.
        subject = x509.Name(
            [
                x509.NameAttribute(x509.oid.NameOID.ORGANIZATION_NAME, "Venya"),
                x509.NameAttribute(x509.oid.NameOID.ORGANIZATIONAL_UNIT_NAME, "admin-cert-renew"),
            ]
        )
        csr = x509.CertificateSigningRequestBuilder().subject_name(subject).sign(private_key, hashes.SHA256())
        csr_pem = csr.public_bytes(serialization.Encoding.PEM).decode()

        # Validate what we built, before any ceremony is spent. The server refuses a
        # bad curve as a 400 WITHOUT burning the elevation token, so a typo never
        # costs the operator a touch there — but sending a CSR that cannot be signed
        # would still make them touch the key for a request that must fail.
        from cryptography.hazmat.primitives.asymmetric import ec as ec_types

        reparsed = x509.load_pem_x509_csr(csr_pem.encode())
        public_key = reparsed.public_key()
        if not isinstance(public_key, ec_types.EllipticCurvePublicKey):
            print(
                f"Error: the CSR this workstation built is not an EC key ({type(public_key).__name__}) "
                "— nothing was sent. That is a defect in the renew path, not in your key.",
                file=sys.stderr,
            )
            return 1
        if public_key.curve.name not in ADMIN_CSR_CURVE_NAMES:
            print(
                f"Error: the CSR curve {public_key.curve.name!r} is not one the admin CA accepts "
                f"({', '.join(ADMIN_CSR_CURVE_NAMES)}) — nothing was sent and no ceremony was asked for.",
                file=sys.stderr,
            )
            return 1

        # One elevation ceremony, then exactly ONE mint request. The token is spent
        # mid-handler server-side, so a spent token is never re-presented: any retry
        # re-runs _elevate or refuses.
        refusal = _headless_pin_ceremony_refusal(client)
        if refusal:
            print(refusal, file=sys.stderr)
            return 1
        print("Authenticating with security key for elevation...")
        hint = _win_ceremony_hint("assertion")
        if hint:
            print(hint)
        elevation_token = _elevate(client)

        result = client.post(
            "/api/v1/admin/certs/issue",
            json={"csr_pem": csr_pem},
            extra_headers={"X-Elevation-Token": elevation_token},
        )
        cert_pem = result.get("certificate_pem") or ""
        if not cert_pem.strip():
            print(
                "Renewal failed: the core returned no certificate, so nothing was written. "
                "The existing certificate is untouched.",
                file=sys.stderr,
            )
            return 1

        # The window is read back off the certificate the core signed — the core's
        # clock is the authority, never a local `now + lifetime` computation.
        issued = x509.load_pem_x509_certificate(cert_pem.encode())
        info = _admin_cert_info(issued)
    except APIClientError as e:
        # APIClientAuthenticationError is a subclass, so both shapes land here. The
        # server's own wording is the useful half ("requires a login session", "one
        # touch mints one certificate"), so it is relayed verbatim, then the repair.
        print(f"Renewal failed: {e}", file=sys.stderr)
        if _ADMIN_MINT_REFUSAL_MARKER in str(e):
            # iid 846 (R-3199): the core refused to mint under a name its durable revocation record
            # still holds. The login repair below answers a different fault, and sending an operator to
            # it would make a refused renewal a quiet lockout (iid 762) — so the core's own sentence
            # stands, with the pair's position added: nothing moved, and asking again changes nothing.
            print(
                "Nothing was written and the existing certificate is untouched: it is the identity, not "
                "the session or the security key, that the core refused. Re-running this command under "
                "the same identity before the expiry named above answers the same way; waiting is not "
                "the only exit — an operator can restore the name early with "
                "`venya admin cert restore-name --identity <identity>`, "
                "which spends its own ceremony and leaves the revoked certificate revoked.",
                file=sys.stderr,
            )
            return 1
        print(
            "Repair: run `venya login`, then re-run `venya admin cert renew`. Nothing "
            "was written and the existing certificate is untouched.",
            file=sys.stderr,
        )
        return 1
    except Exception as e:
        print(f"Renewal failed: {e}", file=sys.stderr)
        return 1

    # Write AFTER success, atomically: staged random-name temps, fchmod pinned at the
    # write, os.replace into place, every temp unlinked on any abort (the #476 shape —
    # a non-OSError abort must not leave staged plaintext key material behind either).
    # Modes: key 0600 is the installer's own admin.key posture (install-venya-core.sh,
    # the admin pair) and cert 0644 is the #376/#388 pinned posture for public
    # material. This command never deletes, revokes or otherwise touches the OLD pair.
    key_tmp: str | None = None
    cert_tmp: str | None = None
    try:
        key_dir = Path(key_path).parent
        key_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        ensure_secret_dir(key_dir)
        cert_dir = Path(cert_path).parent
        cert_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        ensure_secret_dir(cert_dir)

        key_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            # #547a: encrypted at rest — PKCS8 + BestAvailableEncryption, the exact
            # scheme `admin init-admin-ca` ships. Before this the renew path wrote
            # NoEncryption(): an admin private key in the clear on the workstation.
            encryption_algorithm=BestAvailableEncryption(leaf_passphrase.encode("utf-8")),
        )
        with tempfile.NamedTemporaryFile(dir=key_dir, prefix=".venya-key-", delete=False) as fd:
            key_tmp = fd.name
            fd.write(key_pem)
            fd.flush()
            os.fchmod(fd.fileno(), 0o600)
        os.replace(key_tmp, key_path)
        key_tmp = None

        with tempfile.NamedTemporaryFile(dir=cert_dir, prefix=".venya-cert-", suffix=".pem", delete=False) as fd:
            cert_tmp = fd.name
            fd.write(cert_pem.encode())
            fd.flush()
            os.fchmod(fd.fileno(), 0o644)
        os.replace(cert_tmp, cert_path)
        cert_tmp = None
    except OSError as e:
        for leftover in (key_tmp, cert_tmp):
            if leftover is not None:
                try:
                    os.unlink(leftover)
                except OSError:
                    pass
        # A minted certificate is not something to discard quietly, and claiming it is
        # installed when it is not would be worse. Both facts get said.
        print(
            f"Renewal: the core MINTED the certificate, but it could not be written: {e}",
            file=sys.stderr,
        )
        print(
            f"  Serial:   {info['serial']}\n"
            f"  Expires:  {info['not_after'].isoformat()}\n"
            f"  That mint is valid to the instant above; point --cert-path and --key-path "
            "at a writable location and re-run to store one (a fresh ceremony will be "
            "asked for). The existing certificate is untouched.",
            file=sys.stderr,
        )
        return 1
    except BaseException:
        for leftover in (key_tmp, cert_tmp):
            if leftover is not None:
                try:
                    os.unlink(leftover)
                except OSError:
                    pass
        raise

    print("Admin certificate renewed")
    print(f"  Certificate:      {cert_path}")
    print(f"  Private key:      {key_path} (permissions: 600)")
    print(f"  Identity:         {info['identity']}")
    print(f"  Serial:           {info['serial']}")
    print(f"  Subject:          {info['subject']}")
    print(f"  Valid from:       {info['not_before'].isoformat()}")
    print(f"  Expires:          {info['not_after'].isoformat()}")
    print(f"  Minutes remaining: {info['minutes_remaining']}")
    print("  Clock:            local — computed on this workstation's clock, not the core's")
    # Leg 1361 (1B): the sixty-minute human-plane surprise is stated HERE, where an
    # operator first meets it, not buried in a runbook paragraph.
    print("  Note:             this credential is short-lived by design; renew takes one ceremony.")
    print("  Note:             renew is not a revoke — the previous certificate was not revoked.")
    print(_admin_leaf_key_encrypted_notice(Path(key_path)))
    print("  STATUS: OK")
    return 0


def cmd_admin_cert_restore_name(client: APIClient, args: Any) -> int:
    """`venya admin cert restore-name` — re-admit a revoked name to the mint door (`iid 846`).

    What it costs, said before it dials (the ticket-764 idiom): one security-key ceremony, and one
    durable-record release line for every unexpired revocation the name holds on this core. What it does
    not do, said because guessing wrong costs an operator an incident: it never un-revokes a certificate,
    never reads or writes the allow-list, and never mints. After a restore the NAME can mint again; the
    credential that was revoked stays refused at admission on its serial, until it is re-minted.
    """
    identity = (getattr(args, "identity", None) or "").strip()
    if not identity:
        print(
            "Restore-name needs an identity to restore — an empty name releases nothing.\n"
            "Usage: venya admin cert restore-name --identity <admin identity>",
            file=sys.stderr,
        )
        return 1
    try:
        print(
            f"Restoring {identity!r} spends one security-key ceremony and releases that name on this "
            "core's mint door. The revoked certificates stay revoked; only a new mint is affected."
        )
        hint = _win_ceremony_hint("assertion")
        if hint:
            print(hint)
        elevation_token = _elevate(client)
        result = client.post(
            "/api/v1/admin/certs/restore-name",
            json={"identity": identity},
            extra_headers={"X-Elevation-Token": elevation_token},
        )
    except APIClientError as e:
        print(f"Restore failed: {e}", file=sys.stderr)
        print(
            "Nothing was released: the name is still held by the record, and the certificate that was "
            "revoked is still refused. Repair the fault the sentence above names, then re-run this "
            "command — no other path releases a name.",
            file=sys.stderr,
        )
        return 1
    count = result.get("released_count") or 0
    if not count:
        print(
            f"Nothing to restore: {identity!r} holds no unexpired revocation in this core's durable "
            "record, so the mint door already admits it."
        )
        return 0
    serials = ", ".join(result.get("serials") or [])
    print(
        f"Restored {identity!r}: {count} revocation record {'entry' if count == 1 else 'entries'} released "
        f"(serials {serials}), valid until {result.get('restored_at')}. The name can mint again now; the "
        "certificates named above remain revoked and are still refused at admission."
    )
    return 0


def cmd_admin_cert(client: APIClient, args: Any) -> int:
    """`venya admin cert ...` dispatch — `status` (RF-8a) and `renew` (RF-8b).

    `status` is normally served by the read-local gate at the head of `run_command`
    and never reaches here; this branch exists so a direct dispatch answers with the
    command name rather than "Unknown admin command". `renew` deliberately does NOT
    join that gate: it needs the network and the ceremony, so it rides the ordinary
    dispatch below, after the client exists.
    """
    cert_command = getattr(args, "admin_cert_command", None)
    if cert_command == "status":
        return cmd_admin_cert_status(args)
    if cert_command == "renew":
        return cmd_admin_cert_renew(client, args)
    if cert_command == "restore-name":
        return cmd_admin_cert_restore_name(client, args)
    if cert_command is None:
        print("Error: admin cert subcommand required (status, renew, restore-name)", file=sys.stderr)
        return 1
    print(
        f"Unknown admin cert command: {cert_command} (implemented: status, renew, restore-name)",
        file=sys.stderr,
    )
    return 1


def cmd_setup(client: APIClient, args: Any) -> int:
    """Save the server URL and install the core's CA certificate.

    Workstation bootstrap in one command: normalize <corename> to an https
    URL, save it, fetch /.well-known/venya-ca.crt, validate it as X.509 PEM,
    and write it beside config.json as ca.crt (0600, atomic). APIClient and
    Fido2Auth then verify core TLS against it automatically — no
    SSL_CERT_FILE incantation needed for any later command.

    An explicit http:// URL is REFUSED before anything is written (#497): the
    fetched bytes become the trust anchor every later call verifies against, so
    a plaintext answer from an on-path adversary would be installed as the CA.
    Normalization is fills-only (#544): a bare hostname gets the https:// fill;
    a value that already carries ANY scheme reaches the shared guard verbatim,
    so an uppercase HTTP:// is refused, never massaged into a written value.

    The fetch is a scoped, unverified GET (trust-on-first-use): the cert it
    returns becomes the verification anchor, and its subject + SHA-256
    fingerprint are printed so the operator can confirm them out-of-band.
    No subsequent call reuses that unverified client.
    """
    core = args.corename
    if "://" not in core:
        core = "https://" + core
    # #497, now on the shared guard: the fetched bytes become this workstation's
    # trust anchor, so a plaintext answer from an on-path adversary would be
    # installed as the CA. Fills-only rule above (#544), same as set-server
    # (#509) and register (#508): only a schemeless answer gets https://; any
    # value that already carries a scheme reaches the guard verbatim.
    if not _require_https_server_url(
        core,
        site="venya setup",
        ticket="cli-setup-ca-fetch-plaintext-http",
        detail="the fetched certificate is installed as this workstation's trust anchor",
    ):
        return 1
    client.config.server_url = core

    url = f"{core}/.well-known/venya-ca.crt"
    try:
        resp = httpx2.get(url, verify=False, timeout=5.0)  # nosec B403 -- scoped TOFU bootstrap; see docstring
    except httpx2.HTTPError as e:
        # #633: a name that does not resolve on this workstation never reaches the
        # network, so "cannot fetch" sends the operator hunting for routing instead
        # of the one missing hosts line. Only the gaierror class is re-worded; every
        # other transport fault keeps this sentence verbatim (paired negatives).
        print(
            f"setup incomplete: {dial_failure_text(e, url=url, default=f'cannot fetch CA certificate from {url}: {e}')}",
            file=sys.stderr,
        )
        print(f"Server URL saved: {core} — re-run 'venya setup {args.corename}' to retry", file=sys.stderr)
        return 1
    if resp.status_code == 404:
        print(f"setup incomplete: {url} not found — is {core} a venya core?", file=sys.stderr)
        return 1
    if resp.status_code != 200:
        print(f"setup incomplete: GET {url} returned HTTP {resp.status_code}", file=sys.stderr)
        return 1

    try:
        cert = x509.load_pem_x509_certificate(resp.content)
    except ValueError:
        print(f"setup incomplete: response from {url} is not a PEM X.509 certificate", file=sys.stderr)
        return 1

    fingerprint = cert.fingerprint(hashes.SHA256()).hex()
    if args.ca_sha256 is not None:
        # Normalize colons/spaces/case; anything else is a mismatch (fail loud).
        pin = "".join(args.ca_sha256.split()).replace(":", "").lower()
        if pin != fingerprint:
            # #788: the refusal names both computations, because the pin that fails
            # here is almost always the sha256sum of the PEM file, not the
            # certificate fingerprint the flag consumes.
            print(
                f"setup incomplete: CA fingerprint mismatch — the pin must be the certificate "
                f"fingerprint (SHA-256 of the DER encoding), not the sha256sum of the PEM file; "
                f"pin {pin}, fetched certificate fingerprint (SHA-256 of DER) {fingerprint}; nothing written",
                file=sys.stderr,
            )
            return 1

    ca_path = client.config.ca_path
    try:
        # Pinned secret-dir idiom (#376 D-3): mode=0o700 at create +
        # ensure_secret_dir for pre-existing dirs — matching every sibling
        # CLI secret-dir site.
        ca_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        ensure_secret_dir(ca_path.parent)
        tmp_path: str | None = None
        try:
            with tempfile.NamedTemporaryFile(dir=ca_path.parent, prefix=".venya-ca-", delete=False) as fd:
                tmp_path = fd.name
                fd.write(resp.content)
                fd.flush()
                os.fchmod(fd.fileno(), 0o600)
            os.replace(tmp_path, ca_path)
        except BaseException:
            if tmp_path is not None:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
            raise
    except OSError as e:
        print(f"setup incomplete: cannot write {ca_path}: {e}", file=sys.stderr)
        return 1

    print(f"Server URL saved: {core}")
    print(f"CA certificate subject: {cert.subject}")
    print(f"CA certificate fingerprint (SHA-256 of DER): {fingerprint}")
    print(f"CA certificate saved to: {ca_path}")
    print(
        "Next: run 'venya init <user-id>' to bootstrap the core (or 'venya login <user-id>' if it is already initialized)."
    )
    return 0


def cmd_config(client: APIClient, args: Any) -> int:
    """Manage CLI configuration."""
    config_command = getattr(args, "config_command", None)
    if config_command is None:
        print("Error: config subcommand required (show, set-server, clear-token)", file=sys.stderr)
        return 1

    if config_command == "show":
        return cmd_config_show(client)
    elif config_command == "set-server":
        return cmd_config_set_server(client, args)
    elif config_command == "clear-token":
        return cmd_config_clear_token(client)
    else:
        print(f"Unknown config command: {config_command}", file=sys.stderr)
        return 1


def cmd_config_show(client: APIClient) -> int:
    """Show current configuration.

    #247 / AC1, AC3: the resolved config path is named in every row, and a path the
    operator NAMED that read as nothing is answered with the path and the cause and with
    NO server URL line at all — a value the CLI invented must not be printed in the voice
    of configuration, and rc stays non-zero. When the CLI legitimately continues, the
    default is marked as a default. Nothing here dials, and no verb that WRITES a config
    (`init`, `setup`, `config set-server`, a fresh role dir) passes through this refusal,
    so the repair the error line points at is never blocked by it.
    """
    config = client.config
    # isinstance, not truthiness: a command body handed an injected client object must not
    # have a mock's attribute printed as the operator's config error.
    problem = config.source_error if isinstance(config.source_error, str) else None
    if problem:
        print(f"Error: {problem}", file=sys.stderr)
        print(f"  Config File: {config.config_file}")
        return 1
    if config.server_url != DEFAULT_SERVER_URL:
        source_note = ""
    elif config.read:
        source_note = " (built-in default — the config file sets no server URL)"
    else:
        source_note = " (built-in default — no config file read)"
    print("Venya CLI Configuration:")
    print(f"  Server URL: {config.server_url}{source_note}")
    if config.access_token:
        # #776 AC2: this line used to name the execute verb as the refresh path;
        # refresh is transparent (401-then-retry), so state the real mechanism.
        print("  Access Token: [set] (refreshed automatically on the next call)")
    else:
        # #776 AC3: a machine that has never logged in gets the mint verb too.
        print("  Access Token: [not set] — run `venya login <user-id>` to mint one (security-key ceremony)")
    ca_path = config.ca_path
    if ca_path.exists():
        try:
            cert = x509.load_pem_x509_certificate(ca_path.read_bytes())
            # #788: the full value, not a 16-char prefix — the operator can feed it
            # straight to `venya setup --ca-sha256` — and the row names the computation.
            ca_fingerprint = cert.fingerprint(hashes.SHA256()).hex()
            print(f"  CA: {ca_path} [certificate fingerprint (SHA-256 of DER): {ca_fingerprint}]")
        except (ValueError, OSError):
            print(f"  CA: {ca_path} [unreadable]")
    else:
        print("  CA: [not set]")
    print(f"  Config File: {config.config_file}")
    return 1 if problem else 0


def cmd_config_set_server(client: APIClient, args: Any) -> int:
    """Set the server URL.

    #509: the value written here becomes the ``base_url`` every later API call
    dials (bearer tokens, session material, secret payloads), so an explicit
    plaintext scheme is REFUSED at this counter BEFORE any write — the shared
    guard, not a hand-copied fifth check. A bare hostname still normalizes to
    ``https://`` and persists; an explicit scheme is never rewritten (no
    upgrade, no downgrade), so ``http://`` and ``HTTP://`` both fall to the
    guard's case-sensitive https whitelist and fail closed. No ``--force``
    escape, no dev opt-out (AC3); the ``VENYA_TLS_VERIFY`` knob means
    "distrust this certificate over https", never "no TLS", and is not
    consulted here.
    """
    url = args.url
    # Same normalization rule the register site (#508) uses: anything WITHOUT a
    # scheme means https; anything WITH one reaches the guard verbatim, so an
    # uppercase ``HTTP://`` can no longer be massaged into a written value.
    if "://" not in url:
        url = "https://" + url
    if not _require_https_server_url(
        url,
        site="venya config set-server",
        ticket="config-set-server-accepts-plaintext-url",
        detail="every later API call dials the value this command writes",
    ):
        return 1
    client.config.server_url = url
    print(f"Server URL set to: {url}")
    return 0


def cmd_config_clear_token(client: APIClient) -> int:
    """Clear stored access token."""
    client.config.access_token = None
    print("Access token cleared. Re-authentication required.")
    return 0


def cmd_credential(client: APIClient, args: Any) -> int:
    """Credential management operations."""
    cred_command = getattr(args, "credential_command", None)
    if cred_command is None:
        print("Error: credential subcommand required (list, add, remove)", file=sys.stderr)
        return 1

    if cred_command == "list":
        return cmd_credential_list(client, args)
    elif cred_command == "add":
        return cmd_credential_add(client, args)
    elif cred_command == "remove":
        return cmd_credential_remove(client, args)
    else:
        print(f"Unknown credential command: {cred_command}", file=sys.stderr)
        return 1


def cmd_credential_list(client: APIClient, args: Any) -> int:
    """List own credentials."""
    try:
        result = client.get("/api/v1/credentials")
        credentials = result.get("credentials", [])

        if not credentials:
            print("No credentials found.")
            return 0

        if getattr(args, "json", False):
            print(json.dumps(result, indent=2))
            return 0

        headers = ["ID", "LABEL", "CREATED_AT", "LAST_USED_AT"]
        rows = []
        for c in credentials:
            rows.append(
                [
                    # Server returns the DB id as int; table cells must be str
                    # before the len() width pass below (TypeError otherwise —
                    # found physically on Windows, broken on every platform).
                    str(c.get("id", "")),
                    str(c.get("label") or "-"),
                    str(c.get("created_at") or "-"),
                    str(c.get("last_used_at") or "-"),
                ]
            )

        widths = [len(h) for h in headers]
        for row in rows:
            for i, cell in enumerate(row):
                widths[i] = max(widths[i], len(cell))

        fmt = "  ".join(f"{{:<{w}}}" for w in widths)
        print(fmt.format(*headers))
        print(fmt.format(*["-" * w for w in widths]))
        for row in rows:
            print(fmt.format(*row))
        return 0
    except APIClientError as e:
        print(f"Failed to list credentials: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Failed to list credentials: {e}", file=sys.stderr)
        return 1


def _elevate(client: APIClient) -> str:
    """Perform elevation via WebAuthn re-authentication.

    Returns:
        Elevation token string.

    Raises:
        APIClientError: If elevation fails.
    """
    try:
        # Step 1: Get elevation challenge. MUST go through the APIClient: the
        # route requires the session bearer token (Depends(get_current_user)),
        # and Fido2Auth._post sends no Authorization header — pre-fix every
        # elevation died 401 "Missing authentication token" on every platform
        # (found physically on win11 during the elevation acceptance run;
        # unit tests had only ever exercised a mocked _post).
        challenge_result = client.post("/api/v1/auth/elevate/challenge", json={})
        challenge_id = challenge_result["challenge_id"]
        options = challenge_result["options"]
    except APIClientError as e:
        raise APIClientError(f"Elevation challenge failed: {e}") from e

    # Step 2: Build request options
    from fido2.webauthn import (
        CredentialRequestOptions,
        PublicKeyCredentialDescriptor,
        PublicKeyCredentialRequestOptions,
        UserVerificationRequirement,
    )

    from .fido2_client import Fido2Auth
    from .webauthn import b64_decode_id

    # Use the production normalizer (single source of truth for server JSON shape)
    fido2 = Fido2Auth(client.config.server_url, ca_path=client.config.ca_path)
    norm = fido2.normalize_webauthn_options(options)
    challenge = b64_decode_id(norm["challenge"])

    allow_credentials = []
    for cred in norm.get("allow_credentials", []) or []:
        allow_credentials.append(
            PublicKeyCredentialDescriptor(
                type=cred.get("type", "public-key"),
                id=cred["id"],  # already decoded by normalizer
                transports=cred.get("transports"),
            )
        )

    public_key = PublicKeyCredentialRequestOptions(
        challenge=challenge,
        timeout=norm.get("timeout"),
        rp_id=norm.get("rp_id"),
        allow_credentials=allow_credentials or None,
        user_verification=UserVerificationRequirement.REQUIRED,
    )

    request_options = CredentialRequestOptions(public_key=public_key)

    # Step 3: Perform WebAuthn assertion (retry on wrong PIN).
    # UV/PIN dispatch is in Fido2Auth._get_assertion (see full comment there):
    # clientPin-only keys are asserted via Ctap2.get_assertion directly.
    from fido2.client import ClientError, CtapError

    try:
        max_pin_retries = 3
        for attempt in range(max_pin_retries):
            try:
                assertion = fido2._get_assertion(request_options, timeout=60.0)
                break
            except (ClientError, CtapError) as e:
                # fido2 may surface a CTAP error wrapped in ClientError (original in
                # e.cause); unwrap so the PIN retry below still applies.
                if isinstance(e, ClientError) and isinstance(e.cause, CtapError):
                    e = e.cause
                if isinstance(e, ClientError):
                    if e.code == ClientError.ERR.CONFIGURATION_UNSUPPORTED:
                        raise APIClientError(
                            "Security key has no PIN set and cannot verify the user "
                            "another way. Venya creates a key's PIN during registration — "
                            "run venya credential add for this key (first enrollment: "
                            "venya enroll <token>) and enter the PIN when prompted, "
                            "then try again."
                        ) from e
                    raise
                if e.code in (CtapError.ERR.PIN_INVALID, CtapError.ERR.PIN_AUTH_INVALID):
                    if attempt < max_pin_retries - 1:
                        continue
                    raise APIClientError(f"PIN incorrect after {max_pin_retries} attempts") from e
                if e.code == CtapError.ERR.PIN_BLOCKED:
                    raise APIClientError("Security key PIN is blocked.") from e
                raise
    except OSError as e:
        err_str = str(e).lower()
        if "fido" in err_str or "device" in err_str or "usb" in err_str or "no such" in err_str:
            raise APIClientError(f"No FIDO2 device found: {e}") from e
        if "time" in err_str or "timeout" in err_str:
            raise APIClientError(f"Elevation timed out: {e}") from e
        raise APIClientError(f"FIDO2 error: {e}") from e
    except ValueError as e:
        err_msg = str(e).lower()
        if "user" in err_msg or "presence" in err_msg or "touch" in err_msg:
            raise APIClientError("Please touch your security key") from e
        raise APIClientError(f"FIDO2 error: {e}") from e

    # Step 4: Format assertion (deduped — also fixes latent bug where the
    # inline formatter used non-existent AssertionSelection.assertions/.client_data).
    response = fido2._format_assertion_response(assertion)

    # Step 5: Submit assertion to get elevation token (APIClient — bearer
    # token required, same reason as step 1)
    try:
        assert_result = client.post(
            "/api/v1/auth/elevate/assert",
            json={
                "challenge_id": challenge_id,
                "response": response,
            },
        )
    except APIClientError as e:
        raise APIClientError(f"Elevation assertion failed: {e}") from e

    return assert_result["elevation_token"]


def cmd_credential_add(client: APIClient, args: Any) -> int:
    """Add a new credential (requires elevation via WebAuthn re-auth)."""
    try:
        label = args.label

        # Step 1: Elevate
        refusal = _headless_pin_ceremony_refusal(client)
        if refusal:
            print(refusal, file=sys.stderr)
            return 1
        print("Re-authenticating with security key for elevation...")
        _hint = _win_ceremony_hint("credential-add")
        if _hint:
            print(_hint)
        elevation_token = _elevate(client)
        print("Elevation successful.")

        # Step 2: Start credential registration
        start_result = client.post(
            "/api/v1/credentials/add/browser/start",
            json={"label": label},
            extra_headers={"X-Elevation-Token": elevation_token},
        )
        challenge_id = start_result["challenge_id"]
        options = start_result["options"]

        print("Please touch your security key to register the credential...")

        # Steps 3+4: Perform WebAuthn registration and format the response —
        # routed through the shared Fido2Auth machinery exactly like cmd_enroll:
        # platform factory on Windows (WindowsClient), raw CTAP path elsewhere,
        # server-URL origin for the client-data collector, real-shape formatter.
        # The duplicated inline ceremony that lived here produced three
        # independent platform-agnostic bugs (.auth_response AttributeError;
        # no bearer token on the elevation calls; hardcoded https://localhost
        # origin -> rp_id verification -> BAD_REQUEST, found physically on
        # win11) — deleted, not patched (option-B ruling 2026-09-19).
        from .fido2_client import Fido2Auth, Fido2ClientError

        fido2 = Fido2Auth(client.config.server_url, ca_path=client.config.ca_path)
        try:
            request_options = fido2._build_registration_options(options)
            credential = fido2._get_credential(request_options, timeout=60.0)
        except Fido2ClientError as e:
            raise APIClientError(f"FIDO2 error: {e}") from e
        cred_response = fido2._format_credential_response(credential)

        # Step 5: Complete registration — with a FRESH elevation token:
        # tokens are single-use (server burns on verify; #6 ruling option (a),
        # sec-auth-elevation-authz-hardening) and the start call consumed the
        # first one. A cancel/timeout inside _elevate raises APIClientError →
        # clean exit via the handler below, no stuck flow; the server-side
        # burn is idempotent (replay of a burned token = clean 401).
        refusal = _headless_pin_ceremony_refusal(client)
        if refusal:
            print(refusal, file=sys.stderr)
            return 1
        print("Re-authenticating with security key for elevation...")
        elevation_token = _elevate(client)
        result = client.post(
            "/api/v1/credentials/add/browser/complete",
            json={
                "challenge_id": challenge_id,
                "response": cred_response,
                "label": label,
            },
            extra_headers={"X-Elevation-Token": elevation_token},
        )

        if getattr(args, "json", False):
            print(json.dumps(result, indent=2))
            return 0

        print("Credential added successfully.")
        # Server-truth label (CredentialAddCompleteResponse.credential_label);
        # the local variable is only the documented fallback for a response
        # that omits the field (#482 AC2).
        print(f"  Label: {result.get('credential_label', label)}")
        print("  Status: ok")
        return 0
    except APIClientError as e:
        print(f"Failed to add credential: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Failed to add credential: {e}", file=sys.stderr)
        return 1


def cmd_credential_remove(client: APIClient, args: Any) -> int:
    """Remove a credential (requires elevation via WebAuthn re-auth)."""
    try:
        credential_id = args.credential_id

        # Step 1: Elevate
        refusal = _headless_pin_ceremony_refusal(client)
        if refusal:
            print(refusal, file=sys.stderr)
            return 1
        print("Re-authenticating with security key for elevation...")
        _hint = _win_ceremony_hint("assertion")
        if _hint:
            print(_hint)
        elevation_token = _elevate(client)
        print("Elevation successful.")

        # Step 2: Remove credential
        client.delete(
            f"/api/v1/credentials/{credential_id}",
            extra_headers={"X-Elevation-Token": elevation_token},
        )
        print(f"Credential '{credential_id}' removed.")
        return 0
    except APIClientError as e:
        print(f"Failed to remove credential: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Failed to remove credential: {e}", file=sys.stderr)
        return 1


def cmd_enroll(client: APIClient, args: Any) -> int:
    """Single-command enrollment: start → FIDO2 attestation → complete → store token."""
    from .fido2_client import (
        Fido2Auth,
        Fido2ClientError,
        Fido2NotFoundError,
        Fido2TimeoutError,
        Fido2UserInteractionRequiredError,
    )

    token = args.token
    label = getattr(args, "label", None)
    try:
        fido2 = Fido2Auth(client.config.server_url, ca_path=client.config.ca_path)
        print("Starting enrollment...")
        print("Please insert/touch your security key when prompted.\n")
        _hint = _win_ceremony_hint("registration")
        if _hint:
            print(_hint)
        start = client.post("/api/v1/enroll/browser/start", json={"enrollment_token": token})
        request_options = fido2._build_registration_options(start["options"])
        credential = fido2._get_credential(request_options, timeout=60.0)
        response = fido2._format_credential_response(credential)
        payload = {
            "enrollment_token": token,
            "challenge_id": start["challenge_id"],
            "response": response,
            "label": label or "CLI",
        }
        result = client.post("/api/v1/enroll/browser/complete", json=payload)
        session_token = result.get("session_token", "")
        if not session_token:
            print("Enrollment completed but server returned no session token.", file=sys.stderr)
            return 1
        client.config.access_token = session_token
        print(f"Enrollment complete. Authenticated as {result.get('user_id', '')}.")
        return 0
    except (Fido2NotFoundError, Fido2TimeoutError, Fido2UserInteractionRequiredError, Fido2ClientError) as e:
        print(f"Enrollment failed: {e}", file=sys.stderr)
        return 1
    except APIClientError as e:
        print(f"Enrollment failed: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Enrollment failed: {e}", file=sys.stderr)
        return 1


def cmd_login(client: APIClient, args: Any) -> int:
    """Authenticate with a security key and store the session token."""
    try:
        _hint = _win_ceremony_hint("assertion")
        if _hint:
            print(_hint)
        # #810: when this login dialled a core via --server-url or VENYA_SERVER_URL,
        # name that core in the same save the token write performs, so the session
        # file describes the host it came from. Login-only: every other transient
        # consumer (exec, store, audit, a mid-refresh save) keeps the one-shot value
        # in memory exactly as #398/#423 rule, and a ceremony that never completes
        # writes nothing — this call does not save.
        client.config.merge_transient_core_for_login()
        result = client.authenticate(user_id=args.user_id)
        print(f"Authenticated as {result['user_id']}.")
        return 0
    except APIClientAuthenticationError as e:
        # Leg 1361 (1A): name the id this command was told. An unknown id makes the
        # browser volunteer any resident credential, and the server's next answer —
        # "Credential not found" — accused the key for a cause that sat in this call.
        print(f"Login failed for user id {args.user_id!r}: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Login failed for user id {args.user_id!r}: {e}", file=sys.stderr)
        return 1


# --- Executor Lifecycle Commands ---


def cmd_exec_group(client: APIClient, args: Any) -> int:
    """Dispatch executor lifecycle subcommands."""
    exec_command = getattr(args, "exec_command", None)
    if exec_command is None:
        print(
            "Error: exec subcommand required (register, cert, heartbeat, audit, status, list, availability)",
            file=sys.stderr,
        )
        return 1

    if exec_command == "register":
        return executor_register(client, args)
    elif exec_command == "cert":
        return executor_cert(client, args)
    elif exec_command == "heartbeat":
        return executor_heartbeat(args)
    elif exec_command == "audit":
        return executor_audit(client, args)
    elif exec_command == "status":
        return executor_status(args)
    elif exec_command == "list":
        return executor_list(client, args)
    elif exec_command == "availability":
        return executor_availability(client, args)
    else:
        print(f"Unknown exec command: {exec_command}", file=sys.stderr)
        return 1


def _padded_serial_hex(value: int) -> str:
    """Hex of a serial at the value's own even width, never below the 16-digit floor.

    This is the ONE place `venya_cli` states the width rule (#862); core's
    `canonical_serial` carries the same two lines and
    `packages/cli/tests/test_executor_list_serial_width_682.py` compares them on
    every spelling, because capability isolation bars this package from importing
    core, so a mirror is the only form available and a test is the only guard.
    """
    width = max(len(format(value, "x")), 16)
    return format(value, f"0{width + (width % 2)}x")


def _canonical_serial_text(value: Any) -> str:
    """Render a serial in the ONE canonical form the revoke verbs match on (refs #682, #481, #862).

    Deliberately RE-TYPED, not imported: ``test_capability_isolation.test_no_core_imports_in_source``
    bars ``venya_cli`` sources from ``core.*``, and ``core.utils.cert_serial``'s own docstring records
    that standing exception for the CLI's serial writer. The body mirrors ``parse_serial`` +
    ``canonical_serial`` on every input the guard crosses, and a cell in
    ``packages/cli/tests/test_executor_list_serial_width_682.py`` asserts that parity against the
    SHIPPED function, so this copy cannot drift silently: lowercase hex at the width the VALUE
    occupies, rounded up to even and never below a MINIMUM of 16 digits — a floor, never a mask —
    which is the width ``openssl x509 -serial`` prints for a serial this product can carry (#862),
    while a value that is not a hex serial comes back as its own casefolded text, which is what no
    real serial ever renders as. Absent/empty keeps the empty cell it printed before; that is the
    ONE deliberate difference from ``canonical_serial(None)`` (which casefolds to ``"none"``), because
    a display column must not invent a word where the store held nothing.
    """
    if value is None:
        return ""
    if isinstance(value, int):
        return _padded_serial_hex(value) if value >= 0 else str(value).strip().casefold()
    text = str(value).strip()
    if not text:
        return ""
    body = text[2:] if text[:2].lower() == "0x" else text
    if text.startswith("-"):
        return text.casefold()
    try:
        parsed = int(body, 16)
    except ValueError:
        return text.casefold()
    return _padded_serial_hex(parsed)


def executor_list(client: APIClient, args: Any) -> int:
    """List registered executors with their heartbeat-reported build versions.

    Version is the executor dist version the daemon reports on every
    heartbeat (single-sourced from package metadata). NULL renders as
    'unknown (pre-B daemon)' — the explicit "has not reported yet" signal,
    never a blank cell (feature/version-surfaces condition 3). Observability
    only: no version gating anywhere in this path (scope guard). Table mode
    adds a warn-only per-executor line (stderr) when a reported version
    disagrees with the core's (#324) — display only, never a gate.

    #778: this path is admin-gated — the core's admin gate answers it with 403
    when the admin certificate is missing or does not verify against the admin
    CA, when it is revoked, or when the certificate's identity is not on this
    core's admin allow-list; the refusal detail names the failed check, and
    docs/deployment-config.md names the allow-list slot and the admin mTLS keys.
    """
    try:
        result = client.get("/api/v1/admin/executors")
        executors = result.get("executors", [])

        if not executors:
            print("No executors found.")
            return 0

        if getattr(args, "json", False):
            print(json.dumps(result, indent=2))
            return 0

        headers = ["EXECUTOR_ID", "SERIAL", "NOT_AFTER", "VERSION"]
        rows = []
        for e in executors:
            rows.append(
                [
                    e.get("executor_id", ""),
                    # #682 / #481: print the WHOLE canonical serial, never a slice. A 16-char
                    # truncation is an operator-visible short form of a serial that is 40 hex on
                    # the wire, and a truncated value pasted into `revoke` silently names the wrong
                    # certificate. `venya-cli` is barred from importing core.utils.cert_serial
                    # (test_capability_isolation), so this package keeps its own canonical writer,
                    # `_canonical_serial_text` — the width is the value's own, rounded up to even and
                    # never below a 16-digit MINIMUM (#862), so a 40-hex serial keeps all 40 characters.
                    _canonical_serial_text(e.get("serial_number")),
                    e.get("not_after") or "-",
                    e.get("version") or "unknown (pre-B daemon)",
                ]
            )

        widths = [len(h) for h in headers]
        for row in rows:
            for i, cell in enumerate(row):
                widths[i] = max(widths[i], len(cell))

        fmt = "  ".join(f"{{:<{w}}}" for w in widths)
        print(fmt.format(*headers))
        print(fmt.format(*["-" * w for w in widths]))
        for row in rows:
            print(fmt.format(*row))

        # Version-mismatch warning (#324 D3): executor versions already ride
        # this authenticated list (zero server change); compare each against
        # the core's fenced /health version. Warn-only — no behavior gate, and
        # a version we cannot parse (NULL daemon) gets no verdict, never a
        # wrong-side nudge.
        core_ver = get_server_version(client)
        core_vt = version_tuple(core_ver) if core_ver else None
        if core_vt is not None:
            for e in executors:
                exec_ver = e.get("version")
                exec_vt = version_tuple(exec_ver) if exec_ver else None
                if exec_vt is not None and exec_vt != core_vt:
                    print(
                        f"Warning: executor '{e.get('executor_id')}' reports version {exec_ver}, "
                        f"core is {core_ver} — upgrade the out-of-date side (installer re-run); "
                        "mismatched versions are unsupported.",
                        file=sys.stderr,
                    )
        return 0
    except Exception as e:
        print(f"List failed: {e}", file=sys.stderr)
        return 1


def executor_availability(client: APIClient, args: Any) -> int:
    """Render the read-role availability view of the executor roster (beta3, O964).

    Calls `GET /api/v1/executors` — the session-authorized roster the availability route
    already serves — so a read-role operator with no client certificate can ask the CLI
    "what is online". `exec list` deliberately STAYS on the admin route: its contract is
    the canonical serial for `admin revoke-executor` (#682/#481); this verb ADDS a path,
    it moves nothing. The CLI is a pure display client of the route's `online` boolean:
    the two-sided heartbeat window (#549 site 2) is single-sourced in the server, and a
    second implementation here would be free to disagree with the answer that routes work.
    """
    try:
        result = client.get("/api/v1/executors")
        executors = result.get("executors", [])

        # --json: byte-exact passthrough of the API envelope. BEFORE the empty check:
        # an empty roster must still emit parseable JSON — same ordering as executor_list
        # and executor_audit (ticket exec-audit-json-empty-case-unparseable).
        if getattr(args, "json", False):
            print(json.dumps(result, indent=2))
            return 0

        if not executors:
            print("No executors found.")
            return 0

        headers = ["EXECUTOR_ID", "HOSTNAME", "ONLINE", "LAST_HEARTBEAT", "STATUS", "VERSION"]
        rows = []
        for e in executors:
            rows.append(
                [
                    e.get("id", ""),
                    e.get("hostname") or "-",
                    # displayed, never recomputed: the server owns what `online` means
                    "online" if e.get("online") else "offline",
                    e.get("last_heartbeat") or "never",
                    e.get("status") or "-",
                    e.get("version") or "unknown (pre-B daemon)",
                ]
            )

        widths = [len(h) for h in headers]
        for row in rows:
            for i, cell in enumerate(row):
                widths[i] = max(widths[i], len(cell))

        fmt = "  ".join(f"{{:<{w}}}" for w in widths)
        print(fmt.format(*headers))
        print(fmt.format(*["-" * w for w in widths]))
        for row in rows:
            print(fmt.format(*row))

        # #785: 'active' is an enrollment word, not a running word — a row that has
        # never heartbeat has not booted Venya yet (an installer that aborted at the
        # Docker-auth gate on a first install leaves exactly this shape). Say it
        # where the operator meets the word: warn-only display; presence stays
        # single-sourced in the server, and the ONLINE/LAST_HEARTBEAT cells already
        # tell the honest half — this qualifies the STATUS word beside them.
        never_booted = [
            e.get("id", "") for e in executors if e.get("status") == "active" and not e.get("last_heartbeat")
        ]
        if never_booted:
            print(
                "Note: STATUS 'active' is an enrollment word — "
                + ", ".join(never_booted)
                + " has never reported a heartbeat, so nothing is running there yet.",
                file=sys.stderr,
            )
        return 0
    except APIClientAuthenticationError as e:
        # #729 discipline: a 401 surfaces as a NAMED refusal with its remedy, not a
        # traceback. The remedy for this verb is a session, not a certificate.
        print(
            f"Availability failed: {e} — this verb needs a login session (role: read); run `venya login`.",
            file=sys.stderr,
        )
        return 1
    except Exception as e:
        print(f"Availability failed: {e}", file=sys.stderr)
        return 1


# Test seam + single source of truth for the executor host-config path
# (installer writes it; register/URL fallbacks read it).
EXECUTOR_TOML_PATH = "/etc/venya/executor.toml"
EXECUTOR_SERVICE_USER = "venya"


def _executor_service_ids(output_path: Path) -> tuple[int, int] | None:
    """Ownership target for root-context executor-credential self-hardening (#373).

    A root-context ``venya exec register``/``cert renew`` used to leave the
    credential dir (0700) and the key inside it (0600) root-owned; the
    venya-executor service (User=venya) cannot read either and crash-loops
    Errno 13 until the installer's "Executor credentials hardened" block
    (chown -R venya:venya) is applied manually. Root-context writes now
    self-harden at the creation site, following the #317 atomic-create
    precedent (at_rest_key.atomic_write_key chowns the temp before
    os.replace): when this returns (uid, gid), the caller chowns the output
    dir right after the mkdir and each staged temp before it is published.

    Returns None — writes stay as they are, zero behavior change — when:
    - the process is not root (chown would EPERM; daemon hosts provision and
      re-register via sudo, and the installer block owns ownership there);
    - no ``venya`` account exists (workstation/CI hosts have no daemon —
      warn LOUD with the exact chown remedy instead of failing a registration
      that already succeeded);
    - the platform is not POSIX (no POSIX accounts, no ``User=`` service,
      no root — the self-harden path is a no-op; writes stay as they are).
    """
    if os.name != "posix":
        # No POSIX accounts, no systemd `User=` service, no root to be: the
        # self-harden path is a no-op on Windows. Returning None is the
        # documented "writes stay as they are, zero behavior change" branch.
        return None
    if os.geteuid() != 0:
        return None
    import grp
    import pwd

    try:
        return (pwd.getpwnam(EXECUTOR_SERVICE_USER).pw_uid, grp.getgrnam(EXECUTOR_SERVICE_USER).gr_gid)
    except KeyError:
        print(
            f"WARNING: user '{EXECUTOR_SERVICE_USER}' not found — {output_path} stays root-owned. "
            f"If the venya-executor service runs on this machine, hand it over before starting: "
            f"sudo chown -R {EXECUTOR_SERVICE_USER}:{EXECUTOR_SERVICE_USER} {output_path}",
            file=sys.stderr,
        )
        return None


def _chown_secret_temp(fileno: int, service_ids: tuple[int, int] | None) -> None:
    """Chown a staged secret temp to the service account BEFORE it is published
    (#373, closing the create-then-chown window in the #317 shape). Best-effort
    like at_rest_key.atomic_write_key: a failure costs only the service user's
    read of that file — warned loudly, the installer hardening block stays the
    remedy."""
    if service_ids is None:
        return
    try:
        os.fchown(fileno, *service_ids)
    except OSError as e:
        print(f"WARNING: cannot hand a staged temp file to {EXECUTOR_SERVICE_USER}: {e}", file=sys.stderr)


def _resolve_verify_cafile(
    config_ca: Path,
    ca_bundle: str | None,
    *,
    purpose: str,
    sibling_ca: Path | None = None,
) -> str:
    """One trust-anchor resolver for every executor-plane mTLS call (#395 ruling, #507 reuse).

    Build order: config-dir CA (what a plain ``APIClient`` already trusts) if
    present, ELSE the explicit bundle (``--ca-bundle`` flag, or the
    ``ca_bundle`` key in ``executor.toml``, as resolved by the caller), ELSE the
    certificate-sibling ``ca.crt`` when the caller offers one (the layout
    ``exec register`` writes), ELSE fail loud.

    There is deliberately NO system-store or no-verify fallback: an unverifiable
    verification is an error, never a silent pass (production mandate: propagate
    trust, never weaken validation). The caller feeds the result to
    ``_build_ssl_context``, which loads ONLY this anchor — the host trust store is
    never consulted, so a publicly-signed certificate cannot be accepted in place
    of the Venya CA (#507).
    """
    if config_ca.exists():
        return str(config_ca)
    if ca_bundle:
        return str(ca_bundle)
    if sibling_ca is not None and sibling_ca.exists():
        return str(sibling_ca)
    searched = f"no config-dir CA ({config_ca}) and no --ca-bundle"
    if sibling_ca is not None:
        searched += f", and no certificate-sibling CA ({sibling_ca})"
    raise APIClientError(
        f"Cannot verify {purpose}: no TLS trust material found — {searched}. "
        "Re-run with --ca-bundle <venya-ca.crt>, or set ca_bundle in executor.toml, "
        "or run 'venya setup <core>' on this workstation "
        "(register also saves the CA beside the certificate)."
    )


def _resolve_register_verify_cafile(client: APIClient, ca_bundle: str | None) -> str:
    """Trust source for the post-register verify call (#395, lead ruling).

    Thin wrapper on the shared resolver (#507) — build order and the loud failure
    are unchanged; renew and heartbeat now reuse the same rule instead of guessing
    a sibling path and silently falling back to the system store.
    """
    bundle = ca_bundle if isinstance(ca_bundle, str) and ca_bundle else None
    return _resolve_verify_cafile(client.config.ca_path, bundle, purpose="the registration")


def _resolve_executor_ca_bundle(args: Any) -> str | None:
    """The configured bundle for an executor-plane call (#507): the ``--ca-bundle``
    flag if given, else the ``ca_bundle`` key in ``executor.toml``.

    A present-but-unreadable toml is a WARNING on stderr, never a silent "no
    bundle": the file that names the trust anchor failing to parse is exactly what
    an operator needs to see. The run still ends at the loud gate below if no other
    anchor exists, so a warning can never turn into a system-store dial.
    """
    bundle = getattr(args, "ca_bundle", None)
    # MagicMock args in the sibling suites answer EVERY attribute; a non-str means
    # "flag not given", not "a path to open" (register guards the same way, #395).
    if isinstance(bundle, str) and bundle:
        return bundle
    path = Path(EXECUTOR_TOML_PATH)
    if not path.exists():
        return None
    try:
        import tomllib

        with open(path, "rb") as f:
            data = tomllib.load(f)
    except (OSError, ValueError) as e:
        print(f"WARNING: cannot read {path}: {e}", file=sys.stderr)
        return None
    value = data.get("ca_bundle") if isinstance(data, dict) else None
    return value if isinstance(value, str) and value else None


def _executor_verify_cafile(args: Any, cert_path: str, *, purpose: str) -> str:
    """Trust anchor for ``exec cert renew`` / ``exec heartbeat`` (#507).

    The same rule as register — config-dir CA, then the configured bundle, then the
    certificate sibling — with the sibling ALLOWED here because these two commands
    have always loaded ``<cert dir>/ca.crt`` and hosts that only have that file must
    keep working (the ticket's paired negative). What is dropped is the SILENT SKIP:
    if none of the three exists this raises instead of letting
    ``ssl.create_default_context()`` verify against the host store.

    Callers feed the result to ``api_client._build_ssl_context(cafile=…)``, the house
    builder, which never calls ``load_default_certs()`` — that is what makes this a
    fix rather than a re-ordered guess. The incumbent code built
    ``ssl.create_default_context()`` (host store ALREADY loaded) and then ADDED the
    Venya CA when it happened to be found, so the anchor only ever made the trust set
    BIGGER: a certificate signed by any public CA verified both on a miss and on a
    hit. Renewing the guess in place would have left that half open.
    """
    from .api_client import Config as CLIConfig

    return _resolve_verify_cafile(
        CLIConfig().ca_path,
        _resolve_executor_ca_bundle(args),
        purpose=purpose,
        sibling_ca=Path(cert_path).parent / "ca.crt",
    )


def _verify_register_auth(client: APIClient, server_url: str, ca_bundle: str | None) -> None:
    """Verify executor auth against the resolved core URL (#387) with the
    register-path TLS trust (#395) — the plain ``client`` trust store is
    config-dir-only, so on a config-less host the verify call could never
    succeed while the CSR POST (which honors --ca-bundle) had just worked.

    #521: this bearer-bearing revocation READ now carries the shared scheme
    guard itself, not only the guard its one caller ran before the CSR POST.
    The read sends ``Authorization: Bearer <token>``, so a plaintext config
    would put the workstation's token on the wire whatever got the CSR.
    """
    if not server_url.startswith("https://"):
        raise APIClientError(
            _https_refusal(
                server_url,
                site="the post-register revocation-list read",
                ticket="cli-dial-sites-missing-https-guard",
                detail="this request carries your bearer token",
            )
        )
    cafile = _resolve_register_verify_cafile(client, ca_bundle)
    headers = {"Accept": "application/json"}
    if client.config.access_token:
        headers["Authorization"] = f"Bearer {client.config.access_token}"
    try:
        with httpx2.Client(verify=_build_ssl_context(cafile=cafile, certfile=None, keyfile=None), timeout=30.0) as http:
            response = http.get(f"{server_url}/api/v1/executors/certs/revocation-list", headers=headers)
            response.raise_for_status()
    except httpx2.HTTPStatusError as e:
        raise APIClientError(f"Server returned {e.response.status_code}") from e
    except httpx2.ConnectError as e:
        raise APIClientError(dial_failure_text(e, url=server_url, default=f"Connection failed: {e}")) from e


def executor_register(client: APIClient, args: Any) -> int:
    """Register this machine as an executor with the core.

    Flow:
        1. Generate an ECDSA keypair locally on the policy mint curve
        2. Create CSR with CN=executor_id
        3. Submit CSR via client.register_executor() (anchored or refused, #536)
        4. Save signed cert + key to output-dir
        5. Verify auth with GET /api/v1/executors/certs/revocation-list
        6. Print success/failure
    """
    import os
    from pathlib import Path

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    executor_id = getattr(args, "executor_id", None)
    output_dir = getattr(args, "output_dir", "/etc/venya")
    core_url = getattr(args, "core_url", None)
    # flag > env VENYA_EXECUTOR_ENROLLMENT_TOKEN; empty string counts as unset,
    # matching the installer's ${VAR:-} semantics (ticket
    # cli-exec-register-token-env-unsupported — the env contract every
    # generated instruction names was silently ignored here).
    enrollment_token = (
        getattr(args, "enrollment_token", None) or os.environ.get("VENYA_EXECUTOR_ENROLLMENT_TOKEN") or None
    )
    ca_bundle = getattr(args, "ca_bundle", None)
    if ca_bundle is not None and not isinstance(ca_bundle, str):
        ca_bundle = None

    # Single executor.toml read serving BOTH fallbacks (ticket
    # cli-exec-register-ignores-config-executor-id): resolution is
    # flag → toml → FAIL-LOUD. The former hardcoded 'venya-exec' default
    # silently minted a wrong-identity cert (CSR CN) on hosts whose toml
    # carried the real id; a made-up id on a toml-less machine is the
    # phantom-registration trap, so missing id is a hard error, and a
    # malformed toml fails loudly instead of parse-silently falling through.
    toml_data: dict[str, Any] | None = None
    if executor_id is None or ca_bundle is None:
        executor_config_path = Path(EXECUTOR_TOML_PATH)
        if executor_config_path.exists():
            try:
                import tomllib

                with open(executor_config_path, "rb") as f:
                    toml_data = tomllib.load(f)
            except Exception as e:
                print(f"Error: failed to parse {EXECUTOR_TOML_PATH}: {e}", file=sys.stderr)
                return 1

    if executor_id is None and toml_data is not None:
        executor_id = toml_data.get("executor_id")
    if executor_id is None:
        print(
            f"Error: executor_id required: pass --executor-id or set executor_id in {EXECUTOR_TOML_PATH}",
            file=sys.stderr,
        )
        return 1
    if ca_bundle is None and toml_data is not None:
        ca_bundle = toml_data.get("ca_bundle")

    # Validate executor_id format before any operations
    try:
        from .executor_id import validate_executor_id

        executor_id = validate_executor_id(executor_id)
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    # Determine server URL
    if core_url:
        server_url = core_url.rstrip("/")
    elif client.config.server_url and client.config.server_url != "http://localhost:8000":
        server_url = client.config.server_url.rstrip("/")
    else:
        print(
            f"Error: server URL required. Pass --server-url (alias: --core-url), set it in config "
            f"({default_config_file()}), or set VENYA_SERVER_URL",
            file=sys.stderr,
        )
        return 1

    # #508: two things happen to the RESOLVED URL before a byte leaves this host.
    #
    # (1) A bare hostname (or host:port) means https, the same reading `venya setup`
    # and `config set-server` already give it. This has to come first because
    # httpx2 sends a scheme-less URL as a request with an empty scheme — measured on
    # this venue: build_request("venya-core/api/v1/x") yields scheme '' — so the
    # guard would otherwise refuse the very form the operator is told to type, and
    # today that form cannot even be served. An explicit scheme is NEVER rewritten:
    # no upgrade, no downgrade.
    # (2) Plaintext is REFUSED before the keypair, before the CSR, before any file
    # exists and before any transport — because this POST carries the CSR (and the
    # enrollment token when supplied) and the CA that comes back in the response is
    # written as this executor's trust anchor. Over http:// an on-path adversary
    # would choose what this host trusts from now on.
    #
    # The VENYA_TLS_VERIFY knob is not consulted here: it means "distrust this
    # certificate over https", never "no TLS" (#506 ruling, ruled on
    # sec-sweep-low-informational #17). isinstance guard: MagicMock args in the
    # sibling suites answer every attribute with a Mock, and a Mock is not a URL.
    if isinstance(server_url, str) and "://" not in server_url:
        server_url = "https://" + server_url

    if not _require_https_server_url(
        server_url,
        site="the executor registration",
        ticket="exec-register-ca-anchor-unchecked-scheme",
        detail="the CA returned in this response is written as this executor's trust anchor",
    ):
        return 1

    # #565 AC3/AC4: the executor key is written encrypted, so the passphrase is
    # resolved HERE — before the keypair, before the CSR, before the POST and
    # before any directory exists. Two reasons, both load-bearing: the token is
    # not consumed by a doomed registration (the install guidance already says a
    # failed attempt leaves the token live), and a refusal that happens first
    # leaves nothing on disk to clean up. No fallback branch: an unset or
    # blank value is a refusal, never a plaintext key.
    try:
        key_passphrase = acquire_write_passphrase()
    except RuntimeError as e:
        print(f"Registration failed: {e}", file=sys.stderr)
        return 1

    # Step 1: Generate the ECDSA keypair on the policy mint curve
    try:
        print(f"Generating ECDSA {_mint_curve_display()} keypair...")
        private_key = ec.generate_private_key(_mint_curve())
    except Exception as e:
        print(f"Key generation failed: {e}", file=sys.stderr)
        return 1

    # Step 2: Create CSR
    try:
        print(f"Creating CSR with CN={executor_id}...")
        subject = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Venya"),
                x509.NameAttribute(NameOID.COMMON_NAME, executor_id),
            ]
        )
        csr = x509.CertificateSigningRequestBuilder().subject_name(subject).sign(private_key, hashes.SHA256())
        csr_pem = csr.public_bytes(serialization.Encoding.PEM).decode()
    except Exception as e:
        print(f"CSR creation failed: {e}", file=sys.stderr)
        return 1

    # Step 3: Submit CSR via register_executor() — anchored or refused (#536)
    try:
        print(f"Submitting CSR to {server_url}/api/v1/executors/register...")
        result = client.register_executor(
            executor_id=executor_id,
            csr_pem=csr_pem,
            enrollment_token=enrollment_token,
            ca_bundle=ca_bundle,
            server_url=server_url,
        )
        cert_pem = result.get("cert_pem", "")
        ca_cert_pem = result.get("ca_cert_pem", "")
        serial_number = result.get("serial_number", "")
        not_after = result.get("not_after", "")

        if not cert_pem:
            print("Registration failed: no certificate returned", file=sys.stderr)
            return 1
    except APIClientError as e:
        print(f"Registration failed: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Registration failed: {e}", file=sys.stderr)
        return 1

    # Step 4: Save cert + key to output-dir
    try:
        output_path = Path(output_dir)
        output_path.mkdir(parents=True, exist_ok=True, mode=0o700)
        ensure_secret_dir(output_path)
        # #373: a root-context register hands the dirs to the service account
        # at the creation site (None for non-root or account-less hosts).
        service_ids = _executor_service_ids(output_path)
        if service_ids is not None:
            try:
                os.chown(output_path, *service_ids)
            except OSError as e:
                print(f"WARNING: cannot hand {output_path} to {EXECUTOR_SERVICE_USER}: {e}", file=sys.stderr)
                service_ids = None

        # Save private key — ENCRYPTED at rest (#565: this used to be
        # NoEncryption(), an executor private key in the clear beside the cert).
        # The envelope is PKCS#8 + BestAvailableEncryption under the passphrase
        # resolved above the POST; mode 0600 and the staged temp + os.replace are
        # unchanged, so nothing already-correct about the write changed shape.
        key_path = output_path / "executor.key"
        key_pem = serialize_key_encrypted(private_key, key_passphrase)
        key_tmp: str | None = None
        try:
            with tempfile.NamedTemporaryFile(dir=output_path, prefix=".venya-key-", delete=False) as fd:
                key_tmp = fd.name
                fd.write(key_pem)
                fd.flush()
                os.fchmod(fd.fileno(), 0o600)
                _chown_secret_temp(fd.fileno(), service_ids)
            os.replace(key_tmp, key_path)
        except BaseException:
            if key_tmp is not None:
                try:
                    os.unlink(key_tmp)
                except OSError:
                    pass
            raise

        # Save signed certificate — atomic create pinned 0644 (#376: certs are
        # public material; pre-fix the mode was umask-inherited — 0600 under a
        # restrictive umask, diverging from the installer/daemon posture).
        cert_path = output_path / "executor.crt"
        cert_tmp: str | None = None
        try:
            with tempfile.NamedTemporaryFile(dir=output_path, prefix=".venya-cert-", delete=False) as fd:
                cert_tmp = fd.name
                fd.write(cert_pem.encode() if isinstance(cert_pem, str) else cert_pem)
                fd.flush()
                os.fchmod(fd.fileno(), 0o644)
                _chown_secret_temp(fd.fileno(), service_ids)
            os.replace(cert_tmp, cert_path)
        except BaseException:
            if cert_tmp is not None:
                try:
                    os.unlink(cert_tmp)
                except OSError:
                    pass
            raise

        # Save CA certificate — same pinned 0644 public-material posture (#376).
        ca_cert_path = output_path / "ca.crt"
        if ca_cert_pem:
            ca_tmp: str | None = None
            try:
                with tempfile.NamedTemporaryFile(dir=output_path, prefix=".venya-ca-", delete=False) as fd:
                    ca_tmp = fd.name
                    fd.write(ca_cert_pem.encode() if isinstance(ca_cert_pem, str) else ca_cert_pem)
                    fd.flush()
                    os.fchmod(fd.fileno(), 0o644)
                    _chown_secret_temp(fd.fileno(), service_ids)
                os.replace(ca_tmp, ca_cert_path)
            except BaseException:
                if ca_tmp is not None:
                    try:
                        os.unlink(ca_tmp)
                    except OSError:
                        pass
                raise

        # All three staged temps (key, cert, ca) are handed to the service
        # account BEFORE os.replace — no post-publish chown window (#373).

        print(f"Certificate saved to {cert_path}")
        print(f"Private key saved to {key_path} (permissions: 600, passphrase-encrypted)")
        if ca_cert_pem:
            print(f"CA certificate saved to {ca_cert_path}")
    except OSError as e:
        print(f"Failed to save certificate: {e}", file=sys.stderr)
        return 1

    # Step 5: Verify auth with revocation list (#395: the verify client carries
    # the register-path trust — config-dir CA, else --ca-bundle, else loud).
    try:
        print("Verifying authentication...")
        _verify_register_auth(client, server_url, ca_bundle)
        print("Authentication verified.")
    except APIClientError as e:
        print(f"Error: authentication verification failed: {e}", file=sys.stderr)
        # Ruling (ii): fail loud — rc!=0, cert/key/CA kept on disk, wording
        # unambiguous for scripts. An unverified registration is not a success.
        print(
            f"Executor '{executor_id}' registered, auth NOT verified — certificate kept at {cert_path}.",
            file=sys.stderr,
        )
        return 1

    # Step 6: Print success
    print(f"\nExecutor '{executor_id}' registered successfully.")
    print(f"  Serial: {serial_number}")
    print(f"  Expires: {not_after}")
    print(f"  Cert: {cert_path}")
    print("\nTo use mTLS authentication, set VENYA_MTLS_CERT and VENYA_MTLS_KEY:")
    print(f"  export VENYA_MTLS_CERT={cert_path}")
    print(f"  export VENYA_MTLS_KEY={key_path}")
    # #565: the key is an encrypted envelope now, so every reader needs the
    # passphrase. Stated, not implied — and stated as disk protection, not as
    # hardware custody (R7-Q3's label discipline governs this sentence).
    print(
        f"\nThe key is encrypted at rest. Any process that loads it must have\n"
        f"{EXECUTOR_KEY_PASSPHRASE_ENV} set — on an installed executor the venya-executor\n"
        "service gets it from the installer's EnvironmentFile. This is disk protection\n"
        "(a file passphrase), not hardware-key custody."
    )
    return 0


def executor_cert(client: APIClient, args: Any) -> int:
    """Certificate management subcommands."""
    cert_command = getattr(args, "cert_command", None)
    if cert_command is None:
        print("Error: cert subcommand required (status, renew, revoke)", file=sys.stderr)
        return 1

    if cert_command == "status":
        return executor_cert_status(args)
    elif cert_command == "renew":
        return executor_cert_renew(args)
    elif cert_command == "revoke":
        return executor_cert_revoke(args)
    else:
        print(f"Unknown cert command: {cert_command}", file=sys.stderr)
        return 1


def _parse_executor_cert(cert_path: str) -> dict[str, Any] | None:
    """Parse executor certificate and return metadata.

    Returns None if cert doesn't exist or can't be parsed.
    """
    from datetime import datetime

    from cryptography import x509
    from cryptography.x509 import load_pem_x509_certificate

    path = Path(cert_path)
    if not path.exists():
        return None

    try:
        cert_data = path.read_bytes()
        cert = load_pem_x509_certificate(cert_data)
        not_after = cert.not_valid_after_utc
        now = datetime.now(UTC)
        days_remaining = (not_after - now).days

        cn = "unknown"
        for attr in cert.subject:
            if attr.oid == x509.oid.NameOID.COMMON_NAME:
                cn = attr.value
                break

        return {
            "executor_id": cn,
            "serial": format(cert.serial_number, "X"),
            "subject": cert.subject.rfc4514_string(),
            "not_after": not_after,
            "days_remaining": days_remaining,
        }
    except Exception:
        return None


def _get_server_url(args: Any) -> str:
    """Resolve server URL from args, env, config, or executor.toml.

    Fallback chain (aligned with the run_command chokepoint precedence —
    flag > env > config, ticket cli-core-url-server-url-naming-split /
    cli-server-url-env-ignored fix 7164b67):
    1. --core-url / --server-url arg (dest=core_url)
    2. VENYA_SERVER_URL env (empty = unset)
    3. config.json via Config() (default: ~/.config/venya on Linux,
       ~/Library/Application Support/venya on macOS)
    4. /etc/venya/executor.toml via tomllib
    5. "unknown" as last resort
    """
    if getattr(args, "core_url", None):
        return args.core_url

    env_url = os.environ.get("VENYA_SERVER_URL")
    if env_url:
        return env_url

    try:
        from .api_client import Config as CLIConfig

        config = CLIConfig()
        url = config.server_url
        if url and url != "http://localhost:8000":
            return url
    except Exception:  # nosec B110  # noqa: S110
        pass

    executor_config_path = getattr(args, "config_path", EXECUTOR_TOML_PATH)
    try:
        import tomllib

        with open(executor_config_path, "rb") as f:
            data = tomllib.load(f)
        return data.get("server_url", "unknown")
    except FileNotFoundError:
        return "unknown"
    except Exception:
        return "unknown"


def executor_cert_status(args: Any) -> int:
    """Show certificate expiry status.

    Reads the certificate file and prints days until expiry.
    """
    cert_path = getattr(args, "cert_path", "/etc/venya/executor/executor.crt")
    info = _parse_executor_cert(cert_path)

    if info is None:
        print(f"Error: certificate not found at {cert_path}", file=sys.stderr)
        print("Run 'venya exec register' to create a certificate.", file=sys.stderr)
        return 1

    print(f"Certificate: {cert_path}")
    print(f"  Subject: {info['executor_id']}")
    print(f"  Expires: {info['not_after'].isoformat()}")
    print(f"  Days remaining: {info['days_remaining']}")

    if info["days_remaining"] < 0:
        print("  STATUS: EXPIRED", file=sys.stderr)
        return 1
    elif info["days_remaining"] < 7:
        print("  WARNING: Certificate expires in less than 7 days!", file=sys.stderr)
        return 0
    else:
        print("  STATUS: OK")
        return 0


def executor_cert_renew(args: Any) -> int:
    """Renew executor certificate.

    Generates a new ECDSA keypair on the policy mint curve + CSR, submits via mTLS to
    /api/v1/executors/register, and saves the new cert/key atomically.
    """
    cert_path = getattr(args, "cert_path", "/etc/venya/executor/executor.crt")
    key_path = getattr(args, "key_path", None)
    if key_path is None:
        key_path = str(Path(cert_path).with_suffix(".key"))  # type: ignore[assignment]

    info = _parse_executor_cert(cert_path)
    if info is None:
        print(f"Error: certificate not found at {cert_path}", file=sys.stderr)
        print("Run 'venya exec register' to create a certificate.", file=sys.stderr)
        return 1

    if not Path(key_path).exists():
        print(f"Error: private key not found at {key_path}", file=sys.stderr)
        return 1

    executor_id = info["executor_id"]

    # #565 AC3/AC4: resolve the passphrase for the NEW key before any network
    # call. On this path the ordering is not cosmetic — the register endpoint
    # replaces the server-side certificate record, so a renew that POSTs first
    # and then fails at its own write leaves the executor holding a certificate
    # the core now knows about and a key this host cannot use. Refusing here
    # costs nothing: no request sent, no file touched, the incumbent key still
    # on disk. (That incumbent key may itself be an encrypted envelope now, which
    # the read side handles via ssl_password_callback below — a legacy plaintext
    # key is unaffected, because OpenSSL never asks for a password it does not
    # need.)
    try:
        key_passphrase = acquire_write_passphrase()
    except RuntimeError as e:
        print(f"Renewal failed: {e}", file=sys.stderr)
        return 1

    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    # Generate the new ECDSA keypair on the policy mint curve + CSR
    try:
        print(f"Generating new ECDSA {_mint_curve_display()} keypair...")
        new_private_key = ec.generate_private_key(_mint_curve())
    except Exception as e:
        print(f"Key generation failed: {e}", file=sys.stderr)
        return 1

    try:
        print(f"Creating CSR with CN={executor_id}...")
        subject = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Venya"),
                x509.NameAttribute(NameOID.COMMON_NAME, executor_id),
            ]
        )
        csr = x509.CertificateSigningRequestBuilder().subject_name(subject).sign(new_private_key, hashes.SHA256())
        csr_pem = csr.public_bytes(serialization.Encoding.PEM).decode()
    except Exception as e:
        print(f"CSR creation failed: {e}", file=sys.stderr)
        return 1

    # Build mTLS client with current cert
    server_url = _get_server_url(args)
    if server_url == "unknown":
        print(
            "Error: server URL not configured. Pass --server-url (alias: --core-url) or set VENYA_SERVER_URL.",
            file=sys.stderr,
        )
        return 1

    # #506: this POST carries the executor's existing client certificate AND a
    # fresh CSR, so a plaintext scheme would put both on the wire. Refused before
    # any transport object exists (shared guard; the TLS-verify knob below is
    # never a way back into http).
    if not _require_https_server_url(
        server_url,
        site="the executor certificate renewal",
        ticket="executor-renew-no-scheme-check",
        detail="this request carries your client certificate and a new CSR",
    ):
        return 1

    # #507: the trust anchor for both calls below is RESOLVED, never guessed from
    # the leaf's directory, and it is resolved BEFORE any transport object exists.
    # The TLS knob is gone from the product path (ruled, TLS knob (A)): it
    # is hard-ignored with a refusal sentence on stderr, and the anchor is always
    # resolved — the knob is not a way back into plaintext (#506) and not a way
    # back into an unanchored context.
    knob_refusal = tls_verify_knob_refusal("the executor certificate renewal")
    if knob_refusal:
        print(knob_refusal, file=sys.stderr)
    verify_cafile = ""
    try:
        verify_cafile = _executor_verify_cafile(args, cert_path, purpose="the executor certificate renewal")
    except APIClientError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    try:
        print("Submitting renewal request via mTLS...")
        ssl_ctx = _build_ssl_context(
            cafile=verify_cafile,
            certfile=cert_path,
            keyfile=key_path,
            key_password=ssl_password_callback(),
        )
        with httpx2.Client(
            verify=ssl_ctx,
            timeout=30.0,
        ) as http_client:
            url = f"{server_url}/api/v1/executors/register"
            response = http_client.post(
                url,
                json={
                    "executor_id": executor_id,
                    "csr_pem": csr_pem,
                },
            )
            response.raise_for_status()
            result = response.json() if response.content else {}
    except httpx2.HTTPStatusError as e:
        error_msg = "Unknown error"
        try:
            error_data = e.response.json()
            error_msg = error_data.get("detail", str(e))
        except Exception:
            error_msg = str(e)
        if e.response.status_code in (401, 403):
            print(f"mTLS authentication failed: {error_msg}", file=sys.stderr)
        else:
            print(f"Renewal failed: {error_msg}", file=sys.stderr)
        return 1
    except httpx2.ConnectError as e:
        # #633: an unresolvable core name never reached the network — say that, and
        # where to fix it, instead of a connection sentence that aims the operator at
        # routing. Every other ConnectError still prints exactly what it printed before
        # this change.
        print(dial_failure_text(e, url=server_url, default=f"Connection failed: {e}"), file=sys.stderr)
        return 1
    except httpx2.TimeoutException as e:
        print(f"Request timed out: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Renewal failed: {e}", file=sys.stderr)
        return 1

    cert_pem = result.get("cert_pem", "")
    ca_cert_pem = result.get("ca_cert_pem", "")
    serial_number = result.get("serial_number", "")
    not_after = result.get("not_after", "")

    if not cert_pem:
        print("Renewal failed: no certificate returned", file=sys.stderr)
        return 1

    # Atomic write: random-name temp files + os.replace (#352 — the predictable
    # '<cert>.pem.tmp' name let a symlink planted in a co-writable dir hijack
    # the rename target; same pattern as the key path below, #317 second
    # application).
    cert_tmp_name: str | None = None
    ca_tmp_name: str | None = None
    key_tmp_name: str | None = None
    try:
        output_dir = str(Path(cert_path).parent)
        Path(output_dir).mkdir(parents=True, exist_ok=True, mode=0o700)
        ensure_secret_dir(Path(output_dir))
        # #373: same root-context self-hardening as executor_register — a
        # root renew that leaves the key root-owned crash-loops the daemon.
        service_ids = _executor_service_ids(Path(output_dir))
        if service_ids is not None:
            try:
                os.chown(output_dir, *service_ids)
            except OSError as e:
                print(f"WARNING: cannot hand {output_dir} to {EXECUTOR_SERVICE_USER}: {e}", file=sys.stderr)
                service_ids = None

        # #388: crt/ca are public material — pinned 0644 at this writer too,
        # matching the #376 register posture (keys stay 0600).
        with tempfile.NamedTemporaryFile(dir=output_dir, prefix=".venya-cert-", suffix=".pem", delete=False) as fd:
            cert_tmp_name = fd.name
            fd.write(cert_pem.encode() if isinstance(cert_pem, str) else cert_pem)
            fd.flush()
            os.fchmod(fd.fileno(), 0o644)
            _chown_secret_temp(fd.fileno(), service_ids)

        # #565: the renewed key lands in the SAME encrypted envelope the register
        # path writes (PKCS#8 + BestAvailableEncryption under the passphrase
        # resolved above the POST). Mode 0600, the random-name staged temp and the
        # os.replace publish are unchanged — only the serialization changed. Before
        # this the renew path wrote NoEncryption(): an executor private key in the
        # clear beside its certificate.
        key_pem = serialize_key_encrypted(new_private_key, key_passphrase)
        with tempfile.NamedTemporaryFile(dir=Path(key_path).parent, prefix=".venya-key-", delete=False) as fd:
            key_tmp_name = fd.name
            fd.write(key_pem)
            fd.flush()
            os.fchmod(fd.fileno(), 0o600)
            _chown_secret_temp(fd.fileno(), service_ids)
        os.replace(key_tmp_name, key_path)
        key_tmp_name = None

        if ca_cert_pem:
            ca_dir = str(Path(cert_path).parent)
            ca_cert_path = Path(ca_dir) / "ca.crt"  # type: ignore[assignment]
            with tempfile.NamedTemporaryFile(dir=ca_dir, prefix=".venya-ca-", suffix=".pem", delete=False) as fd:
                ca_tmp_name = fd.name
                fd.write(ca_cert_pem.encode() if isinstance(ca_cert_pem, str) else ca_cert_pem)
                fd.flush()
                os.fchmod(fd.fileno(), 0o644)
                _chown_secret_temp(fd.fileno(), service_ids)
            os.replace(ca_tmp_name, str(ca_cert_path))
            ca_tmp_name = None

        os.replace(cert_tmp_name, cert_path)
        cert_tmp_name = None
    except OSError as e:
        # Clean up any staged temp on failure
        for leftover in (cert_tmp_name, ca_tmp_name, key_tmp_name):
            if leftover is not None:
                try:
                    os.unlink(leftover)
                except OSError:
                    pass
        print(f"Failed to save certificate: {e}", file=sys.stderr)
        return 1
    except BaseException:
        # #476: an abort that is not an OSError (a serialization ValueError, a
        # KeyboardInterrupt at the wrong moment) must not leave staged plaintext
        # key material on disk either. Same cleanup-then-re-raise shape as the
        # executor_register staging arms; the OSError arm above keeps its
        # user-facing sentence and its rc=1 path untouched.
        for leftover in (cert_tmp_name, ca_tmp_name, key_tmp_name):
            if leftover is not None:
                try:
                    os.unlink(leftover)
                except OSError:
                    pass
        raise

    # Verify auth with revocation list
    try:
        print("Verifying authentication...")
        # Same anchor as the renewal POST above — the knob is gone from the product
        # path (ruled, TLS knob (A)), so this build is unconditional too.
        ssl_ctx = _build_ssl_context(
            cafile=verify_cafile,
            certfile=cert_path,
            keyfile=key_path,
            key_password=ssl_password_callback(),
        )
        with httpx2.Client(
            verify=ssl_ctx,
            timeout=30.0,
        ) as http_client:
            url = f"{server_url}/api/v1/executors/certs/revocation-list"
            response = http_client.get(url)
            response.raise_for_status()
        print("Authentication verified.")
    except Exception:
        print("Certificate was renewed, but auth verification failed.", file=sys.stderr)

    print("\nCertificate renewed successfully.")
    print(f"  Executor ID:    {executor_id}")
    print(f"  Serial:         {serial_number}")
    print(f"  Expires:        {not_after}")
    print(f"  Cert:           {cert_path}")
    print(f"  Key:            {key_path} (passphrase-encrypted)")
    # #565: name the delivery requirement instead of leaving it to be discovered
    # at the next daemon restart, and keep the label honest — a file passphrase is
    # disk protection, not hardware custody (R7-Q3).
    print(
        f"  The key is encrypted at rest: readers need {EXECUTOR_KEY_PASSPHRASE_ENV}\n"
        "  set (the venya-executor service gets it from the installer's EnvironmentFile).\n"
        "  This is disk protection, not hardware-key custody."
    )
    return 0


def executor_cert_revoke(args: Any, client: APIClient | None = None) -> int:
    """Revoke an executor certificate.

    Dual-mode operation:
    - With --executor-id: revoke a remote executor by ID (admin action)
    - Without --executor-id: read CN from local cert file and revoke that executor

    Requires admin bearer token in config.json (Authorization: Bearer <token>).

    Args:
        args: Parsed CLI arguments.
        client: Optional APIClient. If None, creates one from config.

    Returns:
        0 on success, 1 on error.
    """
    executor_id = getattr(args, "executor_id", None)
    cert_path = getattr(args, "cert_path", "/etc/venya/executor/executor.crt")
    serial = getattr(args, "serial", None)
    if serial is not None:
        # Serial form (ticket executor-revocation-by-identity, ruling 1):
        # kill ONE credential (e.g. an orphaned predecessor serial) WITHOUT
        # revoking the executor identity. Incident-response tool.
        try:
            int(serial, 16)
            if not 1 <= len(serial) <= 64:
                raise ValueError("bad length")
        except (ValueError, TypeError):
            print(f"Error: --serial must be hex, 1-64 chars (got {serial!r})", file=sys.stderr)
            return 1

    # Resolve executor_id: explicit arg > local cert CN
    if executor_id is None:
        info = _parse_executor_cert(cert_path)
        if info is None:
            print(f"Error: certificate not found at {cert_path}", file=sys.stderr)
            print("Specify --executor-id or ensure the cert file exists.", file=sys.stderr)
            return 1
        executor_id = info["executor_id"]

    # Create client if not provided (for exec cert revoke entry point)
    if client is None:
        client = APIClient()

    try:
        result = client.post(
            f"/api/v1/admin/executors/{executor_id}/revoke",
            json={"serial": serial.casefold()} if serial else None,
        )
        revoked = result.get("revoked", False) if result else False
        # #687 CLI half: show what the core ASSERTS, not what the operator typed. The route answers a
        # duplicate serial-form revoke with the owner the revocation row stored, plus
        # requested_executor_id/executor_id_mismatch when they disagree. Before this the two prints
        # below echoed the local path variable, so the terminal was the fourth face still reading the
        # unverified value after the log and the response had been corrected. `asserted` falls back to
        # the typed value ONLY when the body names no owner at all (an older core), which is exactly
        # the pre-fix answer, so a paired repeat stays byte-identical on every shipped arm.
        asserted = (result or {}).get("executor_id") or executor_id
        # The note is gated on the CORE's own flag, never on the CLI's own arithmetic. An older core can
        # answer a different owner without setting executor_id_mismatch; printing that string in that
        # case would attribute a field to the server that the server never sent — the same invention the
        # ticket is about, arriving from the client side. So: display always follows the core, the flag
        # is quoted only when the core actually raised it.
        flagged = bool((result or {}).get("executor_id_mismatch"))
        # The core's own field name is reused rather than a new CLI coinage: one fact, one vocabulary.
        claimed = (result or {}).get("requested_executor_id") or executor_id
        # The core answers 200 with revoked=false when the serial it was given is
        # ALREADY revoked (identity form: the executor row already carries
        # revoked_at). Transport success is not semantic success, so the headline
        # follows the flag the summary line already prints (#666 precedent).
        if serial:
            print(
                "Certificate serial revoked (identity NOT revoked)."
                if revoked
                else "Certificate serial was already revoked (no change)."
            )
            print(f"  Executor ID:  {asserted}")
            if flagged:
                # Named on the face rather than left to the log, so an operator at a terminal sees the
                # disagreement at the moment they make it. Reuses the core's field name verbatim.
                print(
                    f"  NOTE:         serial belongs to {asserted}; this call was made as {claimed} "
                    "(executor_id_mismatch)"
                )
            print(f"  Serial:       {serial.casefold()}")
        else:
            # Identity form: the route has no mismatch arm — it resolves the row by this very id, so the
            # core never sets the flag here and no note can appear. Displaying `asserted` keeps the rule
            # (show what the core says) without inventing a second face for a fact that cannot occur.
            print("Certificate revoked." if revoked else "Executor identity was already revoked (no change).")
            print(f"  Executor ID:  {asserted}")
        if not serial and revoked:
            print("  Identity:     REVOKED (terminal — re-enrollment requires a NEW executor_id)")
        print(f"  Revoked:      {'Yes' if revoked else 'No'}")
        return 0
    except APIClientAuthenticationError as e:
        print(f"Authentication failed: {e}", file=sys.stderr)
        print("This command requires admin credentials (bearer token in config.json).", file=sys.stderr)
        return 1
    except APIClientError as e:
        print(f"Revoke failed: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Revoke failed: {e}", file=sys.stderr)
        return 1


def executor_heartbeat(args: Any) -> int:
    """Send heartbeat to core.

    Reads the executor certificate to extract the executor_id (CN),
    computes the cert fingerprint, and POSTs to /api/v1/heartbeat
    using an mTLS client. Prints the server's response.
    """
    cert_path = getattr(args, "cert_path", "/etc/venya/executor/executor.crt")
    key_path = getattr(args, "key_path", None)
    if key_path is None:
        key_path = str(Path(cert_path).with_suffix(".key"))  # type: ignore[assignment]

    info = _parse_executor_cert(cert_path)
    if info is None:
        print(f"Error: certificate not found at {cert_path}", file=sys.stderr)
        print("Run 'venya exec register' to create a certificate.", file=sys.stderr)
        return 1

    if not Path(key_path).exists():
        print(f"Error: private key not found at {key_path}", file=sys.stderr)
        return 1

    server_url = _get_server_url(args)
    if server_url == "unknown":
        print(
            "Error: server URL not configured. Pass --server-url (alias: --core-url) or set VENYA_SERVER_URL.",
            file=sys.stderr,
        )
        return 1

    # Compute SHA-256 fingerprint of the certificate over its DER encoding --
    # matching the server (ca.py compute_fingerprint) and executor (daemon.py)
    # convention. Hashing the PEM bytes produced a value that could never match
    # the admin-listing fingerprint for the same cert.
    try:
        from cryptography.hazmat.primitives import serialization

        cert_pem = Path(cert_path).read_bytes()
        cert = x509.load_pem_x509_certificate(cert_pem)
        der = cert.public_bytes(serialization.Encoding.DER)
        fingerprint = hashlib.sha256(der).hexdigest()
    except Exception as e:
        print(f"Failed to compute certificate fingerprint: {e}", file=sys.stderr)
        return 1

    executor_id = info["executor_id"]
    url = f"{server_url}/api/v1/heartbeat"

    # Plaintext http:// is REJECTED (ticket sec-sweep-low-informational #17, user
    # ruling 2026-09-21): this POST carries executor-identifying state, and silently
    # disabling TLS for an http:// URL was the CLI's only non-knob TLS-off path.
    # #508 AC5: this site held the original hand-written form of the rule; it now
    # calls the same shared guard as setup / register / renew, so there is one
    # refusal wording and one truth table instead of a copy per command. The ticket
    # id and the "not supported for the executor heartbeat" wording class are
    # preserved — the #17 pin in test_executor_heartbeat.py asserts both substrings.
    if not _require_https_server_url(
        server_url,
        site="the executor heartbeat",
        ticket="sec-sweep-low-informational #17",
        detail="this POST carries executor-identifying state",
    ):
        return 1

    # Build mTLS client
    #
    # #507: same anchor rule as renew. Note there is NO VENYA_TLS_VERIFY branch
    # here — the heartbeat has never honoured the knob, so this command has no
    # path that skips verification, and the anchor is always required. (Widening
    # the knob to the heartbeat would be a NEW bypass surface, not a fix; it is
    # deliberately not added here.)
    try:
        verify_cafile = _executor_verify_cafile(args, cert_path, purpose="the executor heartbeat")
    except APIClientError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    try:
        ssl_ctx = _build_ssl_context(
            cafile=verify_cafile,
            certfile=cert_path,
            keyfile=key_path,
            key_password=ssl_password_callback(),
        )
        with httpx2.Client(
            verify=ssl_ctx,
            timeout=10.0,
        ) as http_client:
            response = http_client.post(
                url,
                json={"executor_id": executor_id, "cert_fingerprint": fingerprint},
            )
            response.raise_for_status()
            data = response.json() if response.content else {}
    except httpx2.HTTPStatusError as e:
        print(f"Heartbeat failed: {e}", file=sys.stderr)
        return 1
    except httpx2.ConnectError as e:
        # #633: same shared classifier as `venya setup` and renew.
        print(dial_failure_text(e, url=server_url, default=f"Connection failed: {e}"), file=sys.stderr)
        return 1
    except httpx2.TimeoutException as e:
        print(f"Request timed out: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Heartbeat failed: {e}", file=sys.stderr)
        return 1

    revoked = data.get("revoked", False)
    new_cert_required = data.get("new_cert_required", False)

    print("Heartbeat Response")
    print(f"  Executor ID:     {executor_id}")
    print(f"  Revoked:         {'YES' if revoked else 'No'}")
    print(f"  Cert Rotation:   {'Required' if new_cert_required else 'Not Required'}")
    print(f"  Fingerprint:     {fingerprint}")

    if revoked:
        print("WARNING: This executor's certificate has been revoked.", file=sys.stderr)
        return 1

    return 0


def executor_audit(client: APIClient, args: Any) -> int:
    """View executor audit log.

    Dual-mode operation:
    - With explicit executor_id: audit a specific executor
    - Without executor_id: read CN from local cert file (same as exec cert revoke)

    Requires admin or auditor permission (bearer token in config.json).
    """
    executor_id = getattr(args, "executor_id", None)
    cert_path = getattr(args, "cert_path", "/etc/venya/executor/executor.crt")

    # Resolve executor_id: explicit arg > local cert CN
    if executor_id is None:
        info = _parse_executor_cert(cert_path)
        if info is None:
            print(f"Error: certificate not found at {cert_path}", file=sys.stderr)
            print("Specify an executor ID or ensure the cert file exists.", file=sys.stderr)
            return 1
        executor_id = info["executor_id"]

    try:
        params = {
            "limit": getattr(args, "limit", 100),
            "offset": getattr(args, "offset", 0),
        }
        if getattr(args, "hours", None):
            params["hours"] = args.hours
        if getattr(args, "days", None):
            params["days"] = args.days

        result = client.get("/api/v1/audit", params={**params, "executor_id": executor_id})
        events = result.get("events", [])

        # --json: byte-exact passthrough of the API envelope. BEFORE the
        # empty check: an empty log must still emit parseable JSON
        # ({"events": []}) — same ordering as cmd_list / cmd_audit (ticket
        # exec-audit-json-empty-case-unparseable).
        if getattr(args, "json", False):
            print(json.dumps(result, indent=2))
            return 0

        if not events:
            print(f"No audit events found for {executor_id}.")
            return 0

        print(f"Audit Events for {executor_id}")
        print(f"  {'ID':<5} | {'EVENT_TYPE':<25} | {'EXECUTOR_ID':<18} | {'USER':<10} | TIMESTAMP")
        print(f"  {'-'*5}-+-{'-'*25}-+-{'-'*18}-+-{'-'*10}-+-{'-'*23}")
        for event in events:
            fields = event.get("fields") or {}
            evt_executor_id = fields.get("executor_id", "-")
            user_id = event.get("user_id") or "-"
            print(
                f"  {event['id']:<5} | {event['event_type']:<25} | {evt_executor_id:<18} | "
                f"{user_id:<10} | {event['timestamp']}"
            )
        return 0
    except APIClientAuthenticationError as e:
        print(f"Authentication failed: {e}", file=sys.stderr)
        print("This command requires admin or auditor credentials.", file=sys.stderr)
        return 1
    except APIClientError as e:
        print(f"Audit query failed: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Audit query failed: {e}", file=sys.stderr)
        return 1


def executor_status(args: Any) -> int:
    """Show executor registration status.

    Reads local cert file and config to display registration status,
    certificate details, and health. No network calls.
    """
    cert_path = getattr(args, "cert_path", "/etc/venya/executor/executor.crt")
    server_url = _get_server_url(args)
    info = _parse_executor_cert(cert_path)

    if info is None:
        print("Executor Status")
        print(f"  Server URL:     {server_url}")
        print("  Registered:     No")
        print(f"  Certificate:    {cert_path}")
        print("  Status:         NOT REGISTERED")
        print("Run 'venya exec register' to register this executor.", file=sys.stderr)
        return 1

    not_after = info["not_after"]
    days_remaining = info["days_remaining"]

    if days_remaining < 0:
        status = "EXPIRED"
        exit_code = 1
    elif days_remaining < 7:
        status = "WARNING"
        exit_code = 0
    else:
        status = "OK"
        exit_code = 0

    print("Executor Status")
    print(f"  Executor ID:    {info['executor_id']}")
    print(f"  Server URL:     {server_url}")
    print("  Registered:     Yes")
    print(f"  Certificate:    {cert_path}")
    print(f"  Serial:         {info['serial']}")
    print(f"  Subject:        {info['executor_id']}")
    print(f"  Expires:        {not_after.isoformat()}")
    print(f"  Days Remaining: {days_remaining}")
    print(f"  Status:         {status}")

    if status == "WARNING":
        print("WARNING: Certificate expires in less than 7 days!", file=sys.stderr)
    elif status == "EXPIRED":
        print("  STATUS: EXPIRED", file=sys.stderr)

    return exit_code


# --- CA Key Management Commands (local, run on server) ---


def _resolve_ca_dir(args: Any) -> str:
    """Resolve the CA directory path.

    Default MUST match the server's ca_dir default (/var/lib/venya/ca,
    server config.py) and the --ca-dir help text in cli.py — the old
    /etc/venya/ca value existed nowhere in a deployment (ticket
    cli-ca-dir-default-mismatch).
    """
    return getattr(args, "ca_dir", None) or "/var/lib/venya/ca"


def cmd_admin_export_ca_cert(args: Any) -> int:
    """Export the CA certificate to a file or stdout.

    This command reads the CA certificate from the server's CA directory
    and writes it to the specified output file or stdout. The certificate
    is then distributed out-of-band to executor machines.
    """
    import sys
    from pathlib import Path

    ca_dir = _resolve_ca_dir(args)
    ca_cert_path = Path(ca_dir) / "ca.crt"

    if not ca_cert_path.exists():
        print(f"Error: CA certificate not found at {ca_cert_path}", file=sys.stderr)
        print("Run 'venya init' on the server to generate the CA.", file=sys.stderr)
        return 1

    cert_data = ca_cert_path.read_bytes()

    output = getattr(args, "output", None)
    if output:
        Path(output).write_bytes(cert_data)
        print(f"CA certificate exported to {output}")
    else:
        sys.stdout.buffer.write(cert_data)
        sys.stdout.buffer.write(b"\n")
        print("(CA certificate written to stdout — transfer securely)", file=sys.stderr)

    return 0


#: The sender-issuing CA's certificate file, in the same CA directory as `ca.crt`. Deliberately
# RE-TYPED, not imported: `test_capability_isolation.py::test_no_core_imports_in_source` keeps
# `venya_cli` standalone, so it names no server symbol; the parity cell in
# `packages/cli/tests/test_cli_export_sender_ca_cert_856.py` compares this string against
# `server.ca.SIEM_SENDER_CA_CERT_NAME` so the copy cannot drift silently.
SENDER_CA_CERT_NAME = "siem-sender-ca.crt"


def cmd_admin_export_sender_ca_cert(args: Any) -> int:
    """Export the sender-issuing CA's PUBLIC half — the bytes a collector anchor is copied from (#856).

    The local road, in the shape `export-ca-cert` already ships: this reads one certificate file out of
    the CA directory on the machine it runs on (the core) and issues no request, so it needs no ceremony
    and opens no new door. Only the certificate is opened — a collector never receives a private half,
    and a cell proves that a key block reaching this path is refused rather than printed. The pair is
    `siem-sender-ca.key` / `siem-sender-ca.crt`, and the core creates them itself the first time the
    armed SIEM stream mints a sender leaf (`CAManager.ensure_sender_ca`), so a core that has never armed
    a stream has nothing to export yet.
    """
    import errno
    import os
    import sys
    from pathlib import Path

    ca_dir = _resolve_ca_dir(args)
    sender_cert_path = Path(ca_dir) / SENDER_CA_CERT_NAME

    # The read is the question, not Path.exists(): a directory the caller cannot traverse makes
    # exists() answer False for a certificate that is sitting right there (#885), and telling an
    # operator the file is missing sends them off to re-mint a CA to cure a permissions read.
    try:
        cert_data = sender_cert_path.read_bytes()
    except FileNotFoundError:
        print(f"Error: sender-issuing CA certificate not found at {sender_cert_path}", file=sys.stderr)
        print(
            "The core writes this file the first time it mints a SIEM sender leaf: arm the audit stream "
            "on the core, or run 'venya init' there, then repeat this command.",
            file=sys.stderr,
        )
        return 1
    except OSError as exc:
        if exc.errno not in (errno.EACCES, errno.EPERM):
            raise  # some other real fault; this verb has no business re-describing it
        caller = f" (uid {os.getuid()})" if hasattr(os, "getuid") else ""
        print(
            f"Error: cannot read {sender_cert_path} — the sender-issuing CA directory {ca_dir} is not "
            f"readable by the user running this command{caller}. Nothing was written: this command "
            "cannot open the directory, so it cannot say whether the certificate is inside it.",
            file=sys.stderr,
        )
        print(
            "Run it as the user that owns the core's CA directory (on a core that is the venya user), "
            "or read the file from there — the certificate itself needs no re-mint. A per-user CLI "
            "install is usually not executable by that user, so run the CLI from the core's own "
            "environment: the installer's default puts it at /opt/venya/.venv/bin/venya, and a "
            "custom VENYA_INSTALL_DIR moves that path.",
            file=sys.stderr,
        )
        return 1
    if b"PRIVATE KEY" in cert_data:  # trust-boundary guard: a public half, or nothing
        print(
            f"Error: {sender_cert_path} holds a private key block, so it is not the certificate this "
            "command exports. Nothing was written; restore the certificate file and repeat.",
            file=sys.stderr,
        )
        return 1

    output = getattr(args, "output", None)
    if output:
        Path(output).write_bytes(cert_data)
        print(f"Sender-issuing CA certificate exported to {output}")
        print(
            "Anchor it on the collector and check the fingerprint before trusting it: "
            "openssl x509 -noout -fingerprint -sha256 -in <this file> on both ends must agree.",
            file=sys.stderr,
        )
    else:
        sys.stdout.buffer.write(cert_data)
        sys.stdout.buffer.write(b"\n")
        print(
            "(sender-issuing CA certificate — the public half a collector anchor is copied from; "
            "transfer it and compare its SHA-256 fingerprint on both ends)",
            file=sys.stderr,
        )

    return 0


# --- CA-key backup envelope (ticket fido2-device-layer-sweep-findings
# finding 5, canonical-format ruling 2026-09-21) --------------------------
# Canonical: b"VENYACA1" + PBKDF2 salt(16) + GCM nonce(12) + AES-256-GCM
# ciphertext+tag; KDF = PBKDF2HMAC(SHA256, 32, salt, 600_000). CLI-side, ONE
# implementation: the server's export/restore pair was retired by issue 336
# ruling A (`b7d814d`) and the CLI custody path owns this format. It is pinned
# by tests/test_cli_ca_key_format.py — frozen-spec cells re-founded at the CLI
# layer (independent decoder + reference-minted blob, both directions, no
# server import) (#609).
# Restore is a DUAL-FORMAT reader: canonical GCM primary + legacy alpha.11
# CBC (salt16 + iv16 + PKCS7 ct) read-only (precedent: the bootstrap-token
# dual-location reader) — no exported key material may be stranded.
_CA_BLOB_MAGIC = b"VENYACA1"
_CA_KDF_ITERATIONS = 600_000


def _derive_ca_backup_key(salt: bytes, passphrase: str) -> bytes:
    """PBKDF2-SHA256 key derivation for CA-key backup envelopes."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=_CA_KDF_ITERATIONS)
    return kdf.derive(passphrase.encode())


def _decrypt_ca_backup(data: bytes, passphrase: str) -> bytes:
    """Decrypt a CA-key backup blob (canonical GCM primary, legacy CBC read-only).

    Raises ValueError with an operator-actionable message on any format,
    passphrase, or tamper failure — never returns suspect material. The
    legacy CBC path runs FULL PKCS7 validation (the pre-fix check inspected
    only the last padding byte's RANGE). Padding alone is NOT authenticated,
    though: a wrong passphrase can pass strict PKCS7 by coincidence (~1/256),
    so the reconstructed bytes are additionally content-validated as a parseable
    PEM private key by `_validate_ca_key_pem` at all three custody entry
    sites (#297: export read, split pre-shard, restore reconstruct).
    """
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives import ciphers
    from cryptography.hazmat.primitives.ciphers import algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    if data.startswith(_CA_BLOB_MAGIC):
        body = data[len(_CA_BLOB_MAGIC) :]
        if len(body) < 16 + 12 + 16:  # salt + nonce + GCM tag minimum
            raise ValueError("backup file too small (canonical GCM envelope)")
        salt, nonce, ciphertext = body[:16], body[16:28], body[28:]
        try:
            return AESGCM(_derive_ca_backup_key(salt, passphrase)).decrypt(nonce, ciphertext, None)
        except InvalidTag:
            raise ValueError("invalid passphrase or corrupted backup (GCM authentication failed)") from None

    # Legacy alpha.11 CBC envelope: salt(16) + iv(16) + PKCS7-padded ciphertext.
    if len(data) < 16 + 16 + 16:
        raise ValueError("backup file too small")
    salt, iv, ciphertext = data[:16], data[16:32], data[32:]
    try:
        decryptor = ciphers.Cipher(algorithms.AES(_derive_ca_backup_key(salt, passphrase)), modes.CBC(iv)).decryptor()
        padded = decryptor.update(ciphertext) + decryptor.finalize()
    except ValueError:
        raise ValueError("invalid passphrase or corrupted backup (CBC)") from None
    pad = padded[-1] if padded else 0
    if pad < 1 or pad > 16 or pad > len(padded) or padded[-pad:] != bytes([pad]) * pad:
        raise ValueError("invalid passphrase or corrupted backup (PKCS7 validation failed)")
    return padded[:-pad]


def _validate_ca_key_pem[T: (bytes, memoryview)](data: T) -> T:
    """Fail closed unless `data` parses as a PLAINTEXT PEM private key.

    Compensating control for the unauthenticated legacy CBC reader: a wrong
    passphrase that coincidentally passes PKCS7 (~1/256) would otherwise be
    written to disk as ca.key behind a success banner. Applied at ALL THREE
    custody entry-path sites (#297 ruling Q3): export source read, split
    pre-shard, restore reconstruct — one function, no per-site variants.
    """
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    try:
        load_pem_private_key(data, password=None)
    except Exception as exc:
        raise ValueError("restored data is not a valid PEM private key") from exc
    return data


def cmd_admin_export_ca_key(args: Any) -> int:
    """Export the CA private key, encrypted with a passphrase.

    Reads the CA private key from disk, encrypts it using the canonical
    VENYACA1 envelope (AES-256-GCM, authenticated — finding-5 ruling), and
    writes the blob to the specified output file.

    The plaintext key is never written to disk or stdout. In memory it is held
    by one :class:`SecretHolder` (#538) that erases its own copy on release; the
    holder does not pin, and it does not remove copies made by other code — see
    ``secret_holder.py`` for what this covers and what it cannot.

    The passphrase the operator types here seals the exported key, so #573's length
    floor applies to it too: a value under the floor is refused before any blob is
    written, and the refusal carries the write-side sentence.
    """
    from pathlib import Path

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    ca_dir = _resolve_ca_dir(args)
    ca_key_path = resolve_ca_key_path(ca_dir)
    output_path = Path(args.output)

    if not ca_key_path.exists():
        print(f"Error: CA key not found at {ca_dir}", file=sys.stderr)
        print("Run 'venya init' on the server to generate the CA.", file=sys.stderr)
        return 1

    # Unwrap the at-rest envelope (#297): the file is PKCS#8-encrypted PEM on
    # every install since bc08030/3667c6e — the old raw read exported
    # ciphertext-of-ciphertext. Legacy plaintext files pass through; anything
    # that is neither fails LOUD with zero output written.
    raw_at_rest = ca_key_path.read_bytes()
    server_env_var = server_passphrase_env_for(ca_key_path)
    try:
        try:
            plaintext_key = unwrap_at_rest(raw_at_rest)
        except ValueError:
            plaintext_key = unwrap_at_rest(raw_at_rest, acquire_server_passphrase(server_env_var))
        plaintext_key = _validate_ca_key_pem(plaintext_key)  # entry-path validator, site 1
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    # #538: from here the root key lives in the one buffer this command owns, and
    # it is erased on every exit path — including the empty-passphrase refusal and
    # a write failure. The two local names are dropped right after the hand-off so
    # this frame keeps no reference to the producer's copy; dropping a name is not
    # erasing memory (see secret_holder.py for exactly what is and is not covered),
    # which is why the holder's claim is about its OWN copy.
    with SecretHolder(plaintext_key) as holder:
        del plaintext_key, raw_at_rest

        # #593: the tty gate, in the shipped shape of the sibling doors
        # (at_rest_key.acquire_server_passphrase :126-127, executor_key.acquire_write_passphrase
        # :146-147): NAMED refusal BEFORE any getpass call. This door has no env-var or argument
        # source by design (#593 AC4 — a value in argv or the environment is visible to other
        # processes and shell history), so off a terminal the honest answer is refusal, not the
        # getpass fallback that only WARNS "Password input may be echoed" before reading a CA-key
        # passphrase from a stream this code does not control. Nothing is written on this path;
        # the holder erases its buffer on this exit too (#538).
        if not sys.stdin.isatty():
            print(_ca_key_tty_refusal(), file=sys.stderr)
            return 1

        # Prompt for passphrase (twice for confirmation). The window spans both
        # prompts: the operator's typing time is part of how long the key sits
        # here, and it has no upper bound in the code.
        passphrase1 = None
        while passphrase1 is None:
            passphrase1 = getpass.getpass(
                f"Enter passphrase for encrypted key (at least "
                f"{MIN_PASSPHRASE_CODE_POINTS} characters; longer than "
                f"{MAX_PASSPHRASE_CODE_POINTS} is accepted too): "
            )
            passphrase2 = getpass.getpass("Confirm passphrase: ")
            if passphrase1 != passphrase2:
                print("Passphrases do not match. Try again.")
                passphrase1 = None

        # #554: an all-whitespace entry is as empty as no entry at all — the ruled shape
        # is deny-blank, and the sentence below is the shipped one, unchanged. The value
        # is never trimmed, so a passphrase whose spaces are content still encrypts with
        # exactly what the operator typed.
        if not _passphrase_has_material(passphrase1):
            print("Error: passphrase cannot be empty", file=sys.stderr)
            return 1

        # #573: the VENYACA1 WRITE door. The blob is written below this line
        # (`output_path.parent.mkdir` + the temp-file replace), and the only earlier I/O
        # is reading the CA key, so at this refusal nothing has been written — the
        # write-side clause is earned by the flow, not by habit. §6 names this path's
        # subject "the passphrase you enter at this prompt": there is no env var here.
        if _passphrase_is_below_floor(passphrase1):
            print(_short_passphrase_refusal(_TYPED_PROMPT_SUBJECT), file=sys.stderr)
            return 1

        # Derive encryption key from passphrase using PBKDF2
        salt = os.urandom(16)
        key = _derive_ca_backup_key(salt, passphrase1)

        # Encrypt with AES-256-GCM — canonical VENYACA1 envelope (finding-5
        # ruling): authenticated encryption, so tampering and wrong passphrases
        # fail LOUDLY at restore. The old CBC envelope validated only the last
        # padding byte and could restore silently-corrupted key material.
        # The scoped read-only view is what AESGCM is fed — no bytes copy leaves
        # the holder (the envelope bytes are the library's own output).
        nonce = os.urandom(12)
        with holder.view() as key_material:
            encrypted = AESGCM(key).encrypt(nonce, key_material, None)

        # Write: MAGIC(8) + salt(16) + nonce(12) + ciphertext+tag
        output_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        ensure_secret_dir(output_path.parent)
        blob_tmp: str | None = None
        try:
            with tempfile.NamedTemporaryFile(dir=output_path.parent, prefix=".venya-cabackup-", delete=False) as fd:
                blob_tmp = fd.name
                fd.write(_CA_BLOB_MAGIC + salt + nonce + encrypted)
                fd.flush()
                os.fchmod(fd.fileno(), 0o600)
            os.replace(blob_tmp, output_path)
        except BaseException:
            if blob_tmp is not None:
                try:
                    os.unlink(blob_tmp)
                except OSError:
                    pass
            raise

        print(f"CA key encrypted (AES-256-GCM) and exported to {output_path}")
        print("Store this file securely. It requires the passphrase to decrypt.")
        return 0


def cmd_admin_split_ca_key(args: Any) -> int:
    """Split the CA private key using Shamir's Secret Sharing.

    Creates N shares of the CA key where any K shares can reconstruct
    the key. Shares are written as individual files in the output directory.

    This is the recommended backup method for the CA key.
    """
    from pathlib import Path

    from .shamir import split

    ca_dir = _resolve_ca_dir(args)
    ca_key_path = resolve_ca_key_path(ca_dir)
    output_dir = Path(args.output_dir)

    if not ca_key_path.exists():
        print(f"Error: CA key not found at {ca_dir}", file=sys.stderr)
        print("Run 'venya init' on the server to generate the CA.", file=sys.stderr)
        return 1

    # Unwrap the at-rest envelope BEFORE sharding (#297, Q2): pre-fix this
    # silently split the at-rest ciphertext into plausible-looking shares.
    # A wrong server passphrase or garbage file dies LOUDLY here — zero
    # shards written. Shares then carry the plaintext PEM (the #39 validator
    # semantics applied pre-shard, entry-path site 2 of 3).
    raw_at_rest = ca_key_path.read_bytes()
    server_env_var = server_passphrase_env_for(ca_key_path)
    try:
        try:
            plaintext_key = unwrap_at_rest(raw_at_rest)
        except ValueError:
            plaintext_key = unwrap_at_rest(raw_at_rest, acquire_server_passphrase(server_env_var))
        plaintext_key = _validate_ca_key_pem(plaintext_key)
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    # #674: the unwrapped root-CA plaintext lives in the one buffer this command
    # owns from here, and is erased on every exit path — including the threshold
    # refusal below. `del` drops the producer's names; it does not erase the
    # producer's copy (#538's stated limit).
    with SecretHolder(plaintext_key) as holder:
        del plaintext_key, raw_at_rest

        threshold = args.threshold
        num_shares = args.shares

        if threshold > num_shares:
            print("Error: threshold cannot exceed number of shares", file=sys.stderr)
            return 1

        # The scoped read-only view is what the splitter is fed — no plaintext
        # bytes copy leaves the holder here. shamir builds its own payload
        # internally; that copy is the residual named in the #674 report, not a
        # thing this call site can erase.
        with holder.view() as key_material:
            shares = split(key_material, threshold=threshold, shares=num_shares)

    output_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    ensure_secret_dir(output_dir)

    for i, share in enumerate(shares):
        share_id = share[0]
        share_file = output_dir / f"share-{share_id:02d}"
        share_tmp: str | None = None
        try:
            with tempfile.NamedTemporaryFile(dir=output_dir, prefix=".venya-share-", delete=False) as fd:
                share_tmp = fd.name
                fd.write(share[1:])  # Store data only (ID is embedded)
                fd.flush()
                os.fchmod(fd.fileno(), 0o600)
            os.replace(share_tmp, share_file)
        except BaseException:
            if share_tmp is not None:
                try:
                    os.unlink(share_tmp)
                except OSError:
                    pass
            raise
        print(f"  Share {share_id}/{num_shares} written to {share_file}")

    print(f"\n{num_shares} shares created. Any {threshold} are needed to reconstruct.")
    print("Distribute shares to different locations/administrators.")
    print("Keep this directory secure and delete after distribution.")
    return 0


def cmd_admin_restore_ca_key(args: Any) -> int:
    """Restore the CA private key from shares or an encrypted backup.

    Two modes:
    - shares: Reconstruct using Shamir's Secret Sharing from N share files
    - backup: Decrypt from a passphrase-encrypted backup file — DUAL-FORMAT
      reader: canonical VENYACA1 GCM primary + legacy alpha.11 CBC read-only
      with FULL PKCS7 validation (finding-5 ruling; no exported key material
      is stranded)

    The passphrase this mode asks for is the one that sealed the blob, so #573's length
    floor is measured here too — in the READ wording, because this door unseals material
    that already exists rather than writing new key material: a value under the floor
    loads nothing and leaves the incumbent at-rest key untouched.
    """
    from pathlib import Path

    from .shamir import combine

    ca_dir = _resolve_ca_dir(args)
    ca_key_path = resolve_ca_key_path(ca_dir)
    mode = args.mode

    if mode == "shares":
        share_files = getattr(args, "shares", None)
        if not share_files or len(share_files) < 2:
            print("Error: at least 2 share files required for SSS restore", file=sys.stderr)
            return 1

        # Read shares (prepend ID byte back)
        shares = []
        for share_path_str in share_files:
            share_path = Path(share_path_str)
            if not share_path.exists():
                print(f"Error: share file not found: {share_path}", file=sys.stderr)
                return 1
            data = share_path.read_bytes()
            # We don't know the ID from the file, so we need to embed it
            # The share file is just the data bytes; ID must be provided
            # For simplicity, we expect the filename to encode the ID
            # e.g., share-01, share-02, etc.
            try:
                share_id = int(share_path.stem.split("-")[-1])
            except (ValueError, IndexError):
                print(
                    f"Error: cannot determine share ID from filename '{share_path.stem}'. "
                    f"Use filenames like 'share-01', 'share-02', etc.",
                    file=sys.stderr,
                )
                return 1
            shares.append(bytes([share_id]) + data)

        if shares and not shares[0][1:].startswith(b"V2"):
            # R-3359: the legacy pre-V2 branch REFUSES — warn-and-continue is
            # rejected. Nothing is combined, no secret material is returned or
            # written, and the one stderr line carries both repair arms: while the
            # primary works the repair is a re-split (arm 1); with a dead primary
            # the operator declares a key-custody incident and contacts the key
            # custodian (arm 2 — the supervised offline process lives in the docs,
            # not here). The URGENT V2 re-split duty is unconditional. The shape
            # is R8-ADDENDUM's: our words, no mechanism named, the key path
            # substituted, a remedy pointer — and per the amended custody ladder
            # it implies NO backup credential exists, because backup enrollment
            # is optional.
            print(
                f"The CA key at {ca_key_path} was not restored — these shares predate "
                "the V2 format, and a key that cannot be verified is never returned. "
                "URGENT: re-split a V2-marked set now; while the primary works, the "
                "repair is a re-split, and the legacy shares are destroyed afterwards. "
                "If the primary is gone, declare a key-custody incident and contact "
                "your key custodian (the owner or a named technical contact).",
                file=sys.stderr,
            )
            return 1

        try:
            reconstructed = combine(shares)
        except ValueError as e:
            print(f"Error reconstructing shares: {e}", file=sys.stderr)
            return 1

    elif mode == "backup":
        backup_file = getattr(args, "backup_file", None)
        if not backup_file:
            print("Error: --backup-file required for backup restore mode", file=sys.stderr)
            return 1

        backup_path = Path(backup_file)
        if not backup_path.exists():
            print(f"Error: backup file not found: {backup_path}", file=sys.stderr)
            return 1

        # #593: the same tty gate as the export door, same shipped exemplar shape. It belongs to
        # the BACKUP arm only — shares mode prompts nothing and must keep running headless. The
        # guard sits before the blob is read and before any getpass call: the incumbent at-rest
        # key keeps its bytes and nothing is decrypted on this path.
        if not sys.stdin.isatty():
            print(_ca_key_tty_refusal(read_path=True), file=sys.stderr)
            return 1

        encrypted_data = backup_path.read_bytes()
        passphrase = getpass.getpass(
            f"Enter passphrase to decrypt backup (a backup passphrase shorter than "
            f"{MIN_PASSPHRASE_CODE_POINTS} characters is refused here, before anything is "
            f"decrypted): "
        )
        # #573: the VENYACA1 READ door. The passphrase's job here is to UNSEAL a blob that
        # already exists, and the restore's own write (`atomic_write_key`) is below this
        # block, so this door speaks the read wording: the blessed block with the
        # `Nothing was written.` clause dropped. Nothing is decrypted, nothing is loaded,
        # and the incumbent at-rest key keeps its bytes.
        if _passphrase_is_below_floor(passphrase):
            print(_short_passphrase_refusal(_TYPED_PROMPT_SUBJECT, read_path=True), file=sys.stderr)
            return 1
        try:
            reconstructed = _decrypt_ca_backup(encrypted_data, passphrase)
        except ValueError as e:
            print(f"Error: {e}", file=sys.stderr)
            return 1

    else:
        print(f"Unknown restore mode: {mode}", file=sys.stderr)
        return 1

    # #674: the reconstructed root-CA plaintext from EITHER arm is handed to the
    # one buffer this command owns, and that copy is erased on every exit path —
    # including the validator refusal and the wrong-server-passphrase refusal.
    # As in export (#538), dropping the producer's name does not erase the
    # producer's copy; the holder's claim is about its OWN copy only.
    # The at-rest write happens INSIDE the view because restore_at_rest_bytes can
    # hand back its input unchanged (the legacy plaintext-target branch), so the
    # bytes the writer needs may still be the holder's own buffer.
    with SecretHolder(reconstructed) as holder:
        del reconstructed

        try:
            with holder.view() as key_material:
                validated = _validate_ca_key_pem(key_material)  # entry-path validator, site 3
                # Re-encrypt into the at-rest envelope before writing (#297): target-
                # format preserving, probe-verified against the current encrypted
                # file (wrong server passphrase -> LOUD, ZERO writes, byte-identity),
                # plaintext never persisted where the envelope is expected.
                at_rest_bytes = restore_at_rest_bytes(ca_key_path, validated)
                atomic_write_key(ca_key_path, at_rest_bytes)
        except ValueError as e:
            print(f"Error: {e}", file=sys.stderr)
            return 1

    print(f"CA key restored to {ca_key_path}")
    print("WARNING: All existing executor certificates signed by this CA are now valid again.")
    print("Consider rotating executor certificates after restore.")
    return 0


# --- Admin CA Management Commands ---


def _admin_ca_passphrase_or_none() -> str | None:
    """The configured admin CA/leaf passphrase, or None when there is no real one (#554).

    Unset, empty and whitespace-only all count as "no passphrase": a value made only of
    spaces carries no material, so encrypting a CA key with it is decoration, and the
    #547 refusal it used to slip past is exactly the check it defeats. The ruling is
    *deny whitespace* ("whitespace-only passphrase should not be
    acceptable"), the same shape the server's ``ca.py`` ``_load_passphrase()`` now uses.

    DENY, never TRIM: an acceptable value is returned byte-for-byte, so a passphrase
    whose spaces are content still opens the key it wrote.
    """
    passphrase = os.environ.get("VENYA_ADMIN_CA_KEY_PASSPHRASE")
    if passphrase is None or not passphrase.strip():
        return None
    return passphrase


def _passphrase_has_material(passphrase: str) -> bool:
    """True when a typed value carries material beyond whitespace (#554).

    The same blank-is-no-passphrase rule as ``_admin_ca_passphrase_or_none()``, shaped
    for a value the operator types at a prompt instead of an environment variable.
    Nothing is trimmed here — the caller keeps using the value exactly as typed.
    """
    return bool(passphrase.strip())


# --- #573: the passphrase LENGTH floor on the CA plane (carrier n15) ---
#
# Ruled wording (verbatim): "Deny whitespace-only passphrases and enforce a
# proper length passcode." The whitespace half shipped in #554; this is the length half,
# ruled from `wave14-specs-20261009/passphrase-length-flash3-s84.md` and counted in
# Unicode CODE POINTS on the decoded string BEFORE any encode (NIST SP 800-63B-4 counts
# each code point as one character, so an accented passphrase is never charged its UTF-8
# byte length — the number an operator typed is the number the door measures).
#
# The FLOOR is enforced; the CEILING is only STATED. Research clause C2 requires verifiers
# to PERMIT at least 64 characters, so no door here refuses above it:
# MAX_PASSPHRASE_CODE_POINTS exists to interpolate the stated limit and for nothing else.
#
# The CLI has no core/server dependency (same rule as the VENYACA1 codec above), so this
# is an ALIGNED COPY of the server's `ca.py` floor — same numbers, same blessed sentence,
# each plane carrying its own named constant. The server half is `server/ca.py`.
MIN_PASSPHRASE_CODE_POINTS = 15  # inclusive: a 15-code-point passphrase passes, 14 refuses
MAX_PASSPHRASE_CODE_POINTS = 64  # stated in the refusal text; never a refusal door

#: The passphrase an interactive prompt asked for has no variable name to point at, so the
#: blessed block's {VAR} slot carries this phrase instead (§6: "the command named in place
#: of `{VAR}`" because "that path has no env var until the operator types it").
_TYPED_PROMPT_SUBJECT = "the passphrase you enter at this prompt"


def _passphrase_is_below_floor(passphrase: str | None) -> bool:
    """True when a SUPPLIED passphrase carries material but is shorter than the floor (#573).

    The blank shapes are not this question: unset, empty and whitespace-only stay "no
    passphrase" (#554, shipped), which is what ``_admin_ca_passphrase_or_none()`` and
    ``_passphrase_has_material()`` answer. The floor runs AFTER that shape and never
    replaces it, and `None` here is that already-answered case — never "too short".
    Measured in code points on the decoded string, never on encoded bytes.
    """
    return passphrase is not None and len(passphrase) < MIN_PASSPHRASE_CODE_POINTS


def _short_passphrase_refusal(subject: str, *, read_path: bool = False) -> str:
    """Approved refusal text for a passphrase under the length floor (#573).

    The wording is the approved block (the design record §6, ruled as R5(a) of that
    ruling set) with only the two authorized corrections applied: the supported maximum
    stated plainly instead of "there is no maximum below 64 characters", and the floor
    number interpolated from ``MIN_PASSPHRASE_CODE_POINTS`` — the same constant the door
    measures with, so the sentence and the check cannot disagree.

    One builder, both doors, interpolating only the SUBJECT (an env-var NAME, or the
    blessed prompt phrase) — never the value, never its length. The read door takes the
    same block with exactly one clause deleted, ``Nothing was written.``; no other
    sentence is added or dropped on either side.
    """
    written_clause = "" if read_path else " Nothing was written."
    return (
        f"REFUSED: {subject} is set to a passphrase shorter than Venya's minimum.{written_clause}\n"
        "Why it matters: this passphrase is the only thing between a copied key file and the root\n"
        "of trust for this deployment, and short passphrases are what an attacker tries first.\n"
        "To fix it:\n"
        f"  1. Replace the value of {subject} with a passphrase of at least "
        f"{MIN_PASSPHRASE_CODE_POINTS} characters.\n"
        "     Spaces count as characters, but a passphrase made only of spaces counts as no passphrase.\n"
        f"  2. There is no rule about which characters appear — length is the only requirement, and\n"
        f"     Passphrases longer than {MAX_PASSPHRASE_CODE_POINTS} characters are accepted too — "
        f"{MAX_PASSPHRASE_CODE_POINTS} is the length Venya guarantees to support, not a maximum it enforces.\n"
        "  3. Provide the passphrase through the environment, never as a command-line argument\n"
        "     (command-line values are visible to other processes on the machine).\n"
        "Your existing CA was not modified by this refusal.\n"
        "Reference: docs/cert-rotation-runbook.md and docs/BACKUPS.md (CA file locations and rotation)."
    )


def _ca_key_tty_refusal(*, read_path: bool = False) -> str:
    """#593: named refusal for the CA-key custody doors when stdin is not a TTY.

    Same blessed block as ``_short_passphrase_refusal`` above (REFUSED / why it matters /
    numbered fix / nothing-modified clause / doc reference), and the same one-builder-
    both-doors shape: the read door drops the write clause and takes its own in its place.
    The text carries no value — there is nothing to redact, because the refusal reads no
    input at all; that is the point of gating before ``getpass``.
    """
    head = (
        "REFUSED: the CA-key backup passphrase must be typed at a terminal and stdin is not a TTY."
        if read_path
        else "REFUSED: the CA-key export passphrase must be typed at a terminal and stdin is not a TTY."
    )
    state = "Nothing was decrypted." if read_path else "Nothing was written."
    return (
        f"{head} {state}\n"
        "Why it matters: off a terminal the hidden prompt cannot control echo — the passphrase\n"
        "sealing this CA key would be read from a stream this command does not control, and the\n"
        "fallback only warns about echo rather than preventing it.\n"
        "To fix it:\n"
        "  1. Run this command from an interactive terminal (at the keyboard, or over ssh with a tty).\n"
        "  2. There is deliberately no passphrase argument or environment variable on this door: a\n"
        "     value in argv or the environment is visible to other processes, shell history and logs.\n"
        "Your existing CA was not modified by this refusal.\n"
        "Reference: docs/cert-rotation-runbook.md and docs/BACKUPS.md (CA file locations and rotation)."
    )


def _admin_ca_no_passphrase_refusal() -> str:
    """#547: refusal text for a passphrase-less ``venya admin init-admin-ca``.

    Shape copied from the shipped server rule (``server/ca.py``
    ``_unencrypted_key_refusal``, #537) — REFUSED / why it matters / numbered fix /
    "nothing was modified" / doc reference. Two facts are corrected for this caller:
    the key at stake is the ADMIN CA key written by the workstation CLI, and the CLI
    reads its OWN process environment, so step 1 names that environment first and
    mentions the installed core's env file only as where the same value already sits.
    """
    return (
        "REFUSED: the Venya admin CA key must never be stored unencrypted. Nothing was written.\n"
        "Why it matters: anyone who can read an unencrypted admin CA key can mint admin\n"
        "certificates that every Venya deployment trusts.\n"
        "To fix it:\n"
        "  1. Set VENYA_ADMIN_CA_KEY_PASSPHRASE in the environment of this command before you\n"
        "     run it. On an installed core the same value is already stored as\n"
        "     VENYA_ADMIN_CA_KEY_PASSPHRASE=... in /etc/venya/venya-core.env.\n"
        "  2. If this machine was set up with the Venya installer, re-running the installer reuses that\n"
        "     value and PRESERVES your existing admin CA key - it is not replaced.\n"
        "  3. Provide the passphrase through the environment, never as a command-line argument\n"
        "     (command-line values are visible to other processes on the machine).\n"
        "Nothing was created by this refusal: no directory, no key, no certificate.\n"
        "Reference: docs/cert-rotation-runbook.md and docs/BACKUPS.md (CA file locations and rotation)."
    )


def cmd_admin_init_admin_ca(args: Any) -> int:
    """Initialize the admin CA (create key/cert pair locally).

    Creates a new ECDSA keypair on the policy mint curve and a self-signed admin CA certificate. The key
    is always written encrypted with the passphrase from VENYA_ADMIN_CA_KEY_PASSPHRASE.
    If that variable is unset, empty, or made only of whitespace, the command refuses
    before touching the filesystem — no directory, no key, no certificate — and exits
    non-zero (#547, matching the server rule in ``server/ca.py``, #537; the whitespace
    half of that rule is #554). A value that carries material but is shorter than the
    ruled 15-code-point floor refuses the same way, with its own sentence (#573).
    """
    import os
    from datetime import datetime, timedelta
    from pathlib import Path

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import (
        BestAvailableEncryption,
        PrivateFormat,
    )
    from cryptography.x509.oid import NameOID

    # #547: refuse before ANY filesystem work — the server rule does exactly this
    # (``server/ca.py`` ``initialize()``, "#537: refuse before ANY filesystem work").
    # An empty value counts as unset, the same treatment the old encryption branch gave
    # it (`passphrase.encode() if passphrase else None`). #554 extends that to a
    # whitespace-only value, which is truthy and so sailed past the test above while
    # protecting nothing — the ruling is deny-blank, and the refusal stays #547's own
    # words because "no material" and "not set" are the same answer to this command.
    passphrase = _admin_ca_passphrase_or_none()
    if passphrase is None:
        print(_admin_ca_no_passphrase_refusal(), file=sys.stderr)
        return 1
    # #573: the length floor, asked AFTER the blank question and never instead of it. A
    # value with material but under 15 code points is refused here, before `output_dir`
    # is created — so the blessed sentence's `Nothing was written.` half is a fact about
    # this door, not a borrowed phrase.
    if _passphrase_is_below_floor(passphrase):
        print(_short_passphrase_refusal("VENYA_ADMIN_CA_KEY_PASSPHRASE"), file=sys.stderr)
        return 1

    output_dir = Path(args.output_dir)

    if output_dir.exists() and (output_dir / "admin-ca.key").exists():
        print(f"Error: admin CA already exists at {output_dir}", file=sys.stderr)
        return 1

    try:
        # Generate the ECDSA keypair on the policy mint curve
        private_key = ec.generate_private_key(_mint_curve())

        # Serialize the key — always encrypted; the guard at the top of this handler
        # refuses the passphrase-less case before any work is done (#547).
        key_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=PrivateFormat.PKCS8,
            encryption_algorithm=BestAvailableEncryption(passphrase.encode("utf-8")),
        )

        # Create directory
        output_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        ensure_secret_dir(output_dir)

        # Write key
        key_path = output_dir / "admin-ca.key"
        key_tmp: str | None = None
        try:
            with tempfile.NamedTemporaryFile(dir=output_dir, prefix=".venya-cakey-", delete=False) as fd:
                key_tmp = fd.name
                fd.write(key_pem)
                fd.flush()
                os.fchmod(fd.fileno(), 0o600)
            os.replace(key_tmp, key_path)
        except BaseException:
            if key_tmp is not None:
                try:
                    os.unlink(key_tmp)
                except OSError:
                    pass
            raise

        # Create self-signed CA certificate
        now = datetime.now(UTC)
        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Venya"),
                x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Admin Certificate Authority"),
                x509.NameAttribute(NameOID.COMMON_NAME, "Venya Admin CA"),
            ]
        )

        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + timedelta(days=3650))
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=None),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=False,
                    key_encipherment=False,
                    content_commitment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
        )

        cert = builder.sign(private_key, hashes.SHA256())
        cert_pem = cert.public_bytes(serialization.Encoding.PEM)

        cert_path = output_dir / "admin-ca.crt"
        cert_path.write_bytes(cert_pem)
        cert_path.chmod(0o644)

        print(f"Admin CA initialized at {output_dir}")
        print(f"  Key:  {key_path} (permissions: 600)")
        print(f"  Cert: {cert_path} (permissions: 644)")
        return 0
    except RuntimeError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Failed to initialize admin CA: {e}", file=sys.stderr)
        return 1


# #353 ruling R2 (batch approved 2026-10-02): forgery-charset gate on the
# admin identity before CA signing. CN/SAN interpolate the identity verbatim;
# structural characters — comma, double quote, backslash, equals, and control
# characters incl. CR/LF — would forge X.509 RDN/SAN structure in a cert this
# CA signs. REJECT, don't escape (ruled posture). Everything else is allowed:
# plain hostnames AND the shipped email-form identities (the server identity
# extractor prefers SAN RFC822) are untouched.
_IDENTITY_FORGERY_CHARS = frozenset(',"\\=') | {chr(c) for c in range(0x20)} | {chr(0x7F)}


def _identity_forgery_error(identity: str) -> str | None:
    """Return an actionable error string if the identity carries RDN/SAN
    structural forgery characters (or is empty); None when allowed."""
    if not identity:
        return "Invalid identity: must be a non-empty string"
    bad = sorted({c for c in identity if c in _IDENTITY_FORGERY_CHARS})
    if bad:
        shown = ", ".join(repr(c) for c in bad)
        return (
            f"Invalid identity {identity!r}: contains structural character(s) {shown}. "
            "Comma, double quote, backslash, equals, and control characters can forge "
            "X.509 RDN/SAN structure. Use a plain hostname or an email-style identity."
        )
    return None


# --- #547a: the admin LEAF key gets the same passphrase requirement as the admin CA ---
#
# Ruled 2026-10-09: the passphrase requirement extends to the admin's private key.
# Both writers of an admin private key — `admin generate-admin-cert` (the local CA mint)
# and `admin cert renew` (the RF-8b core mint) — therefore refuse before writing when
# `VENYA_ADMIN_CA_KEY_PASSPHRASE` is unset, empty, or whitespace-only, and write the key
# encrypted with it when it is set. Same ordering rule #547 shipped for the CA key: the
# refusal lands before ANY filesystem work, because a directory created and a key left
# plaintext on disk is not a refusal an operator can walk away from. #573 added the LENGTH
# floor to the same reading of that variable, asked immediately after the blank question.
#
# The whitespace half shipped in #554; the LENGTH half shipped right below this block
# (#573, carrier n15): both are ruled now, and both are measured here — a value with
# material but under the 15-code-point floor is refused by the same doors.
ADMIN_CA_SETUP_FRAGMENT = "Set VENYA_ADMIN_CA_KEY_PASSPHRASE, then run: venya admin init-admin-ca"


def _admin_leaf_key_passphrase_or_none() -> str | None:
    """The passphrase an admin leaf key must be written with, or None if there is none.

    Empty and whitespace-only both count as unset — the same treatment #547 gave the
    empty value (`passphrase.encode() if passphrase else None`), extended to the blank
    string that `if not passphrase` alone would wave through.

    #554: this is now one answer, not two hand-written ones. The leaf-key path and
    ``cmd_admin_init_admin_ca`` read the same variable, so both call
    ``_admin_ca_passphrase_or_none()`` — the ticket's "one shared predicate" law, and
    the reason a change to blankness cannot land on one path and miss the other.
    Behavior for this caller is unchanged.

    iid 794 records what that delegation does NOT mean: the value returned here seals an
    admin CLIENT key, not a signing authority's key. One name spanning two planes is the
    ruling; the per-site truth is carried in the operator sentences
    (``_admin_leaf_key_no_passphrase_refusal`` and
    ``api_client._admin_key_no_passphrase_refusal``), never in a second variable or a
    second predicate.
    """
    return _admin_ca_passphrase_or_none()


def _admin_leaf_key_no_passphrase_refusal(site: str) -> str:
    """The ONE refusal for writing an admin private key without a passphrase (#547a).

    Says what to set, then what to run, then what was NOT done. The read side is now
    symmetric with the write side (#565 Part B): the CLI opens an encrypted admin key at
    dial time through ``api_client._build_ssl_context``, reading the same variable through
    the same predicate, so the clause that used to live here — "the venya CLI cannot yet
    load an encrypted admin key for admin mTLS" — is FALSE and has been replaced by the
    fact. No severity language.

    iid 794 + #789/#790 (reconciled): the repair line is per-site. This door no longer
    interpolates ``ADMIN_CA_SETUP_FRAGMENT``, whose second half names the mint of a signing
    authority — a leaf-key door must not send the operator to create one. The sentence that
    replaces it is written to be true at BOTH of its callers, which the measurement settled:
    ``admin cert renew`` mints remotely and never opens a stored signing key, so its value is
    a fresh one to choose (pinned by ``TestMechanismAndSentenceAgree``), while
    ``admin generate-admin-cert`` signs locally and opens the stored authority key with the
    SAME variable, so there the value has to be the one already in place for it (pinned by
    ``TestLeafDoorsMakeNoCAClaim::test_generate_shares_one_value_with_the_stored_signing_key``).
    The class-of-value sentence from the landed repair text is kept in that conditional shape
    — "choose" is true at the renewal half and the shared-value half names the other — so
    neither ticket's assertion is edited away. The variable keeps one name across both admin
    planes (#554) and no predicate is split; the CA sites keep their wording byte-for-byte,
    and the #547a ordering — refuse before any filesystem work — is not edited here.
    """
    return (
        f"REFUSED: the admin private key written by {site} must never be stored unencrypted.\n"
        "Nothing was written.\n"
        "To fix it:\n"
        "  Set VENYA_ADMIN_CA_KEY_PASSPHRASE in the environment of this command to the\n"
        f"  passphrase this key should carry, then re-run the same command: {site}\n"
        "  The value is the passphrase of the key this command writes — a fresh value to\n"
        "  choose at a renewal that opens no stored signing key, and the value already in\n"
        "  use where one variable (#554) carries both admin planes, since that command\n"
        "  opens the stored key with it before writing anything new.\n"
        "Note: the key is written encrypted at rest with that passphrase, and the CLI opens\n"
        "it the same way when it dials for admin mTLS — set the variable in the environment\n"
        "of both commands. To read the key back by hand, supply the same passphrase:\n"
        "  openssl pkey -in <key-file> -passin env:VENYA_ADMIN_CA_KEY_PASSPHRASE\n"
        "Reference: docs/cert-rotation-runbook.md and docs/BACKUPS.md (CA file locations and rotation)."
    )


def _admin_leaf_key_encrypted_notice(key_path: Path) -> str:
    """The success-side statement of the same fact — one wording, both writers.

    The operator learns this from the command that succeeded, not from the next command
    that fails. #565 Part B: the pair IS usable for admin mTLS now, and the statement
    tells the operator which variable has to be set for the dial that reads it.
    """
    return (
        f"  Key encryption:  encrypted at rest with VENYA_ADMIN_CA_KEY_PASSPHRASE ({key_path})\n"
        "  Admin mTLS:      the CLI opens this key with that variable at dial time, so keep\n"
        "                   VENYA_ADMIN_CA_KEY_PASSPHRASE set in the environment of every\n"
        "                   admin command that presents this pair."
    )


def _admin_ca_plaintext_key_refusal() -> str:
    """#569 addendum: the two shipped #547 lines that are TRUE of the plaintext-key posture.

    ``venya admin generate-admin-cert`` meets this posture when the admin CA key sits
    unencrypted at rest while ``VENYA_ADMIN_CA_KEY_PASSPHRASE`` carries a real value, so
    the shipped block cannot be printed whole — its numbered repair steps tell the
    operator to set a variable they already set. Two lines of that block do state this
    posture and they are what the operator can act on: the headline refusal (which key,
    which posture, that nothing was written) and the shipped ``Reference:`` line (where
    the repair lives). Both are TAKEN FROM ``_admin_ca_no_passphrase_refusal()`` and are
    never retyped here, so no byte of approved wording can drift (the #554 precedent,
    and the same class this leg's B2 cell guards).

    The ``Reference:`` line is located BY PREFIX, never by index: a future edit that adds
    or moves block lines must not silently mis-aim the picker. If the prefix locates
    anything other than exactly one line — removed, or duplicated so the choice is
    ambiguous — this raises instead of quietly printing a shorter refusal. Fail-closed
    holds in that case too: the caller writes nothing and still exits non-zero.
    """
    prefix = "Reference:"
    lines = _admin_ca_no_passphrase_refusal().splitlines()
    references = [line for line in lines if line.startswith(prefix)]
    if len(references) != 1:
        raise AssertionError(
            f"the shipped admin CA refusal block located {len(references)} "
            f"{prefix!r} lines, expected exactly 1 — refusing to print a shorter "
            "refusal than the shipped block supports (fix the picker or the block, "
            "never both silently)"
        )
    return "\n".join([lines[0], references[0]])


#: #572 — the approved refusal for a wrong passphrase on the admin CA key, recorded verbatim
#: in the ruling (room dispatch 37 / the dispatch's §2, single-quoted there for exactness). This is the
#: ONE hand-written home of those bytes in the product tree — the refusal below and the test cells
#: read this constant, so a future edit changes the voice in a single place instead of chasing
#: copies (#568's single-home shape; the sibling cell pins that exactly one line types it).
#: #576 retrofits the fourth element of the ruled class (R8-ADDENDUM, decisions.md commit dd1de4c):
#: the sentence is now a TEMPLATE and carries the key path substituted — "our own words, no mechanism
#: named, the key path substituted, and a next-step pointer". The bytes around the path slot are the
#: #572-approved words unchanged; ``{key_path}`` is filled by the caller, never left literal.
ADMIN_CA_DECRYPT_REFUSAL = (
    "failed to decrypt the admin CA key at {key_path} with the provided passphrase. Nothing was written."
)

#: #576 — the fallback for the ONE case the caller has no key path to name. It keeps three of the
#: four ruled elements and stays honest: it names the key and says nothing was written, and it never
#: prints ``None`` into the operator's sentence. Server's twin (#574, ``_ca_key_decrypt_refusal``)
#: takes exactly this shape — path substituted when it exists, path clause dropped when it does not.
#: The pairing cell below pins that the two sentences differ ONLY by that clause.
ADMIN_CA_DECRYPT_REFUSAL_NO_PATH = (
    "failed to decrypt the admin CA key with the provided passphrase. Nothing was written."
)

#: Locator prefix for the doc-reference line that closes the refusal above (#572). The line is READ
#: out of the shipped #547 refusal instead of typed a second time here, and exactly one line may
#: match or the builder raises — a re-typed copy is the drift #553 was filed for.
REFERENCE_LINE_PREFIX = "Reference: docs/cert-rotation-runbook.md"


def _encrypted_key_is_parseable(serialization: Any, key_data: bytes) -> bool:
    """Shape C's probe: is this a structurally parseable ENCRYPTED key, or a damaged file?

    Measured at base (cryptography 50.0.0), asking with NO password: an intact encrypted key raises
    ``TypeError`` — the parser got far enough to know it needs one. Every damaged shape raises
    ``ValueError`` first: a truncated key, armor kept over a swapped body, armor kept over a
    non-base64 body. An unencrypted key or plain garbage raises nothing the probe can call encrypted.

    The branch is on the exception CLASS, which is documented API. Nothing here reads a message —
    coupling to the library's sentence is precisely the thing #572 removes from the operator's view.
    """
    try:
        serialization.load_pem_private_key(key_data, password=None)
    except TypeError:
        return True
    except ValueError:
        return False
    return False


def _admin_ca_wrong_passphrase_refusal(key_path: str | Path | None = None) -> str:
    """#572 — the approved sentence, then the shipped doc-reference line. Two lines, no library voice.

    The first line comes from ``ADMIN_CA_DECRYPT_REFUSAL`` with the key path substituted (#576 — the
    ruled class names WHICH key file failed, so an operator with more than one CA on a workstation is
    not told the right thing about the wrong file); the second is located by ``REFERENCE_LINE_PREFIX``
    inside the #547 refusal's own text. Zero writes have happened when this prints, which is what
    "Nothing was written." states, and that line plus the reference line are the next-step pointer.

    Args:
        key_path: The admin CA key file the command tried to unseal, when the caller has one. Every
            product call-site has one; ``None`` is the defensive shape, and it drops the path clause
            to ``ADMIN_CA_DECRYPT_REFUSAL_NO_PATH`` rather than formatting the template with ``None``.

    Returns:
        The refusal text: headline (path substituted, or the pinned pathless fallback) then the
        shipped reference line.
    """
    matches = [
        line.strip()
        for line in _admin_ca_no_passphrase_refusal().splitlines()
        if line.strip().startswith(REFERENCE_LINE_PREFIX)
    ]
    if len(matches) != 1:
        raise RuntimeError(f"expected exactly one doc-reference line in the shipped #547 refusal, found {len(matches)}")
    headline = ADMIN_CA_DECRYPT_REFUSAL.format(key_path=key_path) if key_path else ADMIN_CA_DECRYPT_REFUSAL_NO_PATH
    return f"{headline}\n{matches[0]}"


# --- #835: the mint marks its credential plane only when the operator names it ---
#
# The reader is ``server.ca.parse_plane_marker`` (packages/server/src/server/ca.py:899):
# it fails closed on a marker-less admin certificate, and ``middleware/auth.py`` turns
# that raise into a 403 whose sentence sends the operator back to a security-key ceremony.
# So a plane-less mint here produced a credential the product refuses on first use —
# success at the tool, 403 at the gate, discovered one command later. R-3159 chose the
# opt-in shape: the mint writes the machine-plane marker only under ``--machine-plane``
# and REFUSES without it; the flag is never implied (the parser at cli.py is the only
# place it is read — no default, no env var, no other option turns it on).
#
# The bytes are repeated HERE on purpose, not imported: this package is barred from
# importing server (tests/test_capability_isolation.py keeps venya-cli standalone), the
# same standing that repeats canonical_serial at the two print sites in this file.
# Keep byte-identical to ``server.ca._plane_marker_extension(ca.PLANE_MACHINE)`` — the
# arc at ca.py:873, the DER shape at ca.py:879-896, the machine write at ca.py:1247 —
# carried NON-critical (#588 option A: enforcement is app-side in the parser, and the
# parser stays criticality-blind). Parity is pinned in a test, both against this face
# (packages/cli) and against the live server constant (packages/server re-derives it).
_PLANE_MARKER_OID = x509.ObjectIdentifier("1.3.6.1.4.1.67159.1.1")


def _plane_marker_machine_extension() -> x509.UnrecognizedExtension:
    """The machine-plane marker extension, byte-identical to the server signer's.

    Mirrors ``server.ca._plane_marker_extension`` applied to ``PLANE_MACHINE``
    (packages/server/src/server/ca.py:879): a DER short-form UTF8String — tag 0x0C,
    definite short-form length — over the ASCII plane name. Callers add it with
    ``critical=False``, as the server signer does at ca.py:1247.
    """
    body = b"machine"
    return x509.UnrecognizedExtension(_PLANE_MARKER_OID, bytes([0x0C, len(body)]) + body)


def _admin_cert_plane_refusal() -> str:
    """The ONE refusal for an unflagged ``admin generate-admin-cert`` (#835, R-3159).

    Same family as the #547a doors above it — says what the bound is, then what to
    run, then what was NOT done — and names the same two-plane bound and the same
    ceremony the server's 403 names (``middleware/auth.py`` re-issue sentence, the
    parser's own ``predates the two-plane model`` clause), so an operator hears one
    story from both ends. No severity language.
    """
    return (
        "REFUSED: the admin gate admits only credentials marked for one of the two\n"
        "credential planes (machine / human), and this mint writes the machine-plane\n"
        "marker only when the operator names it — a certificate signed without a plane\n"
        "marker is refused 403 on its first use, not admitted.\n"
        "Nothing was written.\n"
        "To fix it:\n"
        "  Re-run the same command with --machine-plane to mint a machine-plane admin\n"
        "  credential, or sign in and pass the security-key ceremony again for a\n"
        "  short-lived human-plane certificate (the ceremony path is the only way to\n"
        "  mint that plane; this command never marks one).\n"
        "Reference: docs/cli-reference.md (venya admin generate-admin-cert) and\n"
        "docs/cert-rotation-runbook.md."
    )


def cmd_admin_generate_admin_cert(args: Any) -> int:
    """Sign an admin client certificate using the admin CA.

    Generates a new ECDSA keypair on the policy mint curve, signs it with the admin CA, and writes the
    cert and the key to the output directory. The key is written encrypted with
    ``VENYA_ADMIN_CA_KEY_PASSPHRASE`` (#547a — ruled that the passphrase
    requirement extends to the admin's own private key); with that variable unset,
    empty, or whitespace-only — or set but shorter than the #573 floor — the command
    refuses before touching the filesystem.

    The credential plane is opt-in (#835, R-3159): the mint marks the machine plane
    only under ``--machine-plane`` and refuses without it, before any filesystem
    work, because the product's admin gate fails closed on a marker-less leaf — the
    old success-and-dead-credential shape must not survive here.

    A marked mint is still not admission (#838): the machine-plane rules also check the
    identity against the server's ``VENYA_ADMIN_MTLS__KNOWN_ADMIN_IDS``, which this
    command cannot see. The success readout says so in plain words and never says whether
    the identity is on that list — the CLI has no sight of the server's configuration.
    """
    import os
    from datetime import datetime, timedelta
    from pathlib import Path

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    identity = args.identity
    problem = _identity_forgery_error(identity)
    if problem is not None:
        print(f"Error: {problem}", file=sys.stderr)
        return 1
    output_dir = Path(args.output_dir)

    # #547a: refuse BEFORE any filesystem work — including the CA reads below. An
    # unencrypted admin key is not written and not even attempted.
    leaf_passphrase = _admin_leaf_key_passphrase_or_none()
    if leaf_passphrase is None:
        print(_admin_leaf_key_no_passphrase_refusal("venya admin generate-admin-cert"), file=sys.stderr)
        return 1
    # #573: the floor on the write door, ahead of the CA reads below and of any write.
    if _passphrase_is_below_floor(leaf_passphrase):
        print(_short_passphrase_refusal("VENYA_ADMIN_CA_KEY_PASSPHRASE"), file=sys.stderr)
        return 1
    # #835 (R-3159): the plane door, behind the two passphrase doors above (M7: this
    # change must not move those earlier) and ahead of every filesystem write below.
    # ``getattr`` with the refusing default is the parser-only reading of #3: an absent
    # attribute is "the operator did not name the plane", never an implied one.
    if not getattr(args, "machine_plane", False):
        print(_admin_cert_plane_refusal(), file=sys.stderr)
        return 1

    # Resolve admin CA directory
    ca_dir_str = getattr(args, "ca_dir", None) or os.environ.get("VENYA_ADMIN_CA_DIR", "/var/lib/venya/ca/admin-ca")
    ca_dir = Path(ca_dir_str)

    ca_key_path = ca_dir / "admin-ca.key"
    ca_cert_path = ca_dir / "admin-ca.crt"

    if not ca_key_path.exists():
        print(f"Error: admin CA key not found at {ca_key_path}", file=sys.stderr)
        print(ADMIN_CA_SETUP_FRAGMENT, file=sys.stderr)
        return 1

    if not ca_cert_path.exists():
        print(f"Error: admin CA cert not found at {ca_cert_path}", file=sys.stderr)
        print(ADMIN_CA_SETUP_FRAGMENT, file=sys.stderr)
        return 1

    try:
        # Load admin CA key. #554: this read gate now asks the same question the write
        # path asks, through ``_admin_ca_passphrase_or_none()`` — unset, empty and
        # whitespace-only are one answer, "no passphrase".
        #
        # Measured, and said plainly: on THIS command the blank case was already refused
        # one guard earlier (the #547a leaf-key guard above reads the same variable and
        # denies blank), so the probe showed no operator-visible change here — a blank
        # value answers with the #547a refusal either way. What this edit fixes is the
        # gate itself: as written it treated a value of spaces as a passphrase and was
        # about to hand `b"   "` to the loader, which is the exact truthiness shape #554
        # was filed for. Routing it through the shared predicate means the next caller
        # that reaches this line — or any reordering of the guard above — cannot inherit
        # the hole. Defense in depth, not a new behavior for today's operator.
        #
        # Nothing is trimmed: a passphrase whose spaces are content is delivered
        # byte-for-byte and still decrypts the CA key it sealed.
        passphrase = _admin_ca_passphrase_or_none()
        # #573 read gate: the floor asks this door the same question it asks the write
        # doors, in the READ wording (the `Nothing was written.` clause dropped — this
        # gate only unseals a key that already exists). Defense in depth, the same
        # posture #554 documented at this line: the leaf-key guard above reads the same
        # variable and refuses a short value before the flow ever reaches here.
        if _passphrase_is_below_floor(passphrase):
            print(_short_passphrase_refusal("VENYA_ADMIN_CA_KEY_PASSPHRASE", read_path=True), file=sys.stderr)
            return 1
        key_data = ca_key_path.read_bytes()
        is_encrypted = b"ENCRYPTED" in key_data

        if is_encrypted and not passphrase:
            print(
                "Error: CA key is encrypted but VENYA_ADMIN_CA_KEY_PASSPHRASE is not set",
                file=sys.stderr,
            )
            return 1

        # #569: the complementary shape, which the gate above does not cover — the admin
        # CA key at rest is PLAINTEXT while a real passphrase IS configured. As shipped,
        # that pairing walked straight into the loader below and OpenSSL answered the
        # operator in its own words through the backstop handler at the foot of this
        # function ("Failed to sign admin certificate: Password was given but private key
        # is not encrypted."). The refusal was already correct in shape — rc 1, nothing
        # written — but #541 ruled this posture refuses loudly in OUR words, so the
        # `is_encrypted` fact that is computed one line above now decides it here, before
        # the loader is reached at all.
        #
        # The words are shipped, not authored: `_admin_ca_plaintext_key_refusal()` picks
        # the headline line and the `Reference:` line out of `_admin_ca_no_passphrase_refusal()`
        # by prefix, so the operator gets which key, which posture, that nothing was
        # written, AND where the repair is documented — the four things #569's Problem
        # asks of a refusal. The off-posture middle of that block (the passphrase-not-set
        # repair steps) is what the picker leaves out, not the whole tail.
        if not is_encrypted and passphrase:
            print(_admin_ca_plaintext_key_refusal(), file=sys.stderr)
            return 1

        # #572 — a wrong passphrase used to fall through to the backstop below and answer in
        # cryptography's own sentence. Scope, per the lead's
        # ruling (room dispatch 37): the approved sentence fires ONLY when a passphrase was supplied,
        # the file carries the encrypted marker, AND the probe says the file is a structurally
        # parseable encrypted key. The probe is the load-bearing part: the marker alone is True for
        # a TRUNCATED key and for armor kept over a body that no longer decodes, and telling an
        # operator their passphrase is wrong when the file is damaged sends them re-typing a correct
        # passphrase forever. Every shape outside that scope — a damaged file the probe will not
        # vouch for, and markerless garbage — still falls through to the untouched backstop; the
        # plaintext-key-plus-passphrase pairing is refused one guard earlier, by #569.
        if is_encrypted and passphrase and _encrypted_key_is_parseable(serialization, key_data):
            try:
                ca_key = serialization.load_pem_private_key(key_data, password=passphrase.encode())
            except ValueError:
                print(_admin_ca_wrong_passphrase_refusal(ca_key_path), file=sys.stderr)
                return 1
        else:
            ca_key = serialization.load_pem_private_key(key_data, password=passphrase.encode() if passphrase else None)
        ca_cert = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())

        # Generate new keypair for admin cert
        admin_key = ec.generate_private_key(_mint_curve())

        # Build certificate
        now = datetime.now(UTC)
        subject = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Venya"),
                x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Admin"),
                x509.NameAttribute(NameOID.COMMON_NAME, identity),
            ]
        )

        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_cert.subject)
            .public_key(admin_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + timedelta(days=90))
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    key_encipherment=False,
                    content_commitment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
                critical=False,
            )
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName(identity)]),
                critical=False,
            )
            # #835: reached only under --machine-plane (the refusal door above), and
            # it grants admission to the plane CHECK and nothing else — the leaf keeps
            # the four shipped extensions, the 90-day window, and the machine-plane
            # allowlist + revocation lookups the gate runs on that plane (auth.py:520
            # onward). Mirrored bytes; see _plane_marker_machine_extension's note.
            .add_extension(
                _plane_marker_machine_extension(),
                critical=False,
            )
        ).sign(ca_key, hashes.SHA256())

        # Create output directory
        output_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        ensure_secret_dir(output_dir)

        # Write the key ENCRYPTED (#547a). This replaced the shipped line
        # `# Write key (unencrypted — operator manages security)`, which stated the old
        # posture: the key went to disk in the clear and the operator was trusted to
        # guard it. The passphrase requirement extends to the
        # admin's private key, so the CLI applies it rather than deferring to operator
        # habit — and it says plainly, below, that the resulting pair is not yet
        # mTLS-loadable by this CLI.
        key_pem = admin_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=BestAvailableEncryption(leaf_passphrase.encode("utf-8")),
        )
        key_path = output_dir / "admin.key"
        key_tmp: str | None = None
        try:
            with tempfile.NamedTemporaryFile(dir=output_dir, prefix=".venya-key-", delete=False) as fd:
                key_tmp = fd.name
                fd.write(key_pem)
                fd.flush()
                os.fchmod(fd.fileno(), 0o600)
            os.replace(key_tmp, key_path)
        except BaseException:
            if key_tmp is not None:
                try:
                    os.unlink(key_tmp)
                except OSError:
                    pass
            raise

        # Write cert
        cert_pem = cert.public_bytes(serialization.Encoding.PEM)
        cert_path = output_dir / "admin.crt"
        cert_path.write_bytes(cert_pem)
        cert_path.chmod(0o644)

        # Print details. The serial renders in the ONE canonical form that server/core
        # utils `canonical_serial` defines (#481) at the width the certificate itself
        # carries (#862) — the value an operator pastes into `revoke-admin-cert`. This
        # package is barred from importing core (tests/test_capability_isolation.py keeps
        # venya-cli standalone), so the writer is this module's own `_canonical_serial_text`;
        # every print site calls it, so no two of them can disagree.
        serial_hex = _canonical_serial_text(cert.serial_number)
        not_after = cert.not_valid_after_utc

        print(f"Admin certificate signed for '{identity}'")
        print(f"  Serial:   {serial_hex}")
        print(f"  Expires:  {not_after.isoformat()}")
        print(
            "  Plane:    machine (marked at the operator's request — #835; the admin "
            "gate admits this credential on the machine-plane rules only)"
        )
        # #838: the plane line above names WHICH rules admit the credential; this one names
        # what those rules still ask for. The allow-list lives in the server's configuration
        # and this command never reads it, so the note states the condition and disclaims the
        # answer — a shipped claim of membership would be an unverifiable assertion (report
        # 473 §3, measured as a 403 with the mint printing success).
        print(
            "  Note:     the admin gate also requires this identity to be on the server's\n"
            "            admin allow-list (VENYA_ADMIN_MTLS__KNOWN_ADMIN_IDS). This command\n"
            "            cannot read that list, so it says nothing about whether the\n"
            "            identity is on it."
        )
        print(f"  Key:      {key_path} (permissions: 600)")
        print(f"  Cert:     {cert_path} (permissions: 644)")
        print(_admin_leaf_key_encrypted_notice(key_path))
        return 0
    except RuntimeError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Failed to sign admin certificate: {e}", file=sys.stderr)
        return 1


def cmd_admin_revoke_admin_cert(client: APIClient, args: Any) -> int:
    """Revoke an admin certificate by serial number via the API.

    Two callers, and only one of them can answer a ceremony. A **person's session** (a login bearer in this
    environment) spends ONE security-key ceremony before it dials: reaching a credential that lives in another
    admin slot takes the elevation token as the second credential (`routes/admin.py::_require_revoke_elevation`),
    and the workstation cannot tell from here whether a given serial sits inside the caller's own slot.
    `venya get --unmask` and `venya admin cert renew` compose the credential the same way.

    A **machine-plane certificate with no session behind it** is asked for nothing and dials with no token.
    That is not a shortcut around the gate: `/auth/elevate/challenge` is bearer-required
    (`dependencies.py::get_current_user` answers 401 "Missing authentication token"), and the admin middleware
    attaches an identity from a verified certificate only on `/api/v1/admin/` paths
    (`middleware/auth.py::_is_admin_route`), so asking that caller to elevate would burn a dial on a route it
    can never satisfy and close the verb's shipped own-slot path — `admin.py`'s own truth table carries
    "machine-plane certificate | its own slot | 200, unchanged". Cross-slot from that shape is refused by the
    route, and no ceremony answers it there either.

    The cost is the operator's, so it is stated before it is incurred: the revoke is final for that
    certificate, and putting the identity back means minting a new one, which is another ceremony.
    """
    import os
    import sys

    serial = args.serial
    reason = getattr(args, "reason", "unspecified")
    server_url = getattr(args, "server_url", None)

    # Resolve server URL
    if not server_url:
        server_url = os.environ.get("VENYA_SERVER_URL", "")
        if not server_url:
            server_url = client.config.server_url

    if not server_url:
        print("Error: server URL required. Pass --server-url or set VENYA_SERVER_URL", file=sys.stderr)
        return 1

    # Validate serial format (must be valid hex, up to 64 chars — the width the serial_number
    # columns store; #481 made 16 a write MINIMUM, never a ceiling)
    try:
        int(serial, 16)
        if len(serial) > 64:
            raise ValueError("Serial too long")
    except ValueError as e:
        print(f"Error: invalid serial format — must be hex string (up to 64 chars): {e}", file=sys.stderr)
        return 1

    # #847: the proof arm. Read the certificate file BEFORE any ceremony or dial, so a typo'd
    # path costs nothing — the same ordering rule the serial check above follows. The certificate
    # is public material; the private half is never read, never asked for, never sent.
    certificate_pem: str | None = None
    cert_path = getattr(args, "certificate_file", None)
    if cert_path:
        try:
            certificate_pem = Path(cert_path).read_text(encoding="utf-8")
        except OSError as e:
            print(f"Error: cannot read --certificate-file: {e}", file=sys.stderr)
            return 1

    url = server_url.rstrip("/")
    # The ceremony exists only where a session exists. Read it ONCE, before the try, so no arm of this
    # verb can ask for a touch that the caller has no way to answer (R-3202, option a).
    bearer_present = bool(getattr(client.config, "access_token", None))
    try:
        # One elevation ceremony BEFORE the dial, then exactly ONE revoke request — the sibling shape at
        # `cmd_admin_cert_renew` just above, taken over refuse-then-retry. A refused dial is a
        # security-class ledger row (`admin_cert_revoke_refused`), so a verb that dials bare and retries
        # would write a refusal on every ordinary cross-slot revoke and turn the signal that row exists to
        # carry into noise. Header-only transport: the server deleted the
        # query-param form (sec-auth-elevation-authz-hardening #13), because a token in a URL lands in the
        # access logs (cli-elevation-token-query-param-transport).
        #
        # The serial is validated above, so a typo still refuses for free — no ceremony asked, none spent.
        # The price goes on the screen first: an operator about to be asked to touch a key, for an act that
        # cannot be taken back, reads the cost before the prompt.
        print("This revokes one admin certificate, and the revoke is final for that credential.")
        extra_headers: dict[str, str] | None = None
        if bearer_present:
            refusal = _headless_pin_ceremony_refusal(client)
            if refusal:
                print(refusal, file=sys.stderr)
                return 1
            print("Authenticating with security key for elevation...")
            hint = _win_ceremony_hint("assertion")
            if hint:
                print(hint)
            extra_headers = {"X-Elevation-Token": _elevate(client)}
        else:
            # No session behind the certificate: say what is being skipped and why, so an operator reading
            # the screen knows the second credential was never offered rather than silently dropped.
            print(
                "No login session in this environment, so no elevation ceremony is asked for and this "
                "request carries no token — a credential in another admin slot needs a person's session."
            )

        payload: dict[str, object] = {"serial": serial, "reason": reason}
        if certificate_pem is not None:
            payload["certificate_pem"] = certificate_pem
        result = client.post(
            f"{url}/api/v1/admin/certs/revoke",
            json=payload,
            extra_headers=extra_headers,
        )
        # The route answers the repeat arm with `already_revoked=true` and the reason that is ON
        # RECORD, which is not the one typed into this call. The headline follows the answer instead
        # of asserting the action, so an operator can tell "this call did it" from "it was already
        # done". Same shape as the relay-credential arm (`cmd_admin_core_relay_cert`), and the exit
        # status is deliberately UNCHANGED — this is a reporting fix, not a behavior change.
        if (result or {}).get("already_revoked"):
            print(f"Certificate {result.get('serial', serial)} was already revoked (no change)")
        else:
            print(f"Certificate {serial} revoked (reason: {reason})")
        return 0
    except APIClientAuthenticationError as e:
        print(f"Authentication failed: {e}", file=sys.stderr)
        return 1
    except APIClientError as e:
        print(f"Revocation failed: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Revocation failed: {e}", file=sys.stderr)
        return 1


def cmd_admin_core_relay_cert(client: APIClient, args: Any) -> int:
    """Manage the core relay credential registry (#597).

    The credential the core presents at executor :8443 is minted by the installer with
    openssl and, before #597, appeared in no table — so it had no revocation path. This
    is the operator's verb against that registry: `list`, `revoke`, `register`.

    `revoke --cert-file` reads the serial OFF the certificate rather than trusting a
    typed one, through the same canonical writer (`_canonical_serial_text`) the admin mint
    print emits — the CLI is barred from importing core.utils.cert_serial
    (test_capability_isolation), so this package keeps one writer of the ruled form and
    every site shares it, which is what keeps the two prints byte-identical.
    """
    import os
    import sys

    sub = getattr(args, "core_relay_cert_command", None)
    if not sub:
        print("Error: specify a core-relay-cert subcommand: list, revoke, register", file=sys.stderr)
        return 1

    server_url = getattr(args, "server_url", None) or os.environ.get("VENYA_SERVER_URL", "") or client.config.server_url
    if not server_url:
        print("Error: server URL required. Pass --server-url or set VENYA_SERVER_URL", file=sys.stderr)
        return 1
    url = server_url.rstrip("/")
    base = f"{url}/api/v1/admin/core-relay-certs"

    try:
        if sub == "list":
            rows = client.get(base)
            return _print_core_relay_rows(rows, as_json=getattr(args, "json", False))

        if sub == "register":
            cert_file = getattr(args, "cert_file", None)
            pem_text = _read_cert_pem(cert_file)
            if pem_text is None:
                return 1
            created = client.post(base, json={"certificate_pem": pem_text})
            print(
                f"Registered relay credential {created.get('serial_number', '?')} "
                f"(CN {created.get('common_name', '?')}) — {'new row' if created.get('created') else 'already present'}"
            )
            return 0

        if sub == "revoke":
            serial = getattr(args, "serial", None)
            cert_file = getattr(args, "cert_file", None)
            if serial and cert_file:
                print("Error: pass either --serial or --cert-file, not both", file=sys.stderr)
                return 1
            if cert_file:
                pem_text = _read_cert_pem(cert_file)
                if pem_text is None:
                    return 1
                serial = _serial_from_pem(pem_text)
                if serial is None:
                    return 1
                print(f"Revoking the credential in {cert_file} — serial {serial}")
            if not serial:
                print("Error: revoke needs --serial or --cert-file", file=sys.stderr)
                return 1
            try:
                int(serial, 16)
                if len(serial) > 64:
                    raise ValueError("serial too long")
            except ValueError as e:
                print(f"Error: invalid serial format — must be hex string (up to 64 chars): {e}", file=sys.stderr)
                return 1
            reason = getattr(args, "reason", "unspecified")
            result = client.post(f"{base}/revoke", json={"serial": serial, "reason": reason})
            if result.get("already_revoked"):
                print(f"Relay credential {result.get('serial_number', serial)} was already revoked (no change)")
            else:
                print(f"Relay credential {result.get('serial_number', serial)} revoked (reason: {reason})")
            return 0

        print(f"Error: unknown core-relay-cert subcommand {sub!r}", file=sys.stderr)
        return 1
    except APIClientAuthenticationError as e:
        print(f"Authentication failed: {e}", file=sys.stderr)
        return 1
    except APIClientError as e:
        # A REFUSE_UNREGISTERED refusal lands here: the server 403s it, so the operator
        # reads the server's own remedy sentence rather than a bare "failed".
        print(f"Core relay credential request failed: {e}", file=sys.stderr)
        return 1


def _read_cert_pem(cert_file: str | None) -> str | None:
    """Read a certificate file, or print the problem and return None."""
    import sys
    from pathlib import Path

    if not cert_file:
        print("Error: --cert-file is required", file=sys.stderr)
        return None
    path = Path(cert_file)
    if not path.is_file():
        print(f"Error: no certificate at {path}", file=sys.stderr)
        return None
    try:
        return path.read_text()
    except OSError as e:
        print(f"Error: cannot read {path}: {e}", file=sys.stderr)
        return None


def _serial_from_pem(pem_text: str) -> str | None:
    """The canonical serial of a certificate, read off the certificate itself.

    Same writer the admin-mint print uses: `venya_cli` keeps one canonicaliser,
    `_canonical_serial_text`, because packages/cli/tests/test_capability_isolation.py
    bars this package from importing core.utils.cert_serial. Its parity against the
    shipped core function is pinned in test_executor_list_serial_width_682.py.
    """
    import sys

    try:
        from cryptography.x509 import load_pem_x509_certificate

        cert = load_pem_x509_certificate(pem_text.encode())
    except Exception as e:
        print(f"Error: {type(e).__name__}: could not read a certificate from the file ({e})", file=sys.stderr)
        return None
    return _canonical_serial_text(cert.serial_number)


def _print_core_relay_rows(rows: Any, as_json: bool) -> int:
    """Print the registry. JSON first because a script reading it wants the timestamps whole."""
    import json as _json
    import sys

    if as_json:
        print(_json.dumps(rows, indent=2, sort_keys=True))
        return 0

    items = rows if isinstance(rows, list) else []
    if not items:
        print(
            "No core relay credentials registered. A core that relays with nothing registered "
            "has an unrevocable relay credential — restart it (its boot ingests the credential it "
            "presents) or run: venya admin core-relay-cert register --cert-file <path>",
            file=sys.stderr,
        )
        return 0
    for r in items:
        state = "REVOKED" if r.get("revoked") else "live"
        print(
            f"  {r.get('serial_number', '?')}  CN={r.get('common_name', '?')}  {state}  "
            f"not_after={str(r.get('not_after'))[:10]}  reason={r.get('revoke_reason') or '-'}"
        )
    return 0


def cmd_admin_reissue_recovery_code(client: APIClient, args: Any) -> int:
    """Reissue the caller's own break-glass recovery code (admin role).

    Requires: a logged-in session whose user holds the admin role, the
    admin mTLS cert material, and a fresh WebAuthn elevation assertion —
    strictly more proof than holding the old code (ticket #296 ruling).
    The server returns the new code exactly once; the old one dies at the
    same instant (single live code).
    """
    try:
        elevation_token = _elevate(client)
        result = client.post(
            "/api/v1/admin/recovery-code/reissue",
            json={},
            extra_headers={"X-Elevation-Token": elevation_token},
        )
    except APIClientError as e:
        print(f"Recovery-code reissue failed: {e}", file=sys.stderr)
        return 1

    print("Recovery code re-issued. The previous code is now DEAD.")
    print("This code is shown ONCE — store it securely with your off-site backup set:")
    print(f"  {result['recovery_code']}")
    return 0


# Below the last `file:line` coordinate this file carries on
# `docs/beta-known-limitations.md`. The three exec verbs that dial the core through the
# SHARED client, and now carry the exec-family URL flag pair (`--core-url` /
# `--server-url`, dest=core_url), must consult `/etc/venya/executor.toml` — the fourth
# link of the precedence chain their own resolver documents just above, which the
# chokepoint in `run_command` had never read. `heartbeat` and `cert renew` are
# deliberately NOT listed:
# they resolve the URL through `_get_server_url` and build their own mTLS client, so the
# shared client's chain never decides which core they dial. `exec status` is NOT listed
# either — body-verified, it issues no request (it reads the local cert and prints the
# resolved URL), so it does not need the chokepoint to consult the host config.
_EXEC_URL_TOML_VERBS = frozenset({"audit", "list", "availability"})


def _exec_url_from_host_config(args: Any) -> str | None:
    """The fourth precedence link for the shared-client exec verbs, or None.

    (comment moved below the last cited coordinate in this file, beside the function
    it explains, so this line costs the page's pins nothing:)

    The documented chain is flag > VENYA_SERVER_URL > config.json > executor.toml >
    unknown -- `_get_server_url`'s own docstring, which the chokepoint in `run_command`
    stopped reading after config.json. An operator who passed no flag on a host with no
    usable config.json therefore reached the plaintext default and a refusal that named
    no repair he could use. Returns None -- "hand the client its own config chain,
    exactly as before" -- whenever a flag, the env, or a config.json the operator
    actually wrote has answered, so every other command stays byte-identical.
    """
    if getattr(args, "command", None) != "exec":
        return None
    if getattr(args, "exec_command", None) not in _EXEC_URL_TOML_VERBS:
        return None
    if getattr(args, "server_url", None) or getattr(args, "core_url", None):
        return None
    if os.environ.get("VENYA_SERVER_URL"):
        return None
    from .api_client import Config as CLIConfig

    try:
        configured = CLIConfig().server_url
    except Exception:  # nosec B110 — an unreadable config is "nothing configured"
        configured = None
    if configured and configured != DEFAULT_SERVER_URL:
        return None
    resolved = _get_server_url(args)
    # "unknown" is that resolver's SENTINEL for "nothing named a core" — never a dial
    # target. Handing it to the client would turn a clear plaintext refusal into
    # `server URL must be https:// — got 'unknown'`.
    return resolved if resolved and resolved != "unknown" else None


# --- #743 / PB-367: the agent principal ceremony -----------------------------------------
#
# `venya agent mint` runs the whole ceremony from the grantor's own session: generate the
# host key HERE (d1 — one key per host, generated at redemption, never leaving the machine
# that minted it), open the binding with the server, answer the server-issued challenge
# with the new key, redeem, and PRINT THE VERIFIED BINDING — the registry's attestation
# evidence (what was challenged, against which session credential, when) beside the
# credential, whose lifetime is its OWN clock (PB-367 agent-renew). `venya agent renew`
# (below) is the agent's own surface on its host: the credential renews itself from core
# and the new token lands there, so the manual copy happens once, at the grant.


def _agent_sign_hash(curve_name: str):
    """The hash the product signs ECDSA with for a curve name — the CLI's mirror of the
    server-side map in routes/executors.py (``_AGENT_KEY_HASHES``). A name outside it
    raises: refusing to guess is the rule the mint-curve resolver above already keeps."""
    by_curve = {"secp256r1": hashes.SHA256, "secp384r1": hashes.SHA384, "secp521r1": hashes.SHA512}
    try:
        return by_curve[curve_name]
    except KeyError:
        raise ValueError(
            f"curve {curve_name!r} has no signing-hash entry in the CLI's agent mirror; "
            "add it there — refusing to guess a hash for a curve nobody paired"
        ) from None


def _hand_key_curve_display(key) -> str:
    """The operator-facing curve name for the key IN HAND — the manual redeem verb's derivation
    (#913), the mirror of ``_mint_curve_display()`` keyed by the key's own curve name instead of
    the mint policy constant: the manual verb must never claim the policy's curve for a key it
    did not generate. A name with no bit-size entry is returned verbatim: the print never
    guesses a digit (refs #893 AC3, extended for the #913 surface)."""
    bits = _MINT_CURVE_DISPLAY_BITS.get(key.curve.name)
    return f"P-{bits}" if bits is not None else key.curve.name


def cmd_agent(client: APIClient, args: Any) -> int:
    """Dispatch `venya agent <subcommand>`."""
    sub = getattr(args, "agent_command", None)
    if sub == "mint":
        return cmd_agent_mint(client, args)
    if sub == "redeem":
        return cmd_agent_redeem(client, args)
    if sub == "renew":
        return cmd_agent_renew(client, args)
    print(
        "Error: venya agent needs a subcommand — `mint`, `redeem`, or `renew` (see `venya agent --help`).",
        file=sys.stderr,
    )
    return 1


def cmd_agent_renew(client: APIClient, args: Any) -> int:
    """Agent-initiated renewal: present the current credential, land the new one HERE.

    Run on the agent's own host — typically the harness box. Reads the credential token
    from --credential, posts to the renew door as that credential's bearer, and writes the
    new token back to the same file (0600). That is the mechanism by which the renewed
    credential reaches this machine directly from core: in the steady state nothing flows
    through the grantor's workstation, and the owner's FIDO2 keypress stays the GRANT (the
    mint ceremony), not a heartbeat.

    Exit codes: 0 renewed; 1 on any refusal (the server's reason and the named repair both
    print). A refusal at or after the credential's own lifetime means the re-grant ceremony
    — `venya agent mint` with the owner's keypress — is the only repair; there is no late
    renewal.
    """
    cred_path = Path(args.credential)
    if not cred_path.exists():
        print(
            f"Error: no credential file at {cred_path} — point --credential at the file holding the agent credential token.",
            file=sys.stderr,
        )
        return 1
    token = cred_path.read_text(encoding="utf-8").strip()
    if not token:
        print(f"Error: {cred_path} is empty — it must hold the agent credential token.", file=sys.stderr)
        return 1

    try:
        resp = client.post(
            "/api/v1/agents/renew",
            extra_headers={"Authorization": f"Bearer {token}"},
        )
    except APIClientError as e:
        print(f"Error: renewal refused: {e}", file=sys.stderr)
        if "expired" in str(e).lower():
            print(
                "The credential's own lifetime has passed — the re-grant ceremony is required: "
                "run `venya agent mint` with the owner's FIDO2 keypress.",
                file=sys.stderr,
            )
        return 1

    cred = resp["credential"]
    # The new token lands here, 0600, through the same restricted-fd idiom mint uses for keys.
    fd = os.open(cred_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(cred["token"] + "\n")
    os.chmod(cred_path, 0o600)

    print(f"Renewed: agent {resp['agent_id']} ({resp['agent_name']})")
    print(f"  new credential written to {cred_path} (0600) — the old token is superseded")
    print(
        f"  issued: {cred['issued_at']}  expires: {cred['expires_at']} "
        "(own 15-minute clock — renew before it passes)"
    )
    return 0


def cmd_agent_redeem(client: APIClient, args: Any) -> int:
    """The manual redeem/re-present path (#913): the ceremony's redemption door, performed by hand.

    `venya agent mint` redeems internally as its last step, so the primary redemption is
    customer-reachable through the product; THIS verb is the same door (`POST
    /api/v1/agents/redeem`) for the operator who holds the ceremony's pieces and needs the
    re-present path performed directly — the enrollment token the mint response carried,
    the attestation message the mint response carried (the exact string the host key signs),
    and the host private key the mint ceremony wrote. No server behavior is invented: the
    door's own checks ARE the checks, and a refusal prints the server's reason beside the
    named repair. No credential exists until the door attests.

    The credential file convention follows `venya agent renew`: the token is read from a
    file, never taken on the command line, so it never rides a shell history or a process
    list. The printed credential is shown ONCE, the mint ceremony's shape.

    Exit codes: 0 when the binding is verified and the credential issued; 1 on any refusal
    (missing/empty inputs, an unreadable key, or the server's refusal — each names its repair).
    """
    from cryptography.hazmat.primitives import serialization

    token_path = Path(args.enrollment_token_file)
    if not token_path.exists():
        print(
            f"Error: no enrollment-token file at {token_path} — point --enrollment-token-file at the "
            "file holding the single-use token the mint response carried.",
            file=sys.stderr,
        )
        return 1
    token = token_path.read_text(encoding="utf-8").strip()
    if not token:
        print(f"Error: {token_path} is empty — it must hold the enrollment token.", file=sys.stderr)
        return 1

    key_path = Path(args.key)
    if not key_path.exists():
        print(
            f"Error: no host key file at {key_path} — point --key at the private key the mint "
            "ceremony wrote (0600).",
            file=sys.stderr,
        )
        return 1
    try:
        private_key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    except Exception:
        print(
            f"Error: {key_path} is not a readable PEM private key — the ceremony refuses a claim it cannot sign with.",
            file=sys.stderr,
        )
        return 1
    public_pem = (
        private_key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )

    message = args.message
    if not message:
        print(
            "Error: --message is empty — it is the attestation message the mint response carried "
            "(the `attestation_message` field); the host key signs that exact string.",
            file=sys.stderr,
        )
        return 1

    # The signing hash follows the key's OWN curve through the CLI's mirror of the server-side
    # map — the same resolver `venya agent mint` uses, keyed by the key in hand. A curve outside
    # the mirror refuses rather than guesses.
    try:
        hash_cls = _agent_sign_hash(private_key.curve.name)
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    signature = private_key.sign(message.encode("utf-8"), ec.ECDSA(hash_cls()))

    try:
        redeem = client.post(
            "/api/v1/agents/redeem",
            json={
                "enrollment_token": token,
                "public_key_pem": public_pem,
                "signature": base64.b64encode(signature).decode("ascii"),
            },
        )
    except APIClientError as e:
        print(f"Error: the redemption was refused: {e}", file=sys.stderr)
        print(
            "The door's own checks are the refusal reasons: an unknown, spent, or expired enrollment "
            "token; a host key that is not the registered one; or a signature that does not answer "
            "the challenged nonce. Repair: run the ceremony again (`venya agent mint` with a fresh "
            "--key-out) — a spent or expired token is not re-presentable.",
            file=sys.stderr,
        )
        return 1

    att = redeem["attestation"]
    cred = redeem["credential"]
    print(f"Redeemed: agent {redeem['agent_id']}")
    print(f"  name:               {redeem['agent_name']}")
    print(f"  grantor:            {redeem['grantor_user_id']}")
    print(f"  posture:            {redeem['posture_class']}")
    print(
        f"  host key:           ECDSA {_hand_key_curve_display(private_key)}, fingerprint {redeem['keypair_fingerprint']}"
    )
    print(f"  attestation verified: {att['verified']} at {att['attested_at']}")
    print(f"  challenged:          {att['challenge']}")
    print(f"  anchor session:     {att['anchor_session_id']} (token jti {att['anchor_token_jti']})")
    print(
        "Agent credential — shown ONCE; carry it to the agent host once (`venya agent renew` on that host keeps it alive):"
    )
    print(f"  token:              {cred['token']}")
    print(f"  credential expiry:  {cred['expires_at']} (own 15-minute clock — renew before it passes)")
    print(f"  owning session:     {cred['owning_session_id']}")
    return 0


def cmd_agent_mint(client: APIClient, args: Any) -> int:
    """The full agent ceremony: keygen, mint, attest, redeem, print the verified binding.

    Exit codes: 0 when the binding is verified and the credential issued; 1 on any
    refusal (each names its repair). A refusal AFTER the mint (a redeem the server
    rejects) leaves the registry row UNATTESTED and says so — no credential exists, and
    the operator is not left guessing whether the ceremony half-completed.
    """
    from cryptography.hazmat.primitives import serialization

    key_out = Path(args.key_out)
    if key_out.exists():
        print(
            f"Error: {key_out} already exists — refusing to overwrite key material. "
            "Choose a new --key-out path, or remove the old file yourself.",
            file=sys.stderr,
        )
        return 1

    # 1. The host key, generated on THIS machine (d1: the binding unit is the keypair the
    #    agent host generates at redemption; the private half never leaves this file).
    private_key = ec.generate_private_key(_mint_curve())
    public_pem = (
        private_key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )
    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    key_out.parent.mkdir(parents=True, exist_ok=True)
    # O_CREAT's mode is masked by umask; the chmod after makes the 0600 exact, and the
    # write happens through the restricted fd so the key is never world-readable, if only
    # for the instant between create and chmod.
    fd = os.open(key_out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(private_pem)
    os.chmod(key_out, 0o600)

    # 2. Mint: the grantor's session opens the binding and receives the challenge.
    mint = client.post(
        "/api/v1/agents/mint",
        json={"agent_name": args.name, "posture_class": args.posture, "public_key_pem": public_pem},
    )

    # 3. Attest: sign the server-issued, domain-separated message with the new key.
    signature = private_key.sign(
        mint["attestation_message"].encode("utf-8"),
        # The resolver returns the hash CLASS; ECDSA takes an instance — the server's
        # verifier instantiates the same way (hash_cls()).
        ec.ECDSA(_agent_sign_hash(_MINT_CURVE_NAME)()),
    )

    # 4. Redeem: the server verifies the signature, stores the evidence, issues the
    #    credential over the verified binding.
    try:
        redeem = client.post(
            "/api/v1/agents/redeem",
            json={
                "enrollment_token": mint["enrollment_token"],
                "public_key_pem": public_pem,
                "signature": base64.b64encode(signature).decode("ascii"),
            },
        )
    except APIClientError as e:
        print(
            f"Error: the ceremony opened but the redemption was refused: {e}\n"
            f"The registry row for agent {mint.get('agent_id', '?')} stays UNATTESTED and no "
            "credential was issued — a refused attestation produces no usable agent. "
            "Repair: run the ceremony again (`venya agent mint` with a fresh --key-out).",
            file=sys.stderr,
        )
        return 1

    # 5. Print the VERIFIED BINDING — the attestation evidence beside the credential.
    att = redeem["attestation"]
    cred = redeem["credential"]
    print(f"Agent authorised: {redeem['agent_id']}")
    print(f"  name:               {redeem['agent_name']}")
    print(f"  grantor:            {redeem['grantor_user_id']}")
    print(f"  posture:            {redeem['posture_class']}")
    print(f"  host key:           ECDSA {_mint_curve_display()}, fingerprint {redeem['keypair_fingerprint']}")
    print(f"  attestation verified: {att['verified']} at {att['attested_at']}")
    print(f"  challenged:          {att['challenge']}")
    print(f"  anchor session:     {att['anchor_session_id']} (token jti {att['anchor_token_jti']})")
    print(
        "Agent credential — shown ONCE; carry it to the agent host once (`venya agent renew` on that host keeps it alive):"
    )
    print(f"  token:              {cred['token']}")
    print(f"  credential expiry:  {cred['expires_at']} (own 15-minute clock — renew before it passes)")
    print(f"  owning session:     {cred['owning_session_id']}")
    print(f"Host private key written: {key_out} (0600) — it never leaves this machine.")
    return 0
