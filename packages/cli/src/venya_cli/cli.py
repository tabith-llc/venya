# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""CLI argument parser."""

import argparse
import sys
from datetime import UTC
from typing import NoReturn

from venya_cli.api_client import cli_version_line


class _VersionAction(argparse._VersionAction):
    """``venya --version`` answers when the flag is used, not while the parser is built.

    ``create_parser`` runs for EVERY command, so a version string built there means an
    unreadable stamp would stop ``--help``, ``config show`` and ``exec status`` too —
    a version surface must not be able to brick the tool it describes (ticket #768,
    leg 1237's B1). The line is printed plain rather than through the help formatter,
    which would wrap a long build face and break the first-token rule.

    A local class, not an import: this package must stay standalone from ``core``.
    """

    def __call__(self, parser, namespace, values, option_string=None):
        parser._print_message(f"{cli_version_line()}\n", sys.stdout)
        parser.exit()


class _VenyaArgumentParser(argparse.ArgumentParser):
    """The store subcommand's missing-key error names the -- rescue.

    The greedy nargs="+" --roles list consumes the positionals when --roles is
    typed first, and argparse's bare "required: key" error then blames the
    operator for an argument they passed. The hint rides the error only on the
    store parser (its prog ends with " store"); every other subcommand's error
    path is argparse's own, unchanged.
    """

    def error(self, message: str) -> NoReturn:
        if self.prog.endswith(" store") and message == "the following arguments are required: key":
            message += (
                " — a leading --roles list consumes the positionals; "
                "separate roles from key/value with --, or type key/value before --roles"
            )
        super().error(message)


def create_parser() -> argparse.ArgumentParser:
    """Create the main CLI argument parser.

    Commands:
        venya setup <corename>                  # Save server URL + install core CA cert
        venya init <user_id>                    # Bootstrap
        venya store <key> [value] --roles <roles>  # Store a secret (--roles required;
        #                                           see 'venya store --help' for the -- form)
        venya get <key>                         # Retrieve a secret
        venya list [prefix]                     # List secrets
        venya delete <key>                      # Delete a secret
        venya audit [filters]                   # Query audit log
        venya siem reconcile                    # Compare the ledger's claim with a collector's report
        venya admin <subcommand>                # Admin operations
        venya role <subcommand>                 # Role management
        venya run <command>                     # Execute a command via executor
        venya exec <subcommand>                 # Executor lifecycle operations
        venya config <subcommand>               # Manage CLI configuration
        venya credential <subcommand>           # Manage credentials
        venya agent <subcommand>                # Agent principal ceremonies (authorise a named agent)
         venya enroll <token>                    # Enroll with enrollment token + security key
         venya login <user_id>                   # Authenticate with security key
    """
    parser = argparse.ArgumentParser(
        prog="venya",
        # #247: `venya --help` named VENYA_CONFIG zero times while the served install doc
        # uses it, so an operator with a mis-pointed path had no place to learn the rule.
        description=(
            "Venya — A secrets broker system for LLMs. "
            "Config: VENYA_CONFIG names the config FILE (default: ~/.config/venya/config.json, "
            "or the platform config dir beside it). It is never a directory, and when it is set "
            "the file it names must be readable — a path that yields no config stops there "
            "instead of dialing the built-in default server URL."
        ),
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable verbose output",
    )
    parser.add_argument(
        "--version",
        action=_VersionAction,
        help="Print the CLI version and the face it was built from, then exit",
    )

    subparsers = parser.add_subparsers(dest="command", help="Available commands", parser_class=_VenyaArgumentParser)

    # init
    init_parser = subparsers.add_parser("init", help="Bootstrap the core")
    init_parser.add_argument("user_id", help="User ID for first admin")
    init_parser.add_argument(
        "--skip-migrations",
        action="store_true",
        help=argparse.SUPPRESS,  # deprecated no-op; migrations run server-side at install
    )
    init_parser.add_argument(
        "--installation-reset",
        action="store_true",
        help=(
            "Reset core to pre-initialization state before starting: deletes every credential, "
            "enrollment token, role membership and session, every user except system, and the "
            "admin and user roles. Runs unattended while nothing is enrolled; on a core that "
            "already has an admin it takes a signed-in admin, and the wipe has no undo short of "
            "restoring a backup — every key has to be enrolled again."
        ),
    )

    # store
    store_parser = subparsers.add_parser("store", help="Store a secret")
    store_parser.add_argument("key", help="Secret key")
    store_parser.add_argument(
        "value",
        nargs="?",
        help="Secret value; '-' or omitted reads stdin BYTE-EXACT, incl. any trailing newline (interactive TTY: hidden prompt; use 'printf %%s' when piping single-line values)",
    )
    store_parser.add_argument(
        "--roles",
        nargs="+",
        required=True,
        help="Role(s) to scope the secret to (comma- and/or space-separated)",
    )
    store_parser.add_argument(
        "--key-version",
        default=None,
        help="Key version ID to encrypt with (default: server's active key version)",
    )
    store_parser.add_argument(
        "--metadata",
        "-m",
        action="append",
        default=None,
        help="Metadata key=value pair (can be specified multiple times)",
    )
    store_parser.add_argument(
        "--shape",
        default=None,
        help="How this secret is consumed (ssh-password, ssh-key, http-netrc, http-header-file, mysql-defaults, ipmi-passfile, askpass, sudo-stdin, env:NAME, or a custom name)",
    )
    store_parser.add_argument(
        "--usage",
        default=None,
        help="Command template for humans/agents; reference the secret only via {secret_path} (e.g. 'sshpass -f {secret_path} ssh user@host cmd')",
    )

    # The auto-generated usage line presents "--roles ROLES [ROLES ...] key [value]",
    # an order this parser misparses: a leading --roles list greedily consumes the
    # positionals, and the "required: key" error it produces never names the -- rescue.
    # The usage line now presents the order that PARSES, and the failure names the
    # separator itself. The usage string is a hand-carried list (and argparse adds the
    # "usage: " prefix itself), so test_cli_store.py pins it against the parser's own
    # options — adding an option here without adding it there goes red.
    store_parser.usage = (
        "venya store [-h] key [value] --roles ROLES [ROLES ...] "
        "[--key-version KEY_VERSION] [--metadata METADATA] [--shape SHAPE] [--usage USAGE]"
    )

    # get
    get_parser = subparsers.add_parser("get", help="Retrieve a secret")
    get_parser.add_argument("key", help="Secret key")
    get_parser.add_argument(
        "--unmask",
        action="store_true",
        help="Return plaintext (requires re-authentication)",
    )

    # list
    list_parser = subparsers.add_parser("list", help="List secrets")
    list_parser.add_argument("prefix", nargs="?", help="Optional key prefix filter")
    list_parser.add_argument(
        "--user-id",
        default=None,
        help="User ID for authentication (required if no token stored)",
    )
    list_parser.add_argument(
        "--executor",
        default=None,
        help="Filter by executor metadata field",
    )
    list_parser.add_argument(
        "--purpose",
        default=None,
        help="Filter by purpose metadata field",
    )
    list_parser.add_argument(
        "--username",
        default=None,
        help="Filter by username metadata field",
    )
    list_parser.add_argument(
        "--json",
        action="store_true",
        help="Output in JSON format",
    )

    # delete
    delete_parser = subparsers.add_parser("delete", help="Delete a secret")
    delete_parser.add_argument("key", help="Secret key to delete")

    # update-metadata
    update_meta_parser = subparsers.add_parser("update-metadata", help="Update metadata for a secret")
    update_meta_parser.add_argument("key", help="Secret key to update")
    update_meta_parser.add_argument(
        "--metadata",
        "-m",
        action="append",
        default=None,
        help="Metadata key=value pair (can be specified multiple times)",
    )
    update_meta_parser.add_argument(
        "--shape",
        default=None,
        help="How this secret is consumed (ssh-password, ssh-key, http-netrc, http-header-file, mysql-defaults, ipmi-passfile, askpass, sudo-stdin, env:NAME, or a custom name)",
    )
    update_meta_parser.add_argument(
        "--usage",
        default=None,
        help="Command template for humans/agents; reference the secret only via {secret_path} (e.g. 'sshpass -f {secret_path} ssh user@host cmd')",
    )

    # audit
    # #733 AC5: this face renders the stored DISPLAY text, so the help names that and points at
    # the authoritative column instead of leaving the reader to guess which of two texts it got.
    audit_parser = subparsers.add_parser(
        "audit",
        help="Query audit log (command text is the stored display copy; "
        "execution_sessions.command_argv is the authoritative argument list, which is not part of this response)",
    )
    audit_parser.add_argument("--user", help="Filter by user ID")
    audit_parser.add_argument("--key", help="Filter by secret key")
    audit_parser.add_argument("--start-date", help="Start date (ISO format)")
    audit_parser.add_argument("--end-date", help="End date (ISO format)")
    audit_parser.add_argument("--days", type=int, help="Query last N days")
    audit_parser.add_argument("--hours", type=int, help="Query last N hours")
    # #874: the route has filtered on this all along (server/routes/audit.py, the `event_type`
    # branch); the flag names it so one event family is readable without paging the whole log.
    audit_parser.add_argument(
        "--event-type",
        help="Filter by event type, exact match (e.g. secret_value_disclosed)",
    )
    audit_parser.add_argument("--limit", type=int, default=100, help="Max results (default 100)")
    audit_parser.add_argument("--offset", type=int, default=0, help="Result offset")
    audit_parser.add_argument(
        "--json",
        action="store_true",
        help="Output in JSON format",
    )

    # siem (iid 882, `R-3240` A3): the collector-side reconciliation. Read-local by design — the wire
    # cannot answer this question (leg 2242 measured that it cannot), so both sides are files and the
    # verb has to work on a host that cannot reach the core at all.
    siem_parser = subparsers.add_parser(
        "siem",
        help="SIEM stream operations",
        description="Operations over the audit stream sent to a SIEM collector.",
    )
    siem_sub = siem_parser.add_subparsers(dest="siem_command")
    reconcile_parser = siem_sub.add_parser(
        "reconcile",
        help="Report which (id, timestamp) pairs the ledger claims that the collector's census does not hold",
        description=(
            "Reads the core's claim side (an export-pack directory, or any file of JSON rows) and the "
            "collector's census side (the same row shape, exported from the collector's own store), pairs "
            "them on (id, timestamp) per docs/siem-audit-stream-schema.md §4, and prints reconciled, "
            "mismatch with the pairs named, or inconclusive. A clean run means no claimed pair is absent "
            "from what the collector reported holding — never that every row arrived. "
            "Exit 0 reconciled, 1 mismatch, 2 inconclusive."
        ),
    )
    reconcile_parser.add_argument(
        "--claim",
        required=True,
        help="Path to the core's claim: a Governance Export Pack directory, or a file of JSON rows",
    )
    reconcile_parser.add_argument(
        "--census",
        required=True,
        help="Path to the collector's report: JSON rows carrying the same id and timestamp names",
    )

    # admin
    admin_parser = subparsers.add_parser("admin", help="Admin operations")
    admin_sub = admin_parser.add_subparsers(dest="admin_command")

    # admin enroll
    enroll_parser = admin_sub.add_parser("enroll", help="Enroll a new user")
    enroll_parser.add_argument("user_id", help="User ID to enroll")

    # admin remove
    remove_parser = admin_sub.add_parser("remove", help="Remove a user")
    remove_parser.add_argument("user_id", help="User ID to remove")

    # admin configure-user
    configure_parser = admin_sub.add_parser("configure-user", help="Configure user settings")
    configure_parser.add_argument("user_id", help="User ID to configure")
    # #625: the `--timeout` option is gone. It wrote `users.session_timeout`, a column
    # no expiry decision reads, and the command refuses locally until a settings flag
    # that reaches a READ field joins `cmd_admin_configure` (see that function).

    # admin list
    # #742: the verb reads four environment inputs on the way to the core, and the
    # help named none of them — the discovery path was "run it, be refused, infer
    # the variables elsewhere". The sentence is the same one the generated reference
    # section carries (test_admin_list_env_inputs_742.py ties the two faces).
    admin_list_parser = admin_sub.add_parser(
        "list",
        help="List all registered users",
        description=(
            "Reaches the core and lists every registered user. Five environment "
            "inputs are read: the address is resolved in the order VENYA_SERVER_URL, "
            "then config.json (managed by `venya config`), then the built-in default "
            "http://localhost:8000 — this verb has no --server-url flag, so with "
            "nothing set the default is dialed. VENYA_ADMIN_CERT and VENYA_ADMIN_KEY "
            "name the admin certificate pair: when both are set and readable the "
            "command authenticates with the certificate and no ceremony is needed, "
            "otherwise it asks for a security key. VENYA_CA_CERT names the CA bundle "
            "used to verify the core's TLS certificate (the variable the installer "
            "advertises); SSL_CERT_FILE names it too and is read when VENYA_CA_CERT "
            "is unset; when neither is set the CA "
            "installed by `venya setup` is used, and when neither resolves the dial "
            "is refused. --json changes only the output format. "
            "The admin-gate outcome, named here and in the generated "
            "reference — the core's admin gate answers this path with 403 when the "
            "admin certificate is missing or does not verify against the admin CA, "
            "when it is revoked, or when the certificate's identity is not on this "
            "core's admin allow-list; the refusal detail names the failed check, and "
            "docs/deployment-config.md names the allow-list slot and the admin mTLS "
            "keys."
        ),
    )
    admin_list_parser.add_argument(
        "--json",
        action="store_true",
        help="Output in JSON format",
    )

    # admin create-user
    create_user_parser = admin_sub.add_parser("create-user", help="Create a new user and issue an enrollment token")
    create_user_parser.add_argument("username", help="User ID (e.g. 'jsmith')")
    create_user_parser.add_argument(
        "--display-name",
        help="Human-readable display name",
    )
    create_user_parser.add_argument(
        "--roles",
        help="Comma-separated list of role names to assign",
    )
    create_user_parser.add_argument(
        "--json",
        action="store_true",
        help="Output in JSON format",
    )

    # admin set-command-policy
    set_policy_parser = admin_sub.add_parser("set-command-policy", help="Set executor command policy")
    set_policy_parser.add_argument(
        "preset",
        choices=["strict", "balanced", "permissive"],
        help="Policy preset",
    )
    # --custom (ticket cli-set-policy-custom-key-mismatch #289) REMOVED: it
    # posted a dead key the API silently dropped. Each list below maps 1:1 to
    # a real AdminSetCommandPolicyRequest field and REPLACES that stored list
    # (replace-not-union) — an omitted flag leaves the stored list untouched.
    set_policy_parser.add_argument(
        "--custom-allowed",
        nargs="+",
        default=None,
        metavar="COMMAND",
        help="Allowed-commands list (comma- and/or space-separated); REPLACES the stored list",
    )
    set_policy_parser.add_argument(
        "--custom-dangerous",
        nargs="+",
        default=None,
        metavar="PATTERN",
        help="Dangerous-patterns list (comma- and/or space-separated); REPLACES the stored list",
    )

    # admin get-command-policy
    get_policy_parser = admin_sub.add_parser("get-command-policy", help="Get current executor command policy")
    get_policy_parser.add_argument(
        "--json",
        action="store_true",
        help="Output in JSON format",
    )

    # admin add-allowed-command
    add_cmd_parser = admin_sub.add_parser("add-allowed-command", help="Add a command to the strict allowlist")
    add_cmd_parser.add_argument("command_path", help="Full path to allowed command")

    # admin key-version
    kv_parser = admin_sub.add_parser("key-version", help="Key version management")
    kv_sub = kv_parser.add_subparsers(dest="kv_command")

    list_parser = kv_sub.add_parser("list", help="List all key versions")
    list_parser.add_argument(
        "--json",
        action="store_true",
        help="Output in JSON format",
    )
    deactivate_parser = kv_sub.add_parser("deactivate", help="Deactivate a key version")
    deactivate_parser.add_argument("version_id", help="Version ID")
    revoke_kv_parser = kv_sub.add_parser("revoke", help="Revoke a key version")
    revoke_kv_parser.add_argument("version_id", help="Version ID")
    kv_sub.add_parser("rotate-status", help="Show rotation job progress")
    rollback_parser = kv_sub.add_parser("rollback", help="Roll back a failed rotation job")
    rollback_parser.add_argument("job_id", help="Rotation job ID")

    # admin rotate-key
    admin_sub.add_parser("rotate-key", help="Rotate the key encryption key")

    # admin core-relay-cert  (#597: the core's own relay client credential registry)
    crc_parser = admin_sub.add_parser(
        "core-relay-cert",
        help="Manage the core relay client credentials (the certificate the core presents at executor :8443)",
    )
    crc_sub = crc_parser.add_subparsers(dest="core_relay_cert_command")
    crc_list_parser = crc_sub.add_parser("list", help="List registered core relay credentials")
    crc_list_parser.add_argument("--json", action="store_true", help="Output in JSON format")
    crc_revoke_parser = crc_sub.add_parser("revoke", help="Revoke a core relay credential by serial")
    crc_revoke_parser.add_argument(
        "--serial",
        default=None,
        help=(
            "Hex serial of the relay credential to revoke (up to 64 chars, any case/padding). "
            "Give this OR --cert-file. A serial the registry does not name is REFUSED, not accepted."
        ),
    )
    crc_revoke_parser.add_argument("--reason", default="unspecified", help="Revocation reason (default: unspecified)")
    crc_revoke_parser.add_argument(
        "--cert-file",
        default=None,
        help=(
            "Revoke the serial READ from this certificate instead of typing one. "
            "Mutually exclusive with --serial; one of the two is required."
        ),
    )
    crc_register_parser = crc_sub.add_parser("register", help="Register a core relay credential from its certificate")
    crc_register_parser.add_argument("--cert-file", required=True, help="Path to the relay client certificate (PEM)")

    # admin revoke-executor
    revoke_executor_parser = admin_sub.add_parser("revoke-executor", help="Revoke an executor certificate")
    revoke_executor_parser.add_argument("executor_id", help="Executor ID to revoke")
    revoke_executor_parser.add_argument(
        "--serial",
        default=None,
        help=(
            "Revoke ONLY this certificate serial (hex, up to 64 chars) without revoking "
            "the executor identity — for orphaned/predecessor credentials. Omit for the "
            "identity form (terminal: re-enrollment then requires a NEW executor_id)."
        ),
    )

    # admin remove-executor
    remove_executor_parser = admin_sub.add_parser(
        "remove-executor",
        help="Remove an executor row (revokes its current certificate; refused while execution sessions are retained)",
    )
    remove_executor_parser.add_argument("executor_id", help="Executor ID to remove")

    # admin executor-enroll
    enroll_executor_parser = admin_sub.add_parser(
        "executor-enroll",
        help=(
            "Generate an enrollment token for an executor — the admin certificate this road answers "
            "to lives on the core host, so run it there"
        ),
        description=(
            "Generate an enrollment token for an executor. The credential this road answers to is the "
            "core's own admin client certificate, which lives on the core host and is never copied off "
            "it, so the command is run there. From a workstation it runs with a person's admin "
            "certificate from `venya admin cert renew` loaded in this shell."
        ),
    )
    enroll_executor_parser.add_argument("executor_id", metavar="EXECUTOR_ID", help="Executor ID to enroll")
    enroll_executor_parser.add_argument(
        "--output-dir",
        dest="output_dir",
        default=None,
        help="Directory to write token and CA certs (creates token, core-server-ca.crt, admin-ca.crt)",
    )

    # admin list-executor-tokens (#753's read path — occupancy without psql)
    list_executor_tokens_parser = admin_sub.add_parser(
        "list-executor-tokens",
        help="List enrollment-token occupancy for one executor — states and timestamps, never token material",
    )
    list_executor_tokens_parser.add_argument("executor_id", metavar="EXECUTOR_ID", help="Executor ID to inspect")

    # admin list-tokens
    list_tokens_parser = admin_sub.add_parser("list-tokens", help="List all enrollment tokens for a user")
    list_tokens_parser.add_argument("user_id", help="User ID")
    list_tokens_parser.add_argument(
        "--json",
        action="store_true",
        help="Output in JSON format",
    )

    # admin issue-token
    issue_token_parser = admin_sub.add_parser("issue-token", help="Revoke old tokens and issue a new enrollment token")
    issue_token_parser.add_argument("user_id", help="User ID")
    issue_token_parser.add_argument(
        "--json",
        action="store_true",
        help="Output in JSON format",
    )

    # admin revoke-token
    revoke_token_parser = admin_sub.add_parser(
        "revoke-token", help="Revoke one enrollment token by its plane-tagged id"
    )
    revoke_token_parser.add_argument(
        "token_id",
        help="Plane-tagged token id: 'user:<id>' or 'exec:<id>'. A bare integer names a row in both "
        "token planes and the server refuses it.",
    )

    # admin re-enroll
    re_enroll_parser = admin_sub.add_parser("re-enroll", help="Deactivate credentials and issue a new enrollment token")
    re_enroll_parser.add_argument("user_id", help="User ID to re-enroll")
    re_enroll_parser.add_argument(
        "--json",
        action="store_true",
        help="Output in JSON format",
    )

    # admin export-ca-cert
    export_cert_parser = admin_sub.add_parser(
        "export-ca-cert", help="Export the CA certificate (for distribution to executors)"
    )
    export_cert_parser.add_argument(
        "--output",
        "-o",
        help="Output file path (default: stdout)",
    )
    export_cert_parser.add_argument(
        "--ca-dir",
        help="CA directory path (default: /var/lib/venya/ca)",
    )

    # admin export-sender-ca-cert
    export_sender_cert_parser = admin_sub.add_parser(
        "export-sender-ca-cert",
        help="Export the sender-issuing CA certificate (the public half a collector anchor is copied from)",
    )
    export_sender_cert_parser.add_argument(
        "--output",
        "-o",
        help="Output file path (default: stdout)",
    )
    export_sender_cert_parser.add_argument(
        "--ca-dir",
        help="CA directory path (default: /var/lib/venya/ca)",
    )

    # admin export-ca-key
    export_key_parser = admin_sub.add_parser(
        "export-ca-key", help="Export the CA private key (encrypted with passphrase)"
    )
    export_key_parser.add_argument(
        "--output",
        "-o",
        required=True,
        help="Output file path for encrypted key",
    )
    export_key_parser.add_argument(
        "--ca-dir",
        help="CA directory path (default: /var/lib/venya/ca)",
    )

    # admin split-ca-key
    split_key_parser = admin_sub.add_parser("split-ca-key", help="Split CA key using Shamir's Secret Sharing")
    split_key_parser.add_argument(
        "--threshold",
        "-t",
        type=int,
        required=True,
        help="Minimum shares needed to reconstruct (K)",
    )
    split_key_parser.add_argument(
        "--shares",
        "-s",
        type=int,
        required=True,
        help="Total number of shares to create (N)",
    )
    split_key_parser.add_argument(
        "--output-dir",
        "-d",
        required=True,
        help="Directory to write share files",
    )
    split_key_parser.add_argument(
        "--ca-dir",
        help="CA directory path (default: /var/lib/venya/ca)",
    )

    # admin restore-ca-key
    restore_key_parser = admin_sub.add_parser("restore-ca-key", help="Restore CA key from shares or encrypted backup")
    restore_key_parser.add_argument(
        "--mode",
        choices=["shares", "backup"],
        required=True,
        help="Restore mode: from shares (SSS) or from encrypted backup file",
    )
    restore_key_parser.add_argument(
        "--shares",
        nargs="+",
        help="Share files for SSS restore (e.g., share-1 share-2 share-3)",
    )
    restore_key_parser.add_argument(
        "--backup-file",
        help="Encrypted backup file for backup restore mode",
    )
    restore_key_parser.add_argument(
        "--ca-dir",
        help="CA directory path (default: /var/lib/venya/ca)",
    )

    # admin init-admin-ca
    init_admin_ca_parser = admin_sub.add_parser(
        "init-admin-ca",
        help="Initialize the admin CA (create key/cert pair; requires VENYA_ADMIN_CA_KEY_PASSPHRASE)",
    )
    init_admin_ca_parser.add_argument(
        "--output-dir",
        required=True,
        help="Directory to create admin CA key/cert in",
    )

    # admin generate-admin-cert
    gen_admin_cert_parser = admin_sub.add_parser("generate-admin-cert", help="Sign an admin client certificate")
    gen_admin_cert_parser.add_argument(
        "identity",
        help="Admin identity (used as CN and SAN DNS name)",
    )
    gen_admin_cert_parser.add_argument(
        "--ca-dir",
        default=None,
        help="Admin CA directory path (default: $VENYA_ADMIN_CA_DIR or /var/lib/venya/ca/admin-ca)",
    )
    gen_admin_cert_parser.add_argument(
        "--output-dir",
        required=True,
        help="Directory to write admin cert/key to",
    )
    # #835 (R-3159): the plane is opt-in and implied by nothing — a boolean flag, no
    # default, no environment variable, no other option turns it on; this parser is the
    # ONLY place it is read. Without it the command refuses (see the plane door in
    # cmd_admin_generate_admin_cert) because the admin gate 403s an unmarked leaf.
    gen_admin_cert_parser.add_argument(
        "--machine-plane",
        action="store_true",
        help=(
            "Mark the minted certificate for the machine credential plane. Opt-in: without "
            "this flag the command refuses and writes nothing — the admin gate admits only "
            "plane-marked credentials (two-plane model, RF-6). Human-plane certificates come "
            "from the sign-in security-key ceremony, never from this command."
        ),
    )

    # admin revoke-admin-cert
    revoke_admin_cert_parser = admin_sub.add_parser(
        "revoke-admin-cert",
        help=(
            "Revoke an admin certificate by serial number (final for that credential; a person's "
            "session spends one ceremony)"
        ),
        description=(
            "Revoke an admin certificate by serial number. What it asks of the caller depends on the "
            "caller: a person's login session spends one security-key ceremony before it dials, because a "
            "credential in another admin slot takes an elevation token besides the session, and the "
            "workstation cannot tell from here which slot a serial sits in. The core's own machine-plane "
            "certificate is asked for nothing and carries no token — it revokes a serial in its own slot, "
            "and reaching another slot is refused with no ceremony that answers it. The revoke is final "
            "for that credential: bringing the identity back means minting a new certificate."
        ),
    )
    revoke_admin_cert_parser.add_argument(
        "--serial",
        required=True,
        help="Hex serial number of certificate to revoke",
    )
    revoke_admin_cert_parser.add_argument(
        "--reason",
        default="unspecified",
        help="Revocation reason (default: unspecified)",
    )
    revoke_admin_cert_parser.add_argument(
        "--certificate-file",
        default=None,
        help=(
            "PEM file of the certificate whose serial is being revoked. Only needed when the core's "
            "registry holds no row for that serial (a registry restore can lose one): the CA "
            "signature on the certificate is the proof the CA issued it, verified by the core "
            "against its admin anchors. The certificate is public material — the private half is "
            "never read, never asked for."
        ),
    )
    revoke_admin_cert_parser.add_argument(
        "--server-url",
        default=None,
        help="Core server URL (default: VENYA_SERVER_URL, then config.json)",
    )

    # admin reissue-recovery-code
    admin_sub.add_parser(
        "reissue-recovery-code",
        help="Reissue your own break-glass recovery code (session + elevation + admin mTLS)",
    )

    # admin cert — the readout (RF-8a `status`) and the renewal (RF-8b `renew`).
    admin_cert_parser = admin_sub.add_parser(
        "cert",
        help="Admin certificate management (status, renew)",
        description=(
            "Admin certificate management. `status` is read-local — it reads the "
            "certificate only, with no request, no security-key ceremony and no "
            "private key. `renew` mints a fresh short-lived certificate from the "
            "core, which takes a login session plus a security-key ceremony; on "
            "Windows that ceremony opens only from an interactive desktop session, "
            "not from a remote or scheduled shell."
        ),
    )
    admin_cert_sub = admin_cert_parser.add_subparsers(dest="admin_cert_command")

    # admin cert status
    admin_cert_status_parser = admin_cert_sub.add_parser(
        "status",
        help="Show the admin certificate's remaining lifetime (read-local, no network)",
    )
    admin_cert_status_parser.add_argument(
        "--cert-path",
        dest="cert_path",
        default=None,
        help=(
            "Path to the admin certificate (default: $VENYA_ADMIN_CERT). "
            "The private key is never read — a lifetime check needs only the certificate."
        ),
    )
    admin_cert_status_parser.add_argument(
        "--within",
        dest="within",
        type=int,
        default=None,
        metavar="MINUTES",
        help=(
            "Also advise renewing if the certificate dies inside MINUTES of job-window "
            "minutes (the advisory never changes the exit code)"
        ),
    )

    # admin cert renew
    admin_cert_renew_parser = admin_cert_sub.add_parser(
        "renew",
        help="Mint a fresh short-lived admin certificate (session + security-key ceremony)",
        description=(
            "Mint a fresh short-lived admin certificate from the core and write the "
            "certificate and its NEW private key locally, atomically. A first mint needs "
            "three things set before it can write anything: an output certificate path "
            "(--cert-path / VENYA_ADMIN_CERT), an output key path (--key-path / "
            "VENYA_ADMIN_KEY), and the passphrase that encrypts the key it writes "
            "(VENYA_ADMIN_CA_KEY_PASSPHRASE); with any one of the three missing the command "
            "refuses and nothing is minted. It also needs a "
            "login session (run `venya login` first) and one security-key ceremony. "
            "The renewal never presents the old certificate: the mint is bound to the "
            "session, so an already-expired credential is not a credential this "
            "request can use. On Windows the ceremony opens only from an interactive "
            "desktop session, not from a remote or scheduled shell."
        ),
    )
    admin_cert_renew_parser.add_argument(
        "--cert-path",
        dest="cert_path",
        default=None,
        help=(
            "Where to write the new certificate (default: $VENYA_ADMIN_CERT). This is "
            "an OUTPUT path — `renew` writes it and never reads a certificate from it."
        ),
    )
    admin_cert_renew_parser.add_argument(
        "--key-path",
        dest="key_path",
        default=None,
        help=(
            "Where to write the new private key, mode 0600 (default: $VENYA_ADMIN_KEY). "
            "Unlike `admin cert status`, the key path is an OUTPUT: the keypair is "
            "generated on this workstation and the private key never leaves it."
        ),
    )
    admin_cert_renew_parser.add_argument(
        "--server-url",
        dest="server_url",
        default=None,
        help="Core server URL (default: VENYA_SERVER_URL, then config.json)",
    )
    # No --print/stdout escape, on purpose and stated for the record: the certificate
    # and its private key are a matched pair, and the key never crosses the CLI
    # boundary (RF-6 §2.1), so piping one half invites splitting the halves across
    # unrelated places. An operator who does not want the configured pair touched
    # passes --cert-path and --key-path, which writes the pair where they choose and
    # overwrites nothing that was not asked for.
    admin_cert_renew_parser.add_argument(
        "--user-id",
        dest="user_id",
        default=None,
        help="User ID to authenticate as for the login session (default: from config)",
    )

    # role
    role_parser = subparsers.add_parser("role", help="Role management")
    role_sub = role_parser.add_subparsers(dest="role_command")

    # role create
    role_create = role_sub.add_parser("create", help="Create a role")
    role_create.add_argument("name", help="Role name")
    role_create.add_argument(
        "--permissions",
        choices=["read", "read-write", "auditor"],
        default="read",
        help="Permission tier ('auditor' = full audit-log visibility, no secret values; exclusive — cannot combine with other tiers)",
    )
    role_create.add_argument("--description", help="Role description")

    # role list
    role_list_parser = role_sub.add_parser("list", help="List all roles")
    role_list_parser.add_argument(
        "--json",
        action="store_true",
        help="Output in JSON format",
    )

    # role get
    role_get = role_sub.add_parser("get", help="Get role details")
    role_get.add_argument("role_id", help="Role ID or name")
    role_get.add_argument(
        "--json",
        action="store_true",
        help="Output in JSON format",
    )

    # role delete
    role_delete = role_sub.add_parser("delete", help="Delete a role")
    role_delete.add_argument("role_id", help="Role ID or name")

    # role members
    role_members = role_sub.add_parser("members", help="List role members")
    role_members.add_argument("role_id", help="Role ID or name")
    role_members.add_argument(
        "--json",
        action="store_true",
        help="Output in JSON format",
    )

    # role add-member
    role_add = role_sub.add_parser("add-member", help="Add user to role")
    role_add.add_argument("role_id", help="Role ID or name")
    role_add.add_argument("user_id", help="User ID to add")

    # role remove-member
    role_remove = role_sub.add_parser("remove-member", help="Remove user from role")
    role_remove.add_argument("role_id", help="Role ID or name")
    role_remove.add_argument("user_id", help="User ID to remove")

    # recovery
    recovery_parser = subparsers.add_parser("recovery", help="Break-glass recovery")
    recovery_parser.add_argument("code", help="Recovery code")
    recovery_parser.add_argument("new_user_id", help="New user ID")

    # run (formerly exec)
    run_parser = subparsers.add_parser("run", help="Execute a command via executor (Stage 1 + Stage 2 filtering)")
    run_parser.add_argument(
        "command_args",
        help="Command to execute (a leading -- separator is consumed, not sent to the executor)",
        nargs=argparse.REMAINDER,
    )
    run_parser.add_argument(
        "--secret",
        action="append",
        dest="secrets",
        help="Secret key to inject (can be specified multiple times)",
    )
    run_parser.add_argument(
        "--executor-id",
        help="Executor ID to target (default: executor_id from /etc/venya/executor.toml; the command is refused if neither is set)",
    )
    run_parser.add_argument(
        "--server-url",
        help="Server URL override (default: from config)",
    )

    # exec — executor lifecycle management
    exec_parser = subparsers.add_parser("exec", help="Executor lifecycle operations")
    exec_subparsers = exec_parser.add_subparsers(dest="exec_command")

    # exec register
    register_parser = exec_subparsers.add_parser("register", help="Register this machine as an executor with the core")
    register_parser.add_argument(
        "--executor-id",
        default=None,
        help="Executor ID (default: executor_id from /etc/venya/executor.toml)",
    )
    register_parser.add_argument(
        "--core-url",
        "--server-url",
        dest="core_url",
        help="Core server URL (default: VENYA_SERVER_URL, then config.json)",
    )
    register_parser.add_argument(
        "--output-dir",
        default="/etc/venya/executor",
        help="Directory to save cert and key (default: /etc/venya/executor)",
    )
    register_parser.add_argument(
        "--enrollment-token",
        dest="enrollment_token",
        default=None,
        help="Enrollment token for bootstrap registration (from admin executor-enroll; "
        "falls back to VENYA_EXECUTOR_ENROLLMENT_TOKEN env)",
    )
    register_parser.add_argument(
        "--ca-bundle",
        dest="ca_bundle",
        default=None,
        help="Path to CA bundle for verifying core server TLS",
    )

    # exec cert — certificate management
    cert_parser = exec_subparsers.add_parser("cert", help="Certificate management")
    cert_subparsers = cert_parser.add_subparsers(dest="cert_command")

    # exec cert status
    cert_status_parser = cert_subparsers.add_parser("status", help="Show certificate expiry status")
    cert_status_parser.add_argument(
        "--cert-path",
        default="/etc/venya/executor/executor.crt",
        help="Path to executor certificate (default: /etc/venya/executor/executor.crt)",
    )

    # admin cert restore-name (iid 846, R-3221): the operator's early exit from the mint gate.
    admin_cert_restore_parser = admin_cert_sub.add_parser(
        "restore-name",
        help="Re-admit a revoked admin name to the mint door (one ceremony; the certificate stays revoked)",
        description=(
            "Release an admin identity that this core's durable revocation record is holding against the "
            "mint door, before its revocations reach their own expiry. It spends one security-key "
            "ceremony, and the ceremony is spent before the core answers anything about the name. What it "
            "releases is the NAME, never the credential: every certificate already revoked stays revoked "
            "and is still refused at admission on its serial, and a revoke written after this act holds "
            "the name again. Nothing else in the product releases a name — retrying the refused mint, "
            "logging in again, and refreshing a session each meet the same refusal."
        ),
    )
    admin_cert_restore_parser.add_argument(
        "--identity",
        required=True,
        help="Admin identity (common name) to re-admit to the mint door",
    )
    admin_cert_restore_parser.add_argument(
        "--server-url",
        dest="server_url",
        default=None,
        help="Core server URL (default: VENYA_SERVER_URL, then config.json)",
    )
    admin_cert_restore_parser.add_argument(
        "--user-id",
        dest="user_id",
        default=None,
        help="User ID to authenticate as for the login session (default: from config)",
    )

    # exec cert renew
    cert_renew_parser = cert_subparsers.add_parser("renew", help="Renew executor certificate")
    cert_renew_parser.add_argument(
        "--cert-path",
        default="/etc/venya/executor/executor.crt",
        help="Path to executor certificate (default: /etc/venya/executor/executor.crt)",
    )
    cert_renew_parser.add_argument(
        "--key-path",
        dest="key_path",
        default=None,
        help="Path to executor private key (default: derive from --cert-path)",
    )
    # #507: renew verifies the core with a RESOLVED anchor, so the bundle has to be
    # settable here like it is on register (else a host without a config-dir CA and
    # without a sibling ca.crt could not renew at all).
    cert_renew_parser.add_argument(
        "--ca-bundle",
        dest="ca_bundle",
        default=None,
        help="Path to CA bundle for verifying core server TLS (default: config-dir CA, "
        "then ca_bundle in executor.toml, then the certificate-sibling ca.crt)",
    )

    # exec cert revoke
    revoke_parser = cert_subparsers.add_parser("revoke", help="Revoke an executor certificate (admin action)")
    revoke_parser.add_argument(
        "--executor-id",
        dest="executor_id",
        default=None,
        help="Executor ID to revoke (default: read from local cert file)",
    )
    revoke_parser.add_argument(
        "--cert-path",
        dest="cert_path",
        default="/etc/venya/executor/executor.crt",
        help="Path to executor certificate file (used for ID fallback, default: /etc/venya/executor/executor.crt)",
    )

    # exec heartbeat
    heartbeat_parser = exec_subparsers.add_parser("heartbeat", help="Send heartbeat to core")
    heartbeat_parser.add_argument(
        "--core-url",
        "--server-url",
        dest="core_url",
        help="Core server URL (default: VENYA_SERVER_URL, then config.json)",
    )
    heartbeat_parser.add_argument(
        "--cert-path",
        default="/etc/venya/executor/executor.crt",
        help="Path to executor certificate (default: /etc/venya/executor/executor.crt)",
    )
    heartbeat_parser.add_argument(
        "--key-path",
        dest="key_path",
        default=None,
        help="Path to executor private key (default: derive from --cert-path)",
    )
    # #507: same resolved-anchor rule as renew — see the cert-renew flag above.
    heartbeat_parser.add_argument(
        "--ca-bundle",
        dest="ca_bundle",
        default=None,
        help="Path to CA bundle for verifying core server TLS (default: config-dir CA, "
        "then ca_bundle in executor.toml, then the certificate-sibling ca.crt)",
    )

    # exec audit
    audit_parser = exec_subparsers.add_parser("audit", help="View executor audit log")
    audit_parser.add_argument(
        "executor_id",
        nargs="?",
        default=None,
        help="Executor ID to audit (default: read from local cert file)",
    )
    audit_parser.add_argument(
        "--cert-path",
        dest="cert_path",
        default="/etc/venya/executor/executor.crt",
        help="Path to executor certificate file (used for ID fallback, default: /etc/venya/executor/executor.crt)",
    )
    # The exec-family URL flag pair, same form as `register` and `heartbeat` above
    # (dest=core_url). `audit`, `list` and `availability` dial the core through the
    # shared client, so without it the operator's only way to name a core was a
    # config file edit on the host.
    audit_parser.add_argument(
        "--core-url",
        "--server-url",
        dest="core_url",
        default=None,
        help="Core server URL (default: VENYA_SERVER_URL, then config.json, then executor.toml)",
    )
    audit_parser.add_argument(
        "--hours",
        type=int,
        default=None,
        help="Query last N hours",
    )
    audit_parser.add_argument(
        "--days",
        type=int,
        default=None,
        help="Query last N days",
    )
    audit_parser.add_argument(
        "--limit",
        type=int,
        default=100,
        help="Max results (default: 100)",
    )
    audit_parser.add_argument(
        "--offset",
        type=int,
        default=0,
        help="Result offset (default: 0)",
    )
    audit_parser.add_argument(
        "--json",
        action="store_true",
        help="Output in JSON format",
    )

    # exec status
    exec_subparsers.add_parser("status", help="Show executor registration status")

    # exec list
    exec_list_parser = exec_subparsers.add_parser(
        "list", help="List registered executors with heartbeat-reported versions (admin)"
    )
    exec_list_parser.add_argument("--json", action="store_true", help="Output raw JSON")
    # URL flag pair — see the exec-audit note. This verb's admin client-certificate
    # requirement is unchanged: the flag names WHICH core to dial, never how it is
    # authenticated.
    exec_list_parser.add_argument(
        "--core-url",
        "--server-url",
        dest="core_url",
        default=None,
        help="Core server URL (default: VENYA_SERVER_URL, then config.json, then executor.toml)",
    )

    # exec availability
    exec_availability_parser = exec_subparsers.add_parser(
        "availability",
        help="Show which executors are online (session, role: read — no client certificate)",
        description=(
            "Executor availability from the core's read-role roster view: one row per "
            "registered executor with its online flag, last heartbeat, status and version. "
            "Precondition: a login session with role read or above (`venya login`) — no "
            "admin client certificate is needed or used. `online` is the server's answer "
            "(a heartbeat inside the last 60 seconds; a stamp ahead of this reading is NOT "
            "online, #549), displayed here and never recomputed. For the full canonical "
            "certificates (the serial `admin revoke-executor` takes) use `exec list` "
            "(admin)."
        ),
    )
    exec_availability_parser.add_argument("--json", action="store_true", help="Output raw JSON")
    # URL flag pair — see the exec-audit note.
    exec_availability_parser.add_argument(
        "--core-url",
        "--server-url",
        dest="core_url",
        default=None,
        help="Core server URL (default: VENYA_SERVER_URL, then config.json, then executor.toml)",
    )

    # config
    config_parser = subparsers.add_parser("config", help="Manage CLI configuration")
    config_sub = config_parser.add_subparsers(dest="config_command")

    # config show
    config_sub.add_parser("show", help="Show current configuration")

    # config set-server
    set_server_parser = config_sub.add_parser("set-server", help="Set the server URL")
    set_server_parser.add_argument("url", help="Server URL")

    # config clear-token
    config_sub.add_parser("clear-token", help="Clear stored access token (forces re-auth)")

    # credential
    # agent principal ceremonies (#743 / PB-367): the grantor's session authorises a named
    # agent; the host key is generated on THIS machine (d1: one key per host, minted at
    # redemption) and the binding is ATTESTED — challenge answered, evidence stored —
    # before any credential exists.
    agent_parser = subparsers.add_parser(
        "agent", help="Agent principal ceremonies (authorise a named agent to act under your session)"
    )
    agent_sub = agent_parser.add_subparsers(dest="agent_command")

    agent_mint_parser = agent_sub.add_parser(
        "mint",
        help="Authorise a named agent: generate its host key, answer the attestation challenge, print the verified binding",
    )
    agent_mint_parser.add_argument("--name", required=True, help="The agent name being authorised (bar 3 'named')")
    agent_mint_parser.add_argument(
        "--posture",
        required=True,
        choices=["plain-disk", "encrypted-volume", "hardware-backed-tpm", "hardware-backed-vtpm"],
        help="The declared key-persistence shape (R1.3 — the declaration is the durable artifact)",
    )
    agent_mint_parser.add_argument(
        "--key-out",
        required=True,
        help="Where to write the generated host private key (0600). The key is generated on this machine (d1) "
        "and never leaves it; only its public half is registered in the binding",
    )

    agent_renew_parser = agent_sub.add_parser(
        "renew",
        help="Renew this agent's own credential from core — run on the agent's host; the new token lands here",
    )
    agent_renew_parser.add_argument(
        "--credential",
        required=True,
        help="The file holding the agent credential token; the renewed token is written back to it (0600)",
    )

    # #913: the manual redeem/re-present path — the ceremony's redemption door performed by
    # hand. The door itself is unchanged and public by design; the verb names it on the CLI
    # surface so the re-present path is reachable from the customer box, not only from inside
    # `venya agent mint`.
    agent_redeem_parser = agent_sub.add_parser(
        "redeem",
        help="Complete a ceremony's redemption by hand: present the enrollment token, the host key, and the attestation message the mint response carried",
    )
    agent_redeem_parser.add_argument(
        "--enrollment-token-file",
        required=True,
        help="The file holding the single-use enrollment token the mint response carried (the token never rides the command line)",
    )
    agent_redeem_parser.add_argument(
        "--key",
        required=True,
        help="The host private key file the mint ceremony wrote (0600) — its public half must BE the registered key",
    )
    agent_redeem_parser.add_argument(
        "--message",
        required=True,
        help="The attestation message the mint response carried (the `attestation_message` field) — the host key signs that exact string",
    )

    credential_parser = subparsers.add_parser("credential", help="Manage credentials (security keys)")
    credential_sub = credential_parser.add_subparsers(dest="credential_command")

    # credential list
    cred_list = credential_sub.add_parser("list", help="List own credentials")
    cred_list.add_argument(
        "--json",
        action="store_true",
        help="Output in JSON format",
    )

    # credential add
    cred_add = credential_sub.add_parser("add", help="Add a new credential (requires security key)")
    cred_add.add_argument("label", help="Label for the new credential")
    cred_add.add_argument(
        "--json",
        action="store_true",
        help="Output in JSON format",
    )

    # credential remove
    cred_remove = credential_sub.add_parser("remove", help="Remove a credential (requires security key)")
    cred_remove.add_argument("credential_id", help="Credential ID to remove")

    # enroll
    enroll_parser = subparsers.add_parser("enroll", help="Enroll with a security key using an enrollment token")
    enroll_parser.add_argument("token", help="Enrollment token")
    enroll_parser.add_argument("--label", help="Label for the new credential")
    enroll_parser.add_argument("--json", action="store_true")

    # login
    login_parser = subparsers.add_parser("login", help="Authenticate with a security key")
    login_parser.add_argument("user_id", help="User ID to authenticate as")
    login_parser.add_argument("--json", action="store_true")

    # setup
    setup_parser = subparsers.add_parser("setup", help="Save the server URL and install the core's CA certificate")
    setup_parser.add_argument(
        "corename",
        help="Core server hostname (https assumed) or full https:// URL (e.g. venya-core-1); plaintext http is refused",
    )
    setup_parser.add_argument(
        "--ca-sha256",
        default=None,
        help="Pin the expected CA certificate fingerprint — the SHA-256 of the certificate's "
        "DER encoding, not the sha256sum of the PEM file (hex; colons, spaces, and case are ignored)",
    )

    return parser


# --- #351 ruling A: argv redaction for the support log -----------------------
# Secret payloads (store values, enrollment tokens, recovery codes, KEK paths)
# must not persist verbatim in venya.log. Positionals that carry secret
# material in the store/enroll/recovery family are replaced with <redacted>
# and known secret-flag VALUES are masked; everything else stays verbatim so
# the log keeps its forensic value for non-secret ops.
#
# A positional index counts the tokens that are POSITIONALS, not every token
# that lacks a leading dash: a flag's value does not start with "-", so the
# naive reading shifts every real positional one slot right whenever a flag
# precedes it, and the mask then lands on the harmless neighbor while the
# secret survives into the log (#922). Which options consume a following token
# is read off the parser's own action declarations and never hand-carried — a
# hand list drifts the moment an option is added, and a drift here IS the
# shift this fixes.
_SECRET_POSITIONALS: dict[str, set[int]] = {
    "store": {1},  # store KEY [VALUE] — key stays (ticket cell), value goes
    "enroll": {0},  # enroll TOKEN
    "recovery": {0},  # recovery CODE [NEW_USER_ID]
}
_SECRET_FLAGS = frozenset({"--enrollment-token", "--new-key"})
_ARGV_REDACTED = "<redacted>"

#: Every option string the parser declares, and the subset of those that consume the
#: token(s) after them — both read once off the parser and cached for the process.
#: ``nargs == 0`` is the store_true / store_const / count / help family and consumes
#: nothing; every other nargs shape — None, '?', '+', '*', an int, or REMAINDER —
#: consumes at least one. Both families were enumerated across every option in
#: ``create_parser()`` before this predicate was written, so it reads a declaration
#: rather than guessing at one.
#:
#: The FULL set is needed beside the value-taking subset because argparse accepts a
#: unique PREFIX of an option string — ``allow_abbrev`` defaults True and this parser
#: does not disable it. ``--lab`` names ``--label`` and consumes a value, but it is
#: not itself a declared string, so a membership test against the value-taking set
#: alone misses it and the index shifts the same way #922 describes. Resolving the
#: prefix is the work argparse does before it consumes anything, so the masker and
#: the parser agree about which token is a value.
_OPTION_INDEX: tuple[frozenset[str], frozenset[str]] | None = None


def _option_index() -> tuple[frozenset[str], frozenset[str]] | None:
    """``(every declared option string, the value-taking subset)``, or None.

    None is the honest answer when the parser cannot be introspected, and the caller
    reads it as "unknown": a secret-bearing command with no trusted index masks EVERY
    positional after the subcommand. Over-redaction costs a log reader a key name; a
    wrong index costs the secret itself (#922).

    Cached because building the parser costs about as much as the rest of a cold
    ``venya`` start, and only a secret-bearing command ever asks.
    """
    global _OPTION_INDEX
    if _OPTION_INDEX is None:
        every: set[str] = set()
        values: set[str] = set()
        visited: list[int] = []

        def walk(parser: argparse.ArgumentParser) -> None:
            if id(parser) in visited:
                return
            visited.append(id(parser))
            for action in parser._actions:
                if action.option_strings:
                    every.update(action.option_strings)
                    if action.nargs != 0:
                        values.update(action.option_strings)
                choices = getattr(action, "choices", None)
                if isinstance(choices, dict):
                    for child in choices.values():
                        if isinstance(child, argparse.ArgumentParser):
                            walk(child)

        try:
            walk(create_parser())
        except Exception:
            return None
        _OPTION_INDEX = (frozenset(every), frozenset(values))
    return _OPTION_INDEX


def _takes_a_value(token: str, option_index: tuple[frozenset[str], frozenset[str]]) -> bool:
    """True when `token` names an option that consumes the token after it.

    The equals form carries its own value and consumes nothing, and ``--`` is
    argparse's end-of-options separator; both are answered before any resolution. A
    declared string answers from the value-taking subset. Anything else is resolved by
    PREFIX against every declared option — the reading argparse itself gives an
    abbreviation — so when exactly one declared option extends the token, the answer is
    whether THAT one consumes. An abbreviation of a flag that consumes nothing
    (``--vers`` for ``--version``) therefore resolves to a non-consuming option and
    correctly leaves its neighbour alone.

    Ambiguous, which argparse would reject, or unrecognised: answer True, so the masker
    skips the neighbour and over-redacts rather than shifts. A raw-argv masker sees
    tokens a parser would have refused, and the direction that costs a key name is the
    safe one.
    """
    every, values = option_index
    if "=" in token or token == "--":  # nosec B105 — argparse's end-of-options separator, not a password
        return False
    if token in every:
        return token in values
    matches = [name for name in every if name != token and name.startswith(token)]
    if len(matches) == 1:
        return matches[0] in values
    return True


def _positional_indexes(tokens: list[str], option_index: tuple[frozenset[str], frozenset[str]]) -> list[int]:
    """Indexes of the POSITIONAL tokens, skipping the values of value-taking options.

    A space-separated value is the token after its option unless that token is itself
    an option, which is the reading argparse gives it.
    """
    indexes: list[int] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok.startswith("-"):
            if _takes_a_value(tok, option_index) and i + 1 < len(tokens) and not tokens[i + 1].startswith("-"):
                i += 1
            i += 1
            continue
        indexes.append(i)
        i += 1
    return indexes


def _redact_argv(argv: list[str]) -> list[str]:
    """Return argv with secret-bearing positionals and secret-flag values masked."""
    out = list(argv)
    # The subcommand is the first non-flag token; no global option takes a value
    # (every one of them is nargs=0), so this read needs no option knowledge.
    nonflag = [i for i, tok in enumerate(out) if not tok.startswith("-")]
    if nonflag:
        cmd = out[nonflag[0]]
        idxs = _SECRET_POSITIONALS.get(cmd)
        if idxs:
            option_index = _option_index()
            positions = nonflag if option_index is None else _positional_indexes(out, option_index)
            for pos, i in enumerate(positions[1:]):
                # An untrusted index set masks every positional after the
                # subcommand rather than compute one that could land wrong.
                if option_index is None or pos in idxs:
                    out[i] = _ARGV_REDACTED
    i = 0
    while i < len(out):
        tok = out[i]
        if tok in _SECRET_FLAGS and i + 1 < len(out):
            out[i + 1] = _ARGV_REDACTED
            i += 2
            continue
        out[i] = next(
            (f"{f}={_ARGV_REDACTED}" for f in _SECRET_FLAGS if tok.startswith(f + "=")),
            tok,
        )
        i += 1
    return out


def _install_stderr_tee():
    """Append a copy of everything written to stderr into <config_dir>/venya.log.

    Every command failure path ends in a print to stderr (and verbose mode
    raises tracebacks there too), so tee-ing stderr captures them all without
    touching any call site. Returns the log path, or None if logging could not
    be set up — a broken log must never break the CLI.

    PIN prompts (getpass) go to stderr but typed PINs never pass through it
    (TTY echo-off), so no secret material lands in the file.
    """
    try:
        import os
        from datetime import datetime
        from pathlib import Path

        from .api_client import default_config_dir
        from .at_rest_key import ensure_secret_dir

        # #365: honor the role-dir isolation standard — when VENYA_CONFIG points
        # the active config elsewhere, the tee follows it (parent of the config
        # file), so role runs never leak argv/error copies into the personal
        # default dir. Unset keeps the historical default_config_dir() behavior.
        # Mirrors api_client.Config.__init__'s env branch; contents policy is #351.
        env_cfg = os.environ.get("VENYA_CONFIG")
        log_dir = Path(env_cfg).parent if env_cfg else default_config_dir()
        log_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        # #247: this advisory protects the directory venya secrets live in, so it runs
        # on the directory of a config file that EXISTS. When the operator's
        # VENYA_CONFIG names a path that was never found, `log_dir` is only an ancestor
        # derived from that mistyped path — up to and including `/`, which this check
        # used to tell the operator to chmod 0700 and break the machine. The path itself
        # is named by the fail-closed line in commands.py; nothing is audited here.
        if not env_cfg or Path(env_cfg).is_file():
            ensure_secret_dir(log_dir)
        log_path = log_dir / "venya.log"
        # shortcut: single-generation rotation at 1 MiB; a real retention
        # policy only if logs ever become operationally important.
        try:
            if log_path.stat().st_size > 1_048_576:
                log_path.replace(log_path.with_suffix(".log.1"))
        except FileNotFoundError:
            pass
        logf = open(log_path, "a", encoding="utf-8")  # noqa: SIM115 — lives for the process lifetime
        logf.write(f"\n=== {datetime.now(UTC).isoformat()} argv={_redact_argv(sys.argv[1:])} ===\n")
        logf.flush()
        original = sys.stderr

        class _Tee:
            def write(self, s: str) -> int:
                original.write(s)
                try:
                    logf.write(s)
                    logf.flush()
                except Exception:  # noqa: S110  # nosec B110 — logging must never break the command
                    pass
                return len(s)

            def flush(self) -> None:
                original.flush()
                try:
                    logf.flush()
                except Exception:  # noqa: S110  # nosec B110
                    pass

            def __getattr__(self, name: str):
                return getattr(original, name)

        sys.stderr = _Tee()
        return log_path
    except Exception:  # nosec B110 — unwritable config dir must not break the CLI
        return None


# #595: the catch-all below is process-wide, so whatever a command body raises
# reaches the operator through these two helpers. Keep them free of argument
# VALUES: a positional can carry a secret (`venya store <key> <value>`), and this
# line is printed on the terminal and tee'd to the log.
def _command_path(args: argparse.Namespace) -> str:
    """Rebuild the command path the operator typed, e.g. "admin cert renew".

    Every subparser in create_parser() uses dest "command" or "<group>_command", and
    argparse fills the namespace top-down, so filtering on that dest shape recovers the
    path. Subcommand NAMES are parser choices, never free text, so nothing the operator
    typed can ride along in the line this feeds.
    """
    parts: list[str] = []
    for key, value in vars(args).items():
        if (key == "command" or key.endswith("_command")) and isinstance(value, str) and value:
            parts.append(value)
    return " ".join(parts)


def _operator_error_line(exc: Exception, args: argparse.Namespace, log_path: object) -> str:
    """Render the catch-all's single operator-facing line (#595).

    A message with content is returned as it has always been returned - `Error: <text>`
    byte-identical - because command bodies own their own wording and this handler must
    not reformat, truncate or swallow it. The blank case is the one this fixes: an
    exception constructed with nothing to say (`EOFError()` at a prompt, `queue.Empty`,
    a bare `ValueError`) used to print a bare `Error:`, which names no cause and gives
    the operator no next step. So the empty render carries the exception TYPE, the
    COMMAND that was running, where the detail went, and how to get a traceback.

    Whitespace-only is deliberately NOT treated as blank: `str(e)` is the contract here,
    and `Error:   ` from a raiser that passed spaces stays exactly what it printed before
    (#595 AC2 keeps every non-empty render byte-identical).
    """
    detail = str(exc)
    if detail:
        # 247: a refusal written to be printed carries its own prefix (that is the one
        # wording `_require_https_server_url` prints, and the raise sites reuse the same
        # string), so wrapping it a second time here printed the operator's line with the
        # prefix doubled. Text that already opens with `Error:` is handed through as it
        # stands; every other render is byte-identical.
        return detail if detail.startswith("Error:") else f"Error: {detail}"
    command = _command_path(args) or "the requested command"
    where = f"cause logged to {log_path}" if log_path is not None else "no error log could be written for this run"
    return (
        f"Error: {_qualified_type(exc)} from `venya {command}` carried no message - "
        f"{where}; re-run with --verbose for the traceback"
    )


def _qualified_type(exc: Exception) -> str:
    """`EOFError` for a builtin, `queue.Empty` for anything that came from a module.

    A bare type name is cryptic for the classes this path actually meets - `Empty` on its
    own does not say which queue timed out - and the module is part of the CLASS, read off
    ``type(exc).__module__``, never from anything the operator typed (AC8). One alias is
    unwound: `queue.Empty` is implemented in the C module `_queue`, and printing
    `_queue.Empty` would name a module no operator has ever typed.
    """
    cls = type(exc)
    name = cls.__qualname__
    module = getattr(cls, "__module__", "") or ""
    if module.startswith("_") and not module.startswith("__"):
        module = module[1:]
    return name if module in ("", "builtins") else f"{module}.{name}"


def main() -> int:
    """Entry point for the CLI."""
    parser = create_parser()
    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        return 1

    log_path = _install_stderr_tee()

    try:
        # #922 #9: the two read-local verbs dispatch from HERE, before `commands` is
        # imported, so they complete with `venya_cli.commands` never loaded — the
        # crypto stack a network verb is built to avoid must not be paid by a verb
        # that reads two files on a host that cannot reach the core at all (the
        # RF-8a / iid 882 premises the commands-side gates carry the same shape of).
        # The implementations live in leaf modules; `commands` keeps its own
        # read-local early returns for direct callers, and the single source of each
        # verb's behavior is the leaf, so the two dispatch paths cannot drift.
        if (
            getattr(args, "command", None) == "admin"
            and getattr(args, "admin_command", None) == "cert"
            and getattr(args, "admin_cert_command", None) == "status"
        ):
            from .admin_cert_status import cmd_admin_cert_status

            return cmd_admin_cert_status(args)
        if (
            getattr(args, "command", None) == "siem"
            and getattr(args, "siem_command", None) == "reconcile"
        ):
            from .siem_reconcile import cmd_siem_reconcile

            return cmd_siem_reconcile(args)

        # Import command implementations
        from .commands import run_command

        rc = run_command(args)
    except Exception as e:
        if args.verbose:
            raise
        print(_operator_error_line(e, args, log_path), file=sys.stderr)
        rc = 1
    if rc != 0 and log_path is not None:
        print(f"(error details logged to {log_path})", file=sys.stderr)
    return rc
