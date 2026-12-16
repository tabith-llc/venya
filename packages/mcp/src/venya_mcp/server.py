# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""MCP server — tool definitions and stdio transport.

Runs as a subprocess of the LLM client (Claude Code, Cursor, etc.).
Communicates over stdin/stdout using the MCP protocol.
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import logging
import os
import sys
from pathlib import Path

from mcp.server import Server
from mcp.server.session import ServerSession
from mcp.server.stdio import stdio_server
from mcp.types import ProgressToken, TextContent, Tool

from .client import AgentSeatRefusalError, SessionExpiredError, VenyaAPIError, VenyaClient, _bootstrap_tls_verify
from .config import MCPConfig

logger = logging.getLogger("venya.mcp.server")

app = Server("venya")
_client: VenyaClient | None = None

# Emission cadence for run_command progress notifications (#710 option (a)). This is a TICK
# INTERVAL, not a fuse: it bounds nothing. No timeout in this stack moves here — the chain that
# does bound a run is named in client.py's own comment (relay < nginx proxy_read_timeout <
# _EXECUTE_TIMEOUT_SECONDS) and is unchanged, as is the MCP host's per-request deadline, which
# is the only fuse a progress notification can re-arm (leg 637 §1: the client-side one, not the
# server-to-core httpx one).
_PROGRESS_TICK_SECONDS = 5.0

# The whole payload is this constant plus a tick counter. Stage and liveness only: no command
# text, no argv, no output fragment, no secret key, no path, no executor id (#710 AC, the
# ruling R-2632). A shape that is identical for every call cannot disclose anything about a call.
_PROGRESS_STAGE = "running"


def _progress_target() -> tuple[ServerSession, ProgressToken] | None:
    """Return ``(session, progress_token)`` if this request asked for progress, else ``None``.

    Progress is opt-in per request (`_meta.progressToken`), so a caller that did not ask is
    served exactly as before and nothing is emitted. Outside a request context — the handler
    called directly, as the unit suite does — ``request_context`` raises LookupError and there
    is nobody to notify.
    """
    try:
        ctx = app.request_context
    except LookupError:
        return None
    meta = ctx.meta
    token = meta.progressToken if meta is not None else None
    if token is None:
        return None
    return ctx.session, token


async def _await_with_ticks(awaitable, *, stage: str = _PROGRESS_STAGE):
    """Await ``awaitable``, ticking a liveness notification beside it until it completes.

    ``client.run_command`` awaits one HTTP request that does not return until the command is
    done, so there is no gap inside which to tick: the emitter has to be concurrent with the
    await (#710 leg 637 §4). The tick is advisory — a notification that cannot be delivered
    (a caller already gone) is dropped with a log line and never replaces the answer, which is
    still whatever the awaited call returned, unchanged.
    """
    target = _progress_target()
    if target is None:
        return await awaitable

    session, token = target
    task = asyncio.ensure_future(awaitable)
    ticks = 0
    try:
        while True:
            # `timeout=` here is asyncio.wait's own kwarg carrying the tick interval. It is not
            # a deadline on the command: the task is never cancelled by it, only by the caller.
            done, _ = await asyncio.wait({task}, timeout=_PROGRESS_TICK_SECONDS)
            if done:
                break
            ticks += 1
            try:
                await session.send_progress_notification(progress_token=token, progress=float(ticks), message=stage)
            except Exception:
                logger.debug("progress tick %d undelivered; serving the answer anyway", ticks)
    finally:
        # Reachable only when the caller itself was cancelled (a host that gave up mid-run):
        # the command task then goes the way its caller already went, exactly as it did when
        # the handler awaited it directly.
        if not task.done():
            task.cancel()
    return task.result()


def get_client() -> VenyaClient:
    if _client is None:
        raise RuntimeError("Venya client not initialized")
    return _client


def build_client(config: MCPConfig) -> VenyaClient:
    """VenyaClient with the startup TLS trust decision (VENYA_CA_CERT) applied."""
    return VenyaClient(config, verify=_bootstrap_tls_verify())


@app.list_tools()
async def list_tools() -> list[Tool]:
    """Return the tools Venya exposes to LLM clients."""

    return [
        Tool(
            name="list_secrets",
            description=(
                "List secrets stored in Venya. Returns secret keys and metadata "
                "(id, executor, purpose, username, and — when stored — shape and "
                "usage) — NEVER secret values. Use this to discover which secrets "
                "are available for a given executor or purpose. Filter by executor "
                "to find secrets for a specific host. When a secret carries a "
                "'usage' entry, it is the command template for that secret with "
                "{secret_path} and {secret_id} ALREADY RESOLVED to the injected "
                "sandbox file (/run/secrets/venya/<decimal-id>) — follow it as written; "
                "fill any {host}/{user} placeholders from your task and the "
                "secret's metadata. Never inline a secret value."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "executor": {
                        "type": "string",
                        "description": "Filter by executor ID (e.g., 'web-server-3')",
                    },
                    "purpose": {
                        "type": "string",
                        "description": "Filter by purpose (e.g., 'ssh_login', 'api_key')",
                    },
                    "username": {
                        "type": "string",
                        "description": "Filter by associated username",
                    },
                },
                "additionalProperties": False,
            },
        ),
        Tool(
            name="list_executors",
            description=(
                "List all registered executors and their online status. "
                "Use this to discover which hosts are available as execution "
                "targets. An executor must be online to run commands on it."
            ),
            inputSchema={
                "type": "object",
                "properties": {},
                "additionalProperties": False,
            },
        ),
        Tool(
            name="run_command",
            description=(
                "Execute a command on a remote executor with automatic secret "
                "injection. Secrets are injected into the executor's sandbox — "
                "the command can access them, but secret values are NEVER returned "
                "in the output. Output containing secret values is automatically "
                "redacted with [REDACTED:<id>] markers.\n\n"
                "Each injected secret is a FILE at /run/secrets/venya/<decimal-id> inside "
                "the sandbox — reference it by path, never inline a value. If the "
                "secret's metadata carries a 'usage' template, follow it.\n\n"
                "The answer names the execution-session id of this run, which "
                "get_session_status takes to ask what happened to it.\n\n"
                "IMPORTANT: The command runs in a sandbox with restricted network "
                "egress. Attempts to exfiltrate secrets via network connections "
                "will be blocked.\n\n"
                "Two authentication postures are supported. Pick the one the "
                "target actually grants — do not assume it holds your key, and do "
                "not assume it does not.\n\n"
                "1. The target enrolls your SSH key and you need an unattended "
                "remote sudo: key authentication with the session-bound redirect, "
                "so ssh's stdin stays free for the remote 'sudo -S' (secret id 7 is "
                "the sudo password). '<' must be its own argument, immediately "
                "followed by a secret path bound to this session:\n"
                "  command: 'ssh bot@web-server-3 sudo -S apt install -y apache2 "
                "< /run/secrets/venya/7'\n"
                "  secret_keys: ['bot_sudo_password_web_server_3']\n\n"
                "2. The target grants a stored password only: password "
                "authentication through sshpass, and no remote sudo in the same "
                "command — password authentication together with an unattended "
                "remote sudo is not supported in beta (see "
                "docs/beta-known-limitations.md), and sshpass is refused under the "
                "strict preset by its empty allowlist:\n"
                "  command: 'sshpass -f /run/secrets/venya/7 ssh bot@web-server-3 "
                "systemctl restart httpd'\n"
                "  secret_keys: ['bot_password_web_server_3']"
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "executor_id": {
                        "type": "string",
                        "description": "Target executor ID (e.g., 'web-server-3')",
                    },
                    "command": {
                        "type": "string",
                        "description": (
                            "Command to execute on the remote host "
                            "(tokens run directly — no shell; shell "
                            "metacharacters are rejected)"
                        ),
                    },
                    "secret_keys": {
                        "type": "array",
                        "items": {"type": "string"},
                        "maxItems": 32,
                        "description": (
                            "Secret keys to inject into the sandbox. "
                            "Use list_secrets to discover available keys. "
                            "Only request the secrets the command actually needs."
                        ),
                    },
                },
                "required": ["executor_id", "command", "secret_keys"],
                "additionalProperties": False,
            },
        ),
        Tool(
            name="get_audit",
            description=(
                "Query the Venya audit log. Shows what commands have been executed, "
                "by whom, when, and what secrets were used. Use this to review "
                "recent activity or investigate a specific event. Callers with "
                "admin or an auditor-tier role see the full log; other "
                "read-write callers see only their own events; plain-read "
                "callers are denied (403). The command= text is the stored display copy; "
                "the authoritative argument list is execution_sessions.command_argv, which "
                "this response does not carry."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "hours": {
                        "type": "integer",
                        "description": "Look back this many hours (default: 1)",
                        "default": 1,
                        "minimum": 0,
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Max records to return (default: 50)",
                        "default": 50,
                    },
                    "event_type": {
                        "type": "string",
                        "description": "Filter by event type (e.g., 'command_executed')",
                    },
                    "executor_id": {
                        "type": "string",
                        "description": "Filter by executor ID",
                    },
                },
                "additionalProperties": False,
            },
        ),
        Tool(
            name="get_session_status",
            description=(
                "Ask once what happened to a retained execution-session id — the "
                "after-disconnect half of run_command (#723). When a run ends without "
                "a stored answer (a timeout, a transport failure, a client that died), "
                "this answers from the session's own record: ran (with its stored exit "
                "code), did_not_run (the run was refused before anything executed), or "
                "still_running (no stored outcome — the relay was abandoned mid-execution "
                "or the record cannot tell; do not rerun without reading state first). "
                "Stage and liveness only: the answer never carries command text or "
                "output. An id that is unknown or not yours answers not-found. The id "
                "comes from run_command's failure path, which names it, or from the "
                "session-creation response."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "session_id": {
                        "type": "string",
                        "description": "The retained execution-session id",
                    },
                },
                "required": ["session_id"],
                "additionalProperties": False,
            },
        ),
    ]


# #709: audit fields the ledger already holds and the renderer used to drop. Rendered for a row
# that carries a stored `command` (all three `command_executed` producers and the
# `command_rejected` write do; login and revocation rows do not, so their lines are untouched),
# and within such a row each key appears only where that row actually holds it — `duration_ms`
# exists on the executor forwarder alone, so inventing `duration_ms=N/A` would put a field on
# the line that the ledger never stored. `egress_host` is the refused destination on the
# `egress_denied` row and appears nowhere else, for the same reason. Values interpolate with `!r`, not `{}`: this block
# joins its lines with "\n", and the stored text is the ruled argv rendering
# (`render_command` — every element quoted as `shlex.join` quotes it, except a ruled
# session-bound redirect pair, #733), which wraps a newline
# in quotes without escaping the character — one stored command would otherwise arrive at the
# agent as a second forged audit record. `exit_code` keeps three visible states: no clause
# (never stored), `=None` (stored null — the relay-timeout row's honest "unknown, the caller
# left", tagged by its own `outcome=` clause), and `=0` (a real zero).
_AUDIT_DETAIL_KEYS = ("command", "exit_code", "duration_ms", "outcome", "session_id", "egress_host")


@app.call_tool()
async def call_tool(name: str, arguments: dict) -> list[TextContent]:
    """Handle tool invocations from the LLM client.

    All responses are human-readable text (not JSON) — LLM clients
    render tool output as text.
    """

    client = get_client()

    try:
        if name == "list_secrets":
            secrets = await client.list_secrets(
                executor=arguments.get("executor"),
                purpose=arguments.get("purpose"),
                username=arguments.get("username"),
            )
            if not secrets:
                return [TextContent(type="text", text="No secrets found matching the criteria.")]
            lines = ["Available secrets (values not shown):"]
            for s in secrets:
                # One bad row costs that row, never the page (the get_audit class): a row
                # that is not a mapping, or whose metadata is not one, or that lacks `key`
                # renders N/A here instead of raising through the generic handler, which
                # would turn the whole listing into "Unexpected error in tool".
                s = s if isinstance(s, dict) else {}
                served_meta = s.get("metadata")
                meta = served_meta if isinstance(served_meta, dict) else {}
                secret_id = s.get("id")
                parts = [f"  - key: {s.get('key', 'N/A')}"]
                if secret_id is not None:
                    parts.append(f"id: {secret_id}")
                parts.append(f"executor: {meta.get('executor', 'N/A')}")
                parts.append(f"purpose: {meta.get('purpose', 'N/A')}")
                parts.append(f"username: {meta.get('username', 'N/A')}")
                # host renders only when stored (no N/A noise): it is the
                # target of the usage template's {host} placeholder, so the
                # agent can complete the command from the listing alone.
                host = meta.get("host")
                if isinstance(host, str) and host:
                    parts.append(f"host: {host}")
                shape = meta.get("shape")
                if isinstance(shape, str) and shape:
                    parts.append(f"shape: {shape}")
                usage = meta.get("usage")
                if isinstance(usage, str) and usage:
                    if secret_id is not None:
                        # Ruled a2 (ticket mcp-list-secrets-id-usage-not-rendered):
                        # resolve the id-derived placeholders HERE so agents receive a
                        # ready-to-run template instead of performing string surgery.
                        # {host}/{user} are task-context placeholders and stay as
                        # authored. Values can never appear: usage write-time
                        # validation rejects value interpolation (routes/secrets.py).
                        usage = usage.replace("{secret_path}", f"/run/secrets/venya/{secret_id}")
                        usage = usage.replace("{secret_id}", str(secret_id))
                    parts.append(f"usage: {usage}")
                lines.append("  ".join(parts))
            return [TextContent(type="text", text="\n".join(lines))]

        elif name == "list_executors":
            result = await client.list_executors()
            executors = result.get("executors", [])
            if not executors:
                return [TextContent(type="text", text="No executors registered.")]
            lines = ["Registered executors:"]
            for e in executors:
                # Same class as the secrets loop above: a row that is not a mapping, or
                # that lacks `online`/`id`, renders the rest with N/A instead of raising
                # through the generic handler and taking the whole listing down.
                e = e if isinstance(e, dict) else {}
                status = "ONLINE" if e.get("online") else "OFFLINE"
                lines.append(
                    f"  - {e.get('id', 'N/A')} [{status}] " f"(last heartbeat: {e.get('last_heartbeat', 'never')})"
                )
            return [TextContent(type="text", text="\n".join(lines))]

        elif name == "run_command":
            executor_id = arguments["executor_id"]
            result = await _await_with_ticks(
                client.run_command(
                    executor_id=executor_id,
                    command=arguments["command"],
                    secret_keys=arguments["secret_keys"],
                )
            )
            exit_code = result.get("exit_code", -1)
            stdout = result.get("stdout", "")
            stderr = result.get("stderr", "")
            masked_count = result.get("masked_count", 0)

            # The answer names the executor it ran on, echoed from the caller's own
            # argument — never inferred from the command text (#712 AC5). Without it a
            # sandbox answer and a production answer read identically (#712).
            lines = [f"Command exited with code {exit_code}. (executor={executor_id})"]
            if result.get("egress_denied"):
                # The refusal is said BEFORE the output: the exit code on the line above is
                # the agent's own client judging the proxy's completed 403, so 0 here does
                # not mean the destination was reached. The record itself, and who can read
                # it, arrive in the stderr the caller already prints.
                denied_host = result.get("egress_denied_host") or "a destination"
                lines.insert(
                    1,
                    f"Egress to {denied_host} was refused by the sandbox policy: the request "
                    f"never reached its destination, and the exit code above is your client's "
                    f"answer to that refusal, not a delivered request. The runtime's refusal "
                    f"record and the account that can read it are named in stderr below.",
                )
            if stdout:
                lines.append(f"\nstdout:\n{stdout}")
            if stderr:
                lines.append(f"\nstderr:\n{stderr}")
            if masked_count > 0:
                lines.append(f"\n({masked_count} secret(s) masked in output)")
            # #928: the retained execution-session id of THIS run, named so the caller can
            # reach its own trail row or ``get_session_status`` without another round trip.
            # Said last, after every field the relay sent, and only when the id arrived:
            # an answer that carries none says nothing rather than printing an empty label.
            session_id = result.get("session_id")
            if isinstance(session_id, str) and session_id:
                lines.append(f"(session={session_id})")
            return [TextContent(type="text", text="\n".join(lines))]

        elif name == "get_audit":
            records = await client.get_audit(
                hours=arguments.get("hours", 1),
                limit=arguments.get("limit", 50),
                event_type=arguments.get("event_type"),
                executor_id=arguments.get("executor_id"),
            )
            if not records:
                return [TextContent(type="text", text="No audit records found.")]
            lines = ["Recent audit records:"]
            for r in records:
                # One schema-legal NULL takes the whole page down, not one line: the dict default
                # below answers a MISSING key and does nothing for a key present with value None,
                # and the column is Text, so it can hold any JSON the writer put there (#719). The
                # guard therefore asks "is a mapping" rather than "is not None", and it sits above
                # every read in this loop — the executor field, the command test and the detail
                # values all read this one local.
                served_fields = r.get("fields")
                fields = served_fields if isinstance(served_fields, dict) else {}
                lines.append(
                    f"  [{r.get('timestamp', 'N/A')}] "
                    f"{r.get('event_type', 'N/A')} "
                    f"user={r.get('user_id', 'N/A')} "
                    f"executor={fields.get('executor_id', 'N/A')}"
                    + (
                        "".join(f" {key}={fields[key]!r}" for key in _AUDIT_DETAIL_KEYS if key in fields)
                        if "command" in fields
                        else ""
                    )
                )
            return [TextContent(type="text", text="\n".join(lines))]

        elif name == "get_session_status":
            # #723: the after-disconnect half — one ask, one answer, no content.
            answer = await client.get_session_status(arguments["session_id"])
            outcome = answer.get("status")
            headline = {
                "ran": "Session outcome: ran",
                "did_not_run": "Session outcome: did not run",
                "still_running": "Session outcome: still running (no stored result)",
            }.get(str(outcome), f"Session outcome: {outcome}")
            lines = [headline]
            if outcome == "ran" and answer.get("exit_code") is not None:
                lines.append(f"Exit code: {answer['exit_code']}")
            detail = answer.get("detail")
            if detail:
                lines.append(str(detail))
            return [TextContent(type="text", text="\n".join(lines))]

        else:
            return [TextContent(type="text", text=f"Unknown tool: {name}")]

    except (SessionExpiredError, VenyaAPIError, AgentSeatRefusalError):
        # Propagate: the low-level Server converts handler exceptions into
        # isError=True results. Returning error text would look like success.
        raise
    except Exception as e:
        logger.exception("Unexpected error in tool %s", name)
        raise RuntimeError(f"Unexpected error in tool {name}: {e}") from e


async def main() -> None:
    global _client

    logging.basicConfig(
        level=logging.INFO,
        stream=sys.stderr,  # MCP uses stdio for protocol; logs go to stderr
    )

    config = MCPConfig()
    _client = build_client(config)

    try:
        async with stdio_server() as (read_stream, write_stream):
            await app.run(read_stream, write_stream, app.create_initialization_options())
    finally:
        await _client.close()


#: The MCP layer's version string, single-sourced from its own distribution
#: metadata (``feature/version-surfaces`` condition 1 — never a literal). The
#: canonical *rule* is not restated here on purpose: ``core.version`` owns it, and
#: this wheel declares no dependency on ``core``, so importing it would put
#: SQLAlchemy, argon2 and pycryptodome into the MCP wheel's metadata to print one
#: string. That is the same trade the CLI makes — ``venya_cli.api_client`` mirrors
#: ``server.routes.executors._version_tuple`` rather than importing it. The
#: agreement is pinned instead by ``tests/test_mcp_version_surface_1196.py``, which
#: compares this surface against ``core.version.canonical_release`` over a fixture
#: set and over the live install, so a build backend that starts normalizing the
#: spelling here fails a test rather than shipping two answers.
_DIST_NAME = "venya-mcp"
UNKNOWN = "unknown"


def release_version() -> str:
    """What ``venya-mcp --version`` answers for the release name. ``unknown`` when the
    installed metadata is missing — never a default that could be read as a release."""
    from importlib.metadata import PackageNotFoundError
    from importlib.metadata import version as _pkg_version

    try:
        return _pkg_version(_DIST_NAME)
    except PackageNotFoundError:
        return UNKNOWN


#: The two places a release states which build it shipped. The names are the recipe's;
#: ``core.version`` owns the rule that applies them.
BUILD_COMMIT_ENV = "VENYA_BUILD_COMMIT"
BUILD_COMMIT_FILENAME = "BUILD_COMMIT"


def build_face() -> str:
    """Which build this install came from, or ``unknown``.

    This wheel declares no dependency on ``core`` (importing it would pull SQLAlchemy,
    argon2 and pycryptodome into this wheel's metadata to print one string), so the
    answer is read from the places a release puts it — the ``VENYA_BUILD_COMMIT``
    statement, then a ``BUILD_COMMIT`` beside this package's own modules, then one
    beside ``core``'s. ``find_spec`` locates a package, it does not load one, so
    nothing in ``core`` runs here. With no route present the answer is ``unknown``:
    the surface admits it cannot tell rather than printing a clean-looking sha it
    cannot prove. Agreement across the
    four binaries is pinned by
    ``packages/core/tests/test_version_rendering_1196.py::test_a_stamped_face_prints_identically_on_every_binary``.
    """
    stated = (os.environ.get(BUILD_COMMIT_ENV) or "").strip()
    if stated:
        return stated.split()[0]
    locations: list[Path] = [Path(__file__).resolve().parent]
    try:
        spec = importlib.util.find_spec("core")
        if spec:
            locations.extend(Path(entry) for entry in spec.submodule_search_locations or [])
    except (ImportError, ValueError, AttributeError):
        pass
    for location in locations:
        try:
            tokens = (Path(location) / BUILD_COMMIT_FILENAME).read_text(encoding="utf-8").split()
        except (OSError, UnicodeDecodeError):
            # A stamp that cannot be read, or cannot be decoded, is not an answer and is
            # not a reason to stop this server: `UnicodeDecodeError` is a `ValueError`, so
            # `except OSError` alone would let it climb out of the binary (ticket #768,
            # leg 1237's B1). Try the next route, then answer `unknown`.
            continue
        if tokens:
            return tokens[0]
    return UNKNOWN


def version_surface() -> str:
    """The full ``venya-mcp --version`` answer: the release name, then the face this
    build came from, with the version still the FIRST token (leg 1196's contract, R-2876).
    """
    return f"{release_version()} (build {build_face()})"


def _build_arg_parser():
    """Argument surface for the ``venya-mcp`` binary (leg 1196).

    Nothing read argv before this, so ``venya-mcp --version`` printed a traceback
    out of the config load and ``--help`` started the server.
    """
    import argparse

    parser = argparse.ArgumentParser(
        prog="venya-mcp",
        description="Venya MCP server — lets an LLM drive Venya over MCP tools.",
    )

    class _VersionAction(argparse._VersionAction):
        """Answer ``--version`` when it is used, not while this parser is built.

        ``run`` builds the parser before the config load, so a version string produced at
        construction would let one unreadable stamp stop the MCP server and its ``--help``
        too (ticket #768, leg 1237's B1). Printed plain: the help formatter wraps a long
        face at terminal width, and a wrapped face breaks the first-token rule.
        """

        def __call__(self, parser, namespace, values, option_string=None):
            parser._print_message(f"{version_surface()}\n", sys.stdout)
            parser.exit()

    parser.add_argument(
        "--version",
        action=_VersionAction,
        help="Print the MCP layer's version and the face it was built from, then exit.",
    )
    return parser


def run(argv: list[str] | None = None) -> None:
    """Sync console-script entry point — async main() must be awaited.

    Startup-precondition failures (missing or malformed config, missing CA
    trust anchor) exit 1 with the actionable message on stderr instead of a
    raw traceback (tickets mcp-missing-config-traceback-ux,
    mcp-ca-missing-traceback-ux #41). The TLS refusal itself is unchanged —
    this only renders the message cleanly.
    """
    # Parsed before anything is read: an unknown flag exits 2 with usage on
    # stderr and never reaches the config load or the stdio server.
    _build_arg_parser().parse_args(argv)
    try:
        asyncio.run(main())
    except FileNotFoundError as e:
        print(str(e), file=sys.stderr)
        sys.exit(1)
    except json.JSONDecodeError as e:
        print(f"Venya config is not valid JSON: {e}", file=sys.stderr)
        sys.exit(1)
    except RuntimeError as e:
        print(str(e), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    run()
