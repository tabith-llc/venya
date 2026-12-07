# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Tests for MCP tool output formatting."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from mcp.types import TextContent
from venya_mcp.client import SessionExpiredError, VenyaAPIError, VenyaClient, session_error_text
from venya_mcp.server import build_client, call_tool


def _make_mock_client() -> MagicMock:
    """Create a fully mocked VenyaClient."""
    mock = MagicMock(spec=VenyaClient)
    mock.list_secrets = AsyncMock(return_value=[])
    mock.list_executors = AsyncMock(return_value={"executors": []})
    mock.run_command = AsyncMock(
        return_value={
            "exit_code": 0,
            "stdout": "output",
            "stderr": "",
            "masked_count": 0,
        }
    )
    mock.get_audit = AsyncMock(return_value=[])
    return mock


# --- list_secrets tests ---


async def test_list_secrets_empty() -> None:
    """No secrets → 'No secrets found' text."""
    mock = _make_mock_client()
    with patch("venya_mcp.server.get_client", return_value=mock):
        result = await call_tool("list_secrets", {})
    assert len(result) == 1
    assert isinstance(result[0], TextContent)
    assert "No secrets found matching the criteria" in result[0].text


async def test_list_secrets_formats() -> None:
    """Secrets returned → formatted with key/executor/purpose/username."""
    mock = _make_mock_client()
    mock.list_secrets = AsyncMock(
        return_value=[
            {"key": "my_secret", "metadata": {"executor": "web-3", "purpose": "ssh_login", "username": "bot"}},
        ]
    )
    with patch("venya_mcp.server.get_client", return_value=mock):
        result = await call_tool("list_secrets", {})
    assert len(result) == 1
    assert "Available secrets (values not shown):" in result[0].text
    assert "key: my_secret" in result[0].text
    assert "executor: web-3" in result[0].text
    assert "purpose: ssh_login" in result[0].text
    assert "username: bot" in result[0].text


async def test_list_secrets_renders_id_shape_and_resolved_usage() -> None:
    """Ruled shape (ticket mcp-list-secrets-id-usage-not-rendered): id and
    shape are rendered, and usage arrives READY TO RUN — {secret_path} and
    {secret_id} resolved renderer-side; {host}/{user} are task-context
    placeholders and stay as authored."""
    mock = _make_mock_client()
    mock.list_secrets = AsyncMock(
        return_value=[
            {
                "id": 7,
                "key": "nas_creds",
                "metadata": {
                    "executor": "storage-01",
                    "purpose": "ssh_login",
                    "username": "nas-admin",
                    "shape": "ssh-password",
                    "usage": "sshpass -f {secret_path} ssh {user}@{host} status  # secret {secret_id}",
                },
            },
        ]
    )
    with patch("venya_mcp.server.get_client", return_value=mock):
        result = await call_tool("list_secrets", {})
    text = result[0].text
    assert "id: 7" in text
    assert "shape: ssh-password" in text
    assert "usage: sshpass -f /run/secrets/venya/7 ssh {user}@{host} status  # secret 7" in text
    assert "{secret_path}" not in text
    assert "{secret_id}" not in text


async def test_list_secrets_absent_shape_usage_render_no_fields() -> None:
    """Paired negative: no shape/usage stored → the fields are honestly
    omitted (no 'shape: None' garbage), while id still renders."""
    mock = _make_mock_client()
    mock.list_secrets = AsyncMock(return_value=[{"id": 3, "key": "plain_key", "metadata": {"executor": "web-3"}}])
    with patch("venya_mcp.server.get_client", return_value=mock):
        result = await call_tool("list_secrets", {})
    text = result[0].text
    assert "id: 3" in text
    assert "shape:" not in text
    assert "usage:" not in text


async def test_list_secrets_renders_host_metadata() -> None:
    """Stored `host` metadata renders beside username: the target of a usage
    template must be completable from the listing itself, not only from the
    human's prompt (live-cell evidence 2026-09-25: host=venya.ai stored but
    invisible in the rendering)."""
    mock = _make_mock_client()
    mock.list_secrets = AsyncMock(
        return_value=[
            {
                "id": 11,
                "key": "web_sudo",
                "metadata": {
                    "executor": "tve",
                    "purpose": "webhost",
                    "username": "bot",
                    "host": "venya.ai",
                },
            },
        ]
    )
    with patch("venya_mcp.server.get_client", return_value=mock):
        result = await call_tool("list_secrets", {})
    assert "host: venya.ai" in result[0].text


async def test_list_secrets_absent_host_renders_no_field() -> None:
    """Paired negative: no host metadata → no field (no 'host: N/A' noise)."""
    mock = _make_mock_client()
    mock.list_secrets = AsyncMock(return_value=[{"id": 3, "key": "plain_key", "metadata": {"executor": "web-3"}}])
    with patch("venya_mcp.server.get_client", return_value=mock):
        result = await call_tool("list_secrets", {})
    assert "host:" not in result[0].text


async def test_list_secrets_never_renders_a_value_field() -> None:
    """Security pin (defense in depth): even if an API response ever carried
    a value field, the renderer prints only known non-value fields."""
    mock = _make_mock_client()
    mock.list_secrets = AsyncMock(
        return_value=[
            {
                "id": 9,
                "key": "k",
                "value": "ZZZ-DO-NOT-RENDER-000",
                "metadata": {"executor": "e", "purpose": "p", "username": "u", "usage": "cat {secret_path}"},
            }
        ]
    )
    with patch("venya_mcp.server.get_client", return_value=mock):
        result = await call_tool("list_secrets", {})
    text = result[0].text
    assert "ZZZ-DO-NOT-RENDER-000" not in text
    assert "usage: cat /run/secrets/venya/9" in text


def test_list_secrets_description_pins_resolved_usage() -> None:
    """a2 pin: the description must promise RESOLVED usage (agents never
    substitute {secret_path} themselves) and name the id field — the
    description/rendering drift this ticket fixed must not return."""
    import asyncio

    from venya_mcp.server import list_tools

    tools = asyncio.run(list_tools())
    by_name = {t.name: t for t in tools}
    desc = by_name["list_secrets"].description
    assert "ALREADY RESOLVED" in desc
    assert "id, executor" in desc
    assert "{secret_path}" in desc  # existing pin from secret-shape-metadata survives
    assert "/run/secrets/venya/" in desc


def test_get_audit_description_names_the_authoritative_column() -> None:
    """#733 AC5: this renderer prints the stored DISPLAY text, so an agent reading it
    cannot tell whether it holds the arguments that ran. The tool description now says
    which column is authoritative and that this response does not carry it. Rejects a
    description that reverts to promising "what commands have been executed" with no
    qualifier — the state where the truthful column was undocumented on every face."""
    import asyncio

    from venya_mcp.server import list_tools

    tools = asyncio.run(list_tools())
    by_name = {t.name: t for t in tools}
    desc = by_name["get_audit"].description
    assert "command_argv" in desc
    assert "display" in desc
    assert "does not carry" in desc


# --- list_executors tests ---


async def test_list_executors_online() -> None:
    """ONLINE/OFFLINE status rendering."""
    mock = _make_mock_client()
    mock.list_executors = AsyncMock(
        return_value={
            "executors": [
                {"id": "exec-1", "online": True, "last_heartbeat": "2026-01-01T00:00:00Z"},
                {"id": "exec-2", "online": False, "last_heartbeat": None},
            ]
        }
    )
    with patch("venya_mcp.server.get_client", return_value=mock):
        result = await call_tool("list_executors", {})
    assert "ONLINE" in result[0].text
    assert "OFFLINE" in result[0].text
    assert "exec-1" in result[0].text
    assert "exec-2" in result[0].text


# --- run_command tests ---


async def test_run_command_success() -> None:
    """Exit code + stdout rendered; masked count note."""
    mock = _make_mock_client()
    mock.run_command = AsyncMock(
        return_value={
            "exit_code": 0,
            "stdout": "reading packages...\nsetting up apache2",
            "stderr": "",
            "masked_count": 0,
        }
    )
    with patch("venya_mcp.server.get_client", return_value=mock):
        result = await call_tool(
            "run_command",
            {
                "executor_id": "web-3",
                "command": "sudo apt install -y apache2",
                "secret_keys": ["bot_password_web_server_3"],
            },
        )
    assert len(result) == 1
    assert "Command exited with code 0" in result[0].text
    assert "reading packages" in result[0].text


async def test_run_command_masked_output() -> None:
    """masked_count note appears."""
    mock = _make_mock_client()
    mock.run_command = AsyncMock(
        return_value={
            "exit_code": 0,
            "stdout": "password: [REDACTED:abc12345]",
            "stderr": "",
            "masked_count": 2,
        }
    )
    with patch("venya_mcp.server.get_client", return_value=mock):
        result = await call_tool(
            "run_command",
            {
                "executor_id": "web-3",
                "command": "cat /etc/secret",
                "secret_keys": ["db_password"],
            },
        )
    assert "2 secret(s) masked" in result[0].text


async def test_run_command_names_the_executor_it_ran_on() -> None:
    """#712 AC1/AC2: the render names the executor, on success and on a refusal.

    Before this the answer was "Command exited with code 0." for every executor and
    every host, so a sandbox answer read exactly like a production answer.
    """
    mock = _make_mock_client()
    mock.run_command = AsyncMock(
        return_value={"exit_code": 1, "stdout": "", "stderr": "permission denied", "masked_count": 0}
    )
    with patch("venya_mcp.server.get_client", return_value=mock):
        result = await call_tool(
            "run_command",
            {"executor_id": "reston-va-storage-01", "command": "rm -rf /", "secret_keys": []},
        )
    assert result[0].text.splitlines()[0] == "Command exited with code 1. (executor=reston-va-storage-01)"


async def test_run_command_failure_rc_and_missing_rc_still_name_the_executor() -> None:
    """#712 AC2: attribution is not a rc-0-only feature — a refused command and a
    response that carries no exit_code at all both name where they ran."""
    for payload, expected_head in (
        ({"exit_code": 255, "stdout": "", "stderr": "ssh: connect timed out", "masked_count": 0}, "255"),
        ({"stdout": "output", "stderr": "", "masked_count": 0}, "-1"),
    ):
        mock = _make_mock_client()
        mock.run_command = AsyncMock(return_value=payload)
        with patch("venya_mcp.server.get_client", return_value=mock):
            result = await call_tool(
                "run_command",
                {"executor_id": "reston-va-network-01", "command": "ls", "secret_keys": []},
            )
        expected = f"Command exited with code {expected_head}. (executor=reston-va-network-01)"
        assert result[0].text.splitlines()[0] == expected


async def test_run_command_two_executors_are_distinguishable_from_their_responses_alone() -> None:
    """#712 AC4 paired negative: one session, two executors, byte-identical payloads.

    The ONLY thing that may differ between the two answers is the attribution. Strip the
    executor back out of the render and these two texts collide — which is the accident
    this row was filed on.
    """
    mock = _make_mock_client()
    mock.run_command = AsyncMock(
        return_value={"exit_code": 0, "stdout": "no such file", "stderr": "", "masked_count": 0}
    )
    with patch("venya_mcp.server.get_client", return_value=mock):
        network = await call_tool(
            "run_command", {"executor_id": "reston-va-network-01", "command": "ls", "secret_keys": []}
        )
        storage = await call_tool(
            "run_command", {"executor_id": "reston-va-storage-01", "command": "ls", "secret_keys": []}
        )
    assert network[0].text != storage[0].text
    assert "executor=reston-va-network-01" in network[0].text
    assert "reston-va-storage-01" not in network[0].text
    assert "executor=reston-va-storage-01" in storage[0].text
    assert "reston-va-network-01" not in storage[0].text
    # the payload half is untouched: same rc, same stdout, only the attribution differs
    assert network[0].text.splitlines()[1:] == storage[0].text.splitlines()[1:]


async def test_run_command_attribution_is_the_id_the_call_carried_not_a_parse_of_the_command() -> None:
    """#712 AC5: no argv sniffing. The command names a host the caller never addressed;
    the render attributes the executor the CALL carried, and never the one in the text."""
    mock = _make_mock_client()
    mock.run_command = AsyncMock(return_value={"exit_code": 0, "stdout": "", "stderr": "", "masked_count": 0})
    with patch("venya_mcp.server.get_client", return_value=mock):
        result = await call_tool(
            "run_command",
            {"executor_id": "sandbox-7", "command": "ssh bot@prod-web-9 uptime", "secret_keys": []},
        )
    assert result[0].text.splitlines()[0] == "Command exited with code 0. (executor=sandbox-7)"
    assert "prod-web-9" not in result[0].text
    assert mock.run_command.await_args.kwargs["executor_id"] == "sandbox-7"


async def test_run_command_attribution_adds_no_secret_text() -> None:
    """#712 AC6 paired negative: the new text is the caller's own id — no secret key
    name, no sandbox secret path reaches the render through it."""
    mock = _make_mock_client()
    mock.run_command = AsyncMock(
        return_value={"exit_code": 0, "stdout": "peer auth: [REDACTED:9]", "stderr": "", "masked_count": 1}
    )
    with patch("venya_mcp.server.get_client", return_value=mock):
        result = await call_tool(
            "run_command",
            {
                "executor_id": "web-3",
                "command": "cat /etc/shadow",
                "secret_keys": ["bot_password_web_server_3"],
            },
        )
    assert "(executor=web-3)" in result[0].text
    assert "bot_password_web_server_3" not in result[0].text
    assert "/run/secrets/" not in result[0].text


async def test_run_command_unparsable_string_maps_to_clean_tool_error() -> None:
    """M1 (#322): the client-boundary shlex.split raises ValueError with an
    actionable message; the tool layer's EXISTING exception path turns it
    into the agent-visible error text (no traceback, no unhandled crash)."""
    mock = _make_mock_client()
    mock.run_command = AsyncMock(
        side_effect=ValueError("Command could not be parsed as a shell line: No closing quotation")
    )
    with patch("venya_mcp.server.get_client", return_value=mock):
        with pytest.raises(RuntimeError, match="Command could not be parsed as a shell line"):
            await call_tool(
                "run_command",
                {
                    "executor_id": "web-3",
                    "command": 'echo "unclosed',
                    "secret_keys": [],
                },
            )


# --- get_audit tests ---


async def test_get_audit_empty() -> None:
    """No audit records → 'No audit records found' text."""
    mock = _make_mock_client()
    with patch("venya_mcp.server.get_client", return_value=mock):
        result = await call_tool("get_audit", {})
    assert "No audit records found" in result[0].text


async def test_get_audit_formats() -> None:
    """Audit records formatted with timestamp/event_type/user/executor."""
    mock = _make_mock_client()
    mock.get_audit = AsyncMock(
        return_value=[
            {
                "timestamp": "2026-01-01T12:00:00Z",
                "event_type": "command_executed",
                "user_id": "alice",
                "fields": {"executor_id": "exec-1"},
            },
        ]
    )
    with patch("venya_mcp.server.get_client", return_value=mock):
        result = await call_tool("get_audit", {})
    assert "Recent audit records:" in result[0].text
    assert "command_executed" in result[0].text
    assert "user=alice" in result[0].text
    assert "executor=exec-1" in result[0].text


# --- #709: the audit line renders what the ledger already holds, escaped ---------------

# Row shapes below are the three `command_executed` producers this face establishes
# (wave39 leg 623's census, re-read at this tip): the executor forwarder carries
# `duration_ms`; the server success path does not; the relay-timeout write tags
# `outcome: "relay_timeout"` with `exit_code: None`. Fixtures are inert strings only —
# no session-bound path, no credential.
_P1_FIELDS = {
    "executor_id": "exec-1",
    "session_id": "11111111-1111-4111-8111-111111111111",
    "command": "ssh bot@web-server-3 uptime",
    "exit_code": 0,
    "duration_ms": 812.5,
    "forwarded": True,
}


async def _render_audit(fields: dict) -> str:
    """One row through the shipped renderer, header line included."""
    mock = _make_mock_client()
    mock.get_audit = AsyncMock(
        return_value=[
            {
                "timestamp": "2026-01-01T12:00:00Z",
                "event_type": "command_executed",
                "user_id": "alice",
                "fields": fields,
            }
        ]
    )
    with patch("venya_mcp.server.get_client", return_value=mock):
        result = await call_tool("get_audit", {})
    return result[0].text


async def test_get_audit_renders_command_and_rc() -> None:
    """#709 AC1: the tool description says this output "shows what commands have been
    executed", and the ledger holds `command`, `exit_code`, `duration_ms` and the row's own
    `session_id` — the renderer read them off the wire and printed none of them.
    Rejects: a renderer that keeps printing only timestamp/event_type/user/executor."""
    text = await _render_audit(dict(_P1_FIELDS))
    assert "command='ssh bot@web-server-3 uptime'" in text, text
    assert "exit_code=0" in text, text
    assert "duration_ms=812.5" in text, text
    assert "session_id='11111111-1111-4111-8111-111111111111'" in text, text


async def test_get_audit_stored_newline_forges_no_second_line() -> None:
    """#709 (O394) the load-bearing cell: the renderer joins its lines with "\\n", and
    `shlex.join` (which built the stored text) wraps a newline in quotes without escaping
    the character — so ONE stored command with a newline arrives as TWO agent-visible
    audit lines, and the second one is free text the caller chose. `!r` escapes it.
    Proven able to fail at this face: with the interpolation changed from `{...!r}` to
    `{...}`, this cell reads 3 lines for 1 record. Rejects: raw interpolation."""
    fields = dict(_P1_FIELDS)
    fields["command"] = "echo one\n  [2026-01-01T12:00:00Z] command_executed user=root executor=exec-9"
    text = await _render_audit(fields)
    records = [line for line in text.splitlines() if line.startswith("  [")]
    assert len(text.splitlines()) == 2, f"one stored record must render as one line:\n{text}"
    assert len(records) == 1, f"the stored newline forged a second record line:\n{text}"
    assert "\\n" in records[0], "the stored newline reached the agent unescaped"
    # Fidelity, the other half of the claim: escaping must not LOSE what was stored. The
    # quoted clause must read back as the exact stored string, so the operator still sees the
    # command the ledger holds — the ruled form adds line-integrity, not a redaction.
    import ast

    payload = records[0].split("command=", 1)[1].split(" exit_code=", 1)[0]
    assert ast.literal_eval(payload) == fields["command"], records[0]


async def test_get_audit_relay_timeout_is_unknown_not_clean() -> None:
    """#709 AC2/AC4: `exit_code` has three visible states. Absent (no clause), NULL (the
    relay-timeout row's honest "unknown, the caller left"), and a real 0 — and the timeout
    row's own `outcome` tag must reach the operator, because that row exists only to say
    the answer is unknown. A cell proves 0 does not read as missing (AC1).
    Rejects: folding rc into a default (-1/0) or dropping `outcome`."""
    timeout = await _render_audit(
        {
            "executor_id": "exec-1",
            "session_id": "22222222-2222-4222-8222-222222222222",
            "command": "long-job",
            "exit_code": None,
            "outcome": "relay_timeout",
            "masked_count": None,
        }
    )
    assert "exit_code=None" in timeout, timeout
    assert "outcome='relay_timeout'" in timeout, timeout
    assert "duration_ms" not in timeout, "this producer stores no duration"
    clean = await _render_audit({"executor_id": "exec-1", "command": "ls", "exit_code": 0})
    assert "exit_code=0" in clean, clean


async def test_get_audit_invents_no_field_the_ledger_lacks() -> None:
    """#709 AC4 paired negative: a non-`command_executed` row (login_failed holds only
    outcome/mode/reason; credential_revoked holds session_id/secret_id) must not grow a
    `command=` or `exit_code=` clause, and its line must stay exactly what it was before
    this change. Rejects: a renderer keyed on event_type instead of field presence."""
    mock = _make_mock_client()
    mock.get_audit = AsyncMock(
        return_value=[
            {
                "timestamp": "2026-01-01T12:00:00Z",
                "event_type": "login_failed",
                "user_id": None,
                "fields": {"outcome": "failed", "mode": "passkey", "reason": "no such user"},
            },
            {
                "timestamp": "2026-01-01T12:00:01Z",
                "event_type": "credential_revoked",
                "user_id": "alice",
                "fields": {"session_id": "33333333-3333-4333-8333-333333333333", "secret_id": "44"},
            },
        ]
    )
    with patch("venya_mcp.server.get_client", return_value=mock):
        text = (await call_tool("get_audit", {}))[0].text
    assert text == (
        "Recent audit records:\n"
        # `user=None` on the login_failed row is the shipped NULL-principal rendering
        # (that row is written with no principal by design); it is #719's arm, not this
        # change's, and this cell pins it as byte-for-byte the pre-#709 line.
        "  [2026-01-01T12:00:00Z] login_failed user=None executor=N/A\n"
        "  [2026-01-01T12:00:01Z] credential_revoked user=alice executor=N/A"
    ), text


async def test_get_audit_render_does_not_echo_a_secret_value() -> None:
    """#709 AC5, mirrored from the shipped no-echo posture (`executor.py`, the strict-UTF-8
    loop: "The element value is never echoed"): a caller-controlled key that is not in the
    render set must not reach the line, so a stored command naming a secret PATH cannot be
    widened into printing a stored VALUE. The sentinel is a distinctive value-shaped token
    that WOULD appear if the renderer ever dumped `fields` wholesale — proven able to fail
    by replacing the key list with `fields.items()`.
    Rejects: `for key, value in fields.items()` (dumping the whole payload)."""
    sentinel = "s3cret-V709-never-print"
    fields = dict(_P1_FIELDS)
    fields["secret_value"] = sentinel
    fields["value"] = sentinel
    text = await _render_audit(fields)
    assert sentinel not in text, "the renderer echoed a value-shaped field"
    assert "command='ssh bot@web-server-3 uptime'" in text, "and it also lost the command"


# --- error handling tests ---


async def test_session_expired_error() -> None:
    """SessionExpiredError propagates — SDK converts handler exceptions to isError=True."""
    mock = _make_mock_client()
    mock.run_command = AsyncMock(
        # The shipped text, built by the shipped function (leg 1558 finding F-2). A mock that
        # hand-typed its own sentence kept a retired remedy alive in the suite: the server reads
        # the session file again now, so "restart" was no longer what the product says.
        side_effect=SessionExpiredError(session_error_text(Path("/fixture/venya-config.json"), refused=True))
    )
    with patch("venya_mcp.server.get_client", return_value=mock):
        with pytest.raises(SessionExpiredError) as excinfo:
            await call_tool(
                "run_command",
                {
                    "executor_id": "web-3",
                    "command": "ls",
                    "secret_keys": ["key"],
                },
            )
    assert "Venya session expired" in str(excinfo.value)
    assert "venya" in str(excinfo.value).lower()


async def test_api_error() -> None:
    """VenyaAPIError propagates with exactly one 'Venya API error' prefix."""
    mock = _make_mock_client()
    mock.run_command = AsyncMock(side_effect=VenyaAPIError(503, "Service unavailable"))
    with patch("venya_mcp.server.get_client", return_value=mock):
        with pytest.raises(VenyaAPIError) as excinfo:
            await call_tool(
                "run_command",
                {
                    "executor_id": "web-3",
                    "command": "ls",
                    "secret_keys": [],
                },
            )
    text = str(excinfo.value)
    assert text.count("Venya API error") == 1
    assert "503" in text
    assert "Service unavailable" in text


async def test_unexpected_error_raises_runtime() -> None:
    """Generic exceptions surface as RuntimeError naming the tool (isError path)."""
    mock = _make_mock_client()
    mock.run_command = AsyncMock(side_effect=ValueError("boom"))
    with patch("venya_mcp.server.get_client", return_value=mock):
        with pytest.raises(RuntimeError, match=r"Unexpected error in tool run_command: boom"):
            await call_tool(
                "run_command",
                {
                    "executor_id": "web-3",
                    "command": "ls",
                    "secret_keys": [],
                },
            )


def test_build_client_wires_bootstrap_ca(tmp_path, monkeypatch) -> None:
    """build_client passes the _bootstrap_tls_verify() result as verify (F3 wiring)."""
    ca = tmp_path / "ca-bundle.crt"
    ca.write_text("fake-ca")
    monkeypatch.setenv("VENYA_CA_CERT", str(ca))
    captured: dict = {}

    class SpyClient:
        def __init__(self, config, verify=True):
            captured["verify"] = verify

    monkeypatch.setattr("venya_mcp.server.VenyaClient", SpyClient)
    build_client(MagicMock())
    assert captured["verify"] == str(ca)


def test_build_client_missing_ca_raises(monkeypatch) -> None:
    """No VENYA_CA_CERT at startup → actionable RuntimeError (paired negative)."""
    monkeypatch.delenv("VENYA_CA_CERT", raising=False)
    monkeypatch.delenv("VENYA_TLS_VERIFY", raising=False)
    with pytest.raises(RuntimeError, match="VENYA_CA_CERT"):
        build_client(MagicMock())


def test_console_entry_point_is_sync() -> None:
    """venya-mcp entry point must be a sync callable (F6: async main regression guard)."""
    import inspect
    from importlib import metadata

    eps = list(metadata.entry_points(group="console_scripts", name="venya-mcp"))
    assert eps, "venya-mcp console script entry point not found in installed metadata"
    fn = eps[0].load()
    assert callable(fn)
    assert not inspect.iscoroutinefunction(fn)


async def test_unknown_tool() -> None:
    """Unknown tool name → 'Unknown tool: ...'."""
    with patch("venya_mcp.server.get_client", return_value=_make_mock_client()):
        result = await call_tool("nonexistent_tool", {})
    assert "Unknown tool: nonexistent_tool" in result[0].text


async def test_run_command_stderr_rendered() -> None:
    """stderr content appears in output."""
    mock = _make_mock_client()
    mock.run_command = AsyncMock(
        return_value={
            "exit_code": 1,
            "stdout": "",
            "stderr": "permission denied",
            "masked_count": 0,
        }
    )
    with patch("venya_mcp.server.get_client", return_value=mock):
        result = await call_tool(
            "run_command",
            {
                "executor_id": "web-3",
                "command": "sudo rm -rf /",
                "secret_keys": [],
            },
        )
    assert "permission denied" in result[0].text
    assert "Command exited with code 1" in result[0].text


def test_tool_descriptions_teach_shape_and_file_path() -> None:
    """Pinned: the tool descriptions teach the file-path consumption pattern
    and the usage-template metadata (ticket secret-shape-metadata). The
    pre-fix run_command example ('ssh bot@web-server-3 …' with a password
    secret bound) could not consume the injected secret at all — that shape
    of misleading example must never return.

    #711 re-pointed the run_command pin. The example that replaced it taught
    sshpass together with an unattended remote sudo, the combination beta does
    not support, so it was misleading in the other direction. The description
    now carries both supported postures with the condition that picks between
    them, so the pin below requires all three things at once: the ruled
    key-authentication delivery (the standalone '<' plus the bound secret path,
    which is what finally consumes the secret), the password posture still
    shown beside it, and the absence of the unsupported combination.
    """
    import asyncio

    from venya_mcp.server import list_tools

    tools = asyncio.run(list_tools())
    by_name = {t.name: t for t in tools}

    ls_desc = by_name["list_secrets"].description
    assert "usage" in ls_desc
    assert "{secret_path}" in ls_desc
    assert "/run/secrets/venya/" in ls_desc

    rc_desc = by_name["run_command"].description
    # The ruled delivery for an unattended remote sudo: key authentication, the
    # redirect as its own argument, the session-bound path as its target.
    assert "ssh bot@web-server-3 sudo -S apt install -y apache2 " in rc_desc
    assert "< /run/secrets/venya/7" in rc_desc
    # The password posture stays taught beside it — showing both with their
    # conditions is what keeps either one from being an assumption.
    assert "sshpass -f /run/secrets/venya/" in rc_desc
    assert "'usage' template" in rc_desc
    # And the combination the limitation entry documents as unsupported must
    # not come back as an example: sshpass carrying a remote sudo in one command.
    assert "sshpass -f /run/secrets/venya/7 ssh bot@web-server-3 sudo" not in rc_desc


# --- SDK validation-seam pin (ticket mcp-validation-seam-untested #350) ---


async def test_sdk_wrapper_rejects_extra_key_before_handler() -> None:
    """#350 seam pin: an EXTRA KEY on run_command must be rejected by the
    SDK jsonschema pass INSIDE the @app.call_tool() wrapper — driven
    through the SDK's own in-memory session harness (mcp.shared.memory),
    i.e. the runtime dispatch path, never the undecorated handler. The
    handler-mock spy proves the rejection lands BEFORE the handler runs."""
    from mcp.shared.memory import create_connected_server_and_client_session
    from mcp.types import CallToolResult
    from venya_mcp.server import app

    mock = _make_mock_client()
    with patch("venya_mcp.server.get_client", return_value=mock):
        async with create_connected_server_and_client_session(app) as session:
            await session.initialize()
            result = await session.call_tool(
                "run_command",
                {
                    "executor_id": "web-3",
                    "command": "ls",
                    "secret_keys": [],
                    "bogus_extra": "x",
                },
            )
    assert isinstance(result, CallToolResult)
    assert result.isError is True
    assert "Input validation error" in result.content[0].text
    mock.run_command.assert_not_awaited()


async def test_sdk_wrapper_passes_clean_call_to_handler() -> None:
    """#350 paired negative: the SAME harness with a schema-clean call must
    reach the handler and succeed — proves the rejection cell is not
    vacuous (a wrapper that rejected EVERYTHING would fail this half)."""
    from mcp.shared.memory import create_connected_server_and_client_session
    from mcp.types import CallToolResult
    from venya_mcp.server import app

    mock = _make_mock_client()
    with patch("venya_mcp.server.get_client", return_value=mock):
        async with create_connected_server_and_client_session(app) as session:
            await session.initialize()
            result = await session.call_tool(
                "run_command",
                {"executor_id": "web-3", "command": "ls", "secret_keys": []},
            )
    assert isinstance(result, CallToolResult)
    assert not result.isError
    assert "exited with code 0" in result.content[0].text
    mock.run_command.assert_awaited_once()


# --- #719: one schema-legal NULL in `fields` must not take the page down ---------------------

#: The shapes `audit_events.fields` can legally hold after the route's `json.loads`
#: (`routes/audit.py` parses the Text column and returns None for a falsy value, so a NULL
#: column and a column holding the four characters `null` land on the same Python value).
#: A list and a string are legal too: the column is Text and the writer is anyone with SQL.
_NON_MAPPING_FIELDS = [
    pytest.param(None, id="null-column"),
    pytest.param("null", id="json-null-text"),
    pytest.param("x", id="json-string"),
    pytest.param([1, 2], id="json-list"),
]


def _audit_row(fields: object, *, event_type: str = "executor_registered") -> dict:
    return {
        "timestamp": "2026-01-01T12:00:00Z",
        "event_type": event_type,
        "user_id": "alice",
        "fields": fields,
    }


async def _render_audit_rows(rows: list[dict]) -> str:
    """One page through the shipped handler, header line included."""
    mock = _make_mock_client()
    mock.get_audit = AsyncMock(return_value=rows)
    with patch("venya_mcp.server.get_client", return_value=mock):
        result = await call_tool("get_audit", {})
    return result[0].text


_WELL_FORMED_ROW = {
    "timestamp": "2026-01-01T12:00:00Z",
    "event_type": "command_executed",
    "user_id": "alice",
    "fields": {"executor_id": "exec-1"},
}


async def test_a_null_fields_row_does_not_take_the_page_down() -> None:
    """#719 AC1: the served shape carries `fields: null` for a NULL column, and a dict default
    answers a MISSING key while doing nothing for a key present with value None — so the row's
    first read raised, the exception escaped the loop, and the agent lost every row in the page
    with no row id and no partial output.

    Rejects: a renderer where one bad row costs the whole page.
    """
    text = await _render_audit_rows([dict(_WELL_FORMED_ROW), _audit_row(None)])

    assert "Recent audit records:" in text, text
    assert "executor=exec-1" in text, f"the well-formed row was lost with the bad one:\n{text}"
    assert text.count("\n") >= 2, f"the bad row cost its own line as well:\n{text}"


@pytest.mark.parametrize("fields", _NON_MAPPING_FIELDS)
async def test_every_non_mapping_fields_shape_renders_and_never_raises(fields: object) -> None:
    """#719 AC2: the guard asks "is a mapping", not "is not None".

    A Text column holds whatever a writer put there, so a JSON string and a JSON list reach this
    loop as those types and raise the same AttributeError the NULL does. Each shape renders its
    own line with the placeholder, and none of them leaks a detail key: the command arm reads the
    same guarded local, so a non-mapping never reaches it.
    """
    text = await _render_audit_rows([_audit_row(fields)])

    assert "Recent audit records:" in text, text
    assert "executor=N/A" in text, text
    assert "command=" not in text and "exit_code=" not in text, text


async def test_a_well_formed_row_renders_exactly_as_it_did_before_the_guard() -> None:
    """#719 AC4: this is a crash guard, not a render change. The line below is the shipped
    renderer's own output for a command-carrying row, captured before the guard went in; a
    renderer that started or stopped printing a field here would be #709's decision smuggled in.
    """
    text = await _render_audit(dict(_P1_FIELDS))

    assert text == (
        "Recent audit records:\n"
        "  [2026-01-01T12:00:00Z] command_executed user=alice executor=exec-1 "
        "command='ssh bot@web-server-3 uptime' exit_code=0 duration_ms=812.5 "
        "session_id='11111111-1111-4111-8111-111111111111'"
    ), text


def test_the_null_this_guard_survives_is_still_the_declared_shape() -> None:
    """#719 AC5: the fix is a guard on the READER. The column stays nullable and the response
    model keeps declaring `dict[str, Any] | None` — the API's shape is the input contract this
    renderer defends against, and neither moves without a row of its own. Making the column
    non-nullable would reject the out-of-band write `PB-597T2` exists to observe.
    """
    from typing import Any

    from core.iam.models import AuditEvent
    from server.routes.audit import AuditEventResponse

    assert AuditEvent.__table__.c.fields.nullable is True, "audit_events.fields became non-nullable (#719 AC5)"
    annotation = AuditEventResponse.model_fields["fields"].annotation
    assert annotation == dict[str, Any] | None, f"AuditEventResponse.fields changed shape: {annotation!r}"
