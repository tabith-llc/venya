# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#723 on the caller side: the id survives the failure, the tool answers.

Two surfaces, one class of failure:

- ``client.execute_command`` step 2 used to propagate a timeout or a transport
  failure and take the ``session_id`` local down with the frame — the caller
  holding nothing was left to guess whether a mutating command ran. The cells
  below prove the id now reaches the caller's error surface (AC5), that the
  server's own abandoned-relay 5xx family is the same moment seen from the
  far side, and that a 4xx — an answer about the CALL, not an abandoned run —
  still propagates unchanged.
- The ``get_session_status`` tool renders the three answers and nothing else:
  the renderer reads status/exit_code/detail, so a response that somehow
  carried content keys cannot echo them (the AC3 bar, on the caller side).
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import httpx2
import pytest
from venya_mcp import server as server_mod
from venya_mcp.client import ExecutionAbandonedError, VenyaAPIError, VenyaClient

SID = "0f9c2a1e-7b4d-4c8a-9e2f-1a2b3c4d5e6f"  # the product grammar: the server issues uuid4 session ids


def _client_with_script(*steps):
    """A client whose ``_request`` replays the script: dict = return, Exception = raise.

    Built without ``__init__`` on purpose: the cells exercise ``execute_command``'s
    failure path and the status read, both of which touch ``_request`` and nothing
    else — no transport, no config file, no TLS bootstrap in the way.
    """
    client = VenyaClient.__new__(VenyaClient)
    calls: list[tuple] = []
    remaining = list(steps)

    async def _request(method, path, json_body=None, params=None, timeout=None):
        calls.append((method, path))
        step = remaining.pop(0)
        if isinstance(step, BaseException):
            raise step
        return step

    client._request = _request  # type: ignore[method-assign]
    return client, calls


# --------------------------------------------------------------------------------------
# AC5 — the id survives the failure path.
# --------------------------------------------------------------------------------------


async def test_client_timeout_keeps_the_session_id():
    """Step 2 times out: the error names the retained id and the read that
    answers the question. Red at base: the TimeoutException propagated and the
    local died with the frame."""
    client, calls = _client_with_script(
        {"session_id": SID},
        httpx2.TimeoutException("read operation timed out"),
    )
    with pytest.raises(ExecutionAbandonedError) as excinfo:
        await client.run_command(executor_id="exec-1", command="ls", secret_keys=[])
    err = excinfo.value
    assert err.session_id == SID
    assert SID in str(err)
    assert "get_session_status" in str(err)
    assert calls[1] == ("POST", "/api/v1/executors/exec-1/execute")


async def test_client_transport_failure_keeps_the_session_id():
    client, _ = _client_with_script(
        {"session_id": SID},
        httpx2.TransportError("connection lost mid-response"),
    )
    with pytest.raises(ExecutionAbandonedError) as excinfo:
        await client.run_command(executor_id="exec-1", command="ls", secret_keys=[])
    assert excinfo.value.session_id == SID


async def test_server_abandoned_rel_5xx_is_the_same_moment():
    """The server's own 503 family (the relay timed out server-side, the
    executor is unreachable) is the unknown-outcome moment seen from the far
    side: the id survives it too."""
    client, _ = _client_with_script(
        {"session_id": SID},
        VenyaAPIError(503, "Executor timed out"),
    )
    with pytest.raises(ExecutionAbandonedError) as excinfo:
        await client.run_command(executor_id="exec-1", command="ls", secret_keys=[])
    assert excinfo.value.session_id == SID


async def test_a_4xx_is_an_answer_about_the_call_and_propagates_unchanged():
    """Not every failure is an abandoned run: a 4xx refusal (expired session,
    wrong executor) is an answer, and wrapping it would hide the answer."""
    client, _ = _client_with_script(
        {"session_id": SID},
        VenyaAPIError(404, "Session not found"),
    )
    with pytest.raises(VenyaAPIError) as excinfo:
        await client.run_command(executor_id="exec-1", command="ls", secret_keys=[])
    assert not isinstance(excinfo.value, ExecutionAbandonedError)
    assert excinfo.value.status_code == 404


async def test_status_read_hits_the_session_scoped_path():
    client, calls = _client_with_script({"session_id": SID, "status": "ran", "exit_code": 0, "detail": "d"})
    resp = await client.get_session_status(SID)
    assert resp["status"] == "ran"
    assert calls == [("GET", f"/api/v1/executors/sessions/{SID}/status")]


# --------------------------------------------------------------------------------------
# The tool: registration, the three answers, and no content on the wire.
# --------------------------------------------------------------------------------------


def _tool_stack(status_payload: dict) -> MagicMock:
    mock = MagicMock(spec=VenyaClient)
    mock.get_session_status = AsyncMock(return_value=status_payload)
    return mock


async def _call_tool(mock: MagicMock, arguments: dict):
    from mcp.shared.memory import create_connected_server_and_client_session

    with patch("venya_mcp.server.get_client", return_value=mock):
        async with create_connected_server_and_client_session(server_mod.app) as session:
            await session.initialize()
            return await session.call_tool("get_session_status", arguments)


async def test_the_tool_is_registered():
    tools = await server_mod.list_tools()
    assert "get_session_status" in {t.name for t in tools}


async def test_the_tool_renders_ran_with_the_stored_rc():
    result = await _call_tool(
        _tool_stack({"status": "ran", "exit_code": 3, "detail": "The relay recorded the result."}), {"session_id": SID}
    )
    text = "".join(c.text for c in result.content)
    assert "ran" in text
    assert "3" in text


async def test_the_tool_renders_did_not_run_without_an_exit_code():
    result = await _call_tool(
        _tool_stack({"status": "did_not_run", "exit_code": None, "detail": "Refused before the relay."}),
        {"session_id": SID},
    )
    text = "".join(c.text for c in result.content)
    assert "did not run" in text
    assert "Exit code" not in text


async def test_the_tool_renders_still_running_as_the_no_stored_result_answer():
    result = await _call_tool(
        _tool_stack({"status": "still_running", "exit_code": None, "detail": "Abandoned mid-execution."}),
        {"session_id": SID},
    )
    text = "".join(c.text for c in result.content)
    assert "still running" in text
    assert "Exit code" not in text


async def test_the_renderer_echoes_no_key_it_was_not_told_to():
    """AC3 on the caller side: the renderer reads status/exit_code/detail and
    nothing else — a response that somehow carried content keys cannot echo
    them. The control: a payload WITH the marker keys renders WITHOUT them,
    while the same marker interpolated into the renderer's own input would
    appear — the cell reddens if the renderer ever grows a passthrough."""
    marker = "COMMAND-TEXT-MARKER-723"
    payload = {
        "status": "ran",
        "exit_code": 0,
        "detail": "The relay recorded the result.",
        "stdout": marker,
        "command": marker,
    }
    result = await _call_tool(_tool_stack(payload), {"session_id": SID})
    text = "".join(c.text for c in result.content)
    assert marker not in text
