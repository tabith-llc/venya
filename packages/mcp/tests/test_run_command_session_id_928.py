# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#928 — the ``run_command`` answer names the execution-session id of its own run.

Re-derived at the base ``6e1506b7`` before any edit: the success path returned the
relay body verbatim (``RelayResponse``, ``extra="forbid"``, fields ``exit_code`` /
``stdout`` / ``stderr`` / ``masked_count`` / the three egress keys), so the retained
id existed only inside ``client.run_command``'s own frame and reached the caller on
the FAILURE path alone (``ExecutionAbandonedError``, #723). A successful run therefore
cost a second round trip to learn which row it wrote.

The fix copies that id into the answer beside the fields the relay sent. Two bars
below, one each way:

- POSITIVE — correlation without a second ask: the id in the answer is the id the
  session POST issued, the two wire legs are unchanged, and every relay field is
  untouched.
- PAIRED NEGATIVE — nothing is invented and nothing unrelated is echoed: an answer
  that carries no id says nothing rather than printing an empty label, and an id
  arriving on the EXECUTE leg never becomes the label when it disagrees with the
  session POST's own id.
"""

from __future__ import annotations

import asyncio
import re
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from venya_mcp.client import VenyaAPIError, VenyaClient
from venya_mcp.server import call_tool

#: The product grammar: the server issues uuid4 session ids.
SID = "0f9c2a1e-7b4d-4c8a-9e2f-1a2b3c4d5e6f"
OTHER = "9a8b7c6d-5e4f-4a3b-8c7d-6e5f4a3b2c1d"


def _scripted(steps):
    """A client whose ``_request`` replays ``steps`` and records ``(method, path)``."""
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


# --- POSITIVE -----------------------------------------------------------------------------


async def test_the_answer_carries_the_id_the_session_post_issued():
    """Every field the relay sent is copied untouched; the id joins them."""
    relay = {"exit_code": 0, "stdout": "ok", "stderr": "", "masked_count": 2}
    client, calls = _scripted([{"session_id": SID}, dict(relay)])

    answer = await client.run_command("exec-1", "echo hi", ["k1"])

    assert answer["session_id"] == SID
    for key, value in relay.items():
        assert answer[key] == value, f"{key} was rewritten by the join"
    # The two legs are the shipped pair, in the shipped order: no third ask bought.
    assert calls == [("POST", "/api/v1/executors/sessions"), ("POST", "/api/v1/executors/exec-1/execute")]


async def test_one_answer_is_enough_to_ask_about_the_run():
    """★ Correlation bar: the id read off the first answer drives the status read,
    so the caller's second call is about the RUN, not about finding its identity."""
    client, calls = _scripted(
        [
            {"session_id": SID},
            {"exit_code": 0, "stdout": "ok", "stderr": "", "masked_count": 0},
            {"status": "ran", "exit_code": 0, "detail": ""},
        ]
    )
    answer = await client.run_command("exec-1", "echo hi", [])
    status = await client.get_session_status(answer["session_id"])
    assert status["status"] == "ran"
    assert calls[2] == ("GET", f"/api/v1/executors/sessions/{SID}/status")


async def test_the_tool_says_which_row_this_run_wrote():
    """The rendered answer names it, beside the exit code line it already carried."""
    mock = MagicMock(spec=VenyaClient)
    mock.run_command = AsyncMock(
        return_value={"exit_code": 0, "stdout": "ok", "stderr": "", "masked_count": 0, "session_id": SID}
    )
    with patch("venya_mcp.server.get_client", return_value=mock):
        result = await call_tool("run_command", {"executor_id": "web-3", "command": "ls", "secret_keys": []})
    text = result[0].text
    assert text.splitlines()[0] == "Command exited with code 0. (executor=web-3)"
    assert f"(session={SID})" in text


# --- PAIRED NEGATIVES ---------------------------------------------------------------------


async def test_an_answer_with_no_id_says_nothing_rather_than_printing_an_empty_label():
    """An executor or core that predates the field reads exactly as it did before."""
    mock = MagicMock(spec=VenyaClient)
    mock.run_command = AsyncMock(return_value={"exit_code": 0, "stdout": "ok", "stderr": "", "masked_count": 0})
    with patch("venya_mcp.server.get_client", return_value=mock):
        result = await call_tool("run_command", {"executor_id": "web-3", "command": "ls", "secret_keys": []})
    assert "session=" not in result[0].text


@pytest.mark.parametrize("bogus", ["", None, 7, ["x"], {"id": SID}])
async def test_a_label_that_is_not_an_id_is_never_rendered(bogus) -> None:
    """A non-string or empty value prints nothing: no ``session=None``, no repr of junk."""
    mock = MagicMock(spec=VenyaClient)
    mock.run_command = AsyncMock(
        return_value={"exit_code": 0, "stdout": "ok", "stderr": "", "masked_count": 0, "session_id": bogus}
    )
    with patch("venya_mcp.server.get_client", return_value=mock):
        result = await call_tool("run_command", {"executor_id": "web-3", "command": "ls", "secret_keys": []})
    assert "session=" not in result[0].text


async def test_an_unrelated_id_on_the_execute_leg_is_refused_not_echoed():
    """★ The label is the session POST's own id and nothing else. An id that arrives
    on the execute leg with a different value stays out of the answer, so an unrelated
    run cannot borrow this answer's identity. Unknown and not-yours ids keep answering
    404 on the status read (server route, #723) — asserted here on the refusal channel.
    """
    client, _ = _scripted(
        [{"session_id": SID}, {"exit_code": 0, "stdout": "ok", "stderr": "", "masked_count": 0, "session_id": OTHER}]
    )
    answer = await client.run_command("exec-1", "echo hi", [])
    assert answer["session_id"] == SID
    assert answer["stdout"] == "ok"

    refuser, _ = _scripted([VenyaAPIError(404, "Session not found")])
    with pytest.raises(VenyaAPIError) as excinfo:
        await refuser.get_session_status(OTHER)
    assert excinfo.value.status_code == 404


def test_the_rendered_id_matches_the_product_grammar_and_nothing_else():
    """One id per answer, and it is a bare id — no URL, no query, no second copy."""
    mock = MagicMock(spec=VenyaClient)
    mock.run_command = AsyncMock(
        return_value={"exit_code": 1, "stdout": "", "stderr": "no", "masked_count": 0, "session_id": SID}
    )
    arguments = {"executor_id": "web-3", "command": "ls", "secret_keys": []}
    with patch("venya_mcp.server.get_client", return_value=mock):
        text = asyncio.run(call_tool("run_command", arguments))[0].text
    labels = re.findall(r"\(session=([^)]*)\)", text)
    assert labels == [SID]
