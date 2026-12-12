# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#923 (finding M-2, leg 5194) — the model-supplied ids that ride a URL path are
charset-validated at BOTH sites, and the refusal is asserted on the named channel.

The pre-fix control (run at the base ``92ca9557`` BEFORE the fix, leg 5206): an
executor_id of ``evil/../admin`` dialed
``https://venya-core-1/api/v1/executors/evil/../admin/execute`` and a session_id
of ``..%2f..%2fadmin`` dialed
``https://venya-core-1/api/v1/executors/sessions/..%2f..%2fadmin/status`` — the
hostile id rode into the request path raw and re-aimed the dial. Every refusal
cell below pins the ValueError on the named channel and ZERO requests leaving the
process; none of them accepts "not 500" as the answer. The positive cells pin
the well-formed path building exactly as before.
"""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import certifi
import pytest
from venya_mcp.client import VenyaClient
from venya_mcp.config import MCPConfig

_GOOD_EXECUTOR = "web-server-3"
_GOOD_SESSION = "0f9c2a1e-7b4d-4c8a-9e2f-1a2b3c4d5e6f"


def _client(tmp_path: Path) -> tuple[VenyaClient, list[str]]:
    """A client whose transport is a recorder: every URL it would dial lands in ``urls``."""
    config_file = tmp_path / "config.json"
    config_file.write_text(
        json.dumps({"server_url": "https://venya-core-1", "access_token": "test-token"}),
        encoding="utf-8",
    )
    client = VenyaClient(MCPConfig(config_file), verify=certifi.where())
    urls: list[str] = []

    def _resp(body: dict) -> MagicMock:
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = body
        resp.headers = {}
        return resp

    async def _request(method, url, **_kw):
        urls.append(url)
        if url.endswith("/sessions"):
            return _resp({"session_id": _GOOD_SESSION})
        if url.endswith("/execute"):
            return _resp({"exit_code": 0, "stdout": "", "stderr": ""})
        return _resp({"status": "did_not_run"})

    mock = MagicMock()
    mock.request = AsyncMock(side_effect=_request)
    mock.post = AsyncMock(side_effect=lambda url, **_kw: _request("POST", url))
    client._http = mock
    return client, urls


# --- the negatives: a hostile id is refused on the named channel, nothing dials ---


@pytest.mark.parametrize(
    "hostile",
    [
        "evil/../admin",  # dot-dot traversal
        "admin/x",  # path separator
        "admin\\x",  # the other separator
        "..%2f..%2fadmin",  # percent-escaped traversal
        "%2e%2e",  # encoded dot run
        "a b",  # whitespace
        "UPPER-CASE",  # the product grammar is lowercase
        "",  # empty
        "-lead",  # leading hyphen
        "trail-",  # trailing hyphen
        "web..server",  # a dot run inside an otherwise good-looking id
        "web-server-3\n",  # #922 (leg 5240): trailing newline — ``re.match`` + ``$`` admits it, ``fullmatch`` refuses
        "we\nb-server-3",  # #922 (leg 5240): an interior newline, always refused
    ],
)
@pytest.mark.asyncio
async def test_hostile_executor_ids_are_refused_before_any_request(tmp_path: Path, hostile: str) -> None:
    client, urls = _client(tmp_path)
    with pytest.raises(ValueError) as excinfo:
        await client.run_command(hostile, "id", [])
    message = str(excinfo.value)
    assert "executor_id" in message, f"the refusal does not name the kind: {message}"
    assert urls == [], f"a refused id still dialed: {urls}"


@pytest.mark.parametrize(
    "hostile",
    [
        "../admin",  # dot-dot traversal
        "a/b",  # path separator
        "..%2f..",  # percent-escaped traversal
        "%2e",  # encoded dot
        "0f9c2a1e-7b4d-4c8a-9e2f-1a2b3c4d5e6f/extra",  # a good uuid plus a segment
        "",  # empty
        None,  # not a string
        123,  # not a string
    ],
)
@pytest.mark.asyncio
async def test_hostile_session_ids_are_refused_before_any_request(tmp_path: Path, hostile: object) -> None:
    client, urls = _client(tmp_path)
    with pytest.raises(ValueError) as excinfo:
        await client.get_session_status(hostile)  # type: ignore[arg-type]
    message = str(excinfo.value)
    assert "session_id" in message, f"the refusal does not name the kind: {message}"
    assert urls == [], f"a refused id still dialed: {urls}"


@pytest.mark.asyncio
async def test_the_refusal_names_the_grammar_it_applied(tmp_path: Path) -> None:
    client, _urls = _client(tmp_path)
    with pytest.raises(ValueError) as excinfo:
        await client.get_session_status("../admin")
    message = str(excinfo.value)
    assert "0-9a-f" in message, f"the refusal does not name the session grammar: {message}"


# --- the positives: a well-formed id builds the path and the call proceeds ---


@pytest.mark.asyncio
async def test_well_formed_executor_id_builds_the_path_and_proceeds(tmp_path: Path) -> None:
    client, urls = _client(tmp_path)
    result = await client.run_command(_GOOD_EXECUTOR, "id", [])
    assert result["exit_code"] == 0
    assert urls == [
        "https://venya-core-1/api/v1/executors/sessions",
        f"https://venya-core-1/api/v1/executors/{_GOOD_EXECUTOR}/execute",
    ], f"the well-formed path changed shape: {urls}"


@pytest.mark.asyncio
async def test_well_formed_session_id_builds_the_path_and_proceeds(tmp_path: Path) -> None:
    client, urls = _client(tmp_path)
    answer = await client.get_session_status(_GOOD_SESSION)
    assert answer["status"] == "did_not_run"
    assert urls == [f"https://venya-core-1/api/v1/executors/sessions/{_GOOD_SESSION}/status"], urls
