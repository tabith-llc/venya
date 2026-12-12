# Copyright (c) 2026 Tabith LLC.
# See the LICENSE file at the root of this repository for license information.
# SPDX-License-Identifier: BUSL-1.1

"""#923 M-3 + M-4: one bad row costs that row, never the page; a non-object config file
answers through the session sentence, never a traceback.

Paired negatives (root §2): each render cell here is the shape that USED to raise KeyError /
AttributeError through the generic handler and turn the whole listing into "Unexpected error
in tool"; the well-formed cells beside them prove the render did not change for healthy rows.
"""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

from mcp.types import TextContent
from venya_mcp.client import VenyaClient, session_error_text
from venya_mcp.config import MCPConfig
from venya_mcp.server import call_tool


def _mock_client() -> MagicMock:
    mock = MagicMock(spec=VenyaClient)
    mock.list_secrets = AsyncMock(return_value=[])
    mock.list_executors = AsyncMock(return_value={"executors": []})
    return mock


# --- M-3: the list_secrets render loop ---


async def test_a_secrets_row_missing_key_renders_the_rest() -> None:
    """The negative: a row with no `key` used to raise KeyError and take the whole listing
    down. It must render its own N/A and the row beside it must still appear."""
    mock = _mock_client()
    mock.list_secrets = AsyncMock(
        return_value=[
            {"metadata": {"executor": "web-3", "purpose": "ssh_login", "username": "bot"}},
            {"key": "healthy_row", "metadata": {"executor": "web-4"}},
        ]
    )
    with patch("venya_mcp.server.get_client", return_value=mock):
        result = await call_tool("list_secrets", {})
    text = result[0].text
    assert isinstance(result[0], TextContent)
    assert "key: N/A" in text
    assert "executor: web-3" in text
    assert "username: bot" in text
    assert "key: healthy_row" in text


async def test_a_secrets_row_that_is_not_a_mapping_costs_only_itself() -> None:
    """The same class one level up: a row that is not a dict at all renders nothing but its
    N/A key and never raises."""
    mock = _mock_client()
    mock.list_secrets = AsyncMock(return_value=["not-a-row", {"key": "healthy_row"}])
    with patch("venya_mcp.server.get_client", return_value=mock):
        result = await call_tool("list_secrets", {})
    text = result[0].text
    assert "key: N/A" in text
    assert "key: healthy_row" in text


async def test_a_well_formed_secrets_row_renders_exactly_as_before() -> None:
    """The positive: nothing changes for a healthy row."""
    mock = _mock_client()
    mock.list_secrets = AsyncMock(
        return_value=[
            {
                "id": 7,
                "key": "nas_creds",
                "metadata": {"executor": "storage-01", "purpose": "backup", "username": "bot"},
            },
        ]
    )
    with patch("venya_mcp.server.get_client", return_value=mock):
        result = await call_tool("list_secrets", {})
    text = result[0].text
    assert "key: nas_creds" in text
    assert "id: 7" in text
    assert "executor: storage-01" in text
    assert "purpose: backup" in text
    assert "username: bot" in text


# --- M-3: the list_executors render loop ---


async def test_an_executor_row_missing_online_and_id_renders_the_rest() -> None:
    """The negative: `e["online"]` / `e["id"]` used to raise KeyError on a malformed row and
    take the whole listing down."""
    mock = _mock_client()
    mock.list_executors = AsyncMock(
        return_value={
            "executors": [
                {"online": True, "last_heartbeat": "now"},
                {},
            ]
        }
    )
    with patch("venya_mcp.server.get_client", return_value=mock):
        result = await call_tool("list_executors", {})
    text = result[0].text
    assert "N/A [OFFLINE] (last heartbeat: never)" in text
    assert "[ONLINE] (last heartbeat: now)" in text


async def test_a_well_formed_executor_row_renders_exactly_as_before() -> None:
    mock = _mock_client()
    mock.list_executors = AsyncMock(
        return_value={"executors": [{"id": "exec-1", "online": True, "last_heartbeat": "2026-12-12T00:00:00Z"}]}
    )
    with patch("venya_mcp.server.get_client", return_value=mock):
        result = await call_tool("list_executors", {})
    text = result[0].text
    assert "  - exec-1 [ONLINE] (last heartbeat: 2026-12-12T00:00:00Z)" in text


# --- M-4: the config shape gate ---


def test_a_list_shaped_config_file_yields_the_session_sentence(tmp_path: Path) -> None:
    """The negative: a config.json that parses to a list used to leave every property dying
    with AttributeError. It must load clean and answer through the existing sentence."""
    config_file = tmp_path / "config.json"
    config_file.write_text(json.dumps(["not", "a", "mapping"]))
    config = MCPConfig(config_file)
    assert config.access_token is None
    assert config.disk_server_url is None
    sentence = session_error_text(config_file)
    assert "holds no access_token" in sentence


def test_a_string_shaped_config_file_yields_the_session_sentence(tmp_path: Path) -> None:
    config_file = tmp_path / "config.json"
    config_file.write_text(json.dumps("just-a-string"))
    config = MCPConfig(config_file)
    assert config.access_token is None
    assert "holds no access_token" in session_error_text(config_file)


def test_a_well_formed_config_reads_exactly_as_before(tmp_path: Path) -> None:
    """The positive: the dict shape is untouched — token and disk URL read as they did."""
    config_file = tmp_path / "config.json"
    config_file.write_text(json.dumps({"server_url": "https://venya-core-1/", "access_token": "test-token-abc"}))
    config = MCPConfig(config_file)
    assert config.access_token == "test-token-abc"
    assert config.server_url == "https://venya-core-1"
    assert config.disk_server_url == "https://venya-core-1/"
