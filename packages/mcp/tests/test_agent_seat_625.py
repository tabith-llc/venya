# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Ticket 625 — the MCP client's act path carries the same agent-seat refusal as the CLI.

Pinning only `venya run` would leave the MCP door riding whatever bearer sits in the
config (same root: the config `access_token`). These cells run the refusal through
``VenyaClient._headers`` — the one place the MCP client attaches a bearer — so the
parity is measured at the seam, not asserted from the CLI's behavior.

Paired negatives (root §2): a non-agent host (no marker) is unaffected, and the agent's
own credential proceeds. The mirror cell at the bottom pins the two product copies of the
check (venya_cli.agent_seat / venya_mcp.agent_seat) to identical wording — the mcp
package does not depend on venya-cli, so the copies are deliberate and must not drift.
"""

from __future__ import annotations

import json
from pathlib import Path

import certifi
import pytest
from venya_mcp.agent_seat import agent_seat_marker_path
from venya_mcp.client import AgentSeatRefusalError, VenyaClient
from venya_mcp.config import MCPConfig

AGENT_TOKEN = "agent-credential-token-625"
HUMAN_TOKEN = "human-session-bearer-625"


@pytest.fixture
def hermetic_home(tmp_path, monkeypatch) -> Path:
    h = tmp_path / "home"
    h.mkdir()
    monkeypatch.setenv("HOME", str(h))
    return h


@pytest.fixture
def mock_config(tmp_path: Path) -> MCPConfig:
    config_file = tmp_path / "config.json"
    config_file.write_text(json.dumps({"server_url": "https://venya-core-1", "access_token": HUMAN_TOKEN}))
    return MCPConfig(config_file)


def _plant_agent_seat(cred_file: Path, token: str = AGENT_TOKEN) -> None:
    cred_file.write_text(token + "\n", encoding="utf-8")
    marker = agent_seat_marker_path()
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text(
        json.dumps(
            {
                "agent_id": "agent-625",
                "credential_file": str(cred_file),
                "written_at": "2026-12-15T00:00:00+00:00",
            }
        ),
        encoding="utf-8",
    )


def test_agent_host_mcp_act_under_a_human_bearer_is_refused(
    hermetic_home: Path, tmp_path: Path, mock_config: MCPConfig
):
    """POSITIVE (AC2): the MCP client on an agent host refuses to attach a bearer that is
    not the seat's own credential — before the request rides."""
    _plant_agent_seat(tmp_path / "agent-credential")
    client = VenyaClient(mock_config, verify=certifi.where())

    with pytest.raises(AgentSeatRefusalError) as excinfo:
        client._headers()

    msg = str(excinfo.value)
    assert "agent-credential" in msg
    assert "NOT-AGENT" in msg
    assert "Repair" in msg
    assert "VENYA_CONFIG=" in msg, "the repair must carry the paste-clean env line (third-reviewer #6)"


def test_mcp_on_a_non_agent_host_is_unaffected(hermetic_home: Path, mock_config: MCPConfig):
    """PAIRED NEGATIVE (AC2): no marker — the headers come back exactly as before."""
    client = VenyaClient(mock_config, verify=certifi.where())

    headers = client._headers()

    assert headers == {"Authorization": f"Bearer {HUMAN_TOKEN}"}


def test_mcp_act_under_the_own_agent_credential_proceeds(hermetic_home: Path, tmp_path: Path):
    """POSITIVE (AC3): the config token IS the credential file's token — proceeds."""
    config_file = tmp_path / "config.json"
    config_file.write_text(json.dumps({"server_url": "https://venya-core-1", "access_token": AGENT_TOKEN}))
    _plant_agent_seat(tmp_path / "agent-credential")
    client = VenyaClient(MCPConfig(config_file), verify=certifi.where())

    headers = client._headers()

    assert headers == {"Authorization": f"Bearer {AGENT_TOKEN}"}


def test_the_upgrade_face_of_the_mcp_door(hermetic_home: Path, tmp_path: Path):
    """The field's post-defect state at the MCP seam (third-reviewer #3): the same host refuses
    under a human bearer and proceeds once its config IS the credential's config."""
    _plant_agent_seat(tmp_path / "agent-credential")
    human_cfg = tmp_path / "human-config.json"
    human_cfg.write_text(json.dumps({"server_url": "https://venya-core-1", "access_token": HUMAN_TOKEN}))
    with pytest.raises(AgentSeatRefusalError):
        VenyaClient(MCPConfig(human_cfg), verify=certifi.where())._headers()

    agent_cfg = tmp_path / "agent-config.json"
    agent_cfg.write_text(json.dumps({"server_url": "https://venya-core-1", "access_token": AGENT_TOKEN}))
    headers = VenyaClient(MCPConfig(agent_cfg), verify=certifi.where())._headers()
    assert headers == {"Authorization": f"Bearer {AGENT_TOKEN}"}


def test_damaged_marker_refuses_the_mcp_act_too(hermetic_home: Path, mock_config: MCPConfig):
    """Fail-closed on the MCP side as well: a marker that cannot be read refuses."""
    agent_seat_marker_path().parent.mkdir(parents=True, exist_ok=True)
    agent_seat_marker_path().write_text("{not json", encoding="utf-8")
    client = VenyaClient(mock_config, verify=certifi.where())

    with pytest.raises(AgentSeatRefusalError):
        client._headers()


# --- the two product copies cannot drift --------------------------------------------


def test_the_cli_and_mcp_copies_of_the_check_answer_identically(hermetic_home: Path, tmp_path: Path):
    """The mcp package does not depend on venya-cli, so the check is a deliberate copy
    (the arrangement ``config.py``'s ``default_config_dir`` already names). This cell runs
    BOTH copies against identical inputs and requires identical verdicts and identical
    refusal wording, byte for byte. Both marker paths resolve under the hermetic HOME —
    the same platform config directory by construction, which the cell asserts first."""
    import venya_mcp.agent_seat as mcp_agent_seat
    from venya_cli import agent_seat as cli_agent_seat

    assert cli_agent_seat.agent_seat_marker_path() == mcp_agent_seat.agent_seat_marker_path()

    cred = tmp_path / "shared-credential"
    cred.write_text(AGENT_TOKEN + "\n", encoding="utf-8")
    marker = mcp_agent_seat.agent_seat_marker_path()

    cases = [
        ("no marker", None, HUMAN_TOKEN),
        ("human bearer", AGENT_TOKEN, HUMAN_TOKEN),
        ("own credential", AGENT_TOKEN, AGENT_TOKEN),
        ("absent bearer", AGENT_TOKEN, None),
    ]
    for label, plant, presented in cases:
        if marker.exists():
            marker.unlink()
        if plant is not None:
            marker.parent.mkdir(parents=True, exist_ok=True)
            marker.write_text(
                json.dumps({"agent_id": "a", "credential_file": str(cred), "written_at": "x"}),
                encoding="utf-8",
            )
        cli_result = cli_agent_seat.agent_seat_refusal(
            marker_path=cli_agent_seat.agent_seat_marker_path(), presented_token=presented
        )
        mcp_result = mcp_agent_seat.agent_seat_refusal(
            marker_path=mcp_agent_seat.agent_seat_marker_path(), presented_token=presented
        )
        assert (cli_result is None) == (mcp_result is None), label
        if cli_result is not None:
            assert cli_result == mcp_result, label
