# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Ticket 625 — the CLI act path refuses a bearer that is not this host's agent credential.

The defect: act authority was "whatever ``access_token`` sits in the config", so an agent
host carrying a human session bearer rode the owner's authority and the trail recorded a
human act. The fix is local and additive: ``venya agent renew`` on an agent host writes an
``agent-seat.json`` marker naming the credential file, and every act path checks that the
presented bearer IS the token in that file. Refusal happens BEFORE the request rides.

Every check here carries its paired negative (root §2): the refusal cells pair with the
workstation cell (no marker — the act proceeds exactly as before) and the own-credential
cell (the agent's own bearer proceeds). The renew cells prove the marker is written by the
command that puts the credential on the box, and that a marker-write failure never fails
the renewal itself.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from venya_cli.agent_seat import agent_seat_marker_path, agent_seat_refusal
from venya_cli.commands import cmd_agent_renew, cmd_run

AGENT_TOKEN = "agent-credential-token-625"
HUMAN_TOKEN = "human-session-bearer-625"


@pytest.fixture
def home(tmp_path, monkeypatch):
    """A hermetic HOME: the marker lives beside the platform config, and no cell may plant
    one in the real home directory."""
    h = tmp_path / "home"
    h.mkdir()
    monkeypatch.setenv("HOME", str(h))
    return h


@pytest.fixture
def agent_host(home, tmp_path):
    """This host is an agent seat: a marker naming a credential file holding AGENT_TOKEN."""
    cred = tmp_path / "agent-credential"
    cred.write_text(AGENT_TOKEN + "\n", encoding="utf-8")
    os.chmod(cred, 0o600)
    marker = agent_seat_marker_path()
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text(
        json.dumps({"agent_id": "agent-625", "credential_file": str(cred), "written_at": "2026-12-15T00:00:00+00:00"}),
        encoding="utf-8",
    )
    return SimpleNamespace(marker=marker, cred=cred)


def _client(token):
    """A run-path client stub: records every post, answers session-create + execute."""
    client = MagicMock()
    client.config.access_token = token
    client.config.config_file = Path("/nonexistent-config-for-tests")
    client.post.side_effect = [
        {"session_id": "s1"},
        {"exit_code": 0, "stdout": "ok", "stderr": "", "masked_count": 0},
    ]
    return client


def _args():
    return SimpleNamespace(command_args=["true"], executor_id="exec-1", secrets=[])


# --- AC1: the refusal face, and its paired negative -------------------------------


def test_agent_host_acting_under_a_human_bearer_is_refused_before_the_request(agent_host, capsys):
    """POSITIVE (AC1): marker present, presented bearer is NOT the credential file's token
    — the act is refused before any request rides, and the message names the credential
    file, the resolved principal class, and the repair."""
    client = _client(HUMAN_TOKEN)

    rc = cmd_run(client, _args())

    assert rc == 1
    assert client.post.call_count == 0, "the refusal must precede the request"
    err = capsys.readouterr().err
    assert str(agent_host.cred) in err
    assert "NOT-AGENT" in err
    assert "Repair" in err
    assert "625" in err


def test_workstation_without_a_marker_runs_exactly_as_before(agent_host, home, capsys):
    """PAIRED NEGATIVE (AC1): the same act on a host with NO marker is unaffected — no
    marker, no refusal, the request rides."""
    agent_host.marker.unlink()  # the workstation case: nothing was ever renewed here
    client = _client(HUMAN_TOKEN)

    rc = cmd_run(client, _args())

    assert rc == 0
    assert client.post.call_count == 2


def test_agent_host_acting_under_its_own_credential_proceeds(agent_host):
    """POSITIVE (AC3): the host presents the token its marker names — the act proceeds."""
    client = _client(AGENT_TOKEN)

    rc = cmd_run(client, _args())

    assert rc == 0
    assert client.post.call_count == 2


def test_agent_host_with_no_bearer_at_all_is_refused(agent_host, capsys):
    """The absent bearer is not a way through: an agent seat with an empty config cannot
    resolve its act principal locally, and the refusal says so."""
    client = _client(None)

    rc = cmd_run(client, _args())

    assert rc == 1
    assert client.post.call_count == 0


def test_damaged_marker_is_a_refusal_not_an_inert_absence(agent_host, capsys):
    """A marker that exists but does not parse cannot answer "is this seat's credential
    presented" — fail closed, naming the repair."""
    agent_host.marker.write_text("{not json", encoding="utf-8")
    client = _client(HUMAN_TOKEN)

    rc = cmd_run(client, _args())

    assert rc == 1
    assert client.post.call_count == 0
    assert "marker" in capsys.readouterr().err


def test_missing_credential_file_is_refused(agent_host, capsys):
    """The marker names a credential file that is gone: the act principal cannot be
    resolved, and the refusal names the file and the repair."""
    agent_host.cred.unlink()
    client = _client(AGENT_TOKEN)

    rc = cmd_run(client, _args())

    assert rc == 1
    assert client.post.call_count == 0
    err = capsys.readouterr().err
    assert str(agent_host.cred) in err


def test_refusal_unit_shape_names_the_three_required_parts(agent_host):
    """The refusal sentence itself: credential file, resolved principal class, repair."""
    msg = agent_seat_refusal(marker_path=agent_host.marker, presented_token=HUMAN_TOKEN)
    assert msg is not None
    assert str(agent_host.cred) in msg
    assert "NOT-AGENT" in msg
    assert "Repair" in msg
    assert agent_seat_refusal(marker_path=agent_host.marker, presented_token=AGENT_TOKEN) is None


# --- the marker: written by renew, never by anything on a workstation --------------


class _FakeRenewClient:
    def __init__(self):
        self.calls = []

    def post(self, path, *, extra_headers=None, **kwargs):
        self.calls.append((path, extra_headers))
        return {
            "agent_id": "agent-625",
            "agent_name": "ci-agent",
            "grantor_user_id": "grantor-1",
            "credential": {
                "token": "new-token-2",
                "issued_at": "2026-12-15T21:30:00+00:00",
                "expires_at": "2026-12-15T21:45:00+00:00",
                "superseded_credential_id": 1,
            },
        }


def test_renew_writes_the_agent_seat_marker_beside_the_platform_config(home, tmp_path, capsys):
    """The product moment that knows both facts — the agent id and the credential file —
    is the renew; it records the seat, and the marker carries no secret."""
    cred = tmp_path / "agent-credential"
    cred.write_text("old-token-1\n", encoding="utf-8")
    client = _FakeRenewClient()

    rc = cmd_agent_renew(client, SimpleNamespace(credential=str(cred)))

    assert rc == 0
    marker = agent_seat_marker_path()
    assert marker.parent == home / ".config" / "venya"
    doc = json.loads(marker.read_text(encoding="utf-8"))
    assert doc["agent_id"] == "agent-625"
    assert doc["credential_file"] == str(cred.resolve())
    assert "token" not in json.dumps(doc).lower(), "the marker carries no secret"
    # The renewed token landed in the credential file — the marker now resolves to it.
    assert cred.read_text(encoding="utf-8").strip() == "new-token-2"
    assert stat.S_IMODE(os.stat(cred).st_mode) == 0o600


def test_marker_write_failure_never_fails_the_renewal(home, tmp_path, capsys):
    """The credential is the operator's; the marker is this product's local record. An
    unwritable config directory warns plainly and the renewal still returns 0."""
    block = home / ".config"
    block.mkdir(parents=True)
    (block / "venya").write_text("I am a file, not a directory", encoding="utf-8")
    cred = tmp_path / "agent-credential"
    cred.write_text("old-token-1\n", encoding="utf-8")
    client = _FakeRenewClient()

    rc = cmd_agent_renew(client, SimpleNamespace(credential=str(cred)))

    assert rc == 0
    err = capsys.readouterr().err
    assert "agent-seat marker" in err
    assert cred.read_text(encoding="utf-8").strip() == "new-token-2"


def test_the_check_is_inert_without_a_marker(home, tmp_path):
    """The unit-level paired negative: no marker file at all — the refusal function is
    silent whatever the bearer."""
    assert agent_seat_refusal(marker_path=agent_seat_marker_path(), presented_token=HUMAN_TOKEN) is None
    assert agent_seat_refusal(marker_path=agent_seat_marker_path(), presented_token=None) is None
