# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Ticket 625 — the CLI pins act authority at TOKEN SELECTION: every authenticated call
on an agent-bound host must present this seat's own agent credential.

The pin lives in ``APIClient._get_headers`` — the one place the CLI family builds its
``Authorization`` header — so one check covers the act rows, the fail-honest relay rows,
secrets reads, executor listing, admin routes, and the elevation ceremony (third-reviewer #1). The
cells run here at that seam, with a REAL ``APIClient`` over a temp config file: the
refusal fires before any transport exists, which is the proof of "before the request".

Every check carries its paired negative (root §2): the refusal cells pair with the
workstation cell (no marker — the call proceeds exactly as before), the own-credential
cell (the agent's own bearer proceeds), and the renew-presentation cell (the ceremony
verb presents the credential through an explicit bearer header and positively resolves).
The upgrade-face cell (third-reviewer #3) walks the field's actual post-defect state: a box holding
BOTH a redeemed credential AND a human bearer refuses, then proceeds once the config is
the credential's — the audit flip to 'agent' is witnessed server-side in
``test_act_actor_stamp_625.py``.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from venya_cli.agent_seat import agent_seat_marker_path, agent_seat_refusal
from venya_cli.api_client import APIClient, APIClientError
from venya_cli.commands import cmd_agent_renew, cmd_run

AGENT_TOKEN = "agent-credential-token-625"
HUMAN_TOKEN = "human-session-bearer-625"
CORE_URL = "https://venya-core-1"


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
        json.dumps(
            {
                "agent_id": "agent-625",
                "credential_file": str(cred),
                "written_at": "2026-12-15T00:00:00+00:00",
            }
        ),
        encoding="utf-8",
    )
    return SimpleNamespace(marker=marker, cred=cred)


def _client(home: Path, token: str | None) -> APIClient:
    """A REAL APIClient over a temp config file — the pin is measured at the seam that
    builds the request, not at a mocked stand-in."""
    cfg = home / "config.json"
    payload = {"server_url": CORE_URL}
    if token is not None:
        payload["access_token"] = token
    cfg.write_text(json.dumps(payload), encoding="utf-8")
    return APIClient(config_file=cfg)


def _run_args():
    return SimpleNamespace(command_args=["true"], executor_id="exec-1", secrets=[])


# --- AC1: the refusal face at token selection, and its paired negatives --------------


def test_every_authenticated_call_refuses_a_foreign_bearer(agent_host, home):
    """POSITIVE (AC1): marker present, config bearer is NOT the credential file's token —
    header building refuses before any transport exists, naming the credential file, the
    resolved principal class, and a paste-clean VENYA_CONFIG repair line."""
    client = _client(home, HUMAN_TOKEN)

    with pytest.raises(APIClientError) as excinfo:
        client._get_headers()

    msg = str(excinfo.value)
    assert str(agent_host.cred) in msg
    assert "NOT-AGENT" in msg
    assert "Repair" in msg
    assert f"VENYA_CONFIG={agent_host.cred.with_name('agent-credential-config.json')}" in msg


def test_the_refusal_precedes_the_request_end_to_end(agent_host, home, capsys):
    """The act verb refuses too — and the refusal precedes the transport: the httpx
    request method is poisoned, and the run still dies on the seat refusal."""
    client = _client(home, HUMAN_TOKEN)
    with patch("venya_cli.api_client.httpx2.Client.request") as poisoned:
        poisoned.side_effect = AssertionError("the transport was reached — refusal came too late")
        rc = cmd_run(client, _run_args())

    assert rc == 1
    poisoned.assert_not_called()
    err = capsys.readouterr().err
    assert "NOT-AGENT" in err
    assert "VENYA_CONFIG=" in err


def test_a_non_act_verb_is_refused_with_zero_requests_sent(agent_host, home, venya_tls_anchor_536):
    """F2's representative NON-act verb: an executor LISTING on a simulated agent-bound
    host under a foreign bearer. The pin sits at token selection, so the refusal fires
    before any request exists — the transport is poisoned and its call count stays 0."""
    client = _client(home, HUMAN_TOKEN)
    with patch("venya_cli.api_client.httpx2.Client.request") as poisoned:
        poisoned.side_effect = AssertionError("the transport was reached — refusal came too late")
        with pytest.raises(APIClientError) as excinfo:
            client._request("GET", "/api/v1/executors")

    poisoned.assert_not_called()
    assert "NOT-AGENT" in str(excinfo.value)


def test_the_same_non_act_verb_reaches_the_transport_without_a_marker(agent_host, home, venya_tls_anchor_536):
    """PAIRED NEGATIVE for the non-act verb: no marker (workstation / pre-redeem /
    ceremony host) — the same listing call reaches the transport exactly as today."""
    agent_host.marker.unlink()
    client = _client(home, HUMAN_TOKEN)
    resp = MagicMock()
    resp.status_code = 200
    resp.content = b'{"executors": []}'
    resp.json.return_value = {"executors": []}
    with patch("venya_cli.api_client.httpx2.Client.request", return_value=resp) as reached:
        result = client._request("GET", "/api/v1/executors")

    reached.assert_called_once()
    assert result == {"executors": []}


def test_workstation_without_a_marker_is_unaffected(agent_host, home):
    """PAIRED NEGATIVE (AC1): the same client on a host with NO marker builds its headers
    exactly as before — no refusal, the request would ride."""
    agent_host.marker.unlink()
    client = _client(home, HUMAN_TOKEN)

    headers = client._get_headers()

    assert headers == {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Authorization": f"Bearer {HUMAN_TOKEN}",
    }


def test_agent_host_under_its_own_credential_proceeds(agent_host, home):
    """POSITIVE (AC3): the config bearer IS the credential file's token — proceeds."""
    client = _client(home, AGENT_TOKEN)

    headers = client._get_headers()

    assert headers["Authorization"] == f"Bearer {AGENT_TOKEN}"


def test_the_renew_ceremony_presentation_positively_resolves(agent_host, home):
    """The named exemption, measured: `venya agent renew` on an agent host presents the
    credential through an explicit bearer header (extra_headers), which wins over the
    config token and positively resolves — the ceremony is not blocked by the pin."""
    client = _client(home, HUMAN_TOKEN)  # config still holds the human bearer (the 624 gate)

    headers = client._get_headers(extra={"Authorization": f"Bearer {AGENT_TOKEN}"})

    assert headers["Authorization"] == f"Bearer {AGENT_TOKEN}"


def test_no_bearer_on_an_agent_host_is_refused(agent_host, home):
    """Fail-closed (third-reviewer #2): an agent seat with an empty config carries no bearer —
    that does not positively resolve to the seat's credential, so it refuses."""
    client = _client(home, None)

    with pytest.raises(APIClientError) as excinfo:
        client._get_headers()

    assert "carries no bearer" in str(excinfo.value)
    assert "NOT-AGENT" in str(excinfo.value)


def test_damaged_marker_is_a_refusal_not_an_inert_absence(agent_host, home):
    agent_host.marker.write_text("{not json", encoding="utf-8")
    client = _client(home, HUMAN_TOKEN)

    with pytest.raises(APIClientError) as excinfo:
        client._get_headers()

    assert "marker" in str(excinfo.value)


def test_missing_credential_file_is_refused(agent_host, home):
    """The marker names a credential file that is gone: the principal cannot be resolved,
    and the refusal names the file and the repair."""
    agent_host.cred.unlink()
    client = _client(home, AGENT_TOKEN)

    with pytest.raises(APIClientError) as excinfo:
        client._get_headers()

    assert str(agent_host.cred) in str(excinfo.value)


# --- AC3's upgrade face (third-reviewer #3): the field's actual post-defect state --------------


def test_the_upgrade_face_refuses_then_proceeds_under_the_credential_config(agent_host, home, tmp_path):
    """A box holding BOTH a redeemed agent credential AND a human bearer (spot-pi-1's
    post-defect state) refuses acts; once the act's config IS the credential's config,
    the same host proceeds. The audit flips to 'agent' server-side — witnessed by
    test_act_actor_stamp_625.py's agent-plane cells; this cell is the software half."""
    refuses = _client(home, HUMAN_TOKEN)
    with pytest.raises(APIClientError) as excinfo:
        refuses._get_headers()
    assert "NOT-AGENT" in str(excinfo.value)

    upgraded_cfg = tmp_path / "agent-config.json"
    upgraded_cfg.write_text(json.dumps({"server_url": CORE_URL, "access_token": AGENT_TOKEN}), encoding="utf-8")
    proceeds = APIClient(config_file=upgraded_cfg)

    headers = proceeds._get_headers()

    assert headers["Authorization"] == f"Bearer {AGENT_TOKEN}"


# --- the marker: written by renew, never by anything on a workstation -----------------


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
