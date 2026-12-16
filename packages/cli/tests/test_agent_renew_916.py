# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""PB-367 agent-renew — the CLI's `venya agent renew` on the agent's own host.

The cell witnesses the mechanism the settled design names: the credential is read from the
--credential file, presented as the BEARER at the renew door (the agent's own credential is
the proof — no grantor session, no interactive ceremony), and the new token the core returns
lands HERE, written back to the same file at 0600. That write is the mechanism by which the
manual cert copy disappears: in the steady state the renewed credential reaches the harness
box directly from core.

Every refusal cell is the paired negative: no file, an empty file, and a server refusal —
each exits 1 and the expiry refusal names the repair (the re-grant ceremony), because an
operator who cannot tell "expired, needs ceremony" from "broken" rebuilds the host.
"""

from __future__ import annotations

import os
import stat
from types import SimpleNamespace

import pytest
from venya_cli.api_client import APIClientError
from venya_cli.commands import cmd_agent_renew


@pytest.fixture(autouse=True)
def _hermetic_home(tmp_path, monkeypatch):
    """625: `cmd_agent_renew` now writes the agent-seat marker beside the platform config.
    Keep every cell hermetic: no test may plant a marker in the real home directory."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))


class _FakeRenewClient:
    """Records the renew call (path + the bearer header) and answers like the core."""

    def __init__(self, *, refusal: str | None = None):
        self.calls: list[tuple[str, dict | None]] = []
        self.refusal = refusal

    def post(self, path: str, *, extra_headers: dict | None = None, **kwargs) -> dict:
        self.calls.append((path, extra_headers))
        if self.refusal is not None:
            raise APIClientError(self.refusal)
        return {
            "agent_id": "agent-x",
            "agent_name": "ci-agent",
            "grantor_user_id": "grantor-1",
            "credential": {
                "token": "new-token-2",
                "issued_at": "2026-12-10T21:30:00+00:00",
                "expires_at": "2026-12-10T21:45:00+00:00",
                "superseded_credential_id": 1,
            },
        }


def _args(path):
    return SimpleNamespace(credential=str(path))


def test_renew_presents_the_credential_and_writes_the_new_token_back(tmp_path, capsys):
    """The positive: the OLD token goes out as the bearer, the NEW token lands in the same
    file at 0600, and the print names the supersession and the own-clock expiry."""
    cred_file = tmp_path / "agent-cred"
    cred_file.write_text("old-token-1\n", encoding="utf-8")
    client = _FakeRenewClient()

    rc = cmd_agent_renew(client, _args(cred_file))

    assert rc == 0
    path, headers = client.calls[0]
    assert path == "/api/v1/agents/renew"
    # The agent's own credential IS the proof at this door.
    assert headers == {"Authorization": "Bearer old-token-1"}
    # The renewed credential landed HERE — the manual copy disappears.
    assert cred_file.read_text(encoding="utf-8").strip() == "new-token-2"
    assert stat.S_IMODE(os.stat(cred_file).st_mode) == 0o600
    out = capsys.readouterr().out
    assert "Renewed" in out and "superseded" in out and "21:45:00" in out


def test_renew_without_a_credential_file_exits_1(tmp_path, capsys):
    """Paired negative: nothing to present is a local refusal, before any call."""
    client = _FakeRenewClient()
    rc = cmd_agent_renew(client, _args(tmp_path / "missing"))
    assert rc == 1
    assert client.calls == []
    assert "no credential file" in capsys.readouterr().err


def test_renew_with_an_empty_file_exits_1(tmp_path, capsys):
    """Paired negative: an empty credential file is refused locally, never posted."""
    cred_file = tmp_path / "empty"
    cred_file.write_text("  \n", encoding="utf-8")
    client = _FakeRenewClient()
    rc = cmd_agent_renew(client, _args(cred_file))
    assert rc == 1
    assert client.calls == []
    assert "empty" in capsys.readouterr().err


def test_renew_refusal_names_the_repair(tmp_path, capsys):
    """The server's expiry refusal reaches the operator WITH the repair: the re-grant
    ceremony, the owner's keypress. There is no late renewal."""
    cred_file = tmp_path / "cred"
    cred_file.write_text("old-token-1\n", encoding="utf-8")
    client = _FakeRenewClient(
        refusal="Agent authorization expired on 2026-12-10 21:29 UTC; a new ceremony at the workstation is required."
    )

    rc = cmd_agent_renew(client, _args(cred_file))

    assert rc == 1
    err = capsys.readouterr().err
    assert "expired" in err.lower()
    assert "re-grant ceremony" in err and "venya agent mint" in err
    # The refused run leaves the presented token in place — no partial rewrite.
    assert cred_file.read_text(encoding="utf-8").strip() == "old-token-1"


def test_renew_refusal_without_the_expiry_word_does_not_preach(tmp_path, capsys):
    """The paired negative of the repair sentence: a refusal that is NOT an expiry names
    no ceremony — the remedy sentence belongs to the expiry arm only."""
    cred_file = tmp_path / "cred"
    cred_file.write_text("old-token-1\n", encoding="utf-8")
    client = _FakeRenewClient(refusal="Agent admission refused: this credential was superseded by a newer renewal")

    rc = cmd_agent_renew(client, _args(cred_file))

    assert rc == 1
    err = capsys.readouterr().err
    assert "superseded" in err.lower()
    assert "re-grant ceremony" not in err
