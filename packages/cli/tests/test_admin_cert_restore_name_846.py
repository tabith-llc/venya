# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""`iid 846` / `R-3221` — the CLI half of the restore act.

The ruling permits one early exit from the mint gate and refuses a silent ship without it, so the exit has a
verb of its own: `venya admin cert restore-name --identity <name>`. These cells pin what the operator is
told and, as importantly, what the verb must NOT do: it must not dial on an empty name, must not send a
serial, must not point at `venya login` when the core refuses, and must not claim a credential came back.

The server halves (the route, the durable record, the mint gate) are in
`packages/server/tests/test_name_restore_846.py`; the marker literal this road relays is pinned there and in
`test_admin_cert_renew_mint_gate_846.py`.
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from venya_cli.api_client import APIClientError
from venya_cli.commands import cmd_admin_cert_restore_name

NAME = "admin@venya-core-1"


def _args(**kw):
    return SimpleNamespace(identity=kw.pop("identity", NAME), **kw)


def _client(post_result=None, post_error=None):
    client = MagicMock()
    if post_error is not None:
        client.post.side_effect = post_error
    else:
        client.post.return_value = post_result
    return client


@pytest.fixture()
def _ceremony(monkeypatch):
    """The workstation's elevation seam, answered without a key: the route's own burn is server-side."""
    monkeypatch.setattr("venya_cli.commands._elevate", lambda client: "elev-token-846")


def test_the_verb_dials_the_restore_route_once_with_its_own_ceremony(_ceremony, capsys):
    client = _client(
        {"identity": NAME, "released_count": 2, "serials": ["a1", "b2"], "restored_at": "2026-12-02T18:00:00+00:00"}
    )
    assert cmd_admin_cert_restore_name(client, _args()) == 0
    args, kwargs = client.post.call_args
    assert args[0] == "/api/v1/admin/certs/restore-name"
    assert kwargs["json"] == {"identity": NAME}, "the request carries a name and nothing else"
    assert kwargs["extra_headers"] == {"X-Elevation-Token": "elev-token-846"}
    out = capsys.readouterr().out
    assert "spends one security-key ceremony" in out, out
    assert "2 revocation record entries released" in out, out
    assert "remain revoked" in out, "the sentence must not imply a credential returned"


def test_the_verb_says_so_when_the_name_holds_nothing(_ceremony, capsys):
    client = _client({"identity": NAME, "released_count": 0, "serials": [], "restored_at": "2026-12-02T18:00:00+00:00"})
    assert cmd_admin_cert_restore_name(client, _args()) == 0
    out = capsys.readouterr().out
    assert "Nothing to restore" in out, out
    assert "hold" not in out.lower() or "holds no unexpired revocation" in out, out


def test_a_refusal_names_the_restore_road_and_never_the_login_repair(_ceremony, capsys):
    client = _client(post_error=APIClientError("503: The durable revocation record could not be read"))
    assert cmd_admin_cert_restore_name(client, _args()) == 1
    err = capsys.readouterr().err
    assert "Restore failed" in err and "no other path releases a name" in err, err
    assert "venya login" not in err, "a restore fault is not a session fault (iid 762)"


def test_an_empty_name_dials_nothing(capsys):
    client = _client({})
    assert cmd_admin_cert_restore_name(client, _args(identity="   ")) == 1
    client.post.assert_not_called()
    assert "Usage: venya admin cert restore-name --identity" in capsys.readouterr().err
