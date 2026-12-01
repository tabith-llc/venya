# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#846 — the renew road prints the MINT gate's own answer, not the login repair.

`venya admin cert renew` relays whatever the core says (the `APIClientError` text carries the response
detail verbatim, R-2701), and then used to print one fixed repair for every failure: "run `venya login`,
then re-run". That repair is right for a session fault and wrong for the mint gate — a core that refused
because the durable revocation record still holds the identity is not asking anybody to log in again, and
sending the operator around a login loop is the quiet-lockout shape iid 762 exists to prevent.

Two cells, one pair:

* the gate's refusal travels with its own road, and the login sentence is absent;
* every other refusal keeps the login sentence exactly as shipped — the marker decides, not the fact
  that the core said no.

Server-side half: `server.ca.ADMIN_MINT_REFUSAL_MARKER` and the sentence it opens, pinned by
`packages/server/tests/test_mint_gate_revocation_record_846.py`. The literal is carried twice because
`venya_cli` does not import the server; that pin is what keeps the pair honest.
"""

from __future__ import annotations

import datetime
from unittest.mock import patch

import pytest
from tests.test_cli_admin_leaf_key_passphrase_547a import (  # the shipped renew harness
    LEAF_PASSPHRASE,
    _renew_args,
    _renew_client,
    _seed_pair,
)
from venya_cli.api_client import APIClient, APIClientError
from venya_cli.commands import cmd_admin_cert_renew

UTC = datetime.UTC
MARKER = "Admin mint refused:"
GATE_DETAIL = (
    f"{MARKER} the durable revocation record on this core holds 1 unexpired revocation under the "
    "identity 'admin@venya-core-1', so no admin certificate is issued under that name. Nothing was "
    "minted and no certificate in place was changed. The record is the reason and it carries its own "
    "clock: the last entry stands until 2099-01-01T00:00:00+00:00, the revoked credential's expiry, "
    "and the name mints again after that moment."
)


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    """Same environment hygiene as the #547a file this harness comes from, plus the passphrase the
    renew road requires before it will reach the network at all."""
    for var in (
        "VENYA_ADMIN_CERT",
        "VENYA_ADMIN_KEY",
        "VENYA_CONFIG",
        "SSL_CERT_FILE",
        "VENYA_SERVER_URL",
        "VENYA_ADMIN_CA_KEY_PASSPHRASE",
        "VENYA_ADMIN_CA_DIR",
    ):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("VENYA_ADMIN_CA_KEY_PASSPHRASE", LEAF_PASSPHRASE)


def _renew_that_answers(detail, tmp_path, capsys, monkeypatch):
    """Drive the renew road to exactly one core answer, and hand back what the operator saw."""
    cp, kp = _seed_pair(tmp_path)
    before = (cp.read_bytes(), kp.read_bytes())
    client = _renew_client(tmp_path, cp, kp, monkeypatch)

    def refuse(self, method, path, json_data=None, params=None, extra_headers=None, timeout=None):
        raise APIClientError(detail)

    with (
        patch("venya_cli.commands._elevate", return_value="token"),
        patch.object(APIClient, "_request", refuse),
    ):
        rc = cmd_admin_cert_renew(client, _renew_args(cp, kp))
    return rc, capsys.readouterr().err, before == (cp.read_bytes(), kp.read_bytes())


def test_the_mint_gate_refusal_carries_its_own_road(tmp_path, capsys, monkeypatch):
    """iid 762 + iid 764 at the workstation: the reason, the clock, and no login loop."""
    rc, err, untouched = _renew_that_answers(GATE_DETAIL, tmp_path, capsys, monkeypatch)
    assert rc == 1
    assert untouched, "a refusal writes nothing"
    assert GATE_DETAIL in err, "the core's own sentence reaches the operator verbatim"
    assert "it is the identity, not the session or the security key" in err
    assert "Re-running this command under the same identity" in err
    assert "Repair: run `venya login`" not in err, "the login road answers a different fault"


def test_an_ordinary_refusal_keeps_the_shipped_login_repair(tmp_path, capsys, monkeypatch):
    """The paired negative: the branch keys on the marker, not on the core having refused at all."""
    detail = "HTTP 403: Elevation token required to issue an admin certificate"
    rc, err, untouched = _renew_that_answers(detail, tmp_path, capsys, monkeypatch)
    assert rc == 1
    assert untouched
    assert detail in err
    assert "Repair: run `venya login`, then re-run `venya admin cert renew`" in err
    assert "it is the identity, not the session" not in err
