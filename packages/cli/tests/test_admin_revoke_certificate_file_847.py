# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#847 — `venya admin revoke-admin-cert --certificate-file` carries the proof to the route.

The server half lives in ``packages/server/tests/test_admin_revoke_ca_valid_lost_serial_847.py``;
this file pins the CLI half of the same pair:

* the flag reads the PEM and rides the request body as ``certificate_pem`` — the field the route's
  model names (one vocabulary across both doors);
* a missing file is refused BEFORE any ceremony or dial — the same ordering rule the serial check
  follows, so a typo'd path costs nothing;
* the no-flag arm sends NO ``certificate_pem`` key at all — the shipped request shape is unchanged
  for every operator who does not need the proof arm (the paired negative: an always-send shape
  would silently change what every existing revoke posts).
"""

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from venya_cli.commands import cmd_admin_revoke_admin_cert

SERIAL = "0a1b2c3d4e5f6789"  # pragma: allowlist secret — a test cert serial, not a credential
SERVER = "https://core.test:443"
PEM_TEXT = "-----BEGIN CERTIFICATE-----\nMIIBtest\n-----END CERTIFICATE-----\n"


def _client(post_result=None):
    client = MagicMock()
    client.config.server_url = SERVER
    client.config.access_token = None  # no session: the machine-shaped caller, no ceremony asked
    client.post.return_value = post_result or {
        "serial": SERIAL,
        "revoked": True,
        "reason": "rot-847",
        "already_revoked": False,
    }
    return client


def _args(**over):
    base = {"serial": SERIAL, "reason": "rot-847", "server_url": SERVER, "certificate_file": None}
    base.update(over)
    return SimpleNamespace(**base)


@pytest.fixture(autouse=True)
def _env_isolated(monkeypatch):
    monkeypatch.delenv("VENYA_SERVER_URL", raising=False)
    monkeypatch.setattr("venya_cli.commands._elevate", lambda client: "elev-token-847")


def test_certificate_file_rides_the_request_as_certificate_pem(capsys, tmp_path):
    """POSITIVE: the flag's file content is the body's ``certificate_pem`` — the field name the
    route's strict model names, so a pasted audit-trail field name is not 422'd."""
    pem = tmp_path / "lost-credential.crt"
    pem.write_text(PEM_TEXT, encoding="utf-8")
    client = _client()

    assert cmd_admin_revoke_admin_cert(client, _args(certificate_file=str(pem))) == 0, capsys.readouterr().err
    _url, kwargs = client.post.call_args[0], client.post.call_args[1]
    assert kwargs["json"]["certificate_pem"] == PEM_TEXT, kwargs["json"]
    assert kwargs["json"]["serial"] == SERIAL, kwargs["json"]


def test_missing_certificate_file_never_dials(capsys, tmp_path):
    """NEGATIVE: an unreadable path is refused before the ceremony and before the dial — a typo
    costs nothing, the same ordering rule the serial check above it follows."""
    client = _client()
    rc = cmd_admin_revoke_admin_cert(client, _args(certificate_file=str(tmp_path / "nope.crt")))
    assert rc == 1
    assert client.post.call_count == 0, "a refused read must not dial"
    assert "certificate-file" in capsys.readouterr().err


def test_no_flag_sends_no_certificate_pem_key(capsys):
    """PAIRED NEGATIVE: the shipped request shape is unchanged for every operator who does not
    need the proof arm — the field is absent, not null, not empty."""
    client = _client()
    assert cmd_admin_revoke_admin_cert(client, _args()) == 0, capsys.readouterr().err
    kwargs = client.post.call_args[1]
    assert "certificate_pem" not in kwargs["json"], kwargs["json"]
    assert kwargs["json"] == {"serial": SERIAL, "reason": "rot-847"}, kwargs["json"]
