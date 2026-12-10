# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#912 — the run door honors the CA variable the installer advertises.

The defect: the installer's own output names VENYA_CA_CERT as required at
startup and the MCP client honors it, but the CLI bearer dial answered only
to SSL_CERT_FILE — a customer who did exactly what the installer said met a
loud CERTIFICATE_VERIFY_FAILED blaming the certificate, not the variable
(reproduced as a pair: vega report 5136 §2's table; ticket #912).

Truth table (paired negative is the standing rule, root §2):
  * VENYA_CA_CERT set to a readable file -> it IS the anchor, and it wins
    over SSL_CERT_FILE when both are set (the advertised var is the contract).
  * VENYA_CA_CERT set to a MISSING path -> NO anchor and a loud refusal
    naming the variable and the path — never a silent fall-through to
    SSL_CERT_FILE (root §4: no silent trust downgrade in any form).
  * SSL_CERT_FILE only -> the face that works today keeps working (AC3).
  * nothing set -> the refusal names both variables it would honor.
"""

from __future__ import annotations

import datetime
from pathlib import Path
from unittest.mock import patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.x509.oid import NameOID
from venya_cli.api_client import APIClient, APIClientError


def _make_ca(tmp_path: Path, name: str) -> Path:
    """Self-signed CA-shaped PEM — these cells exercise anchor resolution, not handshakes."""
    key = ed25519.Ed25519PrivateKey.generate()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, None)
    )
    path = tmp_path / f"{name}.crt"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return path


def _client(tmp_path: Path) -> APIClient:
    return APIClient(server_url="https://venya-core-1", config_file=tmp_path / "config.json")


class TestAdvertisedVarIsTheContract:
    def test_venya_ca_cert_set_is_the_anchor_and_wins(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
        """Positive: the advertised var resolves, and beats SSL_CERT_FILE."""
        ca = _make_ca(tmp_path, "bed-ca")
        monkeypatch.delenv("VENYA_CA_CERT", raising=False)
        monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "would-have-won.crt"))
        monkeypatch.setenv("VENYA_CA_CERT", str(ca))
        client = _client(tmp_path)
        assert client._anchor == str(ca)

    def test_missing_venya_ca_cert_is_loud_never_a_fallthrough(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
        """Paired negative: a wrong path refuses by name; the working SSL_CERT_FILE
        beside it does NOT rescue the dial silently."""
        good = _make_ca(tmp_path, "good-ca")
        missing = tmp_path / "missing.crt"
        monkeypatch.setenv("VENYA_CA_CERT", str(missing))
        monkeypatch.setenv("SSL_CERT_FILE", str(good))
        with patch("venya_cli.api_client.httpx2.Client") as mock_client_cls:
            client = _client(tmp_path)
            with pytest.raises(APIClientError, match="no Venya TLS trust anchor") as exc:
                _ = client._http
            mock_client_cls.assert_not_called()
        text = str(exc.value)
        # The searched clause names the misconfigured variable and its path —
        # the failure face AC2 asks for, not a raw trace and not a fallback.
        assert "VENYA_CA_CERT" in text
        assert "does not exist" in text
        assert str(missing) in text
        # And no silent downgrade: the anchor the client carries is empty, so
        # the good bundle beside it was never consulted as a rescue.
        assert client._anchor is None

    def test_ssl_cert_file_only_keeps_working(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
        """AC3 regression: the face that works today is untouched."""
        bundle = _make_ca(tmp_path, "ssl-bundle")
        monkeypatch.delenv("VENYA_CA_CERT", raising=False)
        monkeypatch.setenv("SSL_CERT_FILE", str(bundle))
        client = _client(tmp_path)
        assert client._anchor == str(bundle)

    def test_refusal_names_both_honored_vars(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
        """With nothing set, the repair sentence names the vars the door honors."""
        monkeypatch.delenv("VENYA_CA_CERT", raising=False)
        monkeypatch.delenv("SSL_CERT_FILE", raising=False)
        client = _client(tmp_path)
        with pytest.raises(APIClientError) as exc:
            _ = client._http
        text = str(exc.value)
        assert "VENYA_CA_CERT" in text
        assert "SSL_CERT_FILE" in text
