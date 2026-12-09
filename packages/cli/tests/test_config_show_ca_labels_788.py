# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#788 — `venya config show`'s CA row names what was hashed.

The row used to print `[SHA-256 <16-char prefix>]`: an unmarked prefix the
operator could not feed to `venya setup --ca-sha256`, next to a word that read
as the file's digest. Cells per leg 2696 spec:

  (d) absent CA still prints `[not set]`, unreadable still prints `[unreadable]`
      — the label fix changes no control flow;
  the present-CA row prints the FULL certificate fingerprint (SHA-256 of DER),
      so the value is directly consumable by the pin flag.
"""

import datetime
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from venya_cli.api_client import APIClient
from venya_cli.commands import cmd_config_show


def _self_signed_pem(cn: str = "venya-core-1") -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)


def _client(tmp_path: Path) -> APIClient:
    return APIClient(config_file=tmp_path / "config.json")


def test_ca_absent_prints_not_set(tmp_path: Path, capsys: pytest.CaptureFixture):
    """#788 negative (d), first arm: no CA on disk -> `[not set]`, unchanged."""
    client = _client(tmp_path)
    assert not client.config.ca_path.exists()
    assert cmd_config_show(client) == 0
    out = capsys.readouterr().out
    assert "CA: [not set]" in out


def test_ca_unreadable_prints_unreadable(tmp_path: Path, capsys: pytest.CaptureFixture):
    """#788 negative (d), second arm: bytes that are not a certificate -> `[unreadable]`."""
    client = _client(tmp_path)
    client.config.ca_path.write_bytes(b"not a certificate")
    assert cmd_config_show(client) == 0
    out = capsys.readouterr().out
    assert f"CA: {client.config.ca_path} [unreadable]" in out


def test_ca_present_row_names_the_computation_and_prints_the_full_value(tmp_path: Path, capsys: pytest.CaptureFixture):
    """The row says SHA-256 of DER and prints all 64 hex chars — the prefix form
    was the detail being fixed (a 16-char value cannot be fed to the pin flag)."""
    pem = _self_signed_pem()
    fp = x509.load_pem_x509_certificate(pem).fingerprint(hashes.SHA256()).hex()
    client = _client(tmp_path)
    client.config.ca_path.write_bytes(pem)
    assert cmd_config_show(client) == 0
    out = capsys.readouterr().out
    assert f"CA: {client.config.ca_path} [certificate fingerprint (SHA-256 of DER): {fp}]" in out
