# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed in that file, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""The anchor/mint gate at the server's root mints fires with a NAMED refusal (refs #891, AC4).

#891 (R-3283 D1) named a base-size floor for NEW root/anchor keys — P-384, interim — and wired
``algorithm_policy.require_anchor_floor`` at the three self-signed root mints in ``server.ca``:
``CAManager.initialize`` (the deployment root), ``ensure_sender_ca`` (the SIEM sender anchor) and
``AdminCAManager.initialize`` (the admin root). The floor gates NEW mints and anchors, NOT
verification: this file carries both halves as a pair —

* a below-floor new mint (the shipped name moved to secp256r1 for the cell's lifetime, the way the
  896 family moves a curve) is refused by name BEFORE the first byte, so "Nothing was written." is
  true of the door — the check that would have caught the measured P-256 root (leg 2387 census)
  exists and fires;
* an install that already holds a P-256 anchor keeps working: the anchor material on disk loads,
  a P-256 leaf verifies under it, and the shipped P-384 anchor still signs a P-256 holder's CSR —
  the renewal path an existing install rides is not gated.

Test-only: no production behavior rides this file. Nothing here patches product code except the
mint-curve NAME, through ``monkeypatch``, for the lifetime of one cell.
"""

from __future__ import annotations

import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from core.utils import algorithm_policy
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from server.ca import AdminCAManager, CAManager

EXECUTOR_ID = "floor-891"
PASSPHRASE = "test-ca-passphrase-891"


@pytest.fixture(autouse=True)
def _ca_passphrases(monkeypatch):
    """Both write doors refuse to create an unencrypted key (#537), so every CA here is encrypted."""
    monkeypatch.setenv("VENYA_CA_KEY_PASSPHRASE", PASSPHRASE)
    monkeypatch.setenv("VENYA_ADMIN_CA_KEY_PASSPHRASE", PASSPHRASE)


def _csr(private_key, common_name: str = EXECUTOR_ID) -> x509.CertificateSigningRequest:
    """A self-signed CSR carrying the supplied key — the shape a holder presents."""
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Venya"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    return x509.CertificateSigningRequestBuilder().subject_name(subject).sign(private_key, hashes.SHA256())


def _write_p256_anchor_on_disk(ca_dir: Path) -> x509.Certificate:
    """An install's EXISTING P-256 anchor, the way an older generation left it: an encrypted key
    and a self-signed cert on disk. Built here, never through ``initialize`` — the gate under test
    is exactly what refuses to mint one today, and the point is that the material still reads."""
    ca_dir.mkdir(parents=True)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Venya"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Venya Root CA"),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(int.from_bytes(secrets.token_bytes(8), "big"))
        .not_valid_before(datetime.now(UTC) - timedelta(days=1))
        .not_valid_after(datetime.now(UTC) + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    (ca_dir / "ca.key").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(PASSPHRASE.encode()),
        )
    )
    (ca_dir / "ca.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return cert


class TestTheNewMintGateFires:
    def test_a_below_floor_deployment_root_mint_is_refused_by_name_and_writes_nothing(self, tmp_path, monkeypatch):
        """AC4's paired negative: the check that would have caught the measured P-256 root."""
        monkeypatch.setattr(algorithm_policy, "MINT_CURVE_NAME", "secp256r1")
        manager = CAManager(str(tmp_path / "ca"))
        with pytest.raises(ValueError) as excinfo:
            manager.initialize()
        sentence = str(excinfo.value)
        assert "secp256r1" in sentence and "new anchors" in sentence
        assert "ML-DSA-87" in sentence and "ML-KEM-1024" in sentence
        assert not (tmp_path / "ca").exists(), "the refusal must land before the first byte"

    def test_a_below_floor_admin_root_mint_is_refused_and_writes_nothing(self, tmp_path, monkeypatch):
        monkeypatch.setattr(algorithm_policy, "MINT_CURVE_NAME", "secp256r1")
        admin = AdminCAManager(tmp_path / "admin-ca")
        with pytest.raises(ValueError, match="secp256r1"):
            admin.initialize()
        assert not (tmp_path / "admin-ca").exists()

    def test_a_below_floor_sender_anchor_mint_is_refused_and_writes_no_pair(self, tmp_path, monkeypatch):
        monkeypatch.setattr(algorithm_policy, "MINT_CURVE_NAME", "secp256r1")
        manager = CAManager(str(tmp_path / "ca"))
        with pytest.raises(ValueError, match="secp256r1"):
            manager.ensure_sender_ca()
        assert not (tmp_path / "ca" / "sender-ca.key").exists()


class TestTheShippedMintAndTheExistingInstall:
    def test_the_shipped_default_stands_a_p384_root(self, tmp_path):
        """Positive control: the gate is open at the floor — the shipped mint works."""
        manager = CAManager(str(tmp_path / "ca"))
        manager.initialize()
        cert, _key = manager.load_ca()
        assert cert.public_key().curve.name == algorithm_policy.MINT_CURVE_NAME == "secp384r1"

    def test_an_existing_p256_anchor_still_loads_and_verifies_a_leaf(self, tmp_path):
        """AC-b's positive: verification is NOT gated — the anchor an older generation left reads."""
        _write_p256_anchor_on_disk(tmp_path / "ca")
        manager = CAManager(str(tmp_path / "ca"))
        cert, key = manager.load_ca()
        assert cert.public_key().curve.name == "secp256r1"
        assert key is not None

        holder_key = ec.generate_private_key(ec.SECP256R1())
        leaf = manager.sign_csr(_csr(holder_key), EXECUTOR_ID)
        leaf.verify_directly_issued_by(cert)

    def test_the_shipped_anchor_still_signs_a_p256_holder_csr(self, tmp_path):
        """The renewal path an existing P-256 install rides is not gated: a P-256 CSR is still an
        accepted family at sign time, under the shipped P-384 anchor."""
        manager = CAManager(str(tmp_path / "ca"))
        manager.initialize()
        holder_key = ec.generate_private_key(ec.SECP256R1())
        leaf = manager.sign_csr(_csr(holder_key), EXECUTOR_ID)
        assert leaf.public_key() == holder_key.public_key()
        cert, _key = manager.load_ca()
        leaf.verify_directly_issued_by(cert)
