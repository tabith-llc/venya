# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""`iid 848` road B (leg 2100): the sender's own issuing CA, class-scoped at the collector anchor.

The shipped collector config has always pointed its sender anchor at a file named `sender-ca.pem`; on
the fleet witness that file carried a harness fixture no product code ever issued under, so a customer
following the published example met `iid 848` head-on: the core's self-minted sender chained nowhere the
sink trusted. Road B closes the gap on the product side — the core bootstraps a dedicated sender CA
beside the deployment CA, mints sender leaves under it, and the anchor file is a copy of that public
half.

Every claim here is driven against a real throwaway CA directory; every gate has its paired refusal:
a leaf from a class the anchor does not name (executor, a foreign throwaway CA) chains NOTHING there,
and the bootstrap never regenerates, never writes a plaintext key, and never asks an operator for
anything the deployment CA's passphrase does not already supply.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from server.ca import (
    SIEM_SENDER_CA_CN,
    SIEM_SENDER_CA_VALIDITY_DAYS,
    CAManager,
)

CA_PASSPHRASE = "test-siem-sender-ca-passphrase-" + "z" * 26  # synthetic dev-test literal, never a live value


@pytest.fixture
def ca(tmp_path, monkeypatch) -> CAManager:
    monkeypatch.setenv("VENYA_CA_KEY_PASSPHRASE", CA_PASSPHRASE)
    manager = CAManager(str(tmp_path / "ca"))
    manager.initialize()
    return manager


def _cn(name: x509.Name) -> str:
    return name.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value


def _verify(anchor: x509.Certificate, leaf: x509.Certificate) -> None:
    anchor.public_key().verify(leaf.signature, leaf.tbs_certificate_bytes, ec.ECDSA(leaf.signature_hash_algorithm))


class TestTheBootstrapIsCeremonyFree:
    def test_the_first_mint_bootstraps_the_pair_beside_the_deployment_ca(self, ca):
        """ACT 0 of the mechanism: no install step, no new passphrase, no operator act."""
        assert not ca.sender_ca_key_path.exists() and not ca.sender_ca_cert_path.exists()
        ca.mint_siem_sender_leaf(1)
        assert ca.sender_ca_key_path.exists() and ca.sender_ca_cert_path.exists()
        assert _cn(x509.load_pem_x509_certificate(ca.sender_ca_cert_path.read_bytes()).subject) == SIEM_SENDER_CA_CN

    def test_the_pair_modes_are_the_ca_rules(self, ca):
        ca.ensure_sender_ca()
        assert ca.sender_ca_key_path.stat().st_mode & 0o777 == 0o600
        assert ca.sender_ca_cert_path.stat().st_mode & 0o777 == 0o644

    def test_the_key_is_encrypted_at_rest_with_the_deployment_passphrase(self, ca):
        ca.ensure_sender_ca()
        assert b"ENCRYPTED" in ca.sender_ca_key_path.read_bytes()
        # The same env name the deployment CA reads: no new knob, and the #537 rule holds here too.
        # (The marker below names an env-var NAME, not a credential value.)
        assert ca._key_passphrase_env == "VENYA_CA_KEY_PASSPHRASE"  # pragma: allowlist secret

    def test_the_exported_anchor_is_public_only(self, ca):
        ca.ensure_sender_ca()
        exported = ca.get_sender_ca_cert_pem()
        assert exported == ca.sender_ca_cert_path.read_bytes()
        assert b"PRIVATE" not in exported and b"ENCRYPTED" not in exported
        assert _cn(x509.load_pem_x509_certificate(exported).subject) == SIEM_SENDER_CA_CN

    def test_no_passphrase_refuses_before_any_file_lands(self, tmp_path, monkeypatch):
        """The paired negative of the ceremony claim: a deployment that cannot open its CA keys
        bootstraps NOTHING rather than writing a plaintext key under an open door."""
        monkeypatch.delenv("VENYA_CA_KEY_PASSPHRASE", raising=False)
        d = tmp_path / "ca"
        manager = CAManager(str(d))
        with pytest.raises(RuntimeError, match="REFUSED"):
            manager.ensure_sender_ca()
        assert not (d / "siem-sender-ca.key").exists()
        assert not (d / "siem-sender-ca.crt").exists()


class TestTheAnchorIsStable:
    def test_ensure_is_idempotent_across_calls(self, ca):
        ca.ensure_sender_ca()
        first = ca.sender_ca_cert_path.read_bytes()
        ca.ensure_sender_ca()
        ca.mint_siem_sender_leaf(2)
        assert ca.sender_ca_cert_path.read_bytes() == first, "the anchor moved under repeated use"

    def test_a_lost_certificate_is_reissued_from_the_incumbent_key(self, ca):
        """The #505 rule, on the sender's own pair: the key survives, so the anchor's public identity
        must survive with it — regenerating the key would move every collector's copied file."""
        ca.ensure_sender_ca()
        before = x509.load_pem_x509_certificate(ca.sender_ca_cert_path.read_bytes())
        ca.sender_ca_cert_path.unlink()
        ca.ensure_sender_ca()
        after = x509.load_pem_x509_certificate(ca.sender_ca_cert_path.read_bytes())
        assert after.public_key().public_numbers() == before.public_key().public_numbers()
        assert _cn(after.subject) == SIEM_SENDER_CA_CN

    def test_a_leaf_still_chains_after_the_certificate_reissue(self, ca):
        cert_pem, _key, _na = ca.mint_siem_sender_leaf(1)
        leaf = x509.load_pem_x509_certificate(cert_pem)
        ca.sender_ca_cert_path.unlink()
        reissued = x509.load_pem_x509_certificate(ca.get_sender_ca_cert_pem())
        _verify(reissued, leaf)  # raises InvalidSignature if the anchor moved

    def test_a_lost_key_refuses_rather_than_rotating_the_anchor(self, ca):
        """The second half of the stability rule: with the certificate present and the private half
        gone, the mint REFUSES. Silently re-minting a CA whose public half a thousand collectors
        already copied would rotate the anchor behind every one of them; the repair is restoring the
        key (`docs/BACKUPS.md`), and a refusal is what says so."""
        ca.ensure_sender_ca()
        incumbent = ca.sender_ca_cert_path.read_bytes()
        ca.sender_ca_key_path.unlink()
        with pytest.raises(RuntimeError):
            ca.mint_siem_sender_leaf(1)
        assert ca.sender_ca_cert_path.read_bytes() == incumbent, "an anchor was rewritten behind its copies"


class TestTheIssuerIsClassScoped:
    def test_the_sender_leaf_chains_at_the_sender_ca_and_not_at_the_deployment_ca(self, ca):
        cert_pem, _key, _na = ca.mint_siem_sender_leaf(1)
        leaf = x509.load_pem_x509_certificate(cert_pem)
        sender = x509.load_pem_x509_certificate(ca.get_sender_ca_cert_pem())
        deployment = x509.load_pem_x509_certificate(ca.get_ca_cert_pem())
        _verify(sender, leaf)
        # The class-scope, read from the artifact both ways: the road-(iv) chain is gone, so an anchor
        # that copied `ca.crt` would now refuse the very sender the release presents.
        with pytest.raises(InvalidSignature):
            _verify(deployment, leaf)
        assert _cn(leaf.issuer) == SIEM_SENDER_CA_CN

    def test_an_executor_leaf_chains_nowhere_the_sender_anchor_admits(self, ca):
        """The security cell of the whole mechanism: the collector's shipped anchor is class-scoped, so
        an executor leaf — the cross-class admission road (iv) created at a deployment-CA anchor — is
        refused at the sender anchor by construction, not by convention."""
        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "exec-9")]))
            .sign(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256())
        )
        executor_leaf = ca.sign_csr(csr, "exec-9")
        sender_anchor = x509.load_pem_x509_certificate(ca.get_sender_ca_cert_pem())
        with pytest.raises(InvalidSignature):
            _verify(sender_anchor, executor_leaf)
        # ...and it still chains at the deployment CA, which the sender anchor does not carry: the two
        # planes own disjoint classes at their anchors, which is the sentence road B exists to make true.
        deployment = x509.load_pem_x509_certificate(ca.get_ca_cert_pem())
        _verify(deployment, executor_leaf)

    def test_a_foreign_throwaway_ca_sender_is_refused_at_the_anchor(self, ca):
        """Physical cell 2's unit face: a sender minted by anyone else — a host that copied the anchor
        file but not the mint — answers nothing at it, same CN and all."""
        foreign_key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.now(UTC)
        foreign_cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "siem-sender-g1")]))
            .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "throwaway")]))
            .public_key(foreign_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(foreign_key, hashes.SHA256())
        )
        anchor = x509.load_pem_x509_certificate(ca.get_sender_ca_cert_pem())
        with pytest.raises(InvalidSignature):
            _verify(anchor, foreign_cert)

    def test_the_sender_ca_profile_and_the_leaf_profile_say_their_own_names(self, ca):
        """CA:TRUE + keyCertSign only on the anchor; clientAuth only on the leaf; and the CA's own
        10-year constant, separate from the leaf's 30-day one (`R-3171` cl.2's discipline, kept)."""
        ca.ensure_sender_ca()
        anchor = x509.load_pem_x509_certificate(ca.get_sender_ca_cert_pem())
        ku = anchor.extensions.get_extension_for_class(x509.KeyUsage).value
        assert ku.key_cert_sign and ku.crl_sign
        assert not ku.digital_signature  # KeyUsage carries no server/client bits at all — that is the point
        bc = anchor.extensions.get_extension_for_class(x509.BasicConstraints).value
        assert bc.ca and bc.path_length is None
        assert SIEM_SENDER_CA_VALIDITY_DAYS in (
            (anchor.not_valid_after_utc - anchor.not_valid_before_utc).days,
            (anchor.not_valid_after_utc - anchor.not_valid_before_utc).days - 1,  # DER second precision
        )
        cert_pem, _k, _n = ca.mint_siem_sender_leaf(3)
        leaf = x509.load_pem_x509_certificate(cert_pem)
        eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        assert list(eku) == [ExtendedKeyUsageOID.CLIENT_AUTH]
        assert _cn(leaf.subject) == "siem-sender-g3"

    def test_the_roster_generation_survives_the_issuer_move(self, ca, tmp_path):
        """The CN keeps naming the DEPLOYMENT generation (`siem-sender-gN` beside
        `siem-export-pack-gN`): one inspection grammar parses both families after this leg, because the
        generation still comes from the same append-only roster keyed by the deployment fingerprint."""
        from server.siem_export_pack_surface import anchor_generation_for

        fingerprint = CAManager.compute_fingerprint(x509.load_pem_x509_certificate(ca.get_ca_cert_pem()))
        generation = anchor_generation_for(ca, fingerprint)
        cert_pem, _key, _na = ca.mint_siem_sender_leaf(generation)
        leaf = x509.load_pem_x509_certificate(cert_pem)
        assert _cn(leaf.subject) == f"siem-sender-g{generation}"
        assert Path(ca.ca_dir).joinpath("siem-sender-ca.crt").exists()
        # ...and the leaf chains to the sender CA, NOT to the deployment CA the roster keys — the two
        # facts coexist: generation from the deployment anchor, chain from the sender anchor.
        with pytest.raises(InvalidSignature):
            _verify(x509.load_pem_x509_certificate(ca.get_ca_cert_pem()), leaf)
