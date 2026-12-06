# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#896 — the anchor swap walked end to end: old CA out, new CA in, holders and revocation
still working across it (refs leg 2422).

WHY THIS FILE EXISTS. Every piece of a CA replacement is already pinned somewhere — the CA
signs, the anchor gate is wider than the mint gate, the revocation record is family-blind — and
no suite cell walked the SWAP. The promise a release note would make ("a deployment can move to a
different anchor") was therefore gated on an argument rather than on a run. This file runs it.

WHAT THE SWAP IS HERE, AND WHY IT IS THE HONEST VERSION OF IT. The replacement anchor is built by
the SAME product code as the first one: ``CAManager.initialize()`` mints on ``mint_curve()``, which
reads ``MINT_CURVE_NAME`` at call time — that is the module's own claim ("ONE line to change the
algorithm"), and the fixture below is where that one line is walked. So the swap under test is a
within-family curve change, P-256 anchor to P-384 anchor, which is the case the crypto census said
survives BY CONSTRUCTION. This file proves it instead of assuming it. A cross-family anchor (RSA,
or a PQ family) is NOT a rotation and stays refused at the mint gate — the last class here pins that
refusal so a future leg cannot widen the gate to make a swap test pass.

WHAT "EXISTING HOLDERS CAN FOLLOW" MEASURABLY MEANS, at the seam the product actually owns:

1. the incumbent's leaf, signed under the old anchor, verifies under the old anchor and nothing else;
2. the same holder identity, presenting a CSR after the swap, gets a leaf that verifies under the NEW
   anchor and raises ``InvalidSignature`` under the old one — and both anchors carry the SAME subject
   DN, so that failure is the signature and not a name mismatch (the two anchors are told apart by
   their key, which is the whole point of a swap);
3. the old anchor's material on disk is untouched by standing the new one up, so the walk-back road
   — keep the old CA, point holders at it again — is still available after the swap;
4. a revocation recorded against a leaf under the OLD anchor still refuses that serial after the
   swap, and a leaf minted under the NEW anchor is refused by the same road, because the record keys
   on serial and ``notAfter`` and carries no curve field at all.

Test-only: no production behavior rides this file. Nothing here patches product code except the
mint-curve NAME, through ``monkeypatch``, for the lifetime of one cell.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from core.utils import algorithm_policy
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from server import revocation_record
from server.ca import CAManager

SWAPPED_IN_CURVE = "secp521r1"  # a family curve DISTINCT from the post-#891 mint default: the swap cell needs old and new anchors on different curves, and #891 moved the shipped default to secp384r1
EXECUTOR_ID = "swap-exec"


# ---------------------------------------------------------------------------
# the bed — two anchors, one holder, one durable record
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _ca_passphrase(monkeypatch):
    """The write path refuses to create an unencrypted key (#537), so every CA here is encrypted."""
    monkeypatch.setenv("VENYA_CA_KEY_PASSPHRASE", "test-ca-passphrase-896")


@pytest.fixture
def record_dir(tmp_path) -> Path:
    d = tmp_path / "revocation-record"
    d.mkdir()
    return d


def _csr(private_key, common_name: str = EXECUTOR_ID) -> x509.CertificateSigningRequest:
    """A self-signed CSR carrying the supplied key — the shape a holder presents."""
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Venya"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    return x509.CertificateSigningRequestBuilder().subject_name(subject).sign(private_key, hashes.SHA256())


def _stand_up_anchor(ca_dir: Path, monkeypatch, *, mint_curve_name: str | None = None):
    """Initialise a real anchor with the shipped ``CAManager`` and return ``(manager, cert)``.

    ``mint_curve_name`` moves the product's own mint-curve NAME for the duration of the cell, which
    is how a replacement anchor on another curve in the family comes into being without this file
    reaching around the product to build one by hand.
    """
    if mint_curve_name is not None:
        monkeypatch.setattr(algorithm_policy, "MINT_CURVE_NAME", mint_curve_name)
    manager = CAManager(str(ca_dir))
    manager.initialize()
    cert, _key = manager.load_ca()
    return manager, cert


# ---------------------------------------------------------------------------
# 1. THE SWAP — an existing holder follows it
# ---------------------------------------------------------------------------


class TestAnExistingHolderFollowsTheSwap:
    def test_the_holder_takes_a_new_leaf_from_the_new_anchor_and_the_old_one_stops_verifying(
        self, tmp_path, monkeypatch
    ):
        """The walk-forward road, in one cell: old leaf under old anchor, new leaf under new anchor."""
        shipped_mint_curve = algorithm_policy.MINT_CURVE_NAME
        old_manager, old_ca = _stand_up_anchor(tmp_path / "ca-old", monkeypatch)
        new_manager, new_ca = _stand_up_anchor(tmp_path / "ca-new", monkeypatch, mint_curve_name=SWAPPED_IN_CURVE)

        holder_key = ec.generate_private_key(ec.SECP256R1())
        old_leaf = old_manager.sign_csr(_csr(holder_key), EXECUTOR_ID)
        old_leaf.verify_directly_issued_by(old_ca)

        # The two anchors are the SAME subject name, so nothing but the key tells them apart.
        assert old_ca.subject == new_ca.subject
        assert old_ca.public_key() != new_ca.public_key()
        assert old_ca.public_key().curve.name == shipped_mint_curve
        assert new_ca.public_key().curve.name == SWAPPED_IN_CURVE

        # Same holder, same identity, a leaf minted after the swap.
        new_leaf = new_manager.sign_csr(_csr(holder_key), EXECUTOR_ID)
        assert new_leaf.public_key() == old_leaf.public_key(), "the holder's own key carries across"
        assert new_leaf.serial_number != old_leaf.serial_number
        new_leaf.verify_directly_issued_by(new_ca)

        # And the old anchor cannot be tricked into accepting the new leaf: the failure is the
        # signature over a matching DN, which is what makes this a key swap and not a rename.
        with pytest.raises(InvalidSignature):
            new_leaf.verify_directly_issued_by(old_ca)

    def test_the_swap_leaves_the_old_anchor_on_disk_untouched(self, tmp_path, monkeypatch):
        """The walk-BACK road: the old anchor is still on disk and still loadable afterwards.

        A swap that rewrote the old material would make the migration irreversible, and irreversibility
        is the shape the decision memo barred before a default moves.
        """
        old_manager, old_ca = _stand_up_anchor(tmp_path / "ca-old", monkeypatch)
        before = CAManager.compute_fingerprint(old_ca)
        ca_dir = tmp_path / "ca-old"
        written = sorted(p.name for p in ca_dir.iterdir())

        _stand_up_anchor(tmp_path / "ca-new", monkeypatch, mint_curve_name=SWAPPED_IN_CURVE)

        assert sorted(p.name for p in ca_dir.iterdir()) == written, "the swap touched the old CA directory"
        reloaded, _key = old_manager.load_ca()
        assert CAManager.compute_fingerprint(reloaded) == before, "the old anchor reloaded differently"
        holder_leaf = old_manager.sign_csr(_csr(ec.generate_private_key(ec.SECP256R1())), EXECUTOR_ID)
        holder_leaf.verify_directly_issued_by(reloaded)

    def test_the_replacement_anchor_reads_at_the_wider_anchor_gate(self, tmp_path, monkeypatch):
        """The anchor gate is deliberately wider than the mint gate, and the swap does not narrow it.

        A deployment's existing anchor is not re-minted by this product, so a verifier that refused
        an older generation would fail closed on material it is meant to trust. Both generations read
        here, and an RSA anchor — the family the mint gate refuses — still reads at the anchor gate.
        """
        shipped_mint_curve = algorithm_policy.MINT_CURVE_NAME
        _old_manager, old_ca = _stand_up_anchor(tmp_path / "ca-old", monkeypatch)
        _new_manager, new_ca = _stand_up_anchor(tmp_path / "ca-new", monkeypatch, mint_curve_name=SWAPPED_IN_CURVE)

        for ca in (old_ca, new_ca):
            assert algorithm_policy.is_accepted_key_family(ca.public_key(), algorithm_policy.ANCHOR_KEY_FAMILIES)
        assert new_ca.public_key().curve.name == SWAPPED_IN_CURVE
        assert old_ca.public_key().curve.name == shipped_mint_curve

        rsa_anchor = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
        assert algorithm_policy.is_accepted_key_family(rsa_anchor, algorithm_policy.ANCHOR_KEY_FAMILIES)
        assert not algorithm_policy.is_accepted_key_family(rsa_anchor, algorithm_policy.ACCEPTED_KEY_FAMILIES)


# ---------------------------------------------------------------------------
# 2. THE REVOCATION ROAD ACROSS THE SWAP — serial + notAfter, no curve anywhere
# ---------------------------------------------------------------------------


class TestRevocationStaysEnforceableAcrossTheSwap:
    def test_a_leaf_revoked_under_the_old_anchor_is_still_refused_after_the_swap(
        self, tmp_path, monkeypatch, record_dir
    ):
        """The family-blind road: the record keys on serial and notAfter, so the swap changes nothing."""
        old_manager, _old_ca = _stand_up_anchor(tmp_path / "ca-old", monkeypatch)
        revoked_leaf = old_manager.sign_csr(_csr(ec.generate_private_key(ec.SECP256R1())), EXECUTOR_ID)
        assert revocation_record.record_revocation(
            record_dir, revoked_leaf.serial_number, not_after=revoked_leaf.not_valid_after_utc
        )

        _stand_up_anchor(tmp_path / "ca-new", monkeypatch, mint_curve_name=SWAPPED_IN_CURVE)

        assert revocation_record.is_revoked(record_dir, revoked_leaf.serial_number) is True
        # every spelling of the serial answers the same, as the record promises (#481)
        assert revocation_record.is_revoked(record_dir, f"{revoked_leaf.serial_number:032x}") is True
        assert revocation_record.is_revoked(record_dir, revoked_leaf.serial_number + 1) is False

    def test_a_leaf_minted_under_the_new_anchor_is_refused_on_the_same_road(self, tmp_path, monkeypatch, record_dir):
        """The new generation revokes the same way, and the entry carries no curve field to disagree on."""
        _old_manager, _old_ca = _stand_up_anchor(tmp_path / "ca-old", monkeypatch)
        new_manager, _new_ca = _stand_up_anchor(tmp_path / "ca-new", monkeypatch, mint_curve_name=SWAPPED_IN_CURVE)
        new_leaf = new_manager.sign_csr(_csr(ec.generate_private_key(ec.SECP256R1())), EXECUTOR_ID)

        assert revocation_record.record_revocation(
            record_dir, new_leaf.serial_number, not_after=new_leaf.not_valid_after_utc
        )
        assert revocation_record.is_revoked(record_dir, new_leaf.serial_number) is True

        entry = json.loads(revocation_record.record_path(record_dir).read_text().splitlines()[-1])
        assert "curve" not in entry and "key_type" not in entry, "the record grew a curve field"


# ---------------------------------------------------------------------------
# 3. THE CROSS-FAMILY GATE STAYS RED — the swap is not a widening
# ---------------------------------------------------------------------------


class TestCrossFamilyStaysRefusedAcrossTheSwap:
    @pytest.mark.parametrize("generation", ["old", "new"])
    def test_an_rsa_csr_is_refused_at_the_mint_gate_on_both_sides_of_the_swap(self, tmp_path, monkeypatch, generation):
        """A family change is a policy decision, not a rotation, and the door still says no."""
        curve = None if generation == "old" else SWAPPED_IN_CURVE
        manager, _ca = _stand_up_anchor(tmp_path / f"ca-{generation}", monkeypatch, mint_curve_name=curve)
        rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        with pytest.raises(ValueError, match="Unsupported CSR key type"):
            manager.sign_csr(_csr(rsa_key), EXECUTOR_ID)

    def test_this_leg_did_not_widen_any_gate_to_make_the_swap_pass(self):
        """The tripwire on this file's own honesty: the shipped lists are what the census found."""
        assert algorithm_policy.ACCEPTED_KEY_FAMILIES == (ec.EllipticCurvePublicKey,)
        assert algorithm_policy.ANCHOR_KEY_FAMILIES == (ec.EllipticCurvePublicKey, rsa.RSAPublicKey)
        assert algorithm_policy.MINT_CURVE_NAME == "secp384r1", "the mint default moved outside a cell"
        assert SWAPPED_IN_CURVE in algorithm_policy.CURVE_OBJECTS, "the swap curve is not one we ship"
