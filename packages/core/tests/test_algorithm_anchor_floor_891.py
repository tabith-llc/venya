# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed in that file, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Interlock: the base-size floor for NEW root/anchor keys is NAMED POLICY (refs #891, R-3283 D1).

The ruling: what the product mints is P-384, INTERIM ONLY, never a destination — the committed
endpoint is ML-DSA-87 with ML-KEM-1024 (CNSA 2.0), with AES-256 and SHA-384/512. The floor is a
named constant in the policy module, not an incident of ``MINT_CURVE_NAME`` (AC2), and the mint
default moved to it only after the bypass routing landed first (#892's named sets, #893's policy
read at the mint sites) — R-3283 cl.1's ordering condition.

The floor gates NEW mints and anchors, NOT verification: an install holding a P-256 anchor or leaf
keeps working (the re-anchor procedure and the supported horizon live in the workspace carrier
``features/root-ca-base-size-floor-891-reanchor-and-horizon.md``). Paired negatives (root §2): a
below-floor curve is refused at ``require_anchor_floor`` with a NAMED refusal; the shipped mint
curve and every curve at or above the floor pass; a P-256 key still reads at the anchor family —
the check that would have caught the measured P-256 root exists and fires.

Every cell reads the live module — a constant that is emptied, renamed, or moved reddens the cell
that names it. No cell here presents P-384 as terminal.
"""

import pytest
from core.utils import algorithm_policy as policy


class TestTheFloorIsNamedPolicy:
    def test_the_floor_constant_is_the_ruling_p384(self):
        assert (
            policy.ANCHOR_BASE_SIZE_FLOOR_BITS == 384
        ), "the named floor is P-384 per R-3283 D1 — a different number is a different ruling"

    def test_every_shipped_curve_is_measured_by_the_policy_itself(self):
        """AC2: the floor is checked against the policy's own name→bits map, not a caller's
        literal — and every curve the product can build is measured there."""
        for name in policy.CURVE_OBJECTS:
            assert name in policy.CURVE_BASE_SIZE_BITS, f"{name} is buildable but unmeasured"
        assert policy.CURVE_BASE_SIZE_BITS["secp256r1"] == 256
        assert policy.CURVE_BASE_SIZE_BITS["secp384r1"] == 384
        assert policy.CURVE_BASE_SIZE_BITS["secp521r1"] == 521

    def test_an_unnamed_curve_is_below_the_floor_never_assumed_above(self):
        assert not policy.curve_meets_anchor_floor("secp224r1")
        assert not policy.curve_meets_anchor_floor("brainpoolP256r1")


class TestTheMintDefaultIsTheFloorCurve:
    def test_the_mint_default_is_p384_and_meets_the_named_floor(self):
        """The flip is the ruling's step, and the default is one consumer of the floor — not the
        definition of it (AC2). P-384 is the INTERIM default; the endpoint the policy names is
        ML-DSA-87 with ML-KEM-1024, and the refusal sentence carries those names."""
        assert policy.MINT_CURVE_NAME == "secp384r1", "the mint default did not move with #891"
        assert policy.curve_meets_anchor_floor(policy.MINT_CURVE_NAME)
        assert policy.mint_curve() is not None

    def test_the_refused_set_stays_in_the_allowed_set_so_verification_is_not_gated(self):
        """AC-b's structural half: secp256r1 is refused for NEW anchors and still allowed for
        signing/verification — an existing P-256 install keeps renewing on its own curve."""
        assert "secp256r1" in policy.REFUSED_FOR_NEW_ANCHOR_CURVE_NAMES
        assert "secp256r1" in policy.ALLOWED_CSR_CURVE_NAMES
        assert "secp256r1" in policy.CURVE_OBJECTS


class TestTheGateFiresWithANamedRefusal:
    def test_a_below_floor_curve_is_refused_and_the_refusal_names_everything(self):
        """AC4's paired negative: the check that would have caught the measured P-256 root fires,
        and its sentence names the curve, the set that excluded it, and the endpoint — P-384 is
        interim and the refusal must never read as terminal."""
        with pytest.raises(ValueError) as excinfo:
            policy.require_anchor_floor("secp256r1")
        sentence = str(excinfo.value)
        assert "secp256r1" in sentence
        assert "new anchors" in sentence
        assert "ML-DSA-87" in sentence and "ML-KEM-1024" in sentence
        assert "interim" in sentence

    def test_an_unnamed_curve_is_refused_by_named_absence(self):
        with pytest.raises(ValueError) as excinfo:
            policy.require_anchor_floor("secp224r1")
        sentence = str(excinfo.value)
        for allowed in policy.ALLOWED_CSR_CURVE_NAMES:
            assert allowed in sentence

    @pytest.mark.parametrize("name", ["secp384r1", "secp521r1"])
    def test_a_curve_at_or_above_the_floor_passes(self, name):
        policy.require_anchor_floor(name)  # no raise — the gate is open at the floor and above


class TestVerificationIsNotGated:
    def test_a_p256_key_still_reads_at_the_anchor_family(self):
        """The positive control beside AC4's negative: the floor refuses a BELOW-FLOOR NEW anchor;
        it does not narrow the family an existing anchor may arrive as."""
        from cryptography.hazmat.primitives.asymmetric import ec

        p256_key = ec.generate_private_key(ec.SECP256R1()).public_key()
        assert policy.is_accepted_key_family(p256_key, policy.ANCHOR_KEY_FAMILIES)
        assert policy.is_accepted_key_family(p256_key, policy.ACCEPTED_KEY_FAMILIES)

    def test_the_refusal_sentence_for_the_mint_curve_names_no_terminal_curve(self):
        """R-3283 D1's mirror: no sentence in the policy presents the interim curve as the
        destination — the endpoint names ride the refusal, and they are ML-DSA-87/ML-KEM-1024."""
        sentence = policy.curve_refusal_sentence("secp256r1")
        assert "never the destination" in sentence or "interim" in sentence
        assert "ML-DSA-87" in sentence
