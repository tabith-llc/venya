# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Interlock: the excluded-curve set is NAMED in the algorithm policy (refs #892).

The policy names the allowed set and the advisory's excluded set as code, and the refusal
sentences are built from those named sets at call time — a refusal names the list that excluded
the key, and the naming step changes no behaviour: the allowed set is exactly the set the gate
accepted before the naming, and the mint default is untouched.

Paired negatives (root §2): a curve INSIDE the excluded set is named and refused per the module's
contract; a curve OUTSIDE it is untouched. Every cell here reads the live module — a set that is
emptied, renamed, or moved reddens the cell that names it.
"""

from core.utils import algorithm_policy as policy
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


class TestCurveInsideTheSetIsNamedAndRefused:
    def test_p256_is_named_refused_for_new_anchors(self):
        assert "secp256r1" in policy.REFUSED_FOR_NEW_ANCHOR_CURVE_NAMES
        sentence = policy.curve_refusal_sentence("secp256r1")
        assert "secp256r1" in sentence
        assert "new anchors" in sentence, f"the refusal does not name the set: {sentence!r}"

    def test_curve_outside_the_allowed_set_is_refused_by_named_absence(self):
        sentence = policy.curve_refusal_sentence("secp224r1")
        for allowed in policy.ALLOWED_CSR_CURVE_NAMES:
            assert allowed in sentence, f"the refusal does not name the allowed set: {sentence!r}"
        assert "secp224r1 is not named in it" in sentence


class TestCurveOutsideTheSetIsUntouched:
    def test_allowed_curves_stay_accepted(self):
        """The naming changes no behaviour: every allowed name is still a buildable curve."""
        for name in policy.ALLOWED_CSR_CURVE_NAMES:
            assert name in policy.CURVE_OBJECTS, f"allowed name {name} has no curve object"
            assert policy.curve_object(name) is not None
        # the curves the advisory leaves in the approved set are untouched by the naming
        assert "secp384r1" in policy.ALLOWED_CSR_CURVE_NAMES
        assert "secp521r1" in policy.ALLOWED_CSR_CURVE_NAMES

    def test_mint_default_is_the_named_floor_curve(self):
        """The naming step (R-3263) left the default alone; the flip is #891's step (R-3283 D1):
        the default moved onto the named base-size floor — P-384, INTERIM — with the endpoint
        ML-DSA-87/ML-KEM-1024 named in the refusal sentence, never presented as a destination."""
        assert policy.MINT_CURVE_NAME == "secp384r1"
        assert policy.MINT_CURVE_NAME in policy.ALLOWED_CSR_CURVE_NAMES
        assert policy.curve_meets_anchor_floor(policy.MINT_CURVE_NAME)
        assert policy.mint_curve() is not None


class TestExcludedFamilies:
    def test_eddsa_families_are_named_excluded(self):
        assert "Ed25519PublicKey" in policy.EXCLUDED_KEY_FAMILY_NAMES
        assert "Ed448PublicKey" in policy.EXCLUDED_KEY_FAMILY_NAMES
        for family in ("Ed25519PublicKey", "Ed448PublicKey"):
            sentence = policy.family_refusal_sentence(family)
            assert "EdDSA" in sentence, f"the family refusal does not name the set: {sentence!r}"

    def test_eddsa_is_rejected_today_by_the_family_set(self):
        """The behavioural basis the naming rests on, measured not asserted: an EdDSA key is not
        an instance of the accepted family, so the product refuses it today — unchanged."""
        assert not issubclass(Ed25519PublicKey, ec.EllipticCurvePublicKey)
        assert not issubclass(Ed448PublicKey, ec.EllipticCurvePublicKey)


class TestTheNamedSetsAreInternallyConsistent:
    def test_refused_names_are_a_subset_of_allowed_today(self):
        """The behavior-neutral invariant: a name refused for NEW anchors still stays in the
        allowed set until the mint-default flip, so no existing path is refused by the naming."""
        for name in policy.REFUSED_FOR_NEW_ANCHOR_CURVE_NAMES:
            assert name in policy.ALLOWED_CSR_CURVE_NAMES

    def test_allowed_names_have_curve_objects_and_the_mint_name_is_allowed(self):
        for name in policy.ALLOWED_CSR_CURVE_NAMES:
            assert name in policy.CURVE_OBJECTS
        assert policy.MINT_CURVE_NAME in policy.ALLOWED_CSR_CURVE_NAMES

    def test_excluded_families_are_not_accepted_families(self):
        accepted = {f.__name__ for f in policy.ACCEPTED_KEY_FAMILIES}
        assert not accepted & set(policy.EXCLUDED_KEY_FAMILY_NAMES)
