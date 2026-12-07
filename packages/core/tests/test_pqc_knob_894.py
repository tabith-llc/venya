# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""The #894 PQC policy knob: named target sets, fail-closed reach, and the paired negatives.

R-3294 D2 wrote ML-DSA-87 / ML-KEM-1024 into policy as a KNOB, not a dated obligation. These cells
hold the three arms the spec names: (a) a selection at a face that cannot mint the set is refused
with the named sentence, never accepted by silence; (b) with the knob NOT selected, the PQC
selection path is refused the same way — even at a face that exposes the modules; (c) a classical
mint still mints secp384r1, unchanged. Root §2: every gate here gets its paired negative, and the
refusal cells fail at base because the gate and its sentences do not exist there.
"""

import pytest
from core.utils import algorithm_policy as policy
from cryptography.hazmat.primitives.asymmetric import ec

# --- the knob itself: named, greppable, and it changes no default -------------------------------


def test_knob_names_the_cnsa_target_sets():
    assert policy.PQC_TARGET_SIGNATURE_ALGORITHM == "ML-DSA-87"
    assert policy.PQC_TARGET_KEM_ALGORITHM == "ML-KEM-1024"
    assert policy.PQC_TARGET_SET_NAMES == ("ML-DSA-87", "ML-KEM-1024")
    assert policy.pqc_target_sets() == ("ML-DSA-87", "ML-KEM-1024")


def test_knob_changes_no_default():
    """The regression arm (c): the mint default is secp384r1 and the knob does not move it."""
    assert policy.MINT_CURVE_NAME == "secp384r1"
    assert isinstance(policy.mint_curve(), ec.SECP384R1)


# --- (a) a selected PQC mint at a face that cannot expose the set is REFUSED --------------------


def test_selected_selection_at_an_unexposed_face_is_refused_by_the_named_sentence(monkeypatch):
    """The control constructs its own input: the face is made unexposed here, not inherited."""
    monkeypatch.setattr(policy, "pqc_face_exposes_mldsa", lambda: False)
    with pytest.raises(ValueError) as excinfo:
        policy.require_pqc_mint(knob_selected=True)
    assert str(excinfo.value) == policy.PQC_FACE_UNAVAILABLE_REFUSAL


def test_refusal_leaves_the_mint_default_and_downgrades_nothing(monkeypatch):
    """A refused selection raises; it never falls back to minting classical material (AC1: no
    silent downgrade, ever) and never mutates the policy on the way out."""
    monkeypatch.setattr(policy, "pqc_face_exposes_mldsa", lambda: False)
    with pytest.raises(ValueError):
        policy.require_pqc_mint(knob_selected=True)
    assert policy.MINT_CURVE_NAME == "secp384r1"
    assert isinstance(policy.mint_curve(), ec.SECP384R1)


# --- (b) with the knob NOT selected, the PQC selection path is refused the same way -------------


def test_unselected_pqc_selection_is_refused_even_at_an_exposed_face(monkeypatch):
    """The paired negative for the exposed-face arm: exposure alone never makes PQC ambient."""
    monkeypatch.setattr(policy, "pqc_face_exposes_mldsa", lambda: True)
    with pytest.raises(ValueError) as excinfo:
        policy.require_pqc_mint(knob_selected=False)
    assert str(excinfo.value) == policy.PQC_KNOB_NOT_SELECTED_REFUSAL


# --- the passing arm, so the gate is proved to pass as well as refuse ---------------------------


def test_selected_selection_at_an_exposed_face_passes_the_gate(monkeypatch):
    monkeypatch.setattr(policy, "pqc_face_exposes_mldsa", lambda: True)
    policy.require_pqc_mint(knob_selected=True)  # must not raise


# --- the refusal sentences are static, named constants, not formatted at the call site ----------


def test_refusal_sentences_are_static_named_constants():
    for name in ("PQC_KNOB_NOT_SELECTED_REFUSAL", "PQC_FACE_UNAVAILABLE_REFUSAL"):
        sentence = getattr(policy, name)
        assert isinstance(sentence, str) and sentence
        assert "{" not in sentence and "}" not in sentence  # no runtime interpolation
