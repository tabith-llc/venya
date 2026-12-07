# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""refs #893 AC3 — the mint prints name the curve the policy actually mints on.

Before this leg the operator watching a mint was TOLD "P-256" beside a key the product
generates on secp384r1 (#891 moved the default): three prints and eight docstring/comment
sites in ``packages/cli/src/venya_cli/commands.py`` carried the stale literal. The fix
derives the printed curve from ``_MINT_CURVE_NAME`` — the CLI's mirror of the policy
authority, held to the authority by
``test_mint_bypasses_policy_893.py::TestMirrorParity`` — so the words cannot drift from
the key again; a literal "P-384" retyped by hand would be the same defect with a new
digit.

What these cells hold:

* DERIVED — every operator-facing print that names a keypair's curve takes the name from
  ``_mint_curve_display()``, and carries no literal ``P-<digits>`` of its own. The value
  checked against the POLICY constant, not against a typed literal: the display bit size
  for the authority's curve name must equal the policy's own ``CURVE_BASE_SIZE_BITS``
  entry for that same name.
* THE PAIR — the same predicate, run on a COPY of the source with a literal wrong-curve
  print planted back, must FIRE. A print-identity cell that passes on any string proves
  nothing; this one reddens when the old lie returns (root §2's paired negative).

Scope bound (the spec's): nothing here changes what is MINTED — the curve stays
secp384r1 via the policy — nor the CSR accepted set. The minted shape's proof stays in
``test_mint_bypasses_policy_893.py`` and ``test_cli_admin_cert_renew_rf8b.py``.
"""

from __future__ import annotations

import re
from pathlib import Path

from core.utils import algorithm_policy
from venya_cli import commands

#: a literal curve claim — P-256, P-384, any digits
_LITERAL_CURVE = re.compile(r"P-\d+")

#: the derivation the prints must carry
_DERIVED = "_mint_curve_display()"


def _offending_keypair_prints(source: str) -> list[str]:
    """Every print line that names a keypair's curve without deriving it, or with a literal.

    The one predicate both cells run: the live source must return an empty list, and a
    copy with a planted literal wrong-curve print must return that plant. Line-based on
    purpose — the f-string prints contain parentheses inside the braces, so a parenthesis
    match would mis-slice them.
    """
    offenders: list[str] = []
    for lineno, line in enumerate(source.splitlines(), start=1):
        if "print(" not in line or "keypair" not in line:
            continue
        if _LITERAL_CURVE.search(line):
            offenders.append(f"{lineno}: literal curve claim: {line.strip()}")
        elif _DERIVED not in line:
            offenders.append(f"{lineno}: print names a keypair without deriving it: {line.strip()}")
    return offenders


def _source() -> str:
    return Path(commands.__file__).read_text(encoding="utf-8")


class TestMintPrintsNameTheTrueCurve:
    def test_the_mint_prints_derive_their_curve_and_the_value_is_the_policy_one(self):
        # Imported in-body so the cell fails by verdict at a base that carries the old
        # literals, not by collection error — a red the reader can read.
        from venya_cli.commands import _MINT_CURVE_DISPLAY_BITS, _mint_curve_display

        source = _source()

        # The identity half: no print may carry a literal curve claim or skip the derivation.
        offenders = _offending_keypair_prints(source)
        assert offenders == [], (
            "a mint print names the wrong curve or a hand-typed one — the print must take "
            f"the name from _mint_curve_display(): {offenders}"
        )

        # The scan found its target at all (a predicate over zero lines is vacuous).
        derived_prints = [
            line for line in source.splitlines() if "print(" in line and "keypair" in line and _DERIVED in line
        ]
        assert derived_prints, "no derived keypair print found — the scan lost its target"

        # The value half: the display name is derived from the POLICY constant, not typed.
        authority = algorithm_policy.MINT_CURVE_NAME
        policy_bits = algorithm_policy.CURVE_BASE_SIZE_BITS
        assert authority in _MINT_CURVE_DISPLAY_BITS, (
            f"the policy mints {authority!r} but the display map has no entry — the print "
            "would fall back to the raw name instead of the operator's curve name"
        )
        assert _MINT_CURVE_DISPLAY_BITS[authority] == policy_bits[authority], (
            "the CLI's display bit size for the authority's curve disagrees with the "
            "policy's own CURVE_BASE_SIZE_BITS — the print would name a different curve "
            "than the mint runs on"
        )
        assert _mint_curve_display() == f"P-{policy_bits[authority]}", (
            "the derived display name does not match the policy's bit size for the " "authority's curve"
        )

    def test_a_planted_literal_wrong_curve_print_reddens_the_same_predicate(self):
        # The paired negative: plant the OLD lie back into a copy of the source and the
        # SAME predicate must fire on it. This is the proof the cell above can redden.
        # The plant site is written as a plain string so this cell runs even where the
        # derivation helper does not exist yet — at such a base the replace finds no
        # site and the cell reddens by verdict, not by import error.
        derived_print = 'print(f"Generating ECDSA {_mint_curve_display()} keypair...")'
        planted = _source().replace(
            derived_print,
            'print("Generating ECDSA P-256 keypair...")',
            1,
        )
        assert planted != _source(), "the plant site was not found — the mutation lost its target"

        offenders = _offending_keypair_prints(planted)
        assert (
            len(offenders) == 1 and "P-256" in offenders[0]
        ), f"the planted literal wrong-curve print did not redden the predicate: {offenders}"

        # And the second failure mode of the same predicate: a derived print with the
        # derivation stripped keeps reddening (the check is not satisfied by deleting words).
        stripped = planted.replace(
            'print("Generating ECDSA P-256 keypair...")',
            'print("Generating ECDSA keypair...")',
            1,
        )
        offenders = _offending_keypair_prints(stripped)
        assert (
            len(offenders) == 1 and "without deriving" in offenders[0]
        ), f"a curve-less print did not redden the predicate: {offenders}"
