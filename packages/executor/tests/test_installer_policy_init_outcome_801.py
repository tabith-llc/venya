# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#801 — the answer is read, not discarded (INVERTED onto the provisioning
units, leg 5376).

The block this file extracted and ran behind PATH stubs — ``sbx policy init
deny-all`` and the sentence-vs-status branch it forced — is retired with the
vendor dependency. The #801 discipline SURVIVES the block: a unit that can
fail in more than one way must have its failure captured and named, never
discarded into a status-only branch. The witness follows the mechanism — the
mechanism is now the networked provisioning path, whose three units (kernel
fetch, vmlinuz extract, initramfs build) each carry their own capture: a
failure exits naming the class, and the units themselves refuse by name
(fetch-guest-kernel.sh verifies the pin on arrival; the builders name their
own holes).

Retired with the block (AC7, named cell by cell):
  - ``test_bash_syntax_clean``, ``test_incumbent_discard_shape_is_gone``,
    ``test_the_real_verb_is_still_the_one_issued`` — the block's own anchors
    and verbs are gone;
  - ``test_fresh_init_reports_initialized``, ``test_already_initialized_is_info_not_error``,
    ``test_other_failure_names_the_captured_answer``, ``test_failure_is_loud_but_does_not_stop_the_install``,
    ``test_policy_ls_is_the_operator_read_not_the_branch_test`` — the three
    faces and their stubs measured the vendor's sentence-shaped answers; the
    vendor verb is gone.

The inverted cell below pins the surviving discipline: no provisioning unit
runs bare.
"""

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
INSTALLER = REPO_ROOT / "install-venya-executor.sh"

PROVISION_MARKER = "# --- Networked face: provision the microVM runtime on the target"
REGISTER_MARKER = "# --- Register mTLS certificate"

#: The three provisioning units, each of which must carry a capture.
UNITS = [
    'scripts/fetch-guest-kernel.sh" fetch',
    'scripts/fetch-guest-kernel.sh" extract',
    'scripts/build-microvm-bundle.sh" build',
]


def _source() -> str:
    return INSTALLER.read_text(encoding="utf-8")


def _provision_block() -> str:
    src = _source()
    start = src.index(PROVISION_MARKER)
    return src[start : src.index(REGISTER_MARKER, start)]


class TestPolicyInitOutcome801:
    """#801's discipline on the provisioning path: every unit's failure is
    captured and named; none runs bare."""

    def test_every_provisioning_unit_carries_its_capture(self):
        block = _provision_block()
        for unit in UNITS:
            assert unit in block, f"the provisioning unit {unit!r} left the block — re-derive this cell"
        # Each unit line is followed by its capture: the block names at least
        # one error-and-exit per unit (the shipped shape is a line continuation
        # into `|| { error "..."; exit 1; }`).
        captures = block.count('|| { error "')
        assert captures >= len(
            UNITS
        ), f"only {captures} capture(s) for {len(UNITS)} provisioning units — a unit runs bare"
        assert "exit 1" in block, "the captures do not exit — a failed unit would fall through"

    def test_planted_bare_unit_reddens_the_predicate(self):
        """The check can fail: strip one capture (the bare-unit shape) and the
        count predicate must come back short by exactly that one."""
        block = _provision_block()
        shipped = block.count('|| { error "')
        planted = block.replace(
            ' \\\n            || { error "the vmlinuz could not be extracted from the verified kernel deb."; exit 1; }',
            "",
        )
        assert planted != block, "the plant did not take — the capture moved"
        assert planted.count('|| { error "') == shipped - 1, "the planted face did not lose the capture"
        assert (
            "extract" in planted
        ), "the plant removed the unit, not its capture — re-derive"  # the unit line itself stays, bare
