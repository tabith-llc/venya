# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#785 — the abort guarantee says where it holds; the refusal names the first-install case.

On a host with no prior install the Docker-gate abort (refs #370's order) lands
BEFORE any unit step: no unit file, nothing enabled, nothing running — while the
installer's comments promised "a bootable degraded install" read as universal, and
the core's roster lists the enrolled row with status 'active'. The ruled remedy's
two halves, both tree-provable:

1. the guarantee at its two sites states where it holds — a bootable degraded
   install only when a prior install left units on disk; on a first install the
   abort leaves no unit at all;
2. the refusal arms say the first-install case and the core-side reading in the
   same output: no unit exists, nothing is running, and the roster's 'active' is
   an enrollment word, not a running word.

The paired negative is the #747 upgrade case: with the unit file present the
refusal prints EXACTLY what it printed before this row — the note is conditional
on the unit's absence, so an aborted run on a host that HAS units is never
relabelled as the first-install case. #701's opt-in arm and #747's ruled asks
are untouched (their families run beside this one).
"""

import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
INSTALLER = REPO_ROOT / "install-venya-executor.sh"

#: The order family's gate anchor and the 747 family's login-failure anchor —
#: imported so this family cannot drift from the blocks it reads.
from .test_installer_docker_gate_honesty_747 import DISCLOSURE_PHRASES, LOGIN_FAIL_ANCHOR
from .test_installer_docker_gate_order import DOCKER_ABORT_MARKER

UNIT_PATH = "/etc/systemd/system/venya-executor.service"
FRAGMENT_START = f"if [ ! -e {UNIT_PATH} ]; then"
HONEST_SHAPE = "no unit exists here and nothing is running"
ENROLLMENT_WORD = "enrollment word, not a running word"


def _source() -> str:
    return INSTALLER.read_text(encoding="utf-8")


def _refusal_block(src: str, start_anchor: str) -> str:
    start = src.index(start_anchor)
    return src[start : src.index("exit 1", start) + len("exit 1")]


def _missing(text: str, phrases: list[str]) -> list[str]:
    return [p for p in phrases if p not in text]


class TestAbortFreshHost785:
    """#785 — the guarantee is scoped; the refusal names the case; #747 stays."""

    def test_the_guarantee_says_where_it_holds(self):
        """AC1: both comment sites carry the claim AND its where-it-holds
        qualifier — the universal reading is gone from both."""
        src = _source()
        assert (
            src.count("bootable degraded install") == 2
        ), "the guarantee moved — re-derive both sites before trusting this cell"
        assert (
            "ONLY on a host that already had units on disk" in src
        ), "the hardening comment no longer says where the bootable claim holds"
        assert (
            "host that already had units; on a first install it leaves no unit at all" in src
        ), "the pre-unit-step NOTE no longer scopes the bootable claim"

    def test_both_refusal_arms_name_the_first_install_case_and_the_enrollment_word(self):
        """AC2: an operator meeting the abort is told the first-install case and
        the core-side reading — the roster's 'active' is an enrollment word."""
        src = _source()
        for anchor in (LOGIN_FAIL_ANCHOR, DOCKER_ABORT_MARKER):
            block = _refusal_block(src, anchor)
            missing = _missing(block, [HONEST_SHAPE, ENROLLMENT_WORD])
            assert not missing, f"refusal at {anchor!r} does not name the case: {missing}"

    def test_the_note_runs_only_when_no_unit_exists(self, tmp_path: Path):
        """AC3's paired negative, run: the shipped fragment, extracted and
        executed against both host shapes. No unit file → the note prints.
        Unit file present (the #747 upgrade shape) → NOTHING prints: the
        refusal output is byte-identical to its pre-#785 face there."""
        src = _source()
        no_creds_block = _refusal_block(src, DOCKER_ABORT_MARKER)
        start = no_creds_block.index(FRAGMENT_START)
        fragment = no_creds_block[start : no_creds_block.index("\n        fi", start) + len("\n        fi")]
        # Derived, not typed: the shipped shape with the absolute unit path
        # pointed at the tmp dir, and error() stubbed to print.
        runnable = fragment.replace(UNIT_PATH, str(tmp_path / "venya-executor.service"))
        runner = 'error() { echo "ERROR: $*"; }\n' + runnable + "\n"

        fresh = subprocess.run(["bash", "-c", runner], capture_output=True, text=True, check=False)
        assert fresh.returncode == 0, fresh.stderr
        assert HONEST_SHAPE in fresh.stdout and ENROLLMENT_WORD in fresh.stdout

        incumbent = tmp_path / "venya-executor.service"
        incumbent.write_text("# a unit from a prior install\n")
        upgrade = subprocess.run(["bash", "-c", runner], capture_output=True, text=True, check=False)
        assert upgrade.returncode == 0, upgrade.stderr
        assert upgrade.stdout == "", "the #747 upgrade shape was relabelled as the first-install case"

    def test_planted_removals_redden_the_predicates(self):
        """The checks can fail: strip each half of the remedy from the shipped
        text and the matching predicate must come back missing."""
        src = _source()
        planted_guarantee = src.replace(
            " — but\n# ONLY on a host that already had units on disk: on a first install the abort lands\n"
            "# BEFORE any unit is written, so no unit exists and nothing is bootable yet (refs\n"
            "# #785; the refusal below names which case this host is in).",
            ".",
        )
        assert planted_guarantee != src, "the guarantee plant did not take"
        assert _missing(
            planted_guarantee, ["ONLY on a host that already had units on disk"]
        ), "the planted face still carries the qualifier"
        # The no-credentials arm's fragment, derived the same way the behaviour
        # cell derives it, then REMOVED: the refusal no longer discloses the case.
        no_creds_block = _refusal_block(src, DOCKER_ABORT_MARKER)
        start = no_creds_block.index(FRAGMENT_START)
        fragment = no_creds_block[start : no_creds_block.index("\n        fi", start) + len("\n        fi")]
        planted_refusal = src.replace(fragment, "")
        assert planted_refusal != src, "the refusal plant did not take"
        block = _refusal_block(planted_refusal, DOCKER_ABORT_MARKER)
        assert _missing(block, [HONEST_SHAPE]), "the planted refusal still discloses the case"

    def test_the_seventy47_disclosure_is_intact_in_both_arms(self):
        """AC3's keeper: #747's ruled asks — the refusal names the stage, the
        written state, the skipped unit steps and the re-run — survive the
        addition in BOTH arms (the phrases are the 747 family's own list)."""
        src = _source()
        for anchor in (LOGIN_FAIL_ANCHOR, DOCKER_ABORT_MARKER):
            block = _refusal_block(src, anchor)
            missing = _missing(block, DISCLOSURE_PHRASES)
            assert not missing, f"#747's disclosure regressed at {anchor!r}: {missing}"
