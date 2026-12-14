# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#701 — the summary must not close with a claim the install did not earn
(INVERTED onto the post-sweep shape, leg 5376).

The degraded arm this file guarded (``VENYA_SKIP_DOCKER_LOGIN=yes`` setting
``DEGRADED_DOCKER_AUTH``, the summary qualifying its claim with it) died with
the docker-sbx sweep: the installer now refuses or completes, with nothing
between, so the completion claim is the ONLY path — and it is true on every
run that reaches it. The discipline survives the mechanism: a summary that
printed a qualifier over a degraded run was lying; a summary that printed an
unqualified claim over a run that could have been degraded would be lying
too. The inverted cells pin both halves: the block runs plain and truthful,
and a returning degraded branch reddens the plain-run predicate.

Retired with the arm (AC7, named cell by cell):
  - ``test_skip_arm_records_the_flag_and_keeps_the_remedy`` — the skip arm is
    gone with the knob;
  - ``test_summary_source_pin_qualifier_with_remedy_behind_the_flag`` — the
    flag, qualifier and remedy left the summary block with the arm;
  - ``test_degraded_path_runs_qualified`` — there is no degraded path to run;
  - ``test_planted_unconditional_claim_reddens`` — its plant was the pre-fix
    shape; the inverted plant below is the shape that must now redden.
"""

import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
INSTALLER = REPO_ROOT / "install-venya-executor.sh"

SUMMARY_ANCHOR = "# --- Summary ---"
SUMMARY_END = 'echo "Manage the executor:"'

FLAG = "DEGRADED_DOCKER_AUTH"
SKIP_KNOB = "VENYA_SKIP_DOCKER_LOGIN"
QUALIFIER = "DEGRADED:"
CLAIM = "Venya Executor installed to"


def _source() -> str:
    return INSTALLER.read_text(encoding="utf-8")


def _summary_block() -> str:
    src = _source()
    start = src.index(SUMMARY_ANCHOR)
    end = src.index(SUMMARY_END, start)
    return src[start:end]


def _run_block(block: str) -> subprocess.CompletedProcess:
    """Run the extracted summary block; the only input the installer gives it."""
    env = "INSTALL_DIR=/opt/venya\n"
    return subprocess.run(
        ["bash", "-c", env + block],
        capture_output=True,
        text=True,
        check=False,
    )


class TestExecutorDegradedSummary701:
    """#701's discipline on the post-sweep summary: plain, and true."""

    def test_summary_claims_unconditionally_and_carries_no_degraded_state(self):
        """The source pin, inverted: the completion claim is in the block, and
        neither the flag nor the qualifier is reachable anywhere in the
        installer — there is no degraded run to qualify."""
        block = _summary_block()
        assert CLAIM in block, "the completion claim left the summary block"
        assert FLAG not in block, "the degraded flag returned to the summary"
        assert QUALIFIER not in block, "a degraded qualifier returned to the summary"
        src = _source()
        assert FLAG not in src, "the degraded flag returned to the installer"
        assert SKIP_KNOB not in src, "the degraded knob returned to the installer"

    def test_extracted_summary_block_runs_plain_and_true(self):
        """The behavioural cell, inverted: the shipped block RUNS, prints the
        completion claim, and never prints a qualifier — the plain-run
        predicate the planted cell below must be able to redden."""
        proc = _run_block(_summary_block())
        assert proc.returncode == 0, proc.stderr
        assert f"{CLAIM} /opt/venya" in proc.stdout
        assert QUALIFIER not in proc.stdout

    def test_planted_degraded_branch_reddens_the_plain_run_predicate(self, tmp_path: Path):
        """The check can fail: plant a degraded branch over the claim (the
        shape the sweep removed) and run it with the flag set — the output
        carries the qualifier, which is exactly what
        ``test_extracted_summary_block_runs_plain_and_true`` would catch. A
        returning degraded path reddens the plain-run predicate."""
        block = _summary_block()
        claim_line = f'echo "  {CLAIM} $INSTALL_DIR"'
        assert claim_line in block, "the claim line moved — re-derive the plant, do not retyped it"
        planted = block.replace(
            claim_line,
            'if [ -n "${DEGRADED_DOCKER_AUTH:-}" ]; then\n'
            f'  echo "  {CLAIM} $INSTALL_DIR — {QUALIFIER}"\n'
            "else\n"
            f'  echo "  {CLAIM} $INSTALL_DIR"\n'
            "fi",
        )
        assert planted != block, "the plant did not take"
        env = "INSTALL_DIR=/opt/venya\nDEGRADED_DOCKER_AUTH=1\n"  # pragma: allowlist secret — a fixture env for the planted block's run, never a credential
        proc = subprocess.run(["bash", "-c", env + planted], capture_output=True, text=True, check=False)
        assert proc.returncode == 0, proc.stderr
        assert QUALIFIER in proc.stdout, "the planted degraded branch printed plain — the differential is vacuous"
