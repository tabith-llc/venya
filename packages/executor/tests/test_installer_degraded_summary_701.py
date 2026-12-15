# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#701 — the degraded install must not close with an unqualified claim.

The ``VENYA_SKIP_DOCKER_LOGIN=yes`` arm of the Docker-auth gate warns twice,
names the remedy, and falls through; the summary then printed
``Venya Executor installed to $INSTALL_DIR`` unconditionally, so a run that
cannot execute a single sandbox finished reading as a plain install — and the
summary was pinned by NOTHING (the claim string appeared in 0 test files at the
settle's pin). The fix sets a flag in the skip arm and has the summary print the
degraded qualifier naming the same remedy the gate's warn already gives.

Cells (the 2448 probe form: extract the shipped shape, run it, plant the
pre-fix one beside it):

1. the skip arm records the flag and still names the remedy;
2. the summary block source-pins the flag, the qualifier and the remedy;
3. behavioural pair — the extracted summary block RUNS qualified with the flag
   set and plain without it (the healthy-path positive control that must not
   regress);
4. the planted pre-fix shape (the conditional removed, the unconditional claim
   left) runs WITHOUT the qualifier — the removal a cell would have caught.

The behavioural cells run the extracted echo block only — no sudo, no daemon,
no guest; ``set -u`` is deliberately NOT set for them (the block's later
``$EXECUTOR_ID`` line reads the installer's environment).
"""

import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
INSTALLER = REPO_ROOT / "install-venya-executor.sh"

SKIP_ARM_ANCHOR = 'if [ "${VENYA_SKIP_DOCKER_LOGIN:-}" = "yes" ]; then'
ELIF_ANCHOR = "elif sudo -H -u venya sbx ls"
SUMMARY_ANCHOR = "# --- Summary ---"
SUMMARY_END = 'echo "Manage the executor:"'

FLAG = "DEGRADED_DOCKER_AUTH"
FLAG_SET = "DEGRADED_DOCKER_AUTH=1"
REMEDY = "sudo -H -u venya sbx login"
QUALIFIER = "DEGRADED:"
CLAIM = "Venya Executor installed to"


def _source() -> str:
    return INSTALLER.read_text(encoding="utf-8")


def _skip_arm() -> str:
    src = _source()
    start = src.index(SKIP_ARM_ANCHOR)
    end = src.index(ELIF_ANCHOR, start)
    return src[start:end]


def _summary_block() -> str:
    src = _source()
    start = src.index(SUMMARY_ANCHOR)
    end = src.index(SUMMARY_END, start)
    return src[start:end]


def _run_block(block: str, *, degraded: bool) -> subprocess.CompletedProcess:
    """Run the extracted summary block; the only inputs the installer gives it."""
    env = "INSTALL_DIR=/opt/venya\n"
    if degraded:
        env += f"{FLAG}=1\n"
    return subprocess.run(
        ["bash", "-c", env + block],
        capture_output=True,
        text=True,
        check=False,
    )


class TestExecutorDegradedSummary701:
    """#701 — the degraded path reports degraded; the healthy path stays plain."""

    def test_skip_arm_records_the_flag_and_keeps_the_remedy(self):
        """The flag is set in the skip arm, and the arm's warn still names the
        remedy the summary now echoes — the two cannot drift apart silently."""
        arm = _skip_arm()
        assert FLAG_SET in arm, "the skip arm no longer records the degraded flag"
        assert REMEDY in arm, "the skip arm no longer names the remedy"
        # The arm still falls through: no exit, no gate (its shipped contract).
        assert "exit" not in arm, "the skip arm must fall through — it is the opt-in degraded path"

    def test_summary_source_pin_qualifier_with_remedy_behind_the_flag(self):
        """The summary block references the flag, and both the qualifier and the
        remedy string are reachable in it."""
        block = _summary_block()
        assert FLAG in block, "the summary no longer reads the degraded flag"
        assert QUALIFIER in block, "the summary carries no degraded qualifier"
        assert REMEDY in block, "the summary's qualifier does not name the remedy"
        assert CLAIM in block, "the completion claim left the summary block"

    def test_healthy_path_still_claims_installed(self):
        """Paired negative (b): the positive control — with no flag, the block
        runs the plain claim and never prints the qualifier."""
        proc = _run_block(_summary_block(), degraded=False)
        assert proc.returncode == 0, proc.stderr
        assert f"{CLAIM} /opt/venya" in proc.stdout
        assert QUALIFIER not in proc.stdout

    def test_degraded_path_runs_qualified(self):
        """The shipped block, with the flag the skip arm sets, runs carrying the
        qualifier and the remedy in the completion claim itself."""
        proc = _run_block(_summary_block(), degraded=True)
        assert proc.returncode == 0, proc.stderr
        assert f"{CLAIM} /opt/venya — {QUALIFIER}" in proc.stdout
        assert REMEDY in proc.stdout

    def test_planted_unconditional_claim_reddens(self, tmp_path: Path):
        """Paired negative (a): the pre-fix shape, planted — the flag conditional
        removed and the unconditional claim left. With the flag set it runs
        WITHOUT the qualifier, which is exactly what the source pin above checks
        for: the planted text has no flag, no qualifier, and would fail the pin.
        The run shows why the old last line told a false story."""
        block = _summary_block()
        # Derived, not typed: drop the flag branch (conditional, comment,
        # degraded echoes, else/fi markers) and keep the else branch's own
        # claim echo — the shipped pre-fix shape.
        out = []
        phase = None
        for ln in block.splitlines():
            s = ln.strip()
            if s.startswith('if [ -n "${DEGRADED_DOCKER_AUTH'):
                phase = "in"
                continue
            if phase == "in":
                if s == "else":
                    phase = "else"
                continue
            if phase == "else":
                if s == "fi":
                    phase = None
                    continue
                if s.startswith("echo") and "INSTALL_DIR" in s:
                    out.append(s)
                continue
            out.append(ln)
        planted = "\n".join(out) + "\n"
        assert (
            CLAIM in planted and QUALIFIER not in planted and FLAG not in planted
        ), "the planted shape is not the pre-fix claim"
        proc = _run_block(planted, degraded=True)
        assert proc.returncode == 0, proc.stderr
        assert (
            QUALIFIER not in proc.stdout
        ), "the planted pre-fix shape printed the qualifier — the differential is vacuous"
        assert f"{CLAIM} /opt/venya" in proc.stdout
