# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work will be available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""refs #761 — the executor summary restates the measured executor-id verdict.

The #745 check prints its measured verdict ("resolves locally" / "does NOT
resolve locally") about a thousand lines above the summary; the summary
restated the contract and the remedy but not the RESULT, so a skimming
transcript ended on the success banner and exit 0 while the one fact that
explains a later registration failure sat far above. The fix records the
verdict at the check (`EXECUTOR_ID_RESOLUTION`, the core installer's
`CORE_ENV_PRESERVED_COUNT` kept-key shape: recorded at the site, restated in
the summary) and the summary restates it beside the contract line.

This cell sources the summary block — extracted between the block's own
boundaries, the `# --- Summary ---` marker line through end of file — under
FAKE verdict values. The block is echo-only (its one conditional reads a
variable), so sourcing under fake values is the whole physical surface; the
ACs are tree-provable and this cell keeps them provable at every future tip.

Cell A (AC1): a fake not-resolved verdict -> the printed summary names the
measured result and its consequence. Cell B (AC2, the paired negative): a
fake resolved verdict -> the summary says so and carries NO warning line, so
the restatement cannot be an unconditional alarm. Both cells assert the
contract line is still present — the restatement joins it, it does not
replace it, and a cell cannot pass on a summary that lost the contract.
Hand-typed string assertions are what the row permits here, precisely
because the artifact is a printed string: no harness, no run of the
installer, no guest.
"""

import subprocess
from pathlib import Path

INSTALLER = Path(__file__).resolve().parents[1] / "install-venya-executor.sh"

#: The block's own start boundary — the marker comment, unique in the file.
SUMMARY_MARKER = "# --- Summary ---"

#: Fake environment for the sourced block: every variable the summary echoes.
FAKE_ENV = {
    "PATH": "/usr/bin:/bin",
    "INSTALL_DIR": "/opt/venya/executor",
    "EXECUTOR_ID": "executor.invalid",
    "CORE_HOSTNAME": "core.invalid",
}


def _summary_block() -> str:
    """The summary block between its own boundaries: marker line through EOF.

    The range is named by the block's markers, never by a remembered line
    number: the marker must be unique, and a second start or a block that
    moved out of echo form is a finding rather than a silent zero-match.
    """
    lines = INSTALLER.read_text(encoding="utf-8").splitlines()
    starts = [i for i, line in enumerate(lines) if line.strip() == SUMMARY_MARKER]
    assert len(starts) == 1, f"the summary marker is not unique in {INSTALLER}: {len(starts)} starts found"
    return "\n".join(lines[starts[0] :]) + "\n"


def _run_summary(resolution: str) -> subprocess.CompletedProcess[str]:
    """Source the summary block under a fake verdict; capture what it prints."""
    env = dict(FAKE_ENV)
    env["EXECUTOR_ID_RESOLUTION"] = resolution
    return subprocess.run(
        ["bash"],
        input=_summary_block(),
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
        check=False,  # the cell asserts the returncode itself; a raise here would hide the output
    )


def test_unresolvable_verdict_is_restated_in_the_summary() -> None:
    """AC1: under a fake not-resolved verdict the summary names the measured
    result — the line a skimming transcript ends on — and its consequence."""
    run = _run_summary("not-resolved")
    assert run.returncode == 0, f"the summary block failed to source: {run.stderr}"
    out = run.stdout
    assert "Executor ID contract:" in out, "the contract line the restatement joins was lost"
    assert "does NOT resolve locally" in out, (
        "the summary no longer names the measured result — the transcript ends " "on the banner again: #761"
    )
    assert "refused with a 400" in out and "NOT burned" in out, (
        "the restated result must carry the consequence that explains the later " "registration failure"
    )


def test_resolving_verdict_is_restated_without_a_warning() -> None:
    """AC2 paired negative: under a fake resolved verdict the summary says so
    and NO warning line appears — the restatement is not an unconditional
    alarm."""
    run = _run_summary("resolved")
    assert run.returncode == 0, f"the summary block failed to source: {run.stderr}"
    out = run.stdout
    assert "Executor ID contract:" in out, "the contract line the restatement joins was lost"
    assert "resolves locally" in out, "the summary no longer says the measured result"
    assert "does NOT resolve" not in out, (
        "a warning line appeared under a resolving verdict — the restatement " "became an unconditional alarm: #761 AC2"
    )


if __name__ == "__main__":
    import pytest

    raise SystemExit(pytest.main([__file__, "-v"]))
