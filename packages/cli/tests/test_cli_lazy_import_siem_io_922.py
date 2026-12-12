# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#922 findings 9 + 11 + 12: the read-local verbs never load `commands`, the
manifest check's reads are reused instead of repeated, and the absent-pair list
is bounded with the true count named.

Paired negatives (root §2):
- #9: each read-local verb runs to its answer in a subprocess with
  ``venya_cli.commands`` ABSENT from ``sys.modules`` — the cell reddens if a
  module-level (or dispatch-order) import of ``commands`` is reintroduced.
- #11: a counting wrapper around ``_read_text`` proves each declared file is
  read EXACTLY ONCE across a full reconcile — the cell reddens if a second read
  is reintroduced anywhere in the path.
- #12: the bound cell reddens if the bound is removed (the pair-line count
  exceeds N, and the count line vanishes with it).
Positives: a valid import set still completes, a full pack still reconciles,
a small absent list still prints unchanged.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from venya_cli import siem_reconcile
from venya_cli.cli import main
from venya_cli.siem_reconcile import ABSENT_LIST_BOUND, render

# ---------------------------------------------------------------------------
# #9 — the read-local verbs complete with `venya_cli.commands` never loaded
# ---------------------------------------------------------------------------

_SUBPROCESS_PROBE = (
    "import sys; sys.argv = {argv!r};"
    "from venya_cli.cli import main;"
    "rc = main();"
    "print('RC=' + str(rc));"
    "print('COMMANDS_LOADED=' + str('venya_cli.commands' in sys.modules))"
)


def _run_verb(argv: list[str]) -> subprocess.CompletedProcess[str]:
    """The finite instrument: a real subprocess running the verb's entry point.

    The membership question is asked INSIDE that process, after the verb
    completed — a check whose input the test harness could not shape is not a
    check, and only the verb's own process knows what it loaded.
    """
    return subprocess.run(
        [sys.executable, "-c", _SUBPROCESS_PROBE.format(argv=argv)],
        capture_output=True,
        text=True,
        timeout=120,
    )


class TestTheReadLocalVerbsNeverLoadCommands:
    def test_admin_cert_status_completes_without_commands_in_sys_modules(self, tmp_path):
        result = _run_verb(
            ["venya", "admin", "cert", "status", "--cert-path", str(tmp_path / "absent.crt")]
        )
        assert result.returncode == 0, result.stderr
        assert "COMMANDS_LOADED=False" in result.stdout, result.stdout
        # The verb answered: its own refusal on stderr, the membership line on stdout.
        assert "no admin certificate readable" in result.stderr

    def test_siem_reconcile_completes_without_commands_in_sys_modules(self, tmp_path):
        result = _run_verb(
            [
                "venya", "siem", "reconcile",
                "--claim", str(tmp_path / "absent-a.ndjson"),
                "--census", str(tmp_path / "absent-b.ndjson"),
            ]
        )
        assert result.returncode == 0, result.stderr
        assert "COMMANDS_LOADED=False" in result.stdout, result.stdout
        # The verb answered: inconclusive on the missing inputs (rc 2 inside the
        # probe, carried by the probe's own RC line).
        assert "RC=2" in result.stdout
        assert "state   inconclusive" in result.stdout

    def test_a_network_verb_still_loads_commands(self):
        """The paired positive: the lazy shape is scoped to the read-local verbs —
        a dispatch that needs the core still goes through `commands`, so the cell
        above cannot pass by the module being broken for everyone."""
        result = _run_verb(["venya", "config", "show"])
        assert "COMMANDS_LOADED=True" in result.stdout, result.stdout


# ---------------------------------------------------------------------------
# #11 — every declared file is read exactly once across a full reconcile
# ---------------------------------------------------------------------------


def _write_pack(root: Path, rows: list[dict], split: int) -> Path:
    """A Governance-Export-Pack-shaped directory: two ndjson files + a manifest
    declaring each file's row count and the pack total."""
    root.mkdir(parents=True)
    (root / "rows-1.ndjson").write_text(
        "".join(json.dumps(r) + "\n" for r in rows[:split])
    )
    (root / "rows-2.ndjson").write_text(
        "".join(json.dumps(r) + "\n" for r in rows[split:])
    )
    manifest = {
        "files": [
            {"name": "rows-1.ndjson", "row_count": split},
            {"name": "rows-2.ndjson", "row_count": len(rows) - split},
        ],
        "row_count": len(rows),
    }
    (root / "manifest.json").write_text(json.dumps(manifest))
    return root


def _rows(n: int) -> list[dict]:
    return [{"id": i, "timestamp": f"2026-12-12T00:00:{i:02d}Z"} for i in range(1, n + 1)]


class TestEveryDeclaredFileIsReadExactlyOnce:
    def test_a_full_reconcile_reads_each_file_once(self, tmp_path, monkeypatch):
        rows = _rows(6)
        claim_pack = _write_pack(tmp_path / "claim", rows, split=4)
        census_file = tmp_path / "census.ndjson"
        census_file.write_text("".join(json.dumps(r) + "\n" for r in rows))

        reads: list[str] = []
        original = siem_reconcile._read_text

        def counting_read(path, side):
            reads.append(str(path))
            return original(path, side)

        monkeypatch.setattr(siem_reconcile, "_read_text", counting_read)

        claim = siem_reconcile.read_side("claim", str(claim_pack))
        census = siem_reconcile.read_side("census", str(census_file))
        verdict = siem_reconcile.reconcile(claim, census)

        # The verdict is the untouched behavior: the same inputs, reconciled.
        assert verdict["state"] == siem_reconcile.RECONCILED, verdict["reasons"]
        assert claim.rows == 6 and census.rows == 6
        # The paired negative: each declared file read EXACTLY once. The manifest
        # check's counting read IS the parse loop's read — no second pass.
        for name in ("rows-1.ndjson", "rows-2.ndjson"):
            hits = [p for p in reads if p.endswith(name)]
            assert len(hits) == 1, f"{name} read {len(hits)} times: {reads}"
        assert all(reads.count(p) == 1 for p in reads), reads


# ---------------------------------------------------------------------------
# #12 — the absent list is bounded, and the count is the true total
# ---------------------------------------------------------------------------


def _sides_with_absent(tmp_path: Path, n_claim: int, n_census: int):
    rows = _rows(n_claim)
    claim_file = tmp_path / "claim.ndjson"
    claim_file.write_text("".join(json.dumps(r) + "\n" for r in rows))
    census_file = tmp_path / "census.ndjson"
    census_file.write_text("".join(json.dumps(r) + "\n" for r in rows[:n_census]))
    claim = siem_reconcile.read_side("claim", str(claim_file))
    census = siem_reconcile.read_side("census", str(census_file))
    verdict = siem_reconcile.reconcile(claim, census)
    return claim, census, verdict


class TestTheAbsentListIsBounded:
    def test_more_than_n_absent_prints_at_most_n_and_the_true_count(self, tmp_path):
        n_absent = ABSENT_LIST_BOUND + 5
        claim, census, verdict = _sides_with_absent(tmp_path, n_claim=30, n_census=30 - n_absent)
        assert verdict["state"] == siem_reconcile.MISMATCH
        assert len(verdict["absent"]) == n_absent  # the truth is untouched

        lines = render(claim, census, verdict)
        pair_lines = [ln for ln in lines if ln.strip().startswith("id ")]
        # The paired negative: the bound removed reddens BOTH assertions — the
        # pair lines run past N, and the count line disappears with them.
        assert len(pair_lines) == ABSENT_LIST_BOUND, len(pair_lines)
        count_lines = [ln for ln in lines if "bound" in ln]
        assert len(count_lines) == 1
        assert f"of {n_absent} pair(s)" in count_lines[0]
        assert str(n_absent) in lines[[i for i, ln in enumerate(lines) if ln.strip().startswith("absent")][0]]

    def test_n_or_fewer_absent_prints_unchanged(self, tmp_path):
        claim, census, verdict = _sides_with_absent(tmp_path, n_claim=3, n_census=1)
        # 2 absent pairs (ids 2..3), under the bound.
        assert len(verdict["absent"]) == 2
        lines = render(claim, census, verdict)
        pair_lines = [ln for ln in lines if ln.strip().startswith("id ")]
        assert len(pair_lines) == 2
        assert not any("bound" in ln for ln in lines)

    def test_the_full_list_shape_renders_every_pair(self, tmp_path):
        n_absent = ABSENT_LIST_BOUND + 5
        claim, census, verdict = _sides_with_absent(tmp_path, n_claim=30, n_census=30 - n_absent)
        lines = render(claim, census, verdict, all_absent=True)
        pair_lines = [ln for ln in lines if ln.strip().startswith("id ")]
        assert len(pair_lines) == n_absent
        assert not any("bound" in ln for ln in lines)