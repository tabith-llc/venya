# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#724 guard — every license header in the tree names the license canonically.

The hook door — the ``license-header-canonical`` entry in ``.pre-commit-config.yaml`` — fires at
commit time but is bypassed by ``--no-verify`` and absent from a fresh clone (measured on the
precedent venue: 0 non-sample hooks). This file loads the ONE shared implementation at
``scripts/check_license_header_canonical.py`` — the same ``importlib`` idiom as
``packages/cli/tests/test_httpx2_upper_bound_447.py`` — and asserts it over the shipped tree,
then proves the census can bite with the three historic variants on a scratch tree.

The predicate is ONE regex in the script; this cell reads it, never copies it. The bad-header
lines below are BUILT from the script's own ``CANONICAL_NAME`` by substitution, never written as
literals: this cell lives in the tree the census scans, so a literal defective line would trip
the guard on the guard's own carrier.
"""

import importlib.util
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
_CENSUS_SCRIPT = REPO_ROOT / "scripts" / "check_license_header_canonical.py"

# Tree door: load the shared census. A missing or renamed script is a loud ERROR here, never a
# skip — a skip would reopen the exact hole this file exists to close.
_spec = importlib.util.spec_from_file_location("license_header_canonical", _CENSUS_SCRIPT)
assert _spec is not None and _spec.loader is not None, f"the shared census must live at {_CENSUS_SCRIPT} (refs #724)"
census = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(census)

#: The header line in canonical form, built from the script's own constant.
CANONICAL_LINE = f"# Use of this source code is governed by the {census.CANONICAL_NAME}\n"

#: The three historic misspellings (#724), as the substring that replaces the canonical name.
#: Built by substitution so this file's source never contains a defective header line.
BAD_VARIANTS = ["License 1.1", "Limited Source License 1.1", "Licensing terms in the"]


def _bad_line(variant: str = "License 1.1") -> str:
    """A defective header line, built the same way the cells build it: substitution, never literal."""
    return CANONICAL_LINE.replace(census.CANONICAL_NAME, f"Business {variant}")


def _git(args: list[str], cwd: Path) -> None:
    """Run a git command in a fixture tree; a failing git is a loud test error, never a quiet one."""
    import subprocess

    done = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, timeout=60, check=False)
    assert done.returncode == 0, f"git {' '.join(args)} failed in {cwd}: {done.stderr}"


def test_shipped_tree_is_clean() -> None:
    """The census over the whole tree: zero violations, and the scan is not blind."""
    assert census.census(REPO_ROOT) == 0


@pytest.mark.parametrize("variant", BAD_VARIANTS)
def test_census_bites_each_historic_variant(tmp_path: Path, capsys, variant: str) -> None:
    """The paired negative: a planted non-canonical line reddens the census and is named.

    Self-sanity first (the planted-negative idiom): the identical tree with the bad file removed
    must be GREEN, so the failure below is the plant's doing and not a fixture artifact.
    """
    planted = tmp_path / "planted.py"
    planted.write_text(CANONICAL_LINE)  # control: the same file, canonical form
    assert census.census(tmp_path, exemptions={}, min_files=1) == 0, "the control tree must pass first"
    planted.write_text(CANONICAL_LINE.replace(census.CANONICAL_NAME, f"Business {variant}"))
    rc = census.census(tmp_path, exemptions={}, min_files=1)
    captured = capsys.readouterr()
    assert rc == 1, f"the census must refuse the variant {variant!r}: {captured.out!r}"
    assert "planted.py" in captured.out and variant in captured.out


def test_census_fails_loud_when_blind(tmp_path: Path) -> None:
    """An empty scan surface raises rather than reporting green over nothing."""
    with pytest.raises(SystemExit) as raised:
        census.census(tmp_path, exemptions={}, min_files=1)
    assert "NO files" in str(raised.value)


def test_staged_bad_header_still_refuses(tmp_path: Path, capsys) -> None:  # refs #901, R-3331
    """The strictness is the check, never the casualty: a STAGED bad header still refuses.

    Staged means in the index — exactly what a commit could carry — so the skip never reaches it.
    """
    _git(["init", "-q"], tmp_path)
    staged = tmp_path / "staged.py"
    staged.write_text(_bad_line())
    _git(["add", "staged.py"], tmp_path)
    rc = census.census(tmp_path, exemptions={}, min_files=1)
    captured = capsys.readouterr()
    assert rc == 1, f"a staged bad header must refuse: {captured.out!r}"
    assert "staged.py" in captured.out
    assert "skipped 0 untracked file(s), 0 nested repo(s)" in captured.out


def test_untracked_nested_clone_does_not_refuse(tmp_path: Path, capsys) -> None:  # refs #901, R-3331
    """An untracked stray file and an untracked nested clone with bad headers do NOT refuse.

    Both skip counts appear on the counts line: the visibility the refusal gave up, the
    announcement takes on.
    """
    _git(["init", "-q"], tmp_path)
    (tmp_path / "tracked.py").write_text(CANONICAL_LINE)
    _git(["add", "tracked.py"], tmp_path)
    (tmp_path / "stray.py").write_text(_bad_line())  # untracked, outside any repo
    clone = tmp_path / "clone"
    (clone / ".git").mkdir(parents=True)  # a nested repository, tracked or not
    (clone / "nested.py").write_text(_bad_line())
    rc = census.census(tmp_path, exemptions={}, min_files=1)
    captured = capsys.readouterr()
    assert rc == 0, f"what no commit could carry must not refuse: {captured.out!r}"
    assert "nested.py" not in captured.out and "stray.py" not in captured.out
    assert "skipped 1 untracked file(s), 1 nested repo(s)" in captured.out


def test_skip_counts_are_the_instrument(tmp_path: Path, capsys) -> None:  # refs #901, R-3331
    """The counts line moves with the tree: plant a nested clone, read it, remove it, read it.

    A counts line that never moved would be decoration; this is the paired reading that proves
    the walk counts what it walks.
    """
    import shutil

    _git(["init", "-q"], tmp_path)
    (tmp_path / "tracked.py").write_text(CANONICAL_LINE)
    _git(["add", "tracked.py"], tmp_path)
    clone = tmp_path / "clone"
    (clone / ".git").mkdir(parents=True)
    (clone / "nested.py").write_text(CANONICAL_LINE)
    assert census.census(tmp_path, exemptions={}, min_files=1) == 0
    planted = capsys.readouterr().out
    assert "skipped 0 untracked file(s), 1 nested repo(s)" in planted
    shutil.rmtree(clone)
    assert census.census(tmp_path, exemptions={}, min_files=1) == 0
    removed = capsys.readouterr().out
    assert "skipped 0 untracked file(s), 0 nested repo(s)" in removed
    assert "1 nested repo(s)" in planted and "0 nested repo(s)" in removed
