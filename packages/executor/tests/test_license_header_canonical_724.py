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
