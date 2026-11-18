# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work will be available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""refs #565 — the shipped-text scrub learns to see an unreachable issue reference.

``CHANGELOG.md`` shipped 298 dead cite lines through three releases with every guard
reading green. The cause was structural, not careless: the scrub had no issue-reference
class, and the rule it enforces is scoped to *the shipped ``*.md`` surface of the
product repository* — so the class has to be scoped too, and grandfathered, or it
reddens 514 Python files and freezes every commit on this box.

Cells here judge the three things the leg turns on, each in both directions:

* **scope** — the same token in a ``.py`` and in a ``.md``: only the Markdown is a
  finding. This is the paired negative the scoping decision would otherwise have
  none of, and it is the one that keeps the guard from becoming an outage.
* **boundary** — anchors, hex colours, long digit runs, a spaced hash, ``C#``, a
  shebang, a version, a port, all green; ``(#565)`` and ``#565 Part B`` red.
* **grandfather** — the baseline covers exactly the residual and nothing more: a new
  cite above a file's number goes red naming file and line, a number the tree no
  longer supports goes red telling someone to lower it, an entry that grew goes red
  against HEAD, and a baseline nobody can read refuses rather than passing.

Everything runs through ``pre_tag_scrub.run``, the function the hook entry calls, so a
cell cannot pass by exercising a friendlier path than production takes.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(_REPO_ROOT / "scripts"))
import pre_tag_scrub
import private_literals

#: One cite, in the dominant changelog spelling — parenthesised, because a lookahead
#: that excludes ``)`` misses it and reports green while protecting nothing.
NEW_CITE = "the boundary was ruled in (#999) before the release.\n"
#: The same token as source: not shipped prose, and R-3008 cl.1 does not reach it.
SAME_TOKEN_IN_PY = "BRANCH = 'refs #999'  # the working form in a lane's own commit subject\n"


def _floor_clearing_tree(tmp_path: Path, extra: dict[str, str] | None = None) -> Path:
    """A clean tree big enough to clear ``MIN_FILES``, plus whatever a cell plants.

    The floor is a real refusal, so a fixture that wants a PASS has to be honest about
    size — building the files here rather than lowering the number is the point.
    """
    files = {
        f"{root}/keep_{i}.py": "nothing private here\n" for root in pre_tag_scrub.SHIPPED_SURFACE[0] for i in range(80)
    }
    files.update(extra or {})
    for rel, text in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    for rel in pre_tag_scrub.SHIPPED_SURFACE[0]:
        (tmp_path / rel).mkdir(parents=True, exist_ok=True)
    (tmp_path / "README.md").write_text("nothing private here\n")
    return tmp_path


def _offenders(root: Path) -> tuple[int, str]:
    rc, output = pre_tag_scrub.run("scan", root)
    return rc, output


class TestScopeIsNamedAndPinned:
    """The scope is a constant in the vocabulary module, not an accident of call sites."""

    def test_the_class_is_declared_md_only(self):
        assert "unreachable-issue-ref" in private_literals.SHIPPED_MD_ONLY, (
            "the issue-reference class is no longer scoped by name, so it is back to "
            "judging every file on the shipped surface — 514 Python files and every "
            "commit that touches one"
        )
        assert ".md" in private_literals.SHIPPED_MD_SUFFIXES
        assert Path(private_literals.MD_SCOPE_PROBE).suffix in private_literals.SHIPPED_MD_SUFFIXES

    def test_a_python_cite_is_not_shipped_prose(self, tmp_path):
        """THE paired negative for the scoping decision: one token, two file kinds.

        Both files sit on the shipped-text surface, both carry the identical cite, and
        only the Markdown is a finding. Without this cell the scope could be a side
        effect of where the pattern happens to be applied and nobody would notice when
        it moved.
        """
        root = _floor_clearing_tree(tmp_path, {"packages/ref.py": SAME_TOKEN_IN_PY, "docs/ref.md": NEW_CITE})
        rc, output = _offenders(root)
        assert rc == 1, f"the Markdown cite went green: {output[:200]}"
        assert "packages/ref.py" not in output, f"a source file was judged as shipped prose: {output[:300]}"
        assert "unreachable-issue-ref: docs/ref.md:1" in output, output[:300]

    def test_the_scope_question_answers_for_both_forms(self):
        """`in_scope` in both directions, on the class and on a class it must not touch."""
        assert private_literals.in_scope("unreachable-issue-ref", "docs/page.md")
        assert not private_literals.in_scope("unreachable-issue-ref", "packages/x.py")
        assert not private_literals.in_scope("unreachable-issue-ref", None)
        for unrestricted in sorted(set(private_literals.PRIVATE_CLASSES) - private_literals.SHIPPED_MD_ONLY):
            assert private_literals.in_scope(unrestricted, "packages/x.py"), (
                f"{unrestricted} stopped reaching source files — the scope law is for "
                "the Markdown class only and widening it silently narrows every other rule"
            )


class TestBoundaryBothDirections:
    """The prose the pattern must survive, and the cite it must catch."""

    @pytest.mark.parametrize("case", private_literals.ISSUE_REF_BOUNDARY_NEGATIVES)
    def test_ordinary_markdown_prose_stays_green(self, tmp_path, case):
        root = _floor_clearing_tree(tmp_path, {"docs/boundary.md": case + "\n"})
        rc, output = _offenders(root)
        assert rc == 0, f"the boundary ate ordinary prose ({case!r}): {output[:220]}"

    def test_the_parenthesised_cite_reds(self, tmp_path):
        """`(#999)` — the form an earlier draft of this pattern silently missed."""
        root = _floor_clearing_tree(tmp_path, {"docs/cite.md": NEW_CITE})
        rc, output = _offenders(root)
        assert rc == 1 and "docs/cite.md:1" in output, f"the dominant cite form went green: {output[:200]}"

    def test_the_class_reds_its_own_fixture(self):
        classes = [
            cls
            for cls, _n, _l in private_literals.offending_lines(
                private_literals.DETECTION_FIXTURES["unreachable-issue-ref"], private_literals.MD_SCOPE_PROBE
            )
        ]
        assert "unreachable-issue-ref" in classes

    def test_a_reference_written_out_stays_green(self, tmp_path):
        """The replacement the failure text recommends has to be legal, or the advice is a trap."""
        root = _floor_clearing_tree(
            tmp_path, {"docs/fixed.md": "The boundary was ruled in ticket 999 before the release.\n"}
        )
        rc, output = _offenders(root)
        assert rc == 0, f"the recommended replacement reddened: {output[:200]}"


class TestGrandfatherBaseline:
    """The residual is covered, and the coverage can only ever get smaller."""

    def test_a_recorded_number_that_matches_the_tree_is_green(self, tmp_path):
        root = _floor_clearing_tree(
            tmp_path,
            {
                "docs/page.md": NEW_CITE,
                private_literals.SHIPPED_REFS_BASELINE: json.dumps({"results": {"docs/page.md": 1}}),
            },
        )
        rc, output = _offenders(root)
        assert rc == 0, f"grandfathered text reddened: {output[:220]}"

    def test_a_new_cite_above_the_ceiling_reds_by_file_and_line(self, tmp_path):
        root = _floor_clearing_tree(
            tmp_path,
            {
                "docs/page.md": NEW_CITE + "One more, and this one is new (#998).\n",
                private_literals.SHIPPED_REFS_BASELINE: json.dumps({"results": {"docs/page.md": 1}}),
            },
        )
        rc, output = _offenders(root)
        assert rc == 1, "a second cite hid behind the file's recorded number"
        assert "unreachable-issue-ref: docs/page.md:1" in output
        assert "unreachable-issue-ref: docs/page.md:2" in output
        assert "covers 1" in output, output[:300]

    def test_a_cleaner_line_does_not_red(self, tmp_path):
        """Both halves of the ceiling in one pair: below it is the good direction..."""
        root = _floor_clearing_tree(
            tmp_path,
            {
                "docs/page.md": NEW_CITE,
                private_literals.SHIPPED_REFS_BASELINE: json.dumps({"results": {"docs/page.md": 1}}),
            },
        )
        assert _offenders(root)[0] == 0

    def test_a_ceiling_the_tree_no_longer_supports_reds(self, tmp_path):
        """...and a number that stays behind is the hole: it would re-tolerate work
        that has already been cleaned, so the guard refuses the stale ceiling too."""
        root = _floor_clearing_tree(
            tmp_path,
            {
                "docs/page.md": "clean prose, the cite is gone\n",
                private_literals.SHIPPED_REFS_BASELINE: json.dumps({"results": {"docs/page.md": 3}}),
            },
        )
        rc, output = _offenders(root)
        assert rc == 1, "a stale grandfather count went green — the baseline would only ever get looser"
        assert private_literals.BASELINE_STALE in output
        assert "lower the number" in output, output[:300]

    def test_an_unreadable_baseline_refuses_closed(self, tmp_path):
        """ "No baseline readable" is not "nothing covered and all green"."""
        root = _floor_clearing_tree(tmp_path, {private_literals.SHIPPED_REFS_BASELINE: "{ not json"})
        rc, output = _offenders(root)
        assert rc == 1 and "cannot be read" in output, f"a broken baseline read as a pass: rc={rc} {output[:200]}"

    def test_the_shipped_tree_and_its_baseline_agree(self):
        """The real repo: green, and the residual is said rather than assumed.

        The number is not pinned here on purpose — it comes down every time a docs leg
        cleans a line, and a test that asserted it would rot in the changeset that
        improved things. What is pinned is that a green run states what it is
        tolerating, so a silent zero and a covered 218 never read the same.
        """
        rc, output = pre_tag_scrub.run("pre-commit", _REPO_ROOT)
        assert rc == 0, output[:400]
        assert "Residual:" in output and "unreachable issue reference" in output, output[:300]


class TestBaselineCannotGrow:
    """Entries may only be removed and counts only lowered — judged against HEAD."""

    @staticmethod
    def _scratch_repo(tmp_path: Path) -> Path:
        """A real repo, big enough to clear the file floor, committed as the fleet identity.

        The identity matters: the box-wide guard in ``core.hooksPath`` refuses any
        commit that is not ``Tabith LLC``, and a fixture that commits as a made-up
        identity produces exactly the six standing host failures the core baseline
        suite is already carrying. The size matters for the same reason — ``MIN_FILES``
        is a real refusal, so a tiny tree reports a floor complaint instead of the
        baseline verdict the cell is asking about.
        """
        root = tmp_path / "repo"
        root.mkdir()
        ident = ["-c", "user.name=Tabith LLC", "-c", "user.email=info@tabith.com"]
        subprocess.run(["git", "init", "-q", "."], cwd=root, check=True)
        for scan_root in pre_tag_scrub.SHIPPED_SURFACE[0]:
            (root / scan_root).mkdir()
            for i in range(80):
                (root / scan_root / f"keep_{i}.py").write_text("nothing private here\n")
        (root / "docs").mkdir(exist_ok=True)
        (root / "docs" / "page.md").write_text(NEW_CITE)
        (root / "README.md").write_text("nothing private here\n")
        baseline = {"version": "1.0", "results": {"docs/page.md": 1}}
        (root / private_literals.SHIPPED_REFS_BASELINE).write_text(json.dumps(baseline))
        subprocess.run(["git", "add", "-A"], cwd=root, check=True)
        subprocess.run(["git"] + ident + ["commit", "-q", "-m", "seed"], cwd=root, check=True)
        return root

    def test_raising_a_count_is_refused(self, tmp_path):
        root = self._scratch_repo(tmp_path)
        doc = json.loads((root / private_literals.SHIPPED_REFS_BASELINE).read_text())
        doc["results"]["docs/page.md"] = 5
        (root / private_literals.SHIPPED_REFS_BASELINE).write_text(json.dumps(doc))
        subprocess.run(["git", "add", "-A"], cwd=root, check=True)
        rc, output = pre_tag_scrub.run("pre-commit", root)
        assert rc == 1, "a hand-raised ceiling passed — the guard would tolerate any future cite"
        assert "only shrinks" in output, output[:300]

    def test_adding_a_file_to_the_baseline_is_refused(self, tmp_path):
        root = self._scratch_repo(tmp_path)
        doc = json.loads((root / private_literals.SHIPPED_REFS_BASELINE).read_text())
        doc["results"]["docs/other.md"] = 4
        (root / private_literals.SHIPPED_REFS_BASELINE).write_text(json.dumps(doc))
        subprocess.run(["git", "add", "-A"], cwd=root, check=True)
        rc, output = pre_tag_scrub.run("pre-commit", root)
        assert rc == 1 and "new grandfather entry" in output, output[:300]

    def test_lowering_a_count_is_accepted(self, tmp_path):
        """Paired negative: the same two files, the shrink direction, green."""
        root = self._scratch_repo(tmp_path)
        doc = json.loads((root / private_literals.SHIPPED_REFS_BASELINE).read_text())
        doc["results"]["docs/page.md"] = 0
        (root / private_literals.SHIPPED_REFS_BASELINE).write_text(json.dumps(doc))
        (root / "docs" / "page.md").write_text("the cite was cleaned out\n")
        subprocess.run(["git", "add", "-A"], cwd=root, check=True)
        rc, output = pre_tag_scrub.run("pre-commit", root)
        assert rc == 0, f"a legitimate shrink was refused: {output[:300]}"
