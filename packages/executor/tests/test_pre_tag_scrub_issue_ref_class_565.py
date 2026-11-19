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
import re
import subprocess
import sys
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(_REPO_ROOT / "scripts"))
import pre_tag_scrub
import private_literals

#: The tip the shipped lookbehind was blind at — the face the peer review measured, pinned so
#: the size of the blindness cannot quietly rot as the pages get cleaned. `BLIND_REF` is the
#: tip this lane pushed for leg 1636; its own text is what the guard saw then.
BLIND_REF = "614e9418"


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


@pytest.mark.parametrize("case", private_literals.ISSUE_REF_HYPHEN_POSITIVES)
class TestTheHyphenFormIsVisible:
    """F-1652-a, the peer's finding: the shipped lookbehind carried a ``-`` and three real
    cites walked past it — ``post-#587`` at ``docs/UPGRADE.md:143``, ``pre-#601`` at
    ``docs/cert-rotation-runbook.md:701`` and the ``pre-#`` cite at
    ``docs/deployment-config.md:215``. The class was blind, and the green line printed 218
    for a surface of 221, which is worse than being silent: a covered number reads like a
    measured one. Cure: a hyphen in front of a ``#`` is not a reason to look away, because
    ``pre-#`` and ``post-#`` are how this project writes those cites in prose.

    The lookalike side of this boundary is `pre-#release` and `my-post-#1` — a ``#`` followed
    by a letter, and a single digit — and both stay green in the cell above.
    """

    def test_the_hyphen_joined_cite_reds(self, tmp_path, case):
        root = _floor_clearing_tree(tmp_path, {"docs/hyphen.md": case + "\n"})
        rc, output = _offenders(root)
        assert rc == 1, f"the hyphen form went green: {output[:200]} — F-1652-a is not cured"
        assert "unreachable-issue-ref: docs/hyphen.md:1" in output, output[:250]


class TestTheCureOnTheFacesThatWereBlind:
    """The three reported lines and the size of the blindness, both read at the pinned ref."""

    def test_the_three_shipped_lines_are_seen(self):
        """The finding, on the three lines that produced it, read at the ref that carried them.

        Pinned to `BLIND_REF` rather than the working tree on purpose: those pages are being
        cleaned by other legs, and a cell that fails when someone does the work right is a cell
        that gets deleted. `git cat-file -t` first, so a garbage-collected ref is an instrument
        fault and not a green run.
        """
        proc = subprocess.run(
            ["git", "cat-file", "-t", BLIND_REF], cwd=str(_REPO_ROOT), capture_output=True, text=True, check=False
        )
        assert proc.returncode == 0 and proc.stdout.strip() == "commit", f"pin {BLIND_REF} does not resolve"
        for rel, lineno in (
            ("docs/UPGRADE.md", 143),
            ("docs/cert-rotation-runbook.md", 701),
            ("docs/deployment-config.md", 215),
        ):
            shown = subprocess.run(
                ["git", "show", f"{BLIND_REF}:{rel}"], cwd=str(_REPO_ROOT), capture_output=True, text=True, check=False
            )
            assert shown.returncode == 0, f"{rel} is not at {BLIND_REF}: {shown.stderr.strip()}"
            line = shown.stdout.splitlines()[lineno - 1]
            assert private_literals.cite_lines(
                line, rel
            ), f"{rel}:{lineno} is the line the peer reported and the class still does not see it: {line[:70]!r}"
            assert not private_literals.offending_lines(
                line, rel[: -len(".md")] + ".py"
            ), f"{rel}:{lineno} reddened a source path — the scope law moved with the lookbehind"

    def test_the_blind_predicate_is_still_named_by_this_run(self):
        """The delta, measured at the pinned ref: 218 lines seen then, 221 seen now.

        Not a remembered number: both counts come from the same walk over the same face, one
        with the shipped predicate and one with the form this leg replaced, so the size of the
        blindness is in the output rather than in a report someone has to trust.
        """
        blind = re.compile(r"(?<![\w#-])#[1-9][0-9]{1,3}(?![\w-])")  # the pre-cure lookbehind
        listing = subprocess.run(
            ["git", "ls-tree", "-r", "--name-only", BLIND_REF],
            cwd=str(_REPO_ROOT),
            capture_output=True,
            text=True,
            check=True,
        ).stdout.splitlines()
        seen = blind_sawn = 0
        for rel in listing:
            # The `.md` term is this cell's own subject — the shipped Markdown residual at the pinned
            # ref — and the surface question is asked of production alone. This line used to call a
            # local `_md_in_surface()` that AND-ed `rel.endswith(".md")` onto `_in_surface()`, which is
            # the same rule this leg removes, restated in a test: every cell stayed green while the
            # guard's own suite kept dropping the nine root installer scripts (refs #717, #565).
            if not rel.endswith(".md") or not pre_tag_scrub._in_surface(rel):
                continue
            text = subprocess.run(
                ["git", "show", f"{BLIND_REF}:{rel}"], cwd=str(_REPO_ROOT), capture_output=True, text=True, check=True
            ).stdout
            seen += sum(1 for l in text.splitlines() if private_literals.UNREACHABLE_ISSUE_REF.search(l))
            blind_sawn += sum(1 for l in text.splitlines() if blind.search(l))
        assert (seen, blind_sawn) == (221, 218), (
            f"the cured predicate sees {seen} and the pre-cure one saw {blind_sawn} at {BLIND_REF}; "
            "the finding said 221 against 218 — re-derive before changing this"
        )


class TestBothPredicateCountsArePublished:
    """The second half of the order: a green line states BOTH counts whatever they are.

    1636 shipped one number and a gate row elsewhere carried another; the fix is not to
    argue about which predicate is right in prose, it is to print both from the same walk so
    a reader sees the disagreement in the run that produced the number.
    """

    def test_a_green_run_prints_both_counts(self):
        rc, output = pre_tag_scrub.run("pre-commit", _REPO_ROOT)
        assert rc == 0, output[:400]
        assert "by the enforcing class predicate" in output, output[:400]
        assert "by the census predicate" in output, output[:400]
        # The invariant, not a snapshot: the line must carry the very number this walk
        # computed. Pinning 221 here would rot the day a docs leg cleans a cite, and a
        # number that rots gets deleted rather than updated — which is how a published
        # count stops meaning anything.
        lines, files, clines, cfiles = pre_tag_scrub._census(pre_tag_scrub.worktree_items(_REPO_ROOT))
        assert f"Residual: {lines} across {files} file(s) by the enforcing class predicate" in output, output[:400]
        assert f"{clines} across {cfiles} file(s) by the census predicate" in output, output[:400]
        assert lines > 0 and files > 0, f"a green run that tolerates nothing printed no residual: {output[:300]}"

    def test_a_divergence_is_said_and_the_class_figure_governs(self, tmp_path):
        """Paired negative for the reporting half: when the two disagree, the run says so.

        ``#0123`` is the shape they disagree on — the census row takes any two to four
        digits, the class requires a leading non-zero, because a ``#0``-padded run is a
        placeholder or a counter, not a ticket. The class figure governs, so this fixture is
        green, and green with a stated reason is the point.
        """
        root = _floor_clearing_tree(tmp_path, {"docs/pad.md": "the counter is #0123 today\n"})
        rc, output = _offenders(root)
        assert rc == 0, f"the class figure is the enforcing one and this reddened anyway: {output[:250]}"
        assert "DIVERGE" in output, f"two predicates disagreed and the run stayed quiet: {output[:300]}"
        assert "the class figure is the enforcing one" in output, output[:300]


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
        """The real repo: green, and the residual is SAID, in both predicates.

        The number is not pinned here on purpose — it comes down every time a docs leg cleans
        a line, and a test that asserted it would rot in the changeset that improved things.
        What is pinned is that a green run states what it is tolerating, by both instruments,
        so a silent zero and a covered two hundred never read the same. The historical figure
        IS pinned, at the pinned ref, in `TestTheCureOnTheFacesThatWereBlind`.
        """
        rc, output = pre_tag_scrub.run("pre-commit", _REPO_ROOT)
        assert rc == 0, output[:400]
        assert "Residual:" in output, output[:300]
        assert "by the enforcing class predicate" in output, output[:300]
        assert "by the census predicate" in output, output[:300]


class TestBaselineCannotGrow:
    """Entries may only be removed and counts only lowered — judged against HEAD.

    One exception, measured rather than granted: a ceiling may rise to the number the current
    predicate counts in that file as HEAD already holds it, which is how a guard that turns
    out to have been blind corrects its own arithmetic. A cite added to the prose cannot use
    that door, because the file's HEAD text then holds one fewer than the raised number — and
    that is the paired negative below, both directions.
    """

    @staticmethod
    def _scratch_repo(tmp_path: Path, page_text: str | None = None, ceiling: int = 1) -> Path:
        """A real repo, big enough to clear the file floor, committed as the fleet identity.

        `page_text` and `ceiling` are separate arguments on purpose: the interesting faces are
        the ones where they DISAGREE, and a scratch repo runs no pre-commit chain, so an
        inconsistent HEAD can be built as a fixture rather than talked about. The ceiling and
        the prose agreeing is the boring control.

        The identity matters: the box-wide guard in ``core.hooksPath`` refuses any commit that
        is not ``Tabith LLC``, and a fixture that commits as a made-up identity produces
        exactly the six standing host failures the core baseline suite is already carrying. The
        size matters for the same reason — ``MIN_FILES`` is a real refusal, so a tiny tree
        reports a floor complaint instead of the baseline verdict the cell is asking about.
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
        (root / "docs" / "page.md").write_text(page_text if page_text is not None else NEW_CITE)
        (root / "README.md").write_text("nothing private here\n")
        baseline = {"version": "1.0", "results": {"docs/page.md": ceiling}}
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
        assert "the parent face HEAD holds 1 under this predicate" in output, output[:300]

    def test_adding_a_file_to_the_baseline_is_refused(self, tmp_path):
        root = self._scratch_repo(tmp_path)
        doc = json.loads((root / private_literals.SHIPPED_REFS_BASELINE).read_text())
        doc["results"]["docs/other.md"] = 4
        (root / private_literals.SHIPPED_REFS_BASELINE).write_text(json.dumps(doc))
        subprocess.run(["git", "add", "-A"], cwd=root, check=True)
        rc, output = pre_tag_scrub.run("pre-commit", root)
        assert (
            rc == 1 and "HEAD holds None under this predicate" in output
        ), f"a key for a file the parent face does not carry went through: rc={rc} {output[:300]}"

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

    def test_a_raise_to_what_head_already_ships_is_accepted(self, tmp_path):
        """The measurement-correction door, opened: HEAD's text holds 2, the ceiling moves 1 -> 2.

        This is the shape of the F-1652-a correction — the prose did not change, the sight did.
        Without this door a predicate that turns out to have been blind could never be
        corrected after its own seed commit, because every honest number above the recorded one
        looks like new prose.
        """
        two = NEW_CITE + "and a second one, pre-#998 joined with a hyphen\n"
        root = self._scratch_repo(tmp_path, page_text=two, ceiling=1)
        doc = json.loads((root / private_literals.SHIPPED_REFS_BASELINE).read_text())
        doc["results"]["docs/page.md"] = 2
        (root / private_literals.SHIPPED_REFS_BASELINE).write_text(json.dumps(doc))
        subprocess.run(["git", "add", "-A"], cwd=root, check=True)
        rc, output = pre_tag_scrub.run("pre-commit", root)
        assert rc == 0, f"a correction to what HEAD already ships was refused: {output[:300]}"

    def test_a_raise_above_what_head_ships_is_refused(self, tmp_path):
        """The same door, the other side: 1 -> 3 when HEAD's text holds 2 is a covered cite."""
        two = NEW_CITE + "and a second one, pre-#998 joined with a hyphen\n"
        root = self._scratch_repo(tmp_path, page_text=two, ceiling=1)
        doc = json.loads((root / private_literals.SHIPPED_REFS_BASELINE).read_text())
        doc["results"]["docs/page.md"] = 3
        (root / private_literals.SHIPPED_REFS_BASELINE).write_text(json.dumps(doc))
        (root / "docs" / "page.md").write_text(two + "a third, and this one is new (#997)\n")
        subprocess.run(["git", "add", "-A"], cwd=root, check=True)
        rc, output = pre_tag_scrub.run("pre-commit", root)
        assert rc == 1, "a ceiling rose past what its parent face holds and nothing objected"
        assert "the parent face HEAD holds 2 under this predicate" in output, output[:300]


class TestShrinkRuleAtTheTagFace:
    """Leg 1657 — the shrink rule must bite where a release is actually judged, or say so.

    F-1652-b was narrow and real: ``_baseline_faces`` returned ``head=None`` for ``--stage
    pre-tag``, ``_inflation_offenders`` short-circuited on it, and so the one guard that runs
    before a tag never compared the candidate's ceiling with its parent's. Measured at the
    face, before any change: a scratch repo whose second commit added a cite and moved the
    number to match read **rc 0** at pre-tag while pre-commit read rc 1 — the enforcement
    lived at exactly one moment, and it was not the one a release passes through.

    Ruled shape: the parent face is the baseline-rising commit's FIRST PARENT at the face the
    stage judges (``<ref>^`` at pre-tag, ``HEAD`` at pre-commit) — never the trunk, because
    dev holds no baseline while leg 1636 is unlanded, so a trunk comparison there is a
    comparison with nothing. And where no parent face can be read at all, the verdict REFUSES
    with the reason; a silently skipped rule and a sentence claiming a rule that face does not
    have are the same failure wearing two faces.
    """

    @staticmethod
    def _commit(root: Path, ident, message: str) -> str:
        subprocess.run(["git", "add", "-A"], cwd=root, check=True)
        subprocess.run(["git"] + ident + ["commit", "-q", "-m", message], cwd=root, check=True)
        return subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True, check=True
        ).stdout.strip()

    def test_a_ceiling_raised_over_a_new_cite_refuses_at_the_tag_face(self, tmp_path):
        """THE direction that must refuse: cite added, number moved to match, judged at the ref."""
        ident = ["-c", "user.name=Tabith LLC", "-c", "user.email=info@tabith.com"]
        root = TestBaselineCannotGrow._scratch_repo(tmp_path)  # ceiling 1, one cite in the prose
        (root / "docs" / "page.md").write_text(NEW_CITE + "and a second, added later (#998)\n")
        doc = json.loads((root / private_literals.SHIPPED_REFS_BASELINE).read_text())
        doc["results"]["docs/page.md"] = 2  # exactly the census — rules 1 and 2 are satisfied
        (root / private_literals.SHIPPED_REFS_BASELINE).write_text(json.dumps(doc))
        tip = self._commit(root, ident, "add a cite and move the ceiling to match")
        rc_pre, _ = pre_tag_scrub.run("pre-commit", root)
        rc, output = pre_tag_scrub.run("pre-tag", root, ref=tip)
        assert rc == 1, (
            "F-1652-b is open again: the tag face passed a ceiling that its own parent face "
            f"did not ship (pre-commit read rc {rc_pre}, pre-tag read rc {rc})"
        )
        assert "raises docs/page.md 1 -> 2" in output, output[:300]
        assert "the parent face" in output and "^ holds 1" in output, output[:300]

    def test_an_honest_cut_is_green_at_the_tag_face(self, tmp_path):
        """Shape (a) must not redden a real release candidate: clean prose, lower the number."""
        ident = ["-c", "user.name=Tabith LLC", "-c", "user.email=info@tabith.com"]
        two = NEW_CITE + "and a second one, pre-#998 joined with a hyphen\n"
        root = TestBaselineCannotGrow._scratch_repo(tmp_path, page_text=two, ceiling=2)
        (root / "docs" / "page.md").write_text("the cites were written out as ticket 565 and 998\n")
        doc = json.loads((root / private_literals.SHIPPED_REFS_BASELINE).read_text())
        doc["results"]["docs/page.md"] = 0
        (root / private_literals.SHIPPED_REFS_BASELINE).write_text(json.dumps(doc))
        tip = self._commit(root, ident, "clean the page and lower the ceiling with it")
        rc, output = pre_tag_scrub.run("pre-tag", root, ref=tip)
        assert rc == 0, f"an honest shrink was refused at the tag face: {output[:300]}"
        assert "shrink-rule: enforced" in output and f"{tip}^" in output, output[:300]

    def test_a_measurement_correction_is_green_at_the_tag_face(self, tmp_path):
        """The 5=5 case the lead ruled: prose untouched, parent's own text already holds the number."""
        ident = ["-c", "user.name=Tabith LLC", "-c", "user.email=info@tabith.com"]
        two = NEW_CITE + "and a second one, pre-#998 joined with a hyphen\n"
        root = TestBaselineCannotGrow._scratch_repo(tmp_path, page_text=two, ceiling=1)
        doc = json.loads((root / private_literals.SHIPPED_REFS_BASELINE).read_text())
        doc["results"]["docs/page.md"] = 2  # the parent's OWN text holds 2; the prose is untouched
        (root / private_literals.SHIPPED_REFS_BASELINE).write_text(json.dumps(doc))
        tip = self._commit(root, ident, "correct the ceiling to what the parent face already ships")
        rc, output = pre_tag_scrub.run("pre-tag", root, ref=tip)
        assert rc == 0, f"a measurement correction was refused at the tag face: {output[:300]}"

    def test_a_parent_face_that_cannot_be_read_refuses_rather_than_passing(self, tmp_path):
        """Ruling (b): no parent, no silent green — the verdict says it could not judge."""
        root = tmp_path / "bare"
        root.mkdir()
        subprocess.run(["git", "init", "-q", "."], cwd=root, check=True)  # no commit at all
        for scan_root in pre_tag_scrub.SHIPPED_SURFACE[0]:
            (root / scan_root).mkdir()
            for i in range(80):
                (root / scan_root / f"keep_{i}.py").write_text("nothing private here\n")
        (root / "docs").mkdir(exist_ok=True)
        (root / "docs" / "page.md").write_text(NEW_CITE)
        (root / private_literals.SHIPPED_REFS_BASELINE).write_text(json.dumps({"results": {"docs/page.md": 1}}))
        rc, output = pre_tag_scrub.run("pre-commit", root)
        assert rc == 1, "an unreadable parent face passed — the silent skip, renamed, is still a skip"
        assert "does not resolve" in output, output[:300]
        assert "CANNOT BE JUDGED" in output, output[:300]

    def test_every_stage_says_what_the_shrink_rule_did(self, tmp_path):
        """The three faces, three sentences — including the stage that cannot judge by design."""
        ident = ["-c", "user.name=Tabith LLC", "-c", "user.email=info@tabith.com"]
        root = TestBaselineCannotGrow._scratch_repo(tmp_path)
        # A second commit, so the candidate has a first parent to be judged against: a
        # single-commit repo is the face `test_a_tag_candidate_with_no_parent_refuses` keeps.
        (root / "docs" / "second.md").write_text("a page with no cites at all\n")
        tip = self._commit(root, ident, "second commit so the tag face has a parent")
        for stage, ref, expect in (
            ("pre-commit", None, "shrink-rule: enforced, .shipped-refs-baseline in the index judged against HEAD"),
            ("pre-tag", tip, f"shrink-rule: enforced, .shipped-refs-baseline at ref {tip} judged against {tip}^"),
            ("scan", None, "NOT ENFORCED at --stage scan"),
        ):
            _rc, output = pre_tag_scrub.run(stage, root, ref=ref)
            assert expect in output, f"{stage}: wanted {expect!r} in {output[:400]!r}"

    def test_a_first_baseline_is_judged_and_said_to_be_a_seed(self, tmp_path):
        """A candidate whose parent never carried a baseline: the rule runs and calls it a seed.

        The seed face is the one place a number may appear with nothing above it, and it is
        legitimate only because the census rules force it to equal the prose. Saying so in the
        verdict is the point — "no parent baseline" and "no parent face at all" look identical
        to a reader who is not told, and only one of them is a pass.
        """
        ident = ["-c", "user.name=Tabith LLC", "-c", "user.email=info@tabith.com"]
        root = TestBaselineCannotGrow._scratch_repo(tmp_path)
        subprocess.run(
            ["git", "rm", "-q", "--cached", "--", private_literals.SHIPPED_REFS_BASELINE], cwd=root, check=True
        )
        (root / private_literals.SHIPPED_REFS_BASELINE).unlink()
        two = NEW_CITE + "and a second one, pre-#998 joined with a hyphen\n"
        (root / "docs" / "page.md").write_text(two)
        first = self._commit(root, ident, "prose grows to two cites, still no baseline")
        (root / private_literals.SHIPPED_REFS_BASELINE).write_text(
            json.dumps({"version": "1.0", "results": {"docs/page.md": 2}})
        )
        tip = self._commit(root, ident, "seed the baseline at the census")
        rc, output = pre_tag_scrub.run("pre-tag", root, ref=tip)
        assert rc == 0, f"a seed face that equals its census was refused: {output[:300]}\n{first[:8]}"
        assert "seed face" in output and "every number had to equal the census" in output, output[:400]

    def test_a_tag_candidate_with_no_parent_refuses(self, tmp_path):
        """A root commit has no parent face, and pre-tag says so instead of passing.

        This is the extracted-bundle and fresh-repo shape: the rule cannot be judged there, and
        "cannot be judged" is a refusal in this guard, not a green.
        """
        root = TestBaselineCannotGrow._scratch_repo(tmp_path)
        tip = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True, check=True
        ).stdout.strip()
        rc, output = pre_tag_scrub.run("pre-tag", root, ref=tip)
        assert rc == 1, "a candidate with no parent face passed the shrink rule"
        assert "CANNOT BE JUDGED" in output and "does not resolve" in output, output[:400]


class TestMergeCandidateIsJudgedByItsFirstParent:
    """Leg 1661 — a tag candidate is a merge as often as not, and ``^`` then names ONE of two faces.

    ``_parent_rev()`` answers ``<ref>^``, which for a merge commit is its FIRST parent by
    definition, so the behaviour needs no code: what it needs is a face that would give a
    different verdict if the reading were the second parent, or if an unrelated first parent
    were treated as nothing to compare with. Cells here build exactly that. The two parents carry
    distinguishable ceilings on purpose — one face already ships the number the candidate
    records, the other does not — so no cell can pass on a tree where both parents agree, and
    each cell asserts the disagreement before it asserts the verdict.

    The order of the parents, not their content, is the variable: the same tree, the same two
    faces, and only ``-p`` swapped, reads rc 0 one way and rc 1 the other. That is the proof this
    cell can fail, run as a cell rather than as an inverted assertion.
    """

    #: the fleet identity, passed per invocation: the box-wide guard in ``core.hooksPath`` refuses
    #: a scratch commit that is not ``Tabith LLC``, and the six standing core failures are what a
    #: fixture gets when it forgets (see ``TestBaselineCannotGrow._scratch_repo``).
    _IDENT = ("-c", "user.name=Tabith LLC", "-c", "user.email=info@tabith.com")
    TWO_CITES = NEW_CITE + "and a second one, (#998)\n"

    @staticmethod
    def _git(root: Path, *args: str) -> str:
        out = subprocess.run(["git", *args], cwd=root, capture_output=True, text=True, check=True)
        return out.stdout.strip()

    def _commit(self, root: Path, message: str) -> str:
        self._git(root, "add", "-A")
        self._git(root, *self._IDENT, "commit", "-q", "-m", message)
        return self._git(root, "rev-parse", "HEAD")

    def _two_faces(self, tmp_path: Path) -> tuple[Path, str, str, str]:
        """Two parent faces that disagree on the judged question, plus the merge tree staged.

        Returns ``(root, first_face, second_face, unrelated_face)``:

        * ``first_face``  — the prose grew to two cites, the ceiling stayed 1 (its own text ships
          the number a later candidate will record, so a raise to 2 is measurement, not prose);
        * ``second_face`` — the seed's one cite, plus a clean page nobody cites (its text ships
          1, so a raise to 2 against THIS face is a fresh cite covered by a number);
        * ``unrelated_face`` — the one-cite page and the clean page again, but on a history with
          no merge-base with either face, so it is the unrelated-parent case and it ships 1 cite.
        """
        root = TestBaselineCannotGrow._scratch_repo(tmp_path)  # one cite, ceiling 1
        seed = self._git(root, "rev-parse", "HEAD")
        (root / "docs" / "page.md").write_text(self.TWO_CITES)
        first = self._commit(root, "first face: prose grows to two cites, ceiling stays 1")

        self._git(root, "checkout", "-q", "--detach", seed)
        (root / "docs" / "notes.md").write_text("a clean page with no cites at all\n")
        second = self._commit(root, "second face: one cite, a clean page added")

        self._git(root, "checkout", "-q", "--orphan", "unrelated")  # keeps the seed's content
        unrelated = self._commit(root, "unrelated face: same one cite, no shared history")

        # the candidate tree, staged once and reused: two cites in the prose, the ceiling moved to
        # match, and the clean page present so both faces' work is in the merged result.
        self._git(root, "checkout", "-q", "--detach", first)
        (root / "docs" / "notes.md").write_text("a clean page with no cites at all\n")
        doc = json.loads((root / private_literals.SHIPPED_REFS_BASELINE).read_text())
        doc["results"]["docs/page.md"] = 2
        (root / private_literals.SHIPPED_REFS_BASELINE).write_text(json.dumps(doc))
        self._git(root, "add", "-A")
        return root, first, second, unrelated

    def _merge(self, root: Path, first: str, second: str, message: str) -> str:
        """A merge commit over the staged tree, with the parents in the order asked for."""
        tree = self._git(root, "write-tree")
        return self._git(root, *self._IDENT, "commit-tree", tree, "-p", first, "-p", second, "-m", message)

    def _cites_at(self, root: Path, rev: str) -> int:
        text = pre_tag_scrub._git_blob(f"{rev}:", "docs/page.md", root)
        assert text is not None, f"{rev} holds no docs/page.md"
        return len(private_literals.cite_lines(text, "docs/page.md"))

    def test_a_merge_candidate_judged_against_its_first_parent_is_green(self, tmp_path):
        """rc 0 here can only mean the first parent: the second face would not have justified it."""
        root, first, second, _ = self._two_faces(tmp_path)
        assert (self._cites_at(root, first), self._cites_at(root, second)) == (2, 1), (
            "the two faces stopped being distinguishable on the judged question, so this cell "
            "would pass on either parent and proves nothing"
        )
        merge = self._merge(root, first, second, "merge: ceiling moved to what the first face ships")
        rc, output = pre_tag_scrub.run("pre-tag", root, ref=merge)
        assert rc == 0, f"a merge candidate whose FIRST parent ships the number was refused: {output[:400]}"
        assert f"judged against {merge}^ (first parent)" in output, output[:400]
        assert "unreachable-issue-ref-baseline" not in output, output[:400]

    def test_a_merge_candidate_judged_against_a_first_parent_that_lacks_the_number_refuses(self, tmp_path):
        """THE proof this cell can fail: same tree, same two faces, parents swapped, opposite rc."""
        root, first, second, _ = self._two_faces(tmp_path)
        assert (self._cites_at(root, first), self._cites_at(root, second)) == (2, 1)
        merge = self._merge(root, second, first, "merge: the number is justified only by the OTHER parent")
        rc, output = pre_tag_scrub.run("pre-tag", root, ref=merge)
        assert rc == 1, (
            "a merge candidate passed on its SECOND parent's number — `^` is the first parent, and "
            f"a rule that reads whichever face is kinder is not the ruling leg 1657 shipped: {output[:400]}"
        )
        assert (
            f"raises docs/page.md 1 -> 2; the parent face {merge}^ holds 1 under this predicate" in output
        ), f"the refusal did not name the face it compared: {output[:500]}"
        assert f"judged against {merge}^ (first parent)" in output, output[:400]

    def test_a_merge_candidate_with_an_unrelated_first_parent_refuses_instead_of_skipping(self, tmp_path):
        """Ruling (a) at a merge: unrelated history is judged, not excused, and it says which face.

        The orphan face holds one cite and a ceiling of 1, so the raise to 2 is not covered by it
        and the candidate must refuse. The paired reading inside the same cell — the orphan as the
        SECOND parent — must then pass, because the first parent it is judged against ships 2.
        Together they show the rule follows the position, and that an unreachable-looking history
        never turns into a silent skip.
        """
        root, first, _second, unrelated = self._two_faces(tmp_path)
        assert (self._cites_at(root, unrelated), self._cites_at(root, first)) == (1, 2)
        mb = subprocess.run(
            ["git", "-C", str(root), "merge-base", unrelated, first], capture_output=True, text=True, check=False
        )
        assert mb.returncode == 1 and not mb.stdout.strip(), (
            f"the 'unrelated' face shares history with the first parent ({mb.stdout.strip()}), so "
            "this is not the case it claims to be"
        )
        merge = self._merge(root, unrelated, first, "merge: an unrelated first parent")
        rc, output = pre_tag_scrub.run("pre-tag", root, ref=merge)
        assert (
            rc == 1
        ), f"a merge candidate whose unrelated first parent holds 1 passed with the ceiling at 2: {output[:400]}"
        assert f"the parent face {merge}^ holds 1 under this predicate" in output, output[:500]
        assert f"judged against {merge}^ (first parent)" in output, output[:400]
        swap = self._merge(root, first, unrelated, "merge: the same faces, first parent ships the number")
        rc_swap, out_swap = pre_tag_scrub.run("pre-tag", root, ref=swap)
        assert rc_swap == 0, f"the same orphan, demoted to second parent, should not decide: {out_swap[:400]}"
