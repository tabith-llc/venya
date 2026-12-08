# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work will be available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""refs #693 AC3 — the reference-resolution class: path tokens in docs/** must resolve.

The beta limitations page once pointed customers at four workspace ``features/*.md``
carriers that were not in the product tree or the release bundle: the pointer had no
reachable destination for the person holding the artifact. The cure the ticket asks for is
a class on the shipped-text surface check — every ``features/…`` or repo-relative path
token in ``docs/**`` must resolve against ``git ls-tree`` at the tagged ref, with the
MIN_FILES-style floor: a check that scans nothing must refuse, not pass.

The class lives in ``scripts/pre_tag_scrub.py`` (``_reference_resolution``), the token
shape and the descent-only residual in ``scripts/private_literals.py``
(``REFERENCE_TOKEN``, ``REFERENCE_RESOLUTION_RESIDUAL``), and it rides the same walk the
private-identifier rule rides: ``pre-tag`` judges the tag candidate's ref through
``ls-tree`` (the criterion's face at cut hour), ``pre-commit`` and ``scan`` judge the
working tree on disk, and the ``bundle`` face defers the class — an unpacked archive is
not a tree to resolve against — saying so on its verdict.

Paired negatives, because every gate here is a filter (root ``AGENTS.md`` §2):

* a dangling ``features/…`` token reddens at every tree face;
* a dangling repo-relative token reddens the same way — the shape is not features/-only;
* a path citation that DOES resolve is never reddened (#693 AC2: over-broad enforcement
  that bans all path citations is a regression dressed as hygiene);
* the floor's own negatives: zero docs files under a non-empty surface refuses, and an
  empty directory refuses;
* the residual is pair-specific, not a blanket: the same token in a different file is an
  offender, and the residual holds to set equality with the live tree in BOTH directions;
* URLs, external hosts, ``./``-prefixed forms and extension-less directory mentions are
  not tokens — with a control on the same line proving the exclusions do not eat a real
  dangling token.

Everything runs through ``pre_tag_scrub.run()`` / ``_reference_resolution()``, the same
functions the hook entry and the release recipe call.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(_REPO_ROOT / "scripts"))
import pre_tag_scrub
import private_literals

_IDENT = ["-c", "user.name=Tabith LLC", "-c", "user.email=info@tabith.com"]

#: A features/-shaped carrier — the #693 defect class's own shape.
DANGLING_FEATURES = "features/dangling-carrier-693.md"
#: A repo-relative token under a shipped root, absent from any fixture.
DANGLING_REPO_RELATIVE = "tests/test_thing_693.py"


def _clean_repo(tmp_path: Path, *, with_docs: bool = True) -> Path:
    """A real repo, big enough to clear the file floor, with NO private identifier.

    The size is the same story the symmetry fixture names: ``MIN_FILES`` is a real refusal,
    so a small tree answers with a floor complaint rather than the verdict asked about. The
    baseline file rides along so the shrink rule finds a seed face and a single-commit
    fixture reads the class verdict and not a parent complaint.
    """
    root = tmp_path / "repo"
    root.mkdir()
    subprocess.run(["git", "init", "-q", "."], cwd=root, check=True)
    for scan_root in pre_tag_scrub.SHIPPED_SURFACE[0]:
        if not with_docs and scan_root == "docs":
            continue  # the floor negative needs the docs root ABSENT, not merely empty
        (root / scan_root).mkdir()
        for i in range(90):
            (root / scan_root / f"keep_{i}.py").write_text("nothing private here\n")
    if with_docs:
        (root / "docs").mkdir(exist_ok=True)
        (root / "docs" / "page.md").write_text("A clean page with no path citations at all.\n")
    (root / "README.md").write_text("nothing private here\n")
    (root / private_literals.SHIPPED_REFS_BASELINE).write_text('{"version": "1.0", "results": {}}\n')
    subprocess.run(["git", "add", "-A"], cwd=root, check=True)
    subprocess.run(["git"] + _IDENT + ["commit", "-q", "-m", "seed"], cwd=root, check=True)
    return root


def _plant(root: Path, page: str, line: str) -> None:
    """Write ``line`` into the fixture's docs page in the working tree, UNCOMMITTED."""
    path = root / "docs" / page
    path.write_text(path.read_text() + line + "\n")


def _plant_committed(root: Path, page: str, line: str) -> None:
    """Plant and COMMIT it: the ref face judges what the ref holds, so a face test that
    expects the ref to see the token needs the token in the ref. The box-wide hooksPath
    identity guard is why the commit carries ``_IDENT``; the fixture's own hooks are not
    consulted, and the symmetry fixture commits an offending line the same way."""
    _plant(root, page, line)
    subprocess.run(["git", "add", "-A"], cwd=root, check=True)
    subprocess.run(["git"] + _IDENT + ["commit", "-q", "-m", "plant"], cwd=root, check=True)


def _run_all_faces(root: Path) -> dict[str, tuple[int, str]]:
    return {
        "pre-commit": pre_tag_scrub.run("pre-commit", root),
        "pre-tag": pre_tag_scrub.run("pre-tag", root, ref="HEAD"),
        "scan": pre_tag_scrub.run("scan", root),
    }


class TestDanglingTokensGoRed:
    def test_a_dangling_features_token_reddens_at_every_tree_face(self, tmp_path):
        root = _clean_repo(tmp_path)
        _plant_committed(root, "page.md", f"Tracked as: the workspace carrier `{DANGLING_FEATURES}`.")
        for face, (rc, output) in _run_all_faces(root).items():
            assert rc == 1, f"{face} read a dangling features/ pointer clean:\n{output[:400]}"
            assert DANGLING_FEATURES in output, f"{face} went red without naming the token:\n{output[:400]}"

    def test_a_dangling_repo_relative_token_reddens_the_same_way(self, tmp_path):
        """The shape is not features/-only: a stale ``tests/…`` cite is the same defect."""
        root = _clean_repo(tmp_path)
        _plant_committed(root, "page.md", f"Interlock: `{DANGLING_REPO_RELATIVE}` pins the ceiling.")
        for face, (rc, output) in _run_all_faces(root).items():
            assert rc == 1, f"{face} read a dangling repo-relative pointer clean:\n{output[:400]}"
            assert DANGLING_REPO_RELATIVE in output, f"{face} went red without naming the token:\n{output[:400]}"

    def test_pre_tag_judges_the_ref_not_the_worktree(self, tmp_path):
        """The planted token is UNCOMMITTED: the ref face must not see it, the disk faces must.

        The symmetry of #717 applied to this class — a stage that judged the worktree at
        pre-tag would let a dirty tree flatter the tag candidate, and a stage that judged
        the ref at pre-commit would refuse a commit the tree does not actually carry.
        """
        root = _clean_repo(tmp_path)
        _plant(root, "page.md", f"Tracked as: `{DANGLING_FEATURES}`.")
        ref_rc, ref_out = pre_tag_scrub.run("pre-tag", root, ref="HEAD")
        assert ref_rc == 0, f"pre-tag judged the worktree, not the ref:\n{ref_out[:400]}"
        disk_rc, disk_out = pre_tag_scrub.run("pre-commit", root)
        assert disk_rc == 1 and DANGLING_FEATURES in disk_out, disk_out[:400]


class TestResolvableCitationsAreNeverReddened:
    def test_a_path_citation_that_resolves_is_left_alone(self, tmp_path):
        """#693 AC2: a carrier genuinely in the product tree keeps its path citation.

        The fixture holds ``scripts/keep_0.py`` and ``docs/page.md`` itself; a page citing
        them must read GREEN. Over-broad enforcement that bans all path citations is the
        regression this cell exists to refuse.
        """
        root = _clean_repo(tmp_path)
        _plant(root, "page.md", "Regenerate: `scripts/keep_0.py`. Enforced by `docs/page.md`.")
        for face, (rc, output) in _run_all_faces(root).items():
            assert rc == 0, f"{face} reddened a resolvable path citation:\n{output[:400]}"

    def test_urls_external_hosts_and_extensionless_mentions_are_not_tokens(self):
        """The shape's exclusions, with a control on the same line: they do not eat a real token."""
        text = (
            "https://gitlab.com/tabith-llc-group/venya-dev/-/blob/dev/docs/agents.md and "
            "https://venya.ai/features/z.md; the docs/ directory and packages/mcp/tests are areas; "
            "./docs/relative.md names a cwd, not a repo path; but `features/real-dangling.md` is a token.\n"
        )
        offenders, refusal, docs, danglers, _face = pre_tag_scrub._reference_resolution(
            [("docs/page.md", text)], _REPO_ROOT, None, "pre-commit"
        )
        assert refusal is None and docs == 1
        # The residual is keyed to the live tree's pairs; a fixture pair is judged raw.
        assert danglers == {("docs/page.md", "features/real-dangling.md")}, danglers
        assert len(offenders) == 1 and "features/real-dangling.md" in offenders[0], offenders
        assert "venya.ai" not in offenders[0] and "docs/agents.md" not in offenders[0]


class TestTheFloorRefuses:
    def test_zero_docs_files_under_a_non_empty_surface_refuses(self, tmp_path):
        """The criterion's floor in its own words: a check that scans nothing refuses."""
        root = _clean_repo(tmp_path, with_docs=False)
        rc, output = pre_tag_scrub.run("scan", root)
        assert rc == 1, output[:300]
        assert "ZERO docs/**" in output, output[:300]

    def test_an_empty_directory_refuses(self, tmp_path):
        """The floor's own negative, at the surface level: empty is a broken guard, not a pass."""
        empty = tmp_path / "nothing"
        empty.mkdir()
        rc, output = pre_tag_scrub.run("scan", empty)
        assert rc == 1, output[:300]
        assert "REFUSED" in output, output[:300]


class TestTheResidualIsDescentOnly:
    def test_the_residual_is_pair_specific_not_blanket(self, monkeypatch):
        """The same token in a different file is an offender — credit follows the pair."""
        file_a, token = ("docs/cli-reference.md", "scripts/gen_cli_reference.py")
        # The live residual is empty at this face (leg 2621 lowered it 2->0, the pair's
        # cites cleaned in the same commit), so the cell plants the pair it exercises:
        # the property under test is the machinery's, not the current list's.
        monkeypatch.setattr(pre_tag_scrub, "REFERENCE_RESOLUTION_RESIDUAL", frozenset({(file_a, token)}))
        text = f"Regenerate: `{token}`.\n"
        offenders_a, _r, _d, _p, _f = pre_tag_scrub._reference_resolution(
            [(file_a, text)], _REPO_ROOT, None, "pre-commit"
        )
        assert offenders_a == [], f"the residual pair itself reddened: {offenders_a}"
        offenders_b, _r, _d, danglers_b, _f = pre_tag_scrub._reference_resolution(
            [("docs/agents.md", text)], _REPO_ROOT, None, "pre-commit"
        )
        assert ("docs/agents.md", token) in danglers_b
        assert len(offenders_b) == 1 and token in offenders_b[0], offenders_b

    def test_the_residual_equals_the_live_tree_in_both_directions(self):
        """Set equality, both ways: a stale list reddens as loudly as a new dangler.

        Fewer danglers than the list = the list is stale — lower it in the commit that
        cleaned the cites. More danglers = a new dangling pointer — the class reddens.
        Either direction names both sets, because a bare inequality sends a reader back to
        re-derive the instrument this cell just ran.
        """
        items = pre_tag_scrub.worktree_items(_REPO_ROOT)
        _offenders, _refusal, _docs, danglers, _face = pre_tag_scrub._reference_resolution(
            items, _REPO_ROOT, None, "pre-commit"
        )
        residual = private_literals.REFERENCE_RESOLUTION_RESIDUAL
        assert danglers == residual, (
            f"the residual disagrees with the tree. Only in the tree (NEW dangling pointers — "
            f"clean them): {sorted(danglers - residual)}. Only in the residual (STALE credit — "
            f"lower it in the commit that cleaned each cite): {sorted(residual - danglers)}. "
            f"Tree danglers: {sorted(danglers)}; residual: {sorted(residual)}"
        )

    def test_this_own_file_carries_no_private_literal_of_the_class_it_tests(self):
        """The guard reads this file, so this file must not name a private token.

        The symmetry fixture's own law: a test that types an address to prove an address is
        refused fails the refusal it demonstrates. The path tokens here are fixture names
        no vocabulary claims, and this cell keeps it that way.
        """
        text = Path(__file__).read_text()
        assert (
            pre_tag_scrub.scan_offenders(Path(__file__).name, text, {}) == []
        ), "this test file holds a private identifier of its own; import the fixtures instead"
