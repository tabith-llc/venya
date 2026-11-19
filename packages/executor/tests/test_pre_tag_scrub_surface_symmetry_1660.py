# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work will be available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""refs #717, #689 (F-1659-a) — the ref surface and the disk surface are ONE surface.

`_in_surface()` decided, for a root-level path, whether the name ended in `.md`. The disk
walk never asked that question: it globs root `*.md`, `*.sh` and `*.ps1` from
`private_literals.BUNDLE_SCAN_ROOT_GLOBS`. Nine tracked root scripts sat in that difference
(`git ls-tree --name-only f425a6fb | grep -cE '\\.(sh|ps1)$'` -> 9), and two of them are the
installer a customer runs. So a private literal in a root script reddened `--stage
pre-commit`, reddened `--stage scan`, and printed ``zero private identifiers`` at `--stage
pre-tag --ref <candidate>` — the one stage a release passes through, and the stage whose
whole reason to exist is that it reads a REF and not a worktree. GitLab iid 717 filed it on
2026-10-27 at leg 608; leg 1659's peer review re-measured it at the dev face and asked for the
coverage cell, which was not 1657's to add.

The reviewer's words for what to write: **assert the two surfaces are the same file set at a
given ref, and print both counts in the failure message.** A symmetry that no test holds is a
symmetry that ends the day someone edits one side.

Paired negatives, because every gate here is a filter (root `AGENTS.md` §2):

* an UNTRACKED root script is still not read at pre-tag — this stage judges a ref, not a disk;
* `docs/…md` behaviour does not move, in either direction;
* the `.lock` and excluded-directory rules still refuse, now that they sit beside a glob test;
* no test in the trio re-imposes the `.md` term onto the predicate it judges (DoD item 3);
* the residual the census counts is the residual it counted before, because the Markdown-scoped
  class never reaches a `.sh` — widening the surface must not silently widen the grandfather.

Everything runs through `pre_tag_scrub.run()` / `worktree_items()` / `ref_items()`, the same
functions the hook entry and the release recipe call.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(_REPO_ROOT / "scripts"))
import pre_tag_scrub
import private_literals

#: The offender, imported rather than typed. `private_literals.py` is a vocabulary bearer and is
#: excluded from the surface it defines; a test file is NOT, so writing an address out here would
#: have the guard refuse this very file — which is what it did at the first run of this leg, and the
#: refusal was correct. One vocabulary, one place that names its tokens.
OFFENDING_LINE = private_literals.DETECTION_FIXTURES["rfc1918-address"]

_IDENT = ["-c", "user.name=Tabith LLC", "-c", "user.email=info@tabith.com"]


def _scratch_repo(tmp_path: Path, *, track_root_script: bool = True) -> Path:
    """A real repo, big enough to clear the file floor, with one root installer script.

    Fleet identity on purpose: the box-wide `core.hooksPath` guard refuses any commit that is
    not `Tabith LLC`, and a fixture that commits as somebody else fails for a reason about the
    machine instead of about the code. The size is the same story — `MIN_FILES` is a real
    refusal, so a small tree answers with a floor complaint rather than the verdict asked about.
    """
    root = tmp_path / "repo"
    root.mkdir()
    subprocess.run(["git", "init", "-q", "."], cwd=root, check=True)
    for scan_root in pre_tag_scrub.SHIPPED_SURFACE[0]:
        (root / scan_root).mkdir()
        for i in range(90):
            (root / scan_root / f"keep_{i}.py").write_text("nothing private here\n")
    (root / "docs").mkdir(exist_ok=True)
    (root / "docs" / "page.md").write_text("nothing private here\n")
    (root / "README.md").write_text("nothing private here\n")
    (root / private_literals.SHIPPED_REFS_BASELINE).write_text('{"version": "1.0", "results": {}}\n')
    script = root / "install-thing.sh"
    script.write_text(f"#!/bin/sh\nCORE={OFFENDING_LINE}\necho $CORE\n")
    subprocess.run(["git", "add", "-A"], cwd=root, check=True)
    if not track_root_script:
        # Un-track it and leave it on disk: the ref face must not see it, the disk face must.
        subprocess.run(["git", "reset", "-q", "--", "install-thing.sh"], cwd=root, check=True)
    subprocess.run(["git"] + _IDENT + ["commit", "-q", "-m", "seed"], cwd=root, check=True)
    return root


def _names(items: list[tuple[str, str]]) -> set[str]:
    return {rel for rel, _text in items}


def _ref_names(root: Path, ref: str) -> set[str]:
    """The ref's own read set, through the production function.

    ``ref_items()`` and not a re-implemented filter: the disk walk drops a file it cannot decode
    (``read_text()`` raises) and the ref walk drops one for the same reason, so comparing an
    admitted-path set against a read-file set is a comparison of two different questions —
    measured here when ``docs/diagrams/workflow.gif`` turned up in one set and not the other.
    """
    return {rel for rel, _text in pre_tag_scrub.ref_items(root, ref)}


def _tracked(root: Path, ref: str) -> set[str]:
    return set(
        subprocess.run(
            ["git", "ls-tree", "-r", "--name-only", ref], cwd=str(root), capture_output=True, text=True, check=True
        ).stdout.splitlines()
    )


class TestOneSurfaceOneFileSet:
    """The cell leg 1659 asked for: the two walks agree, and the counts ride any failure."""

    def test_disk_and_ref_surfaces_are_the_same_file_set_at_a_ref(self, tmp_path):
        root = _scratch_repo(tmp_path)
        disk = _names(pre_tag_scrub.worktree_items(root))
        ref = _ref_names(root, "HEAD")
        assert disk == ref, (
            f"the two walks read different trees at {root}: disk reads {len(disk)} files, the ref "
            f"reads {len(ref)}; only in disk {sorted(disk - ref)}, only in ref {sorted(ref - disk)} — "
            "one owner rule must not live in two surface definitions"
        )
        rc, output = pre_tag_scrub.run("pre-tag", root, ref="HEAD")
        assert rc == 1, f"a root installer script holding the rfc1918 fixture read clean at pre-tag:\n{output[:400]}"
        assert "install-thing.sh" in output, output[:400]

    def test_the_live_repository_agrees_at_its_own_head(self):
        """The same assertion on the real tree, where a residual is legitimate — and named.

        The disk walk reads the working tree, which on any build box carries generated output no
        ref holds (`executor.egg-info`) and a lane's own file before its first commit. So the claim
        has two halves: the ref misses NOTHING a tracked file the disk reads — that direction is
        F-1659-a — and the residual it does leave is confirmed, path by path and with a second
        instrument (`git cat-file -e`, not my own parsing of `ls-tree`), to be genuinely absent from
        the ref. Both counts print in the failure.
        """
        head = self._head()
        disk = _names(pre_tag_scrub.worktree_items(_REPO_ROOT))
        ref = _ref_names(_REPO_ROOT, head)
        untracked = disk - _tracked(_REPO_ROOT, head)
        assert not (disk - ref) - untracked, (
            f"at {head} the ref walk skips {sorted((disk - ref) - untracked)} — a tracked file the disk "
            f"reads and the ref does not, which is F-1659-a (disk {len(disk)} files, ref {len(ref)})"
        )
        assert (
            ref - disk == set()
        ), f"the ref admits files the disk walk does not read: {sorted(ref - disk)} (disk {len(disk)}, ref {len(ref)})"
        held = [
            rel
            for rel in sorted(untracked)
            if subprocess.run(
                ["git", "cat-file", "-e", f"{head}:{rel}"], cwd=str(_REPO_ROOT), capture_output=True, check=False
            ).returncode
            == 0
        ]
        assert not held, f"the {len(untracked)}-file residual named a path the ref DOES hold: {held[:6]}"

    def test_every_tracked_root_script_is_in_both_surfaces_at_once(self):
        """The root `*.sh`/`*.ps1` installer scripts a customer receives, named from the ref.

        Read from the ref's own listing rather than asserted as a number, so the cell cannot rot
        when a script lands or retires — but it still refuses if any one of them sits in one
        surface and not the other, which is the exact shape F-1659-a had.
        """
        head = self._head()
        listed = _tracked(_REPO_ROOT, head)
        scripts = {n for n in listed if "/" not in n and n.endswith((".sh", ".ps1"))}
        assert scripts, f"no tracked root installer script at {head} — the census this cell reads is gone"
        disk = _names(pre_tag_scrub.worktree_items(_REPO_ROOT))
        ref = _ref_names(_REPO_ROOT, head)
        assert scripts <= ref and scripts <= disk, (
            f"of {len(scripts)} tracked root scripts, missing from the ref walk {sorted(scripts - ref)} "
            f"and from the disk walk {sorted(scripts - disk)} at {head}"
        )

    @staticmethod
    def _head() -> str:
        return subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=str(_REPO_ROOT), capture_output=True, text=True, check=True
        ).stdout.strip()[:10]

    def test_an_untracked_root_script_is_still_not_read_at_pre_tag(self, tmp_path):
        """Paired negative: the stage judges a REF, so an unstaged script cannot flatter it —
        and the disk stages still see it, which is the other half of the same rule."""
        root = _scratch_repo(tmp_path, track_root_script=False)
        ref_rc, ref_out = pre_tag_scrub.run("pre-tag", root, ref="HEAD")
        assert ref_rc == 0, f"the ref face read a file the ref does not hold:\n{ref_out[:400]}"
        assert "install-thing.sh" not in ref_out, ref_out[:400]
        disk_rc, disk_out = pre_tag_scrub.run("scan", root)
        assert disk_rc == 1, f"the disk face went blind to the same bytes: {disk_out[:300]}"
        assert "install-thing.sh" in disk_out, disk_out[:300]


class TestNothingElseMoved:
    """The other rules of `_in_surface()` are intact, and the census is the same census."""

    @pytest.mark.parametrize(
        "rel, want",
        [
            ("README.md", True),
            ("install-venya-core.sh", True),
            ("install-venya-cli.ps1", True),
            ("docs/installation.md", True),
            ("packages/server/src/server/app.py", True),
            ("scripts/pre_tag_scrub.py", True),
            (".shipped-refs-baseline", False),
            ("uv.lock", False),
            ("Cargo.lock", False),
            ("notes.txt", False),
            ("Makefile", False),
            ("target/thing.md", False),
            ("build/thing.md", False),
            (".venv/lib.md", False),
            ("node_modules/x.md", False),
            ("docs/build/page.md", False),
            ("packages/docs/notes.txt.md.md", True),
        ],
    )
    def test_the_surface_rule_by_path(self, rel, want):
        assert pre_tag_scrub._in_surface(rel) is want, rel

    def test_a_glob_in_the_shared_tuple_is_admitted_not_a_second_list(self):
        """The fix reads `private_literals`' tuple; this cell refuses a restatement of it."""
        for glob in private_literals.BUNDLE_SCAN_ROOT_GLOBS:
            name = "x" + glob[1:]  # "*.md" -> "x.md"
            assert pre_tag_scrub._in_surface(name) is True, f"{glob} is in the shared tuple but not in the ref face"

    def test_this_own_file_carries_no_literal_of_the_class_it_tests(self):
        """The guard reads this file, so this file must not name the token.

        Found by the guard at the first run of this leg, on its own face: a test that types an
        address to prove an address is refused fails the refusal it demonstrates, and then every
        pre-commit cell on the box reddens for a reason about the test. The vocabulary bearer is
        excluded by name and a test is not, so the fixture is imported and this cell keeps it that
        way.
        """
        text = Path(__file__).read_text()
        assert pre_tag_scrub.scan_offenders(Path(__file__).name, text, {}) == [], (
            "this test file holds a private identifier of its own; import "
            "private_literals.DETECTION_FIXTURES instead of typing the token"
        )

    def test_no_test_file_re_imposes_the_surface_rule_it_is_testing(self):
        """DoD item 3, machine-checked: the suite must not be the escape hatch.

        The finding was that a production-only fix left this guard's own suite green over the same
        blind spot, because a test helper AND-ed `rel.endswith(".md")` onto `_in_surface()`. This
        cell greps the executor test directory for that shape — a `.md` term applied to the surface
        predicate outside the production file — so the next lane cannot reintroduce it quietly.
        The enumeration is derived from the directory rather than from a list of names: the first
        version named three files while the directory holds many more, and a fourth guard file could
        re-impose the rule outside its own reach (F-1669-b). It is a grep and it says so; the paired
        negative below proves the grep can see the shape.
        """
        shape = re.compile(r"_in_surface\([^)]*\)\s*and\s*[^\n]*endswith\(\"\.md\"\)")
        tests_dir = _REPO_ROOT / "packages" / "executor" / "tests"
        walked = sorted(tests_dir.glob("test_*.py"))
        offenders = [path.name for path in walked if shape.search(path.read_text())]
        assert offenders == [], (
            f"{offenders} re-applies the .md term onto the surface predicate it judges "
            f"({len(walked)} test files walked under {tests_dir})"
        )
        # The control is BUILT rather than written out, because a grep for a shape also matches the
        # line that quotes it — the same reason `.githooks/forbidden-strings.hex` is hex-encoded and
        # `check_attributions.sh` writes its patterns so they cannot match their own source.
        quoted = "return pre_tag_scrub._in_surface(rel) " + 'and rel.endswith(".md")'
        assert shape.search(quoted), "the grep above is decoration if it cannot see the shape it forbids"

    def test_the_markdown_only_shape_is_no_longer_the_surface_rule(self):
        """The 565 census loop still filters `.md`, and that is its subject, not the surface.

        It is worth stating which of the two filters does the work, because the census number would
        move on its own if the class scope moved: `unreachable-issue-ref` is `SHIPPED_MD_ONLY`, so a
        root script is out of that class by scope whatever the surface says, and it is the surface
        that decides whether the file is read at all. Both halves are asserted here, so a later lane
        cannot infer "the scripts are invisible" from a census figure that never counted cites.
        """
        for name in ("install-venya-core.sh", "install-venya-cli.ps1"):
            assert pre_tag_scrub._in_surface(name) is True, f"{name} is still not in the ref surface"
            assert private_literals.in_scope("unreachable-issue-ref", name) is False, name
            assert private_literals.in_scope("rfc1918-address", name) is True, (
                f"{name} is in the surface but the address class no longer reaches it — the guard would "
                "read the installer and refuse to judge it"
            )

    def test_markdown_pages_in_a_scoped_class_are_still_the_only_census_face(self, tmp_path):
        """`unreachable-issue-ref` is `SHIPPED_MD_ONLY`: a `.sh` now read by the walk adds no
        census line, so widening the surface does not widen the grandfather it tolerates."""
        cite = "the ceiling was ruled in (#565) before the release.\n"
        root = _scratch_repo(tmp_path)
        (root / "install-thing.sh").write_text(cite)
        (root / "docs" / "page.md").write_text(cite)
        disk = pre_tag_scrub.worktree_items(root)
        lines, files, clines, cfiles = pre_tag_scrub._census(disk)
        assert (lines, files) == (1, 1), f"the class counted {lines} across {files} file(s), not 1 across 1: {disk[:4]}"
        assert (clines, cfiles) == (1, 1), f"the census counted {clines} across {cfiles} file(s), not 1 across 1"

    def test_the_empty_surface_refusal_names_the_globs_it_reads(self, tmp_path):
        """The sentence a stuck operator reads must name the surface that was actually walked."""
        empty = tmp_path / "nothing"
        empty.mkdir()
        rc, output = pre_tag_scrub.run("scan", empty)
        assert rc == 1, output[:200]
        assert (
            "*.sh" in output and "*.ps1" in output
        ), f"the empty-surface message still promises only the Markdown half: {output[:400]}"
