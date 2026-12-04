# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#882 — the release-artifact face: an archive is unpacked and judged by the SAME rule.

Two holes this file closes, both measured rather than assumed.

**The bundle half.** A release bundle is the file a customer fetches, and in the alpha-era
releases the large majority of the measured internal-address literals sat INSIDE the
tarballs. The guard reads a tree or a git ref; neither opens an archive, so the artifact
itself was never scanned. ``--bundle`` unpacks each named archive into a scratch directory
the process owns and runs the existing walk over its members.

**The silent loopback count.** ``127.0.0.0/8`` is not a private identifier this rule
refuses, and deciding that it should be is not this leg's call. What a reviewer cannot do
is infer it: a green run that says nothing about loopback looks identical to a tree with no
loopback in it. The count now prints on every verdict and refuses nothing.

Every fixture is IMPORTED from ``scripts/private_literals.py`` and never typed here. This
file is not a vocabulary bearer, so a refused token written in it would redden the
tree-wide cell in ``test_installer_no_private_literals.py`` — which reads this directory.
"""

from __future__ import annotations

import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[3]
_SCRIPT = _REPO_ROOT / "scripts" / "pre_tag_scrub.py"

sys.path.insert(0, str(_REPO_ROOT / "scripts"))
import pre_tag_scrub
import private_literals

#: One fixture per class the leg added or widened, drawn from the vocabulary module.
PLANTED = (
    private_literals.DETECTION_FIXTURES["serve-origin"]
    + "\n"
    + private_literals.DETECTION_FIXTURES["overlay-network"]
    + "\n"
    + private_literals.DETECTION_FIXTURES["rfc1918-address"]
    + "\n"
)

#: Loopback and nothing else — the fixture that must PASS and still print a count.
LOOPBACK_ONLY = "the service listens on 127.0.0.1\nthe resolver answers on 127.0.0.53\n"

ARCHIVE_NAME = "venya-fixture-install.tar.gz"


def _clean_files(per_root: int = 80) -> dict[str, str]:
    """Clean members, numerous enough to clear the anti-vacuous floor without lowering it.

    The floor is a real refusal, so a fixture that wants a PASS verdict has to be honest
    about size — building the members here is the point, exactly as
    ``test_pre_tag_scrub_702.py::_big_clean_tree`` does for the tree face.
    """
    return {
        f"{root}/keep_{i}.py": "nothing private here\n"
        for root in pre_tag_scrub.SHIPPED_SURFACE[0]
        for i in range(per_root)
    }


def _src_tree(tmp_path: Path, files: dict[str, str], root_doc: bool = True) -> Path:
    """A repo-shaped tree: the bundle's top levels (created even when a cell leaves them empty,
    so no cell can pass by missing a root), a root document, and ``files`` on top.

    ``root_doc=False`` builds the one shape the surface walk reads NOTHING from, which is the
    empty-surface refusal's fixture: an archive is not a clean artifact because it held no
    shipped text, it is an unread one."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / "src"
    for rel_root in pre_tag_scrub.SHIPPED_SURFACE[0]:
        (src / rel_root).mkdir(parents=True, exist_ok=True)
    if root_doc:
        (src / "README.md").write_text("nothing private here\n")
    for rel, text in files.items():
        path = src / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return src


def _bundle(tmp_path: Path, files: dict[str, str], name: str = ARCHIVE_NAME, root_doc: bool = True) -> Path:
    """Pack ``files`` into a tarball shaped like the served one: members under ``./``."""
    tmp_path.mkdir(parents=True, exist_ok=True)  # before tarfile.open, which would not create it
    archive = tmp_path / name
    with tarfile.open(archive, "w:gz") as handle:
        handle.add(_src_tree(tmp_path, files, root_doc), arcname=".")
    return archive


def _run(archive: Path, tmp_path: Path) -> tuple[int, str]:
    return pre_tag_scrub.run("scan", tmp_path, bundles=[str(archive)])


class TestTheBundleFace:
    """The archive is unpacked, walked with the one vocabulary, and judged like a tree."""

    def test_a_planted_member_refuses_and_names_the_class_and_the_member(self, tmp_path):
        archive = _bundle(tmp_path, {**_clean_files(), "packages/core/serve.py": PLANTED})
        rc, output = _run(archive, tmp_path)
        assert rc == 1, f"a planted member passed: {output[:300]!r}"
        for cls in ("serve-origin", "overlay-network", "rfc1918-address"):
            assert cls in output, f"the refusal did not name {cls}: {output[:300]!r}"
        # The member path carries its bundle's name, so an operator knows WHICH artifact to fix.
        assert f"{ARCHIVE_NAME}/packages/core/serve.py:1" in output, output[:400]
        # And the operator detail: the span that fired, not the line around it.
        assert "-> " in output, "the refusal printed no matched span"

    def test_a_clean_bundle_passes(self, tmp_path):
        archive = _bundle(tmp_path, _clean_files())
        rc, output = _run(archive, tmp_path)
        assert rc == 0, output[:400]
        assert ARCHIVE_NAME in output, "the verdict did not say what it scanned"

    def test_an_archive_with_no_members_refuses(self, tmp_path):
        """The empty-surface law, on the artifact face: nothing read is a broken guard."""
        archive = tmp_path / "empty.tar.gz"
        with tarfile.open(archive, "w:gz"):
            pass
        rc, output = _run(archive, tmp_path)
        assert rc == 1 and "ZERO members" in output, output[:300]

    def test_an_archive_with_nothing_on_the_surface_refuses(self, tmp_path):
        """Paired negative for the surface itself: an archive holding only generated output is
        not a clean artifact, it is an unread one — and the verdict says how much it read."""
        archive = _bundle(tmp_path, {"node_modules/thing.js": "module.exports = {}\n"}, root_doc=False)
        rc, output = _run(archive, tmp_path)
        assert rc == 1 and "ZERO files" in output, output[:300]

    def test_an_archive_of_generated_output_refuses_at_the_floor(self, tmp_path):
        """The same shape WITH the root document: one file read, and the floor refuses it
        rather than the run passing on a surface of one."""
        archive = _bundle(tmp_path, {"node_modules/thing.js": "module.exports = {}\n"})
        rc, output = _run(archive, tmp_path)
        assert rc == 1 and "below the" in output, output[:300]

    def test_the_exclusion_table_is_the_same_one(self, tmp_path):
        """The bundle face inherits the tree's exclusions and adds no second rule: a planted
        file inside generated output is not read, and the same name OUTSIDE it still is."""
        archive = _bundle(
            tmp_path,
            {
                **_clean_files(),
                "packages/core/__pycache__/serve.py": PLANTED,
                "packages/core/serve.py": PLANTED,
            },
        )
        rc, output = _run(archive, tmp_path)
        assert rc == 1
        assert f"{ARCHIVE_NAME}/packages/core/serve.py:" in output
        assert (
            f"{ARCHIVE_NAME}/packages/core/__pycache__/serve.py:" not in output
        ), "generated output was scanned — the bundle face grew its own exclusion table"

    def test_the_archive_is_judged_by_its_own_baseline(self, tmp_path):
        """A bundle ships its own ``.shipped-refs-baseline``. Without it every covered cite in
        the artifact reads as a fresh disclosure; with it the same artifact passes. Both
        halves, because a face that ignored the file would look identical to one that read it
        and found nothing.

        The baseline rides IN the archive — it is a member, written through ``files`` before
        packing, never dropped into an unpacked tree afterwards."""
        page = "the shape was ruled in (#565) and shipped in the beta3 notes\n"
        members = {**_clean_files(), "docs/page.md": page}

        without = _bundle(tmp_path / "without", members, name="nobaseline.tar.gz")
        rc, output = _run(without, tmp_path / "without")
        assert rc == 1 and "unreachable-issue-ref" in output, output[:300]

        with_baseline = _bundle(
            tmp_path / "with",
            {**members, private_literals.SHIPPED_REFS_BASELINE: '{"results": {"docs/page.md": 1}}\n'},
            name="withbaseline.tar.gz",
        )
        rc, output = _run(with_baseline, tmp_path / "with")
        assert rc == 0, output[:400]


class TestScratchDirectory:
    """The archive is unpacked into a directory this process owns — and that directory does
    not outlive the run, on the passing path, the refusing path, or an exception."""

    def test_extraction_lands_in_a_scratch_directory_of_this_process(self, tmp_path, monkeypatch):
        seen: list[Path] = []
        real = pre_tag_scrub.bundle_members

        def spy(archive: Path, dest: Path) -> int:
            seen.append(dest)
            assert dest.is_dir(), "the archive was not unpacked into a directory"
            assert dest.parent.name.startswith(pre_tag_scrub.BUNDLE_SCRATCH_PREFIX), dest.parent
            return real(archive, dest)

        monkeypatch.setattr(pre_tag_scrub, "bundle_members", spy)
        _run(_bundle(tmp_path, {**_clean_files(), "packages/core/serve.py": PLANTED}), tmp_path)
        assert seen, "bundle_members never ran — the cell proved nothing"

    @pytest.mark.parametrize("case", ("clean", "planted", "empty"))
    def test_no_scratch_directory_outlives_the_run(self, tmp_path, case):
        root = tempfile.gettempdir()
        before = set(Path(root).glob(pre_tag_scrub.BUNDLE_SCRATCH_PREFIX + "*"))
        if case == "clean":
            archive = _bundle(tmp_path, _clean_files())
        elif case == "planted":
            archive = _bundle(tmp_path, {**_clean_files(), "packages/core/serve.py": PLANTED})
        else:
            archive = tmp_path / "empty.tar.gz"
            with tarfile.open(archive, "w:gz"):
                pass
        _run(archive, tmp_path)
        after = set(Path(root).glob(pre_tag_scrub.BUNDLE_SCRATCH_PREFIX + "*"))
        assert after == before, f"a scratch directory survived the run: {sorted(after - before)}"

    def test_a_missing_archive_refuses_rather_than_skipping(self, tmp_path):
        rc, output = pre_tag_scrub.run("scan", tmp_path, bundles=[str(tmp_path / "absent.tar.gz")])
        assert rc == 1 and "not a readable file" in output, output[:300]


class TestLoopbackIsCountedNotRefused:
    """``127.0.0.0/8`` is allowed and is not this rule's to forbid. A green run that never
    mentions it cannot be told apart from a tree with none in it, so the number prints."""

    def test_a_loopback_only_member_passes_and_still_prints_the_count(self, tmp_path):
        archive = _bundle(tmp_path, {**_clean_files(), "packages/core/bind.py": LOOPBACK_ONLY})
        rc, output = _run(archive, tmp_path)
        assert rc == 0, f"loopback refused — this leg did not make it a class: {output[:300]!r}"
        assert "Loopback: 2 lines across 1 file(s)" in output, output[:400]
        assert "not a hit class" in output

    def test_loopback_beside_a_private_address_refuses_on_the_address_and_still_counts(self, tmp_path):
        fixture = LOOPBACK_ONLY + private_literals.DETECTION_FIXTURES["rfc1918-address"] + "\n"
        archive = _bundle(tmp_path, {**_clean_files(), "packages/core/bind.py": fixture})
        rc, output = _run(archive, tmp_path)
        assert rc == 1 and "rfc1918-address" in output, output[:300]
        assert "Loopback: 2 lines across 1 file(s)" in output, (
            "the count vanished on the failing verdict — a refusal is exactly when a reviewer "
            "wants to see what the run tolerated"
        )

    def test_the_count_prints_on_the_tree_face_too(self, tmp_path):
        """Not a bundle-only line: every stage carries it, so no invocation escapes it."""
        root = _src_tree(tmp_path, {**_clean_files(), "packages/core/bind.py": LOOPBACK_ONLY})
        rc, output = pre_tag_scrub.run("scan", root)
        assert rc == 0, output[:300]
        assert "Loopback: 2 lines across 1 file(s)" in output, output[:400]


class TestTheDocumentedFlag:
    """The docstring advertised ``--root``; argparse has always defined ``--repo``. The
    sentence is corrected rather than the flag added — a second spelling of one flag is its
    own drift, and it is not this leg's call."""

    def test_the_docstring_names_the_flag_argparse_defines(self):
        assert "--repo DIR" in (pre_tag_scrub.__doc__ or ""), "the docstring no longer names --repo"
        assert "--root DIR" not in (pre_tag_scrub.__doc__ or ""), "the docstring re-advertises --root"

    def test_the_documented_lie_still_exits_two(self):
        proc = subprocess.run(
            [sys.executable, str(_SCRIPT), "--stage", "scan", "--root", "/tmp"],
            cwd=str(_REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 2, proc.stdout + proc.stderr
        assert "unrecognized arguments" in proc.stderr

    def test_the_real_flag_is_accepted(self):
        proc = subprocess.run(
            [sys.executable, str(_SCRIPT), "--stage", "scan", "--repo", str(_REPO_ROOT / "scripts")],
            cwd=str(_REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        assert "--repo" not in proc.stderr, proc.stderr
        assert proc.returncode in (0, 1), "a flag argparse does not know exits 2, and this one is known"


class TestNoRepositoryNeeded:
    """A staging directory is not a git repository, and an artifact is often unpacked in one.
    The face must not ask for a repo it does not need."""

    def test_the_bundle_face_runs_outside_a_repository(self, tmp_path):
        outside = tmp_path / "staging"
        outside.mkdir()
        probe = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            cwd=str(outside),
            capture_output=True,
            text=True,
            check=False,
        )
        assert probe.returncode != 0, (
            f"the fixture directory is inside a git repository ({probe.stdout.strip()}), so this "
            "cell would prove nothing about the no-repo path"
        )
        archive = _bundle(tmp_path, {**_clean_files(), "packages/core/serve.py": PLANTED})
        proc = subprocess.run(
            [sys.executable, str(_SCRIPT), "--stage", "scan", "--bundle", str(archive)],
            cwd=str(outside),
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 1, proc.stdout + proc.stderr
        assert "serve-origin" in proc.stdout, proc.stdout + proc.stderr
        assert "not inside a git repository" not in proc.stderr, proc.stderr
