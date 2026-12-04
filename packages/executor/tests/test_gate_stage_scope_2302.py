# Copyright (c) (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#882 — the two artifact classes are SCHEDULED, not dropped (#R-3257).

``serve-origin`` and ``overlay-network`` judge a release artifact. They do not judge a working
tree, because a per-commit hook pays for every class on every line of the tree forever, for
every seat, and the two together catch five lines tree-wide. Measured best-of-3 on one
848-file / 302,953-line corpus: ten classes 4.13 s, eight 3.43 s, against a hook ceiling of
4.0 s. So they run where an artifact is gated — ``pre-tag``, ``--stage scan``, ``--bundle`` —
and the hook keeps its budget.

A deferral is only safe if it is provably a scheduling change, and that is what this file is
for. Every cell runs BOTH halves: the fixture is silent at the deferring stage and refuses at
the artifact faces, and the classes that were always there refuse everywhere. A gate that lost
coverage quietly would pass every one of those cells by being broken in the other direction, so
the pre-existing class is the control.

Fixtures are imported from ``scripts/private_literals.py`` and never typed here: this file is
not a vocabulary bearer, and a refused token written in it would redden the tree-wide cell in
``test_installer_no_private_literals.py``, which reads this directory.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[3]

sys.path.insert(0, str(_REPO_ROOT / "scripts"))
import pre_tag_scrub
import private_literals

from tests.test_release_artifact_bundle_scan_2300 import ARCHIVE_NAME, _bundle, _clean_files, _src_tree

#: The three fixtures this leg's cells run, by class.
WILDCARD_FIXTURE = private_literals.DETECTION_FIXTURES["serve-origin"] + "\n"
NETWORK_FIXTURE = private_literals.DETECTION_FIXTURES["overlay-network"] + "\n"
ADDRESS_FIXTURE = private_literals.DETECTION_FIXTURES["rfc1918-address"] + "\n"


def _fixture_repo(tmp_path: Path, files: dict[str, str]) -> Path:
    """A committed fixture repository, so ``--stage pre-tag`` has a ref to judge.

    Local identity is set repo-local and never ``--global`` (a global identity is a host change),
    and no hook is skipped: the venue's identity guard runs on this commit like every other.
    """
    root = _src_tree(tmp_path, files)
    for args in (
        ["git", "init", "-q"],
        ["git", "config", "--local", "user.name", "Tabith LLC"],
        ["git", "config", "--local", "user.email", "info@tabith.com"],
        ["git", "add", "-A"],
        ["git", "commit", "-q", "-m", "fixture (refs #882)"],
    ):
        proc = subprocess.run(args, cwd=str(root), capture_output=True, text=True, check=False, timeout=180)
        assert proc.returncode == 0, f"{args[0]} {args[1]} failed: {proc.stdout}{proc.stderr}"
    return root


class TestTheStageTableIsOneTable:
    """One authority in ``private_literals``, read by import. A per-call-site list of names is
    the #689 shape: a rule written in one place and applied in another, free to disagree."""

    def test_both_consumers_hold_the_same_function_object(self):
        assert (
            pre_tag_scrub.classes_for is private_literals.classes_for
        ), "the guard holds its own copy of the stage table — two vocabularies for one rule"
        assert pre_tag_scrub.scan_offenders is private_literals.scan_offenders
        assert pre_tag_scrub.deferred_classes is private_literals.deferred_classes

    def test_no_consumer_builds_its_own_set_of_names(self):
        """The guard names no class and builds no subset: it asks the vocabulary for the stage's
        table and nothing else. The interlock names the two only to PICK their fixtures, which is
        a different act from deciding what a stage judges."""
        guard = (_REPO_ROOT / "scripts" / "pre_tag_scrub.py").read_text()
        for name in sorted(private_literals.RELEASE_ONLY_CLASSES):
            assert f'"{name}"' not in guard, f"the guard names {name} — the stage table has a second copy"
        assert "classes_for(" in guard, "the guard stopped asking the vocabulary for the stage's table"
        interlock = (
            _REPO_ROOT / "packages" / "executor" / "tests" / "test_installer_no_private_literals.py"
        ).read_text()
        for name in sorted(private_literals.RELEASE_ONLY_CLASSES):
            # Every line naming the class is picking its fixture or asserting it fired. A line
            # doing either of those with the name is not a scan set; a set literal would be.
            for line in interlock.splitlines():
                if f'"{name}"' in line:
                    assert (
                        "DETECTION_FIXTURES[" in line or "_class_of(" in line
                    ), f"the interlock mentions {name} outside a fixture pick or a fired-class assert: {line.strip()}"

    def test_the_tables_are_what_the_docstring_claims(self):
        whole = set(private_literals.PRIVATE_CLASSES)
        hook = set(private_literals.classes_for("pre-commit"))
        assert hook == whole - private_literals.RELEASE_ONLY_CLASSES
        assert private_literals.RELEASE_ONLY_CLASSES <= whole, "a deferred class is not in the table"
        # Every stage that gates an artifact keeps the whole table — nothing else may shrink.
        for stage in sorted(private_literals.ARTIFACT_STAGES):
            assert set(private_literals.classes_for(stage)) == whole, f"{stage} lost a class"
        # Object identity at an artifact face: the guard is handed the module's own table.
        assert private_literals.classes_for("pre-tag") is private_literals.PRIVATE_CLASSES

    def test_the_verdict_states_the_classes_it_actually_judged(self, tmp_path):
        """A shorter count is honest only beside the sentence saying which classes live elsewhere."""
        root = _src_tree(tmp_path, _clean_files())
        _rc, hook = pre_tag_scrub.run("pre-commit", root)
        _rc, artifact = pre_tag_scrub.run("scan", root)
        assert f"({len(private_literals.classes_for('pre-commit'))} classes)" in hook
        assert f"({len(private_literals.PRIVATE_CLASSES)} classes)" in artifact
        deferred = ", ".join(private_literals.deferred_classes("pre-commit"))
        assert deferred in hook, "the deferring stage did not name what it deferred"
        assert private_literals.deferred_classes("scan") == (), "the artifact face defers something"
        assert deferred not in artifact


class TestTheDeferralIsSchedulingNotCoverage:
    """Each fixture runs at every face. The two deferred classes are silent ONLY at the hook;
    the pre-existing address class is the control and refuses everywhere."""

    @pytest.mark.parametrize("fixture,name", ((WILDCARD_FIXTURE, "serve-origin"), (NETWORK_FIXTURE, "overlay-network")))
    def test_the_two_faces_refuse_what_the_hook_defers(self, tmp_path, fixture, name):
        clean = _clean_files()
        planted = {**clean, "packages/core/serve.py": fixture}

        _rc, hook = pre_tag_scrub.run("pre-commit", _src_tree(tmp_path / "hook", clean))
        assert hook.count("OK:") == 1, f"{name} reddened the hook — the deferral did not take: {hook[:300]!r}"

        repo = _fixture_repo(tmp_path / "tag", planted)
        _rc, tagged = pre_tag_scrub.run("pre-tag", repo, ref="HEAD")
        assert tagged.count(name) >= 1, f"{name} did not refuse at pre-tag: {tagged[:300]!r}"

        _rc, scanned = pre_tag_scrub.run("scan", _src_tree(tmp_path / "scan", planted))
        assert scanned.count(name) >= 1, f"{name} did not refuse at --stage scan: {scanned[:300]!r}"

        archive = _bundle(tmp_path / "bundle", planted)
        _rc, bundled = pre_tag_scrub.run("scan", tmp_path / "bundle", bundles=[str(archive)])
        assert bundled.count(name) >= 1, f"{name} did not refuse at --bundle: {bundled[:300]!r}"
        assert f"{ARCHIVE_NAME}/packages/core/serve.py:" in bundled

    def test_the_pre_existing_address_class_refuses_at_every_face(self, tmp_path):
        """The control. If this ever goes green at the hook, the deferral has swallowed the
        classes that were always there and every cell above is measuring the wrong thing."""
        clean = _clean_files()
        planted = {**clean, "packages/core/allowlist.py": ADDRESS_FIXTURE}
        _rc, hook = pre_tag_scrub.run("pre-commit", _src_tree(tmp_path / "hook", planted))
        assert "rfc1918-address" in hook, f"the address class went quiet at the hook: {hook[:300]!r}"
        repo = _fixture_repo(tmp_path / "tag", planted)
        _rc, tagged = pre_tag_scrub.run("pre-tag", repo, ref="HEAD")
        assert "rfc1918-address" in tagged

    def test_a_clean_tree_passes_at_every_face(self, tmp_path):
        clean = _clean_files()
        _rc, hook = pre_tag_scrub.run("pre-commit", _src_tree(tmp_path / "hook", clean))
        assert hook.startswith("OK:"), hook[:300]
        repo = _fixture_repo(tmp_path / "tag", clean)
        _rc, tagged = pre_tag_scrub.run("pre-tag", repo, ref="HEAD")
        assert tagged.startswith("OK:"), tagged[:300]
        archive = _bundle(tmp_path / "bundle", clean)
        _rc, bundled = pre_tag_scrub.run("scan", tmp_path / "bundle", bundles=[str(archive)])
        assert bundled.startswith("OK:"), bundled[:300]

    def test_the_deferred_classes_still_redden_the_vocabulary_itself(self):
        """The pytest interlock judges the WHOLE rule, so a class the hook defers is still a
        class the suite enforces: one table, two views, and neither view is a second rule."""
        for fixture, name in ((WILDCARD_FIXTURE, "serve-origin"), (NETWORK_FIXTURE, "overlay-network")):
            classes = [
                cls for cls, _n, _l in private_literals.offending_lines(fixture, private_literals.MD_SCOPE_PROBE)
            ]
            assert name in classes, f"{name} no longer reddens the rule itself"
            assert name not in {
                cls
                for cls, _n, _l in private_literals.offending_lines(
                    fixture, None, private_literals.classes_for("pre-commit")
                )
            }
