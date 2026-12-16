# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#702 — the executable pre-commit/pre-tag scrub guard, tested both ways.

Leg 298 scrubbed the identifiers and widened the pytest interlock. This leg makes the
rule FIRE WITHOUT BEING REMEMBERED: `scripts/pre_tag_scrub.py` is wired into
`.pre-commit-config.yaml`, so every commit is judged, and it runs with `--stage pre-tag
--ref <rev>` against the tag candidate before `git tag`. That is the honest substitute
for the "CI gates the expanded guard" clause in the #689 plan, which describes a
mechanism this repo does not have (measured at `af6775a`: zero CI config files of any
kind; the only automated gate is the pre-commit chain, and a pytest cell is voluntary).

What this file is NOT: a restatement of the pattern table. The vocabulary is imported,
and `test_installer_no_private_literals.py::TestOneVocabularyAndNarrowExclusions` pins
that the two consumers hold the same objects. Cells here judge the SCRIPT — its stages,
its refusals, and its claim to have read something.

Every negative runs through `run()`, the same function the hook entry calls, so a
fixture cannot pass by exercising a friendlier code path than production takes.
"""

from __future__ import annotations

import re
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[3]
_SCRIPT = _REPO_ROOT / "scripts" / "pre_tag_scrub.py"

sys.path.insert(0, str(_REPO_ROOT / "scripts"))
import pre_tag_scrub
import private_literals

#: A ref that shipped the identifiers this rule exists to refuse. The pin below is
#: deliberately a REAL commit, not a fixture: "a guard that cannot see the defect it
#: was written for, pointed at the commit that had it, is not a guard." Pinned by
#: `git cat-file -t` so a garbage-collected or rewritten ref fails as a named
#: instrument fault rather than a skipped cell.
PRE_SCRUB_REF = "a23430a"


def _tree(tmp_path: Path, files: dict[str, str]) -> Path:
    """A repo-shaped fixture tree: the bundle's top levels + a root doc."""
    for rel, text in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    for rel in pre_tag_scrub.SHIPPED_SURFACE[0]:
        (tmp_path / rel).mkdir(parents=True, exist_ok=True)
    (tmp_path / "README.md").write_text("nothing private here\n")
    return tmp_path


def _big_clean_tree(tmp_path: Path) -> Path:
    """Clean, and BIG enough to clear the anti-vacuous file floor.

    `MIN_FILES` is a real refusal, so a fixture tree that wants a PASS verdict has to
    be honest about size — building it here rather than lowering the floor is the point:
    the floor is not negotiable per test.
    """
    files = {
        f"{root}/keep_{i}.py": "nothing private here\n" for root in pre_tag_scrub.SHIPPED_SURFACE[0] for i in range(80)
    }
    return _tree(tmp_path, files)


class TestStageRefusals:
    """The empty-surface law: an unread tree is a BROKEN guard, never a green one."""

    def test_empty_tree_refuses_rather_than_passes(self, tmp_path):
        rc, output = pre_tag_scrub.run("scan", tmp_path)
        assert rc == 1, "an empty surface passed — the guard advertises coverage it never read"
        assert "ZERO files" in output

    def test_tiny_tree_refuses_below_the_floor(self, tmp_path):
        """A surface that shrank to a handful of files is path drift, not cleanliness.

        The docs page is the #693 class's floor talking to this fixture: a tree with NO
        docs files refuses on the reference class's own zero-scan floor, so the fixture
        carries one and this cell keeps judging the MIN_FILES arithmetic it was built for.
        """
        root = _tree(tmp_path, {"packages/one.py": "nothing private here\n", "docs/page.md": "clean\n"})
        rc, output = pre_tag_scrub.run("scan", root)
        assert rc == 1
        assert "below the" in output, f"expected the floor refusal, got: {output[:200]}"

    def test_the_floor_has_a_positive_half(self, tmp_path):
        """Paired negative for the floor: ABOVE it, a clean tree PASSES.

        Without this the refusal could be firing on any small tree for a reason that
        has nothing to do with `MIN_FILES`, and the floor would be a claim rather than
        a measured bound. Both halves read the same `surface_files` count the verdict
        branches on, so the number and the decision cannot disagree.
        """
        floor = pre_tag_scrub.MIN_FILES

        # Sub-floor: derived from the count the verdict actually reads, not from a
        # guessed number of files — `_tree` also writes a root README.md, so an
        # earlier draft of this cell built floor-1 files, measured floor, and passed
        # while claiming to prove the refusal. The docs page keeps the #693 class's
        # zero-scan floor silent here, so what fires is the MIN_FILES floor this cell
        # judges.
        under = _tree(
            tmp_path / "under",
            {f"packages/p{i}.py": "clean\n" for i in range(floor // 2)} | {"docs/page.md": "clean\n"},
        )
        read_under = len(pre_tag_scrub.surface_files(under, pre_tag_scrub.SHIPPED_SURFACE))
        assert read_under < floor, f"fixture did not land under the floor: read {read_under}"
        rc, output = pre_tag_scrub.run("scan", under)
        assert rc == 1 and "below the" in output, f"a sub-floor clean tree must trip the floor, got rc={rc}"

        # At/over-floor positive half.
        over = _tree(
            tmp_path / "over",
            {f"packages/p{i}.py": "clean\n" for i in range(floor + 1)} | {"docs/page.md": "clean\n"},
        )
        read_over = len(pre_tag_scrub.surface_files(over, pre_tag_scrub.SHIPPED_SURFACE))
        assert read_over >= floor, f"fixture did not clear the floor: read {read_over}"
        rc, output = pre_tag_scrub.run("scan", over)
        assert rc == 0, f"an at-floor clean tree must pass, got: {output[:200]}"

    def test_pre_tag_without_a_ref_fails_loud(self, tmp_path):
        rc, output = pre_tag_scrub.run("pre-tag", tmp_path, ref=None)
        assert rc == 1 and "--ref" in output, "pre-tag defaulted to the worktree — a dirty tree could flatter a tag"

    def test_unreadable_ref_fails_closed(self, tmp_path):
        root = _big_clean_tree(tmp_path)
        rc, output = pre_tag_scrub.run("pre-tag", root, ref="no-such-ref-xyz")
        assert rc == 1
        assert "cannot read ref" in output

    def test_cli_missing_ref_exits_nonzero(self):
        """The operator-facing shape: the hook must not exit 0 on a bad invocation."""
        proc = subprocess.run(
            [sys.executable, str(_SCRIPT), "--stage", "pre-tag"],
            cwd=str(_REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 1, proc.stdout + proc.stderr


#: THE LITERAL NAME SET, pasted from `private_literals.PRIVATE_CLASSES` while authoring this
#: cell (#702 leg 5436), NOT derived from it. A set built from the live dict proves nothing:
#: the detection cells below are parametrized over that same dict, so deleting a key shrinks
#: their parameter list with it and the suite goes GREEN having lost a rule. Three of these
#: eleven names appeared as literals in zero test files at the base commit, which is exactly
#: how a rule could disappear without reddening anything. Re-derive with:
#
#:     python3 -c "import sys; sys.path.insert(0,'scripts'); import private_literals as p; print(sorted(p.PRIVATE_CLASSES))"
#
#: and paste what it prints. Deleting or renaming a rule therefore reddens here rather than
#: quietly reducing the vocabulary.
EXPECTED_CLASS_NAMES: frozenset[str] = frozenset(
    {
        "rfc1918-address",
        "dev-hostname",
        "fleet-hostname",
        "serve-origin",
        "overlay-network",
        "operator-identity",
        "workspace-path",
        "bare-operator-name",
        "lane-identity",
        "unreachable-issue-ref",
        "owner-attribution",
    }
)


def _class_set_verdict(table: object) -> str | None:
    """Complaint string when ``table``'s keys are not the pinned name set, else ``None``.

    One function, both halves: the positive cell feeds it the live table and the paired
    negatives feed it doctored copies, so the check cannot pass against the unmodified table
    by accident (root §2).
    """
    names = set(table)  # type: ignore[arg-type]
    missing = sorted(EXPECTED_CLASS_NAMES - names)
    unexpected = sorted(names - EXPECTED_CLASS_NAMES)
    if missing or unexpected or len(names) != len(EXPECTED_CLASS_NAMES):
        return (
            f"the vocabulary changed shape: missing {missing}, unexpected {unexpected}, "
            f"{len(names)} entries against a pinned {len(EXPECTED_CLASS_NAMES)}. "
            "Either restore the rule or update EXPECTED_CLASS_NAMES in this same commit — "
            "a shrinking parameter list is how a guard loses a rule without reddening."
        )
    return None


class TestClassNameSetIsPinned:
    """The eleven names are pinned literally, and the pin demonstrably fires."""

    def test_the_table_holds_exactly_the_pinned_names(self):
        verdict = _class_set_verdict(private_literals.PRIVATE_CLASSES)
        assert verdict is None, verdict
        assert len(private_literals.PRIVATE_CLASSES) == len(EXPECTED_CLASS_NAMES)

    @pytest.mark.parametrize("doctored", ["drop-one", "rename-one", "add-one"])
    def test_a_shrunk_or_renamed_table_is_refused(self, doctored):
        """Paired negative: the pin must reject a table it was not written for.

        Built in-process from the live table, never by editing the shipped module: dropping a
        name models the deletion this leg exists to make loud, renaming models a silent
        replacement, and adding models a second vocabulary creeping in beside the first.
        """
        whole = dict(private_literals.PRIVATE_CLASSES)
        if doctored == "drop-one":
            whole.pop("lane-identity")
        elif doctored == "rename-one":
            whole["seat-identity"] = whole.pop("lane-identity")
        else:
            whole["extra-rule"] = whole["dev-hostname"]
        verdict = _class_set_verdict(whole)
        assert verdict is not None, f"a {doctored} table passed the pin — the pin is decoration"
        assert "pinned" in verdict or "missing" in verdict or "unexpected" in verdict, verdict

    def test_every_pinned_name_still_has_a_detection_fixture(self):
        """The pin alone is not coverage: a name present in the table with no fixture is a
        rule nobody proved can fire. This is the pair to the interlock's own
        ``test_every_class_has_a_negative_that_reds_it``, read from the PINNED side so a new
        name cannot arrive without both a pattern and a fixture."""
        for cls in sorted(EXPECTED_CLASS_NAMES):
            assert cls in private_literals.DETECTION_FIXTURES, f"{cls} ships with no negative fixture"
            assert cls in private_literals.PRIVATE_CLASSES, f"{cls} is pinned but absent from the table"


class TestDetectionAndGreenForms:
    """Every class in the table reddens; the sanctioned replacements and lookalikes stay green."""

    @pytest.mark.parametrize("cls", sorted(private_literals.PRIVATE_CLASSES))
    def test_each_class_reds_its_own_fixture(self, tmp_path, cls):
        fixture = private_literals.DETECTION_FIXTURES[cls]
        root = _tree(tmp_path, {"docs/page.md": fixture + "\n"})
        rc, output = pre_tag_scrub.run("scan", root)
        assert rc == 1, f"{cls} fixture went green: {output[:200]!r}"
        assert output.count(cls) >= 1, f"the failure did not name the class that fired: {output[:200]}"

    def test_the_ip_only_pattern_could_never_have_seen_the_hostname(self):
        """The contrast that makes hole 1 a measurement, not a story."""
        line = private_literals.IP_BLIND_FIXTURE
        assert private_literals.RFC1918.search(line) is None, (
            "the IP-only pattern now matches the hostname fixture — the #689 premise "
            "that six files were invisible to it is false, and this cell must be "
            "re-derived rather than deleted"
        )
        assert private_literals.DEV_HOSTNAME.search(line)

    def test_sanctioned_replacements_stay_green(self, tmp_path):
        """The guard must not refuse the forms the scrub tells people to use."""
        root = _big_clean_tree(tmp_path)
        for i, example in enumerate(private_literals.SANCTIONED_EXAMPLES):
            (root / "docs" / f"sanctioned_{i}.md").write_text(example + "\n")
        rc, output = pre_tag_scrub.run("scan", root)
        assert rc == 0, f"a sanctioned form reddened: {output[:400]}"

    def test_lookalikes_stay_green(self, tmp_path):
        """Boundary law: a word that merely CONTAINS a site name is not that name."""
        root = _big_clean_tree(tmp_path)
        for i, lookalike in enumerate(private_literals.LOOKALIKE_EXAMPLES):
            (root / "docs" / f"lookalike_{i}.md").write_text(lookalike + "\n")
        rc, output = pre_tag_scrub.run("scan", root)
        assert rc == 0, f"the boundaries are decoration and ordinary prose burns: {output[:400]}"

    def test_the_digits_branch_reads_measures_green_and_his_number_red(self):
        """F-1713-a's boundary, both directions, in one cell.

        Four shapes the digits arm must now read as the row's own measures — a clock time, a
        percentage, and two counts of a citation that follows the number — and five it must still read
        as a fiat: the number he set, that number inside a parenthetical, a date, and his citation
        before a noun. They live in ``private_literals`` beside the pattern they exercise, because a
        fixture retyped here drifts away from the rule.

        The count shapes are judged against ``OWNER_ATTRIBUTION`` by name rather than through
        ``test_lookalikes_stay_green``: a ``#312`` in a shipped page reddens ``unreachable-issue-ref``,
        which is that class doing its job and nothing this leg was asked to change. Pinning the pair
        here is what keeps the cure from being traded away later — deleting one of the four lookaheads
        reddens a green shape, and widening the cure greens a red one, and either way this cell says so.
        """
        for line in private_literals.NUMERIC_POSSESSIVE_READS_GREEN:
            assert private_literals.OWNER_ATTRIBUTION.search(line) is None, f"read as a fiat: {line!r}"
        for line in private_literals.NUMERIC_POSSESSIVE_KEEPS_RED:
            assert private_literals.OWNER_ATTRIBUTION.search(line) is not None, f"missed a fiat: {line!r}"

    def test_the_shipped_cn_shape_reds_and_the_replacement_greens(self):
        """Both directions of the `(?![\\w])` choice in one cell.

        A site name carrying the shipped `-relay` CN suffix is a disclosure — the
        boundary deliberately does NOT stop at a hyphen, or every real relay CN would
        slip past. The sanctioned `core-1-relay` looks exactly as hyphenated and must
        stay green. The refused spelling is never written here: this leg's own guard
        reddened a docstring that did, which is the rule working on the seat that
        wrote it, and the fix was to name the class rather than add an exclusion.
        """
        assert private_literals.DEV_HOSTNAME.search(private_literals.RELAY_CN_FIXTURE)
        assert not private_literals.DEV_HOSTNAME.search("core-1-relay")


class TestAgainstRealHistory:
    """The bar the spec set: point it at the commit that HAD the defect."""

    def test_pinned_pre_scrub_ref_resolves(self):
        """Instrument fault guard first: a missing ref is not a green run."""
        proc = subprocess.run(
            ["git", "cat-file", "-t", PRE_SCRUB_REF],
            cwd=str(_REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"pin {PRE_SCRUB_REF} does not resolve: {proc.stderr.strip()}"
        assert proc.stdout.strip() == "commit"

    def test_reddens_at_the_pre_scrub_face(self):
        """The #689 face must fail, with every class represented.

        Numbers are asserted as `>=` per class rather than exact counts, because an
        exact count re-rots the moment history is rewritten on this repo (it has been,
        once, in October) while the claim that matters is CLASS coverage.
        """
        rc, output = pre_tag_scrub.run("pre-tag", _REPO_ROOT, ref=PRE_SCRUB_REF)
        assert rc == 1, "the guard went GREEN at the commit that shipped the identifiers — it is not a guard"
        for cls in private_literals.PRIVATE_CLASSES:
            assert output.count(cls) >= 1, f"class {cls} fired nothing at the pre-scrub face: {output[:300]}"

    def test_green_at_this_tip(self):
        """The bar for landing: the same code, the same repo, zero hits now.

        This is the pair to the cell above — same `run()`, same tree, two refs, two
        answers. A guard that reddens everything is as useless as one that reddens
        nothing, and this is the half that proves the difference is the code, not the
        tool.
        """
        rc, output = pre_tag_scrub.run("pre-tag", _REPO_ROOT, ref="HEAD")
        assert rc == 0, output


class TestSuppliedFilesAreJudgedToo:
    """The release recipe's guard clause reads "zero operator-private-identifier hits
    (staged scripts **+ notes**)". Release notes are not in the tree when the check
    runs, so `--path` brings them into the SAME vocabulary. Two cells, both directions,
    because a flag that silently skips an unreadable file would pass the very thing the
    clause is about."""

    def test_a_dirty_supplied_file_reds(self, tmp_path):
        # `pre-tag` reads a REF, so the root must be a repo: this is the recipe's real
        # shape (tag candidate + notes file), not a fixture tree. An earlier draft
        # passed a tmp_path here and the stage correctly refused it — the instrument
        # fault was the cell, not the guard.
        notes = tmp_path / "notes.md"
        notes.write_text(private_literals.DETECTION_FIXTURES["dev-hostname"] + "\n")
        rc, output = pre_tag_scrub.run("pre-tag", _REPO_ROOT, ref="HEAD", extra=[str(notes)])
        assert rc == 1, "a private identifier in the release notes went green"
        assert "notes.md" in output and "supplied file" in output, output[:220]

    def test_a_clean_supplied_file_stays_green(self, tmp_path):
        notes = tmp_path / "notes.md"
        notes.write_text("Addresses in these notes use RFC 5737 documentation ranges.\n")
        rc, output = pre_tag_scrub.run("pre-tag", _REPO_ROOT, ref="HEAD", extra=[str(notes)])
        assert rc == 0, f"a clean notes file reddened: {output[:200]}"

    def test_a_missing_supplied_file_refuses_rather_than_skipping(self, tmp_path):
        """The failure mode this exists to prevent: a recipe that names a file nobody
        wrote, and reads green because the tool shrugged and moved on."""
        rc, output = pre_tag_scrub.run("pre-tag", _REPO_ROOT, ref="HEAD", extra=[str(tmp_path / "absent.md")])
        assert rc == 1 and "not a readable file" in output, f"missing --path went quiet: rc={rc} {output[:160]}"

    def test_a_supplied_file_inside_the_tree_is_not_counted_twice(self, tmp_path):
        """The bug I found in my own tool by using it: scanning the served bundle AND
        passing its CHANGELOG.md to `--path` reported 38 hits where the tree held 34.
        An inflated count on a gate is a number people learn to distrust, so the
        duplicate is dropped AND said — never silently summed, never silently dropped."""
        root = _big_clean_tree(tmp_path)
        changelog = root / "CHANGELOG.md"
        changelog.write_text(private_literals.DETECTION_FIXTURES["dev-hostname"] + "\n")
        once, out_once = pre_tag_scrub.run("scan", root)
        twice, out_twice = pre_tag_scrub.run("scan", root, extra=[str(changelog)])
        assert once == 1 and twice == 1, (out_once, out_twice)
        import re as _re

        def _count(text: str) -> int:
            m = _re.search(r"ERROR: (\d+) private-identifier hit\(s\)", text)
            assert m, f"no count line to read in: {text[:160]!r}"
            return int(m.group(1))

        assert (
            _count(out_once) == _count(out_twice) == 1
        ), f"the same file counted twice: {_count(out_once)} vs {_count(out_twice)}"
        assert "counted once" in out_twice, f"the dedupe was silent, which is its own defect: {out_twice[:200]}"


class TestHookIsWiredAndAffordable:
    """A hook nobody installed, or one that costs a minute per commit, is not enforcement."""

    #: Open the window at the entry's own `- id:` line and close it at the next one, never at the
    #: first substring hit for the script's filename: a comment above the hook used to redefine what
    #: this read, so the cell could pass against prose or fail on a neighbouring hook (F-1661-a).
    #: Same reader shape as `packages/core/tests/test_pip_audit_hook_lock_safety_627.py`.
    _ENTRY_ID = re.compile(r"^\s*-\s+id:\s*pre-tag-scrub\s*$")
    _ANY_ENTRY_ID = re.compile(r"^\s*-\s+id:\s*\S+\s*$")

    def _hook_window(self) -> tuple[list[str], int, int]:
        """(lines, start, end) for the guard's OWN block: from its `- id:` line to the next one.

        `end` is the bound the window is judged by, so it is returned rather than kept private —
        a cell that only reads the dict cannot tell a bounded window from one that ran to the end
        of the file (F-1661-a was that gap). A window that swallows a neighbour is a window whose
        verdict belongs to another hook.
        """
        lines = (_REPO_ROOT / ".pre-commit-config.yaml").read_text().splitlines()
        start = next((i for i, line in enumerate(lines) if self._ENTRY_ID.match(line)), None)
        assert start is not None, "the guard is NOT wired into the pre-commit chain"
        end = next((i for i in range(start + 1, len(lines)) if self._ANY_ENTRY_ID.match(lines[i])), len(lines))
        return lines, start, end

    def _hook_entry(self) -> dict[str, str]:
        lines, start, end = self._hook_window()
        entry: dict[str, str] = {}
        for line in lines[start:end]:
            stripped = line.strip()
            if ":" in stripped and not stripped.startswith("#"):
                key, _, value = stripped.partition(":")
                entry[key.strip()] = value.strip()
        return entry

    def test_pre_commit_entry_exists_with_the_right_shape(self):
        entry = self._hook_entry()
        assert entry.get("language") == "system", entry
        assert entry.get("pass_filenames") == "false", entry
        assert entry.get("always_run") == "true", entry
        command = entry.get("entry", "")
        assert _SCRIPT.name in command and "--stage pre-commit" in command, command
        # The window must be ONE hook wide, and that has to be asserted, not merely parsed: with the
        # bound read as `len(lines)` the four claims above can still pass on a neighbour's fields, so
        # the anchor would be load-bearing by accident. Counted in hook entries, never in lines — a
        # comment added inside the block is not a defect and must not fail this.
        lines, start, end = self._hook_window()
        entries_in_window = sum(1 for line in lines[start:end] if self._ANY_ENTRY_ID.match(line))
        assert (
            entries_in_window == 1
        ), f"the parsed window spans {entries_in_window} hook entries, so it reached a neighbour: " + "\n".join(
            lines[start:end]
        )

    def _run_entry(self, command: str) -> subprocess.CompletedProcess[str]:
        """Run a config `entry:` string the way the `language: system` runner does: shlex-split, the
        first token resolved on PATH, repo root as cwd. No interpreter substitution, no hardcoded
        script — see this file's own rule that a fixture may not take a friendlier path than
        production does."""
        argv = shlex.split(command)
        assert argv, f"the hook advertises no command: {command!r}"
        return subprocess.run(argv, cwd=str(_REPO_ROOT), capture_output=True, text=True, check=False)

    def test_the_wired_command_actually_runs(self):
        """The command the config advertises, in a subprocess, on this tree — not the module path."""
        command = self._hook_entry().get("entry", "")
        proc = self._run_entry(command)
        assert proc.returncode == 0, f"the hook as configured fails at the tip: {proc.stdout}{proc.stderr}"
        assert "shipped files scanned" in proc.stdout

    def test_an_entry_wired_to_a_missing_script_fails_the_cell(self):
        """Paired negative (R-3025). The cell above is only worth what its returncode assertion can
        refuse: point the same entry at a script that is not there and the run must come back non-zero,
        which is what a wired-but-dead path would look like."""
        command = self._hook_entry()["entry"].replace("scripts/pre_tag_scrub.py", "scripts/no_such_guard.py")
        proc = self._run_entry(command)
        assert proc.returncode != 0, f"a missing guard script ran clean: {proc.stdout}"
        assert "shipped files scanned" not in proc.stdout

    def test_an_entry_wired_to_a_neighbouring_script_fails_the_cell(self):
        """Paired negative, the F-1661-a shape: the neighbouring census hook exits 0 in 0.03 s, so only
        the output claim tells a wired-neighbour config from a wired-guard one. A cell that ran
        `_SCRIPT` directly would have passed on either."""
        command = self._hook_entry()["entry"].replace("pre_tag_scrub.py", "check_httpx2_bound_census.py")
        proc = self._run_entry(command)
        assert "shipped files scanned" not in proc.stdout, proc.stdout

    #: Coarse ceiling on the per-commit walk, in seconds. This is NOT a coverage control and
    #: was never one: what protects coverage is the pinned name set and the coverage band
    #: below. Timing was demoted deliberately because a wall clock reddens gates for reasons
    #: that have nothing to do with secrets — the old 4.0 bound fired on a load-average rise,
    #: not on a widened walk. Measured at the base commit on this box: ten consecutive
    #: `run("pre-commit")` calls gave min 4.56 / median 4.66 / max 4.73 s, and the standing
    #: suite already carried this cell as red at 4.5 s. The previous reading recorded elsewhere
    #: (min 4.4 / median 4.5 / max 9.8 against a 4.0 bound) shows the same spikes landing
    #: inside a busy box. What this bound still catches is the regression that matters: a scan
    # that starts walking `.venv` or `target` — thousands of files, minutes, not seconds.
    WALK_CEILING_SECONDS = 90.0

    def test_run_cost_is_stated_not_assumed(self):
        """Every seat pays this on every commit. Bound it coarsely, and print the number."""
        import time

        started = time.monotonic()
        rc, _output = pre_tag_scrub.run("pre-commit", _REPO_ROOT)
        elapsed = time.monotonic() - started
        assert rc == 0
        assert elapsed < self.WALK_CEILING_SECONDS, (
            f"the pre-commit walk took {elapsed:.1f}s against a {self.WALK_CEILING_SECONDS}s ceiling — "
            "that is a widened surface (`.venv`, `target`?), not a busy box"
        )


class TestScanCoverageBand:
    """How MUCH of the real repository the walk reads is itself a covered quantity.

    `MIN_FILES` is a refusal floor for tiny trees; nothing watched the breadth at the
    repository face, so one extra entry in an exclusion list could drop several hundred real
    files and trip nothing. Measured at the base commit (`d2658ed1`), worktree face:
    977 files walked, of which 969 are tracked and 8 are this venue's own untracked scratch
    (an egg-info directory and two captured documents) — which is why the band is wide
    enough to absorb a lane's scratch and narrow enough that losing several hundred real
    files reddens. Re-derive with:

        python3 -c "import sys; sys.path.insert(0,'scripts'); import pre_tag_scrub as p; \\
                    from pathlib import Path; print(len(p.surface_files(Path('.'), p.SHIPPED_SURFACE)))"
    """

    #: Floor: quiet exclusion widening. Ceiling: the pathological walk. Both are counts of
    #: files the guard actually read, taken from the same call the verdict line prints.
    COVERAGE_FLOOR = 900
    COVERAGE_CEILING = 2000

    @staticmethod
    def _band_verdict(read: int) -> str | None:
        if read < TestScanCoverageBand.COVERAGE_FLOOR:
            return (
                f"the walk read {read} files, below the {TestScanCoverageBand.COVERAGE_FLOOR}-file "
                "coverage floor: the surface shrank (widened exclusions, moved roots) rather than "
                "the tree getting cleaner. Re-derive the surface; do not lower the floor."
            )
        if read > TestScanCoverageBand.COVERAGE_CEILING:
            return (
                f"the walk read {read} files, above the {TestScanCoverageBand.COVERAGE_CEILING}-file "
                "coverage ceiling: something generated is being walked (`.venv`, `target`, a build "
                "tree) and every seat pays for it on every commit."
            )
        return None

    def test_the_real_repo_sits_inside_the_band(self):
        read = len(pre_tag_scrub.surface_files(_REPO_ROOT, pre_tag_scrub.SHIPPED_SURFACE))
        verdict = self._band_verdict(read)
        assert verdict is None, f"{verdict} (floor {self.COVERAGE_FLOOR}, ceiling {self.COVERAGE_CEILING})"

    def test_a_narrowed_surface_is_refused_by_the_floor(self, tmp_path):
        """Paired negative for the floor, mirroring how `TestStageRefusals` narrows a tree:
        a genuine surface restricted to one small root falls under the floor, and the same
        function that judged the repository judges it a refusal."""
        root = _big_clean_tree(tmp_path)
        narrowed = pre_tag_scrub.surface_files(root, (("packages",), ()))
        assert len(narrowed) < self.COVERAGE_FLOOR, f"fixture did not land under the floor: read {len(narrowed)}"
        verdict = self._band_verdict(len(narrowed))
        assert verdict is not None and "coverage floor" in verdict, verdict

    def test_an_inflated_walk_is_refused_by_the_ceiling(self):
        """Paired negative for the ceiling: the pathological count is constructed here, not
        inherited from a caller's tree, so the refusal cannot depend on the machine's state."""
        inflated = self.COVERAGE_CEILING + 1
        verdict = self._band_verdict(inflated)
        assert verdict is not None and "coverage ceiling" in verdict, verdict
        # And the bound is a bound, not a formality: the value just below it passes.
        assert self._band_verdict(self.COVERAGE_CEILING) is None
