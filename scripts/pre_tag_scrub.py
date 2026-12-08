# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Fail a commit, or a tag, that ships a private identifier (refs #689, #702).

**Why this script exists.** The #689 scrub plan, part 3: a release workflow
hook — the scrub step runs before git tag, and CI gates the expanded guard. Measured at
``af6775a``, **there is no CI in this repo** — no ``.github/workflows``, no
``.gitlab-ci.yml``, no Jenkins/Azure/Circle/Travis file of any kind
(``git ls-tree -r --name-only <dev> | grep -icE '\\.github/workflows|gitlab-ci|jenkins|
azure-pipelines|drone|circleci|travis'`` -> **0**). The only automated gate this repo
has is ``.pre-commit-config.yaml``, and the #689 guard was a **pytest cell**, which runs
only when a seat voluntarily runs a suite. Concretely: a commit reintroducing a dev
hostname passed every hook this repo has. That is the #690 failure shape again — the fix
shipped, the enforcement step did not.

**So this is the honest substitute for the CI the plan assumed, and the deviation from
the plan's wording is deliberate and must stay visible**, not smoothed: a pre-commit
hook (every commit, no human remembering) plus an explicit pre-tag invocation of the
SAME code (``--ref``, run against the tag candidate before ``git tag``).

**Why it is not ``detect-secrets``** and cannot be counted as covered by it: that tool
hunts secret-*shaped* strings (high-entropy tokens, key formats). This class is host
names, personal local parts, private subnets and workspace paths — ordinary prose with
zero entropy. Its presence in the chain proves nothing about this rule.

One implementation, three stages plus one artifact face (the house shape of
``scripts/detect_secrets_baseline_guard.py``, which this file copies conventions from):

* ``--stage pre-commit`` — the whole shipped-text surface as it stands in the working
  tree. Cheap enough to sit on every commit (measured and printed by ``--timing``;
  stdlib-only, no ``uv``, no network, and it never writes to the tree — the #627 class
  of a hook mutating tracked state mid-commit is the reason).
* ``--stage pre-tag --ref <rev>`` — the surface as it exists AT THAT REF, read through
  ``git ls-tree``/``git show`` so a dirty worktree cannot flatter the thing about to be
  tagged. This is the release-recipe command.
* ``--stage scan [--repo DIR]`` — the same walk with no git at all, for a lane test that
  needs to point the rule at a fixture tree. ``--repo`` and nothing else: this docstring
  used to advertise ``--root``, a flag argparse has never defined, so the documented form
  exited 2 with ``unrecognized arguments`` and a reader concluded the no-git face did not
  exist and hand-rolled a grep — which is how one rule grows a second vocabulary.

**The artifact face, ``--bundle <archive.tar.gz>`` (repeatable).** A release bundle is the
file the customer fetches, and in the alpha-era releases the large majority of the
measured internal-address literals sat INSIDE the tarballs rather than in the tree (#882).
A tree walk and a top-level read both miss those. Each named archive is unpacked into a
scratch directory this process owns and removes on every exit path, including the failing
ones, and then walked with the SAME vocabulary, the SAME exclusion table and the SAME
refusals — an archive that unpacks to nothing is a refusal, not a pass. A member is
reported carrying its bundle's name, so an operator can tell which artifact to fix. The
face replaces the stage's tree walk rather than adding to it (run the stage again without
``--bundle`` for the tree verdict), and it needs no git repository, because a staging
directory is not one.

**Every verdict carries a loopback count.** ``127.0.0.0/8`` is not a private identifier
this rule refuses, and whether it should be is not this file's call to make; but a green
run that never mentions loopback cannot be told apart from one that never looked. The
count prints and refuses nothing.

**The vocabulary lives in ``scripts/private_literals.py`` and nowhere else.** This file
imports the pattern table, the fixtures and the surface definition, because two pattern
sets for one rule is how they drift — and because #689 was itself a case of a rule
that existed in one place and was applied in another.

**An empty file list is a FAILURE, never a green.** A guard that passes because it found
nothing to read is worse than no guard: it advertises coverage it does not have. Every
stage routes through ``_verdict``, which enforces ``MIN_FILES`` and reports how many
files it actually read.

**A second rule rides the same walk: reference resolution (#693 AC3).** Every
``features/…`` or repo-relative path token in ``docs/**`` must resolve against the tree the
stage judges — ``git ls-tree`` at the tag candidate ref (the criterion's face at cut hour),
the working tree at ``pre-commit`` and ``scan``. The bundle face defers it — an unpacked
archive is not a tree to resolve against — and says so on its verdict. The token shape and
the descent-only residual live in ``private_literals``; the class's own floor is the same
law as above: a run that reads zero ``docs/**`` files refuses, not passes.
"""

from __future__ import annotations

import argparse
import fnmatch
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from private_literals import (
    BASELINE_STALE,
    BUNDLE_SCAN_ROOT_GLOBS,
    CITE_CENSUS_ERE,
    EXCLUDED_DIRS,
    EXCLUDED_SUFFIXES,
    INTERLOCK_FILENAME,
    LOOPBACK_ADDRESS,
    PRIVATE_LITERALS_FILENAME,
    REFERENCE_RESOLUTION_RESIDUAL,
    REFERENCE_TOKEN,
    SHIPPED_REFS_BASELINE,
    SHIPPED_SURFACE,
    UNREACHABLE_ISSUE_REF,
    census_cite_lines,
    cite_lines,
    classes_for,
    deferred_classes,
    in_scope,
    parse_scrub_baseline,
    scan_offenders,
    surface_files,
)

#: Floor on files read, below which a run cannot be trusted to mean "clean". The real
#: surface measured 645 files at the #689 tip before this leg, and 700+ after; the floor
#: is a path-drift tripwire, not a claim about the current count — print the number
#: beside every verdict so a shrink is visible rather than merely tolerated.
MIN_FILES = 400

STAGES = ("pre-commit", "pre-tag", "scan")

#: The scratch root the artifact face extracts into. Named so a directory that outlives its
#: run is recognisable, and so a test can prove the cleanup happened instead of trusting it.
BUNDLE_SCRATCH_PREFIX = "pre-tag-scrub-bundle-"


def _git(args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    # check=False on purpose: callers branch on returncode. An absent ref is a real
    # answer a operator needs named, not a traceback.
    return subprocess.run(args, cwd=str(cwd), capture_output=True, text=True, check=False)


def _git_bytes(args: list[str], cwd: Path) -> subprocess.CompletedProcess[bytes]:
    """Byte-capturing git call: a blob is not necessarily UTF-8, and `text=True`
    raises on one instead of answering the question. The ref stage must be able to
    say "this blob is binary" the way the disk walk says it with `read_text()`."""
    return subprocess.run(args, cwd=str(cwd), capture_output=True, check=False)


def repo_root(start: Path | None = None) -> Path:
    """Git's toplevel for ``start`` (defaults to this process' cwd)."""
    out = _git(["git", "rev-parse", "--show-toplevel"], start or Path.cwd())
    if out.returncode != 0:
        raise RuntimeError(f"not inside a git repository: {out.stderr.strip()}")
    return Path(out.stdout.strip())


def scan_texts(
    items: list[tuple[str, str]],
    recorded: dict[str, int] | None = None,
    classes: dict[str, re.Pattern[str]] | None = None,
) -> list[str]:
    """Offenders over (relative-path, text) pairs, using the single vocabulary.

    ``recorded`` is the grandfather baseline for the Markdown-scoped classes; ``None``
    is "nothing is covered yet", which makes every such hit a new one rather than a
    silent pass.

    ``classes`` is the stage's view from ``classes_for`` — the table this file never builds
    itself. ``None`` is the whole rule, which is what a caller testing the vocabulary wants.
    """
    offenders: list[str] = []
    for rel, text in items:
        offenders.extend(scan_offenders(rel, text, recorded, classes))
    return offenders


def _git_blob(revspec: str, rel: str, root: Path) -> str | None:
    """``revspec`` + ``rel`` as text, or None when that face does not hold it."""
    out = _git(["git", "show", f"{revspec}{rel}"], root)
    return out.stdout if out.returncode == 0 else None


def _rev_resolves(root: Path, rev: str) -> bool:
    """Can this repository answer for ``rev`` at all?"""
    return _git(["git", "rev-parse", "--verify", "-q", f"{rev}^{{commit}}"], root).returncode == 0


def _parent_rev(stage: str, ref: str | None) -> str:
    """The face the shrink rule is judged against: the baseline-rising commit's FIRST PARENT.

    Ruled at leg 1657: at ``pre-tag`` the candidate is a ref, so its parent is ``<ref>^`` — not
    the trunk. Dev is the wrong face for this question while the class is unlanded (dev simply
    has no baseline to compare with), and a tag candidate that is not a child of the current
    trunk would be judged against a face that has nothing to say. At ``pre-commit`` the pending
    commit's parent is ``HEAD``, which is what the stage already used.
    """
    return f"{ref}^" if stage == "pre-tag" and ref else "HEAD"


def _baseline_faces(
    root: Path, stage: str, ref: str | None
) -> tuple[dict[str, int], dict[str, int] | None, str, str, str]:
    """(recorded, at-parent, face-name, parent-rev, parent-state) for the grandfather baseline.

    The face holding the number is chosen by what is about to become true, the way
    ``detect_secrets_baseline_guard.py`` chooses it: at pre-commit/scan the number that lands is
    the INDEX copy (a lowering nobody staged must not be credited), falling back to the file on
    disk for a tree git knows nothing about; at pre-tag the tag candidate carries its own copy,
    so it is read from the ref.

    The parent copy answers one question only — may this number be here at all — and it carries
    three states, because "no baseline yet" and "I could not read the parent" want opposite
    verdicts:

    ``"seed"`` the parent face exists and holds no baseline (the file's first commit: rules 1 and
    2 still force every number to equal the census, so nothing can be pre-tolerated);
    ``"read"`` the parent face answered, compare normally;
    ``"unreadable"`` the parent rev does not resolve — a stage that enforces must refuse rather
    than pass, because a shrink rule that silently skipped is the hole leg 1657 exists to close.
    """
    parent = _parent_rev(stage, ref)
    if stage == "pre-tag" and ref:
        recorded = parse_scrub_baseline(_git_blob(ref + ":", SHIPPED_REFS_BASELINE, root)) or {}
        face = f"{SHIPPED_REFS_BASELINE} at ref {ref}"
    else:
        recorded = parse_scrub_baseline(_git_blob(":", SHIPPED_REFS_BASELINE, root))
        if recorded is None:
            path = root / SHIPPED_REFS_BASELINE
            recorded = parse_scrub_baseline(path.read_text() if path.is_file() else None) or {}
            face = f"{SHIPPED_REFS_BASELINE} on disk"
        else:
            face = f"{SHIPPED_REFS_BASELINE} in the index"
    if stage == "scan":
        # The documented no-git face: it points the rule at a fixture or an unpacked bundle, so
        # there is no parent to compare against by design. Said out loud in the verdict, never
        # passed in silence.
        return recorded, None, face, parent, "no-face"
    if not _rev_resolves(root, parent):
        return recorded, None, face, parent, "unreadable"
    blob = _git_blob(parent + ":", SHIPPED_REFS_BASELINE, root)
    if blob is None:
        return recorded, None, face, parent, "seed"
    return recorded, parse_scrub_baseline(blob), face, parent, "read"


def _shrink_note(stage: str, parent: str, state: str, face: str) -> str:
    """The line that says what the shrink rule did, on every verdict, at every stage."""
    if state == "read":
        return f"  shrink-rule: enforced, {face} judged against {parent} (first parent).\n"
    if state == "seed":
        return (
            f"  shrink-rule: enforced; {parent} holds no {SHIPPED_REFS_BASELINE}, so this is the "
            "seed face and every number had to equal the census.\n"
        )  # a seed is a pass with a reason, not a skipped check
    if state == "unreadable":
        return f"  shrink-rule: CANNOT BE JUDGED — {parent} does not resolve; refused rather than passed.\n"
    return (
        "  shrink-rule: NOT ENFORCED at --stage scan (no git face, by design); enforced at " "pre-commit and pre-tag.\n"
    )


def _face_cite_count(root: Path, rev: str, filename: str) -> int | None:
    """What the CURRENT predicate counts in ``filename`` as ``rev`` holds it; None when it lacks it."""
    text = _git_blob(rev + ":", filename, root)
    if text is None:
        return None
    return len(cite_lines(text, filename))


def _inflation_offenders(
    recorded: dict[str, int],
    head: dict[str, int] | None,
    face: str,
    root: Path,
    parent: str = "HEAD",
    state: str = "read",
) -> list[str]:
    """Refuse a baseline that grew, or that names a file HEAD never carried.

    Entries may only be removed and counts only lowered — with exactly one exception, and it
    is measured rather than granted. A ceiling MAY rise to the number the current predicate
    counts in that file AS HEAD ALREADY HOLDS IT: that raise is the guard admitting it had
    been blind, not the prose acquiring a cite (the leg 1653 correction moves three files
    this way — 218 recorded against 221 the sharper predicate sees, in text nobody edited).
    Nothing else earns a raise, and the same test governs a key that appears for the first
    time: a lane that adds a cite and moves the number to match makes those two figures
    differ by exactly that cite, and the file's own HEAD text is what says so.

    A ceiling can never exceed what the tree actually holds either, because the
    stale-ceiling half refuses ``recorded > found`` in the same run — so the only number a
    commit may write is the census, which is the same rule that let this file be seeded.
    """
    if state == "no-face":
        # --stage scan: no parent face exists by design, and the verdict says so rather than
        # implying the comparison ran. The ceiling rules (a file over its number, a number the
        # tree no longer supports) still apply, because those need no history.
        return []
    if state == "unreadable":
        if not recorded:
            return []  # nothing is being asserted, so there is nothing to verify
        return [
            (
                f"{BASELINE_STALE}: {face} cannot be judged against {parent} — that rev does not "
                "resolve, so the shrink rule did not run and this guard does not pass on a gap"
            )
        ]
    if head is None:
        return []
    out: list[str] = []
    for filename, count in sorted(recorded.items()):
        was = head.get(filename)
        if was is not None and count <= was:
            continue
        at_head = _face_cite_count(root, parent, filename)
        if at_head == count:
            # The measurement-correction door: the parent face already ships this many
            # visible cites under the predicate that is running now, so the number moved
            # because the sight did. It is never a licence for fresh prose: a cite added to
            # the tree makes these two figures differ by that cite.
            continue
        if was is None:
            out.append(
                f"{BASELINE_STALE}: {face} adds {filename} ({count}) — {parent} holds {at_head} "
                "under this predicate, and only that number may be grandfathered at all"
            )
        else:
            out.append(
                f"{BASELINE_STALE}: {face} raises {filename} {was} -> {count}; the parent face "
                f"{parent} holds {at_head} under this predicate — a ceiling rises only to what its "
                "parent already ships, so this number is covering a cite the tree just acquired"
            )
    return out


def _census(items: list[tuple[str, str]]) -> tuple[int, int, int, int]:
    """(class lines, class files, census lines, census files) over the scanned items.

    Two predicates counted in one walk, so a green verdict cannot report one number as if it
    were the whole residual while a different instrument reports another.
    """
    lines = files = clines = cfiles = 0
    for rel, text in items:
        n = len(cite_lines(text, rel))
        m = len(census_cite_lines(text, rel))
        if n:
            lines += n
            files += 1
        if m:
            clines += m
            cfiles += 1
    return lines, files, clines, cfiles


def worktree_items(root: Path) -> list[tuple[str, str]]:
    """(rel, text) for the shipped surface as it stands on disk."""
    items: list[tuple[str, str]] = []
    for rel in surface_files(root, SHIPPED_SURFACE):
        path = root / rel
        try:
            items.append((rel, path.read_text()))
        except (UnicodeDecodeError, OSError):
            continue  # binary/undecodable — not a shipped text literal
    return items


def ref_items(root: Path, ref: str) -> list[tuple[str, str]]:
    """(rel, text) for the shipped surface AT ``ref``.

    Enumerated from the ref's own tree, not from the worktree, so an uncommitted fix
    cannot make a tag candidate read clean — which is the exact failure this stage
    exists to close. Paths are filtered by their BASENAME against the same exclusion
    table the disk walk uses (the directory exclusions are for generated output, which
    ``ls-tree`` does not list anyway).
    """
    listing = _git(["git", "ls-tree", "-r", "--name-only", ref], root)
    if listing.returncode != 0:
        raise RuntimeError(f"cannot read ref {ref!r}: {listing.stderr.strip() or 'no such ref'}")
    names = [n for n in listing.stdout.splitlines() if n]
    kept = [n for n in names if _in_surface(n) and Path(n).name not in (PRIVATE_LITERALS_FILENAME, INTERLOCK_FILENAME)]
    items: list[tuple[str, str]] = []
    for rel in kept:
        show = _git_bytes(["git", "show", f"{ref}:{rel}"], root)
        if show.returncode != 0:
            continue  # unreadable blob: the file count below is what catches that
        try:
            text = show.stdout.decode("utf-8")
        except UnicodeDecodeError:
            continue  # binary/undecodable — same rule the disk walk applies
        items.append((rel, text))
    return items


def _reference_resolution(
    items: list[tuple[str, str]], root: Path, ref: str | None, stage: str
) -> tuple[list[str], str | None, int, frozenset[tuple[str, str]], str]:
    """The #693 AC3 class: (offenders, refusal, docs_scanned, dangler_pairs, face_name).

    Every ``features/…`` or repo-relative path token in ``docs/**`` must resolve against
    the tree the stage judges: at ``pre-tag`` that is ``git ls-tree`` at the tag candidate
    ref (the criterion's face — a dirty worktree cannot flatter it), at ``pre-commit`` and
    ``scan`` the working tree on disk (the stage's own face; ``scan`` keeps its no-git
    contract). The ``bundle`` face does not call this — an unpacked archive is not a tree
    to resolve against — and says so on its verdict instead.

    A dangling token is an offender unless the (file, token) pair sits in
    ``REFERENCE_RESOLUTION_RESIDUAL``, the descent-only grandfather for the cites that
    ship dangling today: those print as credits on every verdict and the interlock cell
    holds the list to set equality with the tree, in both directions.

    The floor: a run that reads ZERO ``docs/**`` files while the surface holds files
    REFUSES (the criterion's words: a check that scans nothing must refuse, not pass).
    An EMPTY surface is left to ``_verdict``'s own empty refusal, which names the surface
    globs the symmetry test pins.
    """
    docs_items = [(rel, text) for rel, text in items if rel.startswith("docs/")]
    if not docs_items:
        if not items:
            return [], None, 0, frozenset(), "nothing"
        return (
            [],
            (
                "REFUSED: reference-resolution class (#693 AC3) read ZERO docs/** files while the "
                f"surface holds {len(items)} file(s) — the docs root moved or an exclusion swallowed "
                "it. A check that scans nothing must refuse, not pass.\n"
            ),
            0,
            frozenset(),
            "nothing",
        )
    if stage == "pre-tag" and ref:
        listing = _git(["git", "ls-tree", "-r", "--name-only", ref], root)
        if listing.returncode != 0:
            return (
                [],
                (
                    f"REFUSED: cannot read ref {ref!r} for reference resolution — "
                    f"{listing.stderr.strip() or 'no such ref'}\n"
                ),
                len(docs_items),
                frozenset(),
                f"ls-tree at ref {ref}",
            )
        tree = set(listing.stdout.splitlines())
        face = f"ls-tree at ref {ref}"

        def resolves(token: str) -> bool:
            return token in tree

    else:
        face = f"the working tree at {root}"
        cache: dict[str, bool] = {}

        def resolves(token: str) -> bool:
            if token not in cache:
                cache[token] = (root / token).exists()
            return cache[token]

    offenders: list[str] = []
    danglers: set[tuple[str, str]] = set()
    for rel, text in docs_items:
        for lineno, line in enumerate(text.splitlines(), 1):
            for match in REFERENCE_TOKEN.finditer(line):
                token = match.group(1)
                if resolves(token):
                    continue
                danglers.add((rel, token))
                if (rel, token) not in REFERENCE_RESOLUTION_RESIDUAL:
                    offenders.append(
                        f"reference-resolution: {rel}:{lineno} -> '{token}' does not resolve against {face}"
                    )
    return offenders, None, len(docs_items), frozenset(danglers), face


def _reference_line(docs_scanned: int, danglers: frozenset[tuple[str, str]]) -> str:
    """What the reference-resolution class read and tolerated, on EVERY tree verdict.

    Same law as the loopback and residual lines: a green run that says nothing reads
    identical to one that never looked, and a residual it does not name is a residual no
    one can vote on. The bundle face defers the class and says so on its own line.
    """
    credited = len(danglers & REFERENCE_RESOLUTION_RESIDUAL)
    return (
        f"  reference-resolution (#693 AC3): {docs_scanned} docs/** file(s) scanned; "
        f"{len(danglers)} dangling (file, token) pair(s), {credited} credited by the descent-only "
        f"residual in {PRIVATE_LITERALS_FILENAME} (it may only ever shrink — lower it in the "
        "commit that cleans each cite).\n"
    )


def _in_surface(rel: str) -> bool:
    """Is a repo-relative path part of the shipped text surface?

    A root-level path is judged by the SAME glob tuple the disk walk globs, read from
    ``private_literals`` rather than restated here. This test used to end in ``.md`` alone, so the
    ref walk dropped the nine tracked root ``*.sh``/``*.ps1`` scripts the disk walk has always read
    (iid 717, F-1659-a): a private identifier in one of them reddened at pre-commit and at
    ``--stage scan`` and then printed ``zero private identifiers`` at ``--stage pre-tag`` — the one
    stage a release passes through, and two of those nine are the installer a customer runs.

    Same rule, same home, for the two lists beside it. This function used to carry its own six
    directory names and its own ``.lock`` test while ``is_excluded()`` on the disk side asked
    ``EXCLUDED_DIRS`` (nine members) and ``EXCLUDED_SUFFIXES`` — so the three cache directories
    ``.pytest_cache``/``.mypy_cache``/``.ruff_cache`` were refused on disk and admitted by the ref
    walk (F-1669-a). The reachable shape is a cache directory NESTED under a surface root: a
    top-level one is already rejected by the allow-list below, which is why this never showed up as
    a missing file rather than an extra one. It inflated the counted surface and let two readers of
    one policy disagree; it did not weaken detection.
    """
    parts = rel.split("/")
    if any(part in EXCLUDED_DIRS for part in parts):
        return False
    if any(rel.endswith(suffix) for suffix in EXCLUDED_SUFFIXES):
        return False
    if len(parts) == 1:
        return any(fnmatch.fnmatch(parts[0], glob) for glob in BUNDLE_SCAN_ROOT_GLOBS)
    return parts[0] in SHIPPED_SURFACE[0]


def _verdict(
    items: list[tuple[str, str]],
    offenders: list[str],
    stage: str,
    target: str,
    classes: dict[str, re.Pattern[str]],
    ref_offenders: list[str] | None = None,
) -> tuple[int, str]:
    """The single pass/fail decision, shared by every stage.

    Ways to fail, and the only way to pass, checked in this order: offenders first (a real
    hit is never reported as a size complaint), then the dangling-reference block (#693
    AC3), then the empty list, then the floor. An empty surface is a BROKEN GUARD, not a
    clean tree, and a guard that passes on nothing advertises coverage it never had.
    """
    if offenders:
        # FIRST, before any size question: a detected identifier is reported even if
        # the surface also looks too small to trust. Swallowing a real hit behind a
        # floor message would let a shrink hide the thing the guard exists to catch.
        listed = "\n".join(f"    - {o}" for o in sorted(offenders))
        return 1, (
            f"ERROR: {len(offenders)} private-identifier hit(s) in the shipped text surface at {target} (refs #689).\n\n"
            f"{listed}\n\n"
            "  Classes and what to use instead:\n"
            "    rfc1918-address    -> an RFC 5737 documentation range (192.0.2/198.51.100/203.0.113)\n"
            "    dev-hostname       -> a role word ('the dev box', 'the admin workstation') or a\n"
            "                        `<core-host>` placeholder; the shipped relay CN shape is <host>-relay\n"
            "    fleet-hostname     -> the role word ('the core guest') or a `<core-host>`\n"
            "                        placeholder: a numbered dev-fleet guest names the estate\n"
            "    serve-origin       -> `<core-host>:<port>`, or an RFC 5737 documentation range\n"
            "                        (192.0.2/198.51.100/203.0.113); a wildcard-DNS name is an\n"
            "                        address wearing a label\n"
            "    overlay-network    -> `<overlay-network>`: the deployed network name identifies a\n"
            "                        topology the reader has no part in\n"
            "    operator-identity  -> admin@example.com\n"
            "    workspace-path     -> a workspace-relative path ('the reference-docs/ directory')\n"
            "    unreachable-issue-ref -> the words, or 'ticket 565' written out: a bare hash-id\n"
            "                        does not resolve for a reader of the shipped docs, and the number\n"
            "                        names an issue in a repository they cannot reach\n"
            "\n"
            f"  Lines naming {BASELINE_STALE} are the grandfather file disagreeing with the\n"
            f"  tree, not a new disclosure: {SHIPPED_REFS_BASELINE} may only ever hold fewer\n"
            "  entries and lower numbers than it did — the single exception is a number raised to\n"
            "  what this predicate already counts in that file AT HEAD, which is how a guard that\n"
            "  had been blind corrects its arithmetic without ever covering a fresh cite — and a\n"
            "  count it carries that the text no longer supports comes down in the same commit\n"
            "  that cleaned the text.\n"
            "\n"
            f"  The vocabulary and its exclusions live in scripts/{PRIVATE_LITERALS_FILENAME}; the\n"
            "  same table is what the pytest interlock reads, so the two cannot disagree.\n"
            "  Do NOT add an exclusion to make this pass, and do not reach for --no-verify:\n"
            f"  the interlock cell in {INTERLOCK_FILENAME} runs the same rule from the suite.\n"
        )
    if ref_offenders:
        listed = "\n".join(f"    - {o}" for o in sorted(ref_offenders))
        return 1, (
            f"ERROR: {len(ref_offenders)} dangling reference token(s) in docs/** at {target} (refs #693 AC3).\n\n"
            f"{listed}\n\n"
            "  Every `features/…` or repo-relative path token in the shipped docs must resolve\n"
            "  against the tree this stage judges. The descent-only residual in\n"
            f"  {PRIVATE_LITERALS_FILENAME} credits the pairs that ship dangling today and prints\n"
            "  on every verdict — it may only ever shrink, and the interlock cell holds it to set\n"
            "  equality with the tree. Do NOT widen the residual to make this pass: clean the cite,\n"
            "  or point it at a path that ships.\n"
        )
    if not items:
        return 1, (
            f"REFUSED: {stage} read ZERO files from {target}.\n"
            f"  The shipped surface is derived from {list(SHIPPED_SURFACE[0])} + root "
            f"{'/'.join(BUNDLE_SCAN_ROOT_GLOBS)}.\n"
            "  An empty list means the surface moved, the ref is wrong, or this is not a\n"
            "  repo root — it does NOT mean the tree is clean. Never ship a guard that\n"
            "  passes on nothing: it advertises coverage it never had.\n"
        )
    if len(items) < MIN_FILES:
        return 1, (
            f"REFUSED: {stage} read only {len(items)} files from {target} — below the\n"
            f"  {MIN_FILES}-file floor, so the scan surface shrank (path drift or a bad\n"
            "  exclusion) rather than the tree being clean. Re-derive the surface, do not\n"
            "  lower this number to make a run pass.\n"
        )
    return (
        0,
        f"OK: {len(items)} shipped files scanned at {target}; zero private identifiers "
        f"({len(classes)} classes).\n" + _residual_line(items),
    )


def _residual_line(items: list[tuple[str, str]]) -> str:
    """What a green run is TOLERATING, stated in BOTH predicates.

    A guard that grandfathered something and stayed silent about it reads identical to a
    guard with nothing to tolerate, and the two want different decisions from a reader. One
    number was still not enough: at ``614e9418`` the class counted 218 lines on a surface the
    lead's gate row counted at 221, and the green line printed 218 as if it were whole. So
    both print, and when they disagree the line says which one governs.
    """
    lines, files, clines, cfiles = _census(items)
    if not lines and not clines:
        return f"  Residual: 0 unreachable issue references; {SHIPPED_REFS_BASELINE} holds nothing.\n"
    same = (lines, files) == (clines, cfiles)
    tail = "" if same else "  The two predicates DIVERGE; the class figure is the enforcing one.\n"
    return (
        f"  Residual: {lines} across {files} file(s) by the enforcing class predicate "
        f"{UNREACHABLE_ISSUE_REF.pattern!r},\n"
        f"            {clines} across {cfiles} file(s) by the census predicate "
        f"{CITE_CENSUS_ERE.pattern!r} — {SHIPPED_REFS_BASELINE} covers the class figure.\n" + tail
    )


def extra_items(root: Path, paths: list[str]) -> list[tuple[str, str]]:
    """(rel, text) for operator-supplied files, judged by the same vocabulary.

    The release recipe's guard clause reads "zero operator-private-identifier hits
    (staged scripts **+ notes**)". The tree scan cannot see a release-notes file that
    has not been written into the repo yet, so the notes arrive here — through this
    script — rather than through a second grep someone retypes, which is how one rule
    grows two vocabularies and drifts (#689, again).

    A missing path is a FAILURE, not a skip: a recipe that quietly ignores an absent
    notes file has stopped checking the notes.
    """
    items: list[tuple[str, str]] = []
    for given in paths:
        path = Path(given)
        if not path.is_absolute():
            path = root / path
        if not path.is_file():
            raise RuntimeError(f"--path {given!r} is not a readable file")
        try:
            items.append((path.name, path.read_text()))
        except UnicodeDecodeError:
            raise RuntimeError(f"--path {given!r} is not UTF-8 text") from None
    return items


def _loopback_line(items: list[tuple[str, str]]) -> str:
    """How much loopback the scanned surface carries — printed on EVERY verdict, refusing nothing.

    ``127.0.0.0/8`` is allowed by design and is not in ``PRIVATE_CLASSES``; making it a hit
    is a posture change and belongs to nobody reading this file. What a reviewer cannot do
    is infer it: a green run that says nothing about loopback looks identical to a tree with
    no loopback in it, and the served bundle carries a few hundred such lines. So the count
    prints beside the residual, at every stage and on every verdict, and stays non-refusing.

    The literal skip is a byte test on text the scan already read, and it is equivalent rather
    than an approximation: every match of ``LOOPBACK_ADDRESS`` contains the substring ``127.``,
    so a text without that substring has no match to drop. It is not a path, suffix or directory
    exclusion, and a file holding ``127.`` without a valid address still takes the slow path and
    counts zero. ``test_gate_stage_scope_2302.py`` pins the equivalence by tallying the same items
    with and without the skip and demanding the same tuple, so a future widening of the pattern
    that could match without the literal turns that cell red instead of losing hits quietly.
    """
    lines = files = 0
    for _rel, text in items:
        if "127." not in text:
            continue  # no match is possible without the literal; see the docstring
        hits = sum(1 for line in text.splitlines() if LOOPBACK_ADDRESS.search(line))
        if hits:
            lines += hits
            files += 1
    return (
        f"  Loopback: {lines} lines across {files} file(s) (not a hit class — allowed by design, "
        "counted so a reviewer sees it rather than a silent pass).\n"
    )


def bundle_members(archive: Path, dest: Path) -> int:
    """Untar ``archive`` into ``dest``, which the caller owns and removes; return the member count.

    ``filter="data"`` is tarfile's unsafe-member refusal — absolute paths, ``..`` hops and
    links pointing outside ``dest`` raise instead of writing. An archive off a build host is
    not a trusted input, and the scratch directory is the only thing between its members and
    this workspace.
    """
    with tarfile.open(archive) as handle:
        handle.extractall(dest, filter="data")
        return len(handle.getmembers())


def _bundle_face(
    bundles: list[str],
    stage: str,
    root: Path,
    extra: list[str],
    scratch: Path,
    classes: dict[str, re.Pattern[str]],
) -> tuple[list[tuple[str, str]], list[str], str, dict[str, int], tuple[int, str] | None]:
    """(items, offenders, target, recorded, refusal) for the artifact face.

    One item list, one vocabulary, one verdict: the archives contribute members instead of a
    tree, and nothing here decides what counts as private. The grandfather baseline is read
    from INSIDE each archive — a bundle ships its own ``.shipped-refs-baseline``, and a face
    that ignored it would report every covered cite in the artifact as a fresh disclosure.
    An archive with no baseline file is judged with an empty one, which makes every cite new:
    fail closed, never silent.
    """
    items: list[tuple[str, str]] = []
    recorded: dict[str, int] = {}
    targets: list[str] = []
    for index, given in enumerate(bundles, start=1):
        archive = Path(given)
        if not archive.is_absolute():
            archive = root / archive
        if not archive.is_file():
            return [], [], "", {}, (1, f"REFUSED: --bundle {given!r} is not a readable file\n")
        dest = scratch / f"b{index}"
        dest.mkdir()
        try:
            members = bundle_members(archive, dest)
        except (tarfile.TarError, OSError, ValueError) as exc:
            return [], [], "", {}, (1, f"REFUSED: --bundle {given!r} could not be unpacked — {exc}\n")
        if members == 0:
            return (
                [],
                [],
                "",
                {},
                (
                    1,
                    (
                        f"REFUSED: --bundle {given!r} holds ZERO members — an empty artifact is a broken\n"
                        "  guard, not a clean one. Never pass on nothing: it advertises coverage it never had.\n"
                    ),
                ),
            )
        baseline = dest / SHIPPED_REFS_BASELINE
        try:
            per_archive = parse_scrub_baseline(baseline.read_text() if baseline.is_file() else None) or {}
        except (ValueError, TypeError) as exc:
            return [], [], "", {}, (1, f"REFUSED: {SHIPPED_REFS_BASELINE} inside {given!r} cannot be read — {exc}\n")
        before = len(items)
        for rel, text in worktree_items(dest):
            items.append((f"{archive.name}/{rel}", text))
        for rel, count in per_archive.items():
            recorded[f"{archive.name}/{rel}"] = count
        targets.append(f"{given} ({len(items) - before} of {members} members on the shipped surface)")
    try:
        extras = extra_items(root, extra)
    except RuntimeError as exc:
        return [], [], "", {}, (1, f"REFUSED: {exc}\n")
    items.extend(extras)
    return items, scan_texts(items, recorded, classes), ", ".join(targets), recorded, None


def _member_spans(items: list[tuple[str, str]], classes: dict[str, re.Pattern[str]]) -> str:
    """Every span that fired, one per line: ``class: member:line -> 'token'``.

    The refusal list names the class, the member and the line; an operator holding the
    archive also needs the token, or has to unpack it to find out which of two identical
    lines is the offender. This reads the SAME pattern table and the SAME scope law
    (``in_scope``) and adds no vocabulary of its own — it is a reporting pass over what the
    verdict already decided, so it runs on the failure path only. It prints the matched span
    and never the line around it: those bytes are what this rule exists to keep out of
    artifacts. A cite the grandfather baseline already covers appears here too, because this
    section says what fired and the list above says what is refused.
    """
    out: list[str] = []
    for rel, text in items:
        for lineno, line in enumerate(text.splitlines(), 1):
            for cls, pattern in classes.items():
                if not in_scope(cls, rel):
                    continue
                match = pattern.search(line)
                if match:
                    out.append(f"    - {cls}: {rel}:{lineno} -> {match.group(0)!r}")
    return "\n".join(out)


def run(
    stage: str,
    root: Path,
    ref: str | None = None,
    extra: list[str] | None = None,
    bundles: list[str] | None = None,
) -> tuple[int, str]:
    """(rc, output) for one stage. Single code path for all three, so no stage can
    be more permissive than another by accident.

    The classes are chosen once here, by the stage — or by ``bundle``, which replaces a stage's
    tree walk with an archive's members and is an artifact face whatever stage flag arrived
    with it. Nothing below picks its own subset.
    """
    classes = classes_for("bundle" if bundles else stage)
    if bundles:
        scratch = Path(tempfile.mkdtemp(prefix=BUNDLE_SCRATCH_PREFIX))
        try:
            items, offenders, target, _recorded, refusal = _bundle_face(
                bundles, stage, root, extra or [], scratch, classes
            )
        finally:
            # Every exit path, including a refusal and an exception: the scratch directory is
            # this process' to make and this process' to remove.
            shutil.rmtree(scratch, ignore_errors=True)
        if refusal is not None:
            return refusal[0], refusal[1] + _loopback_line(items)
        rc, output = _verdict(items, offenders, stage, target, classes)
        if rc:
            output += (
                "\n  Spans that fired (the refusal list above decides what is refused):\n"
                + _member_spans(items, classes)
                + "\n"
            )
        return (
            rc,
            output
            + _loopback_line(items)
            + "  reference-resolution (#693 AC3): NOT judged here — an unpacked archive is not a\n"
            "    tree to resolve against; the ref that builds the bundle is judged at --stage pre-tag.\n"
            + _shrink_note("scan", "HEAD", "no-face", "the archive's own baseline"),
        )
    if stage == "pre-tag":
        if not ref:
            return 1, "REFUSED: --stage pre-tag needs --ref <rev> — a tag candidate is a REF, not a worktree.\n"
        try:
            items = ref_items(root, ref)
        except RuntimeError as exc:
            # Fail CLOSED here too: `run()` is what both the hook and the tests call,
            # so an unreadable ref must be a verdict, not an exception that escapes
            # one caller and not another.
            return 1, f"REFUSED: cannot read the tag candidate — {exc}\n"
        target = f"ref {ref}"
    else:
        items = worktree_items(root)
        target = f"worktree {root}"
    extras: list[tuple[str, str]] = []
    try:
        extras = extra_items(root, extra or [])
    except RuntimeError as exc:
        return 1, f"REFUSED: {exc}\n"
    if extras:
        # Dedupe by repo-relative name: a supplied file that the tree walk ALREADY
        # reads must not be counted twice. Found by my own hand — I passed the served
        # bundle's CHANGELOG.md to `--path` while scanning that bundle, and the report
        # said 38 hits where the tree holds 34. A gate whose number is inflated by its
        # own invocation is a gate someone learns to distrust, so the duplicate is
        # dropped and said, never silently summed.
        seen = {rel for rel, _text in items}
        fresh = [(rel, text) for rel, text in extras if rel not in seen]
        already = len(extras) - len(fresh)
        items = items + fresh
        if fresh:
            target = f"{target} + {len(fresh)} supplied file(s)"
        if already:
            target = (
                f"{target} ({already} supplied file(s) were already inside the scanned " "surface and counted once)"
            )
    # The grandfather face, read from the same face the stage is judging, and refused
    # CLOSED: a baseline that cannot be parsed is not an empty baseline. "Could not read
    # the coverage" must never be reported as "nothing is covered, all is well".
    try:
        recorded, at_parent, baseline_face, parent, parent_state = _baseline_faces(root, stage, ref)
    except (ValueError, TypeError) as exc:
        return 1, f"REFUSED: {SHIPPED_REFS_BASELINE} cannot be read — {exc}\n"
    offenders = scan_texts(items, recorded, classes) + _inflation_offenders(
        recorded, at_parent, baseline_face, root, parent, parent_state
    )
    ref_offenders, ref_refusal, ref_docs, ref_danglers, _ref_face = _reference_resolution(items, root, ref, stage)
    if ref_refusal:
        # The class's floor refuses fail closed — and any private-identifier hit still
        # prints behind it: a finding is never hidden by a size complaint, the same order
        # _verdict keeps.
        behind = _verdict(items, offenders, stage, target, classes)[1] if offenders else ""
        return 1, ref_refusal + behind
    rc, output = _verdict(items, offenders, stage, target, classes, ref_offenders=ref_offenders)
    # The shrink rule states what it did on every verdict, including the ones it did not
    # decide: a stage that skipped a comparison in silence is the face leg 1657 closes.
    # The loopback count rides the same rule — every verdict, whatever it decided — and so does
    # the deferral line: a stage that judges fewer classes says which, and where the rest live.
    # And so does the reference-resolution line: what it read and what it tolerated, every
    # verdict, whatever it decided.
    return (
        rc,
        output
        + _loopback_line(items)
        + _reference_line(ref_docs, ref_danglers)
        + _deferral_line(stage)
        + _shrink_note(stage, parent, parent_state, baseline_face),
    )


def _deferral_line(stage: str) -> str:
    """Which classes this stage does not judge, and where they are judged instead.

    A verdict line that says "8 classes" next to a rule that has ten is a shorter list read as
    the whole rule, which is the coverage claim this file exists to keep honest. So the deferred
    names print, on every verdict of the stage that defers them, with the faces that carry them.
    """
    deferred = deferred_classes(stage)
    if not deferred:
        return ""
    return (
        f"  Not judged here: {', '.join(deferred)} — these gate the artifact, so they run at "
        "--stage pre-tag, --stage scan and --bundle, and the release recipe must run one of them.\n"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Refuse to commit, or to tag, a tree that ships a private identifier (#689/#702)."
    )
    parser.add_argument("--stage", choices=STAGES, required=True)
    parser.add_argument("--ref", help="tag candidate rev — required for --stage pre-tag")
    parser.add_argument("--repo", help="repository root (default: git's toplevel for the cwd)")
    parser.add_argument(
        "--bundle",
        action="append",
        default=[],
        metavar="ARCHIVE",
        help="a release bundle to unpack and scan with the same vocabulary — repeat once per artifact. "
        "Each archive is extracted into a scratch directory this process owns and removes; it does "
        "not have to sit in a git repository. This face replaces the stage's tree walk, so run the "
        "stage again without --bundle for the tree verdict. An archive that unpacks to nothing is "
        "a refusal, not a pass.",
    )
    parser.add_argument(
        "--path",
        action="append",
        default=[],
        metavar="FILE",
        help="extra file to judge with the same vocabulary — repeat once per release-notes file "
        "or staged script outside the tree (the release recipe's '+ notes' half). A named file "
        "that does not exist is a FAILURE, not a skip.",
    )
    parser.add_argument(
        "--timing",
        action="store_true",
        help="print the wall-clock cost to stderr (every seat pays this on each commit)",
    )
    args = parser.parse_args(argv)

    started = time.monotonic()
    try:
        if args.repo:
            root = Path(args.repo).resolve()
        elif args.bundle:
            root = Path.cwd()  # the artifact face needs no repository: a staging directory is not one
        else:
            root = repo_root()
        rc, output = run(args.stage, root, args.ref, args.path, args.bundle)
    except (RuntimeError, ValueError) as exc:
        # Fail loud, and fail CLOSED: an undecided run must not read as a pass.
        print(f"pre-tag scrub guard cannot decide: {exc}", file=sys.stderr)
        return 1
    if output:
        sys.stdout.write(output if output.endswith("\n") else output + "\n")
    if args.timing:
        print(f"pre_tag_scrub: {args.stage} took {time.monotonic() - started:.2f}s", file=sys.stderr)
    return rc


if __name__ == "__main__":
    sys.exit(main())
