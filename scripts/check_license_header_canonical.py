#!/usr/bin/env python3
# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at this file's repository root. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1
"""Interlock: every license header names the license the way LICENSE names it (#724).

THE CLASS THIS CLOSES. The house header's second line must carry the canonical license name
below — the name LICENSE:2 carries ("Business Source License" is a trademark of MariaDB
Corporation Ab). Six files at ``5c765276`` drifted to three near-miss spellings
(``Business License``, ``Business Limited Source License``, ``Business Licensing terms``), each
plausible enough to pass an eyeball and wrong enough to name a license the repo does not ship.
The fix for the six is six comment lines; the fix for the CLASS is this file.

SCOPE: the whole tree, minus what no commit could carry — an untracked path (not in the index) and
any nested repository are skipped from the refusal set and counted, and every run PRINTS the skip
counts (files, nested repos), so nothing becomes invisible (R-3331). The strictness is untouched
for TRACKED or staged content: a non-canonical header there still refuses. The predicate is one
regex, ``NON_CANONICAL``, defined once here and read
by BOTH doors — the ``license-header-canonical`` pre-commit entry and
``packages/executor/tests/test_license_header_canonical_724.py``, which loads THIS file. The
regex is a negative lookahead on the canonical name, so a NEW misspelling is caught the day it
is written, not the day someone remembers to extend a list.

**Stdlib only, on purpose** — the same reasoning as ``check_subprocess_timeout_census.py`` and
``check_httpx2_bound_census.py``: it may run as a bare ``python3`` pre-commit entry, never
through ``uv``, so it cannot rewrite ``uv.lock`` mid-commit (the #627 class).

**Exit contract.** 0 = every header names the license canonically. 1 = a violation (printed with
file, line, and the line itself). Anything else — a scan surface below ``MIN_SCANNED_FILES``, an
unreadable file, more exemptions than ``MAX_EXEMPTIONS`` allows — is a LOUD failure, never a
silent pass. An instrument that cannot see must say it is blind.

Two doors, one implementation (the #447 shape): a pre-commit hook is bypassed by ``--no-verify``
and absent from a fresh clone, so the pytest cell is what survives both of those.
"""

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

#: THE ONE REGEX SOURCE. Matches a header line whose license name is not the canonical one.
#: The lookahead means any future misspelling of the name — including one no one has seen yet
#: — fails here on the day it is written. The pattern is assembled from parts so this file's own
#: source never contains the phrase it hunts (the scanner scans itself like every other file).
CANONICAL_NAME = "Business Source License 1.1"
NON_CANONICAL = re.compile(
    re.escape("governed by the " + "Business ") + r"(?!" + re.escape("Source License 1.1") + r"\b)"
)

#: Directories that can hold copies of the tree's own text and would only make the census
#: slower and noisier: version-control and dependency material, never source to guard.
SKIP_DIRS = frozenset(
    {
        ".git",
        ".venv",
        ".venv-agent",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "__pycache__",
        "node_modules",
        "target",
        "dist",
        "build",
    }
)

#: Floor on scanned files, below which a run cannot be trusted to mean "clean". The tracked-tree
#: surface measured ~880 files at ``5c765276``; the floor is a path-drift tripwire, not a claim
#: about the current count — the census PRINTS its own number beside every verdict so a shrink
#: is visible rather than merely tolerated.
MIN_SCANNED_FILES = 400

#: Ceiling on shipped exemptions, site-scoped (``"<relative path>:<line>" -> reason``) exactly as
#: in ``check_subprocess_timeout_census.py``. ZERO shipped: every header in this repo can carry
#: the canonical name, and an exemption is a visible edit, not an append.
MAX_EXEMPTIONS = 0
EXEMPTIONS: dict[str, str] = {}


def _index_files(root: Path) -> set[str] | None:
    """Relative paths in the git index, or ``None`` when ``root`` is not a git work tree.

    The index is the census's notion of "a commit could carry this": staged content is in it.
    Outside a work tree there is no index to consult, so nothing is skipped as untracked and
    every file is scanned exactly as before.
    """
    inside = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--is-inside-work-tree"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if inside.returncode != 0 or inside.stdout.strip() != "true":
        return None
    listing = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z", "--cached"],
        capture_output=True,
        timeout=60,
        check=False,
    )
    if listing.returncode != 0:
        raise SystemExit(
            f"FAIL: git ls-files under {root} exited {listing.returncode}: "
            f"{listing.stderr.decode(errors='replace').strip()} — the census is blind, not green"
        )
    return {entry.decode() for entry in listing.stdout.split(b"\0") if entry}


def text_files(root: Path) -> tuple[list[Path], int, int]:
    """Every regular file under ``root`` the census must judge, plus its skip counts.

    Returns ``(found, skipped_untracked, skipped_repos)``. A file is skipped when it is not in
    the git index (R-3331: no commit could carry it), and a directory carrying its own ``.git``
    — a nested repository, tracked or not — is pruned whole and counted once. ``SKIP_DIRS``
    pruning is unchanged.
    """
    index = _index_files(root)
    found: list[Path] = []
    skipped_untracked = 0
    skipped_repos = 0
    for dirpath, dirnames, filenames in os.walk(root):
        current = Path(dirpath)
        keep: list[str] = []
        for name in sorted(dirnames):
            if name in SKIP_DIRS:
                continue
            if (current / name / ".git").exists():
                skipped_repos += 1
                continue
            keep.append(name)
        dirnames[:] = keep
        for name in sorted(filenames):
            path = current / name
            if not path.is_file():
                continue
            if index is not None and str(path.relative_to(root)) not in index:
                skipped_untracked += 1
                continue
            found.append(path)
    if not found:
        raise SystemExit(f"FAIL: the scan resolved to NO files under {root} — the census is blind, not green")
    return found, skipped_untracked, skipped_repos


def violations_in(path: Path, root: Path) -> list[tuple[int, str]]:
    """``(line number, stripped line)`` for every non-canonical header line. Binary files skip."""
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return []  # binary material (images, wheels, .so) — not a header surface
    except OSError as exc:
        raise SystemExit(f"FAIL: {path} is unreadable ({exc}) — the census is blind, not green")
    return [(n, line.strip()) for n, line in enumerate(text.splitlines(), 1) if NON_CANONICAL.search(line)]


def census(root: Path, exemptions: dict[str, str] | None = None, min_files: int = MIN_SCANNED_FILES) -> int:
    """Run the census over ``root``. Returns 0 or 1; raises loudly on a broken instrument.

    ``exemptions``/``min_files`` default to the shipped values; a caller driving a fixture tree
    passes an explicit floor so the census's verdict is about ITS predicate.
    """
    table = EXEMPTIONS if exemptions is None else exemptions
    if len(table) > MAX_EXEMPTIONS:
        raise SystemExit(
            f"FAIL: {len(table)} exemption(s) shipped, MAX_EXEMPTIONS is {MAX_EXEMPTIONS} — "
            "raising the ceiling is the act, so do it on purpose and in the same change"
        )
    files, skipped_untracked, skipped_repos = text_files(root)
    if len(files) < min_files:
        raise SystemExit(
            f"FAIL: only {len(files)} files scanned under {root}, floor is "
            f"{min_files} — the walk drifted, so a zero here is blindness, not cleanliness"
        )
    hits: list[str] = []
    exempt_hits: set[str] = set()
    for path in files:
        rel = str(path.relative_to(root))
        for lineno, line in violations_in(path, root):
            key = f"{rel}:{lineno}"
            reason = table.get(key)
            if reason is None:
                hits.append(f"VIOLATION: {key}: {line}")
                continue
            if not reason.strip():
                raise SystemExit(f"FAIL: exemption for {key} carries no reason — an unexplained exemption is not one")
            exempt_hits.add(key)
            print(f"exempt {key} — {reason}")
    stale = sorted(set(table) - exempt_hits)
    if stale:
        raise SystemExit(f"FAIL: stale exemption(s) {stale} — the line moved or was fixed; delete the entry.")
    print(f"scanned {len(files)} files under {root}; {len(table)} exemption(s), ceiling {MAX_EXEMPTIONS}")
    # The skip counts print every run, zero included: visibility moves from refusal to
    # announcement (R-3331), and a silent zero would be indistinguishable from a broken walk.
    print(f"skipped {skipped_untracked} untracked file(s), {skipped_repos} nested repo(s)")
    if hits:
        for h in hits:
            print(h)
        print(
            f"FAIL: {len(hits)} non-canonical license header line(s) — use: governed by the Business Source License 1.1"
        )
        return 1
    print("OK: every license header names the Business Source License 1.1")
    return 0


def self_test() -> int:
    """Prove the census can return nonzero BEFORE its zero on the shipped tree is believed.

    Builds its own fixture tree with an explicit EMPTY exemption table and a floor of its own,
    so the control inherits nothing from the caller or the shipped tree.
    """
    import shutil
    import tempfile

    tmp = Path(tempfile.mkdtemp(prefix="license-header-selftest-"))
    try:
        good = f"# Use of this source code is governed by the {CANONICAL_NAME}\n"
        # Derived by substitution, never written out as literals: the scanned text must not
        # contain the phrase this file itself hunts (see NON_CANONICAL above).
        bad_lines = [
            good.replace(CANONICAL_NAME, "Business License 1.1"),
            good.replace(CANONICAL_NAME, "Business Limited Source License 1.1"),
            good.replace(CANONICAL_NAME, "Business Licensing terms in the"),
        ]
        (tmp / "good.py").write_text(good)
        for i, bad in enumerate(bad_lines):
            (tmp / f"bad_{i}.py").write_text(bad)
        if census(tmp, exemptions={}, min_files=1) != 1:
            print("SELF-TEST FAILED: a non-canonical header read as clean")
            return 1
        for i in range(len(bad_lines)):
            (tmp / f"bad_{i}.py").unlink()
        if census(tmp, exemptions={}, min_files=1) != 0:
            print("SELF-TEST FAILED: a fully canonical fixture did not read clean")
            return 1
        print("SELF-TEST OK: the census fires on every non-canonical variant and clears the canonical one")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=".", help="repository root (default: cwd)")
    parser.add_argument("--self-test", action="store_true", help="prove the census can fire, then exit")
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    return census(Path(args.root).resolve())


if __name__ == "__main__":
    sys.exit(main())
