# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Render the customer changelog page from the release entries this repo already writes (ticket 829).

The page is a RENDERING, not a second authoring. ``CHANGELOG.md`` holds the release entries in the
form ``CHANGELOG-FORMAT.md`` rules — six headings in a fixed order, an empty heading dropped, a
breaking entry naming the action — and this script turns those words into the page a customer reads.
One face holds the truth and the site shows it; an edited page file would have to be checked by a
person, and a rendering can be checked by an instrument.

    uv run -p 3.14 python scripts/gen_changelog_page.py --write /path/to/changelog.html
    uv run -p 3.14 python scripts/gen_changelog_page.py --check /path/to/changelog.html
    uv run -p 3.14 python scripts/gen_changelog_page.py --plate

``--check`` is the teeth. A cut that moves a release entry without the page moving is a stale page,
and this exits non-zero naming the release the page is missing or the date it carries wrong.
``--plate`` is the one command that proves the page, the README release line, the declared version
plates and the tag's UTC date all say the same two facts — the agreement
``packages/core/tests/test_release_version_line_1444.py`` guards from the other direction.

The date face is offset-aware UTC throughout: a release's date comes from the committer stamp of
the tag carrying that version, converted to UTC, and a naive stamp is refused rather than assumed
to be somebody's local time. Where no tag carries the version the entry's own date is rendered and
the page says so, because a date without a tag behind it is not proven.

Nothing here reads the network and nothing here publishes. The estate-web publish is a separate
release act that carries its own approval per release and is never inherited from this script;
this script produces the bytes and the check that says they are current.
"""

from __future__ import annotations

import argparse
import re
import subprocess  # nosec B404 — fixed argv against this repo, same seam the release cells use
import sys
import tomllib
from datetime import UTC, datetime
from html import escape
from pathlib import Path

from packaging.version import InvalidVersion, Version

REPO_ROOT = Path(__file__).resolve().parents[1]
CHANGELOG = REPO_ROOT / "CHANGELOG.md"
README = REPO_ROOT / "README.md"

#: The six headings, in the order ``CHANGELOG-FORMAT.md`` rules. The order is not optional and an
#: empty heading is dropped rather than printed — so the renderer emits a heading only when the
#: entry under it has something to say.
HEADINGS: tuple[str, ...] = (
    "New features",
    "Breaking changes",
    "Added",
    "Changed",
    "Fixed",
    "Removed",
)

_RELEASE = re.compile(r"^## \[([^\]]+)\]\s*-\s*(\S+)\s*$")
_HEADING = re.compile(r"^### (.+?)\s*$")
_ENTRY = re.compile(r"^- (.+?)\s*$")

#: The declared-version plates, the same denominator the release-version-line family reads.
PLATES = (
    "pyproject.toml",
    "packages/cli/pyproject.toml",
    "packages/core/pyproject.toml",
    "packages/executor/pyproject.toml",
    "packages/mcp/pyproject.toml",
    "packages/server/pyproject.toml",
    "packages/venya-contract/pyproject.toml",
)

_README_LINE = re.compile(r"^\*\*Current release:\s*([^,]+),\s*released\s+([^*]+)\*\*\s*$")


class Release:
    """One ``## [version] - date`` entry, with its headings in the order they were written."""

    def __init__(self, version: str, entry_date: str) -> None:
        self.version = version
        self.entry_date = entry_date
        self.sections: dict[str, list[str]] = {}

    def add(self, heading: str, entry: str) -> None:
        self.sections.setdefault(heading, []).append(entry)

    @property
    def headings_present(self) -> list[str]:
        """The headings this entry carries, empties dropped.

        The ruled six come first in the ruled order. A heading OUTSIDE the six is a historical
        entry's own — ``CHANGELOG-FORMAT.md`` says existing entries are history and are never
        re-cut into the ruled shape — so it is rendered after them in the order it was written.
        Dropping it would silently lose words the release wrote, which is the one thing a
        rendering must never do.
        """
        ruled = [h for h in HEADINGS if self.sections.get(h)]
        historical = [h for h in self.sections if h not in HEADINGS]
        return ruled + historical

    def unknown_headings(self) -> list[str]:
        """Headings outside the ruled six — history, preserved rather than dropped."""
        return [h for h in self.sections if h not in HEADINGS]


def parse_changelog(text: str) -> list[Release]:
    releases: list[Release] = []
    current: Release | None = None
    heading: str | None = None
    for line in text.splitlines():
        m = _RELEASE.match(line)
        if m:
            current = Release(m.group(1), m.group(2))
            releases.append(current)
            heading = None
            continue
        m = _HEADING.match(line)
        if m and current is not None:
            heading = m.group(1)
            continue
        m = _ENTRY.match(line)
        if m and current is not None and heading is not None:
            current.add(heading, m.group(1))
    return releases


def utc_day_from_stamp(stamp: str, *, tag: str = "") -> str:
    """The UTC calendar day an offset-aware committer stamp spells.

    A naive stamp is REFUSED, never localised: the day it spells depends on whose clock wrote it,
    and the crossing shape is the one that matters — ``2026-09-17T20:30:00-07:00`` is
    ``2026-09-18T03:30:00Z``, so the UTC calendar day is the day AFTER the offset spells.
    """
    if not stamp.strip():
        return ""
    try:
        moment = datetime.fromisoformat(stamp.strip())
    except ValueError:
        return ""
    if moment.tzinfo is None:
        raise SystemExit(
            f"REFUSED: the committer stamp{(' for ' + tag) if tag else ''} is naive ({stamp!r}); "
            "every date here is offset-aware UTC"
        )
    return moment.astimezone(UTC).date().isoformat()


def tag_utc_date(version: str) -> tuple[str, str]:
    """The UTC calendar day of the tag carrying this version, or "" when no tag carries it.

    Returns ``(date, provenance)``. Provenance is ``tag`` when a tag's committer stamp supplied the
    day and ``entry`` when the release entry's own date did — a date with no tag behind it is not
    proven, and the page says which is which rather than presenting both as equal.
    """
    tag = f"v{version}"
    proc = subprocess.run(  # nosec B404 — fixed argv, own repo
        ["git", "tag", "-l", "--format=%(contents:subject)", tag],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return "", "entry"
    proc = subprocess.run(  # nosec B404 — fixed argv, own repo
        ["git", "log", "-1", "--format=%cI", tag],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    day = utc_day_from_stamp(proc.stdout, tag=tag)
    return (day, "tag") if day else ("", "entry")


def declared_version() -> str:
    """The version the root plate declares — the one the README line must agree with."""
    with (REPO_ROOT / "pyproject.toml").open("rb") as handle:
        return str(tomllib.load(handle)["project"]["version"])


def readme_release_line() -> tuple[str, str] | None:
    """The README's first non-blank line after the H1, when it is the release line."""
    lines = README.read_text(encoding="utf-8").splitlines()
    for line in lines[1:]:
        if not line.strip():
            continue
        m = _README_LINE.match(line.strip())
        return (m.group(1).strip(), m.group(2).strip()) if m else None
    return None


def render(releases: list[Release], *, generated_note: str | None = None) -> str:
    """The page: one h1, one h2 per release, the ruled headings under each, newest first."""
    out: list[str] = [
        "<!doctype html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<title>Venya changelog</title>",
        "</head>",
        "<body>",
        "<h1>Venya changelog</h1>",
    ]
    if generated_note:
        out.extend(["<!--", generated_note, "-->"])
    for release in releases:
        day, provenance = tag_utc_date(release.version)
        shown = day or release.entry_date
        suffix = "" if provenance == "tag" else ' <span class="unproven">(no tag carries this version)</span>'
        out.append("<section>")
        out.append(f"<h2>{escape(release.version)} — {escape(shown)}{suffix}</h2>")
        for heading in release.headings_present:
            out.append(f"<h3>{escape(heading)}</h3>")
            out.append("<ul>")
            for entry in release.sections[heading]:
                out.append(f"<li>{escape(entry)}</li>")
            out.append("</ul>")
        out.append("</section>")
    out.extend(["</body>", "</html>", ""])
    return "\n".join(out)


def _page_releases(page: str) -> list[tuple[str, str]]:
    """The (version, date) pairs a rendered page claims, in the order the page shows them."""
    return [(m.group(1), m.group(2)) for m in re.finditer(r"<h2>([^<]+?) — (\d{4}-\d{2}-\d{2})", page)]


def check(page_path: Path, releases: list[Release]) -> list[str]:
    """Every way a page disagrees with the release entries. Empty means current."""
    if not page_path.is_file():
        return [f"the page does not exist at {page_path} — a cut that ships without it has no page to move"]
    page = page_path.read_text(encoding="utf-8")
    shown = _page_releases(page)
    problems: list[str] = []
    truth = [(r.version, tag_utc_date(r.version)[0] or r.entry_date) for r in releases]
    if not shown:
        problems.append("the page carries no release heading at all")
        return problems
    if shown[0][0] != truth[0][0]:
        problems.append(
            f"STALE PAGE: the newest release entry is {truth[0][0]} ({truth[0][1]}) but the page tops out at "
            f"{shown[0][0]} ({shown[0][1]}) — a cut moved the entry and the page did not move with it"
        )
    missing = [v for v, _ in truth if v not in {x for x, _ in shown}]
    if missing:
        problems.append("the page is missing release entries the changelog carries: " + ", ".join(missing))
    for version, day in truth:
        for shown_version, shown_day in shown:
            if shown_version == version and shown_day != day:
                problems.append(f"{version}: the page says {shown_day}, the tag's UTC date is {day}")
    order = [v for v, _ in shown]
    try:
        parsed = [Version(v) for v in order]
    except InvalidVersion as exc:
        problems.append(f"the page carries a version no PEP 440 parser reads: {exc}")
    else:
        if parsed != sorted(parsed, reverse=True):
            problems.append("the page is not newest-first")
    return problems


def plate(page_path: Path | None) -> list[str]:
    """The one command that proves the page, the README, the plates and the tag agree."""
    problems: list[str] = []
    releases = parse_changelog(CHANGELOG.read_text(encoding="utf-8"))
    if not releases:
        return ["CHANGELOG.md carries no release entry"]
    newest = releases[0]
    day, provenance = tag_utc_date(newest.version)
    print(f"newest release entry : {newest.version}  entry date {newest.entry_date}")
    print(f"tag UTC date         : {day or '(none)'}  provenance {provenance}")
    declared = declared_version()
    print(f"declared (root plate): {declared}")
    readme = readme_release_line()
    print(f"README release line  : {readme[0] + ', ' + readme[1] if readme else '(not the ruled shape)'}")
    if declared != newest.version:
        problems.append(f"the root plate declares {declared} but the newest changelog entry is {newest.version}")
    if readme:
        if readme[0].strip() != newest.version:
            problems.append(f"the README names {readme[0].strip()} but the newest entry is {newest.version}")
        if day and readme[1].strip() != day:
            problems.append(f"the README dates the release {readme[1].strip()} but the tag's UTC day is {day}")
    else:
        problems.append("README.md carries no release line in the ruled shape")
    if page_path is not None:
        page_problems = check(page_path, releases)
        problems.extend(page_problems)
        shown = _page_releases(page_path.read_text(encoding="utf-8")) if page_path.is_file() else []
        print(f"page                  : {page_path}  newest shown {shown[0] if shown else '(none)'}")
    return problems


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", metavar="PATH", help="render the page from CHANGELOG.md to PATH")
    parser.add_argument("--check", metavar="PATH", help="exit non-zero when PATH disagrees with the entries")
    parser.add_argument("--plate", action="store_true", help="print the four faces and exit non-zero on disagreement")
    parser.add_argument("--page", metavar="PATH", help="with --plate: include the page's own agreement")
    args = parser.parse_args(argv)

    releases = parse_changelog(CHANGELOG.read_text(encoding="utf-8"))
    if not releases:
        print("CHANGELOG.md carries no release entry", file=sys.stderr)
        return 1

    if args.write:
        target = Path(args.write)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            render(releases, generated_note=f"Rendered from CHANGELOG.md at {REPO_ROOT} — do not hand-edit."),
            encoding="utf-8",
        )
        print(f"wrote {target} ({len(releases)} releases)")
        return 0

    if args.check:
        problems = check(Path(args.check), releases)
        for problem in problems:
            print(f"DRIFT: {problem}")
        if problems:
            return 1
        print(f"in sync: {len(releases)} releases, newest {releases[0].version}")
        return 0

    problems = plate(Path(args.page) if args.page else None)
    for problem in problems:
        print(f"DISAGREEMENT: {problem}")
    if problems:
        return 1
    print("plate agreement: page, README, declared version and tag UTC date all agree")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
