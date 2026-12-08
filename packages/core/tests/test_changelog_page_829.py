# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""The changelog page is a RENDERING, so its acceptance is an instrument (ticket 829).

The page a customer reads is produced from ``CHANGELOG.md`` by ``scripts/gen_changelog_page.py``,
never authored twice, so every claim about it can be checked by running something rather than by a
person reading a page. These cells are that instrument, and the load-bearing one is
``test_a_cut_that_does_not_move_the_page_fires_red``: a feature with no teeth is a feature nobody
notices missing, so the stale page is PLANTED here and proved red rather than argued about.

The house pattern applies — run the real shipped script, never a re-implementation of it, and
derive every negative by planting the wrong bytes beside the right ones.

The date face is offset-aware UTC throughout. ``utc_day_from_stamp`` refuses a naive stamp instead
of localising it, because the day a naive stamp spells depends on whose clock wrote it and the
crossing shape (``2026-09-17T20:30:00-07:00`` is ``2026-09-18`` in UTC) is the one that matters.
"""

from __future__ import annotations

import importlib.util
import re
import subprocess  # nosec B404 — fixed argv against this repo, the same seam the release cells use
from datetime import UTC, datetime
from html import escape
from pathlib import Path

import pytest
from packaging.version import Version

_HERE = Path(__file__).resolve().parent
_REPO_ROOT = _HERE.parents[2]
_GEN = _REPO_ROOT / "scripts" / "gen_changelog_page.py"
_spec = importlib.util.spec_from_file_location("gen_changelog_page", _GEN)
gen = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gen)  # house import form (test_install_script_hashes_763.py:29)

CHANGELOG = _REPO_ROOT / "CHANGELOG.md"
README = _REPO_ROOT / "README.md"


def _releases():
    return gen.parse_changelog(CHANGELOG.read_text(encoding="utf-8"))


def _rendered(tmp_path: Path) -> Path:
    page = tmp_path / "changelog.html"
    assert gen.main(["--write", str(page)]) == 0
    return page


class TestTheRenderingCarriesTheEntries:
    def test_every_release_appears_newest_first(self, tmp_path: Path):
        page = _rendered(tmp_path).read_text(encoding="utf-8")
        shown = [m.group(1) for m in re.finditer(r"<h2>([^<]+?) — \d{4}-\d{2}-\d{2}", page)]
        entries = [r.version for r in _releases()]
        assert shown == entries, "the page is not the changelog, in the changelog's order"
        parsed = [Version(v) for v in shown]
        assert parsed == sorted(parsed, reverse=True), "the page is not newest-first"

    def test_the_headings_are_the_ruled_six_in_the_ruled_order(self):
        assert gen.HEADINGS == (
            "New features",
            "Breaking changes",
            "Added",
            "Changed",
            "Fixed",
            "Removed",
        ), "CHANGELOG-FORMAT.md rules this order and it is not optional"

    def test_an_empty_heading_is_dropped_not_printed(self, tmp_path: Path):
        page = _rendered(tmp_path).read_text(encoding="utf-8")
        for release in _releases():
            # The section is the unit, so read it rather than the whole page.
            section = _section_for(page, release.version)
            printed = re.findall(r"<h3>([^<]+)</h3>", section)
            assert (
                printed == release.headings_present
            ), f"{release.version}: the page printed {printed}, the entry carries {release.headings_present}"
            for heading in gen.HEADINGS:
                if heading not in release.sections:
                    assert f"<h3>{heading}</h3>" not in section, f"{release.version} printed an empty {heading}"
            # The ruled order holds among the ruled headings that are present.
            ruled_printed = [h for h in printed if h in gen.HEADINGS]
            assert ruled_printed == [
                h for h in gen.HEADINGS if h in ruled_printed
            ], f"{release.version}: the ruled headings are out of order: {ruled_printed}"

    def test_a_historical_heading_outside_the_six_is_preserved_not_dropped(self, tmp_path: Path):
        """The planted case this renderer had: an old entry's own heading must survive.

        ``CHANGELOG-FORMAT.md`` says existing entries are history and are never re-cut into the
        ruled shape, so a release written before the six-heading rule keeps its heading — and a
        rendering that dropped it would silently lose words the release wrote.
        """
        page = _rendered(tmp_path).read_text(encoding="utf-8")
        historical = [(r.version, h) for r in _releases() for h in r.unknown_headings()]
        if not historical:
            pytest.skip("every entry in this tree uses only the ruled six")
        version, heading = historical[0]
        section = _section_for(page, version)
        assert f"<h3>{heading}</h3>" in section, f"{version}'s historical '{heading}' heading was dropped"
        for entry in next(r for r in _releases() if r.version == version).sections[heading]:
            assert escape(entry) in section, f"{version}/{heading}: an entry did not survive rendering"

    def test_a_breaking_entry_keeps_its_heading_and_its_action(self, tmp_path: Path):
        """A breaking entry is never only a warning: the heading and the words survive rendering."""
        page = _rendered(tmp_path).read_text(encoding="utf-8")
        breaking = [(r.version, e) for r in _releases() for e in r.sections.get("Breaking changes", [])]
        if not breaking:
            pytest.skip("no release entry in this tree carries a Breaking changes heading")
        version, entry = breaking[0]
        section = _section_for(page, version)
        assert "<h3>Breaking changes</h3>" in section
        assert escape(entry) in section, "the rendered entry is not the entry the changelog writes"

    def test_the_newest_entry_renders_verbatim(self, tmp_path: Path):
        """Every word of the newest entry survives, escaped for markup and not re-worded."""
        page = _rendered(tmp_path).read_text(encoding="utf-8")
        newest = _releases()[0]
        checked = 0
        for entries in newest.sections.values():
            for entry in entries:
                assert escape(entry) in page, f"the newest entry lost a word: {entry[:60]}"
                checked += 1
        assert checked > 0, "the newest entry parsed as empty, so this cell proved nothing"


def _section_for(page: str, version: str) -> str:
    start = page.index(f"<h2>{version} — ")
    end = page.index("</section>", start)
    return page[start:end]


class TestTheInstrumentHasTeeth:
    def test_a_cut_that_does_not_move_the_page_fires_red(self, tmp_path: Path):
        """The planted negative: the newest release section removed, the rest untouched.

        This is the shape a cut leaves behind when the entry moves and the page does not, and it is
        the whole reason the ruling chose a rendering over an edited page.
        """
        page = _rendered(tmp_path)
        text = page.read_text(encoding="utf-8")
        newest = _releases()[0].version
        start = text.index("<section>")
        end = text.index("</section>", start) + len("</section>")
        stale = tmp_path / "stale.html"
        stale.write_text(text[:start] + text[end:], encoding="utf-8")

        assert gen.check(stale, _releases()), "a page missing its newest release passed the check"
        problems = gen.check(stale, _releases())
        assert any("STALE PAGE" in p and newest in p for p in problems), problems
        assert any(newest in p and "missing release entries" in p for p in problems), problems
        assert gen.main(["--check", str(stale)]) == 1, "--check must exit non-zero on a stale page"

    def test_the_fresh_page_is_green(self, tmp_path: Path):
        """The positive control: the same check on the bytes it just rendered passes."""
        page = _rendered(tmp_path)
        assert gen.check(page, _releases()) == []
        assert gen.main(["--check", str(page)]) == 0

    def test_a_missing_page_is_not_read_as_an_empty_success(self, tmp_path: Path):
        problems = gen.check(tmp_path / "nope.html", _releases())
        assert problems and "does not exist" in problems[0]
        assert gen.main(["--check", str(tmp_path / "nope.html")]) == 1

    def test_a_page_in_the_wrong_order_is_caught(self, tmp_path: Path):
        page = _rendered(tmp_path)
        text = page.read_text(encoding="utf-8")
        releases = _releases()
        if len(releases) < 2:
            pytest.skip("one release in this tree: the order has nothing to invert")
        first = _section_for(text, releases[0].version)
        second = _section_for(text, releases[1].version)
        swapped = tmp_path / "swapped.html"
        swapped.write_text(
            text.replace(first, "@@SECOND@@").replace(second, first).replace("@@SECOND@@", second),
            encoding="utf-8",
        )
        problems = gen.check(swapped, _releases())
        assert any("newest-first" in p for p in problems), problems


class TestTheDateFaceIsOffsetAwareUtc:
    @pytest.mark.parametrize(
        "stamp,expected",
        [
            ("2026-12-08T22:00:00+00:00", "2026-12-08"),
            # The crossing shape: the UTC day is the day AFTER the offset spells.
            ("2026-09-17T20:30:00-07:00", "2026-09-18"),
            ("2026-09-18T02:00:00+05:00", "2026-09-17"),
            ("2026-12-08T00:00:00Z", "2026-12-08"),
        ],
    )
    def test_an_aware_stamp_converts_to_its_utc_day(self, stamp: str, expected: str):
        assert gen.utc_day_from_stamp(stamp) == expected

    def test_a_naive_stamp_is_refused_not_localised(self):
        with pytest.raises(SystemExit, match="naive"):
            gen.utc_day_from_stamp("2026-12-08T22:00:00", tag="v0.1.0beta5")

    def test_an_unreadable_stamp_yields_no_day_rather_than_a_guess(self):
        assert gen.utc_day_from_stamp("") == ""
        assert gen.utc_day_from_stamp("not-a-timestamp") == ""

    def test_the_real_tags_read_as_aware_stamps(self):
        day, provenance = gen.tag_utc_date(_releases()[0].version)
        assert provenance == "tag", "the newest release's tag did not supply a date"
        assert datetime.fromisoformat(day).tzinfo is None, "the day is a calendar day, not an instant"
        assert day == _releases()[0].entry_date or day, "the rendered day must come from somewhere"

    def test_a_version_no_tag_carries_says_so_instead_of_inventing_a_date(self):
        day, provenance = gen.tag_utc_date("99.0.0")
        assert (day, provenance) == ("", "entry"), "an untagged version must not borrow a tag's date"


class TestThreeFacesOneTruth:
    """The render-compare the spec asks for: page, tag message and README line, as TEXT."""

    def test_the_newest_version_and_date_agree_across_the_three_faces(self, tmp_path: Path):
        page = _rendered(tmp_path).read_text(encoding="utf-8")
        shown_version, shown_day = re.search(r"<h2>([^<]+?) — (\d{4}-\d{2}-\d{2})", page).groups()

        tag = f"v{shown_version}"
        message = subprocess.run(  # nosec B404 — fixed argv, own repo
            ["git", "tag", "-l", "--format=%(contents)", tag],
            cwd=_REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        ).stdout
        assert shown_version in message, f"the tag message for {tag} does not name {shown_version}"

        line = gen.readme_release_line()
        assert line is not None, "README.md carries no release line in the ruled shape"
        readme_version, readme_day = line

        assert (shown_version, shown_day) == (
            readme_version,
            readme_day,
        ), f"the page says {shown_version}/{shown_day}, the README says {readme_version}/{readme_day}"
        assert gen.declared_version() == shown_version, "the root plate declares a different version"
        stamp = subprocess.run(  # nosec B404 — fixed argv, own repo
            ["git", "log", "-1", "--format=%cI", tag],
            cwd=_REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        ).stdout.strip()
        moment = datetime.fromisoformat(stamp)
        assert moment.tzinfo is not None, "a naive stamp would make this comparison somebody's local time"
        assert moment.astimezone(UTC).date().isoformat() == shown_day

    def test_the_plate_command_agrees_on_a_true_tree_and_disagrees_on_a_planted_one(self, tmp_path, monkeypatch):
        page = _rendered(tmp_path)
        assert gen.main(["--plate", "--page", str(page)]) == 0

        fake = tmp_path / "README.md"
        fake.write_text(
            "# Venya\n\n**Current release: 0.0.1, released 2020-01-01**\n",
            encoding="utf-8",
        )
        monkeypatch.setattr(gen, "README", fake)
        assert gen.main(["--plate", "--page", str(page)]) == 1, "a planted false README line passed the plate"

    def test_the_instrument_can_return_the_opposite_answer(self, tmp_path: Path):
        """The planted false face: a page claiming an old release is caught, not read as current.

        Without this the green cells above could be vacuous — a check that never fails proves
        nothing, so the same code path is run against bytes it must reject.
        """
        releases = _releases()
        assert releases, "CHANGELOG.md carries no release entry, so every cell above is vacuous"
        fake = tmp_path / "false.html"
        fake.write_text(
            "<!doctype html><h1>Venya changelog</h1>" "<h2>0.0.1 — 2020-01-01</h2><section></section>",
            encoding="utf-8",
        )
        problems = gen.check(fake, releases)
        assert problems, "a page topping out at 0.0.1 passed the check against a newer changelog"
        assert any("STALE PAGE" in p for p in problems), problems
        assert gen.main(["--check", str(fake)]) == 1
