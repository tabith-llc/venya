# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Interlock: the metacharacter enumeration in docs/agents.md stays true to the shipped set.

Ticket #722 AC2/AC3 — the load-bearing half. The page hand-carries the refused set in two
surfaces (the double-backtick character group in the refusal sentence, and the six-class list
that mirrors `METACHAR_CLASSES`), and a hand-carried list rots: `CR` arrived in the same
literal as NUL and LF (#333 told the pages about NUL; CR was not told), and the row records
the omission as the exact shape AC2 exists to prevent. This cell is the first doc-list check
on the tree: it reads the shipped enumeration and asserts the page's claims cover every member
of `SHELL_METACHARS` and claim nothing outside it — both drift directions, driven from the set
as data. A doc edit dropping or inventing a member reddens it.

The parse is span-scoped on purpose. The page deliberately names ONE refusal cause that is not
a set member — "a lone surrogate", refused by the strict-UTF-8 encode arm, not by the set — so
the cell parses the enumeration LISTS (the character group and the class claims), not the whole
bullet; the wider refusal-causes sentence is prose about the gate, not a membership claim. The
constant stays the authority (`docs/secret-shapes.md` already points at it that way); AC2 makes
the region point at it too, and this cell asserts the pointer so the pointer cannot rot.

Paired negative (root §2): the in-cell controls below redden on a dropped member and on invented
members, so a green run is a reading and not an absence. The physical plant (the same omission
planted in the working tree) is a leg act with its prints in the report.
"""

import re
from pathlib import Path

from executor.executor import METACHAR_CLASSES, SHELL_METACHARS

REPO_ROOT = Path(__file__).resolve().parents[3]
DOC = REPO_ROOT / "docs" / "agents.md"

#: Region anchors — cite by symbol and string, never by line (#722 AC6). The region is the
#: bullet carrying the enumeration; a moved region must fail loudly, never pass over nothing.
REGION_START = "No stdin channel exists for your command"
REGION_END = "A dangerous-pattern policy scans commands before execution"

#: The class-list sentence's own anchors, inside the region.
CLASS_LIST_START = "in this order:"
CLASS_LIST_END = "It names classes, never the token's own characters"

#: AC2: the constant's home, spelled the way docs/secret-shapes.md points at it — module path
#: plus symbol. Asserted here so the pointer cannot rot away silently.
CONSTANT_POINTER = "packages/executor/src/executor/executor.py:SHELL_METACHARS"

#: The word→member surface forms the page uses — the data that lets a word be read as a member,
#: by name or by escape (#722 AC3). One source for the mapping; the shipping forms are the keys.
WORD_MEMBERS = {
    "nul": "\x00",
    "newline": "\n",
    "carriage return": "\r",
    "backtick": "`",
    "\\x00": "\x00",
    "\\n": "\n",
    "\\r": "\r",
}


def _region(text: str) -> str:
    """The enumeration region between the two string anchors; loud when an anchor is gone."""
    assert REGION_START in text, (
        f"docs/agents.md no longer contains the region anchor {REGION_START!r} — the "
        "enumeration moved; re-derive AC2's pointer and this cell's anchors"
    )
    assert REGION_END in text, (
        f"docs/agents.md no longer contains the region anchor {REGION_END!r} — the "
        "enumeration moved; re-derive AC2's pointer and this cell's anchors"
    )
    start = text.index(REGION_START)
    end = text.index(REGION_END)
    assert start < end, "the region anchors are out of order — the page was restructured"
    return text[start:end]


def _group_chars(group: str) -> set[str]:
    """The character claims inside one ``...`` character group."""
    return {c for c in group if not c.isspace()}


def _span_content(seg: str, open_paren: int) -> tuple[str | None, str | None]:
    """Content of the parenthesised claim at ``open_paren`` (the '(' itself), paren-balanced.

    Returns (content, None) on success, (None, why) when the span is unbalanced. Balance
    counting handles the shipped forms: the bare character group, the fenced-plus-prose form
    ``(``$`` and backtick)``, the balanced-parens-inside form ``(``( ) { }``)``, and the bare
    word list ``(``newline, carriage return, NUL``)``.
    """
    depth = 0
    i = open_paren
    while i < len(seg):
        c = seg[i]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return seg[open_paren + 1 : i], None
        i += 1
    return None, "unbalanced claim span"


def _span_claims(content: str) -> tuple[set[str], list[str]]:
    """The member claims inside one class claim span, and what is wrong with the span.

    Word claims are matched longest-phrase-first against ``WORD_MEMBERS``; any leftover
    alphanumeric token is an invented member (an unknown name reddens). Character claims are
    every non-space, non-alphanumeric character; commas are list separators in the word form
    (the shipped word list is the only comma-bearing surface), so commas only survive as
    claims when the span carries no known name at all.
    """
    text = " ".join(content.replace("`", "").lower().split())  # fold the page's line wraps
    claimed: set[str] = set()
    problems: list[str] = []
    had_phrase = False
    for phrase in sorted(WORD_MEMBERS, key=len, reverse=True):
        while phrase in text:
            text = text.replace(phrase, " ")
            claimed.add(WORD_MEMBERS[phrase])
            had_phrase = True
    text = re.sub(r"\b(and|or)\b", " ", text)
    leftover_words = [t for t in text.split() if t.isalnum()]
    if leftover_words:
        problems.append(
            f"the page claims {leftover_words}, which is not a member of SHELL_METACHARS — "
            "an invented member in a class claim"
        )
    if had_phrase:
        text = text.replace(",", " ")
    chars = {c for c in text if not c.isspace() and not c.isalnum()}
    return claimed | chars, problems


def _enumeration_drift(text: str) -> list[str]:
    """Every way the page's enumeration drifts from the shipped set. Empty = the page is honest.

    The two arms are the spec's two drift directions: every member of ``SHELL_METACHARS`` must
    be claimed by some surface (a dropped member reddens, named), and every claimed member must
    be in the set (an invented member reddens, named).
    """
    region = _region(text)
    problems: list[str] = []

    # The region carries exactly one double-backtick character group; a second one anywhere
    # in the region is a shape change a human should look at, not a silent reparse. The class
    # list is still read when the group shape is wrong — every arm reports, the cell is red once.
    parts = region.split("``")
    if len(parts) != 3:
        problems.append(
            f"the region carries {len(parts) - 1} ``...`` character groups; the cell parses "
            "exactly one — the enumeration shape changed"
        )
        claimed: set[str] = set()
    else:
        claimed = _group_chars(parts[1])

    class_claims, class_problems = _class_list_claims(region)
    claimed |= class_claims
    problems.extend(class_problems)

    missing = SHELL_METACHARS - claimed
    if missing:
        problems.append(
            f"the page's enumeration omits member(s) {', '.join(sorted(repr(m) for m in missing))} — "
            "every member of SHELL_METACHARS must be named by character or by name (#722 AC3)"
        )
    extra = claimed - SHELL_METACHARS
    if extra:
        problems.append(
            f"the page's enumeration claims member(s) {', '.join(sorted(repr(m) for m in extra))} — "
            "not in SHELL_METACHARS (an invented member)"
        )
    return problems


def _class_list_claims(region: str) -> tuple[set[str], list[str]]:
    """The claims of the class-list sentence, and what is wrong with it.

    Class names come from the authority (``METACHAR_CLASSES``): every class must be named in
    the sentence, and the sentence must not name a class the authority does not have.
    """
    problems: list[str] = []
    claimed: set[str] = set()
    if CLASS_LIST_START not in region or CLASS_LIST_END not in region:
        return claimed, ["the class-list sentence anchors are gone — the enumeration shape changed"]

    seg = region[region.index(CLASS_LIST_START) : region.index(CLASS_LIST_END)]
    found: list[str] = []
    spans: list[tuple[str, int]] = []
    for m in re.finditer(r"`([a-z][a-z/-]*)`\s*\(", seg):
        found.append(m.group(1))
        spans.append((m.group(1), m.end() - 1))  # position of the '(' that opens the claim
    authority = [name for name, _ in METACHAR_CLASSES]
    if set(found) != set(authority):
        problems.append(
            f"the class list no longer matches the authority: "
            f"missing={[n for n in authority if n not in found]} "
            f"extra={[n for n in found if n not in authority]} — "
            "class names come from METACHAR_CLASSES; a renamed or invented class reddens"
        )
    for name, open_paren in spans:
        content, why = _span_content(seg, open_paren)
        if why:
            problems.append(f"class {name!r}: {why}")
            continue
        claims, span_problems = _span_claims(content)
        claimed |= claims
        problems.extend(span_problems)
    return claimed, problems


def test_doc_enumeration_matches_the_shipped_set_in_both_directions():
    """#722 AC2+AC3: the page's lists are the set's shadow, and the guard reads them against it.

    Green arm: the shipped page. AC2 arm: the region points at the constant. Then the paired
    negatives (root §2 — a guard that cannot redden is not a guard): the exact omission #722
    reports (CR dropped from BOTH enumeration surfaces) must redden naming the member, and an
    invented character or name must redden naming the invention.
    """
    shipped = DOC.read_text()

    problems = _enumeration_drift(shipped)
    assert not problems, "\n".join(problems)

    assert CONSTANT_POINTER in _region(shipped), (
        "the enumeration region no longer points at " f"{CONSTANT_POINTER} — AC2's pointer is gone"
    )

    # Paired negative 1: CR dropped from both surfaces — the exact #722 omission. The page
    # wraps the phrase across lines, so the plants match on \s+ and prove they fired.
    dropped = re.sub(r"carriage\s+return,\s*NUL\)", "NUL)", shipped)
    dropped = re.sub(r"carriage\s+return,\s*a lone surrogate", "a lone surrogate", dropped)
    assert dropped != shipped, "the drop plant did not fire — the page text moved"
    dropped_problems = _enumeration_drift(dropped)
    assert any(
        "'\\r'" in p for p in dropped_problems
    ), f"the guard let a dropped carriage-return member through: {dropped_problems}"

    # Paired negative 2: an invented character in the refusal group.
    invented = shipped.replace("?``", "? %``")
    assert invented != shipped, "the invention plant did not fire — the page text moved"
    invented_problems = _enumeration_drift(invented)
    assert any("'%'" in p for p in invented_problems), f"the guard let an invented member through: {invented_problems}"

    # Paired negative 3: an invented name in a class claim.
    named = re.sub(r"\(newline,\s*carriage\s+return,\s*NUL\)", "(newline, carriage return, NUL, tab)", shipped)
    assert named != shipped, "the name plant did not fire — the page text moved"
    named_problems = _enumeration_drift(named)
    assert any("tab" in p for p in named_problems), f"the guard let an invented member name through: {named_problems}"
