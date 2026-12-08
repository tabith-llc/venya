# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work will be available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""refs #673 AC4 — the installer banner no longer carries the false read-side claim.

The end-of-install notice in ``install-venya-core.sh`` used to tell every operator
that loading an encrypted admin key for admin mTLS was open work and that the
headless pattern waited on it. Part B shipped the read side, the banner was
corrected at ``cbf5398e``, and this cell is the paired negative that keeps the
correction from being quietly reverted: a revert, or a re-anchor from an older
ref, reddens here instead of restoring the false claim in silence.

The predicate is the PRINTED string, not the source lines. The ticket's two false
clauses are quoted from the operator's terminal, and the banner wraps across
``echo`` lines in the source — "loading" ends one line and the clause continues on
the next — so a raw-source substring assertion cannot carry the clauses verbatim
and would PASS at the pre-fix ref, proving nothing. ``_printed_banner`` renders
the echo block back into the one text the terminal showed, as the paragraph the
ticket quotes it from: each line's indent stripped, lines joined with one space,
which is how the source wraps (at word boundaries). A renderer that kept the
indents would join the wrap points into multi-space runs and the verbatim clauses
would miss them — measured, not feared: the first draft of this cell did exactly
that and its clause cell passed at ``cbf5398e^`` while the screen net caught it.
Every assertion below reads that rendering. The ticket's own sweep screen
(``read-side work``, ``until that lands``, case-insensitive) is the second net: the
wording is refused in any wrapping, not only in the two forms this row happened
to measure.

The AC2 survivors are asserted PRESENT as well, so the cell cannot pass on an
installer that simply lost the banner: the encrypted-at-rest fact and the 403
sentence are true on every face this cell has seen and must stay true on every
future one. Hand-typed string assertions are what AC4 permits here, precisely
because the artifact is a printed string — no harness, no run of the installer.

Home, chosen and measured: a sibling at the tests/ ROOT rather than beside
``tests/e2e/test_infra.py``, because the e2e tree cannot carry a gate cell — its
conftest imports Playwright at module level (absent from the root dev venv, so
the tree does not even collect there) and its session-autouse fixture skips every
test without ``VENYA_TEST_SERVER_URL``, which would leave this cell inert in every
default run. A revert must redden where runs happen.
"""

from pathlib import Path

INSTALLER = Path(__file__).resolve().parents[1] / "install-venya-core.sh"

#: The two false clauses, verbatim from the #673 ticket body — the strings the
#: cell must reject. Clause 1 is the capability claim, clause 2 the freshness
#: claim that actively mis-steers; the ticket rules them ONE act (R-565-3), and
#: this cell refuses either one alone coming back.
FALSE_CLAUSE_CAPABILITY = "loading an encrypted admin key for admin mTLS is the open read-side work"
FALSE_CLAUSE_FRESHNESS = "Until that lands, the headless admin pattern on this core is the machine-plane pair above"

#: The screen the ticket's own sweep ran, case-insensitive, over the printed
#: banner: neither phrase may appear there in any wrapping.
SCREEN_TOKENS = ("read-side work", "until that lands")

#: The AC2 survivors: true sentences a fix must not delete on the way to
#: silencing the false ones. "A fix that deletes the 403 line to shorten the
#: banner fails this cell" — in the ticket's words.
AC2_SURVIVORS = (
    "encrypted at rest",
    "With neither credential, admin endpoints answer 403",
)


def _printed_banner(script_text: str) -> str:
    """The banner as the operator's terminal sees it: the echo block joined.

    Joined as the paragraph the ticket quotes: each line's leading indent stripped
    and the lines joined with one space, because the source wraps the clauses at
    word boundaries and the indent is presentation, not wording. Keeping the
    indents would join the wrap points into multi-space runs the verbatim clauses
    then miss — the first draft's measured failure at ``cbf5398e^``.

    The block starts at the one line naming the renewed pair and runs through the
    contiguous ``echo`` lines that follow; a second start, or a block that moved
    out of echo form, is a finding rather than a silent zero-match.
    """
    lines = script_text.splitlines()
    starts = [i for i, line in enumerate(lines) if "Note on the renewed pair" in line]
    assert len(starts) == 1, f"the banner block is not unique in {INSTALLER}: {len(starts)} starts found"
    rendered: list[str] = []
    for line in lines[starts[0] :]:
        stripped = line.strip()
        if stripped.startswith('echo "'):
            rendered.append(stripped[len('echo "') :].rstrip('"').strip())
        elif rendered:
            break
    assert rendered, f"the banner block at {INSTALLER} carries no echo line to render"
    return " ".join(rendered)


def test_the_banner_carries_neither_false_clause() -> None:
    """The paired negative itself: both false clauses, verbatim, absent from the printed banner."""
    banner = _printed_banner(INSTALLER.read_text(encoding="utf-8"))
    for clause in (FALSE_CLAUSE_CAPABILITY, FALSE_CLAUSE_FRESHNESS):
        assert clause not in banner, (
            f"the installer banner still tells the operator a false claim — a revert or an "
            f"older-ref re-anchor restored it: {clause!r}"
        )


def test_the_ticket_screen_finds_nothing_in_the_banner() -> None:
    """The ticket's sweep screen, case-insensitive: the wording is refused in any wrapping."""
    banner = _printed_banner(INSTALLER.read_text(encoding="utf-8")).lower()
    for token in SCREEN_TOKENS:
        assert token not in banner, (
            f"the ticket's own screen still fires on the printed banner: {token!r} — the "
            "false claim is back in some wrapping this cell must name"
        )


def test_the_true_sentences_survive() -> None:
    """The AC2 survivors are present: the cell cannot pass on an installer that lost the banner."""
    banner = _printed_banner(INSTALLER.read_text(encoding="utf-8"))
    for sentence in AC2_SURVIVORS:
        assert sentence in banner, (
            f"the banner lost a true sentence — shortening it into silence is not the cure "
            f"#673 asks for: {sentence!r}"
        )
