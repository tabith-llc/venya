# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#777 — the release changelog must credit a verb the parser actually carries.

The defect: `CHANGELOG.md` credited `venya executor register` — a verb the CLI does not have.
The parser's executor verb group is `exec`, and `git grep -c 'add_parser("executor"'` over
`cli.py` reads zero. The cure is the verb name on that one changelog line; the sentence's
substance (the enrollment-token install recipe) was not in question.

The guard derives the credited verb from the LIVE parser — the executor-lifecycle verb group's
registered name — and compares it to the verb the changelog line credits. Nothing here
hardcodes `exec`: a future verb rename reddens THIS cell (the changelog record drifts out of
sync with the parser) instead of letting the record lie again. The changelog line is named by
its substance, not its line number.
"""

import argparse
import re
from pathlib import Path

from venya_cli.cli import create_parser

REPO_ROOT = Path(__file__).resolve().parents[3]
CHANGELOG = REPO_ROOT / "CHANGELOG.md"

#: The changelog line is identified by its substance — the enrollment-token install recipe —
#: not by its number. Line numbers move; the sentence is the record.
LINE_MARKER = "one-use enrollment token"

#: The credited verb on that line: `venya <verb> register`.
CREDIT_RE = re.compile(r"`venya ([A-Za-z0-9_-]+) register`")

#: The verb-group help text that identifies the executor lifecycle group in the parser.
GROUP_HELP_MARKER = re.compile(r"executor lifecycle", re.IGNORECASE)


def _executor_verb_from_parser() -> str:
    """The parser's executor-lifecycle verb group name, derived — never hardcoded.

    The group is found by its help text; exactly one may match, and the match must be a
    registered top-level subcommand. A parser that renames or drops the group fails loudly
    here rather than silently matching nothing.
    """
    root = create_parser()
    top_choices: set[str] = set()
    found: list[str] = []
    for action in root._actions:
        if not isinstance(action, argparse._SubParsersAction):
            continue
        top_choices |= set(action.choices)
        for pseudo in action._choices_actions:
            if GROUP_HELP_MARKER.search(pseudo.help or ""):
                found.append(pseudo.dest)
    assert len(found) == 1, f"expected exactly one executor-lifecycle verb group, found {found}"
    verb = found[0]
    assert verb in top_choices, f"the derived verb {verb!r} is not a registered subcommand"
    return verb


def _credited_verb(text: str) -> str:
    """The verb the changelog's executor-registration line credits, derived from its substance."""
    lines = [line for line in text.splitlines() if LINE_MARKER in line]
    assert len(lines) == 1, f"expected exactly one registration-recipe line, found {len(lines)}"
    match = CREDIT_RE.search(lines[0])
    assert match, f"the registration-recipe line credits no `venya <verb> register`: {lines[0]!r}"
    return match.group(1)


class TestChangelogCreditsARealVerb:
    def test_changelog_credits_the_verb_the_parser_carries(self):
        """THE GUARD: the changelog's credited verb IS the parser's verb group name.
        A verb rename reddens this cell until the changelog record follows."""
        credited = _credited_verb(CHANGELOG.read_text(encoding="utf-8"))
        derived = _executor_verb_from_parser()
        assert credited == derived, (
            f"CHANGELOG credits 'venya {credited} register' but the parser's " f"executor verb group is '{derived}'"
        )

    def test_wrong_verb_form_reads_zero(self):
        """Paired negative: the fabricated `executor` verb group appears nowhere as a credit."""
        text = CHANGELOG.read_text(encoding="utf-8")
        assert "venya executor register" not in text

    def test_planted_wrong_verb_reddens_the_check(self):
        """The self-contained negative: the derivation fed a planted `executor`-credited line
        reads the planted verb and rejects it against the parser. A check that cannot fail is
        decoration — this cell fails if the parser ever carries `executor` itself (the defect
        returning) or if the derivation stops reading the line."""
        derived = _executor_verb_from_parser()
        assert derived != "executor", "the parser's verb IS the fabricated name — the defect is back"
        planted = f"- `venya executor register` prints a recipe with {LINE_MARKER}\n"
        assert _credited_verb(planted) == "executor", "the derivation did not read the planted line"
        assert "executor" != derived, "the comparison accepted the planted wrong verb"
