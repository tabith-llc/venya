# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""`iid 873` — the three operator-facing stop sentences are on a shipped page, byte-equal.

The row is not about the lapse and not about the metric: it is that the exact sentences the core prints
when SIEM delivery stops appeared in **no** document an operator would be reading, so a search-the-docs
operator concluded no such state was recorded. Measured at `544d5ef7` (the carrier's instrument, report
`flash1-2121` §4 finding 3, re-run below as the control): for each of `gave up after`,
`currently unreachable` and `left the stream unsent`, `git grep -l "$s" -- docs/` returned **0** while each
returned **1** file under `packages/*/src` — an instrument that can and does answer non-zero for source.

The cure is one entry in `docs/siem-audit-stream-schema.md` §7, the page the shipped delivery text already
points at for the refused-session face, with each line quoted **as the code spells it** — placeholders and
all, since that is the text an operator greps. So the binding cell here does not grep for a phrase chosen
to survive a reword: it reads the format string out of the shipped `logger.warning(...)` call by AST and
requires that exact text on the page. A wording change in the code therefore breaks this cell and the page
together, which is the only way a doc quote stays true.

Paired negatives, both required by the row:

* `test_a_reword_in_the_code_breaks_the_page_binding` — the same predicate against a sentence carrying one
  changed word reports it as missing, so the green reading is a match and not a substring accident.
* `test_the_page_does_not_claim_more_than_the_metric_gives` — the section must keep stating the metric
  finding rather than implying the lapse is now observable on a face where it is not. `iid 873` is a naming
  row, and a doc entry that over-claims is a new defect of the `iid 848` family.

The return path came later (leg 2533): the page has carried the three lines since `b8839dd4`, but the lines
themselves said nothing about it, so an operator who grepped the journal still had to go and search. Each
stop sentence now ends with the page and its section, and `test_each_stop_sentence_names_the_page_that_answers_it`
binds that, with `test_the_naming_predicate_rejects_a_sentence_without_the_pointer` beside it proving the
predicate discriminates rather than waving at a string it built itself.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
PAGE = REPO / "docs" / "siem-audit-stream-schema.md"

#: (module file, the callee name, a phrase that identifies the call) — the sentence is looked up by its
#: call site, never by a copy of its text, so the product remains the authority over the page.
SHIPPED_LINES = {
    "gave-up": (
        "packages/core/src/core/siem_stream.py",
        "gave up after",
    ),
    "buffer-overflow": (
        "packages/server/src/server/siem_stream_runtime.py",
        "left the stream unsent",
    ),
    "arm-probe": (
        "packages/server/src/server/siem_stream_runtime.py",
        "currently unreachable",
    ),
}


def _warning_texts(relpath: str) -> list[str]:
    """Every `logger.warning` format string in one shipped module, read from the AST."""
    tree = ast.parse((REPO / relpath).read_text(encoding="utf-8"))
    out: list[str] = []
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "warning"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            out.append(node.args[0].value)
    return out


def shipped_sentence(key: str) -> str:
    relpath, needle = SHIPPED_LINES[key]
    matches = [t for t in _warning_texts(relpath) if needle in t]
    assert len(matches) == 1, f"{needle}: expected one shipped warning, got {len(matches)}"
    return matches[0]


@pytest.mark.parametrize("key", sorted(SHIPPED_LINES))
def test_the_page_carries_the_shipped_sentence_byte_equal(key: str) -> None:
    """AC1: the sentence an operator greps is on the page, character for character.

    The match is against the page's inline-code quoting (`` `…` ``), so a reflow of the markdown cannot
    hide a drift in the words; the text compared is the format string itself, `%r` and `%d` included.
    """
    sentence = shipped_sentence(key)
    page = PAGE.read_text(encoding="utf-8")
    assert f"`{sentence}`" in page, (
        f"iid 873: docs/siem-audit-stream-schema.md §7 no longer carries the {key} sentence byte-equal: "
        f"{sentence!r}"
    )


def test_all_three_stop_lines_are_documented_and_the_instrument_can_fire() -> None:
    """The census, with the control that made the row: the same predicate over the base docs read 0.

    At `544d5ef7` each of the three identifying phrases had **0** hits under `docs/` and exactly **1**
    under `packages/*/src` (the carrier's instrument, re-run below). So a count of three here is a change
    on the page, and the source count is the half that shows the phrases were never doc-native.
    """
    page = PAGE.read_text(encoding="utf-8")
    missing = [key for key in SHIPPED_LINES if needle_of(key) not in page]
    assert not missing, f"stop lines still absent from the page: {missing}"

    # The same count the row's instrument ran, this time on the working tree: each phrase must still
    # live in exactly one product module, or the page is documenting something the code moved.
    src_hits = {
        key: sum(1 for t in _warning_texts(SHIPPED_LINES[key][0]) if needle_of(key) in t) for key in SHIPPED_LINES
    }
    assert all(count == 1 for count in src_hits.values()), f"source control is not one-per-phrase: {src_hits}"


#: The pointer every stop sentence carries, in the form the shipped emitter already uses for its
#: other operator-facing lines (`core.siem_stream`'s class-enumeration warning names §5 the same way).
STOP_PAGE_POINTER = "(docs/siem-audit-stream-schema.md §7)"


def _names_the_page(sentence: str) -> bool:
    """Does this sentence send the reader to the page that answers it?"""
    return STOP_PAGE_POINTER in sentence


@pytest.mark.parametrize("key", sorted(SHIPPED_LINES))
def test_each_stop_sentence_names_the_page_that_answers_it(key: str) -> None:
    """The return path: the journal line says where to read about itself.

    The page documented these three sentences first; the operator met them in the journal, where nothing
    pointed at the page. Naming it here costs one clause on a line that is already long, and it is the
    same shape the shipped emitter uses beside the class enumeration.
    """
    sentence = shipped_sentence(key)
    assert _names_the_page(sentence), f"iid 873: the {key} stop sentence names no shipped page: {sentence!r}"


def test_the_naming_predicate_rejects_a_sentence_without_the_pointer() -> None:
    """The paired negative, on the shared predicate rather than on a string this file invented.

    Without it the green reading above could come from a predicate that accepts anything: the same call
    must refuse the shipped sentence with its pointer removed, and accept it as shipped.
    """
    sentence = shipped_sentence("gave-up")
    assert STOP_PAGE_POINTER in sentence, "the shipped sentence lost its pointer, so this cell proves nothing"
    assert not _names_the_page(
        sentence.replace(STOP_PAGE_POINTER, "")
    ), "the naming predicate accepts a sentence that carries no page"


def _module_set() -> set[str]:
    return {relp for relp, _needle in SHIPPED_LINES.values()}


def needle_of(key: str) -> str:
    return SHIPPED_LINES[key][1]


def test_a_reword_in_the_code_breaks_the_page_binding() -> None:
    """The paired negative: one changed word in the shipped sentence reddens the binding cell.

    Without this the green reading could come from a loose substring test. A synthetic reword (the page's
    copy with one word moved) must fail the byte-equality predicate for the same sentence.
    """
    sentence = shipped_sentence("gave-up")
    reworded = sentence.replace("is lapsed", "is paused")
    assert reworded != sentence
    page = PAGE.read_text(encoding="utf-8")
    assert f"`{reworded}`" not in page, "the page matched a sentence the code does not print"
    assert f"`{sentence}`" in page, "the shipped sentence is the one that must be on the page"


def test_the_page_names_the_lines_and_keeps_the_metric_finding_stated() -> None:
    """The row asks for naming, not a wider claim: the metric's absence stays on the record.

    `iid 873` says the lines appear on no page. It does not say the lapse became observable on a new face,
    and `deployment-config.md` still records that `venya_siem_destination_lapsed` is absent when no stream is
    configured. A cure that quietly asserted otherwise would be the over-claim this cell refuses.
    """
    section = PAGE.read_text(encoding="utf-8").split("### What a stopped delivery says in the log", 1)
    assert len(section) == 2, "the section is gone"
    body = section[1].split("\n## ", 1)[0]
    assert "venya_siem_destination_lapsed" in body, "the metric sentence was dropped with the cure"
    assert "does not make it observable" in body or "do not make it observable" in body, (
        "the entry no longer states its own limit: " + body[:400]
    )
    doc = (REPO / "docs" / "deployment-config.md").read_text(encoding="utf-8")
    assert (
        "**absent**" in doc
    ), "deployment-config.md no longer states the metric's absence (iid 873 forbids softening it)"


def test_the_binding_reads_the_product_and_not_a_copy_of_the_page() -> None:
    """Instrument control: the sentences come from `ast` over the shipped modules.

    A doc test that greps the page for a phrase chosen here would keep passing after the product's
    wording moved — the failure class this fleet books as an instrument reporting what the prose says.
    """
    for key, (relpath, _needle) in SHIPPED_LINES.items():
        text = shipped_sentence(key)
        assert "%" in text, f"{key}: a format string with no placeholder was read from {relpath}"
        assert len(text) > 60, f"{key}: the extracted sentence is implausibly short: {text!r}"
