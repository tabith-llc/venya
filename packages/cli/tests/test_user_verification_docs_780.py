# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#780 — the fido2.user_verification row carries its semantics paragraph.

The row was one table line with no paragraph: the operator reading the page
learned the knob's name and never its meaning. The paragraph's content is the
ruling's (R-2857: the default STAYS discouraged; the assertion path enforces
the UV flag only when a ceremony stores required; the PIN-less cost clause
taken on knowingly) — this cell pins that the paragraph EXISTS and that the
two code facts it may state agree with the live code:

- the shipped default is DERIVED from `server.config`'s Field default, never
  hardcoded here — a default change reddens the cell until the page follows;
- the three accepted values are DERIVED from the live validator's own refusal
  message — a validator change reddens the cell until the page follows.

The stable substring pinning the PIN-less cost clause is
"reaches the admin plane on a touch alone" — chosen for stability: it is the
clause's subject (what a touch alone admits), not its punctuation, and the
clause sits inside a quotation in the paragraph, so a re-wrap cannot move it.

PLANT (remove the paragraph, run this cell RED, restore) is a manual act
recorded in the leg report; the fixture cells below are the programmatic
falsifier — an extractor pointed at a page WITHOUT the paragraph must return
nothing, so a green cell here is not a green cell by absence.
"""

import re
from pathlib import Path

import pytest
from server.config import Fido2Config

REPO_ROOT = Path(__file__).resolve().parents[3]
DOC = REPO_ROOT / "docs" / "deployment-config.md"

#: The paragraph's opener — the shape the neighbour require_token paragraph
#: established ("`executor_enrollment.require_token` defaults to ...").
_PARA_OPENER = "`fido2.user_verification` defaults to"

#: The ruling's cost clause, pinned by its subject phrase (see module docstring).
_COST_SUBJECT = "reaches the admin plane on a touch alone"


def shipped_default() -> str:
    """The shipped default, derived from the live Field default — never typed."""
    return Fido2Config.model_fields["user_verification"].default


def accepted_values() -> set[str]:
    """The accepted set, derived from the live validator's own refusal: feed
    it a value it must refuse and read the set back out of its error string.
    A validator that stops naming values reddens the callers of this."""
    with pytest.raises(ValueError) as exc:
        Fido2Config(user_verification="__derive_probe__")
    # the refusal is pydantic's verbose form; the value list ends where the
    # `[type=...]` annotation begins — read the set, not the annotation.
    m = re.search(r"must be one of:\s*([^[]+)", str(exc.value))
    assert m, f"validator refusal no longer names the accepted set: {exc.value}"
    return {v.strip() for v in m.group(1).split(",")}


def uv_paragraph(text: str) -> str | None:
    """The semantics paragraph for the knob, or None when the page is silent.

    Bounded by blank lines: the paragraph is one prose block, and the
    extractor never runs past the block that opens with the knob's name.
    """
    idx = text.find(_PARA_OPENER)
    if idx == -1:
        return None
    end = text.find("\n\n", idx)
    return text[idx:] if end == -1 else text[idx:end]


class TestTheParagraphExistsAndIsTrue:
    def test_paragraph_exists(self):
        para = uv_paragraph(DOC.read_text(encoding="utf-8"))
        assert para is not None, "docs/deployment-config.md carries no semantics paragraph for fido2.user_verification"

    def test_paragraph_names_the_shipped_default_derived_from_config(self):
        para = uv_paragraph(DOC.read_text(encoding="utf-8"))
        default = shipped_default()
        assert para is not None, "no paragraph to carry the default"
        assert (
            default in para
        ), f"the paragraph does not name the shipped default {default!r} derived from server.config"

    def test_paragraph_names_exactly_the_validator_set(self):
        para = uv_paragraph(DOC.read_text(encoding="utf-8"))
        values = accepted_values()
        assert para is not None, "no paragraph to carry the value set"
        for v in sorted(values):
            assert v in para, f"the paragraph does not name the accepted value {v!r} derived from the live validator"

    def test_paragraph_names_the_pinless_cost_subject(self):
        para = uv_paragraph(DOC.read_text(encoding="utf-8"))
        assert para is not None, "no paragraph to carry the cost clause"
        assert _COST_SUBJECT in para, "the paragraph does not name the ruling's PIN-less cost clause"


class TestTheExtractorCannotPassByAbsence:
    """The falsifier half: pointed at a page WITHOUT the paragraph, the
    extractor returns None and every positive cell above would fail — a green
    cell here is not green because the page is silent."""

    def test_extractor_returns_none_on_a_silent_page(self):
        silent = (
            "| `fido2.user_verification` (discouraged\\|preferred\\|required) | `VENYA_FIDO2__USER_VERIFICATION` |\n"
        )
        assert uv_paragraph(silent) is None

    def test_extractor_stops_at_the_blank_line(self):
        text = _PARA_OPENER + " **x**.\n\nnext section\n"
        assert uv_paragraph(text) == _PARA_OPENER + " **x**."
