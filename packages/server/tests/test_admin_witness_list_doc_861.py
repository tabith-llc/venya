# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""`iid 861` — the admin witness list carries no CRL arm, and the executor poll keeps its CRL witness.

R-3330 withdrew the CRL arm of the R-3146 instrument list for ADMIN-plane scoring: the served CRL
answers the executor plane only (populated from `ExecutorCertRevocation` alone; the admin builder has
no product caller), so a CRL read can never witness an admin revocation, and a seat scoring an admin
revoke through it scores an unmet cell no work can meet. The amended list is restated ONCE, in
`docs/cert-rotation-runbook.md` §4; every other doc labels its revocation-list/CRL hit by plane and
points there.

The paired negative is the reason this cell has two readings, not one (AC3): a sweep that removes CRL
language wholesale would break a TRUE sentence about the executor plane — the executor poll path
genuinely reads the served CRL (`routes/executors.py`, and the runbook's "Executor-side detection"
describes that poll) — to fix a false one about the admin plane. So the cell asserts BOTH: the admin
instrument list names no CRL, and the executor-side CRL witness survives, word for word where the
anchor is a shipped fact (`docs/beta-known-limitations.md`'s "populated from" sentence).

`test_the_crl_arm_predicate_rejects_a_planted_arm` is the control that keeps the first reading honest:
the same predicate, run against a synthetic section carrying a planted CRL instrument, must name it —
a guard that cannot fail is not a guard.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
DOCS = REPO / "docs"
RUNBOOK = DOCS / "cert-rotation-runbook.md"
BETA = DOCS / "beta-known-limitations.md"

#: The stated-once home of the amended list. Anchored by heading, never by line number.
LIST_HEADING = "### Scoring an admin-plane revocation"

#: The residual the drafter recorded as NOT covered — stated once so no later seat counts it as
#: covered. The exact words the runbook carries.
RESIDUAL_MARKER = "none of these instruments checks that the"


def _admin_list_section() -> str:
    text = RUNBOOK.read_text(encoding="utf-8")
    assert LIST_HEADING in text, "the amended witness list is not in the cert-rotation runbook"
    section = text[text.index(LIST_HEADING) :]
    return section[: section.index("\n## ")] if "\n## " in section else section


def _crl_arms(instruments: list[str]) -> list[str]:
    """The instruments that smuggle a CRL read into an admin witness list."""
    return [i for i in instruments if "crl" in i.lower()]


def _numbered_instruments(section: str) -> list[str]:
    """The numbered list's items as PARAGRAPHS — item 5 wraps across source lines."""
    return re.findall(r"(?ms)^\d+\..+?(?=\n\s*\n|\Z)", section)


def test_the_admin_witness_list_carries_no_crl_arm():
    section = _admin_list_section()
    instruments = _numbered_instruments(section)
    assert len(instruments) == 5, f"R-3330's list has five instruments, the section numbers {len(instruments)}"
    assert not _crl_arms(instruments), f"a CRL arm rode into the admin list: {_crl_arms(instruments)}"
    # The five name the admin surfaces the ruling states, by symbol or path:
    joined = " ".join(instruments)
    assert "admin_cert_revocations" in joined, "the row's surface is not named"
    assert "population row" in joined, "the population-row state is not named"
    assert "admin_cert_revoked" in joined, "the audit event is not named"
    assert "/var/lib/venya/revocation" in joined, "the durable record's directory is not named"
    assert "403" in joined and "N/A-with-reason" in joined, "the live door refusal is not named with its N/A rule"
    # The withdrawal is stated, and the distribution-path absence is cited, not restated:
    assert "withdrawn" in section.lower(), "the section does not say the CRL arm is withdrawn"
    assert "662" in section, "the section does not cite iid 662 for the unwritten distribution path"


def test_the_residual_is_stated_exactly_once():
    hits = {p.name: p.read_text(encoding="utf-8").count(RESIDUAL_MARKER) for p in sorted(DOCS.glob("*.md"))}
    stated = {name: n for name, n in hits.items() if n}
    assert stated == {RUNBOOK.name: 1}, f"the residual is stated {stated}, not once in the runbook alone"


def test_the_list_is_restated_once_and_pointed_to_elsewhere():
    text = RUNBOOK.read_text(encoding="utf-8")
    assert text.count(LIST_HEADING) == 1, "the amended list's home is not unique"
    # The clause text is copied by no other page — the others point at §4 instead:
    clause = "The row in `AdminCertRevocation`"
    copies = [p.name for p in sorted(DOCS.glob("*.md")) if clause in p.read_text(encoding="utf-8")]
    assert copies == [RUNBOOK.name], f"the list was copied into {copies}, not pointed at"


def test_the_executor_poll_description_still_names_its_witness():
    """The paired negative's executor half: the CRL survives where it is the correct witness."""
    text = RUNBOOK.read_text(encoding="utf-8")
    assert "Executor-side detection" in text, "the runbook's executor poll description is gone"
    assert "/executors/certs/revocation-list" in text, "the polled endpoint is gone"
    # The amended list's own executor paragraph must still name the CRL as the executor instrument:
    section = _admin_list_section()
    assert (
        "ExecutorCertRevocation" in section and "CRL instrument" in section
    ), "the section no longer states the executor plane's unchanged ruling"
    # And the shipped fact the ruling rests on is unweakened, by the anchor string:
    beta = BETA.read_text(encoding="utf-8")
    assert (
        "populated from" in beta and "ExecutorCertRevocation" in beta
    ), "the beta-known-limitations anchor sentence was weakened"


def test_the_crl_arm_predicate_rejects_a_planted_arm():
    """Control: the reading above can fail. A predicate that cannot redden is not a guard."""
    planted = _numbered_instruments(
        "### Scoring an admin-plane revocation\n\n"
        "1. The row in `AdminCertRevocation`.\n\n"
        "2. The serial appearing in the served CRL.\n"
    )
    arms = [a.strip() for a in _crl_arms(planted)]
    assert arms == ["2. The serial appearing in the served CRL."], f"the planted CRL arm was not named: {arms}"
