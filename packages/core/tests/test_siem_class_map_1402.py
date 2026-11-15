# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""The class map the owner ruled in `R-2964`, and the visibility that licenses the quiet half.

Leg 1402. What each cell is the negative of is written beside it, because `R-2943` cl.2 and root §2 both
ask for the pair rather than the assertion:

- the map covers the ledger's own vocabulary, checked against the schema document that owns it — and the
  instrument that could have failed it is named in the cell;
- a selected class ships and an unselected class does not, in one run over one buffer, so "everything
  ships" cannot pass;
- `R-2964` cl.3's three named consequences each get a cell: login failures ship, role writes ship, session
  begin/end stay quiet — the last one **while the suppression summary still names them**, which is the
  pairing the clause is actually about;
- the summary carries names and counts and refuses to carry anything else.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path

import pytest
from core.siem_stream import (
    DEFAULT_SELECTED_CLASSES,
    EVENT_CLASSES,
    SUPPRESSION_EVENT_TYPE,
    SiemEmitter,
    build_suppression_summary_fields,
    classify_event_type,
)

REPO = Path(__file__).resolve().parents[3]
SCHEMA_DOC = REPO / "docs" / "siem-audit-stream-schema.md"
# The event types the ledger can hold, read out of the product's own source at test time.
_SCOPED = ["packages/server/src", "packages/core/src", "packages/executor/src"]

PARKED = {"relay_refused"}


def _row(event_id: int, event_type: str, fields: dict | None = None) -> dict:
    return {
        "id": event_id,
        "event_type": event_type,
        "user_id": "executor-1",
        "fields": fields or {},
        "timestamp": datetime.now(UTC),
    }


def _emitter(**kw) -> SiemEmitter:
    return SiemEmitter(
        selected_classes=kw.pop("selected_classes", DEFAULT_SELECTED_CLASSES),
        max_buffer_size=kw.pop("max_buffer_size", 100),
        source_host="core.test",
        **kw,
    )


def _doc_map() -> dict[str, str]:
    """The class table as the schema document states it — the enumeration's authoritative home."""
    text = SCHEMA_DOC.read_text()
    section = text[text.index("## 5. Event classes") : text.index("## 6. Three parse recipes")]
    return {m.group(1): m.group(2) for m in re.finditer(r"^\| `([a-z0-9_]+)` \| `(\w+)` \|", section, re.MULTILINE)}


def _ledger_vocabulary() -> set[str]:
    """Every event type the product can write an audit row for, read from source rather than remembered.

    Three readers, and the choice of reader is the point. A regex over `EVENT_TYPES = ( ... )` in
    `executor/audit.py` stops at the `)` inside a comment inside that tuple and silently loses
    `relay_refused` — measured at leg 1399, where it made the vocabulary read 55 instead of 56. So the
    tuple is walked with the AST, the lifecycle names are resolved through their own module's namespace
    (a free string there is already a test failure), and every `event_type = "literal"` is swept in.
    """
    import ast

    vocab: set[str] = set()
    for scoped in _SCOPED:
        for path in sorted((REPO / scoped).rglob("*.py")):
            src = path.read_text()
            vocab.update(re.findall(r'event_type\s*=\s*"([a-z0-9_]+)"', src))
            try:
                tree = ast.parse(src)
            except SyntaxError:
                continue
            for node in tree.body:
                # EVENT_TYPES and nothing else: it is the tuple AuditLogger.emit() actually gates on, and
                # sweeping every UPPER_CASE tuple would fold in permission names and statuses that are not
                # event types at all (measured: 9 false names, among them "administrative" and "status").
                if (
                    isinstance(node, ast.Assign)
                    and isinstance(node.targets[0], ast.Name)
                    and node.targets[0].id == "EVENT_TYPES"
                    and isinstance(node.value, ast.Tuple | ast.List)
                ):
                    vocab.update(
                        el.value for el in node.value.elts if isinstance(el, ast.Constant) and isinstance(el.value, str)
                    )
    vocab.update(n for n in _lifecycle_names())
    return {v for v in vocab if re.fullmatch(r"[a-z][a-z0-9_]{4,}", v)}


def _lifecycle_names() -> set[str]:
    """The admin-lifecycle writer's accepted set, as the strings it writes — not the constant names.

    `audit_lifecycle.py` gates on a set of UPPER_CASE names and each one is assigned a lowercase string in
    the same file, so both halves are read from that file's AST. Resolving names to values here is what lets
    the map be checked against the wire vocabulary instead of against Python identifiers.
    """
    import ast

    src = (REPO / "packages/server/src/server/audit_lifecycle.py").read_text()
    tree = ast.parse(src)
    values = {
        node.targets[0].id: node.value.value
        for node in tree.body
        if isinstance(node, ast.Assign)
        and isinstance(node.targets[0], ast.Name)
        and node.targets[0].id.isupper()
        and isinstance(node.value, ast.Constant)
        and isinstance(node.value.value, str)
    }
    block = re.search(r"known = \{(.*?)\}\n", src, re.DOTALL)
    assert block, "the lifecycle writer's accepted set changed shape — correct the reader, do not skip it"
    names = set(re.findall(r"\b([A-Z][A-Z0-9_]{3,})\b", block.group(1)))
    unresolved = names - set(values)
    assert not unresolved, f"accepted-set constants no longer resolve in their own module: {sorted(unresolved)}"
    return {values[n] for n in names}


class TestMapIsComplete:
    def test_T1402_every_ledger_name_is_mapped_or_namedly_parked(self):
        vocab = _ledger_vocabulary()
        unmapped = {n for n in vocab if classify_event_type(n) is None}
        assert unmapped == PARKED, f"unmapped and not parked: {sorted(unmapped - PARKED)}"

    def test_T1402_the_reader_found_the_whole_vocabulary_not_a_subslice_of_it(self):
        """The negative this cell exists to make impossible.

        A completeness check passes silently when its own reader under-counts, and that is exactly how leg
        1396's regex lost `relay_refused` and reported 55 for a 56-name vocabulary. So the floor is asserted
        by part: all 5 executor spool types, all 39 lifecycle types, and no name counted twice.
        """
        vocab = _ledger_vocabulary()
        lifecycle = _lifecycle_names()
        assert len(lifecycle) == 39, f"the lifecycle accepted set resolved to {len(lifecycle)} names"
        for name in (
            "credential_injected",
            "command_executed",
            "command_rejected",
            "token_revocation_failed",
            "relay_refused",
        ):
            assert name in vocab, f"the executor's own gate type {name} is missing from the reader"
        assert lifecycle <= vocab, sorted(lifecycle - vocab)
        assert len(vocab) == 56, f"vocabulary is {len(vocab)} names, expected 56 — the reader changed, not the ledger"

    def test_T1402_the_code_map_and_the_schema_document_agree(self):
        """`R-2963` cl.1: a class assignment and its reason land together, doc first (`R-2956` cl.5)."""
        doc = _doc_map()
        assert doc, "the document's §5 table parsed to nothing — the instrument is broken, not the map"
        from core.siem_stream import _EVENT_TYPE_CLASS

        assert doc == _EVENT_TYPE_CLASS, {
            "only in code": sorted(set(_EVENT_TYPE_CLASS) - set(doc)),
            "only in doc": sorted(set(doc) - set(_EVENT_TYPE_CLASS)),
            "class disagree": sorted(n for n in set(doc) & set(_EVENT_TYPE_CLASS) if doc[n] != _EVENT_TYPE_CLASS[n]),
        }

    def test_T1402_every_mapped_name_carries_a_disclosure_reason_on_the_page(self):
        """An unreasoned assignment is the defect `R-2963` exists to stop, so the reason is the assertion."""
        text = SCHEMA_DOC.read_text()
        section = text[text.index("## 5. Event classes") : text.index("## 6. Three parse recipes")]
        rows = re.findall(r"^\| `([a-z0-9_]+)` \| `\w+` \| (.+) \|$", section, re.MULTILINE)
        thin = [n for n, reason in rows if len(reason.split()) < 5]
        assert not thin, f"names with no disclosure statement: {thin}"
        assert len(rows) == len({n for n, _ in rows}), "a name appears twice in the document's class table"

    def test_T1402_the_classes_are_exactly_the_ruled_three(self):
        assert set(EVENT_CLASSES) == {"administrative", "security", "informational"}
        for name in _doc_map().values():
            assert name in EVENT_CLASSES, f"{name} is not one of the three ruled classes"


class TestSelectionControlPairedNegatives:
    def test_T1402_selected_class_ships_unselected_does_not_same_run_same_buffer(self):
        """`R-2943` cl.2's pair in one cell: the shipped row is the control's positive arm."""
        e = _emitter(selected_classes=("administrative",))
        shipped = e.offer(_row(1, "command_executed"))
        withheld = e.offer(_row(2, "command_rejected"))
        assert shipped is not None and shipped.startswith("<14>1 ")
        assert withheld is None, "a class the operator did not select produced bytes"
        assert e.pending_lines() == [shipped]

    def test_T1402_login_failures_ship(self):
        """`R-2964` cl.3: suppressing failures while shipping successes inverts the threat model."""
        e = _emitter()
        line = e.offer(_row(1, "login_failed", {"outcome": "failed", "mode": "cli", "reason": "bad_assertion"}))
        assert line is not None, "login_failed is not in a shipped-on class"
        assert json.loads(line.rsplit(" - ", 1)[1])["event_type"] == "login_failed"

    def test_T1402_role_writes_ship(self):
        """`R-2964` cl.3: a role modification is privilege-change evidence."""
        e = _emitter()
        for i, name in enumerate(("role_created", "role_updated", "role_deleted", "member_added", "member_removed"), 1):
            assert e.offer(_row(i, name)) is not None, f"{name} is not in a shipped-on class"

    def test_T1402_session_begin_end_stay_quiet_while_the_summary_names_them(self):
        """cl.2 and cl.3 tested as one, because the quiet half is licensed by the visibility, not alone."""
        e = _emitter()
        assert e.offer(_row(1, "session_started")) is None
        assert e.offer(_row(2, "session_ended")) is None
        assert e.pending_lines() == [], "a quiet row reached the wire"
        summary = e.suppression_summary_row()
        assert summary is not None
        assert summary["fields"]["suppressed_types"] == ["session_ended", "session_started"]
        assert summary["fields"]["suppressed_count"] == 2
        line = e.offer({**_row(3, SUPPRESSION_EVENT_TYPE), "fields": summary["fields"]})
        assert line is not None, "the summary event is not in a shipped-on class, so the quiet half is silence"
        assert json.loads(line.rsplit(" - ", 1)[1])["fields"]["suppressed_types"] == [
            "session_ended",
            "session_started",
        ]

    def test_T1402_the_parked_name_suppresses_and_is_named_by_the_summary(self):
        """An unmapped name is invisible to nobody: zero bytes, and the collector is told the type."""
        e = _emitter()
        assert e.offer(_row(1, "relay_refused")) is None
        assert "relay_refused" in e.suppression_summary_row()["fields"]["suppressed_types"]


class TestSuppressionSummary:
    def test_T1402_fires_once_on_a_real_suppression_and_then_stays_quiet(self):
        e = _emitter()
        e.offer(_row(1, "relay_refused"))
        first = e.suppression_summary_row()
        assert first is not None and first["event_type"] == SUPPRESSION_EVENT_TYPE
        assert e.suppression_summary_row() is None, "the summary repeats without anything new suppressed"
        e.offer(_row(2, "unknown_future_type"))
        second = e.suppression_summary_row()
        assert second["fields"]["suppressed_types"] == ["unknown_future_type"], "names are not cleared per statement"
        assert second["fields"]["suppressed_count"] == 2, "the count is not process-lifetime"

    def test_T1402_carries_names_and_counts_and_cannot_carry_a_payload(self):
        """'names only, never payloads' is the clause; the argument list is the shape that enforces it."""
        fields = build_suppression_summary_fields(suppressed_count=3, suppressed_types=["b_type", "a_type"])
        assert fields == {
            "suppressed_count": 3,
            "suppressed_types": ["a_type", "b_type"],
            "counter_scope": "process",
        }
        assert fields["counter_scope"] == "process", "a process-lifetime number must say so (R-2950 discipline)"

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"suppressed_count": 0, "suppressed_types": ["x"]},
            {"suppressed_count": 1, "suppressed_types": []},
        ],
        ids=["zero-count", "empty-name-list"],
    )
    def test_T1402_refuses_an_empty_statement(self, kwargs):
        """The negative paired to the builder: an empty summary would pose as evidence of nothing suppressed."""
        with pytest.raises(ValueError):
            build_suppression_summary_fields(**kwargs)

    def test_T1402_the_summary_is_in_the_security_class_so_the_defaults_ship_it(self):
        """A receiver cannot be configured back into blindness by the shipped default (`R-2950`'s rule, reused).

        Stated as a class fact, not an immunity: the selection control is the ruled mechanism
        (`R-2943` cl.1), so an operator who deselects every class gets nothing, including this row. What the
        clause requires is that the summary is not in the class an operator would have to go looking for.
        """
        assert classify_event_type(SUPPRESSION_EVENT_TYPE) == "security"
        assert "security" in DEFAULT_SELECTED_CLASSES
        e = _emitter()
        line = e.offer(
            {
                **_row(1, SUPPRESSION_EVENT_TYPE),
                "fields": {"suppressed_count": 1, "suppressed_types": ["session_started"], "counter_scope": "process"},
            }
        )
        assert line is not None

    def test_T1402_no_timer_lives_in_the_emitter(self):
        """`R-2964` cl.2: a second independent cadence would be a defect against the clause."""
        from core import siem_stream

        offenders = [
            n for n in vars(siem_stream) if re.search(r"interval|period|heartbeat|sleep|timer", n, re.IGNORECASE)
        ]
        assert offenders == [], f"a cadence constant appeared in the emitter: {offenders}"
