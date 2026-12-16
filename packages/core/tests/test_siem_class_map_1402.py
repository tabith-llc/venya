# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""The class map ruled in `R-2964`, and the visibility that licenses the quiet half.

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

#: Names the ledger writes and this map deliberately does NOT assign: suppressed by the rule above and named by
#: `audit_suppressed`. #743 parked FOUR: the agent attestation door (#743) gained four ledger writers — the
#: ceremony pair (mint, credential renewal — the renewal writer arrived as `agent_renewal_challenged` and was
#: renamed `agent_credential_renewed` by PB-367 agent-renew when renewal became credential-borne), the issuance
#: row, and the C-1 admission refusal. Which class an
#: authorization ceremony or a door refusal ships is a ruling (R-2963 cl.1 keeps an assignment and its reason
#: together; R-3027's adoption of the three late names is the precedent), so the builder names them here and on
#: the schema page and they ship no bytes until their class is ruled. The operator-alerting half of the refusal
#: family does not wait on that ruling: venya_agent_admission_refusals_total carries it from this leg.
#: Empty before #743 — R-3027 cl.3 had adopted all three of its names onto `security`.
PARKED: set[str] = {
    "agent_minted",
    "agent_credential_renewed",
    "agent_credential_issued",
    "agent_admission_refused",
}

#: The three names `R-3027` adopted, pinned by name so a quiet move of one of them off `security` reddens the
#: cell that ships them rather than passing on a count.
ADOPTED_BY_3027 = ("egress_denied", "egress_log_unreadable", "relay_refused")


def _doc_parked_names() -> set[str]:
    """The parked list as the page states it — the bullets under the "does not map" section, empty by ruling.

    The class table is already read out of this document and compared to `_EVENT_TYPE_CLASS`; the parked names
    are the other half of the same promise, so they get the same treatment instead of living only in a test
    constant. `text.index` raises if the section moves: an absent parked section is an instrument fault, and it
    reads red rather than green.
    """
    text = SCHEMA_DOC.read_text()
    start = text.index("### The names this section does not map")
    section = text[start : text.index("The `audit_gap` and", start)]
    return {m.group(1) for m in re.finditer(r"^- `([a-z0-9_]+)` —", section, re.MULTILINE)}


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


def _doc_suppression_fields(text: str) -> set[str]:
    """The `audit_suppressed` field names as the schema page states them — the LEADING run of each bullet.

    Only the run before the em dash counts: a bullet's prose backticks VALUES (`process`,
    `unenumerated_type`), and reading those as field names would let the page pass by naming anything
    anywhere. The section start is an `str.index`, so a moved heading is an instrument fault that reads
    red rather than empty.
    """
    start = text.index("`audit_suppressed`, class `security`, whose fields are:")
    section = text[start : text.index("Why the row must self-describe", start)]
    return {
        name
        for line in section.splitlines()
        if line.startswith("- `")
        for name in re.findall(r"`([a-z_]+)`(?: / )?", line.split(" \u2014")[0])
    }


def _doc_map(page: str | None = None) -> dict[str, str]:
    """The class table as the schema document states it — the enumeration's authoritative home.

    `page` is optional so a paired negative (C5(2), leg 1997) can hand it a mutated copy in memory and see
    its own plant reddened; with no argument it reads the shipped page, which is every other caller's need.
    """
    text = SCHEMA_DOC.read_text() if page is None else page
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
        assert unmapped == PARKED, f"unmapped={sorted(unmapped)} parked={sorted(PARKED)} — the two must be one list"

    def test_T1402_a_name_in_neither_the_map_nor_parked_reddens_the_check(self):
        """Paired negative for the cell above: a completeness check that cannot fail is not one.

        `PARKED` is a list a leg can widen, and widening it is how an unruled name goes quiet — so the same
        expression the real cell asserts on is run against a name that is in no table and on no parked list. If
        this passes, the check above can fire; if it goes green while the name is silently mapped, someone
        assigned a class without ruling one, and the assertion says so.
        """
        invented = "a_name_nobody_ruled"
        assert classify_event_type(invented) is None, f"{invented} is mapped, so the negative tests nothing"
        assert invented not in _doc_map(), f"{invented} appears in the document's table"
        assert invented not in PARKED
        unmapped = {n for n in _ledger_vocabulary() | {invented} if classify_event_type(n) is None}
        assert unmapped - PARKED == {invented}, (
            f"the completeness expression did not isolate the unruled name: {sorted(unmapped - PARKED)} — "
            "a parked list that swallows anything makes this cell decoration"
        )

    def test_T1402_the_reader_found_the_whole_vocabulary_not_a_subslice_of_it(self):
        """The negative this cell exists to make impossible.

        A completeness check passes silently when its own reader under-counts, and that is exactly how leg
        1396's regex lost `relay_refused` and reported 55 for a 56-name vocabulary. The floor moved to 58 when
        the ledger grew `egress_denied` and `egress_log_unreadable` — dev gained both after this map was ruled
        (`4392b7d8` #798, `ada3a132` #805); `R-3027` assigned all three late names to `security`, so the floor
        did not move and the parked list printed beside it went empty. It moved to 59 when the retention pass
        gained its own counted row (`enrollment_token_origins_nullified`, #787).
        Same
        discipline as the 55-vs-56 line above: a floor that reads LOW is this reader losing a name, and a floor
        that reads HIGH is the product gaining a writer. It moved to 61 when the export pack gained its own
        disclosure and refusal rows (leg 1880, #824) — two lifecycle names, both `security`. It moved to 63 at leg
        1915 when two refusal roads that had been talking only to the journal gained their own rows — an invalid
        break-glass code (`recovery_code_attempt`, #824) and a refused human unmask (`unmask_disclosure_refused`,
        #602) — again two lifecycle names, both `security`, each pairing a success row that already existed.
        It moved to 65 at leg 2013: a revoke refused because the serial belongs to ANOTHER admin slot is an
        attempt an operator reads afterwards, so `admin_cert_revoke_refused` joined the accepted set on
        `security` beside `admin_cert_revoked` — and it is deliberately NOT that row, because nothing was
        revoked.
        So the floor is asserted by part — all 5 executor spool
        types, all 46 lifecycle types, the two egress names by hand, and no name counted twice — and the reading
        is published as a computation on the schema page, "Keeping this section true", rather than remembered
        here alone.
        """
        vocab = _ledger_vocabulary()
        lifecycle = _lifecycle_names()
        # It moved to 47 at leg 2174: the restore act (`iid 846`, R-3221) is an operator action an admin
        # reads afterwards, so it journals its own `admin_name_restored` row on `security` rather than riding
        # `admin_cert_revoked` — nothing is revoked by it, and a name re-admitted is not a credential returned.
        assert len(lifecycle) == 47, f"the lifecycle accepted set resolved to {len(lifecycle)} names"
        for name in (
            "credential_injected",
            "command_executed",
            "command_rejected",
            "token_revocation_failed",
            "relay_refused",
            "egress_denied",
            "egress_log_unreadable",
        ):
            assert name in vocab, f"the ledger writer's own type {name} is missing from the reader"
        assert lifecycle <= vocab, sorted(lifecycle - vocab)
        # 65→66 at leg 2174: the restore act writes `admin_name_restored` (`iid 846`, R-3221) — one lifecycle
        # name on `security`, so the ledger gained a writer rather than the reader losing a name.
        # 66→70 at #743: the agent attestation door gained four ledger writers (the ceremony pair,
        # the issuance row, the C-1 admission refusal) — all four parked pending the class ruling, so the
        # accepted set reads 47 unchanged and the parked list reads four instead of empty.
        # 70→71 at leg 5435: the Stage-2 degradation row (`stage2_filter_failed`, ticket 919) joined the
        # accepted set on `security` under a class ruling. The floor had been reading one high since
        # that writer landed with no class assigned, which is the shape this cell exists to see: the product
        # grew a writer, so the number moves rather than the check being loosened.
        assert len(vocab) == 71, f"vocabulary is {len(vocab)} names, expected 71 — the reader changed, not the ledger"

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
        thin = _doc_thin_names()
        assert not thin, f"names with no disclosure statement: {thin}"
        text = SCHEMA_DOC.read_text()
        section = text[text.index("## 5. Event classes") : text.index("## 6. Three parse recipes")]
        rows = re.findall(r"^\| `([a-z0-9_]+)` \| `\w+` \| (.+) \|$", section, re.MULTILINE)
        assert len(rows) == len({n for n, _ in rows}), "a name appears twice in the document's class table"

    def test_T1402_the_page_and_the_test_park_the_same_names(self):
        """The parked set has one authority face: the schema page states it, this file checks against it.

        Equality in both directions, so a name added to the test constant without the prose is red and a name
        the page parks without the test constant is red too — the half that would otherwise let a parked name
        be adopted quietly by whoever edited the page last. Both sides are empty at this tip by ruling, which is
        a state a reader could also reach by breaking the bullet regex, so the page's own sentence naming the
        zero is checked to be present: `text.index` raises if that sentence or the heading goes missing.
        """
        if not PARKED:
            section = SCHEMA_DOC.read_text()
            start = section.index("### The names this section does not map")
            end = section.index("The `audit_gap` and", start)
            assert "No ledger name is parked at this tip" in section[start:end], (
                "the page parks nothing but no longer says so in words — an empty read here must be a ruling, "
                "not a broken reader"
            )
        parked = _doc_parked_names()
        assert parked == PARKED, {
            "only on the page": sorted(parked - PARKED),
            "only in the test": sorted(PARKED - parked),
        }

    def test_T1402_the_classes_are_exactly_the_ruled_three(self):
        assert set(EVENT_CLASSES) == {"administrative", "security", "informational"}
        for name in _doc_map().values():
            assert name in EVENT_CLASSES, f"{name} is not one of the three ruled classes"


def _doc_thin_names(page: str | None = None) -> list[str]:
    """The class table's names that carry no disclosure statement a reader can use.

    Two shapes, because the row regex needs a non-empty third cell and so cannot see the first one: a
    reason that is PRESENT AND SHORT (`len(words) < 5`), and a row that parses as an assignment under the
    name-to-class reader (`_doc_map`, whose pattern stops after the class column) while the reason-reading
    pattern finds no line for it at all — i.e. an emptied cell. Leg 1997's C5(2) plant turned up the second
    shape; before it, deleting a reason's WORDS while leaving the pipes was invisible to every check in this
    file, which is `R-2963` cl.1's requirement with no instrument behind it. Naming one more shape can only
    ADD refusals, so this strengthens the guard rather than loosening it (root §2).

    Takes the page text as an argument precisely so a paired negative can hand it a mutated copy and see its
    own plant reddened; the live cell and the plant therefore read ONE instrument.
    """
    text = SCHEMA_DOC.read_text() if page is None else page
    section = text[text.index("## 5. Event classes") : text.index("## 6. Three parse recipes")]
    rows = re.findall(r"^\| `([a-z0-9_]+)` \| `\w+` \| (.+) \|$", section, re.MULTILINE)
    thin = [name for name, why in rows if len(why.split()) < 5]
    assigned = {m[0] for m in re.findall(r"^\| `([a-z0-9_]+)` \| `(\w+)` \|", section, re.MULTILINE)}
    reasonless = assigned - {name for name, _ in rows}
    return sorted(set(thin) | reasonless)


class TestPackLeafIssuanceIsEnumerated:
    """`R-3137` road B, leg 1997 C5(1) and C5(5): the new name is load-bearing, not decorative.

    Both arms run in one cell on purpose. The positive ships the row, the negative takes the SAME emitter and
    the SAME buffer and offers a name the map does not hold: if only the negative were asserted, a broken
    reader that suppressed everything would pass it, and if only the positive were asserted, an allowlist that
    had quietly become a denylist would pass that. Together they say the control is the enumeration and nothing
    else — which is the O1353 trap `R-2943` cl.1 was written to close.
    """

    def test_T1402_enumerated_issuance_ships_while_an_unenumerated_name_is_counted_zero(self):
        e = _emitter(selected_classes=EVENT_CLASSES)
        shipped = e.offer(_row(1, "export_pack_leaf_issued"))
        assert shipped is not None, "the enumerated pack-leaf issuance row was suppressed — the map is not wired"
        assert classify_event_type("export_pack_leaf_issued") == "security"
        # C5(5), the control row: an unrelated name still behaves as the ruled allowlist says.
        withheld = e.offer(_row(2, "a_type_nobody_enumerated"))
        assert withheld is None, "an unenumerated type reached the wire — the allowlist is not the control"
        assert e.unknown_suppressed_total == 1, "the suppression was silent instead of counted (R-2956)"
        assert e.pending_lines() == [shipped], "the suppressed row still took buffer space"

    def test_T1402_the_page_fires_on_a_thin_reason_and_on_a_deleted_row_by_two_different_cells(self):
        """C5(2): the disclosure reason is load-bearing, and which checker catches which shape is measured.

        Three plants on an in-memory copy of the page — nothing on disk is written, the shipped row is never
        disturbed, and the live page is asserted green FIRST so the plants measure themselves rather than a
        broken reader. The split is the finding this cell carries:

        * **reason emptied, reason reduced to a placeholder** → `_doc_thin_names` reddens both, and this leg
          is what made the first one visible. The reader used to see only the second shape: its row pattern
          needs a non-empty third cell, so an EMPTIED reason dropped out of the census entirely while
          `_doc_map` (whose pattern stops after the class column) still read it as an assignment — a row with
          no disclosure statement that no check in this file refused. `_doc_thin_names` now also names any
          assigned row the reason pattern finds no line for. Naming a further shape only ADDS refusals, so
          that is a stronger guard, not a weakened one (root §2).
        * **the whole row deleted** → the agreement cell reddens, because the name is then in the code
          enumeration and not on the page.

        A single plant would prove one half of the pair and leave the other asserted in prose (root §2).
        """
        text = SCHEMA_DOC.read_text()
        live = "| `export_pack_leaf_issued` | `security` |"
        start = text.index(live)
        end = text.index("\n", start)
        reason = text[start:end].split("|")[3].strip()
        assert len(reason.split()) >= 5, f"the shipped row already reads thin: {reason!r}"
        assert _doc_map().get("export_pack_leaf_issued") == "security", "the live page does not carry the row"
        assert _doc_thin_names(text) == [], "the live page already trips its own check — the plant proves nothing"

        for spelling in (
            "| `export_pack_leaf_issued` | `security` |  |",
            "| `export_pack_leaf_issued` | `security` | a key |",
        ):
            planted = text[:start] + spelling + text[end:]
            assert "export_pack_leaf_issued" in _doc_thin_names(planted), f"{spelling!r} stayed green"
            # The other reader is still blind, and that is stated rather than fixed here: the class column is
            # all it reads, so it cannot be the instrument that carries a reason requirement.
            assert _doc_map(planted).get("export_pack_leaf_issued") == "security"

        deleted = text[:start] + text[end + 1 :]
        assert "export_pack_leaf_issued" not in _doc_map(deleted), "a deleted row still parsed as an assignment"
        assert (
            "export_pack_leaf_issued" in classify_event_type.__globals__["_EVENT_TYPE_CLASS"]
        ), "the code enumeration no longer holds the name either, so the agreement cell compares nothing"

    def test_T1402_the_issuance_name_is_not_parked_and_not_reused_as_a_credential_home(self):
        """`R-3137` stop list 1: this row is an issuance record, never something the revoke path reads."""
        assert "export_pack_leaf_issued" not in PARKED
        src = (REPO / "packages/server/src/server/audit_lifecycle.py").read_text()
        assert 'EXPORT_PACK_LEAF_ISSUED = "export_pack_leaf_issued"' in src
        # The home is the lifecycle ledger. The two tables the revoke path reads must not gain the name.
        revoke = (REPO / "packages/server/src/server/routes/admin.py").read_text()
        assert "export_pack_leaf_issued" not in revoke, "the revoke surface now reads an issuance record as revocable"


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

    @pytest.mark.parametrize("name", ADOPTED_BY_3027)
    def test_T1402_the_adopted_name_ships_only_when_security_is_selected(self, name):
        """`R-3027` cl.3 moved these three from parked onto `security`; the selection control is unchanged.

        Written over the adopted set rather than one cell per name, which is how the parked pair was written and
        is the house way for one clause. The arm that matters is the negative: widening a class must not widen
        the default, so an operator who never selects `security` gets ZERO bytes for these three, and the buffer
        is asserted empty rather than the line merely absent.
        """
        assert classify_event_type(name) == "security", f"{name} is not in the class R-3027 names for it"
        on = _emitter(selected_classes=("administrative", "security"))
        assert on.offer(_row(1, name)) is not None, f"{name} is in a selected class and shipped nothing"
        off = _emitter(selected_classes=("administrative",))
        assert off.offer(_row(2, name)) is None, f"{name} produced bytes with `security` unselected"
        assert off.pending_lines() == [], f"{name} left bytes in an unselected buffer"

    def test_T1402_the_retention_count_ships_only_under_security(self):
        """A new event type owes the same pair on the day it lands (`R-2963` cl.1: assignment and reason
        together, and `R-2943` cl.2 keeps the control honest).

        `enrollment_token_origins_nullified` arrived with this changeset (#787) on the shipped-on class, so
        the destruction record is visible to a collector by default — and an operator who does not select
        `security` still gets zero bytes for it, which is the arm that stops a new name widening the default.
        """
        name = "enrollment_token_origins_nullified"
        assert classify_event_type(name) == "security"
        on = _emitter(selected_classes=("administrative", "security"))
        assert on.offer(_row(1, name, {"rows_nullified": 2, "retention_days": 90})) is not None
        off = _emitter(selected_classes=("administrative",))
        assert off.offer(_row(2, name)) is None, "the retention row shipped with `security` unselected"
        assert off.pending_lines() == []


class TestStage2DegradationRowShips:
    """Leg 5435: ticket 919's Stage-2 degradation row joined `security` on its ruled class.

    Both arms live in one pair on purpose, and the emitter here is built on the SHIPPED DEFAULT classes
    rather than on every class, because the claim is about what a customer gets without configuring
    anything (`R-2943` cl.3).
    """

    NAME = "stage2_filter_failed"
    #: A message the writer must never emit: a Stage-2 failure raised on a bad reply body can echo raw
    #: output material in its text, which is why the writer passes the class NAME and nothing else
    #: (`packages/executor/src/executor/executor.py`, the #919 block beside the emit call).
    LEAKY = "stage2 answered 404 with the run's raw stdout attached"

    def test_T5435_it_ships_on_the_default_classes_carrying_the_class_name_only(self):
        assert classify_event_type(self.NAME) == "security", f"{self.NAME} is not on the ruled class"
        e = _emitter()  # DEFAULT_SELECTED_CLASSES, no configuration
        line = e.offer(_row(1, self.NAME, {"error_class": "ConnectionError"}))
        assert line is not None, "the row was suppressed on the shipped-on class, so the ruling changed nothing"
        obj = json.loads(line.rsplit(" - ", 1)[1])
        assert obj["event_type"] == self.NAME
        assert obj["fields"] == {
            "error_class": "ConnectionError"
        }, f"the wire carries more than the class name: {obj['fields']!r}"
        # The exclusion, asserted at the wire face and not only in the writer: no message, no arguments,
        # no response body. A collector parsing this row learns WHICH runs were filtered by which
        # instrument, and cannot learn anything about the content the masker failed to remove.
        assert self.LEAKY not in line
        assert set(obj["fields"]) == {"error_class"}

    def test_T5435_a_type_outside_the_map_still_suppresses_to_zero_bytes(self):
        """Root §2's paired negative: the enumeration gained ONE name, it did not become permissive.

        This cell fails if the whole map were deleted — the first arm then ships nothing — so it is testing
        the boundary of the list rather than the absence of one. The near-miss name is deliberate: a reader
        who widened the match to a prefix or a substring would ship it.
        """
        e = _emitter()
        shipped = e.offer(_row(1, self.NAME, {"error_class": "RuntimeError"}))
        assert shipped is not None, "the adopted row did not ship, so the negative below proves nothing"
        for event_id, lookalike in enumerate(
            ("a_stage2_lookalike_nobody_ruled", "stage2_filter_succeeded", "stage1_filter_failed"), start=2
        ):
            assert (
                e.offer(_row(event_id, lookalike)) is None
            ), f"{lookalike} reached the wire — the allowlist is matching loosely"
        assert e.unknown_suppressed_total == 3, f"three unenumerated types counted {e.unknown_suppressed_total}"
        assert e.pending_lines() == [shipped], "a suppressed row took buffer space or produced bytes"
        summary = e.suppression_summary_row()
        assert summary["fields"]["suppressed_types"] == [
            "a_stage2_lookalike_nobody_ruled",
            "stage1_filter_failed",
            "stage2_filter_succeeded",
        ], "the suppression summary does not name what it withheld"


class TestSuppressionSummary:
    def test_T1402_fires_once_on_a_real_suppression_and_then_stays_quiet(self):
        e = _emitter()
        # A genuinely unassigned name, not `relay_refused`: R-3027 put that one in `security`, so offering it
        # now ships a line and suppresses nothing, and this cell would be asserting a summary that never came.
        e.offer(_row(1, "a_type_nobody_enumerated"))
        first = e.suppression_summary_row()
        assert first is not None and first["event_type"] == SUPPRESSION_EVENT_TYPE
        assert e.suppression_summary_row() is None, "the summary repeats without anything new suppressed"
        e.offer(_row(2, "unknown_future_type"))
        second = e.suppression_summary_row()
        assert second["fields"]["suppressed_types"] == ["unknown_future_type"], "names are not cleared per statement"
        assert second["fields"]["suppressed_count"] == 2, "the count is not process-lifetime"

    def test_T1402_carries_names_and_counts_and_cannot_carry_a_payload(self):
        """'names only, never payloads' is the clause; the argument list is the shape that enforces it.

        Leg 1882 widened the row to carry its own scope, window and rule (the `R-3104` staffing of the
        beta4 dogfood report), so the equality below is the WHOLE field set the writer may emit: three
        counts, one channel, one rule split, the two scope labels, and the names. Every value is an
        int, a host string or an event TYPE name — no row, no field dict, no user id, no command text.
        """
        fields = build_suppression_summary_fields(
            suppressed_count=3,
            suppressed_types=["b_type", "a_type"],
            counter_scope="process",
            window_scope="since_previous_summary",
            window_first_count=1,
            window_delta=2,
            rule_counts={"unselected_class": 2},
            channel="core.test",
        )
        assert fields == {
            "suppressed_count": 3,
            "suppressed_types": ["a_type", "b_type"],
            "counter_scope": "process",
            "window_scope": "since_previous_summary",
            "window_first_count": 1,
            "window_last_count": 3,
            "window_delta": 2,
            "rule_counts": {"unselected_class": 2},
            "channel": "core.test",
        }
        assert fields["counter_scope"] == "process", "a process-lifetime number must say so (R-2950 discipline)"
        # the arithmetic a reader would otherwise have to trust: the window closes on the total
        assert fields["window_last_count"] == fields["suppressed_count"]
        assert fields["window_first_count"] + fields["window_delta"] == fields["suppressed_count"]
        assert sum(fields["rule_counts"].values()) == fields["window_delta"]

    def test_T1402_the_schema_page_names_every_field_the_writer_emits(self):
        """A stream event whose doc disagrees with its writer is the bug class, so the two are pinned equal.

        The field bullets under "Suppression is visible to the collector" are read out of the page and
        compared to the key set the builder returns — in BOTH directions, so a field added to the row
        without a sentence is red and a sentence describing a field that no longer exists is red too.
        """
        documented = _doc_suppression_fields(SCHEMA_DOC.read_text())

        emitted = set(
            build_suppression_summary_fields(
                suppressed_count=2,
                suppressed_types=["a_type", "b_type"],
                counter_scope="process",
                window_scope="since_previous_summary",
                window_first_count=0,
                window_delta=2,
                rule_counts={"unselected_class": 1, "unenumerated_type": 1},
                channel="core.test",
            )
        )
        assert documented == emitted, {
            "only on the page": sorted(documented - emitted),
            "only in the writer": sorted(emitted - documented),
        }

    def test_T1402_the_doc_reader_catches_a_stale_or_missing_field(self):
        """Paired negative: the reader is not a check that cannot fail.

        Both mutations run on an in-memory copy of the page text — nothing on disk is written. Dropping
        a bullet reddens it, and leaving a bullet for a field the writer no longer emits reddens it too;
        an instrument that only ever passes is not a guard.
        """
        text = SCHEMA_DOC.read_text()
        missing = text.replace("- `rule_counts` \u2014 this window", "- `moved_off_the_run` \u2014 this window")
        assert "rule_counts" not in _doc_suppression_fields(missing), "a dropped bullet must be caught"
        stale = text.replace("- `channel` \u2014 the host", "- `phantom_field` \u2014 the host")
        assert "phantom_field" in _doc_suppression_fields(stale), "a bullet for a dead field must be caught"

    def test_T1402_the_emitter_states_its_own_window_rule_and_channel(self):
        """The row self-describes at the face that builds it, not only in the builder's argument list.

        Two suppressions, one per rule: the first summary covers both, so the rule split is
        {unselected_class: 1, unenumerated_type: 1} and the window runs 0 -> 2; the second statement
        starts where the first stopped, which is what makes "what vanished in THIS window" answerable
        without summing running totals (the double-count the finding names).
        """
        e = _emitter(selected_classes=("administrative",))
        e.offer(_row(1, "session_started"))  # security: a class the operator did not select
        e.offer(_row(2, "a_type_nobody_enumerated"))  # no class at all
        fields = e.suppression_summary_row()["fields"]
        assert fields["rule_counts"] == {"unenumerated_type": 1, "unselected_class": 1}, fields
        assert fields["window_first_count"] == 0 and fields["window_last_count"] == 2, fields
        assert fields["window_delta"] == 2 and fields["suppressed_count"] == 2, fields
        assert fields["channel"] == "core.test", "the row names the emitter it came from (#1882)"

        e.offer(_row(3, "session_ended"))
        second = e.suppression_summary_row()["fields"]
        assert second["window_first_count"] == 2, "the second window starts where the first ended"
        assert second["window_delta"] == 1, second
        assert second["suppressed_count"] == 3, "the total is still the process-lifetime one"
        assert second["rule_counts"] == {"unselected_class": 1}, "the split is per window, not cumulative"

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
        base = {
            "counter_scope": "process",
            "window_scope": "since_previous_summary",
            "window_first_count": 0,
            "window_delta": 1,
            "rule_counts": {"unselected_class": 1},
            "channel": "core.test",
        }
        with pytest.raises(ValueError):
            build_suppression_summary_fields(**base, **kwargs)

    @pytest.mark.parametrize(
        "patch,ids",
        [
            ({"counter_scope": "session"}, "scope-name-not-in-the-vocabulary"),
            ({"window_scope": "lifetime"}, "window-scope-not-in-the-vocabulary"),
            ({"channel": "   "}, "blank-channel"),
            ({"window_first_count": 5}, "window-does-not-close-on-the-total"),
            ({"rule_counts": {"unselected_class": 1, "unenumerated_type": 2}}, "rule-split-does-not-sum"),
            ({"rule_counts": {}}, "no-rule-named"),
            ({"rule_counts": {"mystery_rule": 1}}, "unknown-rule-name"),
        ],
        ids=lambda v: v if isinstance(v, str) else "",
    )
    def test_T1402_refuses_a_row_that_cannot_self_describe(self, patch, ids):
        """Leg 1882's paired negative: an unlabeled, unwindowed or unruled row is REFUSED, not shipped.

        The finding was a row a reader could not interpret; the repair is only real if the writer
        cannot produce such a row, so every missing or contradicting label has to raise here. Each
        arm mutates one value of the otherwise-complete row, so the refusal is about that label and
        nothing else.
        """
        base = {
            "suppressed_count": 3,
            "suppressed_types": ["a_type", "b_type"],
            "counter_scope": "process",
            "window_scope": "since_previous_summary",
            "window_first_count": 1,
            "window_delta": 2,
            "rule_counts": {"unselected_class": 2},
            "channel": "core.test",
        }
        with pytest.raises(ValueError):
            build_suppression_summary_fields(**{**base, **patch})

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
