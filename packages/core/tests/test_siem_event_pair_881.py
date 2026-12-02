# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Leg 2171 — the deduplication key an audit receiver builds on (`iid 881`).

The ledger primary key is unique **within one database incarnation**. A restore or a re-anchor restarts
the sequence and nothing in the product repairs it, so an id can arrive a second time describing a
different event — the face `iid 881` measured on a bed, where id 1220 sat in two witness buckets under
two serials. The cure is not a new column: it is the pair the stream already carries,
`DEDUP_KEY = ("id", "timestamp")`, with the write instant doing the work an id alone cannot.

Every cell here states the predicate that could have made it fail:

- the serializer emits both halves, and emits nothing that the constant does not name;
- one event repeated is byte-identical, so at-least-once duplicates still collapse;
- the same id at two instants is two events, which is the whole point and the paired negative root §2 asks for;
- the emitter neither collapses a reused id nor assumes ids climb, so the cure needs no emitter change;
- the instant half cannot go missing or naive (`utc_iso` refuses), so a row cannot be emitted with half a key;
- the shipped page and the constant name the same two halves, and the page no longer tells anyone to
  deduplicate on the id alone.

Unit faces at the serializer and the emitter, both framings. No transport, no guest, no bed: the physical
restored-bed census belongs to the witness lane and is named in the report, not run here.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from core.siem_stream import (
    DEDUP_KEY,
    DEFAULT_SELECTED_CLASSES,
    SiemEmitter,
    serialize_event,
    serialize_event_object,
    utc_iso,
)

REPO = Path(__file__).resolve().parents[3]
SCHEMA_DOC = REPO / "docs" / "siem-audit-stream-schema.md"

#: The two serials the bed's witness stored under audit id 1220 (`iid 881`), spelled out because the
#: pair is what separates them. They name no real credential and no installed machine.
SERIAL_BEFORE = "3d7180a1dfc7a199"  # pragma: allowlist secret — a test cert serial, not a credential
SERIAL_AFTER = "aa13ea9ffe37ef33"  # pragma: allowlist secret — a test cert serial, not a credential

T1 = datetime(2026, 12, 1, 2, 51, 45, 123456, tzinfo=UTC)
T2 = datetime(2026, 12, 1, 14, 34, 43, 654321, tzinfo=UTC)


def _object(**kw) -> dict:
    """One canonical event object, parsed back — the shape a collector actually sees."""
    return json.loads(
        serialize_event_object(
            event_id=kw.pop("event_id", 1220),
            event_type=kw.pop("event_type", "admin_cert_registered"),
            user_id=kw.pop("user_id", "admin@example.com"),
            fields=kw.pop("fields", {"serial_number": SERIAL_BEFORE}),
            timestamp=kw.pop("timestamp", T1),
        )
    )


def _emitter(**kw) -> SiemEmitter:
    return SiemEmitter(
        selected_classes=kw.pop("selected_classes", DEFAULT_SELECTED_CLASSES),
        max_buffer_size=kw.pop("max_buffer_size", 100),
        source_host="core.test",
        **kw,
    )


def _row(event_id: int, timestamp: datetime, serial: str) -> dict:
    return {
        "id": event_id,
        "event_type": "admin_cert_registered",
        "user_id": "admin@example.com",
        "fields": {"serial_number": serial},
        "timestamp": timestamp,
    }


def test_the_canonical_object_carries_both_names_the_key_is_named_by():
    """The pair is a property of the wire, not of prose: every name in DEDUP_KEY is emitted.

    Two assertions, in the two directions the constant can drift. The first pins the value itself; the
    second only ever asked whether the key is a SUBSET of what ships, which a shrunken key satisfies — the
    review's F1 set `DEDUP_KEY` back to the pre-881 `("id",)` in a scratch worktree and this file stayed
    green at 11 passed. A key that loses a half cannot pass this cell any more.
    """
    assert DEDUP_KEY == ("id", "timestamp"), "the dedup key is no longer the pair this ticket was raised for"
    emitted = set(_object())
    assert set(DEDUP_KEY) <= emitted, f"the key names {sorted(DEDUP_KEY)}, the object carries {sorted(emitted)}"


def test_the_serializer_emits_no_key_half_that_the_pair_does_not_name():
    """The other direction, so the constant cannot quietly fall behind a new field either.

    `fields` and `user_id` are payload halves, not key halves: the assertion is that the emitted set is
    exactly the five announced names, which is what the schema page's field table states.
    """
    assert set(_object()) == {"id", "event_type", "user_id", "fields", "timestamp"}


def test_one_event_delivered_twice_is_byte_identical_on_both_halves():
    """A genuine repeat collapses, because both halves are pure functions of the stored row."""
    first = serialize_event_object(
        event_id=1220, event_type="admin_cert_registered", user_id=None, fields={"a": 1}, timestamp=T1
    )
    second = serialize_event_object(
        event_id=1220, event_type="admin_cert_registered", user_id=None, fields={"a": 1}, timestamp=T1
    )
    assert first == second


def test_the_same_id_at_two_instants_is_two_events():
    """`iid 881`'s paired negative: an id reused after a restore is not the event that held it first.

    Both objects carry `"id": 1220`, so a rule keyed on the id alone sees one event and merges two. The
    instant is what tells them apart, and it is on the wire already.
    """
    before = _object(timestamp=T1, fields={"serial_number": SERIAL_BEFORE})
    after = _object(timestamp=T2, fields={"serial_number": SERIAL_AFTER})
    assert before["id"] == after["id"], "the cell is only worth running against a real collision"
    assert (before["id"], before["timestamp"]) != (after["id"], after["timestamp"])
    assert before["timestamp"] != after["timestamp"]


def test_a_reused_id_lands_as_its_own_row_and_a_repeat_of_the_first_is_not_lost():
    """Through the emitter, not just the serializer: three offers, and what the buffer holds.

    Rows are offered in the order a restore produces them — the original, the same bytes again after a
    retry, then a NEW event that inherited the id. The buffer keeps all three lines (the stream is
    at-least-once and never collapses for us), and the key a receiver dedups on answers two events, not
    one: the reused id carries a different instant, and the retry carries the original pair.
    """
    emitter = _emitter()
    emitter.offer(_row(1220, T1, SERIAL_BEFORE))
    emitter.offer(_row(1220, T1, SERIAL_BEFORE))
    emitter.offer(_row(1220, T2, SERIAL_AFTER))
    rows = emitter.take_pending()
    assert len(rows) == 3, "the emitter's job is to forward, never to decide what the receiver has seen"
    keys = {(json.loads(r.event_object)["id"], json.loads(r.event_object)["timestamp"]) for r in rows}
    assert len(keys) == 2, f"the pair should read two distinct events, got {sorted(keys)}"


def test_ids_that_rewind_do_not_stay_behind():
    """Nothing in the shipped path assumes an id only climbs, so the cure needs no emitter change.

    Offered in rewind order (1240 then 1220), both lines leave. Were a buffer keyed arrivals by the
    highest id it had seen, the older-looking row would be the one silently dropped.
    """
    emitter = _emitter()
    emitter.offer(_row(1240, T2, SERIAL_AFTER))
    emitter.offer(_row(1220, T1, SERIAL_BEFORE))
    assert len(emitter.take_pending()) == 2


def test_the_instant_half_cannot_be_dropped_or_made_naive():
    """A row cannot reach the wire with half a key: the instant is refused before it is serialized.

    This is root §13's rule doing the work here — a naive timestamp never becomes ISO text, so the
    second half of the pair is present-or-raising on every path, never present-or-absent.
    """
    try:
        # A negative-test fixture: naive on purpose, which is the shape the cell is about.
        naive = datetime(2026, 12, 1, 2, 51, 45, 123456)  # noqa: DTZ001
        utc_iso(naive)
    except ValueError as exc:
        assert "offset-aware" in str(exc)
    else:
        raise AssertionError("a naive ledger instant serialized, and a receiver could not key on it")


def test_both_framings_carry_the_pair_and_agree_byte_for_byte():
    """One serializer, two framings (`R-3040` Q4=A): the syslog MSG and the canonical object are the same bytes.

    The pair is a contract on the stream, so it has to survive BOTH arms a customer runs — the RFC 5424
    line and the ndjson webhook line. The MSG part of the framed line is compared to the object directly.
    """
    line = serialize_event(
        event_id=1220,
        event_type="admin_cert_registered",
        user_id=None,
        fields={"serial_number": SERIAL_BEFORE},
        timestamp=T1,
        source_host="core.test",
    )
    msg = line.split(" - - - ", 1)[1]
    object_bytes = serialize_event_object(
        event_id=1220,
        event_type="admin_cert_registered",
        user_id=None,
        fields={"serial_number": SERIAL_BEFORE},
        timestamp=T1,
    )
    assert msg == object_bytes
    assert set(json.loads(msg)) >= set(DEDUP_KEY)


def test_the_shipped_page_names_the_same_pair_and_no_longer_the_id_alone():
    """The doc/code bond, in both directions, so neither face can drift from the other.

    Section 4 is read by heading rather than by line number (a moved heading is an instrument fault and
    fails loudly). The negative half matters as much as the positive: the sentence this leg exists to
    remove must be gone from the shipped text, not merely joined by a correction.
    """
    text = SCHEMA_DOC.read_text()
    section = text[text.index("## 4. Id carriage") : text.index("## 5. Event classes")]
    for name in DEDUP_KEY:
        assert f"`{name}`" in section, f"§4 no longer names the key half `{name}` the constant emits"
    assert "deduplicates on `id` **together with `timestamp`**" in section
    assert "A receiver deduplicates on `id`.\n" not in text, "the id-alone instruction is still in the page"


def test_every_collector_surface_says_it_does_not_deduplicate_and_names_the_pair():
    """The five collector surfaces cannot disagree about who does the collapsing.

    Each file is asked for the same three things in its own dialect: the plain statement that it does not
    deduplicate, both halves of the key, and the word `restore` — the bound an operator needs before
    building a rule on the pair. Behaviour and advice are one sentence or neither: a file that started
    dropping repeats without saying so, or kept saying it keys on the id, reads red here.
    """
    surfaces = [
        REPO / "docs" / "siem" / "collectors" / "README.md",
        REPO / "docs" / "siem" / "collectors" / "logstash" / "venya-audit.conf",
        REPO / "docs" / "siem" / "collectors" / "fluentd" / "venya-audit.conf",
        REPO / "docs" / "siem" / "collectors" / "relay-rsyslog.conf",
        REPO / "docs" / "siem" / "collectors" / "splunk" / "props.conf",
    ]
    for path in surfaces:
        text = path.read_text()
        assert "does not deduplicate" in text.lower(), f"{path.relative_to(REPO)} implies a collapse it never performs"
        assert "timestamp" in text, f"{path.relative_to(REPO)} still keys on the id alone"
        assert "restore" in text, f"{path.relative_to(REPO)} gives the key without its bound"


def test_the_one_vendor_native_rule_is_named_where_the_vendor_has_one():
    """Splunk ships `dedup` as a search command, so its surface points at it by name.

    The other three have no in-tree collapse to point at, and their text says so instead of inventing a
    setting; this cell exists so the splunk sentence cannot be dropped while the others keep their claim.
    """
    text = (REPO / "docs" / "siem" / "collectors" / "splunk" / "props.conf").read_text()
    assert "| spath input=venya_event_json | dedup id, timestamp" in text
