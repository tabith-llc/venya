# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#920 E1 — the SIEM emitter serializes each row's canonical object ONCE.

The finding: ``SiemEmitter.offer`` built the object inside ``serialize_event``
(one ``json.dumps``) and then called ``serialize_event_object`` a second time
for ``SiemRow.event_object`` — two dumps per row on the audit hot path for
bytes identical by construction. The fix serializes once and frames the one
string with ``frame_syslog_line``, which is exactly what ``serialize_event``
does internally.

The paired negative is ``test_offer_serializes_the_object_once``: RED before the
fix (the serializer ran twice per offer), GREEN after. The equivalence cells pin
that the framed line and the row's object are the same event — the line ends
with the object, the object inside the line parses to the same value, and the
line is byte-identical to what ``serialize_event`` still produces — so the fold
changed the cost, never the wire.
"""

import json
from datetime import UTC, datetime

from core.siem_stream import _EVENT_TYPE_CLASS, SiemEmitter, frame_syslog_line, serialize_event

EVENT_TYPE = min(_EVENT_TYPE_CLASS)
SOURCE_HOST = "e1-host"


def _emitter() -> SiemEmitter:
    classes = tuple(dict.fromkeys(_EVENT_TYPE_CLASS.values()))
    return SiemEmitter(selected_classes=classes, max_buffer_size=10, source_host=SOURCE_HOST)


def _row(row_id: int = 1, **overrides) -> dict:
    row = {
        "id": row_id,
        "event_type": EVENT_TYPE,
        "user_id": "e1-user",
        "fields": {"a": 1, "b": "two"},
        "timestamp": datetime(2026, 12, 12, 20, 0, 0, tzinfo=UTC),
    }
    row.update(overrides)
    return row


class TestTheFixIsTheFix:
    """The paired negative: what is RED without the fold and GREEN with it."""

    def test_offer_serializes_the_object_once(self, monkeypatch) -> None:
        from core import siem_stream as ss

        calls: list[int] = []
        orig = ss.serialize_event_object

        def counting(**kwargs):
            calls.append(1)
            return orig(**kwargs)

        monkeypatch.setattr(ss, "serialize_event_object", counting)
        em = _emitter()
        assert em.offer(_row()) is not None, "the row must be selected and buffered"
        assert len(calls) == 1, (
            f"offer serialized the canonical object {len(calls)} times — the double "
            "serialization IS the finding (#920 E1)"
        )


class TestTheFoldChangedTheCostNotTheWire:
    """Equivalence: the same bytes leave the emitter as before the fold."""

    def test_the_line_is_byte_identical_to_serialize_event(self) -> None:
        em = _emitter()
        row = _row(row_id=7)
        line = em.offer(row)
        buffered = em._buf[-1]
        want = serialize_event(
            event_id=row["id"],
            event_type=row["event_type"],
            user_id=row["user_id"],
            fields=row["fields"],
            timestamp=row["timestamp"],
            source_host=SOURCE_HOST,
        )
        assert line == want
        assert buffered.syslog_line == want
        assert json.loads(buffered.event_object) == json.loads(want.split(" - - - ", 1)[1])

    def test_the_framed_line_ends_with_the_row_object_and_parses_to_it(self) -> None:
        em = _emitter()
        em.offer(_row(row_id=9, user_id=None, fields=None))
        buffered = em._buf[-1]
        assert buffered.syslog_line.endswith(buffered.event_object)
        inside = buffered.syslog_line.split(" - - - ", 1)[1]
        assert json.loads(inside) == json.loads(buffered.event_object)

    def test_the_framing_helper_reserializes_nothing(self) -> None:
        """`frame_syslog_line` takes the object as a string; the row's two fields
        are one event in two framings, not two renderings of it (R-2940 cl.1-2)."""
        em = _emitter()
        em.offer(_row(row_id=11))
        buffered = em._buf[-1]
        refamed = frame_syslog_line(
            source_host=SOURCE_HOST,
            timestamp=datetime(2026, 12, 12, 20, 0, 0, tzinfo=UTC),
            event_object=buffered.event_object,
        )
        assert refamed == buffered.syslog_line
