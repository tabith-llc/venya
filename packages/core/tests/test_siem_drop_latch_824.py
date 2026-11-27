# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Leg 1939 — the emitter's drop latch can be SPENT, and the drain says WHICH rows left (#824).

`SiemEmitter.gap_event_row` shipped readable-but-not-spendable: `_last_dropped_id` was set in `offer` and
reset nowhere, so a caller could not state a drop exactly once and `siem_stream_runtime` reported the gap as
a finding instead of writing it (F-1852-a). The repair is a latch the caller can pay out — `take_gap_event`
— plus `note_loss` for the road where rows are cut BEFORE they reach this buffer, and `take_evicted_ids`
because the runtime has to know WHICH ids the collector never got, not merely how many. On the drain side,
`SiemDrainResult.cleared_ids` states the same one-cleared-decision in ids rather than a count.

Cells, each with the negative that could have failed it: a window named once and never twice · a statement
that waits rather than inventing a span boundary · no drop, nothing owed · a caller's loss folded into the
one process count and the one id list · `cleared_ids` present when armed arms confirmed and ABSENT while one
of them is failing (an empty `all()` is the bug this field exists to avoid).
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from core.siem_stream import (
    GAP_EVENT_TYPE,
    SiemConnectionFailure,
    SiemDeliverySettings,
    SiemDrain,
    SiemEmitter,
    SiemHandshakeFailure,
)


class _ScriptedTransport:
    """The peer form `test_siem_webhook_arm_1402.py` uses: script the peer, never the code."""

    def __init__(self, script):
        self._script = list(script)
        self.batches = []

    def send_rows(self, rows, *, timeout_seconds):
        self.batches.append([r.event_id for r in rows])
        outcome = self._script.pop(0) if self._script else len(rows)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


def _row(i):
    return {"id": i, "event_type": "login_failed", "user_id": None, "fields": {}, "timestamp": datetime.now(UTC)}


def _emitter(size, rows=()):
    e = SiemEmitter(selected_classes=("administrative", "security"), max_buffer_size=size, source_host="core.test")
    for row in rows:
        e.offer(row)
    return e


class TestTheLatchCanBeSpent:
    def test_a_drop_owes_one_statement_and_the_take_clears_it(self):
        e = _emitter(2, [_row(1), _row(2), _row(3)])
        assert e.dropped_total == 1 and e.drop_pending
        gap = e.take_gap_event()
        assert gap is not None and gap["event_type"] == GAP_EVENT_TYPE, gap
        assert gap["fields"] == {
            "dropped_count": 1,
            "last_id_before": 1,
            "first_id_after": 3,
            "counter_scope": "process",
        }, gap["fields"]
        assert gap["user_id"] is None and gap["timestamp"].tzinfo is not None, gap
        assert "id" not in gap, "the emitter minted a correlation id (`R-2942`)"
        assert e.take_gap_event() is None, "the same window was spoken twice — the latch was never spent"
        assert not e.drop_pending

    def test_the_ids_that_left_are_returned_once(self):
        e = _emitter(2, [_row(1), _row(2), _row(3)])
        assert e.take_evicted_ids() == [1]
        assert e.take_evicted_ids() == [], "a spent eviction list still answered, so a twin could be released twice"

    def test_no_drop_owes_nothing(self):
        """The paired negative: a stream that took everything must not be allowed to report a hole."""
        e = _emitter(10, [_row(1), _row(2)])
        assert e.dropped_total == 0 and e.take_gap_event() is None and not e.drop_pending
        assert e.take_evicted_ids() == []

    def test_the_statement_waits_rather_than_naming_a_boundary_that_is_a_lie(self):
        """The survivor half of the span must survive the window it describes.

        A drop can eat the only row the latch was pointing at as its `first_id_after`. `build_gap_event_fields`
        refuses an unordered pair, so the honest answer is to hold the statement until a row that really came
        after the hole arrives — a refusal, not a silent zero-width span.
        """
        e = _emitter(1)
        e.offer(_row(1))
        e.offer(_row(2))  # drops 1, names 2 as the survivor
        e.offer(_row(3))  # drops 2 — and 2 was the only boundary the latch held, so the span is a lie now
        assert e.dropped_total == 2
        assert e.take_gap_event() is None, "a statement was paid out on a boundary the buffer had eaten"
        assert e.drop_pending, "an unpayable window must stay owed, or the loss is silently forgiven"
        e.offer(_row(4))  # drops 3, and 4 really did enter after the hole
        gap = e.take_gap_event()
        assert gap is not None, "the window never spoke once a legal boundary existed"
        assert gap["fields"]["dropped_count"] == 3, gap["fields"]
        assert gap["fields"]["last_id_before"] < gap["fields"]["first_id_after"], gap["fields"]
        assert e.take_gap_event() is None


class TestNoteLoss:
    def test_a_callers_cut_rows_join_the_one_count_and_the_one_id_list(self):
        """`stage` drops rows the buffer never saw; the operator is owed one sentence, not two counters."""
        e = _emitter(4)
        e.note_loss(ids=[7, 9], first_id_after=8)
        assert e.dropped_total == 2, e.dropped_total
        assert e.take_evicted_ids() == [7, 9]
        # 8 sits BELOW the hole's high water mark (9), so no honest span exists yet: the statement waits
        assert e.take_gap_event() is None
        assert e.drop_pending, "a latch with no survivor and no pending drop is a lost statement"
        e.note_loss(ids=[11], first_id_after=12)  # now a row that entered after the whole hole
        gap = e.take_gap_event()
        assert gap is not None and gap["fields"]["dropped_count"] == 3, gap
        assert gap["fields"]["last_id_before"] == 11 and gap["fields"]["first_id_after"] == 12, gap["fields"]
        assert e.take_gap_event() is None, "a window was spoken twice"

    def test_an_empty_loss_is_refused(self):
        e = _emitter(4)
        with pytest.raises(ValueError, match="names no loss"):
            e.note_loss(ids=[])
        assert e.dropped_total == 0 and not e.drop_pending

    def test_a_loss_of_several_ids_names_the_highest_and_the_first_survivor(self):
        e = _emitter(8)
        e.note_loss(ids=[3, 5, 6], first_id_after=7)
        gap = e.take_gap_event()
        assert gap is not None, "a caller's loss with a clean survivor owed a statement and got none"
        assert gap["fields"]["last_id_before"] == 6 and gap["fields"]["first_id_after"] == 7, gap["fields"]
        assert gap["fields"]["dropped_count"] == 3, gap["fields"]

    def test_a_folded_loss_moves_the_count_and_waits_for_a_span_of_its_own(self):
        """The row the caller's id bound dropped is COUNTED; with no id it cannot name a hole yet.

        `F-1945-1`: `stage` keeps a bounded list of the rows it cut, and the oldest ones fall off it.
        Those rows are still losses, so they join this one total. They arrive WITHOUT ids (the caller
        has forgotten which they were and has dropped the twin mapping beside them), so no span is
        honest yet — the count moves and the next statement carries it, which is the same discipline
        `_arm_gap` already applies when a drop has no survivor to point at.
        """
        e = _emitter(4)
        e.note_loss(ids=[], unnamed=901)
        assert e.dropped_total == 901, e.dropped_total
        assert e.take_evicted_ids() == [], "a loss with no ids settled no twin"
        assert e.take_gap_event() is None, "a count with no id named invented a span boundary"
        assert not e.drop_pending, "nothing was armed, so nothing is owed a statement yet"
        e.note_loss(ids=[7], first_id_after=8)  # the next window, with an id it can name
        gap = e.take_gap_event()
        assert gap is not None, "the folded count was never carried into a statement"
        assert gap["fields"]["dropped_count"] == 902, gap["fields"]
        assert gap["fields"]["last_id_before"] == 7 and gap["fields"]["first_id_after"] == 8, gap["fields"]

    def test_a_negative_folded_count_is_refused(self):
        """The paired negative on the new argument: a count below zero names no loss either."""
        e = _emitter(4)
        with pytest.raises(ValueError, match="names no loss"):
            e.note_loss(ids=[], unnamed=-1)
        assert e.dropped_total == 0 and not e.drop_pending
        e.note_loss(ids=[5], unnamed=0)  # the shipped shape, unmoved
        assert e.dropped_total == 1 and e.take_evicted_ids() == [5]


class TestDrainedIds:
    def test_cleared_ids_name_the_rows_every_armed_arm_confirmed(self):
        e = _emitter(10, [_row(11), _row(12)])
        drain = SiemDrain(
            emitter=e,
            transports={"syslog": _ScriptedTransport([2]), "webhook": _ScriptedTransport([2])},
            settings_provider=SiemDeliverySettings,
        )
        out = drain.cycle()
        assert out.cleared_rows == 2 and out.cleared_ids == (11, 12), (out.cleared_rows, out.cleared_ids)
        assert e.take_pending() == []

    def test_a_failing_armed_arm_clears_no_ids_at_all(self):
        """The negative, and it is the shipped `all()` trap in one field."""
        e = _emitter(10, [_row(11), _row(12)])
        syslog, webhook = _ScriptedTransport([2]), _ScriptedTransport([SiemConnectionFailure("down")])
        out = SiemDrain(emitter=e, transports={"syslog": syslog, "webhook": webhook}).cycle()
        assert out.cleared_rows == 0 and out.cleared_ids == (), (out.cleared_rows, out.cleared_ids)
        assert [r.event_id for r in e.take_pending()] == [11, 12]

    def test_the_prefix_rule_holds_when_a_send_fails_after_a_confirm(self):
        """`confirm_clear` clears a PREFIX and stops, so the delivered set is the batch's leading ids."""
        e = _emitter(10, [_row(21), _row(22), _row(23)])
        syslog, webhook = _ScriptedTransport([3]), _ScriptedTransport([SiemHandshakeFailure("refused cert")])
        first = SiemDrain(emitter=e, transports={"syslog": syslog, "webhook": webhook}).cycle()
        assert first.cleared_ids == ()
        webhook2 = _ScriptedTransport([3])
        second = SiemDrain(emitter=e, transports={"syslog": syslog, "webhook": webhook2}).cycle()
        assert second.cleared_ids == (21, 22, 23), second.cleared_ids
