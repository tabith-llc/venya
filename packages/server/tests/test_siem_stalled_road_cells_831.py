# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Leg 2058 / iid 831 — the stalled-road physical cells: criteria 3 and 4 (test-only).

The ticket stayed open on two of its own criteria because they ask for a DRIVE, not a grep. Both are
driven here through the shipped roads — `RT.build_siem_stream`, real commits under the installed feed,
real `run_cycle` passes, a scripted peer that refuses and then takes — and no cell writes private state
except to READ a booking back under the stream's own lock.

**Criterion 3** (`gap_event_row` gains a caller on both drop roads). The row books this as met by ONE
spend point that both roads feed, so the cell has to show the count is the SUM and the statement is
SINGLE: a stalled window in which `stage()` cuts rows at the handoff (`siem_stream_runtime.py:474`,
folded into the latch at `:558` by `SiemEmitter.note_loss`, `siem_stream.py:767`) AND `SiemEmitter.offer`
evicts buffered lines past the bound (`siem_stream.py:698`, `_arm_gap` at `:730`) in one pass. Then
exactly one `audit_gap` row goes to the ledger and out on the arm that lives, its `dropped_count`
equals `emitter.dropped_total` (the whole of both roads, `siem_stream.py:752` `take_gap_event`), and the
same numbers read on the operator surface (`metrics.py:271` `SiemStreamCollector.collect`, lines 290 and
291 add the two counters from the live stream). Cell 2 is its pair: the same traffic at a roomy bound
loses nothing, so the ledger holds no `audit_gap` and both counter lines read zero — the naming row must
track real loss and not the mere fact of a stall.

**Criterion 4** (the withhold gate, the ordering `440` §1 measured). Cell 3 drives the shape the estate
bed produced and the ordinary case does not cover: the core row is dropped and NAMED first, and only
then does the forwarded copy land. Its twin booking is already spent by then (`_settle_twins`,
`siem_stream_runtime.py:601`, took the eviction with no park standing), so the copy parks against nothing
and the only road that frees it is the park's own bound (`FORWARD_PENDING_MAX_CYCLES`,
`siem_stream_runtime.py:170`, `:399`). The run must still reach the collector exactly once, by that
copy. At the face before merge 507 the same drive silences the copy at the feed — the pre-fix gate keyed
on a twin that had merely been handed over — so the run reaches the wire in no form; that is the red
this leg recorded against the planted face (report §4).

Cells:

1. `TestBothDropRoadsPayOneStatement::test_one_stalled_window_names_every_lost_row_once` — criterion 3.
2. `TestBothDropRoadsPayOneStatement::test_the_same_traffic_at_a_roomy_bound_names_nothing` — root §2 pair
   for cell 1, and it reads the counter face on both sides so "no row lost silently" is falsifiable.
3. `TestACopyThatArrivesAfterItsTwinWasLost::test_the_copy_arriving_after_the_named_loss_travels_once` —
   criterion 4.
4. `TestACopyThatArrivesAfterItsTwinWasLost::test_the_loss_was_named_before_the_copy_existed` — the same
   drive's witness that cell 3 did not pass by accident: the `audit_gap` row and its counter are on the
   ledger and on the arm while the copy is still parked, so the release is not what named the hole.

The span clause of #831's fix (owner's grade, 2026-12-07) adds a fifth cell:

5. `TestConsecutiveWindowsExtendTheSpan::test_a_second_window_extends_the_hole_instead_of_replacing_it` —
   the paired negative for the pending slot's accumulator: two consecutive overflow windows in ONE
   stall, and the row that travels names the hole's full extent (earliest start, latest end) while the
   ledger keeps each window's own row. Cell 1 is its positive control: the single-window shape is
   unchanged by the accumulator.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

from core.iam.models import AuditEvent, Base
from core.siem_stream import GAP_EVENT_TYPE, SiemConnectionFailure, SiemStreamConfig
from prometheus_client import REGISTRY, generate_latest
from server import siem_stream_runtime as RT
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

#: The two counter names an operator reads for this plane (`iid 832`), asserted beside the gap row so
#: "names the loss" is answered with BOTH shipped surfaces, not one.
BUFFER = "venya_siem_buffer_dropped_total"
OVERFLOW = "venya_siem_stream_overflow_total"


# -------------------------------------------------------------------------------------------
# scaffolding — the shipped-road discipline of `test_siem_gap_row_and_delivered_twin_824.py`,
# re-declared here because a test-only leg edits no file it does not name
# -------------------------------------------------------------------------------------------


def _ca(tmp_path):
    ca = tmp_path / "relay-ca.pem"
    ca.write_text("-----BEGIN CERTIFICATE-----\nnot-a-trust-anchor\n-----END CERTIFICATE-----\n")
    return str(ca)


def _config(tmp_path, **over):
    return SiemStreamConfig(collector_host="collector.test", ca_cert_path=_ca(tmp_path), **over)


def _ledger(tmp_path, name="ledger.db"):
    """A real SQLite ledger: the ids the road carries are the ones the store minted (`R-2942`), and
    the statement write-back opens its own session, so a private in-memory face would show it nothing."""
    engine = create_engine(
        f"sqlite:///{tmp_path / name}",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _rec):
        # the shipped #634 listener: a test engine without it is a blind engine
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine)


class _Peer:
    """One scripted destination; `refuse` is the stalled road and clearing it is the road coming back."""

    def __init__(self, name="syslog", refuse=True):
        self.name = name
        self.refuse = refuse
        self.batches: list[list[int]] = []
        self.accepted: list[list[int]] = []

    def send_rows(self, rows, *, timeout_seconds):
        ids = [r.event_id for r in rows]
        self.batches.append(ids)
        if self.refuse:
            raise SiemConnectionFailure(f"{self.name} is down")
        self.accepted.append(ids)
        return len(rows)

    def taken(self) -> list[int]:
        return [i for batch in self.accepted for i in batch]


def _commit(db, event_type="login_failed", **fields):
    """One journalled row of `event_type`, landed on its own transaction — the feed hands it over at
    its own commit, which is what makes these drives the shipped road rather than a call into `stage`."""
    row = AuditEvent(event_type=event_type, user_id=None, fields=fields, timestamp=datetime.now(UTC))
    db.add(row)
    db.commit()
    return row.id


def _arm(tmp_path, bound, name="ledger.db"):
    """Armed single-destination stream, feed installed, collector bound by the build site itself."""
    engine, factory = _ledger(tmp_path, name)
    peer = _Peer()
    stream = RT.build_siem_stream(_config(tmp_path, max_buffer_size=bound))
    assert stream is not None, "the armed face built nothing"
    stream.drain._transports["syslog"] = peer
    RT.install_siem_stream_feed(stream)
    return engine, factory, stream, peer


def _cleanup(stream, engine):
    # `remove_siem_stream_feed` unbinds the collector by identity, so the face cannot outlive the cell
    RT.remove_siem_stream_feed(stream)
    engine.dispose()


def _gap_rows(factory):
    """`audit_gap` as the ledger holds it: id -> fields."""
    db = factory()
    try:
        return {r.id: json.loads(r.fields) for r in db.query(AuditEvent).all() if r.event_type == GAP_EVENT_TYPE}
    finally:
        db.close()


def _face() -> str:
    return generate_latest(REGISTRY).decode()


def _bookings(stream):
    """The stream's id-to-run bookings, read tolerantly.

    `SiemStream._run_by_id` arrived with merge 507, so a planted pre-fix face has no such field. These
    reads are the drive's vacuity guards, never the claim, and a guard that crashes with
    `AttributeError` would report "the cell did not run" where the honest answer is "the behaviour
    differs". The load-bearing assertions below read shipped state: the arm, the ledger, and the counters.
    """
    return getattr(stream, "_run_by_id", {})


def _counter(body, name) -> float:
    hits = [line for line in body.splitlines() if line.startswith(f"{name} ")]
    assert len(hits) == 1, f"expected exactly one line for {name}, got {hits}"
    return float(hits[0].rsplit(" ", 1)[1])


# -------------------------------------------------------------------------------------------
# cells 1 and 2 — criterion 3: both drop roads, ONE statement, and the roomy-bound pair
# -------------------------------------------------------------------------------------------


class TestBothDropRoadsPayOneStatement:
    def test_one_stalled_window_names_every_lost_row_once(self, tmp_path):
        """The road blocks; ids queue; the bound is reached on BOTH roads in one pass.

        Drive: bound 2. Two rows land and are refused, so the buffer stands full. Then five more land,
        one transaction each, while nobody takes anything: `stage` cuts three of them at the handoff
        (its `_overflow_total` reaches 3 — the road the ticket's criterion 3 named as the second one) and
        the two that survive are offered into a full buffer, so `offer` evicts two buffered lines (the
        road at `siem_stream.py:698`). Five rows lost on two roads; ONE `audit_gap` must carry all five.

        The claim is arithmetic, not presence: `dropped_count` equals `emitter.dropped_total` (so neither
        road was left out) and equals the ids the collector never got, and only one row was minted for
        the window. The resume boundary is what a receiver acts on, so the first id that arrived is
        named beside the count.
        """
        engine, factory, stream, peer = _arm(tmp_path, 2, "both.db")
        try:
            db = factory()
            first, second = _commit(db), _commit(db)
            db.close()
            stream.run_cycle(factory)  # both offered, both refused: the buffer now stands at its bound
            assert stream.emitter.dropped_total == 0, "the drive evicted before the burst — not the shape"

            db = factory()
            burst = [_commit(db) for _ in range(5)]
            db.close()
            stream.run_cycle(factory)  # the handoff cuts, the buffer evicts, the statement is taken

            lost_at_handoff = stream.overflow_total
            lost_from_buffer = stream.emitter.dropped_total - lost_at_handoff
            assert lost_at_handoff == 3, f"the handoff cut {lost_at_handoff}, not 3: the drive is not the shape"
            assert lost_from_buffer == 2, (
                f"the handoff counted {lost_at_handoff} and the emitter counted "
                f"{stream.emitter.dropped_total}: the emitter's total does not decompose into the two "
                "roads, so one of them is missing from the count the statement will carry"
            )

            gaps = _gap_rows(factory)
            assert len(gaps) == 1, f"one window owes ONE statement, the ledger holds {gaps}"
            fields = next(iter(gaps.values()))
            assert fields["dropped_count"] == stream.emitter.dropped_total == 5, (
                f"the single statement names {fields['dropped_count']} of the "
                f"{stream.emitter.dropped_total} rows both roads lost: {fields}"
            )
            assert fields["counter_scope"] == "process", fields
            assert fields["last_id_before"] < fields["first_id_after"], fields

            peer.refuse = False
            for _ in range(4):
                stream.run_cycle(factory)
            taken = set(peer.taken())
            arrived = [i for i in [first, second, *burst] if i in taken]
            absent = [i for i in [first, second, *burst] if i not in taken]
            assert len(absent) == fields["dropped_count"], (
                f"the collector holds {len(absent)} of the driven ids while the row names "
                f"{fields['dropped_count']}: {absent}"
            )
            assert (
                min(arrived) == fields["first_id_after"]
            ), f"the span says the trail resumes at {fields['first_id_after']}, the arm shows {arrived}"
            gap_id = next(iter(gaps))
            assert gap_id in taken, f"the naming row was journalled and never sent: {peer.batches}"

            body = _face()
            assert _counter(body, BUFFER) == stream.emitter.dropped_total == 5.0, body
            assert _counter(body, OVERFLOW) == stream.overflow_total == 3.0, body
        finally:
            _cleanup(stream, engine)

    def test_the_same_traffic_at_a_roomy_bound_names_nothing(self, tmp_path):
        """Root §2, the pair cell 1 needs: the same stall and the same traffic, a bound that fits.

        A statement minted by a stall rather than by a loss would make cell 1 pass on a bug, so this
        drive refuses the road exactly as hard and lets nothing reach the bound: no `audit_gap` row, no
        line on the arm, and both shipped counters still read zero on the operator face. Every row that
        was driven arrives once, which is also the check that the drive could have lost one.
        """
        engine, factory, stream, peer = _arm(tmp_path, 64, "roomy.db")
        try:
            db = factory()
            driven = [_commit(db) for _ in range(7)]
            db.close()
            for _ in range(3):
                stream.run_cycle(factory)  # the road is down the whole way, and the bound is never reached
            assert stream.emitter.dropped_total == 0, stream.emitter.dropped_total
            assert stream.overflow_total == 0, stream.overflow_total
            assert _gap_rows(factory) == {}, "a stall that lost nothing wrote a gap row"

            body = _face()
            assert _counter(body, BUFFER) == 0.0
            assert _counter(body, OVERFLOW) == 0.0

            peer.refuse = False
            for _ in range(3):
                stream.run_cycle(factory)
            taken = peer.taken()
            for row_id in driven:
                assert taken.count(row_id) == 1, f"{row_id} reached the arm {taken.count(row_id)} times: {taken}"
        finally:
            _cleanup(stream, engine)


# -------------------------------------------------------------------------------------------
# cells 3 and 4 — criterion 4: the copy that lands after its twin was lost and named
# -------------------------------------------------------------------------------------------


class TestACopyThatArrivesAfterItsTwinWasLost:
    def test_the_copy_arriving_after_the_named_loss_travels_once(self, tmp_path):
        """The `440` §1 ordering: the core row is lost and NAMED, and the copy arrives afterwards.

        The ordinary case (a copy parked while its twin waits) is covered by
        `test_siem_gap_row_and_delivered_twin_824.py`; the ticket names this ordering instead, and it is
        the one the bed measured. By the time the copy lands, `_settle_twins` has already spent the
        eviction and dropped the run's booking, so no verdict is coming for it to wait on: the park's
        own cycle bound is what must free it, and the run must reach the collector exactly once.

        The counters are read off the same live stream the scrape uses, so the cell cannot pass on a
        tally of its own; `_cleanup` calls `remove_siem_stream_feed`, which unbinds the collector by
        identity and leaves no stream bound for whichever server file runs next.
        """
        engine, factory, stream, peer = _arm(tmp_path, 2, "late.db")
        try:
            db = factory()
            core = _commit(db, "command_executed", session_id="run-9", exit_code=0, masked_count=0)
            db.close()
            stream.run_cycle(factory)  # the core row is buffered and unsent
            assert peer.taken() == [], f"the road took the core row, so this is not a stalled drive: {peer.batches}"
            assert stream.buffered_rows() == 1, stream.buffered_rows()

            db = factory()  # two fillers: their offers evict the OLDEST line, which is the core row
            filler_a, filler_b = _commit(db), _commit(db)
            db.close()
            stream.run_cycle(factory)
            assert stream.emitter.dropped_total == 1, stream.emitter.dropped_total
            assert "run-9" not in stream._seen_runs, (
                "the gate booked this run as delivered when its only row was refused — the re-keying "
                "iid 831 filed is not in force, so a copy of this run can be silenced against a twin "
                f"that never reached the wire: bookings {_bookings(stream)}"
            )
            assert core not in _bookings(stream), "the eviction settled without spending the booking"

            named = _gap_rows(factory)
            assert named, "the road lost a row and nothing named it before the copy landed"
            assert next(iter(named.values()))["dropped_count"] == 1, named

            db = factory()  # the copy lands AFTER its twin was lost and named
            copy_id = _commit(db, "command_executed", session_id="run-9", exit_code=0, masked_count=0, forwarded=True)
            db.close()
            with stream._stage_lock:
                assert stream._parked.get("run-9"), "the late copy was not parked: it was silenced at the feed"
            assert copy_id not in peer.taken(), "the copy travelled in the pass it landed: no park at all"

            for _ in range(RT.FORWARD_PENDING_MAX_CYCLES + 3):
                stream.run_cycle(factory)
            peer.refuse = False
            for _ in range(3):
                stream.run_cycle(factory)

            taken = peer.taken()
            assert copy_id in taken, f"the run reached the collector in no form: {peer.batches}"
            assert taken.count(copy_id) == 1, f"the run cost {taken.count(copy_id)} lines, not one: {taken}"
            assert core not in taken, "the row counted as lost arrived after all — the drive lied"
            # bound 2 is a tight road: the released copy's own offer displaces buffered fillers, and
            # every row this drive lost must sit inside the count a statement carries. Absent rows are
            # the census, the last `audit_gap` is the account, and the two must agree.
            absent = [i for i in (core, filler_a, filler_b) if i not in taken]
            named = _gap_rows(factory)
            assert named, "rows went absent with nothing naming them"
            last = named[max(named)]
            assert last["dropped_count"] == stream.emitter.dropped_total == len(absent), (
                f"{absent} went absent, the process counted {stream.emitter.dropped_total}, "
                f"the last statement names {last}: {named}"
            )
        finally:
            _cleanup(stream, engine)

    def test_the_loss_was_named_before_the_copy_existed(self, tmp_path):
        """The witness that cell 3 passed for the right reason: naming and release are two facts.

        Same drive up to the eviction, and the claim is read off the ledger BEFORE the copy is written:
        the `audit_gap` row already names the lost core row by id and count. Then the copy lands, and on
        the pass that frees it BOTH rows reach the arm. If the release were what named the hole, cell 3
        would pass with a road that said nothing, and the ticket's silence would still be standing.
        """
        engine, factory, stream, peer = _arm(tmp_path, 2, "witness.db")
        try:
            db = factory()
            core = _commit(db, "command_executed", session_id="run-6", exit_code=0, masked_count=0)
            db.close()
            stream.run_cycle(factory)
            db = factory()
            _commit(db), _commit(db)  # the fillers whose offers evict the core row
            db.close()
            stream.run_cycle(factory)

            named = _gap_rows(factory)
            assert len(named) == 1, f"one lost row owed one statement, the ledger holds {named}"
            fields = next(iter(named.values()))
            assert (
                fields["dropped_count"] == 1 and fields["last_id_before"] == core
            ), f"the hole was not the core row at the moment the copy was still unwritten: {fields}"
            assert stream.emitter.dropped_total == 1, stream.emitter.dropped_total

            db = factory()
            copy_id = _commit(db, "command_executed", session_id="run-6", exit_code=0, masked_count=0, forwarded=True)
            db.close()
            with stream._stage_lock:
                assert stream._parked.get("run-6"), "the copy was not parked, so this witness reads nothing"
            assert copy_id not in peer.taken(), "the copy travelled in the pass it landed: no park at all"

            peer.refuse = False
            for _ in range(RT.FORWARD_PENDING_MAX_CYCLES + 1):
                stream.run_cycle(factory)
            taken = peer.taken()
            gap_id = min(named)
            assert gap_id in taken, f"the naming row never reached the arm: {peer.batches}"
            assert taken.count(copy_id) == 1, f"the freed copy cost {taken.count(copy_id)} lines: {taken}"
            assert core not in taken, "the lost row arrived after it was named lost: the account is double"
            assert _counter(_face(), BUFFER) == stream.emitter.dropped_total, "the face disagrees with the process"
            assert _counter(_face(), OVERFLOW) == stream.overflow_total, "the face disagrees with the process"
        finally:
            _cleanup(stream, engine)


# -------------------------------------------------------------------------------------------
# cell 5 — the #831 span clause: consecutive windows EXTEND the pending slot's extent
# -------------------------------------------------------------------------------------------


class TestConsecutiveWindowsExtendTheSpan:
    def test_a_second_window_extends_the_hole_instead_of_replacing_it(self, tmp_path):
        """Two overflow windows in one stall: the wire row names the whole hole, not its last fifth.

        The 2508 measurement at `MAX_BUFFER_SIZE=1`: three windows in one stall, and the wire-visible
        gap row named only the LAST window's span (1529→1530) while the hole ran 1517→1529 — the
        pending slot superseded. The accumulator widens instead: earliest start, latest end, and the
        count keeps its measured meaning (process-lifetime).

        Drive, the bed's own shape at bound 1: one row per window, each offer evicting the buffer's
        only occupant. Window 1 drops A and names A→B; window 2 drops B and names B→C. The ledger
        keeps BOTH windows' rows (journaling is per-window, unchanged); the pending slot must hold
        A→C, and that merged row is the one that travels on recovery. The pre-fix face supersedes:
        its pending row names B→C, so the start-of-hole assertion below is red there and green here.
        """
        engine, factory, stream, peer = _arm(tmp_path, 1, "span.db")
        try:
            db = factory()
            a = _commit(db)
            db.close()
            stream.run_cycle(factory)  # A buffered, refused: the buffer stands at its bound of 1
            assert stream.emitter.dropped_total == 0, "the drive evicted before the windows — not the shape"

            db = factory()
            b = _commit(db)
            db.close()
            stream.run_cycle(factory)  # window 1: B's offer evicts A
            gaps = _gap_rows(factory)
            assert len(gaps) == 1, f"window 1 owes ONE statement, the ledger holds {gaps}"
            w1_id, w1 = next(iter(gaps.items()))
            assert (w1["dropped_count"], w1["last_id_before"], w1["first_id_after"]) == (
                1,
                a,
                b,
            ), f"window 1 is not the shape {a}→{b}: {w1}"

            db = factory()
            c = _commit(db)
            db.close()
            stream.run_cycle(factory)  # window 2: C's offer evicts B
            gaps = _gap_rows(factory)
            assert len(gaps) == 2, f"the ledger keeps each window's own row, it holds {gaps}"
            w2_id = max(gaps)
            w2 = gaps[w2_id]
            assert (w2["dropped_count"], w2["last_id_before"], w2["first_id_after"]) == (
                2,
                b,
                c,
            ), f"window 2 is not the shape {b}→{c}: {w2}"
            assert w2["last_id_before"] > w1["last_id_before"], (
                "the second window is not later in id space — the drive is not the ordered shape "
                "the accumulator's extent assertions need"
            )

            with stream._gate:
                pending = stream._pending_gap
            assert pending is not None, "the pending slot emptied while the buffer still stands full"
            fields = pending["fields"]
            if isinstance(fields, str):  # the ledger's JSON-text shape reads the same as the dict
                fields = json.loads(fields)
            # THE pair, both halves: start of hole and end of latest window.
            assert fields["last_id_before"] == w1["last_id_before"] == a, (
                f"the second window REPLACED the span: the travelling row starts at "
                f"{fields['last_id_before']}, the hole starts at {a} (ledger rows {w1} / {w2})"
            )
            assert (
                fields["first_id_after"] == w2["first_id_after"] == c
            ), f"the travelling row ends at {fields['first_id_after']}, the latest window ends at {c}"
            assert fields["last_id_before"] < fields["first_id_after"], f"the merged span is unordered: {fields}"
            assert (
                fields["dropped_count"] == max(w1["dropped_count"], w2["dropped_count"]) == 2
            ), f"the count lost its measured meaning: {fields}"
            assert (
                fields["dropped_count"] == stream.emitter.dropped_total
            ), "the statement's count disagrees with the process's own total"

            peer.refuse = False
            for _ in range(3):
                stream.run_cycle(factory)
            taken = peer.taken()
            assert w2_id in taken, f"the row that travels is the LAST journalled one ({w2_id}): {peer.batches}"
            assert w1_id not in taken, "a superseded window's own row travelled beside the merged one"
            assert c in taken, f"the survivor never arrived: {peer.batches}"
            assert a not in taken and b not in taken, "a named-lost row arrived after all"
            assert _counter(_face(), BUFFER) == stream.emitter.dropped_total == 2.0
        finally:
            _cleanup(stream, engine)
