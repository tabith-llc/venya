# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Leg 1939 — a dropped row names itself, and a copy is silenced only against a delivered twin (#824).

Two roads lost rows in silence at the estate bed driven in report 440 (§1-§3, `tvc` at
`VENYA_SIEM__MAX_BUFFER_SIZE=1`): the runtime's staged overflow and the emitter's own drop-oldest. The
builder for the naming row existed (`SiemEmitter.gap_event_row`) and nothing called it, because the latch
could be read but never spent — so a caller could not state a drop exactly once. And the forwarded-copy
gate asked "has this stream SEEN the core row?" instead of "does the collector HOLD it?", which is how a
run could be withheld from the wire in both of its forms.

Read the priority first, because these counts are easy to misread (`wren-leg1939-…-spec.md` §5, facts
`F-at-the-shipped-bound-a-322s-collector-outage-loses-no-rows-so-the-silent-drop-road-is-operator-set-only-20261126`
and `F-the-rows-that-name-an-outage-are-in-the-never-offers-set-so-at-a-single-armed-face-the-operator-gets-silence-then-a-burst-20261126`):
at the SHIPPED `max_buffer_size` default of 10,000 a 322-second collector outage lost **0 rows and 0 whole
runs**. The bound every cell below floors is `VENYA_SIEM__MAX_BUFFER_SIZE`-shaped — a value an operator can
set and no deployment ships — floored here to make the ROAD observable, not to claim that a customer is
losing rows. What the shipped settings do cost is the sentence about an outage, and that is the
half of this leg that binds on a real deployment.

Cells: **A** the drop names itself and the naming row reaches the live arm · **A2** the park-expiry flatten,
deterministically, which is the gap `440` §1 could not reach from a bed · **B** nothing dropped, nothing
named · **C** a twin dropped unsent releases its copy exactly once · **D** a twin delivered still silences
its copy (iid 830's rule, unmoved) · **E** the 1852 loop guard still bars what it barred, and a gap row
never buys its place on the wire by evicting an audit row.

The leg 1939 repair adds two more, both aimed at what the 1945 review could not see from the shipped
cells (`F-1945-1`, §2 bullet 2): **F** an id carry that overflows still tells the whole loss — every row
cut at the handoff is counted and the copy whose twin was dropped from the carry still travels, at the
operator-floored bound AND at the shipped default — with the control that a carry which did NOT overflow
names every id itself, so the new count road is never what carries the ordinary case · **G** one row that
is both delivered and cut in the same pass settles once, by the delivered road.
"""

from __future__ import annotations

import itertools
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from core.iam.models import AuditEvent, Base
from core.siem_stream import (
    CONNECTION_FAILURE_EVENT_TYPE,
    DELIVERY_GAVE_UP_EVENT_TYPE,
    GAP_EVENT_TYPE,
    SiemConnectionFailure,
    SiemStreamConfig,
)
from server import siem_stream_runtime as RT
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

REPO = Path(__file__).resolve().parents[3]
BASE = "7c2c3858"  # merge 503, the face this branch was cut from

# -------------------------------------------------------------------------------------------
# scaffolding — same shape the 1852 and 1931 files use: script the peer, never the code
# -------------------------------------------------------------------------------------------


def _ca(tmp_path):
    ca = tmp_path / "relay-ca.pem"
    ca.write_text("-----BEGIN CERTIFICATE-----\nnot-a-trust-anchor\n-----END CERTIFICATE-----\n")
    return str(ca)


def _config(tmp_path, **over):
    return SiemStreamConfig(collector_host="collector.test", ca_cert_path=_ca(tmp_path), **over)


def _ledger(tmp_path, name="ledger.db"):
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
    """A scripted destination: `refuse` is a collector that never takes a batch."""

    def __init__(self, name, script=None, refuse=False):
        self.name = name
        self._script = list(script or [])
        self._refuse = refuse
        self.batches: list[list[int]] = []

    def send_rows(self, rows, *, timeout_seconds):
        self.batches.append([r.event_id for r in rows])
        if self._refuse:
            raise SiemConnectionFailure(f"{self.name} is down")
        outcome = self._script.pop(0) if self._script else len(rows)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    def ids(self):
        return [i for batch in self.batches for i in batch]


def _stream(tmp_path, *peers, **over):
    """Build through the shipped construction site, then replace only the sockets."""
    if len(peers) == 2:
        stream = RT.build_siem_stream(_config(tmp_path, webhook_url="https://siem.test/ingest", **over))
        assert stream.destinations == ("syslog", "webhook"), stream.destinations
        stream.drain._transports["syslog"], stream.drain._transports["webhook"] = peers
    else:
        stream = RT.build_siem_stream(_config(tmp_path, **over))
        assert stream.destinations == ("syslog",), stream.destinations
        stream.drain._transports["syslog"] = peers[0]
    return stream


def _rows(factory, n=1, event_type="login_failed", **fields):
    db = factory()
    for _ in range(n):
        db.add(AuditEvent(event_type=event_type, user_id=None, fields=fields or {}, timestamp=datetime.now(UTC)))
    db.commit()
    db.close()


def _gap_rows(factory):
    """`audit_gap` as the ledger holds it: id -> fields."""
    db = factory()
    try:
        return {r.id: json.loads(r.fields) for r in db.query(AuditEvent).all() if r.event_type == GAP_EVENT_TYPE}
    finally:
        db.close()


def _copy(factory, session_id, forwarded, user_id):
    """One row of a run, in the shape the ingest road writes it: the operator's, or the executor's copy."""
    db = factory()
    db.add(
        AuditEvent(
            event_type="command_executed",
            user_id=user_id,
            fields={
                "session_id": session_id,
                "exit_code": 0,
                "masked_count": 0,
                **({"forwarded": True} if forwarded else {}),
            },
            timestamp=datetime.now(UTC),
        )
    )
    db.commit()
    db.close()


def _types_by_id(factory):
    db = factory()
    try:
        return {r.id: (r.event_type, json.loads(r.fields) if r.fields else {}) for r in db.query(AuditEvent).all()}
    finally:
        db.close()


def _flood(n, start):
    """`n` journalled rows this stream will cut at the handoff, with ids above anything the ledger mints.

    One timestamp for all of them: the drive is about the carry, not the clock, and the row shape is the
    one `stage` reads (`fields` as the ledger stores it, as Text).
    """
    now = datetime.now(UTC)
    return [
        {"id": start + i, "event_type": "login_failed", "user_id": None, "fields": "{}", "timestamp": now}
        for i in range(n)
    ]


# -------------------------------------------------------------------------------------------
# cell A — the drop names itself, and the naming row reaches the live arm
# -------------------------------------------------------------------------------------------


class TestTheDropNamesItself:
    def test_an_overflow_mints_an_audit_gap_row_that_reaches_the_live_arm(self, tmp_path, monkeypatch):
        """Floored bound (operator-set shape, see the module docstring): lose rows, name them, deliver.

        Both arms refuse first, because that is the only shape in which the buffer actually lets a row
        go — a stream with one live arm clears what it takes. Then `syslog` comes back, the buffer
        drains, and the naming row that was waiting on room goes out with the rows it speaks for.
        """
        monkeypatch.setenv("VENYA_SIEM_DELIVERY_ATTEMPT_BOUND", "1")
        engine, factory = _ledger(tmp_path)
        syslog, webhook = _Peer("syslog", refuse=True), _Peer("webhook", refuse=True)
        stream = _stream(tmp_path, syslog, webhook, max_buffer_size=2)
        RT.install_siem_stream_feed(stream)
        try:
            for _ in range(5):  # more rows than the bound holds, nobody taking any of them
                _rows(factory)
                stream.run_cycle(factory)

            gaps = _gap_rows(factory)
            assert (
                gaps
            ), f"nothing named the loss: ledger types {sorted({t for t, _f in _types_by_id(factory).values()})}"
            assert stream.emitter.dropped_total >= 3, stream.emitter.dropped_total
            for gap_id, fields in gaps.items():
                assert fields["dropped_count"] >= 1, fields
                assert fields["last_id_before"] < fields["first_id_after"], fields
                assert fields["last_id_before"] < gap_id, f"the naming row does not follow its own hole: {fields}"
                assert fields["counter_scope"] == "process", fields

            syslog._refuse = False  # the arm comes back
            for _ in range(3):
                stream.run_cycle(factory)
            assert set(gaps) & set(syslog.ids()), f"the gap row was journalled and never sent: {syslog.batches}"
            types = _types_by_id(factory)
            assert GAP_EVENT_TYPE in [types[i][0] for i in syslog.ids()], syslog.batches
        finally:
            RT.remove_siem_stream_feed(stream)
            engine.dispose()

    def test_one_gap_row_per_window_never_two(self, tmp_path, monkeypatch):
        """The latch is SPENT when the statement is taken, which is the half F-1852-a said was missing.

        Without a clear, the same hole is re-spoken on every later pass — a claim about a drop already
        named, repeating forever. The instrument is the count of `audit_gap` rows against the count of
        passes that actually lost something.
        """
        monkeypatch.setenv("VENYA_SIEM_DELIVERY_ATTEMPT_BOUND", "1")
        engine, factory = _ledger(tmp_path)
        syslog, webhook = _Peer("syslog", refuse=True), _Peer("webhook", refuse=True)
        stream = _stream(tmp_path, syslog, webhook, max_buffer_size=2)
        RT.install_siem_stream_feed(stream)
        try:
            for _ in range(6):
                _rows(factory)
                stream.run_cycle(factory)
            gaps = _gap_rows(factory)
            assert gaps, "no naming row at all"
            counts = [f["dropped_count"] for _i, f in sorted(gaps.items())]
            # one statement per window that lost something, and no window spoken twice: the counts are
            # process-lifetime, so a repeat would mean the latch was read and never spent (F-1852-a)
            assert counts == sorted(set(counts)), f"a window was spoken twice: {gaps}"
            assert all(
                b > a for a, b in itertools.pairwise(counts)
            ), f"each statement must name a wider window than the one before it: {counts}"
            assert (
                counts[-1] == stream.emitter.dropped_total
            ), f"the last statement does not name everything lost so far: {counts} vs {stream.emitter.dropped_total}"
            assert len(gaps) <= 5, f"more statements than passes, so a window was spoken twice: {gaps}"
        finally:
            RT.remove_siem_stream_feed(stream)
            engine.dispose()

    def test_the_gap_row_waits_rather_than_evicting_an_audit_row(self, tmp_path, monkeypatch):
        """The bound on this road, named: a statement buys its way onto the wire with room, not with a row.

        Offering into a full buffer drops the OLDEST buffered row, so an eager gap row would manufacture
        the very loss it exists to report — the 1852 shape arrived at from the gap side. This cell forces
        that choice and checks which way it went.
        """
        monkeypatch.setenv("VENYA_SIEM_DELIVERY_ATTEMPT_BOUND", "1")
        engine, factory = _ledger(tmp_path)
        syslog, webhook = _Peer("syslog", refuse=True), _Peer("webhook", refuse=True)
        stream = _stream(tmp_path, syslog, webhook, max_buffer_size=2)
        RT.install_siem_stream_feed(stream)
        try:
            for _ in range(5):
                _rows(factory)
                stream.run_cycle(factory)
            gaps = _gap_rows(factory)
            assert gaps, "the road never lost anything, so this cell proved nothing"
            assert stream.buffered_rows() <= 2, stream.buffered_rows()
            assert (
                stream.emitter.drop_pending is False or stream._pending_gap is None
            ), "an owed statement must sit in the one place that decides its room, not in both"
            # every buffered id is an event id, never a statement: the buffer is not fed by its own news
            held = {r.event_id for r in stream.emitter.take_pending()}
            kinds = _types_by_id(factory)
            assert not [i for i in held if kinds[i][0] == GAP_EVENT_TYPE] or len(held) < 2, sorted(
                (i, kinds[i][0]) for i in held
            )
        finally:
            RT.remove_siem_stream_feed(stream)
            engine.dispose()


# -------------------------------------------------------------------------------------------
# cell A2 — the park-expiry flatten, deterministically (the gap 440 §1 could not reach from a bed)
# -------------------------------------------------------------------------------------------


class TestTheParkExpiryFlattensIntoOneHandoff:
    def test_two_expired_parks_reach_stage_in_one_call_and_are_counted(self, tmp_path):
        """No parallel traffic needed: two run ids parked, the cycle clock moved past the bound, one call.

        `440` §1 could not make drives genuinely concurrent from that bed, so this route was untested
        rather than disproved. A per-row handoff would be legal at the buffer bound and wrong at the
        collector (each call is a chance to drop the row before it), so the assertion is on the SHAPE of
        the handoff: one list, carrying both rows, and the overflow counted against the bound.
        """
        engine, factory = _ledger(tmp_path)
        peer = _Peer("syslog")
        stream = _stream(tmp_path, peer, max_buffer_size=2)
        RT.install_siem_stream_feed(stream)
        calls: list[list[int]] = []
        real_stage = stream.stage

        def spying(rows):
            calls.append([row["id"] for row in rows])
            return real_stage(rows)

        stream.stage = spying
        try:
            _rows(factory)  # one ordinary row so the stream has a ledger face at all
            stream.run_cycle(factory)
            _copy(factory, "run-a", True, "executor-cn")
            _copy(factory, "run-b", True, "executor-cn")
            assert stream.staged_rows() == 0, f"the copies were handed over, not parked: {stream.staged_rows()}"
            assert len(stream._parked) == 2, f"two run ids should sit in the park, saw {stream._parked}"
            with stream._stage_lock:
                stream._cycle_no += RT.FORWARD_PENDING_MAX_CYCLES  # past the shipped bound, no timers
            before = len(calls)
            stream._release_expired_parks()

            mine = calls[before:]
            assert len(mine) == 1, f"the expiry handed over in {len(mine)} calls, not one: {mine}"
            assert len(mine[0]) >= 2, f"the flattened list lost a row: {mine[0]}"
            assert stream.staged_rows() >= 2, stream.staged_rows()
            assert stream._parked == {}, "the park was not emptied by its own release"
        finally:
            stream.stage = real_stage
            RT.remove_siem_stream_feed(stream)
            engine.dispose()

    def test_the_flatten_still_respects_the_bound_and_speaks_when_it_cuts(self, tmp_path, caplog):
        """The paired negative on the same call: over the bound, rows are cut, counted and named."""
        engine, factory = _ledger(tmp_path)
        stream = _stream(tmp_path, _Peer("syslog"), max_buffer_size=1)
        RT.install_siem_stream_feed(stream)
        try:
            _rows(factory)
            stream.run_cycle(factory)
            _copy(factory, "run-a", True, "cn-a")
            _copy(factory, "run-b", True, "cn-b")
            with stream._stage_lock:
                stream._cycle_no += RT.FORWARD_PENDING_MAX_CYCLES
            with caplog.at_level("WARNING"):
                stream._release_expired_parks()
            assert stream.staged_rows() <= 1, stream.staged_rows()
            assert stream.overflow_total >= 1, stream.overflow_total
            assert "left the stream unsent" in caplog.text, caplog.text
        finally:
            RT.remove_siem_stream_feed(stream)
            engine.dispose()


# -------------------------------------------------------------------------------------------
# cells C and D — the withhold gate keys on DELIVERED
# -------------------------------------------------------------------------------------------


class TestWithholdIsKeyedOnDelivered:
    def test_a_copy_whose_twin_was_dropped_unsent_travels_exactly_once(self, tmp_path):
        """The vanishing-run class: the core row never reached a collector, so the copy is its only line."""
        engine, factory = _ledger(tmp_path)
        peer = _Peer("syslog")
        stream = _stream(tmp_path, peer, max_buffer_size=1)
        RT.install_siem_stream_feed(stream)
        try:
            _copy(factory, "run-1", False, "operator")  # the core row: staged, bound is 1
            _copy(factory, "run-1", True, "executor-cn")  # its copy: parked, awaiting the verdict
            assert stream.staged_rows() == 1, stream.staged_rows()
            # force the core row out of the handoff without ever sending it: a second row at the bound
            _rows(factory)
            assert stream.staged_rows() == 1, f"the staged road did not cut a row: {stream.staged_rows()}"
            stream.run_cycle(factory)  # the verdict pass: the cut twin is lost, so its copy is released
            stream.run_cycle(factory)  # the released copy travels here

            types = _types_by_id(factory)
            offered = [i for i in peer.ids() if types[i][0] == "command_executed"]
            users = [types[i][1].get("forwarded") for i in offered]
            assert len(offered) == 1, f"the run reached the wire {len(offered)} times, expected once: {peer.batches}"
            assert users == [True], f"the line that travelled was not the copy: {offered} {users}"
        finally:
            RT.remove_siem_stream_feed(stream)
            engine.dispose()

    def test_a_copy_whose_twin_was_delivered_is_still_silenced(self, tmp_path):
        """iid 830's rule, unmoved (`R-3104` cl.3, leg 1895): one run, one line, the operator's."""
        engine, factory = _ledger(tmp_path)
        peer = _Peer("syslog")
        stream = _stream(tmp_path, peer, max_buffer_size=8)
        RT.install_siem_stream_feed(stream)
        try:
            _copy(factory, "run-2", False, "operator")
            _copy(factory, "run-2", True, "executor-cn")
            stream.run_cycle(factory)  # twin offered and confirmed in the same pass
            stream.run_cycle(factory)  # the pass that would have carried a wrongly-released copy

            types = _types_by_id(factory)
            offered = [i for i in peer.ids() if types[i][0] == "command_executed"]
            assert len(offered) == 1, f"a delivered twin still cost two lines: {peer.batches}"
            assert types[offered[0]][1].get("forwarded") is None, "the COPY travelled, not the operator's row"
            assert stream._parked == {}, stream._parked
        finally:
            RT.remove_siem_stream_feed(stream)
            engine.dispose()

    def test_a_twin_in_flight_holds_its_park_past_the_cycle_bound(self, tmp_path):
        """The re-keying, at the place it bites: expiry is for a twin that never came, not a slow one.

        `FORWARD_PENDING_MAX_CYCLES` exists so the relay road (502, no core row) cannot park a run
        forever. A twin this stream is already holding is a different case — its verdict is one step
        away in `_settle_twins` — and releasing the copy at the top of the pass that confirms the twin
        turns one command into two lines at the collector.
        """
        engine, factory = _ledger(tmp_path)
        peer = _Peer("syslog")
        stream = _stream(tmp_path, peer, max_buffer_size=8)
        RT.install_siem_stream_feed(stream)
        try:
            _copy(factory, "run-3", True, "executor-cn")
            stream.run_cycle(factory)
            assert stream._parked.get("run-3"), stream._parked
            _copy(factory, "run-3", False, "operator")  # the twin lands, on this stream's books
            for _ in range(RT.FORWARD_PENDING_MAX_CYCLES + 2):
                stream.run_cycle(factory)
            types = _types_by_id(factory)
            offered = [i for i in peer.ids() if types[i][0] == "command_executed"]
            assert len(offered) == 1, f"the in-flight twin cost {len(offered)} lines: {peer.batches}"
            assert types[offered[0]][1].get("forwarded") is None, types[offered[0]]
            assert stream._parked == {}, stream._parked
        finally:
            RT.remove_siem_stream_feed(stream)
            engine.dispose()

    def test_a_twin_that_never_arrives_travels_as_the_runs_only_record(self, tmp_path):
        """The 502 road, unchanged: withholding a copy whose twin never lands is a hole, not a dedupe."""
        engine, factory = _ledger(tmp_path)
        peer = _Peer("syslog")
        stream = _stream(tmp_path, peer, max_buffer_size=8)
        RT.install_siem_stream_feed(stream)
        try:
            _copy(factory, "run-4", True, "executor-cn")
            for _ in range(RT.FORWARD_PENDING_MAX_CYCLES + 1):
                stream.run_cycle(factory)
            types = _types_by_id(factory)
            offered = [i for i in peer.ids() if types[i][0] == "command_executed"]
            assert len(offered) == 1, f"the twin-less copy never reached the wire: {peer.batches}"
            assert types[offered[0]][1].get("forwarded") is True, types[offered[0]]
        finally:
            RT.remove_siem_stream_feed(stream)
            engine.dispose()


# -------------------------------------------------------------------------------------------
# cell B — the negative: nothing dropped, nothing named
# -------------------------------------------------------------------------------------------


class TestNothingDroppedNamesNothing:
    def test_a_healthy_road_writes_no_gap_row(self, tmp_path, monkeypatch):
        """Cell A passes on a bug if this one does not hold: the naming row must track real loss."""
        monkeypatch.setenv("VENYA_SIEM_DELIVERY_ATTEMPT_BOUND", "1")
        engine, factory = _ledger(tmp_path)
        syslog, webhook = _Peer("syslog"), _Peer("webhook")
        stream = _stream(tmp_path, syslog, webhook, max_buffer_size=64)
        RT.install_siem_stream_feed(stream)
        try:
            for _ in range(6):
                _rows(factory)
                stream.run_cycle(factory)
            assert _gap_rows(factory) == {}, f"gap rows with no loss: {_gap_rows(factory)}"
            assert stream.emitter.dropped_total == 0, stream.emitter.dropped_total
            assert stream.overflow_total == 0, stream.overflow_total
            assert stream.buffered_rows() == 0, stream.buffered_rows()
        finally:
            RT.remove_siem_stream_feed(stream)
            engine.dispose()

    def test_a_healthy_road_writes_no_gap_row_even_while_an_arm_lapses(self, tmp_path, monkeypatch):
        """The delivery-statement road must not leak into the gap road: an arm dying is not a dropped row."""
        monkeypatch.setenv("VENYA_SIEM_DELIVERY_ATTEMPT_BOUND", "1")
        engine, factory = _ledger(tmp_path)
        syslog, webhook = _Peer("syslog"), _Peer("webhook", refuse=True)
        stream = _stream(tmp_path, syslog, webhook, max_buffer_size=64)
        RT.install_siem_stream_feed(stream)
        try:
            for _ in range(4):
                _rows(factory)
                stream.run_cycle(factory)
            types = _types_by_id(factory)
            names = sorted({t for t, _f in types.values()})
            assert GAP_EVENT_TYPE not in names, f"a lapse minted a gap row at a roomy bound: {names}"
            assert DELIVERY_GAVE_UP_EVENT_TYPE in names and CONNECTION_FAILURE_EVENT_TYPE in names, names
            assert stream.emitter.dropped_total == 0, stream.emitter.dropped_total
        finally:
            RT.remove_siem_stream_feed(stream)
            engine.dispose()


# -------------------------------------------------------------------------------------------
# cell E — the seam decision survives, and the new road is bounded where it joins it
# -------------------------------------------------------------------------------------------


class TestTheGuardAndTheNewRoad:
    def test_the_carry_still_offers_a_gap_row_to_nobody_by_way_of_the_listener(self, tmp_path):
        """`audit_gap` needs NO new exclusion entry: it is already one of the shipped four names."""
        assert GAP_EVENT_TYPE in RT.SIEM_STREAM_STATEMENT_TYPES, RT.SIEM_STREAM_STATEMENT_TYPES
        stream = _stream(tmp_path, _Peer("syslog"))
        assert GAP_EVENT_TYPE in stream.never_offers, stream.never_offers

    def test_the_statement_set_and_the_exclusion_are_still_the_shipped_names(self, tmp_path):
        """widened comment, unchanged set: a rename on the emitter face still moves this with it."""
        stream = _stream(tmp_path, _Peer("syslog"))
        assert RT.SIEM_STREAM_STATEMENT_TYPES == frozenset(
            {
                GAP_EVENT_TYPE,
                "audit_delivery_handshake_failure",
                CONNECTION_FAILURE_EVENT_TYPE,
                DELIVERY_GAVE_UP_EVENT_TYPE,
            }
        ), RT.SIEM_STREAM_STATEMENT_TYPES
        assert RT.SIEM_STREAM_STATEMENT_TYPES <= stream.never_offers

    def test_note_loss_refuses_to_name_nothing(self, tmp_path):
        """The negative on the new emitter face: an empty loss is refused, not a zero-row statement."""
        stream = _stream(tmp_path, _Peer("syslog"))
        try:
            stream.emitter.note_loss(ids=[])
        except ValueError as refusal:
            assert "names no loss" in str(refusal), refusal
        else:
            raise AssertionError("note_loss accepted an empty loss")
        assert stream.emitter.take_gap_event() is None


# -------------------------------------------------------------------------------------------
# cell F — the leg 1939 repair: a carry that overflows still tells the whole loss (`F-1945-1`)
# -------------------------------------------------------------------------------------------


class TestTheCarryCountsWhatItCannotName:
    """The id carry is a bound on memory, never a bound on what the operator is told.

    `stage` keeps `SEEN_RUN_MEMORY_ROWS` cut ids and lets the rest fall off the FRONT of the list, so
    the OLDEST losses — exactly the ones whose copies have been waiting longest — were the ones the
    1945 review found forfeited: not counted, and never reaching the road that frees their parked copy
    (P16 held a copy through 200 drain passes; P13 read 898 rows short). Sized rather than asserted,
    because the two bounds answer to different traffic: a LAPSED arm asks for `backoff_cap_seconds`
    (300.0 shipped, `SiemDeliverySettings.from_env`), and nothing reads the carry during that wait, so
    the floored bound trips the trim on about five minutes of ordinary audit traffic while the shipped
    default needs a flood of more than `bound + SEEN_RUN_MEMORY_ROWS` rows between two passes.

    Both halves are asserted at BOTH bounds: every row the handoff cut reaches the latch exactly once
    (by id or folded into `unnamed`), and the copy whose twin fell off the carry still travels.
    """

    @pytest.mark.parametrize("bound", [2, 10_000], ids=["floored-bound", "shipped-bound"])
    def test_a_carry_that_overflowed_counts_every_row_and_frees_its_copy(self, tmp_path, bound):
        engine, factory = _ledger(tmp_path)
        peer = _Peer("syslog", refuse=True)
        stream = _stream(tmp_path, peer, max_buffer_size=bound)
        named: list[int] = []
        folded: list[int] = []
        real_note_loss = stream.emitter.note_loss

        def spy_note_loss(*, ids, first_id_after=None, unnamed=0):
            named.extend(ids)
            folded.append(int(unnamed))
            return real_note_loss(ids=ids, first_id_after=first_id_after, unnamed=unnamed)

        stream.emitter.note_loss = spy_note_loss
        RT.install_siem_stream_feed(stream)
        try:
            _copy(factory, "run-carry", True, "executor-cn")  # the copy waits in the park
            _copy(factory, "run-carry", False, "operator")  # its twin is the OLDEST row on the books
            twin = [i for i, s in stream._run_by_id.items() if s == "run-carry"]
            assert twin, "the twin was never booked, so this drive forfeited nothing"
            twin_id = twin[0]

            # one stalled window, far over the carry: nothing drains between these two acts
            stream.stage(_flood(bound + RT.SEEN_RUN_MEMORY_ROWS + 900, 1_000_000))
            cut = stream.overflow_total
            assert stream._lost_unnamed > 0, (
                f"the drive never overflowed the id carry (lost_ids {len(stream._lost_ids)} of "
                f"{RT.SEEN_RUN_MEMORY_ROWS}), so it proved nothing about the overflow"
            )
            with stream._stage_lock:
                assert twin_id not in stream._lost_ids, "the carry kept this twin, so it was never forfeited"
                assert twin_id not in stream._run_by_id, (
                    f"the forfeited id {twin_id} still holds a mapping: a copy would wait on a verdict "
                    "this stream can no longer reach"
                )
            for _ in range(4):
                stream.run_cycle(factory)

            # HALF ONE: every row the handoff cut is accounted for — handed over by id, handed over
            # folded into the count, or still on the carry waiting for the next pass. Nothing is lost.
            carried = len(stream._lost_ids) + stream._lost_unnamed
            assert len(named) + sum(folded) + carried == cut, (
                f"{cut} rows were cut at the handoff; {len(named)} reached the latch by id, "
                f"{sum(folded)} folded into its count, {carried} still on the carry"
            )
            assert sum(folded) > 0, "nothing was folded, so this drive did not test the repair"
            assert stream.emitter.dropped_total >= cut, (
                f"the widened counter names {stream.emitter.dropped_total} of the {cut} rows the "
                "handoff had already cut: the number on the wire is short of the loss"
            )

            # HALF TWO: the arm returns, and the forfeited run's copy is on the wire — once. The run's
            # own two ledger ids are the count; the flood rows are synthetic ids, never journalled here.
            peer._refuse = False
            for _ in range(6):
                stream.run_cycle(factory)
            kinds = _types_by_id(factory)
            mine = {i for i, (t, f) in kinds.items() if t == "command_executed" and f.get("session_id") == "run-carry"}
            assert mine, "the run's rows are not in the ledger, so the drive tested nothing"
            on_wire = sorted(set(peer.ids()) & mine)
            assert len(on_wire) == 1, f"the run whose twin fell off the carry reached the wire as {on_wire}"
            assert kinds[on_wire[0]][1].get("forwarded") is True, kinds[on_wire[0]]
            assert twin_id not in on_wire, "the cut core row travelled after it was counted as lost"
        finally:
            stream.emitter.note_loss = real_note_loss
            RT.remove_siem_stream_feed(stream)
            engine.dispose()

    def test_a_cut_under_the_carry_folds_nothing(self, tmp_path):
        """The control root §2 asks for: the new count road must never carry the ordinary case.

        Under the bound every cut id is still NAMED, `_lost_unnamed` stays 0 on the write side and
        arrives as 0 on the read, and the copy is freed by the eviction road exactly as it was before.
        Without this cell the folded total could hide a counter that simply moved every loss onto the
        new road.
        """
        engine, factory = _ledger(tmp_path)
        peer = _Peer("syslog")
        stream = _stream(tmp_path, peer, max_buffer_size=2)
        named: list[int] = []
        folded: list[int] = []
        real_note_loss = stream.emitter.note_loss

        def spy_note_loss(*, ids, first_id_after=None, unnamed=0):
            named.extend(ids)
            folded.append(int(unnamed))
            return real_note_loss(ids=ids, first_id_after=first_id_after, unnamed=unnamed)

        stream.emitter.note_loss = spy_note_loss
        RT.install_siem_stream_feed(stream)
        try:
            _copy(factory, "run-small", True, "executor-cn")
            _copy(factory, "run-small", False, "operator")
            stream.stage(_flood(50, 2_000_000))
            cut = stream.overflow_total
            assert (
                len(stream._lost_ids) == cut
            ), f"the carry dropped {cut - len(stream._lost_ids)} of {cut} ids it had no need to drop"
            for _ in range(RT.FORWARD_PENDING_MAX_CYCLES + 2):
                stream.run_cycle(factory)

            assert set(folded) == {0}, f"the fold carried rows it never needed: {folded}"
            assert (
                len(named) == stream.overflow_total
            ), f"{len(named)} ids reached the latch, {stream.overflow_total} rows were cut by name"
            kinds = _types_by_id(factory)
            mine = {i for i, (t, f) in kinds.items() if t == "command_executed" and f.get("session_id") == "run-small"}
            on_wire = sorted(set(peer.ids()) & mine)
            assert len(on_wire) == 1, f"the copy did not travel by the id road: {on_wire} {peer.batches}"
            assert kinds[on_wire[0]][1].get("forwarded") is True, kinds[on_wire[0]]
        finally:
            stream.emitter.note_loss = real_note_loss
            RT.remove_siem_stream_feed(stream)
            engine.dispose()


# -------------------------------------------------------------------------------------------
# cell G — the leg 1939 repair: one row in both verdict sets of one pass settles once
# -------------------------------------------------------------------------------------------


class TestASettledRowSettlesOnce:
    def test_a_row_delivered_and_lost_in_one_pass_costs_one_line(self, tmp_path):
        """The ORDER of the two `_settle_twins` loops, which the 1945 review found carried by nothing.

        The overlap is planted, not claimed: one audit id sits in both verdict sets of one pass, the
        state the two-set design has to answer for because `cleared_ids` and `take_evicted_ids` are read
        independently. What the pass DOES about it is the rule: the delivered road runs first, so the
        copy is silenced and the run keeps its one line; with the loops swapped the same state releases
        the copy and the run costs two lines. At the reviewed tip that swap reddened no cell (1945 §2).
        """
        peer = _Peer("syslog")
        stream = _stream(tmp_path, peer, max_buffer_size=8)
        released: list[list[int]] = []
        real_stage = stream.stage

        def spy(rows):
            released.append([row["id"] for row in rows])
            return real_stage(rows)

        stream.stage = spy
        RT.install_siem_stream_feed(stream)
        try:
            copy_row = {
                "id": 78,
                "event_type": "command_executed",
                "user_id": None,
                "fields": json.dumps({"session_id": "run-both", "exit_code": 0, "forwarded": True}),
                "timestamp": datetime.now(UTC),
            }
            with stream._stage_lock:
                stream._run_by_id[77] = "run-both"
                stream._parked["run-both"] = [copy_row]
                stream._parked_born["run-both"] = stream._cycle_no
            stream.emitter.note_loss(ids=[77])  # the loss road knows this id
            with stream._stage_lock:  # the park is past its bound; the order decides, not the age
                stream._cycle_no += RT.FORWARD_PENDING_MAX_CYCLES + 1

            class _BothVerdicts:
                cleared_ids = (77,)

            stream._settle_twins(_BothVerdicts())
            assert released == [], f"a delivered twin still cost a released copy: {released}"
            with stream._stage_lock:
                assert stream._parked == {}, f"the copy outlived its delivered twin: {stream._parked}"
                assert list(stream._seen_runs) == ["run-both"], stream._seen_runs
            assert stream.emitter.take_evicted_ids() == [], "the eviction list was not spent by the pass"
            assert stream.emitter.dropped_total == 1, stream.emitter.dropped_total
        finally:
            stream.stage = real_stage
            RT.remove_siem_stream_feed(stream)
