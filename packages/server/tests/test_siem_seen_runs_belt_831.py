# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Leg 1960 / iid 831 carry — the `_seen_runs` belt in `_settle_twins`, on the buffer road (test-only).

The gap is leg 1958's review, finding F-1. `_settle_twins` settles a run on two roads: `result.cleared_ids`
(the twin was DELIVERED — its copy must stay silenced) and `SiemEmitter.take_evicted_ids()` (the twin
was LOST — its copy becomes the run's only line and must travel). The clause `sid in self._seen_runs`
in the evicted loop (the belt — at `siem_stream_runtime.py:584`/`:593` at face `0de46810`) is what stops
the second road from releasing a copy of a run the first road already delivered. The leg-1939 fold road
cannot expose this: `stage`'s carry trim pops the `_run_by_id` mapping of every id it cuts, so the
evicted loop never reads a live sid there — the fold incidentally exercised the road and hid the gap.
Only the BUFFER road reaches the belt with a live booking: `SiemEmitter.offer` evicts the OLDEST
buffered line and that row's run-key stays standing. Deleting the belt left 21 of 22 shipped cells
green while the mutant journalled `1 forwarded copy(ies) released ... the collector holds neither` for
a run already on the wire. Root §2: a load-bearing guard with no paired negative is not tested.

File choice (spec §1, "name the choice"): a NEW file. `test_siem_gap_row_and_delivered_twin_824.py`
carries leg 1939's verdict at `0de46810`; a test-only follow-up lands its own defs against its own tip,
so the lead verifies this leg's cells without re-adjudicating a reviewed file. The drives are the
shipped ones — `RT.build_siem_stream`, real commits through the installed feed, real `run_cycle`
passes, a scripted peer that takes or refuses — and no cell writes private state; the locks are taken
only to READ the stream's own bookings back.

Cells:

1. `TestTheBeltHoldsOnTheBufferRoad` (spec §1.1) — core row delivered; then, by shipped roads only,
   the run's copy re-parks (the spool-replay shape) and a sibling core row is evicted by `offer()`:
   exactly one release — none — and no journal lie, one wire line for the run, one `audit_gap`.
2. Spec §1.2, the mutant flip — recorded in this leg's report §2, NOT a def here: deleting the two
   belt lines in a scratch tree reddens cell 1 (and only cell 1); the restore is byte-proven. A src
   edit is the one thing a test-only leg may not ship, so the act lives beside its pasted output.
3. `TestTheBeltDoesNotOverFire` (spec §1.3) — the paired negative for the belt itself: the same
   choreography with a run that was never delivered releases the copy, says so, and lands it on the
   wire as that run's one line. A belt that suppressed every release would pass cell 1 and rot here.
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime

from core.iam.models import AuditEvent, Base
from core.siem_stream import SiemConnectionFailure, SiemStreamConfig
from server import siem_stream_runtime as RT
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

#: The sentence `_settle_twins` writes when it releases a copy because its core row was lost. Cell 1
#: asserts its ABSENCE for a delivered run; cell 3 asserts its PRESENCE for an undelivered one. One
#: line, and the whole difference between the two cells is the belt.
RELEASE_LINE = "released because the core row they wait for was dropped unsent"


# -------------------------------------------------------------------------------------------
# scaffolding — the shipped-road discipline of `test_siem_gap_row_and_delivered_twin_824.py`,
# re-declared here because leg 1960 edits no file it does not name
# -------------------------------------------------------------------------------------------


def _ca(tmp_path):
    ca = tmp_path / "relay-ca.pem"
    ca.write_text("-----BEGIN CERTIFICATE-----\nnot-a-trust-anchor\n-----END CERTIFICATE-----\n")
    return str(ca)


def _config(tmp_path, **over):
    return SiemStreamConfig(collector_host="collector.test", ca_cert_path=_ca(tmp_path), **over)


def _ledger(tmp_path, name="ledger.db"):
    """A real SQLite ledger: the ids the road carries are the ones the store minted (`R-2942`), and
    the write-back opens its own session, so a private in-memory face would show it an empty table."""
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
    """One scripted destination with two faces: `refuse` flips it from taking every batch to failing
    every dial, and it records TAKEN batches apart from MERELY SENT ones — a refused batch is an
    attempt, not a delivery, and the belt question is always about the delivered half."""

    def __init__(self, name="syslog"):
        self.name = name
        self.refuse = False
        self.batches: list[list[int]] = []
        self.accepted: list[list[int]] = []

    def send_rows(self, rows, *, timeout_seconds):
        ids = [r.event_id for r in rows]
        self.batches.append(ids)
        if self._fails():
            raise SiemConnectionFailure(f"{self.name} is down")
        self.accepted.append(ids)
        return len(rows)

    def _fails(self):
        return self.refuse

    def taken(self):
        return [i for batch in self.accepted for i in batch]


def _commit(db, run, *, forwarded, event_type="command_executed"):
    """One journalled row of run `run`, in the shape the ingest road writes it (`_copy` in the gap
    file): the operator's line, or the executor's forwarded copy. The feed parks or stages it at its
    own commit — nothing here is hand-staged, which is the instrument of this whole file."""
    row = AuditEvent(
        event_type=event_type,
        user_id="exec" if forwarded else "op",
        fields={
            "session_id": run,
            "exit_code": 0,
            "masked_count": 0,
            **({"forwarded": True} if forwarded else {}),
        },
        timestamp=datetime.now(UTC),
    )
    db.add(row)
    db.commit()
    return row.id


def _arm(tmp_path, bound=2):
    """Armed stream, feed installed, and a spy on `stage`: every release the settle road pays goes
    through `self.stage` (`_settle_twins` ends by calling it), so the spy is the witness in BOTH
    directions of the belt — cell 1 needs it to see nothing, cell 3 needs it to see the copy."""
    engine, factory = _ledger(tmp_path)
    peer = _Peer()
    stream = RT.build_siem_stream(_config(tmp_path, max_buffer_size=bound))
    assert stream is not None, "the armed face built nothing"
    stream.drain._transports["syslog"] = peer
    released: list[list[int]] = []
    real_stage = stream.stage

    def spy(rows):
        released.append([row["id"] for row in rows])
        return real_stage(rows)

    stream.stage = spy
    RT.install_siem_stream_feed(stream)
    return engine, factory, stream, peer, released, real_stage


def _cleanup(stream, engine, real_stage):
    stream.stage = real_stage
    RT.remove_siem_stream_feed(stream)
    engine.dispose()


def _kinds(factory):
    return {r.id: (r.event_type, json.loads(r.fields) if r.fields else {}) for r in factory().query(AuditEvent).all()}


# -------------------------------------------------------------------------------------------
# cell 1 — the belt holds: a delivered run's sibling, evicted by the buffer, releases no copy
# -------------------------------------------------------------------------------------------


class TestTheBeltHoldsOnTheBufferRoad:
    def test_a_sibling_eviction_of_a_delivered_run_costs_no_second_line(self, tmp_path, caplog):
        """The 1958 F-1 drive on shipped roads, one run, four beats:

        - pass A (takes): the core row is DELIVERED — the run is booked in `_seen_runs`;
        - pass B (refuses): the sibling core row is offered into the buffer and the refusal leaves it
          THERE, mapping live — the state the fold road's pop cannot produce;
        - replay: the run's forwarded copy parks AFTER its delivery, the shape `448` §2's day at the
          fresh bed describes; two filler rows land staged (merged == bound: the handoff cuts nothing,
          so the eviction below is the BUFFER's, provably);
        - pass C (refuses): the fillers' offers evict the OLDEST line — the sibling — and the evicted
          loop reads its live run-key with the belt between it and the park.
        """
        engine, factory, stream, peer, released, real_stage = _arm(tmp_path)
        caplog.set_level(logging.WARNING, logger="venya.server")
        try:
            db = factory()
            c = _commit(db, "run-1", forwarded=False)
            db.close()
            stream.run_cycle(factory)
            assert peer.taken() == [c], peer.batches
            assert "run-1" in stream._seen_runs, "the delivered road never booked the run"

            peer.refuse = True
            db = factory()
            sib = _commit(db, "run-1", forwarded=False)
            db.close()
            stream.run_cycle(factory)  # buffered, unsent: sib -> run-1 stays booked
            with stream._stage_lock:
                assert stream._run_by_id.get(sib) == "run-1", "the sibling mapping is not live — vacuous"

            db = factory()
            replay = _commit(db, "run-1", forwarded=True)  # the copy parks after the delivery
            _commit(db, "fill-a", forwarded=False, event_type="login_failed")
            _commit(db, "fill-b", forwarded=False, event_type="login_failed")
            db.close()
            released.clear()  # every batch the spy sees from here is a RELEASE, not a commit
            stream.run_cycle(factory)  # the fillers' offers evict the sibling — the belt answers

            assert stream.emitter.dropped_total >= 1, "nothing was evicted — the drive never reached the belt"
            assert released == [], f"the evicted road released a delivered run's copy: {released}"
            assert RELEASE_LINE not in caplog.text, (
                "the mutant's journal line fired at the shipped belt: a run already on the wire was "
                "written as one 'the collector holds neither' of"
            )
            with stream._stage_lock:
                parked = [row["id"] for row in stream._parked.get("run-1", [])]
            assert parked == [replay], f"the park is not the state the belt left: {parked}"
            assert replay not in peer.taken(), f"a delivered run's copy reached the wire: {peer.taken()}"
            gaps = [r.id for r in factory().query(AuditEvent).all() if r.event_type == "audit_gap"]
            assert len(gaps) == 1, f"the window owed exactly one named hole, the ledger holds {len(gaps)}"
            wire = [i for i in peer.taken() if _kinds(factory)[i][1].get("session_id") == "run-1"]
            assert wire == [c], f"run-1 costs {len(wire)} delivered lines, not one: {wire}"
        finally:
            _cleanup(stream, engine, real_stage)


# -------------------------------------------------------------------------------------------
# cell 2 — spec §1.2, the mutant flip: an ACT with its report section, not a def
# -------------------------------------------------------------------------------------------
# Both `sid in self._seen_runs` clauses (`siem_stream_runtime.py:584`, `:593` at `0de46810`) were
# deleted in this venue's scratch face and the file above re-run: cell 1 reddened on
# `released == [[replay]]` and on the RELEASE_LINE assert; cell 3 stayed green (the unseen run's
# release is not the belt's road). Verbatim output, the md5-restore proof, and the reading are in
# `wave67-specs-20261126/flash4-report-1960-seen-runs-belt-cells-20261127.md` §2. A src edit is what
# a test-only leg may not ship, so the flip is recorded there rather than committed here.


# -------------------------------------------------------------------------------------------
# cell 3 — the belt does not over-fire: a never-delivered run still settles its copy first-time
# -------------------------------------------------------------------------------------------


class TestTheBeltDoesNotOverFire:
    def test_a_new_sid_with_a_lost_core_row_still_releases_and_lands(self, tmp_path, caplog):
        """One variable against cell 1: the run was NEVER delivered, so `_seen_runs` answers no and
        the evicted road must take the copy — release it, SAY so (the sentence this belt exists to
        keep honest), and land it as the run's only line on the next healthy pass. The buffer road is
        the same: a buffered sibling evicted by filler offers at bound 2."""
        engine, factory, stream, peer, released, real_stage = _arm(tmp_path)
        caplog.set_level(logging.WARNING, logger="venya.server")
        try:
            db = factory()
            t = _commit(db, "run-2", forwarded=False)
            db.close()
            peer.refuse = True
            stream.run_cycle(factory)  # the core row is buffered and unsent from the first pass
            assert "run-2" not in stream._seen_runs, "a refusing pass booked the run — pairing broken"

            db = factory()
            copy_id = _commit(db, "run-2", forwarded=True)  # parks against the in-flight twin
            _commit(db, "fill-x", forwarded=False, event_type="login_failed")
            _commit(db, "fill-y", forwarded=False, event_type="login_failed")
            db.close()
            released.clear()
            stream.run_cycle(factory)  # the fillers evict the core row: the belt reads an UNBOOKED run

            assert stream.emitter.dropped_total >= 1, "nothing was evicted — the cell is vacuous"
            assert released == [[copy_id]], f"the belt over-fired and held a lost run's copy: {released}"
            assert RELEASE_LINE in caplog.text, "a released copy went unsaid — the blindness iid 832 filed"
            with stream._stage_lock:
                assert "run-2" not in stream._parked, "released from stage, parked again: two owners"

            peer.refuse = False
            stream.run_cycle(factory)  # the released copy is the run's line now: it must arrive
            taken = peer.taken()
            assert copy_id in taken, f"the released copy never reached the wire: {taken}"
            assert taken.count(copy_id) == 1, f"the released run cost more than one line: {taken}"
            assert t not in taken, "the refused-through core row arrived after all — the drive lied"
        finally:
            _cleanup(stream, engine, real_stage)
