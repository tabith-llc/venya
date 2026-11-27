# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Leg 1931 — the drain's own news reaches the arm that is alive (#824).

The measured defect (`433` §6, at the served face, recounted by this office at `ca0f69f81`): the
delivery-announcement rows leg 1928 counted at the estate — ledger 785–790, 793, 795–800 — were written and
reached the collector zero times. `siem_stream_runtime.SIEM_STREAM_STATEMENT_TYPES` keeps those
names out of the session-feed listener, which is the bound on a self-feeding drain, and it is unchanged
here — the rows stayed durable and silent, because no other path handed them over. This suite grades the
path that now does: `SiemStream._carry_statements`, reached after the ledger has inserted the statement and
minted its id (`R-2942`), which stages a statement about destination X only when the stream has some
destination other than X to carry it.

Three claims, one per class, each with the negative that could have failed it:

* **A — the news travels.** A lapsed arm's give-up row and its later resume row both appear in the healthy
  arm's batch, asserted on batch CONTENT read back from the ledger by id, not on a return value.
* **B — once per transition.** One lapsed row and one resumed row per lapse episode, counted in what the
  healthy arm was handed. A repeat is a defect; a missing resume row is a defect.
* **C — the negative (root §2).** Both transports refuse: the bound is reached, the arm is lapsed, and the
  buffer does not grow without bound. The count is stated before and after the latch is set, and the
  instrument that bounds it is named: the emitter's own `max_buffer_size` drop-oldest rule, which counts a
  statement exactly as it counts any other row.

The paired negatives that hold the seam decision (`wren-answer-1852-seam-decision-20261124.md` decision 1
clause 3) are here too: a stream with ONE destination still offers its statements back to nobody, the
listener exclusion is still the shipped four names, and the ids that reach a collector are the ids the
ledger minted — this module mints nothing.

Nothing dials a real collector: the peer is scripted and the drain's clearing, lapse and announcement
arithmetic are the shipped ones.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from core.iam.models import AuditEvent, Base
from core.siem_stream import (
    CONNECTION_FAILURE_EVENT_TYPE,
    DELIVERY_GAVE_UP_EVENT_TYPE,
    HANDSHAKE_FAILURE_EVENT_TYPE,
    SUPPRESSION_EVENT_TYPE,
    SiemConnectionFailure,
    SiemStreamConfig,
)
from server import siem_stream_runtime as RT
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

REPO = Path(__file__).resolve().parents[3]
BASE = "0f2429a5"

# -------------------------------------------------------------------------------------------
# scaffolding — the shape `test_siem_stream_runtime_1852.py` uses, with two scripted arms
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
        # the shipped #634 listener: an engine without it is a blind engine.
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine)


def _event(event_type="login_failed", **fields):
    return AuditEvent(
        event_type=event_type,
        user_id=None,
        fields=fields or {"outcome": "failed"},
        timestamp=datetime.now(UTC),
    )


class _Peer:
    """A scripted destination. The PEER is scripted; the drain's lapse and announcements are shipped.

    `refuse` is the permanently-down arm: every batch it is handed raises, which is what an
    all-arms-down cell needs and a one-item script cannot hold.
    """

    def __init__(self, name, script=None, refuse=False):
        self.name = name
        self._script = list(script or [])
        self._refuse = refuse
        self.batches: list[list[int]] = []
        self.calls = 0

    def send_rows(self, rows, *, timeout_seconds):
        self.calls += 1
        self.batches.append([r.event_id for r in rows])
        if self._refuse:
            raise SiemConnectionFailure(f"{self.name} is down")
        outcome = self._script.pop(0) if self._script else len(rows)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    def ids(self):
        return [i for batch in self.batches for i in batch]


def _two_armed(tmp_path, syslog, webhook, **over):
    """Build through the shipped construction site, then replace only the sockets."""
    stream = RT.build_siem_stream(_config(tmp_path, webhook_url="https://siem.test/ingest", **over))
    assert stream is not None, "the armed face built nothing"
    assert stream.destinations == ("syslog", "webhook"), stream.destinations
    stream.drain._transports["syslog"] = syslog
    stream.drain._transports["webhook"] = webhook
    return stream


def _one_armed(tmp_path, peer, **over):
    stream = RT.build_siem_stream(_config(tmp_path, **over))
    assert stream is not None, "the armed face built nothing"
    assert stream.destinations == ("syslog",), stream.destinations
    stream.drain._transports["syslog"] = peer
    return stream


def _statements(factory):
    """Every delivery statement the ledger holds: id -> (event_type, destination, destination_state)."""
    db = factory()
    try:
        rows = db.query(AuditEvent).all()
    finally:
        db.close()
    out = {}
    for row in rows:
        if row.event_type not in RT.SIEM_STREAM_STATEMENT_TYPES:
            continue
        fields = json.loads(row.fields) if row.fields else {}
        out[row.id] = (row.event_type, fields.get("destination"), fields.get("destination_state"))
    return out


def _driven(factory, n=1):
    """Land n ordinary audit rows, so a cycle has something to take."""
    db = factory()
    for _ in range(n):
        db.add(_event())
    db.commit()
    db.close()


# -------------------------------------------------------------------------------------------
# cell A — the announcement travels on the live arm
# -------------------------------------------------------------------------------------------


class TestTheAnnouncementTravelsOnTheLiveArm:
    """`R-3117` cl.3: shipped behaviour that contradicts its own promise is a bug.

    `core/siem_stream.py` `_announcement()` promises "the stream carries it out on whichever arm is
    alive. That is how a lapse on one sink becomes news on the other." These cells are that sentence run.
    """

    def test_the_lapse_row_reaches_the_healthy_arm(self, tmp_path, monkeypatch):
        monkeypatch.setenv("VENYA_SIEM_DELIVERY_ATTEMPT_BOUND", "1")
        engine, factory = _ledger(tmp_path)
        syslog, webhook = _Peer("syslog"), _Peer("webhook", [SiemConnectionFailure("collector unreachable")])
        stream = _two_armed(tmp_path, syslog, webhook)
        RT.install_siem_stream_feed(stream)
        try:
            _driven(factory)
            stream.run_cycle(factory)  # the cycle that lapses webhook
            lapse_batch = list(syslog.batches)
            stream.run_cycle(factory)  # the pass that carries the news

            statements = _statements(factory)
            lapsed = [
                i
                for i, (name, dest, state) in statements.items()
                if name == DELIVERY_GAVE_UP_EVENT_TYPE and dest == "webhook" and state == "lapsed"
            ]
            assert len(lapsed) == 1, f"the ledger holds {statements}"
            carried = [i for batch in syslog.batches for i in batch]
            assert lapsed[0] in carried, f"webhook's lapse never reached syslog: {syslog.batches}"
            assert lapsed[0] not in lapse_batch[0], "the row was sent before the ledger minted its id"
            # the failure statement that preceded the give-up travels on the same arm
            failures = [
                i
                for i, (name, dest, _state) in statements.items()
                if name == CONNECTION_FAILURE_EVENT_TYPE and dest == "webhook"
            ]
            assert failures and all(i in carried for i in failures), f"the attempt rows stayed silent: {statements}"
        finally:
            RT.remove_siem_stream_feed(stream)
            engine.dispose()

    def test_the_resume_row_reaches_the_healthy_arm_too(self, tmp_path, monkeypatch):
        """The closure half. A lapse named without its ending is a hole that never gets filled in."""
        monkeypatch.setenv("VENYA_SIEM_DELIVERY_ATTEMPT_BOUND", "1")
        engine, factory = _ledger(tmp_path)
        syslog = _Peer("syslog")
        # cycle 1 refuses, cycle 2 is still holding the news, cycle 3 accepts again: the resume
        webhook = _Peer("webhook", [SiemConnectionFailure("down"), SiemConnectionFailure("down"), 2])
        stream = _two_armed(tmp_path, syslog, webhook)
        RT.install_siem_stream_feed(stream)
        try:
            _driven(factory)
            stream.run_cycle(factory)
            stream.run_cycle(factory)
            _driven(factory)  # a row to carry, so the drain dials the arm that has to come back
            stream.run_cycle(factory)
            stream.run_cycle(factory)

            statements = _statements(factory)
            resumed = [
                i
                for i, (name, dest, state) in statements.items()
                if name == DELIVERY_GAVE_UP_EVENT_TYPE and dest == "webhook" and state == "resumed"
            ]
            assert len(resumed) == 1, f"the resume row is not the one the drain announced: {statements}"
            carried = [i for batch in syslog.batches for i in batch]
            assert resumed[0] in carried, f"webhook resumed and syslog was never told: {syslog.batches}"
        finally:
            RT.remove_siem_stream_feed(stream)
            engine.dispose()

    def test_the_row_that_travels_carries_the_id_the_ledger_minted(self, tmp_path, monkeypatch):
        """`R-2942`, asserted at the wire: no id is invented between the announcement and the offer."""
        monkeypatch.setenv("VENYA_SIEM_DELIVERY_ATTEMPT_BOUND", "1")
        engine, factory = _ledger(tmp_path)
        syslog, webhook = _Peer("syslog"), _Peer("webhook", [SiemConnectionFailure("down")])
        stream = _two_armed(tmp_path, syslog, webhook)
        RT.install_siem_stream_feed(stream)
        try:
            _driven(factory)
            stream.run_cycle(factory)
            stream.run_cycle(factory)
            statements = _statements(factory)
            db = factory()
            try:
                stored = {row.id: row.event_type for row in db.query(AuditEvent).all()}
            finally:
                db.close()
            carried = [i for batch in syslog.batches for i in batch]
            assert all(i in stored for i in carried), f"a row reached the wire that the ledger does not hold: {carried}"
            assert set(statements) <= set(stored), "an announced statement is not durable"
            # and the ids are ordered after the event they follow: the insert minted them, in sequence
            assert min(statements) > 1, f"statement ids {sorted(statements)} precede the row they speak for"
        finally:
            RT.remove_siem_stream_feed(stream)
            engine.dispose()


# -------------------------------------------------------------------------------------------
# cell B — exactly once per transition
# -------------------------------------------------------------------------------------------


class TestExactlyOncePerTransition:
    def test_one_lapse_row_and_one_resume_row_across_three_cycles(self, tmp_path, monkeypatch):
        """Counted in what the healthy arm was handed, not in what the buffer once held."""
        monkeypatch.setenv("VENYA_SIEM_DELIVERY_ATTEMPT_BOUND", "1")
        engine, factory = _ledger(tmp_path)
        syslog = _Peer("syslog")
        webhook = _Peer("webhook", [SiemConnectionFailure("down"), SiemConnectionFailure("down"), 1, 1, 1])
        stream = _two_armed(tmp_path, syslog, webhook)
        RT.install_siem_stream_feed(stream)
        try:
            _driven(factory)
            for _ in range(5):
                stream.run_cycle(factory)
                _driven(factory)  # keep the wire busy, the way a running core does

            statements = _statements(factory)
            carried = [i for batch in syslog.batches for i in batch]
            lapsed = [i for i in carried if statements.get(i, ("", "", ""))[2] == "lapsed"]
            resumed = [i for i in carried if statements.get(i, ("", "", ""))[2] == "resumed"]
            assert len(lapsed) == 1, f"one episode announced {lapsed}: {syslog.batches}"
            assert len(resumed) == 1, f"one episode closed {resumed} times: {syslog.batches}"
            # the ledger agrees: one row per transition, so the count is not a send artefact
            assert sorted(i for i, (_n, d, s) in statements.items() if d == "webhook" and s == "lapsed") == sorted(
                lapsed
            ), statements
        finally:
            RT.remove_siem_stream_feed(stream)
            engine.dispose()

    def test_the_carry_offers_each_statement_exactly_once(self, tmp_path, monkeypatch):
        """The repeat check where the row is actually handed over: one offer per statement id.

        The bound is left at its shipped 5 so several cycles announce in a row — an arm that is armed
        and failing announces each pass, and each of those rows must be offered ONCE, not re-offered by
        every later pass. The instrument counts `SiemEmitter.offer` calls by id, so a duplicate is
        visible even where the drain's own at-least-once re-send of a held batch is not.
        """
        monkeypatch.setenv("VENYA_SIEM_DELIVERY_ATTEMPT_BOUND", "5")
        engine, factory = _ledger(tmp_path)
        syslog, webhook = _Peer("syslog"), _Peer("webhook", [SiemConnectionFailure("down")] * 4)
        stream = _two_armed(tmp_path, syslog, webhook)
        offered: dict[int, int] = {}
        real_offer = stream.emitter.offer

        def counting_offer(row):
            offered[row["id"]] = offered.get(row["id"], 0) + 1
            return real_offer(row)

        stream.emitter.offer = counting_offer
        RT.install_siem_stream_feed(stream)
        try:
            _driven(factory)
            for _ in range(4):
                stream.run_cycle(factory)

            statements = _statements(factory)
            assert statements, "nothing was announced, so the count below would prove nothing"
            assert len(statements) == 4, f"one attempt row per failing pass was expected: {statements}"
            # nothing was offered twice, ordinary row included: `take_pending` re-sends a held batch and
            # that is the shipped at-least-once face, so counting offers (not sends) is the instrument
            assert all(count == 1 for count in offered.values()), {i: c for i, c in offered.items() if c != 1}
            carried = sorted(i for i in statements if i in offered)
            assert carried, f"the carry never handed a statement over: {offered}"
            # the statement minted by the LAST pass is not offered until the next one: the carry follows
            # the insert, so exactly the newest row sits staged, and nothing older is left behind
            pending = sorted(set(statements) - set(carried))
            assert pending == [max(statements)], f"more than the newest statement never reached the buffer: {pending}"
            assert stream.staged_rows() == 1, stream.staged_rows()
        finally:
            RT.remove_siem_stream_feed(stream)
            engine.dispose()


# -------------------------------------------------------------------------------------------
# cell C — the negative: all arms down
# -------------------------------------------------------------------------------------------


class TestNothingDeliveringStaysBounded:
    """Root §2's paired negative. The bound is the point, so it is counted, not argued."""

    def test_every_arm_lapsed_and_the_buffer_stops_growing(self, tmp_path, monkeypatch):
        monkeypatch.setenv("VENYA_SIEM_DELIVERY_ATTEMPT_BOUND", "1")
        engine, factory = _ledger(tmp_path)
        syslog, webhook = _Peer("syslog", refuse=True), _Peer("webhook", refuse=True)
        stream = _two_armed(tmp_path, syslog, webhook)
        RT.install_siem_stream_feed(stream)
        try:
            _driven(factory)
            stream.run_cycle(factory)  # both refuse, both reach the bound, both lapse
            at_latch = stream.buffered_rows() + stream.staged_rows()
            ledger_at_latch = len(_statements(factory))
            stream.run_cycle(factory)
            held = [stream.buffered_rows() + stream.staged_rows()]
            for _ in range(3):
                stream.run_cycle(factory)
                held.append(stream.buffered_rows() + stream.staged_rows())

            assert stream.drain.state("syslog").lapsed and stream.drain.state("webhook").lapsed
            assert held == [at_latch] * 4, f"the stream grew after the latch: {at_latch} then {held}"
            assert len(_statements(factory)) == ledger_at_latch, "a lapsed arm kept minting statements"
            # what keeps it bounded, named: the per-destination lapse latch ends the SUPPLY (the drain
            # announces only `if not state.lapsed`, `siem_stream.py`), so the carry has nothing further
            # to stage. The count is the one undelivered event plus one row per statement.
            assert at_latch == 1 + ledger_at_latch, (
                f"the held set should be the one undelivered event plus the statements: "
                f"{at_latch} rows, {ledger_at_latch} statements"
            )
            assert ledger_at_latch == 4, f"two arms x (attempt row + give-up row) expected: {_statements(factory)}"
        finally:
            RT.remove_siem_stream_feed(stream)
            engine.dispose()

    def test_statements_are_counted_like_any_other_row_at_the_bound(self, tmp_path, monkeypatch):
        """The emitter's `max_buffer_size` is the instrument, and it does not favour its own news.

        Both arms refuse and ordinary events keep landing: the buffer holds `max_buffer_size` rows and no
        more, the overflow is counted by the shipped drop-oldest rule, and the counted rows include the
        drain's statements, because they ride `stage` and `offer` exactly as an audit row does.
        """
        monkeypatch.setenv("VENYA_SIEM_DELIVERY_ATTEMPT_BOUND", "1")
        engine, factory = _ledger(tmp_path)
        syslog, webhook = _Peer("syslog", refuse=True), _Peer("webhook", refuse=True)
        stream = _two_armed(tmp_path, syslog, webhook, max_buffer_size=2)
        offered: list[int] = []
        cut_at_handoff: list[int] = []
        evicted_by_buffer: list[int] = []
        real_offer = stream.emitter.offer
        real_note_loss = stream.emitter.note_loss
        real_take = stream.emitter.take_evicted_ids

        def spy_offer(row):
            offered.append(row["id"])
            return real_offer(row)

        def spy_note_loss(*, ids, first_id_after=None, unnamed=0):
            cut_at_handoff.extend(ids)
            cut_at_handoff.extend([-1] * int(unnamed))  # a folded loss has no id to name
            return real_note_loss(ids=ids, first_id_after=first_id_after, unnamed=unnamed)

        def spy_take():
            ids = real_take()
            evicted_by_buffer.extend(ids)
            return ids

        stream.emitter.offer = spy_offer
        stream.emitter.note_loss = spy_note_loss
        stream.emitter.take_evicted_ids = spy_take
        RT.install_siem_stream_feed(stream)
        try:
            for _ in range(6):
                _driven(factory)
                stream.run_cycle(factory)

            assert stream.buffered_rows() <= 2, f"the buffer passed its bound: {stream.buffered_rows()}"
            statements = _statements(factory)
            assert statements, "the cycle announced no lapse at all, which is not this cell's subject"
            delivered = set(syslog.ids()) | set(webhook.ids())
            # BOTH bounds took rows, and the drain's own news was eligible to each of them: the handoff
            # bound cut statements before they ever reached the buffer, and the buffer bound is what
            # `dropped_total` counts. A statement that was cut at either road is a row this stream
            # dropped unsent — the same fate an audit row meets, which is what "counted like any other
            # row" has to mean for the claim in the docstring to be testable at all.
            assert stream.overflow_total > 0, stream.overflow_total
            assert stream.emitter.dropped_total > 0, "the buffer bound never fired"
            cut_statements = [i for i in cut_at_handoff if i in statements]
            evicted_statements = [i for i in evicted_by_buffer if i in statements]
            assert (
                cut_statements or evicted_statements
            ), f"neither bound ever took a statement: handoff {cut_at_handoff}, buffer {evicted_by_buffer}"
            unsent = [i for i in statements if i not in delivered]
            assert unsent, f"every statement travelled, so the bound was never reached: {statements}"
        finally:
            stream.emitter.offer = real_offer
            stream.emitter.note_loss = real_note_loss
            stream.emitter.take_evicted_ids = real_take
            RT.remove_siem_stream_feed(stream)
            engine.dispose()

    def test_a_statement_that_never_landed_is_never_carried(self, tmp_path, monkeypatch):
        """The trust boundary the carry sits behind: no insert, no id, no offer.

        `_journal` is the only thing between an announcement and its correlation id, so the cell breaks
        it on the FIRST pass: the statements this cycle owes never reach the ledger, and nothing of
        theirs may reach the wire either — the ordinary row still does, so the refusal is not a silent
        "sends nothing".
        """
        monkeypatch.setenv("VENYA_SIEM_DELIVERY_ATTEMPT_BOUND", "1")
        engine, factory = _ledger(tmp_path)
        syslog, webhook = _Peer("syslog"), _Peer("webhook", [SiemConnectionFailure("down")])
        stream = _two_armed(tmp_path, syslog, webhook)
        RT.install_siem_stream_feed(stream)

        def _refusing(session_factory, rows):
            raise RuntimeError("the ledger refused the statement")

        try:
            stream._journal = _refusing
            _driven(factory)
            stream.run_cycle(factory)
            stream.run_cycle(factory)

            statements = _statements(factory)
            assert statements == {}, f"a journalled statement landed under a refusing journal: {statements}"
            # the ordinary row still travelled, so the refusal is a lost statement and not a dead arm
            assert syslog.ids() == [1], f"the healthy arm stopped flowing too: {syslog.batches}"
            assert webhook.batches == [[1]], webhook.batches
        finally:
            RT.remove_siem_stream_feed(stream)
            engine.dispose()


# -------------------------------------------------------------------------------------------
# cell E — the seam decision holds: the listener road is unchanged
# -------------------------------------------------------------------------------------------


class TestTheListenerExclusionIsStillTheBound:
    """`433` §6's cause was read as dead code. It was never dead: it is the exclusion, on purpose.

    So the shipped negative is re-run at this tip rather than relaxed: a statement must not come back at
    the LISTENER, and on a stream with one destination the carry has nobody to hand the row to.
    """

    def test_a_one_destination_stream_carries_its_failure_news_to_nobody(self, tmp_path, monkeypatch):
        """The 1852 loop, still closed at the face where it bites hardest: one arm, no second carrier.

        The failure rows and the lapse row stay in the ledger. Handing them back to the arm whose
        failure minted them is the journal-offer-fail-journal road the seam decision bars, and there is
        no other arm here to carry them instead.
        """
        monkeypatch.setenv("VENYA_SIEM_DELIVERY_ATTEMPT_BOUND", "1")
        engine, factory = _ledger(tmp_path)
        peer = _Peer("syslog", [SiemConnectionFailure("down")])
        stream = _one_armed(tmp_path, peer)
        RT.install_siem_stream_feed(stream)
        try:
            _driven(factory)
            stream.run_cycle(factory)
            assert stream.staged_rows() == 0, "a single-arm stream was handed its own failure back"
            assert peer.batches == [[1]], peer.batches
            stream.run_cycle(factory)
            statements = _statements(factory)
            assert statements, "the lapse should still be durable in the ledger"
            assert not set(statements) & (
                set(peer.ids()) - {1}
            ), f"the only arm got its failure row back: {peer.batches}"
        finally:
            RT.remove_siem_stream_feed(stream)
            engine.dispose()

    def test_the_closure_row_travels_on_the_arm_that_proved_itself_alive(self, tmp_path, monkeypatch):
        """A `resumed` row is minted only by a cycle whose send returned, so its own arm is a live carrier.

        This is the estate's §1.3 face: one collector, and the hole an operator is owed is the sentence
        that says the arm went down AND the sentence that says it came back. Only the second one can
        reach anyone, and it reaches the arm that just delivered — which is the arm the row is about,
        taken as a fact about delivery rather than a hope that it is now listening.
        """
        monkeypatch.setenv("VENYA_SIEM_DELIVERY_ATTEMPT_BOUND", "1")
        engine, factory = _ledger(tmp_path)
        peer = _Peer("syslog", [SiemConnectionFailure("down")])  # refuses once, then accepts
        stream = _one_armed(tmp_path, peer)
        RT.install_siem_stream_feed(stream)
        try:
            _driven(factory)
            stream.run_cycle(factory)  # refuses: attempts reach the bound, the arm lapses
            stream.run_cycle(factory)  # accepts: the closure row is announced
            resumed = [
                i
                for i, (name, dest, state) in _statements(factory).items()
                if name == DELIVERY_GAVE_UP_EVENT_TYPE and state == "resumed"
            ]
            assert len(resumed) == 1, _statements(factory)
            assert stream.staged_rows() == 1, f"the closure row was not handed over: {stream.staged_rows()}"
            _driven(factory)
            stream.run_cycle(factory)
            assert resumed[0] in peer.ids(), f"the arm came back and the closure row never travelled: {peer.batches}"
            assert peer.ids().count(resumed[0]) == 1, f"the closure row travelled twice: {peer.batches}"
        finally:
            RT.remove_siem_stream_feed(stream)
            engine.dispose()

    def test_the_excluded_set_is_still_the_shipped_four_names(self, tmp_path):
        """The carry is an addition beside the exclusion, not a widening of it."""
        stream = _one_armed(tmp_path, _Peer("syslog"))
        assert RT.SIEM_STREAM_STATEMENT_TYPES == frozenset(
            {
                HANDSHAKE_FAILURE_EVENT_TYPE,
                CONNECTION_FAILURE_EVENT_TYPE,
                DELIVERY_GAVE_UP_EVENT_TYPE,
                "audit_gap",
            }
        ), RT.SIEM_STREAM_STATEMENT_TYPES
        assert RT.SIEM_STREAM_STATEMENT_TYPES <= stream.never_offers, "the listener road lost its exclusion"
        assert SUPPRESSION_EVENT_TYPE not in stream.never_offers, "the default face cannot say what it withheld"

    def test_the_carry_names_no_new_event_type_and_no_new_key(self, tmp_path):
        """`R-3040` cl.1 Q7: this leg adds no operator knob and no new name to announce under."""
        src = (REPO / "packages/server/src/server/siem_stream_runtime.py").read_text(encoding="utf-8")
        carried = src.split("def _carry_statements", 1)[1].split("def _journal", 1)[0]
        assert "VENYA_SIEM" not in carried, "the carry introduced a key of its own"
        assert "Event" not in carried and "event_type=" not in carried, "the carry minted a name or a row"
        assert "audit_" not in carried, f"a literal event name appeared in the carry: {carried}"
