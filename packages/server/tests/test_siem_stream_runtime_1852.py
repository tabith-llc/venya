# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Leg 1852 — the SIEM stream's runtime seam: armed when configured, absent when not.

The finding this suite makes impossible: the emitter face, the two transports, the single drain and the
four `VENYA_SIEM_*` timings all shipped, and no runtime path constructed any of them, so a stream could
not be witnessed working on a running core (`R-3082` crit 3). These cells grade the seam that closes it,
to the shape the ruling set (`wren-answer-1852-seam-decision-20261124.md`):

- **the armed face reaches the constructors** — asserted by factory count, the spy form
  `packages/core/tests/test_siem_webhook_arm_1402.py` uses, where the peer is scripted and the code
  under test is not;
- **the unconfigured face constructs NOTHING** — no object, no socket, no listener, no task. Not an
  idle arm: a stream that is merely quiet looks like one that was never asked for, and root §2 refuses
  to close that on inference;
- **one feed point covers every ledger writer**, because there are 21 audit-row sites in
  `packages/server/src` and no writer function shared between them;
- **the drain's own statements cannot re-enter its buffer** — the self-feeding hole, mechanism named in
  `siem_stream_runtime.SIEM_STREAM_STATEMENT_TYPES`;
- **the caller sleeps what the cycle handed out**, with the setting varied on a running stream
  (`R-3040` cl.4), because a green suite that never moves the value proves nothing.

Nothing here dials a real collector. `R-2674` cl.5 leaves delivery semantics undecided, so the transport
is a scripted peer and `SiemDeliveryRefused` and its classification are used exactly as they shipped.
"""

from __future__ import annotations

import asyncio
import inspect
import socket as _socket_std
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest
from core.iam.models import AuditEvent, Base
from core.siem_stream import (
    CONNECTION_FAILURE_EVENT_TYPE,
    DELIVERY_GAVE_UP_EVENT_TYPE,
    GAP_EVENT_TYPE,
    HANDSHAKE_FAILURE_EVENT_TYPE,
    SUPPRESSION_EVENT_TYPE,
    SiemConnectionFailure,
    SiemDrain,
    SiemEmitter,
    SiemSender,
    SiemStreamConfig,
    SiemSyslogTransport,
    SiemWebhookTransport,
)
from server import app as app_module
from server import siem_stream_runtime as RT
from server.config import ServerConfig
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

REPO = Path(__file__).resolve().parents[3]
# The face the spec pin and the ruling were struck at, in the abbreviated form git resolves.
# Full sha: read it with `git rev-parse` at the time of use — a 40-hex literal here reads to the
# secret scanner as a high-entropy string and would have to be baselined for no reason (#550 census).
BASE = "baf429b9"

# -------------------------------------------------------------------------------------------
# scaffolding
# -------------------------------------------------------------------------------------------


def _ca(tmp_path):
    """A CA path that EXISTS. `SiemStreamConfig` refuses one that does not (`R-2941`), so the armed
    cells need a real file; nothing in this file dials a socket, so it is never read for trust."""
    ca = tmp_path / "relay-ca.pem"
    ca.write_text("-----BEGIN CERTIFICATE-----\nnot-a-trust-anchor\n-----END CERTIFICATE-----\n")
    return str(ca)


def _config(tmp_path, **over):
    return SiemStreamConfig(collector_host="collector.test", ca_cert_path=_ca(tmp_path), **over)


def _ledger(tmp_path, name="ledger.db"):
    """A real SQLite ledger, so the ids the stream carries are the ones the store minted (`R-2942`).

    File-backed and shared by the pool on purpose: `SiemEmitter` is process state, the drain task opens
    its own session for the write-back, and a private `sqlite://` would show that session an empty table.
    """
    engine = create_engine(
        f"sqlite:///{tmp_path / name}",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _rec):
        # the shipped #634 listener: a test engine without it is a blind engine, and the blind-spot
        # interlock (test_sqlite_fk_blindspot_interlock_634) reddens on exactly that. This file's
        # subject is not FK blindness, so the answer is enforcement, not an exemption.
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


def _ledger_types(factory):
    db = factory()
    try:
        return [row[1] for row in db.execute(AuditEvent.__table__.select()).all()]
    finally:
        db.close()


def _row(i):
    """One staged-row dict in the shape `SiemEmitter.offer` takes."""
    return {"id": i, "event_type": "login_failed", "user_id": None, "fields": {}, "timestamp": datetime.now(UTC)}


class _Peer:
    """A scripted destination. The PEER is scripted; the drain's clearing, lapse and announcements
    are the shipped ones, which is what makes the self-feeding cell worth anything."""

    def __init__(self, name="syslog", script=None):
        self.name = name
        self._script = list(script or [])
        self.batches: list[list[int]] = []
        self.calls = 0

    def send_rows(self, rows, *, timeout_seconds):
        self.calls += 1
        self.batches.append([r.event_id for r in rows])
        outcome = self._script.pop(0) if self._script else len(rows)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


def _armed(tmp_path, peer=None, **over):
    """Build through the shipped construction site, then replace only the socket.

    `build_siem_stream` is under test below, so it is also this file's route to a live stream: the
    emitter, the drain and the destination set are the real ones.
    """
    stream = RT.build_siem_stream(_config(tmp_path, **over))
    assert stream is not None, "the armed face built nothing"
    if peer is not None:
        stream.drain._transports["syslog"] = peer
    return stream


# -------------------------------------------------------------------------------------------
# cell 1 — the configured face builds the arm
# -------------------------------------------------------------------------------------------


class TestArmedFaceBuildsTheArm:
    def test_the_section_reaches_every_constructor_exactly_once(self, tmp_path, monkeypatch):
        """Spy on the constructors rather than inferring them from the object graph."""
        counts = {"emitter": 0, "sender": 0, "syslog": 0, "webhook": 0, "drain": 0}

        def spy(key, original):
            def make(*a, **k):
                counts[key] += 1
                return original(*a, **k)

            return make

        monkeypatch.setattr(RT, "SiemEmitter", spy("emitter", SiemEmitter))
        monkeypatch.setattr(RT, "SiemSender", spy("sender", SiemSender))
        monkeypatch.setattr(RT, "SiemSyslogTransport", spy("syslog", SiemSyslogTransport))
        monkeypatch.setattr(RT, "SiemWebhookTransport", spy("webhook", SiemWebhookTransport))
        monkeypatch.setattr(RT, "SiemDrain", spy("drain", SiemDrain))

        stream = RT.build_siem_stream(_config(tmp_path))

        assert stream is not None
        assert counts == {"emitter": 1, "sender": 1, "syslog": 1, "webhook": 0, "drain": 1}, counts
        assert stream.destinations == ("syslog",), stream.destinations

    def test_a_webhook_destination_is_built_only_when_it_is_named(self, tmp_path):
        """One sender, two transports, and never a destination nobody configured (`R-3040` Q1=A)."""
        one = _armed(tmp_path)
        assert one.destinations == ("syslog",)

        two = _armed(tmp_path, webhook_url="https://siem.test/ingest")
        assert two.destinations == ("syslog", "webhook"), two.destinations
        assert two.drain._emitter is two.emitter, "two drains over two buffers would split the cleared decision"

    def test_a_committed_audit_row_travels_to_the_collector(self, tmp_path):
        """The end-to-end claim, on a real ledger: INSERT -> commit -> cycle -> the peer's batch."""
        engine, factory = _ledger(tmp_path)
        peer = _Peer()
        stream = _armed(tmp_path, peer)
        RT.install_siem_stream_feed(stream)
        try:
            db = factory()
            db.add(_event())
            db.commit()
            db.close()

            assert stream.staged_rows() == 1, "the insert never reached the feed"
            stream.run_cycle(factory)
            assert peer.batches == [[1]], peer.batches
            assert stream.buffered_rows() == 0, "a confirmed batch must leave the buffer (R-2972 cl.1)"
        finally:
            RT.remove_siem_stream_feed(stream)
            engine.dispose()

    def test_the_syslog_host_field_names_the_core_this_process_runs_on(self, tmp_path):
        stream = _armed(tmp_path)
        assert stream.emitter._source_host == _socket_std.gethostname()

    def test_the_lifespan_starts_the_drain_from_the_one_guarded_site(self):
        """The wiring is in the boot path, not only reachable from a test.

        Ordered as the ruling requires: build, attach the feed, then start the task — so a task can
        never exist over a buffer nobody is feeding, and the feed is detached on the way out.
        """
        body = inspect.getsource(app_module.lifespan)
        build_at = body.index("build_siem_stream(config.siem")
        assert body.index("install_siem_stream_feed(") > build_at, "a task could start before the feed exists"
        assert body.index('name="siem-stream-drain"') > body.index("install_siem_stream_feed(")
        assert "remove_siem_stream_feed(" in body, "shutdown leaves a stopped stream listening"


# -------------------------------------------------------------------------------------------
# cell 2 — the negative: an unconfigured core constructs NOTHING
# -------------------------------------------------------------------------------------------


class TestUnconfiguredCoreConstructsNothing:
    """The paired negative, and the more valuable half.

    "Quiet" is not the test. An armed-but-idle stream and a deployment that never asked for one look
    identical from the collector, so these cells prove absence at every layer the seam touches.
    """

    def _spy_every_construction_and_socket(self, monkeypatch):
        reached: list[str] = []

        def spy(name, original):
            def make(*a, **k):
                reached.append(name)
                return original(*a, **k)

            return make

        for attr in ("SiemEmitter", "SiemSender", "SiemSyslogTransport", "SiemWebhookTransport", "SiemDrain"):
            monkeypatch.setattr(RT, attr, spy(attr, getattr(RT, attr)))
        monkeypatch.setattr(RT.socket, "create_connection", spy("create_connection", _socket_std.create_connection))
        monkeypatch.setattr(RT.socket, "gethostname", spy("gethostname", _socket_std.gethostname))
        real_listen = event.listen
        monkeypatch.setattr(RT.event, "listen", lambda *a, **k: (reached.append("listener"), real_listen(*a, **k))[1])
        real_task = asyncio.create_task
        monkeypatch.setattr(asyncio, "create_task", lambda *a, **k: (reached.append("task"), real_task(*a, **k))[1])
        return reached

    def test_no_section_builds_no_object_opens_no_socket_attaches_no_listener(self, tmp_path, monkeypatch):
        reached = self._spy_every_construction_and_socket(monkeypatch)

        config = ServerConfig(recovery_code_pepper="test-pepper-unused")
        assert config.siem is None, "the shipped default stopped being absent"
        assert RT.build_siem_stream(config.siem) is None
        assert reached == [], f"an unarmed deployment did something: {reached}"

    def test_the_boot_path_starts_no_task_and_attaches_no_feed_when_the_section_is_absent(self, monkeypatch):
        """Same guard, read where it is written: the task and the feed are inside the `is not None` arm.

        This is the assertion the physical cell above cannot reach without a database, and it is the
        shape the house already uses for lifespan wiring (`test_core_relay_registry_597.py:312`,
        `test_admin_ca_repair_hints_547.py:59`). It is listed as a source claim, not a run, in the report.
        """
        body = inspect.getsource(app_module.lifespan)
        armed_at = body.index("if siem_stream is not None:")
        yield_at = body.index("\n    yield\n")
        assert (
            armed_at < body.index('name="siem-stream-drain"') < yield_at
        ), "the drain task is not started inside the armed guard, before the app serves"
        assert armed_at < body.index("install_siem_stream_feed(") < body.index('name="siem-stream-drain"')

    def test_the_write_path_is_untouched_with_no_stream_attached(self, tmp_path):
        """Nothing listens, so a real insert journalled and staged nothing."""
        engine, factory = _ledger(tmp_path)
        try:
            db = factory()
            db.add(_event("role_created"))
            db.commit()
            assert db.info.get(RT._STAGE_KEY, []) == [], "a listener ran on an unarmed process"
            db.close()
            assert _ledger_types(factory) == ["role_created"]
        finally:
            engine.dispose()

    def test_attach_and_detach_both_land(self, tmp_path):
        """`event.contains` is the instrument: it can answer both ways, so absence is measured."""
        stream = _armed(tmp_path)
        assert not event.contains(Session, "after_flush", stream._on_flush)
        RT.install_siem_stream_feed(stream)
        assert event.contains(Session, "after_flush", stream._on_flush)
        RT.remove_siem_stream_feed(stream)
        assert not event.contains(Session, "after_flush", stream._on_flush), "a stopped stream kept listening"
        assert not event.contains(Session, "after_commit", stream._on_commit)


# -------------------------------------------------------------------------------------------
# cell 3 — one feed point, and the statements cannot feed themselves
# -------------------------------------------------------------------------------------------


class TestOneFeedPointAndNoSelfFeeding:
    def test_the_writer_count_tracks_the_named_base_plus_the_documented_additions(self):
        """Re-derived, not inherited: the seam is single-point BECAUSE there is no shared writer.

        If a further site appears beyond the documented additions, or a shared writer function is
        introduced and the count collapses, this cell says so and the premise in
        ``wren-answer-1852-seam-decision-20261124.md`` decision 1 clause 2 is restated rather than
        assumed forever. ``rc 0`` is checked beside the total, because a failed grep also reads zero
        and would pass an assertion written against the sum.

        Restatement (leg 2540, #702 AC5a): the transport-family relay arm journals what it names,
        so ``executors.py`` carries ONE MORE AuditEvent writer than the base face — the same
        standalone best-effort posture as the three relay recorders already counted there. The
        addition is named in ``DOCUMENTED_WRITER_ADDITIONS`` below; every OTHER movement still
        reddens, which is what keeps the single feed honest.
        """
        import subprocess

        #: Writers added since the base face, each named with its warrant. An entry here is a
        #: restatement on the record, not slack: removing the warrant must redden this cell.
        DOCUMENTED_WRITER_ADDITIONS = {
            # #702 AC5a (leg 2540): _record_relay_transport_audit — the family arm's ledger row.
            # #743 (leg 2775): the agent attestation door's four named ledger writers —
            # agent_minted, the renewal writer (agent_renewal_challenged at the time,
            # renamed agent_credential_renewed by PB-367 agent-renew),
            # agent_credential_issued and the
            # C-1 refusal row agent_admission_refused. All four are named on the schema
            # page and in the class map's PARKED set; removing any warrant reddens here.
            # 1 -> 5: one #702 arm plus the four #743 writers.
            "executors.py": 5,
        }

        def sites_at(ref):
            out = subprocess.run(
                ["git", "grep", "-c", "AuditEvent(", ref, "--", "packages/server/src"],
                capture_output=True,
                text=True,
                check=False,
                cwd=str(REPO),
            )
            assert out.returncode == 0, f"the instrument failed at {ref}: rc {out.returncode} {out.stderr}"
            # each line is "<ref>:<path>:<count>"; split from the right twice so paths with colons cannot move it
            # keyed by basename: the dict is compared across refs, and the paths are identical anyway
            return {
                line.rsplit(":", 2)[1].rsplit("/", 1)[1]: int(line.rsplit(":", 2)[2])
                for line in out.stdout.splitlines()
            }

        base = sites_at(BASE)
        assert sum(base.values()) == 21, f"the ruling named 21 writer sites; {BASE} reads {sum(base.values())}"
        assert "siem_stream_runtime.py" not in base, "the seam existed before the seam was built"

        tip = sites_at("HEAD")
        # the seam adds exactly ONE writer of its own: the statement write-back inside the choke-point
        # module itself. Two would mean a second path into the buffer; more than two means a bypass.
        assert (
            tip.get("siem_stream_runtime.py") == 1
        ), f"the seam should add only its write-back site, read {tip.get('siem_stream_runtime.py')}"
        # every pre-existing writer is untouched except where a documented addition names one:
        # that is what keeps the single feed honest, and the additions stay on the record.
        expected = {
            key: base.get(key, 0) + DOCUMENTED_WRITER_ADDITIONS.get(key, 0)
            for key in set(base) | set(DOCUMENTED_WRITER_ADDITIONS)
        }
        assert {
            k: v for k, v in tip.items() if k != "siem_stream_runtime.py"
        } == expected, f"a writer moved beyond the documented additions: {tip}"

    def test_two_unrelated_writers_reach_one_cycle_through_one_listener(self, tmp_path):
        """`audit_lifecycle` and a route-level insert share no function and share one feed."""
        from server.audit_lifecycle import LOGIN_FAILED, audit_lifecycle

        engine, factory = _ledger(tmp_path)
        peer = _Peer()
        stream = _armed(tmp_path, peer)
        RT.install_siem_stream_feed(stream)
        try:
            db = factory()
            audit_lifecycle(db, LOGIN_FAILED, None, {"outcome": "failed"})
            db.add(_event("role_created"))
            db.commit()
            db.close()

            assert stream.staged_rows() == 2, stream.staged_rows()
            stream.run_cycle(factory)
            assert peer.batches == [[1, 2]], peer.batches
        finally:
            RT.remove_siem_stream_feed(stream)
            engine.dispose()

    def test_a_failure_statement_journals_but_never_returns_to_the_buffer(self, tmp_path):
        """The infinite-loop hazard, run rather than argued.

        One attempt short of the bound, so this failure gives up: the cycle journals
        `audit_delivery_connection_failure` and `audit_delivery_gave_up`. Both must land in the ledger
        (they are statements an auditor holds) and NEITHER may be offered again — and the ordinary event
        on the same cycle must still travel, so the exclusion cannot be a silent "sends nothing".
        """
        engine, factory = _ledger(tmp_path)
        peer = _Peer(script=[SiemConnectionFailure("collector unreachable")])
        stream = _armed(tmp_path, peer)
        stream.drain._state["syslog"].attempts = 4
        RT.install_siem_stream_feed(stream)
        try:
            db = factory()
            db.add(_event())
            db.commit()
            db.close()

            stream.run_cycle(factory)
            journalled = _ledger_types(factory)
            assert CONNECTION_FAILURE_EVENT_TYPE in journalled, journalled
            assert DELIVERY_GAVE_UP_EVENT_TYPE in journalled, journalled
            assert GAP_EVENT_TYPE not in journalled, "the gap event has no latch clear at this face (F-1852-a)"

            # the cycle that failed must not have handed its own news back to offer: only the one
            # ordinary row was ever in the buffer, and it is still there.
            assert stream.buffered_rows() == 1, stream.buffered_rows()

            peer._script = []
            stream.run_cycle(factory)
            assert peer.batches[1] == [1], peer.batches
            assert CONNECTION_FAILURE_EVENT_TYPE not in _offered_names(
                peer, factory
            ), "the stream is re-sending its own failure statements"
        finally:
            RT.remove_siem_stream_feed(stream)
            engine.dispose()

    def test_the_statement_set_is_the_shipped_names_and_not_a_retyped_list(self):
        """A rename on the emitter face has to move this set with it, or the loop reopens."""
        assert RT.SIEM_STREAM_STATEMENT_TYPES == frozenset(
            {
                GAP_EVENT_TYPE,
                HANDSHAKE_FAILURE_EVENT_TYPE,
                CONNECTION_FAILURE_EVENT_TYPE,
                DELIVERY_GAVE_UP_EVENT_TYPE,
            }
        )

    def test_the_suppression_summary_travels_by_default_and_is_excluded_when_it_would_suppress_itself(self, tmp_path):
        """`R-2674` cl.2's sentence about withheld rows, and the loop its own class could start."""
        carried = _armed(tmp_path)
        assert SUPPRESSION_EVENT_TYPE not in carried.never_offers, "the default face cannot say what it withheld"

        security_off = _armed(tmp_path, selected_classes=("administrative",))
        assert (
            SUPPRESSION_EVENT_TYPE in security_off.never_offers
        ), "a stream that would suppress its own summary must not be handed one to retry forever"

    def test_a_rolled_back_write_never_reaches_the_wire(self, tmp_path):
        """The wire follows the ledger and never gets ahead of it (`R-2962`, `R-2972`)."""
        engine, factory = _ledger(tmp_path)
        peer = _Peer()
        stream = _armed(tmp_path, peer)
        RT.install_siem_stream_feed(stream)
        try:
            db = factory()
            db.add(_event())
            db.flush()  # the id is minted here — which is why after_commit, not after_flush, hands over
            assert stream.staged_rows() == 0, "the handoff happens at flush, not at commit"
            db.rollback()
            assert stream.staged_rows() == 0, "a rolled-back row was staged for the wire"
            db.close()

            stream.run_cycle(factory)
            assert peer.batches == [], peer.batches
            assert _ledger_types(factory) == [], "the row was journalled after all"
        finally:
            RT.remove_siem_stream_feed(stream)
            engine.dispose()


def _offered_names(peer, factory):
    """Event types of every row the peer was handed, read back from the ledger by id."""
    db = factory()
    try:
        by_id = {row[0]: row[1] for row in db.execute(AuditEvent.__table__.select()).all()}
    finally:
        db.close()
    return [by_id[i] for batch in peer.batches for i in batch]


# -------------------------------------------------------------------------------------------
# cell 4 — the caller sleeps what the cycle handed out, and the settings are read live
# -------------------------------------------------------------------------------------------


class TestTheCallerSleepsTheDrainsNumber:
    """`R-3049` cl.1: the drain computes the wait and performs none. This task is the caller.

    The number is re-read from the live environment each pass (`R-3040` cl.4), so a cell that changes
    the environment on a RUNNING stream and shows the wait move is the test that kills the inert-knob
    class — which is exactly how the shipped `max_retries` went dead.
    """

    def test_a_lapsed_destination_waits_the_configured_cap(self, tmp_path, monkeypatch):
        monkeypatch.setenv("VENYA_SIEM_BACKOFF_CAP_SECONDS", "37")
        stream = _armed(tmp_path)
        stream.drain._state["syslog"].lapsed = True
        assert stream.next_wait_seconds() == 37.0, stream.next_wait_seconds()

    def test_changing_the_cap_on_a_running_stream_changes_the_wait(self, tmp_path, monkeypatch):
        """One object, no rebuild, one environment write: the behaviour moves."""
        stream = _armed(tmp_path)
        stream.drain._state["syslog"].lapsed = True
        before = stream.next_wait_seconds()
        monkeypatch.setenv("VENYA_SIEM_BACKOFF_CAP_SECONDS", "7")
        after = stream.next_wait_seconds()
        assert before != after, "the cap is captured once and then decorative"
        assert after == 7.0, after

    def test_a_failing_destination_gets_the_backoff_base_doubled(self, tmp_path, monkeypatch):
        monkeypatch.setenv("VENYA_SIEM_BACKOFF_BASE_SECONDS", "3")
        stream = _armed(tmp_path)
        stream.drain._state["syslog"].attempts = 2
        assert stream.next_wait_seconds() == 6.0, stream.next_wait_seconds()

    def test_a_healthy_stream_waits_the_idle_floor_and_never_zero(self, tmp_path, monkeypatch):
        """Nothing is failing, so nothing is scheduled: no busy spin, however small the arm is set.

        The cap is kept lawful: `SiemDeliverySettings.__post_init__` refuses a cap below the base by
        name, which is the shipped posture and not this seam's to route around.
        """
        stream = _armed(tmp_path)
        assert stream.next_wait_seconds() == RT.STREAM_IDLE_WAIT_SECONDS
        monkeypatch.setenv("VENYA_SIEM_BACKOFF_BASE_SECONDS", "0.01")
        monkeypatch.setenv("VENYA_SIEM_BACKOFF_CAP_SECONDS", "0.02")
        stream.drain._state["syslog"].lapsed = True
        assert stream.next_wait_seconds() >= RT.STREAM_IDLE_WAIT_SECONDS

    def test_a_stalled_collector_does_not_hold_up_an_audit_write(self, tmp_path):
        """The availability claim, physically: staging never waits on a send.

        A commit landing while a send is in flight returns in well under the stall, because `stage` takes
        `_stage_lock` only, and the row it carried is delivered on the next pass rather than dropped.
        If the two locks were one, this is where a request thread would pay for a slow collector.
        """
        engine, factory = _ledger(tmp_path)
        entered = threading.Event()
        release = threading.Event()

        class _StallingPeer(_Peer):
            def send_rows(self, rows, *, timeout_seconds):
                entered.set()
                assert release.wait(5), "the stalled send was released before the commit was measured"
                return super().send_rows(rows, timeout_seconds=timeout_seconds)

        peer = _StallingPeer()
        stream = _armed(tmp_path, peer)
        RT.install_siem_stream_feed(stream)
        try:
            db = factory()
            db.add(_event())
            db.commit()
            db.close()
            cycle = threading.Thread(target=stream.run_cycle, args=(factory,), daemon=True)
            cycle.start()
            assert entered.wait(2), "the cycle never reached the transport"

            db = factory()
            db.add(_event("role_created"))
            started = time.monotonic()
            db.commit()
            waited = time.monotonic() - started
            db.close()
            release.set()
            cycle.join(5)
            assert not cycle.is_alive(), "the cycle never finished once the send was released"
            assert waited < 0.2, f"a commit waited {waited:.3f}s on a stalled collector"
            assert stream.staged_rows() == 1, "the row written during the stall was dropped, not queued"
            assert stream.buffered_rows() == 0, stream.buffered_rows()

            stream.run_cycle(factory)  # the next pass carries what the stall held back
            assert peer.batches == [[1], [2]], peer.batches
            assert stream.buffered_rows() == 0, stream.buffered_rows()
        finally:
            RT.remove_siem_stream_feed(stream)
            engine.dispose()


# -------------------------------------------------------------------------------------------
# cell 5 — the key-name block, and the docs boundary the ruling set
# -------------------------------------------------------------------------------------------


class TestDestinationNamesAreTheAcceptedSpellings:
    """`O1507`, landed as `R-3098`, accepted the four section spellings and declined the flat destination
    form. So this block carries accepted names, the mount must derive exactly them, and the configuration
    reference must list exactly them — no more, no fewer."""

    def test_the_block_is_what_the_section_mount_derives(self):
        nested = ServerConfig.model_config["env_nested_delimiter"]
        prefix = ServerConfig.model_config["env_prefix"]
        derived = {f"{prefix}SIEM{nested}{name.upper()}" for name in ("collector_host", "ca_cert_path")}
        assert (
            derived == RT.DESTINATION_ENV_NAMES
        ), f"the mount derives {sorted(derived)} while the block names {sorted(RT.DESTINATION_ENV_NAMES)}"

    def test_every_name_in_the_block_is_a_field_the_section_parses(self):
        """The other direction, and the one that catches an invented knob.

        A spelling in the block that is not a `SiemStreamConfig` field is a name an operator could set and
        nothing would read — the inert-knob class this surface keeps booking, arrived at from the docs side.
        """
        nested = ServerConfig.model_config["env_nested_delimiter"]
        prefix = ServerConfig.model_config["env_prefix"]
        fields = set(SiemStreamConfig.model_fields)
        for name in sorted(RT.DESTINATION_ENV_NAMES):
            head, _, tail = name.partition(prefix + "SIEM" + nested)
            assert head == "", f"{name} is not under the section prefix the mount uses"
            assert tail.lower() in fields, f"{name} names no field on SiemStreamConfig: {sorted(fields)}"

    def test_the_reference_page_lists_the_accepted_names(self):
        """The acceptance let these names into documentation, so the page has to carry every accepted name."""
        page = (REPO / "docs" / "deployment-config.md").read_text(encoding="utf-8")
        missing = sorted(n for n in RT.DESTINATION_ENV_NAMES if n not in page)
        assert missing == [], f"accepted names missing from the configuration reference: {missing}"

    def test_the_config_comment_names_exactly_the_accepted_spellings(self):
        """#880: the comment beside the `siem` field in `config.py` once listed the removed sender pair
        as accepted names "held in one block in `DESTINATION_ENV_NAMES`". The block is the authority and
        the prose must not contradict it: the accepted-names sentence names exactly `DESTINATION_ENV_NAMES`,
        no more, no fewer — a spelling the model refuses cannot be listed as one an operator writes."""
        import re

        src = (REPO / "packages" / "server" / "src" / "server" / "config.py").read_text(encoding="utf-8")
        prose = " ".join(line.strip().lstrip("#").strip() for line in src.splitlines() if line.strip().startswith("#"))
        start = prose.find("accepted names")
        assert start != -1, "the config.py comment no longer carries an accepted-names sentence"
        sentence = prose[start : prose.find(".", start)]
        named = set(re.findall(r"VENYA_SIEM__[A-Z_]+", sentence))
        assert named == set(RT.DESTINATION_ENV_NAMES), (
            f"the config comment names {sorted(named)} as accepted while the block holds "
            f"{sorted(RT.DESTINATION_ENV_NAMES)}"
        )

    def test_the_page_lists_no_section_name_the_acceptance_does_not_cover(self):
        """The paired negative, and it is the reason the webhook fields are spelled as fields on the page.

        `R-3098` discharged acceptance for exactly four names. A fifth `VENYA_SIEM__<NAME>` on the
        reference would be a destination knob no acceptance covers, and the shipped drift guard cannot see
        that direction for the section form — its regex matches the one-underscore spelling only — so this
        cell is the guard.
        """
        import re

        page = (REPO / "docs" / "deployment-config.md").read_text(encoding="utf-8")
        documented = set(re.findall(r"VENYA_SIEM__[A-Z_]+", page))
        extra = sorted(documented - RT.DESTINATION_ENV_NAMES - RT.REMOVED_SENDER_ENV_NAMES)
        assert extra == [], f"the page lists section names no acceptance covers: {extra}"
        # And the two names the removal took out are allowed ONLY as removals. The instrument is the table:
        # a row in the section\'s name table IS a knob an operator can set, whatever the prose says, so no
        # removed name may appear in one, and the retirement has to be stated in words somewhere in the
        # section. `iid 842`.
        section = page.split("## SIEM Audit Stream", 1)[1].split("\n## ", 1)[0]
        for stale in sorted(documented & RT.REMOVED_SENDER_ENV_NAMES):
            table_rows = [line for line in section.splitlines() if line.strip().startswith("|") and stale in line]
            assert not table_rows, f"{stale} is still documented as a settable knob: {table_rows[0][:90]}"
        assert "**removed**" in section, "the section does not say in words that the pair was retired"
        assert "self-mint" in section.replace("self-mints", "self-mint").replace("self-minting", "self-mint")

    def test_the_section_itself_carries_no_default(self):
        """Absent means off; a default here would make 'not configured' ambiguous."""
        assert ServerConfig.model_fields["siem"].default is None

    def test_the_buffer_bound_stops_being_a_validated_unused_field(self, tmp_path):
        """`max_buffer_size` was validated and read by nothing outside tests while no runtime built a
        stream. Arming makes it bind, and the cell has to show it: rows over the bound are dropped
        oldest-first and counted, never queued without limit behind a stalled send."""
        stream = _armed(tmp_path, max_buffer_size=2)
        rows = [
            {"id": i, "event_type": "login_failed", "user_id": None, "fields": {}, "timestamp": datetime.now(UTC)}
            for i in range(1, 5)
        ]
        stream.stage(rows)
        assert stream.staged_rows() == 2, stream.staged_rows()
        assert stream.overflow_total == 2, stream.overflow_total
        with stream._stage_lock:
            # the NEWEST two survive: rows the core cannot send while a cycle is in flight are dropped
            # oldest-first, the same discipline the emitter applies to its own buffer
            assert [row["id"] for row in stream._staged] == [3, 4], "the drop-oldest discipline differs here"

    def test_the_overflow_counts_once_per_event_and_speaks_in_the_log(self, tmp_path, caplog):
        with caplog.at_level("WARNING"):
            _armed(tmp_path, max_buffer_size=1).stage(
                [
                    _row(1),
                    _row(2),
                ]
            )
        assert "left the stream unsent" in caplog.text, caplog.text
        assert "The ledger holds every one of them" in caplog.text


# -------------------------------------------------------------------------------------------
# cell 6 — the task: cancellation is the exit, and a failed tick is not
# -------------------------------------------------------------------------------------------


class TestTheTaskOutlivesItsOwnFailures:
    """The only trace of a stopped stream is silence at the collector, so silence must not be reachable
    from a fault. These cells drive the real coroutine, not a paraphrase of it."""

    async def test_a_transport_that_raises_everywhere_leaves_the_task_running(self, tmp_path):
        engine, factory = _ledger(tmp_path)
        seen = {"n": 0}

        class _Boom:
            name = "syslog"

            def send_rows(self, rows, *, timeout_seconds):
                seen["n"] += 1
                raise RuntimeError("exploded outside the announced vocabulary")

        stream = _armed(tmp_path, _Boom())
        RT.install_siem_stream_feed(stream)
        try:
            db = factory()
            db.add(_event())
            db.commit()
            db.close()

            task = asyncio.create_task(RT.siem_stream_loop(stream, factory), name="siem-stream-drain")
            await asyncio.sleep(0.3)
            assert seen["n"] >= 1, "the drain task never reached the transport"
            assert not task.done(), "a failed cycle ended the stream task"

            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        finally:
            RT.remove_siem_stream_feed(stream)
            engine.dispose()

    async def test_the_row_written_after_a_cycle_is_picked_up_without_a_new_boot(self, tmp_path):
        """The wait is a wait, not a stop: the next committed row travels on the running task."""
        engine, factory = _ledger(tmp_path)
        peer = _Peer()
        stream = _armed(tmp_path, peer)
        RT.install_siem_stream_feed(stream)
        try:
            task = asyncio.create_task(RT.siem_stream_loop(stream, factory), name="siem-stream-drain")
            db = factory()
            db.add(_event())
            db.commit()
            db.close()
            for _ in range(50):
                await asyncio.sleep(0.02)
                if peer.batches:
                    break
            assert peer.batches == [[1]], peer.batches
            assert stream.buffered_rows() == 0
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        finally:
            RT.remove_siem_stream_feed(stream)
            engine.dispose()

    async def test_a_malformed_timing_key_is_said_once_and_the_stream_keeps_running(
        self, tmp_path, monkeypatch, caplog
    ):
        """`from_env` refuses a bad value by name instead of defaulting; this seam must not turn that
        refusal into a spin, a silence, or a stopped stream."""
        engine, factory = _ledger(tmp_path)
        peer = _Peer()
        stream = _armed(tmp_path, peer)
        monkeypatch.setenv("VENYA_SIEM_BACKOFF_BASE_SECONDS", "not-a-number")
        RT.install_siem_stream_feed(stream)
        try:
            with caplog.at_level("WARNING"):
                task = asyncio.create_task(RT.siem_stream_loop(stream, factory), name="siem-stream-drain")
                # longer than two idle floors, so a repeating refusal is distinguishable from a
                # latched one: without the latch this logs on every pass, not once.
                await asyncio.sleep(2.6)
                assert not task.done(), "a bad setting ended the stream task"
                assert peer.calls == 0, "a refused setting must not have been defaulted and sent"
                refusals = [r for r in caplog.records if "refused to load" in r.message]
                assert len(refusals) == 1, [r.message for r in refusals]
                assert "not-a-number" in refusals[0].message, refusals[0].message

                # and the same stream obeys the key the moment it is fixed: no restart, no rebuild.
                # A row has to exist for a send to be attempted at all: an empty buffer is a no-op by
                # design (`R-2972` cl.1 takes nothing), so the cell commits one here rather than
                # mistaking an idle collector for a deaf one.
                monkeypatch.setenv("VENYA_SIEM_BACKOFF_BASE_SECONDS", "0.5")
                db = factory()
                db.add(_event())
                db.commit()
                db.close()
            for _ in range(200):
                await asyncio.sleep(0.02)
                if peer.batches:
                    break
            assert peer.batches == [[1]], peer.batches
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        finally:
            RT.remove_siem_stream_feed(stream)
            engine.dispose()
