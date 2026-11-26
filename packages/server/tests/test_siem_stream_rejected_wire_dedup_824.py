# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#824 leg 1905 — one refused command puts ONE ``command_rejected`` line on the wire.

Estate bug 4 of leg 1902, measured at the release face: three refused runs (each the executor's
422 ``Command not in trusted paths``) journalled an executor row AND a server row for the same
run — audit ids 645/646, 649/650, 653/654 — and ALL SIX reached the collector. One rejected command
counted twice on the wire while one executed command counted once, because the forwarded-copy gate
of leg 1895 is keyed to a set that named only ``command_executed``.

The two shipped writers, both driven here for real (neither row is hand-shaped):

- the core's row: ``server.routes.executors._record_rejection_audit``, the convergence point the
  relay's 422 ``Command rejected:`` lane calls (``routes/executors.py``, the #424 write);
- the executor's copy: the spool line the policy gate emits (``executor/executor.py``,
  ``emit("command_rejected", ...)``), posted through the real ``POST /api/v1/audit/ingest`` route,
  which is where ``forwarded`` is set.

The rows and the store are correct — both surfaces journal by the three-surface contract — so only
the WIRE dedupe changes here. ``O1120`` holds: forwarded events are copies of the ledger and the
ledger keeps both. Spec: ``wave67-specs-20261125/wren-leg1905-rejected-wire-dedup-spec.md``.

Prove-first clause (spec §2): the withhold is licensed only when the core's own row for the run has
been handed over, so the set may widen ONLY if the rejected road writes BOTH rows under the SAME
``session_id``. The estate pairs show it does, and the two cells below name the mechanism:
``test_the_rejected_road_journals_both_rows_under_one_session_id`` proves it at the writers, and
``test_a_forwarded_rejection_with_no_core_twin_still_travels`` proves the shape that would have made
the extension a hole.
"""

from __future__ import annotations

import json
import types
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

from core.iam.models import AuditEvent
from core.siem_stream import classify_event_type
from server import siem_stream_runtime as RT
from server.routes.executors import _record_rejection_audit

from tests.test_audit import EXEC_CN, _executor_auth, _ingest_app, _ndjson_zstd, _post_ingest, _sqlite_ingest_backend
from tests.test_siem_stream_runtime_1852 import _armed, _Peer

#: The refused run this file drives. `session_id` is the relay request's own session id, which both
#: writers receive from the same `ExecutionSession` row (one command per row, `core/iam/models.py`).
REJECTED_SID = "6f0b9d21-4c73-4a58-9e17-b2d47c8a1f30"
OPERATOR = "dusty-admin"
REASON = "Command rejected: Command not in trusted paths: '/usr/bin/dig'"

#: The spool line exactly as `executor/audit.py::AuditEvent.to_dict` writes it for the policy gate's
#: refusal (`executor/executor.py`, `emit("command_rejected", command=..., reason=...)`): the two
#: envelope keys beside the payload, and nothing else.
REJECT_SPOOL_LINE = {
    "event_type": "command_rejected",
    "session_id": REJECTED_SID,
    "timestamp": (datetime.now(UTC) - timedelta(minutes=2)).isoformat(),
    "command": "/usr/bin/dig +short example.com",
    "reason": REASON,
}


def _request_for(backend):
    """The smallest object `_record_rejection_audit` reads: `request.app.state.backend`."""
    return types.SimpleNamespace(app=types.SimpleNamespace(state=types.SimpleNamespace(backend=backend)))


@contextmanager
def _one_refusal(tmp_path, peer=None, *, land_core_row: bool = True):
    """Refuse one command across both shipped writers on one real ledger, with the feed armed.

    Yields ``(peer, sm, stream)``. The engine is disposed only on the way out, so a cell reads the
    wire and the ledger from the same face it wrote.
    """
    backend, sm, engine = _sqlite_ingest_backend()
    peer = peer or _Peer()
    stream = _armed(tmp_path, peer)
    RT.install_siem_stream_feed(stream)
    try:
        if land_core_row:
            _record_rejection_audit(
                _request_for(backend), REJECTED_SID, "exec-1", "/usr/bin/dig +short example.com", OPERATOR, REASON
            )
        resp = _post_ingest(_ingest_app(_executor_auth(), backend), _ndjson_zstd([json.dumps(REJECT_SPOOL_LINE)]))
        assert resp.status_code == 200, resp.text
        assert resp.json() == {"accepted": 1}, resp.json()
        yield peer, sm, stream
    finally:
        RT.remove_siem_stream_feed(stream)
        engine.dispose()


class TestTheRejectedRoadIsGatedToo:
    def test_the_rejected_road_journals_both_rows_under_one_session_id(self, tmp_path):
        """Prove-first half one: the road writes a server row AND the executor's copy, same run.

        This is the fact that licenses widening the set. If either half were missing, or the two
        named different runs, the extension would silence a refusal's only record — which is the
        shape `test_a_forwarded_rejection_with_no_core_twin_still_travels` holds open.
        """
        with _one_refusal(tmp_path) as (_peer, sm, _stream):
            db = sm()
            try:
                landed = db.query(AuditEvent).filter(AuditEvent.event_type == "command_rejected").all()
                readback = [
                    (r.user_id, json.loads(r.fields).get("session_id"), json.loads(r.fields).get("forwarded", False))
                    for r in landed
                ]
            finally:
                db.close()

        assert len(readback) == 2, f"the refused run journalled {readback}; both surfaces must write it"
        principals = sorted(uid for uid, _sid, _f in readback)
        assert principals == sorted([OPERATOR, EXEC_CN]), principals
        assert {sid for _uid, sid, _f in readback} == {REJECTED_SID}, readback
        # and the copy is identifiable as the copy, by the flag the ingest route sets (the core's own
        # writer never sets it, which is why a core row can never be silenced by the arm)
        assert sorted(f for _uid, _sid, f in readback) == [False, True], readback

    def test_the_wire_holds_exactly_one_command_rejected_line(self, tmp_path):
        """The named cell: one refusal, both writers ran, ONE line reaches the collector."""
        with _one_refusal(tmp_path) as (peer, sm, stream):
            staged = stream.staged_rows()
            stream.run_cycle(sm)
            offered = [i for batch in peer.batches for i in batch]
            db = sm()
            try:
                rows = {r.id: r.event_type for r in db.query(AuditEvent).all()}
            finally:
                db.close()

        types_offered = [rows[i] for i in offered]
        assert (
            types_offered.count("command_rejected") == 1
        ), f"the wire carried {types_offered}; a refused command counts once, like an executed one"
        assert staged == 1, (
            f"the arm sits at the feed, so the forwarded copy is never handed over — staged {staged}; "
            "both rows are still in the ledger, which `test_both_rows_stay_in_the_ledger` proves"
        )

    def test_the_line_that_travels_is_the_operators(self, tmp_path):
        """Attribution, not just the count: the surviving line is the core's row."""
        with _one_refusal(tmp_path) as (peer, sm, stream):
            stream.run_cycle(sm)
            offered = [i for batch in peer.batches for i in batch]
            db = sm()
            try:
                row = db.query(AuditEvent).filter(AuditEvent.id.in_(offered)).one()
            finally:
                db.close()

        assert row.event_type == "command_rejected", row.event_type
        assert row.user_id == OPERATOR, row.user_id
        fields = json.loads(row.fields)
        assert fields["session_id"] == REJECTED_SID, fields
        assert "forwarded" not in fields, f"the forwarded copy reached the wire: {fields}"

    def test_both_rows_stay_in_the_ledger(self, tmp_path):
        """`O1120`: a wire dedupe is not a deletion — the auditor's read face keeps both copies."""
        with _one_refusal(tmp_path) as (_peer, sm, _stream):
            db = sm()
            try:
                principals = [
                    r.user_id for r in db.query(AuditEvent).filter(AuditEvent.event_type == "command_rejected").all()
                ]
            finally:
                db.close()

        assert sorted(principals) == sorted([OPERATOR, EXEC_CN]), principals

    def test_the_base_face_duplicated_the_refusal(self, tmp_path, monkeypatch):
        """Red-before: with the set as it shipped at the base, this same drive puts TWO lines out.

        The pre-repair face is reproduced by restoring the set, not by hand-writing a second send,
        so a cell that stayed green here would be a test of nothing. At the base tip this file's
        subject cell fails on ONE line (the arm was already withholding) — the count below is the
        estate shape the spec names.
        """
        monkeypatch.setattr(RT, "FORWARDED_DUPLICATE_TYPES", frozenset({"command_executed"}))
        with _one_refusal(tmp_path) as (peer, sm, stream):
            stream.run_cycle(sm)
            offered = [i for batch in peer.batches for i in batch]
        assert len(offered) == 2, f"the base face did not duplicate the refusal: {peer.batches}"


class TestTheExtensionDoesNotOpenTheSilenceHole:
    def test_a_forwarded_rejection_with_no_core_twin_still_travels(self, tmp_path):
        """Prove-first half two, as a guard: a refusal the core never journalled keeps its record.

        `_record_rejection_audit` is best-effort (it returns without writing when the backend is
        absent and swallows a commit failure), and the relay refuses some dials before the executor
        ever runs. So the copy must park and then travel — a refusal vanishing from the wire is the
        defect class this gate exists to prevent, and widening the set must not recreate it.
        """
        with _one_refusal(tmp_path, land_core_row=False) as (peer, sm, stream):
            stream.run_cycle(sm)  # cycle 1 of the bound: still parked
            early = [i for batch in peer.batches for i in batch]
            for _ in range(2):  # up to FORWARD_PENDING_MAX_CYCLES
                stream.run_cycle(sm)
            offered = [i for batch in peer.batches for i in batch]
            db = sm()
            try:
                row = db.query(AuditEvent).filter(AuditEvent.id.in_(offered)).one()
                landed = db.query(AuditEvent).filter(AuditEvent.event_type == "command_rejected").all()
            finally:
                db.close()

        assert early == [], f"the copy overtook its park bound: {early}"
        assert len(offered) == 1, f"the twin-less refusal reached the wire {len(offered)} times: {peer.batches}"
        assert row.user_id == EXEC_CN, row.user_id  # the copy that travels is the executor's own
        assert len(landed) == 1, landed

    def test_every_other_forwarded_type_still_travels(self, tmp_path):
        """Negative C: only the two ruled names are covered — the rest of the family is untouched.

        `relay_refused`, `credential_injected` and `egress_denied` have no core-side twin for the
        same fact, so silencing any of them would put a hole in the trail.
        """
        for event_type in ("relay_refused", "credential_injected", "egress_denied"):
            peer = _Peer()
            backend, sm, engine = _sqlite_ingest_backend()
            stream = _armed(tmp_path, peer)
            RT.install_siem_stream_feed(stream)
            try:
                line = json.dumps(
                    {
                        "event_type": event_type,
                        "session_id": f"sid-{event_type}",
                        "timestamp": (datetime.now(UTC) - timedelta(minutes=1)).isoformat(),
                        "reason": "recorded, not withheld",
                    }
                )
                resp = _post_ingest(_ingest_app(_executor_auth(), backend), _ndjson_zstd([line]))
                assert resp.status_code == 200, resp.text
                for _ in range(3):  # past the park window, so a parked copy cannot read as delivered
                    stream.run_cycle(sm)
                offered = [i for batch in peer.batches for i in batch]
                assert len(offered) == 1, f"{event_type} never reached the wire: {peer.batches}"
            finally:
                RT.remove_siem_stream_feed(stream)
                engine.dispose()

    def test_the_covered_set_is_exactly_the_two_ruled_names(self):
        """The set pin, widened: two roads the core records AND receives back, nothing else.

        Both names are enumerated in the class map — an unclassified name would be suppressed for a
        different reason and the gate would never see it.
        """
        assert RT.FORWARDED_DUPLICATE_TYPES == frozenset({"command_executed", "command_rejected"})
        assert classify_event_type("command_rejected") == "security"
        assert classify_event_type("command_executed") == "administrative"

    def test_the_predicate_now_reads_the_rejected_copy_as_a_candidate(self):
        """The predicate half of the pair already written for `command_executed`.

        The core's own rejection row (no flag) and a forwarded row of an uncovered type stay
        eligible; only `forwarded is True` on a covered name is a candidate.
        """
        body = {"session_id": REJECTED_SID, "forwarded": True, "executor_id": EXEC_CN}
        assert RT.is_forwarded_duplicate("command_rejected", json.dumps(body)) is True
        assert RT.is_forwarded_duplicate("command_rejected", body) is True
        assert RT.is_forwarded_duplicate("command_rejected", json.dumps({"session_id": REJECTED_SID})) is False
        assert RT.is_forwarded_duplicate("command_rejected", "{not json") is False
        assert RT.is_forwarded_duplicate("command_rejected", json.dumps({"forwarded": "yes"})) is False
        assert RT.is_forwarded_duplicate("relay_refused", json.dumps(body)) is False
