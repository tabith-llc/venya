# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#824 leg 1883 — one executor command puts ONE ``command_executed`` line on the wire.

The measured face (beta4 dogfood audit, report 423): one `run_command` journalled two
``command_executed`` rows — 628 with ``user_id=tve`` and a whole event envelope nested inside
``fields``, 629 with ``user_id=dusty-admin`` and the response-body values — and the stream carried
both, so a SIEM counted two runs and had to guess which principal acted.

Two ruled repairs, both here (spec: `wave67-specs-20261125/wren-r3104-staff-dogfood-findings-20261125.md`):

- the feed does not re-emit the forwarded copy of a type the core records itself — but only against
  a twin it actually handed over (`server.siem_stream_runtime.FORWARDED_DUPLICATE_TYPES`, gated per
  `session_id` since leg 1895 so the 502 road keeps its only record); the line that travels is the
  CORE's, because
  it names the operator and carries ``exit_code`` and ``masked_count``, neither of which the executor's
  spool line holds;
- the ingest writer stops nesting the spool envelope inside ``fields``
  (`server.routes.audit.SPOOL_ENVELOPE_KEYS`), because the row already says both things as columns and
  the column is the clock-bounded answer (`#461`), with the client's own claim kept in ``client_timestamp``.

The store of record is deliberately untouched: BOTH rows still land in ``audit_events`` — a wire
dedupe is not a deletion (`O1120`: forwarded events are copies of the ledger, and the ledger is the
record). Every other forwarded type still travels, which is the paired negative that keeps the arm
from being a blanket "drop anything forwarded". `command_rejected` joined the covered set at leg 1905
(estate bug 4 of leg 1902) and its cells live in `test_siem_stream_rejected_wire_dedup_824.py`.

Harness: the two shipped faces, joined on one real SQLite ledger — the real
``POST /api/v1/audit/ingest`` route (from `tests/test_audit.py`) writes the executor's copy, and the
armed stream + session feed (from `tests/test_siem_stream_runtime_1852.py`) writes the wire. Nothing
here dials a collector or touches a guest.
"""

from __future__ import annotations

import json
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

from core.iam.models import AuditEvent
from core.siem_stream import classify_event_type
from server import siem_stream_runtime as RT

from tests.test_audit import EXEC_CN, _executor_auth, _ingest_app, _ndjson_zstd, _post_ingest, _sqlite_ingest_backend
from tests.test_siem_stream_runtime_1852 import _armed, _Peer

# The spool line as `packages/executor/src/executor/audit.py::AuditEvent.to_dict` writes it: the two
# envelope keys beside the payload. This is the byte shape the forwarder posts, not a hand-shaped dict.
SPOOL_LINE = {
    "event_type": "command_executed",
    "session_id": "9b7c1e40-2c1a-4f3b-9d5e-0192a3b4c5d6",
    "timestamp": (datetime.now(UTC) - timedelta(minutes=2)).isoformat(),
    "command": "hostname",
    "exit_code": 0,
    "duration_ms": 4.75,
}

#: The core's own row for the same run, keyed field-for-field to the shipped writer
#: (`packages/server/src/server/routes/executors.py`, the ``command_executed`` write in the relay path).
OPERATOR = "dusty-admin"


def _core_row(sid: str = "9b7c1e40-2c1a-4f3b-9d5e-0192a3b4c5d6") -> AuditEvent:
    return AuditEvent(
        event_type="command_executed",
        user_id=OPERATOR,
        fields={
            "session_id": sid,
            "executor_id": EXEC_CN,
            "command": "hostname",
            "exit_code": 0,
            "masked_count": 0,
        },
        timestamp=datetime.now(UTC),
    )


@contextmanager
def _one_command(tmp_path, peer=None, *, land_core_row: bool = True):
    """Run one command across both shipped writers on one real ledger, with the feed armed.

    Yields ``(peer, sm, stream)`` and disposes the engine only on the way out, so a cell can assert
    the wire and the ledger separately — neither claim inferred from the other. The ledger is an
    in-memory database: disposing it early erases the rows a cell is about to read.
    """
    backend, sm, engine = _sqlite_ingest_backend()
    peer = peer or _Peer()
    stream = _armed(tmp_path, peer)
    RT.install_siem_stream_feed(stream)
    try:
        if land_core_row:
            db = sm()
            db.add(_core_row())
            db.commit()
            db.close()
        resp = _post_ingest(_ingest_app(_executor_auth(), backend), _ndjson_zstd([json.dumps(SPOOL_LINE)]))
        assert resp.status_code == 200, resp.text
        assert resp.json() == {"accepted": 1}, resp.json()
        yield peer, sm, stream
    finally:
        RT.remove_siem_stream_feed(stream)
        engine.dispose()


class TestOneCommandOneStreamLine:
    def test_the_wire_holds_exactly_one_command_executed_line(self, tmp_path):
        """The named cell: both writers ran for one command, and ONE line reaches the collector."""
        with _one_command(tmp_path) as (peer, sm, stream):
            staged = stream.staged_rows()
            stream.run_cycle(sm)
            offered = [i for batch in peer.batches for i in batch]
            db = sm()
            try:
                rows = {r.id: r.event_type for r in db.query(AuditEvent).all()}
            finally:
                db.close()

        types = [rows[i] for i in offered]
        assert sorted(rows.values()) == ["command_executed", "command_executed"], rows
        assert staged == 1, (
            f"the arm sits at the feed, so the forwarded copy is never handed over — staged {staged}; "
            "both rows are still in the ledger, which `test_both_rows_are_still_journalled` proves"
        )
        assert types.count("command_executed") == 1, f"the wire carried {types}; expected one line"
        assert len(offered) == 1, f"only the one ruled row may travel, and the batch was {offered}"

    def test_the_line_that_travels_is_the_operators(self, tmp_path):
        """Attribution, not just the count: the surviving line is the core's row.

        The ruled reading of the row is the one an auditor can act on — a principal the directory
        knows, with the two response-body values (`exit_code`, `masked_count`) the spool line never
        held.
        """
        with _one_command(tmp_path) as (peer, sm, stream):
            stream.run_cycle(sm)
            offered = [i for batch in peer.batches for i in batch]
            db = sm()
            try:
                row = db.query(AuditEvent).filter(AuditEvent.id.in_(offered)).one()
            finally:
                db.close()

        assert row.user_id == OPERATOR, row.user_id
        fields = json.loads(row.fields)
        assert fields["exit_code"] == 0 and fields["masked_count"] == 0, fields
        assert "forwarded" not in fields, f"the forwarded copy reached the wire: {fields}"

    def test_both_rows_are_still_journalled(self, tmp_path):
        """Paired negative on the store: a wire dedupe is not a deletion.

        If this count ever drops to one, the arm has moved from the feed into the writer, and the
        auditor's read face has lost the executor's own copy of the run."""
        with _one_command(tmp_path) as (_peer, sm, _stream):
            db = sm()
            try:
                landed = db.query(AuditEvent).filter(AuditEvent.event_type == "command_executed").all()
                principals = [r.user_id for r in landed]
            finally:
                db.close()

        assert sorted(principals) == sorted([OPERATOR, EXEC_CN]), principals

    def test_a_forwarded_copy_of_any_other_type_still_travels(self, tmp_path):
        """The arm is keyed to one type, not to the `forwarded` flag.

        `relay_refused` and `credential_injected` have no core-side twin for the same fact, so
        silencing them would put a hole in the trail — the failure mode the paired negative exists to
        catch."""
        peer = _Peer()
        backend, sm, engine = _sqlite_ingest_backend()
        stream = _armed(tmp_path, peer)
        RT.install_siem_stream_feed(stream)
        try:
            line = json.dumps(
                {
                    "event_type": "relay_refused",
                    "session_id": "boot-forwarder",
                    "timestamp": (datetime.now(UTC) - timedelta(minutes=1)).isoformat(),
                    "reason": "revoked credential",
                }
            )
            resp = _post_ingest(_ingest_app(_executor_auth(), backend), _ndjson_zstd([line]))
            assert resp.status_code == 200, resp.text
            stream.run_cycle(sm)
            offered = [i for batch in peer.batches for i in batch]
        finally:
            RT.remove_siem_stream_feed(stream)
            engine.dispose()

        assert len(offered) == 1, f"the forwarded refusal never reached the wire: {peer.batches}"

    def test_removing_the_arm_puts_the_second_line_back_on_the_wire(self, tmp_path, monkeypatch):
        """The cell that proves the arm is load-bearing: close it and this file's subject returns.

        An empty set is exactly the pre-repair face, so a test that stayed green here would be a test
        of nothing — which is the defect class the spec named."""
        monkeypatch.setattr(RT, "FORWARDED_DUPLICATE_TYPES", frozenset())
        with _one_command(tmp_path) as (peer, sm, stream):
            stream.run_cycle(sm)
            offered = [i for batch in peer.batches for i in batch]
        assert len(offered) == 2, f"the arm was already doing nothing: {peer.batches}"


class TestTheWithholdIsGatedOnItsTwin:
    """Leg 1895 (peer finding F-1893-1): the arm may withhold ONLY against a twin it has seen.

    The 502 road at `routes/executors.py` (`Invalid response from executor`) raises before the core
    row is written while the executor has already spool-forwarded its own `command_executed` — so
    the forwarded copy is the run's ONLY record. At `1a73c304` the unconditional arm silenced it
    (measured: STAGED 0 / OFFERED []); the gate withholds only when this stream holds or has handed
    the core's line for the same `session_id`, and a copy whose twin never lands TRAVELS after
    `FORWARD_PENDING_MAX_CYCLES` drain cycles.
    """

    def test_a_forwarded_copy_with_no_twin_still_travels(self, tmp_path):
        """The missing negative root §2 named: `land_core_row=False`, and the wire must still answer.

        Both halves of the park are pinned: the copy is not sent before its cycle bound (the park
        exists so the dogfood forwarded-before-core order cannot duplicate), and it IS sent within
        it (a run that executed cannot be silently absent because a twin was assumed).
        """
        with _one_command(tmp_path, land_core_row=False) as (peer, sm, stream):
            stream.run_cycle(sm)  # cycle 1 of the bound: still parked
            early = [i for batch in peer.batches for i in batch]
            for _ in range(2):  # up to `FORWARD_PENDING_MAX_CYCLES`; fixed so the pre-fix face
                stream.run_cycle(sm)  # fails on the EMPTY WIRE, not on a missing name
            offered = [i for batch in peer.batches for i in batch]
            assert len(offered) == 1, f"the 502 road carried this run {len(offered)} times: {peer.batches}"
            db = sm()
            try:
                landed = db.query(AuditEvent).filter(AuditEvent.event_type == "command_executed").all()
                # and the row that travels is the executor's copy, identifiable by its principal
                row = db.query(AuditEvent).filter(AuditEvent.id == offered[0]).one()
            finally:
                db.close()

        assert early == [], f"the copy overtook its park bound: {early}"
        assert row.user_id == EXEC_CN, row.user_id
        assert len(landed) == 1, landed

    def test_a_forwarded_copy_landing_before_its_twin_yields_one_operator_line(self, tmp_path):
        """The measured dogfood order (report 423 ids 628-then-629): copy first, core row after.

        The copy parks; the twin's commit removes it — the operator's line is the one that travels,
        exactly once. If the park did not join the twin, this cell sees TWO lines; if the arm
        silenced the copy before the twin lands AND the twin never joined, it sees zero."""
        backend, sm, engine = _sqlite_ingest_backend()
        peer = _Peer()
        stream = _armed(tmp_path, peer)
        RT.install_siem_stream_feed(stream)
        try:
            resp = _post_ingest(_ingest_app(_executor_auth(), backend), _ndjson_zstd([json.dumps(SPOOL_LINE)]))
            assert resp.status_code == 200, resp.text
            db = sm()
            db.add(_core_row())
            db.commit()
            db.close()
            stream.run_cycle(sm)
            offered = [i for batch in peer.batches for i in batch]
            assert len(offered) == 1, f"the forwarded-first order duplicated the run: {peer.batches}"
            db = sm()
            try:
                principals = [r.user_id for r in db.query(AuditEvent).all()]
                row = db.query(AuditEvent).filter(AuditEvent.id == offered[0]).one()
            finally:
                db.close()
        finally:
            RT.remove_siem_stream_feed(stream)
            engine.dispose()

        assert len(principals) == 2, f"the ledger lost a copy of the run: {principals}"
        assert row.user_id == OPERATOR, row.user_id


class TestThePredicateAnswersEveryBodyShape:
    """The arm's own decision, on the three faces `fields` arrives with.

    The ledger hands the feed JSON text (`models.py`, `serialize_fields`); callers and the export
    surface hand it a dict; and a row written by anything else can carry a body that is neither. The
    last one is the paired negative that keeps the arm from ever withholding a row on a guess.
    """

    def test_text_dict_and_unreadable_bodies_each_get_the_ruled_answer(self):
        body = {"session_id": "s", "forwarded": True, "executor_id": EXEC_CN}
        assert RT.is_forwarded_duplicate("command_executed", json.dumps(body)) is True
        assert RT.is_forwarded_duplicate("command_executed", body) is True
        assert RT.is_forwarded_duplicate("command_executed", "{not json") is False
        assert RT.is_forwarded_duplicate("command_executed", None) is False
        assert RT.is_forwarded_duplicate("command_executed", [1, 2]) is False

    def test_the_core_row_and_every_other_type_stay_eligible(self):
        """What must NOT be withheld: the operator's own row (no flag), and a forwarded row of any
        type the core does not also write. `command_rejected` left this list at leg 1905 — the core
        writes it too, on the relay's 422 lane — and its pair is now covered by
        `test_siem_stream_rejected_wire_dedup_824.py`; the three names below have no core-side twin.
        """
        assert RT.is_forwarded_duplicate("command_executed", json.dumps(_core_row().fields)) is False
        for event_type in ("relay_refused", "credential_injected", "egress_denied"):
            assert RT.is_forwarded_duplicate(event_type, json.dumps({"forwarded": True})) is False, event_type
        # and a flag that is not the shipped True (a client could put anything in its own spool)
        assert RT.is_forwarded_duplicate("command_executed", json.dumps({"forwarded": "yes"})) is False

    def test_the_ruled_type_set_is_the_shipped_name_not_a_retyped_list(self):
        """Both names are enumerated in the class map; the set must not drift to a name the emitter
        would suppress for a different reason again. Widened at leg 1905 (estate bug 4): the refused
        road journalled an executor copy AND a core row for one run and put both on the wire."""
        assert RT.FORWARDED_DUPLICATE_TYPES == frozenset({"command_executed", "command_rejected"})
        assert classify_event_type("command_executed") == "administrative"
        assert classify_event_type("command_rejected") == "security"


class TestTheLandedRowCarriesNoNestedEnvelope:
    """The writer half: `fields` is the payload, not a second event."""

    def _landed_fields(self, tmp_path, line: dict) -> tuple[dict, AuditEvent]:
        backend, sm, engine = _sqlite_ingest_backend()
        try:
            resp = _post_ingest(_ingest_app(_executor_auth(), backend), _ndjson_zstd([json.dumps(line)]))
            assert resp.status_code == 200, resp.text
            db = sm()
            try:
                row = db.query(AuditEvent).one()
                return json.loads(row.fields), row
            finally:
                db.close()
        finally:
            engine.dispose()

    def test_the_envelope_keys_are_not_copied_into_fields(self, tmp_path):
        fields, row = self._landed_fields(tmp_path, SPOOL_LINE)
        assert "event_type" not in fields, f"the row nests its own envelope: {fields}"
        assert "timestamp" not in fields, f"a second, unbounded stamp sits beside the column: {fields}"
        # and both are still said, once each, where an auditor reads them
        assert row.event_type == "command_executed", row.event_type
        assert row.timestamp.replace(tzinfo=UTC) == datetime.fromisoformat(SPOOL_LINE["timestamp"])

    def test_the_payload_and_the_provenance_family_are_carried_verbatim(self, tmp_path):
        """Paired negative on the repair: dropping the envelope must not eat the row."""
        fields, _row = self._landed_fields(tmp_path, SPOOL_LINE)
        assert fields["command"] == "hostname", fields
        assert fields["exit_code"] == 0, fields
        assert fields["duration_ms"] == 4.75, fields
        assert fields["session_id"] == SPOOL_LINE["session_id"], fields  # named in the schema doc
        assert fields["executor_id"] == EXEC_CN, fields  # the GET executor_id filter's key
        assert fields["forwarded"] is True and fields["sender_revoked"] is False, fields
        assert fields["timestamp_skewed"] is False, fields

    def test_an_out_of_band_claim_is_still_kept_in_client_timestamp(self, tmp_path):
        """The reason dropping `fields.timestamp` costs nothing: #461 already names where the claim
        lives, and the bounded column is what the row answers with."""
        supplied = datetime.now(UTC) - timedelta(days=365)
        line = dict(SPOOL_LINE, timestamp=supplied.isoformat())
        fields, row = self._landed_fields(tmp_path, line)
        assert fields["timestamp_skewed"] is True, fields
        assert fields["client_timestamp"] == supplied.isoformat(), fields
        assert "timestamp" not in fields, fields
        age = datetime.now(UTC) - row.timestamp.replace(tzinfo=UTC)
        assert age < timedelta(hours=25), age

    def test_a_line_that_supplies_nothing_but_the_envelope_still_lands(self, tmp_path):
        """Boundary: the minimum lawful spool line has no payload keys at all, so after the envelope
        is dropped `fields` is exactly the provenance family — and the row still lands."""
        line = {"event_type": "relay_refused", "session_id": "s-824"}
        fields, row = self._landed_fields(tmp_path, line)
        assert row.event_type == "relay_refused", row.event_type
        assert set(fields) == {"session_id", "executor_id", "sender_revoked", "forwarded", "timestamp_skewed"}, fields
