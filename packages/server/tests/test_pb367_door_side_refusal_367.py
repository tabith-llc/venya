# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""PB-367 #367 — the relay door refuses NEW work past expiry, and nothing more.

Carrier: ``pb367-agent-identity`` beta3 floor. The door is
``routes/executors.py::execute_command_on_executor``, the only request path in the
file that relays a command to an executor. Past a work-session's ``expires_at`` that
door answered ``400 "Session expired"`` and recorded nothing; now it answers 403 with
the ruled sentence — **"new work refused past expiry"** — and writes its own
``command_rejected`` row.

The sentence is the scope, not a style choice. A check at this door binds work that
has not started: once the relay below is attempted the core's request ends at its own
relay fuse and the session marker rolls back with it, so an admitted command is not
observable here and is not claimed to be touched. Every cell below therefore asserts
the relay never RAN (``relay.post.await_count``), which is the only physical form
"refused before admission" can take in a unit stack.

Backend honesty (the #510/#513/#586 posture in this directory): the route is real, the
session is real SQLite, and the only fakes are the relay transport and the SSL context.

The naive-row cell is the second half of the change. ``DateTime(timezone=True)`` hands
back an aware value on PostgreSQL and a naive one on SQLite; comparing an aware "now"
against a naive ``expires_at`` raises ``TypeError`` instead of refusing, which is why
``test_execute_session_replay_513._execution_session_utc_loader`` has to re-stamp UTC at
load for this model in the first place. The route now normalizes the value itself (the
bearer tier's #342 idiom), so a naive row produces the same 403 as an aware one and the
door stops depending on whoever remembered to install a loader.
"""

import json
from contextlib import contextmanager
from unittest.mock import MagicMock

import pytest
from core.iam.models import AuditEvent, ExecutionSession
from sqlalchemy import event

from tests.test_execute_session_replay_513 import (
    _body,
    _make_stack,
    _relay_patched,
    _seed_execution_session,
)

EXPIRY_OUTCOME = "refused_new_work_past_expiry"
RULED_PHRASE = "new work refused past expiry"


def _fields(row):
    return json.loads(row.fields) if isinstance(row.fields, str) else (row.fields or {})


def _expiry_refusals(session):
    """The rows this leg adds, found by OUTCOME and not by count of all rejections.

    ``command_rejected`` is shared with the #586 credential arms and the #424 injection
    lane, so a bare count of that event type would credit this leg with another arm's
    row; and the instrument is proven live by the paired-positive cell below, which
    asserts zero rows for a session that was NOT expired.
    """
    return [
        e
        for e in session.query(AuditEvent).all()
        if e.event_type == "command_rejected" and _fields(e).get("outcome") == EXPIRY_OUTCOME
    ]


@contextmanager
def _naive_rows():
    """Force ``ExecutionSession`` datetimes back to naive after any other loader.

    A second ``load`` listener, registered after the 513 re-stamper, so it runs after
    it and wins: the route then reads exactly what a naive-returning engine returns.
    Without this the cell would depend on which test file pytest happened to collect
    first, and a control that works only when its callers behave is not a control.
    """

    def _strip(obj, *args):
        for field in ("created_at", "expires_at", "completed_at"):
            value = getattr(obj, field, None)
            if value is not None and value.tzinfo is not None:
                setattr(obj, field, value.replace(tzinfo=None))

    event.listen(ExecutionSession, "load", _strip)
    try:
        yield
    finally:
        event.remove(ExecutionSession, "load", _strip)


@contextmanager
def _door(tmp_path, sid, **session_kwargs):
    """The real door with one seeded work-session and a counting fake relay."""

    def seed(s):
        _seed_execution_session(s, sid, **session_kwargs)

    client, SessionLocal, engine, relay = _make_stack(tmp_path, f"pb367-{sid}.db", seed)
    try:
        with _relay_patched(relay):
            yield client, SessionLocal, relay
    finally:
        engine.dispose()


def _post(client, sid):
    return client.post("/api/v1/executors/exec-1/execute", json=_body(sid))


class TestExpiredSessionRefusesNewWork:
    """The refusal half: past expiry, no new work starts and the trail says why."""

    def test_expired_session_is_refused_and_the_relay_never_runs(self, tmp_path):
        with _door(tmp_path, "sess-expired", expires_in_min=-1) as (client, _SL, relay):
            resp = _post(client, "sess-expired")
        assert resp.status_code == 403, resp.text
        assert RULED_PHRASE in resp.json()["detail"].lower(), resp.text
        assert relay.post.await_count == 0, "the relay ran on an expired session — new work started"

    def test_refusal_is_audited_with_its_own_outcome(self, tmp_path):
        """The ledger names the cause without the reason text being parsed by hand."""
        with _door(tmp_path, "sess-audit", expires_in_min=-1) as (client, SessionLocal, relay):
            resp = _post(client, "sess-audit")
            assert resp.status_code == 403
            with SessionLocal() as s:
                rows = _expiry_refusals(s)
                assert len(rows) == 1, rows
                fields = _fields(rows[0])
                assert fields["session_id"] == "sess-audit"
                assert fields["executor_id"] == "exec-1"
                assert RULED_PHRASE in fields["reason"], fields
                assert rows[0].user_id == "test-user"
                # value-free by construction: no command text on a refusal row
                assert "command" not in fields, fields
        assert relay.post.await_count == 0

    def test_refusal_does_not_burn_the_single_use_session(self, tmp_path):
        """The refusal sits BEFORE the #513 claim: the marker stays free.

        A refusal that stamped ``completed_at`` would consume the caller's one-shot
        session for a command that never ran, turning a refusal into a dead end.
        """
        with _door(tmp_path, "sess-marker", expires_in_min=-1) as (client, SessionLocal, relay):
            resp = _post(client, "sess-marker")
            assert resp.status_code == 403
            with SessionLocal() as s:
                row = s.query(ExecutionSession).filter(ExecutionSession.id == "sess-marker").one()
                assert row.completed_at is None, "the refusal claimed the session"
        assert relay.post.await_count == 0

    def test_naive_expiry_row_refuses_instead_of_raising(self, tmp_path):
        """SQLite's naive read gets the same 403 an aware read gets — never a 500.

        The inner assertion proves the instrument: the row really is naive on the way
        into the route, so this cell would fail with TypeError at the pre-change face.
        """
        with _naive_rows(), _door(tmp_path, "sess-naive", expires_in_min=-1) as (client, SessionLocal, relay):
            with SessionLocal() as s:
                probe = s.query(ExecutionSession).filter(ExecutionSession.id == "sess-naive").one()
                assert probe.expires_at.tzinfo is None, "the naive face was not exercised"
            resp = _post(client, "sess-naive")
            assert resp.status_code == 403, resp.text
            assert RULED_PHRASE in resp.json()["detail"].lower(), resp.text
        assert relay.post.await_count == 0

    def test_refusal_quotes_the_expiry_it_refused_on(self, tmp_path):
        """The detail names the timestamp it refused on, so an operator can tell an
        expired session from a broken one without a second query (the (c) §2 honesty
        clause: expiry is a routine event and the answer has to be legible).
        """
        with _door(tmp_path, "sess-quote", expires_in_min=-1) as (client, SessionLocal, relay):
            with SessionLocal() as s:
                probe = s.query(ExecutionSession).filter(ExecutionSession.id == "sess-quote").one().expires_at
            resp = _post(client, "sess-quote")
            assert resp.status_code == 403, resp.text
            assert probe.isoformat() in resp.json()["detail"], resp.text
        assert relay.post.await_count == 0


class TestUnexpiredWorkStillPasses:
    """The paired negatives: what must NOT change, and what must not leak."""

    def test_live_session_still_relays_and_records_no_refusal(self, tmp_path):
        """Paired positive for both the refusal and the audit instrument above."""
        with _door(tmp_path, "sess-live", expires_in_min=5) as (client, SessionLocal, relay):
            resp = _post(client, "sess-live")
            assert resp.status_code == 200, resp.text
            with SessionLocal() as s:
                assert _expiry_refusals(s) == [], "a refusal was recorded for a live session"
        assert relay.post.await_count == 1, "the live session did not reach the relay"

    def test_foreign_session_still_gets_the_ownership_refusal_and_no_expiry_detail(self, tmp_path):
        """An expired session belonging to someone else does not report its expiry.

        The refusal was placed after the ownership and binding checks precisely so it
        can never describe a session the caller does not own; this pins that ordering.
        """
        with _door(tmp_path, "sess-other", expires_in_min=-1, user_id="another-user") as (client, _SL, relay):
            resp = _post(client, "sess-other")
        assert resp.status_code == 403, resp.text
        detail = resp.json()["detail"].lower()
        assert detail == "session does not belong to user", detail
        assert RULED_PHRASE not in detail, "the expiry answer leaked for a foreign session"
        assert relay.post.await_count == 0

    def test_reader_route_is_untouched_by_the_door_check(self, tmp_path):
        """A reader with an expired work-session in the table still reads the fleet."""
        with _door(tmp_path, "sess-read", expires_in_min=-1) as (client, _SL, _relay):
            resp = client.get("/api/v1/executors")
        assert resp.status_code == 200, resp.text
        assert len(resp.json()["executors"]) == 1

    def test_session_create_still_starts_a_new_session_past_an_expired_one(self, tmp_path):
        """The OTHER admission route is unchanged: past expiry, the caller mints a new
        work-session and that act still succeeds — the refusal is per-session, not a
        ban on the caller."""
        with _door(tmp_path, "sess-create", expires_in_min=-1) as (client, SessionLocal, relay):
            client.app.state.core = MagicMock()  # the secret resolver is not this door
            resp = client.post("/api/v1/executors/sessions", json={"executor_id": "exec-1", "secret_keys": []})
            assert resp.status_code == 201, resp.text
            new_sid = resp.json()["session_id"]
            assert new_sid != "sess-create"
            with SessionLocal() as s:
                fresh = s.query(ExecutionSession).filter(ExecutionSession.id == new_sid).one()
                assert fresh.expires_at is not None
        assert relay.post.await_count == 0


@pytest.mark.parametrize("outcome", ["refused_executor_credential", EXPIRY_OUTCOME])
def test_refusal_audit_labels_the_two_arms_apart(outcome):
    """The shared writer keeps the arms distinguishable without a second writer.

    ``_record_relay_refusal_audit`` grew an ``outcome`` argument so the #586 credential
    arms and this expiry arm land on one event type with different labels. The default
    is the #586 value, which is what the first parameterization pins.
    """
    from server.routes.executors import _record_relay_refusal_audit

    request = MagicMock()
    written = []
    session = MagicMock()
    session.add.side_effect = lambda obj: written.append(obj)
    request.app.state.backend.get_session.return_value = session

    _record_relay_refusal_audit(request, "s1", "e1", {"user_id": "u1"}, "because", outcome=outcome)

    assert len(written) == 1
    assert json.loads(written[0].fields)["outcome"] == outcome
    session.commit.assert_called_once()
