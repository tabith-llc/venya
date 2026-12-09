# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#671 — enrollment-token ids carry their plane, and the revoke route reaches both.

The two IAM token planes (`EnrollmentToken`, `ExecutorEnrollmentToken`) number their rows
independently, so a bare integer named two rows and `admin_revoke_token` acted on the user
plane alone: an executor enrollment token had no by-id admin surface at all and simply
expired at its TTL. R-3329 rules the cure — public ids become `<plane>:<integer>` with plane
in {`user`, `exec`}, parsed at the API boundary only, no column and no migration.

Real SQLite throughout, because every claim here is about what a row holds afterwards. A
mock session answers whatever the test told it to and would never show a state that did not
move, and the whole defect was a row that was never reached.

Cells:
- the paired negatives the row requires: a bare integer is refused with 400 and touches no
  row; an unknown plane tag is refused; a tag with no positive row id is refused;
- the exec plane revokes a live row and a second read shows it revoked — the surface that
  did not exist before this change;
- the state rules on both planes: a row that cannot be revoked answers `revoked: false`
  with 200, never an error and never a silent true;
- the cross-plane control: the SAME integer on both planes names two different rows, and
  revoking one leaves the other alone — the defect this row exists for, in one cell;
- the audit row records the tagged id, because a bare integer in an audit row no longer says
  which plane was acted on.
"""

import json
from datetime import UTC, datetime, timedelta

import pytest
from core.iam.models import AuditEvent, Base, EnrollmentToken, ExecutorEnrollmentToken, User
from fastapi import FastAPI
from server.dependencies import get_current_user
from server.routes import admin as admin_routes
from server.routes.admin import require_admin
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from starlette.testclient import TestClient

REVOKE_PATH = "/api/v1/admin/enrollment-tokens/{token_id}"
TEST_USER = {"user_id": "admin-671", "roles": ["admin"], "caller": "human"}


def _build(tmp_path):
    """Real SQLite + the real admin router, admin auth overridden."""
    engine = create_engine(f"sqlite:///{tmp_path / 'plane671.db'}")

    # #634: SQLite declares every constraint and enforces none until a connection asks.
    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _rec):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine)

    app = FastAPI()
    backend = _Backend(SessionLocal)
    app.state.backend = backend
    app.include_router(admin_routes.router, prefix="/api/v1")
    app.dependency_overrides[get_current_user] = lambda: TEST_USER
    app.dependency_overrides[require_admin] = lambda: TEST_USER
    return SessionLocal, TestClient(app, raise_server_exceptions=False)


class _Backend:
    """The one thing the route asks app.state for: a session."""

    def __init__(self, session_factory):
        self._factory = session_factory

    def get_session(self):
        return self._factory()


def _seed_user_token(SessionLocal, *, token_id=None, state="created", user_id="someone-671"):
    s = SessionLocal()
    s.add(User(user_id=user_id, status="active", auth_mode="security-key"))
    s.flush()
    s.add(
        EnrollmentToken(
            id=token_id,
            user_id=user_id,
            token_hash=f"hash-{user_id}-{token_id}",
            binding_hash="",
            state=state,
            expires_at=datetime.now(UTC) + timedelta(minutes=10),
        )
    )
    s.commit()
    row_id = token_id if token_id is not None else 1
    s.close()
    return row_id


def _seed_exec_token(SessionLocal, *, token_id=None, state="created", executor_id="exec-671"):
    s = SessionLocal()
    s.add(
        ExecutorEnrollmentToken(
            id=token_id,
            executor_id=executor_id,
            token_hash=f"exec-hash-{executor_id}-{token_id}",
            state=state,
            created_by="admin-671",
            expires_at=datetime.now(UTC) + timedelta(minutes=10),
        )
    )
    s.commit()
    row_id = token_id if token_id is not None else 1
    s.close()
    return row_id


def _state_of(SessionLocal, model, row_id):
    s = SessionLocal()
    try:
        row = s.query(model).filter(model.id == row_id).first()
        return None if row is None else row.state
    finally:
        s.close()


def _revoke(client, token_id):
    return client.delete(REVOKE_PATH.format(token_id=token_id))


class TestTheBoundaryRefusesWhatItCannotRoute:
    """The paired negatives: an id the boundary cannot route is refused, and touches nothing."""

    def test_a_bare_integer_is_refused_and_no_row_moves(self, tmp_path):
        """The old form. It named two rows, so it is refused rather than guessed at."""
        SessionLocal, client = _build(tmp_path)
        _seed_user_token(SessionLocal, token_id=5)

        resp = _revoke(client, "5")

        assert resp.status_code == 400, resp.text
        assert "plane-tagged" in resp.json()["detail"]
        # The paired half: a refusal that also revoked would be worse than the old guess.
        assert _state_of(SessionLocal, EnrollmentToken, 5) == "created"

    def test_an_unknown_plane_tag_is_refused(self, tmp_path):
        SessionLocal, client = _build(tmp_path)
        _seed_exec_token(SessionLocal, token_id=1)

        resp = _revoke(client, "foo:1")

        assert resp.status_code == 400, resp.text
        assert "foo" in resp.json()["detail"]
        assert _state_of(SessionLocal, ExecutorEnrollmentToken, 1) == "created"

    @pytest.mark.parametrize("tag", ["user:", "exec:", "user:x", "user:0", "user:-1"])
    def test_a_tag_with_no_positive_row_id_is_refused(self, tmp_path, tag):
        _, client = _build(tmp_path)

        resp = _revoke(client, tag)

        assert resp.status_code == 400, f"{tag} -> {resp.status_code} {resp.text}"


class TestBothPlanesRevoke:
    """The exec plane is revocable now; the user plane keeps its rules."""

    def test_a_live_user_row_revokes_and_echoes_the_tag(self, tmp_path):
        SessionLocal, client = _build(tmp_path)
        row_id = _seed_user_token(SessionLocal, token_id=7)

        resp = _revoke(client, f"user:{row_id}")

        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["revoked"] is True
        assert body["token_id"] == f"user:{row_id}"
        assert _state_of(SessionLocal, EnrollmentToken, row_id) == "revoked"

    def test_a_live_exec_row_revokes_and_a_second_read_shows_it(self, tmp_path):
        """The surface that did not exist: an executor token could not be revoked at all."""
        SessionLocal, client = _build(tmp_path)
        row_id = _seed_exec_token(SessionLocal, token_id=3)

        resp = _revoke(client, f"exec:{row_id}")

        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["revoked"] is True
        assert body["token_id"] == f"exec:{row_id}"
        # The second read is the claim: the row itself moved, not just the response.
        assert _state_of(SessionLocal, ExecutorEnrollmentToken, row_id) == "revoked"

    def test_the_same_integer_on_both_planes_names_different_rows(self, tmp_path):
        """The defect in one cell: revoking the exec row leaves the user row alone."""
        SessionLocal, client = _build(tmp_path)
        user_row = _seed_user_token(SessionLocal, token_id=1)
        exec_row = _seed_exec_token(SessionLocal, token_id=1)

        resp = _revoke(client, f"exec:{exec_row}")

        assert resp.status_code == 200, resp.text
        assert resp.json()["revoked"] is True
        assert _state_of(SessionLocal, ExecutorEnrollmentToken, exec_row) == "revoked"
        assert _state_of(SessionLocal, EnrollmentToken, user_row) == "created"

    @pytest.mark.parametrize(
        ("plane", "state"),
        [("user", "completed"), ("user", "revoked"), ("exec", "consumed"), ("exec", "revoked")],
    )
    def test_a_row_that_cannot_be_revoked_answers_false_with_200(self, tmp_path, plane, state):
        """Never an error, never a silent true: the row's own state decides."""
        SessionLocal, client = _build(tmp_path)
        if plane == "user":
            row_id = _seed_user_token(SessionLocal, token_id=11, state=state)
        else:
            row_id = _seed_exec_token(SessionLocal, token_id=11, state=state)

        resp = _revoke(client, f"{plane}:{row_id}")

        assert resp.status_code == 200, resp.text
        assert resp.json()["revoked"] is False
        model = EnrollmentToken if plane == "user" else ExecutorEnrollmentToken
        assert _state_of(SessionLocal, model, row_id) == state

    def test_an_unknown_row_answers_false_with_200_on_either_plane(self, tmp_path):
        _, client = _build(tmp_path)

        for tag in ("user:4242", "exec:4242"):
            resp = _revoke(client, tag)
            assert resp.status_code == 200, resp.text
            assert resp.json()["revoked"] is False
            assert resp.json()["token_id"] == tag


class TestTheRecordSaysWhichPlane:
    """AC4: the audit row carries the tagged id."""

    def test_the_audit_row_records_the_tagged_id(self, tmp_path):
        SessionLocal, client = _build(tmp_path)
        row_id = _seed_exec_token(SessionLocal, token_id=9)

        resp = _revoke(client, f"exec:{row_id}")

        assert resp.status_code == 200, resp.text
        s = SessionLocal()
        try:
            row = (
                s.query(AuditEvent)
                .filter(AuditEvent.event_type == "enrollment_token_revoked")
                .order_by(AuditEvent.id.desc())
                .first()
            )
        finally:
            s.close()
        assert row is not None, "the revoke wrote no lifecycle audit row"
        fields = json.loads(row.fields)
        assert fields["token_id"] == f"exec:{row_id}"
        assert fields["revoked"] is True
