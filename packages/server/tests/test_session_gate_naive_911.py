# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#911 paired negative at the middleware: a SQLite-face naive session row
crosses ``_validate_token`` without a 500 — unexpired admitted, expired
refused.

The mechanism, re-derived at this face: ``SessionMiddleware._validate_token``
queries the raw session row and hands it to ``SessionManager.check_expiry``,
whose aware-now comparisons raise TypeError on the naive datetimes SQLite
reads back (the model's ``timezone=True`` is a PG-only flag). The fix
normalizes naive rows to aware UTC in place inside ``check_expiry``; this
cell pins the REQUEST-path verdicts that the ticket's AC2 names.

Real SQLite end to end (house harness: test_dual_expiry_clocks_458.py's
bearer face, but with a real db instead of a mocked one): the row the
middleware reads IS the row SQLite returned, naive. ``raise_server_exceptions=
False`` makes any surviving TypeError a 500 response instead of a raised
error, so the admitted cell proves "no 500" by its 200, and the refused cell
proves the gate still refuses by its 401 — the check is not weakened to pass.
"""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import patch

from core.iam.models import Base, User
from core.iam.models import Session as SessionModel
from core.iam.session_manager import SessionConfig, SessionManager
from core.iam.token_hash import hash_token
from fastapi import FastAPI
from server.middleware.auth import SessionMiddleware
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from starlette.testclient import TestClient

SESSION_TIMEOUT = 900
ACCESS_TOKEN_TTL = 300
MAX_SESSION_DURATION = 14400  # 4 h — the shipped default


def _config():
    return SimpleNamespace(
        session=SimpleNamespace(
            session_timeout=SESSION_TIMEOUT,
            access_token_ttl=ACCESS_TOKEN_TTL,
            max_session_duration=MAX_SESSION_DURATION,
        ),
        admin_mtls=SimpleNamespace(enabled=False),
    )


class _Backend:
    """Minimal backend double: get_session hands out THIS session, so the
    middleware reads the same real SQLite rows the test wrote."""

    def __init__(self, db):
        self._db = db

    def get_session(self):
        return self._db


def _make_app(db):
    app = FastAPI()
    app.add_middleware(SessionMiddleware)
    app.state.config = _config()
    app.state.backend = _Backend(db)

    @app.get("/api/v1/protected")
    def protected():
        return {"ok": True}

    client = TestClient(app, raise_server_exceptions=False)
    return client


def _issue(db, *, expires_delta, created_delta=None):
    """Issue a real session on the SQLite face, then force the row's clocks.

    Returns the access token. The row is committed and expired from the
    identity map so the middleware's query reads it back FRESH from SQLite —
    the naive face the ticket describes.
    """
    db.add(User(user_id="u-911", status="active"))
    db.commit()
    manager = SessionManager(db, SessionConfig())
    session, token = manager.create_session("u-911")
    now = datetime.now(UTC)
    session.expires_at = now + expires_delta
    if created_delta is not None:
        session.created_at = now + created_delta
    db.commit()
    db.expire_all()
    row = db.query(SessionModel).filter(SessionModel.token_hash == hash_token(token.token)).one()
    assert row.created_at.tzinfo is None and row.expires_at.tzinfo is None, "expected naive face"
    return token.token


def _new_db():
    """A real in-memory SQLite engine + session, FK pragma on (house shape:
    test_secret_delete_fk.py, the #634 interlock)."""
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _rec):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine)()


def test_naive_unexpired_row_admitted_without_500():
    """The paired negative, positive half: an unexpired naive row is
    ADMITTED — a 200, not the TypeError-into-500 the ticket describes."""
    engine, db = _new_db()
    try:
        token = _issue(db, expires_delta=timedelta(minutes=15))
        client = _make_app(db)
        with patch("core.iam.role_manager.RoleManager") as mock_rm:
            mock_rm.return_value.get_user_roles.return_value = []
            resp = client.get("/api/v1/protected", headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == 200, f"session gate refused an unexpired row: {resp.status_code}"
    finally:
        db.close()
        engine.dispose()


def test_naive_expired_row_refused_without_500():
    """The paired negative, negative half: an idle-expired naive row is
    still REFUSED — a 401, the gate is not weakened to pass."""
    engine, db = _new_db()
    try:
        token = _issue(db, expires_delta=timedelta(hours=-1))
        client = _make_app(db)
        with patch("core.iam.role_manager.RoleManager") as mock_rm:
            mock_rm.return_value.get_user_roles.return_value = []
            resp = client.get("/api/v1/protected", headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == 401, f"session gate ADMITTED an expired row: {resp.status_code}"
    finally:
        db.close()
        engine.dispose()
