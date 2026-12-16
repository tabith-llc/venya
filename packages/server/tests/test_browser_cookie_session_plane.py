# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#341: the browser cookie plane rides the configured session timeout.

Cells: the cookie helper honors a stacked session_timeout (no hardcoded 300);
the middleware re-issues Set-Cookie when it slides the session row; the
browser refresh route is middleware-public and self-gated handler-side; bearer
clients are untouched (paired negatives).
"""

import inspect
import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from core.iam.token_hash import hash_token
from fastapi import FastAPI
from server.middleware.auth import SessionMiddleware
from server.routes import auth_browser
from starlette.responses import Response
from starlette.testclient import TestClient


def test_set_session_cookie_follows_configured_timeout():
    response = Response()
    auth_browser._set_session_cookie(response, "tok-abc", 1234)
    header = response.headers["set-cookie"]
    assert "venya_access_token=tok-abc" in header
    assert "Max-Age=1234" in header


def test_login_and_refresh_handlers_pass_configured_timeout():
    src = inspect.getsource(auth_browser)
    assert "_set_session_cookie(response, access_token.token, sc.session_timeout)" in src
    assert "_set_session_cookie(response, new_token.token, sc.session_timeout)" in src
    # The hardcoded constant is gone.
    assert "COOKIE_MAX_AGE" not in src


def _make_app_and_client(session, session_timeout=1234, cookie=True):
    app = FastAPI()
    app.add_middleware(SessionMiddleware)
    app.state.config = SimpleNamespace(
        session=SimpleNamespace(
            session_timeout=session_timeout,
            access_token_ttl=300,
            max_session_duration=14400,
        ),
        admin_mtls=SimpleNamespace(enabled=False),
    )

    @app.get("/api/v1/protected")
    def protected():
        return {"ok": True}

    db = MagicMock()

    def query_side_effect(model):
        q = MagicMock()
        q.filter.return_value.first.return_value = session
        return q

    db.query.side_effect = query_side_effect
    backend = MagicMock()
    backend.get_session.return_value = db
    app.state.backend = backend

    client = TestClient(app, raise_server_exceptions=False)
    if cookie:
        client.cookies.set(auth_browser.COOKIE_NAME, "tok-abc")
    else:
        client.headers.update({"Authorization": "Bearer tok-abc"})
    return app, client


def _sliding_session():
    # Nearing expiry (<5 min left) — the middleware's own extension trigger.
    return SimpleNamespace(
        id=1,
        user_id="user1",
        expires_at=datetime.now(UTC) + timedelta(seconds=60),
        user=SimpleNamespace(user_id="user1", status="active"),
        access_token_jti="jti-1",
        # #342 gate: fresh persisted bearer expiry (future).
        access_token_expires_at=datetime.now(UTC) + timedelta(minutes=5),
    )


def test_sliding_extension_reissues_cookie():
    session = _sliding_session()
    _, client = _make_app_and_client(session)
    with patch("core.iam.session_manager.SessionManager") as mock_sm, patch(
        "core.iam.role_manager.RoleManager"
    ) as mock_rm:
        mock_sm.return_value.check_expiry.return_value = True
        mock_rm.return_value.get_user_roles.return_value = []
        resp = client.get("/api/v1/protected")
    assert resp.status_code == 200
    set_cookie = resp.headers.get("set-cookie", "")
    assert "venya_access_token=tok-abc" in set_cookie, f"no re-issued cookie; headers={dict(resp.headers)}"
    assert "Max-Age=1234" in set_cookie


def test_bearer_extension_does_not_set_cookie():
    # Paired negative: same sliding extension, bearer plane — no cookie header.
    session = _sliding_session()
    _, client = _make_app_and_client(session, cookie=False)
    with patch("core.iam.session_manager.SessionManager") as mock_sm, patch(
        "core.iam.role_manager.RoleManager"
    ) as mock_rm:
        mock_sm.return_value.check_expiry.return_value = True
        mock_rm.return_value.get_user_roles.return_value = []
        resp = client.get("/api/v1/protected")
    assert resp.status_code == 200
    assert "set-cookie" not in resp.headers


def test_browser_refresh_is_public_and_bearer_refresh_unchanged():
    # Exact registered path: prefix "/api/v1" + decorator "/auth/refresh/browser".
    assert "/api/v1/auth/refresh/browser" in SessionMiddleware.PUBLIC_PATHS
    # Paired negative: the bearer twin's membership is unchanged.
    assert "/api/v1/auth/refresh" in SessionMiddleware.PUBLIC_PATHS


def test_browser_refresh_handler_self_gates_without_cookie():
    src = inspect.getsource(auth_browser.browser_refresh)
    assert "session_model is None" in src
    assert "Invalid or expired session" in src
    # #526: the self-gate is the HARD-CAP window (bearer-tier Option A), not
    # the shared get_current_session idle check — the promise in the
    # middleware's PUBLIC_PATHS note is now actually implemented here.
    assert "check_refresh_window" in src
    assert "Depends(get_current_session)" not in src


# ---------------------------------------------------------------------------
# #526 browser-refresh-unreachable-for-idle-expired-session — the cookie
# refresh must revive idle-expired rows inside the hard cap (bearer-tier
# Option A parity), and still 401 past the cap.


def _idle_expired_row():
    """created 1h ago (< 4h cap), idle-past the 900s session_timeout —
    exactly the kind of row this endpoint exists to revive."""
    now = datetime.now(UTC)
    return SimpleNamespace(
        id=21,
        user_id="u1",
        user=SimpleNamespace(user_id="u1", status="active"),
        created_at=now - timedelta(hours=1),
        expires_at=now - timedelta(minutes=10),
        token_hash=hash_token("tok-idle"),
        access_token_jti="jti-idle",
        access_token_expires_at=now - timedelta(minutes=10),
    )


def _row_db(row):
    """A mocked session shaped to the queries the shipped code actually makes:
    Session-family lookups read the fixture row, the atomic rotation claim
    (#920 H6 — .update over the OLD token's hash, rowcount-checked) reports
    exactly one matching row, and an AgentCredential lookup finds nothing —
    the presented token here is a session cookie, never an agent credential."""
    from core.iam.models import AgentCredential

    db = MagicMock()

    def query_side_effect(model):
        q = MagicMock()
        if model is AgentCredential:
            q.filter.return_value.first.return_value = None
        else:
            q.filter.return_value.first.return_value = row
            q.filter.return_value.update.return_value = 1
        return q

    db.query.side_effect = query_side_effect
    return db


def _refresh_app(row):
    app = FastAPI()
    app.state.config = SimpleNamespace(
        session=SimpleNamespace(session_timeout=900, access_token_ttl=300, max_session_duration=14400),
        admin_mtls=SimpleNamespace(enabled=False),
    )
    db = _row_db(row)
    backend = MagicMock()
    backend.get_session.return_value = db
    app.state.backend = backend
    app.include_router(auth_browser.router, prefix="/api/v1")
    client = TestClient(app, raise_server_exceptions=False)
    client.cookies.set(auth_browser.COOKIE_NAME, "tok-idle")
    return app, client, db


def test_idle_expired_cookie_refresh_revives_same_row():
    """#526 AC1 PAIRED POSITIVE, RED at HEAD: inside the hard cap but past
    the idle timeout, /auth/refresh/browser must 200 — new cookie written,
    expires_at slid forward, and the SAME session row rotated in place (no
    new Session row minted). At HEAD get_current_session's idle check
    401'd exactly this shape."""
    row = _idle_expired_row()
    _, client, db = _refresh_app(row)
    resp = client.post("/api/v1/auth/refresh/browser")
    assert resp.status_code == 200, resp.text
    set_cookie = resp.headers.get("set-cookie", "")
    assert auth_browser.COOKIE_NAME in set_cookie
    assert row.token_hash != hash_token("tok-idle")  # rotated
    # #920 H3: the cookie rides the NEW plaintext; the row carries its hash.
    new_cookie = set_cookie.split("venya_access_token=", 1)[1].split(";")[0]
    assert row.token_hash == hash_token(new_cookie)
    assert row.expires_at > datetime.now(UTC)  # slid forward
    assert row.id == 21  # same row
    # No new session minted: db.add is never handed a fresh Session row.
    from core.iam.models import Session as SessionModel

    added = [c.args[0] for c in db.add.call_args_list if c.args and isinstance(c.args[0], SessionModel)]
    assert not added
    db.commit.assert_called()


def test_past_hard_cap_cookie_refresh_401_uniform():
    """#526 AC2/AC5 PAIRED NEGATIVE: created beyond max_session_duration —
    refresh dies, re-auth (FIDO2) required. 401 in the uniform expired
    shape, NO cookie written, row untouched."""
    now = datetime.now(UTC)
    row = _idle_expired_row()
    row.created_at = now - timedelta(hours=5)  # past the 4h cap
    row.expires_at = now + timedelta(minutes=5)  # even a live idle clock must not save it
    _, client, db = _refresh_app(row)
    resp = client.post("/api/v1/auth/refresh/browser")
    assert resp.status_code == 401
    assert resp.json()["detail"] == "Invalid or expired session"
    assert "set-cookie" not in resp.headers
    assert row.token_hash == hash_token("tok-idle")  # not rotated
    db.commit.assert_not_called()


def test_garbage_cookie_refresh_401():
    """Unknown token -> None row -> the uniform 401 (not a 500)."""
    _, client, _ = _refresh_app(None)
    resp = client.post("/api/v1/auth/refresh/browser")
    assert resp.status_code == 401
    assert resp.json()["detail"] == "Invalid or expired session"


def test_no_cookie_refresh_401():
    _, client, _ = _refresh_app(_idle_expired_row())
    client.cookies.clear()
    resp = client.post("/api/v1/auth/refresh/browser")
    assert resp.status_code == 401


def test_active_live_cookie_refresh_still_works():
    """Positive retained: the ordinary (not idle-expired) cookie refresh keeps
    working through the same dedicated path."""
    row = _idle_expired_row()
    row.expires_at = datetime.now(UTC) + timedelta(minutes=10)
    _, client, _ = _refresh_app(row)
    resp = client.post("/api/v1/auth/refresh/browser")
    assert resp.status_code == 200
    assert "set-cookie" in resp.headers


def test_get_current_session_idle_check_untouched():
    """#526 AC4 scope pin: the shared dependency keeps its strict idle
    rejection (other handlers riding it must not widen). Verified against a
    row that is idle-expired but inside the hard cap."""
    from fastapi import FastAPI as _FastAPI
    from server.dependencies import get_current_session

    app = _FastAPI()
    app.state.config = SimpleNamespace(
        session=SimpleNamespace(session_timeout=900, access_token_ttl=300, max_session_duration=14400),
        clock_skew=SimpleNamespace(token_tolerance_seconds=60),
    )
    db = MagicMock()
    db.query.return_value.filter.return_value.first.return_value = _idle_expired_row()
    request = SimpleNamespace(app=app, cookies={auth_browser.COOKIE_NAME: "tok-idle"})
    assert get_current_session(request, db) is None


# ---------------------------------------------------------------------------
# #523 browser-logout-skips-revoke-when-idle-expired


def _expired_row():
    """Idle-expired (session_timeout 900s, expires_at 10 min past) but inside
    the 4h hard cap — exactly the row check_refresh_window keeps revivable."""
    now = datetime.now(UTC)
    return SimpleNamespace(
        id=7,
        user_id="u1",
        created_at=now - timedelta(hours=1),
        expires_at=now - timedelta(minutes=10),
        token_hash=hash_token("tok-idle"),
        access_token_jti="jti-idle",
        user=SimpleNamespace(user_id="u1", status="active"),
    )


def _logout_app(row):
    app = FastAPI()
    app.state.config = SimpleNamespace(
        session=SimpleNamespace(session_timeout=900, access_token_ttl=300, max_session_duration=14400),
        admin_mtls=SimpleNamespace(enabled=False),
    )
    db = MagicMock()
    db.query.return_value.filter.return_value.first.return_value = row
    backend = MagicMock()
    backend.get_session.return_value = db
    app.state.backend = backend
    app.include_router(auth_browser.router, prefix="/api/v1")
    client = TestClient(app, raise_server_exceptions=False)
    client.cookies.set(auth_browser.COOKIE_NAME, "tok-idle")
    return app, client, db


def _fields(event):
    return json.loads(event.fields) if isinstance(event.fields, str) else event.fields


def _audit_rows(db):
    from core.iam.models import AuditEvent

    return [c.args[0] for c in db.add.call_args_list if c.args and isinstance(c.args[0], AuditEvent)]


def test_idle_expired_logout_revokes_the_row():
    """#523 PAIRED NEGATIVE, RED at HEAD: a cookie whose session is
    idle-expired-but-inside-the-hard-cap logs out -> the DB row is revoked
    (deleted), not merely cookie-cleared. At HEAD the validator's None result
    took an early return and revoke was never reached."""
    row = _expired_row()
    _, client, db = _logout_app(row)
    resp = client.post("/api/v1/auth/logout/browser")
    assert resp.status_code == 200
    set_cookie = resp.headers.get("set-cookie", "")
    assert "Max-Age=0" in set_cookie  # cookie still cleared
    db.delete.assert_called_once_with(row)  # the row itself revoked
    ended = [e for e in _audit_rows(db) if e.event_type == "session_ended"]
    assert len(ended) == 1
    assert ended[0].user_id == "u1"
    fields = _fields(ended[0])
    assert fields["revoked"] is True
    # AC4: the operator-readable distinction from a live-session logout.
    assert fields["session_expired"] is True
    assert fields["mode"] == "browser"


def test_garbage_token_logout_is_clean_200_no_exception():
    """#523 AC2 paired shape: a cookie holding an unknown/garbage token has
    nothing to revoke — still a clean 200, cookie cleared, NO audit row (so
    the negative case does not become a 500 or a fake logout event)."""
    _, client, db = _logout_app(None)
    resp = client.post("/api/v1/auth/logout/browser")
    assert resp.status_code == 200
    assert "Max-Age=0" in resp.headers.get("set-cookie", "")
    db.delete.assert_not_called()
    assert not _audit_rows(db)


def test_expired_logout_revoke_failure_is_fail_closed():
    """The ruling 2026-10-01 fail-closed shape carries to the revoked-row
    half of #523: if the revoke raises, the logout refuses to claim success
    (503, revoked=False row, cookie kept as the retry handle)."""
    row = _expired_row()
    _, client, db = _logout_app(row)
    db.delete.side_effect = RuntimeError("db down")
    resp = client.post("/api/v1/auth/logout/browser")
    assert resp.status_code == 503
    body = resp.json()
    assert body["revoked"] is False
    set_cookie = resp.headers.get("set-cookie", "")
    assert f"{auth_browser.COOKIE_NAME}=" not in set_cookie
    ended = [e for e in _audit_rows(db) if e.event_type == "session_ended"]
    assert len(ended) == 1
    assert _fields(ended[0])["revoked"] is False


def test_no_cookie_logout_still_clean_200():
    """Paired negative retained: no cookie at all — the early path is
    unchanged (200 + cookie-clear directive, nothing touched in the DB)."""
    _, client, db = _logout_app(_expired_row())
    client.cookies.clear()
    resp = client.post("/api/v1/auth/logout/browser")
    assert resp.status_code == 200
    db.delete.assert_not_called()
    assert not _audit_rows(db)
