# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#458: two expiry clocks on one session row — the browser plane refreshes.

The ticket's mechanism, re-derived at this face: the bearer gate (middleware
``_validate_token``, the #342 read of ``access_token_expires_at``) and the
browser gate (``_get_session_from_cookie`` -> ``check_expiry``) ride ONE
cookie, and the bearer gate carries a second clock the browser gate does not.
Nothing in the shipped browser used to call ``/api/v1/auth/refresh/browser``
(``grep -rn refresh static/`` returned zero at the ticket face; it still
returned zero before this changeset), so an active session was condemned a
few minutes after login while ``/auth/me`` kept returning the user.

The design choice is the one the ticket rules (direction recorded 2026-10-07):
REFRESH — the browser plane renews its access token, with
retry-once/replay-once, single-flight, an honest hard-cap failure path, and
unchanged cookie flags. The sliding-clock option was refused by that ruling;
the UI-only option fails AC1 on its face. The server half already shipped
ahead of this changeset (the refresh route's own docstring names the missing
client: "that 401 is what triggers the client refresh path"); this branch
ships the client half (``static/js/session-refresh.js``) and pins both gates'
verdicts on one row. The first attempt at client wiring (a nav.js injection,
leg 2547) was dead code — nav.js returns at its publicPaths bail-out on the
only page that loads it, and that page is pre-session — so leg 2557 reverted
it and recorded the plane's reachability boundary in the module's own
shortcut marker: no served page has a live session for the plane to heal
until a session-carrying frontend ships.

Cells:
1. AC1 — one row inside the sliding window but past ``access_token_ttl``:
   the bearer gate 401s (the trigger the server's own comment names) while
   the browser gate calls it alive; the one refresh the shipped browser plane
   performs converges BOTH gates on ALIVE for the same row — the same verdict
   from both gates, in the direction the design settled on.
2. AC2 paired negative — a genuinely expired session (past the hard cap) is
   refused by the bearer gate, the browser gate, AND the refresh route, and
   ``refresh_token`` returns None: no healing path exists.
3. The refresh rotates the token on the SAME row and re-sets the cookie with
   unchanged flags (the ruling's cookie requirement, pinned).
4. The #524 status gate holds on the cookie plane: a disabled user inside the
   cap cannot refresh, the token does not rotate, and the denial is recorded.
5. The honest current state, pinned: the module records its own reachability
   boundary in the shortcut form and NO served page references it — the served
   set is three pre-session pages, so no page has a live session for the plane
   to heal. The cell reddens when that state changes, which is the lesson the
   string-presence pin could not teach: a pin cannot stay green over wiring
   that outruns the served surface.
"""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from core.iam.token_hash import hash_token
from fastapi import FastAPI
from server.middleware.auth import SessionMiddleware
from server.routes import auth_browser
from server.routes import static as static_routes
from starlette.testclient import TestClient

SESSION_TIMEOUT = 900
TOKEN = "tok-458"  # the plaintext the rows are built from; the door is presented it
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


def _row(*, created_hours_ago, idle_past_seconds, token_expiry_delta, token=TOKEN, status="active"):
    """One session row; every gate reads this same object."""
    now = datetime.now(UTC)
    return SimpleNamespace(
        id=458,
        user_id="u-458",
        created_at=now - timedelta(hours=created_hours_ago),
        expires_at=now + timedelta(seconds=idle_past_seconds * -1),
        token_hash=hash_token(token),
        access_token_jti="jti-458",
        access_token_expires_at=now + timedelta(seconds=token_expiry_delta),
        user=SimpleNamespace(user_id="u-458", status=status),
    )


def _backend(db):
    backend = MagicMock()
    backend.get_session.return_value = db
    return backend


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


def _bearer_app(row):
    """The bearer gate face: SessionMiddleware over a protected route, the
    REAL SessionManager (check_expiry, the #342 read, is_user_active) against
    a mocked db, RoleManager patched as the house harness does."""
    app = FastAPI()
    app.add_middleware(SessionMiddleware)
    app.state.config = _config()

    @app.get("/api/v1/protected")
    def protected():
        return {"ok": True}

    db = _row_db(row)
    app.state.backend = _backend(db)
    client = TestClient(app, raise_server_exceptions=False)
    client.cookies.set(auth_browser.COOKIE_NAME, TOKEN)
    return app, client


def _bearer_verdict(client):
    with patch("core.iam.role_manager.RoleManager") as mock_rm:
        mock_rm.return_value.get_user_roles.return_value = []
        return client.get("/api/v1/protected").status_code


def _browser_gate_verdict(row, token=None):
    """The browser gate face, driven directly: ``_get_session_from_cookie``
    against the same row the bearer face reads."""
    db = _row_db(row)
    request = SimpleNamespace(
        app=SimpleNamespace(state=SimpleNamespace(backend=_backend(db), config=_config())),
        cookies={auth_browser.COOKIE_NAME: token if token is not None else TOKEN},
    )
    with patch("core.iam.role_manager.RoleManager") as mock_rm:
        mock_rm.return_value.get_user_roles.return_value = []
        result = auth_browser._get_session_from_cookie(request)
    return result is not None


def _refresh_app(row):
    """The refresh route face: the shipped handler with the REAL
    SessionManager (hard-cap window, status gate, rotation) on a mocked db."""
    app = FastAPI()
    app.state.config = _config()
    db = _row_db(row)
    app.state.backend = _backend(db)
    app.include_router(auth_browser.router, prefix="/api/v1")
    client = TestClient(app, raise_server_exceptions=False)
    client.cookies.set(auth_browser.COOKIE_NAME, TOKEN)
    return app, client, db


def test_ac1_same_verdict_from_both_gates_after_the_shipped_refresh():
    """AC1: one row, inside the sliding window but past access_token_ttl.

    Pre-refresh the two gates disagree — that disagreement IS the ticket. The
    bearer gate's 401 is the trigger the server's own comment names
    (check_refresh_window: "that 401 is what triggers the client refresh
    path"); the shipped browser plane (session-refresh.js) answers it with
    exactly one refresh. After that one refresh BOTH gates return ALIVE for
    the same row: the same verdict from both gates, in the direction the
    design settled on.
    """
    row = _row(created_hours_ago=1, idle_past_seconds=-600, token_expiry_delta=-60)

    # The divergent face, pinned: bearer condemns, the cookie plane calls alive.
    _, client = _bearer_app(row)
    assert _bearer_verdict(client) == 401, "the bearer gate must 401 past access_token_ttl"
    assert _browser_gate_verdict(row) is True, "the browser gate must call this row alive"

    # The one refresh the browser plane performs — the shipped handler, the
    # real SessionManager, the real rotation.
    _, r_client, _ = _refresh_app(row)
    resp = r_client.post("/api/v1/auth/refresh/browser")
    assert resp.status_code == 200, resp.text
    # The rotated plaintext exists only in the response cookie now (#920 H3:
    # the row carries the hash) — read it back from where the route put it.
    new_token = resp.headers["set-cookie"].split("venya_access_token=", 1)[1].split(";")[0]
    assert new_token != "tok-458", "the refresh must rotate the token on the row"
    assert row.token_hash == hash_token(new_token), "the row carries the hash of the new token"

    # Same verdict from both gates, after the refresh: bearer ALIVE, cookie
    # plane ALIVE — one row, one answer.
    _, client2 = _bearer_app(row)
    assert _bearer_verdict(client2) == 200, "the replayed call must pass the bearer gate"
    assert _browser_gate_verdict(row, token=new_token) is True


def test_ac2_genuinely_expired_session_is_refused_by_both_gates_and_by_refresh():
    """AC2 paired negative: past the hard cap, nothing heals.

    The bearer gate refuses, the browser gate refuses, the refresh route
    refuses (its HARD-CAP-only window is the one window this row is past), and
    ``refresh_token`` returns None — the honest None the ruling's failure path
    is built on. No gate, no route, and no helper claims this session alive.
    """
    row = _row(created_hours_ago=5, idle_past_seconds=3600, token_expiry_delta=-3600)

    _, client = _bearer_app(row)
    assert _bearer_verdict(client) == 401

    assert _browser_gate_verdict(row) is False

    _, r_client, _ = _refresh_app(row)
    resp = r_client.post("/api/v1/auth/refresh/browser")
    assert resp.status_code == 401
    assert resp.json()["detail"] == "Invalid or expired session"

    # The core helper's honest None, same row, past the cap.
    from core.iam.session_manager import SessionConfig, SessionManager

    db = MagicMock()
    db.query.return_value.filter.return_value.first.return_value = row
    manager = SessionManager(db, SessionConfig())
    assert manager.refresh_token(TOKEN) is None
    assert row.token_hash == hash_token("tok-458"), "a refused refresh must not rotate anything"


def test_refresh_rotates_on_the_same_row_with_unchanged_cookie_flags():
    """The ruling's cookie requirement: the re-set cookie carries the same
    flags the login cookie carries, and the row is the SAME row (#526's
    no-new-session-minted rule, pinned here beside the flags)."""
    row = _row(created_hours_ago=1, idle_past_seconds=-600, token_expiry_delta=-60)
    _, r_client, _ = _refresh_app(row)
    resp = r_client.post("/api/v1/auth/refresh/browser")
    assert resp.status_code == 200

    header = resp.headers["set-cookie"]
    # #920 H3: the cookie carries the NEW plaintext; the row carries its hash.
    new_cookie = header.split("venya_access_token=", 1)[1].split(";")[0]
    assert row.token_hash == hash_token(new_cookie)
    assert new_cookie != "tok-458"
    assert "HttpOnly" in header
    assert "Secure" in header
    assert "SameSite=lax" in header
    assert f"Max-Age={SESSION_TIMEOUT}" in header
    assert "Path=/" in header

    assert row.id == 458, "the refresh must keep the SAME row, never mint a new session"
    # The row was extended by the refresh (idle clock slid with it).
    assert row.expires_at > datetime.now(UTC)


def test_disabled_user_cannot_refresh_even_inside_the_cap():
    """The #524 status gate on the cookie plane — the ruling's "rock solid"
    half: a disabled user's session inside the cap gets NO new token, the row
    does not rotate, and the denial is recorded on the denial side."""
    row = _row(created_hours_ago=1, idle_past_seconds=-600, token_expiry_delta=-60, status="disabled")
    _, r_client, _ = _refresh_app(row)
    with patch("server.routes.auth_browser.record_login_failure") as mock_record:
        resp = r_client.post("/api/v1/auth/refresh/browser")
    assert resp.status_code == 401
    assert resp.json()["detail"] == "Invalid or expired session"
    assert row.token_hash == hash_token("tok-458"), "a refused refresh must not rotate the token"
    assert mock_record.call_count == 1, "the denial-side audit row is part of the gate"


def test_the_refresh_plane_records_its_own_reachability_boundary():
    """The honest current state of the client half, pinned — and it reddens
    the moment the state changes, which is the whole lesson the string-presence
    pin could not teach.

    Why the plane is inert at this face (re-derived at leg 2557, every command
    in the report): routes/static.py serves exactly three pages — /, /enroll,
    /enroll-admin — and all three are PRE-SESSION: the login page's calls are
    the public challenge/assert pair, enrollment rides /api/v1/enroll/browser,
    and the bootstrap page rides /api/v1/init + /init/complete, both members of
    the middleware's PUBLIC_PATHS. The post-login pages nav.js names
    (/dashboard, /credentials, /admin/*) are not served from this tree at all.
    No served page therefore has a live session for the plane to heal, and
    arming the bootstrap page would prove nothing.

    So this cell pins the boundary instead of a wiring that does not exist:
    the module carries the limitation in the root §10 shortcut form, and no
    served HTML references it. When a session-carrying page ships and loads the
    module, the html_refs assert below REDDEN — forcing this cell to be replaced
    with a true reachability cell (served-page -> nav.js -> module -> caller)
    whose mutation arm must redden when the wiring is reverted. Sensitivity to
    the served surface, not file presence: that is the review's lesson, built
    into the pin.
    """
    static_dir = Path(static_routes.STATIC_DIR)
    js = (static_dir / "js" / "session-refresh.js").read_text()

    # The module still carries the ruled semantics (the four requirements).
    assert "window.venyaFetch" in js
    assert "window.startSessionRefresh" in js
    assert "window.stopSessionRefresh" in js
    assert "/api/v1/auth/refresh/browser" in js
    assert "/api/v1/auth/" in js, "the auth-path exclusion must be present"
    assert "inflightRefresh" in js
    # Retry-once/replay-once, never a loop: the replay is a bare fetch that
    # appears exactly once, and the module contains no loop construct (loop
    # SYNTAX, not the word — comments may say "while").
    assert js.count("return fetch(input, init);") == 1
    for loop_syntax in ("while (", "while(", "for (", "for(", "do {"):
        assert loop_syntax not in js, f"the refresh wrapper must contain no {loop_syntax!r} loop"
    # The hard-cap failure path told honestly: re-login, no fake live session.
    assert 'RELOGIN_URL = "/"' in js
    assert "window.location.href = RELOGIN_URL" in js

    # The limitation is recorded where a future reader looks: the module itself.
    assert "shortcut:" in js
    assert "no served page loads this module yet" in js

    # The current served surface: no HTML page references the module, and nav.js
    # carries no injection either — a wiring that outruns the served surface is
    # the dead code this cell exists to refuse.
    html_refs = [p.name for p in sorted(static_dir.glob("*.html")) if "session-refresh.js" in p.read_text()]
    assert html_refs == [], (
        f"a served page now loads the plane — replace this cell with a true "
        f"reachability cell (served-page -> nav.js -> module -> caller): {html_refs}"
    )
    nav = (static_dir / "js" / "nav.js").read_text()
    assert "session-refresh.js" not in nav, (
        "nav.js references the module while no served page has a session "
        "context — that is the dead wiring, and it does not survive"
    )
