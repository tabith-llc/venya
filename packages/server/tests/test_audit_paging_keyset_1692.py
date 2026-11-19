# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#1692 — paging the audit review surface: a page boundary that moves under the reader.

What is NOT under test here. ``GET /api/v1/audit`` orders on ``(timestamp DESC, id ASC)`` and that
total order was established by #463 (`6507c35b`, "order paged audit and CRL queries on a total key").
The comment at the shipped order line describes the pre-#463 partial order in past tense; the order is
not the defect and this file does not touch it. Two of these cells exist to hold #463's tie-break
rather than re-litigate it.

What IS under test, in the two mechanisms leg 1692's spec names:

1. **A page read by ``OFFSET`` is a position, not an identity.** The order is newest-first, so every
   event the core writes while an operator is paging pushes each later boundary down by one row. Read
   page one, have the log grow, read page two: the same row is served twice. ``TestOffsetShift``
   measures exactly that, on both engines, and it is the premise — it fails against a tip that has no
   cursor arm.
2. **``total`` is a second statement at a second instant.** ``query.count()`` runs before the page read;
   nothing reconciles them. The fix does not pretend otherwise: it states what the number counts and
   keeps one meaning for it on both arms — the size of the whole filtered set, never the remainder past
   a cursor. ``TestCursorArm`` pins that meaning, because a field that silently changes quantity on the
   new path is a worse lie than a documented one.

The arm this file asks for is additive: ``after_id``, bounded by the same total order, reading
``WHERE (timestamp, id) < cursor`` instead of ``OFFSET``. The existing ``limit``/``offset`` contract is
unchanged — three shipped callers read it (`packages/cli/src/venya_cli/commands.py` twice,
``packages/mcp/src/venya_mcp/client.py`` once), and two CLI cells print the envelope byte-exactly, so
``test_envelope_keys_are_unchanged`` exists to keep this leg from "fixing" paging by changing the body.

**Door, and why the PostgreSQL classes are the authoritative face.** ``TestOffsetShiftPostgresql`` and
``TestCursorArmPostgresql`` are gated on ``VENYA_TEST_PG_URL`` in the house shape (presence, not
reachability, with the reason naming the variable), so they RUN on a venue with a scratch database and
SKIP without one: that pair of faces is this file's positive control. No gate-reading cell is repeated
here — ``test_audit_executor_id_filter_613.py::TestVenueGateHonesty::test_the_gate_keys_on_presence_of_
the_variable_not_on_reachability`` already walks every file in this directory whose text names the door
and refuses a ``*Postgresql`` class that skips on anything else, so this file is covered by that interlock
rather than grading its own homework. The SQLite classes run on both faces, which is the point: paging
arithmetic is standard SQL, so a venue without PostgreSQL still catches a regression here, and the
PostgreSQL face is what the shipping dialect gets.

Point the door at a SCRATCH database: these classes drop and recreate ``audit_events`` and nothing else.
"""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch

import pytest
from fastapi import FastAPI
from server.dependencies import get_current_user, get_db
from server.routes import audit as audit_routes
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from starlette.testclient import TestClient

PG_URL_ENV = "VENYA_TEST_PG_URL"
# The shared PostgreSQL deadline (R1 #614): a read transaction left open by an earlier cell can pin
# this cell's DROP TABLE, so every connection this file opens carries both bounds.
_PG_DEADLINE = {"options": "-c lock_timeout=5000 -c statement_timeout=60000"}

BASE = datetime(2026, 11, 19, 12, 0, 0, tzinfo=UTC)
# ids 1..6, oldest first, so newest-first paging serves 6,5,4,… `writer` splits the set across two
# principals, which is what makes the self-filter half of the visibility decision observable.
PLANTED = [(i, BASE + timedelta(seconds=i), "command_executed", "alice" if i % 2 else "bob") for i in range(1, 7)]
# Two events the core writes while the operator is between page one and page two.
GROWN = [
    (7, BASE + timedelta(minutes=5), "user_created", "alice"),
    (8, BASE + timedelta(minutes=6), "secret_replaced", "bob"),
]
# Two rows sharing one instant: #463's tie-break, and the case a cursor has to resolve by id.
TIED = [
    (9, BASE + timedelta(minutes=7), "role_created", "alice"),
    (10, BASE + timedelta(minutes=7), "role_updated", "bob"),
]

_OPEN_SESSIONS: list = []
_PG_ENGINES: list = []
_STARTED_PATCHERS: list = []


@pytest.fixture(autouse=True)
def _release_leaks():
    original = audit_routes._is_admin
    yield
    while _OPEN_SESSIONS:
        _OPEN_SESSIONS.pop().close()
    while _PG_ENGINES:
        _PG_ENGINES.pop().dispose()
    audit_routes._is_admin = original
    while _STARTED_PATCHERS:
        _STARTED_PATCHERS.pop().stop()


def _rows(SessionLocal, rows):
    from core.iam.models import AuditEvent

    with SessionLocal() as s:
        for rid, ts, event_type, user_id in rows:
            s.add(
                AuditEvent(
                    id=rid,
                    event_type=event_type,
                    user_id=user_id,
                    timestamp=ts,
                    fields=json.dumps({"session_id": f"s-{rid}"}),
                )
            )
        s.commit()


def _sqlite_factory():
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})

    # The #634 house rule: a sqlite engine built by a test installs FK enforcement rather than adding
    # to the frozen blind baseline. Inert on this table — `AuditEvent` declares no foreign key at all
    # (core/iam/models.py, the `user_id` comment: "FK INTENTIONALLY absent (migration 022)") — which is
    # exactly why the listener costs nothing here and is still the right thing to write.
    @event.listens_for(engine, "connect")
    def _fk(dbapi_conn, _rec):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    from core.iam.models import AuditEvent

    AuditEvent.__table__.create(engine)
    return sessionmaker(bind=engine)


def _pg_factory():
    from core.iam.models import AuditEvent

    while _OPEN_SESSIONS:
        _OPEN_SESSIONS.pop().close()
    engine = create_engine(os.environ[PG_URL_ENV], connect_args=_PG_DEADLINE)
    _PG_ENGINES.append(engine)
    AuditEvent.__table__.drop(engine, checkfirst=True)
    AuditEvent.__table__.create(engine)
    return sessionmaker(bind=engine)


def _seed(SessionLocal):
    """A quiet log: six rows, ids 1..6, one shared instant at the top of the range."""
    _rows(SessionLocal, PLANTED)


def _app(SessionLocal, *, user_id="auditor-1", is_admin=True, tier="auditor"):
    """The real audit router over a real session.

    ``tier`` drives the live ``require_role("auditor")`` gate and ``is_admin`` the route's own
    ``_is_admin`` call, mirroring ``test_audit_key_filter_607.py`` so the visibility branch taken here
    is the shipped one.
    """
    from core.iam.role_manager import RoleManager

    app = FastAPI()
    backend = MagicMock()
    backend.get_session.return_value = MagicMock()
    app.state.backend = backend
    app.include_router(audit_routes.router, prefix="/api/v1")
    app.dependency_overrides[get_current_user] = lambda: {"user_id": user_id, "roles": [42]}

    def _db():
        session = SessionLocal()
        _OPEN_SESSIONS.append(session)
        return session

    app.dependency_overrides[get_db] = _db
    audit_routes._is_admin = lambda db, uid: is_admin
    p = patch.object(RoleManager, "get_user_permissions", return_value={42: tier})
    p.start()
    _STARTED_PATCHERS.append(p)
    return app


def _get(app, params=None):
    return TestClient(app, raise_server_exceptions=False).get("/api/v1/audit", params=params or {})


def _body(app, params=None):
    resp = _get(app, params)
    assert resp.status_code == 200, resp.text
    return resp.json()


def _ids(body):
    return [e["id"] for e in body["events"]]


# --- the premise, on the shipping dialect ---------------------------------------------------------


@pytest.mark.skipif(
    not os.environ.get(PG_URL_ENV),
    reason=f"the page-boundary shift needs a scratch PostgreSQL in {PG_URL_ENV} (not available on this venue)",
)
class TestOffsetShiftPostgresql:
    """Mechanism 1, measured on PostgreSQL and PINNED as shipped, not corrected.

    ``OFFSET`` is a position in the order, the order is newest-first, so a write that lands between two
    reads pushes every later boundary down by one row. Both cells below measure that on the arm that is
    already live. They assert the defect rather than its absence, on purpose: leg 1692's spec bars this
    seat from changing the ``limit``/``offset`` contract that three shipped callers read
    (``packages/cli/src/venya_cli/commands.py`` twice, ``venya_mcp/client.py`` once), so the answer to a
    moving boundary is the identity-keyed arm in ``TestCursorArmPostgresql``, and the boundary's
    movement stays where a reader can see it. If you come here to change these two cells, that is a
    breaking-change ruling and not a lane act — and the third cell is the control that says the fixture
    is honest when nothing is moving.
    """

    def test_the_offset_arm_serves_a_row_twice_when_the_log_grows(self):
        SessionLocal = _pg_factory()
        _seed(SessionLocal)
        app = _app(SessionLocal)
        page_one = _ids(_body(app, {"limit": 3, "offset": 0}))
        assert page_one == [6, 5, 4], page_one

        _rows(SessionLocal, GROWN)

        page_two = _ids(_body(app, {"limit": 3, "offset": 3}))
        seen = page_one + page_two
        assert len(set(seen)) < len(seen), (
            f"expected the position-based boundary to have moved, got {seen} — if this cell has gone red"
            " because the offset arm no longer repeats a row, something changed the shipped contract"
        )

        # The walk by identity, over the same grown log, one row per id and none of them lost. What was
        # here before (F-1704-d) was `set(page_one + page_two) - set(page_two) - set(page_one)` — empty by
        # construction, so it could not fail and graded nothing. Coverage is judged against a fresh read
        # of the whole log, not against the two pages this cell collected, and the no-repeats half is the
        # keyset property the arm owes.
        by_cursor = _ids(_body(app, {"limit": 3}))
        for _ in range(3):
            by_cursor += _ids(_body(app, {"limit": 3, "after_id": by_cursor[-1]}))
        assert len(set(by_cursor)) == len(by_cursor), by_cursor
        assert set(by_cursor) == set(_ids(_body(app, {"limit": 99}))), by_cursor

    def test_the_offset_arm_loses_rows_a_reader_was_told_exist(self):
        """The other half of the same walk, and the half that matters more in a review: the response
        said ``total=6``, so the reader fetches ``ceil(total/limit)`` pages and comes away holding five
        of the six rows they were told about. ``total`` is counted before the page is read, which is
        mechanism 2's subject as well as this one's."""
        SessionLocal = _pg_factory()
        _seed(SessionLocal)
        app = _app(SessionLocal)
        first = _body(app, {"limit": 3, "offset": 0})
        total = first["total"]
        held = _ids(first)

        _rows(SessionLocal, GROWN)

        for offset in range(3, total, 3):
            held += _ids(_body(app, {"limit": 3, "offset": offset}))
        missed = {i for i, _, _, _ in PLANTED} - set(held)
        assert missed, f"expected a counted row never to have been served; held {sorted(held)}"

    def test_a_quiet_log_pages_without_gap_or_overlap(self):
        """The control that keeps the two cells above honest: with no writes between pages, the shipped
        offset walk serves each of the six rows exactly once. If this cell fails, the fixture is wrong
        and the shift measured above is not what was measured."""
        SessionLocal = _pg_factory()
        _seed(SessionLocal)
        app = _app(SessionLocal)
        held = []
        for offset in (0, 3, 6):
            held += _ids(_body(app, {"limit": 3, "offset": offset}))
        assert sorted(held) == [1, 2, 3, 4, 5, 6], held
        assert len(set(held)) == 6, held


@pytest.mark.skipif(
    not os.environ.get(PG_URL_ENV),
    reason="the cursor arm's claims are measured on the shipping dialect: a scratch PostgreSQL in "
    f"{PG_URL_ENV} (not available on this venue)",
)
class TestCursorArmPostgresql:
    """Mechanism 2's fix: ``after_id`` bounds a page by identity, so a write above the reader cannot
    move the boundary they are standing on."""

    def _page_one(self, app):
        return _body(app, {"limit": 3})

    def test_cursor_page_two_under_writes_serves_no_row_twice(self):
        SessionLocal = _pg_factory()
        _seed(SessionLocal)
        app = _app(SessionLocal)
        page_one = self._page_one(app)
        held = _ids(page_one)
        assert held == [6, 5, 4], held

        _rows(SessionLocal, GROWN)

        page_two = _ids(_body(app, {"limit": 3, "after_id": held[-1]}))
        seen = held + page_two
        assert len(set(seen)) == len(seen), f"cursor served a row twice: {seen}"
        # And the arm is stable in the direction the fix promises: the two new events sit ABOVE the
        # cursor, so this walk does not see them — a fresh pass from the top does.
        assert page_two == [3, 2, 1], page_two
        assert 7 not in seen and 8 not in seen, seen

    def test_cursor_walk_matches_the_offset_walk_on_a_quiet_log(self):
        """Parity, so the cursor is a second route to the same sequence and not a second ordering.
        Row 9 and 10 share an instant, which is #463's tie-break being exercised through the new arm:
        a cursor that lands between two same-timestamp rows must still resolve by id."""
        SessionLocal = _pg_factory()
        _rows(SessionLocal, PLANTED + TIED)
        app = _app(SessionLocal)
        offset_walk, cursor = [], None
        for _ in range(6):
            params = {"limit": 2}
            if cursor is not None:
                params["after_id"] = cursor
            body = _body(app, params)
            offset_walk += _ids(body)
            if not body["events"]:
                break
            cursor = _ids(body)[-1]
        offset_walk = offset_walk[: len(PLANTED) + len(TIED)]
        # Newest instant first, and within the shared instant id ASCENDING — #463's mixed-direction
        # tie-break, reached through the new arm rather than the old one.
        assert offset_walk == [9, 10, 6, 5, 4, 3, 2, 1], offset_walk
        by_offset = []
        for offset in (0, 2, 4, 6, 8):
            by_offset += _ids(_body(app, {"limit": 2, "offset": offset}))
        assert by_offset == offset_walk, (by_offset, offset_walk)

    def test_total_keeps_one_meaning_on_both_arms(self):
        """``total`` counts the whole filtered set on the cursor arm exactly as it does on the offset
        arm — never the rows remaining past the cursor. One field, one quantity: that is what makes a
        count taken before the page readable rather than quietly wrong, and the cell exists because the
        alternative reading (a remainder) would be the more tempting thing to implement."""
        SessionLocal = _pg_factory()
        _seed(SessionLocal)
        app = _app(SessionLocal)
        plain = _body(app, {"limit": 3})
        paged = _body(app, {"limit": 3, "after_id": 4})
        assert plain["total"] == 6, plain
        assert paged["total"] == 6, f"cursor arm changed what total counts: {paged}"
        assert len(paged["events"]) == 3, paged

    def test_after_id_with_offset_is_refused(self):
        """Paired negative on the new parameter's semantics: a request that names BOTH a position and
        an identity is ambiguous, and silently preferring one of them is how a page boundary ends up
        somewhere the caller never asked for."""
        SessionLocal = _pg_factory()
        _seed(SessionLocal)
        app = _app(SessionLocal)
        resp = _get(app, {"limit": 3, "offset": 3, "after_id": 5})
        assert resp.status_code == 400, resp.text
        assert "after_id" in resp.text and "offset" in resp.text, resp.text

    def test_after_id_naming_no_such_row_is_refused(self):
        """The other reject half. A cursor that resolves to nothing would page as if the log were
        empty, which is indistinguishable from a healthy end-of-walk — so the row has to exist."""
        SessionLocal = _pg_factory()
        _seed(SessionLocal)
        app = _app(SessionLocal)
        resp = _get(app, {"limit": 3, "after_id": 4242})
        assert resp.status_code == 400, resp.text
        assert "4242" in resp.text, resp.text

    def test_envelope_keys_are_unchanged(self):
        """The response body is a pinned surface: ``test_cli_audit_json.py`` and
        ``test_executor_audit.py`` print the envelope byte-exactly for three shipped callers, so the
        cursor arm ships as a new request parameter and NOT as a new response key. This cell is the
        guard on this leg's own boundary."""
        SessionLocal = _pg_factory()
        _seed(SessionLocal)
        app = _app(SessionLocal)
        assert set(_body(app, {"limit": 3})) == {"events", "total", "limit", "offset"}
        assert set(_body(app, {"limit": 3, "after_id": 4})) == {"events", "total", "limit", "offset"}

    def test_a_plain_read_caller_is_refused_on_the_cursor_arm(self):
        """Security face, and the reason this file gates on the role rather than assuming it: the new
        arm must not reach the database for a caller the gate denies. A cursor that skipped the
        dependency would be the finding of this leg, not its paging behaviour."""
        SessionLocal = _pg_factory()
        _seed(SessionLocal)
        app = _app(SessionLocal, user_id="reader-1", is_admin=False, tier="read")
        denied = _get(app, {"limit": 3, "after_id": 4})
        assert denied.status_code == 403, denied.text
        # The same refusal on the arm that already ships, so the two cells cannot disagree about what
        # "the gate is on this route" means.
        assert _get(app, {"limit": 3, "offset": 0}).status_code == 403

    def test_cursor_arm_keeps_the_self_filter(self):
        """A non-privileged caller walks by cursor and still sees only their own rows: the cursor
        predicate narrows the position, it does not widen the visibility."""
        SessionLocal = _pg_factory()
        _seed(SessionLocal)
        app = _app(SessionLocal, user_id="alice", is_admin=False, tier="read-write")
        held = _ids(_body(app, {"limit": 2}))
        held += _ids(_body(app, {"limit": 2, "after_id": held[-1]}))
        assert held, "alice has rows in this fixture"
        assert set(held) <= {1, 3, 5}, held

    def test_a_self_filtered_cursor_cannot_name_a_foreign_row(self):
        """F-1704-a: the cursor resolves inside the caller's filter, so two refusals are one answer.

        alice is seeded read-write and is not an admin: she passes ``require_role("auditor")`` and falls
        to the route's self-filter, seeing ids 1, 3 and 5. Id 4 is bob's and exists. Resolved by primary
        key on the raw table, ``after_id=4`` served her a page while ``after_id=4242`` refused — a yes/no
        on membership in an append-only security ledger. Resolved through her own query the two are the
        same refusal, and a caller who CAN see id 4 still gets their page.
        """
        SessionLocal = _pg_factory()
        _seed(SessionLocal)
        alice = _app(SessionLocal, user_id="alice", is_admin=False, tier="read-write")
        foreign = _get(alice, {"limit": 3, "after_id": 4})
        absent = _get(alice, {"limit": 3, "after_id": 4242})
        assert foreign.status_code == 400, foreign.text
        assert foreign.status_code == absent.status_code, (foreign.status_code, absent.status_code)
        assert "names no row" in foreign.text, foreign.text

        # The fix is a scoped lookup, not a wider refusal: an auditor-tier admin walks past the same id.
        assert _body(_app(SessionLocal), {"limit": 3, "after_id": 4}) is not None

    def test_after_id_is_bounded_to_the_column_that_stores_it(self):
        """F-1704-b: ``id`` is a 32-bit ``Integer``, so a cursor above its width never reaches the handler.

        FastAPI refuses it at 422 on the way in. Before the bound the same request answered 500 on the
        SQLite face and 400 here, which is a client input producing an unhandled exception and two doors
        disagreeing about one request. Both faces carry a cell for this bound: here and in
        ``TestOffsetShiftSqlite``.
        """
        SessionLocal = _pg_factory()
        _seed(SessionLocal)
        app = _app(SessionLocal)
        for too_big in (2_147_483_648, 99_999_999_999_999_999_999):
            resp = _get(app, {"limit": 3, "after_id": too_big})
            assert resp.status_code == 422, (too_big, resp.status_code, resp.text)

        # Paired negative: the widest value the column holds still arrives, and a real cursor still pages.
        widest = _get(app, {"limit": 3, "after_id": 2_147_483_647})
        assert widest.status_code == 400 and "names no row" in widest.text, widest.text
        assert _ids(_body(app, {"limit": 3, "after_id": 4})) == [3, 2, 1]


# --- the same two mechanisms on the test engine, so a venue without PostgreSQL still sees them -----


class TestOffsetShiftSqlite:
    """The premise again, on the engine every venue has. Not a substitute for the PostgreSQL face
    above — the shipping dialect is the one that answers the question — but a paging shift is standard
    SQL, so a regression in the cursor arm must still be caught by a lane with no scratch database."""

    def test_the_cursor_arm_does_not_repeat_a_row_the_offset_arm_repeats(self):
        """Both arms, one fixture, one write: the position arm repeats a row, the identity arm does
        not. This is the pair the cursor arm exists to make."""
        SessionLocal = _sqlite_factory()
        _seed(SessionLocal)
        app = _app(SessionLocal)
        by_offset = _ids(_body(app, {"limit": 3, "offset": 0}))
        cursor_tail = by_offset[-1]
        _rows(SessionLocal, GROWN)
        by_offset += _ids(_body(app, {"limit": 3, "offset": 3}))
        assert len(set(by_offset)) < len(by_offset), by_offset

        by_cursor = _ids(_body(app, {"limit": 3}))
        by_cursor += _ids(_body(app, {"limit": 3, "after_id": cursor_tail}))
        assert len(set(by_cursor)) == len(by_cursor), by_cursor

    def test_after_id_with_offset_is_refused(self):
        SessionLocal = _sqlite_factory()
        _seed(SessionLocal)
        assert _get(_app(SessionLocal), {"limit": 3, "offset": 3, "after_id": 5}).status_code == 400

    def test_after_id_naming_no_such_row_is_refused(self):
        SessionLocal = _sqlite_factory()
        _seed(SessionLocal)
        resp = _get(_app(SessionLocal), {"limit": 3, "after_id": 4242})
        assert resp.status_code == 400 and "4242" in resp.text, resp.text

    def test_a_plain_read_caller_is_refused_on_the_cursor_arm(self):
        SessionLocal = _sqlite_factory()
        _seed(SessionLocal)
        app = _app(SessionLocal, user_id="reader-1", is_admin=False, tier="read")
        assert _get(app, {"limit": 3, "after_id": 4}).status_code == 403

    def test_a_self_filtered_cursor_cannot_name_a_foreign_row(self):
        """The visibility cell on the engine every venue has — the lookup was never dialect-dependent."""
        SessionLocal = _sqlite_factory()
        _seed(SessionLocal)
        alice = _app(SessionLocal, user_id="alice", is_admin=False, tier="read-write")
        foreign = _get(alice, {"limit": 3, "after_id": 4})
        absent = _get(alice, {"limit": 3, "after_id": 4242})
        assert foreign.status_code == absent.status_code == 400, (foreign.status_code, absent.status_code)
        assert _body(_app(SessionLocal), {"limit": 3, "after_id": 4}) is not None

    def test_after_id_is_bounded_to_the_column_that_stores_it(self):
        """The door F-1704-b was seen on: this is the face that answered 500, so this is the face that
        has to say 422.
        """
        SessionLocal = _sqlite_factory()
        _seed(SessionLocal)
        app = _app(SessionLocal)
        for too_big in (2_147_483_648, 99_999_999_999_999_999_999):
            resp = _get(app, {"limit": 3, "after_id": too_big})
            assert resp.status_code == 422, (too_big, resp.status_code, resp.text)
        widest = _get(app, {"limit": 3, "after_id": 2_147_483_647})
        assert widest.status_code == 400 and "names no row" in widest.text, widest.text
        assert _ids(_body(app, {"limit": 3, "after_id": 4})) == [3, 2, 1]

    def test_a_cursor_the_filter_excludes_is_refused_rather_than_guessed(self):
        """The consequence of resolving the cursor through the caller's query, stated as a rule.

        A cursor names a row in the walk; if the filter leaves that row out, the two halves of the
        request describe different sets and this route refuses to choose between them. No shipped
        caller sends a cursor at all — the CLI and the MCP tool still page by position — so this pins
        the meaning rather than protecting an existing use.
        """
        SessionLocal = _sqlite_factory()
        _seed(SessionLocal)
        app = _app(SessionLocal)
        refused = _get(app, {"limit": 3, "event_type": "role_created", "after_id": 4})
        assert refused.status_code == 400 and "names no row" in refused.text, refused.text
        # The same cursor with a filter that keeps the row answers a page, not a refusal.
        walked = _body(app, {"limit": 5, "event_type": "command_executed", "after_id": 4})
        assert _ids(walked) == [3, 2, 1], walked
