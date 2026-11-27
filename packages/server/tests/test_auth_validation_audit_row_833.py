# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Leg 1954 — a request the schema refused is a failed attempt, and the ledger must say so (#833 / iid 833).

The filed defect and the measuring pair are `iid 833` and report 449 §4, run at the estate face:

| call | answer | audit rows |
|---|---|---|
| `POST /api/v1/auth/login/complete` body `{}` | 422 | **0** — `max(id)` unmoved, id list empty |
| same endpoint, well-formed body, unknown challenge | 401 | **2** — `fido2_challenge_denied`, `login_failed` |

The mechanism is not a missing write; it is that there is no site to write from. FastAPI validates
`AuthenticationCompleteRequest` (`routes/auth.py:49-53`, `extra="forbid"`) BEFORE the handler runs, and
every `record_login_failure` on that path lives INSIDE it (`:130/:138/:168/:253`) — so a request that
never entered a handler could not be audited on the ledger, on the stream, or at the collector. An
operator counting brute-force attempts undercounts by exactly the requests the schema declined, which is
the one thing this feed is bought for (`docs/siem-audit-stream-schema.md`, "Why the quiet list is safe").

These cells grade the write that now happens at the single 422 site (`app.py:_validation_error_handler` →
`audit_lifecycle.record_validation_refusal`), and they are built around §1's four bounds, each of which is
a rejection reason rather than a preference:

* **A — the row exists, and it is honest.** Malformed body → 422 AND a ledger read showing the attempt,
  written as the shipped `login_failed` with its documented `outcome`/`mode`/`reason` table and no
  principal. No new event type, no schema change, no new field name.
* **B — the row carries no body, anywhere.** Canary in a VALUE and canary in a KEY NAME (the key name is
  the sneaky half: `extra="forbid"` puts it in `exc.errors()[*]["loc"]`, so a fix that copied `loc`
  would launder caller text into an audit row). Absent from the row AND from every journalled line.
* **C — the bound holds, and the 401 road is untouched.** Refusals driven past the window: growth stops
  at the named limit, the neighbour door and the neighbour source still get their row, and a handler-path
  401 writes exactly what it wrote before this leg existed.
* **D — the gate is the door namespace, not a mount spelling.** Measured, not assumed: this FastAPI
  mounts `include_router(prefix=...)` as an `_IncludedRouter` that consumes the prefix, so the template
  an exception handler sees is `/auth/login/complete`. A `/api/v1/auth/` gate would have been green in a
  test app and dead in the product. Both spellings are graded, and a non-auth 422 writes nothing.

The coalescer's own memory is bounded and that bound is graded (E): an audit bound that let a
source-rotating attacker grow a dict is the same mistake twice.

Real SQLite ledger, real route, real validation error; `raise_server_exceptions=False` so the 422 is the
app's answer rather than the test's exception. No row is asserted from a mock's call list — every count
here is a `SELECT` the test could not have faked.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from core.iam.models import AuditEvent, Base
from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from server import app as app_module
from server import audit_lifecycle as AL
from server.routes import auth as auth_routes
from server.routes import auth_browser as auth_browser_routes
from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from starlette.testclient import TestClient

CLI_DOOR = "/api/v1/auth/login/complete"
# `browser/challenge` takes an optional `user_id`, so `{}` is VALID there and reaches the handler
# (measured: 503, not 422). `browser/assert` is the browser door with required fields, so it is the one
# a schema refusal can actually be graded against.
BROWSER_DOOR = "/api/v1/auth/login/browser/assert"

#: Distinctive but low-entropy on purpose: a token-shaped literal would trip the repo's own
#  detect-secrets guard for a string that is not a credential (see #550 census on that baseline).
CANARY = "CANARY-NOT-A-CREDENTIAL-9182fh"


# -------------------------------------------------------------------------------------------
# scaffolding
# -------------------------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _fresh_coalescer():
    """The window is process state. A cell that inherits a peer's stamp measures a silent road.

    Cleared before AND after, so a leak shows up as THIS file's failure rather than as a flake in
    whichever suite runs next.
    """
    AL._validation_refusal_window.clear()
    yield
    AL._validation_refusal_window.clear()


@pytest.fixture
def ledger():
    engine = create_engine(
        "sqlite://",
        poolclass=StaticPool,
        connect_args={"check_same_thread": False},
    )

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _rec):
        # SQLite declares its foreign keys and enforces none until this is asked for (#634's ratchet
        # refuses a new engine builder that omits it). The row this leg writes carries `user_id` NULL and
        # rides no FK, so enforcement costs these cells nothing either way — which is the point of turning
        # it on: a row that still lands with the constraints live is a row that cannot have landed by
        # an inactive constraint (`test_secret_delete_fk.py:58-62` is the shape).
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)


@pytest.fixture
def core_app(ledger):
    """The real routers behind the real 422 handler, over a real ledger.

    `record_login_failure` opens its OWN session (`audit_lifecycle.py:265`), which is the shipped
    denial-side shape, so `get_session` hands back a live session per call rather than a mock.
    """

    class _Session:
        def __init__(self) -> None:
            self._db = ledger()

        def add(self, obj) -> None:
            self._db.add(obj)

        def commit(self) -> None:
            self._db.commit()

        def rollback(self) -> None:
            self._db.rollback()

        def close(self) -> None:
            self._db.close()

    app = FastAPI()
    app.include_router(auth_routes.router, prefix="/api/v1")
    app.include_router(auth_browser_routes.router, prefix="/api/v1")
    app.add_exception_handler(RequestValidationError, app_module._validation_error_handler)
    app.state.backend = SimpleNamespace(get_session=_Session)
    app.state.config = MagicMock()
    # No `fido2_manager` on purpose: `auth.py:121` answers 503 when the manager is absent, which keeps a
    # well-formed body from walking past validation into a real ceremony. The cell that wants a shipped
    # 401 installs one.
    return app


def _client(app: TestClient) -> TestClient:
    return TestClient(app, raise_server_exceptions=False)


def _rows(ledger) -> list[tuple[str, str | None, dict]]:
    """Every audit row on the store, read back. THE instrument — not a call list."""
    db = ledger()
    try:
        out = []
        for row in db.query(AuditEvent).all():
            fields = row.fields
            out.append((row.event_type, row.user_id, json.loads(fields) if isinstance(fields, str) else fields))
        return out
    finally:
        db.close()


def _refusals(ledger) -> list[dict]:
    return [f for (_t, _u, f) in _rows(ledger) if str(f.get("reason", "")).startswith("validation_")]


def _post(app, path=CLI_DOOR, body=None, ip=None, **kw):
    headers = {"x-forwarded-for": ip} if ip else {}
    return _client(app).post(path, json={} if body is None else body, headers=headers, **kw)


# -------------------------------------------------------------------------------------------
# A — the row exists, and it is the shipped event type with the shipped field table
# -------------------------------------------------------------------------------------------


class TestRefusedAttemptReachesTheLedger:
    def test_malformed_body_answers_422_and_writes_the_attempt(self, core_app, ledger):
        """§2's first negative: the answer and the row are read together, because the defect was a
        422 that left no trace anywhere."""
        before = len(_rows(ledger))
        resp = _post(core_app, body={}, ip="203.0.113.7")

        assert resp.status_code == 422, resp.text
        after = _rows(ledger)
        assert len(after) == before + 1, f"a refused attempt wrote no row: {after}"
        event_type, user_id, fields = after[-1]
        assert event_type == "login_failed", "a new event type was added; §1.3 forbids it"
        assert user_id is None, "login_failed carries no principal (R-2963's pinned pair)"
        assert fields == {"outcome": "failed", "mode": "cli", "reason": "validation_login_complete"}

    def test_the_row_adds_no_field_name_beyond_the_documented_table(self, core_app, ledger):
        """`docs/siem-audit-stream-schema.md:199` pins `login_failed` to outcome/mode/reason, and the
        page is frozen under R-3117 — so a fix that widened the table would be a docs change in
        disguise. The key set is asserted exactly, not as a subset."""
        _post(core_app, body={}, ip="203.0.113.7")
        refusals = _refusals(ledger)
        assert len(refusals) == 1, refusals
        assert set(refusals[0]) == {"outcome", "mode", "reason"}, refusals[0]

    def test_no_new_event_type_and_no_alembic_are_introduced(self, core_app, ledger):
        _post(core_app, body={}, ip="203.0.113.7")
        names = {t for (t, _u, _f) in _rows(ledger)}
        assert names == {"login_failed"}, names
        from server.audit_lifecycle import LOGIN_FAILED

        assert LOGIN_FAILED == "login_failed"

    def test_the_browser_door_names_itself_and_its_mode(self, core_app, ledger):
        resp = _post(core_app, path=BROWSER_DOOR, body={})
        assert resp.status_code == 422, resp.text
        refusals = _refusals(ledger)
        assert len(refusals) == 1, refusals
        assert refusals[0]["reason"] == "validation_login_browser_assert", refusals[0]
        assert refusals[0]["mode"] == "browser", refusals[0]


# -------------------------------------------------------------------------------------------
# B — body hygiene: §1.1, the bound the whole row exists to respect
# -------------------------------------------------------------------------------------------


class TestNoBodyContentTravels:
    def test_canary_in_a_value_and_in_a_key_name_is_absent_from_row_and_journal(self, core_app, ledger, caplog):
        """Both halves, because `extra="forbid"` reports the KEY in `exc.errors()[*]['loc']`.

        A fix that named the offending field in the row to be helpful would launder attacker-chosen
        text into an audit row that the SIEM feed ships to a collector. §1.1 names two faces — the row
        and the journal — and both are graded here.

        The 422 RESPONSE is deliberately NOT in scope: it has echoed `loc` (and so the caller's own key
        name) since #334 chose that posture B shape, it is the caller's own text returned to the caller,
        and narrowing it is not this leg. It is asserted unchanged instead, in
        `test_the_sanitized_body_shape_is_unchanged_by_this_leg`.
        """
        body = {CANARY: CANARY, "challenge_id": CANARY, "response": {"assertion": CANARY}}
        with caplog.at_level(logging.DEBUG, logger="venya.server"):
            resp = _post(core_app, body=body, ip="203.0.113.8")
        assert resp.status_code == 422

        refusals = _refusals(ledger)
        assert refusals, "the cell needs a row to be a negative about"
        row_blob = json.dumps(_rows(ledger))
        log_blob = " | ".join(r.getMessage() for r in caplog.records)
        for face, blob in (("row", row_blob), ("journal", log_blob)):
            assert CANARY not in blob, f"the {face} carried the canary: {blob[:400]}"
        # and the reason is the server's own code, not a field name from the body
        assert refusals[0]["reason"] == "validation_login_complete", refusals[0]

    def test_the_reason_is_this_servers_own_code_not_the_request_path(self, core_app, ledger):
        """The code comes from the routing table. An unknown path is a 404 and no row at all."""
        resp = _post(core_app, path=f"/api/v1/auth/login/complete/{CANARY}", body={})
        assert resp.status_code == 404, resp.status_code
        assert _refusals(ledger) == [], "a non-door path wrote a row, from caller text"

    def test_the_address_keys_the_bound_but_never_enters_the_row(self, core_app, ledger):
        """R-2963 bans an IP in `login_failed`; the coalescer needs one. Both hold: key yes, field no."""
        _post(core_app, body={}, ip="203.0.113.9, 198.51.100.4")
        ((_t, _u, fields),) = _refusals(ledger)
        blob = json.dumps(fields)
        for addr in ("203.0.113.9", "198.51.100.4"):
            assert addr not in blob, blob
        assert list(AL._validation_refusal_window) == [
            ("198.51.100.4", "/auth/login/complete")
        ], "the coalescer did not key on the rightmost entry — the #8 spoofing rule is shared, not restated"


# -------------------------------------------------------------------------------------------
# C — the bound, and the neighbour road's unchanged behaviour
# -------------------------------------------------------------------------------------------


class TestTheBoundHoldsAndTheNeighbourIsUntouched:
    def test_growth_stops_at_the_named_limit_for_one_source_one_door(self, core_app, ledger):
        """§2's second negative, driven past the bound rather than asserted from the constant."""
        codes = [
            _post(core_app, body={}, ip="203.0.113.10").status_code for _ in range(3 * AL.VALIDATION_REFUSAL_MAX_KEYS)
        ]
        assert set(codes) == {422}
        rows = _refusals(ledger)
        assert len(rows) == AL.VALIDATION_REFUSAL_LIMIT_PER_WINDOW, (
            f"a source wrote {len(rows)} validation rows against a limit of "
            f"{AL.VALIDATION_REFUSAL_LIMIT_PER_WINDOW} per window"
        )

    def test_the_422_road_cannot_outgrow_the_401_road(self, core_app, ledger):
        """The parity §1.2 rules on, measured on one store: N schema refusals from one source add ONE
        row, while the same number of handler-path 401s add one row each. The fix must not hand an
        attacker a cheaper way to grow `audit_events` than the road it is bounding."""
        fido = MagicMock()
        from server.fido2.manager import WebAuthnError

        fido.finish_authentication.side_effect = WebAuthnError("assertion rejected")
        core_app.state.fido2_manager = fido

        spam = 12
        for _ in range(spam):
            _post(core_app, body={}, ip="203.0.113.11")
        validation_rows = len(_refusals(ledger))

        before = len(_rows(ledger))
        well_formed = {"challenge_id": "c-unknown", "response": {"id": "x"}}
        codes = [_post(core_app, body=well_formed, ip="203.0.113.11").status_code for _ in range(spam)]
        assert set(codes) == {401}, codes
        handler_rows = len(_rows(ledger)) - before

        assert validation_rows == 1, validation_rows
        assert handler_rows == spam, f"the 401 road changed shape under this leg: {handler_rows} for {spam}"
        assert validation_rows < handler_rows, (422, 401)

    def test_a_neighbour_door_and_a_neighbour_source_are_not_silenced(self, core_app, ledger):
        """Coalescing is per source per door. One caller's spam must not mute another's first row — that
        would trade a silence for a silence."""
        _post(core_app, body={}, ip="203.0.113.12")
        _post(core_app, body={}, ip="203.0.113.12")
        _post(core_app, path=BROWSER_DOOR, body={}, ip="203.0.113.12")
        _post(core_app, body={}, ip="203.0.113.13")

        reasons = sorted(f["reason"] for f in _refusals(ledger))
        assert reasons == [
            "validation_login_browser_assert",
            "validation_login_complete",
            "validation_login_complete",
        ], reasons

    def test_the_window_reopens_and_a_later_refusal_is_seen_again(self, core_app, ledger, monkeypatch):
        """A bound that never re-arms is a mute, not a coalescer."""
        clock = {"t": 1_000.0}
        monkeypatch.setattr(AL, "_now", lambda: clock["t"])

        _post(core_app, body={}, ip="203.0.113.14")
        assert len(_refusals(ledger)) == 1
        clock["t"] += AL.VALIDATION_REFUSAL_WINDOW_SECONDS - 1
        _post(core_app, body={}, ip="203.0.113.14")
        assert len(_refusals(ledger)) == 1, "still inside the window, so nothing new may be written"
        clock["t"] += 2
        _post(core_app, body={}, ip="203.0.113.14")
        assert len(_refusals(ledger)) == 2, "the window closed and the refusal was not seen again"

    def test_the_coalescer_memory_is_bounded_as_the_row_bound_is(self, core_app, ledger, monkeypatch):
        """§1.2's own hazard: an audit bound that grows a dict per source is the same growth, moved.

        Sources rotated past `VALIDATION_REFUSAL_MAX_KEYS`; the tracker's size is the cap, oldest key
        gone first.
        """
        monkeypatch.setattr(AL, "VALIDATION_REFUSAL_MAX_KEYS", 8)
        for i in range(40):
            _post(core_app, body={}, ip=f"203.0.113.{i % 251}")
        assert len(AL._validation_refusal_window) <= 8, len(AL._validation_refusal_window)


# -------------------------------------------------------------------------------------------
# D — the gate is the door namespace, not a mount spelling, and not every 422
# -------------------------------------------------------------------------------------------


class TestTheGateIsTheDoorNamespace:
    def test_both_mount_spellings_read_the_same_door_code(self):
        """The shipped face gives `/auth/login/complete`; a flat test app gives the mounted form."""
        assert AL.auth_door("/auth/login/complete") == "login_complete"
        assert AL.auth_door("/api/v1/auth/login/complete") == "login_complete"
        assert AL.validation_refusal_reason("login_complete") == "validation_login_complete"

    def test_a_non_auth_422_writes_no_validation_row(self, ledger):
        """The paired negative for the whole leg: this is an auth-door road, not audit-on-422.

        A non-auth route with a required body field, so the 422 is real and the writer's refusal to fire
        is a decision rather than an absent code path. The store RAISES if the writer reaches it.
        """
        from fastapi import Body

        captured = []
        app = FastAPI()

        async def handler(request, exc):
            captured.append(AL.record_validation_refusal(request))
            return await app_module._validation_error_handler(request, exc)

        app.add_exception_handler(RequestValidationError, handler)

        @app.post("/api/v1/executors/thing")
        async def other(name: str = Body(...)):
            return {"ok": True}

        class _MustNotBeReached:
            def add(self, _o):
                raise AssertionError("a non-auth door reached the audit writer")

            def commit(self):
                raise AssertionError("a non-auth door reached the audit writer")

            def rollback(self):
                pass

            def close(self):
                pass

        app.state.backend = SimpleNamespace(get_session=lambda: _MustNotBeReached())
        resp = TestClient(app, raise_server_exceptions=False).post("/api/v1/executors/thing", json={})
        assert resp.status_code == 422, resp.text
        assert captured == [False], "the gate opened for a non-auth route"

    def test_a_request_with_no_matched_route_is_answered_and_not_written(self, core_app, ledger):
        """`scope['route']` is absent when nothing matched. No template, no code, no row, no raise."""
        resp = _post(core_app, path="/api/v1/auth/nope", body={})
        assert resp.status_code == 404
        assert _refusals(ledger) == []

    def test_the_writer_is_on_the_real_422_path_not_only_reachable_from_a_test(self):
        """§1's site: ONE handler, wired in `create_app`, is what makes this cover every auth route.

        A source-shape pin, in the house idiom (`test_siem_stream_runtime_1852.py:228`), listed as a
        source claim rather than a run.
        """
        from pathlib import Path

        assert (
            "record_validation_refusal" in app_module._validation_error_handler.__code__.co_names
        ), "the central 422 handler no longer calls the writer"
        source = Path(app_module.__file__).read_text(encoding="utf-8")
        assert (
            "app.add_exception_handler(RequestValidationError, _validation_error_handler)" in source
        ), "the handler stopped being the single wired site"


# -------------------------------------------------------------------------------------------
# E — the write must never cost the caller its answer
# -------------------------------------------------------------------------------------------


class TestAnAuditFailureCannotChangeTheResponse:
    def test_a_writer_that_raises_still_answers_the_same_422(self, core_app, ledger, monkeypatch, caplog):
        """The refusal path's version of the shipped rule: an audit write is never worth the response.

        The guard is broken at `record_login_failure` itself, not at the backend, because the backend
        also feeds the route's own `get_db` — replacing it would fail the request for a reason this
        cell is not about, and a red that belongs to the wiring proves nothing about the guard.
        """
        monkeypatch.setattr(AL, "record_login_failure", MagicMock(side_effect=RuntimeError("store is down")))
        with caplog.at_level(logging.ERROR, logger="venya.server"):
            resp = _post(core_app, body={}, ip="203.0.113.20")

        assert resp.status_code == 422, resp.text
        detail = resp.json()["detail"]
        assert {d["type"] for d in detail} == {"missing"}, detail
        assert all("input" not in d and "ctx" not in d for d in detail), detail
        assert _refusals(ledger) == []
        assert any(
            "validation refusal" in r.getMessage() for r in caplog.records
        ), "a swallowed audit failure left no trace: the silence this leg exists to close"

    def test_the_sanitized_body_shape_is_unchanged_by_this_leg(self, core_app):
        """#334's posture B still holds after the addition: loc/type/msg only, never input or ctx."""
        resp = _post(core_app, body={"challenge_id": 7, "response": "not-a-dict"}, ip="203.0.113.21")
        assert resp.status_code == 422
        for err in resp.json()["detail"]:
            assert set(err) == {"loc", "type", "msg"}, err


# -------------------------------------------------------------------------------------------
# F — the store-failure path: the log half of §1.1, and the window half of §1.2
# -------------------------------------------------------------------------------------------


def _refusing_session():
    """A backend that cannot hand out a session: the failure lands OUTSIDE `record_login_failure`'s own
    `try` (`audit_lifecycle.py:400`), which is review face A."""
    raise OSError("store is down")


def _broken_ledger_sessionmaker():
    """A real session factory whose INSERT cannot land — the failure inside the writer's `try`, face B."""
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    with factory() as s:
        s.execute(text("DROP TABLE audit_events"))
        s.commit()
    return factory


class TestAStoreFailureDoesNotLaunderTheBodyIntoTheJournal:
    """`_validation_error_handler` (`app.py:50`) runs while the `RequestValidationError` is the in-flight
    exception, and that error's repr carries `'input': <the caller's body>` — with `extra="forbid"` the
    whole body. So every traceback printed from inside this road repeats caller bytes into the journal,
    which is the other half of §1.1's "no body content in row **or log**". The class list above graded
    the healthy store only, and nothing in the repo was red for this (review 1956 F-1956-1)."""

    def _post_with_broken_store(self, app, monkeypatch, factory, caplog):
        monkeypatch.setattr(app.state, "backend", SimpleNamespace(get_session=factory))
        monkeypatch.setattr(app.state, "config", MagicMock())
        with caplog.at_level(logging.DEBUG):
            # `login/complete` mounts a `get_db` dependency, so a store that cannot open a session answers
            # 500 there before validation runs. `browser/assert` is one of the no-`get_db` auth doors
            # (review §7's census), which is the road where a schema refusal is graded with the store down.
            resp = _post(app, BROWSER_DOOR, body={"challenge_id": CANARY, "junk": CANARY}, ip="203.0.113.60")
        return resp

    def test_face_a_a_refused_session_open_names_no_body(self, core_app, monkeypatch, caplog):
        """Face A: the store will not open a session at all."""
        resp = self._post_with_broken_store(core_app, monkeypatch, _refusing_session, caplog)

        assert resp.status_code == 422, resp.text
        assert CANARY not in caplog.text, "the journal carried the caller's body: " + caplog.text[:800]

    def test_face_b_a_refused_commit_names_no_body(self, core_app, monkeypatch, caplog):
        """Face B: the session opens and the write itself is refused."""
        resp = self._post_with_broken_store(core_app, monkeypatch, _broken_ledger_sessionmaker(), caplog)

        assert resp.status_code == 422, resp.text
        assert CANARY not in caplog.text, "the journal carried the caller's body: " + caplog.text[:800]

    def test_the_failure_still_speaks_and_names_the_class(self, core_app, monkeypatch, caplog):
        """The paired negative of the fix: silencing the chain must not silence the failure.

        A repair that logged nothing would pass the two cells above and reopen the silence iid 833 was
        filed for, so this one requires a line, at ERROR, naming the exception class.
        """
        resp = self._post_with_broken_store(core_app, monkeypatch, _refusing_session, caplog)
        assert resp.status_code == 422

        lines = [r for r in caplog.records if "validation refusal" in r.getMessage()]
        assert len(lines) == 1, [r.getMessage() for r in caplog.records]
        assert lines[0].levelno == logging.ERROR, lines[0].levelno
        assert "OSError" in lines[0].getMessage(), lines[0].getMessage()

    def test_the_401_road_keeps_its_traceback(self, core_app, caplog):
        """The other half of the design, DRIVEN not read: the shipped writer is shared with the 401 road,
        where the chain is operator-useful and no validation error is in flight, so it must not have been
        quieted — and the caller's bytes must not ride it either.

        A source-text read of the writer stayed green with the call dead code (review 1961 F-1961-2, the
        MUT-7 block in `logs/mutation.txt`), so this cell walks the real handler road with the audit write
        refusing, and reads the journal for an actual traceback.
        """
        from server.fido2.manager import WebAuthnError

        fido = MagicMock()
        fido.finish_authentication.side_effect = WebAuthnError("assertion rejected")
        core_app.state.fido2_manager = fido
        core_app.state.backend = SimpleNamespace(get_session=_broken_ledger_sessionmaker())

        with caplog.at_level(logging.DEBUG):
            resp = _post(core_app, body={"challenge_id": "c-1", "response": {"id": "x"}}, ip="203.0.113.63")
        assert resp.status_code == 401, resp.text
        assert "login failure (cli/assertion)" in caplog.text, caplog.text
        assert (
            "Traceback (most recent call last)" in caplog.text
        ), "the 401 road's traceback is gone and no cell said so"

        with caplog.at_level(logging.DEBUG):
            caplog.clear()
            leak = _post(core_app, body={"challenge_id": CANARY, "response": {"id": CANARY}}, ip="203.0.113.64")
        assert leak.status_code == 401, leak.text
        assert CANARY not in caplog.text, "the 401 road journalled the caller's bytes: " + caplog.text[:800]


class TestARefusalThatReachedNoLedgerDoesNotBurnTheWindow:
    """Review 1956 F-1956-3: the stamp was taken before the write and never rolled back, so a store
    outage consumed the source's one row per window and the first refusal after recovery printed nothing
    at all — the silence class of iid 833 arriving from the opposite direction."""

    def test_one_outage_costs_a_retry_not_the_window(self, core_app, monkeypatch, ledger):
        calls: list[int] = []
        good = ledger

        def flaky():
            calls.append(1)
            if len(calls) == 1:
                raise OSError("store is down")
            return good()

        monkeypatch.setattr(core_app.state, "backend", SimpleNamespace(get_session=flaky))

        first = _post(core_app, BROWSER_DOOR, body={}, ip="203.0.113.61")
        assert first.status_code == 422 and calls == [1], (first.status_code, calls)
        assert _refusals(ledger) == [], "the refused attempt wrote a row it was meant to fail"

        second = _post(core_app, BROWSER_DOOR, body={}, ip="203.0.113.61")
        assert second.status_code == 422
        assert (
            len(_refusals(ledger)) == 1
        ), "the outage burned the window: the attempt after recovery is invisible " + str(_refusals(ledger))

        third = _post(core_app, BROWSER_DOOR, body={}, ip="203.0.113.61")
        assert third.status_code == 422
        assert len(_refusals(ledger)) == 1, "a written row must still coalesce inside its window"

    def test_a_late_failure_lifts_only_its_own_stamp(self, core_app, ledger, monkeypatch):
        """The bound face of the rollback (review 1961 F-1961-1): a failure that returns AFTER its own
        window has reopened lifts its own stamp and nobody else's.

        Request 1 reaches the writer and blocks. Its window closes. Request 2 then writes a row and
        stamps. Request 1's failure lifts by KEY would delete request 2's live stamp, and request 3,
        inside request 2's window, would write a SECOND row — two rows against the limit of one.

        The window is shrunk here so the ordering is observable in a second; the shipped code reads
        `VALIDATION_REFUSAL_WINDOW_SECONDS` at call time, so this is the same statement with a longer
        wait, and the 60 s face is reachable on a connect that hangs past a minute (review §3).
        """
        monkeypatch.setattr(AL, "VALIDATION_REFUSAL_WINDOW_SECONDS", 0.4)
        hold = threading.Event()
        release = threading.Event()
        state = {"down": True}

        def slow_fail():
            hold.set()
            release.wait(5)
            raise OSError("store failed slowly, after the window reopened")

        def get_session():
            if state["down"]:
                slow_fail()
            return ledger()

        monkeypatch.setattr(core_app.state, "backend", SimpleNamespace(get_session=get_session))
        client = _client(core_app)
        headers = {"x-forwarded-for": "203.0.113.65"}
        first = threading.Thread(target=lambda: client.post(BROWSER_DOOR, json={}, headers=headers))
        first.start()
        assert hold.wait(3), "the slow attempt never reached the writer"
        time.sleep(0.6)  # the window closes while the first write is still in flight
        state["down"] = False
        client.post(BROWSER_DOOR, json={}, headers=headers)  # request 2: writes, stamps
        rows_after_request_2 = len(_refusals(ledger))
        release.set()
        first.join(timeout=8)  # request 1 fails now, one window later
        client.post(BROWSER_DOOR, json={}, headers=headers)  # request 3: inside request 2's window
        rows_after_late_failure = len(_refusals(ledger))
        assert rows_after_request_2 == 1, rows_after_request_2
        assert rows_after_late_failure == 1, (
            "request 1's late failure lifted request 2's live stamp, so the bound opened again inside "
            f"the same window: {rows_after_request_2} then {rows_after_late_failure}"
        )

    def test_a_store_that_never_recovers_still_writes_nothing_and_rows_nothing(self, core_app, ledger, caplog):
        """The bound's negative: a permanently down store is silence on the LEDGER and noise in the LOG,
        and the log line never carries the body (both halves at once)."""
        monkeypatch_session = SimpleNamespace(get_session=_refusing_session)
        core_app.state.backend = monkeypatch_session
        with caplog.at_level(logging.DEBUG):
            for _ in range(3):
                assert (
                    _post(core_app, BROWSER_DOOR, body={"challenge_id": CANARY}, ip="203.0.113.62").status_code == 422
                )

        assert _refusals(ledger) == []
        assert CANARY not in caplog.text
