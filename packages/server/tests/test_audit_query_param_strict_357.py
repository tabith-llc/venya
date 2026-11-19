# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#357 on a query string — ``GET /api/v1/audit`` refuses a name it never declared.

The #355-#357 sweep put ``model_config = {"extra": "forbid"}`` on the request BODY models across the
admin surface, so an undeclared body key is a 422 and never a silently ignored field. A query string
has no body model to carry that ruling, and exactly one route file in the server takes query
parameters: this one. Before the fix a request for ``?eventType=login`` — the camelCase slip a caller
makes against the declared ``event_type`` — answered **200 with every event type**: the caller asked
one question, got another, and nothing said so.

The refusal is checked three ways, because a mechanism that only ever says "no" is as useless as one
that only ever says "yes":

* every declared name still passes (``TestDeclaredNamesStillPass``), the ten filtering names together
  and the eleventh, ``after_id``, in the cell beside them that states why it is asked on its own;
* the **no-parameter** request — the shipped default path, and the one a name-check is most likely to
  break — answers exactly what the explicit-defaults request answers;
* the refusal comes from the NAME and not from a widened check: a request that mixes a declared filter
  with one undeclared key is refused for the undeclared key alone, a declared name with an out-of-range
  value still gets FastAPI's own validation error and not this one, and a caller the role gate denies
  is denied before any name is discussed;
* and where a request carries an undeclared name **and** a cursor this caller cannot use, the name is
  what gets answered (`TestTheNameIsAnsweredBeforeTheCursor`) — the ordering ruled at leg 1720, pinned so
  that moving the guard breaks this cell rather than passing quietly.

Everything here runs on SQLite, so a venue with no scratch database still catches a regression on this
route; no claim about the PostgreSQL dialect is made or needed by these cells.
"""

import json
from datetime import UTC, datetime, timedelta
from typing import Annotated
from unittest.mock import MagicMock, patch

import pytest
from fastapi import FastAPI
from fastapi import Query as QueryFactory
from server.dependencies import get_current_user, get_db
from server.routes import audit as audit_routes
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from starlette.testclient import TestClient

#: The eleven names the route declares, written out here on purpose: the production set is DERIVED from
#: the signature, so this literal list is the independent second reading that catches the derivation
#: drifting (a param declared without ``Query(...)`` would vanish from the derived set and stay here).
#: ``after_id`` arrived with the keyset cursor, and joining this list was its only edit: a parameter is
#: accepted because it is declared, which is the whole reason the set is derived and not kept by hand.
DECLARED = [
    "user",
    "key",
    "start_date",
    "end_date",
    "days",
    "hours",
    "event_type",
    "executor_id",
    "limit",
    "offset",
    "after_id",
]

BASE = datetime(2026, 11, 19, 9, 0, 0, tzinfo=UTC)
ROWS = [
    (1, "login_succeeded", "alice"),
    (2, "command_executed", "bob"),
    (3, "login_succeeded", "alice"),
    (4, "secret_replaced", "bob"),
    (5, "command_executed", "alice"),
]

_OPEN_SESSIONS: list = []
_STARTED_PATCHERS: list = []


@pytest.fixture(autouse=True)
def _release_sessions():
    original = audit_routes._is_admin
    yield
    while _OPEN_SESSIONS:
        _OPEN_SESSIONS.pop().close()
    while _STARTED_PATCHERS:
        _STARTED_PATCHERS.pop().stop()
    audit_routes._is_admin = original


def _sqlite_factory():
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})

    # The #634 house rule: a sqlite engine a test builds installs FK enforcement rather than adding
    # to the frozen blind baseline. Inert on this table — `AuditEvent` declares no foreign key — and
    # still the right thing to write in a new file.
    @event.listens_for(engine, "connect")
    def _fk(dbapi_conn, _rec):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    from core.iam.models import AuditEvent

    AuditEvent.__table__.create(engine)
    return sessionmaker(bind=engine)


def _seed(SessionLocal):
    from core.iam.models import AuditEvent

    with SessionLocal() as s:
        for rid, event_type, user_id in ROWS:
            s.add(
                AuditEvent(
                    id=rid,
                    event_type=event_type,
                    user_id=user_id,
                    timestamp=BASE + timedelta(minutes=rid - 1),
                    fields=json.dumps({"session_id": f"s-{rid}"}),
                )
            )
        s.commit()


def _app(SessionLocal, *, user_id="auditor-1", is_admin=True, tier="auditor"):
    """The real router over a real session; ``tier`` drives the live gate, as in #607 and #1692."""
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
    patcher = patch.object(RoleManager, "get_user_permissions", return_value={42: tier})
    patcher.start()
    _STARTED_PATCHERS.append(patcher)
    return app


def _get(app, params=None):
    return TestClient(app, raise_server_exceptions=False).get(
        "/api/v1/audit", params=params if params is not None else {}
    )


def _ids(body):
    return [e["id"] for e in body["events"]]


class TestUndeclaredNameIsRefused:
    """The defect, and the only cell that could have gone red at base for the right reason."""

    def test_a_camelcase_slip_is_refused_and_names_the_key(self):
        """`?eventType=login` is the request a human types. It used to be answered 200 with every
        event type in the log; now it says which name it did not accept."""
        SessionLocal = _sqlite_factory()
        _seed(SessionLocal)
        resp = _get(_app(SessionLocal), {"eventType": "login"})
        assert resp.status_code == 422, resp.text
        detail = resp.json()["detail"]
        assert detail[0]["type"] == "extra_forbidden", detail
        assert detail[0]["loc"] == ["query", "eventType"], detail
        assert detail[0]["msg"] == "Extra inputs are not permitted", detail
        assert len(detail) == 1, detail

    def test_the_refusal_is_the_name_not_the_value(self):
        """An undeclared key with an EMPTY value is still a lie waiting to happen, and two of them
        produce two items — the check walks names, not values."""
        SessionLocal = _sqlite_factory()
        _seed(SessionLocal)
        app = _app(SessionLocal)
        empty = _get(app, {"eventType": ""})
        assert empty.status_code == 422, empty.text
        both = _get(app, {"eventType": "login", "startDate": "2026-11-01"})
        assert both.status_code == 422, both.text
        names = sorted(item["loc"][1] for item in both.json()["detail"])
        assert names == ["eventType", "startDate"], names

    def test_a_declared_filter_beside_an_undeclared_name_is_refused_for_the_undeclared_one_only(
        self,
    ):
        """The widened-check negative: the refusal must not sweep up the valid half of the request.
        `event_type` is declared and legal here, so it never appears in the answer."""
        SessionLocal = _sqlite_factory()
        _seed(SessionLocal)
        resp = _get(_app(SessionLocal), {"event_type": "login_succeeded", "bogus": "1"})
        assert resp.status_code == 422, resp.text
        detail = resp.json()["detail"]
        assert [item["loc"] for item in detail] == [["query", "bogus"]], detail


class TestDeclaredNamesStillPass:
    """Every accepted name, and the two paths a refusal mechanism most often breaks."""

    def test_all_declared_filter_names_answer_200_together(self):
        """One request, every declared name but the cursor, each with a legal value. If the derived
        set ever loses a member — a parameter declared some other way, a rename — this cell goes red."""
        SessionLocal = _sqlite_factory()
        _seed(SessionLocal)
        params = {
            "user": "alice",
            "key": "db/password",
            "start_date": "2026-11-19T00:00:00+00:00",
            "end_date": "2026-11-20T00:00:00+00:00",
            "days": 7,
            "hours": 24,
            "event_type": "login_succeeded",
            "executor_id": "exec-1",
            "limit": 10,
            "offset": 0,
        }
        resp = _get(_app(SessionLocal), params)
        assert resp.status_code == 200, resp.text
        assert set(params) == set(DECLARED) - {"after_id"}, "the cell and the literal list move together"

    def test_the_cursor_name_is_accepted_by_the_guard_and_honored_by_the_page(self):
        """``after_id`` is the eleventh name, and it arrives by declaration alone.

        It is proven here rather than in the request above because that one asks `key` and
        `executor_id`, and both read the fields document through a JSON cast this file's SQLite engine
        answers empty for — so no cursor value names a row inside that filter set, on this dialect.
        Asked beside a filter that does admit rows, the cursor is served: the guard accepts the name
        (a derived set that had lost it would answer 422) and the page comes back with the rows that
        follow it in the review order. `limit` and `offset` stay at their defaults, since a non-zero
        offset beside a cursor is refused by the paging arm for its own reason.
        """
        SessionLocal = _sqlite_factory()
        _seed(SessionLocal)
        resp = _get(_app(SessionLocal), {"event_type": "login_succeeded", "after_id": 3})
        assert resp.status_code == 200, resp.text
        assert _ids(resp.json()) == [1], resp.json()

    def test_a_request_with_no_params_at_all_behaves_exactly_as_the_explicit_defaults(self):
        """The shipped default path — `GET /api/v1/audit` with an empty query string — is what every
        caller hits first, and it must be untouched by a refusal added beside it. Pinned against the
        same route asked with the defaults spelled out, so this is a comparison and not a vibe."""
        SessionLocal = _sqlite_factory()
        _seed(SessionLocal)
        app = _app(SessionLocal)
        bare = _get(app)
        spelled = _get(app, {"limit": 100, "offset": 0})
        assert bare.status_code == 200, bare.text
        assert bare.json() == spelled.json(), (bare.json(), spelled.json())
        assert _ids(bare.json()) == [5, 4, 3, 2, 1], bare.json()
        assert bare.json()["total"] == 5, bare.json()

    def test_a_declared_name_out_of_its_own_range_keeps_fastapis_error_not_this_one(
        self,
    ):
        """Two different 422s must stay distinguishable: `limit=0` violates a declared bound, and its
        answer is FastAPI's `less_than_equal`/`greater_than_equal` item, never `extra_forbidden`. If
        the name check ever ran over values, this is where it shows."""
        SessionLocal = _sqlite_factory()
        _seed(SessionLocal)
        app = _app(SessionLocal)
        resp = _get(app, {"limit": 0})
        assert resp.status_code == 422, resp.text
        types = {item["type"] for item in resp.json()["detail"]}
        assert "extra_forbidden" not in types, resp.json()["detail"]
        assert any("limit" in item["loc"] for item in resp.json()["detail"]), resp.json()["detail"]

    def test_a_denied_caller_is_denied_before_any_name_is_discussed(self):
        """The gate still runs first, so the refusal never teaches an under-privileged caller which
        names this route accepts. Same request, read-tier caller: 403, not 422."""
        SessionLocal = _sqlite_factory()
        _seed(SessionLocal)
        app = _app(SessionLocal, user_id="reader-1", is_admin=False, tier="read")
        resp = _get(app, {"eventType": "login"})
        assert resp.status_code == 403, resp.text
        assert "eventType" not in resp.text, resp.text


class TestTheNameIsAnsweredBeforeTheCursor:
    """The ruled ordering, pinned: an undeclared name is answered before either cursor arm is.

    The route refuses two cursor shapes from its own body — an ``after_id`` that names no row this caller
    can read, and an ``after_id`` carried beside a non-zero ``offset`` — while the name check resolves as a
    dependency, ahead of the body. So a request that is wrong in both ways at once is answered for its
    name, which is the half the caller can fix without guessing which row they meant. Both cursor arms are
    asked with the name absent as well, because two 422s on their own would only prove the guard fires
    often, not that it comes first.
    """

    # `routes/audit.py::_refuse_undeclared_query_params` is reached through a `Depends` parameter, so it
    # answers before `routes/audit.py::audit_list` gets to the cursor refusals written in its body.
    def test_an_undeclared_name_is_answered_before_either_cursor_shape_is(self):
        SessionLocal = _sqlite_factory()
        _seed(SessionLocal)
        app = _app(SessionLocal)

        for params in (
            {"bogus": "1", "after_id": 999},  # the name beside an unresolvable cursor
            {"bogus": "1", "after_id": 3, "offset": 5},  # the name beside the two-arms disagreement
        ):  # both directions of the cursor, the two shapes F-1730-a named
            resp = _get(app, params)
            assert resp.status_code == 422, f"{params}: {resp.status_code} {resp.text}"
            detail = resp.json()["detail"]
            assert [(item["type"], item["loc"]) for item in detail] == [
                ("extra_forbidden", ["query", "bogus"])
            ], f"{params}: {detail}"

        for params, wording in (
            ({"after_id": 999}, "names no row"),
            ({"after_id": 3, "offset": 5}, "one way at a time"),
        ):
            resp = _get(app, params)
            assert resp.status_code == 400, f"{params}: {resp.status_code} {resp.text}"
            assert wording in resp.json()["detail"], f"{params}: {resp.json()}"


#: F-1710-a's control handler has to declare a parameter in both legal styles, and ruff B008 keeps a
#: call out of an argument default (its exemption list is scoped to the dependency-injection sites,
#: which is right — a widened ignore would stop the rule catching anything else). Ruff's own remedy is
#: a module-level singleton, so the two Query objects these are are built once, here.
_PLAIN_QUERY_DEFAULT = QueryFactory(None, ge=1)
_ANNOTATED_QUERY_METADATA = QueryFactory(ge=1)


class TestTheAcceptedSetIsDerived:
    """The mechanism the spec asked for — no hand-kept allowlist — pinned so it stays that way."""

    def test_the_derived_set_equals_the_declared_parameters(self):
        """The human list is the independent witness. Production derives the accepted set from the
        signature; this cell holds that derived set to the eleven names a reader can check by eye.

        F-1710-a named the shape this cell used to have: it re-computed the same expression production
        uses, so the comparison could not disagree by construction and only the list beside it carried
        content. A comparison against yourself is not a test, so the re-derivation is gone and the
        independent half is what remains — plus the two-style control below, which is the case the
        old expression could not see at all.
        """
        derived = set(audit_routes._AUDIT_QUERY_PARAMS)
        assert derived == set(DECLARED), sorted(derived ^ set(DECLARED))

    def test_a_parameter_declared_either_legal_way_is_accepted(self):
        """F-1710-a's paired negative, made permanent: one handler, both declaration styles, and
        exactly the two declared names land in the accepted set.

        Reading only the assigned default returns ``{'plain'}`` here, and that would answer 422 to a
        caller who named a real parameter — a refusal against a legitimate request, which is the one
        failure this route must not add while removing another. A parameter with an ordinary default is
        refused a place in the set too; injected dependencies are pinned by the cell below, against the
        live route rather than a copy.
        """

        def handler(
            plain: str | None = _PLAIN_QUERY_DEFAULT,
            annotated: Annotated[int | None, _ANNOTATED_QUERY_METADATA] = None,
            not_a_query: str = "an ordinary default is not a declared query name",
        ) -> None:
            """A signature carrying both declaration styles for the derivation to read."""

        names = audit_routes.declared_query_params(handler)
        assert names == frozenset({"plain", "annotated"}), sorted(names)
        assert "not_a_query" not in names, sorted(names)

    def test_dependency_parameters_are_not_query_names(self):
        """The negative half of the derivation: `auth_user`, `db` and the strict-query dependency are
        in the signature and must NOT be accepted from the query string."""
        for name in ("auth_user", "db", "_strict_query"):
            assert name not in audit_routes._AUDIT_QUERY_PARAMS, name
        SessionLocal = _sqlite_factory()
        _seed(SessionLocal)
        resp = _get(_app(SessionLocal), {"db": "x"})
        assert resp.status_code == 422, resp.text
        assert resp.json()["detail"][0]["loc"] == ["query", "db"], resp.json()["detail"]
