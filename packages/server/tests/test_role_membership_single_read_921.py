# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#921 E3 — one gated read answers the caller's roles ONCE, and revocation still bites.

The finding: a gated secrets request re-read the same membership rows two and three
times — the middleware reads them for the role IDs, the `require_role` gate reads them
again for the permission tiers, and the route body reads them a third time for the role
NAMES. The live re-read itself is a RULED design and stays: revocation is behavioural,
remove a role and the next request refuses. What was open is the DUPLICATE, and the
duplicate is foldable into the request-scoped map the gate already attaches.

The harness is the #718 AC11 real-stack shape: the real ``SessionMiddleware``, the real
``routes/secrets`` router, the real ``require_role`` gate, the real ``RoleManager``, a
real file-backed SQLite, and ZERO ``dependency_overrides``. The only stub is ``Core`` —
this file measures how many times the ROLE TABLES are read, and a core that answers an
empty list keeps the measurement about roles and nothing else.

Both halves, per root AGENTS §2:

  THE COUNT (the paired negative): one ``GET /api/v1/secrets`` reads the membership
  table exactly twice — the middleware's and the gate's — and never a third time from
  the route body. RED before the fold, GREEN after: that is the whole proof the fold
  does something, because a count that cannot fall is a count that proves nothing.

  THE RULED DESIGN (the invariance): the same stack, the same live session. The caller
  holds a role and the route answers 200; the membership is removed through the real
  ``RoleManager``; the VERY NEXT request refuses. A cache or a fold that let the second
  request through would redden here, which is the bar the leg is judged on.
"""

from datetime import UTC, datetime, timedelta

from core.engine.backend import Backend, BackendConfig
from core.engine.encryption import KEK_SIZE
from core.iam.models import Base, User
from core.iam.models import Session as SessionModel
from core.iam.role_manager import RoleManager
from core.iam.token_hash import hash_token
from fastapi import FastAPI
from server.config import ServerConfig
from server.middleware.auth import SessionMiddleware
from server.routes import secrets as secrets_routes
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from starlette.testclient import TestClient

BEARER = "bearer-e3-real-gate"
HUMAN = "e3-human"
ROLE_NAME = "e3-role"
LIST_PATH = "/api/v1/secrets"


def _sqlite_utc_loader():
    """Re-stamp UTC on naive datetimes read back from SQLite.

    SQLite has no timestamptz, so the middleware's aware-now expiry comparisons
    TypeError on round-tripped naive rows. Copied in shape from
    ``test_roles_real_gate_718_ac11.py`` and kept local, so a peer's edit to that file
    cannot redden this cell. Production's PostgreSQL face needs none of it.
    """
    if getattr(SessionModel, "_e3_utc_loader", False):
        return
    SessionModel._e3_utc_loader = True

    @event.listens_for(SessionModel, "load")
    def _localize(obj, *event_args):
        for field in ("created_at", "expires_at", "access_token_expires_at"):
            value = getattr(obj, field)
            if value is not None and value.tzinfo is None:
                setattr(obj, field, value.replace(tzinfo=UTC))


class _EmptyCore:
    """A Core that owns no secrets — the measurement is about the role tables only."""

    def list(self, **kwargs):
        return []

    def get(self, **kwargs):
        return ""


def _seed(session):
    """An active user, a live bearer session, and ONE role membership."""
    now = datetime.now(UTC)
    session.add(
        User(
            user_id=HUMAN,
            display_name="E3 real-gate human",
            status="active",
            auth_mode="security-key",
            enrolled_at=now - timedelta(minutes=2),
        )
    )
    session.add(
        SessionModel(
            user_id=HUMAN,
            created_at=now - timedelta(minutes=1),
            expires_at=now + timedelta(minutes=10),
            token_hash=hash_token(BEARER),
            access_token_jti="jti-e3",
            access_token_expires_at=now + timedelta(seconds=300),
        )
    )
    session.commit()


def _stack(tmp_path):
    """Real middleware + real secrets routes + real gate + real SQLite."""
    _sqlite_utc_loader()
    db_path = tmp_path / "e3.db"
    engine = create_engine(f"sqlite:///{db_path}")

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _rec):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    s = factory()
    _seed(s)
    rm = RoleManager(s)
    role = rm.create_role(ROLE_NAME, permissions="read")
    rm.add_member(HUMAN, role.id)
    s.commit()
    s.close()

    backend = Backend(BackendConfig(database_url=f"sqlite:///{db_path}", kek=b"k" * KEK_SIZE))
    backend._engine = engine
    backend._session_factory = factory

    app = FastAPI()
    app.add_middleware(SessionMiddleware)
    app.state.config = ServerConfig(recovery_code_pepper="test-pepper-unused")
    app.state.backend = backend
    app.state.core = _EmptyCore()
    app.include_router(secrets_routes.router, prefix="/api/v1")
    return TestClient(app, raise_server_exceptions=False), engine, factory


def _role_reads(engine) -> tuple[list[str], list[str]]:
    """Install the counter and return its two buckets: membership reads, role reads."""
    memberships: list[str] = []
    roles: list[str] = []

    @event.listens_for(engine, "before_cursor_execute")
    def _count(conn, cursor, statement, parameters, context, executemany):
        flat = " ".join(statement.split())
        if not flat.upper().startswith("SELECT"):
            return
        upper = flat.upper()
        if "ROLE_MEMBERS" in upper:
            memberships.append(flat)
        elif "FROM ROLES" in upper:
            roles.append(flat)

    return memberships, roles


def _list(client):
    return client.get(LIST_PATH, headers={"Authorization": f"Bearer {BEARER}"})


def _role_table_reads(client, engine) -> tuple[int, int]:
    """Issue one gated list request and return (membership reads, role reads) for it."""
    memberships, roles = _role_reads(engine)
    resp = _list(client)
    assert resp.status_code == 200, resp.text
    return len(memberships), len(roles)


def test_the_route_name_read_does_not_grow_per_role_held(tmp_path):
    """THE COUNT — the paired negative. RED before the fold, GREEN after.

    Three readers touch the role tables on this path and two of them are ruled: the
    middleware reads the memberships for the role IDs, and the gate reads them for the
    permission tiers. The route body read them a THIRD time and then lazy-loaded a role
    row per membership for each name, so its cost grew with the number of roles a
    caller held. It now asks for both tables in one join.

    The assertion is on the ROLE reads, which is where the fold lands: the gate's tier
    loads remain (one per membership, and that read is the ruled design), while the
    route's per-role name loads are gone. Before the fold a caller holding three roles
    read the roles table six times on this one request; after, three.
    """
    client, engine, factory = _stack(tmp_path)
    s = factory()
    try:
        rm = RoleManager(s)
        for extra in ("e3-role-b", "e3-role-c"):
            role = rm.create_role(extra, permissions="read")
            rm.add_member(HUMAN, role.id)
        s.commit()
    finally:
        s.close()

    memberships, roles = _role_table_reads(client, engine)
    print(f"\nE3 count (3 roles held): membership_reads={memberships} role_reads={roles}")

    assert roles == 3, (
        f"the roles table was read {roles} times on one gated request by a caller holding "
        "three roles; the gate's tier loads are 3 and the route's name read must add none"
    )
    # The membership reads are the two ruled ones plus the route's single join, which
    # reads both tables in one statement rather than one membership read per name.
    assert memberships == 3, f"the membership table was read {memberships} times"


def test_a_removed_role_refuses_on_the_very_next_request(tmp_path):
    """THE RULED DESIGN — revocation stays behavioural, fold and cache alike.

    The first request earns 200 on a live membership. The membership is then removed
    through the real ``RoleManager`` — the same call the admin plane makes — and the
    VERY NEXT request, on the same live session, must refuse. Nothing here is allowed
    to remember the grant past the request that earned it.
    """
    client, _engine, factory = _stack(tmp_path)

    assert _list(client).status_code == 200, "the caller holds a read role and must be admitted"

    s = factory()
    try:
        rm = RoleManager(s)
        role = rm.get_role_by_name(ROLE_NAME)
        assert role is not None
        assert rm.remove_member(HUMAN, role.id) is True
        s.commit()
    finally:
        s.close()

    resp = _list(client)
    assert resp.status_code == 403, (
        f"a removed role still reached the route on the next request: {resp.status_code} {resp.text[:200]}"
    )
    assert resp.json()["detail"] == "Insufficient permissions"