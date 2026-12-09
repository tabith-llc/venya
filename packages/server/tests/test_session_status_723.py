# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Truth table for the execution-session status read (#723 AC1-AC4, AC6).

``GET /executors/sessions/{session_id}/status`` answers a caller that holds
only a retained session id: ran (with its stored rc), did_not_run, or
still_running — and the fourth refusal: an unknown id and another user's id
both answer 404, and neither may ever answer ``still_running``.

The cells that carry the weight:

- the AC2 pair: a session whose ``completed_at`` reads NULL (the #513 claim
  rolled back with the failed relay) behind a ``relay_timeout`` audit row
  answers ``still_running`` — it may AGREE with the audit, never contradict
  it — and a bare session with no evidence at all answers ``still_running``
  too, because an uncommitted claim (a relay in flight) reads exactly like a
  never-submitted session from a concurrent read. Absence never vouches for
  "did not run"; only the pre-execution records do.
- the AC3 absence cell with its control: the response carries no
  stdout/stderr/command/command_argv, and the predicate that says so is
  shown capable of red on a body that does.
- the AC1 negatives: unknown → 404, another user's → 404 (not a liveness
  answer about someone else's row), unauthenticated → 401.
- the AC6 cell: the outcome columns the answer is built from already exist;
  a leg that adds one has mis-read the model.
"""

from datetime import UTC, datetime, timedelta

import pytest
from core.engine.backend import Backend, BackendConfig
from core.engine.encryption import KEK_SIZE
from core.iam.models import (
    AuditEvent,
    Base,
    ExecutionSession,
    Executor,
    Role,
    RoleMember,
    User,
)
from fastapi import FastAPI
from server.dependencies import get_current_user
from server.routes import executors as executors_routes
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from starlette.testclient import TestClient

TEST_USER = {"user_id": "test-user", "roles": ["admin"], "caller": "human"}
OTHER_USER = {"user_id": "other-user", "roles": ["admin"], "caller": "human"}
STATUS_PATH = "/api/v1/executors/sessions/{sid}/status"

#: The #723 answer vocabulary and the fields the response is allowed to carry.
FORBIDDEN_CONTENT_FIELDS = ("stdout", "stderr", "command", "command_argv")


def _carries_content(body: dict) -> list[str]:
    """The AC3 predicate: forbidden field names present in a status body."""
    return [k for k in FORBIDDEN_CONTENT_FIELDS if k in body]


def _seed(s, sid, *, user_id="test-user", exit_code=None, completed=False):
    now = datetime.now(UTC)
    s.add(
        ExecutionSession(
            id=sid,
            user_id=user_id,
            executor_id="exec-1",
            command="",
            created_at=now,
            expires_at=now + timedelta(minutes=10),
            completed_at=now - timedelta(seconds=1) if completed else None,
            exit_code=exit_code,
        )
    )


def _seed_audit(s, sid, event_type, fields, *, user_id="test-user"):
    s.add(
        AuditEvent(
            event_type=event_type,
            user_id=user_id,
            fields=dict(fields, session_id=sid),
            timestamp=datetime.now(UTC),
        )
    )


def _make_stack(tmp_path, name, seed=None, *, auth=True):
    """Real route + real SQLite + seeded rows. No relay transport: the status
    read never relays, so the only fakes are the auth override (or its absence).
    """
    db_path = str(tmp_path / name)
    engine = create_engine(f"sqlite:///{db_path}")

    # #634: SQLite declares every constraint and enforces none until a connection asks.
    # The status read is a truth table over rows, so the constraints stay real here.
    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _rec):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine)

    with SessionLocal() as s:
        admin_role = Role(name="admin", permissions="read-write")
        s.add(admin_role)
        s.flush()
        s.add(User(user_id="test-user", status="active", auth_mode="security-key"))
        s.add(User(user_id="other-user", status="active", auth_mode="security-key"))
        # The sessions below name this executor, and ``executor_id`` is a real FK
        # to ``executors.id`` — with enforcement on it needs the parent row.
        s.add(Executor(id="exec-1", hostname="exec-1", status="active"))
        s.flush()
        s.add(RoleMember(user_id="test-user", role_id=admin_role.id))
        s.add(RoleMember(user_id="other-user", role_id=admin_role.id))
        if seed is not None:
            seed(s)
        s.commit()

    backend = Backend(BackendConfig(database_url=f"sqlite:///{db_path}", kek=b"k" * KEK_SIZE))
    backend._engine = engine
    backend._session_factory = SessionLocal

    app = FastAPI()
    app.state.backend = backend
    if auth:
        app.dependency_overrides[get_current_user] = lambda: TEST_USER
    app.include_router(executors_routes.router, prefix="/api/v1")
    return TestClient(app, raise_server_exceptions=False), SessionLocal


def _get(client, sid):
    return client.get(STATUS_PATH.format(sid=sid))


# --------------------------------------------------------------------------------------
# The three answers, and where each comes from.
# --------------------------------------------------------------------------------------


def test_ran_returns_the_stored_exit_code(tmp_path):
    """The session row's own column — the primary stored fact (AC1 "ran")."""

    def seed(s):
        _seed(s, "s-ran", exit_code=0, completed=True)

    client, _ = _make_stack(tmp_path, "ran", seed)
    r = _get(client, "s-ran")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ran"
    assert body["exit_code"] == 0  # a true zero is the stored answer, not a miss
    assert body["session_id"] == "s-ran"


def test_late_executor_record_answers_ran_with_its_own_rc(tmp_path):
    """The after-abandonment completion: the session row has no rc (the claim
    rolled back), but the executor's forwarded ``command_executed`` record —
    the only channel that can carry a completion the server never saw — does.
    """

    def seed(s):
        _seed(s, "s-late", exit_code=None, completed=False)
        _seed_audit(s, "s-late", "command_executed", {"exit_code": 7, "duration_ms": 412000.0})

    client, _ = _make_stack(tmp_path, "late", seed)
    r = _get(client, "s-late")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ran"
    assert body["exit_code"] == 7


def test_relay_timeout_row_is_still_running_never_did_not_run(tmp_path):
    """AC2, the cell the row exists for. The #513 claim rides the request
    transaction: the timed-out relay rolled its marker back, so the row reads
    ``completed_at IS NULL`` — the same shape as a never-submitted session.
    The audit row says the command WAS sent and its outcome is unknown, so the
    answer must agree with it: still_running, no rc. Rendering "did not run"
    here would contradict the audit and license a double-apply.
    """

    def seed(s):
        _seed(s, "s-to", exit_code=None, completed=False)
        _seed_audit(
            s, "s-to", "command_executed", {"outcome": "relay_timeout", "exit_code": None, "masked_count": None}
        )

    client, _ = _make_stack(tmp_path, "timeout", seed)
    r = _get(client, "s-to")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "still_running"
    assert body["status"] != "did_not_run"
    assert body["exit_code"] is None
    # Non-vacuity: the abandon-worded detail proves the timeout RECORD was
    # found — the bare-session fall-through worded differently and the cell
    # would not distinguish them.
    assert "abandoned" in body["detail"]


def test_transport_failure_row_is_still_running(tmp_path):
    """The #702 transport-family record is the same unknown-outcome moment as
    the timeout row: the command was sent, the outcome is not stored."""

    def seed(s):
        _seed(s, "s-tf", exit_code=None, completed=False)
        _seed_audit(s, "s-tf", "command_executed", {"outcome": "relay_transport_failure", "exit_code": None})

    client, _ = _make_stack(tmp_path, "tf", seed)
    body = _get(client, "s-tf").json()
    assert body["status"] == "still_running"
    assert body["exit_code"] is None
    assert "abandoned" in body["detail"]


def test_credential_refusal_is_did_not_run(tmp_path):
    """Positive pre-execution evidence: the run was refused at the credential
    gate BEFORE the relay — the command never left the server."""

    def seed(s):
        _seed(s, "s-ref", exit_code=None, completed=False)
        _seed_audit(s, "s-ref", "command_rejected", {"outcome": "refused_executor_credential"})

    client, _ = _make_stack(tmp_path, "ref", seed)
    body = _get(client, "s-ref").json()
    assert body["status"] == "did_not_run"
    assert body["exit_code"] is None


def test_pre_sandbox_rejection_is_did_not_run(tmp_path):
    """The executor's 422 CommandRejected lane: the gates run before injection
    and before the sandbox — the command did not run."""

    def seed(s):
        _seed(s, "s-rej", exit_code=None, completed=False)
        _seed_audit(s, "s-rej", "command_rejected", {"reason": "Command rejected: untrusted path"})

    client, _ = _make_stack(tmp_path, "rej", seed)
    body = _get(client, "s-rej").json()
    assert body["status"] == "did_not_run"


def test_replay_refused_is_still_running(tmp_path):
    """The #513 claim gate refused THIS submission because another holds the
    marker: no stored result, and the holder may be mid-execution."""

    def seed(s):
        _seed(s, "s-rep", exit_code=None, completed=False)
        _seed_audit(s, "s-rep", "execution_session_replay_refused", {"outcome": "refused_session_already_completed"})

    client, _ = _make_stack(tmp_path, "rep", seed)
    body = _get(client, "s-rep").json()
    assert body["status"] == "still_running"
    assert "Another submission holds" in body["detail"]


def test_no_evidence_is_still_running_not_did_not_run(tmp_path):
    """AC2's corollary: a bare session — no rc, no audit row — is the shape a
    relay IN FLIGHT has (the claim is uncommitted) as much as the shape a
    never-submitted session has. The read cannot tell them apart, so it does
    not vouch for "did not run"; the safe answer is the unknown one."""

    def seed(s):
        _seed(s, "s-bare", exit_code=None, completed=False)

    client, _ = _make_stack(tmp_path, "bare", seed)
    body = _get(client, "s-bare").json()
    assert body["status"] == "still_running"
    assert body["status"] != "did_not_run"


# --------------------------------------------------------------------------------------
# The fourth refusal: unknown, not-yours, unauthenticated.
# --------------------------------------------------------------------------------------


def test_unknown_id_answers_not_found_and_never_still_running(tmp_path):
    """AC1's paired negative, first half: an id the core has never heard of
    gets 404 — a liveness answer about a nonexistent row would be invented."""
    client, _ = _make_stack(tmp_path, "unknown", lambda s: None)
    r = _get(client, "s-never-existed")
    assert r.status_code == 404
    assert "still_running" not in r.text


def test_another_users_id_answers_not_found(tmp_path):
    """AC1's paired negative, second half + AC4's negative half: another
    user's session id answers 404 — one shape, no existence leak, and never
    ``still_running`` about a row the caller does not own."""

    def seed(s):
        _seed(s, "s-theirs", user_id="other-user", exit_code=None, completed=False)
        _seed_audit(
            s, "s-theirs", "command_executed", {"outcome": "relay_timeout", "exit_code": None}, user_id="other-user"
        )

    client, _ = _make_stack(tmp_path, "theirs", seed)
    r = _get(client, "s-theirs")  # caller is test-user; the row belongs to other-user
    assert r.status_code == 404
    assert "still_running" not in r.text


def test_unauthenticated_poll_is_refused(tmp_path):
    """AC4's negative half, third arm: the route is not public — without a
    credential the read is refused 401, never answered."""

    def seed(s):
        _seed(s, "s-auth", exit_code=0, completed=True)

    client, _ = _make_stack(tmp_path, "auth", seed, auth=False)
    r = _get(client, "s-auth")
    assert r.status_code == 401


def test_the_route_is_not_in_the_public_path_list(tmp_path):
    """AC4: the new route is not added to any public path list — the middleware's
    own list is the instrument."""
    from server.middleware.auth import SessionMiddleware

    assert not any("sessions" in p and "status" in p for p in SessionMiddleware.PUBLIC_PATHS)
    assert not any(p.endswith("/status") for p in SessionMiddleware.PUBLIC_PATHS)


# --------------------------------------------------------------------------------------
# Stage and liveness only (AC3), and the no-migration statement (AC6).
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "sid,seed_kind",
    [
        ("s-c1", "ran"),
        ("s-c2", "timeout"),
        ("s-c3", "rejected"),
        ("s-c4", "bare"),
    ],
)
def test_the_response_body_carries_no_content_fields(tmp_path, sid, seed_kind):
    """AC3, on every answer shape: the body carries the outcome and nothing
    else. The row stores command/stdout/stderr beside the outcome columns; a
    status read that returned them would be a second disclosure door."""

    def seed(s):
        _seed(s, sid, exit_code=0 if seed_kind == "ran" else None, completed=seed_kind == "ran")
        if seed_kind == "timeout":
            _seed_audit(s, sid, "command_executed", {"outcome": "relay_timeout", "exit_code": None})
        if seed_kind == "rejected":
            _seed_audit(s, sid, "command_rejected", {"outcome": "refused_executor_credential"})

    client, _ = _make_stack(tmp_path, f"content-{sid}", seed)
    r = _get(client, sid)
    assert r.status_code == 200
    body = r.json()
    # The control: the predicate reddens on a body that DOES carry a forbidden
    # field, so a pass above is a measurement and not a vacuous zero.
    assert _carries_content({"session_id": "x", "stdout": "secret output"}) == ["stdout"]
    assert _carries_content({"command_argv": ["x"], "status": "ran"}) == ["command_argv"]
    assert _carries_content(body) == [], f"the status body carries content: {_carries_content(body)}"


def test_the_outcome_columns_already_exist_no_migration_added(tmp_path):
    """AC6: the answer is built from columns the model already carries —
    ``completed_at``, ``exit_code`` and the content pair the route must NOT
    return. A leg that adds an outcome column to carry this has mis-read
    ``ExecutionSession``; this cell pins the four so the addition reddens."""
    cols = {c.name for c in ExecutionSession.__table__.columns}
    for needed in ("completed_at", "exit_code", "stdout", "stderr"):
        assert needed in cols, f"ExecutionSession no longer carries {needed} — the model was re-read wrongly"
    # And the response model is the stage-and-liveness set: a content field
    # added to the answer reddens here too.
    assert set(executors_routes.SessionStatusResponse.model_fields) == {"session_id", "status", "exit_code", "detail"}
