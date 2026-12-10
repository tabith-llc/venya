# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#743 — the agent attestation door: the C-1 admission check, its named refusal family,
and the mint/renew/redeem ceremony.

TWO FACES, each with the instrument its claim needs:

The DOOR face rides the SHIPPED SessionMiddleware over a real SQLite store: the agent
credential is identified at the middleware (the plane this leg added), the role gate re-reads
the grantor's live standing, and the shipped ``_c1_agent_admission`` runs where the two real
user-plane doors place it — after identity, before any state moves. The MANDATORY paired
negative lives here (R-3334 Decision 3 condition 1): an agent whose ceiling is provably
exceeded is REFUSED AT THE DOOR, crossing the real middleware path — the #730 stubbed-gate
class is the named failure. Every refusal arm is a cell beside its positive control, and every
refusal names one reason from the frozen vocabulary, increments
venya_agent_admission_refusals_total, and writes its audit row in its own transaction.

The CEREMONY face exercises the real mint/renew/redeem routes over the real store with the
grantor's identity presented at the dependency seam (the test_executor_enrollment.py idiom —
the middleware's token validation is the shipped plane's own claim, witnessed by its own
suite; a latent human-plane defect on the SQLite face is reported beside this file, not
silent-fixed here). The ceremony cells carry Decisions 1, 2 and 4: the evidence face reads
back, the challenge covers redemption AND renewal, the credential's lifetime is DERIVED from
the anchor at mint and fixed there, and a refused redemption leaves the row UNATTESTED.

Door state for this leg: the diff touches no ``revocation_read.py`` line and no ``bounded_read``
call site (re-derived at the tip: ``git diff <base>..HEAD | grep -c bounded_read`` reads 0), so
the door-OFF SQLite face is evidence at this seam; the run names its state.
"""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock

from core.iam.agent_session_cap import AGENT_SESSION_CAP_KEY
from core.iam.models import (
    Agent,
    AgentCredential,
    AuditEvent,
    Base,
    Role,
    RoleMember,
    Session,
    User,
    VenyaConfig,
)
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import Depends, FastAPI, Request
from server import metrics
from server.config import ServerConfig
from server.dependencies import get_current_user, get_db, require_role, require_user_identity
from server.middleware.auth import SessionMiddleware
from server.routes import executors as executors_routes
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from starlette.testclient import TestClient

SITE = "test/probe-c1"

#: The host key the ceremony signs with, and the wrong key the paired negatives present.
_HOST_KEY = ec.generate_private_key(ec.SECP256R1())
_WRONG_KEY = ec.generate_private_key(ec.SECP256R1())


def _pem(key) -> str:
    return (
        key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )


def _sign(key, message: str) -> str:
    return base64.b64encode(key.sign(message.encode("utf-8"), ec.ECDSA(hashes.SHA256()))).decode("ascii")


def _session():
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _rec):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)(), engine


class _Backend:
    """The app-state backend the middleware and the refusal-audit writer consult."""

    def __init__(self, db):
        self._db = db

    def get_session(self):
        return self._db


def _as_utc(value):
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value


def _plant(
    db,
    *,
    cred_issued_at: datetime | None = None,
    cred_expires_at: datetime | None = None,
    cred_token: str = "agent-token-743",
    session_expires_at: datetime | None = None,
    session_alive: bool = True,
    attestation_verified: bool = True,
    attested_at: datetime | None | str = "SET",
    owning_session_id: int | None = "SET",
    cap_seconds: int | None = None,
):
    """Plant a grantor, the role gate can answer for, an owning session, an attested agent
    registry row and its credential. Every knob names the one arm a cell turns."""
    now = datetime.now(UTC)
    if attested_at == "SET":
        attested_at = now - timedelta(hours=1)
    user = User(user_id="grantor-1", display_name="The Grantor", status="active")
    db.add(user)
    role = Role(name="role-rw", permissions="read-write")
    db.add(role)
    db.flush()
    db.add(RoleMember(user_id="grantor-1", role_id=role.id))
    session = Session(
        user_id="grantor-1",
        created_at=now,
        expires_at=session_expires_at if session_expires_at is not None else now + timedelta(hours=1),
        access_token_jti="jti-anchor-1",
    )
    if not session_alive:
        session.expires_at = now - timedelta(hours=1)
    db.add(session)
    db.flush()
    agent = Agent(
        agent_id="a" * 32,
        agent_name="ci-agent",
        grantor_user_id="grantor-1",
        keypair_fingerprint="f" * 64,
        posture_class="plain-disk",
        created_at=now - timedelta(hours=2),
        attestation_challenge="challenge-nonce-743",
        anchor_session_id=session.id,
        anchor_token_jti="jti-anchor-1",
        anchor_session_expires_at=_as_utc(session.expires_at),
        attestation_verified=attestation_verified,
        attested_at=attested_at if attestation_verified else None,
    )
    db.add(agent)
    db.flush()
    cred = AgentCredential(
        agent_pk=agent.id,
        token=cred_token,
        issued_at=cred_issued_at if cred_issued_at is not None else now - timedelta(minutes=10),
        expires_at=cred_expires_at if cred_expires_at is not None else now + timedelta(hours=2),
        owning_session_id=session.id if owning_session_id == "SET" else owning_session_id,
        owning_token_jti="jti-anchor-1",
    )
    db.add(cred)
    if cap_seconds is not None:
        db.add(VenyaConfig(key=AGENT_SESSION_CAP_KEY, value=str(cap_seconds).encode("ascii")))
    db.commit()
    return user, session, agent, cred


def _plant_grantor(db, *, user_id="grantor-1", expires_in_hours=1):
    """A grantor with the role the ceremony gate answers for and a session to anchor to."""
    now = datetime.now(UTC)
    user = User(user_id=user_id, display_name="The Grantor", status="active")
    db.add(user)
    role = Role(name=f"role-{user_id}", permissions="read-write")
    db.add(role)
    db.flush()
    db.add(RoleMember(user_id=user_id, role_id=role.id))
    session = Session(
        user_id=user_id,
        created_at=now,
        expires_at=now + timedelta(hours=expires_in_hours),
        access_token_jti=f"jti-{user_id}",
    )
    db.add(session)
    db.commit()
    return user, session


def _identity(user_id: str, session: Session) -> dict:
    """The user_info shape the middleware's bearer validation produces for a session caller."""
    return {
        "user_id": user_id,
        "session_id": session.id,
        "roles": [],
        "exp": int(_as_utc(session.expires_at).timestamp()),
    }


def _door_app(db):
    """The SHIPPED middleware over a probe that places the shipped C-1 check where the two
    real user-plane doors place it, plus the real ceremony router (the agent-plane ceremony
    refusals ride this face: the middleware identifies the agent, the guard refuses)."""
    app = FastAPI()
    app.state.config = ServerConfig(recovery_code_pepper="743-pepper-not-a-real-one")
    app.state.backend = _Backend(db)
    app.dependency_overrides[get_db] = lambda: db
    app.add_middleware(SessionMiddleware)
    app.include_router(executors_routes.router, prefix="/api/v1")

    @app.post("/api/v1/probe-c1")
    def probe_c1(
        request: Request,
        db=Depends(get_db),  # noqa: B008 -- DI in a default arg
        auth_user: dict = Depends(require_role("read-write")),  # noqa: B008 -- DI in a default arg
    ):
        require_user_identity(auth_user)
        executors_routes._c1_agent_admission(request, db, auth_user, SITE)
        return {"admitted": True}

    return TestClient(app, raise_server_exceptions=False)


def _ceremony_app(db, identity: dict):
    """The real ceremony routes over the real store, the grantor's identity presented at the
    dependency seam (the test_executor_enrollment.py idiom)."""
    app = FastAPI()
    app.state.config = ServerConfig(recovery_code_pepper="743-pepper-not-a-real-one")
    app.state.backend = _Backend(db)
    app.dependency_overrides[get_db] = lambda: db
    app.dependency_overrides[get_current_user] = lambda: identity
    app.include_router(executors_routes.router, prefix="/api/v1")
    return TestClient(app, raise_server_exceptions=False)


def _bearer(client, token):
    client.headers.update({"Authorization": f"Bearer {token}"})
    return client


def _refusal_count(site=SITE, actor_type="agent", reason="cap_exceeded"):
    return metrics.AGENT_ADMISSION_REFUSALS_TOTAL.labels(site=site, actor_type=actor_type, reason=reason)._value.get()


def _refusal_rows(db):
    return db.query(AuditEvent).filter(AuditEvent.event_type == "agent_admission_refused").all()


def _fields(row):
    """The audit row's fields — a Text column with a dict serializer, read back as JSON."""
    return json.loads(row.fields) if isinstance(row.fields, str) else row.fields


# ---------------------------------------------------------------------------------------
# The door face: the C-1 composition and its paired negatives, at the real middleware
# ---------------------------------------------------------------------------------------


def test_live_agent_is_admitted():
    """The positive control: everything holds, the act proceeds. Without this cell the
    refusals below would measure a door that refuses everyone."""
    db, engine = _session()
    try:
        _plant(db)
        resp = _bearer(_door_app(db), "agent-token-743").post("/api/v1/probe-c1")
        assert resp.status_code == 200, (resp.status_code, resp.text)
        assert _refusal_rows(db) == []
    finally:
        db.close()
        engine.dispose()


def test_cap_exceeded_agent_is_refused_at_the_door():
    """THE MANDATORY PAIRED NEGATIVE (R-3334 Decision 3 condition 1): the agent's ceiling is
    provably exceeded — issued five hours ago against the four-hour default cap — and the
    refusal crosses the real middleware path: identification, the role gate on the grantor's
    live standing, then the C-1 check. The #730 stubbed-gate class is the named failure."""
    db, engine = _session()
    try:
        _plant(db, cred_issued_at=datetime.now(UTC) - timedelta(hours=5))
        before = _refusal_count(reason="cap_exceeded")
        resp = _bearer(_door_app(db), "agent-token-743").post("/api/v1/probe-c1")
        assert resp.status_code == 403, (resp.status_code, resp.text)
        assert "cap" in resp.json()["detail"].lower()
        assert _refusal_count(reason="cap_exceeded") == before + 1
        rows = _refusal_rows(db)
        assert len(rows) == 1
        assert _fields(rows[0])["reason"] == "cap_exceeded"
        assert _fields(rows[0])["site"] == SITE
        assert rows[0].actor_type == "agent"
    finally:
        db.close()
        engine.dispose()


def test_explicit_cap_row_refuses_when_exceeded():
    """The cap is a deployment row, not a constant: an explicit one-hour cap refuses an
    agent issued two hours ago (the default cap would have admitted it)."""
    db, engine = _session()
    try:
        _plant(db, cred_issued_at=datetime.now(UTC) - timedelta(hours=2), cap_seconds=3600)
        resp = _bearer(_door_app(db), "agent-token-743").post("/api/v1/probe-c1")
        assert resp.status_code == 403
        assert _refusal_count(reason="cap_exceeded") >= 1
    finally:
        db.close()
        engine.dispose()


def test_derived_expiry_refuses_with_the_expiry_sentence():
    """Decision 4's door half: now >= the derived lifetime refuses, and the wording is the
    (c) §4.1 shape — EXPIRY plus the named repair — not a generic denial."""
    db, engine = _session()
    try:
        _plant(db, cred_expires_at=datetime.now(UTC) - timedelta(seconds=1))
        resp = _bearer(_door_app(db), "agent-token-743").post("/api/v1/probe-c1")
        assert resp.status_code == 403
        detail = resp.json()["detail"].lower()
        assert "expired" in detail and "ceremony" in detail
        assert _refusal_count(reason="derived_expiry") >= 1
    finally:
        db.close()
        engine.dispose()


def test_a_live_session_does_not_rescue_an_expired_credential():
    """The effective ceiling is min(cap, derived lifetime): the owning session is refreshed
    and live, but the derived expiry is fixed at mint — the refusal does not move."""
    db, engine = _session()
    try:
        _plant(
            db,
            cred_expires_at=datetime.now(UTC) - timedelta(minutes=5),
            session_expires_at=datetime.now(UTC) + timedelta(hours=3),
        )
        resp = _bearer(_door_app(db), "agent-token-743").post("/api/v1/probe-c1")
        assert resp.status_code == 403
        assert _refusal_count(reason="derived_expiry") >= 1
    finally:
        db.close()
        engine.dispose()


def test_absent_session_record_refuses_fail_closed():
    """The ruling's own words: session record absent => refuse. The credential's owning
    session id names a row that is gone."""
    db, engine = _session()
    try:
        _plant(db)
        db.query(AgentCredential).first().owning_session_id = 999999
        db.commit()
        resp = _bearer(_door_app(db), "agent-token-743").post("/api/v1/probe-c1")
        assert resp.status_code == 403
        assert _refusal_count(reason="session_absent") >= 1
        assert _fields(_refusal_rows(db)[0])["reason"] == "session_absent"
    finally:
        db.close()
        engine.dispose()


def test_dead_session_is_refused():
    """Liveness is CHECKED, not assumed: the owning session expired an hour ago, so the
    agent's reach ends at the next door contact even though its derived expiry still holds."""
    db, engine = _session()
    try:
        _plant(db, session_alive=False)
        resp = _bearer(_door_app(db), "agent-token-743").post("/api/v1/probe-c1")
        assert resp.status_code == 403
        assert _refusal_count(reason="session_dead") >= 1
        assert _fields(_refusal_rows(db)[0])["reason"] == "session_dead"
    finally:
        db.close()
        engine.dispose()


def test_unverified_binding_is_refused_at_the_door():
    """The #730 arm at this door: a credential whose registry row carries no verified
    attestation is refused HERE, fail-closed — the stubbed-gate class refuses at the door."""
    db, engine = _session()
    try:
        _plant(db, attestation_verified=False)
        resp = _bearer(_door_app(db), "agent-token-743").post("/api/v1/probe-c1")
        assert resp.status_code == 403
        assert _refusal_count(reason="binding_unverified") >= 1
        assert _fields(_refusal_rows(db)[0])["reason"] == "binding_unverified"
    finally:
        db.close()
        engine.dispose()


def test_incomplete_evidence_is_refused():
    """A verified bit with no evidence is a declaration wearing an attestation's name
    (Decision 1 condition 1): attested_at absent, the refusal names binding_unverified."""
    db, engine = _session()
    try:
        _plant(db, attested_at=None)
        resp = _bearer(_door_app(db), "agent-token-743").post("/api/v1/probe-c1")
        assert resp.status_code == 403
        assert _refusal_count(reason="binding_unverified") >= 1
    finally:
        db.close()
        engine.dispose()


def test_unreadable_cap_refuses_rather_than_guesses():
    """A corrupted cap row is a policy disagreement made visible: the check refuses instead
    of reading the default past it."""
    db, engine = _session()
    try:
        _plant(db)
        db.add(VenyaConfig(key=AGENT_SESSION_CAP_KEY, value=b"not-a-number"))
        db.commit()
        resp = _bearer(_door_app(db), "agent-token-743").post("/api/v1/probe-c1")
        assert resp.status_code == 403
        assert _refusal_count(reason="cap_unreadable") >= 1
        assert _fields(_refusal_rows(db)[0])["reason"] == "cap_unreadable"
    finally:
        db.close()
        engine.dispose()


def test_human_caller_returns_before_any_read():
    """The control that bounds the check's blast: a human identity is admitted and the C-1
    check returns before any agent read — the store is never touched for the human plane."""
    recorder = MagicMock(name="db-for-human")
    human = {"user_id": "human-1", "session_id": 1, "roles": ["1"], "exp": 0}
    executors_routes._c1_agent_admission(None, recorder, human, SITE)
    assert recorder.mock_calls == []


def test_unknown_bearer_still_answers_401():
    """The shipped plane is unchanged: a token that names no session and no agent credential
    still gets the 401 it always got."""
    db, engine = _session()
    try:
        resp = _bearer(_door_app(db), "no-such-token").post("/api/v1/probe-c1")
        assert resp.status_code == 401
    finally:
        db.close()
        engine.dispose()


def test_mint_and_renew_refuse_the_agent_plane():
    """Constraint 2's paired negative: the ceremony is the grantor's own human act. An agent
    credential presenting at mint or renew is refused — a renewal presented by the agent's
    own credential is renewal without the same proof."""
    db, engine = _session()
    try:
        _plant(db)
        client = _bearer(_door_app(db), "agent-token-743")
        mint = client.post(
            "/api/v1/agents/mint",
            json={"agent_name": "x", "posture_class": "plain-disk", "public_key_pem": _pem(_HOST_KEY)},
        )
        assert mint.status_code == 403
        assert "human act" in mint.json()["detail"].lower()
        renew = client.post("/api/v1/agents/renew", json={"agent_id": "a" * 32})
        assert renew.status_code == 403
    finally:
        db.close()
        engine.dispose()


def test_refusal_family_vocabulary_is_closed_and_pinned():
    """Decision 3 condition 3: the label vocabulary is decided HERE, never added silently
    later (#654's re-split warning). A new reason or a new label is a ruling — this cell is
    where the ruling shows."""
    assert metrics.AGENT_ADMISSION_REFUSAL_REASONS == (
        "binding_unverified",
        "session_absent",
        "session_dead",
        "derived_expiry",
        "cap_exceeded",
        "cap_unreadable",
        "core_unavailable",
    )
    assert tuple(metrics.AGENT_ADMISSION_REFUSALS_TOTAL._labelnames) == ("site", "actor_type", "reason")


# ---------------------------------------------------------------------------------------
# The ceremony face: mint / renew / redeem at the real router over the real store
# ---------------------------------------------------------------------------------------


def _mint(client, name="ci-agent", posture="plain-disk", pem=None):
    return client.post(
        "/api/v1/agents/mint",
        json={"agent_name": name, "posture_class": posture, "public_key_pem": pem or _pem(_HOST_KEY)},
    )


def test_full_ceremony_mint_redeem_stores_the_evidence_face():
    """Decisions 1+2+4 in one run: the mint captures the anchor (the session's expiry AT
    THAT MOMENT), the host key answers the domain-separated challenge, the redemption stores
    the evidence face in the same transaction as the verified bit, and the credential's
    lifetime is DERIVED from the anchor — fixed there."""
    db, engine = _session()
    try:
        _, session = _plant_grantor(db)
        anchor_expiry = session.expires_at
        client = _ceremony_app(db, _identity("grantor-1", session))
        mint = _mint(client)
        assert mint.status_code == 201, (mint.status_code, mint.text)
        body = mint.json()
        redeem = client.post(
            "/api/v1/agents/redeem",
            json={
                "enrollment_token": body["enrollment_token"],
                "public_key_pem": _pem(_HOST_KEY),
                "signature": _sign(_HOST_KEY, body["attestation_message"]),
            },
        )
        assert redeem.status_code == 200, (redeem.status_code, redeem.text)
        rbody = redeem.json()
        # Decision 1: the evidence face reads back — what was challenged, against which
        # session credential, when, and the verified bit.
        att = rbody["attestation"]
        assert att["verified"] is True
        assert att["challenge"] == body["challenge"]
        assert att["anchor_session_id"] == session.id
        assert att["anchor_token_jti"] == "jti-grantor-1"
        agent = db.query(Agent).filter(Agent.agent_id == rbody["agent_id"]).one()
        assert agent.attestation_verified is True
        assert agent.attested_at is not None
        assert agent.attestation_challenge == body["challenge"]
        # Decision 4: the credential's expiry IS the anchor's expiry at mint.
        cred = db.query(AgentCredential).filter(AgentCredential.agent_pk == agent.id).one()
        assert _as_utc(cred.expires_at) == _as_utc(anchor_expiry)
        assert cred.owning_session_id == session.id
    finally:
        db.close()
        engine.dispose()


def test_a_session_refresh_does_not_extend_the_credential():
    """Decision 4 condition 1: the anchor is the token presented at mint. The owning session
    refreshes into a longer life AFTER the mint — the credential's derived expiry does not
    move; a longer reach requires re-mint."""
    db, engine = _session()
    try:
        _, session = _plant_grantor(db, expires_in_hours=1)
        client = _ceremony_app(db, _identity("grantor-1", session))
        mint = _mint(client).json()
        # The session refreshes after the mint (a longer life), before the redemption.
        session.expires_at = datetime.now(UTC) + timedelta(hours=8)
        db.commit()
        redeem = client.post(
            "/api/v1/agents/redeem",
            json={
                "enrollment_token": mint["enrollment_token"],
                "public_key_pem": _pem(_HOST_KEY),
                "signature": _sign(_HOST_KEY, mint["attestation_message"]),
            },
        )
        assert redeem.status_code == 200, (redeem.status_code, redeem.text)
        agent = db.query(Agent).one()
        assert _as_utc(agent.anchor_session_expires_at) != _as_utc(session.expires_at)
        cred = db.query(AgentCredential).one()
        assert _as_utc(cred.expires_at) == _as_utc(agent.anchor_session_expires_at)
    finally:
        db.close()
        engine.dispose()


def test_redeem_refuses_a_different_host_key():
    """d1 §4's no-silent-re-binding: the re-presented key must BE the registered key. A
    stolen agent slot does not walk to another machine, and the refused redemption leaves
    the registry row UNATTESTED."""
    db, engine = _session()
    try:
        _, session = _plant_grantor(db)
        client = _ceremony_app(db, _identity("grantor-1", session))
        mint = _mint(client).json()
        redeem = client.post(
            "/api/v1/agents/redeem",
            json={
                "enrollment_token": mint["enrollment_token"],
                "public_key_pem": _pem(_WRONG_KEY),
                "signature": _sign(_HOST_KEY, mint["attestation_message"]),
            },
        )
        assert redeem.status_code == 403
        assert "host key" in redeem.json()["detail"].lower()
        agent = db.query(Agent).one()
        assert agent.attestation_verified is False
        assert agent.attested_at is None
        assert db.query(AgentCredential).count() == 0
    finally:
        db.close()
        engine.dispose()


def test_redeem_refuses_a_replayed_old_nonce():
    """Decision 1 condition 2: the challenge covers renewal. A renew re-issues the nonce;
    a proof signed against the OLD challenge answers a nonce the row no longer holds."""
    db, engine = _session()
    try:
        _, session = _plant_grantor(db)
        client = _ceremony_app(db, _identity("grantor-1", session))
        first = _mint(client).json()
        renew = client.post("/api/v1/agents/renew", json={"agent_id": first["agent_id"]})
        assert renew.status_code == 200, (renew.status_code, renew.text)
        second = renew.json()
        assert second["challenge"] != first["challenge"]
        # The replayed proof: signed against the FIRST ceremony's message.
        replay = client.post(
            "/api/v1/agents/redeem",
            json={
                "enrollment_token": second["enrollment_token"],
                "public_key_pem": _pem(_HOST_KEY),
                "signature": _sign(_HOST_KEY, first["attestation_message"]),
            },
        )
        assert replay.status_code == 403
        detail = replay.json()["detail"].lower()
        assert "nonce" in detail or "signature" in detail
        # The new nonce answers correctly.
        fresh = client.post(
            "/api/v1/agents/redeem",
            json={
                "enrollment_token": second["enrollment_token"],
                "public_key_pem": _pem(_HOST_KEY),
                "signature": _sign(_HOST_KEY, second["attestation_message"]),
            },
        )
        assert fresh.status_code == 200, (fresh.status_code, fresh.text)
    finally:
        db.close()
        engine.dispose()


def test_redeem_token_is_single_use():
    """b1's shape: the enrollment token is spent at redemption — a second redemption of the
    same token is refused."""
    db, engine = _session()
    try:
        _, session = _plant_grantor(db)
        client = _ceremony_app(db, _identity("grantor-1", session))
        mint = _mint(client).json()
        payload = {
            "enrollment_token": mint["enrollment_token"],
            "public_key_pem": _pem(_HOST_KEY),
            "signature": _sign(_HOST_KEY, mint["attestation_message"]),
        }
        assert client.post("/api/v1/agents/redeem", json=payload).status_code == 200
        second = client.post("/api/v1/agents/redeem", json=payload)
        assert second.status_code == 403
        assert "single-use" in second.json()["detail"].lower()
    finally:
        db.close()
        engine.dispose()


def test_expired_enrollment_token_is_refused():
    """b1's short life: a token past its ten-minute window answers nothing."""
    db, engine = _session()
    try:
        _, session = _plant_grantor(db)
        client = _ceremony_app(db, _identity("grantor-1", session))
        mint = _mint(client).json()
        agent = db.query(Agent).one()
        agent.enrollment_expires_at = datetime.now(UTC) - timedelta(seconds=1)
        db.commit()
        resp = client.post(
            "/api/v1/agents/redeem",
            json={
                "enrollment_token": mint["enrollment_token"],
                "public_key_pem": _pem(_HOST_KEY),
                "signature": _sign(_HOST_KEY, mint["attestation_message"]),
            },
        )
        assert resp.status_code == 403
        assert "expired" in resp.json()["detail"].lower()
    finally:
        db.close()
        engine.dispose()


def test_renew_by_a_non_grantor_is_refused():
    """The ceremony belongs to the grantor: another authenticated human renewing someone
    else's agent is refused."""
    db, engine = _session()
    try:
        _, g1_session = _plant_grantor(db, user_id="grantor-1")
        _, other_session = _plant_grantor(db, user_id="other-1")
        # Both identities built before any request: the request's get_db closes the session,
        # detaching the planted rows.
        g1_identity = _identity("grantor-1", g1_session)
        other_identity = _identity("other-1", other_session)
        g1 = _ceremony_app(db, g1_identity)
        agent_id = _mint(g1).json()["agent_id"]
        other = _ceremony_app(db, other_identity)
        resp = other.post("/api/v1/agents/renew", json={"agent_id": agent_id})
        assert resp.status_code == 403
        assert "grantor" in resp.json()["detail"].lower()
    finally:
        db.close()
        engine.dispose()


def test_renew_does_not_reset_the_verified_bit():
    """An unanswered renewal must not lock out the credential that already stands: the
    verified bit survives the renew ceremony, and the challenge is re-issued."""
    db, engine = _session()
    try:
        _, session, agent, _cred = _plant(db)
        assert agent.attestation_verified is True
        client = _ceremony_app(db, _identity("grantor-1", session))
        renew = client.post("/api/v1/agents/renew", json={"agent_id": agent.agent_id})
        assert renew.status_code == 200, (renew.status_code, renew.text)
        # Re-query: the request's get_db closed the session, detaching the planted object.
        fresh = db.query(Agent).filter(Agent.agent_id == agent.agent_id).one()
        assert fresh.attestation_verified is True
        assert fresh.attestation_challenge == renew.json()["challenge"]
    finally:
        db.close()
        engine.dispose()
