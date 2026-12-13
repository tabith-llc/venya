# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

r"""#743 — the agent attestation door: the C-1 admission check, its named refusal family,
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
caller's identity presented at the dependency seam (the test_executor_enrollment.py idiom —
the middleware's token validation is the shipped plane's own claim, witnessed by its own
suite; a latent human-plane defect on the SQLite face is reported beside this file, not
silent-fixed here). The ceremony cells carry Decision 1, Decision 2 and PB-367 agent-renew:
the evidence face reads back, the credential's lifetime is its OWN clock (set at issuance,
re-set at every renewal), renewal is the AGENT'S OWN ACT with its credential (the
grantor-session ceremony at the renew door is gone; the human caller is its paired
negative), and a refused redemption leaves the row UNATTESTED.

Door state for this leg: the diff touches no ``revocation_read.py`` line and no ``bounded_read``
call site, so the door-OFF SQLite face is evidence at this seam; the run names its state. The
re-derive predicate is ``git diff <base>..HEAD -- packages | grep -c 'bounded_read\|revocation_read'``
scoped to the source tree. Two corrections measured at the R-3348 reconcile (refs #916), both
recorded here so the next seat does not re-make them: (1) the earlier ``-- 'packages/*/src'``
form was VACUOUS — a pathspec matching a directory does not include the files beneath it, so it
reads 0 for any diff (measured: 0 lines of diff vs 94948 for ``-- packages``); (2) an UNSCOPED
whole-diff grep reads this docstring quoting the predicate. Scope to ``packages`` and read the
hits, not the count alone.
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
    ExecutionSession,
    Executor,
    Role,
    RoleMember,
    Session,
    User,
    VenyaConfig,
)
from core.iam.token_hash import hash_token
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
        token_hash=hash_token(cred_token),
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
    """The door half of the expiry law (PB-367 agent-renew: the clock is the credential's
    OWN): now >= its lifetime refuses, and the wording is the (c) §4.1 shape — EXPIRY plus
    the named repair — not a generic denial."""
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
    """The effective ceiling is min(cap, the credential's own lifetime): the owning session
    is live and long-lived, but the credential's OWN clock has passed — the refusal does not
    move."""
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


def test_idle_expired_session_no_longer_refuses():
    """The un-chaining cell (PB-367 agent-renew, the settled design — the dogfood
    failure fixed): the owning session IDLE-EXPIRED an hour ago, but its ROW stands and the
    credential's own clock still holds — the door ADMITS. The agent's reach no longer ends
    with the grantor's idle session; revocation (which DELETES the row) still does."""
    db, engine = _session()
    try:
        _plant(db, session_alive=False)
        resp = _bearer(_door_app(db), "agent-token-743").post("/api/v1/probe-c1")
        assert resp.status_code == 200, (resp.status_code, resp.text)
    finally:
        db.close()
        engine.dispose()


def test_grantor_user_inactive_is_refused():
    """session_dead now names the grantor's standing: a disabled user's agent dies at the
    next door contact even while the credential's own clock holds — the kill switch the
    settled design keeps on the user plane."""
    db, engine = _session()
    try:
        _plant(db)
        db.query(User).filter(User.user_id == "grantor-1").first().status = "disabled"
        db.commit()
        resp = _bearer(_door_app(db), "agent-token-743").post("/api/v1/probe-c1")
        assert resp.status_code == 403
        assert _refusal_count(reason="session_dead") >= 1
        assert _fields(_refusal_rows(db)[0])["reason"] == "session_dead"
    finally:
        db.close()
        engine.dispose()


def test_superseded_credential_is_refused_at_the_door():
    """The rotation arm (PB-367 agent-renew): a credential a newer renewal re-issued from is
    stamped superseded and refused HERE — only the newest bearer reaches a door."""
    db, engine = _session()
    try:
        _plant(db)
        cred = db.query(AgentCredential).first()
        cred.superseded_at = datetime.now(UTC)
        db.commit()
        resp = _bearer(_door_app(db), "agent-token-743").post("/api/v1/probe-c1")
        assert resp.status_code == 403
        assert "superseded" in resp.json()["detail"].lower()
        assert _refusal_count(reason="superseded") >= 1
        assert _fields(_refusal_rows(db)[0])["reason"] == "superseded"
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


def test_mint_refuses_the_agent_plane():
    """Constraint 2's paired negative STANDS for MINT: the grant ceremony is the human's
    own act. An agent credential presenting at mint is refused. (Renewal is no longer behind
    this guard — PB-367 agent-renew made it the agent's own act; its paired negative is the
    human caller, beside the renewal cells.)"""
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
    finally:
        db.close()
        engine.dispose()


def test_refusal_family_vocabulary_is_closed_and_pinned():
    """Decision 3 condition 3: the label vocabulary is decided HERE, never added silently
    later (#654's re-split warning). A new reason or a new label is a ruling — this cell is
    where the ruling shows. "superseded" was added by PB-367 agent-renew under the owner's
    settled design (decisions.md ~21:0xZ): rotation stamps the credential a renewal
    re-issued from."""
    assert metrics.AGENT_ADMISSION_REFUSAL_REASONS == (
        "binding_unverified",
        "session_absent",
        "session_dead",
        "derived_expiry",
        "cap_exceeded",
        "cap_unreadable",
        "core_unavailable",
        "superseded",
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
    """Decisions 1+2 in one run (PB-367 agent-renew amends Decision 4's lifetime half): the
    mint captures the anchor (the session's expiry AT THAT MOMENT, kept as evidence), the
    host key answers the domain-separated challenge, the redemption stores the evidence face
    in the same transaction as the verified bit, and the credential carries its OWN clock —
    issued_at + 15 minutes, NOT the anchor's expiry."""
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
        # PB-367 agent-renew: the credential's expiry is its OWN clock — issued + 15 min —
        # NOT the anchor's expiry (the anchor stays as the grant ceremony's evidence).
        cred = db.query(AgentCredential).filter(AgentCredential.agent_pk == agent.id).one()
        assert abs((_as_utc(cred.expires_at) - _as_utc(cred.issued_at)) - timedelta(minutes=15)) < timedelta(seconds=2)
        assert _as_utc(cred.expires_at) != _as_utc(anchor_expiry)
        assert cred.owning_session_id == session.id
    finally:
        db.close()
        engine.dispose()


def test_a_session_refresh_does_not_extend_the_credential():
    """PB-367 agent-renew: the credential's expiry is its OWN clock — issued_at + 15
    minutes, set at issuance. The anchor session's expiry (fixed at mint, kept as evidence)
    derives nothing: a session refresh after the mint moves neither the anchor evidence nor
    the credential's expiry."""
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
        # The anchor stays the mint-time evidence — the refresh does not move it.
        assert _as_utc(agent.anchor_session_expires_at) != _as_utc(session.expires_at)
        cred = db.query(AgentCredential).one()
        # Its OWN clock: exactly the lifetime constant from issuance, and NOT the anchor's.
        assert abs((_as_utc(cred.expires_at) - _as_utc(cred.issued_at)) - timedelta(minutes=15)) < timedelta(seconds=2)
        assert _as_utc(cred.expires_at) != _as_utc(agent.anchor_session_expires_at)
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


def test_redeem_refuses_a_proof_from_another_ceremony():
    """The replay class that survives the renewal change: the attestation message is
    domain-separated to THIS agent and its challenge — a proof signed against ANOTHER
    ceremony's message answers a nonce the row does not hold and is refused. (The old cell
    drove the nonce rotation through the grantor renew ceremony; PB-367 agent-renew made
    renewal credential-borne, and a renewal no longer rotates the challenge — the registry
    row is untouched.)"""
    db, engine = _session()
    try:
        _, session = _plant_grantor(db)
        client = _ceremony_app(db, _identity("grantor-1", session))
        first = _mint(client).json()
        second = _mint(client, name="other-agent").json()
        assert second["challenge"] != first["challenge"]
        # The replayed proof: signed against the OTHER ceremony's message, at THIS row.
        replay = client.post(
            "/api/v1/agents/redeem",
            json={
                "enrollment_token": first["enrollment_token"],
                "public_key_pem": _pem(_HOST_KEY),
                "signature": _sign(_HOST_KEY, second["attestation_message"]),
            },
        )
        assert replay.status_code == 403
        detail = replay.json()["detail"].lower()
        assert "nonce" in detail or "signature" in detail
        # This row's own nonce answers correctly.
        fresh = client.post(
            "/api/v1/agents/redeem",
            json={
                "enrollment_token": first["enrollment_token"],
                "public_key_pem": _pem(_HOST_KEY),
                "signature": _sign(_HOST_KEY, first["attestation_message"]),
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


def _agent_identity(agent, cred):
    """The user_info shape the middleware's agent-credential validation produces (#743 AC-D):
    the grantor's standing plus the plane discriminator and the named credential row."""
    return {
        "user_id": agent.grantor_user_id,
        "session_id": cred.owning_session_id,
        "roles": [],
        "exp": int(_as_utc(cred.expires_at).timestamp()),
        "actor_type": "agent",
        "agent_id": agent.agent_id,
        "agent_credential_id": cred.id,
        "caller": "agent",
    }


def test_renew_refuses_a_human_caller():
    """The renew door's paired negative: renewal is the agent's own act with its own
    credential. A human — even the grantor — is refused here and named the re-grant path."""
    db, engine = _session()
    try:
        _, session, _agent, _cred = _plant(db)
        client = _ceremony_app(db, _identity("grantor-1", session))
        resp = client.post("/api/v1/agents/renew")
        assert resp.status_code == 403
        assert "mint" in resp.json()["detail"].lower()
    finally:
        db.close()
        engine.dispose()


def test_renew_before_expiry_succeeds_and_supersedes():
    """The settled design's positive: the agent presents its own still-valid credential;
    core re-issues on a fresh OWN clock, stamps the presented one superseded, and leaves the
    registry row UNTOUCHED — no re-anchor, no re-challenge, verified bit intact."""
    db, engine = _session()
    try:
        _, session, agent, cred = _plant(db)
        client = _ceremony_app(db, _agent_identity(agent, cred))
        anchor_id = session.id  # captured before the request detaches the planted rows
        resp = client.post("/api/v1/agents/renew")
        assert resp.status_code == 200, (resp.status_code, resp.text)
        body = resp.json()
        new = body["credential"]
        assert body["agent_id"] == agent.agent_id
        assert hash_token(new["token"]) != cred.token_hash  # rotated: the new hash differs from the superseded row's
        # A fresh OWN clock: ~15 minutes from issuance.
        issued = datetime.fromisoformat(new["issued_at"])
        expires = datetime.fromisoformat(new["expires_at"])
        assert abs((expires - issued) - timedelta(minutes=15)) < timedelta(seconds=2)
        # The presented credential is stamped; the registry row is untouched.
        fresh_cred = db.query(AgentCredential).filter(AgentCredential.id == cred.id).one()
        assert fresh_cred.superseded_at is not None
        fresh_agent = db.query(Agent).filter(Agent.id == agent.id).one()
        assert fresh_agent.attestation_verified is True
        assert fresh_agent.attestation_challenge == "challenge-nonce-743"
        assert fresh_agent.anchor_session_id == anchor_id
        # The trail names the rotation.
        ev = db.query(AuditEvent).filter(AuditEvent.event_type == "agent_credential_renewed").one()
        assert _fields(ev)["superseded_credential_id"] == cred.id
    finally:
        db.close()
        engine.dispose()


def test_renew_with_a_superseded_credential_is_refused():
    """The rotation's paired negative at the renew door: the OLD bearer cannot renew —
    only the newest credential does."""
    db, engine = _session()
    try:
        _, _, agent, cred = _plant(db)
        identity = _agent_identity(agent, cred)
        first = _ceremony_app(db, identity).post("/api/v1/agents/renew")
        assert first.status_code == 200, (first.status_code, first.text)
        # The same (now superseded) credential presents again.
        second = _ceremony_app(db, identity).post("/api/v1/agents/renew")
        assert second.status_code == 403
        assert "superseded" in second.json()["detail"].lower()
        assert _refusal_count(site="agents/renew", reason="superseded") >= 1
    finally:
        db.close()
        engine.dispose()


def test_renew_at_or_after_expiry_requires_the_ceremony():
    """The pinned renewal-window semantics: at/after the credential's OWN expiry the
    re-grant ceremony — the owner's keypress — is required. The renew door refuses with the
    expiry sentence; there is no late renewal and no grace window."""
    db, engine = _session()
    try:
        _, _, agent, cred = _plant(db)
        # The credential's own clock has passed; the owning session row still stands.
        cred.expires_at = datetime.now(UTC) - timedelta(seconds=1)
        db.commit()
        resp = _ceremony_app(db, _agent_identity(agent, cred)).post("/api/v1/agents/renew")
        assert resp.status_code == 403
        detail = resp.json()["detail"].lower()
        assert "expired" in detail and "ceremony" in detail
        assert _refusal_count(site="agents/renew", reason="derived_expiry") >= 1
    finally:
        db.close()
        engine.dispose()


def test_renew_with_a_revoked_grant_is_refused():
    """The kill switch the settled design keeps: the owning session ROW is GONE (logout or
    user deletion deletes it) — the renewal refuses fail-closed, and the registry row is
    untouched (no credential issued from a revoked grant)."""
    db, engine = _session()
    try:
        _, session, agent, cred = _plant(db)
        identity = _agent_identity(agent, cred)
        db.delete(session)
        db.commit()
        resp = _ceremony_app(db, identity).post("/api/v1/agents/renew")
        assert resp.status_code == 403
        assert _refusal_count(site="agents/renew", reason="session_absent") >= 1
        creds = db.query(AgentCredential).all()
        assert len(creds) == 1 and creds[0].superseded_at is None
    finally:
        db.close()
        engine.dispose()


def test_renewal_touches_only_its_own_agent():
    """The unauthorized-principal negative, structural: the credential names its registry
    row — renewing agent A leaves agent B's credential unstamped and B's row untouched, and
    a credential can only ever renew the agent it was issued against."""
    db, engine = _session()
    try:
        _, session, agent_a, cred_a = _plant(db)
        agent_b = Agent(
            agent_id="b" * 32,
            agent_name="other-agent",
            grantor_user_id="grantor-1",
            keypair_fingerprint="e" * 64,
            posture_class="plain-disk",
            created_at=datetime.now(UTC),
            attestation_challenge="nonce-b",
            anchor_session_id=session.id,
            anchor_token_jti="jti-anchor-1",
            anchor_session_expires_at=_as_utc(session.expires_at),
            attestation_verified=True,
            attested_at=datetime.now(UTC),
        )
        db.add(agent_b)
        db.flush()
        cred_b = AgentCredential(
            agent_pk=agent_b.id,
            token_hash=hash_token("token-b"),
            issued_at=datetime.now(UTC) - timedelta(minutes=1),
            expires_at=datetime.now(UTC) + timedelta(hours=1),
            owning_session_id=session.id,
            owning_token_jti="jti-anchor-1",
        )
        db.add(cred_b)
        db.commit()
        resp = _ceremony_app(db, _agent_identity(agent_a, cred_a)).post("/api/v1/agents/renew")
        assert resp.status_code == 200, (resp.status_code, resp.text)
        assert resp.json()["agent_id"] == agent_a.agent_id
        fresh_b = db.query(AgentCredential).filter(AgentCredential.token_hash == hash_token("token-b")).one()
        assert fresh_b.superseded_at is None
        fresh_a = db.query(AgentCredential).filter(AgentCredential.id == cred_a.id).one()
        assert fresh_a.superseded_at is not None
    finally:
        db.close()
        engine.dispose()


def test_cross_owner_agents_are_refused_in_both_directions():
    """AC-B (cross-owner): two grantors, two agents — one agent's scope never exceeds its
    grantor's, and a second owner's agent never reaches the first owner's work. The agent
    acts as its grantor by construction (the middleware identifies the credential with the
    GRANTOR's user_id, routes/executors.py's ownership checks then bind every act to that
    user), so the cross-owner refusal lands at the relay door's ownership check — the ruled
    sentence pinned in test_pb367_door_side_refusal_367.py — in BOTH directions, while each
    agent's OWN act is admitted at the same door face (the refusals are not a blanket deny).

    The refusal is the route's scoping refusal, NOT the C-1 admission family: the door
    composes grant standing and credential usability, and cross-owner reach is cut upstream
    of it by the derived identity. The closed reason vocabulary is untouched here — this
    cell adds no reason and no label, and asserts the admission family stays silent.
    """
    db, engine = _session()
    try:
        # Grantor 1 with its agent and credential (the planted shape), grantor 2 planted
        # through the parameterised grantor helper, with a second agent and credential
        # anchored to grantor 2's own session.
        _, _session_1, _agent_1, _cred_1 = _plant(db)
        _, session_2 = _plant_grantor(db, user_id="grantor-2")
        now = datetime.now(UTC)
        agent_2 = Agent(
            agent_id="b" * 32,
            agent_name="second-owner-agent",
            grantor_user_id="grantor-2",
            keypair_fingerprint="e" * 64,
            posture_class="plain-disk",
            created_at=now - timedelta(hours=2),
            attestation_challenge="challenge-nonce-743-b",
            anchor_session_id=session_2.id,
            anchor_token_jti="jti-grantor-2",
            anchor_session_expires_at=_as_utc(session_2.expires_at),
            attestation_verified=True,
            attested_at=now - timedelta(hours=1),
        )
        db.add(agent_2)
        db.flush()
        cred_2 = AgentCredential(
            agent_pk=agent_2.id,
            token_hash=hash_token("agent-token-743-b"),
            issued_at=now - timedelta(minutes=10),
            expires_at=now + timedelta(hours=2),
            owning_session_id=session_2.id,
            owning_token_jti="jti-grantor-2",
        )
        db.add(cred_2)
        # The executor the sessions name (the ownership check reads no executor row —
        # this satisfies the foreign key and nothing more). Its own commit: the
        # foreign-key parent must stand before the session rows flush.
        db.add(Executor(id="exec-1", hostname="exec-1.test"))
        db.commit()
        # One work-session per grantor — the acts the two agents reach for.
        db.add(
            ExecutionSession(
                id="sess-owner-1",
                user_id="grantor-1",
                executor_id="exec-1",
                command="",
                created_at=now,
                expires_at=now + timedelta(minutes=10),
            )
        )
        db.add(
            ExecutionSession(
                id="sess-owner-2",
                user_id="grantor-2",
                executor_id="exec-1",
                command="",
                created_at=now,
                expires_at=now + timedelta(minutes=10),
            )
        )
        db.commit()

        client = _door_app(db)
        # The positive controls: each agent's OWN act is admitted at the door.
        assert _bearer(client, "agent-token-743").post("/api/v1/probe-c1").status_code == 200
        assert _bearer(client, "agent-token-743-b").post("/api/v1/probe-c1").status_code == 200

        # Direction A: agent-2's credential (grantor-2) reaches for grantor-1's session.
        resp_a = _bearer(client, "agent-token-743-b").post(
            "/api/v1/executors/exec-1/execute",
            json={"session_id": "sess-owner-1", "command": ["echo", "hello"]},
        )
        assert resp_a.status_code == 403, (resp_a.status_code, resp_a.text)
        assert resp_a.json()["detail"] == "Session does not belong to user"

        # Direction B: the mirror — agent-1's credential (grantor-1) reaches for
        # grantor-2's session.
        resp_b = _bearer(client, "agent-token-743").post(
            "/api/v1/executors/exec-1/execute",
            json={"session_id": "sess-owner-2", "command": ["echo", "hello"]},
        )
        assert resp_b.status_code == 403, (resp_b.status_code, resp_b.text)
        assert resp_b.json()["detail"] == "Session does not belong to user"

        # The door family stayed silent: neither the admitted own-acts nor the refused
        # cross-owner acts wrote an admission refusal row — the scoping refusal is the
        # route's, and the closed vocabulary was not widened to make this cell pass.
        assert _refusal_rows(db) == []
    finally:
        db.close()
        engine.dispose()
