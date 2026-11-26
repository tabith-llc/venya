# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in this file's LICENSE terms. As of the Change Date listed there,
# the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Leg 1915 (#824 + #602) — the two refusal roads that spoke loudly to the journal and silently to the ledger.

Both arms rate themselves the most serious thing in the log and wrote **no `audit_events` row**, which is not a
cosmetic gap: a Governance Export Pack is a signed copy of the ledger that leaves the building (#824), so an
officer holding one was told "no break-glass attempt was made" and "no plaintext read was refused" by the ABSENCE
of a row — the artifact could not distinguish "never happened" from "happened, and the ledger does not record
that class".

PROVE-FIRST, stated because the two halves turned out to live in different programs:

  recovery  — SERVER-side. `routes/recovery.py`, the `admin_user is None` arm: `logger.critical(...)` then a
              401 `Invalid recovery code`. That is the whole record today. This file writes the row there.
  unmask    — SPLIT. The refusal a workstation actually hits when nobody can touch a key
              (`venya get --unmask` from a non-TTY: "No TTY available — cannot prompt for PIN") is decided in the
              CLI at `packages/cli/src/venya_cli/fido2_client.py:93`, BEFORE any request is sent, so the core
              never sees it and there is no server row that could describe it — that half is reported, not coded,
              and its fix is a client-emitted event or a documented non-event, which is the lead's ruling. What
              IS server-side, and what this file writes, is the two refusal arms of the same disclosure road:
              `?unmask=true` with no elevation token (403) and with a token that fails to burn (401).

Cells, and the pair each one is the negative of:

  recovery  one refused attempt -> exactly ONE `recovery_code_attempt` row, and the 401 is unchanged;
          the row's principal is NULL and the attacker-supplied `new_user_id` never becomes it (paired with the
          field that DOES carry it, named as untrusted text);
          value-free — no code, no hash, no pepper anywhere in the row's JSON;
          paired negative: a real break-glass writes `break_glass_recovery_used` and NO attempt row, and the two
          names never appear together for one request.
  unmask    tokenless unmask -> exactly ONE `unmask_disclosure_refused` naming actor, key NAME, endpoint, session;
          a token that fails to burn -> the same name, `reason` naming which arm;
          value-free — no plaintext, no token, no token hash;
          paired negative: a successful unmask writes `secret_value_disclosed` and NO refusal row;
          paired negative: the auditor-only deny keeps its own `auditor_secret_read_denied` name — one row, not two.
  both      the class each lands in is pinned (`classify_event_type` -> `security`), because an unenumerated type
          is suppressed to zero bytes rather than shipped (`R-2943` cl.1);
          and the bound the unauthenticated row's cost rests on is pinned as a run, not as prose: this path is
          the middleware's break-glass tier, default 5 per IP per hour, so a 429 never reaches the handler and
          cannot write a row.

House pattern: REAL `Backend` over REAL SQLite, real `Role`/`ElevationToken` rows, real crypto, no mocked audit
store and no mocked predicate (the shape of `test_unmask_disclosure_audit_602.py` and
`test_recovery_double_spend_512.py`, whose `_stack`/`harness` these fixtures follow). Everything here is proven
on SQLite, which is the half the author's pen can reach: this pen has no scratch database server, so the
door-ON half of the gate is the non-author peer's duty at this tip, run against the same six suites. That is why
this file declares no PostgreSQL-gated class and no shared deadline — the scan that requires them keys on the
gating variable's name, and a file with nothing behind that door does not name it.
"""

import hashlib
import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from core.engine.backend import Backend, BackendConfig
from core.engine.encryption import KEK_SIZE, encrypt_secret
from core.iam.models import AuditEvent, Base, ElevationToken, Role, RoleMember, Secret, User
from core.siem_stream import classify_event_type
from fastapi import FastAPI, Request
from server.config import RateLimitConfig
from server.dependencies import get_current_user
from server.middleware.rate_limit import RateLimitMiddleware
from server.recovery_codes import hash_recovery_code
from server.routes import recovery as recovery_routes
from server.routes import secrets as secrets_routes
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from starlette.testclient import TestClient

ATTEMPT_EVENT = "recovery_code_attempt"
USED_EVENT = "break_glass_recovery_used"
REFUSED_EVENT = "unmask_disclosure_refused"
DISCLOSURE_EVENT = "secret_value_disclosed"
AUDITOR_DENY_EVENT = "auditor_secret_read_denied"

# Synthetic dev-test values — never a credential, and this file asserts none of them reaches a row.
PEPPER = "test-pepper-1915"  # pragma: allowlist secret
CODE = "AAAAAA-BBBBBB-CCCCCC-DDDDDD"  # pragma: allowlist secret
PLAINTEXT = "unmask1915-top-secret-value"  # pragma: allowlist secret
ELEVATION_TOKEN = "unmask1915-elevation-token"  # pragma: allowlist secret
READER = "reader-user"
TARGET_KEY = "unmask1915-secret"
SESSION_ID = 7


def _rows(SessionLocal, event_type):
    with SessionLocal() as s:
        return s.query(AuditEvent).filter(AuditEvent.event_type == event_type).all()


def _fields(row):
    return json.loads(row.fields) if isinstance(row.fields, str) else (row.fields or {})


def _all_event_types(SessionLocal):
    with SessionLocal() as s:
        return sorted(e.event_type for e in s.query(AuditEvent).all())


@pytest.fixture()
def recovery_stack(tmp_path):
    """Real recovery route over real SQLite, seeded with one code-holding admin (the #512 `_stack` shape)."""
    db_path = tmp_path / "rec1915.db"
    engine = create_engine(f"sqlite:///{db_path}")

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _rec):
        # SQLite ships with every FK declared and inactive; the #634 interlock ratchets any new blind
        # engine in this tree, and an inactive constraint cannot fail a row it ought to refuse.
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine)

    code_hash = hash_recovery_code(CODE, PEPPER)
    with SessionLocal() as s:
        admin_role = Role(name="admin", permissions="read-write")
        s.add(admin_role)
        s.flush()
        s.add(User(user_id="oldadmin", auth_mode="security-key", recovery_code_hash=code_hash))
        s.flush()
        s.add(RoleMember(user_id="oldadmin", role_id=admin_role.id))
        s.commit()

    backend = Backend(BackendConfig(database_url=f"sqlite:///{db_path}", kek=b"k" * KEK_SIZE))
    backend._engine = engine
    backend._session_factory = SessionLocal

    app = FastAPI()
    app.state.backend = backend
    app.state.config = SimpleNamespace(recovery_code_pepper=PEPPER)
    app.include_router(recovery_routes.router, prefix="/api/v1")
    return TestClient(app, raise_server_exceptions=False), SessionLocal


@pytest.fixture()
def unmask_stack(tmp_path):
    """Real secrets route over real SQLite with one real encrypted secret and a live elevation token."""
    db_path = tmp_path / "unmask1915.db"
    engine = create_engine(f"sqlite:///{db_path}")

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _rec):
        # Same enforcement as the recovery fixture: the constraint must physically fire, not merely be declared.
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine)

    kek = b"k" * KEK_SIZE
    wrapped_dek, nonce, ciphertext = encrypt_secret(kek, PLAINTEXT.encode())
    with SessionLocal() as s:
        s.add(User(user_id=READER))
        s.add(Role(name="reader", permissions="read"))
        s.flush()
        reader_role = s.query(Role).filter_by(name="reader").one()
        s.add(RoleMember(user_id=READER, role_id=reader_role.id))
        s.add(
            Secret(
                key=TARGET_KEY,
                encrypted_value=ciphertext,
                nonce=nonce,
                wrapped_dek=wrapped_dek,
                key_version_id="v1",
                created_by=READER,
                meta={},
            )
        )
        s.commit()

    backend = Backend(BackendConfig(database_url=f"sqlite:///{db_path}", kek=kek))
    backend._engine = engine
    backend._session_factory = SessionLocal

    def _identity(request: Request) -> dict:
        return {"user_id": READER, "roles": [], "caller": "human", "session_id": SESSION_ID}

    app = FastAPI()
    app.state.backend = backend
    app.state.core = backend.get_core()
    app.include_router(secrets_routes.router, prefix="/api/v1")
    app.dependency_overrides[get_current_user] = _identity
    return TestClient(app, raise_server_exceptions=False), SessionLocal


def _mint(SessionLocal, *, token=ELEVATION_TOKEN, used=False, valid_for_seconds=120):
    with SessionLocal() as s:
        s.add(
            ElevationToken(
                token_hash=hashlib.sha256(token.encode()).hexdigest(),
                user_id=READER,
                used=used,
                expires_at=datetime.now(UTC) + timedelta(seconds=valid_for_seconds),
            )
        )
        s.commit()


def _get(client, *, unmask, token=None):
    headers = {"X-Elevation-Token": token} if token is not None else {}
    return client.get(f"/api/v1/secrets/{TARGET_KEY}", params={"unmask": unmask}, headers=headers)


class TestBreakGlassAttemptIsRecorded:
    """#824: the invalid-code arm. One row per attempt, and the row claims no principal."""

    def test_refused_attempt_writes_exactly_one_row_and_the_401_is_unchanged(self, recovery_stack):
        client, SessionLocal = recovery_stack

        resp = client.post("/api/v1/recovery", json={"code": "wrong-code", "new_user_id": "leg1915-probe"})

        assert resp.status_code == 401, resp.text
        assert resp.json()["detail"] == "Invalid recovery code"
        rows = _rows(SessionLocal, ATTEMPT_EVENT)
        assert len(rows) == 1, f"expected exactly one attempt row, got {len(rows)}"
        fields = _fields(rows[0])
        assert fields["outcome"] == "refused"
        assert fields["reason"] == "invalid_code"
        assert fields["code_consumed"] is False
        assert fields["attempted_new_user_id"] == "leg1915-probe"
        # Nothing else moved: no admin was minted, the real code is still unburned.
        with SessionLocal() as s:
            assert s.query(User).filter(User.user_id == "leg1915-probe").count() == 0
            assert s.query(User).filter(User.user_id == "oldadmin").one().recovery_code_hash is not None

    def test_the_row_claims_no_principal_and_the_attacker_supplied_name_is_not_the_actor(self, recovery_stack):
        """The route is reachable unauthenticated, so `new_user_id` is attacker text.

        Naming it as `user_id` would let a refused attempt attribute itself to an account the caller picked —
        the reason `login_failed` carries no identifier at all and the reason `core_reset_refused` names no
        principal. The NULL is the assertion; the name still rides, in a field that says it is untrusted.
        """
        client, SessionLocal = recovery_stack

        client.post("/api/v1/recovery", json={"code": "nope", "new_user_id": "pretend-admin"})

        rows = _rows(SessionLocal, ATTEMPT_EVENT)
        assert len(rows) == 1
        assert rows[0].user_id is None, "a refused unauthenticated attempt must not claim a principal"
        assert _fields(rows[0])["attempted_new_user_id"] == "pretend-admin"

    def test_the_row_carries_no_code_material(self, recovery_stack):
        """Value-free, on the same pin the reissue row carries: no code material in the fields.

        The submitted code is well-formed and simply not held, so this is the arm under test — the real CODE would
        take the success road and mint an admin instead of writing this row.
        """
        client, SessionLocal = recovery_stack
        submitted = "ZZZZZZ-ZZZZZZ-ZZZZZZ-ZZZZZZ"  # pragma: allowlist secret — a shape, not a held code

        resp = client.post("/api/v1/recovery", json={"code": submitted, "new_user_id": "leg1915-probe"})

        assert resp.status_code == 401, resp.text
        rows = _rows(SessionLocal, ATTEMPT_EVENT)
        assert len(rows) == 1
        blob = json.dumps(_fields(rows[0])) + json.dumps(rows[0].user_id)
        for material in (submitted, CODE, hash_recovery_code(submitted, PEPPER), PEPPER):
            assert material not in blob, f"row carries code material — BANNED: {material!r}"

    def test_two_attempts_write_two_rows(self, recovery_stack):
        """One row per attempt, not one row per process or per caller — an attempt-counting row is the point."""
        client, SessionLocal = recovery_stack

        for i in range(2):
            assert client.post("/api/v1/recovery", json={"code": f"bad-{i}", "new_user_id": "probe"}).status_code == 401

        assert len(_rows(SessionLocal, ATTEMPT_EVENT)) == 2

    def test_a_successful_break_glass_writes_the_success_row_and_no_attempt_row(self, recovery_stack):
        """The paired negative root §2 asks for: the new name never replaces `break_glass_recovery_used`."""
        client, SessionLocal = recovery_stack

        resp = client.post("/api/v1/recovery", json={"code": CODE, "new_user_id": "recovered-admin"})

        assert resp.status_code == 200, resp.text
        used = _rows(SessionLocal, USED_EVENT)
        assert len(used) == 1, used
        assert _fields(used[0])["code_consumed"] is True
        assert used[0].user_id == "oldadmin"
        assert _rows(SessionLocal, ATTEMPT_EVENT) == [], "a code that was HELD is not a refused attempt"


class TestUnmaskRefusalIsRecorded:
    """#602: the two server-side arms of the human-unmask road. Actor and key name, never a value."""

    def test_tokenless_unmask_writes_one_refusal_row(self, unmask_stack):
        client, SessionLocal = unmask_stack

        resp = _get(client, unmask=True)

        assert resp.status_code == 403, resp.text
        assert resp.json()["detail"] == "Elevation token required to unmask"
        rows = _rows(SessionLocal, REFUSED_EVENT)
        assert len(rows) == 1, f"expected exactly one refusal row, got {len(rows)}"
        fields = _fields(rows[0])
        assert rows[0].user_id == READER, "the actor is the authenticated session's own id"
        assert fields["outcome"] == "refused"
        assert fields["reason"] == "elevation_token_missing"
        assert fields["secret_key"] == TARGET_KEY
        assert fields["endpoint"] == "/api/v1/secrets/{key}"
        assert fields["session_id"] == SESSION_ID

    def test_a_token_that_fails_to_burn_writes_the_same_row_naming_its_arm(self, unmask_stack):
        client, SessionLocal = unmask_stack
        _mint(SessionLocal, used=True)

        resp = _get(client, unmask=True, token=ELEVATION_TOKEN)

        assert resp.status_code == 401, resp.text
        rows = _rows(SessionLocal, REFUSED_EVENT)
        assert len(rows) == 1, rows
        assert _fields(rows[0])["reason"] == "elevation_token_invalid"
        assert rows[0].user_id == READER

    def test_neither_refusal_row_can_carry_a_value_or_a_token(self, unmask_stack):
        """The privacy boundary is the success row's, unchanged: no plaintext, no token, no digest of either."""
        client, SessionLocal = unmask_stack
        _mint(SessionLocal, used=True)

        _get(client, unmask=True)  # no token
        _get(client, unmask=True, token=ELEVATION_TOKEN)  # burned token

        rows = _rows(SessionLocal, REFUSED_EVENT)
        assert len(rows) == 2
        token_hash = hashlib.sha256(ELEVATION_TOKEN.encode()).hexdigest()
        for row in rows:
            blob = json.dumps(_fields(row))
            for material in (PLAINTEXT, ELEVATION_TOKEN, token_hash):
                assert material not in blob, f"refusal row carries {material!r} — BANNED"

    def test_a_masked_read_writes_no_refusal_row(self, unmask_stack):
        """The guard against the row migrating off the unmask road: a read that asked for nothing is not a refusal."""
        client, SessionLocal = unmask_stack

        resp = _get(client, unmask=False)

        assert resp.status_code == 200, resp.text
        assert resp.json()["masked"] is True
        assert _rows(SessionLocal, REFUSED_EVENT) == []
        assert _rows(SessionLocal, DISCLOSURE_EVENT) == []

    def test_a_successful_unmask_writes_the_disclosure_row_and_no_refusal_row(self, unmask_stack):
        """The other paired negative: the two names are mutually exclusive per request."""
        client, SessionLocal = unmask_stack
        _mint(SessionLocal)

        resp = _get(client, unmask=True, token=ELEVATION_TOKEN)

        assert resp.status_code == 200, resp.text
        assert resp.json()["value"] == PLAINTEXT
        assert len(_rows(SessionLocal, DISCLOSURE_EVENT)) == 1
        assert _rows(SessionLocal, REFUSED_EVENT) == []

    def test_a_tokenless_refusal_writes_one_name_and_not_two(self, unmask_stack):
        """No double row where a ruled name already exists.

        The auditor-only deny has written `auditor_secret_read_denied` since the 2026-09-30 ruling, and this leg
        must not put a second name on the same no. The token check runs BEFORE the role check (a denied request
        must not burn a single-use token), so a tokenless request is refused by this leg's arm alone: exactly one
        row lands, and the auditor deny name stays absent rather than being co-written.
        """
        client, SessionLocal = unmask_stack

        resp = _get(client, unmask=True)

        assert resp.status_code == 403, resp.text
        assert _all_event_types(SessionLocal) == [REFUSED_EVENT], "one refusal row, and not two names for one no"
        assert _rows(SessionLocal, AUDITOR_DENY_EVENT) == []


class TestBothNamesAreSelectedAndBounded:
    """What the rows are worth depends on both cells below: a class, and a bound on their growth."""

    @pytest.mark.parametrize("name", [ATTEMPT_EVENT, REFUSED_EVENT])
    def test_the_class_each_lands_in_is_security(self, name):
        """An unenumerated type is SUPPRESSED to zero bytes (`R-2943` cl.1), so the class is the shipping.

        `security` is in `DEFAULT_SELECTED_CLASSES`, so both rows reach a collector on a stock armed
        deployment. The doc half of the same promise is `test_T1402_the_code_map_and_the_schema_document_agree`.
        """
        assert classify_event_type(name) == "security"

    def test_the_row_a_flood_could_write_is_bounded_by_the_break_glass_tier(self):
        """The instrument behind "bounded", stated as a run because the row's cost to an attacker is the claim.

        An unauthenticated arm that writes a row per attempt is only honest if the attempt count is capped
        upstream of the handler. `POST /api/v1/recovery` is the middleware's break-glass tier — exact-path
        match, keyed on the RIGHTMOST `X-Forwarded-For` the appending nginx writes, with an exponential failure
        backoff on top — and a 429 is answered by the middleware, so it never reaches the handler and never
        writes a row. At the shipped default that is 5 rows per source IP per hour, 240x below the
        already-shipped `login_failed` row (auth tier, 20 per IP per minute).
        """
        mw = RateLimitMiddleware(app=lambda *args: None, config=RateLimitConfig())

        assert mw._is_break_glass_endpoint("/api/v1/recovery") is True
        assert mw.break_glass_per_hour == RateLimitConfig().break_glass_requests_per_hour == 5
        # And the tier is not accidentally shared: the same middleware does not classify the disclosure road,
        # which is authenticated and sits under the generic tier.
        assert mw._is_break_glass_endpoint("/api/v1/secrets/some-key") is False
