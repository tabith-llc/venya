# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""O1582 (answer A) — `POST /api/v1/admin/certs/revoke` is gated by SLOT, not by the admin door alone.

**The finding, in one line.** Before this leg any CA-valid machine-plane admin certificate could revoke
EVERY other admin credential on the estate, while the sibling that MINTS one (`/admin/certs/issue`) and
the sibling that reissues a recovery code (`/admin/recovery-code/reissue`) both refuse a certificate-only
caller by ruling. The drafter called that inversion a defect and the owner staffed the cure: a machine
credential may revoke only serials in its OWN `known_admin_ids` slot, and reaching across a slot takes the
two credentials the siblings already demand — a person and a spent elevation token.

**Why the gate sits AFTER the #684 membership read.** The shipped default-deny answers an unnamed serial
with `REFUSE_UNREGISTERED_ADMIN_CERT` and audits nothing; that face is pinned elsewhere in this suite and
must not move. A serial the registry DOES name has a slot, so the scope relation is only knowable once the
row is in hand — which is also why no middleware path-set was touched (the set is path-granular and this
requirement is caller-and-target-granular).

**What each cell is the negative of.**

| caller | the serial's registered admin | asserted |
|---|---|---|
| machine certificate, slot X | slot X | 200, ONE revocation row, NO refusal row — the rotation case, drivable with no exception |
| machine certificate, slot X | slot Y | 403 `REFUSE_CROSS_SLOT_ADMIN_CERT`, no revocation row, ONE refusal row naming caller/serial/slot/arm |
| bearer session (person) | another admin, no token | 403, no revocation row, refusal row `reason=elevation_required` |
| bearer session (person) | another admin, token spent | 200, and the token is BURNED by the accept |
| bearer session (person) | its own credential | 200 with no token — the slot rule is a machine-plane rule |
| machine certificate, slot X | a serial in no row | 403 `REFUSE_UNREGISTERED_ADMIN_CERT`, byte-for-byte the shipped face |

The row the refusal writes is a NEW ledger name, `admin_cert_revoke_refused`, and one cell pins why it is not
`admin_cert_revoked`: a ledger that says a credential was revoked when it was not is the exact false statement
#684 exists to stop. Its field table is value-free, and the elevation token never rides it in any form.

**Harness.** The shipped `server.middleware.auth.SessionMiddleware` with `admin_mtls` ENABLED, the real
`routes/admin.py` router, and real SQLite: the caller's identity arrives the way production delivers it (a
cryptographically verified leaf in the forwarded-cert header, read by the middleware and checked against
`known_admin_ids`), never as a hand-built dict. The one exception is the bearer-session cells, which need a
real `sessions` row to be a session at all. Precedent: `test_session_required_mint_paths_730.py` for the
stack, `test_certs_register_enrolls_684.py` for the CA and the population writers.
"""

from __future__ import annotations

import urllib.parse
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from itertools import count
from pathlib import Path

import pytest
from core.iam.models import AdminCertRevocation, AuditEvent, Base, ElevationToken, Role, RoleMember, User
from core.iam.models import Session as SessionModel
from core.iam.token_hash import hash_token
from core.utils.cert_serial import canonical_serial, serial_match_clause
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ec import SECP256R1
from fastapi import FastAPI
from server import dependencies as server_deps
from server import revocation_record
from server.admin_registry import SOURCE_BOOT_DISK, facts_from_certificate, register_admin_credential
from server.ca import (
    ADMIN_SHORT_CERT_LIFETIME_SECONDS,
    PLANE_MACHINE,
    AdminCAManager,
    AdminMintRefusedByRevocationRecord,
)
from server.config import AdminMTLSConfig, InnerTLSConfig, ServerConfig
from server.middleware.auth import SessionMiddleware
from server.routes import admin as admin_routes
from sqlalchemy import create_engine, event, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from starlette.testclient import TestClient

REVOKE_PATH = "/api/v1/admin/certs/revoke"

#: Two machine slots under ONE admin CA — the estate shape, where every core holds its own credential and
#: each of them used to be able to silence the others.
SLOT_A = "admin@venya-core-1"
SLOT_B = "admin@core-host"
#: A third slot, so a probe can arrive from an identity that owns neither end of the pair it reached for.
SLOT_C = "admin@core-host-2"
#: The person: holds the admin role, has a live session, and can pass a ceremony.
HUMAN = "revoke-slot-2013"

_elev_seq = count(1)


@pytest.fixture(autouse=True)
def _passphrase_env(monkeypatch):
    monkeypatch.setenv("VENYA_ADMIN_CA_KEY_PASSPHRASE", "test_passphrase")


@pytest.fixture
def admin_ca(tmp_path: Path) -> AdminCAManager:
    manager = AdminCAManager(tmp_path / "admin-ca")
    manager.initialize()
    return manager


def _utc_loader():
    """Re-stamp UTC on naive datetimes read back from SQLite (house pattern; kept local by convention)."""
    if getattr(SessionModel, "_slot2013_utc_loader", False):
        return
    SessionModel._slot2013_utc_loader = True

    @event.listens_for(SessionModel, "load")
    def _localize(obj, *event_args):  # signature varies across SQLAlchemy releases
        for field in ("created_at", "expires_at", "access_token_expires_at"):
            value = getattr(obj, field)
            if value is not None and value.tzinfo is None:
                setattr(obj, field, value.replace(tzinfo=UTC))


@pytest.fixture
def store(tmp_path):
    """One real SQLite store: the person, their admin role, a live bearer session.

    Yields the Session the whole stack shares — middleware lookup, `require_admin`'s role read, the
    route's writes and every state assertion below all see one transaction, which is what lets a cell
    read the row the refusal did NOT write.
    """
    _utc_loader()
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _rec):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    s = factory()
    now = datetime.now(UTC)
    s.add(User(user_id=HUMAN, status="active", display_name="leg 2013 person"))
    s.add(
        SessionModel(
            user_id=HUMAN,
            created_at=now - timedelta(minutes=1),
            expires_at=now + timedelta(minutes=10),
            token_hash=hash_token("bearer-2013"),
            access_token_jti="jti-2013",
            access_token_expires_at=now + timedelta(minutes=5),
        )
    )
    role = Role(name="admin", permissions="read-write")
    s.add(role)
    s.flush()
    s.add(RoleMember(user_id=HUMAN, role_id=role.id))
    s.commit()
    try:
        yield s
    finally:
        s.close()
        engine.dispose()


def _app(store, admin_ca: AdminCAManager, *, known_ids=(SLOT_A, SLOT_B), mtls: bool = True):
    """The shipped stack: SessionMiddleware, the real revoke router, one shared session.

    ``mtls`` is the posture switch, and it is load-bearing rather than decorative: with admin mTLS ON a
    bearer session alone never reaches this route (``middleware/auth.py:465-476`` refuses a request with no
    crypto-verified certificate before any handler runs), so the human arm is driven with mTLS OFF there and
    with a human-plane certificate here. Both shapes are shipped postures and both are tested.
    """
    app = FastAPI()
    app.state.config = ServerConfig(
        recovery_code_pepper="2013-pepper-not-a-real-one",
        admin_mtls=AdminMTLSConfig(enabled=mtls, ca_cert=str(admin_ca.ca_cert_path), known_admin_ids=list(known_ids)),
        inner_mtls=InnerTLSConfig(enabled=True),
    )

    class _Backend:
        def get_session(self):
            return store

    app.state.backend = _Backend()
    app.state.admin_ca_manager = admin_ca
    # get_db is DB plumbing, not a gate: the route and the middleware must share ONE transaction.
    app.dependency_overrides[server_deps.get_db] = lambda: store
    app.add_middleware(SessionMiddleware)
    app.include_router(admin_routes.router, prefix="/api/v1")
    return TestClient(app, raise_server_exceptions=False)


def _machine_cert(admin_ca: AdminCAManager, identity: str) -> x509.Certificate:
    cert, _key_pem, _pem = admin_ca.sign_admin_cert(identity)
    return cert


def _human_cert(admin_ca: AdminCAManager) -> x509.Certificate:
    """A human-plane leaf naming the person — the renewal shape, and a session for the role check."""
    key = ec.generate_private_key(SECP256R1())
    csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([])).sign(key, hashes.SHA256())
    return admin_ca.sign_admin_csr(csr, HUMAN, ADMIN_SHORT_CERT_LIFETIME_SECONDS)


def _as(cert: x509.Certificate) -> dict:
    """Present a certificate the way the inner channel delivers it (header CONTENT, re-verified)."""
    return {"x-client-cert-pem": urllib.parse.quote_from_bytes(cert.public_bytes(serialization.Encoding.PEM))}


def _as_session() -> dict:
    return {"Authorization": "Bearer bearer-2013"}


def _enroll(store, cert: x509.Certificate, *, source: str = SOURCE_BOOT_DISK) -> str:
    """Put one credential in the population the way a writer does: facts read OFF the certificate."""
    outcome = register_admin_credential(store, facts_from_certificate(cert), source)
    store.commit()
    return outcome


def _revoke(client, headers, serial, *, reason="rot", elevation: str | None = None):
    hdrs = dict(headers)
    if elevation:
        hdrs["X-Elevation-Token"] = elevation
    return client.post(REVOKE_PATH, json={"serial": serial, "reason": reason}, headers=hdrs)


def _elevation(store, *, identity: str = HUMAN) -> str:
    token = f"elev-2013-{next(_elev_seq)}"
    store.add(
        ElevationToken(
            token_hash=sha256(token.encode()).hexdigest(),
            user_id=identity,
            expires_at=datetime.now(UTC) + timedelta(seconds=60),
            used=False,
        )
    )
    store.commit()
    return token


def _revocation_rows(store, serial: str):
    return store.query(AdminCertRevocation).filter(serial_match_clause(AdminCertRevocation.serial_number, serial)).all()


def _refusal_rows(store):
    rows = store.scalars(select(AuditEvent).where(AuditEvent.event_type == "admin_cert_revoke_refused")).all()
    return list(rows)


def _revoked_rows(store):
    return list(store.scalars(select(AuditEvent).where(AuditEvent.event_type == "admin_cert_revoked")).all())


def _fields(row) -> dict:
    return row.fields if isinstance(row.fields, dict) else __import__("json").loads(row.fields)


# --------------------------------------------------------------------------------------
# Half 1 — self-slot: the rotation case, unchanged and provably not refused.
# --------------------------------------------------------------------------------------


def test_machine_certificate_revokes_its_own_slots_serial(store, admin_ca):
    """Slot A's credential is revocable BY slot A's certificate: 200, one row, no refusal row."""
    client = _app(store, admin_ca)
    target = _machine_cert(admin_ca, SLOT_A)
    serial = canonical_serial(target.serial_number)
    assert _enroll(store, target) == "created"

    resp = _revoke(client, _as(_machine_cert(admin_ca, SLOT_A)), serial)

    assert resp.status_code == 200, resp.text
    assert resp.json()["revoked"] is True and resp.json()["already_revoked"] is False, resp.json()
    assert len(_revocation_rows(store, serial)) == 1
    assert _refusal_rows(store) == [], "a self-slot revoke must not write a refusal row"
    assert len(_revoked_rows(store)) == 1


def test_machine_certificate_revokes_a_prior_generation_of_its_own_slot(store, admin_ca):
    """THE rotation cell, and the reason the rule is slot-shaped and not serial-shaped.

    Rotation replaces the serial under the SAME name: two credentials, one slot, two minted leaves. The
    certificate the core holds today must be able to retire the one it held before — otherwise a strictly
    serial rule forces the old generation to destroy itself first, or forces a bootstrap exception. This is
    the arm the drafter named as the whole reason for slot scoping, so it is asserted as a physical fact:
    two rows in the population, one slot, and the live cert retires the prior serial.
    """
    client = _app(store, admin_ca)
    prior = _machine_cert(admin_ca, SLOT_A)
    live = _machine_cert(admin_ca, SLOT_A)
    assert prior.serial_number != live.serial_number, "rotation moves the serial, never the name"
    prior_serial = canonical_serial(prior.serial_number)
    _enroll(store, prior)
    _enroll(store, live)

    resp = _revoke(client, _as(live), prior_serial, reason="rotated-out")

    assert resp.status_code == 200, resp.text
    assert len(_revocation_rows(store, prior_serial)) == 1
    assert _refusal_rows(store) == []


# --------------------------------------------------------------------------------------
# Half 2 — cross-slot by a machine certificate: the defect, refused and recorded.
# --------------------------------------------------------------------------------------


def test_machine_certificate_cannot_revoke_another_slots_serial(store, admin_ca):
    """O1582 directly: slot A's credential revokes NOTHING in slot B. Refused, no row, attempt recorded."""
    client = _app(store, admin_ca)
    other = _machine_cert(admin_ca, SLOT_B)
    other_serial = canonical_serial(other.serial_number)
    _enroll(store, other)

    resp = _revoke(client, _as(_machine_cert(admin_ca, SLOT_A)), other_serial, reason="silence-neighbour")

    assert resp.status_code == 403, resp.text
    detail = resp.json()["detail"]
    assert admin_routes.REFUSE_CROSS_SLOT_ADMIN_CERT in detail, detail
    assert other_serial in detail and SLOT_B in detail, f"the refusal must name the serial and the slot: {detail}"

    s = store
    assert _revocation_rows(s, other_serial) == [], "a refused revoke writes NO revocation row"
    assert _revoked_rows(s) == [], "and never an admin_cert_revoked row: nothing was revoked"
    rows = _refusal_rows(s)
    assert len(rows) == 1, f"the attempt is named in the ledger exactly once, got {len(rows)}"
    assert rows[0].user_id == SLOT_A, "the refusal names the caller that reached across"
    assert _fields(rows[0]) == {
        "outcome": "refused",
        "reason": "cross_slot",
        "serial_number": other_serial,
        "common_name": SLOT_B,
        "endpoint": REVOKE_PATH,
    }, _fields(rows[0])


def test_cross_slot_refusal_survives_the_rollback_of_the_raise(store, admin_ca):
    """The paired witness on the commit-before-raise idiom: a refusal row that evaporates is silence.

    `get_db` rolls back anything escaping the route, so the row is committed BEFORE the raise (the
    `recovery_code_reissue_denied` / `unmask_disclosure_refused` shape). Read the ledger through a
    SECOND session on the same store: a row visible only inside the rolled-back transaction is exactly
    the bug this cell exists to catch, and a session-local read would pass on it.
    """
    client = _app(store, admin_ca)
    other = _machine_cert(admin_ca, SLOT_B)
    other_serial = canonical_serial(other.serial_number)
    _enroll(store, other)

    assert _revoke(client, _as(_machine_cert(admin_ca, SLOT_A)), other_serial).status_code == 403

    engine = store.get_bind().engine
    from sqlalchemy.orm import Session as SASession

    with SASession(engine) as fresh:
        rows = fresh.scalars(select(AuditEvent).where(AuditEvent.event_type == "admin_cert_revoke_refused")).all()
        assert len(rows) == 1, "the refusal row did not survive the request"
        assert _fields(rows[0])["reason"] == "cross_slot"


def test_cross_slot_refusal_carries_no_credential_material_and_no_token(store, admin_ca):
    """Value-free by the pin its success half carries: ids and names only, never a token or a PEM."""
    client = _app(store, admin_ca)
    other = _machine_cert(admin_ca, SLOT_B)
    _enroll(store, other)
    secret_token = _elevation(store)

    resp = _revoke(
        client,
        {**_as(_machine_cert(admin_ca, SLOT_A)), "X-Elevation-Token": secret_token},
        canonical_serial(other.serial_number),
        reason="probe-with-a-token-offered",
    )
    assert resp.status_code == 403, resp.text

    rows = _refusal_rows(store)
    assert len(rows) == 1
    blob = repr(_fields(rows[0]))
    for forbidden in (secret_token, sha256(secret_token.encode()).hexdigest(), "BEGIN", "PRIVATE KEY"):
        assert forbidden not in blob, f"the refusal row carries material: {forbidden[:16]}..."
    # The machine plane is refused BEFORE any ceremony is consulted, so the offered token stays unspent.
    assert (
        store.scalars(
            select(ElevationToken.used).where(ElevationToken.token_hash == sha256(secret_token.encode()).hexdigest())
        ).one()
        is False
    )


def test_two_machines_reaching_one_foreign_serial_write_two_rows_each_naming_its_caller(store, admin_ca):
    """A repeat attempt from a DIFFERENT identity is a second statement, not a restatement of the first.

    The ledger has to keep the two apart. If the actor rode the row that was reached for instead of the
    request that reached it, or if repeats on one serial merged, the pair collapses to "someone probed this
    credential" and the file that was probed is the only fact left standing — the attribution-erasing repeat
    booked in F-2007, which is what the O1582 consult was asked about.

    The target serial belongs to neither caller: it is slot B's credential and the two callers are slots A and
    C, both in `known_admin_ids`. That is the choice and its reason — the two requests then differ in exactly
    one input, the certificate, so a row that named the wrong principal could only have taken it from the
    request's target rather than from the request. A self-slot caller would have been a 200 and no row at all.
    """
    client = _app(store, admin_ca, known_ids=(SLOT_A, SLOT_B, SLOT_C))
    target = _machine_cert(admin_ca, SLOT_B)
    target_serial = canonical_serial(target.serial_number)
    _enroll(store, target)

    first = _revoke(client, _as(_machine_cert(admin_ca, SLOT_A)), target_serial, reason="probe")
    second = _revoke(client, _as(_machine_cert(admin_ca, SLOT_C)), target_serial, reason="probe")

    for resp in (first, second):
        assert resp.status_code == 403, resp.text
        assert admin_routes.REFUSE_CROSS_SLOT_ADMIN_CERT in resp.json()["detail"], resp.json()

    rows = _refusal_rows(store)
    assert len(rows) == 2, f"each attempt owes a row of its own, got {len(rows)}"
    by_caller = {row.user_id: _fields(row) for row in rows}
    assert set(by_caller) == {SLOT_A, SLOT_C}, f"two callers, two names, never one name twice: {sorted(by_caller)}"

    for caller, fields in by_caller.items():
        assert fields == {
            "outcome": "refused",
            "reason": "cross_slot",
            "serial_number": target_serial,
            "common_name": SLOT_B,
            "endpoint": REVOKE_PATH,
        }, (caller, fields)
        blob = repr(caller) + repr(fields)
        for forbidden in ("BEGIN", "PRIVATE KEY", "PUBLIC KEY", "MII"):
            assert forbidden not in blob, f"the refusal row carries material: {forbidden}"

    assert _revocation_rows(store, target_serial) == [], "two refused attempts revoked nothing"
    assert _revoked_rows(store) == [], "and wrote no admin_cert_revoked row either"


# --------------------------------------------------------------------------------------
# Half 3 — a person reaching across a slot: the elevation composition, paired.
# --------------------------------------------------------------------------------------


def test_bearer_session_reaching_another_slot_without_a_token_is_refused(store, admin_ca):
    """The reject half of the human arm: an admin ROLE is not the second credential (#340-A's shape)."""
    client = _app(store, admin_ca, mtls=False)
    other = _machine_cert(admin_ca, SLOT_B)
    other_serial = canonical_serial(other.serial_number)
    _enroll(store, other)

    resp = _revoke(client, _as_session(), other_serial, reason="no-ceremony")

    assert resp.status_code == 403, resp.text
    # #762: this arm refused because the CEREMONY was absent, so the body says ceremony. The cell used to
    # read `REFUSE_CROSS_SLOT_ADMIN_CERT` here, which is the machine arm's sentence — the shipped text told
    # a caller who IS a person that his certificate covers the wrong slot, and pointed him at a repair the
    # verb he was using could not perform.
    assert admin_routes.REFUSE_MISSING_ELEVATION_ADMIN_CERT in resp.json()["detail"], resp.json()
    assert _revocation_rows(store, other_serial) == [], "a refusal writes no revocation row"
    rows = _refusal_rows(store)
    assert len(rows) == 1 and _fields(rows[0])["reason"] == "elevation_required", [_fields(r) for r in rows]
    assert rows[0].user_id == HUMAN


def test_bearer_session_plus_elevation_revokes_another_slots_serial(store, admin_ca):
    """The accept half: the same call, one spent ceremony, 200 — and the token is BURNED by the accept.

    This is the arm that proves the gate is scope-shaped and not caller-shaped: the person could not
    revoke slot B a moment ago and can now, and nothing else about the request changed.
    """
    client = _app(store, admin_ca, mtls=False)
    other = _machine_cert(admin_ca, SLOT_B)
    other_serial = canonical_serial(other.serial_number)
    _enroll(store, other)
    token = _elevation(store)

    resp = _revoke(client, _as_session(), other_serial, reason="compromised", elevation=token)

    assert resp.status_code == 200, resp.text
    assert len(_revocation_rows(store, other_serial)) == 1
    assert _refusal_rows(store) == [], "the accepted revoke wrote no refusal row"
    assert len(_revoked_rows(store)) == 1
    row = store.query(ElevationToken).one()
    assert row.used is True, "the accept spends the ceremony"


def test_a_spent_elevation_token_revokes_nothing_and_burns_nothing_new(store, admin_ca):
    """The replay negative on the human arm: one touch revokes one certificate.

    The second call carries the SAME token the first call spent. 401, no second revocation row, and the
    refusal row names `elevation_invalid` — the shape #296 Q10 keeps intact elsewhere at this seam.

    **The `iid 846` shape of this cell.** Minting the second credential used to be free. Under `R-3199`
    as the owner confirmed it in `R-3221`, a name the durable record still holds is refused a mint, so
    this fixture MEETS that gate — the cell below asserts the refusal, never steps around it — and then
    uses the one exit the ruling permits: the operator's deliberate restore of the name, which releases
    the NAME and leaves the revoked serial refused at admission. That is the same sequence an operator
    runs on a single-admin core, and it proves the restore road works at this seam.
    """
    client = _app(store, admin_ca, mtls=False)
    other = _machine_cert(admin_ca, SLOT_B)
    other_serial = canonical_serial(other.serial_number)
    _enroll(store, other)
    token = _elevation(store)

    assert _revoke(client, _as_session(), other_serial, elevation=token).status_code == 200
    store.expire_all()

    # The gate first, proved rather than assumed: the name is held, so the second mint refuses.
    with pytest.raises(AdminMintRefusedByRevocationRecord):
        _machine_cert(admin_ca, SLOT_B)

    record_dir, record_timeout = revocation_record.settings(None)
    assert record_dir is not None, "this cell's fixture must run against a configured record"
    held = revocation_record.unexpired_revocations_for_identity(record_dir, SLOT_B, timeout_ms=record_timeout)
    assert [entry["serial"] for entry in held] == [other_serial], held
    revocation_record.record_name_restoration(record_dir, SLOT_B, held, restored_by=HUMAN)

    # A second credential in the same slot, so the replay has something to reach for.
    second = _machine_cert(admin_ca, SLOT_B)
    second_serial = canonical_serial(second.serial_number)
    _enroll(store, second)

    replay = _revoke(client, _as_session(), second_serial, elevation=token)

    assert replay.status_code == 401, replay.text
    assert "Invalid or expired elevation token" in replay.json()["detail"], replay.json()
    assert _revocation_rows(store, second_serial) == [], "the replay revoked nothing"
    rows = _refusal_rows(store)
    assert len(rows) == 1 and _fields(rows[0])["reason"] == "elevation_invalid", [_fields(r) for r in rows]
    # Durability intact on both sides of the restore: the revoked credential is still refused, and the
    # released name holds no live entry any more.
    assert revocation_record.is_revoked(record_dir, other_serial) is True
    assert revocation_record.unexpired_revocations_for_identity(record_dir, SLOT_B, timeout_ms=record_timeout) == []


def test_elevation_bound_to_another_user_revokes_nothing(store, admin_ca):
    """A ceremony earned by someone else is not this caller's, even when it is valid and unspent."""
    client = _app(store, admin_ca, mtls=False)
    other = _machine_cert(admin_ca, SLOT_B)
    other_serial = canonical_serial(other.serial_number)
    _enroll(store, other)
    store.add(User(user_id="someone-else-2013", status="active"))
    store.commit()
    token = _elevation(store, identity="someone-else-2013")

    resp = _revoke(client, _as_session(), other_serial, elevation=token)

    assert resp.status_code == 401, resp.text
    assert _revocation_rows(store, other_serial) == []
    row = store.query(ElevationToken).one()
    assert row.used is False, "a token that matched no row must not be flipped"


def test_a_person_revokes_their_own_credential_with_no_ceremony(store, admin_ca):
    """The self-slot arm for a person: their session identity IS the CN their leaf carries (RF-6 §2.1).

    Paired with the refusal above it, this is the cell that says the gate keys on the SLOT RELATION and not
    on the caller type: the same session that needed a ceremony for slot B's serial needs none for its own.
    """
    client = _app(store, admin_ca, mtls=False)
    mine = _human_cert(admin_ca)
    mine_serial = canonical_serial(mine.serial_number)
    assert facts_from_certificate(mine).common_name == HUMAN, "the mint binds the person's id as the CN"
    _enroll(store, mine, source="issue-route")

    resp = _revoke(client, _as_session(), mine_serial, reason="logging-off")

    assert resp.status_code == 200, resp.text
    assert len(_revocation_rows(store, mine_serial)) == 1
    assert _refusal_rows(store) == []


def test_human_plane_certificate_reaching_another_slot_needs_the_ceremony(store, admin_ca):
    """A person-shaped CERTIFICATE is treated as the person, not as a machine slot.

    `require_admin` already runs this caller's role lookup each time it is used (RF-6 §3.3), so the arm
    that applies is the elevation arm — and the refusal text says so with `reason=elevation_required`
    rather than pretending a ceremony could not answer it.
    """
    client = _app(store, admin_ca)
    other = _machine_cert(admin_ca, SLOT_B)
    other_serial = canonical_serial(other.serial_number)
    _enroll(store, other)

    refused = _revoke(client, _as(_human_cert(admin_ca)), other_serial)
    assert refused.status_code == 403, refused.text
    assert _fields(_refusal_rows(store)[0])["reason"] == "elevation_required"
    assert _fields(_refusal_rows(store)[0])["common_name"] == SLOT_B

    token = _elevation(store)
    accepted = _revoke(client, {**_as(_human_cert(admin_ca)), "X-Elevation-Token": token}, other_serial)
    assert accepted.status_code == 200, accepted.text
    assert len(_revocation_rows(store, other_serial)) == 1


# --------------------------------------------------------------------------------------
# Half 4 — the shipped faces, unmoved: membership refusal first, idempotency unchanged.
# --------------------------------------------------------------------------------------


def test_cross_slot_caller_still_gets_the_membership_refusal_for_an_unnamed_serial(store, admin_ca):
    """The ORDER is the claim: an unknown serial answers `REFUSE_UNREGISTERED_ADMIN_CERT`, byte-for-byte.

    Slot A's certificate reaches for a serial no row names. Before this leg the answer was the membership
    refusal; after it, the scope gate never runs, because there is no slot to compare. The comparison to a
    second unknown serial is what catches a widening that made cross-slot the FIRST answer.
    """
    client = _app(store, admin_ca)
    other = _machine_cert(admin_ca, SLOT_B)
    _enroll(store, other)  # one row EXISTS in another slot, so the harness is not empty

    first = _revoke(client, _as(_machine_cert(admin_ca, SLOT_A)), "0badc0ffee000011", reason="probe")
    second = _revoke(client, _as(_machine_cert(admin_ca, SLOT_A)), "0badc0ffee000022", reason="probe")

    for resp in (first, second):
        assert resp.status_code == 403, resp.text
        assert admin_routes.REFUSE_UNREGISTERED_ADMIN_CERT in resp.json()["detail"], resp.json()
        assert admin_routes.REFUSE_CROSS_SLOT_ADMIN_CERT not in resp.json()["detail"]
    assert first.json()["detail"].replace("0badc0ffee000011", "X") == second.json()["detail"].replace(
        "0badc0ffee000022", "X"
    ), "the unknown-serial refusal is not a stable string"
    assert _refusal_rows(store) == [], "an unnamed serial audits nothing, exactly as shipped"


def test_idempotent_arm_is_unchanged_for_a_self_slot_caller(store, admin_ca):
    """A repeat within the slot keeps the shipped no-op face: 200, `already_revoked`, one row total."""
    client = _app(store, admin_ca)
    cert = _machine_cert(admin_ca, SLOT_A)
    serial = canonical_serial(cert.serial_number)
    _enroll(store, cert)
    caller = _as(_machine_cert(admin_ca, SLOT_A))

    assert _revoke(client, caller, serial).status_code == 200
    repeat = _revoke(client, caller, serial, reason="second")

    assert repeat.status_code == 200, repeat.text
    assert repeat.json()["already_revoked"] is True, repeat.json()
    assert len(_revocation_rows(store, serial)) == 1
    assert _refusal_rows(store) == []


def test_malformed_serial_is_still_refused_before_any_scope_read(store, admin_ca):
    """400 for a bad string, whatever slots exist — the shipped ordering, untouched by this leg."""
    client = _app(store, admin_ca)
    resp = _revoke(client, _as(_machine_cert(admin_ca, SLOT_A)), "not-hex-at-all")
    assert resp.status_code == 400, resp.text
    assert _refusal_rows(store) == []
    assert store.query(AdminCertRevocation).count() == 0


# --------------------------------------------------------------------------------------
# Half 5 — the refusal is its own event, and it is a security-class line.
# --------------------------------------------------------------------------------------


def test_the_refusal_is_not_recorded_as_a_revocation(store, admin_ca):
    """Why a second name exists: an `admin_cert_revoked` row over a credential that stayed live is the #684 lie.

    Both halves in one cell — the count of revocation rows is zero for the refused serial, and the registry
    still shows the credential unrevoked, so a reader counting revocations from the stream cannot be misled.
    """
    client = _app(store, admin_ca)
    other = _machine_cert(admin_ca, SLOT_B)
    other_serial = canonical_serial(other.serial_number)
    _enroll(store, other)

    assert _revoke(client, _as(_machine_cert(admin_ca, SLOT_A)), other_serial).status_code == 403

    assert _revoked_rows(store) == [], "no admin_cert_revoked row for a refusal"
    assert len(_refusal_rows(store)) == 1
    assert _revocation_rows(store, other_serial) == []


def test_the_refusal_name_is_a_class_security_line_on_the_wire(store, admin_ca):
    """A new ledger name owes its class the day it lands (`R-2963` cl.1, `R-2943` cl.2's pair)."""
    from core.siem_stream import EVENT_CLASSES, SiemEmitter, classify_event_type

    assert classify_event_type("admin_cert_revoke_refused") == "security"

    row = _refusal_rows_after_one_refusal(store, admin_ca)
    emitter = SiemEmitter(selected_classes=EVENT_CLASSES, max_buffer_size=10, source_host="core.test")
    shipped = emitter.offer(
        {
            "id": 1,
            "event_type": "admin_cert_revoke_refused",
            "user_id": row.user_id,
            "fields": _fields(row),
            "timestamp": datetime.now(UTC),
        }
    )
    assert shipped is not None, "an enumerated security row was suppressed — the map is not wired"

    off = SiemEmitter(selected_classes=("administrative",), max_buffer_size=10, source_host="core.test")
    assert (
        off.offer(
            {
                "id": 2,
                "event_type": "admin_cert_revoke_refused",
                "user_id": "x",
                "fields": {},
                "timestamp": datetime.now(UTC),
            }
        )
        is None
    )
    assert off.pending_lines() == [], "the name shipped with `security` unselected"


def _refusal_rows_after_one_refusal(store, admin_ca) -> AuditEvent:
    client = _app(store, admin_ca)
    other = _machine_cert(admin_ca, SLOT_B)
    _enroll(store, other)
    assert (
        _revoke(client, _as(_machine_cert(admin_ca, SLOT_A)), canonical_serial(other.serial_number)).status_code == 403
    )
    rows = _refusal_rows(store)
    assert len(rows) == 1, rows
    return rows[0]


# --------------------------------------------------------------------------------------
# The red face: a command that fails if the gate is bypassed (root §2, named not narrated).
# --------------------------------------------------------------------------------------


def test_the_gate_fails_if_the_scope_comparison_is_dropped(store, admin_ca, monkeypatch):
    """The control this file would be decoration without: widen the door and the cell goes red.

    Replaces the shipped machine-plane early return's OUTPUT shape with one that names the target's slot as
    the caller's own — the mutation a careless fix makes when it derives the slot from the row instead of the
    caller. The cross-slot refusal must survive it, because the refusal is keyed on the REGISTERED name of
    the credential, and here it does not: which is exactly the assertion, and why it is written as a
    behaviour change and not as a grep.
    """
    client = _app(store, admin_ca)
    other = _machine_cert(admin_ca, SLOT_B)
    other_serial = canonical_serial(other.serial_number)
    _enroll(store, other)

    # The paired POSITIVE control first: with the shipped code the same drive refuses.
    assert _revoke(client, _as(_machine_cert(admin_ca, SLOT_A)), other_serial).status_code == 403
    before = store.query(AdminCertRevocation).count()

    # Now the bypass a peer might ship: the middleware's identity is overwritten with the TARGET's slot,
    # standing in for a route that compared the wrong pair. monkeypatch restores it at teardown.
    monkeypatch.setattr(
        SessionMiddleware,
        "_validate_admin_mtls",
        _attach_slot_b_identity,
    )
    resp = _revoke(client, _as(_machine_cert(admin_ca, SLOT_A)), other_serial, reason="bypass-drive")

    assert resp.status_code == 200, "the bypass did not take, so this control proves nothing"
    assert store.query(AdminCertRevocation).count() == before + 1, "the bypass refused anyway"


async def _attach_slot_b_identity(self, request, *, deny_on_missing_cert: bool = True) -> None:
    """The bypass itself, in the middleware's own signature: admits the request and claims the TARGET's slot.

    Stands in for the route comparing the wrong pair (a fix that keyed the check on the row instead of on
    the caller). It is async because `_validate_admin_mtls` is awaited, and a sync stand-in would surface as
    a 500 rather than as a widened door.
    """
    request.state.auth_user = {"caller": "admin", "user_id": SLOT_B, "plane": PLANE_MACHINE}
    request.state.admin_cert_plane = PLANE_MACHINE


# --------------------------------------------------------------------------------------
# The path string, pinned exactly (the sets are consulted as exact strings).
# --------------------------------------------------------------------------------------


def test_revoke_path_is_not_a_session_required_admin_path(store, admin_ca):
    """Leg 2013 deliberately did NOT widen the middleware's path sets.

    `SESSION_REQUIRED_ADMIN_PATHS` is path-granular: adding this route would make a presented session the
    required second credential for the WHOLE path and refuse the cert-only self-slot rotation above — the
    very flow the drafter named as the reason for slot scoping. Pinned so a later seat that "fixes" the
    reachability by editing the set sees that this leg decided against it.
    """
    assert REVOKE_PATH not in SessionMiddleware.SESSION_REQUIRED_ADMIN_PATHS
    assert REVOKE_PATH not in SessionMiddleware.BOOTSTRAP_PATHS
