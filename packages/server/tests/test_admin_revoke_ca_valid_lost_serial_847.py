# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#847 — a CA-valid serial the registry LOST is revocable by presenting its certificate.

**The defect (R-3177's words).** The admin door admits an unknown-but-CA-valid serial
(``UNKNOWN-BUT-UNREVOKED``, ``middleware/auth.py``), while the revoke verb refused the SAME serial
with ``REFUSE_UNREGISTERED_ADMIN_CERT`` and pointed at a register-first remedy that is unreachable
once the credential's material exists nowhere (measured: report 485 §2g — zero copies of either
residue credential on the bed). A credential whose registry row a restore dropped was therefore
live at the door and unrevocable through the product.

**The fix this file pins.** On a membership MISS, the route accepts an optional
``certificate_pem``: the certificate is public material, its CA signature is verified with the
door's OWN predicate (``_verify_forwarded_cert`` over ``_admin_ca_certs``), and a serial the
certificate proves is recorded as revoked WITH NO MEMBERSHIP ROW — the audit payload names
``membership_row=absent`` and ``issuance_verified_by=ca-signature``. #684's refusal stands for
every serial the proof does not cover: no certificate, a certificate that does not verify, a
certificate for another serial. The authority model is the row-shaped one — the certificate's CN
stands in for the registered slot: a machine-plane credential is refused across it, a person
spends the ceremony.

**The paired-negative bar (root §2).** Every accept here has its reject beside it, and the
negative half is the state that made the line silent before the fix: an unprovable serial writes
NOTHING and audits NOTHING — the #684 guarantee, unchanged. The cells that reddened before the
fix and green after it are named in each docstring.

Real SQLite (precedent: ``test_admin_cert_membership_684.py``), because the subject under test is
a three-table interaction — ``admin_credentials`` membership (ABSENT here, that is the point),
``admin_cert_revocations`` output, and ``audit_events`` — and a mocked session would pin the
mocks, not the semantics.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock

import pytest
from core.iam.models import (
    AdminCertRevocation,
    AdminCredential,
    AuditEvent,
    Base,
    Role,
    RoleMember,
    User,
)
from core.utils.cert_serial import canonical_serial
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi import FastAPI
from fastapi.testclient import TestClient
from server.config import ServerConfig
from server.dependencies import get_backend, get_current_user, require_admin
from server.routes import admin as admin_routes

REVOKE_PATH = "/api/v1/admin/certs/revoke"

#: The caller the positive cells drive with: a machine-plane admin certificate for the SAME slot
#: as the leaf under test, so the scope rule (O1582's asymmetry, extended to the certificate's CN
#: by #847) sees its own identity and no ceremony is asked.
SLOT = "admin@venya-core-1"
ADMIN = {"user_id": SLOT, "caller": "admin", "plane": "machine"}
#: A person: not the machine plane, so a cross-identity target spends the ceremony instead of
#: being refused outright.
HUMAN_ADMIN = {"user_id": "revoke-847-human", "caller": "session", "plane": "human"}

#: A serial no certificate holds and no row names — the #684 probe string's shape.
UNKNOWN_SERIAL = "00000000deadbeef"


def _mint_ca():
    """One test admin CA: self-signed, CA-flagged — the anchor shape the door verifies against."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Venya"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Admin CA"),
            x509.NameAttribute(NameOID.COMMON_NAME, "venya-test-admin-ca"),
        ]
    )
    now = datetime.now(UTC) - timedelta(hours=1)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    )
    return builder.sign(key, hashes.SHA256()), key


def _mint_leaf(ca_cert, ca_key, cn=SLOT, serial=None, expired=False):
    """A leaf the CA SIGNED — the proof shape the route verifies — or, when ``expired``, one
    whose validity window has closed (the door's predicate includes the window, so the route's
    does too; the cell pins that the proof arm does not drift looser than the door)."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Venya"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Admin"),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ]
    )
    now = datetime.now(UTC)
    if expired:
        before, after = now - timedelta(days=800), now - timedelta(days=400)
    else:
        before, after = now - timedelta(hours=1), now + timedelta(days=365)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(serial if serial is not None else x509.random_serial_number())
        .not_valid_before(before)
        .not_valid_after(after)
    )
    return builder.sign(ca_key, hashes.SHA256()), key


@pytest.fixture()
def env(tmp_path):
    """Real SQLite + the admin routes + ONE test CA in ``app.state.admin_trusted_cas``.

    Returns ``(client, SessionLocal, ca_cert, ca_key)``. The auth dependencies are overridden the
    way ``test_admin_cert_membership_684.py`` overrides them — this file is about the route's
    proof arm, not about the middleware that delivers the caller — and the CA rides the app state
    ``_admin_ca_certs`` reads first, so the route verifies against the same anchor shape the
    door uses.
    """
    from sqlalchemy import create_engine, event
    from sqlalchemy.orm import sessionmaker

    engine = create_engine(f"sqlite:///{tmp_path / '847.db'}")

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _rec):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine)

    seed = SessionLocal()
    seed.add(User(user_id="test-admin", auth_mode="password"))
    role = Role(name="operators", permissions="read-write", description="t")
    seed.add(role)
    seed.flush()
    seed.add(RoleMember(user_id="test-admin", role_id=role.id))
    seed.commit()
    seed.close()

    ca_cert, ca_key = _mint_ca()

    app = FastAPI()
    backend = MagicMock()
    backend.get_session.side_effect = lambda: SessionLocal()
    app.state.backend = backend
    app.state.config = ServerConfig(recovery_code_pepper="test-pepper")
    app.state.admin_trusted_cas = [ca_cert]
    app.dependency_overrides[get_backend] = lambda: backend
    app.dependency_overrides[get_current_user] = lambda: ADMIN
    app.dependency_overrides[require_admin] = lambda: ADMIN
    app.include_router(admin_routes.router, prefix="/api/v1")
    return TestClient(app), SessionLocal, ca_cert, ca_key


def _revoke(client, serial, certificate_pem=None, reason="rot-847"):
    body = {"serial": serial, "reason": reason}
    if certificate_pem is not None:
        body["certificate_pem"] = certificate_pem
    return client.post(REVOKE_PATH, json=body)


def _pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _revocation_rows(s, serial):
    return s.query(AdminCertRevocation).filter_by(serial_number=canonical_serial(serial)).all()


def _audit_rows(s, event_type="admin_cert_revoked"):
    return s.query(AuditEvent).filter_by(event_type=event_type).all()


def _fields(row):
    """The audit payload as a dict — ``AuditEvent.fields`` stores its JSON text."""
    return json.loads(row.fields)


def _registry_rows(s, serial=None):
    q = s.query(AdminCredential)
    if serial is not None:
        q = q.filter_by(serial_number=canonical_serial(serial))
    return q.all()


# --------------------------------------------------------------------------------------
# The pair the ticket names: the door admits it, and BEFORE this fix the revoke verb could
# not speak for it. The first cell is the one that reddened before the fix and greens after.
# --------------------------------------------------------------------------------------


def test_lost_serial_revoked_by_its_certificate(env):
    """#847 POSITIVE (was 403 before the fix): a CA-valid serial with NO registry row is
    revocable by presenting the certificate — and the row it writes is auditable as
    revoked-with-no-membership-row (R-3177), the registry row staying absent."""
    client, SessionLocal, ca_cert, ca_key = env
    leaf, _key = _mint_leaf(ca_cert, ca_key)
    serial = canonical_serial(leaf.serial_number)

    s = SessionLocal()
    assert _registry_rows(s, serial) == [], "the registry row is what the restore lost"
    s.close()

    resp = _revoke(client, serial, certificate_pem=_pem(leaf))
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["revoked"] is True and body["already_revoked"] is False, body

    s = SessionLocal()
    assert len(_revocation_rows(s, serial)) == 1, "exactly one revocation row"
    assert _registry_rows(s, serial) == [], "revoked-with-no-membership-row: the row STAYS absent"
    rows = _audit_rows(s)
    assert len(rows) == 1, f"one admin_cert_revoked row expected, got {len(rows)}"
    fields = _fields(rows[0])
    assert fields.get("membership_row") == "absent", fields
    assert fields.get("issuance_verified_by") == "ca-signature", fields
    assert fields.get("serial_number") == serial and "already_revoked" in fields, fields
    s.close()


def test_second_revoke_without_certificate_is_idempotent(env):
    """The already-revoked arm stays reachable with no registry row and no certificate — the
    shipped idempotency face, unchanged by the proof arm."""
    client, _SessionLocal, ca_cert, ca_key = env
    leaf, _key = _mint_leaf(ca_cert, ca_key)
    serial = canonical_serial(leaf.serial_number)
    assert _revoke(client, serial, certificate_pem=_pem(leaf)).status_code == 200

    resp = _revoke(client, serial)  # no certificate the second time
    assert resp.status_code == 200, resp.text
    assert resp.json()["already_revoked"] is True, resp.text


# --------------------------------------------------------------------------------------
# The negative half: what the proof arm must NOT do. #684's guarantees, unchanged.
# --------------------------------------------------------------------------------------


def test_lost_serial_without_certificate_keeps_the_684_refusal(env):
    """NEGATIVE (the state that made the line silent, now by design): no certificate, no row
    -> 403 REFUSE_UNREGISTERED_ADMIN_CERT, nothing written, NOTHING audited — and the sentence
    no longer promises the register-first remedy R-3177 ruled unreachable (clause 5)."""
    client, SessionLocal, _ca, _cak = env
    resp = _revoke(client, UNKNOWN_SERIAL)
    assert resp.status_code == 403, f"an unprovable serial must not be revocable: {resp.status_code} {resp.text}"
    detail = resp.json()["detail"]
    assert "REFUSE_UNREGISTERED_ADMIN_CERT" in detail, detail
    assert canonical_serial(UNKNOWN_SERIAL) in detail, f"the refusal must name the serial: {detail}"
    # R-3177 clause 5: the unreachable promise is gone; the reachable proof is named instead.
    assert "Register it first" not in detail, detail
    assert "certificate_pem" in detail or "--certificate-file" in detail, detail

    s = SessionLocal()
    assert len(_revocation_rows(s, UNKNOWN_SERIAL)) == 0, "a refused revoke writes NO revocation row"
    assert _audit_rows(s) == [], "a refused revoke emits NO audit event"
    s.close()


def test_forged_leaf_is_refused(env):
    """NEGATIVE: a self-signed leaf names no CA this core trusts — the serial the CA never
    issued keeps #684's refusal even WITH a certificate presented, and nothing is written."""
    client, SessionLocal, _ca, _cak = env
    forged_cert, forged_key = _mint_ca()
    forged_leaf, _fk = _mint_leaf(forged_cert, forged_key)  # signed by a DIFFERENT, untrusted CA
    serial = canonical_serial(forged_leaf.serial_number)

    resp = _revoke(client, serial, certificate_pem=_pem(forged_leaf))
    assert resp.status_code == 403, resp.text
    assert "REFUSE_UNREGISTERED_ADMIN_CERT" in resp.json()["detail"], resp.text

    s = SessionLocal()
    assert len(_revocation_rows(s, serial)) == 0, "an unverifiable leaf writes NO revocation row"
    assert _audit_rows(s) == [], "an unverifiable leaf audits NOTHING"
    s.close()


def test_certificate_for_another_serial_is_refused(env):
    """NEGATIVE: the proof must cover the REQUEST — a verifying leaf for serial B presented
    against a revoke of serial A proves nothing about A, so A keeps the refusal."""
    client, SessionLocal, ca_cert, ca_key = env
    leaf_a, _ = _mint_leaf(ca_cert, ca_key, serial=1234)
    leaf_b, _ = _mint_leaf(ca_cert, ca_key, serial=5678)
    serial_a = canonical_serial(leaf_a.serial_number)
    assert canonical_serial(leaf_b.serial_number) != serial_a

    resp = _revoke(client, serial_a, certificate_pem=_pem(leaf_b))
    assert resp.status_code == 403, resp.text
    assert "REFUSE_UNREGISTERED_ADMIN_CERT" in resp.json()["detail"], resp.text

    s = SessionLocal()
    assert len(_revocation_rows(s, serial_a)) == 0, "a mismatched proof writes NO revocation row"
    assert _audit_rows(s) == [], "a mismatched proof audits NOTHING"
    s.close()


def test_unreadable_pem_is_400(env):
    """NEGATIVE: an unreadable ``certificate_pem`` is a 400 on the REQUEST — the register
    verb's shape for the same input fault — not a claim about the credential."""
    client, SessionLocal, _ca, _cak = env
    resp = _revoke(client, UNKNOWN_SERIAL, certificate_pem="this is not a PEM")
    assert resp.status_code == 400, resp.text
    s = SessionLocal()
    assert _audit_rows(s) == [], "an unreadable PEM audits NOTHING"
    s.close()


def test_expired_ca_signed_leaf_is_refused(env):
    """NEGATIVE: the door's predicate includes the validity window, and the route reuses the
    door's OWN predicate — so an expired leaf does not prove issuance here either. Pinned so
    the proof arm cannot drift looser than the door silently."""
    client, SessionLocal, ca_cert, ca_key = env
    expired, _key = _mint_leaf(ca_cert, ca_key, expired=True)
    serial = canonical_serial(expired.serial_number)
    resp = _revoke(client, serial, certificate_pem=_pem(expired))
    assert resp.status_code == 403, resp.text
    s = SessionLocal()
    assert len(_revocation_rows(s, serial)) == 0, "an expired leaf writes NO revocation row"
    s.close()


def test_machine_plane_refused_across_the_certificates_cn(env):
    """NEGATIVE (authority model, O1582's asymmetry extended): a machine-plane credential is
    refused across a CN that is not its own slot — even with a verifying certificate — and the
    refusal is a ledger row, because a repeat attempt from a different identity is signal."""
    client, SessionLocal, ca_cert, ca_key = env
    other_slot_leaf, _ = _mint_leaf(ca_cert, ca_key, cn="admin@core-host-9")
    serial = canonical_serial(other_slot_leaf.serial_number)

    resp = _revoke(client, serial, certificate_pem=_pem(other_slot_leaf))
    assert resp.status_code == 403, resp.text
    assert "REFUSE_CROSS_SLOT_ADMIN_CERT" in resp.json()["detail"], resp.text

    s = SessionLocal()
    assert len(_revocation_rows(s, serial)) == 0, "a cross-slot attempt writes NO revocation row"
    refused = _audit_rows(s, "admin_cert_revoke_refused")
    assert len(refused) == 1, f"one refusal row expected, got {len(refused)}"
    assert _fields(refused[0]).get("reason") == "cross_slot", refused[0].fields
    s.close()


def test_human_across_cn_spends_the_ceremony(env):
    """NEGATIVE (authority model, human arm): a person reaching across a CN with no token is
    refused with the ceremony named, nothing written — the elevation gate is not the proof
    arm's to skip."""
    client, SessionLocal, ca_cert, ca_key = env
    app = client.app
    app.dependency_overrides[require_admin] = lambda: HUMAN_ADMIN
    try:
        other_leaf, _ = _mint_leaf(ca_cert, ca_key, cn="admin@core-host-9")
        serial = canonical_serial(other_leaf.serial_number)
        resp = _revoke(client, serial, certificate_pem=_pem(other_leaf))
        assert resp.status_code == 403, resp.text
        assert "REFUSE_MISSING_ELEVATION_ADMIN_CERT" in resp.json()["detail"], resp.text
        s = SessionLocal()
        assert len(_revocation_rows(s, serial)) == 0, "a ceremony-less cross-CN attempt writes NO row"
        refused = _audit_rows(s, "admin_cert_revoke_refused")
        assert len(refused) == 1 and _fields(refused[0]).get("reason") == "elevation_required", refused[0].fields
        s.close()
    finally:
        app.dependency_overrides[require_admin] = lambda: ADMIN


def test_registered_serial_keeps_the_row_path(env):
    """The row-shaped arm is untouched: a serial the registry NAMES is revoked as before, the
    optional certificate not even consulted (same slot, no ceremony)."""
    client, SessionLocal, ca_cert, ca_key = env
    leaf, _ = _mint_leaf(ca_cert, ca_key)
    serial = canonical_serial(leaf.serial_number)
    from server.admin_registry import facts_from_certificate, register_admin_credential

    s = SessionLocal()
    register_admin_credential(s, facts_from_certificate(leaf), "test")
    s.commit()
    s.close()

    resp = _revoke(client, serial)  # NO certificate — the row path carries it
    assert resp.status_code == 200, resp.text
    s = SessionLocal()
    rows = _audit_rows(s)
    assert len(rows) == 1, rows
    assert "membership_row" not in _fields(rows[0]), f"the row path does not name an absence: {rows[0].fields}"
    s.close()
