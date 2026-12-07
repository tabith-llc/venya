# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of the repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#866 — the revoke request takes `serial`, the audit rows print `serial_number`.

The ticket's shape: one value, two spellings. ``AdminRevokeCertRequest`` names the field
``serial`` and stays strict (``extra="forbid"``, the repo-wide ruling), while the durable
audit rows for the same act — refused, already-revoked, success — print ``serial_number``,
as does the ``admin_cert_revocations`` registry column. An operator who reads the field
name off the audit trail and posts it back gets 422 on both halves.

The fix this file pairs with is a doc sentence (the generated ``revoke-admin-cert``
section carries both spellings of one value); the wire names do NOT change, and this file
pins that:

- the copied-field-name road is the NEGATIVE: a payload built from the audit row's OWN
  spelling still answers 422 ``extra_forbidden`` — the strict model stays strict (ticket
  AC3; an alias would re-open the ruling that stops a caller handing the server a field it
  will ignore);
- the paired control proves the 422 is about the SPELLING and not the VALUE: the same
  value under the request spelling is not a 422;
- the mechanism cell pins the split itself (audit row prints ``serial_number``, response
  prints ``serial``), so a future reconciliation lands with an intentional edit here and
  in the doc note together, never as drift.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock

import pytest
from core.iam.models import AuditEvent, Base, Role, RoleMember, User
from core.utils.cert_serial import canonical_serial
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi import FastAPI
from fastapi.testclient import TestClient
from server.config import ServerConfig
from server.dependencies import get_backend, get_current_user, require_admin
from server.routes import admin as admin_routes

#: Same-slot machine-plane caller as test_admin_cert_membership_684.py: the credential
#: under test is registered with this CN, so no cross-slot ceremony is in the way and the
#: cells exercise the FIELD NAMES and nothing else.
ADMIN = {"user_id": "venya-core-3", "caller": "admin", "plane": "machine"}


def _mint_admin_credential(cn="venya-core-3"):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Venya"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Admin"),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ]
    )
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=365))
    )
    return builder.sign(key, hashes.SHA256())


@pytest.fixture()
def env(tmp_path):
    """Real SQLite + the admin routes, auth overridden (harness shape: test_admin_cert_membership_684.py)."""
    from sqlalchemy import create_engine, event
    from sqlalchemy.orm import sessionmaker

    engine = create_engine(f"sqlite:///{tmp_path / '866.db'}")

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

    app = FastAPI()
    backend = MagicMock()
    backend.get_session.side_effect = lambda: SessionLocal()
    app.state.backend = backend
    app.state.config = ServerConfig(recovery_code_pepper="test-pepper")
    app.dependency_overrides[get_backend] = lambda: backend
    app.dependency_overrides[get_current_user] = lambda: ADMIN
    app.dependency_overrides[require_admin] = lambda: ADMIN
    app.include_router(admin_routes.router, prefix="/api/v1")
    return TestClient(app), SessionLocal


def _register(s, cert):
    from server.admin_registry import facts_from_certificate, register_admin_credential

    outcome = register_admin_credential(s, facts_from_certificate(cert), "test")
    s.commit()
    return outcome


def _revoke(client, payload):
    return client.post("/api/v1/admin/certs/revoke", json=payload)


def _last_revoke_audit(s):
    return s.query(AuditEvent).filter_by(event_type="admin_cert_revoked").order_by(AuditEvent.id.desc()).first()


def test_copied_field_name_road_answers_422_extra_forbidden(env):
    """THE PAIRED NEGATIVE (#866 AC3): the audit row's own spelling, posted back, still answers 422.

    The payload is built FROM THE AUDIT ROW ITSELF — the value under the row's own
    ``serial_number`` key — so the cell exercises the exact road the ticket describes: an
    operator reads the ledger, copies the field name off it, and posts it back. The strict
    model must answer, not accept: an alias here would re-open the ``extra="forbid"``
    ruling (ticket AC3: this row does NOT ask for ``serial_number`` to be accepted).
    """
    client, SessionLocal = env
    cert = _mint_admin_credential()
    serial = canonical_serial(cert.serial_number)
    s = SessionLocal()
    assert _register(s, cert) == "created"
    s.close()

    ok = _revoke(client, {"serial": serial, "reason": "rot"})
    assert ok.status_code == 200, ok.text

    s = SessionLocal()
    row = _last_revoke_audit(s)
    assert row is not None, "the success arm must have written its audit row"
    fields = json.loads(row.fields) if isinstance(row.fields, str) else dict(row.fields)
    s.close()

    # The row's OWN spelling, and the value under it: the operator's copied payload.
    assert "serial_number" in fields, f"the audit row prints serial_number: {fields}"
    copied = {"serial_number": fields["serial_number"], "reason": "rot"}

    resp = _revoke(client, copied)
    assert resp.status_code == 422, resp.text
    detail = resp.json()["detail"]
    errs = {(tuple(e["loc"]), e["type"]) for e in detail}
    assert (("body", "serial_number"), "extra_forbidden") in errs, detail
    assert (("body", "serial"), "missing") in errs, detail


def test_same_value_under_the_request_spelling_is_not_a_422(env):
    """The paired control: the 422 above is about the SPELLING, never the VALUE.

    The same value posted under the request field ``serial`` is not a spelling rejection —
    an unregistered serial is refused by the MEMBERSHIP gate (403, #684's shipped face),
    which is a different answer about a different thing. If a future fix turned the copied
    road into an acceptance, or the request road into a 422, one of these two cells
    reddens.
    """
    client, _SessionLocal = env
    unknown = canonical_serial(0x1234)
    resp = _revoke(client, {"serial": unknown, "reason": "rot"})
    assert resp.status_code != 422, resp.text
    assert resp.status_code == 403, resp.text
    assert "REFUSE_UNREGISTERED_ADMIN_CERT" in resp.text, resp.text


def test_the_split_itself_is_pinned_until_a_reconciliation_lands(env):
    """Mechanism cell: success audit row prints ``serial_number``, response prints ``serial``.

    Not a demand that the split persists — a demand that it stays VISIBLE. When a
    reconciliation lands (either name wins), this cell and the generated doc note must be
    edited together in that changeset, so the reference never names a spelling the code no
    longer prints.
    """
    client, SessionLocal = env
    cert = _mint_admin_credential()
    serial = canonical_serial(cert.serial_number)
    s = SessionLocal()
    assert _register(s, cert) == "created"
    s.close()

    resp = _revoke(client, {"serial": serial, "reason": "rot"})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert "serial" in body and "serial_number" not in body, body

    s = SessionLocal()
    row = _last_revoke_audit(s)
    fields = json.loads(row.fields) if isinstance(row.fields, str) else dict(row.fields)
    s.close()
    assert "serial_number" in fields and "serial" not in fields, fields
