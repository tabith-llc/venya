# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#684 leg 1903 — the register verb ENROLLS the row admission wrote, or it was a silent no-op.

**The defect, measured at the estate (leg 1902, bug 1, and the reporter's own correction).** An
in-place core reinstall re-mints the machine-plane admin credential and names it at no table, so the
boot line tells the operator to enroll it at ``POST /api/v1/admin/certs/register``. The operator
obeys, ONCE, with the very certificate that line named, and reads back ``201 {"created": false}``
while the row keeps ``source=observed-admission`` — the row the ADMIN ADMISSION PATH itself wrote
during that same request. Every later admin request still logs ``UNKNOWN-BUT-UNREVOKED``, and a
revoke of that serial answers 403 ``REFUSE_UNREGISTERED_ADMIN_CERT``: the re-minted credential is
unenrollable and unrevokable at once, and each reinstall strands another row.

**The repair, and its one exception.** ``register_admin_credential`` keeps its insert-or-``present``
no-op for every row another writer CHOSE (``boot-disk``, ``issue-route``) and gains one upgrade arm:
a row whose source sits in ``admin_registry.ENROLLABLE_SOURCES`` takes the register route's own
source, with the certificate facts re-read from the presented PEM, and the route answers
``enrolled:true`` instead of a bare ``created:false``. The admission writer never reaches that arm —
it calls with ``SOURCE_OBSERVED_ADMISSION``, which is not a register source — so the circularity
``middleware/auth.py`` refuses stays shut.

**Harness.** The shipped ``SessionMiddleware`` (admin mTLS ON) and the shipped admin routers on ONE
real SQLite file store, built from the doubles that already own them (``test_admin_mtls.py``:
``_create_admin_mtls_app``, ``_admin_leaf``, ``_admin_ca_pair``; ``conftest`` for the forwarded-PEM
headers), with the routers mounted the way ``app.py`` mounts them and no dependency overrides. Every
call is authenticated by a real Admin-CA leaf the middleware verifies, so the shipped ``require_admin``
machine-plane arm is what opens the verb. The population starts EMPTY: the first row in it is written
BY THE MIDDLEWARE under drive, so the estate sequence is the test rather than a fixture.

**One consequence this harness makes visible** (cell 1): on a core with admin mTLS on, the register
verb can no longer answer ``created:true``, because the request that calls it has already put the row
in as an observation. The upgrade arm is the ONLY arm a real admin call reaches — which is exactly
why the shipped no-op was total in the field.
"""

from __future__ import annotations

import hashlib
import logging

import pytest
from core.utils.cert_serial import canonical_serial
from cryptography.hazmat.primitives import serialization
from server.admin_registry import (
    SOURCE_BOOT_DISK,
    SOURCE_ISSUE_ROUTE,
    SOURCE_OBSERVED_ADMISSION,
    SOURCE_REGISTER_ROUTE,
    facts_from_certificate,
    register_admin_credential,
)
from server.ca import PLANE_MACHINE
from server.routes import admin as admin_routes
from server.routes import admin_certs as admin_certs_routes
from starlette.testclient import TestClient

try:
    from .conftest import forwarded_headers, make_cert_prefix, make_leaf
    from .test_admin_mtls import _admin_ca_pair, _admin_leaf, _create_admin_mtls_app, admin_ca_security
except ImportError:  # pytest rootdir/tests-path import mode
    from conftest import forwarded_headers, make_cert_prefix, make_leaf
    from test_admin_mtls import (  # noqa: F401  (admin_ca_security: a pytest fixture bound by name)
        _admin_ca_pair,
        _admin_leaf,
        _create_admin_mtls_app,
        admin_ca_security,
    )

SIGNAL = "UNKNOWN-BUT-UNREVOKED"
ENROLLED_LINE = "admitted — enrolled credential"
ADMIN_ID = "admin@example.com"

#: Serials are a running counter, so no two leaves in one cell share a registry row by accident.
#: The fixture anchor leaf sits above it and is never presented to a route.
_next_serial = [0x1903_0000]


#: The admin-CA directory is declared HERE, not imported: a pytest fixture belongs to the module that
#: declares it (the same choice `test_admin_revocation_read_bound_658.py` made), while the passphrase
#: config fixture next to it IS imported — a copied `key_passphrase_env=` literal would be a second
#: thing to rot.
@pytest.fixture
def admin_ca_dir(tmp_path):
    d = tmp_path / "admin-ca"
    d.mkdir()
    return str(d)


def _sign_leaf(ca, *, cn=ADMIN_ID):
    """One fresh MACHINE-plane admin leaf under this cell's CA, minted the product's way."""
    admin_ca_dir, _security = ca
    _next_serial[0] += 1
    ca_cert, ca_key = _admin_ca_pair(admin_ca_dir)
    return make_leaf(ca_cert, ca_key, cn=cn, serial=_next_serial[0], plane=PLANE_MACHINE)


def _pem(cert) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _fingerprint(cert) -> str:
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def _row(SessionLocal, serial):
    """One registry row as a plain dict, read through the product's own match key.

    A dict and not an ORM instance: the session closes on the way out, and attribute access on a
    detached instance is a second error a failing cell would rather not report as the finding.
    """
    from core.iam.models import AdminCredential
    from core.utils.cert_serial import serial_match_clause

    s = SessionLocal()
    try:
        row = s.query(AdminCredential).filter(serial_match_clause(AdminCredential.serial_number, serial)).one_or_none()
        if row is None:
            return None
        return {
            "source": row.source,
            "common_name": row.common_name,
            "cert_fingerprint": row.cert_fingerprint,
            "public_key_hash": row.public_key_hash,
            "registered_at": row.registered_at,
            "not_after": row.not_after,
        }
    finally:
        s.close()


def _population(SessionLocal):
    from core.iam.models import AdminCredential

    s = SessionLocal()
    try:
        return s.query(AdminCredential).count()
    finally:
        s.close()


def _revocation_match(serial):
    """The product's own tolerant serial match, applied to a revocation row."""
    from core.iam.models import AdminCertRevocation
    from core.utils.cert_serial import serial_match_clause

    return serial_match_clause(AdminCertRevocation.serial_number, serial)


@pytest.fixture()
def core(admin_ca_dir, admin_ca_security, tmp_path, monkeypatch):
    """The estate shape: shipped admin-mTLS middleware + shipped admin routers, one store.

    Returns ``(client, SessionLocal, prefix, ca)``, with ``ca`` the ``(admin_ca_dir,
    admin_ca_security)`` pair the leaf minter takes. ``admin_rows`` is left EMPTY on purpose — the
    middleware's own admission write is the only thing that may put a row in the population, because
    a seeded row would hide the very no-op this file is about.
    """
    prefix = make_cert_prefix(tmp_path)
    # The CA has to exist before the middleware loads its anchors, and `_admin_leaf` is the minter
    # that initializes it (a second `initialize()` on a preserved CA raises), so this anchor leaf is
    # minted once here and never presented to a route. `monkeypatch` owns the passphrase variable the
    # minter sets, so it cannot leak into a later file in the same process.
    monkeypatch.setenv("VENYA_ADMIN_CA_KEY_PASSPHRASE", "test_passphrase")
    _admin_leaf(admin_ca_dir, admin_ca_security, serial=0x1903_FFFF)

    app = _create_admin_mtls_app(admin_ca_dir, ADMIN_ID, cert_prefix=prefix)
    # app.py:220-221 mounts both; register is on admin_certs, revoke on admin.
    app.include_router(admin_routes.router, prefix="/api/v1")
    app.include_router(admin_certs_routes.router, prefix="/api/v1")
    client = TestClient(app, raise_server_exceptions=False)

    def SessionLocal():
        return app.state.backend.get_session()

    return client, SessionLocal, prefix, (admin_ca_dir, admin_ca_security)


def _admit(client, cert, prefix):
    """An ordinary admin request — the drive that makes the middleware write the row itself."""
    return client.get("/api/v1/admin/test", headers=forwarded_headers(prefix, cert))


def _register(client, cert, prefix, presented=None):
    """The operator's remedy verb: the certificate goes in the BODY, the credential in the header."""
    return client.post(
        "/api/v1/admin/certs/register",
        json={"certificate_pem": _pem(cert)},
        headers=forwarded_headers(prefix, presented if presented is not None else cert),
    )


def _revoke(client, holder, prefix, serial, reason="rot"):
    return client.post(
        "/api/v1/admin/certs/revoke",
        json={"serial": serial, "reason": reason},
        headers=forwarded_headers(prefix, holder),
    )


def test_register_enrolls_the_row_admission_wrote_and_silences_the_signal(core, caplog):
    """The estate sequence end to end. THIS IS THE RED-BEFORE CELL.

    At ``4529cebd`` ACT 2 answers ``{"created": false}`` with no ``enrolled`` key and the row keeps
    ``source=observed-admission``, because nothing on that face can upgrade a row.
    """
    client, SessionLocal, prefix, ca = core
    cert = _sign_leaf(ca)
    serial = canonical_serial(cert.serial_number)

    # ACT 1 — the precondition the estate had: ONE ordinary admin request, and the admission writer
    # records the presenting credential itself. No fixture seeds this row.
    with caplog.at_level(logging.INFO, logger="venya.server"):
        assert _admit(client, cert, prefix).status_code == 200
    assert any(SIGNAL in r.getMessage() for r in caplog.records), "an un-enrolled credential must warn"
    admitted = _row(SessionLocal, serial)
    assert admitted is not None and admitted["source"] == SOURCE_OBSERVED_ADMISSION, admitted
    assert admitted["cert_fingerprint"] == _fingerprint(cert)

    # ACT 2 — the operator obeys the boot line, ONCE, with the certificate that line named.
    caplog.clear()
    with caplog.at_level(logging.INFO, logger="venya.server"):
        reg = _register(client, cert, prefix)
    assert reg.status_code == 201, reg.text
    assert reg.json() == {
        "created": False,
        "enrolled": True,
        "serial_number": serial,
        "common_name": ADMIN_ID,
    }, reg.json()

    enrolled = _row(SessionLocal, serial)
    assert enrolled["source"] == SOURCE_REGISTER_ROUTE, f"the remedy was a no-op again: {enrolled['source']}"
    assert enrolled["cert_fingerprint"] == _fingerprint(cert)
    assert enrolled["public_key_hash"] and enrolled["not_after"] is not None
    assert enrolled["registered_at"] is not None and enrolled["not_after"] is not None
    # root §13 is a rule about what the code WRITES: this store is SQLite, which does not round-trip
    # the offset, so the aware value is asserted on the facts the writer was handed, not on the read.
    presented = facts_from_certificate(cert)
    assert presented.issued_at.tzinfo is not None and presented.not_after.tzinfo is not None
    assert _population(SessionLocal) == 1, "the upgrade replaced the row, it did not add one"
    assert any("enrolled serial=" in r.getMessage() for r in caplog.records), "the verb logs what it did"

    # ACT 3 — the consequence the warning described has to STOP on the next request, and this
    # request's own admission write must not have dragged the source back down either.
    caplog.clear()
    with caplog.at_level(logging.INFO, logger="venya.server"):
        assert _admit(client, cert, prefix).status_code == 200
    assert not any(SIGNAL in r.getMessage() for r in caplog.records), [
        r.getMessage() for r in caplog.records if SIGNAL in r.getMessage()
    ]
    assert any(ENROLLED_LINE in r.getMessage() for r in caplog.records), "the enrolled arm must answer"
    assert _row(SessionLocal, serial)["source"] == SOURCE_REGISTER_ROUTE


def test_revocability_comes_from_the_row_and_enrollment_cannot_un_revoke(core):
    """Two facts this harness measured, in one cell, both about the OTHER half of #684.

    (1) Revocability comes from the ROW, not from enrollment: the membership gate at
    ``routes/admin.py:2222`` filters on the serial and NOT on ``source``, so a credential the
    admission writer named is already revocable. That is the admission writer's whole purpose, and it
    is why the stranded rows an in-place reinstall leaves behind are clearable rather than fatal.

    (2) The upgrade cannot undo a revocation. Once the serial is revoked, presenting the credential is
    refused at the middleware before any route runs, so the register verb — and its new upgrade arm —
    is unreachable for it, and the revocation table stays the single authority.
    """
    from core.iam.models import AdminCertRevocation

    client, SessionLocal, prefix, ca = core
    cert = _sign_leaf(ca)
    serial = canonical_serial(cert.serial_number)
    holder = _sign_leaf(ca)

    _admit(client, cert, prefix)
    assert _row(SessionLocal, serial)["source"] == SOURCE_OBSERVED_ADMISSION
    assert _revoke(client, holder, prefix, serial, reason="observed-then-revoked").status_code == 200

    # Revoked: the middleware refuses it, so the register verb never runs for it.
    assert _admit(client, cert, prefix).status_code == 403
    refused = _register(client, cert, prefix)
    assert refused.status_code == 403, refused.text
    assert _row(SessionLocal, serial)["source"] == SOURCE_OBSERVED_ADMISSION, "a refusal re-attributed nothing"

    s = SessionLocal()
    try:
        assert s.query(AdminCertRevocation).filter(_revocation_match(serial)).count() == 1
    finally:
        s.close()


def test_never_seen_serial_still_refuses_revoke(core):
    """The ruled refusal, UNCHANGED by this leg: a serial the population does not name is still 403
    ``REFUSE_UNREGISTERED_ADMIN_CERT``, nothing written and nothing audited. The upgrade arm sits
    beside that gate and must not have widened it."""
    from core.iam.models import AdminCertRevocation, AuditEvent

    client, SessionLocal, prefix, ca = core
    holder = _sign_leaf(ca)
    _admit(client, holder, prefix)  # the caller is a real admitted admin; only the SERIAL is unknown

    resp = _revoke(client, holder, prefix, "DEADBEEFDEADBEEF", reason="probe")
    assert resp.status_code == 403, resp.text
    assert "REFUSE_UNREGISTERED_ADMIN_CERT" in resp.json()["detail"], resp.text

    s = SessionLocal()
    try:
        assert s.query(AdminCertRevocation).count() == 0, "a refused revoke writes no revocation row"
        # The holder's own admission row is NOT an audit row, so the count is the refuse arm's.
        assert s.query(AuditEvent).filter_by(event_type="admin_cert_revoked").count() == 0
    finally:
        s.close()


def test_register_cannot_enroll_a_serial_it_is_not_hand_a_certificate_for(core):
    """The upgrade is reachable only by PRESENTING the certificate: a body that NAMES a serial is
    refused before anything runs, and unreadable PEM is a 400 that writes nothing."""
    client, SessionLocal, prefix, ca = core
    holder = _sign_leaf(ca)  # the credential this caller authenticates WITH
    other = _sign_leaf(ca)  # a credential whose PEM the caller never offers
    other_serial = canonical_serial(other.serial_number)

    _admit(client, other, prefix)  # `other` gets its row the estate way: by being admitted
    assert _row(SessionLocal, other_serial)["source"] == SOURCE_OBSERVED_ADMISSION

    ask = client.post(
        "/api/v1/admin/certs/register",
        json={"serial": other_serial},
        headers=forwarded_headers(prefix, holder),
    )
    assert ask.status_code == 422, ask.text
    assert _row(SessionLocal, other_serial)["source"] == SOURCE_OBSERVED_ADMISSION, "a named serial enrolled nothing"

    garbage = client.post(
        "/api/v1/admin/certs/register",
        json={"certificate_pem": "-----BEGIN NOPE-----\nxx\n"},
        headers=forwarded_headers(prefix, holder),
    )
    assert garbage.status_code == 400, garbage.text
    assert _row(SessionLocal, canonical_serial(holder.serial_number))["source"] == SOURCE_OBSERVED_ADMISSION
    assert _row(SessionLocal, other_serial)["source"] == SOURCE_OBSERVED_ADMISSION


def test_register_leaves_a_row_another_writer_chose(core):
    """Negative A: a ``boot-disk`` or ``issue-route`` row records a DECISION, and presenting the
    matching certificate must not re-attribute who made it. One exception is named; these are not it."""
    client, SessionLocal, prefix, ca = core

    for source in (SOURCE_BOOT_DISK, SOURCE_ISSUE_ROUTE):
        cert = _sign_leaf(ca)
        serial = canonical_serial(cert.serial_number)
        s = SessionLocal()
        try:
            assert register_admin_credential(s, facts_from_certificate(cert), source) == "created"
            s.commit()
        finally:
            s.close()

        reg = _register(client, cert, prefix)
        assert reg.status_code == 201, reg.text
        assert reg.json()["created"] is False and reg.json().get("enrolled") is not True, (source, reg.json())
        assert _row(SessionLocal, serial)["source"] == source, f"provenance rewritten: {source} -> ..."


def test_upgrade_reaches_no_source_outside_the_named_set(core):
    """Negative B: ``ENROLLABLE_SOURCES`` IS the permission, not a stand-in for "anything I have not
    heard of". A row from a source outside the set reads ``present`` and stays put, so a future
    fourth writer is not enrollable by the operator's verb by accident."""
    client, SessionLocal, prefix, ca = core
    cert = _sign_leaf(ca)
    serial = canonical_serial(cert.serial_number)
    from server import admin_registry

    # Read defensively, not imported at module scope: the red-before run must FAIL on the behavior
    # (the row was not upgraded), not on a missing name in an import line.
    enrollable = getattr(admin_registry, "ENROLLABLE_SOURCES", frozenset())
    unlisted = "some-future-writer"
    assert unlisted not in enrollable

    s = SessionLocal()
    try:
        assert register_admin_credential(s, facts_from_certificate(cert), unlisted) == "created"
        s.commit()
    finally:
        s.close()

    reg = _register(client, cert, prefix)
    assert reg.json().get("enrolled") is not True, reg.json()
    assert _row(SessionLocal, serial)["source"] == unlisted


def test_second_register_after_the_upgrade_is_a_plain_no_op(core):
    """Negative C: the upgrade is single-shot and idempotent. A row this verb already enrolled is no
    longer in ``ENROLLABLE_SOURCES``, so a repeat answers honestly, duplicates no row, and clears
    nothing — the shipped no-op's own contract, on the post-upgrade face."""
    client, SessionLocal, prefix, ca = core
    cert = _sign_leaf(ca)
    serial = canonical_serial(cert.serial_number)

    _admit(client, cert, prefix)
    assert _register(client, cert, prefix).json().get("enrolled") is True

    first = _row(SessionLocal, serial)
    before = (first["source"], first["cert_fingerprint"], first["public_key_hash"], first["registered_at"])

    second = _register(client, cert, prefix)
    assert second.status_code == 201, second.text
    assert second.json()["created"] is False and second.json().get("enrolled") is not True, second.json()

    again = _row(SessionLocal, serial)
    after = (again["source"], again["cert_fingerprint"], again["public_key_hash"], again["registered_at"])
    assert after == before, "a repeat register moved a stored fact"

    s = SessionLocal()
    try:
        from core.iam.models import AdminCredential

        assert s.query(AdminCredential).filter_by(serial_number=serial).count() == 1
    finally:
        s.close()


def test_a_non_register_writer_never_claims_an_observed_row(core):
    """Negative E (F-1909-1): the guard's CALLER clause does real work, and this is the cell that
    proves it. The other negatives vary the SECOND condition — which source is enrollable. This one
    varies the FIRST: who is asking.

    An existing row reading ``observed-admission`` is enrollable, so a writer whose source is NOT the
    register route must still be refused. Drop only the ``source == SOURCE_REGISTER_ROUTE`` half of the
    condition and the shipped function answers ``enrolled`` and moves the row to that writer's source:
    a boot ingest, a mint, or an admission pass would re-attribute the operator's decision to itself
    without any operator asking. No other cell in this file, and no other server cell, sees that — the
    leg-1909 peer measured the mutant at 3652 green.

    Driven through the shipped function with a real certificate and a real session, the way
    ``test_admin_cert_membership_684.py`` drives it, so the answer is the arm's own and not a route's.
    """
    client, SessionLocal, prefix, ca = core

    for writer in (SOURCE_BOOT_DISK, SOURCE_ISSUE_ROUTE, SOURCE_OBSERVED_ADMISSION):
        cert = _sign_leaf(ca)
        serial = canonical_serial(cert.serial_number)

        # The row arrives the estate way: the middleware admits the credential, and only that.
        _admit(client, cert, prefix)
        before = _row(SessionLocal, serial)
        assert before["source"] == SOURCE_OBSERVED_ADMISSION, writer

        s = SessionLocal()
        try:
            outcome = register_admin_credential(s, facts_from_certificate(cert), writer)
            s.commit()
        finally:
            s.close()

        after = _row(SessionLocal, serial)
        assert outcome == "present", f"{writer} was handed an enrollment: {outcome!r}"
        assert (
            after["source"] == SOURCE_OBSERVED_ADMISSION
        ), f"{writer} re-attributed an observed row to {after['source']}"
        assert after == before, f"{writer} moved a stored fact: {before} -> {after}"


def test_admission_alone_never_upgrades_its_own_row(core, caplog):
    """Negative D: the circularity the middleware comment refuses stays shut. Admitting the same
    credential five times leaves the row ``observed-admission`` and warns every time — admission
    observes, and only the authenticated verb decides."""
    client, SessionLocal, prefix, ca = core
    cert = _sign_leaf(ca)
    serial = canonical_serial(cert.serial_number)

    with caplog.at_level(logging.INFO, logger="venya.server"):
        for _ in range(5):
            assert _admit(client, cert, prefix).status_code == 200

    assert _row(SessionLocal, serial)["source"] == SOURCE_OBSERVED_ADMISSION, "admission enrolled itself"
    signals = [r for r in caplog.records if SIGNAL in r.getMessage()]
    assert len(signals) == 5, f"the un-enrolled signal must survive every admission, got {len(signals)}"


def test_register_audit_row_records_the_upgrade(core):
    """The audit side of the truthfulness rule: ``created:false`` becomes readable as an enrollment
    rather than a refusal, and the row still carries no key material.

    Three rows, not two, since leg 2006: the admission that seeded this row now states it
    (``created:true``) instead of passing silently, and the two register calls beneath it keep
    their own rows. The count is the point — each appearance is named once and once only.
    """
    from core.iam.models import AuditEvent
    from server.audit_lifecycle import ADMIN_CERT_REGISTERED

    client, SessionLocal, prefix, ca = core
    cert = _sign_leaf(ca)
    serial = canonical_serial(cert.serial_number)

    _admit(client, cert, prefix)
    _register(client, cert, prefix)
    _register(client, cert, prefix)  # the no-op half, so both arms are in one cell

    s = SessionLocal()
    try:
        rows = s.query(AuditEvent).filter_by(event_type=ADMIN_CERT_REGISTERED).order_by(AuditEvent.id).all()
        assert len(rows) == 3, [r.fields for r in rows]
        admitted, enrolled, no_op = (r.fields for r in rows)
        assert serial in admitted and '"created": true' in admitted, admitted
        assert serial in enrolled and '"enrolled": true' in enrolled, enrolled
        assert '"enrolled": false' in no_op, no_op
        assert "private" not in (admitted + enrolled + no_op).lower(), "no key material in an audit row"
    finally:
        s.close()
