# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#835 (R-3159) — the server face of the CLI's opt-in mint: parity, admission, revocation.

The CLI duplicates the plane-marker bytes on purpose (it is barred from importing this
package — ``packages/cli/tests/test_capability_isolation.py``), so parity is pinned HERE
against the LIVE constant, and it is pinned on the REAL artifact: the flagged leaf is
minted by the shipped CLI chain itself, run as a subprocess on this interpreter (the
fleet's venue venv carries every workspace member editable — the same standing that lets
one ``uv run`` gate all six suites). Nothing in ``server`` imports ``venya_cli``; the
subprocess keeps the import off this process's module space entirely, and a venue that
lacks the sibling package reads RED here, not skipped (a silently-absent witness is the
filter class root §2 names).

Three witnesses, beside the CLI file ``packages/cli/tests/test_admin_cert_plane_opt_in_835.py``:

1. **M2 byte parity + M3 parse, on the real mint.** The flagged leaf's extension equals
   ``server.ca._plane_marker_extension(ca.PLANE_MACHINE).value`` byte for byte, rides
   non-critical (#588 option A), and ``parse_plane_marker`` returns ``machine``.
2. **M3-neg, planted.** A marker-less leaf (the shipped pre-#835 face, rebuilt here from
   its four extensions) still raises at the parser and still meets the re-issue 403 at the
   real middleware — the fix must not have quietly admitted unmarked credentials.
3. **M4 + M5, the machine-plane rules still run on the CLI credential.** Presented through
   the shipped ``SessionMiddleware`` against its own minting CA: revoked → 403 naming the
   revocation, never 200 (R-3155's enforcement point, ``auth.py:554`` onward, holds after
   this change); an identity outside ``known_admin_ids`` → refused at the allowlist; and
   the no-revocation control answers 200, so the 403 above measures the row, not the harness.
4. **M6, the REGISTRY row itself (#835's own complaint, leg 2525).** Witnesses 1-3 prove the
   credential is admitted; the ticket's load-bearing sentence is that a refused credential never
   ENTERS THE POPULATION, because the registry write sits past every check. So M6 reads the table
   and the ledger after a real presentation: an admitted CLI leaf writes one
   ``observed-admission`` row stated once as ``admin_cert_registered``; a second presentation of
   the same leaf writes neither a second row nor a second statement (the emit site's guard, on
   both faces); and a leaf the gate refuses writes nothing at all.

Door state for the leg's §3: this diff touches no ``revocation_read.py`` line and no
``bounded_read`` call site — it only PRESENTS a credential through the shipped lookup — so
the door-OFF SQLite face is evidence at this seam, and the run reports its state.
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import urllib.parse
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from core.iam.models import AdminCertRevocation, AdminCredential, AuditEvent, Base
from core.utils.cert_serial import canonical_serial
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from fastapi import Depends, FastAPI
from server.admin_registry import (
    SOURCE_OBSERVED_ADMISSION,
    facts_from_certificate,
    register_admin_credential,
)
from server.audit_lifecycle import ADMIN_CERT_REGISTERED
from server.ca import PLANE_MACHINE, VENYA_PLANE_MARKER_OID, _plane_marker_extension, parse_plane_marker
from server.config import AdminMTLSConfig, InnerTLSConfig, ServerConfig
from server.dependencies import get_db, require_admin
from server.middleware.auth import SessionMiddleware
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from starlette.testclient import TestClient

# dev-only passphrase, the value #547's cells already record in .detect-secrets-baseline;
# 15 code points (at the #573 floor), never used anywhere live.
LEAF_PASSPHRASE = "test_passphrase"

#: The machine identity the cells mint, and the allowlist slot it is enrolled in.
_ADMIN_IDENTITY = "admin@example.com"

#: Runs the SHIPPED CLI chain — the #547 path writing a CA, then the mint under test —
#: so these cells read the artifact an operator actually gets, not a re-implementation.
#: Output: one JSON line, {"init": rc, "mint": rc}.
_MINT_SCRIPT = """
import json, sys
from types import SimpleNamespace
from venya_cli.commands import cmd_admin_init_admin_ca, cmd_admin_generate_admin_cert
ca, out, ident, flag = sys.argv[1:5]
rc_init = cmd_admin_init_admin_ca(SimpleNamespace(output_dir=ca))
rc_mint = cmd_admin_generate_admin_cert(
    SimpleNamespace(identity=ident, ca_dir=ca, output_dir=out, machine_plane=(flag == "1"))
)
print(json.dumps({"init": rc_init, "mint": rc_mint}))
"""


def _cli_mint(tmp_path: Path, *, machine_plane: bool) -> tuple[x509.Certificate, Path, dict]:
    """Mint through the real CLI in a subprocess; return (leaf, admin-ca.crt path, rcs)."""
    if importlib.util.find_spec("venya_cli") is None:
        pytest.fail(
            "venya_cli is not importable on this interpreter — the cross-face witness for "
            "#835 cannot run in this venue. Run the fleet's root `uv sync --extra dev`; do "
            "not let a skip stand in for this measurement."
        )
    ca_dir = tmp_path / "admin-ca"
    out = tmp_path / "leaf"
    env = dict(os.environ)
    env["VENYA_ADMIN_CA_KEY_PASSPHRASE"] = LEAF_PASSPHRASE
    for var in ("VENYA_ADMIN_CA_DIR", "VENYA_ADMIN_CERT", "VENYA_ADMIN_KEY"):
        env.pop(var, None)
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            _MINT_SCRIPT,
            str(ca_dir),
            str(out),
            _ADMIN_IDENTITY,
            "1" if machine_plane else "0",
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, f"the mint driver itself died: {proc.stderr}"
    rcs = json.loads(proc.stdout.strip().splitlines()[-1])
    assert rcs["init"] == 0, proc.stdout + proc.stderr
    cert_path = out / "admin.crt"
    if not machine_plane:
        # the refusal face: rc 1, and NOT one file created (#835 clause 2, server-side echo
        # of the CLI cell — the artifact this suite then plants a marker-less leaf against)
        assert rcs["mint"] == 1, rcs
        assert not out.exists()
        return None, ca_dir / "admin-ca.crt", rcs
    assert rcs["mint"] == 0, rcs
    return x509.load_pem_x509_certificate(cert_path.read_bytes()), ca_dir / "admin-ca.crt", rcs


def _planted_unmarked_leaf(tmp_path: Path) -> tuple[x509.Certificate, Path]:
    """The shipped pre-#835 face, rebuilt: four extensions, no marker, real CA on disk.

    The CLI can no longer produce this leaf (that is the fix), so the marker-less
    credential the gate must STILL refuse is planted here through the same builder chain
    minus the fifth extension.
    """
    ca_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC)
    ca_name = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Venya"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Venya Admin CA"),
        ]
    )
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )
    ca_path = tmp_path / "planted-admin-ca.crt"
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = (
        x509.CertificateBuilder()
        .subject_name(
            x509.Name(
                [
                    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Venya"),
                    x509.NameAttribute(NameOID.COMMON_NAME, _ADMIN_IDENTITY),
                ]
            )
        )
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=90))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=False,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(_ADMIN_IDENTITY)]), critical=False)
        # and NO fifth extension — that is the whole point of this helper
        .sign(ca_key, hashes.SHA256())
    )
    return leaf, ca_path


class TestM2M3RealCliMint:
    """Parity and parse are asserted on the leaf the shipped CLI chain actually wrote."""

    def test_flagged_leaf_is_byte_identical_to_the_server_writer(self, tmp_path):
        leaf, _ca, _rcs = _cli_mint(tmp_path, machine_plane=True)
        ext = leaf.extensions.get_extension_for_oid(VENYA_PLANE_MARKER_OID)
        assert ext.value == _plane_marker_extension(PLANE_MACHINE)  # UnrecognizedExtension equality: oid + bytes
        assert ext.value.value == bytes([0x0C, 0x07]) + b"machine"
        assert ext.critical is False  # #588 option A, like the server write at ca.py:1247

    def test_flagged_leaf_parses_as_machine(self, tmp_path):
        leaf, _ca, _rcs = _cli_mint(tmp_path, machine_plane=True)
        assert parse_plane_marker(leaf) == PLANE_MACHINE

    def test_flagged_leaf_is_still_the_normal_admin_leaf(self, tmp_path):
        """Clause 4 at the reader's face: the marker added nothing else — EKU CLIENT_AUTH
        and the SAN identity ride through, the way the allowlist path expects."""
        leaf, _ca, _rcs = _cli_mint(tmp_path, machine_plane=True)
        eku = leaf.extensions.get_extension_for_oid(x509.oid.ExtensionOID.EXTENDED_KEY_USAGE)
        assert ExtendedKeyUsageOID.CLIENT_AUTH in eku.value
        san = leaf.extensions.get_extension_for_oid(x509.oid.ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        assert san.value.get_values_for_type(x509.DNSName) == [_ADMIN_IDENTITY]

    def test_unflagged_mint_produces_no_artifact_at_all(self, tmp_path):
        """The server-side echo of M1-neg: through the same driver, the unflagged call
        refuses and the output dir is never created — no dead credential can reach this
        parser by that road anymore."""
        leaf, _ca, _rcs = _cli_mint(tmp_path, machine_plane=False)
        assert leaf is None


class TestM3NegUnmarkedStillRefused:
    def test_planted_marker_less_leaf_raises_at_the_parser(self, tmp_path):
        leaf, _ca = _planted_unmarked_leaf(tmp_path)
        with pytest.raises(ValueError) as caught:
            parse_plane_marker(leaf)
        assert "plane marker" in str(caught.value)


# ---------------------------------------------------------------------------
# the middleware face: M4 (revocation), M5 (allowlist), M3-neg at the door
# ---------------------------------------------------------------------------


def _cert_headers(cert: x509.Certificate) -> dict:
    return {"x-client-cert-pem": urllib.parse.quote_from_bytes(cert.public_bytes(serialization.Encoding.PEM))}


def _session():
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _rec):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)(), engine


def _client(ca_cert_path: Path, db, *, known_ids):
    """The shipped SessionMiddleware over the real require_admin, anchored at the CA
    file each cell minted against (the 2013 slot-scope harness's shape, minus the routers
    these three gates do not need)."""
    app = FastAPI()
    app.state.config = ServerConfig(
        recovery_code_pepper="835-pepper-not-a-real-one",
        admin_mtls=AdminMTLSConfig(enabled=True, ca_cert=str(ca_cert_path), known_admin_ids=list(known_ids)),
        inner_mtls=InnerTLSConfig(enabled=True),
    )

    class _Backend:
        def get_session(self):
            return db

    app.state.backend = _Backend()
    app.dependency_overrides[get_db] = lambda: db
    app.add_middleware(SessionMiddleware)

    @app.get("/api/v1/admin/probe", dependencies=[Depends(require_admin)])
    def _probe():
        return {"status": "ok"}

    return TestClient(app, raise_server_exceptions=False)


class TestM4RevocationStillRefuses:
    """The arm that proves #835 is not a revocation bypass: the flagged CLI credential,
    revoked by its canonical serial, answers 403 revoked — never 200 — at the shipped
    enforcement point."""

    def test_unrevoked_control_answers_200(self, tmp_path):
        """Same leaf, same anchors, no revocation row: plane + allowlist pass. Without
        this control the cell below measures nothing."""
        leaf, ca_path, _rcs = _cli_mint(tmp_path, machine_plane=True)
        db, engine = _session()
        try:
            resp = _client(ca_path, db, known_ids=[_ADMIN_IDENTITY]).get(
                "/api/v1/admin/probe", headers=_cert_headers(leaf)
            )
            assert resp.status_code == 200, (resp.status_code, resp.text)
        finally:
            db.close()
            engine.dispose()

    def test_revoked_flagged_leaf_answers_403_revoked(self, tmp_path):
        leaf, ca_path, _rcs = _cli_mint(tmp_path, machine_plane=True)
        db, engine = _session()
        try:
            db.add(
                AdminCertRevocation(
                    serial_number=canonical_serial(leaf.serial_number),
                    reason="cessationOfOperation",
                    revoked_at=datetime.now(UTC),
                )
            )
            db.commit()
            resp = _client(ca_path, db, known_ids=[_ADMIN_IDENTITY]).get(
                "/api/v1/admin/probe", headers=_cert_headers(leaf)
            )
            assert resp.status_code == 403, (resp.status_code, resp.text)
            assert "revoked" in resp.json()["detail"].lower(), resp.json()
        finally:
            db.close()
            engine.dispose()


class TestM5MachineRulesUntouched:
    """The marker grants admission to the plane CHECK only: off-slot and empty-slot both
    still refuse the flagged credential, and the planted unmarked leaf still meets the
    re-issue 403 — both ends of the story agree (#835 clause 2's one-story requirement)."""

    def test_identity_outside_the_slot_is_refused(self, tmp_path):
        leaf, ca_path, _rcs = _cli_mint(tmp_path, machine_plane=True)
        db, engine = _session()
        try:
            resp = _client(ca_path, db, known_ids=["someone-else@example.com"]).get(
                "/api/v1/admin/probe", headers=_cert_headers(leaf)
            )
            assert resp.status_code == 403, (resp.status_code, resp.text)
        finally:
            db.close()
            engine.dispose()

    def test_empty_slot_list_fails_closed_on_the_flagged_leaf(self, tmp_path):
        leaf, ca_path, _rcs = _cli_mint(tmp_path, machine_plane=True)
        db, engine = _session()
        try:
            resp = _client(ca_path, db, known_ids=[]).get("/api/v1/admin/probe", headers=_cert_headers(leaf))
            assert resp.status_code == 403, (resp.status_code, resp.text)
        finally:
            db.close()
            engine.dispose()

    def test_planted_unmarked_leaf_meets_the_reissue_403(self, tmp_path):
        """M3-neg at the DOOR: slot named, CA anchor valid, no marker — the shipped
        dead-credential story survives at the gate even though the mint no longer ships
        one. This is the 403 whose sentence sends the operator to the ceremony."""
        leaf, ca_path = _planted_unmarked_leaf(tmp_path)
        db, engine = _session()
        try:
            resp = _client(ca_path, db, known_ids=[_ADMIN_IDENTITY]).get(
                "/api/v1/admin/probe", headers=_cert_headers(leaf)
            )
            assert resp.status_code == 403, (resp.status_code, resp.text)
            assert "two-plane" in resp.json()["detail"], resp.json()
        finally:
            db.close()
            engine.dispose()


class TestM6RegistryRowForTheCliMint:
    """#835's own complaint, read at the TABLE instead of at the door (leg 2525).

    Witnesses 1-3 prove a flagged credential is ADMITTED. The ticket's load-bearing sentence is
    the other half: a credential the gate refuses never ENTERS THE POPULATION, because
    ``_register_observed_admin_credential`` sits past the plane step, the allowlist and the
    revocation read — so on a headless core the only credential that could ever be revoked was
    the one the installer minted for itself. These cells drive the real presentation and then
    read what landed: one row, stated once, and nothing at all when the gate says no. The
    unflagged-mint half is already witnessed above
    (``TestM2M3RealCliMint::test_unflagged_mint_produces_no_artifact_at_all``): the command
    writes no file, so there is no credential for this table to name.
    """

    def test_an_admitted_cli_leaf_writes_one_observed_admission_row(self, tmp_path):
        leaf, ca_path, _rcs = _cli_mint(tmp_path, machine_plane=True)
        facts = facts_from_certificate(leaf)
        serial = canonical_serial(leaf.serial_number)
        db, engine = _session()
        try:
            resp = _client(ca_path, db, known_ids=[_ADMIN_IDENTITY]).get(
                "/api/v1/admin/probe", headers=_cert_headers(leaf)
            )
            assert resp.status_code == 200, (resp.status_code, resp.text)

            rows = db.query(AdminCredential).all()
            assert len(rows) == 1, f"the admission wrote {len(rows)} population rows, not one"
            row = rows[0]
            assert row.source == SOURCE_OBSERVED_ADMISSION, row.source
            assert row.serial_number == serial, (row.serial_number, serial)
            assert row.common_name == _ADMIN_IDENTITY, row.common_name
            assert row.cert_fingerprint == facts.cert_fingerprint, "the row does not describe this certificate"
            assert row.public_key_hash == facts.public_key_hash, "the row does not describe this key"

            stated = db.query(AuditEvent).filter_by(event_type=ADMIN_CERT_REGISTERED).all()
            assert len(stated) == 1, f"the admission stated itself {len(stated)} times, not once"
            assert stated[0].user_id == _ADMIN_IDENTITY, (
                "the statement names no principal: the presenting identity is the actor on an "
                f"admission row, got {stated[0].user_id!r}"
            )
            assert serial in stated[0].fields, stated[0].fields
            assert '"created": true' in stated[0].fields, stated[0].fields
            assert '"enrolled": false' in stated[0].fields, stated[0].fields
        finally:
            db.close()
            engine.dispose()

    def test_a_second_presentation_of_the_same_leaf_lands_nothing_new(self, tmp_path):
        """The schema page's rule at the door: ``admin_cert_registered`` is stated once per
        credential, not once per presentation. Both faces are asserted here — the table keeps one
        row, and the single emit site adds no second statement — because a cell that read only
        the table would stay green if the ledger grew a row per dial."""
        leaf, ca_path, _rcs = _cli_mint(tmp_path, machine_plane=True)
        serial = canonical_serial(leaf.serial_number)
        db, engine = _session()
        try:
            client = _client(ca_path, db, known_ids=[_ADMIN_IDENTITY])
            first = client.get("/api/v1/admin/probe", headers=_cert_headers(leaf))
            second = client.get("/api/v1/admin/probe", headers=_cert_headers(leaf))
            assert (first.status_code, second.status_code) == (200, 200), (first.text, second.text)

            rows = db.query(AdminCredential).all()
            assert len(rows) == 1, f"the second presentation added a population row: {len(rows)}"
            assert rows[0].serial_number == serial

            stated = db.query(AuditEvent).filter_by(event_type=ADMIN_CERT_REGISTERED).all()
            assert len(stated) == 1, (
                f"the second presentation stated the credential again: {len(stated)} statements "
                "for one credential — count rows, not log lines (ticket 852)"
            )
            assert serial in stated[0].fields, stated[0].fields
        finally:
            db.close()
            engine.dispose()

    def test_the_emit_site_guard_holds_at_the_writer_itself(self, tmp_path):
        """The guard face of the cell above, one level down: the writer returns on its
        ``present`` arm BEFORE its single emit site, so the second call is a no-op on both.
        Asserted at the writer so a future caller cannot re-open the door by re-ordering the
        middleware alone."""
        leaf, _ca, _rcs = _cli_mint(tmp_path, machine_plane=True)
        facts = facts_from_certificate(leaf)
        db, engine = _session()
        try:
            assert register_admin_credential(db, facts, SOURCE_OBSERVED_ADMISSION, _ADMIN_IDENTITY) == "created"
            db.commit()
            assert register_admin_credential(db, facts, SOURCE_OBSERVED_ADMISSION, _ADMIN_IDENTITY) == "present"
            db.commit()

            assert len(db.query(AdminCredential).all()) == 1, "the present arm wrote a second row"
            stated = db.query(AuditEvent).filter_by(event_type=ADMIN_CERT_REGISTERED).all()
            assert len(stated) == 1, f"the present arm stated the credential again: {len(stated)} statements"
        finally:
            db.close()
            engine.dispose()

    def test_a_leaf_the_gate_refuses_enters_the_population_nowhere(self, tmp_path):
        """The paired negative, on the refused leaf: the plane step answers 403 and the silent
        arms must not fire behind it — no population row, no statement. A registry write that
        ran past a refusal would put a credential the core will not admit into the population the
        revoke verb reads."""
        leaf, ca_path = _planted_unmarked_leaf(tmp_path)
        db, engine = _session()
        try:
            resp = _client(ca_path, db, known_ids=[_ADMIN_IDENTITY]).get(
                "/api/v1/admin/probe", headers=_cert_headers(leaf)
            )
            assert resp.status_code == 403, (resp.status_code, resp.text)
            assert "two-plane" in resp.json()["detail"], resp.json()

            assert db.query(AdminCredential).count() == 0, "a refused credential entered the population"
            assert (
                db.query(AuditEvent).filter_by(event_type=ADMIN_CERT_REGISTERED).count() == 0
            ), "a refused credential was stated as registered"
        finally:
            db.close()
            engine.dispose()
