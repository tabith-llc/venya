# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#837 — a revoked GRANT on the revocation source answers the 503 class, not the credential 403.

#836 measured the shape this leg completes: a revocation read that could not run was answered
``403 Admin access requires valid client certificate`` about a certificate that had just verified.
That was fixed for the fault where the SOURCE RELATION is gone (SQLSTATE ``42P01``). The same
misdirection has a second SQLSTATE: ``42501 insufficient_privilege`` — the relation is on disk and
the ``SELECT`` was refused because its ``GRANT`` was revoked from the role the core connects as. A
role rebuild, a migration that re-created the table without re-granting, or an operator tidying
grants all produce it, and until this change it took the fourth row's sentence.

The rule, stated once:

| fault on the revocation read | verdict | status | detail |
|---|---|---|---|
| the source relation is gone — ``42P01`` | refused | ``503`` | the shared list-state sentence — #836, unchanged |
| **the source's GRANT was revoked — ``42501``** | **refused** | **``503``** | **the shared list-state sentence — this row** |
| any other lookup fault (``23505``, a bare ``RuntimeError``) | refused | ``403`` | ``Admin access requires valid client certificate`` — unchanged |
| a certificate that does not verify | refused | ``403`` | the credential pair — unchanged, and it never reaches the read |

Fail-closed is not negotiable and nothing here moves it: every row refuses, no row admits. What
moves is which refusal an operator is sent to fix.

Every paired negative is in this file, because a classifier that answered yes to the new state and
yes to everything else would pass the positive row alone: ``42P01`` is NOT the permission class and
``42501`` is NOT the missing class, an unrelated SQLSTATE and an unrelated exception route to the
credential pair and move no counter, and the credential pair itself is byte-identical to the shipped
text.

No database server is contacted. The rows that decide run on the #603 PG session double with the
seam ACTIVE, so the classification is the shipped walker's own and not a stub of it; the doubles are
imported from the files that own those shapes, as #836 and #658 do. Every timestamp here is
offset-aware UTC.
"""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from server.middleware.auth import (
    ADMIN_403_CHAIN_UNVERIFIED_DETAIL,
    ADMIN_403_REVOCATION_LOOKUP_FAULTED_DETAIL,
    ADMIN_403_STEM,
    ADMIN_MTLS_REVOCATION_SITE,
)
from sqlalchemy.exc import DBAPIError, IntegrityError
from starlette.testclient import TestClient

try:
    from .conftest import ADMIN_SERIAL_HEX, forwarded_headers, make_cert_prefix
    from .test_admin_mtls import (
        _admin_leaf,
        _create_admin_mtls_app,
        admin_ca_security,
    )
    from .test_admin_revocation_read_bound_658 import _AdminPlanePGSession, _SessionBackend
except ImportError:  # pytest rootdir/tests-path import mode
    from conftest import ADMIN_SERIAL_HEX, forwarded_headers, make_cert_prefix
    from test_admin_mtls import (
        _admin_leaf,
        _create_admin_mtls_app,
        admin_ca_security,  # noqa: F401  (pytest fixture: bound by name, not by reference)
    )
    from test_admin_revocation_read_bound_658 import _AdminPlanePGSession, _SessionBackend

from server import revocation_read
from server.revocation_read import (
    MISSING_SOURCE_SQLSTATE,
    PERMISSION_LOST_SQLSTATE,
    REVOCATION_UNAVAILABLE_DETAIL,
    is_missing_source,
    is_permission_lost,
)

# The shipped sentences, verbatim. This leg changes WHICH fault reaches the credential pair, never
# the pair itself, so both are anchored byte-for-byte here as well as in the #836 file.
#: #790 gave this arm its own sentence. The name stays because the cell's claim does not change:
#: an unrelated SQLSTATE still refuses with a credential-family 403 and moves no revocation counter.
SHIPPED_FAULT_403 = ADMIN_403_REVOCATION_LOOKUP_FAULTED_DETAIL
#: Every arm of the certificate gate carries this stem, so a cell that asserts "not this" against
#: the stem is asserting against all five at once — strictly more than the one string it replaces.
CERT_FAMILY_STEM = ADMIN_403_STEM
SHIPPED_REVOKED_403 = "Admin certificate revoked"


def _fault(sqlstate: str, message: str, exc_cls=DBAPIError):
    """A DBAPIError carrying ``sqlstate``, built the way the shipped classifier sees one.

    The driver code goes on ``orig`` — the way ``_lock_timeout_fault`` builds 55P03 and
    ``_missing_source_fault`` in the #836 file builds 42P01 — because the classifier walks ``orig``
    and a wrapper that names no SQLSTATE is not the fault a live core raises.
    """
    orig = SimpleNamespace(pgcode=sqlstate, args=(message,), sqlstate=sqlstate)
    return exc_cls("SELECT … FROM admin_cert_revocations", {}, orig)


def _permission_lost_fault() -> DBAPIError:
    """42501 ``insufficient_privilege``: the relation is there, its GRANT is not."""
    return _fault(
        PERMISSION_LOST_SQLSTATE,
        "permission denied for table admin_cert_revocations",
    )


def _missing_source_fault() -> DBAPIError:
    """42P01 ``undefined_table``: #836's own state, rebuilt so this file's negatives are local."""
    return _fault(
        MISSING_SOURCE_SQLSTATE,
        'relation "admin_cert_revocations" does not exist',
    )


def _unique_violation_fault() -> IntegrityError:
    """23505 — a SQLSTATE that means nothing to the revocation plane."""
    return _fault(
        "23505",
        'duplicate key value violates unique constraint "admin_cert_revocations_pkey"',
        IntegrityError,
    )


@pytest.fixture(autouse=True)
def _reset_latches():
    """The unavailable-source WARNING is latched once per process, so each cell starts clear."""
    revocation_read.reset_read_deadline_state()
    yield
    revocation_read.reset_read_deadline_state()


@pytest.fixture(autouse=True)
def _clear_passphrase_env(monkeypatch):
    """Same posture as the #836 and #658 files: no inherited passphrase, and only NAMES touched."""
    monkeypatch.delenv("VENYA_CA_KEY_PASSPHRASE", raising=False)
    monkeypatch.delenv("VENYA_ADMIN_CA_KEY_PASSPHRASE", raising=False)


@pytest.fixture
def admin_ca_dir(tmp_path):
    d = tmp_path / "admin-ca"
    d.mkdir()
    return str(d)


@pytest.fixture
def counter():
    def _read(site: str) -> float:
        from server import metrics

        return metrics.REVOCATION_READ_REFUSALS_TOTAL.labels(site=site)._value.get()

    return _read


class TestPermissionLossRefusesAsUnavailable837:
    """The row #837 files: the grant is gone, the certificate is good, the answer says so."""

    def test_revoked_grant_refuses_503_with_the_shared_sentence(self, admin_ca_dir, admin_ca_security, tmp_path):
        """A 42501 read answers the LIST-STATE 503 and never the credential 403."""
        prefix = make_cert_prefix(tmp_path)
        cert = _admin_leaf(admin_ca_dir, admin_ca_security, serial=int(ADMIN_SERIAL_HEX, 16))
        app = _create_admin_mtls_app(admin_ca_dir, cert_prefix=prefix)
        app.state.backend = _SessionBackend(_AdminPlanePGSession(fail_read=_permission_lost_fault()))
        client = TestClient(app, raise_server_exceptions=False)

        resp = client.get("/api/v1/admin/test", headers=forwarded_headers(prefix, cert))

        assert resp.status_code == 503, resp.text
        assert resp.json()["detail"] == REVOCATION_UNAVAILABLE_DETAIL, resp.json()
        assert resp.json()["detail"] != CERT_FAMILY_STEM, (
            "the misdirection row is back — an availability fault answered from the certificate "
            "family, which would send an operator to rotate a good certificate"
        )

    def test_revoked_grant_is_counted_on_the_refusals_series(self, admin_ca_dir, admin_ca_security, tmp_path, counter):
        """The alerting half: the lost grant moves the SAME series the missing source moves."""
        prefix = make_cert_prefix(tmp_path)
        cert = _admin_leaf(admin_ca_dir, admin_ca_security, serial=int(ADMIN_SERIAL_HEX, 16))
        app = _create_admin_mtls_app(admin_ca_dir, cert_prefix=prefix)
        app.state.backend = _SessionBackend(_AdminPlanePGSession(fail_read=_permission_lost_fault()))
        before = counter(ADMIN_MTLS_REVOCATION_SITE)

        client = TestClient(app, raise_server_exceptions=False)
        resp = client.get("/api/v1/admin/test", headers=forwarded_headers(prefix, cert))

        assert resp.status_code == 503, resp.text
        assert counter(ADMIN_MTLS_REVOCATION_SITE) == before + 1, (
            "a revoked grant moved no series — the scrape stays blind to a fault as permanent as a " "missing relation"
        )

    def test_revoked_grant_journal_names_the_source_and_says_unavailable(
        self, admin_ca_dir, admin_ca_security, tmp_path, caplog
    ):
        """The operator-facing half: UNAVAILABLE and the SOURCE, and not a word about the credential.

        The cause clause has to be the grant and not the relation: an operator told "NO SOURCE
        relation" goes looking for a migration that already landed.
        """
        prefix = make_cert_prefix(tmp_path)
        cert = _admin_leaf(admin_ca_dir, admin_ca_security, serial=int(ADMIN_SERIAL_HEX, 16))
        app = _create_admin_mtls_app(admin_ca_dir, cert_prefix=prefix)
        app.state.backend = _SessionBackend(_AdminPlanePGSession(fail_read=_permission_lost_fault()))
        client = TestClient(app, raise_server_exceptions=False)

        with caplog.at_level("WARNING", logger="venya.server"):
            resp = client.get("/api/v1/admin/test", headers=forwarded_headers(prefix, cert))

        assert resp.status_code == 503, resp.text
        lines = [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]
        joined = " | ".join(lines)
        assert any("GRANT" in line and "REVOKED" in line for line in lines), lines
        assert "UNAVAILABLE" in joined, lines
        assert PERMISSION_LOST_SQLSTATE in joined, lines
        assert not any(
            "valid client certificate" in line.lower() for line in lines
        ), f"a lost grant journalled the credential sentence again: {lines}"
        assert (
            "NO SOURCE relation" not in joined
        ), f"the missing-relation wording is a false statement about a relation that is present: {lines}"

    def test_revoked_grant_never_yields_200(self, admin_ca_dir, admin_ca_security, tmp_path):
        """Fail-open guard on the guard: an unreadable source refuses, it does not admit."""
        prefix = make_cert_prefix(tmp_path)
        cert = _admin_leaf(admin_ca_dir, admin_ca_security, serial=int(ADMIN_SERIAL_HEX, 16))
        app = _create_admin_mtls_app(admin_ca_dir, cert_prefix=prefix)
        app.state.backend = _SessionBackend(_AdminPlanePGSession(fail_read=_permission_lost_fault()))
        client = TestClient(app, raise_server_exceptions=False)

        resp = client.get("/api/v1/admin/test", headers=forwarded_headers(prefix, cert))

        assert resp.status_code != 200, resp.text
        assert "user" not in resp.json(), resp.json()


class TestTheClassifierDoesNotSwallowTheWorld837:
    """The paired negatives: one new state must not become a new catch-all."""

    def test_an_unrelated_sqlstate_keeps_the_credential_pair(self, admin_ca_dir, admin_ca_security, tmp_path, counter):
        """23505 is not a revocation-plane fault, so it keeps answering as it always did."""
        prefix = make_cert_prefix(tmp_path)
        cert = _admin_leaf(admin_ca_dir, admin_ca_security, serial=int(ADMIN_SERIAL_HEX, 16))
        app = _create_admin_mtls_app(admin_ca_dir, cert_prefix=prefix)
        app.state.backend = _SessionBackend(_AdminPlanePGSession(fail_read=_unique_violation_fault()))
        before = counter(ADMIN_MTLS_REVOCATION_SITE)

        client = TestClient(app, raise_server_exceptions=False)
        resp = client.get("/api/v1/admin/test", headers=forwarded_headers(prefix, cert))

        assert resp.status_code == 403, resp.text
        assert resp.json()["detail"] == SHIPPED_FAULT_403, resp.json()
        assert counter(ADMIN_MTLS_REVOCATION_SITE) == before, (
            "an unrelated SQLSTATE moved the revocation series — the classifier now answers yes to "
            "the world, which is the failure this whole file exists to prevent"
        )

    def test_the_two_named_states_are_distinct(self):
        """42P01 is not the permission class and 42501 is not the missing class.

        Both faults reach the same 503; the names must still say which repair is owed, or the
        journal's cause clause is a guess.
        """
        lost = _permission_lost_fault()
        assert is_permission_lost(lost) is True
        assert is_missing_source(lost) is False

        gone = _missing_source_fault()
        assert is_missing_source(gone) is True
        assert is_permission_lost(gone) is False

    def test_a_bare_exception_is_neither_class(self):
        """No SQLSTATE at all: neither predicate claims it, and the shipped pair stands."""
        exc = RuntimeError("some other backend fault")
        assert is_permission_lost(exc) is False
        assert is_missing_source(exc) is False

    def test_the_missing_source_row_is_still_the_missing_source_row(self):
        """#836's own row, re-asserted here so this file cannot pass by quietly retiring it."""
        gone = _missing_source_fault()
        assert getattr(gone.orig, "sqlstate", None) == MISSING_SOURCE_SQLSTATE
        assert is_missing_source(gone) is True
        assert is_permission_lost(gone) is False


class TestTheCredentialPairIsUnchanged837:
    """The arms that must NOT move: a genuine credential fault and a real revocation, both shipped."""

    def test_a_certificate_that_does_not_verify_still_answers_the_credential_403(
        self, admin_ca_dir, admin_ca_security, tmp_path, counter
    ):
        """Planted, not assumed: a rogue self-signed chain never reaches the read and keeps the 403."""
        rogue_key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.now(UTC)
        rogue_cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "admin@example.com")]))
            .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Rogue CA")]))
            .public_key(rogue_key.public_key())
            .serial_number(int(ADMIN_SERIAL_HEX, 16))
            .not_valid_before(now - timedelta(hours=1))
            .not_valid_after(now + timedelta(days=1))
            .sign(rogue_key, hashes.SHA256())
        )
        prefix = make_cert_prefix(tmp_path)
        app = _create_admin_mtls_app(admin_ca_dir, "admin@example.com", cert_prefix=prefix)
        app.state.backend = _SessionBackend(_AdminPlanePGSession())
        before = counter(ADMIN_MTLS_REVOCATION_SITE)
        client = TestClient(app, raise_server_exceptions=False)

        resp = client.get("/api/v1/admin/test", headers=forwarded_headers(prefix, rogue_cert))

        assert resp.status_code == 403, resp.text
        # #790 gave the chain arm its own sentence, so the cell names the arm a rogue chain
        # actually takes. The claim is unchanged: a chain failure refuses and moves no counter.
        assert resp.json()["detail"] == ADMIN_403_CHAIN_UNVERIFIED_DETAIL, resp.json()
        assert counter(ADMIN_MTLS_REVOCATION_SITE) == before, (
            "a chain failure was counted as a revocation-plane refusal — the counter would then "
            "report list outages that never happened"
        )

    def test_a_revoked_serial_still_answers_the_revoked_403(self, admin_ca_dir, admin_ca_security, tmp_path, counter):
        """The revoked row is untouched by this leg: same status, same sentence, no counter move."""
        prefix = make_cert_prefix(tmp_path)
        cert = _admin_leaf(admin_ca_dir, admin_ca_security, serial=int(ADMIN_SERIAL_HEX, 16))
        app = _create_admin_mtls_app(
            admin_ca_dir, revocation_rows=[(ADMIN_SERIAL_HEX, "compromised")], cert_prefix=prefix
        )
        before = counter(ADMIN_MTLS_REVOCATION_SITE)
        client = TestClient(app, raise_server_exceptions=False)

        resp = client.get("/api/v1/admin/test", headers=forwarded_headers(prefix, cert))

        assert resp.status_code == 403, resp.text
        assert resp.json()["detail"] == SHIPPED_REVOKED_403, resp.json()
        assert counter(ADMIN_MTLS_REVOCATION_SITE) == before
