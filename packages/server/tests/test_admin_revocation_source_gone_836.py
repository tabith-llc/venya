# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#836 — a GONE revocation source answers the list-state 503, not the credential 403.

Measured on `venya-core-1` at ``02a094905a`` (report 472 §4): renaming ``admin_cert_revocations``
and presenting a certificate that verifies against the core's admin CA returned

    403 {"detail": "Admin access requires valid client certificate"}

while the transient shape — the table present and unreadable inside the 300 ms deadline — returned
the accurate ``503`` with ``REVOCATION_UNAVAILABLE_DETAIL``, a journal WARNING and a counter row.
The refusal was correct in both cases (nothing ever answered 200: this is NOT a fail-open), but the
PERMANENT fault got the sentence that sends an operator to rotate a perfectly good certificate —
the exact misdirection #658's own comment says the 503 exists to prevent.

The fix is one arm at the admin-mTLS site: a DBAPI fault carrying SQLSTATE ``42P01``
(``undefined_table`` — renamed, dropped, or a migration that never landed) joins the unavailable
class the lock and scan refusals already answer, on the SAME counter series
``venya_revocation_read_refusals_total{site="admin-mtls"}``, with its own journal line naming the
SOURCE. It converts nothing else:

| arm | verdict | status | detail |
|---|---|---|---|
| serial on the admin list | refused | ``403`` | ``"Admin certificate revoked"`` — unchanged |
| read could not answer in time | refused | ``503`` | the shared list-state sentence — unchanged |
| **the source relation is gone** | **refused** | ``503`` | **the shared list-state sentence — this row** |
| any other lookup fault | refused | ``403`` | ``"Admin access requires valid client certificate"`` — unchanged |
| a certificate that does not verify | refused | ``403`` | the same credential pair — unchanged, and it never reaches the read |

Nothing here reaches a database server. The rows that decide run on the #603 PG session double with
the seam ACTIVE, so the classification is the shipped seam's own SQLSTATE walker rather than a
stub of it; the rows that must NOT change (revoked, live, bad chain) run on the real SQLite table
exactly as ``test_admin_revocation_read_bound_658.py`` does. The doubles are imported from the
files that already own those shapes — sibling-test imports are house precedent (``#658``,
``test_ca_key_load_refusal_541.py``), and re-using them is the point: a refusal that behaves
differently because a test re-implemented the double is not the same instrument.
"""

import re
from types import SimpleNamespace

import pytest
from server.middleware.auth import (
    ADMIN_403_CHAIN_UNVERIFIED_DETAIL,
    ADMIN_403_REVOCATION_LOOKUP_FAULTED_DETAIL,
    ADMIN_403_STEM,
    ADMIN_MTLS_REVOCATION_SITE,
)
from sqlalchemy.exc import DBAPIError
from starlette.testclient import TestClient

try:
    from .conftest import ADMIN_SERIAL_HEX, forwarded_headers, make_cert_prefix
    from .test_admin_mtls import (
        _admin_leaf,
        _create_admin_mtls_app,
        admin_ca_security,
    )
    from .test_admin_revocation_read_bound_658 import _AdminPlanePGSession, _SessionBackend
    from .test_revocation_read_bound_603 import (
        _FakePGSession,
        _lock_timeout_fault,
        _unrelated_fault,
    )
except ImportError:  # pytest rootdir/tests-path import mode
    from conftest import ADMIN_SERIAL_HEX, forwarded_headers, make_cert_prefix
    from test_admin_mtls import (
        _admin_leaf,
        _create_admin_mtls_app,
        admin_ca_security,  # noqa: F401  (pytest fixture: bound by name, not by reference)
    )
    from test_admin_revocation_read_bound_658 import _AdminPlanePGSession, _SessionBackend
    from test_revocation_read_bound_603 import (
        _FakePGSession,
        _lock_timeout_fault,
        _unrelated_fault,
    )

from server import revocation_read
from server.revocation_read import (
    MISSING_SOURCE_SQLSTATE,
    REVOCATION_UNAVAILABLE_DETAIL,
    RevocationReadUnavailable,
    bounded_read,
)

# The shipped sentences, verbatim. Byte-identity anchors: #836 changes WHICH fault reaches the
# credential pair, never the pair itself.
#: #790 gave this arm its own sentence. The name stays because the cell's claim does not change:
#: an unrelated fault still refuses with a credential-family 403 and moves no revocation counter.
SHIPPED_FAULT_403 = ADMIN_403_REVOCATION_LOOKUP_FAULTED_DETAIL
#: Every arm of the certificate gate carries this stem, so a cell that asserts "not this" against
#: the stem is asserting against all five at once — strictly more than the one string it replaces.
CERT_FAMILY_STEM = ADMIN_403_STEM
SHIPPED_REVOKED_403 = "Admin certificate revoked"


def _missing_source_fault() -> DBAPIError:
    """A DBAPIError carrying PostgreSQL 42P01, the shape psycopg raises on ``undefined_table``.

    Built the same way ``_lock_timeout_fault`` builds 55P03 — the driver code on ``orig`` — because
    the shipped classifier walks ``orig`` and a wrapper that names nothing is not the fault on a
    live core. Measured face (report 472 §4): ``psycopg2.errors.UndefinedTable`` raised through
    ``sqlalchemy.exc.ProgrammingError``.
    """
    orig = SimpleNamespace(
        pgcode=MISSING_SOURCE_SQLSTATE,
        args=('relation "admin_cert_revocations" does not exist',),
        sqlstate=MISSING_SOURCE_SQLSTATE,
    )
    return DBAPIError("SELECT … FROM admin_cert_revocations", {}, orig)


@pytest.fixture(autouse=True)
def _reset_latches():
    """Deterministic lines: the gone-source WARNING is latched once per process by design, so each
    cell starts with the latches clear (the same seam #603's file uses)."""
    revocation_read.reset_read_deadline_state()
    yield
    revocation_read.reset_read_deadline_state()


@pytest.fixture(autouse=True)
def _clear_passphrase_env(monkeypatch):
    """Same posture as the #658 file: no inherited passphrase, and only the NAMES are touched."""
    monkeypatch.delenv("VENYA_CA_KEY_PASSPHRASE", raising=False)
    monkeypatch.delenv("VENYA_ADMIN_CA_KEY_PASSPHRASE", raising=False)


@pytest.fixture
def admin_ca_dir(tmp_path):
    """The admin-CA dir this harness needs, declared locally as the #658 file declares it."""
    d = tmp_path / "admin-ca"
    d.mkdir()
    return str(d)


@pytest.fixture
def counter():
    def _read(site: str) -> float:
        from server import metrics

        return metrics.REVOCATION_READ_REFUSALS_TOTAL.labels(site=site)._value.get()

    return _read


class TestGoneSourceRefusesAsUnavailable836:
    """The row #836 files: the source is gone, the certificate is good, the answer says so."""

    def test_gone_source_refuses_503_with_the_shared_sentence(self, admin_ca_dir, admin_ca_security, tmp_path):
        """Row 3: a renamed/dropped table answers the LIST-STATE 503, never the credential 403.

        The certificate verifies (it is an Admin-CA leaf), so the sentence must describe the
        server's own list, not the caller's credential.
        """
        prefix = make_cert_prefix(tmp_path)
        cert = _admin_leaf(admin_ca_dir, admin_ca_security, serial=int(ADMIN_SERIAL_HEX, 16))
        app = _create_admin_mtls_app(admin_ca_dir, cert_prefix=prefix)
        app.state.backend = _SessionBackend(_AdminPlanePGSession(fail_read=_missing_source_fault()))
        client = TestClient(app, raise_server_exceptions=False)

        resp = client.get("/api/v1/admin/test", headers=forwarded_headers(prefix, cert))

        assert resp.status_code == 503, resp.text
        assert resp.json()["detail"] == REVOCATION_UNAVAILABLE_DETAIL, resp.json()
        assert resp.json()["detail"] != CERT_FAMILY_STEM, (
            "the misdirection row is back — an availability fault answered from the certificate "
            "family, which would send an operator to rotate a good certificate"
        )

    def test_gone_source_is_counted_on_the_refusals_series(self, admin_ca_dir, admin_ca_security, tmp_path, counter):
        """The alerting half of AC: the permanent fault moves the SAME series the lock arm moves.

        #651's defect shape was a warning with no count. Before this change the gone source moved
        NO series at all, so an operator could not see the outage on the scrape.
        """
        prefix = make_cert_prefix(tmp_path)
        cert = _admin_leaf(admin_ca_dir, admin_ca_security, serial=int(ADMIN_SERIAL_HEX, 16))
        app = _create_admin_mtls_app(admin_ca_dir, cert_prefix=prefix)
        app.state.backend = _SessionBackend(_AdminPlanePGSession(fail_read=_missing_source_fault()))
        before = counter(ADMIN_MTLS_REVOCATION_SITE)

        client = TestClient(app, raise_server_exceptions=False)
        resp = client.get("/api/v1/admin/test", headers=forwarded_headers(prefix, cert))

        assert resp.status_code == 503, resp.text
        assert counter(ADMIN_MTLS_REVOCATION_SITE) == before + 1, (
            "the gone-source refusal never reached the cumulative counter — the alert stays blind "
            "to the permanent fault, which is the half of #836 AC the 503 alone does not answer"
        )

    def test_gone_source_journal_names_the_source_not_the_certificate(
        self, admin_ca_dir, admin_ca_security, tmp_path, caplog
    ):
        """The operator-facing half: the line says what to fix, and it is not the certificate.

        Asserted on the per-request arm line (which fires on every refusal) and on the latched
        #603-family line, both at the enforcement point.
        """
        prefix = make_cert_prefix(tmp_path)
        cert = _admin_leaf(admin_ca_dir, admin_ca_security, serial=int(ADMIN_SERIAL_HEX, 16))
        app = _create_admin_mtls_app(admin_ca_dir, cert_prefix=prefix)
        app.state.backend = _SessionBackend(_AdminPlanePGSession(fail_read=_missing_source_fault()))
        client = TestClient(app, raise_server_exceptions=False)

        with caplog.at_level("WARNING", logger="venya.server"):
            resp = client.get("/api/v1/admin/test", headers=forwarded_headers(prefix, cert))

        assert resp.status_code == 503, resp.text
        lines = [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]
        assert any("revocation source is missing" in line for line in lines), lines
        assert any("NO SOURCE relation" in line for line in lines), lines
        assert not any(
            "valid client certificate" in line.lower() for line in lines
        ), f"a gone source journalled the credential sentence again: {lines}"
        # The #654 "The lock deadline still applies" line is a DIFFERENT fact and stays allowed:
        # the double's SHOW statement_timeout answers an int, so the seam says it set no scan bound.
        assert not re.search(
            r"under the \d+ ms lock deadline", " | ".join(lines)
        ), f"a gone source journalled the deadline refusal wording: {lines}"

    def test_gone_source_never_yields_200(self, admin_ca_dir, admin_ca_security, tmp_path):
        """Fail-open guard on the guard: the gone-table shape may refuse, but never admit.

        Driven with an EMPTY revocation population, which is the shape that admits (the
        UNKNOWN-BUT-UNREVOKED path) once the read answers — so this cell is the one that would
        reddened if the new arm had been written as "cannot check, proceed". The double fails
        EVERY read inside the window, so no arm of the decision can be reached.
        """
        prefix = make_cert_prefix(tmp_path)
        cert = _admin_leaf(admin_ca_dir, admin_ca_security, serial=int(ADMIN_SERIAL_HEX, 16))
        app = _create_admin_mtls_app(admin_ca_dir, cert_prefix=prefix)  # no revocation_rows seeded
        app.state.backend = _SessionBackend(_AdminPlanePGSession(fail_read=_missing_source_fault()))
        client = TestClient(app, raise_server_exceptions=False)

        resp = client.get("/api/v1/admin/test", headers=forwarded_headers(prefix, cert))

        assert resp.status_code != 200, (
            f"a gone revocation source ADMITTED the caller ({resp.json()}) — fail-open on the "
            "revocation plane is the class #603/#658 exist to close"
        )
        assert resp.status_code == 503, resp.text
        assert "user" not in resp.json(), resp.json()

    def test_gone_source_refuses_even_when_a_revocation_row_is_on_file(self, admin_ca_dir, admin_ca_security, tmp_path):
        """The revoked-serial population stays refused when the list itself cannot be read.

        Same 503 as the unrevoked case: the decision is not taken from a source the server cannot
        read, and a caller that WOULD have been refused is never admitted by the fault.
        """
        prefix = make_cert_prefix(tmp_path)
        cert = _admin_leaf(admin_ca_dir, admin_ca_security, serial=int(ADMIN_SERIAL_HEX, 16))
        app = _create_admin_mtls_app(
            admin_ca_dir,
            revocation_rows=[(ADMIN_SERIAL_HEX, "compromised")],
            cert_prefix=prefix,
        )
        app.state.backend = _SessionBackend(_AdminPlanePGSession(fail_read=_missing_source_fault()))
        client = TestClient(app, raise_server_exceptions=False)

        resp = client.get("/api/v1/admin/test", headers=forwarded_headers(prefix, cert))
        assert resp.status_code == 503, resp.text
        assert resp.json()["detail"] == REVOCATION_UNAVAILABLE_DETAIL, resp.json()


class TestUntouchedArms836:
    """The paired negatives: everything #836 does NOT touch still answers exactly as shipped."""

    def test_a_certificate_that_does_not_verify_still_answers_the_credential_403(
        self, admin_ca_dir, admin_ca_security, tmp_path, counter
    ):
        """The headline negative. A rogue self-signed chain never reaches the revocation read, so
        it keeps the shipped credential 403 and moves no revocation counter. The new arm may not
        become the answer to "this caller is not who it says it is"."""
        from datetime import UTC, datetime, timedelta

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID

        prefix = make_cert_prefix(tmp_path)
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

    def test_revoked_serial_still_answers_403_revoked_byte_identically(
        self, admin_ca_dir, admin_ca_security, tmp_path, counter
    ):
        """Row 1 unchanged: a serial on the list is a REVOCATION, and the fault is not availability."""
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

    def test_live_certificate_still_admits_200(self, admin_ca_dir, admin_ca_security, tmp_path):
        """Row 4's positive half: a readable list, a verified unrevoked cert → 200, caller=admin."""
        prefix = make_cert_prefix(tmp_path)
        cert = _admin_leaf(admin_ca_dir, admin_ca_security)
        app = _create_admin_mtls_app(admin_ca_dir, cert_prefix=prefix)
        client = TestClient(app, raise_server_exceptions=False)

        resp = client.get("/api/v1/admin/test", headers=forwarded_headers(prefix, cert))

        assert resp.status_code == 200, resp.text
        assert resp.json()["user"]["caller"] == "admin", resp.json()

    def test_lock_wait_still_answers_503_on_the_existing_path(self, admin_ca_dir, admin_ca_security, tmp_path):
        """Row 2 unchanged: 55P03 keeps the bounded-class refusal and its own message.

        The gone source shares the COUNTER with this arm and never the wording — and this cell
        proves the two classes are still told apart by the seam.
        """
        prefix = make_cert_prefix(tmp_path)
        cert = _admin_leaf(admin_ca_dir, admin_ca_security, serial=int(ADMIN_SERIAL_HEX, 16))
        app = _create_admin_mtls_app(admin_ca_dir, cert_prefix=prefix)
        app.state.backend = _SessionBackend(_AdminPlanePGSession(fail_read=_lock_timeout_fault()))
        client = TestClient(app, raise_server_exceptions=False)

        resp = client.get("/api/v1/admin/test", headers=forwarded_headers(prefix, cert))
        assert resp.status_code == 503, resp.text
        assert resp.json()["detail"] == REVOCATION_UNAVAILABLE_DETAIL, resp.json()

    def test_an_unrelated_fault_still_answers_the_credential_403_and_is_not_counted(
        self, admin_ca_dir, admin_ca_security, tmp_path, counter
    ):
        """The too-broad-arm guard, in the other direction.

        ``_unrelated_fault`` is a plain RuntimeError with no SQLSTATE. If the new arm matched on
        anything but 42P01 it would answer "could not check" for a fault that ran and refused, and
        it would count a list outage that never happened.
        """
        prefix = make_cert_prefix(tmp_path)
        cert = _admin_leaf(admin_ca_dir, admin_ca_security, serial=int(ADMIN_SERIAL_HEX, 16))
        app = _create_admin_mtls_app(admin_ca_dir, cert_prefix=prefix)
        app.state.backend = _SessionBackend(_AdminPlanePGSession(fail_read=_unrelated_fault()))
        before = counter(ADMIN_MTLS_REVOCATION_SITE)
        client = TestClient(app, raise_server_exceptions=False)

        resp = client.get("/api/v1/admin/test", headers=forwarded_headers(prefix, cert))

        assert resp.status_code == 403, resp.text
        assert resp.json()["detail"] == SHIPPED_FAULT_403, resp.json()
        assert counter(ADMIN_MTLS_REVOCATION_SITE) == before

    def test_a_gone_source_at_another_bounded_site_is_not_reclassified_by_this_leg(self):
        """Scope negative: the seam still re-raises 42P01 unchanged for every OTHER site.

        #836 measured one site. Reclassifying the executor plane's gone relation from its current
        driver error to the unavailable 503 is a change no cell here proves intended, so this cell
        fails the moment a later leg widens the seam without measuring the planes it touches.
        """
        db = _FakePGSession(fail_read=_missing_source_fault())
        with pytest.raises(DBAPIError) as raised:
            with bounded_read(db, site="crl"):
                db.query("anything")

        assert not isinstance(raised.value, RevocationReadUnavailable), (
            "bounded_read now converts 42P01 at every site — the #836 change was scoped to the "
            "admin-mTLS arm precisely because no other plane was measured"
        )
        assert revocation_read.is_missing_source(raised.value) is True

    def test_the_runbook_and_the_help_line_both_name_the_third_cause(self):
        """The two shipped sentences about this series must describe it as it now is.

        #657 established the rule this cell copies: an operator reads the runbook table and the
        ``# HELP`` line, so a new arm that lands in code and not in those two rows is an alert that
        reads wrong at the moment it first fires. Both names must be present, and the arm count in
        the table must count this one.
        """
        from pathlib import Path

        from prometheus_client import REGISTRY, generate_latest

        runbook = (Path(__file__).resolve().parents[3] / "docs" / "revocation-table-operations-runbook.md").read_text(
            encoding="utf-8"
        )
        assert "42P01" in runbook, "the admin arm table does not name the gone-source shape (#836)"
        assert "Four arms on that path" in runbook, "the table still counts three arms"
        assert (
            "unchanged by #658 |\n\nThe middle three rows" in runbook
        ), "the runbook no longer says which rows are availability rather than policy"

        help_line = next(
            line
            for line in generate_latest(REGISTRY).decode().splitlines()
            if line.startswith("# HELP venya_revocation_read_refusals_total")
        )
        assert "gone source" in help_line.lower(), help_line
        assert (
            "lock" in help_line.lower() and "snapshot" in help_line.lower()
        ), f"naming the third cause removed one of the first two: {help_line}"


class TestSourceClassifier836:
    """The predicate itself, on the shipped walker: 42P01 yes, the neighbours no."""

    def test_missing_source_matches_the_driver_code_on_orig(self):
        assert revocation_read.is_missing_source(_missing_source_fault()) is True

    def test_missing_source_does_not_match_the_deadline_classes_or_a_plain_fault(self):
        """AC1's separation, held for the new class: three faults, three answers."""
        assert revocation_read.is_missing_source(_lock_timeout_fault()) is False
        assert revocation_read.is_missing_source(_unrelated_fault()) is False
        canceled = DBAPIError("SELECT …", {}, SimpleNamespace(pgcode="57014", args=(), sqlstate="57014"))
        assert revocation_read.is_missing_source(canceled) is False

    def test_missing_source_walks_a_bounded_cause_chain(self):
        """SQLAlchemy wraps; the walker must see through one hop and stop at the bound."""
        inner = _missing_source_fault()
        outer = RuntimeError("wrapped")
        outer.__cause__ = inner
        assert revocation_read.is_missing_source(outer) is True

    def test_gone_source_line_latches_and_the_counter_does_not(
        self, admin_ca_dir, admin_ca_security, tmp_path, counter
    ):
        """Counted EVERY time, warned ONCE — the #651 pairing, held for the new arm too."""
        prefix = make_cert_prefix(tmp_path)
        cert = _admin_leaf(admin_ca_dir, admin_ca_security, serial=int(ADMIN_SERIAL_HEX, 16))
        app = _create_admin_mtls_app(admin_ca_dir, cert_prefix=prefix)
        app.state.backend = _SessionBackend(_AdminPlanePGSession(fail_read=_missing_source_fault()))
        client = TestClient(app, raise_server_exceptions=False)
        before = counter(ADMIN_MTLS_REVOCATION_SITE)

        for _ in range(3):
            assert client.get("/api/v1/admin/test", headers=forwarded_headers(prefix, cert)).status_code == 503

        assert counter(ADMIN_MTLS_REVOCATION_SITE) == before + 3, "the refusal was latched away"
        assert revocation_read.is_source_missing_warned() is True
