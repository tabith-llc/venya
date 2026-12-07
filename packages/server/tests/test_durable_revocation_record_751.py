# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#751 — the durable revocation record: shape 2, with shape 3 composing.

**The hazard, in one line.** You revoke an administrator, the database is lost, and that
administrator can sign in again: the revocation list lived in the database and the trust anchor
lives in ``/var/lib/venya``, and the fleet's own documented reinstall drops the first and keeps the
second. Every guard already on the plane (the 90-day retention floor, the #685 purge exemption, the
#603/#658 bounded read) is a guard on the lifetime of a row WITHIN the database. None of them
survives the loss of the database itself.

**What this file pins**, clause by clause against the behaviour spec
(``features/revocation-durability-spec-20261130.md``), is the four things that make the new store a
fix rather than a second problem:

* the record refuses on the SERIAL in the one canonical form (#481), never on a name (REQ-1);
* admission consults BOTH stores and refuses on either — a **union of refusals**, with no primacy
  rule and no reconciliation protocol, so the two can only ever disagree in the refusing direction
  (REQ-4);
* an entry leaves only when its certificate expires, never because a count was reached (REQ-5);
* a record that cannot be written fails the revoke verb, and a record that cannot be read is the
  availability fault the tree already names — never an all-clear, never a fourth claim (REQ-3, C8).

The pair that distinguishes a durable record from a divergence detector is run here rather than
described: ``test_revoked_then_wiped_is_refused_and_a_never_revoked_credential_is_admitted_on_the_same_face``
puts both halves on one post-act core, in one session. A build that refuses everything reddens on
it (N1/N3), which is the shape "shape 1 wearing shape 2's name".

Harnesses: the record module is driven directly for its own contract; the revoke verbs against real
SQLite (precedent ``test_admin_cert_membership_684.py``) because the subject is the ordering of a
file write against a commit; the doors against the shipped mTLS middleware with real certificates
(``test_admin_mtls.py``), because the arm that answers is the thing under test. The bed cells —
an actual drop on an actual core — belong to the closing leg, not to this file.
"""

from __future__ import annotations

import json
import logging
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from core.iam.models import (
    AdminCertRevocation,
    AdminCredential,
    Base,
    CoreRelayCredential,
    Executor,
    ExecutorCert,
    ExecutorCertRevocation,
    User,
)
from core.utils.cert_serial import canonical_serial
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi import FastAPI
from fastapi.testclient import TestClient
from server import revocation_record
from server.ca import PLANE_MACHINE
from server.config import ServerConfig
from server.dependencies import get_backend, get_current_user, require_admin
from server.middleware.auth import ADMIN_403_CHAIN_UNVERIFIED_DETAIL
from server.relay_registry import RelayCredentialFacts, register_relay_credential
from server.revocation_read import REVOCATION_UNAVAILABLE_DETAIL, RevocationReadUnavailable
from server.revocation_snapshot import relay_revocation_populations
from server.routes import admin as admin_routes

from tests.conftest import forwarded_headers, make_cert_prefix
from tests.test_admin_mtls import (  # the shipped door harness, reused not re-implemented
    _admin_ca_pair,
    _admin_leaf,
    _create_admin_mtls_app,
)

REPO_ROOT = Path(__file__).resolve().parents[3]

SERIAL = "00000000abcd1234"
OTHER_SERIAL = "00000000beefbeef"
FUTURE = "2099-01-01T00:00:00+00:00"


@pytest.fixture
def admin_ca_dir(tmp_path):
    """A temporary admin CA directory, the shape ``test_admin_mtls.py`` builds its leaves under."""
    d = tmp_path / "admin-ca"
    d.mkdir()
    return str(d)


@pytest.fixture
def admin_ca_security():
    from server.config import CASecurityConfig

    # The VALUE is the env var NAME the shipped config already defaults to (server.config.AdminMTLSConfig), not a passphrase.
    return CASecurityConfig(key_passphrase_env="VENYA_ADMIN_CA_KEY_PASSPHRASE")  # pragma: allowlist secret


@pytest.fixture(autouse=True)
def _clear_ca_passphrases():
    """The CA helpers in the reused harness set a passphrase in the environment; neither leaks past
    this cell, for the reason that file states: order-dependent greens."""
    old_admin = os.environ.pop("VENYA_ADMIN_CA_KEY_PASSPHRASE", None)
    old_exec = os.environ.pop("VENYA_CA_KEY_PASSPHRASE", None)
    yield
    os.environ.pop("VENYA_ADMIN_CA_KEY_PASSPHRASE", None)
    os.environ.pop("VENYA_CA_KEY_PASSPHRASE", None)
    if old_admin is not None:
        os.environ["VENYA_ADMIN_CA_KEY_PASSPHRASE"] = old_admin
    if old_exec is not None:
        os.environ["VENYA_CA_KEY_PASSPHRASE"] = old_exec


@pytest.fixture()
def record():
    """The cell's own record directory, already installed by the suite fixture.

    The suite's autouse fixture points the record at a per-cell path so the write runs for real
    against a directory the harness owns; this hands that path back. Resolving it through the
    module (rather than inventing a second path here) is what makes the doors agree: they read the
    same installed value.
    """
    dir_path, _timeout = revocation_record.settings(None)
    revocation_record.reset()
    revocation_record.reset_refusal_latch()
    return Path(dir_path)


def _entry(dir_path: Path) -> dict:
    files = list(dir_path.glob("*.jsonl"))
    assert len(files) == 1, files
    return json.loads(files[0].read_text(encoding="utf-8").splitlines()[-1])


# ======================================================================================
# Group A — the record's own contract (REQ-1, REQ-5, C7/N7, C8/N8)
# ======================================================================================


def test_append_writes_the_canonical_serial_and_aware_timestamps(record):
    """REQ-1: the entry carries the serial in the ONE form the read side matches on, the leaf's
    ``notAfter`` and the revoke moment, and every timestamp is offset-aware (root §13)."""
    revoked_at = datetime.now(UTC)
    entry = revocation_record.append(record, "ABCD1234", not_after=FUTURE, revoked_at=revoked_at, plane="admin")
    assert entry["serial"] == canonical_serial("ABCD1234") == SERIAL
    on_disk = _entry(record)
    assert on_disk["plane"] == "admin"
    for field in ("not_after", "revoked_at"):
        parsed = datetime.fromisoformat(on_disk[field])
        assert parsed.tzinfo is not None and parsed.utcoffset() == timedelta(0), field


def test_a_stored_entry_refuses_every_spelling_of_that_serial(record):
    """#481's rule carried into the new store: a revocation that records green and never takes
    effect is the defect this plane already paid for once."""
    revocation_record.append(record, SERIAL, not_after=FUTURE, plane="admin")
    for spelling in ("abcd1234", "ABCD1234", "0000abcd1234", "0x00000000ABCD1234"):
        assert revocation_record.is_revoked(record, spelling), spelling


def test_an_absent_record_is_an_empty_record_and_not_a_fault(record):
    """The first revoke a core ever performs is the act that creates the file, so "no file" must
    read as "nothing recorded" — refusing on it would be N1's blanket refusal on a fresh install."""
    assert not (record / "revocations.jsonl").exists()
    assert revocation_record.revoked_serials(record) == []
    assert revocation_record.is_revoked(record, SERIAL) is False


def test_record_file_and_directory_hold_the_anchor_custody(record, tmp_path):
    """REQ-1 custody: directory 0700, file 0600 — the argument that put ``/var/lib/venya/ca`` there
    is the argument for this file being no more readable than the anchor."""
    (record / "revocations.jsonl").parent.mkdir(parents=True, exist_ok=True)
    revocation_record.append(record, SERIAL, not_after=FUTURE)
    assert Path(record).stat().st_mode & 0o777 == 0o700
    assert (record / "revocations.jsonl").stat().st_mode & 0o777 == 0o600


def test_a_wider_directory_mode_is_narrowed_never_widened(record):
    """A mode drift toward "readable by the world" is healed on the next write; a drift the other
    way is not manufactured by this module."""
    revocation_record.append(record, SERIAL, not_after=FUTURE)
    Path(record).chmod(0o755)
    revocation_record.append(record, OTHER_SERIAL, not_after=FUTURE)
    assert Path(record).stat().st_mode & 0o777 == 0o700


def test_unreadable_record_raises_the_availability_fault(record):
    """C8/N8, run not assumed: a record this core cannot open is refused in the
    ``RevocationReadUnavailable`` class the doors already answer, never read as "nothing revoked"."""
    revocation_record.append(record, SERIAL, not_after=FUTURE)
    handle = os.open(record / "revocations.jsonl", os.O_WRONLY)
    os.close(handle)
    (record / "revocations.jsonl").chmod(0o000)
    try:
        with pytest.raises(RevocationReadUnavailable):
            revocation_record.revoked_serials(record)
    finally:
        (record / "revocations.jsonl").chmod(0o600)


def test_a_symlinked_record_is_never_read_through_or_written_to(tmp_path, record):
    """The uninstaller's own #755 discipline, applied to the state that script now guards: a planted
    link at the record name is not this core's revocation truth."""
    outside = tmp_path / "elsewhere.jsonl"
    outside.write_text(f'{{"serial":"{SERIAL}","not_after":"{FUTURE}"}}\n', encoding="utf-8")
    Path(record).mkdir(parents=True, exist_ok=True)
    (record / "revocations.jsonl").symlink_to(outside)
    with pytest.raises(RevocationReadUnavailable):
        revocation_record.revoked_serials(record)
    with pytest.raises(OSError):
        revocation_record.append(record, OTHER_SERIAL, not_after=FUTURE)
    assert outside.read_text(encoding="utf-8").count("\n") == 1, "the link target was written through"


def test_a_corrupt_line_refuses_instead_of_answering_empty(record):
    """A half-written line is not evidence that nothing is revoked. The read says so in the same
    fault class, so the door answers 503 rather than admitting."""
    Path(record).mkdir(parents=True, exist_ok=True)
    (record / "revocations.jsonl").write_text("this is not json\n", encoding="utf-8")
    with pytest.raises(RevocationReadUnavailable):
        revocation_record.is_revoked(record, SERIAL)


def test_a_read_that_answers_late_is_a_refusal(record, monkeypatch):
    """The deadline half of C8/N8: the read that cannot answer inside ``read_timeout_ms`` is the
    same availability fault as the stalled database read, and the seam is patched rather than the
    stdlib clock every other seat shares."""
    revocation_record.append(record, SERIAL, not_after=FUTURE)
    ticks = iter([0.0, 5.0])
    monkeypatch.setattr(revocation_record, "_monotonic", lambda: next(ticks))
    with pytest.raises(RevocationReadUnavailable):
        revocation_record.revoked_serials(record, timeout_ms=1000)


def test_expiry_prunes_and_no_count_ever_does(record):
    """REQ-5 / N7: the only thing that removes an entry is its certificate reaching ``notAfter``.
    The population is driven PAST the served CRL's 1000-entry cap on purpose — the cap is a
    presentation limit on a different artifact, and reading it as a record limit is the defect
    iid 688 is open for."""
    Path(record).mkdir(parents=True, exist_ok=True)
    total = 1200
    for i in range(total):
        revocation_record.append(record, format(i, "016x"), not_after=FUTURE)
    keys = revocation_record.revoked_match_keys(record, now=datetime.now(UTC))
    assert len(keys) == total, f"{total - len(keys)} entries lost under cap pressure"
    oldest = format(0, "016x")
    assert revocation_record.is_revoked(record, oldest), "the OLDEST still-valid entry was dropped"
    assert len((record / "revocations.jsonl").read_text(encoding="utf-8").splitlines()) == total


def test_an_expired_entry_leaves_and_a_live_one_stays(record):
    """The other half of the same rule, with the pairing that makes it a check: a prune that
    dropped the wrong end of the file would pass a count test and fail this one."""
    revocation_record.append(record, SERIAL, not_after="2001-01-01T00:00:00+00:00")
    revocation_record.append(record, OTHER_SERIAL, not_after=FUTURE)
    assert revocation_record.is_revoked(record, OTHER_SERIAL)
    assert not revocation_record.is_revoked(record, SERIAL)
    lines = (record / "revocations.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1 and canonical_serial(OTHER_SERIAL) in lines[0], lines
    assert not any("2001" in line for line in lines), "the dead entry is still on disk"


def test_a_repeat_revoke_never_duplicates_and_never_shortens(record):
    """Idempotence at the record, and the direction a repeat may move: re-revoking a serial with an
    unknown expiry must not pull a known later ``notAfter`` back to the anchor."""
    revocation_record.record_revocation(record, SERIAL, not_after=FUTURE, plane="admin")
    assert revocation_record.record_revocation(record, SERIAL, not_after=None, plane="admin") is False
    assert len((record / "revocations.jsonl").read_text(encoding="utf-8").splitlines()) == 1
    assert _entry(record)["not_after"] == datetime.fromisoformat(FUTURE).isoformat()


def test_a_non_timestamp_stamp_falls_back_to_now_and_still_writes(record):
    """The same rule as the expiry above, on the other timestamp: a registry row that carries no
    ``revoked_at`` (a nullable column, or a harness double) is an UNKNOWN moment, and the write must
    still happen. Skipping it would be the silent forget this store exists to close."""
    assert revocation_record.append(record, SERIAL, not_after=FUTURE, revoked_at=object(), plane="admin") is not None
    stored = revocation_record.revocation_for(record, SERIAL)
    assert stored is not None
    stamp = datetime.fromisoformat(stored["revoked_at"])
    assert abs((datetime.now(UTC) - stamp).total_seconds()) < 60, stamp


def test_a_non_timestamp_expiry_is_treated_as_unknown_not_as_a_skip(record):
    """A registry column that is nullable, or a harness double that answers any attribute, is an
    UNKNOWN leaf lifetime — the safe answer is the bounded anchor, never a silently skipped write."""
    revocation_record.append(record, SERIAL, not_after=object(), plane="admin")
    assert revocation_record.is_revoked(record, SERIAL)
    stored = datetime.fromisoformat(_entry(record)["not_after"])
    assert stored > datetime.now(UTC) + timedelta(days=revocation_record.UNKNOWN_NOT_AFTER_DAYS - 1)


def test_a_disabled_record_writes_nothing_and_refuses_nothing(record):
    """The pre-#751 face is reproducible on purpose, and it is BOTH halves off: a disabled plane
    that still wrote would leave a file no door reads, which is a lie in the journal."""
    revocation_record.configure(enabled=False)
    try:
        assert revocation_record.append(revocation_record.settings(None)[0], SERIAL, not_after=FUTURE) is None
        assert revocation_record.is_revoked(revocation_record.settings(None)[0], SERIAL) is False
        # The claim is about the FILE, so it is asked of the config: a disabled plane that wrote
        # nothing has nothing to report, and this reddens if a verb leaves a record behind.
        assert (
            revocation_record.warn_on_disabled_record(
                ServerConfig(
                    recovery_code_pepper="test-pepper",
                    revocation_record={"enabled": False, "dir": str(record)},
                )
            )
            is False
        )
    finally:
        revocation_record.configure(record_dir=str(record), enabled=True)


def test_the_settings_resolvers_do_not_invent_a_record_for_a_mock(record):
    """The doors resolve their path from the config in hand. A MagicMock answers any attribute
    name, so the discriminator is the TYPE — a mock must fall back to the installed value rather
    than point every admission at a path that does not exist."""
    from unittest.mock import MagicMock

    assert revocation_record.settings(MagicMock())[0] == str(record)
    assert revocation_record.settings(None)[0] == str(record)


# ======================================================================================
# Group B — the revoke verbs (REQ-2, REQ-3), against real SQLite
# ======================================================================================


def _leaf(cn="venya-core-3", serial=None):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Venya"),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ]
    )
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(serial if serial is not None else x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=90))
        .sign(key, hashes.SHA256())
    )
    return cert, key


@pytest.fixture()
def env(tmp_path):
    """Real SQLite + the admin routes + the record pointed at this cell's directory."""
    from unittest.mock import MagicMock

    from sqlalchemy import create_engine, event
    from sqlalchemy.orm import sessionmaker

    engine = create_engine(f"sqlite:///{tmp_path / '751.db'}")

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _rec):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine)

    caller = {"user_id": "venya-core-3", "caller": "admin", "plane": "machine"}
    app = FastAPI()
    backend = MagicMock()
    backend.get_session.side_effect = lambda: SessionLocal()
    app.state.backend = backend
    app.state.config = ServerConfig(recovery_code_pepper="test-pepper")
    app.dependency_overrides[get_backend] = lambda: backend
    app.dependency_overrides[get_current_user] = lambda: caller
    app.dependency_overrides[require_admin] = lambda: caller
    app.include_router(admin_routes.router, prefix="/api/v1")
    from server.routes import core_relay_certs as relay_routes

    app.include_router(relay_routes.router, prefix="/api/v1")
    # Resolved from the config the app actually carries, not from a path this file chose: loading
    # a ServerConfig is what installs the record directory, and a cell that picked its own would be
    # asserting against a file the verb never writes to.
    record_dir = Path(revocation_record.settings(app.state.config)[0])
    return TestClient(app, raise_server_exceptions=False), SessionLocal, record_dir, caller


def _drop_the_database(SessionLocal):
    """The documented act, in the one form a unit harness can take it: the revocation and
    registration populations are gone, the anchor and the record are untouched."""
    s = SessionLocal()
    for model in (AdminCertRevocation, AdminCredential, ExecutorCert, ExecutorCertRevocation, CoreRelayCredential):
        s.query(model).delete()
    s.commit()
    s.close()


def test_admin_cert_revoke_writes_the_record_and_survives_the_dropped_table(env, record):
    """REQ-2 + C1's mechanism at the unit face: the verb records beside the row, and after the
    database that held the row is dropped the record still names the serial."""
    client, SessionLocal, record_dir, _caller = env
    cert, _key = _leaf()
    serial = canonical_serial(cert.serial_number)
    s = SessionLocal()
    s.add(
        AdminCredential(
            serial_number=serial, common_name="venya-core-3", source="issue-route", not_after=cert.not_valid_after_utc
        )
    )
    s.commit()
    s.close()

    r = client.post("/api/v1/admin/certs/revoke", json={"serial": serial, "reason": "compromised"})
    assert r.status_code == 200, r.text
    assert revocation_record.is_revoked(record_dir, serial)
    assert _entry(Path(str(record_dir)))["plane"] == "admin"

    _drop_the_database(SessionLocal)
    s = SessionLocal()
    assert s.query(AdminCertRevocation).count() == 0, "the act did not reach the row"
    assert revocation_record.is_revoked(record_dir, serial), "the revocation did not outlive it"
    s.close()


def test_a_record_write_failure_fails_the_verb_and_commits_no_row(env, tmp_path):
    """REQ-3, driven: the record cannot be written, so the verb must not report a revocation the
    record does not know about. The row is absent, not merely un-counted."""
    client, SessionLocal, record_dir, _caller = env
    cert, _key = _leaf()
    serial = canonical_serial(cert.serial_number)
    s = SessionLocal()
    s.add(AdminCredential(serial_number=serial, common_name="venya-core-3", source="issue-route"))
    s.commit()
    s.close()

    record_dir.mkdir(parents=True, exist_ok=True)
    record_dir.chmod(0o500)  # readable, not writable
    try:
        r = client.post("/api/v1/admin/certs/revoke", json={"serial": serial, "reason": "compromised"})
        assert r.status_code != 200, f"a revoke that could not be recorded answered {r.status_code}"
    finally:
        record_dir.chmod(0o700)
    s = SessionLocal()
    assert s.query(AdminCertRevocation).filter_by(serial_number=serial).count() == 0
    s.close()


def test_a_repeat_revoke_reseeds_a_lost_record(env):
    """The recovery path an operator has: the verb they already know puts a missing entry back,
    because a revoke whose row exists and whose record does not is still a durability hole."""
    client, SessionLocal, record_dir, _caller = env
    cert, _key = _leaf()
    serial = canonical_serial(cert.serial_number)
    s = SessionLocal()
    s.add(AdminCredential(serial_number=serial, common_name="venya-core-3", source="issue-route"))
    s.commit()
    s.close()
    assert client.post("/api/v1/admin/certs/revoke", json={"serial": serial}).status_code == 200
    (record_dir / "revocations.jsonl").unlink()
    assert not revocation_record.is_revoked(record_dir, serial)
    r = client.post("/api/v1/admin/certs/revoke", json={"serial": serial})
    assert r.status_code == 200 and r.json()["already_revoked"] is True
    assert revocation_record.is_revoked(record_dir, serial), "the idempotent arm did not re-seed"


def test_executor_identity_and_serial_revokes_both_write_the_record(env):
    """REQ-2: the executor plane's two arms, including the arm that does NOT touch the identity —
    one serial-revocation implementation, so neither path can drift on the durability plane."""
    client, SessionLocal, record_dir, _caller = env
    now = datetime.now(UTC)
    ident_cert, _ = _leaf(cn="exec-1", serial=0x1111)
    serial_cert, _ = _leaf(cn="exec-1", serial=0x2222)
    s = SessionLocal()
    # The parent identity first: `executor_certs.executor_id` FKs `users.user_id` and this harness
    # turns foreign keys ON, which is the #634 lesson this file inherits rather than re-learns.
    s.add(User(user_id="exec-1", auth_mode="mtls", status="active"))
    s.flush()  # the FK runs on a non-PK column, so the unit of work cannot infer the order
    s.add(Executor(id="exec-1", hostname="exec-1.example.internal", enrolled_at=now))
    s.add(
        ExecutorCert(
            executor_id="exec-1",
            serial_number=canonical_serial(ident_cert.serial_number),
            not_before=now,
            not_after=now + timedelta(days=30),
            fingerprint="fp-1",
        )
    )
    s.commit()
    s.close()

    r = client.post("/api/v1/admin/executors/exec-1/revoke", json=None)
    assert r.status_code == 200, r.text
    assert revocation_record.is_revoked(record_dir, ident_cert.serial_number)

    s = SessionLocal()
    s.add(
        ExecutorCert(
            executor_id="exec-1",
            serial_number=canonical_serial(serial_cert.serial_number),
            not_before=now,
            not_after=now + timedelta(days=30),
            fingerprint="fp-2",
        )
    )
    s.commit()
    s.close()
    r = client.post(
        "/api/v1/admin/executors/exec-1/revoke", json={"serial": canonical_serial(serial_cert.serial_number)}
    )
    assert r.status_code == 200, r.text
    assert revocation_record.is_revoked(record_dir, serial_cert.serial_number)


def test_relay_revoke_writes_the_record_with_the_registry_expiry(env):
    """REQ-2 on the third plane: the relay credential's ``notAfter`` comes off its own row, which
    is what makes this plane's retention an expiry question rather than a count question."""
    client, SessionLocal, record_dir, _caller = env
    now = datetime.now(UTC)
    serial = canonical_serial(0x3333)
    s = SessionLocal()
    s.add(
        CoreRelayCredential(
            serial_number=serial,
            common_name="core-1-relay",
            not_after=now + timedelta(days=365),
        )
    )
    s.commit()
    s.close()
    r = client.post("/api/v1/admin/core-relay-certs/revoke", json={"serial": serial, "reason": "decommissioned"})
    assert r.status_code == 200, r.text
    entry = revocation_record.revocation_for(record_dir, serial)
    assert entry is not None and entry["plane"] == "relay"
    assert datetime.fromisoformat(entry["not_after"]) > now


# ======================================================================================
# Group C — the admin door: union of refusals, in the shipped vocabulary (REQ-4, C4, N4)
# ======================================================================================


def _admit(app, prefix, cert):
    return TestClient(app, raise_server_exceptions=False).get(
        "/api/v1/admin/test", headers=forwarded_headers(prefix, cert)
    )


def test_revoked_then_wiped_is_refused_and_a_never_revoked_credential_is_admitted_on_the_same_face(
    admin_ca_dir, admin_ca_security, tmp_path, record
):
    """**The cell that separates a durable record from a divergence detector** (C1/C3 with N1/N3).

    Both halves, one post-act core, one session: the credential this core revoked before the
    database act is refused by the revocation arm, and the credential it never revoked is admitted
    as it was before the act. A build that refuses BOTH has grown shape 1 under shape 2's name and
    reddens here.
    """
    prefix = make_cert_prefix(tmp_path)
    revoked = _admin_leaf(admin_ca_dir, admin_ca_security, serial=int(SERIAL, 16))
    # The second leaf comes off the SAME CA pair rather than a second _admin_leaf call: that
    # helper initializes the CA, and initializing it twice in one directory is a refusal, not a
    # fixture. Both halves of the pair must be signed by one anchor or the cell proves nothing.
    from tests.conftest import make_leaf

    ca_cert, ca_key = _admin_ca_pair(admin_ca_dir)
    live = make_leaf(ca_cert, ca_key, cn="admin@example.com", serial=int(OTHER_SERIAL, 16), plane=PLANE_MACHINE)
    revocation_record.append(record, SERIAL, not_after=FUTURE, plane="admin")

    app = _create_admin_mtls_app(admin_ca_dir, cert_prefix=prefix)  # empty tables: the post-act face
    with_revoked = _admit(app, prefix, revoked)
    never_revoked = _admit(app, prefix, live)

    assert with_revoked.status_code == 403, with_revoked.text
    assert with_revoked.json()["detail"] == "Admin certificate revoked", "C4: no new vocabulary"
    assert never_revoked.status_code == 200, never_revoked.text
    assert never_revoked.json()["user"]["caller"] == "admin", "the legitimate restorer is not locked out"


def test_the_database_row_still_refuses_alone_and_the_record_adds_no_claim(
    admin_ca_dir, admin_ca_security, tmp_path, record
):
    """No primacy rule, in the direction that matters: a serial a row names is refused exactly as
    it was before this change, and the record being silent about it changes no sentence."""
    prefix = make_cert_prefix(tmp_path)
    cert = _admin_leaf(admin_ca_dir, admin_ca_security, serial=int(SERIAL, 16))
    app = _create_admin_mtls_app(
        admin_ca_dir, cert_prefix=prefix, revocation_rows=[(canonical_serial(cert.serial_number), "compromised")]
    )
    resp = _admit(app, prefix, cert)
    assert resp.status_code == 403
    assert resp.json()["detail"] == "Admin certificate revoked"
    assert not revocation_record.is_revoked(record, SERIAL), "the cell's premise: the record is silent"


def test_an_unreadable_record_answers_the_list_state_and_not_an_all_clear(
    admin_ca_dir, admin_ca_security, tmp_path, record
):
    """C8/N8 at the door: the record is present and unreadable, so the request gets the shared
    list-state 503 with the shared sentence — never 200, and never a claim about the credential."""
    prefix = make_cert_prefix(tmp_path)
    cert = _admin_leaf(admin_ca_dir, admin_ca_security, serial=int(SERIAL, 16))
    record.mkdir(parents=True, exist_ok=True)
    (record / "revocations.jsonl").write_text("{ truncated\n", encoding="utf-8")
    app = _create_admin_mtls_app(admin_ca_dir, cert_prefix=prefix)
    resp = _admit(app, prefix, cert)
    assert resp.status_code == 503, resp.text
    assert resp.json()["detail"] == REVOCATION_UNAVAILABLE_DETAIL


def test_a_chain_fault_never_borrows_the_revocation_sentence_and_vice_versa(
    admin_ca_dir, admin_ca_security, tmp_path, record
):
    """N4, both directions. A foreign-chain certificate whose serial IS in the record must be
    refused by the CHAIN arm with the chain sentence — ordering is what keeps an operator from
    rotating a perfectly good certificate — and the revocation detail stays reserved for a
    certificate this core actually trusts."""
    prefix = make_cert_prefix(tmp_path)
    foreign_key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "admin@example.com")])
    now = datetime.now(UTC)
    foreign = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(foreign_key.public_key())
        .serial_number(int(SERIAL, 16))
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=90))
        .sign(foreign_key, hashes.SHA256())
    )
    revocation_record.append(record, SERIAL, not_after=FUTURE, plane="admin")
    app = _create_admin_mtls_app(admin_ca_dir, cert_prefix=prefix)
    resp = _admit(app, prefix, foreign)
    assert resp.status_code == 403
    # #790 gave the chain arm its own sentence, so "the chain sentence" is now a constant. The
    # cell's claim is unchanged: a foreign chain is refused by the CHAIN arm, and the revocation
    # detail stays reserved for a certificate this core actually trusts.
    assert resp.json()["detail"] == ADMIN_403_CHAIN_UNVERIFIED_DETAIL, resp.json()


def test_the_allowlist_arm_keeps_its_own_sentence_over_a_record_hit(admin_ca_dir, admin_ca_security, tmp_path, record):
    """N4's third arm: an identity the list does not name is refused by the LIST, in the sentence
    that names the list, even though the record also names the serial. Each arm says one thing."""
    from server.middleware.auth import ADMIN_ALLOWLIST_403_DETAIL

    prefix = make_cert_prefix(tmp_path)
    cert = _admin_leaf(admin_ca_dir, admin_ca_security, serial=int(SERIAL, 16), cn="someone-else@example.com")
    revocation_record.append(record, SERIAL, not_after=FUTURE, plane="admin")
    app = _create_admin_mtls_app(admin_ca_dir, cert_prefix=prefix, known_admin_ids=["other@example.com"])
    resp = _admit(app, prefix, cert)
    assert resp.status_code == 403
    assert resp.json()["detail"] == ADMIN_ALLOWLIST_403_DETAIL, resp.json()


def test_a_durable_refusal_is_journalled_once_per_serial_and_names_no_certificate(
    admin_ca_dir, admin_ca_security, tmp_path, record, caplog
):
    """The operator needs to be able to tell "the database forgot" from "the row is there". One
    line per serial per process (the #657 latch shape), naming the serial and no secret."""
    prefix = make_cert_prefix(tmp_path)
    cert = _admin_leaf(admin_ca_dir, admin_ca_security, serial=int(SERIAL, 16))
    revocation_record.append(record, SERIAL, not_after=FUTURE, plane="admin")
    revocation_record.reset_refusal_latch()
    app = _create_admin_mtls_app(admin_ca_dir, cert_prefix=prefix)
    with caplog.at_level(logging.INFO, logger="venya.server"):
        for _ in range(3):
            assert _admit(app, prefix, cert).status_code == 403
    # The latch line is the one this module adds; the door's shipped refusal sentence repeats per
    # request and is a different line, counted here so neither can stand in for the other.
    lines = [
        r.getMessage() for r in caplog.records if "Admission refused by the durable revocation record" in r.getMessage()
    ]
    assert len(lines) == 1, lines
    assert canonical_serial(SERIAL) in lines[0]
    assert "BEGIN CERTIFICATE" not in lines[0]


# ======================================================================================
# Group D — the relay plane: the boot must not be the resurrection (REQ-4, C6/N6)
# ======================================================================================


@pytest.fixture()
def session(tmp_path):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    engine = create_engine(f"sqlite:///{tmp_path / 'relay.db'}")
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)()


def _facts(serial, cn="core-1-relay"):
    now = datetime.now(UTC)
    return RelayCredentialFacts(
        serial_number=canonical_serial(serial),
        common_name=cn,
        hostname="core-1",
        cert_fingerprint="fp",
        public_key_hash="pkh",
        signing_ca_subject="venya-root",
        signing_ca_aki=None,
        issued_at=now,
        not_after=now + timedelta(days=365),
    )


def test_the_boot_upsert_does_not_make_a_record_listed_serial_live_again(session, record):
    """N6's first half. The registry row is this plane's revocation truth, so a row ABSENT after a
    database act is indistinguishable from never-revoked — and the boot that registers it as new IS
    the resurrection. The row is created already revoked instead, carrying the record's moment."""
    revoked_serial = canonical_serial(0x5555)
    stamp = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
    revocation_record.append(record, revoked_serial, not_after=FUTURE, revoked_at=stamp, plane="relay")
    assert register_relay_credential(session, _facts(revoked_serial)) == "created"
    row = session.query(CoreRelayCredential).filter_by(serial_number=revoked_serial).one()
    assert row.revoked_at is not None, "the boot revived a revoked relay credential"
    # The driver reads a `DateTime(timezone=True)` column back NAIVE on SQLite — the same artifact
    # `_aware_utc` normalises on the read side — so the comparison normalises it and does not accept
    # a stored naive value (root AGENTS.md §13: no tz-stripping `replace` anywhere, tests included).
    assert row.revoked_at.replace(tzinfo=UTC) == stamp, "the boot stored another revoke moment"
    assert "751" in (row.revoke_reason or "")
    assert relay_revocation_populations(session) == [revoked_serial]


def test_a_genuinely_never_seen_serial_still_boards_through_the_same_boot(session, record):
    """N6's paired negative: refusing every unknown at boot is N1's blanket refusal on the wrong
    plane. The upsert is the legitimate path for a credential nobody has ever seen."""
    fresh = canonical_serial(0x6666)
    revocation_record.append(record, canonical_serial(0x5555), not_after=FUTURE, plane="relay")
    assert register_relay_credential(session, _facts(fresh)) == "created"
    row = session.query(CoreRelayCredential).filter_by(serial_number=fresh).one()
    assert row.revoked_at is None, "an unknown serial was refused as if it were revoked"


def test_a_re_registered_serial_never_clears_a_revocation_it_already_had(session, record):
    """The shipped invariant, re-proved beside the new one: a boot cannot un-revoke, whether the
    row was there all along or was carried forward from the record."""
    serial = canonical_serial(0x7777)
    now = datetime.now(UTC)
    session.add(CoreRelayCredential(serial_number=serial, common_name="core-1-relay", revoked_at=now))
    session.commit()
    assert register_relay_credential(session, _facts(serial)) == "present"
    stored = session.query(CoreRelayCredential).filter_by(serial_number=serial).one().revoked_at
    assert stored is not None and stored.replace(tzinfo=UTC) == now


def test_the_relay_population_includes_the_record_without_losing_the_database_rows(session, record):
    """REQ-4's population clause, both halves: a serial only the record names is published, a
    serial only the row names is published, and neither suppresses the other."""
    from_db = canonical_serial(0x8888)
    only_record = canonical_serial(0x9999)
    session.add(CoreRelayCredential(serial_number=from_db, common_name="core-2-relay", revoked_at=datetime.now(UTC)))
    session.commit()
    revocation_record.append(record, only_record, not_after=FUTURE, plane="relay")
    assert relay_revocation_populations(session) == sorted([from_db, only_record])


def test_the_startup_wiring_installs_the_record_before_the_first_reader():
    """Position is the whole of the narrow `app.py` hunk, so it is asserted, not assumed.

    #751's install sits beside the two bounded-read deadlines in style — one module-level value, one
    startup site, a config that omits a key keeps the shipped default — but ABOVE the #597 relay boot
    ingest rather than with those calls, because that ingest is the first consumer that holds a
    Session and no config: installed later, the first boot of every core with a relocated record
    would consult the default path and register a revoked relay credential back to life. Precedence
    over the register route is checked the same way, and nothing else in the file is touched by this
    row.
    """
    src = (REPO_ROOT / "packages" / "server" / "src" / "server" / "app.py").read_text(encoding="utf-8")
    install = src.index("configure_revocation_record(")
    reader = src.index("ingest_relay_credential(config, backend)")
    assert install < reader, "the record is installed after the first config-less reader"
    assert src.count("configure_revocation_record(") == 1, "a second startup site would be a second value"
    assert "from .revocation_record import configure as configure_revocation_record" in src


def test_the_record_is_keyed_on_serial_never_on_a_name(record):
    """REQ-1's binding clause, as a structural claim: nothing in the envelope carries a CN, so no
    name can decide a verdict here. An allowlist-shaped key would import the class filed as iid 846 into the
    mechanism built to close iid 751."""
    revocation_record.append(record, SERIAL, not_after=FUTURE, plane="admin")
    entry = _entry(record)
    assert set(entry) <= {"serial", "not_after", "revoked_at", "plane"}, entry
    assert not any("cn" in k.lower() or "name" in k.lower() for k in entry), entry
    # A different serial, same CN/plane shape: unaffected.
    assert revocation_record.is_revoked(record, OTHER_SERIAL) is False
