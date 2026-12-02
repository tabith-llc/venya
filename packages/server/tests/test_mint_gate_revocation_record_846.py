# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#846 — the admin MINT gate: a name the durable record still holds is refused a fresh mint.

**What was wrong.** Admission asks two questions of two different stores — the name is on the
allow-list (`middleware/auth.py`, name-keyed) and the serial is not revoked (the database row and the
durable record, both serial-keyed). The mint door asked neither, so the published repair — revoke the
admin, then `venya admin cert renew` — redrew a fresh serial under the same name and the revocation was
undone without a single shipped sentence changing meaning.

**What the ruling settled** (`R-3199`, owner, O1673; `R-3217`, the lead, at this leg's intake): the
allow-list keeps answering its own question about principals, the record keeps answering its own about
artifacts, and the fix moves to the MINT door — `packages/server/src/server/ca.py`'s two admin mints
refuse a name holding UNEXPIRED revocations in the durable record. Admission is unchanged as shipped.

**Two fences, both run here rather than described.**

* (a) `iid 838` AC4 bounds the read: one table, not two. The gate consults the durable revocation
  record and never the allow-list, and the refusal says so as its own reason — so a refusal can never
  be read as an answer about who is listed. `test_the_gate_reads_one_table_never_the_allowlist` is the
  structural half and `test_the_refusal_names_the_record_and_its_clock_and_no_listing` the text half.
* (b) `iid 764`'s idiom and `iid 762`'s interplay: the refusal states what the act cost (nothing was
  minted, the certificate in place is untouched) and what releases it (the entry's own `notAfter`), so a
  refused renewal is never a quiet lockout.

**The bounded fail-open, stated and tested, not hidden** (`R-3217` cl.1): a record line written before
the `identity` field existed carries no name, so a revocation recorded that way does not hold a re-mint.
That credential is still refused at admission on its serial, which is what the record exists to do.
`test_a_legacy_line_carries_no_name_so_the_gate_passes_while_admission_still_refuses` puts both halves on
one face.

**Not in this file.** The physical cell of `R-3199`'s AC shape (revoke → re-mint → refusal → expiry →
mint) is bed work and is named in the leg report, not run here. Early re-admission ships in no release
yet (`R-3217` cl.2), so no cell asks for it.
"""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from server import ca as server_ca
from server import revocation_record
from server.ca import (
    ADMIN_MINT_REFUSAL_MARKER,
    AdminCAManager,
    AdminMintRefusedByRevocationRecord,
)
from server.config import CASecurityConfig
from server.revocation_read import RevocationReadUnavailable

# Constants and plain helpers come from the #751 file — the serials it already pins and the leaf/entry
# builders, reused rather than re-implemented. Its FIXTURES deliberately do not: an imported fixture
# shadowed by a test parameter is what ruff reads as F811, so the three this file needs are local below.
from tests.test_durable_revocation_record_751 import (  # noqa: F401 — an autouse fixture registers by import
    FUTURE,
    OTHER_SERIAL,
    SERIAL,
    _clear_ca_passphrases,
    _entry,
    _leaf,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
NAME = "admin@venya-core-1"
OTHER_NAME = "admin@venya-core-9"
PASSPHRASE_ENV = "VENYA_ADMIN_CA_KEY_PASSPHRASE"
_PAST = (datetime.now(UTC) - timedelta(days=1)).isoformat()


@pytest.fixture()
def record():
    """This cell's durable-record directory, resolved through the installed value the doors read.

    The suite's autouse fixture points the record at a per-cell path; asking the module for it (rather
    than choosing a path here) is what makes the mint agree with the revoke about which file is truth.
    """
    dir_path, _timeout = revocation_record.settings(None)
    revocation_record.reset()
    revocation_record.reset_refusal_latch()
    return Path(dir_path)


@pytest.fixture()
def mint_ca(tmp_path):
    """An initialized AdminCAManager for this cell — a real admin CA on disk, not a mock signing past."""
    os.environ[PASSPHRASE_ENV] = "test_passphrase"  # pragma: allowlist secret — dev-only literal
    ca_dir = tmp_path / "admin-ca"
    ca_dir.mkdir()
    manager = AdminCAManager(ca_dir, CASecurityConfig(key_passphrase_env=PASSPHRASE_ENV))
    manager.initialize()
    return manager


def _revoke_app(tmp_path):
    """Real SQLite + the admin routes, the shape #751's harness builds.

    Written here rather than imported because that one is a fixture; returns
    ``(client, SessionLocal, record_dir, caller)``.
    """
    from unittest.mock import MagicMock

    from core.iam.models import Base
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from server.config import ServerConfig
    from server.dependencies import get_backend, get_current_user, require_admin
    from server.routes import admin as admin_routes
    from sqlalchemy import create_engine, event
    from sqlalchemy.orm import sessionmaker

    engine = create_engine(f"sqlite:///{tmp_path / '846.db'}")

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
    # Resolved from the config the app carries, not a path this file chose — same rule #751 states.
    record_dir = Path(revocation_record.settings(app.state.config)[0])
    return TestClient(app, raise_server_exceptions=False), SessionLocal, record_dir, caller


def _csr() -> x509.CertificateSigningRequest:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Venya")])
    return x509.CertificateSigningRequestBuilder().subject_name(subject).sign(key, hashes.SHA256())


def _mint_both(mgr: AdminCAManager) -> None:
    """Both admin mint sites, in the forms their callers use."""
    mgr.sign_admin_cert(NAME)
    mgr.sign_admin_csr(_csr(), NAME, lifetime_seconds=600)


def _refuse_both(mgr: AdminCAManager) -> AdminMintRefusedByRevocationRecord:
    """Both sites refuse; returns the error raised by the second one for its text."""
    with pytest.raises(AdminMintRefusedByRevocationRecord) as bootstrap:
        mgr.sign_admin_cert(NAME)
    with pytest.raises(AdminMintRefusedByRevocationRecord) as elevation:
        mgr.sign_admin_csr(_csr(), NAME, lifetime_seconds=600)
    assert isinstance(bootstrap.value, ValueError), "the shipped 400 road is a ValueError"
    assert isinstance(elevation.value, ValueError), "the shipped 400 road is a ValueError"
    return elevation.value


# ======================================================================================
# The write side — the record learns the name, and nothing else moves
# ======================================================================================


def test_admin_revoke_records_the_identity_beside_the_serial(tmp_path):
    """The admin verb that already knows the name writes it; the entry stays serial-keyed."""
    from core.iam.models import AdminCredential
    from core.utils.cert_serial import canonical_serial

    client, SessionLocal, record_dir, _caller = _revoke_app(tmp_path)
    cert, _key = _leaf()
    serial = canonical_serial(cert.serial_number)
    s = SessionLocal()
    s.add(
        AdminCredential(
            serial_number=serial,
            common_name="venya-core-3",
            source="issue-route",
            not_after=cert.not_valid_after_utc,
        )
    )
    s.commit()
    s.close()

    r = client.post("/api/v1/admin/certs/revoke", json={"serial": serial, "reason": "compromised"})
    assert r.status_code == 200, r.text
    entry = _entry(Path(str(record_dir)))
    assert entry["identity"] == "venya-core-3", entry
    assert entry["plane"] == "admin", entry
    # The key is still the serial: the name describes the entry and decides nothing about it.
    assert canonical_serial(entry["serial"]) == serial
    assert revocation_record.is_revoked(record_dir, serial) is True
    assert revocation_record.is_revoked(record_dir, OTHER_SERIAL) is False, "a name never revoked a serial"


def test_a_non_admin_write_carries_no_identity(record):
    """The executor and relay planes have no admin identity to record, and their lines stay as they were."""
    entry = revocation_record.append(record, SERIAL, not_after=FUTURE, plane="executor")
    assert "identity" not in entry, entry
    assert revocation_record.unexpired_revocations_for_identity(record, NAME) == []


# ======================================================================================
# The gate — refuse, and its paired negatives
# ======================================================================================


def test_a_name_with_no_revocations_mints_on_both_sites(mint_ca, record):
    """R-3199's first paired negative: an untouched name mints freely."""
    assert revocation_record.unexpired_revocations_for_identity(record, NAME) == []
    _mint_both(mint_ca)


def test_an_unexpired_revocation_under_the_name_refuses_both_mints(mint_ca, record):
    """The defect's own shape: revoked under this name, so a fresh mint under it is refused."""
    revocation_record.append(record, SERIAL, not_after=FUTURE, plane="admin", identity=NAME)
    err = _refuse_both(mint_ca)
    assert ADMIN_MINT_REFUSAL_MARKER in str(err)


def test_an_expired_revocation_releases_the_name(mint_ca, record):
    """R-3169 / iid 751's durability semantics at the mint door: binding until notAfter, and no longer."""
    revocation_record.append(record, SERIAL, not_after=_PAST, plane="admin", identity=NAME)
    assert revocation_record.unexpired_revocations_for_identity(record, NAME) == []
    _mint_both(mint_ca)


def test_a_revocation_under_another_name_does_not_hold_this_one(mint_ca, record):
    """The pairing that keeps the gate narrow: one name's revocation is not another name's refusal."""
    revocation_record.append(record, SERIAL, not_after=FUTURE, plane="admin", identity=OTHER_NAME)
    _mint_both(mint_ca)


def test_a_legacy_line_carries_no_name_so_the_gate_passes_while_admission_still_refuses(record, mint_ca):
    """R-3217 cl.1's bounded fail-open, both halves on one face.

    A line written before the field existed names nothing, so the mint gate cannot see it — and the
    same credential is still refused at admission, because the record's verdict is keyed on the serial.
    """
    path = Path(str(record)) / revocation_record.RECORD_FILE_NAME
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_text(f'{{"serial":"{SERIAL}","not_after":"{FUTURE}"}}\n', encoding="utf-8")
    revocation_record.reset()

    assert revocation_record.unexpired_revocations_for_identity(record, NAME) == []
    _mint_both(mint_ca)  # the bounded pass, stated rather than smoothed over
    assert revocation_record.is_revoked(record, SERIAL) is True, "admission still refuses that serial"


def test_a_record_that_cannot_be_read_mints_nothing(record, mint_ca):
    """C8/N8 at the new door: an unreadable record is never an all-clear for a mint."""
    revocation_record.append(record, SERIAL, not_after=FUTURE, plane="admin", identity=NAME)
    path = Path(str(record)) / revocation_record.RECORD_FILE_NAME
    path.chmod(0o000)
    try:
        with pytest.raises(RevocationReadUnavailable):
            mint_ca.sign_admin_cert(NAME)
        with pytest.raises(RevocationReadUnavailable):
            mint_ca.sign_admin_csr(_csr(), NAME, lifetime_seconds=600)
    finally:
        path.chmod(0o600)


def test_the_gate_reads_one_table_never_the_allowlist():
    """iid 838 AC4, structurally: the gate's own source holds no allow-list read and no second store.

    A later seat that points this door at `known_admin_ids` reddens here, which is the difference
    between a fence and a sentence. The registry is named here for the same reason: it is the second
    table `R-3217` rejected, and the gate must not reach it either.
    """
    src = Path(server_ca.__file__).read_text(encoding="utf-8")
    start = src.index("def _refuse_mint_under_unexpired_revocation")
    # The docstring says the fence out loud, so it is scanned from its closing quotes on: what must not
    # appear is a second store in the CODE, and prose naming the barred table is not a read of it.
    body = src.index('"""', src.index('"""', start) + 3) + 3
    gate = src[body : src.index("class AdminCAManager")]
    for banned in ("known_admin_ids", "admin_mtls", "AdminCredential", "allowlist", "allow_list"):
        assert banned not in gate, f"the mint gate reached a second store: {banned}"
    assert "unexpired_revocations_for_identity" in gate, "the gate no longer reads the record"
    assert "LIMIT" not in gate and ".sort()[:" not in gate, "a cap would trip R-3189 cl.3"


# ======================================================================================
# The refusal sentence — fence (b), and the marker the CLI matches
# ======================================================================================


def test_the_refusal_names_the_record_and_its_clock_and_no_listing(mint_ca, record):
    """iid 764's idiom + iid 762's interplay, and iid 838 AC4's silence about the allow-list."""
    revocation_record.append(record, SERIAL, not_after=FUTURE, plane="admin", identity=NAME)
    text = str(_refuse_both(mint_ca))
    low = text.lower()

    assert "durable revocation record" in low, text
    assert "nothing was minted" in low, text
    assert "no certificate in place was changed" in low, text
    assert FUTURE in text, "the refusal must carry the clock that releases it"
    assert NAME in text, "and the name it speaks for"

    # The oracle bound: nothing here may read as "that name is not listed" or point at the allow-list.
    for banned in ("allow-list", "allowlist", "allow list", "known_admin_ids", "listed", "listing", "enumera"):
        assert banned not in low, f"the refusal leaked a listing claim: {banned} → {text}"


def test_two_unexpired_entries_release_on_the_later_of_them(mint_ca, record):
    """One live entry is enough to hold the name, so the refusal quotes the LAST clock, not the first."""
    later = "2199-01-01T00:00:00+00:00"  # beyond FUTURE, so the pair's LATER clock is the one quoted
    revocation_record.append(record, SERIAL, not_after=FUTURE, plane="admin", identity=NAME)
    revocation_record.append(record, OTHER_SERIAL, not_after=later, plane="admin", identity=NAME)
    with pytest.raises(AdminMintRefusedByRevocationRecord) as exc:
        mint_ca.sign_admin_cert(NAME)
    assert "until " + later in str(exc.value), str(exc.value)
    assert "2 unexpired revocations" in str(exc.value), str(exc.value)


def test_the_marker_literal_is_shared_with_the_cli_renew_road():
    """The core's first words and the CLI's handle are one string, pinned across the packages.

    `venya_cli` cannot import the server, so `commands.py` carries the literal itself; this cell is what
    stops the two from drifting apart quietly, which would make the renew road print the login repair for
    a mint-gate refusal — iid 762 wearing a friendly face.
    """
    from venya_cli import commands

    assert commands._ADMIN_MINT_REFUSAL_MARKER == ADMIN_MINT_REFUSAL_MARKER


def test_the_cli_renew_road_prints_the_login_repair_for_an_ordinary_refusal():
    """Negative for the branch above: the shipped repair sentence survives a non-gate 400.

    Proven here (rather than only in the CLI suite) because it is the pair that keeps the mint-gate
    branch from swallowing every renewal failure: the marker decides, not the fact that the core refused.
    """
    src = (REPO_ROOT / "packages" / "cli" / "src" / "venya_cli" / "commands.py").read_text(encoding="utf-8")
    renew = src[src.index("def cmd_admin_cert_renew(") :]
    block = renew[: renew.index("Write AFTER success")]
    assert "Repair: run `venya login`" in block, "the shipped repair road was dropped"
    assert "_ADMIN_MINT_REFUSAL_MARKER in str(e)" in block, "the gate branch is gone from the renew road"
