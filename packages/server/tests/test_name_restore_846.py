# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""`iid 846` / `R-3221` — the operator's restore act: a name is re-admitted, a credential is not.

**What this file proves.** The mint gate refuses a name the durable record holds. `R-3221` permits exactly
one early exit and refuses a silent ship without one, so the exit is a named act: a route of its own, a
verb of its own, one security-key ceremony spent BEFORE the core answers anything about the name, and a
release written into the same durable record the gate already reads.

**The bonds, each with the cell that could have caught its breaking:**

* one table, never two (`iid 838` AC4) — the release rides the record; the route never touches the
  allow-list, and the structural cell reads the route's own source for that;
* admission unchanged (`R-3199` cl.1) — after a restore the revoked serial is STILL refused, by all four
  serial-keyed reads, not just by the one this feature added;
* history is appended, never erased — the revocation line and the release line sit side by side;
* deliberate, not incidental — a retry, an unadmitted caller, and a body carrying more than a name each
  release nothing;
* unreadable is not a licence — a record this core cannot read restores nothing.

**Not here.** The physical revoke → refuse → restore → re-mint walk on a bed, which is `R-3199`'s AC shape
and is bed-owed. Everything below is a unit face against a real record file and a real AdminCA.
"""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from core.iam.models import AuditEvent, Base, ElevationToken, User
from fastapi import FastAPI
from server import revocation_record
from server.audit_lifecycle import ADMIN_NAME_RESTORED
from server.ca import AdminCAManager, AdminMintRefusedByRevocationRecord
from server.config import CASecurityConfig, ServerConfig
from server.dependencies import require_admin
from server.revocation_read import RevocationReadUnavailable
from server.routes import admin_certs as admin_certs_routes
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from starlette.testclient import TestClient

# Constants and the plain helpers come from the #751 file, reused rather than re-implemented. The last
# name is an autouse FIXTURE: importing it into this module is what makes it run here, and it is never
# requested by parameter — an imported fixture shadowed by a test parameter is what ruff reads as F811
# (the same reason `test_mint_gate_revocation_record_846.py` keeps its fixtures local).
from tests.test_durable_revocation_record_751 import (  # noqa: F401 — an autouse fixture registers by import
    FUTURE,
    OTHER_SERIAL,
    SERIAL,
    _clear_ca_passphrases,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
SCHEMA_DOC = REPO_ROOT / "docs" / "siem-audit-stream-schema.md"
NAME = "admin@venya-core-1"
OTHER_NAME = "admin@venya-core-9"
CALLER = "alice@example.com"
PASSPHRASE_ENV = "VENYA_ADMIN_CA_KEY_PASSPHRASE"
elev_counter = iter(range(1000, 9999))


@pytest.fixture()
def record():
    dir_path, _timeout = revocation_record.settings(None)
    revocation_record.reset()
    revocation_record.reset_refusal_latch()
    return Path(dir_path)


@pytest.fixture()
def mint_ca(tmp_path):
    os.environ[PASSPHRASE_ENV] = "test_passphrase"  # pragma: allowlist secret — dev-only literal
    ca_dir = tmp_path / "admin-ca"
    ca_dir.mkdir()
    manager = AdminCAManager(ca_dir, CASecurityConfig(key_passphrase_env=PASSPHRASE_ENV))
    manager.initialize()
    return manager


def _held(name=NAME, serial=SERIAL):
    """One live revocation under `name`, written the way the revoke verb writes it."""
    return [
        {
            "serial": serial,
            "not_after": FUTURE,
            "revoked_at": datetime.now(UTC).isoformat(),
            "plane": "admin",
            "identity": name,
        }
    ]


# --------------------------------------------------------------- the record face


def test_a_restore_releases_the_name_so_both_mints_go_through(mint_ca, record):
    revocation_record.append(record, SERIAL, not_after=FUTURE, plane="admin", identity=NAME)
    with pytest.raises(AdminMintRefusedByRevocationRecord):
        mint_ca.sign_admin_cert(NAME)
    revocation_record.record_name_restoration(record, NAME, _held(), restored_by=CALLER)
    cert, _key_pem, _pem = mint_ca.sign_admin_cert(NAME)
    assert cert.subject.rfc4514_string().find("admin@venya-core-1") != -1


def test_the_release_line_is_visible_and_the_revocation_line_survives_it(record):
    """Nothing is deleted: an operator reading the file sees both facts, in order."""
    revocation_record.append(record, SERIAL, not_after=FUTURE, plane="admin", identity=NAME)
    written = revocation_record.record_name_restoration(record, NAME, _held(), restored_by=CALLER)
    assert len(written) == 1
    lines = [line for line in (record / "revocations.jsonl").read_text().splitlines() if line.strip()]
    assert len(lines) == 2, lines
    assert '"identity"' in lines[0] and "restored_at" not in lines[0]
    assert '"restored_at"' in lines[1] and '"restored_by"' in lines[1]
    assert CALLER in lines[1], "the trail names who acted"
    assert SERIAL in lines[1] and FUTURE in lines[1], "and which entry, on its own clock"


def test_admission_still_refuses_the_revoked_serial_after_a_restore(record):
    """`R-3199` cl.1, on all four serial-keyed reads — a restore re-admits a NAME, never a credential."""
    revocation_record.append(record, SERIAL, not_after=FUTURE, plane="admin", identity=NAME)
    revocation_record.record_name_restoration(record, NAME, _held(), restored_by=CALLER)
    assert revocation_record.is_revoked(record, SERIAL) is True
    assert SERIAL in revocation_record.revoked_serials(record)
    assert revocation_record.revoked_match_keys(record)
    assert revocation_record.revocation_for(record, SERIAL) is not None
    # and the release line is not itself counted as a revocation of anything new
    assert revocation_record.revoked_serials(record) == [SERIAL]


def test_restoring_one_name_does_not_release_another(record):
    revocation_record.append(record, SERIAL, not_after=FUTURE, plane="admin", identity=NAME)
    revocation_record.append(record, OTHER_SERIAL, not_after=FUTURE, plane="admin", identity=OTHER_NAME)
    revocation_record.record_name_restoration(record, NAME, _held(), restored_by=CALLER)
    assert [e["serial"] for e in revocation_record.unexpired_revocations_for_identity(record, OTHER_NAME)] == [
        OTHER_SERIAL
    ]
    assert revocation_record.unexpired_revocations_for_identity(record, NAME) == []


def test_a_revoke_written_after_a_restore_holds_the_name_again(record):
    """The act is bounded to what it released; it is not a standing exemption on the name."""
    revocation_record.append(record, SERIAL, not_after=FUTURE, plane="admin", identity=NAME)
    revocation_record.record_name_restoration(record, NAME, _held(), restored_by=CALLER)
    assert revocation_record.unexpired_revocations_for_identity(record, NAME) == []
    revocation_record.append(record, OTHER_SERIAL, not_after=FUTURE, plane="admin", identity=NAME)
    held = revocation_record.unexpired_revocations_for_identity(record, NAME)
    assert [e["serial"] for e in held] == [OTHER_SERIAL], held


def test_a_name_holding_nothing_restores_nothing(record):
    """The empty answer is a measurement, not a silence: the predicate can also say "a line was written"."""
    assert revocation_record.record_name_restoration(record, NAME, [], restored_by=CALLER) == []
    assert not (record / "revocations.jsonl").exists(), "an empty restore created record lines out of nothing"


def test_an_unreadable_record_refuses_to_answer_at_all(record):
    """C8/N8 read from the other side: a record that cannot be read is not an all-clear.

    The refusing read is the door's own: `record_name_restoration` appends what it is handed and never
    reads, so the product property — an unreadable record restores NOTHING — is pinned at the route face
    below, where the read happens before any write.
    """
    revocation_record.append(record, SERIAL, not_after=FUTURE, plane="admin", identity=NAME)
    path = record / "revocations.jsonl"
    assert [e["serial"] for e in revocation_record.unexpired_revocations_for_identity(record, NAME)] == [SERIAL]
    path.write_bytes(b'{"serial":"not-canonical-nope"}\n')
    revocation_record.clear_cache()
    with pytest.raises(RevocationReadUnavailable):
        revocation_record.unexpired_revocations_for_identity(record, NAME)


def test_the_restore_route_writes_nothing_when_the_record_cannot_be_read(mint_ca, record, session):
    """The route's half of the same bond: 503, and the file it could not read is untouched."""
    revocation_record.append(record, SERIAL, not_after=FUTURE, plane="admin", identity=NAME)
    path = record / "revocations.jsonl"
    path.write_bytes(b'{"serial":"not-canonical-nope"}\n')
    revocation_record.clear_cache()
    client = TestClient(_app(mint_ca, _caller(), session), raise_server_exceptions=False)
    resp = _restore(client, session)
    assert resp.status_code == 503, resp.text
    assert (
        path.read_text() == b'{"serial":"not-canonical-nope"}\n'.decode()
    ), "a restore wrote past an unreadable record"


def test_a_release_never_resurrects_a_credential_it_cannot_pair(record):
    """A release line names a serial; it cannot un-revoke a serial the record never held."""
    revocation_record.append(record, SERIAL, not_after=FUTURE, plane="admin", identity=NAME)
    revocation_record.record_name_restoration(record, NAME, _held(serial=OTHER_SERIAL), restored_by=CALLER)
    assert revocation_record.is_revoked(record, SERIAL) is True
    assert len(revocation_record.unexpired_revocations_for_identity(record, NAME)) == 1


# ---------------------------------------------------------------- the route face


def _app(admin_ca, caller, session):
    app = FastAPI()
    app.state.config = ServerConfig(recovery_code_pepper="test-pepper")
    app.state.admin_ca_manager = admin_ca
    backend = MagicMock()
    backend.get_session.return_value = session
    app.state.backend = backend
    app.include_router(admin_certs_routes.router, prefix="/api/v1")
    if caller is not None:
        app.dependency_overrides[require_admin] = lambda: caller
    return app


@pytest.fixture()
def session():
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _rec):
        """#634: a test SQLite store runs with FKs ON, so a blind harness double cannot pass as a store."""
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    s = sessionmaker(bind=engine)()
    s.add(User(user_id=CALLER, status="active"))
    s.commit()
    try:
        yield s
    finally:
        s.close()
        engine.dispose()


def _fresh_elevation(s) -> str:
    from hashlib import sha256

    token = f"restore-elev-{next(elev_counter)}"
    s.add(
        ElevationToken(
            token_hash=sha256(token.encode()).hexdigest(),
            user_id=CALLER,
            session_id=11,
            expires_at=datetime.now(UTC) + timedelta(seconds=60),
            used=False,
        )
    )
    s.commit()
    return token


def _caller():
    return {"user_id": CALLER, "session_id": 11, "roles": ["role-admin"], "exp": 0}


def _restore(client, session, **body):
    payload = {"identity": NAME, **body}
    headers = {"X-Elevation-Token": _fresh_elevation(session)} if session is not None else {}
    return client.post("/api/v1/admin/certs/restore-name", json=payload, headers=headers)


def test_the_restore_route_releases_the_name_and_writes_its_own_audit_row(mint_ca, record, session):
    revocation_record.append(record, SERIAL, not_after=FUTURE, plane="admin", identity=NAME)
    client = TestClient(_app(mint_ca, _caller(), session), raise_server_exceptions=False)
    resp = _restore(client, session)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["identity"] == NAME
    assert body["released_count"] == 1 and body["serials"] == [SERIAL]
    assert revocation_record.unexpired_revocations_for_identity(record, NAME) == []
    logged = session.query(AuditEvent).filter_by(event_type=ADMIN_NAME_RESTORED).all()
    assert len(logged) == 1, [e.event_type for e in session.query(AuditEvent).all()]
    fields = json.loads(logged[0].fields)
    assert fields["identity"] == NAME and fields["released_count"] == 1 and fields["serials"] == [SERIAL]
    assert fields["reason"] == "operator_restore"


def test_the_restore_route_refuses_a_caller_with_no_login_session(mint_ca, record, session):
    revocation_record.append(record, SERIAL, not_after=FUTURE, plane="admin", identity=NAME)
    cert_caller = {"caller": "admin", "user_id": None, "session_id": None}
    client = TestClient(_app(mint_ca, cert_caller, session), raise_server_exceptions=False)
    resp = _restore(client, session)
    assert resp.status_code == 403, resp.text
    assert revocation_record.unexpired_revocations_for_identity(record, NAME), "nothing was released"


def test_the_restore_route_never_answers_without_the_ceremony_spent(mint_ca, record, session):
    """The probe negative: no token, no answer about the name — and no release."""
    revocation_record.append(record, SERIAL, not_after=FUTURE, plane="admin", identity=NAME)
    client = TestClient(_app(mint_ca, _caller(), session), raise_server_exceptions=False)
    resp = client.post("/api/v1/admin/certs/restore-name", json={"identity": NAME})
    assert resp.status_code in (401, 403), resp.text
    assert len(revocation_record.unexpired_revocations_for_identity(record, NAME)) == 1


def test_the_restore_route_refuses_a_body_that_carries_more_than_a_name(mint_ca, record, session):
    client = TestClient(_app(mint_ca, _caller(), session), raise_server_exceptions=False)
    resp = _restore(client, session, serial=SERIAL)
    assert resp.status_code == 422, resp.text


def test_the_restore_route_answers_zero_for_a_name_that_holds_nothing(mint_ca, record, session):
    client = TestClient(_app(mint_ca, _caller(), session), raise_server_exceptions=False)
    resp = _restore(client, session)
    assert resp.status_code == 200, resp.text
    assert resp.json()["released_count"] == 0
    assert resp.json()["serials"] == []


def test_the_restore_route_says_service_fault_when_no_record_is_configured(mint_ca, record, session, monkeypatch):
    monkeypatch.setattr(revocation_record, "settings", lambda config=None: (None, 0))
    client = TestClient(_app(mint_ca, _caller(), session), raise_server_exceptions=False)
    resp = _restore(client, session)
    assert resp.status_code == 503, resp.text
    assert "durable revocation record" in resp.json()["detail"]


def test_the_restore_road_reads_one_table_never_the_allowlist():
    """`iid 838` AC4, structural: the operator road consults the record and nothing else."""
    text = Path(admin_certs_routes.__file__).read_text()
    for banned in ("known_admin_ids", "allow_list", "allowlist", "admin_allow"):
        assert banned not in text, f"the restore route names {banned!r}"
    assert "unexpired_revocations_for_identity" in text and "record_name_restoration" in text


# --------------------------------------------------- the sentence, the event, the page


def test_the_refusal_now_names_the_restore_road_and_still_no_listing(mint_ca, record):
    """`iid 764` + `iid 762`, with the true thing to name: waiting is not the only exit."""
    revocation_record.append(record, SERIAL, not_after=FUTURE, plane="admin", identity=NAME)
    with pytest.raises(AdminMintRefusedByRevocationRecord) as exc:
        mint_ca.sign_admin_cert(NAME)
    text = str(exc.value)
    low = text.lower()
    assert "venya admin cert restore-name" in text, text
    assert FUTURE in text, "the clock still ships in the sentence"
    assert "stays revoked" in low or "remain revoked" in low, text
    for banned in ("allow-list", "allowlist", "listed", "listing", "enumera"):
        assert banned not in low, f"the refusal leaked a listing claim: {banned}"


def test_no_implicit_path_releases_a_name(mint_ca, record):
    """Retry is not a restore: the same refusal answers again, untouched by the attempt."""
    revocation_record.append(record, SERIAL, not_after=FUTURE, plane="admin", identity=NAME)
    for _attempt in range(3):
        with pytest.raises(AdminMintRefusedByRevocationRecord):
            mint_ca.sign_admin_cert(NAME)
    assert len(revocation_record.unexpired_revocations_for_identity(record, NAME)) == 1


def test_the_new_event_type_is_known_and_classified_and_named_on_the_page():
    """A shipped face that emits what no page names is the drift class — all three agree here."""
    from core.siem_stream import _CLASS_MEMBERSHIP

    membership = dict(_CLASS_MEMBERSHIP)
    assert ADMIN_NAME_RESTORED in membership["security"], sorted(membership["security"])[:4]
    text = SCHEMA_DOC.read_text()
    section = text[text.index("## 5. Event classes") : text.index("## 6. Three parse recipes")]
    assert f"| `{ADMIN_NAME_RESTORED}` | `security` |" in section
