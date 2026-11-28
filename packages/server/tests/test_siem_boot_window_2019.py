# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Leg 2019 — the SIEM boot window: rows the core writes at startup must reach the stream (#824, R-3150).

The measured defect (report 469 §1, estate face): `install_siem_stream_feed` attached the four `Session`
listeners at `app.py:568-577`, but the boot writers ran earlier in the same lifespan —
`ingest_relay_credential` (:411), `ingest_admin_credential` (:422) and `ingest_seed_roles` (:440). A row
committed in that window rides a Session with no listeners: it lands in the ledger (durable, fine) and
reaches no collector, and no `audit_delivery_*` or `audit_suppressed` row says so. Row 1200
(`admin_cert_registered`) absent from all 107 collector buckets while same-face controls arrived minutes
later is the face of it. Every install puts an admin-credential issuance inside the window by construction.

The fix is ordering, not replay: the whole armed block moves above the first boot writer, so the ingests
fire the feed like any other write. These cells grade that:

* **RED/GREEN** — a real `lifespan` boot with a real ledger and a real admin cert on disk: at the base
  sha the three boot rows stage nothing; at the tip all three reach the stream. Both rc's are in the report.
* **N1** — unarmed boot: the feed is never installed, no drain task starts, and the ingests still land
  their rows exactly as before (the None arm at the full-boot path, extending `#1852`'s unit-face pins).
* **N2** — a rolled-back boot ingest stages NOTHING: moving the install earlier must not turn
  `after_rollback`'s contract into a leak, and the paired positive control inside the same cell proves
  the feed was alive when the rollback was answered with silence.
* **N3** — the feed installs exactly ONCE per startup, and a second boot over the same process attaches a
  second stream without double-attaching the first (one commit stages one row, not two).

Nothing here dials a real collector (`collector.test` does not resolve; `announce_arm` answers with its
shipped unreachable line and the boot continues), and nothing edits product behaviour from another
ticket: the drain coroutine is the same idle stand-in `test_siem_arm_probe_824.py` uses, because the
claim is listener ordering, not delivery.
"""

from __future__ import annotations

import asyncio
import contextlib
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

from core.iam.models import AuditEvent, Base
from core.siem_stream import SiemStreamConfig
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

# -------------------------------------------------------------------------------------------
# scaffolding (ledger/ca shapes copied from `test_siem_stream_runtime_1852.py`; boot stubs from
# `test_siem_arm_probe_824.py` cell I — with the ingests and the feed left REAL, which is the point)
# -------------------------------------------------------------------------------------------


def _ca(tmp_path):
    ca = tmp_path / "relay-ca.pem"
    ca.write_text("-----BEGIN CERTIFICATE-----\nnot-a-trust-anchor\n-----END CERTIFICATE-----\n")
    return str(ca)


def _config(tmp_path, **over):
    return SiemStreamConfig(collector_host="collector.test", ca_cert_path=_ca(tmp_path), **over)


def _server_config(tmp_path, armed=True):
    from server.config import DatabaseConfig, ServerConfig

    return ServerConfig(
        recovery_code_pepper="test-pepper-unused",
        db=DatabaseConfig(passphrase="test-passphrase-unused"),
        siem=_config(tmp_path) if armed else None,
    )


def _ledger(tmp_path, name="boot-window.db"):
    engine = create_engine(
        f"sqlite:///{tmp_path / name}",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _rec):
        # the shipped #634 listener shape: no blind engines in this repo's tests.
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine)


class _LedgerBackend:
    """The stand-in `init_db` hands back: real sessions over the real test ledger."""

    def __init__(self, factory):
        self._factory = factory

    def get_session(self):
        return self._factory()

    def dispose(self):
        pass


class _StubCA:
    has_ca = True

    def __init__(self, *a, **k):
        pass

    def initialize(self):
        pass


async def _idle_drain(*_a, **_k):
    await asyncio.sleep(3600)


def _mint_admin_cert(tmp_path):
    """A real self-signed admin leaf — the SAME shape `test_admin_cert_membership_684.py` mints — so the
    boot's `ingest_admin_credential` runs end to end: read, register, audit, commit."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Venya"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Admin"),
            x509.NameAttribute(NameOID.COMMON_NAME, "venya-boot-window-1"),
        ]
    )
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    path = tmp_path / "admin-client.crt"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return path


def _boot(monkeypatch, tmp_path, *, armed=True, inside=None, install_count=None, db_name="boot-window.db"):
    """Enter the real `lifespan` with the boot stubs of `test_siem_arm_probe_824.py` cell I — except the
    ingests, the feed install and the arm block, which run as shipped. `inside(app, backend)` runs after
    startup, before shutdown, and its return lands in the returned dict."""
    from fastapi import FastAPI
    from server import app as A

    engine, factory = _ledger(tmp_path, db_name)
    backend = _LedgerBackend(factory)

    monkeypatch.setattr(A, "_validate_relay_mtls_config", lambda cfg: None)
    monkeypatch.setattr("server.dependencies.init_db", lambda db, db_url=None: backend)
    monkeypatch.setattr("server.utils.disk_encryption.check_disk_encryption", lambda url=None: None)
    monkeypatch.setattr(A, "_init_core", lambda backend_, passphrase: object())
    monkeypatch.setattr(A, "_verify_kek_sentinel", lambda backend_: None)
    monkeypatch.setattr("server.fido2.manager.Fido2Manager", lambda **kw: object())
    monkeypatch.setattr("server.ca.CAManager", _StubCA)
    monkeypatch.setattr("server.ca.AdminCAManager", _StubCA)
    monkeypatch.setattr(
        A, "revocation_snapshot", SimpleNamespace(revocation_snapshot_loop=lambda f: asyncio.sleep(3600))
    )
    monkeypatch.setattr(A, "siem_stream_loop", _idle_drain)
    if install_count is not None:
        real_install = A.install_siem_stream_feed

        def counting_install(stream):
            install_count.append(True)
            return real_install(stream)

        monkeypatch.setattr(A, "install_siem_stream_feed", counting_install)

    cert_path = _mint_admin_cert(tmp_path)
    monkeypatch.setenv("VENYA_ADMIN_CERT", str(cert_path))

    app = FastAPI()
    app.state.config = _server_config(tmp_path, armed=armed)

    async def _enter():
        async with contextlib.asynccontextmanager(A.lifespan)(app):
            stream = getattr(app.state, "siem_stream", None)
            facts = {
                "staged": [r["event_type"] for r in (stream._staged if stream is not None else [])],
                "tasks": sorted(t.get_name() for t in asyncio.all_tasks()),
            }
            if inside is not None:
                facts.update(inside(app, backend) or {})
            return facts

    facts = asyncio.run(_enter())
    facts["ledger"] = _ledger_types(factory)
    engine.dispose()
    return facts


def _ledger_types(factory):
    db = factory()
    try:
        rows = db.query(AuditEvent).order_by(AuditEvent.id).all()
        return [r.event_type for r in rows]
    finally:
        db.close()


# -------------------------------------------------------------------------------------------
# cell 1 — the defect: boot rows reach the stream (RED at 10b28f7d, GREEN at the tip)
# -------------------------------------------------------------------------------------------


class TestBootWindowRowsReachTheFeed:
    def test_the_admin_cert_and_seed_rows_stage_during_the_boot_themselves(self, monkeypatch, tmp_path):
        """One boot, no post-boot writes: the rows the core itself commits at startup are the rows tested.

        At the base sha this cell is RED — the feed is installed three ingests later, so `_staged` is
        empty — and at the tip GREEN with all three rows staged in commit order. The ledger assertion
        runs at BOTH faces on purpose: the durable half never changed, only the wire copy did.
        """
        facts = _boot(monkeypatch, tmp_path)

        assert facts["staged"] == [
            "admin_cert_registered",
            "role_created",
            "role_created",
        ], f"boot rows staged {facts['staged']} — the window is still open"
        assert facts["ledger"] == ["admin_cert_registered", "role_created", "role_created"]
        assert "siem-stream-drain" in facts["tasks"]


# -------------------------------------------------------------------------------------------
# N1 — the unarmed arm at the full-boot path
# -------------------------------------------------------------------------------------------


class TestUnarmedBootIsUnchanged:
    def test_no_section_no_install_no_task_and_the_ingests_still_land(self, monkeypatch, tmp_path):
        """`#1852` pins the None arm at the unit face; this extends it to the whole lifespan the block
        moved through: the install function is never reached, no drain task starts, and the boot rows
        still commit exactly as they did — an unarmed core is byte-behaving-unchanged."""
        installs: list = []
        facts = _boot(monkeypatch, tmp_path, armed=False, install_count=installs)

        assert installs == [], "the feed was installed on an unarmed boot"
        assert "siem-stream-drain" not in facts["tasks"]
        assert facts["staged"] == []
        assert facts["ledger"] == [
            "admin_cert_registered",
            "role_created",
            "role_created",
        ], "moving the block changed what the boot writers persist"


# -------------------------------------------------------------------------------------------
# N2 — a rolled-back boot ingest never stages
# -------------------------------------------------------------------------------------------


class TestRolledBackBootRowNeverStages:
    def test_after_rollback_keeps_its_contract_at_the_new_position(self, monkeypatch, tmp_path):
        """Same ingest, same session shape, transaction rolled back before the ingest's commit: the
        stash must be discarded. The positive control (a real re-mint row committed afterwards) rides in
        the same cell, so silence here cannot read as 'the feed was dead anyway'."""
        from server import admin_registry as AR

        def inside(app, backend):
            def register_then_rollback(session, facts_, source, actor_user_id=None):
                AR.audit_lifecycle(
                    session,
                    AR.ADMIN_CERT_REGISTERED,
                    None,
                    {"serial_number": facts_.serial_number, "common_name": facts_.common_name, "created": True},
                )
                session.flush()  # after_flush stashes; after_rollback must throw the stash away
                session.rollback()
                return "rolled-back"

            real = AR.register_admin_credential
            AR.register_admin_credential = register_then_rollback
            try:
                AR.ingest_admin_credential(SimpleNamespace(), backend)
            finally:
                AR.register_admin_credential = real
            staged_after_rollback = len(app.state.siem_stream._staged)
            # positive control: a committed boot-shaped write does stage
            db = backend.get_session()
            try:
                db.add(
                    AuditEvent(
                        event_type="login_failed",
                        user_id=None,
                        fields={"outcome": "failed"},
                        timestamp=datetime.now(UTC),
                    )
                )
                db.commit()
            finally:
                db.close()
            return {"staged_rb": staged_after_rollback, "staged_now": len(app.state.siem_stream._staged)}

        facts = _boot(monkeypatch, tmp_path, inside=inside)
        base = len(facts["staged"])  # the three boot rows
        assert facts["staged_rb"] == base, "a rolled-back boot ingest staged a row"
        assert facts["staged_now"] == base + 1, "the feed was not even alive for the control write"


# -------------------------------------------------------------------------------------------
# N3 — one install per startup, no double-attach across boots
# -------------------------------------------------------------------------------------------


class TestFeedInstallsOncePerStartup:
    def test_two_sequential_boots_install_once_each_and_stage_one_row_per_commit(self, monkeypatch, tmp_path):
        """The count is per boot, and the consequence is measured: after a second boot in the same
        process, one committed row stages ONE row on the live stream — a leaked double listener would
        stage it twice. `remove_siem_stream_feed`'s identity guard is what makes this true; this is the
        boot-path proof of it."""
        counts: dict = {}

        def inside_first(app, backend):
            counts["stream1"] = app.state.siem_stream
            return {}

        installs1: list = []
        facts1 = _boot(monkeypatch, tmp_path, inside=inside_first, install_count=installs1, db_name="boot-a.db")
        assert facts1["staged"] == ["admin_cert_registered", "role_created", "role_created"]
        counts["installs1"] = len(installs1)
        stream1 = counts["stream1"]
        assert not event.contains(Session, "after_flush", stream1._on_flush), "the first boot left listeners on"

        installs2: list = []
        commits: dict = {}

        def inside_second(app, backend):
            counts["installs2_at_boot"] = len(installs2)
            db = backend.get_session()
            try:
                db.add(
                    AuditEvent(
                        event_type="login_failed",
                        user_id=None,
                        fields={"outcome": "failed"},
                        timestamp=datetime.now(UTC),
                    )
                )
                db.commit()
            finally:
                db.close()
            commits["staged"] = [r["event_type"] for r in app.state.siem_stream._staged]
            return {}

        facts2 = _boot(monkeypatch, tmp_path, inside=inside_second, install_count=installs2, db_name="boot-b.db")
        assert facts2["ledger"].count("login_failed") == 1, "the control write did not land once"

        assert counts["installs1"] == 1, "one boot installed the feed more than once"
        assert counts["installs2_at_boot"] == 1, "the second boot double-installed within itself"
        assert (
            commits["staged"].count("login_failed") == 1
        ), f"a second boot double-attached the feed: {commits['staged']}"
        assert len(commits["staged"]) == 4  # the three boot rows + the control write, once each


# -------------------------------------------------------------------------------------------
# the ordering pin, stated the way the house pins wiring — and labelled as a source claim
# -------------------------------------------------------------------------------------------


class TestTheBlockIsAboveTheWriters:
    def test_install_precedes_every_boot_writer_in_the_lifespan_source(self):
        """The shape of the fix in one line, readable by the next seat: feed before writers.

        (The physical claim is cell 1, which is RED at the base sha; this pin just stops a future edit
        from sliding the block back down without a test noticing.)
        """
        import inspect

        from server import app as A

        body = inspect.getsource(A.lifespan)
        install_at = body.index("install_siem_stream_feed(siem_stream)")
        for writer in (
            "ingest_relay_credential(config, backend)",
            "ingest_admin_credential(config, backend)",
            "ingest_seed_roles(backend)",
        ):
            assert install_at < body.index(writer), f"the boot window re-opened at {writer}"
