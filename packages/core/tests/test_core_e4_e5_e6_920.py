# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#920 E4/E5/E6 — the three open core efficiency findings, each with its paired negative.

E4 — the N+1 admin-path reads (``Core.put``'s two scope loops, ``update_role``'s SoD
re-check, ``usable_admin_ids``' roster walk) become batched queries. The cells count
SQL statements through a ``before_cursor_execute`` listener: RED without the fix at
the per-name query count, GREEN at the batched count.

E5 — the sentinel's existence SELECT repeats on every ``Core.encrypt`` for an answer
that cannot change after the first confirm. The memo is keyed on the ENGINE, so the
paired control confirms a second database in the same process still mints its own row.

E6 — ``send_lines`` rebuilt the TLS context every batch. The cache is keyed on what
the context presents (the held credential's halves, its bound, the anchor path), read
without minting: the rotation cell forces a content change and proves the rebuild.
The harness is the #842 file's armed-stream collector; its suites run unmodified
beside these cells, and no parameter anywhere in this leg turns a posture off.
"""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from core.engine.backend import Backend, BackendConfig
from core.engine.core import Core
from core.engine.encryption import derive_kek
from core.engine.secure_memory import KekCache
from core.iam.models import Base, KekSentinel, Role, RoleMember, User
from core.iam.role_manager import RoleManager
from core.siem_stream import SiemSender, SiemSenderCredential, SiemSenderIdentity, SiemStreamConfig
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from tests.test_siem_sender_identity_842 import (
    _anchor,
    _cert,
    _DemandingCollector,
    _key,
    _kpem,
    _line,
    _pem,
    _stream,
)


@pytest.fixture(scope="module")
def pki():
    """The #842 file's material set, built from its helpers. House shape: a
    per-file fixture (test_probe_ca_502.py and this seat's 919 file carry the
    same pattern) — importing the fixture by name shadows it in the method
    signatures that use it."""
    from cryptography.x509.oid import ExtendedKeyUsageOID

    ca_k = _key()
    ca_c = _cert("siem-sender-test-ca", ca_k, is_ca=True, san=False)
    srv_k = _key()
    cli_k = _key()
    cli_c = _cert("siem-sender-g1", cli_k, ca_k, ca_c, eku=[ExtendedKeyUsageOID.CLIENT_AUTH])
    return {
        "ca_pem": _pem(ca_c),
        "server": (_pem(_cert("collector", srv_k, ca_k, ca_c, eku=[ExtendedKeyUsageOID.SERVER_AUTH])), _kpem(srv_k)),
        "cert_pem": _pem(cli_c),
        "key_pem": _kpem(cli_k),
        "not_after": cli_c.not_valid_after_utc,
    }


@pytest.fixture
def collector(pki):
    """The #842 file's demanding collector, built here for the same reason `pki` above is:
    an imported fixture shadowed by a test parameter is what ruff reads as F811, and the
    hook's own `ruff --fix` reads it as an unused import and deletes the name. So the two
    fixtures these cells request are local, built from the #842 file's collector class.
    """
    peer = _DemandingCollector(pki)
    yield peer
    peer.close()


@pytest.fixture
def port(monkeypatch, collector):
    """Move the constant the sender dials onto the listener above, so the cell runs against
    it (`R-2941`: the port is a module constant precisely so no operator can move it, so a
    test moves it and says so)."""
    import core.siem_stream as module

    monkeypatch.setattr(module, "SIEM_TLS_PORT", collector.port)
    return collector.port


def _sql_counter(bind) -> list[str]:
    """Every SQL statement the bind executes, in order."""
    statements: list[str] = []

    @event.listens_for(bind, "before_cursor_execute")
    def _record(conn, cursor, statement, parameters, context, executemany):
        statements.append(statement)

    return statements


def _count(statements: list[str], needle: str) -> int:
    return sum(1 for s in statements if needle in s)


def _db(tmp_path: Path, name: str):
    engine = create_engine(f"sqlite:///{tmp_path / name}")
    _enable_fk(engine)
    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine)


def _enable_fk(engine) -> None:
    """#634 (leg 5330 D-4): PRAGMA foreign_keys=ON on every connect — the shape
    the ratchet's own cure names (test_secret_delete_fk.py). An exemption is
    wrong here: blindness is not this file's subject."""

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _rec):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()


class TestE4BatchedAdminReads:
    def _core_env(self, tmp_path: Path, name: str):
        url = f"sqlite:///{tmp_path / name}"
        engine = create_engine(url)
        _enable_fk(engine)
        Base.metadata.create_all(engine)
        sessions = sessionmaker(bind=engine)
        s = sessions()
        # secrets.created_by is an FK to users (#634 listener makes it fire):
        # the put cells write as "alice", so alice must exist.
        s.add(User(user_id="alice", status="active"))
        for role_name, tier in (("admin", "read-write"), ("user", "read"), ("viewer", "read")):
            s.add(Role(name=role_name, permissions=tier))
        s.commit()
        s.close()
        kek, _ = derive_kek(b"passphrase", b"\x01" * 16)
        backend = Backend(BackendConfig(database_url=url, kek=kek))
        backend._engine = engine
        backend._session_factory = sessions
        core = Core(backend=backend, kek=KekCache.from_bytes(kek, mlock=False))
        return core, backend, engine

    def test_put_insert_branch_resolves_the_scope_in_one_query(self, tmp_path: Path):
        core, backend, engine = self._core_env(tmp_path, "put1.db")
        statements = _sql_counter(engine)
        names = ["admin", "user", "viewer"]
        record = core.put("k", b"v", "alice", names, "v1")
        # RED without the fix: three per-name equality SELECTs. GREEN with it:
        # the scope resolves in ONE batched query. (The resolve path's own
        # query takes the creator shortcut on a first put, so the only roles
        # read in the statement stream is the batch.)
        assert _count(statements, "roles.name =") == 0
        assert _count(statements, "FROM roles") == 1
        assert record.role_names == names
        backend.dispose()

    def test_put_replace_branch_resolves_the_scope_in_one_query(self, tmp_path: Path):
        core, backend, engine = self._core_env(tmp_path, "put2.db")
        names = ["admin", "user", "viewer"]
        core.put("k", b"v1", "alice", names, "v1")
        statements = _sql_counter(engine)
        record = core.put("k", b"v2", "alice", names, "v1")
        assert record.replaced is True
        assert _count(statements, "roles.name =") == 0
        assert _count(statements, "FROM roles") == 1
        backend.dispose()

    def test_put_still_refuses_an_unknown_role(self, tmp_path: Path):
        """The batched resolution keeps the per-name refusal — the paired
        negative of the batch itself."""
        from core.engine.core import CoreAccessError

        core, backend, _engine = self._core_env(tmp_path, "put3.db")
        with pytest.raises(CoreAccessError, match="Role not found: ghost"):
            core.put("k", b"v", "alice", ["admin", "ghost"], "v1")
        backend.dispose()

    def test_update_role_sod_recheck_is_one_join(self, tmp_path: Path):
        engine, sessions = _db(tmp_path, "sod.db")
        db = sessions()
        role = Role(name="readers", permissions="read")
        db.add(role)
        db.commit()
        for i in range(5):
            db.add(User(user_id=f"u{i}", status="active"))
            db.add(RoleMember(user_id=f"u{i}", role_id=role.id))
        db.commit()
        statements = _sql_counter(engine)
        rm = RoleManager(db)
        rm.update_role(role.id, permissions="read-write")
        # RED without the fix: the members read + one get_user_roles per member
        # = 6 role_members reads. GREEN with it: the members read + one join.
        assert _count(statements, "role_members") == 2
        assert role.permissions == "read-write"
        db.close()

    def test_update_role_sod_still_refuses_a_mixing_flip(self, tmp_path: Path):
        """The batched re-check refuses exactly what the walk refused: a
        member holding BOTH tiers would mix {auditor, non-auditor} under the
        flip — here a member in an auditor role plus the flipped one."""
        from core.iam.role_manager import SeparationOfDutiesError

        _engine, sessions = _db(tmp_path, "sod2.db")
        db = sessions()
        plain = Role(name="plain", permissions="read")
        auditor = Role(name="audit", permissions="auditor")
        db.add_all([plain, auditor])
        db.commit()
        db.add(User(user_id="mixer", status="active"))
        db.add_all(
            [
                RoleMember(user_id="mixer", role_id=plain.id),
                RoleMember(user_id="mixer", role_id=auditor.id),
            ]
        )
        db.commit()
        rm = RoleManager(db)
        # mixer holds plain(read) + audit(auditor): flipping plain to
        # read-write leaves mixer holding {read-write, auditor} — a mix.
        with pytest.raises(SeparationOfDutiesError):
            rm.update_role(plain.id, permissions="read-write")
        db.close()

    def test_usable_admin_ids_is_one_user_query(self, tmp_path: Path):
        engine, sessions = _db(tmp_path, "admin.db")
        db = sessions()
        admin = Role(name="admin", permissions="read-write")
        db.add(admin)
        db.commit()
        for i in range(5):
            db.add(User(user_id=f"u{i}", status="active"))
            db.add(RoleMember(user_id=f"u{i}", role_id=admin.id))
        # one inactive roster member — the predicate's face, batched too
        db.add(User(user_id="gone", status="disabled"))
        db.add(RoleMember(user_id="gone", role_id=admin.id))
        db.commit()
        statements = _sql_counter(engine)
        rm = RoleManager(db)
        ids = rm.usable_admin_ids()
        # RED without the fix: one User query per roster member = 6.
        # GREEN with it: one IN-query for the whole roster.
        assert _count(statements, "FROM users") == 1
        assert ids == {f"u{i}" for i in range(5)}
        db.close()


class TestE5SentinelMemo:
    def _core_env(self, tmp_path: Path, name: str):
        url = f"sqlite:///{tmp_path / name}"
        engine = create_engine(url)
        _enable_fk(engine)
        Base.metadata.create_all(engine)
        kek, _ = derive_kek(b"passphrase", b"\x01" * 16)
        backend = Backend(BackendConfig(database_url=url, kek=kek))
        backend._engine = engine
        backend._session_factory = sessionmaker(bind=engine)
        core = Core(backend=backend, kek=KekCache.from_bytes(kek, mlock=False))
        return core, backend, engine

    def test_second_encrypt_skips_the_sentinel_select(self, tmp_path: Path):
        core, backend, engine = self._core_env(tmp_path, "memo.db")
        statements = _sql_counter(engine)
        core.encrypt(b"value-one")
        core.encrypt(b"value-two")
        selects = _count([s for s in statements if "kek_sentinel" in s], "SELECT")
        # RED without the memo: every encrypt pays the existence SELECT (2).
        # GREEN with it: the row is confirmed once per engine (1).
        assert selects == 1
        s = backend.get_session()
        assert s.query(KekSentinel).count() == 1
        s.close()
        backend.dispose()

    def test_a_second_engine_confirms_its_own_sentinel(self, tmp_path: Path):
        """The control against a process-global flag: the memo is keyed on the
        ENGINE, so a second database in the same process mints its own row."""
        core_a, backend_a, _ = self._core_env(tmp_path, "two-a.db")
        core_b, backend_b, _ = self._core_env(tmp_path, "two-b.db")
        core_a.encrypt(b"value")
        core_b.encrypt(b"value")
        s = backend_b.get_session()
        assert s.query(KekSentinel).count() == 1, "the second engine's sentinel never landed"
        s.close()
        backend_a.dispose()
        backend_b.dispose()


class TestE6TlsContextCache:
    def _spy_loads(self, monkeypatch: pytest.MonkeyPatch) -> list:
        loads: list = []
        real_load_into = SiemSenderIdentity.load_into

        def _counting(self, ctx):
            loads.append(self)
            return real_load_into(self, ctx)

        monkeypatch.setattr(SiemSenderIdentity, "load_into", _counting)
        return loads

    def test_two_batches_build_one_context(self, tmp_path: Path, pki, collector, port, monkeypatch):
        loads = self._spy_loads(monkeypatch)
        config, identity = _stream(tmp_path, pki)
        sender = SiemSender(config)
        assert sender.send_lines([_line(1)]) == 1
        assert sender.send_lines([_line(2)]) == 1
        # RED without the cache: one credential load per batch (2).
        # GREEN with it: one load per held credential (1).
        assert len(loads) == 1
        assert identity.mint_count == 1, "a cache hit is not a mint"
        assert collector.refusals == [], collector.refusals

    def test_a_rotated_credential_forces_a_rebuild(self, tmp_path: Path, pki, collector, port, monkeypatch):
        """The cache is keyed on what the context presents: changed halves or
        bound rebuild even though the leaf bytes are the same. A cache that
        never rebuilds would present a rotated credential stale."""
        loads = self._spy_loads(monkeypatch)
        config, identity = _stream(tmp_path, pki)
        sender = SiemSender(config)
        assert sender.send_lines([_line(1)]) == 1
        held = identity.credential
        identity._credential = SiemSenderCredential(
            cert_pem=held.cert_pem,
            key_pem=held.key_pem,
            not_after=held.not_after + timedelta(days=1),
        )
        assert sender.send_lines([_line(2)]) == 1
        assert len(loads) == 2, "the rotated credential was presented from the stale context"
        assert identity.mint_count == 1, "a content change is not a mint"
        assert collector.refusals == [], collector.refusals


class TestE6ForwardFixes:
    """Leg 5330's two product fixes, each with the face that fails without it.

    RED half of each pair: at e52358c7 with the D-3 import fix ONLY, both cells
    below fail — the first because the hit face never re-mints (the mint count
    stays at 1 while the clock stands inside the margin), the second because the
    path key serves the cached context with the OLD anchor after an in-place
    rotation. GREEN at this tip.
    """

    def test_cache_hit_inside_the_margin_remints(self, tmp_path: Path, pki):
        """D-1: a cache hit serves the cached context only while the held
        credential is OUTSIDE the re-mint margin. Inside the margin the call
        falls through to the rebuild, and the rebuild calls current() — the
        holder's proactive re-mint fires again (R-3171 cl.5)."""
        anchor = _anchor(tmp_path, pki)
        clock_now = [datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC)]
        life = timedelta(hours=2)
        margin_seconds = 3600.0

        def _mint():
            return (pki["cert_pem"], pki["key_pem"], clock_now[0] + life)

        config = SiemStreamConfig(collector_host="127.0.0.1", ca_cert_path=anchor)
        identity = SiemSenderIdentity(_mint, margin_seconds=margin_seconds, clock=lambda: clock_now[0])
        config.attach_sender_identity(identity)

        ctx1 = config._cached_tls_context()
        assert identity.mint_count == 1, "the first build mints once"
        # Stand inside the margin: 2h life, 1h margin — at +1.5h the remaining
        # life is under the margin, and current() would re-mint.
        clock_now[0] += timedelta(hours=1, minutes=30)
        ctx2 = config._cached_tls_context()
        assert identity.mint_count == 2, (
            "the cache-hit face starved the holder's proactive re-mint (D-1): "
            "the in-margin hit served the cached context and never called current()"
        )
        assert ctx2 is not ctx1, "the in-margin rebuild returned the stale context"

    def test_in_place_anchor_rotation_forces_a_rebuild(self, tmp_path: Path, pki):
        """D-2: the key's anchor half is the file's CONTENTS. An in-place
        rotation (a second CA at the same path) forces a rebuild, and the
        served context presents the NEW anchor."""
        anchor_path = _anchor(tmp_path, pki)
        config = SiemStreamConfig(collector_host="127.0.0.1", ca_cert_path=anchor_path)
        identity = SiemSenderIdentity(lambda: (pki["cert_pem"], pki["key_pem"], pki["not_after"]))
        config.attach_sender_identity(identity)
        ctx1 = config._cached_tls_context()
        before = {str(entry["subject"]) for entry in ctx1.get_ca_certs()}
        # Rotate the anchor IN PLACE: a second CA at the same path.
        ca2_key = _key()
        ca2_cert = _cert("rotated-ca-B-5330", ca2_key, is_ca=True, san=False)
        Path(anchor_path).write_bytes(_pem(ca2_cert))
        ctx2 = config._cached_tls_context()
        after = {str(entry["subject"]) for entry in ctx2.get_ca_certs()}
        assert ctx2 is not ctx1, (
            "the anchor rotated in place but the cache served the old context (D-2): "
            "the path key cannot see a same-path rotation"
        )
        assert any(
            "rotated-ca-B-5330" in subject for subject in after
        ), f"the served context still presents the old anchor: {after}"
        assert before != after
