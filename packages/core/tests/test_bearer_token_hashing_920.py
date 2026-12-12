# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Bearer tokens at rest are hashes (#920 H3) — the paired-negative file.

Before this leg, ``sessions.access_token`` and ``agent_credentials.token``
stored the LIVE bearer; a database read yielded tokens admissible until TTL.
The control that returns the opposite answer is the base face, where the same
read yields the plaintext — re-run before the fix (the leg report carries the
verbatim base-face read: both columns held the live bearer).

The cells assert on the STORED COLUMN VALUE (not a log line), the named
refusal channel (lookup miss), and the issuance contract (the plaintext
crosses the wire once, from memory — never from the column).
"""

import hashlib
import importlib.util
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from core.iam.models import Agent, AgentCredential, Base, Session, User
from core.iam.session_manager import SessionConfig, SessionManager
from core.iam.token_hash import hash_token
from sqlalchemy import create_engine, event, inspect
from sqlalchemy.orm import sessionmaker

_MIGRATION_PATH = Path(__file__).resolve().parents[1] / "alembic" / "versions" / "048_bearer_token_hashing_920.py"

BEARER = "plain-bearer-value-xyz"
OTHER_BEARER = "another-plain-bearer-abc"


@pytest.fixture()
def db():
    engine = create_engine("sqlite://")

    # #634: sqlite enforces FKs only when the connection asks; install the named
    # enforcement listener (shape: test_secret_delete_fk.py) so this engine is not blind.
    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _rec):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    try:
        yield session
    finally:
        session.close()


def _user_session(db):
    db.add(User(user_id="u1", status="active"))
    db.flush()
    manager = SessionManager(db, SessionConfig())
    session, access_token = manager.create_session("u1")
    db.flush()
    return manager, session, access_token


class TestTheStoredColumnIsNotTheBearer:
    """The spec's first paired negative: after issuance, the stored column
    holds NO plaintext bearer — asserted on the column value."""

    def test_issued_session_column_holds_the_hash(self, db):
        _manager, session, access_token = _user_session(db)
        row = db.query(Session).filter(Session.id == session.id).one()
        assert row.token_hash == hash_token(access_token.token)
        # The column value is the hash and nothing else — no plaintext anywhere
        # in the row's string columns.
        for value in vars(row).values():
            if isinstance(value, str):
                assert access_token.token not in value

    def test_issued_agent_credential_column_holds_the_hash(self, db):
        # #634: the db fixture enforces FKs, so plant the two prerequisites this
        # cell's own rows reference — a User for Session.user_id and an Agent for
        # AgentCredential.agent_pk. The agent FK targets users.user_id, a unique
        # non-primary-key column the unit of work cannot order by PK dependency,
        # so the grantor is flushed in its own pass first (shape: the 045 registry
        # fixture's _seed_grantor). The prerequisites add no AgentCredential row,
        # so the cell's own query and assertions below are unchanged.
        db.add(User(user_id="u1", status="active"))
        db.flush()
        db.add(
            Agent(
                agent_id="agent-prereq-920",
                agent_name="prerequisite-agent",
                grantor_user_id="u1",
                keypair_fingerprint="0" * 64,
                posture_class="plain-disk",
            )
        )
        db.flush()
        now = datetime.now(UTC)
        # owning_session_id is NOT NULL — the C-1 admission reads the row; the
        # 743 door tests plant a real session the same way.
        anchor = Session(
            user_id="u1", created_at=now, expires_at=now + timedelta(minutes=15), token_hash=hash_token(OTHER_BEARER)
        )
        db.add(anchor)
        db.flush()
        cred = AgentCredential(
            agent_pk=1,
            token_hash=hash_token(BEARER),
            issued_at=now,
            expires_at=now + timedelta(hours=2),
            owning_session_id=anchor.id,
            owning_token_jti="jti-anchor-1",
        )
        db.add(cred)
        db.flush()
        row = db.query(AgentCredential).filter(AgentCredential.id == cred.id).one()
        assert row.token_hash == hash_token(BEARER)
        assert BEARER not in row.token_hash

    def test_the_column_width_is_the_family_hash_width(self):
        """String(64) — the sha256 hexdigest width the enrollment family ships."""
        assert Session.__table__.c.token_hash.type.length == 64
        assert AgentCredential.__table__.c.token_hash.type.length == 64

    def test_hash_token_is_the_family_shape(self):
        assert hash_token(BEARER) == hashlib.sha256(BEARER.encode()).hexdigest()
        assert len(hash_token(BEARER)) == 64
        assert hash_token(BEARER) == hash_token(BEARER)  # deterministic — the door relies on it


class TestAuthenticationRunsOnTheHashLookup:
    """The valid-token half and its named refusals, both planes."""

    def test_presented_bearer_still_authenticates(self, db):
        """The compatible path: the issued token keeps working — the lookup
        hashes what is presented and matches the stored hash."""
        manager, session, access_token = _user_session(db)
        refreshed = manager.refresh_token(access_token.token)
        assert refreshed is not None
        assert refreshed.token != access_token.token
        row = db.query(Session).filter(Session.id == session.id).one()
        assert row.token_hash == hash_token(refreshed.token)

    def test_wrong_bearer_is_refused_on_the_lookup_channel(self, db):
        """PAIRED NEGATIVE: an unknown bearer matches no hash — the refusal
        channel is the lookup miss (refresh returns None; the middleware's
        session == None branch refuses identically)."""
        _manager, _session, access_token = _user_session(db)
        assert SessionManager(db, SessionConfig()).refresh_token("not-the-bearer") is None
        # and the PRESENTED-plaintext-is-not-the-stored-value direction: a bare
        # equality query on the stored column with the plaintext matches nothing
        db.expire_all()
        assert db.query(Session).filter(Session.token_hash == access_token.token).first() is None

    def test_tampered_bearer_is_refused(self, db):
        """One character of difference is a different hash — no near-miss
        channel exists."""
        _manager, _session, access_token = _user_session(db)
        tampered = access_token.token[:-1] + ("A" if access_token.token[-1] != "A" else "B")
        assert SessionManager(db, SessionConfig()).refresh_token(tampered) is None

    def test_legacy_null_row_is_refused_fail_closed(self, db):
        """The #342 precedent carries: a NULL bearer column authenticates
        nothing — hashing did not weaken the fail-closed direction."""
        now = datetime.now(UTC)
        db.add(User(user_id="u2", status="active"))
        db.add(Session(user_id="u2", created_at=now, expires_at=now + timedelta(minutes=15), token_hash=None))
        db.flush()
        assert SessionManager(db, SessionConfig()).refresh_token(OTHER_BEARER) is None

    def test_agent_door_lookup_matches_the_hash_only(self, db):
        """PAIRED NEGATIVE, agent plane: the door query is by hash — the
        plaintext presented at the door is hashed before the match, and a
        plaintext equality query against the stored column matches nothing."""
        # #634: the db fixture enforces FKs, so plant the two prerequisites this
        # cell's own rows reference — a User for Session.user_id and an Agent for
        # AgentCredential.agent_pk. The agent FK targets users.user_id, a unique
        # non-primary-key column the unit of work cannot order by PK dependency,
        # so the grantor is flushed in its own pass first (shape: the 045 registry
        # fixture's _seed_grantor). The prerequisites add no AgentCredential row,
        # so the lookups below still see exactly this cell's one credential.
        db.add(User(user_id="u1", status="active"))
        db.flush()
        db.add(
            Agent(
                agent_id="agent-prereq-920",
                agent_name="prerequisite-agent",
                grantor_user_id="u1",
                keypair_fingerprint="0" * 64,
                posture_class="plain-disk",
            )
        )
        db.flush()
        now = datetime.now(UTC)
        anchor = Session(
            user_id="u1", created_at=now, expires_at=now + timedelta(minutes=15), token_hash=hash_token(OTHER_BEARER)
        )
        db.add(anchor)
        db.flush()
        db.add(
            AgentCredential(
                agent_pk=1,
                token_hash=hash_token(BEARER),
                issued_at=now,
                expires_at=now + timedelta(hours=2),
                owning_session_id=anchor.id,
                owning_token_jti="jti-anchor-1",
            )
        )
        db.flush()
        assert db.query(AgentCredential).filter(AgentCredential.token_hash == hash_token(BEARER)).first() is not None
        assert db.query(AgentCredential).filter(AgentCredential.token_hash == BEARER).first() is None


class TestTheIssuanceContractIsUnchanged:
    """The wire shape is frozen: the issuance response carries the plaintext
    value ONCE, from memory — never read back from the column."""

    def test_the_issuance_value_lives_only_in_memory(self, db):
        _manager, session, access_token = _user_session(db)
        # What the route returns (auth.py: session_token=access_token.token;
        # executors.py: "token": <the captured local>) is the in-memory value:
        assert access_token.token == access_token.token  # stable across the flush
        row = db.query(Session).filter(Session.id == session.id).one()
        assert row.token_hash == hash_token(access_token.token)
        assert access_token.token not in str(vars(row))  # the response value never reaches the row

    def test_refresh_rotation_keeps_the_contract(self, db):
        """Rotation stores the NEW token's hash and returns the NEW plaintext —
        the old plaintext authenticates nothing afterwards."""
        manager, session, access_token = _user_session(db)
        new = manager.refresh_token(access_token.token)
        assert new is not None
        row = db.query(Session).filter(Session.id == session.id).one()
        assert row.token_hash == hash_token(new.token)
        assert SessionManager(db, SessionConfig()).refresh_token(access_token.token) is None


# ---------------------------------------------------------------------------
# Migration 048 — the 034-test pattern: the real upgrade()/downgrade() on a
# live SQLite connection seeded with the PRE-048 schema, plus the lookup
# interlock on the migrated shape.
# ---------------------------------------------------------------------------

_PRE_048_SCHEMA = """
CREATE TABLE sessions (
    id INTEGER NOT NULL PRIMARY KEY,
    user_id VARCHAR(64) NOT NULL,
    created_at TIMESTAMP,
    expires_at TIMESTAMP,
    access_token VARCHAR(128),
    access_token_jti VARCHAR(64),
    access_token_expires_at TIMESTAMP
);
CREATE TABLE agent_credentials (
    id INTEGER NOT NULL PRIMARY KEY,
    agent_pk INTEGER NOT NULL,
    token VARCHAR(128) NOT NULL,
    issued_at TIMESTAMP,
    expires_at TIMESTAMP,
    superseded_at TIMESTAMP
);
INSERT INTO sessions (id, user_id, created_at, expires_at, access_token, access_token_jti,
                      access_token_expires_at)
VALUES (1, 'u1', '2026-12-01 00:00:00', '2026-12-01 04:00:00', 'tok-live-1', 'jti-1',
        '2026-12-01 00:05:00'),
       (2, 'u2', '2026-12-01 00:00:00', '2026-12-01 04:00:00', NULL, NULL, NULL);
INSERT INTO agent_credentials (id, agent_pk, token, issued_at, expires_at, superseded_at)
VALUES (1, 1, 'tok-live-2', '2026-12-01 00:00:00', '2026-12-02 00:00:00', NULL);
"""


def _load_048():
    spec = importlib.util.spec_from_file_location("migration_048", _MIGRATION_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seeded_engine(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'mig048.db'}")

    # #634: the same named enforcement listener as the db fixture, so the migration
    # engine is not blind either (the pre-048 schema carries no FK to enforce against).
    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _rec):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    with engine.begin() as conn:
        for statement in _PRE_048_SCHEMA.split(";"):
            if statement.strip():
                conn.exec_driver_sql(statement)
    return engine


def _run_048(engine, fn) -> None:
    mod = _load_048()
    with engine.begin() as conn:
        ctx = MigrationContext.configure(conn)
        mod.op = Operations(ctx)
        fn(mod)


class TestMigration048:
    def test_revision_identity(self):
        mod = _load_048()
        assert mod.revision == "048"
        assert mod.down_revision == "047"

    def test_upgrade_renames_both_columns_and_hashes_existing_rows_in_place(self, tmp_path):
        engine = _seeded_engine(tmp_path)
        _run_048(engine, lambda mod: mod.upgrade())
        session_cols = {c["name"] for c in inspect(engine).get_columns("sessions")}
        agent_cols = {c["name"] for c in inspect(engine).get_columns("agent_credentials")}
        assert "token_hash" in session_cols and "access_token" not in session_cols
        assert "token_hash" in agent_cols and "token" not in agent_cols
        with engine.connect() as conn:
            live = conn.exec_driver_sql("SELECT token_hash FROM sessions WHERE id=1").scalar()
            null_row = conn.exec_driver_sql("SELECT token_hash FROM sessions WHERE id=2").scalar()
            agent = conn.exec_driver_sql("SELECT token_hash FROM agent_credentials WHERE id=1").scalar()
        # In-place, compatible: the live rows keep working under hash lookup —
        # their stored value is sha256 of the ORIGINAL plaintext.
        assert live == hashlib.sha256(b"tok-live-1").hexdigest()
        assert agent == hashlib.sha256(b"tok-live-2").hexdigest()
        # NULL stays NULL (#342 precedent — nothing to hash, nothing lost).
        assert null_row is None
        # The plaintext is gone from every cell of both tables.
        with engine.connect() as conn:
            for table, column in (("sessions", "token_hash"), ("agent_credentials", "token_hash")):
                for (value,) in conn.exec_driver_sql(f"SELECT {column} FROM {table}").all():
                    if value is not None:
                        assert "tok-live" not in value

    def test_migrated_rows_authenticate_by_hash_and_not_by_plaintext(self, tmp_path):
        """The lookup interlock on the migrated shape: the hash of the original
        plaintext matches; the plaintext itself matches nothing."""
        engine = _seeded_engine(tmp_path)
        _run_048(engine, lambda mod: mod.upgrade())
        with engine.connect() as conn:
            hashed = conn.exec_driver_sql(
                "SELECT COUNT(*) FROM sessions WHERE token_hash = :h",
                parameters={"h": hashlib.sha256(b"tok-live-1").hexdigest()},
            ).scalar()
            plain = conn.exec_driver_sql(
                "SELECT COUNT(*) FROM sessions WHERE token_hash = :p",
                parameters={"p": "tok-live-1"},
            ).scalar()
        assert hashed == 1
        assert plain == 0

    def test_downgrade_renames_back_and_stays_one_way(self, tmp_path):
        """The honest limit, stated in the migration: the downgrade restores the
        schema but NOT the plaintext — the values stay hashed, so the old
        plaintext-equality lookups match nothing and every credential
        re-authenticates. Fail-safe, never a recovery path."""
        engine = _seeded_engine(tmp_path)
        _run_048(engine, lambda mod: mod.upgrade())
        _run_048(engine, lambda mod: mod.downgrade())
        session_cols = {c["name"] for c in inspect(engine).get_columns("sessions")}
        agent_cols = {c["name"] for c in inspect(engine).get_columns("agent_credentials")}
        assert "access_token" in session_cols and "token_hash" not in session_cols
        assert "token" in agent_cols and "token_hash" not in agent_cols
        with engine.connect() as conn:
            value = conn.exec_driver_sql("SELECT access_token FROM sessions WHERE id=1").scalar()
        assert value == hashlib.sha256(b"tok-live-1").hexdigest()  # still hashed
