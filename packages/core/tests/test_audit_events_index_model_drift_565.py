# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#565 — the two ``audit_events`` indexes are in the schema, so they are on the model too.

Migration ``001_initial_schema`` builds ``ix_audit_events_event_type`` and
``ix_audit_events_timestamp`` (``001_initial_schema.py:119-120``) and no later revision touches either
name, so every migrated deployment carries them. ``AuditEvent`` declared neither, which means the two
faces disagreed: a reader of the model saw an unindexed audit table, and an ``autogenerate`` diff
against a real database proposed dropping both.

**Why the comparison has to be physical, and why it sits behind the door.** The obvious fixture —
``__table__.create()`` against SQLite, on both sides — cannot see this drift at all, because the chain
does not replay on SQLite: revision ``007`` calls ``op.create_foreign_key``, and the SQLite dialect
refuses an ALTER of a constraint (``NotImplementedError``). A schema built by the ORM and a schema built
by the ORM are the same face twice. So the model half runs wherever it can and the two-face half runs on
the engine the migrations actually target.

**What the two faces are.** One PostgreSQL engine, two scratch schemas: one built by replaying
``001``'s own ``upgrade()``, one built by ``AuditEvent.__table__.create()``. The predicate enumerates
what each ``engine`` reports through ``Inspector.get_indexes`` — the engine's own answer, not a parse of
source text.

**The paired negative is in here twice**, because a comparison that cannot report a difference is
measuring the fixture: the always-run cell names the two expected index objects, and
``test_the_comparison_reports_the_pre_fix_model_face`` builds a table from the same columns WITHOUT the
indexes — the pre-fix model face — and asserts the same predicate reports both names as missing.
"""

from __future__ import annotations

import importlib.util
import os
import uuid
from pathlib import Path

import pytest
import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations
from core.iam.models import AuditEvent
from sqlalchemy import create_engine
from sqlalchemy.pool import NullPool

_PG_URL_ENV = "VENYA_TEST_PG_URL"
# One deadline, one name, shared by every PostgreSQL-gated cell (the #614 R1 posture).
_PG_DEADLINE = {"options": "-c lock_timeout=5000 -c statement_timeout=60000"}

_MIGRATION_001 = Path(__file__).resolve().parents[1] / "alembic" / "versions" / "001_initial_schema.py"

#: The names migration 001 builds and no later revision removes.
_EXPECTED = {
    ("ix_audit_events_event_type", ("event_type",)),
    ("ix_audit_events_timestamp", ("timestamp",)),
}


def _load_001():
    spec = importlib.util.spec_from_file_location("migration_001", _MIGRATION_001)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _index_rows(inspector: sa.Inspector, schema: str) -> set[tuple[str, tuple[str, ...]]]:
    """Every secondary index the engine reports on ``audit_events`` in one schema."""
    return {(row["name"], tuple(row["column_names"])) for row in inspector.get_indexes("audit_events", schema=schema)}


def _missing(model_rows: set, migrated_rows: set) -> set[tuple]:
    """The drift: what the schema carries and the model does not declare. Empty means the faces agree."""
    return migrated_rows - model_rows


def _create_schema(engine, schema: str) -> None:
    with engine.begin() as conn:
        conn.exec_driver_sql(f"CREATE SCHEMA {schema}")


def _drop_schema(engine, schema: str) -> None:
    with engine.begin() as conn:
        conn.exec_driver_sql(f"DROP SCHEMA IF EXISTS {schema} CASCADE")


def _migrated_rows(engine, schema: str) -> set:
    """Replay 001's own upgrade() into ``schema`` and read the indexes back."""
    with engine.begin() as conn:
        conn.exec_driver_sql("select set_config('search_path', %s, false)", (schema,))
        ctx = MigrationContext.configure(conn)
        with Operations.context(ctx):
            _load_001().upgrade()
    with engine.connect() as conn:
        return _index_rows(sa.inspect(conn), schema)


def _model_rows(engine, schema: str) -> set:
    """Build the model's face in ``schema`` and read the indexes back."""
    with engine.begin() as conn:
        conn.exec_driver_sql("select set_config('search_path', %s, false)", (schema,))
        AuditEvent.__table__.create(conn)
    with engine.connect() as conn:
        return _index_rows(sa.inspect(conn), schema)


def _pre_fix_rows(engine, schema: str) -> set:
    """The declaration ``AuditEvent`` carried before #565: 001's columns, no ``index=True`` on any.

    Written out rather than derived by copying the shipped columns, because ``Column.copy()`` carries the
    ``index`` flag with it and a fixture that silently re-declares the indexes would report no drift.
    """
    sa.Table(
        "audit_events",
        sa.MetaData(),
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("event_type", sa.String(64), nullable=False),
        sa.Column("user_id", sa.String(64), nullable=True),
        sa.Column("fields", sa.Text, nullable=True),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
        schema=schema,
    ).create(engine)
    with engine.connect() as conn:
        return _index_rows(sa.inspect(conn), schema)


def test_the_model_declares_both_migration_001_indexes() -> None:
    """Always runs, needs no server: the declaration half, named rather than counted.

    An empty ``__table__.indexes`` — the pre-fix face — fails here on the name set, not on a count that
    a future refactor could satisfy with something else.
    """
    declared = {(index.name, tuple(column.name for column in index.columns)) for index in AuditEvent.__table__.indexes}
    assert declared == _EXPECTED, f"audit_events declares {sorted(declared)}, migration 001 builds {sorted(_EXPECTED)}"


@pytest.mark.skipif(
    not os.environ.get(_PG_URL_ENV),
    reason=f"needs a scratch PostgreSQL in {_PG_URL_ENV} (not available on this venue)",
)
class TestAuditEventsIndexFacesOnPostgresql:
    """The PG half — the engine the migration chain is written for (#614 R1 class name)."""

    def _engine(self):
        return create_engine(os.environ[_PG_URL_ENV], connect_args=_PG_DEADLINE, poolclass=NullPool)

    def test_the_migrated_face_and_the_model_face_carry_the_same_indexes(self) -> None:
        engine = self._engine()
        migrated_schema, model_schema = f"d565m_{uuid.uuid4().hex[:8]}", f"d565o_{uuid.uuid4().hex[:8]}"
        try:
            _create_schema(engine, migrated_schema)
            _create_schema(engine, model_schema)
            migrated_rows = _migrated_rows(engine, migrated_schema)
            model_rows = _model_rows(engine, model_schema)
            assert (
                _missing(model_rows, migrated_rows) == set()
            ), f"the schema carries indexes the model does not declare: {sorted(_missing(model_rows, migrated_rows))}"
            assert (
                _missing(migrated_rows, model_rows) == set()
            ), f"the model declares indexes the schema does not carry: {sorted(_missing(migrated_rows, model_rows))}"
            # Non-vacuity: two equal EMPTY sets would satisfy both halves above.
            assert {
                (name, columns) for name, columns in migrated_rows
            } == _EXPECTED, f"expected the two 001 indexes on both faces, the engine reported {sorted(migrated_rows)}"
        finally:
            _drop_schema(engine, migrated_schema)
            _drop_schema(engine, model_schema)
            engine.dispose()

    def test_the_comparison_reports_the_pre_fix_model_face(self) -> None:
        """The instrument must be able to fail: the same columns WITHOUT the indexes read as drift.

        ``_pre_fix_rows`` builds what ``AuditEvent`` declared before #565 — 001's column list with no
        ``index=True`` — so the negative is the real prior shape rather than an invented one, and it runs
        through the same predicate the claim above uses.
        """
        engine = self._engine()
        migrated_schema, legacy_schema = f"d565m_{uuid.uuid4().hex[:8]}", f"d565l_{uuid.uuid4().hex[:8]}"
        try:
            _create_schema(engine, migrated_schema)
            _create_schema(engine, legacy_schema)
            migrated_rows = _migrated_rows(engine, migrated_schema)
            legacy_rows = _pre_fix_rows(engine, legacy_schema)
            # The fixture judges itself first: a pre-fix face that arrived WITH indexes would make the
            # drift assertion below pass for the wrong reason.
            assert legacy_rows == set(), f"the pre-fix fixture reported indexes: {sorted(legacy_rows)}"

            drift = _missing(legacy_rows, migrated_rows)
            assert drift == _EXPECTED, f"the pre-fix face should report both indexes missing, got {sorted(drift)}"
            # And the same two sets, compared the other way round, still say the legacy face carries
            # nothing the schema lacks — the drift is one-directional, which is what "undeclared" means.
            assert _missing(migrated_rows, legacy_rows) == set()
        finally:
            _drop_schema(engine, migrated_schema)
            _drop_schema(engine, legacy_schema)
            engine.dispose()
