# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Migration 045 (PB-367) — the agent principal registry, proven on both engines.

RE-POINTED FROM THE 044 FACE BY THE R-3348 RECONCILE RULING (decisions.md ~23:15Z, refs #916,
option C, bar 2): the registry half's migration renumbered 044->045 because the landed
`044_init_supersede_count_670` holds the 044 slot on dev. Every assertion this file pins is
unchanged — the re-point moves revision numbers, the chain joint, the PG render range and the
scratch names, and nothing else.

WHAT A GREEN RUN HERE IS EVIDENCE FOR, AND WHAT IT IS NOT. This leg ends at a table, its columns and
a migration: no ceremony, no credential, no admission check. So these cells prove STRUCTURE — that
the shipped model and the schema agree, that the database enforces the two rulings that can be
enforced by a constraint, and that the audit columns are FK-free by construction. They are not
evidence that any agent is refused at a door, and nothing here should be quoted as enforcement.

THE FOUR GUARANTEES, AND THE CELL THAT CARRIES EACH:

1. **An agent never becomes a role member** (A3 constraint 1) — the bar is that ``Agent`` holds no
   ``users`` row, so ``role_members.user_id`` (which FKs to ``users.user_id``) cannot name it.
   Carried by ``test_role_membership_cannot_name_an_agent``, which inserts a REAL agent id into
   ``role_members`` and requires the database to refuse. Not a comment about the rule: the rule
   proven at the door that enforces it.
2. **The declared posture is a closed set** (R1.2 + R1.4's two hardware classes) —
   ``test_posture_check_refunds_a_fifth_class``, with its own positive control showing the same
   constraint accepts all four declared literals.
3. **The audit columns cannot cascade the evidence away** (C-2 as amended) — asserted against the
   migration replay, not only the model, because a model-side pin cannot see what the schema built.
4. **``keypair_fingerprint`` is indexed and NOT unique** (d1 point 3 — one keypair per host, so
   co-resident agents legitimately share it). The paired negative proves the non-uniqueness is real
   and that the instrument distinguishing unique from non-unique is not blind.

THE C-4 ABSENCE IS ALSO PROVEN, WITH ITS POSITIVE CONTROL. ``agents`` deliberately carries no
``revoked_at``: a fifth revocation surface landing in an uncoordinated leg is what C-4 prohibits and
what ``043``'s census reddens on. ``test_epoch_census_does_not_count_agents_as_a_revocation_surface``
asserts the absence, and its control cell demonstrates the very same census predicate DOES count a
table that carries the column — so the zero is a result, not a dead instrument. That is the P-31
discipline applied to this leg's most consequential non-edit.

COVERAGE SPLIT, because the halves prove different things:
  * SQLite (always runs): ``upgrade()``/``downgrade()`` through a real alembic Operations context on
    a scratch DB stamped at 043, model parity, ORM round-trips, and the four guarantees above.
  * PostgreSQL (``VENYA_TEST_PG_URL``, skipif when unset): the PG-dialect render of 044->045 applied
    into a throwaway SCHEMA — ``SERIAL`` identity, ``timestamptz`` columns, the posture CHECK live in
    ``pg_constraint``, the CASCADE clause the #591 sweep claims actually built, the ALTER of
    ``audit_events``, and the rendered down-migration reversing all of it.

The PG half uses a scratch schema rather than ``CREATE DATABASE`` (the test roles deliberately lack
that privilege, same posture as ``test_migration_041_admin_credentials_684.py``), and the full
``alembic upgrade head`` chain cannot run here anyway: migration 031 fails loud without the
installer-provisioned ``venya_audit`` role. Whole-chain fresh install stays a physical cell elsewhere.
"""

import datetime as dt
import importlib.util
import io
import os
import uuid
from contextlib import redirect_stdout
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.operations import Operations
from core.iam.agent_session_cap import (
    AGENT_SESSION_CAP_KEY,
    DEFAULT_AGENT_SESSION_CAP,
    AgentSessionCapError,
    read_agent_session_cap,
    write_agent_session_cap,
)
from core.iam.models import Agent, AuditEvent, Base, Role, RoleMember, User, VenyaConfig
from sqlalchemy import create_engine, select, text
from sqlalchemy import event as sa_event
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

_MIGRATION_PATH = Path(__file__).resolve().parents[1] / "alembic" / "versions" / "045_agent_registry_pb367.py"
_CORE_ROOT = Path(__file__).resolve().parents[1]
_PG_URL_ENV = "VENYA_TEST_PG_URL"
# One deadline, one name, shared by every PostgreSQL-gated cell (the #614 R1 posture): a
# read transaction left open would pin this cell's DDL forever.
_PG_DEADLINE = {"options": "-c lock_timeout=5000 -c statement_timeout=60000"}

_AGENT_COLUMNS = {
    "id",
    "agent_id",
    "agent_name",
    "grantor_user_id",
    "keypair_fingerprint",
    "posture_class",
    "created_at",
}
#: The nine columns 046 adds on top of the registry seven (R-3348 reconcile ruling, refs #916):
#: the shipped model's Agent surface is the registry face PLUS the attestation face, and the
#: reconciled fresh-install path is the CHAIN — so the agreement cell pins both halves, in
#: both directions, rather than the seven-column equality of the pre-reconcile face.
_ATTESTATION_COLUMNS = {
    "enrollment_token_hash",
    "enrollment_expires_at",
    "enrollment_used_at",
    "attestation_challenge",
    "anchor_session_id",
    "anchor_token_jti",
    "anchor_session_expires_at",
    "attestation_verified",
    "attested_at",
}
#: The two columns 044 adds to the existing append-only trail, and nothing else.
_AUDIT_ADDED = {"actor_type", "actor_agent_id"}
#: R1.2 permits three shapes; R1.4/R3.4 split hardware-backed into silicon vs virtual, so the
#: closed set is four literals. A fifth is not a shape this release names.
_POSTURE_CLASSES = ("plain-disk", "encrypted-volume", "hardware-backed-tpm", "hardware-backed-vtpm")


def _load_migration():
    spec = importlib.util.spec_from_file_location("migration_045", _MIGRATION_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


#: The audit trail as it stands at 043, BEFORE 045 touches it: the two actor columns absent, and
#: ``user_id`` FK-free exactly as migration 022 left it. Written as explicit DDL rather than
#: ``Base.metadata.create_all`` because the model already carries 045's columns — creating from the
#: model would hand the ALTER a table that already has them, and the cell would prove nothing about
#: what the migration did.
_PRE_045_AUDIT_EVENTS_DDL = """
CREATE TABLE audit_events (
    id INTEGER PRIMARY KEY,
    event_type VARCHAR(64) NOT NULL,
    user_id VARCHAR(64),
    fields TEXT,
    timestamp DATETIME NOT NULL
)
"""


def _stamp_pre045_audit_events(engine):
    """The referenced relation 045 ALTERs, in its pre-registry shape. Idempotent."""
    Base.metadata.tables["users"].create(engine, checkfirst=True)
    with engine.begin() as conn:
        if "audit_events" not in sa_inspect(conn).get_table_names():
            conn.exec_driver_sql(_PRE_045_AUDIT_EVENTS_DDL)


def _engine(tmp_path, name="pre045.db", stamp="044"):
    """A scratch DB stamped at the face 045 was cut against.

    Foreign keys are switched ON at connect time (the #634 rule — a SQLite engine without the pragma
    DECLARES constraints and enforces none, so a cell could pass on rows no real database accepts).
    This leg's central guarantee is an FK refusal, so enforcement here is load-bearing, not hygiene:
    without the pragma, ``test_role_membership_cannot_name_an_agent`` would insert the orphan row and
    pass for the wrong reason. It also keeps this file out of the #634 blind-site baseline.

    ``audit_events`` is created in its pre-045 shape because 045 ALTERs a relation it does not own;
    an empty scratch DB would make that ALTER the failure the cell reports, not the DDL under test.
    """
    engine = create_engine(f"sqlite:///{tmp_path / name}")

    @sa_event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _rec):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    with engine.begin() as conn:
        conn.exec_driver_sql("CREATE TABLE alembic_version (version_num VARCHAR(32) NOT NULL)")
        conn.exec_driver_sql(f"INSERT INTO alembic_version VALUES ('{stamp}')")
    _stamp_pre045_audit_events(engine)
    return engine


def _created(tmp_path):
    """Scratch DB with the reconciled chain (045 then 046) applied AND the IAM tables the FKs
    reference.

    ``Base.metadata.create_all`` builds only what is absent, so the stamped 045 upgrade stays the
    author of the registry seven, the two ``audit_events`` columns, and of ``agents`` itself —
    046's upgrade then adds the attestation nine the shipped model requires, and create_all only
    supplies ``users``/``roles``/``role_members`` for the relationships to point at. The cells
    below still judge each migration's OWN DDL; the R-3348 renumber (refs #916) moved the joint,
    not the guarantees.
    """
    engine = _engine(tmp_path)
    _apply(engine, lambda: _load_migration().upgrade())
    _apply(engine, lambda: _load_attestation_migration().upgrade())
    Base.metadata.create_all(engine)
    return engine


def _load_attestation_migration():
    """The 046 attestation migration, loaded the same way as 045 — the reconciled chain runs
    through both (R-3348 option C, refs #916)."""
    path = _MIGRATION_PATH.parent / "046_agent_attestation_743.py"
    spec = importlib.util.spec_from_file_location("migration_046", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _apply(engine, fn):
    """Run one migration function through a real alembic Operations context (the #038 shape)."""
    with engine.connect() as conn:
        ctx = MigrationContext.configure(conn)
        with Operations.context(ctx):
            fn()


def _agent(**over):
    """A valid Agent row. Centralised so a column rename moves one line, not twelve cells."""
    row = {
        "agent_id": f"agent-{uuid.uuid4().hex[:12]}",
        "agent_name": "cell-agent",
        "grantor_user_id": over.pop("grantor_user_id", "grantor-1"),
        "keypair_fingerprint": over.pop("keypair_fingerprint", uuid.uuid4().hex),
        "posture_class": over.pop("posture_class", "encrypted-volume"),
    }
    row.update(over)
    return Agent(**row)


def _seed_grantor(engine, user_id="grantor-1"):
    """Create the delegating user BEFORE any agent row, in its own transaction.

    Needed, not tidy: the agent FK targets ``users.user_id`` — a unique column that is not the
    primary key, the same shape ``role_members.user_id`` already uses in this schema. The unit of
    work orders inserts by primary-key dependency, so it cannot see that ordering on its own and
    would flush the agent first against an absent grantor. The product's ceremony writes the agent
    row only after a real, already-enrolled user exists, so this fixture matches the act.
    """
    with Session(engine) as s:
        if not s.scalars(select(User).filter_by(user_id=user_id)).first():
            s.add(User(user_id=user_id, display_name="The grantor", status="active"))
            s.commit()


# --------------------------------------------------------------------------------
# A. Chain + statement surface (dialect-independent, always runs)
# --------------------------------------------------------------------------------


def test_migration_exists_and_chains_to_044():
    mod = _load_migration()
    assert mod.revision == "045"
    assert (
        mod.down_revision == "044"
    ), "045 must chain onto the landed #670 counter migration (the R-3348 renumber), not fork the head"


def test_044_has_exactly_one_child_the_new_one():
    """The single-head invariant at the joint the R-3348 ruling moved.

    Mirrors the cell ``043`` carries for its own parent. Two children of 044 is the C-4 collision —
    two legs sequencing after the landed counter at once — and this is the shape that catches it.
    The joint re-pointed with the renumber (043->044->045); the invariant is unchanged.
    """
    versions = _CORE_ROOT / "alembic" / "versions"
    children = [p.name for p in versions.glob("[0-9]*.py") if 'down_revision = "044"' in p.read_text()]
    assert children == [_MIGRATION_PATH.name], f"044 has more than one child: {children}"


def test_model_columns_and_migration_agree():
    """A model column NO migration on the reconciled chain creates is an UndefinedColumn on the
    fresh-install path — pinned in BOTH directions: the registry seven (045) plus the attestation
    nine (046), and nothing else (R-3348 renumber, refs #916)."""
    assert {c.name for c in Agent.__table__.columns} == _AGENT_COLUMNS | _ATTESTATION_COLUMNS
    added = _AUDIT_ADDED & {c.name for c in AuditEvent.__table__.columns}
    assert added == _AUDIT_ADDED, f"the model is missing {sorted(_AUDIT_ADDED - added)}"


# --------------------------------------------------------------------------------
# B. Apply + reverse on a scratch DB
# --------------------------------------------------------------------------------


def test_upgrade_applies_and_downgrade_reverses(tmp_path):
    engine = _engine(tmp_path)
    _apply(engine, lambda: _load_migration().upgrade())
    insp = sa_inspect(engine)
    assert "agents" in insp.get_table_names(), "045 did not create the relation"
    assert {c["name"] for c in insp.get_columns("agents")} == _AGENT_COLUMNS
    assert {"actor_type", "actor_agent_id"} <= {c["name"] for c in insp.get_columns("audit_events")}
    assert "uq_agents_agent_id" in [u["name"] for u in insp.get_unique_constraints("agents")]
    names = {i["name"] for i in insp.get_indexes("agents")}
    assert {"ix_agents_grantor_user_id", "ix_agents_keypair_fingerprint"} <= names

    _apply(engine, lambda: _load_migration().downgrade())
    insp = sa_inspect(engine)
    assert "agents" not in insp.get_table_names(), "downgrade left the table behind"
    surviving = {c["name"] for c in insp.get_columns("audit_events")}
    assert not (_AUDIT_ADDED & surviving), f"downgrade left {sorted(_AUDIT_ADDED & surviving)} on the trail"


def test_downgrade_touches_no_other_relation(tmp_path):
    """Reversal must remove exactly what 045 added — the epoch table and 043's triggers included."""
    engine = _engine(tmp_path)
    before = set(sa_inspect(engine).get_table_names())
    mod = _load_migration()
    _apply(engine, mod.upgrade)
    _apply(engine, mod.downgrade)
    assert set(sa_inspect(engine).get_table_names()) == before


def test_orm_round_trip_on_the_migrated_schema(tmp_path):
    """The shipped model over the migrated schema: the write path 045 exists to serve."""
    engine = _created(tmp_path)
    _seed_grantor(engine)
    with Session(engine) as s:
        s.add(_agent(agent_name="flashcell"))
        s.commit()
        row = s.scalars(select(Agent).filter_by(agent_name="flashcell")).one()
        assert row.grantor_user_id == "grantor-1"
        assert row.posture_class == "encrypted-volume"
        # created_at is written Python-side by the model default; SQLite stores it zone-naive, so
        # the offset-aware proof is the PG timestamptz render below, not an assertion here.
        assert row.created_at is not None


# --------------------------------------------------------------------------------
# C. Guarantee 1 — an agent is not a role member, proven at the FK door
# --------------------------------------------------------------------------------


def _role_and_user(engine, user_id="grantor-1"):
    with Session(engine) as s:
        s.add(User(user_id=user_id, status="active"))
        s.add(Role(name="read-write-cell", permissions="read-write"))
        s.commit()
        role_id = s.scalars(select(Role).filter_by(name="read-write-cell")).one().id
    return role_id


def test_role_membership_cannot_name_an_agent(tmp_path):
    """A3 constraint 1, enforced by the database rather than asserted in prose.

    ``role_members.user_id`` foreign-keys to ``users.user_id``. An ``Agent`` lives in ``agents`` and
    holds no ``users`` row, so naming an agent's id as the member targets a principal that is not in
    the referenced relation — the FK refuses it. This is the whole of "no role assignment lands on an
    agent", and it is checked where the rule is actually held.
    """
    engine = _created(tmp_path)
    role_id = _role_and_user(engine)
    with Session(engine) as s:
        agent = _agent(agent_name="orphan-ceiling")
        s.add(agent)
        s.commit()
        agent_id = agent.agent_id
    with Session(engine) as s:
        s.add(RoleMember(user_id=agent_id, role_id=role_id))
        with pytest.raises(IntegrityError, match="FOREIGN KEY"):
            s.commit()


def test_the_same_role_door_admits_the_real_grantor(tmp_path):
    """POSITIVE CONTROL for the cell above, and it is not optional.

    Without it the refusal could be an instrument fault — a ``role_members`` table the fixture never
    built, an FK left off by a missing pragma — rather than the agent id being the thing rejected.
    The identical insert with a real ``users.user_id`` must succeed against the same engine.
    """
    engine = _created(tmp_path)
    role_id = _role_and_user(engine)
    with Session(engine) as s:
        s.add(RoleMember(user_id="grantor-1", role_id=role_id))
        s.commit()
        assert s.scalars(select(RoleMember).filter_by(user_id="grantor-1")).one() is not None


def test_agents_have_no_relationship_to_roles():
    """The ORM agrees with the door: no path from Agent to a role row exists to be walked."""
    assert not any(rel.target_row.mapper.class_ is RoleMember for rel in Agent.__mapper__.relationships)


# --------------------------------------------------------------------------------
# D. Guarantee 2 — the posture CHECK is a closed set, and the set is the ruled four
# --------------------------------------------------------------------------------


@pytest.mark.parametrize("posture", _POSTURE_CLASSES)
def test_every_declared_posture_is_accepted(tmp_path, posture):
    """POSITIVE CONTROL: the constraint below refuses, and it accepts exactly these four.

    Run before the refusal cell in the same table shape, because a CHECK that refuses everything
    would also "refuse a fifth class" and make that cell pass for nothing.
    """
    engine = _created(tmp_path)
    _seed_grantor(engine)
    with Session(engine) as s:
        s.add(_agent(posture_class=posture))
        s.commit()


def test_posture_check_refuses_a_fifth_class(tmp_path):
    """R3.1 refuses containers and ephemeral CI runners, and a posture literal naming one is
    the shape entering the schema through the back door. The database says no."""
    engine = _created(tmp_path)
    _seed_grantor(engine)
    with Session(engine) as s:
        s.add(_agent(posture_class="ephemeral-runner"))
        with pytest.raises(IntegrityError, match="CHECK"):
            s.commit()


def test_silicon_and_virtual_tpm_are_distinct_declared_classes(tmp_path):
    """R1.4 and R3.4: "hardware-backed" unsplit is a false claim to a customer holding a vTPM.

    The split survives to the stored value, not only to the prose — so a later read can tell a
    silicon TPM on real hardware from a virtualised TPM under a hypervisor, and cannot accidentally
    report the two protections as one class. The two shapes are measured in the leg that surveyed
    them; the schema's job is only to keep them from collapsing into a single claim.
    """
    engine = _created(tmp_path)
    _seed_grantor(engine)
    with Session(engine) as s:
        s.add(_agent(agent_id="a-silicon", posture_class="hardware-backed-tpm"))
        s.add(_agent(agent_id="a-virtual", posture_class="hardware-backed-vtpm"))
        s.commit()
        classes = {a.agent_id: a.posture_class for a in s.scalars(select(Agent)).all()}
        assert classes == {"a-silicon": "hardware-backed-tpm", "a-virtual": "hardware-backed-vtpm"}


# --------------------------------------------------------------------------------
# E. Guarantee 3 — the audit columns are FK-free, on the schema not only the model
# --------------------------------------------------------------------------------


def test_audit_agent_columns_have_no_fk():
    """C-2 as amended. The registry row is purgable; the trail must outlive it."""
    for name in _AUDIT_ADDED:
        assert len(AuditEvent.__table__.columns[name].foreign_keys) == 0, f"{name} grew an FK"


def test_the_migrated_audit_columns_carry_no_foreign_key(tmp_path):
    """The model-side pin above cannot see what the migration BUILT — so ask the schema too.

    Both halves matter: 045 could have created the columns with a REFERENCES clause the model does
    not show, and a cascade from there would delete the audit evidence of an authorisation at the
    moment the registry row is purged — the exact reversal of the ruling.
    """
    engine = _engine(tmp_path)
    _apply(engine, lambda: _load_migration().upgrade())
    for fkey in sa_inspect(engine).get_foreign_keys("audit_events"):
        offending = _AUDIT_ADDED & set(fkey["constrained_columns"])
        assert not offending, f"045 built an FK from {sorted(offending)} — C-2 requires these FK-free"
    cols = {c["name"] for c in sa_inspect(engine).get_columns("audit_events")}
    assert _AUDIT_ADDED <= cols, "045 did not add the audit columns at all"


def test_audit_columns_are_nullable_and_un_defaulted(tmp_path):
    """NULL is reserved for "this row predates 045". A server_default would relabel history."""
    engine = _engine(tmp_path)
    _apply(engine, lambda: _load_migration().upgrade())
    for col in sa_inspect(engine).get_columns("audit_events"):
        if col["name"] in _AUDIT_ADDED:
            assert col["nullable"] is True, f"{col['name']} must accept the pre-045 NULL"
            assert col.get("default") is None, f"{col['name']} grew a server_default that rewrites history"


def test_a_pre_045_audit_row_is_left_alone_by_the_upgrade(tmp_path):
    """The append-only guarantee (031) is why nothing backfills; a migrated row must read NULL."""
    engine = _engine(tmp_path)
    with engine.begin() as conn:
        conn.execute(
            text("INSERT INTO audit_events (event_type, timestamp) VALUES ('pre-045-row', '2026-01-01T00:00:00Z')")
        )
    _apply(engine, lambda: _load_migration().upgrade())
    with engine.connect() as conn:
        rows = conn.execute(text("SELECT actor_type, actor_agent_id FROM audit_events")).all()
    assert rows == [(None, None)], "a migrated historical row was given an actor it never recorded"


# --------------------------------------------------------------------------------
# F. Guarantee 4 — the keypair is indexed, not unique (d1 point 3)
# --------------------------------------------------------------------------------


def test_two_agents_may_share_one_host_keypair(tmp_path):
    """One keypair per HOST, so co-resident agents legitimately share a fingerprint.

    A unique constraint here would make the second agent authorised on a box an integrity error —
    refusing the shape the ruling describes. This cell is the negative test for a constraint nobody
    added, which is the half of the work that usually gets skipped.
    """
    engine = _created(tmp_path)
    shared = uuid.uuid4().hex
    _seed_grantor(engine)
    with Session(engine) as s:
        s.add(_agent(agent_id="co-resident-a", keypair_fingerprint=shared))
        s.add(_agent(agent_id="co-resident-b", keypair_fingerprint=shared))
        s.commit()
        rows = s.scalars(select(Agent).filter_by(keypair_fingerprint=shared)).all()
        assert len(rows) == 2


def test_agent_id_is_unique_by_the_database(tmp_path):
    """POSITIVE CONTROL for the cell above: the same engine DOES enforce a unique constraint.

    Without it, "two agents share a keypair" would only prove that nothing is enforced here at all.
    """
    engine = _created(tmp_path)
    _seed_grantor(engine)
    with Session(engine) as s:
        s.add(_agent(agent_id="dup-id"))
        s.commit()
        s.add(_agent(agent_id="dup-id"))
        with pytest.raises(IntegrityError):
            s.commit()


def test_the_grantor_fk_is_cascade_as_declared(tmp_path):
    """A DERIVED ceiling cannot outlive the grant it was frozen from."""
    engine = _created(tmp_path)
    _seed_grantor(engine)
    with Session(engine) as s:
        s.add(_agent())
        s.commit()
    with Session(engine) as s:
        user = s.scalars(select(User).filter_by(user_id="grantor-1")).one()
        s.delete(user)
        s.commit()
        assert s.scalars(select(Agent)).all() == []


def test_an_agent_cannot_name_a_grantor_that_does_not_exist(tmp_path):
    """The derived-authority rule is enforced, not advisory: no grantor, no row."""
    engine = _created(tmp_path)
    with Session(engine) as s:
        s.add(_agent(grantor_user_id="no-such-user"))
        with pytest.raises(IntegrityError, match="FOREIGN KEY"):
            s.commit()


# --------------------------------------------------------------------------------
# G. The C-4 absence, with its positive control (P-31 discipline)
# --------------------------------------------------------------------------------


#: The census predicate from ``043``'s interlock, restated here so both cells judge one rule.
def _revocation_bearing(table):
    return "revoked_at" in table.columns or table.name.endswith("_revocations")


def test_epoch_census_does_not_count_agents_as_a_revocation_surface():
    """045 adds NO revocation arm, so ``043``'s watched set stays four and its triggers stay whole.

    Not a gap: an agent ``revoked_at`` added here would be a fifth revocation surface landing outside
    a coordinated leg, which is what C-4 prohibits and what the census cell in
    ``test_migration_043_revocation_epoch_597t2.py`` reddens on. The arm arrives with the leg that
    adds the trigger and advances the census in the same change.
    """
    assert not _revocation_bearing(Agent.__table__), "agents became a revocation surface"
    assert "revoked_at" not in Agent.__table__.columns
    census = {t.name for t in Base.metadata.tables.values() if _revocation_bearing(t)}
    assert census == {"executor_cert_revocations", "admin_cert_revocations", "executors", "core_relay_credentials"}


def test_POSITIVE_CONTROL_the_census_predicate_counts_a_surface_that_carries_the_column():
    """Prove the instrument above could have returned non-empty before trusting its zero.

    An empty result from a filter that cannot go non-empty refutes nothing (P-31, and this fleet has
    already been misled by one). So the same predicate is applied to a throwaway table carrying
    ``revoked_at`` and to one named ``*_revocations``, and BOTH must be counted.
    """
    from sqlalchemy import Column as SAColumn
    from sqlalchemy import Integer as SAInteger
    from sqlalchemy import MetaData, String, Table

    scratch = MetaData()
    with_column = Table(
        "scratch_agents", scratch, SAColumn("id", SAInteger, primary_key=True), SAColumn("revoked_at", SAInteger)
    )
    by_name = Table("scratch_thing_revocations", scratch, SAColumn("id", SAInteger, primary_key=True))
    plain = Table("scratch_plain", scratch, SAColumn("id", SAInteger, primary_key=True), SAColumn("cn", String(8)))
    counted = {t.name for t in (with_column, by_name, plain) if _revocation_bearing(t)}
    assert counted == {
        "scratch_agents",
        "scratch_thing_revocations",
    }, f"the census predicate detected {sorted(counted)} — if this is empty, the absence cell above proves nothing"


def test_no_agent_role_column_snuck_in():
    """A column nobody can trace to R1.x/R2.x/R3.x or a bar is a column to delete.

    The named set is the traceable population; a role-holding or container-holding column would be
    A3 constraint 1 or R3.1 entering through the schema.
    """
    banned_substrings = ("role", "container", "pod", "runner", "interval", "rotation", "next_check")
    offenders = [c.name for c in Agent.__table__.columns if any(b in c.name for b in banned_substrings)]
    assert offenders == [], f"untraceable columns on agents: {offenders}"


# --------------------------------------------------------------------------------
# H. R1.6 — the session cap's HOME is the store, not an environment variable
# --------------------------------------------------------------------------------


def test_cap_reads_the_ruled_default_when_unset(tmp_path):
    engine = _created(tmp_path)
    with Session(engine) as s:
        assert read_agent_session_cap(s) == DEFAULT_AGENT_SESSION_CAP
        assert DEFAULT_AGENT_SESSION_CAP == dt.timedelta(hours=4), "R1.6's default is four hours"


def test_cap_round_trips_through_venya_config(tmp_path):
    """The knob's home is the DB-backed relation — auditable, centrally revocable, not per-host."""
    engine = _created(tmp_path)
    cap = dt.timedelta(minutes=90)
    with Session(engine) as s:
        write_agent_session_cap(s, cap)
        s.commit()
        row = s.scalars(select(VenyaConfig).filter_by(key=AGENT_SESSION_CAP_KEY)).one()
        assert row.value == b"5400", "stored as decimal seconds in ASCII so the value is readable off the row"
        assert read_agent_session_cap(s) == cap


def test_write_replaces_rather_than_stacking_a_second_cap_row(tmp_path):
    """Two rows under one key is a policy with two answers — read order would decide the ceiling."""
    engine = _created(tmp_path)
    with Session(engine) as s:
        write_agent_session_cap(s, dt.timedelta(hours=1))
        s.commit()
        write_agent_session_cap(s, dt.timedelta(hours=2))
        s.commit()
        rows = s.scalars(select(VenyaConfig).filter_by(key=AGENT_SESSION_CAP_KEY)).all()
        assert len(rows) == 1
        assert read_agent_session_cap(s) == dt.timedelta(hours=2)


def test_cap_below_the_clock_skew_tolerance_is_refused(tmp_path):
    """The lower half of R1.6's relation, checked on every write: skew <= cap.

    The floor is read from the shipped ``SessionConfig``, not retyped, so a change to the tolerance
    moves the guard instead of leaving this file asserting an agreement nobody kept.
    """
    from core.iam.session_manager import SessionConfig

    engine = _created(tmp_path)
    too_small = dt.timedelta(seconds=SessionConfig().clock_skew_tolerance_seconds - 1)
    with Session(engine) as s:
        with pytest.raises(AgentSessionCapError, match="skew"):
            write_agent_session_cap(s, too_small)
        s.rollback()


def test_a_garbage_stored_cap_raises_rather_than_reading_past_it(tmp_path):
    """NEGATIVE: silently answering four hours for a row that says otherwise is policy drift.

    The fail-closed direction is the shipped ``_read_cap`` posture on the relay side.
    """
    engine = _created(tmp_path)
    with Session(engine) as s:
        s.add(VenyaConfig(key=AGENT_SESSION_CAP_KEY, value=b"not-a-number"))
        s.commit()
        with pytest.raises(AgentSessionCapError):
            read_agent_session_cap(s)


def test_POSITIVE_CONTROL_a_stored_cap_does_answer(tmp_path):
    """So the cell above is a finding about the value and not about a broken reader."""
    engine = _created(tmp_path)
    with Session(engine) as s:
        s.add(VenyaConfig(key=AGENT_SESSION_CAP_KEY, value=b"600"))
        s.commit()
        assert read_agent_session_cap(s) == dt.timedelta(seconds=600)


def test_every_read_site_of_the_cap_is_enumerated_and_pinned():
    """R1.6 requires every read-site named and pinned, because the fleet has already paid for a
    policy with two answers (config-driven server, hardcoded CLI literal — the cert-rotation case).

    The honest census TODAY is one definition and ZERO runtime call sites: this leg ends at the
    table, and refusing a session past the cap is the C-1 admission check, which is its own leg.
    A cell that asserted a populated read-site list would be a fake control, so it asserts the
    emptiness and the companion control below proves the scan could report a populated one.
    """
    src = _CORE_ROOT / "src"
    definition = [
        p.relative_to(src).as_posix() for p in src.rglob("*.py") if "def read_agent_session_cap(" in p.read_text()
    ]
    assert definition == ["core/iam/agent_session_cap.py"], f"the cap has more than one definition: {definition}"

    call_sites = []
    for p in src.rglob("*.py"):
        for i, line in enumerate(p.read_text().splitlines(), 1):
            if "read_agent_session_cap(" in line and "def read_agent_session_cap(" not in line:
                call_sites.append(f"{p.relative_to(src).as_posix()}:{i}")
    assert call_sites == [], (
        f"runtime read-sites {call_sites} appeared; the cap's home is still correct but this leg's "
        "census is now stale and BOTH this cell and the enforcement leg need re-reading"
    )


def test_POSITIVE_CONTROL_the_read_site_scan_finds_a_call_when_one_exists():
    """Without this, the zero above is an unsound instrument, not a fact (P-31)."""
    probe = "cap = read_agent_session_cap(session)\ndef read_agent_session_cap(s): ..."
    lines = probe.splitlines()
    hits = [ln for ln in lines if "read_agent_session_cap(" in ln and "def read_agent_session_cap(" not in ln]
    assert len(hits) == 1, "the call-site predicate cannot see a call — the census cell is void"


def test_the_cap_is_not_an_environment_variable():
    """R1.6 names the home, so the negative half is that no env read-site appeared.

    The match is per LINE and requires both an env accessor and the cap's key literal on it — a
    whole-file test would hit the word "environment" in this module's own prose, which is what the
    first draft of this cell did to itself. The companion control below is what makes the zero here
    meaningful.
    """
    src = _CORE_ROOT / "src"
    hits = []
    for p in src.rglob("*.py"):
        for line in p.read_text().splitlines():
            if ("environ" in line or "getenv" in line) and AGENT_SESSION_CAP_KEY.lower() in line.lower():
                hits.append(f"{p.relative_to(src).as_posix()}: {line.strip()}")
    assert hits == [], f"the agent cap is read from the environment at {hits}"


def test_POSITIVE_CONTROL_the_env_scan_finds_a_real_env_read_of_the_cap():
    """Prove the scan above can return a non-empty answer before trusting its zero (P-31).

    It reads a synthetic file holding the exact shape it is looking for. A pattern that matches
    nothing anywhere is not evidence that the cap has no env read-site — it is a broken instrument.
    """
    probe = f'cap = int(os.environ.get("{AGENT_SESSION_CAP_KEY.upper()}", 14400))'
    matched = ("environ" in probe) and (AGENT_SESSION_CAP_KEY.lower() in probe.lower())
    assert matched, "the env predicate cannot detect an env read of the cap — the absence cell is void"


def test_POSITIVE_CONTROL_the_env_scan_finds_the_shipped_env_knobs():
    """A second, independent proof the scan surface is alive: shipped ``VENYA_*`` reads exist.

    Scoped to source files, so this is a statement about the real tree, not about this file.
    """
    src = _CORE_ROOT / "src"
    hits = [p.name for p in src.rglob("*.py") if 'environ.get("VENYA_' in p.read_text()]
    assert hits, "the env scan found no VENYA_* read at all — the instrument is broken, not the policy"


# --------------------------------------------------------------------------------
# I. PostgreSQL half — the dialect a real install runs
# --------------------------------------------------------------------------------


def _offline_cfg() -> Config:
    cfg = Config(str(_CORE_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(_CORE_ROOT / "alembic"))
    return cfg


def _render(fn, url: str, *args) -> list:
    """Offline-render one migration step on the PG dialect and return its DDL statements.

    Offline mode opens no connection — the URL selects the dialect only, so ``VENYA_DB_URL`` is
    pointed at the PG URL for the duration (``env.py`` reads that name).
    """
    prev = os.environ.get("VENYA_DB_URL")
    os.environ["VENYA_DB_URL"] = url
    try:
        buf = io.StringIO()
        with redirect_stdout(buf):
            fn(_offline_cfg(), *args, sql=True)
    finally:
        if prev is None:
            os.environ.pop("VENYA_DB_URL", None)
        else:
            os.environ["VENYA_DB_URL"] = prev
    rendered = buf.getvalue()
    body = rendered.split("UPDATE alembic_version")[0]
    stmts = []
    for frag in body.split(";"):
        s = "\n".join(line for line in frag.splitlines() if not line.strip().startswith("--")).strip()
        if s and not s.upper().startswith(("BEGIN", "COMMIT")):
            stmts.append(s)
    return stmts


@pytest.mark.skipif(
    not os.environ.get(_PG_URL_ENV),
    reason=f"needs a scratch PostgreSQL in {_PG_URL_ENV} (not available on this venue)",
)
class TestAgentRegistry045Postgresql:
    """The PG half of 045 — what a customer's install actually executes.

    Class-named per the #614 R1 interlock: every file naming VENYA_TEST_PG_URL must declare a
    ``*Postgresql`` class, because that is what the scan walks.
    """

    def test_pg_render_carries_the_ruled_ddl(self):
        url = os.environ[_PG_URL_ENV]
        up = _render(command.upgrade, url, "044:045")
        down = _render(command.downgrade, url, "045:044")
        joined = "\n".join(up)
        assert "CREATE TABLE agents" in joined
        assert "chk_agents_posture_class" in joined, "the closed posture set must be PG DDL, not a comment"
        assert "ON DELETE CASCADE" in joined, "the #591 sweep claims a CASCADE clause; PG must carry it"
        assert "ALTER TABLE audit_events ADD COLUMN actor_type" in joined
        assert "ALTER TABLE audit_events ADD COLUMN actor_agent_id" in joined
        assert "TIMESTAMP WITH TIME ZONE" in joined, "the offset-aware law is storage, not convention"
        assert "SERIAL" in joined or "GENERATED" in joined.upper(), "id must be an integer identity on PG"
        assert not any("REFERENCES agents" in s for s in up), "no audit column may reference the registry"
        assert any("DROP TABLE agents" in s for s in down)
        assert any("DROP COLUMN actor_agent_id" in s and "audit_events" in s for s in down)

    def test_pg_apply_enforces_the_posture_check_and_the_shared_keypair(self):
        url = os.environ[_PG_URL_ENV]
        schema = f"t045_{uuid.uuid4().hex[:10]}"
        engine = create_engine(url, connect_args=_PG_DEADLINE, poolclass=NullPool)
        up = _render(command.upgrade, url, "044:045")

        def scoped(begin=False):
            cm = engine.begin() if begin else engine.connect()
            conn = cm.__enter__()
            conn.exec_driver_sql("select set_config('search_path', %s, false)", (schema,))
            return cm, conn

        try:
            # ONE begin-block for create + apply + assert. A non-begin connection in SQLAlchemy 2.0
            # rolls back on close, so splitting the DDL into a first block and the reads into a
            # second would leave the second block facing a schema that was never committed —
            # the failure presents as "relation users does not exist", which looks like a broken
            # migration and is really the test's own transaction shape.
            cm, conn = scoped(begin=True)
            try:
                conn.exec_driver_sql(f"CREATE SCHEMA {schema}")
                conn.exec_driver_sql("select set_config('search_path', %s, false)", (schema,))
                conn.exec_driver_sql(
                    "CREATE TABLE users (id SERIAL PRIMARY KEY, user_id VARCHAR(64) UNIQUE NOT NULL,"
                    " status VARCHAR(32) NOT NULL DEFAULT 'pending_enrollment')"
                )
                conn.exec_driver_sql(
                    "CREATE TABLE audit_events (id SERIAL PRIMARY KEY, event_type VARCHAR(64) NOT NULL,"
                    " user_id VARCHAR(64), fields TEXT, timestamp TIMESTAMP WITH TIME ZONE NOT NULL)"
                )
                for stmt in up:
                    conn.exec_driver_sql(stmt)
                assert sa_inspect(conn).has_table("agents", schema=schema), "PG rejected the rendered 045 DDL"
                conn.exec_driver_sql(
                    "INSERT INTO users (user_id) VALUES (%s)",
                    ("grantor-pg",),
                )
                conn.exec_driver_sql(
                    "INSERT INTO agents (agent_id, agent_name, grantor_user_id, keypair_fingerprint,"
                    " posture_class, created_at) VALUES (%s,%s,%s,%s,%s, now())",
                    ("pg-a", "cell", "grantor-pg", "shared-fp", "encrypted-volume"),
                )
                # The ruled non-uniqueness, on the shipping dialect.
                conn.exec_driver_sql(
                    "INSERT INTO agents (agent_id, agent_name, grantor_user_id, keypair_fingerprint,"
                    " posture_class, created_at) VALUES (%s,%s,%s,%s,%s, now())",
                    ("pg-b", "cell", "grantor-pg", "shared-fp", "hardware-backed-vtpm"),
                )
                live = conn.exec_driver_sql(
                    "SELECT count(*) FROM agents WHERE keypair_fingerprint=%s", ("shared-fp",)
                ).scalar()
                assert live == 2, "d1 point 3: one keypair per host carries several agents"

                # The CHECK, on the shipping dialect — inside a SAVEPOINT. A deliberate violation
                # aborts the whole PG transaction ("current transaction is aborted, commands ignored
                # until end of transaction block"), so without a nested savepoint this negative
                # would poison every assertion below it and the failure would read as a broken
                # CASCADE rather than as the CHECK working. SQLite needs no such care; PG does, and
                # that difference is why this half is written differently from the SQLite cells above.
                nested = conn.begin_nested()
                with pytest.raises(Exception) as exc:
                    conn.exec_driver_sql(
                        "INSERT INTO agents (agent_id, agent_name, grantor_user_id, keypair_fingerprint,"
                        " posture_class, created_at) VALUES (%s,%s,%s,%s,%s, now())",
                        ("pg-c", "cell", "grantor-pg", "fp-c", "container"),
                    )
                nested.rollback()
                detail = str(exc.value).lower()
                assert (
                    "check" in detail or "chk_agents_posture_class" in detail
                ), f"the refusal was not a CHECK violation: {exc.value}"

                # The CASCADE, physically: a user's agents go with them, via the DB.
                conn.exec_driver_sql("DELETE FROM users WHERE user_id=%s", ("grantor-pg",))
                assert conn.exec_driver_sql("SELECT count(*) FROM agents").scalar() == 0

                present = (
                    conn.exec_driver_sql(
                        "SELECT column_name FROM information_schema.columns"
                        " WHERE table_schema = current_schema()"
                        " AND table_name='audit_events' AND column_name IN ('actor_type','actor_agent_id')"
                    )
                    .scalars()
                    .all()
                )
                assert sorted(present) == ["actor_agent_id", "actor_type"], (
                    f"information_schema saw {sorted(present)} — it is NOT scoped by search_path, so "
                    "this query must name table_schema or another schema's columns leak into the result"
                )

                # No wildcard in the SQL text: a literal '%' handed to exec_driver_sql is read as a
                # parameter marker and dies as a TypeError. Asking the catalog for every FK on the
                # table is also the stronger question — it proves 045 added none, instead of proving
                # only that none was NAMED with the actor prefix.
                fks = (
                    conn.exec_driver_sql(
                        "SELECT conname FROM pg_constraint c"
                        " JOIN pg_class t ON t.oid = c.conrelid"
                        " JOIN pg_namespace n ON n.oid = t.relnamespace"
                        " WHERE t.relname = 'audit_events' AND c.contype = 'f'"
                        " AND n.nspname = current_schema()"
                    )
                    .scalars()
                    .all()
                )
                assert fks == [], f"045 put a foreign key on the append-only trail: {fks}"
            finally:
                cm.__exit__(None, None, None)
        finally:
            with engine.connect() as conn:
                conn.exec_driver_sql(f"DROP SCHEMA IF EXISTS {schema} CASCADE")
            engine.dispose()
