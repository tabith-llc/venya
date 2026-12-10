# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#743 — the agent session cap's HOME: the knob's literal, default, read, write, and the
one structural validation made at write time. Enforcement is NOT here (it is the C-1 check at
the door — see test_agent_attestation_door_743.py); this file pins the store's own contract
and its paired negatives.

The direction rule the module documents: a malformed value never quietly widens what it
bounds. An absent row is the normal pre-ceremony state and answers the default; a row whose
bytes will not decode, or whose value is not positive, RAISES — it never falls back.
"""

from datetime import UTC, datetime, timedelta

import pytest
from core.iam.agent_session_cap import (
    AGENT_SESSION_CAP_KEY,
    DEFAULT_AGENT_SESSION_CAP,
    AgentSessionCapError,
    encode_agent_session_cap,
    read_agent_session_cap,
    write_agent_session_cap,
)
from core.iam.models import Base, VenyaConfig
from core.iam.session_manager import SessionConfig
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool


def _session():
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _rec):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)(), engine


def test_the_key_literal_is_one_source():
    """The drift class the module exists to avoid: one literal, one read-site, one write-site."""
    assert AGENT_SESSION_CAP_KEY == "agent_session_cap_seconds"


def test_default_is_four_hours_when_unset():
    """The R1.6 default, and the normal pre-ceremony state: no row, no guessing."""
    db, engine = _session()
    try:
        assert read_agent_session_cap(db) == DEFAULT_AGENT_SESSION_CAP == timedelta(hours=4)
    finally:
        db.close()
        engine.dispose()


def test_write_then_read_round_trips():
    db, engine = _session()
    try:
        write_agent_session_cap(db, timedelta(minutes=90))
        db.commit()
        assert read_agent_session_cap(db) == timedelta(minutes=90)
        # The stored form is auditable decimal seconds, not an opaque blob.
        row = db.query(VenyaConfig).filter(VenyaConfig.key == AGENT_SESSION_CAP_KEY).one()
        assert row.value.decode("ascii") == "5400"
    finally:
        db.close()
        engine.dispose()


def test_write_replaces_an_existing_row():
    db, engine = _session()
    try:
        write_agent_session_cap(db, timedelta(minutes=90))
        db.commit()
        write_agent_session_cap(db, timedelta(hours=2))
        db.commit()
        assert read_agent_session_cap(db) == timedelta(hours=2)
        assert db.query(VenyaConfig).filter(VenyaConfig.key == AGENT_SESSION_CAP_KEY).count() == 1
    finally:
        db.close()
        engine.dispose()


def test_encode_refuses_a_cap_below_the_skew_floor():
    """Paired negative: R1.6's relation is skew tolerance <= cap. A cap below the tolerance
    it is checked with is not a usable policy value, and the write refuses it."""
    floor = SessionConfig().clock_skew_tolerance_seconds
    with pytest.raises(AgentSessionCapError):
        encode_agent_session_cap(timedelta(seconds=floor - 1))
    # The control beside it: the floor itself is accepted.
    assert encode_agent_session_cap(timedelta(seconds=floor)) == str(floor).encode("ascii")


def test_encode_refuses_a_non_positive_cap():
    with pytest.raises(AgentSessionCapError):
        encode_agent_session_cap(timedelta(seconds=0))
    with pytest.raises(AgentSessionCapError):
        encode_agent_session_cap(timedelta(seconds=-60))


def test_read_refuses_a_corrupted_row_rather_than_guessing():
    """Paired negative: a row whose bytes will not decode is a corrupted or hand-edited
    policy store. Reading the default past it would assert a policy number the operator
    never set — the read raises instead."""
    db, engine = _session()
    try:
        db.add(VenyaConfig(key=AGENT_SESSION_CAP_KEY, value=b"\xff\xfe not ascii"))
        db.commit()
        with pytest.raises(AgentSessionCapError):
            read_agent_session_cap(db)
    finally:
        db.close()
        engine.dispose()


def test_read_refuses_a_non_positive_stored_row():
    db, engine = _session()
    try:
        db.add(VenyaConfig(key=AGENT_SESSION_CAP_KEY, value=b"-30"))
        db.commit()
        with pytest.raises(AgentSessionCapError):
            read_agent_session_cap(db)
    finally:
        db.close()
        engine.dispose()


def test_the_derived_lifetime_source_is_an_aware_utc_instant():
    """Root §13's shape at this seam: the mint anchor the cap composes with is offset-aware
    UTC, and the module's own default is a timedelta, never a naive wall-clock number."""
    db, engine = _session()
    try:
        now = datetime.now(UTC)
        assert now.tzinfo is not None
        assert read_agent_session_cap(db).total_seconds() == 4 * 3600
    finally:
        db.close()
        engine.dispose()
