# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#911: naive session rows meeting check_expiry's aware comparisons.

SQLite has no timestamptz (the model's ``timezone=True`` is a PG-only storage
flag), so a session row read back from SQLite carries NAIVE ``created_at`` /
``expires_at``. ``check_expiry`` builds an aware ``now``; comparing a naive
value against it raises TypeError, which on the request path surfaces as a 500
at the session gate. Production PostgreSQL always reads back aware, where the
normalization is a no-op and no decision changes.

Real SQLite, not mocks (house precedent: test_session_manager_gate.py): the
naive face is the POINT of these cells, and only a real round-trip produces
it. Every naive cell first asserts the row it read back IS naive — the
instrument proves the face before the verdict is read.

Cells (the paired negative, both directions):
1. a naive UNEXPIRED row is ADMITTED (True) — and the row is normalized to
   aware UTC in place, so later readers of the row compare like with like;
2. a naive EXPIRED row (idle timeout) is REFUSED (False);
3. a naive row past the hard cap is REFUSED (False);
4. aware rows keep their verdicts unchanged — the normalization never fires
   on them (the PostgreSQL face by construction).
"""

from datetime import UTC, datetime, timedelta

import pytest
from core.iam.models import Base, User
from core.iam.models import Session as SessionModel
from core.iam.session_manager import SessionConfig, SessionManager
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker


@pytest.fixture()
def db():
    engine = create_engine("sqlite://")

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _rec):  # house shape: test_secret_delete_fk.py (#634)
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    try:
        yield session
    finally:
        session.close()


def _mk_user(db, user_id="u911"):
    db.add(User(user_id=user_id, status="active"))
    db.commit()


def _issued_row(db):
    """Issue a real session, then read it back through a fresh SQLite query.

    The read-back is the naive face: SQLite drops tzinfo on the way out.
    """
    _mk_user(db)
    SessionManager(db, SessionConfig()).create_session("u911")
    db.commit()
    db.expire_all()
    row = db.query(SessionModel).one()
    assert row.created_at.tzinfo is None, "expected the SQLite naive face"
    assert row.expires_at.tzinfo is None, "expected the SQLite naive face"
    return row


def _restamp(db, row_id, **fields):
    """Write naive values onto the row, commit, and read it back naive."""
    for name, value in fields.items():
        setattr(db.query(SessionModel).filter(SessionModel.id == row_id).one(), name, value)
    db.commit()
    db.expire_all()
    row = db.query(SessionModel).filter(SessionModel.id == row_id).one()
    for name in fields:
        assert getattr(row, name).tzinfo is None, "expected the SQLite naive face"
    return row


def test_naive_unexpired_row_admitted(db):
    """Positive half: a fresh naive row still passes the gate."""
    row = _issued_row(db)
    manager = SessionManager(db, SessionConfig())
    assert manager.check_expiry(row) is True
    # The normalization is in place, so every later reader of the row
    # (the middleware's extend check, the exp stamp) sees aware UTC.
    assert row.created_at.tzinfo is not None
    assert row.expires_at.tzinfo is not None


def test_naive_idle_expired_row_refused(db):
    """Negative half, direction 1: an idle-expired naive row still fails."""
    row = _issued_row(db)
    row = _restamp(db, row.id, expires_at=datetime.now(UTC) - timedelta(hours=1))
    assert SessionManager(db, SessionConfig()).check_expiry(row) is False


def test_naive_hard_cap_row_refused(db):
    """Negative half, direction 2: a row past max_session_duration fails
    even with a future idle expiry."""
    row = _issued_row(db)
    now = datetime.now(UTC)
    row = _restamp(
        db,
        row.id,
        created_at=now - timedelta(hours=5),  # past the 4 h default hard cap
        expires_at=now + timedelta(minutes=15),
    )
    assert SessionManager(db, SessionConfig()).check_expiry(row) is False


def test_aware_rows_keep_their_verdicts(db):
    """The PostgreSQL face by construction: aware rows never enter the
    normalization branch, and their verdicts are unchanged."""
    now = datetime.now(UTC)
    manager = SessionManager(db, SessionConfig())
    fresh = SessionModel(user_id="u911", created_at=now, expires_at=now + timedelta(minutes=15))
    assert manager.check_expiry(fresh) is True
    stale = SessionModel(user_id="u911", created_at=now, expires_at=now - timedelta(minutes=5))
    assert manager.check_expiry(stale) is False
    capped = SessionModel(user_id="u911", created_at=now - timedelta(hours=5), expires_at=now + timedelta(minutes=15))
    assert manager.check_expiry(capped) is False


# --- the same comparison in the class's other three gates -------------------------------------
#
# #911's first fix normalized ``check_expiry`` alone. The naive-vs-aware comparison it
# names is not one gate but four in this class: ``validate_session``, ``extend_session``
# and ``check_refresh_window`` build the same aware ``now`` and compare the same row
# columns. All three are reached from production paths (the refresh route on both
# planes calls ``check_refresh_window``; ``refresh_token`` calls it and then
# ``extend_session``), so a SQLite-face row met them the same way it met the
# middleware. The normalization now lives in one shared helper and all four gates
# call it, so these cells pin the other three — each in both directions, because a
# gate that merely stops raising proves nothing about what it decides.


def test_naive_row_admitted_by_validate_session(db):
    """Direction 1: a fresh naive row is ADMITTED — no TypeError."""
    row = _issued_row(db)
    assert SessionManager(db, SessionConfig()).validate_session(row.id) is True


def test_naive_idle_expired_row_refused_by_validate_session(db):
    """Direction 2: an idle-expired naive row is still REFUSED."""
    row = _issued_row(db)
    row = _restamp(db, row.id, expires_at=datetime.now(UTC) - timedelta(hours=1))
    assert SessionManager(db, SessionConfig()).validate_session(row.id) is False


def test_naive_past_cap_row_refused_by_validate_session(db):
    """Direction 3: a row past the hard cap is REFUSED even with a future idle expiry."""
    now = datetime.now(UTC)
    row = _issued_row(db)
    row = _restamp(db, row.id, created_at=now - timedelta(hours=5), expires_at=now + timedelta(minutes=15))
    assert SessionManager(db, SessionConfig()).validate_session(row.id) is False


def test_naive_row_inside_cap_admitted_by_extend_session(db):
    """Direction 1: extending a fresh naive row succeeds and slides the idle window.

    The aware-ness is read off the row object the gate wrote, not off a second
    round trip: SQLite is the storage face here and it drops tzinfo on the way
    out, so a re-query would answer naive for ANY value and would prove nothing.
    """
    row = _issued_row(db)
    before = row.expires_at
    assert SessionManager(db, SessionConfig()).extend_session(row.id) is True
    assert row.expires_at.tzinfo is not None, "the slid value must be offset-aware (root §13)"
    assert row.expires_at > before.replace(tzinfo=UTC), "the idle window did not move forward"


def test_naive_past_cap_row_refused_by_extend_session(db):
    """Direction 2: a row past the hard cap is NOT extended — the cap still binds."""
    now = datetime.now(UTC)
    row = _issued_row(db)
    row = _restamp(db, row.id, created_at=now - timedelta(hours=5), expires_at=now + timedelta(minutes=15))
    assert SessionManager(db, SessionConfig()).extend_session(row.id) is False


def test_naive_row_inside_cap_admitted_by_check_refresh_window(db):
    """Direction 1: the refresh gate (HARD CAP only, Option A) admits a naive row
    whose idle window has already passed but whose cap has not."""
    now = datetime.now(UTC)
    row = _issued_row(db)
    row = _restamp(db, row.id, created_at=now - timedelta(minutes=5), expires_at=now - timedelta(minutes=15))
    assert SessionManager(db, SessionConfig()).check_refresh_window(row) is True


def test_naive_past_cap_row_refused_by_check_refresh_window(db):
    """Direction 2: past the cap the refresh gate refuses — re-auth required."""
    now = datetime.now(UTC)
    row = _issued_row(db)
    row = _restamp(db, row.id, created_at=now - timedelta(hours=5), expires_at=now + timedelta(minutes=15))
    assert SessionManager(db, SessionConfig()).check_refresh_window(row) is False


def test_aware_rows_keep_their_verdicts_in_the_other_three_gates(db):
    """The PostgreSQL face by construction: aware rows never enter the
    normalization branch, and all three gates keep their verdicts."""
    now = datetime.now(UTC)
    manager = SessionManager(db, SessionConfig())
    _mk_user(db)  # the FK pragma is on (house shape, #634), so the user must exist
    live = SessionModel(user_id="u911", created_at=now, expires_at=now + timedelta(minutes=15))
    db.add(live)
    db.commit()
    assert manager.validate_session(live.id) is True
    assert manager.check_refresh_window(live) is True
    assert manager.extend_session(live.id) is True

    dead = SessionModel(
        user_id="u911",
        created_at=now - timedelta(hours=5),
        expires_at=now + timedelta(minutes=15),
    )
    db.add(dead)
    db.commit()
    assert manager.validate_session(dead.id) is False
    assert manager.check_refresh_window(dead) is False
    assert manager.extend_session(dead.id) is False
