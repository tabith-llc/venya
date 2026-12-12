# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Shared SQLite wiring for the registration rate-limit tiers (#921 H4).

The registration tier counts on the SHARED ``rate_limit_failures`` counter, so a
cell that wants to see a cap bind needs a real store: the in-memory SQLite
engine the middleware's own real-lifecycle cells use, carrying the counter table
and the ``executor_certs`` table the first-registration probe reads. A MagicMock
backend cannot answer these cells — it has no rows to accumulate, which is
exactly the property under test.

Two helpers a cell needs beyond the store:

* ``registration_request`` — the dependency's request shape, wired to a backend
  over this store;
* ``SplitBackend`` — a backend whose CERT PROBE is one canned answer while every
  later session is the real store. A faulted-probe cell needs both halves at
  once: the probe answering (or faulting) as the cell rules, and a counter that
  is real, because since #921 the counter is where the limit lives.
"""

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import MagicMock

from core.iam.models import ExecutorCert, RateLimitFailure, User
from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool


def counter_store():
    """``(engine, session_factory)`` over a fresh in-memory SQLite database.

    ``check_same_thread=False`` plus ``StaticPool`` so every session a cell opens
    lands on one connection and therefore one database — the same wiring
    ``test_rate_limit_middleware.py`` uses for its real-lifecycle cells.
    """
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _rec):
        """#634's shape: this engine ENFORCES its foreign keys, so a cell here
        cannot pass on a row the production database would refuse. The cert table
        points at ``users``, which is why that table is created beside it."""
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    RateLimitFailure.__table__.create(engine)
    User.__table__.create(engine)
    ExecutorCert.__table__.create(engine)
    return engine, sessionmaker(bind=engine)


def counter_rows(engine):
    """The counter rows as ``(endpoint_type, identifier, count)``, ordered.

    The table is the state the old cells read out of the limiter cache, so the
    assertion surface moves with it: which tier holds which identifier, and how
    full that tier is.
    """
    with engine.connect() as conn:
        return conn.execute(
            text("SELECT endpoint_type, identifier, count FROM rate_limit_failures ORDER BY endpoint_type, identifier")
        ).fetchall()


def tiers_holding(engine, endpoint_type):
    """Identifiers counted under one tier, as ``{identifier: count}``."""
    return {identifier: count for tier, identifier, count in counter_rows(engine) if tier == endpoint_type}


def add_cert(factory, executor_id):
    """Give an executor a certificate, so its probe reads as RETURNING.

    SQLite does not enforce the ``users`` foreign key here, and the probe reads
    the cert row alone — the row needs the model's own non-null fields and
    nothing else.
    """
    db = factory()
    # The cert's foreign key, satisfied: a cert row without its user is a row
    # production would refuse, and this engine now says so.
    db.add(User(user_id=executor_id))
    # Flushed on its own: the engine enforces the foreign key, and the unit of
    # work must not order the cert ahead of the user it points at.
    db.flush()
    db.add(
        ExecutorCert(
            executor_id=executor_id,
            serial_number=f"serial-{executor_id}",
            not_before=datetime.now(UTC),
            not_after=datetime.now(UTC),
            fingerprint=f"fingerprint-{executor_id}",
        )
    )
    db.commit()
    db.close()


class SplitBackend:
    """A backend whose first session answers the cert probe, the rest are real.

    ``probe`` is whatever the dependency's first ``get_session()`` should return
    — a MagicMock whose ``query(...).filter(...).first()`` answers or raises.
    Every later call hands out a real session over the store, so the counter is
    real no matter how the probe behaved.
    """

    #: the dependency opens the counter session first and the cert-probe session
    #: second, so the probe is served on the SECOND call. A cell that changes
    #: that order changes this number, and the number is the coupling.
    PROBE_CALL = 2

    def __init__(self, factory, probe, probe_call=None):
        self._factory = factory
        self._probe = probe
        self._probe_call = self.PROBE_CALL if probe_call is None else probe_call
        self._calls = 0

    def get_session(self):
        self._calls += 1
        if self._probe is not None and self._calls == self._probe_call:
            probe, self._probe = self._probe, None
            return probe
        return self._factory()


def probe_mock(*, cert_exists):
    """The probe's session: a cert FOUND (returning executor) or NOT found."""
    backend_mock = MagicMock()
    first = backend_mock.get_session.return_value.query.return_value.filter.return_value.first
    first.return_value = MagicMock() if cert_exists else None
    return backend_mock


def registration_request(config, factory, *, executor_id="execA", host="203.0.113.1", backend=None, body=None):
    """The registration dependency's request shape over a real store.

    ``body=None`` sends ``{"executor_id": ...}``; pass ``body={}`` for the
    no-executor-id path, which has no probe to answer.
    """
    req = SimpleNamespace()
    # The dependency asks the backend for sessions; a bare namespace over the
    # factory is enough, and a cell that needs a faulted probe passes its own.
    resolved_backend = backend if backend is not None else SimpleNamespace(get_session=factory)
    req.app = SimpleNamespace(state=SimpleNamespace(config=config, backend=resolved_backend))
    req.client = SimpleNamespace(host=host)
    req.state = SimpleNamespace()
    payload = {"executor_id": executor_id} if body is None else body

    async def _json():
        return payload

    req.json = _json
    return req


def config(**overrides):
    """The ``executor_enrollment`` config shape the dependency reads."""
    base = {
        "enabled": True,
        "token_generation_per_minute": 10,
        "registration_global_per_minute": 100,
        "registration_ip_per_minute": 20,
        "registration_first_attempt_per_minute": 3,
        "registration_attempts_per_minute": 5,
    }
    base.update(overrides)
    return SimpleNamespace(executor_enrollment=SimpleNamespace(**base))
