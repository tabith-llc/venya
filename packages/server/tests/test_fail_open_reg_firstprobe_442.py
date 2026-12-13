# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#442 site 2 — a failing first-registration probe picks the STRICTER limiter.

The defect (``server/rate_limit.py``, ``rate_limit_registration``): the probe
that decides whether this executor has a cert before it looked like this::

    is_first = False
    try:
        ...cert lookup...
        is_first = cert is None
    except Exception:  # nosec B110 — best-effort DB query, None falls through
        pass

Any fault — a dead DB, an ImportError, a missing backend — landed in the
``pass`` and left ``is_first`` at its loose default, so the operator's tight
``registration_first_attempt_per_minute`` (3/min) was silently traded for the
roomy per-IP cap. This file's own comment records that the same swallow had
already masked an ``ImportError`` for the whole alpha series (M-63), which is
why the fault case is the one that matters here.

The ruled fix: ``is_first`` starts ``True`` and only a probe that COMPLETES may
loosen it, the blanket swallow narrows to named classes, and every caught fault
logs a WARNING naming the reason.

Since #921 the counts live in the shared ``rate_limit_failures`` table instead
of a per-process limiter cache, so "which limiter holds the key" is now "which
TIER row holds the identifier" and these cells read the table. One consequence
of the shared counter is recorded here rather than hidden: a request the tier
denies still consumes the slot on the tier that denied it (the counter is
incremented before the cap is read), where the sliding-window limiter did not —
that only ever tightens. A request with no backend at all is refused with 503
instead of being counted in memory, because a per-process tier is the shape this
ticket moves off.

Truth table, both halves:

  rejected — probe faults (missing backend, DB error, unexpected attribute) →
             the FIRST-ATTEMPT limiter holds the ``reg_ip:`` key, the per-IP
             limiter never sees it, and a WARNING is logged;
  accepted — a genuine returning executor (probe completes, cert found) → the
             per-IP limiter holds the key exactly as before this change;
  accepted — a genuine first attempt (probe completes, no cert) → first-attempt
             limiter, unchanged.

Also pinned: an exception class outside the named set PROPAGATES instead of
falling open — the request is refused, never accepted under the loose limit.
"""

import logging
from unittest.mock import MagicMock

import pytest
from fastapi import HTTPException
from server.rate_limit import rate_limit_registration
from sqlalchemy.exc import OperationalError

from tests.rate_limit_db import (
    SplitBackend,
    add_cert,
    config,
    counter_rows,
    registration_request,
    tiers_holding,
)

IP_CAP = 1000
FIRST_ATTEMPT_CAP = 3
EXEC_CAP = 2
HOST = "203.0.113.77"


@pytest.fixture()
def store():
    """A fresh counter store for one cell."""
    from tests.rate_limit_db import counter_store

    return counter_store()


def _config(**overrides):
    return config(
        registration_ip_per_minute=IP_CAP,
        registration_attempts_per_minute=EXEC_CAP,
        registration_global_per_minute=500,
        registration_first_attempt_per_minute=FIRST_ATTEMPT_CAP,
        **overrides,
    )


def _faulting_probe(exc):
    """A cert-probe session whose lookup raises ``exc``."""
    probe = MagicMock()
    probe.query.return_value.filter.return_value.first.side_effect = exc
    return probe


def _request(config_, factory, executor_id="execA", host=HOST, backend="present", probe_error=None):
    """Request whose probe answers, or faults in one of the ruled ways.

    backend="present"  → a real store with a cert row for the executor, i.e. a
                         genuine returning executor (the loose reading, earned)
    backend="absent"   → app.state.backend is None → get_backend raises
                         HTTPException(503) — the missing-backend fault
    probe_error=exc    → the cert query raises that exception instead, over a
                         real counter store: the probe faults, the counter does not
    """
    if backend == "absent":
        req = registration_request(config_, factory, executor_id=executor_id, host=host)
        req.app.state.backend = None  # the missing-backend fault, stated as the dependency sees it
        return req
    if probe_error is not None:
        backend = SplitBackend(factory, _faulting_probe(probe_error))
    elif backend == "present":
        add_cert(factory, executor_id)  # a cert exists → returning executor
        backend = None  # the helper builds a backend over the real store
    # any other value is a backend object the caller built, passed through as-is
    return registration_request(config_, factory, executor_id=executor_id, host=host, backend=backend)


def _first_request(config_, factory, executor_id="execA", host=HOST):
    """A genuine FIRST attempt: the probe completes and finds no cert."""
    return registration_request(config_, factory, executor_id=executor_id, host=host)


class TestProbeFaultSelectsStrictLimiter:
    """Negative half: every fault path lands on the tighter tier."""

    @pytest.mark.parametrize(
        ("label", "exc"),
        [
            ("db-error", OperationalError("no connection to server", None, None)),
            ("unexpected-attribute", AttributeError("'NoneType' has no attribute 'query'")),
            ("type-error", TypeError("unhashable executor_id")),
        ],
        ids=["db-error", "unexpected-attribute", "type-error"],
    )
    async def test_fault_holds_the_first_attempt_tier(self, store, label, exc):
        engine, factory = store
        cfg = _config()
        await rate_limit_registration(_request(cfg, factory, probe_error=exc))

        assert tiers_holding(engine, "reg_first") == {
            HOST: 1
        }, f"{label}: a faulted probe must count on the STRICT tier"
        assert tiers_holding(engine, "reg_ip") == {}, f"{label}: the loose per-IP tier must never see a faulted request"

    async def test_missing_backend_refuses_instead_of_counting_in_memory(self, store, caplog):
        """#442's ruling, on the shared store: with no backend there is no
        counter, so the request is refused — the same 503 the middleware gives a
        missing backend — and nothing is counted. A per-process tier would be the
        shape this ticket moves off: N workers multiply it, a restart clears it."""
        engine, factory = store
        cfg = _config()
        with caplog.at_level(logging.WARNING, logger="venya.server"):
            with pytest.raises(HTTPException) as exc:
                await rate_limit_registration(_request(cfg, factory, backend="absent"))
        assert exc.value.status_code == 503
        assert counter_rows(engine) == [], "a refused request must leave no counter behind"

    async def test_fault_denies_at_the_first_attempt_cap(self, store):
        """Behavioral half of the same rule: with the cert lookup down, a burst
        from one IP is cut off at 3/min — the cap the operator configured — not
        at 1000.

        Distinct executor_ids per request so the denial can only come from the
        source-address tier under test, never from the 2/min per-executor cap."""
        engine, factory = store
        cfg = _config()
        probe = _faulting_probe(OperationalError("no connection to server", None, None))
        for i in range(FIRST_ATTEMPT_CAP):
            await rate_limit_registration(
                _request(cfg, factory, executor_id=f"burst-{i}", backend=SplitBackend(factory, probe))
            )

        with pytest.raises(HTTPException) as exc:
            await rate_limit_registration(
                _request(cfg, factory, executor_id="burst-over", backend=SplitBackend(factory, probe))
            )
        assert exc.value.status_code == 429
        assert exc.value.detail == "Too many registration attempts"
        # Named the binder: the strict tier is the one that is full. The denied
        # request holds the slot it consumed on that tier, which is the one
        # difference the shared counter brings and it only tightens.
        assert tiers_holding(engine, "reg_first") == {HOST: FIRST_ATTEMPT_CAP + 1}
        assert tiers_holding(engine, "reg_ip") == {}

    async def test_fault_logs_warning_naming_the_reason(self, store, caplog):
        cfg = _config()
        with caplog.at_level(logging.WARNING, logger="venya.server"):
            with pytest.raises(HTTPException):
                await rate_limit_registration(_request(cfg, store[1], backend="absent"))

        warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
        assert any("counter unavailable" in m for m in warnings), warnings
        # The reason must be identifiable: class and message, not a bare "failed".
        assert any("HTTPException" in m and "Backend not initialized" in m for m in warnings), warnings

    async def test_db_error_names_the_sqlalchemy_class(self, store, caplog):
        _engine, factory = store
        cfg = _config()
        with caplog.at_level(logging.WARNING, logger="venya.server"):
            await rate_limit_registration(
                _request(cfg, factory, probe_error=OperationalError("connection refused", None, None))
            )
        warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
        assert any("OperationalError" in m for m in warnings), warnings

    async def test_unanticipated_class_propagates_not_falls_open(self, store):
        """The ruled backstop: a class outside the named set must NOT reach the
        loose limit. It propagates (the request is refused), so the looser reading
        can never be earned by an unforeseen fault."""
        engine, factory = store
        cfg = _config()
        with pytest.raises(RuntimeError):
            await rate_limit_registration(_request(cfg, factory, probe_error=RuntimeError("unexpected")))

        # The backstop row exists because the global counter is taken before the
        # probe runs, exactly as before this change; what must NOT exist is any
        # per-IP or first-attempt row — the request never reached those tiers.
        assert [tier for tier, _, _ in counter_rows(engine)] == ["reg_global"]


class TestNormalCasesUnchanged:
    """Positive half: the readings that used to work still work, identically."""

    async def test_returning_executor_still_uses_the_per_ip_tier(self, store):
        engine, factory = store
        cfg = _config()
        await rate_limit_registration(_request(cfg, factory))

        assert tiers_holding(engine, "reg_ip") == {HOST: 1}
        assert tiers_holding(engine, "reg_first") == {}

    async def test_returning_executor_burst_beyond_first_attempt_cap_passes(self, store):
        """Paired negative of the denial cell above: the SAME burst with a
        working probe is accepted, because the returning-executor reading is
        the per-IP cap. Guards that site 2 did not tighten the normal case.

        Distinct executor_ids so the 2/min per-executor cap cannot be what
        makes this pass or fail."""
        engine, factory = store
        cfg = _config()
        for i in range(FIRST_ATTEMPT_CAP + 5):
            await rate_limit_registration(_request(cfg, factory, executor_id=f"ok-{i}"))
        assert tiers_holding(engine, "reg_first") == {}

    async def test_genuine_first_attempt_uses_the_first_attempt_tier(self, store):
        engine, factory = store
        cfg = _config()
        await rate_limit_registration(_first_request(cfg, factory))

        assert tiers_holding(engine, "reg_first") == {HOST: 1}

    async def test_genuine_first_attempt_denies_at_its_own_cap(self, store):
        engine, factory = store
        cfg = _config()
        for i in range(FIRST_ATTEMPT_CAP):
            await rate_limit_registration(_first_request(cfg, factory, executor_id=f"fa-{i}"))
        with pytest.raises(HTTPException) as exc:
            await rate_limit_registration(_first_request(cfg, factory, executor_id="fa-over"))
        assert exc.value.status_code == 429
        # Same binder as the fault case — which is the point: the fault now
        # behaves exactly like a genuine first attempt.
        assert tiers_holding(engine, "reg_first") == {HOST: FIRST_ATTEMPT_CAP + 1}
        assert tiers_holding(engine, "reg_ip") == {}

    async def test_executor_key_still_consumed_alongside_the_ip_key(self, store):
        """Both keys are still checked (dual-key AND) under the fault reading —
        tightening the source-address side must not drop the per-executor key."""
        engine, factory = store
        cfg = _config()
        await rate_limit_registration(
            _request(cfg, factory, executor_id="execZ", probe_error=OperationalError("down", None, None))
        )
        assert tiers_holding(engine, "reg_exec") == {"execZ": 1}

    async def test_no_executor_id_path_keeps_the_per_ip_tier(self, store):
        """Boundary of the fix: a request whose body carries no executor_id had no
        probe to fail, so it is NOT a fault case and must keep the per-IP
        reading (it reaches the same 400 the route gives it, through the tier the
        per-IP cap guards)."""
        engine, factory = store
        cfg = _config()
        await rate_limit_registration(registration_request(cfg, factory, host=HOST, body={}))

        assert tiers_holding(engine, "reg_ip") == {HOST: 1}
        assert tiers_holding(engine, "reg_first") == {}

    async def test_probe_success_does_not_warn(self, store, caplog):
        _engine, factory = store
        cfg = _config()
        with caplog.at_level(logging.WARNING, logger="venya.server"):
            await rate_limit_registration(_request(cfg, factory))
        assert not [r for r in caplog.records if r.levelno == logging.WARNING and "first-attempt" in r.getMessage()]
