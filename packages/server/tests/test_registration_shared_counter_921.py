# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#921 H4 — the registration tier counts on the SHARED counter, both arms.

The tier used to count in per-process memory (`server/rate_limit.py`'s
`_LIMITERS` cache of `SlidingWindowRateLimiter` instances). Two consequences
followed, and they are the two this file is about:

* with N core workers over one database the effective cap was **N x the
  configured limit**, because each worker counted its own traffic;
* a restart **cleared every counter**, so the cap reset on every boot.

Both are now closed by the store: each limit is one UPSERT against
`rate_limit_failures` through the statement the auth, break-glass and
certificate-issuance tiers already use, and the window key comes from the
database clock inside that statement.

The paired shape root §2 asks for, stated plainly so a reader can check it:

* NEGATIVE — a request that drives a tier past its cap is refused with 429, and
  the row names the tier and the count that tripped it;
* the PAIR — the same challenge shape under the cap proceeds, so a too-broad
  guard cannot pass by refusing everything;
* the SHARED-STORE property — two independent backends over one store (the
  shape of two worker processes) accumulate into ONE counter, so exhausting the
  cap through one blocks the other.

A cell that would have passed under per-process memory is not a negative of the
old shape, which is why the cross-backend cell drives the cap through TWO
backends and reads the table between them.
"""

from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from server import rate_limit as rl
from server.rate_limit import rate_limit_registration
from sqlalchemy.exc import OperationalError

from tests.rate_limit_db import add_cert, config, counter_rows, counter_store, registration_request, tiers_holding

HOST = "203.0.113.9"
EXEC = "exec-shared"


@pytest.fixture()
def store():
    """A fresh counter store for one cell."""
    return counter_store()


def _cfg(**overrides):
    """Caps chosen so exactly one tier binds per cell."""
    base = {
        "registration_global_per_minute": 100,
        "registration_ip_per_minute": 1000,
        "registration_first_attempt_per_minute": 3,
        "registration_attempts_per_minute": 2,
    }
    base.update(overrides)
    return config(**base)


class TestOverCapRefusalAndItsPair:
    """The negative, and the shape that must NOT be refused."""

    async def test_driving_the_per_executor_cap_past_its_limit_is_refused(self, store):
        engine, factory = store
        cfg = _cfg()
        add_cert(factory, EXEC)  # a returning executor: the per-IP reading, not the first-attempt one

        await rate_limit_registration(registration_request(cfg, factory, executor_id=EXEC, host=HOST))
        await rate_limit_registration(registration_request(cfg, factory, executor_id=EXEC, host=HOST))
        with pytest.raises(HTTPException) as exc:
            await rate_limit_registration(registration_request(cfg, factory, executor_id=EXEC, host=HOST))

        assert exc.value.status_code == 429
        assert exc.value.detail == "Too many registration attempts"
        assert exc.value.headers["Retry-After"].isdigit(), "every 429 carries a delta-seconds Retry-After"
        # The row names the tier and the count that tripped it: the cap is 2, the
        # third request is the one refused, and it holds the slot it consumed.
        assert tiers_holding(engine, "reg_exec") == {EXEC: 3}

    async def test_the_same_shape_under_the_cap_proceeds(self, store):
        """The pair: identical calls, one fewer than the cap. A guard that
        refused everything would pass the cell above and fail this one."""
        engine, factory = store
        cfg = _cfg()
        add_cert(factory, EXEC)

        await rate_limit_registration(registration_request(cfg, factory, executor_id=EXEC, host=HOST))
        await rate_limit_registration(registration_request(cfg, factory, executor_id=EXEC, host=HOST))

        assert tiers_holding(engine, "reg_exec") == {EXEC: 2}
        assert "reg_ip" in {tier for tier, _, _ in counter_rows(engine)}

    async def test_the_global_backstop_refuses_and_names_its_own_tier(self, store):
        engine, factory = store
        cfg = _cfg(registration_global_per_minute=2, registration_attempts_per_minute=1000)
        add_cert(factory, EXEC)

        await rate_limit_registration(registration_request(cfg, factory, executor_id=EXEC, host=HOST))
        await rate_limit_registration(registration_request(cfg, factory, executor_id=EXEC, host=HOST))
        with pytest.raises(HTTPException) as exc:
            await rate_limit_registration(registration_request(cfg, factory, executor_id=EXEC, host=HOST))

        assert exc.value.status_code == 429
        assert exc.value.detail == "Server rate limit exceeded"
        assert tiers_holding(engine, "reg_global") == {HOST: 3}

    async def test_the_four_tiers_are_four_rows_not_one_bucket(self, store):
        """A shared store must not become a shared BUCKET: each limit keeps its
        own counter row, so one tier filling cannot starve or mask another."""
        engine, factory = store
        cfg = _cfg(registration_global_per_minute=100, registration_first_attempt_per_minute=3)

        # One genuine first attempt: the source-address tier is the first-attempt
        # one, and the executor tier counts alongside it.
        await rate_limit_registration(registration_request(cfg, factory, executor_id=EXEC, host=HOST))

        tiers = {tier: identifier for tier, identifier, _ in counter_rows(engine)}
        assert tiers == {
            "reg_global": HOST,
            "reg_first": HOST,
            "reg_exec": EXEC,
        }, "the per-IP tier must not appear on a first attempt, and no two tiers may share a row"


class TestSharedAcrossInstances:
    """The property the old shape could not have: one counter, many workers."""

    async def test_two_backends_over_one_store_accumulate_one_counter(self, store):
        """Two independent backends — the shape of two core workers — driving one
        executor. The cap is 2, so the third attempt is refused no matter which
        backend carries it, and the table holds ONE row for the tier.

        Under per-process memory this cell could not pass: each backend would
        have counted its own two attempts and neither would have reached the cap.
        """
        engine, factory = store
        cfg = _cfg()
        add_cert(factory, EXEC)
        backend_a = SimpleNamespace(get_session=factory)
        backend_b = SimpleNamespace(get_session=factory)

        await rate_limit_registration(
            registration_request(cfg, factory, executor_id=EXEC, host=HOST, backend=backend_a)
        )
        await rate_limit_registration(
            registration_request(cfg, factory, executor_id=EXEC, host=HOST, backend=backend_b)
        )
        # One counter, two workers: the row reads 2 after one attempt each.
        assert tiers_holding(engine, "reg_exec") == {EXEC: 2}

        with pytest.raises(HTTPException) as exc:
            await rate_limit_registration(
                registration_request(cfg, factory, executor_id=EXEC, host=HOST, backend=backend_a)
            )
        assert exc.value.status_code == 429
        # The refusal lands on the OTHER worker's next attempt too.
        with pytest.raises(HTTPException):
            await rate_limit_registration(
                registration_request(cfg, factory, executor_id=EXEC, host=HOST, backend=backend_b)
            )
        assert tiers_holding(engine, "reg_exec") == {EXEC: 4}

    async def test_the_registration_tier_holds_no_per_process_state(self, store):
        """The old defect had a home: `server.rate_limit._LIMITERS`. After this
        change the registration tier writes nothing there, so a process that
        restarts starts with no counters of its own to forget — the counts are
        rows, and rows outlive the process that wrote them."""
        engine, factory = store
        cfg = _cfg(registration_attempts_per_minute=1000)
        add_cert(factory, EXEC)
        # Snapshot, not an emptiness claim: another seat's cells in this session
        # may have built an admin-tier limiter, and that is not this tier's doing.
        before = dict(rl._LIMITERS)

        for _ in range(3):
            await rate_limit_registration(registration_request(cfg, factory, executor_id=EXEC, host=HOST))

        assert rl._LIMITERS == before, "the registration tier must not build a per-process limiter"
        # And the counts survive the sessions that wrote them: a fresh session,
        # the shape of the next request or the next process, reads them back.
        assert tiers_holding(engine, "reg_exec") == {EXEC: 3}

    async def test_a_counter_the_database_will_not_write_refuses_the_request(self, store):
        """Fail closed, and say why. A store that raises is not a licence to
        admit the request and not a reason to fall back to per-process memory."""
        engine, factory = store
        cfg = _cfg()
        add_cert(factory, EXEC)

        class BrokenBackend:
            def get_session(self):
                session = factory()
                session.execute = lambda *a, **k: (_ for _ in ()).throw(
                    OperationalError("connection refused", None, None)
                )
                return session

        with pytest.raises(HTTPException) as exc:
            await rate_limit_registration(
                registration_request(cfg, factory, executor_id=EXEC, host=HOST, backend=BrokenBackend())
            )
        assert exc.value.status_code == 503
        assert counter_rows(engine) == [], "a refused request leaves no counter behind"
