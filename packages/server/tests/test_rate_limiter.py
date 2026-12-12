# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Tests for the sliding window rate limiter utility."""

import asyncio

import pytest
from fastapi import HTTPException
from server.rate_limit import rate_limit_registration
from server.utils.rate_limiter import SlidingWindowRateLimiter


class TestSlidingWindowRateLimiter:
    """Tests for SlidingWindowRateLimiter."""

    async def test_allows_within_limit(self):
        """Should allow requests within the limit."""
        limiter = SlidingWindowRateLimiter(max_requests=5, window_seconds=60)
        for i in range(5):
            allowed, retry = await limiter.check_and_consume(["test"])
            assert allowed is True
            assert retry == 0

    async def test_rejects_over_limit(self):
        """Should reject requests exceeding the limit."""
        limiter = SlidingWindowRateLimiter(max_requests=3, window_seconds=60)
        for i in range(3):
            allowed, _ = await limiter.check_and_consume(["test"])
            assert allowed is True
        allowed, retry = await limiter.check_and_consume(["test"])
        assert allowed is False
        assert retry > 0

    async def test_single_key(self):
        """Test single key check_and_consume."""
        limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=60)
        allowed, _ = await limiter.check_and_consume(["key1"])
        assert allowed is True
        allowed, _ = await limiter.check_and_consume(["key1"])
        assert allowed is True
        allowed, _ = await limiter.check_and_consume(["key1"])
        assert allowed is False

    async def test_independent_keys(self):
        """Test that different keys are tracked independently."""
        limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=60)
        await limiter.check_and_consume(["key1"])
        await limiter.check_and_consume(["key1"])
        allowed, _ = await limiter.check_and_consume(["key1"])
        assert allowed is False
        allowed, _ = await limiter.check_and_consume(["key2"])
        assert allowed is True

    async def test_atomic_multi_key_all_pass(self):
        """Test atomic check-and-consume: all keys pass."""
        limiter = SlidingWindowRateLimiter(max_requests=5, window_seconds=60)
        allowed, _ = await limiter.check_and_consume(["ip:1.2.3.4", "exec:foo"])
        assert allowed is True

    async def test_atomic_multi_key_one_fails(self):
        """Test atomic check-and-consume: one key fails, neither consumed."""
        limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=60)
        await limiter.check_and_consume(["ip:1.2.3.4"])
        await limiter.check_and_consume(["ip:1.2.3.4"])
        # ip:1.2.3.4 is now at limit
        # exec:bar is fresh
        allowed, retry = await limiter.check_and_consume(["ip:1.2.3.4", "exec:bar"])
        assert allowed is False
        assert retry > 0
        # exec:bar should NOT have been consumed (atomic)
        allowed, _ = await limiter.check_and_consume(["exec:bar"])
        assert allowed is True

    async def test_sliding_window_expiration(self):
        """Test that old requests expire after window."""
        limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=0.1)
        await limiter.check_and_consume(["test"])
        await limiter.check_and_consume(["test"])
        allowed, _ = await limiter.check_and_consume(["test"])
        assert allowed is False
        await asyncio.sleep(0.15)
        allowed, _ = await limiter.check_and_consume(["test"])
        assert allowed is True

    async def test_get_remaining(self):
        """Test get_remaining returns correct count."""
        limiter = SlidingWindowRateLimiter(max_requests=5, window_seconds=60)
        assert await limiter.get_remaining("test") == 5
        await limiter.check_and_consume(["test"])
        assert await limiter.get_remaining("test") == 4
        await limiter.check_and_consume(["test"])
        await limiter.check_and_consume(["test"])
        assert await limiter.get_remaining("test") == 2

    async def test_get_reset_time(self):
        """Test get_reset_time returns seconds until oldest expires."""
        limiter = SlidingWindowRateLimiter(max_requests=5, window_seconds=60)
        assert await limiter.get_reset_time("test") == 0
        await limiter.check_and_consume(["test"])
        reset = await limiter.get_reset_time("test")
        assert 0 < reset <= 61

    async def test_is_allowed(self):
        """Test convenience is_allowed method."""
        limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=60)
        allowed, _ = await limiter.is_allowed("test")
        assert allowed is True
        allowed, _ = await limiter.is_allowed("test")
        assert allowed is True
        allowed, _ = await limiter.is_allowed("test")
        assert allowed is False

    async def test_cleanup_expired(self):
        """Test cleanup removes expired entries."""
        limiter = SlidingWindowRateLimiter(max_requests=5, window_seconds=0.1)
        await limiter.check_and_consume(["key1"])
        await limiter.check_and_consume(["key2"])
        await limiter.check_and_consume(["key3"])
        await asyncio.sleep(0.15)
        removed = await limiter.cleanup_expired()
        assert removed == 3

    async def test_async_concurrency(self):
        """Test that the limiter is concurrency-safe under asyncio."""
        limiter = SlidingWindowRateLimiter(max_requests=100, window_seconds=60)
        results = []

        async def worker():
            for _ in range(10):
                allowed, _ = await limiter.check_and_consume(["shared"])
                results.append(allowed)

        await asyncio.gather(*[worker() for _ in range(10)])
        assert sum(1 for r in results if r) == 100
        assert sum(1 for r in results if not r) == 0

    async def test_retry_after_calculation(self):
        """Test that retry_after is reasonable."""
        limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=1)
        await limiter.check_and_consume(["test"])
        await asyncio.sleep(0.1)
        await limiter.check_and_consume(["test"])
        allowed, retry = await limiter.check_and_consume(["test"])
        assert allowed is False
        assert 0 < retry <= 2

    def test_validation_max_requests(self):
        """Test that max_requests < 1 raises ValueError."""
        with pytest.raises(ValueError):
            SlidingWindowRateLimiter(max_requests=0)

    def test_validation_window_seconds(self):
        """Test that window_seconds < 1 raises ValueError."""
        with pytest.raises(ValueError):
            SlidingWindowRateLimiter(max_requests=5, window_seconds=0)


class TestSlidingWindowRateLimiterIntegration:
    """Integration tests simulating real-world usage."""

    async def test_admin_token_generation_limit(self):
        """Simulate admin token generation rate limiting."""
        limiter = SlidingWindowRateLimiter(max_requests=10, window_seconds=60)
        # Admin generates 10 tokens
        for i in range(10):
            allowed, _ = await limiter.check_and_consume(["admin:admin1"])
            assert allowed is True, f"Token {i+1} should be allowed"
        # 11th should be blocked
        allowed, retry = await limiter.check_and_consume(["admin:admin1"])
        assert allowed is False
        assert retry > 0
        # Different admin should still work
        allowed, _ = await limiter.check_and_consume(["admin:admin2"])
        assert allowed is True

    async def test_registration_dual_key(self):
        """Simulate executor registration with dual-key limiting."""
        ip_limiter = SlidingWindowRateLimiter(max_requests=20, window_seconds=60)
        exec_limiter = SlidingWindowRateLimiter(max_requests=5, window_seconds=60)

        # Simulate 5 registrations from same IP for same executor
        for i in range(5):
            ip_ok, _ = await ip_limiter.check_and_consume(["reg_ip:203.0.113.1"])
            exec_ok, _ = await exec_limiter.check_and_consume(["reg_exec:executor1"])
            assert ip_ok is True
            assert exec_ok is True, f"Registration {i+1} should pass"

        # 6th registration for same executor should fail
        ip_ok, _ = await ip_limiter.check_and_consume(["reg_ip:203.0.113.1"])
        exec_ok, _ = await exec_limiter.check_and_consume(["reg_exec:executor1"])
        assert ip_ok is True
        assert exec_ok is False

        # Registration for different executor from same IP should work
        exec_ok, _ = await exec_limiter.check_and_consume(["reg_exec:executor2"])
        assert exec_ok is True

    async def test_first_registration_stricter_limit(self):
        """First registration uses stricter limit."""
        first_limiter = SlidingWindowRateLimiter(max_requests=3, window_seconds=60)
        SlidingWindowRateLimiter(max_requests=20, window_seconds=60)

        # First registration: stricter limit of 3
        for i in range(3):
            allowed, _ = await first_limiter.check_and_consume(["reg_ip:203.0.113.1"])
            assert allowed is True
        allowed, _ = await first_limiter.check_and_consume(["reg_ip:203.0.113.1"])
        assert allowed is False


class TestRateLimitRegistrationDep:
    """M-61 regression, now read off the shared counter.

    Before the fix both the ``reg_ip:`` and ``reg_exec:`` keys were checked
    against the IP limiter, so an executor rotating addresses was never
    throttled per-executor (the registration_attempts_per_minute cap only fed
    the response headers). Since #921 the counts live in ``rate_limit_failures``
    and each tier has its own name there, so these cells read the table instead
    of the limiter cache: the per-executor cap binds on its OWN tier, and a
    generous per-IP cap proves it is not the IP cap doing the work.
    """

    @pytest.fixture()
    def store(self):
        from tests.rate_limit_db import counter_store

        return counter_store()

    @staticmethod
    def _cfg(**overrides):
        from tests.rate_limit_db import config

        base = {
            "registration_global_per_minute": 100,  # generous: the backstop must not bind
            "registration_ip_per_minute": 1000,  # generous: per-IP must not bind
            "registration_attempts_per_minute": 2,  # tight: per-executor must bind
            "registration_first_attempt_per_minute": 3,
        }
        base.update(overrides)
        return config(**base)

    async def test_per_executor_cap_is_enforced(self, store):
        from tests.rate_limit_db import add_cert, registration_request, tiers_holding

        engine, factory = store
        cfg = self._cfg()
        add_cert(factory, "execA")  # a returning executor: the per-IP reading, not the first-attempt one
        # Two registrations (== the exec cap) pass; the third trips it -> 429.
        await rate_limit_registration(registration_request(cfg, factory))
        await rate_limit_registration(registration_request(cfg, factory))
        with pytest.raises(HTTPException) as exc:
            await rate_limit_registration(registration_request(cfg, factory))
        assert exc.value.status_code == 429
        # The denied request still holds the slot it consumed, as before.
        assert tiers_holding(engine, "reg_exec") == {"execA": 3}

    async def test_per_executor_is_scoped_not_per_ip(self, store):
        from tests.rate_limit_db import add_cert, registration_request

        _engine, factory = store
        cfg = self._cfg()
        for name in ("execA", "execB"):
            add_cert(factory, name)
        await rate_limit_registration(registration_request(cfg, factory, executor_id="execA"))
        await rate_limit_registration(registration_request(cfg, factory, executor_id="execA"))
        with pytest.raises(HTTPException):
            await rate_limit_registration(registration_request(cfg, factory, executor_id="execA"))
        # Same IP, fresh executor_id: NOT blocked by execA's exhausted cap.
        # (If the throttle were per-IP, this would also 429.)
        await rate_limit_registration(registration_request(cfg, factory, executor_id="execB"))

    async def test_global_backstop_is_enforced(self, store):
        """M-62 regression: the global backstop must accumulate.

        Before the fix the global limiter was instantiated fresh per request, so
        its counter never accumulated and the 429 branch was unreachable. On the
        shared counter the count is a row: 2 requests (== cap) pass, the 3rd from
        the same IP trips it -> 429, and the row names the backstop tier.
        Per-IP and per-exec caps are left generous so only the global binds.
        """
        from tests.rate_limit_db import add_cert, registration_request, tiers_holding

        engine, factory = store
        cfg = self._cfg(
            registration_global_per_minute=2,  # tight: the backstop must bind
            registration_ip_per_minute=1000,
            registration_attempts_per_minute=1000,
        )
        add_cert(factory, "execA")
        await rate_limit_registration(registration_request(cfg, factory))
        await rate_limit_registration(registration_request(cfg, factory))
        with pytest.raises(HTTPException) as exc:
            await rate_limit_registration(registration_request(cfg, factory))
        assert exc.value.status_code == 429
        assert exc.value.detail == "Server rate limit exceeded"
        assert tiers_holding(engine, "reg_global") == {"203.0.113.1": 3}

    async def test_first_attempt_per_ip_is_enforced(self, store):
        """M-63 regression: the first-attempt 3/min per-IP limit must accumulate.

        Per-IP and per-exec caps are left generous so ONLY the first-attempt tier
        binds: 3 first registrations from the same IP pass, the 4th trips it ->
        429. Negative control: a DIFFERENT IP is not blocked by the first IP's
        exhausted counter, which proves the identifier is the source address.
        """
        from tests.rate_limit_db import registration_request, tiers_holding

        engine, factory = store
        cfg = self._cfg(
            registration_first_attempt_per_minute=3,  # tight: first-attempt must bind
            registration_ip_per_minute=1000,
            registration_attempts_per_minute=1000,
        )
        # No cert rows: every probe reads as a genuine first attempt.
        for _ in range(3):
            await rate_limit_registration(registration_request(cfg, factory))
        with pytest.raises(HTTPException) as exc:
            await rate_limit_registration(registration_request(cfg, factory))
        assert exc.value.status_code == 429
        assert tiers_holding(engine, "reg_first") == {"203.0.113.1": 4}
        # Negative control: a fresh IP is NOT blocked by 203.0.113.1's counter.
        await rate_limit_registration(registration_request(cfg, factory, host="203.0.113.2"))
