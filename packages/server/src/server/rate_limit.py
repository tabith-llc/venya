# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Rate limit dependencies for executor registration endpoints.

Two stores, because the two tiers ask different questions. The admin token
tier counts in per-process memory with an atomic multi-key sliding window.
The registration tier counts on the SHARED database counter the auth,
break-glass and certificate-issuance tiers use, so its caps mean the same
thing on N core workers and survive a restart (ticket #921 H4).
"""

import logging
from datetime import UTC, datetime, timedelta

from core.engine.rate_limiter import RateLimitExceededError
from fastapi import HTTPException, Request, status
from sqlalchemy.exc import SQLAlchemyError

from .middleware.rate_limit import increment_shared_clock_counter
from .utils.rate_limiter import SlidingWindowRateLimiter

logger = logging.getLogger("venya.server")


_LIMITERS: dict[str, SlidingWindowRateLimiter] = {}

# The registration tier's window. Every one of its four limits was a 60-second
# window under the sliding-window limiter, and a 60 s timedelta is the same
# value as the middleware's one-minute bucket, so the shared counter buckets it
# exactly the way the auth tier is bucketed.
_REGISTRATION_WINDOW = timedelta(minutes=1)

# The registration tiers' names in ``rate_limit_failures.endpoint_type``, a
# String(16) column — short, and distinct from the middleware's own tier names
# so the two never share a counter row.
_REG_GLOBAL = "reg_global"
_REG_IP = "reg_ip"
_REG_FIRST = "reg_first"
_REG_EXEC = "reg_exec"


def _get_limiter(config, limit_name: str) -> SlidingWindowRateLimiter | None:
    """Get or create a rate limiter from config."""
    cfg = getattr(config, limit_name, None)
    if cfg is None:
        return None
    key = f"limiter_{limit_name}"
    if key not in _LIMITERS:
        _LIMITERS[key] = SlidingWindowRateLimiter(
            max_requests=cfg,
            window_seconds=60,
        )
    return _LIMITERS[key]


async def rate_limit_admin_token_gen(request: Request) -> None:
    """Rate limit token generation per admin user.

    Checks admin session identity and enforces per-user limit.
    Attaches rate limit info to request.state for header middleware.
    """
    config = getattr(request.app.state, "config", None)
    if config is None or not config.executor_enrollment.enabled:
        return

    caller = getattr(request.state, "auth_user", {})
    admin_user_id = caller.get("user_id", None)
    if not admin_user_id:
        return

    limiter = _get_limiter(config.executor_enrollment, "token_generation_per_minute")
    if limiter is None:
        return

    key = f"admin:{admin_user_id}"
    allowed, retry_after = await limiter.check_and_consume([key])

    remaining = await limiter.get_remaining(key)
    reset_time = await limiter.get_reset_time(key)

    request.state.rate_limit_info = {  # type: ignore[attr-defined]
        "limit": config.executor_enrollment.token_generation_per_minute,
        "remaining": remaining,
        "reset": int(datetime.now(UTC).timestamp()) + reset_time,
    }

    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many token generation attempts",
            headers={"Retry-After": str(retry_after)},
        )


async def rate_limit_registration(request: Request) -> None:
    """Rate limit executor registration on the SHARED counter.

    Four limits with the semantics they had: a global backstop, a per-IP cap, a
    per-executor cap, and a stricter cap for a first registration. What changed
    is the store. Each limit is one UPSERT against ``rate_limit_failures``
    through the statement the auth, break-glass and certificate-issuance tiers
    already use (``middleware.rate_limit.increment_shared_clock_counter``), so N
    core workers over one database add up to ONE counter and a restart does not
    clear it — the per-process sliding-window shape enforced ``limit x workers``
    and forgot everything on every boot (ticket #921 H4).

    Two consequences of the shared store, both the ones those tiers already
    carry: the window is the DATABASE's fixed window rather than a per-process
    sliding one, so a burst at a boundary allows up to 2x the limit; and a
    counter the database cannot serve is a refusal, never a loosening.

    Attaches rate limit info to request.state for header middleware.
    """
    config = getattr(request.app.state, "config", None)
    if config is None or not config.executor_enrollment.enabled:
        return

    enrollment = config.executor_enrollment
    client_ip = request.client.host if request.client else "unknown"

    # Try to extract executor_id from request body for dual-keying
    executor_id = None
    try:
        body = await request.json()
        executor_id = body.get("executor_id")
    except Exception:  # nosec B110 — best-effort JSON parse, None falls through  # noqa: S110
        pass

    global_limit = getattr(enrollment, "registration_global_per_minute", None)
    ip_limit = getattr(enrollment, "registration_ip_per_minute", None)
    first_attempt_limit = getattr(enrollment, "registration_first_attempt_per_minute", None)
    exec_limit = getattr(enrollment, "registration_attempts_per_minute", None)

    # The counter store for this request. One session, closed on every path:
    # the dispatch-side contract the middleware's `finally: db.close()` states,
    # because an uncommitted counter never enforces anything.
    from .dependencies import get_backend

    try:
        backend = get_backend(request)
    except HTTPException as exc:
        # No store means no limit to enforce. Refuse rather than fall back to a
        # per-process tier: N workers would multiply it and a restart would
        # clear it, which is the shape this tier is moving off. The middleware
        # answers a missing backend with the same 503.
        logger.warning("Registration rate-limit counter unavailable (%s: %s)", type(exc).__name__, exc.detail)
        raise
    db = backend.get_session()

    def _count(identifier: str, endpoint_type: str) -> tuple[int, int]:
        """One tier's counter row, or the refusal that replaces a missing store.

        A counter the database will not write is not a licence to admit the
        request, and it is not a reason to fall back to per-process memory: N
        workers would multiply that and a restart would clear it.
        """
        try:
            return increment_shared_clock_counter(db, identifier, endpoint_type, _REGISTRATION_WINDOW)
        except SQLAlchemyError as exc:
            logger.warning("Registration counter unavailable (%s) — refusing the request", type(exc).__name__)
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Rate limit counter unavailable",
            ) from exc

    try:
        # Global emergency backstop first, keyed per source IP. M-62's fault —
        # an inline limiter recreated per request, so the counter never
        # accumulated and the 429 was unreachable — cannot recur: the count
        # lives in the table, not in this process.
        if global_limit is not None:
            count, retry_after = _count(client_ip, _REG_GLOBAL)
            if count > global_limit:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Server rate limit exceeded",
                    headers={"Retry-After": str(retry_after)},
                )

        # Determine which per-IP cap applies (stricter for a first registration).
        #
        # #442 site 2: the fault case selects the STRICTER reading, not the
        # looser one. Inside the probe block `is_first` starts True and only a
        # probe that COMPLETES is allowed to move it to False — so "we could not
        # tell" is treated as "first attempt", and the tight first-attempt cap
        # holds the source-IP key. The default OUTSIDE the block stays False,
        # deliberately: a request with no executor_id never had a probe that
        # could fail, and this rule changes the FAULT case only. That path keeps
        # its per-IP behavior unchanged. An unanticipated exception class
        # propagates (the request is refused with a 500), which is still the
        # stricter side — no code path grants the loose limit on uncertainty.
        is_first = False
        if executor_id and ip_limit is not None:
            # No answer yet, so no loosening yet: strict until the lookup completes.
            is_first = True
            try:
                # Its OWN session, and not the counter session above: a faulted
                # probe is a tolerated condition — the stricter reading below is
                # the answer — and a tolerated fault must not leave the counter
                # session in a failed transaction, which would turn it into a
                # refusal of the whole request.
                probe_db = backend.get_session()
                try:
                    from core.iam.models import ExecutorCert

                    cert = probe_db.query(ExecutorCert).filter(ExecutorCert.executor_id == executor_id).first()
                    # The one assignment that may loosen: evidence that a cert exists.
                    is_first = cert is None
                finally:
                    probe_db.close()
            except (
                HTTPException,
                ImportError,
                AttributeError,
                TypeError,
                SQLAlchemyError,
            ) as exc:  # named classes only — no blanket swallow, and never silent
                logger.warning(
                    "First-registration probe failed (%s: %s) — applying the stricter first-attempt limiter",
                    type(exc).__name__,
                    getattr(exc, "detail", None) or str(exc) or "no message",
                )
                is_first = True

        # Each limit is its own counter row: the tier names the row, the source
        # address or the executor id is the identifier. Both per-IP and
        # per-executor caps still apply (AND logic) — M-61's fault, checking the
        # executor key against the IP limiter's cap so an executor rotating
        # addresses registered without bound, cannot recur, because each tier
        # now counts under its own name in the table. A request denied by one
        # tier still holds the slot it consumed on the tiers that passed (at
        # most one per denied request): fail-safe, it only ever tightens.
        tiers: list[tuple[str, str, int]] = []
        if is_first and first_attempt_limit is not None:
            tiers.append((_REG_FIRST, client_ip, first_attempt_limit))
        elif ip_limit is not None:
            tiers.append((_REG_IP, client_ip, ip_limit))
        if executor_id and exec_limit is not None:
            tiers.append((_REG_EXEC, executor_id, exec_limit))

        allowed = True
        retry_after = 0
        # (remaining, retry_seconds, limit) per tier actually consulted, for the
        # response headers below.
        consulted: list[tuple[int, int, int]] = []
        for endpoint_type, identifier, limit in tiers:
            count, tier_retry_after = _count(identifier, endpoint_type)
            consulted.append((max(0, limit - count), tier_retry_after, limit))
            if count > limit:
                allowed = False
                retry_after = tier_retry_after
                break

        # Headers reflect the tightest (smallest remaining) of the consulted limits.
        if consulted:
            tight_remaining, tight_reset, tight_limit = min(consulted, key=lambda item: item[0])
        else:
            tight_remaining, tight_reset, tight_limit = 0, 0, 0

        request.state.rate_limit_info = {  # type: ignore[attr-defined]
            "limit": tight_limit,
            "remaining": max(0, tight_remaining),
            "reset": int(datetime.now(UTC).timestamp()) + tight_reset,
        }

        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many registration attempts",
                headers={"Retry-After": str(retry_after)},
            )
    finally:
        db.close()


def lockout_http_exception(exc: RateLimitExceededError) -> HTTPException:
    """HTTP 429 + Retry-After for a core account lockout (ticket #421).

    Mirrors this module's existing 429 shape (str Retry-After header);
    the value is the limiter's own seconds-until-unlock carried on the
    error. A raise without a value falls back to 1 second — the client
    re-derives the real window on its next attempt via check().
    """
    retry_after = max(1, int(exc.retry_after_seconds)) if exc.retry_after_seconds else 1
    return HTTPException(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        detail=str(exc),
        headers={"Retry-After": str(retry_after)},
    )
