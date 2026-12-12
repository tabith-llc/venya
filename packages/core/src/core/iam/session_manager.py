# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Session lifecycle + token rotation.

Two-tier token system:
- Session: 15 minutes idle (sliding window), max 4 hours hard cap
- Access token: 5 minutes, transparently refreshed within active session
"""

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from sqlalchemy import or_
from sqlalchemy.orm import Session

from core.utils.entropy import get_secure_token

from .models import Session as SessionModel
from .models import User
from .token_hash import hash_token


class SessionError(Exception):
    """Session error."""


class UserNotActiveError(SessionError):
    """Raised when a session is requested for a user that is not 'active'.

    Single enforcement point for the login status gate (ticket
    sec-unauth-webauthn-registration-takeover): disabled / pending_enrollment /
    unknown users cannot be issued a session. Subclasses SessionError so any
    pre-existing `except SessionError` still catches it.
    """

    def __init__(self, user_id: str, status: str | None) -> None:
        self.user_id = user_id
        self.status = status
        super().__init__(f"User '{user_id}' is not active (status={status!r})")


def is_user_active(user: User | None) -> bool:
    """Central predicate: may this user hold a live session?

    Single semantic source for the 'active' status gate (pattern: central
    check, distributed callers — cf. server/revocation.py for executors).
    Consumers: ``create_session`` (issuance gate, ticket
    sec-unauth-webauthn-registration-takeover) and the server auth middleware
    ``_validate_token`` (surviving-session gate, ticket
    sec-auth-elevation-authz-hardening #9 — a disabled user's EXISTING
    sessions die on the next request, not at idle expiry). A second
    status-literal comparison anywhere is a divergence bug.
    """
    return user is not None and user.status == "active"


# Default clock skew tolerance for core-side checks
_DEFAULT_CLOCK_SKEW_SECONDS = 60


def normalize_session_datetimes(session: SessionModel) -> None:
    """Stamp aware UTC onto a session row's naive datetimes, in place.

    SQLite has no timestamptz — the model's ``timezone=True`` is a PG-only
    storage flag — so a row read back from SQLite carries NAIVE ``created_at``
    / ``expires_at`` while every gate in this class builds an aware ``now``.
    Two things follow from comparing the two (ticket #911):

    * the comparison raises ``TypeError: can't compare offset-naive and
      offset-aware datetimes``, which on a request path surfaces as a 500 at
      the session gate — and it is not one gate but four, so the normalization
      lives here once and every gate calls it rather than each carrying its
      own copy (root §13: all datetimes are offset-aware UTC);
    * ``.timestamp()`` on a naive value silently assumes the HOST's local zone,
      so a middleware that stamps an ``exp`` claim from the row reads the wrong
      instant on any machine not set to UTC.

    Naive is read as UTC, matching the model's own default stamp and the
    bearer-tier gate's ``replace()`` precedent. PostgreSQL rows read back aware
    and never enter the branch, so no admission decision changes on either
    face. In place, because later readers of the SAME row object (the
    middleware's extend check and exp stamp) must see the same instant.
    """
    for attr in ("created_at", "expires_at"):
        value = getattr(session, attr)
        if value is not None and value.tzinfo is None:
            setattr(session, attr, value.replace(tzinfo=UTC))


@dataclass
class SessionConfig:
    """Session configuration.

    Attributes:
        session_timeout: Idle timeout before session expires (default 15 min).
        access_token_ttl: Per-token lifetime (default 5 min).
        max_session_duration: Hard cap on any single session (default 4 hours).
        clock_skew_tolerance_seconds: Clock skew tolerance for expiration checks.
    """

    session_timeout: timedelta = field(default_factory=lambda: timedelta(minutes=15))
    access_token_ttl: timedelta = field(default_factory=lambda: timedelta(minutes=5))
    max_session_duration: timedelta = field(default_factory=lambda: timedelta(hours=4))
    clock_skew_tolerance_seconds: int = field(default=_DEFAULT_CLOCK_SKEW_SECONDS)


@dataclass
class AccessToken:
    """An access token for API calls.

    Attributes:
        token: The JWT-like access token string.
        user_id: The user this token is for.
        roles: The user's role IDs.
        expires_at: Token expiration time.
        jti: Token ID for tracking/revocation.
    """

    token: str
    user_id: str
    roles: list[str] = field(default_factory=list)
    expires_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    jti: str = field(default_factory=lambda: uuid.uuid4().hex)


class SessionManager:
    """Manages user sessions and access tokens.

    Session auto-extend with hard cap:
    - Idle timeout: 15 min (configurable)
    - Max duration: 4 hours (configurable, hard cap)
    - Access token TTL: 5 min (configurable)
    """

    def __init__(self, db: Session, config: SessionConfig | None = None) -> None:
        self.db = db
        self.config = config or SessionConfig()

    def create_session(self, user_id: str, roles: list[str] | None = None) -> tuple[SessionModel, AccessToken]:
        """Create a new session and access token.

        Args:
            user_id: The user ID.
            roles: Optional list of role IDs for the token payload.

        Returns:
            Tuple of (Session, AccessToken).

        Raises:
            UserNotActiveError: If the user row is missing or its status is not
                'active' — disabled / pending_enrollment users cannot be issued
                a session (ticket sec-unauth-webauthn-registration-takeover).
        """
        # Status gate: no session for a non-active user. Single choke point —
        # every login path (webauthn, browser) issues through here. The enroll
        # path sets status='active' and calls create_session in the SAME
        # transaction; SQLAlchemy autoflush makes that pending UPDATE visible
        # to this SELECT (ordering pinned by test in test_auth_status_gate.py).
        user = self.db.query(User).filter(User.user_id == user_id).first()
        if not is_user_active(user):
            raise UserNotActiveError(user_id, None if user is None else user.status)

        now = datetime.now(UTC)
        expires_at = now + self.config.session_timeout

        # Create access token first
        access_token = AccessToken(
            token=get_secure_token(32),
            user_id=user_id,
            roles=roles or [],
            expires_at=now + self.config.access_token_ttl,
        )

        session = SessionModel(
            user_id=user_id,
            expires_at=expires_at,
            access_token_jti=access_token.jti,
            # #920 H3: store the HASH, never the bearer. The plaintext lives only
            # in the returned AccessToken and crosses the wire once; the DB row
            # carries sha256 so a database read yields nothing admissible.
            token_hash=hash_token(access_token.token),
            # #342: persist the advertised bearer life so validation can
            # enforce it (the dataclass alone was invisible to the middleware).
            access_token_expires_at=access_token.expires_at,
        )
        self.db.add(session)
        self.db.flush()

        return session, access_token

    def validate_session(self, session_id: int) -> bool:
        """Check if a session is still active.

        Returns:
            True if the session is active (not idle-expired and not exceeded max duration).
        """
        session = self.db.query(SessionModel).filter(SessionModel.id == session_id).first()
        if session is None:
            return False

        # #911: the SQLite naive face, normalized before the aware comparisons below.
        normalize_session_datetimes(session)

        now = datetime.now(UTC)
        now_minus_tolerance = now - timedelta(seconds=self.config.clock_skew_tolerance_seconds)

        # Check hard cap using stored created_at (not derived from expires_at)
        if session.created_at + self.config.max_session_duration < now:
            return False

        # Check idle timeout
        return session.expires_at >= now_minus_tolerance

    def extend_session(self, session_id: int) -> bool:
        """Extend a session's idle timeout.

        Returns:
            True if extended, False if hard cap reached.
        """
        session = self.db.query(SessionModel).filter(SessionModel.id == session_id).first()
        if session is None:
            return False

        # #911: the SQLite naive face, normalized before the aware cap comparison below.
        normalize_session_datetimes(session)

        now = datetime.now(UTC)

        # Check hard cap using stored created_at
        if session.created_at + self.config.max_session_duration < now:
            return False

        # Extend idle timeout
        session.expires_at = now + self.config.session_timeout
        self.db.flush()
        return True

    def check_refresh_window(self, session: SessionModel) -> bool:
        """Refresh gate: HARD CAP only (mcp-refresh-path-unreachable Option A,
        user ruling 2026-09-20).

        Idle-expired sessions remain refreshable until ``created_at +
        max_session_duration``; past that, refresh dies and re-auth (FIDO2) is
        required. Deliberate ruled trade-off: revival widens the stolen-token
        renewal window from idle-timeout to hard-cap; the token rotation in
        ``refresh_token`` (old token invalidated on success) keeps a theft race
        detectable. The middleware's ``check_expiry`` (idle + hard cap) stays
        UNCHANGED — API calls from idle-expired sessions still 401, and that
        401 is what triggers the client refresh path.
        """
        # #911: the SQLite naive face, normalized before the aware cap comparison below.
        normalize_session_datetimes(session)
        return session.created_at + self.config.max_session_duration >= datetime.now(UTC)

    def refresh_token(self, access_token: str) -> AccessToken | None:
        """Refresh an access token within the hard-cap window.

        Idle-expired sessions are revived (Option A ruling 2026-09-20 — the
        former validate_session gate made every refresh of an idle-expired
        session fail: the mcp-refresh-path-unreachable dead-path root cause).

        Status gate (auth-refresh-missing-active-user-gate #524): after the
        hard-cap window and BEFORE any extension, the session's user must
        satisfy ``is_user_active`` — the single semantic source, the same
        predicate ``create_session`` applies at issuance and the bearer
        middleware applies per request. A disabled / pending / missing user
        gets NO new token and NO session extension: refresh raises
        ``UserNotActiveError`` (a ``SessionError`` subclass — pre-existing
        ``except SessionError`` callers still catch it). Placement here is
        deliberate: BOTH refresh planes call this one helper — the bearer
        route (server ``auth_refresh``) and the cookie-plane twin (server
        ``browser_refresh``) — so one gate covers both, and any future
        refresh caller inherits it instead of re-opening the hole.

        Args:
            access_token: The current access token string.

        Returns:
            New AccessToken if successful, None if unknown token or the
            session is past max_session_duration (re-auth required).

        Raises:
            UserNotActiveError: If the session's user is missing or its
                status is not active (the refresh status gate).
        """
        # Find session by access token (#920 H3: match the hash of the presented
        # bearer; the stored column is sha256, never the token itself).
        old_hash = hash_token(access_token)
        session = self.db.query(SessionModel).filter(SessionModel.token_hash == old_hash).first()
        if session is None:
            return None

        if not self.check_refresh_window(session):
            return None

        # #524 refresh status gate: hard-cap window alone must not let a
        # disabled account keep minting tokens to the cap. Same predicate as
        # create_session and the middleware — no second status literal.
        if not is_user_active(session.user):
            raise UserNotActiveError(
                session.user_id,
                None if session.user is None else session.user.status,
            )

        # Create new access token
        new_token = AccessToken(
            token=get_secure_token(32),
            user_id=session.user_id,
            expires_at=datetime.now(UTC) + self.config.access_token_ttl,
        )
        new_hash = hash_token(new_token.token)

        # #920 H6: claim the rotation with the house shape — an atomic UPDATE
        # whose WHERE carries the OLD token's hash, with a rowcount check
        # (elevation_tokens.used / enrollment_tokens.state, named in
        # models.py's ElevationChallenge docstring; the claim at
        # server auth_elevation.py is the same shape). Find-by-token →
        # rotate is not atomic: two concurrent refreshes carrying the SAME
        # old token both read the row, both mint, and the last flush wins —
        # the first client is handed a token the second overwrote, and the
        # stolen-token detection the ruled design relies on (this module's
        # check_refresh_window docstring) stops working exactly where it
        # matters. With the claim, exactly one refresh matches, mints and
        # extends; the other sees rowcount 0, mints NOTHING, and its client's
        # next 401 leads to re-auth — the detection stays reliable.
        claimed = (
            self.db.query(SessionModel)
            .filter(
                SessionModel.id == session.id,
                SessionModel.token_hash == old_hash,
            )
            .update(
                {
                    "token_hash": new_hash,
                    "access_token_jti": new_token.jti,
                    "access_token_expires_at": new_token.expires_at,
                },
                synchronize_session=False,
            )
        )
        if claimed != 1:
            # A concurrent refresh carrying the same old token claimed it
            # first: this client's token would be dead on arrival. Refuse —
            # the winner's token is the live one.
            return None

        # The winner's in-memory row carries what the claim persisted, so a
        # caller holding the object sees the live shape. #342: refresh
        # rotates the persisted bearer expiry with the token. The loser
        # touched nothing — no rotation, no extension, nothing minted.
        session.token_hash = new_hash
        session.access_token_jti = new_token.jti
        session.access_token_expires_at = new_token.expires_at
        self.db.flush()

        # Extend session — the winner only.
        self.extend_session(session.id)

        return new_token

    def revoke_session(self, session_id: int) -> bool:
        """Revoke a session.

        #527 (elevation-not-session-bound): also deletes UNCONSUMED
        elevation tokens bound to this session — logout must end every
        credential the session earned, and deleting the rows closes the
        window instead of shrinking it (a consumer sees rowcount 0 and
        refuses; there is no state check that could race a stale row).
        Legacy NULL-session rows (pre-#527) are not bound to any session
        and stay governed by their own user+expiry+used checks.

        Returns:
            True if revoked, False if not found.
        """
        session = self.db.query(SessionModel).filter(SessionModel.id == session_id).first()
        if session is None:
            return False

        from .models import ElevationToken

        self.db.query(ElevationToken).filter(ElevationToken.session_id == session_id).delete(synchronize_session=False)

        self.db.delete(session)
        self.db.flush()
        return True

    def cleanup_expired(self) -> int:
        """Remove dead sessions — the same two legs as the live server sweep.

        NOTE (session-cleanup-skips-hard-cap-sessions #529): the sweep that
        actually runs in production is ``server.maintenance.
        cleanup_expired_sessions`` (called by ``run_maintenance`` from the
        app's periodic loop); this core method currently has NO production
        callers. It used to carry two bugs: the same missing hard-cap leg
        (an actively-refreshed row past ``created_at +
        max_session_duration`` was never seen), AND an idle leg that fired
        at mere ``expires_at`` past — deleting idle-expired rows that are
        still refreshable inside the cap, which the ruled refresh design
        (mcp-refresh-path-unreachable Option A) treats as LIVE. Whichever
        future caller wires this method up must not resurrect either bug.

        Predicate (mirrors the maintenance sweep, tolerance on the
        keep-live side):
          idle leg  — expires_at older than the cap minus one idle window,
                      i.e. idle-dead so long that the cap is certainly
                      blown (conservative, as the original intent was);
          cap leg   — created_at past max_session_duration + tolerance,
                      mirroring check_refresh_window's refusal exactly.

        Returns:
            Number of sessions removed.
        """
        now = datetime.now(UTC)
        tolerance = timedelta(seconds=self.config.clock_skew_tolerance_seconds)
        idle_threshold = now - self.config.max_session_duration + self.config.session_timeout - tolerance
        cap_dead = now - self.config.max_session_duration - tolerance
        expired = (
            self.db.query(SessionModel)
            .filter(
                or_(
                    SessionModel.expires_at < idle_threshold,
                    SessionModel.created_at < cap_dead,
                ),
            )
            .delete(synchronize_session=False)
        )
        self.db.flush()
        return expired

    def check_expiry(self, session: SessionModel) -> bool:
        """Check if a session has expired.

        Returns:
            False if session has expired (requires re-auth), True if still active.
        """
        # #911: the SQLite naive face, normalized in place before the aware
        # comparisons below — one shared helper, because the same comparison in
        # the other three gates of this class needs the same normalization.
        normalize_session_datetimes(session)

        now = datetime.now(UTC)
        now_minus_tolerance = now - timedelta(seconds=self.config.clock_skew_tolerance_seconds)

        # Hard cap check using stored created_at
        if session.created_at + self.config.max_session_duration < now:
            return False

        # Idle timeout check
        return session.expires_at >= now_minus_tolerance
