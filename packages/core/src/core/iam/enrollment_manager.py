# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Enrollment tokens for user onboarding.

Handles enrollment token lifecycle:
1. Admin creates token for a user (Phase 1)
2. User presents token to start enrollment (Phase 2)
3. Token transitions through state machine: created → in_progress → completed
4. Admin can revoke or issue new tokens (Phase 7)
5. Re-enrollment flow (Phase 6)
"""

import hashlib
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from sqlalchemy import text
from sqlalchemy.orm import Session

from core.utils.entropy import get_secure_token

from .models import EnrollmentToken, ExecutorEnrollmentToken, User

# Default clock skew tolerance for core-side checks
_DEFAULT_CLOCK_SKEW_SECONDS = 60


class EnrollmentError(Exception):
    """Enrollment error."""


@dataclass
class EnrollmentConfig:
    """Enrollment configuration.

    Attributes:
        token_expiry: How long enrollment tokens are valid (default 15 minutes).
        clock_skew_tolerance_seconds: Clock skew tolerance for expiration checks.
    """

    token_expiry: timedelta = field(default_factory=lambda: timedelta(minutes=15))
    clock_skew_tolerance_seconds: int = field(default=_DEFAULT_CLOCK_SKEW_SECONDS)


class EnrollmentManager:
    """Manages enrollment tokens and user onboarding."""

    def __init__(self, db: Session, config: EnrollmentConfig | None = None) -> None:
        self.db = db
        self.config = config or EnrollmentConfig()

    def _hash_token(self, plaintext: str) -> str:
        """SHA-256 hash a plaintext enrollment token."""
        return hashlib.sha256(plaintext.encode("utf-8")).hexdigest()

    def create_enrollment_token(self, user_id: str) -> tuple[EnrollmentToken, str]:
        """Create an enrollment token for an existing user.

        Args:
            user_id: The user_id of the user to create a token for.

        Returns:
            Tuple of (EnrollmentToken record, plaintext token string).
            The plaintext token is returned only once and never stored.
        """
        # Check for active (non-expired, non-completed, non-revoked) tokens
        # Two guards, both needed (ticket enrollment-token-cap-lock-vacuous-empty-set #339):
        # 1. pg_advisory_xact_lock keyed on user_id — FOR UPDATE locks only MATCHED
        #    rows, so it locks nothing when the active set is empty; the advisory
        #    lock serializes concurrent first-creates for the same user. Released
        #    at transaction end. hashtext runs PG-side; user_id travels as a bind
        #    param, never interpolated. On non-PG backends (tests on SQLite) the
        #    statement is still constructed identically but the function is
        #    backend-specific.
        # 2. FOR UPDATE on the active set — belt for the rows that DO exist.
        # Together: two concurrent calls must not both see active_count < 3 and
        # both succeed.
        # Dialect guard (#366): pg_advisory_xact_lock/hashtext are
        # PostgreSQL-only — on SQLite the same statement is a runtime
        # 'no such function' 500 (test-harness class). The lock is taken only
        # on a PostgreSQL bind; a session that cannot report its dialect
        # (e.g. a recording fake) is treated as PostgreSQL so the statement
        # contract above stays pinned. SQLite fallback, honestly: the advisory
        # lock is SKIPPED — concurrency serialization is a PG-production
        # property; the FOR UPDATE belt still covers existing rows, and the
        # test harness is single-process.
        bind = self.db.get_bind() if hasattr(self.db, "get_bind") else None
        if bind is None or bind.dialect.name == "postgresql":
            self.db.execute(
                text("SELECT pg_advisory_xact_lock(hashtext(:user_id))"),
                {"user_id": user_id},
            )
        now_minus_tolerance = datetime.now(UTC) - timedelta(seconds=self.config.clock_skew_tolerance_seconds)
        active_tokens = (
            self.db.query(EnrollmentToken)
            .filter(
                EnrollmentToken.user_id == user_id,
                EnrollmentToken.state.in_(["created", "in_progress"]),
                EnrollmentToken.expires_at > now_minus_tolerance,
            )
            .with_for_update()
            .all()
        )
        if len(active_tokens) >= 3:
            raise EnrollmentError(f"User ID {user_id} already has 3 active enrollment tokens")

        plaintext = get_secure_token(32)
        token = EnrollmentToken(
            user_id=user_id,
            token_hash=self._hash_token(plaintext),
            state="created",
            expires_at=datetime.now(UTC) + self.config.token_expiry,
        )
        self.db.add(token)
        self.db.flush()
        return token, plaintext

    def get_token_by_plaintext(self, token_value: str) -> EnrollmentToken | None:
        """Look up an enrollment token by its plaintext value.

        Returns:
            The EnrollmentToken if found, None otherwise. The token's state
            and expiry are NOT checked here — callers should validate.
        """
        token_hash = self._hash_token(token_value)
        return self.db.query(EnrollmentToken).filter(EnrollmentToken.token_hash == token_hash).first()

    def validate_token_for_start(self, token_value: str) -> EnrollmentToken:
        """Validate an enrollment token for starting the enrollment flow.

        Checks:
        - Token exists
        - State is "created"
        - Not expired
        - Linked user exists and status is "pending_enrollment"

        Args:
            token_value: The plaintext enrollment token.

        Returns:
            The validated EnrollmentToken.

        Raises:
            EnrollmentError: If validation fails.
        """
        token = self.get_token_by_plaintext(token_value)
        if token is None:
            raise EnrollmentError("Invalid enrollment token")

        if token.state not in ("created", "in_progress"):
            raise EnrollmentError(f"Enrollment token is not in 'created' state (current: {token.state})")

        if token.expires_at <= datetime.now(UTC) - timedelta(seconds=self.config.clock_skew_tolerance_seconds):
            raise EnrollmentError("Enrollment token has expired")

        user = self.db.query(User).filter(User.user_id == token.user_id).first()
        if not user or user.status != "pending_enrollment":
            raise EnrollmentError("Linked user does not exist or is not pending enrollment")

        return token

    def mark_token_in_progress(self, token_value: str) -> EnrollmentToken:
        """Atomically transition token state from 'created' to 'in_progress'.

        Args:
            token_value: The plaintext enrollment token.

        Returns:
            The updated EnrollmentToken.

        Raises:
            EnrollmentError: If token is invalid or not in 'created' state.
        """
        token = self.get_token_by_plaintext(token_value)
        if token is None:
            raise EnrollmentError("Invalid enrollment token")
        if token.state == "in_progress":
            return token
        if token.state != "created":
            raise EnrollmentError("Invalid enrollment token or not in 'created' state")

        token.state = "in_progress"
        self.db.flush()
        return token

    def complete_enrollment(self, token_value: str) -> None:
        """Mark an enrollment token as completed.

        Args:
            token_value: The plaintext enrollment token.

        Raises:
            EnrollmentError: If token is invalid or not in 'in_progress' state.
        """
        token = self.get_token_by_plaintext(token_value)
        if token is None or token.state != "in_progress":
            raise EnrollmentError("Invalid enrollment token or not in 'in_progress' state")

        token.state = "completed"
        token.used_at = datetime.now(UTC)
        self.db.flush()

    def revoke_token(self, token_id: int) -> bool:
        """Revoke an enrollment token by ID.

        Args:
            token_id: The integer ID of the enrollment token.

        Returns:
            True if revoked, False if not found.
        """
        token = self.db.query(EnrollmentToken).filter(EnrollmentToken.id == token_id).first()
        if token is None:
            return False

        if token.state in ("completed", "revoked"):
            return False

        token.state = "revoked"
        self.db.flush()
        return True

    def revoke_executor_token(self, token_id: int) -> bool:
        """Revoke an EXECUTOR enrollment token by ID (#671).

        The same rules as ``revoke_token`` over this plane's own vocabulary. The two planes
        number their rows independently, so an id is only meaningful with its plane, and the
        admin revoke route used to reach the user plane alone — an executor token could not be
        revoked at all and simply expired at its TTL.

        This plane stores ``created``, ``consumed`` and ``revoked``; expiry is not a stored
        state, it is read from ``expires_at`` at validation time. So the terminal states here
        are ``consumed`` (this plane's ``completed``) and ``revoked``, and a row in either
        answers False rather than pretending to have changed something. An expired row still in
        ``created`` DOES revoke, exactly as an expired user-plane row does: the verb retires the
        row, it does not second-guess the clock.

        Args:
            token_id: The integer ID of the executor enrollment token.

        Returns:
            True if revoked, False if not found or already terminal.
        """
        token = self.db.query(ExecutorEnrollmentToken).filter(ExecutorEnrollmentToken.id == token_id).first()
        if token is None:
            return False

        if token.state in ("consumed", "revoked"):
            return False

        token.state = "revoked"
        self.db.flush()
        return True

    def revoke_all_active_tokens(self, user_id: str) -> int:
        """Revoke all active enrollment tokens for a user.

        Used during re-enrollment (Phase 6).

        Args:
            user_id: The user_id of the user.

        Returns:
            Number of tokens revoked.
        """
        count = (
            self.db.query(EnrollmentToken)
            .filter(
                EnrollmentToken.user_id == user_id,
                EnrollmentToken.state.in_(["created", "in_progress"]),
            )
            .update({"state": "revoked"}, synchronize_session="fetch")
        )
        self.db.flush()
        return count

    def cleanup_expired(self) -> int:
        """Remove expired and revoked enrollment tokens.

        Returns:
            Number of tokens removed.
        """
        now = datetime.now(UTC)
        now_minus_tolerance = now - timedelta(seconds=self.config.clock_skew_tolerance_seconds)
        count = (
            self.db.query(EnrollmentToken)
            .filter(
                (EnrollmentToken.expires_at < now_minus_tolerance) | (EnrollmentToken.state == "revoked"),
            )
            .delete(synchronize_session="fetch")
        )
        self.db.flush()
        return count
