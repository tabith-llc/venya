# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""SQLAlchemy ORM models for the core database.

31 tables covering IAM, secrets, sessions, key rotation, rate limiting,
command policies, executor certificates, elevation tokens, WebAuthn
credentials and pending ceremonies, execution relay, the KEK
boot-sentinel, and the agent principal registry with its attested
credential type (PB-367 / #743).

Schema is created via Alembic migrations on install. Models are the ORM interface.
"""

import json
import uuid
from datetime import UTC, datetime

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import DeclarativeBase, relationship, validates


class Base(DeclarativeBase):
    """SQLAlchemy base class."""


class User(Base):
    """User accounts."""

    __tablename__ = "users"

    id = Column(Integer, primary_key=True)
    user_id = Column(String(64), unique=True, nullable=False)
    display_name = Column(String(128), nullable=True)
    status = Column(String(32), nullable=False, default="pending_enrollment")
    auth_mode = Column(String(32), nullable=False, default="security-key")
    enrolled_at = Column(DateTime(timezone=True), nullable=True)
    session_timeout = Column(Integer, default=900)
    recovery_code_hash = Column(String(64), nullable=True)
    #: #670: how many times THIS pending-admin slot has been superseded by a later
    #: step-1 call. One abandoned-then-retried ceremony costs one supersede; the count
    #: rides the row so a supersede carries it forward, a completion never touches it
    #: (an enrolled row is out of the supersede branch entirely), and the operator's
    #: --installation-reset wipes the row and with it the count — the lock's named
    #: path forward really exists. See routes/init.py SUPERSEDE_CAP.
    pending_supersede_count = Column(Integer, nullable=False, default=0, server_default="0")

    # Relationships
    roles = relationship("RoleMember", back_populates="user")
    created_secrets = relationship("Secret", back_populates="creator")
    sessions = relationship("Session", back_populates="user")


class Role(Base):
    """Role definitions."""

    __tablename__ = "roles"

    id = Column(Integer, primary_key=True)
    name = Column(String(64), unique=True, nullable=False)
    permissions = Column(String(16), nullable=False, default="read")
    description = Column(Text, nullable=True)

    # Relationships
    members = relationship("RoleMember", back_populates="role")
    scoped_secrets = relationship("SecretRole", back_populates="role")


class RoleMember(Base):
    """User-to-role membership."""

    __tablename__ = "role_members"

    user_id = Column(
        String(64),
        ForeignKey("users.user_id", ondelete="CASCADE"),
        primary_key=True,
    )
    role_id = Column(Integer, ForeignKey("roles.id", ondelete="CASCADE"), primary_key=True)

    # Relationships
    user = relationship("User", back_populates="roles")
    role = relationship("Role", back_populates="members")


class Secret(Base):
    """Encrypted secrets."""

    __tablename__ = "secrets"

    __table_args__ = (UniqueConstraint("key", "created_by", name="uq_secrets_key_created_by"),)

    id = Column(Integer, primary_key=True)
    key = Column(String(512), nullable=False)
    encrypted_value = Column(LargeBinary, nullable=False)
    nonce = Column(LargeBinary, nullable=False)
    wrapped_dek = Column(LargeBinary, nullable=False)
    key_version_id = Column(String(64), nullable=False)
    created_by = Column(
        String(64),
        ForeignKey("users.user_id", ondelete="CASCADE"),
        nullable=False,
    )
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False)
    meta = Column(
        "metadata",
        JSON().with_variant(postgresql.JSONB(), "postgresql"),
        nullable=True,
        server_default="{}",
        comment="Structured metadata for discovery (executor, purpose, username, description)",
    )

    # Relationships
    creator = relationship("User", back_populates="created_secrets")
    roles = relationship("SecretRole", back_populates="secret")


class SecretRole(Base):
    """Secret-to-role scoping."""

    __tablename__ = "secret_roles"

    secret_id = Column(Integer, ForeignKey("secrets.id"), primary_key=True, nullable=False)
    role_id = Column(Integer, ForeignKey("roles.id"), primary_key=True, nullable=False)

    # Relationships
    secret = relationship("Secret", back_populates="roles")
    role = relationship("Role", back_populates="scoped_secrets")


class Session(Base):
    """Active sessions."""

    __tablename__ = "sessions"

    id = Column(Integer, primary_key=True)
    user_id = Column(
        String(64),
        ForeignKey("users.user_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False, index=True)
    # #920 H3: the bearer is stored HASHED (sha256 hexdigest, core.iam.token_hash),
    # never plaintext — the value crosses the wire once at issuance and the DB,
    # the highest-value artifact in the deployment, carries only the hash. Door
    # lookups match the hash of the presented token; the column keeps the
    # enrollment family's name and shape (token_hash String(64), unique).
    token_hash = Column(String(64), nullable=True, unique=True)
    access_token_jti = Column(String(64), nullable=True, unique=True)
    # #342: persisted bearer-token expiry (now + access_token_ttl at issue).
    # Validated fail-closed by the middleware; NULL means "no timestamp" ->
    # rejected. Old rows pre-migration carry NULL by design.
    access_token_expires_at = Column(DateTime(timezone=True), nullable=True)

    # Relationships
    user = relationship("User", back_populates="sessions")


class AuditEvent(Base):
    """Audit log."""

    __tablename__ = "audit_events"

    id = Column(Integer, primary_key=True)
    event_type = Column(String(64), nullable=False, index=True)
    user_id = Column(
        String(64),
        nullable=True,
        comment=(
            "FK INTENTIONALLY absent (migration 022) — stores the auth "
            "principal verbatim regardless of mechanism (incl. mTLS CNs), "
            "preserved on user deletion"
        ),
    )
    # PB-367 C-2 (as amended) / #743: the agent's audit columns are nullable, carry NO FK and
    # no CASCADE, and the row is self-describing — the trail interprets itself after the registry
    # row is purged. Same posture as user_id above, which migration 022 left FK-free on purpose,
    # so an FK here would be model-vs-schema drift, not safety.
    actor_type = Column(
        String(16),
        nullable=True,
        comment=(
            "Which principal class acted: 'human' or 'agent' (closed set). "
            "FK INTENTIONALLY absent, and no CHECK either — a CHECK cannot be added "
            "to an existing table on SQLite without a table rebuild, so the closed "
            "set is code-side. NULL = the row predates migration 045 and its actor "
            "class was never recorded: a distinct honest signal, never backfilled, "
            "because 031 revoked UPDATE on this table to make the trail append-only."
        ),
    )
    actor_agent_id = Column(
        String(64),
        nullable=True,
        comment=(
            "agents.agent_id of the acting agent. NO FK by ruling (PB-367 C-2): the "
            "audit row is self-describing and must outlive a bounded-retention purge "
            "of the registry, so a cascade would erase the evidence that the "
            "authorisation existed. NULL for a human act and for every pre-045 row."
        ),
    )
    fields = Column(Text, nullable=True)
    timestamp = Column(DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False, index=True)

    @validates("fields")
    def serialize_fields(self, key, value):
        if isinstance(value, dict):
            return json.dumps(value)
        return value


class EnrollmentToken(Base):
    """Enrollment tokens for user onboarding."""

    __tablename__ = "enrollment_tokens"

    id = Column(Integer, primary_key=True)
    user_id = Column(
        String(64),
        ForeignKey("users.user_id", ondelete="CASCADE"),
        nullable=False,
    )
    token_hash = Column(String(64), unique=True, nullable=False)
    binding_hash = Column(String(64), nullable=False, default="")
    state = Column(String(16), nullable=False, default="created")
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    expires_at = Column(DateTime(timezone=True), nullable=False)
    used_at = Column(DateTime(timezone=True), nullable=True)


class ExecutorEnrollmentToken(Base):
    """Enrollment tokens for executor bootstrap registration.

    Tokens are generated by admins and consumed during the one-time
    executor registration flow. Expired tokens are detected at
    validation time (state is not stored as "expired").
    """

    __tablename__ = "executor_enrollment_tokens"

    id = Column(Integer, primary_key=True)
    executor_id = Column(String(64), nullable=False)
    token_hash = Column(String(64), unique=True, nullable=False)
    state = Column(String(16), nullable=False, default="created")
    created_by = Column(
        String(64),
        nullable=False,
        comment=(
            "FK INTENTIONALLY absent (migration 022) — stores the auth "
            "principal verbatim regardless of mechanism (incl. mTLS CNs), "
            "which have no users row"
        ),
    )
    created_by_session_id = Column(
        String(64), nullable=True, comment="Forensic trace — nullify after 90 days per retention policy"
    )
    created_from_ip = Column(
        String(45), nullable=True, comment="Forensic trace — nullify after 90 days per retention policy"
    )
    created_from_user_agent = Column(
        String(256), nullable=True, comment="Forensic trace — nullify after 90 days per retention policy"
    )
    expires_at = Column(DateTime(timezone=True), nullable=False)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    used_at = Column(DateTime(timezone=True), nullable=True)
    admin_meta_wrapped_dek = Column(
        LargeBinary, nullable=True, comment="Encrypted admin metadata (ip, ua, sid) — nullify after 90 days"
    )
    admin_meta_nonce = Column(LargeBinary, nullable=True, comment="Encrypted admin metadata nonce")
    admin_meta_ciphertext = Column(LargeBinary, nullable=True, comment="Encrypted admin metadata ciphertext")


class KeyVersion(Base):
    """Key rotation versions.

    Bookkeeping labels under single-KEK alpha semantics: no per-version key
    material exists (the KEK derives from the install passphrase) and secret
    decryption never consults this table. Rotation is a synchronous label
    boundary (ticket key-rotation-worker-missing, option-2 ruling).
    """

    __tablename__ = "key_versions"
    # At most ONE row may be active — enforced by the database, not app code:
    # partial unique index over (active) WHERE active — every indexed row
    # carries the same value, so a second active row violates uniqueness.
    # Concurrent rotations cannot both commit (migration 028; PG + SQLite).
    __table_args__ = (
        Index(
            "uq_key_versions_single_active",
            "active",
            unique=True,
            postgresql_where=text("active"),
            sqlite_where=text("active"),
        ),
    )

    id = Column(Integer, primary_key=True)
    version_label = Column(String(64), unique=True, nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False)
    active = Column(Boolean, default=False, nullable=False)
    rotation_pending = Column(Boolean, default=False, nullable=False)
    encrypted_kek_hash = Column(String(64), nullable=True)


class KeyRotationJob(Base):
    """Key rotation job tracking."""

    __tablename__ = "key_rotation_jobs"

    id = Column(Integer, primary_key=True)
    created_by_user_id = Column(String(64), nullable=True)
    old_key_version_id = Column(Integer, nullable=True)
    new_key_version_id = Column(Integer, nullable=True)
    status = Column(String(16), nullable=False, default="pending")
    total_secrets = Column(Integer, default=0)
    completed_secrets = Column(Integer, default=0)
    failed_count = Column(Integer, default=0)
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    rolled_back_at = Column(DateTime(timezone=True), nullable=True)


class KeyRotationSecret(Base):
    """Per-secret rotation status."""

    __tablename__ = "key_rotation_secrets"

    id = Column(Integer, primary_key=True)
    rotation_job_id = Column(Integer, ForeignKey("key_rotation_jobs.id"), nullable=False)
    secret_id = Column(Integer, nullable=False)
    status = Column(String(16), nullable=False, default="pending")
    error_message = Column(Text, nullable=True)


class RateLimitFailure(Base):
    """Rate limit counters — fixed-window, per-IP/per-user.

    Primary key: (identifier, endpoint_type, window_start).
    identifier = IP address or user_id depending on scope.
    endpoint_type = "generic", "auth", or "break_glass".
    window_start = fixed window bucket start (1min for generic/auth, 1hr for break_glass).
    count = atomic counter incremented via UPSERT.

    Uses fixed-window buckets (not sliding window). A burst at window
    boundary allows up to 2x the limit — acceptable for this use case.
    """

    __tablename__ = "rate_limit_failures"

    identifier = Column(String(64), primary_key=True)
    endpoint_type = Column(String(16), primary_key=True)
    window_start = Column(DateTime(timezone=True), primary_key=True)
    count = Column(Integer, default=0, nullable=False)


class CommandPolicy(Base):
    """Executor command whitelist policies."""

    __tablename__ = "command_policies"

    id = Column(Integer, primary_key=True)
    policy_name = Column(String(64), unique=True, nullable=False)
    preset = Column(String(32), nullable=False)
    allowed_commands = Column(Text, nullable=True)
    dangerous_patterns = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False)
    updated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )


class ExecutorCert(Base):
    """Active executor certificates."""

    __tablename__ = "executor_certs"

    id = Column(Integer, primary_key=True)
    executor_id = Column(
        String(64),
        ForeignKey("users.user_id", ondelete="CASCADE"),
        nullable=False,
    )
    serial_number = Column(String(64), unique=True, nullable=False)
    not_before = Column(DateTime(timezone=True), nullable=False)
    not_after = Column(DateTime(timezone=True), nullable=False)
    fingerprint = Column(String(64), nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False)


class ExecutorCertRevocation(Base):
    """Revoked executor certificate serial numbers."""

    __tablename__ = "executor_cert_revocations"

    id = Column(Integer, primary_key=True)
    serial_number = Column(String(64), unique=True, nullable=False)
    executor_id = Column(String(64), nullable=True)
    revoked_at = Column(DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False)
    reason = Column(Text, nullable=True)


class Executor(Base):
    """Registered executor status tracking.

    Tracks executor online/offline status, hostname, and enrollment state.
    Created automatically during executor registration.
    """

    __tablename__ = "executors"

    id = Column(String, primary_key=True)
    hostname = Column(String, nullable=False, comment="Executor network address for mTLS relay")
    enrolled_at = Column(DateTime(timezone=True), nullable=True)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    last_heartbeat = Column(DateTime(timezone=True), nullable=True)
    status = Column(String, nullable=False, default="pending", server_default="pending")
    version = Column(
        String,
        nullable=True,
        comment=(
            "Executor dist version reported via heartbeat (additive field). "
            "NULL = daemon predates version reporting — a distinct honest "
            "signal, never backfilled; populates on the next heartbeat."
        ),
    )


class ExecutionSession(Base):
    """Execution session for command relay.

    Tracks a single command execution request from a user through
    the server to an executor. 10-minute TTL via expires_at.
    Separate from auth sessions (Session model) — collision would be catastrophic.
    """

    __tablename__ = "execution_sessions"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(
        String(64),
        ForeignKey("users.user_id", ondelete="CASCADE"),
        nullable=False,
    )
    executor_id = Column(String, ForeignKey("executors.id"), nullable=False)
    command = Column(
        Text,
        nullable=True,
        comment=(
            "Rendered display text of the command (shlex.join of argv). "
            "Pre-#322 rows carry the raw wire string; display readers only."
        ),
    )
    command_argv = Column(
        JSON().with_variant(postgresql.JSONB(), "postgresql"),
        nullable=True,
        comment=(
            "True argument list as submitted (ticket execution-command-wire-unstructured-string #322). "
            "NULL = pre-change row — carried the string form only, args not recoverable."
        ),
    )
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    exit_code = Column(Integer, nullable=True)
    stdout = Column(Text, nullable=True)
    stderr = Column(Text, nullable=True)

    # Relationships
    user = relationship("User", backref="execution_sessions")
    secrets = relationship("SessionSecret", back_populates="session")


class SessionSecret(Base):
    """Wrapped secret bundles for an execution session.

    Stores sentinel-wrapped secret values that the executor
    injects into the sandbox during command execution.
    """

    __tablename__ = "execution_session_secrets"

    session_id = Column(
        String,
        ForeignKey("execution_sessions.id"),
        primary_key=True,
    )
    secret_id = Column(
        Integer,
        ForeignKey("secrets.id"),
        primary_key=True,
    )
    wrapped_value = Column(Text, nullable=False)

    # Relationships
    session = relationship("ExecutionSession", back_populates="secrets")


class ElevationToken(Base):
    """Elevation tokens for sensitive operations (secret unmasking)."""

    __tablename__ = "elevation_tokens"

    id = Column(Integer, primary_key=True)
    token_hash = Column(String(64), unique=True, nullable=False)
    user_id = Column(
        String(64),
        ForeignKey("users.user_id", ondelete="CASCADE"),
        nullable=False,
    )
    # #527 elevation-not-session-bound: the session that EARNED this token.
    # Nullable by ruling — pre-fix rows carry NULL and stay consumable under
    # their own user+expiry checks; new mints always bind. No DB-level FK: a
    # sessions.id reference would either block the bulk SQL sweeps (cleanup
    # deletes bypass the ORM on SQLite, where FKs are off by default) or
    # behave engine-differently — the lifecycle rule is enforced in code,
    # SessionManager.revoke_session deletes bound rows with the session.
    session_id = Column(Integer, nullable=True, index=True)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    used = Column(Boolean, default=False, nullable=False)


class ElevationChallenge(Base):
    """Pending elevation ceremonies, DB-backed (#528).

    The auth binding of an elevation ceremony — which user (and session)
    started it — used to live in a per-process dict, so a second worker or
    a restart lost it and the ceremony died with 'challenge not found'.
    One row per pending challenge; the claim is an atomic single-consume
    UPDATE (house pattern: enrollment_tokens.state / elevation_tokens.used).
    session_id carries no DB-level FK for the same reasons as
    ElevationToken above. Rows are short-lived (TTL x5) and pruned at the
    next challenge touch.
    """

    __tablename__ = "elevation_challenges"

    id = Column(Integer, primary_key=True)
    challenge_id = Column(String(64), unique=True, nullable=False)
    user_id = Column(
        String(64),
        ForeignKey("users.user_id", ondelete="CASCADE"),
        nullable=False,
    )
    session_id = Column(Integer, nullable=True)
    # "created" -> "consumed" (vocabulary mirrors enrollment_tokens.state)
    state = Column(String(16), nullable=False, default="created")
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    expires_at = Column(DateTime(timezone=True), nullable=False)


class Fido2Challenge(Base):
    """Pending WebAuthn ceremony challenges, DB-backed (#534).

    The protocol half of a FIDO2 ceremony — the issued challenge bytes plus
    its ceremony metadata — used to live in a per-process dict inside
    Fido2Store, so a core restart (or, under any future multi-worker
    routing, a ceremony step landing on another process) lost it and the
    response 401'd 'Challenge not found or expired'. One row per pending
    challenge; the claim is an atomic single-consume UPDATE (house pattern:
    elevation_challenges.state from #528, enrollment_tokens.state).
    `payload` is the ceremony dict as JSON text with bytes values
    base64-tagged (raw_challenge, existing_credential_ids).

    user_id carries NO DB-level FK — deliberate. A registration challenge
    can be issued while the user row is still pending-created (init flow)
    or not present yet at all (the enrollment-token flow binds the id, the
    row lands later), and an untargeted login start carries an empty
    binding; a FK would refuse live ceremonies. The lifecycle rule is an
    application rule: rows are short-lived (CHALLENGE_TTL_SECONDS) and are
    pruned at the next challenge touch. Same ruling class as
    elevation_challenges.session_id and audit_events.user_id (022).
    """

    __tablename__ = "fido2_challenges"

    id = Column(Integer, primary_key=True)
    challenge_id = Column(String(64), unique=True, nullable=False)
    user_id = Column(String(64), nullable=False)
    payload = Column(Text, nullable=False)
    # "created" -> "consumed" (vocabulary mirrors elevation_challenges.state)
    state = Column(String(16), nullable=False, default="created")
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    expires_at = Column(DateTime(timezone=True), nullable=False)


class WebAuthnCredential(Base):
    """WebAuthn credentials for user authentication."""

    __tablename__ = "webauthn_credentials"

    id = Column(Integer, primary_key=True)
    user_id = Column(
        ForeignKey("users.user_id", ondelete="CASCADE"),
        nullable=False,
    )
    credential_id = Column(LargeBinary, unique=True, nullable=False)
    public_key = Column(LargeBinary, nullable=False)
    sign_count = Column(Integer, default=0)
    label = Column(String(64), nullable=True)
    is_active = Column(Boolean, default=True, nullable=False)
    # Attestation record (queue #2 leg 1: STORE only — no enforcement, no
    # chain verification in this change). Nullable because rows created
    # before migration 038 have no captured ceremony; every registration
    # from 038 forward writes all three (finish_registration already
    # requires the attestationObject). Yubico D1/D2: store the raw
    # attestation object with the credential so policy can retro-act.
    attestation_fmt = Column(String(32), nullable=True)
    aaguid = Column(String(36), nullable=True)
    attestation_object = Column(LargeBinary, nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False)
    last_used_at = Column(DateTime(timezone=True), nullable=True)

    user = relationship("User", backref="webauthn_credentials")


class AdminCertRevocation(Base):
    """Revoked admin certificate serial numbers."""

    __tablename__ = "admin_cert_revocations"

    id = Column(Integer, primary_key=True)
    serial_number = Column(String(64), nullable=False, index=True)
    # No server_default (Python-side lambda only): a raw-SQL INSERT that omits
    # revoked_at violates NOT NULL (physically hit in the Delta B step-4 cell —
    # ticket delta-b-run-low-bundle O6; ruled runbook-note, not migration).
    # Supported write path is the ORM (`venya admin revoke-admin-cert`); manual
    # inserts must supply revoked_at explicitly — see cert-rotation-runbook.md §4.
    revoked_at = Column(DateTime(timezone=True), default=lambda: datetime.now(UTC))
    reason = Column(String(64))


class AdminCredential(Base):
    """Registry of admin certificates this core issued or holds — the population #684 lacked.

    WHY THIS TABLE EXISTS. ``admin_revoke_admin_cert`` validated the FORMAT of the
    operator's string and then blind-inserted an ``AdminCertRevocation`` row, so
    ``venya admin revoke-admin-cert --serial <any hex>`` exited 0 and wrote a revocation
    naming a serial no credential ever held, while the live admin credential kept
    transacting (#684, measured by a prior worker lane at leg 232 against the sibling relay route,
    which refuses the same string). A membership check needs something to be a member
    OF, and none existed: this was the only admin-certificate relation in the tree,
    and using ``AdminCertRevocation`` for it is circular — it is what the verb writes.

    ONE DELIBERATE DIVERGENCE FROM THE ``#597`` ``CoreRelayCredential`` SHAPE: there is
    no ``revoked_at`` column here. The admin plane already has a revocation authority
    (``AdminCertRevocation``), and ``AdminCAManager.generate_crl`` draws from it — this
    table answers exactly one question, "was this serial ever a credential this core
    vouches for", and a second revocation column would be a second source of truth for
    the same fact. Revocation stays single-writer; membership is what lives here.

    Four writers, all copying the shipped ``#597`` shape (boot ingest, mint-side write,
    explicit register) plus one observation point, so a credential that exists in the
    deployment exists here:

    * ``server/admin_registry.py`` at core startup, from the path ``VENYA_ADMIN_CERT``
      names — the machine-plane bootstrap leaf the installer mints out-of-band (mirrors
      ``relay_registry.ingest_relay_credential``: the boot covers cores installed by an
      OLDER installer, which no mint-side write ever would);
    * ``routes/admin_certs.py::admin_issue_cert`` — every human-plane mint, in the same
      transaction as its ``ADMIN_CERT_ISSUED`` audit row;
    * ``middleware/auth.py`` — every credential the admin-mTLS chain has just VERIFIED and
      admitted (``source=observed-admission``), the writer that keeps this from stranding an
      operator whose credential the boot never saw and nobody held a PEM for;
    * ``routes/admin_certs.py::admin_register_admin_cert`` — the operator's explicit remedy
      for a credential none of the above reached, reading the facts OFF the submitted
      certificate so a caller cannot enroll an arbitrary serial (same rule and same shape as
      ``admin_register_core_relay_cert``).
    """

    __tablename__ = "admin_credentials"

    id = Column(Integer, primary_key=True)
    serial_number = Column(
        String(64),
        unique=True,
        nullable=False,
        comment="Certificate serial in the ONE canonical WRITE form (lowercase hex, zero-padded to >=16) per #481",
    )
    common_name = Column(
        String(128),
        nullable=False,
        comment="Subject CN as presented — the admin identity for both planes (RF-6 SS6.3 / SS2.1)",
    )
    source = Column(
        String(32),
        nullable=False,
        comment="Which writer created the row, and so which plane it belongs to: boot-disk (the machine bootstrap leaf), issue-route (a human mint), register-route (operator-registered)",
    )
    cert_fingerprint = Column(
        String(64),
        nullable=True,
        comment="sha256 of the DER certificate, lowercase hex — identifies the credential across a re-mint",
    )
    public_key_hash = Column(
        String(64),
        nullable=True,
        comment="sha256 of the SubjectPublicKeyInfo DER — the re-mint-tied identity when the serial moves",
    )
    issued_at = Column(DateTime(timezone=True), nullable=True, comment="notBefore of the credential")
    not_after = Column(DateTime(timezone=True), nullable=True, comment="notAfter of the credential")
    registered_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
        comment="When this registry row was first written",
    )


class VenyaConfig(Base):
    """Global key-material config (C-11).

    Stores deployment-wide key parameters that must be stable across process
    restarts. Currently holds the Argon2 ``kek_salt`` used to derive the KEK
    from the master passphrase: written once on first initialization, read on
    every subsequent startup so the KEK is reproducible. Without a persisted
    salt the same passphrase would derive a different KEK on each start and
    previously-stored secrets would be unrecoverable.
    """

    __tablename__ = "venya_config"

    key = Column(String(64), primary_key=True, nullable=False)
    value = Column(LargeBinary, nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False)


class KekSentinel(Base):
    """Boot-time proof that the encryption passphrase matches stored key material (#304).

    One logical row (fixed key ``kek_sentinel``): a fixed known plaintext
    wrapped under the KEK with the SAME AES-256-KW envelope used for secret
    DEKs (40 bytes). The server unwraps it at every startup — a wrong
    passphrase previously booted silently (lazy KEK) and could then WRAP NEW
    DEKs under an unrecoverable KEK. The wrapped envelope is the only stored
    material: no passphrase, no plaintext.
    """

    __tablename__ = "kek_sentinel"

    key = Column(String(64), primary_key=True, nullable=False)
    wrapped_sentinel = Column(LargeBinary, nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False)


class CoreRelayCredential(Base):
    """Registry of the core's own relay CLIENT credential presented at executor :8443 (#597).

    Before this row the credential did not exist in the store. ``install-venya-core.sh``
    mints it with ``openssl`` straight to ``/etc/venya/relay/relay-client.crt``
    (CN ``${CORE_HOSTNAME}-relay``, ``-days 365``), and the only revocation tables in
    the tree are ``executor_cert_revocations`` and ``admin_cert_revocations`` — so a
    compromised or retired relay credential had no revocation path at all, and the CRL
    that the same CA mints could never name it (drawn from
    ``ExecutorCertRevocation`` alone, ``server/ca.py:generate_crl``). That population
    gap, not the TLS flag, is what made #586's listener door a no-op against its real
    peer; measured live in ``wave30-specs-20261017/flash5-586-listener-door-s134-report.md``.

    One row per credential, ``serial_number`` unique. Revocation is a column on the
    registry row rather than a second table, because a relay credential that is not in
    this table cannot be revoked at all: the revoke verb refuses an unregistered serial
    (``REFUSE_UNREGISTERED``, default-deny — issue 263's fail-open lesson), so there is
    never a revocation row without a registry row to hang it on. ``revoked_at`` NULL
    means live; the row itself is the registration fact.

    Written by ``server/relay_registry.py`` at core startup from the credential on
    disk, so the invariant "exists on disk => exists here" is held by the process that
    uses the credential, not by the installer step that created it. The mint step can
    pre-date the product's own database being reachable, and the installer script is
    approved per change; boot-ingest covers a credential minted by an OLDER
    installer too, which an installer-only write never would.
    """

    __tablename__ = "core_relay_credentials"

    id = Column(Integer, primary_key=True)
    serial_number = Column(
        String(64),
        unique=True,
        nullable=False,
        comment="Certificate serial in the ONE canonical WRITE form (lowercase hex, zero-padded to >=16) per #481",
    )
    common_name = Column(
        String(128),
        nullable=False,
        comment="Subject CN as presented, e.g. 'core-1-relay' — matched against relay_client_ids",
    )
    hostname = Column(
        String(128),
        nullable=True,
        comment="Core host the credential belongs to (CN with the '-relay' suffix removed, when derivable)",
    )
    cert_fingerprint = Column(
        String(64),
        nullable=True,
        comment="sha256 of the DER certificate, lowercase hex — identifies the credential across a re-mint",
    )
    public_key_hash = Column(
        String(64),
        nullable=True,
        comment="sha256 of the SubjectPublicKeyInfo DER — the re-mint-tied identity when the serial moves",
    )
    signing_ca_subject = Column(
        String(255),
        nullable=True,
        comment="Issuer name of the CA that signed this credential (which CA minted it)",
    )
    signing_ca_aki = Column(
        String(64),
        nullable=True,
        comment="Authority Key Identifier hex of the signing CA, when the credential carries one",
    )
    issued_at = Column(
        DateTime(timezone=True),
        nullable=True,
        comment="notBefore of the credential",
    )
    not_after = Column(
        DateTime(timezone=True),
        nullable=True,
        comment="notAfter of the credential — 365 days at the shipped mint (install-venya-core.sh:1022)",
    )
    registered_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
        comment="When this registry row was first written",
    )
    revoked_at = Column(
        DateTime(timezone=True),
        nullable=True,
        comment="Revocation time; NULL = live. Terminal for alpha: no un-revoke, same law as Executor.revoked_at",
    )
    revoke_reason = Column(Text, nullable=True)


class RevocationEpoch(Base):
    """A one-row counter that advances whenever ANY revocation state is WRITTEN (#597T2 / PB-597T2).

    WHY THIS EXISTS. Revocation state is not one table. It sits in ``executor_cert_revocations``
    and ``admin_cert_revocations`` (a row IS the revocation) and in the ``revoked_at`` columns of
    ``executors`` and ``core_relay_credentials`` (a column flip IS the revocation). #597 closed on
    the admission that "raw SQL or out-of-band revocations were not exhaustively searched" — an
    enumeration of writers can never be finished, so it cannot be trusted. This table answers a
    different question: not "did we see every writer" but "has any of this changed since my last
    read". The counter makes an out-of-band write OBSERVABLE, which is the floor PB-367's admission
    check stands on.

    HOW IT ADVANCES. ``043_revocation_epoch_597t2.py`` installs one PL/pgSQL trigger function and
    eight triggers over those four relations, PostgreSQL-only by dialect guard. The bump is
    row-level for INSERT/UPDATE/DELETE and statement-level for ``TRUNCATE``, because a TRUNCATE
    fires no row trigger and an epoch that missed the one maintenance statement that erases all
    revocation history would be a floor with a hole exactly where the hazard is largest.

    FAIL-LOUD, DELIBERATE. A trigger runs as the writing role and UPDATEs this single row. If the
    row is missing or the table is dropped, the revocation write ABORTS — an operator cannot revoke
    a credential without the change being counted. That is fail-closed on the security plane, not a
    bug to smooth over; the repair is to restore the row, not to make the trigger tolerant.

    RESIDUAL, stated where a reader will meet it. Triggers are ordinary catalog objects: a DBA can
    ``DROP TRIGGER`` and revocation writes then succeed uncounted, silently. Nothing in the schema
    bounds that — see ``docs/revocation-table-operations-runbook.md`` §9.

    shortcut: the counter is write-side only; PB-367 owns the read path, the caching, and the
    admission check that consumes this value, and nothing here is consulted by the runtime yet.
    """

    __tablename__ = "revocation_epoch"

    __table_args__ = (
        # Single row by the database, not by convention: every trigger targets ``id = 1``, so a
        # second row would silently never be bumped and a reader asking this table the question
        # would get a stale answer. A CHECK is portable and cheap.
        CheckConstraint("id = 1", name="chk_revocation_epoch_single_row"),
    )

    id = Column(Integer, primary_key=True)
    epoch = Column(
        BigInteger,
        nullable=False,
        comment="Write counter; +1 per revocation-state write. No upper bound is asserted — a bigint at one bump per revoke is arithmetic beyond any deployment",
    )
    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        comment="When the counter last advanced — the trigger writes it with the same statement as the bump",
    )


class Agent(Base):
    """A named agent principal, authorised by a human ceremony on someone else's workstation (PB-367 / #743).

    WHY A ROW AT ALL. An agent that exists only as a name in the audit text has nothing to
    revoke, nothing to enumerate and no addressable subject in the trail. Per-agent, named and
    revocable each require this record (PB-367 A3, bar 3).

    IT IS A PRINCIPAL, NOT A USER, AND NEVER A ROLE MEMBER. ``Agent`` lives in its own relation
    and holds no ``users`` row, so ``role_members.user_id`` — which foreign-keys to
    ``users.user_id`` — refuses an agent id at the database door. That is the whole of A3's
    constraint 1, and it is enforced by a FK rather than by convention: an agent holding its own
    role row would hold authority of its own, which is the thing A3 rules out. Its ceiling comes
    from ``grantor_user_id``: the agent acts DERIVED from the grantor, and the C-1 admission check
    re-evaluates that standing at every door contact.

    WHY THERE IS NO REVOCATION OR LIFECYCLE COLUMN HERE. Deliberate sequencing: ``043``'s
    interlock derives the revocation census from this module — a relation with a ``revoked_at``
    column or a name ending in ``_revocations`` must be watched by the epoch trigger. The agent
    revocation arm arrives with the leg that also adds the trigger and advances the census in one
    change (PB-367 C-4), not in an uncoordinated one.

    THE ATTESTATION EVIDENCE FACE (#743 Decision 1). The binding of this agent to the human
    session that authorised it is stored WITH ITS EVIDENCE: what was challenged
    (``attestation_challenge`` — the server-issued nonce of the latest ceremony), against which
    session credential (``anchor_session_id`` + ``anchor_token_jti``, captured at mint), when
    (``attested_at``), and the ``attestation_verified`` bit. A verified bit with no evidence
    would be a declaration wearing an attestation's name; every column here is readable back.
    The anchor columns are FK-free by the C-2 posture (self-describing, survive a registry
    purge) and because the binding is to the SESSION, not to the session's continued existence
    at ceremony time — liveness is CHECKED at the door (C-1), never assumed from this row.

    THE BINDING UNIT IS THE KEYPAIR, AND THE COLUMN IS NAMED FOR THAT AND FOR NOTHING ELSE — no
    deployment shape in the name (R3.2, R3.5). It is NOT unique, by design: (d1) point 3 rules one
    keypair per host, so several agents authorised on one host legitimately share a fingerprint,
    and a unique constraint would refuse the shape the ruling describes.
    """

    __tablename__ = "agents"

    __table_args__ = (
        # R1.2 permits three persistence shapes and refuses none; R1.4 and R3.4 require
        # 'hardware-backed' never be recorded unsplit, because a silicon TPM and a KVM vTPM are
        # not the same protection and an unsplit value is a false claim to a customer holding a
        # vTPM. So the closed set carries four literals. A CHECK is portable and cheap, and this
        # table is new — no rebuild needed to get it.
        CheckConstraint(
            "posture_class IN ('plain-disk', 'encrypted-volume', 'hardware-backed-tpm', " "'hardware-backed-vtpm')",
            name="chk_agents_posture_class",
        ),
    )

    id = Column(Integer, primary_key=True)
    agent_id = Column(
        String(64),
        unique=True,
        nullable=False,
        comment="Stable addressable handle for this principal — what audit_events.actor_agent_id names, FK-free",
    )
    agent_name = Column(
        String(128),
        nullable=False,
        comment="The name the grantor authorised (bar 3 'named'). Not an identity: identity is the keypair",
    )
    grantor_user_id = Column(
        String(64),
        ForeignKey("users.user_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
        comment="The human whose ceremony authorised this agent. FK to users — the ONLY principal an agent derives authority from",
    )
    keypair_fingerprint = Column(
        String(64),
        nullable=False,
        index=True,
        comment="sha256 lowercase hex of the agent host's own public key (DER SubjectPublicKeyInfo), minted at redemption (d1 point 1). Not unique: one keypair per host, so co-resident agents share it (d1 point 3)",
    )
    posture_class = Column(
        String(32),
        nullable=False,
        comment="The operator's DECLARED key-persistence shape (R1.3). The declaration is the durable artifact; detection only corroborates and makes no security claim",
    )
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
        comment="When this registry row was written — the ceremony act it records",
    )

    # --- the pending ceremony (#743): single-use enrollment token + the live challenge ---

    enrollment_token_hash = Column(
        String(64),
        unique=True,
        nullable=True,
        comment="sha256 lowercase hex of the single-use enrollment token — hashed at rest like every enrollment-token family in this schema; NULL between ceremonies",
    )
    enrollment_expires_at = Column(
        DateTime(timezone=True),
        nullable=True,
        comment="When the pending enrollment token stops answering (b1: short-lived)",
    )
    enrollment_used_at = Column(
        DateTime(timezone=True),
        nullable=True,
        comment="When the token was redeemed — set once, single-use enforced on the stamp",
    )
    attestation_challenge = Column(
        String(64),
        nullable=True,
        comment="The server-issued nonce the host key must sign at redemption/renewal — 'what was challenged', kept as evidence after the fact",
    )

    # --- the anchor: captured at MINT, fixed there, never moved by a later session refresh ---

    anchor_session_id = Column(
        Integer,
        nullable=True,
        comment="The owning session's row id at mint (NO FK by ruling — C-2 posture: the evidence survives a session purge; C-1 refuses when the record is absent, which an FK cascade would erase)",
    )
    anchor_token_jti = Column(
        String(64),
        nullable=True,
        comment="The session credential (access_token_jti) the binding was made against — 'which session credential', readable back",
    )
    anchor_session_expires_at = Column(
        DateTime(timezone=True),
        nullable=True,
        comment="The owning session's expires_at AS OF MINT — EVIDENCE of the grant ceremony only. PB-367 agent-renew (refs the filed iid) un-chained the credential lifetime: the credential now carries its OWN clock (issued_at + the lifetime constant), so this column no longer derives anything; it stays readable back as what the ceremony saw",
    )

    # --- the verified binding's evidence face ---

    attestation_verified = Column(
        Boolean,
        nullable=False,
        default=False,
        comment="The verified bit — True ONLY with the evidence columns below filled; the C-1 check refuses a credential whose binding is not attested. No server_default, the house shape for every Boolean column in this schema: a raw INSERT that omits it fails closed on both dialects",
    )
    attested_at = Column(
        DateTime(timezone=True),
        nullable=True,
        comment="When the challenge was answered and the binding attested — 'when', readable back",
    )


class AgentCredential(Base):
    """An agent credential — the new credential type of #743 Decision 2.

    TYPE AND TRANSPORT ARE ONE DESIGN. This row does not carry an owner claim of its own: it
    REFERENCES the verified binding through ``agent_pk`` -> ``agents``, where the attestation
    evidence lives. A credential type that stored a declared owner while the registry stores an
    attested one would split the record; this one splits nothing.

    The bearer follows the sessions-plane shape (#920 H3): the column stores
    ``sha256(token)`` (``core.iam.token_hash.hash_token``), the door lookup
    matches the hash of the presented token, and the plaintext crosses the wire
    ONCE at issuance. ``expires_at`` is the credential's OWN lifetime clock —
    ``issued_at`` + the lifetime constant, set at issuance and re-set at every renewal
    (PB-367 agent-renew un-chained it from the anchor session's expiry; the anchor columns
    remain as grant evidence). ``issued_at`` anchors the cap check (``now < issued_at + cap``).
    The C-1 admission check composes the credential's own state with the grant's standing: the
    owning session ROW must exist (revocation deletes it — the kill switch) and the grantor user
    must be active; session idle expiry no longer ends the credential's reach.

    ``owning_session_id`` / ``owning_token_jti`` are FK-free by the same C-2 reasoning as the
    registry's anchor columns: the C-1 check refuses when the session record is ABSENT
    (fail-closed), and a cascade would erase the row that proves the agent existed under it.

    ``superseded_at`` is ROTATION bookkeeping, not a revocation surface: a renewal stamps the
    credential it re-issues from, and only the newest credential is admitted and renews. It is
    deliberately NOT named ``revoked_at`` and enters no revocation census — the epoch-census law
    (043) and PB-367 C-4 still put the agent REVOCATION arm in the leg that also adds its trigger.
    """

    __tablename__ = "agent_credentials"

    id = Column(Integer, primary_key=True)
    agent_pk = Column(
        Integer,
        ForeignKey("agents.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
        comment="The registry row this credential was issued against — the verified binding, referenced not restated",
    )
    token_hash = Column(
        String(64),
        unique=True,
        nullable=False,
        comment="sha256 of the bearer the agent presents at the door (sessions-plane shape, #920 H3: the lookup value, returned once at issuance, never at rest)",
    )
    issued_at = Column(
        DateTime(timezone=True),
        nullable=False,
        comment="Issuance instant — the cap check's anchor (now < issued_at + cap)",
    )
    expires_at = Column(
        DateTime(timezone=True),
        nullable=False,
        comment="The credential's OWN lifetime clock: issued_at + the lifetime constant, set at issuance and re-set at every renewal (PB-367 agent-renew). No session refresh or idle expiry moves it; at/after it, the re-grant ceremony is required",
    )
    owning_session_id = Column(
        Integer,
        nullable=False,
        comment="The owning session's row id — C-1 reads its ROW EXISTENCE at every door contact, the revocation kill switch (NO FK: absence is a refusal, not a cascade)",
    )
    owning_token_jti = Column(
        String(64),
        nullable=False,
        comment="The session credential the binding was anchored to — evidence, readable back (NO FK, C-2 posture)",
    )
    superseded_at = Column(
        DateTime(timezone=True),
        nullable=True,
        comment="When a renewal re-issued from THIS credential — stamped, never a revocation (the C-4 arm is separate). NULL = the newest credential; only the newest is admitted and renews",
    )
