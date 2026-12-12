# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Admin operation endpoints."""

import hashlib
import hmac
import json
import logging
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal

from core.utils.cert_serial import SERIAL_HEX_MIN_WIDTH, canonical_serial, serial_match_clause
from core.utils.entropy import get_secure_token
from fastapi import APIRouter, Body, Depends, HTTPException, Path, Request, status
from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .. import metrics, revocation_record
from ..audit_lifecycle import (
    ADMIN_CERT_REVOKED,
    COMMAND_POLICY_CHANGED,
    ENROLLMENT_TOKEN_ISSUED,
    ENROLLMENT_TOKEN_REVOKED,
    EXECUTOR_CERT_REVOKED,
    EXECUTOR_ENROLLMENT_TOKEN_CREATED,
    EXECUTOR_REVOKED,
    EXPORT_PACK_BUILT,
    EXPORT_PACK_REFUSED,
    KEY_VERSION_DEACTIVATED,
    KEY_VERSION_REVOKED,
    KEY_VERSION_ROLLED_BACK,
    KEY_VERSION_ROTATED,
    USER_CREATED,
    USER_DELETED,
    USER_REENROLLED,
    USER_UPDATED,
    audit_lifecycle,
)
from ..dependencies import enrollment_manager, get_current_user, get_db, require_admin
from ..rate_limit import rate_limit_admin_token_gen
from ..revocation_read import bounded_read, for_site
from ..utils.executor_id import validate_executor_id
from ..utils.token_binding import compute_binding_hash
from ..utils.user_id import USER_ID_PATTERN

router = APIRouter()
logger = logging.getLogger("venya.server")


# --- Request/Response models ---


# --- Admin-plane string validation (#356, ruled 2026-10-02) ---------------
# Enumerated from source (values that writers/consumers actually use):
#   status: users lifecycle values — session_manager.is_user_active gates on
#     "active"; "pending_enrollment" is set by enroll/create paths; "disabled"
#     has no other writer (admin configure-user IS the disable mechanism).
#   auth_mode (admin-plane request models): "security-key" (init/recovery/
#     default) and "webauthn" (enroll completion). "mtls" is daemon-set on the
#     executor registration path (executors.py) by direct ORM — intentionally
#     NOT operator-assignable here (fail-closed: it would hand a human row a
#     mode whose auth depends on a cert-header the caller cannot present).
#   preset: the values the executor actually enforces (command_validator.py).
#   user_id pattern: mirrors the alembic-009 CHECK on users.user_id
#     (EXECUTOR_ID_PATTERN; String(64)). Route-layer reject = 422 PRE-commit,
#     never the 500 class where junk dies inside the transaction (#289/#334
#     lineage). The expression itself now lives in server.utils.user_id, shared
#     with every other writer of users.user_id (#517); this module keeps
#     importing it under the name its fields and path params already use.
USER_ID_PATH = Annotated[str, Path(pattern=USER_ID_PATTERN)]
UserStatus = Literal["pending_enrollment", "active", "disabled"]
AdminAuthMode = Literal["security-key", "webauthn"]
PolicyPreset = Literal["strict", "balanced", "permissive"]


class AdminEnrollRequest(BaseModel):
    model_config = {"extra": "forbid"}  # #357 sweep: silent-drop dies here (repo-wide extra=forbid ruling)

    user_id: str = Field(..., description="User ID to enroll", pattern=USER_ID_PATTERN)
    auth_mode: AdminAuthMode = Field("security-key", description="Auth mode")


class AdminEnrollResponse(BaseModel):
    enrolled: bool
    user_id: str
    auth_mode: str
    enrollment_token: str | None = None


class AdminCreateUserRequest(BaseModel):
    model_config = {"extra": "forbid"}  # #357 sweep: silent-drop dies here (repo-wide extra=forbid ruling)

    username: str = Field(..., description="User ID (e.g. 'jsmith')", pattern=USER_ID_PATTERN)
    # #520: bounded width field — User.display_name is String(128)
    # (models.py:49); over-width rejected 422 pre-DB, never a psycopg 500
    # after the ceremony-free create begins (#334 posture, reused).
    display_name: str | None = Field(None, description="Human-readable name", max_length=128)
    roles: list[str] = Field(default_factory=list, description="Role names to assign")


class AdminCreateUserResponse(BaseModel):
    user_id: str
    status: str
    enrollment_token: str
    expires_in_seconds: int = 900


class AdminReEnrollResponse(BaseModel):
    user_id: str
    # #482 option (a): the route mutates the user to pending_enrollment and
    # reports it, so the CLI's Status line is server truth, not a phantom key.
    status: str
    enrollment_token: str
    expires_in_seconds: int = 900
    credentials_deactivated: int = 0
    tokens_revoked: int = 0


class AdminUserTokenListResponse(BaseModel):
    tokens: list[dict]


class AdminUserTokenCreateResponse(BaseModel):
    user_id: str
    enrollment_token: str
    expires_in_seconds: int = 900
    previous_tokens_revoked: int = 0


class AdminTokenRevokeResponse(BaseModel):
    """What a revoke attempt did. #671: the id is plane-tagged, so it echoes back as a string."""

    revoked: bool
    token_id: str


class AdminRemoveRequest(BaseModel):
    model_config = {"extra": "forbid"}  # #357 sweep: silent-drop dies here (repo-wide extra=forbid ruling)

    user_id: str = Field(..., description="User ID to remove", pattern=USER_ID_PATTERN)


class AdminRemoveResponse(BaseModel):
    removed: bool
    user_id: str


class AdminUserListResponse(BaseModel):
    users: list[dict]


class AdminConfigureUserRequest(BaseModel):
    model_config = {"extra": "forbid"}  # #357 sweep: silent-drop dies here (repo-wide extra=forbid ruling)

    # #520 second writer site (configure_user): same column, same bound.
    display_name: str | None = Field(None, max_length=128)
    status: UserStatus | None = None
    auth_mode: AdminAuthMode | None = None
    # #625: the `session_timeout` field is gone from this model and from the write below.
    # The `users.session_timeout` COLUMN stays (per the ruling): it is `NOT NULL
    # server_default="900"` (001_initial_schema.py:37), so it cannot express "unset", and
    # dropping it is not worth a migration in the beta window. Nothing reads it — see
    # packages/server/tests/test_admin_session_timeout_dead_write_625.py for the sweep that
    # keeps it that way. An operator who PUTs the old key now gets a 422 (extra="forbid",
    # #357), never a silent no-op.


class AdminConfigureUserResponse(BaseModel):
    configured: bool
    user_id: str


class AdminKeyVersionListResponse(BaseModel):
    versions: list[dict]


class AdminKeyVersionRotateRequest(BaseModel):
    """Rotation takes no parameters under single-KEK bookkeeping semantics.

    The former ``new_key`` field advertised per-version key material that
    never existed (the KEK derives from the install passphrase); removed
    with the option-2 ruling — zero callers existed.

    extra="forbid" (#355, the #289 house fix): the CLI's former
    ``new_key_path`` post was silently discarded under the default
    ignore — unknown keys on this control-plane route are a loud 422.
    """

    model_config = {"extra": "forbid"}


class AdminKeyVersionRotateResponse(BaseModel):
    job_id: int
    status: str
    old_key_version_id: int | None
    new_key_version_id: int | None
    note: str = Field("", description="Rotation semantics note (single-KEK: no secret re-wrap)")


class AdminKeyVersionRollbackRequest(BaseModel):
    model_config = {"extra": "forbid"}  # #357 sweep: silent-drop dies here (repo-wide extra=forbid ruling)

    job_id: int


class AdminKeyVersionRollbackResponse(BaseModel):
    rolled_back: bool
    job_id: int
    restored_secrets_count: int


class AdminSetCommandPolicyRequest(BaseModel):
    # extra="forbid" (ticket cli-set-policy-custom-key-mismatch #289 Q4):
    # pydantic's default-ignore silently dropped a dead CLI key while the
    # caller saw success. Unknown keys on this control-plane route are now a
    # 422, never a no-op.
    model_config = {"extra": "forbid"}

    preset: PolicyPreset = Field("balanced", description="Policy preset: strict, balanced, permissive")
    custom_allowed_commands: list[str] | None = None
    custom_dangerous_patterns: list[str] | None = None


class AdminSetCommandPolicyResponse(BaseModel):
    policy_name: str
    preset: str
    updated: bool


class AdminAddAllowedCommandRequest(BaseModel):
    model_config = {"extra": "forbid"}  # #357 sweep: silent-drop dies here (repo-wide extra=forbid ruling)

    command_path: str = Field(..., description="Absolute path to allowed command")


class AdminAddAllowedCommandResponse(BaseModel):
    added: bool
    command_path: str


class AdminGetCommandPolicyResponse(BaseModel):
    policy_name: str
    preset: str
    allowed_commands: list[str]
    dangerous_patterns: list[str]
    configured: bool
    updated_at: datetime | None = None


class AdminKeyVersionDeactivateResponse(BaseModel):
    deactivated: bool
    version_id: int
    version_label: str


class AdminKeyVersionRevokeResponse(BaseModel):
    revoked: bool
    version_id: int
    version_label: str


class AdminKeyRotationStatusResponse(BaseModel):
    jobs: list[dict]


class AdminKeyRotationJobRollbackRequest(BaseModel):
    model_config = {"extra": "forbid"}  # #357 sweep: silent-drop dies here (repo-wide extra=forbid ruling)

    job_id: int


class AdminKeyRotationJobRollbackResponse(BaseModel):
    rolled_back: bool
    job_id: int
    restored_secrets_count: int


class AdminRevokeExecutorRequest(BaseModel):
    """Optional body for the serial form of executor revocation."""

    model_config = {"extra": "forbid"}  # #357 sweep: silent-drop dies here (repo-wide extra=forbid ruling)

    serial: str | None = Field(
        default=None,
        description=(
            "Specific certificate serial (hex) to revoke WITHOUT revoking the "
            "executor identity. Omit for the identity form (terminal)."
        ),
    )


class AdminRevokeExecutorResponse(BaseModel):
    revoked: bool
    executor_id: str
    serial_number: str | None = None
    # #687, serial-form duplicate only: when the path executor_id disagrees with the owner the
    # revocation row stored, `executor_id` names the STORED owner and these two carry the attempt.
    # Both default to None and the route serializes with response_model_exclude_none, so a
    # correctly-paired repeat answers with exactly the three keys it always sent.
    requested_executor_id: str | None = None
    executor_id_mismatch: bool | None = None


class AdminRemoveExecutorResponse(BaseModel):
    removed: bool
    executor_id: str
    revoked_serial: str | None = None


class AdminEnrollExecutorResponse(BaseModel):
    executor_id: str
    enrollment_token: str
    expires_in_seconds: int
    expires_at: str
    #: #753: how many previous ACTIVE tokens this mint replaced (0 when the id had
    #: none). The printed output says which act was taken, so the count ships beside
    #: the token rather than living only in the ledger.
    revoked_previous_tokens: int


class AdminExecutorTokenInfo(BaseModel):
    """One row of an executor's enrollment-token occupancy — #753's read path.

    State and timestamps only: no token material (not the hash, never the plaintext)
    leaves this endpoint. The field contract's secret-material class (R-3027) is what
    keeps it that way, and occupancy is the point — an operator asks this instead of
    opening psql.
    """

    token_id: int
    state: str
    created_at: datetime | None
    expires_at: datetime
    created_by: str


class AdminExecutorTokenListResponse(BaseModel):
    executor_id: str
    tokens: list[AdminExecutorTokenInfo]


class AdminExecutorInfo(BaseModel):
    executor_id: str
    serial_number: str
    fingerprint: str
    not_before: datetime
    not_after: datetime
    version: str | None = None


class AdminExecutorListResponse(BaseModel):
    executors: list[AdminExecutorInfo]


# --- Helper functions ---


# --- Endpoints ---


@router.post(
    "/admin/enroll",
    response_model=AdminEnrollResponse,
    status_code=status.HTTP_201_CREATED,
)
async def admin_enroll(
    req: AdminEnrollRequest,
    request: Request,
    auth_user: dict = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdminEnrollResponse:
    """Enroll a new user (admin only).

    Creates an enrollment token that the user can use to complete onboarding.
    DEPRECATED: Use POST /admin/users instead.
    """
    try:

        from core.iam.enrollment_manager import EnrollmentError
        from core.iam.models import User

        em = enrollment_manager(db, request)

        # Check if user already exists
        existing = db.query(User).filter(User.user_id == req.user_id).first()
        if existing:
            raise EnrollmentError(f"User '{req.user_id}' already exists")

        # Create user
        user = User(
            user_id=req.user_id,
            status="pending_enrollment",
            auth_mode=req.auth_mode,
        )
        db.add(user)
        db.flush()

        # Create enrollment token
        token, plaintext = em.create_enrollment_token(user.user_id)
        config = getattr(request.app.state, "config", None)
        if config and config.recovery_code_pepper:
            token.binding_hash = compute_binding_hash(req.user_id, plaintext, config.recovery_code_pepper)
        audit_lifecycle(
            db,
            USER_CREATED,
            auth_user.get("user_id"),
            {
                "target_user_id": req.user_id,
                "roles": [],
                "enrollment_token_created": True,  # nosec B105 — audit bool flag, not a token value
            },
        )
        db.commit()

        return AdminEnrollResponse(
            enrolled=True,
            user_id=req.user_id,
            auth_mode=req.auth_mode,
            enrollment_token=plaintext,
        )
    except HTTPException:
        raise
    except EnrollmentError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e),
        )
    except Exception:
        logger.exception("Enrollment failed")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Enrollment failed",
        )


@router.post(
    "/admin/users",
    response_model=AdminCreateUserResponse,
    status_code=status.HTTP_201_CREATED,
)
async def admin_create_user(
    req: AdminCreateUserRequest,
    request: Request,
    auth_user: dict = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdminCreateUserResponse:
    """Create a new user and enrollment token (admin only).

    Phase 1: Admin creates user + enrollment token in one call.
    The admin delivers the token to the user out-of-band.
    """
    try:

        from core.iam.enrollment_manager import EnrollmentError
        from core.iam.models import Role, User
        from core.iam.role_manager import RoleManager, SeparationOfDutiesError

        from .roles import _audit_sod_denied

        em = enrollment_manager(db, request)
        role_manager = RoleManager(db)

        # Check if user already exists
        existing = db.query(User).filter(User.user_id == req.username).first()
        if existing:
            raise EnrollmentError(f"User '{req.username}' already exists")

        # sod-bypass-admin-create-user: memberships are minted through the
        # ONE enforcement point (core RoleManager.add_member — SoD ruling 2'),
        # never by direct ORM. The user + grants live in a SAVEPOINT: a
        # mid-loop refusal rolls the partial work back WITHOUT a route-level
        # rollback on the get_db-owned session (dependencies.get_db contract),
        # so the denial-side commit that follows carries the event ONLY —
        # no phantom user, no partial memberships, no user_created lifecycle
        # row (admin-lifecycle-audit-events complete-or-nothing posture).
        try:
            with db.begin_nested():
                user = User(
                    user_id=req.username,
                    display_name=req.display_name,
                    status="pending_enrollment",
                )
                db.add(user)
                db.flush()

                # Assign roles
                for role_name in req.roles:
                    role = db.query(Role).filter(Role.name == role_name).first()
                    if role is None:
                        raise EnrollmentError(f"Role '{role_name}' not found")
                    role_manager.add_member(user_id=user.user_id, role_id=role.id)
        except SeparationOfDutiesError as e:
            _audit_sod_denied(db, auth_user, action="add_member", error=e)
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=str(e),
            )

        # Create enrollment token
        token, plaintext = em.create_enrollment_token(user.user_id)
        config = getattr(request.app.state, "config", None)
        if config and config.recovery_code_pepper:
            token.binding_hash = compute_binding_hash(req.username, plaintext, config.recovery_code_pepper)
        audit_lifecycle(
            db,
            USER_CREATED,
            auth_user.get("user_id"),
            {
                "target_user_id": req.username,
                "roles": list(req.roles or []),
                "enrollment_token_created": True,  # nosec B105 — audit bool flag, not a token value
            },
        )
        db.commit()
        metrics.TOKEN_CREATED.labels(type="user").inc()

        logger.info(
            "Admin created user '%s' (ID: %d) with roles: %s",
            req.username,
            user.id,
            req.roles,
        )

        return AdminCreateUserResponse(
            user_id=req.username,
            status="pending_enrollment",
            enrollment_token=plaintext,
            expires_in_seconds=int(em.config.token_expiry.total_seconds()),
        )
    except HTTPException:
        raise
    except EnrollmentError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e),
        )
    except Exception:
        logger.exception("User creation failed")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User creation failed",
        )


@router.delete(
    "/admin/users/{user_id}",
    response_model=AdminRemoveResponse,
    status_code=status.HTTP_200_OK,
)
async def admin_remove(
    user_id: USER_ID_PATH,
    auth_user: dict = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdminRemoveResponse:
    """Remove a user (admin only).

    #443 lockout guards, both answered BEFORE anything is deleted: a caller
    cannot delete their own account, and nobody can delete the only user
    holding the ``admin`` role — either action leaves the deployment with no
    way to administer it. Both refusals answer 409 (the same-file precedent of
    admin_remove_executor's refused-while-history-retained 409) and land an
    admin_lockout_denied audit row; neither discloses who the admins are.
    """
    try:
        from core.iam.models import (
            ElevationToken,
            EnrollmentToken,
            ExecutionSession,
            ExecutorCert,
            RoleMember,
            Secret,
            SecretRole,
            Session,
            SessionSecret,
            User,
            WebAuthnCredential,
        )
        from core.iam.role_manager import AdminLockoutError, RoleManager
        from sqlalchemy import select

        from .roles import _audit_lockout_denied

        user = db.query(User).filter(User.user_id == user_id).first()
        if user is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"User not found: {user_id}",
            )

        # One enforcement point for both destructive routes (#443 acceptance
        # criterion 3): the shared core guard, not a copy of its rules here.
        # role_id omitted = the whole user is going, every membership with it.
        try:
            RoleManager(db).assert_removal_keeps_admin(
                user_id,
                caller_user_id=auth_user.get("user_id"),
            )
        except AdminLockoutError as e:
            _audit_lockout_denied(db, auth_user, action="remove_user", error=e)
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=str(e),
            )

        # Remove every dependent BEFORE the ORM delete, in FK-dependency
        # order (join rows first). The user-delete flush null-outs the FKs
        # of any relationship the ORM knows about; those columns are NOT
        # NULL (some are primary keys), so an untouched dependent crashes
        # the cascade (#425 DEFECT B — the credential case).
        secret_ids = select(Secret.id).where(Secret.created_by == user.user_id)
        exec_session_ids = select(ExecutionSession.id).where(ExecutionSession.user_id == user.user_id)
        # Remove role memberships
        memberships_removed = db.query(RoleMember).filter(RoleMember.user_id == user_id).delete()
        # Remove sessions
        sessions_revoked = db.query(Session).filter(Session.user_id == user_id).delete()
        # Remove enrollment tokens (user_id is String FK to users.user_id)
        tokens_revoked = db.query(EnrollmentToken).filter(EnrollmentToken.user_id == user.user_id).delete()
        # Remove WebAuthn credentials, elevation tokens, executor certs
        credentials_removed = db.query(WebAuthnCredential).filter(WebAuthnCredential.user_id == user.user_id).delete()
        elevations_removed = db.query(ElevationToken).filter(ElevationToken.user_id == user.user_id).delete()
        executor_certs_removed = db.query(ExecutorCert).filter(ExecutorCert.executor_id == user.user_id).delete()
        # Secret/execution history: the join tables have no DB-level
        # cascade, so they go before their parents.
        session_secrets_removed = (
            db.query(SessionSecret)
            .filter(SessionSecret.secret_id.in_(secret_ids) | SessionSecret.session_id.in_(exec_session_ids))
            .delete()
        )
        secret_scopes_removed = db.query(SecretRole).filter(SecretRole.secret_id.in_(secret_ids)).delete()
        secrets_removed = db.query(Secret).filter(Secret.created_by == user.user_id).delete()
        exec_sessions_removed = db.query(ExecutionSession).filter(ExecutionSession.user_id == user.user_id).delete()
        # Remove the user
        db.delete(user)
        audit_lifecycle(
            db,
            USER_DELETED,
            auth_user.get("user_id"),
            {
                "target_user_id": user_id,
                "memberships_removed": memberships_removed,
                "sessions_revoked": sessions_revoked,
                "tokens_revoked": tokens_revoked,
                "credentials_removed": credentials_removed,
                "elevations_removed": elevations_removed,
                "executor_certs_removed": executor_certs_removed,
                "secrets_removed": secrets_removed,
                "secret_scopes_removed": secret_scopes_removed,
                "session_secrets_removed": session_secrets_removed,
                "exec_sessions_removed": exec_sessions_removed,
            },
        )
        db.commit()

        logger.info("Admin removed user: %s", user_id)
        return AdminRemoveResponse(removed=True, user_id=user_id)
    except HTTPException:
        raise
    except Exception:
        logger.exception("User removal failed")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User removal failed",
        )


@router.get(
    "/admin/users",
    response_model=AdminUserListResponse,
)
async def admin_list_users(
    _: dict = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdminUserListResponse:
    """List all registered users (admin only)."""
    from core.iam.models import User

    users = db.query(User).order_by(User.enrolled_at).all()
    result = [
        {
            "user_id": u.user_id,
            "display_name": u.display_name,
            "status": u.status,
            "auth_mode": u.auth_mode,
            "enrolled_at": u.enrolled_at.isoformat() if u.enrolled_at else None,
            "session_timeout": u.session_timeout,
        }
        for u in users
    ]
    return AdminUserListResponse(users=result)


@router.put(
    "/admin/users/{user_id}",
    response_model=AdminConfigureUserResponse,
)
async def admin_configure_user(
    user_id: USER_ID_PATH,
    req: AdminConfigureUserRequest,
    request: Request,
    auth_user: dict = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdminConfigureUserResponse:
    """Configure user settings (admin only).

    #486: a ``status`` write is answered by the SAME lockout rule the removal
    routes use, before anything is written. Disabling the only usable admin
    keeps the ``admin`` roster intact, so the removal guards stay silent while
    the login path dies — ``is_user_active`` refuses every session for that
    account and recovery-code reissue needs an account that can still sign in.
    The refusal answers 409 and lands an ``admin_lockout_denied`` row exactly
    like the removal refusals, and discloses no other user id.
    """
    from core.iam.models import User
    from core.iam.role_manager import AdminLockoutError, RoleManager

    from .roles import _audit_lockout_denied

    try:
        user = db.query(User).filter(User.user_id == user_id).first()
        if user is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"User not found: {user_id}",
            )

        if req.status is not None:
            # Guard BEFORE any attribute write, and inside the route's existing
            # failure posture (the shape admin_remove uses): an unexpected
            # internal fault stays a loud 400, never a bare 500.
            try:
                RoleManager(db).assert_status_change_keeps_admin(user_id, req.status)
            except AdminLockoutError as e:
                _audit_lockout_denied(db, auth_user, action="configure_user", error=e)
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=str(e),
                )

        changed_fields: list[str] = []
        if req.display_name is not None:
            user.display_name = req.display_name
            changed_fields.append("display_name")
        if req.status is not None:
            user.status = req.status
            changed_fields.append("status")
        if req.auth_mode is not None:
            user.auth_mode = req.auth_mode
            changed_fields.append("auth_mode")
        # #625: no `session_timeout` write here. The column is stored but read by no
        # expiry decision (`create_session` takes the GLOBAL session config at
        # core/iam/session_manager.py:139 while holding the User row), so writing it
        # produced a real DB write and an audit claim of a change with no effect.

        audit_lifecycle(
            db,
            USER_UPDATED,
            auth_user.get("user_id"),
            {"target_user_id": user_id, "changed_fields": changed_fields},
        )
        db.commit()
        return AdminConfigureUserResponse(configured=True, user_id=user_id)
    except HTTPException:
        raise
    except Exception:
        logger.exception("User configuration failed")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User configuration failed",
        )


@router.get(
    "/admin/key-versions",
    response_model=AdminKeyVersionListResponse,
)
async def admin_key_version_list(
    _: dict = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdminKeyVersionListResponse:
    """List all key versions (admin only)."""
    from core.iam.models import KeyVersion

    versions = db.query(KeyVersion).order_by(KeyVersion.created_at.desc()).all()
    result = [
        {
            "id": v.id,
            "version_label": v.version_label,
            "active": v.active,
            "rotation_pending": v.rotation_pending,
            "created_at": v.created_at.isoformat() if v.created_at else None,
        }
        for v in versions
    ]
    return AdminKeyVersionListResponse(versions=result)


NO_REWRAP_NOTE = "no re-wrap: single-KEK alpha semantics"


@router.post(
    "/admin/key-versions/rotate",
    response_model=AdminKeyVersionRotateResponse,
)
async def admin_key_version_rotate(
    req: AdminKeyVersionRotateRequest,
    admin: dict = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdminKeyVersionRotateResponse:
    """Rotate the active key version synchronously (admin only).

    Label-boundary rotation under single-KEK alpha semantics: there is no
    per-version key material (the KEK derives from the install passphrase)
    and secret decryption never consults key_versions, so NO secrets are
    re-wrapped. Existing secrets keep their stored label and remain
    decryptable; new secrets receive the new label via
    GET /key-versions/active. The rotation job is terminal ("completed")
    when this request returns. The at-most-one-active invariant is enforced
    by the uq_key_versions_single_active partial unique index (migration
    028) — a lost concurrency race surfaces as 409, never a second active
    version.
    """
    import uuid

    from core.iam.models import KeyRotationJob, KeyVersion, Secret

    now = datetime.now(UTC)
    try:
        active_version = (
            db.query(KeyVersion).filter(KeyVersion.active.is_(True)).order_by(KeyVersion.created_at.desc()).first()
        )
        old_id = active_version.id if active_version else None

        # Deactivate ALL active versions (normally exactly one; the partial
        # unique index makes more unreachable on migrated databases).
        db.query(KeyVersion).filter(KeyVersion.active.is_(True)).update(
            {KeyVersion.active: False}, synchronize_session=False
        )

        new_version = KeyVersion(
            version_label=f"v{uuid.uuid4().hex[:8]}",
            active=True,
            rotation_pending=False,
        )
        db.add(new_version)
        db.flush()

        job = KeyRotationJob(
            status="completed",
            old_key_version_id=old_id,
            new_key_version_id=new_version.id,
            total_secrets=db.query(Secret).count(),
            completed_secrets=0,  # truthful: nothing is re-wrapped (single KEK)
            failed_count=0,
            started_at=now,
            completed_at=now,
        )
        db.add(job)
        audit_lifecycle(
            db,
            KEY_VERSION_ROTATED,
            admin.get("user_id"),
            {
                "old_key_version_id": old_id,
                "new_key_version_id": new_version.id,
                "rotation_job_id": job.id,
            },
        )
        db.commit()
    except IntegrityError:
        # Lost a concurrent-rotation race — the partial unique index caught
        # it. get_db rolls the session back when this HTTPException escapes
        # (routes must not touch rollback/close themselves).
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Concurrent rotation committed first; re-check GET /key-versions/active",
        )
    except HTTPException:
        raise
    except Exception:
        logger.exception("Key rotation failed")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Key rotation failed",
        )

    logger.info(
        "Rotated key version %s -> %s (job %d; %s)",
        old_id,
        new_version.version_label,
        job.id,
        NO_REWRAP_NOTE,
    )
    return AdminKeyVersionRotateResponse(
        job_id=job.id,
        status="completed",
        old_key_version_id=old_id,
        new_key_version_id=new_version.id,
        note=NO_REWRAP_NOTE,
    )


def _rollback_key_rotation(db: Session, job_id: int, actor_user_id: str | None) -> int:
    """Flip the active key version back for a completed rotation job.

    Shared by both rollback routes. Under single-KEK semantics no secrets
    were ever re-wrapped, so there is nothing to restore at the secret
    level — rollback reactivates the job's OLD key version, deactivates the
    new one, and marks the job rolled_back. Only the MOST RECENT job can be
    rolled back: flipping under a newer rotation would silently undo it.

    Returns the legacy re-wrap count (structurally 0 post-fix; counted for
    pre-fix job rows whose KeyRotationSecret entries may exist).
    """
    from core.iam.models import KeyRotationJob, KeyRotationSecret, KeyVersion

    job = db.query(KeyRotationJob).filter(KeyRotationJob.id == job_id).first()
    if job is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Rotation job {job_id} not found",
        )
    if job.status != "completed":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Rotation job {job_id} has status {job.status!r}; only 'completed' rotations can be rolled back",
        )
    latest = db.query(KeyRotationJob).order_by(KeyRotationJob.id.desc()).first()
    if latest is not None and latest.id != job.id:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"Rotation job {job_id} is not the most recent rotation (job {latest.id} is); "
                "roll that one back first"
            ),
        )
    if job.old_key_version_id is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Rotation job {job_id} created the first key version; there is no prior version to reactivate",
        )
    old_version = db.query(KeyVersion).filter(KeyVersion.id == job.old_key_version_id).first()
    if old_version is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Prior key version {job.old_key_version_id} no longer exists",
        )

    restored = (
        db.query(KeyRotationSecret)
        .filter(
            KeyRotationSecret.rotation_job_id == job_id,
            KeyRotationSecret.status == "rotated",
        )
        .count()
    )

    db.query(KeyVersion).filter(KeyVersion.active.is_(True)).update(
        {KeyVersion.active: False}, synchronize_session=False
    )
    old_version.active = True
    job.status = "rolled_back"
    job.rolled_back_at = datetime.now(UTC)
    # #301 Q6: single audit write inside the shared helper — both rollback
    # routes ride it; the row rides the rollback's own commit (same txn).
    audit_lifecycle(
        db,
        KEY_VERSION_ROLLED_BACK,
        actor_user_id,
        {"rotation_job_id": job.id, "reactivated_key_version_id": old_version.id},
    )
    db.commit()

    logger.info(
        "Rolled back rotation job %d: reactivated key version %d "
        "(%d re-wrapped secrets restored — none are re-wrapped under single-KEK semantics)",
        job_id,
        old_version.id,
        restored,
    )
    return restored


@router.post(
    "/admin/key-versions/rollback",
    response_model=AdminKeyVersionRollbackResponse,
    status_code=status.HTTP_200_OK,
)
async def admin_key_version_rollback(
    req: AdminKeyVersionRollbackRequest,
    admin: dict = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdminKeyVersionRollbackResponse:
    """Roll back the most recent completed rotation (admin only).

    Reactivates the prior key version and marks the job rolled_back.
    restored_secrets_count is 0 under single-KEK semantics (no secret was
    ever re-wrapped). 404 for a missing job; 409 for non-completed,
    non-latest, or first-ever rotations.
    """
    try:
        restored = _rollback_key_rotation(db, req.job_id, admin.get("user_id"))
    except HTTPException:
        raise
    except Exception:
        logger.exception("Key rotation rollback failed")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Key rotation rollback failed",
        )
    return AdminKeyVersionRollbackResponse(
        rolled_back=True,
        job_id=req.job_id,
        restored_secrets_count=restored,
    )


@router.post(
    "/admin/command-policy",
    response_model=AdminSetCommandPolicyResponse,
    status_code=status.HTTP_200_OK,
)
async def admin_set_command_policy(
    req: AdminSetCommandPolicyRequest,
    admin: dict = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdminSetCommandPolicyResponse:
    """Set executor command policy (admin only)."""
    try:
        from core.iam.models import CommandPolicy

        policy = db.query(CommandPolicy).filter(CommandPolicy.policy_name == "default").first()

        if policy is None:
            policy = CommandPolicy(
                policy_name="default",
                preset=req.preset,
            )
            db.add(policy)

        policy.preset = req.preset
        if req.custom_allowed_commands is not None:
            policy.allowed_commands = json.dumps(req.custom_allowed_commands)
        if req.custom_dangerous_patterns is not None:
            policy.dangerous_patterns = json.dumps(req.custom_dangerous_patterns)
        policy.updated_at = datetime.now(UTC)

        # Audit the control-plane change (ticket
        # command-policy-no-server-executor-propagation): the row now ENFORCES
        # fleet-wide via heartbeat propagation, so who changed what and when
        # is security-relevant, not cosmetic. Migrated to the single writer
        # (#301 Q5): same event string, same fields, and the row now RIDES
        # the action's commit instead of trailing a second one.
        audit_lifecycle(
            db,
            COMMAND_POLICY_CHANGED,
            admin.get("user_id", "unknown"),
            {
                "policy_name": "default",
                "preset": req.preset,
                "custom_allowed_commands": req.custom_allowed_commands,
                "custom_dangerous_patterns": req.custom_dangerous_patterns,
                "session_id": str(admin["session_id"]) if admin.get("session_id") else None,
            },
        )
        db.commit()
        # #921 E2: the heartbeat/register payload cache in routes/executors.py
        # serves this row; a write here invalidates it so the next beat carries
        # the new policy without waiting for the TTL backstop.
        from .executors import invalidate_default_command_policy_cache

        invalidate_default_command_policy_cache()
        return AdminSetCommandPolicyResponse(
            policy_name="default",
            preset=req.preset,
            updated=True,
        )
    except Exception:
        logger.exception("Command policy update failed")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Command policy update failed",
        )


@router.get(
    "/admin/command-policy",
    response_model=AdminGetCommandPolicyResponse,
    status_code=status.HTTP_200_OK,
)
async def admin_get_command_policy(
    _: dict = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdminGetCommandPolicyResponse:
    """Read the server-stored executor command policy (admin only).

    Read-only counterpart of POST /admin/command-policy — the CLI's
    `venya admin get-command-policy` always answered 405 because only the
    POST method was ever registered (ticket admin-get-command-policy-405).

    Semantics (deliberately honest):
    - Reports what the admin API STORED. An unconfigured policy (no row)
      answers the built-in default shape (preset "balanced", empty custom
      lists, configured=False); GET never mutates.
    - Server→executor propagation IS wired (ticket
      command-policy-no-server-executor-propagation, merged 861a682): this
      stored row rides the ADDITIVE `command_policy` field of the
      registration/heartbeat responses and ENFORCES fleet-wide on each
      executor's next heartbeat (~30 s); a null dangerous list leaves the
      executor's built-in set, a list REPLACES it. Pre-propagation daemons
      ignore the field and keep their executor.toml policy. This route
      reports server state, not a live per-executor read-back.
    """
    from core.iam.models import CommandPolicy

    policy = db.query(CommandPolicy).filter(CommandPolicy.policy_name == "default").first()
    if policy is None:
        return AdminGetCommandPolicyResponse(
            policy_name="default",
            preset="balanced",
            allowed_commands=[],
            dangerous_patterns=[],
            configured=False,
            updated_at=None,
        )
    try:
        allowed = json.loads(policy.allowed_commands) if policy.allowed_commands else []
        patterns = json.loads(policy.dangerous_patterns) if policy.dangerous_patterns else []
    except (ValueError, TypeError):
        logger.exception("Stored command policy contains malformed JSON")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Stored command policy is malformed",
        )
    return AdminGetCommandPolicyResponse(
        policy_name=policy.policy_name,
        preset=policy.preset,
        allowed_commands=allowed,
        dangerous_patterns=patterns,
        configured=True,
        updated_at=policy.updated_at,
    )


@router.post(
    "/admin/command-policy/allowed",
    response_model=AdminAddAllowedCommandResponse,
    status_code=status.HTTP_200_OK,
)
async def admin_add_allowed_command(
    req: AdminAddAllowedCommandRequest,
    admin: dict = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdminAddAllowedCommandResponse:
    """Add a command to the allowlist (admin only)."""
    try:
        from core.iam.models import CommandPolicy

        policy = db.query(CommandPolicy).filter(CommandPolicy.policy_name == "default").first()

        already_present = False
        if policy is None:
            policy = CommandPolicy(
                policy_name="default",
                preset="balanced",
                allowed_commands=json.dumps([req.command_path]),
            )
            db.add(policy)
        else:
            allowed = json.loads(policy.allowed_commands) if policy.allowed_commands else []
            if req.command_path not in allowed:
                allowed.append(req.command_path)
                policy.allowed_commands = json.dumps(allowed)
            else:
                already_present = True

            policy.updated_at = datetime.now(UTC)

        audit_lifecycle(
            db,
            COMMAND_POLICY_CHANGED,
            admin.get("user_id", "unknown"),
            {
                "change": "allowed_command_added",
                "command_path": req.command_path,
                "already_present": already_present,
            },
        )
        db.commit()
        return AdminAddAllowedCommandResponse(added=True, command_path=req.command_path)
    except Exception:
        logger.exception("Allowed-command update failed")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Allowed-command update failed",
        )


@router.post(
    "/admin/key-versions/{version_id}/deactivate",
    response_model=AdminKeyVersionDeactivateResponse,
    status_code=status.HTTP_200_OK,
)
async def admin_key_version_deactivate(
    version_id: int,
    admin: dict = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdminKeyVersionDeactivateResponse:
    """Deactivate a key version (admin only).

    Marks the version as inactive — no longer used for new encryption.
    """
    try:
        from core.iam.models import KeyVersion

        version = db.query(KeyVersion).filter(KeyVersion.id == version_id).first()
        if version is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Key version {version_id} not found",
            )

        was_active = version.active
        version.active = False
        audit_lifecycle(
            db,
            KEY_VERSION_DEACTIVATED,
            admin.get("user_id"),
            {"key_version_id": version_id, "was_active": was_active},
        )
        db.commit()

        logger.info("Deactivated key version: %s", version.version_label)
        return AdminKeyVersionDeactivateResponse(
            deactivated=True,
            version_id=version_id,
            version_label=version.version_label,
        )
    except HTTPException:
        raise
    except Exception:
        logger.exception("Key version deactivation failed")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Key version deactivation failed",
        )


@router.post(
    "/admin/key-versions/{version_id}/revoke",
    response_model=AdminKeyVersionRevokeResponse,
    status_code=status.HTTP_200_OK,
)
async def admin_key_version_revoke(
    version_id: int,
    admin: dict = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdminKeyVersionRevokeResponse:
    """Revoke a key version (admin only).

    Permanently removes the version. All secrets must have been
    re-wrapped to a newer version first.
    """
    try:
        from core.iam.models import KeyVersion, Secret

        version = db.query(KeyVersion).filter(KeyVersion.id == version_id).first()
        if version is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Key version {version_id} not found",
            )

        # Check if any secrets still reference this version
        secret_count = db.query(Secret).filter(Secret.key_version_id == str(version_id)).count()
        if secret_count > 0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Cannot revoke: {secret_count} secrets still use this version",
            )

        db.delete(version)
        audit_lifecycle(
            db,
            KEY_VERSION_REVOKED,
            admin.get("user_id"),
            {"key_version_id": version_id},
        )
        db.commit()

        logger.info("Revoked key version: %s", version.version_label)
        return AdminKeyVersionRevokeResponse(
            revoked=True,
            version_id=version_id,
            version_label=version.version_label,
        )
    except HTTPException:
        raise
    except Exception:
        logger.exception("Key version revocation failed")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Key version revocation failed",
        )


@router.get(
    "/admin/key-rotation/status",
    response_model=AdminKeyRotationStatusResponse,
    status_code=status.HTTP_200_OK,
)
async def admin_key_rotation_status(
    _: dict = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdminKeyRotationStatusResponse:
    """Show progress of active rotation jobs (admin only)."""
    from core.iam.models import KeyRotationJob

    jobs = (
        db.query(KeyRotationJob)
        .order_by(
            KeyRotationJob.started_at.desc() if hasattr(KeyRotationJob, "started_at") else KeyRotationJob.id.desc()
        )
        .all()
    )
    result = [
        {
            "id": j.id,
            "status": j.status,
            "total_secrets": j.total_secrets,
            "completed_secrets": j.completed_secrets,
            "failed_count": j.failed_count,
            "started_at": j.started_at.isoformat() if j.started_at else None,
            "completed_at": j.completed_at.isoformat() if j.completed_at else None,
        }
        for j in jobs
    ]
    return AdminKeyRotationStatusResponse(jobs=result)


@router.post(
    "/admin/key-rotation/{job_id}/rollback",
    response_model=AdminKeyRotationJobRollbackResponse,
    status_code=status.HTTP_200_OK,
)
async def admin_key_rotation_job_rollback(
    job_id: int,
    admin: dict = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdminKeyRotationJobRollbackResponse:
    """Roll back a completed rotation by job id (admin only).

    Same semantics as POST /admin/key-versions/rollback: reactivates the
    prior key version, marks the job rolled_back, restored_secrets_count 0
    under single-KEK semantics. 404 missing; 409 non-completed / non-latest /
    first-ever rotation.
    """
    try:
        restored = _rollback_key_rotation(db, job_id, admin.get("user_id"))
    except HTTPException:
        raise
    except Exception:
        logger.exception("Key rotation rollback failed")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Key rotation rollback failed",
        )
    return AdminKeyRotationJobRollbackResponse(
        rolled_back=True,
        job_id=job_id,
        restored_secrets_count=restored,
    )


@router.get(
    "/admin/executors",
    response_model=AdminExecutorListResponse,
)
async def admin_list_executors(
    _: dict = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdminExecutorListResponse:
    """List all registered executors with their current certificates (admin only).

    Returns the latest non-revoked certificate for each executor.
    Executors are deduplicated by executor_id — only the most recent
    active cert per executor is returned.
    """
    from core.iam.models import Executor, ExecutorCert

    from ..revocation import executor_revocation_state

    certs = db.query(ExecutorCert).order_by(ExecutorCert.created_at.desc()).all()

    # Heartbeat-reported build per executor (feature/version-surfaces);
    # NULL = daemon predates version reporting — passthrough, never defaulted.
    versions = {row.id: row.version for row in db.query(Executor).all()}

    # Deduplicate: keep latest cert per executor_id
    latest: dict[str, ExecutorCert] = {}
    for cert in certs:
        if cert.executor_id not in latest:
            latest[cert.executor_id] = cert

    # Condition 2 (executor-revocation-by-identity): revoked-ness has exactly
    # ONE source — the shared state, consulted per candidate cert with the
    # listed serial as the presented serial (identity flag first, then serial
    # history). The former batch `serial NOT IN (CRL)` filter was a second
    # implementation, blind to the identity flag.
    result = []
    for c in latest.values():
        if executor_revocation_state(db, c.executor_id, presented_serial=c.serial_number).revoked:
            continue
        result.append(
            {
                "executor_id": c.executor_id,
                "serial_number": c.serial_number,
                "fingerprint": c.fingerprint,
                "not_before": c.not_before,
                "not_after": c.not_after,
                "version": versions.get(c.executor_id),
            }
        )

    return AdminExecutorListResponse(executors=result)


#: #703 — the seam's site labels for the admin executor arm, so a bounded refusal names the path
#: that hit it. The vocabulary already carries both names (they entered the closed set with the
#: #662 widening); the executor-cert arm's reads enter the seam here, and the shared helper's
#: read takes its label from the surrounding for_site scope.
ADMIN_EXECUTOR_REVOKE_SITE = "admin/executor-revoke"
ADMIN_REMOVE_EXECUTOR_SITE = "admin/remove-executor"


def _revoke_record_serial(
    db: Session,
    executor_id: str,
    serial_number: str,
    revoked_at: datetime,
    reason: str,
    *,
    not_after: datetime | None = None,
) -> bool:
    """Add an ExecutorCertRevocation row for a record serial unless one exists.

    Shared by identity-form admin revoke and admin executor removal (ticket
    admin-executor-row-removal-missing #391, arm (b) remove-implies-revoke —
    one serial-revocation implementation so the two paths cannot drift).
    Adds to `db` without committing (rides the caller's transaction).

    The row is written in the ONE canonical serial form, and "already exists"
    is decided case/padding-insensitively (ticket
    cert-serial-canonicalization-mismatch #481) so a legacy spelling of the same
    serial is recognized instead of inserting a second row the lookups ignore.

    #751: this helper is also where the executor plane writes the DURABLE record, for the same
    reason it owns the row — one implementation, so the revoke route and the removal route cannot
    drift apart on the durability plane either. The write lands BEFORE the caller's commit and a
    failure raises out of the verb, so no committed row exists that the record does not name.
    `not_after` is the certificate's own expiry when the caller holds it; an unknown expiry is
    anchored to ``revocation_record.UNKNOWN_NOT_AFTER_DAYS`` rather than guessed at, which keeps
    the entry longer than it must rather than shorter.

    Returns True when a new revocation row was added, False when one was
    already present (idempotent).
    """
    from core.iam.models import ExecutorCertRevocation

    serial = canonical_serial(serial_number)
    record_dir, record_timeout_ms = revocation_record.settings(None)
    revocation_record.record_revocation(
        record_dir,
        serial,
        not_after=not_after,
        revoked_at=revoked_at,
        plane="executor",
        timeout_ms=record_timeout_ms,
    )
    # #703: the population read is inside the bounded seam — a held ACCESS EXCLUSIVE on
    # ExecutorCertRevocation raises RevocationReadUnavailable here instead of parking the loop.
    # The site label comes from the caller's for_site scope (revoke vs remove name themselves).
    with bounded_read(db):
        existing = (
            db.query(ExecutorCertRevocation)
            .filter(serial_match_clause(ExecutorCertRevocation.serial_number, serial))
            .first()
        )
    if existing is not None:
        return False
    db.add(
        ExecutorCertRevocation(
            serial_number=serial,
            executor_id=executor_id,
            revoked_at=revoked_at,
            reason=reason,
        )
    )
    return True


@router.post(
    "/admin/executors/{executor_id}/revoke",
    response_model=AdminRevokeExecutorResponse,
    # #687: keeps the mismatch pair out of a correctly-paired response (see the model above).
    # Every shipped return on this route passes serial_number, and that column is NOT NULL, so
    # nothing that answers today loses a key to this flag.
    response_model_exclude_none=True,
    status_code=status.HTTP_200_OK,
)
async def admin_revoke_executor(
    executor_id: str,
    req: AdminRevokeExecutorRequest | None = Body(default=None),
    admin: dict = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdminRevokeExecutorResponse:
    """Revoke an executor certificate or identity (admin only).

    Two forms (ticket executor-revocation-by-identity, ruling 1):

    - IDENTITY form (no body serial): sets Executor.revoked_at — TERMINAL for
      alpha (no un-revoke; re-enrollment requires a NEW executor_id) — and
      adds the current record serial to the revocation list. Dial gates refuse
      immediately; a cooperative daemon self-terminates on next poll (~30s).
    - SERIAL form (body {"serial": "<hex>"}): kills ONE credential without
      touching the identity — for incident response (e.g. an orphaned
      predecessor serial whose record pointer has moved on). Note: a serial
      form on the CURRENT record serial also refuses dial (the shared
      revocation state checks the record serial when none is presented).

    A DUPLICATE serial-form call is attributed to the owner the revocation ROW names, not to the
    executor_id in the path it was sent to (#687): that arm answers before the population gate
    below, so its path value is unverified, and audit_events is append-only. A caller whose path
    value disagrees is still recorded — in `requested_executor_id`, flagged.
    """
    from core.iam.models import Executor, ExecutorCert, ExecutorCertRevocation

    now = datetime.now(UTC)
    serial_arg = req.serial if req is not None else None

    if serial_arg is not None:
        # --- Serial form: credential-only, identity untouched ---
        try:
            int(serial_arg, 16)
            if len(serial_arg) > 64 or len(serial_arg) == 0:
                raise ValueError("bad length")
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="serial must be hex, 1-64 chars",
            )
        # ONE canonical serial form (ticket cert-serial-canonicalization-mismatch
        # #481); the duplicate check below reads case/padding-insensitively, so a
        # legacy spelling of the same serial is an idempotent no-op, not a second row.
        serial_arg = canonical_serial(serial_arg)
        # #703: the idempotency read is inside the bounded seam, labelled for this route.
        with bounded_read(db, site=ADMIN_EXECUTOR_REVOKE_SITE):
            existing = (
                db.query(ExecutorCertRevocation)
                .filter(serial_match_clause(ExecutorCertRevocation.serial_number, serial_arg))
                .first()
            )
        if existing is not None:
            # Q3 (#301): the ATTEMPT is the record — the duplicate still
            # emits, with the no-op visible in fields.
            #
            # #687: WHAT gets attributed is the row's owner, not the caller's path value. This
            # arm returns before the population gate below, so `executor_id` here has been checked
            # against nothing, and audit_events is append-only — an admin could name any executor
            # in a permanent record. `existing.executor_id` is the value the ORIGINAL, gated
            # revocation stored (the identity arm through _revoke_record_serial, the serial arm
            # through its own gate, rotation through routes/executors.py), so it is the recoverable
            # truth and it is already in hand. A disagreement stays ON the record as
            # requested_executor_id + the mismatch flag rather than being dropped: the attempt to
            # mis-attribute is itself evidence. The event and the response carry the same owner, so
            # the client is not fed the value the log refused to write.
            #
            # executor_id is nullable on this table (alembic 002_executor_cert_revocations:31), so a
            # row with no stored owner has no truth to prefer and the path value stands — with no
            # mismatch flag, because there is nothing on this side to disagree with. shortcut: a
            # NULL-owner row stays attributed to the unverified path value; upgrade if the column
            # is ever made NOT NULL by a backfill migration.
            owner = existing.executor_id or executor_id
            fields = {
                "executor_id": owner,
                "serial_number": serial_arg,
                "already_revoked": True,
            }
            mismatch = owner != executor_id
            if mismatch:
                fields["requested_executor_id"] = executor_id
                fields["executor_id_mismatch"] = True
            audit_lifecycle(db, EXECUTOR_CERT_REVOKED, admin.get("user_id"), fields)
            db.commit()
            return AdminRevokeExecutorResponse(
                revoked=False,
                executor_id=owner,
                serial_number=serial_arg,
                requested_executor_id=executor_id if mismatch else None,
                executor_id_mismatch=True if mismatch else None,
            )
        # #685: consult the credential population BEFORE writing, the way the identity
        # arm already does at the bottom of this route. Until this check the serial arm's
        # only lookup was the idempotency query above, so a serial no certificate holds
        # was accepted with 200 + a stored row, and a path executor_id present in no table
        # was accepted too — the row was attributed to nothing and revoked nothing.
        #
        # Ordered AFTER the idempotency check on purpose. A predecessor serial auto-revoked
        # at rotation (F6) has no ExecutorCert row any more — `routes/executors.py` rewrites
        # the one record row to the new serial — so a gate in front would turn a legitimate
        # repeat into a refusal and change idempotency semantics that #301/#481 pinned.
        # A known-and-already-revoked serial therefore stays 200 revoked=False, unchanged.
        #
        # The population this binds to is `ExecutorCert`, not the `executors` status table:
        # that is what the identity arm checks, what registration writes, and what survives
        # a status-row gap, so a live credential stays revocable while a fabricated one is not.
        cert = db.query(ExecutorCert).filter(serial_match_clause(ExecutorCert.serial_number, serial_arg)).first()
        if cert is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Executor certificate not found for serial: {serial_arg}",
            )
        if cert.executor_id != executor_id:
            # The serial is real but belongs to a different executor than the path names.
            # Writing this row would attribute another credential's revocation to an
            # executor that never held it — the same attribution defect, other direction.
            # The sentence names the PAIRING as the unknown thing, not the executor: this
            # executor may exist perfectly well, and a 404 reading "Executor not found"
            # would tell the operator something false about a row that is there.
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Serial {serial_arg} is not a certificate of executor {executor_id}",
            )
        db.add(
            ExecutorCertRevocation(
                serial_number=serial_arg,
                executor_id=executor_id,
                revoked_at=now,
                reason="Admin revocation (serial form)",
            )
        )
        record_dir, record_timeout_ms = revocation_record.settings(None)
        revocation_record.record_revocation(
            record_dir,
            serial_arg,
            not_after=getattr(cert, "not_after", None),
            revoked_at=now,
            plane="executor",
            timeout_ms=record_timeout_ms,
        )
        audit_lifecycle(
            db,
            EXECUTOR_CERT_REVOKED,
            admin.get("user_id"),
            {"executor_id": executor_id, "serial_number": serial_arg, "already_revoked": False},
        )
        db.commit()
        metrics.TOKEN_REVOKED.labels(reason="executor_serial_revoked").inc()
        logger.info(
            "Revoked executor cert serial (identity NOT revoked): executor_id=%s, serial=%s",
            executor_id,
            serial_arg,
        )
        return AdminRevokeExecutorResponse(revoked=True, executor_id=executor_id, serial_number=serial_arg)

    # --- Identity form: terminal flag + current record serial ---
    cert = db.query(ExecutorCert).filter(ExecutorCert.executor_id == executor_id).first()
    if cert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Executor not found: {executor_id}",
        )

    executor_row = db.query(Executor).filter(Executor.id == executor_id).first()
    already = executor_row is not None and executor_row.revoked_at is not None
    if not already and executor_row is not None:
        executor_row.revoked_at = now

    # #703: label the scope so the shared helper's bounded read names THIS path on refusal.
    with for_site(ADMIN_EXECUTOR_REVOKE_SITE):
        serial_revocation_present = not _revoke_record_serial(
            db, executor_id, cert.serial_number, now, "Admin revocation", not_after=getattr(cert, "not_after", None)
        )
    # Q3 (#301): record the attempt — an identity-form duplicate emits with
    # already_revoked visible in fields.
    audit_lifecycle(
        db,
        EXECUTOR_REVOKED,
        admin.get("user_id"),
        {
            "executor_id": executor_id,
            "form": "identity",
            "already_revoked": already and serial_revocation_present,
        },
    )
    db.commit()

    if already and serial_revocation_present:
        return AdminRevokeExecutorResponse(revoked=False, executor_id=executor_id, serial_number=cert.serial_number)

    metrics.TOKEN_REVOKED.labels(reason=EXECUTOR_REVOKED).inc()  # same label string; single-writer pin (#301)
    logger.info(
        "Revoked executor identity (TERMINAL): executor_id=%s, record serial=%s",
        executor_id,
        cert.serial_number,
    )
    return AdminRevokeExecutorResponse(revoked=True, executor_id=executor_id, serial_number=cert.serial_number)


@router.delete(
    "/admin/executors/{executor_id}",
    response_model=AdminRemoveExecutorResponse,
    status_code=status.HTTP_200_OK,
)
async def admin_remove_executor(
    executor_id: str,
    admin: dict = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdminRemoveExecutorResponse:
    """Remove an executor row (admin only) — remove-implies-revoke (#391 arm (b)).

    Ruled design (ticket admin-executor-row-removal-missing #391, ruling
    2026-10-03): one transaction, all guards BEFORE any write —

    - unknown id → 404 (row-keyed, mirroring the revoke route's detail shape);
    - executor WITH execution-session history → 409 refused loud: sessions are
      append-only audit evidence, never deleted or cascaded (the
      fk_execution_sessions_executor_id FK is NO ACTION, so the raw delete
      would fail at the DB anyway — the route answers before the driver does);
    - otherwise: revoke the current record serial through the shared helper
      (same machinery as identity-form admin revoke, reason "Removed by
      admin"), explicitly delete the executor_certs rows (they FK
      users.user_id — they ride no cascade from the executors row), delete
      the executors row, and emit the lifecycle audit row riding the same
      commit.

    Revocation rows and enrollment-token rows (plain string ids) survive as
    trail. Re-registration of the same id after removal is intended
    lifecycle — the row-based terminal identity check dies with the row
    (server/revocation.py lifecycle note).
    """
    from core.iam.models import ExecutionSession, Executor, ExecutorCert

    now = datetime.now(UTC)

    executor_row = db.query(Executor).filter(Executor.id == executor_id).first()
    if executor_row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Executor not found: {executor_id}",
        )

    sessions_retained = db.query(ExecutionSession).filter(ExecutionSession.executor_id == executor_id).count()
    if sessions_retained > 0:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"Executor '{executor_id}' has {sessions_retained} execution session(s) "
                "retained as audit evidence; removal refused"
            ),
        )

    already_revoked = executor_row.revoked_at is not None
    cert = db.query(ExecutorCert).filter(ExecutorCert.executor_id == executor_id).first()
    revoked_serial = cert.serial_number if cert is not None else None
    if cert is not None:
        # #703: label the scope so the shared helper's bounded read names THIS path on refusal.
        with for_site(ADMIN_REMOVE_EXECUTOR_SITE):
            _revoke_record_serial(
                db,
                executor_id,
                cert.serial_number,
                now,
                "Removed by admin",
                not_after=getattr(cert, "not_after", None),
            )

    certs_removed = db.query(ExecutorCert).filter(ExecutorCert.executor_id == executor_id).delete()
    db.delete(executor_row)

    audit_lifecycle(
        db,
        EXECUTOR_REVOKED,
        admin.get("user_id"),
        {
            "executor_id": executor_id,
            "form": "remove",
            "already_revoked": already_revoked,
        },
    )
    db.commit()

    logger.info(
        "Removed executor row (remove-implies-revoke): executor_id=%s, revoked_serial=%s, certs_removed=%s",
        executor_id,
        revoked_serial,
        certs_removed,
    )
    return AdminRemoveExecutorResponse(removed=True, executor_id=executor_id, revoked_serial=revoked_serial)


@router.post(
    "/admin/executors/{executor_id}/enroll",
    response_model=AdminEnrollExecutorResponse,
    status_code=status.HTTP_201_CREATED,
)
async def admin_enroll_executor(
    executor_id: str,
    request: Request,
    _rl: None = Depends(rate_limit_admin_token_gen),
    _: dict = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdminEnrollExecutorResponse:
    """Generate an enrollment token for executor bootstrap registration (admin only).

    Creates a token in the format `enrl_exec_{base64url}` with configurable expiry.
    The token is hashed and stored in the database. The plaintext token is
    returned only once.

    The admin delivers the token to the executor operator out-of-band.
    The executor includes it in the registration request.
    """
    # Validate executor_id format before any DB or CA operations
    try:
        executor_id = validate_executor_id(executor_id)
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e),
        )

    from core.iam.models import ExecutorEnrollmentToken

    try:
        config = getattr(request.app.state, "config", None)
        ttl_seconds = config.executor_enrollment.token_ttl_seconds if config else 1800

        caller = getattr(request.state, "auth_user", {})
        admin_user_id = caller.get("user_id", "unknown")
        session_id = caller.get("session_id")
        client_ip = request.client.host if request.client else None
        user_agent = request.headers.get("user-agent")

        # #753: the cap rides the mint's own transaction. The re-mint guidance
        # (install-venya-executor.sh's recovery text) tells the operator a fresh token
        # replaces the last one, and the user family's issue-token verb does exactly
        # that — so this route does the same: count the ACTIVE tokens for this
        # executor id (state "created", unexpired) under the advisory-lock + FOR
        # UPDATE shape the user family uses, revoke them, and say how many in the
        # response. "revoked" is the state the registration path's refusal branches
        # already read, which is what #672's design note names for a revoke path built
        # on this plane. The lock is postgresql-only, like enrollment_manager's: the
        # sqlite harness is single-process.
        from sqlalchemy import text

        bind = db.get_bind() if hasattr(db, "get_bind") else None
        if bind is not None and bind.dialect.name == "postgresql":
            db.execute(
                text("SELECT pg_advisory_xact_lock(hashtext(:lock_key))"),
                {"lock_key": f"executor_enrollment:{executor_id}"},
            )
        active_previous = (
            db.query(ExecutorEnrollmentToken)
            .filter(
                ExecutorEnrollmentToken.executor_id == executor_id,
                ExecutorEnrollmentToken.state == "created",
                ExecutorEnrollmentToken.expires_at > datetime.now(UTC),
            )
            .with_for_update()
            .all()
        )
        revoked_previous_ids: list[int] = []
        for previous in active_previous:
            previous.state = "revoked"
            revoked_previous_ids.append(previous.id)

        plaintext = "enrl_exec_" + get_secure_token(32)
        pepper = config.recovery_code_pepper if config else ""
        token_hash = hmac.new(
            pepper.encode("utf-8"),
            plaintext.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        now = datetime.now(UTC)
        expires_at = now + timedelta(seconds=ttl_seconds)

        token = ExecutorEnrollmentToken(
            executor_id=executor_id,
            token_hash=token_hash,
            state="created",
            created_by=admin_user_id,
            created_by_session_id=str(session_id) if session_id else None,
            created_from_ip=client_ip,
            created_from_user_agent=user_agent,
            expires_at=expires_at,
        )
        db.add(token)

        # Encrypt forensic identity fields into JSON blob before flush
        meta_dict = {
            "ip": client_ip,
            "ua": user_agent,
            "sid": str(session_id) if session_id else None,
        }
        core = getattr(request.app.state, "core", None)
        if core is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Core not initialized — cannot encrypt admin metadata",
            )
        wrapped_dek, nonce, ciphertext = core.encrypt(json.dumps(meta_dict).encode("utf-8"))
        token.admin_meta_wrapped_dek = wrapped_dek
        token.admin_meta_nonce = nonce
        token.admin_meta_ciphertext = ciphertext

        db.flush()

        # #301 Q5-class migration to the single writer; the extension
        # (2026-10-01 ruling note) DROPS token_hash_preview — no hash
        # material in audit fields.
        audit_lifecycle(
            db,
            EXECUTOR_ENROLLMENT_TOKEN_CREATED,
            admin_user_id,
            {
                "executor_id": executor_id,
                "token_id": token.id,
                "expires_at": expires_at.isoformat(),
                "created_by_session_id": str(session_id) if session_id else None,
                # Origin attribution (R-3027): the address and agent of the request that minted
                # the token are attribution, not secret material, and a credential-lifecycle row
                # is where a reader looks for them.
                "created_from_ip": client_ip,
                "created_from_user_agent": user_agent,
                "token_created_at": now.isoformat(),
                # #753: what this mint replaced. Ids and counts are the value-free
                # class the field contract names (R-3027); no material ships.
                "revoked_previous_count": len(revoked_previous_ids),
                "revoked_token_ids": revoked_previous_ids,
            },
        )
        db.commit()
        metrics.TOKEN_CREATED.labels(type="executor").inc()

        if revoked_previous_ids:
            metrics.TOKEN_REVOKED.labels(reason="mint_replaced_previous").inc(len(revoked_previous_ids))

        logger.info(
            "Admin created executor enrollment token for %s (by %s, ttl=%ds)",
            executor_id,
            admin_user_id,
            ttl_seconds,
        )

        return AdminEnrollExecutorResponse(
            executor_id=executor_id,
            enrollment_token=plaintext,
            expires_in_seconds=ttl_seconds,
            expires_at=expires_at.isoformat(),
            revoked_previous_tokens=len(revoked_previous_ids),
        )
    except HTTPException:
        raise
    except Exception:
        logger.exception("Executor enrollment failed")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Executor enrollment failed",
        )


@router.get(
    "/admin/executors/{executor_id}/enrollment-tokens",
    response_model=AdminExecutorTokenListResponse,
)
async def admin_list_executor_tokens(
    executor_id: str,
    _: dict = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdminExecutorTokenListResponse:
    """Enrollment-token occupancy for one executor id (admin only) — #753.

    The read path the ticket's observability half names: an operator asks this instead
    of opening psql, and sees each token's state (created / consumed / revoked), its
    window and its creator. No token material leaves — occupancy, not credentials.
    An id with no tokens answers an empty list: pending bootstrap is a normal state,
    not a missing resource.
    """
    try:
        executor_id = validate_executor_id(executor_id)
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e),
        )

    from core.iam.models import ExecutorEnrollmentToken

    rows = (
        db.query(ExecutorEnrollmentToken)
        .filter(ExecutorEnrollmentToken.executor_id == executor_id)
        .order_by(ExecutorEnrollmentToken.id)
        .all()
    )
    return AdminExecutorTokenListResponse(
        executor_id=executor_id,
        tokens=[
            AdminExecutorTokenInfo(
                token_id=row.id,
                state=row.state,
                created_at=row.created_at,
                expires_at=row.expires_at,
                created_by=row.created_by,
            )
            for row in rows
        ],
    )


# --- Phase 6: Re-enrollment ---


@router.post(
    "/admin/users/{user_id}/re-enroll",
    response_model=AdminReEnrollResponse,
    status_code=status.HTTP_200_OK,
)
async def admin_re_enroll(
    user_id: USER_ID_PATH,
    request: Request,
    admin: dict = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdminReEnrollResponse:
    """Re-enroll a user who has lost all credentials (admin only).

    Phase 6: Resets user for fresh enrollment.
    - Sets user status to pending_enrollment
    - Revokes all active enrollment tokens
    - Deactivates all WebAuthn credentials
    - Generates new enrollment token
    """
    try:

        from core.iam.enrollment_manager import EnrollmentError
        from core.iam.models import User, WebAuthnCredential

        em = enrollment_manager(db, request)

        # Find user
        user = db.query(User).filter(User.user_id == user_id).first()
        if user is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"User not found: {user_id}",
            )

        # Deactivate all active credentials
        deactivated = (
            db.query(WebAuthnCredential)
            .filter(
                WebAuthnCredential.user_id == user.user_id,
                WebAuthnCredential.is_active.is_(True),
            )
            .update({"is_active": False}, synchronize_session="fetch")
        )

        # Revoke all active enrollment tokens
        tokens_revoked = em.revoke_all_active_tokens(user.user_id)

        # Set user status to pending_enrollment
        user.status = "pending_enrollment"

        # Generate new enrollment token
        token, plaintext = em.create_enrollment_token(user.user_id)
        config = getattr(request.app.state, "config", None)
        if config and config.recovery_code_pepper:
            token.binding_hash = compute_binding_hash(user_id, plaintext, config.recovery_code_pepper)
        # #301 F4: the reset AND its fresh token are audited value-free —
        # counts and ids only, never the plaintext.
        audit_lifecycle(
            db,
            USER_REENROLLED,
            admin.get("user_id"),
            {
                "target_user_id": user_id,
                "credentials_deactivated": deactivated,
                "tokens_revoked": tokens_revoked,
            },
        )
        audit_lifecycle(
            db,
            ENROLLMENT_TOKEN_ISSUED,
            admin.get("user_id"),
            {"target_user_id": user_id, "token_id": token.id, "previous_tokens_revoked": tokens_revoked},
        )
        db.commit()

        logger.info(
            "Re-enrolled user '%s' (ID: %d), deactivated %d credentials, revoked %d tokens",
            user_id,
            user.id,
            deactivated,
            tokens_revoked,
        )

        return AdminReEnrollResponse(
            user_id=user_id,
            status=user.status,
            enrollment_token=plaintext,
            expires_in_seconds=int(em.config.token_expiry.total_seconds()),
            credentials_deactivated=deactivated,
            tokens_revoked=tokens_revoked,
        )
    except HTTPException:
        raise
    except EnrollmentError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e),
        )
    except Exception:
        logger.exception("Re-enrollment failed")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Re-enrollment failed",
        )


# --- Phase 7: Admin Token Management ---


@router.get(
    "/admin/users/{user_id}/enrollment-tokens",
    response_model=AdminUserTokenListResponse,
    status_code=status.HTTP_200_OK,
)
async def admin_list_user_tokens(
    user_id: USER_ID_PATH,
    _: dict = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdminUserTokenListResponse:
    """List all enrollment tokens for a user (admin only).

    Phase 7: Shows token states for audit/management.
    """
    from core.iam.models import EnrollmentToken, User

    user = db.query(User).filter(User.user_id == user_id).first()
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"User not found: {user_id}",
        )

    tokens = (
        db.query(EnrollmentToken)
        .filter(EnrollmentToken.user_id == user.user_id)
        .order_by(EnrollmentToken.created_at.desc())
        .all()
    )

    result = [
        {
            "id": t.id,
            "state": t.state,
            "created_at": t.created_at.isoformat(),
            "expires_at": t.expires_at.isoformat(),
            "used_at": t.used_at.isoformat() if t.used_at else None,
        }
        for t in tokens
    ]

    return AdminUserTokenListResponse(tokens=result)


@router.post(
    "/admin/users/{user_id}/enrollment-tokens",
    response_model=AdminUserTokenCreateResponse,
    status_code=status.HTTP_201_CREATED,
)
async def admin_create_user_token(
    user_id: USER_ID_PATH,
    request: Request,
    admin: dict = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdminUserTokenCreateResponse:
    """Issue a new enrollment token for a user (admin only).

    Phase 7: Revokes existing tokens and issues a new one.
    """
    try:
        from core.iam.models import User

        em = enrollment_manager(db, request)

        user = db.query(User).filter(User.user_id == user_id).first()
        if user is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"User not found: {user_id}",
            )

        # Revoke existing active tokens
        tokens_revoked = em.revoke_all_active_tokens(user.user_id)

        # Create new token
        token, plaintext = em.create_enrollment_token(user.user_id)
        config = getattr(request.app.state, "config", None)
        if config and config.recovery_code_pepper:
            token.binding_hash = compute_binding_hash(user_id, plaintext, config.recovery_code_pepper)
        # #301 F4: issuance audited value-free (id, counts — never plaintext).
        audit_lifecycle(
            db,
            ENROLLMENT_TOKEN_ISSUED,
            admin.get("user_id"),
            {"target_user_id": user_id, "token_id": token.id, "previous_tokens_revoked": tokens_revoked},
        )
        db.commit()

        return AdminUserTokenCreateResponse(
            user_id=user_id,
            enrollment_token=plaintext,
            expires_in_seconds=int(em.config.token_expiry.total_seconds()),
            previous_tokens_revoked=tokens_revoked,
        )
    except HTTPException:
        raise
    except Exception:
        logger.exception("Token creation failed")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Token creation failed",
        )


#: The two IAM enrollment-token planes, by the tag their public ids carry (#671).
TOKEN_ID_PLANES = ("user", "exec")


def parse_plane_tagged_token_id(raw: str) -> tuple[str, int]:
    """Split a public enrollment-token id into (plane, row id) at the API boundary (#671).

    The two planes number their rows independently, so a bare integer names two rows and the
    caller cannot say which it meant. The tag is parsed HERE and nowhere else: no column is
    added, no composite id is persisted, and the rows keep their own integer primary keys.

    A bare integer is a refusal, not a default. Guessing the user plane is exactly the
    behaviour this replaced — it made an exec-plane id answer ``revoked: false`` for a reason
    the caller could not act on, and it meant the exec plane had no by-id admin surface.
    """
    plane, sep, rest = raw.partition(":")
    if not sep:
        raise ValueError(
            f"'{raw}' is not a token id: enrollment-token ids are plane-tagged as "
            f"<plane>:<integer> with plane one of {', '.join(TOKEN_ID_PLANES)}. "
            "A bare integer names a row in both planes, so it is refused rather than guessed."
        )
    if plane not in TOKEN_ID_PLANES:
        raise ValueError(
            f"'{plane}' is not an enrollment-token plane: expected one of " f"{', '.join(TOKEN_ID_PLANES)} in '{raw}'."
        )
    if not rest.isdigit() or int(rest) <= 0:
        raise ValueError(f"'{raw}' does not end in a positive integer row id.")
    return plane, int(rest)


@router.delete(
    "/admin/enrollment-tokens/{token_id}",
    response_model=AdminTokenRevokeResponse,
    status_code=status.HTTP_200_OK,
)
async def admin_revoke_token(
    token_id: str,
    request: Request,
    admin: dict = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdminTokenRevokeResponse:
    """Revoke one enrollment token by its plane-tagged id (admin only).

    Phase 7 introduced the by-id revoke; #671 gives it the second plane. ``user:`` and ``exec:``
    reach the same state rules over their own tables — a row that cannot be revoked answers
    ``revoked: false`` with 200, never an error and never a silent true — and the response and
    the audit row both echo the tagged id, so the record says which plane was acted on.
    """
    # Parsed OUTSIDE the handler's catch-all: a bad id is the caller's shape error and must
    # keep its own words instead of arriving as "Token revocation failed".
    try:
        plane, row_id = parse_plane_tagged_token_id(token_id)
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e),
        )

    try:
        em = enrollment_manager(db, request)
        revoked = em.revoke_token(row_id) if plane == "user" else em.revoke_executor_token(row_id)
        # Q3 (#301): the attempt is the record — a no-op revoke emits with
        # revoked:false visible in fields. The id recorded here is the tagged one, because a
        # bare integer in an audit row no longer says which plane was acted on.
        audit_lifecycle(
            db,
            ENROLLMENT_TOKEN_REVOKED,
            admin.get("user_id"),
            {"token_id": token_id, "revoked": revoked},
        )
        db.commit()
        if revoked:
            metrics.TOKEN_REVOKED.labels(reason="admin_revoked").inc()

        return AdminTokenRevokeResponse(revoked=revoked, token_id=token_id)
    except Exception:
        logger.exception("Token revocation failed")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Token revocation failed",
        )


@router.post(
    "/admin/key-rotation",
    response_model=AdminKeyVersionRotateResponse,
)
async def admin_key_rotation(
    req: AdminKeyVersionRotateRequest,
    admin: dict = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdminKeyVersionRotateResponse:
    """Rotate the active key version (alias for /admin/key-versions/rotate).

    Admin only. Synchronous label-boundary rotation; no secrets are
    re-wrapped (single-KEK alpha semantics).
    """
    return await admin_key_version_rotate(req, admin, db)


# --- Admin mTLS Certificate Revocation ---


class AdminRevokeCertRequest(BaseModel):
    model_config = {"extra": "forbid"}  # #357 sweep: silent-drop dies here (repo-wide extra=forbid ruling)

    serial: str = Field(..., description="Hex serial number of certificate to revoke")
    reason: str = Field(default="unspecified", description="Revocation reason", max_length=64)
    # #847: the proof arm. A serial the registry LOST (a restore that dropped its row while the CA
    # still issued it) is revocable by presenting the certificate itself — public material, the
    # private half is not needed — whose CA signature this route verifies against the admin anchors,
    # the same evidence the admin door leans on when it admits UNKNOWN-BUT-UNREVOKED. Same field name
    # and bound as the register verb's ``certificate_pem`` (routes/admin_certs.py), so one vocabulary
    # covers both doors. Ignored when the registry names the serial: that path is #684's, unchanged.
    certificate_pem: str | None = Field(
        default=None,
        max_length=16384,
        description=(
            "PEM of the certificate whose serial is being revoked, read only when no registry row "
            "names the serial; its CA signature is the proof of issuance"
        ),
    )


#: The named refusal for a serial the admin-credential population does not name (#684).
#: Kept as a module constant in the project's existing refusal-string shape (the shipped
#: ``REFUSE_UNREGISTERED`` in ``core_relay_certs.py`` is the sibling), so a test can pin the
#: vocabulary rather than pattern-match prose.
REFUSE_UNREGISTERED_ADMIN_CERT = "REFUSE_UNREGISTERED_ADMIN_CERT"

#: The one refusal sentence: cause, consequence, remedy. #847 (R-3177) rewrote the remedy half: the
#: register-first promise it shipped with is unreachable exactly when this sentence fires for a
#: credential whose material is gone (measured: report 485 §2g — zero copies of either residue
#: credential on the bed), and a refusal must not name a repair the caller cannot perform. The new
#: remedy is the one this route can answer: present the certificate, and its CA signature records
#: the revocation with no registry row. The honest dead end (certificate lost everywhere) is named
#: as a dead end, not dressed as a task.
_ADMIN_UNREGISTERED_DETAIL = (
    f"{REFUSE_UNREGISTERED_ADMIN_CERT}: serial {{serial}} names no admin credential this core "
    "vouches for, and this request carries no proof that the CA issued it — no certificate was "
    "presented, or the one presented does not verify against this core's admin CA. Nothing was "
    "written, and the serial is treated as neither revoked nor live-by-default: revoking the "
    "unknown is how a store becomes an allowlist. If the certificate still exists, present it with "
    "this call — `certificate_pem` on POST /api/v1/admin/certs/revoke, or `venya admin "
    "revoke-admin-cert --serial ... --certificate-file <path>` (the certificate is public material; "
    "the private half is not needed). A certificate that verifies against this core's admin CA, as "
    "the admin door verifies one, records the revocation even with no registry row. If the "
    "certificate no longer exists anywhere, this product cannot prove the CA issued the serial and "
    "cannot record its revocation — registering it first would not help, because registration "
    "enrolls a credential the caller holds."
)


def _echo_serial(provided: str) -> str:
    """The serial an operator can re-present (#862).

    ``canonical_serial`` pads to a 16-digit FLOOR, so a value whose top nibble is zero prints one
    digit short. That is not exotic on the CA road: the CA self-mints draw a 20-byte serial and
    about one in seven renders 39 or 38 hex, while ``openssl x509 -serial`` prints the DER width —
    even-padded, 40. The refusal body is the string a person copies, so a short echo tells him to
    register a value the certificate does not name.

    Same lowercase hex, even-padded to the width the VALUE occupies — the DER print's rule, so a
    caller who types extra leading zeros is not echoed them back, and never below the storage
    minimum. Matching is untouched — every reader compares the case- and
    padding-insensitive key (``serial_match_key`` strips leading zeros), so the widened text finds
    every row the short one found.
    """
    digits = provided[2:] if provided[:2].lower() == "0x" else provided
    value = int(digits, 16)
    width = max(len(format(value, "x")), SERIAL_HEX_MIN_WIDTH)
    return format(value, f"0{width + (width % 2)}x")


class AdminRevokeCertResponse(BaseModel):
    serial: str
    revoked: bool
    reason: str
    already_revoked: bool = False


#: The named refusal for a machine-plane certificate reaching outside its own slot (the O1582
#: consult, answered A: the drafter called the shipped asymmetry a defect — creation of an admin credential needs
#: a human session plus a ceremony, destruction needed neither). Same refusal-string shape as
#: ``REFUSE_UNREGISTERED_ADMIN_CERT`` above, so a test pins the vocabulary and not the prose.
REFUSE_CROSS_SLOT_ADMIN_CERT = "REFUSE_CROSS_SLOT_ADMIN_CERT"

#: Cause, consequence, remedy — the one sentence, spelled for the caller who CAN repair it.
_ADMIN_CROSS_SLOT_DETAIL = (
    f"{REFUSE_CROSS_SLOT_ADMIN_CERT}: serial {{serial}} belongs to the admin slot '{{slot}}', which "
    "this certificate's slot does not cover. A machine-plane admin credential revokes only its own "
    "slot, so its rotation stays drivable and no other slot is reachable with it. Repair: revoke it "
    "as a person — a login session and the elevation token from the security-key ceremony, the same "
    "two credentials POST /api/v1/admin/recovery-code/reissue asks for."
)

#: The refusal name on the arm where the caller IS a person and the ceremony is what is missing. It is a
#: NAME and not prose for the same reason `REFUSE_CROSS_SLOT_ADMIN_CERT` is one: the two arms are two
#: different answers — one is "present the second credential", the other is "no second credential exists
#: behind this caller" — and a caller who is told which of them answered can act on it. The ledger already
#: separates them by `reason`; this is the wire half of the same separation.
REFUSE_MISSING_ELEVATION_ADMIN_CERT = "REFUSE_MISSING_ELEVATION_ADMIN_CERT"

#: The second refusal sentence, on the arm where the caller IS a person and the ceremony is what is
#: missing. Nothing in it is interpolated: no serial, no slot, no identity. `iid 839`'s disclosure bound is
#: stated against the constant, so a cell can read this text and prove it carries no `@`, no digit and no
#: list contents without first constructing a caller — and a rendered body that echoed the target's slot
#: would name a credential the caller has not been allowed to reach.
_ADMIN_ELEVATION_REQUIRED_DETAIL = (
    f"{REFUSE_MISSING_ELEVATION_ADMIN_CERT}: revoking across an admin slot takes a second credential "
    "besides the one this request carried — a fresh elevation token from the security-key ceremony, in "
    "the X-Elevation-Token header. One touch revokes one certificate. Repair: "
    "`venya admin revoke-admin-cert` runs that ceremony and sends the token; a revoke is final for "
    "that credential, and re-minting takes a further ceremony."
)

#: The third refusal sentence, on the arm where a token WAS presented and did not answer. Kept apart from
#: the two above because "no token" and "this token is spent, expired, or someone else's" are different
#: repairs. The sibling 401 text (``routes/admin_certs.py``, ``routes/secrets.py``) is kept in shape —
#: cause, the one-touch rule, the repair — because an invalid token is a different answer from no token.
_ADMIN_ELEVATION_INVALID_DETAIL = (
    "Invalid or expired elevation token — one touch revokes one certificate, and a token bound to "
    "another user or already spent revokes nothing. Repair: pass a fresh ceremony token in "
    "X-Elevation-Token."
)

#: The header carrying the single-use ceremony token. One string, shared with the sibling routes
#: (`routes/admin_certs.py::_ELEVATION_HEADER`, `routes/secrets.py`); named here rather than imported
#: from a private constant so this route's gate reads on its own page.
_ELEVATION_HEADER = "X-Elevation-Token"


def _record_revoke_refusal(db: Session, admin: dict, serial: str, slot: str | None, reason: str) -> None:
    """Put the refused attempt in the ledger, commit it, and let the caller raise.

    WHY THE ROW COMMITS BEFORE THE RAISE: `get_db` rolls back anything escaping the route, so an
    add-then-raise evaporates the record — the `unmask_disclosure_refused` and
    `recovery_code_reissue_denied` idiom this site copies. A cross-slot attempt is exactly the signal
    the drafter names ("a repeat attempt from a different identity is reconnaissance"), and silence in
    the ledger is the answer this leg exists to stop. Nothing is revoked here, so an
    ``ADMIN_CERT_REVOKED`` row would state a fact that did not happen: hence its own name.

    Value-free by the same pin as the rows it pairs with: the serial, the slot the registry names, the
    caller's own identity, and which arm refused. Never a token, never a digest of one.
    """
    from ..audit_lifecycle import ADMIN_CERT_REVOKE_REFUSED

    try:
        audit_lifecycle(
            db,
            ADMIN_CERT_REVOKE_REFUSED,
            admin.get("user_id"),
            {
                "outcome": "refused",
                "reason": reason,
                "serial_number": serial,
                "common_name": slot,
                "endpoint": "/api/v1/admin/certs/revoke",
            },
        )
        db.commit()
    except Exception:
        # fail-closed-log: a broken ledger never upgrades the refusal, and never un-refuses it.
        logger.exception("Audit write failed on a refused admin-cert revoke (still refusing)")


def _refuse_cross_slot(db: Session, admin: dict, serial: str, echo: str, slot: str) -> None:
    """The machine-plane cross-slot refusal, in ONE place: the ledger row, then the sentence.

    #847's certificate arm added a second caller of this class — a machine credential whose
    certificate CN is not its own slot — and #762's census pins the cross-slot sentence to one
    rendering site so the elevation arm can never regress onto it. Both arms ARE that class, so
    both call here: the sentence renders once, and a future arm cannot weld the two refusals
    together without tripping the census it exists to hold.
    """
    _record_revoke_refusal(db, admin, serial, slot, reason="cross_slot")
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail=_ADMIN_CROSS_SLOT_DETAIL.format(serial=echo, slot=slot),
    )


def _require_revoke_elevation(request: Request, db: Session, admin: dict, serial: str, slot: str) -> None:
    """Spend one ceremony to revoke OUTSIDE the caller's own slot, or refuse.

    The exact sibling composition (`routes/admin_certs.py::_consume_elevation_token`, and the reissue
    route in this file): match on token hash + THIS caller + unused + unexpired, flip `used`, FLUSH
    only. The flush is what makes the burn ride the revocation's commit — a refusal below or a fault
    above rolls the touch back, so a failed request never silently spends a ceremony (#296 Q10,
    #292/H1). Zero matched rows is where the token was unknown, spent, expired, or bound to someone
    else; on that arm there is no burn in this transaction to land, so the refusal row commits clean.
    """
    from core.iam.models import ElevationToken
    from sqlalchemy import update

    elevation_token = request.headers.get(_ELEVATION_HEADER)
    if not elevation_token:
        _record_revoke_refusal(db, admin, serial, slot, reason="elevation_required")
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=_ADMIN_ELEVATION_REQUIRED_DETAIL,
        )

    token_hash = hashlib.sha256(elevation_token.encode()).hexdigest()
    server_config = getattr(request.app.state, "config", None)
    tolerance = (
        server_config.clock_skew.token_tolerance_seconds
        if server_config and hasattr(server_config, "clock_skew")
        else 60
    )
    expiry_cutoff = datetime.now(UTC) - timedelta(seconds=tolerance)
    result = db.execute(
        update(ElevationToken)
        .where(
            ElevationToken.token_hash == token_hash,
            ElevationToken.user_id == admin.get("user_id"),
            ElevationToken.used.is_(False),
            ElevationToken.expires_at > expiry_cutoff,
        )
        .values(used=True)
    )
    db.flush()

    if result.rowcount == 0:
        _record_revoke_refusal(db, admin, serial, slot, reason="elevation_invalid")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=_ADMIN_ELEVATION_INVALID_DETAIL,
        )


@router.post("/admin/certs/revoke")
async def admin_revoke_admin_cert(
    req: AdminRevokeCertRequest,
    request: Request,
    admin: dict = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdminRevokeCertResponse:
    """Revoke an admin certificate by serial number.

    Admin only. Idempotent — revoking the same serial twice returns success.

    Default-deny on MEMBERSHIP (#684): the serial must name a credential this core
    vouches for in ``admin_credentials``, or the verb refuses — with one proof arm (#847,
    R-3177): a serial the registry LOST is revocable by presenting its certificate, whose CA
    signature this route verifies against the admin anchors with the door's own predicate.
    Format was never membership — the old path validated the operator's string, found no row in
    the revocation table, and blind-inserted one anyway, exiting 0 over a credential that
    does not exist while the live admin credential kept transacting.

    Truth table (every accept paired with a reject, same shape as the shipped relay
    route in ``core_relay_certs.py``):

    | registry row for the serial | revocation row | certificate presented | outcome |
    |---|---|---|---|
    | present | absent | any or none | 200 ``revoked=true``, row inserted, audit written |
    | present OR absent | present | any or none | 200 ``revoked=true, already_revoked=true`` — idempotent, unchanged (``revoked=False`` is not this route's shipped face) |
    | ABSENT | absent | none, or one that does not verify / names another serial | **403 ``REFUSE_UNREGISTERED_ADMIN_CERT``**, nothing written, nothing audited |
    | ABSENT | absent | one whose CA signature verifies and whose serial matches | 200 ``revoked=true``, row inserted, durable record written, audit names ``membership_row=absent`` and ``issuance_verified_by=ca-signature`` (#847) |
    | — | — | — | malformed serial -> 400 before any lookup; unreadable ``certificate_pem`` -> 400 |

    SLOT SCOPE (the O1582 consult, answered A) applies to the row the registry DOES name, and it runs
    AFTER the membership read above so an unknown serial keeps its shipped refusal byte-for-byte.
    The caller's slot is the identity the middleware read off its VERIFIED certificate and matched
    against ``known_admin_ids``; the target's slot is that row's registered ``common_name``. Equal is
    self-slot — which is what keeps a slot's own rotation (a prior generation, same name) drivable by
    that slot's cert with no exception and no bootstrap arm.

    | caller | serial's registered admin | outcome |
    |---|---|---|
    | machine-plane certificate | its own slot | 200, unchanged |
    | machine-plane certificate | another slot | **403 ``REFUSE_CROSS_SLOT_ADMIN_CERT``**, no revocation row, one ``admin_cert_revoke_refused`` row |
    | human (session, or human-plane certificate) | its own credential | 200, unchanged |
    | human | another admin's credential, no token | **403 ``REFUSE_MISSING_ELEVATION_ADMIN_CERT``**, ``reason=elevation_required``, no revocation row |
    | human | another admin's credential, token spent or someone else's | **401 ``Invalid or expired elevation token``**, ``reason=elevation_invalid``, no revocation row |
    | human | another admin's credential, fresh token spent here | 200, no ``reason=elevation_*`` refusal row |

    A machine-plane certificate is refused OUTRIGHT across a slot rather than offered the ceremony: the
    elevation token is bound to a person's ``user_id`` (``core.iam.models.ElevationToken``), and there is
    no person behind a hostname-shaped slot (RF-6 §3.2, ruling 1). That is the asymmetry this route had
    — creation of an admin credential already refused a certificate-only caller (#340-A) while
    destruction accepted one.

    The already-revoked arm stays reachable without a registry row on purpose: a
    credential revoked by a boot predating the 041 population is a fact already recorded,
    and refusing the repeat would turn a truthful no-op into an error and make the
    idempotency depend on when the row was written.
    """
    # Validate the OPERATOR STRING first — the 400 contract is unchanged: non-empty
    # hex, up to 64 digits — the width the serial_number columns store (#481 made 16 a write
    # MINIMUM, not a ceiling). Then normalize at the STORAGE BOUNDARY in the ONE
    # canonical serial form (ticket cert-serial-canonicalization-mismatch #481,
    # superseding the 2026-09-20 uppercase ruling B — whose stated reason was that
    # nginx $ssl_client_serial is uppercase, and the middleware has since moved to
    # the crypto-forwarded certificate, so it never compares a header value again).
    # Legacy uppercase/unpadded rows keep matching: every reader compares the
    # case/padding-insensitive match key.
    provided = req.serial.strip()
    try:
        int(provided, 16)
        if not provided or len(provided) > 64:
            raise ValueError("bad length")
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid serial format — must be hex string (up to 64 chars)",
        )
    serial = canonical_serial(provided)
    # #862: what the operator READS is the value at its own width. `serial` above stays the #481
    # write form, so rows, audit fields and the elevation-refusal records do not change text; `echo`
    # is what the bodies, the response and the journal lines carry.
    echo = _echo_serial(provided)

    # Check if already revoked (idempotent) — same insensitive match as the
    # enforcement lookup, so the answer cannot disagree with what refuses.
    from core.iam.models import AdminCertRevocation, AdminCredential

    existing = (
        db.query(AdminCertRevocation).filter(serial_match_clause(AdminCertRevocation.serial_number, serial)).first()
    )

    if existing:
        # Q3 (#301): duplicate attempt still recorded, no-op visible.
        #
        # #751: a repeat revoke re-seeds the durable record too, and that is deliberate rather than
        # incidental. An operator who finds a revocation missing from the record — a directory moved
        # by hand, a restore that took the database and not the anchor — has ONE supported way to put
        # it back, and it is the verb they already know. The registry row is read here for the leaf
        # lifetime and for the name it was minted under (iid 846); a serial this core holds no
        # registration for falls back to the bounded anchor in
        # ``revocation_record.UNKNOWN_NOT_AFTER_DAYS``, which is the same 90 days
        # ``CRLConfig`` makes the database tables hold to.
        record_dir, record_timeout_ms = revocation_record.settings(None)
        if record_dir is not None:
            known_now = (
                db.query(AdminCredential).filter(serial_match_clause(AdminCredential.serial_number, serial)).first()
            )
            revocation_record.record_revocation(
                record_dir,
                serial,
                not_after=getattr(known_now, "not_after", None) if known_now is not None else None,
                revoked_at=getattr(existing, "revoked_at", None) or datetime.now(UTC),
                plane="admin",
                identity=getattr(known_now, "common_name", None) if known_now is not None else None,
                timeout_ms=record_timeout_ms,
            )
        audit_lifecycle(
            db,
            ADMIN_CERT_REVOKED,
            admin.get("user_id"),
            {"serial_number": serial, "reason": existing.reason, "already_revoked": True},
        )
        db.commit()
        logger.info("Admin cert %s already revoked (reason: %s)", echo, existing.reason)
        return AdminRevokeCertResponse(serial=echo, revoked=True, reason=existing.reason, already_revoked=True)

    # MEMBERSHIP, default-deny (#684). Nothing is written and NOTHING IS AUDITED on a
    # miss WITHOUT proof of issuance: an ADMIN_CERT_REVOKED row for a serial that names no
    # credential is the false statement this defect exists to stop, and an audit trail that
    # asserts a revocation that never happened is worse than no answer at all.
    known = db.query(AdminCredential).filter(serial_match_clause(AdminCredential.serial_number, serial)).first()
    if known is None:
        # #847 (R-3177): the CA-signature arm. A serial the registry LOST is revocable by
        # presenting the certificate — public material, the private half is not needed — and
        # verifying its signature against the admin anchors with the door's OWN predicate
        # (``middleware/auth.py``'s ``_verify_forwarded_cert`` over ``_admin_ca_certs``), the same
        # evidence the door leans on when it admits UNKNOWN-BUT-UNREVOKED. A second verification
        # implementation here would be a second rulebook, which is the shape #597's module
        # contract refuses; the import is deferred because this route module and the middleware
        # load in an order tests should not depend on. Without the certificate the #684 refusal
        # stands byte-for-byte: serials the CA never issued — or cannot prove it issued — keep
        # the default deny.
        if req.certificate_pem is None:
            # DEFAULT DENY. Not 404 — same reasoning the relay route records: the point is that
            # the caller is REFUSED, and a 404 reads like "nothing of that name exists
            # anywhere" rather than "this store does not vouch for it, so I will not act on it".
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=_ADMIN_UNREGISTERED_DETAIL.format(serial=echo),
            )
        from cryptography import x509

        from ..admin_registry import facts_from_certificate
        from ..middleware.auth import _admin_ca_certs, _verify_forwarded_cert

        try:
            target_cert = x509.load_pem_x509_certificate(req.certificate_pem.encode())
        except (ValueError, OSError) as exc:
            # The register verb's shape for the same input fault (routes/admin_certs.py):
            # unreadable PEM is a 400 on the request, not a claim about the credential.
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"certificate_pem is not a readable admin credential: {exc}",
            ) from exc
        try:
            facts = facts_from_certificate(target_cert)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"certificate_pem is not a readable admin credential: {exc}",
            ) from exc
        # The proof must cover the REQUEST: a certificate that verifies for a different serial
        # proves nothing about this one, so it takes the same refusal as no certificate at all.
        # serial_match_key is the compare discipline every reader on this plane uses (#481).
        from core.utils.cert_serial import serial_match_key

        admin_cas = _admin_ca_certs(request)
        if (
            serial_match_key(facts.serial_number) != serial_match_key(serial)
            or admin_cas is None
            or not _verify_forwarded_cert(request, target_cert, admin_cas)
        ):
            logger.warning(
                "Admin cert revoke refused (CA-signature arm): serial %s carries no registry row and "
                "the presented certificate does not prove this core's admin CA issued it",
                echo,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=_ADMIN_UNREGISTERED_DETAIL.format(serial=echo),
            )
        # The authority model is the row-shaped one, with the certificate's CN standing in for the
        # registered common_name: a machine-plane credential is refused across it (O1582's
        # asymmetry — a nameless serial is no slot of its own), and a person spends the ceremony.
        caller_identity = admin.get("user_id")
        target_cn = facts.common_name
        if target_cn != caller_identity:
            from ..ca import PLANE_HUMAN

            if admin.get("caller") == "admin" and admin.get("plane") != PLANE_HUMAN:
                _refuse_cross_slot(db, admin, serial, echo, target_cn)
            _require_revoke_elevation(request, db, admin, serial, target_cn)
        # Record the revocation — the same three writes the row-shaped arm makes, in the same
        # order (durable record BEFORE the commit, #751 REQ-3: a record this core could not write
        # raises here, and no committed row the record does not name exists). The leaf lifetime and
        # the identity come OFF the verified certificate, which is why this arm's record is as
        # exact as the row-shaped one's: not_after from the cert, never a guessed floor, and the CN
        # rides the record as the advisory the mint gate consults (R-3199).
        now = datetime.now(UTC)
        revocation = AdminCertRevocation(serial_number=serial, reason=req.reason, revoked_at=now)
        db.add(revocation)
        record_dir, record_timeout_ms = revocation_record.settings(None)
        revocation_record.record_revocation(
            record_dir,
            serial,
            not_after=facts.not_after,
            revoked_at=now,
            plane="admin",
            identity=target_cn,
            timeout_ms=record_timeout_ms,
        )
        # Auditable as revoked-with-no-membership-row (R-3177): the audit payload names the
        # absence and the evidence, so the ledger never asserts a revocation a reader cannot
        # trace back to a registry row.
        audit_lifecycle(
            db,
            ADMIN_CERT_REVOKED,
            admin.get("user_id"),
            {
                "serial_number": serial,
                "reason": req.reason,
                "already_revoked": False,
                "membership_row": "absent",
                "issuance_verified_by": "ca-signature",
            },
        )
        db.commit()
        logger.info(
            "Admin cert %s revoked (reason: %s) — CA-signature verified against the admin anchors, "
            "no registry row (#847)",
            echo,
            req.reason,
        )
        return AdminRevokeCertResponse(serial=echo, revoked=True, reason=req.reason)

    # SLOT SCOPE (O1582). The registry row names the slot the credential belongs to (its
    # ``common_name`` — the same value the middleware read off the presented certificate and checked
    # against ``known_admin_ids``), so the relation is derived here and never asked of the caller.
    # Only the MACHINE plane is slot-shaped: a person's session carries a user_id that is not and must
    # not be an enumerated slot (RF-6 §3.2), and require_admin has already run that person's role
    # lookup per use (§3.3). A human-plane certificate is person-shaped for the same reason.
    from ..ca import PLANE_HUMAN

    caller_identity = admin.get("user_id")
    if known.common_name != caller_identity:
        if admin.get("caller") == "admin" and admin.get("plane") != PLANE_HUMAN:
            # A MACHINE certificate has no legitimate flow outside its own slot (drafter Q3), and no
            # ceremony to spend — there is no person behind it. Refused outright.
            _refuse_cross_slot(db, admin, serial, echo, known.common_name)
        # Everything else is a person: a bearer session, or a human-plane certificate whose identity
        # IS that person's user_id (RF-6 §2.1). Across a slot, that person spends a ceremony — the
        # mint route (#340-A) and the reissue route both require it of the same act.
        _require_revoke_elevation(request, db, admin, serial, known.common_name)

    # Insert new revocation
    now = datetime.now(UTC)
    revocation = AdminCertRevocation(serial_number=serial, reason=req.reason, revoked_at=now)
    db.add(revocation)
    # #751: the durable record is written BEFORE the commit. A record this core could not write
    # raises here, so the verb fails and no revocation row is committed that the record does not
    # name — the direction the union rule needs, and the reason an operator's revoke never has to
    # be repeated "just in case" (REQ-3). The leaf lifetime is read with getattr because the
    # registry column is nullable: an absent or non-timestamp value is an UNKNOWN expiry, which the
    # record anchors to its bounded 90-day floor rather than skipping the write.
    record_dir, record_timeout_ms = revocation_record.settings(None)
    revocation_record.record_revocation(
        record_dir,
        serial,
        not_after=getattr(known, "not_after", None),
        revoked_at=now,
        plane="admin",
        # iid 846 (R-3199): the name the credential was minted under rides along as an advisory field,
        # so the admin mint gate can refuse a re-mint under a name that still holds an unexpired
        # revocation. Admission is unchanged and stays serial-keyed.
        identity=getattr(known, "common_name", None),
        timeout_ms=record_timeout_ms,
    )
    audit_lifecycle(
        db,
        ADMIN_CERT_REVOKED,
        admin.get("user_id"),
        {"serial_number": serial, "reason": req.reason, "already_revoked": False},
    )
    db.commit()

    logger.info("Admin cert %s revoked (reason: %s)", echo, req.reason)
    return AdminRevokeCertResponse(serial=echo, revoked=True, reason=req.reason)


# --- Recovery-code reissue (ticket recovery-code-reissue #296) ---


class RecoveryCodeReissueResponse(BaseModel):
    user_id: str
    recovery_code: str


@router.post(
    "/admin/recovery-code/reissue",
    response_model=RecoveryCodeReissueResponse,
    status_code=status.HTTP_200_OK,
)
async def admin_reissue_recovery_code(
    request: Request,
    user_info: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> RecoveryCodeReissueResponse:
    """Reissue the caller's own break-glass recovery code (admin-role members).

    Gate ordering (rulings Q1/Q2/Q9/Q10, A1 brief record):
      1. Bearer SESSION required. The mTLS admin identity arrives here as a
         caller=admin dict with no user_id and holds no role memberships —
         it can never reach the mint (ruling: cert identities must not pass).
      2. Admin-role membership of the SESSION user (self-reissue only).
         Auditor-tier sessions fail here structurally (SoD exclusivity:
         an auditor never holds admin) — Q7 ruling: no bespoke auditor check.
      3. All other fallible checks (user row, pepper) run BEFORE elevation
         consumption (Q10): a pre-check failure never burns the token.
      4. Elevation: X-Elevation-Token header (single-use WebAuthn-asserted
         token). The atomic conditional UPDATE mirrors
         credentials._verify_elevation, but the burn lands via FLUSH with
         the final commit (not its immediate commit): token burn, hash
         replace and audit row are ONE transaction — a failure after the
         consume rolls the burn back (get_db; #292/H1 semantics, pinned by
         test_post_consume_failure_rolls_back_token_burn).
      5. Mint: generate 256-bit base62 code (server/recovery_codes.py, the
         #296-Q8 single source), last-wins atomic replace of the single
         String(64) hash column (Q3 — one live code by construction); a
         NULL hash is allowed and mints fresh (Q9).

    The plaintext code crosses ONLY the authenticated response boundary
    exactly once — never logged, never stored, never in the audit row
    (value-free fields per Q5).
    """
    from core.iam.models import AuditEvent, ElevationToken, Role, RoleMember, User
    from sqlalchemy import update

    from ..recovery_codes import generate_recovery_code, hash_recovery_code

    # Second credential (ticket recovery-reissue-mtls-identity-collision
    # #340, ruled A): when admin-mTLS is enabled the mint additionally
    # requires the cert-verified-channel flag the SessionMiddleware sets
    # AFTER crypto-verifying the presented certificate (its
    # SESSION_REQUIRED_ADMIN_PATHS fall-through). Absent flag == absent
    # cert: a session that never crossed the cert gate is refused here
    # (defense-in-depth mirror of the middleware — the middleware already
    # 403s no-cert requests when enabled).
    config_state = getattr(request.app.state, "config", None)
    if (
        config_state is not None
        and getattr(getattr(config_state, "admin_mtls", None), "enabled", False)
        and not getattr(request.state, "admin_cert_verified", False)
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Certificate-verified channel required to reissue a recovery code",
        )

    user_id = user_info.get("user_id")
    if not user_id or user_info.get("caller") in ("admin", "executor"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session authentication required to reissue a recovery code",
        )

    membership = db.query(RoleMember).join(Role).filter(Role.name == "admin", RoleMember.user_id == user_id).first()
    if membership is None:
        # Denials are audit-logged (Q5): commit-before-raise so the event
        # survives the get_db rollback (auditor_secret_read_denied pattern,
        # routes/secrets.py); fail-closed-log: an audit-write failure never
        # upgrades the denial. Value-free fields — nothing to leak here, the
        # code has not been generated yet.
        try:
            db.add(
                AuditEvent(
                    event_type="recovery_code_reissue_denied",
                    user_id=user_id,
                    fields={
                        "outcome": "denied",
                        "reason": "admin role membership required",
                        "actor_user_id": user_id,
                        "target_user_id": user_id,
                        "endpoint": "/api/v1/admin/recovery-code/reissue",
                    },
                    timestamp=datetime.now(UTC),
                )
            )
            db.commit()
        except Exception:
            logger.exception("Audit write failed on recovery-code reissue deny (still denying)")
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin role membership required to reissue a recovery code",
        )

    user = db.query(User).filter(User.user_id == user_id).first()
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    pepper = getattr(
        getattr(request.app.state, "config", None),
        "recovery_code_pepper",
        "",
    )
    if not pepper:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Recovery pepper not configured",
        )

    elevation_token = request.headers.get("X-Elevation-Token")
    if not elevation_token:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Elevation token required to reissue a recovery code",
        )

    token_hash = hashlib.sha256(elevation_token.encode()).hexdigest()
    server_config = getattr(request.app.state, "config", None)
    tolerance = (
        server_config.clock_skew.token_tolerance_seconds
        if server_config and hasattr(server_config, "clock_skew")
        else 60
    )
    expiry_cutoff = datetime.now(UTC) - timedelta(seconds=tolerance)
    result = db.execute(
        update(ElevationToken)
        .where(
            ElevationToken.token_hash == token_hash,
            ElevationToken.user_id == user_id,
            ElevationToken.used.is_(False),
            ElevationToken.expires_at > expiry_cutoff,
        )
        .values(used=True)
    )
    # Deferred commit (point 4 of the docstring): flush only — everything
    # below rides ONE final commit, and any raise routes through get_db's
    # rollback, un-burning the token.
    db.flush()

    if result.rowcount == 0:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired elevation token",
        )

    code = generate_recovery_code()
    user.recovery_code_hash = hash_recovery_code(code, pepper)
    db.add(
        AuditEvent(
            event_type="recovery_code_reissued",
            user_id=user_id,
            fields={
                "outcome": "reissued",
                "actor_user_id": user_id,
                "target_user_id": user_id,
                "endpoint": "/api/v1/admin/recovery-code/reissue",
            },
            timestamp=datetime.now(UTC),
        )
    )
    db.commit()

    logger.info("Recovery code reissued for %s", user_id)
    return RecoveryCodeReissueResponse(user_id=user_id, recovery_code=code)


# --- Governance Export Pack (#1402, the operator surface leg 1829) ---------------------
#
# The renderer (leg 1821) and the signing close (leg 1825) shipped with nothing able to ask for
# either; this is the arm's last unbuilt piece (`R-3019`). Two rules shape what follows:
#
# * **One signing path.** The build calls `siem_export_pack_surface.build_export_pack`, which calls the
#   merged `sign_export_pack` — no second render, no second close, no key material in the response
#   (`R-2951`). A cell greps this block for the absent alternatives rather than trusting the sentence.
# * **One door.** `require_admin` is the boundary, as it is for every other writer here: no new auth
#   shape, and nothing on this road is reachable unauthenticated. The paired negative cell proves the
#   route cannot be reached around the door, not merely that the door answers.
#
# The enable knob is read inside the handler, per request (`R-3040` cl.4) — once the process holds
# the key, the next request behaves differently with no further act. Arming it is a deployment act
# first: this name is not a `ServerConfig` field, so the pydantic env file cannot deliver it, and it
# has to reach the service environment through a `systemctl edit venya-core` drop-in, then a restart.
# `docs/deployment-config.md` (`VENYA_SIEM_EXPORT_ENABLED`) carries that road in full; see
# `siem_export_sign.SiemExportSignSettings` for the block and `O1480` for the confirmed spellings.

#: One destination directory name, when the request names none. The span is the pack's identity in the
#: operator's own words, and a directory that already holds a *completed* pack is refused below rather
#: than rewritten — see `_export_pack_destination`.
#: Anchored, because pydantic's `pattern` is a SEARCH, not a fullmatch: unanchored, `../escape` passes a
#: `[A-Za-z0-9][A-Za-z0-9._-]{0,63}` test on its `escape` half — measured, and the reason the house shapes
#: (`utils/user_id.py:35`) carry both anchors.
EXPORT_PACK_DESTINATION_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"

#: The named refusals, in the house shape (a constant per refusal so a cell pins the vocabulary instead of
#: pattern-matching prose at a call site).
REFUSE_PACK_DISABLED = "REFUSE_PACK_DISABLED"


def _export_pack_refusal(db: Session, auth_user: dict, req: AdminExportPackRequest, reason: str) -> None:
    """Record a refused export-pack request in the shape the sibling lifecycles already use.

    `CORE_RESET_REFUSED` is the pattern: `outcome: refused`, a reason, and the fact that no action rode the
    event. A refusal is written because "an officer asked for a disclosure pack and was refused" is the
    question a Security Officer answers during an incident, and because a road that logs only successes makes
    a disabled arm indistinguishable from an unused one.

    The row commits here rather than riding a later write: every caller of this helper raises immediately
    after it, and an HTTPException unwinds the request without a commit — the same reason the denial-side row
    in `routes/init.py` commits before its raise. Value-free by construction.

    `reason` is either one of the two refusal constants the operator already reads in the response body
    (`REFUSE_PACK_DISABLED`, `REFUSE_PACK_DESTINATION_TAKEN`, both named on the deployment reference page) or
    a short label in `CORE_RESET_REFUSED`'s house form (`"initialized_after_gate"`) for the arms whose shipped
    answer is a sentence rather than a token. It is never a new refusal name: inventing one here would put a
    word in the audit trail that the caller never saw and the reference page does not name.
    """
    audit_lifecycle(
        db,
        EXPORT_PACK_REFUSED,
        auth_user.get("user_id"),
        {
            "outcome": "refused",
            "reason": reason,
            "destination": req.destination,
            "selected_classes": list(req.selected_classes),
            "pack_written": False,
        },
    )
    db.commit()


REFUSE_PACK_DESTINATION_TAKEN = "REFUSE_PACK_DESTINATION_TAKEN"


class AdminExportPackRequest(BaseModel):
    """The span to render, and where to put it. No generation field exists on this model (see the cell).

    `anchor_generation` is deliberately absent: it names which CA generation the deployment's fingerprint
    belongs to, which is history the caller cannot be trusted to know and which the anchor roster beside
    `ca.key` already answers. A body carrying that key dies at the schema (`extra="forbid"`, #357), so no
    caller can steer a pack's generation by asking for one.
    """

    model_config = {"extra": "forbid"}  # #357 sweep: silent-drop dies here (repo-wide extra=forbid ruling)

    selected_classes: list[str] = Field(
        default_factory=lambda: ["administrative", "security"],
        description="Event classes to render (administrative, security, informational)",
        min_length=1,
    )
    first_id: int | None = Field(default=None, ge=1, description="Lowest ledger id to render (inclusive)")
    last_id: int | None = Field(default=None, ge=1, description="Highest ledger id to render (inclusive)")
    destination: str | None = Field(
        default=None,
        # One safe path element: no separator, no leading dot, no traversal. The pack root is the
        # deployment's choice; a request gets a directory inside it and nothing wider.
        pattern=EXPORT_PACK_DESTINATION_PATTERN,
        description="Directory name under the pack root to write into",
    )

    @field_validator("selected_classes")
    @classmethod
    def _refuse_unknown_classes(cls, value: list[str]) -> list[str]:
        """Refuse a class the enumeration does not name, by name, at the schema.

        The list's home is `core.siem_stream.EVENT_CLASSES` (and `docs/siem-audit-stream-schema.md` §5 is
        its authoritative page); a typo'd class must not reach a build that would create the destination
        directory and then raise mid-flight. The renderer keeps the same refusal for its own callers.
        """
        from core.siem_stream import EVENT_CLASSES

        unknown = [name for name in value if name not in EVENT_CLASSES]
        if unknown:
            raise ValueError(
                f"unknown event class(es) {unknown}; the classes are {list(EVENT_CLASSES)} "
                "(docs/siem-audit-stream-schema.md §5)"
            )
        return value

    @model_validator(mode="after")
    def _refuse_reversed_span(self) -> AdminExportPackRequest:
        """An id span is ordered, and the renderer refuses a backwards one (`span_total`).

        Refusing here means the caller is told before a destination directory is created and a CRL is
        minted, which is the `#289`/`#334` posture this file already follows: a bad request dies at the
        schema, not partway through the work.
        """
        if self.first_id is not None and self.last_id is not None and self.last_id < self.first_id:
            raise ValueError(f"last_id {self.last_id} precedes first_id {self.first_id}: an export span is ordered")
        return self


class AdminExportPackFile(BaseModel):
    """One pack entry as the manifest states it — a body for the renderer's `files[]` element."""

    name: str
    sha256: str
    event_class: str | None = None
    first_id: int | None = None
    last_id: int | None = None


class AdminExportPackResponse(BaseModel):
    """What the pack asserts, and where it is. Digests and a path: no certificate and no key material.

    `first_id`/`last_id` are the pack-wide span bounds the manifest's `total` is derived from, read off the
    same per-file entries the manifest carries — the renderer keeps the four `R-3040` Q6 keys as its own
    answer and this response states them at the face an operator reads.
    """

    pack_path: str
    total: int
    first_id: int | None = None
    last_id: int | None = None
    anchor_cert_sha256: str
    anchor_generation: int
    capture_instant: str
    revoked_population: int
    revoked_population_complete: bool
    files: list[AdminExportPackFile]


def _export_pack_destination(req: AdminExportPackRequest, root, db: Session, auth_user: dict):
    """Resolve the request's destination under the pack root, and refuse to rewrite a finished pack.

    A directory holding a `manifest.json` is a pack — a signed artifact somebody may already have copied
    off the host — so rebuilding onto it is refused by name instead of silently replacing bytes an auditor
    might hold. A directory with no manifest is an interrupted build, and rewriting it is the repair.

    The refusal is recorded by `_export_pack_refusal` under `REFUSE_PACK_DESTINATION_TAKEN` before the
    answer goes out, because the helper's own docstring names that constant as one of the reasons it
    writes and an officer asking for a pack and being turned away is the question the trail has to answer
    (estate bug 2, leg 1902). The 422 containment road below stays unrecorded on purpose: it is a schema
    refusal the route cannot reach with a validated single-segment name, and forcing it auditable would
    mean restructuring FastAPI validation, which is not this road's defect.

    The name itself is refused at the schema (a single safe path element, #357's `extra="forbid"` plus the
    field pattern on the model), and the containment test below is stated rather than leaned on: it is the one place a destination could
    aim a build outside the directory the operator chose.
    """
    # Imported here for the same line-number reason as the handler: this file's citations are pinned by
    # `scripts/beta_terms_cites.py`, and the pack block is an appendix to it.
    from core.siem_export_pack import MANIFEST_NAME

    name = req.destination or _export_pack_default_destination(req)
    dest = root / name
    if dest == root or root not in dest.parents:
        # Unreachable for a validated single-segment name, and kept because a destination that escaped the
        # pack root is the one failure here that would write somewhere nobody asked for.
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=(
                f"destination {req.destination!r} does not name one directory under the pack root "
                f"{root}: a build writes into a single element the operator chose, never a path"
            ),
        )
    if (dest / MANIFEST_NAME).is_file():
        _export_pack_refusal(db, auth_user, req, REFUSE_PACK_DESTINATION_TAKEN)
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"{REFUSE_PACK_DESTINATION_TAKEN}: {dest} already holds a completed pack "
                f"(its {MANIFEST_NAME} is on disk), and a pack is a signed artifact someone may have "
                "already copied off this host. Name another destination, or remove that directory "
                "yourself if you are sure no auditor holds it."
            ),
        )
    return dest


def _export_pack_default_destination(req: AdminExportPackRequest) -> str:
    """The span in directory form: `span-<first>-<last>`, with open ends spelled `head` and `tail`."""
    first = "head" if req.first_id is None else req.first_id
    last = "tail" if req.last_id is None else req.last_id
    return f"span-{first}-{last}"


@router.post(
    "/admin/export-pack",
    response_model=AdminExportPackResponse,
    status_code=status.HTTP_201_CREATED,
)
async def admin_export_pack(
    req: AdminExportPackRequest,
    request: Request,
    auth_user: dict = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AdminExportPackResponse:
    """Render and sign a Governance Export Pack over the requested ledger span (admin only).

    Reads at this decision, never at import (`R-3040` cl.4): the enable knob and the capture window are
    both re-read from the live environment per request, so arming the arm is a systemd env change and the
    next request, not a restart. The refusal when it is disabled is `REFUSE_PACK_DISABLED` at 409 with the
    key named — a clean, reasoned 4xx, never a 500 and never an empty pack (`R-2943` cl.1: zero bytes is
    not an answer).

    Every database read this performs is a shipped bounded path: the renderer's keyset page walk over
    `audit_events` (`siem_export_pack_surface.ledger_row_source`), the one-row ceiling read beside the
    capture (`siem_export_pack_surface.ledger_ceiling` — `ORDER BY id DESC LIMIT 1`, the number the
    manifest states as `ledger_ceiling_at_capture`, #824), and `CAManager.generate_crl`'s own
    `bounded_read` under the `siem/export-pack-mint` site label (`siem_export_sign`'s scope, F-1826-e).
    The route adds no query of its own and no `COUNT(*)`; the lock-convoy probe in the leg 1829 report
    measures that on a real held `ACCESS EXCLUSIVE` the mint refuses inside its deadline and the loop
    keeps answering.
    """
    from server.revocation_read import REVOCATION_UNAVAILABLE_DETAIL, RevocationReadUnavailable

    from ..siem_export_pack_surface import build_export_pack, ensure_pack_root, pack_root
    from ..siem_export_sign import SIEM_EXPORT_SIGN_ENV_KEYS, SiemExportSignSettings

    # A malformed setting REFUSES by name and is a deployment fault, never a caller error and never a
    # silent default: `R-3040` cl.3's inert-knob class is exactly a value that got read and thrown away.
    try:
        settings = SiemExportSignSettings.from_env()
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc
    if not settings.enabled:
        _export_pack_refusal(db, auth_user, req, REFUSE_PACK_DISABLED)
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"{REFUSE_PACK_DISABLED}: the Governance Export Pack arm is off on this deployment, so no "
                "pack was rendered and no bytes were written. Arm it deliberately: the pack carries the "
                "ledger rows of every class it selects (docs/siem-audit-stream-schema.md §5, §9), so set "
                f"{SIEM_EXPORT_SIGN_ENV_KEYS['enabled']}=true in the core's environment and re-send."
            ),
        )

    ca_manager = getattr(request.app.state, "ca_manager", None)
    if ca_manager is None:
        _export_pack_refusal(db, auth_user, req, "no_ca")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="CA not initialized",
        )
    config = getattr(request.app.state, "config", None)
    if config is None:
        _export_pack_refusal(db, auth_user, req, "no_config")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="No server config — cannot locate the pack root",
        )

    root = ensure_pack_root(pack_root(config.ca_dir))
    dest = _export_pack_destination(req, root, db, auth_user)
    try:
        manifest = build_export_pack(
            ca=ca_manager,
            db_session=db,
            out_dir=dest,
            selected_classes=tuple(req.selected_classes),
            # `R-3137` C4: the mint writes its own issuance row at the seam, and the identity has to reach
            # that write — the same actor the disclosure row below takes from the door, passed down rather
            # than reconstructed after the fact.
            actor_user_id=auth_user.get("user_id"),
            first_id=req.first_id,
            last_id=req.last_id,
        )
    except RevocationReadUnavailable as exc:
        # The bounded seam refused: same shipped stale class as every other revocation-road refusal, no
        # pack, and no revocation asserted by an absent list.
        _export_pack_refusal(db, auth_user, req, "revocation_read_unavailable")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=REVOCATION_UNAVAILABLE_DETAIL,
        ) from exc
    except ValueError as exc:
        # Every refusal the shipped build already states verbatim — the over-ceiling population (leg 1822
        # §1.1), a capture older than the window, an unknown class, a roster that would not be guessed at.
        # The product's words reach the operator unchanged; the route invents no softer sentence.
        _export_pack_refusal(db, auth_user, req, str(exc))
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    # Ticket #824: the pack is a disclosure, so it is an audit event. The dogfood run measured the shipped
    # face writing 321 rows out with `audit_events` unchanged. One row, complete-or-nothing with the pack it
    # describes: it rides THIS session's transaction and is committed after the build
    # returned, so a refused render — which wrote no manifest — never leaves a disclosure row behind. The
    # field table is value-free: a destination name, the classes, the id bounds and counts, never pack bytes
    # or a digest body, because the trail is itself material the next pack renders.
    audit_lifecycle(
        db,
        EXPORT_PACK_BUILT,
        auth_user.get("user_id"),
        {
            "destination": dest.name,
            "selected_classes": list(req.selected_classes),
            "pack_total": manifest["total"],
            "first_id": req.first_id,
            "last_id": req.last_id,
            "files": len(manifest["files"]),
            # Two counts, because the manifest's own index holds both kinds of entry and a reader reconciling
            # the pack needs to know which is which: `files` is every entry the digest walk covers (class
            # renderings plus the anchor, CRL and leaf a signing step carries), `class_files` is only the
            # rendered ledger classes. One bare number would read as "rows" to the next reader.
            "class_files": sum(1 for entry in manifest["files"] if entry["class"] is not None),
        },
    )
    db.commit()

    bounds = [
        bound for entry in manifest["files"] for bound in (entry["first_id"], entry["last_id"]) if bound is not None
    ]
    return AdminExportPackResponse(
        pack_path=str(dest),
        total=manifest["total"],
        first_id=min(bounds) if bounds else None,
        last_id=max(bounds) if bounds else None,
        anchor_cert_sha256=manifest["anchor_cert_sha256"],
        anchor_generation=manifest["anchor_generation"],
        capture_instant=manifest["capture_instant"],
        revoked_population=manifest["revoked_population"],
        revoked_population_complete=manifest["revoked_population_complete"],
        files=[
            AdminExportPackFile(
                name=entry["name"],
                sha256=entry["sha256"],
                event_class=entry["class"],
                first_id=entry["first_id"],
                last_id=entry["last_id"],
            )
            for entry in manifest["files"]
        ],
    )
