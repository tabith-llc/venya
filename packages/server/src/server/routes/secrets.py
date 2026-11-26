# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Secret CRUD endpoints."""

import base64
import hashlib
import logging
import re
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from core.engine.rate_limiter import RateLimitExceededError
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi import Path as ApiPath
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from server.dependencies import get_db, require_role, require_user_identity
from server.rate_limit import lockout_http_exception

from ..audit_lifecycle import (
    STORE_CREATED,
    STORE_DELETED,
    STORE_METADATA_UPDATED,
    STORE_REPLACED,
    UNMASK_DISCLOSURE_REFUSED,
    VALUE_DISCLOSED,
    audit_lifecycle,
    record_secret_lifecycle,
)

router = APIRouter()
logger = logging.getLogger("venya.server")

# #354 (batch approved 2026-10-02, charset per RULING-INPUTS): the secret key
# is an authorization input (RBAC scoping namespace) and rides URL path params;
# '/' can never reach a handler under this pattern, so the whole '..'/encode
# path-rewrite family is refused at every secrets route. '..' and '.' remain
# legal literal key NAMES (no path consumer — pinned by
# tests/test_secret_key_path_validation_354.py).
SECRET_KEY_PATTERN = r"^[A-Za-z0-9._-]{1,128}$"  # nosec B105 — charset pattern, not a password


# --- Request/Response models ---


class SecretCreateRequest(BaseModel):
    model_config = {"extra": "forbid"}  # #357 sweep: silent-drop dies here (repo-wide extra=forbid ruling)

    key: str = Field(
        ...,
        description="Secret key",
        pattern=SECRET_KEY_PATTERN,
        min_length=1,
        max_length=128,
    )
    value: str = Field(..., description="Secret value (plaintext)")
    roles: list[str] = Field(..., description="Role names to scope the secret to")
    key_version_id: str = Field(..., description="Key version ID for encryption")
    metadata: SecretMetadata | None = Field(
        default=None,
        description="Structured metadata for discovery (executor, purpose, username, description)",
    )


class SecretCreateResponse(BaseModel):
    id: int
    key: str
    role_names: list[str]
    metadata: dict[str, Any] | None = None
    replaced: bool = False  # True when the store replaced a visible existing row (upsert)
    metadata_warnings: list[str] = Field(default_factory=list)  # loud-not-fatal shape-convention warnings


class SecretMetadata(BaseModel):
    """Structured metadata for a secret. All fields optional.

    Common fields are documented for LLM discovery. Additional
    fields are accepted for operator-specific context.
    """

    executor: str | None = Field(
        default=None,
        description="Executor ID this secret is intended for",
        examples=["web-server-3"],
    )
    purpose: str | None = Field(
        default=None,
        description="What this secret is used for",
        examples=["ssh_login", "api_key", "db_connection", "sudo_password"],
    )
    username: str | None = Field(
        default=None,
        description="Associated username for this credential",
        examples=["bot", "deploy", "postgres"],
    )
    description: str | None = Field(
        default=None,
        description="Human-readable context",
        examples=["Bot account SSH password for web-server-3"],
    )

    model_config = {"extra": "allow"}


# --- Shape metadata (ticket secret-shape-metadata) -------------------------
# A "shape" = how a secret is consumed (which tool, which flag, which file
# format). Shapes are a CONVENTION over the free-form metadata column
# (SecretMetadata extra="allow") — zero schema change. The taxonomy below is
# the blessed set; unknown names are CUSTOM shapes (warn-not-fail, forward
# compatible). Usage templates reference the injected sandbox file via
# {secret_path} (= /run/secrets/venya/<decimal-id>) and NEVER the value: a value in
# command text persists UNMASKED in the audit log and /proc (the operator
# rule from architecture.md §Secret lifecycle, enforced here at authoring
# time — institutionalization rule: never bless a bypass shape).

BUILTIN_SHAPES = frozenset(
    {
        "ssh-password",
        "ssh-key",
        "http-netrc",
        "http-header-file",
        "mysql-defaults",
        "ipmi-passfile",
        "askpass",
        "sudo-stdin",
    }
)
ENV_SHAPE_PREFIX = "env:"
USAGE_PLACEHOLDERS = frozenset({"secret_path", "secret_id", "host", "user"})

# Shapes whose consumption MECHANISM has not shipped yet — declaring one is
# allowed (forward-compat ruling) but must WARN: a label implying capability
# the product lacks is a user-friendliness defect and a support-ticket
# generator. Currently EMPTY: env:NAME + askpass shipped in the env-shape
# train, sudo-stdin shipped via the narrow redirect allowance (ticket
# secret-shape-sudo-remote option (a)). Re-add here ONLY with a ruling.
# File-arg shapes are NOT here: file injection ships today, and tool
# availability inside the sandbox template is a deployment property the
# server cannot know (documented per-shape).
MECHANISM_PENDING_SHAPES: frozenset[str] = frozenset()

_VALUE_PLACEHOLDER_RE = re.compile(
    r"\{\s*(value|secret_value|secret|plaintext|password|pass|token|credential)\s*\}",
    re.IGNORECASE,
)
_PLACEHOLDER_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
_LINE_BREAK_RE = re.compile(r"[\n\r]")


def _validate_shape_metadata(meta: dict[str, Any]) -> list[str]:
    """Validate the shape/usage convention keys. Returns user-facing warnings.

    Warnings are loud, never fatal (forward-compat ruling). The security half
    RAISES 400 with an actionable message: a usage template carrying a line
    break, one interpolating the secret value, or non-string shape/usage.
    """
    warnings: list[str] = []

    shape = meta.get("shape")
    if shape is not None:
        if not isinstance(shape, str) or not shape.strip():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="'shape' metadata must be a non-empty string (e.g. shape=ssh-key).",
            )
        if not (shape in BUILTIN_SHAPES or shape.startswith(ENV_SHAPE_PREFIX)):
            hint = (
                ""
                if meta.get("usage")
                else " Add 'usage' metadata — a command template with {secret_path} — so agents know how to consume it."
            )
            warnings.append(
                f"shape '{shape}' is not built-in; treating it as a CUSTOM shape (allowed).{hint}"
                f" Built-ins: {', '.join(sorted(BUILTIN_SHAPES))}, and env:NAME."
            )
        if shape in MECHANISM_PENDING_SHAPES:
            warnings.append(
                f"shape '{shape}' is DECLARATIVE-ONLY in this release — its consumption mechanism"
                " has not shipped yet (sudo-stdin awaits the secret-shape-sudo-remote work)."
                " The secret IS still injected as a file at /run/secrets/venya/<decimal-id>, and any tool"
                " that reads it from a file works today."
            )

    usage = meta.get("usage")
    if usage is not None:
        if not isinstance(usage, str) or not usage.strip():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="'usage' metadata must be a non-empty command-template string.",
            )
        # R-2909 item 8: this field is a command template the server prints and an
        # agent is told to run AS PRINTED, so it has to stay one line. Refused at
        # authoring time, before the value-interpolation check and before either
        # write door persists. The message names the position, never the template.
        line_break = _LINE_BREAK_RE.search(usage)
        if line_break:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    "'usage' template must be a single line — a line break is at position "
                    f"{line_break.start()}. Remove it, or split the intent: several commands"
                    " in one field is not what 'usage' expresses. Point the template at a"
                    " file-based shape or a wrapper script instead."
                ),
            )
        m = _VALUE_PLACEHOLDER_RE.search(usage)
        if m:
            allowed = ", ".join("{" + p + "}" for p in sorted(USAGE_PLACEHOLDERS))
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"usage template interpolates the secret value ('{m.group(0)}') — rejected."
                    " Reference the secret only by path: {secret_path} (the injected sandbox"
                    " file /run/secrets/venya/<decimal-id>). A value in command text persists UNMASKED"
                    f" in the audit log and /proc. Allowed placeholders: {allowed}."
                ),
            )
        for name in _PLACEHOLDER_RE.findall(usage):
            if name not in USAGE_PLACEHOLDERS:
                warnings.append(
                    f"usage template has unknown placeholder '{{{name}}}' — agents may not know"
                    " how to substitute it. Canonical: {secret_path} = /run/secrets/venya/<decimal-id>."
                )

    return warnings


class SecretUpdateRequest(BaseModel):
    model_config = {"extra": "forbid"}  # #357 sweep: silent-drop dies here (repo-wide extra=forbid ruling)

    value: str | None = None
    roles: list[str] | None = None
    metadata: SecretMetadata | None = None


class SecretGetResponse(BaseModel):
    key: str
    value: str
    masked: bool


class SecretListResponse(BaseModel):
    secrets: list[dict[str, Any]]


class SecretDeleteResponse(BaseModel):
    deleted: bool
    key: str


class RevokeSecretsRequest(BaseModel):
    """Request body for secret credential revocation."""

    model_config = {"extra": "forbid"}  # #357 sweep: silent-drop dies here (repo-wide extra=forbid ruling)

    secret_ids: list[str] = Field(
        ...,
        description="List of secret IDs whose scoped credentials should be revoked",
        min_length=1,
    )


class RevokeSecretsResponse(BaseModel):
    """Response for secret credential revocation."""

    revoked: bool
    count: int
    session_id: str


class ActiveKeyVersionResponse(BaseModel):
    """Response for the active key version."""

    key_version_id: str
    created_at: str


# --- Helper functions ---


def wrap_with_sentinel(secret_id: str, secret_value: bytes) -> str:
    """Wrap a secret value with sentinels for executor injection.

    Format: [VENYA:{8-char-hex-hash}]base64_data[/VENYA]

    Args:
        secret_id: The secret identifier.
        secret_value: The plaintext secret value.

    Returns:
        Sentinel-wrapped string.
    """
    hash_prefix = hashlib.sha256(secret_id.encode()).hexdigest()[:8]
    encoded = base64.b64encode(secret_value).decode("ascii")
    return f"[VENYA:{hash_prefix}]{encoded}[/VENYA]"


# --- Endpoints ---


@router.post(
    "/secrets",
    response_model=SecretCreateResponse,
    status_code=status.HTTP_201_CREATED,
)
async def secrets_create(
    req: SecretCreateRequest,
    request: Request,
    user_info: dict = Depends(require_role("read-write")),
    db: Session = Depends(get_db),
) -> SecretCreateResponse:
    """Store a secret (upsert on a visible existing key).

    Requires read-write permission on all specified roles. Re-storing a key
    the caller can see (role in scope OR creator — the same visibility
    primitive as get/inject/list) REPLACES that row in place: id preserved,
    created_by immutable, response carries replaced=true. A scoped-out
    caller gets a plain insert (second row) — no existence leak, no
    cross-role clobber (ticket cli-store-force-field-ignored option-2).
    """
    # #449 AC2 — UNREACHABLE-AT-TIP, guard retained as defense-in-depth: the
    # require_role("read-write") gate above refuses executor-class callers and any
    # identity with no user_id, so the user_id indexes in this body have no live
    # path today. Guard kept in-body so the 403-not-500 contract does not depend
    # on dependency ordering. Index sites: :339, :344.
    require_user_identity(user_info)
    core = getattr(request.app.state, "core", None)
    if core is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Core not initialized",
        )

    # Shape-metadata build + validation BEFORE the try: the validator's
    # actionable 400 must not be swallowed by the generic except below.
    meta = req.metadata.model_dump(exclude_none=True) if req.metadata else {}
    meta_warnings = _validate_shape_metadata(meta)
    # env shapes ride the line-based sandbox env-file format — catch multi-line
    # values at authoring time (loudest, earliest point) instead of at execute.
    shape_val = meta.get("shape")
    if (
        isinstance(shape_val, str)
        and shape_val.startswith(ENV_SHAPE_PREFIX)
        and ("\n" in req.value or "\r" in req.value)
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "env-shape secrets must be single-line (the sandbox env-file format is line-based). "
                "Store the value without embedded newlines, or use a file-based shape."
            ),
        )

    try:
        # Caller's ACTUAL role names, fresh from the DB (NOT user_info["roles"]
        # — that carries role IDs; same wiring as the injection path in
        # executors.py). Two jobs: visibility context for the upsert resolve, and
        # the identity core.put authorizes the REQUESTED scope against — a
        # read-write holder may not store into a group they do not belong to
        # (ticket secret-write-namespace-scoping #451). The refusal comes back as
        # CoreAccessError → 400 below, naming the offending role(s); nothing is
        # written and the requested scope is never quietly narrowed here.
        from core.engine.core import CoreAccessError
        from core.iam.role_manager import RoleManager

        rm = RoleManager(db)
        caller_roles = [m.role.name for m in rm.get_user_roles(user_info["user_id"])]

        record = core.put(
            key=req.key,
            value=req.value.encode("utf-8"),
            user_id=user_info["user_id"],
            role_names=req.roles,
            key_version_id=req.key_version_id,
            meta=meta,
            caller_roles=caller_roles,
        )
    except CoreAccessError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e),
        )
    except Exception:
        logger.exception("Secret creation failed")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Secret creation failed",
        )

    # R-2909 item 4: the store and the replace each name themselves in the audit
    # log. Two event names, not one plus a flag, because the question an auditor
    # asks is "did this credential change hands or get overwritten?" — and a
    # replace of a row someone else could also see is the answer they need
    # separable. The row rides its OWN best-effort transaction (see
    # audit_lifecycle.record_secret_lifecycle): core.put committed inside its own
    # session before this line, so there is no open transaction here to ride, and
    # an audit failure must not make a completed store read as a 400. Value-free
    # by construction: id, key, roles, endpoint — the plaintext never reaches this
    # call, and the value is not even in scope outside req.value.
    record_secret_lifecycle(
        request,
        STORE_REPLACED if record.replaced else STORE_CREATED,
        user_info["user_id"],
        {
            "outcome": "replaced" if record.replaced else "created",
            "secret_id": int(record.id),
            "secret_key": req.key,
            "role_names": req.roles,
            "endpoint": "/api/v1/secrets",
        },
    )

    return SecretCreateResponse(
        id=int(record.id),
        key=req.key,
        role_names=req.roles,
        metadata=meta if meta else {},
        replaced=record.replaced,
        metadata_warnings=meta_warnings,
    )


def _record_unmask_refused(db: Session, user_info: dict, key: str, reason: str) -> None:
    """One value-free ledger row for a human-unmask attempt the server refused (#602, leg 1915).

    WHY THE ROW EXISTS. The README's zero-trust parenthetical promises "every disclosure is an audit event", and
    #602 landed the SUCCESS half (`secret_value_disclosed`, at the chokepoint below). The refusal half never
    landed: both server-side refusal arms raised and left nothing in `audit_events`, so an attempt to read
    plaintext was invisible to the ledger — and therefore invisible to every signed Governance Export Pack built
    from it. The auditor's question "was plaintext read out of here?" was answered by silence, and only the arm
    that had ALREADY been ruled (the auditor-only deny, `auditor_secret_read_denied`) wrote anything.

    WHAT MAY RIDE THE ROW. The actor's authenticated id, the secret KEY NAME, the endpoint template, the caller's
    session id, and which arm refused. Never the value, never the elevation token, never a digest of either — the
    same privacy boundary `tests/test_unmask_disclosure_audit_602.py` pins on the success row, which this row
    pairs with rather than contradicts.

    WHY THE ROUTE SESSION, AND WHY THE COMMIT IS SAFE HERE. This is the `auditor_secret_read_denied` idiom twenty
    lines below: commit before the raise, because `get_db` rolls back any exception escaping the route, so an
    add-then-raise evaporates the record. The obvious worry is the elevation-burn session — on the arm that
    reaches this with a token already in hand, the conditional burn has just run. It matched ZERO rows there
    (that is exactly why the caller is being refused), so there is no burn in this transaction to land; the row
    is the only thing the commit carries. The success arm, where the burn DID match, never calls this helper.
    A record-only second session was the other shape and is the wrong one here: on SQLite it dead-ends against
    the route session's open write, so the refusal row would exist on one dialect and not the other.

    An audit-write failure never upgrades the refusal — 403 and 401 keep their exact shipped shapes.
    """
    try:
        audit_lifecycle(
            db,
            UNMASK_DISCLOSURE_REFUSED,
            user_info.get("user_id"),
            {
                "outcome": "refused",
                "reason": reason,
                "secret_key": key,
                "endpoint": "/api/v1/secrets/{key}",
                "session_id": user_info.get("session_id"),
            },
        )
        db.commit()
    except Exception:
        logger.exception("Audit write failed on a refused unmask (still refusing): reason=%s", reason)


@router.get(
    "/secrets/{key}",
    response_model=SecretGetResponse,
)
async def secrets_get(
    key: Annotated[
        str, ApiPath(pattern=SECRET_KEY_PATTERN, max_length=128, description="Secret key (validated, #354)")
    ],
    request: Request,
    unmask: bool = False,
    user_info: dict = Depends(require_role("read")),
    db: Session = Depends(get_db),
) -> SecretGetResponse:
    """Retrieve a secret value (HUMAN-ONLY route).

    Masked by default; unmask requires a valid, single-use elevation token
    (WebAuthn re-auth) and is a loud 403 without one. The token rides the
    X-Elevation-Token HEADER (sec-auth-elevation-authz-hardening #13: the
    former query param persisted tokens in nginx + uvicorn access logs;
    uvicorn.access has its own handler, so RedactingFormatter never saw it).
    Header transport is the established convention (credentials routes, CLI).

    Ticket sec-secret-caller-param-plaintext-bypass: the former
    client-controlled `caller` query param (`?caller=executor` → plaintext)
    and the tokenless `?unmask=true` fall-through were both plaintext
    bypasses of the elevation gate. The route is now human-only BY
    CONSTRUCTION — no identity branch to derive, forward, or hide in.
    Executors cannot reach it (the middleware grants caller=executor only on
    session paths after a real cert check — `_validate_executor_mtls`,
    ticket sec-executor-session-path-no-auth) and consume secrets via
    session injection (`core.get_for_injection`), never this endpoint.
    """
    # #449 AC2 — UNREACHABLE-AT-TIP, guard retained as defense-in-depth (the
    # require_role("read") gate refuses executor-class callers and user_id-less
    # identities; sites here: :453, :477, :481, :516, :541).
    require_user_identity(user_info)
    elevation_token = request.headers.get("X-Elevation-Token")
    core = getattr(request.app.state, "core", None)
    if core is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Core not initialized",
        )

    from core.engine.core import Caller, CoreAccessError

    # Ticket secrets-get-forgets-role-names: the caller's role NAMES must
    # reach core.get's single visibility enforcement point (_resolve_secret_in)
    # — GET omitted them, so every role-scoped secret 404'd for non-creators
    # while LIST showed it. One request-scoped lookup shared by ALL three
    # core.get sites below (masked + unmask paths), mirroring secrets_list.
    # NOT user_info["_role_permissions"]: that map is role IDS -> tiers.
    user_id = user_info.get("user_id")
    role_names: list[str] | None = None
    if user_id is not None:
        from core.iam.role_manager import RoleManager

        rm = RoleManager(db)
        role_names = [m.role.name for m in rm.get_user_roles(user_id)]

    # Unmask is ALWAYS elevation-gated (ticket
    # sec-secret-caller-param-plaintext-bypass): tokenless unmask is a loud
    # 403, never a silent fall-through to plaintext.
    if unmask:
        if not elevation_token:
            # #602 refusal half: an unmask asked for WITHOUT the single-use elevation token is an attempted
            # plaintext read that this server said no to. Loud on the wire, silent in the ledger until now.
            _record_unmask_refused(db, user_info, key, "elevation_token_missing")
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Elevation token required to unmask",
            )

        # Auditor-role rework (rulings 1b/1c-i): auditor-only callers NEVER
        # receive secret VALUES — affirmative chokepoint deny regardless of
        # method, BEFORE the elevation token is consumed (a denied request
        # must not burn the caller's single-use token). The union ruling
        # (1b) keeps value access for any caller holding a non-auditor
        # membership. Role map rides the require_role("read") gate's fetch
        # (request-scoped, no extra query); fresh lookup fallback, and a
        # lookup failure DENIES (fail-closed — no value on uncertainty).
        from ..dependencies import auditor_only_permissions

        permissions = user_info.get("_role_permissions")
        if permissions is None:
            try:
                from core.iam.role_manager import RoleManager

                permissions = RoleManager(db).get_user_permissions(user_info["user_id"])
            except HTTPException:
                raise
            except Exception:
                logger.exception("Auditor check failed on unmask (denying)")
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="insufficient role: auditor cannot read secret values",
                ) from None
        if auditor_only_permissions(permissions):
            # Denials are audit-logged (ruled 2026-09-30 reverses the
            # earlier "logging is left as is"). COMMIT BEFORE the raise:
            # get_db rolls back any exception escaping the route, so an
            # add-then-raise without commit would evaporate the compliance
            # event. VALUE-FREE fields: key name + tier reason only — no
            # secret value, no elevation token, no role-map internals.
            # Fail-closed: an audit-write failure never upgrades the denial
            # (logged loudly, still 403).
            from core.iam.models import AuditEvent

            try:
                db.add(
                    AuditEvent(
                        event_type="auditor_secret_read_denied",
                        user_id=user_info["user_id"],
                        fields={
                            "outcome": "denied",
                            "reason": "auditor-only role",
                            "user_id": user_info["user_id"],
                            "secret_key": key,
                            "endpoint": "/api/v1/secrets/{key}",
                        },
                        timestamp=datetime.now(UTC),
                    )
                )
                db.commit()
            except Exception:
                logger.exception("Audit write failed on auditor unmask deny (still denying)")
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="insufficient role: auditor cannot read secret values",
            )
        try:
            from core.iam.models import ElevationToken
            from sqlalchemy import update

            token_hash = hashlib.sha256(elevation_token.encode()).hexdigest()

            # Atomic conditional update: consume token only if still unused and not expired
            now = datetime.now(UTC)
            server_config = getattr(request.app.state, "config", None)
            tolerance = (
                server_config.clock_skew.token_tolerance_seconds
                if server_config and hasattr(server_config, "clock_skew")
                else 60
            )

            # Apply clock skew tolerance to expiry check
            expiry_cutoff = now - timedelta(seconds=tolerance)
            result = db.execute(
                update(ElevationToken)
                .where(
                    ElevationToken.token_hash == token_hash,
                    ElevationToken.user_id == user_info["user_id"],
                    ElevationToken.used.is_(False),
                    ElevationToken.expires_at > expiry_cutoff,
                )
                .values(used=True)
            )
            db.flush()

            if result.rowcount == 0:
                # #442 site 1: this branch used to fall through to a normal MASKED
                # 200 answer. rowcount == 0 means the conditional burn matched no
                # row — the token is unknown, already consumed, or past expiry — so
                # a caller who FAILED elevation got a successful-looking response,
                # indistinguishable on the wire from a real masked read. Fail-closed:
                # refuse. 401, not 403, because the failing thing is the caller's
                # elevation CREDENTIAL, not their authorization — the home vocabulary
                # for this credential is auth_elevation.py, where every such failure
                # is 401 (:136/:144/:153/:256/:262). The 403s in this file (:434/
                # :459/:492) are the token-REQUIRED and role denies, a different
                # condition from a token that FAILED. No core.get call at all here,
                # so neither plaintext nor a masked value escapes, and the burn
                # commit never happens (get_db rolls back on the raise).
                logger.warning(
                    "Elevation refused — token invalid, expired, or already used (key=%s, user_id=%s)",
                    key,
                    user_info["user_id"],
                )
                # #602 refusal half, second arm: the elevation CREDENTIAL failed, so no value moved. The row
                # names the caller and the key; the token itself and its hash are exactly what it may not carry.
                # Nothing else is pending in this transaction (the conditional burn matched 0 rows), so this
                # commit lands the audit row alone and cannot commit a half-consumed token.
                _record_unmask_refused(db, user_info, key, "elevation_token_invalid")
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Elevation token is invalid, expired, or already used",
                )

            # Token consumed atomically — now fetch plaintext
            try:
                value = core.get(
                    secret_key=key,
                    caller=Caller.HUMAN,
                    unmask=True,
                    user_id=user_id,
                    role_names=role_names,
                )
                # #602 AC1 shape (a): the disclosure itself is an audit event,
                # as the README's zero-trust parenthetical promises ("every
                # disclosure is an audit event"). Added AFTER core.get returns
                # and BEFORE the commit, so the row rides the burn's own
                # transaction: a value the caller never received is never
                # recorded (any raise here unwinds the row with the burn), and
                # a real disclosure cannot lose its row. PRIVACY BOUNDARY: the
                # auditor learns WHICH key left the server, WHO took it and
                # WHEN — nothing about the VALUE is ever written here: no
                # plaintext, no token, no token hash (pinned by
                # tests/test_unmask_disclosure_audit_602.py).
                audit_lifecycle(
                    db,
                    VALUE_DISCLOSED,
                    user_id,  # the local already resolved above; not a new index site
                    {
                        "outcome": "disclosed",
                        "secret_key": key,
                        "endpoint": "/api/v1/secrets/{key}",
                        "session_id": user_info.get("session_id"),
                    },
                )
                db.commit()
                return SecretGetResponse(key=key, value=value, masked=False)
            except HTTPException:
                raise
            except CoreAccessError as e:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=str(e),
                )
            except RateLimitExceededError as e:
                raise lockout_http_exception(e)
            except Exception:
                logger.exception("Secret retrieval failed (elevated)")
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Secret retrieval failed",
                )

        except HTTPException:
            raise
        except RateLimitExceededError as e:
            raise lockout_http_exception(e)
        except Exception:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Elevation token validation failed",
            )

    try:
        value = core.get(
            secret_key=key,
            caller=Caller.HUMAN,
            unmask=False,
            user_id=user_id,
            role_names=role_names,
        )
    except CoreAccessError as e:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(e),
        )
    except RateLimitExceededError as e:
        raise lockout_http_exception(e)
    except Exception:
        logger.exception("Secret retrieval failed")
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Secret retrieval failed",
        )

    return SecretGetResponse(key=key, value=value, masked=True)


@router.get(
    "/secrets",
    response_model=SecretListResponse,
)
async def secrets_list(
    request: Request,
    prefix: str | None = None,
    executor: str | None = None,
    purpose: str | None = None,
    username: str | None = None,
    user_info: dict = Depends(require_role("read")),
    db: Session = Depends(get_db),
) -> SecretListResponse:
    """List secrets visible to the caller, optionally filtered by prefix/metadata.

    Visibility is enforced in core.list (single enforcement point): a secret
    is listed iff one of the caller's roles is in its scope OR the caller
    created it. Scoped-out secrets are indistinguishable from nonexistent
    ones. Executor (mTLS) callers carry no user_id — trusted injection plane,
    they see all secrets (they already receive plaintext at execute time).

    Metadata filters:
      ?executor=web-server-3    -> secrets tagged for that executor
      ?purpose=ssh_login         -> secrets used for SSH login
      ?username=bot              -> secrets associated with username 'bot'

    Combinable: ?executor=web-server-3&purpose=ssh_login
    """
    core = getattr(request.app.state, "core", None)
    if core is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Core not initialized",
        )

    user_id = user_info.get("user_id")
    role_names: list[str] | None = None
    if user_id is not None:
        from core.iam.role_manager import RoleManager

        rm = RoleManager(db)
        role_names = [m.role.name for m in rm.get_user_roles(user_id)]

    records = core.list(
        prefix=prefix,
        role_names=role_names,
        user_id=user_id,
        executor=executor,
        purpose=purpose,
        username=username,
    )

    secrets = []
    for r in records:
        secret_dict = {
            "id": int(r.id),
            "key": r.key,
            "key_version_id": r.key_version_id,
            "created_by": r.created_by,
            "created_at": r.created_at.isoformat() if r.created_at else None,
            "role_names": r.role_names,
        }
        secret_dict["metadata"] = r.meta if r.meta is not None else {}
        secrets.append(secret_dict)

    return SecretListResponse(secrets=secrets)


@router.delete(
    "/secrets/{key}",
    response_model=SecretDeleteResponse,
    status_code=status.HTTP_200_OK,
)
async def secrets_delete(
    key: Annotated[
        str, ApiPath(pattern=SECRET_KEY_PATTERN, max_length=128, description="Secret key (validated, #354)")
    ],
    request: Request,
    user_info: dict = Depends(require_role("read-write")),
    db: Session = Depends(get_db),
) -> SecretDeleteResponse:
    """Delete a secret.

    Only the creator may delete a secret. Read-write permission
    is required to reach this endpoint, but deletion is gated by
    ownership in core.delete().
    """
    # #449 AC2 — UNREACHABLE-AT-TIP, guard retained as defense-in-depth
    # (require_role("read-write") gate; site here: :705).
    require_user_identity(user_info)
    core = getattr(request.app.state, "core", None)
    if core is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Core not initialized",
        )

    # Read the row's own id BEFORE the delete, because core.delete answers with a
    # bool and the row is gone by the time it returns — and an audit row that
    # cannot name which id left is the thing R-2909 item 4 is about. The
    # predicate is core.delete's own (key AND created_by), so this read resolves
    # exactly the row the delete is about to take or refuse: a key the caller
    # neither owns nor may see stays 404-indistinguishable from nonexistent, and
    # an unreadable row still gets the same answer it got a moment ago.
    from core.iam.models import Secret

    prior_id = (
        db.query(Secret.id)
        .filter(Secret.key == key, Secret.created_by == user_info["user_id"])
        .order_by(Secret.id)
        .scalar()
    )

    deleted = core.delete(
        key=key,
        user_id=user_info["user_id"],
    )
    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Secret '{key}' not found or not owned by you",
        )

    # R-2909 item 4: the delete names itself in the audit log after the row is
    # really gone — a refused or failed delete writes nothing, so the log never
    # records a destruction that did not happen. Value-free: id, key, actor,
    # time. `prior_id` is None only where the row had no id to read (a race
    # against a concurrent delete of the same key); the row still records the
    # delete, and the absent id is honest rather than guessed.
    record_secret_lifecycle(
        request,
        STORE_DELETED,
        user_info["user_id"],
        {
            "outcome": "deleted",
            "secret_id": prior_id,
            "secret_key": key,
            "endpoint": "/api/v1/secrets/{key}",
        },
    )

    return SecretDeleteResponse(deleted=deleted, key=key)


@router.patch(
    "/secrets/{key}/metadata",
    response_model=SecretCreateResponse,
    status_code=status.HTTP_200_OK,
)
async def update_secret_metadata(
    key: Annotated[
        str, ApiPath(pattern=SECRET_KEY_PATTERN, max_length=128, description="Secret key (validated, #354)")
    ],
    req: SecretUpdateRequest,
    request: Request,
    user_info: dict = Depends(require_role("read-write")),
) -> SecretCreateResponse:
    """Update only the metadata for a secret. Does not touch the value.

    Merge semantics: existing fields are preserved, new fields overwrite/add.
    """
    # #449 AC2 — UNREACHABLE-AT-TIP, guard retained as defense-in-depth
    # (require_role("read-write") gate; sites here: :767, :773, :796).
    require_user_identity(user_info)
    if not req.metadata:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Metadata field is required",
        )

    core = getattr(request.app.state, "core", None)
    if core is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Core not initialized",
        )

    backend = getattr(request.app.state, "backend", None)
    if backend is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Backend not initialized",
        )

    db = backend.get_session()
    try:
        # Visibility enforcement FIRST (sec-auth-elevation-authz-hardening #5,
        # interlock 3): route through the core single enforcement point
        # (_resolve_secret_in: visible iff caller-role in scope OR creator) so
        # a scoped-out secret is 404-INDISTINGUISHABLE from a nonexistent one
        # and the metadata writer below is NEVER touched — no existence leak,
        # no mutation. Pre-fix this route queried bare Secret.key: any
        # read-write member could rewrite metadata on ANY secret (IDOR).
        from core.engine.core import CoreAccessError
        from core.iam.models import Secret
        from core.iam.role_manager import RoleManager

        rm = RoleManager(db)
        caller_roles = [m.role.name for m in rm.get_user_roles(user_info["user_id"])]
        try:
            core.get(
                secret_key=key,
                caller="human",
                unmask=False,
                user_id=user_info["user_id"],
                role_names=caller_roles,
            )
        except CoreAccessError:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Secret not found",
            ) from None
        except RateLimitExceededError as e:
            raise lockout_http_exception(e)

        # Caller-scoping on the WRITER as well (secret-session-authorization-scoping
        # #440, gate 1): `key` alone is not an owner-unique name —
        # uq_secrets_key_created_by lets two users hold the SAME key in different
        # rows — so a bare key lookup here can resolve a DIFFERENT owner's row than
        # the visibility check above just validated, and the merge below would
        # overwrite that row's metadata. Pin the write to the caller's own row: a
        # key the caller does not own stays 404-indistinguishable from a
        # nonexistent one, the same no-existence-leak convention the visibility
        # check uses. This is a tightening: a role-scoped non-creator can still
        # READ a secret in its scope, but metadata edits stay with the owner, which
        # is what the delete path in this file already does (core.delete is
        # ownership-gated).
        secret = db.query(Secret).filter(Secret.key == key, Secret.created_by == user_info["user_id"]).first()
        if secret is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Secret not found")

        # Merge: existing fields preserved, new fields overwrite
        existing_meta = secret.meta or {}
        new_meta = req.metadata.model_dump(exclude_none=True) if req.metadata else {}
        # Enforce-before-mutate (same ordering principle as the IDOR fix above):
        # a rejected usage template must not touch the row.
        meta_warnings = _validate_shape_metadata(new_meta)
        merged_meta = {**existing_meta, **new_meta}

        secret.meta = merged_meta
        # R-2909 item 4: the metadata write is the one door in this file that
        # owns its transaction, so the row rides it exactly as the ruled posture
        # asks (same transaction, complete-or-nothing): a metadata merge that
        # dies on the commit loses its audit row and its change together, and a
        # landed change cannot lose its row. Names only — the changed FIELD
        # names, never their values (same table discipline as ROLE_UPDATED at
        # routes/roles.py:301). Field names are already visible to any caller who
        # can list the secret, so the row adds no exposure the response lacks.
        audit_lifecycle(
            db,
            STORE_METADATA_UPDATED,
            user_info["user_id"],
            {
                "outcome": "updated",
                "secret_id": int(secret.id),
                "secret_key": secret.key,
                "changed_fields": sorted(new_meta),
                "endpoint": "/api/v1/secrets/{key}/metadata",
            },
        )
        db.commit()

        return SecretCreateResponse(
            id=int(secret.id),
            key=secret.key,
            role_names=[r.role.name for r in secret.roles] if secret.roles else [],
            metadata=merged_meta,
            metadata_warnings=meta_warnings,
        )
    finally:
        db.close()


@router.post(
    "/sessions/{session_id}/secrets/revoke",
    response_model=RevokeSecretsResponse,
    status_code=status.HTTP_200_OK,
)
async def revoke_session_secrets(
    session_id: str,
    req: RevokeSecretsRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> RevokeSecretsResponse:
    """Revoke the session's wrapped secrets NOW (ticket #411, ruled shape (b)).

    Deletes the session's ``execution_session_secrets`` rows for the requested
    secret ids, so the wrapped values stop resolving at call time: the execute
    relay (routes/executors.py, ``SessionSecret.session_id == session.id``) and
    the stage-2 filter reader (routes/filter.py, same predicate) both see zero
    bindings after a revoke — revoked-then-fetched fails closed. DELETE (not a
    zeroing UPDATE): ``wrapped_value`` is NOT NULL, so a blank row would still
    resolve to an empty-but-present value on every fetch path; row removal is
    exactly the semantics the readers already honor for the maintenance TTL
    purge (maintenance.py deletes the same rows), so this endpoint simply makes
    the purge happen on the revoke call instead of at ``expires_at``.

    The maintenance TTL purge stays as the backstop: a second revoke, or a
    revoke after the purge already ran, deletes zero rows and answers honestly
    (``count=0``). Rows of OTHER sessions are untouched — the predicate is
    scoped to this ``session_id`` AND the requested secret ids, and the session
    itself must be bound to the calling executor (#440: a revoke for another
    executor's session is a 403, not a delete).

    Called automatically by the executor after command execution completes.
    Uses mTLS auth (executor identity), not bearer token auth.

    Args:
        session_id: The executor session ID.
        req: List of secret IDs to revoke.
        request: The FastAPI request (mTLS cert info).

    Returns:
        Confirmation of revocation with the count of rows actually removed.
    """
    from core.iam.models import AuditEvent, ExecutionSession, SessionSecret

    # Verify caller is executor (mTLS)
    caller = getattr(request.state, "auth_user", {})
    if caller.get("caller") != "executor":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Executor mTLS authentication required",
        )

    # Caller-BINDING check before the DELETE (secret-session-authorization-scoping
    # #440, gate 2): the caller CLASS check above says "an executor" — it does not
    # say WHICH executor. execution_sessions.executor_id names the executor the
    # session was routed to, so a revoke for someone else's session was accepted
    # and its bound secrets deleted. Mismatch -> 403, no rows touched, no audit
    # rows written for a request that was never authorized to make them.
    #
    # A MISSING session row is not a mismatch: the TTL purge deletes the parent row
    # and its bindings together (maintenance.cleanup_expired_execution_sessions),
    # and execution_session_secrets.session_id carries a FK to that parent, so a
    # row with no parent has nothing left to revoke. That case keeps the honest
    # 200 / count=0 answer pinned by the #411 idempotency + post-purge cells (the
    # daemon's orphan-dir reaper calls this endpoint for vanished sessions too).
    exec_session = db.query(ExecutionSession).filter(ExecutionSession.id == session_id).first()
    caller_executor_id = caller.get("executor_id")
    if exec_session is not None and exec_session.executor_id != caller_executor_id:
        logger.warning(
            "Revoke called by executor %s for session %s bound to executor %s — refusing",
            caller_executor_id,
            session_id,
            exec_session.executor_id,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Session belongs to another executor",
        )

    # Normalize ids for the DB predicate: SessionSecret.secret_id is Integer,
    # the wire carries strings (executor str()-casts; the daemon orphan reaper
    # sends dir filenames). Non-numeric ids cannot match a row — skip them for
    # the DELETE but they stay in the audit trail (audit writes unchanged).
    numeric_ids = []
    for secret_id in req.secret_ids:
        try:
            numeric_ids.append(int(secret_id))
        except ValueError:
            continue

    rows_revoked = 0
    if numeric_ids:
        rows_revoked = (
            db.query(SessionSecret)
            .filter(SessionSecret.session_id == session_id, SessionSecret.secret_id.in_(numeric_ids))
            .delete(synchronize_session=False)
        )

    # Log audit event for each revoked secret
    for secret_id in req.secret_ids:
        audit_event = AuditEvent(
            event_type="credential_revoked",
            user_id=caller.get("executor_id"),
            fields={
                "session_id": session_id,
                "secret_id": secret_id,
            },
            timestamp=datetime.now(UTC),
        )
        db.add(audit_event)

    db.commit()
    logger.info(
        "Revoked %d secret credentials for session %s (%d requested)",
        rows_revoked,
        session_id,
        len(req.secret_ids),
    )

    return RevokeSecretsResponse(
        revoked=True,
        count=rows_revoked,
        session_id=session_id,
    )


@router.get(
    "/key-versions/active",
    response_model=ActiveKeyVersionResponse,
)
async def get_active_key_version(
    user_info: dict = Depends(require_role("read")),
    db: Session = Depends(get_db),
) -> ActiveKeyVersionResponse:
    """Return the currently active key version ID.

    Used by the frontend to validate key_version_id before
    encrypting secrets. Now protected by read-level auth.
    """
    from core.iam.models import KeyVersion

    active_version = db.query(KeyVersion).filter(KeyVersion.active.is_(True)).first()
    if active_version is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="No active key version configured",
        )
    return ActiveKeyVersionResponse(
        key_version_id=active_version.version_label,
        created_at=active_version.created_at.isoformat() if active_version.created_at else "",
    )
