# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Executor registration and certificate management endpoints.

Handles executor CSR submission, certificate signing, and revocation
list polling for mTLS-based executor authentication.
"""

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import os
import re
import socket
import ssl
import subprocess  # nosec B404 — CRL capath bootstrap uses `openssl rehash`; same system-tool seam as utils/disk_encryption.py
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import httpx2
from core.iam.agent_session_cap import AgentSessionCapError, read_agent_session_cap
from core.iam.models import (
    Agent,
    AgentCredential,
    AuditEvent,
    CommandPolicy,
    Executor,
    ExecutorCert,
    ExecutorEnrollmentToken,
    User,
)
from core.iam.models import (
    Session as IamSession,
)
from core.iam.token_hash import hash_token
from core.utils.algorithm_policy import family_refusal_sentence, is_accepted_key_family
from core.utils.cert_serial import canonical_serial, serial_match_clause, serial_match_key, serials_equal
from core.utils.entropy import get_secure_token
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import Response
from pydantic import BaseModel, Field, ValidationError, field_validator
from sqlalchemy import text
from sqlalchemy.orm import Session
from venya_contract import ASKPASS_HELPER_PATH, RelayEnvVar, RelayRequest, RelayResponse, RelaySecret
from venya_contract.relay import bound_secret_paths, render_command

from .. import metrics, revocation_snapshot
from ..ca import (
    CRL_CEILING_EXCEEDED_DETAIL,
    MAX_CRL_ENTRIES,
    CAManager,
    CRLPopulationExceedsCeiling,
    accepted_csr_curve_names,
    csr_curve_hint,
)
from ..dependencies import get_db, require_role, require_user_identity
from ..middleware.auth import (
    _executor_ca_certs,
    _extract_identity_from_cert,
    _forwarded_client_cert,
    _verify_forwarded_cert,
)
from ..rate_limit import rate_limit_registration
from ..revocation import executor_revocation_state
from ..revocation_offload import liveness_session_factory, run_off_loop
from ..revocation_read import (
    REVOCATION_UNAVAILABLE_DETAIL,
    RevocationReadUnavailable,
    bounded_read,
    for_site,
)
from ..utils.executor_id import EXECUTOR_ID_PATTERN
from ..utils.time import effective_expiry_check_time, is_expired
from .secrets import wrap_with_sentinel

# --- Env-shape gating (ticket secret-shape-env-injection) -------------------
# First release carrying relay `env` support. An executor reporting an older
# version — or NULL (a pre-version-reporting daemon, a distinct honest signal)
# — must NOT receive the new wire fields: old daemons validate extra="forbid"
# and would answer a mysterious 502, so the server refuses first with an
# actionable upgrade error (fail-loudly rule).
_ENV_SHAPE_MIN_VERSION = (0, 1, 0, "a", 13)

# The CRL served-population ceiling (ticket crl-cap-etag-divergence #337) lives in one place now:
# `ca.MAX_CRL_ENTRIES` (iid 876). This module re-exports it rather than restating a number, so the
# endpoint and the CA's own `generate_crl` default cannot drift apart. The endpoint fetches the newest
# N revocations for the body AND computes the conditional-GET ETag over exactly those N serials, so
# cache and bytes describe the same population; anything beyond trips the fail-loud signal.


_PRE_CANONICAL = {"alpha": "a", "beta": "b", "c": "rc", "pre": "rc"}


def _version_tuple(reported: str | None) -> tuple | None:
    """Parse a heartbeat-reported PEP 440 version into a comparable tuple.

    ``X.Y.Z`` optionally followed by a prerelease tag (``a13``/``alpha13``/
    ``b1``/``beta1``/``rc2``) → ``(X, Y, Z, pre_kind, pre_n)``; spelled-out
    tags are canonicalized to PEP 440 short forms FIRST (ticket #324: pyproject
    ships ``0.1.0alphaNN``, and a raw ``alpha`` pre_kind compared
    lexicographically sorts above every single-letter tag, so ``alpha2``
    wrongly passed the ``a13`` gate). Final releases get pre_kind ``"z"`` so
    they sort after every prerelease tag. Unparseable or None → None (callers
    fail closed — never send new wire fields to an executor of unknown age).
    """
    if not reported:
        return None
    # #922 #17: fullmatch, not match-with-$ — the $ anchor matches before a trailing
    # newline; the input is strip()ped above, so the anchor is dead at this face
    # today, and fullmatch pins the contract structurally so a future caller cannot
    # hand it a trailing-newline group. The cli copy carries the same pin.
    m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)(?:([a-z]+)(\d+))?", reported.strip())
    if not m:
        return None
    pre_kind = m.group(4)
    pre_kind = _PRE_CANONICAL.get(pre_kind, pre_kind) if pre_kind else "z"
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), pre_kind, int(m.group(5) or 0))


logger = logging.getLogger("venya.server")


def validate_csr_key_strength(csr: x509.CertificateSigningRequest) -> None:
    """Validate that the CSR's public key meets minimum strength requirements.

    The accepted curves come from ``server.ca.accepted_csr_curve_names`` — the
    SAME list the signer enforces in ``CAManager.sign_csr`` (#503 option A), so
    the promise this endpoint makes and the vault's behaviour cannot drift.

    Args:
        csr: The parsed Certificate Signing Request.

    Raises:
        ValueError: If the key type or strength is insufficient.
    """
    public_key = csr.public_key()

    if not is_accepted_key_family(public_key):
        raise ValueError(f"Unsupported key type: {type(public_key).__name__}. {csr_curve_hint()}")

    curve_name = public_key.curve.name
    if curve_name not in accepted_csr_curve_names():
        raise ValueError(f"Weak or unsupported curve: {curve_name}. {csr_curve_hint()}")


router = APIRouter()


# --- Request/Response models ---


class ExecutorRegisterRequest(BaseModel):
    """Request body for executor registration."""

    model_config = {"extra": "forbid"}  # #357 sweep: silent-drop dies here (repo-wide extra=forbid ruling)

    executor_id: str = Field(
        ...,
        description="Unique executor identifier (lowercase alphanumeric + hyphens)",
        pattern=EXECUTOR_ID_PATTERN,
        min_length=2,
        max_length=64,
    )
    csr_pem: str = Field(..., description="PEM-encoded Certificate Signing Request", max_length=2048)
    enrollment_token: str | None = None
    hostname: str | None = Field(
        default=None,
        max_length=253,
        description=(
            "Accepted for backward compatibility but NOT used for the stored dial address. "
            "The server always records executor_id as the hostname, because the mTLS dial "
            "verifies the peer cert (whose SAN is forced to executor_id) against that address."
        ),
    )


class CommandPolicyPayload(BaseModel):
    """Core-side command policy propagated to executors.

    ADDITIVE wire field on the registration + heartbeat responses (ticket
    command-policy-no-server-executor-propagation, ruling (a)
    2026-09-26): old daemons ignore it, old servers never send it (daemons
    keep their toml-built policy). Semantics mirror the executor's local
    build_command_policy: the preset drives trusted_paths (balanced ->
    DEFAULT_TRUSTED_PATHS; strict -> allowlist; permissive -> no path
    check); dangerous_patterns null -> the executor's built-in default set,
    a list REPLACES it — the same authority the local toml already has,
    admin-gated at the write route.
    """

    preset: str
    allowed_commands: list[str] = Field(default_factory=list)
    dangerous_patterns: list[str] | None = None
    updated_at: str = Field(description="ISO timestamp — daemon-side change detection")


#: #921 E2: the default policy row changes only on admin writes, but every
#: heartbeat (30s per executor) and every register re-queried and re-parsed it.
#: A short process cache keeps that hot path off the DB; the admin write path
#: (``routes/admin.py::admin_set_command_policy``) invalidates it, so the TTL
#: is the backstop for a writer outside this process, not the propagation
#: mechanism. A racing recompute is benign: the read is idempotent and the
#: last monotonic stamp wins.
_POLICY_CACHE_TTL_SECONDS = 30.0
_policy_cache: tuple[float, CommandPolicyPayload | None] | None = None


def invalidate_default_command_policy_cache() -> None:
    """Drop the cached default-policy payload — call after any write to the row."""
    global _policy_cache
    _policy_cache = None


def _default_command_policy_payload(db: Session) -> CommandPolicyPayload | None:
    """The 'default' policy row as a wire payload, or None (unset/corrupt).

    Fail-soft by design: a corrupt row must never poison registration or
    heartbeats — the daemon keeps its current policy and the parse failure
    is logged loudly here. Cached for ``_POLICY_CACHE_TTL_SECONDS`` (#921 E2);
    a test that mutates the row WITHOUT going through the admin write path
    must reset the cache (``invalidate_default_command_policy_cache``).
    """
    global _policy_cache
    now = time.monotonic()
    if _policy_cache is not None and now - _policy_cache[0] < _POLICY_CACHE_TTL_SECONDS:
        return _policy_cache[1]
    row = db.query(CommandPolicy).filter(CommandPolicy.policy_name == "default").first()
    if row is None:
        _policy_cache = (now, None)
        return None
    try:
        allowed = json.loads(row.allowed_commands) if row.allowed_commands else []
        patterns = json.loads(row.dangerous_patterns) if row.dangerous_patterns else None
        if not isinstance(allowed, list) or not all(isinstance(a, str) for a in allowed):
            raise ValueError("allowed_commands must be a list of strings")
        if patterns is not None and (not isinstance(patterns, list) or not all(isinstance(p, str) for p in patterns)):
            raise ValueError("dangerous_patterns must be a list of strings or null")
    except (ValueError, TypeError) as e:
        logger.error(
            "Default command policy row is corrupt (%s) — NOT propagating; "
            "re-set it via `venya admin set-command-policy`",
            e,
        )
        _policy_cache = (now, None)
        return None
    payload = CommandPolicyPayload(
        preset=row.preset,
        allowed_commands=allowed,
        dangerous_patterns=patterns,
        updated_at=row.updated_at.isoformat() if row.updated_at else "",
    )
    _policy_cache = (now, payload)
    return payload


class ExecutorRegisterResponse(BaseModel):
    """Response for successful executor registration."""

    executor_id: str
    cert_pem: str
    ca_cert_pem: str
    serial_number: str
    not_after: str
    command_policy: CommandPolicyPayload | None = Field(
        default=None,
        description=(
            "ADDITIVE (ticket command-policy-no-server-executor-propagation): the core's "
            "'default' command policy, or null when unset. Old daemons ignore it."
        ),
    )


class RevocationListResponse(BaseModel):
    """Response for revocation list polling."""

    revoked_serials: list[str] = Field(default_factory=list, description="List of revoked certificate serial numbers")
    revoked_identities: list[str] = Field(
        default_factory=list,
        description=(
            "Executor IDs whose IDENTITY is revoked (terminal) — matches any serial. "
            "Additive field (executor-revocation-by-identity); older daemons ignore it."
        ),
    )
    revoked_relay_serials: list[str] = Field(
        default_factory=list,
        description=(
            "Serials of REVOKED core relay client credentials — the credential the CORE "
            "presents when it dials an executor at :8443 (#597). Additive field: older "
            "daemons ignore it. Distinct from revoked_serials on purpose — that list "
            "names EXECUTOR credentials, this one names the peer an executor would match "
            "its incoming client certificate against. Merging them would let an executor "
            "serial refuse a core credential that shared its spelling."
        ),
    )


class HeartbeatRequest(BaseModel):
    """Request body for heartbeat ping."""

    model_config = {"extra": "forbid"}  # #357 sweep: silent-drop dies here (repo-wide extra=forbid ruling)

    executor_id: str = Field(
        ...,
        description="Executor identifier",
        pattern=EXECUTOR_ID_PATTERN,
        min_length=2,
        max_length=64,
    )
    cert_fingerprint: str = Field(default="", description="Certificate fingerprint")
    version: str = Field(
        default="",
        max_length=64,
        description=(
            "Executor dist version (ADDITIVE field, wire-compatible: missing or "
            "empty leaves the stored column untouched — pre-version daemons "
            "keep NULL, meaning 'has not reported yet')"
        ),
    )


class HeartbeatResponse(BaseModel):
    """Response for heartbeat ping."""

    revoked: bool = Field(default=False, description="Whether this executor has been revoked")
    new_cert_required: bool = Field(default=False, description="Whether a certificate rotation is needed")
    command_policy: CommandPolicyPayload | None = Field(
        default=None,
        description=(
            "ADDITIVE (ticket command-policy-no-server-executor-propagation): the core's "
            "'default' command policy, or null when unset/corrupt — the daemon keeps its "
            "current policy on null. Old daemons ignore the field."
        ),
    )


class ExecutorInfo(BaseModel):
    """Executor status information."""

    id: str
    hostname: str
    online: bool
    last_heartbeat: datetime | None
    enrolled_at: datetime | None
    status: str
    version: str | None = None

    model_config = {"from_attributes": True}


class ExecutorsListResponse(BaseModel):
    """Response for executor list."""

    executors: list[ExecutorInfo]


# --- Execution session models ---


class SessionCreateRequest(BaseModel):
    """Request body for creating an execution session."""

    model_config = {"extra": "forbid"}  # #357 sweep: silent-drop dies here (repo-wide extra=forbid ruling)

    executor_id: str = Field(
        ...,
        description="Target executor ID",
        pattern=EXECUTOR_ID_PATTERN,
        min_length=2,
        max_length=64,
    )
    secret_keys: list[str] = Field(
        default_factory=list,
        max_length=32,
        description="Secret keys to resolve, wrap, and inject (server-side; bounded at 32)",
    )


class SessionCreateResponse(BaseModel):
    """Response for execution session creation."""

    session_id: str
    executor_id: str
    created_at: str
    expires_at: str


class SessionStatusResponse(BaseModel):
    """The #723 status answer: stage and liveness only.

    The response carries the stored outcome and nothing else — no stdout, no
    stderr, no ``command``/``command_argv`` text. The session row stores those
    beside the outcome columns, and a status read that returned them would be
    a second disclosure door for bytes the execute response masks (#715's
    territory); the sibling row's ruling (R-2632: "stage and liveness only")
    binds this row too. ``exit_code`` is set only for ``ran`` — it is the
    stored result, not content.
    """

    session_id: str
    #: "ran" | "did_not_run" | "still_running" — the three answers, and the
    #: fourth refusal (unknown / not-yours → 404) is a status, not a field.
    status: str
    exit_code: int | None = None
    detail: str


class ExecuteRequest(BaseModel):
    """Request body for executing a command on an executor.

    This is the CLIENT -> SERVER inbound model (the FastAPI request body), a
    distinct contract from the server -> executor relay wire. It stays local by
    ruling (refactor-2): the relay wire shape lives in ``venya_contract`` and
    additionally carries the ``secrets`` list the server loads from the session.

    ``command`` is the argv ``list[str]`` (ticket execution-command-wire-unstructured-
    string #322, ruling Q1=A1) — it relays onward as the structured list; audit
    stores the ruled argv rendering (``render_command``) plus the true argv list.
    """

    model_config = {"extra": "forbid"}  # #357 sweep: silent-drop dies here (repo-wide extra=forbid ruling)

    session_id: str = Field(..., description="Execution session ID")
    command: list[str] = Field(..., description="Command as an argv list")

    @field_validator("command")
    @classmethod
    def _command_strict_utf8(cls, v: list[str]) -> list[str]:
        """Reject argv elements that are not strict-UTF-8 encodable (ticket
        argv-surrogate-executes-then-crashes-audit-write #334, posture B):
        a lone surrogate (e.g. ``\\ud800``) survives JSON round-trips as a
        Python str, executes, and THEN dies on the completion audit write —
        side effects kept, record lost. Denied at request validation instead:
        FastAPI answers 422 before the handler runs, so no session state
        moves and no relay dials. The error names the offending index only —
        argv can carry user-sensitive text, the value is never echoed.
        Posture: deny on ambiguity (fail-closed mandate); byte-faithful
        handling is ticketed for post-beta (#335)."""
        for i, elem in enumerate(v):
            try:
                elem.encode("utf-8")
            except UnicodeEncodeError:
                raise ValueError(
                    f"argv element {i} is not valid strict UTF-8 (a lone surrogate cannot "
                    "be executed faithfully or audited losslessly) — command rejected"
                )
        return v


# The relay response shape (executor -> server, and server -> client) is owned by
# venya_contract.RelayResponse — the previous local ExecuteResponse was a duplicate
# copy of that field set and is removed (refactor-2: no local re-declaration).


# --- Helpers ---


def _get_ca_manager(request: Request) -> CAManager:
    """Get the CA manager from app state."""
    ca_manager = getattr(request.app.state, "ca_manager", None)
    if ca_manager is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="CA not initialized",
        )
    return ca_manager


def _claim_execution_session(db: Session, session_id: str, now: datetime) -> int:
    """Atomically consume an execution session BEFORE the relay (#513).

    Check-and-mark in ONE conditional UPDATE: the row is matched on ``id`` AND
    ``completed_at IS NULL``, and the SAME statement stamps ``completed_at``.
    Two concurrent submissions cannot both relay: under PostgreSQL READ
    COMMITTED the loser's UPDATE blocks on the winner's row lock, then
    re-evaluates its WHERE against the committed row (marker set) and matches
    0 rows.

    The claim rides the request transaction: the row lock is held across the
    relay (bounded by the 300 s client timeout), and a FAILED relay — any
    raise unwound by get_db's rollback — releases the marker so the operator
    can retry the same session (the #407 retry posture). This replaces the
    pre-#513 contract in which the marker was written only post-hoc by
    ``_mark_execution_session_completed`` — there, a vanished row was a
    silent no-op and an EXECUTED session stayed replayable for the rest of
    its TTL. Post-#513, vanishing before the relay decision is a loud refusal
    (the claim's 0-row case), and ``_mark_execution_session_completed``
    remains as the post-relay result writer with its vanished-row tolerance
    for the result fields.

    Returns the affected row count: exactly 1 means THIS call claimed the
    session and may relay.
    """
    from core.iam.models import ExecutionSession
    from sqlalchemy import update

    return db.execute(
        update(ExecutionSession)
        .where(
            ExecutionSession.id == session_id,
            ExecutionSession.completed_at.is_(None),
        )
        .values(completed_at=now)
        .execution_options(synchronize_session=False)
    ).rowcount


def _mark_execution_session_completed(
    db: Session,
    session_id: str,
    command: str,
    command_argv: list[str] | None,
    completed_at: datetime,
    result: dict,
) -> None:
    """Best-effort post-relay bookkeeping for an execution session.

    Uses a bulk ``UPDATE ... WHERE id=`` rather than mutating the loaded ORM object:
    a bulk UPDATE matching 0 rows is a silent no-op, whereas an ORM flush raises
    ``StaleDataError`` if the row vanished mid-execute — e.g. the
    ``cleanup_expired_execution_sessions`` maintenance pass deleting a session whose
    10-min TTL lapsed during a long relay (ticket execute-stale-session-update-500).
    The command already ran on the executor and the caller returns its result
    regardless; the caller commits the audit event in the same transaction, so the
    command stays audited even when this update no-ops.
    """
    res = db.execute(
        text(
            "UPDATE execution_sessions "
            "SET command = :command, command_argv = :command_argv, completed_at = :completed_at, "
            "exit_code = :exit_code, "
            "stdout = :stdout, stderr = :stderr "
            "WHERE id = :sid"
        ),
        {
            "command": command,
            # JSON column via the repo's raw-write convention (json.dumps +
            # plain str bind; psycopg2 sends it untyped, PG assigns to JSONB).
            "command_argv": json.dumps(command_argv) if command_argv is not None else None,
            "completed_at": completed_at,
            "exit_code": result["exit_code"],
            "stdout": result["stdout"],
            "stderr": result["stderr"],
            "sid": session_id,
        },
    )
    if res.rowcount == 0:
        logger.warning(
            "Execution session %s vanished before post-relay bookkeeping (TTL cleanup "
            "race); command result returned, session update skipped",
            session_id,
        )


def _record_relay_timeout_audit(
    request: Request,
    session_id: str,
    executor_id: str,
    display_command: str,
    user_id: str | None,
    actor_type: str | None,
    actor_agent_id: str | None,
) -> None:
    """Best-effort fail-honest command_executed row when the relay TIMED OUT (ticket #407).

    A 300 s relay raise abandons a request the executor may still be running toward its
    own 3600 s ceiling, and the success-path audit write lives AFTER the response — so
    without this row the run lands with ZERO audit records. The outcome is UNKNOWN here
    (the executor may complete, fail, or still be running), so exit_code/masked_count —
    response-body-only values — are NULL and fields carry the honest tag
    ``outcome: "relay_timeout"``.

    The actor columns ride the caller's resolved principal (625): a human-session act that
    timed out stamps 'human' like every other row built from that plane, an agent act
    stamps 'agent' + its handle, so the fail-honest rows never collide with pre-stamp
    legacy NULLs either.

    Own standalone best-effort transaction (the record_login_failure idiom — commit in
    its own session, swallow+log any failure): the request's get_db session ROLLS BACK
    when the 503 unwinds, so an add on that session would be erased, and an audit-write
    failure must never mask the 503 the operator sees.
    """
    backend = getattr(request.app.state, "backend", None)
    if backend is None:
        return
    db = backend.get_session()
    try:
        db.add(
            AuditEvent(
                event_type="command_executed",
                user_id=user_id,
                actor_type=actor_type,
                actor_agent_id=actor_agent_id,
                fields={
                    "session_id": session_id,
                    "executor_id": executor_id,
                    "command": display_command,
                    "outcome": "relay_timeout",
                    "exit_code": None,
                    "masked_count": None,
                },
                timestamp=datetime.now(UTC),
            )
        )
        db.commit()
    except Exception:
        db.rollback()
        logger.exception("Relay-timeout audit write failed for session %s on executor %s", session_id, executor_id)
    finally:
        db.close()


def _record_relay_transport_audit(
    request: Request,
    session_id: str,
    executor_id: str,
    display_command: str,
    user_id: str | None,
    actor_type: str | None,
    actor_agent_id: str | None,
    transport_error_class: str,
) -> None:
    """Best-effort fail-honest command_executed row when the relay dial failed inside the
    httpx2 TransportError family OUTSIDE the three named arms (#702 AC5a).

    The family arm answers the same classified 503 as its connection-lost sibling, so
    without this row the operator would see the label on the wire and NOTHING on the
    ledger: the criterion this fold carries is that the arm journals what it names.
    Same honest-unknown posture as ``_record_relay_timeout_audit`` (#407): no response
    ever arrived, so exit_code/masked_count — response-body-only values — are NULL and
    fields carry ``outcome: "relay_transport_failure"`` plus the exception's CLASS NAME.
    Value-free by construction: ids, the display command, and the class name only — never
    the exception text, which can carry URL fragments (the #702 redaction bound). The actor
    columns ride the caller's resolved principal, same as the timeout sibling (625): the
    fail-honest rows never collide with pre-stamp legacy NULLs either.

    Own standalone best-effort transaction (the record_login_failure idiom — commit in
    its own session, swallow+log any failure): the request's get_db session ROLLS BACK
    when the 503 unwinds, and an audit-write failure must never mask the 503.
    """
    backend = getattr(request.app.state, "backend", None)
    if backend is None:
        return
    db = backend.get_session()
    try:
        db.add(
            AuditEvent(
                event_type="command_executed",
                user_id=user_id,
                actor_type=actor_type,
                actor_agent_id=actor_agent_id,
                fields={
                    "session_id": session_id,
                    "executor_id": executor_id,
                    "command": display_command,
                    "outcome": "relay_transport_failure",
                    "transport_error": transport_error_class,
                    "exit_code": None,
                    "masked_count": None,
                },
                timestamp=datetime.now(UTC),
            )
        )
        db.commit()
    except Exception:
        db.rollback()
        logger.exception("Relay-transport audit write failed for session %s on executor %s", session_id, executor_id)
    finally:
        db.close()


def _record_relay_refusal_audit(
    request: Request,
    session_id: str,
    executor_id: str,
    auth_user: dict,
    reason: str,
    outcome: str = "refused_executor_credential",
) -> None:
    """Best-effort ledger row for a relay dial the core refuses before admission (#586, #367).

    A silent refusal is invisible to the customer whose premise is the trail, so both
    new 503 arms (no registered certificate / expired certificate) and the past-expiry
    refusal record their own cause here. Same standalone-transaction posture as
    ``_record_relay_timeout_audit`` (#407) and ``_record_rejection_audit`` (#424): the
    request's get_db session rolls back when the HTTPException unwinds, so the write
    uses its own session, and an audit failure is logged, never swallowed into the
    response.

    ``outcome`` names which refusal this was, so a reader of the ledger can tell the
    credential-state arms from the expiry arm without parsing the reason text. It
    defaults to the #586 value, which leaves both existing call sites byte-equivalent.

    Value-free by construction: session id, executor id, the refusal reason, and the
    caller. No command text, no secret keys. The caller dict is passed whole (not an
    indexed ``user_id``) because this refusal is not one of the AC2 guard sites the
    #449 pin counts in ``routes/executors.py`` — reading it here would move that pin's
    cited count without adding any guard.
    """
    backend = getattr(request.app.state, "backend", None)
    if backend is None:
        return
    db = backend.get_session()
    try:
        db.add(
            AuditEvent(
                event_type="command_rejected",
                user_id=auth_user.get("user_id"),
                fields={
                    "session_id": session_id,
                    "executor_id": executor_id,
                    "reason": f"relay refused: {reason}",
                    "outcome": outcome,
                },
                timestamp=datetime.now(UTC),
            )
        )
        db.commit()
    except Exception:
        db.rollback()
        logger.exception("Relay-refusal audit write failed for session %s on executor %s", session_id, executor_id)
    finally:
        db.close()


def _record_rejection_audit(
    request: Request,
    session_id: str,
    executor_id: str,
    display_command: str,
    user_id: str | None,
    reason: str,
) -> None:
    """Best-effort command_rejected row when the relay returns the executor's 422
    CommandRejected lane (ticket injection-rejected-audit #424).

    Every pre-sandbox rejection (structure gate, policy gate) converges on this
    server lane, and nothing else records it on the core ledger: the executor
    emits the event to its local spool, but the forwarder is inert unless
    ``[audit] remote_url`` is configured, so without this row a relayed
    rejection is silent in the audit trail. Same standalone-transaction
    posture as ``_record_relay_timeout_audit`` (#407): the request's get_db
    session rolls back when the 422 unwinds, so the write uses its own session
    and any failure is swallowed + logged — it must never mask the 422 or its
    forwarded reason. Value-free by construction: session/executor ids, the
    display command, and the reason only (both gates run before injection).
    """
    backend = getattr(request.app.state, "backend", None)
    if backend is None:
        return
    db = backend.get_session()
    try:
        db.add(
            AuditEvent(
                event_type="command_rejected",
                user_id=user_id,
                fields={
                    "session_id": session_id,
                    "executor_id": executor_id,
                    "command": display_command,
                    "reason": reason,
                },
                timestamp=datetime.now(UTC),
            )
        )
        db.commit()
    except Exception:
        db.rollback()
        logger.exception("Rejection audit write failed for session %s on executor %s", session_id, executor_id)
    finally:
        db.close()


# --- Endpoints ---


def _build_relay_ssl_context(
    ca_cert_path: str | None,
    mtls_cert: str | None = None,
    mtls_key: str | None = None,
    crl_capath: str | None = None,
) -> ssl.SSLContext:
    """TLS context for the core->executor relay dial — Venya CA anchors ONLY.

    Deliberately NOT ``ssl.create_default_context()`` (#501): that helper calls
    ``load_default_certs()``, which pulls the HOST system CA store into the
    trust set, and ``load_verify_locations()`` ADDS the Venya root to that set
    rather than replacing it. The relay carries wrapped secret material to
    ``https://<executor hostname>:8443/execute``, so with the system store
    loaded a leaf for that hostname issued by ANY public CA would validate the
    destination — the private control plane sharing its trust set with the
    public PKI, and reachable through a name-confused hostname.

    House shape (same posture as ``executor.audit`` and
    ``venya_cli.api_client._build_ssl_context``): a bare ``PROTOCOL_TLS_CLIENT``
    context, which already means ``verify_mode=CERT_REQUIRED`` +
    ``check_hostname=True``, loading ONLY the configured anchor. The two
    verification flags ``create_default_context()`` used to add are set
    explicitly so this fix changes the anchor set and nothing else.

    No-anchor case is a loud failure, never a system-store fallback: the relay
    has no legitimate "trust whatever the host trusts" mode, and a missing
    ``app.state.config`` already maps to 503 through the caller's handler
    (``load_verify_locations`` raises ``TypeError`` when every argument is
    omitted).

    Raises:
        OSError/ssl.SSLError: unreadable or corrupt anchor/client material.
        TypeError: no anchor configured at all.
    """
    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ssl_ctx.verify_flags |= ssl.VERIFY_X509_STRICT | ssl.VERIFY_X509_PARTIAL_CHAIN
    # #501 (measured on the declared target, refs relay-dial floor finding): floor the DIAL at
    # TLSv1.2 in product code, the same posture the executor's listen side sets in
    # ``executor.relay_listener``. A bare client context inherits its floor from whichever
    # OpenSSL the interpreter links, and Ubuntu 26.04's system Python links one that gives
    # none — the guard cell must not ride a library default.
    ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ssl_ctx.load_verify_locations(cafile=ca_cert_path)
    if crl_capath is not None:
        # #586 Slice 1 (ruled 2026-10-13: "if its a stronger connection-time
        # refusal, build it"): consult the CRL at the TLS layer itself, so a revoked
        # executor leaf dies in the handshake, not in application code. LEAF mode, NOT
        # CHAIN — measured at this venue (CPython 3.14.6 / OpenSSL 3.5.7): our one-link
        # chains make CHAIN mode fail closed on every connection without an anchor CRL,
        # and CPython 3.14's stdlib exposes no crlfile= hook, so the hash-named PEM
        # capath prepared by _ensure_dial_crl_store is the only stdlib mechanism.
        # The anchor stays exactly where it was (cafile above); this ADDS a revocation
        # source, it never widens or relaxes one (row AC5).
        ssl_ctx.load_verify_locations(capath=crl_capath)
        ssl_ctx.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
    if mtls_cert and mtls_key:
        ssl_ctx.load_cert_chain(mtls_cert, mtls_key)
    return ssl_ctx


# --- #586 Slice 1: the dial-side revocation list (transport refusal) -----------

_DIAL_CRL_STORE_NAME = "crl-dial"
# X509 verify codes (openssl x509_vfy.h): 3 = unable to get CRL, 12 = CRL has
# expired, 23 = certificate revoked. Only 23 is a revocation ASSERTION; 3 and 12
# are LIST-STATE failures and must never be reported as "revoked" (the #603 lesson:
# do not name a security event that did not happen).
_X509_V_ERR_UNABLE_TO_GET_CRL = 3
_X509_V_ERR_CRL_HAS_EXPIRED = 12
_X509_V_ERR_CERT_REVOKED = 23

#: The ONE refusal sentence for a revocation-plane read that could not be answered. It is
#: defined once in `revocation_read.py` (shared with the bounded-read refusal) and imported by
#: reference here — the shipped name `_STALE_LIST_DETAIL` is kept as the alias every existing
#: cell and daemon arm already reads. Retyping it is the class this ticket has a written law
#: about: a leg that re-flows the sentence lets a revocation-shaped message name an event that
#: never happened.
_STALE_LIST_DETAIL = REVOCATION_UNAVAILABLE_DETAIL


def _ensure_dial_crl_store(request: Request, db: Session) -> str:
    """Prepare the per-dial CRL capath and return its path (#586 Slice 1).

    The ruled posture (2026-10-13, verbatim: "to me it sounds like the only safe
    thing to do is refuse everything until a properly refreshed list arrives."):
    ANY failure to produce a freshly minted list raises — the caller refuses the
    dial with the stale-class 503 and never falls back to a CRL-less context. The
    refusal is at the NEW connection (the dial), never a yank of work already in
    flight (the boundary agreed in full).

    Mechanism: the CRL is minted IN THIS PROCESS (`CAManager.generate_crl`, the same
    capped single-fetch population discipline as the served GET, #337), written
    into a 0700 dir under the state root, and hash-named by `openssl rehash` —
    CPython 3.14's stdlib exposes no crlfile= hook and OpenSSL's hash-dir lookup
    accepts ONLY these names (measured at this venue; a hand-named file is
    silently "unable to get certificate CRL", and a DER copy is silently not
    found — this writes PEM). The dir carries the CRL and nothing else: the
    ANCHOR stays exactly where the builder already loads it (cafile), so the
    store cannot duplicate or widen the trust set — #501's invariant holds even
    under the new capath. rehash runs only when the store is new or the CA anchor
    changed (tracked by fingerprint); steady-state dials just atomically rewrite
    crl.pem and the existing <hash>.r0 link follows the name by path.

    The list lands fresh every dial, so next_update (+1h shipped at ca.py) cannot
    lapse between mint and verify; if the DB read or the mint ever stalls or fails,
    this function raises and the dial refuses — fail-closed by construction.

    shortcut: still reads the shared revocations table on the dial path. What #603 AC1 moved is
    WHERE that read runs — a worker thread, so a held lock costs this dial a refusal instead of the
    core's whole event loop (see ``_dial_crl_store_offloaded``) — and #656 site 1 moved its SHAPE,
    inside the same bounded seam as the bounded GET route (revocation_read.bounded_read via
    CAManager.generate_crl). Moving the staleness DECISION off the lockable DB path entirely remains
    ruled follow-on work (#586 slice-1 follow-on (c), the #603 family); upgrade when that lands.
    """
    ca_manager = _get_ca_manager(request)
    config = getattr(request.app.state, "config", None)
    if config is None:
        raise RuntimeError("no server config — cannot locate the CA dir for the dial CRL store")
    ca_dir = Path(config.ca_dir)
    ca_bytes = (ca_dir / "ca.crt").read_bytes()
    # #656 site 1: the site label travels in the ``for_site`` scope, not as an argument — the seam
    # CAManager.generate_crl opens reads its label from the ContextVar, so a refusal on this path
    # counts as ``dial/crl-mint`` instead of the anonymous plane default. Same reason the matcher
    # takes its label out of band: the shipped parameter lists on this plane are pinned by cells.
    with for_site("dial/crl-mint"):
        crl_der = ca_manager.generate_crl(db)
    if not isinstance(crl_der, bytes) or not crl_der:
        raise RuntimeError("generate_crl returned no bytes — refusing to dial without a real list")

    store = ca_dir.parent / _DIAL_CRL_STORE_NAME
    store.mkdir(mode=0o700, exist_ok=True)

    def _write_atomic(name: str, payload: bytes) -> None:
        tmp = store / f".{name}.tmp"
        tmp.write_bytes(payload)
        os.replace(tmp, store / name)

    _write_atomic(
        "crl.pem",
        x509.load_der_x509_crl(crl_der).public_bytes(serialization.Encoding.PEM),
    )

    fingerprint = hashlib.sha256(ca_bytes).hexdigest()
    marker = store / ".anchor-fingerprint"
    links_exist = any(store.glob("*.r0"))
    if not links_exist or not marker.is_file() or marker.read_text() != fingerprint:
        # (Re)link the dir. openssl rehash removes its own managed symlinks first,
        # so a rotated CA leaves no stale-name CRL behind. check=True: a failed
        # link pass raises, and a raise here refuses the dial (the ruled posture).
        subprocess.run(  # nosec B603 B607 — fixed argv, no shell, constant 'openssl' on PATH; same seam as utils/disk_encryption.py
            ["openssl", "rehash", str(store)],
            check=True,
            capture_output=True,
            timeout=10,
        )
        if not any(store.glob("*.r0")):
            raise RuntimeError("openssl rehash produced no CRL link — the dial would carry no revocation source")
        _write_atomic(".anchor-fingerprint", fingerprint.encode())
    return str(store)


async def _dial_crl_store_offloaded(request: Request, db: Session) -> str:
    """The dial CRL store, minted OFF the event loop when a real backend is present.

    Same body as ``_ensure_dial_crl_store`` (that function is unchanged and still the single
    implementation — a second one would be the split-brain class ``revocation.py`` names). This only
    moves the thread placement, to the shipped ``publish_once`` discipline: the Session is created,
    used and closed inside the worker thread, never the request's.

    Every raise keeps its established arm at the call site (``HTTPException`` re-raised verbatim,
    ``OSError``/``TypeError`` → the established TLS-misconfiguration class, anything else → the
    stale-class 503 that names the LIST and never a revocation). A reserved-pool timeout is one of
    those "anything
    else" cases and is logged by the caller with the same wording, so the bounded-pool trade is
    observable rather than silent. The ``dial/crl-mint`` label is set INSIDE that body and read by the
    seam on the same thread, so it survives the hop and a refusal still counts by site.
    """
    factory = liveness_session_factory(request)
    if factory is None:
        return _ensure_dial_crl_store(request, db)
    return await asyncio.to_thread(
        run_off_loop,
        factory,
        lambda off_db: _ensure_dial_crl_store(request, off_db),
        "execute/dial-crl-store",
    )


def _dial_crl_verdict_for(exc: ssl.SSLError) -> tuple[int, int, str] | None:
    """Classify a dial handshake failure raised by the #586 Slice 1 CRL check.

    Returns (x509_verify_code, http_status, detail) for the two CRL classes, or
    None when the SSLError is some other verification failure (the caller's
    established "mTLS verification failed" arm keeps those verbatim).

    The strings are the point of the function: 23 alone may say "revoked" — it is
    the only code that ASSERTS a revocation. 3 and 12 say the LIST is unavailable
    or expired and must not read as a revocation event, per the #603 lesson and
    the ruled refusal-everything posture.
    """
    code = getattr(exc, "verify_code", 0)
    if code == _X509_V_ERR_CERT_REVOKED:
        return code, 403, "Executor certificate revoked — refused at the TLS dial handshake"
    if code in (_X509_V_ERR_UNABLE_TO_GET_CRL, _X509_V_ERR_CRL_HAS_EXPIRED):
        return code, 503, _STALE_LIST_DETAIL
    return None


def _dial_hostname_resolvable(hostname: str) -> bool:
    """True if hostname resolves locally.

    executor_id is the relay dial address (the client cert SAN is forced to
    it), so an unresolvable id produces an executor that registers and
    heartbeats but can never be called. Check at registration, not first use.
    """
    try:
        socket.getaddrinfo(hostname, None)
        return True
    except socket.gaierror:
        return False


def _verified_incumbent_serial(request: Request, executor_id: str) -> str | None:
    """Extract the verified mTLS client-cert serial for the incumbent exemption.

    Phase 2 (executor-rotation-require-token-400 ruling 2(a)). Trust boundary
    (end-to-end-mtls-header-trust-removal #314): the client certificate
    nginx forwards over the inner mTLS channel is re-verified HERE against
    the Root CA (the executor-plane anchor, ruled Q4) — no header participates.
    The CN match is a discriminator, not the authorization: the per-plane
    chain check already refuses an Admin-CA cert carrying an executor-shaped
    CN, and only the true incumbent can present the Root-CA-issued record
    serial (random 64-bit at signing, no serial-chooser API exists). Returns
    the serial normalized to the record format (lowercase, 16-hex zero-padded),
    or None when no crypto-verified cert for this executor_id was presented.
    """
    cert = _forwarded_client_cert(request)
    if cert is None:
        return None
    executor_cas = _executor_ca_certs(request)
    if executor_cas is None or not _verify_forwarded_cert(request, cert, executor_cas):
        return None
    try:
        if _extract_identity_from_cert(cert) != executor_id:
            return None
    except ValueError:
        return None
    return canonical_serial(cert.serial_number)


async def _incumbent_exemption_offloaded(
    request: Request, db: Session, executor_id: str, presented_serial: str
) -> bool:
    """The incumbent exemption, read OFF the event loop when a real backend is present.

    Same ruled order as ``_incumbent_exemption_applies`` (that function is the body; this is only the
    thread placement). Returns the same bool.

    Placement: ``asyncio.to_thread`` on the loop's default executor, with a Session created, used and
    closed INSIDE the worker thread — the shipped ``publish_once`` discipline
    (``revocation_snapshot.py``), never the request-scoped Session, which would cross threads. The
    session factory prefers the RESERVED liveness pool (``LIVENESS_POOL_SIZE = 1``,
    ``LIVENESS_MAX_OVERFLOW = 1``, ``LIVENESS_POOL_TIMEOUT = 2.0``), so a stalled revocation read
    costs one reserved connection and a 2.0 s refusal, not one of the shared pool's 15 slots and not
    the loop. THE BOUND IS THE TRADE: a second concurrent reader during a stall fails its checkout in
    ``sqlalchemy.exc.TimeoutError`` and is refused in the shipped stale class (logged, observable)
    rather than queueing silently.

    The read itself stays inside the shipped bounded seam — ``executor_revocation_state`` opens
    ``bounded_read``, and its ``register/incumbent-exemption`` ``for_site`` label is set by the body
    this wrapper delegates to. Context copies into the worker thread, so a refusal off the loop is
    still counted under the site that raised it; nothing here widens a deadline or moves a decision.

    With no class-level factory on the backend — every MagicMock-wired unit harness — this returns the
    inline read on the request Session, byte-for-byte the shipped behavior.
    """
    factory = liveness_session_factory(request)
    if factory is None:
        return _incumbent_exemption_applies(db, executor_id, presented_serial)
    return await asyncio.to_thread(
        run_off_loop,
        factory,
        lambda off_db: _incumbent_exemption_applies(off_db, executor_id, presented_serial),
        "register/incumbent-exemption",
    )


def _incumbent_exemption_applies(db: Session, executor_id: str, presented_serial: str) -> bool:
    """Ruled exemption order (do not reorder): revocation state FIRST, then
    presented == current record serial. executor_revocation_state is the ONE
    revocation source (revocation.py contract names this consumer); a second
    implementation here would be a rotation/revocation split-brain.

    The record-serial equality is case/padding-insensitive (ticket
    cert-serial-canonicalization-mismatch #481) so a legacy record row spelled
    without padding is still recognized as the same credential.
    """
    with for_site("register/incumbent-exemption"):
        revoked = executor_revocation_state(db, executor_id, presented_serial=presented_serial).revoked
    if revoked:
        return False
    cert = db.query(ExecutorCert).filter(ExecutorCert.executor_id == executor_id).first()
    return cert is not None and serials_equal(cert.serial_number, presented_serial)


@router.post(
    "/executors/register",
    response_model=ExecutorRegisterResponse,
    status_code=status.HTTP_201_CREATED,
)
async def register_executor(
    req: ExecutorRegisterRequest,
    request: Request,
    _rl: None = Depends(rate_limit_registration),
    db: Session = Depends(get_db),
) -> ExecutorRegisterResponse:
    """Register an executor and obtain a signed mTLS certificate.

    The executor submits a CSR (Certificate Signing Request) signed with
    its temporary keypair. The server signs it with the CA and returns
    the signed certificate plus the CA certificate for verification.

    Also creates a corresponding user account for the executor.
    """
    ca_manager = _get_ca_manager(request)

    # Parse the CSR
    try:
        csr = x509.load_pem_x509_csr(req.csr_pem.strip().encode())
    except Exception:
        metrics.EXECUTOR_REGISTERED.labels(result="invalid_csr").inc()
        logger.exception("CSR parse failed for executor registration")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid CSR",
        )

    # Validate key strength — reject weak keys before any CA/DB work
    try:
        validate_csr_key_strength(csr)
    except ValueError as e:
        metrics.EXECUTOR_REGISTERED.labels(result="weak_key").inc()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e),
        )

    # executor_id is the relay dial hostname + cert SAN — reject undialable ids
    # before any CA/DB work (fail at install time, not at first run_command)
    if not _dial_hostname_resolvable(req.executor_id):
        metrics.EXECUTOR_REGISTERED.labels(result="unresolvable_id").inc()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"executor_id '{req.executor_id}' does not resolve. The executor_id is used "
                "as the relay dial hostname and certificate SAN — it must be resolvable "
                "from every core (DNS or /etc/hosts), e.g. the executor's real hostname."
            ),
        )

    # --- Token validation (optional bootstrap auth) ---
    resolved_executor_id = req.executor_id
    token_audit_fields = {}

    if req.enrollment_token:
        pepper = getattr(getattr(request.app.state, "config", None), "recovery_code_pepper", "") or ""
        token_hash = hmac.new(
            pepper.encode("utf-8"),
            req.enrollment_token.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

        # Pre-check for diagnostic specificity (non-authoritative)
        token = db.query(ExecutorEnrollmentToken).filter(ExecutorEnrollmentToken.token_hash == token_hash).first()

        if token is None:
            metrics.TOKEN_CONSUMED.labels(result="invalid").inc()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid enrollment token",
            )
        # #672 DEAD-STATE DISCLOSURE, updated by #753's cap enforcement: at filing, no
        # shipped verb wrote state="revoked" on the EXECUTOR plane — the complete writer
        # set was the mint (routes/admin.py::admin_enroll_executor -> "created", plus the
        # model default) and the consume UPDATE below (-> "consumed"), the only
        # "revoked" writers lived on the USER plane, and a real revoke verb here was
        # feature-scope and unruled. #753 changed that: the mint now revokes the id's
        # ACTIVE previous tokens at each mint (revoke-previous cap enforcement), writing
        # this very state — so this refusal is load-bearing for a re-minted id, not dead.
        # An operator-facing revoke verb on this plane remains feature-scope and unruled,
        # and a token nobody re-mints still expires on TTL, full stop.
        # Guard: server/tests/test_executor_token_revoked_state_672.py pins the enforcement
        # as the ONLY writer of this state on this plane, in both directions — a second
        # writer reddens it, and the enforcement vanishing reddens it too.
        if token.state == "revoked":
            metrics.TOKEN_CONSUMED.labels(result="revoked").inc()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Enrollment token has been revoked",
            )
        if token.state == "consumed":
            if token.executor_id == req.executor_id:
                metrics.TOKEN_CONSUMED.labels(result="consumed").inc()
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Executor already registered with this enrollment token. "
                    "Check if the previous registration succeeded.",
                )
            metrics.TOKEN_CONSUMED.labels(result="consumed").inc()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Enrollment token has already been consumed by a different executor",
            )
        server_config = getattr(request.app.state, "config", None)
        tolerance = (
            server_config.clock_skew.token_tolerance_seconds
            if server_config and hasattr(server_config, "clock_skew")
            else 60
        )
        if is_expired(token.expires_at, tolerance):
            metrics.TOKEN_CONSUMED.labels(result="expired").inc()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Enrollment token has expired",
            )

        if token.executor_id != req.executor_id:
            metrics.TOKEN_CONSUMED.labels(result="binding_mismatch").inc()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Enrollment token bound to different executor_id",
            )

        # Authoritative atomic consumption — closes race window
        now_minus_tolerance = effective_expiry_check_time(tolerance)
        # #462: two clocks, two bind params. The WHERE predicate keeps the
        # tolerance-adjusted clock (the skew relaxation is by design), while the
        # forensic record column gets the TRUE server now — same construction the
        # executor_registered audit event below uses, so row and audit twin agree.
        # The ORM sibling already does this (core/iam/enrollment_manager.py:204).
        result = db.execute(
            text(
                """
                UPDATE executor_enrollment_tokens
                SET state = 'consumed', used_at = :used_at
                WHERE token_hash = :hash AND state = 'created' AND expires_at > :now
            """
            ),
            {"hash": token_hash, "now": now_minus_tolerance, "used_at": datetime.now(UTC)},
        )

        if result.rowcount != 1:
            # Lost the race — token was consumed between pre-check and UPDATE
            # Re-read to determine why
            token = db.query(ExecutorEnrollmentToken).filter(ExecutorEnrollmentToken.token_hash == token_hash).first()
            if token is None:
                metrics.TOKEN_CONSUMED.labels(result="invalid").inc()
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Enrollment token not found",
                )
            elif token.state == "revoked":
                # #672's dead state became live via #753: the mint's cap enforcement can
                # set this state when a re-mint replaces the id's active token
                # (routes/admin.py::admin_enroll_executor is the only writer — pinned by
                # test_executor_token_revoked_state_672.py). A token presented after its
                # replacement is refused here.
                metrics.TOKEN_CONSUMED.labels(result="revoked").inc()
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Enrollment token has been revoked",
                )
            elif token.state == "consumed":
                metrics.TOKEN_CONSUMED.labels(result="consumed").inc()
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Enrollment token was consumed concurrently",
                )
            else:
                metrics.TOKEN_CONSUMED.labels(result="expired").inc()
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Enrollment token is invalid or expired",
                )

        resolved_executor_id = token.executor_id
        token_audit_fields = {"with_token": True, "token_verified": True, "token_id": token.id}  # nosec B105 — bools
        logger.info("Enrollment token verified for executor: %s", resolved_executor_id)
    else:
        server_config = getattr(request.app.state, "config", None)
        # #442 site 3: this test used to read `server_config and
        # server_config.executor_enrollment.require_token`, so an ABSENT or
        # half-initialized config object satisfied the condition's first operand
        # with False and landed in the else below — a missing config silently
        # ACCEPTED a tokenless registration. The strictest reading is the default
        # for every form of "we could not tell": no config, no
        # executor_enrollment section, no require_token knob.
        #
        # The Phase 2 incumbent exemption inside this branch is deliberately
        # untouched: a verified current-record credential is still accepted
        # exactly as it is today for a config that requires the token, which is
        # the behavior the rules asked to preserve rather than loosen.
        require_token = getattr(getattr(server_config, "executor_enrollment", None), "require_token", True)
        if require_token:
            # Phase 2 incumbent exemption (ruling 2(a)): tokenless rotate is
            # accepted ONLY from the verified current-record credential —
            # revocation state first, then serial match (see helper).
            incumbent_serial = _verified_incumbent_serial(request, req.executor_id)
            # #603 AC1: the exemption read is a read of the LOCKABLE revocation population. On the
            # single-worker core it ran on the event loop, so a held ACCESS EXCLUSIVE froze the whole
            # loop (measured: 49 s, then 57 s re-measured, with zero access-log lines) and the shipped
            # freshness ceiling could never fire. The #603 seam already bounds that WAIT
            # (revocation_read.bounded_read, inside executor_revocation_state); what this leg adds is
            # placement — the read now runs in a worker thread on its OWN Session, created, used and
            # closed inside that thread, never crossing, which is the shipped publish_once discipline
            # (revocation_snapshot.py, "part of the fix, not an optimization"). A backend with no real
            # session factory (a MagicMock in a unit harness) keeps the inline read byte-for-byte: the
            # discriminator is the CLASS, not the instance, per the reserved-pool rule in
            # middleware/auth.py.
            if incumbent_serial is None or not await _incumbent_exemption_offloaded(
                request, db, req.executor_id, incumbent_serial
            ):
                metrics.EXECUTOR_REGISTERED.labels(result="token_required").inc()
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Enrollment token required. Contact your administrator.",
                )
            token_audit_fields = {"with_token": False, "incumbent_exempt": True}  # nosec B105 — two bools
        else:
            token_audit_fields = {"with_token": False}  # nosec B105 — one bool

    # Terminal identity check (executor-revocation-by-identity, ruling 3/condition 4):
    # a revoked identity can NEVER re-register — even with a valid fresh token,
    # which by this point is already consumed by validation (recorded behavior:
    # admin sees a consumed token + 403; re-enrollment requires a NEW
    # executor_id). Fires before cert issuance and any identity DB write.
    # Serial-history revocation does NOT block here: killing a credential must
    # not kill re-enrollment (that is what the identity form is for).
    with for_site("register/terminal-check"):
        _terminal = executor_revocation_state(db, resolved_executor_id)
    if _terminal.reason == "identity":
        metrics.EXECUTOR_REGISTERED.labels(result="identity_revoked").inc()
        logger.warning("Registration rejected — executor identity revoked (terminal): %s", resolved_executor_id)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"Executor identity '{resolved_executor_id}' is revoked (terminal). "
                "Re-enroll under a NEW executor_id; this identity cannot be reused."
            ),
        )

    # Create executor user account if it doesn't exist
    existing_user = db.query(User).filter(User.user_id == resolved_executor_id).first()
    if existing_user is None:
        # Auto-create executor user account. Registration IS the enrollment
        # for an mtls machine identity — there is no WebAuthn ceremony to
        # complete — so the row is born active. The model default
        # ("pending_enrollment") describes humans awaiting ceremony and
        # would strand this identity forever (ticket
        # executor-user-status-stuck-pending-enrollment; the admin list
        # renders users.status verbatim).
        new_user = User(
            user_id=resolved_executor_id,
            auth_mode="mtls",
            status="active",
            enrolled_at=datetime.now(UTC),
        )
        db.add(new_user)
        db.flush()
        logger.info("Auto-created executor user: %s", resolved_executor_id)
    else:
        # Update auth mode if it was something else
        if existing_user.auth_mode != "mtls":
            existing_user.auth_mode = "mtls"
        # Self-heal identities stranded by the pre-fix auto-create (born
        # pending_enrollment, never flipped): re-registration completes the
        # enrollment exactly as first registration now does. Idempotent —
        # an already-active row is never touched, enrolled_at never
        # overwritten (mirrors the executors-table logic below).
        if existing_user.status == "pending_enrollment":
            existing_user.status = "active"
            if existing_user.enrolled_at is None:
                existing_user.enrolled_at = datetime.now(UTC)

    # Sign the CSR
    try:
        server_config = getattr(request.app.state, "config", None)
        crl_url = server_config.crl.crl_url if server_config and hasattr(server_config, "crl") else None
        cert = ca_manager.sign_csr(csr, resolved_executor_id, crl_url=crl_url)
        metrics.CA_SIGNED_TOTAL.labels(cert_type="executor").inc()
    except ValueError as e:
        # #503: the vault refusing a CSR (off-list curve, or a self-signature that
        # does not verify) is bad client input, not a server fault — a clean 400.
        # The key-strength validator above runs first and already turns off-list
        # curves into 400s; this backstop is the half it cannot cover, because the
        # CSR self-signature is only verified inside sign_csr().
        metrics.EXECUTOR_REGISTERED.labels(result="invalid_csr").inc()
        logger.warning("CSR refused by CA for %s: %s", resolved_executor_id, e)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e),
        )
    except RuntimeError as e:
        # CA material itself unusable (missing/undecryptable key or cert) — still
        # 503, unchanged (#503 did not touch this path).
        metrics.EXECUTOR_REGISTERED.labels(result="ca_error").inc()
        logger.error("CA signing failed for %s: %s", resolved_executor_id, e)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Certificate signing unavailable",
        )

    # Store certificate metadata
    serial_hex = ca_manager.compute_serial_hex(cert.serial_number)
    fingerprint = ca_manager.compute_fingerprint(cert)

    existing_cert = db.query(ExecutorCert).filter(ExecutorCert.executor_id == resolved_executor_id).first()

    cert_record = ExecutorCert(
        executor_id=resolved_executor_id,
        serial_number=serial_hex,
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        fingerprint=fingerprint,
    )

    if existing_cert:
        # F6 auto-revoke (executor-revocation-by-identity ruling 1): the
        # replaced predecessor serial is CRLed IN THE SAME TRANSACTION — normal
        # operation must not mint off-record chain-valid orphans, and a diverged
        # daemon still running the predecessor dies within one poll (fail-closed).
        # Replaced-vs-new is decided on the case/padding-insensitive match key
        # (ticket cert-serial-canonicalization-mismatch #481), so a legacy
        # unpadded record row is not mistaken for a different credential and
        # auto-revoked out from under the executor.
        old_key = serial_match_key(existing_cert.serial_number) if existing_cert.serial_number else None
        if old_key and old_key != serial_match_key(serial_hex):
            from core.iam.models import ExecutorCertRevocation

            # #603 AC1: a direct read of the lockable population on the register path, inside
            # an `async def`. Bounded like the matcher; a refusal here is the shipped 503
            # register arm, never a silent skip that would mint the off-record orphan this block
            # exists to prevent. The caller's own pending writes are flushed BEFORE the
            # savepoint by the seam, so the refusal rolls back the read and not the registration.
            try:
                with bounded_read(db, site="register/rotation-prior-serial"):
                    prior = (
                        db.query(ExecutorCertRevocation)
                        .filter(serial_match_clause(ExecutorCertRevocation.serial_number, existing_cert.serial_number))
                        .first()
                    )
            except RevocationReadUnavailable as e:
                raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=_STALE_LIST_DETAIL) from e
            if prior is None:
                db.add(
                    ExecutorCertRevocation(
                        serial_number=canonical_serial(existing_cert.serial_number),
                        executor_id=resolved_executor_id,
                        revoked_at=datetime.now(UTC),
                        reason="Replaced by re-registration/rotation",
                    )
                )
        # Update existing cert record
        existing_cert.serial_number = serial_hex
        existing_cert.not_before = cert.not_valid_before_utc
        existing_cert.not_after = cert.not_valid_after_utc
        existing_cert.fingerprint = fingerprint
    else:
        db.add(cert_record)

    # Audit event for registration
    audit_event = AuditEvent(
        event_type="executor_registered",
        user_id=None,
        fields={
            "executor_id": resolved_executor_id,
            "serial_number": serial_hex,
            **token_audit_fields,
        },
        timestamp=datetime.now(UTC),
    )
    db.add(audit_event)

    # Upsert the Executor status row so GET /api/v1/executors has data.
    # Hostname = cert identity (executor_id): the mTLS dial verifies the peer cert
    # (SAN forced to executor_id) against this address, so they must match.
    # req.hostname is NOT the stored dial address.
    now_ts = datetime.now(UTC)
    existing_executor = db.query(Executor).filter(Executor.id == resolved_executor_id).first()
    if existing_executor is not None:
        existing_executor.hostname = resolved_executor_id
        if existing_executor.enrolled_at is None:
            existing_executor.enrolled_at = now_ts
        existing_executor.status = "active"
    else:
        db.add(
            Executor(
                id=resolved_executor_id,
                hostname=resolved_executor_id,
                enrolled_at=now_ts,
                status="active",
            )
        )

    try:
        db.commit()
        metrics.EXECUTOR_REGISTERED.labels(result="success").inc()

        # Return signed certificate + CA chain
        cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
        ca_cert_pem = ca_manager.get_ca_cert_pem().decode()

        return ExecutorRegisterResponse(
            executor_id=resolved_executor_id,
            cert_pem=cert_pem,
            ca_cert_pem=ca_cert_pem,
            serial_number=serial_hex,
            not_after=cert.not_valid_after_utc.isoformat(),
            command_policy=_default_command_policy_payload(db),
        )
    except HTTPException:
        metrics.EXECUTOR_REGISTERED.labels(result="db_error").inc()
        raise
    except Exception:
        metrics.EXECUTOR_REGISTERED.labels(result="db_error").inc()
        logger.exception("Registration failed — token state rolled back")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Registration failed",
        )


@router.get(
    "/executors/certs/revocation-list",
    response_model=RevocationListResponse,
)
async def get_revocation_list(
    request: Request,
    db: Session = Depends(get_db),
) -> Response:
    """Get the list of revoked certificate serial numbers.

    Executors poll this endpoint periodically (~every 30s, daemon main loop) to check
    if their certificate has been revoked. Supports conditional GET
    via ETag for caching — returns 304 Not Modified when the list
    has not changed.

    #603 AC2 step 2: the population is served from the freshness-bounded snapshot the
    core's publisher republishes every ``REVOCATION_SNAPSHOT_REFRESH_SECONDS``
    (``server/revocation_snapshot.py``), so this request path issues no DB read. A
    snapshot that is missing or at/past ``REVOCATION_SNAPSHOT_MAX_AGE_SECONDS``
    REFUSES in the shipped stale class (503, "no revocation asserted") and never
    answers live — an empty population read as "nothing revoked" is the fail-open this
    step exists to close. The staleness gate runs BEFORE the ETag branch, so a stale
    snapshot can never be answered as a 304 (a 304 carries no body, so nothing
    downstream could catch it).
    """
    # READ-ONLY (ticket sec-sweep-low-informational #23b): this public GET
    # used to purge expired revocations on every poll (~30s x fleet) — an
    # unauthenticated write-on-read. The purge moved to a maintenance-loop pass
    # and has since been REMOVED outright (#685, ruled 2026-10-20):
    # ExecutorCertRevocation is exempt from time-based purge, so neither this
    # route nor the maintenance loop deletes a revocation row any more.

    # The one place the poll decides whether it has an answer at all. Raises
    # RevocationSnapshotUnavailable for a missing/stale snapshot; the refusal detail is
    # the shipped stale-class constant, imported by reference, never retyped.
    try:
        serials, identities = revocation_snapshot.read_populations(db)
        # #597: the peer population, from the SAME snapshot and the SAME freshness ceiling.
        # A failure of this read must not answer empty either — read_relay_populations
        # raises exactly like read_populations does, so one stale snapshot refuses the
        # whole poll rather than answering a partial truth.
        relay_serials = revocation_snapshot.read_relay_populations(db)
    except revocation_snapshot.RevocationSnapshotUnavailable as e:
        raise HTTPException(status_code=503, detail=_STALE_LIST_DETAIL) from e

    # Payload and ETag stay computed together, off the ONE population this request
    # decided to answer from (#337: a stored ETag beside a separately-built body is
    # the divergence class; the snapshot therefore never carries an etag).
    # #597: the relay population is INSIDE the hashed payload, not appended after it —
    # an ETag that ignored it would answer 304 to a daemon whose only change was that
    # its peer got revoked, which is the #337 class re-opened one field over.
    payload = json.dumps({"s": serials, "i": identities, "r": relay_serials}, sort_keys=True).encode()
    etag = f'"{hashlib.sha256(payload).hexdigest()}"'

    if request.headers.get("if-none-match") == etag:
        return Response(status_code=304, headers={"ETag": etag})

    return Response(
        content=json.dumps(
            {"revoked_serials": serials, "revoked_identities": identities, "revoked_relay_serials": relay_serials}
        ).encode(),
        media_type="application/json",
        headers={
            "ETag": etag,
            "Cache-Control": "max-age=300",
        },
    )


@router.get(
    "/executors/certs/crl",
)
async def get_crl(
    request: Request,
    db: Session = Depends(get_db),
) -> Response:
    """Get the signed Certificate Revocation List in DER format.

    Public endpoint — no authentication required. READ-ONLY: the expired-
    revocation purge moved to the maintenance loop (ticket
    sec-sweep-low-informational #23b — public GETs must not write) and the
    maintenance pass itself is gone (#685: `ExecutorCertRevocation` is exempt
    from time-based purge), so this GET deletes nothing.
    Supports conditional GET via ETag for caching.
    """
    from core.iam.models import ExecutorCertRevocation
    from sqlalchemy import asc, desc

    ca_manager = _get_ca_manager(request)

    # #337 (ruled A+B): ONE fetch defines the served population — the body and
    # the ETag are computed from these same rows, so a cached CRL can never
    # omit a revocation the ETag claims is present. #688 replaced the loud-truncation
    # shape with the refusal: the fetch reads ONE ROW PAST the ceiling, and a
    # population larger than the served artifact answers the ceiling sentence (503)
    # instead of a truncated list an external validator would read as complete.
    # Below the ceiling the served set IS the whole population, so the #337
    # body/ETag pairing is untouched.
    # #603 AC1 (the site this ticket did not name): this is a PUBLIC path (PUBLIC_PATHS,
    # middleware/auth.py:256) and the fetch below reads the lockable revocation
    # population synchronously inside an `async def`. Measured: one unauthenticated GET
    # of this endpoint during a held ACCESS EXCLUSIVE froze the core loop and took
    # /health and /register down behind it. Same savepoint-scoped deadline as the
    # matcher, same stale-class refusal for the read itself.
    try:
        with bounded_read(db, site="crl"):
            crl_rows = (
                db.query(ExecutorCertRevocation)
                .order_by(desc(ExecutorCertRevocation.revoked_at), asc(ExecutorCertRevocation.serial_number))
                .limit(MAX_CRL_ENTRIES + 1)  # #688: the discriminant — one row past the ceiling
                .all()
            )
    except RevocationReadUnavailable as e:
        raise HTTPException(status_code=503, detail=_STALE_LIST_DETAIL) from e
    if len(crl_rows) > MAX_CRL_ENTRIES:
        # #688: refuse rather than omit. The SAME capacity state the relay dial refuses
        # with answers here — one sentence, both surfaces — because a truncated served
        # list tells an external validator that the oldest revocations do not exist.
        raise HTTPException(status_code=503, detail=CRL_CEILING_EXCEEDED_DETAIL)
    crl_der = ca_manager.generate_crl(db, revocations=crl_rows)
    metrics.CA_CRL_GENERATED_TOTAL.inc()

    # ETag over the SERVED serial set — below the ceiling that IS the whole population
    # (stable across requests while it is; CRL timestamps deliberately excluded).
    serials = sorted([r.serial_number for r in crl_rows])
    etag_payload = json.dumps(serials, sort_keys=True).encode()
    etag = f'"{hashlib.sha256(etag_payload).hexdigest()}"'

    if request.headers.get("if-none-match") == etag:
        return Response(status_code=304, headers={"ETag": etag})

    # Lazy zstd import with Accept-Encoding validation and graceful fallback
    accept_encoding = request.headers.get("Accept-Encoding", "")
    use_zstd = "zstd" in accept_encoding

    if use_zstd:
        try:
            from compression import zstd

            compressed = zstd.compress(crl_der, level=3)
        except Exception:
            use_zstd = False

    if use_zstd:
        return Response(
            content=compressed,
            media_type="application/pkix-crl",
            headers={
                "Content-Encoding": "zstd",
                "ETag": etag,
                "Cache-Control": "max-age=30",
                "Vary": "Accept-Encoding",
            },
        )
    else:
        return Response(
            content=crl_der,
            media_type="application/pkix-crl",
            headers={
                "ETag": etag,
                "Cache-Control": "max-age=30",
                "Vary": "Accept-Encoding",
            },
        )


@router.post(
    "/heartbeat",
    response_model=HeartbeatResponse,
    status_code=status.HTTP_200_OK,
)
async def heartbeat(
    req: HeartbeatRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> HeartbeatResponse:
    """Receive heartbeat from executor.

    Executors POST to this endpoint every 30s to signal liveness.
    The server responds with revocation status and cert rotation hint.

    Executor-mTLS gated (ticket sec-endpoint-ratelimit-hardening #7 — was
    PUBLIC: an unauthenticated caller could liveness-stamp any executor row
    and read the fleet revocation/rotation oracle). The middleware verifies
    the client cert (registered, chain-valid CN); this route binds the body
    executor_id to the cert CN so an executor can only stamp ITS OWN row.
    The `revoked` flag is computed from the SHARED revocation state and is a
    fast cooperative stop signal (F3 ride-along — a revoked executor still
    gets its 200 {revoked:true}, the middleware passes it through with
    reject_revoked=False); the enforcing control is the dial-gate refusal in
    create_execution_session/execute (ruling 4).
    """
    from core.iam.models import ExecutorCert

    # Defense-in-depth (mirrors routes/filter.py): the middleware is the choke
    # point that VERIFIES the executor mTLS identity; this check keeps the
    # route from being naked if mounted without it.
    caller = getattr(request.state, "auth_user", {})
    if caller.get("caller") != "executor":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Executor mTLS authentication required",
        )
    # Identity binding: the beat must describe the CERT holder, not an
    # arbitrary row (closes the forged-liveness oracle).
    if req.executor_id != caller.get("executor_id"):
        logger.warning(
            "Heartbeat body executor_id '%s' does not match cert CN '%s' — rejecting",
            req.executor_id,
            caller.get("executor_id"),
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="executor_id does not match client certificate",
        )

    executor_id = req.executor_id
    revoked = False
    new_cert_required = False

    if executor_id:
        # Revoked-ness comes from the SHARED state (executor-revocation-by-identity
        # condition 2 — this computation was a second, record-pointer-only
        # implementation; the helper adds the identity flag).
        #
        # #603 AC1 refusal arm, and the reason it is written here rather than left to the app
        # handler: `revoked` is initialized False two lines above, so a raise that escaped this
        # block would be caught nowhere and a partially-handled beat would answer
        # "not revoked" — the most permissive reading available, and the exact fail-open #603
        # exists to close. The beat REFUSES in the shipped stale class instead; the executor
        # keeps its last confirmed state and retries on its own cadence.
        with for_site("heartbeat"):
            try:
                revoked = executor_revocation_state(db, executor_id).revoked
            except RevocationReadUnavailable as e:
                raise HTTPException(status_code=503, detail=_STALE_LIST_DETAIL) from e

        # Rotation hint still reads the record's expiry
        current_cert = db.query(ExecutorCert).filter(ExecutorCert.executor_id == executor_id).first()

        if current_cert:

            # Check if cert needs rotation (within 3 days of expiry)
            now = datetime.now(UTC)
            expiry_threshold = now + timedelta(days=3)
            not_after = current_cert.not_after
            if not_after.tzinfo is None:
                not_after = not_after.replace(tzinfo=UTC)
            if not_after < expiry_threshold:
                new_cert_required = True

    # Liveness timestamp for GET /api/v1/executors — only when the executor row
    # already exists (registration creates it; heartbeats never create rows).
    # REVOKED-WRITE GUARD (user ruling 2026-09-20, ticket
    # sec-endpoint-ratelimit-hardening B1): a revoked executor gets its
    # advisory 200 {revoked:true} but writes NOTHING — a body-driven
    # status="active" stamp from a revoked identity could overwrite or race
    # the revoked presentation in list_executors, resurrecting exactly the
    # confusion the identity-revocation work ended. The row is about to die
    # administratively anyway.
    if executor_id and not revoked:
        executor_row = db.query(Executor).filter(Executor.id == executor_id).first()
        if executor_row is not None:
            executor_row.last_heartbeat = datetime.now(UTC)
            executor_row.status = "active"
            # Additive wire field (feature/version-surfaces): only a non-empty
            # report touches the column — absence/empty NEVER overwrites or
            # NULLs a previously reported version (pre-version daemons keep NULL).
            if req.version:
                executor_row.version = req.version
            db.commit()

    metrics.EXECUTOR_HEARTBEAT_TOTAL.inc()
    return HeartbeatResponse(
        revoked=revoked,
        new_cert_required=new_cert_required,
        command_policy=_default_command_policy_payload(db),
    )


@router.get(
    "/executors",
    response_model=ExecutorsListResponse,
)
async def list_executors(
    db: Session = Depends(get_db),
    auth_user: dict = Depends(require_role("read")),
) -> ExecutorsListResponse:
    """List registered executors and their availability.

    For operators and LLMs to discover available execution targets.
    Does not expose enrollment tokens, CA details, or admin metadata.

    Online status: true if a heartbeat landed inside the last 60 seconds.
    A stamp AHEAD of this reading is not online (#549 site 2, see below).
    """
    from core.iam.models import Executor

    executors = db.query(Executor).all()

    result = []
    now = datetime.now(UTC)

    for exec_rec in executors:
        is_online = False
        if exec_rec.last_heartbeat:
            delta = now - exec_rec.last_heartbeat
            # #549 site 2: the window is TWO-SIDED. Both sides of `delta` are
            # DB timestamptz WALL stamps (the heartbeat handler writes
            # datetime.now(UTC)), so this is #464's "clamp where wall stamps
            # persist" half, not a monotonic conversion — a monotonic reading
            # taken here would mean nothing against a stamp written by another
            # process. A NEGATIVE delta is a stamp ahead of this reading (a
            # forward step at the writer, or a backward step at this reader),
            # and the old one-sided `delta < 60` read it LIVE: after an
            # hour-long backward step every pre-step stamp looked live for that
            # whole hour, and a live-looking row is a routing target. Presence
            # is refused when it cannot be PROVEN, so the lower bound is the
            # clamp and the 60 s window VALUE is unchanged (option (a); a skew
            # tolerance would keep the false-LIVE half open by its own width).
            # Mirrors the shape of core/engine/rate_limiter.py's
            # max(0.0, now - locked_at) clamp — not its import (capability
            # isolation).
            is_online = 0.0 <= delta.total_seconds() < 60

        # Status display is a CLIENT of the shared revocation state (condition 2
        # — no second revoked-ness implementation). Note: this also surfaces
        # serial-form revocation of the CURRENT record serial as "revoked",
        # consistent with the dial refusal.
        with for_site("admin/list-executors"):
            _rev = executor_revocation_state(db, exec_rec.id, executor_row=exec_rec)
        if _rev.revoked:
            status = "revoked"
        elif exec_rec.enrolled_at:
            status = "active"
        else:
            status = "inactive"

        result.append(
            ExecutorInfo(
                id=exec_rec.id,
                hostname=exec_rec.hostname,
                online=is_online,
                last_heartbeat=exec_rec.last_heartbeat,
                enrolled_at=exec_rec.enrolled_at,
                status=status,
                version=exec_rec.version,
            )
        )

    return ExecutorsListResponse(executors=result)


@router.post(
    "/executors/sessions",
    response_model=SessionCreateResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_execution_session(
    req: SessionCreateRequest,
    request: Request,
    db: Session = Depends(get_db),
    auth_user: dict = Depends(require_role("read-write")),
) -> SessionCreateResponse:
    """Create an execution session from secret keys.

    Called by CLI/MCP before executing a command. The server resolves each
    key, decrypts, and sentinel-wraps the value server-side; clients never
    send or receive wrapped values.
    """
    # #449 AC2 — UNREACHABLE-AT-TIP, guard retained as defense-in-depth: the
    # require_role("read-write") gate above refuses executor-class callers and any
    # identity carrying no user_id, so the auth_user indexes in this body have no
    # live path today (:1417, :1437, :1442, :1465, :1479). Kept in-body so the
    # 403-not-500 contract does not depend on dependency ordering.
    require_user_identity(auth_user)
    # #743 C-1 admission (refs #743, PB-367 C-1; composition amended by PB-367
    # agent-renew): an AGENT caller is admitted only while its binding is attested,
    # its credential is not superseded, its owning-session ROW stands and the grantor is
    # active, and both the credential's OWN expiry and the deployment cap still hold.
    # Fail-closed, named refusal family, audit row on refusal. A human caller returns
    # before any read.
    _c1_agent_admission(request, db, auth_user, "dial/create-session")
    from core.iam.models import ExecutionSession, Executor, SessionSecret

    core = getattr(request.app.state, "core", None)
    if core is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Core not initialized",
        )

    # Verify executor exists
    executor = db.query(Executor).filter(Executor.id == req.executor_id).first()
    if executor is None:
        raise HTTPException(status_code=404, detail="Executor not found")

    # Dial gate (executor-revocation-by-identity ruling 4 — the enforcement
    # point that actually stops an uncooperative daemon): shared revocation
    # state governs — identity flag OR current-record serial in the CRL
    # (condition 1: a serial-form revocation of the record serial refuses too).
    with for_site("dial/create-session"):
        _rev = executor_revocation_state(db, req.executor_id, executor_row=executor)
    if _rev.revoked:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Executor '{req.executor_id}' is revoked ({_rev.reason}) — refusing to route execution",
        )

    # Create session with 10-minute TTL
    now = datetime.now(UTC)
    session = ExecutionSession(
        id=str(uuid4()),
        user_id=auth_user["user_id"],
        executor_id=req.executor_id,
        command="",  # Will be set on execute
        created_at=now,
        expires_at=now + timedelta(minutes=10),
    )
    db.add(session)

    # Resolve, wrap, and store secrets server-side (single transaction).
    # Visibility is enforced via core.get_for_injection: a secret resolves iff
    # one of the caller's roles is in its scope OR the caller created it; a
    # scoped-out key 404s indistinguishably from a nonexistent one (no
    # cross-role key-name enumeration). No admin bypass.
    from core.engine.core import CoreAccessError
    from core.engine.rate_limiter import RateLimitExceededError
    from core.iam.role_manager import RoleManager

    from server.rate_limit import lockout_http_exception

    rm = RoleManager(db)
    caller_roles = [m.role.name for m in rm.get_user_roles(auth_user["user_id"])]

    mismatched_keys: list[str] = []
    for key in req.secret_keys:
        try:
            secret_id, plaintext, meta = core.get_for_injection(key, auth_user["user_id"], caller_roles)
        except CoreAccessError:
            raise HTTPException(status_code=404, detail=f"Secret '{key}' not found")
        except RateLimitExceededError as e:
            # #421: locked-out account surfaces 429 + Retry-After, not 503
            raise lockout_http_exception(e)
        except Exception:
            logger.exception("Failed to decrypt secret '%s' for session %s", key, session.id)
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Secret decryption unavailable",
            )

        # metadata.executor is an organizational hint; mismatch warns, does not block
        declared = meta.get("executor")
        if declared and declared != req.executor_id:
            mismatched_keys.append(key)
            logger.warning(
                "Session %s: secret '%s' metadata.executor=%s != executor_id=%s (user=%s)",
                session.id,
                key,
                declared,
                req.executor_id,
                auth_user["user_id"],
            )

        db.add(
            SessionSecret(
                session_id=session.id,
                secret_id=secret_id,
                wrapped_value=wrap_with_sentinel(key, plaintext.encode("utf-8")),
            )
        )

    # AUDIT EVENT: Session created
    audit_event = AuditEvent(
        event_type="execution_session_created",
        user_id=auth_user["user_id"],
        # #743 AC-D / bar 4: the agent's act is NAMED in the trail, separable from the
        # grantor's. An agent caller stamps its class and its handle; a human-session caller
        # stamps 'human' (625: the trail must TELL a human act from a legacy row, so only
        # rows written before this stamp read NULL — append-only, nothing is rewritten).
        actor_type=auth_user.get("actor_type") or "human",
        actor_agent_id=auth_user.get("agent_id"),
        fields={
            "session_id": session.id,
            "executor_id": req.executor_id,
            "secret_keys": req.secret_keys,
            "metadata_mismatch": mismatched_keys,
        },
        timestamp=now,
    )
    db.add(audit_event)

    db.commit()

    return SessionCreateResponse(
        session_id=session.id,
        executor_id=session.executor_id,
        created_at=session.created_at.isoformat(),
        expires_at=session.expires_at.isoformat(),
    )


def _session_outcome_rows(db: Session, session_id: str) -> list[dict]:
    """The audit rows a session's outcome can be read from, as parsed field dicts.

    Keyed by the session id the relay contract and every writer carry (the
    executor AuditLogger stamps it on every row it emits, so even a completion
    that lands AFTER the relay was abandoned is findable by it), across the
    event types the #723 answer is built from: ``command_executed`` (the relay
    result, the relay-timeout and transport-failure records, and any
    executor-forwarded late completion — the forwarder is the only channel
    that can carry a completion the server never saw) and ``command_rejected``
    (the pre-relay credential refusals and the executor's pre-sandbox
    rejection), plus the replay refusal of the #513 claim gate.

    The session-id match is a two-step form on purpose: the indexed
    ``event_type`` filter first, a LIKE narrowing second, exact equality in
    Python last. The ``cast(fields, JSON)->>`` idiom the audit route uses is
    silently empty on SQLite — ``CAST(x AS JSON)`` has no JSON affinity there
    and the extraction answers NULL — and a filter that can miss silently is
    the expensive kind: a status read that found nothing would answer the
    bare-session branch about a session with records. Session ids are uuid4,
    so the LIKE can only narrow and the Python equality is the verdict.
    """
    rows = (
        db.query(AuditEvent)
        .filter(
            AuditEvent.event_type.in_(("command_executed", "command_rejected", "execution_session_replay_refused")),
            AuditEvent.fields.like(f"%{session_id}%"),
        )
        .all()
    )
    out: list[dict] = []
    for r in rows:
        fields = r.fields
        if isinstance(fields, str):
            try:
                fields = json.loads(fields)
            except ValueError:
                continue
        if not isinstance(fields, dict) or fields.get("session_id") != session_id:
            continue
        out.append({"event_type": r.event_type, "fields": fields})
    return out


@router.get(
    "/executors/sessions/{session_id}/status",
    response_model=SessionStatusResponse,
)
async def get_execution_session_status(
    session_id: str,
    db: Session = Depends(get_db),
    auth_user: dict = Depends(require_role("read-write")),
) -> SessionStatusResponse:
    """Ask ONCE what happened to a retained execution session (#723).

    A caller that stopped listening — a timeout, a transport failure, a dead
    client — keeps the session id and can ask for the stored outcome instead
    of guessing whether a mutating command ran. Three answers and the fourth
    refusal:

    - ``ran`` — a stored result exists; ``exit_code`` is it. The session row's
      own column is the primary source; an executor-forwarded late
      ``command_executed`` row is the second. Both are stored facts, never
      inference.
    - ``did_not_run`` — positive pre-execution evidence only: the run was
      refused at a credential gate before the relay, or rejected by the
      executor before the sandbox ran anything. Absence of evidence never
      says this: the #513 claim rides an uncommitted transaction, so a relay
      in flight right now reads exactly like a never-submitted session from a
      concurrent read — "no record yet" cannot vouch for "did not run".
    - ``still_running`` — no stored outcome: the relay was abandoned
      mid-execution (the timeout/transport record exists and the executor's
      own ceiling outlives the server's wait, so the command may have
      completed out of sight), another submission holds the session, or the
      row alone cannot tell. The safe statement in all of them is the same:
      no stored result; do not rerun without reading the target's state first.

    An unknown id and another user's id both answer 404 — one shape, no
    existence leak — and neither may ever answer ``still_running``: a liveness
    answer on an id the caller does not own would confirm a stranger's session
    exists. The route is NOT in ``PUBLIC_PATHS``; the read-write gate is the
    same tier that created the session, because a status the person who ran
    the command cannot read is not a fix (#723 AC4). The answer is scoped to
    the caller's OWN sessions: the ownership anchor is the session row's
    ``user_id``, checked before any evidence is read.
    """
    require_user_identity(auth_user)
    from core.iam.models import ExecutionSession

    session = db.query(ExecutionSession).filter(ExecutionSession.id == session_id).first()
    if session is None or session.user_id != auth_user["user_id"]:
        # One shape for "no such session" and "not yours": the read carries no
        # liveness of anyone else's row, and an unknown id gets the only
        # answer that is honest for both cases.
        raise HTTPException(status_code=404, detail="Session not found")

    if session.exit_code is not None:
        return SessionStatusResponse(
            session_id=session_id,
            status="ran",
            exit_code=session.exit_code,
            detail="The relay recorded the result: the command ran, and the exit code is the stored one.",
        )

    rows = _session_outcome_rows(db, session_id)

    executed = [r for r in rows if r["event_type"] == "command_executed" and r["fields"].get("exit_code") is not None]
    if executed:
        # The executor's own late record — the only channel that can carry a
        # completion that happened after the server stopped waiting. A stored
        # fact, read the same way as the session row's column; the timeout
        # rows carry exit_code None and never enter this list.
        return SessionStatusResponse(
            session_id=session_id,
            status="ran",
            exit_code=executed[0]["fields"].get("exit_code"),
            detail=(
                "The executor recorded the result after the relay was abandoned; "
                "the exit code is the executor's own stored record."
            ),
        )

    outcomes = {r["fields"].get("outcome") for r in rows if r["event_type"] == "command_executed"}
    if outcomes & {"relay_timeout", "relay_transport_failure"}:
        return SessionStatusResponse(
            session_id=session_id,
            status="still_running",
            detail=(
                "The relay was abandoned before a stored result existed, and the "
                "executor's own ceiling outlives the server's wait — the command may "
                "have completed out of sight. No exit code is stored; do not rerun "
                "without reading the target's state first."
            ),
        )

    if any(r["event_type"] == "command_rejected" for r in rows):
        return SessionStatusResponse(
            session_id=session_id,
            status="did_not_run",
            detail=(
                "The command did not execute: it was refused at a credential gate "
                "before the relay, or rejected by the executor before the sandbox "
                "ran anything."
            ),
        )

    if any(r["event_type"] == "execution_session_replay_refused" for r in rows):
        return SessionStatusResponse(
            session_id=session_id,
            status="still_running",
            detail=(
                "Another submission holds this session and no stored result exists "
                "yet; the command may be running under that submission."
            ),
        )

    return SessionStatusResponse(
        session_id=session_id,
        status="still_running",
        detail=(
            "No stored result exists, and the row alone cannot tell whether the run "
            "was submitted, is in flight, or failed before any record was written; "
            "treat the outcome as unknown and do not rerun without reading the "
            "target's state first."
        ),
    )


@router.post(
    "/executors/{id}/execute",
    response_model=RelayResponse,
    status_code=status.HTTP_200_OK,
)
async def execute_command_on_executor(
    id: str,
    req: ExecuteRequest,
    request: Request,
    db: Session = Depends(get_db),
    auth_user: dict = Depends(require_role("read-write")),
) -> RelayResponse:
    """Relay command to executor over mTLS.

    1. Verify session exists and is not expired — past expiry this refuses NEW work only
    2. Verify session ownership/binding, executor not revoked, and claim the
       session atomically (single-use — completed sessions are refused, #513)
    3. Load wrapped secrets from session
    4. POST to executor's /execute endpoint (mTLS)
    5. Buffer response, mask output, return
    """
    # #449 AC2 — UNREACHABLE-AT-TIP, guard retained as defense-in-depth
    # (require_role("read-write") gate; sites here: :1533, :1572, :1723, :1752,
    # :1773).
    require_user_identity(auth_user)
    # #743 C-1 admission (refs #743, PB-367 C-1): the authorization decision this
    # ticket names. It runs BEFORE the #513 claim, so a refused agent admission
    # never burns the caller's single-use session — the same ordering rule the
    # revocation and certificate gates above already keep.
    _c1_agent_admission(request, db, auth_user, "dial/execute")
    from core.iam.models import ExecutionSession, Executor, SessionSecret

    # Lookup session
    session = db.query(ExecutionSession).filter(ExecutionSession.id == req.session_id).first()
    if session is None:
        raise HTTPException(status_code=404, detail="Session not found")

    # Verify session ownership
    if session.user_id != auth_user["user_id"]:
        raise HTTPException(status_code=403, detail="Session does not belong to user")

    # Verify session is bound to this executor
    if session.executor_id != id:
        raise HTTPException(status_code=403, detail="Session was created for a different executor")

    # PB-367 door-side refusal (#367). Past its expiry a work-session cannot START new
    # work: this is the whole reach of a check at this door. A command already admitted
    # at the relay below is not observable from here — the core's request ends at its own
    # relay fuse and the session marker rolls back with it — so nothing here stops or
    # interrupts a running command, and nothing here needs to: this refusal binds work
    # that has not started. It sits after the ownership/binding checks (so it never
    # describes another caller's session) and before the #513 claim (so a refusal never
    # burns the caller's single-use session), the same window the dial gates occupy.
    #
    # ``expires_at`` is read aware-once before it is compared. ``DateTime(timezone=True)``
    # hands back an aware value on PostgreSQL and a naive one on SQLite, and an aware >
    # naive comparison raises TypeError rather than refusing — the same normalization the
    # bearer-tier token gate performs in ``middleware/auth.py::_validate_token`` (#342).
    session_expiry = session.expires_at
    if session_expiry.tzinfo is None:
        session_expiry = session_expiry.replace(tzinfo=UTC)
    if session_expiry <= datetime.now(UTC):
        _record_relay_refusal_audit(
            request,
            session.id,
            id,
            auth_user,
            f"execution session expired at {session_expiry.isoformat()} — new work refused past expiry",
            outcome="refused_new_work_past_expiry",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"Execution session expired at {session_expiry.isoformat()} — new work refused "
                "past expiry. Start a new execution session; a command already running is not "
                "affected by this refusal."
            ),
        )

    # Load executor hostname (required for mTLS relay, non-nullable)
    executor = db.query(Executor).filter(Executor.id == id).first()
    if executor is None:
        raise HTTPException(status_code=404, detail="Executor not found")

    # Dial gate #2 (execute): the session may predate the revocation — the
    # shared state is re-checked at relay time, not only at session create.
    with for_site("dial/execute"):
        _rev = executor_revocation_state(db, id, executor_row=executor)
    if _rev.revoked:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Executor '{id}' is revoked ({_rev.reason}) — refusing to route execution",
        )

    # Dial gate #2b (#586 change C — the ruled status split): a revoked
    # credential is a 403, answered by the shared state immediately above; a
    # credential that CANNOT be dialled because the core holds no registered
    # certificate for it, or holds one that has expired, is an operational fault =
    # 503. Both read the CURRENT ``ExecutorCert`` record — neither re-implements
    # revocation semantics (that stays `server/revocation.py`'s job, and
    # `executor_revocation_state` above is the one call into it). Runs BEFORE the
    # #513 claim, so a refused dial never burns the caller's single-use session.
    #
    # Why this half is not "chain validation only": the relay POST below verifies the
    # executor's leaf against the Venya anchor and nothing else, so before this gate a
    # credential the core had stopped trusting at the record level was still dialled
    # and the failure surfaced as an unlabeled transport error.
    current_cert = db.query(ExecutorCert).filter(ExecutorCert.executor_id == id).first()
    if current_cert is None:
        _record_relay_refusal_audit(request, session.id, id, auth_user, "no registered certificate")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Executor '{id}' has no registered certificate — refusing to route execution",
        )
    server_config = getattr(request.app.state, "config", None)
    cert_tolerance = getattr(getattr(server_config, "clock_skew", None), "cert_tolerance_seconds", 0)
    # Same knob the executor-plane chain check reads (middleware/auth.py, cert
    # tolerance); a non-integer (no config object in a test harness) means 0, never
    # a MagicMock inside the timedelta below.
    if not isinstance(cert_tolerance, int):
        cert_tolerance = 0
    if is_expired(current_cert.not_after, cert_tolerance):
        _record_relay_refusal_audit(request, session.id, id, auth_user, "certificate expired")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Executor '{id}' certificate expired — refusing to route execution",
        )

    # Dial gate #3 (execute, #513): the session is single-use. The gates above
    # never read completed_at, so a session that already relayed stayed usable
    # for the rest of its 10-minute TTL — and two concurrent submissions both
    # passed every check. The claim below is the atomic form of that gate: it
    # stamps the completion marker in the SAME statement that checks it
    # (``_claim_execution_session``), BEFORE the relay is attempted.
    if _claim_execution_session(db, session.id, datetime.now(UTC)) == 0:
        # Either the row vanished (TTL cleanup claimed the ground first) or a
        # concurrent/earlier submission holds/used the marker. Re-read to name
        # the refusal honestly — the same 404 shape as the top-of-route miss.
        # expire() first: a bulk delete through another session leaves the
        # identity map holding a row that no longer exists.
        db.expire(session)
        if db.query(ExecutionSession).filter(ExecutionSession.id == req.session_id).first() is None:
            raise HTTPException(status_code=404, detail="Session not found")
        db.add(
            AuditEvent(
                event_type="execution_session_replay_refused",
                user_id=auth_user["user_id"],
                fields={
                    "session_id": session.id,
                    "executor_id": id,
                    "outcome": "refused_session_already_completed",
                },
                timestamp=datetime.now(UTC),
            )
        )
        # commit-before-raise: get_db's rollback after the raise must not
        # erase the refusal record (the #296 denial-audit idiom).
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Execution session already completed — one command per session",
        )

    # Load wrapped secrets from session
    secrets = db.query(SessionSecret).filter(SessionSecret.session_id == session.id).all()

    # Shape-derived env entries (ticket secret-shape-env-injection): only when
    # the session carries secrets — the metadata query is lazy so the common
    # no-secret path stays a single round-trip. shape=env:NAME derives a relay
    # env entry referencing the secret; shape=askpass derives the helper
    # wiring. Everything else stays file-injection only.
    env_entries: list[RelayEnvVar] = []
    askpass = False
    if secrets:
        from core.iam.models import Secret

        metas = {
            row.id: (row.meta or {})
            for row in db.query(Secret).filter(Secret.id.in_([s.secret_id for s in secrets])).all()
        }
        for ss in secrets:
            meta = metas.get(ss.secret_id, {})
            shape = meta.get("shape")
            if not isinstance(shape, str):
                continue
            if shape.startswith("env:"):
                # Newline pre-check on our own sentinel wrap ([VENYA:hash8]b64[/VENYA])
                # so the operator gets an actionable 422 HERE instead of a flat
                # executor-side 503 (the env-file format is line-based).
                try:
                    inner = ss.wrapped_value.split("]", 1)[1].rsplit("[/VENYA]", 1)[0]
                    plaintext = base64.b64decode(inner).decode("utf-8")
                except Exception:  # undecodable → the executor fails loudly later; never guessed here
                    plaintext = None
                if plaintext is not None and ("\n" in plaintext or "\r" in plaintext):
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                        detail=(
                            f"Secret id {ss.secret_id} (shape '{shape}') contains a newline — env shapes "
                            "are single-line only (the sandbox env-file format is line-based). Re-store "
                            "the value without embedded newlines, or use a file-based shape."
                        ),
                    )
                try:
                    env_entries.append(RelayEnvVar(var_name=shape[4:], secret_id=ss.secret_id))
                except ValueError as exc:  # contract validation (bad identifier)
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                        detail=f"Secret id {ss.secret_id} has an invalid env shape '{shape}': {exc}",
                    ) from exc
            elif shape == "askpass":
                askpass = True
                env_entries.append(RelayEnvVar(var_name="GIT_ASKPASS", literal_value=ASKPASS_HELPER_PATH))
                env_entries.append(RelayEnvVar(var_name="SSH_ASKPASS", literal_value=ASKPASS_HELPER_PATH))
                env_entries.append(
                    RelayEnvVar(
                        var_name="VENYA_ASKPASS_SECRET",
                        literal_value=f"/run/secrets/venya/{ss.secret_id}",
                    )
                )
                username = meta.get("username")
                if isinstance(username, str) and username:
                    env_entries.append(RelayEnvVar(var_name="VENYA_ASKPASS_USER", literal_value=username))

    # Version gate BEFORE dialing: never send the new wire fields to an
    # executor that cannot parse them (old daemons validate extra="forbid"
    # and would answer a mysterious 502 — fail loudly, name the upgrade).
    if env_entries or askpass:
        vt = _version_tuple(executor.version)
        if vt is None or vt < _ENV_SHAPE_MIN_VERSION:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=(
                    f"Executor '{id}' reports version "
                    f"{executor.version or 'unknown (pre-version-reporting daemon)'}, which predates "
                    "env-shape support (requires >= 0.1.0a13). Upgrade the executor (installer re-run) "
                    "or use a file-based shape."
                ),
            )

    # Build request payload via the frozen relay contract (venya_contract) — the
    # server and executor both import these models, so a one-sided field change is
    # an import/type error here, not a runtime 500 at the executor boundary.
    # command crosses as the structured argv list (#322 Q1=A1); the audit display text
    # is the RULED rendering the executor uses too, not a join (#332 raw pair, #733).
    display_command = render_command(req.command, bound_secret_paths(s.secret_id for s in secrets))
    payload = RelayRequest(
        session_id=session.id,
        command=req.command,
        secrets=[RelaySecret(secret_id=s.secret_id, wrapped_value=s.wrapped_value) for s in secrets],
        env=env_entries,
        askpass_helper=askpass,
    ).model_dump()
    if not env_entries and not askpass:
        # Byte-identical to the pre-env wire shape when no env shape is in play:
        # old executors keep parsing every regular request untouched.
        payload.pop("env", None)
        payload.pop("askpass_helper", None)

    # Construct executor URL from hostname
    executor_url = f"https://{executor.hostname}:8443/execute"

    # Set up mTLS client
    config = getattr(request.app.state, "config", None)
    ca_cert_path = str(Path(config.ca_dir) / "ca.crt") if config else None
    mtls_cert = config.mtls_cert if config else None
    mtls_key = config.mtls_key if config else None

    # #586 Slice 1 (ruled 2026-10-13): the dial carries a freshly minted CRL
    # and consults it AT THE HANDSHAKE. Preparing the list can fail (no CA manager,
    # DB stall, mint error, missing openssl for the hash-name pass) — under the
    # ruled posture that is a REFUSAL of this new dial, never a silent fallback to
    # the old CRL-less context. The message names the LIST, never a revocation.
    # Scope note (ruled boundary): this refuses the connection; it does not yank
    # work already in flight, and nothing here may be "hardened" into doing that
    # without a fresh ruling.
    #
    # #603 AC1 (this leg): the mint reads the LOCKABLE executor_cert_revocations table, and the
    # site's own house marker named that as the upgrade trigger. It now runs in a worker thread on its
    # OWN Session (the publish_once discipline), so a held table lock costs this dial a refusal, not
    # the whole core's event loop. The bound traded is the same one as the register arm: the reserved
    # liveness pool (SIZE=1, OVERFLOW=1, TIMEOUT=2.0) — a second concurrent mint during a stall is
    # refused in the shipped stale class below, logged and observable, never silently queued.
    try:
        crl_capath = await _dial_crl_store_offloaded(request, db)
    except HTTPException:
        raise  # _get_ca_manager's own 503 keeps its established wording
    except CRLPopulationExceedsCeiling:
        # #688: the population exceeds what the mint can state truthfully — the dial refuses
        # with the SAME sentence the served GET answers (one capacity state, both surfaces),
        # never the stale-list row: that names a read that could not be answered, and this
        # read was answered — the population is simply larger than the artifact.
        raise HTTPException(status_code=503, detail=CRL_CEILING_EXCEEDED_DETAIL)
    except (OSError, TypeError) as e:
        # Anchor unreadable/missing or config gone — the established #501 failure
        # class and wording, unchanged by this row; the store deliberately does NOT
        # relabel a missing CA as a revocation-list event.
        logger.warning("TLS misconfiguration: %s", e)
        raise HTTPException(status_code=503, detail="Server TLS misconfiguration")
    except Exception as e:
        logger.warning("Relay dial refused, %s: %s", _STALE_LIST_DETAIL, e)
        raise HTTPException(status_code=503, detail=_STALE_LIST_DETAIL)

    # OSError also catches ssl.SSLError (corrupt cert contents) — keep broad deliberately
    try:
        ssl_ctx = _build_relay_ssl_context(ca_cert_path, mtls_cert, mtls_key, crl_capath=crl_capath)
    except (OSError, TypeError) as e:
        logger.warning("TLS misconfiguration: %s", e)
        raise HTTPException(status_code=503, detail="Server TLS misconfiguration")

    # Call executor with mTLS
    try:
        async with httpx2.AsyncClient(verify=ssl_ctx, timeout=300) as client:
            response = await client.post(executor_url, json=payload)
            response.raise_for_status()
            result = response.json()
    except httpx2.ConnectError as e:
        # Walk cause chain (httpx may wrap SSLError/gaierror one or more levels deep)
        _c, _d = (e.__cause__ or e.__context__), 0
        while _c and _d < 5 and not isinstance(_c, (ssl.SSLError, socket.gaierror)):
            _c, _d = (_c.__cause__ or _c.__context__), _d + 1
        _crl_verdict = _dial_crl_verdict_for(_c) if isinstance(_c, ssl.SSLError) else None
        if _crl_verdict is not None:
            # #586 Slice 1: the CRL rode the handshake — say WHICH half failed. A
            # revoked leaf is a revocation ASSERTION (403, matching the dial gate's
            # ruled status split); an expired/missing list at verify time is the
            # stale class (503) and must never read as "revoked" (#603 lesson).
            _code, _status, _detail = _crl_verdict
            logger.warning("Relay dial refused by the TLS-layer CRL check (code %d): %s", _code, _c)
            raise HTTPException(status_code=_status, detail=_detail)
        if _c and isinstance(_c, ssl.SSLError):
            logger.warning("mTLS verification failed: %s", _c)
            raise HTTPException(status_code=503, detail="mTLS verification failed")
        if _c and isinstance(_c, socket.gaierror):
            logger.warning("Executor hostname does not resolve: %s", executor.hostname)
            raise HTTPException(
                status_code=503,
                detail=f"Executor hostname does not resolve: {executor.hostname}",
            )
        raise HTTPException(status_code=503, detail="Executor unreachable (connection refused)")
    except httpx2.TimeoutException:
        _record_relay_timeout_audit(
            request,
            session.id,
            id,
            display_command,
            auth_user["user_id"],
            auth_user.get("actor_type") or "human",
            auth_user.get("agent_id"),
        )
        raise HTTPException(status_code=503, detail="Executor timed out")
    except httpx2.RemoteProtocolError as e:
        # Executor died mid-response (e.g. daemon SEGV): peer closed without a
        # complete HTTP message. Sibling of ConnectError/TimeoutException under
        # TransportError — same 503 class (ticket d1-remote-protocol-error-500).
        logger.warning("Executor connection lost mid-response for session %s: %s", session.id, e)
        raise HTTPException(status_code=503, detail="Executor unreachable (connection lost mid-response)")
    except httpx2.TransportError as e:
        # #702: the rest of the TransportError family — ReadError, WriteError,
        # ProxyError, LocalProtocolError, CloseError, UnsupportedProtocol and the
        # bare parents — used to escape to a bare 500 while their siblings above
        # were classified. Every class under TransportError is a transport failure
        # (the MRO carries nothing else), so this arm answers the SAME 503
        # unreachable class as the connection-lost sibling: no new response shape.
        # #702 AC5a: the arm also journals the class it names — the sibling arms keep
        # their own ruled shapes (timeout has its own row; the other two record
        # nothing), so only this arm writes here, and it writes the class NAME only.
        _record_relay_transport_audit(
            request,
            session.id,
            id,
            display_command,
            auth_user["user_id"],
            auth_user.get("actor_type") or "human",
            auth_user.get("agent_id"),
            type(e).__name__,
        )
        logger.warning("Executor transport failure for session %s (%s): %s", session.id, type(e).__name__, e)
        raise HTTPException(status_code=503, detail="Executor unreachable (connection lost mid-response)")
    except httpx2.HTTPStatusError as e:
        logger.warning("Executor returned HTTP %d for session %s: %s", e.response.status_code, session.id, e)
        detail = GENERIC_RELAY_ERROR_DETAIL
        if e.response.status_code == 422:
            # Ticket policy-reject-flat-503 #410: the executor's 422 lane is
            # the CommandRejected reply — a pre-run policy/structural rejection
            # whose detail describes the CALLER's own command (the gates run
            # before injection; no secret material). Forward the reason so the
            # client can tell "policy said no" from a transport failure. All
            # other statuses keep the generic detail: the listener's 400 lane
            # echoes request fragments and must not be relayed onward verbatim.
            try:
                relay_detail = e.response.json().get("detail")
            except (ValueError, AttributeError, RuntimeError):
                relay_detail = None
            if isinstance(relay_detail, str) and relay_detail.startswith("Command rejected:"):
                detail = relay_detail
                # #424: the relayed pre-sandbox rejection must land on the core
                # ledger here — the only convergence point for both executor
                # gates (the spool copy only reaches core if the forwarder is
                # configured; see _record_rejection_audit).
                _record_rejection_audit(request, session.id, id, display_command, auth_user["user_id"], relay_detail)
        elif e.response.status_code == 503:
            # #697 OPTION 1 (ruled 2026-10-23): forward the listener's HONEST
            # operational-fault refusal, so the one component that knew what happened is
            # the sentence the operator reads. Gated by the shared opening, not by an
            # exact-sentence list, because both 503 refusals in relay_listener.py are
            # allowed to be re-worded while keeping the class name. This is a SEPARATE
            # class from the #410 422 lane and it records NO rejection audit: nothing was
            # rejected on policy — the daemon could not answer. Everything else on this
            # status keeps the generic detail (the #410 control stands).
            fault_detail = _relay_refusal_detail(e.response)
            if isinstance(fault_detail, str) and fault_detail.startswith(OPERATIONAL_FAULT_DETAIL_PREFIX):
                detail = fault_detail
        if detail == GENERIC_RELAY_ERROR_DETAIL and e.response.status_code in _RELAY_REFUSAL_STATUSES:
            # #697 AC3 — the un-forwarded half is at least recoverable. Logged as STRUCTURE
            # only (byte length + a 12-hex digest prefix), never the text, because a body on
            # this hop can be the listener's 400-class echo lane carrying request fragments,
            # and prefixless content is invisible to the RedactingFormatter layer-2 (the #11
            # class, same reasoning as the response-shape arm below). The length and digest
            # let a reader CONFIRM which shipped literal arrived by hashing the candidate,
            # and prove a detail that is NOT one of them — with zero chance of writing an
            # echoed secret to the journal.
            logger.warning(
                "Relay %d detail not forwarded for session %s (generic served) — shape: %s",
                e.response.status_code,
                session.id,
                _relay_detail_shape(_relay_refusal_detail(e.response)),
            )
        raise HTTPException(status_code=e.response.status_code, detail=detail)

    # Validate executor response shape before any field access
    try:
        result = RelayResponse(**result).model_dump()
    except ValidationError as e:
        # Body-fragment-free log (sec-secret-redaction-log-leaks #11): the
        # ValidationError repr embeds input_value= fragments of the relay
        # RESPONSE body — this hop must never reach a logger (Stage-2 sign-off
        # invariant), and prefixless content is invisible to the
        # RedactingFormatter layer-2. Log the offending field names + error
        # types only (diagnosability kept, body dropped).
        scrubbed = ", ".join(f"{'.'.join(str(p) for p in err['loc'])}: {err['type']}" for err in e.errors())
        logger.warning("Invalid executor response for session %s (fields: %s)", session.id, scrubbed)
        raise HTTPException(status_code=502, detail="Invalid response from executor")

    # AUDIT EVENT: Command executed
    now = datetime.now(UTC)
    audit_event = AuditEvent(
        event_type="command_executed",
        user_id=auth_user["user_id"],
        # #743 AC-D / bar 4: the agent's act is NAMED in the trail, separable from the
        # grantor's (same posture as the session-created row above: 'agent' + handle for an
        # agent caller, 'human' for a human-session caller, NULL only for rows predating
        # the stamp — 625).
        actor_type=auth_user.get("actor_type") or "human",
        actor_agent_id=auth_user.get("agent_id"),
        fields={
            "session_id": session.id,
            "executor_id": id,
            "command": display_command,
            "exit_code": result["exit_code"],
            "masked_count": result.get("masked_count", 0),
        },
        timestamp=now,
    )
    db.add(audit_event)

    # AUDIT EVENT: egress refused. A separate row beside the executed one, not a rewrite
    # of it: the command ran and the proxy answered it, so `command_executed` with
    # `exit_code=0` is a true statement about the process and a misleading sole record of
    # the run. This is the half of the trail that used to read "ran normally" for a
    # destination the sandbox was never given a path to. Fields carry the refused
    # destination as the runtime named it; nothing else is added and no output crosses
    # into the trail here.
    if result["egress_denied"]:
        db.add(
            AuditEvent(
                event_type="egress_denied",
                user_id=auth_user["user_id"],
                fields={
                    "session_id": session.id,
                    "executor_id": id,
                    "command": display_command,
                    "exit_code": result["exit_code"],
                    "egress_host": result["egress_denied_host"],
                },
                timestamp=now,
            )
        )

    # AUDIT EVENT: the egress record could not be read (#805). Its own row, and not a denial row:
    # the runtime answered and venya could not parse the answer, which says something about the
    # instrument and nothing about the traffic. The half of the trail this closes is the one a
    # reader cannot see from the caller's stream — without it the trail carries a sole
    # `command_executed` row and reads the same for a run with nothing refused and a run whose
    # policy log venya could not read. No destination is carried, because none was ever named.
    if result["egress_log_unreadable"]:
        db.add(
            AuditEvent(
                event_type="egress_log_unreadable",
                user_id=auth_user["user_id"],
                fields={
                    "session_id": session.id,
                    "executor_id": id,
                    "command": display_command,
                    "exit_code": result["exit_code"],
                },
                timestamp=now,
            )
        )

    # Mark session as completed via a bulk UPDATE that tolerates a row that vanished
    # mid-execute (ticket execute-stale-session-update-500) — an ORM flush here raised
    # StaleDataError -> 500 after the command already ran. The audit event above commits
    # atomically in the same transaction.
    _mark_execution_session_completed(db, session.id, display_command, req.command, now, result)
    db.commit()

    return RelayResponse(**result)


# --- #697 OPTION 1: what a relay error is allowed to SAY (ruled 2026-10-23) ------
#
# THESE THREE NAMES SIT AT THE FOOT OF THE MODULE ON PURPOSE. `docs/beta-known-limitations.md`
# is a machine-guarded page: every `file:line` coordinate it prints must still land on the symbol
# it names (test_beta_terms_cite_interlock.py::test_pins_match_the_tree_they_claim_at_when_pinned,
# live whenever a cited file moves), and the highest coordinate it prints into THIS file is :2042.
# Measured at `4f6339fb`: inserting one line at :60 reddens that cell with 9 mismatches. New
# module-level code therefore goes below every cite, and only the relay arm itself (2086-2130) is
# edited above that line. Re-pinning the page is a CUT-COMMIT act by generator, never a worker
# leg's hand-edit — so this block moves itself out of the way instead of moving the page.
#
#: The detail the core substitutes for every relay error it does not recognise. Named, because
#: the AC3 log predicate below compares against it and a re-typed literal drifts.
GENERIC_RELAY_ERROR_DETAIL = "Executor returned an error"

#: The shared opening of the executor relay listener's two honest operational-fault refusals —
#: `REFUSE_NO_ANSWER` ("… no revocation answer received this boot …") and `REFUSE_NOT_WIRED`
#: ("… the relay listener holds no daemon state, so revocation cannot be consulted at all") in
#: `packages/executor/src/executor/relay_listener.py`. Restated here, NOT imported: this package
#: must not import `executor`, and `venya-contract` carries no refusal literals at all, so a
#: shared constant there would be a NEW contract concept and is out of this row's scope.
#: DRIFT RISK, STATED PLAINLY: if either sentence changes its OPENING, this door stops forwarding
#: it silently — the operator is back to the generic detail and nothing fails. That is what
#: `tests/test_relay_503_relay_697.py::test_server_prefix_matches_both_executor_literals` exists
#: to catch; it reads the executor source as text, so it goes RED on a re-worded sentence.
OPERATIONAL_FAULT_DETAIL_PREFIX = "503 OPERATIONAL FAULT — "

#: The statuses whose relay bodies are the listener's own honest refusals. AC3 logs the
#: un-forwarded half only on these, and on nothing else: the listener's 400 lane is where a
#: detail echoes a request fragment, so every other status keeps the shipped log line as-is.
_RELAY_REFUSAL_STATUSES = (422, 503)


def _relay_refusal_detail(response: httpx2.Response) -> object:
    """The relay body's ``detail`` value, or None — never raises.

    Same guard set the #410 arm uses (the shipped 422 arm is byte-unchanged; this one is the
    #697 503 lane's copy), so a non-JSON body or a JSON document that is not an object degrades
    to the generic detail instead of turning a 503 into a 500.
    """
    try:
        return response.json().get("detail")
    except (ValueError, AttributeError, RuntimeError):
        return None


def _relay_detail_shape(detail: object) -> str:
    """A STRUCTURE-ONLY description of an un-forwarded detail: bytes and a digest prefix.

    masker law, applied to a log line — length and ``sha256`` prefix, never the text. The value
    is enough to CONFIRM which shipped literal arrived (hash the candidate and compare) and to
    prove that the body was not one of them, and it cannot carry an echoed request fragment or a
    secret onward into the journal.
    """
    if not isinstance(detail, str):
        return "no string detail" if detail is None else f"non-string detail type={type(detail).__name__}"
    raw = detail.encode("utf-8", "surrogatepass")
    return f"chars={len(raw)} sha256={hashlib.sha256(raw).hexdigest()[:12]}"


# ---------------------------------------------------------------------------------------
# #743 — the agent attestation door: mint / renew / redeem, and the C-1 admission check
#
# The four adopted decisions (R-3334) compose here:
#   Decision 1 — owner-session-bound attestation at redemption, evidence stored: the
#       registry row carries what was challenged (the server-issued nonce), against which
#       session credential (anchor id + jti), when (attested_at), and the verified bit.
#       The challenge covers redemption AND renewal — a renew re-issues the nonce and the
#       host must answer the NEW one; renewal without the same proof is refused.
#   Decision 2 — the credential type references the verified binding (agent_pk -> agents)
#       and stores no owner claim of its own: type and transport are one design.
#   Decision 3 — the C-1 admission check below, with its mandatory paired negative at the
#       real middleware path (tests), fail-closed posture, and the named refusal family
#       (metrics.AGENT_ADMISSION_REFUSALS_TOTAL, vocabulary decided with the family).
#   Decision 4 — the credential's expires_at is DERIVED from the owning session's expiry
#       at mint and fixed there; C-1 is session live AND now < derived expiry AND
#       now < cap; the effective ceiling is min(cap, derived lifetime).
#       AMENDED by PB-367 agent-renew (the settled design, decisions.md ~21:0xZ):
#       expires_at is the credential's OWN clock — issued_at + the lifetime constant, set
#       at issuance and re-set at every renewal; C-1 reads the owning session's ROW
#       EXISTENCE (revocation deletes it — the kill switch) and the grantor's active state,
#       never the session's liveness; the ceiling is min(cap, own lifetime).
# ---------------------------------------------------------------------------------------

#: The posture closed set — the same four literals the registry's CHECK constraint names
#: (chk_agents_posture_class). A fifth is not a shape this release names (R1.2/R1.4).
_AGENT_POSTURE_CLASSES: tuple[str, ...] = (
    "plain-disk",
    "encrypted-volume",
    "hardware-backed-tpm",
    "hardware-backed-vtpm",
)

#: b1: the enrollment token is SHORT-lived. Ten minutes matches the execution-session TTL
#: precedent already in this file; the ceremony completes or the token dies.
_AGENT_ENROLLMENT_TTL = timedelta(minutes=10)

#: PB-367 agent-renew: the credential's OWN lifetime clock — set at issuance (redemption) and
#: re-set at every renewal, no longer the anchor session's expiry. The settled word (decisions.md,
#: ~21:0xZ): "15 mins sounds reasonable. do it." — the fix is the UN-CHAINING plus agent-initiated
#: renewal, NOT a longer lifetime: the credential stays short-lived on the harness box.
_AGENT_CREDENTIAL_LIFETIME = timedelta(minutes=15)

#: The attestation message the host key signs: domain-separated, bound to the agent and to
#: the server-issued nonce. Signing anything else proves nothing about THIS redemption.
_AGENT_ATTESTATION_DOMAIN = "venya-agent-redemption"

#: curve name → the hash the product signs ECDSA with for it (the CLI mirrors this map;
#: a curve outside it is refused, never guessed — the same rule the policy names).
_AGENT_KEY_HASHES: dict[str, type] = {
    "secp256r1": hashes.SHA256,
    "secp384r1": hashes.SHA384,
    "secp521r1": hashes.SHA512,
}


def _as_utc(value: datetime) -> datetime:
    """Normalize a datetime read back from a store to aware UTC.

    SQLite has no timestamptz; the #342 rule — an aware/naive comparison must never
    TypeError into a 500. PG rows come back aware and pass through unchanged.
    """
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value


def _hash_enrollment_token(token: str) -> str:
    """The at-rest form of an enrollment token: sha256 lowercase hex, the family's shape."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _attestation_message(agent_id: str, challenge: str) -> str:
    """The exact message the host key signs at redemption/renewal — domain-separated."""
    return f"{_AGENT_ATTESTATION_DOMAIN}:{agent_id}:{challenge}"


def _load_host_public_key(public_key_pem: str):
    """Parse the presented host public key and apply the product's key-family policy.

    The family rule is the shipped one (ACCEPTED_KEY_FAMILIES: ECDSA signing keys; EdDSA is
    the policy's excluded family) — the host key is the verified identity (d1), so it is
    held to the same policy the CA holds a CSR to.
    """
    try:
        key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
    except Exception:
        raise HTTPException(
            status_code=400,
            detail="public_key_pem is not a readable PEM public key — the ceremony refuses a claim it cannot hash",
        ) from None
    if not is_accepted_key_family(key):
        raise HTTPException(
            status_code=400,
            detail=f"host key family refused — {family_refusal_sentence(type(key).__name__)}",
        )
    return key


def _host_key_fingerprint(key) -> str:
    """sha256 lowercase hex of the key's DER SubjectPublicKeyInfo — the registry's binding unit."""
    der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def _verify_attestation_signature(public_key_pem: str, message: str, signature_b64: str) -> bool:
    """Verify the host-key signature over the challenged message. False on ANY failure.

    The verify is the attestation's whole content: a True here means the presenter held
    the private half of the key whose public half the registry bound at mint. Every
    failure mode — bad base64, bad PEM, curve outside the product's family, wrong key,
    tampered message — answers False and the caller refuses; none of them is distinguishable
    to the caller, and none leaks which arm failed beyond the refusal itself.
    """
    try:
        key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
        signature = base64.b64decode(signature_b64, validate=True)
        if not isinstance(key, ec.EllipticCurvePublicKey):
            return False
        hash_cls = _AGENT_KEY_HASHES.get(key.curve.name)
        if hash_cls is None:
            return False
        key.verify(signature, message.encode("utf-8"), ec.ECDSA(hash_cls()))
        return True
    except Exception:
        return False


class AgentMintRequest(BaseModel):
    """Request body for POST /agents/mint — the grantor's ceremony opens the binding."""

    model_config = {"extra": "forbid"}  # repo-wide extra=forbid ruling (#357)

    agent_name: str = Field(..., min_length=1, max_length=128, description="The name being authorised (bar 3)")
    posture_class: str = Field(..., description="The declared key-persistence shape (R1.3)")
    public_key_pem: str = Field(..., min_length=1, description="The agent host's public key — the binding unit (d1)")

    @field_validator("posture_class")
    @classmethod
    def _posture_closed_set(cls, v: str) -> str:
        if v not in _AGENT_POSTURE_CLASSES:
            raise ValueError(
                f"posture_class must be one of {list(_AGENT_POSTURE_CLASSES)} — a fifth shape is not named by this release"
            )
        return v


class AgentRedeemRequest(BaseModel):
    """Request body for POST /agents/redeem — the host answers the challenge.

    The enrollment token IS the credential for this call (b1): single-use, hashed at
    rest, short-lived, bound to one registry row. The signature proves possession of
    the private half of the key the registry bound at mint.
    """

    model_config = {"extra": "forbid"}

    enrollment_token: str = Field(..., min_length=1, description="The single-use token the mint returned")
    public_key_pem: str = Field(..., min_length=1, description="The host public key — must BE the registered key")
    signature: str = Field(..., min_length=1, description="base64 ECDSA signature over the attestation message")


def _agent_ceremony_guard(auth_user: dict) -> None:
    """Mint is a HUMAN act (constraint 2: the human act stays human).

    An agent credential acts as its grantor at the role gate — that is the derived
    authority this feature rules — so the mint route refuses the agent plane explicitly
    here. Renewal is no longer behind this guard: PB-367 agent-renew made renewal the
    agent's OWN act with its own credential, and the renew route gates its plane itself.
    """
    if auth_user.get("actor_type") == "agent":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Agent credentials cannot mint — the ceremony is the grantor's own human act",
        )


def _mint_anchor(db: Session, auth_user: dict) -> IamSession:
    """The session the binding is made against: the caller's own, read at this moment.

    Fail-closed: an identity carrying no session row anchors nothing and refuses. The
    anchor's expires_at is the DERIVED-lifetime source (Decision 4) — captured here,
    fixed into the credential at issuance, never moved by a later refresh.
    """
    session_id = auth_user.get("session_id")
    owner = db.get(IamSession, session_id) if session_id is not None else None
    if owner is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="The mint ceremony anchors to the grantor's own session; this identity carries no session row",
        )
    return owner


def _issue_ceremony_token(db: Session, agent: Agent, now: datetime) -> str:
    """Rotate the single-use enrollment token + challenge on the registry row. Returns the token."""
    token = get_secure_token(32)
    agent.enrollment_token_hash = _hash_enrollment_token(token)
    agent.enrollment_expires_at = now + _AGENT_ENROLLMENT_TTL
    agent.enrollment_used_at = None
    agent.attestation_challenge = os.urandom(32).hex()
    return token


@router.post("/agents/mint", status_code=status.HTTP_201_CREATED)
async def mint_agent(
    req: AgentMintRequest,
    request: Request,
    db: Session = Depends(get_db),
    auth_user: dict = Depends(require_role("read-write")),
) -> dict:
    """Open the binding: the grantor's session authorises a named agent principal (PB-367 b1).

    The mint does NOT issue a credential. It records the principal, captures the anchor
    (the presenting session and its expiry AT THIS MOMENT — fixed there, Decision 4), and
    issues the challenge the host key must answer. The credential is issued only at
    redemption, over a verified attestation (Decision 1): a mint attempt that carries no
    host attestation produces no usable agent — the registry row stays unverified and the
    C-1 door check refuses its credential if one were ever planted.
    """
    require_user_identity(auth_user)
    _agent_ceremony_guard(auth_user)

    key = _load_host_public_key(req.public_key_pem)
    fingerprint = _host_key_fingerprint(key)
    owner = _mint_anchor(db, auth_user)
    now = datetime.now(UTC)

    agent = Agent(
        agent_id=uuid4().hex,
        agent_name=req.agent_name,
        grantor_user_id=auth_user["user_id"],
        keypair_fingerprint=fingerprint,
        posture_class=req.posture_class,
        created_at=now,
        attestation_verified=False,
        attested_at=None,
        anchor_session_id=owner.id,
        anchor_token_jti=owner.access_token_jti,
        anchor_session_expires_at=_as_utc(owner.expires_at),
    )
    token = _issue_ceremony_token(db, agent, now)
    db.add(agent)
    db.add(
        AuditEvent(
            event_type="agent_minted",
            user_id=auth_user["user_id"],
            actor_type="human",
            fields={
                "agent_id": agent.agent_id,
                "agent_name": req.agent_name,
                "posture_class": req.posture_class,
                "keypair_fingerprint": fingerprint,
                "anchor_session_id": owner.id,
                "anchor_token_jti": owner.access_token_jti,
                "enrollment_expires_at": (now + _AGENT_ENROLLMENT_TTL).isoformat(),
            },
            timestamp=now,
        )
    )
    db.commit()

    return {
        "agent_id": agent.agent_id,
        "agent_name": agent.agent_name,
        "grantor_user_id": agent.grantor_user_id,
        "posture_class": agent.posture_class,
        "keypair_fingerprint": fingerprint,
        "enrollment_token": token,
        "enrollment_expires_at": agent.enrollment_expires_at.isoformat(),
        "challenge": agent.attestation_challenge,
        "attestation_message": _attestation_message(agent.agent_id, agent.attestation_challenge),
    }


@router.post("/agents/renew")
async def renew_agent(
    request: Request,
    db: Session = Depends(get_db),
    auth_user: dict = Depends(require_role("read-write")),
) -> dict:
    """Renewal is the AGENT'S OWN ACT with its own credential (PB-367 agent-renew).

    The agent presents its current credential — the bearer the middleware identified, named
    here as ``agent_credential_id``. The shipped C-1 admission check runs at this door
    (site ``agents/renew``) and answers whether the grant is in force and the credential
    usable: verified binding, owning-session ROW present (revocation deletes it — the kill
    switch stays live), grantor user active, before the credential's OWN expiry, under the
    cap, and not superseded. Only when that check passes does core re-issue: a fresh
    credential on a fresh lifetime clock, the presented one stamped superseded, the
    registry row UNTOUCHED — no re-anchor, no re-challenge. The old ceremony made the host
    key re-prove the binding at redemption; this door proves possession of the credential,
    and a different host key still requires a new mint.

    A human caller is refused here: the grantor's surface is the mint ceremony. At or after
    the credential's own expiry the same C-1 arm refuses with the expiry sentence — the
    re-grant ceremony (the owner's keypress) is the repair, never a late renewal.
    """
    require_user_identity(auth_user)
    if auth_user.get("actor_type") != "agent":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Renewal is the agent's own act with its own credential — a human re-grant is a new mint ceremony",
        )

    # Grant-in-force and credential-usable IS the shipped door check: one composition, one
    # refusal family, one audit trail — the renew door adds no second opinion.
    _c1_agent_admission(request, db, auth_user, "agents/renew")

    now = datetime.now(UTC)
    cred = db.query(AgentCredential).filter(AgentCredential.id == auth_user.get("agent_credential_id")).first()
    if cred is None:
        # C-1 read this row seconds ago in the same session; a row gone now is a state the
        # door cannot re-issue from — refuse, never guess.
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="The presenting credential row is no longer readable — run the re-grant ceremony",
        )
    agent = db.query(Agent).filter(Agent.id == cred.agent_pk).first()
    if agent is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="The credential's registry row is gone — run the re-grant ceremony",
        )

    # #920 H3: the plaintext exists only here and in the response below — the
    # stored column is its hash, so a database read yields nothing admissible.
    renewed_plain = get_secure_token(32)
    renewed = AgentCredential(
        agent_pk=agent.id,
        token_hash=hash_token(renewed_plain),
        issued_at=now,
        # The OWN clock: set at this renewal, independent of any session's state.
        expires_at=now + _AGENT_CREDENTIAL_LIFETIME,
        # The anchor evidence carries forward unchanged — the grant ceremony's record.
        owning_session_id=cred.owning_session_id,
        owning_token_jti=cred.owning_token_jti,
    )
    cred.superseded_at = now
    db.add(renewed)
    db.flush()
    db.add(
        AuditEvent(
            event_type="agent_credential_renewed",
            user_id=agent.grantor_user_id,
            actor_type="agent",
            actor_agent_id=agent.agent_id,
            fields={
                "agent_id": agent.agent_id,
                "credential_id": renewed.id,
                "superseded_credential_id": cred.id,
                "issued_at": renewed.issued_at.isoformat(),
                "expires_at": renewed.expires_at.isoformat(),
            },
            timestamp=now,
        )
    )
    db.commit()

    return {
        "agent_id": agent.agent_id,
        "agent_name": agent.agent_name,
        "grantor_user_id": agent.grantor_user_id,
        "credential": {
            "token": renewed_plain,
            "issued_at": renewed.issued_at.isoformat(),
            "expires_at": renewed.expires_at.isoformat(),
            "superseded_credential_id": cred.id,
        },
    }


@router.post("/agents/redeem")
async def redeem_agent(
    req: AgentRedeemRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> dict:
    """Redemption: the host key answers the server-issued challenge, and the binding is
    ATTESTED — verified bit plus its evidence face — before any credential exists.

    Public by design (the middleware's PUBLIC_PATHS): the enrollment token IS the
    credential for this one call — single-use, hashed at rest, ten minutes, bound to one
    registry row. The agent host never holds the owner's session (constraint 1). The
    credential issued here carries its OWN lifetime clock — issued_at + the lifetime
    constant (PB-367 agent-renew un-chained it from the anchor; the anchor columns remain
    as the grant ceremony's evidence).
    """
    now = datetime.now(UTC)
    agent = db.query(Agent).filter(Agent.enrollment_token_hash == _hash_enrollment_token(req.enrollment_token)).first()
    if agent is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Enrollment token is unknown — nothing was minted for it",
        )
    if agent.enrollment_used_at is not None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Enrollment token was already redeemed — it is single-use; a renewal is a fresh ceremony",
        )
    expires = _as_utc(agent.enrollment_expires_at) if agent.enrollment_expires_at is not None else None
    if expires is None or expires < now:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Enrollment token expired — a new ceremony at the workstation is required",
        )

    # The re-presented key must BE the registered key (d1 §4: no silent re-binding — the
    # mechanism by which a stolen agent slot walks to another machine).
    key = _load_host_public_key(req.public_key_pem)
    if _host_key_fingerprint(key) != agent.keypair_fingerprint:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Host key does not match the registered binding — a new host key requires a new ceremony",
        )

    # The challenge: the host signs the server-issued nonce, domain-separated to this
    # agent. A replayed proof from an earlier ceremony answers a nonce the row no longer
    # holds, and fails here.
    message = _attestation_message(agent.agent_id, agent.attestation_challenge or "")
    if not _verify_attestation_signature(req.public_key_pem, message, req.signature):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Attestation signature does not verify against the challenged nonce — refusing to attest",
        )

    # Fail-closed on the anchor: an issuance without a complete mint anchor would leave the
    # credential no owning-session row for the C-1 check to read and no evidence to read
    # back — refuse, never guess.
    if agent.anchor_session_id is None or agent.anchor_token_jti is None or agent.anchor_session_expires_at is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Registry row carries no mint anchor — refusing to issue a credential with no owning-session row for the door to check",
        )

    # ATTEST: the evidence face is written in the same transaction as the verified bit.
    agent.attestation_verified = True
    agent.attested_at = now
    agent.enrollment_used_at = now

    # #920 H3: the plaintext exists only here and in the response below — the
    # stored column is its hash, so a database read yields nothing admissible.
    credential_plain = get_secure_token(32)
    credential = AgentCredential(
        agent_pk=agent.id,
        token_hash=hash_token(credential_plain),
        issued_at=now,
        # PB-367 agent-renew: the credential's OWN clock — set at issuance, re-set at every
        # renewal. The anchor session's expiry no longer derives it; the anchor stays as the
        # grant ceremony's evidence, and C-1 reads the owning-session ROW's existence (the
        # kill switch), never its liveness.
        expires_at=now + _AGENT_CREDENTIAL_LIFETIME,
        owning_session_id=agent.anchor_session_id,
        owning_token_jti=agent.anchor_token_jti,
    )
    db.add(credential)
    db.flush()
    db.add(
        AuditEvent(
            event_type="agent_credential_issued",
            user_id=agent.grantor_user_id,
            actor_type="agent",
            actor_agent_id=agent.agent_id,
            fields={
                "agent_id": agent.agent_id,
                "credential_id": credential.id,
                "issued_at": now.isoformat(),
                "expires_at": credential.expires_at.isoformat(),
                "owning_session_id": credential.owning_session_id,
                "owning_token_jti": credential.owning_token_jti,
                "keypair_fingerprint": agent.keypair_fingerprint,
                "attested_at": now.isoformat(),
            },
            timestamp=now,
        )
    )
    db.commit()

    return {
        "agent_id": agent.agent_id,
        "agent_name": agent.agent_name,
        "grantor_user_id": agent.grantor_user_id,
        "posture_class": agent.posture_class,
        "keypair_fingerprint": agent.keypair_fingerprint,
        "attestation": {
            "verified": True,
            "attested_at": now.isoformat(),
            "challenge": agent.attestation_challenge,
            "anchor_session_id": agent.anchor_session_id,
            "anchor_token_jti": agent.anchor_token_jti,
        },
        "credential": {
            "token": credential_plain,
            "issued_at": credential.issued_at.isoformat(),
            "expires_at": credential.expires_at.isoformat(),
            "owning_session_id": credential.owning_session_id,
        },
    }


def _agent_refusal_detail(reason: str, expires_at: datetime | None = None, cap: timedelta | None = None) -> str:
    """The operator-visible refusal wording, per reason.

    The derived-expiry sentence is (c) §4.1's hard constraint verbatim in shape: the
    refusal reads as EXPIRY and names the repair — a new ceremony at the workstation —
    because an operator who cannot tell "expired, needs ceremony" from "broken" rebuilds
    the host, and a rebuild changes the key and invalidates the credential further.
    """
    if reason == "derived_expiry":
        when = expires_at.strftime("%Y-%m-%d %H:%M UTC") if expires_at is not None else "its issuance-time bound"
        return f"Agent authorization expired on {when}; a new ceremony at the workstation is required."
    if reason == "superseded":
        return (
            "Agent admission refused: this credential was superseded by a newer renewal — present the "
            "newest credential; if it is lost, a new ceremony at the workstation is required."
        )
    if reason == "cap_exceeded":
        cap_s = f" ({int(cap.total_seconds())}s)" if cap is not None else ""
        return (
            f"Agent admission refused: the deployment agent session cap{cap_s} is reached for this "
            "credential; a new ceremony at the workstation is required."
        )
    if reason == "session_absent":
        return (
            "Agent admission refused: the owning session record is absent — the grant was revoked "
            "(logout or user deletion removes the row) or the row was purged; refusing fail-closed; "
            "a new ceremony at the workstation is required."
        )
    if reason == "session_dead":
        return (
            "Agent admission refused: the grantor user is no longer active (disabled, pending, or "
            "gone); a new ceremony at the workstation is required."
        )
    if reason == "binding_unverified":
        return (
            "Agent admission refused: the credential's attestation binding is not verified — "
            "the registry evidence is absent or incomplete; refusing fail-closed."
        )
    if reason == "cap_unreadable":
        return (
            "Agent admission refused: the stored agent session cap is not a usable policy value — "
            "refusing rather than guessing; repair it with the write path, never by reading past it."
        )
    return (
        "Agent admission refused: the admission check could not consult the session state "
        "(core unavailable); refusing fail-closed."
    )


def _record_agent_refusal_audit(
    request: Request,
    auth_user: dict,
    site: str,
    reason: str,
    credential_id: int | None,
    owning_session_id: int | None,
) -> None:
    """Best-effort agent_admission_refused row — standalone transaction, #296 idiom.

    The request's get_db session rolls back when the 403 unwinds, so the refusal record
    rides its own session: a refusal that erased itself would leave the metric counting
    a row nobody can read. Failures are swallowed and logged — the refusal stands either
    way; the row is the trail's copy, never the decision's authority.
    """
    backend = getattr(request.app.state, "backend", None)
    if backend is None:
        return
    db = backend.get_session()
    try:
        db.add(
            AuditEvent(
                event_type="agent_admission_refused",
                user_id=auth_user.get("user_id"),
                actor_type="agent",
                actor_agent_id=auth_user.get("agent_id"),
                fields={
                    "site": site,
                    "reason": reason,
                    "credential_id": credential_id,
                    "owning_session_id": owning_session_id,
                },
                timestamp=datetime.now(UTC),
            )
        )
        db.commit()
    except Exception:
        db.rollback()
        logger.exception("Agent admission refusal audit write failed at site %s", site)
    finally:
        db.close()


def _c1_agent_admission(request: Request, db: Session, auth_user: dict, site: str) -> None:
    """The C-1 admission check (refs #743, PB-367 C-1 / R-3334 Decision 3+4; composition
    amended by PB-367 agent-renew under the settled design (decisions.md ~21:0xZ)).

    For an AGENT caller this door admits the act only while ALL of hold:

        binding verified  AND  not superseded  AND  owning-session row present
        AND  grantor user active  AND  now < the credential's OWN expiry  AND  now < cap

    — the effective ceiling is min(cap, the credential's own lifetime). The session-liveness
    probe Decision 4 condition 2 mandated is REMOVED by that same settled design: the door
    reads the owning session's EXISTENCE (revocation deletes the row — the kill switch stays
    live, and absence still refuses fail-closed) and the grantor's active state; the session's
    idle expiry no longer ends the agent's reach. The credential's own clock (issued_at + the
    lifetime constant, re-set at every renewal) is what bounds it.

    FAIL-CLOSED, in the ruling's own words: when the door cannot consult the session
    state — core unreachable, session record absent — the check REFUSES. Every refusal
    arm names one reason from the frozen vocabulary (metrics.AGENT_ADMISSION_REFUSAL_
    REASONS), increments the named family, writes the audit row, and answers 403.

    A non-agent caller returns before any read: this check grants nothing and widens
    nothing on the human plane.

    The residual this composition does NOT close, named per Decision 4 condition 3:
    between admission checks a revoked agent lives until its next door contact — zeroing
    that window is a revocation-propagation question for its own row (#910 / PB-367 C-4),
    never smuggled into this check.
    """
    if auth_user.get("actor_type") != "agent":
        return

    now = datetime.now(UTC)
    reason: str | None = None
    credential_id: int | None = None
    owning_session_id: int | None = None
    expires_at: datetime | None = None
    cap: timedelta | None = None

    try:
        cred = db.query(AgentCredential).filter(AgentCredential.id == auth_user.get("agent_credential_id")).first()
        if cred is None:
            # The middleware identified this token seconds ago; a row gone by the time
            # the door reads it is a binding that cannot be read back as verified.
            reason = "binding_unverified"
        else:
            credential_id = cred.id
            owning_session_id = cred.owning_session_id
            agent = db.query(Agent).filter(Agent.id == cred.agent_pk).first()
            evidence_complete = (
                agent is not None
                and bool(agent.attestation_verified)
                and agent.attested_at is not None
                and agent.attestation_challenge is not None
                and agent.anchor_session_id is not None
                and agent.anchor_token_jti is not None
            )
            if not evidence_complete:
                reason = "binding_unverified"
            elif cred.superseded_at is not None:
                # PB-367 agent-renew rotation: a renewal re-issues from the credential it
                # presents and stamps it here; only the newest credential is admitted.
                reason = "superseded"
            else:
                owner = db.get(IamSession, cred.owning_session_id)
                if owner is None:
                    reason = "session_absent"
                else:
                    from core.iam.session_manager import is_user_active

                    if not is_user_active(owner.user):
                        reason = "session_dead"
                    else:
                        expires_at = _as_utc(cred.expires_at)
                        if now >= expires_at:
                            reason = "derived_expiry"
                        else:
                            try:
                                cap = read_agent_session_cap(db)
                            except AgentSessionCapError:
                                reason = "cap_unreadable"
                            else:
                                if now >= _as_utc(cred.issued_at) + cap:
                                    reason = "cap_exceeded"
    except AgentSessionCapError:
        reason = "cap_unreadable"
    except Exception:
        # Fail-closed: a check that cannot consult the state it guards refuses.
        reason = "core_unavailable"

    if reason is None:
        return

    metrics.AGENT_ADMISSION_REFUSALS_TOTAL.labels(site=site, actor_type="agent", reason=reason).inc()
    _record_agent_refusal_audit(request, auth_user, site, reason, credential_id, owning_session_id)
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail=_agent_refusal_detail(reason, expires_at=expires_at, cap=cap),
    )
