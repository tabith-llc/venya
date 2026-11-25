# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Audit log endpoints."""

import inspect
import json
import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.params import Query as QueryParamInfo
from pydantic import BaseModel, ValidationError
from sqlalchemy import JSON, and_, cast, or_
from sqlalchemy.orm import Session

from ..dependencies import get_db, require_role

logger = logging.getLogger("venya.server")

router = APIRouter()

# Ingest guards (#307): the executor forwarder batches are bounded by its
# max_batch_lines (default 500) — #310 clamps that config to THIS cap at
# executor boot and makes the forwarder halve-and-retry on 413
# (executor config.py symbol SERVER_INGEST_MAX_LINES mirrors it; interlock-
# tested, no import), so this server-side line cap is now a defense-in-
# depth guard (D3), not a stall trigger. The byte budget is the
# decompression-bomb brake checked BEFORE any DB write (the request-size
# middleware bounds the COMPRESSED body; zstd can expand thousands-fold).
INGEST_MAX_LINES = 2000
INGEST_MAX_DECOMPRESSED_BYTES = 8_000_000

# Client-clock bound (ticket audit-ingest-accepts-unbound-client-timestamps
# #461): a spool line's timestamp comes from the EXECUTOR clock, while the
# read-side window filters (``days=``/``hours=``) cut on the SERVER clock.
# An unbound client stamp is therefore an evasion vector: a skewed executor
# stamps its rows outside the window the auditor queries and they disappear
# without anything being deleted. Every stored row is kept inside
# ``now +/- INGEST_MAX_TIMESTAMP_SKEW`` of the server clock; a stamp outside
# the band is CLAMPED to the nearest edge (so it stays visible to a
# same-day view) and the row carries the structured ``timestamp_skewed``
# flag next to ``sender_revoked``/``forwarded``, with the client's claim
# preserved verbatim in ``client_timestamp`` — evidence outranks silence,
# the same doctrine as the D2 revoked-sender ruling.
INGEST_MAX_TIMESTAMP_SKEW = timedelta(hours=24)

#: The spool line's envelope keys. `event_type` and `timestamp` are columns of the row this writer
#: is building, so copying them into `fields` as well nested a whole second event inside the payload
#: (beta4 dogfood report 423, ledger row 628). They are dropped rather than renamed, because a name
#: would have to be added to the schema document first (`R-2956` cl.5) and there is nothing to add:
#: the row already says both things, and the column is the answer an auditor reads — `timestamp`
#: bounded to the server clock, the client's claim kept in `client_timestamp` whenever it was out of
#: band (#461). `session_id` is deliberately NOT in this set: the ledger has no session column, and
#: docs/siem-audit-stream-schema.md names `fields.session_id` a field of these rows (its
#: "What `fields.session_id` holds, per event type" table), so it is payload.
SPOOL_ENVELOPE_KEYS = ("event_type", "timestamp")


# --- Request/Response models ---


class AuditEventResponse(BaseModel):
    id: int
    event_type: str
    user_id: str | None = None
    fields: dict[str, Any] | None = None
    timestamp: str


class AuditListResponse(BaseModel):
    events: list[AuditEventResponse]
    total: int = 0
    limit: int = 100
    offset: int = 0


class _DeclaredQueryOnly(BaseModel):
    """An empty model that exists so the wording of a query refusal is pydantic's own.

    #357's `extra=forbid` rules live on the request BODY models repo-wide, so the text
    "Extra inputs are not permitted" and its `extra_forbidden` type come from pydantic there.
    A query string has no body model to carry the ruling; validating the undeclared names against
    this model produces the same items instead of paraphrasing them, and it keeps the message from
    drifting away from the body arms' message.
    """

    model_config = {"extra": "forbid"}  # #357 sweep: silent-drop dies here (repo-wide extra=forbid ruling)


def _refuse_undeclared_query_params(request: Request) -> None:
    """Refuse a query name this route never declared, with the body arms' 422 shape.

    FastAPI drops an unknown query parameter before the handler runs, so `?eventType=login` was
    answered with 200 and EVERY event type: the caller asked one thing, got another, and nothing
    said so. The accepted names are read off the handler's own signature below, so declaring a new
    parameter is the only edit a future change needs — a hand-kept allowlist is a second place to
    remember, and this route's input is a query string, so there is no body model to forbid it in.
    """
    unknown = {name: request.query_params[name] for name in request.query_params if name not in _AUDIT_QUERY_PARAMS}
    if not unknown:
        return
    try:
        _DeclaredQueryOnly(**unknown)
    except ValidationError as exc:
        detail = [{**err, "loc": ["query", *err["loc"]]} for err in exc.errors()]
    else:  # pragma: no cover - unreachable while extra=forbid holds; never answer a page nobody asked for
        detail = [
            {
                "type": "extra_forbidden",
                "loc": ["query"],
                "msg": "Extra inputs are not permitted",
                "input": unknown,
            }
        ]
    # The 422 status is the one FastAPI's own body-model validation answers with; the *_CONTENT name
    # is the current spelling of the value the older *_ENTITY constant still carries, and a new site
    # should not add a deprecation warning to the suite.
    raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=detail)


# --- Endpoints ---


@router.get(
    "/audit",
    response_model=AuditListResponse,
    status_code=status.HTTP_200_OK,
)
async def audit_list(
    user: str | None = Query(None, description="Filter by user ID"),
    key: str | None = Query(None, description="Filter by secret key"),
    start_date: str | None = Query(None, description="Start date (ISO 8601)"),
    end_date: str | None = Query(None, description="End date (ISO 8601)"),
    days: int | None = Query(None, description="Last N days"),
    hours: int | None = Query(None, ge=0, le=8760, description="Last N hours (0..8760 = one year)"),
    event_type: str | None = Query(None, description="Filter by event type"),
    executor_id: str | None = Query(None, description="Filter by executor ID"),
    limit: int = Query(100, ge=1, le=1000, description="Max results"),
    offset: int = Query(0, ge=0, description="Pagination offset"),
    after_id: int | None = Query(
        None,
        ge=1,
        le=2_147_483_647,
        description="Keyset cursor: serve the rows that follow this ledger id in the review order",
    ),
    auth_user: dict = Depends(require_role("auditor")),
    db: Session = Depends(get_db),
    _strict_query: None = Depends(_refuse_undeclared_query_params),
) -> AuditListResponse:
    """Query audit log.

    Gated at the AUDITOR tier (ticket auditor-role): auditor or read-write
    roles pass (admin holds read-write); plain "read" memberships are denied
    — audit access is auditor-scoped, a deliberate release-notes behavior
    change for read-only users who previously queried this route.

    Admin users and auditor-tier holders see all events; other callers
    see only their own events (filtered by user_id). Non-human callers
    (no user_id) receive an empty result to prevent event leakage.

    Two ways to walk a page, and the difference is a moving target. ``offset`` is a POSITION in the
    order, and the order is newest-first, so an event written between two reads shifts every later
    boundary down by one row and a reader who pages by position can be served a row twice (or lose
    one). ``after_id`` is an IDENTITY: it names the last row the reader holds and serves what follows
    it in the same ``(timestamp DESC, id ASC)`` order, so a write above the cursor cannot move the
    ground under it. Events that arrive after the cursor sit ABOVE it and come on a fresh pass from the
    top, which is the trade a stable walk makes for a live one. Passing both is ambiguous, so it is
    refused rather than resolved; an ``after_id`` that names no row the caller may read is refused too,
    because a cursor
    that silently means "nothing follows" is indistinguishable from the end of the log.

    ``total`` counts the rows matching the FILTER — not this page, and not the rows remaining past a
    cursor. It is one statement and the page is another, taken a moment later, so a busy log can move
    between them; the number is the size of the set the review is walking, never a promise about the
    snapshot the page came from.

    A query name this route does not declare is REFUSED with 422, not dropped: a request that
    quietly means something else is the silent-drop #357 was raised to end.
    """
    from datetime import datetime, timedelta

    from core.iam.models import AuditEvent

    query = db.query(AuditEvent)

    # Non-human callers (no user_id, e.g. mTLS executors) get empty result.
    user_id = auth_user.get("user_id")
    if user_id is None:
        return AuditListResponse(events=[], total=0, limit=limit, offset=offset)

    # Non-admin: filter to own events only — UNLESS the caller holds an
    # auditor-tier membership (auditor-role ticket, ruling
    # 2026-09-30: an auditor who can only see their own events is not an
    # auditor — auditor-tier sees the FULL log). The tier map rides the
    # require_role("auditor") gate's fetch (_checker attaches it
    # request-scoped); a missing map falls back to the self-filter —
    # conservative on leakage.
    is_admin = _is_admin(db, user_id)
    role_permissions = auth_user.get("_role_permissions") or {}
    full_visibility = is_admin or any(p == "auditor" for p in role_permissions.values())
    if not full_visibility:
        query = query.filter(AuditEvent.user_id == user_id)

    # Apply filters
    if user is not None:
        query = query.filter(AuditEvent.user_id == user)

    if start_date is not None:
        try:
            start = datetime.fromisoformat(start_date)
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid start_date: {start_date!r}. Must be ISO 8601.",
            )
        if start.tzinfo is None:
            start = start.replace(tzinfo=UTC)
        query = query.filter(AuditEvent.timestamp >= start)

    if end_date is not None:
        try:
            end = datetime.fromisoformat(end_date)
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid end_date: {end_date!r}. Must be ISO 8601.",
            )
        if end.tzinfo is None:
            end = end.replace(tzinfo=UTC)
        query = query.filter(AuditEvent.timestamp <= end)

    if days is not None:
        cutoff = datetime.now(UTC) - timedelta(days=days)
        query = query.filter(AuditEvent.timestamp >= cutoff)

    if hours is not None:
        cutoff = datetime.now(UTC) - timedelta(hours=hours)
        query = query.filter(AuditEvent.timestamp >= cutoff)
    if key is not None:
        # #607: same JSON operator idiom as the executor_id filter below, so a
        # secret-key filter is auditable the same way. Rows that name a key
        # carry it under `secret_key` in both classes that do so:
        # `secret_value_disclosed` and `auditor_secret_read_denied`
        # (routes/secrets.py).
        query = query.filter(cast(AuditEvent.fields, JSON).op("->>")("secret_key") == key)
    if executor_id is not None:
        query = query.filter(cast(AuditEvent.fields, JSON).op("->>")("executor_id") == executor_id)

    if event_type is not None:
        query = query.filter(AuditEvent.event_type == event_type)

    # The cursor names an identity, the offset names a position; a request that supplies both has not
    # said which page it wants, so it is refused instead of guessed. `offset=0` is the default, not a
    # second opinion, and stays allowed beside a cursor.
    if after_id is not None and offset:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Paginate one way at a time: after_id (a keyset cursor) and a non-zero offset "
            "name different pages, and this route will not choose between them.",
        )

    # Get total count
    total = query.count()

    # Apply pagination and ordering
    # #463: timestamp is NOT unique, so this single-key order was partial — two
    # same-timestamp rows could land on either side of an OFFSET/LIMIT page
    # boundary differently between calls, silently skipping or duplicating rows
    # in a paged review (and `total` above hides that, being the same filtered
    # count). The stable PK breaks the tie, so the order is total. Secondary
    # direction mirrors the existing precedent in routes/executors.py:1109
    # (desc(primary), asc(stable key)).
    page = query
    if after_id is not None:
        # Resolved through the caller's own query, not by primary key: a by-id fetch on the raw table
        # answers for rows this caller cannot see, and the two answers (a page for a foreign existing
        # id, a refusal for an id that is not in the ledger) would tell a self-filtered caller how many
        # events the whole tenancy has produced. One statement, the same visibility rule as the page.
        cursor = query.filter(AuditEvent.id == after_id).first()
        if cursor is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid after_id: {after_id} names no row in the log you can read.",
            )
        # One comparison per direction, spelled out rather than leaned on a row-value operator: the
        # order is (timestamp DESC, id ASC), so "after this row" is strictly-older OR same-instant-and-
        # larger-id. That is the same total order #463 established, and a same-timestamp pair is exactly
        # the case the id half resolves.
        page = query.filter(
            or_(
                AuditEvent.timestamp < cursor.timestamp,
                and_(AuditEvent.timestamp == cursor.timestamp, AuditEvent.id > cursor.id),
            )
        )
    events = page.order_by(AuditEvent.timestamp.desc(), AuditEvent.id.asc()).offset(offset).limit(limit).all()

    result = [
        AuditEventResponse(
            id=e.id,
            event_type=e.event_type,
            user_id=e.user_id,
            fields=json.loads(e.fields) if e.fields else None,
            timestamp=e.timestamp.isoformat(),
        )
        for e in events
    ]

    return AuditListResponse(
        events=result,
        total=total,
        limit=limit,
        offset=offset,
    )


def declared_query_params(func: Callable[..., Any]) -> frozenset[str]:
    """The names ``func`` declares as query parameters, in either legal FastAPI style.

    A parameter is declared when a ``fastapi.params.Query`` sits on it, and FastAPI accepts that in
    two spellings: as the assigned default (``days: int | None = Query(None, ge=1)``) or inside an
    ``Annotated`` alias (``days: Annotated[int | None, Query(ge=1)]``). Reading only the default sees
    the first and is blind to the second, which would refuse a legitimate caller's declared name, so
    both positions are checked. This is the one derivation: the route below and the test that witnesses
    it both call here, because two expressions of the same rule can drift apart and the drift is
    invisible from either side.
    """
    names = set()
    for name, param in inspect.signature(func).parameters.items():
        declared = [param.default] if param.default is not inspect.Parameter.empty else []
        declared += list(getattr(param.annotation, "__metadata__", ()))
        if any(isinstance(item, QueryParamInfo) for item in declared):
            names.add(name)
    return frozenset(names)


#: The names this route declares, read off its own signature at import. A future parameter joins by
#: being declared, so `_refuse_undeclared_query_params` never carries a list to keep in step.
_AUDIT_QUERY_PARAMS: frozenset[str] = declared_query_params(audit_list)


@router.post(
    "/audit/ingest",
    status_code=status.HTTP_200_OK,
)
async def audit_ingest(
    request: Request,
    db: Session = Depends(get_db),
) -> dict[str, int]:
    """Executor-mTLS audit-spool ingest (ticket audit-forwarder-server-sink #307).

    Receives the executor forwarder's zstd-compressed ndjson batch
    (Content-Encoding: zstd, Content-Type: application/x-ndjson — the exact
    shape ``executor/audit.py::_forward_once`` sends) and appends every line
    to the append-only ``audit_events`` ledger, where the auditor tier reads
    it through the existing GET filters (``event_type``, ``executor_id``).

    Auth: SessionMiddleware grants caller=executor ONLY on a verified client
    cert whose CN is a registered executor; the guard below is the
    route-side defense-in-depth mirror of the heartbeat pattern. Revoked-but-
    registered senders are NOT refused (D2 ruling): their rows land flagged
    ``sender_revoked: true`` — evidence preservation outranks silence.

    Value-free doctrine: lines carry no secret VALUES by the executor-side
    contract (env NAMES / secret ids only). Command TEXT is stored UNMASKED
    by the existing architecture step-5 convention (the operator rule "never
    inline a secret in command text" is what keeps that safe).

    Idempotency (Q5 ruling a): duplicates are TOLERATED and documented — the
    forwarder keeps lines on any failure (at-least-once); a retried batch
    duplicates rows. Dedupe needs a schema change and waits for observed
    volume.

    Malformed input rejects the WHOLE BATCH with 400 (D4: a malformed line
    is a producer bug; the forwarder keeps its lines and the server log names
    the failing line index). Unknown-but-valid event types LAND (String(64)
    no-CHECK forward compatibility is deliberate).

    Client timestamps are bounded against the server clock (see
    ``INGEST_MAX_TIMESTAMP_SKEW``): in-window values are stored EXACTLY as
    supplied, out-of-band values are clamped to the edge of the band and
    flagged ``timestamp_skewed`` with the original claim kept in the row.
    """
    caller = getattr(request.state, "auth_user", {})
    if caller.get("caller") != "executor":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Executor mTLS authentication required",
        )
    executor_id = caller.get("executor_id")
    if not executor_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Executor identity missing from authenticated caller",
        )

    content_encoding = request.headers.get("content-encoding", "").strip().lower()
    content_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if content_encoding != "zstd" or content_type != "application/x-ndjson":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Expected Content-Type: application/x-ndjson and Content-Encoding: zstd",
        )

    body = await request.body()
    if not body:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Empty ingest body")

    from compression import zstd

    # Decompression-bomb brake applied DURING the decompression: ask the
    # streaming decompressor for exactly cap+1 bytes, so a small frame whose
    # full expansion is huge never materializes beyond cap+1 (the class API
    # bounds output via max_length; the module-level zstd.decompress()
    # would decompress the whole body first and pay for it in RAM before
    # the length check below could refuse it).
    decompressor = zstd.ZstdDecompressor()
    try:
        payload = decompressor.decompress(body, max_length=INGEST_MAX_DECOMPRESSED_BYTES + 1)
        if not decompressor.eof and decompressor.needs_input:
            # Frame ended early (truncated input): module-level
            # zstd.decompress() raised on this shape — keep refusing it with
            # 400 rather than accepting the partial payload.
            raise ValueError("incomplete zstd frame")
    except Exception:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="zstd decompression failed")

    # Decompression-bomb brake: byte/line budgets enforced BEFORE any DB
    # write (the request-size middleware only bounds the compressed body).
    if len(payload) > INGEST_MAX_DECOMPRESSED_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"Decompressed batch exceeds {INGEST_MAX_DECOMPRESSED_BYTES} bytes",
        )
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Batch is not valid UTF-8")
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Batch contains no event lines")
    if len(lines) > INGEST_MAX_LINES:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"Batch exceeds {INGEST_MAX_LINES}-line ingest cap",
        )

    # Whole-batch validation first (D4) — zero partial writes.
    parsed: list[tuple[str, datetime, dict[str, Any], dict[str, Any]]] = []
    for idx, line in enumerate(lines):
        try:
            obj = json.loads(line)
        except ValueError:
            logger.error("Audit ingest from %s: line %d is not valid JSON — whole batch rejected", executor_id, idx)
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"line {idx}: not valid JSON",
            )
        if not isinstance(obj, dict):
            logger.error("Audit ingest from %s: line %d is not a JSON object — whole batch rejected", executor_id, idx)
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"line {idx}: not a JSON object",
            )
        event_type = obj.get("event_type")
        if not isinstance(event_type, str) or not event_type or len(event_type) > 64:
            logger.error(
                "Audit ingest from %s: line %d has invalid event_type — whole batch rejected", executor_id, idx
            )
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"line {idx}: event_type must be a non-empty string of at most 64 characters",
            )
        try:
            json.dumps(obj)
        except (TypeError, ValueError):
            logger.error(
                "Audit ingest from %s: line %d is not JSON-serializable — whole batch rejected", executor_id, idx
            )
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"line {idx}: fields must be JSON-serializable",
            )
        ts, skew_fields = _spool_timestamp(obj.get("timestamp"))
        parsed.append((event_type, ts, obj, skew_fields))

    # Flag and admission share one derivation by construction (audit-ingest-revoked-serial-flag-divergence):
    # read the middleware's stashed verdict; re-derive only if the key is
    # absent (defense against unseen caller shapes), and then WITH the serial.
    sender_revoked = caller.get("revoked")
    if sender_revoked is None:
        from ..revocation import executor_revocation_state

        sender_revoked = executor_revocation_state(
            db, executor_id, presented_serial=caller.get("presented_serial")
        ).revoked

    _write_forwarded_events(db, executor_id, sender_revoked, parsed)
    db.commit()
    return {"accepted": len(parsed)}


def _spool_timestamp(raw: Any) -> tuple[datetime, dict[str, Any]]:
    """Spool-line timestamp when ISO-parseable AND tz-aware, else now(UTC)
    (naive wall-clock datetimes are banned tree-wide; a garbage timestamp
    degrades to now, never to a naive value).

    Returns ``(stored_timestamp, skew_fields)``. An honest in-window value is
    stored EXACTLY as supplied and adds no keys; a value outside
    ``INGEST_MAX_TIMESTAMP_SKEW`` of the server clock is clamped to the edge
    of that band and adds the structured flag family (#461). A naive or
    garbage value keeps its old behavior: fall back to now, no flag — the
    fallback IS the server clock, so it cannot be skewed.
    """
    if isinstance(raw, str):
        try:
            ts = datetime.fromisoformat(raw)
        except ValueError:
            return datetime.now(UTC), {}
        if ts.tzinfo is not None:
            return bound_to_server_clock(ts)
    return datetime.now(UTC), {}


def bound_to_server_clock(ts: datetime, now: datetime | None = None) -> tuple[datetime, dict[str, Any]]:
    """Keep a tz-aware client timestamp within ``INGEST_MAX_TIMESTAMP_SKEW``
    of the server clock, pairing the answer with the structured fields to
    write (empty dict when the value needed no repair).

    ``now`` is injectable for testability; production passes nothing.
    """
    if now is None:
        now = datetime.now(UTC)
    skew_seconds = (ts - now).total_seconds()
    limit_seconds = INGEST_MAX_TIMESTAMP_SKEW.total_seconds()
    if abs(skew_seconds) <= limit_seconds:
        return ts, {}
    if skew_seconds < 0:
        clamped = now - INGEST_MAX_TIMESTAMP_SKEW
    else:
        clamped = now + INGEST_MAX_TIMESTAMP_SKEW
    return clamped, {
        "timestamp_skewed": True,
        "client_timestamp": ts.isoformat(),
        "client_skew_seconds": round(skew_seconds),
    }


def _write_forwarded_events(
    db: Session,
    executor_id: str,
    sender_revoked: bool,
    parsed: list[tuple[str, datetime, dict[str, Any], dict[str, Any]]],
) -> None:
    """Append the forwarded rows to the ledger (no commit — the route
    commits once: one batch, one transaction).

    Separate from server.audit_lifecycle BY DESIGN: that module is the
    single writer for ADMIN LIFECYCLE events (grep-pinned); this is the
    executor-forwarder writer. Provenance per D2/Q4: user_id carries the
    sending executor's cert CN (migration-022 'principal verbatim incl.
    mTLS CNs'), fields carry the spool PAYLOAD plus executor_id
    (the GET executor_id filter's key), sender_revoked, forwarded, and the
    timestamp_skewed family (always present as a bool; the client's original
    claim rides along only when a stamp was out of band).

    The spool line's two envelope keys are NOT copied into `fields` — see
    ``SPOOL_ENVELOPE_KEYS``. A row whose payload re-states its own `event_type`
    and `timestamp` is a second event nested inside the first, and the copy can
    disagree with the column (the column is the clock-bounded answer, #461).
    """
    from core.iam.models import AuditEvent

    for event_type, ts, obj, skew_fields in parsed:
        payload = {k: v for k, v in obj.items() if k not in SPOOL_ENVELOPE_KEYS}
        db.add(
            AuditEvent(
                event_type=event_type,
                user_id=executor_id,
                fields={
                    **payload,
                    "executor_id": executor_id,
                    "sender_revoked": sender_revoked,
                    "forwarded": True,
                    "timestamp_skewed": bool(skew_fields),
                    **skew_fields,
                },
                timestamp=ts,
            )
        )


def _is_admin(db: Session, user_id: str) -> bool:
    """True if the user holds a role granting admin visibility."""
    from core.iam.models import Role, RoleMember

    admin_role = db.query(Role).filter(Role.name == "admin").first()
    if admin_role is None:
        return False
    return (
        db.query(RoleMember).filter(RoleMember.user_id == user_id).filter(RoleMember.role_id == admin_role.id).first()
        is not None
    )
