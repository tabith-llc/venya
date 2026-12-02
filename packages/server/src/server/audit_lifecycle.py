# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Single writer for admin lifecycle audit events (ticket
admin-lifecycle-audit-events, ruled batch 2026-09-30).

Every lifecycle event row is CONSTRUCTED here and nowhere else (pinned by
tests/test_lifecycle_audit_events.py) — sites pass an event constant, the
actor principal, and the approved value-free field table.

Posture (ruled Q4, one posture for all sites): SAME TRANSACTION. The helper
only db.add()s — the event row rides the site's own commit, so an audit-write
failure aborts the action (complete-or-nothing, append-only guarantee). The
two record-only events (login_failed, and the logout revoked=False row after
the pre-existing rollback) have no action to ride, so their sites commit
before raising/returning — the established denial-side shape.

Actor convention (ruled Q5): the migration 022 principal verbatim — session
user_id, mTLS cert identity, or self-asserted id as stored. NULL only where
no principal exists (login_failed rows: ruled Q6 variant B — value-free,
NEVER a username, user id, or IP, so audit adds no enumeration oracle).
"""

import logging
import threading
import time
from collections import OrderedDict
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from .middleware.rate_limit import client_ip

logger = logging.getLogger("venya.server")

#: The door namespace whose schema refusals reach the ledger (iid 833). Measured, not assumed: this
#: FastAPI (0.141 / starlette 1.3.1) turns `include_router(..., prefix="/api/v1")` into an
#: `_IncludedRouter` that CONSUMES the prefix, so what an exception handler finds at `scope["route"]`
#: is the router-relative template — `/auth/login/complete`, NOT `/api/v1/auth/login/complete`. A
#: literal `/api/v1/auth/` test here would match nothing in the shipped app while passing in a flat
#: test app: the silent-zero class this row exists to end. Named rather than inferred from a handler
#: because FastAPI validates the request model BEFORE the handler runs, and every shipped audit write
#: on an auth path lives inside that handler — so a 422 reached no ledger, no stream, no collector.
AUTH_DOOR_PREFIX = "/auth/"

#: The mount every product router sits behind (`app.py`, the `include_router` calls). Stripped first, so
#: one door resolves to one code at both faces: the shipped app and a route-level test app that skips
#: the mount.
API_MOUNT_PREFIX = "/api/v1"

#: How many validation-refusal rows ONE source may put on the ledger for ONE door per window
#: (iid 833 §1.2). One, because the row's job is to say "a schema refusal happened here", and a
#: hundred identical sentences a minute add no fact — they add growth. The 401 road is bounded by
#: the shipped auth tier at 20 requests per minute per IP (`RateLimitMiddleware`), so 1 row per
#: minute per door is strictly the cheaper road, which is the parity §1.2 rules on.
VALIDATION_REFUSAL_LIMIT_PER_WINDOW = 1

#: The window it is counted over, in seconds: the shipped auth tier's own minute
#: (`middleware/rate_limit.py`, `_AUTH_WINDOW`), so the two bounds move together.
VALIDATION_REFUSAL_WINDOW_SECONDS = 60.0

#: The ceiling on the coalescer's own memory. A source-rotating attacker must not be able to turn
#: an audit bound into an unbounded dict, which is the mistake the in-memory break-glass tracker
#: already carries. Oldest key goes first.
VALIDATION_REFUSAL_MAX_KEYS = 1024

#: `(client ip, matched route template) -> last row's monotonic stamp`. Keyed on an address that is
#: NEVER written: `login_failed` carries no username, no user id and no IP — ever (R-2963's pinned
#: pair), and a coalescing key is not a field table.
_validation_refusal_window: OrderedDict[tuple[str, str], float] = OrderedDict()
_validation_refusal_lock = threading.Lock()


def _now() -> float:
    """The clock the refusal window is measured on — monotonic, so a wall-clock step cannot widen it."""
    return time.monotonic()


def auth_door(route_template: str) -> str | None:
    """The door code a matched route template names, or None when it is not an auth door.

    Read off the routing table, never off the request: `extra="forbid"` reports the offending KEY in
    `loc`, and a key name is attacker-chosen text, so no part of `exc.errors()` is read anywhere on
    this path — that is the whole of the §1.1 guarantee at this face. Both mount spellings resolve to
    the same code, which is what makes a cell at either face say the same thing about the product:
    `/auth/login/complete` and `/api/v1/auth/login/complete` both read `login_complete`.

    A future parameterised auth door would carry its braces into the code — `{user_id}`, never the
    value. Ugly is the right failure there: skipping the door would restore the silence this row
    exists to end.
    """
    template = route_template.removeprefix(API_MOUNT_PREFIX)
    if not template.startswith(AUTH_DOOR_PREFIX):
        return None
    return template[len(AUTH_DOOR_PREFIX) :].strip("/").replace("/", "_") or "root"


def validation_refusal_reason(door: str) -> str:
    """The `reason` code for a schema refusal at this door: endpoint + class, one value, no caller text.

    `validation_login_complete` sits beside the shipped `refresh_status_gate`, which is the precedent
    for naming the road INSIDE `reason` rather than widening the field table — so the row stays inside
    the documented `outcome` / `mode` / `reason` shape while R-3117 holds the schema page itself still.
    """
    return f"validation_{door}"


def record_validation_refusal(request: Any) -> bool:
    """Write one bounded, value-free `login_failed` row for a refused-at-validation auth request.

    Returns whether a row was written. Reuses `record_login_failure`, so this row is its sibling in
    every way that matters: no principal (`user_id` is NULL), the same three fields, the same
    best-effort transaction, and the same offer rules on the SIEM stream (`#1852`'s feed exclusion is
    untouched — this is not one of the drain's own statements).

    The bound is the reason a repeat returns False rather than writing: at most
    ``VALIDATION_REFUSAL_LIMIT_PER_WINDOW`` rows per source per door per window. The rate tier already
    caps auth traffic at 20 requests a minute per IP, so with this coalescer the 422 road grows the
    ledger SLOWER than the 401 road it sits beside, which is the parity §1.2 asks for; an attacker
    spreading across sources is bounded per source, and the tracker's own size is capped above.

    Everything here is wrapped in a broad guard on purpose. This runs on the error path of a request
    that FastAPI has already refused: a raise at this point would turn that 422 into a 500 and change
    the answer the caller sees, which the byte-identical failure shapes in
    `test_lifecycle_audit_events.py` exist to prevent. An audit write is never worth the response.

    Two things the guard owes that a happy-path run cannot show (iid 833 review, leg 1956):

    * **no caller body in the log.** This road runs INSIDE a `RequestValidationError` handler, so that
      error is the in-flight exception and any traceback printed from here repeats its `'input'` entry —
      the caller's own bytes. Both failure faces therefore log the exception TYPE only: the store
      refusing to hand out a session (outside `record_login_failure`'s own `try`) and the write or commit
      refusing inside it. `log_chain=False` is what keeps the second face honest without taking the
      traceback away from the 401 road, which shares the writer.
    * **a refusal that reached no ledger does not consume the window.** The stamp is taken before the
      write because two requests in one window must not both row; if the write then fails, that request's
      own stamp is rolled back — and only its own, so a late failure cannot lift a newer live stamp — and
      one outage mutes that source for a window and no longer for every window it spans (F-1956-3). A
      failed attempt therefore costs a retry, never silence.
    """
    try:
        route_template = getattr(request.scope.get("route"), "path", "") or ""
        door = auth_door(route_template)
        if door is None:
            return False

        key = (client_ip(request), route_template)
        stamp = _now()
        with _validation_refusal_lock:
            last = _validation_refusal_window.get(key)
            if last is not None and stamp - last < VALIDATION_REFUSAL_WINDOW_SECONDS:
                return False
            _validation_refusal_window[key] = stamp
            _validation_refusal_window.move_to_end(key)
            while len(_validation_refusal_window) > VALIDATION_REFUSAL_MAX_KEYS:
                _validation_refusal_window.popitem(last=False)

        try:
            written = record_login_failure(
                request,
                "browser" if "/browser" in route_template else "cli",
                validation_refusal_reason(door),
                log_chain=False,
            )
        except Exception as exc:
            # The store refusing to open a session at all arrives here, not inside the writer's guard.
            # Type name only: a traceback taken inside this handler would repeat the rejected body.
            written = False
            logger.error("lifecycle audit write failed on a validation refusal: %s", type(exc).__name__)
        if not written:
            with _validation_refusal_lock:
                # Lift only THIS request's stamp. A write can fail after another refusal on the same
                # key has already reopened the window and stamped, and an unconditional pop by key
                # would delete that live stamp and open the source's one-row bound again inside the
                # same window (iid 833 repair-2, review 1961 F-1961-1).
                if _validation_refusal_window.get(key) == stamp:
                    _validation_refusal_window.pop(key, None)
        return written
    except Exception as exc:
        logger.error("lifecycle audit write failed on a validation refusal: %s", type(exc).__name__)
        return False


# Event vocabulary (approved field tables: brief admin-lifecycle-audit-events A1 §2)
ADMIN_INITIALIZED = "admin_initialized"
FIRST_ADMIN_ENROLLED = "first_admin_enrolled"
BREAK_GLASS_RECOVERY_USED = "break_glass_recovery_used"
SESSION_STARTED = "session_started"
SESSION_ENDED = "session_ended"
LOGIN_FAILED = "login_failed"
USER_CREATED = "user_created"
USER_UPDATED = "user_updated"
USER_DELETED = "user_deleted"
ROLE_CREATED = "role_created"
ROLE_UPDATED = "role_updated"
ROLE_DELETED = "role_deleted"
MEMBER_ADDED = "member_added"
MEMBER_REMOVED = "member_removed"
CREDENTIAL_ADDED = "credential_added"
CREDENTIAL_REMOVED = "credential_removed"
# Ticket adjacent-lifecycle-audit-families #301 (rulings Q1-Q7, 2026-10-01)
KEY_VERSION_ROTATED = "key_version_rotated"
KEY_VERSION_ROLLED_BACK = "key_version_rolled_back"
KEY_VERSION_DEACTIVATED = "key_version_deactivated"
KEY_VERSION_REVOKED = "key_version_revoked"
ELEVATION_GRANTED = "elevation_granted"
EXECUTOR_REVOKED = "executor_revoked"
EXECUTOR_CERT_REVOKED = "executor_cert_revoked"
ADMIN_CERT_REVOKED = "admin_cert_revoked"
# O1582: a revoke refused because the serial belongs to ANOTHER admin slot is not a revocation, so it
# cannot ride the row above — the same reason #684 refused to audit a revocation that never happened.
# One name for both refusal arms, and `arm` says which: a machine certificate reaching outside its own
# slot, or a person-shaped caller arriving without the elevation token the cross-slot case requires.
# Value-free by the pin on the row below: the serial, the common name the registry names, the endpoint.
# Never the caller's free-text reason, never an elevation token or a digest of one.
ADMIN_CERT_REVOKE_REFUSED = "admin_cert_revoke_refused"
# RF-7 chunk 2 (refs RF-6 §2.8): the issuance side of the same pair. Field table
# is the §2.8 list — canonical serial, embedded identity, validity window, curve,
# requesting user_id, mint reason. NEVER the CSR bytes, the public key, or the
# cert PEM: the audit row is readable by non-admin auditors.
ADMIN_CERT_ISSUED = "admin_cert_issued"
# `iid 846` / `R-3221`: the operator's deliberate early re-admission of a revoked NAME. It is neither an
# issuance nor a revocation, so it rides no row above — a restore leaves the revoked certificate revoked and
# lifts only the mint door's hold on the name. The row is what makes the act auditable after the fact: who
# restored, which name, how many record entries the release covers, and the expiry those entries already
# carried. Value-free by the same pin as its neighbours: no token, no digest, no allow-list read.
ADMIN_NAME_RESTORED = "admin_name_restored"
# #597: the core's own relay client credential, minted outside the product by the
# installer, is now a registry row with a revoke path. Two names, issued-side first,
# matching the ADMIN_CERT_ISSUED/ADMIN_CERT_REVOKED pair shape.
CORE_RELAY_CERT_REGISTERED = "core_relay_cert_registered"
CORE_RELAY_CERT_REVOKED = "core_relay_cert_revoked"
# #684: the admin plane got its own credential POPULATION (admin_credentials), and this is
# the explicit-register side of it — the remedy a default-deny revoke names when a serial is
# in no table yet. Field table mirrors CORE_RELAY_CERT_REGISTERED exactly: serial, CN, and
# whether this call created the row. Never a key, a PEM, or a public key.
ADMIN_CERT_REGISTERED = "admin_cert_registered"
USER_REENROLLED = "user_reenrolled"
CORE_RESET_REFUSED = "core_reset_refused"  # #511: a reset the in-transaction guard stopped
ENROLLMENT_TOKEN_ISSUED = "enrollment_token_issued"  # nosec B105 — audit event name, not a password
ENROLLMENT_TOKEN_REVOKED = "enrollment_token_revoked"  # nosec B105 — audit event name, not a password
COMMAND_POLICY_CHANGED = "command_policy_changed"
EXECUTOR_ENROLLMENT_TOKEN_CREATED = "executor_enrollment_token_created"  # nosec B105 — audit event name, not a password
# The scheduled retention pass's own record (#787, O1354): counted and value-free — rows touched,
# the column NAMES it nulled, the cutoff. Constant follows the note below: no TOKEN_ in the name.
ENROLLMENT_ORIGINS_NULLIFIED = "enrollment_token_origins_nullified"
# Ticket #824: a Governance Export Pack is a signed copy of the ledger that
# LEAVES the building, and the shipped road recorded nothing when it happened. Two names, the pair shape
# ADMIN_CERT_ISSUED/ADMIN_CERT_REVOKED uses: the disclosure row and the refusal row. Field table is value-free
# by construction — destination name, the classes asked for, the id bounds, and counts. Never pack bytes,
# never a digest body, because the audit trail is itself material the next pack renders.
EXPORT_PACK_BUILT = "export_pack_built"
# `R-3137` road B: the pack's one signing certificate gets its own issuance row, beside the build row and
# never in its place. The home is the lifecycle ledger, not a credential table — `admin_credentials` and
# `ExecutorCertRevocation` are both excluded (`R-3137` stop list 1), because the record must not read to the
# revoke path as something it can revoke. It states which key, until when, and that the private half is gone;
# it is an issuance record, so expired is not revoked and a reader can tell the two apart (`R-3138`).
EXPORT_PACK_LEAF_ISSUED = "export_pack_leaf_issued"
EXPORT_PACK_REFUSED = "export_pack_refused"
# #602 AC1 shape (a): the human-unmask SUCCESS arm records the disclosure, not
# only its denial (the README's "every disclosure is an audit event"). The row
# names WHICH key was disclosed and WHO read it; nothing about the VALUE is
# recorded — no plaintext, no token, no token hash. Value-free by construction,
# so it is searchable beside the deny row it pairs with
# (auditor_secret_read_denied).
#
# CONSTANT-NAME NOTE (deliberate, not a typo to "fix"): the name carries no
# SECRET_/TOKEN_ keyword on purpose, because bandit B105 and the detect-secrets
# "Secret Keyword" detector both key on the VARIABLE NAME, not the value — a
# keyword-shaped name would need a bandit suppression (a new row in the
# generated register) and a fake finding in .detect-secrets-baseline, for a
# string that is not a credential. The auditor-facing value below is what the
# log stores.
# Beta3 gate item 4 (R-2909, refs #310): the secret's own lifecycle joins the
# vocabulary. The disclosure row above says a VALUE left the server; these four
# say the row was CREATED, REPLACED, TAGGED or REMOVED, so a log can
# reconstruct what ran against which credential after the fact. Field table is
# value-free by construction, same as VALUE_DISCLOSED: the row names the actor,
# the secret id and key, the roles in scope and the endpoint — never the value,
# never ciphertext, never a nonce or a wrapped DEK.
# Constant names follow the note above: no SECRET_/TOKEN_ keyword in the NAME.
STORE_CREATED = "secret_created"
STORE_REPLACED = "secret_replaced"
STORE_METADATA_UPDATED = "secret_metadata_updated"
STORE_DELETED = "secret_deleted"
VALUE_DISCLOSED = "secret_value_disclosed"
# Leg 1915 (refs #824, #602): the two refusal roads that rated themselves the most serious line in the log and
# wrote no ledger row, so a signed Governance Export Pack built from that ledger answered "was this attempted
# against me?" with silence. Two names, each pairing an existing success row (`break_glass_recovery_used`,
# `secret_value_disclosed`) rather than replacing it, both `security` in the schema enumeration. Field tables are
# value-free by the same pin as their success halves: no code, no hash, no pepper, no PIN, no plaintext, no
# elevation token or digest of one. The recovery row's principal is NULL per the migration-022 convention (no
# principal exists on an unauthenticated attempt — the `CORE_RESET_REFUSED` precedent in `routes/init.py`), and
# the caller-supplied `new_user_id` is carried as UNTRUSTED TEXT in a field named for that, never as `user_id`.
RECOVERY_CODE_ATTEMPT = "recovery_code_attempt"
UNMASK_DISCLOSURE_REFUSED = "unmask_disclosure_refused"


def _json_safe(value: Any) -> Any:
    """Keep field tables JSON-serializable defensively (test doubles may hand
    back non-int rowcounts); real paths pass primitives through untouched."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    return str(value)


def audit_lifecycle(
    db: Session,
    event_type: str,
    actor_user_id: str | None,
    fields: dict[str, Any],
) -> None:
    """Add the lifecycle audit row to `db` — no commit (rides the action's transaction).

    Args:
        db: The site's own Session — same transaction as the lifecycle write.
        event_type: One of the module constants (free strings are a test failure).
        actor_user_id: The principal per the migration-022 convention, or None
            only where no principal exists (login_failed, a scheduled system pass).
        fields: Field table, governed by two named classes (R-3027). SECRET MATERIAL —
            tokens, codes, hashes, passphrases, public keys — is refused as a field value
            on every event (pinned negative). ORIGIN ATTRIBUTION — the network identity of
            the parties to the event: the address and user-agent of the request that acted,
            and the peer address a refusal names — is its own class and is permitted on
            credential-lifecycle events, where "which principal, from where, at when" is
            what the row is read for. Both classes are named, so a writer cites a class
            rather than arguing an exception for its own event. Everything else stays
            value-free: ids, names, booleans, ints. A class permits, it never compels, and
            an event's own pinned negative still bans what it has always banned
            (login_failed carries no identifier and no address). The enumeration of types
            and classes lives in `docs/siem-audit-stream-schema.md`, not here; a writer on
            another plane carries the same class (`relay_refused` names `peer_host`).
    """
    from core.iam.models import AuditEvent

    known = {
        ADMIN_INITIALIZED,
        FIRST_ADMIN_ENROLLED,
        BREAK_GLASS_RECOVERY_USED,
        SESSION_STARTED,
        SESSION_ENDED,
        LOGIN_FAILED,
        USER_CREATED,
        USER_UPDATED,
        USER_DELETED,
        ROLE_CREATED,
        ROLE_UPDATED,
        ROLE_DELETED,
        MEMBER_ADDED,
        MEMBER_REMOVED,
        CREDENTIAL_ADDED,
        CREDENTIAL_REMOVED,
        KEY_VERSION_ROTATED,
        KEY_VERSION_ROLLED_BACK,
        KEY_VERSION_DEACTIVATED,
        KEY_VERSION_REVOKED,
        ELEVATION_GRANTED,
        EXECUTOR_REVOKED,
        EXECUTOR_CERT_REVOKED,
        ADMIN_CERT_REVOKED,
        ADMIN_CERT_REVOKE_REFUSED,
        ADMIN_CERT_ISSUED,
        ADMIN_NAME_RESTORED,
        CORE_RELAY_CERT_REGISTERED,
        CORE_RELAY_CERT_REVOKED,
        ADMIN_CERT_REGISTERED,
        USER_REENROLLED,
        CORE_RESET_REFUSED,
        ENROLLMENT_TOKEN_ISSUED,
        ENROLLMENT_TOKEN_REVOKED,
        COMMAND_POLICY_CHANGED,
        EXECUTOR_ENROLLMENT_TOKEN_CREATED,
        ENROLLMENT_ORIGINS_NULLIFIED,
        EXPORT_PACK_BUILT,
        EXPORT_PACK_LEAF_ISSUED,
        EXPORT_PACK_REFUSED,
        STORE_CREATED,
        STORE_REPLACED,
        STORE_METADATA_UPDATED,
        STORE_DELETED,
        VALUE_DISCLOSED,
        RECOVERY_CODE_ATTEMPT,
        UNMASK_DISCLOSURE_REFUSED,
    }
    if event_type not in known:
        raise ValueError(f"unknown lifecycle event: {event_type}")

    db.add(
        AuditEvent(
            event_type=event_type,
            user_id=actor_user_id,
            fields={k: _json_safe(v) for k, v in fields.items()},
            timestamp=datetime.now(UTC),
        )
    )


def record_secret_lifecycle(
    request: Any,
    event_type: str,
    actor_user_id: str | None,
    fields: dict[str, Any],
) -> None:
    """Best-effort lifecycle row for a secret write whose action already committed.

    WHY THIS SHAPE. The store, replace and delete doors do their work inside
    `core.put()` / `core.delete()`, which open a session of their own, commit it
    and close it before the route ever sees a result. Those three actions
    therefore have NO open transaction for the helper to ride — the
    same-transaction posture of `audit_lifecycle` binds a site that commits, and
    these sites do not. This is the established exception, the
    `record_login_failure` / `_record_relay_timeout_audit` idiom: commit in a
    session of our own, swallow and LOG any failure, because an audit-write
    failure must never turn a completed write into an error the caller cannot
    reason about (and must never be mistaken for the write having failed).

    A failure here is LOUD in the server log by design; a silently missing row
    is the defect class this writer exists to close.
    """
    backend = getattr(request.app.state, "backend", None)
    if backend is None:
        return
    db = backend.get_session()
    try:
        audit_lifecycle(db, event_type, actor_user_id, fields)
        db.commit()
    except Exception:
        db.rollback()
        logger.exception("secret lifecycle audit write failed (%s)", event_type)
    finally:
        db.close()


def record_login_failure(request: Any, mode: str, reason: str, *, log_chain: bool = True) -> bool:
    """Record-only login_failed row (ruled Q6 variant B: NO username, user
    id, or IP — ever, so audit adds no enumeration oracle).

    No action rides this event, so it commits in its own best-effort
    transaction: an audit-write failure must never change the login-failure
    response (byte-identical failure shapes are pinned, ticket
    admin-lifecycle-audit-events)."

    Two reads of the return value: whether the row reached the ledger, so a caller that bounds repeats
    can tell "written" from "attempted and refused" (iid 833 review F-1956-3).

    `log_chain` is the False-on-the-validation-road switch. A `RequestValidationError`'s repr carries an
    `'input'` entry holding the caller's own body, and while that error is the in-flight exception every
    traceback printed from inside its handler repeats it. The 401 road keeps its chain (there is no
    caller-controlled text in flight); the 422 road logs the exception TYPE only (iid 833 review
    F-1956-1, both faces).
    """
    backend = getattr(request.app.state, "backend", None)
    if backend is None:
        return False
    db = backend.get_session()
    try:
        audit_lifecycle(db, LOGIN_FAILED, None, {"outcome": "failed", "mode": mode, "reason": reason})
        db.commit()
    except Exception as exc:
        db.rollback()
        if log_chain:
            logger.exception("lifecycle audit write failed on login failure (%s/%s)", mode, reason)
        else:
            logger.error("lifecycle audit write failed on login failure (%s/%s): %s", mode, reason, type(exc).__name__)
        return False
    finally:
        db.close()
    return True


def record_session_end_failure(request: Any, db: Any, actor_user_id: str | None, session_jti: str | None) -> None:
    """Logout revoked=False row after the PRE-EXISTING swallowed revoke failure
    (ticket admin-lifecycle-audit-events; the swallow itself is a separate
    bug — its fix must not change this leg's control flow)."""
    try:
        audit_lifecycle(
            db,
            SESSION_ENDED,
            actor_user_id,
            {"mode": "browser", "session_jti": _json_safe(session_jti), "revoked": False},
        )
        db.commit()
    except Exception:
        db.rollback()
        logger.exception("lifecycle audit write failed on logout revoke-failure record")
