# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""SIEM audit stream — the one emitter (`R-2940`, `R-2941`, `R-2942`, `R-2943`, `R-2950`).

Shape, all of it ruled and none of it invented here:

* **Envelope**: RFC 5424 with one canonical JSON object inside the MSG part — the structured-data
  parameters carry none of our fields (`R-2940` cl.1). Over TLS the MSG travels RFC 5425
  octet-counted framing, the framing the standard defines for the 6514 TLS transport `R-2941` chose.
* **Transport**: TLS 6514 ONLY (`R-2941`) — the port is a constant, not a config key, so there is
  no UDP face, no plaintext TCP face, and no escape hatch to configure away. CA verification is
  mandatory at config load (the shipped precedent is ``AuditForwarderConfig``,
  packages/executor/src/executor/config.py: a remote with no CA path refuses to load).
* **Correlation id**: the core ledger primary key, **carried, never re-minted** (`R-2942` cl.1).
* **Class control**: per-class suppression at the emitter (`R-2943` cl.1), allowlist evaluated at
  the export point. Shipped default: administrative + security selected, informational OFF and
  selectable. The class enumeration itself is pinned in docs/siem-audit-stream-schema.md — that
  document is its home (`R-2943` cl.1); this map follows it.
* **Gap event** (`R-2950`, answer B): when the bounded buffer drops its oldest lines, the stream
  carries a new event type naming **the count and the span boundary** (last id before / first id
  after). The count is a PROCESS-lifetime number and the envelope says so
  (``counter_scope="process"``); the durable half of the promise is the id span, not the counter —
  a counter that resets on restart cannot be a retention promise (`R-2950` operative 1).

Claim vocabulary is fixed by `R-2942` cl.5 / `R-2674` cl.5: **at-least-once, id-keyed, duplicates
documented, gaps named**. No end-to-end exactly-once wording may appear in this module or its tests.
"""

from __future__ import annotations

import errno as _errno
import json
import logging
import socket
import ssl
from collections import deque
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, field_validator

logger = logging.getLogger("venya.siem.emitter")

#: TLS 6514 only (`R-2941`). A constant, not a knob: no UDP 514, no plaintext 514, no hatch.
SIEM_TLS_PORT = 6514

#: How long ``send_lines`` waits for the collector to close the session after it has half-closed,
#: before it calls the write accepted (`R-2958` cl.1). A module constant for the same reason the port
#: is one: a knob an operator can set to ``0`` is an escape hatch that buys back the silent-success
#: bug. It bounds the READ only — the connect timeout is the shipped 10 s, untouched.
#:
#: The bound exists because RFC 5425 defines no acknowledgement, so a collector that accepts the
#: bytes and simply keeps the session open is HEALTHY, not a failure. Measured at leg 1387: against
#: such a collector the read returns in 2.01 s instead of hanging the audit path, which is the
#: hazard leg 1387's spec §3 names.
SIEM_CONFIRM_TIMEOUT_SECONDS = 2.0

APP_NAME = "venya-core"

#: The three event classes (`R-2943` cl.1). The enumeration's home is the schema document.
EVENT_CLASSES = ("administrative", "security", "informational")

#: Shipped default (`R-2943` cl.3): administrative + security ON, informational OFF and selectable.
DEFAULT_SELECTED_CLASSES = ("administrative", "security")

#: The suppression summary's type (`R-2964` cl.2) — the ONLY new event type the class-policy ruling
#: authorises, because it is what makes a suppressed row visible to the collector instead of merely absent.
#: Like the gap event it enters the ledger as a row to write, so its correlation id is minted at insert and
#: carried (`R-2942`); it names event TYPES and counts, never payloads.
SUPPRESSION_EVENT_TYPE = "audit_suppressed"

#: The gap event's type (`R-2950`, answer B). It enters the ledger like any other event, so its
#: correlation id is minted at insert by the ledger and carried here — this module mints no ids.
GAP_EVENT_TYPE = "audit_gap"

#: Membership per class, in the grouping the schema document uses (its §5 is the enumeration's
#: home; this map is exactly that list). Built from tuples so the event NAMES are grouped by class
#: rather than paired value-by-value — the same content, and it reads as the document reads.
_CLASS_MEMBERSHIP: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "administrative",
        (
            "admin_initialized",
            "command_executed",
            "credential_injected",
            "elevation_granted",
            "executor_registered",
            "member_added",
            "member_removed",
            "recovery_code_reissued",
            "role_created",
            "role_deleted",
            "role_updated",
            "secret_created",
            "secret_deleted",
            "secret_metadata_updated",
            "secret_replaced",
            "user_created",
            "user_deleted",
            "user_reenrolled",
            "user_updated",
        ),
    ),
    (
        "security",
        (
            "admin_cert_issued",
            "admin_cert_registered",
            "admin_cert_revoked",
            "admin_lockout_denied",
            "audit_gap",
            "audit_suppressed",
            "auditor_elevation_denied",
            "auditor_secret_read_denied",
            "auditor_sod_denied",
            "break_glass_recovery_used",
            "command_policy_changed",
            "command_rejected",
            "core_relay_cert_registered",
            "core_relay_cert_revoked",
            "core_reset_refused",
            "credential_added",
            "credential_removed",
            "credential_revoked",
            "egress_denied",
            "egress_log_unreadable",
            "elevation_challenge_denied",
            "enrollment_token_issued",
            "enrollment_token_origins_nullified",
            "enrollment_token_revoked",
            "execution_session_replay_refused",
            "executor_cert_revoked",
            "executor_enrollment_token_created",
            "executor_revoked",
            "fido2_challenge_denied",
            "first_admin_enrolled",
            "key_version_deactivated",
            "key_version_revoked",
            "key_version_rolled_back",
            "key_version_rotated",
            "login_failed",
            "recovery_code_reissue_denied",
            "relay_refused",
            "secret_value_disclosed",
            "token_revocation_failed",
        ),
    ),
    (
        "informational",
        (
            "execution_session_created",
            "session_ended",
            "session_started",
        ),
    ),
)


_EVENT_TYPE_CLASS: dict[str, str] = {
    event_type: event_class for event_class, types in _CLASS_MEMBERSHIP for event_type in types
}


def classify_event_type(event_type: str) -> str | None:
    """The class a line is suppressed by or shipped under (`R-2943` cl.1).

    An unenumerated type maps to **no class** and is therefore never selected: the control is
    allowlist-shaped, so it SUPPRESSES — zero bytes — and the emitter says so loudly in a counted
    statement (`R-2956`). Defaulting an unknown type into the shipped-on security class would
    invert the allowlist into a denylist on a new disclosure path, which `R-2674` cl.5 and root
    §2/§4 forbid. The class enumeration lives in docs/siem-audit-stream-schema.md §5, so adding a
    type is a schema-doc act FIRST and a code act second (`R-2956` cl.5).
    """
    return _EVENT_TYPE_CLASS.get(event_type)


class SiemStreamConfig(BaseModel):
    """The emitter's transport configuration. HTTPS-precedent shape (``AuditForwarderConfig``):
    a remote without a CA path is refused at load, and a CA path that does not exist is refused too.
    """

    collector_host: str = Field(min_length=1)
    ca_cert_path: str = Field(description="CA that signed the collector's leaf — mandatory (`R-2941`)")
    client_cert_path: str | None = None
    client_key_path: str | None = None
    selected_classes: tuple[str, ...] = DEFAULT_SELECTED_CLASSES
    # Model default, never a number in prose (`R-2950` operative sub-clause): the buffer bound is
    # this field's default, and the gap event names what a drop above it cost.
    max_buffer_size: int = Field(default=10_000, ge=1)

    @field_validator("collector_host")
    @classmethod
    def _reject_scheme_smuggling(cls, v: str) -> str:
        """The host field names a host, not a URL: a scheme in it is how a plaintext endpoint
        sneaks back in through a config surface. The transport here is TLS 6514 and only that."""
        if "://" in v or "/" in v or ":" in v:
            raise ValueError(
                "siem.collector_host must be a bare host name (no scheme, no port) — "
                "the transport is TLS 6514 only and takes no other address form (R-2941)"
            )
        return v

    @field_validator("ca_cert_path")
    @classmethod
    def _require_existing_ca(cls, v: str) -> str:
        if not v:
            raise ValueError("siem.ca_cert_path is mandatory — refusing to verify nothing (R-2941)")
        if not Path(v).expanduser().exists():
            raise ValueError(f"siem.ca_cert_path does not exist: {v} — refusing to start")
        return v

    @field_validator("selected_classes")
    @classmethod
    def _classes_exist(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        unknown = [c for c in v if c not in EVENT_CLASSES]
        if unknown:
            raise ValueError(
                f"unknown event class(es) {unknown} — the enumeration is {EVENT_CLASSES} "
                "(home: docs/siem-audit-stream-schema.md)"
            )
        return v

    def build_tls_context(self) -> ssl.SSLContext:
        """Client context with verification ON, hostname checking ON, CA file mandatory.

        There is deliberately NO parameter on this function that can turn any of that off
        (root §4: a cell that passes by disabling verification is a defect).
        """
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=str(Path(self.ca_cert_path).expanduser()))
        if self.client_cert_path and self.client_key_path:
            ctx.load_cert_chain(self.client_cert_path, self.client_key_path)
        return ctx


def utc_iso(ts: datetime) -> str:
    """Offset-aware UTC or refuse (root §13; the property survives the wire because the shape
    JSON-in-MSG was chosen for — `R-2940` cl.1)."""
    if ts.tzinfo is None or ts.tzinfo.utcoffset(ts) is None:
        raise ValueError("SIEM stream timestamps must be offset-aware (root §13) — refusing to emit")
    return ts.astimezone(UTC).isoformat()


def serialize_event(
    *,
    event_id: int,
    event_type: str,
    user_id: str | None,
    fields: dict[str, Any] | None,
    timestamp: datetime,
    source_host: str,
) -> str:
    """One RFC 5424 line: JSON in the MSG, `-` in every structured-data slot (`R-2940` cl.1–2).

    The id is the ledger primary key **carried through** (`R-2942`) — this function takes it as an
    argument and mints nothing. Absent optional values are JSON ``null``; present-but-empty is
    ``""`` — the distinction the schema document's three recipes key on.
    """
    msg = json.dumps(
        {
            "id": event_id,
            "event_type": event_type,
            "user_id": user_id,
            "fields": fields,
            "timestamp": utc_iso(timestamp),
        },
        separators=(",", ":"),
    )
    ts = utc_iso(timestamp)
    procid = "-"
    msgid = "-"
    return f"<14>1 {ts} {source_host} {APP_NAME} {procid} {msgid} - {msg}"


def frame_octet_count(line: str) -> bytes:
    """RFC 5425 transport framing for syslog over TLS: ``MSG-LEN SP MSG`` — the length prefix is
    the delimiter, so no extra newline is appended (the count bounds the parse). Decided by the
    transport ruling, not beside it (`R-2955`): octet counting is the standards-track framing for
    syslog over TLS 6514, and the trailer (non-transparent) path is deliberately NOT implemented —
    a trailer character inside a JSON body is the ambiguity this framing ends."""
    raw = line.encode("utf-8")
    return f"{len(raw)} ".encode("ascii") + raw


def parse_frames(data: bytes) -> list[str]:
    """Decode RFC 5425 octet-counted frames — the read face of the shipped framing, used by
    acceptance cells and the collector-side harness, never by the sender path.

    A mis-set or undeliverable length RAISES and the stream is not resynchronised: the declared
    count is the contract, and skipping past a bad one to find the next would re-open exactly the
    trailer-style ambiguity `R-2955` closes. This is why embedded NL/CR/brackets in a JSON body
    arrive whole: the parser trusts the length, never a delimiter.
    """
    frames: list[str] = []
    pos = 0
    while pos < len(data):
        sp = data.find(b" ", pos)
        if sp == -1:
            raise ValueError(f"frame at offset {pos}: no length prefix — refusing to resynchronise")
        try:
            n = int(data[pos:sp])
        except ValueError:
            raise ValueError(
                f"frame at offset {pos}: length prefix {data[pos:sp]!r} is not a number — " "refusing to resynchronise"
            ) from None
        body = data[sp + 1 : sp + 1 + n]
        if len(body) != n:
            raise ValueError(
                f"frame at offset {pos}: declared {n}, only {len(body)} available — refusing to resynchronise"
            )
        frames.append(body.decode("utf-8"))
        pos = sp + 1 + n
    return frames


def build_gap_event_fields(*, dropped_count: int, last_id_before: int, first_id_after: int) -> dict[str, Any]:
    """The gap event's fields (`R-2950` B): the count AND the span boundary.

    ``counter_scope`` states what the count means: monotonic for the life of the PROCESS, not the
    file — the limit is stated rather than hidden, and the durable half of the promise the receiver
    can act on is the id span.
    """
    if dropped_count < 1:
        raise ValueError("a gap event names a drop of at least one line; zero is not a gap")
    if first_id_after <= last_id_before:
        raise ValueError("span boundary is ordered: first id after must exceed last id before")
    return {
        "dropped_count": dropped_count,
        "last_id_before": last_id_before,
        "first_id_after": first_id_after,
        "counter_scope": "process",
    }


def build_suppression_summary_fields(*, suppressed_count: int, suppressed_types: list[str]) -> dict[str, Any]:
    """The summary event's fields (`R-2964` cl.2): the count, and the names of what is absent.

    Two properties this function is the place that enforces, because they are the clause:

    * **names only, never payloads** — the argument type is a list of event TYPE names, and nothing here
      accepts a row, a field dict or a value, so a caller cannot smuggle content onto the wire by shape.
    * **the count is PROCESS-lifetime, and says so** — `counter_scope` states the limit rather than hiding
      it, the same discipline as the gap event (`R-2950`), because a number that resets on restart cannot
      be a retention promise to a third party.

    Zero is not a statement, so a count below one is refused: an empty summary would look like "nothing was
    suppressed" arriving as data, which is the blindness this event exists to end.
    """
    if suppressed_count < 1:
        raise ValueError("a suppression summary names at least one suppressed row; zero is not a statement")
    if not suppressed_types:
        raise ValueError("a suppression summary names which event types were suppressed; an empty list is not")
    return {
        "suppressed_count": suppressed_count,
        "suppressed_types": sorted(suppressed_types),
        "counter_scope": "process",
    }


class SiemEmitter:
    """Buffer + selection control + serializer: the emitter face, nothing transport-bound.

    The allowlist is evaluated AT the export point (`R-2943` cl.1): an unselected class produces
    ZERO bytes — its lines are never serialized and never enter the buffer, so the wire cannot
    carry them even by a later flush. Selection changes nothing else: the bytes of a shipped line
    do not depend on which other classes are selected (no reorder, no reformat).
    """

    def __init__(self, *, selected_classes: tuple[str, ...], max_buffer_size: int, source_host: str):
        self._selected = frozenset(selected_classes)
        self._max = max_buffer_size
        self._source_host = source_host
        self._buf: deque[tuple[int, str]] = deque()  # (ledger id, wire line)
        self.dropped_total = 0  # PROCESS-lifetime, like the shipped spool counter it mirrors
        self._last_dropped_id: int | None = None
        #: PROCESS-lifetime count of rows the selection control suppressed — for EITHER reason, an
        #: unenumerated type or a class the operator did not select (`R-2964` cl.2). The count exists so
        #: "nothing on the wire" can be told apart from "something was suppressed" by the receiver, which
        #: is the half `R-2956` left to our own log.
        self.suppressed_total = 0
        #: Event type NAMES suppressed since the last summary was handed out. Names only, never a payload,
        #: and cleared on each statement so a repeat summary is not a repeat of the same list.
        self._suppressed_types: set[str] = set()
        self._suppression_reported = 0
        #: PROCESS-lifetime count of unenumerated types suppressed (`R-2956`): the statement is
        #: counted, and it SPEAKS PER ROW (`R-2958` cl.2). The per-type edge latch this used to carry
        #: printed "1 unenumerated line(s)" forever while this counter climbed past 500 in the same
        #: process — a durable artifact asserting a number the same process contradicts.
        #: The #651 edge discipline was earned against attacker-shaped flood load; this trigger
        #: population is a deploy fault (a type the ledger writes that the schema doc does not
        #: enumerate), which is rare, bounded, and precisely the moment a loud signal exists to be loud.
        self.unknown_suppressed_total = 0

    def offer(self, row: dict[str, Any]) -> str | None:
        """Take one ledger-shaped row (id, event_type, user_id, fields, timestamp). Returns the
        wire line if it was buffered, ``None`` if its class is not selected OR its type is
        unenumerated (both: ZERO bytes) — and an unenumerated type is also announced in a counted
        statement naming the type (`R-2956`), so suppression is never silent. A selected line that
        overflows the bound drops the OLDEST buffered line and counts it, the same discipline as
        the shipped spool (`R-2950` measured face)."""
        event_class = classify_event_type(row["event_type"])
        if event_class is None:
            self.unknown_suppressed_total += 1
            self._note_suppression(row["event_type"])
            # One WARNING per suppressed row, each carrying the cumulative count (`R-2958` cl.2).
            logger.warning(
                "SIEM emitter: event type %r is not in the class enumeration (docs/siem-audit-stream"
                "-schema.md §5), so ZERO bytes were sent for it; %d unenumerated line(s) suppressed "
                "this process so far. Adding a type is a schema-doc act first, a code act second. "
                "Nothing else on the wire changed.",
                row["event_type"],
                self.unknown_suppressed_total,
            )
            return None
        if event_class not in self._selected:
            self._note_suppression(row["event_type"])
            return None
        wire_fields = row.get("fields")
        if isinstance(wire_fields, str):
            # The ledger stores the JSON dict as Text (models.py serialize_fields); on the wire it
            # is an OBJECT again — the doc's field table says object, and json.loads is the inverse.
            wire_fields = json.loads(wire_fields) if wire_fields else None
        line = serialize_event(
            event_id=row["id"],
            event_type=row["event_type"],
            user_id=row.get("user_id"),
            fields=wire_fields,
            timestamp=row["timestamp"],
            source_host=self._source_host,
        )
        if len(self._buf) >= self._max:
            dropped_id, _ = self._buf.popleft()
            self.dropped_total += 1
            self._last_dropped_id = dropped_id
        self._buf.append((row["id"], line))
        return line

    def gap_event_row(self, first_id_after: int) -> dict[str, Any] | None:
        """Build the gap event the buffer owes after a drop, or None if there was no drop.

        The row is ledger-shaped: it gets its id when the ledger inserts it (minted at insert,
        `R-2942`), which this module never does — so this returns the row *to write*, count and
        span included, and the caller carries the id back in on export.
        """
        if self._last_dropped_id is None:
            return None
        fields = build_gap_event_fields(
            dropped_count=self.dropped_total,
            last_id_before=self._last_dropped_id,
            first_id_after=first_id_after,
        )
        return {"event_type": GAP_EVENT_TYPE, "user_id": None, "fields": fields, "timestamp": datetime.now(UTC)}

    def _note_suppression(self, event_type: str) -> None:
        """Record that a row produced zero bytes, by name and by count (`R-2964` cl.2).

        Called on both suppression paths — an unenumerated type and a class the operator did not select.
        It states nothing; it only keeps the numbers the summary row needs, so the statement is made once
        per send cycle instead of once per row.
        """
        self.suppressed_total += 1
        self._suppressed_types.add(event_type)

    def suppression_summary_row(self) -> dict[str, Any] | None:
        """The summary the collector is owed, or None when there is nothing new to say.

        Returns a row carrying the process-lifetime count and the NAMES suppressed since the last
        statement — never a payload, never a user id, never command text (`R-2964` cl.2). Its own
        correlation id is minted when the ledger inserts it, so this module still mints nothing
        (`R-2942`), exactly as `gap_event_row` does.

        The cadence is the sender's, not a timer of its own: a caller asks once at stream start and once
        per send cycle, and this returns None when no new suppression has landed since the previous
        statement. `R-2964` cl.2 is explicit that a second independent timer would be a defect, so there is
        no interval constant here.
        """
        if self.suppressed_total <= self._suppression_reported or not self._suppressed_types:
            return None
        fields = build_suppression_summary_fields(
            suppressed_count=self.suppressed_total,
            suppressed_types=sorted(self._suppressed_types),
        )
        self._suppression_reported = self.suppressed_total
        self._suppressed_types.clear()
        return {
            "event_type": SUPPRESSION_EVENT_TYPE,
            "user_id": None,
            "fields": fields,
            "timestamp": datetime.now(UTC),
        }

    def pending_lines(self) -> list[str]:
        """The buffered lines, oldest first — order preserved regardless of selection."""
        return [line for _, line in self._buf]


def _is_refusal_shape(exc: BaseException) -> bool:
    """Is this error the peer walking away, as opposed to a timeout or a programming fault?

    The set is the measured one, at ten repetitions of the refused arm: `ECONNRESET` (a
    `ConnectionResetError`, 7 runs) and `ENOTCONN` (a bare `OSError`, 3 runs). `ssl.SSLError` is
    deliberately NOT here — that is a real TLS verdict with its own name and its own message, and the
    1330 fault-table cells assert it as itself.

    A timeout is not a refusal either, and `TimeoutError` is an `OSError` subclass, so the errno test
    is what keeps the two apart rather than a bare `except OSError` swallowing both.
    """
    if isinstance(exc, ssl.SSLError | TimeoutError):
        return False
    return isinstance(exc, ConnectionError) or getattr(exc, "errno", None) in (
        _errno.ENOTCONN,
        _errno.EPIPE,
        _errno.ECONNRESET,
    )


class SiemDeliveryRefused(RuntimeError):
    """The collector refused the session AFTER our write had already gone out (`R-2958` cl.1).

    This exists so the refused face has ONE name. What the kernel hands back on that arm is not
    stable: measured over 10 runs at leg 1387 it was `ConnectionResetError` 7 times and
    ``OSError``/``ENOTCONN`` 3 times, and a test that asserted either would be right most of the
    time and wrong some of it — which is the same coin flip the defect was, wearing a different hat.

    It is a `RuntimeError`, not an `ssl.SSLError`, because nothing about the TLS layer failed: the
    handshake completed, the write completed, and the peer then rejected US. The count this call was
    about to return is named in the message, because the number was never delivered and a reader of
    the log must be able to see the size of what to retry.
    """


class SiemSender:
    """The TLS 6514 client face: verification mandatory, hostname checking mandatory.

    ``send_lines`` opens one connection (octet-counted frames per `R-2950`/`R-2940`), writes every
    line, and then CONFIRMS before it counts (`R-2958` cl.1). The three outcomes are different and
    are not collapsed into one another:

    * a session the collector **refuses** raises `SiemDeliveryRefused` — the bytes were written and
      the peer rejected them, so **no count is returned**, because a returned count is what a caller
      reads as delivery. The shipped shape was worse than a consistent wrong answer: leg 1385 measured
      one refused session returning ``1`` with 0 bytes kept, and leg 1387 re-ran that face ten times and
      got a count back 6 times and a raise 4 times. It was a race, not a rule.
    * a session the collector **accepts and closes** returns the count.
    * a session the collector **accepts and holds open** also returns the count, after the bound, and
      that is NOT a confirmation: RFC 5425 defines no acknowledgement, so "the peer did not object
      within `SIEM_CONFIRM_TIMEOUT_SECONDS`" is the strongest evidence this transport can give, and
      the claim vocabulary here has always been at-least-once (`R-2950`, `R-2942` cl.5) rather than
      delivered. A caller that needs more than that needs an application-level ack, which is not
      something a syslog transport can be made to have.

    **What the confirm buys, and what it does not** (`R-2958` cl.1, read with leg 1387's
    distribution). It makes a refusal observable. It does not make either outcome a proof: a raise
    here can also be a plain network reset on a session nobody refused, and a returned count can come
    from a collector that is healthy, silent and never closes. **Neither direction is deterministic
    evidence of delivery.** And the bytes of a refused session are gone on every arm, raised or not —
    so a caller that cannot afford to lose an event needs the ledger and its retry, not this return
    value. That is the whole reason the count stopped being the interesting part of this function.

    A handshake failure still propagates as the `ssl.SSLError` it is — that half was always true and
    is what the 1330 fault-table cells (expired leaf, wrong CA, hostname mismatch) assert. The claim
    this docstring used to make, that nothing was ever swallowed into an assume-delivered path, was
    false on the refused-after-write face and is corrected here rather than deleted.
    """

    def __init__(self, config: SiemStreamConfig):
        self._config = config
        self.port = SIEM_TLS_PORT  # constant, not config (R-2941)

    def send_lines(self, lines: list[str]) -> int:
        if not lines:
            return 0
        ctx = self._config.build_tls_context()
        payload = b"".join(frame_octet_count(line) for line in lines)
        with socket.create_connection((self._config.collector_host, self.port), timeout=10) as sock:
            # wrap_socket is taken OUT of a `with` on purpose. Its __exit__ calls unwrap(), and on
            # the refused face that raises during exception UNWINDING — which replaced the named
            # SiemDeliveryRefused with a bare ConnectionResetError, measured at leg 1387. Closing by
            # hand, with the close's own errors ignored, keeps the exception the caller sees the one
            # that actually matters: the refusal, not the mess of shutting a dead session down.
            tls = ctx.wrap_socket(sock, server_hostname=self._config.collector_host)
            try:
                tls.sendall(payload)
                self._confirm(tls)
            except OSError as exc:
                if _is_refusal_shape(exc):
                    raise SiemDeliveryRefused(
                        f"SIEM collector refused the session after {len(lines)} line(s) were written; "
                        f"no delivery is claimed for them ({type(exc).__name__}: {exc})"
                    ) from exc
                raise
            finally:
                try:
                    tls.close()
                except OSError:
                    pass  # a dead peer cannot be closed twice; the outcome is already recorded
        return len(lines)

    @staticmethod
    def _confirm(tls: ssl.SSLSocket) -> None:
        """Half-close, then read until the peer closes or the bound expires (`R-2958` cl.1).

        The half-close is what lets a well-behaved collector finish: it reads until EOF, so without
        our ``SHUT_WR`` a collector that closes only on our EOF would sit waiting for a second write
        we are never going to make. Reading without closing first would hang against exactly the
        healthy collectors this arm must not break.

        Class order matters here and is not decoration: ``ssl.SSLError``, ``TimeoutError`` and
        ``ConnectionError`` are ALL ``OSError`` subclasses, so the specific cases must be caught
        before the general one or a bound expiry gets reported as a refusal.

        The ``shutdown`` call is INSIDE the try for the same reason: on the refused face the peer is
        already gone, so ``shutdown`` itself can raise ``ENOTCONN`` before the read ever runs. Measured
        at leg 1387 — that is how the first version of this arm let one bare ``OSError`` escape a cell
        that asserts a named type. Half-closing is part of confirming, so its failure is part of the
        answer.

        This function classifies nothing on its own: it returns (confirmed, or bounded with no
        objection) or it lets the error reach `send_lines`, which is the single place that decides what
        a refusal looks like. Two sites naming the same failure is how they drift apart.
        """
        tls.settimeout(SIEM_CONFIRM_TIMEOUT_SECONDS)
        try:
            tls.shutdown(socket.SHUT_WR)
            while True:
                if not tls.recv(4096):
                    return  # orderly close from the peer: the write is confirmed
        except TimeoutError:
            # The bound expired with no objection. NOT a refusal, and not a confirmation either:
            # RFC 5425 has no acknowledgement, so this is as far as this transport can see. The
            # module's claim vocabulary is at-least-once (`R-2950`, `R-2942` cl.5), which is exactly
            # the promise that survives this return. `TimeoutError` is an `OSError` subclass, so it
            # is named HERE and must stay ahead of `send_lines`' refusal test, or a patient healthy
            # collector gets reported as one that rejected us.
            return
