# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""The SIEM stream's runtime seam: the one place the sender and its drain are built, fed and started.

The emitter face (`core.siem_stream`), the two transports, the single drain and the four
`VENYA_SIEM_*` timings shipped before this module existed; what was missing was any runtime path that
constructs them, so the stream could not be witnessed working on a running core (`R-3082` crit 3). This
module is that path, and it stays thin by design: it decides **whether** the stream is armed, **where**
rows enter it, and **when** a cycle runs. Every byte-level claim — framing, TLS, class selection, the
gap arithmetic, the per-destination lapse — belongs to `core.siem_stream`, where its own suite tests it.

Three shapes, in the order a reader meets them:

- **Armed by configuration, never by a flag** (`build_siem_stream`): a deployment that did not configure
  the stream constructs nothing — no emitter, no transport, no socket, no task. The section is the
  switch; a second knob over one decision is the split-brain class #603 exists to prevent.
- **One feed point** (`install_siem_stream_feed`): a listener on the insert flush of a Session. There are
  21 audit-row construction sites in `packages/server/src` and no shared writer function between
  them, so a per-site call would be 21 places for the wire to fall behind the ledger. The ids the stream
  carries are the ones the ledger minted (`R-2942`), and a row enters the buffer only after its own
  INSERT has run and only on the transaction that landed it.
- **One cycle, on the shipped task idiom** (`siem_stream_loop`): the drain performs no sleeping
  (`R-3049` cl.1), so this task sleeps what the cycle handed out. The synchronous send and the statement
  write-back run in a worker thread for the same reason #603 offloads the snapshot publisher: a collector
  that stalls must not park the core's single event loop, and a cycle is worth no more than a delay.

**What this module does not do.** It invents nothing: `SiemDeliveryRefused` and the rest of the
delivery vocabulary are the shipped ones, and `R-2674` cl.5 leaves delivery semantics undecided, so no
error class, retry guard or reclassification is added here. It mints no ids, selects no classes (that is
the emitter's face, `R-2943` cl.1), and turns nothing on for a deployment that did not ask for it. What
it does add, at `#824`, is the carry: a statement the drain announced about one destination is handed to
the OTHER destination by `_carry_statements`, after the ledger has inserted it — the listener
exclusion in `SIEM_STREAM_STATEMENT_TYPES` stays, because that is the path a failed send feeds.
"""

from __future__ import annotations

import asyncio
import json
import logging
import socket
import threading
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any

from core.siem_stream import (
    CONNECTION_FAILURE_EVENT_TYPE,
    DELIVERY_GAVE_UP_EVENT_TYPE,
    GAP_EVENT_TYPE,
    HANDSHAKE_FAILURE_EVENT_TYPE,
    SUPPRESSION_EVENT_TYPE,
    SiemDrain,
    SiemEmitter,
    SiemSender,
    SiemStreamConfig,
    SiemSyslogTransport,
    SiemWebhookTransport,
    classify_event_type,
)
from sqlalchemy import event
from sqlalchemy.orm import Session

from .metrics import SIEM_STREAM_COLLECTOR

logger = logging.getLogger("venya.server")

#: The drain's own delivery statements: the two announced failure types, the give-up row that carries
#: both lapse transitions, and the gap event (`R-3040` cl.7, `R-2972` cl.3). They are excluded from the
#: feed for one reason, and it is load-bearing rather than tidy: all four are enumerated members of the
#: `security` class (`core.siem_stream._CLASS_MEMBERSHIP`), so a feed that offered every audit insert
#: would put the drain's news back into its own buffer. A collector that is down would then journal a
#: failure row, offer it, fail to send it, journal another, forever, on the one channel that cannot
#: carry any of it. The set is drawn from the shipped constants rather than re-typed, so a rename on the
#: emitter face moves this set with it.
#:
#: This is the bound on the LISTENER road, and nothing more: the rows still reach a collector, by
#: `SiemStream._carry_statements`, which offers them once the ledger has minted their ids and only to a
#: stream that has a second destination to carry them. Excluding them here is what keeps a failed send
#: from minting the next one; the carry is what stops the news from being silent (`#824`).
#:
#: Home ruling: `wren-answer-1852-seam-decision-20261124.md`, decision 1 clause 3.
SIEM_STREAM_STATEMENT_TYPES: frozenset[str] = frozenset(
    {
        GAP_EVENT_TYPE,
        HANDSHAKE_FAILURE_EVENT_TYPE,
        CONNECTION_FAILURE_EVENT_TYPE,
        DELIVERY_GAVE_UP_EVENT_TYPE,
    }
)

#: The destination names an armed deployment writes, and they are the accepted spellings:
#: `O1507`, landed as `R-3098`, which discharged `R-3040` cl.1 Q7 for exactly these four and declined the
#: flat `VENYA_SIEM_*` destination alternative. They are the section form the mount on `ServerConfig.siem`
#: produces from the field names already spelled on `SiemStreamConfig`, held in one block so a reader meets
#: the whole surface at once. `test_the_block_is_what_the_section_mount_derives` fails if the mount and this
#: block ever disagree, and `test_the_reference_page_lists_the_accepted_names` binds this set to the
#: configuration reference.
DESTINATION_ENV_NAMES: frozenset[str] = frozenset(
    {
        "VENYA_SIEM__COLLECTOR_HOST",
        "VENYA_SIEM__CA_CERT_PATH",
        "VENYA_SIEM__CLIENT_CERT_PATH",
        "VENYA_SIEM__CLIENT_KEY_PATH",
    }
)

#: How long a cycle with nothing to send waits before looking again. Not an operator knob: the four
#: timings an operator moves live in `SIEM_ENV_KEYS` and the drain re-reads them every cycle. This one
#: only bounds the wait on rows nobody has offered yet.
STREAM_IDLE_WAIT_SECONDS = 1.0

#: The bound on the one reachability probe taken per destination at arm time (`#824`, leg 1950), in
#: seconds. Not an operator knob either — a destination is asked once, when the stream is armed, and
#: nothing about the answer changes what the drain does later. It exists so the boot line can be
#: believed: the drain never dials a destination until a row is offered, so an armed stream pointed at a
#: collector it cannot reach used to print `SIEM stream armed` and say nothing more for as long as the
#: road stayed down (measured at the estate: 178 s, zero notices, report 448 §3a).
#: shortcut: the bound covers the connect, not the name lookup in front of it; upgrade when a collector
#: whose DNS is stalled shows up as more than this per destination.
ARM_PROBE_TIMEOUT_SECONDS = 2.0

#: The event types the core records for a run AND receives back as the executor's forwarded copy.
#: Measured in the beta4 dogfood run (report 423, ledger rows 628 and 629): one `run_command` reached
#: the collector as two `command_executed` lines under two different `user_id` values, so a SIEM
#: counted two runs and had to guess which principal acted.
#: `command_rejected` joins it for the same reason on the other road an auditor reads — a refusal.
#: Estate measurement at the release face (leg 1902 bug 4, three refused runs of the executor's 422
#: `Command not in trusted paths` lane): audit ids 645/646, 649/650 and 653/654 — an executor row and
#: a server row per refusal — and all six reached the collector, while one executed command counted
#: once. Both writers are shipped and both name the same run: the core's row comes from
#: `packages/server/src/server/routes/executors.py` (`_record_rejection_audit`, the #424 convergence
#: point for the relayed 422, and `_record_relay_refusal_audit` for a refused dial), the copy from
#: `packages/executor/src/executor/executor.py` (both pre-sandbox gates call
#: `audit_logger.emit("command_rejected", ...)`, and that logger binds the relay request's own
#: `session_id` — `relay_listener.py`, `executor_factory(session_id)`).
#: The ruled face (`R-3104` staffing, leg 1883): the line the stream carries is the CORE's row — it
#: names the operator who ran the command and carries `exit_code` and `masked_count`, which the
#: executor's spool line does not. The forwarded copy is still journalled in `audit_events`, because
#: the ledger is the store of record and the auditor's read face (`O1120`: forwarded events are
#: copies); it is only not re-emitted to a collector that already holds the same run.
#: The arm reads the shipped provenance flag, not a new one: `forwarded` is set once, at ingest
#: (`packages/server/src/server/routes/audit.py`, `_write_forwarded_events`), and by no core writer —
#: so a core row can never be silenced by it, and every other forwarded type (`relay_refused`,
#: `egress_denied`, `credential_injected`) still travels.
#: The withheld row is not announced in `audit_suppressed` (`R-2964` cl.2), and that is deliberate
#: rather than an omission — but since leg 1895 the withhold is GATED, not assumed: a copy is
#: withheld only once this stream has actually handed over the core's line for the SAME
#: `session_id` (the per-run memory below), so the collector holds the run's row whenever a copy is
#: dropped. `session_id` names exactly one run because `ExecutionSession` is one command per row
#: (`packages/core/src/core/iam/models.py`, `class ExecutionSession`). A copy whose twin has not
#: been seen is parked for `FORWARD_PENDING_MAX_CYCLES` drain cycles (the dogfood face journalled
#: the forwarded row BEFORE the core row — report 423 ids 628/629) and then travels as that run's
#: only record: this is the road `routes/executors.py` takes when the relay answers 502 and the
#: core row is never written (peer finding F-1893-1 at leg 1893) — withholding there would drop a
#: command that ran from the wire in silence.
FORWARDED_DUPLICATE_TYPES: frozenset[str] = frozenset({"command_executed", "command_rejected"})

#: How long a twin-less forwarded copy waits in the feed before it travels (`SiemStream._cycle_no`
#: units, one per drain pass). Two cycles bound the forwarded-before-core journalling window seen
#: live; a twin that lands after the window is a duplicate, which the documented delivery claim at
#: `docs/siem-audit-stream-schema.md` §4 already permits (at-least-once, id-keyed) — a visible
#: second line is an operator-readable count, a silently withheld only-record is a hole.
FORWARD_PENDING_MAX_CYCLES = 2

#: Parking-lot bound. Oldest parked rows are released into the buffer when it is full — the park
#: can delay a line, never delete one (same discipline as `stage`'s drop-oldest WARNING, `R-2950`).
FORWARD_PENDING_MAX_ROWS = 256

#: Per-run memory of core rows this stream has handed over, keyed by `session_id`, FIFO-bounded.
#: A twin arriving after eviction re-travels its copy as a duplicate — same tolerated face.
SEEN_RUN_MEMORY_ROWS = 4096

#: The transaction-scoped stash the session listeners share. Named here so the feed and the write-back
#: cannot disagree about which list belongs to this transaction.
_STAGE_KEY = "venya_siem_staged_rows"

#: Twin-less forwarded copies found by THIS transaction's flush. They join the stream's park only at
#: commit, exactly as the stash joins the buffer only at commit: a rolled-back audit write must not
#: leave a copy on this seam's books for a row that never landed.
_PARK_KEY = "venya_siem_parked_copies"


def feed_exclusion_types(emitter: SiemEmitter) -> frozenset[str]:
    """Which event types this stream must never hand back to itself AT THE FEED.

    The four statements above are always excluded. The suppression summary joins them only on a stream
    that does not carry its class: `SiemEmitter.offer` counts a withheld row as suppressed
    (`siem_stream.py`, in `SiemEmitter.offer` and `SiemEmitter._note_suppression`), so on a deployment
    that unselected `security`, offering the row that reports what was withheld would suppress itself,
    arm the latch again, and produce a fresh summary every cycle forever. It is the same self-feeding
    shape the four are excluded for, arrived at from the other side, and the default selection carries
    `security`, so the summary travels by default (`R-2964` cl.2 — the collector is owed the sentence
    about what was withheld). This set is unchanged by `#824`: the carry of a delivery statement is an
    explicit offer after the insert, not a listener, and a row this set holds back never reaches it.
    """
    excluded = set(SIEM_STREAM_STATEMENT_TYPES)
    if classify_event_type(SUPPRESSION_EVENT_TYPE) not in emitter._selected:
        excluded.add(SUPPRESSION_EVENT_TYPE)
    return frozenset(excluded)


def _fields_body(fields: Any) -> dict[str, Any] | None:
    """The unpack `SiemEmitter.offer` applies: the ledger hands `fields` as JSON text
    (`models.py`, `serialize_fields`); callers may hand a dict; anything else reads None."""
    if isinstance(fields, str):
        try:
            fields = json.loads(fields)
        except ValueError:
            return None
    return fields if isinstance(fields, dict) else None


def is_forwarded_duplicate(event_type: str, fields: Any) -> bool:
    """Whether this row is the executor's forwarded copy of a type the core records itself.

    This is the CANDIDATE test, not the withhold decision: since leg 1895 the feed withholds only
    when the run's twin is also identified (`forwarded_run_id`). An unreadable body is not a
    candidate: the arm stays closed, because a row withheld on a guess is a hole in the trail and a
    row sent twice is only a count an operator can see through.
    """
    if event_type not in FORWARDED_DUPLICATE_TYPES:
        return False
    body = _fields_body(fields)
    return body is not None and body.get("forwarded") is True


def forwarded_run_id(event_type: str, fields: Any) -> str | None:
    """Which run a row speaks for (`session_id`), for the forwarded-copy gate.

    Returns the id for a forwarded candidate whose body names a run, None otherwise — and None
    means the copy TRAVELS: a row the gate cannot key is a row the gate cannot prove is redundant,
    and the shipped rule never silences an unproven row.
    """
    if not is_forwarded_duplicate(event_type, fields):
        return None
    body = _fields_body(fields)
    sid = body.get("session_id") if body is not None else None
    return sid if isinstance(sid, str) and sid else None


def core_run_id(event_type: str, fields: Any) -> str | None:
    """The `session_id` of a core row of a duplicate type (not the forwarded copy).

    This is what the twin memory keys on: the core's line for a run, handed over, licenses
    withholding that run's forwarded copy.
    """
    if event_type not in FORWARDED_DUPLICATE_TYPES:
        return None
    body = _fields_body(fields)
    if body is None or body.get("forwarded") is True:
        return None
    sid = body.get("session_id")
    return sid if isinstance(sid, str) and sid else None


@dataclass
class SiemStream:
    """The armed stream: the buffer, the single drain over two transports, and the handoff between them.

    `SiemEmitter` is not thread-safe — its buffer, drop counter and suppression latch are plain
    attributes — and from here two threads reach it: the drain task that offers, takes, sends and
    clears, and the request threads that hand rows over at commit. The split is deliberate and it is
    the whole availability story for this seam. A request thread takes `_stage_lock` ONLY, which is
    never held across I/O, so a stalled collector cannot block an audit write: the send runs under
    `_gate`, which belongs to the drain thread alone. Rows queue in `_staged` meanwhile, bounded by the
    buffer bound the config already carries.

    `_on_*` are the four listener methods bound ONCE. SQLAlchemy keys a listener on function identity,
    and a bound attribute access returns a fresh object each time, so `remove_siem_stream_feed` could
    never find what `install_siem_stream_feed` attached if these were taken at the call site.
    """

    emitter: SiemEmitter
    drain: SiemDrain
    never_offers: frozenset[str] = frozenset()
    _gate: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _stage_lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _staged: list[dict[str, Any]] = field(default_factory=list, repr=False)
    _take: threading.Event = field(default_factory=threading.Event, repr=False)
    _overflow_total: int = 0
    # Per-run twin memory (FIFO-bounded): the `session_id`s of core rows this stream has handed
    # over at COMMIT (`stage`), which is what licenses withholding a later forwarded copy.
    _seen_runs: OrderedDict[str, None] = field(default_factory=OrderedDict, repr=False)
    # Forwarded copies whose twin has not been seen, `sid -> rows`, waiting for the core line or
    # their release (`FORWARD_PENDING_MAX_CYCLES`, counted from `_parked_born`).
    _parked: OrderedDict[str, list[dict[str, Any]]] = field(default_factory=OrderedDict, repr=False)
    _parked_born: dict[str, int] = field(default_factory=dict, repr=False)
    _cycle_no: int = 0

    def __post_init__(self) -> None:
        self._on_begin = self._begin_stash
        self._on_flush = self._stage_stash
        self._on_commit = self._deliver_stash
        self._on_rollback = self._drop_stash

    @property
    def destinations(self) -> tuple[str, ...]:
        return self.drain.destinations

    @property
    def overflow_total(self) -> int:
        """Rows this stream could not take because its buffer was full. Process-lifetime, like the
        emitter's own `dropped_total`, and stated in a WARNING each time it grows."""
        return self._overflow_total

    # -- the feed: three session listeners and the handoff they share -----------------------------

    def _begin_stash(self, session: Session, transaction: Any, connection: Any) -> None:
        """`after_begin` carries three arguments, unlike the other three listeners (measured, not remembered)."""
        session.info.pop(_STAGE_KEY, None)
        session.info.pop(_PARK_KEY, None)

    def _stage_stash(self, session: Session, flush_context: Any) -> None:
        """Read `session.new` while it is still populated and the minted ids are still on the objects."""
        from core.iam.models import AuditEvent

        rows: list[dict[str, Any]] = []
        for obj in session.new:
            if not isinstance(obj, AuditEvent) or obj.event_type in self.never_offers or obj.id is None:
                continue
            row = {
                "id": obj.id,
                "event_type": obj.event_type,
                "user_id": obj.user_id,
                "fields": obj.fields,
                "timestamp": obj.timestamp,
            }
            sid = forwarded_run_id(obj.event_type, obj.fields)
            if sid is not None:
                # the gate (leg 1895): withhold ONLY against a seen twin — same transaction, this
                # stream's committed history, or the buffer not yet drained; no twin means the copy
                # is parked, not dropped, so the 502 road still carries the run's only line.
                if self._twin_known(sid, session, rows):
                    continue
                session.info.setdefault(_PARK_KEY, []).append((sid, row))
                continue
            rows.append(row)
        if rows:
            session.info.setdefault(_STAGE_KEY, []).extend(rows)

    def _twin_known(self, sid: str, session: Session, building: list[dict[str, Any]]) -> bool:
        """Whether this stream has the core's line for THIS run, at any stage of the handoff."""
        with self._stage_lock:
            if sid in self._seen_runs:
                return True
            candidates = [*self._staged, *session.info.get(_STAGE_KEY, ()), *building]
        for row in candidates:
            if core_run_id(row["event_type"], row["fields"]) == sid:
                return True
        return False

    def _park(self, sid: str, row: dict[str, Any]) -> None:
        """Hold a twin-less forwarded copy on the stream; the park delays a line, it never deletes one.

        Over the row bound the OLDEST park is released into the buffer — the same prefer-the-newest
        discipline `stage` applies to a full buffer, and with the same disclosure: a WARNING, and the
        row TRAVELS, so a flooded park costs ordering and duplicate risk, never silence.
        """
        released: list[list[dict[str, Any]]] = []
        with self._stage_lock:
            entry = self._parked.get(sid)
            if entry is None:
                self._parked[sid] = [row]
                self._parked_born[sid] = self._cycle_no
            else:
                entry.append(row)
                self._parked_born.setdefault(sid, self._cycle_no)
            self._parked.move_to_end(sid)
            total = sum(len(rs) for rs in self._parked.values())
            while total > FORWARD_PENDING_MAX_ROWS and self._parked:
                _, older_rows = self._parked.popitem(last=False)
                released.append(older_rows)
                total -= len(older_rows)
        for rows_out in released:
            logger.warning(
                "SIEM stream: %d parked forwarded row(s) released early (park over %d rows): the twin "
                "was withheld from by this stream already, so this can only read as a second line — "
                "a count, not a hole.",
                len(rows_out),
                FORWARD_PENDING_MAX_ROWS,
            )
            self.stage(rows_out)

    def _release_expired_parks(self) -> None:
        """Move parks past their cycle bound into the buffer. Runs on the drain thread per pass."""
        due: list[list[dict[str, Any]]] = []
        with self._stage_lock:
            for sid in list(self._parked):
                if self._cycle_no - self._parked_born[sid] >= FORWARD_PENDING_MAX_CYCLES:
                    due.append(self._parked.pop(sid))
                    self._parked_born.pop(sid, None)
        if due:
            self.stage([row for rows_out in due for row in rows_out])

    def _deliver_stash(self, session: Session) -> None:
        rows = session.info.pop(_STAGE_KEY, None)
        parked = session.info.pop(_PARK_KEY, None)
        for sid, row in parked or ():
            self._park(sid, row)
        if rows:
            self.stage(rows)

    def _drop_stash(self, session: Session) -> None:
        session.info.pop(_STAGE_KEY, None)
        session.info.pop(_PARK_KEY, None)

    def stage(self, rows: list[dict[str, Any]]) -> None:
        """Take the rows one transaction just landed. Runs on the request thread and never blocks.

        Above the buffer bound the OLDEST staged row is dropped and counted, the same discipline the
        emitter applies to its own buffer (`R-2950`'s measured face), so a stalled send can grow this
        list but cannot grow it without limit. Nothing is lost from the ledger: the durable half is the
        audit table and the wire is the copy (`O1120`).

        shortcut: a row dropped here leaves the wire without a gap event, because the emitter's drop
        latch cannot be cleared at this face (see `_journal`); upgrade when `siem_stream` gains one.
        """
        if not rows:
            return
        bound = self.emitter._max
        overflow = 0
        with self._stage_lock:
            # a core row landing IS the twin the park waits for: its copies are now redundant, and
            # the row that travels is the operator's — drop them here, not after a cycle of delay.
            for row in rows:
                sid = core_run_id(row["event_type"], row["fields"])
                if sid is not None:
                    self._seen_runs[sid] = None
                    self._seen_runs.move_to_end(sid)
                    while len(self._seen_runs) > SEEN_RUN_MEMORY_ROWS:
                        self._seen_runs.popitem(last=False)
                    if self._parked.pop(sid, None) is not None:
                        self._parked_born.pop(sid, None)
            merged = self._staged + rows
            if len(merged) > bound:
                overflow = len(merged) - bound
                # keep the NEWEST `bound` rows: what the core could not send in time is the oldest news
                # it had, and the collector is owed the current state over the stale state
                self._staged = merged[-bound:]
                self._overflow_total += overflow
            else:
                self._staged = merged
        if overflow:
            logger.warning(
                "SIEM stream: %d event(s) left the stream unsent because its buffer was full with a send "
                "in flight (%d this process). The ledger holds every one of them; the wire does not. "
                "Raise siem.max_buffer_size, or read this as the collector slower than the core.",
                overflow,
                self._overflow_total,
            )
        self._take.set()

    # -- the cycle -----------------------------------------------------------------

    def run_cycle(self, session_factory: Any) -> Any:
        """One take-send-confirm pass, its write-back, and the carry of what that pass announced.

        Ordering is the one `R-2972` cl.3 and the shipped latches require: move the staged rows in, send
        and clear by confirmed id, then read the statements the cycle owes, then journal them, then hand
        the journalled statements back to the buffer for the arm that is alive (`_carry_statements`). A
        statement is never offered into a buffer that has just overflowed, because the event it is about
        is the event the drop-oldest rule would take.
        """
        try:
            rows = self._offer_and_cycle()
        except Exception:
            # A cycle that raises is contained here. What it was carrying is durable already, so giving
            # up on a pass costs delay and never loss — and letting it escape costs a stream that
            # stopped with nothing said about it.
            logger.warning("SIEM stream: cycle failed; buffered lines stay buffered for the next pass", exc_info=True)
            return None
        try:
            landed = self._journal(session_factory, rows)
        except Exception:
            logger.warning("SIEM stream: statement rows did not reach the ledger, so none was offered", exc_info=True)
            return rows
        # The statements now carry the ids the ledger minted, so the news of one arm's state can be
        # handed to the other (`#824`). It happens here, after the insert, and not through the feed
        # listener, which stays closed against these types: `never_offers` is the bound on the path a
        # failed send mints more of the same, and this is the one path that is not that.
        self._carry_statements(landed)
        return rows

    def _offer_and_cycle(self) -> list[dict[str, Any]]:
        """One gated pass: staged rows into the buffer, one drain cycle, and the rows owed the ledger.

        `drain.cycle()` does the socket work, so this lock is held across a send — and no request
        thread ever waits on it, because staging takes `_stage_lock` only. The staged list is emptied
        under `_stage_lock` before the gate is taken, so a commit that lands mid-send queues behind the
        next cycle rather than being dropped, which is what keeps the claim at-least-once rather than
        at-most-once (`R-2972` cl.1).
        """
        with self._stage_lock:
            self._cycle_no += 1
        self._release_expired_parks()
        with self._stage_lock:
            staged, self._staged = self._staged, []
        with self._gate:
            for row in staged:
                self.emitter.offer(row)
            result = self.drain.cycle()
            summary = self.emitter.suppression_summary_row()
        return [*result.announcements, *([summary] if summary else [])]

    def next_wait_seconds(self) -> float:
        """How long this task waits before its next look, in the drain's own numbers.

        The waits come from `SiemDrain.next_wait_seconds` per destination, which reads the live
        `VENYA_SIEM_*` block (`R-3040` cl.4), so an operator who raises the cap changes what this loop
        does on its next pass without a restart. The MAX across destinations is the conservative read
        for one thread: a healthy arm answers 0.0 and leaves the wait at the idle floor, while a lapsed
        one asks for the cap and gets re-dialed on it, which is how its recovery is seen at all.

        A malformed value RAISES rather than defaulting — that is the shipped refusal in
        `SiemDeliverySettings.from_env` ("refusing to fall back to a default the operator would read as
        their own setting"), and this seam does not soften it: it propagates, and `siem_stream_loop`
        says it once and waits the idle floor instead of spinning on it.
        """
        waits = [self.drain.next_wait_seconds(name) for name in self.drain.destinations]
        return max([*waits, STREAM_IDLE_WAIT_SECONDS])

    def wait_for_rows(self, timeout: float) -> bool:
        """Block the CALLER's thread until a row lands or the wait expires. Never awaited on the loop.

        The drain task reaches this through `asyncio.to_thread`, so a cap-length wait on a lapsed
        collector costs a worker thread and not the core's request handling.
        """
        taken = self._take.wait(timeout)
        self._take.clear()
        return taken

    def buffered_rows(self) -> int:
        with self._gate:
            return len(self.emitter.take_pending())

    def staged_rows(self) -> int:
        with self._stage_lock:
            return len(self._staged)

    def _carry_statements(self, landed: list[dict[str, Any]]) -> None:
        """Hand the cycle's delivery statements to the arm that is alive (`#824`, `R-3117` cl.3).

        The mechanism in one sentence: a statement the drain announced about destination X is staged
        back into the one buffer when the stream has a destination other than X to carry it, or when the
        row is X's own `resumed` statement — a row that names a resumed destination is only ever minted
        by a cycle in which that destination took the batch, so on a one-destination stream it is news
        about an arm that is provably delivering again, and the arm is its own live carrier.

        Why an offer here and not through the listener: `never_offers` keeps these four types out of
        `stage`'s normal road, and that exclusion is the bound on the self-feeding loop (`R-3114` cl.3,
        `wren-answer-1852-seam-decision-20261124.md` decision 1 clause 3) — a row that the ledger
        journalled because a send failed must not be handed back to the path whose failure mints more
        of the same with nothing to end it. The cycle has already ended that road: it is over, its
        announcements are fixed in number by the per-destination attempt bound, and a row about a
        lapsed arm is carried once, by the arm that took a batch. The supply of rows therefore stops
        where the shipped latch already stops it, and the shared buffer is not widened by this method.

        One buffer, one cleared decision (`R-3040` Q1=A): the rows ride `stage`, exactly as every other
        row does, and they leave the buffer only when every ARMED destination has confirmed them. A
        lapsed arm never confirms, so on a stream where the live arm is the only armed one the row
        clears on that arm; on a stream where every arm is lapsed, `stage`'s own bound and the emitter's
        drop-oldest rule keep the buffer at `max_buffer_size` rows, counted, never unbounded.
        """
        carry: list[dict[str, Any]] = []
        for row in landed:
            if row["event_type"] not in SIEM_STREAM_STATEMENT_TYPES:
                continue
            about = _fields_body(row.get("fields")) or {}
            destination = about.get("destination")
            if not isinstance(destination, str):
                # A row that names no arm is not this leg's subject: the gap statement's carrier question
                # is a different one, and it stays in the ledger as it shipped.
                continue
            alone = not any(name != destination for name in self.destinations)
            if alone and about.get("destination_state") != "resumed":
                # One destination, and a row minted by that destination's own failure: the only arm that
                # could take it is the arm that wrote it, which is the 1852 road reopened. The closure
                # row is the exception named above, and it is a fact about delivery rather than a hope —
                # `cycle()` builds a `resumed` statement only inside the branch where the send returned.
                continue
            carry.append(row)
        if carry:
            self.stage(carry)

    def _journal(self, session_factory: Any, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Write the cycle's statement rows through the ledger, and hand back what it minted.

        `R-2942` and `R-2972` cl.3: this module mints no correlation ids, and a statement on the wire
        that the ledger does not hold is a claim an auditor cannot look up. The rows ride one session of
        this task's own and one transaction, and the feed listener is what puts a statement that may
        travel back into the buffer — so the summary reaches the collector by the same single path as
        every other event, and the excluded types in `never_offers` never reach it at all.

        The ids come back in the shape `SiemEmitter.offer` takes, because that is the only way a
        statement can be offered with the id the store gave it (`#824`): read at `flush`, when the
        insert has run and the object still holds this transaction's own values, and handed to
        `_carry_statements` only once `commit` has landed them. A row the ledger does not hold is never
        on the wire, which is the same rule `test_a_rolled_back_write_never_reaches_the_wire` holds the
        feed to.

        The gap event is not written here, and that is a shipped limit rather than a choice made in this
        file: `SiemEmitter` exposes no latch clear at this face (no `take_gap_event`; `_last_dropped_id`
        is set in `SiemEmitter.offer` and reset nowhere in the module), so a caller cannot state a drop
        exactly once. Re-offering it each cycle would repeat a claim about a hole already named, which
        reports worse than not naming it twice. Reported as a finding, not worked around.
        """
        if not rows:
            return []
        from core.iam.models import AuditEvent

        db = session_factory()
        landed: list[dict[str, Any]] = []
        try:
            events = []
            for row in rows:
                event_row = AuditEvent(
                    event_type=row["event_type"],
                    user_id=row["user_id"],
                    fields=row["fields"],
                    timestamp=row["timestamp"],
                )
                db.add(event_row)
                events.append(event_row)
            db.flush()
            landed = [
                {
                    "id": event_row.id,
                    "event_type": event_row.event_type,
                    "user_id": event_row.user_id,
                    "fields": event_row.fields,
                    "timestamp": event_row.timestamp,
                }
                for event_row in events
            ]
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
        return landed


def build_siem_stream(config: SiemStreamConfig | None) -> SiemStream | None:
    """The one construction site. None when the section is absent, and then nothing else happens.

    Returning None is the entire default-off posture: no emitter, no transport, no socket, no listener,
    no task, so a deployment that never asked for a stream is byte-for-byte what it was before this
    module existed. A section that IS present has already been validated at config load by
    `SiemStreamConfig` — a bare host name with no scheme or port, a CA file that must exist
    (`R-2941`), an `https://` webhook or nothing (`R-3040` Q2), classes from the shipped enumeration
    (`R-2943`). Nothing here carries a default that could disagree with that model.

    The webhook transport is built only when `webhook_url` is set, so one section arms one or two
    destinations and never a destination nobody named (`R-3040` Q1=A: one sender, two transports, one
    cleared decision per row).

    The bind below is the iid 832 face: the scrape-time collector is pointed at the stream this
    process actually built, so the operator's counters and the counters `stage()`/`offer()` move are
    one object, not two tallies that can fall apart (the trap `444` §3(b) records for the export-pack
    reader, which consults an emitter it constructed itself). Binding happens here, at the one
    construction site, because anywhere else is a place the wiring can fall behind a future one.
    """
    if config is None:
        return None

    emitter = SiemEmitter(
        selected_classes=config.selected_classes,
        max_buffer_size=config.max_buffer_size,
        source_host=socket.gethostname(),
    )
    transports: dict[str, Any] = {"syslog": SiemSyslogTransport(SiemSender(config))}
    if config.webhook_url:
        transports["webhook"] = SiemWebhookTransport(config)
    stream = SiemStream(
        emitter=emitter,
        drain=SiemDrain(emitter=emitter, transports=transports),
        never_offers=feed_exclusion_types(emitter),
    )
    SIEM_STREAM_COLLECTOR.bind(stream)
    return stream


def _arm_probe(
    stream: SiemStream, *, timeout_seconds: float = ARM_PROBE_TIMEOUT_SECONDS
) -> dict[str, tuple[str, str | None]]:
    """Ask each armed destination once whether it answers, and hand back what it said.

    `{destination: ("host:port", None)}` when the connect completed, `{destination: ("host:port",
    "<error>")}` when it did not. The address is spelled here because the boot line has to name where it
    pointed, and it is host and port only — never a path, a query, or anything a URL may carry (root §4).

    One TCP connect per destination, taken here and never again: no timer, no retry loop, no periodic
    liveness task. That is the whole of it — the point is a true boot line, not a health check this
    stream has to maintain (`#824`, leg 1950).

    It answers rather than raises: a destination that refuses, times out, or will not resolve is a
    string in the result, so the caller keeps starting the core. Nothing is dropped and nothing is held
    back by a failed probe — the rows are durable in the ledger, the buffer keeps them, and the drain
    dials again when it has something to send, which is how a road that comes back late still gets used.

    The addresses come off the transports (`SiemDrain.dial_target`), so a probe cannot report on a
    destination the send does not use. Each pair is read INSIDE that destination's guard: reading a URL's
    port raises `ValueError` for a port outside 0-65535 (`urllib.parse`), and an address that cannot be
    read is reported the way an unanswered door is — a string in the result, one destination affected, the
    core still starting (`#824`, leg 1953 F-2).
    """
    answers: dict[str, tuple[str, str | None]] = {}
    for name in stream.destinations:
        address = "(unreadable)"
        try:
            host, port = stream.drain.dial_target(name)
            address = f"{host}:{port}"
            with socket.create_connection((host, port), timeout=timeout_seconds):
                answers[name] = (address, None)
        except OSError as exc:
            answers[name] = (address, f"{type(exc).__name__}: {exc}")
        except ValueError:
            # The port text is out of range or not a number, which is what `urlsplit(...).port` raises on.
            # Stated without the exception text: that text repeats URL material, and the line carries host
            # and port only (root §4). Nothing is dialed for this destination, and nothing is dialed twice.
            answers[name] = (address, "ValueError: the configured port is not a number in 0-65535")
    return answers


def announce_arm(
    stream: SiemStream, collector_host: str, *, timeout_seconds: float = ARM_PROBE_TIMEOUT_SECONDS
) -> None:
    """Say what the arm actually found, once, at boot (`#824`, leg 1950).

    The defect this closes is a boot line that could not be believed. The drain dials a destination only
    when it has a row to send, so an armed stream pointed at a collector it could not reach printed
    `SIEM stream armed` and then had nothing to say: measured at the estate as 178 s with zero notices
    and zero arrivals while the road was down, and four arrivals on the same drive once the route was
    re-added (report 448 §3a). Nothing here is a health check: it is one connect per destination, and
    the sentence that follows it.

    Three outcomes, and the healthy one is left exactly as it shipped:

    * every destination answered → the existing armed line, unchanged, one line for the stream;
    * a destination did not answer → one line per destination, so a healthy arm is never described by
      its neighbour's failure and a down arm is never carried by its neighbour's success;
    * the probe cannot be reached at all → it answers with an error string, never an exception, so a
      dead collector cannot stop the core from starting.

    The worst-case cost is `timeout_seconds` per destination, added once to boot. No rows are lost on
    that span: the ledger is the store of record (`O1120`).
    """
    answers = _arm_probe(stream, timeout_seconds=timeout_seconds)
    classes = ",".join(stream.emitter._selected)
    if all(why is None for _, why in answers.values()):
        logger.info(
            "SIEM stream armed: %s to collector %s (classes: %s)",
            "+".join(stream.destinations),
            collector_host,
            classes,
        )
        return
    for name, (address, why) in answers.items():
        if why is None:
            logger.info("SIEM stream armed: %s to %s, which answered (classes: %s)", name, address, classes)
        else:
            logger.warning(
                "SIEM stream armed: %s to %s is armed and currently unreachable (%s). Classes: %s. The "
                "core starts and serves as normal, the audit ledger holds every row, and this destination "
                "is dialed again as soon as the stream has rows to send. Read the collector as incomplete "
                "until it answers.",
                name,
                address,
                why,
                classes,
            )


def install_siem_stream_feed(stream: SiemStream) -> None:
    """Attach the feed to every Session in this process. Reached once, from `lifespan`, and only armed.

    The three listeners and why those: `after_begin` opens the transaction's stash, `after_flush` reads
    the inserted rows while `session.new` is still populated and the ids the flush minted are still on
    the objects, `after_commit` hands them over, and `after_rollback` throws them away. `after_commit`
    alone would find `session.new` already emptied; `after_flush` alone would put a row on the wire for
    a transaction that never landed. A rolled-back audit row must never reach a collector.
    """
    event.listen(Session, "after_begin", stream._on_begin)
    event.listen(Session, "after_flush", stream._on_flush)
    event.listen(Session, "after_commit", stream._on_commit)
    event.listen(Session, "after_rollback", stream._on_rollback)


def remove_siem_stream_feed(stream: SiemStream) -> None:
    """Detach the feed. A stream stopped at shutdown must leave nothing staging rows for a buffer
    nobody is draining any more — the same reason `lifespan` cancels the task it started. The metrics
    bind comes off with it (iid 832), guarded by identity so a replaced or already-released stream
    never unbinds whoever the collector is now reading."""
    SIEM_STREAM_COLLECTOR.unbind(stream)
    for identifier, fn in (
        ("after_begin", stream._on_begin),
        ("after_flush", stream._on_flush),
        ("after_commit", stream._on_commit),
        ("after_rollback", stream._on_rollback),
    ):
        if event.contains(Session, identifier, fn):
            event.remove(Session, identifier, fn)


async def siem_stream_loop(stream: SiemStream, session_factory: Any) -> None:
    """The core's one drain: wait, cycle off the event loop, sleep what the cycle handed out.

    `next_wait_seconds()` is read on every pass and never captured, which is the property
    `R-3040` cl.4 exists to protect: a bound an operator moves has to move the running stream. That
    read is also the one call in this loop that can refuse — `from_env` names a malformed key instead
    of defaulting — so it sits inside the guard and its refusal is reported ONCE per distinct sentence
    while the task waits the idle floor. A repeating refusal would be a log that drowns the one line
    an operator needs, and a silent one would be the inert knob back again with the noise moved.

    Cancellation is the shutdown shape `app.py` uses for every task it starts, and it is re-raised
    untouched rather than absorbed, so a clean stop is not logged as a fault.
    """
    last_refusal: str | None = None
    while True:
        try:
            timeout = stream.next_wait_seconds()
            last_refusal = None
        except asyncio.CancelledError:
            raise
        except Exception as refusal:
            reason = str(refusal)
            if reason != last_refusal:
                logger.warning(
                    "SIEM stream: the settings block refused to load (%s); waiting %.1fs and reading it "
                    "again. Nothing was sent and nothing was defaulted — fix the named key and the next "
                    "pass obeys it.",
                    reason,
                    STREAM_IDLE_WAIT_SECONDS,
                )
                last_refusal = reason
            timeout = STREAM_IDLE_WAIT_SECONDS
        try:
            await asyncio.to_thread(stream.wait_for_rows, timeout)
            await asyncio.to_thread(stream.run_cycle, session_factory)
        except asyncio.CancelledError:
            raise
        except Exception:
            # Nothing in a cycle may end this task. The only trace of a stopped stream is silence at
            # the collector, and silence is what this seam exists to make impossible.
            logger.warning("SIEM stream: drain tick escaped the cycle guard; continuing", exc_info=True)
