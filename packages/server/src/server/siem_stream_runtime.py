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

**What this module does not do.** It sends nothing new: `SiemDeliveryRefused` and the rest of the
delivery vocabulary are the shipped ones, and `R-2674` cl.5 leaves delivery semantics undecided, so no
error class, retry guard or reclassification is added here. It mints no ids, selects no classes (that is
the emitter's face, `R-2943` cl.1), and turns nothing on for a deployment that did not ask for it.
"""

from __future__ import annotations

import asyncio
import json
import logging
import socket
import threading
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

#: The event types the core records for a run AND receives back as the executor's forwarded copy.
#: Measured in the beta4 dogfood run (report 423, ledger rows 628 and 629): one `run_command` reached
#: the collector as two `command_executed` lines under two different `user_id` values, so a SIEM
#: counted two runs and had to guess which principal acted.
#: The ruled face (`R-3104` staffing, leg 1883): the line the stream carries is the CORE's row — it
#: names the operator who ran the command and carries `exit_code` and `masked_count`, which the
#: executor's spool line does not. The forwarded copy is still journalled in `audit_events`, because
#: the ledger is the store of record and the auditor's read face (`O1120`: forwarded events are
#: copies); it is only not re-emitted to a collector that already holds the same run.
#: The arm reads the shipped provenance flag, not a new one: `forwarded` is set once, at ingest
#: (`packages/server/src/server/routes/audit.py`, `_write_forwarded_events`), and by no core writer —
#: so a core row can never be silenced by it, and every other forwarded type (`relay_refused`,
#: `egress_denied`, `credential_injected`, `command_rejected`) still travels.
#: The withheld row is not announced in `audit_suppressed` (`R-2964` cl.2), and that is deliberate
#: rather than an omission: that statement exists to tell a collector what the CLASS policy kept from
#: it, and here the collector is not missing the run — it holds the core's line for it. Announcing a
#: row nobody lost would put one suppression notice on the wire per command.
FORWARDED_DUPLICATE_TYPES: frozenset[str] = frozenset({"command_executed"})

#: The transaction-scoped stash the session listeners share. Named here so the feed and the write-back
#: cannot disagree about which list belongs to this transaction.
_STAGE_KEY = "venya_siem_staged_rows"


def feed_exclusion_types(emitter: SiemEmitter) -> frozenset[str]:
    """Which event types this stream must never hand back to itself.

    The four statements above are always excluded. The suppression summary joins them only on a stream
    that does not carry its class: `SiemEmitter.offer` counts a withheld row as suppressed
    (`siem_stream.py`, in `SiemEmitter.offer` and `SiemEmitter._note_suppression`), so on a deployment
    that unselected `security`, offering the row that reports what was withheld would suppress itself,
    arm the latch again, and produce a fresh summary every cycle forever. It is the same self-feeding
    shape the four are excluded for, arrived at from the other side, and the default selection carries
    `security`, so the summary travels by default (`R-2964` cl.2 — the collector is owed the sentence
    about what was withheld).
    """
    excluded = set(SIEM_STREAM_STATEMENT_TYPES)
    if classify_event_type(SUPPRESSION_EVENT_TYPE) not in emitter._selected:
        excluded.add(SUPPRESSION_EVENT_TYPE)
    return frozenset(excluded)


def is_forwarded_duplicate(event_type: str, fields: Any) -> bool:
    """Whether this row is the executor's forwarded copy of a run the core journalled itself.

    `fields` arrives as the ledger stores it — JSON text, because `AuditEvent.fields` serialises on
    assignment (`packages/core/src/core/iam/models.py`, `serialize_fields`) — so the flag is read
    after the same unpack `SiemEmitter.offer` applies. An unreadable body is NOT a duplicate: the
    arm stays closed, because a row withheld on a guess is a hole in the trail and a row sent twice
    is only a count an operator can see through.
    """
    if event_type not in FORWARDED_DUPLICATE_TYPES:
        return False
    if isinstance(fields, str):
        try:
            fields = json.loads(fields)
        except ValueError:
            return False
    return isinstance(fields, dict) and fields.get("forwarded") is True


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

    def _stage_stash(self, session: Session, flush_context: Any) -> None:
        """Read `session.new` while it is still populated and the minted ids are still on the objects."""
        from core.iam.models import AuditEvent

        rows: list[dict[str, Any]] = []
        for obj in session.new:
            if not isinstance(obj, AuditEvent) or obj.event_type in self.never_offers or obj.id is None:
                continue
            if is_forwarded_duplicate(obj.event_type, obj.fields):
                continue
            rows.append(
                {
                    "id": obj.id,
                    "event_type": obj.event_type,
                    "user_id": obj.user_id,
                    "fields": obj.fields,
                    "timestamp": obj.timestamp,
                }
            )
        if rows:
            session.info.setdefault(_STAGE_KEY, []).extend(rows)

    def _deliver_stash(self, session: Session) -> None:
        rows = session.info.pop(_STAGE_KEY, None)
        if rows:
            self.stage(rows)

    def _drop_stash(self, session: Session) -> None:
        session.info.pop(_STAGE_KEY, None)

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
        """One take-send-confirm pass and its write-back. Blocking: reached only from a worker thread.

        Ordering is the one `R-2972` cl.3 and the shipped latches require: move the staged rows in, send
        and clear by confirmed id, then read the statements the cycle owes, then journal them. A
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
            self._journal(session_factory, rows)
        except Exception:
            logger.warning("SIEM stream: statement rows did not reach the ledger, so none was offered", exc_info=True)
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

    def _journal(self, session_factory: Any, rows: list[dict[str, Any]]) -> None:
        """Write the cycle's statement rows through the ledger, so their ids are minted at insert.

        `R-2942` and `R-2972` cl.3: this module mints no correlation ids, and a statement on the wire
        that the ledger does not hold is a claim an auditor cannot look up. The rows ride one session of
        this task's own and one transaction, and the feed listener is what puts a statement that may
        travel back into the buffer — so the summary reaches the collector by the same single path as
        every other event, and the excluded types in `never_offers` never reach it at all.

        The gap event is not written here, and that is a shipped limit rather than a choice made in this
        file: `SiemEmitter` exposes no latch clear at this face (no `take_gap_event`; `_last_dropped_id`
        is set in `SiemEmitter.offer` and reset nowhere in the module), so a caller cannot state a drop
        exactly once. Re-offering it each cycle would repeat a claim about a hole already named, which
        reports worse than not naming it twice. Reported as a finding, not worked around.
        """
        if not rows:
            return
        from core.iam.models import AuditEvent

        db = session_factory()
        try:
            for row in rows:
                db.add(
                    AuditEvent(
                        event_type=row["event_type"],
                        user_id=row["user_id"],
                        fields=row["fields"],
                        timestamp=row["timestamp"],
                    )
                )
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()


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
    return SiemStream(
        emitter=emitter,
        drain=SiemDrain(emitter=emitter, transports=transports),
        never_offers=feed_exclusion_types(emitter),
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
    nobody is draining any more — the same reason `lifespan` cancels the task it started."""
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
