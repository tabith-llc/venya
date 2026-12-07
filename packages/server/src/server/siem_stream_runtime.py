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
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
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
    SiemSenderIdentity,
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
#: `SiemStream._carry_statements`, which offers them once the ledger has minted their ids and only where
#: some destination other than the one the row names can take it — with one named exception, an arm's own
#: `resumed` statement on a stream that has no other arm, since that row exists only because its send
#: returned. Excluding them here is what keeps a failed send from minting the next one; the carry is what
#: stops the news from being silent (`#824`, legs 1931 and 1939).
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

#: The destination names an armed deployment writes, and they are the accepted spellings that survive
#: `iid 842`: `O1507`, landed as `R-3098`, discharged `R-3040` cl.1 Q7 for the four section names and
#: declined the flat `VENYA_SIEM_*` destination alternative. Two of those four are now REMOVED (see
#: `REMOVED_SENDER_ENV_NAMES` below), so this block carries the two an operator still writes. They are the
#: section form the mount on `ServerConfig.siem` produces from the field names spelled on
#: `SiemStreamConfig`, held in one block so a reader meets the whole surface at once.
#: `test_the_block_is_what_the_section_mount_derives` fails if the mount and this block ever disagree, and
#: `test_the_reference_page_lists_the_accepted_names` binds this set to the configuration reference.
DESTINATION_ENV_NAMES: frozenset[str] = frozenset(
    {
        "VENYA_SIEM__COLLECTOR_HOST",
        "VENYA_SIEM__CA_CERT_PATH",
    }
)

#: The two section names `iid 842` took out of this block, and they are recorded here as REMOVED NAMES, not
#: as accepted spellings: `VENYA_SIEM__CLIENT_CERT_PATH` and `VENYA_SIEM__CLIENT_KEY_PATH` no longer name a
#: field, the model refuses them as unknown keys, and an armed stream self-mints instead
#: (`core.siem_stream.SiemSenderIdentity`, `R-3171` cl.3). The conjunction guard that read them failed open —
#: one name set and the stream dialled with no client certificate — so the pair is gone rather than adapted.
#: The shipped defect is `iid 843`'s custody class and that row stays OPEN: this leg makes its product half
#: reachable, it does not close it.
REMOVED_SENDER_ENV_NAMES: frozenset[str] = frozenset({"VENYA_SIEM__CLIENT_CERT_PATH", "VENYA_SIEM__CLIENT_KEY_PATH"})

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
    # Per-run memory of runs whose core row the collector HOLDS (FIFO-bounded): written only on
    # confirmation, in `_settle_twins`. It is the fact that licenses silencing a forwarded copy
    # (`#824`, leg 1939 — it used to be written when the core row was merely handed to this stream).
    _seen_runs: OrderedDict[str, None] = field(default_factory=OrderedDict, repr=False)
    # Core rows still awaiting their verdict, `audit_events.id` -> `session_id` (FIFO-bounded): this is
    # what lets a cleared id silence its copies and a lost id release them (`_settle_twins`).
    _run_by_id: OrderedDict[int, str] = field(default_factory=OrderedDict, repr=False)
    # Ids `stage` cut from the handoff, and the lowest id that survived beside them, read by the drain
    # thread once per pass and folded into the emitter's one gap latch (`SiemEmitter.note_loss`).
    _lost_ids: list[int] = field(default_factory=list, repr=False)
    _lost_survivor: int | None = field(default=None, repr=False)
    # Cut rows the id carry above had to let go, counted rather than named. A row here is not a row
    # forgotten: the drain thread adds this number to the SAME latch the carried ids join, and the
    # twin mapping is dropped with it, so the forwarded copy waits as a twin-less one (released by
    # `FORWARD_PENDING_MAX_CYCLES`) instead of holding a park no verdict can ever reach (`#824`,
    # leg 1939 repair; F-1945-1, which measured 200 drain passes and 898 rows that said nothing).
    _lost_unnamed: int = 0
    # The one gap statement owed but not yet placeable: a row that would have to displace an audit row
    # to enter the buffer waits here, and a newer window EXTENDS it rather than replacing it, so the
    # span names the hole's full extent while the count keeps growing (`#824`, leg 1939; `#831`). This
    # is what keeps the gap road from feeding the drop it names.
    _pending_gap: dict[str, Any] | None = field(default=None, repr=False)
    # Forwarded copies whose twin has not been confirmed yet, `sid -> rows`, waiting for the core line
    # or for their release (`FORWARD_PENDING_MAX_CYCLES`, counted from `_parked_born`).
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
                # The gate, re-keyed at leg 1939: a copy is NEVER silenced at the feed. It waits in the
                # park for a verdict on its twin, and `_settle_twins` brings one — the collector holds
                # the core row (the copy is dropped, the run keeps its one line) or the core row was
                # dropped unsent (the copy travels, because it is now the run's only record). Withholding
                # against a row this stream merely holds is what let a run vanish in both forms, and a
                # park costs ordering at worst: `FORWARD_PENDING_MAX_CYCLES` releases it regardless.
                session.info.setdefault(_PARK_KEY, []).append((sid, row))
                continue
            rows.append(row)
        if rows:
            session.info.setdefault(_STAGE_KEY, []).extend(rows)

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
        """Move parks past their cycle bound into the buffer. Runs on the drain thread per pass.

        The bound is for a twin that never arrives — the relay road that answers 502 before the core row
        is written, and the copy is that run's only record. A twin that is on this stream's BOOKS is a
        different case (`#824`, leg 1939): its verdict is one step away at `_settle_twins`, and releasing
        the copy at the top of the same pass is what turns one command into two lines. So an in-flight
        twin holds its park, and the row bound and `_run_by_id`'s own eviction are what stop that wait
        from lasting forever — an evicted mapping makes the copy a twinless one again, and the bound
        releases it on the next pass.
        """
        due: list[list[dict[str, Any]]] = []
        with self._stage_lock:
            in_flight = set(self._run_by_id.values())
            for sid in list(self._parked):
                if self._cycle_no - self._parked_born[sid] < FORWARD_PENDING_MAX_CYCLES:
                    continue
                if sid in in_flight:
                    continue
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

        A row cut here is no longer a silent loss: its ids are handed to the drain thread, which folds
        them into the emitter's one drop latch and the `audit_gap` statement that latch pays out
        (`#824`, leg 1939; the same road the buffer's own drop-oldest takes inside `SiemEmitter.offer`).
        That id carry is FIFO-bounded beside the run memory, and a row that falls off it is counted and
        NOT forgotten: it joins the same total as `unnamed`, and the twin mapping it held is dropped with
        it, so a copy waiting on that row travels as a twin-less one within `FORWARD_PENDING_MAX_CYCLES`
        passes instead of waiting on a verdict that can never arrive (leg 1939 repair; `F-1945-1`).
        """
        if not rows:
            return
        bound = self.emitter._max
        overflow = 0
        with self._stage_lock:
            # A core row landing is remembered by id, NOT treated as a delivered twin (#824, leg 1939):
            # the row still has to be sent, and 440 measured three runs whose core row was dropped from
            # a full buffer while their forwarded copy had already been silenced against it. The
            # confirmation that licenses withholding a copy arrives at the drain seam, from
            # `SiemDrainResult.cleared_ids`, and is applied by `_settle_twins`.
            for row in rows:
                sid = core_run_id(row["event_type"], row["fields"])
                if sid is not None:
                    self._run_by_id[row["id"]] = sid
                    self._run_by_id.move_to_end(row["id"])
                    while len(self._run_by_id) > SEEN_RUN_MEMORY_ROWS:
                        self._run_by_id.popitem(last=False)
            merged = self._staged + rows
            if len(merged) > bound:
                overflow = len(merged) - bound
                # keep the NEWEST `bound` rows: what the core could not send in time is the oldest news
                # it had, and the collector is owed the current state over the stale state
                dropped, self._staged = merged[:-bound], merged[-bound:]
                self._overflow_total += overflow
                # the rows cut here never reached the emitter, so the emitter cannot name them: the ids
                # wait for the drain thread, which folds them into the ONE gap latch (`note_loss`)
                self._lost_ids.extend(row["id"] for row in dropped)
                survivor = self._staged[0]["id"] if self._staged else None
                if survivor is not None and (self._lost_survivor is None or survivor < self._lost_survivor):
                    self._lost_survivor = survivor
                if len(self._lost_ids) > SEEN_RUN_MEMORY_ROWS:
                    # The bound trims the CARRY, never the loss: what falls off the list is counted
                    # (`_lost_unnamed`) and joins the one latch on the next pass, and its twin mapping
                    # goes with it — a row this stream can no longer name must not keep a park waiting
                    # for a verdict that can never arrive (`F-1945-1`).
                    over = len(self._lost_ids) - SEEN_RUN_MEMORY_ROWS
                    for row_id in self._lost_ids[:over]:
                        self._run_by_id.pop(row_id, None)
                    self._lost_unnamed += over
                    del self._lost_ids[:over]
            else:
                self._staged = merged
        if overflow:
            logger.warning(
                "SIEM stream: %d event(s) left the stream unsent because its buffer was full with a send "
                "in flight (%d this process). The ledger holds every one of them; the wire does not. "
                "Raise siem.max_buffer_size, or read this as the collector slower than the core. "
                "(docs/siem-audit-stream-schema.md §7)",
                overflow,
                self._overflow_total,
            )
        self._take.set()

    # -- the cycle -----------------------------------------------------------------

    def run_cycle(self, session_factory: Any) -> Any:
        """One take-send-confirm pass, its write-back, and the carry of what that pass announced.

        Ordering is the one `R-2972` cl.3 and the shipped latches require: move the staged rows in, send
        and clear by confirmed id, then read the statements the cycle owes, then journal them, then hand
        the journalled statements back to the buffer for the arm that is alive (`_carry_statements`). Two
        of those steps carry a bound of their own: a delivery statement that names no second carrier is
        not offered at all, and the gap statement waits until it can enter a buffer without displacing a
        row in it (`_place_pending_gap`).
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
            lost_ids, self._lost_ids = self._lost_ids, []
            unnamed, self._lost_unnamed = self._lost_unnamed, 0
            survivor, self._lost_survivor = self._lost_survivor, None
        with self._gate:
            if lost_ids or unnamed:
                # the rows `stage` cut are part of THIS window: folded in before the pass reads the
                # latch, so one statement names both drop roads instead of the buffer's half only.
                # `unnamed` is the part of the cut the id carry could not hold: a count with no ids and
                # no mapping left to settle, so it widens the total and waits for a span of its own
                self.emitter.note_loss(ids=lost_ids, first_id_after=survivor, unnamed=unnamed)
            for row in staged:
                self.emitter.offer(row)
            self._place_pending_gap()
            result = self.drain.cycle()
            self._announce_accept_refusals(result)
            self._settle_twins(result)
            gap = self.emitter.take_gap_event()
            summary = self.emitter.suppression_summary_row()
        return [
            *result.announcements,
            *([gap] if gap else []),
            *([summary] if summary else []),
        ]

    def _announce_accept_refusals(self, result: Any) -> None:
        """Name the refused-at-accept hop where an operator is actually looking (`iid 875`).

        Report 504 §3 measured the condition: a collector that takes the TLS session, lets the write
        complete, and then hangs up without a TLS alert is the collector's close shape (`R-2942` cl.5,
        leg 1867), so the batch is CLAIMED and `delivered` reads healthy — the refused hop and an
        admitted hop printed the same thing. This line adds no decision: it reads the one the arm
        already made (`SiemDeliveryOutcome.accept_refused`, set at `core/siem_stream.py`), says what
        happened, what it costs, and what to check, and stays silent on a confirmed hop so the healthy
        face keeps printing exactly what it prints today.

        It is a WARNING and not an announced audit row on purpose: `R-3040` cl.9 rules exactly two
        announced delivery failure event types, and a third name here would be the second mechanism the
        row forbids. The count an operator alerts on is the scrape face
        (`venya_siem_no_tls_verdict_sessions_total`); this line is the one a person reads at the moment.
        """
        for outcome in result.outcomes:
            refused = getattr(outcome, "accept_refused", 0)
            if not refused:
                continue
            logger.warning(
                "SIEM stream: %s wrote %d line(s) and the collector closed the session without giving a "
                "TLS verdict (%d such session(s) this cycle); the count is claimed at-least-once, so up to "
                "%d of those rows may be missing from the collector even though this core logs them "
                "delivered. Check that the collector trusts THIS core's sender credential (its allowed-CA / "
                "PermittedPeer list), then read the collector's own index for the span; the rows are retried "
                "only while they stay buffered (refs #875).",
                outcome.destination,
                outcome.delivered,
                refused,
                outcome.delivered,
            )

    def _settle_twins(self, result: Any) -> None:
        """Say what happened to the core rows this stream handed over, and let the copies follow.

        This is the gate leg 1895 built, moved off OFFERED and onto DELIVERED (`#824`, leg 1939). It was
        keyed on a core row arriving at `stage`, and 440 §1 measured the consequence: three runs whose
        core row was dropped from a full buffer while their forwarded copy had already been silenced
        against it — a run that reached the collector in no form at all. Now a copy is silenced on
        proof the twin left the buffer confirmed, and released the moment the twin is known lost.

        Both sets come from the pass that ran: `cleared_ids` is the shipped one-cleared-decision result
        (`R-3040` Q1=A), and `take_evicted_ids` is everything this stream let go unsent — the rows the
        buffer dropped under its own bound and, because `note_loss` records them there, the rows `stage`
        cut before they ever reached it. One source, so no id is settled twice. The ORDER of the two
        loops is what makes that true at the overlap: the delivered road runs first, so an id that
        reaches this pass in BOTH sets is settled once, as delivered, and its copy never travels as a
        second line. Nothing but the code held that order before — swapping the loops reddened no cell
        at the reviewed tip (leg 1945 §2, and leg 1939 repair now pins it with a planted overlap).
        """
        released: list[list[dict[str, Any]]] = []
        with self._stage_lock:
            for row_id in result.cleared_ids:
                sid = self._run_by_id.pop(row_id, None)
                if sid is None or sid in self._seen_runs:
                    continue
                self._seen_runs[sid] = None
                self._seen_runs.move_to_end(sid)
                # the twin is on the wire now: its parked copies are the second line, so they go
                if self._parked.pop(sid, None) is not None:
                    self._parked_born.pop(sid, None)
            for row_id in self.emitter.take_evicted_ids():
                sid = self._run_by_id.pop(row_id, None)
                if sid is None or sid in self._seen_runs:
                    continue
                rows = self._parked.pop(sid, None)
                self._parked_born.pop(sid, None)
                if rows:
                    released.append(rows)
            while len(self._seen_runs) > SEEN_RUN_MEMORY_ROWS:
                self._seen_runs.popitem(last=False)
        for rows_out in released:
            logger.warning(
                "SIEM stream: %d forwarded copy(ies) released because the core row they wait for was "
                "dropped unsent: the collector holds neither, and this is the run's only line.",
                len(rows_out),
            )
            self.stage(rows_out)

    def _place_pending_gap(self) -> None:
        """Put the waiting gap statement into the buffer, but only where it displaces nothing.

        A gap row offered into a full buffer would drop the oldest buffered row, and THAT drop would
        owe the next gap statement: the road decision 1 clause 3 of the seam ruling exists to close,
        arrived at from the gap side. So the row waits for a pass with room — which is the pass where
        a send just cleared rows, and therefore the pass where somebody is actually listening.
        """
        row = self._pending_gap
        if row is None:
            return
        if len(self.emitter.take_pending()) >= self.emitter._max:
            return
        self._pending_gap = None
        self.emitter.offer(row)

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

        The gap statement is NOT staged: it goes to `_pending_gap`, because a row offered into a full
        buffer drops the oldest row in it, and that drop would owe the next statement — the same
        self-feeding shape the four names are excluded for, reached from the other side. See
        `_place_pending_gap` for the rule that lets it travel only where it displaces nothing.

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
            if row["event_type"] == GAP_EVENT_TYPE:
                # the gap row names the buffer, not an arm, so it has no carrier question to answer —
                # it has a displacement one, and `_place_pending_gap` is where that is decided. The
                # slot accumulates the hole's extent instead of superseding it (`#831`): a second
                # window in the same stall widens the span — earliest start, latest end — while
                # `dropped_count` keeps its measured meaning (process-lifetime, so the newer row's
                # count is the accumulated one; max() states that without assuming the order).
                prev = self._pending_gap
                if prev is not None:
                    before = _fields_body(prev.get("fields")) or {}
                    now = _fields_body(row.get("fields")) or {}
                    row = {
                        **row,
                        "fields": {
                            **now,
                            "last_id_before": min(before["last_id_before"], now["last_id_before"]),
                            "first_id_after": max(before["first_id_after"], now["first_id_after"]),
                            "dropped_count": max(before["dropped_count"], now["dropped_count"]),
                        },
                    }
                self._pending_gap = row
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

        The gap row rides this write-back too, and that closes F-1852-a rather than repeating it: the
        emitter now hands the statement out through `take_gap_event`, which spends the latch, so one drop
        window is journalled once and no caller has to re-speak a hole to keep it visible. What it does
        NOT do is buy its own way onto the wire — `_place_pending_gap` gives it room or waits (`#824`,
        leg 1939).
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


def _no_sender_mint(reason: str) -> Callable[[], tuple[bytes, bytes, datetime]]:
    """The mint that only refuses, and says why. Used when the section is armed and no mint came with it.

    An armed stream is never allowed to dial without a client certificate — that half-open posture is the
    shipped defect `iid 842` was filed against, and the guard that made it reachable is the pair of config
    fields this leg removed. So the arm is still built (the core starts, the ledger still journals, the rows
    stay buffered), and every attempt raises here, which the transport announces as a handshake failure and
    the destination lapses on the shipped bound. Silence was the bug; a named refusal is the fix.

    `reason` is the caller's sentence, and it names the CA the road actually reads: this core's
    **sender-issuing** CA (`CAManager.ensure_sender_ca`). A refusal that names the other CA in this
    core's directory sends an operator to one every running core already has, while the CA this stream
    needs stays unchecked (`iid 857`).
    """

    def _refuse() -> tuple[bytes, bytes, datetime]:
        raise RuntimeError(reason)

    return _refuse


def deployment_sender_mint(ca_dir: str) -> Callable[[], tuple[bytes, bytes, datetime]]:
    """The mint of an armed deployment: one sender leaf under the sender-issuing CA, returned as memory.

    A closure rather than a credential, for two ruled reasons: the stream is built earlier in `app.py`'s
    lifespan than the CA manager, and `R-3171` cl.5 rules the re-mint PROACTIVE — so the holder calls this
    about once every 29 days and the CA is read at that moment, not snapshotted at boot.

    The generation in the CN still comes from the append-only roster the pack road already keeps
    (`siem_export_pack_surface.anchor_generation_for`, keyed by the DEPLOYMENT CA's fingerprint) even
    though the leaf's issuer is the sender-issuing CA, so `siem-sender-gN` names the SAME deployment
    generation as `siem-export-pack-gN` and one inspection grammar parses both families. What changed at
    `iid 848` road B is that ISSUER: the leaf chains to the sender-issuing CA the core bootstraps on
    first use (`CAManager.ensure_sender_ca`), and the anchor a collector holds for this road is that
    CA's public half, `siem-sender-ca.crt` — the file the collector guide tells an operator to copy to
    the sink. `R-3171` cl.1 named this the post-beta upgrade; this leg is that upgrade, ruled in by the
    B2 spec.

    An unusable CA is not caught here. It propagates to `SiemSenderIdentity`, which names it
    `SiemSenderUnmintable`, and the transport announces that as the registration problem it is.
    """

    def _mint() -> tuple[bytes, bytes, datetime]:
        from cryptography.x509 import load_pem_x509_certificate

        from .ca import CAManager
        from .siem_export_pack_surface import anchor_generation_for

        ca = CAManager(ca_dir)
        fingerprint = CAManager.compute_fingerprint(load_pem_x509_certificate(ca.get_ca_cert_pem()))
        return ca.mint_siem_sender_leaf(anchor_generation_for(ca, fingerprint))

    return _mint


def build_siem_stream(
    config: SiemStreamConfig | None, *, sender_mint: Callable[[], tuple[bytes, bytes, datetime]] | None = None
) -> SiemStream | None:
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

    # The sender identity is attached HERE, at the one construction site, because the context builders
    # refuse to dial without one. A deployment that armed the section and handed no mint is still built — the
    # core starts and the ledger is unaffected — and its holder refuses by name on every attempt, so the
    # operator reads which knob is missing instead of watching a stream that looks armed and sends nothing.
    identity = SiemSenderIdentity(
        sender_mint
        or _no_sender_mint(
            f"no sender mint was wired for the siem stream at {config.collector_host}, so this core has "
            "no sender-issuing CA to mint its client certificate from"
        )
    )
    config.attach_sender_identity(identity)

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
            answers[name] = (
                address,
                "ValueError: the configured port is not a number in 0-65535 (or is out of range)",
            )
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
                "until it answers. (docs/siem-audit-stream-schema.md §7)",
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
