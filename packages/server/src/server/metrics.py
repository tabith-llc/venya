# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Prometheus metrics registry for the Venya server.

Singleton registry with tuned buckets and cardinality discipline.
No high-cardinality labels (executor_id, user_id, ip, session_id).
All metrics are in-process counters/gauges/histograms — no external calls. The SIEM stream face is
the one collector that holds no numbers at all: it reads the armed stream's own counters at scrape
time (`iid 832`), so the face and the runtime cannot disagree by construction.
"""

from typing import Any

from prometheus_client import REGISTRY, Counter, Gauge, Histogram
from prometheus_client.core import CounterMetricFamily, GaugeMetricFamily

# --- Request metrics ---

REQUEST_DURATION = Histogram(
    "venya_request_duration_seconds",
    "HTTP request duration in seconds",
    ["endpoint", "method", "status_code"],
    buckets=(
        0.005,
        0.01,
        0.025,
        0.05,
        0.1,
        0.25,
        0.5,
        1.0,
        2.5,
        5.0,
        10.0,
    ),
)

REQUESTS_TOTAL = Counter(
    "venya_requests_total",
    "Total HTTP requests",
    ["endpoint", "method", "status_code"],
)

# --- Executor metrics ---

EXECUTOR_REGISTERED = Counter(
    "venya_executor_registered_total",
    "Total executor registrations",
    ["result"],
)

EXECUTOR_HEARTBEAT_TOTAL = Counter(
    "venya_executor_heartbeat_total",
    "Total executor heartbeats received",
    [],
)

EXECUTOR_ACTIVE_GAUGE = Gauge(
    "venya_executor_active_total",
    "Current number of active executors",
    [],
)

# --- Token metrics ---

TOKEN_CREATED = Counter(
    "venya_token_created_total",
    "Total enrollment tokens created",
    ["type"],
)

TOKEN_CONSUMED = Counter(
    "venya_token_consumed_total",
    "Total enrollment token consumption attempts",
    ["result"],
)

TOKEN_REVOKED = Counter(
    "venya_token_revoked_total",
    "Total tokens revoked by admin",
    ["reason"],
)

# --- Auth metrics ---

AUTH_LOGIN_TOTAL = Counter(
    "venya_auth_login_total",
    "Total authentication login attempts",
    ["mode", "result"],
)

AUTH_REFRESH_TOTAL = Counter(
    "venya_auth_refresh_total",
    "Total token refresh attempts",
    ["result"],
)

# --- Rate limiting ---

RATE_LIMIT_HIT_TOTAL = Counter(
    "venya_rate_limit_hit_total",
    "Total rate limit hits",
    ["limit_type"],
)

# --- CA metrics ---

CA_SIGNED_TOTAL = Counter(
    "venya_ca_signed_total",
    "Total certificates signed by CA",
    ["cert_type"],
)

CA_SIGNED_DURATION = Histogram(
    "venya_ca_signed_duration_seconds",
    "Time spent signing certificates",
    ["cert_type"],
    buckets=(
        0.001,
        0.005,
        0.01,
        0.025,
        0.05,
        0.1,
        0.25,
        0.5,
        1.0,
    ),
)

CA_CRL_GENERATED_TOTAL = Counter(
    "venya_ca_crl_generated_total",
    "Total CRL generations",
    [],
)

CA_REVOCATIONS_PURGED_TOTAL = Counter(
    "venya_ca_revocations_purged_total",
    "Total expired revocation records purged",
    [],
)
# #685 (ruled 2026-10-20): the series is declared and no longer incremented — the
# maintenance-loop pass that fed it was removed when ExecutorCertRevocation became exempt
# from time-based purge. It stays shipped on purpose: an operator who sees this counter
# above zero after a revert is looking at the exact hazard #685 closed, and a family that
# vanishes from the exposition is a scrape-side change nobody ruled. See
# `server/maintenance.py::run_maintenance` for the exemption text.
CRL_TRUNCATED_TOTAL = Counter(
    "venya_crl_truncated_total",
    "CRL responses served while revocation history exceeds the entry ceiling (refs #337)",
    [],
)

# #603 AC1: the alerting surface for a bounded revocation read that could not answer inside its
# lock deadline. CUMULATIVE BY DESIGN — the #651 defect shape was a per-emit WARNING with no
# counter, so a losing component could never later state how much it lost. The log line is
# latched (once per process); this counter is never latched, so the count survives the latch.
# #657: the SAME series now also carries the snapshot-stale arm — the refusal a starved pool or a
# dead publisher actually produces — under its own ``site`` value
# (``revocation_snapshot.POLL_REFUSAL_SITE`` = ``poll/revocation-list``). The name and the label
# set are unchanged; the help text names every arm so a reader of the scrape is not told a lie.
# Adding a second series here would be wrong in the other direction: an alert pointed at a name
# that does not exist is the defect this plane keeps re-fixing.
# #836 adds the third cause on the same rule: a revocation SOURCE relation that does not exist
# (SQLSTATE 42P01) at the admin-mTLS arm. Permanent, not transient — and it names the SOURCE, never
# the caller's certificate, because the sentence this arm replaced told an operator to rotate a
# credential that had just verified. Still no new name, no new label.
REVOCATION_READ_REFUSALS_TOTAL = Counter(
    "venya_revocation_read_refusals_total",
    "Revocation-plane reads refused with no answer: lock deadline (#603 AC1), stale/missing "
    "snapshot (#657), or a gone source relation (#836); 'site' names which path refused",
    ["site"],
)

# #654: the SLOW-SCAN refusal, on its own cumulative counter. Deliberately a NEW family rather than
# a new label value on the #603 series above — a label added to an existing series silently
# re-splits every operator query and dashboard built on it — and deliberately not folded into it
# either, because #603 AC1's first criterion is that a lock wait and a read that merely ran long
# are two different failures an operator chases two different ways. Same site vocabulary.
REVOCATION_READ_SCAN_REFUSALS_TOTAL = Counter(
    "venya_revocation_read_scan_refusals_total",
    "Revocation-plane reads cancelled by their own statement deadline (refs #654)",
    ["site"],
)

# #654's visibility half. A read that runs slowly and then SUCCEEDS raises nothing, so no counter can
# ever see it — and `venya_request_duration_seconds` above cannot express it either, because its top
# bucket is 10.0 s while the bound that actually governed these reads was the 300 s session
# statement_timeout: a 12 s read and a 300 s read were the same `+Inf` observation. These buckets
# reach 300 s so the histogram is a measurement of the quantity the row is about.
REVOCATION_READ_DURATION_SECONDS = Histogram(
    "venya_revocation_read_duration_seconds",
    "Time spent inside one bounded revocation read, by site (refs #654)",
    ["site"],
    buckets=(0.025, 0.05, 0.1, 0.3, 1.0, 2.5, 5.0, 10.0, 30.0, 300.0),
)

# A revocation read that could not determine its dialect ran with NO bound at all. This is its own
# family, not a label on the #603 refusals series: "the seam installed nothing" and "the seam refused"
# are two different facts an operator chases two different ways, and #654's own reasoning binds here —
# a label added to an existing series silently re-splits every operator query and dashboard built on
# it. A clean non-PG install never increments it: `sqlite` answers the question honestly, so only the
# unanswerable state counts. Found on leg 478 (s266) and filed as #704 from the leg-471 enumeration.
REVOCATION_READ_UNBOUNDED_TOTAL = Counter(
    "venya_revocation_read_unbounded_total",
    "Revocation-plane reads that ran with NO deadline installed because the session could not report "
    "its dialect (the bind raised); 'site' names which path. Not a refusal — nothing was refused "
    "(found leg 478, s266)",
    ["site"],
)

# #743 Decision 3 (R-3334): the admission-refusal counter, its own NEW family on the #654 rule —
# a label added to an existing series silently re-splits every operator query built on it, and the
# revocation-read refusals above are a different failure an operator chases a different way. The
# label vocabulary is decided HERE and pinned by a test, never added silently later:
#   site       — which door refused (the C-1 call sites; the same names the revocation plane's
#                for_site vocabulary uses, so one scrape reads both planes in one dialect)
#   actor_type — the closed principal vocabulary; "agent" is the only value this family emits
#                today, and a second value is a ruling, not an edit
#   reason     — which arm of the C-1 composition refused; the closed set lives in
#                AGENT_ADMISSION_REFUSAL_REASONS beside this counter
AGENT_ADMISSION_REFUSALS_TOTAL = Counter(
    "venya_agent_admission_refusals_total",
    "Agent-credential admissions refused at the door by the C-1 check (refs #743): 'site' names "
    "which door, 'actor_type' the principal vocabulary (closed, 'agent' today), 'reason' which arm "
    "of the composition refused — grant standing (binding, session row, grantor active), "
    "supersession, the credential's own expiry, or cap",
    ["site", "actor_type", "reason"],
)

#: The closed reason vocabulary of the counter above, decided with it (#743 Decision 3). Every
#: refusal arm of the C-1 check names one of these; a refusal that names no reason is a defect,
#: not a new value. "binding_unverified" is the fail-closed arm for a credential whose registry
#: row carries no verified attestation — the #730 stubbed-gate class refuses HERE, at the door.
#: "superseded" was added by PB-367 agent-renew under the settled design (decisions.md
#: ~21:0xZ): rotation stamps the credential a renewal re-issued from, and only the newest is
#: admitted. The pinning cell in test_agent_attestation_door_743.py is where the ruling shows.
AGENT_ADMISSION_REFUSAL_REASONS: tuple[str, ...] = (
    "binding_unverified",  # registry row absent, or verified bit false / evidence incomplete
    "session_absent",  # the owning session ROW is gone — revoked (logout/user deletion removes it) or purged; fail-closed: absent refuses
    "session_dead",  # the grantor user is no longer active (PB-367 agent-renew: session idle expiry no longer maps here)
    "derived_expiry",  # now >= the credential's OWN lifetime clock, set at issuance/renewal (PB-367 agent-renew un-chained it from the anchor)
    "cap_exceeded",  # now >= issued_at + the deployment cap
    "cap_unreadable",  # the stored cap is not a usable policy value — refuse, never guess
    "core_unavailable",  # the check could not consult the state it guards — fail-closed
    "superseded",  # a newer renewal re-issued from this credential (PB-367 agent-renew rotation) — only the newest is admitted
)

# --- Core metrics ---

CORE_OPERATIONS_TOTAL = Counter(
    "venya_core_operations_total",
    "Total core cryptographic operations",
    ["operation", "result"],
)

# --- SIEM stream loss counters (iid 832) ---

#: The bound on destination label children the collector below emits. The shipped stream arms at
#: most two destinations (`syslog`, and `webhook` only when its url is set —
#: `siem_stream_runtime.build_siem_stream` is the one construction site), so this cap is a ceiling
#: against a stream built wider somewhere else, not a setting an operator moves. Destinations past
#: the cap are not dropped from the answer: their lapse state folds into one `destination="other"`
#: child, so bounding the cardinality never costs the question "is any arm lapsed." The label value
#: names the arm and never a host or address — the same posture `build_delivery_failure_fields`
#: (`core/siem_stream.py`) keeps on the ledger row — so no destination secret reaches a scrape.
SIEM_METRIC_DESTINATION_CAP = 4


class SiemStreamCollector:
    """The armed SIEM stream's live loss counters, read at scrape time (iid 832).

    This class holds no numbers. `collect()` reads the attributes the shipped writers already move:
    `SiemEmitter.offer` moves `emitter.dropped_total` (the buffer's drop-oldest counter),
    `SiemStream.stage` moves `overflow_total` (the staged handoff's), and `SiemDrain.cycle` sets
    `state(name).lapsed` at the give-up bound. Reading at exposition instead of incrementing at each
    write is what closes `444` §3(b)'s trap: a write-side tally falls behind every future call site
    the day one is added, and the export-pack guard proved the failure shape by reading an emitter it
    had built for itself. A read has no call sites to miss, so the exposed number cannot disagree with
    the counter that moved. The stream is bound once, at its own construction site
    (`build_siem_stream`), and this collector never builds one.

    With no stream bound — the deployment that never configured the section — the two loss COUNTERS
    are still present and read zero, because zero is what they mean since process start. The lapse
    gauge is not emitted at all: no destination is configured, so there is no arm to state a posture
    for. That absence is the reading (iid 832 AC 9) — "no data because nothing is configured" reads
    differently from "configured and not lapsed", which is a sample at 0.
    """

    def __init__(self) -> None:
        self._stream: Any | None = None

    def bind(self, stream: Any) -> None:
        """Point the exposition at the stream this process built. Reached from `build_siem_stream`."""
        self._stream = stream

    def unbind(self, stream: Any) -> None:
        """Release the bind, and only if this stream still holds it. Reached from
        `remove_siem_stream_feed`: a stream that was replaced by a newer bind must not take the
        operator's counters down with it, and a second removal is a no-op either way."""
        if self._stream is stream:
            self._stream = None

    def collect(self):
        stream = self._stream
        dropped = CounterMetricFamily(
            "venya_siem_buffer_dropped_total",
            "Rows the SIEM emitter buffer shed at its bound since process start (drop-oldest; refs #832)",
        )
        overflow = CounterMetricFamily(
            "venya_siem_stream_overflow_total",
            "Rows the SIEM staged handoff shed at its bound since process start (refs #832)",
        )
        lapsed = GaugeMetricFamily(
            "venya_siem_destination_lapsed",
            "1 while a SIEM destination is lapsed at its give-up bound, 0 while it is armed (refs #832)",
            labels=["destination"],
        )
        # `iid 875`: sessions a destination took, wrote, and then saw hang up with no TLS alert. This is
        # the accept-stage road that report 504 §3 measured as invisible at the sender — the batch is
        # claimed at-least-once, so `delivered` and `lapsed` both read healthy. It rides this family
        # rather than a new mechanism, and it reads a number the drain already moves
        # (`SiemDestinationState.accept_refused_sessions`), so this class still holds none.
        accept_refused = CounterMetricFamily(
            "venya_siem_no_tls_verdict_sessions_total",
            "Sessions a SIEM destination wrote to and then saw close with no TLS verdict: it covers both "
            "a refusal at the accept and a collector that stores the bytes and hangs up silently, because "
            "the sender cannot tell those apart. Claimed at-least-once, never a delivery proof, counted "
            "since process start (refs #875, #882)",
            labels=["destination"],
        )
        if stream is None:
            dropped.add_metric([], 0)
            overflow.add_metric([], 0)
        else:
            dropped.add_metric([], stream.emitter.dropped_total)
            overflow.add_metric([], stream.overflow_total)
            names = stream.destinations
            for name in names[:SIEM_METRIC_DESTINATION_CAP]:
                lapsed.add_metric([name], 1 if stream.drain.state(name).lapsed else 0)
            if len(names) > SIEM_METRIC_DESTINATION_CAP:
                folded = [stream.drain.state(name).lapsed for name in names[SIEM_METRIC_DESTINATION_CAP:]]
                lapsed.add_metric(["other"], 1 if any(folded) else 0)
            # One sample per named destination, the same label set `lapsed` uses, so an operator can
            # alert on one name and read the other arm beside it. A destination that has never seen the
            # refused-at-accept shape reads 0 here, which is a real answer about this process since
            # start; the answer it must NOT get is silence, and silence is what `stream is None` gives.
            for name in names[:SIEM_METRIC_DESTINATION_CAP]:
                accept_refused.add_metric([name], stream.drain.state(name).accept_refused_sessions)
            if len(names) > SIEM_METRIC_DESTINATION_CAP:
                # One sample for the fold, the sibling above's shape: a `CounterMetricFamily` emitted
                # twice under one label set is a duplicate timeseries, which fails the scrape rather
                # than widening the family. The fold sums, because this family counts sessions.
                folded_sessions = [
                    stream.drain.state(name).accept_refused_sessions for name in names[SIEM_METRIC_DESTINATION_CAP:]
                ]
                accept_refused.add_metric(["other"], sum(folded_sessions))
        yield dropped
        yield overflow
        if stream is not None:
            # AC 9: a family with a TYPE line and no samples would read like a configured stream whose
            # destinations are all absent. With no stream bound the whole family stays unexposed.
            yield lapsed
            # `iid 875` travels under the same rule: absent when nothing is configured, present at 0
            # when an arm is configured and has never seen the shape. Absence is not zero (832 AC 9).
            yield accept_refused


SIEM_STREAM_COLLECTOR = SiemStreamCollector()
REGISTRY.register(SIEM_STREAM_COLLECTOR)
