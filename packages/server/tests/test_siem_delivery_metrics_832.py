# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Leg 1955 / iid 832 — the SIEM stream's loss counters reach the shipped :10011 face.

The defect (`444` §3(b), re-evidenced clean-ground at `448` §2): the running process counts every
drop it makes — `SiemEmitter.dropped_total` moves on buffer eviction, `SiemStream`'s overflow counter
moves on a staged-handoff drop, and the drain's per-destination state records the give-up — and the
metrics surface carried 40 families with no SIEM name among them, while the one existing reader of the
drop count consulted an emitter the export-pack tool had built for itself. These cells grade the face
that closes it, and the pairing is the point: a non-zero reading means a real drop because the same
scrape reads zero for the same object before one.

Mechanism under test, in the house order:

- **armed with no loss → families present, values 0** — the negative that makes every non-zero mean
  something (spec §2.1);
- **a bounded overflow moves exactly the counter that moved, and nothing else moved** — both roads,
  `stage()` and `offer()`, asserted against the live attribute the scrape must equal (spec §2.2);
- **label cardinality is bounded**: destinations past `SIEM_METRIC_DESTINATION_CAP` fold into one
  `destination="other"` line, and no host or address ever rides a label (spec §2.3, §1.3);
- **the give-up posture reads on the face** — the `449` §4 pair shape: two scrapes, one variable (a
  failing cycle), the lapse counted between them, entirely in-process (spec §2.4);
- **the face holds no copy** — re-scrape after moving the live counter agrees, and after the bind is
  released the counters read zero again; this is the `444` §3(b) self-built-emitter trap made
  impossible: there is no second tally on this surface to drift (`444` §3, spec §1.1);
- **the physical half**: a real bind through the shipped `start_metrics_server` and a real HTTP scrape
  carry the SIEM names (root §2 — unit-green is necessary, not sufficient).

Nothing here dials a collector or touches an estate host. Every stream is built through the shipped
`build_siem_stream` (or, for the label-bound cell, assembled directly), the transports are scripted
peers, and settings are re-read from the environment the shipped way (`R-3040` cl.4).
"""

from __future__ import annotations

import http.client
import socket
from datetime import UTC, datetime

import pytest
from core.siem_stream import SiemConnectionFailure, SiemDrain, SiemEmitter, SiemStreamConfig
from prometheus_client import REGISTRY, generate_latest
from server import app as server_app
from server import metrics as M
from server import siem_stream_runtime as RT

BUFFER = "venya_siem_buffer_dropped_total"
OVERFLOW = "venya_siem_stream_overflow_total"
LAPSED = "venya_siem_destination_lapsed"
ACCEPT = "venya_siem_accept_refused_sessions_total"  # `iid 875`, the fourth family, same cap


# -------------------------------------------------------------------------------------------
# scaffolding
# -------------------------------------------------------------------------------------------


def _ca(tmp_path):
    """A CA path that EXISTS so the shipped config validator passes; nothing dials a socket,
    so the file is never read for trust (the `test_siem_stream_runtime_1852.py` shape)."""
    ca = tmp_path / "relay-ca.pem"
    ca.write_text("-----BEGIN CERTIFICATE-----\nnot-a-trust-anchor\n-----END CERTIFICATE-----\n")
    return str(ca)


def _config(tmp_path, **over):
    return SiemStreamConfig(collector_host="collector-secret-host.test", ca_cert_path=_ca(tmp_path), **over)


def _row(i):
    return {"id": i, "event_type": "login_failed", "user_id": None, "fields": {}, "timestamp": datetime.now(UTC)}


class _OkPeer:
    def __init__(self, name="syslog"):
        self.name = name

    def send_rows(self, rows, *, timeout_seconds):
        return len(rows)


class _FailingPeer:
    def __init__(self, name="syslog"):
        self.name = name

    def send_rows(self, rows, *, timeout_seconds):
        raise SiemConnectionFailure("scripted unreachable")


@pytest.fixture(autouse=True)
def _restore_bind():
    """The collector is process-global by design (one core, one stream); a cell must not leave
    its stream bound for whichever file runs next."""
    saved = M.SIEM_STREAM_COLLECTOR._stream
    yield
    M.SIEM_STREAM_COLLECTOR._stream = saved


def _scrape():
    return generate_latest(REGISTRY).decode()


def _lines(body, name):
    """Sample lines (not the HELP/TYPE headers) whose metric name is `name`."""
    return [l for l in body.splitlines() if l.startswith((f"{name}{{", f"{name} "))]


def _value(body, name, labels: str = ""):
    hits = [l for l in body.splitlines() if l.startswith(f"{name}{labels} ")]
    assert len(hits) == 1, f"expected exactly one line for {name}{labels!r}, got {hits}"
    return float(hits[0].rsplit(" ", 1)[1])


# -------------------------------------------------------------------------------------------
# §2.1 — armed with no loss: families present, values 0
# -------------------------------------------------------------------------------------------


class TestArmedWithNoLossReadsZero:
    def test_every_siem_family_is_present_at_zero(self, tmp_path):
        stream = RT.build_siem_stream(_config(tmp_path, max_buffer_size=2))
        assert stream is not None, "the armed face built nothing"
        body = _scrape()
        assert f"# TYPE {BUFFER} counter" in body, body
        assert f"# TYPE {OVERFLOW} counter" in body, body
        assert f"# TYPE {LAPSED} gauge" in body, body
        assert _value(body, BUFFER) == 0.0
        assert _value(body, OVERFLOW) == 0.0
        assert _value(body, LAPSED, '{destination="syslog"}') == 0.0

    def test_the_census_inversion_the_defect_reported(self, tmp_path):
        """`444` §3(b) counted '40 # HELP families, 0 matching siem|drop|deliv|gap' at the shipped
        surface. The predicate that could have returned the opposite answer is the same grep.

        This binds a stream, so it grades the AC 9 face that keeps all three families, and the census
        is not carried by the lapse HELP line alone: the two counter families match on their own.
        """
        RT.build_siem_stream(_config(tmp_path))
        body = _scrape()
        census = [
            l for l in body.splitlines() if l.startswith("# HELP") and any(k in l for k in ("siem", "drop", "deliv"))
        ]
        assert census, "no SIEM-named HELP line — the 444 §3(b) census still reads zero"
        counters = [l for l in census if LAPSED not in l]
        assert counters, "the census survives only on the lapse line, so the unbound face would empty it"

    def test_unbound_reads_zero_and_names_no_destination(self):
        """§1.4's not-armed face plus AC 9: the counters read zero (their honest since-process-start
        value) and the lapse family is ABSENT — no sample, no TYPE line, no name anywhere.

        Absence is what tells "SIEM not configured" from "configured and idle", which is a sample at
        0, so the unbound scrape must not carry the family's own text at all.
        """
        M.SIEM_STREAM_COLLECTOR.bind(None)
        body = _scrape()
        assert _value(body, BUFFER) == 0.0
        assert _value(body, OVERFLOW) == 0.0
        assert _lines(body, LAPSED) == []
        assert LAPSED not in body, f"AC 9: the lapse family is exposed with no stream bound: {body.count(LAPSED)} hits"


# -------------------------------------------------------------------------------------------
# §2.2 — a bounded overflow moves exactly the counter that moved, nothing else
# -------------------------------------------------------------------------------------------


class TestBoundedOverflowMovesExactlyItsOwnCounter:
    def test_stage_overflow_counts_exactly_and_touches_nothing_else(self, tmp_path):
        """bound=2, five rows staged at once: the shipped `stage()` drops the oldest three. The face
        must read 3 because the process counted 3 — never because the face decided its own number."""
        stream = RT.build_siem_stream(_config(tmp_path, max_buffer_size=2))
        stream.stage([_row(i) for i in range(1, 6)])
        assert stream.overflow_total == 3, stream.overflow_total
        assert stream.emitter.dropped_total == 0, "the stage road must not move the emitter's counter"
        body = _scrape()
        assert _value(body, OVERFLOW) == stream.overflow_total
        assert _value(body, BUFFER) == 0.0, "the buffer face moved on a road that drops no buffer rows"
        assert _value(body, LAPSED, '{destination="syslog"}') == 0.0

    def test_emitter_eviction_counts_exactly_and_touches_nothing_else(self, tmp_path):
        """The other road: `offer()` past the bound evicts the OLDEST buffered line and counts it
        (`R-2950`'s measured face). bound=2, five offers → 3 evictions, and the stage face stays 0."""
        stream = RT.build_siem_stream(_config(tmp_path, max_buffer_size=2))
        for i in range(1, 6):
            stream.emitter.offer(_row(i))
        assert stream.emitter.dropped_total == 3, stream.emitter.dropped_total
        assert stream.overflow_total == 0
        body = _scrape()
        assert _value(body, BUFFER) == stream.emitter.dropped_total
        assert _value(body, OVERFLOW) == 0.0

    def test_the_face_holds_no_copy(self, tmp_path):
        """The drift property, stated as an instrument: the number on the wire is the attribute read
        at scrape time. Move the live counter again WITHOUT touching the collector and re-scrape —
        the value follows. A copied tally would sit still, which is the failure this cell rejects."""
        stream = RT.build_siem_stream(_config(tmp_path, max_buffer_size=2))
        stream.stage([_row(i) for i in range(1, 6)])
        assert _value(_scrape(), OVERFLOW) == 3.0
        stream.stage([_row(10)])  # the buffer is at its bound: one more row leaves one more unsent
        assert stream.overflow_total == 4
        assert _value(_scrape(), OVERFLOW) == 4.0, "the scrape kept a stale copy of the counter"


# -------------------------------------------------------------------------------------------
# §2.4 — the give-up posture reads on the face (the 449 §4 pair, in-process, no estate act)
# -------------------------------------------------------------------------------------------


class TestGiveUpPostureReadsOnTheFace:
    def test_a_lapsing_destination_flips_the_line_between_two_scrapes(self, tmp_path, monkeypatch):
        """Two scrapes, one variable (one failing cycle), counted between them — the pair shape
        `449` §4. The bound is shipped and re-read from the environment at the decision
        (`R-3040` cl.4), so the variable here is the env name, not a patched constant."""
        monkeypatch.setenv("VENYA_SIEM_DELIVERY_ATTEMPT_BOUND", "1")
        stream = RT.build_siem_stream(_config(tmp_path, max_buffer_size=4))
        stream.drain._transports["syslog"] = _FailingPeer()
        stream.emitter.offer(_row(1))

        before = _scrape()
        assert _value(before, LAPSED, '{destination="syslog"}') == 0.0

        result = stream.drain.cycle()  # the shipped drain, its shipped state transitions
        outcome = result.outcomes[0]
        assert outcome.lapsed, "the drain did not lapse at the configured bound — the pair is vacuous"

        after = _scrape()
        assert _value(after, LAPSED, '{destination="syslog"}') == 1.0
        # the drop counters did not move on this road: nothing was evicted, nothing was staged over
        assert _value(after, BUFFER) == 0.0
        assert _value(after, OVERFLOW) == 0.0

    def test_the_lapse_is_released_when_the_arm_recovers(self, tmp_path, monkeypatch):
        """The resumed half of the same state: the line must follow the flag back, or the face
        would report a hole that the product already closed."""
        monkeypatch.setenv("VENYA_SIEM_DELIVERY_ATTEMPT_BOUND", "1")
        stream = RT.build_siem_stream(_config(tmp_path, max_buffer_size=4))
        stream.drain._transports["syslog"] = _FailingPeer()
        stream.emitter.offer(_row(1))
        stream.drain.cycle()
        assert _value(_scrape(), LAPSED, '{destination="syslog"}') == 1.0

        stream.drain._transports["syslog"] = _OkPeer()
        stream.drain.cycle()
        assert _value(_scrape(), LAPSED, '{destination="syslog"}') == 0.0


# -------------------------------------------------------------------------------------------
# §2.3 / §1.3 — bounded labels, and no destination secret on a label
# -------------------------------------------------------------------------------------------


class TestLabelsAreBoundedAndSayNothingSecret:
    def test_ten_destinations_stay_inside_the_cap(self):
        """The bound is `M.SIEM_METRIC_DESTINATION_CAP` (in `packages/server/src/server/metrics.py`,
        beside the fold): four named lines plus one `other`, **for every labelled family** — the
        lapse gauge and the `iid 875` accept-stage counter alike. A stream built wider than the
        shipped two cannot grow either family past CAP+1 lines.

        The bound is a timeseries rule, not a style rule: one `CounterMetricFamily` emitted twice
        under one label set is a duplicate timeseries, which breaks the whole scrape. So the cell
        names the exact label sets it expects and the value the fold carries, and it grades both
        families in one loop — reading only the lapse gauge is what let a per-destination emit in the
        new family pass this check when it first landed.
        """
        emitter = SiemEmitter(selected_classes=("security",), max_buffer_size=8, source_host="host-under-test")
        transports = {f"d{i}": _OkPeer(f"d{i}") for i in range(10)}
        stream = RT.SiemStream(emitter=emitter, drain=SiemDrain(emitter=emitter, transports=transports))
        M.SIEM_STREAM_COLLECTOR.bind(stream)
        stream.drain.state("d9").lapsed = True  # beyond the cap: only the fold can say it
        stream.drain.state("d7").accept_refused_sessions = 3  # also beyond the cap, also only the fold
        stream.drain.state("d9").accept_refused_sessions = 4
        body = _scrape()
        expected = [f'{{destination="d{i}"}}' for i in range(M.SIEM_METRIC_DESTINATION_CAP)] + ['{destination="other"}']
        for name, folded in ((LAPSED, "1.0"), (ACCEPT, "7.0")):  # 7.0 = 3 + 4, a sum and never a last-wins
            lines = _lines(body, name)
            assert len(lines) == M.SIEM_METRIC_DESTINATION_CAP + 1, f"{name}: {lines}"
            assert [l.split(" ", 1)[0][len(name) :] for l in lines] == expected, f"{name}: {lines}"
            assert f'{name}{{destination="other"}} {folded}' in body, f"{name}: {lines}"
        for i in range(M.SIEM_METRIC_DESTINATION_CAP, 10):
            assert f'destination="d{i}"' not in body

    def test_two_shipped_destinations_are_named_at_the_webhook_face(self, tmp_path):
        stream = RT.build_siem_stream(_config(tmp_path, webhook_url="https://ingest.test/x"))
        assert stream is not None
        body = _scrape()
        assert _value(body, LAPSED, '{destination="syslog"}') == 0.0
        assert _value(body, LAPSED, '{destination="webhook"}') == 0.0

    def test_no_host_or_address_rides_the_face(self, tmp_path):
        """§1.3: destination labels carry the arm name, never the host — the posture
        `build_delivery_failure_fields` keeps on the ledger row, now pinned on the scrape too."""
        RT.build_siem_stream(_config(tmp_path, webhook_url="https://ingest-secret-endpoint.test/x"))
        body = _scrape()
        siem_lines = [l for l in body.splitlines() if "siem" in l]
        assert siem_lines, "no siem lines at all — the check below is vacuous"
        assert not any("collector-secret-host.test" in l for l in siem_lines), siem_lines
        assert not any("ingest-secret-endpoint.test" in l for l in siem_lines), siem_lines


# -------------------------------------------------------------------------------------------
# §1.1 — the 444 §3(b) trap: the face must be the LIVE stream, never one built beside it
# -------------------------------------------------------------------------------------------


class TestTheFaceReadsTheLiveStreamAlone:
    def test_a_self_built_emitter_cannot_move_the_face(self, tmp_path):
        """The export-pack reader's failure shape, inverted: construct an emitter, drop rows into
        ITS buffer, and the scrape must not answer for it. Only the bound stream can move the face."""
        bound = RT.build_siem_stream(_config(tmp_path, max_buffer_size=2))
        bystander = SiemEmitter(selected_classes=("security",), max_buffer_size=2, source_host="other")
        for i in range(1, 6):
            bystander.offer(_row(i))
        assert bystander.dropped_total == 3, "the bystander counted nothing — the cell would be vacuous"
        assert _value(_scrape(), BUFFER) == 0.0, "the face answered for an emitter the process never armed"

        for i in (1, 2, 3):  # bound is 2: the third offer evicts the oldest line and counts it
            bound.emitter.offer(_row(i))
        assert bound.emitter.dropped_total == 1
        assert _value(_scrape(), BUFFER) == 1.0

    def test_build_site_bind_and_feed_teardown_unbind_are_the_same_object(self, tmp_path):
        """The wiring proof: the object bound at construction is the object `stage()` moves, and
        `remove_siem_stream_feed` releases exactly that one. A bind on a copy is the defect."""
        stream = RT.build_siem_stream(_config(tmp_path))
        assert M.SIEM_STREAM_COLLECTOR._stream is stream
        stale = M.SIEM_STREAM_COLLECTOR._stream
        newer = RT.build_siem_stream(_config(tmp_path))
        RT.remove_siem_stream_feed(stale)  # removing the REPLACED stream must not drop the live bind
        assert M.SIEM_STREAM_COLLECTOR._stream is newer
        RT.remove_siem_stream_feed(newer)
        assert M.SIEM_STREAM_COLLECTOR._stream is None
        assert _value(_scrape(), OVERFLOW) == 0.0, "a released stream kept its numbers on the face"


# -------------------------------------------------------------------------------------------
# the physical half — the shipped door, a real bind, a real scrape (root §2)
# -------------------------------------------------------------------------------------------


class TestTheShippedEndpointCarriesTheFace:
    def test_the_http_scrape_answers_with_the_siem_names(self, tmp_path):
        RT.build_siem_stream(_config(tmp_path, max_buffer_size=2))
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        started = server_app.start_metrics_server(str(port))
        assert started is not None, "the shipped helper bound nothing"
        httpd, thread = started
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/metrics")
            body = conn.getresponse().read().decode()
            conn.close()
        finally:
            httpd.shutdown()
            httpd.server_close()
            thread.join(timeout=5)
        assert f"# TYPE {BUFFER} counter" in body
        assert f"# TYPE {OVERFLOW} counter" in body
        assert f"# TYPE {LAPSED} gauge" in body
        # and the drive the operator cares about survives the real socket path too
        stream = RT.build_siem_stream(_config(tmp_path, max_buffer_size=2))
        stream.emitter.offer(_row(1))
        stream.emitter.offer(_row(2))
        stream.emitter.offer(_row(3))  # bound 2: the oldest line is evicted and counted
        started = server_app.start_metrics_server(str(port))
        assert started is not None
        httpd, thread = started
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/metrics")
            body2 = conn.getresponse().read().decode()
            conn.close()
        finally:
            httpd.shutdown()
            httpd.server_close()
            thread.join(timeout=5)
        assert f"{BUFFER} 1.0" in body2, [l for l in body2.splitlines() if "siem" in l]


# -------------------------------------------------------------------------------------------
# §1.2 — no new event type, no feed change: the exclusions the #1852 ruling set stay standing
# -------------------------------------------------------------------------------------------


class TestTheFeedAndEventVocabularyAreUntouched:
    def test_statement_exclusions_still_close_the_self_feeding_road(self, tmp_path):
        stream = RT.build_siem_stream(_config(tmp_path))
        assert RT.GAP_EVENT_TYPE in stream.never_offers
        assert RT.DELIVERY_GAVE_UP_EVENT_TYPE in stream.never_offers
        assert RT.CONNECTION_FAILURE_EVENT_TYPE in stream.never_offers
        assert RT.HANDSHAKE_FAILURE_EVENT_TYPE in stream.never_offers
        # and the new face adds no event type at all: nothing on it enters the ledger or the wire
        names = {getattr(M, attr) for attr in dir(M) if isinstance(getattr(M, attr), str)}
        assert not (names & RT.SIEM_STREAM_STATEMENT_TYPES)
