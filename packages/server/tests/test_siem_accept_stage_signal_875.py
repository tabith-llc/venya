# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""`iid 875` — a hop refused at the accept is now visible at the sender.

The condition (report 504 §3, the live gating row on this release): a collector that takes the TLS session,
lets `sendall` finish, and then hangs up with no TLS alert is the close shape (`R-2942` cl.5, leg 1867), so
`SiemSender.send_lines` CLAIMS the count. Before this branch that hop and an admitted hop reached the
operator as the same thing — `delivered` moved, `lapsed` stayed 0, and the published family named none of
it. The arm is decided once, at `core/siem_stream.py` inside `send_lines`, so the count is taken there and
carried: `SiemDeliveryOutcome.accept_refused` for the cycle, `SiemDestinationState.accept_refused_sessions`
for the process, `venya_siem_no_tls_verdict_sessions_total` for the scrape, and one WARNING for the person
watching the console.

Every cell below drives the SHIPPED decision code — `send_lines`, `_is_refusal_shape`, `_is_tls_alert`,
`SiemDrain.cycle`, `SiemStreamCollector.collect` — with the socket boundary injected, never a stand-in for
the classifier (that is what hid this hop once). What is injected is the wire: the error a peer's shutdown
hands back. The `SSLEOFError` face (a hangup without an alert) is deliberately tested too, and it stays an
admitted hop, because `_confirm` returns for it (R-2958 cl.1).

Offline by construction: no guest, no collector-1 estate bed, no ceremony, no credential value. The physical
cell this row also wants is (a)-class and is named, not run — see the leg report.
"""

from __future__ import annotations

import errno
import inspect
import logging
import ssl
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from core import siem_stream as CS
from prometheus_client import REGISTRY, generate_latest
from server import metrics as M
from server import siem_stream_runtime as RT

ACCEPT = "venya_siem_no_tls_verdict_sessions_total"
# The shipped sentence this branch must NOT relabel (negative (a)).
CLOSE_SHAPE_LINE = (
    "SIEM syslog: collector closed the session after %d line(s) were written; "
    "count claimed at-least-once (close shape, not a refusal; leg 1867)."
)

TS = datetime.now(UTC)


def _ca(tmp_path):
    ca = tmp_path / "relay-ca.pem"
    ca.write_text("-----BEGIN CERTIFICATE-----\nnot-a-trust-anchor\n-----END CERTIFICATE-----\n")
    return str(ca)


def _config(tmp_path, **over):
    return CS.SiemStreamConfig(collector_host="collector-secret-host.test", ca_cert_path=_ca(tmp_path), **over)


def _row(i):
    return {"id": i, "event_type": "login_failed", "user_id": None, "fields": {}, "timestamp": TS}


class _FakeSock:
    def __init__(self, on_enter=None):
        self.on_enter = on_enter

    def __enter__(self):
        return self.on_enter

    def __exit__(self, *exc):
        return False


class _FakeTls:
    """The wire face a collector hands back: writes land, and the shutdown answers one of the shapes."""

    def __init__(self, *, fail=None, sent=None):
        self._fail = fail
        self.sent = sent if sent is not None else []
        self.closed = False

    def settimeout(self, _seconds):
        return None

    def sendall(self, data):
        self.sent.append(data)

    def unwrap(self):
        if self._fail is not None:
            raise self._fail
        return self

    def shutdown(self, _how):
        return None

    def recv(self, _n):
        """EOF after our alert: the peer is gone, which is the accepted face (`_confirm`'s drain loop)."""
        return b""

    def close(self):
        self.closed = True


def _arm_wire(monkeypatch, *, fail):
    """Route `send_lines`' socket work to an injected wire whose shutdown raises `fail` (or nothing).

    `build_tls_context` is patched rather than the real one, so the shipped verifier, the pinned port and
    every classifier in `send_lines` still run for real.
    """
    tls = _FakeTls(fail=fail)

    class _Ctx:
        def wrap_socket(self, _sock, server_hostname=None):
            return tls

    monkeypatch.setattr(CS.socket, "create_connection", lambda *a, **k: _FakeSock(on_enter=tls))
    monkeypatch.setattr(CS.SiemStreamConfig, "build_tls_context", lambda self: _Ctx())
    return tls


def _sender(tmp_path):
    """A sender whose config carries an ATTACHED identity holder — the attachment the product's
    one construction site (`build_siem_stream`) performs at the seam the `iid 842` door names.
    These cells exercise the sender face directly and hand the wire their own arm, so they attach
    through the same public door (`attach_sender_identity`); an armed stream given no holder refuses
    by design, and that refusal is exactly the wiring fault this fixture used to carry — the stale
    shape predates the iid 842 change."""
    config = _config(tmp_path)
    config.attach_sender_identity(CS.SiemSenderIdentity(_fixture_mint))
    return CS.SiemSender(config)


def _fixture_mint():
    """The deployment's sender-issuing mint, stood in for: fake halves and a far-future bound.
    The cells wire the TLS face themselves, so these bytes are never presented to a real
    handshake — what the fixture proves is the ATTACHMENT, which is the door the fail-closed
    raise guards."""
    # Plain bytes, deliberately NOT PEM-armored: the detector's private-key shape is a
    # false trip here, and nothing parses these halves — the cells hand the TLS face their
    # own wire, so `load_into`/`current()` are never reached (the helper docstrings say so).
    return (
        b"fixture-sender-cert-bytes-not-a-real-leaf",
        b"fixture-sender-key-bytes-not-a-real-half",
        datetime.now(UTC) + timedelta(days=365),
    )


def _offer(stream, rows):
    """Put ledger-shaped rows where the drain reads them.

    `SiemStream.stage` is the request-thread road (it buffers for the next gated pass); a cell that wants
    one cycle of the shipped drain feeds its own emitter, which is the object `SiemDrain.cycle` takes from.
    """
    for row in rows:
        assert stream.emitter.offer(row) is not None, f"the row was suppressed, so the cycle would run empty: {row}"


def _cycle(stream, *rows):
    _offer(stream, list(rows))
    return stream.drain.cycle()


def _lines(n):
    return [
        CS.serialize_event(
            event_id=i, event_type="login_failed", user_id=None, fields={}, timestamp=TS, source_host="core-a"
        )
        for i in range(1, n + 1)
    ]


# ---------------------------------------------------------------------------------------
# The arm itself: counted once per session, and only on the arm that claims a count
# ---------------------------------------------------------------------------------------


class TestTheCloseShapeArmIsCounted:
    def test_a_session_that_hung_up_without_an_alert_counts_once_not_once_per_line(self, tmp_path, monkeypatch, caplog):
        """Three lines, one session, one increment — and the shipped sentence stays word for word."""
        _arm_wire(monkeypatch, fail=ConnectionResetError("connection reset by peer"))
        sender = _sender(tmp_path)
        with caplog.at_level(logging.INFO, logger="venya.siem.emitter"):
            assert sender.send_lines(_lines(3)) == 3
        assert sender.accept_refused_sessions == 1, "the claim did not reach the counter that makes it visible"
        assert CLOSE_SHAPE_LINE % 3 in [
            r.getMessage() for r in caplog.records
        ], "the close-shape sentence was reworded: readers of it (and cell-4 scoring) break with it"

    def test_a_bare_enotconn_and_an_epipe_are_the_same_session_as_a_reset(self, tmp_path, monkeypatch):
        """`_is_refusal_shape` names ENOTCONN/EPIPE/ECONNRESET; each is one session, whichever the kernel gave."""
        for err in (
            OSError(errno.ENOTCONN, "socket is not connected"),
            OSError(errno.EPIPE, "broken pipe"),
            ConnectionResetError("reset"),
        ):
            _arm_wire(monkeypatch, fail=err)
            sender = _sender(tmp_path)
            assert sender.send_lines(_lines(1)) == 1
            assert sender.accept_refused_sessions == 1, f"{err!r} did not reach the counter"

    @pytest.mark.parametrize("fail", [None, ssl.SSLEOFError(ssl.SSL_ERROR_EOF, "unexpected eof while reading")])
    def test_an_admitted_hop_moves_nothing(self, tmp_path, monkeypatch, fail):
        """Negative (a), the sender half: a peer that reads our alert and leaves is an ADMITTED hop.

        `None` is the orderly `close_notify` answer and `SSLEOFError` is the hangup `_confirm` returns for
        (R-2958 cl.1). Neither is a refusal of the bytes, so neither may move the counter: a counter that
        counted success would be worse than one that counted nothing.
        """
        _arm_wire(monkeypatch, fail=fail)
        sender = _sender(tmp_path)
        assert sender.send_lines(_lines(2)) == 2
        assert sender.accept_refused_sessions == 0

    def test_a_real_tls_alert_keeps_its_one_name_and_claims_no_count(self, tmp_path, monkeypatch):
        """The refused-with-an-alert arm raises `SiemDeliveryRefused` and claims nothing — so it counts nothing.

        This is the separation the row asked to keep: one name for a peer that rejected the bytes, a count
        for a peer that never answered. A cell that made both move the same number would pass by widening
        the wrong arm.
        """
        alert = ConnectionResetError("collector answered our TLS shutdown with an alert")
        alert.__cause__ = ssl.SSLError(ssl.SSL_ERROR_SSL, "bad record mac")
        _arm_wire(monkeypatch, fail=alert)
        sender = _sender(tmp_path)
        with pytest.raises(CS.SiemDeliveryRefused):
            sender.send_lines(_lines(1))
        assert sender.accept_refused_sessions == 0

    def test_a_timeout_stays_the_patient_healthy_face_it_already_was(self, tmp_path, monkeypatch):
        """A peer that says nothing inside the bound is not a refusal (R-2958 cl.1) and is not counted."""
        _arm_wire(monkeypatch, fail=TimeoutError("timed out"))
        sender = _sender(tmp_path)
        # `_confirm` swallows the bound and returns, so the send completes; the arm must stay untouched.
        assert sender.send_lines(_lines(1)) == 1
        assert sender.accept_refused_sessions == 0


# ---------------------------------------------------------------------------------------
# The carry: cycle outcome, destination state, and the two must agree
# ---------------------------------------------------------------------------------------


class TestTheDrainCarriesTheCount:
    def test_the_cycle_outcome_and_the_destination_state_agree(self, tmp_path, monkeypatch):
        _arm_wire(monkeypatch, fail=ConnectionResetError("reset"))
        stream = RT.build_siem_stream(_config(tmp_path, max_buffer_size=8))
        assert stream is not None
        result = _cycle(stream, _row(1), _row(2), _row(3))
        (outcome,) = result.outcomes
        assert outcome.delivered == 3, "the batch must still be claimed — this leg changes no claim"
        assert outcome.accept_refused == 1
        assert stream.drain.state("syslog").accept_refused_sessions == 1
        assert stream.drain.state("syslog").lapsed is False, "a claimed batch is not a lapse"

    def test_a_storm_of_sessions_counts_sessions(self, tmp_path, monkeypatch):
        """Five cycles, one refused session each: 5. Lines never enter the number.

        The hazard the spec names is a reconnect storm reading as a flood: one session is one count
        however many lines it carried, and a second session is honestly a second one.
        """
        _arm_wire(monkeypatch, fail=ConnectionResetError("reset"))
        stream = RT.build_siem_stream(_config(tmp_path, max_buffer_size=64))
        assert stream is not None
        for i in range(5):
            result = _cycle(stream, _row(100 + i), _row(200 + i))
            assert result.outcomes[0].accept_refused == 1
        assert stream.drain.state("syslog").accept_refused_sessions == 5

    def test_a_healthy_cycle_moves_nothing_any_arm_reports(self, tmp_path, monkeypatch):
        """The same drive with an admitted hop: delivered, un-lapsed, and zero on the new number."""
        _arm_wire(monkeypatch, fail=None)
        stream = RT.build_siem_stream(_config(tmp_path, max_buffer_size=8))
        assert stream is not None
        result = _cycle(stream, _row(1))
        assert result.outcomes[0].accept_refused == 0
        assert stream.drain.state("syslog").accept_refused_sessions == 0

    def test_the_webhook_arm_is_never_charged_for_a_syslog_shape(self, tmp_path, monkeypatch):
        """Two destinations, one arm: the syslog hop must not count against the webhook's row.

        `R-3040` cl.7 keeps destination state separate precisely so one sink's failure cannot speak for the
        other; the new number obeys the same rule or it reintroduces the forwarder-wide flag.
        """
        cfg = _config(tmp_path, max_buffer_size=8, webhook_url="https://collector.test:9000/ingest")
        stream = RT.build_siem_stream(cfg)
        assert stream is not None and "webhook" in stream.destinations, "the two-arm face did not build"

        class _RefusingSyslog:
            accept_refused_sessions = 0

            def send_rows(self, rows, *, timeout_seconds):
                self.accept_refused_sessions += 1
                return len(rows)

        class _CleanWebhook:
            def send_rows(self, rows, *, timeout_seconds):
                return len(rows)

        stream.drain._transports["syslog"] = _RefusingSyslog()
        stream.drain._transports["webhook"] = _CleanWebhook()
        _cycle(stream, _row(1))
        assert stream.drain.state("syslog").accept_refused_sessions == 1
        assert stream.drain.state("webhook").accept_refused_sessions == 0, "the number crossed the destination"


# ---------------------------------------------------------------------------------------
# The paired negatives the spec names, each with its red face
# ---------------------------------------------------------------------------------------


class TestPairedNegatives:
    def test_the_lapse_gauge_stays_flat_on_a_pure_lapse_path(self, tmp_path):
        """Negative (b): the new counter must not be the lapse gauge wearing a hat.

        Red face: if the counter were driven by `lapsed`, or by any failure at all, this cell counts 1+ on a
        path where the collector was simply unreachable and never accepted a byte. The shipped give-up road
        is driven here to the bound, so the two answers are shown disagreeing in the direction only truth
        allows: lapsed 1, refused-at-accept 0.
        """
        stream = RT.build_siem_stream(_config(tmp_path, max_buffer_size=8))
        assert stream is not None

        class _Unreachable:
            def send_rows(self, rows, *, timeout_seconds):
                raise CS.SiemConnectionFailure("scripted: nothing listening")

        stream.drain._transports["syslog"] = _Unreachable()
        for i in range(12):
            _cycle(stream, _row(1 + i))
        state = stream.drain.state("syslog")
        assert state.lapsed is True, "the lapse road did not run, so this cell proved nothing"
        assert (
            state.accept_refused_sessions == 0
        ), "a destination that never took a session is not a refused-at-accept hop"

    def test_a_refused_at_accept_hop_never_lapses_the_destination(self, tmp_path, monkeypatch):
        """The other half of that separation, in one process: the arm claims, so the bound is never reached."""
        _arm_wire(monkeypatch, fail=ConnectionResetError("reset"))
        stream = RT.build_siem_stream(_config(tmp_path, max_buffer_size=8))
        assert stream is not None
        for i in range(12):
            _cycle(stream, _row(1 + i))
        assert stream.drain.state("syslog").accept_refused_sessions == 12
        assert stream.drain.state("syslog").lapsed is False

    def test_the_counter_is_absent_unconfigured_and_zero_when_bound(self, tmp_path):
        """Negative (d), `832` AC 9's rule: absence is not zero.

        Red face: emitting the TYPE line with no samples would read as a configured stream whose
        destinations are all absent — the exact inversion the lapse gauge was built to avoid.
        """
        saved = M.SIEM_STREAM_COLLECTOR._stream
        try:
            M.SIEM_STREAM_COLLECTOR._stream = None
            body = generate_latest(REGISTRY).decode()
            assert ACCEPT not in body, f"the family is exposed with no stream bound: {body.count(ACCEPT)} hits"
            stream = RT.build_siem_stream(_config(tmp_path, max_buffer_size=8))
            assert stream is not None
            body = generate_latest(REGISTRY).decode()
            assert f"# TYPE {ACCEPT} counter" in body, body
            hits = [l for l in body.splitlines() if l.startswith(f'{ACCEPT}{{destination="syslog"}} ')]
            assert len(hits) == 1, hits
            assert float(hits[0].rsplit(" ", 1)[1]) == 0.0
        finally:
            M.SIEM_STREAM_COLLECTOR._stream = saved

    def test_the_scrape_number_is_the_number_the_drain_moved(self, tmp_path, monkeypatch):
        """One read, no second tally: the exposition equals the state, not a copy of it (`444` §3(b))."""
        _arm_wire(monkeypatch, fail=ConnectionResetError("reset"))
        stream = RT.build_siem_stream(_config(tmp_path, max_buffer_size=8))
        assert stream is not None
        _cycle(stream, _row(1), _row(2))
        _cycle(stream, _row(3))
        body = generate_latest(REGISTRY).decode()
        sample = next(l for l in body.splitlines() if l.startswith(f'{ACCEPT}{{destination="syslog"}} '))
        value = float(sample.rsplit(" ", 1)[1])
        assert value == float(stream.drain.state("syslog").accept_refused_sessions)
        assert value == 2.0, "the batch of two lines counted twice, so it is counting lines and not sessions"

    def test_no_third_delivery_failure_name_is_announced(self, tmp_path, monkeypatch):
        """`R-3040` cl.9 rules exactly two announced delivery failure event types; this leg adds a count, not a name.

        Red face: if the refused-at-accept hop had been issued as an audit row, this cycle would announce a
        third event type and the schema page's two-name promise would be a lie.
        """
        _arm_wire(monkeypatch, fail=ConnectionResetError("reset"))
        stream = RT.build_siem_stream(_config(tmp_path, max_buffer_size=8))
        assert stream is not None
        result = _cycle(stream, _row(1))
        kinds = {row["event_type"] for row in result.announcements}
        assert kinds <= {
            CS.HANDSHAKE_FAILURE_EVENT_TYPE,
            CS.CONNECTION_FAILURE_EVENT_TYPE,
            CS.DELIVERY_GAVE_UP_EVENT_TYPE,
        }, kinds
        assert result.announcements == [], "a claimed batch announced something: the two-name rule is now three"


# ---------------------------------------------------------------------------------------
# The console line, and the wiring that makes a cycle print it
# ---------------------------------------------------------------------------------------


class TestTheConsoleSaysIt:
    def test_the_cycle_line_names_the_shape_the_cost_and_the_thing_to_check(self, tmp_path, monkeypatch, caplog):
        """764 idiom: what happened, what it costs, what to do — once, on the arm that claimed a count."""
        _arm_wire(monkeypatch, fail=ConnectionResetError("reset"))
        stream = RT.build_siem_stream(_config(tmp_path, max_buffer_size=8))
        assert stream is not None
        with caplog.at_level(logging.WARNING, logger="venya.server"):
            result = _cycle(stream, _row(1), _row(2))
            stream._announce_accept_refusals(result)
        lines = [r.getMessage() for r in caplog.records if "without giving a TLS verdict" in r.getMessage()]
        assert len(lines) == 1, caplog.text
        text = lines[0]
        assert "syslog" in text, "the line must name the arm, not the stream in general"
        assert "2 line(s)" in text, "the cost sentence lost the batch size"
        assert "at-least-once" in text, "the claim vocabulary is the whole point of the line"
        assert "may be missing from the collector" in text, "the line says what it costs"
        assert "trusts THIS core" in text or "PermittedPeer" in text, "the line must say what to check"
        assert "875" in text, "a line nobody can trace to its row is a line nobody can close"

    def test_an_admitted_hop_prints_no_new_line_at_all(self, tmp_path, monkeypatch, caplog):
        """Negative (a), the console half: the healthy face keeps printing exactly what it prints today."""
        _arm_wire(monkeypatch, fail=None)
        stream = RT.build_siem_stream(_config(tmp_path, max_buffer_size=8))
        assert stream is not None
        with caplog.at_level(logging.WARNING, logger="venya.server"):
            result = _cycle(stream, _row(1))
            stream._announce_accept_refusals(result)
        assert [r.getMessage() for r in caplog.records if "without giving a TLS verdict" in r.getMessage()] == []
        assert "SIEM stream: syslog wrote" not in caplog.text, caplog.text

    def test_the_announcement_sits_on_the_cycle_path_not_beside_it(self):
        """Structural: the line is taken from the cycle that ran, so a future call path cannot skip it.

        Red face: a call placed on some other road (or removed) leaves the ordering assert failing, which is
        the same belt `test_admin_revoke_cert_only_path_762.py` uses for its gate.
        """
        src = inspect.getsourcefile(RT)
        body = Path(src).read_text(encoding="utf-8") if src else ""
        assert "result = self.drain.cycle()" in body and "self._announce_accept_refusals(result)" in body
        assert body.index("result = self.drain.cycle()") < body.index("self._announce_accept_refusals(result)")
        assert body.index("self._announce_accept_refusals(result)") < body.index(
            "self._settle_twins(result)"
        ), "the accept-stage line now travels after the twin settle, so a released copy is logged first"
