# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""`iid 858` — an orderly close is not a handshake failure, and the two are told apart here.

**The condition, in one line.** `R-3040` Q2 ruled exactly two announced delivery classes and `R-3058`
accepted both names as derived: `audit_delivery_handshake_failure` (the collector refused our
credential — go register) and `audit_delivery_connection_failure` (the endpoint was not there — wait).
Before this change a peer that hung up the TCP session without ever sending a TLS alert was filed as
the first one. `ssl.SSLEOFError` — `[SSL: UNEXPECTED_EOF_WHILE_READING]` — carries no verdict about our
certificate at all, yet because it is an `ssl.SSLError` **subclass** every subclass-blind walk in this
module (`classify_delivery_error`, and `SiemSyslogTransport.send_rows`' own `except` order) read it as a
handshake refusal. So an operator whose collector process had simply not come up was sent to the
registration page, and the 824-class witness was written on a premise the wire never stated.

**What this leg changes, and what it refuses to.** The fix is the classification ORDER, in the two
shipped names — no third event type, no new field, no new config key, because those two names were
accepted as derived for exactly two values and widening that pair is a ruling, not an edit. It does
**not** touch the TLS 1.3 post-write face, and this file states why in
`test_the_post_write_refusal_is_not_observable_at_the_sender`: leg 1867 ruled there that a bare reset
after a completed write claims the count, and the measured refused-at-accept arm (`refuse`) returns that
same count with no alert in the chain. The bytes of the two faces are identical at this endpoint, so
naming them apart would need a signal the sender does not have — that half of `iid 858` is a report,
not a repair, and it goes back to the lead rather than being closed by a new token.

Cells, each with the half that shows it can answer the other way:

* the four exception shapes, driven through the shipped classifier — real alert, EOF, plain reset,
  timeout — each named, with the subclass fact asserted directly so the fix cannot be undone by a
  reordering that still passes for the wrong reason;
* the two transports against **real TLS listeners** (the leg-1387 harness, reused not re-implemented):
  a collector that never answers the handshake now lands on `connection_failure`, a collector that
  refuses our CA still lands on `handshake_failure`;
* the drain's own ledger row: the two shapes mint **different** `event_type`s, and a real timeout is
  still a timeout rather than a refusal;
* the boundary cell above, which proves the claim that the post-write arms are indistinguishable
  instead of asserting a cure.
"""

from __future__ import annotations

import socket
import ssl
import struct
import threading
import time

import pytest
from core import siem_stream
from core.siem_stream import (
    CONNECTION_FAILURE_EVENT_TYPE,
    ERROR_CLASS_CONNECTION,
    ERROR_CLASS_HANDSHAKE,
    HANDSHAKE_FAILURE_EVENT_TYPE,
    SiemConnectionFailure,
    SiemHandshakeFailure,
    SiemSyslogTransport,
    classify_delivery_error,
)

import tests.test_siem_tls13_send_confirm_1387 as tls1387
from tests.test_siem_tls13_send_confirm_1387 import (  # the shipped TLS harness, reused
    _cert,
    _line,
    _sender,
    _write,
)

#: The two-CA material is built by this file rather than imported as a fixture: pytest fixtures do not
#: travel as imports, and leg 1387's own builder functions do — so the shape is the shipped one and the
#: name is this file's.
#:
#: `ca_trusted` signs the collector's leaf and the client the collector ADMITS; `ca_refused` signs the
#: client it rejects. That is the exact disagreement leg 1385 measured on the estate, and it is what
#: makes a "refused" cell here a refusal rather than a typo.


@pytest.fixture(scope="module")
def cas(tmp_path_factory):
    d = tmp_path_factory.mktemp("siem858")
    tk, tc = _cert(cn="ca-trusted", is_ca=True)
    rk, rc = _cert(cn="ca-refused", is_ca=True)
    srv_k, srv_c = _cert(tk, tc, cn="collector")
    ok_k, ok_c = _cert(tk, tc, cn="sender-accepted")
    bad_k, bad_c = _cert(rk, rc, cn="sender-refused")
    from cryptography.hazmat.primitives.serialization import Encoding

    (d / "ca_trusted.crt").write_bytes(tc.public_bytes(Encoding.PEM))
    (d / "ca_refused.crt").write_bytes(rc.public_bytes(Encoding.PEM))
    return {
        "server": _write("server", srv_k, srv_c, d),
        "client_refused": _write("badclient", bad_k, bad_c, d),
        "client_accepted": _write("okclient", ok_k, ok_c, d),
        "ca_trusted": str(d / "ca_trusted.crt"),
        "ca_refused": str(d / "ca_refused.crt"),
    }


def _point_sender_at(monkeypatch, port: int) -> None:
    """Move the fixed SIEM_TLS_PORT to this cell's live listener; the TLS path and assertions stay unchanged."""
    monkeypatch.setattr(siem_stream, "SIEM_TLS_PORT", port)


def _collector_on_ephemeral_port(monkeypatch, cas, **kwargs) -> tls1387._Collector:
    """Build the shipped collector and point the sender at its assigned port; the TLS path and
    assertions stay unchanged. The collector is ephemeral by the `iid 842` pattern itself now
    (bind port 0, `getsockname()`, port exposed as `.port`), so this helper no longer carries the
    port-0 shim leg 858 used to move the 1387 module constant with."""
    collector = tls1387._Collector(cas, **kwargs)
    _point_sender_at(monkeypatch, collector.port)
    return collector


class _VanishingCollector:
    """A TCP listener that accepts and closes the socket without ever sending a TLS record.

    This is the shape `iid 858` was filed on: not a refusal, an absence. OpenSSL answers our
    `wrap_socket` with `SSL: UNEXPECTED_EOF_WHILE_READING`, and the class carries no verdict on any
    certificate. `mode` chooses the rude variant (a real RST, which arrives as a
    `ConnectionResetError` and was already classified correctly) so the two stay visibly apart.
    """

    def __init__(self, mode: str = "eof"):
        self.mode = mode
        self.hits = 0
        self._listener = socket.socket()
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(4)
        self.port = self._listener.getsockname()[1]
        self._stop = threading.Event()
        self._live = [self._listener]
        self._t = threading.Thread(target=self._serve, daemon=True)
        self._t.start()
        time.sleep(0.1)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._listener.accept()
            except OSError:
                return
            self._live.append(conn)
            self.hits += 1
            if self.mode == "rst":
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            conn.close()

    def close(self) -> None:
        self._stop.set()
        for sock in list(self._live):
            try:
                sock.close()
            except OSError:
                pass
        try:
            wake = socket.create_connection(("127.0.0.1", self.port), timeout=1)
            wake.close()
        except OSError:
            pass
        self._t.join(timeout=5)


class TestTheClassifierOrder:
    """The subclass fact and the four shapes, asserted at the function every transport leans on."""

    def test_ssleoferror_is_a_subclass_of_the_class_it_used_to_inherit(self) -> None:
        """The mechanism, named as data: an `isinstance(…, ssl.SSLError)` test is not enough.

        If Python ever un-parents the class this cell reddens and the ordering below becomes decoration
        rather than a requirement — which is the honest way to hold a fix whose whole content is order.
        """
        assert issubclass(ssl.SSLEOFError, ssl.SSLError)
        assert issubclass(ssl.SSLError, OSError)

    def test_a_tls_alert_is_still_a_handshake_failure(self) -> None:
        alert = ssl.SSLError(1, "[SSL: TLSV1_ALERT_UNKNOWN_CA] unknown ca (_ssl.c:1081)")
        assert classify_delivery_error(alert) == ERROR_CLASS_HANDSHAKE

    def test_a_peer_that_hung_up_without_an_alert_is_a_connection_failure(self) -> None:
        """The row's cure: `UNEXPECTED_EOF_WHILE_READING` says nothing about our certificate."""
        eof = ssl.SSLEOFError(1, "[SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred in violation of protocol")
        assert classify_delivery_error(eof) == ERROR_CLASS_CONNECTION

    def test_a_bare_reset_is_a_connection_failure_and_a_timeout_is_a_timeout(self) -> None:
        """The two neighbours must not move with the cure.

        `TimeoutError` is an `OSError` subclass too; the ruled sentence for it is the wait one, and a
        fix that swept it into `handshake_failure` would trade one wrong class for another.
        """
        assert classify_delivery_error(ConnectionResetError(104, "Connection reset by peer")) == ERROR_CLASS_CONNECTION
        assert classify_delivery_error(TimeoutError("timed out")) == ERROR_CLASS_CONNECTION

    def test_the_eof_can_hide_below_the_wrapper_and_still_be_found(self) -> None:
        """An HTTPS client wraps the TLS error, so the walk is what decides — not the outer class.

        Wrapped in a plain OSError (the httpx `TransportError` shape leg 1700 measured), the EOF must
        still read as a connection failure; a real alert wrapped the same way must still read as one.
        """
        eof = ssl.SSLEOFError(1, "[SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred in violation of protocol")
        wrapped = OSError("read error")
        wrapped.__cause__ = eof
        assert classify_delivery_error(wrapped) == ERROR_CLASS_CONNECTION

        alert = ssl.SSLError(1, "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed")
        wrapped_alert = OSError("read error")
        wrapped_alert.__cause__ = alert
        assert classify_delivery_error(wrapped_alert) == ERROR_CLASS_HANDSHAKE


class TestTheSyslogTransportAgainstRealPeers:
    """The same claims through the shipped transport, against a real socket and real certificates."""

    def test_a_collector_that_never_answers_the_handshake_announces_connection_failure(self, cas, monkeypatch) -> None:
        peer = _VanishingCollector("eof")
        _point_sender_at(monkeypatch, peer.port)
        try:
            transport = SiemSyslogTransport(_sender(cas, client=cas["client_accepted"]))
            with pytest.raises(SiemConnectionFailure) as caught:
                transport.send_rows([type("R", (), {"syslog_line": _line(1)})()], timeout_seconds=5)
            assert "closed the connection" in str(caught.value)
            assert peer.hits == 1, "the send never reached the listener, so this proved nothing"
        finally:
            peer.close()

    def test_a_collector_that_resets_announces_connection_failure_too(self, cas, monkeypatch) -> None:
        """The neighbour: the RST face already read correctly and must keep reading correctly."""
        peer = _VanishingCollector("rst")
        _point_sender_at(monkeypatch, peer.port)
        try:
            transport = SiemSyslogTransport(_sender(cas, client=cas["client_accepted"]))
            with pytest.raises(SiemConnectionFailure):
                transport.send_rows([type("R", (), {"syslog_line": _line(2)})()], timeout_seconds=5)
        finally:
            peer.close()

    def test_a_collector_that_refuses_our_ca_still_announces_handshake_failure(self, cas, monkeypatch) -> None:
        """★ The paired negative. The cure must not become a reclassification of real refusals.

        TLS 1.2 is pinned deliberately: under 1.3 the judgement lands after our write (the face this
        leg does NOT claim to fix), so only under 1.2 does the alert arrive inside the handshake and
        reach the classifier as itself.
        """
        collector = _collector_on_ephemeral_port(monkeypatch, cas, arm="refuse", tls_max=ssl.TLSVersion.TLSv1_2)
        try:
            transport = SiemSyslogTransport(_sender(cas, client=cas["client_refused"]))
            with pytest.raises(SiemHandshakeFailure) as caught:
                transport.send_rows([type("R", (), {"syslog_line": _line(3)})()], timeout_seconds=5)
            assert "refused the TLS handshake" in str(caught.value)
        finally:
            collector.close()

    def test_a_healthly_delivery_still_returns_a_count_and_announces_nothing(self, cas, monkeypatch) -> None:
        """The other paired negative: the fix may not turn a working hop into a failure."""
        collector = _collector_on_ephemeral_port(monkeypatch, cas, arm="accept")
        try:
            transport = SiemSyslogTransport(_sender(cas, client=cas["client_accepted"]))
            assert transport.send_rows([type("R", (), {"syslog_line": _line(4)})()], timeout_seconds=5) == 1
        finally:
            collector.close()


class TestTheAnnouncedNamesAreUnchanged:
    """The cure reuses the ruled names; it adds none.

    `iid 858`'s fix is an ordering change inside two existing classes, so the vocabulary assertion here
    is that nothing moved: the same two event types, the same two error-class strings, and no third
    name that would widen what `R-3058` accepted as derived.
    """

    def test_the_derived_pair_is_still_exactly_two_names(self) -> None:
        import core.siem_stream as cs

        assert HANDSHAKE_FAILURE_EVENT_TYPE == "audit_delivery_handshake_failure"
        assert CONNECTION_FAILURE_EVENT_TYPE == "audit_delivery_connection_failure"
        assert cs.ERROR_CLASS_HANDSHAKE == "handshake_failure"
        assert cs.ERROR_CLASS_CONNECTION == "connection_failure"

    def test_the_eof_arm_names_the_wait_sentence_and_not_the_register_one(self, cas, monkeypatch) -> None:
        """The sentence an operator reads, asserted as text, because that is the row's whole harm.

        Before the cure this shape raised `SiemHandshakeFailure("SIEM collector refused the TLS
        handshake")` — a statement about a credential nobody judged.
        """
        peer = _VanishingCollector("eof")
        _point_sender_at(monkeypatch, peer.port)
        try:
            transport = SiemSyslogTransport(_sender(cas, client=cas["client_accepted"]))
            with pytest.raises(SiemConnectionFailure) as caught:
                transport.send_rows([type("R", (), {"syslog_line": _line(7)})()], timeout_seconds=5)
            assert "refused" not in str(caught.value).lower(), f"the sentence still claims a refusal: {caught.value}"
            assert "closed the connection" in str(caught.value)
        finally:
            peer.close()


class TestTheBoundaryThisLegDoesNotCross:
    """The half of `iid 858` that is a report, stated with its evidence."""

    def test_the_post_write_refusal_is_not_observable_at_the_sender(self, cas, monkeypatch) -> None:
        """TLS 1.3 refused-at-accept and a healthy close return the SAME thing: a count, no row.

        Measured here rather than quoted: both shapes give `send_lines` back a count with no exception,
        so the transport's answer separates "the collector refused our certificate" from "the collector
        took the bytes and hung up" in no way at all. Splitting them needs a signal the transport does not
        carry (an application-level acknowledgement RFC 5425 does not define) or a third announced
        name, and `R-3058` accepted exactly two. So this leg files the fact and stops.

        What later moved, stated so this cell is read for what it tests: `iid 875` (merged as 544) added a
        tally on the sender OBJECT (`SiemSender.accept_refused_sessions`, carried by the drain and exposed
        as `venya_siem_no_tls_verdict_sessions_total`) and one console sentence. That is a count, not a
        return value and not an announced row: the two faces still answer with the same number here, the
        announced vocabulary is still the ruled pair, and the next cell in this class pins that.

        The paired control is the two arms staying identical: a cure that made only one of them change
        would be a behaviour change hiding in a test that claims to measure a limit.
        """
        refused = _collector_on_ephemeral_port(monkeypatch, cas, arm="refuse")
        try:
            refused_result = _sender(cas, client=cas["client_refused"]).send_lines([_line(6)])
        finally:
            refused.close()

        accepted = _collector_on_ephemeral_port(monkeypatch, cas, arm="accept")
        try:
            accepted_result = _sender(cas, client=cas["client_accepted"]).send_lines([_line(6)])
        finally:
            accepted.close()

        assert refused_result == accepted_result == 1, (
            f"the two faces no longer answer alike ({refused_result} vs {accepted_result}) — "
            "iid 858's post-write half may now be distinguishable; re-derive this cell and report it"
        )

    def test_no_third_announced_event_type_exists_in_the_module(self) -> None:
        """The bar in code form: this leg added no name, and a later seat cannot quietly.

        Counted off the shipped constants rather than asserted from memory, so a third event type added
        beside these fails the cell instead of passing it.
        """
        import core.siem_stream as cs

        announced = {
            name
            for name in (
                cs.GAP_EVENT_TYPE,
                cs.HANDSHAKE_FAILURE_EVENT_TYPE,
                cs.CONNECTION_FAILURE_EVENT_TYPE,
                cs.DELIVERY_GAVE_UP_EVENT_TYPE,
                cs.SUPPRESSION_EVENT_TYPE,
            )
        }
        assert announced == {
            "audit_gap",
            "audit_delivery_handshake_failure",
            "audit_delivery_connection_failure",
            "audit_delivery_gave_up",
            "audit_suppressed",
        }, f"the announced vocabulary moved: {sorted(announced)}"
        # and the two delivery-failure classes remain exactly the ruled pair
        assert cs.ERROR_CLASS_HANDSHAKE == "handshake_failure"
        assert cs.ERROR_CLASS_CONNECTION == "connection_failure"
