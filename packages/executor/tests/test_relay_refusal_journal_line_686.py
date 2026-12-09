# Copyright (c) 2026 Tabith LLC.
# Use as governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#686: the refusal sentence must reach the OPERATOR'S STREAM, formatted by the shipped chain.

The existing journal cells (``test_relay_revocation_gate_586``, ``test_relay_peer_revocation_597``,
``test_relay_503_notice_697``) assert on ``caplog`` records — ``r.getMessage()``, a capture that sits
BEFORE the handler chain. A formatter that drops, swallows, or mangles the record (the ticket's
candidate-1 class: redaction raising or swallowing on the shipped reason shape) leaves every one of
those cells green while the operator's ``journalctl -u venya-executor`` reads silence at the very
seconds the door was firing. That is the blind spot #686 was filed for, and nothing guarded its
OUTCOME.

This file guards the outcome instead: the refusal is driven through the SHIPPED accept path
(``_RelayHTTPServer.get_request``, real reason constants, real serial matching) and the record is
read back as it reaches a STREAM — formatted by the daemon's own chain, ``basicConfig``'s handler
carrying ``RedactingFormatter`` (``daemon.py``'s logging setup, ``packages/executor/src/executor/daemon.py``
in ``main()``, the two statements that set the level and swap the formatter). The reason exercised
is the shipped shape — sigil and ticket ref and the delivery suffix as rendered — never a sanitized
stub, because the redaction class is exactly what this cell must catch.

Paired with its reject: an ADMITTED peer produces no refusal line in the stream and no audit call
(no spam on the happy path, no false record).

The ruled boundaries this file does not cross (issue #686 §4): no control change — refusal
semantics, the zero-byte outcome, the registry membership check, the CN allowlist order, and the
``reject_revoked=False`` heartbeat channel are untouched; no CRL fetch, no ``VERIFY_CRL`` knob, no
handshake-staleness arm (that absence is a ruled rejection, POST-BETA PB-586). The physical cell —
revoked leaf at :8443 on a served guest, journal line AND ``relay_refused`` audit row — is
AC7's, left for the served-guest session; this file is the tree-side half.
"""

from __future__ import annotations

import io
import logging
import socket
from types import SimpleNamespace

import pytest

from core.utils.sensitive_log import RedactingFormatter
from executor.relay_listener import (
    REFUSE_NO_ANSWER,
    REFUSE_PEER_EXECUTOR_REVOKED,
    REFUSE_PEER_REVOKED,
    _RelayHTTPServer,
)

# The daemon's exact format string — daemon.py's basicConfig call and its formatter swap carry it.
DAEMON_FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"
RELAY_LOGGER = "venya.executor.relay"

# Certificate serials are public identifiers (the 597 file's reasoning, same spellings): low
# entropy and obviously fake, and the pair still meets through ``serial_match_key`` — the exact
# spelling ``ssl.getpeercert()`` yields against the exact spelling the registry stores.
PEER_SERIAL_UPPER = "ABCD"
PEER_SERIAL_CANON = "000000000000abcd"
EXECUTOR_SERIAL_UPPER = "1234"
EXECUTOR_SERIAL_CANON = "0000000000001234"

PEER_HOST = "203.0.113.183"
PEER_PORT = 51462


# -----------------------------------------------------------------------------------------
# The harness: the daemon's chain on a captured stream, the shipped accept path on fakes
# -----------------------------------------------------------------------------------------


def _daemon_chain(buf: io.StringIO):
    """The daemon's logging setup in its shipped shape, on a captured stream.

    ``daemon.py``'s ``main()`` does two things to the root logger before the listener starts:
    ``basicConfig`` at the resolved level (INFO is ``LOG_LEVEL_DEFAULT``), then ``RedactingFormatter``
    set on every root handler. Same handler class, same formatter, same level, same format — only
    the stream differs, so the record read back here is the record the unit's journal would carry.
    Returns a restore callable; the fixture calls it in ``finally`` so no cell leaks root-logger
    state into its neighbours.
    """
    saved_handlers = logging.root.handlers[:]
    saved_level = logging.root.level
    logging.root.handlers = []
    logging.root.setLevel(logging.INFO)
    handler = logging.StreamHandler(buf)
    handler.setFormatter(RedactingFormatter(DAEMON_FORMAT))
    logging.root.addHandler(handler)

    def restore() -> None:
        logging.root.handlers = saved_handlers
        logging.root.setLevel(saved_level)

    return restore


class _FakeTLS:
    """The established connection's surface ``get_request`` actually touches."""

    def __init__(self, serial: str | None, sendall_raises: bool = False) -> None:
        self._serial = serial
        self._sendall_raises = sendall_raises
        self.sent: list[bytes] = []

    def getpeercert(self):
        return {} if self._serial is None else {"serialNumber": self._serial}

    def settimeout(self, seconds: float) -> None:
        pass

    def sendall(self, data: bytes) -> int:
        if self._sendall_raises:
            raise OSError("peer went away mid-notice")
        self.sent.append(data)
        return len(data)

    def shutdown(self, how: int) -> None:
        pass

    def close(self) -> None:
        pass


class _FakeContext:
    def __init__(self, tls: _FakeTLS) -> None:
        self._tls = tls

    def wrap_socket(self, conn, server_side: bool = True):
        return self._tls


class _FakeListener:
    def __init__(self, addr: tuple[str, int]) -> None:
        self._addr = addr

    def accept(self):
        return object(), self._addr


def _answered_state(relay_serials=(), executor_serials=()) -> SimpleNamespace:
    """A state that has answered the revocation question and named no one dead by default —
    the shape that lets the SELF gate admit so the PEER arms are the ones under test."""
    return SimpleNamespace(
        revoked=False,
        revocation_answered=True,
        revocation_fault_reason=None,
        revoked_relay_serials=frozenset(relay_serials),
        revoked_executor_serials=frozenset(executor_serials),
        executor_id="this-executor",  # a role word, not a fleet hostname — the tree scan owns that class
    )


def _drive(tls: _FakeTLS, state, recorder) -> None:
    """Run ONE connection through the shipped accept path. Returns nothing; the caller reads
    the stream, the recorder, and (for the admit half) the return value of ``get_request``."""
    server = object.__new__(_RelayHTTPServer)
    server.socket = _FakeListener((PEER_HOST, PEER_PORT))
    server.relay_ssl_context = _FakeContext(tls)
    server.revocation_state = state
    server.refusal_recorder = recorder
    server.get_request()


def _recorder() -> tuple[list[tuple], object]:
    """An audit-sink stand-in: returns the call list and the callable ``get_request`` invokes."""
    calls: list[tuple] = []

    def record(reason: str, host: str, port: int) -> None:
        calls.append((reason, host, port))

    return calls, record


# -----------------------------------------------------------------------------------------
# The refusals: the record must survive the chain, verbatim, on both surfaces
# -----------------------------------------------------------------------------------------


class TestTheRefusalRecordSurvivesTheShippedChain:
    def test_the_revoked_peer_refusal_reaches_the_stream_and_the_audit_call(self) -> None:
        """#597 class — the ticket's own subject. The stream line carries the reason VERBATIM,
        sigil and ticket ref included, and the audit call fires beside it (AC2: both surfaces)."""
        buf = io.StringIO()
        restore = _daemon_chain(buf)
        calls, recorder = _recorder()
        try:
            with pytest.raises(ConnectionRefusedError):
                _drive(
                    _FakeTLS(PEER_SERIAL_UPPER),
                    _answered_state(relay_serials=[PEER_SERIAL_CANON]),
                    recorder,
                )
        finally:
            restore()
        out = buf.getvalue()
        assert REFUSE_PEER_REVOKED in out, f"the shipped reason shape did not survive the chain: {out!r}"
        assert f"Relay :8443 refused a new connection from {PEER_HOST}:{PEER_PORT}" in out, out
        assert f"WARNING {RELAY_LOGGER}:" in out, out
        assert calls == [(REFUSE_PEER_REVOKED, PEER_HOST, PEER_PORT)], calls

    def test_the_revoked_executor_serial_refusal_reaches_the_stream(self) -> None:
        """#586 Gap A class — the second peer population, same wrapper, same duty."""
        buf = io.StringIO()
        restore = _daemon_chain(buf)
        calls, recorder = _recorder()
        try:
            with pytest.raises(ConnectionRefusedError):
                _drive(
                    _FakeTLS(EXECUTOR_SERIAL_UPPER),
                    _answered_state(executor_serials=[EXECUTOR_SERIAL_CANON]),
                    recorder,
                )
        finally:
            restore()
        out = buf.getvalue()
        assert REFUSE_PEER_EXECUTOR_REVOKED in out, f"the shipped reason shape did not survive the chain: {out!r}"
        assert calls == [(REFUSE_PEER_EXECUTOR_REVOKED, PEER_HOST, PEER_PORT)], calls

    def test_the_fault_refusal_reaches_the_stream_with_the_delivery_suffix_as_rendered(self) -> None:
        """The #697 class, both renderings of the suffix: delivered (no suffix) and not delivered
        (the suffix the shipped line appends). The self gate names this one — an unanswered boot."""
        for sendall_raises, expected_suffix in [(False, ""), (True, " (notice not delivered)")]:
            buf = io.StringIO()
            restore = _daemon_chain(buf)
            calls, recorder = _recorder()
            try:
                state = _answered_state()
                state.revocation_answered = False  # the self gate: no answer this boot
                with pytest.raises(ConnectionRefusedError):
                    _drive(_FakeTLS(PEER_SERIAL_UPPER, sendall_raises=sendall_raises), state, recorder)
            finally:
                restore()
            out = buf.getvalue()
            assert REFUSE_NO_ANSWER in out, f"the shipped reason shape did not survive the chain: {out!r}"
            assert f"{REFUSE_NO_ANSWER}{expected_suffix}" in out, out


# -----------------------------------------------------------------------------------------
# The paired negative: the happy path speaks nothing
# -----------------------------------------------------------------------------------------


class TestTheAdmittedPeerSpeaksNothing:
    def test_an_admitted_peer_produces_no_refusal_line_and_no_audit_call(self) -> None:
        """The reject half of AC2 — no spam on the happy path, no false record. The serial the
        registry does NOT name walks through the same chain and comes out admitted."""
        buf = io.StringIO()
        restore = _daemon_chain(buf)
        calls, recorder = _recorder()
        tls = _FakeTLS(PEER_SERIAL_UPPER)
        try:
            conn, addr = _drive_ret(tls, _answered_state(relay_serials=["000000000000ffff"]), recorder)
        finally:
            restore()
        assert conn is tls
        assert addr == (PEER_HOST, PEER_PORT)
        assert "refused" not in buf.getvalue(), buf.getvalue()
        assert calls == [], calls


def _drive_ret(tls: _FakeTLS, state, recorder):
    """The admit half of ``_drive``: ``get_request`` RETURNS the connection instead of raising."""
    server = object.__new__(_RelayHTTPServer)
    server.socket = _FakeListener((PEER_HOST, PEER_PORT))
    server.relay_ssl_context = _FakeContext(tls)
    server.revocation_state = state
    server.refusal_recorder = recorder
    return server.get_request()