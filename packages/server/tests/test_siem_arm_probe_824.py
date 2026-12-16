# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Leg 1950 — the boot line about an armed SIEM stream has to be believed (#824).

The measured defect (`448` §3a, estate face `7c2c3858`): a core printed `SIEM stream armed: syslog to
collector venya-collector-1` against a collector it could not reach for 178 s, and nothing else was said
— no journal notice, no collector arrival, no lapse row. The mechanism is that the drain never dials a
destination until a row is offered, so an armed stream on a dead road **never tried, never failed, and
never lapsed**. The predicate that read the other way: after the route was re-added, the same drive
produced four collector arrivals. Road fine, collector fine, notice missing.

This suite grades `siem_stream_runtime.announce_arm`, which asks each armed destination one bounded TCP
connect at arm time and prints what it heard. Claims, each with the negative that could have failed it
(root §2):

* **A — the healthy face is untouched.** All destinations answer → the shipped armed line, unchanged, and
  no warning. A repair that made noise on a healthy boot would be a regression wearing a fix.
* **B — a dead road says so.** Refused, and separately stalled: a WARNING naming the destination, the
  address, and the word "unreachable", and NO bare armed line. Boot is not blocked, rows keep buffering.
* **C — the bound is the bound.** One stalled destination costs the measured boot delta and nothing more,
  and the shipped constant is what the caller gets when it asks (a bound no test reads is a bound that
  can drift out of the file unnoticed).
* **D — mixed destinations get per-destination lines.** A healthy arm is never described by its
  neighbour's failure, and a down arm is never carried by its neighbour's success.
* **E — one probe, and nothing else.** Exactly one connect per destination (no retry loop), no timer, no
  task, no state mutation: the drain's attempt counters and the emitter's counters are the same numbers
  after the announcement as before it. `R-3040` cl.4's live-settings property and `#1852`'s feed
  exclusion are both untouched here, because this leg ships a journal line, not a health check.
* **F — the address is the transport's.** `dial_target` is the pair `send_lines` actually connects to,
  read off a scripted connect rather than asserted from the same literal twice. A probe pointed at a
  door the sender does not use would be a fresh lie, not a repair.
* **G — no credential in the line.** A URL carrying userinfo and a token path yields host and port only.

Wiring is pinned in the shape the house already uses (`test_siem_stream_runtime_1852.py:228`,
`test_core_relay_registry_597.py:312`): the announcement sits inside the armed guard, after the feed and
before the task, and an unarmed core never reaches it.

Nothing here dials a real collector. Every peer is a local listener on `127.0.0.1`: open, closed, or
stalled with its accept queue full.
"""

from __future__ import annotations

import contextlib
import inspect
import logging
import socket
import ssl
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from core.siem_stream import (
    SIEM_TLS_PORT,
    SiemSender,
    SiemSenderIdentity,
    SiemStreamConfig,
    SiemWebhookTransport,
)
from server import app as app_module
from server import siem_stream_runtime as RT

REPO = Path(__file__).resolve().parents[3]

#: Small, so the stalled cell costs a fraction of a second. The shipped bound is graded separately in
#: `test_the_shipped_bound_is_the_one_a_caller_gets_by_asking` — the point of that pair is that a test
#: which only ever passes its own number never reads the number that ships.
PROBE_BOUND = 0.5


# -------------------------------------------------------------------------------------------
# scaffolding
# -------------------------------------------------------------------------------------------


def _ca(tmp_path):
    """A CA path that EXISTS, because `SiemStreamConfig` refuses one that does not (`R-2941`).

    Nothing in this file completes a TLS handshake, so the file is never read for trust.
    """
    ca = tmp_path / "relay-ca.pem"
    ca.write_text("-----BEGIN CERTIFICATE-----\nnot-a-trust-anchor\n-----END CERTIFICATE-----\n")
    return str(ca)


def _config(tmp_path, **over):
    return SiemStreamConfig(collector_host="127.0.0.1", ca_cert_path=_ca(tmp_path), **over)


def _armed(tmp_path, **over):
    stream = RT.build_siem_stream(_config(tmp_path, **over))
    assert stream is not None, "the armed face built nothing"
    return stream


def _fixture_mint():
    """The deployment's sender-issuing mint, stood in for: fake halves and a far-future bound.
    The cell wires the TLS face itself, so these bytes are never presented to a real handshake —
    what the fixture proves is the ATTACHMENT, the same door `build_siem_stream` uses at the seam
    the `iid 842` fail-closed raise names."""
    # Plain bytes, deliberately NOT PEM-armored: the detector's private-key shape is a
    # false trip here, and nothing parses these halves — the cells hand the TLS face their
    # own wire, so `load_into`/`current()` are never reached (the helper docstrings say so).
    return (
        b"fixture-sender-cert-bytes-not-a-real-leaf",
        b"fixture-sender-key-bytes-not-a-real-half",
        datetime.now(UTC) + timedelta(days=365),
    )


def _attached_config(tmp_path):
    """A config carrying an attached identity holder — the attachment the product's one
    construction site performs; a bare armed config refuses by design (`iid 842`)."""
    config = _config(tmp_path)
    config.attach_sender_identity(SiemSenderIdentity(_fixture_mint))
    return config


class _Open:
    """A destination that answers: bound, listening, never read.

    `listen` is held open for the cell and shut down on teardown, so the connect completes the way a
    real collector's does at the TCP layer.

    The bind is ephemeral, like `_Stalled`'s: a fixed port in a test file is one a peer run can hold
    first, and the claim here is a destination that answers rather than the number it answers on. A
    cell holding one as the syslog peer moves `core.siem_stream.SIEM_TLS_PORT` to `port` — the `iid
    842` pattern, the port being a constant and not a knob (`R-2941`). The production port is graded
    unpatched by `test_the_syslog_probe_dials_the_pair_send_lines_connects_to`.
    """

    def __init__(self):
        self._listener = socket.socket()
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(16)
        self.port = self._listener.getsockname()[1]

    def close(self):
        self._listener.close()


class _Stalled:
    """A destination that accepts nothing: listening with a full accept queue and no `accept` caller.

    Measured on this host rather than assumed: three warm handshakes fill `listen(0)`'s queue and the
    next connect waits out its own timeout (0.4 s warm, 1.009 s observed at a 1.0 s bound). So the
    timeout road is graded against a real kernel, not against a monkeypatched exception.
    """

    def __init__(self):
        self._listener = socket.socket()
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(0)
        self.port = self._listener.getsockname()[1]
        self._warm = []
        while len(self._warm) < 3:
            peer = socket.socket()
            peer.settimeout(0.4)
            try:
                peer.connect(("127.0.0.1", self.port))
                self._warm.append(peer)
            except OSError:
                break
        self.stalled = len(self._warm) >= 1

    def close(self):
        for peer in self._warm:
            peer.close()
        self._listener.close()


def _closed_port():
    """A port that was bound and is not any more, so a connect gets `ECONNREFUSED`."""
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


def _messages(caplog, needle):
    return [r.getMessage() for r in caplog.records if needle in r.getMessage()]


# -------------------------------------------------------------------------------------------
# cell A — the healthy face prints the shipped line and nothing else
# -------------------------------------------------------------------------------------------


class TestReachableDestinationKeepsTheShippedLine:
    """The negative that keeps this repair from being noise: a good road must look exactly as it did."""

    def test_an_answered_destination_prints_the_existing_armed_line_unchanged(self, tmp_path, caplog, monkeypatch):
        up = _Open()
        monkeypatch.setattr("core.siem_stream.SIEM_TLS_PORT", up.port)
        try:
            stream = _armed(tmp_path)
            with caplog.at_level(logging.INFO, logger="venya.server"):
                RT.announce_arm(stream, "127.0.0.1")
        finally:
            up.close()

        armed = _messages(caplog, "SIEM stream armed: syslog to collector 127.0.0.1")
        assert len(armed) == 1, f"the shipped line did not survive the change: {armed!r}"
        # `SiemEmitter.__init__` holds `_selected` as a frozenset (siem_stream.py:618), so the order the
        # shipped line prints is the interpreter's hash order, not the config's: the same boot can say
        # "administrative,security" or "security,administrative". Graded as a set here, and reported as a
        # pre-existing instability this leg does not own and did not change.
        printed = armed[0].split("classes: ")[1].rstrip(")").split(",")
        assert set(printed) == {"administrative", "security"}, armed[0]
        assert [r.levelno for r in caplog.records] == [logging.INFO], "a healthy arm grew a warning: " + " | ".join(
            r.getMessage() for r in caplog.records
        )
        assert "unreachable" not in " ".join(r.getMessage() for r in caplog.records)

    def test_two_answered_destinations_are_still_one_line(self, tmp_path, caplog, monkeypatch):
        up = _Open()
        side = _Open()
        monkeypatch.setattr("core.siem_stream.SIEM_TLS_PORT", up.port)
        try:
            stream = _armed(tmp_path, webhook_url=f"https://127.0.0.1:{side.port}/ingest")
            with caplog.at_level(logging.INFO, logger="venya.server"):
                RT.announce_arm(stream, "127.0.0.1")
        finally:
            up.close()
            side.close()

        armed = _messages(caplog, "SIEM stream armed: syslog+webhook to collector")
        assert len(armed) == 1, armed
        assert len(caplog.records) == 1, [r.getMessage() for r in caplog.records]


# -------------------------------------------------------------------------------------------
# cell B — the defect: a road that does not answer must not be called armed and left alone
# -------------------------------------------------------------------------------------------


class TestUnreachableDestinationSaysSo:
    """§2's first two negatives: refused and stalled. Each is the shape the estate actually hit."""

    def test_a_refused_destination_names_itself_as_unreachable(self, tmp_path, caplog):
        closed = _closed_port()
        stream = _armed(tmp_path, webhook_url=f"https://127.0.0.1:{closed}/ingest")
        with caplog.at_level(logging.WARNING, logger="venya.server"):
            RT.announce_arm(stream, "127.0.0.1", timeout_seconds=PROBE_BOUND)

        text = " | ".join(r.getMessage() for r in caplog.records)
        assert len(_messages(caplog, "is armed and currently unreachable")) == 2, text
        for name in ("syslog", "webhook"):
            line = next(r for r in caplog.records if f"{name} to 127.0.0.1:" in r.getMessage())
            assert "unreachable" in line.getMessage(), line.getMessage()
            assert line.levelno == logging.WARNING, name
        assert not _messages(
            caplog, "SIEM stream armed: syslog+webhook to collector"
        ), f"a dead road still printed the bare armed line: {text!r}"

    def test_a_stalled_destination_is_reported_within_the_bound(self, tmp_path, caplog, monkeypatch):
        """The stalled road alone is down here: the syslog arm's own peer is held open, so the webhook
        line is the finding.

        Without the open syslog arm this cell would see two warnings and could not tell a stall from a
        refused port — the instrument has to isolate the one road it claims to measure.
        """
        up = _Open()
        monkeypatch.setattr("core.siem_stream.SIEM_TLS_PORT", up.port)
        stalled = _Stalled()
        assert stalled.stalled, "the accept queue did not fill; this instrument is not measuring a stall"
        stream = _armed(tmp_path, webhook_url=f"https://127.0.0.1:{stalled.port}/ingest")
        try:
            started = time.monotonic()
            with caplog.at_level(logging.WARNING, logger="venya.server"):
                RT.announce_arm(stream, "127.0.0.1", timeout_seconds=PROBE_BOUND)
            elapsed = time.monotonic() - started
        finally:
            stalled.close()
            up.close()

        warned = [r for r in caplog.records if r.levelno == logging.WARNING]
        assert len(warned) == 1, [r.getMessage() for r in caplog.records]
        assert "webhook" in warned[0].getMessage() and "timed out" in warned[0].getMessage(), warned[0].getMessage()
        assert elapsed < PROBE_BOUND + 1.0, f"a stalled destination cost {elapsed:.3f}s against a {PROBE_BOUND}s bound"

    def test_the_shipped_bound_is_the_one_a_caller_gets_by_asking(self):
        """The number ships, the boot path does not pass its own, and neither number is a guess.

        A bound that only tests ever set would let the real value drift to 30 s with the suite green.
        """
        assert RT.ARM_PROBE_TIMEOUT_SECONDS == 2.0, RT.ARM_PROBE_TIMEOUT_SECONDS
        assert (
            "timeout_seconds" not in inspect.getsource(app_module.lifespan).split("announce_arm(")[1].split("\n")[0]
        ), "the boot path is passing its own bound instead of the shipped one"

    def test_boot_is_not_blocked_and_rows_still_buffer_after_a_dead_road(self, tmp_path, caplog):
        """The two claims that make this a repair and not an outage: the core starts, nothing is lost."""
        closed = _closed_port()
        stream = _armed(tmp_path, webhook_url=f"https://127.0.0.1:{closed}/ingest")
        with caplog.at_level(logging.WARNING, logger="venya.server"):
            RT.announce_arm(stream, "127.0.0.1", timeout_seconds=PROBE_BOUND)  # must not raise

        row = {
            "id": 1,
            "event_type": "login_failed",
            "user_id": None,
            "fields": {},
            "timestamp": datetime.now(UTC),
        }
        stream.stage([row])
        assert stream.staged_rows() == 1, "a failed probe took the buffer with it"
        assert stream.emitter.dropped_total == 0, "the probe moved a counter it does not own"
        assert stream.overflow_total == 0, "the probe filled the buffer it was not asked to touch"

    def test_a_name_that_will_not_resolve_is_an_answer_and_not_an_exception(self, tmp_path, caplog):
        """`getaddrinfo` fails as an `OSError`; a probe that raised here would take the boot with it."""
        stream = RT.build_siem_stream(
            SiemStreamConfig(collector_host="no-such-host.invalid", ca_cert_path=_ca(tmp_path))
        )
        assert stream is not None
        with caplog.at_level(logging.WARNING, logger="venya.server"):
            RT.announce_arm(stream, "no-such-host.invalid", timeout_seconds=PROBE_BOUND)
        assert len(_messages(caplog, "is armed and currently unreachable")) == 1, [
            r.getMessage() for r in caplog.records
        ]


# -------------------------------------------------------------------------------------------
# cell D — the mixed set
# -------------------------------------------------------------------------------------------


class TestMixedDestinationsGetTheirOwnLines:
    def test_one_up_and_one_down_is_two_lines_and_no_crash(self, tmp_path, caplog, monkeypatch):
        up = _Open()  # the syslog arm's own road: an ephemeral peer this cell holds open
        monkeypatch.setattr("core.siem_stream.SIEM_TLS_PORT", up.port)
        try:
            closed = _closed_port()
            stream = _armed(tmp_path, webhook_url=f"https://127.0.0.1:{closed}/ingest")
            with caplog.at_level(logging.INFO, logger="venya.server"):
                RT.announce_arm(stream, "127.0.0.1", timeout_seconds=PROBE_BOUND)
        finally:
            up.close()

        heard = _messages(caplog, f"syslog to 127.0.0.1:{up.port}, which answered")
        down = _messages(caplog, "webhook to 127.0.0.1:")
        assert len(heard) == 1, f"the healthy arm lost its own sentence: {[r.getMessage() for r in caplog.records]!r}"
        assert len(down) == 1 and "unreachable" in down[0], down
        assert [r.levelno for r in caplog.records] == [logging.INFO, logging.WARNING], [
            (r.levelname, r.getMessage()) for r in caplog.records
        ]


# -------------------------------------------------------------------------------------------
# cell E — one probe, and nothing more than a probe
# -------------------------------------------------------------------------------------------


class TestTheProbeIsOneConnectAndNoMechanism:
    """No timer, no retry, no periodic task, no state: §1's boundary, checked by counting."""

    def test_exactly_one_connect_per_destination_and_no_retry(self, tmp_path, monkeypatch):
        calls: list[tuple] = []
        real = socket.create_connection

        def spy(address, *a, **k):
            calls.append(address)
            return real(address, *a, **dict(k, timeout=0.2))

        monkeypatch.setattr(RT.socket, "create_connection", spy)
        closed = _closed_port()
        stream = _armed(tmp_path, webhook_url=f"https://127.0.0.1:{closed}/ingest")
        RT.announce_arm(stream, "127.0.0.1", timeout_seconds=0.2)
        assert len(calls) == 2, f"the probe dialled {len(calls)} times for 2 destinations: {calls}"
        assert sorted(c[0] for c in calls) == ["127.0.0.1", "127.0.0.1"], calls
        assert sorted(c[1] for c in calls) == sorted([SIEM_TLS_PORT, closed]), calls

    def test_the_announcement_changes_no_drain_or_emitter_state(self, tmp_path, caplog):
        """The lapse arithmetic belongs to the drain. A probe that pre-set it would silence the real news."""
        closed = _closed_port()
        stream = _armed(tmp_path, webhook_url=f"https://127.0.0.1:{closed}/ingest")
        before = {n: (stream.drain.state(n).attempts, stream.drain.state(n).lapsed) for n in stream.destinations}
        with caplog.at_level(logging.WARNING, logger="venya.server"):
            RT.announce_arm(stream, "127.0.0.1", timeout_seconds=PROBE_BOUND)
        after = {n: (stream.drain.state(n).attempts, stream.drain.state(n).lapsed) for n in stream.destinations}
        assert before == after == {"syslog": (0, False), "webhook": (0, False)}, (before, after)
        assert stream.emitter.dropped_total == 0
        assert stream.overflow_total == 0

    def test_no_timer_and_no_task_and_no_new_env_key_are_added(self):
        """§1's off-limits list, read off the shipped surface rather than from this leg's intentions."""
        from core.siem_stream import SIEM_ENV_KEYS, SIEM_ENV_PREFIX
        from server.config import ServerConfig

        src = inspect.getsource(RT._arm_probe) + inspect.getsource(RT.announce_arm)
        for forbidden in ("create_task", "asyncio.sleep", "Timer", "while True", "os.environ", "getenv"):
            assert forbidden not in src, f"the probe grew mechanism it was not given: {forbidden}"
        assert not any(n.startswith("VENYA_SIEM_") for n in dir(ServerConfig)), "a new SIEM key appeared"
        assert (
            len(SIEM_ENV_KEYS) == 4 and SIEM_ENV_PREFIX == "VENYA_SIEM_"
        ), "the arm's settings block moved, and this leg did not own that"


# -------------------------------------------------------------------------------------------
# cell F — the address the probe asks is the address the send uses
# -------------------------------------------------------------------------------------------


class TestTheProbePointsAtTheRealDoor:
    def test_the_syslog_probe_dials_the_pair_send_lines_connects_to(self, tmp_path, monkeypatch):
        """Read the address off a scripted connect, so this is not the same literal written twice.

        One patch covers both readers: `core.siem_stream.socket` and the runtime seam's are the same
        module object, so a scripted `create_connection` sees the sender's dial and the probe's dial
        side by side.
        """
        seen: list[tuple] = []

        def spy(address, *a, **k):
            seen.append(address)
            raise ConnectionRefusedError("scripted")

        monkeypatch.setattr(RT.socket, "create_connection", spy)
        # `send_lines` builds the TLS context before it dials, and this file's CA is a placeholder that
        # cannot be loaded as a trust anchor, so that step is handed a real default context. The dial is
        # still the shipped one, which is the only thing this cell reads.
        monkeypatch.setattr(SiemStreamConfig, "build_tls_context", lambda self: ssl.create_default_context())
        stream = _armed(tmp_path)
        with pytest.raises(ConnectionRefusedError):
            SiemSender(_attached_config(tmp_path)).send_lines(["line"])
        RT._arm_probe(stream, timeout_seconds=PROBE_BOUND)

        assert len(seen) == 2, f"expected one dial from the sender and one from the probe: {seen}"
        assert seen[0] == seen[1] == stream.drain.dial_target("syslog"), seen
        assert seen[0] == ("127.0.0.1", SIEM_TLS_PORT), "the syslog arm no longer dials TLS 6514 (`R-2941`)"

    def test_the_webhook_target_is_the_urls_host_and_port_and_defaults_to_443(self, tmp_path):
        cfg = _config(tmp_path, webhook_url="https://siem.example.test/ingest")
        assert SiemWebhookTransport(cfg).dial_target == ("siem.example.test", 443)
        explicit = _config(tmp_path, webhook_url="https://siem.example.test:8443/ingest")
        assert SiemWebhookTransport(explicit).dial_target == ("siem.example.test", 8443)
        stream = RT.build_siem_stream(explicit)
        assert {n: stream.drain.dial_target(n) for n in stream.drain.destinations} == {
            "syslog": ("127.0.0.1", SIEM_TLS_PORT),
            "webhook": ("siem.example.test", 8443),
        }


# -------------------------------------------------------------------------------------------
# cell G — the line names a destination, not a credential
# -------------------------------------------------------------------------------------------


class TestTheLineCarriesNoSecret:
    def test_userinfo_and_a_path_never_reach_the_journal(self, tmp_path, caplog):
        """One marker string, placed where a real credential would sit, and asserted absent.

        A high-entropy fake would be flagged by the repo's own secret guard for no gain; the claim
        being graded is that the line carries host and port only, so any distinctive literal will do.
        """
        marker = "NOT-A-SECRET-MARKER"
        closed = _closed_port()
        stream = _armed(
            tmp_path,
            webhook_url=f"https://who:{marker}@127.0.0.1:{closed}/{marker}?ref={marker}",
        )
        with caplog.at_level(logging.WARNING, logger="venya.server"):
            RT.announce_arm(stream, "127.0.0.1", timeout_seconds=PROBE_BOUND)
        text = " | ".join(r.getMessage() for r in caplog.records)
        assert marker not in text, f"the boot line carried URL material out of the webhook config: {text!r}"
        assert "who:" not in text
        assert "?ref=" not in text
        assert f"127.0.0.1:{closed}" in text, "the line stopped naming where it pointed"
        assert "webhook" in text and "unreachable" in text, text


# -------------------------------------------------------------------------------------------
# cell H — the wiring is in the boot path
# -------------------------------------------------------------------------------------------


class TestTheAnnouncementIsOnTheBootPath:
    def test_lifespan_announces_inside_the_armed_guard_after_the_feed(self):
        body = inspect.getsource(app_module.lifespan)
        armed_at = body.index("if siem_stream is not None:")
        assert "announce_arm(" in body, "the arm is still announcing nothing"
        assert armed_at < body.index("announce_arm(") < body.index('name="siem-stream-drain"')
        assert body.index("install_siem_stream_feed(") < body.index(
            "announce_arm("
        ), "the announcement is not between the feed and the drain task"

    def test_an_unarmed_core_never_reaches_the_probe(self, tmp_path, monkeypatch):
        """The paired negative for A: no section means no connect, exactly as no section means no socket."""
        calls: list = []
        monkeypatch.setattr(RT.socket, "create_connection", lambda *a, **k: calls.append(a))
        monkeypatch.setattr(RT.socket, "gethostname", lambda: "core-a")
        from server.config import DatabaseConfig, ServerConfig

        config = ServerConfig(
            recovery_code_pepper="test-pepper-unused", db=DatabaseConfig(passphrase="test-passphrase-unused")
        )
        assert config.siem is None, "the shipped default stopped being absent"
        assert RT.build_siem_stream(config.siem) is None
        assert calls == [], f"an unarmed deployment dialled: {calls}"


# -------------------------------------------------------------------------------------------
# cell I — the boot block starts ONE drain task (`aaadd590` review F-1)
# -------------------------------------------------------------------------------------------


class _IdleBackend:
    """A backend that answers for a session and disposes; the boot steps around the arm are not the claim."""

    def get_session(self):
        raise AssertionError("this cell never drains a row; a session read here means the stub leaked")

    def dispose(self):
        pass


class _StubCA:
    """A CA manager that reports itself initialised; certificate issuance is not this cell's claim."""

    has_ca = True

    def __init__(self, *a, **k):
        pass

    def initialize(self):
        pass


async def _idle_drain(*_a, **_k):
    """Stand-in for `siem_stream_loop`: a coroutine that stays alive until cancelled.

    The claim graded is how many tasks the boot block starts under the name `siem-stream-drain`, so the
    cell needs the task to exist, not to work; the drain's own behaviour is graded by `#1852`'s suite.
    """
    import asyncio

    await asyncio.sleep(3600)


def _boot_task_names(monkeypatch, config):
    """Enter the real `lifespan` and hand back the names of the tasks it left running.

    The startup steps before the arm block (mTLS validation, DB init, role seed, disk encryption, core,
    KEK sentinel, FIDO2, the two CAs, the snapshot loop) are stubbed: they belong to other tickets, and
    this cell is about the one line that starts the drain. `install_siem_stream_feed` and `announce_arm`
    are NOT stubbed, so the arm block runs as shipped.
    """
    import asyncio
    import contextlib
    from types import SimpleNamespace

    from fastapi import FastAPI
    from server import app as A

    monkeypatch.setattr(A, "_validate_relay_mtls_config", lambda cfg: None)
    monkeypatch.setattr("server.dependencies.init_db", lambda db, db_url=None: _IdleBackend())
    monkeypatch.setattr("server.role_seed.ingest_seed_roles", lambda backend: [])
    monkeypatch.setattr("server.utils.disk_encryption.check_disk_encryption", lambda url=None: None)
    monkeypatch.setattr(A, "_init_core", lambda backend, passphrase: object())
    monkeypatch.setattr(A, "_verify_kek_sentinel", lambda backend: None)
    monkeypatch.setattr("server.fido2.manager.Fido2Manager", lambda **kw: object())
    monkeypatch.setattr("server.ca.CAManager", _StubCA)
    monkeypatch.setattr("server.ca.AdminCAManager", _StubCA)
    monkeypatch.setattr(
        A, "revocation_snapshot", SimpleNamespace(revocation_snapshot_loop=lambda f: asyncio.sleep(3600))
    )
    monkeypatch.setattr(A, "siem_stream_loop", _idle_drain)

    app = FastAPI()
    app.state.config = config

    async def _enter():
        async with contextlib.asynccontextmanager(A.lifespan)(app):
            return sorted(t.get_name() for t in asyncio.all_tasks())

    return asyncio.run(_enter())


class TestTheBootPathStartsOneDrainTask:
    """F-1 was invisible to this file because no cell ever reached the arm block; the review's own two
    misses (`app.py` outside the probe's source, and `str.index` matching the first hit) are closed here
    by counting live tasks rather than by reading text."""

    def test_an_armed_boot_starts_exactly_one_task_named_siem_stream_drain(self, tmp_path, monkeypatch):
        from core.siem_stream import SiemStreamConfig
        from server.config import DatabaseConfig, ServerConfig

        config = ServerConfig(
            recovery_code_pepper="test-pepper-unused",
            db=DatabaseConfig(passphrase="test-passphrase-unused"),
            siem=_config(tmp_path),
        )
        assert isinstance(config.siem, SiemStreamConfig)
        names = _boot_task_names(monkeypatch, config)

        assert names.count("siem-stream-drain") == 1, f"the boot block started {names}: {names}"

    def test_the_boot_block_holds_one_drain_line(self):
        """The text form of the same claim: a duplicated `create_task` is one line, and this reads it.

        `test_lifespan_announces_inside_the_armed_guard_after_the_feed` uses `str.index`, which finds the
        FIRST match and so cannot see a second copy; this counts them instead (`aaadd590` review F-1).
        """
        body = inspect.getsource(app_module.lifespan)
        assert body.count('name="siem-stream-drain"') == 1, "the boot block starts the drain more than once"

    def test_an_unarmed_boot_starts_no_drain_task(self, tmp_path, monkeypatch):
        """The paired negative: no section, no task, exactly as no section means no socket."""
        from server.config import DatabaseConfig, ServerConfig

        config = ServerConfig(
            recovery_code_pepper="test-pepper-unused", db=DatabaseConfig(passphrase="test-passphrase-unused")
        )
        assert config.siem is None, "the shipped default stopped being absent"
        names = _boot_task_names(monkeypatch, config)
        assert "siem-stream-drain" not in names, names


# -------------------------------------------------------------------------------------------
# cell J — a port the config cannot state is an answer, not a crash (review F-2)
# -------------------------------------------------------------------------------------------


class TestAnUnreadableAddressIsAnsweredNotRaised:
    """`urlsplit(...).port` raises `ValueError` for a port outside 0-65535, and that read happens on the
    transport, not in the socket. The probe's guard therefore covers the address read itself: one extra
    digit in a configured port must cost that destination's sentence and nothing else, never the boot."""

    def test_an_out_of_range_port_answers_rather_than_replacing_the_boot(self, tmp_path, caplog):
        stream = _armed(tmp_path, webhook_url="https://127.0.0.1:99999/ingest")
        with caplog.at_level(logging.WARNING, logger="venya.server"):
            RT.announce_arm(stream, "127.0.0.1", timeout_seconds=PROBE_BOUND)  # must not raise

        down = _messages(caplog, "is armed and currently unreachable")
        assert len(down) >= 1, [r.getMessage() for r in caplog.records]
        webhook = next(r for r in caplog.records if "webhook to" in r.getMessage())
        assert "ValueError" in webhook.getMessage(), webhook.getMessage()
        assert "99999" not in webhook.getMessage(), "the line echoed URL material it was not given"

    def test_one_unreadable_destination_does_not_silence_its_neighbour(self, tmp_path, monkeypatch):
        """The reason the pair is bound INSIDE the guard: a bad webhook port must not skip the syslog dial."""
        dials: list[tuple] = []
        real = socket.create_connection

        def spy(address, *a, **k):
            dials.append(address)
            return real(address, *a, **dict(k, timeout=0.2))

        monkeypatch.setattr(RT.socket, "create_connection", spy)
        stream = _armed(tmp_path, webhook_url="https://127.0.0.1:99999/ingest")
        answers = RT._arm_probe(stream, timeout_seconds=0.2)

        assert sorted(dials) == [("127.0.0.1", SIEM_TLS_PORT)], dials
        assert answers["syslog"][1] is None or "OSError" not in answers["syslog"][1].split(":")[0], answers
        assert set(answers) == {"syslog", "webhook"}, answers
        assert answers["webhook"][1].startswith("ValueError"), answers["webhook"]

    def test_the_largest_valid_port_and_a_bare_host_are_still_oserror_roads(self, tmp_path):
        """The negative that keeps the new guard from becoming a catch-all: valid ports still dial, and
        what they raise is the kernel's `OSError`, not the config's `ValueError`."""
        for url, expect in (
            ("https://127.0.0.1:65535/ingest", "ConnectionRefusedError"),
            ("https://no-such-host.invalid/ingest", "gaierror"),
        ):
            answers = RT._arm_probe(_armed(tmp_path, webhook_url=url), timeout_seconds=0.2)
            assert answers["webhook"][1].startswith(expect), (url, answers["webhook"])


# -------------------------------------------------------------------------------------------
# cell K — a named port 0 is dialled as 0, never as 443 (review F-3)
# -------------------------------------------------------------------------------------------


class TestAPortOfZeroIsNotRewritten:
    def test_port_zero_is_the_dial_target_and_defaults_apply_only_when_absent(self, tmp_path):
        zero = SiemWebhookTransport(_config(tmp_path, webhook_url="https://127.0.0.1:0/ingest"))
        assert zero.dial_target == ("127.0.0.1", 0), zero.dial_target
        absent = SiemWebhookTransport(_config(tmp_path, webhook_url="https://127.0.0.1/ingest"))
        assert absent.dial_target == ("127.0.0.1", 443), absent.dial_target

    def test_the_probe_asks_the_destination_a_zero_port_named_and_not_443(self, tmp_path, monkeypatch):
        """Row 3 of the review's table: dialing 443 for a `:0` config could print an all-clear over a
        destination every send to it refuses."""
        dials: list[tuple] = []

        def spy(address, *a, **k):
            dials.append(address)
            return contextlib.nullcontext()

        monkeypatch.setattr(RT.socket, "create_connection", spy)
        stream = _armed(tmp_path, webhook_url="https://127.0.0.1:0/ingest")
        answers = RT._arm_probe(stream, timeout_seconds=0.2)

        assert ("127.0.0.1", 0) in dials, dials
        assert ("127.0.0.1", 443) not in dials, dials
        assert answers["webhook"][0] == "127.0.0.1:0", answers["webhook"]
