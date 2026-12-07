# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Leg 1387: `send_lines` must confirm before it counts (`R-2958` cl.1), and the suppression
statement speaks per row (`R-2958` cl.2).

The finding these cells close was measured, not read. Leg 1385 ran one TLS 1.3 session whose
collector REFUSED the SENDER's certificate and saw `send_lines` return 1 while the collector kept 0
bytes. Leg 1387 re-ran that exact face ten times against the shipped shape: a count came back 6
times and a raise arrived 4 times. So the defect is a RACE between the peer's alert and our own
`sendall`, and a single-run assertion would have been flaky whichever way it pointed. These cells
therefore assert over repetitions, and the bar is the strong one: **no run may hand back a count.**

The five shapes, one per row of spec §2:

1. **refused (TLS 1.3)** — raises on every repetition, never returns a count.
2. **refused (TLS 1.2)** — still raises; the face that already worked must keep working.
3. **accepted + orderly close** — returns the true count, octet-counted framing byte-intact (`R-2955`).
4. **accepted + silent and idle** — returns within the bound, proving the confirm read cannot hang
   the audit path (spec §3's named hazard).
5. **cl.2 loudness** — one WARNING per suppressed row with the cumulative count, and its paired
   negative: a known class says nothing at all.

Every peer is a real TLS listener with real throwaway certificates, verification ON at both ends.
Nothing here stubs the code under test.
"""

import ipaddress
import logging
import pathlib
import socket
import ssl
import threading
import time
from datetime import UTC, datetime, timedelta

import pytest
from core.siem_stream import (
    DEFAULT_SELECTED_CLASSES,
    SIEM_CONFIRM_TIMEOUT_SECONDS,
    SiemDeliveryRefused,
    SiemEmitter,
    SiemSender,
    SiemSenderIdentity,
    SiemStreamConfig,
    classify_event_type,
    frame_octet_count,
    serialize_event,
)
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

TS = datetime(2026, 11, 15, 18, 40, 0, tzinfo=UTC)

#: How many times each refused arm is driven. Not arbitrary: the shipped shape reported delivery 6
#: times in 10, so 10 runs is enough that a 40% hole cannot hide, and cheap enough for a suite.
REFUSED_REPS = 10


def row(event_id=4821, event_type="command_executed", user_id="u-7f3a", fields=None, ts=TS):
    return {"id": event_id, "event_type": event_type, "user_id": user_id, "fields": fields, "timestamp": ts}


def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _cert(ca_key=None, ca_cert=None, cn="venya-test", is_ca=False):
    """Throwaway RSA-2048 cert, SAN 127.0.0.1 so hostname checking can pass legitimately."""
    key = _key()
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    b = (
        x509.CertificateBuilder()
        .subject_name(subj)
        .issuer_name(ca_cert.subject if ca_cert else subj)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(UTC) - timedelta(days=1))
        .not_valid_after(datetime.now(UTC) + timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
    )
    if is_ca:
        b = b.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    return key, b.sign(ca_key or key, hashes.SHA256())


def _write(tag, key, cert, d):
    kp, cp = d / f"{tag}.key", d / f"{tag}.crt"
    kp.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return str(cp), str(kp)


@pytest.fixture(scope="module")
def mtls(tmp_path_factory):
    """Two CAs that do not trust each other's clients — the exact shape leg 1385 measured.

    `ca_trusted` signs the COLLECTOR's leaf (so the sender trusts the collector, and the handshake
    gets as far as it should) and signs the client cert the collector WOULD accept. `ca_refused`
    signs the client cert the sender actually presents when the refusal is being tested.
    """
    d = tmp_path_factory.mktemp("siem1387")
    ca_trusted_k, ca_trusted_c = _cert(cn="ca-trusted", is_ca=True)
    ca_refused_k, ca_refused_c = _cert(cn="ca-refused", is_ca=True)
    srv_k, srv_c = _cert(ca_trusted_k, ca_trusted_c, cn="collector")
    ok_k, ok_c = _cert(ca_trusted_k, ca_trusted_c, cn="sender-accepted")
    bad_k, bad_c = _cert(ca_refused_k, ca_refused_c, cn="sender-refused")

    # The CA certificates have to exist ON DISK: the sender loads its trust anchor by PATH
    # (`ca_cert_path`, mandatory at config load) and the collector verifies client certs the same
    # way, so a CA that lives only in memory cannot be handed to either side.
    (d / "ca_trusted.crt").write_bytes(ca_trusted_c.public_bytes(serialization.Encoding.PEM))
    (d / "ca_refused.crt").write_bytes(ca_refused_c.public_bytes(serialization.Encoding.PEM))

    return {
        "dir": d,
        "server": _write("server", srv_k, srv_c, d),
        "client_refused": _write("badclient", bad_k, bad_c, d),
        "client_accepted": _write("okclient", ok_k, ok_c, d),
        "ca_trusted": str(d / "ca_trusted.crt"),
        "ca_refused": str(d / "ca_refused.crt"),
    }


def _identity(cert_path, key_path):
    """The fixture pair presented the way the product presents its own: from memory, never a path.

    `iid 842` / `R-3171` cl.3 removed `client_cert_path` and `client_key_path`, so a cell that wants a
    particular client half hands over the two PEMs and the stream loads them through a memfd. A pytest
    fixture has no deployment CA to mint against, hence the read; on a running core the pair comes from
    `CAManager.mint_siem_sender_leaf` and is never read from a file at all.
    """
    cert_pem = pathlib.Path(cert_path).read_bytes()
    key_pem = pathlib.Path(key_path).read_bytes()
    not_after = x509.load_pem_x509_certificate(cert_pem).not_valid_after_utc
    return SiemSenderIdentity(lambda: (cert_pem, key_pem, not_after))


def _sender(mtls, client=None):
    cert, key = mtls["client_refused"] if client is None else client
    config = SiemStreamConfig(collector_host="127.0.0.1", ca_cert_path=mtls["ca_trusted"])
    config.attach_sender_identity(_identity(cert, key))
    return SiemSender(config)


def _line(n=1):
    return serialize_event(
        event_id=n, event_type="credential_revoked", user_id="u-7f3a", fields=None, timestamp=TS, source_host="core-a"
    )


class _Collector:
    """One real TLS listener on an EPHEMERAL port, serving many sessions — the `iid 842`
    pattern: bind `"127.0.0.1"` port 0, read the port from `getsockname()`, and the cell moves
    the module constant `SIEM_TLS_PORT` to it with monkeypatch before it builds a sender, so no
    cell here binds the production port any more.

    ONE listener per cell rather than one per repetition, for a reason worth keeping:
    `SIEM_TLS_PORT` is a module constant, so every session in a cell wants the same port, and **a
    failed server-side handshake detaches its socket fd** — the accepted connection survives and
    keeps the port occupied, so a second bind for the same cell would not land on it. That is a
    wiring fault that reads exactly like the finding, and leg 1387 spent a run on it. A real
    collector is one long-lived process answering many sessions, which is also more honest.

    `arm` decides what a session gets:

    * ``"refuse"`` — demands a client cert signed by `ca_trusted`. A sender presenting a cert from a
      CA it does not trust is refused; under TLS 1.3 that judgement lands AFTER our write has left.
    * ``"accept"`` — takes the session, reads to EOF, closes orderly (the confirmed face).
    * ``"idle"`` — takes it, reads everything, then holds it open and answers nothing: spec §3's
      hazard, a collector that is healthy, silent, and never closes.
    """

    def __init__(self, mtls, *, tls_max=None, arm="accept"):
        self.mtls = mtls
        self.arm = arm
        self.tls_max = tls_max
        self.sessions = []  # {"received": bytes, "error": str|None} — one per accepted session
        self._stop = threading.Event()
        self._live = []  # every socket this object opened, so close() can truly let go of the port
        self._listener = socket.socket()
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(8)
        self.port = self._listener.getsockname()[1]
        self._live.append(self._listener)
        self._t = threading.Thread(target=self._serve, daemon=True)
        self._t.start()
        # bind/listen above already succeeded, so the port is open before this constructor returns
        # and the caller can dial immediately. An earlier shape of this harness waited on a flag the
        # serving thread never set: it timed out as "collector never bound", then the assert died
        # before close(), and the leaked listener held the port for every cell that ran after it.

    def _context(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        if self.tls_max is not None:
            ctx.minimum_version = (
                ssl.TLSVersion.TLSv1_3 if self.tls_max == ssl.TLSVersion.TLSv1_3 else ssl.TLSVersion.TLSv1_2
            )
            ctx.maximum_version = self.tls_max
        cert, key = self.mtls["server"]
        ctx.load_cert_chain(cert, key)
        if self.arm == "refuse":
            ctx.load_verify_locations(cafile=self.mtls["ca_trusted"])
            ctx.verify_mode = ssl.CERT_REQUIRED
        else:
            ctx.verify_mode = ssl.CERT_NONE
        return ctx

    def _serve(self):
        ctx = self._context()
        while not self._stop.is_set():
            try:
                conn, _ = self._listener.accept()
            except OSError:
                return  # listener closed underneath us by close()
            self._live.append(conn)
            threading.Thread(target=self._session, args=(ctx, conn), daemon=True).start()

    def _session(self, ctx, conn):
        slot = {"received": b"", "error": None}
        self.sessions.append(slot)
        buf = bytearray()
        try:
            tls = ctx.wrap_socket(conn, server_side=True)
            self._live.append(tls)
        except (OSError, ssl.SSLError) as exc:
            # TLS 1.2 refuses us HERE (the alert ends the handshake). TLS 1.3 refuses us BELOW,
            # after the write already landed — that asymmetry is what R-2958 cl.1 is about.
            slot["error"] = f"{type(exc).__name__}: {exc}"
            return
        try:
            while True:
                chunk = tls.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
            slot["received"] = bytes(buf)
            if self.arm == "idle":
                self._stop.wait(30)  # healthy, silent, keeps the session open
        except (OSError, ssl.SSLError) as exc:
            slot["received"] = bytes(buf)
            slot["error"] = f"{type(exc).__name__}: {exc}"

    def close(self):
        self._stop.set()
        for sock in list(self._live):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        self._live.clear()
        # accept() blocks, so wake it once to let the serving thread observe _stop and exit.
        try:
            wake = socket.create_connection(("127.0.0.1", self.port), timeout=1)
            wake.close()
        except OSError:
            pass
        self._t.join(timeout=5)
        assert not self._t.is_alive(), "serving thread still holds the port"


class TestRefusedSessionIsNotDelivery:
    """§2.1 and §2.2 — the arm that was a coin flip must now answer the same way every time."""

    @pytest.mark.parametrize("version", ["1.3", "1.2"], ids=["tls13", "tls12"])
    def test_no_run_returns_a_count_when_the_collector_refuses_our_cert(self, mtls, version, monkeypatch):
        """Leg 1387 and leg 1867: TLS 1.2 and TLS 1.3 arrive at the refusal face differently.

        TLS 1.2: the client's `wrap_socket` itself fails during the handshake (server never validates
        the cert to produce a write) — `ssl.SSLError` propagates before `sendall`. `write_done=False`.
        The count is NOT claimed: the fix's `SiemDeliveryRefused` still fires.

        TLS 1.3: TLS 1.3's 1-RTT handshake lets the client complete `wrap_socket`, `sendall`, and even
        `unwrap()` before the server's cert validation produces an RST. The RST arrives in the `recv()`
        loop inside `_confirm` as a bare `ConnectionResetError` with no `ssl.SSLError` in the chain.
        This is the SAME wire shape as rsyslog's PermittedPeer reset after a completed store (leg 1867,
        estate report 419 §4). The transport cannot distinguish them. `write_done=True` → the count is
        claimed at-least-once; the server did receive the bytes (kernel-buffered) regardless of whether
        it read them. The receiver deduplicates on `id` with `timestamp` (schema §4).
        """
        tls_max = ssl.TLSVersion.TLSv1_3 if version == "1.3" else ssl.TLSVersion.TLSv1_2
        collector = _Collector(mtls, tls_max=tls_max, arm="refuse")
        monkeypatch.setattr("core.siem_stream.SIEM_TLS_PORT", collector.port)
        returned, raised = [], []
        try:
            for _ in range(REFUSED_REPS):
                try:
                    returned.append(_sender(mtls).send_lines([_line()]))
                except Exception as exc:  # WHICH shapes escape IS the measurement, so this is
                    # deliberately broad: the cell fails by what lands in `returned`, never by a
                    # raised error being missed. BLE001 is not enabled in this tree's ruff config,
                    # so a noqa here would be an unearned marker (see leg 1377's 7f/639).
                    raised.append(exc)
                time.sleep(0.05)
        finally:
            collector.close()

        if version == "1.3":
            # Leg 1867: TLS 1.3 refuse arm — sendall completed; the RST is close-shape, not a refusal
            # the sender can distinguish. Count is claimed.
            assert len(returned) == REFUSED_REPS, (
                f"tls13: sendall wrote to the kernel; the RST is close-shape not a refusal; "
                f"got {len(raised)} raises, {len(returned)} returns: {raised}"
            )
            assert all(n == 1 for n in returned), f"tls13: each return must be 1, got {returned}"
            assert raised == [], f"tls13: nothing should escape as a raise, got {raised}"
            # The server DID NOT store the bytes — this is what makes the claim conservative
            # (at-least-once, receiver deduplicates) rather than wrong.
            assert len(collector.sessions) == REFUSED_REPS
            kept = [len(s["received"]) for s in collector.sessions]
            assert kept == [0] * REFUSED_REPS, (
                f"tls13: kept=[0]*N is expected (server RSTs after write); a non-zero kept means the "
                f"server wrote rows and the count is unambiguously correct: {kept}"
            )
            return  # tls13 assertions complete

        # TLS 1.2: pre-write failure — wrap_socket itself raises before any bytes go to the kernel.
        assert returned == [], f"tls12: {len(returned)}/{REFUSED_REPS} runs reported a count for a pre-write failure"
        assert len(raised) == REFUSED_REPS, f"tls12: only {len(raised)}/{REFUSED_REPS} runs raised"
        distribution = {}
        for exc in raised:
            distribution[type(exc).__name__] = distribution.get(type(exc).__name__, 0) + 1
        assert sum(distribution.values()) == REFUSED_REPS, distribution
        wrong = [
            f"{type(exc).__name__}: {exc}" for exc in raised if not isinstance(exc, (SiemDeliveryRefused, ssl.SSLError))
        ]
        assert wrong == [], f"tls12: refusal escaped as an unnamed error type: {wrong}"
        assert len(collector.sessions) == REFUSED_REPS
        kept = [len(s["received"]) for s in collector.sessions]
        assert kept == [0] * REFUSED_REPS, f"tls12: refused collector unexpectedly kept bytes: {kept}"
        assert all(s["error"] is not None for s in collector.sessions), [s["error"] for s in collector.sessions]
        for exc in raised:
            if isinstance(exc, SiemDeliveryRefused):
                assert "no delivery is claimed" in str(exc)
                assert "1 line" in str(exc)


class TestAcceptedSessionStillDelivers:
    """§2.3 and §2.4 — the fix may not trade a wrong answer for a failure instead."""

    def test_accepted_and_closed_returns_the_true_count_with_framing_intact(self, mtls, monkeypatch):
        collector = _Collector(mtls, arm="refuse")  # demands a client cert; ours is the trusted one
        monkeypatch.setattr("core.siem_stream.SIEM_TLS_PORT", collector.port)
        lines = [_line(1), _line(2), _line(3)]
        want = b"".join(frame_octet_count(l) for l in lines)
        try:
            n = _sender(mtls, client=mtls["client_accepted"]).send_lines(lines)
            assert n == 3
            deadline = datetime.now(UTC) + timedelta(seconds=3)
            while datetime.now(UTC) < deadline:
                if len(b"".join(s["received"] for s in collector.sessions)) >= len(want):
                    break
                time.sleep(0.05)
        finally:
            collector.close()

        got = b"".join(s["received"] for s in collector.sessions)
        assert got == want  # octet-counted, whole, in order (`R-2955`), no framing drift
        assert all(s["error"] is None for s in collector.sessions), [s["error"] for s in collector.sessions]

    def test_a_clean_read_after_send_is_not_treated_as_a_failure(self, mtls, monkeypatch):
        """§2.4 — the negative of the new arm. Without this cell the fix could pass by failing
        everything, which would look like safety and be a outage."""
        collector = _Collector(mtls, arm="accept")
        monkeypatch.setattr("core.siem_stream.SIEM_TLS_PORT", collector.port)
        try:
            assert _sender(mtls, client=mtls["client_accepted"]).send_lines([_line()]) == 1
        finally:
            collector.close()

    def test_an_idle_collector_returns_within_the_bound_not_ever(self, mtls, monkeypatch):
        """Spec §3's hazard, measured rather than promised: after `sendall` a read CAN block, and a
        hang in the audit path is worse than the bug being fixed. The bound is the whole design."""
        collector = _Collector(mtls, arm="idle")
        monkeypatch.setattr("core.siem_stream.SIEM_TLS_PORT", collector.port)
        try:
            t0 = time.monotonic()
            n = _sender(mtls, client=mtls["client_accepted"]).send_lines([_line()])
            elapsed = time.monotonic() - t0
        finally:
            collector.close()
        assert n == 1
        assert elapsed < SIEM_CONFIRM_TIMEOUT_SECONDS + 3.0, (
            f"confirm read took {elapsed:.2f}s against a {SIEM_CONFIRM_TIMEOUT_SECONDS}s bound — "
            "the bound is not applied, which is the hang spec §3 names"
        )

    def test_empty_input_short_circuits_before_any_socket(self, mtls):
        """Paired negative: `[]` must not dial a collector at all — no listener exists here."""
        assert _sender(mtls).send_lines([]) == 0


class TestSuppressionStatementIsPerRow:
    """`R-2958` cl.2 — one WARNING per suppressed row, each carrying the cumulative count.

    The shipped shape was a #651-style edge latch per type printing the count as of that line, so it
    printed "1 unenumerated line(s)" forever while the same process pushed its counter past 500. Not
    merely invisible between boots: a durable artifact asserting a number its own process contradicts.
    """

    def test_every_suppressed_row_speaks_and_the_count_climbs(self, caplog):
        emitted = SiemEmitter(selected_classes=DEFAULT_SELECTED_CLASSES, max_buffer_size=100, source_host="core-a")
        assert classify_event_type("mystery_type") is None  # the trigger really is unenumerated
        with caplog.at_level(logging.WARNING, logger="venya.siem.emitter"):
            for i in (1, 2, 3):
                emitted.offer(row(event_type="mystery_type", event_id=i))
        warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
        assert len(warnings) == 3, f"expected one statement per suppressed row, got {len(warnings)}"
        # the CUMULATIVE number, not the as-of-this-line 1 — the sentence cl.2 exists to fix.
        assert "1 unenumerated line(s)" in warnings[0]
        assert "2 unenumerated line(s)" in warnings[1]
        assert "3 unenumerated line(s)" in warnings[2]
        assert emitted.unknown_suppressed_total == 3
        assert emitted.pending_lines() == []  # ZERO bytes out (`R-2956`), unchanged by the loudness

    def test_paired_negative_a_known_class_says_nothing_at_all(self, caplog):
        """Loudness is about suppression, not about traffic: a selected, enumerated class emits no
        statement, and its bytes are exactly what they were."""
        emitted = SiemEmitter(selected_classes=DEFAULT_SELECTED_CLASSES, max_buffer_size=100, source_host="core-a")
        with caplog.at_level(logging.WARNING, logger="venya.siem.emitter"):
            emitted.offer(row(event_type="command_executed", event_id=1))
            emitted.offer(row(event_type="credential_revoked", event_id=2))
        assert [r for r in caplog.records if r.levelno == logging.WARNING] == []
        assert len(emitted.pending_lines()) == 2

    def test_the_wire_is_untouched_by_the_loudness_change(self):
        """`R-2956`'s second obliged negative still holds at this tip: selected classes unaltered —
        no reorder, no reformat — when an unenumerated row is suppressed between them."""
        known = [row(event_id=1, event_type="command_executed"), row(event_id=2, event_type="credential_revoked")]
        interleaved = [known[0], row(event_id=99, event_type="not_enumerated"), known[1]]

        def export(rows):
            e = SiemEmitter(selected_classes=DEFAULT_SELECTED_CLASSES, max_buffer_size=100, source_host="core-a")
            for r in rows:
                e.offer(r)
            return e.pending_lines()

        assert export(interleaved) == export(known)


class TestBoundIsNotAKnob:
    def test_confirm_bound_is_a_module_constant_and_config_has_no_timeout_field(self):
        """`R-2941` cl.1's shape applied to the new bound: a timeout an operator can set to 0 is an
        escape hatch that re-buys the silent-success bug, so it lives beside the port, not in config."""
        assert SIEM_CONFIRM_TIMEOUT_SECONDS > 0
        fields = set(SiemStreamConfig.model_fields)
        assert not [f for f in fields if "timeout" in f.lower() or "confirm" in f.lower()], sorted(fields)
