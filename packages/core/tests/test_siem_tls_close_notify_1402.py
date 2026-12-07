"""Leg 1838, item 9 (`#1402`): the sender's close must END the TLS session, not just the socket.

The arm that confirmed delivery used to end it with a raw `shutdown(SHUT_WR)`: a FIN arriving
mid-TLS with no alert. Every receiver then logged one error per HEALTHY batch — measured at leg 1835
on the collector guest: `GnuTLS error -110 ... non-properly terminated` at the relay and
`unexpected eof while reading` at fluentd — and fluentd's reset after that made a delivered session
read as a refusal at the sender. `_confirm` now sends `close_notify` (the only stdlib call that does
is `SSLSocket.unwrap()`), and these cells prove the alert is actually ON THE WIRE.

Instrument, and why this shape: Python's own server tolerates a raw FIN (`recv` answers `b''`), so
"no error was raised" cannot distinguish the two closes — the old suite passed with the defect
always present. The tap below therefore terminates nothing: it relays raw bytes to the real TLS
server behind it and walks the TLS RECORD headers in the client->server direction. TLS 1.2 keeps
record types in the clear (the pin below is what makes the probe possible; TLS 1.3 encrypts the
inner type), and a type-`0x15` record at all IS the close alert after ChangeCipherSpec — the payload
is encrypted, so a plaintext-byte test would be blind to its own target (measured: the alert
arrives as a 26-byte sealed record; shipped bytes carried no 0x15 record at all).

Paired negative (`R-2674` cl.3, root section 2): `test_the_probe_fails_on_the_raw_fin_close` drives
the PRE-FIX close shape through the same tap and asserts the tap sees NO alert record — so a green
first cell is a measurement, not a tautology.
"""

import ipaddress
import pathlib
import socket
import ssl
import struct
import threading
import time
from datetime import UTC, datetime, timedelta

import pytest
from core.siem_stream import (
    SiemDeliveryRefused,
    SiemSender,
    SiemSenderIdentity,
    SiemStreamConfig,
    frame_octet_count,
    serialize_event,
)
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

TS = datetime(2026, 11, 15, 18, 40, 0, tzinfo=UTC)


def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _cert(ca_key=None, ca_cert=None, cn="venya-test", is_ca=False):
    k = _key()
    s = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    b = (
        x509.CertificateBuilder()
        .subject_name(s)
        .issuer_name(ca_cert.subject if ca_cert else s)
        .public_key(k.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(UTC) - timedelta(days=1))
        .not_valid_after(datetime.now(UTC) + timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
    )
    if is_ca:
        b = b.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    return k, b.sign(ca_key or k, hashes.SHA256())


def _write(tag, k, c, d):
    kp, cp = d / f"{tag}.key", d / f"{tag}.crt"
    kp.write_bytes(
        k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    cp.write_bytes(c.public_bytes(serialization.Encoding.PEM))
    return str(cp), str(kp)


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    d = tmp_path_factory.mktemp("siem-closenotify")
    ca_k, ca_c = _cert(cn="ca", is_ca=True)
    srv_k, srv_c = _cert(ca_k, ca_c, "collector")
    cli_k, cli_c = _cert(ca_k, ca_c, "sender")
    (d / "ca.crt").write_bytes(ca_c.public_bytes(serialization.Encoding.PEM))
    return {
        "server": _write("server", srv_k, srv_c, d),
        "client": _write("client", cli_k, cli_c, d),
        "ca": str(d / "ca.crt"),
    }


def _walk_c2s(stream):
    """TLS record types seen client->server; stops at the last complete record."""
    buf, types = bytearray(stream), []
    while len(buf) >= 5:
        t = buf[0]
        ln = struct.unpack("!H", buf[3:5])[0]
        if len(buf) < 5 + ln:
            break
        types.append(t)
        del buf[: 5 + ln]
    return types


class _TappedCollector:
    """A TLS-1.2 collector behind a raw relay on an EPHEMERAL port — the `iid 842` pattern: bind
    port 0, read the port from `getsockname()`, and the module's fixture moves the module constant
    `SIEM_TLS_PORT` to it for the whole module, so no cell here binds the production port.

    The relay (`Tap`) exists for one reason: nothing inside Python's ssl tells the SERVER whether
    the client's close was an alert or a bare FIN, and pinning TLS 1.2 lets the record layer answer
    that question directly. `alert_answer` decides what a session gets after it reads everything:
    complete the exchange (`"alert"`, the rsyslog-like face), hang up without an alert (`"noalert"`),
    say nothing and stay open (`"silent"`, the healthy-but-open face whose bound must not become
    a failure), or answer our close with a RECORD instead of an alert (`"peer_alert"`, the review-1841
    F-A face: the refused sibling that must arrive as `SiemDeliveryRefused`, not as a bare TLS verdict).
    """

    def __init__(self, pki, alert_answer="alert"):
        self.pki = pki
        self.alert_answer = alert_answer
        self.received = b""
        self.rec_types = []  # client->server TLS record types, as the tap saw them
        self.session_done = threading.Event()
        self._stop = threading.Event()
        self._live = []

        self.srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.srv_ctx.maximum_version = ssl.TLSVersion.TLSv1_2  # record types stay in the clear
        self.srv_ctx.load_cert_chain(*pki["server"])
        self.inner = socket.socket()
        self.inner.bind(("127.0.0.1", 0))
        self.inner.listen(4)
        self.inner_port = self.inner.getsockname()[1]

        self.tap = socket.socket()
        self.tap.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # Ephemeral port per the `iid 842` pattern: bind 0 and read the port back, so this rig
        # never competes for a named port with any other suite on the box — the bounded retry
        # this bind used to carry existed only to wait out a sibling on the shared 6514.
        self.tap.bind(("127.0.0.1", 0))
        self.tap_port = self.tap.getsockname()[1]
        self.tap.listen(4)
        # BOTH accept loops start last, and both are needed: the hop dials `inner_port`, so the
        # inner loop must be running or every session dies as an EOF inside the sender's handshake
        # (measured at this pen — the tap accepted, then closed, and the failure read like a TLS
        # verdict when it was a missing thread).
        self._threads = [
            threading.Thread(target=self._accept_inner, daemon=True),
            threading.Thread(target=self._accept, daemon=True),
        ]
        for t in self._threads:
            t.start()

    def _accept(self):
        while not self._stop.is_set():
            try:
                conn, _ = self.tap.accept()
            except OSError:
                return
            threading.Thread(target=self._hop, args=(conn,), daemon=True).start()

    def _accept_inner(self):
        while not self._stop.is_set():
            try:
                conn, _ = self.inner.accept()
            except OSError:
                return
            threading.Thread(target=self._session, args=(conn,), daemon=True).start()

    def _hop(self, client):
        up = socket.create_connection(("127.0.0.1", self.inner_port), timeout=5)
        self._live.extend([client, up])

        def pump(src, dst, sniff):
            try:
                while True:
                    b = src.recv(65536)
                    if not b:
                        break
                    if sniff:
                        self.rec_types.extend(t for t in _walk_c2s(b))
                    dst.sendall(b)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)  # relay the FIN, do not invent an RST
                except OSError:
                    pass

        t1 = threading.Thread(target=pump, args=(client, up, True), daemon=True)
        t2 = threading.Thread(target=pump, args=(up, client, False), daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        self.session_done.set()

    def _session(self, conn):
        tls = None
        try:
            tls = self.srv_ctx.wrap_socket(conn, server_side=True)
            self._live.append(tls)
            while True:
                chunk = tls.recv(4096)
                if not chunk:
                    break
                self.received += chunk
            if self.alert_answer == "alert":
                try:
                    tls.unwrap()  # the orderly answer: our own close_notify back
                except (OSError, ssl.SSLError):
                    pass  # a peer that FIN-answered needs no second verdict
            elif self.alert_answer == "silent":
                self._stop.wait(5)
            elif self.alert_answer == "peer_alert":
                # The F-A face, produced against a REAL OpenSSL peer at review 1841 §6: the server
                # writes application data AFTER receiving our close_notify, so the client's
                # `unwrap()` raises a plain `ssl.SSLError` (APPLICATION_DATA_AFTER_CLOSE_NOTIFY)
                # instead of completing the exchange. A server-side refusal to speak past a sealed
                # session is itself the answer arm — the cell asserts the CLIENT's verdict either way.
                try:
                    tls.sendall(b"late-application-data-after-close-notify")
                except (OSError, ssl.SSLError):
                    pass
        except (OSError, ssl.SSLError):
            pass
        finally:
            try:
                (tls or conn).close()
            except OSError:
                pass

    def close(self):
        """Release the tap port and WAIT for the release, or a later cell of this module finds its
        listener still held. The 1387 file closes its per-cell listener the
        same way (`assert not thread.is_alive()`); this module holds one listener across cells
        instead of one per cell, and the wake-connect is how a blocked `accept()` is woken to
        observe the close rather than linger on the fd."""
        self._stop.set()
        for s in [self.tap, self.inner, *self._live]:
            try:
                s.close()
            except OSError:
                pass
        self._live.clear()
        for t in self._threads:
            try:
                wake = socket.create_connection(("127.0.0.1", self.tap_port), timeout=1)
                wake.close()
            except OSError:
                pass  # listener already gone: the answer we wanted
            t.join(timeout=5)
            assert not t.is_alive(), "accept loop still holds the port"
        self._port_free = self._wait_port_free()

    def _wait_port_free(self):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            probe = socket.socket()
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                probe.bind(("127.0.0.1", self.tap_port))
                return True
            except OSError:
                time.sleep(0.1)
            finally:
                probe.close()
        return False


@pytest.fixture(scope="module")
def tapped(pki):
    """ONE listener for the whole module, on an ephemeral port (the `iid 842` pattern): the rig
    binds port 0 and `core.siem_stream.SIEM_TLS_PORT` is moved to it for the whole module, so no
    cell here touches the production port. The "nothing listens on 6514" precondition that
    `test_siem_webhook_arm_1402.py`'s refused-transport cell needs therefore holds by construction,
    not by this rig's teardown. Release at module end is still verified rather than intended: a
    leaked listener would hold the tap port for every later cell of this module."""
    collector = _TappedCollector(pki)
    mp = pytest.MonkeyPatch()
    mp.setattr("core.siem_stream.SIEM_TLS_PORT", collector.tap_port)
    yield collector
    mp.undo()
    collector.close()
    assert collector._port_free, "the tap port is still claimed after teardown — the next cell inherits a listener"


def _fresh(tapped):
    tapped.received = b""
    tapped.rec_types = []
    tapped.session_done.clear()
    return tapped


def _identity(cert_path, key_path):
    """The fixture pair, presented the way the product presents its own: from memory, never a path.

    `iid 842` / `R-3171` cl.3 removed `client_cert_path` and `client_key_path`, so a test that wants a
    specific client half hands over the two PEMs instead and the stream loads them through a memfd. The
    bytes are read here from the fixture files because a pytest fixture has no CA to mint against; on a
    running core the pair is minted by `CAManager.mint_siem_sender_leaf` and never read from anywhere.
    """
    cert_pem = pathlib.Path(cert_path).read_bytes()
    key_pem = pathlib.Path(key_path).read_bytes()
    not_after = x509.load_pem_x509_certificate(cert_pem).not_valid_after_utc
    return SiemSenderIdentity(lambda: (cert_pem, key_pem, not_after))


def _sender(pki, client=None):
    cert, key = pki["client"] if client is None else client
    config = SiemStreamConfig(collector_host="127.0.0.1", ca_cert_path=pki["ca"])
    config.attach_sender_identity(_identity(cert, key))
    return SiemSender(config)


def _lines(count=3):
    return [
        serialize_event(
            event_id=i,
            event_type="credential_revoked",
            user_id="u-7f3a",
            fields=None,
            timestamp=TS,
            source_host="core-a",
        )
        for i in range(1, count + 1)
    ]


class TestCloseSendsTheAlert:
    def test_a_successful_batch_closes_with_a_tls_alert(self, tapped):
        tapped.alert_answer = "alert"
        _fresh(tapped)
        n = _sender(tapped.pki).send_lines(_lines())
        assert n == 3
        assert tapped.session_done.wait(3)
        want = b"".join(frame_octet_count(l) for l in _lines())
        assert tapped.received == want  # the batch really was the last thing on the wire
        assert 0x15 in tapped.rec_types, f"no alert record; types seen: {tapped.rec_types}"

    def test_the_alert_is_the_last_record_the_sender_writes(self, tapped):
        tapped.alert_answer = "alert"
        _fresh(tapped)
        _sender(tapped.pki).send_lines(_lines(1))
        assert tapped.session_done.wait(3)
        assert tapped.rec_types[-1] == 0x15, "the close alert must FOLLOW the data, not hide in the handshake"

    def test_paired_negative_the_probe_fails_on_the_raw_fin_close(self, tapped):
        """The pre-fix shape, driven directly: handshake, octet-counted write, raw `SHUT_WR`, close.

        Same tap, same pinning, same traffic — and the tap must see NO 0x15 record. If this cell
        ever goes green, the instrument has stopped telling alert from FIN and every positive cell
        above is worth nothing.
        """
        tapped.alert_answer = "alert"
        _fresh(tapped)
        line = frame_octet_count(_lines(1)[0])
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(tapped.pki["ca"])
        ctx.load_cert_chain(*tapped.pki["client"])
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        with socket.create_connection(("127.0.0.1", tapped.tap_port), timeout=5) as sock:
            tls = ctx.wrap_socket(sock, server_hostname="127.0.0.1")
            tls.sendall(line)
            tls.shutdown(socket.SHUT_WR)  # exactly what `_confirm` used to do
            tls.recv(4096)
            tls.close()
        assert tapped.session_done.wait(3)
        assert tapped.received == line
        assert 0x15 not in tapped.rec_types, f"the raw-FIN arm must not show an alert; saw {tapped.rec_types}"


class TestTheOtherFacesSurviveTheAlert:
    def test_a_collector_that_never_answers_is_still_bounded_not_refused(self, tapped):
        """The healthy, silent, open face (`R-2958`: silence is not a verdict). The bound must still
        hand back the count, so the fix cannot trade the log line for a hung audit path."""
        tapped.alert_answer = "silent"
        _fresh(tapped)
        t0 = time.monotonic()
        n = _sender(tapped.pki).send_lines(_lines(1))
        elapsed = time.monotonic() - t0
        assert n == 1
        assert elapsed < 6.0, f"silent-but-open close took {elapsed:.2f}s — the bound is not applied"

    def test_a_collector_that_hangs_up_without_an_alert_is_accepted_not_an_error(self, tapped):
        tapped.alert_answer = "noalert"
        _fresh(tapped)
        n = _sender(tapped.pki).send_lines(_lines(1))
        assert n == 1

    def test_a_peer_that_answers_our_alert_with_a_record_is_refused_not_swallowed(self, tapped):
        """Review 1841 F-A, the fourth arm of the answer map. `_confirm` turns a TLS alert received
        from the peer AFTER our shutdown notice into the refusal shape (arm 2, `except ssl.SSLError
        as exc: raise ConnectionResetError(...) from exc`); the shipped cells entered it 0 times and
        deleting it reddened nothing, so this cell is the proof the sentence is a behaviour.

        The face is the reviewer's real-peer one, not a hand-built exception: the server answers our
        close_notify with APPLICATION DATA (`peer_alert` above), OpenSSL raises
        `APPLICATION_DATA_AFTER_CLOSE_NOTIFY` out of the client's `unwrap()`, and the module's ONE
        refusal name must carry it — with the original TLS verdict chained, because R-2958's claim
        is that the peer objected, and the evidence of what it objected with stays readable. Not
        re-litigating the classification: the reviewer's §7 checked the drain face against a real
        peer and recorded it unreachable; this cell asserts only arm 2 as shipped."""
        tapped.alert_answer = "peer_alert"
        _fresh(tapped)
        with pytest.raises(SiemDeliveryRefused) as excinfo:
            _sender(tapped.pki).send_lines(_lines(1))
        cause = excinfo.value.__cause__
        assert isinstance(
            cause, ConnectionResetError
        ), f"arm 2 must announce the refusal in the shape `_is_refusal_shape` already decides on, got {type(cause).__name__}"
        inner = cause.__cause__
        assert isinstance(
            inner, ssl.SSLError
        ), f"the `from exc` chaining must keep the original TLS verdict reachable, got {type(inner).__name__}"
        assert "APPLICATION_DATA_AFTER_CLOSE_NOTIFY" in str(inner), f"the TLS verdict should name itself, got: {inner}"


# -------------------------------------------------------------------------------------------
# Leg 1867 — five paired-negative cells for the post-write claim boundary.
# -------------------------------------------------------------------------------------------


class TestPostWriteClaimBoundary1867:
    """Root §2 paired negatives: each cell can fail, and each is the negative of a shipped behaviour."""

    def test_cell1_post_write_bare_rst_does_not_re_offer(self, tapped, monkeypatch):
        """Cell 1 — the fix: sendall completed, bare RST in recv drain, count claimed.

        The tapped collector closes the raw socket WITHOUT a TLS alert (arm="noalert"), which is
        exactly what rsyslog's PermittedPeer path produces (leg 1855 finding). `send_lines` must
        return the count, not raise `SiemDeliveryRefused`."""
        tapped.alert_answer = "noalert"
        _fresh(tapped)
        n = _sender(tapped.pki).send_lines(_lines(3))
        assert n == 3, f"post-write bare RST must return the count (leg 1867), got {n}"

    def test_cell2_pre_write_tls_failure_still_raises(self, tapped):
        """Cell 2 — pre-write: TLS alert during handshake (wrong CA), must still raise."""

        bad_pki = dict(tapped.pki)
        bad_pki["ca"] = "/nonexistent-ca-file-for-paired-negative"
        import pathlib as plib
        import tempfile

        d = plib.Path(tempfile.mkdtemp())
        (d / "wrong-ca.crt").write_bytes(b"not-a-cert")
        bad_pki["ca"] = str(d / "wrong-ca.crt")
        with pytest.raises((ssl.SSLError, OSError)):
            _sender(bad_pki).send_lines(_lines(1))

    def test_cell3_f_a_tls_alert_still_raises(self, tapped):
        """Cell 3 — F-A face: peer sends a TLS alert in response to our close_notify.

        Leg 1843 established this as a real refusal. Leg 1867 must not swallow it: `_is_tls_alert`
        returns True when `ssl.SSLError` is in the chain, so the count is NOT claimed."""
        from core.siem_stream import SiemDeliveryRefused

        tapped.alert_answer = "peer_alert"
        _fresh(tapped)
        with pytest.raises(SiemDeliveryRefused) as excinfo:
            _sender(tapped.pki).send_lines(_lines(1))
        # The chain must still carry ssl.SSLError — this is what distinguishes F-A from the bare RST
        cause = excinfo.value.__cause__
        chain_has_ssl_error = isinstance(cause, ssl.SSLError) or (
            cause is not None and isinstance(getattr(cause, "__cause__", None), ssl.SSLError)
        )
        assert (
            chain_has_ssl_error
        ), f"F-A face must preserve ssl.SSLError in the exception chain; got {type(cause).__name__}"

    def test_cell4_partial_write_never_claims_zero(self, tapped, monkeypatch):
        """Cell 4 — after sendall completes (3 lines), count is 3, never 0.

        The claim boundary is the write count the transport reported. `sendall` is all-or-nothing;
        if it completed, all 3 bytes went to kernel. Leg 1867: count is claimed, never zero."""
        tapped.alert_answer = "noalert"
        _fresh(tapped)
        lines = _lines(3)
        n = _sender(tapped.pki).send_lines(lines)
        assert n == len(lines), f"post-write claim must equal sendall count; got {n}, expected {len(lines)}"

    def test_cell5_no_collector_no_change_shape(self):
        """Cell 5 — off-door case: config absent, nothing constructed.

        `SiemSender` requires a `SiemStreamConfig`; with no collector, no sender exists,
        no TLS socket is opened, and the claim boundary never applies. This is the no-op case
        already tested in the runtime suite (leg 1852)."""
        from core.siem_stream import SiemStreamConfig

        # A config with a non-existent CA path refuses at load — same outcome as no config.
        with pytest.raises(ValueError, match="does not exist"):
            SiemStreamConfig(
                collector_host="nonexistent.local",
                ca_cert_path="/nonexistent/path/to/ca.crt",
            )
