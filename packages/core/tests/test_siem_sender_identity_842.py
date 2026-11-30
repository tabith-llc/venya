# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Leg 2076 — the sender credential an armed stream mints for itself (`iid 842`, `R-3171` road (iv)).

Four clauses of the ruled shape are graded here, and the transport half is physical: a real TLS listener with
`verify_mode=CERT_REQUIRED` decides whether a credential was presented, because `R-3167` says review judges
the code against the spec, and this surface already established (`R-2958` cl.1) that a unit-only run proves
nothing about a transport.

- **cl.3 config surface** — the two path fields are gone, and either old name refuses the load rather than
  changing the posture: `extra="forbid"` was the shipped rule and the fields it used to admit are the thing
  that was removed.
- **cl.4 custody** — the private half is minted, used and destroyed in this process's memory. The instrument
  is a recursive census of the fixture tree for the key bytes, PAIRED with a run of the same predicate
  against a copy the cell plants by hand, so an empty answer after the send is a measurement and not a
  filter that cannot fire (root §2).
- **cl.5 expiry** — a credential inside the margin is re-minted BEFORE the attempt; one that cannot be minted
  reaches the shipped `lapsed` road. The mint count is what tells the two apart.
- **cl.6 N6** — an unmintable sender is announced while a live sender on the same core still transacts.

Nothing here dials a real collector or touches a guest: the listener is on 127.0.0.1 at an ephemeral port and
`SIEM_TLS_PORT` is moved to it per cell, because the port is a module constant and not a knob (`R-2941`).
"""

from __future__ import annotations

import inspect
import ipaddress
import os
import socket
import ssl
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from core.siem_stream import (
    DELIVERY_GAVE_UP_EVENT_TYPE,
    ERROR_CLASS_HANDSHAKE,
    HANDSHAKE_FAILURE_EVENT_TYPE,
    SIEM_SENDER_MEMFD_NAME,
    SIEM_SENDER_REMINT_MARGIN_SECONDS,
    SiemDeliverySettings,
    SiemDrain,
    SiemEmitter,
    SiemHandshakeFailure,
    SiemSender,
    SiemSenderCredential,
    SiemSenderIdentity,
    SiemSenderUnmintable,
    SiemStreamConfig,
    SiemSyslogTransport,
    serialize_event,
)
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

TS = datetime(2026, 11, 30, 12, 0, 0, tzinfo=UTC)


def _key():
    return ec.generate_private_key(ec.SECP256R1())


def _cert(cn, key, ca_key=None, ca_cert=None, *, is_ca=False, eku=None, not_after=None, san=True):
    n = datetime.now(UTC)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(ca_cert.subject if ca_cert is not None else name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(n - timedelta(minutes=5))
        .not_valid_after(not_after or (n + timedelta(days=30)))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    )
    if eku:
        builder = builder.add_extension(x509.ExtendedKeyUsage(eku), critical=False)
    if san:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False
        )
    return builder.sign(ca_key if ca_key is not None else key, hashes.SHA256())


def _pem(obj):
    return obj.public_bytes(serialization.Encoding.PEM)


def _kpem(key):
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


@pytest.fixture(scope="module")
def pki():
    """One anchor, one collector leaf, one sender pair — what a deployment CA hands this arm."""
    ca_k = _key()
    ca_c = _cert("siem-sender-test-ca", ca_k, is_ca=True, san=False)
    srv_k = _key()
    cli_k = _key()
    cli_c = _cert("siem-sender-g1", cli_k, ca_k, ca_c, eku=[ExtendedKeyUsageOID.CLIENT_AUTH])
    return {
        "ca_pem": _pem(ca_c),
        "server": (_pem(_cert("collector", srv_k, ca_k, ca_c, eku=[ExtendedKeyUsageOID.SERVER_AUTH])), _kpem(srv_k)),
        "cert_pem": _pem(cli_c),
        "key_pem": _kpem(cli_k),
        "not_after": cli_c.not_valid_after_utc,
    }


class _DemandingCollector:
    """A real TLS listener that REQUIRES a client certificate.

    The subject it reports is the physical answer to "was a credential presented": a session that arrives
    with none never finishes the handshake, so `peers` stays empty and `batches` stays empty.
    """

    def __init__(self, pki):
        self.batches = []
        self.peers = []
        self.refusals = []
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        fd = os.memfd_create("probe-collector", os.MFD_CLOEXEC)
        with os.fdopen(fd, "wb", closefd=False) as handle:
            handle.write(self._server_blob(pki))
        self.ctx.load_cert_chain(f"/proc/self/fd/{fd}")
        os.close(fd)
        self.ctx.verify_mode = ssl.CERT_REQUIRED
        self.ctx.load_verify_locations(cadata=pki["ca_pem"].decode())
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(4)
        self.port = self.listener.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    @staticmethod
    def _server_blob(pki):
        cert_pem, key_pem = pki["server"]
        return cert_pem + key_pem

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            tls = None
            try:
                tls = self.ctx.wrap_socket(conn, server_side=True)
            except OSError as exc:
                self.refusals.append(type(exc).__name__)
                try:
                    conn.close()
                except OSError:
                    pass
                continue
            try:
                self.peers.append(tls.getpeercert()["subject"])
                self.batches.append(tls.recv(65536))
                tls.sendall(b"ok")
            except OSError:
                self.batches.append(b"")
            finally:
                try:
                    tls.close()
                except OSError:
                    pass

    def close(self):
        self._stop.set()
        try:
            self.listener.close()
        except OSError:
            pass
        self._thread.join(timeout=2)


@pytest.fixture
def collector(pki):
    peer = _DemandingCollector(pki)
    yield peer
    peer.close()


@pytest.fixture
def port(monkeypatch, collector):
    """Move the constant the sender dials, so the cell runs against the listener above (`R-2941`: the port
    is a module constant precisely so no operator can move it, so a test moves it and says so)."""
    import core.siem_stream as module

    monkeypatch.setattr(module, "SIEM_TLS_PORT", collector.port)
    return collector.port


def _anchor(tmp_path, pki):
    path = tmp_path / "anchor.pem"
    path.write_bytes(pki["ca_pem"])
    return str(path)


def _stream(tmp_path, pki, *, mint=None, clock=None, margin_seconds=SIEM_SENDER_REMINT_MARGIN_SECONDS):
    """An armed config plus the holder it was built with. No path is passed for the client half."""
    config = SiemStreamConfig(collector_host="127.0.0.1", ca_cert_path=_anchor(tmp_path, pki))
    identity = SiemSenderIdentity(
        mint or (lambda: (pki["cert_pem"], pki["key_pem"], pki["not_after"])),
        margin_seconds=margin_seconds,
        clock=clock,
    )
    config.attach_sender_identity(identity)
    return config, identity


def _line(event_id=1):
    return serialize_event(
        event_id=event_id,
        event_type="credential_revoked",
        user_id="u-7f3a",
        fields=None,
        timestamp=TS,
        source_host="core-a",
    )


def _rows(count):
    return [
        {
            "id": i,
            "event_type": "credential_revoked",
            "user_id": "u-7f3a",
            "fields": None,
            "timestamp": TS,
        }
        for i in range(1, count + 1)
    ]


def _emitter(count):
    e = SiemEmitter(selected_classes=("administrative", "security"), max_buffer_size=64, source_host="core-a")
    for row in _rows(count):
        assert e.offer(row) is not None, "the row was suppressed: it is not in the buffer to send"
    return e


# -------------------------------------------------------------------------------------------
# cl.3 — the removed configuration surface
# -------------------------------------------------------------------------------------------


class TestConfigSurfaceIsRemoved:
    def test_the_two_path_fields_are_not_fields(self):
        assert "client_cert_path" not in SiemStreamConfig.model_fields
        assert "client_key_path" not in SiemStreamConfig.model_fields

    def test_an_old_name_refuses_the_load_rather_than_changing_the_posture(self, tmp_path, pki):
        """The paired negative the spec names for cl.3, and the reason it is not a silent removal.

        The shipped posture forked on this pair and the fork was the defect (`R-3171` cl.3: the guard was a
        conjunction, so one name set dialled unauthenticated). With the fields gone, `extra="forbid"` — the
        section's own shipped rule — refuses either spelling BY NAME: a deployment that still carries one
        stops at load instead of running in a posture nobody chose.
        """
        for stale in ("client_cert_path", "client_key_path"):
            with pytest.raises(ValueError, match=stale):
                SiemStreamConfig(
                    collector_host="127.0.0.1",
                    ca_cert_path=_anchor(tmp_path, pki),
                    **{stale: "/etc/venya/operator-written.pem"},
                )

    def test_an_armed_stream_mints_without_being_told_to(self, tmp_path, pki, port, collector):
        """Nothing configured, one row delivered, and the sink can name the leaf it accepted."""
        config, identity = _stream(tmp_path, pki)
        assert identity.mint_count == 0, "the holder minted at construction; the rule is at delivery"
        assert SiemSender(config).send_lines([_line()]) == 1
        assert identity.mint_count == 1, "an armed stream dialled without minting a sender"
        assert collector.peers == [((("commonName", "siem-sender-g1"),),)], collector
        assert collector.refusals == [], collector.refusals

    def test_a_config_with_no_identity_refuses_to_dial(self, tmp_path, pki):
        """The negative of the same clause: an armed stream that was never handed a mint says so.

        Without this arm a wiring mistake reads as a collector problem. `build_siem_stream` is the place
        that attaches a holder — including a holder whose mint refuses by name — so a bare config reaching a
        transport is a defect in the caller, and it is named as one.
        """
        config = SiemStreamConfig(collector_host="127.0.0.1", ca_cert_path=_anchor(tmp_path, pki))
        with pytest.raises(SiemSenderUnmintable, match="no sender identity"):
            config.build_tls_context()

    def test_attaching_twice_is_refused(self, tmp_path, pki):
        """Two holders on one config is two private halves and no answer to which one a sink saw."""
        config, _first = _stream(tmp_path, pki)
        with pytest.raises(ValueError, match="already holds a sender identity"):
            config.attach_sender_identity(SiemSenderIdentity(lambda: (b"x", b"y", pki["not_after"])))


# -------------------------------------------------------------------------------------------
# cl.4 — custody: memory only, and a census that can prove it
# -------------------------------------------------------------------------------------------


class TestCustodyIsMemoryOnly:
    def test_the_key_bytes_never_reach_a_file_the_census_can_find(self, tmp_path, pki, port, collector):
        """One predicate, run three ways: before, after, and against a planted copy.

        The planted arm is what makes the clean answer mean anything — a walk that cannot find a key written
        by hand cannot find one written by a bug either.
        """

        def census():
            hits = []
            for root, _dirs, files in os.walk(tmp_path):
                for name in files:
                    path = Path(root) / name
                    try:
                        if pki["key_pem"] in path.read_bytes():
                            hits.append(str(path))
                    except OSError:
                        continue
            return hits

        assert census() == [], "the fixture tree starts dirty; the after-answer would mean nothing"
        config, identity = _stream(tmp_path, pki)
        assert SiemSender(config).send_lines([_line()]) == 1
        assert identity.credential is not None, "the cell graded a send that never held a credential"
        assert census() == [], f"the sender private half reached a file: {census()}"

        leak = tmp_path / "planted-key.pem"
        leak.write_bytes(pki["key_pem"])
        assert census() == [str(leak)], "the census cannot find a key that is plainly there"
        leak.unlink()

    def test_the_ruled_route_is_a_memory_fd_and_the_forbidden_shape_is_absent(self):
        """`R-3171` cl.4 names one route and forbids one, and both halves are read off CODE.

        Prose is not the instrument: the word `tempfile` appears in this class\'s own docstring to say the
        shape is forbidden, so a text grep would be red on the correct code. The check is the AST instead —
        every name and attribute this module\'s sender code can reach — beside the module import census,
        which is the form that could have returned the opposite answer: `tempfile` IS imported and used by
        two other files on this surface (`routes/core_relay_certs.py`, `siem_export_pack_surface.py`), so an
        absent match here is a fact about this module and not about the repo.
        """
        import ast

        tree = ast.parse(inspect.getsource(__import__("core.siem_stream", fromlist=["x"])))
        reached = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
        reached |= {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
        for forbidden in ("mkstemp", "NamedTemporaryFile", "TemporaryDirectory", "tmpfile"):
            assert forbidden not in reached, f"the forbidden `tempfile` shape ({forbidden}) is back on this road"
        imported = {a.name.split(".")[0] for imp in tree.body if isinstance(imp, ast.Import) for a in imp.names}
        imported |= {a.name.split(".")[0] for imp in tree.body if isinstance(imp, ast.ImportFrom) for a in imp.names}
        assert "tempfile" not in imported, "this module imports tempfile, the shape the ruling forbids here"
        assert "memfd_create" in reached, "the holder no longer takes the ruled route"
        src = inspect.getsource(SiemSenderIdentity)
        assert "MFD_CLOEXEC" in src, "a credential descriptor that survives an exec is a leak into a child"
        assert SIEM_SENDER_MEMFD_NAME == "venya-siem-sender"

    def test_no_descriptor_outlives_the_load(self, tmp_path, pki, port):
        """The fd is closed inside `load_into`, so the key is reachable for one call and not for one session.

        `os.close` in a `finally` is the mechanism; the count of open descriptors is the instrument, and it
        could have returned the opposite answer (a leak) because the same code opens one fd per load.
        """
        config, _identity = _stream(tmp_path, pki)

        def open_fds():
            return {int(name) for name in os.listdir("/proc/self/fd") if name.isdigit()}

        before = open_fds()
        ctx = config.build_tls_context()
        leaked = open_fds() - before
        assert leaked == set(), f"a descriptor outlived the load: {sorted(leaked)}"
        # And the context is still good: the very next session presents the credential to a demanding sink.
        assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname is True

    def test_destroy_drops_the_half_and_the_next_attempt_mints_again(self, tmp_path, pki, port, collector):
        config, identity = _stream(tmp_path, pki)
        assert SiemSender(config).send_lines([_line()]) == 1
        assert identity.credential is not None
        identity.destroy()
        assert identity.credential is None, "destroy left the private half reachable"
        assert SiemSender(config).send_lines([_line(2)]) == 1
        assert identity.mint_count == 2, "a destroyed credential came back without a mint"

    def test_a_naive_bound_is_refused_rather_than_compared(self, pki):
        """Root §13 at the one place this leg holds a datetime: the shape is checked, not assumed."""
        with pytest.raises(ValueError, match="offset-aware"):
            SiemSenderCredential(
                cert_pem=pki["cert_pem"], key_pem=pki["key_pem"], not_after=datetime.now(UTC).replace(tzinfo=None)
            )

    def test_a_credential_missing_either_half_is_refused(self, pki):
        """The conjunction that used to fail open at a path pair now fails closed at a byte pair."""
        for cert_pem, key_pem in ((b"", pki["key_pem"]), (pki["cert_pem"], b"")):
            with pytest.raises(ValueError, match="certificate half AND a key half"):
                SiemSenderCredential(cert_pem=cert_pem, key_pem=key_pem, not_after=pki["not_after"])

    def test_a_non_callable_mint_and_a_zero_margin_are_refused(self, pki):
        with pytest.raises(TypeError, match="callable mint"):
            SiemSenderIdentity("not-a-mint")
        with pytest.raises(ValueError, match="zero margin"):
            SiemSenderIdentity(lambda: (b"x", b"y", pki["not_after"]), margin_seconds=0)


# -------------------------------------------------------------------------------------------
# cl.5 — the margin re-mints; an unmintable sender lapses
# -------------------------------------------------------------------------------------------


class TestProactiveRemint:
    def test_inside_the_margin_the_next_attempt_mints_again_and_stays_armed(self, tmp_path, pki, port, collector):
        """`now >= notAfter - margin` on an attempt: a new credential, a delivered row, no give-up.

        A lapse and a re-mint read alike for one attempt — the sink gets a row either way — and differ on
        the destination state and the announcement list, so both are asserted beside the count.
        """
        inside = pki["not_after"] - timedelta(seconds=SIEM_SENDER_REMINT_MARGIN_SECONDS // 2)
        config, identity = _stream(tmp_path, pki, clock=lambda: inside)
        drain = SiemDrain(
            emitter=_emitter(1),
            transports={"syslog": SiemSyslogTransport(SiemSender(config))},
            settings_provider=lambda: SiemDeliverySettings(delivery_attempt_bound=1),
        )
        out = drain.cycle()
        assert identity.mint_count == 1, "the margin passed without a re-mint"
        assert drain.state("syslog").lapsed is False, "the margin was answered with a lapse"
        assert [a["event_type"] for a in out.announcements] == [], out.announcements
        assert out.cleared_rows == 1, out

    def test_outside_the_margin_one_credential_serves_every_attempt(self, tmp_path, pki, port, collector):
        """The paired negative that keeps the margin from being a retry timer in disguise.

        Seven days out on a 30-day leaf is far enough that a rule which re-minted on every call, or on every
        failure, reddens here — and one hour out would not, which is why the number is stated.
        """
        fresh = pki["not_after"] - timedelta(days=7)  # outside the one-day margin
        config, identity = _stream(tmp_path, pki, clock=lambda: fresh)
        sender = SiemSender(config)
        for i in range(3):
            assert sender.send_lines([_line(i + 1)]) == 1
        assert identity.mint_count == 1, "a live credential was replaced on no rule at all"
        assert len(collector.peers) == 3

    def test_the_margin_is_one_day_and_lives_in_one_place(self):
        """The number, and the fact that no call site restates it.

        The second half is the rule the rest of this surface keeps for its own constants (`R-2950`'s
        discipline): the default on the signature is the NAME, so a caller that moves the constant moves
        every arm, and a caller that inlined 86400 shows up here as a red.
        """
        import sys
        import textwrap

        assert SIEM_SENDER_REMINT_MARGIN_SECONDS == 24 * 60 * 60
        signature = inspect.getsource(SiemSenderIdentity.__init__)
        assert (
            "margin_seconds: float = SIEM_SENDER_REMINT_MARGIN_SECONDS" in signature
        ), "the margin is no longer taken from its one constant by name"
        assert "86400" not in textwrap.dedent(inspect.getsource(sys.modules[SiemSenderIdentity.__module__]))

    def test_a_mint_that_is_already_past_its_bound_is_refused_not_carried(self, tmp_path, pki, port):
        """Clock-and-CA disagreement is the one expired case a re-mint cannot fix, so it names itself."""
        stale = pki["not_after"] - timedelta(seconds=1)
        config, identity = _stream(
            tmp_path,
            pki,
            mint=lambda: (pki["cert_pem"], pki["key_pem"], stale),
            clock=lambda: stale + timedelta(days=1),
        )
        with pytest.raises(SiemSenderUnmintable, match="past its own notAfter"):
            SiemSender(config).send_lines([_line()])
        assert identity.credential is None, "a refused credential stayed held"

    def test_a_deployment_ca_that_raises_is_announced_as_a_registration_problem(self, tmp_path, pki, port):
        """No new event class, and the right one of the two shipped ones (`R-3171` cl.5, cl.6)."""

        def unmintable():
            raise RuntimeError("CA unusable")

        config, _identity = _stream(tmp_path, pki, mint=unmintable)
        transport = SiemSyslogTransport(SiemSender(config))
        with pytest.raises(SiemHandshakeFailure) as excinfo:
            transport.send_rows(_emitter(1).take_pending(), timeout_seconds=2.0)
        assert "CA unusable" in str(excinfo.value), "the refusal lost the reason the CA gave"


# -------------------------------------------------------------------------------------------
# cl.6 / N6 — refused and announced, while a live sender still transacts
# -------------------------------------------------------------------------------------------


class _LiveArm:
    """The other destination on the same core: always delivers, so the pair is gradable."""

    def __init__(self):
        self.batches = []

    @property
    def dial_target(self):
        return ("live.test", 6514)

    def send_rows(self, rows, *, timeout_seconds):
        self.batches.append([row.event_id for row in rows])
        return len(rows)


class TestUnmintableLapsesBesideALiveSender:
    def test_n6_the_dead_arm_lapses_and_is_announced_while_the_live_arm_clears(self, tmp_path, pki):
        """The mandatory pair from `R-3171` cl.6: enforcement-shaped silence cannot pass.

        One core, two destinations, an attempt bound of one. The arm whose sender cannot be minted reaches
        the shipped terminal state and says so in its own audit row; the arm that can keeps transacting and
        the buffer clears for it. A build that refused everything would satisfy the first half and fail
        this one, which is exactly the failure `R-3155`'s method was adopted to prevent.
        """

        def unmintable():
            raise RuntimeError("deployment CA unusable")

        dead_config, _ = _stream(tmp_path, pki, mint=unmintable)
        live = _LiveArm()
        emitter = _emitter(2)
        drain = SiemDrain(
            emitter=emitter,
            transports={"syslog": SiemSyslogTransport(SiemSender(dead_config)), "webhook": live},
            settings_provider=lambda: SiemDeliverySettings(delivery_attempt_bound=1),
        )
        first = drain.cycle()
        names = [a["event_type"] for a in first.announcements]
        assert HANDSHAKE_FAILURE_EVENT_TYPE in names, names
        assert DELIVERY_GAVE_UP_EVENT_TYPE in names, "the dead arm never reached the shipped terminal state"
        assert drain.state("syslog").lapsed is True
        gave_up = next(a for a in first.announcements if a["event_type"] == DELIVERY_GAVE_UP_EVENT_TYPE)
        assert gave_up["fields"]["destination"] == "syslog"
        assert gave_up["fields"]["destination_state"] == "lapsed"
        assert gave_up["fields"]["last_error_class"] == ERROR_CLASS_HANDSHAKE
        assert gave_up["fields"]["attempt_count"] == 1
        assert live.batches == [[1, 2]], "the live arm was silenced by its neighbour's missing credential"
        assert first.cleared_rows == 2, f"a lapsed arm held the buffer open: {first}"

    def test_the_live_arm_recovers_its_neighbour_without_a_second_state(self, tmp_path, pki, port, collector):
        """`resumed` is the closure of the same lapse, so no second state was invented for this leg.

        The sink is the same demanding listener; the mint stops raising between the two cycles.
        """
        state = {"broken": True}

        def mint():
            if state["broken"]:
                raise RuntimeError("deployment CA unusable")
            return (pki["cert_pem"], pki["key_pem"], pki["not_after"])

        config, identity = _stream(tmp_path, pki, mint=mint)
        drain = SiemDrain(
            emitter=_emitter(1),
            transports={"syslog": SiemSyslogTransport(SiemSender(config))},
            settings_provider=lambda: SiemDeliverySettings(delivery_attempt_bound=1),
        )
        first = drain.cycle()
        assert drain.state("syslog").lapsed is True
        assert [a["event_type"] for a in first.announcements] == [
            HANDSHAKE_FAILURE_EVENT_TYPE,
            DELIVERY_GAVE_UP_EVENT_TYPE,
        ], first.announcements

        state["broken"] = False
        emitter = drain._emitter
        for row in _rows(1)[1:]:
            emitter.offer(row)
        emitter.offer(_rows(1)[0] | {"id": 9})
        # A lapsed destination is re-dialled on the shipped cap, and the next confirmation closes the hole.
        second = drain.cycle()
        assert identity.mint_count == 1, second
        resumed = [a for a in second.announcements if a["event_type"] == DELIVERY_GAVE_UP_EVENT_TYPE]
        assert resumed and resumed[0]["fields"]["destination_state"] == "resumed", second.announcements
        assert drain.state("syslog").lapsed is False
