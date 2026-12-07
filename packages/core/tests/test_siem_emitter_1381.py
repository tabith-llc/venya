# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Cells for the SIEM emitter face — leg 1381 (`R-2940/2941/2942/2943/2950`).

Ruled faces pinned here, one per line of the spec's proof list:
envelope shape · id carriage · BOTH class negatives (`R-2943` cl.2 — "a leg that ships the
control without both is not done") · TLS refusal at the three fault states against a REAL TLS
peer (`R-2941` cl.3's 1330 fault table: expired leaf, wrong CA, hostname mismatch) · gap-event
span arithmetic (`R-2950` B).

Every test drives the shipped module — no paraphrase, no stub of the code under test. The TLS
server is a real socket listener with real certificates; verification is ON at both ends of
every cell here, and one cell exists precisely to prove there is no way to turn it off.
"""

import ipaddress
import json
import logging
import socket
import ssl
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from core.siem_stream import (
    DEFAULT_SELECTED_CLASSES,
    GAP_EVENT_TYPE,
    SIEM_TLS_PORT,
    SiemEmitter,
    SiemSender,
    SiemSenderIdentity,
    SiemStreamConfig,
    build_gap_event_fields,
    classify_event_type,
    frame_octet_count,
    parse_frames,
    serialize_event,
)
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

TS = datetime(2026, 11, 15, 17, 31, 49, 123456, tzinfo=UTC)


def row(event_id=4821, event_type="command_executed", user_id="u-7f3a", fields=None, ts=TS):
    return {
        "id": event_id,
        "event_type": event_type,
        "user_id": user_id,
        "fields": {"executor": "<executor-host>"} if fields is None else fields,
        "timestamp": ts,
    }


# ---------- envelope shape (R-2940 cl.1–2) ----------


def test_envelope_is_rfc5424_with_json_in_msg_and_no_sd_fields():
    line = serialize_event(
        event_id=4821,
        event_type="command_executed",
        user_id="u-7f3a",
        fields={"executor": "<executor-host>", "rotation": "ca-2026-11"},
        timestamp=TS,
        source_host="core-a",
    )
    assert line.startswith("<14>1 2026-11-15T17:31:49.123456+00:00 core-a venya-core - - - ")
    payload = json.loads(line[line.index(" - - - ") + 7 :])
    assert payload["event_type"] == "command_executed" and payload["id"] == 4821
    # structured-data slot is exactly `-`: NONE of our fields ride in SD (`R-2940` cl.1)
    assert "[" not in line[: line.index(" - - - ")]


def test_utc_offset_aware_datetimes_survive_the_wire():
    line = serialize_event(
        event_id=1,
        event_type="credential_revoked",
        user_id=None,
        fields=None,
        timestamp=TS,
        source_host="core-a",
    )
    payload = json.loads(line[line.index(" - - - ") + len(" - - - ") :])
    assert payload["timestamp"].endswith("+00:00")
    parsed = datetime.fromisoformat(payload["timestamp"])
    assert parsed.utcoffset() == timedelta(0)


def test_naive_datetime_is_refused_not_emitted():
    # Deliberately naive INPUT — the cell proves the emitter REFUSES it (root §13 is the rule the
    # product enforces; a test of an enforcement must be able to hand over the violation). The
    # suppression is local, reasoned, and the value never reaches an emit path: it raises.
    naive = datetime(2026, 11, 15, 17, 0, 0)  # noqa: DTZ001 — negative-test fixture, naive on purpose
    assert naive.tzinfo is None
    with pytest.raises(ValueError, match="offset-aware"):
        serialize_event(
            event_id=1,
            event_type="credential_revoked",
            user_id="u",
            fields=None,
            timestamp=naive,
            source_host="core-a",  # naive on purpose
        )


def test_absent_is_null_and_empty_is_empty_string_both_ways():
    absent = serialize_event(
        event_id=2,
        event_type="credential_revoked",
        user_id=None,
        fields=None,
        timestamp=TS,
        source_host="core-a",
    )
    empty = serialize_event(
        event_id=2,
        event_type="credential_revoked",
        user_id="",
        fields={},
        timestamp=TS,
        source_host="core-a",
    )
    pa = json.loads(absent[absent.index(" - - - ") + 7 :])
    pe = json.loads(empty[empty.index(" - - - ") + 7 :])
    assert pa["user_id"] is None and pa["fields"] is None
    assert pe["user_id"] == "" and pe["fields"] == {}
    # the distinction the three parse recipes key on (`R-2940` cl.2) is preserved in the BYTES
    assert '"user_id":null' in absent and '"user_id":""' in empty


def test_octet_count_frame_bounds_the_parse():
    line = serialize_event(
        event_id=3,
        event_type="credential_revoked",
        user_id="u",
        fields=None,
        timestamp=TS,
        source_host="core-a",
    )
    frame = frame_octet_count(line)
    count, _, body = frame.partition(b" ")
    assert int(count) == len(body)
    assert not frame.endswith(b"\n")  # RFC 5425: the length prefix IS the delimiter


def test_embedded_nl_cr_and_brackets_arrive_whole_counted_by_length():
    """`R-2955` cl.3 acceptance, and the reason trailer framing is refused: a JSON body carrying
    NL, CR, or bracket characters must arrive WHOLE because the parse is by LENGTH, not by
    delimiter. Built at the frame layer (the shipped `frame_octet_count` + `parse_frames`), which
    is the layer the ruling speaks to."""
    body = '{"id":3,"note":"line1' + chr(10) + "line2" + chr(13) + chr(10) + '] [ keep","fields":{"a":"x"}}'
    assert "\n" in body and "\r" in body and "[" in body and "]" in body
    stream = frame_octet_count(body) + frame_octet_count('{"id":4}')
    frames = parse_frames(stream)
    assert frames[0] == body  # every byte, delimiters and all, counted
    assert frames[1] == '{"id":4}'  # the second frame starts exactly where the count said


def test_mis_set_length_is_refused_loudly_never_resynchronised():
    """`R-2955` cl.3 PAIRED NEGATIVE: a declared length that does not deliver is a RAISE, and the
    parser does not skip ahead to find a plausible next frame — resyncing is the trailer ambiguity
    under another name."""
    with pytest.raises(ValueError, match="refusing to resynchronise"):
        parse_frames(b"999 short body")  # declared 999, only 10 available
    with pytest.raises(ValueError, match="refusing to resynchronise"):
        parse_frames(b"xx no-length-prefix")  # non-numeric prefix
    with pytest.raises(ValueError, match="refusing to resynchronise"):
        parse_frames(b"5 abc")  # truncated final frame


# ---------- id carriage (R-2942: carried, never re-minted) ----------


def test_ledger_id_is_carried_byte_into_the_wire_object():
    emitted = SiemEmitter(selected_classes=DEFAULT_SELECTED_CLASSES, max_buffer_size=10, source_host="core-a")
    line = emitted.offer(row(event_id=900100))
    payload = json.loads(line[line.index(" - - - ") + 7 :])
    assert payload["id"] == 900100  # exact carry, not a re-mint
    assert isinstance(payload["id"], int)


def test_emitter_mints_no_ids_at_all():
    """The gap event row this module builds carries NO id — its id arrives when the ledger
    inserts it (`R-2942` cl.1: minted at insert, in the ledger, by the ledger)."""
    emitted = SiemEmitter(selected_classes=DEFAULT_SELECTED_CLASSES, max_buffer_size=1, source_host="core-a")
    emitted.offer(row(event_id=10))
    gap_row = None
    emitted.offer(row(event_id=11))  # overflows: id 10 dropped
    gap_row = emitted.gap_event_row(first_id_after=12)
    assert "id" not in gap_row


# ---------- class selection control — BOTH negatives are obligations (R-2943 cl.2) ----------


def test_negative_1_unselected_class_produces_ZERO_bytes_not_empty_ones():
    """Default face: informational OFF. The unselected class must produce no line AT ALL —
    not a blank, not a suppressed marker: ZERO. `execution_session_created` is the shipped
    informational member."""
    assert classify_event_type("execution_session_created") == "informational"
    emitted = SiemEmitter(selected_classes=DEFAULT_SELECTED_CLASSES, max_buffer_size=100, source_host="core-a")
    out = emitted.offer(row(event_type="execution_session_created", event_id=42))
    assert out is None
    assert emitted.pending_lines() == []  # nothing entered the buffer: zero bytes on the wire path


def test_negative_2_selection_changes_nothing_else_no_reorder_no_reformat():
    """The SAME two selected rows produce BYTE-IDENTICAL lines and the SAME order whether or not
    informational is also selected. Selection is a filter at the export point — never a reformatter
    and never a reorder."""
    rows = [row(event_id=1, event_type="command_executed"), row(event_id=2, event_type="credential_revoked")]

    def export(selected):
        e = SiemEmitter(selected_classes=selected, max_buffer_size=100, source_host="core-a")
        for r in rows:
            e.offer(r)
        return e.pending_lines()

    without = export(DEFAULT_SELECTED_CLASSES)
    with_info = export(DEFAULT_SELECTED_CLASSES + ("informational",))
    assert with_info == without  # byte-for-byte equal, order included


def test_informational_selectable_ships_it_unchanged():
    e = SiemEmitter(
        selected_classes=DEFAULT_SELECTED_CLASSES + ("informational",),
        max_buffer_size=100,
        source_host="core-a",
    )
    line = e.offer(row(event_id=7, event_type="execution_session_created"))
    assert line is not None
    payload = json.loads(line[line.index(" - - - ") + 7 :])
    assert payload["id"] == 7


#: Names the emitter must suppress: the synthetic one this cell was written with, and nothing else.
#: `relay_refused`, `egress_denied` and `egress_log_unreadable` were listed here while the schema page
#: parked them; `R-3027` cl.3 adopted all three onto `security`, so they now ship bytes when an
#: operator selects that class and are pinned by
#: `test_siem_class_map_1402.py::test_T1402_the_adopted_name_ships_only_when_security_is_selected`.
#: A name that is in no class at all still owes the pair below, which is why the synthetic stays.
_SUPPRESSED_NAMES = ("brand_new_event_nobody_enumerated_yet",)


@pytest.mark.parametrize("event_type", _SUPPRESSED_NAMES)
def test_unenumerated_type_suppresses_zero_bytes_with_a_loud_counted_statement(event_type):
    """`R-2956` first obliged negative — and the reversal of the leg-1381 judgement call this seat
    flagged and the lead decided: an unknown type maps to NO class, an allowlist control does not
    select it, and NOTHING goes on the wire. Suppression is never silent: a counted WARNING names
    the type and points at the doc-first order. Fail-shipped here would invert an allowlist into a
    denylist on a new disclosure path (`R-2674` cl.5, root §2/§4) — refused.

    Written over the names the emitter has never heard of, because an unenumerated type is the state where a
    leg later ships bytes for it by accident: a name in no class is suppressed on the same rule as a name
    nobody has ever enumerated, and the wire cannot tell them apart. The three names this list used to carry
    are gone from it — `R-3027` cl.3 assigned them to `security`, and an assigned name is no longer suppressed
    by anything but its own class selection.
    """
    emitted = SiemEmitter(selected_classes=DEFAULT_SELECTED_CLASSES, max_buffer_size=100, source_host="core-a")
    assert classify_event_type(event_type) is None
    assert emitted.offer(row(event_type=event_type, event_id=99)) is None
    assert emitted.pending_lines() == []  # ZERO bytes: not blank lines, not a suppressed marker


def test_suppression_statement_is_counted_and_names_the_type(caplog):
    """The loudness is PER SUPPRESSED ROW with the cumulative count (`R-2958` cl.2, amending the
    #651-style edge latch this cell used to pin).

    The shipped latch printed one line per distinct TYPE carrying the count as of that line, so two
    suppressions of the same type said "1 unenumerated line(s)" while the same process's counter read
    2 — and at 500 it would still have said 1. A durable artifact that contradicts the live counter
    beside it is not a quiet log, it is a wrong one. #651's edge discipline was earned against
    attacker-shaped flood load; this trigger population is a deploy fault, rare and bounded, and it is
    precisely the moment a loud signal exists to be loud.
    """
    emitted = SiemEmitter(selected_classes=DEFAULT_SELECTED_CLASSES, max_buffer_size=100, source_host="core-a")
    with caplog.at_level(logging.WARNING, logger="venya.siem.emitter"):
        emitted.offer(row(event_type="mystery_type", event_id=1))
        emitted.offer(row(event_type="mystery_type", event_id=2))
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 2, f"one statement per suppressed row, got {len(warnings)}"
    msgs = [r.getMessage() for r in warnings]
    assert all("mystery_type" in m and "ZERO bytes" in m for m in msgs)
    # the count each line carries is the RUNNING total, not 1 forever
    assert "1 unenumerated line(s)" in msgs[0]
    assert "2 unenumerated line(s)" in msgs[1]
    assert emitted.unknown_suppressed_total == 2


def test_unknown_suppressed_alongside_shipped_leaves_selected_lines_byte_identical():
    """`R-2956` second obliged negative (same two-face shape `R-2943` cl.2 requires of the control
    itself): suppression of an unenumerated type changes NOTHING else — no reorder, no reformat of
    the selected shipped lines."""
    known = [row(event_id=1, event_type="command_executed"), row(event_id=2, event_type="credential_revoked")]
    interleaved = [known[0], row(event_id=99, event_type="not_enumerated"), known[1]]

    def export(rows):
        e = SiemEmitter(selected_classes=DEFAULT_SELECTED_CLASSES, max_buffer_size=100, source_host="core-a")
        for r in rows:
            e.offer(r)
        return e.pending_lines()

    assert export(interleaved) == export(known)  # order and bytes of shipped lines unchanged
    e2 = SiemEmitter(selected_classes=DEFAULT_SELECTED_CLASSES, max_buffer_size=100, source_host="core-a")
    e2.offer(row(event_id=99, event_type="not_enumerated"))
    assert e2.dropped_total == 0  # suppression is not a drop: the gap event stays for real loss


def test_selected_classes_validated_against_the_enumeration():
    ca = Path("/tabith/work5/README.md")  # any existing file serves: this cell is about the classes
    with pytest.raises(ValueError, match="unknown event class"):
        SiemStreamConfig(
            collector_host="siem.example", ca_cert_path=str(ca), selected_classes=("administrative", "everything")
        )


# ---------- gap event: count + SPAN boundary (R-2950 B) ----------


def test_gap_event_span_arithmetic_names_count_and_boundaries():
    fields = build_gap_event_fields(dropped_count=3, last_id_before=10, first_id_after=14)
    assert fields == {
        "dropped_count": 3,
        "last_id_before": 10,
        "first_id_after": 14,
        "counter_scope": "process",
    }


def test_gap_event_refuses_zero_drop_and_unordered_span():
    with pytest.raises(ValueError, match="at least one"):
        build_gap_event_fields(dropped_count=0, last_id_before=5, first_id_after=6)
    with pytest.raises(ValueError, match="ordered"):
        build_gap_event_fields(dropped_count=1, last_id_before=9, first_id_after=9)


def test_overflow_drops_oldest_counts_it_and_the_gap_row_carries_the_span():
    e = SiemEmitter(selected_classes=DEFAULT_SELECTED_CLASSES, max_buffer_size=2, source_host="core-a")
    for i in (10, 11, 12):
        e.offer(row(event_id=i, event_type="credential_revoked"))
    assert e.dropped_total == 1
    gap = e.gap_event_row(first_id_after=13)
    assert gap["event_type"] == GAP_EVENT_TYPE
    assert gap["fields"]["dropped_count"] == 1
    assert gap["fields"]["last_id_before"] == 10  # the OLDEST dropped, exactly as measured at 1330/1372
    assert gap["fields"]["first_id_after"] == 13
    assert gap["fields"]["counter_scope"] == "process"  # the honesty clause: per-PROCESS, stated


def test_gap_class_is_security_so_the_default_face_ships_it():
    assert classify_event_type(GAP_EVENT_TYPE) == "security"


# ---------- TLS peers on ephemeral ports, verification never disabled (R-2941, root §4) ----------

# Real TLS peer fixtures: one CA, one good leaf, one expired leaf, one leaf signed by a DIFFERENT
# CA, one leaf whose SAN does not cover the dial target. Generated with the shipped cryptography
# dependency at session start; no cert files persist beyond tmp_path.


def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _cert(key, subj_cn, san, ca_key=None, ca_cert=None, not_after=None):
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subj_cn)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject if ca_cert is not None else subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(UTC) - timedelta(days=1))
        .not_valid_after(not_after or datetime.now(UTC) + timedelta(days=30))
        .add_extension(san, critical=False)
    )
    signing_key = ca_key if ca_key is not None else key
    return builder.sign(signing_key, hashes.SHA256())


@pytest.fixture(scope="module")
def tls_fixture(tmp_path_factory):
    d = tmp_path_factory.mktemp("siem1381tls")
    ca_key, ca2_key = _key(), _key()
    self_san = x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))])
    ca = _cert(ca_key, "siem-test-ca", x509.BasicConstraints(ca=True, path_length=None))
    ca2 = _cert(ca2_key, "siem-other-ca", x509.BasicConstraints(ca=True, path_length=None))
    leaf_key = _key()
    leaf = _cert(leaf_key, "collector", self_san, ca_key, ca)
    expired_key = _key()
    expired = _cert(expired_key, "collector", self_san, ca_key, ca, not_after=datetime.now(UTC) - timedelta(hours=1))
    wrongca_key = _key()
    wrongca = _cert(wrongca_key, "collector", self_san, ca2_key, ca2)
    othername_key = _key()
    othername = _cert(
        othername_key, "collector", x509.SubjectAlternativeName([x509.DNSName("siem.invalid.example")]), ca_key, ca
    )

    def write(name, key, crt):
        kp = d / f"{name}.key"
        cp = d / f"{name}.crt"
        kp.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
        )
        cp.write_bytes(crt.public_bytes(serialization.Encoding.PEM))
        return str(cp), str(kp)

    files = {
        "ca": str(d / "ca.crt"),
        "ca2": str(d / "ca2.crt"),
        "good": write("good", leaf_key, leaf),
        "expired": write("expired", expired_key, expired),
        "wrongca": write("wrongca", wrongca_key, wrongca),
        "othername": write("othername", othername_key, othername),
    }
    ca_p = Path(files["ca"])
    ca_p.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    Path(files["ca2"]).write_bytes(ca2.public_bytes(serialization.Encoding.PEM))
    return files


class _FaultPeer:
    """A REAL TLS listener on 127.0.0.1 presenting `which`'s cert, on an EPHEMERAL port — the
    `iid 842` pattern: bind port 0, read the port from `getsockname()`, and the cell moves the
    module constant `SIEM_TLS_PORT` to it before it builds its sender. The cell still dials the
    port the module constant names — a transport that could be aimed elsewhere fails this."""

    def __init__(self, tls_fixture, which):
        cert, key = tls_fixture[which]
        self._srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._srv_ctx.load_cert_chain(cert, key)
        self.received = bytearray()
        self._gate = threading.Condition()
        self._done = threading.Event()
        self._listener = socket.socket()
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(1)
        self.port = self._listener.getsockname()[1]
        self._t = threading.Thread(target=self._serve, daemon=True)
        self._t.start()

    def _serve(self):
        try:
            conn, _ = self._listener.accept()
            with self._srv_ctx.wrap_socket(conn, server_side=True) as tls:
                while not self._done.is_set():
                    try:
                        chunk = tls.recv(4096)
                    except (OSError, ssl.SSLError):
                        break
                    if not chunk:
                        break
                    with self._gate:
                        self.received.extend(chunk)
                        self._gate.notify_all()
        except (OSError, ssl.SSLError):
            pass  # handshake refused client-side: that IS the fault-state face
        finally:
            try:
                self._listener.close()
            except OSError:
                pass

    def wait_for_bytes(self, timeout=3.0):
        deadline = datetime.now(UTC) + timedelta(seconds=timeout)
        with self._gate:
            while not self.received and datetime.now(UTC) < deadline:
                self._gate.wait(0.1)
            return bytes(self.received)

    def close(self):
        self._done.set()
        try:
            self._listener.close()
        except OSError:
            pass
        self._t.join(timeout=2)


def _config(tls_fixture, ca="ca"):
    """An armed config WITH a sender identity, as `iid 842` makes every armed stream carry.

    The four cells below grade the COLLECTOR\'s leaf (expired, wrong CA, hostname mismatch, good), and the
    sender now always presents a credential of its own: this fixture\'s CA-signed `good` pair stands in for
    the leaf `CAManager.mint_siem_sender_leaf` produces on a deployment, held as bytes the way the holder
    holds them. The peer never checks it, so the fault table\'s verdicts are unchanged.
    """
    cert_pem = Path(tls_fixture["good"][0]).read_bytes()
    key_pem = Path(tls_fixture["good"][1]).read_bytes()
    not_after = x509.load_pem_x509_certificate(cert_pem).not_valid_after_utc
    config = SiemStreamConfig(collector_host="127.0.0.1", ca_cert_path=tls_fixture[ca])
    config.attach_sender_identity(SiemSenderIdentity(lambda: (cert_pem, key_pem, not_after)))
    return config


class TestTlsFaultStates:
    """The 1330 fault table's three states as ACCEPTANCE cases (`R-2941` cl.3): the emitter must
    refuse each — and refuse with a REAL TLS peer, because a green unit run is not sufficient for
    transport (§3)."""

    def _expect_refusal(self, monkeypatch, tls_fixture, which, ca="ca"):
        peer = _FaultPeer(tls_fixture, which)
        monkeypatch.setattr("core.siem_stream.SIEM_TLS_PORT", peer.port)
        try:
            with pytest.raises(ssl.SSLError):
                SiemSender(_config(tls_fixture, ca=ca)).send_lines(
                    [
                        serialize_event(
                            event_id=1,
                            event_type="credential_revoked",
                            user_id="u",
                            fields=None,
                            timestamp=TS,
                            source_host="core-a",
                        )
                    ]
                )
            assert peer.wait_for_bytes(timeout=0.5) == b""  # nothing reached the collector
        finally:
            peer.close()

    def test_expired_leaf_is_refused(self, tls_fixture, monkeypatch):
        self._expect_refusal(monkeypatch, tls_fixture, "expired")

    def test_wrong_ca_is_refused(self, tls_fixture, monkeypatch):
        # trust the good CA; the peer presents a leaf the good CA never signed
        self._expect_refusal(monkeypatch, tls_fixture, "wrongca")

    def test_hostname_mismatch_is_refused(self, tls_fixture, monkeypatch):
        # the leaf is CA-valid but its SAN is siem.invalid.example, not the dial target 127.0.0.1
        self._expect_refusal(monkeypatch, tls_fixture, "othername")

    def test_good_leaf_delivers_over_6514(self, tls_fixture, monkeypatch):
        peer = _FaultPeer(tls_fixture, "good")
        monkeypatch.setattr("core.siem_stream.SIEM_TLS_PORT", peer.port)
        line = serialize_event(
            event_id=5, event_type="credential_revoked", user_id="u", fields=None, timestamp=TS, source_host="core-a"
        )
        try:
            n = SiemSender(_config(tls_fixture)).send_lines([line])
            assert n == 1
            assert frame_octet_count(line) in peer.wait_for_bytes()
        finally:
            peer.close()


def test_transport_has_no_port_or_plaintext_knob():
    """`R-2941` refusal face by construction: the port is a module constant, the config has no
    port field, no scheme in the host, and the context builder exposes no verification-off
    parameter. A field named port or a scheme must not load."""
    with pytest.raises(ValueError, match="bare host"):
        SiemStreamConfig(collector_host="tls://127.0.0.1", ca_cert_path="/tabith/work5/README.md")
    with pytest.raises(ValueError, match="bare host"):
        SiemStreamConfig(collector_host="127.0.0.1:514", ca_cert_path="/tabith/work5/README.md")
    assert "port" not in SiemStreamConfig.model_fields  # nothing to configure = nothing to escape
    assert SIEM_TLS_PORT == 6514
    import inspect

    src = inspect.getsource(SiemStreamConfig.build_tls_context)
    assert "verify_mode = ssl.CERT_REQUIRED" in src and "check_hostname = True" in src
    sender_src = inspect.getsource(SiemSender)
    assert "CERT_NONE" not in sender_src and "VERIFY_NONE" not in sender_src and "unverified" not in sender_src
