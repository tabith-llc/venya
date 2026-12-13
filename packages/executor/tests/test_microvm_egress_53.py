# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""The #53 phase B3 egress pair: one policy, two enforcement faces, one record.

Design §5 makes the guest's only network path the bridge that terminates at
the proxy and the forwarder, and §6 names the paired negatives this file
carries: an allowlisted destination passes, a denied one is refused, an empty
or missing allowlist fails closed, a non-allowlisted name is refused with the
refusal RECORDED, and a refusal written by the proxy reads back through the
EXISTING refusal-record path. Every arm carries its positive control beside
it, so a refusal that refuses everyone is visible: the same running pair that
denies one destination pipes another.

The load-bearing cells are the AGREEMENT cells, in the sense
``test_microvm_protocol_53.py`` gives the word:

* the read-back cells write through the REAL proxy refusal path and read
  through the SHIPPED reader (``proxy_egress_log_outcome``) — if either side
  drifts, the cell fails; and the read-back cell fails when the write path is
  stubbed, because it asserts on the record the real write produced;
* the coherence cell resolves an allowlisted name through the forwarder and
  then connects the proxy to the address that name answered to — the file
  spells no IP, so the admission can only come from the resolved set, and the
  cell fails the moment the two faces stop being one policy.

Everything physical here is a loopback socket with a bounded timeout in the
command; no probe outlives its cell.
"""

from __future__ import annotations

import ipaddress
import json
import socket
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from executor.egress_filter import EGRESS_LOG_CLEAR, EGRESS_LOG_DENIED
from executor.strategies.microvm_egress import (
    MicrovmEgress,
    MicrovmEgressPolicy,
    RefusalRecordWriter,
)

RESOLVER = "192.0.2.53"
STUB_RESOLVER = "127.0.0.1"  # where the stub resolver fixture listens
SANDBOX = "venya-5342-cell"
ANSWER_IP = "127.0.0.2"  # the stub resolver's A record: loopback, and NOT the stub's own
# address, so the coherence cell's "the file spells no IP" stays true


# ---------------------------------------------------------------------------
# wire helpers — built here, not imported, so a test never trusts the module
# under test to build the packet it checks
# ---------------------------------------------------------------------------


def _query_for(name: str, *, qid: bytes = b"\x12\x34") -> bytes:
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    question = labels + b"\x00" + b"\x00\x01" + b"\x00\x01"  # QTYPE A, QCLASS IN
    return qid + b"\x01\x00" + b"\x00\x01" + b"\x00\x00\x00\x00\x00\x00" + question


def _a_rr(ip: str) -> bytes:
    return (
        b"\xc0\x0c"  # name: pointer to the question name at offset 12
        + b"\x00\x01"  # TYPE A
        + b"\x00\x01"  # CLASS IN
        + b"\x00\x00\x00\x3c"  # TTL
        + b"\x00\x04"
        + ipaddress.ip_address(ip).packed
    )


def _answer_to(query: bytes, ip: str) -> bytes:
    """One A-record answer: the query's ID and question, then the record."""
    return query[:2] + b"\x81\x80" + b"\x00\x01\x00\x01" + b"\x00\x00\x00\x00" + query[12:] + _a_rr(ip)


def _rcode(response: bytes) -> int:
    return response[3] & 0x0F


def _ancount(response: bytes) -> int:
    return int.from_bytes(response[6:8], "big")


def _write_allowlist(tmp_path: Path, entries: list[str], name: str = "allowlist.txt") -> Path:
    path = tmp_path / name
    path.write_text("\n".join(entries) + ("\n" if entries else ""))
    return path


def _read_record(path: Path) -> dict:
    return json.loads(path.read_text())


def _rows(path: Path) -> list[dict]:
    return _read_record(path)["blocked_hosts"]


def _policy(tmp_path: Path, entries: list[str], *, allowlist_path: Path | None = None, **kwargs) -> MicrovmEgressPolicy:
    return MicrovmEgressPolicy(
        sandbox_name=SANDBOX,
        allowlist_path=(allowlist_path if allowlist_path is not None else _write_allowlist(tmp_path, entries)),
        dns_resolver=RESOLVER,
        record_path=tmp_path / "refusals.json",
        **kwargs,
    )


@pytest.fixture
def echo_server():
    """A TCP server that echoes every byte back, on 127.0.0.2:0."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.2", 0))
    listener.listen(8)
    listener.settimeout(0.25)
    stopped = threading.Event()

    def serve():
        while not stopped.is_set():
            try:
                conn, _peer = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with conn:
                try:
                    while True:
                        chunk = conn.recv(65536)
                        if not chunk:
                            break
                        conn.sendall(chunk)
                except OSError:
                    pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    yield listener.getsockname()[:2]
    stopped.set()
    thread.join(timeout=2)
    listener.close()


@pytest.fixture
def stub_resolver():
    """A UDP resolver that answers every query with one A record; records what it saw."""
    seen: list[bytes] = []
    listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    listener.bind(("127.0.0.1", 0))
    listener.settimeout(0.25)
    stopped = threading.Event()

    def serve():
        while not stopped.is_set():
            try:
                data, peer = listener.recvfrom(4096)
            except TimeoutError:
                continue
            except OSError:
                break
            seen.append(data)
            listener.sendto(_answer_to(data, ANSWER_IP), peer)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    yield listener.getsockname()[1], seen
    stopped.set()
    thread.join(timeout=2)
    listener.close()


@pytest.fixture
def silent_resolver():
    """A UDP port that never answers: the upstream-that-does-not-answer face."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    listener.bind(("127.0.0.1", 0))
    yield listener.getsockname()[1]
    listener.close()


@pytest.fixture
def make_bundle(tmp_path):
    """Build started bundles under tmp_path and stop every one of them at teardown."""
    built: list[MicrovmEgress] = []

    def build(
        *,
        entries: list[str],
        record_name: str = "refusals.json",
        allowlist_path: Path | None = None,
        **kwargs,
    ) -> MicrovmEgress:
        bundle = MicrovmEgress(
            sandbox_name=SANDBOX,
            dns_resolver=kwargs.pop("dns_resolver", RESOLVER),
            record_path=tmp_path / record_name,
            allowlist_path=allowlist_path if allowlist_path is not None else _write_allowlist(tmp_path, entries),
            **kwargs,
        )
        bundle.start()
        built.append(bundle)
        return bundle

    yield build
    for bundle in built:
        bundle.stop()


def _connect(address: tuple[str, int], timeout: float = 5.0) -> socket.socket:
    sock = socket.create_connection(address, timeout=timeout)
    sock.settimeout(timeout)
    return sock


def _dns_query(address: tuple[str, int], query: bytes, timeout: float = 5.0) -> bytes:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(query, address)
        return sock.recvfrom(4096)[0]
    finally:
        sock.close()


# ---------------------------------------------------------------------------
# the policy face: one filter, one matcher, both faces
# ---------------------------------------------------------------------------


def test_allowlisted_destination_passes_the_policy_face(tmp_path):
    policy = _policy(tmp_path, ["198.51.100.7", "web-server-3"])
    assert policy.admits_destination("198.51.100.7")
    assert policy.admits_destination("web-server-3")


def test_destination_the_file_does_not_name_is_refused(tmp_path):
    policy = _policy(tmp_path, ["198.51.100.7", "web-server-3"])
    assert not policy.admits_destination("198.51.100.8")
    assert not policy.admits_name("notlisted.test")


def test_missing_allowlist_leaves_only_the_resolver(tmp_path):
    policy = _policy(tmp_path, [], allowlist_path=tmp_path / "no-such-file.txt")
    # The shipped fail-closed face: the resolver is the one thing left, and it
    # is admitted BECAUSE the file is empty — the positive control that keeps
    # this from reading as "refuses everyone, unconditionally".
    assert policy.admits_destination(RESOLVER)
    assert not policy.admits_destination("198.51.100.7")
    assert not policy.admits_name("example.com")


def test_empty_allowlist_leaves_only_the_resolver(tmp_path):
    policy = _policy(tmp_path, [])
    assert policy.admits_destination(RESOLVER)
    assert not policy.admits_destination("198.51.100.7")


def test_cidr_entry_admits_the_addresses_inside_it(tmp_path):
    policy = _policy(tmp_path, ["203.0.113.0/24"])
    assert policy.admits_destination("203.0.113.55")
    assert not policy.admits_destination("203.0.114.55")


def test_hostname_face_folds_case_and_the_root_dot(tmp_path):
    policy = _policy(tmp_path, ["Example.COM"])
    assert policy.admits_name("example.com")
    assert policy.admits_name("EXAMPLE.COM.")
    assert not policy.admits_name("example.org")


def test_resolved_address_is_admitted_because_the_name_is(tmp_path):
    policy = _policy(tmp_path, ["example.com"])
    assert not policy.admits_destination("203.0.113.7")
    response = _answer_to(_query_for("example.com"), "203.0.113.7")
    assert policy.note_resolved_ips(response) == 1
    assert policy.admits_destination("203.0.113.7")
    # The negative inside the cell: an address no admitted name answered to is
    # still refused — the resolved set carries answers, not wishes.
    assert not policy.admits_destination("198.51.100.9")


# ---------------------------------------------------------------------------
# the refusal record: the shape the shipped reader reads
# ---------------------------------------------------------------------------


def test_refusals_aggregate_per_host_with_aware_stamps(tmp_path):
    writer = RefusalRecordWriter(tmp_path / "refusals.json", SANDBOX)
    writer.record("example.invalid:443", "destination is not in the egress allowlist")
    writer.record("example.invalid:443", "destination is not in the egress allowlist")
    writer.record("other.invalid:80", "destination is not in the egress allowlist")
    rows = {row["host"]: row for row in _rows(writer.path)}
    assert set(rows) == {"example.invalid:443", "other.invalid:80"}
    row = rows["example.invalid:443"]
    assert row["vm_name"] == SANDBOX
    assert row["count_since"] == 2
    # The stamps the shipped reader parses: aware UTC, and `since` at or before `last_seen`.
    since = datetime.fromisoformat(row["since"])
    last_seen = datetime.fromisoformat(row["last_seen"])
    assert since.tzinfo is not None and last_seen.tzinfo is not None
    assert since <= last_seen
    assert row["reason"]


# ---------------------------------------------------------------------------
# the proxy face: real sockets, bounded
# ---------------------------------------------------------------------------


def test_allowlisted_connection_is_piped_both_ways(make_bundle, echo_server):
    host, port = echo_server
    bundle = make_bundle(entries=[host], proxy_destination_source=lambda conn: (host, port))
    with _connect(bundle.proxy_address) as client:
        client.sendall(b"ping")
        assert client.recv(4) == b"ping"
        client.sendall(b"pong")
        assert client.recv(4) == b"pong"
    assert _rows(bundle.policy.records.path) == []


def test_denied_connection_is_closed_and_recorded(make_bundle):
    bundle = make_bundle(
        entries=["198.51.100.7"],
        proxy_destination_source=lambda conn: ("example.invalid", 443),
    )
    with _connect(bundle.proxy_address) as client:
        assert client.recv(4096) == b""  # the transport close is the refusal face
    rows = _rows(bundle.policy.records.path)
    assert len(rows) == 1
    assert rows[0]["host"] == "example.invalid:443"
    assert rows[0]["vm_name"] == SANDBOX
    assert rows[0]["count_since"] == 1
    assert "allowlist" in rows[0]["reason"]


def test_second_refusal_of_the_same_host_aggregates(make_bundle):
    bundle = make_bundle(
        entries=["198.51.100.7"],
        proxy_destination_source=lambda conn: ("example.invalid", 443),
    )
    for _ in range(2):
        with _connect(bundle.proxy_address) as client:
            assert client.recv(4096) == b""
    rows = _rows(bundle.policy.records.path)
    assert len(rows) == 1  # one row per host, the vendor's aggregation face
    assert rows[0]["count_since"] == 2


def test_destination_that_cannot_be_named_fails_closed_without_a_record(make_bundle):
    bundle = make_bundle(
        entries=["198.51.100.7"],
        proxy_destination_source=lambda conn: None,
    )
    with _connect(bundle.proxy_address) as client:
        assert client.recv(4096) == b""
    # Nothing to name, so nothing recorded — the close IS the refusal, and the
    # record stays honest instead of carrying a row with no destination.
    assert _rows(bundle.policy.records.path) == []


def test_empty_allowlist_refuses_a_destination_the_file_does_not_name(make_bundle):
    bundle = make_bundle(
        entries=[],
        proxy_destination_source=lambda conn: ("198.51.100.7", 80),
    )
    with _connect(bundle.proxy_address) as client:
        assert client.recv(4096) == b""
    rows = _rows(bundle.policy.records.path)
    assert len(rows) == 1
    assert rows[0]["host"] == "198.51.100.7:80"


# ---------------------------------------------------------------------------
# the forwarder face: real UDP, the #557 empty answer, the record beside it
# ---------------------------------------------------------------------------


def test_allowlisted_name_resolves_through_the_forwarder(make_bundle, stub_resolver):
    stub_port, seen = stub_resolver
    bundle = make_bundle(entries=["example.com"], dns_resolver=STUB_RESOLVER, upstream_port=stub_port)
    query = _query_for("example.com")
    response = _dns_query(bundle.dns_address, query)
    assert response[:2] == query[:2]  # the ID, echoed
    assert _rcode(response) == 0
    assert _ancount(response) == 1
    assert response.endswith(ipaddress.ip_address(ANSWER_IP).packed)  # the upstream's record, relayed
    assert response[12 : len(query)] == query[12:]  # the question section, echoed before the record
    assert seen == [query]  # the upstream was asked — the positive control for the deny arms


def test_resolved_address_then_connects_the_two_faces_are_one_policy(make_bundle, stub_resolver, echo_server):
    stub_port, _ = stub_resolver
    host, port = echo_server
    bundle = make_bundle(
        entries=["example.com"],  # the file spells a NAME, never the address
        dns_resolver=STUB_RESOLVER,
        upstream_port=stub_port,
        proxy_destination_source=lambda conn: (host, port),
    )
    assert not bundle.policy.admits_destination(host)  # before the resolution, the address is unnamed
    response = _dns_query(bundle.dns_address, _query_for("example.com"))
    assert _ancount(response) == 1
    assert host in bundle.policy.admitted_ips  # the forwarder noted what the admitted name answered
    with _connect(bundle.proxy_address) as client:  # and the proxy admits the connection to it
        client.sendall(b"ping")
        assert client.recv(4) == b"ping"


def test_non_allowlisted_name_gets_the_empty_answer_and_a_record(make_bundle, stub_resolver):
    stub_port, seen = stub_resolver
    bundle = make_bundle(entries=["example.com"], dns_resolver=STUB_RESOLVER, upstream_port=stub_port)
    query = _query_for("notlisted.test")
    response = _dns_query(bundle.dns_address, query)
    # The #557 deny face: a well-formed EMPTY answer — NOERROR, zero records —
    # is the deny itself, and the question comes back verbatim.
    assert response[:2] == query[:2]
    assert _rcode(response) == 0
    assert _ancount(response) == 0
    assert response[12:] == query[12:]
    assert seen == []  # the upstream was never asked: the empty answer IS the deny
    rows = _rows(bundle.policy.records.path)
    assert len(rows) == 1
    assert rows[0]["host"] == "notlisted.test"  # recorded, not silent
    assert rows[0]["count_since"] == 1


def test_empty_allowlist_resolves_no_name(make_bundle):
    bundle = make_bundle(entries=[])
    query = _query_for("example.com")
    response = _dns_query(bundle.dns_address, query)
    assert _rcode(response) == 0
    assert _ancount(response) == 0
    rows = _rows(bundle.policy.records.path)
    assert len(rows) == 1
    assert rows[0]["host"] == "example.com"


def test_upstream_that_does_not_answer_is_servfail_not_a_refusal(make_bundle, silent_resolver):
    bundle = make_bundle(
        entries=["example.com"],
        dns_resolver=STUB_RESOLVER,
        upstream_port=silent_resolver,
        upstream_timeout=0.3,
    )
    response = _dns_query(bundle.dns_address, _query_for("example.com"))
    # A resolution that fails is a network fact: SERVFAIL, and NOT a refusal row.
    # The two must never read alike in the record.
    assert _rcode(response) == 2
    assert _ancount(response) == 0
    assert _rows(bundle.policy.records.path) == []


def test_malformed_query_does_not_stop_the_forwarder(make_bundle, stub_resolver):
    stub_port, _ = stub_resolver
    bundle = make_bundle(entries=["example.com"], dns_resolver=STUB_RESOLVER, upstream_port=stub_port)
    for garbage in (b"\x12\x34", b"\x00" * 12, b"\xff\xff" + b"\x01\x00" + b"\x00\x01" + b"\x00" * 8):
        with pytest.raises(TimeoutError):
            _dns_query(bundle.dns_address, garbage, timeout=0.4)  # dropped: no answer, by design
    response = _dns_query(bundle.dns_address, _query_for("example.com"))  # the loop carries on
    assert _ancount(response) == 1


def test_resolver_that_names_no_host_is_refused_at_construction(tmp_path):
    for value, needle in (
        ("resolver.internal", "not an IP address"),
        ("192.0.2.0", "network address"),
    ):
        with pytest.raises(ValueError, match=needle):
            MicrovmEgress(
                sandbox_name=SANDBOX,
                dns_resolver=value,
                record_path=tmp_path / "refusals.json",
                allowlist_path=_write_allowlist(tmp_path, ["example.com"], name=f"al-{value}.txt"),
            )
    # The positive control beside it: a resolver that names a host constructs.
    bundle = MicrovmEgress(
        sandbox_name=SANDBOX,
        dns_resolver=RESOLVER,
        record_path=tmp_path / "refusals.json",
        allowlist_path=_write_allowlist(tmp_path, ["example.com"], name="al-ok.txt"),
    )
    bundle.stop()


# ---------------------------------------------------------------------------
# the read-back: the write cell, the read-back cell, and the window between them
# ---------------------------------------------------------------------------


def _drive_a_real_refusal(bundle: MicrovmEgress) -> None:
    """One refusal through the REAL proxy path — the write side of the two cells."""
    with _connect(bundle.proxy_address) as client:
        assert client.recv(4096) == b""


def test_the_write_cell_writes_a_refusal_the_record_shape_names(make_bundle):
    bundle = make_bundle(
        entries=["198.51.100.7"],
        proxy_destination_source=lambda conn: ("example.invalid", 443),
    )
    _drive_a_real_refusal(bundle)
    rows = _rows(bundle.policy.records.path)
    assert len(rows) == 1
    row = rows[0]
    assert row["vm_name"] == SANDBOX
    assert row["host"] == "example.invalid:443"
    assert row["count_since"] == 1
    assert row["reason"]
    # The stamp the SHIPPED reader parses: an aware instant, not a bare string.
    stamp = datetime.fromisoformat(row["last_seen"])
    assert stamp.tzinfo is not None


def test_read_back_through_the_existing_refusal_record_path(make_bundle):
    bundle = make_bundle(
        entries=["198.51.100.7"],
        proxy_destination_source=lambda conn: ("example.invalid", 443),
    )
    _drive_a_real_refusal(bundle)
    started_at = datetime.now(UTC) - timedelta(minutes=1)
    outcome = bundle.read_back_refusals(started_at)
    # This cell fails when the write path is stubbed: the record it asserts on
    # was produced by the real proxy refusal above, and a stub leaves no row
    # (a clear answer) or no file (None) — neither is the denial asserted here.
    assert outcome is not None, "the record did not answer — the write path must be the real one"
    assert outcome.shape == EGRESS_LOG_DENIED
    assert outcome.denial is not None
    assert outcome.denial.host == "example.invalid:443"
    assert outcome.denial.hits == 1
    assert outcome.denial.reason
    assert not outcome.unrecognised
    # The slot fill the strategy performs, the sbx path's own two assignments:
    egress_denial = outcome.denial
    egress_log_unreadable = outcome.unrecognised
    assert egress_denial is not None
    assert egress_log_unreadable is False


def test_clean_run_reads_back_clear(make_bundle):
    bundle = make_bundle(entries=["198.51.100.7"])
    outcome = bundle.read_back_refusals(datetime.now(UTC) - timedelta(minutes=1))
    assert outcome is not None
    assert outcome.shape == EGRESS_LOG_CLEAR
    assert outcome.denial is None
    assert not outcome.unrecognised


def test_refusal_before_the_window_is_not_this_run(make_bundle):
    bundle = make_bundle(
        entries=["198.51.100.7"],
        proxy_destination_source=lambda conn: ("example.invalid", 443),
    )
    _drive_a_real_refusal(bundle)
    row = _rows(bundle.policy.records.path)[0]
    recorded = datetime.fromisoformat(row["last_seen"])
    # The history case (#1424's precedent): an older row for the same host is
    # not this run's refusal.
    outcome = bundle.read_back_refusals(recorded + timedelta(seconds=1))
    assert outcome is not None
    assert outcome.shape == EGRESS_LOG_CLEAR
    assert outcome.denial is None


def test_read_back_of_a_missing_record_claims_nothing(make_bundle):
    bundle = make_bundle(entries=["198.51.100.7"])
    bundle.policy.records.path.unlink()
    # The instrument did not answer at all: the caller claims nothing in either
    # direction, the pair answer the sbx path gives when the log does not answer.
    assert bundle.read_back_refusals(datetime.now(UTC)) is None
