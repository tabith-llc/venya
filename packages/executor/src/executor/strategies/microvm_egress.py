# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""The microVM egress pair of design §5 — proxy and DNS forwarder over ONE policy.

The guest's only network path is an isolated bridge that terminates here: the
proxy admits only allowlisted destinations and the forwarder resolves only
allowlisted names, so a command that tries anything else has no route. Deny by
default is the machine's topology, and the enforcement is venya's own code with
no vendor in the loop — which is what the "deny-by-default egress is ours" note
of #53 asks for.

What is REUSED and what is new (the spec's "reuse, do not rewrite"):

* The allowlist semantics are the shipped ones: one :class:`EgressFilter`
  instance parses the file and ``_entry_names`` makes every admission decision,
  on both faces. There is no second matcher here that could drift from the sbx
  path.
* The refusal record is written in the shape ``sbx policy log`` prints, so the
  SHIPPED reader (:func:`proxy_egress_log_outcome`) reads it back unchanged and
  the strategy's two slots (``egress_denial`` / ``egress_log_unreadable``) stay
  the executor's read path (#798/#804/#805) untouched.
* Fail-closed is the shipped behaviour: a missing or empty file leaves the
  resolver as the only entry, so the pair refuses everything else.

What this module does NOT own: the bridge and the netfilter steering that put
guest traffic on the proxy (deployment), the strategy class that creates one
pair per sandbox and fills the two slots after exec (a later phase), and the
secret path (B4). The proxy takes the original destination from the connection
— ``SO_ORIGINAL_DST`` under the bridge's redirect, or an injected source in
tests — and decides with the same filter.

Per-domain name face (#557, measured at docker-sbx 0.56.0): a name resolves
once it IS an entry, and a name the file does not carry comes back as a
well-formed empty answer (NOERROR, zero records) — that empty answer IS the
deny. The forwarder answers the same way AND records the refusal beside it,
which the vendor's resolver never did: the refusal is recorded, not silent.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import socket
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

from ..egress_filter import (
    DEFAULT_ALLOWLIST_PATH,
    EgressFilter,
    ProxyEgressLogOutcome,
    _entry_names,
    proxy_egress_log_outcome,
    resolver_address_problem,
)

logger = logging.getLogger("venya.executor.egress")

#: The rule line every refusal row of this pair carries: the decision was the
#: default deny, the same face the vendor's records name ("No matching allow
#: rule (default deny)", test_egress_denial_reporting_1424's captures).
_DENIAL_RULE = "venya microvm egress: default deny"

_SO_ORIGINAL_DST = 80  # Linux SO_ORIGINAL_DST: what a netfilter REDIRECT target fills in.


def _canonical_host(value: str) -> str:
    """One host string in the form entries and destinations are compared in.

    An IP is canonicalised (so "2001:DB8::1" and "2001:db8::1" are one string);
    a name is folded to lower case and loses a trailing root dot, because DNS
    names are case-insensitive and "example.com." IS "example.com".
    """
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return value.strip().lower().rstrip(".")


def _skip_dns_name(blob: bytes, offset: int) -> int | None:
    """The offset just past the name at ``offset``, or None when it does not parse.

    A compression pointer (the top two bits set) is skipped, never followed:
    the walkers here get past pointers, they do not need to chase them.
    """
    while True:
        if offset >= len(blob):
            return None
        length = blob[offset]
        if length == 0:
            return offset + 1
        if length >= 0xC0:
            return offset + 2
        if offset + 1 + length > len(blob):
            return None
        offset += 1 + length


def _decode_qname(blob: bytes, offset: int) -> str | None:
    """The dotted name at ``offset``, or None when it does not parse.

    A compression pointer inside a question name does not occur in a query;
    this refuses rather than follows, so a name decoded here is always the
    query's own text.
    """
    labels: list[str] = []
    while True:
        if offset >= len(blob):
            return None
        length = blob[offset]
        if length == 0:
            return ".".join(labels)
        if length >= 0xC0:
            return None
        if offset + 1 + length > len(blob):
            return None
        labels.append(blob[offset + 1 : offset + 1 + length].decode("utf-8", "replace"))
        offset += 1 + length


def _response_to(query: bytes, *, rcode: int) -> bytes | None:
    """A well-formed empty answer to this query, carrying ``rcode``.

    The #557 deny face: NOERROR with zero records for a name the file does not
    carry — that empty answer IS the deny. The ID and the question section are
    echoed verbatim, so the guest's resolver sees its own query answered, and
    ANCOUNT/NSCOUNT/ARCOUNT are zero.
    """
    if len(query) < 12:
        return None
    qdcount = int.from_bytes(query[4:6], "big")
    if qdcount < 1:
        return None
    offset: int | None = 12
    for _ in range(qdcount):
        if offset is None:
            return None
        offset = _skip_dns_name(query, offset)
        if offset is None:
            return None
        offset += 4  # QTYPE + QCLASS
        if offset > len(query):
            return None
    header = bytearray(query[:2])  # the ID
    # Byte 2: QR set; opcode (0x70) and RD (0x01) kept from the query, AA/TC clear.
    header.append((query[2] & 0x71) | 0x80)
    # Byte 3: RA set (0x80), Z clear, the named rcode in the low nibble.
    header.append(0x80 | (rcode & 0x0F))
    header += qdcount.to_bytes(2, "big")
    header += b"\x00\x00\x00\x00\x00\x00"  # ANCOUNT = NSCOUNT = ARCOUNT = 0
    return bytes(header) + query[12:offset]


def _answer_ips(response: bytes) -> list[str]:
    """The A/AAAA addresses a response's answer section carries, in wire order.

    Every field is bounds-checked and a response that does not walk cleanly
    yields the addresses found before the walk stopped: this collects what the
    relayed answer carries, it does not re-judge it — the upstream resolver is
    the operator's own, and the admission decision already happened at the name.
    """
    ips: list[str] = []
    if len(response) < 12:
        return ips
    qdcount = int.from_bytes(response[4:6], "big")
    ancount = int.from_bytes(response[6:8], "big")
    offset: int | None = 12
    for _ in range(qdcount):
        if offset is None:
            break
        offset = _skip_dns_name(response, offset)
        if offset is None:
            break
        offset += 4
        if offset > len(response):
            break
    for _ in range(ancount):
        if offset is None or offset + 10 > len(response):
            break
        offset = _skip_dns_name(response, offset)
        if offset is None or offset + 10 > len(response):
            break
        rtype = int.from_bytes(response[offset : offset + 2], "big")
        rdlength = int.from_bytes(response[offset + 8 : offset + 10], "big")
        end = offset + 10 + rdlength
        if end > len(response):
            break
        if rtype == 1 and rdlength == 4:
            ips.append(str(ipaddress.IPv4Address(response[offset + 10 : end])))
        elif rtype == 28 and rdlength == 16:
            ips.append(str(ipaddress.IPv6Address(response[offset + 10 : end])))
        offset = end
    return ips


def _so_original_dst_destination(conn: socket.socket) -> tuple[str, int] | None:
    """The original destination of a redirected connection, or None.

    Under the bridge's netfilter redirect the guest's own destination arrives
    here (design §5's "terminates at our proxy"). Where the option is not
    available — no redirect on this path, or a platform without it — this
    returns None and the proxy fails closed: a connection whose destination it
    cannot name is a connection it does not admit.
    """
    try:
        # typeshed types the generic getsockopt as int; SO_ORIGINAL_DST returns
        # the sockaddr_in bytes at runtime (it is not one of the int-returning
        # options), and that is the form this seam reads.
        packed = cast(bytes, conn.getsockopt(socket.SOL_IP, _SO_ORIGINAL_DST))
    except OSError:
        return None
    if len(packed) < 8:
        return None
    port = int.from_bytes(packed[2:4], "big")
    try:
        host = socket.inet_ntop(socket.AF_INET, packed[4:8])
    except (OSError, ValueError):
        return None
    return host, port


class RefusalRecordWriter:
    """One sandbox's refusal record, in the shape ``sbx policy log`` prints.

    The shape is the reuse: rows under ``blocked_hosts`` naming ``vm_name``,
    ``host``, ``last_seen`` and ``count_since`` are exactly what the shipped
    reader (:func:`proxy_egress_log_outcome`) already parses, so the microVM
    record reads back through the same path the vendor's does, and the
    strategy's two slots stay the executor's read path (#798/#804/#805).

    Rows aggregate by host the way the vendor's do: ``count_since`` counts this
    host's refusals and ``last_seen`` moves forward. Nothing here names a value,
    only the destination, the reason and the count (design §6). The record
    exists from sandbox creation — an empty refusal list is what lets a clean
    run read back as clear rather than as an instrument that did not answer.
    """

    def __init__(self, path: Path, sandbox_name: str):
        self.path = path
        self._sandbox_name = sandbox_name
        self._lock = threading.Lock()
        self._rows: dict[str, dict[str, Any]] = {}
        self._write_locked()

    def record(self, host: str, reason: str) -> None:
        """One refusal, aggregated by host and written atomically."""
        now = datetime.now(UTC).isoformat()
        with self._lock:
            row = self._rows.get(host)
            if row is None:
                row = {
                    "vm_name": self._sandbox_name,
                    "host": host,
                    "rule": _DENIAL_RULE,
                    "reason": reason,
                    "since": now,
                    "last_seen": now,
                    "count_since": 0,
                }
                self._rows[host] = row
            row["count_since"] += 1
            row["last_seen"] = now
            self._write_locked()

    def _write_locked(self) -> None:
        """The whole envelope, tmp-then-replace: a reader never sees a partial file."""
        envelope = {"blocked_hosts": [self._rows[host] for host in sorted(self._rows)]}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        tmp.write_text(json.dumps(envelope, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, self.path)


class MicrovmEgressPolicy:
    """One sandbox's egress decisions: one filter, two faces, one record.

    The entries are snapshotted at construction — the allowlist is a static
    file read once at sandbox creation, no hot reload — exactly the face
    :meth:`EgressFilter.get_allowed_hosts` already documents, resolver included,
    so the fail-closed face (missing or empty file) leaves the resolver as the
    only thing either face admits.

    The admitted-IP set is what makes the two faces one policy: the forwarder
    notes the A/AAAA records it relayed for admitted names, and the proxy
    admits a connection to an address that an admitted name answered to. The
    name IS the entry (#557's per-domain face); the address it answered is
    where the entry points. Without that set a guest that resolved an
    allowlisted name and then connected to the address would be refused for a
    destination the file never spells — a false deny the design's "allowlisted
    host passes" arm must not carry.
    """

    MAX_ADMITTED_IPS = 4096
    # shortcut: the admitted-IP set grows to MAX_ADMITTED_IPS and never evicts,
    # add LRU eviction if a long-lived sandbox exhausts it.

    def __init__(
        self,
        *,
        sandbox_name: str,
        allowlist_path: Path | str,
        dns_resolver: str,
        record_path: Path | str,
    ):
        self.sandbox_name = sandbox_name
        self.egress = EgressFilter(Path(allowlist_path), dns_resolver=dns_resolver)
        self._entries = [_canonical_host(entry) for entry in self.egress.get_allowed_hosts()]
        self.admitted_ips: set[str] = set()
        self._cap_warned = False
        self.records = RefusalRecordWriter(Path(record_path), sandbox_name)

    def admits_destination(self, host: str) -> bool:
        """The proxy face: does the file — or a relayed answer — name this destination?"""
        target = _canonical_host(host)
        if target in self.admitted_ips:
            return True
        return any(_entry_names(entry, target) for entry in self._entries)

    def admits_name(self, name: str) -> bool:
        """The forwarder face: does the file name this DNS name?

        Case is folded and a trailing root dot dropped (DNS names are
        case-insensitive, and "example.com." IS "example.com"); the match
        itself is the shipped :func:`_entry_names` — no second matcher.
        """
        target = _canonical_host(name)
        return any(_entry_names(entry, target) for entry in self._entries)

    def note_resolved_ips(self, response: bytes) -> int:
        """Add the A/AAAA addresses a relayed answer carries; return how many were added.

        The set is what carries the forwarder's face into the proxy's: a
        connection to one of these addresses is admitted as the name it answers to.
        """
        added = 0
        for ip in _answer_ips(response):
            if len(self.admitted_ips) >= self.MAX_ADMITTED_IPS:
                if not self._cap_warned:
                    self._cap_warned = True
                    logger.warning(
                        "microVM egress: the admitted-IP set reached its %d cap; "
                        "further resolved addresses will not be admitted by this pair",
                        self.MAX_ADMITTED_IPS,
                    )
                break
            if ip not in self.admitted_ips:
                self.admitted_ips.add(ip)
                added += 1
        return added

    def record_refusal(self, host: str, reason: str) -> None:
        self.records.record(host, reason)

    def describe(self) -> str:
        """The shipped one line: path, exists, entry count, resolver — names and counts only."""
        return self.egress.describe()


class MicrovmEgressProxy:
    """The bridge-side TCP proxy: admit by allowlist, refuse by close, record the refusal.

    Every connection arrives with an original destination — under the bridge's
    netfilter redirect that is ``SO_ORIGINAL_DST`` (design §5), or an injected
    source in tests. An admitted destination is piped both ways; a refused one
    is closed and recorded, so the guest sees the same transport-close face the
    sbx path's measured deny produces, and the record names the destination and
    the count (design §6) — never a value.

    A connection whose destination cannot be named fails closed: it is closed
    without a record, because a record must name what was refused and there is
    nothing to name.

    # shortcut: admitted connections live until a direction EOFs (no idle timer);
    # add an idle deadline if a long-lived guest connection must be reclaimed.
    """

    def __init__(
        self,
        policy: MicrovmEgressPolicy,
        *,
        listen_host: str = "127.0.0.1",
        listen_port: int = 0,
        upstream_timeout: float = 10.0,
        destination_source: Callable[[socket.socket], tuple[str, int] | None] | None = None,
    ):
        self._policy = policy
        self._listen = (listen_host, listen_port)
        self._upstream_timeout = upstream_timeout
        self._destination_source = (
            destination_source if destination_source is not None else _so_original_dst_destination
        )
        self._listener: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stopped = threading.Event()

    @property
    def address(self) -> tuple[str, int]:
        if self._listener is None:
            raise RuntimeError("the proxy has not been started")
        host, port = self._listener.getsockname()[:2]
        return host, port

    def start(self) -> None:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(self._listen)
        listener.listen(64)
        listener.settimeout(0.25)  # the accept loop checks the stop flag between connections
        self._listener = listener
        self._thread = threading.Thread(
            target=self._serve, name=f"microvm-egress-proxy-{self._policy.sandbox_name}", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stopped.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        if self._listener is not None:
            self._listener.close()
            self._listener = None

    def _serve(self) -> None:
        listener = self._listener
        if listener is None:
            return
        while not self._stopped.is_set():
            try:
                conn, _peer = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        try:
            destination = self._destination_source(conn)
            if destination is None:
                logger.warning(
                    "microVM egress: closed a connection whose destination could not be named "
                    "(fail-closed, nothing to record)"
                )
                return
            host, port = destination
            if self._policy.admits_destination(host):
                self._pipe(conn, host, port)
                return
            self._policy.record_refusal(f"{host}:{port}", "destination is not in the egress allowlist")
            logger.info("microVM egress: refused %s:%d for %s (recorded)", host, port, self._policy.sandbox_name)
        finally:
            conn.close()

    def _pipe(self, conn: socket.socket, host: str, port: int) -> None:
        try:
            upstream = socket.create_connection((host, port), timeout=self._upstream_timeout)
        except OSError as exc:
            # A destination the file admits but the network does not reach is a
            # network fact, not a policy refusal: it is closed, not recorded.
            logger.warning("microVM egress: admitted %s:%d did not answer (%s)", host, port, exc.__class__.__name__)
            return

        def pump(source: socket.socket, sink: socket.socket) -> None:
            try:
                while True:
                    chunk = source.recv(65536)
                    if not chunk:
                        break
                    sink.sendall(chunk)
            except OSError:
                pass
            finally:
                for sock in (source, sink):
                    try:
                        sock.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass

        threads = [
            threading.Thread(target=pump, args=(conn, upstream), daemon=True),
            threading.Thread(target=pump, args=(upstream, conn), daemon=True),
        ]
        for thread in threads:
            thread.start()
        # The connection ends when both directions do; the guest is ephemeral and
        # the threads are daemons, so a stuck peer cannot outlive the process.
        for thread in threads:
            thread.join()
        upstream.close()


class MicrovmDnsForwarder:
    """The bridge-side DNS forwarder: resolve admitted names, empty-answer the rest.

    The vendor's resolver already answers a non-allowlisted name with a
    well-formed empty answer (#557: the empty answer IS the deny); this
    forwarder answers the same way AND records the refusal beside it, which is
    the "the refusal is recorded, not silent" face the design adds. An admitted
    name is forwarded upstream — the operator's resolver, validated at
    construction by the shipped :func:`resolver_address_problem` — and its
    A/AAAA answers are noted, so the proxy admits the connection the guest
    makes to the address that name answered to.

    A resolution that fails (the upstream does not answer) is answered SERVFAIL
    and NOT recorded: it is a network fact, not a policy refusal, and the two
    must never read alike in the record.

    # shortcut: one query at a time, bounded by upstream_timeout; add a thread
    # pool if concurrent guest queries stall behind a slow upstream.
    """

    def __init__(
        self,
        policy: MicrovmEgressPolicy,
        *,
        upstream_resolver: str,
        upstream_port: int = 53,
        listen_host: str = "127.0.0.1",
        listen_port: int = 0,
        upstream_timeout: float = 5.0,
    ):
        problem = resolver_address_problem(upstream_resolver)
        if problem is not None:
            raise ValueError(f"microVM DNS forwarder: dns_resolver {problem}")
        self._policy = policy
        self._upstream_resolver = upstream_resolver
        self._upstream_port = upstream_port
        self._listen = (listen_host, listen_port)
        self._upstream_timeout = upstream_timeout
        self._listener: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stopped = threading.Event()

    @property
    def address(self) -> tuple[str, int]:
        if self._listener is None:
            raise RuntimeError("the forwarder has not been started")
        host, port = self._listener.getsockname()[:2]
        return host, port

    def start(self) -> None:
        family = socket.AF_INET6 if ipaddress.ip_address(self._listen[0]).version == 6 else socket.AF_INET
        listener = socket.socket(family, socket.SOCK_DGRAM)
        listener.bind(self._listen)
        listener.settimeout(0.25)  # the loop checks the stop flag between queries
        self._listener = listener
        self._thread = threading.Thread(
            target=self._serve, name=f"microvm-dns-forwarder-{self._policy.sandbox_name}", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stopped.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        if self._listener is not None:
            self._listener.close()
            self._listener = None

    def _serve(self) -> None:
        listener = self._listener
        if listener is None:
            return
        while not self._stopped.is_set():
            try:
                query, peer = listener.recvfrom(4096)
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                self._answer(query, peer)
            except Exception as exc:
                # One malformed packet must not stop the sandbox's DNS: the loop
                # carries on and the failure is named in the log.
                logger.warning(
                    "microVM DNS: a query threw the answer path (%s); the loop carries on",
                    exc.__class__.__name__,
                )

    def _answer(self, query: bytes, peer: tuple[str, int]) -> None:
        listener = self._listener
        if listener is None:
            return
        if len(query) < 12 or int.from_bytes(query[4:6], "big") < 1:
            logger.warning("microVM DNS: dropped a query with no question to name")
            return
        name_end = _skip_dns_name(query, 12)
        if name_end is None or name_end + 4 > len(query):
            logger.warning("microVM DNS: dropped a malformed query (the name does not parse)")
            return
        name = _decode_qname(query, 12)
        if not name:
            logger.warning("microVM DNS: dropped an empty query name")
            return
        if self._policy.admits_name(name):
            response = self._ask_upstream(query)
            if response is None:
                servfail = _response_to(query, rcode=2)
                if servfail is not None:
                    listener.sendto(servfail, peer)
                logger.warning(
                    "microVM DNS: the upstream resolver did not answer for an admitted name; "
                    "answered SERVFAIL (a network fact, not a refusal — nothing recorded)"
                )
                return
            self._policy.note_resolved_ips(response)
            listener.sendto(response, peer)
            return
        # The record is written BEFORE the answer goes out: when the guest sees
        # the deny, the deny is already in the record — the same order the proxy
        # gives (record, then the close the guest observes).
        self._policy.record_refusal(name, "name is not in the egress allowlist")
        empty = _response_to(query, rcode=0)
        if empty is not None:
            listener.sendto(empty, peer)
        logger.info("microVM DNS: refused name %s for %s (recorded)", name, self._policy.sandbox_name)

    def _ask_upstream(self, query: bytes) -> bytes | None:
        version = ipaddress.ip_address(self._upstream_resolver).version
        family = socket.AF_INET6 if version == 6 else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.settimeout(self._upstream_timeout)
        try:
            sock.connect((self._upstream_resolver, self._upstream_port))
            sock.send(query)
            return sock.recv(4096)
        except OSError:  # includes socket.timeout: a resolver that does not answer is a SERVFAIL
            return None
        finally:
            sock.close()


class MicrovmEgress:
    """The per-sandbox egress pair: proxy + forwarder over one policy.

    A strategy (a later phase) creates one of these per sandbox, points the
    guest's resolv.conf at :attr:`dns_address` and its only route at
    :attr:`proxy_address`, and after exec calls :meth:`read_back_refusals` to
    fill the executor's two slots. :meth:`start` logs the policy's
    :meth:`EgressFilter.describe` line at creation — the face the shipped
    filter already documents, so the operator's journal reads the same way it
    reads for an sbx sandbox.
    """

    def __init__(
        self,
        *,
        sandbox_name: str,
        dns_resolver: str,
        record_path: Path | str,
        allowlist_path: Path | str = DEFAULT_ALLOWLIST_PATH,
        proxy_listen: tuple[str, int] = ("127.0.0.1", 0),
        dns_listen: tuple[str, int] = ("127.0.0.1", 0),
        upstream_port: int = 53,
        upstream_timeout: float = 5.0,
        proxy_upstream_timeout: float = 10.0,
        proxy_destination_source: Callable[[socket.socket], tuple[str, int] | None] | None = None,
    ):
        self.policy = MicrovmEgressPolicy(
            sandbox_name=sandbox_name,
            allowlist_path=allowlist_path,
            dns_resolver=dns_resolver,
            record_path=record_path,
        )
        self.proxy = MicrovmEgressProxy(
            self.policy,
            listen_host=proxy_listen[0],
            listen_port=proxy_listen[1],
            upstream_timeout=proxy_upstream_timeout,
            destination_source=proxy_destination_source,
        )
        self.forwarder = MicrovmDnsForwarder(
            self.policy,
            upstream_resolver=dns_resolver,
            upstream_port=upstream_port,
            listen_host=dns_listen[0],
            listen_port=dns_listen[1],
            upstream_timeout=upstream_timeout,
        )

    @property
    def proxy_address(self) -> tuple[str, int]:
        return self.proxy.address

    @property
    def dns_address(self) -> tuple[str, int]:
        return self.forwarder.address

    def start(self) -> None:
        self.proxy.start()
        self.forwarder.start()
        logger.info("microVM egress for %s: %s", self.policy.sandbox_name, self.policy.describe())

    def stop(self) -> None:
        self.proxy.stop()
        self.forwarder.stop()

    def read_back_refusals(self, started_at: datetime) -> ProxyEgressLogOutcome | None:
        """What this sandbox's record says about one run window.

        The read is the SHIPPED one — :func:`proxy_egress_log_outcome` over the
        record's text — so the three answers (refused / nothing refused / an
        answer this build cannot read) are the executor's existing three, and
        the strategy fills ``egress_denial`` from ``outcome.denial`` and
        ``egress_log_unreadable`` from ``outcome.unrecognised`` exactly as the
        sbx path does. ``None`` is the record did not answer at all (the file
        is gone): the caller claims nothing in either direction, the pair
        answer the sbx path gives when the instrument does not answer.
        """
        try:
            text = self.policy.records.path.read_text(encoding="utf-8")
        except OSError:
            return None
        return proxy_egress_log_outcome(text, sandbox_name=self.policy.sandbox_name, started_at=started_at)
