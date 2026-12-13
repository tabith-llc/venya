# Copyright (c) 2026 Tabith LLC.
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""The console-channel protocol of design §3.1 — the host half of the codec.

The serial channel between this process and the guest agent is a parser built
over a privilege boundary, so it is treated as one (§6.1): every frame is
length-prefixed, every opcode is named, every sequence number is checked against
a high-water mark, and anything the grammar does not admit tears the channel down
rather than being skipped over.

    MAGIC(2) | VERSION(1) | OPCODE(1) | FLAGS(1) | SEQ(4, big-endian)
            | LEN(4, big-endian) | PAYLOAD(LEN)

What this module owns and what it does not:

* It ENCODES and DECODES frames and enforces the grammar. It does not own a
  transport — the caller hands it bytes and reads frames back.
* It does not spawn anything. The strategy that drives the channel owns the
  qemu process; this module is the part that can be reasoned about, fuzzed and
  unit-tested without a hypervisor on the box.
* Refusals are exceptions, never silent skips. A frame this grammar does not
  admit is a :class:`ProtocolError` and the caller tears the channel down
  fail-closed; there is no path here that drops a frame and carries on.

Two tightenings of §3.1 are carried here and reported as such (the build leg
tightens the design's protocol, it does not invent one):

1. ``HELLO`` is admitted in BOTH directions. §3.1 lists the host's accepted
   agent-side opcodes without ``HELLO``, while the agent's first act on the
   channel is a ``HELLO`` and the opcode is described as a two-way "version +
   capability exchange". Allowing it one way only would make the agent's
   announcement unsolicited traffic — a contradiction in the design, resolved
   here by admitting the exchange in the direction it is described.
2. Noise resync is counted, not swallowed. The console can carry kernel printk
   around frames (B0 finding 1), so the decoder scans for ``MAGIC``; but every
   byte it skips is counted and reported, because a channel that silently eats
   bytes is a channel whose framing cannot be trusted after the fact.
"""

from __future__ import annotations

import enum
import re
from dataclasses import dataclass

#: An environment variable name, as the guest's own execve boundary admits it.
_ENV_NAME_PATTERN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")

#: The two magic bytes every frame starts with (``VM``).
MAGIC = b"\x56\x4d"
#: Protocol version. A mismatch is a fatal refusal, not a negotiation (§3.1).
PROTO_VERSION = 1
#: Largest payload one frame may carry, in bytes (§3.1: 64 KiB).
MAX_PAYLOAD = 65536
#: Largest body one reassembled transfer may hold, in bytes. §3.1 caps the FRAME;
#: a body split across frames needs a ceiling of its own or a guest that assembles
#: bodies is a guest with no bound on what it will hold. Pinned in both halves —
#: the agent refuses a body over its own copy of this number.
MAX_BODY = 1048576
#: Fixed header length: 2 magic + 1 version + 1 opcode + 1 flags + 4 seq + 4 len.
HEADER_LEN = 13


class Op(enum.IntEnum):
    """The opcode grammar of §3.1.

    The numbers are the wire contract and match the guest agent's table exactly;
    renumbering one side without the other is a protocol break, so the values are
    pinned here and asserted in the tests.
    """

    HELLO = 1
    EXEC_ARGV = 2
    SECRET_BEGIN = 3
    SECRET_CHUNK = 4
    SECRET_END = 5
    ASKPASS_PUT = 6
    ENV_PUT = 7
    EXEC_START = 8
    SECRET_ACK = 9
    STDOUT_CHUNK = 10
    STDERR_CHUNK = 11
    EGRESS_NOTE = 12
    EXIT = 13
    PING = 14
    PONG = 15
    REFUSE = 16


#: Opcodes the host may send. ``EXEC_SH`` is the #322 C3 posture's string form and
#: shares ``EXEC_ARGV``'s wire number in the agent's table — see :data:`EXEC_SH`.
HOST_OPS = frozenset(
    {
        Op.HELLO,
        Op.EXEC_ARGV,
        Op.SECRET_BEGIN,
        Op.SECRET_CHUNK,
        Op.SECRET_END,
        Op.ASKPASS_PUT,
        Op.ENV_PUT,
        Op.EXEC_START,
        Op.PING,
    }
)

#: Opcodes the agent may send. ``HELLO`` rides with them for the reason given in
#: the module docstring (tightening 1).
AGENT_OPS = frozenset(
    {
        Op.HELLO,
        Op.STDOUT_CHUNK,
        Op.STDERR_CHUNK,
        Op.EGRESS_NOTE,
        Op.EXIT,
        Op.PONG,
        Op.REFUSE,
        Op.SECRET_ACK,
    }
)

#: The transfer the ``SECRET_ACK`` answers, and the wire shape of its payload.
#:
#: §3.1 gives the agent one way to say no (``REFUSE``) and no way to say yes, which
#: leaves the host unable to tell "the body landed at 0400" from "the frame was
#: accepted and the write has not happened yet". A copy the host reports but the
#: guest refused is the exact misreading this channel exists to prevent, so the
#: build leg tightens the grammar with one agent-side opcode in the unused slot 9:
#: the agent answers each completed put with the opcode it completed and the mode
#: the file landed at. Silence stays a failure — an ack that never arrives is a
#: timeout, and a timeout is not a success.
ACK_PREFIX_LEN = 5  # 1 byte opcode + 4 bytes mode
#: The index a ``SECRET_CHUNK`` carries ahead of its slice. The frame cap bounds the
#: WHOLE payload, so a body is split at the cap minus this field: a chunk that
#: filled a frame with bytes and then prepended its index would declare a length the
#: grammar refuses, and the sender would meet its own cap on the way out.
CHUNK_INDEX_LEN = 4

#: The #322 C3 pair: argv tokens carried directly, or one ``sh -c`` string for the
#: ruled sudo-redirect case. Both ride ``EXEC_ARGV``'s wire opcode; the ``FLAGS``
#: bit says which payload shape follows, so the agent never has to guess and a
#: frame cannot be re-interpreted as the other posture in flight.
FLAG_EXEC_SH = 0x01

#: Reason codes the agent puts in a ``REFUSE`` payload (§3.1: the agent's only way
#: to say no, with a reason). The names are the wire vocabulary; both ends share
#: them so a refusal reads the same on either side of the channel.
REFUSE_REASONS = frozenset(
    {
        b"bad-magic",
        b"version-mismatch",
        b"oversize-frame",
        b"truncated-frame",
        b"replay",
        b"bad-opcode",
        b"bad-direction",
        b"empty-argv",
        b"not-implemented",
        b"oom",
        b"pipe",
        b"fork",
        b"bad-order",
        b"bad-id",
        b"bad-env",
        b"body-too-large",
        b"empty-body",
        b"io",
    }
)


class ProtocolError(Exception):
    """A frame the grammar does not admit. The caller tears the channel down."""


class RefusedByPeer(ProtocolError):
    """The peer said no, with its reason code from :data:`REFUSE_REASONS`."""

    def __init__(self, reason: bytes) -> None:
        super().__init__(f"peer refused: {reason!r}")
        self.reason = reason


@dataclass(frozen=True, slots=True)
class Frame:
    """One decoded frame. Payload is bytes and is never interpreted here."""

    op: Op
    flags: int
    seq: int
    payload: bytes

    @property
    def is_exec_sh(self) -> bool:
        """True when this frame carries the ``sh -c`` string posture."""
        return bool(self.flags & FLAG_EXEC_SH)


def encode_frame(op: Op, seq: int, payload: bytes = b"", flags: int = 0) -> bytes:
    """Encode one frame. Raises :class:`ProtocolError` on anything the wire cannot carry.

    The checks here are the sender's half of the same grammar the receiver
    enforces: a host that cannot build an illegal frame cannot accidentally emit
    one, and a test that builds a legal frame is testing the same bytes the agent
    will read.
    """
    if not isinstance(op, Op):
        raise ProtocolError(f"opcode is not in the grammar: {op!r}")
    if len(payload) > MAX_PAYLOAD:
        raise ProtocolError(f"payload of {len(payload)} bytes exceeds the {MAX_PAYLOAD}-byte cap")
    if seq < 1:
        # §3.1: each direction counts independently FROM 1. Zero is not a
        # sequence number, it is the absence of one.
        raise ProtocolError(f"sequence numbers start at 1, got {seq}")
    if seq > 0xFFFFFFFF:
        raise ProtocolError(f"sequence {seq} does not fit the 4-byte wire field")
    if flags & ~0xFF:
        raise ProtocolError(f"flags {flags:#x} do not fit the 1-byte wire field")
    header = MAGIC + bytes((PROTO_VERSION, int(op), flags))
    header += seq.to_bytes(4, "big") + len(payload).to_bytes(4, "big")
    return header + payload


class FrameDecoder:
    """Incremental decoder: bytes in, frames out, violations raised.

    Feed it whatever the transport reads. It buffers across calls, so a frame
    split across two reads decodes as one frame — the length prefix is what makes
    a truncation visible at the boundary instead of a short read that looks like
    the end of a stream.
    """

    def __init__(self, *, resync: bool = True) -> None:
        self._buf = bytearray()
        self._resync = resync
        #: Bytes skipped while scanning for a frame start. Non-zero means the
        #: channel carried something the grammar did not admit; the caller decides
        #: what to do with that, and the number is never discarded silently.
        self.skipped_bytes = 0
        #: How many resync scans happened. A channel that resyncs on every read is
        #: noise-dominated and the caller should say so rather than keep reading.
        self.resyncs = 0

    def feed(self, data: bytes) -> list[Frame]:
        """Decode every whole frame in ``data``; keep the partial tail buffered."""
        self._buf.extend(data)
        frames: list[Frame] = []
        while True:
            start = self._find_magic()
            if start is None:
                break
            if start:
                if not self._resync:
                    raise ProtocolError(f"{start} byte(s) precede a frame and resync is off")
                self.skipped_bytes += start
                self.resyncs += 1
                del self._buf[:start]
            if len(self._buf) < HEADER_LEN:
                break
            version, op_code, flags = self._buf[2], self._buf[3], self._buf[4]
            if version != PROTO_VERSION:
                # A version mismatch is fatal, not something to scan past: the
                # peer speaks a different grammar and every later byte is noise.
                raise ProtocolError(f"protocol version {version} is not {PROTO_VERSION}; the channel is fatal-refused")
            seq = int.from_bytes(self._buf[5:9], "big")
            length = int.from_bytes(self._buf[9:HEADER_LEN], "big")
            if length > MAX_PAYLOAD:
                raise ProtocolError(f"frame declares {length} bytes, over the {MAX_PAYLOAD}-byte cap")
            if len(self._buf) < HEADER_LEN + length:
                break  # payload still arriving; the tail stays buffered
            try:
                op = Op(op_code)
            except ValueError:
                raise ProtocolError(f"opcode {op_code} is not in the grammar") from None
            payload = bytes(self._buf[HEADER_LEN : HEADER_LEN + length])
            del self._buf[: HEADER_LEN + length]
            frames.append(Frame(op=op, flags=flags, seq=seq, payload=payload))
        return frames

    def _find_magic(self) -> int | None:
        """Index of the next ``MAGIC``, or None when the buffer holds no complete one."""
        # Scan for the first byte, then confirm the second. A lone MAGIC byte is
        # not a frame start and must stay in the buffer: the next read may carry
        # its partner.
        index = self._buf.find(MAGIC[0])
        while index != -1:
            if index + 1 < len(self._buf):
                if self._buf[index + 1] == MAGIC[1]:
                    return index
                # Not a frame start after all; keep scanning from the next byte.
                index = self._buf.find(MAGIC[0], index + 1)
            else:
                return None  # need one more byte before this can be decided
        return None

    @property
    def pending(self) -> int:
        """Bytes buffered but not yet decoded into a frame."""
        return len(self._buf)


class SequenceGate:
    """The replay rule of §3.1, for one direction of one channel.

    Each direction counts independently from 1. The gate records the highest
    sequence number seen and refuses anything at or below it — a replay,
    including an exact duplicate of the last legal frame. There is no resume:
    once a replay is seen the channel is torn down, because a peer that repeats a
    frame is either broken or hostile and neither is a thing to keep reading from.
    """

    def __init__(self) -> None:
        self.high_water = 0
        self.seen: set[int] = set()

    def check(self, seq: int) -> None:
        """Admit ``seq`` or raise :class:`RefusedByPeer` with the ``replay`` reason."""
        if seq <= self.high_water or seq in self.seen:
            raise RefusedByPeer(b"replay")
        self.seen.add(seq)
        self.high_water = seq

    def assert_direction(self, op: Op, allowed: frozenset[Op], who: str) -> None:
        """Refuse an opcode the sending side does not own (§6.1 wrong-direction)."""
        if op not in allowed:
            raise RefusedByPeer(b"bad-direction")


class ChunkAssembler:
    """Reassembles a body split across ``*_BEGIN`` / ``*_CHUNK`` / ``*_END``.

    §3.1 splits bodies over the 64 KiB cap at the opcode level. The assembler is
    strict about order on purpose: a ``*_CHUNK`` with no ``*_BEGIN`` open, a
    second ``*_BEGIN`` before an ``*_END``, or an ``*_END`` that never came are
    all protocol errors (§6.1's mixed-orders target), because a half-assembled
    body that silently becomes a whole one is exactly the failure a length-
    prefixed protocol exists to prevent.
    """

    def __init__(self) -> None:
        self._open: str | None = None
        self._parts: list[bytes] = []
        self._expected_chunk = 1

    @property
    def open(self) -> str | None:
        """The transfer currently open, or None."""
        return self._open

    def begin(self, name: str) -> None:
        if self._open is not None:
            raise ProtocolError(f"a {self._open} transfer is already open; a second BEGIN is a protocol error")
        self._open = name
        self._parts = []
        self._expected_chunk = 1

    def chunk(self, index: int, payload: bytes) -> bytes:
        if self._open is None:
            raise ProtocolError("a CHUNK arrived with no BEGIN open")
        if index != self._expected_chunk:
            raise ProtocolError(
                f"chunk {index} arrived where {self._expected_chunk} was expected; chunks are numbered in order"
            )
        self._expected_chunk += 1
        self._parts.append(payload)
        return b"".join(self._parts)

    def end(self) -> bytes:
        if self._open is None:
            raise ProtocolError("an END arrived with no BEGIN open")
        body = b"".join(self._parts)
        self._open = None
        self._parts = []
        return body


def secret_begin_payload(secret_id: str) -> bytes:
    """The ``SECRET_BEGIN`` body: the destination secret id, and nothing else.

    The id is the ONLY thing in the frame — a path, a mode or a value never rides
    here. The wire check is the sender's half of the boundary: the guest re-checks
    the charset itself and refuses anything it does not admit, because a host is
    not a trusted party to the isolation boundary it is writing into.
    """
    if not secret_id:
        raise ProtocolError("a secret id is required")
    if "\x00" in secret_id or "/" in secret_id:
        # A NUL would end the string early in the agent and a separator would let
        # the id escape CONTAINER_SECRET_DIR; both refuse here, before the wire.
        raise ProtocolError("a secret id carries a NUL byte or a path separator")
    encoded = secret_id.encode()
    if len(encoded) > 64:
        raise ProtocolError(f"secret id of {len(encoded)} bytes exceeds the 64-byte wire field")
    return encoded


def chunk_payload(index: int, data: bytes) -> bytes:
    """One ``SECRET_CHUNK`` body: the 4-byte big-endian index, then the slice.

    The index is in the payload, not in the frame: ``SEQ`` is the replay rule's
    counter and belongs to the channel, while the chunk index belongs to the body.
    Conflating them would let a replay rule and a body order disagree about the
    same number.
    """
    if index < 1:
        raise ProtocolError(f"chunk indexes start at 1, got {index}")
    if index > 0xFFFFFFFF:
        raise ProtocolError(f"chunk index {index} does not fit the 4-byte wire field")
    if len(data) > MAX_PAYLOAD - CHUNK_INDEX_LEN:
        raise ProtocolError(f"a chunk of {len(data)} bytes exceeds the {MAX_PAYLOAD}-byte frame cap less its index")
    return index.to_bytes(4, "big") + data


def decode_chunk_payload(payload: bytes) -> tuple[int, bytes]:
    """Read a chunk back. A short payload is a protocol error, never an empty slice."""
    if len(payload) < 4:
        raise ProtocolError(f"a chunk carries {len(payload)} bytes, too short for the 4-byte index")
    return int.from_bytes(payload[:4], "big"), payload[4:]


def split_body(body: bytes) -> list[bytes]:
    """Split a body at the frame cap, in order. An empty body is one empty chunk.

    The sender's half of :class:`ChunkAssembler`: a body the cap cannot carry is
    split here rather than refused at the wire, and the pieces stay in order
    because the assembler refuses anything else. The cap here is
    ``MAX_PAYLOAD - CHUNK_INDEX_LEN`` because the index rides ahead of the slice
    inside the same frame.
    """
    limit = MAX_PAYLOAD - CHUNK_INDEX_LEN
    if not body:
        return [b""]
    return [body[i : i + limit] for i in range(0, len(body), limit)]


def put_ack_payload(op: Op, mode: int) -> bytes:
    """The ``SECRET_ACK`` body: the opcode completed, then the in-guest mode.

    The mode is on the wire because "a write was sent" is not the claim — the
    guest's own answer about the mode the file landed at is (#559: a noexec mount
    makes ``chmod 755`` fail to exec with rc 126, so the mode is the fact that
    matters and only the guest can report it).
    """
    if not isinstance(op, Op):
        raise ProtocolError(f"opcode is not in the grammar: {op!r}")
    if mode < 0 or mode > 0o7777:
        raise ProtocolError(f"mode {mode:#o} does not fit the 4-byte wire field")
    return bytes((int(op),)) + mode.to_bytes(4, "big")


def decode_put_ack(payload: bytes, want: Op) -> tuple[Op, int]:
    """Read an ack back and check it answers the transfer that was sent.

    An ack for a different opcode is a protocol error: an ack that floats free of
    its request would let a stale answer complete a transfer that never ran.
    """
    if len(payload) != ACK_PREFIX_LEN:
        raise ProtocolError(f"an ack carries {len(payload)} bytes, expected {ACK_PREFIX_LEN}")
    try:
        answered = Op(payload[0])
    except ValueError:
        raise ProtocolError(f"an ack names opcode {payload[0]}, which is not in the grammar") from None
    if answered is not want:
        raise ProtocolError(f"an ack for {answered.name} arrived where {want.name} was awaited")
    return answered, int.from_bytes(payload[1:], "big")


def env_payload(env: dict[str, str]) -> bytes:
    """Encode environment overrides as NUL-terminated ``KEY=VALUE`` records.

    The value never rides argv (#322 C3) and never rides a log line; this is the
    shape that keeps it off both. A name that is not a shell identifier or a value
    carrying CR/LF/NUL is refused HERE, before the wire: the guest re-checks, and
    a refusal on the sending side means nothing crossed the boundary at all.
    """
    records: list[bytes] = []
    for name, value in env.items():
        if not _ENV_NAME_PATTERN.fullmatch(name):
            raise ProtocolError(f"invalid env var name: {name!r}")
        if "\n" in value or "\r" in value or "\x00" in value:
            raise ProtocolError(f"env var {name}: a multi-line or NUL value cannot ride the env channel")
        records.append(f"{name}={value}".encode())
    return b"\x00".join(records) + (b"\x00" if records else b"")


def decode_env_payload(payload: bytes) -> list[tuple[str, str]]:
    """Read env records back. A malformed record is a protocol error, not a skip."""
    out: list[tuple[str, str]] = []
    for record in payload.split(b"\x00"):
        if not record:
            continue  # the final terminator, and the empty record before it
        try:
            name, value = record.decode().split("=", 1)
        except ValueError:
            raise ProtocolError("an env record carries no '=' separator") from None
        if not _ENV_NAME_PATTERN.fullmatch(name):
            raise ProtocolError(f"invalid env var name: {name!r}")
        out.append((name, value))
    return out


def argv_payload(tokens: list[str]) -> bytes:
    """Encode an argv list as NUL-terminated tokens with a final terminator.

    The wire shape the guest agent parses. An empty list is refused here rather
    than sent: the agent would refuse it too, and refusing on the sending side
    means the refusal happens before anything crosses a privilege boundary.
    """
    if not tokens:
        raise ProtocolError("empty-argv")
    for token in tokens:
        if "\x00" in token:
            # A NUL inside a token would end it early and shift every later token;
            # argv cannot carry one, so the sender refuses instead of truncating.
            raise ProtocolError("an argv token carries a NUL byte")
    return b"\x00".join(token.encode() for token in tokens) + b"\x00"


def exit_status_payload(status: int) -> bytes:
    """Encode a wait status as the 4-byte big-endian word the agent sends with EXIT."""
    if status < 0 or status > 0xFFFFFFFF:
        raise ProtocolError(f"exit status {status} does not fit the 4-byte wire field")
    return status.to_bytes(4, "big")


def decode_exit_status(payload: bytes) -> int:
    """Read the EXIT word. A wrong-length payload is a protocol error, not a zero."""
    if len(payload) != 4:
        raise ProtocolError(f"EXIT carries {len(payload)} bytes, expected 4")
    return int.from_bytes(payload, "big")
