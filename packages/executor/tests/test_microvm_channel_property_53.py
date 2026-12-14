# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""§6.1's named harness: a property-check driver over a frame generator.

The design names the serial channel "a parser built over a privilege boundary"
and this harness "small and deterministic". It is: a generator enumerates
legal frames and every malformed/mis-ordered family §6.1 lists — including the
two mixed orders the enumerated cells did not carry (two EXEC_STARTs in
flight, EXIT twice) — and the driver feeds each generated stream to the real
``FrameDecoder``, ``SequenceGate`` and ``ChunkAssembler``.

The property is TOTALITY WITH NAMED VERDICTS: every stream lands in exactly
one of three classes —

* ``admitted`` — one or more frames decoded, every frame's op inside the
  grammar;
* ``refused`` — ``ProtocolError`` from the decoder, or ``RefusedByPeer`` from
  the gate carrying a reason the shared vocabulary names;
* ``buffered`` — the decoder holds bytes and no frame came of them: a cut
  frame still arriving, a lone magic byte, or unreconcilable garbage.

and never anywhere else: no uncontrolled exception type escapes the classifier,
no admitted frame carries an op outside the grammar, no refusal reason falls
outside ``REFUSE_REASONS``, and every feed is bounded (pure in-memory — there
is no socket here to hang on).

The held-by-default face is the decoder's documented conservatism, pinned here
so a grammar edit cannot quietly change it: bytes are never discarded on the
assumption that no frame will ever arrive — a lone ``\x56`` may partner with
the next read — and the resync SKIP count fires only when a frame is found
after garbage (the counting discipline has its own cell below; the enumerated
protocol cells own the frame-follows case).

No hypothesis and no new dependency: the generator is stdlib (a fixed seed
plus systematic enumeration), so the harness is byte-identical run to run —
"a property-check driver over a frame generator" that a reviewer can read in
one sitting, per §6.1. The control at the foot proves the driver can return
the opposite answer.
"""

from __future__ import annotations

import random

import pytest

from executor.strategies import microvm_protocol as proto
from executor.strategies.microvm_protocol import (
    ChunkAssembler,
    FrameDecoder,
    Op,
    ProtocolError,
    RefusedByPeer,
    SequenceGate,
    argv_payload,
    encode_frame,
)

#: The closed verdict set of the property. A stream that lands anywhere else
#: is a property violation, not a fourth class.
VERDICTS = frozenset({"admitted", "refused", "buffered"})
GRAMMAR = frozenset(Op)

#: The fixed seed: the generator is deterministic run to run (§6.1 "small and
#: deterministic"), and a failure names its stream.
SEED = 53

#: Legal host-side payloads, one per host opcode — the generator's raw
#: material. Built with the protocol's own payload builders where the grammar
#: has one, so the generated frames are frames the sender would really emit.
LEGAL_HOST_PAYLOADS: dict[Op, bytes] = {
    Op.HELLO: b"venya-host-1",
    Op.EXEC_ARGV: argv_payload(["/bin/echo", "hi"]),
    Op.SECRET_BEGIN: proto.secret_begin_payload("4242"),
    Op.SECRET_CHUNK: proto.chunk_payload(1, b"body"),
    Op.SECRET_END: b"",
    Op.ASKPASS_PUT: b"askpass-body",
    Op.ENV_PUT: proto.env_payload({"K": "V"}),
    Op.EXEC_START: b"",
    Op.PING: b"",
}

#: The agent-only opcodes, for the direction family.
AGENT_ONLY = sorted(proto.AGENT_OPS - proto.HOST_OPS)
HOST_ONLY = sorted(proto.HOST_OPS - proto.AGENT_OPS)


def _classify(wire: bytes, *, gate: SequenceGate | None = None) -> tuple[str, object]:
    """Feed one stream to the real parser; return ``(verdict, detail)``.

    The classifier itself enforces the grammar-confinement half of the
    property: an admitted frame carrying an op outside the grammar raises here
    rather than passing as a verdict.
    """
    decoder = FrameDecoder()
    try:
        frames = decoder.feed(wire)
    except ProtocolError as exc:
        return ("refused", str(exc))
    if gate is not None:
        try:
            for frame in frames:
                gate.check(frame.seq)
                gate.assert_direction(frame.op, proto.HOST_OPS, "host")
        except RefusedByPeer as exc:
            assert exc.reason in proto.REFUSE_REASONS, f"gate refusal reason outside the vocabulary: {exc.reason!r}"
            return ("refused", exc.reason)
    if frames:
        for frame in frames:
            assert frame.op in GRAMMAR, f"admitted an op outside the grammar: {frame.op!r}"
        return ("admitted", frames)
    return ("buffered", decoder.pending)


def _expect_class(result: tuple[str, object], expected: str) -> None:
    assert result[0] == expected, f"classifier said {result[0]!r}, expected {expected!r} (detail: {result[1]!r})"


# --------------------------------------------------------------------------
# The generator — systematic families plus a seeded mutation layer
# --------------------------------------------------------------------------


def _legal_streams() -> list[tuple[str, bytes]]:
    """Every legal host frame on its own, and two legal frames in one stream."""
    out: list[tuple[str, bytes]] = []
    for op in sorted(LEGAL_HOST_PAYLOADS):
        out.append((f"legal-{op.name.lower()}", encode_frame(op, 1, LEGAL_HOST_PAYLOADS[op])))
    out.append(("legal-pair", encode_frame(Op.PING, 1) + encode_frame(Op.EXEC_START, 2)))
    return out


def _family_streams() -> list[tuple[str, bytes, str]]:
    """The §6.1 named families with the verdict each one owes.

    Each entry is ``(name, stream, expected verdict)``. The expectations are
    the grammar's own documented answers (the enumerated cells in
    test_microvm_protocol_53.py prove each shape at the cell level); this
    harness replays them systematically so a grammar edit that changes one
    family's verdict turns a cell red here too.
    """
    ping = encode_frame(Op.PING, 1)  # payload-empty frame: the safe base
    out: list[tuple[str, bytes, str]] = []
    # Bad MAGIC: not a frame at all. The decoder holds the bytes rather than
    # discarding them — a lone magic partner may ride the next read — and the
    # skip count fires only when a frame follows the garbage (the cell below
    # pins that counting face; the enumerated protocol cells own it). The
    # AGENT's face of bad magic is the refusal cell cited in the leg report.
    for pos in range(len(proto.MAGIC)):
        damaged = (
            bytes([0x00]) + proto.MAGIC[pos + 1 :]
            if pos == 0
            else proto.MAGIC[:pos] + bytes([0x00]) + proto.MAGIC[pos + 1 :]
        )
        out.append((f"bad-magic-byte-{pos}", damaged + ping[2:], "buffered"))
    # VERSION mismatch: a peer speaking another grammar — fatal refusal.
    out.append(
        (
            "version-mismatch",
            proto.MAGIC
            + bytes((proto.PROTO_VERSION + 1, int(Op.PING), 0))
            + (1).to_bytes(4, "big")
            + (0).to_bytes(4, "big"),
            "refused",
        )
    )
    # Unknown OPCODE: a legal header carrying a number the grammar never named.
    out.append(("unknown-opcode", ping[:3] + bytes([0x63]) + ping[4:], "refused"))
    # Oversize: LEN over the 64 KiB cap — refused before the payload is read.
    header = proto.MAGIC + bytes((proto.PROTO_VERSION, int(Op.PING), 0))
    out.append(
        ("oversize-len", header + (1).to_bytes(4, "big") + (proto.MAX_PAYLOAD + 1).to_bytes(4, "big"), "refused")
    )
    # Truncated at EVERY cut point of a payload-carrying frame: buffered, never
    # a short frame.
    probe = encode_frame(Op.PING, 1, b"probe")
    for cut in range(1, len(probe)):
        out.append((f"truncated-cut-{cut}", probe[:cut], "buffered"))
    # LEN lying short: the sender declared less than it sent. The parser reads
    # the declared frame and holds the remainder — never a crash, never a hang.
    # (The body rule is the consumer's: the wrong-length exit cell and the
    # empty-argv cell at the protocol level own it.)
    lying = encode_frame(Op.PING, 1, b"probe")
    out.append(("len-lying-short", lying[:9] + (2).to_bytes(4, "big") + lying[13:], "admitted"))
    # Zero-length frames where a body is required, at the DECODER level: the
    # grammar admits the frame; the consumer refuses it (cited cells above).
    for op in (Op.EXIT, Op.EXEC_ARGV, Op.SECRET_BEGIN):
        header = proto.MAGIC + bytes((proto.PROTO_VERSION, int(op), 0))
        out.append(
            (f"zero-length-{op.name.lower()}", header + (1).to_bytes(4, "big") + (0).to_bytes(4, "big"), "admitted")
        )
    # Mixed orders the enumerated cells did not carry: two EXEC_STARTs in
    # flight, and EXIT twice. The grammar carries no once-rule for either;
    # the consumer's rules (EXEC_START is a no-op, EXIT is first-wins) are
    # pinned in the protocol and strategy cells.
    out.append(("exec-start-twice", encode_frame(Op.EXEC_START, 1) + encode_frame(Op.EXEC_START, 2), "admitted"))
    out.append(("exit-twice", encode_frame(Op.EXIT, 1) + encode_frame(Op.EXIT, 2), "admitted"))
    return out


def _gate_streams() -> list[tuple[str, object, object, object]]:
    """The gate families: ``(name, call, expected, reason)``.

    ``call`` is a zero-argument thunk over a fresh gate; ``expected`` is
    ``"admitted"`` or ``"refused"``; ``reason`` is the vocabulary bytes a
    refusal must carry.
    """
    out: list[tuple[str, object, object, object]] = []

    def _direction(op: Op, allowed: frozenset[Op], who: str):
        def call() -> str:
            gate = SequenceGate()
            try:
                gate.assert_direction(op, allowed, who)
            except RefusedByPeer as exc:
                return exc.reason
            return "admitted"

        return call

    for op in AGENT_ONLY:
        out.append(
            (
                f"direction-agent-op-from-host-{op.name.lower()}",
                _direction(op, proto.HOST_OPS, "host"),
                b"bad-direction",
                None,
            )
        )
    for op in HOST_ONLY:
        out.append(
            (
                f"direction-host-op-from-agent-{op.name.lower()}",
                _direction(op, proto.AGENT_OPS, "agent"),
                b"bad-direction",
                None,
            )
        )
    # HELLO rides both directions — the deliberate tightening, cited at the
    # protocol level; the harness pins it too so the exception stays named.
    out.append(("direction-hello-from-host", _direction(Op.HELLO, proto.HOST_OPS, "host"), "admitted", None))
    out.append(("direction-hello-from-agent", _direction(Op.HELLO, proto.AGENT_OPS, "agent"), "admitted", None))

    def _replay(seq: int):
        def call():
            gate = SequenceGate()
            gate.check(1)
            gate.check(2)
            gate.check(3)
            try:
                gate.check(seq)
            except RefusedByPeer as exc:
                return exc.reason
            return "admitted"

        return call

    # A replay includes the exact duplicate of the last legal frame (3) and
    # anything at or below the high-water mark.
    for seq in (1, 2, 3):
        out.append((f"replay-seq-{seq}", _replay(seq), b"replay", None))
    return out


def _fuzz_streams(count: int = 1500):
    """The seeded mutation layer: totality over the generated space.

    Six mutation kinds over the legal material — bit flip, byte replace,
    truncation at a random cut, LEN field replaced, two frames concatenated
    (rising or reused sequence), and the untouched legal frame. No expectation
    per stream: the property is that every stream lands in the closed verdict
    set, with the gate engaged and with the gate free, and that nothing
    uncontrolled escapes.
    """
    rng = random.Random(SEED)
    ops = sorted(LEGAL_HOST_PAYLOADS)
    for i in range(count):
        op = rng.choice(ops)
        payload = LEGAL_HOST_PAYLOADS[op]
        seq = rng.randint(1, 5)
        wire = encode_frame(op, seq, payload)
        kind = rng.randint(0, 5)
        if kind == 0 and wire:
            pos = rng.randrange(len(wire))
            wire = wire[:pos] + bytes([wire[pos] ^ (1 << rng.randrange(8))]) + wire[pos + 1 :]
        elif kind == 1 and wire:
            pos = rng.randrange(len(wire))
            wire = wire[:pos] + bytes([rng.randrange(256)]) + wire[pos + 1 :]
        elif kind == 2 and len(wire) > 1:
            wire = wire[: rng.randrange(1, len(wire))]
        elif kind == 3:
            wire = wire[:9] + rng.randrange(2**32).to_bytes(4, "big") + wire[13:]
        elif kind == 4:
            wire = wire + encode_frame(op, rng.randint(1, 5), payload)
        # kind == 5: the untouched legal frame.
        yield f"fuzz-{i}-{kind}", wire


# --------------------------------------------------------------------------
# The driver
# --------------------------------------------------------------------------


def test_the_legal_material_is_admitted():
    for name, wire in _legal_streams():
        _expect_class(_classify(wire, gate=SequenceGate()), "admitted")


def test_every_named_family_returns_the_verdict_it_owes():
    for name, wire, expected in _family_streams():
        _expect_class(_classify(wire), expected)


def test_the_gate_families_refuse_what_they_must_and_admit_what_they_must():
    for name, call, expected, _reason in _gate_streams():
        verdict = call()
        if expected == "admitted":
            assert verdict == "admitted", f"{name}: the gate refused what it must admit"
        else:
            assert verdict == expected, f"{name}: expected refusal {expected!r}, got {verdict!r}"
            assert verdict in proto.REFUSE_REASONS, f"{name}: refusal reason outside the vocabulary"


def test_the_chunk_assembler_holds_its_order_rules_over_generated_orders():
    # The mixed-order family at the body level: the assembler's four rules,
    # replayed as generated orders rather than hand-built cells.
    with pytest.raises(ProtocolError, match="no BEGIN"):
        ChunkAssembler().chunk(1, b"orphan")
    assembler = ChunkAssembler()
    assembler.begin("secret")
    with pytest.raises(ProtocolError, match="already open"):
        assembler.begin("other")
    with pytest.raises(ProtocolError, match="no BEGIN"):
        ChunkAssembler().end()
    assembler2 = ChunkAssembler()
    assembler2.begin("secret")
    with pytest.raises(ProtocolError, match="expected"):
        assembler2.chunk(2, b"skipped the first")
    whole = ChunkAssembler()
    whole.begin("secret")
    whole.chunk(1, b"part-one")
    whole.chunk(2, b"-part-two")
    assert whole.end() == b"part-one-part-two"


def test_resync_counts_the_noise_before_a_frame_and_never_discards_it_silently():
    # The counting discipline the held-by-default face above depends on:
    # garbage that a frame FOLLOWS is skipped AND counted — a channel that ate
    # bytes silently cannot be trusted after the fact. The counter is the
    # instrument; a decode with skipped_bytes at zero would mean the scanner
    # passed the garbage without seeing it.
    decoder = FrameDecoder()
    frames = decoder.feed(b"\x00\x00" + encode_frame(Op.PONG, 1))
    assert [frame.op for frame in frames] == [Op.PONG]
    assert decoder.skipped_bytes == 2
    assert decoder.resyncs == 1


def test_the_parser_is_total_over_the_generated_space():
    """The property itself: totality with named verdicts, gate free AND engaged."""
    for name, wire in _fuzz_streams():
        verdict, _detail = _classify(wire)
        assert verdict in VERDICTS, f"{name}: verdict {verdict!r} outside the closed set"
        gated, _gdetail = _classify(wire, gate=SequenceGate())
        assert gated in VERDICTS, f"{name}: gated verdict {gated!r} outside the closed set"


def test_the_control_can_return_the_opposite_answer():
    # A driver that blesses everything is not a driver. Point the family
    # expectation at the wrong verdict in both directions and prove the
    # classifier's voice is real.
    legal = encode_frame(Op.PING, 1)
    assert _classify(legal)[0] == "admitted"
    with pytest.raises(AssertionError):
        _expect_class(_classify(legal), "refused")
    broken = (
        proto.MAGIC
        + bytes((proto.PROTO_VERSION + 1, int(Op.PING), 0))
        + (1).to_bytes(4, "big")
        + (0).to_bytes(4, "big")
    )
    assert _classify(broken)[0] == "refused"
    with pytest.raises(AssertionError):
        _expect_class(_classify(broken), "admitted")
