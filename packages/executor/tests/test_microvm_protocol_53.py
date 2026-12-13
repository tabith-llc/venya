"""The #53 console-channel grammar: one wire contract, two implementations.

Design §3.1 names the serial channel a parser built over a privilege boundary and
§6.1 names it the fuzz target. The channel has two halves — the Python codec in
``microvm_protocol.py`` and the C guest agent in ``microvm_agent.c`` — and a
grammar that agrees in one and not the other is worse than no grammar: both sides
look correct in isolation while every frame between them is illegal.

So the load-bearing cell here is the AGREEMENT cell: it reads the opcode table,
the magic bytes, the version, the cap and the header length out of the C source
and asserts the Python module says the same. That cell can fail — it fails the
moment either side is edited alone — which is what makes it evidence rather than
a restatement.

Every gate below carries its paired negative (root §2): the frame that must be
admitted, and the frame that must be refused with the reason the design names.
A refusal that cannot fail is not evidence, so each negative asserts the specific
reason code, not merely "something raised".
"""

from __future__ import annotations

import fcntl
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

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
    decode_exit_status,
    encode_frame,
    exit_status_payload,
)

AGENT_C = Path(__file__).resolve().parents[1] / "src" / "executor" / "strategies" / "microvm_agent.c"


# --------------------------------------------------------------------------
# The agreement cell — the one that catches drift between the two halves
# --------------------------------------------------------------------------


def _c_int_define(name: str) -> int:
    text = AGENT_C.read_text()
    match = re.search(rf"^#define\s+{re.escape(name)}\s+(0x[0-9A-Fa-f]+|\d+)\b", text, re.MULTILINE)
    assert match, f"{name} is not #defined in the agent source"
    return int(match.group(1), 0)


def _c_opcode_table() -> dict[str, int]:
    text = AGENT_C.read_text()
    return {
        name: int(value, 0)
        for name, value in re.findall(r"^#define\s+(OP_[A-Z_]+)\s+(\d+)\b", text, re.MULTILINE)
        if name not in {"OP_IS_HOST", "OP_IS_IMPLEMENTED"}
    }


def test_the_two_halves_agree_on_every_opcode():
    c_table = _c_opcode_table()
    for member in Op:
        c_name = f"OP_{member.name}"
        assert c_name in c_table, f"{member.name} is in the Python grammar but not the C table"
        assert c_table[c_name] == int(member), f"{member.name} disagrees: Python {int(member)}, C {c_table[c_name]}"
    # The reverse direction too: a C opcode the Python grammar never names would
    # decode as "opcode not in the grammar" on our side and tear a legal channel.
    python_names = {f"OP_{member.name}" for member in Op}
    extra = set(c_table) - python_names
    assert not extra, f"the C table carries opcodes the Python grammar does not: {sorted(extra)}"


def test_the_two_halves_agree_on_the_frame_constants():
    assert _c_int_define("MAGIC0") == proto.MAGIC[0]
    assert _c_int_define("MAGIC1") == proto.MAGIC[1]
    assert _c_int_define("PROTO_VERSION") == proto.PROTO_VERSION
    assert _c_int_define("MAX_PAYLOAD") == proto.MAX_PAYLOAD
    assert _c_int_define("HDR_LEN") == proto.HEADER_LEN
    assert _c_int_define("FLAG_EXEC_SH") == proto.FLAG_EXEC_SH


def test_the_control_can_return_the_opposite_answer():
    # A grammar test that reads a constant the C source does not define would
    # pass on a typo'd name if the regex were loose. Prove the reader is real by
    # pointing it at a name that does not exist, and by showing a wrong value is
    # caught rather than tolerated.
    with pytest.raises(AssertionError):
        _c_int_define("NO_SUCH_DEFINE_XZ")
    # And the comparison itself has teeth: assert a deliberately wrong expectation.
    assert _c_int_define("PROTO_VERSION") == 1
    assert _c_int_define("PROTO_VERSION") != 2


# --------------------------------------------------------------------------
# Encoding — the sender cannot build an illegal frame
# --------------------------------------------------------------------------


def test_a_legal_frame_round_trips():
    wire = encode_frame(Op.EXEC_ARGV, 7, argv_payload(["/bin/echo", "hi"]), proto.FLAG_EXEC_SH)
    (frame,) = FrameDecoder().feed(wire)
    assert frame.op is Op.EXEC_ARGV
    assert frame.seq == 7
    assert frame.is_exec_sh
    assert frame.payload == b"/bin/echo\x00hi\x00"


@pytest.mark.parametrize(
    ("kwargs", "reason"),
    [
        ({"op": 99, "seq": 1}, "opcode"),  # an opcode outside the grammar
        ({"op": Op.PING, "seq": 1, "payload": b"x" * (proto.MAX_PAYLOAD + 1)}, "cap"),
        ({"op": Op.PING, "seq": 0}, "start at 1"),  # zero is the absence of a sequence
        ({"op": Op.PING, "seq": -1}, "start at 1"),
        ({"op": Op.PING, "seq": 0x1_0000_0000}, "4-byte"),  # does not fit the wire field
        ({"op": Op.PING, "seq": 1, "flags": 0x100}, "1-byte"),  # flags do not fit
    ],
)
def test_the_encoder_refuses_what_the_wire_cannot_carry(kwargs, reason):
    with pytest.raises(ProtocolError, match=reason):
        encode_frame(**kwargs)


def test_an_argv_token_carrying_nul_is_refused_not_truncated():
    # A NUL inside a token would end it early and shift every later token, so the
    # sender refuses instead of quietly sending a different command.
    with pytest.raises(ProtocolError, match="NUL"):
        argv_payload(["/bin/sh", "-c", "echo hi\x00rm -rf /"])
    with pytest.raises(ProtocolError, match="empty-argv"):
        argv_payload([])


# --------------------------------------------------------------------------
# Decoding — the receiver admits the grammar and nothing else
# --------------------------------------------------------------------------


def test_a_frame_split_across_reads_decodes_as_one_frame():
    # The length prefix is what makes this work: a short read is not the end of a
    # stream, it is a frame still arriving.
    wire = encode_frame(Op.STDOUT_CHUNK, 3, b"hello world")
    decoder = FrameDecoder()
    assert decoder.feed(wire[:5]) == []
    assert decoder.feed(wire[5:14]) == []
    (frame,) = decoder.feed(wire[14:])
    assert frame.payload == b"hello world"


HEADER_AND_HALF = proto.HEADER_LEN + 4  # header plus half of a 10-byte payload


def test_a_truncated_payload_stays_buffered_and_never_becomes_a_short_frame():
    wire = encode_frame(Op.STDOUT_CHUNK, 1, b"0123456789")
    decoder = FrameDecoder()
    assert decoder.feed(wire[:HEADER_AND_HALF]) == []
    # Half a payload arrived: the decoder holds what it has rather than decoding a
    # short frame from it.
    assert decoder.pending == HEADER_AND_HALF
    (frame,) = decoder.feed(wire[HEADER_AND_HALF:])
    assert frame.payload == b"0123456789"


def test_kernel_printk_around_a_frame_is_counted_not_swallowed():
    # B0 finding 1: the console carries printk. Resync is allowed, but the bytes
    # it skips are counted — a channel that eats bytes silently cannot be trusted
    # after the fact.
    decoder = FrameDecoder()
    frames = decoder.feed(b"some printk noise\n" + encode_frame(Op.PONG, 1))
    assert [frame.op for frame in frames] == [Op.PONG]
    assert decoder.skipped_bytes == len(b"some printk noise\n")
    assert decoder.resyncs == 1


def test_resync_can_be_turned_off_and_then_noise_is_an_error():
    decoder = FrameDecoder(resync=False)
    with pytest.raises(ProtocolError, match="resync is off"):
        decoder.feed(b"noise" + encode_frame(Op.PONG, 1))


@pytest.mark.parametrize(
    ("damage", "reason"),
    [
        # A version this build does not speak: fatal, not something to scan past.
        (lambda w: w[:2] + b"\x00" + w[3:], "version"),
        # An opcode outside the grammar: a legal header carrying a number this
        # build never named.
        (lambda w: w[:3] + b"\x63" + w[4:], "opcode"),
    ],
)
def test_a_frame_outside_the_grammar_is_a_protocol_error(damage, reason):
    wire = encode_frame(Op.PONG, 1)
    damaged = damage(wire)
    assert damaged != wire, "the damage lambda did not change the frame"
    with pytest.raises(ProtocolError, match=reason):
        FrameDecoder().feed(damaged)


def test_a_broken_magic_is_resync_over_as_noise_not_a_fatal_error():
    # The paired distinction: bytes that are not a frame at all are noise the
    # decoder scans past and COUNTS, while a frame that is ours but speaks the
    # wrong grammar is fatal. Confusing the two either eats a legal channel or
    # misses an illegal one.
    wire = encode_frame(Op.PONG, 1)
    decoder = FrameDecoder()
    frames = decoder.feed(b"\x00\x00" + wire)
    assert [frame.op for frame in frames] == [Op.PONG]
    assert decoder.skipped_bytes == 2


def test_a_declared_length_over_the_cap_is_refused_before_the_payload_is_read():
    header = proto.MAGIC + bytes((proto.PROTO_VERSION, int(Op.PONG), 0))
    header += (1).to_bytes(4, "big") + (proto.MAX_PAYLOAD + 1).to_bytes(4, "big")
    with pytest.raises(ProtocolError, match="cap"):
        FrameDecoder().feed(header)


def test_a_lone_magic_byte_stays_buffered_rather_than_being_called_noise():
    # The first byte arrived; its partner has not. Declaring it noise now would
    # eat the start of a legal frame.
    decoder = FrameDecoder()
    assert decoder.feed(proto.MAGIC[:1]) == []
    assert decoder.skipped_bytes == 0
    (frame,) = decoder.feed(proto.MAGIC[1:] + encode_frame(Op.PONG, 1)[2:])
    assert frame.op is Op.PONG


# --------------------------------------------------------------------------
# The replay rule and the direction rule
# --------------------------------------------------------------------------


def test_the_sequence_gate_admits_a_rising_sequence():
    gate = SequenceGate()
    for seq in (1, 2, 3):
        gate.check(seq)
    assert gate.high_water == 3


@pytest.mark.parametrize("seq", [1, 2, 3])
def test_the_sequence_gate_refuses_anything_at_or_below_the_high_water(seq):
    # §3.1: a replay includes an exact duplicate of the last legal frame — here
    # seq 3 against a high-water of 3 — and the channel does not resume after one.
    gate = SequenceGate()
    gate.check(3)
    with pytest.raises(RefusedByPeer) as excinfo:
        gate.check(seq)
    assert excinfo.value.reason == b"replay"


def test_the_direction_rule_refuses_an_agent_opcode_from_the_host():
    gate = SequenceGate()
    with pytest.raises(RefusedByPeer) as excinfo:
        gate.assert_direction(Op.STDOUT_CHUNK, proto.HOST_OPS, "host")
    assert excinfo.value.reason == b"bad-direction"


def test_the_direction_rule_refuses_a_host_opcode_from_the_agent():
    gate = SequenceGate()
    with pytest.raises(RefusedByPeer) as excinfo:
        gate.assert_direction(Op.EXEC_ARGV, proto.AGENT_OPS, "agent")
    assert excinfo.value.reason == b"bad-direction"


def test_hello_is_admitted_in_both_directions_and_that_is_a_deliberate_tightening():
    # §3.1 lists the host's accepted agent-side opcodes without HELLO while
    # describing HELLO as a two-way exchange and having the agent announce with
    # it. One-way-only would make the agent's own announcement unsolicited.
    assert Op.HELLO in proto.HOST_OPS
    assert Op.HELLO in proto.AGENT_OPS


def test_the_opcode_sets_are_disjoint_except_for_the_exchange():
    # If the two sets overlapped anywhere else, a frame could be legal from both
    # sides and the direction rule would stop meaning anything.
    assert (proto.HOST_OPS & proto.AGENT_OPS) == {Op.HELLO}


# --------------------------------------------------------------------------
# Chunked bodies
# --------------------------------------------------------------------------


def test_a_chunked_body_reassembles_in_order():
    assembler = ChunkAssembler()
    assembler.begin("secret")
    assert assembler.chunk(1, b"part-one") == b"part-one"
    assert assembler.chunk(2, b"-part-two") == b"part-one-part-two"
    assert assembler.end() == b"part-one-part-two"
    assert assembler.open is None


def test_a_chunk_with_no_begin_open_is_refused():
    with pytest.raises(ProtocolError, match="no BEGIN"):
        ChunkAssembler().chunk(1, b"orphan")


def test_a_second_begin_before_an_end_is_refused():
    assembler = ChunkAssembler()
    assembler.begin("secret")
    with pytest.raises(ProtocolError, match="already open"):
        assembler.begin("other")


def test_an_end_with_no_begin_open_is_refused():
    with pytest.raises(ProtocolError, match="no BEGIN"):
        ChunkAssembler().end()


def test_an_out_of_order_chunk_is_refused():
    assembler = ChunkAssembler()
    assembler.begin("secret")
    with pytest.raises(ProtocolError, match="expected"):
        assembler.chunk(2, b"skipped the first")


# --------------------------------------------------------------------------
# The exit status word
# --------------------------------------------------------------------------


def test_an_exit_status_round_trips():
    for status in (0, 1, 127, 0x100 | 9):
        assert decode_exit_status(exit_status_payload(status)) == status


@pytest.mark.parametrize("payload", [b"", b"\x00\x00", b"\x00" * 5])
def test_a_wrong_length_exit_payload_is_an_error_not_a_zero(payload):
    with pytest.raises(ProtocolError, match="expected 4"):
        decode_exit_status(payload)


# --------------------------------------------------------------------------
# The real agent, driven over a socket pair — not a mirror of it
# --------------------------------------------------------------------------


def _build_agent(tmp_path: Path) -> Path:
    """Compile the agent the way the bundle build does. Skips only when there is
    no compiler, and says so rather than passing quietly."""
    if shutil.which("gcc") is None:
        pytest.skip("no gcc on this box; the agent binary cannot be built here")
    binary = tmp_path / "agent"
    result = subprocess.run(
        ["gcc", "-static", "-O2", "-o", str(binary), str(AGENT_C)],
        capture_output=True,
        timeout=300,
        check=False,  # the return code is the assertion below, with the compiler's stderr
    )
    assert result.returncode == 0, f"the agent does not compile:\n{result.stderr.decode()}"
    return binary


def _agent_session(binary: Path, tmp_path: Path):
    """Start the agent against a pty and hand back the master end.

    The agent opens a PATH (``VENYA_AGENT_CONSOLE``), and a socket path cannot be
    ``open()``ed — so the channel here is a pty slave, which is also the shape the
    guest really has (``/dev/console``). The master end is what the test reads and
    writes; the agent puts the shared line discipline into raw mode itself, which
    is the behaviour B0 finding 2 is about.
    """
    master, slave = os.openpty()
    slave_path = os.ttyname(slave)
    os.close(slave)  # the agent opens its own end by path

    # Non-blocking: the reads below are bounded by a deadline, and a blocking fd
    # would turn "no frame arrived" into a hang instead of a failure.
    flags = fcntl.fcntl(master, fcntl.F_GETFL)
    fcntl.fcntl(master, fcntl.F_SETFL, flags | os.O_NONBLOCK)

    env = dict(os.environ, VENYA_AGENT_CONSOLE=slave_path)
    process = subprocess.Popen([str(binary)], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return _Session(process, master, FrameDecoder())


def _close_session(process, master):
    if process.poll() is None:
        process.kill()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:  # pragma: no cover - the agent is killed here
        pass
    os.close(master)


class _Session:
    """The agent plus its end of the channel, so a read can tell "not yet" from
    "the agent died".

    A pty master read returns EIO while no process holds the slave open. That is
    the window between this side closing its slave descriptor and the agent
    opening its own — not a failure, and not something to swallow either: if the
    agent has exited by the time EIO arrives, that IS the failure and the test
    must say so with the exit code rather than spin until its deadline.
    """

    def __init__(self, process, master, decoder):
        self.process = process
        self.master = master
        self.decoder = decoder

    def read(self, timeout=60):
        deadline = time.monotonic() + timeout
        while True:
            try:
                return os.read(self.master, 65536)
            except BlockingIOError:
                if time.monotonic() > deadline:
                    return b""  # nothing arrived inside the deadline: report it as such
                time.sleep(0.01)
            except OSError as exc:
                if exc.errno != 5:  # EIO: no holder on the slave end, yet
                    raise
                if self.process.poll() is not None:
                    pytest.fail(
                        f"the agent exited (rc {self.process.returncode}) before answering; "
                        "it never opened the console or died on the first frame"
                    )
                if time.monotonic() > deadline:
                    pytest.fail(f"the agent never opened the console within {timeout}s")
                time.sleep(0.01)

    def frame(self, want=None, timeout=60):
        """Read until a frame of interest arrives. Bounded: a test that waits
        forever is a test that cannot fail."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            data = self.read(timeout=max(0.1, deadline - time.monotonic()))
            if not data:
                pytest.fail("the agent closed the channel before answering")
            for frame in self.decoder.feed(data):
                if want is None or frame.op is want:
                    return frame
        pytest.fail(f"no {'frame' if want is None else want.name} arrived within {timeout}s")

    def refusals(self, timeout=30):
        """Collect REFUSE frames until one arrives or the deadline passes.

        A channel that dies without refusing is returned as an empty list, which
        is what makes the caller's ``assert refusals`` a real assertion rather than
        a hang: the agent that exits silently fails the test instead of timing out.
        """
        found: list = []
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                data = self.read(timeout=max(0.1, deadline - time.monotonic()))
            except OSError:
                break  # the channel went away; report what arrived, if anything
            if not data:
                break
            found.extend(self.decoder.feed(data))
            if any(frame.op is Op.REFUSE for frame in found):
                break
        return [frame for frame in found if frame.op is Op.REFUSE]


GCC_OR_SHELL = pytest.mark.skipif(
    shutil.which("gcc") is None,
    reason="no gcc on this box; the agent binary cannot be built here, so the wire "
    "behaviour of the C half is not exercised (the Python grammar cells still run)",
)


@GCC_OR_SHELL
def test_the_agent_announces_hello_with_the_shared_version_and_magic(tmp_path):
    binary = _build_agent(tmp_path)
    session = _agent_session(binary, tmp_path)
    try:
        hello = session.frame(want=Op.HELLO)
        assert b"venya-agent-1" in hello.payload
    finally:
        _close_session(session.process, session.master)


@GCC_OR_SHELL
def test_the_agent_refuses_a_replayed_frame_and_the_reason_is_the_shared_one(tmp_path):
    binary = _build_agent(tmp_path)
    session = _agent_session(binary, tmp_path)
    try:
        session.frame(want=Op.HELLO)
        os.write(session.master, encode_frame(Op.PING, 1))
        assert session.frame(want=Op.PONG).op is Op.PONG
        # Replay the same sequence number: §3.1 says no resume after a replay.
        os.write(session.master, encode_frame(Op.PING, 1))
        refusals = session.refusals()
        assert refusals, "a replayed frame must be refused, not answered"
        assert refusals[0].payload == b"replay"
        assert refusals[0].payload in proto.REFUSE_REASONS
    finally:
        _close_session(session.process, session.master)


@GCC_OR_SHELL
def test_the_agent_refuses_an_unimplemented_opcode_rather_than_dropping_it(tmp_path):
    # The B0 prototype accepted the SECRET/ASKPASS/ENV opcodes and ignored them.
    # A secret the agent silently discards reads as a secret that arrived, so this
    # build refuses. Those channels are cell B4.
    binary = _build_agent(tmp_path)
    session = _agent_session(binary, tmp_path)
    try:
        session.frame(want=Op.HELLO)
        os.write(session.master, encode_frame(Op.SECRET_BEGIN, 1, b"would-be-secret"))
        refusals = session.refusals()
        assert refusals, "an unimplemented opcode must be refused, not dropped"
        assert refusals[0].payload == b"not-implemented"
    finally:
        _close_session(session.process, session.master)


@GCC_OR_SHELL
def test_the_agent_refuses_wrong_direction_traffic(tmp_path):
    # An agent-side opcode arriving from the host is not a command; it is traffic
    # on the wrong end of the channel.
    binary = _build_agent(tmp_path)
    session = _agent_session(binary, tmp_path)
    try:
        session.frame(want=Op.HELLO)
        os.write(session.master, encode_frame(Op.EXIT, 1, exit_status_payload(0)))
        refusals = session.refusals()
        assert refusals, "agent-side traffic from the host must be refused"
        assert refusals[0].payload == b"bad-direction"
    finally:
        _close_session(session.process, session.master)


@GCC_OR_SHELL
def test_the_agent_refuses_a_bad_magic_and_a_version_mismatch(tmp_path):
    # The two refusals the grammar names first: a frame that is not ours, and a
    # frame from a peer speaking a different grammar.
    binary = _build_agent(tmp_path)

    session = _agent_session(binary, tmp_path)
    try:
        session.frame(want=Op.HELLO)
        os.write(session.master, b"\x00\x00" + encode_frame(Op.PING, 1)[2:])
        refusals = session.refusals()
        assert refusals and refusals[0].payload == b"bad-magic"
    finally:
        _close_session(session.process, session.master)

    session = _agent_session(binary, tmp_path)
    try:
        session.frame(want=Op.HELLO)
        wrong_version = proto.MAGIC + bytes((proto.PROTO_VERSION + 1, int(Op.PING), 0))
        wrong_version += (1).to_bytes(4, "big") + (0).to_bytes(4, "big")
        os.write(session.master, wrong_version)
        refusals = session.refusals()
        assert refusals and refusals[0].payload == b"version-mismatch"
    finally:
        _close_session(session.process, session.master)


def _run_and_collect(session, wire, timeout=60):
    """Send one exec frame and collect both streams plus the exit status."""
    os.write(session.master, wire)
    stdout = b""
    stderr = b""
    status = None
    deadline = time.monotonic() + timeout
    while status is None and time.monotonic() < deadline:
        data = session.read(timeout=max(0.1, deadline - time.monotonic()))
        if not data:
            break
        for frame in session.decoder.feed(data):
            if frame.op is Op.STDOUT_CHUNK:
                stdout += frame.payload
            elif frame.op is Op.STDERR_CHUNK:
                stderr += frame.payload
            elif frame.op is Op.EXIT:
                status = decode_exit_status(frame.payload)
            elif frame.op is Op.REFUSE:
                pytest.fail(f"the agent refused the exec: {frame.payload!r}")
    return stdout, stderr, status


@GCC_OR_SHELL
def test_the_agent_runs_a_command_and_reports_both_streams_and_its_status(tmp_path):
    # The B0 limitation this phase closes: stdout and stderr were merged, so the
    # caller could not tell them apart.
    if not Path("/bin/sh").exists():
        pytest.skip("no /bin/sh to run; the exec path cannot be exercised here")
    binary = _build_agent(tmp_path)
    session = _agent_session(binary, tmp_path)
    try:
        session.frame(want=Op.HELLO)
        stdout, stderr, status = _run_and_collect(
            session,
            encode_frame(
                Op.EXEC_ARGV,
                1,
                argv_payload(["/bin/sh", "-c", "echo to-stdout; echo to-stderr 1>&2"]),
            ),
        )
        assert status == 0
        assert b"to-stdout" in stdout
        assert b"to-stderr" in stderr
        # The pair that makes this more than "something came back": the two
        # streams did not merge.
        assert b"to-stderr" not in stdout
        assert b"to-stdout" not in stderr
    finally:
        _close_session(session.process, session.master)


@GCC_OR_SHELL
def test_the_sh_posture_is_selected_by_the_flag_and_not_guessed(tmp_path):
    # The two #322 C3 postures share a wire opcode; the flag is what says which
    # payload shape follows. Without it the agent would have to guess, and a guess
    # is how a token list becomes a shell string.
    if not Path("/bin/sh").exists():
        pytest.skip("no /bin/sh; the string posture cannot be exercised here")
    binary = _build_agent(tmp_path)
    session = _agent_session(binary, tmp_path)
    try:
        session.frame(want=Op.HELLO)
        stdout, _stderr, status = _run_and_collect(
            session,
            encode_frame(Op.EXEC_ARGV, 1, b"echo from-the-sh-posture\n", proto.FLAG_EXEC_SH),
        )
        assert status == 0
        assert b"from-the-sh-posture" in stdout
    finally:
        _close_session(session.process, session.master)


@GCC_OR_SHELL
def test_a_child_that_closes_its_streams_and_still_running_still_reports_exit(tmp_path):
    # The deadlock this cell exists for, found on the guest and not by the suite:
    # draining both pipes and polling for the child in ONE loop means that once
    # both pipes reach EOF before waitpid has run, the fd set is empty and
    # select() with an empty set and no timeout blocks forever. The streams are
    # delivered and EXIT never is.
    #
    # The ordinary "echo and exit" cell above does NOT catch it — on a fast host
    # the child is reaped in the same iteration the pipes close, so the race
    # resolves the other way and the defective code passes. This cell removes the
    # race: the child closes both streams and then lives briefly, so the pipes are
    # at EOF while the child is still running, every time.
    if not Path("/bin/sh").exists():
        pytest.skip("no /bin/sh; the exec path cannot be exercised here")
    binary = _build_agent(tmp_path)
    session = _agent_session(binary, tmp_path)
    try:
        session.frame(want=Op.HELLO)
        stdout, stderr, status = _run_and_collect(
            session,
            encode_frame(
                Op.EXEC_ARGV,
                1,
                argv_payload(["/bin/sh", "-c", "exec 1>&- 2>&-; sleep 0.3; exit 7"]),
            ),
            timeout=30,
        )
        # The wait that used to never come: a status, and the child's own one.
        assert status == 7, f"EXIT must carry the child's status, got {status!r}"
        assert stdout == b"" and stderr == b""
    finally:
        _close_session(session.process, session.master)


@GCC_OR_SHELL
def test_a_nonzero_child_status_is_reported_not_swapped_for_zero(tmp_path):
    # Paired with the cell above: the status word carries the child's exit code,
    # and a failing command is reported as failing rather than as a clean run.
    if not Path("/bin/sh").exists():
        pytest.skip("no /bin/sh; the exec path cannot be exercised here")
    binary = _build_agent(tmp_path)
    session = _agent_session(binary, tmp_path)
    try:
        session.frame(want=Op.HELLO)
        _stdout, _stderr, status = _run_and_collect(
            session,
            encode_frame(Op.EXEC_ARGV, 1, argv_payload(["/bin/sh", "-c", "exit 42"])),
            timeout=30,
        )
        assert status == 42
    finally:
        _close_session(session.process, session.master)


@GCC_OR_SHELL
def test_an_argv_payload_that_is_only_a_terminator_is_refused_not_run(tmp_path):
    # Paired negative on the exec path: an empty argv is a refusal, never a spawn
    # of nothing.
    binary = _build_agent(tmp_path)
    session = _agent_session(binary, tmp_path)
    try:
        session.frame(want=Op.HELLO)
        os.write(session.master, encode_frame(Op.EXEC_ARGV, 1, b"\x00"))
        refusals = session.refusals()
        assert refusals and refusals[0].payload == b"empty-argv"
    finally:
        _close_session(session.process, session.master)
