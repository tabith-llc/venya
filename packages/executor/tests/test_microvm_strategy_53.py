# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#53 strategy-phase cells: the microVM strategy over the widened seam.

The load-bearing cell is the KILL-PATH WITNESS, and it runs against a LIVE
CHILD first (the B0 gate: the kill path must work before strategy code is
written against it). This venue carries no hypervisor binary and no kvm-group
membership (`command -v qemu-system-x86_64` rc 1; `/dev/kvm` is
`crw-rw---- root kvm` and this process is not in the group — both re-derived
at the leg's start), so the witness runs against a live stand-in child the
strategy's OWN spawn code starts: a single-process python script named as the
product binary, so the `ps -p` proof reads true and SIGKILL leaves nothing
orphaned. The no-residue proof is design §8 witness 4's: the pid is gone, the
per-run workspace is gone, the #474 claim is released. The QEMU-specific face
of the witness (a real guest, a mid-run kill) is named in the leg report and
rides the dogfood slot.

Everything else here is the phase's contract face: the validate() refusals
(each piece, by name, with the all-present positive control), the #578 create
refusal, the B4 refusals (secrets, askpass, env, cwd — named, audit-logged,
and the secrets one leaves NO tmpfs write), the console-channel exec driver
against a fake agent over a real unix socket (both postures, separate streams,
the exit status, the refusal frame, the #696 timeout lane, HELLO once), and
the two slots filled from B3's refusal record through the shipped read-back.

The reaper cells drive `reap_orphan_microvms` against live children: a leaked
VM is collected, a live owning session is skipped, and an unproved pid is
never killed (the registry's negative).
"""

from __future__ import annotations

import logging
import os
import socket
import subprocess
import threading
import time
from pathlib import Path

import pytest
from venya_contract import CONTAINER_SECRET_DIR

from executor.bundles import SecretBundle
from executor.strategies import microvm_strategy as ms
from executor.strategies import sbx_strategy as sbx
from executor.strategies.base import InjectionStrategy
from executor.strategies.factory import create_strategy
from executor.strategies.microvm_protocol import (
    FLAG_EXEC_SH,
    ChunkAssembler,
    FrameDecoder,
    Op,
    ProtocolError,
    RefusedByPeer,
    argv_payload,
    decode_chunk_payload,
    decode_env_payload,
    encode_frame,
    exit_status_payload,
    put_ack_payload,
)
from executor.strategies.microvm_strategy import (
    QEMU_MIN_VERSION,
    MicrovmCreateTimeoutError,
    MicrovmRuntimeExposureError,
    MicrovmStrategy,
    MicrovmVersionError,
    _parse_qemu_version,
    _pid_argv,
    reap_orphan_microvms,
    require_runtime_isolated_microvm,
    require_supported_qemu,
)

RESOLVER = "192.0.2.53"


# ---------------------------------------------------------------------------
# helpers and fixtures
# ---------------------------------------------------------------------------


def _stand_in(tmp_path: Path, name: str = "qemu-system-x86_64") -> Path:
    """A live child process standing in for the runtime binary.

    A single-process python script (no fork: SIGKILL to it leaves nothing
    orphaned), named as the product binary so the ``ps -p`` proof reads true,
    sleeping so the cell's kill — not a timer — ends it. It writes its own pid
    to the ``-pidfile`` its argv carries (the face the real qemu writes, so
    the reaper reads a real artifact) and to a fixed witness path the cells
    read back.
    """
    witness = tmp_path / "standin.pid"
    script = tmp_path / name
    script.write_text(
        "#!/usr/bin/env python3\n"
        "import os, sys, time\n"
        f"_witness = {str(witness)!r}\n"
        "pid = str(os.getpid())\n"
        "for _i, _a in enumerate(sys.argv):\n"
        "    if _a == '-pidfile' and _i + 1 < len(sys.argv):\n"
        "        try:\n"
        "            with open(sys.argv[_i + 1], 'w') as _fh:\n"
        "                _fh.write(pid)\n"
        "        except OSError:\n"
        "            pass\n"
        "try:\n"
        "    with open(_witness, 'w') as _fh:\n"
        "        _fh.write(pid)\n"
        "except OSError:\n"
        "    pass\n"
        "time.sleep(300)\n"
    )
    script.chmod(0o755)
    return script


def _pair_opener():
    """The console seam: a connected socketpair end, held open by the channel."""

    def open_pair() -> socket.socket:
        host_end, _peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        return host_end

    return open_pair


def _agent_opener(sockpath: str):
    """The console seam pointed at the fake agent's socket, bounded."""

    def open_agent() -> socket.socket:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        end = time.monotonic() + 5.0
        while time.monotonic() < end:
            if os.path.exists(sockpath):
                try:
                    sock.connect(sockpath)
                    return sock
                except OSError:
                    pass
            time.sleep(0.05)
        raise TimeoutError(f"cannot connect to {sockpath}")

    return open_agent


def _wait_for(path: Path, timeout: float = 5.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if path.exists():
            return True
        time.sleep(0.05)
    return path.exists()


@pytest.fixture
def strategy_env(tmp_path, monkeypatch):
    """The workspace base and the #474 registry, pointed at the test's own."""
    monkeypatch.setattr(sbx, "WORKSPACE_BASE", str(tmp_path / "workspaces"))
    sbx.clear_live_sandboxes()
    yield tmp_path
    sbx.clear_live_sandboxes()


def _make_strategy(
    tmp_path: Path,
    *,
    stand_in: Path | None = None,
    memory: int | None = 512,
    console_opener=None,
    entries: tuple[str, ...] = ("example.com",),
):
    allowlist = tmp_path / "allowlist.txt"
    allowlist.write_text("\n".join(entries) + "\n")
    kernel = tmp_path / "guest-kernel"
    kernel.write_bytes(b"")  # any file: the stand-in ignores the arguments
    initramfs = tmp_path / "initramfs.cpio.gz"
    initramfs.write_bytes(b"")
    return MicrovmStrategy(
        dns_resolver=RESOLVER,
        egress_allowlist_path=allowlist,
        sandbox_memory_mb=memory,
        qemu_binary=str(stand_in) if stand_in else "qemu-system-x86_64-absent",
        kernel_path=str(kernel),
        initramfs_path=str(initramfs),
        kvm_device=str(tmp_path / "no-such-kvm"),
        console_opener=console_opener,
    )


class _FakeAgent:
    """The fixture handle: what the agent saw, and the knobs a cell sets.

    ``config`` keys a cell may set: ``stdout``/``stderr``/``status`` for the exec
    answer, ``refuse`` to refuse every exec, ``silent`` to answer nothing, ``on_exec``
    as a callback, and for the put channels ``refuse_on`` (the opcode to refuse
    instead of answering), ``no_ack`` (stay silent after a put) and ``secret_mode`` /
    ``askpass_mode`` (the mode the guest reports for the file it wrote).

    A fake that accepts what the real agent refuses is the false-green class, so
    every knob here has a matching cell in the protocol file that drives the REAL
    agent over a pty; this one exists to drive the STRATEGY's half of the channel.
    """

    def __init__(self, sockpath: str, state: dict, stop: threading.Event):
        self.sockpath = sockpath
        self.state = state
        self.config: dict = {"on_exec": None}
        self._stop = stop
        #: The bodies this agent has reassembled, by secret id — what the guest would
        #: have written, so a cell can prove the bytes that crossed the channel.
        self.bodies: dict[str, bytes] = {}


@pytest.fixture
def fake_agent(tmp_path):
    """A guest-agent stand-in on a real unix socket: speaks §3.1, one exec.

    Sends its boot HELLO on connect (the agent's face: HELLO is written once,
    at boot), answers the host's HELLO, and answers each EXEC_ARGV with the
    configured chunks and exit status — or a REFUSE, or nothing at all. Every
    frame it receives is recorded, so a cell can prove what was sent AND what
    was not.
    """
    sockpath = str(tmp_path / "agent.sock")
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(sockpath)
    server.listen(1)
    server.settimeout(0.25)
    state: dict = {"received": [], "assembler_errors": [], "env": None}
    stop = threading.Event()
    agent = _FakeAgent(sockpath, state, stop)
    config = agent.config

    def send(conn, counter: list, op: Op, payload: bytes = b"") -> None:
        counter[0] += 1
        try:
            conn.sendall(encode_frame(op, counter[0], payload))
        except OSError:
            # The peer closed first — a teardown race in a cell that refuses
            # before reading the boot HELLO, not an error worth a thread death.
            pass

    def serve() -> None:
        conn = None
        while conn is None and not stop.is_set():
            try:
                conn, _peer = server.accept()
            except TimeoutError:
                continue  # the strategy connects after the fixture yields
            except OSError:
                return
        if conn is None:
            return
        conn.settimeout(0.2)
        decoder = FrameDecoder()
        counter = [0]
        assembler = ChunkAssembler()  # the SAME receive-side rules the host codec enforces
        open_id = ""
        send(conn, counter, Op.HELLO, b"fake-agent-1")  # the boot announcement

        def answer_put(op: Op, frame) -> None:
            """One put frame, assembled under the real assembler's order rules."""
            nonlocal open_id
            if config.get("refuse_on") is op:
                send(conn, counter, Op.REFUSE, config.get("refuse_reason", b"not-implemented"))
                return
            if op is Op.SECRET_BEGIN:
                open_id = frame.payload.decode()
                assembler.begin(open_id)
                return
            if op is Op.SECRET_CHUNK:
                index, data = decode_chunk_payload(frame.payload)
                if config.get("drop_chunk_index") == index:
                    # The plant: the peer's view of the body is missing a chunk, so
                    # its assembler meets an index out of order and refuses.
                    return
                assembler.chunk(index, data)
                return
            if op is Op.SECRET_END:
                agent.bodies[open_id] = assembler.end()
                if not config.get("no_ack"):
                    send(conn, counter, Op.SECRET_ACK, put_ack_payload(Op.SECRET_END, config.get("secret_mode", 0o400)))
                return
            if op is Op.ASKPASS_PUT:
                if not config.get("no_ack"):
                    send(
                        conn,
                        counter,
                        Op.SECRET_ACK,
                        put_ack_payload(Op.ASKPASS_PUT, config.get("askpass_mode", 0o555)),
                    )
                return
            if op is Op.ENV_PUT:
                # No ack, exactly as the real agent answers: the env body is not
                # complete until the exec boundary says so.
                state["env"] = decode_env_payload(frame.payload)
                return

        while not stop.is_set():
            try:
                data = conn.recv(65536)
            except TimeoutError:
                continue
            except OSError:
                break
            if not data:
                break
            for frame in decoder.feed(data):
                state["received"].append(frame)
                if frame.op is Op.HELLO:
                    send(conn, counter, Op.HELLO, b"fake-agent-1")
                elif frame.op in (Op.SECRET_BEGIN, Op.SECRET_CHUNK, Op.SECRET_END, Op.ASKPASS_PUT, Op.ENV_PUT):
                    try:
                        answer_put(frame.op, frame)
                    except ProtocolError as exc:
                        # A mis-ordered or truncated body: the real agent refuses and
                        # tears the channel down, so this one does the same.
                        state["assembler_errors"].append(str(exc))
                        send(conn, counter, Op.REFUSE, b"bad-order")
                        conn.close()
                        return
                elif frame.op is Op.EXEC_ARGV:
                    if config.get("on_exec") is not None:
                        config["on_exec"](frame)
                    if config.get("refuse"):
                        send(conn, counter, Op.REFUSE, b"not-implemented")
                        continue
                    if config.get("silent"):
                        continue  # the agent that says nothing: no chunks, no EXIT
                    stdout = config.get("stdout", b"")
                    stderr = config.get("stderr", b"")
                    for start in range(0, max(len(stdout), 1), 65536):
                        if stdout[start : start + 65536]:
                            send(conn, counter, Op.STDOUT_CHUNK, stdout[start : start + 65536])
                    for start in range(0, max(len(stderr), 1), 65536):
                        if stderr[start : start + 65536]:
                            send(conn, counter, Op.STDERR_CHUNK, stderr[start : start + 65536])
                    send(conn, counter, Op.EXIT, exit_status_payload(config.get("status", 0)))
                    if config.get("exit_twice"):
                        # §6.1 mixed orders: a peer that reports the exit twice.
                        send(conn, counter, Op.EXIT, exit_status_payload(config.get("second_status", 9)))

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    yield agent
    stop.set()
    thread.join(timeout=2)
    server.close()


# ---------------------------------------------------------------------------
# the B0 gate: the kill path, against a LIVE CHILD first
# ---------------------------------------------------------------------------


def test_kill_path_witness_live_child_leaves_no_residue(strategy_env, tmp_path):
    """Design §8 witness 4, at the mechanism level: a live child, killed by
    the strategy's own kill path, leaves no pid, no workspace, no claim.

    The QEMU-specific face of this witness (a real guest, a mid-run kill)
    needs a hypervisor this venue does not carry; the leg report names it and
    it rides the dogfood slot. What runs HERE is the mechanism the strategy
    code is written against: prove, kill, reap, release, delete.
    """
    stand_in = _stand_in(tmp_path)
    strategy = _make_strategy(tmp_path, stand_in=stand_in, console_opener=_pair_opener())
    sandbox = "venya-witness-0001"
    strategy.create_sandbox(sandbox, session_id="witness-session")
    pid = strategy._qemu.pid

    # The child is LIVE, and the process table's own answer names the runtime.
    argv = _pid_argv(pid)
    assert argv is not None and "qemu-system-x86_64" in argv
    assert sandbox in sbx.live_sandbox_names()  # the #474 claim, registered
    workspace = Path(sbx.WORKSPACE_BASE) / sandbox
    assert workspace.is_dir()

    rc = strategy.remove_sandbox()

    # The no-residue proof: pid gone, workspace gone, claim released.
    assert rc == 0
    assert _pid_argv(pid) is None
    assert not workspace.exists()
    assert sandbox not in sbx.live_sandbox_names()


def test_create_refuses_when_the_console_never_appears(strategy_env, tmp_path, monkeypatch):
    """The create-window negative: a VM whose console never arrives is refused,
    and the refusal cleans up after itself — child dead, workspace gone, no
    claim. The stand-in creates no console socket, which is the face a
    hypervisor that fails to start would show."""
    monkeypatch.setenv("VENYA_MICROVM_CREATE_TIMEOUT", "0.5")
    stand_in = _stand_in(tmp_path)
    strategy = _make_strategy(tmp_path, stand_in=stand_in)  # the DEFAULT opener
    sandbox = "venya-noconsole-0001"
    with pytest.raises(MicrovmCreateTimeoutError):
        strategy.create_sandbox(sandbox, session_id="s")
    assert sandbox not in sbx.live_sandbox_names()
    assert not (Path(sbx.WORKSPACE_BASE) / sandbox).exists()
    assert strategy._qemu is None
    # The child is dead: the pid the stand-in wrote is gone from the table.
    witness = tmp_path / "standin.pid"
    assert _wait_for(witness)
    pid = int(witness.read_text())
    assert _pid_argv(pid) is None


# ---------------------------------------------------------------------------
# validate(): each piece by name, and the all-present positive control
# ---------------------------------------------------------------------------


def _piece_files(tmp_path: Path) -> dict:
    kernel = tmp_path / "guest-kernel"
    kernel.write_bytes(b"")
    initramfs = tmp_path / "initramfs.cpio.gz"
    initramfs.write_bytes(b"")
    kvm = tmp_path / "fake-kvm"  # a regular file opens: the check is the open
    kvm.write_bytes(b"")
    return {"kernel": str(kernel), "initramfs": str(initramfs), "kvm": str(kvm)}


def test_validate_refuses_when_the_qemu_binary_is_absent(tmp_path):
    pieces = _piece_files(tmp_path)
    strategy = MicrovmStrategy(
        dns_resolver=RESOLVER,
        sandbox_memory_mb=512,
        qemu_binary=str(tmp_path / "no-such-qemu"),
        kernel_path=pieces["kernel"],
        initramfs_path=pieces["initramfs"],
        kvm_device=pieces["kvm"],
    )
    with pytest.raises(RuntimeError, match="not on this host"):
        strategy.validate()


def test_validate_refuses_when_kvm_cannot_be_opened(tmp_path):
    # The REAL /dev/kvm on this box: the device exists and this process is
    # not in the kvm group, so the open fails — the refusal names the device
    # and the group check R5 points at.
    pieces = _piece_files(tmp_path)
    strategy = MicrovmStrategy(
        dns_resolver=RESOLVER,
        sandbox_memory_mb=512,
        qemu_binary="/bin/true",
        kvm_device="/dev/kvm",
        kernel_path=pieces["kernel"],
        initramfs_path=pieces["initramfs"],
    )
    with pytest.raises(RuntimeError, match="KVM is not available"):
        strategy.validate()


def test_the_kvm_refusal_names_the_unit_allowance_before_the_group_grant():
    """#925: the old text appended the sbx note, which sent the operator to the
    `kvm` group grant — the grant the installer had already made — while the
    unit's PrivateDevices hid the device. The refusal now names the three faces
    in the order they actually bite: the unit's device allowance first, then
    nested/hardware virtualization, and the group grant last. The sbx note
    itself is untouched (test_sbx_install_route_795.py pins it for that face)."""
    text = ms.microvm_kvm_refusal("/dev/kvm", FileNotFoundError())
    assert (
        "BindPaths" in text and "DeviceAllow" in text
    ), "the refusal must name the unit's /dev/kvm allowance — the measured cause"
    assert "nested virtualization" in text, (
        "a VM host missing nested virtualization is the face an operator cannot " "see from the refusal alone"
    )
    unit_pos = text.index("BindPaths")
    group_pos = text.index("getent group kvm")
    assert unit_pos < group_pos, (
        "the group grant is checked LAST now: it was the wrong-path advice when " "it was the only face named"
    )
    assert text.count("getent group kvm") == 1


def test_validate_refuses_when_the_bundle_is_not_in_place(tmp_path):
    pieces = _piece_files(tmp_path)
    strategy = MicrovmStrategy(
        dns_resolver=RESOLVER,
        sandbox_memory_mb=512,
        qemu_binary="/bin/true",
        kvm_device=pieces["kvm"],
        kernel_path=str(tmp_path / "no-such-kernel"),
        initramfs_path=None,
    )
    with pytest.raises(RuntimeError, match="guest bundle is not in place"):
        strategy.validate()


def test_validate_passes_when_every_piece_is_present(tmp_path):
    # The positive control beside the three refusals: the SAME validate, with
    # every piece present, returns cleanly. The physical KVM face (a real
    # device this process may open) rides the dogfood slot; the mechanism the
    # check runs — the open — is exercised here in both directions.
    pieces = _piece_files(tmp_path)
    strategy = MicrovmStrategy(
        dns_resolver=RESOLVER,
        sandbox_memory_mb=512,
        qemu_binary="/bin/true",
        kvm_device=pieces["kvm"],
        kernel_path=pieces["kernel"],
        initramfs_path=pieces["initramfs"],
    )
    assert strategy.validate() is None


# ---------------------------------------------------------------------------
# #578: the create refuses without an explicit cap, before anything exists
# ---------------------------------------------------------------------------


def test_create_refuses_without_an_explicit_memory_cap(strategy_env, tmp_path):
    stand_in = _stand_in(tmp_path)
    strategy = _make_strategy(tmp_path, stand_in=stand_in, memory=None, console_opener=_pair_opener())
    sandbox = "venya-nocap-0001"
    with pytest.raises(RuntimeError, match="sandbox_memory_mb is not configured"):
        strategy.create_sandbox(sandbox, session_id="s")
    assert not (Path(sbx.WORKSPACE_BASE) / sandbox).exists()
    assert sandbox not in sbx.live_sandbox_names()


# ---------------------------------------------------------------------------
# the reaper: a leaked VM is collected; a live session is skipped; an
# unproved pid is never killed
# ---------------------------------------------------------------------------


def test_reaper_collects_a_leaked_vm(strategy_env, tmp_path):
    stand_in = _stand_in(tmp_path)
    strategy = _make_strategy(tmp_path, stand_in=stand_in, console_opener=_pair_opener())
    sandbox = "venya-leaked-0001"
    strategy.create_sandbox(sandbox, session_id="s")
    pid = strategy._qemu.pid
    workspace = Path(sbx.WORKSPACE_BASE) / sandbox
    assert _wait_for(workspace / "qemu.pid")  # the real artifact the spawn asks for
    # The strategy dies without removing: the child lives on, the claim dies
    # with the process (the registry is in-memory), the pidfile stays.
    strategy._qemu = None
    sbx.release_live_sandbox(sandbox)

    reaped = reap_orphan_microvms(expected_binary=str(stand_in))

    assert reaped == 1
    assert _pid_argv(pid) is None  # the pid is gone — proved with ps -p
    assert not workspace.exists()
    assert sandbox not in sbx.live_sandbox_names()


def test_reaper_skips_a_live_owning_session(strategy_env, tmp_path):
    stand_in = _stand_in(tmp_path)
    strategy = _make_strategy(tmp_path, stand_in=stand_in, console_opener=_pair_opener())
    sandbox = "venya-owned-0001"
    strategy.create_sandbox(sandbox, session_id="s")
    pid = strategy._qemu.pid

    reaped = reap_orphan_microvms(expected_binary=str(stand_in))

    assert reaped == 0  # the claim is live — the reaper never collects it
    assert _pid_argv(pid) is not None  # and the child is untouched
    assert strategy.remove_sandbox() == 0  # the cell's own cleanup


def test_reaper_never_kills_an_unproved_pid(strategy_env, tmp_path):
    stand_in = _stand_in(tmp_path)
    stranger = tmp_path / "not-the-runtime"
    stranger.write_text("#!/usr/bin/env python3\nimport time\ntime.sleep(300)\n")
    stranger.chmod(0o755)
    workspace = Path(sbx.WORKSPACE_BASE) / "venya-stranger-0001"
    workspace.mkdir(parents=True)
    proc = subprocess.Popen(
        [str(stranger)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    (workspace / "qemu.pid").write_text(str(proc.pid))
    try:
        reaped = reap_orphan_microvms(expected_binary=str(stand_in))
        # The proof failed (the pid's own command line does not name the
        # runtime), so the process is NEVER killed — a reused pid is somebody
        # else's. The workspace residue is still collected: the VM it named
        # is gone.
        assert _pid_argv(proc.pid) is not None
        assert reaped == 1
        assert not workspace.exists()
    finally:
        proc.kill()
        proc.wait(timeout=10)


# ---------------------------------------------------------------------------
# B4: the secret, askpass and env channels — positives and their paired negatives
# ---------------------------------------------------------------------------


def _stage(tmp_path, monkeypatch, secret_id: str = "4242", value: bytes = b"canary-value"):
    """A strategy that has staged one secret, on a tmpfs base inside tmp_path.

    The base is the sbx module's own constant and the microVM staging reads it at
    call time, so pointing it here moves every byte this fixture writes into the
    test's own directory — no cell writes to the host's real /dev/shm.
    """
    base = tmp_path / "secrets-base"
    monkeypatch.setattr(sbx, "SECRET_TMPFS_BASE", str(base))
    strategy = _make_strategy(tmp_path, stand_in=_stand_in(tmp_path))
    result = strategy.prepare([SecretBundle(secret_id=secret_id, value=value, wrapped_value=b"")], "5355")
    return strategy, result, base


def test_prepare_stages_secrets_on_tmpfs_at_0400_and_cleans_them_up(tmp_path, monkeypatch):
    # The positive half of the staging row: the file exists, at 0400, in a 0700
    # session dir under the sbx base, the mount names the contract's container
    # path, and the registered cleanup callable takes the dir back.
    _strategy, result, base = _stage(tmp_path, monkeypatch)
    (mount,) = result.secret_mounts
    assert mount.secret_id == "4242"
    assert mount.container_path == f"{CONTAINER_SECRET_DIR}/4242"
    assert Path(mount.path).read_bytes() == b"canary-value"
    assert oct(Path(mount.path).stat().st_mode & 0o777) == "0o400"
    assert oct(Path(mount.path).parent.stat().st_mode & 0o777) == "0o700"
    assert Path(mount.path).parent.parent == base
    assert result.cleanup() == [] and result.all_clean
    assert not Path(mount.path).parent.exists(), "the cleanup callable left the session dir"


def test_a_malformed_secret_id_aborts_prepare_with_nothing_on_tmpfs(tmp_path, monkeypatch):
    """The re-pointed cell: the boundary refusal, with its no-write assertion kept.

    BEFORE this leg the cell at this coordinate asserted that prepare() REFUSED a
    secret by name ("the secret channel is B4") and left no tmpfs write. B4 lands
    the channel, so the subject moved to the refusal the design's injection pair
    names: a malformed id aborts prepare BEFORE any filesystem write. The
    no-tmpfs-write assertion is kept and made non-vacuous — the base directory is
    asserted absent, which the positive cell above proves the staging path does
    create when the id is legal.
    """
    base = tmp_path / "secrets-base"
    monkeypatch.setattr(sbx, "SECRET_TMPFS_BASE", str(base))
    strategy = _make_strategy(tmp_path, stand_in=_stand_in(tmp_path))
    bad = SecretBundle(secret_id="../../escape", value=b"x", wrapped_value=b"")
    with pytest.raises(ValueError, match="unsafe secret_id"):
        strategy.prepare([bad], "5355-no-write")
    assert not base.exists(), "a refused id created the tmpfs base"
    assert strategy._session_dir is None
    # The real base keeps its own face: nothing for this session landed there.
    real = Path("/dev/shm/venya-secrets")
    assert not real.is_dir() or not any("5355-no-write" in entry.name for entry in real.iterdir())


def test_copy_secrets_sends_the_body_over_the_channel_and_never_argv(strategy_env, tmp_path, monkeypatch, fake_agent):
    strategy, result, _base = _stage(tmp_path, monkeypatch)
    strategy._console_opener = _agent_opener(fake_agent.sockpath)
    strategy.create_sandbox("venya-b4-copy", session_id="s")
    strategy.copy_secrets_into_sandbox(result.secret_mounts)

    frames = fake_agent.state["received"]
    kinds = [frame.op for frame in frames]
    # What the AGENT received: the boot HELLO it sends is its own, and the strategy
    # reads it lazily, so the recorded face is the transfer itself.
    assert kinds == [Op.SECRET_BEGIN, Op.SECRET_CHUNK, Op.SECRET_END], kinds
    assert frames[0].payload == b"4242"
    _index, data = decode_chunk_payload(frames[1].payload)
    assert data == b"canary-value"
    assert fake_agent.bodies == {"4242": b"canary-value"}, "the guest did not reassemble the body"
    # The claim is the mode the guest reported, and the channel is still open: a
    # confirmed copy leaves the run usable.
    assert strategy._channel is not None
    # #322 C3: no value rode argv. There is no exec frame at all in this cell, and
    # the bytes are not in any frame's payload outside the chunk that carries them.
    assert not [f for f in frames if f.op is Op.EXEC_ARGV]
    strategy.remove_sandbox()


def test_a_guest_refusal_mid_copy_tears_the_channel_down_and_raises(strategy_env, tmp_path, monkeypatch, fake_agent):
    # The paired negative: an agent REFUSE is fatal. A copy that silently vanished
    # would read to the caller as a secret that arrived.
    strategy, result, _base = _stage(tmp_path, monkeypatch)
    strategy._console_opener = _agent_opener(fake_agent.sockpath)
    strategy.create_sandbox("venya-b4-refuse", session_id="s")
    fake_agent.config["refuse_on"] = Op.SECRET_END
    fake_agent.config["refuse_reason"] = b"io"
    with pytest.raises(RuntimeError, match="did not confirm secret 4242"):
        strategy.copy_secrets_into_sandbox(result.secret_mounts)
    assert strategy._channel is None, "a refused transfer left the channel open"
    strategy.remove_sandbox()


def test_a_truncated_chunk_sequence_is_refused_and_raises(strategy_env, tmp_path, monkeypatch, fake_agent):
    # The other half of the same pair: a body that arrives incomplete cannot become
    # a whole one. The peer drops a chunk, its assembler refuses, and the strategy
    # reports no copy.
    strategy, result, _base = _stage(tmp_path, monkeypatch, value=b"a" * 200000)
    strategy._console_opener = _agent_opener(fake_agent.sockpath)
    strategy.create_sandbox("venya-b4-trunc", session_id="s")
    fake_agent.config["drop_chunk_index"] = 1
    with pytest.raises(RuntimeError, match="did not confirm secret 4242"):
        strategy.copy_secrets_into_sandbox(result.secret_mounts)
    assert fake_agent.state["assembler_errors"], "the guest never saw a mis-ordered body"
    assert strategy._channel is None
    strategy.remove_sandbox()


def test_a_guest_that_never_answers_is_a_timeout_not_a_success(strategy_env, tmp_path, monkeypatch, fake_agent):
    # Silence is not confirmation: the host waits for the guest's answer about the
    # mode, and a guest that says nothing blows the bound instead of reporting a copy.
    strategy, result, _base = _stage(tmp_path, monkeypatch)
    strategy._console_opener = _agent_opener(fake_agent.sockpath)
    strategy.create_sandbox("venya-b4-silent", session_id="s")
    fake_agent.config["no_ack"] = True
    monkeypatch.setattr(ms, "MICROVM_ACK_TIMEOUT", 1.0)
    with pytest.raises((TimeoutError, RuntimeError)):
        strategy.copy_secrets_into_sandbox(result.secret_mounts)
    strategy.remove_sandbox()


def test_a_secret_landed_at_the_wrong_mode_is_not_reported_as_copied(strategy_env, tmp_path, monkeypatch, fake_agent):
    # #559's lesson at this layer: the claim is the mode the guest reports, not the
    # fact that bytes left.
    strategy, result, _base = _stage(tmp_path, monkeypatch)
    strategy._console_opener = _agent_opener(fake_agent.sockpath)
    strategy.create_sandbox("venya-b4-mode", session_id="s")
    fake_agent.config["secret_mode"] = 0o644
    with pytest.raises(RuntimeError, match="not 0400"):
        strategy.copy_secrets_into_sandbox(result.secret_mounts)
    assert strategy._channel is None
    strategy.remove_sandbox()


def test_write_askpass_helper_sends_the_static_text_and_asserts_the_mode(strategy_env, tmp_path, fake_agent):
    stand_in = _stand_in(tmp_path)
    strategy = _make_strategy(tmp_path, stand_in=stand_in, console_opener=_agent_opener(fake_agent.sockpath))
    strategy.create_sandbox("venya-b4-askpass", session_id="s")
    strategy.write_askpass_helper()
    frames = [f for f in fake_agent.state["received"] if f.op is Op.ASKPASS_PUT]
    (frame,) = frames
    assert frame.payload == sbx.ASKPASS_HELPER_CONTENT.encode("utf-8")
    assert strategy._channel is not None
    strategy.remove_sandbox()


def test_an_askpass_helper_without_an_exec_bit_is_not_reported_as_written(strategy_env, tmp_path, fake_agent):
    # A helper that cannot be exec'd fails the clone shape at rc 126 (#559), so the
    # mode the guest reports is the claim and a mode with no exec bit is a failure.
    stand_in = _stand_in(tmp_path)
    strategy = _make_strategy(tmp_path, stand_in=stand_in, console_opener=_agent_opener(fake_agent.sockpath))
    strategy.create_sandbox("venya-b4-askpass-bad", session_id="s")
    fake_agent.config["askpass_mode"] = 0o644
    with pytest.raises(RuntimeError, match="carries no exec bit"):
        strategy.write_askpass_helper()
    assert strategy._channel is None
    strategy.remove_sandbox()


def test_env_override_rides_the_env_channel_and_never_argv(strategy_env, tmp_path, fake_agent, caplog):
    stand_in = _stand_in(tmp_path)
    fake_agent.config.update({"stdout": b"", "status": 0})
    strategy = _make_strategy(tmp_path, stand_in=stand_in, console_opener=_agent_opener(fake_agent.sockpath))
    strategy.create_sandbox("venya-b4-env", session_id="s")
    with caplog.at_level(logging.DEBUG, logger="venya.executor.strategies.microvm"):
        result = strategy.execute_command("printenv", env_override={"VENYA_B4_CANARY": "canary-value-1"})
    assert result.returncode == 0
    frames = fake_agent.state["received"]
    env_frames = [f for f in frames if f.op is Op.ENV_PUT]
    (env_frame,) = env_frames
    assert decode_env_payload(env_frame.payload) == [("VENYA_B4_CANARY", "canary-value-1")]
    # The env frame precedes the exec frame: the guest holds the values for the
    # child that the exec frame names.
    assert [f.op for f in frames].index(Op.ENV_PUT) < [f.op for f in frames].index(Op.EXEC_ARGV)
    # #322 C3: the value is in no argv frame, and in no log line either.
    for frame in frames:
        if frame.op is Op.EXEC_ARGV:
            assert b"canary-value-1" not in frame.payload
    logged = [record.getMessage() for record in caplog.records]
    assert not any("canary-value-1" in line for line in logged), "an env value reached a log line"
    strategy.remove_sandbox()


def test_an_invalid_env_name_is_refused_before_anything_is_sent(strategy_env, tmp_path, fake_agent):
    # Paired negative on the env channel: a name that is not an identifier refuses
    # on the sending side, before a byte crosses the boundary.
    stand_in = _stand_in(tmp_path)
    strategy = _make_strategy(tmp_path, stand_in=stand_in, console_opener=_agent_opener(fake_agent.sockpath))
    strategy.create_sandbox("venya-b4-env-bad", session_id="s")
    with pytest.raises(ProtocolError):
        strategy.execute_command("printenv", env_override={"NOT A NAME": "x"})
    assert not [f for f in fake_agent.state["received"] if f.op in (Op.ENV_PUT, Op.EXEC_ARGV)]
    strategy.remove_sandbox()


def test_a_multi_line_env_value_is_refused_before_anything_is_sent(strategy_env, tmp_path, fake_agent):
    stand_in = _stand_in(tmp_path)
    strategy = _make_strategy(tmp_path, stand_in=stand_in, console_opener=_agent_opener(fake_agent.sockpath))
    strategy.create_sandbox("venya-b4-env-nl", session_id="s")
    with pytest.raises(ProtocolError, match="multi-line"):
        strategy.execute_command("printenv", env_override={"K": "two\nlines"})
    assert not [f for f in fake_agent.state["received"] if f.op in (Op.ENV_PUT, Op.EXEC_ARGV)]
    strategy.remove_sandbox()


def test_cwd_is_refused_by_name(strategy_env, tmp_path, fake_agent):
    stand_in = _stand_in(tmp_path)
    strategy = _make_strategy(tmp_path, stand_in=stand_in, console_opener=_agent_opener(fake_agent.sockpath))
    sandbox = "venya-cwd-0001"
    strategy.create_sandbox(sandbox, session_id="s")
    with pytest.raises(RuntimeError, match="per-command cwd"):
        strategy.execute_command("pwd", cwd="/tmp")
    strategy.remove_sandbox()


# ---------------------------------------------------------------------------
# B5: the boot probes — version floor and the runtime-isolation assertion
# ---------------------------------------------------------------------------


def _version_binary(tmp_path: Path, line: str) -> Path:
    """A stand-in runtime that answers ``--version`` with one line."""
    script = tmp_path / "qemu-version-standin"
    script.write_text(f'#!/bin/sh\necho {line!r} | tr -d "\'"\n')
    script.chmod(0o755)
    return script


QEMU_10_2_1 = "QEMU emulator version 10.2.1 (Debian 1:10.2.1+ds-1ubuntu3.4)"


def test_the_version_probe_reads_the_floor_by_name(tmp_path):
    # The positive face: a runtime at and above the floor is admitted, and the answer
    # it returns is the probe's own output for the boot log.
    binary = _version_binary(tmp_path, QEMU_10_2_1)
    assert require_supported_qemu(str(binary), timeout=10).find("10.2.1") >= 0


def test_a_below_floor_runtime_is_a_refusal_not_a_pass(tmp_path):
    binary = _version_binary(tmp_path, "QEMU emulator version 4.1.0")
    with pytest.raises(MicrovmVersionError, match="below the required"):
        require_supported_qemu(str(binary), timeout=10)


def test_unparseable_version_output_is_a_refusal(tmp_path):
    # The paired negative the design names: unreadable is a refusal, not a pass. A
    # runtime that answers something without a labelled version cannot be shown to
    # support the machine type, and a guard that passes on noise is not armed.
    binary = _version_binary(tmp_path, "this runtime does not print a version")
    with pytest.raises(MicrovmVersionError, match="cannot read a QEMU version"):
        require_supported_qemu(str(binary), timeout=10)


def test_an_absent_runtime_is_a_refusal_carrying_its_named_route(tmp_path):
    with pytest.raises(MicrovmVersionError, match="not runnable"):
        require_supported_qemu(str(tmp_path / "no-such-qemu"), timeout=10)


def test_the_floor_is_the_boundary_the_provenance_names():
    """The floor constant, and the pair that proves the comparison is real.

    R-3374 raised the floor from the capability edge — 4.2.0, the oldest QEMU release
    whose own source tree registers ``-machine microvm`` — to the witnessed, pinned
    face 10.2.1. The reason is not capability: the hypervisor IS the isolation
    boundary, and admitting a 2019 release admits years of unpatched guest-escape CVEs
    into the one component a guest-escape attacker targets, while buying nothing here
    because the air-gap bundle ships 10.2.1 pinned and 10.2.1 is the only version
    physically witnessed on this programme. The provenance for BOTH facts is recorded
    in the constant's comment, so a future seat does not "fix" it back to the edge.

    The boundary pair is what makes the constant load-bearing rather than decorative:
    the release at the floor is ADMITTED and the release just below it is REFUSED, so
    moving the floor by one release in either direction reddens this cell. It was
    proved to redden at the old constant before the constant was raised — a cell that
    merely stops failing proves nothing.
    """
    assert QEMU_MIN_VERSION == (10, 2, 1)
    assert _parse_qemu_version("QEMU emulator version 10.2.1") == QEMU_MIN_VERSION
    assert _parse_qemu_version("QEMU emulator version 10.2.0") < QEMU_MIN_VERSION
    # The capability edge stays recorded on purpose: the machine type exists far below
    # the floor, so a below-floor refusal is a boundary decision and not a capability
    # one, and the sentence the host reads has to say so.
    assert _parse_qemu_version("QEMU emulator version 4.2.0") < QEMU_MIN_VERSION
    # The label anchor is real: a version number that is not labelled by the word
    # "version" feeds the gate nothing, so a distribution revision or a copyright
    # year printed elsewhere in the output cannot be read as the runtime's version.
    assert _parse_qemu_version("built 2019, revision 4.2.0, no label here") is None


def test_the_isolation_probe_refuses_without_a_configured_cap(tmp_path):
    # #578's rule at this layer, before anything is created: no cap, no probe.
    with pytest.raises(MicrovmRuntimeExposureError, match="sandbox_memory_mb is not configured"):
        require_runtime_isolated_microvm(None, kvm_device=str(tmp_path / "kvm"))


def test_the_isolation_probe_refuses_when_kvm_cannot_be_opened(tmp_path):
    with pytest.raises(MicrovmRuntimeExposureError, match="could not be opened"):
        require_runtime_isolated_microvm(512, kvm_device=str(tmp_path / "no-such-kvm"))


def test_the_bundle_refusal_belongs_to_validate_and_the_probe_says_so(tmp_path):
    """The bundle is one rule with one home, and the probe's face names whose it is.

    ``validate()`` refuses a missing bundle when the strategy is constructed (its own
    cell above proves that face); a boot probe that re-declared the same rule would be
    a second copy of one rule rather than a second fact. So the probe asserts the
    runtime facts and its returned face names the bundle as validate()'s — a reader of
    the boot log is told which guard owns which refusal.
    """
    kvm = tmp_path / "kvm-face"
    kvm.write_bytes(b"")
    # validate() checks KVM before the bundle, so the strategy under test gets a
    # readable device face: the refusal under test is the bundle's, and this is the
    # cell's way of reaching it without a hypervisor on the box.
    strategy = MicrovmStrategy(
        qemu_binary=str(_stand_in(tmp_path)),
        kernel_path=str(tmp_path / "absent-kernel"),
        initramfs_path=str(tmp_path / "absent-initramfs"),
        kvm_device=str(kvm),
    )
    with pytest.raises(RuntimeError, match="guest bundle is not in place"):
        strategy.validate()
    face = require_runtime_isolated_microvm(
        512,
        qemu_binary=str(_version_binary(tmp_path, QEMU_10_2_1)),
        kvm_device=str(kvm),
    )
    assert "validate() owns that refusal" in face


def test_the_isolation_probe_names_the_half_it_did_not_assert(tmp_path):
    """The positive path, and the cell that keeps the gap NAMED rather than green.

    This venue has no ``/dev/kvm`` (``validate()``'s own cell covers the refusal
    face), so the positive path injects a readable file as the device face: the
    probe's predicate is "this process can open the device", and the injection proves
    the code path without claiming a hypervisor. What the cell really guards is the
    returned face: it must say which facts were asserted and must name the in-guest
    half as NOT ASSERTED, so an operator reading the boot log cannot mistake this
    line for a passed in-guest assertion.
    """
    kvm = tmp_path / "kvm-face"
    kvm.write_bytes(b"")
    kernel = tmp_path / "guest-kernel"
    kernel.write_bytes(b"")
    initramfs = tmp_path / "initramfs.cpio.gz"
    initramfs.write_bytes(b"")
    qemu = _version_binary(tmp_path, QEMU_10_2_1)
    face = require_runtime_isolated_microvm(512, qemu_binary=str(qemu), kvm_device=str(kvm))
    assert "memory cap 512 MiB configured" in face
    assert "NOT ASSERTED here" in face
    assert "in-guest half" in face
    assert "witness rides the dogfood slot" in face


# ---------------------------------------------------------------------------
# B5: cleanup / degraded reporting parity — a leaked VM must not report clean
# ---------------------------------------------------------------------------


def test_a_failed_kill_leaves_the_claim_and_names_the_residue(strategy_env, tmp_path, monkeypatch, caplog):
    """The parity cell: a guest that did not die reports what it is still holding.

    The plant is a ``os.kill`` that does nothing, so the strategy's own kill path
    runs to its real failure branch — the pid is proved, the kill is attempted, the
    child does not die, and the claim must stay. The answer the instance gives is
    checked against the registry, and the log line is checked to NAME the residue
    rather than merely count it.
    """
    stand_in = _stand_in(tmp_path)
    strategy = _make_strategy(tmp_path, stand_in=stand_in, console_opener=_pair_opener())
    strategy.create_sandbox("venya-b5-leak", session_id="s")
    monkeypatch.setattr(ms.os, "kill", lambda pid, sig: None)  # the plant: the kill lands nowhere
    with caplog.at_level(logging.WARNING, logger="venya.executor.strategies.microvm"):
        rc = strategy.remove_sandbox()
    assert rc == 1, "a kill that did not land must not report success"
    assert "venya-b5-leak" in sbx.live_sandbox_names(), "the claim dropped on a failed kill"
    # The instance's steady-state answer after the failed removal: the claim is
    # still LIVE, which is the answer that matters — a leaked VM that reports clean
    # is the defect this row exists to prevent. The pid and the workspace are named
    # at the moment of the failure, in the line below, and dropped from the instance
    # afterwards exactly as the sbx path drops its own references.
    held = strategy.resident_resources()
    assert "claim=venya-b5-leak (live)" in held
    assert held != "none held"
    # The operator-facing line NAMES the residue rather than merely counting a
    # failure: pid, workspace and claim, with the pid proved before it is named.
    warned = " ".join(record.getMessage() for record in caplog.records)
    assert "still resident" in warned
    assert "claim=venya-b5-leak (live)" in warned
    assert "guest pid=" in warned and "proved" in warned
    assert "workspace=" in warned


def test_a_clean_removal_reports_nothing_held(strategy_env, tmp_path):
    stand_in = _stand_in(tmp_path)
    strategy = _make_strategy(tmp_path, stand_in=stand_in, console_opener=_pair_opener())
    strategy.create_sandbox("venya-b5-clean", session_id="s")
    assert strategy.remove_sandbox() == 0
    assert strategy.resident_resources() == "none held"
    assert "venya-b5-clean" not in sbx.live_sandbox_names()


def test_a_staged_secret_is_named_by_the_carrier_and_by_the_instance(tmp_path, monkeypatch):
    # The three states' third one: a staged secret. The runtime-agnostic carrier
    # names it (base.py, untouched) and the instance names the dir it staged into,
    # so the two answers agree about what is resident.
    base = tmp_path / "secrets-base"
    monkeypatch.setattr(sbx, "SECRET_TMPFS_BASE", str(base))
    strategy = _make_strategy(tmp_path, stand_in=_stand_in(tmp_path))
    result = strategy.prepare([SecretBundle(secret_id="4242", value=b"canary-value", wrapped_value=b"")], "5355")
    assert len(result.secret_mounts) == 1
    assert "secret=4242 at " in result.resident_resources()
    assert strategy._session_dir and strategy._session_dir in strategy.resident_resources()
    result.cleanup()
    assert "4242" not in strategy.resident_resources()


# ---------------------------------------------------------------------------
# the exec driver: both postures over a real socket, streams separate
# ---------------------------------------------------------------------------


def test_argv_posture_executes_and_returns_completed_process(strategy_env, tmp_path, fake_agent):
    stand_in = _stand_in(tmp_path)
    fake_agent.config.update({"stdout": b"out-1", "stderr": b"err-1", "status": 0})
    strategy = _make_strategy(tmp_path, stand_in=stand_in, console_opener=_agent_opener(fake_agent.sockpath))
    sandbox = "venya-argvposture-0001"
    strategy.create_sandbox(sandbox, session_id="s")
    result = strategy.execute_command("echo hi", argv=["/bin/echo", "hi"])
    assert result.returncode == 0
    assert result.stdout == b"out-1"
    assert result.stderr == b"err-1"
    # The wire face: EXEC_ARGV with the argv wire shape, no sh flag.
    execs = [f for f in fake_agent.state["received"] if f.op is Op.EXEC_ARGV]
    assert len(execs) == 1
    assert execs[0].payload == argv_payload(["/bin/echo", "hi"])
    assert not execs[0].flags & FLAG_EXEC_SH
    strategy.remove_sandbox()


def test_sh_posture_rides_the_flag(strategy_env, tmp_path, fake_agent):
    stand_in = _stand_in(tmp_path)
    fake_agent.config.update({"stdout": b"hi", "status": 0})
    strategy = _make_strategy(tmp_path, stand_in=stand_in, console_opener=_agent_opener(fake_agent.sockpath))
    sandbox = "venya-sh-0001"
    strategy.create_sandbox(sandbox, session_id="s")
    result = strategy.execute_command("echo hi")
    assert result.stdout == b"hi"
    execs = [f for f in fake_agent.state["received"] if f.op is Op.EXEC_ARGV]
    assert len(execs) == 1
    assert execs[0].flags & FLAG_EXEC_SH
    assert execs[0].payload == b"echo hi"
    strategy.remove_sandbox()


def test_exit_status_carries_through(strategy_env, tmp_path, fake_agent):
    stand_in = _stand_in(tmp_path)
    fake_agent.config.update({"status": 3})
    strategy = _make_strategy(tmp_path, stand_in=stand_in, console_opener=_agent_opener(fake_agent.sockpath))
    sandbox = "venya-status-0001"
    strategy.create_sandbox(sandbox, session_id="s")
    assert strategy.execute_command("false").returncode == 3
    strategy.remove_sandbox()


def test_streams_stay_separate_and_reassemble_across_chunks(strategy_env, tmp_path, fake_agent):
    stand_in = _stand_in(tmp_path)
    big = b"x" * 100_000  # over the 64 KiB cap: it rides as two chunks
    fake_agent.config.update({"stdout": big, "stderr": b"e", "status": 0})
    strategy = _make_strategy(tmp_path, stand_in=stand_in, console_opener=_agent_opener(fake_agent.sockpath))
    sandbox = "venya-streams-0001"
    strategy.create_sandbox(sandbox, session_id="s")
    result = strategy.execute_command("cat")
    assert result.stdout == big  # the chunks appended in order — B2's finding face
    assert result.stderr == b"e"
    assert b"e" not in result.stdout and big not in result.stderr
    strategy.remove_sandbox()


def test_an_agent_refusal_raises_with_its_reason(strategy_env, tmp_path, fake_agent):
    stand_in = _stand_in(tmp_path)
    fake_agent.config["refuse"] = True
    strategy = _make_strategy(tmp_path, stand_in=stand_in, console_opener=_agent_opener(fake_agent.sockpath))
    sandbox = "venya-refuse-0001"
    strategy.create_sandbox(sandbox, session_id="s")
    with pytest.raises(RefusedByPeer, match="not-implemented"):
        strategy.execute_command("true")
    strategy.remove_sandbox()


def test_a_blown_command_ceiling_raises_the_696_lane(strategy_env, tmp_path, fake_agent, monkeypatch):
    stand_in = _stand_in(tmp_path)
    fake_agent.config["silent"] = True
    monkeypatch.setenv("VENYA_MICROVM_TIMEOUT", "0.5")
    strategy = _make_strategy(tmp_path, stand_in=stand_in, console_opener=_agent_opener(fake_agent.sockpath))
    sandbox = "venya-ceiling-0001"
    strategy.create_sandbox(sandbox, session_id="s")
    with pytest.raises(subprocess.TimeoutExpired):
        strategy.execute_command("hang")
    strategy.remove_sandbox()


def test_hello_is_exchanged_once_across_execs(strategy_env, tmp_path, fake_agent):
    stand_in = _stand_in(tmp_path)
    fake_agent.config.update({"stdout": b"ok", "status": 0})
    strategy = _make_strategy(tmp_path, stand_in=stand_in, console_opener=_agent_opener(fake_agent.sockpath))
    sandbox = "venya-hello-0001"
    strategy.create_sandbox(sandbox, session_id="s")
    strategy.execute_command("true")
    strategy.execute_command("true")
    host_hellos = [f for f in fake_agent.state["received"] if f.op is Op.HELLO]
    # The host sends ONE hello of its own, across both execs: the boot
    # announcement arrives agent-side at connect, and the second exec sends
    # no hello — the channel is the sandbox's, not the command's.
    assert len(host_hellos) == 1
    strategy.remove_sandbox()


# ---------------------------------------------------------------------------
# the two slots, from B3's record through the shipped read-back
# ---------------------------------------------------------------------------


def test_slots_fill_from_the_refusal_record(strategy_env, tmp_path, fake_agent):
    stand_in = _stand_in(tmp_path)
    strategy = _make_strategy(tmp_path, stand_in=stand_in, console_opener=_agent_opener(fake_agent.sockpath))
    sandbox = "venya-slots-0001"
    strategy.create_sandbox(sandbox, session_id="s")
    strategy.apply_network_policy(sandbox)
    # The refusal lands DURING the exec window, through B3's real writer —
    # the face a denied connection produces in production.
    fake_agent.config["on_exec"] = lambda frame: strategy._egress.policy.record_refusal(
        "example.invalid:443", "destination is not in the egress allowlist"
    )
    result = strategy.execute_command("curl https://example.invalid")
    assert result.returncode == 0
    assert strategy.egress_denial is not None
    assert strategy.egress_denial.host == "example.invalid:443"
    assert strategy.egress_denial.hits == 1
    assert not strategy.egress_log_unreadable
    # The caller-visible sentence names the destination — never a value.
    assert b"example.invalid:443" in result.stderr
    strategy.remove_sandbox()


def test_a_clean_run_rewrites_the_slots_clear(strategy_env, tmp_path, fake_agent):
    stand_in = _stand_in(tmp_path)
    strategy = _make_strategy(tmp_path, stand_in=stand_in, console_opener=_agent_opener(fake_agent.sockpath))
    sandbox = "venya-clean-0001"
    strategy.create_sandbox(sandbox, session_id="s")
    strategy.apply_network_policy(sandbox)
    # A refusal from an EARLIER run must not ride into this one: the slots are
    # rewritten on every run, clean runs included.
    strategy._egress.policy.record_refusal("old.invalid:80", "destination is not in the egress allowlist")
    strategy.execute_command("true")  # no on_exec — nothing refused THIS run
    assert strategy.egress_denial is None
    assert not strategy.egress_log_unreadable
    strategy.remove_sandbox()


def test_no_policy_means_no_claim(strategy_env, tmp_path, fake_agent):
    stand_in = _stand_in(tmp_path)
    strategy = _make_strategy(tmp_path, stand_in=stand_in, console_opener=_agent_opener(fake_agent.sockpath))
    sandbox = "venya-nopolicy-0001"
    strategy.create_sandbox(sandbox, session_id="s")  # apply_network_policy NOT called
    strategy.execute_command("true")
    # No instrument, no claim — the same pair answer the sbx path gives when
    # the log does not answer.
    assert strategy.egress_denial is None
    assert not strategy.egress_log_unreadable
    strategy.remove_sandbox()


def test_an_unreadable_record_fills_the_second_slot(strategy_env, tmp_path, fake_agent):
    stand_in = _stand_in(tmp_path)
    strategy = _make_strategy(tmp_path, stand_in=stand_in, console_opener=_agent_opener(fake_agent.sockpath))
    sandbox = "venya-unreadable-0001"
    strategy.create_sandbox(sandbox, session_id="s")
    strategy.apply_network_policy(sandbox)
    record = Path(sbx.WORKSPACE_BASE) / sandbox / "egress-refusals.json"
    record.write_text("this is not the record")
    strategy.execute_command("true")
    assert strategy.egress_log_unreadable  # the answer arrived and this build cannot read it
    assert strategy.egress_denial is None  # never promoted into a denial
    strategy.remove_sandbox()


# ---------------------------------------------------------------------------
# the knob's microVM face and the factory
# ---------------------------------------------------------------------------


def test_the_strategy_names_itself_and_answers_the_abc(tmp_path):
    strategy = MicrovmStrategy(dns_resolver=RESOLVER)
    assert strategy.name() == "microvm"
    assert isinstance(strategy, InjectionStrategy)


def test_the_factory_yields_the_microvm_strategy_carrying_the_knobs():
    strategy = create_strategy(
        "microvm",
        secret_base_fd=100,
        dns_resolver=RESOLVER,
        egress_allowlist_path="/etc/venya/egress-allowlist.txt",
        sandbox_memory_mb=512,
    )
    assert isinstance(strategy, MicrovmStrategy)
    assert strategy.name() == "microvm"
    # The constructor half of the daemon hop: create_strategy carries the config
    # knobs onto the strategy. The daemon half is the one runtime-agnostic
    # create_strategy(config.strategy, ...) call, pinned through sbx by
    # test_daemon_loop.py::TestCreateExecutorPlumbing.
    assert strategy.dns_resolver == RESOLVER
    assert strategy.sandbox_memory_mb == 512
    assert strategy.egress_allowlist_path == "/etc/venya/egress-allowlist.txt"


def test_an_unknown_strategy_is_refused_naming_the_widened_set():
    with pytest.raises(ValueError, match="sbx, microvm"):
        create_strategy("qemu")


def test_an_exit_reported_twice_yields_the_first_status_and_does_not_hang(strategy_env, tmp_path, fake_agent):
    # §6.1 mixed orders, behavioural half: the peer reports EXIT twice for one
    # exec. The consumer's rule is first-wins — the loop that wants the EXIT
    # leaves on the first one — so the second frame is never read and can never
    # overwrite the status, and the cell completes instead of hanging. The
    # paired negative is the plant itself: a consumer that kept reading would
    # report 9, and the existing single-EXIT cell (test_exit_status_carries_
    # through) is the same status riding exactly once.
    stand_in = _stand_in(tmp_path)
    fake_agent.config.update({"status": 0, "exit_twice": True, "second_status": 9})
    strategy = _make_strategy(tmp_path, stand_in=stand_in, console_opener=_agent_opener(fake_agent.sockpath))
    sandbox = "venya-exit2-0001"
    strategy.create_sandbox(sandbox, session_id="s")
    result = strategy.execute_command("true")
    assert result.returncode == 0, "the second EXIT overwrote the first: first-wins is the contract"
    strategy.remove_sandbox()
