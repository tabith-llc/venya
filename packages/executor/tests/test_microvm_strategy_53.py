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

import os
import socket
import subprocess
import threading
import time
from pathlib import Path

import pytest

from executor.strategies import sbx_strategy as sbx
from executor.strategies.base import InjectionStrategy, SecretMount
from executor.strategies.factory import create_strategy
from executor.strategies.microvm_protocol import (
    FLAG_EXEC_SH,
    FrameDecoder,
    Op,
    RefusedByPeer,
    argv_payload,
    encode_frame,
    exit_status_payload,
)
from executor.strategies.microvm_strategy import (
    MicrovmCreateTimeoutError,
    MicrovmStrategy,
    _pid_argv,
    reap_orphan_microvms,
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
    """The fixture handle: what the agent saw, and the knobs a cell sets."""

    def __init__(self, sockpath: str, state: dict, stop: threading.Event):
        self.sockpath = sockpath
        self.state = state
        self.config: dict = {"on_exec": None}
        self._stop = stop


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
    state: dict = {"received": []}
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
        send(conn, counter, Op.HELLO, b"fake-agent-1")  # the boot announcement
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
# B4 and later phases: named refusals, never silent no-ops
# ---------------------------------------------------------------------------


def test_secrets_are_refused_named_and_leave_no_tmpfs_write(tmp_path):
    base = Path("/dev/shm/venya-secrets")
    before = set(base.iterdir()) if base.is_dir() else set()
    strategy = _make_strategy(tmp_path, stand_in=_stand_in(tmp_path))
    with pytest.raises(RuntimeError, match="does not carry secrets yet"):
        strategy.prepare([object()], "5348-no-write")
    after = set(base.iterdir()) if base.is_dir() else set()
    assert after == before  # nothing staged, nothing created
    assert not any("5348-no-write" in entry.name for entry in after)


def test_copy_secrets_is_refused_by_name(tmp_path):
    strategy = _make_strategy(tmp_path, stand_in=_stand_in(tmp_path))
    mount = SecretMount(secret_id="s1", path="/dev/shm/venya-secrets/x/s1", container_path="/run/secrets/venya/s1")
    with pytest.raises(RuntimeError, match="does not carry secrets into the guest"):
        strategy.copy_secrets_into_sandbox([mount])


def test_askpass_is_refused_by_name(tmp_path):
    strategy = _make_strategy(tmp_path, stand_in=_stand_in(tmp_path))
    with pytest.raises(RuntimeError, match="does not carry the askpass helper"):
        strategy.write_askpass_helper()


def test_env_override_is_refused_and_nothing_is_sent(strategy_env, tmp_path, fake_agent):
    stand_in = _stand_in(tmp_path)
    strategy = _make_strategy(tmp_path, stand_in=stand_in, console_opener=_agent_opener(fake_agent.sockpath))
    sandbox = "venya-env-0001"
    strategy.create_sandbox(sandbox, session_id="s")
    with pytest.raises(RuntimeError, match="environment override"):
        strategy.execute_command("printenv", env_override={"K": "V"})
    # The refusal happened before the channel was used: the agent saw no exec.
    execs = [f for f in fake_agent.state["received"] if f.op is Op.EXEC_ARGV]
    assert execs == []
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
