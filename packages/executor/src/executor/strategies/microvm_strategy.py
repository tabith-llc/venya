# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""The #53 microVM strategy — the second runtime over the widened seam.

Design §3 maps every ``SbxStrategy`` responsibility onto this runtime; this
module carries the phase's realisation of that map:

* ``validate()`` checks the three pieces this runtime needs — the qemu binary,
  KVM access (the device open, the face R5 names), and the guest bundle — and
  refuses with a named install-route sentence, the ``sbx_install_refusal``
  class. The version and runtime-exposure probes are B5.
* ``create_sandbox()`` spawns ``qemu-system-x86_64 -machine microvm`` per the
  B2 physical shape, refuses at create without an explicit memory cap (#578
  verbatim), owns its per-run workspace (deletes only what it created), and
  registers the VM in the #474 registry — the same functions the sbx path
  uses, unchanged.
* The egress pair (B3's :mod:`microvm_egress`) is the VM's ONLY network path.
  The VM carries no network device at all — deny-by-default is the machine's
  topology (design §5) — and ``apply_network_policy`` brings the pair up at
  the contract's enforcement point, fail-closed by construction. The bridge
  and netfilter steering that route guest traffic into the pair are B6.
* ``execute_command()`` drives the B2 console channel: the argv posture or the
  ``FLAG_EXEC_SH`` string posture, streams read separately, the exit status
  decoded, ``stdin`` closed at spawn (#695's face at this layer). After the
  exec the strategy reads B3's refusal record back and fills
  ``egress_denial`` / ``egress_log_unreadable`` exactly as the sbx path does —
  the executor's read path (#798/#804/#805) does not move.
* ``remove_sandbox()`` is the kill path: the pid is PROVED with ``ps -p``
  before it is killed (root law), the child is reaped, the claim is released
  only when the kill really succeeded, and a failed kill leaves the claim for
  the reaper. :func:`reap_orphan_microvms` collects what a dead strategy left
  behind: a qemu process whose session dir is gone, killed by explicit pid.

What this phase REFUSES, by name, instead of doing nothing: the secret and
askpass channels (B4 — the agent answers those opcodes ``not-implemented``
until they land, and a silent drop here would read as a secret that arrived),
the env override and per-command cwd (no transport yet), and the version and
runtime-exposure probes (B5).

The version floor and the runtime-exposure boot assertion are B5; this module
does not probe the qemu version. The physical faces that need a real KVM host
(the QEMU witness of the kill path, the canary-exec dogfood) are named in the
leg report and ride the dogfood slot.
"""

from __future__ import annotations

import logging
import os
import shutil
import signal
import socket
import subprocess  # nosec B404 — the strategy spawns, proves and reaps the guest process; subprocess is this runtime's execution surface
import time
from collections import deque
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from ..egress_filter import DEFAULT_ALLOWLIST_PATH, ProxyEgressDenial
from . import sbx_strategy as _sbx
from .base import InjectionResult, InjectionStrategy, SecretMount
from .microvm_egress import MicrovmEgress
from .microvm_protocol import (
    AGENT_OPS,
    FLAG_EXEC_SH,
    Frame,
    FrameDecoder,
    Op,
    ProtocolError,
    RefusedByPeer,
    SequenceGate,
    argv_payload,
    decode_exit_status,
    encode_frame,
)

logger = logging.getLogger("venya.executor.strategies.microvm")

#: The runtime binary, by the name the design and the installer carry.
QEMU_BINARY = "qemu-system-x86_64"
#: The device KVM lives on; the check is the open, per the contract map.
KVM_DEVICE = "/dev/kvm"
MICROVM_MACHINE = "microvm"

#: The B2 driver's wait for the agent's HELLO, on a 2.591 s measured boot.
MICROVM_BOOT_TIMEOUT = 90.0

MICROVM_COMMAND_TIMEOUT = 3600  # 1 hour, the sbx command budget's face
MICROVM_COMMAND_TIMEOUT_ENV = "VENYA_MICROVM_TIMEOUT"
MICROVM_CREATE_TIMEOUT = 30.0
MICROVM_CREATE_TIMEOUT_ENV = "VENYA_MICROVM_CREATE_TIMEOUT"

CONSOLE_SOCKET_NAME = "console.sock"
PIDFILE_NAME = "qemu.pid"
QEMU_LOG_NAME = "qemu.log"
REFUSAL_RECORD_NAME = "egress-refusals.json"


def microvm_command_timeout() -> float:
    """The command-execution bound, same env-override idiom as the sbx path.

    Read at call time so a unit cell can inject a short bound instead of
    waiting out an hour; empty-or-absent keeps the shipped default; a
    non-numeric value warns with both the value and the default and falls
    back; the floor is 0.0.
    """
    raw = os.environ.get(MICROVM_COMMAND_TIMEOUT_ENV)
    if raw is None or raw == "":
        return float(MICROVM_COMMAND_TIMEOUT)
    try:
        return max(float(raw), 0.0)
    except ValueError:
        logger.warning(
            "%s=%r is not a number — using the %d s default for the microVM command path",
            MICROVM_COMMAND_TIMEOUT_ENV,
            raw,
            MICROVM_COMMAND_TIMEOUT,
        )
        return float(MICROVM_COMMAND_TIMEOUT)


def microvm_create_timeout() -> float:
    """The create window: spawn-to-console-open, bounded and named."""
    raw = os.environ.get(MICROVM_CREATE_TIMEOUT_ENV)
    if raw is None or raw == "":
        return float(MICROVM_CREATE_TIMEOUT)
    try:
        return max(float(raw), 0.0)
    except ValueError:
        logger.warning(
            "%s=%r is not a number — using the %s s default for the microVM create window",
            MICROVM_CREATE_TIMEOUT_ENV,
            raw,
            MICROVM_CREATE_TIMEOUT,
        )
        return float(MICROVM_CREATE_TIMEOUT)


class MicrovmCreateTimeoutError(subprocess.TimeoutExpired):
    """The console never appeared inside the create window.

    ``SbxCreateTimeoutError``'s shape at this runtime: the create is refused,
    the child is killed, the workspace is deleted, and no claim is left — the
    exception names the stage and the bound that actually expired.
    """


# ---------------------------------------------------------------------------
# the validate() refusal sentences — the sbx_install_refusal class
# ---------------------------------------------------------------------------


def microvm_qemu_refusal(binary: str) -> str:
    return (
        f"{binary} is not on this host — the microVM strategy needs it. Install the "
        "qemu system-x86 package for this distribution (on Debian/Ubuntu faces: "
        "`apt install qemu-system-x86`); the installer grants the `venya` service "
        "account KVM access alongside it."
    )


def microvm_kvm_refusal(device: str, exc: BaseException) -> str:
    return (
        f"KVM is not available to this process: {device} could not be opened "
        f"({exc.__class__.__name__}). The microVM strategy requires KVM. "
        f"{_sbx._KVM_NOTE}"
    )


def microvm_bundle_refusal(kernel: str | None, initramfs: str | None) -> str:
    return (
        f"the guest bundle is not in place: kernel={kernel!r}, initramfs={initramfs!r}. "
        "Build the bundle with scripts/build-microvm-bundle.sh and pin the guest "
        "kernel artifact (the builder refuses a rootfs with no agent); the paths "
        "arrive through the executor wiring (packaging is B6)."
    )


# ---------------------------------------------------------------------------
# the console channel — the host half of the §3.1 serial channel
# ---------------------------------------------------------------------------


class _ConsoleChannel:
    """One connected serial channel: frames in, frames out, both rules applied.

    The strategy owns the qemu process; this owns the socket beside it. The
    replay rule and the direction rule are the protocol module's, applied on
    the way IN exactly as the B2 driver applied them on the physical channel:
    the high-water mark refuses a replay, and the direction set refuses
    unsolicited agent traffic. An EOF is a dead agent, not a quiet one: it is
    a ProtocolError, so a closed channel never reads as a slow one.
    """

    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.decoder = FrameDecoder()
        self.gate = SequenceGate()
        self._seq = 0
        #: Frames decoded from a recv but not yet returned. A coalesced batch
        #: (the HELLO answer and the first chunks can arrive in one recv) is
        #: never dropped on the floor: the match returns, the rest waits here,
        #: already gated in arrival order.
        self._pending: deque[Frame] = deque()
        #: Every frame this side decoded, in order — a channel that goes quiet
        #: is otherwise indistinguishable from one that answered something
        #: unexpected, and the trace tells those apart after the fact.
        self.trace: list[tuple[str, int, bytes]] = []

    def send(self, op: Op, payload: bytes = b"", flags: int = 0) -> None:
        self._seq += 1
        self.sock.sendall(encode_frame(op, self._seq, payload, flags))

    def frame(self, want: Op | None = None, timeout: float = 60.0) -> Frame:
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            while self._pending:
                frame = self._pending.popleft()
                if want is None or frame.op is want:
                    return frame
                # A non-match never matches: dropped, and it was gated on receipt.
            self.sock.settimeout(max(0.05, end - time.monotonic()))
            try:
                data = self.sock.recv(65536)
            except TimeoutError:
                continue  # quiet, not dead: keep waiting inside the budget
            if not data:
                # A real EOF (recv returned no bytes): the agent is gone.
                raise ProtocolError(f"the console channel closed; frames seen: {self.trace[-8:]}")
            decoded = self.decoder.feed(data)
            for frame in decoded:
                self.trace.append((frame.op.name, frame.seq, frame.payload[:48]))
                self.gate.check(frame.seq)
                self.gate.assert_direction(frame.op, AGENT_OPS, "agent")
            for index, frame in enumerate(decoded):
                if want is None or frame.op is want:
                    self._pending.extend(decoded[index + 1 :])
                    return frame
        raise TimeoutError(f"no {want.name if want else 'frame'} within {timeout}s; frames seen: {self.trace[-8:]}")

    def close(self) -> None:
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


def _pid_argv(pid: int) -> str | None:
    """What ``ps -p <pid> -ww -o args=`` says, or None when the pid is gone/unreadable.

    The root law's instrument: the pid is PROVED before it is killed, and the
    proof is the process table's own answer for that exact pid. ``-ww`` is
    load-bearing: the default width truncates long command lines, and a proof
    that cuts the binary's own name off mid-word proves nothing.
    """
    try:
        result = subprocess.run(  # nosec B603 B607
            ["ps", "-p", str(pid), "-ww", "-o", "args="],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    return (result.stdout or "").strip()


def _pid_is_ours(pid: int, binary: str) -> bool:
    """The proof: the pid's own command line names the runtime's binary."""
    argv = _pid_argv(pid)
    if argv is None:
        return False
    return os.path.basename(binary) in argv


# ---------------------------------------------------------------------------
# the reaper — what a dead strategy left behind
# ---------------------------------------------------------------------------


def reap_orphan_microvms(expected_binary: str = QEMU_BINARY, base: str | None = None) -> int:
    """Collect microVM residue: a registered VM whose owning session is gone.

    An orphan microVM is a qemu process whose session dir is gone — killed by
    explicit pid (root law: proved with ``ps -p`` before the kill, and the
    proof must name the runtime's binary), its per-run workspace deleted, its
    claim released. A pid that is alive but NOT this runtime's is never killed:
    the claim stays, the mismatch is logged, and a reused pid is somebody
    else's process.

    Best-effort and boot-safe like the sbx pass: a boot must not die over
    debris it came to clean. The daemon's reaper-pass wiring for this face is
    a named later act; this function is the collection mechanism, and the
    cells drive it directly.

    Returns:
        The number of residue VMs collected.
    """
    root = base if base is not None else _sbx.WORKSPACE_BASE
    if not os.path.isdir(root):
        return 0
    owned = _sbx.live_sandbox_names()
    reaped = 0
    for entry in sorted(os.listdir(root)):
        workspace = os.path.join(root, entry)
        pidfile = os.path.join(workspace, PIDFILE_NAME)
        if not entry.startswith(_sbx.SBX_NAME_PREFIX) or not os.path.isfile(pidfile):
            continue
        if entry in owned:
            logger.info("microVM reap: %s has a live owning session — skipped", entry)
            continue
        try:
            pid = int(Path(pidfile).read_text().strip())
        except (OSError, ValueError):
            pid = None
        if pid is not None and _pid_is_ours(pid, expected_binary):
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError as exc:
                logger.warning("microVM reap: SIGKILL to %d failed: %s", pid, exc)
            # The child of a dead strategy is reparented to init, which reaps
            # it; confirm the pid is gone rather than trusting the kill.
            for _ in range(50):
                if _pid_argv(pid) is None:
                    break
                time.sleep(0.1)
            if _pid_argv(pid) is not None:
                logger.warning("microVM reap: pid %d did not die — the claim stays", pid)
                continue
            logger.info("microVM reap: collected residue %s (pid %d)", entry, pid)
        elif pid is not None:
            # Alive but not ours (a reused pid), or gone: the VM is gone either
            # way — the residue is the directory, and the claim can drop.
            logger.warning(
                "microVM reap: %s names pid %d which is not the runtime's — " "collecting the residue without a kill",
                entry,
                pid,
            )
        shutil.rmtree(workspace, ignore_errors=True)
        reaped += 1
    return reaped


# ---------------------------------------------------------------------------
# the strategy
# ---------------------------------------------------------------------------


class MicrovmStrategy(InjectionStrategy):
    """The self-managed microVM runtime (design §3's contract map, this phase).

    Constructor knobs beyond the base FD mirror the sbx strategy's wiring face
    — ``dns_resolver``, ``egress_allowlist_path``, ``sandbox_memory_mb`` — so
    the daemon's ``create_executor`` passes the same options to either runtime.
    The bundle paths (``kernel_path`` / ``initramfs_path``) arrive the same way;
    packaging (B6) is what fills them in a deployed host, and ``validate()``
    refuses until they are.
    """

    def __init__(
        self,
        secret_base_fd: int = 100,
        dns_resolver: str | None = None,
        egress_allowlist_path: str | Path = DEFAULT_ALLOWLIST_PATH,
        sandbox_memory_mb: int | None = None,
        *,
        qemu_binary: str = QEMU_BINARY,
        kernel_path: str | None = None,
        initramfs_path: str | None = None,
        kvm_device: str = KVM_DEVICE,
        console_opener: Callable[[], socket.socket] | None = None,
    ):
        super().__init__(secret_base_fd)
        self.dns_resolver = dns_resolver
        self.egress_allowlist_path = egress_allowlist_path
        self.sandbox_memory_mb = sandbox_memory_mb
        self.qemu_binary = qemu_binary
        self.kernel_path = kernel_path
        self.initramfs_path = initramfs_path
        self.kvm_device = kvm_device
        # The test seam, the same shape B3's destination_source is: the default
        # connects to the per-run console socket; a cell injects a connected
        # socket so the channel code runs without a hypervisor on the box.
        self._console_opener = console_opener
        # The two slots the executor reads through getattr (#798/#804/#805).
        # Rewritten on EVERY run, clean runs included — the sbx path's face.
        self.egress_denial: ProxyEgressDenial | None = None
        self.egress_log_unreadable: bool = False
        self._sandbox_name: str | None = None
        self._workspace_dir: str | None = None  # set only when WE created it
        self._run_dir: str | None = None  # the effective dir, created or given
        self._qemu: subprocess.Popen[bytes] | None = None
        self._channel: _ConsoleChannel | None = None
        self._hello_seen = False
        self._console_sockpath: str | None = None
        self._egress: MicrovmEgress | None = None

    def name(self) -> str:
        return "microvm"

    def validate(self) -> None:
        """The three pieces this runtime needs, each refusing by name.

        The contract map's row: the qemu binary, KVM access (the open, with
        the ``getent group kvm`` face R5 names), and the kernel/rootfs bundle.
        The version floor and the runtime-exposure boot assertion are B5 and
        are NOT checked here.
        """
        if shutil.which(self.qemu_binary) is None:
            raise RuntimeError(microvm_qemu_refusal(self.qemu_binary))
        try:
            fd = os.open(self.kvm_device, os.O_RDWR)
            os.close(fd)
        except OSError as exc:
            raise RuntimeError(microvm_kvm_refusal(self.kvm_device, exc)) from exc
        missing = [p for p in (self.kernel_path, self.initramfs_path) if not p or not os.path.isfile(p)]
        if missing:
            raise RuntimeError(microvm_bundle_refusal(self.kernel_path, self.initramfs_path))

    def prepare(self, secrets: list, session_id: str) -> InjectionResult:
        """Stage secrets for the run — REFUSED this phase, by name, before any write.

        The host-side staging machinery (the sbx path's tmpfs face) is
        runtime-agnostic and returns with the secret channel in B4. Until
        then a task carrying secrets is refused HERE, before a single byte
        touches tmpfs: the paired negative this phase owes is "refused,
        audit-logged, and leaves no tmpfs write", and a refusal after staging
        could not pay the last clause.
        """
        if secrets:
            logger.warning(
                "microVM prepare refused: %d secret(s) for session %s — the secret channel "
                "is B4 and nothing was staged",
                len(secrets),
                session_id,
            )
            raise RuntimeError(
                "the microVM strategy does not carry secrets yet — the secret channel "
                "over the agent protocol is B4; nothing was staged on tmpfs for this run"
            )
        return InjectionResult()

    def create_sandbox(self, sandbox_name: str, workspace: str | None = None, session_id: str | None = None) -> None:
        """Spawn the microVM, own the per-run workspace, register the claim.

        The spawn shape is the B2 physical command: ``-machine microvm``, the
        explicit memory cap, the pinned kernel and initramfs, no network
        device at all (the structural deny-by-default of design §5 — the
        egress pair is the only network path this VM will ever have, and
        ``apply_network_policy`` brings it up), the console on a unix socket
        the host connects BEFORE the agent boots so its HELLO is not missed,
        and ``stdin`` closed at spawn (#695's face at this layer).

        Ownership rule carried from the sbx line: the strategy deletes only
        what it created — a caller-supplied workspace is passed through
        untouched and never deleted.
        """
        # #578: refuse before anything is created — no workspace directory, no
        # process, no claim. The rule is the sbx create's, reproduced verbatim
        # in shape; RuntimeError is the strategy-level refusal channel.
        if self.sandbox_memory_mb is None:
            raise RuntimeError(
                "sandbox_memory_mb is not configured — the microVM create refuses "
                "without an explicit cap. Set VENYA_EXECUTOR_SANDBOX_MEMORY_MB to a "
                "value between 512 and 75 percent of the executor guest memory. "
                "See docs/deployment-sizing.md for sizing guidance."
            )

        created_workspace = False
        if workspace is None:
            root = _sbx.WORKSPACE_BASE
            os.makedirs(root, mode=0o700, exist_ok=True)
            workspace = os.path.join(root, sandbox_name)
            os.makedirs(workspace, mode=0o700, exist_ok=False)  # a collision is a refusal, not a stomp
            self._workspace_dir = workspace
            created_workspace = True
        self._run_dir = workspace
        self._console_sockpath = os.path.join(workspace, CONSOLE_SOCKET_NAME)

        argv = [
            self.qemu_binary,
            "-machine",
            MICROVM_MACHINE,
            "-m",
            str(self.sandbox_memory_mb),
            "-kernel",
            self.kernel_path or "",
            "-initrd",
            self.initramfs_path or "",
            "-append",
            "console=ttyS0 loglevel=0",
            "-display",
            "none",
            "-vga",
            "none",
            "-monitor",
            "none",
            "-serial",
            f"unix:{self._console_sockpath},server=on,wait=off",
            "-no-reboot",
            "-pidfile",
            os.path.join(workspace, PIDFILE_NAME),
        ]
        log_path = os.path.join(workspace, QEMU_LOG_NAME)
        try:
            # The child holds its own dup of the log fd; the parent's copy closes
            # when this block exits, on success OR on a spawn that raises.
            with open(log_path, "wb") as log:  # the child's own journal, in the run's dir
                self._qemu = subprocess.Popen(  # nosec B603
                    argv,
                    stdin=subprocess.DEVNULL,  # #695: closed at spawn, a waiting command fails fast
                    stdout=log,
                    stderr=log,
                )
        except FileNotFoundError as exc:
            if created_workspace:
                shutil.rmtree(workspace, ignore_errors=True)
                self._workspace_dir = None
            self._run_dir = None
            raise RuntimeError(
                f"{self.qemu_binary} vanished between validate and create — " f"no microVM was started: {exc}"
            ) from exc

        # Connect the console inside the create window: the agent's HELLO is
        # written once, at boot, and a client that arrives late misses it.
        try:
            self._channel = self._open_console(microvm_create_timeout())
        except (TimeoutError, OSError) as exc:
            self._kill_created_child()
            if created_workspace:
                shutil.rmtree(workspace, ignore_errors=True)
                self._workspace_dir = None
            self._run_dir = None
            raise MicrovmCreateTimeoutError(argv, microvm_create_timeout()) from exc

        self._sandbox_name = sandbox_name
        _sbx.register_live_sandbox(sandbox_name, session_id or sandbox_name)
        logger.info("Created microVM: %s (pid %d, console %s)", sandbox_name, self._qemu.pid, self._console_sockpath)

    def _open_console(self, deadline_s: float) -> _ConsoleChannel:
        """The console socket, or the injected seam — one connected channel."""
        if self._console_opener is not None:
            return _ConsoleChannel(self._console_opener())
        sockpath = self._console_sockpath or ""
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        end = time.monotonic() + deadline_s
        while time.monotonic() < end:
            if os.path.exists(sockpath):
                try:
                    sock.connect(sockpath)
                    return _ConsoleChannel(sock)
                except OSError:
                    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            time.sleep(0.2)
        raise TimeoutError(f"cannot connect to {sockpath} within {deadline_s}s")

    def _kill_created_child(self) -> None:
        """The create-failure cleanup: prove, kill, reap — bounded."""
        qemu = self._qemu
        if qemu is None:
            return
        if _pid_is_ours(qemu.pid, self.qemu_binary):
            try:
                os.kill(qemu.pid, signal.SIGKILL)
            except OSError:
                pass
        try:
            qemu.wait(timeout=15)
        except subprocess.TimeoutExpired:
            logger.warning("microVM create cleanup: pid %d did not die", qemu.pid)
        self._qemu = None

    def copy_secrets_into_sandbox(self, mounts: list[SecretMount]) -> None:
        """REFUSED this phase, by name — the secret channel is B4.

        The agent answers the secret opcodes ``not-implemented`` until B4
        lands, and a copy that silently vanished would read to the caller as
        a secret that arrived. The refusal is the honest answer (the agent's
        own face, one layer up).
        """
        logger.warning(
            "microVM copy_secrets refused: %d mount(s) — the secret channel is B4 and " "nothing was sent to the guest",
            len(mounts),
        )
        raise RuntimeError(
            "the microVM strategy does not carry secrets into the guest yet — the "
            "secret channel over the agent protocol is B4; nothing was sent"
        )

    def write_askpass_helper(self) -> None:
        """REFUSED this phase, by name — the askpass channel is B4."""
        logger.warning("microVM write_askpass_helper refused — the askpass channel is B4")
        raise RuntimeError(
            "the microVM strategy does not carry the askpass helper yet — the "
            "askpass channel over the agent protocol is B4; nothing was written"
        )

    def apply_network_policy(self, sandbox_name: str) -> None:
        """The fail-closed enforcement point: bring up the egress pair.

        The VM has no network device at all — the structural
        deny-by-default — and this pair is the only network path it will ever
        have. Bringing it up here, at the contract's enforcement point, keeps
        the lifecycle in one place. The snapshot is fail-closed by
        construction: a missing or empty allowlist leaves the resolver as the
        only entry (B3's shipped face). The listeners bind loopback this
        phase; the bridge address B6 routes guest traffic to is a deployment
        act, and the addresses are on the instance for it to read.
        """
        if not self._sandbox_name:
            raise RuntimeError("Sandbox not created yet")
        record_path = Path(self._run_dir or ".") / REFUSAL_RECORD_NAME
        self._egress = MicrovmEgress(
            sandbox_name=sandbox_name,
            dns_resolver=self.dns_resolver or "",
            record_path=record_path,
            allowlist_path=Path(self.egress_allowlist_path),
        )
        self._egress.start()
        logger.info(
            "microVM egress pair up for %s: proxy at %s, dns at %s; %s",
            sandbox_name,
            self._egress.proxy_address,
            self._egress.dns_address,
            self._egress.policy.describe(),
        )

    def execute_command(
        self,
        command: str,
        env_override: dict[str, str] | None = None,
        cwd: str | None = None,
        argv: list[str] | None = None,
    ) -> subprocess.CompletedProcess:
        """Run one command in the guest over the console channel.

        The #322 C3 postures at this runtime: with ``argv`` the tokens ride
        DIRECT (``EXEC_ARGV`` with the argv wire shape, no flag); without it
        the string rides the ``FLAG_EXEC_SH`` posture, retained for the ruled
        session-bound sudo-redirect case. The agent runs the posture to
        completion (``EXEC_START`` is a grammar no-op in this build); the
        streams arrive separately and stay separate (B2's finding), and the
        exit status is decoded from the agent's ``EXIT`` frame.

        ``env_override`` and ``cwd`` have no transport yet (B4 and a later
        phase respectively): both refuse by name. A silent drop would read to
        the caller as an env that arrived — the one misreading this whole
        design exists to prevent.

        After the exec the refusal record is read back and the two slots are
        filled exactly as the sbx path fills them; ``None`` from the record is
        the instrument not answering, and the caller claims nothing in either
        direction.
        """
        if not self._sandbox_name:
            raise RuntimeError("Sandbox not created yet")
        if argv is not None and not argv:
            raise ValueError("argv must not be empty — nothing to exec in the sandbox")
        if env_override:
            logger.warning(
                "microVM exec refused: env_override carries %d value(s) and the env "
                "channel is B4 — nothing was sent to the guest",
                len(env_override),
            )
            raise RuntimeError(
                "the microVM strategy does not carry environment overrides yet — the "
                "env channel over the agent protocol is B4; a value sent now would be "
                "silently dropped, and a silent drop reads as a secret that arrived"
            )
        if cwd is not None:
            raise RuntimeError(
                "the microVM strategy does not carry a per-command cwd yet — the guest "
                "has no cwd transport this phase; a later phase carries it"
            )
        channel = self._channel
        if channel is None:
            raise RuntimeError("the console channel is not open — the sandbox create did not complete")

        started_at = datetime.now(UTC)
        # The slots are rewritten on EVERY run, clean runs included — the sbx
        # path's face, so a stale denial never rides into the next result.
        self.egress_denial = None
        self.egress_log_unreadable = False

        if not self._hello_seen:
            channel.frame(want=Op.HELLO, timeout=MICROVM_BOOT_TIMEOUT)
            self._hello_seen = True
            channel.send(Op.HELLO, b"venya-microvm-1")

        cmd_shape = ["microvm-exec", self._sandbox_name, *(argv if argv is not None else ["sh", "-c", command])]
        budget = microvm_command_timeout()
        deadline = time.monotonic() + budget
        if argv is not None:
            channel.send(Op.EXEC_ARGV, argv_payload(argv))
        else:
            channel.send(Op.EXEC_ARGV, command.encode("utf-8"), FLAG_EXEC_SH)

        stdout = bytearray()
        stderr = bytearray()
        status: int | None = None
        while status is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                # The #696 lane: the same exception type the sbx path raises on
                # a blown ceiling, so the executor's timeout handling does not move.
                raise subprocess.TimeoutExpired(cmd_shape, budget)
            try:
                frame = channel.frame(timeout=remaining)
            except TimeoutError as exc:
                # The channel's own deadline expired: the budget is blown. The
                # #696 lane again — the executor's timeout handling does not move.
                raise subprocess.TimeoutExpired(cmd_shape, budget) from exc
            if frame.op is Op.STDOUT_CHUNK:
                stdout.extend(frame.payload)
            elif frame.op is Op.STDERR_CHUNK:
                stderr.extend(frame.payload)
            elif frame.op is Op.EXIT:
                status = decode_exit_status(frame.payload)
            elif frame.op is Op.REFUSE:
                # The agent's reason code, verbatim: RefusedByPeer carries it as
                # bytes and names it in its own message. A refusal is the agent's
                # answer, not a transport fault, so it is raised as the protocol's
                # own refusal — never swallowed into a quiet result.
                raise RefusedByPeer(frame.payload)
            # PONG, EGRESS_NOTE and any other legal agent frame are traced and
            # skipped: the grammar admitted them, and this loop wants the EXIT.

        result = subprocess.CompletedProcess(
            args=cmd_shape, returncode=status, stdout=bytes(stdout), stderr=bytes(stderr)
        )
        self._fill_egress_slots(started_at)
        notice = self._egress_notice(result)
        if notice:
            result.stderr = (result.stderr or b"") + f"\n{notice}".encode()
        return result

    def _fill_egress_slots(self, started_at: datetime) -> None:
        """The two slots, from B3's read-back — the shipped reader, unchanged.

        ``None`` is the record did not answer (no pair up, or the record file
        is gone): the caller claims nothing in either direction, the same pair
        answer the sbx path gives when the instrument does not answer.
        """
        if self._egress is None or self._sandbox_name is None:
            return
        outcome = self._egress.read_back_refusals(started_at)
        self.egress_denial = outcome.denial if outcome is not None else None
        self.egress_log_unreadable = outcome is not None and outcome.unrecognised

    def _egress_notice(self, result: subprocess.CompletedProcess) -> str | None:
        """The caller-visible sentence, in THIS runtime's words.

        The sbx path's notice names the vendor's own log and its CLI; this
        runtime's record is venya's, at a path the operator can read, and the
        sentence says so. It carries the refused destination, the reason and
        the count — never a value, never file contents (design §6).
        """
        notice: str | None = None
        if self.egress_denial is not None and self._sandbox_name is not None:
            denial = self.egress_denial
            reason = f" ({denial.reason})" if denial.reason else ""
            times = f" ({denial.hits} time{'s' if denial.hits != 1 else ''})" if denial.hits > 0 else ""
            record = self._egress.policy.records.path if self._egress else "?"
            notice = (
                f"venya: the microVM egress proxy refused this run's egress to "
                f"{denial.host}{reason}{times}. That is a completed refusal, not a broken "
                f"connection. The record is venya's own, at {record} on the executor "
                f"host; this run's slots were filled from it."
            )
            logger.warning("microVM egress denied for %s: %s", self._sandbox_name, denial.host)
        if self.egress_log_unreadable and self._sandbox_name is not None:
            detail = ""
            if self._egress is not None:
                detail = " the record arrived in a shape venya could not read"
            unreadable = (
                f"venya: the microVM egress record for this run{detail}, so whether the "
                f"proxy refused this run's destination could not be confirmed. This is not "
                f"a report that the traffic was allowed, and it is not a refusal claim "
                f"either. Record path: "
                f"{self._egress.policy.records.path if self._egress else '?'}."
            )
            logger.warning("microVM egress record unreadable for %s", self._sandbox_name)
            notice = f"{notice}\n{unreadable}" if notice else unreadable
        return notice

    def remove_sandbox(self) -> int:
        """Destroy the environment; return the removal's exit code.

        The kill path, per design §8 and the root law: the pid is PROVED with
        ``ps -p`` (the proof must name this runtime's binary) before it is
        killed; the child is reaped; the #474 claim is released ONLY when the
        kill really succeeded, and a failed kill leaves the claim so the
        reaper can see it. The per-run workspace this strategy created is
        deleted; a caller-supplied workspace is left in place. The egress pair
        stops with the VM.
        """
        rc = 0
        if self._channel is not None:
            self._channel.close()
            self._channel = None
        if self._egress is not None:
            self._egress.stop()
            self._egress = None
        if self._qemu is not None and self._sandbox_name:
            pid = self._qemu.pid
            if _pid_is_ours(pid, self.qemu_binary):
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError as exc:
                    logger.warning("microVM remove: SIGKILL to %d failed: %s", pid, exc)
            else:
                logger.warning("microVM remove: pid %d is not provably the runtime's — not killing it", pid)
            try:
                self._qemu.wait(timeout=15)
            except subprocess.TimeoutExpired:
                pass
            if self._qemu.poll() is not None:
                _sbx.release_live_sandbox(self._sandbox_name)
                rc = 0
            else:
                # The claim stays: a secrets-bearing VM that did not die is
                # residue the reaper must still see.
                logger.warning("microVM remove: pid %d did not die — the claim stays for the reaper", pid)
                rc = 1
            self._qemu = None
        if self._workspace_dir:
            shutil.rmtree(self._workspace_dir, ignore_errors=True)
            logger.debug("Removed per-run workspace: %s", self._workspace_dir)
            self._workspace_dir = None
        self._run_dir = None
        self._hello_seen = False
        return rc
