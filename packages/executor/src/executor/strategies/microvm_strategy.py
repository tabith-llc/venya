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

What this phase CARRIES, and what it still refuses:

* ``prepare()`` stages the secrets on host tmpfs exactly as the sbx path does —
  the boundary check before the first write, the session dir under the sbx base,
  the cleanup callable registered before the first byte, ``0400`` files, and a
  ``BaseException`` rollback that removes the session dir and re-raises. The
  staging is host-side and runtime-agnostic (design §3's ``prepare()`` row), so
  it is reused from :mod:`sbx_strategy` rather than written twice.
* ``copy_secrets_into_sandbox()`` sends the bodies over the console channel —
  ``SECRET_BEGIN`` / ``SECRET_CHUNK`` n / ``SECRET_END``, split at the frame cap,
  never argv — and waits for the guest's own answer about the mode each file
  landed at. An agent ``REFUSE`` or a ``ProtocolError`` is fatal: the channel is
  torn down and the strategy raises, so it never reports a copy the peer refused.
* ``write_askpass_helper()`` sends the same static, secret-free helper text the
  sbx path stages, and asserts the mode the guest reports for it (#559: a write
  that was sent is not a helper that can be exec'd).
* ``execute_command()`` carries ``env_override`` over ``ENV_PUT``: values never
  ride argv (#322 C3), never ride a log line, and the guest holds them only for
  the child that needs them.

What this phase still REFUSES, by name, instead of doing nothing: the per-command
``cwd`` (the design's cell row is "secret / askpass / env"; cwd is a later phase),
and the version and runtime-exposure probes (B5).

The version floor and the runtime-exposure boot assertion are B5; this module
does not probe the qemu version. The physical faces that need a real KVM host
(the QEMU witness of the kill path, the canary-exec dogfood) are named in the
leg report and ride the dogfood slot.
"""

from __future__ import annotations

import logging
import os
import re
import shutil
import signal
import socket
import subprocess  # nosec B404 — the strategy spawns, proves and reaps the guest process; subprocess is this runtime's execution surface
import tempfile
import time
from collections import deque
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from venya_contract import ASKPASS_HELPER_PATH, CONTAINER_SECRET_DIR

from ..egress_filter import DEFAULT_ALLOWLIST_PATH, ProxyEgressDenial
from . import sbx_strategy as _sbx
from .base import InjectionResult, InjectionStrategy, SecretMount
from .microvm_egress import MicrovmEgress
from .microvm_protocol import (
    AGENT_OPS,
    FLAG_EXEC_SH,
    MAX_PAYLOAD,
    Frame,
    FrameDecoder,
    Op,
    ProtocolError,
    RefusedByPeer,
    SequenceGate,
    argv_payload,
    chunk_payload,
    decode_exit_status,
    decode_put_ack,
    encode_frame,
    env_payload,
    secret_begin_payload,
    split_body,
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

#: How long the host waits for the guest's answer about a put transfer. The write
#: happens inside the guest's own filesystem, so the bound is the same order as the
#: channel's default read budget; an ack that never arrives is a timeout, and a
#: timeout is never read as a success.
MICROVM_ACK_TIMEOUT = 60.0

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
        "Three faces to check, in order: the executor's systemd unit must carry "
        "the /dev/kvm device allowance — the installer writes it as a drop-in "
        "(an optional BindPaths plus a DeviceAllow for the device) when this "
        "install chose the microVM strategy, and `systemctl cat venya-executor` "
        "shows whether it is there; on a virtual-machine host the hypervisor "
        "must have nested virtualization enabled, and on bare metal the firmware "
        "must have hardware virtualization on; and the `venya` service account "
        "must be in the `kvm` group — the installer grants it, and `getent "
        "group kvm` shows the grant."
    )


def microvm_bundle_refusal(kernel: str | None, initramfs: str | None) -> str:
    return (
        f"the guest bundle is not in place: kernel={kernel!r}, initramfs={initramfs!r}. "
        "Build the bundle with scripts/build-microvm-bundle.sh and pin the guest "
        "kernel artifact (the builder refuses a rootfs with no agent); the paths "
        "arrive through the executor wiring (packaging is B6)."
    )


# ---------------------------------------------------------------------------
# the boot probes (cell B5) — the same discipline as the sbx path's, on this runtime
# ---------------------------------------------------------------------------


class MicrovmVersionError(RuntimeError):
    """The runtime is absent, below the floor, or its version cannot be read.

    The microVM face of :class:`sbx_strategy.SbxVersionError`: a boot refusal, so
    the one-shot enrollment token is never spent on a daemon that cannot execute.
    """


class MicrovmRuntimeExposureError(RuntimeError):
    """The runtime-isolation boot assertion could not be made, or found an exposure.

    The microVM face of :class:`sbx_strategy.SbxRuntimeExposureError`. Unreadable is
    a refusal: a guard that passes on noise is not armed.
    """


#: The QEMU release the microVM strategy admits, and the version the product carries.
#:
#: TWO facts live here and both are recorded, so a future seat does not "fix" the
#: constant back to the first one and lose the second.
#:
#: 1. The CAPABILITY edge is 4.2.0 — the oldest QEMU release whose own source tree
#:    registers ``-machine microvm``. Read at leg 5358 from QEMU's own repository at
#:    its own release tags (the commands are in that leg's report and re-derive the
#:    answer): ``hw/i386/microvm.c`` is ABSENT at tag ``v4.1.0`` and PRESENT at tag
#:    ``v4.2.0``, where ``include/hw/i386/microvm.h`` carries
#:    ``#define TYPE_MICROVM_MACHINE MACHINE_TYPE_NAME("microvm")`` and the machine is
#:    registered by ``type_init(microvm_machine_init)``; and a stock build really has
#:    it, because ``default-configs/i386-softmmu.mak`` at ``v4.2.0`` carries
#:    ``CONFIG_MICROVM=y`` and ``hw/i386/Makefile.objs`` builds
#:    ``obj-$(CONFIG_MICROVM) += microvm.o``. Below 4.2.0 qemu answers ``invalid
#:    machine type`` and the create fails with a sentence this product does not own.
#: 2. The FLOOR is above that edge, by ruling R-3374 (lead, booked ``f3f0ad58b4``).
#:    The floor is not a capability question: the hypervisor IS the isolation boundary,
#:    and admitting a 2019 release admits years of unpatched guest-escape CVEs into the
#:    one component a guest-escape attacker targets. It buys nothing to go lower — the
#:    air-gap bundle ships 10.2.1 pinned (``1:10.2.1+ds-1ubuntu3.4``, 116 debs) and
#:    10.2.1 is the only version physically witnessed on this programme (B0/B2 measured
#:    QEMU 10.2.1 with /dev/kvm present on exec-1).
#:
#: The cost, stated so it is not discovered later: a host running some other QEMU is
#: now REFUSED, with the named route and the version the product carries. On an
#: air-gap install that never happens — the bundle carries 10.2.1. On a non-air-gap
#: install against a distro QEMU it is a refusal with a route, and the owner may widen
#: or raise the floor with his word; that is a one-constant change and R-3374 records
#: it as such.
#:
#: What the floor does NOT assert: that every release between 4.2.0 and here was
#: measured to run this strategy's create command. Only 10.2.1 has been physically
#: witnessed, and a second face rides the dogfood slot.
QEMU_MIN_VERSION = (10, 2, 1)

#: The air-gap bundle's pinned QEMU, named in the refusal so a host running a different
#: one is told which version the product carries. Packaging (cell B6) owns the bundle;
#: this string is the face recorded at the air-gap prep leg, and a bundle bump moves it
#: with the bundle.
QEMU_BUNDLE_PIN = "1:10.2.1+ds-1ubuntu3.4"

#: The label the version is read beside. QEMU publishes no structured version face
#: (no ``--json``, and ``query-version`` needs a running QMP server), so the
#: design's "structured face first" half of the sbx probe's shape has no counterpart
#: here and is not invented: the label-anchored parse IS the face.
_QEMU_VERSION_LABEL = re.compile(r"\bversion\s+v?(\d+)\.(\d+)(?:\.(\d+))?")


def _parse_qemu_version(raw: str) -> tuple[int, int, int] | None:
    """Read the version BY NAME from ``qemu --version`` output; None means unreadable.

    Anchored to the word ``version`` immediately before the number, so a distribution
    revision, a copyright year or a build tag printed anywhere else in the output
    cannot feed the gate. A partial version (``8.2``) reads as ``(8, 2, 0)``.
    """
    match = _QEMU_VERSION_LABEL.search(raw or "")
    if match is None:
        return None
    major, minor, patch = match.groups()
    return (int(major), int(minor), int(patch or 0))


def require_supported_qemu(binary: str = QEMU_BINARY, timeout: float = 10.0) -> str:
    """Refuse boot on a runtime below :data:`QEMU_MIN_VERSION`, or an unreadable one.

    The shape is ``sbx_strategy.require_supported_sbx``'s: run the probe, parse the
    version BY NAME, and treat an unparseable answer as a refusal rather than as a
    pass. A runtime that cannot be read cannot be shown to be supported.
    """
    floor = ".".join(map(str, QEMU_MIN_VERSION))
    try:
        result = subprocess.run(  # nosec B603 B607
            [binary, "--version"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,  # nonzero exit is still parsed below; unparseable is a refusal
            stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise MicrovmVersionError(
            f"{binary} is not runnable on this host ({exc.__class__.__name__}) — the microVM "
            f"strategy needs a QEMU >= {floor}. {microvm_qemu_refusal(binary)}"
        ) from exc
    raw = (result.stdout or "") + (result.stderr or "")
    version = _parse_qemu_version(raw)
    if version is None:
        raise MicrovmVersionError(
            f"cannot read a QEMU version from {binary} --version output: {raw.strip()[:200]!r}. "
            f"The microVM strategy requires a readable runtime >= {floor}; an unreadable "
            "answer is a refusal, not a pass."
        )
    if version < QEMU_MIN_VERSION:
        found = ".".join(map(str, version))
        shipped = ".".join(map(str, QEMU_MIN_VERSION))
        raise MicrovmVersionError(
            f"{binary} {found} is below the required {shipped}. This is not a capability "
            "refusal — the microvm machine type exists well below this floor (it first "
            "ships in QEMU 4.2.0) — it is a boundary decision: the hypervisor IS the "
            "isolation boundary, so venya admits only the release its air-gap bundle "
            f"pins and has physically witnessed ({QEMU_BUNDLE_PIN}). Install the QEMU the "
            f"product carries, >= {shipped} ({microvm_qemu_refusal(binary)})"
        )
    return raw.strip()


def require_runtime_isolated_microvm(
    memory_mb: int | None,
    *,
    qemu_binary: str | None = None,
    kvm_device: str | None = None,
    timeout: float = 10.0,
) -> str:
    """The boot assertion for this runtime, on the host half, refusing on noise.

    ``sbx_strategy.require_runtime_isolated_sandbox`` spends a throwaway vendor
    sandbox proving the guest can reach no container runtime. This runtime's guest is
    ours: it carries no network device and no host mount by construction (design §5),
    so the host half of the same assertion is the set of facts this process can read
    before it will boot — a configured memory cap to run with (#578's rule, named
    before anything is created), KVM this process can actually open, and the runtime
    binary on PATH. Each of those refusing is the same discipline the sbx probe
    follows: unreadable is a refusal.

    The device and binary resolve at CALL TIME from the module constants when not
    passed, so a deployment (or a cell) can point them without editing a default that
    was bound at import.

    Two things this function does NOT assert, and names both in the face it returns:

    * the guest bundle. ``validate()`` owns that refusal — it runs when the strategy
      is constructed, and a boot probe that re-declared it would be a second copy of
      one rule rather than a second fact.
    * the IN-GUEST half of the design's assertion: that no container-runtime socket is
      present or writable inside the guest, and that the running kernel is the bundled
      one. That half needs a booted guest, and its witness rides the dogfood slot.

    Naming both in the returned face is the point: an operator reading the boot log
    sees what was and was not proven, and no cell here claims the in-guest half.
    """
    binary = qemu_binary or QEMU_BINARY
    device = kvm_device or KVM_DEVICE
    if memory_mb is None:
        raise MicrovmRuntimeExposureError(
            "cannot verify runtime isolation — sandbox_memory_mb is not configured, so there "
            "is no cap to run the guest with. Set VENYA_EXECUTOR_SANDBOX_MEMORY_MB to a value "
            "between 512 and 75 percent of the executor guest memory. See "
            "docs/deployment-sizing.md for sizing guidance (refs #312 item 3a, #578)."
        )
    try:
        fd = os.open(device, os.O_RDWR)
        os.close(fd)
    except OSError as exc:
        raise MicrovmRuntimeExposureError(
            f"cannot verify runtime isolation — {device} could not be opened by this "
            f"process ({exc.__class__.__name__}). {microvm_kvm_refusal(device, exc)}"
        ) from exc
    if shutil.which(binary) is None:
        raise MicrovmRuntimeExposureError(
            f"cannot verify runtime isolation — {binary} is not on this host. {microvm_qemu_refusal(binary)}"
        )
    return (
        f"host-side facts asserted: memory cap {memory_mb} MiB configured, {device} opens, "
        f"{binary} on PATH. NOT ASSERTED here: the guest bundle (validate() owns that "
        "refusal) and the in-guest half — no container-runtime socket present or "
        "writable inside the guest, and the running kernel is the bundled one. The "
        "in-guest half needs a booted guest and its witness rides the dogfood slot; "
        "this line is not a claim that it passed."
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

    def send_secret(self, secret_id: str, body: bytes) -> int:
        """Send one secret body as BEGIN / CHUNK n / END; return the mode the guest landed it at.

        The body is split at the frame cap and the chunks are numbered from 1 in
        order — the assembler on the other end refuses anything else, so a body
        that arrives half-assembled cannot silently become a whole one. The id
        rides ``SECRET_BEGIN`` and the bytes ride the chunks; neither ever rides
        argv.
        """
        self.send(Op.SECRET_BEGIN, secret_begin_payload(secret_id))
        for index, piece in enumerate(split_body(body), start=1):
            self.send(Op.SECRET_CHUNK, chunk_payload(index, piece))
        self.send(Op.SECRET_END)
        return self._await_ack(Op.SECRET_END)

    def send_put(self, op: Op, payload: bytes) -> int:
        """Send one whole-frame put (``ASKPASS_PUT``) and return the guest's mode for it.

        A body over the cap is refused by the encoder rather than truncated: the
        helper text is static and bounded, so a body that no longer fits the frame
        is a change someone should hear about, not something to split quietly.
        """
        self.send(op, payload)
        return self._await_ack(op)

    def send_env(self, payload: bytes) -> None:
        """Send environment records over ``ENV_PUT``, split at record boundaries.

        No ack waits here, and that is the one asymmetry in this channel: the
        guest cannot say "the env is complete" until the exec boundary tells it so,
        so an ack after the last frame would be an ack for a transfer it has not
        finished. The guest validates every record as it arrives and refuses a
        malformed one (``bad-env``), and this side refuses an invalid name or a
        multi-line value before anything crosses the wire (:func:`env_payload`),
        so the refusal that can still happen arrives as a ``REFUSE`` inside the
        exec read loop — which :meth:`MicrovmStrategy.execute_command` raises.
        """
        for piece in _split_at_records(payload):
            self.send(Op.ENV_PUT, piece)

    def _await_ack(self, op: Op) -> int:
        """The guest's answer about a completed put, checked against the op sent.

        A ``REFUSE`` arriving while the host waits is fatal HERE and now: the frame
        loop below reads whatever the agent sends, so a refusal cannot be waited out
        by a timeout. That order is the point — a refused transfer that surfaced as
        a slow timeout would read, to anything watching the clock, like a guest that
        was merely busy.
        """
        end = time.monotonic() + MICROVM_ACK_TIMEOUT
        while True:
            remaining = end - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"no ack for {op.name} within {MICROVM_ACK_TIMEOUT}s; frames seen: {self.trace[-8:]}"
                )
            try:
                frame = self.frame(timeout=remaining)
            except TimeoutError:
                continue  # the loop owns the deadline and raises it above
            if frame.op is Op.REFUSE:
                raise RefusedByPeer(frame.payload)
            if frame.op is Op.SECRET_ACK:
                _answered, mode = decode_put_ack(frame.payload, op)
                return mode
            # PONG, EGRESS_NOTE and any other legal agent frame are traced and
            # skipped: the grammar admitted them and this wait wants the ack.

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


def _split_at_records(payload: bytes) -> list[bytes]:
    """Split an env body at NUL record boundaries, each piece within the frame cap.

    A record is never cut in half: the guest validates a record as it arrives, and
    a record split across two frames could not be validated until the second one
    landed. A single record larger than the cap is refused rather than truncated.
    """
    records = [record for record in payload.split(b"\x00") if record]
    pieces: list[bytes] = []
    current = bytearray()
    for record in records:
        if len(record) > MAX_PAYLOAD:
            raise ProtocolError(f"an env record of {len(record)} bytes exceeds the {MAX_PAYLOAD}-byte cap")
        if len(current) + len(record) + 1 > MAX_PAYLOAD:
            pieces.append(bytes(current))
            current = bytearray()
        current.extend(record)
        current.append(0)
    if current:
        pieces.append(bytes(current))
    return pieces or [b""]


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
        self._session_dir: str | None = None  # set by prepare(), removed by its cleanup callable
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
        """Stage secrets on host tmpfs — the sbx path's staging, reused unchanged.

        The staging is host-side and runtime-agnostic (design §3's ``prepare()``
        row: "UNCHANGED"), so this is the same machinery the sbx strategy runs,
        reached through the same module: the id boundary check BEFORE the first
        filesystem write, the session dir under the sbx tmpfs base with the sbx
        prefix (the name embeds the execution-session id so the daemon reaper can
        attribute a revoke), the cleanup callable registered IMMEDIATELY before
        the first write, files opened and chmod'd ``0400``, and a ``BaseException`
        rollback that removes the session dir and re-raises.

        A secret VALUE never enters a log line here or anywhere else in this
        module: names, counts and paths only.
        """
        # Boundary check BEFORE any filesystem write: a malformed id aborts with
        # nothing created on tmpfs (no session dir, no partial mounts).
        secret_ids = [_sbx._validated_secret_id(bundle.secret_id) for bundle in secrets]

        os.makedirs(_sbx.SECRET_TMPFS_BASE, mode=0o700, exist_ok=True)
        self._session_dir = tempfile.mkdtemp(
            prefix=f"{_sbx.SESSION_DIR_PREFIX}{session_id}_", dir=_sbx.SECRET_TMPFS_BASE
        )

        # From the moment the directory exists it is owned: the cleanup callable
        # is registered before any secret is written, and the whole window up to
        # "registered" is wrapped in a rollback that removes the directory on ANY
        # error and re-raises. The caller cannot run cleanup_funcs itself (the
        # executor only holds the result after prepare() returns), so the
        # rollback is the load-bearing guarantee on the raise path.
        session_dir = self._session_dir
        mounts: list[SecretMount] = []
        cleanup_funcs: list[Callable[[], None]] = []

        def _cleanup():
            if session_dir and os.path.exists(session_dir):
                shutil.rmtree(session_dir, ignore_errors=True)
                logger.debug("Cleaned up microVM tmpfs session dir: %s", session_dir)

        cleanup_funcs.append(_cleanup)

        try:
            os.chmod(session_dir, 0o700)
            for bundle, secret_id in zip(secrets, secret_ids):
                secret_path = os.path.join(session_dir, secret_id)
                with os.fdopen(os.open(secret_path, os.O_WRONLY | os.O_CREAT, 0o400), "wb") as fh:
                    fh.write(bundle.value)
                # The mode at open is masked by the umask, so the lock-down is its
                # own act — the same reason the sbx path chmods after writing.
                os.chmod(secret_path, 0o400)
                mounts.append(
                    SecretMount(
                        secret_id=secret_id,
                        path=secret_path,
                        container_path=f"{CONTAINER_SECRET_DIR}/{secret_id}",
                    )
                )
                logger.debug(
                    "Staged secret %s for microVM session %s: %s -> %s",
                    secret_id,
                    session_id,
                    secret_path,
                    mounts[-1].container_path,
                )
        except BaseException:
            # An interrupted prepare() must not leave a session_* dir (possibly
            # holding staged secret material) unreferenced on tmpfs.
            shutil.rmtree(session_dir, ignore_errors=True)
            self._session_dir = None
            raise

        return InjectionResult(
            extra_fds=[],  # No FDs — the bodies ride the console channel, not a passed fd
            secret_mounts=mounts,
            cleanup_funcs=cleanup_funcs,
        )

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
        """Send the staged bodies to the guest over the console channel.

        ``SECRET_BEGIN`` carries the id, the bytes ride ``SECRET_CHUNK`` frames
        split at the cap, ``SECRET_END`` closes the transfer, and the guest
        answers with the mode each file landed at. The guest writes
        ``CONTAINER_SECRET_DIR/<id>`` at ``0400`` and its fail-closed rollback
        carries over verbatim: any write or permission failure in the guest
        removes everything copied and aborts the transfer.

        An agent ``REFUSE`` or a ``ProtocolError`` is fatal here. The channel is
        torn down and the strategy raises, because a copy this method reports is
        a copy the guest confirmed — a refused body that returned quietly would
        read to the caller as a secret that arrived.
        """
        if not self._sandbox_name:
            raise RuntimeError("Sandbox not created yet")
        channel = self._channel
        if channel is None:
            raise RuntimeError("the console channel is not open — the sandbox create did not complete")

        for mount in mounts:
            try:
                with open(mount.path, "rb") as fh:
                    body = fh.read()
            except OSError as exc:
                # A host-side staging fault names the host path and sends nothing:
                # the guest is never told about a secret the host could not read.
                raise RuntimeError(
                    f"the staged secret {mount.secret_id} could not be read from {mount.path} "
                    f"({exc.__class__.__name__}); nothing was sent to the guest"
                ) from exc
            try:
                mode = channel.send_secret(mount.secret_id, body)
            except (RefusedByPeer, ProtocolError, OSError) as exc:
                self._teardown_channel(f"the guest refused or broke the transfer of secret {mount.secret_id}")
                raise RuntimeError(
                    f"the microVM guest did not confirm secret {mount.secret_id} "
                    f"({exc.__class__.__name__}); the channel is torn down and no secret "
                    "is reported as copied"
                ) from exc
            if mode != 0o400:
                # #559's lesson at this layer: the claim is the mode the guest
                # reports for the file it wrote, not the fact that bytes left.
                self._teardown_channel(f"the guest landed secret {mount.secret_id} at mode {mode:#o}")
                raise RuntimeError(
                    f"the microVM guest wrote secret {mount.secret_id} at mode {mode:#o}, "
                    f"not 0400; the channel is torn down and the secret is not reported as copied"
                )
            logger.debug("Guest confirmed secret %s at %s (mode %03o)", mount.secret_id, mount.container_path, mode)

    def write_askpass_helper(self) -> None:
        """Send the static askpass helper to the guest and assert the mode it landed at.

        The text is the sbx path's own static, secret-free helper
        (:data:`sbx_strategy.ASKPASS_HELPER_CONTENT`) — the same script, the same
        in-guest secret paths, transported by the agent channel instead of ``sbx
        cp``. It is staged at :data:`ASKPASS_HELPER_PATH`, executable in-guest,
        and the guest answers with the mode it actually wrote. That answer is the
        claim: #559 measured a file placed on a noexec mount and chmod 755 failing
        to exec with rc 126, so "a write was sent" is not evidence a helper can
        run.
        """
        if not self._sandbox_name:
            raise RuntimeError("Sandbox not created yet")
        channel = self._channel
        if channel is None:
            raise RuntimeError("the console channel is not open — the sandbox create did not complete")
        try:
            mode = channel.send_put(Op.ASKPASS_PUT, _sbx.ASKPASS_HELPER_CONTENT.encode("utf-8"))
        except (RefusedByPeer, ProtocolError, OSError) as exc:
            self._teardown_channel("the guest refused or broke the askpass helper transfer")
            raise RuntimeError(
                f"the microVM guest did not confirm the askpass helper ({exc.__class__.__name__}); "
                "the channel is torn down and no helper is reported as written"
            ) from exc
        if not mode & 0o111:
            self._teardown_channel(f"the guest landed the askpass helper at mode {mode:#o}")
            raise RuntimeError(
                f"the microVM guest wrote the askpass helper at mode {mode:#o}, which carries no "
                "exec bit — a helper that cannot be exec'd fails the clone shape at rc 126 (#559); "
                "the channel is torn down"
            )
        logger.debug("Guest staged the askpass helper at %s (mode %03o)", ASKPASS_HELPER_PATH, mode)

    def _teardown_channel(self, why: str) -> None:
        """Close the channel and say why. A refused transfer leaves nothing to read from."""
        logger.warning("microVM channel torn down: %s", why)
        if self._channel is not None:
            self._channel.close()
            self._channel = None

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

        ``env_override`` rides ``ENV_PUT`` before the exec frame: values never ride
        argv (#322 C3), never ride a log line, and the guest holds them only for the
        child that needs them. ``cwd`` has no transport yet and refuses by name — a
        silent drop would read to the caller as a directory the command changed into.

        After the exec the refusal record is read back and the two slots are
        filled exactly as the sbx path fills them; ``None`` from the record is
        the instrument not answering, and the caller claims nothing in either
        direction.
        """
        if not self._sandbox_name:
            raise RuntimeError("Sandbox not created yet")
        if argv is not None and not argv:
            raise ValueError("argv must not be empty — nothing to exec in the sandbox")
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

        if env_override:
            # The body is refused here, before the wire, on an invalid name or a
            # multi-line value; the count is logged and the values are not.
            logger.debug(
                "microVM exec carries %d env override(s) for %s over the env channel",
                len(env_override),
                self._sandbox_name,
            )
            channel.send_env(env_payload(env_override))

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

    def resident_resources(self) -> str:
        """What THIS instance is still holding — the runtime's own answer.

        ``InjectionResult.resident_resources()`` (``base.py``) names secret mounts and
        passed fds and prints ``"unknown"`` when there are none. That carrier is
        runtime-agnostic and stays untouched; the resource that matters for this
        runtime is the guest process and the per-run workspace, and neither is a
        secret mount — so a leaked VM would answer "unknown" or clean on the one
        surface an operator reads. A leaked VM that reports clean is the defect this
        row exists to prevent, so the instance answers for itself.

        The pid is PROVED with ``ps -p`` before it is named (root law: the proof must
        name the runtime's binary), so a reused pid is never reported as ours.
        """
        held: list[str] = []
        if self._sandbox_name and self._sandbox_name in _sbx.live_sandbox_names():
            # A RELEASED claim is not a held resource, so it is not listed: the
            # defect this answers is a VM that is still claimed and still alive.
            held.append(f"claim={self._sandbox_name} (live)")
        if self._qemu is not None:
            pid = self._qemu.pid
            proved = _pid_is_ours(pid, self.qemu_binary)
            held.append(f"guest pid={pid} ({'proved ' + self.qemu_binary if proved else 'NOT proved as ours'})")
        if self._workspace_dir:
            held.append(f"workspace={self._workspace_dir}")
        if self._session_dir:
            held.append(f"staged secrets dir={self._session_dir}")
        if self._channel is not None:
            held.append("console channel open")
        return ", ".join(held) if held else "none held"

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
                # residue the reaper must still see. The residue is NAMED, not
                # merely counted — an operator reading this line can act on it.
                logger.warning(
                    "microVM remove: pid %d did not die — the claim stays for the reaper; " "still resident: %s",
                    pid,
                    self.resident_resources(),
                )
                rc = 1
            self._qemu = None
        if self._workspace_dir:
            shutil.rmtree(self._workspace_dir, ignore_errors=True)
            logger.debug("Removed per-run workspace: %s", self._workspace_dir)
            self._workspace_dir = None
        self._run_dir = None
        self._hello_seen = False
        return rc
