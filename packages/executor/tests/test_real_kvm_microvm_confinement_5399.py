# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work will be available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#5399 — a real-KVM end-to-end cell: the unit's OWN confinement must boot a guest.

The gap this cell closes: every shipped test of the microVM face mocks qemu, so
no test ever booted a guest under the unit's own confinement — and the shipped
unit's ``MemoryDenyWriteExecute=true`` denial turned qemu's startup W+X mprotect
into EPERM, killing qemu before the console socket existed (measured on the
dogfood exec bed, report 618; the fix is the ``MemoryDenyWriteExecute=no`` the
installer writes into the microVM drop-in, #925 block).

Shape (the direction-B bisect instrument that validated the fix — report 618 —
productised): the merged view of
the TRACKED unit file plus the installer-written drop-in — the same merge
``systemctl cat venya-executor`` shows — becomes the property set of a
``systemd-run`` transient unit, which runs the product's own
``MicrovmStrategy`` through create -> policy -> execute. No mock, no re-implementation:
the confinement is the shipped bytes and the driver is the shipped class.

The cell is KVM-gated and skips cleanly wherever the physical pieces are not
staged: no ``/dev/kvm`` openable read-write, no qemu at the product's floor, no
``systemd-run``, or the bundle/workspace env contract unset
(``VENYA_TEST_GUEST_KERNEL_PATH``, ``VENYA_TEST_GUEST_INITRAMFS_PATH``,
``VENYA_TEST_WORKSPACE``, ``VENYA_TEST_DNS_RESOLVER`` — the control guarantees
its own inputs, so nothing is inherited from a caller's config or a host's
egress state: the driver stages its own one-entry allowlist beside the guest).

Two directions, paired (root §2): the merged (fixed) confinement boots a guest,
the console socket exists while the guest lives, and a command completes rc=0;
the same confinement with ONLY ``MemoryDenyWriteExecute=true`` restored — the
pre-fix face — fails with the defect's own signature, ``MicrovmCreateTimeoutError``
at the create deadline. A cell that cannot fail is not a gate.
"""

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
UNIT_FILE = REPO_ROOT / "systemd" / "venya-executor.service"
INSTALLER = REPO_ROOT / "install-venya-executor.sh"

DROPIN_START = "# --- #925: the microVM /dev/kvm allowance — drop-in, conditional on the strategy ---"
DROPIN_END = "# --- end #925 drop-in ---"

#: The env contract for the physical faces. Unset = the host is not a staged
#: bed for this cell, and the cell skips rather than guesses a path.
KERNEL_ENV = "VENYA_TEST_GUEST_KERNEL_PATH"
INITRAMFS_ENV = "VENYA_TEST_GUEST_INITRAMFS_PATH"
WORKSPACE_ENV = "VENYA_TEST_WORKSPACE"
DNS_RESOLVER_ENV = "VENYA_TEST_DNS_RESOLVER"

#: [Service] directives that map 1:1 onto systemd-run properties — the unit's
#: hardening face. Everything the unit carries for reasons OTHER than
#: confinement (Type, User, ExecStart, EnvironmentFile, Restart, TimeoutStopSec)
#: is deliberately not a confinement property and stays out; the transient unit
#: replaces ExecStart with the driver and runs as the invoking identity.
CONFINEMENT_PROPERTIES = frozenset(
    {
        "NoNewPrivileges",
        "PrivateTmp",
        "PrivateDevices",
        "ProtectSystem",
        "ProtectHome",
        "ReadWritePaths",
        "ReadOnlyPaths",
        "RestrictAddressFamilies",
        "RestrictNamespaces",
        "LockPersonality",
        "MemoryDenyWriteExecute",
        "SystemCallArchitectures",
        "SystemCallFilter",
        "SystemCallErrorNumber",
        "BindPaths",
        "DeviceAllow",
    }
)

#: The driver the transient unit runs: the product's own strategy class, the
#: shipped create/policy/execute sequence, and the two assertions the defect
#: slipped past — the console socket exists while the guest lives, and the
#: dispatch completes. Prints one verdict line the cell asserts on.
_DRIVER_SOURCE = """\
import os
import sys

from executor.strategies.microvm_strategy import MicrovmCreateTimeoutError, MicrovmStrategy

kernel = os.environ["VENYA_TEST_GUEST_KERNEL_PATH"]
initramfs = os.environ["VENYA_TEST_GUEST_INITRAMFS_PATH"]
workspace = os.environ["VENYA_TEST_WORKSPACE"]
dns_resolver = os.environ["VENYA_TEST_DNS_RESOLVER"]

# The policy snapshot the cell controls: its own one-entry allowlist beside
# the guest (an RFC 5737 documentation address), so the egress pair comes up
# on a test-owned input instead of whatever the host's allowlist happens to
# carry — the control guarantees its own inputs.
allowlist_path = os.path.join(workspace, "egress-allowlist.txt")
with open(allowlist_path, "w", encoding="utf-8") as fh:
    fh.write("# staged by the 5399 physical cell\\n198.51.100.7\\n")

strategy = MicrovmStrategy(
    kernel_path=kernel,
    initramfs_path=initramfs,
    sandbox_memory_mb=1024,
    dns_resolver=dns_resolver,
    egress_allowlist_path=allowlist_path,
)
strategy.validate()
name = "real-kvm-5399"
try:
    strategy.create_sandbox(name, workspace=workspace)
except MicrovmCreateTimeoutError as exc:
    # The defect's own signature: qemu died before the console socket existed
    # and create hit its deadline. Print it, do not swallow it.
    print(f"CREATE-TIMEOUT {type(exc).__name__} {exc.timeout}s")
    sys.exit(0)

# The console socket, asserted WHILE the guest lives: qemu unlinks it on exit,
# so a late read reads as "never created" (report 618's early-check note).
socket_path = os.path.join(workspace, "console.sock")
assert os.path.exists(socket_path), f"the console socket was not created: {socket_path}"
print(f"SOCKET-OK {socket_path}")

strategy.apply_network_policy(name)
marker = "hello-from-real-kvm-5399"
try:
    result = strategy.execute_command(f"echo {marker}")
    assert result.returncode == 0, f"guest command rc={result.returncode}"
    assert marker.encode() in (result.stdout or b""), f"guest stdout lacks the marker: {result.stdout!r}"
    print(f"DISPATCH-OK rc={result.returncode}")
finally:
    strategy.remove_sandbox()
"""


def _service_directives(text: str) -> dict[str, str]:
    """The ``Name=value`` lines of a ``[Service]`` section, in order."""
    out: dict[str, str] = {}
    in_service = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            in_service = stripped == "[Service]"
            continue
        if in_service and not stripped.startswith(("#", ";")) and re.match(r"^[A-Za-z]+=", stripped):
            name, _, value = stripped.partition("=")
            out[name] = value
    return out


def _dropin_block() -> str:
    lines = INSTALLER.read_text(encoding="utf-8").splitlines()
    starts = [i for i, ln in enumerate(lines) if ln.strip() == DROPIN_START]
    ends = [i for i, ln in enumerate(lines) if ln.strip() == DROPIN_END]
    assert len(starts) == 1, f"the start marker is not unique: {len(starts)} found"
    assert len(ends) == 1, f"the end marker is not unique: {len(ends)} found"
    return "\n".join(lines[starts[0] : ends[0] + 1])


def _merged_confinement_properties() -> dict[str, str]:
    """The merged view the fix ships: the tracked unit's [Service] hardening
    directives, then the installer-written drop-in over them — the same merge
    ``systemctl cat venya-executor`` shows on a microVM face, so the drop-in's
    ``MemoryDenyWriteExecute=no`` REPLACES the unit's ``=true`` here exactly as
    systemd replaces it on the host."""
    props = {
        k: v
        for k, v in _service_directives(UNIT_FILE.read_text(encoding="utf-8")).items()
        if k in CONFINEMENT_PROPERTIES
    }
    dropin = {k: v for k, v in _service_directives(_dropin_block()).items() if k in CONFINEMENT_PROPERTIES}
    props.update(dropin)
    return props


def _skip_reason() -> str | None:
    """The physical gates, each naming what is missing. None = every gate open."""
    if not os.path.exists("/dev/kvm"):
        return "no /dev/kvm on this host — not a KVM face"
    try:
        fd = os.open("/dev/kvm", os.O_RDWR)
        os.close(fd)
    except OSError as exc:
        return f"/dev/kvm is not openable read-write ({exc.__class__.__name__}) — not a KVM face"
    if shutil.which("qemu-system-x86_64") is None:
        return "qemu-system-x86_64 is not on this host"
    if shutil.which("systemd-run") is None:
        return "systemd-run is not on this host"
    missing = [
        name for name in (KERNEL_ENV, INITRAMFS_ENV, WORKSPACE_ENV, DNS_RESOLVER_ENV) if not os.environ.get(name)
    ]
    if missing:
        return f"the physical-face env contract is unset: {', '.join(missing)}"
    for name in (KERNEL_ENV, INITRAMFS_ENV):
        if not os.path.isfile(os.environ[name]):
            return f"{name} does not name a file: {os.environ[name]!r}"
    return None


def _run_under_confinement(workspace_root: Path, *, force_memdenyw: str | None) -> subprocess.CompletedProcess[str]:
    """systemd-run the driver under the merged confinement. ``force_memdenyw``
    overrides exactly one property — the paired negative changes nothing else.

    The driver rides in the WORKSPACE, not in the caller's tmp: the unit's
    ``PrivateTmp=true`` gives the transient unit a /tmp namespace of its own,
    so a file written under pytest's tmp_path is invisible from inside the
    unit (measured on the bed: the driver path 404'd, rc=2)."""
    props = _merged_confinement_properties()
    assert "MemoryDenyWriteExecute" in props, "the merged confinement lost the W^X property entirely"
    if force_memdenyw is not None:
        props["MemoryDenyWriteExecute"] = force_memdenyw

    workspace = workspace_root
    workspace.mkdir(parents=True, exist_ok=True)
    driver = workspace / "driver_5399.py"
    driver.write_text(_DRIVER_SOURCE, encoding="utf-8")

    argv = [
        "systemd-run",
        "--quiet",
        "--wait",
        "--pipe",
        "--collect",
        f"--setenv={KERNEL_ENV}={os.environ[KERNEL_ENV]}",
        f"--setenv={INITRAMFS_ENV}={os.environ[INITRAMFS_ENV]}",
        f"--setenv={WORKSPACE_ENV}={workspace}",
        f"--setenv={DNS_RESOLVER_ENV}={os.environ[DNS_RESOLVER_ENV]}",
    ]
    argv += [f"--property={name}={value}" for name, value in props.items()]
    argv += ["--", sys.executable, str(driver)]
    return subprocess.run(argv, capture_output=True, text=True, timeout=180, check=False)


@pytest.mark.skipif(_skip_reason() is not None, reason=_skip_reason() or "")
class TestRealKvmUnderTheShippedConfinement:
    def _workspace(self) -> Path:
        return Path(os.environ[WORKSPACE_ENV])

    def test_the_fixed_confinement_boots_a_guest_and_completes_a_dispatch(self):
        """The merged unit+drop-in face: qemu survives the confinement, the
        console socket exists while the guest lives, the command completes."""
        run = _run_under_confinement(self._workspace(), force_memdenyw=None)
        output = (run.stdout or "") + (run.stderr or "")
        assert run.returncode == 0, f"the transient unit failed: rc={run.returncode}\n{output}"
        assert "SOCKET-OK" in output, f"the console socket was not asserted created:\n{output}"
        assert "DISPATCH-OK rc=0" in output, f"the dispatch did not complete:\n{output}"

    def test_the_prefix_face_fails_with_the_defects_own_signature(self):
        """Paired negative (root §2): the SAME confinement with only
        ``MemoryDenyWriteExecute=true`` restored — the pre-fix merged view —
        must fail the way the defect failed: create hits its deadline because
        qemu died before the console socket existed. A cell that cannot fail
        here is not the gate this file exists to be."""
        run = _run_under_confinement(self._workspace(), force_memdenyw="true")
        output = (run.stdout or "") + (run.stderr or "")
        assert run.returncode == 0, f"the driver itself broke (a refusal is the expectation, not a crash):\n{output}"
        assert "CREATE-TIMEOUT MicrovmCreateTimeoutError" in output, (
            "the pre-fix face did NOT reproduce the defect signature — the "
            "positive cell may be passing for a reason this cell cannot see:\n" + output
        )


def test_the_driver_source_compiles():
    """The driver source is a string inside this file; a syntax error in it is
    invisible to every cell here (the physical cells skip off a bed) and only
    detonates on the guest. Compile it where it can be seen."""
    compile(_DRIVER_SOURCE, "driver_5399.py", "exec")


def test_the_merged_confinement_carries_the_fix_and_only_the_fix():
    """Static, always-runnable half: the merged view the physical cells run
    under is the unit's hardening PLUS the drop-in's lift — the W^X property
    present exactly once, resolved to ``no`` on the microVM face."""
    props = _merged_confinement_properties()
    assert props.get("MemoryDenyWriteExecute") == "no", (
        "the microVM face's merged confinement must resolve W^X to 'no' "
        "(the installer's drop-in overriding the unit) — got "
        f"{props.get('MemoryDenyWriteExecute')!r}"
    )
    # The rest of the hardening face survives the merge untouched: the fix is
    # one property, not a loosened unit.
    for name in ("PrivateDevices", "ProtectSystem", "ProtectHome", "RestrictNamespaces", "SystemCallFilter"):
        assert name in props, f"the merged confinement lost {name} — the fix is one property, not a stripped unit"
    assert props["PrivateDevices"] == "true"
    assert props["BindPaths"] == "-/dev/kvm"
    assert props["DeviceAllow"] == "/dev/kvm rw"


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
