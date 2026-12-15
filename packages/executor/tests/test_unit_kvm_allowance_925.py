# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work will be available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#925 — the shipped executor unit stays strict, and the /dev/kvm allowance
is a drop-in the installer writes only for the microVM strategy.

The defect: ``PrivateDevices=true`` with no allowance hides ``/dev/kvm`` from
the executor process, so the microVM strategy cannot start on any host — and
the refusal text sent the operator to the ``kvm`` group grant the installer
had already made. The cure, measured on a systemd-259 guest in both
directions: an OPTIONAL bind (``-/dev/kvm``) plus ``DeviceAllow=/dev/kvm rw``
opens the device on a KVM host; on a host without KVM the unit still starts
and the strategy's probe refuses there; a MANDATORY bind fails the unit on a
no-KVM host (NAMESPACE); the bind alone is refused by the device cgroup
(PermissionError); the allowance alone leaves the node absent
(FileNotFoundError).

Spec §2 decides where the allowance lives: a deployment that never chooses the
microVM strategy must not carry the device grant, so the BASE unit keeps
``PrivateDevices=true`` with no unconditional allowance, and
``install-venya-executor.sh`` writes ``venya-executor.service.d/50-microvm-
kvm.conf`` only when the strategy resolved to microVM (and removes a stale
drop-in when it did not). The behavioral cells for that block live in
``test_installer_kvm_dropin_925.py``; the physical faces (the probe open under
each sandbox shape, run with the real code on a fleet guest) are named in the
leg report. The static cells here keep the shipped bytes honest at every
future tip, in the house shape of ``test_relay_stop_477.py``: read the tracked
artifacts, assert on them, no VM touched.
"""

import re
from pathlib import Path

# The unit-file parse, reused rather than re-written: it reads the
# ``Name=value`` lines of a ``[Service]`` section and skips comment lines, so
# the assertion is about the directive the drop-in carries, not about the
# literal appearing anywhere in the block's prose.
from tests.test_real_kvm_microvm_confinement_5399 import _service_directives

REPO_ROOT = Path(__file__).resolve().parents[3]
UNIT = REPO_ROOT / "systemd" / "venya-executor.service"
INSTALLER = REPO_ROOT / "install-venya-executor.sh"

#: The installer block's own boundaries — unique marker lines, never line numbers.
DROPIN_START = "# --- #925: the microVM /dev/kvm allowance — drop-in, conditional on the strategy ---"
DROPIN_END = "# --- end #925 drop-in ---"


def _unit_text() -> str:
    return UNIT.read_text(encoding="utf-8")


def _directive(text: str, name: str) -> list[str]:
    return [ln for ln in text.splitlines() if ln.startswith(name + "=")]


def _dropin_block() -> str:
    lines = INSTALLER.read_text(encoding="utf-8").splitlines()
    starts = [i for i, ln in enumerate(lines) if ln.strip() == DROPIN_START]
    ends = [i for i, ln in enumerate(lines) if ln.strip() == DROPIN_END]
    assert len(starts) == 1, f"the drop-in start marker is not unique: {len(starts)} found"
    assert len(ends) == 1, f"the drop-in end marker is not unique: {len(ends)} found"
    assert starts[0] < ends[0], "the drop-in markers are out of order"
    return "\n".join(lines[starts[0] : ends[0] + 1])


class TestTheBaseUnitStaysStrict:
    """Spec §1/§2: a deployment that never runs a guest keeps its private /dev
    — the hardening is not the price of the microVM face."""

    def test_the_unit_still_declares_privatedevices_true(self):
        assert _directive(_unit_text(), "PrivateDevices") == ["PrivateDevices=true"]

    def test_the_unit_carries_no_unconditional_kvm_allowance(self):
        """The allowance is conditional (§2): BindPaths/DeviceAllow for /dev/kvm
        must NOT be directive lines in the base unit — they live in the
        installer-written drop-in. Comments naming them are fine."""
        text = _unit_text()
        assert not _directive(text, "BindPaths"), "an unconditional BindPaths= landed in the base unit"
        assert not _directive(text, "DeviceAllow"), "an unconditional DeviceAllow= landed in the base unit"

    def test_the_other_hardening_lines_are_untouched(self):
        """Paired negative on the fix's blast radius: the drop-in shape did not
        touch the hardening block — every line that was there is still there."""
        text = _unit_text()
        for name in (
            "NoNewPrivileges",
            "PrivateTmp",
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
            "TimeoutStopSec",
        ):
            assert _directive(text, name), f"{name}= disappeared from the shipped unit"


class TestTheInstallerCarriesTheConditionalDropIn:
    def test_the_block_exists_between_its_own_markers(self):
        block = _dropin_block()
        assert block.strip(), "the drop-in block is empty"

    def test_the_block_is_gated_on_the_microvm_strategy(self):
        block = _dropin_block()
        assert '[ "${VENYA_EXECUTOR_STRATEGY:-microvm}" = "microvm" ]' in block, (
            "the drop-in must be written only when the strategy resolved to "
            "microVM — the same face the guest-bundle block reads"
        )

    def test_the_dropin_content_is_the_measured_allowance(self):
        block = _dropin_block()
        assert "BindPaths=-/dev/kvm" in block, (
            "the bind must be the OPTIONAL form (- prefix): a mandatory bind "
            "fails the unit on a host without KVM (measured: NAMESPACE exit)"
        )
        assert "DeviceAllow=/dev/kvm rw" in block, (
            "the device-cgroup half is missing — measured: the bind alone is " "refused by the cgroup (PermissionError)"
        )
        props = _service_directives(block)
        assert props.get("MemoryDenyWriteExecute") == "no", (
            "the microVM face must carry the W^X lift (#5399): the base unit's "
            "MemoryDenyWriteExecute=true denial turns qemu's startup W+X mprotect "
            "into EPERM, and the guest never boots — the drop-in's [Service] "
            f"section resolved to {props.get('MemoryDenyWriteExecute')!r}"
        )
        assert "[Service]" in block, "the drop-in must open a [Service] section"

    def test_a_stale_dropin_is_removed_when_the_strategy_is_not_microvm(self):
        """The else face: a re-run under a different strategy must leave the
        strict unit strict — and only the installer's own file is touched."""
        block = _dropin_block()
        assert "rm -f" in block and "50-microvm-kvm.conf" in block, "the non-microVM face must remove a stale drop-in"
        assert "rmdir" in block, "the .d directory should be reclaimed when empty"

    def test_the_dropin_is_installed_with_a_pinned_mode(self):
        """#381 class: a re-run over an incumbent drop-in must not keep its
        stale mode — install (unlink+create) from a regular file, measured to
        re-pin 0600 over an incumbent 0644."""
        block = _dropin_block()
        assert re.search(
            r'install -m 0600 "\$KVM_DROPIN_TMP" "\$SYSTEMD_DIR/venya-executor\.service\.d/50-microvm-kvm\.conf"', block
        ), "the drop-in must land via install -m 0600 from the temp file"
        assert (
            "mktemp" in block and "register_install_temp" in block
        ), "the temp file must be created and registered for the abort backstop"
