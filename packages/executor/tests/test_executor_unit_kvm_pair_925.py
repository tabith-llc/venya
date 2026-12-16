# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#925 — the shipped executor unit reaches /dev/kvm without giving up PrivateDevices.

``PrivateDevices=true`` builds a private ``/dev`` holding only the API pseudo devices, so the
microVM every sandbox is built from had no device to open. The cure keeps the directive and
puts back exactly one character device: ``BindPaths=-/dev/kvm`` makes the node exist inside
that private ``/dev`` and ``DeviceAllow=/dev/kvm rw`` allows it in the device policy. Neither
line works alone; all four faces were measured on a fleet test guest running systemd 259, with
the vendor's own ``sbx diagnose`` as the ``venya`` service account: bind-only answers ``permission denied``, allow-only leaves the node
absent), and the bind keeps the ``-`` optional prefix so a host with no virtualization
extensions still boots the unit instead of failing at startup.

This file is the durable half: it reads the tracked artifact and refuses any edit that drops
half the pair, drops the hardening line the pair sits beside, or turns the optional bind into
a mandatory one. Method is the house shape for unit cells — read the file, no VM, no service
touched.
"""

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
UNIT = REPO_ROOT / "systemd" / "venya-executor.service"

HARDENING = "PrivateDevices=true"
BIND_OPTIONAL = "BindPaths=-/dev/kvm"
ALLOW = "DeviceAllow=/dev/kvm rw"


def _lines(path: Path = UNIT) -> list[str]:
    return [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines()]


def _pair_complete(lines: list[str]) -> bool:
    """The predicate the cells below exercise, so the negative controls test IT, not a copy."""
    return HARDENING in lines and BIND_OPTIONAL in lines and ALLOW in lines


# ------------------------------------------------------------- the shipped face


def test_the_executor_unit_reaches_kvm_and_keeps_its_confinement():
    lines = _lines()
    assert _pair_complete(lines), f"the #925 pair is incomplete: {lines}"
    # the directive the pair exists beside must stay: removing it would be the silent
    # hardening drop this ticket forbids, and no line here would notice.
    assert HARDENING in lines


def test_the_bind_stays_optional_so_a_kvm_less_host_still_boots():
    """A mandatory bind of an absent device fails the unit at startup (measured)."""
    bind = [ln for ln in _lines() if ln.startswith("BindPaths=")]
    assert bind == [BIND_OPTIONAL], f"expected exactly one optional kvm bind, got {bind}"
    # read the VALUE, so the check cannot be satisfied by the directive name alone
    assert bind[0].split("=", 1)[1].startswith("-"), "the optional '-' prefix is gone"


def test_no_other_device_is_allowed_beside_kvm():
    """The claim is one device, so a second DeviceAllow line is a widening, not a fix."""
    allowed = [ln for ln in _lines() if ln.startswith("DeviceAllow=")]
    assert allowed == [ALLOW], f"unexpected device allowance set: {allowed}"


# ------------------------------------------------------------ the gate can fail


def test_the_predicate_fires_on_each_half_missing():
    """Paired negatives: neither line alone satisfies it, and neither does none."""
    full = _lines()
    assert _pair_complete(full)
    for dropped in (HARDENING, BIND_OPTIONAL, ALLOW):
        broken = [ln for ln in full if ln != dropped]
        assert not _pair_complete(broken), f"the predicate accepted the unit without {dropped}"


def test_the_pair_is_not_carried_by_the_core_unit():
    """One unit answers the ticket: the core spawns no guest, so it gains no allowance.

    Re-derive the reason before believing it: the ``sbx`` vocabulary reads zero hits across
    ``packages/core/src`` and ``packages/server/src``, while the strategy that builds sandboxes
    lives under ``packages/executor``. If a future leg makes the core spawn sandboxes, this cell is where
    that decision gets written down.
    """
    core_lines = _lines(REPO_ROOT / "systemd" / "venya-core.service")
    assert HARDENING in core_lines, "the core's confinement line moved — re-read both units"
    assert not [ln for ln in core_lines if "kvm" in ln.lower()], "the core unit now names kvm"
