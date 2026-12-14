# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Ordering interlock: the installer's refusal-before-side-effect shape.

History (#363, ruled A 2026-10-02): the Docker chain used to run BEFORE
enrollment, so an operator without Docker Hub creds could not land a
certificate at all. The chain moved AFTER the register section; the sweep
(leg 5376) retires the chain, and the discipline INVERTS onto the new
provisioning path: the guest-bundle door is a hard requirement of the default
runtime, so its refusal fires BEFORE registration — a refused install lands
no identity and spends no token, names the door and the remedy, and the re-run
is idempotent. #370's hardening order survives unchanged: hardening runs
after registration (the certs exist) and before the block that touches
systemd state.

Retired with the chain (AC7, named cell by cell):
  - ``test_docker_abort_now_follows_enrollment`` and
    ``test_docker_runtime_chain_follows_enrollment`` — their markers (the
    Docker-creds abort, the sandboxd/policy/warm headers) are gone with the
    chain; the ordering discipline they held moves to
    ``test_guest_bundle_refusal_precedes_registration`` below.
  - ``test_degraded_knob_still_named_at_the_gate`` — the skip knob died with
    the degraded contract; nothing between refusal and completion remains to
    name it at.

Static source-order pins (house pattern: test_installer_no_private_literals).
"""

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
INSTALLER = REPO_ROOT / "install-venya-executor.sh"

REGISTER_MARKER = "# --- Register mTLS certificate"
PROVISION_MARKER = "# --- Networked face: provision the microVM runtime on the target"
REFUSAL_MARKER = "no guest bundle door"
HARDEN_MARKER = "# --- Harden executor credentials"
MIGRATION_MARKER = "# --- Migration: retire the sandboxd units"


def _source() -> str:
    return INSTALLER.read_text(encoding="utf-8")


def test_guest_bundle_refusal_precedes_registration():
    """The inverted #363 discipline: the door refusal is a hard requirement of
    the default runtime, so it fires before any identity lands and before the
    enrollment token can be spent. A refused install consumes nothing."""
    src = _source()
    provision = src.index(PROVISION_MARKER)
    refusal = src.index(REFUSAL_MARKER)
    reg = src.index(REGISTER_MARKER)
    assert provision < reg, "guest-bundle provisioning must precede the register section"
    assert refusal < reg, "the door refusal must precede registration — a refused install spends no token"


def test_harden_follows_registration_and_precedes_the_migration():
    """#370's order survives the sweep: hardening runs after registration (the
    certs exist when it runs) and before the migration block, which is the
    last systemd-touching step that could leave root-owned state."""
    src = _source()
    harden = src.index(HARDEN_MARKER)
    assert harden > src.index(REGISTER_MARKER), "harden must run after registration (#363 holds)"
    assert harden < src.index(MIGRATION_MARKER), "harden must precede the migration block (#370's shape)"
