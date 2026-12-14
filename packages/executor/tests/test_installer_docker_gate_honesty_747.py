# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#747 — the refusal names its stage (INVERTED onto the guest-bundle door, leg 5376).

The Docker-auth gate this file was filed against is retired by the docker-sbx
sweep. The #747 discipline SURVIVES the gate: an install that stops with the
payload and the config already on the new face must say so, name the remedy,
and never let a later `systemctl restart` switch the service onto code whose
unit steps never ran. The witness follows the mechanism — the mechanism is
now the guest-bundle door refusal, which fires at the same position the gate
occupied: AFTER the payload extract and the config write, BEFORE every unit
step.

Retired with the gate (AC7, named cell by cell):
  - ``test_login_failed_refusal_names_its_stage_and_repair`` — the sbx-login
    failure block is gone with the auth chain.
  - ``test_no_creds_refusal_names_its_stage_and_repair`` — the no-credentials
    block is gone; the disclosure discipline it held moves to
    ``test_door_refusal_names_its_stage_and_repair`` below.
  - ``test_skip_arm_keeps_its_fall_through_contract`` — the skip arm died with
    the knob; nothing between refusal and completion remains.

The air-gap face's refusals keep their 5370/5373 text exactly (AC3: the face
the dogfood rides is not regressed); this file's inverted cells pin the
networked door refusal, whose text this leg authored.
"""

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
INSTALLER = REPO_ROOT / "install-venya-executor.sh"

# The order family's own anchors, imported so the two families cannot drift.
from .test_installer_docker_gate_order import (
    REFUSAL_MARKER,
    REGISTER_MARKER,
)

#: The bands the refusal sits in, as markers.
PAYLOAD_MARKER = "venya_extract_tarball"
CONFIG_MARKER = 'info "Executor config written to /etc/venya/executor.toml"'
UNIT_INSTALL_MARKER = "# --- Install systemd service and mount unit (executor-specific) ---"

#: What the door refusal must say, as single-line substrings of the shipped text.
DISCLOSURE_PHRASES = [
    "refusing to complete an install whose guest cannot boot",
    "stopped at the guest-bundle door",
    "are already on the new face",
    "but no unit step ran",
    "systemctl restart venya-executor",
    "Re-run this installer with a door set",
]


def _source() -> str:
    return INSTALLER.read_text(encoding="utf-8")


def _refusal_block(start_anchor: str) -> str:
    """A refusal block: from its first error line through its ``exit 1``."""
    src = _source()
    start = src.index(start_anchor)
    end = src.index("exit 1", start) + len("exit 1")
    return src[start:end]


def _missing(block: str) -> list[str]:
    return [p for p in DISCLOSURE_PHRASES if p not in block]


class TestExecutorDockerGateHonesty747:
    """#747's discipline on the door refusal: it discloses its stage, and the
    bands stay where the old gate held them."""

    def test_door_refusal_names_its_stage_and_repair(self):
        block = _refusal_block(REFUSAL_MARKER)
        missing = _missing(block)
        assert not missing, f"door refusal does not disclose: {missing}"

    def test_planted_removal_reddens_the_predicate(self):
        """The predicate must be able to fail: strip the disclosure lines from
        the shipped door refusal (the pre-#747 shape) and every phrase must
        come back missing."""
        block = _refusal_block(REFUSAL_MARKER)
        planted = "\n".join(ln for ln in block.splitlines() if not any(p in ln for p in DISCLOSURE_PHRASES))
        assert (
            _missing(planted) == DISCLOSURE_PHRASES
        ), "the planted shape still discloses something — the differential is vacuous"

    def test_position_pins_the_bands(self):
        """payload-extract < config-write < door refusal < executor-unit
        install — the bands #747 settled for the gate, held for the refusal
        that took its position. Moving the refusal reddens this cell."""
        src = _source()
        payload = src.index(PAYLOAD_MARKER)
        config = src.index(CONFIG_MARKER)
        refusal = src.index(REFUSAL_MARKER)
        unit_install = src.index(UNIT_INSTALL_MARKER)
        assert payload < config, "the payload replacement must stay before the config write"
        assert config < refusal, "the config write must stay before the door refusal"
        assert refusal < unit_install, (
            "the refusal must stay before the executor unit install — the "
            "disclosure's whole point is that no unit step ran"
        )
        # Sanity: the imported anchors resolve in this tree (the order family
        # runs its own cells on the same strings).
        assert REGISTER_MARKER in src
