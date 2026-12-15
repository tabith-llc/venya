# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#747 — the Docker-auth refusal names its stage; the gate does not move.

The gate's refusals exit 1 AFTER the payload (:305 ``venya_extract_tarball``)
and the config (:773 ``Executor config written``) are on the new face and
BEFORE every unit step, so an aborted run leaves the on-disk face newer than
the running one — and the error lines said none of it. The position is
deliberate and partly guarded (#363/#370, pinned by
``test_installer_docker_gate_order.py``): **the fix is the message, not the
move.** Moving the gate reddens the order family and re-opens those rulings.

The bands that were pinned by NOTHING before this file: payload-extract < gate,
config-write < gate, gate < executor-unit-install. The position cells below
read the SAME anchors the order family uses (imported from it, so the two
cannot drift) plus the three band markers named above.

Cells: the two refusal blocks must each name the stage, the already-written
state, the skipped unit steps, the restart hazard and the re-run instruction
(the ticket's AC1, string-asserted); a planted removal of the disclosure lines
must redden the predicate; the skip arm keeps its #701 fall-through contract
untouched (AC2's second half); the healthy path's position is unchanged.
"""

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
INSTALLER = REPO_ROOT / "install-venya-executor.sh"

# The order family's own anchors, imported so the two families cannot drift.
from .test_installer_docker_gate_order import (
    DOCKER_ABORT_MARKER,
    REGISTER_MARKER,
)

# The three band markers that no cell pinned before #747.
PAYLOAD_MARKER = "venya_extract_tarball"
CONFIG_MARKER = 'info "Executor config written to /etc/venya/executor.toml"'
UNIT_INSTALL_MARKER = "# --- Install systemd service and mount unit (executor-specific) ---"

LOGIN_FAIL_ANCHOR = 'error "sbx login failed'

#: What a refusal must say, as single-line substrings of the shipped text.
DISCLOSURE_PHRASES = [
    "stopped at the Docker-auth gate",
    "the payload ($INSTALL_DIR) and the",
    "are already on the new face",
    "the sandboxd unit/drop-in and the executor unit were not refreshed",
    "systemctl restart venya-executor",
    "Re-run this installer with valid credentials",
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
    """#747 — the refusal discloses its stage; the ordering stays put."""

    def test_login_failed_refusal_names_its_stage_and_repair(self):
        block = _refusal_block(LOGIN_FAIL_ANCHOR)
        missing = _missing(block)
        assert not missing, f"login-failed refusal does not disclose: {missing}"

    def test_no_creds_refusal_names_its_stage_and_repair(self):
        block = _refusal_block(DOCKER_ABORT_MARKER)
        missing = _missing(block)
        assert not missing, f"no-credentials refusal does not disclose: {missing}"

    def test_planted_removal_reddens_the_predicate(self):
        """The predicate must be able to fail: strip the disclosure lines from
        the shipped no-creds block (the pre-#747 shape) and every phrase must
        come back missing."""
        block = _refusal_block(DOCKER_ABORT_MARKER)
        planted = "\n".join(ln for ln in block.splitlines() if not any(p in ln for p in DISCLOSURE_PHRASES))
        assert (
            _missing(planted) == DISCLOSURE_PHRASES
        ), "the planted shape still discloses something — the differential is vacuous"

    def test_position_pins_the_three_unpinned_bands(self):
        """payload-extract < gate, config-write < gate, gate < executor-unit
        install — the bands the order family never covered. The gate anchor is
        the order family's own marker, imported above."""
        src = _source()
        payload = src.index(PAYLOAD_MARKER)
        config = src.index(CONFIG_MARKER)
        gate = src.index(DOCKER_ABORT_MARKER)
        unit_install = src.index(UNIT_INSTALL_MARKER)
        assert payload < gate, "the payload replacement must stay before the Docker-auth gate"
        assert config < gate, "the config write must stay before the Docker-auth gate"
        assert gate < unit_install, (
            "the gate must stay before the executor unit install — moving it is "
            "the #363/#370 re-opening this ticket's settle ruled out"
        )
        # Sanity: the imported anchors resolve in this tree (the order family
        # runs its own cells on the same strings).
        assert REGISTER_MARKER in src

    def test_skip_arm_keeps_its_fall_through_contract(self):
        """AC2's second half: the ``VENYA_SKIP_DOCKER_LOGIN=yes`` arm still
        takes its own path — no exit, the disclosure text belongs to the
        refusals, and #701's flag is what the arm records."""
        src = _source()
        start = src.index('if [ "${VENYA_SKIP_DOCKER_LOGIN:-}" = "yes" ]; then')
        arm = src[start : src.index("elif sudo -H -u venya sbx ls", start)]
        assert "exit" not in arm, "the skip arm must fall through (#701's contract)"
        assert (
            "stopped at the Docker-auth gate" not in arm
        ), "the refusal disclosure does not belong in the opt-in degraded path"
        assert "DEGRADED_DOCKER_AUTH=1" in arm, "the skip arm no longer records #701's flag"
