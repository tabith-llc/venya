# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#878 — the core unit carries its start limits, so a database outage self-heals.

The mirror of `packages/executor/tests/test_register_retry_storm_24.py::
test_executor_unit_declares_restart_pacing`, in the same shape and on the same object: the unit text
in this repository, which `install-venya-core.sh` copies to `/etc/systemd/system/` changing one token
(`VENYA_ENV_DIR`), so the repo file IS the installed face. The defect this cell guards is not the
posture — a core without its ledger must refuse to serve — it is the SHAPE of the stop: systemd's
shipped default (5 starts in 10 s) parks the unit in `failed` after `Start request repeated too
quickly`, and from there nothing comes back without someone with root typing `systemctl
reset-failed`.

Reads are section-aware on purpose: `StartLimitIntervalSec` is a `[Unit]` key, and the same words
under `[Service]` are ignored by systemd, so a check that only greps the text would pass on a unit
that still parks.
"""

import configparser
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
UNIT = REPO_ROOT / "systemd" / "venya-core.service"
INSTALLER = REPO_ROOT / "install-venya-core.sh"


def _sections(text: str) -> dict[str, dict[str, str]]:
    parser = configparser.ConfigParser(interpolation=None, strict=False, comment_prefixes=("#",))
    parser.read_string(text)
    return {section: dict(parser.items(section)) for section in parser.sections()}


def _start_pacing(text: str) -> dict[str, str | None]:
    """What the unit promises systemd: the cap, the spacing, and the restart policy."""
    parsed = _sections(text)
    return {
        "StartLimitIntervalSec": parsed.get("Unit", {}).get("startlimitintervalsec"),
        "Restart": parsed.get("Service", {}).get("restart"),
        "RestartSec": parsed.get("Service", {}).get("restartsec"),
    }


def test_core_unit_declares_restart_pacing():
    """The contract, asserted on the shipped text: no start-rate cap, a paced restart, and the
    loud retry policy kept. Any one of the three missing and this cell reddens."""
    pacing = _start_pacing(UNIT.read_text(encoding="utf-8"))
    assert pacing == {
        "StartLimitIntervalSec": "0",
        "Restart": "always",
        "RestartSec": "5s",
    }, pacing


def test_a_removed_start_limit_key_reddens_the_same_reader():
    """N paired negative: take the shipped text and delete the cap line. The reader must report it
    as absent — a check that reads an empty string as 'fine' would guard nothing."""
    kept = [
        line
        for line in UNIT.read_text(encoding="utf-8").splitlines(keepends=True)
        if not line.startswith("StartLimitIntervalSec")
    ]
    assert _start_pacing("".join(kept))["StartLimitIntervalSec"] is None


def test_the_key_under_the_wrong_section_is_not_a_pass():
    """N paired negative: systemd reads StartLimitIntervalSec from [Unit]. Move it under [Service]
    and the unit still parks, so this reader must refuse it rather than find the words anywhere."""
    body = UNIT.read_text(encoding="utf-8")
    without = body.replace("StartLimitIntervalSec=0\n", "")
    moved = without.replace("[Service]\n", "[Service]\nStartLimitIntervalSec=0\n", 1)
    assert _start_pacing(moved)["StartLimitIntervalSec"] is None


def test_a_cap_that_is_not_zero_is_not_this_contract():
    """N paired negative: the executor's 300/5 pins park on purpose (#24). Copying that number here
    would re-plant the stuck service this row exists to end, so a non-zero cap must not pass."""
    swapped = UNIT.read_text(encoding="utf-8").replace("StartLimitIntervalSec=0", "StartLimitIntervalSec=300")
    assert _start_pacing(swapped)["StartLimitIntervalSec"] != "0"


@pytest.mark.parametrize("token", ["StartLimitIntervalSec", "RestartSec"])
def test_the_installer_carries_the_keys_unchanged(token: str):
    """§2.3's repo-side half: the installer's only edit to this unit is one `sed` that substitutes
    VENYA_ENV_DIR, so new keys travel to `/etc/systemd/system/venya-core.service` byte-for-byte.
    If a future installer rewrites or drops the unit by other means, this cell stops claiming it."""
    script = INSTALLER.read_text(encoding="utf-8")
    sed_lines = [line for line in script.splitlines() if "venya-core.service" in line and "sed" in line]
    assert sed_lines, "no installer line writes venya-core.service — the read below cannot claim transport"
    for line in sed_lines:
        assert "VENYA_ENV_DIR" in line, line
        assert token not in line, f"the installer touches {token}: {line}"
