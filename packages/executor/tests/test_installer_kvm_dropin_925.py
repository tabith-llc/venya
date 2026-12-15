# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work will be available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""refs #925 — the executor installer's /dev/kvm drop-in block, run for real.

The block between its own markers in ``install-venya-executor.sh`` writes
``venya-executor.service.d/50-microvm-kvm.conf`` (an optional BindPaths, a
DeviceAllow, and the ``MemoryDenyWriteExecute=no`` the microVM face needs for
qemu — #5399) when the strategy resolved to microVM, and removes a stale
drop-in when it did not. This cell sources the block under bash with a fake
``SYSTEMD_DIR`` and a fake ``info``/``register_install_temp`` — the block's own
filesystem calls (mktemp, install, rm, rmdir) are the real ones, against a
tmp_path, so the measured artifact is the file the installer would leave on a
host. The house shape is ``tests/test_install_executor_summary_verdict_761.py``:
extract between unique markers, never a remembered line number.

Cells: microVM writes the measured allowance (positive); sbx writes nothing
(paired negative — the strict unit stays strict); a stale drop-in is removed
under sbx and only the installer's own file is touched; the default (variable
unset) resolves to microVM and writes; a re-run over an incumbent drop-in
re-pins the mode (#381 class).
"""

import os
import subprocess
from pathlib import Path

import pytest

# The unit-file parse, reused rather than re-written: it reads the
# ``Name=value`` lines of a ``[Service]`` section and skips comment lines, so a
# directive and a comment that happens to carry its text are not the same
# assertion (the substring form the first cut of this cell used could not tell
# them apart).
from tests.test_real_kvm_microvm_confinement_5399 import _service_directives

REPO_ROOT = Path(__file__).resolve().parents[3]
INSTALLER = REPO_ROOT / "install-venya-executor.sh"

DROPIN_START = "# --- #925: the microVM /dev/kvm allowance — drop-in, conditional on the strategy ---"
DROPIN_END = "# --- end #925 drop-in ---"

DROPIN_REL = "venya-executor.service.d/50-microvm-kvm.conf"

#: Stubs for the installer's own helpers; the block's file operations are real.
PRELUDE = 'info() { printf "INFO: %s\\n" "$*"; }\nregister_install_temp() { :; }\n'


def _block() -> str:
    lines = INSTALLER.read_text(encoding="utf-8").splitlines()
    starts = [i for i, ln in enumerate(lines) if ln.strip() == DROPIN_START]
    ends = [i for i, ln in enumerate(lines) if ln.strip() == DROPIN_END]
    assert len(starts) == 1, f"the start marker is not unique: {len(starts)} found"
    assert len(ends) == 1, f"the end marker is not unique: {len(ends)} found"
    return "\n".join(lines[starts[0] : ends[0] + 1]) + "\n"


def _run_block(tmp_path, strategy: str | None) -> subprocess.CompletedProcess[str]:
    """Source the block with SYSTEMD_DIR pointed at a fresh tmp dir."""
    systemd_dir = tmp_path / "etc-systemd"
    systemd_dir.mkdir(exist_ok=True)
    env = dict(os.environ)
    env["SYSTEMD_DIR"] = str(systemd_dir)
    if strategy is None:
        env.pop("VENYA_EXECUTOR_STRATEGY", None)
    else:
        env["VENYA_EXECUTOR_STRATEGY"] = strategy
    return subprocess.run(
        ["bash"],
        input=PRELUDE + _block(),
        capture_output=True,
        text=True,
        env=env,
        cwd=str(tmp_path),
        timeout=30,
        check=False,  # the cells assert the returncode; a raise would hide the output
    )


def _dropin(tmp_path) -> Path:
    return tmp_path / "etc-systemd" / DROPIN_REL


class TestMicrovmFace:
    def test_the_allowance_dropin_is_written(self, tmp_path):
        run = _run_block(tmp_path, "microvm")
        assert run.returncode == 0, run.stderr
        dropin = _dropin(tmp_path)
        assert dropin.is_file(), "the microVM face did not write the drop-in"
        text = dropin.read_text(encoding="utf-8")
        assert "BindPaths=-/dev/kvm" in text, "the bind must be the OPTIONAL form"
        assert "DeviceAllow=/dev/kvm rw" in text, "the device-cgroup half is missing"
        props = _service_directives(text)
        assert props.get("MemoryDenyWriteExecute") == "no", (
            "the microVM face must lift the base unit's W^X denial: qemu's "
            "startup needs one W+X mprotect and the seccomp-based denial "
            "turns it into EPERM before the console socket exists (#5399) — "
            "the drop-in's [Service] section resolved to "
            f"{props.get('MemoryDenyWriteExecute')!r}"
        )
        assert "[Service]" in text, "the drop-in must open a [Service] section"

    def test_the_dropin_mode_is_pinned_0600(self, tmp_path):
        run = _run_block(tmp_path, "microvm")
        assert run.returncode == 0, run.stderr
        mode = _dropin(tmp_path).stat().st_mode & 0o777
        assert mode == 0o600, f"the drop-in landed {oct(mode)}, expected 0o600"

    def test_the_unset_variable_resolves_to_microvm(self, tmp_path):
        """The default face: no VENYA_EXECUTOR_STRATEGY in the environment —
        the config default is microVM, and so is the installer's."""
        run = _run_block(tmp_path, None)
        assert run.returncode == 0, run.stderr
        assert _dropin(tmp_path).is_file(), "the default (unset) face did not write the drop-in"

    def test_a_rerun_over_an_incumbent_repins_the_mode(self, tmp_path):
        """#381 class: an incumbent 0644 drop-in (a prior hand or tool) must
        come back 0600 from the re-run — install from a regular file, measured
        to unlink+create rather than preserve."""
        systemd_dir = tmp_path / "etc-systemd"
        (systemd_dir / "venya-executor.service.d").mkdir(parents=True)
        incumbent = _dropin(tmp_path)
        incumbent.write_text("[Service]\nBindPaths=/dev/kvm\n", encoding="utf-8")
        incumbent.chmod(0o644)
        run = _run_block(tmp_path, "microvm")
        assert run.returncode == 0, run.stderr
        assert incumbent.stat().st_mode & 0o777 == 0o600, "the re-run kept the stale mode"
        assert "BindPaths=-/dev/kvm" in incumbent.read_text(encoding="utf-8"), "the re-run did not refresh the content"


class TestNonMicrovmFace:
    def test_no_dropin_is_written(self, tmp_path):
        """Paired negative: the sbx face (and any other strategy) must not
        carry the device grant — the strict unit stays strict."""
        run = _run_block(tmp_path, "sbx")
        assert run.returncode == 0, run.stderr
        assert not _dropin(tmp_path).exists(), "the sbx face wrote a KVM drop-in — isolation loosened"
        assert not (
            tmp_path / "etc-systemd" / "venya-executor.service.d"
        ).exists(), "the sbx face created the .d directory at all"

    def test_a_stale_dropin_is_removed_and_only_the_owners_file_touched(self, tmp_path):
        systemd_dir = tmp_path / "etc-systemd"
        (systemd_dir / "venya-executor.service.d").mkdir(parents=True)
        stale = _dropin(tmp_path)
        stale.write_text("[Service]\nBindPaths=-/dev/kvm\n", encoding="utf-8")
        other = systemd_dir / "venya-executor.service.d" / "10-operator.conf"
        other.write_text("[Service]\n# an operator's own drop-in\n", encoding="utf-8")
        run = _run_block(tmp_path, "sbx")
        assert run.returncode == 0, run.stderr
        assert not stale.exists(), "the stale KVM drop-in survived the non-microVM re-run"
        assert other.is_file(), "the block touched a drop-in it does not own"
        # the .d directory holds an operator file, so rmdir must have failed
        # softly and left it in place
        assert (systemd_dir / "venya-executor.service.d").is_dir()

    def test_the_empty_directory_is_reclaimed_when_only_the_stale_dropin_was_there(self, tmp_path):
        systemd_dir = tmp_path / "etc-systemd"
        (systemd_dir / "venya-executor.service.d").mkdir(parents=True)
        _dropin(tmp_path).write_text("[Service]\n", encoding="utf-8")
        run = _run_block(tmp_path, "sbx")
        assert run.returncode == 0, run.stderr
        assert not (systemd_dir / "venya-executor.service.d").exists(), "the empty .d directory was left behind"


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
