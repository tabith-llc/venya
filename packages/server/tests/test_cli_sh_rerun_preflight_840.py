# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Re-run preflight cells for install-venya-cli.sh (ticket #840).

Re-running the installer over an existing install used to abort mid-unpack:
an earlier `sudo venya ...` leaves root-owned files inside the per-user uv
tool venv, `uv tool install --force` deletes the old environment first, the
delete fails with os error 13, and the PREVIOUSLY WORKING CLI is left
unrunnable (report 473 §6 BUG-3b) — installer rc 2, no rollback note, no
diagnostic naming the offending files.

Behavioral cells execute the real preflight fragment extracted from the
script (house pattern: test_cli_sh_login_shell_verify_744.py) against a fake
tools dir. The unremovable condition is manufactured with mode 0555 on a
directory — the same unlink-gating permission check `rm`/uv hit — because the
test lane runs unprivileged and cannot chown to root; the predicate under
test reads -w/-x/-r of the invoking user, so both shapes drive the same
branch.

Truth table: positive = a fully removable existing venv proceeds in silence
(the refusal line must NOT appear — a clean re-run reads identical to the
pre-fix bytes); negative = a tree with an unremovable directory is refused
BEFORE any deletion, names the offending paths and the real remediation, and
leaves the install intact.
"""

import getpass
import grp
import os
import re
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPT = REPO_ROOT / "install-venya-cli.sh"

BEGIN = "# --- Preflight: an existing tool venv must be fully removable"
END = "# --- Download + verify"

PRELUDE = (
    "set -euo pipefail\n"
    'error() { echo "[ERROR] $*"; }\n'
    'info() { echo "[INFO] $*"; }\n'
    # `uv tool dir` only: the fragment never installs.
    'uv() { case "$*" in "tool dir") echo "$FAKE_TOOLS_DIR";; *) return 0;; esac; }\n'
)


def _src() -> str:
    return SCRIPT.read_text(encoding="utf-8")


def _fragment() -> str:
    src = _src()
    return src[src.index(BEGIN) : src.index(END)]


def _tools_dir(tmp_path: Path, cli_layout: bool = True) -> Path:
    tools = tmp_path / "tools"
    if cli_layout:
        for d in ("venya-cli/lib/python3.14/site-packages", "venya-cli/bin", "venya-mcp/bin"):
            (tools / d).mkdir(parents=True)
        (tools / "venya-cli/lib/python3.14/site-packages/mod.py").write_text("x\n", encoding="utf-8")
        (tools / "venya-cli/bin/venya").write_text("#!/bin/sh\necho fake\n", encoding="utf-8")
    return tools


def _run_preflight(tmp_path: Path, tools: Path, *, mcp: str = "yes") -> tuple[int, str]:
    """Execute the extracted preflight fragment as the installer runs it."""
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    script = tmp_path / "preflight_cell.sh"
    script.write_text(PRELUDE + _fragment(), encoding="utf-8")
    env = {
        "HOME": str(home),
        "PATH": "/usr/bin:/bin",
        "FAKE_TOOLS_DIR": str(tools),
        "VENYA_INSTALL_MCP": mcp,
    }
    proc = subprocess.run(["bash", str(script)], capture_output=True, text=True, env=env, timeout=60, check=False)
    return proc.returncode, proc.stdout + proc.stderr


@pytest.mark.skipif(os.geteuid() == 0, reason="root is not gated by DAC modes; the installer refuses root anyway")
def test_unremovable_tree_is_refused_before_anything_is_deleted(tmp_path: Path) -> None:
    """The #840 shape: a directory inside the venv this user cannot empty."""
    tools = _tools_dir(tmp_path)
    blocked = tools / "venya-cli" / "lib" / "python3.14"
    blocked.chmod(0o555)
    rc, out = _run_preflight(tmp_path, tools)
    assert rc != 0, out
    assert "Nothing was deleted" in out, out
    assert "UNTOUCHED" in out, out
    # names the offending path, and the remediation with the REAL paths
    assert str(blocked) in out, out
    assert f"chown -R {getpass.getuser()}:{grp.getgrgid(os.getgid()).gr_name} {tools / 'venya-cli'}" in out, out
    # the install is intact after the refusal: file still there, dir still there
    blocked.chmod(0o755)  # so tmp cleanup can proceed
    assert (tools / "venya-cli" / "lib" / "python3.14" / "site-packages" / "mod.py").exists()


@pytest.mark.skipif(os.geteuid() == 0, reason="mode-based refusal arm is not reachable as root")
def test_mcp_venv_is_gated_too_and_skips_cleanly_when_mcp_is_off(tmp_path: Path) -> None:
    """The mcp venv is force-replaced as well, so it must gate before either install."""
    tools = _tools_dir(tmp_path)
    blocked = tools / "venya-mcp" / "bin"
    blocked.chmod(0o555)
    rc, out = _run_preflight(tmp_path, tools)
    assert rc != 0, out
    assert "venya-mcp install" in out, out
    blocked.chmod(0o755)  # so tmp cleanup can proceed
    # negative half of the same condition: VENYA_INSTALL_MCP=no never force-replaces
    # the mcp venv, so it must not block a CLI-only re-run.
    rc, out = _run_preflight(tmp_path, tools, mcp="no")
    assert rc == 0, out
    assert "Preflight" not in out, out


def test_clean_existing_venv_proceeds_in_silence(tmp_path: Path) -> None:
    """The gate's negative arm: nothing removable-blocking, nothing printed."""
    tools = _tools_dir(tmp_path)
    rc, out = _run_preflight(tmp_path, tools)
    assert rc == 0, out
    assert out.strip() == "", out


def test_fresh_install_without_existing_dirs_proceeds(tmp_path: Path) -> None:
    """No existing venv at all: nothing to check, no refusal, no output."""
    tools = tmp_path / "tools"
    rc, out = _run_preflight(tmp_path, tools)
    assert rc == 0, out
    assert out.strip() == "", out


def test_preflight_runs_before_the_first_mutation() -> None:
    """Ordering is the whole fix: the gate must sit ahead of the download and
    of every `uv tool install --force` (the step that deletes the old env)."""
    src = _src()
    gate = src.index(BEGIN)
    assert gate < src.index("venya_download_tarball cli")
    for m in re.finditer(r"uv tool install --force", src):
        assert gate < m.start(), m.group(0)


def test_preflight_never_escalates() -> None:
    """Root §4/§7: the script prints the chown for the operator and never runs it."""
    block = _fragment()
    assert re.search(r"^\s*sudo\b", block, re.MULTILINE) is None
    # sudo may only appear in comments and in the printed remediation strings
    for line in block.splitlines():
        if "sudo" in line and not line.lstrip().startswith("#"):
            assert "error " in line, line
