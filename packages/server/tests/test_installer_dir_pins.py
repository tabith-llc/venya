# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Source-pin tripwire for ticket installer-umask077-mkdir-parents-block-traversal (#358).

The entry `umask 077` (#317 batch) makes root `mkdir -p` create parent chains
0700 root:root; later `sudo -u venya` children cannot traverse them. Physically
proven 2026-10-02: a fresh core install aborted at the Python-3.14 step
(/opt/venya 0700 root, uv os error 13). Truth table per the rule: the pin must
be present AND the bare `mkdir -p` sink must be gone (the negative half — a
re-introduced bare mkdir fails this test even if a pin is kept elsewhere).
"""

from pathlib import Path

_ROOT = Path(__file__).resolve().parents[3]


def _script(name: str) -> str:
    return (_ROOT / name).read_text()


class TestInstallerDirPins:
    def test_python314_uv_tree_pinned(self):
        """venya_install_python314: pinned chain, no bare mkdir -p sink."""
        common = _script("venya-common.sh")
        assert (
            'install -d -m 0750 -g venya "$INSTALL_DIR" "$INSTALL_DIR/.local"'
            ' "$INSTALL_DIR/.local/share" "$INSTALL_DIR/.local/share/uv"' in common
        )
        assert 'install -d -m 0770 -o venya -g venya "$INSTALL_DIR/.local/share/uv/python"' in common
        assert 'mkdir -p "$INSTALL_DIR/.local/share/uv/python"' not in common

    def test_admin_ca_block_pinned(self):
        """Core admin-CA/cert dirs: traversed parents pinned, bare mkdir gone."""
        core = _script("install-venya-core.sh")
        assert 'mkdir -p "$ADMIN_CA_DIR"' not in core
        assert 'mkdir -p "$ADMIN_CERT_DIR"' not in core
        assert (
            "install -d -m 0750 -g venya /var/lib/venya\n" in core
            and "install -d -m 0700 -g venya /var/lib/venya/ca" in core
        )  # ca-dir-group-readable-mid-run-on-aborted-reinstall: split pin — the
        # parent stays 0750 for traversal, the CA leaf is tight AT CREATION; the
        # paired negative below rejects the old combined group-readable form.
        assert "install -d -m 0750 -g venya /var/lib/venya /var/lib/venya/ca" not in core
        assert 'install -d -m 0700 -o venya -g venya "$ADMIN_CA_DIR"' in core  # #606: was 0770
        assert "install -d -m 0750 -g venya /etc/venya" in core
        assert 'install -d -m 0700 -o venya -g venya "$ADMIN_CERT_DIR"' in core  # #610: was 0770

    def test_venya_home_parents_pinned_and_sbx_leaf_retired(self):
        """#358 class, inverted by the sweep (leg 5376): the venya home parents
        stay pinned for the uv tree (venya-common.sh installs uv at
        /home/venya/.local/bin/uv, and its own note names the 0700-root:root
        trap). The sbx state leaf retired with the docker-sbx removal — and
        stays retired: the paired negative is the leaf's install line, which
        may not return."""
        executor = _script("install-venya-executor.sh")
        assert "mkdir -p /home/venya/.local/share/sandboxes" not in executor
        assert "install -d -m 0750 -g venya /home/venya/.local /home/venya/.local/share" in executor
        assert (
            "install -d -m 0770 -o venya -g venya /home/venya/.local/share/sandboxes" not in executor
        ), "the retired sbx state leaf returned to the installer"

    def test_executor_daemon_dir_pin_unconditional(self):
        """#380: the /var/lib/venya/executor pin lives OUTSIDE the CA/token guard."""
        src = _script("install-venya-executor.sh")
        pin = "install -d -m 0750 -o venya -g venya /var/lib/venya/executor"
        guard = 'if [ -n "${VENYA_EXECUTOR_ENROLLMENT_TOKEN:-}" ] && [ "$CA_INSTALLED" != true ]; then'
        assert src.count(pin) == 1  # single source of truth
        guard_at = src.index(guard)
        guard_end = guard_at + src[guard_at:].index("\nfi")
        assert pin not in src[guard_at:guard_end]  # negative half: not re-nestable
        assert src.index(pin) < guard_at  # positive: unconditional, precedes guard

    def test_executor_kvm_group_assert_unconditional(self):
        """#384: the kvm group re-assert is idempotent and unconditional —
        inverted by the sweep (leg 5376): the fresh-sbx guard this cell used to
        keep the assert OUTSIDE no longer exists, and the discipline that
        survives is the unconditional shape itself: one source of truth, the
        full idempotent line, after the user exists, and nested in nothing."""
        src = _script("install-venya-executor.sh")
        pin = "usermod -aG kvm venya"
        assert src.count(pin) == 1  # single source of truth
        assert src.count("getent group kvm >/dev/null && usermod -aG kvm venya 2>/dev/null || true") == 1
        assert src.index(pin) > src.index("venya_create_user")  # positive: runs after the user exists
        assert "if ! command -v sbx" not in src, "the retired sbx guard returned — re-derive this cell"
