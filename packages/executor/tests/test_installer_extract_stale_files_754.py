# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of the repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Interlock: extraction names and removes stale files the incoming ref lacks (#754).

**The defect this exists to stop.** `venya_extract_tarball` only added or overwrote, so a
file the previous release shipped and the incoming ref dropped — the ticket's measured case,
an alembic version file the ref does not contain — survived an rc-0 load. Filename-based face
identification then answered FEATURE on a machine running DEV, and an operator who trusted that
answer wiped a healthy host. The cure is DETECTION: before extraction, name and remove the files
the incumbent tree carries that the ref does not, and PRINT what was removed.

**Harness idiom (the installer stub pattern, as test_installer_origin_pin_posture.py).** Exec the
REAL `venya_stale_is_protected` and `venya_extract_tarball` bodies from venya-common.sh against a
stubbed `chown` and stubbed info/warn/error, inside a tmpdir incumbent tree and a tmpdir tarball,
so the decision logic runs while the only writes land in the test's own tmpdir. No guest, no
package import — these are shell scripts, so the six-suite gate does not bind; this file plus
`bash -n` on the changed script is the gate (named in the leg report).

**The ref's file set is enumerated from the tarball under test**, never a hardcoded list, so the
fixture tarball IS the ref. The protection list (.venv, .local, .deploy-stamp, .env,
packages/*/target) is asserted to survive; key material is asserted protected-by-location by the
purge's scoping to INSTALL_DIR (the report names the /etc/venya, /var/lib/venya boundary).
"""

import re
import subprocess
import tarfile
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
COMMON = REPO_ROOT / "venya-common.sh"


def _fn(name: str) -> str:
    src = COMMON.read_text(encoding="utf-8")
    m = re.search(rf"{re.escape(name)}\(\) \{{.*?\n\}}", src, re.DOTALL)
    assert m, f"{name} not found in venya-common.sh"
    return m.group(0)


_CHOWN_STUB = "#!/bin/bash\nexit 0\n"


class _Harness:
    """Runs the real extract function against a stub chown and a tmpdir tree + tarball."""

    def __init__(self, tmp: str, ref_files: list[str], incumbent: dict[str, str]) -> None:
        self.tmp = Path(tmp)
        self.install = self.tmp / "opt" / "venya"
        self.stub = self.tmp / "stubbin"
        self.stub.mkdir(parents=True)

        # The ref tarball: one top-level component (matching --strip-components=1) holding
        # ref_files. This tarball IS the reference file set the purge enumerates.
        payload = self.tmp / "payload"
        (payload / "pkg").mkdir(parents=True)
        for rel in ref_files:
            p = payload / "pkg" / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("ref\n", encoding="utf-8")
        self.tarball = self.tmp / "venya-executor-install.tar.gz"
        with tarfile.open(self.tarball, "w:gz") as tf:
            tf.add(payload / "pkg", arcname="pkg")

        # The incumbent tree: exactly the files the previous release (and any runtime
        # artifact) left behind. Keys are INSTALL_DIR-relative paths.
        for rel, body in incumbent.items():
            p = self.install / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, encoding="utf-8")

        chown = self.stub / "chown"
        chown.write_text(_CHOWN_STUB, encoding="utf-8")
        chown.chmod(0o755)

    def run(self) -> subprocess.CompletedProcess:
        script = self.tmp / "run.sh"
        body = (
            "set -euo pipefail\n"
            'info()  { echo "[INFO] $*"; }\n'
            'warn()  { echo "[WARN] $*"; }\n'
            'error() { echo "[ERROR] $*"; }\n'
            + _fn("venya_stale_is_protected")
            + "\n"
            + _fn("venya_extract_tarball")
            + "\n"
            + f'INSTALL_DIR="{self.install}"\n'
            + f'TARBALL_FILE="{self.tarball}"\n'
            + "venya_extract_tarball\n"
            + 'echo "REACHED_END=1"\n'
        )
        script.write_text(body, encoding="utf-8")
        env = {"PATH": f"{self.stub}:/usr/bin:/bin:/usr/sbin:/sbin", "HOME": str(self.tmp)}
        return subprocess.run(
            ["/bin/bash", str(script)], capture_output=True, text=True, timeout=60, env=env, check=False
        )

    def out(self, r: subprocess.CompletedProcess) -> str:
        return r.stdout + r.stderr


# --- fixture 1: a stale file the ref lacks is removed, printed by name, rc 0 ---


def test_stale_file_removed_printed_and_rc0() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        h = _Harness(
            tmp,
            ref_files=["keep.py", "sub/keep2.py"],
            incumbent={
                "keep.py": "old\n",  # in ref — overwritten, never removed
                "stale_alembic_754.py": "x\n",  # NOT in ref — the ticket's measured case
                ".env": "SECRET=1\n",  # protected
                ".deploy-stamp": "t\n",  # protected
                ".venv/bin/python": "x\n",  # protected
                "packages/executor/target/release/libvenya_filter.so": "x\n",  # protected
            },
        )
        r = h.run()
        out = h.out(r)
        assert r.returncode == 0, out
        assert "REACHED_END=1" in r.stdout, out
        # the stale file is gone and its name is printed
        assert not (h.install / "stale_alembic_754.py").exists(), "stale file survived the purge"
        assert "stale_alembic_754.py" in r.stdout, f"removal was not printed by name: {out}"
        # every ref file is present after extraction
        assert (h.install / "keep.py").is_file(), out
        assert (h.install / "sub" / "keep2.py").is_file(), out
        # the tarball is removed only AFTER extraction (it is gone at the end)
        assert not h.tarball.exists(), "tarball not cleaned up"


# --- fixture 2: a clean tree (incumbent == ref) removes nothing and prints nothing ---


def test_clean_tree_removes_nothing() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        h = _Harness(tmp, ref_files=["keep.py", "sub/keep2.py"], incumbent={"keep.py": "old\n"})
        r = h.run()
        out = h.out(r)
        assert r.returncode == 0, out
        assert "Removed stale file" not in r.stdout, f"clean tree purged something: {out}"
        assert (h.install / "keep.py").is_file(), out
        assert (h.install / "sub" / "keep2.py").is_file(), out


# --- fixture 3: a protected path absent from the ref SURVIVES the purge ---


def test_protected_path_survives_purge() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        h = _Harness(
            tmp,
            ref_files=["keep.py"],
            incumbent={
                ".env": "OPERATOR=keep\n",  # #826-class operator env
                ".local/share/uv/python/x": "x\n",  # uv toolchain
                ".deploy-stamp": "t\n",  # freshness stamp
                ".venv/lib/x": "x\n",  # venv
                "packages/executor/target/release/x.so": "x\n",  # cargo cache
            },
        )
        r = h.run()
        out = h.out(r)
        assert r.returncode == 0, out
        for rel in (
            ".env",
            ".local/share/uv/python/x",
            ".deploy-stamp",
            ".venv/lib/x",
            "packages/executor/target/release/x.so",
        ):
            assert (h.install / rel).is_file(), f"protected path {rel} was purged: {out}"
        assert "Removed stale file" not in r.stdout, f"a protected path was named as removed: {out}"


# --- fixture 4 (paired negative): a file the ref CONTAINS is never treated as stale ---


def test_ref_file_is_never_treated_as_stale() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        # plant only_in_ref.py in BOTH the ref and the incumbent; it must survive and not print
        h = _Harness(tmp, ref_files=["only_in_ref.py"], incumbent={"only_in_ref.py": "old\n"})
        r = h.run()
        out = h.out(r)
        assert r.returncode == 0, out
        assert (h.install / "only_in_ref.py").is_file(), "a ref file was purged as stale"
        assert "only_in_ref.py" not in r.stdout, f"a ref file was named as removed: {out}"


# --- safety control (can-fire): an empty/unreadable ref set never purges the tree ---


def test_empty_ref_set_skips_purge_and_warns() -> None:
    """The purge must refuse to run on an empty reference set — otherwise a fault would
    delete the whole unprotected incumbent tree. A tarball with no files trips this guard."""
    with tempfile.TemporaryDirectory() as tmp:
        h = _Harness(tmp, ref_files=["keep.py"], incumbent={"keep.py": "old\n", "stale.py": "x\n"})
        # rebuild the tarball empty of files (directory only) to simulate the fault
        empty = h.tmp / "empty.tar.gz"
        with tarfile.open(empty, "w:gz") as tf:
            info = tarfile.TarInfo("pkg")
            info.type = tarfile.DIRTYPE
            tf.addfile(info)
        h.tarball = empty
        r = h.run()
        out = h.out(r)
        # the incumbent stale file SURVIVES because the purge refused on an empty ref set
        assert (h.install / "stale.py").exists(), "purge ran on an empty reference set — dangerous"
        assert "listed no files" in r.stdout, f"empty-ref guard did not warn: {out}"
