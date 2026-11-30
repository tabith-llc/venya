# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#845 — an admin-mTLS-OFF run keeps the passphrase the next run needs.

``install-venya-core.sh`` rebuilt ``/etc/venya/venya-core.env`` with the admin CA passphrase declared
managed on every face (the unconditional ``CORE_ENV_KEYS_MANAGED`` line) while its one printf sat
inside the ``if [ "$ADMIN_MTLS_ENABLED" = "true" ]`` gate. The carrier skips managed names, so an off
run skipped the line as owned and wrote nothing in its place: managed-always plus gated-write is a
deletion. Measured at ``712eaeaa`` (report 478 §3-§4, and re-derivable both directions on a fixture:
the passphrase in the managed set is dropped, removed from it is carried): the off run printed ``Preserved 2 operator-added EnvironmentFile key(s)
… VENYA_ADMIN_CERT VENYA_ADMIN_KEY`` — the two pointers, *not* managed on that face, travelled; the
passphrase, which was, did not.

The next run at the shipped default then refused before anything moved (``venya_ca_key_precheck``:
"A admin CA key exists at … but this run has no passphrase for it."), and two of its three remedies
were dead: option 2 named ``/var/lib/venya/ca/ca-key-passphrases.env``, which no installer run writes
(a write predicate against ``CA_PRESERVED_FILE`` returns zero hits in ``install-venya-core.sh`` and
finds the writer in ``uninstall-venya-core.sh``) and which a successful install deletes; option 3
purges the CA and orphans every credential minted under it.

Two changes, each the smaller lever available at the code face:

1. ``VENYA_ADMIN_CA_KEY_PASSPHRASE`` joins the *conditional* managed line, beside the two pointers it
   is written with. The existing carrier block then preserves it the way it already preserves
   ``VENYA_ADMIN_CERT`` and ``VENYA_ADMIN_KEY`` — no second store, no new key, no new file.
2. The no-passphrase refusal prints the kept-CA remedy only when that file is there, so a remedy
   never names a path the run has not seen.

Harness: the #684/#841/#824 idiom — the REAL region lifted out of the shipped script between unique
anchors, its path rebased into a tmpdir, run under ``set -u``. No VM, no sudo, nothing outside
``tmp_path``. The live three-run sequence is a bed measurement, in the report.

**What this does not change.** The off posture stays shut. The gate that mints the admin credential,
writes the two pointers and puts the admin CA in the nginx client bundle is the same gate and no line
moved out of it; the passphrase is only ever *carried* on that face, never asserted.
``test_the_guard_refuses_a_one_sided_pair_and_accepts_a_complete_one`` in
``test_installer_core_env_admin_pair_841.py`` is the covering witness for the pair guard's strength and
is re-run at this leg's tip.
"""

import subprocess
from pathlib import Path

from tests.test_installer_admin_cert_env_684 import (
    ADMIN_CERT_LINE,
    ADMIN_KEY_LINE,
    ADMIN_PP,
    CARRY_HEADER,
    PAIR_NAMES,
    PASSPHRASE_KEYS,
    REPO_ROOT,
    ROOT_PP,
    _run,
    _source,
    _written,
)

INSTALLER = REPO_ROOT / "install-venya-core.sh"
ADMIN_PP_ENV = PASSPHRASE_KEYS[1]
#: The face a completed admin-mTLS run leaves, plus one operator key that is not the installer's.
ON_FACE = (
    f"{PASSPHRASE_KEYS[0]}=root-pp-845\n"
    f"{ADMIN_PP_ENV}=admin-pp-845\n"
    "VENYA_ADMIN_CERT=/etc/venya/admin/admin.crt\n"
    "VENYA_ADMIN_KEY=/etc/venya/admin/admin.key\n"
    "VENYA_SIEM_EXPORT_ENABLED=true\n"
)
#: Every name the carrier can hold on the ON face, for the no-stacking census.
ALL_NAMES = (*PASSPHRASE_KEYS, *PAIR_NAMES)


class TestTheOffRunKeepsThePassphrase:
    """The named road: flip the gate off and the admin CA passphrase is still in the file."""

    def test_an_off_run_carries_the_admin_passphrase(self, tmp_path):
        proc = _run(tmp_path, ON_FACE, admin_mtls="false")
        assert proc.returncode == 0, proc.stdout + proc.stderr
        written = _written(tmp_path)
        assert f"{ADMIN_PP_ENV}=admin-pp-845" in written, written
        assert written.count(f"{ADMIN_PP_ENV}=") == 1, f"stacked: {written}"

    def test_the_passphrase_travels_under_the_same_marker_as_the_pointers(self, tmp_path):
        """One mechanism, not two: #684's carried section, not a new store (#845 AC2's shape)."""
        proc = _run(tmp_path, ON_FACE, admin_mtls="false")
        assert proc.returncode == 0, proc.stdout + proc.stderr
        written = _written(tmp_path)
        head, carried = written.split(CARRY_HEADER, 1)
        assert CARRY_HEADER not in head and written.count(CARRY_HEADER) == 1, written
        for line in (f"{ADMIN_PP_ENV}=admin-pp-845", "VENYA_ADMIN_CERT=/etc/venya/admin/admin.crt"):
            assert line in carried, f"{line} is not in the carried section: {carried}"
        assert "operator-added EnvironmentFile key(s)" in proc.stdout, proc.stdout

    def test_the_root_passphrase_still_takes_this_runs_value(self, tmp_path):
        """The guard against a one-sided pair is unchanged in strength: the line this run DOES own is
        still rewritten from the mint, not carried from the incumbent, and it is the carried admin
        line that moves. Flipping the gate off must not turn an owned key into an unowned one."""
        _run(tmp_path, ON_FACE, admin_mtls="false")
        written = _written(tmp_path)
        assert f"{PASSPHRASE_KEYS[0]}={ROOT_PP}" in written, written
        assert "root-pp-845" not in written, written

    def test_an_off_run_writes_no_admin_pointer(self, tmp_path):
        """Paired negative (root §2): preserving a passphrase is not this run re-asserting a
        credential it never minted. The operator's own spellings survive; the installer's do not
        appear."""
        operator = "VENYA_ADMIN_CERT=/home/venya/my.crt\nVENYA_ADMIN_KEY=/home/venya/my.key\n"
        proc = _run(tmp_path, operator + f"{ADMIN_PP_ENV}=admin-pp-845\n", admin_mtls="false")
        assert proc.returncode == 0, proc.stdout + proc.stderr
        written = _written(tmp_path)
        for line in (ADMIN_CERT_LINE, ADMIN_KEY_LINE):
            assert line not in written, written
        assert "VENYA_ADMIN_CERT=/home/venya/my.crt" in written, written
        assert f"{ADMIN_PP_ENV}=admin-pp-845" in written, written

    def test_a_virgin_off_run_writes_no_admin_name_at_all(self, tmp_path):
        """AC6's unit face: nothing on disk, nothing to carry, so the off file is the one root line."""
        proc = _run(tmp_path, None, admin_mtls="false")
        assert proc.returncode == 0, proc.stdout + proc.stderr
        written = _written(tmp_path)
        assert ADMIN_PP_ENV not in written, written
        assert written.splitlines() == [f"{PASSPHRASE_KEYS[0]}={ROOT_PP}"], written

    def test_two_off_runs_carry_the_passphrase_once(self, tmp_path):
        """No stacking on the face the fix changed: the carried section is rebuilt from the incumbent
        every run and the marker line is excluded from the carried set, so a second off run leaves one
        passphrase line, not two — and systemd's last-write-wins has nothing stale to pick."""
        procs = _run(tmp_path, ON_FACE, admin_mtls="false", times=2)
        assert all(p.returncode == 0 for p in procs), [p.stdout + p.stderr for p in procs]
        written = _written(tmp_path)
        assert written.count(f"{ADMIN_PP_ENV}=") == 1, written
        assert written.count(CARRY_HEADER) == 1, written

    def test_the_on_face_is_unchanged_by_the_fix(self, tmp_path):
        """The other half of the census: an on run still owns the four names, one line each, and the
        incumbent's copies are replaced rather than ranked behind them. The one operator key in the
        fixture is still carried — the fix moved no name out of the owned set on this face."""
        proc = _run(tmp_path, ON_FACE, admin_mtls="true")
        assert proc.returncode == 0, proc.stdout + proc.stderr
        written = _written(tmp_path)
        for name in ALL_NAMES:
            assert written.count(f"{name}=") == 1, f"{name} stacked or dropped: {written}"
        assert "admin-pp-845" not in written and "root-pp-845" not in written, written
        _, carried = written.split(CARRY_HEADER, 1)
        for name in ALL_NAMES:
            assert name not in carried, f"{name} came back in the carried section: {carried}"
        assert "VENYA_SIEM_EXPORT_ENABLED=true" in carried, written
        assert "operator-added" in proc.stdout, proc.stdout

    def test_the_off_then_on_round_trip_leaves_one_line_per_name(self, tmp_path):
        """The customer statement at the carrier: off and back on leaves this run's mint, not a
        carried copy that systemd's last-write-wins would rank above it."""
        _run(tmp_path, ON_FACE, admin_mtls="false")
        proc = _run(tmp_path, None, admin_mtls="true")
        assert proc.returncode == 0, proc.stdout + proc.stderr
        written = _written(tmp_path)
        for name in ALL_NAMES:
            assert written.count(f"{name}=") == 1, f"{name}: {written}"
        assert f"{ADMIN_PP_ENV}={ADMIN_PP}" in written, written
        assert "admin-pp-845" not in written, written


class TestTheManagedDeclarationFollowsTheWrite:
    """What an executed fragment cannot show: the ownership rule the fix rests on."""

    def test_the_admin_plane_is_managed_together_with_the_names_it_writes(self):
        src = _source()
        plain = [ln for ln in src.splitlines() if ln.startswith("CORE_ENV_KEYS_MANAGED=")]
        assert len(plain) == 1, plain
        assert PASSPHRASE_KEYS[0] in plain[0], f"the root passphrase left the managed list: {plain[0]}"
        for name in (*PAIR_NAMES, ADMIN_PP_ENV):
            assert name not in plain[0], f"{name} is unconditional — the off face would delete it: {plain[0]}"
        conditional = [
            ln.strip()
            for ln in src.splitlines()
            if ln.strip().startswith('CORE_ENV_KEYS_MANAGED="$CORE_ENV_KEYS_MANAGED ')
        ]
        assert len(conditional) == 1, conditional
        for name in (*PAIR_NAMES, ADMIN_PP_ENV):
            assert name in conditional[0], f"{name} not declared on the face that writes it: {conditional[0]}"

    def test_the_managed_names_are_the_written_names(self):
        """The invariant in one line: a name is declared on the admin face exactly where a printf
        writes it on that same face. Read both lists off the shipped script, so a fifth name added
        to one side and not the other reddens."""
        src = _source()
        conditional = next(
            ln.strip()
            for ln in src.splitlines()
            if ln.strip().startswith('CORE_ENV_KEYS_MANAGED="$CORE_ENV_KEYS_MANAGED ')
        )
        declared = conditional.split('"$CORE_ENV_KEYS_MANAGED ', 1)[1].strip().rstrip('"').split()
        assert declared, conditional
        for name in declared:
            assert f"printf '{name}=" in src, f"{name} is declared owned but never written"


class TestTheRemedyNamesOnlyPathsThatExist:
    """AC5: a remedy pointing at a file the run has not seen is a dead end, not a way forward."""

    REMEDY_START = "venya_ca_remedy_lines() {"

    def _lift(self) -> str:
        src = _source()
        assert src.count(self.REMEDY_START) == 1, "the remedy function anchor is not unique"
        i = src.index(self.REMEDY_START)
        return src[i : src.index("\n}\n", i) + len("\n}\n")]

    def _run_remedy(self, tmp_path: Path, *, present: bool):
        kept = tmp_path / "ca-key-passphrases.env"
        if present:
            kept.write_text(f"{ADMIN_PP_ENV}=kept\n", encoding="utf-8")
        script = tmp_path / "remedy.sh"
        script.write_text(
            "set -uo pipefail\n"
            'error() { echo "[ERROR] $*"; }\n'
            f'CA_PRESERVED_FILE="{kept}"\n' + self._lift() + "\nvenya_ca_remedy_lines VENYA_ADMIN_CA_PASSPHRASE\n",
            encoding="utf-8",
        )
        proc = subprocess.run(
            ["/bin/bash", str(script)],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
            env={"PATH": "/usr/bin:/bin"},
        )
        return proc, kept

    def test_a_missing_kept_file_is_not_offered(self, tmp_path):
        """The face report 478 measured: the file absent, and the text says so by not naming it."""
        proc, kept = self._run_remedy(tmp_path, present=False)
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert str(kept) not in proc.stdout, f"the refusal names a path that is not there: {proc.stdout}"
        assert "Two ways forward:" in proc.stdout, proc.stdout
        assert "re-run with VENYA_ADMIN_CA_PASSPHRASE set to the passphrase you kept" in proc.stdout, proc.stdout
        assert "VENYA_PURGE_CA=yes" in proc.stdout, proc.stdout

    def test_a_kept_file_that_exists_is_offered(self, tmp_path):
        """The paired negative — the instrument can fire. Same lifted text, one file planted."""
        proc, kept = self._run_remedy(tmp_path, present=True)
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert "Three ways forward:" in proc.stdout, proc.stdout
        assert str(kept) in proc.stdout, proc.stdout
        assert "core uninstaller writes it beside a CA it keeps" in proc.stdout, proc.stdout

    def test_no_refusal_line_names_the_kept_file_outside_the_existence_check(self):
        """A shape pin: the kept-CA path may appear only inside a ``[ -f ]`` branch, or a later
        sentence can reintroduce the dead remedy while both executed cells above stay green."""
        src = _source()
        precheck = src[src.index("venya_ca_key_precheck() {") :]
        precheck = precheck[: precheck.index("\nCA_KEY_PRECHECK=")]
        guarded = False
        for ln in precheck.splitlines():
            if '[ -f "$CA_PRESERVED_FILE" ]' in ln:
                guarded = True
            elif "$CA_PRESERVED_FILE" in ln:
                assert guarded, f"an unguarded reference to the kept file: {ln}"
            elif ln.strip() == "fi":
                guarded = False
        assert "venya_ca_remedy_lines" in precheck, "the precheck no longer calls the remedy helper"


def test_the_carrier_anchor_region_still_names_the_live_path():
    """Control for every lifted cell above: if the block ever stops touching ``/etc/venya``, the
    harness would be testing a copy of the intent rather than the shipped bytes."""
    from tests.test_installer_admin_cert_env_684 import _carrier_region

    region = _carrier_region()
    assert "$ENVF" in region and "CORE_ENV_KEYS_MANAGED" in region, "the carrier region lift went thin"
    assert ADMIN_PP_ENV in region, f"{ADMIN_PP_ENV} left the carrier block entirely"
