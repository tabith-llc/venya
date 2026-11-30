# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#824 — an in-place core re-run keeps the keys the operator put in the unit env file.

``install-venya-core.sh`` rebuilt ``/etc/venya/venya-core.env`` from its own two passphrases
through a delete-then-create, so every other line in that file went with it and nothing in
the run said so. Measured on the beta4 dogfood face (estate report 419 §2):
``VENYA_SIEM_EXPORT_ENABLED=true`` stood there from the 17:00 arm; the 18:30 in-place install
took it — and the five ``VENYA_SIEM*`` lines with it — and ``POST /api/v1/admin/export-pack``
then answered ``409 REFUSE_PACK_DISABLED`` while its own refusal text told the operator to
set the key the installer had just deleted.

The fix is the carrier rule ``install-venya-executor.sh`` already ships for its own
EnvironmentFile (#738 AC4), copied rather than reinvented: read the incumbent lines BEFORE
the delete, re-append the ones this script does not own AFTER the managed writes and BEFORE
the mode pin, and name what survived. A systemd ``EnvironmentFile`` is not a pydantic
namespace, so the carried set is every line this script does not own — comment included —
kept byte-for-byte rather than filtered to a prefix. A blank line is read (it is a line
systemd ignores) and not re-emitted; ``TestBlankLinesAreNotCarried`` pins that face.

What the run cannot read is a stop, not a rewrite: those two lines are the only things that
open the CA private keys, so a carrier this run cannot read line by line is left exactly as
found, with the file, the line and the keys named.

Harness: the #244/#738 idiom — lift the REAL region out of the shipped script between unique
anchors, rebase its path into a tmpdir, run it under ``set -u``. No VM, no sudo, no install,
nothing outside the tmpdir. Static pins cover what an executed fragment cannot: the read
precedes the delete, the append precedes the mode pin, and the summary section states the
count.
"""

import os
import re
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
INSTALLER = REPO_ROOT / "install-venya-core.sh"
EXECUTOR_INSTALLER = REPO_ROOT / "install-venya-executor.sh"
CLI_INSTALLER = REPO_ROOT / "install-venya-cli.sh"
UPGRADE_DOC = REPO_ROOT / "docs" / "UPGRADE.md"

CARRIER_START = "# --- Carry the operator's own keys across this rewrite"
#: A redirection to something that is not a fd copy and not /dev/null — the shape a written
#: carrier takes, and the thing the CLI installer does not have.
REDIRECT = re.compile(r"(?<![<>])>{1,2}\s*(?P<target>[\w$~./-]+)")
#: Only something path-shaped is a file write; `2> /dev/null` and `>&2` are not carriers.
PATHISH = re.compile(r"^([&\d]*[\w$~.-]*/|\$\{?[A-Za-z_])")
CARRIER_END = "chmod 0640 /etc/venya/venya-core.env"
LIVE_PATH = "/etc/venya/venya-core.env"
CARRY_HEADER = "# --- operator-added keys preserved across re-run (installer) ---"

#: The two lines this script writes itself. A carried copy of either would be a second value
#: for a key the run just set, so neither may survive the re-run.
MANAGED = ("VENYA_CA_KEY_PASSPHRASE", "VENYA_ADMIN_CA_KEY_PASSPHRASE")
INSTALLER_ROOT_PP = "installer-root-pp-824"
INSTALLER_ADMIN_PP = "installer-admin-pp-824"

#: The third line a run with admin mTLS ON writes, and the reason it is pinned by exact list here:
#: the installer mints the credential at this path in the same gate, so from leg 1912 it owns the key
#: and the key is declared managed (leg 1912's own cells prove the knob-off face writes no such line).
#: #841 added its mate: the CLI refuses either name alone, so an exact list that stopped at the cert
#: would now be a census of half a pair — both lines are pinned below, in order.
ADMIN_CERT_LINE = "VENYA_ADMIN_CERT=/etc/venya/admin/admin.crt"
ADMIN_KEY_LINE = "VENYA_ADMIN_KEY=/etc/venya/admin/admin.key"

#: An incumbent face: both managed lines stale, one operator comment, two operator keys, and
#: one non-VENYA_ name — the shape a systemd EnvironmentFile legitimately holds.
INCUMBENT = (
    f"{MANAGED[0]}=pp-the-operator-set-by-hand-years-ago\n"
    f"{MANAGED[1]}=stale-admin-pp\n"
    "# tuned by hand so the auditor can answer a pack request\n"
    "VENYA_SIEM_EXPORT_ENABLED=true\n"
    "export PYTHONHASHSEED=1\n"
    "VENYA_SIEM__FLUSH_SECONDS=3\n"
)

#: The same face plus the one shape ``INCUMBENT`` never held: an empty line and a
#: whitespace-only line. Both are dropped before the re-append, so this fixture is what
#: tells a reader the shipped prose has to say so.
INCUMBENT_BLANKS = (
    f"{MANAGED[0]}=pp-the-operator-set-by-hand-years-ago\n"
    "\n"
    "# tuned by hand so the auditor can answer a pack request\n"
    "   \n"
    "VENYA_SIEM_EXPORT_ENABLED=true\n"
    "VENYA_SIEM__FLUSH_SECONDS=3\n"
    "\n"
)


def _source() -> str:
    return INSTALLER.read_text(encoding="utf-8")


def _carrier_region() -> str:
    """The shipped carrier block, its path rebased into the tmpdir.

    Every swap must land: a silent rename in the script fails here rather than leaving a
    cell that quietly tests nothing against ``/etc/venya``. ``chown`` needs root and a cell
    does not run as root, so it is stubbed; ``chmod`` stays real, because the mode is the pin.
    """
    src = _source()
    assert src.count(CARRIER_START) == 1, f"carrier start anchor not unique: {CARRIER_START!r}"
    assert src.count(CARRIER_END) == 1, f"carrier end anchor not unique: {CARRIER_END!r}"
    i = src.index(CARRIER_START)
    assert CARRIER_END in src[i:], "the carrier block runs past its end anchor"
    region = src[i : src.index(CARRIER_END, i) + len(CARRIER_END)]
    assert region.count(LIVE_PATH) > 1, "the carrier block no longer names the live path it merges"
    out = region.replace(LIVE_PATH, '"$ENVF"').replace("chown root:venya", "true")
    assert "chmod 0640" in out, "the mode pin left the block"
    return out


_SCRIPT = (
    "set -uo pipefail\n"
    'info()  { echo "[INFO]  $*"; }\n'
    'warn()  { echo "[WARN]  $*"; }\n'
    'error() { echo "[ERROR] $*"; }\n'
    'ENVF="$1"\n'
    'ADMIN_MTLS_ENABLED="${2:-true}"\n'
    # The carrier block reads this name too since leg 1912 wrote the admin-credential pointer into
    # it; the shipped script defines it once (`ADMIN_CERT_DIR="/etc/venya/admin"`), and leg 1912's
    # cell pins that single definition, so this harness supplies the same value rather than let the
    # lifted region run under `set -u` with a name the real script always has.
    'ADMIN_CERT_DIR="/etc/venya/admin"\n'
    f'CA_KEY_PASSPHRASE="{INSTALLER_ROOT_PP}"\n'
    f'ADMIN_CA_PASSPHRASE="{INSTALLER_ADMIN_PP}"\n'
    "{REGION}\n"
    'echo "MODE=$(stat -c %a "$ENVF" 2>/dev/null)"\n'
    'echo "REACHED_END=1"\n'
).replace("{REGION}", _carrier_region())


def _run(tmp_path: Path, carrier: str | None, *, admin_mtls: str = "true", times: int = 1):
    """Re-run the shipped block `times` over `carrier`; None means no file at that path.

    The path argument is what a face is made of: a symlink, a directory and an unreadable
    file are all planted at the same name the block reads.
    """
    envf = tmp_path / "venya-core.env"
    if carrier is not None:
        envf.write_text(carrier, encoding="utf-8")
    script = tmp_path / "run.sh"
    script.write_text(_SCRIPT, encoding="utf-8")
    procs = []
    for _ in range(times):
        procs.append(
            subprocess.run(
                ["/bin/bash", str(script), str(envf), admin_mtls],
                cwd=str(tmp_path),
                env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)},
                capture_output=True,
                text=True,
                check=False,
                timeout=60,
            )
        )
    return procs[-1] if len(procs) == 1 else procs


def _run_at(tmp_path: Path, path: Path) -> subprocess.CompletedProcess:
    """The block against a path the caller already planted (link, directory, mode-000)."""
    script = tmp_path / "run.sh"
    script.write_text(_SCRIPT, encoding="utf-8")
    return subprocess.run(
        ["/bin/bash", str(script), str(path), "true"],
        cwd=str(tmp_path),
        env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)},
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )


class TestOperatorKeysSurvive:
    """AC1 — a key this installer does not own is still there after an in-place re-run."""

    def test_the_operator_keys_and_their_comment_survive(self, tmp_path):
        proc = _run(tmp_path, INCUMBENT)
        assert proc.returncode == 0, proc.stdout + proc.stderr
        written = (tmp_path / "venya-core.env").read_text(encoding="utf-8")
        assert "VENYA_SIEM_EXPORT_ENABLED=true" in written, written
        assert "VENYA_SIEM__FLUSH_SECONDS=3" in written, written
        # Not a pydantic namespace: a non-VENYA_ name and the operator's own comment about a
        # key are the operator's lines too, carried rather than filtered to a prefix.
        assert "export PYTHONHASHSEED=1" in written, written
        assert "# tuned by hand so the auditor can answer a pack request" in written, written

    def test_the_run_says_what_it_carried_and_names_each_key(self, tmp_path):
        """The estate's complaint was silence: the endpoint told the operator to set a key the
        installer had just deleted, and the install printed nothing about it."""
        proc = _run(tmp_path, INCUMBENT)
        preserved = [ln for ln in proc.stdout.splitlines() if "operator-added EnvironmentFile key(s)" in ln]
        assert len(preserved) == 1, proc.stdout
        assert "Preserved 2" in preserved[0], preserved[0]  # the two lines systemd can read
        for name in ("VENYA_SIEM_EXPORT_ENABLED", "VENYA_SIEM__FLUSH_SECONDS"):
            assert name in preserved[0], f"{name} is not named in the run's own line: {preserved[0]}"
        named = preserved[0].split(":", 1)[1].split()
        assert len(named) == 2, f"count and names disagree: {preserved[0]}"
        # The `export`-prefixed line is carried but NOT claimed here: systemd ignores that
        # spelling, so counting it would be a promise the unit does not keep.
        assert "PYTHONHASHSEED" not in preserved[0], preserved[0]

    def test_the_export_prefixed_line_is_carried_and_named_as_inert(self, tmp_path):
        """Guest-measured: a carrier holding ``export PYTHONHASHSEED=1`` delivered no value at
        all through systemd. The line is kept byte-for-byte — dropping it is the defect this
        block closes — and named as inert, rather than counted as a preserved key."""
        proc = _run(tmp_path, INCUMBENT)
        written = (tmp_path / "venya-core.env").read_text(encoding="utf-8")
        assert "export PYTHONHASHSEED=1" in written, written
        inert = [ln for ln in proc.stdout.splitlines() if "systemd does not read an export-prefixed" in ln]
        assert len(inert) == 1, proc.stdout
        assert "export PYTHONHASHSEED=1" in inert[0], inert[0]
        assert "NAME=value" in inert[0], "the notice does not name the spelling that works"

    def test_the_mode_pin_still_covers_every_carried_line(self, tmp_path):
        """The append lands before chown/chmod, so a carried line is inside the 0640 final
        state — the mode is the control on a file that holds CA passphrases."""
        proc = _run(tmp_path, INCUMBENT)
        assert "MODE=640" in proc.stdout, proc.stdout

    def test_a_second_and_third_re_run_carry_the_same_lines_once(self, tmp_path):
        """No stacking: the block's own header is excluded from the carried set, so three
        re-runs leave one header, one comment and one copy of each key — and the promise the
        second run prints is identical to the first."""
        first, second, third = _run(tmp_path, INCUMBENT, times=3)
        assert "REACHED_END=1" in third.stdout, third.stdout
        written = (tmp_path / "venya-core.env").read_text(encoding="utf-8")
        assert written.count(CARRY_HEADER) == 1, written
        assert written.count("VENYA_SIEM_EXPORT_ENABLED=true") == 1, written
        assert written.count("# tuned by hand") == 1, written
        head = lambda p: [ln for ln in p.stdout.splitlines() if "Preserved" in ln]
        assert head(first) == head(second) == head(third), (first.stdout, third.stdout)

    def test_fresh_install_claims_no_carrying(self, tmp_path):
        """No incumbent: nothing carried, so nothing claimed. A Preserved line here would be a
        count of nothing."""
        proc = _run(tmp_path, None)
        assert proc.returncode == 0, proc.stdout
        assert "operator-added" not in proc.stdout, proc.stdout
        written = (tmp_path / "venya-core.env").read_text(encoding="utf-8")
        assert CARRY_HEADER not in written, written
        assert written.splitlines() == [
            f"{MANAGED[0]}={INSTALLER_ROOT_PP}",
            f"{MANAGED[1]}={INSTALLER_ADMIN_PP}",
            ADMIN_CERT_LINE,
            ADMIN_KEY_LINE,
        ], written


class TestInstallerOwnedKeysStillMove:
    """Paired negatives: a preservation change must not freeze the file it is repairing."""

    def test_a_managed_key_takes_the_installers_value_not_the_incumbents(self, tmp_path):
        """The operator edited ``VENYA_CA_KEY_PASSPHRASE`` by hand; this run owns that line,
        so the run's value wins and the edited copy is gone. Which rule won, stated: the
        installer owns both passphrase keys, so an incumbent copy of either never comes back."""
        proc = _run(tmp_path, INCUMBENT)
        assert proc.returncode == 0, proc.stdout
        written = (tmp_path / "venya-core.env").read_text(encoding="utf-8")
        assert f"{MANAGED[0]}={INSTALLER_ROOT_PP}" in written, written
        assert "pp-the-operator-set-by-hand-years-ago" not in written, written
        assert f"{MANAGED[1]}={INSTALLER_ADMIN_PP}" in written, written
        assert "stale-admin-pp" not in written, written
        for name in MANAGED:
            assert written.count(f"{name}=") == 1, f"{name} twice — a carried copy came back: {written}"

    def test_the_admin_line_is_still_written_only_when_the_plane_is_on(self, tmp_path):
        """Paired negative on the branch: an off run mints no admin credential, so it writes no admin
        pointer and no admin passphrase of its own — and since #845 the incumbent passphrase line is
        CARRIED rather than dropped, which is the whole point: the next admin-mTLS run has to be able
        to open the CA key this run left on disk. The distinction is write-vs-carry, not present-vs-
        absent; a carried passphrase is the operator's line, and the pointers that name a credential
        this run did not mint still do not appear.
        """
        proc = _run(tmp_path, INCUMBENT, admin_mtls="false")
        assert proc.returncode == 0, proc.stdout
        written = (tmp_path / "venya-core.env").read_text(encoding="utf-8")
        assert "stale-admin-pp" in written, f"the off run deleted the passphrase again (#845): {written}"
        assert written.count(f"{MANAGED[1]}=") == 1, written
        assert ADMIN_CERT_LINE not in written and ADMIN_KEY_LINE not in written, written
        assert MANAGED[0] in written, written
        assert "VENYA_SIEM_EXPORT_ENABLED=true" in written, written

    def test_a_carrier_holding_only_managed_lines_claims_nothing(self, tmp_path):
        proc = _run(tmp_path, f"{MANAGED[0]}=old\n{MANAGED[1]}=old2\n")
        assert proc.returncode == 0, proc.stdout
        assert "operator-added" not in proc.stdout, proc.stdout
        written = (tmp_path / "venya-core.env").read_text(encoding="utf-8")
        assert "old" not in written, written


class TestUnreadableCarrierRefuses:
    """A carrier this run cannot read is left alone, and the refusal is a named thing."""

    def _assert_refusal(self, proc, out: str) -> None:
        assert proc.returncode == 1, out
        assert "REACHED_END=1" not in out, f"the run walked past the refusal: {out}"
        assert "REFUSED:" in out, out
        assert "To fix it:" in out, "the refusal names a remedy, not just an error"
        for name in MANAGED:
            assert name in out, f"the refusal does not name the key at stake {name}: {out}"

    def test_a_symlinked_carrier_refuses_and_neither_file_moves(self, tmp_path):
        """The #755 posture on the write side: a link at the carrier name is not a secret
        store, and replacing it would take the operator's target out from under the unit."""
        target = tmp_path / "elsewhere.env"
        target.write_text(INCUMBENT, encoding="utf-8")
        link = tmp_path / "venya-core.env"
        link.symlink_to(target)
        proc = _run_at(tmp_path, link)
        out = proc.stdout + proc.stderr
        self._assert_refusal(proc, out)
        assert "symlink" in out, out
        assert link.is_symlink(), "the refusal replaced the link"
        assert target.read_text(encoding="utf-8") == INCUMBENT, "the refusal rewrote the link's target"

    def test_a_directory_at_the_carrier_path_refuses(self, tmp_path):
        envf = tmp_path / "venya-core.env"
        envf.mkdir()
        proc = _run_at(tmp_path, envf)
        out = proc.stdout + proc.stderr
        self._assert_refusal(proc, out)
        assert envf.is_dir(), "the refusal removed the path it refused to read"
        assert list(envf.iterdir()) == [], "the refusal wrote inside the directory"

    def test_an_unreadable_carrier_refuses_rather_than_being_rewritten(self, tmp_path):
        """The predicate asks whether THIS run can read the file. A cell runs unprivileged, so
        mode 000 is that face; run as root the branch is unreachable and this cell returns
        rather than asserting a silence it never tested."""
        envf = tmp_path / "venya-core.env"
        envf.write_text(INCUMBENT, encoding="utf-8")
        envf.chmod(0o000)
        try:
            if os.geteuid() == 0 or os.access(envf, os.R_OK):
                return  # root: the mode face this refusal guards cannot be struck here
            proc = _run_at(tmp_path, envf)
            out = proc.stdout + proc.stderr
            self._assert_refusal(proc, out)
        finally:
            envf.chmod(0o600)
        assert envf.read_text(encoding="utf-8") == INCUMBENT, "the refusal rewrote the carrier it refused"

    def test_a_line_that_is_neither_assignment_nor_comment_refuses(self, tmp_path):
        """A pasted shell line means the file is not an EnvironmentFile any more. The run says
        so with the line number instead of re-emitting a shape nobody can name a key for."""
        incumbent = f"{MANAGED[0]}=pp\nthen restart the service\n{MANAGED[1]}=pp2\n"
        proc = _run(tmp_path, incumbent)
        out = proc.stdout + proc.stderr
        self._assert_refusal(proc, out)
        assert "line 2" in out, f"the refusal does not name the offending line: {out}"
        assert (tmp_path / "venya-core.env").read_text(encoding="utf-8") == incumbent, "the refusal rewrote the file"


class TestBlankLinesAreNotCarried:
    """F-1875-a — the carrier reads assignments and comments; a blank line is dropped.

    A systemd ``EnvironmentFile`` blank line carries no setting, so nothing is lost and the
    shipped behavior stays as written. What was wrong was the promise: two faces said a
    blank line was kept byte-for-byte. These cells pin the behavior and the wording together
    so neither can go quiet again.
    """

    def test_a_blank_line_in_the_incumbent_is_not_re_emitted(self, tmp_path):
        proc = _run(tmp_path, INCUMBENT_BLANKS)
        assert proc.returncode == 0, proc.stdout + proc.stderr
        written = (tmp_path / "venya-core.env").read_text(encoding="utf-8")
        assert all(ln.strip() for ln in written.splitlines()), f"a blank line came back: {written!r}"
        # What the block does carry is still carried byte-for-byte, and the blank lines
        # beside it did not disturb the count the run prints.
        assert "# tuned by hand so the auditor can answer a pack request" in written, written
        assert "VENYA_SIEM_EXPORT_ENABLED=true" in written, written
        assert "VENYA_SIEM__FLUSH_SECONDS=3" in written, written
        preserved = [ln for ln in proc.stdout.splitlines() if "operator-added EnvironmentFile key(s)" in ln]
        assert len(preserved) == 1, proc.stdout
        assert "Preserved 2" in preserved[0], preserved[0]
        assert written.count(CARRY_HEADER) == 1, written

    def test_a_carrier_of_only_blank_lines_carries_nothing_and_claims_nothing(self, tmp_path):
        """The negative half: blanks are not a carried set, so an all-blank incumbent is a
        fresh-install shape — rc 0, no claim, and no blank line left in the file."""
        proc = _run(tmp_path, "\n   \n\n")
        out = proc.stdout + proc.stderr
        assert proc.returncode == 0, out
        assert "REACHED_END=1" in proc.stdout, "the run refused a carrier it can read line by line"
        assert "operator-added" not in proc.stdout, proc.stdout
        written = (tmp_path / "venya-core.env").read_text(encoding="utf-8")
        assert written.splitlines() == [
            f"{MANAGED[0]}={INSTALLER_ROOT_PP}",
            f"{MANAGED[1]}={INSTALLER_ADMIN_PP}",
            ADMIN_CERT_LINE,
            ADMIN_KEY_LINE,
        ], written

    def test_the_shipped_faces_name_the_blank_line_the_way_the_code_does(self):
        """The wording pin, and the reason this cell exists: a claim on a page with no cell
        against it is the shape that produced the finding."""
        faces = {
            "install-venya-core.sh": _source(),
            "docs/UPGRADE.md": UPGRADE_DOC.read_text(encoding="utf-8"),
        }
        for name, text in faces.items():
            # Both faces wrap this sentence across lines and the script comments each one, so
            # the pin reads the sentence, not the line: strip the comment marks, then compare.
            flat = " ".join(text.replace("#", " ").split()).lower()
            for false_form in ("comment, blank or assignment", "blank line alike"):
                assert false_form not in flat, f"{name} still promises {false_form!r}"
            assert "blank lines are not re-emitted" in flat, f"{name} no longer states the rule: {name}"


class TestShapePins:
    """What an executed fragment cannot show: where the shipped script runs the merge."""

    def test_the_incumbent_read_precedes_the_delete(self):
        src = _source()
        assert src.index("CORE_ENV_KEYS_MANAGED=") < src.index(
            f"rm -f {LIVE_PATH}"
        ), "the read-back moved after the delete, so there is nothing left to carry"
        assert src.count(f"rm -f {LIVE_PATH}") == 1

    def test_the_carried_append_precedes_the_mode_pin(self):
        src = _source()
        assert src.index(CARRY_HEADER) < src.index(
            f"chmod 0640 {LIVE_PATH}"
        ), "a carried line now lands outside the 0640 pin — the mode is the control here"
        assert src.count(f"chown root:venya {LIVE_PATH}") == 1

    def test_the_admin_passphrase_is_declared_managed_only_where_it_is_written(self):
        """Ownership census, extended from the single-name declaration #684 shipped.

        One conditional line carries the whole admin set — passphrase and pair — because a name the
        run owns must be managed and a name it leaves to the carrier must not be. #845 moved
        ``VENYA_ADMIN_CA_KEY_PASSPHRASE`` onto that conditional line: it is written only inside the
        ``ADMIN_MTLS_ENABLED`` gate, so declaring it managed unconditionally made an off run skip it
        as owned and write nothing back, which is the deletion the ticket filed.
        """
        managed_line = [ln for ln in _source().splitlines() if ln.startswith("CORE_ENV_KEYS_MANAGED=")]
        assert len(managed_line) == 1, managed_line
        assert MANAGED[0] in managed_line[0], f"the root passphrase left the managed list: {managed_line[0]}"
        # #845: the admin passphrase is now owned on the face that writes it and carried on the face
        # that does not, so it must NOT sit in the unconditional list.
        assert MANAGED[1] not in managed_line[0], f"{MANAGED[1]} is still unconditional: {managed_line[0]}"
        conditional = [
            ln
            for ln in _source().splitlines()
            if ln.strip().startswith('CORE_ENV_KEYS_MANAGED="$CORE_ENV_KEYS_MANAGED ')
        ]
        assert len(conditional) == 1, conditional
        assert MANAGED[1] in conditional[0], conditional[0]
        # Paired negative: the tuning family this ticket is about must NOT be managed.
        assert "VENYA_SIEM" not in conditional[0], conditional[0]

    def test_the_summary_section_states_the_count(self):
        src = _source()
        summary = src[src.index("# --- Summary ---") :]
        assert summary, "the core installer lost its summary block"
        assert "$CORE_ENV_PRESERVED_COUNT" in summary, "the run's summary no longer states the count"
        assert summary.index('if [ "$CORE_ENV_PRESERVED_COUNT" -gt 0 ]') < summary.index(
            'echo "Next steps:"'
        ), "the kept-keys notice lands after the next steps, where a reader has stopped looking"

    def test_the_executor_carrier_keeps_its_own_block(self):
        """The rule was copied, not shared: #738's executor carrier is unchanged and each
        script owns its own managed list, so neither can rename the other's keys."""
        executor = EXECUTOR_INSTALLER.read_text(encoding="utf-8")
        assert 'MANAGED_ENV_KEYS="VENYA_EXECUTOR_KEY_PASSPHRASE"' in executor
        assert "CORE_ENV_KEYS_MANAGED" not in executor
        assert "MANAGED_ENV_KEYS" in _source(), "the core's own .env block is gone — a different carrier"


class TestTheSiblingQuestionWasReadNotAssumed:
    """Spec step 5: the CLI installer is checked for the same composition, and does not have it."""

    def test_the_cli_installer_writes_no_env_carrier(self):
        src = CLI_INSTALLER.read_text(encoding="utf-8")
        for needle in ("venya-cli.env", "/etc/venya", "EnvironmentFile"):
            assert needle not in src, f"install-venya-cli.sh now names a carrier: {needle}"
        assert "uv tool install" in src, "the CLI installer changed shape — re-read this cell"
        assert "venya setup <core-host>" in src, "the config file is written by venya setup, not here"

    def test_no_file_write_hides_in_the_cli_installer(self):
        """Guard for the reading above: a redirect to a real path is what a carrier is made
        of, so the search is for that shape rather than for a `>` character in prose."""
        src = CLI_INSTALLER.read_text(encoding="utf-8")
        writes = []
        for ln in src.splitlines():
            if ln.lstrip().startswith("#"):
                continue
            for m in REDIRECT.finditer(ln):
                target = m.group("target")
                if not PATHISH.match(target) or "/dev/null" in target:
                    continue
                writes.append(ln.strip())
                break
        assert writes == [], f"install-venya-cli.sh now writes a file — re-read the carrier question: {writes}"
