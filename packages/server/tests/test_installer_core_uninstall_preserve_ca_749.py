# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Behavioral + static cells: the core uninstaller takes the anchor with the database (#749, #751).

install-venya-core.sh puts the estate trust material under /var/lib/venya/ca — the root CA
(ca.key/ca.crt) and the admin CA (admin-ca/admin-ca.key) — and the durable revocation record
beside it under /var/lib/venya/revocation. The core uninstaller once took that down with one
line, `rm -rf /opt/venya /etc/venya /var/lib/venya /var/log/venya`, with its only confirmation
inside the VENYA_SKIP_PROMPT test, whose non-TTY branch tells the operator to set that flag: the
documented scripted form reached the rm with no confirmation at all, and dropping one core's
service untrusted every host enrolled against its CA. So #749 made the CA a keep-by-default.

#751 composes over that, in the other direction. A kept anchor over a dropped database is exactly
the resurrection path: the database was the only store that knew which credentials were revoked,
and after the drop the anchor still verifies them. The supported route therefore no longer leaves
the two disagreeing — **the default run takes /var/lib/venya down with the database**, anchor,
durable record and all. Where an estate genuinely must keep its CA, the choice is spelled out as
`VENYA_PURGE_CA=no`, and that arm keeps the record WITH the anchor: preserving a CA while sweeping
the record beside it would re-create the hole with the paperwork done politely.

Three parts, restated for the shipped face: (a) keeping the CA needs its own explicit instruction,
named for what it keeps — `VENYA_PURGE_CA=no` — and it is not `VENYA_SKIP_PROMPT`; (b) the default
run removes the state directory whole, so the two stores can never disagree; (c) whichever way it
went, the run prints the paths it left so an operator can finish deliberately.

Harness: `_RootHarness` from the #396 module — the real script text with its absolute prefixes
rebased into a tmp fake root and every decision command stubbed. The CA and record files are
marker files in that tmp tree; no real path under /var/lib/venya is ever opened, listed, or read.

Truth table, both arms: default run -> /var/lib/venya gone, rc 0, removal announced, no [ERROR];
`VENYA_PURGE_CA=no` run -> `ca` and `revocation` present, everything else under the state dir gone,
rc 0, both kept paths printed. Paired negatives: the skip-prompt flag alone never keeps anything;
`VENYA_PURGE_CA=yes` is now the default rather than a destruction opt-in; a value that is not
exactly "no" does not keep; a leftover under the keep arm is named and fails the run; a preserved
CA that LOST its record fails the run; and the verify block reports the CA missing when the keep
branch is deliberately broken out of the script.
"""

import re
import tempfile
from pathlib import Path

import pytest

from tests.test_installer_core_uninstall_backup_residue_394 import _rm_targets
from tests.test_installer_server_uninstallers_verify_396 import _RootHarness

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPT = REPO_ROOT / "uninstall-venya-core.sh"

_CA_KEY = "var/lib/venya/ca/ca.key"
_ADMIN_CA_KEY = "var/lib/venya/ca/admin-ca/admin-ca.key"
_RECORD_FILE = "var/lib/venya/revocation/revocations.jsonl"


def _core(tmp: str) -> _RootHarness:
    h = _RootHarness(tmp, "uninstall-venya-core.sh")
    h.seed_installed_tree("core")
    return h


def _source() -> str:
    return SCRIPT.read_text(encoding="utf-8")


def _break_keep_guard(h: _RootHarness) -> None:
    """Deliberate break: turn the keep arm's sweep back into an unconditional removal of the
    whole state directory. The keep cells must redden against this text — a cell that passes
    both ways is not guarding anything."""
    text = h.script.read_text(encoding="utf-8")
    broken = re.sub(
        r"^ *find [^\n]*/var/lib/venya -mindepth 1 -maxdepth 1 ! -name ca[^\n]*$",
        f"    rm -rf {h.root}/var/lib/venya",
        text,
        count=1,
        flags=re.MULTILINE,
    )
    assert broken != text, "keep branch not found — the break did not happen"
    h.script.write_text(broken, encoding="utf-8")


# --- (b) the default takes the anchor and the record with the database ---


def test_scripted_uninstall_removes_the_anchor_with_the_database() -> None:
    """The face #751 changed: the documented scripted form (VENYA_SKIP_PROMPT=yes,
    nothing else set) no longer leaves a CA standing over the database it drops."""
    with tempfile.TemporaryDirectory() as tmp:
        h = _core(tmp)
        r = h.run()  # skip=yes, VENYA_PURGE_CA absent -> the default wipe
        assert r.returncode == 0, r.stdout + r.stderr
        assert "Venya Core uninstalled." in r.stdout
        assert "[ERROR]" not in r.stdout
        assert not (h.root / "var/lib/venya").exists(), "the default run left the anchor standing"
        assert not (h.root / _CA_KEY).exists()
        assert not (h.root / _RECORD_FILE).exists()
        assert not (h.root / "opt/venya").exists()
        assert not (h.root / "etc/venya").exists()
        assert not (h.root / "var/log/venya").exists()


def test_default_run_says_the_pair_went_together() -> None:
    """The claim is about a pairing, so the run states the pairing: anchor AND record,
    not "the CA went too" as an afterthought of some other choice."""
    with tempfile.TemporaryDirectory() as tmp:
        h = _core(tmp)
        r = h.run()
        assert "estate CA, the durable revocation record, and the service's own state" in r.stdout, r.stdout
        assert "#751" in r.stdout
        assert "Left in place" not in r.stdout


# --- (a) the explicit keep, and what it carries with it ---


def test_keep_arm_preserves_the_anchor_and_the_record_as_one_pair() -> None:
    """`VENYA_PURGE_CA=no` is the estate path, and it keeps the record beside the CA it
    guards — the half that #749 could not have known to ask for."""
    with tempfile.TemporaryDirectory() as tmp:
        h = _core(tmp)
        r = h.run(purge="no")
        assert r.returncode == 0, r.stdout + r.stderr
        assert "Venya Core uninstalled." in r.stdout
        assert (h.root / _CA_KEY).exists(), "root CA key removed while asked to keep it"
        assert (h.root / _ADMIN_CA_KEY).exists(), "admin CA key removed while asked to keep it"
        assert (h.root / _RECORD_FILE).exists(), "record swept while its anchor was kept (#751)"
        survivors = sorted(p.name for p in (h.root / "var/lib/venya").iterdir())
        assert survivors == ["ca", "revocation"], survivors


def test_keep_arm_still_removes_the_service_state_around_them() -> None:
    """Keeping a pair is not keeping the directory: the service's own state beside
    them goes, and the two survivors are the only survivors."""
    with tempfile.TemporaryDirectory() as tmp:
        h = _core(tmp)
        r = h.run(purge="no")
        assert r.returncode == 0, r.stdout + r.stderr
        assert not (h.root / "var/lib/venya/payload").exists()
        assert not (h.root / "var/lib/venya/stray-state").exists()
        assert not (h.root / "opt/venya").exists()
        assert not (h.root / "etc/venya").exists()
        assert not (h.root / "var/log/venya").exists()


def test_keep_arm_prints_both_paths() -> None:
    """§(c): the operator reads the paths it left, and reads the record among them —
    no file name from inside either directory is ever echoed."""
    with tempfile.TemporaryDirectory() as tmp:
        h = _core(tmp)
        r = h.run(purge="no")
        kept = [line for line in r.stdout.splitlines() if "Left in place:" in line]
        joined = "\n".join(kept)
        assert "/var/lib/venya/ca" in joined.replace(str(h.root), ""), joined
        assert "/var/lib/venya/revocation" in joined.replace(str(h.root), ""), joined
        assert "ca.key" not in r.stdout
        assert "revocations.jsonl" not in r.stdout


def test_shipped_bytes_name_the_default_wipe_and_the_keep_flag() -> None:
    """Static half of the same claim, at the face an operator reads: the script carries
    the inverted default and names the flag that keeps."""
    src = _source()
    assert 'PURGE_CA="yes"' in src, src
    assert 'if [ "${VENYA_PURGE_CA:-}" = "no" ]; then' in src, src
    assert 'echo "Left in place: /var/lib/venya/ca' in src, src
    assert "$RECORD_DIR" in src, "the report and the verifier both name the record path"


@pytest.mark.parametrize("value", ["", "YES", "Yes", "y", "1", "true", "keep"])
def test_only_the_exact_no_value_keeps(value: str) -> None:
    """Paired negative on the knob's own spelling, inverted with the default: anything
    that is not exactly "no" takes the state directory down, so a half-set variable
    cannot strand an anchor over a dropped database."""
    with tempfile.TemporaryDirectory() as tmp:
        h = _core(tmp)
        r = h.run(purge=value)
        assert r.returncode == 0, r.stdout + r.stderr
        assert not (h.root / _CA_KEY).exists(), f"VENYA_PURGE_CA={value!r} kept the CA"
        assert not (h.root / "var/lib/venya").exists()


def test_yes_still_works_as_the_explicit_form_of_the_default() -> None:
    """Nobody's automation breaks on the flip: the spellings that used to purge still
    purge, and the run says the same words about the pair."""
    with tempfile.TemporaryDirectory() as tmp:
        h = _core(tmp)
        r = h.run(purge="yes")
        assert r.returncode == 0, r.stdout + r.stderr
        assert not (h.root / "var/lib/venya").exists()
        assert "estate CA, the durable revocation record" in r.stdout, r.stdout


def test_keep_flag_does_not_skip_the_prompt() -> None:
    """The two knobs stay separate: VENYA_PURGE_CA=no on a TTY answered "n" removes
    nothing, so the keep flag cannot become a second way to skip the confirmation."""
    with tempfile.TemporaryDirectory() as tmp:
        h = _core(tmp)
        r = h.run(skip="", answer="n", purge="no")
        assert r.returncode == 0, r.stdout + r.stderr
        assert "Aborted." in r.stdout
        assert h.calls() == "", "a refusal must precede every removal call"
        assert (h.root / _CA_KEY).exists()
        assert (h.root / _RECORD_FILE).exists()
        assert (h.root / "opt/venya/payload").exists()


def test_keep_confirmed_interactively_preserves_the_pair() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        h = _core(tmp)
        r = h.run(answer="y", purge="no")
        assert r.returncode == 0, r.stdout + r.stderr
        assert (h.root / "var/lib/venya").exists()
        assert (h.root / _RECORD_FILE).exists()


def test_tty_prompt_names_the_keep_choice_before_the_answer() -> None:
    """The interactive operator reads the anchor decision before answering, which is
    the half the scripted form never printed."""
    with tempfile.TemporaryDirectory() as tmp:
        h = _core(tmp)
        r = h.run(skip="", answer="n")
        assert "VENYA_PURGE_CA" in r.stdout, r.stdout
        assert "/var/lib/venya" in r.stdout.replace(str(h.root), ""), r.stdout


# --- the existing gates stay armed ---


def test_skip_prompt_gate_and_read_are_untouched() -> None:
    """No weakening: the #399 non-TTY refusal and the interactive read are still
    in the shipped bytes."""
    src = _source()
    assert 'error "non-interactive session: set VENYA_SKIP_PROMPT=yes to confirm removal"' in src
    assert 'if [ "${VENYA_SKIP_PROMPT:-}" != "yes" ]; then' in src
    assert "read -r -p" in src


def test_no_rm_target_names_the_ca_path() -> None:
    """Static negative on the removal surface: the trust directory itself is never an
    rm target, and the state directory is removed whole only by the default arm."""
    targets = _rm_targets(_source())
    assert not [t for t in targets if "/var/lib/venya/ca" in t], targets
    assert not [t for t in targets if "/var/lib/venya/revocation" in t], targets
    purge_lines = [ln for ln in _source().splitlines() if ln.strip().startswith("rm -rf /var/lib/venya")]
    assert purge_lines == ["    rm -rf /var/lib/venya"], purge_lines


def test_survivor_under_the_keep_arm_fails_the_run() -> None:
    """The keep branch is verified, not assumed: an injected survivor that is neither
    of the two kept directories is named and the success claim is withheld."""
    with tempfile.TemporaryDirectory() as tmp:
        h = _core(tmp)
        r = h.run(rm_skip="stray-state", purge="no")
        assert r.returncode != 0, r.stdout
        assert "stray-state still present" in r.stdout, r.stdout
        assert "Venya Core uninstalled." not in r.stdout


def test_kept_anchor_that_lost_its_record_fails_the_run() -> None:
    """The paired negative for the new clause, run rather than described: on the keep
    arm the record is verified as a survivor too, and a swept record is an [ERROR]
    naming the path — a preserved anchor with no durable record is the #751 hazard
    left standing on the machine that just dropped its database."""
    with tempfile.TemporaryDirectory() as tmp:
        h = _core(tmp)
        # Break ONLY the sweep's record exclusion, leaving the CA exclusion intact. The
        # harness has already rebased the absolute prefix, so the edit is on the exclusion
        # clause and not on a literal path.
        text = h.script.read_text(encoding="utf-8")
        broken, hits = re.subn(r"! -name ca ! -name revocation", "! -name ca", text, count=1)
        assert hits == 1, "the sweep line did not carry the record exclusion to break"
        h.script.write_text(broken, encoding="utf-8")
        r = h.run(purge="no")
        assert r.returncode != 0, r.stdout
        assert "durable revocation record missing at" in r.stdout, r.stdout
        assert "Venya Core uninstalled." not in r.stdout


# --- deliberate break: proof that the guard is what makes the cells pass ---


def test_guard_removed_leaves_no_ca_and_the_verifier_says_so() -> None:
    """Rewind the keep arm to an unconditional rm. The CA goes (so the keep cells above
    have teeth) and the verify block reports it instead of claiming a clean uninstall."""
    with tempfile.TemporaryDirectory() as tmp:
        h = _core(tmp)
        _break_keep_guard(h)
        r = h.run(purge="no")
        assert not (h.root / _CA_KEY).exists(), "the break did not reach the CA"
        assert r.returncode != 0, r.stdout
        assert "estate CA missing at" in r.stdout, r.stdout
        assert "Venya Core uninstalled." not in r.stdout
