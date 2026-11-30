# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed in that file, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#843 — a refused key is found before the restart, and a verified install means a live service.

Two arms of the ask, both needing a real `server.config` import so they live here rather than with
the carrier cells in `packages/core/tests/test_installer_refused_siem_keys_843.py`:

**Arm 2, the probe.** `install-venya-core.sh` reads the emitted `EnvironmentFile` and constructs
`ServerConfig()` with it, BEFORE the restart the run performs. The shipped model is the referee:
`core.siem_stream.SiemStreamConfig` carries `extra="forbid"`, so the two spellings `iid 842` removed
are refused at load and the core dies on every start. At `b17185c8` the run printed the pydantic
text in the service log and printed `Installation verified successfully` anyway (report 486 §1, ask
2097 B1). The probe answers with one of three exit codes and only ONE of them stops the run:

    0  the emitted environment loads            → the run continues
    1  a named key is refused as unknown        → names, file, line, repair; exit 1
    2  the probe cannot decide                  → a warning, the run continues

2 is not collapsed into 1: an unreadable carrier, an unimportable model, or a value that fails a
non-`extra_forbidden` check is not proof that the operator wrote a forbidden name, and refusing a
good install on that reading is the second defect.

**Arm 3, the alive gate.** `venya_verify_install` claims success only after the unit it just
restarted has held an active state across a settle — and, where the caller names a door, after that
door answered 200 twice. One sample is not enough: `Restart=always` (`systemd/venya-core.service:44`)
lifts a unit that cannot load its own config briefly, and the estate measurement behind this ticket
was `NRestarts=5` then "Start request repeated too quickly" with the success line printed in
between. A caller that names no unit (`install-venya-executor.sh` at this tip) keeps the file-only
claim it has always made — that is `T12` in `test_installer_stale_process_587.py`, and cell A6 below
holds the same line for the new gate.

Harness: the #587 idiom — source the REAL library, run the REAL claim against shell stubs for
`systemctl`/`curl`/`journalctl`/`sleep`. No VM, no service, no install.
"""

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
COMMON = REPO_ROOT / "venya-common.sh"
CORE = REPO_ROOT / "install-venya-core.sh"
EXEC = REPO_ROOT / "install-venya-executor.sh"

_COMMON_SRC = COMMON.read_text(encoding="utf-8")
_CORE_SRC = CORE.read_text(encoding="utf-8")

#: The names `iid 842` removed. Spelled here, asserted against product code in a census cell.
REFUSED_CERT = "VENYA_SIEM__CLIENT_CERT_PATH"
REFUSED_KEY = "VENYA_SIEM__CLIENT_KEY_PATH"


def _func_name(src: str, suffix: str) -> str:
    for line in src.splitlines():
        if line.startswith("ven") and line.rstrip().endswith(f"{suffix}() {{"):
            return line.split("(")[0]
    raise AssertionError(f"no function matching {suffix!r} in venya-common.sh — the cell names are stale")


FN_CLAIM = _func_name(_COMMON_SRC, "_verify_install")
FN_ALIVE = _func_name(_COMMON_SRC, "_verify_alive")

# ---------------------------------------------------------------------------------------------
# Arm 2: the probe shipped inside install-venya-core.sh, extracted and run for real.
# ---------------------------------------------------------------------------------------------

PROBE_START = "<<'CORE_PROBE_PY'"
PROBE_END = "\nCORE_PROBE_PY\n"


def _probe_source() -> str:
    """The probe's own Python, lifted from the shipped script between unique markers."""
    assert _CORE_SRC.count(PROBE_START) == 1, "the probe's heredoc start marker is not unique"
    assert _CORE_SRC.count(PROBE_END) == 1, "the probe's heredoc end marker is not unique"
    body = _CORE_SRC[_CORE_SRC.index(PROBE_START) + len(PROBE_START) : _CORE_SRC.index(PROBE_END)]
    assert "ServerConfig()" in body, "the lifted region is not the config probe"
    assert "extra_forbidden" in body, "the lifted region no longer distinguishes the refused case"
    return body


PROBE_PY = _probe_source()


def _run_probe(tmp_path: Path, carrier_text: str | None, *, dot_env: str, mode: int = 0o640):
    """Run the shipped probe exactly the way the installer runs it: arg1 = carrier, env = dir."""
    carrier = tmp_path / "venya-core.env"
    if carrier_text is None:
        pass
    else:
        carrier.write_text(carrier_text, encoding="utf-8")
        carrier.chmod(mode)
    (tmp_path / ".env").write_text(dot_env, encoding="utf-8")
    script = tmp_path / "probe.py"
    script.write_text(PROBE_PY, encoding="utf-8")
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(tmp_path),
        "PYTHONPATH": os.environ.get("PYTHONPATH", ""),
        "VENYA_ENV_DIR": str(tmp_path),
    }
    proc = subprocess.run(
        [sys.executable, str(script), str(carrier)],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    return proc


#: A minimal environment the shipped model accepts: the pepper is required, the stream is off.
CLEAN_DOT_ENV = "VENYA_RECOVERY_CODE_PEPPER=pepper-843\n"


class TestTheProbeRunsAgainstTheShippedModel:
    """The three answers, each with the half that must NOT fire beside it."""

    def test_p1_an_empty_carrier_loads_and_says_zero(self, tmp_path):
        proc = _run_probe(tmp_path, "VENYA_CA_KEY_PASSPHRASE=pp\n", dot_env=CLEAN_DOT_ENV)
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert proc.stdout.strip() == "", proc.stdout

    def test_p2_the_removed_pair_is_named_as_refused(self, tmp_path):
        """The exact estate shape: the pair survives in a carrier, the model refuses it."""
        proc = _run_probe(
            tmp_path,
            f"VENYA_CA_KEY_PASSPHRASE=pp\n{REFUSED_CERT}=/etc/venya/siem/sender.pem\n"
            f"{REFUSED_KEY}=/etc/venya/siem/sender.key\n",
            dot_env=CLEAN_DOT_ENV,
        )
        assert proc.returncode == 1, proc.stdout + proc.stderr
        names = [ln.split()[1] for ln in proc.stdout.splitlines() if ln.startswith("REFUSED ")]
        assert sorted(names) == sorted([REFUSED_CERT, REFUSED_KEY]), proc.stdout

    def test_p2b_the_refusal_is_key_names_only_never_a_value(self, tmp_path):
        """A refused name can hold a secret; the machine-readable answer carries names alone."""
        secret_marker = "pp-that-must-not-travel"  # pragma: allowlist secret
        proc = _run_probe(
            tmp_path,
            f"VENYA_CA_KEY_PASSPHRASE={secret_marker}\n{REFUSED_CERT}=/etc/venya/siem/sender.pem\n",
            dot_env=CLEAN_DOT_ENV,
        )
        assert proc.returncode == 1, proc.stdout + proc.stderr
        assert secret_marker not in proc.stdout, proc.stdout
        assert "sender.pem" not in proc.stdout.replace(f"{REFUSED_CERT}=", ""), proc.stdout

    def test_p3_a_value_error_is_not_reported_as_a_refused_name(self, tmp_path):
        """The collapse this cell forbids: a bad *value* is not an unknown *name*, and refusing a
        good install because a probe over-read its own answer is the second defect."""
        proc = _run_probe(
            tmp_path,
            "VENYA_CA_KEY_PASSPHRASE=pp\nVENYA_PORT=not-a-number\n",  # pragma: allowlist secret
            dot_env=CLEAN_DOT_ENV,
        )
        assert proc.returncode == 2, proc.stdout + proc.stderr
        assert "REFUSED" not in proc.stdout, proc.stdout
        assert "UNDECIDABLE" in proc.stdout, proc.stdout

    def test_p4_an_unreadable_carrier_is_undecidable_not_a_refusal(self, tmp_path):
        proc = _run_probe(tmp_path, None, dot_env=CLEAN_DOT_ENV)
        assert proc.returncode == 2, proc.stdout + proc.stderr
        assert "carrier-unreadable" in proc.stdout, proc.stdout

    def test_p5_a_carrier_with_no_pair_still_loads_after_843(self, tmp_path):
        """Paired negative on the fix itself: the keys the installer *does* carry must not startle
        the probe, or every re-run of a healthy bed would stop at this line."""
        proc = _run_probe(
            tmp_path,
            "VENYA_CA_KEY_PASSPHRASE=pp\nVENYA_SIEM_EXPORT_ENABLED=true\nPYTHONHASHSEED=1\n",
            dot_env=CLEAN_DOT_ENV,
        )
        assert proc.returncode == 0, proc.stdout + proc.stderr


class TestTheProbeIsWiredBeforeTheRestart:
    """What an executed fragment cannot show: where the shipped script runs it."""

    def test_the_probe_precedes_the_deploy_stamp_and_every_restart(self):
        stamp = _CORE_SRC.index('touch "$INSTALL_DIR/.deploy-stamp"')
        assert _CORE_SRC.index("CORE_PROBE_RC=0") < stamp, "the probe moved after the restart it gates"
        assert _CORE_SRC.index("venya_service_sync venya-core") > stamp
        assert _CORE_SRC.index("venya_service_retry venya-core") > stamp

    def test_the_refused_answer_stops_the_run_and_the_undecidable_answer_does_not(self):
        block = _CORE_SRC[_CORE_SRC.index("CORE_PROBE_RC=0") : stamp_end()]
        assert re.search(r'CORE_PROBE_RC" -eq 1', block), "rc 1 must be the stopping branch"
        assert "exit 1" in block, "and it must stop the run, not warn past it"
        assert re.search(r'CORE_PROBE_RC" -ne 0', block), "the other non-zero answer warns and continues"
        assert block.count("exit 1") == 1, "one stop only — a probe with two exits is two behaviours"

    def test_the_carrier_is_read_not_sourced(self):
        """The carrier holds operator text. Sourcing it would let `$(…)`) in a passphrase line run as
        root, so the probe takes the path as an argument and opens it itself."""
        block = _CORE_SRC[_CORE_SRC.index("CORE_PROBE_RC=0") : stamp_end()]
        assert "source " not in block and '. "$CORE_ENV_FILE"' not in block, block
        assert "open(path" in PROBE_PY, "the probe must read the file itself"

    def test_the_refused_list_in_the_script_is_the_list_the_model_removed(self):
        """Census: `ENV_KEYS_REFUSED` and `REMOVED_SENDER_ENV_NAMES` are one fact in two languages.
        A drift here is the whole defect class returning quietly."""
        from server import siem_stream_runtime as rt

        declared = [ln for ln in _CORE_SRC.splitlines() if ln.startswith("ENV_KEYS_REFUSED=")]
        assert len(declared) == 1, declared
        names = set(declared[0].split("=", 1)[1].strip().strip('"').split())
        assert names == set(rt.REMOVED_SENDER_ENV_NAMES), (names, rt.REMOVED_SENDER_ENV_NAMES)
        assert not (names & set(rt.DESTINATION_ENV_NAMES)), "a live name must never enter the refused list"


# ---------------------------------------------------------------------------------------------
# Arm 3: the alive gate inside the success claim.
# ---------------------------------------------------------------------------------------------

CLAIM_PRELUDE = (
    "set -euo pipefail\n"
    'info()  { echo "[INFO]  $*"; }\n'
    'warn()  { echo "[WARN]  $*"; }\n'
    'error() { echo "[ERROR] $*"; }\n'
    "sleep()   { :; }\n"
    "systemctl() {\n"
    '    case "$1" in\n'
    '        is-active) [ "${UNIT_ACTIVE:-yes}" = yes ] && return 0; return 3 ;;\n'
    '        status)    echo "stub status line for $2"; return 0 ;;\n'
    "    esac\n"
    "    return 0\n"
    "}\n"
    "journalctl() { echo 'journal line: config error'; return 0; }\n"
    "curl() {\n"
    '    if [ "${CURL_RC:-0}" -ne 0 ]; then return "${CURL_RC}"; fi\n'
    '    printf "%s" "${HTTP_CODE:-200}"\n'
    "    return 0\n"
    "}\n"
)


def _fake_install(tmp: Path) -> Path:
    root = tmp / "install"
    (root / ".venv" / "bin").mkdir(parents=True)
    (root / ".venv" / "bin" / "venya").write_text("", encoding="utf-8")
    (root / "present-file").write_text("", encoding="utf-8")
    return root


def _run_claim(tmp: Path, env_extra: dict | None, *, freshness: str = "0") -> tuple[int, str]:
    """Drive the REAL claim, with the freshness gate already passed, so only life is in question."""
    root = _fake_install(tmp)
    script = tmp / "claim.sh"
    script.write_text(
        CLAIM_PRELUDE
        + f'INSTALL_DIR="{root}"\n'
        + f'source "{COMMON}"\n'
        + "venya_print_colors\n"
        + f'VENYA_FRESHNESS_RC="{freshness}"\n'
        + f'{FN_CLAIM} "{root}/present-file"\n'
        + 'echo "CLAIM_REACHED_AFTER"\n',
        encoding="utf-8",
    )
    env = {k: v for k, v in os.environ.items() if not k.startswith(("UNIT_", "HTTP_", "CURL_", "VENYA_VERIFY"))}
    env.update(env_extra or {})
    proc = subprocess.run(
        ["bash", str(script)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        env=env,
        check=False,
    )
    return proc.returncode, proc.stdout.decode(errors="replace")


class TestTheClaimIsGatedOnLife:
    """A1-A6: the claim now has a second condition, and it has a rejection half."""

    def test_a1_alive_unit_and_200_still_claims_success(self, tmp_path):
        rc, out = _run_claim(
            tmp_path, {"VENYA_VERIFY_SERVICE": "venya-core", "VENYA_VERIFY_URL": "https://core.test/api/v1/health"}
        )
        assert rc == 0, out
        assert "Installation verified successfully" in out, out
        assert "ALIVE: venya-core.service" in out, out
        assert "CLAIM_REACHED_AFTER" in out

    def test_a2_a_dead_unit_refuses_the_claim_and_ends_the_run(self, tmp_path):
        """The bug, in one cell: the files are all present, the freshness proof passed, and the
        service is not running. The success string may not print."""
        rc, out = _run_claim(tmp_path, {"VENYA_VERIFY_SERVICE": "venya-core", "UNIT_ACTIVE": "no"})
        assert rc != 0, out
        assert "Installation verified successfully" not in out, out
        assert "CLAIM_REACHED_AFTER" not in out, "the refusal must end the run, not warn past it"
        assert "VERIFICATION NOT CLAIMED" in out, out
        assert "venya-core.service" in out, "and it must name the unit that is not alive"

    def test_a3_a_dead_door_refuses_the_claim_and_shows_the_journal(self, tmp_path):
        rc, out = _run_claim(
            tmp_path,
            {
                "VENYA_VERIFY_SERVICE": "venya-core",
                "VENYA_VERIFY_URL": "https://core.test/api/v1/health",
                "HTTP_CODE": "502",
            },
        )
        assert rc != 0, out
        assert "Installation verified successfully" not in out, out
        assert "502" in out, "the answer it got is the answer the operator reads"
        assert "journal line: config error" in out, "the journal tail is printed with the refusal"

    def test_a4_the_gate_needs_two_agreements_not_one_sample(self, tmp_path):
        """A single `is-active` yes is what the estate run had. The gate must not be satisfied by
        one sample, so a flap that answers active once and dead after cannot claim success."""
        script_flap = (
            CLAIM_PRELUDE
            + "flap=0\n"
            + "systemctl() {\n"
            + '    case "$1" in\n'
            + "        is-active) flap=$((flap+1)); [ $flap -le 1 ] && return 0; return 3 ;;\n"
            + '        status) echo "stub status"; return 0 ;;\n'
            + "    esac\n"
            + "    return 0\n"
            + "}\n"
        )
        root = _fake_install(tmp_path)
        script = tmp_path / "flap.sh"
        script.write_text(
            script_flap
            + f'INSTALL_DIR="{root}"\n'
            + f'source "{COMMON}"\n'
            + "venya_print_colors\n"
            + 'VENYA_FRESHNESS_RC="0"\n'
            + "VENYA_VERIFY_SERVICE=venya-core\n"
            + f'{FN_CLAIM} "{root}/present-file"\n',
            encoding="utf-8",
        )
        env = {k: v for k, v in os.environ.items() if not k.startswith(("VENYA_VERIFY", "UNIT_", "CURL_"))}
        proc = subprocess.run(["bash", str(script)], capture_output=True, text=True, env=env, check=False)
        assert proc.returncode != 0, proc.stdout
        assert "Installation verified successfully" not in proc.stdout, proc.stdout

    def test_a5_a_door_this_host_cannot_resolve_does_not_refuse_a_live_unit(self, tmp_path):
        """curl 6 is a naming fact about the box, not a dead core: the unit state still has to hold,
        and the run says the door went unprobed instead of failing the install."""
        rc, out = _run_claim(
            tmp_path,
            {
                "VENYA_VERIFY_SERVICE": "venya-core",
                "VENYA_VERIFY_URL": "https://core.test/api/v1/health",
                "CURL_RC": "6",
            },
        )
        assert rc == 0, out
        assert "Installation verified successfully" in out, out
        assert "was not probed" in out, out
        assert "VERIFICATION NOT CLAIMED" not in out, out

    def test_a6_paired_negative_a_caller_naming_no_unit_behaves_as_before(self, tmp_path):
        """The executor face: no unit named, so no alive gate, exactly as before this change. This
        is the same claim `T12` makes for the freshness gate, held for the new one."""
        rc, out = _run_claim(tmp_path, None)
        assert rc == 0, out
        assert "Installation verified successfully" in out, out
        assert "ALIVE:" not in out, out
        assert "unbound variable" not in out, out

    def test_a7_the_core_caller_names_its_unit_and_its_door(self):
        """Wiring, not just capability: the core installer names the unit it restarted and the door
        its own vhost serves. The executor names neither and keeps its file-only claim."""
        assert "VENYA_VERIFY_SERVICE=venya-core" in _CORE_SRC
        assert 'VENYA_VERIFY_URL="https://$CORE_HOSTNAME/api/v1/health"' in _CORE_SRC
        assert "VENYA_VERIFY_SERVICE" not in EXEC.read_text(
            encoding="utf-8"
        ), "the executor now claims against a door it does not serve"

    def test_a8_the_alive_gate_is_called_by_the_claim_and_defined_once(self):
        assert _COMMON_SRC.count(f"{FN_ALIVE}() {{") == 1, "the alive gate is defined more than once"
        claim_line = [ln for ln in _COMMON_SRC.splitlines() if 'info "Installation verified successfully"' in ln]
        assert len(claim_line) == 1, claim_line
        body = _COMMON_SRC[_COMMON_SRC.index(f"{FN_CLAIM}() {{") :]
        body = body[: body.index(claim_line[0])]
        assert f"{FN_ALIVE}" in body, "the claim no longer asks the alive gate"
        assert "exit 1" in body, "and a refusal has to stop the run"
        assert body.index(f"if ! {FN_ALIVE}") < len(body), "the gate is asked after the claim is printed"

    def test_a9_bash_n_on_both_touched_scripts(self):
        for script in (CORE, EXEC, COMMON):
            proc = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, check=False)
            assert proc.returncode == 0, f"{script.name}: {proc.stderr}"


def test_c10_the_lift_refuses_when_the_markers_move():
    """A negative test on this file's own harness: if the heredoc markers are edited or duplicated,
    the lift must fail loudly rather than hand the probe cells an empty program to test."""
    assert _CORE_SRC.count(PROBE_START) == 1 and _CORE_SRC.count(PROBE_END) == 1
    with pytest.raises(AssertionError):
        _lift_from(_CORE_SRC.replace(PROBE_START, "<<'OTHER_PY'", 1))
    with pytest.raises(AssertionError):
        _lift_from(_CORE_SRC + _CORE_SRC)


def _lift_from(src: str) -> str:
    if src.count(PROBE_START) != 1 or src.count(PROBE_END) != 1:
        raise AssertionError("probe markers are not unique")
    return src[src.index(PROBE_START) + len(PROBE_START) : src.index(PROBE_END)]


def stamp_end() -> int:
    """Where the probe block ends: the line the restart sequence begins on."""
    return _CORE_SRC.index('touch "$INSTALL_DIR/.deploy-stamp"')
