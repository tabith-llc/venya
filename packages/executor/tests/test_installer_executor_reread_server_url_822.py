# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Executor installer: an unattended re-run reads `server_url` back from the stored toml (#822).

``install-venya-executor.sh`` required ``VENYA_SERVER_URL`` before it read any file, so
re-installing a LIVE executor whose ``/etc/venya/executor.toml`` already carries
``server_url`` stopped and asked the operator to re-type a value the machine holds — the
posture the same script's own header documents for its sibling knob ``VENYA_DNS_RESOLVER``
("re-runs reuse the stored toml value"), which ``venya_resolve_dns_resolver`` implements in
``venya-common.sh``. ``server_url`` was already in ``MANAGED_TOML_KEYS``, so the rebuild
overwrites it either way: nothing was ever gained by refusing.

The fix is the twin: ``venya_resolve_server_url`` in ``venya-common.sh``, called at the site
the old Require block occupied — ahead of every system write, so a fresh install (no toml)
keeps the fail-loud rc 1 with zero writes.

Cells execute the REAL functions lifted out of ``venya-common.sh`` (house pattern:
``test_installer_token_failfast_28.py``, ``test_installer_pg_cluster_resolve_496.py``), with
the toml path redirected to a tmpdir, so no cell touches a host config. Truth-table rule:
every accept has its paired reject (#822 AC). Static pins hold what the executed cells cannot:
the call site still precedes the first write, and the read-back value still passes the #326
injection gate, which runs on ``SERVER_URL`` after the resolver returns.
"""

import os
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
COMMON = REPO_ROOT / "venya-common.sh"
INSTALLER = REPO_ROOT / "install-venya-executor.sh"

# The path the shipped library reads. Every executed cell rewrites it to a fixture,
# exactly as test_installer_token_failfast_28.py rewrites its cert sentinel.
TOML_SENTINEL = "/etc/venya/executor.toml"

FN_START = "_venya_valid_server_url() {"
FN_END = "# --- 14d. Secret prompt"
# The installer's own host-derivation line — the site the reused value must keep feeding.
DERIVE_ANCHOR = 'CORE_HOSTNAME="${VENYA_CORE_HOSTNAME:-$(printf'
# The gate that makes a stored value safe to write into a TOML basic string.
INJECT_GATE = 'venya_guard_injection "SERVER_URL"'
FIRST_WRITE = "# --- Create venya service account (no password, nologin, locked) ---"


def _common() -> str:
    return COMMON.read_text(encoding="utf-8")


def _installer() -> str:
    return INSTALLER.read_text(encoding="utf-8")


def _resolver_functions() -> str:
    """Both real functions, verbatim, delimited by their own headers."""
    src = _common()
    assert src.count(FN_START) == 1, "the resolver pair lost its unique start anchor"
    assert FN_END in src[src.index(FN_START) :], "the resolver pair runs past its end anchor"
    return src[src.index(FN_START) : src.index(FN_END, src.index(FN_START))]


def _run(
    tmp_path: Path,
    toml: str | None,
    env: dict[str, str] | None = None,
    after: str = "",
) -> subprocess.CompletedProcess:
    """Run the real resolver against a fixture toml. `toml=None` means the file is absent."""
    fixture = tmp_path / "executor.toml"
    if toml is not None:
        fixture.write_text(toml, encoding="utf-8")
    body = (
        "set -uo pipefail\n"
        'info()  { echo "[INFO]  $*"; }\n'
        'error() { echo "[ERROR] $*"; }\n'
        # The shipped library hardcodes the live path; the cell runs it against a fixture.
        + _resolver_functions().replace(TOML_SENTINEL, f'"{fixture}"') + "\nvenya_resolve_server_url\n"
        'echo "RC=$?"\n'
        'echo "SERVER_URL=[${SERVER_URL:-UNSET}]"\n'
        'echo "SERVER_URL_REUSED=[${SERVER_URL_REUSED:-UNSET}]"\n'
        f"{after}\n"
        'echo "REACHED_END=1"\n'
    )
    script = tmp_path / "cell.sh"
    script.write_text(body, encoding="utf-8")
    run_env = {k: v for k, v in os.environ.items() if k != "VENYA_SERVER_URL"}
    run_env.update(env or {})
    return subprocess.run(
        ["/bin/bash", str(script)],
        capture_output=True,
        text=True,
        check=False,
        env=run_env,
        timeout=60,
    )


class TestRerunReuse:
    def test_stored_value_is_read_back_when_env_unset(self, tmp_path):
        """AC1 — the re-run that used to stop now proceeds off the machine's own value."""
        proc = _run(tmp_path, 'server_url = "https://tvc"\nexecutor_id = "<executor-host>"\n')
        assert proc.returncode == 0, proc.stdout
        assert "REACHED_END=1" in proc.stdout
        assert "SERVER_URL=[https://tvc]" in proc.stdout, proc.stdout
        assert "SERVER_URL_REUSED=[1]" in proc.stdout, proc.stdout

    def test_the_source_is_named_on_the_wire(self, tmp_path):
        """The operator learns WHERE the value came from — not just that it worked. The
        executed cell prints the fixture path (the cell rewrites the shipped literal), so
        the live path is pinned statically below."""
        out = _run(tmp_path, 'server_url = "https://tvc"\n').stdout
        assert "read back from" in out and "executor.toml" in out, out

    def test_the_shipped_message_names_the_live_path(self):
        """Paired static half: the printed source is the real file, not a variable that can
        drift from it."""
        body = _resolver_functions()
        line = [l for l in body.splitlines() if "read back from" in l]
        assert len(line) == 1, line
        assert TOML_SENTINEL in line[0], line[0]

    def test_the_stored_file_is_not_touched(self, tmp_path):
        """Reuse is a READ. The resolver writes nothing, so a re-run cannot corrupt its source."""
        body = 'server_url = "https://tvc"\n'
        proc = _run(tmp_path, body)
        assert proc.returncode == 0, proc.stdout
        assert (tmp_path / "executor.toml").read_text(encoding="utf-8") == body

    def test_host_derivation_still_works_off_the_reused_value(self, tmp_path):
        """The site this ticket would have broken: CORE_HOSTNAME is read out of SERVER_URL,
        so a reused value must feed the relay CN and the /etc/hosts entry exactly as a typed
        one does. The derivation line is lifted from the installer, not retyped here."""
        line = [l for l in _installer().splitlines() if l.startswith(DERIVE_ANCHOR)]
        assert len(line) == 1, f"the host-derivation site is not unique in the installer: {line}"
        proc = _run(
            tmp_path,
            'server_url = "https://tvc"\n',
            after=line[0] + '\necho "CORE_HOSTNAME=[${CORE_HOSTNAME}]"',
        )
        assert "CORE_HOSTNAME=[tvc]" in proc.stdout, proc.stdout


class TestExplicitEnvWins:
    def test_named_value_replaces_the_stored_one_and_says_so(self, tmp_path):
        """AC2 — the operator naming a value is the consent; the stored one is named too."""
        proc = _run(
            tmp_path,
            'server_url = "https://tvc"\n',
            env={"VENYA_SERVER_URL": "https://other-core.example"},
        )
        assert proc.returncode == 0, proc.stdout
        assert "SERVER_URL=[https://other-core.example]" in proc.stdout, proc.stdout
        assert "SERVER_URL_REUSED=[0]" in proc.stdout, proc.stdout
        assert "https://tvc" in proc.stdout, f"the replaced stored value was not named: {proc.stdout}"

    def test_an_identical_pair_produces_no_replacement_notice(self, tmp_path):
        """Paired negative for the line above: nothing was replaced, so nothing is claimed."""
        proc = _run(
            tmp_path,
            'server_url = "https://tvc"\n',
            env={"VENYA_SERVER_URL": "https://tvc"},
        )
        assert proc.returncode == 0, proc.stdout
        assert "replaces" not in proc.stdout, proc.stdout


class TestFreshInstallStillFailsLoud:
    """AC3 — the zero-writes contract is unchanged for a host with nothing to read back."""

    def test_no_toml_no_env_aborts(self, tmp_path):
        proc = _run(tmp_path, None)
        assert proc.returncode == 1, proc.stdout
        assert "REACHED_END=1" not in proc.stdout
        assert "VENYA_SERVER_URL is required" in proc.stdout, proc.stdout

    def test_empty_env_and_no_toml_aborts(self, tmp_path):
        """`VENYA_SERVER_URL=''` counts as unset (the product's own rule, cli #598)."""
        proc = _run(tmp_path, None, env={"VENYA_SERVER_URL": ""})
        assert proc.returncode == 1, proc.stdout
        assert "VENYA_SERVER_URL is required" in proc.stdout, proc.stdout

    def test_toml_without_the_key_aborts(self, tmp_path):
        """An existing file is not an existing answer."""
        proc = _run(tmp_path, 'executor_id = "<executor-host>"\n')
        assert proc.returncode == 1, proc.stdout
        assert "VENYA_SERVER_URL is required" in proc.stdout, proc.stdout

    def test_stored_empty_value_aborts(self, tmp_path):
        proc = _run(tmp_path, 'server_url = ""\n')
        assert proc.returncode == 1, proc.stdout
        assert "VENYA_SERVER_URL is required" in proc.stdout, proc.stdout

    def test_the_abort_writes_no_file(self, tmp_path):
        """Zero state writes: the refusal cannot create the toml it was refusing to fill."""
        proc = _run(tmp_path, None)
        assert proc.returncode == 1, proc.stdout
        assert not (tmp_path / "executor.toml").exists(), "the fail-loud path created a toml"


class TestStoredValueIsNotTrustedBlindly:
    """The negative half of reuse: a carried-forward value is the one nobody typed this run."""

    def test_stored_value_with_no_host_aborts(self, tmp_path):
        """`https://` reads back as an empty host — the shape that would write
        `relay_client_ids = ["-relay"]`, so it stops at the gate instead."""
        proc = _run(tmp_path, 'server_url = "https://"\n')
        assert proc.returncode == 1, proc.stdout
        assert "no host part" in proc.stdout, proc.stdout

    def test_scheme_less_stored_value_is_accepted(self, tmp_path):
        """Paired negative for the cell above: the env path never required a scheme (curl
        defaults a scheme-less argument), so a stored `host:port` — the form today's
        installer writes — reuses rather than being refused by a stricter new gate."""
        proc = _run(tmp_path, 'server_url = "venya-core-1:8443"\n')
        assert proc.returncode == 0, proc.stdout
        assert "SERVER_URL=[venya-core-1:8443]" in proc.stdout, proc.stdout


class TestCallSitePins:
    """What an executed fragment cannot show: WHERE the shipped scripts run it."""

    def test_the_installer_calls_the_shared_resolver_exactly_once(self):
        assert _installer().count("venya_resolve_server_url\n") == 1

    def test_the_call_precedes_the_first_system_write(self):
        src = _installer()
        call = src.index("venya_resolve_server_url\n")
        assert call < src.index(FIRST_WRITE), "the read-back moved into the write phase"
        for write_marker in ("venya_apt install", "} > /etc/venya/executor.toml"):
            assert call < src.index(write_marker), f"the call must precede {write_marker!r}"

    def test_the_read_back_value_still_passes_the_injection_gate(self):
        """The #326 gate guards `SERVER_URL`, and the resolver only ever SETS that variable,
        so both faces meet one gate — a stored value cannot reach the writer unguarded.
        Pinned by order: the gate is the later of the two."""
        src = _installer()
        assert src.index("venya_resolve_server_url\n") < src.index(
            INJECT_GATE
        ), "the gate moved ahead of the read-back, so a stored value is now unguarded"

    def test_the_old_require_block_is_gone(self):
        """The defect's shape: an unset test with no file read ahead of it."""
        src = _installer()
        assert 'if [ -z "${VENYA_SERVER_URL:-}" ]; then' not in src, "a second, unguarded Require block came back"

    def test_server_url_is_still_an_installer_managed_key(self):
        """Reuse is only safe because the rebuild owns this key; if that ever changes, the
        carried-forward line and the installer's line would both land in the file."""
        assert "server_url" in _installer().split('MANAGED_TOML_KEYS="')[1].splitlines()[0]

    def test_the_dns_sibling_still_owns_its_own_function(self):
        """The twin was copied, not merged: the DNS posture this ticket points at is unchanged."""
        assert "venya_resolve_dns_resolver() {" in _common()
        assert "venya_resolve_server_url() {" in _common()
