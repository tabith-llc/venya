# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Executor installer: the server-url host check runs on BOTH roads (#828).

``venya_resolve_server_url`` in ``venya-common.sh`` gained a host check in #822 —
a URL with no host component would drive ``CORE_HOSTNAME`` empty and write
``relay_client_ids = ["-relay"]``, the client id the relay CN allowlist then
refuses. #822 gated that check on ``SERVER_URL_REUSED``, so it protected only the
carried-forward road: the value nobody typed this run. A TYPED
``VENYA_SERVER_URL="https://"`` walked straight past it into the same derivation
and produced the same `-relay` id, which is the defect this ticket names.

The fix removes the gate. What remains gated on the road is only the WORDING of
the refusal, so an operator is told which knob was wrong — the stored toml line, or
the variable they just set. That is the shape ``venya_resolve_dns_resolver`` already
used: its IPv4 format check runs on every value, and only the #428 reachability
probe is reserved for the carried-forward one.

Cells execute the REAL functions lifted out of ``venya-common.sh`` and the REAL
derivation and writer lines lifted out of ``install-venya-executor.sh`` (house
pattern: ``test_installer_executor_reread_server_url_822.py``,
``test_installer_token_failfast_28.py``), with the toml path redirected to a tmpdir,
so no cell touches a host config. Nothing is retyped that the product owns: the
accepted and refused sets are fed through the shipped code, and the `-relay`
assertion is made against the installer's own printf.

Truth-table rule: every accept has its paired reject. The accepts matter as much as
the rejects here — a gate that refuses everything also "passes" the reject cells, so
``TestAGoodValueStillInstalls`` is the half that says the fix is not a wall.
"""

import os
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
COMMON = REPO_ROOT / "venya-common.sh"
INSTALLER = REPO_ROOT / "install-venya-executor.sh"

# The path the shipped library reads. Every executed cell rewrites it to a fixture.
TOML_SENTINEL = "/etc/venya/executor.toml"

FN_START = "_venya_valid_server_url() {"
FN_END = "# --- 14d. Secret prompt"
# The installer's own host derivation and relay-id writer, lifted not retyped.
DERIVE_ANCHOR = 'CORE_HOSTNAME="${VENYA_CORE_HOSTNAME:-$(printf'
RELAY_ANCHOR = 'printf \'relay_client_ids = ["%s-relay"]\\n\' "$CORE_HOSTNAME"'
# The defect's shape: the validator gated on the reuse flag.
DEFECT_GATE = '[ "${SERVER_URL_REUSED}" -eq 1 ] && ! _venya_valid_server_url'

# AC3's named bad values, and AC2's accepted forms. Held as data so both roads are
# fed the same sets and a new cell cannot quietly test only one road.
REFUSED = ("https://", "https://:8443", "https:///only/a/path")
ACCEPTED = ("https://core.example:8443", "https://core.example")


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


def _installer_lines() -> str:
    """The derivation and the writer, each lifted from the installer by its own anchor.
    Matched by containment and stripped: the writer sits inside a function body and is
    indented, the derivation does not, so a startswith test would find one and miss the
    other — and an anchor that matches nothing at all is the failure this assert exists
    to raise rather than a cell that silently tests a retyped copy."""
    out = []
    for anchor in (DERIVE_ANCHOR, RELAY_ANCHOR):
        line = [ln.strip() for ln in _installer().splitlines() if anchor in ln]
        assert len(line) == 1, f"anchor is not unique in the installer: {anchor!r} -> {line}"
        out.append(line[0])
    return "\n".join(out)


def _run(
    tmp_path: Path,
    toml: str | None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess:
    """Run the real resolver, then the real derivation and writer. `toml=None`: absent."""
    fixture = tmp_path / "executor.toml"
    if toml is not None:
        fixture.write_text(toml, encoding="utf-8")
    body = (
        "set -uo pipefail\n"
        'info()  { echo "[INFO]  $*"; }\n'
        'error() { echo "[ERROR] $*"; }\n'
        + _resolver_functions().replace(TOML_SENTINEL, f'"{fixture}"')
        + "\nvenya_resolve_server_url\n"
        'echo "RC=$?"\n'
        'echo "SERVER_URL=[${SERVER_URL:-UNSET}]"\n'
        'echo "SERVER_URL_REUSED=[${SERVER_URL_REUSED:-UNSET}]"\n'
        # The lifted writer prints its own line to stdout; no copy of it is retyped here.
        + _installer_lines() + "\n" + 'echo "CORE_HOSTNAME=[${CORE_HOSTNAME}]"\n' + 'echo "REACHED_END=1"\n'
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


class TestTypedRoadIsNowValidated:
    """AC1 and AC3 — the road #822 left open. No toml: every value here is typed."""

    def test_a_typed_url_with_no_host_aborts(self, tmp_path):
        """The defect itself: this value used to reach the derivation and yield `-relay`."""
        proc = _run(tmp_path, None, env={"VENYA_SERVER_URL": "https://"})
        assert proc.returncode == 1, proc.stdout
        assert "REACHED_END=1" not in proc.stdout, "the refusal did not stop the run"
        assert "no host part" in proc.stdout, proc.stdout

    def test_every_named_bad_value_aborts_and_names_the_variable(self, tmp_path):
        """AC3 — the operator sees WHICH knob was wrong, not a `-relay` id later."""
        for value in REFUSED:
            proc = _run(tmp_path, None, env={"VENYA_SERVER_URL": value})
            assert proc.returncode == 1, f"{value!r} was accepted: {proc.stdout}"
            assert "VENYA_SERVER_URL" in proc.stdout, f"{value!r} refused without naming the variable"
            assert "REACHED_END=1" not in proc.stdout, f"{value!r} ran past the gate"

    def test_the_typed_refusal_does_not_blame_the_stored_file(self, tmp_path):
        """The paired negative for the wording: with no toml on the host, a refusal that
        pointed at /etc/venya/executor.toml would send the operator to the wrong knob."""
        proc = _run(tmp_path, None, env={"VENYA_SERVER_URL": "https://"})
        assert "read back from" not in proc.stdout, proc.stdout
        assert "Stored server_url" not in proc.stdout, proc.stdout

    def test_the_defect_gate_is_gone_from_the_library(self):
        """Static half of AC1: the condition that limited the check to the reuse road."""
        assert DEFECT_GATE not in _common(), "the validator is gated on SERVER_URL_REUSED again"


class TestAGoodValueStillInstalls:
    """AC2 — the half that says the fix is not a wall. Every accept has its paired
    reject above; without this class a gate that refuses everything would pass too."""

    def test_each_accepted_form_resolves_and_derives_a_host(self, tmp_path):
        for value in ACCEPTED:
            proc = _run(tmp_path, None, env={"VENYA_SERVER_URL": value})
            assert proc.returncode == 0, f"{value!r} was refused: {proc.stdout}"
            assert "REACHED_END=1" in proc.stdout, proc.stdout
            assert f"SERVER_URL=[{value}]" in proc.stdout, proc.stdout

    def test_the_derived_host_is_the_real_name_not_empty(self, tmp_path):
        """The derivation the whole ticket is about, run on the accepted value."""
        proc = _run(tmp_path, None, env={"VENYA_SERVER_URL": "https://core.example:8443"})
        assert "CORE_HOSTNAME=[core.example]" in proc.stdout, proc.stdout

    def test_the_generated_relay_id_carries_the_real_name(self, tmp_path):
        """The installer's own printf, on the accepted value: `-relay` is the defect's
        fingerprint, so this asserts the name is present and the empty form is not."""
        proc = _run(tmp_path, None, env={"VENYA_SERVER_URL": "https://core.example:8443"})
        assert 'relay_client_ids = ["core.example-relay"]' in proc.stdout, proc.stdout
        assert 'relay_client_ids = ["-relay"]' not in proc.stdout, proc.stdout

    def test_a_scheme_less_accepted_form_still_resolves(self, tmp_path):
        """The check is "host is not empty", never "scheme is present" — the env road
        has always accepted a scheme-less value and curl defaults it to http."""
        proc = _run(tmp_path, None, env={"VENYA_SERVER_URL": "core.example:8443"})
        assert proc.returncode == 0, proc.stdout
        assert "CORE_HOSTNAME=[core.example]" in proc.stdout, proc.stdout

    def test_a_typed_value_over_a_good_stored_one_is_still_accepted(self, tmp_path):
        """Both roads meeting one gate must not make the typed road stricter than the
        stored road it replaced."""
        proc = _run(
            tmp_path,
            'server_url = "https://stored.example"\n',
            env={"VENYA_SERVER_URL": "https://core.example"},
        )
        assert proc.returncode == 0, proc.stdout
        assert "SERVER_URL_REUSED=[0]" in proc.stdout, proc.stdout
        assert "CORE_HOSTNAME=[core.example]" in proc.stdout, proc.stdout


class TestTheCarriedForwardRoadIsUnchanged:
    """AC1's other half, and the regression bar for #822: ungating the check must not
    loosen the road it was written for, nor change what that road says."""

    def test_a_stored_url_with_no_host_still_aborts(self, tmp_path):
        proc = _run(tmp_path, 'server_url = "https://"\n')
        assert proc.returncode == 1, proc.stdout
        assert "no host part" in proc.stdout, proc.stdout
        assert "VENYA_SERVER_URL" in proc.stdout, proc.stdout

    def test_the_stored_refusal_still_names_the_stored_file(self, tmp_path):
        """The wording half of the road gate: this operator's knob is the toml line."""
        proc = _run(tmp_path, 'server_url = "https://"\n')
        assert "Stored server_url" in proc.stdout, proc.stdout
        assert "executor.toml" in proc.stdout, proc.stdout

    def test_a_scheme_less_stored_value_is_still_accepted(self, tmp_path):
        """#822's paired negative, re-run: the new gate did not become stricter here."""
        proc = _run(tmp_path, 'server_url = "venya-core-1:8443"\n')
        assert proc.returncode == 0, proc.stdout
        assert "CORE_HOSTNAME=[venya-core-1]" in proc.stdout, proc.stdout

    def test_both_roads_refuse_the_same_value_set(self, tmp_path):
        """The two roads are one gate now: the same value refuses the same way whichever
        road delivered it, differing only in which knob the message names."""
        for value in REFUSED:
            typed = _run(tmp_path, None, env={"VENYA_SERVER_URL": value})
            stored = _run(tmp_path, f'server_url = "{value}"\n')
            assert typed.returncode == 1 and stored.returncode == 1, value
            assert "VENYA_SERVER_URL" in typed.stdout, value
            assert "VENYA_SERVER_URL" in stored.stdout, value


class TestCallSitePins:
    """What an executed fragment cannot show: the library's own shape at the tip."""

    def test_the_validator_runs_unconditionally_on_the_resolved_value(self):
        """AC1, positively: the check is called on SERVER_URL with no road condition
        attached to the call itself."""
        body = _resolver_functions()
        line = [ln for ln in body.splitlines() if '_venya_valid_server_url "$SERVER_URL"' in ln]
        assert len(line) == 1, line
        assert "SERVER_URL_REUSED" not in line[0], line[0]

    def test_the_road_still_decides_the_wording(self):
        """The gate was not deleted, it moved: inside the refusal, for the message only."""
        body = _resolver_functions()
        gate = [ln for ln in body.splitlines() if 'SERVER_URL_REUSED}" -eq 1' in ln]
        assert len(gate) == 1, gate
        assert "_venya_valid_server_url" not in gate[0], gate[0]

    def test_the_installer_still_calls_the_shared_resolver_once(self):
        assert _installer().count("venya_resolve_server_url\n") == 1
