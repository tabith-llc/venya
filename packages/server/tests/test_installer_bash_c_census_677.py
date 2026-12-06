# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#677 — the whole-surface census over double-quoted ``bash -c`` payloads.

``install-venya-core.sh`` used to interpolate the resolved cluster directory
into a superuser ``bash -c`` payload::

    sudo -u postgres bash -c "echo 'venya_map venya venya_audit' >> '$PG_MAIN_DIR/pg_ident.conf'"

A cluster name carrying a single quote closes the payload's own quoting and the
remainder is parsed as commands, run as ``postgres``; a legitimate quote-bearing
name (``<ver>/ma'in``) instead aborts the install at ``rc=2`` with bash's own
quoting complaint. The fix passes the directory as a POSITIONAL and single-quotes
the payload — the migration-payload form already shipped in the same file — and
this file is the durable half: a census over EVERY ``bash -c "`` payload in
tracked ``*.sh`` that flags any interpolating a value without an upstream
``venya_guard_injection``/``_venya_valid_ipv4``-class door (ticket #677, AC2 and
AC4; the 489 census is file-scoped to ``venya-common.sh`` and name-scoped to
``INSTALL_DIR``, which is how this site survived it).

The census is line-scoped: it reads the ``bash -c "`` opener line, which is the
shape every shipped site uses. A future multi-line double-quoted payload would
not be seen by the opener scan; the source pins below keep the shipped sites on
the scanned shape.

Cells run the REAL write command extracted from the git-tracked script (the
#489/#496 precedent: exercise real script logic, never a re-implementation).
The single substitution is the ``sudo -u postgres`` privilege drop, which a unit
cell cannot perform and which is not what is under test — the quoting under test
is copied verbatim. Behavioural cells run as the current user inside a pytest
tmp dir: no sudo, no ``/etc/postgresql``, no VM. The pre-fix form is DERIVED
from the shipped line by a quote flip (the 489 ``_as_parent_interpolated``
method), so the vulnerable text is never committed.
"""

import re
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
CORE = REPO_ROOT / "install-venya-core.sh"

#: The privilege drop a unit cell cannot perform. It is the ONLY text removed
#: from the extracted line before it runs.
SUDO_PREFIX = "sudo -u postgres "

#: Injection-marker name, always relative to the run directory so the payload
#: needs no path quoting of its own.
MARKER = "PWNED-677"

#: The house doors: a payload line interpolating a variable is safe only when a
#: door call naming that same variable appears earlier in the same file.
DOOR_CALLS = ("venya_guard_injection", "_venya_valid_ipv4")

#: ``$NAME`` / ``${NAME}`` interpolations. Positional and special parameters
#: (``$1``, ``$?``, ``$$``) are not name interpolations and do not match.
_VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")


def _tracked_sh() -> list[Path]:
    """Every git-TRACKED ``*.sh`` — the census surface is the tree, not the disk."""
    out = subprocess.run(
        ["git", "ls-files", "--", "*.sh"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    return [REPO_ROOT / ln for ln in out.stdout.split() if ln]


def _flagged(path: Path) -> list[tuple[int, str, list[str]]]:
    """Every ``bash -c "`` line interpolating a value with no upstream door.

    A literal payload (no ``$NAME`` interpolation) carries nothing host- or
    operator-controlled into script position and is not flagged. A door is a
    ``venya_guard_injection``/``_venya_valid_ipv4`` call naming the variable on
    an earlier line of the same file — the shipped precedent is
    ``venya-common.sh``'s ``_venya_valid_ipv4 "$DNS_RESOLVER"`` gate ahead of the
    ``/dev/tcp`` probe.
    """
    lines = path.read_text().splitlines()
    flagged = []
    for n, ln in enumerate(lines, 1):
        if 'bash -c "' not in ln:
            continue
        names = []
        for m in _VAR.finditer(ln):
            name = m.group(1) or m.group(2)
            if name not in names:
                names.append(name)
        unguarded = [
            v
            for v in names
            if not any(door in earlier and v in earlier for earlier in lines[: n - 1] for door in DOOR_CALLS)
        ]
        if unguarded:
            flagged.append((n, ln.strip(), unguarded))
    return flagged


def _pg_ident_line() -> str:
    """The shipped peer-map write, extracted verbatim (never re-typed)."""
    hits = [ln.strip() for ln in CORE.read_text().splitlines() if "pg_ident.conf" in ln and "bash -c" in ln]
    assert len(hits) == 1, f"expected exactly one peer-map write, found {len(hits)}: {hits}"
    return hits[0]


def _runnable(line: str) -> str:
    """Drop the privilege-drop prefix — the single, documented substitution."""
    assert line.startswith(SUDO_PREFIX), f"write line no longer starts with {SUDO_PREFIX!r}: {line}"
    return line[len(SUDO_PREFIX) :]


def _as_parent_interpolated(line: str) -> str:
    """Rebuild the pre-#677 form from the shipped line: a quote flip.

    ``bash -c 'echo "..." >> "$1/pg_ident.conf"' _ "$PG_MAIN_DIR"`` (positional,
    payload single-quoted) becomes ``bash -c "echo '...' >> '$PG_MAIN_DIR/pg_ident.conf'"``
    (path interpolated into a double-quoted payload). Checked at authoring time
    against ``c8467036:install-venya-core.sh`` — the built text matched the
    pre-fix line quote for quote — which is why the vulnerable form is DERIVED
    here instead of typed into this file: it must never be committed.
    """
    head, sep, tail = line.partition("bash -c '")
    assert sep, f"write line is no longer a single-quoted bash -c payload: {line}"
    tail_marker = '\' _ "$PG_MAIN_DIR"'
    assert tail.endswith(tail_marker), f"positional tail changed: {line}"
    inner = tail[: -len(tail_marker)]
    flipped = inner.replace('"', "'").replace("$1/", "$PG_MAIN_DIR/")
    return f'{head}bash -c "{flipped}"'


def _run(command: str, pg_main_dir: Path, run_dir: Path) -> subprocess.CompletedProcess:
    """Run an extracted write command the way the installer calls it.

    ``PG_MAIN_DIR`` is set from an argv element — the installer holds it as a
    shell variable too — so the harness never performs the quoting that is under
    test. ``set -u`` only: the exit status of both shapes must stay observable.
    """
    script = 'set -u\nPG_MAIN_DIR="$1"\n' + command + "\n"
    return subprocess.run(
        ["bash", "-c", script, "bash", str(pg_main_dir)],
        cwd=str(run_dir),
        capture_output=True,
        text=True,
        check=False,
    )


class TestInstallerBashCCensus677:
    """#677 AC4 — the census over the whole shipped installer surface."""

    def test_census_no_interpolated_payload_lacks_a_door(self):
        """The census itself: every tracked ``*.sh``, every double-quoted payload.

        A site interpolating a value with no upstream door is flagged by name.
        After the fix the surface is clean: the two literal-URL sites carry no
        interpolation, ``venya-common.sh``'s ``${DNS_RESOLVER}`` probe sits behind
        its ``_venya_valid_ipv4`` door, and ``install-venya-core.sh`` carries no
        double-quoted payload at all.
        """
        files = _tracked_sh()
        assert files, "git ls-files returned no tracked *.sh — the census would be vacuous"
        offenders = {str(p.relative_to(REPO_ROOT)): _flagged(p) for p in files}
        offenders = {name: hits for name, hits in offenders.items() if hits}
        assert not offenders, f"bash -c payload interpolates an unguarded value: {offenders}"

    def test_census_can_fail_the_planted_prefixed_shape(self, tmp_path: Path):
        """AC2(a): the census must be able to go red — plant the pre-fix shape.

        The vulnerable text is rebuilt from the shipped line by a quote flip
        (never typed), planted in a scratch file with no door above it, and the
        SAME scan must report it. A scan that cannot fail is decoration.
        """
        planted = _as_parent_interpolated(_pg_ident_line())
        assert 'bash -c "' in planted and "$PG_MAIN_DIR" in planted
        fixture = tmp_path / "planted.sh"
        fixture.write_text("sudo -u postgres " + planted[len(SUDO_PREFIX) :] + "\n")
        hits = _flagged(fixture)
        assert hits, "the census did not flag the planted pre-fix shape"
        assert hits[0][2] == ["PG_MAIN_DIR"], f"census flagged the wrong variable: {hits}"

    def test_source_pin_the_write_is_the_positional_form(self):
        """Trip-wire: the AC1 mechanism stays visible in the shipped text."""
        line = _pg_ident_line()
        assert line.startswith(SUDO_PREFIX), "write no longer runs as the postgres superuser"
        payload = line[len(SUDO_PREFIX) :]
        assert payload.startswith("bash -c '"), f"payload is no longer single-quoted: {payload}"
        assert payload.endswith('\' _ "$PG_MAIN_DIR"'), f"directory is no longer passed as a positional: {payload}"
        assert '"$1/pg_ident.conf"' in payload, "the subshell no longer reads the dir from $1"
        # The idempotency guard the ticket requires to stay byte-identical.
        src = CORE.read_text()
        assert 'if ! grep -q "^venya_map venya venya_audit" "$PG_MAIN_DIR/pg_ident.conf" 2>/dev/null; then' in src

    def test_the_three_safe_sites_stay_byte_pinned(self):
        """AC2(d): the safe sites stay untouched, so a 'harden all four' sweep
        reddens instead of widening. ``install-venya-core.sh`` keeps its four
        single-quoted sites (two venv-user prompts, the migration payload, and
        the #677 peer-map write) and no double-quoted payload; the other files
        keep their literal/validated sites unchanged."""
        src = CORE.read_text()
        assert 'bash -c "' not in src, "a double-quoted payload reappeared in install-venya-core.sh"
        single = src.count("bash -c '")
        assert single == 4, f"expected exactly 4 single-quoted payloads in install-venya-core.sh, found {single}"
        venya_sites = [
            ln
            for ln in src.splitlines()
            if "bash -c '" in ln and ln.lstrip().startswith('sudo -u venya env PATH="$INSTALL_DIR/.venv/bin:$PATH"')
        ]
        assert len(venya_sites) == 3, (
            f"expected the 3 venv-user sites (two prompts + migration) byte-pinned, " f"found {len(venya_sites)}"
        )
        # The other shipped files keep their literal/validated sites unchanged.
        common = (REPO_ROOT / "venya-common.sh").read_text()
        assert (
            'bash -c "curl -LsSf https://astral.sh/uv/install.sh | sh"' in common
        ), "the literal uv site in venvya-common.sh moved — re-read it before any sweep"
        assert (
            'bash -c "exec 3<>/dev/tcp/${DNS_RESOLVER}/53"' in common
        ), "the validated DNS probe site moved — re-read the door pin before any sweep"
        executor = (REPO_ROOT / "install-venya-executor.sh").read_text()
        assert (
            "bash -c \"curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y\"" in executor
        ), "the literal rustup site in install-venya-executor.sh moved — re-read it before any sweep"

    def test_quoted_cluster_name_is_treated_literally(self, tmp_path: Path):
        """AC2(b): ``<ver>/ma'in`` exits 0 and writes the marker line literally —
        not ``rc=2`` with a bash quoting error."""
        run_dir = tmp_path / "run"
        cluster_dir = run_dir / "16" / "ma'in"
        cluster_dir.mkdir(parents=True)
        proc = _run(_runnable(_pg_ident_line()), cluster_dir, run_dir)
        conf = cluster_dir / "pg_ident.conf"
        assert proc.returncode == 0, f"quoted cluster name broke the write: {proc.stderr!r}"
        assert conf.is_file(), "pg_ident.conf was not written into the quote-bearing directory"
        assert (
            conf.read_text() == "venya_map venya venya_audit\n"
        ), f"the written line is not byte-identical to the shipped one: {conf.read_text()!r}"

    def test_ordinary_cluster_still_writes_the_same_line(self, tmp_path: Path):
        """AC1's observable-behaviour clause: an ordinary cluster gets the same
        ``venya_map venya venya_audit`` line, appended, idempotently shaped."""
        run_dir = tmp_path / "run"
        cluster_dir = run_dir / "16" / "main"
        cluster_dir.mkdir(parents=True)
        conf = cluster_dir / "pg_ident.conf"
        conf.write_text("# existing content\n")
        proc = _run(_runnable(_pg_ident_line()), cluster_dir, run_dir)
        assert proc.returncode == 0, f"ordinary cluster write failed: {proc.stderr!r}"
        assert conf.read_text() == "# existing content\nvenya_map venya venya_audit\n"

    def test_hostile_value_runs_nothing_and_the_differential_fires(self, tmp_path: Path):
        """AC2(c) plus its differential: the Cell-1 value executes NOTHING under
        the shipped form, and the same value under the pre-fix form DOES create
        the marker — so the cell above cannot pass on both shapes."""
        run_dir = tmp_path / "run"
        run_dir.mkdir()
        hostile = run_dir / ("X'; touch " + MARKER + "; echo '")
        shipped = _run(_runnable(_pg_ident_line()), hostile, run_dir)
        assert not (run_dir / MARKER).exists(), (
            f"the shipped form executed the planted value (rc={shipped.returncode} " f"stderr={shipped.stderr!r})"
        )
        prefired = _run(_runnable(_as_parent_interpolated(_pg_ident_line())), hostile, run_dir)
        assert (run_dir / MARKER).exists(), (
            f"the rebuilt pre-fix form did NOT execute the payload (rc={prefired.returncode} "
            f"stderr={prefired.stderr!r}) — the differential is vacuous"
        )
