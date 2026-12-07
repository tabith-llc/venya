# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#860 — the installer's .env must be sourceable to the SAME value pydantic reads.

The shipped writer emitted unquoted values; ``VENYA_FIDO2__RP_NAME=Venya Core`` carried a
space, so every operator road that did ``set -a; . /opt/venya/.env`` printed a
``command not found`` line and delivered an EMPTY value for the name (the ticket's
verbatim observation — measured there: rc 0 without ``set -e``, rc 127 with it). The
fix (#860) single-quotes every value the writer emits: a POSIX shell sources the file
and gets each value verbatim — single quotes expand nothing — and pydantic's dotenv
reader strips the surrounding single quotes and reads the SAME value, JSON arrays
intact. The writer block's comment states the rule once for both readers.

Cells (the house pattern: run the REAL shipped text, never a re-implementation; the
pre-fix shape is DERIVED by a quote flip and planted beside it):

1. the extracted writer block RUNS in a scratch dir; sourcing the file it wrote under
   ``set -eu`` is silent, and every value arrives verbatim — the AC2 check is the
   VALUE (``VENYA_FIDO2__RP_NAME`` equals ``Venya Core``), not the exit code;
2. pydantic reads the same file to the same values (AC3's product side);
3. the repair does not change what the product reads: the pre-fix UNQUOTED face and
   the shipped quoted face yield equal Settings values — pydantic was never broken,
   and the repair may not break it now;
4. the planted negative: the pre-fix RP_NAME line, quoted-flipped out of the shipped
   file, reddens under ``set -eu`` with the command-not-found shape, and loses the
   value silently without it — the cell above cannot pass on the old shape;
5. source pins: every writer value line (main block and admin block) carries its
   value in single quotes, and the predicate demonstrably fails on an unquoted line;
6. the installer's own stored-reuse parsers read BOTH shapes — a legacy unquoted
   stored line and the new quoted line extract to the same bytes (the #860 writer
   change touches the four read-back sites; a reuse path that mis-read the new
   shape would mis-rotate the passphrase).
"""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
CORE = REPO_ROOT / "install-venya-core.sh"

# Fixture values: each carries a space or a shell metacharacter — the class the
# ticket names. They travel through argv, so the harness never quotes what is under
# test (the 489/#530 pattern).
DB_PASSWORD = "p w$d`x"  # pragma: allowlist secret — a test fixture value, not a credential
PASSPHRASE = "my pass 860"
PEPPER = "pek per"
HOSTNAME = "core.example"

WRITER_START = 'rm -f "$INSTALL_DIR/.env"'
WRITER_END = '} > "$INSTALL_DIR/.env"'


def _writer_block() -> str:
    """The shipped .env writer block, extracted verbatim (never re-typed)."""
    src = CORE.read_text()
    start = src.index(WRITER_START)
    end = src.index(WRITER_END, start) + len(WRITER_END)
    return src[start:end]


def _run_writer(install_dir: Path) -> subprocess.CompletedProcess:
    """Run the extracted block with fixture values, then source the file it wrote
    under ``set -eu`` and print every value in brackets. The values arrive via argv."""
    script = (
        "set -u\n"
        'INSTALL_DIR="$1"\nVENYA_DB_PASSWORD="$2"\nDB_PASSPHRASE="$3"\n'
        'CORE_HOSTNAME="$4"\nRECOVERY_PEPPER="$5"\n' + _writer_block() + '\nset -a\n. "$INSTALL_DIR/.env"\nset +a\n'
        "printf 'RP=[%s]\\nORIGINS=[%s]\\nURL=[%s]\\nPASS=[%s]\\nPEPPER=[%s]\\n"
        "RPID=[%s]\\nHOST=[%s]\\nDBURL=[%s]\\n' "
        '"$VENYA_FIDO2__RP_NAME" "$VENYA_CORS__ORIGINS" "$VENYA_DB_URL" "$VENYA_DB__PASSPHRASE" '
        '"$VENYA_RECOVERY_CODE_PEPPER" "$VENYA_FIDO2__RP_ID" "$VENYA_HOST" "$VENYA_DB__DATABASE_URL"\n'
    )
    return subprocess.run(
        ["bash", "-c", script, "bash", str(install_dir), DB_PASSWORD, PASSPHRASE, HOSTNAME, PEPPER],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )


def _fields(proc: subprocess.CompletedProcess) -> dict[str, str]:
    out = {}
    for chunk in proc.stdout.split("\n"):
        m = re.match(r"([A-Z]+)=\[(.*)\]$", chunk)
        if m:
            out[m.group(1)] = m.group(2)
    return out


def _write_shipped_env(install_dir: Path) -> Path:
    """Run the shipped writer into ``install_dir``; return the written .env path."""
    install_dir.mkdir(parents=True, exist_ok=True)
    proc = _run_writer(install_dir)
    assert proc.returncode == 0, proc.stderr
    env_file = install_dir / ".env"
    assert env_file.is_file(), "the writer block produced no .env"
    return env_file


#: The pydantic face runs in a SUBPROCESS with VENYA_ENV_DIR set before the import:
#: ServerConfig's env_file path is fixed at class-definition time (config.py reads the
#: variable inside SettingsConfigDict), so an in-process monkeypatch after import
#: cannot redirect it — the 843 probe pattern, for the same reason.
PROBE_PY = """
import json, os, sys
from server.config import ServerConfig

cfg = ServerConfig()
print(json.dumps({
    "rp_name": cfg.fido2.rp_name,
    "origins": cfg.cors.origins,
    "pepper_len": len(cfg.recovery_code_pepper),
}))
"""


def _pydantic_read(env_dir: Path) -> dict:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(env_dir),
        "PYTHONPATH": os.environ.get("PYTHONPATH", ""),
        "VENYA_ENV_DIR": str(env_dir),
    }
    script = env_dir / "probe.py"
    script.write_text(PROBE_PY, encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(script)],
        cwd=str(env_dir),
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    return json.loads(proc.stdout.strip().splitlines()[-1])


class TestInstallerEnvQuoted860:
    """#860 — sourceable values, same bytes for both readers, plant reddens."""

    def test_sourcing_is_silent_and_every_value_arrives_verbatim(self, tmp_path: Path):
        """AC2 — the check is the VALUE, not the exit code. Under ``set -eu`` the
        source is silent (the pre-fix shape aborted here) and every value lands:
        RP_NAME equals 'Venya Core', the JSON origins intact for the shell, and the
        space-and-metacharacter password/passphrase/pepper verbatim."""
        proc = _run_writer(tmp_path)
        assert proc.stderr == "", f"sourcing printed to stderr: {proc.stderr!r}"
        f = _fields(proc)
        assert f.get("RP") == "Venya Core", f
        assert f.get("ORIGINS") == f'["https://{HOSTNAME}"]', f
        assert f.get("URL") == f"postgresql://venya:{DB_PASSWORD}@localhost/venya", f
        assert f.get("PASS") == PASSPHRASE, f
        assert f.get("PEPPER") == PEPPER, f
        assert f.get("RPID") == HOSTNAME, f
        assert f.get("HOST") == "127.0.0.1", f
        assert f.get("DBURL") == "postgresql://venya_audit@/venya?host=/var/run/postgresql", f

    def test_pydantic_reads_the_same_values(self, tmp_path: Path):
        """AC3's product side: ServerConfig on the written file reads the same
        values the shell got — the repair changed the file's shape, not its meaning."""
        _write_shipped_env(tmp_path)
        read = _pydantic_read(tmp_path)
        assert read["rp_name"] == "Venya Core", read
        assert read["origins"] == [f"https://{HOSTNAME}"], read

    def test_repair_does_not_change_what_the_product_reads(self, tmp_path: Path):
        """AC3's paired half: the PRE-FIX face (values unquoted — pydantic was never
        broken by them) and the shipped face yield EQUAL Settings values. A repair
        that re-spelled, truncated or dropped a value reddens here."""
        shipped_file = _write_shipped_env(tmp_path / "shipped")
        shipped_text = shipped_file.read_text()
        # The pre-fix shape, DERIVED: strip the writer's single-quote layer.
        preface = re.sub(r"^([A-Z0-9_]+)='(.*)'$", r"\1=\2", shipped_text, flags=re.MULTILINE)
        assert preface != shipped_text, "the quote flip changed nothing — the differential is vacuous"
        assert "VENYA_FIDO2__RP_NAME=Venya Core\n" in preface, "the flipped face lost the space-bearing value"
        pre_dir = tmp_path / "preface"
        pre_dir.mkdir()
        (pre_dir / ".env").write_text(preface)

        read_before = _pydantic_read(pre_dir)
        read_after = _pydantic_read(tmp_path / "shipped")
        want = {"rp_name": "Venya Core", "origins": [f"https://{HOSTNAME}"]}
        for face in (read_before, read_after):
            assert {k: face[k] for k in want} == want, face
        assert read_before == read_after, "the repair changed what the product reads"

    def test_planted_unquoted_line_reddens_with_command_not_found(self, tmp_path: Path):
        """The spec's paired negative, planted: the pre-fix RP_NAME line, quoted-flipped
        out of the shipped file. Under ``set -eu`` the source ABORTS with the ticket's
        command-not-found shape; without ``-e`` it returns 0 and the value is EMPTY —
        the silent-loss half the ticket measured. The AC2 cell cannot pass on this shape."""
        env_file = _write_shipped_env(tmp_path)
        shipped = env_file.read_text()
        planted = shipped.replace("VENYA_FIDO2__RP_NAME='Venya Core'", "VENYA_FIDO2__RP_NAME=Venya Core")
        assert planted != shipped, "the plant changed nothing — the negative is vacuous"
        env_file.write_text(planted)
        strict = subprocess.run(
            [
                "bash",
                "-c",
                'set -eu; set -a; . "$1"; set +a; printf "[%s]" "$VENYA_FIDO2__RP_NAME"',
                "bash",
                str(env_file),
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        assert strict.returncode != 0, "the planted unquoted line did NOT abort under set -eu"
        assert "command not found" in strict.stderr, strict.stderr
        assert "Core" in strict.stderr, strict.stderr
        loose = subprocess.run(
            ["bash", "-c", 'set -a; . "$1"; set +a; printf "[%s]" "$VENYA_FIDO2__RP_NAME"', "bash", str(env_file)],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        assert loose.stdout.strip() == "[]", f"the value was supposed to be LOST silently, got {loose.stdout!r}"

    def test_every_writer_value_is_single_quoted(self):
        """The source pin: every value line the writer emits (main block + admin
        block) carries its value between single quotes — the shape stated once in the
        block's comment. The predicate demonstrably fails on an unquoted line (the
        planted half below), so the pin can go red."""
        src = CORE.read_text()
        # The shipped writer's lines: main block (8) + admin block (3), all of the
        # form `printf "VENYA_<NAME>=...`.
        shipped_writers = [ln for ln in src.splitlines() if re.match(r'\s*printf "VENYA_[A-Z0-9_]+=', ln)]
        assert len(shipped_writers) >= 11, f"expected the 8+3 writer lines, found {len(shipped_writers)}"
        for ln in shipped_writers:
            assert "='" in ln and "'\\n\"" in ln, f"writer value not single-quoted: {ln.strip()}"
        # The predicate's negative control: the pre-fix spelling fails it.
        unfixed = """    printf 'VENYA_FIDO2__RP_NAME=Venya Core\\n'"""
        assert not ("='" in unfixed and "'\\n\"" in unfixed), "the pin cannot fail — decoration"

    def test_reuse_parsers_read_both_shapes(self, tmp_path: Path):
        """The #860 writer change touches the installer's four stored-reuse read-back
        sites; the parsers must read a LEGACY unquoted stored line and the NEW quoted
        line to the same bytes. The parser text is extracted from the shipped script,
        never re-typed."""
        src = CORE.read_text()
        # Passphrase site: the sed line plus its paired-quote strip, verbatim.
        p_start = src.index("STORED_DB_PASSPHRASE=$(sed")
        p_end = src.index("esac", p_start) + len("esac")
        passphrase_parser = src[p_start:p_end]
        # URL site: the quote-optional sed line, verbatim.
        url_line = next(ln.strip() for ln in src.splitlines() if "VENYA_DB_URL='?postgresql" in ln and "sed -nE" in ln)
        for stored_line, expect in [
            ("VENYA_DB__PASSPHRASE=legacy value", "legacy value"),
            ("VENYA_DB__PASSPHRASE=' test pass 860 '", " test pass 860 "),
        ]:
            env = tmp_path / ".env"
            env.write_text(stored_line + "\n")
            script = 'set -u\nSTORED_ENV_FILE="$1"\n' + passphrase_parser + '\nprintf "[%s]" "$STORED_DB_PASSPHRASE"\n'
            proc = subprocess.run(
                ["bash", "-c", script, "bash", str(env)],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            assert proc.returncode == 0, proc.stderr
            assert proc.stdout == f"[{expect}]", f"passphrase site read {proc.stdout!r}, want [{expect}]"
        for stored_line, expect in [
            (
                "VENYA_DB_URL=postgresql://venya:old@localhost/venya",  # pragma: allowlist secret — fixture URL shape
                "old",
            ),
            (
                "VENYA_DB_URL='postgresql://venya:p w@localhost/venya'",
                "p w",
            ),  # pragma: allowlist secret — fixture URL shape
        ]:
            env = tmp_path / ".env"
            env.write_text(stored_line + "\n")
            script = 'set -u\nSTORED_ENV_FILE="$1"\n' + url_line + '\nprintf "[%s]" "$VENYA_DB_PASSWORD"\n'
            proc = subprocess.run(
                ["bash", "-c", script, "bash", str(env)],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            assert proc.returncode == 0, proc.stderr
            assert proc.stdout == f"[{expect}]", f"URL site read {proc.stdout!r}, want [{expect}]"
