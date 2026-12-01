# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#843 — the core installer does not carry a key the shipped model refuses.

``iid 842`` removed ``VENYA_SIEM__CLIENT_CERT_PATH`` and ``VENYA_SIEM__CLIENT_KEY_PATH`` from
``core.siem_stream.SiemStreamConfig``, and that section keeps ``extra="forbid"`` (its own docstring
states why), so a line naming either one is no longer tuning a run may keep — it is a config that
will not load. At ``b17185c8`` the opposite happened: an install over a bed holding the legacy pair
printed ``Preserved 5 operator-added EnvironmentFile key(s)``, printed ``Installation verified
successfully``, and the core then died on every start (report 486 §1; ask 2097 B1). This leg ships
the reconciliation the ask named: both carriers drop those names, say so in the open, and leave the
operator's lines in a copy.

Two carriers, because the core reads both:

* ``$INSTALL_DIR/.env`` — pydantic's own ``env_file`` (`server.config.ServerConfig`).
* ``/etc/venya/venya-core.env`` — the unit's ``EnvironmentFile``, which is where the pair sat.

Harness: the #684/#841/#824/#845 idiom — lift the REAL block out of the shipped script between
unique anchors, rebase its paths into ``tmp_path``, run it under ``set -u``. No VM, no sudo,
nothing outside the tmpdir. The record path is overridden by the harness because the shipped value
is an absolute system path; a static cell pins that value separately.

**What this file does not pin.** The before-the-restart model probe and the alive gate are the other
two arms of the same ask, and both need a live ``server.config`` import — they are exercised in
``packages/server/tests/test_installer_probe_and_alive_843.py``.
"""

import subprocess
from pathlib import Path

from tests.test_installer_admin_cert_env_684 import PASSPHRASE_KEYS, REPO_ROOT, _source

INSTALLER = REPO_ROOT / "install-venya-core.sh"

#: The two names `iid 842` removed, spelled the way an armed bed wrote them.
REFUSED_CERT = "VENYA_SIEM__CLIENT_CERT_PATH"
REFUSED_KEY = "VENYA_SIEM__CLIENT_KEY_PATH"
REFUSED_PAIR = f"{REFUSED_CERT}=/etc/venya/siem/sender.pem\n{REFUSED_KEY}=/etc/venya/siem/sender.key\n"

#: An ordinary operator key: the paired negative. It must survive every cell in this file.
OPERATOR_LINE = "VENYA_SIEM_EXPORT_ENABLED=true"
TUNING_LINE = "VENYA_SESSION__ACCESS_TOKEN_TTL=28800"

# --- anchors of the shipped script ---------------------------------------------------------------
DECL_START = "# --- Keys this release refuses"
DECL_END = 'ENV_KEYS_DROPPED_SOURCES=""'
ENV_REGION_START = 'MANAGED_ENV_KEYS="VENYA_HOST'
ENV_REGION_END = (
    'info "Preserved $(printf \'%s\\n\' "$PRESERVED_ENV_LINES" | wc -l) operator-added .env key(s) '
    'across regeneration."\nfi'
)
CARRIER_START = "# --- Carry the operator's own keys across this rewrite"
CARRIER_END = "# Finding 244, the other half"
LIVE_PATH = "/etc/venya/venya-core.env"
LIVE_RECORD = "/etc/venya/venya-core-refused-keys.env"

#: The carrier face an armed admin-mTLS bed leaves: two passphrases, one operator comment, one
#: operator key that still loads, and the refused pair.
CARRIER_ON_FACE = (
    f"{PASSPHRASE_KEYS[0]}=root-pp-843\n"
    f"{PASSPHRASE_KEYS[1]}=admin-pp-843\n"
    "# a note the operator wrote\n"
    f"{OPERATOR_LINE}\n"
    f"{REFUSED_PAIR}"
)


def _declarations() -> str:
    src = _source()
    assert src.count(DECL_START) == 1, "the refused-key declaration block is not unique"
    assert src.count(DECL_END) == 1, "the refused-key declaration block has no unique end"
    region = src[src.index(DECL_START) : src.index(DECL_END, src.index(DECL_START)) + len(DECL_END)]
    for name in (REFUSED_CERT, REFUSED_KEY):
        assert name in region, f"the shipped refused list no longer names {name}: {region}"
    return region


def _env_region() -> str:
    """The shipped ``.env`` carrier, rebased by the harness's own path variables."""
    src = _source()
    assert src.count(ENV_REGION_START) == 1, "the .env carrier start anchor is not unique"
    assert src.count(ENV_REGION_END) == 1, "the .env carrier end anchor is not unique"
    return src[src.index(ENV_REGION_START) : src.index(ENV_REGION_END) + len(ENV_REGION_END)]


def _carrier_region() -> str:
    """The shipped EnvironmentFile carrier plus the dropped-key record, paths rebased."""
    src = _source()
    assert src.count(CARRIER_START) == 1, "the carrier start anchor is not unique"
    assert src.count(CARRIER_END) == 1, "the carrier end anchor is not unique"
    i = src.index(CARRIER_START)
    region = src[i : src.index(CARRIER_END, i)]
    assert region.count(LIVE_PATH) > 1, "the carrier block no longer names the live path it merges"
    assert "$ENV_KEYS_DROPPED_FILE" in region, "the dropped-key record left the carrier block"
    out = region.replace(LIVE_PATH, '"$ENVF"')
    for verb in ("chown root:venya", "chown venya:venya"):
        out = out.replace(verb, "true")
    assert "chmod 0640" in out and "chmod 0600" in out, "a mode pin left the block"
    return out


def _script(tmp_path: Path) -> Path:
    """Declarations, then the two carriers in shipped order (``.env`` first, unit carrier second).

    The order is the shipped order and it matters: the record file is written once, at the end of
    the carrier block, from the accumulator both carriers feed.
    """
    body = (
        "set -uo pipefail\n"
        'info()  { echo "[INFO]  $*"; }\n'
        'warn()  { echo "[WARN]  $*"; }\n'
        'error() { echo "[ERROR] $*"; }\n'
        f'ENVF="{tmp_path / "venya-core.env"}"\n'
        f'RECF="{tmp_path / "venya-core-refused-keys.env"}"\n'
        f'STORED_ENV_FILE="{tmp_path / "dot-env"}"\n'
        f'INSTALL_DIR="{tmp_path}"\n'
        'ADMIN_MTLS_ENABLED="true"\n'
        'ADMIN_CERT_DIR="/etc/venya/admin"\n'
        'ADMIN_CA_DIR="/etc/venya/admin-ca"\n'
        'ADMIN_IDENTITY="admin-843"\n'
        'CORE_HOSTNAME="core.test"\n'
        'VENYA_DB_PASSWORD="db-pw-843"\n'  # pragma: allowlist secret
        'DB_PASSPHRASE="db-pp-843"\n'  # pragma: allowlist secret
        'RECOVERY_PEPPER="pepper-843"\n'  # pragma: allowlist secret
        'CA_KEY_PASSPHRASE="root-pp-843"\n'  # pragma: allowlist secret
        'ADMIN_CA_PASSPHRASE="admin-pp-843"\n'  # pragma: allowlist secret
        f"{_declarations()}\n"
        # The shipped record path is an absolute system path; the harness points it in here.
        'ENV_KEYS_DROPPED_FILE="$RECF"\n'
        f"{_env_region()}\n"
        f"{_carrier_region()}\n"
        'echo "REACHED_END=1"\n'
    )
    script = tmp_path / "run.sh"
    script.write_text(body, encoding="utf-8")
    return script


def _run(tmp_path: Path, *, carrier: str | None, dot_env: str | None):
    """Run both shipped carriers over the given incumbent faces."""
    if carrier is not None:
        (tmp_path / "venya-core.env").write_text(carrier, encoding="utf-8")
    if dot_env is not None:
        (tmp_path / "dot-env").write_text(dot_env, encoding="utf-8")
    proc = subprocess.run(
        ["/bin/bash", str(_script(tmp_path))],
        cwd=str(tmp_path),
        env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)},
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    return proc, tmp_path / "venya-core.env", tmp_path / ".env"


class TestTheEnvironmentFileCarrierDropsTheRefusedPair:
    """Arm 1 on the carrier where the estate bed actually carried the pair."""

    def test_a_carrier_holding_the_pair_does_not_pass_it_on(self, tmp_path):
        proc, envf, _dot = _run(tmp_path, carrier=CARRIER_ON_FACE, dot_env=None)
        out = proc.stdout + proc.stderr
        assert proc.returncode == 0, out
        written = envf.read_text(encoding="utf-8")
        assert REFUSED_CERT not in written, written
        assert REFUSED_KEY not in written, written
        assert "sender.pem" not in written, "a dropped value leaked back into the carrier"

    def test_the_run_says_what_it_removed_and_where_the_copy_is(self, tmp_path):
        proc, _envf, _dot = _run(tmp_path, carrier=CARRIER_ON_FACE, dot_env=None)
        out = proc.stdout + proc.stderr
        notes = [ln for ln in out.splitlines() if "Removed" in ln and "carried keys" in ln]
        assert len(notes) == 1, out
        assert REFUSED_CERT in notes[0] and REFUSED_KEY in notes[0], notes[0]
        assert "iid 842" in notes[0], "the sentence names the change that removed the pair"
        assert "venya-core-refused-keys.env" in notes[0], "and it names where the copy lives"

    def test_the_operator_lines_are_kept_in_the_copy_and_nowhere_else(self, tmp_path):
        proc, envf, _dot = _run(tmp_path, carrier=CARRIER_ON_FACE, dot_env=None)
        assert proc.returncode == 0, proc.stdout + proc.stderr
        records = sorted(tmp_path.glob("*refused-keys.env"))
        assert len(records) == 1, [p.name for p in records]
        text = records[0].read_text(encoding="utf-8")
        assert f"{REFUSED_CERT}=/etc/venya/siem/sender.pem" in text, text
        assert f"{REFUSED_KEY}=/etc/venya/siem/sender.key" in text, text
        assert OPERATOR_LINE in envf.read_text(encoding="utf-8"), "a key that still loads must travel"

    def test_the_preserved_count_excludes_the_dropped_names(self, tmp_path):
        """The `Preserved N` line is a promise about the unit; a refused name in it is a lie."""
        proc, _envf, _dot = _run(tmp_path, carrier=CARRIER_ON_FACE, dot_env=None)
        out = proc.stdout + proc.stderr
        lines = [ln for ln in out.splitlines() if "operator-added EnvironmentFile key(s)" in ln]
        assert len(lines) == 1, out
        assert "Preserved 1 " in lines[0], lines[0]
        assert REFUSED_CERT not in lines[0] and REFUSED_KEY not in lines[0], lines[0]

    def test_paired_negative_a_carrier_without_the_pair_keeps_everything_and_says_nothing(self, tmp_path):
        carrier = f"{PASSPHRASE_KEYS[0]}=root-pp-843\n{OPERATOR_LINE}\nPYTHONHASHSEED=1\n"
        proc, envf, _dot = _run(tmp_path, carrier=carrier, dot_env=None)
        out = proc.stdout + proc.stderr
        assert proc.returncode == 0, out
        assert "Removed" not in out, "the drop sentence is about a drop, not about every run"
        written = envf.read_text(encoding="utf-8")
        assert OPERATOR_LINE in written and "PYTHONHASHSEED=1" in written, written
        assert not list(tmp_path.glob("*refused-keys.env")), "no drop, no record file"

    def test_the_record_is_0600_when_it_is_written(self, tmp_path):
        proc, _envf, _dot = _run(tmp_path, carrier=CARRIER_ON_FACE, dot_env=None)
        assert proc.returncode == 0, proc.stdout + proc.stderr
        records = sorted(tmp_path.glob("*refused-keys.env"))
        assert len(records) == 1
        assert (records[0].stat().st_mode & 0o777) == 0o600, oct(records[0].stat().st_mode)


class TestTheDotEnvCarrierDropsTheRefusedPair:
    """Arm 1 on the pydantic face, which is the one the model reads as a file."""

    def test_a_dot_env_holding_the_pair_does_not_pass_it_on(self, tmp_path):
        proc, _envf, dot = _run(tmp_path, carrier=None, dot_env=f"{TUNING_LINE}\n{REFUSED_PAIR}")
        assert proc.returncode == 0, proc.stdout + proc.stderr
        written = dot.read_text(encoding="utf-8")
        assert REFUSED_CERT not in written and REFUSED_KEY not in written, written
        assert TUNING_LINE in written, "the tuning key must still travel"

    def test_the_drop_is_reported_from_this_carrier_too(self, tmp_path):
        proc, _envf, _dot = _run(tmp_path, carrier=None, dot_env=f"{REFUSED_CERT}=x.pem\n")
        out = proc.stdout + proc.stderr
        notes = [ln for ln in out.splitlines() if "Removed" in ln and "carried keys" in ln]
        assert len(notes) == 1, out
        assert REFUSED_CERT in notes[0], notes[0]
        records = sorted(tmp_path.glob("*refused-keys.env"))
        assert len(records) == 1, "the copy is written whatever carrier the line came from"

    def test_paired_negative_a_clean_dot_env_reports_no_drop(self, tmp_path):
        proc, _envf, _dot = _run(tmp_path, carrier=None, dot_env=f"{TUNING_LINE}\n")
        out = proc.stdout + proc.stderr
        assert proc.returncode == 0, out
        assert "Removed" not in out, out
        assert not list(tmp_path.glob("*refused-keys.env")), out


class TestTheRegionWasLiftedNotInvented:
    """The harness itself: a silent rename in the script must fail here, not quietly."""

    def test_every_anchor_is_unique_in_the_shipped_script(self):
        src = _source()
        for anchor in (
            DECL_START,
            DECL_END,
            ENV_REGION_START,
            ENV_REGION_END,
            CARRIER_START,
            CARRIER_END,
        ):
            assert src.count(anchor) == 1, f"anchor not unique: {anchor!r}"

    def test_the_record_path_is_the_one_the_script_declares(self):
        src = _source()
        assert f'ENV_KEYS_DROPPED_FILE="{LIVE_RECORD}"' in src, "the record path moved; re-read this cell"

    def test_the_record_is_written_inside_the_carrier_block(self):
        src = _source()
        write = src.index('printf \'%s\\n\' "$ENV_KEYS_DROPPED" > "$ENV_KEYS_DROPPED_FILE"')
        assert (
            src.index(CARRIER_START) < write < src.index(CARRIER_END)
        ), "the record left the carrier block, so the lifted region no longer proves it"

    def test_the_refused_names_are_not_added_to_the_managed_list(self):
        """#843 must not have widened `MANAGED_ENV_KEYS` to hide the pair. A managed name is one the
        template writes; neither refused name is, and conflating them would let a future reader
        think the installer owns a key it deliberately removes."""
        src = _source()
        managed_lines = [ln for ln in src.splitlines() if ln.startswith("MANAGED_ENV_KEYS=")]
        assert len(managed_lines) == 1, managed_lines
        managed = managed_lines[0]
        assert REFUSED_CERT not in managed and REFUSED_KEY not in managed, managed
