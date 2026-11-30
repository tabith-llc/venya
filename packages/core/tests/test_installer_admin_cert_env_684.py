# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#684 estate bug A — the installer names the admin credential to its own daemon.

``install-venya-core.sh`` mints the machine-plane admin credential at
``$ADMIN_CERT_DIR/admin.crt`` (0644 under a 0700 ``venya:venya`` directory), prints that exact path in
the executor-enrollment banner at the end of the run, and told the core's own daemon nothing. The
server gate is env-only — ``server/admin_registry.py`` ``ingest_admin_credential`` reads
``os.environ[VENYA_ADMIN_CERT]`` and the #565 site-1 seam
(``test_site1_destination_seam_565.py::test_shipped_server_source_names_no_leaf_destination``)
forbids any file under ``packages/server/src`` from naming a delivered-leaf path — so a
``DEFAULT_ADMIN_CERT_PATH`` fallback in the server is not available by ruling, not by taste. Measured on
the estate at ``e31e2cef`` (leg 1911): after a successful register remedy the boot still printed
*"VENYA_ADMIN_CERT is not set, so this core has no admin credential on disk to register"*, because no
shipped writer put that variable anywhere the daemon reads.

This file holds the three things that make the fix stay fixed: the line exists in the gate that mints
the file it points at, it is owned (declared managed) so re-runs replace it rather than stack it behind
the value systemd will honour, and the knob-off face writes no pointer to a credential that was never
minted. Harness is the #244/#824 idiom: lift the REAL carrier region out of the shipped script between
unique anchors, rebase its path into a tmpdir, run it under ``set -u``, twice over.

**Precedence, stated because it is load-bearing.** systemd reads an ``EnvironmentFile`` top to bottom and
the LAST assignment wins (measured on this box, systemd 259: two spellings of one key gave the service
the later value both ways round). The managed writes run before the carried re-append, so an un-owned key
would let an incumbent line outrank this run's value. That is why the new key joins
``CORE_ENV_KEYS_MANAGED`` *conditionally*: with admin mTLS on this run owns the pointer (it minted the
credential), and with the knob off it does not, so an operator's own ``VENYA_ADMIN_CERT`` is carried and
untouched either way. Since #841 the pair joins that list together — ``APIClient.__init__`` refuses
either name alone, so a carrier that owned one half and left the other to be carried would let a stale
key outrank the credential this run minted. Since #845 the admin passphrase joins it too: it is written
inside the same gate, so declaring it managed on every face made an admin-mTLS-OFF run delete the one
value the next default run needs. The pair's own cells are in
``test_installer_core_env_admin_pair_841.py``; the faces this file pins now carry both names.
"""

import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
INSTALLER = REPO_ROOT / "install-venya-core.sh"

CARRIER_START = "# --- Carry the operator's own keys across this rewrite"
CARRIER_END = "chmod 0640 /etc/venya/venya-core.env"
LIVE_PATH = "/etc/venya/venya-core.env"
CARRY_HEADER = "# --- operator-added keys preserved across re-run (installer) ---"

ADMIN_CERT_ENV = "VENYA_ADMIN_CERT"
#: The value the mint writes and the banner prints, in one place so a drift is a red cell.
ADMIN_CERT_VALUE = "/etc/venya/admin/admin.crt"
ADMIN_CERT_LINE = f"{ADMIN_CERT_ENV}={ADMIN_CERT_VALUE}"
#: #841: the credential has no use on its own. `APIClient.__init__` refuses either name alone, so the
#: carrier that gained the pointer in #684 gained the key beside it. The pair's own cells live in
#: `test_installer_core_env_admin_pair_841.py`; the faces THIS file pins carry both names.
ADMIN_KEY_ENV = "VENYA_ADMIN_KEY"
ADMIN_KEY_LINE = f"{ADMIN_KEY_ENV}=/etc/venya/admin/admin.key"
PASSPHRASE_KEYS = ("VENYA_CA_KEY_PASSPHRASE", "VENYA_ADMIN_CA_KEY_PASSPHRASE")
ROOT_PP = "installer-root-pp-1912"
ADMIN_PP = "installer-admin-pp-1912"
PAIR_NAMES = (ADMIN_CERT_ENV, ADMIN_KEY_ENV)
#: The whole face an admin-mTLS run writes, in order: the two passphrases, then both halves of the
#: pair. A census rather than a sample, so a stacked or dropped line reddens either file that reads it.
FULL_FACE = [
    f"{PASSPHRASE_KEYS[0]}={ROOT_PP}",
    f"{PASSPHRASE_KEYS[1]}={ADMIN_PP}",
    ADMIN_CERT_LINE,
    ADMIN_KEY_LINE,
]


def _source() -> str:
    return INSTALLER.read_text(encoding="utf-8")


def _carrier_region() -> str:
    """The shipped carrier block, path rebased into the tmpdir; every swap must land."""
    src = _source()
    assert src.count(CARRIER_START) == 1, f"carrier start anchor not unique: {CARRIER_START!r}"
    assert src.count(CARRIER_END) == 1, f"carrier end anchor not unique: {CARRIER_END!r}"
    i = src.index(CARRIER_START)
    region = src[i : src.index(CARRIER_END, i) + len(CARRIER_END)]
    assert region.count(LIVE_PATH) > 1, "the carrier block no longer names the live path it merges"
    out = region.replace(LIVE_PATH, '"$ENVF"').replace("chown root:venya", "true")
    assert 'ADMIN_CERT_DIR="/etc/venya/admin"' not in out, "the block stopped relying on the caller"
    return out


_SCRIPT = (
    "set -uo pipefail\n"
    'info()  { echo "[INFO]  $*"; }\n'
    'warn()  { echo "[WARN]  $*"; }\n'
    'error() { echo "[ERROR] $*"; }\n'
    'ENVF="$1"\n'
    'ADMIN_MTLS_ENABLED="${2:-true}"\n'
    'ADMIN_CERT_DIR="/etc/venya/admin"\n'
    f'CA_KEY_PASSPHRASE="{ROOT_PP}"\n'
    f'ADMIN_CA_PASSPHRASE="{ADMIN_PP}"\n'
    "{REGION}\n"
    'echo "REACHED_END=1"\n'
).replace("{REGION}", _carrier_region())


def _run(tmp_path: Path, carrier: str | None, *, admin_mtls: str = "true", times: int = 1):
    """Re-run the shipped block `times` over `carrier` (None = no file at that path)."""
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


def _written(tmp_path: Path) -> str:
    return (tmp_path / "venya-core.env").read_text(encoding="utf-8")


class TestThePointerIsWritten:
    """The named road: an installer-created core's daemon is told where its credential is."""

    def test_the_managed_writes_carry_exactly_one_admin_cert_line(self, tmp_path):
        """The carrier's whole face, both halves of the pair, one line each (#841 census).

        Both admin names are pinned here as well as in the #841 file: this cell IS the shipped face,
        and a face that grew a line in silence is the defect this family of cells exists to catch.
        """
        proc = _run(tmp_path, None)
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert "REACHED_END=1" in proc.stdout, proc.stdout
        written = _written(tmp_path)
        assert written.splitlines() == FULL_FACE, written
        for env_name in PAIR_NAMES:
            assert written.count(f"{env_name}=") == 1, written

    def test_running_the_installer_twice_does_not_stack_the_line(self, tmp_path):
        """Ownership proof: the second run replaces its own line, it does not add a second.

        A stack would be worse than a duplicate here: the carried copy lands AFTER the managed write,
        and systemd honours the last assignment, so the value that wins would be whichever line an
        earlier run or hand left behind rather than this run's mint.
        """
        procs = _run(tmp_path, None, times=2)
        assert all(p.returncode == 0 for p in procs), [p.stdout + p.stderr for p in procs]
        written = _written(tmp_path)
        for env_name in PAIR_NAMES:
            assert written.count(f"{env_name}=") == 1, written
        assert written.splitlines() == FULL_FACE, written
        assert CARRY_HEADER not in written, written

    def test_an_incumbent_admin_cert_line_is_owned_not_carried(self, tmp_path):
        """A pointer a previous run wrote is this script's line, so it is rewritten, not carried."""
        incumbent = ADMIN_CERT_LINE + "\n"
        proc = _run(tmp_path, incumbent)
        assert proc.returncode == 0, proc.stdout + proc.stderr
        written = _written(tmp_path)
        assert written.count(f"{ADMIN_CERT_ENV}=") == 1, written
        assert ADMIN_CERT_LINE in written, written
        assert CARRY_HEADER not in written, written
        assert "operator-added" not in proc.stdout, proc.stdout


class TestTheKnobOffFaceWritesNoPointer:
    """Paired negative (root §2): no mint, no pointer to a file that is not there."""

    def test_admin_mtls_off_writes_no_admin_cert_line(self, tmp_path):
        proc = _run(tmp_path, None, admin_mtls="false")
        assert proc.returncode == 0, proc.stdout + proc.stderr
        written = _written(tmp_path)
        for env_name in PAIR_NAMES:
            assert env_name not in written, written
        assert f"{PASSPHRASE_KEYS[0]}={ROOT_PP}" in written, written

    def test_admin_mtls_off_carries_an_operators_own_pointer_untouched(self, tmp_path):
        """The knob-off run does not own this key, so it neither writes it nor drops it.

        An operator who points the daemon at a credential they carry (docs/win11-admin-cert.md) keeps
        that line byte-for-byte, in the carried section, after the managed writes: this run minted
        nothing, so it has nothing to say about where the credential lives.
        """
        operator_line = f"{ADMIN_CERT_ENV}=/home/venya/carried-admin.crt"
        proc = _run(tmp_path, operator_line + "\n", admin_mtls="false")
        assert proc.returncode == 0, proc.stdout + proc.stderr
        written = _written(tmp_path)
        assert operator_line in written, written
        assert written.count(f"{ADMIN_CERT_ENV}=") == 1, written
        assert ADMIN_CERT_LINE not in written, written

    def test_admin_mtls_on_replaces_a_borrowed_pointer_with_the_minted_path(self, tmp_path):
        """And the opposite face, so the ownership rule is stated in both directions.

        With the plane on, this run minted ``$ADMIN_CERT_DIR/admin.crt``, so a hand-set pointer to some
        other file is not carried: keeping it would leave the daemon registering a credential this core
        never minted while the banner names the one it did.
        """
        proc = _run(tmp_path, f"{ADMIN_CERT_ENV}=/home/venya/carried-admin.crt\n")
        assert proc.returncode == 0, proc.stdout + proc.stderr
        written = _written(tmp_path)
        assert "/home/venya/carried-admin.crt" not in written, written
        assert written.count(f"{ADMIN_CERT_ENV}=") == 1, written
        assert ADMIN_CERT_LINE in written, written
        assert "operator-added" not in proc.stdout, proc.stdout


class TestTheOrderAndTheOwnerArePinned:
    """What an executed fragment cannot show: where in the shipped script this line lives."""

    def test_the_admin_cert_write_sits_in_the_same_gate_as_the_admin_passphrase(self):
        """The gate that mints the credential is the gate that names it — walking out from the write.

        The script opens this same condition nine times, so the cell locates the printf and reads its
        OWN enclosing block backwards to the nearest gate line and forwards to the nearest ``fi``; a
        pointer parked outside the gate (or inside a different one) reddens here. #841 walked the key
        line through this same gate: two names split across two blocks are not a pair.
        """
        src = _source()
        lines = src.splitlines()
        at = next(i for i, ln in enumerate(lines) if f"printf '{ADMIN_CERT_ENV}=" in ln)
        start = max(i for i in range(at) if lines[i] == 'if [ "$ADMIN_MTLS_ENABLED" = "true" ]; then')
        stop = min(i for i in range(at + 1, len(lines)) if lines[i] == "fi")
        body = "\n".join(lines[start : stop + 1])
        assert f"printf '{ADMIN_CERT_ENV}=%s/admin.crt\\n' \"$ADMIN_CERT_DIR\"" in body, body
        assert f"printf '{ADMIN_KEY_ENV}=%s/admin.key\\n' \"$ADMIN_CERT_DIR\"" in body, body
        assert "VENYA_ADMIN_CA_KEY_PASSPHRASE=" in body, body
        assert src.count('if [ "$ADMIN_MTLS_ENABLED" = "true" ]; then') > 1, "the gate census lost its point"

    def test_the_pointer_precedes_the_carried_re_append_and_the_mode_pin(self):
        src = _source()
        write = src.index(f"printf '{ADMIN_CERT_ENV}=%s/admin.crt")
        # The header text also appears in its own assignment above the writes, so the order test
        # compares against the APPEND site — the one use inside a `{ ... }` group.
        append = src.index("printf '%s\\n' \"$CORE_ENV_CARRY_HEADER\"")
        assert write < append, "the pointer now lands in the carried section, where last-write-wins would own it"
        assert write < src.index("chmod 0640 /etc/venya/venya-core.env"), "the pointer escapes the mode pin"
        assert src.index("rm -f /etc/venya/venya-core.env") < write, "the pointer is written before the carrier"

    def test_the_admin_plane_is_declared_managed_only_when_this_run_mints(self):
        src = _source()
        plain = [ln for ln in src.splitlines() if ln.startswith("CORE_ENV_KEYS_MANAGED=")]
        assert len(plain) == 1, plain
        # The root passphrase is this script's line on every face: it is written unconditionally
        # above, so it is declared managed unconditionally.
        assert PASSPHRASE_KEYS[0] in plain[0], f"{PASSPHRASE_KEYS[0]} left the managed list: {plain[0]}"
        for name in (*PASSPHRASE_KEYS[1:], *PAIR_NAMES):
            assert (
                name not in plain[0]
            ), f"{name} was made unconditional — the knob-off face would drop an operator's own value"
        conditional = [
            ln for ln in src.splitlines() if ln.strip().startswith('CORE_ENV_KEYS_MANAGED="$CORE_ENV_KEYS_MANAGED ')
        ]
        assert len(conditional) == 1, conditional
        # #841: the pair is owned together or not at all. One name managed and the other carried would
        # let an incumbent key outrank the credential this run minted — the ordering fault #684 was
        # written against, arriving through the half of the pair nobody declared.
        # #845: the admin passphrase joined them. Its printf is inside this same gate, so a name
        # declared managed outside it was skipped by the carrier and never written back on the off
        # face — managed-always plus gated-write is a deletion, and that is ticket 845.
        for name in (*PAIR_NAMES, PASSPHRASE_KEYS[1:][0]):
            assert f"{name} " in conditional[0] or conditional[0].endswith(f'{name}"'), conditional[0]
        lines = src.splitlines()
        at = next(i for i, ln in enumerate(lines) if ln.strip() == conditional[0].strip())
        start = max(i for i in range(at) if lines[i] == 'if [ "$ADMIN_MTLS_ENABLED" = "true" ]; then')
        assert lines[start + 1] == conditional[0], "the declaration is not the gate's only act"
        assert lines[start + 2] == "fi", "the gate grew a second act, so the declaration no longer stands alone"
        assert "VENYA_SIEM" not in conditional[0], conditional[0]

    def test_the_mint_writes_the_path_the_pointer_names(self):
        """The two halves agree because one variable carries them: the mint's destination is the
        banner's path is the daemon's pointer. A drift here is the bug returning in a new costume.
        #841: the key is pinned the same way, because a pointer to a credential whose key nobody wrote
        is a fresh defect of exactly this shape — mint, carrier and banner all read one variable.
        """
        src = _source()
        assert src.count('ADMIN_CERT_DIR="/etc/venya/admin"') == 1, "ADMIN_CERT_DIR is defined more than once"
        assert 'Path(\\"$2/admin.crt\\").write_bytes(cert_pem)' in src, "the mint no longer writes admin.crt under $2"
        assert 'Path(\\"$2/admin.key\\").write_bytes(key_pem)' in src, "the mint no longer writes admin.key under $2"
        assert '"$ADMIN_CA_DIR" "$ADMIN_CERT_DIR" "$ADMIN_IDENTITY"' in src, "the mint lost its cert dir argument"
        assert f"VENYA_ADMIN_CERT={ADMIN_CERT_VALUE}" in src, "the banner no longer names the delivered path"
        assert "VENYA_ADMIN_KEY=/etc/venya/admin/admin.key" in src, "the banner no longer names the delivered key"

    def test_the_server_still_names_no_destination(self):
        """The reason this line is the installer's: server source may not say it.

        Run beside the seam test rather than instead of it — if a future seat adds a
        ``DEFAULT_ADMIN_CERT_PATH`` to ``admin_registry.py``, this cell and
        ``test_site1_destination_seam_565.py`` both go red, and the fix belongs here, not there.
        """
        offenders = []
        for path in (REPO_ROOT / "packages" / "server" / "src").rglob("*.py"):
            if ADMIN_CERT_VALUE in path.read_text(encoding="utf-8", errors="ignore"):
                offenders.append(str(path.relative_to(REPO_ROOT)))
        assert offenders == [], f"server source now names the delivered leaf: {offenders}"
