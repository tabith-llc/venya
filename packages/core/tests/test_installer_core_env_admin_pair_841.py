# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#841 — the core env carrier writes the admin pair, or it writes none of it.

``/etc/venya/venya-core.env`` is two carriers at once: the core unit's systemd ``EnvironmentFile``,
and the file ``docs/BACKUPS.md`` tells a restore operator to source (step 5, ``set -a; . …; set +a``).
Ticket 684 put ``VENYA_ADMIN_CERT`` in it so the daemon would stop reporting "no admin credential on
disk" over a credential sitting in that same gate; it did not put ``VENYA_ADMIN_KEY`` there. One name
alone is not a half-useful setting: ``APIClient.__init__``
(``packages/cli/src/venya_cli/api_client.py``) raises at construction when either half is missing, so
the documented restore procedure reached its step-7 use-time proof (``venya admin list``) in a shell
that could not build a client, and died before naming an endpoint.

The repair is the second name, in the same gate, under the same ownership and mode controls as the
first: the run that mints ``$ADMIN_CERT_DIR/admin.key`` is the run that names it, and a run that
minted nothing names nothing. Joining ``CORE_ENV_KEYS_MANAGED`` is what stops a re-run stacking a
second pair behind the one systemd honours (last assignment wins — measured, and ruled, in
``test_installer_admin_cert_env_684.py``, whose harness this file reuses rather than re-derive).

Harness: the real carrier region is lifted out of the shipped script between unique anchors, its path
rebased into a tmpdir, and run under ``set -u`` — so these cells execute the shipped block instead of
a copy of its intent.

**What the fix may not be.** ``api_client.py``'s pair guard is fail-closed by design; the one-sided
states still refuse (``packages/cli/tests/test_api_client_mtls.py`` ``test_only_cert_set_raises_naming_key``
and ``test_only_key_set_raises_naming_cert`` are the covering witnesses, re-run at this leg's tip).
Nothing here adds a default key path or relaxes a check — it completes the pair the installer already
minted.
"""

from pathlib import Path

import pytest

from tests.test_installer_admin_cert_env_684 import (
    ADMIN_CERT_ENV,
    ADMIN_CERT_LINE,
    ADMIN_KEY_ENV,
    ADMIN_KEY_LINE,
    CARRY_HEADER,
    FULL_FACE,
    PAIR_NAMES,
    PASSPHRASE_KEYS,
    ROOT_PP,
    _run,
    _source,
    _written,
)


class TestTheMintingFaceWritesBothNames:
    """The named road: a shell that sources this carrier can build an admin client."""

    def test_a_fresh_admin_mtls_run_writes_the_pair_once_each(self, tmp_path):
        """The complete face, in order: two passphrases, then both halves of the pair."""

        _run(tmp_path, None)
        written = _written(tmp_path)
        assert written.splitlines() == FULL_FACE, written
        for name in PAIR_NAMES:
            assert written.count(f"{name}=") == 1, f"{name} stacked: {written}"

    def test_a_second_run_replaces_the_pair_instead_of_stacking_it(self, tmp_path):
        """AC: both names are owned, so a re-run leaves one pair and no carried copy.

        An un-owned key would land in the carried section, AFTER the managed write, and systemd
        honours the last assignment: a hand edit or a stale run's value would outrank the credential
        this run minted. That is the #684 ordering argument, now covering two lines instead of one.
        """

        procs = _run(tmp_path, None, times=2)
        assert all(p.returncode == 0 for p in procs), [p.stdout + p.stderr for p in procs]
        written = _written(tmp_path)
        assert written.splitlines() == FULL_FACE, written
        for name in PAIR_NAMES:
            assert written.count(f"{name}=") == 1, written
        assert CARRY_HEADER not in written, written

    def test_a_stale_incumbent_pair_is_replaced_not_carried_behind(self, tmp_path):
        """Re-running over a carrier that already holds the pair leaves one pair: this run's."""

        _run(tmp_path, "VENYA_ADMIN_CERT=/home/venya/old.crt\nVENYA_ADMIN_KEY=/home/venya/old.key\n")
        written = _written(tmp_path)
        assert written.splitlines() == FULL_FACE, written
        assert "/home/venya/old" not in written, written


class TestTheKnobOffFaceWritesNeitherName:
    """Paired negative (root §2): no mint, no half-pair handed to the next shell."""

    def test_admin_mtls_off_writes_neither_half_of_the_pair(self, tmp_path):
        _run(tmp_path, None, admin_mtls="false")
        written = _written(tmp_path)
        for name in PAIR_NAMES:
            assert name not in written, written
        # The admin CA passphrase is written inside the same gate, so the knob-off face is one line.
        assert written.splitlines() == [f"{PASSPHRASE_KEYS[0]}={ROOT_PP}"], written

    def test_admin_mtls_off_carries_an_operators_own_pair_untouched(self, tmp_path):
        """The knob-off run owns neither name, so it writes nothing and drops nothing.

        This is where an unconditional pair would fail: a run that minted no credential has nothing
        to say about where an operator keeps one, and both their lines must survive byte-for-byte.
        """

        operator = "VENYA_ADMIN_CERT=/home/venya/my.crt\nVENYA_ADMIN_KEY=/home/venya/my.key\n"
        _run(tmp_path, operator, admin_mtls="false")
        written = _written(tmp_path)
        assert "VENYA_ADMIN_CERT=/home/venya/my.crt" in written, written
        assert "VENYA_ADMIN_KEY=/home/venya/my.key" in written, written
        assert ADMIN_CERT_LINE not in written, written
        assert ADMIN_KEY_LINE not in written, written

    def test_admin_mtls_off_does_not_repair_a_lone_key(self, tmp_path):
        """The run completes neither direction: a hand-set half-pair is carried as found, not filled.

        Stated because completing it is the tempting wrong fix — it would make the carrier assert a
        credential this run never minted. The refusal belongs to the client guard, and it still fires.
        """

        _run(tmp_path, "VENYA_ADMIN_KEY=/home/venya/my.key\n", admin_mtls="false")
        written = _written(tmp_path)
        assert "VENYA_ADMIN_KEY=/home/venya/my.key" in written, written
        assert ADMIN_CERT_ENV not in written, written


class TestThePairIsWrittenTogetherWhereItIsWritten:
    """What an executed fragment cannot show: the shipped script's own ordering and ownership."""

    def test_the_installer_never_writes_half_a_pair(self, tmp_path):
        """A census over the faces this script can produce, not one hand-picked face.

        The invariant #841 is about, stated about the lines the installer OWNS: it names the whole
        pair or it names none of it. A face with one shipped line and not the other is the bug,
        whatever gate produced it — fresh, re-run, incumbent, lone half, knob off.

        A carried operator line sits outside this census on purpose. The knob-off run owns neither
        name, so an operator's own lone half survives as found (see
        ``test_admin_mtls_off_does_not_repair_a_lone_key``) and the refusal belongs to the client
        guard; counting it here would demand that the installer complete a credential it never minted.
        """
        operator_pair = "VENYA_ADMIN_CERT=/home/venya/my.crt\nVENYA_ADMIN_KEY=/home/venya/my.key\n"
        both = [ADMIN_CERT_LINE, ADMIN_KEY_LINE]
        faces = [
            ("fresh-on", None, "true", 1, both),
            ("rerun-on", None, "true", 2, both),
            ("incumbent-pair-on", operator_pair, "true", 1, both),
            ("lone-key-on", "VENYA_ADMIN_KEY=/home/venya/my.key\n", "true", 1, both),
            ("lone-cert-on", "VENYA_ADMIN_CERT=/home/venya/my.crt\n", "true", 1, both),
            ("fresh-off", None, "false", 1, []),
            ("incumbent-pair-off", operator_pair, "false", 1, []),
            ("lone-key-off", "VENYA_ADMIN_KEY=/home/venya/my.key\n", "false", 1, []),
        ]
        for label, carrier, knob, times, owned in faces:
            box = tmp_path / label
            box.mkdir()
            _run(box, carrier, admin_mtls=knob, times=times)
            text = _written(box)
            present = [line for line in both if line in text]
            assert present == owned, f"{label}: the installer wrote {present}, expected {owned}"
            for line in present:
                assert text.count(f"{line.split('=', 1)[0]}=") == 1, f"{label}: {line} stacked: {text}"

    def test_both_names_are_written_in_the_gate_that_mints_the_credential(self):
        """Same-gate proof, walked out from the KEY write — the shape of #684's cell, extended.

        The mint writes ``admin.crt`` and ``admin.key`` in one block under ``ADMIN_MTLS_ENABLED``. A
        pointer parked outside that gate names a credential on a core that never created it, and the
        knob-off face would start writing it.
        """
        src = _source()
        lines = src.splitlines()
        at = next(i for i, ln in enumerate(lines) if f"printf '{ADMIN_KEY_ENV}=" in ln)
        start = max(i for i in range(at) if lines[i] == 'if [ "$ADMIN_MTLS_ENABLED" = "true" ]; then')
        stop = min(i for i in range(at + 1, len(lines)) if lines[i] == "fi")
        body = "\n".join(lines[start : stop + 1])
        assert f"printf '{ADMIN_CERT_ENV}=%s/admin.crt\\n' \"$ADMIN_CERT_DIR\"" in body, body
        assert f"printf '{ADMIN_KEY_ENV}=%s/admin.key\\n' \"$ADMIN_CERT_DIR\"" in body, body
        assert "VENYA_ADMIN_CA_KEY_PASSPHRASE=" in body, body

    def test_the_pair_precedes_the_carried_re_append_and_the_mode_pin(self):
        """AC4: both names land inside the existing protection — delete-then-create, then 0640."""
        src = _source()
        cert_write = src.index(f"printf '{ADMIN_CERT_ENV}=%s/admin.crt")
        key_write = src.index(f"printf '{ADMIN_KEY_ENV}=%s/admin.key")
        append = src.index("printf '%s\\n' \"$CORE_ENV_CARRY_HEADER\"")
        mode = src.index("chmod 0640 /etc/venya/venya-core.env")
        delete = src.index("rm -f /etc/venya/venya-core.env")
        assert key_write < append, "the key now lands in the carried section, where last-write wins"
        assert key_write < mode, "the key escapes the 0640 pin"
        assert delete < key_write, "the key is written before the carrier is recreated"
        assert cert_write < key_write, "the pair lost its order: cert is the credential, key names it"

    def test_both_names_are_declared_managed_on_the_face_that_writes_them(self):
        """Ownership census, extended from the single-name declaration #684 shipped.

        One conditional line carries both names; the unconditional list carries neither, so the
        knob-off face keeps carrying an operator's own pair untouched.
        """
        src = _source()
        plain = [ln for ln in src.splitlines() if ln.startswith("CORE_ENV_KEYS_MANAGED=")]
        assert len(plain) == 1, plain
        for name in PAIR_NAMES:
            assert name not in plain[0], f"{name} was made unconditional: {plain[0]}"
        conditional = [
            ln.strip()
            for ln in src.splitlines()
            if ln.strip().startswith('CORE_ENV_KEYS_MANAGED="$CORE_ENV_KEYS_MANAGED ')
        ]
        assert len(conditional) == 1, conditional
        for name in PAIR_NAMES:
            assert name in conditional[0], conditional[0]
        assert "VENYA_SIEM" not in conditional[0], conditional[0]
        lines = src.splitlines()
        at = next(i for i, ln in enumerate(lines) if ln.strip() == conditional[0])
        start = max(i for i in range(at) if lines[i] == 'if [ "$ADMIN_MTLS_ENABLED" = "true" ]; then')
        assert lines[start + 1].strip() == conditional[0], "the declaration is not the gate's only act"
        assert lines[start + 2].strip() == "fi", "the gate grew a second act, so the census holds"


class TestTheNamesAreTheOnesTheRestOfTheTreeUses:
    """Cross-face pins: the names the CLI pairs, the path the mint writes, the doc that sources it."""

    def test_the_carrier_names_the_two_variables_the_cli_guard_pairs(self):
        """The interlock. A rename on either side reddens here, not in an operator's restore.

        ``api_client.py`` reads exactly these two names and refuses when one is set alone. Matching
        on the guard's own sentences — not on a copied constant — is what makes this a witness.
        """
        guard = (
            Path(__file__).resolve().parents[3] / "packages" / "cli" / "src" / "venya_cli" / "api_client.py"
        ).read_text(encoding="utf-8")
        assert f'cert_path = os.environ.get("{ADMIN_CERT_ENV}")' in guard
        assert f'key_path = os.environ.get("{ADMIN_KEY_ENV}")' in guard
        assert f"{ADMIN_CERT_ENV} is set but {ADMIN_KEY_ENV} is not" in guard
        assert f"{ADMIN_KEY_ENV} is set but {ADMIN_CERT_ENV} is not" in guard

    def test_the_key_value_is_the_path_the_mint_writes_and_the_banner_prints(self):
        """One variable carries the agreement: ``$ADMIN_CERT_DIR``.

        The mint writes ``Path("$2/admin.key")`` with ``$2 = $ADMIN_CERT_DIR``, the carrier writes
        ``%s/admin.key`` of the same variable, and the closing banner prints the literal path. A
        drift among those three is the bug back in a new costume.
        """
        src = _source()
        assert src.count('ADMIN_CERT_DIR="/etc/venya/admin"') == 1, "ADMIN_CERT_DIR is defined twice"
        assert 'Path(\\"$2/admin.key\\").write_bytes(key_pem)' in src, "the mint no longer writes admin.key"
        assert 'Path(\\"$2/admin.key\\").chmod(0o600)' in src, "the minted key lost its 0600"
        assert f"VENYA_ADMIN_KEY={ADMIN_KEY_LINE.split('=', 1)[1]}" in src, "the banner no longer names the key"

    def test_the_doc_that_sources_the_file_states_what_sourcing_delivers(self):
        """The doc half of #841: the restore page is why the second name was needed at all.

        ``docs/BACKUPS.md`` carries both the inventory row and the ``source`` line, so the pair is
        pinned on the page an operator follows. A revert of either sentence leaves a stale claim and
        a green script — which is how this ticket was filed.
        """
        doc = (Path(__file__).resolve().parents[3] / "docs" / "BACKUPS.md").read_text(encoding="utf-8")
        lines = doc.splitlines()
        row = next(ln for ln in lines if "CA passphrase env file" in ln)
        assert ADMIN_CERT_ENV in row and ADMIN_KEY_ENV in row, row
        assert "pair" in row.lower(), f"the inventory row no longer says the names travel together: {row}"
        at = next(i for i, ln in enumerate(lines) if ". /etc/venya/venya-core.env" in ln)
        around = " ".join(lines[at - 3 : at + 1]).lower()
        assert "pair" in around, f"the sourcing step no longer says what sourcing delivers: {around}"

    def test_no_server_source_read_the_key_name_before_or_after_this_leg(self):
        """The bar on this shape: the daemon must not start trusting a client key.

        ``iid 835`` AC5's rejected alternative was to drop the pointer; the other wrong fix would be
        to give the server a reader for ``VENYA_ADMIN_KEY`` and let it find the key itself. The name
        is a CLI-plane setting — ``admin_registry.py`` reads only ``VENYA_ADMIN_CERT``
        (``ADMIN_CERT_PATH_ENV``). This cell walks ``packages/server/src`` so a future seat adds the
        reader on purpose and sees the bar, not by accident.
        """
        readers = [
            str(p.relative_to(Path(__file__).resolve().parents[3]))
            for p in (Path(__file__).resolve().parents[3] / "packages" / "server" / "src").rglob("*.py")
            if ADMIN_KEY_ENV in p.read_text(encoding="utf-8", errors="ignore")
        ]
        assert readers == [], f"server source now reads the client key name: {readers}"
        registry = (
            Path(__file__).resolve().parents[3] / "packages" / "server" / "src" / "server" / "admin_registry.py"
        ).read_text(encoding="utf-8")
        assert 'ADMIN_CERT_PATH_ENV = "VENYA_ADMIN_CERT"' in registry, "the daemon's own pointer name moved"
        assert ADMIN_KEY_ENV not in registry, registry


@pytest.mark.parametrize("shape", ["lone-cert", "lone-key", "both", "neither"])
def test_the_guard_refuses_a_one_sided_pair_and_accepts_a_complete_one(tmp_path, shape, monkeypatch):
    """The client side of the pair, executed — the reason a lone name is a bug, not a setting.

    Run against the real ``APIClient``; ``packages/cli/tests/test_api_client_mtls.py`` covers the
    same guard's wording in the CLI suite. This cell belongs here because #841's claim is about what
    sourcing the installer's file leaves you with, and the file is what this repo ships.
    """
    import importlib.util

    if importlib.util.find_spec("venya_cli") is None:
        pytest.fail(
            "venya_cli is not importable on this interpreter — the pair claim cannot be executed in "
            "this venue. Run the fleet's root `uv sync --extra dev`; do not let a skip stand in for "
            "this measurement (the guard's refusal is the mechanism #841 was filed against)."
        )

    from venya_cli.api_client import APIClient, APIClientError

    cert, key = tmp_path / "admin.crt", tmp_path / "admin.key"
    cert.write_bytes(b"not a cert, and never parsed: the guard runs before any TLS load")
    key.write_bytes(b"not a key")
    for name in PAIR_NAMES:
        monkeypatch.delenv(name, raising=False)
    if shape in ("lone-cert", "both"):
        monkeypatch.setenv(ADMIN_CERT_ENV, str(cert))
    if shape in ("lone-key", "both"):
        monkeypatch.setenv(ADMIN_KEY_ENV, str(key))

    if shape in ("both", "neither"):
        # No pair-completeness refusal either way: both halves present, or neither of them. The
        # both-unset posture is issue 787's subject, not this leg's — this arm proves only that #841
        # did not turn a complete pair into a refusal. What such a client meets next (a parse error on
        # a dummy file, a transport) is the CLI suite's business.
        refusal = None
        try:
            client = APIClient(config_file=tmp_path / "config.json")
            client.close()
        except APIClientError as exc:
            refusal = str(exc)
        except Exception as exc:
            refusal = f"{type(exc).__name__}: {exc}"
        # A dummy file can fail later, at TLS parse — that is past this guard, which is the point.
        assert "Both are required for admin mTLS" not in (refusal or ""), refusal
        return

    with pytest.raises(APIClientError, match="Both are required for admin mTLS"):
        APIClient(config_file=tmp_path / "config.json")
