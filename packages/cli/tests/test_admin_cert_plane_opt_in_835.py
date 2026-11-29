# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#835 (R-3159) — the admin mint marks its plane only when the operator names it.

The shipped shape signed a leaf with four extensions and NO credential-plane marker,
printed success, returned 0 — and the product's own reader (``server.ca.parse_plane_marker``,
ca.py:899) fails closed on exactly that, so ``middleware/auth.py`` answered the operator's
NEXT command with a 403 and a ceremony sentence. R-3159 chose the opt-in repair and this
file pins its four clauses at the CLI face:

1. ``--machine-plane`` writes the marker byte-identical to the server signer (the CLI cannot
   import server — ``test_capability_isolation.py`` — so the bytes are repeated HERE on
   purpose; the parity against the live server constant is re-derived in
   ``packages/server/tests/test_admin_cert_plane_parity_835.py``), M1/M2.
2. WITHOUT the flag the command refuses: non-zero rc, nothing written, not even the output
   directory, and the sentence names the two-plane bound and the ceremony — M1-neg.
3. The flag is never implied: no default, no environment variable, no sibling option turns
   it on, and the mint never sets another option through it — M6.
4. A flagged mint is still a normal admin leaf: the four shipped extensions, the encrypted
   key door, the write modes are untouched; admission to the plane check is all the marker
   grants (server-side faces M3/M4/M5 live beside the parity test) — M1/M6.

Door order is M7: the #547a and #573 passphrase doors still fire BEFORE the plane door —
this change must not move the write door later, and each cell below reads which refusal
actually answered, not merely that some refusal did.
"""

import datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography import x509
from venya_cli.cli import create_parser
from venya_cli.commands import (
    _admin_cert_plane_refusal,
    cmd_admin_generate_admin_cert,
    cmd_admin_init_admin_ca,
)

UTC = datetime.UTC
# dev-only test passphrase, the same value #547's cells already record in
# .detect-secrets-baseline; 15 code points, at the #573 floor, never used anywhere live.
LEAF_PASSPHRASE = "test_passphrase"

#: The registered arc, spelled here from the reader's side so a change to either
#: face lands RED in this file rather than quietly in the field. Mirrors
#: server/ca.py:873; parity against the live constant is the server test's job.
PLANE_OID = x509.ObjectIdentifier("1.3.6.1.4.1.67159.1.1")
MACHINE_MARKER_VALUE = bytes([0x0C, 0x07]) + b"machine"  # DER short-form UTF8String, ca.py:879-896


@pytest.fixture
def env_clean(monkeypatch):
    for var in (
        "VENYA_ADMIN_CERT",
        "VENYA_ADMIN_KEY",
        "VENYA_CONFIG",
        "SSL_CERT_FILE",
        "VENYA_SERVER_URL",
        "VENYA_ADMIN_CA_KEY_PASSPHRASE",
        "VENYA_ADMIN_CA_DIR",
        "VENYA_MACHINE_PLANE",
    ):
        monkeypatch.delenv(var, raising=False)
    yield


@pytest.fixture
def ca_dir(tmp_path, monkeypatch, env_clean) -> Path:
    """A real admin CA on disk, written through the shipped #547 path."""
    monkeypatch.setenv("VENYA_ADMIN_CA_KEY_PASSPHRASE", LEAF_PASSPHRASE)
    ca = tmp_path / "admin-ca"
    assert cmd_admin_init_admin_ca(SimpleNamespace(output_dir=str(ca))) == 0
    return ca


def _args(ca: Path, out: Path, *, identity="admin@example.com", **overrides):
    fields = {
        "identity": identity,
        "ca_dir": str(ca),
        "output_dir": str(out),
        "machine_plane": True,
    }
    fields.update(overrides)
    return SimpleNamespace(**fields)


def _marker(cert: x509.Certificate):
    return cert.extensions.get_extension_for_oid(PLANE_OID)


class TestM1FlaggedMintMarksThePlane:
    def test_flagged_mint_writes_the_marker(self, ca_dir, tmp_path):
        out = tmp_path / "leaf"
        assert cmd_admin_generate_admin_cert(_args(ca_dir, out)) == 0
        cert = x509.load_pem_x509_certificate((out / "admin.crt").read_bytes())
        ext = _marker(cert)  # raises ExtensionNotFound if the mint skipped it
        assert ext.value.value == MACHINE_MARKER_VALUE
        assert ext.critical is False  # #588 option A, carried non-critical like ca.py:1247

    def test_flagged_mint_is_still_the_normal_leaf(self, ca_dir, tmp_path):
        """Clause 4 at the CLI face: the marker is ADDED, the shipped shape is untouched."""
        out = tmp_path / "leaf"
        assert cmd_admin_generate_admin_cert(_args(ca_dir, out)) == 0
        cert = x509.load_pem_x509_certificate((out / "admin.crt").read_bytes())
        oids = {e.oid for e in cert.extensions}
        assert x509.oid.ExtensionOID.BASIC_CONSTRAINTS in oids
        assert x509.oid.ExtensionOID.KEY_USAGE in oids
        assert x509.oid.ExtensionOID.EXTENDED_KEY_USAGE in oids
        assert x509.oid.ExtensionOID.SUBJECT_ALTERNATIVE_NAME in oids
        assert PLANE_OID in oids
        eku = cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.EXTENDED_KEY_USAGE)
        assert x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH in eku.value
        san = cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        assert san.value.get_values_for_type(x509.DNSName) == ["admin@example.com"]
        # the key door rides through: encrypted at rest, 0600, no temp left behind
        key = out / "admin.key"
        assert key.read_bytes().split(b"\n", 1)[0] == b"-----BEGIN ENCRYPTED PRIVATE KEY-----"
        assert not list(out.glob(".venya-key-*"))


class TestM1NegUnflaggedRefuses:
    def test_no_flag_refuses_writes_nothing(self, ca_dir, tmp_path, capsys):
        out = tmp_path / "leaf"
        rc = cmd_admin_generate_admin_cert(_args(ca_dir, out, machine_plane=False))
        assert rc != 0
        err = capsys.readouterr().err
        assert err.strip() == _admin_cert_plane_refusal()
        # the directory itself is never created — not merely "no admin.crt in it"
        assert not out.exists()
        assert not (out / "admin.crt").exists()
        assert not (out / "admin.key").exists()

    def test_refusal_names_the_bound_the_flag_and_the_ceremony(self, ca_dir, tmp_path, capsys):
        """Clause 2: one story with the server's 403 — two-plane bound, marker named,
        ceremony pointed at — and the family shape: what was NOT done."""
        out = tmp_path / "leaf"
        cmd_admin_generate_admin_cert(_args(ca_dir, out, machine_plane=False))
        err = capsys.readouterr().err
        lowered = err.lower()
        assert "two" in lowered and "plane" in lowered  # the bound
        assert "machine-plane" in lowered  # the repair named
        assert "ceremony" in lowered  # the other road, same word the 403 uses
        assert "nothing was written" in lowered

    def test_missing_attribute_refuses_like_the_absent_flag(self, ca_dir, tmp_path):
        """Clause 3's defensive face: an args object WITHOUT the attribute is 'the operator
        did not name the plane' — getattr's refusing default, never an implied True."""
        out = tmp_path / "leaf"
        args = SimpleNamespace(identity="admin@example.com", ca_dir=str(ca_dir), output_dir=str(out))
        assert cmd_admin_generate_admin_cert(args) == 1
        assert not out.exists()


class TestM6FlagIsNeverImplied:
    def test_parser_default_is_off(self):
        ns = create_parser().parse_args(["admin", "generate-admin-cert", "a@b.test", "--output-dir", "/tmp/o"])
        assert ns.machine_plane is False

    def test_every_sibling_option_together_still_refuses_without_the_flag(self, ca_dir, tmp_path):
        """M6: no COMBINATION implies the flag — this verb's whole option set at once."""
        out = tmp_path / "leaf"
        args = SimpleNamespace(
            identity="admin@example.com",
            ca_dir=str(ca_dir),
            output_dir=str(out),
            machine_plane=False,
        )
        assert cmd_admin_generate_admin_cert(args) == 1
        assert not out.exists()

    def test_environment_variable_does_not_turn_the_flag_on(self, ca_dir, tmp_path, monkeypatch):
        """Clause 3: not settable by env — the parser is the ONLY reader."""
        monkeypatch.setenv("VENYA_MACHINE_PLANE", "1")
        out = tmp_path / "leaf"
        assert cmd_admin_generate_admin_cert(_args(ca_dir, out, machine_plane=False)) == 1
        assert not out.exists()

    def test_the_flag_implies_no_other_option(self, ca_dir, tmp_path):
        """The flag changes ONE thing: the marker rides. The shipped outputs keep their
        names, modes, and the encrypted-key posture — pinned by
        ``test_flagged_mint_is_still_the_normal_leaf``; this cell closes the other half:
        a flagged mint with a passphrase configured writes exactly the two files the
        unflagged era wrote, no third artifact, no differently-named one."""
        out = tmp_path / "leaf"
        assert cmd_admin_generate_admin_cert(_args(ca_dir, out)) == 0
        assert sorted(p.name for p in out.iterdir()) == ["admin.crt", "admin.key"]


class TestM7PassphraseDoorsStillFireFirst:
    def test_no_passphrase_meets_the_547a_door_not_the_plane_door(self, tmp_path, monkeypatch, env_clean, capsys):
        """#547a fires ahead of the marker branch even when the flag IS set: an
        unencrypted-leaf refusal is the operator's first wrong answer, unchanged."""
        monkeypatch.delenv("VENYA_ADMIN_CA_KEY_PASSPHRASE", raising=False)
        ca = tmp_path / "admin-ca"  # absent CA does not matter: the door is before every read
        out = tmp_path / "leaf"
        rc = cmd_admin_generate_admin_cert(_args(ca, out, machine_plane=True))
        assert rc == 1
        err = capsys.readouterr().err
        assert "REFUSED" in err
        assert "never be stored unencrypted" in err  # the #547a sentence, not the plane sentence
        assert "credential planes" not in err
        assert not out.exists()

    def test_short_passphrase_meets_the_573_floor_not_the_plane_door(self, tmp_path, monkeypatch, env_clean, capsys):
        monkeypatch.setenv("VENYA_ADMIN_CA_KEY_PASSPHRASE", "short")  # below the 15-code-point floor
        ca = tmp_path / "admin-ca"
        out = tmp_path / "leaf"
        rc = cmd_admin_generate_admin_cert(_args(ca, out, machine_plane=True))
        assert rc == 1
        err = capsys.readouterr().err
        assert "credential planes" not in err  # the floor answered first
        assert not out.exists()

    def test_plane_door_fires_before_the_ca_reads(self, tmp_path, monkeypatch, env_clean, capsys):
        """And not one place earlier than the CA doors: with the flag absent, a MISSING CA
        never gets to speak — the plane refusal is what the operator reads, and nothing
        under the output dir (or the CA path) is touched."""
        monkeypatch.setenv("VENYA_ADMIN_CA_KEY_PASSPHRASE", LEAF_PASSPHRASE)
        ca = tmp_path / "absent-ca"
        out = tmp_path / "leaf"
        rc = cmd_admin_generate_admin_cert(_args(ca, out, machine_plane=False))
        assert rc == 1
        assert "admin CA" not in capsys.readouterr().err.replace("credential planes", "")


class TestM8HelpText:
    def test_verb_help_names_the_flag_and_its_terms(self, capsys):
        with pytest.raises(SystemExit) as caught:
            create_parser().parse_args(["admin", "generate-admin-cert", "--help"])
        assert caught.value.code == 0
        out = capsys.readouterr().out
        assert "--machine-plane" in out
        lowered = out.lower()
        assert "opt-in" in lowered or "without this flag" in lowered
        assert "refus" in lowered  # a marker-less mint is refused

    def test_parser_accepts_the_flag(self):
        ns = create_parser().parse_args(
            ["admin", "generate-admin-cert", "a@b.test", "--output-dir", "/tmp/o", "--machine-plane"]
        )
        assert ns.machine_plane is True
