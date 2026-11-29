# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#838 (leg 2036) — the machine-plane mint names the allow-list condition it cannot check.

**The requirement, from the artifact.** Measured at report 473 §3 BUG-1: `venya admin
generate-admin-cert <identity> --machine-plane` signed a leaf, wrote the pair, printed
success, returned 0 — and the operator's NEXT command met HTTP 403 with the journal
sentence `identity … not in known_admin_ids`. The machine-plane arm of the admin gate
(`packages/server/src/server/middleware/auth.py`, the line `known_ids =
config.admin_mtls.known_admin_ids`, whose owning block starts `if plane == PLANE_MACHINE:`)
admits a marked credential only while its identity is enumerated in the server's
`VENYA_ADMIN_MTLS__KNOWN_ADMIN_IDS` (the name `packages/server/src/server/config.py` mints:
`AdminMTLSConfig.known_admin_ids` under `env_prefix="VENYA_"` + `env_nested_delimiter="__"`).
Neither the readout nor `docs/cli-reference.md` said so.

**What this leg does.** Words, not a round trip. The success readout now names the
condition and the variable, and states that the CLI cannot read the server's configuration
— so it never claims the identity IS on it, which would be an unverifiable assertion, the
same defect class in the opposite direction. The signing, the doors, and the plane marker
are untouched.

**The two negative controls**, both run this file:
1. the added block is pinned VERBATIM, so the sentence that turns a statement of the bound
   into a claim about this identity reddens the cell rather than shipping;
2. merge 524's refusal door is pinned verbatim as shipped text, so this leg's words on the
   success branch are proved not to have reached the unmarked path.
"""

from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
from venya_cli.commands import cmd_admin_generate_admin_cert, cmd_admin_init_admin_ca

#: dev-only test passphrase, the same value #547's cells already record in
#: .detect-secrets-baseline; 15 code points, at the #573 floor, never used anywhere live.
LEAF_PASSPHRASE = "test_passphrase"

#: The server-side variable the 403 was caused by its absence.
ALLOW_LIST_ENV = "VENYA_ADMIN_MTLS__KNOWN_ADMIN_IDS"

#: This leg's added readout block, VERBATIM, indents and line breaks included. Control 1:
#: a rewrite that asserts the identity's status instead of naming the bound fails here.
NOTE_BLOCK = (
    "  Note:     the admin gate also requires this identity to be on the server's\n"
    "            admin allow-list (VENYA_ADMIN_MTLS__KNOWN_ADMIN_IDS). This command\n"
    "            cannot read that list, so it says nothing about whether the\n"
    "            identity is on it."
)

#: Merge 524's shipped refusal, quoted as TEXT and not imported from
#: ``_admin_cert_plane_refusal``: a control that asks the code what the code says proves
#: nothing. Control 2 — the unmarked path must answer exactly as approved, and write 0.
MERGE_524_REFUSAL = (
    "REFUSED: the admin gate admits only credentials marked for one of the two\n"
    "credential planes (machine / human), and this mint writes the machine-plane\n"
    "marker only when the operator names it — a certificate signed without a plane\n"
    "marker is refused 403 on its first use, not admitted.\n"
    "Nothing was written.\n"
    "To fix it:\n"
    "  Re-run the same command with --machine-plane to mint a machine-plane admin\n"
    "  credential, or sign in and pass the security-key ceremony again for a\n"
    "  short-lived human-plane certificate (the ceremony path is the only way to\n"
    "  mint that plane; this command never marks one).\n"
    "Reference: docs/cli-reference.md (venya admin generate-admin-cert) and\n"
    "docs/cert-rotation-runbook.md."
)

_DOC = Path(__file__).resolve().parents[1].parents[1] / "docs" / "cli-reference.md"


@pytest.fixture
def ca_dir(tmp_path, monkeypatch):
    """A real admin CA on disk, written through the shipped path, with no allow-list
    variable in this process's environment (the mint must not be seen to read one)."""
    monkeypatch.delenv(ALLOW_LIST_ENV, raising=False)
    monkeypatch.delenv("VENYA_ADMIN_CA_DIR", raising=False)
    monkeypatch.setenv("VENYA_ADMIN_CA_KEY_PASSPHRASE", LEAF_PASSPHRASE)
    ca = tmp_path / "admin-ca"
    assert cmd_admin_init_admin_ca(SimpleNamespace(output_dir=str(ca))) == 0
    return ca


def _args(ca: Path, out: Path, **overrides) -> SimpleNamespace:
    fields = {
        "identity": "leg2036-marked-1",
        "ca_dir": str(ca),
        "output_dir": str(out),
        "machine_plane": True,
    }
    fields.update(overrides)
    return SimpleNamespace(**fields)


def _mint(ca_dir: Path, out: Path, capsys, **overrides) -> str:
    """Sign, require success, and hand back the readout with the CA fixture's own lines
    dropped. The rc assert is part of the instrument: without it a mint that broke would
    return the same error text twice and the comparison cells below would pass vacuously
    (measured under a deliberate mutation)."""
    assert cmd_admin_generate_admin_cert(_args(ca_dir, out, **overrides)) == 0
    text = capsys.readouterr().out
    assert "Admin certificate signed for" in text
    return text.split("Admin certificate signed for", 1)[-1]


class TestSuccessNamesTheBound:
    def test_readout_names_the_gate_and_the_variable(self, ca_dir, tmp_path, capsys):
        """The requirement's positive half: the readout that used to end at the pair's
        paths now states the other thing the admin gate asks for, by name."""
        text = _mint(ca_dir, tmp_path / "leaf", capsys)
        assert ALLOW_LIST_ENV in text
        assert "admin allow-list" in text

    def test_the_block_is_the_shipped_words_verbatim(self, ca_dir, tmp_path, capsys):
        """Control 1. The disclaimer is load-bearing — "this mint succeeded, and the gate
        also lists you" would be a claim about a config file the CLI never opened. Pinned
        whole rather than by keyword, so no edit can keep the variable name and lose the
        reservation."""
        text = _mint(ca_dir, tmp_path / "leaf", capsys)
        assert NOTE_BLOCK in text

    def test_a_variable_of_that_name_here_changes_nothing(self, ca_dir, tmp_path, capsys, monkeypatch):
        """The disclaimer is a statement about reach, so it has to hold even when a value
        of that name sits in THIS process's environment. The mint reads the CA path, the
        passphrase and the flag, and never the list: the two readouts are identical once
        the serial and expiry (which differ by construction) are dropped."""
        without = _mint(ca_dir, tmp_path / "plain", capsys)
        monkeypatch.setenv(ALLOW_LIST_ENV, '["leg2036-marked-1"]')
        with_var = _mint(ca_dir, tmp_path / "listed", capsys)
        assert _droppable(without, tmp_path / "plain") == _droppable(with_var, tmp_path / "listed")


def _droppable(text: str, out: Path) -> str:
    return "\n".join(
        line.replace(str(out), "<out>")
        for line in text.splitlines()
        if not line.startswith(("  Serial:", "  Expires:"))
    )


class TestPairedNegativeShippedDoorUntouched:
    def test_unmarked_mint_refuses_in_the_approved_words_and_writes_nothing(self, ca_dir, tmp_path, capsys):
        """Control 2: this leg adds words to the SUCCESS branch only, so the unmarked path
        must answer in merge 524's exact shipped text, return 1, and not even create the
        output directory."""
        out = tmp_path / "leaf"
        rc = cmd_admin_generate_admin_cert(_args(ca_dir, out, machine_plane=False))
        assert rc == 1
        assert capsys.readouterr().err.strip() == MERGE_524_REFUSAL
        assert not out.exists()


class TestDocumentCarriesTheSameSentence:
    def test_cli_reference_names_the_condition_under_the_verb(self):
        """The page the operator reads says it too. `docs/cli-reference.md` is GENERATED
        (the drift interlock in test_cli_reference_doc.py keeps it equal to the
        generator's output byte for byte), so this cell reads the committed page rather
        than the Python source it came from."""
        doc = _DOC.read_text(encoding="utf-8")
        section = doc.split("### `venya admin generate-admin-cert`", 1)[1].split("\n### ", 1)[0]
        assert ALLOW_LIST_ENV in section
        assert "ticket 838" in section


class TestSigningIsUnchanged:
    def test_pair_written_modes_and_marker_are_as_shipped(self, ca_dir, tmp_path):
        """Words ride on the success branch; the credential must not change. Both files,
        the 0600 leaf key, and the machine-plane marker bytes the server's reader keys on."""
        from cryptography import x509

        out = tmp_path / "leaf"
        assert cmd_admin_generate_admin_cert(_args(ca_dir, out)) == 0
        assert sorted(p.name for p in out.iterdir()) == ["admin.crt", "admin.key"]
        assert oct((out / "admin.key").stat().st_mode)[-3:] == "600"
        cert = x509.load_pem_x509_certificate((out / "admin.crt").read_bytes())
        marker = cert.extensions.get_extension_for_oid(x509.ObjectIdentifier("1.3.6.1.4.1.67159.1.1"))
        assert marker.value.value == bytes([0x0C, 0x07]) + b"machine"  # DER UTF8String, ca.py:879
        assert cert.not_valid_after_utc > datetime.now(UTC)
