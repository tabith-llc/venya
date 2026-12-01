# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#853 — `docs/installation.md` says the same thing about an encrypted admin key in both places.

The page carried two admin key shapes in §3 and denied one of them in Troubleshooting: §3 said the CLI hands
the TLS layer a passphrase callback reading `VENYA_ADMIN_CA_KEY_PASSPHRASE` (#565 Part B), while the bullet an
operator opens ON FAILURE said the CLI "has no passphrase path for it yet". #565 Part B landed, so the stale
half is the troubleshooting bullet, and this file pins it shut.

Two directions are tested, because the easy way to make a contradiction disappear is to make both sides say
the looser thing:

* the troubleshooting text moved toward §3, and toward the shipped refusals — the fragments quoted on the page
  are read out of the builders that print them, so the page cannot drift from the code in silence again;
* §3's own claims did NOT move: the installer-minted pair is still plaintext at rest under #565 R7-Q1, the
  minted leaf is still encrypted, and no wording teaches a passphrase on a command line (#547a / #565 / #756).

The second half is the cert-only curl drive in §3: the page printed one drive on the plaintext pair, said
elsewhere that two classes exist, and never said beside the drive which class it runs against. A line now
sits directly under the fence.

Every cell is a file read plus a pure-function call: no server, no guest, no ceremony, no network.
"""

import re
from pathlib import Path

import pytest
from venya_cli.api_client import _admin_key_decrypt_refusal, _admin_key_no_passphrase_refusal
from venya_cli.cli import create_parser

_ROOT = Path(__file__).resolve().parents[3]
_REPO = _ROOT / "docs" / "installation.md"
_TEXT = _REPO.read_text(encoding="utf-8")
_LINES = _TEXT.splitlines()


def _section(heading: str) -> list[str]:
    """Lines of one `##` section, found by its heading text (pinned by string, never by line number)."""
    start = next(i for i, line in enumerate(_LINES) if line.strip() == heading)
    end = next(
        (i for i, line in enumerate(_LINES[start + 1 :], start + 1) if line.startswith("## ")),
        len(_LINES),
    )
    return _LINES[start:end]


TROUBLE = _section("## Troubleshooting")
SEC3 = _section("## 3. Install executors")


class TestStaleClaimIsGone:
    """AC1 — the page stops contradicting itself about the CLI passphrase path."""

    def test_no_line_denies_the_passphrase_path(self):
        """Red at the base face: that string sat on a line of its own in the troubleshooting bullet."""
        hits = [f":{i + 1}" for i, line in enumerate(_LINES) if "no passphrase path" in line]
        assert not hits, f"docs/installation.md {hits} still says the CLI cannot open an encrypted admin key"

    def test_the_troubleshooting_bullet_names_the_variable_it_said_was_missing(self):
        body = "\n".join(TROUBLE)
        assert "VENYA_ADMIN_CA_KEY_PASSPHRASE" in body, "the failure page never names the passphrase path"

    def test_the_bullet_still_says_the_load_failure_is_not_a_403(self):
        """The #565 AC5 correction stays true after the rewrite: no server answered these."""
        body = "\n".join(TROUBLE)
        assert "None of these three reached a server" in body, "the 403-vs-load-failure distinction was dropped"


class TestQuotedRefusalsComeFromTheCode:
    """The interlock: every refusal sentence the page quotes is one the shipped builders return."""

    @pytest.mark.parametrize(
        "builder",
        [_admin_key_no_passphrase_refusal, _admin_key_decrypt_refusal],
        ids=["no-passphrase", "wrong-passphrase"],
    )
    def test_the_pages_fragment_appears_in_the_shipped_text(self, builder):
        """The page quotes the first clause of each refusal and writes the key as `'<path>'`; the builder is
        the only authority on that clause, so a re-worded refusal reddens this cell, not the reader."""
        shipped = " ".join(builder("/KEYPLACEHOLDER").split())
        head = re.split(r"[.,]", shipped, maxsplit=1)[0].replace("/KEYPLACEHOLDER", "<path>")
        page = " ".join("".join(TROUBLE).split())
        assert head in page, f"{builder.__name__}: the page does not quote what it prints: {head!r}"

    def test_an_encrypted_key_with_no_passphrase_actually_answers_that_way(self, tmp_path, monkeypatch):
        """Behavioral half of the same claim: the builder is called with a real encrypted leaf and a real
        context, so the sentence the page quotes is one a dial produces rather than one a source file holds.
        """
        from datetime import UTC, datetime, timedelta

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from venya_cli.api_client import APIClientError, _build_ssl_context

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "admin@example.com")])
        now = datetime.now(UTC)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(5)
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=30))
            .sign(key, hashes.SHA256())
        )
        key_path, cert_path, ca_path = tmp_path / "admin.key", tmp_path / "admin.crt", tmp_path / "ca.crt"
        key_path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.BestAvailableEncryption(b"a-passphrase-not-used-here"),
            )
        )
        key_path.chmod(0o600)
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        ca_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        monkeypatch.setenv("VENYA_ADMIN_CA_KEY_PASSPHRASE", "")

        with pytest.raises(APIClientError) as excinfo:
            _build_ssl_context(str(ca_path), str(cert_path), str(key_path))
        spoken = " ".join(str(excinfo.value).split()).replace(str(key_path), "<path>")
        page = " ".join("".join(TROUBLE).split())
        head = re.split(r"[.,]", spoken, maxsplit=1)[0]
        assert "REFUSED: the admin client key at" in spoken, spoken
        assert head in page, f"the page does not quote the live refusal: {head!r}"

    def test_the_pair_load_sentence_is_still_the_third_case(self):
        """`Failed to load the admin mTLS client cert/key pair` survives, scoped to the pair mismatch it
        actually reports — deleting it would be the other way to make the page self-consistent."""
        body = " ".join("".join(TROUBLE).split())
        assert "Failed to load the admin mTLS client cert/key pair" in body
        assert "not a pair" in body


class TestDriveNamesItsCredentialClass:
    """AC2 — the cert-only drive says, beside it, which admin key shape it runs against."""

    def _fence_index(self) -> int:
        hits = [i for i, line in enumerate(_LINES) if "--cert /etc/venya/admin/admin.crt" in line]
        assert len(hits) == 1, f"expected one cert-only drive, got {len(hits)}"
        return next(i for i in range(hits[0], len(_LINES)) if _LINES[i].strip() == "```")

    def test_the_line_directly_under_the_fence_names_the_pair_and_the_other_class(self):
        fence = self._fence_index()
        nearby = " ".join(" ".join(_LINES[fence + 1 : fence + 8]).split())
        assert "machine-plane" in nearby, f"no credential class beside the drive: {nearby!r}"
        assert "unencrypted" in nearby, f"the drive does not say its key is plaintext: {nearby!r}"
        assert "§3" in nearby, "the other class is not pointed at"

    def test_the_line_does_not_offer_a_second_drive_for_the_encrypted_leaf(self):
        """Naming the gap must not become a recipe that puts a passphrase in argv (#756)."""
        fence = self._fence_index()
        nearby = "\n".join(_LINES[fence + 1 : fence + 8])
        assert "```" not in nearby, "a second command block was printed instead of a sentence"


class TestNoDoorMovedAndNoLooserClaim:
    """AC3 — the fix is a sentence, and it was not bought by flattening §3 or teaching an argv secret."""

    def test_sec3_still_states_both_shapes_and_the_ruling(self):
        body = " ".join(" ".join(SEC3).split())
        assert "unencrypted at rest" in body, "§3's plaintext installer pair was edited away"
        assert "R7-Q1" in body, "§3's ruling cite for that posture was edited away"
        assert "encrypted" in body, "§3 no longer says the minted leaf is encrypted"

    def test_the_installer_still_defaults_admin_mtls_on(self):
        script = (_ROOT / "install-venya-core.sh").read_text(encoding="utf-8")
        assert 'ADMIN_MTLS_ENABLED="${VENYA_ADMIN_MTLS_ENABLED:-true}"' in script

    def test_no_passphrase_flag_exists_on_the_cli(self):
        """The page may not describe a flag the parser does not have — and the parser has none on purpose."""
        import argparse

        seen: set[str] = set()

        def _walk(p: argparse.ArgumentParser) -> None:
            for action in p._actions:
                seen.update(action.option_strings)
                if isinstance(action, argparse._SubParsersAction):
                    for sub in action.choices.values():
                        _walk(sub)

        _walk(create_parser())
        argv_secrets = sorted(o for o in seen if "passphrase" in o.lower())
        assert not argv_secrets, f"a passphrase flag appeared on the CLI surface: {argv_secrets}"

    def test_the_added_text_carries_no_argv_secret(self):
        """Paired negative on the new sentences themselves: no `--passin`, no inline VENYA_...=value form."""
        region = "\n".join(_LINES[455:475] + TROUBLE)
        assert "--passin" not in region
        assert not re.search(r"VENYA_ADMIN_CA_KEY_PASSPHRASE=\S", region), "the page shows an inline assignment"
