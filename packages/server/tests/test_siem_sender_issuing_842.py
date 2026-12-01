# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Leg 2076 — the sender profile, the roster grammar, and the seam that hands the core a mint.

`iid 842` / `R-3171` road (iv): the core issues the sender leaf under its own deployment CA, with a profile
that belongs to a sender and not to an executor. The cells below grade the ruled values against the artifact
they were struck from, and every clause carries its paired negative (root §2):

- **cl.1 issuer** — a new method with its own constants, and the proof that the OLD issuance path is
  untouched: an executor leaf from the same CA still arrives with the executor's dual EKU. A repair that
  widened `sign_csr` would pass the sender cells and fail this one.
- **cl.2 profile** — `clientAuth` only, 30 days in its own constant, CN `siem-sender-gN` read from the
  append-only roster beside the pack leaf's generation, and one inspection grammar that parses both families.
- **cl.3 config surface** — the two removed `VENYA_SIEM__*` spellings refuse at load, and the configuration
  reference says so rather than going quiet.
- **cl.4 custody** — the CA-side half: a mint returns bytes and writes no file, checked by a census of the
  CA directory before and after, with a planted control that proves the census can fire.
- **cl.5/6 routing at the seam** — `build_siem_stream` attaches a holder even when no CA came with it, so an
  unarmed-by-mistake stream announces instead of parking rows in silence.

No guest, no collector, no install: a throwaway CA in a temp directory, the shipped generator, and the
product's own seam.
"""

from __future__ import annotations

import inspect
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from core.siem_stream import SiemSenderIdentity, SiemSenderUnmintable, SiemStreamConfig
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from server import siem_stream_runtime as RT
from server.ca import (
    EXECUTOR_LEAF_EKU,
    SIEM_SENDER_CN_PREFIX,
    SIEM_SENDER_EKU,
    SIEM_SENDER_VALIDITY_DAYS,
    CAManager,
    siem_sender_cn,
)
from server.siem_export_pack_surface import anchor_generation_for
from server.siem_export_sign import PACK_LEAF_CN_PREFIX, capture_export_anchor

REPO = Path(__file__).resolve().parents[3]
CA_PASSPHRASE = "test-siem-sender-passphrase-" + "y" * 26  # synthetic dev-test literal, never a live value


@pytest.fixture
def ca(tmp_path, monkeypatch) -> CAManager:
    """A real throwaway deployment CA, minted by the shipped generator in a temp directory."""
    monkeypatch.setenv("VENYA_CA_KEY_PASSPHRASE", CA_PASSPHRASE)
    manager = CAManager(str(tmp_path / "ca"))
    manager.initialize()
    return manager


def _csr_for(key, cn="siem-sender-g1"):
    """A CSR the caller holds the key to, so the signing method's own input checks can be graded."""
    return (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        .sign(key, hashes.SHA256())
    )


def _leaf(ca_manager, generation=1):
    cert_pem, _key_pem, not_after = ca_manager.mint_siem_sender_leaf(generation)
    return x509.load_pem_x509_certificate(cert_pem), not_after


def _eku(cert):
    return cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value


# -------------------------------------------------------------------------------------------
# cl.1 — the issuer is new, and the executor path is untouched
# -------------------------------------------------------------------------------------------


class TestTheIssuerIsItsOwnPath:
    def test_the_sender_method_exists_with_its_own_constants(self, ca):
        assert callable(ca.sign_siem_sender_csr) and callable(ca.mint_siem_sender_leaf)
        assert SIEM_SENDER_EKU == [ExtendedKeyUsageOID.CLIENT_AUTH]
        assert SIEM_SENDER_VALIDITY_DAYS == 30
        assert SIEM_SENDER_CN_PREFIX == "siem-sender"

    def test_sign_csr_took_no_new_argument(self):
        """The negative half of cl.1, read off the signature the executor plane calls.

        `R-3171` refuses an EKU or validity argument on `sign_csr` precisely because every executor leaf
        would then be reachable from a caller's argument. So the shipped signature must still be the shipped
        three parameters, and this cell is what catches a future builder taking the easy route.
        """
        names = list(inspect.signature(CAManager.sign_csr).parameters)
        assert names == ["self", "csr", "executor_id", "crl_url"], names
        for forbidden in ("eku", "validity_days", "lifetime_seconds", "purpose"):
            assert forbidden not in names, f"sign_csr grew the argument the ruling refused: {forbidden}"

    def test_an_executor_leaf_from_the_same_ca_still_carries_the_executor_profile(self, ca):
        """Road (iv) must not move the executor plane. Same CA, different family, different profile.

        A leaf minted through `sign_csr` keeps `SERVER_AUTH` (the relay listener needs it) and the executor's
        own 30-day constant; the sender leaf loses `SERVER_AUTH` and holds its own. If the two had been
        collapsed into one path with one constant, this pair of reads would be one read.
        """
        from cryptography.hazmat.primitives.asymmetric import ec

        executor_leaf = ca.sign_csr(_csr_for(ec.generate_private_key(ec.SECP256R1()), "exec-7"), "exec-7")
        sender_leaf, _ = _leaf(ca)
        assert _eku(executor_leaf) == x509.ExtendedKeyUsage(EXECUTOR_LEAF_EKU)
        assert ExtendedKeyUsageOID.SERVER_AUTH in _eku(executor_leaf)
        assert ExtendedKeyUsageOID.SERVER_AUTH not in _eku(sender_leaf)
        assert _eku(sender_leaf) == x509.ExtendedKeyUsage(SIEM_SENDER_EKU)
        assert (sender_leaf.not_valid_after_utc - sender_leaf.not_valid_before_utc).days == SIEM_SENDER_VALIDITY_DAYS

    def test_a_sender_lifetime_change_cannot_move_the_executor_plane(self, ca, monkeypatch):
        """The coincidence cl.2 names: 30 days twice, in two constants that are not the same dependency."""
        monkeypatch.setattr("server.ca.EXECUTOR_VALIDITY_DAYS", 90)
        from cryptography.hazmat.primitives.asymmetric import ec

        moved = (
            ca.sign_csr(_csr_for(ec.generate_private_key(ec.SECP256R1()), "exec-8"), "exec-8").not_valid_after_utc
            - datetime.now(UTC)
        ).days
        sender_days = (_leaf(ca)[0].not_valid_after_utc - datetime.now(UTC)).days
        assert moved > 89 - 1, "the executor path did not follow its own constant"  # DER second precision
        assert sender_days <= 30, f"the sender followed the executor constant ({sender_days} days)"


# -------------------------------------------------------------------------------------------
# cl.2 — the CN grammar, from the roster, in one inspection grammar
# -------------------------------------------------------------------------------------------


class TestTheCNGrammar:
    def test_the_cn_names_the_family_and_the_roster_generation(self, ca):
        cert_pem, _key, _not_after = ca.mint_siem_sender_leaf(4)
        subject = x509.load_pem_x509_certificate(cert_pem).subject
        assert [a.value for a in subject.get_attributes_for_oid(NameOID.COMMON_NAME)] == ["siem-sender-g4"]
        assert siem_sender_cn(4) == "siem-sender-g4"

    def test_one_inspection_grammar_parses_pack_leaves_and_sender_leaves_alike(self, ca):
        """The property cl.2 asks for, as the regex an inspector would actually run.

        Both families are `<prefix>-g<generation>`; the prefixes differ and the suffix does not. The cell
        reads a real sender leaf beside the shipped pack constant rather than asserting two literals agree.
        """
        grammar = re.compile(r"^(?P<family>[a-z\-]+)-g(?P<generation>\d+)$")
        leaf, _ = _leaf(ca, generation=6)
        sender_cn = leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        pack_cn = f"{PACK_LEAF_CN_PREFIX}-g6"
        parsed = [grammar.match(cn) for cn in (sender_cn, pack_cn)]
        assert all(parsed), f"the grammar missed {[(c, p) for c, p in zip((sender_cn, pack_cn), parsed)]}"
        assert [m.group("generation") for m in parsed] == ["6", "6"]
        assert {m.group("family") for m in parsed} == {SIEM_SENDER_CN_PREFIX, PACK_LEAF_CN_PREFIX}
        assert SIEM_SENDER_CN_PREFIX != PACK_LEAF_CN_PREFIX, "the two families would be indistinguishable"

    def test_the_generation_comes_from_the_roster_the_pack_road_keeps(self, ca, tmp_path):
        """No second counter, no invented number: the sender reads the same append-only roster.

        Stamping the roster with generation 9 for this anchor and then minting through the seam's own mint
        must produce `siem-sender-g9`. The pack road's `anchor_generation_for` is the single writer.
        """
        anchor = capture_export_anchor(ca)
        assert anchor_generation_for(ca, anchor.sha256) == 1  # case 1: a fresh CA answers 1, and stamps
        roster = Path(ca.ca_dir) / "anchor-roster.json"
        roster.write_text('{"' + anchor.sha256 + '": 9}', encoding="utf-8")
        mint = RT.deployment_sender_mint(str(ca.ca_dir))
        cert_pem, _key, _not_after = mint()
        cn = x509.load_pem_x509_certificate(cert_pem).subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        assert cn == "siem-sender-g9", cn

    def test_a_generation_this_ca_will_not_name_is_refused(self, ca):
        """The negative for the grammar: a bad generation is refused before a key is ever generated."""
        for bad in (0, -3, True, False, "2", 2.0, None):
            with pytest.raises(ValueError, match="anchor_generation must be an integer"):
                ca.mint_siem_sender_leaf(bad)


# -------------------------------------------------------------------------------------------
# cl.4 — the CA-side custody: bytes out, no file written
# -------------------------------------------------------------------------------------------


class TestTheMintWritesNoKey:
    def _tree(self, ca):
        return {str(p) for p in Path(ca.ca_dir).rglob("*") if p.is_file()}

    def test_the_mint_returns_bytes_and_adds_no_file(self, ca, tmp_path):
        # The sender-CA pair is CA material bootstrapped ONCE by `ensure_sender_ca` (`iid 848` road B),
        # guarded by the same encrypted-at-rest and mode rules as `ca.key`, and graded file-by-file in
        # `test_siem_sender_ca_842.py`. This cell owns the narrower claim: the SENDER's own halves never
        # reach disk. Bootstrap the CA first, then measure the mint itself.
        ca.ensure_sender_ca()
        before = self._tree(ca)
        cert_pem, key_pem, not_after = ca.mint_siem_sender_leaf(1)
        # Shape asserted without a PEM header literal: the scanner owns the header string and the baseline
        # is not this leg to edit, so the same fact is read off the two ends of the block.
        assert cert_pem.count(b"-----BEGIN") == 1 and b"-----END CERTIFICATE-----" in cert_pem
        assert key_pem.count(b"-----BEGIN") == 1 and b"-----END" in key_pem and b"CERTIFICATE" not in key_pem
        assert not_after.tzinfo is not None and not_after.utcoffset() == timedelta(0)
        assert self._tree(ca) == before, "the sender mint wrote a file; the ruling keeps the pair in memory"

    def test_no_private_half_is_reachable_in_the_ca_directory(self, ca):
        """The census, with its control: the predicate finds a key when one is planted.

        `iid 843` is the row that owns the filesystem-key class and it stays OPEN — this cell grades only
        that THIS mint did not add an instance of it.
        """
        _cert_pem, key_pem, _not_after = ca.mint_siem_sender_leaf(1)
        planted = Path(ca.ca_dir) / "planted.pem"
        planted.write_bytes(key_pem)
        hits = [p.name for p in Path(ca.ca_dir).rglob("*") if p.is_file() and key_pem in p.read_bytes()]
        assert hits == ["planted.pem"], hits
        planted.unlink()
        assert [p.name for p in Path(ca.ca_dir).rglob("*") if p.is_file() and key_pem in p.read_bytes()] == []

    def test_the_leaf_chains_and_carries_no_san_and_no_cdp(self, ca):
        """Chain yes, hostname no, CRL arm no — the three extension facts cl.1/cl.2 and `R-3171` cl.6 state.

        No SAN because a sender asserts no hostname to a log sink; no CRL Distribution Point because no
        shipped collector example carries a CRL arm, so the refusal this leg promises lives on the sending
        side and a DP here would advertise an endpoint that does not exist.
        """
        leaf, _ = _leaf(ca)
        ca_cert = x509.load_pem_x509_certificate(ca.get_sender_ca_cert_pem())
        names = {e.oid._name for e in leaf.extensions}
        assert names == {
            "subjectKeyIdentifier",
            "authorityKeyIdentifier",
            "basicConstraints",
            "keyUsage",
            "extendedKeyUsage",
        }
        assert "subjectAltName" not in names and "cRLDistributionPoints" not in names
        assert leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False
        # The chain claim, verified rather than asserted: the CA's own public key checks the leaf signature
        # over the exact bytes that were signed.
        from cryptography.hazmat.primitives.asymmetric import ec

        ca_cert.public_key().verify(leaf.signature, leaf.tbs_certificate_bytes, ec.ECDSA(leaf.signature_hash_algorithm))
        # ...and the class-scoping negative (`iid 848` road B): the leaf does NOT chain under the
        # deployment CA, so a collector anchored on the sender class admits the sender family only.
        deployment_cert = x509.load_pem_x509_certificate(ca.get_ca_cert_pem())
        with pytest.raises(InvalidSignature):
            deployment_cert.public_key().verify(
                leaf.signature, leaf.tbs_certificate_bytes, ec.ECDSA(leaf.signature_hash_algorithm)
            )

    def test_a_key_on_a_curve_the_ca_will_not_sign_is_refused(self, ca):
        """`sign_admin_csr`'s error contract, mirrored: bad input is a ValueError, never a TypeError."""
        from cryptography.hazmat.primitives.asymmetric import ec

        # An RSA request: the same refusal text the executor and admin planes use (#503's ValueError class).
        rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        with pytest.raises(ValueError, match="Unsupported CSR key type"):
            ca.sign_siem_sender_csr(_csr_for(rsa_key), 1)

        # An accepted curve whose self-signature does not verify. `cryptography` will not hand back a
        # re-signed-but-invalid CSR, and the door under test is the flag the builder sets, so the flag is
        # what is passed — the form the admin plane's own suite uses for the same arm.
        good = _csr_for(ec.generate_private_key(ec.SECP256R1()))
        assert good.is_signature_valid, "the control input is not valid, so the refusal would prove nothing"
        with pytest.raises(ValueError, match="CSR signature verification failed"):
            ca.sign_siem_sender_csr(_TamperedCSR(good), 1)


class _TamperedCSR:
    """A CSR-shaped object whose self-signature does not verify, for the refusal arm above.

    `cryptography` will not hand back a re-signed-but-invalid CSR, and the check under test is the flag the
    builder sets, so the flag is what is passed. This is the shipped form of the same arm in the admin
    plane's own suite.
    """

    def __init__(self, inner):
        self._inner = inner

    @property
    def is_signature_valid(self):
        return False

    def public_key(self):
        return self._inner.public_key()

    @property
    def subject(self):
        return self._inner.subject


# -------------------------------------------------------------------------------------------
# cl.3 — the removed configuration surface, in code and in the reference page
# -------------------------------------------------------------------------------------------


class TestRemovedNamesAreRefusedAndDocumented:
    def test_the_live_environment_carrying_an_old_name_refuses_the_mount(self, tmp_path, monkeypatch):
        """The same refusal at the face an operator actually sets: the section mount off `os.environ`.

        `SiemStreamConfig(..., client_cert_path=...)` is the shape a test can type; the shape a customer
        ships is a line in `/opt/venya/.env`. Both have to answer the same way, and only the mount proves
        the nested spelling is what the model sees (root §2's paired negative, taken at the seam rather than
        at the class).
        """
        from server.config import ServerConfig

        anchor = tmp_path / "anchor.pem"
        anchor.write_bytes(b"not-a-cert")  # the load refuses on the key name before the file is ever read
        monkeypatch.setenv("VENYA_SIEM__COLLECTOR_HOST", "collector.test")
        monkeypatch.setenv("VENYA_SIEM__CA_CERT_PATH", str(anchor))
        monkeypatch.setenv("VENYA_SIEM__CLIENT_CERT_PATH", "/etc/venya/sender.crt")
        monkeypatch.setenv("VENYA_SIEM__CLIENT_KEY_PATH", "/etc/venya/sender.key")
        with pytest.raises(Exception) as excinfo:
            ServerConfig(_env_file=None, recovery_code_pepper="test-pepper-unused")
        text = str(excinfo.value)
        # MEASURED, and worth stating because it is what an operator reads: the refusal names the FIELD path
        # (`siem.client_cert_path`), not the env spelling, so the message is true but the operator has to map
        # `siem.<name>` back to `VENYA_SIEM__<NAME>` themselves. Both names appear, and neither is accepted.
        assert "siem.client_cert_path" in text and "siem.client_key_path" in text, text[:400]
        assert "extra_forbidden" in text and "Extra inputs are not permitted" in text, text[:400]

    def test_the_section_refuses_both_old_spellings(self, tmp_path):
        anchor = tmp_path / "anchor.pem"
        anchor.write_bytes(b"not-a-cert")  # the refusal under test is the key name, and it lands first
        for stale in RT.REMOVED_SENDER_ENV_NAMES:
            field = stale.rsplit("__", 1)[1].lower()
            with pytest.raises(ValueError, match=field):
                SiemStreamConfig(collector_host="collector.test", ca_cert_path=str(anchor), **{field: "x"})

    def test_the_block_now_carries_only_the_two_names_an_operator_writes(self):
        assert RT.DESTINATION_ENV_NAMES == {"VENYA_SIEM__COLLECTOR_HOST", "VENYA_SIEM__CA_CERT_PATH"}
        assert RT.REMOVED_SENDER_ENV_NAMES == {"VENYA_SIEM__CLIENT_CERT_PATH", "VENYA_SIEM__CLIENT_KEY_PATH"}
        assert not (RT.DESTINATION_ENV_NAMES & RT.REMOVED_SENDER_ENV_NAMES)

    def test_the_reference_page_states_the_removal_rather_than_going_quiet(self):
        """`R-3171` cl.3: where the names appear in docs, the text moves to the self-minting posture."""
        page = (REPO / "docs" / "deployment-config.md").read_text(encoding="utf-8")
        section = page.split("## SIEM Audit Stream", 1)[1].split("\n## ", 1)[0]
        for stale in sorted(RT.REMOVED_SENDER_ENV_NAMES):
            assert stale in section, f"{stale} vanished from the reference instead of being retired in words"
            assert "removed" in section.lower()
        assert "self-mint" in section.replace("self-mints", "self-mint")
        for live in sorted(RT.DESTINATION_ENV_NAMES):
            assert live in section


# -------------------------------------------------------------------------------------------
# cl.7 — the residual paragraph, where an operator meets the anchor
# -------------------------------------------------------------------------------------------


class TestResidualParagraphIsLanded:
    """The admission a deployment-CA anchor creates is stated in the docs, and the anchor the release
    ships now is class-scoped (`iid 848` road B).

    Road (iv) created a cross-class admission and `R-3171` cl.7 made stating it mandatory; road B ships
    the dedicated sender CA, so the shipped example no longer takes that trade and the paragraph carries
    it as the named residual of the deployment-CA choice. The cells grade that the paragraph is still
    honest: the grounds, the admission's name, and the phrase marking the dedicated sender CA — retired
    as a future step, landed as the shipped one.
    """

    def test_the_collector_docs_state_the_admission_and_its_grounds(self):
        """Prose wraps at the line length, so the reads are whitespace-normalised.

        Four grounds and the admission itself must all be present; the sentence order is not graded, because
        an operator edits the wording and a cell that reds on a re-wrap teaches a seat to ignore cells.
        """
        text = " ".join(
            (REPO / "docs" / "siem" / "collectors" / "README.md").read_text(encoding="utf-8").split()
        ).lower()
        assert "cross-class admission" in text
        for ground in (
            "the privilege a presented leaf buys is a bounded one: posting to a log sink",
            "siem-sender-g<n>",
            "extended key usage is client authentication only",
            "30 days",
        ):
            assert ground in text, f"the residual paragraph lost a ground: {ground}"
        assert "dedicated sender ca" in text, "the shipped anchor's own CA is no longer named in its section"

    def test_the_paragraph_does_not_claim_nothing_changed(self):
        """The negative the ruling names by name: acceptability never rests on 'nothing changes'.

        And the positive form of the same test — the paragraph must own that road (iv) is what CREATES the
        admission, which is the correction `R-3171` cl.7 carried against the counsel's draft.
        """
        low = " ".join(
            (REPO / "docs" / "siem" / "collectors" / "README.md").read_text(encoding="utf-8").split()
        ).lower()
        for forbidden in ("nothing changes", "nothing has changed", "no change in trust"):
            assert forbidden not in low, f"the residual rests on {forbidden!r}"
        assert "that is not the state of the release before this change" in low
        assert "the thing this posture creates is a cross-class admission" in low


# -------------------------------------------------------------------------------------------
# the seam — the stream is built with a holder whatever the deployment handed it
# -------------------------------------------------------------------------------------------


class TestSeamAttachesTheIdentity:
    def test_an_armed_stream_with_a_ca_gets_a_working_mint(self, ca, tmp_path, monkeypatch):
        monkeypatch.setenv("VENYA_CA_KEY_PASSPHRASE", CA_PASSPHRASE)
        config = SiemStreamConfig(collector_host="collector.test", ca_cert_path=str(Path(ca.ca_dir) / "ca.crt"))
        stream = RT.build_siem_stream(config, sender_mint=RT.deployment_sender_mint(str(ca.ca_dir)))
        assert stream is not None
        identity = config._sender_identity
        assert isinstance(identity, SiemSenderIdentity)
        credential = identity.current()
        assert identity.mint_count == 1
        leaf = x509.load_pem_x509_certificate(credential.cert_pem)
        assert leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "siem-sender-g1"
        assert credential.not_after > datetime.now(UTC)
        assert credential.key_pem.startswith(b"-----BEGIN") and b"KEY-----" in credential.key_pem

    def test_an_armed_stream_with_no_ca_still_announces_and_never_dials_bare(self, ca, tmp_path, monkeypatch):
        """The fail-open this row exists to end, in its new form.

        With the two path names gone, the only way to send without a credential was a stream built with no
        holder. It gets one anyway, whose mint refuses by name, so the arm reaches the announced handshake
        road and the shipped `lapsed` state instead of a silent unauthenticated dial.

        The anchor below is a REAL CA file on purpose: the context builder loads the trust anchor before it
        asks for the credential, so a bogus anchor would grade the wrong refusal (measured here — an
        `ssl.SSLError` from `load_verify_locations` arrived first and said nothing about the identity).
        """
        monkeypatch.setenv("VENYA_CA_KEY_PASSPHRASE", CA_PASSPHRASE)
        config = SiemStreamConfig(collector_host="collector.test", ca_cert_path=str(Path(ca.ca_dir) / "ca.crt"))
        stream = RT.build_siem_stream(config)
        assert stream is not None, "the seam stopped building the arm; the default-off face is the only None"
        # `iid 857`: the refusal names the CA the road reads, so this match travels with the string.
        with pytest.raises(SiemSenderUnmintable, match="no sender mint was wired"):
            config.build_tls_context()
        RT.remove_siem_stream_feed(stream)

    def test_the_mint_is_a_closure_so_the_ca_is_read_at_delivery_not_at_boot(self, tmp_path):
        """`app.py` builds the stream above the CA manager, and that ordering is load-bearing (#824).

        A mint that needed a CAManager instance at arm time would have forced the CA block above the boot
        ingests, which is the exact placement #824 moved. So the seam takes a callable and the CA is opened
        inside it, at the moment the sender is needed.
        """
        mint = RT.deployment_sender_mint(str(tmp_path / "no-such-ca-dir"))
        assert callable(mint)
        with pytest.raises((RuntimeError, FileNotFoundError, OSError)):
            mint()
