# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Attestation enforcement — queue #2 leg 2 (#1): strict asks the list, open asks nothing.

The posture is ruled (R-3335 adopted the drafter's shape; R-3336 fixed the polarity):
`open` is the shipped default and records-and-accepts, `strict` is opt-in and refuses
at enrollment with the refusal channel named. These cells grade both halves against a
REAL chain, not a mock — every statement here is a packed full attestation signed by a
generated key under a generated attestation certificate, verified by the library's own
verifier over roots this test pins. Nothing in the file touches production trust
material or a physical key.

The pairs, each with the negative that could have failed it (root §2):

- a key IN the set enrolls under strict, and the same key enrolls under open;
- a key whose AAGUID is not in the set is refused under strict with
  `aaguid_not_allowed` — and STILL enrolls under open, because the default is the ruled
  one and strict is opt-in;
- a key whose AAGUID IS in the set but whose chain reaches a root nobody pinned is
  refused with `untrusted_root` — the same statement with the right root pinned
  enrolls, which is what tells a correct rejection apart from an accidental one;
- `fmt="none"` is refused with `fmt_none` under strict, and a stripped client under
  open is untouched;
- a SELF attestation — a packed statement with no certificate — is refused under
  strict with `unverifiable`, whether or not its self-reported AAGUID is in the
  set (an allowlisted claim from that shape is circular, 5207 F1 / leg 5231), and
  STILL enrolls under open, which reads no shape at all;
- an empty set refuses everything under strict, loudly, instead of passing silently;
- `open` reads no trust file at all: a directory of unreadable PEMs cannot break the
  shipped default, while the same directory stops a `strict` boot naming the file.

The TrustKey negative half is a PHYSICAL cell — a real key at a real machine, which no
cell in this file can stand in for. What it must show is stated here so the two legs
cannot drift: a full/packed statement, a chain to a root absent from the bundled set,
and clean enrollment under open. Its refusal channel is `aaguid_not_allowed`, which is
the cell built below from a second generated vendor — the shape a cross-vendor key
presents through.
"""

import base64
import hashlib
import json
import struct
from datetime import UTC, datetime

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fido2 import cbor as fido2_cbor
from fido2.webauthn import ES256
from server.fido2.attestation_policy import (
    CHANNEL_AAGUID_NOT_ALLOWED,
    CHANNEL_FMT_NONE,
    CHANNEL_INVALID_ATTESTATION,
    CHANNEL_NO_PINNED_ROOTS,
    CHANNEL_UNTRUSTED_ROOT,
    CHANNEL_UNVERIFIABLE,
    AttestationPolicy,
    AttestationPolicyError,
    canonical_aaguid,
)
from server.fido2.manager import Fido2Manager, WebAuthnError

from tests.fido2_db import manager_with_db, peek_challenge_data

RP_ID = "venya-core-1"
RP_ID_HASH = hashlib.sha256(RP_ID.encode()).digest()

#: The FIDO attestation-certificate extension. The library reads `value[2:]` as the
#: AAGUID, so the two leading bytes are whatever the vendor prefixes them with; this
#: fixture pins the library's reading, not a vendor's encoding.
OID_AAGUID = x509.ObjectIdentifier("1.3.6.1.4.1.45724.1.1.4")

AAGUID_VETTED = bytes(range(16))  # a model this fleet has vouched for
AAGUID_OTHER = bytes(range(16, 32))  # the cross-vendor model, absent from the set
CRED_ID = b"leg2-cred"


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _subject(cn: str) -> x509.Name:
    """The subject a packed attestation certificate must carry (the library checks it)."""
    return x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, cn),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Authenticator Attestation"),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ]
    )


_NOT_BEFORE = datetime(2020, 1, 1, tzinfo=UTC)
_NOT_AFTER = datetime(2030, 1, 1, tzinfo=UTC)


def _mint_vendor(label: str, aaguid: bytes):
    """One vendor: a root CA and the attestation certificate its keys speak with.

    Both halves are generated here, so the file proves the chain walk with real
    signatures and real certificate extensions and ships no trust material of anyone's.
    """
    root_key = ec.generate_private_key(ec.SECP256R1())
    root_name = _subject(f"{label} Attestation Root")
    root_cert = (
        x509.CertificateBuilder()
        .subject_name(root_name)
        .issuer_name(root_name)
        .public_key(root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_NOT_BEFORE)
        .not_valid_after(_NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(root_key, hashes.SHA256())
    )

    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(_subject(f"{label} Authenticator CA"))
        .issuer_name(root_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_NOT_BEFORE)
        .not_valid_after(_NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.UnrecognizedExtension(OID_AAGUID, b"\x00\x01" + aaguid), critical=False)
        .sign(root_key, hashes.SHA256())
    )
    return {
        "leaf_key": leaf_key,
        "leaf_der": leaf_cert.public_bytes(serialization.Encoding.DER),
        "root_pem": root_cert.public_bytes(serialization.Encoding.PEM),
    }


@pytest.fixture(scope="module")
def vendor_a():
    return _mint_vendor("Vetted Vendor", AAGUID_VETTED)


@pytest.fixture(scope="module")
def vendor_b():
    return _mint_vendor("Other Vendor", AAGUID_OTHER)


def _trust_dir(tmp_path, *, aaguids=(), roots=(), name="trust"):
    """An operator trust directory: the shape `VENYA_FIDO2__ATTESTATION_TRUST_DIR` names."""
    directory = tmp_path / name
    (directory / "roots").mkdir(parents=True, exist_ok=True)
    (directory / "aaguids.txt").write_text("\n".join(aaguids) + "\n", encoding="utf-8")
    for number, pem in enumerate(roots):
        (directory / "roots" / f"root-{number}.pem").write_bytes(pem)
    return str(directory)


def _enroll(manager, vendor, *, aaguid=AAGUID_VETTED, fmt="packed", tamper_sig=False, self_attest=False):
    """A full registration ceremony against a real packed statement from `vendor`.

    `self_attest=True` builds the SELF shape instead — no x5c, signed by the
    credential key itself, what a self-attesting (or counterfeit) authenticator
    emits (the 5207 F1 repro's shape). Returns the stored credential, or raises
    `WebAuthnError` the way the routes see it.
    """
    challenge_id, options = manager.start_registration(user_id="u1", username="u1")
    raw = peek_challenge_data(manager.store._sessions, challenge_id)["raw_challenge"]
    client_data_json = json.dumps(
        {
            "type": "webauthn.create",
            "challenge": _b64url(raw),
            "origin": f"https://{RP_ID}",
            "crossOrigin": False,
        },
        separators=(",", ":"),
    ).encode()
    client_data_hash = hashlib.sha256(client_data_json).digest()

    credential_key = ec.generate_private_key(ec.SECP256R1())
    public_key = credential_key.public_key()
    cose_key = dict(ES256.from_cryptography_key(public_key))
    credential_data = aaguid + struct.pack(">H", len(CRED_ID)) + CRED_ID + fido2_cbor.encode(cose_key)
    flags = 0x01 | 0x04 | 0x40  # UP | UV | AT
    auth_data = RP_ID_HASH + bytes([flags]) + struct.pack(">I", 1) + credential_data

    if fmt == "none":
        att_stmt: dict = {}
    elif self_attest:
        # The SELF shape: no x5c, the credential key signing its own statement.
        att_stmt = {"alg": -7, "sig": credential_key.sign(auth_data + client_data_hash, ec.ECDSA(hashes.SHA256()))}
    else:
        signature = vendor["leaf_key"].sign(auth_data + client_data_hash, ec.ECDSA(hashes.SHA256()))
        att_stmt = {"alg": -7, "x5c": [vendor["leaf_der"]], "sig": signature}
        if tamper_sig:
            att_stmt["sig"] = bytes(b ^ 0xFF for b in signature[:8]) + signature[8:]

    attestation_object = fido2_cbor.encode({"fmt": fmt, "authData": auth_data, "attStmt": att_stmt})
    response = {
        "id": _b64url(CRED_ID),
        "response": {
            "attestationObject": _b64url(attestation_object),
            "clientDataJSON": _b64url(client_data_json),
        },
    }
    return manager.finish_registration(challenge_id, response), options


def _manager(tmp_path, **kwargs):
    """A manager over a fresh SQLite file; a named sub-directory is made if asked for."""
    tmp_path.mkdir(parents=True, exist_ok=True) if not tmp_path.is_dir() else None
    manager, _factory = manager_with_db(tmp_path, rp_id=RP_ID, rp_name="Venya", **kwargs)
    return manager


class TestOpenIsTheShippedDefault:
    """The default is the ruled one: strict is opt-in, and nothing new can refuse a key."""

    def test_a_key_outside_every_set_enrolls_under_open(self, tmp_path, vendor_a):
        """The paired negative for the whole leg: with an EMPTY set, open still enrolls."""
        manager = _manager(tmp_path)
        cred, _options = _enroll(manager, vendor_a)
        assert cred.credential_id == CRED_ID
        assert cred.attestation_fmt == "packed"

    def test_open_asks_for_no_attestation_and_strict_asks_for_direct(self, tmp_path, vendor_a):
        """One word flips with the posture: the client already ships the packed statement."""
        open_manager = _manager(tmp_path, attestation_posture="open")
        _cid, open_options = open_manager.start_registration(user_id="u1", username="u1")
        assert open_options["attestation"] == "none"

        strict_dir = _trust_dir(tmp_path, aaguids=[canonical_aaguid(AAGUID_VETTED)])
        strict_manager = _manager(tmp_path / "strict", attestation_posture="strict", attestation_trust_dir=strict_dir)
        _cid, strict_options = strict_manager.start_registration(user_id="u1", username="u1")
        assert strict_options["attestation"] == "direct"

    def test_a_directory_of_unreadable_roots_cannot_break_the_default(self, tmp_path, vendor_a):
        """`open` opens no trust file, so a broken operator directory changes nothing."""
        broken = tmp_path / "broken"
        (broken / "roots").mkdir(parents=True)
        (broken / "roots" / "not-a-certificate.pem").write_text("not a certificate\n")
        manager = _manager(tmp_path, attestation_trust_dir=str(broken))
        cred, _options = _enroll(manager, vendor_a)
        assert cred.credential_id == CRED_ID


class TestStrictGovernsByTheList:
    """Under strict the list is the product: membership decides, and the channel names it."""

    def test_a_key_in_the_set_enrolls_and_the_same_key_is_refused_when_it_is_not(self, tmp_path, vendor_a, vendor_b):
        trust = _trust_dir(tmp_path, aaguids=[canonical_aaguid(AAGUID_VETTED)], roots=[vendor_a["root_pem"]])
        manager = _manager(tmp_path / "in", attestation_posture="strict", attestation_trust_dir=trust)
        cred, _options = _enroll(manager, vendor_a)
        assert cred.credential_id == CRED_ID, "an allowlisted key with a pinned root must enroll"

        # The same posture, the same key material — only the AAGUID is outside the set.
        refused = _manager(tmp_path / "out", attestation_posture="strict", attestation_trust_dir=trust)
        with pytest.raises(WebAuthnError) as caught:
            _enroll(refused, vendor_b, aaguid=AAGUID_OTHER)
        assert CHANNEL_AAGUID_NOT_ALLOWED in str(caught.value), str(caught.value)

        # ... and that same key enrolls under the shipped default.
        opened = _manager(tmp_path / "open")
        cred_open, _o = _enroll(opened, vendor_b, aaguid=AAGUID_OTHER)
        assert cred_open.credential_id == CRED_ID

    def test_an_allowlisted_aaguid_with_an_unpinned_root_is_refused_as_untrusted(self, tmp_path, vendor_a, vendor_b):
        """The channel pair that tells correct-reject from accidental-reject.

        The AAGUID is vetted and listed; only the root is missing. Pinning the OTHER
        vendor's root must not stand it up — the chain walk is real, not a membership
        test wearing a chain check's name.
        """
        trust = _trust_dir(tmp_path, aaguids=[canonical_aaguid(AAGUID_VETTED)], roots=[vendor_b["root_pem"]])
        manager = _manager(tmp_path / "unpinned", attestation_posture="strict", attestation_trust_dir=trust)
        with pytest.raises(WebAuthnError) as caught:
            _enroll(manager, vendor_a)
        assert CHANNEL_UNTRUSTED_ROOT in str(caught.value), str(caught.value)

    def test_the_same_key_enrolls_once_the_right_root_is_pinned(self, tmp_path, vendor_a):
        """The control for the cell above: nothing but the pin changes."""
        trust = _trust_dir(tmp_path, aaguids=[canonical_aaguid(AAGUID_VETTED)], roots=[vendor_a["root_pem"]])
        manager = _manager(tmp_path / "pinned", attestation_posture="strict", attestation_trust_dir=trust)
        cred, _options = _enroll(manager, vendor_a)
        assert cred.credential_id == CRED_ID

    def test_a_stripped_statement_is_refused_with_its_own_channel(self, tmp_path, vendor_a):
        trust = _trust_dir(tmp_path, aaguids=[canonical_aaguid(AAGUID_VETTED)], roots=[vendor_a["root_pem"]])
        manager = _manager(tmp_path / "none", attestation_posture="strict", attestation_trust_dir=trust)
        with pytest.raises(WebAuthnError) as caught:
            _enroll(manager, vendor_a, fmt="none")
        assert CHANNEL_FMT_NONE in str(caught.value), str(caught.value)

    def test_a_statement_that_does_not_sign_is_not_passed_by_membership(self, tmp_path, vendor_a):
        """A listed AAGUID and a pinned root are not a signature: the sig is the evidence."""
        trust = _trust_dir(tmp_path, aaguids=[canonical_aaguid(AAGUID_VETTED)], roots=[vendor_a["root_pem"]])
        manager = _manager(tmp_path / "sig", attestation_posture="strict", attestation_trust_dir=trust)
        with pytest.raises(WebAuthnError) as caught:
            _enroll(manager, vendor_a, tamper_sig=True)
        assert CHANNEL_INVALID_ATTESTATION in str(caught.value), str(caught.value)

    def test_an_empty_set_refuses_everything_instead_of_passing_silently(self, tmp_path, vendor_a):
        """The ruled loud refusal (N10): strict with no pinned roots refuses, and says so
        under the LOADER's own channel — a wiring state, not a verdict about the key."""
        manager = _manager(tmp_path, attestation_posture="strict")
        with pytest.raises(WebAuthnError) as caught:
            _enroll(manager, vendor_a)
        assert CHANNEL_NO_PINNED_ROOTS in str(caught.value), str(caught.value)

    def test_allowlisted_aaguids_without_roots_still_refuse_under_the_loader_channel(self, tmp_path, vendor_a):
        """N10's discriminating half: a vetted AAGUID does not substitute for a pinned
        root. The refusal must name the missing trust decision, not the model."""
        trust = _trust_dir(tmp_path, aaguids=[canonical_aaguid(AAGUID_VETTED)], roots=[])
        manager = _manager(tmp_path / "noroots", attestation_posture="strict", attestation_trust_dir=trust)
        with pytest.raises(WebAuthnError) as caught:
            _enroll(manager, vendor_a)
        assert CHANNEL_NO_PINNED_ROOTS in str(caught.value), str(caught.value)
        assert CHANNEL_AAGUID_NOT_ALLOWED not in str(caught.value), str(caught.value)

    def test_a_refused_enrollment_leaves_no_credential_behind(self, tmp_path, vendor_b):
        """The refusal sits before the store, so a refused key cannot half-enroll."""
        manager = _manager(tmp_path, attestation_posture="strict")
        with pytest.raises(WebAuthnError):
            _enroll(manager, vendor_b, aaguid=AAGUID_OTHER)
        assert manager.store.get_user_credentials("u1") == []


class TestSelfAttestationIsUnverifiable:
    """The design's N3 row, shipped (leg 5231, closing 5207's F1).

    A SELF attestation carries no certificate to walk, and its AAGUID is
    self-reported by the very key it claims to name — so under strict it is
    refused on its own channel, whatever the list says. The library's one-cert
    chain check is vacuous on an empty trust path, which is the mechanism the
    5207 review reproduced; these cells are the suite's half of the close.
    """

    def test_a_self_attestation_claiming_an_allowlisted_aaguid_is_refused_unverifiable(self, tmp_path, vendor_a):
        """The 5207 F1 shape end to end: allowlisted AAGUID, pinned root, SELF
        shape. The membership gate passes and the claim is circular, so the
        refusal names the missing certificate — and nothing is stored."""
        trust = _trust_dir(tmp_path, aaguids=[canonical_aaguid(AAGUID_VETTED)], roots=[vendor_a["root_pem"]])
        manager = _manager(tmp_path / "self", attestation_posture="strict", attestation_trust_dir=trust)
        with pytest.raises(WebAuthnError) as caught:
            _enroll(manager, vendor_a, self_attest=True)
        assert CHANNEL_UNVERIFIABLE in str(caught.value), str(caught.value)
        assert manager.store.get_user_credentials("u1") == []

    def test_a_self_attestation_outside_the_set_still_names_the_membership_gate(self, tmp_path, vendor_a):
        """The admission pair: the out-of-set control keeps its own channel —
        membership fires before the shape's door, as the order prescribes."""
        trust = _trust_dir(tmp_path, aaguids=[canonical_aaguid(AAGUID_VETTED)], roots=[vendor_a["root_pem"]])
        manager = _manager(tmp_path / "self-out", attestation_posture="strict", attestation_trust_dir=trust)
        with pytest.raises(WebAuthnError) as caught:
            _enroll(manager, vendor_a, aaguid=AAGUID_OTHER, self_attest=True)
        assert CHANNEL_AAGUID_NOT_ALLOWED in str(caught.value), str(caught.value)

    def test_a_self_attestation_enrolls_under_open_unchanged(self, tmp_path, vendor_a):
        """The paired positive: open reads no shape and no trust file — the
        record-and-accept default is untouched by a strict-only refusal."""
        manager = _manager(tmp_path / "self-open")
        cred, _options = _enroll(manager, vendor_a, self_attest=True)
        assert cred.credential_id == CRED_ID


class TestTheSetIsReadAndNeverGuessed:
    """The list is data: how it is read, and what happens when it cannot be."""

    def test_an_unreadable_root_stops_a_strict_boot_naming_the_file(self, tmp_path):
        broken = tmp_path / "broken"
        (broken / "roots").mkdir(parents=True)
        (broken / "roots" / "rot.pem").write_text("this is not a certificate\n")
        with pytest.raises(AttestationPolicyError) as caught:
            Fido2Manager(rp_id=RP_ID, attestation_posture="strict", attestation_trust_dir=str(broken))
        assert "rot.pem" in str(caught.value), str(caught.value)

    def test_a_bad_posture_is_refused_by_the_config_itself(self):
        from pydantic import ValidationError
        from server.config import Fido2Config

        with pytest.raises(ValidationError):
            Fido2Config(attestation_posture="permissive")
        assert Fido2Config().attestation_posture == "open", "the shipped default moved"

    def test_the_bundled_set_ships_and_reads_as_one_shape(self):
        """The bundle is a real directory the package ships, and it parses."""
        policy = AttestationPolicy("strict")
        trust = policy.trust()
        assert trust.aaguids == frozenset(), "the bundled set ships empty until roots are intaken"
        assert trust.roots == ()
        assert any("attestation_roots" in source for source in trust.sources)

    def test_bare_hex_and_hyphenated_read_as_the_same_entry(self, tmp_path, vendor_a):
        """An operator may type either shape; both must vouch for the same model."""
        bare = canonical_aaguid(AAGUID_VETTED).replace("-", "")
        trust = AttestationPolicy(
            "strict", trust_dir=_trust_dir(tmp_path, aaguids=[bare], roots=[vendor_a["root_pem"]])
        ).trust()
        assert canonical_aaguid(AAGUID_VETTED) in trust.aaguids
        assert len(trust.aaguids) == 1, "one model must not read as two entries"

    def test_a_line_that_is_not_an_aaguid_is_refused_not_skipped(self, tmp_path):
        directory = tmp_path / "half"
        directory.mkdir()
        (directory / "aaguids.txt").write_text("# a comment\nnot-an-aaguid\n")
        with pytest.raises(AttestationPolicyError):
            AttestationPolicy("strict", trust_dir=str(directory), bundled_dir=None).trust()
