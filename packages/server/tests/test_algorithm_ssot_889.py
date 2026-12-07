# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""refs #889 — the mint curve and the accepted key family are named in one place, and every site reads it.

Before this leg the same algorithm choices were restated at fourteen sites: five keygens named
``ec.SECP256R1()`` outright, seven refusal guards spelled out ``isinstance(..., ec.EllipticCurvePublicKey)``
each, and two curve maps each carried a private copy. This suite pins the shape that replaced them:

* GREEN — the five in-slice mints all resolve to ``MINT_CURVE_NAME``, and moving that ONE constant moves
  all five (a cell that fails the day somebody re-hardcodes a site is the point of the leg);
* RED  — a key of a family the guards do not accept is still refused, with the message and the error
  class the shipped suite already asserts. De-duplication is not a loosening;
* OBSERVABLE — the two verifiers that used to answer every miss with one silent ``False`` now say which
  miss it was (unsupported key family vs. a signature that does not verify) while still denying both.

Out of this slice and NOT covered here, on purpose: the five workstation mint sites in
``packages/cli/src/venya_cli/commands.py`` and the installer's ``ecparam`` lines. The CLI half sits on an
unlanded branch owned by leg 2314 and the installer is gated by ``install-script-hashes.MANIFEST``; both
move in leg 2323. A cell that scanned them would be red on this branch for a reason this leg cannot fix.
"""

import logging
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from core.utils import algorithm_policy
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509 import load_pem_x509_certificate
from cryptography.x509.oid import NameOID
from fastapi import HTTPException
from server import ca as ca_module
from server.ca import CAManager, accepted_csr_curve_names
from server.middleware.auth import _cert_signature_verifies
from server.routes import admin_certs as admin_certs_routes
from server.routes import executors as executors_routes
from server.siem_export_sign import _crl_signature_verifies

REPO = Path(__file__).resolve().parents[3]
POLICY_SRC = REPO / "packages" / "core" / "src" / "core" / "utils" / "algorithm_policy.py"
LOGGER_NAME = "venya.server"

#: The in-slice sources: the four CA mints, the sender-CA mint, the pack leaf and the executor's own
#: keygen. Every one of them asks the policy home for its curve instead of naming one.
IN_SLICE_SOURCES = (
    REPO / "packages" / "server" / "src" / "server" / "ca.py",
    REPO / "packages" / "server" / "src" / "server" / "siem_export_sign.py",
    REPO / "packages" / "executor" / "src" / "executor" / "daemon.py",
)

CA_PASSPHRASE = "test-algorithm-ssot-passphrase-" + "x" * 24  # synthetic dev-test literal, never a live value
ADMIN_PASSPHRASE = "test-algorithm-ssot-admin-" + "y" * 24


@pytest.fixture(autouse=True)
def passphrase_set(monkeypatch):
    """The CA write path refuses to create an unencrypted key (#537), so every mint here is encrypted."""
    monkeypatch.setenv("VENYA_CA_KEY_PASSPHRASE", CA_PASSPHRASE)
    monkeypatch.setenv("VENYA_ADMIN_CA_KEY_PASSPHRASE", ADMIN_PASSPHRASE)


def _csr_for(private_key, common_name: str = "algorithm-ssot") -> x509.CertificateSigningRequest:
    """A self-signed CSR carrying the supplied key."""
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Venya"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    return x509.CertificateSigningRequestBuilder().subject_name(subject).sign(private_key, hashes.SHA256())


def _rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _self_signed_cert(private_key, common_name: str) -> x509.Certificate:
    """One self-signed certificate, used as a stand-in anchor in the verifier cells."""
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.now(UTC)
    builder = x509.CertificateBuilder().subject_name(name).issuer_name(name).not_valid_before(now - timedelta(days=1))
    builder = (
        builder.not_valid_after(now + timedelta(days=1))
        .serial_number(int.from_bytes(secrets.token_bytes(8), "big"))
        .public_key(private_key.public_key())
    )
    algorithm = None if isinstance(private_key, ed25519.Ed25519PrivateKey) else hashes.SHA256()
    return builder.sign(private_key, algorithm)


# -------------------------------------------------------------------------------------------
# GREEN — one constant, five mints
# -------------------------------------------------------------------------------------------


def test_the_mint_curve_is_one_the_ca_signs_for():
    """The product may not mint a key its own CA would then refuse to sign."""
    assert algorithm_policy.MINT_CURVE_NAME in accepted_csr_curve_names()
    assert algorithm_policy.mint_curve().name == algorithm_policy.MINT_CURVE_NAME
    assert ca_module.MINT_CURVE_NAME is algorithm_policy.MINT_CURVE_NAME


def test_the_five_in_slice_mints_move_with_the_one_constant(tmp_path, monkeypatch):
    """Flip ``MINT_CURVE_NAME`` and all five mints follow it — a re-hardcoded site stays behind and fails.

    This is the cell the leg exists for. It runs the real minting code, so a site that names a curve
    literal itself stays behind while the constant moves, and this asserts where the constant moved.
    #891 moved the SHIPPED default to secp384r1 (P-384, interim — R-3283 D1); this cell moves the
    constant again, to secp521r1, so the proof survives the flip: five mints follow ONE constant.
    """
    from executor.daemon import _generate_ecdsa_p256_keypair

    monkeypatch.setattr(algorithm_policy, "MINT_CURVE_NAME", "secp521r1")
    assert algorithm_policy.mint_curve().name == "secp521r1", "the flip did not reach the policy home"

    core_ca = CAManager(str(tmp_path / "ca"))
    core_ca.initialize()
    assert load_pem_x509_certificate(core_ca.get_ca_cert_pem()).public_key().curve.name == "secp521r1"

    sender_pem = core_ca.get_sender_ca_cert_pem()
    assert load_pem_x509_certificate(sender_pem).public_key().curve.name == "secp521r1"

    admin_ca = ca_module.AdminCAManager(tmp_path / "admin-ca")
    admin_ca.initialize()
    assert load_pem_x509_certificate(admin_ca.ca_cert_path.read_bytes()).public_key().curve.name == "secp521r1"

    admin_cert, _, _ = admin_ca.sign_admin_cert("venya-core@algorithm-ssot")
    assert admin_cert.public_key().curve.name == "secp521r1"

    assert _generate_ecdsa_p256_keypair().curve.name == "secp521r1"


def test_no_in_slice_site_names_a_curve_literal():
    """The source face of the same claim: the curve constructors exist in the policy module alone.

    The behavioural cell above proves the five sites move; this one proves nothing else in those files
    quietly grew a curve of its own. The CLI and installer sites are out of this slice (see the module
    docstring) and are not scanned.
    """
    literals = ("ec.SECP256R1(", "ec.SECP384R1(", "ec.SECP521R1(")
    for source in IN_SLICE_SOURCES:
        text = source.read_text(encoding="utf-8")
        for literal in literals:
            assert literal not in text, f"{source.name} names a curve itself: {literal!r} — read mint_curve()"
    policy_text = POLICY_SRC.read_text(encoding="utf-8")
    for literal in literals:
        assert policy_text.count(literal) == 1, f"the policy home should hold each curve exactly once: {literal!r}"


# -------------------------------------------------------------------------------------------
# RED — a family the guards do not accept is still refused, with the shipped text
# -------------------------------------------------------------------------------------------


def test_the_ca_signer_refuses_an_unaccepted_family(tmp_path):
    """`CAManager.sign_csr` keeps its ValueError class and its wording."""
    manager = CAManager(str(tmp_path / "ca"))
    manager.initialize()
    with pytest.raises(ValueError, match="Unsupported CSR key type: RSAPublicKey"):
        manager.sign_csr(_csr_for(_rsa_key()), "exec-1")


def test_the_sender_and_admin_signers_refuse_an_unaccepted_family(tmp_path):
    """The other two guards in `ca.py` read the same predicate and keep the same ValueError."""
    manager = CAManager(str(tmp_path / "ca"))
    manager.initialize()
    manager.ensure_sender_ca()
    with pytest.raises(ValueError, match="Unsupported CSR key type: RSAPublicKey"):
        manager.sign_siem_sender_csr(_csr_for(_rsa_key()), anchor_generation=1)

    admin_ca = ca_module.AdminCAManager(tmp_path / "admin-ca")
    admin_ca.initialize()
    with pytest.raises(ValueError, match="Unsupported CSR key type: RSAPublicKey"):
        admin_ca.sign_admin_csr(_csr_for(_rsa_key()), "venya-core@algorithm-ssot", 3600)


def test_the_two_route_prechecks_refuse_an_unaccepted_family():
    """The registration validator raises ValueError; the admin preflight raises the 400."""
    csr = _csr_for(_rsa_key())
    with pytest.raises(ValueError, match="Unsupported key type: RSAPublicKey"):
        executors_routes.validate_csr_key_strength(csr)
    with pytest.raises(HTTPException) as raised:
        admin_certs_routes._preflight_csr_key(csr)
    assert raised.value.status_code == 400
    assert raised.value.detail.startswith("Unsupported CSR key type: RSAPublicKey")


# -------------------------------------------------------------------------------------------
# OBSERVABLE — the two verifiers say which miss happened, and still deny
# -------------------------------------------------------------------------------------------


def test_the_leaf_verifier_separates_an_unsupported_family_from_a_bad_signature(caplog):
    """Both deny; only one of them is a key-family problem."""
    other_anchor = _self_signed_cert(ec.generate_private_key(ec.SECP256R1()), "ssot-other")
    stranger = _self_signed_cert(ec.generate_private_key(ec.SECP384R1()), "ssot-stranger")
    ed_anchor = _self_signed_cert(ed25519.Ed25519PrivateKey.generate(), "ssot-ed")

    with caplog.at_level(logging.WARNING, logger=LOGGER_NAME):
        family_denied = _cert_signature_verifies(stranger, ed_anchor)
        family_message = caplog.text
        caplog.clear()
        signature_denied = _cert_signature_verifies(stranger, other_anchor)
        signature_message = caplog.text

    assert family_denied is False and signature_denied is False, "both misses must still fail closed"
    assert "not a family this check verifies" in family_message
    assert "does not verify" in signature_message
    assert family_message != signature_message


def test_the_crl_verifier_separates_an_unsupported_family_from_a_bad_signature(caplog):
    """The same two reasons, over the CRL's own signed region."""
    signing_key = ec.generate_private_key(ec.SECP256R1())
    anchor = _self_signed_cert(signing_key, "ssot-crl-anchor")
    other = _self_signed_cert(ec.generate_private_key(ec.SECP256R1()), "ssot-crl-other")
    ed_anchor = _self_signed_cert(ed25519.Ed25519PrivateKey.generate(), "ssot-crl-ed")

    now = datetime.now(UTC)
    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(anchor.subject)
        .last_update(now - timedelta(hours=1))
        .next_update(now + timedelta(days=1))
        .sign(signing_key, hashes.SHA256())
    )

    with caplog.at_level(logging.WARNING, logger=LOGGER_NAME):
        family_denied = _crl_signature_verifies(crl, ed_anchor)
        family_message = caplog.text
        caplog.clear()
        signature_denied = _crl_signature_verifies(crl, other)
        signature_message = caplog.text

    assert family_denied is False and signature_denied is False, "both misses must still fail closed"
    assert "not a family this check verifies" in family_message
    assert "does not verify" in signature_message
    assert family_message != signature_message


# -------------------------------------------------------------------------------------------
# refs #892 — the gate reads a NAMED curve list, never an absence
# -------------------------------------------------------------------------------------------


def test_the_named_curve_set_is_the_list_the_gate_reads():
    """AC1: acceptance reads the policy's named list — the CA's label map is pinned to it, and the
    mint curve is named in the allowed set."""
    assert accepted_csr_curve_names() == algorithm_policy.ALLOWED_CSR_CURVE_NAMES
    assert tuple(ca_module.ACCEPTED_CSR_CURVE_LABELS) == algorithm_policy.ALLOWED_CSR_CURVE_NAMES
    assert algorithm_policy.MINT_CURVE_NAME in algorithm_policy.ALLOWED_CSR_CURVE_NAMES


def test_moving_the_named_list_moves_the_signer_and_the_hint(tmp_path, monkeypatch):
    """AC5: drop P-521 from the ONE named list and the signer refuses it with the named sentence
    while the hint stops advertising it — a re-hardcoded acceptance site stays behind and fails."""
    monkeypatch.setattr(algorithm_policy, "ALLOWED_CSR_CURVE_NAMES", ("secp256r1", "secp384r1"))
    manager = CAManager(str(tmp_path / "ca"))
    manager.initialize()
    csr_521 = _csr_for(ec.generate_private_key(ec.SECP521R1()))
    with pytest.raises(ValueError, match="Unsupported curve: secp521r1") as excinfo:
        manager.sign_csr(csr_521, "exec-1")
    assert "not named" in str(excinfo.value)
    assert "secp521r1" not in ca_module.csr_curve_hint()


def test_the_gate_refuses_an_unnamed_curve_with_the_named_sentence(tmp_path):
    """RED, enforced today: secp224r1 was never in any map — the refusal now names the policy's
    allowed set, so the list is proven enforced, not decorative."""
    manager = CAManager(str(tmp_path / "ca"))
    manager.initialize()
    csr = _csr_for(ec.generate_private_key(ec.SECP224R1()))
    with pytest.raises(ValueError, match="Unsupported curve: secp224r1") as excinfo:
        manager.sign_csr(csr, "exec-1")
    assert "named allowed set" in str(excinfo.value)


def test_the_gate_refuses_eddsa_with_the_named_sentence(tmp_path):
    """RED, enforced today: EdDSA is named excluded (the advisory's not-approved set); the family
    guard's refusal says which decision excluded it."""
    manager = CAManager(str(tmp_path / "ca"))
    manager.initialize()
    ed_key = ed25519.Ed25519PrivateKey.generate()
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "algorithm-ssot")]))
        .sign(ed_key, None)  # an Ed25519 signature carries no separate hash
    )
    with pytest.raises(ValueError, match="Unsupported CSR key type: Ed25519PublicKey") as excinfo:
        manager.sign_csr(csr, "exec-1")
    assert "EdDSA" in str(excinfo.value)


def test_p256_is_named_refused_for_new_anchors_but_accepted_today(tmp_path):
    """The list CONTENT for P-256 (R-3283): named refused-for-new-anchors, with
    the enforced refusal riding the mint-default flip (iid 891). Today the gate accepts P-256 and
    P-384 — no regression on the current default path (AC3)."""
    assert "secp256r1" in algorithm_policy.ALLOWED_CSR_CURVE_NAMES
    assert "secp256r1" in algorithm_policy.REFUSED_FOR_NEW_ANCHOR_CURVE_NAMES
    sentence = algorithm_policy.curve_refusal_sentence("secp256r1")
    assert "refused for new anchors" in sentence
    assert "interim" in sentence and "ML-DSA-87" in sentence  # never presented as terminal
    manager = CAManager(str(tmp_path / "ca"))
    manager.initialize()
    for curve in (ec.SECP256R1(), ec.SECP384R1()):
        cert = manager.sign_csr(_csr_for(ec.generate_private_key(curve)), "exec-1")
        assert isinstance(cert, x509.Certificate)
