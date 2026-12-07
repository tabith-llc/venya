# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""refs #889 — the executor's keygen and its CA-key guard read the one algorithm home.

The daemon used to name the P-256 constructor itself and to spell out its own ``isinstance`` family test.
Both now ask ``core.utils.algorithm_policy``, the module the server's CA reads too, so an algorithm
decision moves the two halves together. The server-side half of this claim lives in
``packages/server/tests/test_algorithm_ssot_889.py``; this file covers only what the executor owns.
"""

import secrets
from datetime import UTC, datetime, timedelta

import pytest
from core.utils import algorithm_policy
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from executor.daemon import CertificateValidationError, _generate_ecdsa_p256_keypair, _verify_ca_signature


def _self_signed_cert(private_key, common_name: str) -> x509.Certificate:
    """One self-signed certificate, standing in for a CA anchor."""
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.now(UTC)
    builder = x509.CertificateBuilder().subject_name(name).issuer_name(name).not_valid_before(now - timedelta(days=1))
    builder = (
        builder.not_valid_after(now + timedelta(days=1))
        .serial_number(int.from_bytes(secrets.token_bytes(8), "big"))
        .public_key(private_key.public_key())
    )
    return builder.sign(private_key, hashes.SHA256())


def test_the_daemon_keypair_moves_with_the_one_constant(monkeypatch):
    """A re-hardcoded curve in the daemon would stay behind while the constant moved, and fail here.
    #891 moved the shipped default to secp384r1; this cell moves the constant again, to secp521r1."""
    monkeypatch.setattr(algorithm_policy, "MINT_CURVE_NAME", "secp521r1")
    assert _generate_ecdsa_p256_keypair().curve.name == "secp521r1"


def test_the_ca_key_guard_still_refuses_an_unaccepted_family():
    """The refusal keeps its class and its wording — reading the shared predicate did not loosen it."""
    ca_cert = _self_signed_cert(rsa.generate_private_key(public_exponent=65537, key_size=2048), "ssot-rsa-ca")
    leaf = _self_signed_cert(ec.generate_private_key(ec.SECP256R1()), "ssot-leaf")
    with pytest.raises(CertificateValidationError, match="Unsupported CA key type: RSAPublicKey"):
        _verify_ca_signature(leaf, ca_cert)


def test_the_ca_key_guard_still_accepts_the_family_it_mints():
    """The paired positive: the anchor the product actually mints still verifies."""
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_cert = _self_signed_cert(ca_key, "ssot-ec-ca")
    leaf = _self_signed_cert(ca_key, "ssot-leaf")
    _verify_ca_signature(leaf, ca_cert)  # no raise
