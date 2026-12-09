# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#797 — the expiry refusal names the door ordering and the platform-true ceremony requirement.

The ordering is real and stays: the expiry arm raises in the dial path before the pair is
presented, and the passphrase door lives inside the key-presenting path behind it. This leg
does not reorder the doors — it makes the TEXT honest for the operator the ordering strands:
an aged pair whose key is encrypted with no passphrase configured hears only "the certificate
expired" and never the sentence about the passphrase variable. Two sentences cure that, and
each has its own cell here, so reverting either sentence reddens this file:

1. the ORDERING sentence — the pair is renewed BEFORE any passphrase guidance applies, so the
   reader stops looking for a passphrase variable that cannot help yet; the repair command is
   kept, not replaced;
2. the PLATFORM sentence — the renew ceremony is interactive on every platform: a key touch,
   and a terminal for the PIN prompt where the key needs one. The Windows line stays; the
   Linux/macOS half states what the renew path actually requires there, sourced to the
   ``request_pin`` TTY check in ``venya_cli.fido2_client`` (the same mechanism the
   beta-known-limitations page describes), not restated from the Windows sentence.

Verifying either sentence at the LIVE passphrase door is a ceremony first. The ordering above
puts the expiry arm ahead of the pair, so a live check run against an aged pair raises there and
never reaches the door it meant to verify: the run silently measures the expiry path instead.
Hold a non-expired pair — renewed, with the passphrase supplied where the key needs one — before
reading a door's answer, and read a run without that state as evidence about the expiry sentence
alone. The caveat binds physical and live-door verification only. The cells in this file assert on
the refusal TEXT, not on a door, so they are unaffected and need no ceremony.
"""

import datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.x509.oid import NameOID
from venya_cli.commands import admin_cert_expiry_refusal

UTC = datetime.UTC


def _expired_cert(tmp_path: Path) -> Path:
    """A real cert, expired four minutes ago, written to disk. Returns its path."""
    now = datetime.datetime.now(UTC)
    key = ed25519.Ed25519PrivateKey.generate()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "admin-bot@workstation")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(0x797_0001)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now - datetime.timedelta(minutes=4))
        .sign(key, None)
    )
    path = tmp_path / "admin-expired.crt"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return path


def _text(tmp_path: Path) -> str:
    return admin_cert_expiry_refusal(str(_expired_cert(tmp_path)), site="this admin request")


class TestTheOrderingSentence:
    """Reverting the ordering sentence reddens the first cell."""

    def test_the_refusal_names_the_ordering_and_keeps_the_repair(self, tmp_path):
        text = _text(tmp_path)
        # The ordering: renewal comes before any passphrase guidance applies.
        assert "BEFORE any passphrase" in text
        assert "the passphrase door is never reached" in text
        # The repair is kept, not replaced — the operator still gets the command.
        assert "venya admin cert renew" in text


class TestThePlatformSentence:
    """Reverting the platform sentence reddens the second cell."""

    def test_the_refusal_states_the_platform_true_ceremony_requirement(self, tmp_path):
        text = _text(tmp_path)
        # The Windows line stays exactly as it was (the win11 page quotes it).
        assert "interactive desktop session" in text
        # The Linux/macOS half: the renew path's own requirement, not a Windows restatement.
        assert "Linux and macOS" in text
        assert "that terminal must be attached" in text
        # The stop the headless operator actually meets, in the product's own words.
        assert "No TTY available — cannot prompt for PIN." in text
