# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#862 — the admin revoke road echoes a serial at the width the certificate carries.

**What was measured, not inferred.** `wave71-specs-20261201/ultra-leg2148-raws/raw-15-cell3b-B2-width.out`
caught a live 403 body naming `e206ba5020182f5a5781931698f8054918b0ef1` for a certificate whose DER
serial is `0E206BA5020182F5A5781931698F8054918B0EF1` — 39 hex where the cert says 40.
`raw-16-cell3b-B2-serial-width-math.out` named the mechanism: the print is an integer round-trip, and
`canonical_serial`'s 16 is a FLOOR, so a dropped leading nibble cannot be restored downstream. Measured at
this pen over 500 draws of the CA road's own `x509.random_serial_number()`: bit length 149–159, and the
unpadded hex came out 39 or 38 digits about **one time in seven** (430/500 at 40). So this is not a
corner — it is every seventh CA-issued serial.

**The harm is the copy-paste road.** The refusal tells the operator to register the string it prints, and
that string is not the one `openssl x509 -serial` prints, so he registers a value he cannot match to the
certificate in his hand.

| cell | what it stops |
|---|---|
| a zero-top-nibble serial keeps its zero on the status print | the widened echo leaking out of the refusal only, so a 200 answer still names a short value |
| the refusal body names the certificate's own width | the shipped defect, on the arm the operator actually meets first |
| the pasted echo finds the row | a fix that prints prettier text than the store resolves — the copy must be USEABLE, not just long |
| the row keeps #481's write form while the body carries the width | a fix that quietly moves the STORAGE text, which is the half #481 ruled and every exact-match helper in the fleet reads |
| a 16-hex serial and a 40-hex serial without a leading zero are untouched | width creep: this leg fixes a lost digit, it does not re-pad the fleet's boot credentials |
| an odd-length input pads up to even | an echo that still cannot be matched to an even-padded DER print |
| uppercase in, lowercase out; 65 chars still 400 | the two halves of the #481/#684 contract this route already owes, re-pinned so a "fix" cannot quietly move them |

Harness: `test_admin_cert_membership_684.py`'s — real SQLite, the admin routes mounted, auth overridden —
imported by name, house precedent (#658, #836, #684, #851).
"""

from __future__ import annotations

import re

try:
    from .test_admin_cert_membership_684 import (
        ADMIN,
        _mint_admin_credential,
        _register,
        _revoke,
        env,
    )
except ImportError:  # pytest rootdir/tests-path import mode
    from test_admin_cert_membership_684 import (  # noqa: F401
        ADMIN,
        _mint_admin_credential,
        _register,
        _revoke,
        env,
    )

from core.iam.models import AdminCertRevocation
from core.utils.cert_serial import SERIAL_HEX_MIN_WIDTH, canonical_serial, serial_match_key

#: raw-15's live value, as the certificate and `openssl x509 -serial` name it.
ZERO_TOP = "0e206ba5020182f5a5781931698f8054918b0ef1"  # pragma: allowlist secret
#: What the shipped echo printed for it — the same number, one nibble short.
ZERO_TOP_SHORT = ZERO_TOP[1:]
#: 40 hex with a non-zero top nibble: already even, already right, must not move.
PLAIN_40 = "5803696f1234567890abcdef1234567890f69d0b"  # pragma: allowlist secret
#: The boot/leaf class the store holds today.
SIXTEEN = "a" * 16

_ECHO_RE = re.compile(r"serial ([0-9a-f]+) names")


def _registered(SessionLocal, serial: str) -> None:
    """Put one admin credential in the population, minted with the serial under test."""
    s = SessionLocal()
    _register(s, _mint_admin_credential(cn=ADMIN["user_id"], serial=int(serial, 16))[0])
    s.close()


def test_the_status_print_keeps_the_leading_zero(env):
    """A revoked credential answers at the certificate's width, not at the floor."""
    client, SessionLocal = env
    _registered(SessionLocal, ZERO_TOP)
    resp = _revoke(client, ZERO_TOP)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["serial"] == ZERO_TOP, f"the status print lost the nibble: {body['serial']!r}"
    assert len(body["serial"]) == 40


def test_the_refusal_body_names_the_serial_the_certificate_carries(env):
    """The arm raw-15 caught: 403 REFUSE_UNREGISTERED_ADMIN_CERT on a 20-byte CA serial."""
    client, _SessionLocal = env
    resp = _revoke(client, ZERO_TOP)
    assert resp.status_code == 403, resp.text
    assert "REFUSE_UNREGISTERED_ADMIN_CERT" in resp.json()["detail"]
    echoed = _ECHO_RE.search(resp.json()["detail"]).group(1)
    assert echoed == ZERO_TOP, f"the refusal names {echoed!r} ({len(echoed)} hex), not the certificate's 40"
    # The premise of this cell was that the STORE printed one nibble short of the echo. #862's storage
    # half (leg 2155) moved `canonical_serial` to the value's own even width, so the two roads now emit
    # one string; the short print remains only as the FLOOR spelling, stated here with the shipped
    # minimum so it says something about this product and not about `str.format`.
    assert (
        canonical_serial(ZERO_TOP) == echoed == ZERO_TOP
    ), "the store form and the echo disagree — the display fix and the store fix must ship one width"
    assert (
        len(format(int(ZERO_TOP, 16), f"0{SERIAL_HEX_MIN_WIDTH}x")) == 39
    ), "the floor form is what the old echo printed — the premise of this cell"


def test_the_pasted_echo_finds_the_row(env):
    """Round trip: paste what the road printed, and the store resolves it to the same credential."""
    client, SessionLocal = env
    _registered(SessionLocal, ZERO_TOP)
    # The operator holds the SHORT spelling (a previous refusal, or a stripped copy) ...
    first = _revoke(client, ZERO_TOP_SHORT)
    assert first.status_code == 200, first.text
    echoed = first.json()["serial"]
    assert echoed == ZERO_TOP, f"the road widened to {echoed!r}"
    assert serial_match_key(echoed) == serial_match_key(ZERO_TOP_SHORT), "the echo is a different number"
    # ... and pasting the echo back answers from the same row, idempotently.
    again = _revoke(client, echoed)
    assert again.status_code == 200, again.text
    assert again.json()["already_revoked"] is True, again.json()


def test_the_stored_row_keeps_the_481_write_form(env):
    """Display widens; storage does not. #481 ruled the write form, and helpers elsewhere compare it exactly.

    This is the cell the first cut of this fix failed: widening the value the handler passes
    downstream also widened the row, and `test_admin_cert_membership_684.py` finds its rows with
    `filter_by(serial_number=canonical_serial(serial))` — an exact match, so the row went missing on
    about one random serial in seven.
    """
    client, SessionLocal = env
    _registered(SessionLocal, ZERO_TOP)
    resp = _revoke(client, ZERO_TOP)
    assert resp.status_code == 200, resp.text
    assert resp.json()["serial"] == ZERO_TOP, resp.json()
    s = SessionLocal()
    rows = s.query(AdminCertRevocation).filter_by(serial_number=canonical_serial(ZERO_TOP)).all()
    assert len(rows) == 1, f"the row did not keep the write form: {[r.serial_number for r in rows]}"
    s.close()


def test_a_sixteen_digit_serial_is_not_repadded(env):
    """Paired negative: the boot/leaf class keeps its 16 — this leg restores a lost digit, it adds none."""
    client, SessionLocal = env
    _registered(SessionLocal, SIXTEEN)
    resp = _revoke(client, SIXTEEN)
    assert resp.status_code == 200, resp.text
    assert resp.json()["serial"] == SIXTEEN, resp.json()
    assert len(resp.json()["serial"]) == 16


def test_a_full_width_serial_without_a_leading_zero_is_untouched(env):
    client, SessionLocal = env
    _registered(SessionLocal, PLAIN_40)
    resp = _revoke(client, PLAIN_40)
    assert resp.status_code == 200, resp.text
    assert resp.json()["serial"] == PLAIN_40, resp.json()


def test_a_redundant_leading_zero_in_the_spellings_follows_the_value_not_the_paste(env):
    """The print answers for the certificate, not for however many zeros the caller typed.

    #682 pins that 17-to-64 hex characters are ordinary input, and `test_admin_mtls.py` pins that such a
    spelling comes back as `canonical_serial` — a 17-digit paste of a 16-digit value must not grow.
    """
    client, _SessionLocal = env
    for odd in ("0" + "a" * 38, "0123456789abcdef0"):  # pragma: allowlist secret
        resp = _revoke(client, odd)
        assert resp.status_code == 403, resp.text  # unregistered: the echo arm, no row needed
        echoed = _ECHO_RE.search(resp.json()["detail"]).group(1)
        assert len(echoed) % 2 == 0, echoed
        assert echoed == canonical_serial(odd), f"{odd!r} ({len(odd)}) echoed as {echoed!r}"
        assert int(echoed, 16) == int(odd, 16)


def test_case_and_the_length_guard_keep_their_old_contract(env):
    """#481's lowercase write form and #684's 400 boundary are not this leg's to move."""
    client, _SessionLocal = env
    resp = _revoke(client, ZERO_TOP.upper())
    assert resp.status_code == 403, resp.text
    assert _ECHO_RE.search(resp.json()["detail"]).group(1) == ZERO_TOP, "an uppercase paste no longer canonicalizes"
    over = "f" * 65
    bad = _revoke(client, over)
    assert bad.status_code == 400, bad.text
    assert "64" in bad.json()["detail"]
