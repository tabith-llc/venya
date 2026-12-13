# Copyright (c) 2026 Tabith LLC.
# See the LICENSE file at the root of this repository for license information.
# SPDX-License-Identifier: BUSL-1.1

"""#922 findings 15 + 16: the b64 error names the class and never echoes the raw field,
and the Fido2Auth default cannot be an always-raising value.

Paired negatives (root §2): a malformed id produces the class-naming refusal with the raw
bytes appearing NOWHERE in the error text (the cell greps the error for the marker); the
construction path that used to raise unconditionally now refuses at the signature with the
parameter NAMED. Positives: well-formed fields still decode on both alphabets, a real URL
still constructs, a bare host still fills to https, and plaintext is still refused.
"""

from __future__ import annotations

import base64

import pytest
from venya_cli.fido2_client import Fido2Auth, Fido2ClientError
from venya_cli.webauthn import b64_decode_id

# --- #15: b64_decode_id — no raw-field echo, narrowed catch ---


def test_a_malformed_field_produces_a_class_naming_refusal_and_no_raw_echo() -> None:
    """The negative: the old error echoed the raw field (`{data!r}`) into the message.
    The marker is attacker-shaped input; it must appear NOWHERE in the error text, while
    the refusal names the field's class and the expected shape."""
    marker = "ZZSEC9RET"  # 9 chars: length%4==1, the one remainder a valid base64
    # string can never carry, so it fails BOTH the strict-standard and the padded
    # url-safe decode and reaches the refusal on every Python build
    with pytest.raises(ValueError) as excinfo:
        b64_decode_id(marker)
    text = str(excinfo.value)
    assert marker not in text, "the raw field is echoed into the error"
    assert "credential-ID/challenge" in text, "the error does not name the field's class"
    assert "base64url" in text, "the error does not name the expected shape"


def test_well_formed_fields_still_decode_on_both_alphabets() -> None:
    """The positive: the standard and the URL-safe arm both still work — the narrowing
    changed the catch, not the decode."""
    payload = b"\xfb\xff\xfe"  # encodes to +/ in the standard alphabet and -_ in the
    standard = base64.b64encode(payload).decode()
    urlsafe = base64.urlsafe_b64encode(payload).decode()
    assert b64_decode_id(standard) == payload
    assert b64_decode_id(urlsafe) == payload


# --- #16: Fido2Auth — no always-raising default ---


def test_construction_without_a_url_refuses_with_a_named_reason() -> None:
    """The negative: the old default carried "://" so the fills-only branch never fired
    and the https guard raised on the DEFAULT — an unconstructable value reading as
    accepted input. The parameter is now required: the refusal names it at the signature."""
    with pytest.raises(TypeError) as excinfo:
        Fido2Auth()
    assert "server_url" in str(excinfo.value)


def test_a_real_url_still_constructs_and_a_bare_host_is_filled() -> None:
    """The positive: the flows that pass a real URL are unmoved — https constructs, a
    bare host fills to https exactly as before."""
    auth = Fido2Auth("https://core.example.invalid")
    assert auth.server_url == "https://core.example.invalid"
    bare = Fido2Auth("core.example.invalid")
    assert bare.server_url == "https://core.example.invalid"


def test_plaintext_is_still_refused_with_a_named_reason() -> None:
    """The guard is intact: plaintext is refused at the ONE seam, with the house refusal —
    the old default's VALUE now raises only when a caller passes it as input, which is
    what it always should have been."""
    with pytest.raises(Fido2ClientError) as excinfo:
        Fido2Auth("http://localhost:8000")
    assert "https" in str(excinfo.value)
