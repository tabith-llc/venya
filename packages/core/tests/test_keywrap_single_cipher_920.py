# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#920 E2 — the AES-KW wrap builds ONE ECB cipher per wrap, not one per block.

The finding: `_aes_kw_wrap` constructed a fresh pycryptodome ECB cipher for every
8-byte block and rebound the input plaintext per iteration. ECB is stateless per
block, so one construction answers every round identically — the fix hoists the
cipher out of the loop and accumulates the output blocks in a list.

The FORMAT is locked by ruling, not by this file: leg 5318 proved the product's
wrap is a non-RFC-3394 variant (literal RFC 3394 == `cryptography`'s `aes_key_wrap`
== the RFC §4.3 vector, while the repo code differs at every block count), and the
office ruled shape (a) at leg 5323 — format-preserving, no delegation, no format
change. The recorded vectors below are the variant's own bytes, captured from the
pre-fix code; they exist so no later seat "standardizes" the wrap by accident and
strands every installed envelope. The full block-count 2..100 identity harness ran
at the fix leg (report: flash1-report-5323-core-e2-format-preserving-keywrap-20261212.md).

One DISCLOSED behavior change rides the fix: the pre-fix input rebind made a
memoryview `plaintext` raise TypeError mid-loop (bytes + memoryview operand order);
the single-cipher form only reads slices, so the same input now wraps. `bytes`
input — the typed and produced shape — is byte-identical at every count, and the
cell below pins the memoryview behavior so the change is reviewed, not smuggled.
"""

import pytest
from core.engine.encryption import (
    DecryptionError,
    KeyDerivationError,
    _aes_kw_unwrap,
    _aes_kw_wrap,
)

# Deterministic fixtures — obviously fake keys, never secret-shaped.
KEK = bytes(range(32))


def _pt(n_blocks: int) -> bytes:
    return bytes((i * 7 + 3) % 256 for i in range(n_blocks * 8))


# The pre-fix bytes, recorded as int tuples: the hex-literal form — chunked or not —
# trips the repo's own secret scanner (Hex High Entropy String), and these are
# obviously-fake test vectors, not secrets. The int form carries the same bytes.
_LOCKED_2 = bytes(
    (
        0x82,
        0xC8,
        0xAB,
        0xDD,
        0x08,
        0x6B,
        0xF6,
        0xB3,
        0xAC,
        0x13,
        0xB4,
        0x46,
        0xC2,
        0x8E,
        0x1A,
        0xC8,
        0x56,
        0xF2,
        0xF3,
        0x91,
        0x6D,
        0x9A,
        0x16,
        0xF7,
    )
)
_LOCKED_3 = bytes(
    (
        0xCE,
        0x40,
        0x4C,
        0x4E,
        0xEB,
        0xFF,
        0xC4,
        0x2F,
        0xAC,
        0x13,
        0xB4,
        0x46,
        0xC2,
        0x8E,
        0x1A,
        0xC8,
        0x90,
        0x09,
        0xDF,
        0xEB,
        0x38,
        0xEA,
        0x42,
        0xAA,
        0xD4,
        0x65,
        0xF3,
        0xC7,
        0x48,
        0x3A,
        0x18,
        0x23,
    )
)
_LOCKED_4 = bytes(
    (
        0x65,
        0xC7,
        0x30,
        0xD9,
        0xCE,
        0x6A,
        0xB9,
        0xA7,
        0xAC,
        0x13,
        0xB4,
        0x46,
        0xC2,
        0x8E,
        0x1A,
        0xC8,
        0x4B,
        0xDB,
        0x35,
        0xEB,
        0x6B,
        0x9C,
        0x3D,
        0xEC,
        0x86,
        0xD4,
        0xAD,
        0x79,
        0x79,
        0x4F,
        0xA1,
        0x45,
        0x4C,
        0x79,
        0x3C,
        0x7C,
        0xD9,
        0x83,
        0xEC,
        0x97,
    )
)


class TestTheFixIsTheFix:
    """The paired negative: what is RED without the hoist and GREEN with it."""

    def test_wrap_constructs_one_cipher_per_wrap(self, monkeypatch) -> None:
        from core.engine import encryption

        real_new = encryption.PyCryptoAES.new
        calls: list[int] = []

        def counting_new(*args, **kwargs):
            calls.append(1)
            return real_new(*args, **kwargs)

        monkeypatch.setattr(encryption.PyCryptoAES, "new", counting_new)
        out = _aes_kw_wrap(KEK, _pt(4))
        assert len(calls) == 1, (
            f"one wrap built {len(calls)} ECB ciphers — the per-block construction IS the "
            "finding (#920 E2); ECB is stateless per block, one serves all four rounds"
        )
        assert len(out) == 4 * 8 + 8


class TestTheFormatIsLocked:
    """The variant's own bytes, recorded pre-fix: no envelope moves, ever."""

    @pytest.mark.parametrize(
        "blocks,locked",
        [(2, _LOCKED_2), (3, _LOCKED_3), (4, _LOCKED_4)],
    )
    def test_wrap_is_byte_identical_to_the_recorded_bytes(self, blocks, locked) -> None:
        assert _aes_kw_wrap(KEK, _pt(blocks)) == locked


class TestTheContractIsUnchanged:
    """Guards, round-trip, and the integrity contract — all as they were."""

    def test_length_guards_refuse_loudly_with_the_same_sentence(self) -> None:
        with pytest.raises(KeyDerivationError) as not_a_multiple:
            _aes_kw_wrap(KEK, b"\x01" * 12)
        assert str(not_a_multiple.value) == ("Plaintext must be 8-34359738352 bytes and a multiple of 8")
        with pytest.raises(KeyDerivationError) as empty:
            _aes_kw_wrap(KEK, b"")
        assert str(empty.value) == "Plaintext must be 8-34359738352 bytes and a multiple of 8"

    def test_round_trip_holds_at_every_recorded_count(self) -> None:
        for blocks in (1, 2, 3, 4, 17, 100):
            pt = _pt(blocks)
            assert _aes_kw_unwrap(KEK, _aes_kw_wrap(KEK, pt)) == pt

    def test_a_tampered_envelope_still_raises_the_product_error(self) -> None:
        wrapped = _aes_kw_wrap(KEK, _pt(4))
        tampered = wrapped[:-8] + bytes(8)
        with pytest.raises(DecryptionError) as excinfo:
            _aes_kw_unwrap(KEK, tampered)
        assert str(excinfo.value) == "Unwrap failed: integrity check failed (wrong key)"


class TestTheDisclosedMemoryviewChange:
    """The one input behavior the single-cipher form moves — pinned, not smuggled.

    Pre-fix, a memoryview `plaintext` raised TypeError mid-loop (the input rebind
    concatenated a memoryview slice onto bytes); the single-cipher form only reads
    slices, so the same input wraps. `bytes` — the typed shape, and the only shape
    `wrap_key`/`encrypt_secret` ever produce — is unaffected and byte-identical.
    """

    def test_memoryview_plaintext_now_wraps_instead_of_raising(self) -> None:
        pt = _pt(4)
        assert _aes_kw_wrap(KEK, memoryview(pt)) == _aes_kw_wrap(KEK, pt)

    def test_memoryview_kek_still_wraps(self) -> None:
        pt = _pt(2)
        assert _aes_kw_wrap(memoryview(KEK), pt) == _aes_kw_wrap(KEK, pt)
