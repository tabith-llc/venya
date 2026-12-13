# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#920 E3 — the zeroization CONTRACT under the slice-assignment shape.

The loop → slice change is a mechanism change with an unchanged contract:
the owning buffer holds zeros after :func:`secure_zero`, and
:meth:`SecureBuffer.is_all_zero` answers as before. These cells pin the
outcome; the existing cells in test_secure_memory.py (zeroing, the
memoryview TypeError, the release-report interaction) stay green untouched.
"""

from core.engine.secure_memory import SecureBuffer, secure_zero


def test_secure_zero_fully_zeroes_the_owner():
    data = bytearray(b"\x01\xff\x7f\x80" * 256)
    n = len(data)
    secure_zero(data)
    assert len(data) == n  # the buffer keeps its shape
    assert data == bytearray(n)  # every byte reads zero
    assert all(b == 0 for b in data)


def test_secure_zero_on_empty_and_single_byte():
    empty = bytearray()
    secure_zero(empty)
    assert empty == bytearray()
    one = bytearray(b"\xfe")
    secure_zero(one)
    assert one == bytearray(1)


def test_is_all_zero_answers_as_before_around_clear():
    buf = SecureBuffer(64)
    buf.write(b"\xab" * 64)
    assert buf.is_all_zero() is False
    buf.clear()
    assert buf.is_all_zero() is True
    # A fresh buffer is all zeros by construction, and stays so through clear.
    fresh = SecureBuffer(32)
    assert fresh.is_all_zero() is True
    fresh.clear()
    assert fresh.is_all_zero() is True


def test_zeroed_buffer_reports_zeroized_after_the_slice_shape():
    """The release-report interaction the loop shape served: clear() then a
    written-then-cleared buffer reports zeroed — the outcome, not the loop."""
    buf = SecureBuffer(16)
    buf.write(b"key-material!!")
    assert buf.is_all_zero() is False
    buf.clear()
    assert buf.is_all_zero() is True
    assert bytes(buf[:16]) == b"\x00" * 16