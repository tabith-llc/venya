# Copyright (c) 2026 Tabith LLC.
# See the LICENSE file at the root of this repository for license information.
# SPDX-License-Identifier: BUSL-1.1

"""#922 #10 + #14 + #17: the batched Shamir arithmetic is bit-identical and the
wire format is untouched BOTH ways; the at-rest key write fsyncs the directory
after the replace; the version parse is fullmatch-anchored.

#10's load-bearing claims: round-trip at K=3 and K=5 with a secret ≥ 200 bytes;
the zero-x-coordinate short-circuit shape preserved; determinism (the batched draw
did not freeze to a constant); the threshold negatives live in
test_shamir_threshold.py and are delta-checked, not rewritten here. The two-way
wire-format proof (base-split shares combining under the new code AND new-split
shares combining under the base code) is a cross-version run, not a cell — it is
recorded in the leg report with its commands.

#14's cell is an ORDERING cell in the shape the 5271 review taught: the real calls
run, the sequence is recorded, and a cell that only counted fsync calls could not
discriminate the ordering. Its teeth are mutation-proved in the report (directory
fsync moved before the replace, and removed: the cell fails both ways).

#17's cells pin the contract the hardening makes structural: a trailing-newline
input parses as its stripped form, and no input parses a trailing-newline group.
At the base face the newline input ALREADY parsed as its stripped form — the
finding measured stale there — so these cells are green at both faces by design;
the stale reading is the report's instrument, not a red cell.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest
from venya_cli.api_client import version_tuple
from venya_cli.at_rest_key import atomic_write_key
from venya_cli.shamir import combine, split

# --- #10: the batched coefficients are bit-identical and the floor still works ---


@pytest.mark.parametrize("threshold", [3, 5])
def test_round_trip_at_k3_and_k5_with_a_long_secret(threshold: int) -> None:
    """Criterion 1: split → combine → byte-identical, at both thresholds, with a
    secret well over 200 bytes (245 — the size the finding priced)."""
    secret = bytes(range(245))
    shares = split(secret, threshold=threshold, shares=threshold + 2)
    assert combine(shares[:threshold]) == secret


def test_a_zero_id_share_keeps_the_original_short_circuit_shape() -> None:
    """The preserved edge: the original interpolation answered a zero x-coordinate
    with that share's own shard bytes and ignored the rest. A crafted set carrying
    id 0 must behave exactly as it did at the base — split never evaluates at
    x=0, so the relabeled share's bytes are not the payload, and the V2 integrity
    check refuses them. The hoisted coefficients must not change that refusal."""
    secret = bytes(range(64))
    shares = split(secret, threshold=3, shares=5)
    crafted = [bytes([0]) + shares[0][1:]] + shares[1:3]  # id 0 replaces id 1
    with pytest.raises(ValueError, match="Integrity check failed"):
        combine(crafted)


def test_two_splits_of_the_same_secret_produce_different_share_sets() -> None:
    """Criterion 4 (determinism, inverted): the batched draw did not freeze to a
    constant — two splits of the same secret differ."""
    secret = b"the same secret, twice"
    first = split(secret, threshold=3, shares=5)
    second = split(secret, threshold=3, shares=5)
    assert first != second


# --- #14: the at-rest key write fsyncs the file before the replace and the
# --- directory after it — an ORDERING cell, not a count ---


def test_atomic_write_key_fsyncs_the_file_before_the_replace_and_the_directory_after(
    tmp_path: Path,
) -> None:
    key_path = tmp_path / "ca.key"
    events: list[tuple[str, str]] = []
    real_fsync, real_replace = os.fsync, os.replace

    def fsync(fd):
        kind = "dir" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file"
        events.append(("fsync", kind))
        return real_fsync(fd)

    def replace(src, dst):
        events.append(("replace", ""))
        return real_replace(src, dst)

    import venya_cli.at_rest_key as module

    saved_fsync, saved_replace = module.os.fsync, module.os.replace
    module.os.fsync = fsync
    module.os.replace = replace
    try:
        atomic_write_key(key_path, b"key-material")
    finally:
        module.os.fsync = saved_fsync
        module.os.replace = saved_replace

    assert events == [
        ("fsync", "file"),
        ("replace", ""),
        ("fsync", "dir"),
    ], f"the write did not follow the fsync-replace-fsync-dir shape: {events}"
    assert key_path.read_bytes() == b"key-material"


# --- #17: the version parse contract, pinned structurally ---


def test_a_trailing_newline_input_parses_as_its_stripped_form() -> None:
    assert version_tuple("1.2.3\n") == version_tuple("1.2.3") == (1, 2, 3, "z", 0)
    assert version_tuple("1.2.3\n\n") == (1, 2, 3, "z", 0)


def test_no_input_parses_a_trailing_newline_group() -> None:
    # The internal newline is not stripped, so it is never a parseable group:
    assert version_tuple("1.2.3\nbeta7") is None
    # The prerelease form itself still parses — the hardening did not widen a hole
    # into a closure of the whole optional group.
    assert version_tuple("1.2.3beta7") == (1, 2, 3, "b", 7)
    assert version_tuple("not-a-version") is None
