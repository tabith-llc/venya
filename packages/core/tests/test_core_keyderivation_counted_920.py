# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#920 F1 — a corrupt stored key envelope is a COUNTED failure, on both arms.

`Core.decrypt_secret` calls the encryption module's `decrypt_secret`, which calls
`unwrap_key`. That function refuses a key envelope of the wrong length with
`KeyDerivationError` — an `EncryptionError`, and therefore neither member of the
callers' `except (CoreAccessError, DecryptionError):` arm. The escape ran past the
counter and the audit record: a `Secret` row whose `wrapped_dek` is the wrong size
reached the operator as an unclassed failure and never armed the lockout. This is
the sibling of #920 H4 (the non-UTF-8 decode, folded at the same function) one call
deeper, and the fold is the same shape: the house refusal class, `from e`.

The harness plants the session and the resolver and opens no database, the shape
`test_core_h4_h5_920.py` uses. The NEGATIVE lets the real unwrap path run — planting
the impl would hide the guard under test — so it is red at the base, where the escape
is uncounted, and green at the fix. The PAIR builds a real envelope with the same KEK
the cache holds, so the working path is proven alongside the refusal.
"""

import os

import pytest
from core.engine.backend import Backend, BackendConfig
from core.engine.core import Core
from core.engine.encryption import KEK_SIZE, DecryptionError, KeyDerivationError, encrypt_secret
from core.engine.rate_limiter import RateLimiter
from core.iam.models import Secret

DB_URL = "postgresql+psycopg2://u:p@localhost/db"  # never connected to: no engine is created


def _core(monkeypatch, *, corrupt: bool = False, value: bytes = b"tok-a"):
    """A Core over a planted session, holding one Secret row, opening no database.

    ``corrupt=True`` plants a stored ``wrapped_dek`` of the wrong length — the case
    under test, and the real unwrap path runs, because planting the impl would hide
    the guard being tested. Otherwise the row carries a real envelope built with the
    same KEK the cache holds, so the working path is proven alongside the refusal.
    """
    kek = os.urandom(KEK_SIZE)
    config = BackendConfig(database_url=DB_URL, kek=kek)
    backend = Backend(config)
    limiter = RateLimiter()
    core = Core(backend=backend, rate_limiter=limiter, kek=backend.kek_cache)

    if corrupt:
        wrapped_dek, nonce, ciphertext = b"short", b"nonce", b"envelope"
    else:
        wrapped_dek, nonce, ciphertext = encrypt_secret(kek, value)

    secret = Secret(
        id=1,
        key="db-password",
        encrypted_value=ciphertext,
        nonce=nonce,
        wrapped_dek=wrapped_dek,
        key_version_id="v1",
        created_by="u1",
    )

    class _StubSession:
        def close(self) -> None:
            pass

    monkeypatch.setattr(backend, "get_session", lambda: _StubSession())
    monkeypatch.setattr(core, "_resolve_secret_in", lambda session, key, user, roles: secret)
    return core, limiter


def test_a_wrong_length_stored_envelope_is_a_counted_failure(monkeypatch) -> None:
    """The negative: a corrupt stored envelope is refused as a decryption failure
    AND counted, so the lockout can arm on it.

    Red at the base: `KeyDerivationError` is neither member of the callers' arm, so
    it escaped uncounted and the counter never saw the attempt.
    """
    core, limiter = _core(monkeypatch, corrupt=True)

    with pytest.raises(DecryptionError):
        # caller=executor: the plaintext path. The human default masks BEFORE
        # decrypting and is counter-neutral, so it never reaches the unwrap.
        core.get("db-password", caller="executor", user_id="u1")

    assert "u1" in limiter._failures, "the corrupt envelope was not counted"


def test_the_injection_arm_counts_the_same_corrupt_envelope(monkeypatch) -> None:
    """The finding names BOTH arms; the injection path is the second one, and it
    reads the same row through the same `decrypt_secret`."""
    core, limiter = _core(monkeypatch, corrupt=True)

    with pytest.raises(DecryptionError):
        core.get_for_injection("db-password", user_id="u1")

    assert "u1" in limiter._failures, "the injection arm did not count the corrupt envelope"


def test_a_healthy_envelope_still_decrypts_and_counts_no_failure(monkeypatch) -> None:
    """The pair: a real envelope through the real unwrap path returns its value and
    leaves the counter clean — the fold did not turn the working path into a refusal."""
    core, limiter = _core(monkeypatch)

    assert core.get("db-password", caller="executor", user_id="u1") == "tok-a"
    assert "u1" not in limiter._failures
    assert limiter.get_remaining_attempts("u1") == limiter.max_attempts


def test_the_refusal_is_the_house_class_and_keeps_the_cause(monkeypatch) -> None:
    """The fold's contract, pinned: the refusal is `DecryptionError` — the class the
    arms already count — and the original rides along as the cause, so the mechanism
    is still legible to whoever reads the traceback."""
    core, _limiter = _core(monkeypatch, corrupt=True)

    with pytest.raises(DecryptionError) as excinfo:
        core.get("db-password", caller="executor", user_id="u1")

    assert isinstance(excinfo.value.__cause__, KeyDerivationError)
    assert "corrupted data" in str(excinfo.value)
