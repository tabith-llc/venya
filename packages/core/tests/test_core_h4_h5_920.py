# Copyright (c) 2026 Tabith LLC.
# Use of this code file is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, this work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#920 H4 + H5 — the decrypt escape becomes a counted failure; get_core honours configured lockout.

H4: `Core.decrypt_secret` decoded the plaintext OUTSIDE the `DecryptionError` wrap, so a
decryptable envelope whose bytes are not valid UTF-8 escaped the callers'
`(CoreAccessError, DecryptionError)` arm uncounted — the counter and the audit record never
saw it. The decode now folds into `DecryptionError`, the house refusal class.

H5: `Backend.get_core` built a fresh default `RateLimiter()` unconditionally, so a backend
carrying a configured limiter still answered the default lockout. The backend now holds the
same `_rate_limiter` slot shape the factory keeps, `CoreFactory.build()` fills it, and
`get_core` resolves `self._rate_limiter or RateLimiter()` — the house `or` shape, one
intake, default only when nothing is configured.

Cells: two per finding, negative paired with positive. The H4 pair plants the decrypt
implementation's return (the envelope shape is the impl's output, not a DB row), so both
cells run without a database; the H5 pair runs through the factory's public intake.
"""

import os

import pytest
from core.engine.backend import Backend, BackendConfig
from core.engine.core import Core
from core.engine.encryption import KEK_SIZE, DecryptionError
from core.engine.factory import CoreFactory
from core.engine.rate_limiter import RateLimiter
from core.iam.models import Secret

DB_URL = "postgresql+psycopg2://u:p@localhost/db"  # never connected to: no engine is created


def _core_with_planted_session(monkeypatch, decrypt_impl) -> tuple[Core, RateLimiter]:
    """A Core whose backend answers one planted session and whose decrypt impl is the parameter.

    `get_session` returns a stub with `close()` (the retrieval path closes it in a finally);
    `_resolve_secret_in` answers one in-memory Secret carrying the columns the decrypt path
    reads. No database is opened on either face.
    """
    config = BackendConfig(database_url=DB_URL, kek=os.urandom(KEK_SIZE))
    backend = Backend(config)
    limiter = RateLimiter()
    core = Core(backend=backend, rate_limiter=limiter, kek=backend.kek_cache)

    class _StubSession:
        def close(self) -> None:
            pass

    secret = Secret(
        id=1,
        key="db-password",
        encrypted_value=b"envelope",
        nonce=b"nonce",
        wrapped_dek=b"wrapped",
        key_version_id="v1",
        created_by="u1",
    )
    monkeypatch.setattr(backend, "get_session", lambda: _StubSession())
    monkeypatch.setattr(core, "_resolve_secret_in", lambda session, key, user, roles: secret)
    monkeypatch.setattr("core.engine.core._decrypt_secret_impl", decrypt_impl)
    return core, limiter


def test_a_non_utf8_plaintext_is_a_counted_failure(monkeypatch) -> None:
    """The negative: a decryptable envelope that is not valid UTF-8 counts like any decrypt failure.

    Red at base on both arms: the raw `UnicodeDecodeError` escaped the counted-failure arm
    (wrong exception shape) and the counter never saw the attempt.
    """
    core, limiter = _core_with_planted_session(monkeypatch, lambda *args: b"\xff\xfe")

    with pytest.raises(DecryptionError):
        # caller=executor: the plaintext path. The human default masks BEFORE decrypting
        # (counter-neutral), so it never reaches the decode this cell is about.
        core.get("db-password", caller="executor", user_id="u1")

    assert "u1" in limiter._failures, "the decrypt escape was not counted"


def test_a_valid_utf8_plaintext_still_decrypts_and_counts_no_failure(monkeypatch) -> None:
    """The pair: a healthy envelope still returns its value and the counter stays clean."""
    core, limiter = _core_with_planted_session(monkeypatch, lambda *args: b"tok-a")

    assert core.get("db-password", caller="executor", user_id="u1") == "tok-a"
    assert "u1" not in limiter._failures
    assert limiter.get_remaining_attempts("u1") == limiter.max_attempts


def test_get_core_honours_the_configured_lockout() -> None:
    """The negative: a configured limiter reaches a core obtained through `get_core`."""
    factory = CoreFactory(BackendConfig(database_url=DB_URL, kek=os.urandom(KEK_SIZE)))
    factory = factory.with_rate_limiter(max_attempts=2, window_seconds=60)
    core = factory.build()
    assert core.rate_limiter.max_attempts == 2, "build() regressed: it honoured the config before"

    obtained = core.backend.get_core()
    assert obtained.rate_limiter.max_attempts == 2
    assert obtained.rate_limiter.window_seconds == 60


def test_an_unconfigured_backend_still_gets_the_default_floor() -> None:
    """The pair: nothing configured means the default floor, unchanged — not a broken default path."""
    backend = Backend(BackendConfig(database_url=DB_URL, kek=os.urandom(KEK_SIZE)))
    obtained = backend.get_core()
    assert obtained.rate_limiter.max_attempts == 5
    assert obtained.rate_limiter.window_seconds == 300