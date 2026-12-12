# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Cryptographic binding for enrollment tokens.

Ties a plaintext token to the entity it was generated for (executor_id or user_id)
via HMAC-SHA256, derived from the server's recovery_code_pepper via HKDF.
"""

import hashlib
import hmac

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

#: The derived key is a pure function of the server secret, and the secret is fixed for the
#: process, so the key is derived once and kept (#921 E4: every bind and every verify paid for a
#: fresh HKDF run).
#:
#: ONE entry rather than a map of many. A process has one secret, so the cache cannot grow
#: without bound however many secrets a test hands it, and a secret that changes mid-process is
#: a MISS rather than a stale hit. Keyed on a digest of the secret and never on the secret
#: itself, so this module holds no second copy of the secret to leak through a repr, a dump or
#: a traceback. HKDF is deterministic, so two callers racing the same miss derive twice and
#: store the same bytes — which is why no lock is taken here.
_BINDING_KEY: tuple[bytes, bytes] | None = None


def derive_binding_key(server_secret: str) -> bytes:
    """Derive a domain-separated key for enrollment token binding.

    Uses HKDF-SHA256 with a fixed info string to ensure the derived
    key is cryptographically distinct from any other use of the same
    server_secret (e.g., recovery code peppering).

    The result is a pure function of ``server_secret``, so it is cached for the
    process (see ``_BINDING_KEY`` above): the same secret always answers the
    same key, and a different secret never reads the cached one.

    Args:
        server_secret: The base server secret (e.g., recovery_code_pepper).

    Returns:
        32-byte derived key.
    """
    global _BINDING_KEY
    fingerprint = hashlib.sha256(server_secret.encode()).digest()
    # Bound to a local BEFORE the check, so one read observes ONE tuple whole. Three
    # separate global loads let a concurrent replacement land between the fingerprint
    # check and the key return, and this caller would be handed another secret's key —
    # the one thing the note above says never happens (#921, leg 5313).
    entry = _BINDING_KEY
    if entry is not None and entry[0] == fingerprint:
        return entry[1]
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"venya-enrollment-token-binding-v1",
    )
    key = hkdf.derive(server_secret.encode())
    _BINDING_KEY = (fingerprint, key)
    return key


def compute_binding_hash(
    entity_id: str,
    plaintext_token: str,
    server_secret: str,
) -> str:
    """Compute the HMAC-SHA256 binding hash for an enrollment token.

    The binding cryptographically ties a token to the entity it was
    generated for (executor_id or user_id), so that modifying the
    ID column in the database invalidates the token even if the
    attacker knows the plaintext.

    Args:
        entity_id: The executor_id or user_id the token is bound to.
        plaintext_token: The full plaintext token string.
        server_secret: The base server secret used for key derivation.

    Returns:
        64-character hex string (SHA-256 HMAC digest).
    """
    key = derive_binding_key(server_secret)
    msg = f"{entity_id}:{plaintext_token}".encode()
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def verify_binding_hash(
    entity_id: str,
    plaintext_token: str,
    server_secret: str,
    stored_binding_hash: str | None,
) -> bool:
    """Verify a token's binding hash.

    Legacy tokens (stored_binding_hash is None or empty) are rejected
    without fallback — they must be regenerated.

    Args:
        entity_id: The executor_id or user_id from the DB record.
        plaintext_token: The plaintext token from the request.
        server_secret: The base server secret.
        stored_binding_hash: The binding_hash from the DB.

    Returns:
        True if binding matches. False if mismatch or legacy token.
    """
    if not stored_binding_hash:
        return False  # Legacy token — reject, no fallback

    expected = compute_binding_hash(entity_id, plaintext_token, server_secret)
    return hmac.compare_digest(expected, stored_binding_hash)
