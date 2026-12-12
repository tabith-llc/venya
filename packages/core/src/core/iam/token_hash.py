# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""The bearer-token hash at rest (#920 H3).

Both bearer planes — the session access token and the agent credential token —
store ``sha256(token)`` hexdigest and look up by that hash, the shape the
enrollment-token families next door already ship (``token_hash String(64)``).
The plaintext value exists only in memory at issuance and crosses the wire ONCE
in the issuance response; the database — the highest-value single artifact in
the deployment — never carries it.

ONE function, imported by BOTH planes: the issuance hash and the lookup hash
must be the same computation, and two inline copies drifting is the
second-order bug class this codebase keeps ruling against (#332's lesson).
The house shape is the enrollment family's: ``hashlib.sha256(x.encode()).hexdigest()``.
"""

import hashlib


def hash_token(value: str) -> str:
    """The at-rest form of a bearer token: sha256 hexdigest (64 chars)."""
    return hashlib.sha256(value.encode()).hexdigest()
