# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""hash the bearer tokens at rest (#920 H3)

Revision ID: 048
Revises: 047
Create Date: 2026-12-12

``sessions.access_token`` and ``agent_credentials.token`` stored the LIVE
bearer value; the enrollment-token families next door store ``token_hash``
(sha256). A read of the sessions/agent_credentials tables yielded tokens
admissible until their TTL. This migration brings both bearer planes to the
family shape:

- ``sessions.access_token``      -> ``sessions.token_hash``      String(64)
- ``agent_credentials.token``    -> ``agent_credentials.token_hash`` String(64)

EXISTING ROWS ARE HASHED IN PLACE, not invalidated: every non-NULL value is
replaced by ``sha256(value)`` hexdigest computed here in Python (dialect-
portable — no SQL hash function assumed on either engine). The ruled choice
and its reasoning live in the leg report: in-place keeps active sessions and
agent credentials working under the new hash lookup until their natural TTL —
the smaller behaviour change — while invalidation would force a re-login and
an agent re-enrollment ceremony on every deployment at upgrade time, an
incident-response act this at-rest hardening is not. After this migration the
database carries no plaintext bearer on either plane; the plaintext crosses
the wire once at issuance and lives only in memory.

NULL rows stay NULL (the sessions column is nullable; the #342 middleware
rejects a NULL bearer fail-closed, so there is nothing to hash and nothing
lost).

DOWNGRADE renames the columns back. It CANNOT restore plaintext — sha256 is
one-way by design — so after a downgrade the columns carry hashes under the
old names, and the old schema's plaintext-equality lookups match nothing:
every credential re-authenticates. That is the fail-safe direction and the
honest limit of a one-way migration; it is stated here so no seat reads the
downgrade as a recovery path.
"""

import hashlib

import sqlalchemy as sa
from alembic import op

revision = "048"
down_revision = "047"
branch_labels = None
depends_on = None


def _hash_column(table_name: str) -> None:
    """Replace every non-NULL bearer value with its sha256 hexdigest.

    Plain literal SQL per call site (the 031 discipline): f-string-built SQL is
    the shape the scrub guards flag, so each branch carries its own literals.
    Two call sites, two tables, no other values reach the statement text.
    """
    conn = op.get_bind()
    if table_name == "sessions":
        rows = conn.execute(sa.text("SELECT id, token_hash FROM sessions WHERE token_hash IS NOT NULL")).all()
        for row_id, value in rows:
            conn.execute(
                sa.text("UPDATE sessions SET token_hash = :hashed WHERE id = :id"),
                {"hashed": hashlib.sha256(value.encode()).hexdigest(), "id": row_id},
            )
    elif table_name == "agent_credentials":
        rows = conn.execute(sa.text("SELECT id, token_hash FROM agent_credentials WHERE token_hash IS NOT NULL")).all()
        for row_id, value in rows:
            conn.execute(
                sa.text("UPDATE agent_credentials SET token_hash = :hashed WHERE id = :id"),
                {"hashed": hashlib.sha256(value.encode()).hexdigest(), "id": row_id},
            )
    else:
        raise ValueError(f"unknown bearer table: {table_name}")


def upgrade() -> None:
    with op.batch_alter_table("sessions") as batch_op:
        batch_op.alter_column(
            "access_token",
            new_column_name="token_hash",
            existing_type=sa.String(length=128),
            type_=sa.String(length=64),
            existing_nullable=True,
        )
    _hash_column("sessions")

    with op.batch_alter_table("agent_credentials") as batch_op:
        batch_op.alter_column(
            "token",
            new_column_name="token_hash",
            existing_type=sa.String(length=128),
            type_=sa.String(length=64),
            existing_nullable=False,
        )
    _hash_column("agent_credentials")


def downgrade() -> None:
    # One-way by design: the values stay hashed under the restored names, and
    # the old plaintext-equality lookups then match nothing (fail-safe
    # re-auth). Plaintext is not, and cannot be, recovered here.
    with op.batch_alter_table("sessions") as batch_op:
        batch_op.alter_column(
            "token_hash",
            new_column_name="access_token",
            existing_type=sa.String(length=64),
            type_=sa.String(length=128),
            existing_nullable=True,
        )
    with op.batch_alter_table("agent_credentials") as batch_op:
        batch_op.alter_column(
            "token_hash",
            new_column_name="token",
            existing_type=sa.String(length=64),
            type_=sa.String(length=128),
            existing_nullable=False,
        )
