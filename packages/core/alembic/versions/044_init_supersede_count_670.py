# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Cap the init step-1 supersede churn: one counter column on users — #670

Revision ID: 044
Revises: 043
Create Date: 2026-12-06

The owner's C-shape (O1774) caps supersede churn PER SLOT, never ceremony
completions. The count rides the pending-admin row itself
(``User.pending_supersede_count``): a supersede deletes the stale row and the
fresh row carries ``old + 1``, a completion never touches it (an enrolled row
is out of the supersede branch), and ``--installation-reset`` — the lock's
named path forward — wipes the users table and with it the count, so the path
really exists.

The column is ``NOT NULL DEFAULT 0``: every existing row reads zero, the
route's cap check treats a NULL-tolerant read defensively anyway, and the
server_default keeps a raw INSERT that does not name the column legal on both
dialects (SQLite cells and the PostgreSQL door).

Tables altered (no table created, none dropped):
  users
"""

import sqlalchemy as sa
from alembic import op

revision = "044"
down_revision = "043"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "users",
        sa.Column("pending_supersede_count", sa.Integer(), nullable=False, server_default="0"),
    )


def downgrade() -> None:
    op.drop_column("users", "pending_supersede_count")
