# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Revision 047 — one rotation column on the agent credential type (PB-367 agent-renew).

RENUMBERED FROM 046 BY THE R-3348 RECONCILE RULING (decisions.md ~23:15Z, refs #916, option C):
the registry half's migration took the 045 slot and the attestation half renumbered to 046, so
this revision chains after the attestation migration and carries a new number. Its effect is
unchanged — the one column — and its own docstring rulings move with it.

WHAT THIS ADDS. ``agent_credentials.superseded_at``, NULL = the newest credential. Agent-initiated
renewal re-issues from the presented credential and STAMPS it here; only the newest credential is
admitted at the doors and only the newest renews. The column is ROTATION bookkeeping, deliberately
NOT named ``revoked_at`` and deliberately outside every revocation census: 046's own docstring
records that the agent REVOCATION arm is PB-367 C-4's, arriving in the leg that also adds its
epoch trigger — this migration adds no fifth revocation surface and reddens no census cell.

WHY THE COLUMN AT ALL. Without it, a renewal leaves the old bearer live to its natural expiry, so
a credential stolen from a harness box keeps working (and keeps renewing) until its clock runs out.
With it, rotation shrinks the stolen-credential window to the renewal instant: the door refuses the
superseded row (the C-1 composition names it ``superseded``) and the renew door refuses it beside.

NULL on every pre-047 row is the honest signal: those credentials were issued under the chained
lifetime and were never superseded by a renewal. Nothing is backfilled.

Tables altered (no table created, none dropped):
  agent_credentials
"""

import sqlalchemy as sa
from alembic import op

revision = "047"
down_revision = "046"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "agent_credentials",
        sa.Column(
            "superseded_at",
            sa.DateTime(timezone=True),
            nullable=True,
            comment="When a renewal re-issued from THIS credential — stamped, never a revocation (the agent revocation arm is PB-367 C-4's, with its epoch trigger). NULL = the newest credential; only the newest is admitted and renews.",
        ),
    )


def downgrade() -> None:
    op.drop_column("agent_credentials", "superseded_at")
