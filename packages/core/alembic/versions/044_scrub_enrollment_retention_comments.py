# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""State what four executor-enrollment-token comments actually promise — #787

Revision ID: 044
Revises: 043
Create Date: 2026-11-19

`R-3027` keeps origin information in the audit trail and names it a class of the field table, so the
address and the user-agent columns are read as attribution rather than as material awaiting removal.
Four comments on `executor_enrollment_tokens` said "nullify after 90 days"; no job in the product
nullifies anything on this table (`maintenance.py` purges CRL revocation rows only), so the comment
promised a retention action the schema never performs. A column comment is shipped DDL — the precedent
in this chain is 012 (three `comment=` clauses), 024 and 042 (one each) — so the text changes here as
well as in the model.

Only the comment text changes. Types, nullability, lengths and indexes are untouched; no row and no
query reads differently.

Tables altered (no table created, none dropped):
  executor_enrollment_tokens
"""

import sqlalchemy as sa
from alembic import op

revision = "044"
down_revision = "043"
branch_labels = None
depends_on = None

#: Column name -> (type, nullable, comment). The comment strings mirror `models.py:239-261`; the
#: interlock cell in `tests/test_migration_044_enrollment_comment_1676.py` fails if the two ever
#: drift apart, which is the same drift 042 landed a test against.
COLUMNS: dict[str, tuple[sa.types.TypeEngine, bool, str]] = {
    "created_by_session_id": (
        sa.String(64),
        True,
        "Forensic trace — the acting admin session, verbatim",
    ),
    "created_from_ip": (
        sa.String(45),
        True,
        "Origin attribution (R-3027) — the requesting address; no expiry is imposed on the row",
    ),
    "created_from_user_agent": (
        sa.String(256),
        True,
        "Origin attribution (R-3027) — the requesting user-agent; no expiry is imposed on the row",
    ),
    "admin_meta_wrapped_dek": (
        sa.LargeBinary(),
        True,
        "Encrypted admin metadata (ip, ua, sid); no expiry is imposed on the row",
    ),
}

#: The text 044 replaces. A downgrade returns the schema to the face it had before this revision, so
#: it restores these words rather than clearing them; the sentence is inaccurate at both faces until
#: a retention job for this table lands, and 044 is the revision that says so out loud.
PRIOR_COMMENTS: dict[str, str] = {
    "created_by_session_id": "Forensic trace — nullify after 90 days per retention policy",
    "created_from_ip": "Forensic trace — nullify after 90 days per retention policy",
    "created_from_user_agent": "Forensic trace — nullify after 90 days per retention policy",
    "admin_meta_wrapped_dek": "Encrypted admin metadata (ip, ua, sid) — nullify after 90 days",
}


def upgrade() -> None:
    for name, (existing_type, existing_nullable, comment) in COLUMNS.items():
        op.alter_column(
            "executor_enrollment_tokens",
            name,
            existing_type=existing_type,
            existing_nullable=existing_nullable,
            comment=comment,
        )


def downgrade() -> None:
    for name, (existing_type, existing_nullable, _) in COLUMNS.items():
        op.alter_column(
            "executor_enrollment_tokens",
            name,
            existing_type=existing_type,
            existing_nullable=existing_nullable,
            comment=PRIOR_COMMENTS[name],
        )
