# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Revision 046 — the agent attestation face and its credential type (#743).

RENUMBERED AND REBUILT BY THE R-3348 RECONCILE RULING (decisions.md ~23:15Z, refs #916, option C):
this revision was `045` on the attestation lineage, where it CREATED the `agents` relation whole.
The reconciled face carries the registry half's migration at 045 (renumbered from its own 044 —
the landed `044_init_supersede_count_670` holds that slot, and the landed dev chain is untouched,
ruling bar 3), so this revision is now the honest EXTENSION: it adds the attestation/anchor/
enrollment columns to the registry's table instead of creating a second one, and it keeps the
credential type it alone introduces. Ruling bar 2 — no schema effect is lost in either direction:
every column this revision's predecessor created on `agents` beyond the registry seven is added
here; the registry seven, the posture CHECK, the agent_id uniqueness and the two read indexes are
created by 045 and not restated; the two audit actor columns are 045's. The enrollment-token
uniqueness the predecessor declared as a table constraint is a UNIQUE INDEX here — SQLite cannot
ADD a table constraint to an existing table without a rebuild this repo has no precedent for, and
the effect (one row per token hash) is identical on both dialects.

WHAT THIS ADDS. One new relation and nine columns on the registry's table.

    =========================  ==========================================  =========================
    thing added                why it must exist                           ruling
    =========================  ==========================================  =========================
    ``agents`` attestation     the binding is stored WITH ITS EVIDENCE:     #743 Decision 1 —
    evidence columns           what was challenged (nonce), against which   a verified bit with no
                               session credential (anchor id + jti), when   evidence is a declaration
                               (attested_at), and the verified bit.         wearing an attestation's
                                                                             name.
    ``agents`` ceremony        the single-use enrollment token + the live   b1 / #743 Decision 1 —
    columns                    challenge the host key answers.              the redemption proves the
                                                                             key against a nonce the
                                                                             row holds.
    ``agent_credentials``      the credential type of Decision 2. It       #743 Decision 2 — type
                               REFERENCES the verified binding through     and transport are one
                               ``agent_pk``; it stores no owner claim of   design; the type must not
                               its own, so the record is not split.        split.
    ``agent_credentials.      the credential's OWN lifetime clock —        PB-367 agent-renew (refs
    expires_at``               issued_at + the lifetime constant, re-set   #916) un-chained it from
                               at every renewal; the anchor stays as       the anchor session's
                               grant evidence.                             expiry (R-3334 Decision
                                                                             4's wording is
                                                                             superseded for this
                                                                             attribute).
    =========================  ==========================================  =========================

NO REVOCATION COLUMN IN EITHER RELATION, AND THAT IS THE POINT. A3 also names revocation and a
credential lifecycle, and neither is added. ``043``'s interlock derives the revocation census from
the models — a relation carrying a ``revoked_at`` column, or named ``*_revocations``, must be
watched by the epoch trigger. Adding either here would land a FIFTH revocation surface in an
uncoordinated leg, which PB-367 C-4 prohibits, and it would redden
``test_watched_set_matches_the_orm_revocation_census`` on arrival. The agent revocation arm
arrives with the leg that adds the trigger and advances the census in the same change. (The
rotation column `agent_credentials.superseded_at` arrives at 047 — rotation bookkeeping, not a
revocation surface, and not named `revoked_at`.)

THE AUDIT COLUMNS ARE 045'S NOW. "The human, on the workstation" and "the agent, under that
authorisation" separable in the trail (C-2 / bar 4) ships with the registry migration at 045;
this revision neither restates nor drops them.

THE FK CLAUSE THAT REMAINS HERE IS LITERAL, FOR THE #591 SWEEP. ``agent_credentials.agent_pk`` ->
``agents.id`` carries ``ondelete="CASCADE"`` (a purged registry row takes its credentials with it
— the C-2 retention purge must not orphan them), declared inline so the clause-parity sweep reads
the literal. The anchor columns (``anchor_session_id``, ``anchor_token_jti``, ``owning_session_id``,
``owning_token_jti``) are deliberately FK-FREE: the C-1 admission check REFUSES when the session
record is absent, and a cascade would erase the row that proves the agent existed under it. The
grantor FK's rationale moved with the table to 045.

Tables created: agent_credentials. Tables altered: agents (nine columns, one unique index).
"""

import sqlalchemy as sa
from alembic import op

revision = "046"
down_revision = "045"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # --- agents: the attestation + ceremony columns, added to the registry's table (045) ---
    op.add_column(
        "agents",
        sa.Column(
            "enrollment_token_hash",
            sa.String(length=64),
            nullable=True,
            comment="sha256 lowercase hex of the single-use enrollment token — hashed at rest like every enrollment-token family in this schema; NULL between ceremonies",
        ),
    )
    op.add_column(
        "agents",
        sa.Column(
            "enrollment_expires_at",
            sa.DateTime(timezone=True),
            nullable=True,
            comment="When the pending enrollment token stops answering (b1: short-lived)",
        ),
    )
    op.add_column(
        "agents",
        sa.Column(
            "enrollment_used_at",
            sa.DateTime(timezone=True),
            nullable=True,
            comment="When the token was redeemed — set once, single-use enforced on the stamp",
        ),
    )
    op.add_column(
        "agents",
        sa.Column(
            "attestation_challenge",
            sa.String(length=64),
            nullable=True,
            comment="The server-issued nonce the host key must sign at redemption — 'what was challenged', kept as evidence after the fact",
        ),
    )
    op.add_column(
        "agents",
        sa.Column(
            "anchor_session_id",
            sa.Integer(),
            nullable=True,
            comment="The owning session's row id at mint (NO FK by ruling — C-2 posture: the evidence survives a session purge; C-1 refuses when the record is absent, which an FK cascade would erase)",
        ),
    )
    op.add_column(
        "agents",
        sa.Column(
            "anchor_token_jti",
            sa.String(length=64),
            nullable=True,
            comment="The session credential (access_token_jti) the binding was made against — 'which session credential', readable back",
        ),
    )
    op.add_column(
        "agents",
        sa.Column(
            "anchor_session_expires_at",
            sa.DateTime(timezone=True),
            nullable=True,
            comment="The owning session's expires_at AS OF MINT — EVIDENCE of the grant ceremony. PB-367 agent-renew un-chained the credential lifetime: the credential carries its OWN clock, so this column derives nothing (refs #916)",
        ),
    )
    op.add_column(
        "agents",
        sa.Column(
            "attestation_verified",
            sa.Boolean(),
            nullable=False,
            comment="The verified bit — True ONLY with the evidence columns filled; the C-1 check refuses a credential whose binding is not attested. No server_default (the house shape for Boolean columns here): a raw INSERT that omits it fails closed on both dialects. The table is empty when this revision runs on a fresh chain, so the NOT NULL add needs no default; a populated table would need one, and the chain has no such path",
        ),
    )
    op.add_column(
        "agents",
        sa.Column(
            "attested_at",
            sa.DateTime(timezone=True),
            nullable=True,
            comment="When the challenge was answered and the binding attested — 'when', readable back",
        ),
    )
    # One row per enrollment-token hash — the predecessor's table UNIQUE constraint, as the
    # dialect-portable form (SQLite cannot ADD a table constraint without a rebuild).
    op.create_index("uq_agents_enrollment_token_hash", "agents", ["enrollment_token_hash"], unique=True)

    # --- agent_credentials: the credential type, referencing the verified binding ---
    op.create_table(
        "agent_credentials",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column(
            "agent_pk",
            sa.Integer(),
            nullable=False,
            comment="The registry row this credential was issued against — the verified binding, referenced not restated",
        ),
        sa.Column(
            "token",
            sa.String(length=128),
            nullable=False,
            comment="The bearer the agent presents at the door (sessions-plane shape: the lookup value, returned once at issuance)",
        ),
        sa.Column(
            "issued_at",
            sa.DateTime(timezone=True),
            nullable=False,
            comment="Issuance instant — the cap check's anchor (now < issued_at + cap) and the credential's OWN clock's start (PB-367 agent-renew, refs #916)",
        ),
        sa.Column(
            "expires_at",
            sa.DateTime(timezone=True),
            nullable=False,
            comment="The credential's OWN lifetime clock: issued_at + the lifetime constant, set at issuance and re-set at every renewal (PB-367 agent-renew, refs #916). No session refresh or idle expiry moves it; at/after it, the re-grant ceremony is required",
        ),
        sa.Column(
            "owning_session_id",
            sa.Integer(),
            nullable=False,
            comment="The owning session's row id — C-1 reads its ROW EXISTENCE at every door contact, the revocation kill switch (NO FK: absence is a refusal, not a cascade)",
        ),
        sa.Column(
            "owning_token_jti",
            sa.String(length=64),
            nullable=False,
            comment="The session credential the binding was anchored to — evidence, readable back (NO FK, C-2 posture)",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("token"),
        sa.ForeignKeyConstraint(
            ["agent_pk"],
            ["agents.id"],
            name="fk_agent_credentials_agent_pk",
            ondelete="CASCADE",
        ),
    )
    op.create_index("ix_agent_credentials_agent_pk", "agent_credentials", ["agent_pk"])


def downgrade() -> None:
    op.drop_index("ix_agent_credentials_agent_pk", table_name="agent_credentials")
    op.drop_table("agent_credentials")
    op.drop_index("uq_agents_enrollment_token_hash", table_name="agents")
    op.drop_column("agents", "attested_at")
    op.drop_column("agents", "attestation_verified")
    op.drop_column("agents", "anchor_session_expires_at")
    op.drop_column("agents", "anchor_token_jti")
    op.drop_column("agents", "anchor_session_id")
    op.drop_column("agents", "attestation_challenge")
    op.drop_column("agents", "enrollment_used_at")
    op.drop_column("agents", "enrollment_expires_at")
    op.drop_column("agents", "enrollment_token_hash")
