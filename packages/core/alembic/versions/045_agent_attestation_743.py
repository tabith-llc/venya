# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Revision 045 — the agent attestation registry, its credential type, and the audit discriminator (#743).

WHAT THIS ADDS. Two new relations and two nullable columns on the existing append-only trail.
The bodies of the three new-table operations below are the ALEMBIC AUTOGENERATE OUTPUT against
the live graph (head 044, no dependents checked before writing — the drafter's condition for
Decision 2), curated to this leg's own changes: the autogenerate also offered ~60 operations of
PRE-EXISTING model-vs-schema drift (column comments, index names, nullability on tables this leg
does not own), and those were left out — fixing them here would smuggle an unruled schema change
past review. The drift is reported, not silently repaired.

    =========================  ==========================================  =========================
    thing added                why it must exist                           ruling
    =========================  ==========================================  =========================
    ``agents`` row             an agent that exists only as a name in the   A3 — per-agent, named,
                               trail has nothing to revoke and nothing to   addressable record
                               enumerate; the binding needs a grantor.
    ``agents`` attestation     the binding is stored WITH ITS EVIDENCE:     #743 Decision 1 —
    evidence columns           what was challenged (nonce), against which   a verified bit with no
                               session credential (anchor id + jti), when   evidence is a declaration
                               (attested_at), and the verified bit.         wearing an attestation's
                                                                             name.
    ``agent_credentials``      the credential type of Decision 2. It       #743 Decision 2 — type
                               REFERENCES the verified binding through     and transport are one
                               ``agent_pk``; it stores no owner claim of   design; the type must not
                               its own, so the record is not split.        split.
    ``agent_credentials.      the DERIVED lifetime (Decision 4): the owning  #743 Decision 4 — the
    expires_at``               session's expiry at mint, fixed there. A    agent cannot outlive its
                               later session refresh never moves it;       session by construction.
                               re-mint is the ceremony.
    ``audit_events.actor_``    "the human, on the workstation" and "the     C-2 / bar 4 — the trail
    ``type``/``_agent_id``     agent, under that authorisation" must be     interprets itself after
                               separable in the trail after the fact.      the registry row is purged.
    =========================  ==========================================  =========================

NO REVOCATION COLUMN IN EITHER RELATION, AND THAT IS THE POINT. A3 also names revocation and a
credential lifecycle, and neither is added. ``043``'s interlock derives the revocation census from
the models — a relation carrying a ``revoked_at`` column, or named ``*_revocations``, must be
watched by the epoch trigger. Adding either here would land a FIFTH revocation surface in an
uncoordinated leg, which PB-367 C-4 prohibits, and it would redden
``test_watched_set_matches_the_orm_revocation_census`` on arrival. The agent revocation arm
arrives with the leg that adds the trigger and advances the census in the same change.

THE AUDIT COLUMNS CARRY NO FK — by ruling, not by omission. C-2 (as amended) makes them nullable,
FK-free and self-describing so the append-only trail keeps interpreting itself after the registry
row is gone. NULL on ``actor_type`` means "the row predates this migration and its actor class was
never recorded" — a distinct honest signal, never backfilled, because 031 revoked UPDATE on this
table to make the append-only guarantee a database property.

NO CHECK ON ``audit_events.actor_type``, WHICH IS A DIALECT FACT AND NOT A CHOICE. A CHECK cannot
be added to an EXISTING table on SQLite without a full table rebuild, and this repo has no
``batch_alter_table`` precedent in ``alembic/versions`` at all. The closed set ('human', 'agent')
is enforced code-side, at the writers this leg adds and at the C-1 refusal audit.

THE FK CLAUSES ARE LITERAL, FOR THE #591 SWEEP. ``agents.grantor_user_id`` -> ``users.user_id``
carries ``ondelete="CASCADE"`` (deleting a user takes their agents with them), and
``agent_credentials.agent_pk`` -> ``agents.id`` carries the same clause (a purged registry row
takes its credentials with it — the C-2 retention purge must not orphan them). Both clauses are
declared inline on the constraint so the clause-parity sweep reads the literal. The evidence and
anchor columns (``anchor_session_id``, ``anchor_token_jti``, ``owning_session_id``,
``owning_token_jti``) are deliberately FK-FREE: the C-1 admission check REFUSES when the session
record is absent, and a cascade would erase the row that proves the agent existed under it.

Tables created: agents, agent_credentials. Tables altered: audit_events (two columns).
"""

import sqlalchemy as sa
from alembic import op

revision = "045"
down_revision = "044"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # --- agents: the principal registry with its attestation evidence face ---
    op.create_table(
        "agents",
        sa.Column(
            "id",
            sa.Integer(),
            nullable=False,
            comment="Primary key — the registry row's internal identity; agent_id is the addressable handle",
        ),
        sa.Column(
            "agent_id",
            sa.String(length=64),
            nullable=False,
            comment="Stable addressable handle for this principal — what audit_events.actor_agent_id names, FK-free",
        ),
        sa.Column(
            "agent_name",
            sa.String(length=128),
            nullable=False,
            comment="The name the grantor authorised (bar 3 'named'). Not an identity: identity is the keypair",
        ),
        sa.Column(
            "grantor_user_id",
            sa.String(length=64),
            nullable=False,
            comment="The human whose ceremony authorised this agent. FK to users — the ONLY principal an agent derives authority from",
        ),
        sa.Column(
            "keypair_fingerprint",
            sa.String(length=64),
            nullable=False,
            comment="sha256 lowercase hex of the agent host's own public key (DER SubjectPublicKeyInfo), minted at redemption (d1 point 1). Not unique: one keypair per host, so co-resident agents share it (d1 point 3)",
        ),
        sa.Column(
            "posture_class",
            sa.String(length=32),
            nullable=False,
            comment="The operator's DECLARED key-persistence shape (R1.3). The declaration is the durable artifact; detection only corroborates and makes no security claim",
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            comment="When this registry row was written — the ceremony act it records",
        ),
        sa.Column(
            "enrollment_token_hash",
            sa.String(length=64),
            nullable=True,
            comment="sha256 lowercase hex of the single-use enrollment token — hashed at rest like every enrollment-token family in this schema; NULL between ceremonies",
        ),
        sa.Column(
            "enrollment_expires_at",
            sa.DateTime(timezone=True),
            nullable=True,
            comment="When the pending enrollment token stops answering (b1: short-lived)",
        ),
        sa.Column(
            "enrollment_used_at",
            sa.DateTime(timezone=True),
            nullable=True,
            comment="When the token was redeemed — set once, single-use enforced on the stamp",
        ),
        sa.Column(
            "attestation_challenge",
            sa.String(length=64),
            nullable=True,
            comment="The server-issued nonce the host key must sign at redemption/renewal — 'what was challenged', kept as evidence after the fact",
        ),
        sa.Column(
            "anchor_session_id",
            sa.Integer(),
            nullable=True,
            comment="The owning session's row id at mint (NO FK by ruling — C-2 posture: the evidence survives a session purge; C-1 refuses when the record is absent, which an FK cascade would erase)",
        ),
        sa.Column(
            "anchor_token_jti",
            sa.String(length=64),
            nullable=True,
            comment="The session credential (access_token_jti) the binding was made against — 'which session credential', readable back",
        ),
        sa.Column(
            "anchor_session_expires_at",
            sa.DateTime(timezone=True),
            nullable=True,
            comment="The owning session's expires_at AS OF MINT — the derived-lifetime source, fixed at mint (Decision 4: a later session refresh does NOT extend the agent; re-mint is the ceremony)",
        ),
        sa.Column(
            "attestation_verified",
            sa.Boolean(),
            nullable=False,
            comment="The verified bit — True ONLY with the evidence columns below filled; the C-1 check refuses a credential whose binding is not attested. No server_default (the house shape for Boolean columns here): a raw INSERT that omits it fails closed on both dialects",
        ),
        sa.Column(
            "attested_at",
            sa.DateTime(timezone=True),
            nullable=True,
            comment="When the challenge was answered and the binding attested — 'when', readable back",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("agent_id"),
        sa.UniqueConstraint("enrollment_token_hash"),
        sa.ForeignKeyConstraint(
            ["grantor_user_id"],
            ["users.user_id"],
            name="fk_agents_grantor_user_id",
            ondelete="CASCADE",
        ),
        sa.CheckConstraint(
            "posture_class IN ('plain-disk', 'encrypted-volume', 'hardware-backed-tpm', 'hardware-backed-vtpm')",
            name="chk_agents_posture_class",
        ),
    )
    # The grantor read: which agents did this human authorise. The ceiling is computed from here.
    op.create_index("ix_agents_grantor_user_id", "agents", ["grantor_user_id"])
    # The redemption read: is this keypair already bound. Not unique — one keypair may carry
    # several co-resident agents (d1 point 3).
    op.create_index("ix_agents_keypair_fingerprint", "agents", ["keypair_fingerprint"])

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
            comment="Issuance instant — the cap check's anchor (now < issued_at + cap)",
        ),
        sa.Column(
            "expires_at",
            sa.DateTime(timezone=True),
            nullable=False,
            comment="The DERIVED lifetime, fixed at mint from the owning session's expiry at that moment (Decision 4). Never moved by a session refresh; re-mint is the ceremony",
        ),
        sa.Column(
            "owning_session_id",
            sa.Integer(),
            nullable=False,
            comment="The owning session's row id — C-1 reads its LIVE state at every door contact (NO FK: absence is a refusal, not a cascade)",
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

    # --- the bar-4 split on the append-only trail. Both nullable, both FK-free by C-2; NULL on
    # actor_type means "predates 045", and no server_default — a default would relabel history
    # as human, which is a claim this revision cannot make about rows it did not write. ---
    op.add_column(
        "audit_events",
        sa.Column(
            "actor_type",
            sa.String(length=16),
            nullable=True,
            comment="Which principal class acted: 'human' or 'agent' (closed set). FK INTENTIONALLY absent, and no CHECK either — a CHECK cannot be added to an existing table on SQLite without a table rebuild, so the closed set is code-side. NULL = the row predates migration 045 and its actor class was never recorded: a distinct honest signal, never backfilled, because 031 revoked UPDATE on this table to make the trail append-only.",
        ),
    )
    op.add_column(
        "audit_events",
        sa.Column(
            "actor_agent_id",
            sa.String(length=64),
            nullable=True,
            comment="agents.agent_id of the acting agent. NO FK by ruling (PB-367 C-2): the audit row is self-describing and must outlive a bounded-retention purge of the registry, so a cascade would erase the evidence that the authorisation existed. NULL for a human act and for every pre-045 row.",
        ),
    )


def downgrade() -> None:
    op.drop_column("audit_events", "actor_agent_id")
    op.drop_column("audit_events", "actor_type")
    op.drop_index("ix_agent_credentials_agent_pk", table_name="agent_credentials")
    op.drop_table("agent_credentials")
    op.drop_index("ix_agents_keypair_fingerprint", table_name="agents")
    op.drop_index("ix_agents_grantor_user_id", table_name="agents")
    op.drop_table("agents")
