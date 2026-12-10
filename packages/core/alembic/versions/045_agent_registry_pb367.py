# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Revision 045 — the agent principal registry, and the two audit columns that name it (PB-367).

RENUMBERED FROM 044 BY THE R-3348 RECONCILE RULING (decisions.md ~23:15Z, refs #916, option C):
the landed `044_init_supersede_count_670` holds that slot on dev and the landed chain is untouched
(ruling bar 3), so this revision chains AFTER it — `down_revision = "044"` names the #670 counter
migration — and the attestation half that extends this table renumbered with it (045→046). The
renumber moves the revision's NUMBER and its parent only; its schema effect is byte-for-byte what
044 authored here, and its pinned test re-pointed with it (ruling bar 2).

WHAT THIS ADDS. One new relation (``agents``) and two nullable columns on the existing
``audit_events`` (``actor_type``, ``actor_agent_id``).

    =========================  ==========================================  ==================================
    thing added                why it must exist                           ruling
    =========================  ==========================================  ==================================
    ``agents`` row             an agent that exists only as a name in the   A3 — per-agent, named,
                               trail has nothing to revoke and nothing to   revocable, each needs an
                               enumerate; the ceiling must name a grantor.  addressable record
    ``agents.grantor_user_id`` authority is DERIVED and can never exceed
                               the grantor's grants
    ``agents.keypair_``        the binding unit is the keypair, and the
    ``fingerprint``            column name says no deployment shape
    ``agents.posture_class``   the persistence shape is the installing
                               administrator's decision, recorded
    ``audit_events.actor_``    "the human, on the workstation" and "the agent, on another host,
    ``type``/``_agent_id``      under that authorisation" must be separable in the trail after the
                               fact (bar 4)
    =========================  ==========================================  ==================================

NO REVOCATION COLUMN HERE, AND THAT IS THE POINT. A3 also names revocation and a credential
lifecycle, and neither is added. ``043`` derives its revocation census from this very module — a
relation carrying a ``revoked_at`` column, or named ``*_revocations``, must be watched by the epoch
trigger. Adding ``agents.revoked_at`` here would land a FIFTH revocation surface in an
uncoordinated leg, which C-4 prohibits, and it would redden
``test_watched_set_matches_the_orm_revocation_census`` on arrival. That cell is not friction: it is
the instrument that stops the epoch counter's stated guarantee from narrowing in silence. The agent
revocation arm therefore arrives with the leg that adds the trigger and advances the census in the
same change, and this row is the honest half that does not need them.

THE AUDIT COLUMNS CARRY NO FK — by ruling, not by omission. C-2 (as amended) makes them nullable,
FK-free and self-describing so the append-only trail keeps interpreting itself after the registry
row is gone: a bounded-retention purge of ``agents`` must not erase the evidence that an
authorisation existed, and a cascade would do exactly that. This matches the posture
``022`` established for ``audit_events.user_id`` for the same reason, so both columns are declared
with ``ForeignKey`` absent on purpose — see ``test_audit_agent_columns_have_no_fk``, and
``test_dropped_fk_model_drift.py`` for the drift class that pins the precedent.

NO CHECK ON ``audit_events.actor_type``, WHICH IS A DIALECT FACT AND NOT A CHOICE. A CHECK cannot be
added to an EXISTING table on SQLite without a full table rebuild, and this repo has no
``batch_alter_table`` precedent in ``alembic/versions`` at all. A model-side CHECK with no migration
to match would be precisely the model-vs-schema drift that ``#591`` and ``039`` were opened to kill —
a declared clause the schema never got, trusted by the next path that reads the declaration. So the
closed set is enforced code-side, and ``NULL`` is reserved for "the row predates 045 and its actor
class was never recorded". It is never backfilled: ``031`` revoked ``UPDATE`` on this table for the
runtime role to make the published append-only guarantee a database property rather than a code
convention, and rewriting history to tidy a label is the thing that guarantee exists to refuse.

THE ONE FK HERE IS CASCADE. ``agents.grantor_user_id`` -> ``users.user_id`` carries
``ondelete="CASCADE"``, the clause all ten shipped model FKs declare, and it is built inline on the
column so the ``#591`` clause-parity sweep (which reads creations inside ``op.create_table``) sees the
literal rather than missing the row. Deleting a user takes their agents with them, which is the
correct direction for a DERIVED ceiling: an authorisation cannot outlive the grant it was frozen
from. This is NOT the revocation path — revocation is the arm 043's counter watches and this leg
deliberately does not add.

``keypair_fingerprint`` IS INDEXED, NOT UNIQUE, AND THE DIFFERENCE IS A RULING. (d1) point 3 rules one
keypair per host, so several agents authorised on one host legitimately share a fingerprint. A unique
constraint would refuse the shape the ruling describes, and would turn a re-ceremony for a second
agent on the same box into an integrity error.

Reversible: ``downgrade()`` drops the two audit columns, then the index set, then the table — removing
exactly what this revision added and touching no other relation. It never touches ``043``'s triggers:
this revision adds no watched relation, so the counter's guarantee is unchanged in both directions.

Tables added:
  agents
Tables updated (columns added, no constraint changed):
  audit_events
"""

import sqlalchemy as sa
from alembic import op

revision = "045"
down_revision = "044"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "agents",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("agent_id", sa.String(64), nullable=False),
        sa.Column("agent_name", sa.String(128), nullable=False),
        sa.Column("grantor_user_id", sa.String(64), sa.ForeignKey("users.user_id", ondelete="CASCADE"), nullable=False),
        sa.Column("keypair_fingerprint", sa.String(64), nullable=False),
        sa.Column("posture_class", sa.String(32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("agent_id", name="uq_agents_agent_id"),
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

    # The bar-4 split. Both nullable, both FK-free by C-2; NULL on actor_type means "predates 045",
    # and no server_default — a default would relabel history as human, which is a claim this
    # revision cannot make about rows it did not write.
    op.add_column(
        "audit_events",
        sa.Column("actor_type", sa.String(16), nullable=True),
    )
    op.add_column(
        "audit_events",
        sa.Column("actor_agent_id", sa.String(64), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("audit_events", "actor_agent_id")
    op.drop_column("audit_events", "actor_type")
    op.drop_index("ix_agents_keypair_fingerprint", table_name="agents")
    op.drop_index("ix_agents_grantor_user_id", table_name="agents")
    op.drop_table("agents")
