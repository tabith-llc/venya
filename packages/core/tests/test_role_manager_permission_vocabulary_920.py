# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""has_permission refuses an unrecognized required_permission (ticket #920).

The pre-fix final branch was `return True` for ANY string outside the two
named tiers, so a typo, a future tier name, or an injected value read as
"granted" for any member — the fail-open shape. The fix validates the
question against PERMISSION_VOCABULARY before the membership lookup and
raises RoleManagerError, the same refusal class create_role and update_role
already raise for an invalid tier.

Paired negatives (root §2): every cell below asserts the REFUSAL CHANNEL
(pytest.raises), not merely "not True" — a False answer would be
indistinguishable from a tier check that ran. The pre-fix control ran at the
base (92ca9557): the same four unknown strings each returned True there.

Known-tier behavior is unchanged and stays covered by
test_role_manager_auditor.py; the cells here re-pin one known string each so
a vocabulary flip cannot pass silently in this file alone.
"""

import pytest
from core.iam.models import Base, RoleMember, User
from core.iam.role_manager import RoleManager, RoleManagerError
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker


@pytest.fixture()
def db():
    engine = create_engine("sqlite://")

    # The #634 FK-ratchet repair (leg 5210): the guard names this shape — the
    # connect listener at test_secret_delete_fk.py, NOT an EXEMPT entry (this
    # file's subject is vocabulary validation, not FK blindness). FK enforcement
    # is ACTIVE for these cells, not inert: the PRAGMA below is applied on every
    # connection, so a RoleMember without its User row is an IntegrityError, which
    # is why _mk_member adds the User row. An earlier note here claimed enforcement
    # was inert for these cells because the fixture creates the role before the
    # RoleMember row; leg 5210 measured that false and leg 5219's re-review
    # confirmed the correction on paired engines.
    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _rec):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    try:
        yield session
    finally:
        session.close()


def _mk_member(db, user_id, permissions="read"):
    """Role + membership, with the User row the membership FK requires — measured
    at leg 5210: with the ratchet's PRAGMA listener installed, a RoleMember without
    its User row is an IntegrityError, not an inert insert (the reviewer's
    "enforcement should be inert" note was the assumption this cell disproves)."""
    db.add(User(user_id=user_id))
    rm = RoleManager(db)
    role = rm.create_role(name=f"r-{permissions}-{user_id}", permissions=permissions)
    db.add(RoleMember(user_id=user_id, role_id=role.id))
    db.commit()
    return role


class TestUnknownPermissionRefused:
    """The #920 negatives: each unknown string raises, membership irrelevant."""

    @pytest.mark.parametrize(
        "bad",
        [
            "read-only",  # a plausible-looking typo of the base tier
            "admin ",  # near-miss with trailing whitespace
            "",  # empty string
            "read-write OR 1=1",  # injected value
            "READ",  # case is not a spelling variant that passes
            "auditors",  # plural near-miss
        ],
    )
    def test_unknown_string_raises_for_member(self, db, bad):
        role = _mk_member(db, "u920", "read-write")
        with pytest.raises(RoleManagerError) as exc:
            RoleManager(db).has_permission("u920", role.id, bad)
        # the refusal names the question and the vocabulary — not a bare False
        assert repr(bad) in str(exc.value)
        assert "read-write" in str(exc.value)

    def test_unknown_string_raises_for_non_member(self, db):
        """The question is validated before the membership lookup: a non-member
        asking an unrecognized question is refused the same way, so the answer
        never depends on the caller's standing."""
        role = _mk_member(db, "u920nm", "read")
        with pytest.raises(RoleManagerError):
            RoleManager(db).has_permission("ghost", role.id, "superuser")

    def test_vocabulary_is_exactly_the_three_named_tiers(self, db):
        """The vocabulary pin: a fourth name entering the set is a visible
        change here, not a silent widening of the gate."""
        assert RoleManager.PERMISSION_VOCABULARY == ("read", "read-write", "auditor")


class TestKnownStringsUnchanged:
    """Control cells: the fix changed only what an UNRECOGNIZED string does."""

    def test_read_still_passes_for_member(self, db):
        role = _mk_member(db, "u920k1", "read")
        assert RoleManager(db).has_permission("u920k1", role.id, "read") is True

    def test_read_write_still_answered_by_tier(self, db):
        rw = _mk_member(db, "u920k2", "read-write")
        rd = _mk_member(db, "u920k3", "read")
        rm = RoleManager(db)
        assert rm.has_permission("u920k2", rw.id, "read-write") is True
        assert rm.has_permission("u920k3", rd.id, "read-write") is False

    def test_auditor_still_answered_by_tier(self, db):
        aud = _mk_member(db, "u920k4", "auditor")
        assert RoleManager(db).has_permission("u920k4", aud.id, "auditor") is True

    def test_non_member_known_string_still_false(self, db):
        """Paired negative preserved: a KNOWN string for a non-member is still
        the False answer, not a raise — the membership check still runs."""
        role = _mk_member(db, "u920k5", "read")
        assert RoleManager(db).has_permission("ghost", role.id, "read") is False


class TestOneVocabularyThreeDoors:
    """The #5202 non-blocking finding's parity cell: the vocabulary is stated
    once (PERMISSION_VOCABULARY) and every door that answers a tier question
    reads it — create_role, update_role and has_permission must refuse the
    SAME unknown string, or a drift between the doors is a silent widening of
    one of them."""

    @pytest.mark.parametrize("bad", ["read-only", "admin ", "", "superuser"])
    def test_all_three_doors_refuse_the_same_unknown_string(self, db, bad):
        rm = RoleManager(db)
        with pytest.raises(RoleManagerError):
            rm.create_role(name="r-parity-create", permissions=bad)
        base_role = rm.create_role(name="r-parity-base", permissions="read")
        with pytest.raises(RoleManagerError):
            rm.update_role(base_role.id, permissions=bad)
        with pytest.raises(RoleManagerError):
            rm.has_permission("nobody", base_role.id, bad)

    def test_the_three_doors_accept_the_same_known_string(self, db):
        """The positive parity: a vocabulary member passes all three doors."""
        rm = RoleManager(db)
        role = rm.create_role(name="r-parity-ok", permissions="read-write")
        updated = rm.update_role(role.id, permissions="auditor")
        assert updated.permissions == "auditor"
        db.add(User(user_id="u-parity"))
        db.add(RoleMember(user_id="u-parity", role_id=role.id))
        db.commit()
        assert rm.has_permission("u-parity", role.id, "read") is True
