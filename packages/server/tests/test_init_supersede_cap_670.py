# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#670 — the init step-1 supersede churn is capped per slot, and the cap locks LOUD.

The owner's C-shape (O1774), with his two binding notes:

1. The cap counts SUPERSEDES per slot, never ceremony completions — a legitimately
   abandoned-then-retried enrollment costs ONE supersede and never trips the cap.
2. At the cap the slot locks with a named path forward — an explicit operator
   message stating what locked and how to proceed — never a silent 409.

The count rides the pending-admin row (``users.pending_supersede_count``, migration
044): a supersede deletes the stale row and the fresh row carries old+1; a
completion never touches it (an enrolled row is out of the supersede branch —
``enrolled_count > 0`` answers 409 first, and that branch is byte-unchanged by
this fix, pinned below); ``--installation-reset`` — the lock's named path — wipes
the users table and with it the count, so the path really exists.

Harness: the #510 file's real-routes-on-real-SQLite stack, imported by house
precedent (sibling-test imports). The churn this caps is SERIAL — repeated
unauthenticated step-1 calls — which SQLite proves completely; the #510 advisory
lock is untouched by this diff and its own cells keep proving the concurrent half.
"""

import inspect

from core.iam.models import Role, RoleMember, User
from server.routes import init as init_routes

try:
    from .test_init_concurrent_admin_510 import _complete, _seed_roles, _stack
except ImportError:  # pytest rootdir/tests-path import mode
    from test_init_concurrent_admin_510 import (  # house precedent, see module docstring
        _complete,
        _seed_roles,
        _stack,
    )

#: The cap and the lock sentence, DERIVED from the route module — a retyped number
#: or a retyped sentence would survive a policy edit and pin the wrong truth.
CAP = init_routes.SUPERSEDE_CAP
LOCK_DETAIL = init_routes.INIT_SUPERSEDE_LOCK_DETAIL
WIPE_SCOPE = init_routes.RESET_WIPE_SCOPE
WIPE_FINALITY = init_routes.RESET_WIPE_FINALITY

INIT_URL = "/api/v1/init"


def _step1(client, user_id="alice"):
    return client.post(INIT_URL, json={"user_id": user_id})


def _pending_rows(session):
    return (
        session.query(User)
        .join(RoleMember, RoleMember.user_id == User.user_id)
        .join(Role, Role.id == RoleMember.role_id)
        .filter(Role.name == "admin", User.enrolled_at.is_(None))
        .all()
    )


class TestCapTripsOnChurn:
    def test_cap_many_supersedes_then_the_next_is_refused_with_the_named_lock(self, tmp_path):
        client, SessionLocal, _fido = _stack(tmp_path, seed=_seed_roles)

        # The first step-1 creates the slot (count 0); every later one supersedes it.
        first = _step1(client)
        assert first.status_code == 201, first.text
        rows = _pending_rows(SessionLocal())
        assert len(rows) == 1 and int(rows[0].pending_supersede_count) == 0

        # Supersede until the slot's count reaches the cap — each a fresh challenge.
        supersedes = 0
        while supersedes < CAP:
            resp = _step1(client)
            assert resp.status_code == 201, f"supersede {supersedes + 1} refused early: {resp.text}"
            supersedes += 1
        assert supersedes == CAP

        rows = _pending_rows(SessionLocal())
        assert len(rows) == 1 and int(rows[0].pending_supersede_count) == CAP

        # The (cap+1)-th call REFUSES with the named lock message — what and how.
        before = [(r.user_id, int(r.pending_supersede_count)) for r in rows]
        refused = _step1(client)
        assert refused.status_code == 409, refused.text
        assert refused.json()["detail"] == LOCK_DETAIL, refused.json()
        # Note 2's halves, read off the message itself: what locked…
        assert "locked" in LOCK_DETAIL.lower()
        # …and how to proceed — the product's reset, WITH its cost and finality.
        assert "--installation-reset" in LOCK_DETAIL
        assert WIPE_SCOPE in LOCK_DETAIL and WIPE_FINALITY in LOCK_DETAIL

        # Nothing was written on the refusal: the slot stands exactly as it was.
        after = [(r.user_id, int(r.pending_supersede_count)) for r in _pending_rows(SessionLocal())]
        assert after == before, "the refusal wrote to the slot"
        with SessionLocal() as s:
            assert s.query(User).count() == 1, "the refusal created a user"

    def test_a_legitimately_abandoned_then_retried_enrollment_never_trips(self, tmp_path):
        """Note 1, physically: ONE abandon-retry costs one supersede, the fresh
        challenge arrives, and the ceremony then COMPLETES — the enrolled path
        intact, one supersede under a cap of CAP."""
        client, SessionLocal, _fido = _stack(tmp_path, seed=_seed_roles)
        assert _step1(client).status_code == 201  # the abandoned first attempt

        retry = _step1(client)  # the legitimate retry: ONE supersede
        assert retry.status_code == 201, retry.text
        rows = _pending_rows(SessionLocal())
        assert len(rows) == 1 and int(rows[0].pending_supersede_count) == 1

        done = _complete(client, "alice")
        assert done.status_code == 201, done.text
        with SessionLocal() as s:
            u = s.query(User).filter(User.user_id == "alice").one()
            assert u.enrolled_at is not None, "the ceremony did not enroll"


class TestCompletionsDoNotCount:
    def test_completing_a_ceremony_leaves_the_cap_unspent(self, tmp_path):
        """Note 1's other half, driven: churn to CAP-1, then COMPLETE — the
        completion succeeds (the cap is unspent below it), the enrolled row's
        count is untouched BY the completion, and the slot is now the
        initialized branch's, not the lock's."""
        client, SessionLocal, _fido = _stack(tmp_path, seed=_seed_roles)
        _step1(client)
        for _ in range(CAP - 1):  # CAP-1 supersedes -> the row's count is CAP-1
            assert _step1(client).status_code == 201

        rows = _pending_rows(SessionLocal())
        assert int(rows[0].pending_supersede_count) == CAP - 1

        done = _complete(client, "alice")  # one budget left; the completion spends none
        assert done.status_code == 201, done.text
        with SessionLocal() as s:
            u = s.query(User).filter(User.user_id == "alice").one()
            assert u.enrolled_at is not None
            assert int(u.pending_supersede_count) == CAP - 1, "the completion touched the count"

        # The slot is initialized now: step 1 answers the SHIPPED 409, not the lock.
        again = _step1(client)
        assert again.status_code == 409, again.text
        detail = again.json()["detail"]
        assert "already initialized" in detail.lower(), detail
        assert "locked" not in detail.lower(), detail


class TestTheCompletedBranchIsUnchanged:
    def test_the_enrolled_branch_answers_before_any_supersede_logic(self):
        """The fix must not widen or narrow the ``enrolled_count > 0`` branch:
        its 409 is the shipped sentence, and it sits ABOVE the supersede logic
        in the route's own body. Read structurally from the tracked text — the
        #658 house pattern for arm order."""
        text = inspect.getsource(init_routes.init_core)
        initialized_arm = text.index("Core already initialized with admin")
        supersede_read = text.index("stale_pending = (")
        lock_raise = text.index("INIT_SUPERSEDE_LOCK_DETAIL")
        assert initialized_arm < supersede_read < lock_raise, (
            "the arm order moved: the initialized 409 must answer before the supersede read, "
            "and the lock raise lives inside the supersede branch"
        )
        # The cap check precedes every delete in the branch: a refusal writes nothing.
        cap_check = text.index("slot_count >= SUPERSEDE_CAP")
        first_delete = text.index("for stale in stale_pending:")
        assert cap_check < first_delete, "the cap check moved below the deletes — a refusal would write"

    def test_an_initialized_core_still_answers_the_shipped_409(self, tmp_path):
        """Behavioral half of the pin: a seeded ENROLLED admin answers the shipped
        sentence — and not the lock — exactly as before this fix."""

        def seed_enrolled(session):
            _seed_roles(session)
            admin_role = session.query(Role).filter(Role.name == "admin").one()
            from datetime import UTC, datetime

            session.add(
                User(
                    user_id="old-admin",
                    auth_mode="security-key",
                    enrolled_at=datetime.now(UTC),
                    pending_supersede_count=CAP,  # a maxed count must NOT matter here
                )
            )
            session.add(RoleMember(user_id="old-admin", role_id=admin_role.id))
            session.commit()

        client, _SessionLocal, _fido = _stack(tmp_path, seed=seed_enrolled)
        resp = _step1(client)
        assert resp.status_code == 409, resp.text
        detail = resp.json()["detail"]
        assert "already initialized" in detail.lower(), detail
        assert "locked" not in detail.lower(), detail
        assert "old-admin" in detail, detail


class TestTheCapIsAReasonedNumber:
    def test_the_cap_exceeds_any_single_legitimate_retry_count(self):
        """The owner's shape names no number; this leg's choice must exceed the
        legitimate pattern (Finding B's residue is a key-less failed ceremony,
        retried once or twice) by a margin a future reader can see: at least one
        abandoned-then-retried cycle BEYOND the first, and the lock message names
        the same number the route enforces."""
        assert CAP >= 2, "a cap of one bricks the legitimate single retry"
        assert str(CAP) in LOCK_DETAIL, "the lock message does not name the cap it enforces"
