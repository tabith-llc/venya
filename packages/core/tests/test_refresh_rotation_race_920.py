# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#920 H6 — the token-refresh rotation race: the claim, not read-then-write.

Two concurrent refreshes carrying the SAME old token both read the row; the
house shape (atomic UPDATE … WHERE the old token's hash, rowcount check —
elevation_tokens.used / enrollment_tokens.state) makes exactly one of them
the claimant. The loser sees rowcount 0, mints NOTHING, and its client's
next 401 leads to re-auth — the stolen-token detection the ruled refresh
design relies on stays reliable exactly where it matters.

The race cell is the paired negative: it reddens if the claim reverts to
read-then-write, because the reverted shape mints on BOTH refreshes — the
second one's token is the one this cell asserts was never minted.
"""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import MagicMock

from core.iam.session_manager import SessionConfig, SessionManager
from core.iam.token_hash import hash_token


def _row(token: str = "tok-old") -> SimpleNamespace:
    return SimpleNamespace(
        id=1,
        user_id="u1",
        user=SimpleNamespace(user_id="u1", status="active"),
        created_at=datetime.now(UTC) - timedelta(minutes=5),
        expires_at=datetime.now(UTC) + timedelta(minutes=10),
        token_hash=hash_token(token),
        access_token_jti="jti-old",
        access_token_expires_at=None,
    )


def _race_mgr(row: SimpleNamespace, claim_rowcounts: list[int]) -> SessionManager:
    """SessionManager whose claim UPDATE answers the rowcounts given.

    The rowcount sequence models the atomic UPDATE … WHERE old-hash at the
    database: the FIRST claimant matches (rowcount 1) and the row's stored
    hash becomes the winner's; a LATER claimant's WHERE no longer matches
    (rowcount 0) — the winner's write is what makes the loser's claim empty.
    The first() stream models the stale read the race lives on: the loser's
    lookup still sees the pre-rotation row, exactly as two concurrent
    transactions see it before either flushes.
    """
    db = MagicMock()
    db.query.return_value.filter.return_value.first.side_effect = [row, row, row]

    def _update(values, synchronize_session=None):
        n = claim_rowcounts.pop(0)
        if n == 1:
            row.token_hash = values["token_hash"]
            row.access_token_jti = values["access_token_jti"]
        return n

    db.query.return_value.filter.return_value.update.side_effect = _update
    return SessionManager(db, SessionConfig())


def test_two_concurrent_refreshes_same_old_token_exactly_one_mints():
    """THE race cell: winner mints, loser gets None and mints nothing, and the
    live token is the winner's. Reddens under a read-then-write revert: the
    reverted shape mints on both refreshes, so `loser is None` goes red (and
    the loser's overwrite of jti/hash goes red with it)."""
    row = _row()
    mgr = _race_mgr(row, [1, 0])

    winner = mgr.refresh_token("tok-old")  # claims: rowcount 1
    loser = mgr.refresh_token("tok-old")  # stale read, then: rowcount 0

    assert winner is not None, "the first claimant must rotate"
    assert loser is None, "the loser saw rowcount 0 and must mint NOTHING"
    # The live token is the winner's — the loser's overwrite never happened.
    assert row.token_hash == hash_token(winner.token)
    assert row.access_token_jti == winner.jti


def test_the_loser_leaves_no_second_rotation_behind():
    """The loser's absence is total: no new jti, no new expiry — the row holds
    exactly the winner's rotation. Under a revert, the second refresh's
    attribute assignments would move both."""
    row = _row()
    mgr = _race_mgr(row, [1, 0])

    winner = mgr.refresh_token("tok-old")
    assert winner is not None
    jti_after_winner = row.access_token_jti
    hash_after_winner = row.token_hash

    loser = mgr.refresh_token("tok-old")
    assert loser is None
    assert row.access_token_jti == jti_after_winner
    assert row.token_hash == hash_after_winner


def test_a_late_refresh_with_the_old_token_never_claims():
    """After the rotation is live, a refresh presenting the OLD token misses
    at the lookup and never reaches the claim — the detection path the ruled
    design names. (Paired with the winner cell: the loser here is refused by
    the lookup, not by the rowcount.)"""
    row = _row()
    rowcounts = [0]
    late_mgr = _race_mgr(row, rowcounts)
    db = late_mgr.db
    # The post-rotation lookup: the old token's hash no longer matches.
    db.query.return_value.filter.return_value.first.side_effect = [None]

    assert late_mgr.refresh_token("tok-old") is None
    # Refused at the lookup: the claim UPDATE was never reached — the
    # rowcount stream the closure answers from is untouched.
    assert rowcounts == [0]