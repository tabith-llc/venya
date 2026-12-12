# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#919 E-C — the relay doors key the published revocation population once per
population object, not once per connection.

The finding: ``peer_revocation_refusal`` and ``peer_executor_revocation_refusal``
rebuilt ``{serial_match_key(s) for s in revoked}`` on every refused-or-admitted
connection check, while the populations change only on an answered revocation poll
(the write sites in ``daemon.py`` replace the whole frozenset). The fix memoises the
keyed set on the state object beside the population object it was keyed from: an
identity check can never meet a recycled id, a new population object rebuilds, and a
racing double rebuild is the same pure value — never a different verdict.

The paired negative is ``test_second_batch_does_not_rebuild_the_key_set``: RED without
the memo (the rebuild ran per connection), GREEN with it. The verdict cells re-pin the
shapes #597/#586 already pin — a registry-spelling population meeting a cert spelling,
a live serial admitted, a replaced population answering for itself — through the
memoised path, because a memo that changes a verdict is worse than the work it saves.
"""

from types import SimpleNamespace
from typing import Any
from unittest import mock

from core.utils import cert_serial as cs

from executor.relay_listener import (
    REFUSE_PEER_EXECUTOR_REVOKED,
    REFUSE_PEER_REVOKED,
    peer_executor_revocation_refusal,
    peer_revocation_refusal,
)

# Certificate serials are public identifiers — chosen low-entropy and obviously fake,
# per the note beside the #597 cells, so the detect-secrets hook stays quiet.
POPULATION = frozenset(
    {
        "000000000000ABCD",
        "000000000000BEEF",
        "000000000000DEAD",
        "000000000000BEE7",
        "000000000000CAFE",
    }
)


def _live_spelling(i: int) -> str:
    """A distinct, not-in-the-population serial in the cert's own spelling."""
    return f"000000000000{i:04X}LIVE"


class TestTheFixIsTheFix:
    """The paired negative: what is RED without the memo and GREEN with it."""

    def test_second_batch_does_not_rebuild_the_key_set(self) -> None:
        state = SimpleNamespace(revoked_relay_serials=POPULATION)
        calls: list[Any] = []
        orig = cs.serial_match_key

        def counting(value):
            calls.append(value)
            return orig(value)

        with mock.patch.object(cs, "serial_match_key", counting):
            for i in range(10):
                peer_revocation_refusal(state, _live_spelling(i))
            first = len(calls)
            for i in range(10):
                peer_revocation_refusal(state, _live_spelling(i))
            second = len(calls) - first
        # The first batch pays the one rebuild: 5 population keys + 10 peer keys.
        assert first == 5 + 10
        # The second batch keys the SAME population object once per call — no rebuild.
        assert second == 10, "the key set was rebuilt per connection (#919 E-C)"

    def test_executor_door_memoises_the_same_way(self) -> None:
        state = SimpleNamespace(revoked_executor_serials=POPULATION)
        calls: list[Any] = []
        orig = cs.serial_match_key

        def counting(value):
            calls.append(value)
            return orig(value)

        with mock.patch.object(cs, "serial_match_key", counting):
            for i in range(6):
                peer_executor_revocation_refusal(state, _live_spelling(i))
            first = len(calls)
            for i in range(6):
                peer_executor_revocation_refusal(state, _live_spelling(i))
            second = len(calls) - first
        assert first == 5 + 6
        assert second == 6, "the executor door rebuilt the key set per connection (#919 E-C)"


class TestTheMemoNeverChangesAVerdict:
    """The #597/#586 shapes, re-pinned through the memoised path."""

    def test_registry_spelling_population_refuses_cert_spelling(self) -> None:
        state = SimpleNamespace(revoked_relay_serials=frozenset({"000000000000abcd"}))
        assert peer_revocation_refusal(state, "ABCD") == REFUSE_PEER_REVOKED
        # Same state object, same population: the memo answers the second call.
        assert peer_revocation_refusal(state, "000000000000abcd") == REFUSE_PEER_REVOKED
        # A live serial is still admitted through the same memo.
        assert peer_revocation_refusal(state, "0000000000009999") is None

    def test_a_new_population_object_is_keyed_fresh(self) -> None:
        """The staleness fence: a replaced population answers for ITSELF, never for
        the object the memo was built from."""
        state = SimpleNamespace(revoked_relay_serials=frozenset({"000000000000abcd"}))
        assert peer_revocation_refusal(state, "ABCD") == REFUSE_PEER_REVOKED
        state.revoked_relay_serials = frozenset({"0000000000009999"})
        assert peer_revocation_refusal(state, "ABCD") is None
        assert peer_revocation_refusal(state, "0000000000009999") == REFUSE_PEER_REVOKED

    def test_executor_door_verdicts_survive_the_memo(self) -> None:
        state = SimpleNamespace(revoked_executor_serials=frozenset({"000000000000abcd"}))
        assert peer_executor_revocation_refusal(state, "ABCD") == REFUSE_PEER_EXECUTOR_REVOKED
        state.revoked_executor_serials = frozenset({"0000000000009999"})
        assert peer_executor_revocation_refusal(state, "ABCD") is None

    def test_empty_population_still_admits(self) -> None:
        state = SimpleNamespace(revoked_relay_serials=frozenset())
        assert peer_revocation_refusal(state, "ABCD") is None
