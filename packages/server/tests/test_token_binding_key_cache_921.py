# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Tests for the binding-key cache (#921 E4) in ``server/utils/token_binding.py``.

The derived key is a pure function of the server secret, which is fixed for the
process, so it was worth caching — and a cache on a secret path is worth more
tests than the change itself, because the failure mode is silent: a cache that
answers the wrong secret still produces a well-formed hash, and verification
then refuses a legitimate token or, worse, accepts one bound to another entity.

Three properties are held here, each with the cell that would go red without
it:

1. the expensive operation happens once per secret (red at the base, which
   derived on every call);
2. a different secret is never served the cached key, including when the
   secrets interleave (red under a cache that ignores its key);
3. the cached key produces the same hash an independent recomputation produces,
   so caching changed no answer.

The module-level cache is process state, so every cell starts and ends from a
clean one rather than inheriting whatever the last cell left.
"""

import hashlib
import hmac

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from server.utils import token_binding

PEPPER = "pepper-under-test-one"
OTHER_PEPPER = "pepper-under-test-two"


@pytest.fixture(autouse=True)
def clean_cache():
    """Start and end every cell from a cold cache — the cache is process state.

    Tolerant of a module with no cache at all, and that tolerance is the point:
    run against the base, the paired negative must be RED because it measured
    twenty-five derivations, not because a fixture reached for an attribute that
    does not exist yet. A cell that reddens on an AttributeError proves nothing
    about the change it guards.
    """
    if hasattr(token_binding, "_BINDING_KEY"):
        token_binding._BINDING_KEY = None
    yield
    if hasattr(token_binding, "_BINDING_KEY"):
        token_binding._BINDING_KEY = None


@pytest.fixture
def derive_counter(monkeypatch):
    """Count HKDF constructions — the work the cache exists to avoid.

    The counter wraps the real class rather than stubbing it, so a cell that
    counts is also a cell that computes: it cannot pass by never deriving.
    """
    real = token_binding.HKDF
    calls: list[int] = []

    def counting(*args, **kwargs):
        calls.append(1)
        return real(*args, **kwargs)

    monkeypatch.setattr(token_binding, "HKDF", counting)
    return calls


class TestTheKeyIsDerivedOnce:
    def test_twenty_five_calls_for_one_secret_derive_once(self, derive_counter):
        """The paired negative: RED at the base, which derived on every call."""
        for _ in range(25):
            token_binding.compute_binding_hash("executor-1", "token-value", PEPPER)

        assert len(derive_counter) == 1, f"expected one HKDF run for one secret, measured {len(derive_counter)}"

    def test_the_key_itself_is_stable_across_calls(self, derive_counter):
        """One derivation, and every call is handed the same key object's value."""
        first = token_binding.derive_binding_key(PEPPER)
        for _ in range(5):
            assert token_binding.derive_binding_key(PEPPER) == first

        assert len(derive_counter) == 1
        assert len(first) == 32


class TestTheCacheIsKeyedOnTheSecret:
    def test_a_different_secret_is_never_served_the_cached_key(self):
        bound = token_binding.compute_binding_hash("user-1", "token", PEPPER)
        other = token_binding.compute_binding_hash("user-1", "token", OTHER_PEPPER)

        assert bound != other, "two secrets produced one hash — the cache ignored its key"

    def test_interleaved_secrets_never_cross_serve(self):
        """The shape a single-entry cache must survive: the two secrets alternating."""
        a = [token_binding.compute_binding_hash("user-1", "token", PEPPER) for _ in range(3)]
        b = [token_binding.compute_binding_hash("user-1", "token", OTHER_PEPPER) for _ in range(3)]
        a_again = [token_binding.compute_binding_hash("user-1", "token", PEPPER) for _ in range(3)]

        assert len(set(a)) == 1 and len(set(b)) == 1
        assert set(a).isdisjoint(set(b))
        assert a == a_again, "the first secret changed answer after the second one ran"

    def test_a_secret_that_changes_mid_process_is_a_miss_not_a_stale_hit(self):
        """Rotation is the dangerous case: the new secret must derive, not inherit."""
        before = token_binding.compute_binding_hash("user-1", "token", PEPPER)
        if hasattr(token_binding, "_BINDING_KEY"):
            token_binding._BINDING_KEY = None  # a process that never saw the new secret
        rotated = PEPPER + "-rotated"
        after = token_binding.compute_binding_hash("user-1", "token", rotated)

        assert before != after


class TestCachingChangedNoAnswer:
    def test_the_cached_hash_equals_an_independent_recomputation(self):
        """The parameters are restated here, not imported, so a wrong info
        string, length or algorithm reddens this cell rather than the cache's."""
        got = token_binding.compute_binding_hash("executor-9", "token-value", PEPPER)

        kdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"venya-enrollment-token-binding-v1",
        )
        key = kdf.derive(PEPPER.encode())
        want = hmac.new(key, b"executor-9:token-value", hashlib.sha256).hexdigest()

        assert got == want

    def test_a_token_bound_under_one_secret_does_not_verify_under_another(self):
        """The trust boundary, and the negative that catches a key-blind cache:
        verification under the wrong pepper must refuse, not accept."""
        bound = token_binding.compute_binding_hash("executor-9", "token-value", PEPPER)

        assert token_binding.verify_binding_hash("executor-9", "token-value", PEPPER, bound) is True
        assert token_binding.verify_binding_hash("executor-9", "token-value", OTHER_PEPPER, bound) is False

    def test_a_legacy_token_and_a_tampered_entity_still_refuse(self):
        bound = token_binding.compute_binding_hash("executor-9", "token-value", PEPPER)

        assert token_binding.verify_binding_hash("executor-9", "token-value", PEPPER, None) is False
        assert token_binding.verify_binding_hash("executor-9", "token-value", PEPPER, "") is False
        assert token_binding.verify_binding_hash("executor-10", "token-value", PEPPER, bound) is False


def _derive_independently(secret: str) -> bytes:
    """The key HKDF produces for a secret, parameters restated here rather than
    imported — so the replacement key a probe installs is not itself cache-produced."""
    kdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"venya-enrollment-token-binding-v1",
    )
    return kdf.derive(secret.encode())


class _TornReadProbe:
    """Stands in for the cached tuple, and replaces the module global mid-read.

    It exists to open the window the review named. In a shipped process there is one
    secret, so a second tuple is never written and no thread can straddle the check
    and the return; this cell therefore proves the property the cure establishes — a
    read observes ONE tuple whole — and does not claim the shipped call graph can
    produce the interleaving. The substitution stands in for a concurrent writer.
    """

    def __init__(self, fingerprint, key, replacement):
        self._fingerprint = fingerprint
        self._key = key
        self._replacement = replacement
        self.swapped = False

    def __getitem__(self, index):
        if index == 0:
            value = self._fingerprint
        elif index == 1:
            value = self._key
        else:
            raise IndexError(index)
        if index == 0 and not self.swapped:
            # The replacement lands here: after the fingerprint check has read this
            # tuple, before the key return loads the global again.
            self.swapped = True
            token_binding._BINDING_KEY = self._replacement
        return value


class TestTheReadObservesOneTuple:
    """#921 leg 5313 — the read side of the cache bound to a local before the check.

    RED without the binding: the fingerprint check passes against one tuple and the
    key return loads the global again, so the caller is handed another secret's key.
    GREEN with it: the local holds one tuple whole, old or new.
    """

    def test_a_replacement_between_the_check_and_the_return_cannot_tear_the_read(self):
        wanted = token_binding.derive_binding_key(PEPPER)  # primes the cache
        entry = token_binding._BINDING_KEY
        other_key = _derive_independently(OTHER_PEPPER)  # what a concurrent caller stores
        token_binding._BINDING_KEY = _TornReadProbe(
            entry[0],
            entry[1],
            (hashlib.sha256(OTHER_PEPPER.encode()).digest(), other_key),
        )

        got = token_binding.derive_binding_key(PEPPER)

        assert got == wanted, (
            "the read tore: the check passed against one tuple and the key came from "
            f"another (got {got.hex()[:12]}, wanted {wanted.hex()[:12]})"
        )
        assert got != other_key

    def test_the_probe_actually_swapped_so_the_cell_is_not_vacuous(self):
        """The control that keeps the cell above honest: if the probe never fired, a
        green read would prove nothing. A cell that cannot fail is not a negative."""
        wanted = token_binding.derive_binding_key(PEPPER)
        entry = token_binding._BINDING_KEY
        probe = _TornReadProbe(
            entry[0],
            entry[1],
            (hashlib.sha256(OTHER_PEPPER.encode()).digest(), _derive_independently(OTHER_PEPPER)),
        )
        token_binding._BINDING_KEY = probe

        token_binding.derive_binding_key(PEPPER)

        assert probe.swapped is True, "the probe never fired — the cell above proved nothing"
        assert wanted == token_binding.derive_binding_key(PEPPER)
