"""#921 E2 paired negatives — the heartbeat's default-policy read is cached.

RED without the cache: every heartbeat/register re-queried and re-parsed the
'default' CommandPolicy row (routes/executors.py::_default_command_policy_payload).
GREEN with it: one query per TTL window, invalidated on the admin write path.

The cache is process-scoped; a cell that mutates the row WITHOUT going through
``admin_set_command_policy`` resets it explicitly — the production write path
invalidates for itself (routes/admin.py, #921 E2 hook).
"""

from unittest.mock import MagicMock

import pytest

from server.routes import executors as executors_routes
from server.routes.executors import _default_command_policy_payload, invalidate_default_command_policy_cache


@pytest.fixture(autouse=True)
def _clear_policy_cache():
    invalidate_default_command_policy_cache()
    yield
    invalidate_default_command_policy_cache()


class _Row:
    preset = "strict"
    allowed_commands = '["/usr/bin/ssh"]'
    dangerous_patterns = None
    updated_at = None


def _db_with_row(row):
    db = MagicMock()
    db.query.return_value.filter.return_value.first.return_value = row
    return db


def test_second_call_serves_from_cache_without_a_query():
    """THE paired negative: RED without the cache (2 queries), GREEN with it (1)."""
    db = _db_with_row(_Row())
    first = _default_command_policy_payload(db)
    second = _default_command_policy_payload(db)
    assert first is not None
    assert first.preset == "strict"
    assert second == first
    assert db.query.call_count == 1, "the second call within the TTL must not re-query"


def test_unset_row_is_cached_as_none_too():
    db = _db_with_row(None)
    assert _default_command_policy_payload(db) is None
    assert _default_command_policy_payload(db) is None
    assert db.query.call_count == 1


def test_cache_expires_after_the_ttl():
    """The TTL is the backstop for a writer outside this process."""
    db = _db_with_row(_Row())
    first = _default_command_policy_payload(db)
    # Age the entry past the TTL without waiting for it.
    executors_routes._policy_cache = (executors_routes.time.monotonic() - executors_routes._POLICY_CACHE_TTL_SECONDS - 1.0, first)
    second = _default_command_policy_payload(db)
    assert db.query.call_count == 2, "an expired entry must re-query"
    assert second == first


def test_admin_write_invalidates_the_cache():
    """The propagation mechanism, not the TTL: an invalidation forces a re-query."""
    db = _db_with_row(_Row())
    _default_command_policy_payload(db)
    invalidate_default_command_policy_cache()
    _default_command_policy_payload(db)
    assert db.query.call_count == 2


def test_corrupt_row_cached_as_none_and_never_poisons():
    """Fail-soft is unchanged by the cache: corrupt -> None, and the None is cached."""
    row = MagicMock()
    row.allowed_commands = "NOT-JSON"
    row.dangerous_patterns = None
    row.preset = "strict"
    row.updated_at = None
    db = _db_with_row(row)
    assert _default_command_policy_payload(db) is None
    assert _default_command_policy_payload(db) is None
    assert db.query.call_count == 1