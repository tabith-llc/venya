# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#670 — the model's supersede-count column and migration 044 are the SAME column.

The count the init cap reads (``User.pending_supersede_count``) lives in two
places that can drift apart independently — the ORM and the shipped DDL — and a
column that exists only in the ORM is the drift class the 042 cell was filed
for. This cell compares the two halves:

1. the model declares the column NOT NULL with a zero default on BOTH the Python
   side and ``server_default`` (a raw INSERT that does not name the column stays
   legal on either dialect);
2. migration 044 adds exactly that column — same name, same nullability, same
   server default — and the chain head is 044 off 043, so the column ships.

The behavioral halves (the cap trips, completions never count, the lock names its
path) are decided in ``packages/server/tests/test_init_supersede_cap_670.py``.
"""

import importlib.util
from pathlib import Path

from core.iam.models import User

_CORE_DIR = Path(__file__).resolve().parents[1]
_MIGRATION_PATH = _CORE_DIR / "alembic" / "versions" / "044_init_supersede_count_670.py"
_VERSIONS_DIR = _CORE_DIR / "alembic" / "versions"


def _load(name: str, path: Path):
    import sys

    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class TestModelAndMigrationAgree:
    def test_the_model_column_is_not_null_with_a_zero_default(self):
        col = User.__table__.columns["pending_supersede_count"]
        assert col.nullable is False, "the count column must be NOT NULL — a NULL slot count is an unbounded slot"
        assert col.default is not None and col.default.arg == 0
        assert str(col.server_default.arg).strip('"') == "0", (
            "server_default missing or non-zero: a raw INSERT that does not name the column "
            "would die or start the count at the wrong number on one dialect"
        )

    def test_migration_044_adds_exactly_that_column(self):
        mig = _load("mig044_670", _MIGRATION_PATH)
        assert mig.revision == "044"
        assert mig.down_revision == "043", "the chain head moved without this file knowing"
        # The upgrade's add_column call, read from the module source rather than by
        # running op against a live DB (the house pattern for a static agreement cell).
        src = _MIGRATION_PATH.read_text(encoding="utf-8")
        assert '"pending_supersede_count"' in src or "'pending_supersede_count'" in src
        assert "sa.Integer()" in src
        assert "nullable=False" in src
        assert 'server_default="0"' in src or "server_default='0'" in src

    def test_the_chain_head_is_the_new_migration(self):
        """No second head: 044 exists, is named by no OTHER revision's down_revision
        besides being the terminal one, and nothing dangles off a revision the
        versions directory does not carry."""
        revisions = set()
        downs = set()
        for path in _VERSIONS_DIR.glob("*.py"):
            if path.name == "__init__.py":
                continue
            mod = _load(f"ver_{path.stem}", path)
            revisions.add(mod.revision)
            if mod.down_revision:
                downs.add(mod.down_revision)
        heads = revisions - downs
        # head identifier is the acknowledgement that a migration landed; 047 is PB-367
        # agent-renew's superseded rotation column on agent_credentials, and 048 is #920 H3's
        # bearer-token hashing (the head this leg advances).
        assert heads == {"048"}, f"the chain has unexpected heads: {sorted(heads)}"
        assert downs <= revisions, f"dangling down_revisions: {sorted(downs - revisions)}"
