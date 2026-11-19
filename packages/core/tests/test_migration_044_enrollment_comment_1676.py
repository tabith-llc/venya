# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#787 (`R-3027`) — the four enrollment-token column comments, model and DDL, in one string.

A `Column(comment=)` is shipped DDL on PostgreSQL, so the text that replaced the "nullify after 90
days" promise exists twice: `models.py` is what a reader sees, migration 044 is what a customer's
schema holds. The interlock is the house remedy for exactly that pair — see
`test_migration_042_relay_cn_comment_689.py` for the precedent and its reason.
"""

import importlib.util
from pathlib import Path

from core.iam.models import ExecutorEnrollmentToken

_CORE_DIR = Path(__file__).resolve().parents[1]
_MIGRATION_PATH = _CORE_DIR / "alembic" / "versions" / "044_scrub_enrollment_retention_comments.py"


def _load_migration():
    spec = importlib.util.spec_from_file_location("m044_enrollment_comment", _MIGRATION_PATH)
    module = importlib.util.module_from_spec(spec)
    import sys

    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_every_commented_column_is_checked():
    """The cell list is the model's, not the test's: a column renamed away from 044 reddens here."""
    migration = _load_migration()
    table = ExecutorEnrollmentToken.__table__
    names = set(table.columns.keys())
    assert set(migration.COLUMNS) <= names, sorted(set(migration.COLUMNS) - names)
    assert migration.PRIOR_COMMENTS.keys() == migration.COLUMNS.keys()


def test_migration_044_comments_match_the_model_columns():
    migration = _load_migration()
    table = ExecutorEnrollmentToken.__table__
    drift = {
        name: (table.columns[name].comment, declared)
        for name, (_, _, declared) in migration.COLUMNS.items()
        if table.columns[name].comment != declared
    }
    assert not drift, f"models.py and 044 declare different comments {drift}"


def test_no_comment_promises_a_nullification_the_product_never_runs():
    """Paired negative for the half that changed: the old sentence must not come back in either copy."""
    migration = _load_migration()
    model = {name: col.comment for name, col in ExecutorEnrollmentToken.__table__.columns.items()}
    ddl = {name: declared for name, (_, _, declared) in migration.COLUMNS.items()}
    offenders = []
    for label, texts in (("model", model), ("migration", ddl)):
        for name, text in texts.items():
            if text and "nullify" in text.lower():
                offenders.append(f"{label}:{name}")
    assert not offenders, f"a 90-day nullification promise is back in the shipped DDL: {sorted(offenders)}"
    assert not offenders, f"a 90-day nullification promise is back in the shipped DDL: {offenders}"


def test_migration_044_chains_onto_043():
    migration = _load_migration()
    assert migration.revision == "044"
    assert migration.down_revision == "043", "044 must chain onto the revocation-epoch head"
