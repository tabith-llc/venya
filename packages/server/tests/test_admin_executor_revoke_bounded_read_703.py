# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#703 — the admin executor-revoke arm answers the bounded refusal, per path.

The defect: the admin executor-revoke and executor-remove paths read
``ExecutorCertRevocation`` OUTSIDE the bounded seam, so a held ``ACCESS EXCLUSIVE``
parked the read — and with it the single-worker core loop — instead of raising
``RevocationReadUnavailable`` inside its deadline. The reads now run under
``revocation_read.bounded_read`` (the serial arm and the shared
``_revoke_record_serial`` helper), the two routes label their scope with ``for_site``
using the vocabulary names the closed set already carries, and the app-level handler
app.py registers answers the refusal with the shipped stale-class 503 sentence.

These cells are the availability proof, one per path, each PAIRED with its positive:

| path | negative (PG double, lock timeout) | positive (real SQLite) |
|---|---|---|
| serial-form revoke | 503 + the ONE sentence, counted, no row written | 200, row written |
| identity-form revoke | 503 + the ONE sentence, counted, identity NOT revoked | 200, identity revoked, row written |
| executor removal | 503 + the ONE sentence, counted, row NOT removed | 200, row removed |

The negative half drives the seam with the #603 session double (a bind reporting the
``postgresql`` dialect, so the deadline is ACTIVE and the refusal is the shipped
seam's own classification of a real 55P03 fault, not a stub of it) — the house pattern
of ``test_revocation_read_bound_603.py`` and ``test_admin_revocation_read_bound_658.py``.
The double fails ONLY the revocation-population read; every other query answers with
seeded rows, so a refusal can only come from a read that sits inside the seam — an
unbonded read would answer the fault unlabeled (a 500), which is exactly the pre-fix
face these cells redden.

The handler the app answers through is registered HERE in the shape app.py registers
it (a JSONResponse 503 carrying the ONE imported sentence), and a structural pin below
proves app.py carries the registration — the test's copy cannot drift from the shipped
one without reddening.
"""

from types import SimpleNamespace
from unittest.mock import MagicMock

from core.iam.models import Executor, ExecutorCertRevocation
from fastapi.responses import JSONResponse
from server.dependencies import get_backend
from server.revocation_read import REVOCATION_UNAVAILABLE_DETAIL, RevocationReadUnavailable
from starlette.testclient import TestClient

try:
    from .test_executor_revocation_identity import (
        _seed_cert,
        _seed_executor,
        env,
    )
    from .test_revocation_read_bound_603 import _FakePGSession, _lock_timeout_fault
except ImportError:  # pytest rootdir/tests-path import mode
    from test_executor_revocation_identity import (
        _seed_cert,
        _seed_executor,
        env,  # noqa: F401
    )
    from test_revocation_read_bound_603 import (
        _FakePGSession,
        _lock_timeout_fault,
    )

A = "exec-a"
S = "0000000000001000"  # A's credential serial
REVOKE_URL = f"/api/v1/admin/executors/{A}/revoke"
REMOVE_URL = f"/api/v1/admin/executors/{A}"

#: The route module and the app module, for the structural pins.
from pathlib import Path

_SERVER_SRC = Path(__file__).resolve().parents[1] / "src" / "server"
ADMIN_FILE = _SERVER_SRC / "routes" / "admin.py"
APP_FILE = _SERVER_SRC / "app.py"


class _RevokeArmPGSession(_FakePGSession):
    """The #603 PG double with ONE fault narrowed to the revocation population.

    ``fail_read`` in the base double fails EVERY query; these paths read ``ExecutorCert``
    and ``Executor`` BEFORE the population (the #685 pairing gate, the removal guards),
    so a double that fails everything would answer an unlabeled fault from a read that
    was never in the seam. Here only ``ExecutorCertRevocation`` raises the lock fault —
    every other query answers with the programmed row — so the ONLY way these cells can
    answer the labeled refusal is a revocation read inside the bounded seam.
    """

    def __init__(self, *, rows_by_name=None) -> None:
        super().__init__(rows_by_name=rows_by_name)
        self.revocation_read_attempts = 0

    def query(self, *a, **kw):
        name = getattr(a[0], "__name__", "") if a else ""
        if name == "ExecutorCertRevocation":
            self.revocation_read_attempts += 1
            raise _lock_timeout_fault()
        q = MagicMock(name="query")
        q.filter.return_value.first.return_value = self._rows_by_name.get(name)
        # The removal route chains .filter(...).count() — the count lives on the FILTER's mock.
        q.filter.return_value.count.return_value = 0
        q.count.return_value = 0
        return q

    def rollback(self) -> None:  # get_db's except path owns this
        self.events.append("rollback")

    def close(self) -> None:  # get_db's finally path owns this
        self.events.append("close")


class _DoubleBackend:
    """A backend whose every session is one pre-programmed double."""

    def __init__(self, session) -> None:
        self._session = session

    def get_session(self):
        return self._session


def _refusal_app(client: TestClient, session) -> TestClient:
    """Wire the double in behind the shipped dependency chain and register the handler
    app.py registers — same class, same 503, same ONE imported sentence."""

    async def _handler(_request, _exc) -> JSONResponse:
        return JSONResponse(status_code=503, content={"detail": REVOCATION_UNAVAILABLE_DETAIL})

    app = client.app
    app.dependency_overrides[get_backend] = lambda: _DoubleBackend(session)
    app.add_exception_handler(RevocationReadUnavailable, _handler)
    return client


def _revocation_rows(SessionLocal):
    with SessionLocal() as s:
        return s.query(ExecutorCertRevocation).all()


def _counter(site: str) -> float:
    from server import metrics

    return metrics.REVOCATION_READ_REFUSALS_TOTAL.labels(site=site)._value.get()


class TestSerialFormRevokeRefuses:
    def test_lock_timeout_answers_the_labeled_refusal_and_writes_no_row(self, env):
        client, SessionLocal = env
        session = _RevokeArmPGSession()
        _refusal_app(client, session)
        before = _counter("admin/executor-revoke")

        resp = client.post(REVOKE_URL, json={"serial": S})

        assert resp.status_code == 503, resp.text
        assert resp.json()["detail"] == REVOCATION_UNAVAILABLE_DETAIL, resp.json()
        assert _counter("admin/executor-revoke") == before + 1, "the refusal never reached the counter"
        assert session.revocation_read_attempts == 1, "the read the seam enclosed never ran"
        # Not a silent success: no revocation row exists, and the response does not claim one.
        assert _revocation_rows(SessionLocal) == []
        assert resp.json().get("revoked") is not True

    def test_positive_the_normal_serial_revoke_still_works(self, env):
        """The paired positive: with the seam inert on the SQLite bind, the route answers
        exactly as it shipped — 200, the row written, the identity untouched."""
        client, SessionLocal = env
        _seed_executor(SessionLocal, A)
        _seed_cert(SessionLocal, A, S)

        resp = client.post(REVOKE_URL, json={"serial": S})

        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["revoked"] is True and body["serial_number"] == S, body
        rows = _revocation_rows(SessionLocal)
        assert len(rows) == 1 and rows[0].serial_number == S


class TestIdentityFormRevokeRefuses:
    def test_lock_timeout_answers_the_labeled_refusal_and_revokes_nothing(self, env):
        client, SessionLocal = env
        _seed_executor(SessionLocal, A)
        _seed_cert(SessionLocal, A, S)  # the route reads the cert before the population
        session = _RevokeArmPGSession(
            rows_by_name={
                "ExecutorCert": SimpleNamespace(serial_number=S, executor_id=A, not_after=None),
                "Executor": SimpleNamespace(revoked_at=None),
            }
        )
        _refusal_app(client, session)
        before = _counter("admin/executor-revoke")

        resp = client.post(REVOKE_URL)  # no body -> identity form

        assert resp.status_code == 503, resp.text
        assert resp.json()["detail"] == REVOCATION_UNAVAILABLE_DETAIL, resp.json()
        assert _counter("admin/executor-revoke") == before + 1, "the for_site label never reached the counter"
        # Not a silent success: the identity is NOT flagged revoked and no row exists.
        with SessionLocal() as s:
            row = s.query(Executor).filter_by(id=A).one_or_none()
            assert row is not None and row.revoked_at is None, "the refusal left a terminal revocation behind"
        assert _revocation_rows(SessionLocal) == []

    def test_positive_the_normal_identity_revoke_still_works(self, env):
        client, SessionLocal = env
        _seed_executor(SessionLocal, A)
        _seed_cert(SessionLocal, A, S)

        resp = client.post(REVOKE_URL)

        assert resp.status_code == 200, resp.text
        assert resp.json()["revoked"] is True, resp.json()
        with SessionLocal() as s:
            row = s.query(Executor).filter_by(id=A).one_or_none()
            assert row is not None and row.revoked_at is not None, "the identity was not flagged"
        assert len(_revocation_rows(SessionLocal)) == 1


class TestExecutorRemovalRefuses:
    def test_lock_timeout_answers_the_labeled_refusal_and_removes_nothing(self, env):
        client, SessionLocal = env
        _seed_executor(SessionLocal, A)
        _seed_cert(SessionLocal, A, S)
        session = _RevokeArmPGSession(
            rows_by_name={
                "Executor": SimpleNamespace(revoked_at=None),
                "ExecutorCert": SimpleNamespace(serial_number=S, executor_id=A, not_after=None),
            }
        )
        _refusal_app(client, session)
        before = _counter("admin/remove-executor")

        resp = client.delete(REMOVE_URL)

        assert resp.status_code == 503, resp.text
        assert resp.json()["detail"] == REVOCATION_UNAVAILABLE_DETAIL, resp.json()
        assert _counter("admin/remove-executor") == before + 1, "the removal label never reached the counter"
        # Not a silent success: the row stands, its certs stand, no revocation row exists.
        with SessionLocal() as s:
            assert s.query(Executor).filter_by(id=A).one_or_none() is not None, "the row was removed anyway"
        assert _revocation_rows(SessionLocal) == []

    def test_positive_the_normal_removal_still_works(self, env):
        client, SessionLocal = env
        _seed_executor(SessionLocal, A)
        _seed_cert(SessionLocal, A, S)

        resp = client.delete(REMOVE_URL)

        assert resp.status_code == 200, resp.text
        assert resp.json()["removed"] is True, resp.json()
        with SessionLocal() as s:
            assert s.query(Executor).filter_by(id=A).one_or_none() is None, "the row was not removed"
        assert len(_revocation_rows(SessionLocal)) == 1  # remove-implies-revoke still lands


class TestTheShippedShapeTheseCellsLeanOn:
    """Structural pins: the cells above register the handler app.py registers, and the
    route file must carry the seam calls. Both are read from the tracked text, the #658
    house pattern, because a behavior cell cannot tell a shipped handler from a test's copy."""

    def test_app_py_registers_the_refusal_handler(self):
        text = APP_FILE.read_text(encoding="utf-8")
        assert "add_exception_handler(_ReadUnavailable" in text, (
            "app.py no longer registers the RevocationReadUnavailable handler — the admin arm's "
            "labeled refusal now depends on a handler only the test app carries"
        )
        assert "REVOCATION_UNAVAILABLE_DETAIL" in text, "the handler no longer answers the ONE shared sentence"

    def test_admin_py_carries_the_seam_calls_under_their_labels(self):
        text = ADMIN_FILE.read_text(encoding="utf-8")
        assert (
            "bounded_read(db, site=ADMIN_EXECUTOR_REVOKE_SITE)" in text
        ), "the serial arm's idempotency read no longer runs through the shipped seam"
        assert "for_site(ADMIN_REMOVE_EXECUTOR_SITE)" in text, "the removal path no longer labels its scope"
        assert "for_site(ADMIN_EXECUTOR_REVOKE_SITE)" in text, "the identity arm no longer labels its scope"
        # The vocabulary names are the closed set's, not new strings invented here.
        assert 'ADMIN_EXECUTOR_REVOKE_SITE = "admin/executor-revoke"' in text
        assert 'ADMIN_REMOVE_EXECUTOR_SITE = "admin/remove-executor"' in text
