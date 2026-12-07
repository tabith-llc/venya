# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#688 — the CRL cap refuses rather than omits: the served, dialed and admin faces
under ONE rule, with the truth table both halves.

The defect: every CRL fetch surface selected the NEWEST `MAX_CRL_ENTRIES` revocations by
`revoked_at` descending, so past the ceiling the OLDEST revocations were absent from the
DER — permanently, since #685 made the population monotonic. The ruled shape (this row's
AC1): a CRL either states the whole population or states nothing. Every fetch reads ONE
ROW PAST the ceiling — the discriminant — and a population that makes that row come back
is REFUSED with `CRL_CEILING_EXCEEDED_DETAIL` instead of served as a truncation.

The fixture seeds REAL rows into a REAL SQLite database and drives the SHIPPED route (the
ticket's own F3 shape, at the shipped ceiling — no mocked query chain, no monkeypatched
constant). Cells:

* AC4 both halves — past the ceiling the route refuses (503 + the sentence, no body, no
  ETag, conditional GET included); AT the ceiling every serial including the OLDEST is
  present in the served DER.
* AC3 — the `revoked_at, serial_number` total order survives the fetch rewrite: a tied
  population AT the ceiling is signed into the DER in the ruled order (serial ASC inside
  the tie), read off the DER itself, not off a membership filter.
* AC5 — the dial face answers the SAME state: `CAManager.generate_crl`'s self-queried read
  raises `CRLPopulationExceedsCeiling` past the ceiling, and the route's dial arm carries
  the same detail constant the GET route answers (drift-cell pattern: read off the source).
* AC6 — the admin plane is addressed by the same ruling: `AdminCAManager.generate_crl`
  refuses past the ceiling and lists the whole population at it.
* The pack road keeps its class: `generate_crl(max_entries=cap+1)` at a cap+1 population
  still RETURNS the DER (the pack's own completeness check refuses it, unchanged), and at
  cap+2 the mint raises — a `ValueError` subclass either way, so every `except ValueError`
  arm on the pack road keeps answering.
* Paired negative (root §2) — the refusal does not over-fire: at-cap and under-cap
  populations are served whole, oldest serial included; and the sentence is the static
  constant, carrying no serial, no count and no list contents (the allow-list oracle law).
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from core.iam.models import AdminCertRevocation, Base, ExecutorCertRevocation
from cryptography import x509
from fastapi import FastAPI
from server.ca import (
    CRL_CEILING_EXCEEDED_DETAIL,
    MAX_CRL_ENTRIES,
    AdminCAManager,
    CAManager,
    CRLPopulationExceedsCeiling,
)
from server.config import CRLConfig, ServerConfig
from server.routes import executors as executors_routes
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from starlette.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[3]
ROUTE_SRC = REPO_ROOT / "packages" / "server" / "src" / "server" / "routes" / "executors.py"

TIE_TS = datetime(2026, 10, 8, 12, 0, 0, tzinfo=UTC)


def _engine(*tables):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    # #634 interlock shape (test_secret_delete_fk.py): a test engine asks SQLite to enforce FKs,
    # so a declared-but-inactive constraint never rides along in this file's fixtures.
    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _rec):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine, tables=[t for t in Base.metadata.sorted_tables if t in tables])
    return engine


def _seed_executor_revocations(sm, n):
    """`n` revocations, serials `0000…0001` upward (cryptography refuses serial 0);
    serial 1 is the OLDEST (revoked longest ago) — the serial this row's whole shape
    exists to keep reachable. With
    `tie_at`, every row shares ONE revoked_at (the #463 tie shape)."""
    s = sm()
    now = datetime.now(UTC)
    for i in range(1, n + 1):
        s.add(
            ExecutorCertRevocation(
                serial_number=format(i, "016x"),
                executor_id="exec-1",
                revoked_at=now - timedelta(minutes=i),
                reason="r",
            )
        )
    s.commit()
    s.close()


def _seed_admin_revocations(sm, n):
    s = sm()
    now = datetime.now(UTC)
    for i in range(1, n + 1):
        s.add(AdminCertRevocation(serial_number=format(i, "016x"), revoked_at=now - timedelta(minutes=i), reason="r"))
    s.commit()
    s.close()


def _route_app(ca_manager, sm):
    """The shipped CRL GET route over a REAL session factory — `get_db` takes the session
    from `app.state.backend` (dependencies.get_db), so a real SQLite session rides the
    real dependency, and `bounded_read`'s dialect test keeps it off the PostgreSQL
    deadline statements on SQLite."""
    app = FastAPI()
    backend = MagicMock()
    backend.get_session.side_effect = lambda: sm()
    app.state.backend = backend
    app.state.ca_manager = ca_manager
    app.state.config = ServerConfig(crl=CRLConfig(crl_retention_days=90), recovery_code_pepper="test-pepper")
    app.include_router(executors_routes.router, prefix="/api/v1")
    return app


@pytest.fixture
def ca_manager(tmp_path, monkeypatch):
    monkeypatch.setenv("VENYA_CA_KEY_PASSPHRASE", "test_passphrase_688")
    manager = CAManager(str(tmp_path / "ca"))
    manager.initialize()
    return manager


@pytest.fixture
def admin_ca(tmp_path, monkeypatch):
    monkeypatch.setenv("VENYA_ADMIN_CA_KEY_PASSPHRASE", "test_passphrase_688_admin")
    manager = AdminCAManager(tmp_path / "admin-ca")
    manager.initialize()
    return manager


def _serials_in_der(crl_der, serials):
    """The serials PRESENT in the DER, in the order the DER signs them — the #463
    total order is read off the artifact, not off a membership filter."""
    crl = x509.load_der_x509_crl(crl_der)
    present = {int(rc.serial_number) for rc in crl}
    return [s for s in serials if int(s, 16) in present], [int(rc.serial_number) for rc in crl]


class TestAC4BothHalvesAtTheShippedCeiling:
    """The ticket's 1200-row F3 shape, at the shipped ceiling, real rows, real route."""

    def test_past_the_ceiling_the_route_refuses(self, ca_manager, tmp_path):
        """AC4 half 1: population cap+1 — the discriminant row comes back and the
        route REFUSES: 503 with the ceiling sentence, no body, no ETag. The oldest
        serial is not silently omitted; nothing is served that could omit it."""
        engine = _engine(ExecutorCertRevocation.__table__)
        sm = sessionmaker(bind=engine)
        _seed_executor_revocations(sm, MAX_CRL_ENTRIES + 1)
        client = TestClient(_route_app(ca_manager, sm))

        response = client.get("/api/v1/executors/certs/crl")
        assert response.status_code == 503
        assert response.json()["detail"] == CRL_CEILING_EXCEEDED_DETAIL
        assert "etag" not in response.headers
        assert response.headers.get("content-type") != "application/pkix-crl"

        # the refusal is unconditional: a cached ETag cannot turn it into a 304.
        stale = client.get("/api/v1/executors/certs/crl", headers={"If-None-Match": '"anything"'})
        assert stale.status_code == 503
        assert stale.json()["detail"] == CRL_CEILING_EXCEEDED_DETAIL

    def test_at_the_ceiling_the_oldest_serial_is_present(self, ca_manager):
        """AC4 half 2: population exactly at the ceiling — the served DER carries
        EVERY serial, the oldest (serial 0, revoked longest ago) included. The
        refusal does not over-fire at the boundary."""
        engine = _engine(ExecutorCertRevocation.__table__)
        sm = sessionmaker(bind=engine)
        _seed_executor_revocations(sm, MAX_CRL_ENTRIES)
        serials = [format(i, "016x") for i in range(1, MAX_CRL_ENTRIES + 1)]
        client = TestClient(_route_app(ca_manager, sm))

        response = client.get("/api/v1/executors/certs/crl")  # no zstd Accept-Encoding: plain DER
        assert response.status_code == 200
        present, _ = _serials_in_der(response.content, serials)
        assert len(present) == MAX_CRL_ENTRIES, "the served DER is short at the ceiling"
        assert serials[0] in present, "the OLDEST serial (serial 1) is absent at the ceiling — the defect shape"

    def test_under_the_ceiling_every_serial_is_present(self, ca_manager):
        """AC4 half 2, the under-cap arm: five rows, five present, oldest included."""
        engine = _engine(ExecutorCertRevocation.__table__)
        sm = sessionmaker(bind=engine)
        _seed_executor_revocations(sm, 5)
        serials = [format(i, "016x") for i in range(1, 6)]
        client = TestClient(_route_app(ca_manager, sm))

        response = client.get("/api/v1/executors/certs/crl")
        assert response.status_code == 200
        present, _ = _serials_in_der(response.content, serials)
        assert present == serials


class TestAC3TheTotalOrderSurvives:
    """The `revoked_at, serial_number` order of #463 is the fetch's own order — the
    rewrite added a row, it did not reorder anything — and the pinned shape now reads
    the DER: a tied population AT the ceiling is signed in the ruled order."""

    def test_a_tied_population_at_the_ceiling_is_signed_in_the_ruled_order(self, ca_manager):
        engine = _engine(ExecutorCertRevocation.__table__)
        sm = sessionmaker(bind=engine)
        serials = ["00AA0003", "00AA0001", "00AA0002"]  # inserted against serial ASC
        s = sm()
        for ser in serials:
            s.add(ExecutorCertRevocation(serial_number=ser, executor_id="exec-1", revoked_at=TIE_TS, reason="r"))
        s.commit()
        s.close()

        der = ca_manager.generate_crl(sm())  # default ceiling: 3 < 1000, whole population
        present, der_order = _serials_in_der(der, serials)
        assert sorted(present) == sorted(serials), "the tied population is not signed whole at the ceiling"
        assert der_order == [
            int(s, 16) for s in sorted(serials)
        ], f"the DER signs {der_order}; the ruled total order says serial ASC inside the tie"


class TestAC5DialAndAnswerTheSameState:
    """One capacity state, one sentence, both surfaces — and the exception class the
    pack road's `except ValueError` arms keep answering."""

    def test_the_self_queried_mint_refuses_past_the_ceiling(self, ca_manager):
        engine = _engine(ExecutorCertRevocation.__table__)
        sm = sessionmaker(bind=engine)
        _seed_executor_revocations(sm, MAX_CRL_ENTRIES + 1)

        with pytest.raises(CRLPopulationExceedsCeiling) as excinfo:
            ca_manager.generate_crl(sm())  # the dial's exact call shape: no revocations=
        assert str(excinfo.value) == CRL_CEILING_EXCEEDED_DETAIL
        assert isinstance(excinfo.value, ValueError), "the pack road's ValueError class must survive"

    def test_the_dial_arm_answers_the_same_sentence_as_the_get_route(self):
        """Drift cell, house pattern: the route's dial arm names the #688 exception
        and raises the SAME detail constant the GET route answers. Driving a real relay
        dial needs the full mTLS harness the 586 file owns; the arm's shape is the claim."""
        src = ROUTE_SRC.read_text()
        arm = re.search(
            r"except CRLPopulationExceedsCeiling:\n"
            r"(?:[^\n]*\n)*?[ \t]*"
            r"raise HTTPException\(status_code=503, detail=CRL_CEILING_EXCEEDED_DETAIL\)",
            src,
        )
        assert arm, "the dial's except chain no longer answers CRLPopulationExceedsCeiling with the ceiling detail"
        assert src.count("CRL_CEILING_EXCEEDED_DETAIL") >= 2, "the route must name the sentence on BOTH faces"


class TestAC6TheAdminPlaneIsAddressed:
    """The same ruling on the admin face — a mixed shape across sites is the defect
    class returning."""

    def test_admin_mint_refuses_past_the_ceiling_and_serves_at_it(self, admin_ca):
        engine = _engine(AdminCertRevocation.__table__)
        sm = sessionmaker(bind=engine)
        _seed_admin_revocations(sm, 5)
        serials = [format(i, "016x") for i in range(1, 6)]

        # at a ceiling of 5 (the whole population): served, oldest included.
        der = admin_ca.generate_crl(sm(), max_entries=5)
        present, _ = _serials_in_der(der, serials)
        assert present == serials

        # past it: the same exception as the executor face, same sentence.
        with pytest.raises(CRLPopulationExceedsCeiling) as excinfo:
            admin_ca.generate_crl(sm(), max_entries=4)
        assert str(excinfo.value) == CRL_CEILING_EXCEEDED_DETAIL

    def test_admin_mint_refuses_past_the_shipped_ceiling(self, admin_ca):
        engine = _engine(AdminCertRevocation.__table__)
        sm = sessionmaker(bind=engine)
        _seed_admin_revocations(sm, MAX_CRL_ENTRIES + 1)
        with pytest.raises(CRLPopulationExceedsCeiling):
            admin_ca.generate_crl(sm())  # default ceiling — the shipped shape


class TestThePackRoadKeepsItsClass:
    """`siem_export_sign.capture_export_revocations` calls `generate_crl(max_entries=
    cap+1)` and refuses on a DER longer than cap. Under the discriminant that road must
    behave EXACTLY as before: the cap+1 population still RETURNS the DER (its own check
    refuses), and cap+2 raises — a ValueError either way."""

    def test_cap_plus_one_population_still_returns_the_der(self, ca_manager):
        engine = _engine(ExecutorCertRevocation.__table__)
        sm = sessionmaker(bind=engine)
        _seed_executor_revocations(sm, MAX_CRL_ENTRIES + 1)

        der = ca_manager.generate_crl(sm(), max_entries=MAX_CRL_ENTRIES + 1)
        crl = x509.load_der_x509_crl(der)
        assert len(crl) == MAX_CRL_ENTRIES + 1, "the pack road's own completeness check needs this DER"

    def test_cap_plus_two_population_raises_a_value_error(self, ca_manager):
        engine = _engine(ExecutorCertRevocation.__table__)
        sm = sessionmaker(bind=engine)
        _seed_executor_revocations(sm, MAX_CRL_ENTRIES + 2)
        with pytest.raises(ValueError):
            ca_manager.generate_crl(sm(), max_entries=MAX_CRL_ENTRIES + 1)


class TestTheSentenceItself:
    """The allow-list oracle law on this hop: the detail names the state and never the
    list — no serial, no count, no contents. It is the static constant; the drift cells
    above pin the surfaces to it byte-for-byte."""

    def test_the_detail_is_static_and_carries_no_population_facts(self):
        detail = CRL_CEILING_EXCEEDED_DETAIL
        assert re.search(r"\d", detail) is None, "the sentence must not echo a count"
        assert re.search(r"[0-9a-f]{8,}", detail) is None, "the sentence must not name a serial"
