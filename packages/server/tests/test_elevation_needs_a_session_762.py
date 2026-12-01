# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#762 (2143-FIX, R-3202) — the elevation ceremony needs a session, and a certificate is not one.

Leg 2143's verb asked every caller for an elevation token before it dialled. For the headless machine-plane
caller on a core that ask cannot be answered, and the reason is in the shipped middleware rather than in any
opinion: `SessionMiddleware` attaches an identity read from a verified client certificate **only on
`/api/v1/admin/` paths** (`_is_admin_route`), so `/api/v1/auth/elevate/challenge` — which depends on
`get_current_user` — sees no identity and answers `401 "Missing authentication token"` even to a certificate
that would be admitted a moment later at the revoke route.

This file models the **real** middleware over both routers on one store, so the claim is measured and not
read: the same credential, in the same process, gets 401 at the elevation route and 200 at its own slot's
revoke. That pair is the whole finding, and the fix (gate the ceremony on a present bearer) is what keeps
the second half of it reachable from the CLI.

Harness precedent: `test_admin_cert_revoke_slot_scope_2013.py`, loaded by path — the shipped
`SessionMiddleware`, the real routers, one shared SQLite session, the caller's identity delivered the way
production delivers it (a forwarded verified leaf), never a hand-built dict. Every cell is offline: no
server, no guest, no ceremony hardware, no credential value.
"""

import importlib.util
from pathlib import Path

import pytest
from fastapi import FastAPI
from server import dependencies as server_deps
from server.config import AdminMTLSConfig, InnerTLSConfig, ServerConfig
from server.middleware.auth import SessionMiddleware
from server.routes import admin as admin_routes
from server.routes import auth_elevation
from starlette.testclient import TestClient

_HARNESS = Path(__file__).with_name("test_admin_cert_revoke_slot_scope_2013.py")
_spec = importlib.util.spec_from_file_location("revoke_harness_2013", _HARNESS)
H = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(H)

store = H.store
admin_ca = H.admin_ca

ELEVATE_URL = "/api/v1/auth/elevate/challenge"
REVOKE_URL = "/api/v1/admin/certs/revoke"


@pytest.fixture(autouse=True)
def _passphrase_env(monkeypatch):
    monkeypatch.setenv("VENYA_ADMIN_CA_KEY_PASSPHRASE", "test_passphrase")


def _app_both(store, admin_ca, *, known_ids=(H.SLOT_A, H.SLOT_B)):
    """One stack, both routers: the admin road the certificate DOES serve and the elevation road it does not."""
    app = FastAPI()
    app.state.config = ServerConfig(
        recovery_code_pepper="3202-pepper-not-a-real-one",
        admin_mtls=AdminMTLSConfig(enabled=True, ca_cert=str(admin_ca.ca_cert_path), known_admin_ids=list(known_ids)),
        inner_mtls=InnerTLSConfig(enabled=True),
    )

    class _Backend:
        def get_session(self):
            return store

    app.state.backend = _Backend()
    app.state.admin_ca_manager = admin_ca
    app.dependency_overrides[server_deps.get_db] = lambda: store
    app.add_middleware(SessionMiddleware)
    app.include_router(admin_routes.router, prefix="/api/v1")
    app.include_router(auth_elevation.router, prefix="/api/v1")
    return TestClient(app, raise_server_exceptions=False)


class TestACertificateIsNotASession:
    """The mechanism D-1 named, measured on the shipped stack at one pen."""

    def test_the_elevation_route_refuses_a_certificate_with_no_bearer(self, store, admin_ca):
        client = _app_both(store, admin_ca)
        cert = H._machine_cert(admin_ca, H.SLOT_A)

        resp = client.post(ELEVATE_URL, json={}, headers=H._as(cert))
        assert resp.status_code == 401, resp.text
        assert resp.json()["detail"] == "Missing authentication token", resp.text

    def test_the_same_process_admits_a_bearer_to_that_route(self, store, admin_ca):
        """The control that makes the reading a measurement: the instrument could have answered 401 twice and
        did not — with a bearer the dependency is satisfied and the answer moves on to the FIDO2 stage."""
        client = _app_both(store, admin_ca)

        resp = client.post(ELEVATE_URL, json={}, headers=H._as_session())
        assert resp.json().get("detail") != "Missing authentication token", resp.text
        assert resp.status_code in (400, 503), f"unexpected shape: {resp.status_code} {resp.text}"

    def test_the_same_certificate_is_admitted_next_door(self, store, admin_ca):
        """Not a broken credential: the certificate serves the admin road in its own slot at 200. Both halves
        in one process, so the difference is the path's dependency and nothing else."""
        client = _app_both(store, admin_ca)
        cert = H._machine_cert(admin_ca, H.SLOT_A)
        serial = H.canonical_serial(cert.serial_number)
        H._enroll(store, cert)

        resp = client.post(REVOKE_URL, json={"serial": serial, "reason": "rot"}, headers=H._as(cert))
        assert resp.status_code == 200, resp.text
        assert resp.json()["revoked"] is True, resp.json()


class TestTheShippedAdminPathsAreUnmoved:
    """2143's gate, the tokenless arms, and the refusal ledger all stand after the branch's fix."""

    def test_own_slot_needs_no_token_and_writes_no_refusal(self, store, admin_ca):
        client = _app_both(store, admin_ca)
        cert = H._machine_cert(admin_ca, H.SLOT_A)
        serial = H.canonical_serial(cert.serial_number)
        H._enroll(store, cert)

        assert client.post(REVOKE_URL, json={"serial": serial, "reason": "rot"}, headers=H._as(cert)).status_code == 200
        assert H._refusal_rows(store) == [], "the drivable shape must not audit a refusal"

    def test_cross_slot_from_a_machine_certificate_is_still_refused(self, store, admin_ca):
        """No token, no ceremony, no way in: the gate the fix does not touch."""
        client = _app_both(store, admin_ca)
        other = H._machine_cert(admin_ca, H.SLOT_B)
        other_serial = H.canonical_serial(other.serial_number)
        H._enroll(store, other)

        resp = client.post(
            REVOKE_URL,
            json={"serial": other_serial, "reason": "rot"},
            headers=H._as(H._machine_cert(admin_ca, H.SLOT_A)),
        )
        assert resp.status_code == 403, resp.text
        assert "REFUSE_CROSS_SLOT_ADMIN_CERT" in resp.text, resp.text
        assert H._revocation_rows(store, other_serial) == [], "a refusal revoked something"
        assert len(H._refusal_rows(store)) == 1, H._refusal_rows(store)

    def test_a_token_in_the_query_is_still_not_read(self, store, admin_ca):
        """The transport rule from #13 holds beside this fix: the header is the only carrier."""
        client = _app_both(store, admin_ca)
        other = H._machine_cert(admin_ca, H.SLOT_B)
        other_serial = H.canonical_serial(other.serial_number)
        H._enroll(store, other)

        resp = client.post(
            f"{REVOKE_URL}?elevation=not-a-real-token",
            json={"serial": other_serial, "reason": "rot"},
            headers=H._as(H._machine_cert(admin_ca, H.SLOT_A)),
        )
        assert resp.status_code == 403 and "REFUSE_CROSS_SLOT_ADMIN_CERT" in resp.text, resp.text
