# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Ticket 625 — the trail TELLS a human act from a legacy row.

Before this stamp, a human-session act wrote ``actor_type=NULL`` on both act rows — the
same value a pre-045 legacy row carries — so the trail could not separate "a human acted"
from "this row predates the actor columns". The fix stamps ``actor_type='human'`` on the
human act plane at both act rows (``execution_session_created`` and ``command_executed``);
an agent credential already stamped ``'agent'`` + its handle and is unchanged; NULL now
means only "written before the stamp", and the trail is append-only — nothing existing is
rewritten (migration 031 revokes UPDATE/DELETE on ``audit_events``).

Cells mirror ``test_execution_relay.py``'s harness: the same mock-db pattern, the same
role-permission and CRL-store stubs. The paired negatives: the agent-plane cell proves the
stamp does not clobber the agent class, and the append-only cell pins the mechanism that
makes a rewrite impossible.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import httpx2
import pytest
from fastapi import FastAPI
from server.dependencies import get_current_user
from server.routes import executors as executors_routes
from starlette.testclient import TestClient

TEST_USER = {"user_id": "test-user", "roles": ["devops"], "caller": "human"}
AGENT_USER = {
    "user_id": "grantor-user",
    "roles": ["devops"],
    "caller": "agent",
    "actor_type": "agent",
    "agent_id": "agent-625",
    "agent_credential_id": 9,
}


@pytest.fixture(autouse=True)
def _default_role_permissions():
    rm = MagicMock()
    rm.get_user_permissions.side_effect = lambda uid: {1: "read-write"}
    with patch("server.dependencies.RoleManager", return_value=rm):
        yield rm


@pytest.fixture(autouse=True)
def _fake_dial_crl_store():
    with patch("server.routes.executors._ensure_dial_crl_store", return_value=None):
        yield


def _create_test_app(auth_user: dict):
    app = FastAPI()
    backend = MagicMock()
    backend.get_session.return_value = MagicMock()
    app.state.backend = backend
    mock_config = MagicMock()
    mock_config.ca_dir = "/var/lib/venya/ca"
    mock_config.mtls_cert = None
    mock_config.mtls_key = None
    app.state.config = mock_config
    app.state.core = MagicMock()
    app.state.core.decrypt_secret.return_value = "s3cret-value"
    app.state.core.get_for_injection.return_value = (1, "s3cret-value", {})
    app.include_router(executors_routes.router, prefix="/api/v1")
    app.dependency_overrides[get_current_user] = lambda: auth_user
    return app, backend


def _live_cert():
    return SimpleNamespace(
        serial_number="0000000000001000",
        not_after=datetime.now(UTC) + timedelta(days=30),
    )


def _mock_db_for_session(executor, secrets_first_side_effect):
    mock_session = MagicMock()
    executor_q = MagicMock()
    executor_q.filter.return_value.first.return_value = executor
    secret_q = MagicMock()
    secret_q.filter.return_value.order_by.return_value.first.side_effect = secrets_first_side_effect

    def query_side_effect(model):
        if model.__name__ == "Executor":
            return executor_q
        if model.__name__ == "ExecutorCert":
            cert_q = MagicMock()
            cert_q.filter.return_value.first.return_value = _live_cert()
            return cert_q
        if model.__name__ == "ExecutorCertRevocation":
            none_q = MagicMock()
            none_q.filter.return_value.first.return_value = None
            return none_q
        if model.__name__ == "Secret":
            return secret_q
        return MagicMock()

    mock_session.query.side_effect = query_side_effect
    return mock_session


def _session_created_event(mock_db):
    for call in mock_db.add.call_args_list:
        event = call[0][0] if call[0] else None
        if event and getattr(event, "event_type", None) == "execution_session_created":
            return event
    return None


def _command_executed_event(mock_db):
    for call in mock_db.add.call_args_list:
        event = call[0][0] if call[0] else None
        if event and getattr(event, "event_type", None) == "command_executed":
            return event
    return None


def _session_create_cell(auth_user: dict):
    """Drive the session-create act row and return (status, the audit event, mock_db)."""
    app, backend = _create_test_app(auth_user)
    mock_executor = MagicMock()
    mock_executor.id = "exec-1"
    mock_executor.hostname = "192.0.2.14"
    mock_executor.revoked_at = None
    mock_executor.serial_number = None
    mock_executor.not_after = datetime.now(UTC) + timedelta(days=30)
    s = MagicMock()
    s.id = 1
    s.key = "db-password"
    s.meta = None
    mock_db = _mock_db_for_session(mock_executor, [s])
    backend.get_session.return_value = mock_db
    app.state.core.get_for_injection.side_effect = [(1, "s3cret-value", {})]

    client = TestClient(app, raise_server_exceptions=False)
    resp = client.post(
        "/api/v1/executors/sessions",
        json={"executor_id": "exec-1", "secret_keys": ["db-password"]},
    )
    return resp, _session_created_event(mock_db), mock_db


class TestHumanActPlaneStamp:
    def test_session_created_row_stamps_human(self):
        """AC4 positive, row 1: a human-session act writes actor_type='human' — the trail
        can now TELL the act from a pre-stamp legacy row (which reads NULL)."""
        resp, event, _db = _session_create_cell(TEST_USER)
        assert resp.status_code == 201
        assert event is not None
        assert event.actor_type == "human"
        assert event.actor_agent_id is None

    def test_agent_plane_cell_proves_the_stamp_does_not_clobber(self):
        """AC4/AC5: an agent credential still stamps 'agent' + its handle — the human
        stamp is the `or` branch and never fires on the agent plane. The C-1 admission
        door is patched out here because this harness runs on a mock db (the real door
        fail-closes against a MagicMock registry row — which is itself correct behavior,
        witnessed by test_agent_attestation_door_743.py at the real door)."""
        with patch("server.routes.executors._c1_agent_admission", return_value=None):
            resp, event, _db = _session_create_cell(AGENT_USER)
        assert resp.status_code == 201
        assert event is not None
        assert event.actor_type == "agent"
        assert event.actor_agent_id == "agent-625"

    def test_the_act_route_appends_and_never_updates_the_trail(self):
        """AC4 paired negative: the act path's only write to the trail is an INSERT. The
        mechanism that makes a rewrite impossible is migration 031 (revoked UPDATE/DELETE
        on audit_events); this cell pins both halves — the route's add-only interaction
        and the migration's revocation text."""
        _resp, _event, mock_db = _session_create_cell(TEST_USER)
        added = [c[0][0] for c in mock_db.add.call_args_list if c[0]]
        assert added, "the act appended its audit row"
        # No UPDATE-shaped interaction with the trail: the mock db saw adds only.
        assert mock_db.update.call_count == 0
        mig = Path(__file__).resolve().parents[3] / ("packages/core/alembic/versions/031_audit_append_only_grants.py")
        text = mig.read_text(encoding="utf-8")
        assert re.search(r"REVOKE\s+UPDATE,\s*DELETE\s+ON\s+audit_events", text)


def _execute_cell(auth_user: dict, transport_side_effect=None):
    """Drive the execute act row (relay transport faked) and return (status, event, db).
    ``transport_side_effect`` raises at the relay dial instead of answering — the
    fail-honest path (625 F1): the row is written by the timeout/transport writers."""
    app, backend = _create_test_app(auth_user)
    mock_db = MagicMock()

    mock_exec_session = MagicMock()
    mock_exec_session.id = "sess-1"
    mock_exec_session.user_id = auth_user["user_id"]
    mock_exec_session.expires_at = datetime.now(UTC) + timedelta(minutes=5)
    mock_exec_session.executor_id = "exec-1"
    mock_exec_session.command = ""
    mock_exec_session.completed_at = None
    mock_exec_session.exit_code = None
    mock_exec_session.stdout = None
    mock_exec_session.stderr = None

    mock_session_query = MagicMock()
    mock_session_filtered = MagicMock()
    mock_session_filtered.first.return_value = mock_exec_session
    mock_session_query.filter.return_value = mock_session_filtered

    mock_executor = MagicMock()
    mock_executor.id = "exec-1"
    mock_executor.hostname = "192.0.2.14"
    mock_executor.revoked_at = None
    mock_executor.serial_number = None
    mock_executor.not_after = datetime.now(UTC) + timedelta(days=30)
    mock_executor_query = MagicMock()
    mock_executor_filtered = MagicMock()
    mock_executor_filtered.first.return_value = mock_executor
    mock_executor_query.filter.return_value = mock_executor_filtered

    mock_secrets_query = MagicMock()
    mock_secrets_query.all.return_value = []

    def query_side_effect(model):
        if model.__name__ == "ExecutionSession":
            return mock_session_query
        if model.__name__ == "Executor":
            return mock_executor_query
        if model.__name__ == "SessionSecret":
            return mock_secrets_query
        if model.__name__ == "ExecutorCert":
            cert_q = MagicMock()
            cert_q.filter.return_value.first.return_value = _live_cert()
            return cert_q
        if model.__name__ == "ExecutorCertRevocation":
            none_q = MagicMock()
            none_q.filter.return_value.first.return_value = None
            return none_q
        return mock_session_query

    mock_db.query.side_effect = query_side_effect
    mock_db.add = MagicMock()
    mock_db.commit = MagicMock()
    backend.get_session.return_value = mock_db

    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "exit_code": 0,
        "stdout": "hello world\n",
        "stderr": "",
        "masked_count": 0,
    }
    mock_response.raise_for_status = MagicMock()
    mock_client = MagicMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.post = AsyncMock(return_value=mock_response)
    mock_ssl_ctx = MagicMock()

    dial_patch = (
        {"side_effect": transport_side_effect} if transport_side_effect is not None else {"return_value": mock_client}
    )
    with patch("server.routes.executors.httpx2.AsyncClient", **dial_patch):
        with patch("server.routes.executors.ssl.SSLContext", return_value=mock_ssl_ctx):
            client = TestClient(app, raise_server_exceptions=False)
            resp = client.post(
                "/api/v1/executors/exec-1/execute",
                json={"session_id": "sess-1", "command": ["echo", "hello"]},
            )
    return resp, _command_executed_event(mock_db), mock_db


class TestCommandExecutedStamp:
    def test_command_executed_row_stamps_human(self):
        """AC4 positive, row 2: the executed-act row tells the human act too."""
        resp, event, _db = _execute_cell(TEST_USER)
        assert resp.status_code == 200
        assert event is not None
        assert event.actor_type == "human"
        assert event.actor_agent_id is None

    def test_command_executed_row_keeps_the_agent_stamp(self):
        """AC4/AC5 paired: the agent plane keeps 'agent' + handle on the executed row
        (the C-1 door patched out as in the session-created agent cell above)."""
        with patch("server.routes.executors._c1_agent_admission", return_value=None):
            resp, event, _db = _execute_cell(AGENT_USER)
        assert resp.status_code == 200
        assert event is not None
        assert event.actor_type == "agent"
        assert event.actor_agent_id == "agent-625"

    def test_agent_plane_fail_honest_row_keeps_the_agent_stamp(self):
        """F1.4's paired negative: an AGENT act whose relay TIMES OUT stamps 'agent' +
        its handle on the fail-honest row — the resolved-principal pass at the call
        site is plane-agnostic. (The C-1 door is patched out as in the sibling agent
        cells: the mock-db harness would otherwise exercise its fail-closed path,
        which test_agent_attestation_door_743.py witnesses at the real door.)"""
        with patch("server.routes.executors._c1_agent_admission", return_value=None):
            resp, event, _db = _execute_cell(AGENT_USER, transport_side_effect=httpx2.ReadTimeout("read timed out"))
        assert resp.status_code == 503
        assert event is not None
        assert event.actor_type == "agent"
        assert event.actor_agent_id == "agent-625"
