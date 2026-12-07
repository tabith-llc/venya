# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#702 — the executor relay answers the WHOLE httpx2 transport family, not four members.

The defect: ``routes/executors.py`` caught exactly ConnectError / TimeoutException /
RemoteProtocolError / HTTPStatusError, and every other member of the TransportError
family (ReadError, WriteError, ProxyError, the bare parents, ...) escaped the handler
to a bare 500.

What these cells hold:

* POSITIVE (one parametrized cell per family member) — each widened member now gets
  the SAME classified 503 response the connection-lost sibling arm gives. The detail
  string is the sibling's, read off the route source by the drift cell below, never
  retyped blind.
* NEGATIVE — a plain ValueError at the dial still takes its existing path (the bare
  500 of the test app's outer scope): the widening does not swallow the world. The
  MRO census in the report is the static half of this claim: every class under
  TransportError at this face is a transport failure, so the bare-parent catch has
  nothing non-transport to swallow.
* ARM ORDER — the four existing arms keep their own classified responses; their
  shipped cells (test_execution_relay.py, test_relay_503_relay_697.py) stay green
  unedited, and the two cells here pin the three TRANSPORT arms at this file's face
  so the new arm can never silently shadow one of them.

Harness: the #407 file's own dial-stage harness (``TestRelayTimeoutAudit407``),
imported rather than copied — a second fixture is a second answer about how the
dial is faked. Its autouse seams do not travel across the import, so they are
re-declared here exactly as test_relay_503_relay_697.py does.
"""

import json
import re
from pathlib import Path
from typing import ClassVar
from unittest.mock import MagicMock, patch

import httpx2
import pytest

# Aliased with a leading underscore on purpose: a module attribute named `Test*`
# is COLLECTED as well as in its own file, which would run the #407 cells twice.
from tests.test_execution_relay import TestRelayTimeoutAudit407 as _DialHarness

REPO_ROOT = Path(__file__).resolve().parents[3]
ROUTE = REPO_ROOT / "packages" / "server" / "src" / "server" / "routes" / "executors.py"

#: The classified response the widened arm answers with — the connection-lost
#: sibling's, verbatim. Pinned against the source by the drift cell, not trusted.
CLASSIFIED_DETAIL = "Executor unreachable (connection lost mid-response)"

#: Every member of the family the widened arm must catch: the named members of
#: triage row 702 plus the rest of the TransportError tree at this face.
WIDENED_MEMBERS = [
    httpx2.ReadError,
    httpx2.WriteError,
    httpx2.ProxyError,
    httpx2.LocalProtocolError,
    httpx2.CloseError,
    httpx2.UnsupportedProtocol,
    httpx2.TransportError,  # bare parent
    httpx2.NetworkError,  # bare parent
    httpx2.ProtocolError,  # bare parent
]


@pytest.fixture(autouse=True)
def _relay_harness_seams():
    """The two seams the imported harness needs, re-declared HERE because they
    do not travel with the import (same pattern as test_relay_503_relay_697.py):
    role permissions and the #586 dial-side CRL stub."""
    role_manager = MagicMock()
    role_manager.get_user_permissions.side_effect = lambda uid: {1: "read-write"}
    with patch("server.dependencies.RoleManager", return_value=role_manager):
        with patch("server.routes.executors._ensure_dial_crl_store", return_value=None):
            yield


def _dial_raises(exc):
    """Drive the real route with the dial failing with `exc` (the #407 harness's
    own plant point — the AsyncClient constructor raises inside the handler's
    guarded try, exactly where a transport failure lands)."""
    app, _mock_db = _DialHarness._relay_harness()
    return _DialHarness()._post_execute(app, exc)


class TestWidenedFamilyGetsTheClassifiedResponse:
    @pytest.mark.parametrize("exc_cls", WIDENED_MEMBERS, ids=lambda c: c.__name__)
    def test_family_member_answers_the_classified_503_not_a_bare_500(self, exc_cls):
        resp = _dial_raises(exc_cls(f"{exc_cls.__name__} at the dial"))
        assert resp.status_code == 503, f"{exc_cls.__name__} escaped to a bare {resp.status_code}"
        assert resp.json()["detail"] == CLASSIFIED_DETAIL

    def test_the_journal_names_which_member_fired(self, caplog):
        """Observability: the widened arm logs the member's class name, so an
        operator can tell ReadError from ProxyError without a second hop."""
        import logging

        with caplog.at_level(logging.WARNING, logger="server.routes.executors"):
            resp = _dial_raises(httpx2.ProxyError("proxy refused"))
        assert resp.status_code == 503
        lines = [r.getMessage() for r in caplog.records if "ProxyError" in r.getMessage()]
        assert lines, [r.getMessage() for r in caplog.records]


class TestTheWideningSwallowsNothingElse:
    def test_a_plain_value_error_still_takes_its_existing_path(self):
        """PAIRED NEGATIVE — the widening is scoped to the transport family. A
        non-transport fault at the dial keeps the bare 500 of the outer scope;
        it must never arrive wearing the classified transport detail."""
        resp = _dial_raises(ValueError("not a transport fault"))
        assert resp.status_code == 500
        assert "connection lost" not in resp.text


class TestTheFourExistingArmsKeepTheirOwnResponses:
    """The new arm sits AFTER the three transport arms in the except chain, so
    each sibling still matches first. These cells pin that at this file's face;
    the shipped cells for all four arms (test_execution_relay.py,
    test_relay_503_relay_697.py) stay green unedited as the primary proof."""

    def test_connect_error_still_answers_its_own_class(self):
        resp = _dial_raises(httpx2.ConnectError("connection refused"))
        assert resp.status_code == 503
        assert resp.json()["detail"] == "Executor unreachable (connection refused)"

    def test_timeout_still_answers_its_own_class(self):
        resp = _dial_raises(httpx2.ReadTimeout("read timed out"))
        assert resp.status_code == 503
        assert resp.json()["detail"] == "Executor timed out"

    def test_remote_protocol_error_still_answers_its_own_class(self):
        resp = _dial_raises(httpx2.RemoteProtocolError("peer closed"))
        assert resp.status_code == 503
        assert resp.json()["detail"] == CLASSIFIED_DETAIL

    def test_the_classified_detail_is_the_sibling_s_string_in_the_source(self):
        """Drift guard: the widened arm's detail must still be BYTE the
        connection-lost sibling's — one classified response for the family,
        no new shape. Read from the source, so re-wording the sibling without
        the family goes red."""
        source = ROUTE.read_text(encoding="utf-8")
        siblings = re.findall(r'raise HTTPException\(status_code=503, detail="([^"]*connection lost[^"]*)"\)', source)
        assert siblings, "the connection-lost sibling's response is gone from the route source"
        assert all(d == CLASSIFIED_DETAIL for d in siblings), siblings
        assert (
            source.count(CLASSIFIED_DETAIL) >= 2
        ), "the widened arm no longer reuses the sibling's classified detail verbatim"


class TestTheFamilyArmJournalsWhatItNames:
    """#702 AC5a: the family arm records the event, not only the label.

    The timeout arm was the ONE audit call in the whole dial range when this row
    was filed; a transport escape wrote nothing at all. These cells hold the fold's
    own contract: a named member leaves ONE honest command_executed row tagging the
    class (positive, parametrized over the escaping members and the bare parents);
    the row carries the class NAME and never the exception text (AC4's bound on
    this hop); a non-transport fault and the sibling arms keep their ruled shapes —
    no row where none was ruled (paired negatives); and an audit-write failure never
    masks the 503 (the best-effort half, same posture as #407).
    """

    #: A representative slice of WIDENED_MEMBERS: one named child of each branch
    #: plus the bare parent, so the parametrisation proves the arm journals the
    #: family rather than one lucky subclass.
    JOURNALED_MEMBERS: ClassVar[list[type[BaseException]]] = [
        httpx2.ReadError,
        httpx2.WriteError,
        httpx2.ProxyError,
        httpx2.TransportError,
    ]

    def _dial_with_db(self, exc, commit_side_effect=None):
        app, mock_db = _DialHarness._relay_harness(commit_side_effect=commit_side_effect)
        resp = _DialHarness()._post_execute(app, exc)
        return resp, mock_db

    @pytest.mark.parametrize("exc_cls", JOURNALED_MEMBERS, ids=lambda c: c.__name__)
    def test_a_named_member_leaves_one_honest_row(self, exc_cls):
        """Positive half: the classified 503 AND exactly one command_executed row
        tagged outcome="relay_transport_failure" naming the class, NULL response-only
        values, riding its own standalone commit."""
        resp, mock_db = self._dial_with_db(exc_cls(f"{exc_cls.__name__} probe"))

        assert resp.status_code == 503
        assert resp.json()["detail"] == CLASSIFIED_DETAIL

        rows = _DialHarness._command_executed_rows(mock_db)
        assert len(rows) == 1, [getattr(r, "fields", r) for r in rows]
        row = rows[0]
        assert row.user_id == "test-user"
        fields = json.loads(row.fields) if isinstance(row.fields, str) else row.fields
        assert fields["session_id"] == "sess-1"
        assert fields["executor_id"] == "exec-1"
        assert fields["command"] == "sleep 9999"
        assert fields["outcome"] == "relay_transport_failure"
        assert fields["transport_error"] == exc_cls.__name__
        assert fields["exit_code"] is None
        assert fields["masked_count"] is None
        mock_db.commit.assert_called()

    def test_the_row_carries_the_class_name_and_never_the_exception_text(self):
        """AC4's bound on this hop: the exception message can carry URL fragments,
        so the ledger gets the class NAME only — the probe text appears nowhere in
        the row (logger-side shape is the shipped arm's own, unchanged here).
        The probe carries no credential-shaped literal on purpose: a made-up
        user:pass URL trips detect-secrets' Basic-Auth detector and baselining it
        would enshrine a fake in the tree's secret record."""
        probe = "ProxyError upstream refused mid-dial at relay-7.internal (fragment-that-must-not-ride-the-row)"
        resp, mock_db = self._dial_with_db(httpx2.ProxyError(probe))

        assert resp.status_code == 503
        rows = _DialHarness._command_executed_rows(mock_db)
        assert len(rows) == 1
        fields = json.loads(rows[0].fields) if isinstance(rows[0].fields, str) else rows[0].fields
        assert fields["transport_error"] == "ProxyError"
        blob = json.dumps(fields)
        assert "fragment-that-must-not-ride-the-row" not in blob
        assert "relay-7.internal" not in blob
        assert probe not in blob

    def test_a_non_transport_fault_still_records_nothing(self):
        """PAIRED NEGATIVE — the journaling belongs to the family arm alone: a plain
        ValueError keeps the bare 500 of the outer scope AND writes no ledger row."""
        resp, mock_db = self._dial_with_db(ValueError("not a transport fault"))

        assert resp.status_code == 500
        assert _DialHarness._command_executed_rows(mock_db) == []

    def test_the_sibling_arms_keep_their_ruled_shapes(self):
        """PAIRED NEGATIVE — the fold adds journaling to THIS arm only: the
        mid-response sibling stays row-less exactly as #407's shipped negative pins,
        and the connection-refused arm keeps its own classified response with no row.
        A widening of the recorder beyond the family arm goes red here."""
        resp_mid, db_mid = self._dial_with_db(httpx2.RemoteProtocolError("peer closed"))
        assert resp_mid.status_code == 503
        assert resp_mid.json()["detail"] == CLASSIFIED_DETAIL
        assert _DialHarness._command_executed_rows(db_mid) == []

        resp_conn, db_conn = self._dial_with_db(httpx2.ConnectError("connection refused"))
        assert resp_conn.status_code == 503
        assert resp_conn.json()["detail"] == "Executor unreachable (connection refused)"
        assert _DialHarness._command_executed_rows(db_conn) == []

    def test_an_audit_write_failure_never_masks_the_503(self, caplog):
        """Best-effort half: the recorder's commit raising is rolled back, logged and
        swallowed — the operator still reads the classified 503 (#407's posture,
        this arm's own recorder)."""
        import logging

        with caplog.at_level(logging.ERROR, logger="server.routes.executors"):
            resp, mock_db = self._dial_with_db(
                httpx2.ReadError("read failed"), commit_side_effect=RuntimeError("db down")
            )

        assert resp.status_code == 503
        assert resp.json()["detail"] == CLASSIFIED_DETAIL
        mock_db.rollback.assert_called()
        assert any("Relay-transport audit write failed" in r.getMessage() for r in caplog.records)
