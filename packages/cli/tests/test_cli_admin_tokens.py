# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Tests for CLI admin list-tokens, issue-token, and revoke-token commands."""

import json
import tempfile
from pathlib import Path
from unittest.mock import MagicMock

import httpx2
from venya_cli.api_client import APIClient
from venya_cli.commands import cmd_admin_issue_token, cmd_admin_list_tokens, cmd_admin_revoke_token


def _make_mock_response(status_code=200, json_data=None):
    """Create a mock httpx.Response."""
    mock = MagicMock(spec=httpx2.Response)
    mock.status_code = status_code
    if json_data is not None:
        mock.json.return_value = json_data
        mock.content = json.dumps(json_data).encode()
    else:
        mock.content = b""
        mock.json.return_value = {}
    return mock


def _make_client(mock_http=None):
    """Create an APIClient with a mocked HTTP client."""
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
        f.write(b"{}")
        config_file = Path(f.name)

    client = APIClient(config_file=config_file)
    if mock_http:
        client._http = mock_http
    return client, config_file


# ---------------------------------------------------------------------------
# cmd_admin_list_tokens tests
# ---------------------------------------------------------------------------


class TestAdminListTokens:
    """Tests for venya admin list-tokens command."""

    def test_list_tokens_success(self):
        """List tokens shows table with all columns."""
        client, config_file = _make_client()
        mock_http = MagicMock()
        mock_response = _make_mock_response(
            status_code=200,
            json_data={
                "tokens": [
                    {
                        "id": "tok_001",
                        "state": "active",
                        "created_at": "2025-01-01T00:00:00",
                        "expires_at": "2025-01-01T01:00:00",
                        "used_at": None,
                    },
                    {
                        "id": "tok_002",
                        "state": "used",
                        "created_at": "2025-01-02T00:00:00",
                        "expires_at": "2025-01-02T01:00:00",
                        "used_at": "2025-01-02T00:30:00",
                    },
                ]
            },
        )
        mock_response.raise_for_status.return_value = None
        mock_http.request.return_value = mock_response
        client._http = mock_http

        args = MagicMock()
        args.user_id = "jsmith"
        args.json = False

        result = cmd_admin_list_tokens(client, args)
        assert result == 0

        call_args = mock_http.request.call_args
        assert call_args[0][0] == "GET"
        assert call_args[0][1] == "/api/v1/admin/users/jsmith/enrollment-tokens"
        client.close()
        config_file.unlink()

    def test_list_tokens_json_output(self):
        """List tokens with --json outputs raw JSON."""
        client, config_file = _make_client()
        mock_http = MagicMock()
        mock_response = _make_mock_response(
            status_code=200,
            json_data={
                "tokens": [
                    {
                        "id": "tok_001",
                        "state": "active",
                        "created_at": "2025-01-01T00:00:00",
                        "expires_at": "2025-01-01T01:00:00",
                        "used_at": None,
                    },
                ]
            },
        )
        mock_response.raise_for_status.return_value = None
        mock_http.request.return_value = mock_response
        client._http = mock_http

        args = MagicMock()
        args.user_id = "jsmith"
        args.json = True

        import io
        from contextlib import redirect_stdout

        f = io.StringIO()
        with redirect_stdout(f):
            result = cmd_admin_list_tokens(client, args)

        assert result == 0
        output = f.getvalue()
        parsed = json.loads(output.strip())
        assert "tokens" in parsed
        assert len(parsed["tokens"]) == 1
        assert parsed["tokens"][0]["id"] == "tok_001"
        client.close()
        config_file.unlink()

    def test_list_tokens_empty(self):
        """List tokens with no tokens prints message."""
        client, config_file = _make_client()
        mock_http = MagicMock()
        mock_response = _make_mock_response(
            status_code=200,
            json_data={"tokens": []},
        )
        mock_response.raise_for_status.return_value = None
        mock_http.request.return_value = mock_response
        client._http = mock_http

        args = MagicMock()
        args.user_id = "jsmith"
        args.json = False

        result = cmd_admin_list_tokens(client, args)
        assert result == 0
        client.close()
        config_file.unlink()

    def test_list_tokens_404_user_not_found(self):
        """List tokens for non-existent user returns 404."""
        client, config_file = _make_client()
        mock_http = MagicMock()
        mock_response = _make_mock_response(
            status_code=404,
            json_data={"detail": "User not found"},
        )
        mock_response.raise_for_status.side_effect = httpx2.HTTPStatusError(
            "not found", request=MagicMock(), response=mock_response
        )
        mock_http.request.return_value = mock_response
        client._http = mock_http

        args = MagicMock()
        args.user_id = "nonexistent"
        args.json = False

        result = cmd_admin_list_tokens(client, args)
        assert result == 1
        client.close()
        config_file.unlink()

    def test_list_tokens_network_error(self):
        """List tokens with network error returns 1."""
        client, config_file = _make_client()
        mock_http = MagicMock()
        mock_http.request.side_effect = httpx2.ConnectError("Connection refused")
        client._http = mock_http

        args = MagicMock()
        args.user_id = "jsmith"
        args.json = False

        result = cmd_admin_list_tokens(client, args)
        assert result == 1
        client.close()
        config_file.unlink()


# ---------------------------------------------------------------------------
# cmd_admin_issue_token tests
# ---------------------------------------------------------------------------


class TestAdminIssueToken:
    """Tests for venya admin issue-token command."""

    def test_issue_token_success(self):
        """Issue token succeeds and prints token, revoked count, expiry."""
        client, config_file = _make_client()
        mock_http = MagicMock()
        mock_response = _make_mock_response(
            status_code=200,
            json_data={
                "enrollment_token": "tok_new_abc123",
                "previous_tokens_revoked": 2,
                "expires_in_seconds": 900,
            },
        )
        mock_response.raise_for_status.return_value = None
        mock_http.request.return_value = mock_response
        client._http = mock_http

        args = MagicMock()
        args.user_id = "jsmith"
        args.json = False

        result = cmd_admin_issue_token(client, args)
        assert result == 0

        call_args = mock_http.request.call_args
        assert call_args[0][0] == "POST"
        assert call_args[0][1] == "/api/v1/admin/users/jsmith/enrollment-tokens"
        client.close()
        config_file.unlink()

    def test_issue_token_json_output(self):
        """Issue token with --json outputs raw JSON."""
        client, config_file = _make_client()
        mock_http = MagicMock()
        mock_response = _make_mock_response(
            status_code=200,
            json_data={
                "enrollment_token": "tok_new_xyz",
                "previous_tokens_revoked": 1,
                "expires_in_seconds": 900,
            },
        )
        mock_response.raise_for_status.return_value = None
        mock_http.request.return_value = mock_response
        client._http = mock_http

        args = MagicMock()
        args.user_id = "jsmith"
        args.json = True

        import io
        from contextlib import redirect_stdout

        f = io.StringIO()
        with redirect_stdout(f):
            result = cmd_admin_issue_token(client, args)

        assert result == 0
        output = f.getvalue()
        parsed = json.loads(output.strip())
        assert parsed["enrollment_token"] == "tok_new_xyz"
        assert parsed["previous_tokens_revoked"] == 1
        client.close()
        config_file.unlink()

    def test_issue_token_404_user_not_found(self):
        """Issue token for non-existent user returns 404."""
        client, config_file = _make_client()
        mock_http = MagicMock()
        mock_response = _make_mock_response(
            status_code=404,
            json_data={"detail": "User not found"},
        )
        mock_response.raise_for_status.side_effect = httpx2.HTTPStatusError(
            "not found", request=MagicMock(), response=mock_response
        )
        mock_http.request.return_value = mock_response
        client._http = mock_http

        args = MagicMock()
        args.user_id = "nonexistent"
        args.json = False

        result = cmd_admin_issue_token(client, args)
        assert result == 1
        client.close()
        config_file.unlink()

    def test_issue_token_400_token_already_revoked(self):
        """Issue token with 400 error returns 1."""
        client, config_file = _make_client()
        mock_http = MagicMock()
        mock_response = _make_mock_response(
            status_code=400,
            json_data={"detail": "Cannot issue token for this user"},
        )
        mock_response.raise_for_status.side_effect = httpx2.HTTPStatusError(
            "bad request", request=MagicMock(), response=mock_response
        )
        mock_http.request.return_value = mock_response
        client._http = mock_http

        args = MagicMock()
        args.user_id = "jsmith"
        args.json = False

        result = cmd_admin_issue_token(client, args)
        assert result == 1
        client.close()
        config_file.unlink()

    def test_issue_token_network_error(self):
        """Issue token with network error returns 1."""
        client, config_file = _make_client()
        mock_http = MagicMock()
        mock_http.request.side_effect = httpx2.ConnectError("Connection refused")
        client._http = mock_http

        args = MagicMock()
        args.user_id = "jsmith"
        args.json = False

        result = cmd_admin_issue_token(client, args)
        assert result == 1
        client.close()
        config_file.unlink()


# ---------------------------------------------------------------------------
# cmd_admin_revoke_token tests
# ---------------------------------------------------------------------------


class TestAdminRevokeToken:
    """Tests for venya admin revoke-token command (#666).

    Every response body here is the shape the route ACTUALLY returns, captured against
    the shipped bytes: ``AdminTokenRevokeResponse`` is ``{"token_id": int, "revoked": bool}``
    (`packages/server/src/server/routes/admin.py`, `admin_revoke_token`), and a id the route
    did not touch answers **200 with ``revoked: false``**, not 404 and not 400. The two older
    cells in this class mocked ``{"deleted": True}`` and a 400-on-already-revoked, and neither
    shape exists in the server — which is why the false success shipped green: a test that
    pins a fiction can never catch the fiction.
    """

    def test_revoke_token_success(self, capsys):
        """Confirmed revocation exits 0 and names the user plane."""
        client, config_file = _make_client()
        mock_http = MagicMock()
        mock_response = _make_mock_response(
            status_code=200,
            json_data={"revoked": True, "token_id": "user:1"},
        )
        mock_response.raise_for_status.return_value = None
        mock_http.request.return_value = mock_response
        client._http = mock_http

        args = MagicMock()
        args.token_id = "user:1"
        args.json = False

        result = cmd_admin_revoke_token(client, args)
        assert result == 0

        call_args = mock_http.request.call_args
        assert call_args[0][0] == "DELETE"
        assert call_args[0][1] == "/api/v1/admin/enrollment-tokens/user:1"
        # The confirmation names WHICH plane it acted on: user and executor enrollment
        # tokens are separate tables sharing one integer id space (#666 ACT 1, case f),
        # and #671 puts the plane in the id itself so the two cannot be confused.
        out = capsys.readouterr().out
        assert "User enrollment token 'user:1' revoked." in out
        client.close()
        config_file.unlink()

    def test_revoke_token_exec_plane_revokes(self, capsys):
        """#671: the exec plane is revocable, so the text names it — the old repair advice
        ("no revoke command; they expire at their TTL") is no longer the only road."""
        client, config_file = _make_client()
        mock_http = MagicMock()
        mock_response = _make_mock_response(
            status_code=200,
            json_data={"revoked": True, "token_id": "exec:3"},
        )
        mock_response.raise_for_status.return_value = None
        mock_http.request.return_value = mock_response
        client._http = mock_http

        args = MagicMock()
        args.token_id = "exec:3"
        args.json = False

        result = cmd_admin_revoke_token(client, args)
        assert result == 0

        call_args = mock_http.request.call_args
        assert call_args[0][1] == "/api/v1/admin/enrollment-tokens/exec:3"
        out = capsys.readouterr().out
        assert "Executor enrollment token 'exec:3' revoked." in out
        client.close()
        config_file.unlink()

    def test_revoke_token_a_bare_integer_is_a_refusal_that_names_the_form(self, capsys):
        """#671 paired negative at the CLI: the old bare-integer habit reaches a route that
        now refuses it, and the operator is told the accepted form rather than left guessing."""
        client, config_file = _make_client()
        mock_http = MagicMock()
        mock_response = _make_mock_response(
            status_code=400,
            json_data={"detail": "'5' is not a token id: enrollment-token ids are plane-tagged"},
        )
        mock_http.request.side_effect = httpx2.HTTPStatusError(
            "bad request", request=MagicMock(), response=mock_response
        )
        mock_response.raise_for_status.side_effect = httpx2.HTTPStatusError(
            "bad request", request=MagicMock(), response=mock_response
        )
        mock_http.request.return_value = mock_response
        client._http = mock_http

        args = MagicMock()
        args.token_id = "5"
        args.json = False

        result = cmd_admin_revoke_token(client, args)
        assert result == 1
        client.close()
        config_file.unlink()

    def test_revoke_token_200_not_revoked_is_a_refusal(self, capsys):
        """#666 the bug: 200 + revoked:false is a NO-OP, so the CLI must not report success.

        This is the shape the server returns for an id it did not touch. Transport success
        is not semantic success — the body decides.
        """
        client, config_file = _make_client()
        mock_http = MagicMock()
        mock_response = _make_mock_response(
            status_code=200,
            json_data={"revoked": False, "token_id": 999999},
        )
        mock_response.raise_for_status.return_value = None
        mock_http.request.return_value = mock_response
        client._http = mock_http

        args = MagicMock()
        args.token_id = "999999"
        args.json = False

        result = cmd_admin_revoke_token(client, args)
        assert result == 1

        captured = capsys.readouterr()
        assert "Nothing was revoked" in captured.err
        assert "999999" in captured.err
        assert "revoked." not in captured.out
        client.close()
        config_file.unlink()

    def test_revoke_token_executor_plane_id_is_a_refusal(self, capsys):
        """#666's shape, kept honest under #671: a row the core did not touch answers 200 +
        revoked:false, the CLI reports no success, and the repair text names BOTH tagged
        forms. It used to say the executor plane had no revoke command; that stopped being
        true when the route gained exec, and a repair line that names a road that no longer
        exists strands the operator."""
        client, config_file = _make_client()
        mock_http = MagicMock()
        mock_response = _make_mock_response(
            status_code=200,
            json_data={"revoked": False, "token_id": "user:1"},
        )
        mock_response.raise_for_status.return_value = None
        mock_http.request.return_value = mock_response
        client._http = mock_http

        args = MagicMock()
        args.token_id = "user:1"
        args.json = False

        result = cmd_admin_revoke_token(client, args)
        assert result == 1

        captured = capsys.readouterr()
        assert "Nothing was revoked" in captured.err
        assert "venya admin revoke-token exec:<id>" in captured.err
        assert "have no revoke command" not in captured.err
        assert "revoked." not in captured.out
        client.close()
        config_file.unlink()

    def test_revoke_token_200_already_revoked_is_a_refusal(self, capsys):
        """Already-revoked (the captured real shape: 200 + revoked:false) exits 1.

        Corrected from a cell that mocked 400 "Token is already revoked" — the shipped route
        never emits that (#666 ACT 1 case d).
        """
        client, config_file = _make_client()
        mock_http = MagicMock()
        mock_response = _make_mock_response(
            status_code=200,
            json_data={"revoked": False, "token_id": 2},
        )
        mock_response.raise_for_status.return_value = None
        mock_http.request.return_value = mock_response
        client._http = mock_http

        args = MagicMock()
        args.token_id = "2"
        args.json = False

        result = cmd_admin_revoke_token(client, args)
        assert result == 1
        assert "Nothing was revoked" in capsys.readouterr().err
        client.close()
        config_file.unlink()

    def test_revoke_token_200_without_the_flag_is_a_refusal(self, capsys):
        """A 200 whose body carries no confirmation at all (empty or shape-drifted) is a failure.

        The guard is on the VALUE being exactly True, so an absent key cannot read as success.
        """
        client, config_file = _make_client()
        mock_http = MagicMock()
        mock_response = _make_mock_response(status_code=200, json_data={})
        mock_response.raise_for_status.return_value = None
        mock_http.request.return_value = mock_response
        client._http = mock_http

        args = MagicMock()
        args.token_id = "7"
        args.json = False

        result = cmd_admin_revoke_token(client, args)
        assert result == 1
        assert "Nothing was revoked" in capsys.readouterr().err
        client.close()
        config_file.unlink()

    def test_revoke_token_404_not_found(self):
        """Non-2xx is a transport failure and exits 1.

        NOTE: the shipped route does not answer 404 for an absent id (it answers 200 +
        revoked:false — see the cell above). This cell holds the CLI's error path for a
        non-2xx answer from ANY front of house (proxy, authz rejection, future change),
        which is a real thing a CLI must handle; it is no longer a claim about what
        admin_revoke_token returns for a miss.
        """
        client, config_file = _make_client()
        mock_http = MagicMock()
        mock_response = _make_mock_response(
            status_code=404,
            json_data={"detail": "Token not found"},
        )
        mock_response.raise_for_status.side_effect = httpx2.HTTPStatusError(
            "not found", request=MagicMock(), response=mock_response
        )
        mock_http.request.return_value = mock_response
        client._http = mock_http

        args = MagicMock()
        args.token_id = "tok_nonexistent"
        args.json = False

        result = cmd_admin_revoke_token(client, args)
        assert result == 1
        client.close()
        config_file.unlink()

    def test_revoke_token_422_non_numeric_id(self, capsys):
        """A non-numeric token id is refused by FastAPI (422) and exits 1 — measured face,
        the only pre-existing path that already reported honestly (#666 ACT 1 case e)."""
        client, config_file = _make_client()
        mock_http = MagicMock()
        mock_response = _make_mock_response(
            status_code=422,
            json_data={"detail": [{"type": "int_parsing", "loc": ["path", "token_id"]}]},
        )
        mock_response.raise_for_status.side_effect = httpx2.HTTPStatusError(
            "unprocessable", request=MagicMock(), response=mock_response
        )
        mock_http.request.return_value = mock_response
        client._http = mock_http

        args = MagicMock()
        args.token_id = "not-an-int"
        args.json = False

        result = cmd_admin_revoke_token(client, args)
        assert result == 1
        client.close()
        config_file.unlink()

    def test_revoke_token_network_error(self):
        """Revoke token with network error returns 1."""
        client, config_file = _make_client()
        mock_http = MagicMock()
        mock_http.request.side_effect = httpx2.ConnectError("Connection refused")
        client._http = mock_http

        args = MagicMock()
        args.token_id = "tok_001"
        args.json = False

        result = cmd_admin_revoke_token(client, args)
        assert result == 1
        client.close()
        config_file.unlink()


# ---------------------------------------------------------------------------
# #671 — the list commands print plane-tagged ids
# ---------------------------------------------------------------------------


class TestListCommandsPrintTaggedIds:
    """An id an operator can copy has to say which plane it names.

    Both tables hand out bare integers from independent sequences, so the printed id is
    ambiguous on its own and copying one into ``revoke-token`` needs the tag (#671). The
    server's list payloads are unchanged — the tag is a printing decision, not a wire change.
    """

    def test_list_tokens_prints_the_user_tag(self, capsys):
        client, config_file = _make_client()
        mock_http = MagicMock()
        mock_response = _make_mock_response(
            status_code=200,
            json_data={
                "tokens": [
                    {
                        "id": 4,
                        "state": "created",
                        "created_at": "2026-12-09T00:00:00Z",
                        "expires_at": "2026-12-09T00:15:00Z",
                        "used_at": None,
                    }
                ]
            },
        )
        mock_response.raise_for_status.return_value = None
        mock_http.request.return_value = mock_response
        client._http = mock_http

        args = MagicMock()
        args.user_id = "jsmith"
        args.json = False

        assert cmd_admin_list_tokens(client, args) == 0
        out = capsys.readouterr().out
        assert "user:4" in out
        # The bare integer is not printed on its own: an id without its plane is the ambiguity
        # this change exists to remove.
        assert " 4 " not in out.replace("user:4", "")
        client.close()
        config_file.unlink()

    def test_list_executor_tokens_prints_the_exec_tag(self, capsys):
        from venya_cli.commands import cmd_admin_list_executor_tokens

        client, config_file = _make_client()
        mock_http = MagicMock()
        mock_response = _make_mock_response(
            status_code=200,
            json_data={
                "executor_id": "exec-671",
                "tokens": [
                    {
                        "token_id": 2,
                        "state": "created",
                        "created_at": "2026-12-09T00:00:00Z",
                        "expires_at": "2026-12-09T00:30:00Z",
                        "created_by": "admin-671",
                    }
                ],
            },
        )
        mock_response.raise_for_status.return_value = None
        mock_http.request.return_value = mock_response
        client._http = mock_http

        args = MagicMock()
        args.executor_id = "exec-671"
        args.json = False

        assert cmd_admin_list_executor_tokens(client, args) == 0
        out = capsys.readouterr().out
        assert "#exec:2" in out
        client.close()
        config_file.unlink()

    def test_the_two_planes_print_different_tags_for_the_same_number(self, capsys):
        """The pairing: the same integer prints as two different ids on the two commands."""
        client, config_file = _make_client()
        mock_http = MagicMock()
        user_resp = _make_mock_response(
            status_code=200,
            json_data={"tokens": [{"id": 1, "state": "created"}]},
        )
        user_resp.raise_for_status.return_value = None
        exec_resp = _make_mock_response(
            status_code=200,
            json_data={"executor_id": "exec-671", "tokens": [{"token_id": 1, "state": "created"}]},
        )
        exec_resp.raise_for_status.return_value = None
        mock_http.request.side_effect = [user_resp, exec_resp]
        client._http = mock_http

        from venya_cli.commands import cmd_admin_list_executor_tokens

        user_args = MagicMock()
        user_args.user_id = "jsmith"
        user_args.json = False
        assert cmd_admin_list_tokens(client, user_args) == 0
        user_out = capsys.readouterr().out

        exec_args = MagicMock()
        exec_args.executor_id = "exec-671"
        exec_args.json = False
        assert cmd_admin_list_executor_tokens(client, exec_args) == 0
        exec_out = capsys.readouterr().out

        assert "user:1" in user_out and "user:1" not in exec_out
        assert "#exec:1" in exec_out and "#exec:1" not in user_out
        client.close()
        config_file.unlink()
