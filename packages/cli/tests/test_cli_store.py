# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Tests for the venya store command (ticket cli-store-omits-key-version-id)."""

import json
import os
import pty
import tempfile
import traceback
from pathlib import Path
from unittest.mock import MagicMock

import httpx2
import pytest
from venya_cli.api_client import APIClient
from venya_cli.cli import create_parser
from venya_cli.commands import cmd_store, cmd_update_metadata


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


def _make_error_response(status_code, detail):
    """Create a mock httpx.Response that fails raise_for_status."""
    resp = _make_mock_response(status_code, json_data={"detail": detail})
    resp.raise_for_status.side_effect = httpx2.HTTPStatusError(
        f"HTTP {status_code}", request=MagicMock(), response=resp
    )
    return resp


def _make_client():
    """Create an APIClient with a temporary config file."""
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
        f.write(b"{}")
        config_file = Path(f.name)
    client = APIClient(config_file=config_file)
    return client, config_file


def _make_args(**overrides):
    args = MagicMock()
    args.key = "mykey"
    args.value = "myvalue"
    args.roles = ["admin"]
    args.metadata = None
    args.key_version = None
    args.shape = None
    args.usage = None
    for k, v in overrides.items():
        setattr(args, k, v)
    return args


def _post_payload(mock_http):
    """Extract the JSON body of the POST /secrets call."""
    post_calls = [c for c in mock_http.request.call_args_list if c[0][0] == "POST"]
    assert len(post_calls) == 1, f"expected exactly one POST, got {len(post_calls)}"
    return post_calls[0][1]["json"]


class TestCmdStore:
    """venya store must send key_version_id (server requires the field)."""

    def test_store_resolves_active_key_version(self):
        """No --key-version: GET active endpoint, payload includes its id."""
        client, config_file = _make_client()
        try:
            mock_http = MagicMock()
            mock_http.request.side_effect = [
                _make_mock_response(200, {"key_version_id": "v1"}),
                _make_mock_response(201, {"id": 1, "key": "mykey", "role_names": ["admin"]}),
            ]
            client._http = mock_http

            result = cmd_store(client, _make_args())
            assert result == 0

            get_call = mock_http.request.call_args_list[0]
            assert get_call[0][0] == "GET"
            assert get_call[0][1] == "/api/v1/key-versions/active"

            payload = _post_payload(mock_http)
            assert payload["key_version_id"] == "v1"
            assert payload["key"] == "mykey"
            assert payload["value"] == "myvalue"
            assert payload["roles"] == ["admin"]
            assert (
                "force" not in payload
            )  # --force removed: server has no force field (ticket cli-store-force-field-ignored)
        finally:
            client.close()
            config_file.unlink()

    def test_store_key_version_override_skips_lookup(self):
        """--key-version is used verbatim and no active lookup is made."""
        client, config_file = _make_client()
        try:
            mock_http = MagicMock()
            mock_http.request.return_value = _make_mock_response(
                201, {"id": 2, "key": "mykey", "role_names": ["admin"]}
            )
            client._http = mock_http

            result = cmd_store(client, _make_args(key_version="v2"))
            assert result == 0

            assert mock_http.request.call_count == 1
            assert mock_http.request.call_args[0][0] == "POST"
            payload = _post_payload(mock_http)
            assert payload["key_version_id"] == "v2"
        finally:
            client.close()
            config_file.unlink()

    def test_store_active_endpoint_unavailable_fails_without_post(self):
        """503 from the active endpoint: exit 1, no POST issued (fresh install)."""
        client, config_file = _make_client()
        try:
            mock_http = MagicMock()
            mock_http.request.return_value = _make_error_response(503, "No active key version configured")
            client._http = mock_http

            result = cmd_store(client, _make_args())
            assert result == 1
            assert mock_http.request.call_count == 1
        finally:
            client.close()
            config_file.unlink()

    def test_store_post_422_still_fails(self):
        """A server 422 on POST (e.g. bad roles) is not masked: exit 1."""
        client, config_file = _make_client()
        try:
            mock_http = MagicMock()
            mock_http.request.side_effect = [
                _make_mock_response(200, {"key_version_id": "v1"}),
                _make_error_response(
                    422,
                    [
                        {
                            "type": "missing",
                            "loc": ["body", "roles"],
                            "msg": "Field required",
                        }
                    ],
                ),
            ]
            client._http = mock_http

            result = cmd_store(client, _make_args())
            assert result == 1
        finally:
            client.close()
            config_file.unlink()


class TestCmdStoreStdin:
    """Value via stdin / hidden prompt — keeps secrets out of argv
    (/proc/*/cmdline, shell history). Ticket cli-store-stdin-help-false:
    the help text always claimed stdin; option-1 ruling implemented it."""

    def _client_with_post(self):
        client, config_file = _make_client()
        mock_http = MagicMock()
        mock_http.request.return_value = _make_mock_response(201, {"id": 1, "key": "mykey", "role_names": ["admin"]})
        client._http = mock_http
        return client, config_file, mock_http

    def test_dash_positional_reads_stdin(self, monkeypatch):
        import io
        import sys

        monkeypatch.setattr(sys, "stdin", io.StringIO("piped-secret\n"))
        client, config_file, mock_http = self._client_with_post()
        try:
            assert cmd_store(client, _make_args(value="-", key_version="v1")) == 0
            # Byte-exact stdin carriage (ticket cli-store-stdin-rstrip-pem-corruption,
            # option (a) ruling): the trailing newline is PART of the piped bytes and
            # is stored as-is. The former rstrip corrupted PEM keys (OpenSSH >= 10
            # rejects an unterminated armor file: "error in libcrypto"). echo-pipers
            # wanting no trailing newline use `printf %s`. Line-based consumers
            # (sshpass -f, sudo -S) and the filter's trimmed-hash variant are
            # trailing-newline tolerant, so masking and consumption are unaffected.
            assert _post_payload(mock_http)["value"] == "piped-secret\n"
        finally:
            client.close()
            config_file.unlink()

    def test_omitted_value_reads_piped_stdin(self, monkeypatch):
        import io
        import sys

        monkeypatch.setattr(sys, "stdin", io.StringIO("s3cret\r\n"))
        client, config_file, mock_http = self._client_with_post()
        try:
            assert cmd_store(client, _make_args(value=None, key_version="v1")) == 0
            # Byte-exact: CRLF carriage is the piper's bytes, stored verbatim
            # (ticket cli-store-stdin-rstrip-pem-corruption).
            assert _post_payload(mock_http)["value"] == "s3cret\r\n"
        finally:
            client.close()
            config_file.unlink()

    def test_piped_multiline_pem_stored_byte_exact(self, monkeypatch):
        """RED cell for the fix: a PEM-shaped multi-line value with its
        terminating newline must survive storage byte-for-byte — the stripped
        form is unloadable by OpenSSH >= 10 (ticket
        cli-store-stdin-rstrip-pem-corruption; field-verified on tvc/tve)."""
        import io
        import sys

        pem = (
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"  # pragma: allowlist secret
            "fake-line-one-fake-line-one-fake-line-one-fake-line-one-fake\n"
            "fake-line-two-fake-line-two-fake-line-two-fake-line-two-fake\n"
            "-----END OPENSSH PRIVATE KEY-----\n"  # pragma: allowlist secret
        )
        monkeypatch.setattr(sys, "stdin", io.StringIO(pem))
        client, config_file, mock_http = self._client_with_post()
        try:
            assert cmd_store(client, _make_args(value="-", key_version="v1")) == 0
            assert _post_payload(mock_http)["value"] == pem
        finally:
            client.close()
            config_file.unlink()

    def test_piped_value_without_trailing_newline_not_extended(self, monkeypatch):
        """Paired negative: byte-exact means NO newline invention either — a
        value piped without a terminating newline is stored without one."""
        import io
        import sys

        monkeypatch.setattr(sys, "stdin", io.StringIO("no-newline-value"))
        client, config_file, mock_http = self._client_with_post()
        try:
            assert cmd_store(client, _make_args(value="-", key_version="v1")) == 0
            assert _post_payload(mock_http)["value"] == "no-newline-value"
        finally:
            client.close()
            config_file.unlink()

    def test_empty_stdin_actionable_error_no_post(self, monkeypatch, capsys):
        """Paired negative: empty input must fail loudly and send nothing."""
        import io
        import sys

        monkeypatch.setattr(sys, "stdin", io.StringIO(""))
        client, config_file, mock_http = self._client_with_post()
        try:
            assert cmd_store(client, _make_args(value="-", key_version="v1")) == 1
            assert mock_http.request.call_count == 0
            assert "stdin" in capsys.readouterr().err
        finally:
            client.close()
            config_file.unlink()

    def test_tty_prompt_uses_getpass_no_echo(self, monkeypatch):
        """Omitted value at a TTY: hidden getpass prompt, stdin never read."""
        import sys

        fake_stdin = MagicMock()
        fake_stdin.isatty.return_value = True
        monkeypatch.setattr(sys, "stdin", fake_stdin)
        monkeypatch.setattr("getpass.getpass", lambda prompt="": "hidden-val")
        client, config_file, mock_http = self._client_with_post()
        try:
            assert cmd_store(client, _make_args(value=None, key_version="v1")) == 0
            assert _post_payload(mock_http)["value"] == "hidden-val"
            fake_stdin.read.assert_not_called()
        finally:
            client.close()
            config_file.unlink()

    def test_explicit_value_ignores_stdin(self, monkeypatch):
        """Paired negative for precedence: argv value wins, stdin untouched."""
        import sys

        fake_stdin = MagicMock()
        monkeypatch.setattr(sys, "stdin", fake_stdin)
        client, config_file, mock_http = self._client_with_post()
        try:
            assert cmd_store(client, _make_args(value="plain", key_version="v1")) == 0
            assert _post_payload(mock_http)["value"] == "plain"
            fake_stdin.read.assert_not_called()
        finally:
            client.close()
            config_file.unlink()


class TestCmdStoreTtyDash926:
    """The `-` form at a REAL terminal takes the hidden prompt (ticket 926).

    At base the `-` form read stdin unconditionally, so an interactive operator
    saw their secret echoed and a block until EOF, while the help line promised
    a hidden prompt for both forms. The cells below drive a real pty — no
    mocked isatty — and prove all three halves: the prompt appears, the typed
    secret is never echoed back on the terminal, and the stored value is the
    typed line WITHOUT a trailing newline. That last assertion is the paired
    negative for the fall-through: a raw ``stdin.read()`` would have stored
    ``typed-secret-926\\n`` and left terminal echo on, so it fails this cell.
    """

    SECRET = "typed-secret-926"  # pragma: allowlist secret — TEST literal, never a real credential
    PROMPT_MARK = b"Secret value"

    def _client_with_post(self):
        client, config_file = _make_client()
        mock_http = MagicMock()
        mock_http.request.return_value = _make_mock_response(201, {"id": 1, "key": "mykey", "role_names": ["admin"]})
        client._http = mock_http
        return client, config_file, mock_http

    def _drive_pty(self, tmp_path, argv_value):
        """Run cmd_store in a forked child on a real pty; type SECRET at its prompt.

        The child calls setsid() so it holds NO controlling terminal: getpass's
        /dev/tty probe then fails deterministically and it prompts on the pty
        slave wired to its stdin — the same shape an operator meets, without
        depending on whether the pytest process itself has a tty.
        Returns (master_output, result_dict) where result_dict carries the rc
        and the value the mocked HTTP layer received.
        """
        import contextlib
        import select
        import sys
        import time

        master, slave = pty.openpty()
        result_file = tmp_path / "result.json"
        pid = os.fork()
        if pid == 0:
            try:
                os.setsid()
                os.dup2(slave, 0)
                os.dup2(slave, 1)
                os.dup2(slave, 2)
                os.close(master)
                os.close(slave)
                # The child lives only to answer one prompt; the fd rebindings
                # are deliberate leaks, closed by os._exit (SIM115 noqa: a
                # context manager here would close the stdio the child reads).
                sys.stdin = open(0, "r", closefd=False)  # noqa: SIM115
                sys.stdout = open(1, "w", closefd=False)  # noqa: SIM115
                sys.stderr = open(2, "w", closefd=False)  # noqa: SIM115
                client, config_file, mock_http = self._client_with_post()
                try:
                    rc = cmd_store(client, _make_args(value=argv_value, key_version="v1"))
                    payload = _post_payload(mock_http) if mock_http.request.call_count else {}
                    result_file.write_text(
                        json.dumps({"rc": rc, "value": payload.get("value"), "posts": mock_http.request.call_count})
                    )
                finally:
                    config_file.unlink(missing_ok=True)
            except BaseException:
                with contextlib.suppress(OSError):
                    result_file.write_text(json.dumps({"rc": -1, "error": traceback.format_exc()}))
            finally:
                os._exit(0)
        os.close(slave)

        def read_until(deadline_s, want=None):
            buf = b""
            end = time.monotonic() + deadline_s
            while time.monotonic() < end:
                ready, _, _ = select.select([master], [], [], 0.2)
                if not ready:
                    continue
                try:
                    chunk = os.read(master, 4096)
                except OSError:
                    break  # child exited and closed the slave
                if not chunk:
                    break
                buf += chunk
                if want is not None and want in buf:
                    break
            return buf

        out = read_until(10, want=self.PROMPT_MARK)
        assert self.PROMPT_MARK in out, f"no hidden prompt on the pty; master saw: {out!r}"
        os.write(master, (self.SECRET + "\n").encode())
        out += read_until(10)
        _, status = os.waitpid(pid, 0)
        # Drain anything the child wrote before its slave fd closed.
        while True:
            ready, _, _ = select.select([master], [], [], 0.2)
            if not ready:
                break
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            out += chunk
        os.close(master)
        assert result_file.exists(), f"child produced no result (exit status {status})"
        return out, json.loads(result_file.read_text())

    def test_dash_form_at_pty_prompts_hidden_and_stores(self, tmp_path):
        """The defect half: `-` at a terminal prompts, does not echo, stores the typed line."""
        out, result = self._drive_pty(tmp_path, argv_value="-")
        assert result["rc"] == 0, result
        assert result["posts"] == 1, result
        # getpass strips the line terminator; a raw stdin.read() fall-through
        # would have stored the newline too (the paired negative, root §2).
        assert result["value"] == self.SECRET, result
        # No echo: the terminal never showed the typed secret back.
        assert self.SECRET.encode() not in out, f"the pty echoed the secret: {out!r}"

    def test_omitted_form_at_pty_unchanged(self, tmp_path):
        """The form that already worked keeps working on the same instrument."""
        out, result = self._drive_pty(tmp_path, argv_value=None)
        assert result["rc"] == 0, result
        assert result["value"] == self.SECRET, result
        assert self.SECRET.encode() not in out, f"the pty echoed the secret: {out!r}"

    def test_piped_stdin_never_prompts(self, monkeypatch):
        """Paired negative on the pipe face: `-` with piped stdin reads stdin
        BYTE-EXACT and never reaches getpass — the prompt is the TTY-only half
        of the ruling, and stripping or prompting here is the corruption the
        PEM ticket retired."""
        import io
        import sys

        def no_getpass(*a, **k):
            raise AssertionError("getpass must not run on the piped face")

        monkeypatch.setattr("getpass.getpass", no_getpass)
        monkeypatch.setattr(sys, "stdin", io.StringIO("piped-926\n"))
        client, config_file, mock_http = self._client_with_post()
        try:
            assert cmd_store(client, _make_args(value="-", key_version="v1")) == 0
            assert _post_payload(mock_http)["value"] == "piped-926\n"
        finally:
            client.close()
            config_file.unlink()


class TestCmdStoreReplacedMessage:
    """Operator-visible replace signal (upsert option-2 ruling)."""

    def test_replaced_response_prints_replaced_message(self, capsys):
        client, config_file = _make_client()
        try:
            mock_http = MagicMock()
            mock_http.request.side_effect = [
                _make_mock_response(200, {"key_version_id": "v1"}),
                _make_mock_response(201, {"id": 7, "key": "mykey", "role_names": ["admin"], "replaced": True}),
            ]
            client._http = mock_http
            assert cmd_store(client, _make_args()) == 0
            out = capsys.readouterr().out
            assert "replaced existing" in out
            assert "id 7" in out
        finally:
            client.close()
            config_file.unlink()

    def test_fresh_store_message_unchanged(self, capsys):
        """Paired negative: replaced=False keeps the classic message."""
        client, config_file = _make_client()
        try:
            mock_http = MagicMock()
            mock_http.request.side_effect = [
                _make_mock_response(200, {"key_version_id": "v1"}),
                _make_mock_response(201, {"id": 1, "key": "mykey", "role_names": ["admin"], "replaced": False}),
            ]
            client._http = mock_http
            assert cmd_store(client, _make_args()) == 0
            out = capsys.readouterr().out
            assert "stored successfully" in out
            assert "replaced" not in out
        finally:
            client.close()
            config_file.unlink()


class TestCmdStoreFreshId:
    """#732 AC7: the fresh-store line must show the number the guard accepts at
    /run/secrets/venya/<id>, on the same face the replace line already did. The
    response has carried `id` on both paths all along (`SecretCreateResponse`)."""

    def _fresh(self, client, mock_http_response):
        mock_http = MagicMock()
        mock_http.request.side_effect = [
            _make_mock_response(200, {"key_version_id": "v1"}),
            mock_http_response,
        ]
        client._http = mock_http
        return mock_http

    def test_fresh_store_prints_the_id(self, capsys):
        """The defect half: replaced=False used to print no number at all."""
        client, config_file = _make_client()
        try:
            self._fresh(
                client,
                _make_mock_response(201, {"id": 3, "key": "mykey", "role_names": ["user"], "replaced": False}),
            )
            assert cmd_store(client, _make_args()) == 0
            out = capsys.readouterr().out
            assert "stored successfully" in out
            assert "id 3" in out, out
        finally:
            client.close()
            config_file.unlink()

    def test_id_and_shape_suffix_both_survive(self, capsys):
        """The new token must not displace the existing (shape: ...) suffix."""
        client, config_file = _make_client()
        try:
            self._fresh(
                client,
                _make_mock_response(201, {"id": 12, "key": "mykey", "role_names": ["user"], "replaced": False}),
            )
            assert cmd_store(client, _make_args(shape="ssh-key")) == 0
            out = capsys.readouterr().out
            assert "(id 12) (shape: ssh-key)" in out, out
        finally:
            client.close()
            config_file.unlink()

    def test_new_print_carries_the_id_and_not_the_value(self, capsys):
        """Paired negative on the new print (the iid 713 AC3 / R-2631 no-echo bar):
        the added token is the row id, never the element value."""
        client, config_file = _make_client()
        try:
            self._fresh(
                client,
                _make_mock_response(201, {"id": 3, "key": "mykey", "role_names": ["user"], "replaced": False}),
            )
            assert cmd_store(client, _make_args(value="hunter2-demo-only")) == 0
            captured = capsys.readouterr()
            assert "id 3" in captured.out
            assert "hunter2-demo-only" not in captured.out + captured.err
        finally:
            client.close()
            config_file.unlink()

    def test_refused_store_prints_no_value(self, capsys):
        """Paired negative, the refusal arm: a refused POST still reaches no value
        onto either stream, whatever the accepted arm now prints."""
        client, config_file = _make_client()
        try:
            self._fresh(client, _make_error_response(403, "role not in scope for this key"))
            assert cmd_store(client, _make_args(value="hunter2-demo-only")) == 1
            captured = capsys.readouterr()
            assert "hunter2-demo-only" not in captured.out + captured.err
            assert "id " not in captured.out, "a refused store must not print an id it was never given"
        finally:
            client.close()
            config_file.unlink()


class TestStoreShapeFlags:
    """--shape/--usage sugar + server warning surfacing (ticket secret-shape-metadata)."""

    def test_flags_fold_into_metadata_payload(self):
        client, config_file = _make_client()
        try:
            mock_http = MagicMock()
            mock_http.request.return_value = _make_mock_response(
                201, {"id": 3, "key": "mykey", "role_names": ["admin"], "metadata_warnings": []}
            )
            client._http = mock_http
            result = cmd_store(
                client,
                _make_args(key_version="v1", shape="ssh-key", usage="ssh -i {secret_path} {user}@{host} cmd"),
            )
            assert result == 0
            payload = _post_payload(mock_http)
            assert payload["metadata"] == {
                "shape": "ssh-key",
                "usage": "ssh -i {secret_path} {user}@{host} cmd",
            }
        finally:
            client.close()
            config_file.unlink()

    def test_m_and_flag_conflict_fails_before_any_request(self, capsys):
        client, config_file = _make_client()
        try:
            mock_http = MagicMock()
            client._http = mock_http
            result = cmd_store(
                client,
                _make_args(key_version="v1", metadata=["shape=ssh-key"], shape="ssh-password"),
            )
            assert result == 1
            assert mock_http.request.call_count == 0
            assert "Conflicting shape" in capsys.readouterr().err
        finally:
            client.close()
            config_file.unlink()

    def test_warnings_surfaced_and_success_names_shape(self, capsys):
        client, config_file = _make_client()
        try:
            mock_http = MagicMock()
            mock_http.request.return_value = _make_mock_response(
                201,
                {
                    "id": 4,
                    "key": "mykey",
                    "role_names": ["admin"],
                    "metadata_warnings": ["shape 'x' is not built-in; treating it as a CUSTOM shape (allowed)."],
                },
            )
            client._http = mock_http
            result = cmd_store(client, _make_args(key_version="v1", shape="x"))
            assert result == 0
            captured = capsys.readouterr()
            assert "warning: shape 'x' is not built-in" in captured.err
            assert "(shape: x)" in captured.out
        finally:
            client.close()
            config_file.unlink()


class TestUpdateMetadataShapeFlags:
    """update-metadata grows the same flags; loud on empty/conflict."""

    def test_flags_fold_into_patch_payload(self):
        client, config_file = _make_client()
        try:
            mock_http = MagicMock()
            mock_http.request.return_value = _make_mock_response(
                200, {"id": 1, "key": "mykey", "role_names": [], "metadata_warnings": []}
            )
            client._http = mock_http
            args = MagicMock()
            args.key = "mykey"
            args.metadata = None
            args.shape = "ssh-key"
            args.usage = "ssh -i {secret_path} {user}@{host} cmd"
            result = cmd_update_metadata(client, args)
            assert result == 0
            calls = [c for c in mock_http.request.call_args_list if c[0][0] == "PATCH"]
            assert len(calls) == 1
            assert calls[0][1]["json"] == {
                "metadata": {"shape": "ssh-key", "usage": "ssh -i {secret_path} {user}@{host} cmd"}
            }
        finally:
            client.close()
            config_file.unlink()

    def test_nothing_to_update_fails_loudly(self, capsys):
        client, config_file = _make_client()
        try:
            mock_http = MagicMock()
            client._http = mock_http
            args = MagicMock()
            args.key = "mykey"
            args.metadata = None
            args.shape = None
            args.usage = None
            assert cmd_update_metadata(client, args) == 1
            assert "Nothing to update" in capsys.readouterr().err
            assert mock_http.request.call_count == 0
        finally:
            client.close()
            config_file.unlink()

    def test_warnings_from_patch_surfaced(self, capsys):
        client, config_file = _make_client()
        try:
            mock_http = MagicMock()
            mock_http.request.return_value = _make_mock_response(
                200,
                {
                    "id": 1,
                    "key": "mykey",
                    "role_names": [],
                    "metadata_warnings": ["usage template has unknown placeholder '{port}'"],
                },
            )
            client._http = mock_http
            args = MagicMock()
            args.key = "mykey"
            args.metadata = ["usage=tool -f {secret_path} --port {port}"]
            args.shape = None
            args.usage = None
            assert cmd_update_metadata(client, args) == 0
            assert "warning: usage template has unknown placeholder" in capsys.readouterr().err
        finally:
            client.close()
            config_file.unlink()


class TestCmdStoreRolesSplit:
    """--roles is comma- AND space-separated; raw comma tokens must split
    into separate roles (ticket cli-role-name-and-comma-defects, defect 2 —
    cmd_store previously passed the token(s) raw, so 'a,b' hit the server as
    ONE role name; cmd_admin_create_user already split correctly)."""

    def _stored_roles(self, roles_value):
        client, config_file = _make_client()
        try:
            mock_http = MagicMock()
            mock_http.request.return_value = _make_mock_response(201, {"id": 1, "key": "mykey", "role_names": []})
            client._http = mock_http
            result = cmd_store(client, _make_args(roles=roles_value, key_version="v1"))
            assert result == 0
            return _post_payload(mock_http)["roles"]
        finally:
            client.close()
            config_file.unlink()

    def test_comma_single_token_splits(self):
        """--roles a,b (one argv token) -> TWO roles in the payload."""
        assert self._stored_roles(["a,b"]) == ["a", "b"]

    def test_space_after_comma_strips(self):
        """--roles 'a, b' -> whitespace stripped from each name."""
        assert self._stored_roles(["a, b"]) == ["a", "b"]

    def test_single_role_unchanged(self):
        """N3: single-role form forwarded intact."""
        assert self._stored_roles(["admin"]) == ["admin"]

    def test_mixed_space_and_comma_tokens(self):
        """nargs='+': space-separated AND comma-separated tokens both split."""
        assert self._stored_roles(["a,b", "c"]) == ["a", "b", "c"]


class TestStoreUsageSurface:
    """The usage line and the failure must teach an order the parser accepts.

    Measured defect (owner dogfood 2026-12-08, venue-local ask 558): the
    auto-generated usage line presented "--roles ROLES [ROLES ...] key [value]",
    and that order misparses — the greedy nargs="+" list eats the positionals and
    the "required: key" error never names the -- rescue. The cells below pin the
    truthful surface, the rescue-naming failure, and both working forms; the
    drift guard pins the hand-carried usage line against the parser's own options.
    """

    def _store_parser(self):
        parser = create_parser()
        for action in parser._actions:
            choices = getattr(action, "choices", None)
            if isinstance(choices, dict) and "store" in choices:
                return choices["store"]
        raise AssertionError("no store subparser found")

    def test_greedy_order_error_names_the_separator(self, capsys):
        """AC2 + AC4 paired negative: revert the hint and THIS cell goes red —
        the bare argparse error never mentions --."""
        with pytest.raises(SystemExit) as ei:
            create_parser().parse_args(["store", "--roles", "admin", "mykey", "myvalue"])
        assert ei.value.code == 2
        err = capsys.readouterr().err
        assert "the following arguments are required: key" in err
        assert "separate roles from key/value with --" in err

    def test_help_presents_an_order_that_parses(self, capsys):
        """AC1: the misparsed order is not presented; the parsing order is."""
        with pytest.raises(SystemExit):
            create_parser().parse_args(["store", "--help"])
        out = capsys.readouterr().out
        assert "--roles ROLES [ROLES ...] key [value]" not in out
        assert "key [value] --roles ROLES" in out

    def test_usage_line_covers_every_store_option(self):
        """Drift guard on the hand-carried usage line: every option string the
        parser carries must appear on it. Add an option to store without adding
        it to the usage string and this goes red."""
        store = self._store_parser()
        usage = store.format_usage()
        assert not usage.startswith("usage: usage:"), "the usage string carries its own prefix"
        for action in store._actions:
            for flag in action.option_strings:
                if flag == "--help":
                    continue  # argparse renders the canonical [-h]; the check below covers it
                assert flag in usage, f"{flag} missing from the store usage line: {usage}"

    def test_hint_does_not_ride_sibling_commands(self, capsys):
        """The prog-guarded negative: `venya get` with no key produces argparse's
        bare error — the store hint must not ride a sibling's failure."""
        with pytest.raises(SystemExit) as ei:
            create_parser().parse_args(["get"])
        assert ei.value.code == 2
        err = capsys.readouterr().err
        assert "the following arguments are required: key" in err
        assert "separate roles from key/value" not in err

    def test_both_working_forms_parse(self):
        """AC3: the two forms that work today keep parsing to the same values."""
        parser = create_parser()
        a = parser.parse_args(["store", "--roles", "admin", "--", "mykey", "myvalue"])
        assert (a.key, a.value, a.roles) == ("mykey", "myvalue", ["admin"])
        b = parser.parse_args(["store", "mykey", "myvalue", "--roles", "admin"])
        assert (b.key, b.value, b.roles) == ("mykey", "myvalue", ["admin"])
