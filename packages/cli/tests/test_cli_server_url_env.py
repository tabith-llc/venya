# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Truth table for run_command's server-URL resolution (flag > env > config),
plus the help-wording pin for the same precedence.

Ticket cli-server-url-env-ignored: `--server-url`'s help text promised
"default: from config or VENYA_SERVER_URL" and the installer banner's
headless instruction (commands.py, `sudo VENYA_SERVER_URL=... venya admin
executor-enroll`) drives the CLI purely by env -- but run_command only ever
read the argparse flag, falling through to the config.json default
(http://localhost:8000). First physical touch on a headless core died with
Errno 111 Connection refused. Only the revoke-admin-cert handler had its own
env fallback (flag > env > config); this pins the same precedence at the
single chokepoint every command flows through.

The load-bearing negative: an explicit --server-url flag must beat the env
var, and an EMPTY env var must be treated as unset (fall through to config).

#742 AC4: the help family carried two dialects and the older one
mis-ordered the precedence against the code ("from config or
VENYA_SERVER_URL"). The wording cells below pin the derived order on the
live parser, so the help cannot drift back to a mis-ordered sentence.
"""

import argparse
import os
import re
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from venya_cli.cli import create_parser
from venya_cli.commands import run_command


def _resolve(*, flag=None, env=None):
    """Drive run_command; return the server_url it passes to APIClient."""
    client = MagicMock()
    client.config.access_token = "tok"  # skip the auth gate; not under test
    client.has_admin_mtls = False
    args = SimpleNamespace(command="admin", server_url=flag, user_id=None)
    environ = {} if env is None else {"VENYA_SERVER_URL": env}
    with (
        patch("venya_cli.commands.APIClient", return_value=client) as mock_client,
        patch("venya_cli.commands.cmd_admin", return_value=0),
        patch.dict(os.environ, environ, clear=True),
    ):
        rc = run_command(args)
    assert rc == 0
    return mock_client.call_args.kwargs.get("server_url")


class TestServerUrlEnvResolution:
    def test_env_used_when_no_flag(self):
        """THE FIX: VENYA_SERVER_URL reaches APIClient when no flag is given."""
        assert _resolve(env="https://venya-core-1") == "https://venya-core-1"

    def test_flag_beats_env(self):
        """LOAD-BEARING NEGATIVE: explicit --server-url wins over the env."""
        assert _resolve(flag="https://flag.example", env="https://env.example") == "https://flag.example"

    def test_neither_passes_none(self):
        """No flag, no env -> None: APIClient falls back to config.json, unchanged."""
        assert _resolve() is None

    def test_empty_env_treated_as_unset(self):
        """VENYA_SERVER_URL='' must not become the server URL."""
        assert _resolve(env="") is None


def _resolve_exec(*, core_flag=None, env=None):
    """Drive run_command for the exec-register shape (flag dest=core_url);
    return the server_url it passes to APIClient."""
    client = MagicMock()
    client.config.access_token = "tok"  # skip the auth gate; not under test
    client.has_admin_mtls = False
    fields = {"command": "exec", "exec_command": "register"}
    if core_flag is not None:
        fields["core_url"] = core_flag
    args = SimpleNamespace(**fields)
    environ = {} if env is None else {"VENYA_SERVER_URL": env}
    with (
        patch("venya_cli.commands.APIClient", return_value=client) as mock_client,
        patch("venya_cli.commands.cmd_exec_group", return_value=0),
        patch.dict(os.environ, environ, clear=True),
    ):
        rc = run_command(args)
    assert rc == 0
    return mock_client.call_args.kwargs.get("server_url")


class TestExecRegisterCoreUrlAlias387:
    """#387: the exec-family parsers bind --core-url to dest=core_url, so the
    chokepoint must read that alias too — otherwise `exec register`'s
    post-save verify call silently targets the config default (Errno 111 on
    config-less hosts) while the CSR POST went to the flag URL."""

    def test_core_url_flag_reaches_client(self):
        """THE FIX: --core-url (dest=core_url) becomes the client base URL."""
        assert _resolve_exec(core_flag="https://venya-core-3") == "https://venya-core-3"

    def test_core_url_beats_env(self):
        """Paired negative: the explicit flag outranks VENYA_SERVER_URL."""
        assert _resolve_exec(core_flag="https://flag.example", env="https://env.example") == "https://flag.example"

    def test_no_flag_passes_none_config_path_unchanged(self):
        """Control: no --core-url anywhere -> None, APIClient falls back to
        config.json exactly as before this fix."""
        assert _resolve_exec() is None

    def test_empty_core_url_treated_as_unset(self):
        """--core-url '' must not become the server URL (empty = unset)."""
        assert _resolve_exec(core_flag="") is None


# #742 AC4: the derived order, read from the run_command chokepoint (commands.py):
# explicit flag > VENYA_SERVER_URL > config.json, with executor.toml as a fourth
# link ONLY for the exec verbs in _EXEC_URL_TOML_VERBS (audit, list, availability)
# and only when no flag, env, or written config.json answered. The help strings
# must say exactly that — one sentence, the toml clause present only where the
# code reads the toml.
_OLD_DIALECT = "from config or VENYA_SERVER_URL"
_APPROVED_RE = re.compile(r"^Core server URL \(default: VENYA_SERVER_URL, then config\.json(, then executor\.toml)?\)$")
_TOML_VERB_PATHS = {("exec", "audit"), ("exec", "list"), ("exec", "availability")}


def _server_url_flags():
    """Walk the live parser; yield (path, help) for every --server-url/--core-url flag."""

    def walk(parser, path):
        for action in parser._actions:
            if isinstance(action, argparse._SubParsersAction):
                for name, sub in action.choices.items():
                    yield from walk(sub, path + (name,))
            elif action.dest in ("server_url", "core_url") and action.help:
                yield path, action.help

    yield from walk(create_parser(), ())


def _family_flags():
    """The "Core server URL (default: ...)" sentence family only — `run` carries
    an adjacent "Server URL override (default: from config)" wording that is a
    different sentence and outside the #742 family."""
    for path, help_text in _server_url_flags():
        if help_text.startswith("Core server URL (default:"):
            yield path, help_text


class TestServerUrlHelpWording742:
    def test_old_dialect_gone(self):
        """Negative: the mis-ordered dialect appears on no flag anywhere."""
        for path, help_text in _server_url_flags():
            assert _OLD_DIALECT not in help_text, f"old dialect survives at {path}"

    def test_family_is_not_vacuous(self):
        """Control: the walk finds the family it is meant to pin.
        A walker that yields nothing would pass every cell above vacuously."""
        assert len(list(_family_flags())) == 8, "expected 8 family flags (5 rewritten + 3 toml verbs)"

    def test_every_family_flag_matches_the_derived_order(self):
        """Positive: each family help is the one approved sentence."""
        for path, help_text in _family_flags():
            assert _APPROVED_RE.match(help_text), f"wording off-family at {path}: {help_text!r}"

    def test_toml_clause_only_on_the_toml_verbs(self):
        """Paired negative: executor.toml is named exactly where the code reads it."""
        for path, help_text in _family_flags():
            has_toml = "executor.toml" in help_text
            assert has_toml == (path in _TOML_VERB_PATHS), f"toml clause mismatch at {path}"

    def test_no_config_before_env_variant(self):
        """Negative: a fabricated config-before-env order appears nowhere."""
        for path, help_text in _server_url_flags():
            assert "config.json, then VENYA_SERVER_URL" not in help_text, f"reversed order at {path}"
            assert "config or VENYA_SERVER_URL" not in help_text, f"reversed order at {path}"
