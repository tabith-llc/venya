# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#670 note 2 — the init slot lock is operator-legible on the CLI face, not only in the server log.

The server's lock message names what locked and how to proceed; the CLI must
CARRY it to the operator and restate the path as the command line it is. The
message is DERIVED from the server route module (the cli suite may import the
server package — house precedent, ``test_cli_set_policy_payload.py``), so a
re-worded lock reddens this cell instead of letting the CLI branch pattern-match
a stale phrase.

The paired negative is the branch order: the lock branch must not swallow the
shipped ``already initialized`` and ``pending enrollment`` branches — a stub
raising each of those texts must still reach its own handling.
"""

from types import SimpleNamespace

from server.routes.init import INIT_SUPERSEDE_LOCK_DETAIL
from venya_cli import fido2_client as fc
from venya_cli.commands import cmd_init


def _make_raiser(message: str):
    class _Stub:
        def __init__(self, *args, **kwargs):
            pass

        def register(self, user_id=None, timeout=None):
            raise fc.Fido2ClientError(message)

    return _Stub


def _args(user_id="alice"):
    return SimpleNamespace(user_id=user_id, installation_reset=False, skip_migrations=False)


def _client():
    return SimpleNamespace(config=SimpleNamespace(server_url="https://core.example.com", ca_path=None))


def _run_init(monkeypatch, capsys, message):
    monkeypatch.setattr(fc, "Fido2Auth", _make_raiser(message))
    rc = cmd_init(_client(), _args())
    return rc, capsys.readouterr()


class TestTheLockReachesTheOperator:
    def test_the_lock_message_and_the_command_line_are_printed(self, monkeypatch, capsys):
        rc, out = _run_init(monkeypatch, capsys, INIT_SUPERSEDE_LOCK_DETAIL)
        assert rc == 1
        err = out.err
        # What locked — the server's own sentence, carried verbatim.
        assert "locked" in err.lower(), err
        assert "churn bound" in err, err
        # How to proceed — the path, restated as the command line it is.
        assert "venya init alice --installation-reset" in err, err
        # And its cost, on the CLI face.
        assert "deletes every credential" in err, err

    def test_the_shipped_branches_still_answer_their_own_texts(self, monkeypatch, capsys):
        """Paired negative: the lock branch is FIRST in the chain, so it must not
        swallow the two shipped patterns — each of their texts still reaches its
        own handling (and neither prints the reset command line the lock branch adds)."""
        rc, out = _run_init(monkeypatch, capsys, "Core already initialized with admin 'x'.")
        assert rc == 1
        assert "already initialized" in out.err.lower()
        assert "--installation-reset" not in out.err, "the lock branch swallowed the initialized 409"

        rc, out = _run_init(monkeypatch, capsys, "A pending enrollment exists for 'admin1'. Reset required.")
        assert rc == 1
        assert "pending enrollment" in out.err.lower()
        assert "step 1 locked" not in out.err.lower()


class TestTheCellCanFail:
    def test_a_generic_error_still_takes_the_generic_branch(self, monkeypatch, capsys):
        """The falsifier: a text that matches NOTHING in the chain prints the
        generic failure and adds no command line — so the two branches above are
        not passing because everything lands there."""
        rc, out = _run_init(monkeypatch, capsys, "Something unrelated went wrong.")
        assert rc == 1
        assert "FIDO2 registration failed" in out.err
        assert "--installation-reset" not in out.err
