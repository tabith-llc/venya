# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Tests for the `venya run` exit-code gate (#922 finding 13).

`cmd_run` read the executor's reply with `.get("exit_code", 0)`, so a reply
carrying `"exit_code": null` — or no `exit_code` field at all — read as success,
and a value outside 0..255 reached `sys.exit`, where Python masks it modulo 256
or raises. The caller's next action was decided by a value nobody checked.

The gate requires an `int` in 0..255 (a `bool` is not one: JSON `true` is not an
exit code) and refuses everything else with a named sentence on stderr and a
nonzero rc. Per root §2 every refusal here has its paired negative: the valid
code still passes through untouched, so the fix cannot pass by refusing
everything.
"""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from venya_cli.commands import cmd_run

# The refusal path must not read the host's executor.toml: the control guarantees
# its own inputs (root AGENTS.md §1).
_ABSENT_TOML = patch("venya_cli.commands.EXECUTOR_TOML_PATH", "/nonexistent/executor.toml")


def _args():
    return SimpleNamespace(command_args=["/bin/echo", "hi"], executor_id="exec-1", secrets=[])


def _client(execute_reply):
    client = MagicMock()
    client.post.side_effect = [
        {"session_id": "s1"},  # session create
        execute_reply,  # execute
    ]
    return client


class TestTheGateRefusesWhatItCannotVerify:
    """The negative half: every shape the old `.get(..., 0)` read as a number."""

    @pytest.mark.parametrize(
        "reply, named",
        [
            ({"exit_code": None, "stdout": "ok"}, "null"),
            ({"exit_code": "0", "stdout": "ok"}, "str"),
            ({"exit_code": 256, "stdout": "ok"}, "256"),
            ({"exit_code": -1, "stdout": "ok"}, "-1"),
            ({"stdout": "ok"}, "no exit_code"),
            ({"exit_code": True, "stdout": "ok"}, "bool"),
            ({"exit_code": 3.0, "stdout": "ok"}, "float"),
        ],
        ids=["null", "string", "too-large", "negative", "missing-key", "bool", "float"],
    )
    def test_an_unverifiable_code_is_refused_with_a_named_sentence(self, reply, named, capsys):
        client = _client(reply)
        with _ABSENT_TOML:
            rc = cmd_run(client, _args())
        assert rc == 1, rc
        err = capsys.readouterr().err
        assert "exit_code" in err, err
        assert named in err, err
        # The refusal is a CLI error, not a traceback, and never a success line.
        out = capsys.readouterr().out
        assert "Command exited with code" not in out
        assert "Traceback" not in err

    def test_the_refusal_names_the_executor(self, capsys):
        """#712 AC2 rides on every answer, refusals included: 'which box' is the
        question an operator asks precisely when the call did not work."""
        client = _client({"exit_code": None})
        with _ABSENT_TOML:
            rc = cmd_run(client, _args())
        assert rc == 1
        assert "(executor=exec-1)" in capsys.readouterr().err


class TestTheValidCodePassesThroughUntouched:
    """The paired negative: a gate that refuses everything would pass the cells
    above, so the positive half is the bar."""

    @pytest.mark.parametrize("code", [0, 1, 127, 255])
    def test_a_valid_code_is_returned_as_the_verb_returns_it(self, code, capsys):
        client = _client({"exit_code": code, "stdout": "ok", "stderr": "", "masked_count": 0})
        with _ABSENT_TOML:
            rc = cmd_run(client, _args())
        assert rc == code
        out = capsys.readouterr().out
        assert f"Command exited with code: {code} (executor=exec-1)" in out

    def test_zero_is_still_a_success_and_not_a_refusal(self, capsys):
        """The shape the defect hid behind: 0 must keep meaning success, and the
        refusal sentence must not appear for it."""
        client = _client({"exit_code": 0, "stdout": "ok", "stderr": "", "masked_count": 0})
        with _ABSENT_TOML:
            rc = cmd_run(client, _args())
        assert rc == 0
        captured = capsys.readouterr()
        assert "Error" not in captured.err
        assert "Command exited with code: 0" in captured.out
