# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#5398 — a microVM create timeout must not read as a hung command.

`MicrovmCreateTimeoutError` (``strategies/microvm_strategy.py``) is a
`subprocess.TimeoutExpired` and a SIBLING of `SbxCreateTimeoutError` /
`SbxPolicyTimeoutError`, not a descendant of either. The caller's naming ladder in
`Executor._run_command_sbx` keyed on those two classes, so a create that never
produced a console inside `MICROVM_CREATE_TIMEOUT` fell to the generic branch and
the operator was told "Sandbox command timed out" — the wrong stage for a failure
that happens before any command runs, and a number that is not the bound that
fired.

These cells drive the real ladder with a fake strategy: the class named on the
exception is the only thing that decides the sentence. The paired negative is the
point — a timeout the ladder does NOT know must keep reading as a command timeout,
so the new branch narrows one class and swallows nothing else.
"""

import logging
import subprocess
from unittest.mock import MagicMock, patch

from executor.executor import Executor
from executor.strategies.microvm_strategy import (
    MICROVM_CREATE_TIMEOUT,
    MicrovmCreateTimeoutError,
    MicrovmStrategy,
)
from executor.strategies.sbx_strategy import SbxCreateTimeoutError, SbxPolicyTimeoutError, SbxStrategy


def _executor_with(strategy) -> Executor:
    ex = Executor(command_validator=MagicMock(), session_id="s-5398", injection_strategy=strategy)
    ex.http_client = None
    ex._injection_result = None
    return ex


def _run(strategy, command: str = "echo hi") -> object:
    """Drive the shipped ladder; the filter seam is not what these cells measure."""
    ex = _executor_with(strategy)
    with patch("executor.executor.filter_and_redact", side_effect=lambda o, e, s: (o, e, [], [])):
        return ex._run_command_sbx(command, [], None, None)


class TestTheMicrovmCreateWindowIsNamed:
    """The positive: the create stage and the bound that fired, in the operator's text."""

    def test_a_microvm_create_timeout_names_the_create_stage(self):
        strategy = MagicMock(spec=MicrovmStrategy)
        strategy.name.return_value = "microvm"
        strategy.create_sandbox.side_effect = MicrovmCreateTimeoutError(["qemu-system-x86_64"], MICROVM_CREATE_TIMEOUT)
        result = _run(strategy)
        assert result.exit_code == -1
        stderr = result.stderr.decode()
        assert "microVM create timed out" in stderr, stderr
        assert str(MICROVM_CREATE_TIMEOUT) in stderr, f"the bound that fired must be quoted: {stderr}"
        # The mislabel this leg retires, in both directions of the same sentence.
        assert "command timed out" not in stderr, stderr
        assert "3600" not in stderr, "the command budget must not be quoted for a create"

    def test_the_named_create_timeout_is_in_the_executors_own_journal(self, caplog):
        strategy = MagicMock(spec=MicrovmStrategy)
        strategy.name.return_value = "microvm"
        strategy.create_sandbox.side_effect = MicrovmCreateTimeoutError(["qemu-system-x86_64"], MICROVM_CREATE_TIMEOUT)
        with caplog.at_level(logging.ERROR, logger="venya.executor"):
            _run(strategy)
        lines = [r.getMessage() for r in caplog.records if "microVM CREATE timed out" in r.getMessage()]
        assert lines, [r.getMessage() for r in caplog.records]

    def test_the_relayed_outcome_is_unchanged_by_the_naming(self):
        """Naming a stage is not a new wire: still exit -1, no stdout, teardown still runs."""
        strategy = MagicMock(spec=MicrovmStrategy)
        strategy.name.return_value = "microvm"
        strategy.create_sandbox.side_effect = MicrovmCreateTimeoutError(["qemu-system-x86_64"], MICROVM_CREATE_TIMEOUT)
        result = _run(strategy)
        assert result.stdout == b""
        assert result.exit_code == -1
        strategy.execute_command.assert_not_called()
        assert strategy.remove_sandbox.call_count == 1, "the #406 teardown still runs once"


class TestTheNewBranchSwallowsNothingElse:
    """The negative, and the reason this leg is not a widening: every other timeout keeps
    the sentence it has today."""

    def test_a_bare_command_timeout_still_reads_as_a_command_timeout(self):
        strategy = MagicMock(spec=MicrovmStrategy)
        strategy.name.return_value = "microvm"
        strategy.execute_command.side_effect = subprocess.TimeoutExpired(["qemu-system-x86_64"], 3600)
        result = _run(strategy)
        stderr = result.stderr.decode()
        assert "Sandbox command timed out after 3600 seconds" in stderr, stderr
        assert "create" not in stderr, stderr

    def test_an_unrelated_timeout_expired_subclass_is_not_claimed(self):
        """A timeout the ladder does not know names no stage — it stays the command lane."""

        class OtherCreateTimeout(subprocess.TimeoutExpired):
            pass

        strategy = MagicMock(spec=MicrovmStrategy)
        strategy.name.return_value = "microvm"
        strategy.create_sandbox.side_effect = OtherCreateTimeout(["qemu-system-x86_64"], 30)
        stderr = _run(strategy).stderr.decode()
        assert "Sandbox command timed out after 30 seconds" in stderr, stderr
        assert "microVM" not in stderr, stderr

    def test_the_sbx_create_and_policy_lanes_keep_their_own_sentences(self):
        """The #639/#696 naming is untouched by this branch: same classes, same text."""
        sbx = MagicMock(spec=SbxStrategy)
        sbx.name.return_value = "sbx"
        sbx.create_sandbox.side_effect = SbxCreateTimeoutError(["sbx", "create"], 240)
        stderr = _run(sbx).stderr.decode()
        assert "Sandbox create timed out after 240 seconds" in stderr, stderr
        assert "microVM" not in stderr, stderr

        # The policy lane is the strategy's own call inside the guarded region, so the
        # exception arrives on `apply_network_policy` exactly as the shipped site raises it.
        policy = MagicMock(spec=SbxStrategy)
        policy.name.return_value = "sbx"
        policy.apply_network_policy.side_effect = SbxPolicyTimeoutError(["sbx", "policy"], 30)
        stderr = _run(policy).stderr.decode()
        assert "egress policy apply timed out after 30 seconds" in stderr, stderr
        assert "microVM" not in stderr, stderr
        policy.execute_command.assert_not_called(), "the fail-closed half: no command ran"
