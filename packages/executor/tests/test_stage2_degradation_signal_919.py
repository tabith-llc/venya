# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""The Stage-2 degradation signal (#919, finding H-B).

At the base face any exception from `_send_to_stage2` was caught, logged, and
the run returned Stage-1-masked output AS IF filtered: `CommandResult` carried
no degradation field and no audit event distinguished a Stage-2-filtered run
from a Stage-1-only one. The pre-fix control (`/tmp/tabichat/stage2-control-
5205.py`, leg 5205 report) ran at the base and recorded exactly that silence —
the control that returns the opposite of these cells' assertions.

The fix keeps the Stage-1 fallback (better than none) and adds the signal on
two sides: the INTERNAL `CommandResult.stage2_filter_failed` field (the relay
wire is frozen — venya_contract's freeze policy makes even an added wire field
a coordinated two-sided deploy — so the flag does NOT ride the wire body) and
the named audit event `stage2_filter_failed`, which the forwarder spools and
the core writes to the trail.

Paired negatives (root §2): every failure cell asserts the signal FIRED and the
Stage-1 output KEPT; the healthy cell asserts NOTHING fired. A cell that only
asserted "not crashed" would pass on the base face too.
"""

import base64
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from executor.audit import EVENT_TYPES
from executor.command_validator import CommandValidator
from executor.executor import CommandResult, Executor

SECRET = "SUP3RSECRET"  # pragma: allowlist secret — TEST value, never real
STAGE1_STDOUT = b"hello [REDACTED:z1z1z1z1] " + SECRET.encode()


@pytest.fixture()
def executor() -> Executor:
    """sbx-independent, house shape from test_stage2_refusal_adopt_452."""
    e = Executor(
        command_validator=CommandValidator(),
        session_id="test-session-919",
        injection_strategy=MagicMock(),
    )
    e.audit_logger = MagicMock()
    return e


def _run_failure(executor: Executor, post_side_effect=None, post_return=None):
    executor.http_client = MagicMock()
    if post_side_effect is not None:
        executor.http_client.post.side_effect = post_side_effect
    else:
        executor.http_client.post.return_value = post_return
    with patch(
        "executor.executor.filter_and_redact",
        return_value=(STAGE1_STDOUT, b"", ["z1z1z1z1"], []),
    ):
        return executor._filter_and_build_result(
            command="echo hi",
            exit_code=0,
            stdout=b"raw",
            stderr=b"",
            injections=[SimpleNamespace(secret_id="1", value=SECRET.encode())],
        )


def _healthy_response():
    r = MagicMock()
    r.status_code = 200
    r.json.return_value = {
        "stdout": base64.b64encode(b"hello [REDACTED:z1z1z1z1] world").decode(),
        "stderr": base64.b64encode(b"").decode(),
        "masked_hashes": ["z1z1z1z1"],
    }
    return r


class TestStage2DegradationSignal919:
    def test_event_type_is_in_the_vocabulary(self):
        """The emit path drops an unknown type with a warning, so the vocabulary
        entry is load-bearing — the same assertion shape the #805/#1424 cells use."""
        assert "stage2_filter_failed" in EVENT_TYPES

    def test_unreachable_stage2_carries_flag_and_event_and_keeps_stage1(self, executor):
        result = _run_failure(executor, post_side_effect=ConnectionError("server down"))
        assert result.stage2_filter_failed is True
        assert result.stdout == STAGE1_STDOUT  # the fallback is KEPT, not replaced
        emits = executor.audit_logger.emit.call_args_list
        assert len(emits) == 1
        assert emits[0].args[0] == "stage2_filter_failed"
        assert emits[0].kwargs == {"error_class": "ConnectionError"}

    def test_non200_stage2_carries_flag_and_event(self, executor):
        resp = MagicMock()
        resp.status_code = 404
        resp.json.return_value = {"detail": "no such session"}
        result = _run_failure(executor, post_return=resp)
        assert result.stage2_filter_failed is True
        emits = executor.audit_logger.emit.call_args_list
        assert len(emits) == 1
        assert emits[0].args[0] == "stage2_filter_failed"
        assert emits[0].kwargs == {"error_class": "RuntimeError"}

    def test_the_event_carries_the_class_and_never_the_message(self, executor):
        """A bad Stage-2 body is exactly the case that can contain raw output
        material, and an exception message may echo it — the event carries the
        class name only."""

        class BadBody(Exception):
            def __init__(self):
                super().__init__(f"leaky message carrying {SECRET}")

        _run_failure(executor, post_side_effect=BadBody())
        kwargs = executor.audit_logger.emit.call_args_list[0].kwargs
        assert kwargs == {"error_class": "BadBody"}
        assert SECRET not in str(kwargs)

    def test_healthy_stage2_fires_nothing(self, executor):
        result = _run_failure(executor, post_return=_healthy_response())
        assert result.stage2_filter_failed is False
        executor.audit_logger.emit.assert_not_called()
        assert result.stdout == b"hello [REDACTED:z1z1z1z1] world"

    def test_no_audit_logger_still_carries_the_flag(self, executor):
        """The emit guard: a session without an audit logger degrades the trail,
        never the run — the flag survives the missing logger."""
        executor.audit_logger = None
        result = _run_failure(executor, post_side_effect=ConnectionError("server down"))
        assert result.stage2_filter_failed is True
        assert result.stdout == STAGE1_STDOUT

    def test_default_result_is_clean(self):
        """The positive path is unchanged: a result nobody marks reads clean."""
        result = CommandResult(command="echo hi", exit_code=0, stdout=b"x", stderr=b"", masked_secret_ids=[])
        assert result.stage2_filter_failed is False
