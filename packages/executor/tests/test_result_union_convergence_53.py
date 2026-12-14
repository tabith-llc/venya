"""Phase 2 convergence lock for #53 option 2 — the result-union type is CommandResult.

Design §3.2 / drafter Q3: the result shape converges and is locked with regression
tests run against the SBX path FIRST; only then does the ABC widen. The type is the
one the executor already builds for BOTH faces — status (``exit_code``), stdout/stderr
byte payloads after stage-1 redaction, and the hint fields (masked ids, truncation
accounting, egress read-back) — and both construction sites (direct path, sandbox
path) route through ``Executor._filter_and_build_result``.

These cells pin that shape and those semantics against the sandbox path using the
stand-in-engine pattern the 639 cells established (``MagicMock(spec=SbxStrategy)``
passes the run-path type guard without a live sbx). A widened seam that changes the
type the relay consumes turns one of these red. Paired negatives ride every gate
cell (root §2).

venya_filter must be present for the masking cells to be load-bearing; where the
extension is absent the masking cell skips by the module's own guard and says so.
"""

import dataclasses
import inspect
import logging
import secrets
import subprocess
from unittest.mock import MagicMock

import pytest

from executor.bundles import SecretBundle
from executor.egress_filter import ProxyEgressDenial
from executor.executor import (
    MAX_OUTPUT_BYTES,
    CommandResult,
    Executor,
)
from executor.strategies.sbx_strategy import SbxStrategy

CANARY = b"b0-53-convergence-canary-VALUE"
EXPECTED_FIELDS = frozenset(
    {
        "command",
        "exit_code",
        "stdout",
        "stderr",
        "masked_secret_ids",
        "output_truncated",
        "original_stdout_size",
        "original_stderr_size",
        "egress_denied",
        "egress_denied_host",
        "egress_log_unreadable",
        # #919 (absorbed from the dev-sync at 75b3295a): stage 2 degradation now speaks on
        # the result. Set inside the shared _filter_and_build_result, so both faces carry it.
        "stage2_filter_failed",
    }
)


def _bundle(secret_id: str, value: bytes) -> SecretBundle:
    return SecretBundle(secret_id=secret_id, value=value, wrapped_value=value)


def _strategy(
    stdout: bytes = b"",
    stderr: bytes = b"",
    returncode: int = 0,
    denial: object | None = None,
    unreadable: bool = False,
) -> MagicMock:
    """A stand-in SbxStrategy: passes the run-path guard, answers every contract
    row the path calls, and returns the bytes this cell wants converted."""
    strategy = MagicMock(spec=SbxStrategy)
    strategy.execute_command.return_value = subprocess.CompletedProcess(
        args=[], returncode=returncode, stdout=stdout, stderr=stderr
    )
    strategy.remove_sandbox.return_value = 0
    strategy.egress_denial = denial
    strategy.egress_log_unreadable = unreadable
    return strategy


def _executor(strategy: MagicMock) -> Executor:
    ex = Executor(command_validator=MagicMock(), session_id="s-53", injection_strategy=strategy)
    ex.http_client = None  # stage 2 out of scope here; stage 1 is the lock's subject
    ex._injection_result = None
    return ex


def _run_sandbox_path(strategy: MagicMock, injections: list) -> CommandResult:
    return _executor(strategy)._run_command_sbx("echo probe", injections, None, None)


class TestTheUnionTypeIsLocked:
    def test_the_field_set_is_the_contract(self):
        names = frozenset(f.name for f in dataclasses.fields(CommandResult))
        assert names == EXPECTED_FIELDS

    def test_the_payloads_are_bytes_not_str(self):
        annotations = {f.name: f.type for f in dataclasses.fields(CommandResult)}
        assert annotations["stdout"] is bytes
        assert annotations["stderr"] is bytes


class TestTheSandboxFaceConvertsThroughTheSharedPath:
    def test_a_canary_in_sandbox_output_comes_back_masked(self):
        payload = b"prefix " + CANARY + b" suffix"
        result = _run_sandbox_path(_strategy(stdout=payload), [_bundle("s1", CANARY)])
        assert b"[REDACTED:s1]" in result.stdout
        assert CANARY not in result.stdout
        assert result.masked_secret_ids == ["s1"]
        assert result.exit_code == 0

    def test_the_paired_negative_no_secret_means_no_masking(self):
        payload = b"prefix " + CANARY + b" suffix"
        result = _run_sandbox_path(_strategy(stdout=payload), [])
        assert result.stdout == payload
        assert result.masked_secret_ids == []


class TestTruncationAccounting:
    def test_over_cap_output_is_capped_with_the_true_sizes(self):
        payload = b"x" * (MAX_OUTPUT_BYTES + 1000)
        result = _run_sandbox_path(_strategy(stdout=payload), [])
        assert result.output_truncated is True
        assert result.original_stdout_size == MAX_OUTPUT_BYTES + 1000
        assert len(result.stdout) == MAX_OUTPUT_BYTES
        assert b"OUTPUT TRUNCATED" in result.stdout

    def test_the_paired_negative_under_cap_is_untouched(self):
        payload = b"short"
        result = _run_sandbox_path(_strategy(stdout=payload), [])
        assert result.output_truncated is False
        assert result.stdout == payload
        assert result.original_stdout_size == len(payload)


class TestEgressHintsRideTheResult:
    def test_a_recorded_denial_reaches_the_result(self):
        denial = ProxyEgressDenial(host="evil.example", reason="policy", hits=1)
        result = _run_sandbox_path(_strategy(stdout=b"ok", denial=denial), [])
        assert result.egress_denied is True
        assert result.egress_denied_host == "evil.example"
        assert result.egress_log_unreadable is False

    def test_the_paired_negative_unreadable_is_not_a_denial(self):
        # #805 letter A: a statement about the instrument never feeds the denial pair.
        result = _run_sandbox_path(_strategy(stdout=b"ok", unreadable=True), [])
        assert result.egress_log_unreadable is True
        assert result.egress_denied is False
        assert result.egress_denied_host == ""


class TestBothFacesShareOneConversion:
    def test_both_construction_sites_route_through_the_shared_method(self):
        # Structural lock, brittle by design: a second execution face that builds
        # its result some other way turns this red, which is the point — the
        # widened seam must not grow a private result shape.
        source = inspect.getsource(Executor)
        assert source.count("self._filter_and_build_result(") == 2

    def test_the_shared_method_returns_the_union_type(self):
        signature = inspect.signature(Executor._filter_and_build_result)
        assert signature.return_annotation is CommandResult


@pytest.fixture
def per_run_canary() -> bytes:
    """Amendment 7's carrier channel, resolved: the canary material is a
    synthetic value GENERATED PER RUN, and the fixture owns the raw value —
    no real secret is ever the canary, and a reader of a published record
    cannot mistake the material for recorded production data."""
    return b"b7-canary-" + secrets.token_hex(8).encode()


class TestTheMaskingPairCarriesTheStderrFaceAndTheJournal:
    """The design §6 masking pair, completed: the stdout face is locked above;
    these cells carry the faces the tree did not — the canary through STDERR,
    the raw value absent from every journal line, and the per-run synthetic
    canary amendment 7 names."""

    def test_a_per_run_canary_in_stdout_and_stderr_comes_back_masked_on_both_faces(self, per_run_canary):
        payload = b"prefix " + per_run_canary + b" suffix"
        result = _run_sandbox_path(_strategy(stdout=payload, stderr=payload), [_bundle("s1", per_run_canary)])
        assert b"[REDACTED:s1]" in result.stdout
        assert b"[REDACTED:s1]" in result.stderr
        assert per_run_canary not in result.stdout
        assert per_run_canary not in result.stderr
        assert result.masked_secret_ids == ["s1"]

    def test_the_paired_negative_no_bundle_means_the_per_run_canary_passes_through_both_faces(self, per_run_canary):
        # The instrument can return the opposite answer: with no bundle the
        # same per-run canary rides through BOTH streams unmasked, so the cell
        # above cannot pass by the masker quietly doing nothing.
        payload = b"prefix " + per_run_canary + b" suffix"
        result = _run_sandbox_path(_strategy(stdout=payload, stderr=payload), [])
        assert result.stdout == payload
        assert result.stderr == payload
        assert result.masked_secret_ids == []

    def test_the_raw_canary_reaches_no_journal_line_while_the_id_is_named(self, per_run_canary, caplog):
        payload = b"prefix " + per_run_canary + b" suffix"
        with caplog.at_level(logging.DEBUG):
            # The control first: a token with a different name IS captured on
            # this channel, so the absence assertion below cannot pass by the
            # capture being dead. An instrument that could return the opposite
            # answer before recording the empty result.
            logging.getLogger("venya.executor").debug("b7-journal-control-channel")
            result = _run_sandbox_path(_strategy(stdout=payload, stderr=payload), [_bundle("s1", per_run_canary)])
        assert b"[REDACTED:s1]" in result.stdout
        logged = b" ".join(record.getMessage().encode("utf-8", "replace") for record in caplog.records)
        assert (
            b"b7-journal-control-channel" in logged
        ), "caplog is not carrying this logger — the absence face would be vacuous"
        assert per_run_canary not in logged, "a journal line carries the raw canary — names and counts only"
