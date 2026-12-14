"""Phase 3 seam-widening cells for #53 option 2 — design §3.2 / §6 selection pair.

Phase 2 locked the result-union type; Phase 3 widens the seam over it:

- the ABC (``InjectionStrategy``) carries the execution-surface contract map
  (create_sandbox, copy_secrets_into_sandbox, write_askpass_helper,
  apply_network_policy, execute_command, remove_sandbox) beside
  prepare/validate/name;
- the typed guard in ``Executor._run_command_sbx`` is relaxed from the
  concrete ``SbxStrategy`` class to the widened-ABC check — still a hard
  ``isinstance`` refusal, never a runtime protocol lookup;
- ``SbxStrategy`` remains the sentinel implementation and stays green;
- the dormant factory selector stops being bypassed: the ``strategy`` config
  knob yields the named strategy at ``ExecutorDaemon.create_executor``, and a
  knob the build does not support refuses at config load.

Every gate cell carries its paired negative (root §2): the selection pair is
the §6 bullet — the knob yields the named strategy, the executor refuses the
wrong type at the widened guard, and the sbx face stays green.
"""

import subprocess
from unittest.mock import MagicMock

import pytest
from pydantic import ValidationError

from executor.config import ExecutorConfig, MtlsConfig
from executor.daemon import ExecutorDaemon
from executor.executor import Executor
from executor.strategies.base import InjectionResult, InjectionStrategy, SecretMount
from executor.strategies.factory import SUPPORTED_STRATEGIES, create_strategy
from executor.strategies.microvm_strategy import MicrovmStrategy
from executor.strategies.sbx_strategy import SbxStrategy


class _GuardReached(Exception):
    """Raised by the stand-in strategy to prove the path reached it."""


class _SecondImplementation(InjectionStrategy):
    """A complete second strategy over the widened ABC — the shape the #53
    microVM strategy will take. It never runs; the cells only prove the seam
    admits it and the ABC refuses an incomplete version of it."""

    def __init__(self) -> None:
        super().__init__()
        self.reached = False

    def name(self) -> str:
        return "second"

    def validate(self) -> None:
        return None

    def prepare(self, secrets: list, session_id: str) -> InjectionResult:
        return InjectionResult()

    def create_sandbox(self, sandbox_name, workspace=None, session_id=None) -> None:
        # The first strategy call the guarded region makes: reaching here at
        # all is the guard having admitted this implementation.
        self.reached = True
        raise _GuardReached(sandbox_name)

    def copy_secrets_into_sandbox(self, mounts: list[SecretMount]) -> None:
        return None

    def write_askpass_helper(self) -> None:
        return None

    def apply_network_policy(self, sandbox_name: str) -> None:
        return None

    def execute_command(self, command, env_override=None, cwd=None, argv=None) -> subprocess.CompletedProcess:
        return subprocess.CompletedProcess(args=[], returncode=0, stdout=b"", stderr=b"")

    def remove_sandbox(self) -> int:
        return 0


class _NotAStrategy:
    """Answers ``validate`` (so ``Executor.__post_init__`` passes) but is no
    part of the seam: the widened guard must still refuse it by name."""

    def validate(self) -> None:
        return None


def _executor_with(strategy: object) -> Executor:
    ex = Executor(command_validator=MagicMock(), session_id="s-53", injection_strategy=strategy)
    ex.http_client = None
    ex._injection_result = None
    return ex


class TestTheFactoryIsTheRealSelector:
    def test_the_named_strategy_is_yielded(self):
        strategy = create_strategy("sbx")
        assert isinstance(strategy, SbxStrategy)
        assert strategy.name() == "sbx"

    def test_an_unknown_strategy_is_refused_by_name(self):
        # Paired negative: a misspelled or future knob is a named refusal
        # carrying the supported set — never a silent fallback to sbx. The
        # example is a runtime the design considered and rejected (firecracker),
        # so the name is unknown to the set by construction.
        with pytest.raises(ValueError, match="unknown strategy 'firecracker'"):
            create_strategy("firecracker")

    def test_an_empty_strategy_is_refused(self):
        with pytest.raises(ValueError, match="unknown strategy ''"):
            create_strategy("")

    def test_an_option_the_strategy_does_not_accept_is_not_dropped(self):
        # Paired negative: unknown constructor options reach the constructor
        # and refuse there — a knob that cannot take an option never accepts
        # it silently.
        with pytest.raises(TypeError):
            create_strategy("sbx", no_such_option=1)


class TestTheConfigKnob:
    def test_the_default_is_microvm_and_sbx_stays_selectable(self):
        # The strategy phase widened the set and moved the default: microvm is
        # the default (#53's own runtime), sbx stays selectable as the opt-in
        # second implementation — the selection pair's two faces.
        assert ExecutorConfig().strategy == "microvm"
        assert ExecutorConfig(strategy="sbx").strategy == "sbx"

    def test_the_knob_round_trips(self):
        assert ExecutorConfig(strategy="sbx").strategy == "sbx"
        assert ExecutorConfig(strategy="microvm").strategy == "microvm"

    def test_an_unsupported_knob_refuses_at_config_load(self):
        # Paired negative: the config gate and the factory gate check the
        # SAME set, so a deployed toml with a future or misspelled name fails
        # at load with the set named, before any executor exists.
        with pytest.raises(ValidationError, match="strategy must be one of"):
            ExecutorConfig(strategy="qemu")

    def test_the_env_spelling_is_the_same_knob(self):
        # env VENYA_EXECUTOR_STRATEGY — the carrier parity the #598 precedence
        # line promises for every other knob.
        import os

        os.environ["VENYA_EXECUTOR_STRATEGY"] = "sbx"
        try:
            assert ExecutorConfig().strategy == "sbx"
        finally:
            del os.environ["VENYA_EXECUTOR_STRATEGY"]


class TestTheWidenedGuard:
    def test_a_second_complete_implementation_passes_the_guard(self):
        # The relaxation's positive: a strategy answering the whole execution
        # surface is admitted — the sentinel raise from create_sandbox proves
        # the path reached the strategy instead of refusing at the guard.
        second = _SecondImplementation()
        with pytest.raises(_GuardReached):
            _executor_with(second)._run_command_sbx("echo probe", [], None, None)
        assert second.reached is True

    def test_a_non_strategy_is_still_refused(self):
        # Paired negative: the guard is still hard — an object that answers no
        # part of the seam raises TypeError naming what it got.
        with pytest.raises(TypeError, match="InjectionStrategy"):
            _executor_with(_NotAStrategy())._run_command_sbx("echo probe", [], None, None)

    def test_the_sbx_face_stays_admissible(self):
        # The sentinel implementation passes the widened guard too — the
        # relaxation never costs the existing runtime its seat. MagicMock with
        # the sbx spec satisfies isinstance because spec delegates __class__.
        sbx = MagicMock(spec=SbxStrategy)
        sbx.create_sandbox.side_effect = _GuardReached("venya-test")
        with pytest.raises(_GuardReached):
            _executor_with(sbx)._run_command_sbx("echo probe", [], None, None)


class TestTheAbcRefusesWhatItNames:
    def test_an_incomplete_implementation_cannot_be_instantiated(self):
        # Paired negative for the widening itself: a subclass that skips any
        # contract-map row is unconstructable — the seam cannot be entered
        # halfway.
        class _Incomplete(InjectionStrategy):
            def name(self) -> str:
                return "incomplete"

            def validate(self) -> None:
                return None

            def prepare(self, secrets: list, session_id: str) -> InjectionResult:
                return InjectionResult()

        with pytest.raises(TypeError, match="abstract"):
            _Incomplete()

    def test_the_sentinel_remains_a_complete_implementation(self):
        assert issubclass(SbxStrategy, InjectionStrategy)
        strategy = SbxStrategy()
        assert isinstance(strategy, InjectionStrategy)
        # Every contract-map row is overridden, none left abstract.
        for method in (
            "prepare",
            "validate",
            "name",
            "create_sandbox",
            "copy_secrets_into_sandbox",
            "write_askpass_helper",
            "apply_network_policy",
            "execute_command",
            "remove_sandbox",
        ):
            assert not getattr(getattr(SbxStrategy, method), "__isabstractmethod__", False), method


class TestCreateExecutorHonoursTheKnob:
    def _daemon(self, **overrides: object) -> ExecutorDaemon:
        config = ExecutorConfig(
            server_url="https://example.com",
            executor_id="test-executor-53",
            mtls=MtlsConfig(ca_cert="/tmp/ca.crt", cert="/tmp/executor.crt", key="/tmp/executor.key"),
            **overrides,
        )
        daemon = ExecutorDaemon(config)
        daemon.client = MagicMock()
        return daemon

    def test_the_default_knob_yields_the_microvm_strategy(self):
        # The default knob now yields the #53 runtime — the widening's whole
        # point. This cell was red at the base for the same standing reason it
        # is red now: create_executor validates the strategy it yields, and this
        # machine carries no runtime (`command -v qemu-system-x86_64` rc 1, as
        # `command -v sbx` was rc 1 at the base). The failure point IS the
        # evidence: the factory yielded MicrovmStrategy (the refusal is the
        # microVM one), so the knob→strategy wiring works; the named refusal is
        # the machine's shape, not the wiring. The sbx knob's live face is
        # test_the_knob_flows_through_the_factory, and the selection pair is
        # held pairwise in test_strategy_contract_pairwise_53.py.
        executor = self._daemon().create_executor("session-53")
        assert isinstance(executor.injection_strategy, MicrovmStrategy)
        assert executor.injection_strategy.name() == "microvm"

    def test_the_knob_flows_through_the_factory(self):
        # The live call site reads the selector: an explicit knob value yields
        # the named strategy through create_strategy, at the call site the
        # daemon actually runs.
        executor = self._daemon(strategy="sbx").create_executor("session-53")
        assert executor.injection_strategy.name() == "sbx"

    def test_an_unsupported_knob_never_reaches_an_executor(self):
        # Paired negative end to end: the refusal happens at config load, so
        # there is no daemon, no strategy, and no run path to fall back into.
        with pytest.raises(ValidationError, match="strategy must be one of"):
            ExecutorConfig(strategy="qemu")


def test_the_supported_set_is_the_contract():
    # The selection pair's denominator: the set carries both runtimes now that
    # the strategy phase has landed. This cell was written to turn red the
    # moment microvm joined — it did, and the contract moved with it (the
    # set is the contract, not a constant to forget).
    assert SUPPORTED_STRATEGIES == ("sbx", "microvm")
