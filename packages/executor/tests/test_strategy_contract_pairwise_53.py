# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""The contract rows, PAIRWISE across both strategies (drafter condition (d)).

Design §3.2 step 4 / §6: "the contract tests run against BOTH strategies once
the seam is widened; a witness that can only fail against sbx, or only against
microvm, is an incomplete witness." Every cell here is parameterised over the
two strategies and holds them to the same row — or, where this phase's scope
differs by design (the secret channel is B4), the cell names the difference
instead of hiding it.

The sbx-named test files are NOT deleted by the strategy phase: sbx stays a
supported strategy and its face stays green (the selection pair — counted in
the leg report at the leg's tip).
"""

from __future__ import annotations

import pytest

from executor.config import ExecutorConfig
from executor.strategies import microvm_strategy as ms
from executor.strategies import sbx_strategy as sbx
from executor.strategies.base import InjectionStrategy
from executor.strategies.factory import SUPPORTED_STRATEGIES, create_strategy
from executor.strategies.microvm_strategy import MicrovmStrategy
from executor.strategies.sbx_strategy import SbxStrategy

RESOLVER = "192.0.2.53"


def _sbx_strategy() -> SbxStrategy:
    return SbxStrategy(dns_resolver=RESOLVER, egress_allowlist_path="/etc/venya/egress-allowlist.txt")


def _microvm_strategy() -> MicrovmStrategy:
    return MicrovmStrategy(dns_resolver=RESOLVER, egress_allowlist_path="/etc/venya/egress-allowlist.txt")


@pytest.fixture(params=["sbx", "microvm"], ids=["sbx", "microvm"])
def strategy(request):
    return _sbx_strategy() if request.param == "sbx" else _microvm_strategy()


def test_both_strategies_answer_the_widened_abc(strategy):
    # The typed guard's denominator: anything that answers the whole execution
    # surface is admissible at the executor's widened check.
    assert isinstance(strategy, InjectionStrategy)


def test_validate_refuses_by_name_when_its_runtime_is_absent(strategy):
    # On this box neither runtime is installed (`command -v sbx` rc 1; the
    # microVM strategy is constructed with an absent binary in its own file),
    # so BOTH validate faces refuse — each with a sentence naming its own
    # runtime and its install route. A witness that could only fail against
    # one of them would be incomplete; this one fires against both.
    with pytest.raises(RuntimeError) as excinfo:
        strategy.validate()
    assert strategy.name() in str(excinfo.value).lower()


def test_create_refuses_without_an_explicit_memory_cap_578(strategy):
    # The #578 rule is one rule across the seam: a create without an explicit
    # cap refuses, before anything is created, with the same sentence shape.
    with pytest.raises(RuntimeError, match="sandbox_memory_mb is not configured"):
        strategy.create_sandbox("venya-pairwise-0001", session_id="pairwise")


def test_both_strategies_carry_the_two_egress_slots(strategy):
    # The executor reads egress_denial / egress_log_unreadable off the
    # instance through getattr (#798/#804/#805) — the slots exist on both
    # strategies from construction, and a fresh instance claims nothing.
    assert strategy.egress_denial is None
    assert strategy.egress_log_unreadable is False


def test_the_registry_is_one_set_of_functions():
    # #474 unchanged: the microVM module reaches the registry through the
    # sbx module's own functions — one registry, one lock, both runtimes.
    assert ms._sbx is sbx
    # And the shared functions behave: a registration is visible to the
    # registry both runtimes consult.
    sbx.register_live_sandbox("venya-pairwise-registry", "pairwise-session")
    try:
        assert "venya-pairwise-registry" in sbx.live_sandbox_names()
    finally:
        sbx.release_live_sandbox("venya-pairwise-registry")
    assert "venya-pairwise-registry" not in sbx.live_sandbox_names()


def test_the_supported_set_names_both_runtimes():
    assert SUPPORTED_STRATEGIES == ("sbx", "microvm")


def test_a_misspelled_knob_is_refused_at_both_faces():
    # The selection pair's denominator at the knob: the config gate and the
    # factory gate check the SAME set, so a misspelling refuses at load with
    # the set named — and at the factory with the set named — never a fallback.
    with pytest.raises(ValueError, match="strategy must be one of"):
        ExecutorConfig(strategy="microrvm")
    with pytest.raises(ValueError, match="sbx, microvm"):
        create_strategy("microrvm")
