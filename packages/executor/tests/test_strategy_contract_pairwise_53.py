# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""The contract rows, PAIRWISE across both strategies (drafter condition (d)).

Design §3.2 step 4 / §6: "the contract tests run against BOTH strategies once
the seam is widened; a witness that can only fail against sbx, or only against
microvm, is an incomplete witness." Every cell here is parameterised over the
two strategies and holds them to the same row.

The secret channel USED to be the one row this file recorded as a by-design
difference: the microVM strategy refused it by name while the sbx strategy staged
it, so a staging cell could only fire against one of the two. B4 landed the
channel, the difference ended, and the row moved into this file as real pairwise
cells — this paragraph is the note that carried it, and it moves with the row.

The sbx-named test files are NOT deleted by the strategy phase: sbx stays a
supported strategy and its face stays green (the selection pair — counted in
the leg report at the leg's tip).
"""

from __future__ import annotations

from pathlib import Path

import pytest
from venya_contract import CONTAINER_SECRET_DIR

from executor.bundles import SecretBundle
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


def test_the_secret_staging_row_is_one_row_across_the_seam(strategy, tmp_path, monkeypatch):
    """The row B4 made pairwise: both runtimes stage the same shape, or neither.

    The staging is host-side and runtime-agnostic (design §3's ``prepare()`` row:
    "UNCHANGED"), so one row holds for both: the boundary-validated ids, a session
    dir under the sbx tmpfs base at 0700, each secret at 0400, a ``SecretMount``
    per secret naming the contract's container path, and a cleanup callable that
    takes the dir back.
    """
    base = tmp_path / "secrets-base"
    monkeypatch.setattr(sbx, "SECRET_TMPFS_BASE", str(base))
    bundles = [SecretBundle(secret_id="4242", value=b"canary-value", wrapped_value=b"")]
    result = strategy.prepare(bundles, "pairwise")
    (mount,) = result.secret_mounts
    assert mount.secret_id == "4242"
    assert mount.container_path == f"{CONTAINER_SECRET_DIR}/4242"
    assert Path(mount.path).read_bytes() == b"canary-value"
    assert oct(Path(mount.path).stat().st_mode & 0o777) == "0o400"
    assert oct(Path(mount.path).parent.stat().st_mode & 0o777) == "0o700"
    assert Path(mount.path).parent.parent == base
    assert result.cleanup() == [] and result.all_clean
    assert not Path(mount.path).parent.exists(), "the cleanup callable left the session dir"


def test_a_malformed_secret_id_refuses_at_both_faces_with_nothing_staged(strategy, tmp_path, monkeypatch):
    # The design's injection pair, on both halves of the seam: a malformed id
    # aborts BEFORE the first filesystem write, so neither runtime leaves a session
    # dir behind. A witness that could only fire against one strategy would not be
    # telling us the boundary holds on both.
    base = tmp_path / "secrets-base"
    monkeypatch.setattr(sbx, "SECRET_TMPFS_BASE", str(base))
    bundles = [SecretBundle(secret_id="../../escape", value=b"x", wrapped_value=b"")]
    with pytest.raises(ValueError, match="unsafe secret_id"):
        strategy.prepare(bundles, "pairwise-no-write")
    assert not base.exists(), "a refused id created the tmpfs base"


def test_a_transfer_before_the_sandbox_exists_refuses_at_both_faces(strategy):
    # The ordering row: neither runtime copies a secret or stages an askpass helper
    # into a sandbox that does not exist, and both say so in the same words.
    with pytest.raises(RuntimeError, match="Sandbox not created"):
        strategy.copy_secrets_into_sandbox([])
    with pytest.raises(RuntimeError, match="Sandbox not created"):
        strategy.write_askpass_helper()
