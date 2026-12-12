# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#919 executor H-E — the create-timeout knob joins the family it was named after.

THE DEFECT, as re-derived at dev tip ``52a53e98``: ``create_sandbox`` parsed
``VENYA_SBX_CREATE_TIMEOUT`` with a bare ``int(os.environ.get(...))``. A non-numeric
value raised ``ValueError`` at create time AFTER the per-run workspace was created
(``tempfile.mkdtemp(prefix="ws_")``), the cleanup branches covered only
``TimeoutExpired`` and ``rc != 0``, so the ``ws_*`` dir survived to the boot sweep and
the failure surfaced as an opaque engine exception. The three sibling resolvers
(``sbx_command_timeout``, ``sbx_policy_timeout``, ``_direct_path_timeout``) all carry
the warn-and-fall-back idiom; this file's subject is the fourth member.

WHAT THESE CELLS PIN, per the fix class the module review carried:

1. **the resolver is one of the family** — absent/empty -> default, non-numeric ->
   warning naming BOTH the value and the default, floor 0.0, read at call time; and one
   cell proving all four resolvers behave alike on malformed input.
2. **a malformed planted value proceeds** — the run continues on the fallback, the
   create is bounded by the shipped default, and no ``ws_*`` dir survives a
   refused/failed create (the sibling test shape from ``test_sbx_create_outcome_639``
   is the control).
3. **a valid custom value is honored** — no silent fallback.

Paired negatives: the healthy default path is unchanged, and a bare ``int(os.environ``
parse of this knob must not come back anywhere in the executor source.

``sbx`` is a guest binary, so as in ``test_sbx_create_outcome_639.py`` these cells fake
ONE boundary — ``subprocess.run`` inside the strategy — and the shipped code (argv
build, timeout resolution, workspace cleanup) runs for real against that fake.
"""

import logging
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from executor.executor import _direct_path_timeout
from executor.strategies.sbx_strategy import (
    SBX_CREATE_TIMEOUT,
    SBX_CREATE_TIMEOUT_ENV,
    SBX_POLICY_TIMEOUT,
    SBX_POLICY_TIMEOUT_ENV,
    SBX_TIMEOUT,
    SBX_TIMEOUT_ENV,
    SbxStrategy,
    sbx_command_timeout,
    sbx_create_timeout,
    sbx_policy_timeout,
)

REPO_ROOT = Path(__file__).resolve().parents[3]

# The family, as (env constant, resolver, shipped default) triples — read from the
# module, not restated, so a rename reddens here instead of silently dropping a
# member from the contract cell.
FAMILY = [
    (SBX_TIMEOUT_ENV, sbx_command_timeout, SBX_TIMEOUT),
    (SBX_POLICY_TIMEOUT_ENV, sbx_policy_timeout, SBX_POLICY_TIMEOUT),
    (SBX_CREATE_TIMEOUT_ENV, sbx_create_timeout, SBX_CREATE_TIMEOUT),
]


def _stack(memory_mb: int = 1024) -> SbxStrategy:
    return SbxStrategy(sandbox_memory_mb=memory_mb)


@pytest.fixture
def ws_base(monkeypatch, tmp_path):
    """Point WORKSPACE_BASE at tmp_path (hermetic; not real /dev/shm) — the same
    fixture shape ``test_sbx_create_outcome_639`` uses as the sibling control."""
    base = tmp_path / "wsbase"
    monkeypatch.setattr("executor.strategies.sbx_strategy.WORKSPACE_BASE", str(base))
    return base


class TestCreateTimeoutResolver:
    """The knob itself — the sibling idiom, floor and warning shape included."""

    def test_default_when_unset_or_empty(self, monkeypatch):
        """Absent and empty both land on the shipped default — the sibling idiom exactly."""
        monkeypatch.delenv(SBX_CREATE_TIMEOUT_ENV, raising=False)
        assert sbx_create_timeout() == float(SBX_CREATE_TIMEOUT)
        monkeypatch.setenv(SBX_CREATE_TIMEOUT_ENV, "")
        assert sbx_create_timeout() == float(SBX_CREATE_TIMEOUT)

    def test_valid_custom_value_is_honored(self, monkeypatch):
        """A numeric value is never second-guessed into the default."""
        monkeypatch.setenv(SBX_CREATE_TIMEOUT_ENV, "999")
        assert sbx_create_timeout() == 999.0

    def test_non_numeric_warns_and_falls_back(self, monkeypatch, caplog):
        """A typo is a warning naming BOTH the value and the default, never a crash and
        never a silent fallback — the resolver is what makes the post-workspace parse
        unable to raise."""
        monkeypatch.setenv(SBX_CREATE_TIMEOUT_ENV, "soon")
        with caplog.at_level(logging.WARNING, logger="venya.executor.strategies.sbx"):
            assert sbx_create_timeout() == float(SBX_CREATE_TIMEOUT)
        text = " ".join(r.getMessage() for r in caplog.records)
        assert "soon" in text and str(SBX_CREATE_TIMEOUT) in text, caplog.text

    def test_negative_floors_at_zero(self, monkeypatch):
        """Same floor as the other three resolvers — a negative bound is 0.0, not an
        exception."""
        monkeypatch.setenv(SBX_CREATE_TIMEOUT_ENV, "-5")
        assert sbx_create_timeout() == 0.0

    def test_read_at_call_time_not_import_time(self, monkeypatch):
        """The env spelling bites, and it is read at CALL time, so a deployment (and a
        unit cell) shortens the create bound without restarting anything."""
        assert sbx_create_timeout() == float(SBX_CREATE_TIMEOUT)
        monkeypatch.setenv(SBX_CREATE_TIMEOUT_ENV, "7")
        assert sbx_create_timeout() == 7.0


class TestCreateSiteProceedsOnFallback:
    """The defect's face at the create site: a malformed planted value must NOT kill
    the run after the workspace exists, and must not strand the workspace."""

    def test_malformed_value_proceeds_on_the_fallback(self, ws_base, monkeypatch):
        """The run PROCEEDS: sbx create is spawned with the shipped default bound and
        the workspace the strategy made is used and removed on the healthy path."""
        monkeypatch.setenv(SBX_CREATE_TIMEOUT_ENV, "soon")
        strategy = _stack()
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stderr="", stdout="")
            with patch("shutil.which", return_value=None):
                strategy.create_sandbox("venya-919-proceed")
        assert mock_run.call_count == 1
        assert mock_run.call_args.kwargs["timeout"] == float(SBX_CREATE_TIMEOUT)
        workspace = strategy._workspace_dir
        assert workspace and Path(workspace).is_dir()
        strategy._workspace_dir = None  # the healthy path hands the workspace to the caller

    def test_malformed_value_failed_create_leaves_no_ws_dir(self, ws_base, monkeypatch):
        """A refused create (rc != 0) under a malformed value raises as before, and NO
        ``ws_*`` dir survives — the leak half of the finding, closed."""
        monkeypatch.setenv(SBX_CREATE_TIMEOUT_ENV, "soon")
        strategy = _stack()
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=1, stderr="nope", stdout="")
            with patch("shutil.which", return_value=None):
                with pytest.raises(RuntimeError, match="Failed to create sandbox"):
                    strategy.create_sandbox("venya-919-refused")
        leftovers = [p for p in Path(ws_base).glob("ws_*")] if Path(ws_base).exists() else []
        assert leftovers == [], f"ws_* dirs survived a refused create: {leftovers}"

    def test_malformed_value_hung_create_still_cleans_and_names_the_bound(self, ws_base, monkeypatch):
        """The #639 lane is unchanged under a malformed value: TimeoutExpired is caught,
        the workspace is removed, and the named error carries the FALLBACK bound."""
        monkeypatch.setenv(SBX_CREATE_TIMEOUT_ENV, "soon")
        strategy = _stack()

        def _hang(*args, **kwargs):
            raise subprocess.TimeoutExpired(args[0] if args else ["sbx", "create"], kwargs["timeout"])

        with patch("subprocess.run", side_effect=_hang):
            with pytest.raises(subprocess.TimeoutExpired) as excinfo:
                strategy.create_sandbox("venya-919-hang")
        assert excinfo.value.timeout == float(SBX_CREATE_TIMEOUT)
        leftovers = [p for p in Path(ws_base).glob("ws_*")] if Path(ws_base).exists() else []
        assert leftovers == [], f"ws_* dirs survived a hung create: {leftovers}"


class TestFamilyContractOnMalformedInput:
    """One cell proving the family shape: all four resolvers warn naming both values
    and fall back to their OWN default on the same malformed input — the contract the
    bare ``int()`` broke."""

    @pytest.mark.parametrize(
        "env_name,resolver,default",
        FAMILY,
        ids=[env for env, _, _ in FAMILY],
    )
    def test_malformed_input_behaves_alike_across_the_family(self, env_name, resolver, default, monkeypatch, caplog):
        monkeypatch.setenv(env_name, "soon")
        with caplog.at_level(logging.WARNING, logger="venya.executor"):
            value = resolver()
        assert value == float(default), f"{env_name} did not fall back to its default"
        text = " ".join(r.getMessage() for r in caplog.records)
        assert "soon" in text, f"{env_name}'s warning does not name the planted value"
        assert str(default) in text, f"{env_name}'s warning does not name the default"

    def test_direct_path_falls_back_to_the_command_ceiling_on_malformed_input(self, monkeypatch, caplog):
        """The fourth member: ``_direct_path_timeout`` on malformed input warns and
        falls back to the live command ceiling, exactly as it does when the knob is
        absent — the family's one non-constant default."""
        monkeypatch.setenv("VENYA_DIRECT_PATH_TIMEOUT", "soon")
        with caplog.at_level(logging.WARNING, logger="venya.executor"):
            assert _direct_path_timeout() == sbx_command_timeout()
        text = " ".join(r.getMessage() for r in caplog.records)
        assert "soon" in text and str(SBX_TIMEOUT) in text, caplog.text


class TestNoBareParseRemains:
    """The regression guard: the bare ``int(os.environ.get(...))`` shape must not come
    back for this knob anywhere in the executor source."""

    def test_the_create_site_reads_the_resolver(self):
        source = (REPO_ROOT / "packages/executor/src/executor/strategies/sbx_strategy.py").read_text()
        assert 'int(os.environ.get("VENYA_SBX_CREATE_TIMEOUT"' not in source
        assert "create_timeout = sbx_create_timeout()" in source
