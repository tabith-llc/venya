# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Tests for the sbx version floor (ticket sbx-exec-env-file-noop, fix A).

Below 0.39.0, `sbx exec --env-file` is a silent no-op — OUR observation,
re-measured on the real 0.38.0 package (#560 AC1; the floor itself is
vendor-documented) — so the executor must refuse to boot LOUD instead of
running with secrets that never land.
Negative halves of the truth table: below-floor, garbage output, missing CLI
— all three must fail loud.

The floor moved to 0.56.0 by pin (R-3354). The pinned number is the version the
product was measured end to end on: package docker-sbx
0.56.0-1~ubuntu.26.04~resolute, CLI bytes `sbx version v0.56.0 2b954326...`
(cells: flash4-sbx-verification-report-20261209.md §4, and the #562 parse shapes
in test_sbx_version_parse_shape_562.py). 0.39.0 — the floor this file started
at, and the vendor's documented requirement for its `--env-file` flags — is now a
NEGATIVE below the enforced floor, so a CLI that used to boot is refused.
"""

import logging
from unittest.mock import MagicMock, patch

import pytest

from executor.daemon import ExecutorDaemon
from executor.strategies.sbx_strategy import (
    SBX_MIN_VERSION,
    SbxVersionError,
    _parse_sbx_version,
    require_supported_sbx,
)


def _completed(stdout: str = "", stderr: str = "") -> MagicMock:
    m = MagicMock()
    m.stdout = stdout
    m.stderr = stderr
    return m


class TestRequireSupportedSbx:
    def test_supported_version_returns(self):
        """The green path returns the CLI's own output. The vendor's current
        candidate IS the floor today (0.56.0), so no above-floor capture exists
        to feed here; the version is not the property under test, the return
        path is — the boundary itself is the paired cell below."""
        with patch("executor.strategies.sbx_strategy.subprocess.run", return_value=_completed("sbx version 0.56.0\n")):
            out = require_supported_sbx()
        assert "0.56.0" in out

    def test_boundary_version_returns(self):
        """Paired positive at the floor: exactly 0.56.0 is GREEN. The fixture
        carries the label — #562: an unlabeled bare token no longer feeds the
        gate, and every observed vendor face prints the `sbx version` label."""
        with patch("executor.strategies.sbx_strategy.subprocess.run", return_value=_completed("sbx version 0.56.0")):
            out = require_supported_sbx()
        assert SBX_MIN_VERSION == (0, 56, 0)
        assert "0.56.0" in out

    @pytest.mark.parametrize("old", ["0.38.0", "0.39.0"])
    def test_below_floor_refuses_loud(self, old):
        """0.39.0 is the OLD floor and is a paired NEGATIVE now: the pin moved the
        enforced floor above it, so the version that used to boot is refused."""
        with patch(
            "executor.strategies.sbx_strategy.subprocess.run",
            return_value=_completed(f"sbx version {old}"),
        ):
            with pytest.raises(SbxVersionError) as exc:
                require_supported_sbx()
        msg = str(exc.value)
        assert f"sbx CLI v{old} is below the required 0.56.0" in msg
        # #560: every half attributed to its owner — the vendor's cite is for its
        # FLAGS, the floor is our pin, the mechanism is our observation.
        assert "the vendor documents its --env-file flags at 0.39.0" in msg
        assert "this floor is pinned above that" in msg
        assert "we observed that secret injection is silently ignored" in msg
        assert "The site administrator should upgrade the vendor package docker-sbx" in msg
        assert "Venya does not manage vendor packages" in msg
        assert "refs ticket sbx-exec-env-file-noop" in msg

    def test_unparseable_output_refuses(self):
        with patch("executor.strategies.sbx_strategy.subprocess.run", return_value=_completed("nonsense")):
            with pytest.raises(SbxVersionError, match="cannot read sbx version from output"):
                require_supported_sbx()

    def test_missing_cli_refuses(self):
        with patch(
            "executor.strategies.sbx_strategy.subprocess.run",
            side_effect=FileNotFoundError("sbx"),
        ):
            with pytest.raises(SbxVersionError) as exc:
                require_supported_sbx()
        assert "sbx CLI not runnable" in str(exc.value)

    def test_timeout_refuses(self):
        import subprocess

        with patch(
            "executor.strategies.sbx_strategy.subprocess.run",
            side_effect=subprocess.TimeoutExpired("sbx version", 10.0),
        ):
            with pytest.raises(SbxVersionError, match="sbx CLI not runnable"):
                require_supported_sbx()


class TestParseSbxVersion:
    def test_v_prefix_and_trailing_text(self):
        assert _parse_sbx_version("sbx version v0.46.0 (build 7)") == (0, 46, 0)

    def test_garbage_raises(self):
        with pytest.raises(SbxVersionError):
            _parse_sbx_version("")


class TestDaemonStartGuardWiring:
    """daemon.start() refuses boot when the guard raises — named error line
    logged once, one-shot enrollment token never consumed (same position
    contract as TestDeafBootRefusal)."""

    def _config(self, tmp_path):
        from executor.config import CertificateRotationConfig, ExecutorConfig, MtlsConfig

        return ExecutorConfig(
            strategy="sbx",  # the boot probes are the SELECTED strategy's (cell B5); these cells are the sbx face
            server_url="https://test-server.local",
            executor_id="test-executor",
            mtls=MtlsConfig(
                ca_cert=str(tmp_path / "ca.crt"),
                cert=str(tmp_path / "executor.crt"),
                key=str(tmp_path / "executor.key"),
            ),
            cert_rotation=CertificateRotationConfig(rotate_before_days=3),
            relay_client_ids=["core-relay"],
            dns_resolver="192.0.2.53",
        )

    def test_boot_refused_and_logged_once(self, tmp_path, caplog):
        refusal = SbxVersionError(
            "sbx CLI v0.38.0 is below the required 0.56.0 — the vendor documents its "
            "--env-file flags at 0.39.0 and this floor is pinned above that, and on "
            "pre-floor CLIs we observed that secret injection is silently ignored."
        )
        d = ExecutorDaemon(self._config(tmp_path))
        d.cert_manager = MagicMock()
        d.reaper = MagicMock()
        with (
            patch("executor.daemon.require_supported_sbx", side_effect=refusal),
            caplog.at_level(logging.ERROR, logger="venya.executor.daemon"),
        ):
            with pytest.raises(SbxVersionError):
                d.start()
        d.cert_manager.register.assert_not_called()
        assert caplog.messages.count(str(refusal)) == 1

    def test_supported_cli_proceeds_to_registration(self, tmp_path):
        """Paired positive: guard green → registration is attempted."""
        d = ExecutorDaemon(self._config(tmp_path))
        d.cert_manager = MagicMock()
        d.reaper = MagicMock()
        sentinel = RuntimeError("past-the-sbx-gate")
        d.cert_manager.register.side_effect = sentinel
        # #312 item 3a: the runtime-isolation guard sits beside this one and is
        # stubbed here so this cell measures ONLY the version floor; its own face
        # is test_sbx_runtime_socket_startup_refusal_312.py.
        with (
            patch("executor.daemon.require_supported_sbx", return_value="0.46.0"),
            patch("executor.daemon.require_runtime_isolated_sandbox", return_value="clean"),
        ):
            with pytest.raises(RuntimeError) as exc:
                d.start()
        assert exc.value is sentinel
