# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#919 — the executor's env-file door is absolute and operator-named, not CWD-relative.

The pre-fix control (run at the base ``92ca9557`` BEFORE the fix, leg 5209): a
``.env`` planted in the daemon's working directory carrying
``VENYA_EXECUTOR_SERVER_URL=https://planted-core.invalid`` took effect — the
loaded config dialed the planted core. The identity-minting daemon read a config
source from a directory any process that could write it could reach.

Every cell below asserts on the LOADED CONFIG, never on a log line. The negative
is the defect itself (the planted file does nothing now); the positives prove the
narrowing did not break the operator surface (a declared-directory env file is
read exactly as before).
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from executor.config import ExecutorConfig, _executor_env_file_path

_SENTINEL_CORE = "https://planted-core.invalid"


def _plant_env_file(directory: Path) -> Path:
    env_file = directory / ".env"
    env_file.write_text(f"VENYA_EXECUTOR_SERVER_URL={_SENTINEL_CORE}\n", encoding="utf-8")
    return env_file


@pytest.fixture(autouse=True)
def _clean_executor_env(monkeypatch):
    """No ambient VENYA_EXECUTOR_* key may masquerade as the planted one."""
    for name in list(os.environ):
        if name.startswith("VENYA_"):
            monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("VENYA_ENV_DIR", raising=False)


def test_a_env_planted_in_the_working_directory_is_not_read(tmp_path: Path, monkeypatch) -> None:
    """The defect, planted: the CWD file takes effect at the base; it must do nothing now.

    Asserted on the loaded config — ``server_url`` stays the field default, which is
    the key that decides which core the daemon dials.
    """
    _plant_env_file(tmp_path)
    monkeypatch.chdir(tmp_path)

    config = ExecutorConfig()

    assert (
        config.server_url == "https://localhost:8080"
    ), f"the CWD-planted .env was read — server_url is {config.server_url!r}"


def test_the_door_is_absolute_and_cwd_independent() -> None:
    """The narrowing's shape: the configured env_file is an absolute path, so no
    working directory can move it."""
    assert os.path.isabs(
        ExecutorConfig.model_config["env_file"]
    ), f"the env-file door is relative again: {ExecutorConfig.model_config['env_file']!r}"


def test_the_default_directory_is_the_installer_config_home() -> None:
    """The default call, named in the leg-5209 report: /etc/venya, where the
    installer's root-owned config lives — not the server plane's /opt/venya."""
    assert _executor_env_file_path() == os.path.join("/etc/venya", ".env")


def test_the_declared_directory_override_moves_the_door(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("VENYA_ENV_DIR", str(tmp_path))
    assert _executor_env_file_path() == str(tmp_path / ".env")


def test_an_env_file_in_the_declared_directory_is_read(tmp_path: Path) -> None:
    """The positive path: the narrowing did not break the operator surface. A
    ``.env`` in the declared directory is read through this model's settings, exactly
    as the door always did — the ``_env_file`` override is pydantic-settings' own
    per-instance spelling of the same door the class-level resolution names."""
    env_file = _plant_env_file(tmp_path)

    config = ExecutorConfig(_env_file=str(env_file))

    assert (
        config.server_url == _SENTINEL_CORE
    ), f"the declared-directory .env was not read: server_url is {config.server_url!r}"


def test_the_file_still_outranks_the_env_file(tmp_path: Path) -> None:
    """The #598 precedence is untouched by the narrowing: a key the file carries still
    wins over the env-file door, and a key the file does not carry is still supplied
    by the door. Spelled the way ``from_file`` builds the config (the parsed TOML as
    explicit init arguments, the door below) so the planted file is the door weighed.
    """
    env_file = tmp_path / ".env"
    env_file.write_text(
        f"VENYA_EXECUTOR_SERVER_URL={_SENTINEL_CORE}\nVENYA_EXECUTOR_LOG_LEVEL=debug\n",
        encoding="utf-8",
    )

    config = ExecutorConfig(_env_file=str(env_file), server_url="https://from-toml.invalid")

    assert (
        config.server_url == "https://from-toml.invalid"
    ), f"the env-file door moved above the file: server_url is {config.server_url!r}"
    assert (
        config.log_level == "debug"
    ), f"the env-file door stopped supplying keys the file does not carry: {config.log_level!r}"
