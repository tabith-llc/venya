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

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from executor.config import ExecutorConfig, _executor_env_file_path

_SENTINEL_CORE = "https://planted-core.invalid"

#: The environment the module under test was imported under. ``env_file`` is resolved
#: when the class is built, so the tie cell has to compare against THAT environment,
#: not the one this suite happens to run in.
_IMPORT_TIME_ENV_DIR = os.environ.get("VENYA_ENV_DIR")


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


def test_the_class_door_is_the_resolver_and_not_a_copy_of_it(monkeypatch) -> None:
    """The tie: the class-level ``env_file`` IS ``_executor_env_file_path()``, measured
    under the environment the class was imported in.

    What this catches: a door that stops being the resolver's answer — a literal, a
    different default, a second spelling of the same idea. What it does NOT catch on its
    own is a literal equal to the default value, which is why the set-shaped cell below
    carries the load; the two together are the pair.
    """
    if _IMPORT_TIME_ENV_DIR is None:
        monkeypatch.delenv("VENYA_ENV_DIR", raising=False)
    else:
        monkeypatch.setenv("VENYA_ENV_DIR", _IMPORT_TIME_ENV_DIR)

    assert ExecutorConfig.model_config["env_file"] == _executor_env_file_path(), (
        "the class door has come untethered from the resolver: door is "
        f"{ExecutorConfig.model_config['env_file']!r}, the resolver answers "
        f"{_executor_env_file_path()!r} for the same environment"
    )


def test_the_declared_directory_redirects_the_class_door_end_to_end(tmp_path: Path) -> None:
    """The override is alive at the CLASS door, not only in the helper.

    A fresh interpreter — the only place a class-level ``env_file`` can be re-resolved —
    starts with ``VENYA_ENV_DIR`` pointing at a temp directory holding the planted file.
    Both readings come from that interpreter: the door it built, and the config the door
    fed. A literal ``env_file`` fails both: the door stays at ``/etc/venya/.env`` and the
    planted file is never read, so ``server_url`` keeps its field default.
    """
    _plant_env_file(tmp_path)

    env = {name: value for name, value in os.environ.items() if not name.startswith("VENYA_")}
    env["VENYA_ENV_DIR"] = str(tmp_path)
    probe = (
        "import json;"
        "from executor.config import ExecutorConfig;"
        "print(json.dumps([ExecutorConfig.model_config['env_file'],"
        " ExecutorConfig().server_url]))"
    )
    result = subprocess.run(
        [sys.executable, "-c", probe],
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert result.returncode == 0, f"the probe interpreter failed: {result.stderr[-400:]}"
    door, server_url = json.loads(result.stdout)

    assert door == str(tmp_path / ".env"), f"VENYA_ENV_DIR did not move the class door: the door is {door!r}"
    assert server_url == _SENTINEL_CORE, f"the class door did not feed the planted file: server_url is {server_url!r}"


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
