# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Finding 884 — the default config path follows the home that is current, not the one at import.

`api_client.py` froze `DEFAULT_CONFIG_DIR`/`DEFAULT_CONFIG_FILE` at import, so `Config` resolved the
operator's real home even for a caller that set `HOME` afterwards, and the "server URL required"
refusal in `commands.py` printed that stale path. Resolution now happens at use, through
`default_config_file()`.

Cells, and the paired negative each one needs:

* `HOME` set after this module is already imported moves `APIClient().config.config_file` — the thing
  the frozen constant made impossible. Its negative: `VENYA_CONFIG` still wins over both homes, so the
  cure did not demote the variable the operator typed.
* the refusal sentence names the current home, and dials nothing.
* the frozen names stay defined, because `test_cli_config_path_naming_247.py` and the parallel mcp
  `config.py` copy are pinned to them — deleting one is not this fix.

No cell reads this box's own `~/.config/venya`: every one moves `HOME` to a scratch directory first,
and the file the path names does not exist there.
"""

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

from venya_cli import api_client
from venya_cli.api_client import APIClient


def _move_home(monkeypatch, tmp_path: Path) -> Path:
    """A scratch HOME that exists, with no config file inside it."""
    home = tmp_path / "operator-home"
    (home / ".config" / "venya").mkdir(parents=True, exist_ok=True, mode=0o700)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("VENYA_CONFIG", raising=False)
    monkeypatch.delenv("VENYA_SERVER_URL", raising=False)
    return home


class TestPathResolvesWhenUsed:
    def test_home_moved_after_import_moves_the_resolved_path(self, tmp_path, monkeypatch) -> None:
        """The cell the freeze made impossible: `api_client` is long imported by now."""
        home = _move_home(monkeypatch, tmp_path)

        config_file = APIClient().config.config_file

        assert config_file == home / ".config" / "venya" / "config.json"
        assert not config_file.exists()

    def test_the_variable_the_operator_named_still_wins(self, tmp_path, monkeypatch) -> None:
        """The paired negative: a named path outranks both the old home and the new one."""
        _move_home(monkeypatch, tmp_path)
        named = tmp_path / "elsewhere.json"
        named.write_text(json.dumps({"server_url": "https://core.example.test"}))
        named.chmod(0o600)
        monkeypatch.setenv("VENYA_CONFIG", str(named))

        client = APIClient()

        assert client.config.config_file == named
        assert client.config.named_by_operator is True

    def test_refusal_names_the_current_home_and_dials_nothing(self, tmp_path, monkeypatch, capsys) -> None:
        """`commands.py` imported the frozen value by name; it now calls the resolver at render."""
        home = _move_home(monkeypatch, tmp_path)
        from venya_cli.commands import executor_register

        args = MagicMock()
        args.executor_id = "venya-exec"
        args.core_url = None
        args.output_dir = str(tmp_path / "certs")
        args.enrollment_token = None
        args.ca_bundle = None
        config_file = tmp_path / "empty-config.json"
        config_file.write_text("{}")
        config_file.chmod(0o600)
        client = APIClient(config_file=config_file)
        client._http = MagicMock()
        posted: list[str] = []
        cls = MagicMock()
        cls.return_value.__enter__.return_value.post.side_effect = lambda url, *a, **k: posted.append(str(url))

        with patch("venya_cli.api_client.httpx2.Client", cls), patch("venya_cli.commands._verify_register_auth"):
            result = executor_register(client, args)

        err = capsys.readouterr().err
        assert result == 1
        assert str(home / ".config" / "venya" / "config.json") in err
        assert posted == []

    def test_the_frozen_names_remain_for_their_pinned_readers(self) -> None:
        """Kept on purpose: the #247 sheet patches them and mcp's copy is pinned by `test_client.py`."""
        assert isinstance(api_client.DEFAULT_CONFIG_DIR, Path)
        assert isinstance(api_client.DEFAULT_CONFIG_FILE, Path)
        assert api_client.DEFAULT_CONFIG_FILE.name == "config.json"
