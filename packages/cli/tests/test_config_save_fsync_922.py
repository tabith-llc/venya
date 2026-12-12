# Copyright (c) 2026 Tabith LLC.
# Use of this code file is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, this work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#922 — `Config.save()` renamed the temp file without fsyncing anything.

The rename can reach disk while the data has not, leaving a zero-length or truncated
`config.json` — and the #810 preservation path only fires on a READ failure, so these bytes
parsed fine and there is no `.corrupt` sibling to recover from. The fix follows the package's
own standard (`at_rest_key.atomic_write_key`: flush, then `os.fsync` before close, then
`os.replace`) and adds the one step the house standard itself lacks: an fsync of the
DIRECTORY after the replace, which is what makes the rename durable.

Cells, in the order the fix states them:

* the call-order cell: `os.fsync` and `os.replace` are wrapped (the real calls still run) and
  the recorded sequence must be file-fsync, then replace, then directory-fsync. Each fsync is
  typed by fstat at call time, so the two kinds cannot be confused;
* the unchanged-behavior half: a save-then-load round trip still yields the same config, the
  0600 mode still lands, and a healthy save still prints nothing and creates nothing.

Red-ability is proved by mutation against a scratch copy of the tip, not by a third cell: with
the file fsync removed the order cell reads `[replace, fsync-dir]`; with the directory fsync
removed it reads `[fsync-file, replace]`. Both readings are in the report.
"""

import json
import os
import stat
from pathlib import Path

from venya_cli.api_client import Config

CORE_URL = "https://core.example.test"


def _record_fsync_order(monkeypatch, path: Path) -> list[tuple[str, str]]:
    """Wrap os.fsync/os.replace so the real calls still run; record what was called, in order.

    Each fsync is typed by fstat at call time: the temp file is a regular file, the directory
    fsync is on a directory. A cell that only counted calls could not tell the two apart.
    """
    events: list[tuple[str, str]] = []
    real_fsync, real_replace = os.fsync, os.replace

    def fsync(fd):
        kind = "dir" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file"
        events.append(("fsync", kind))
        return real_fsync(fd)

    def replace(src, dst):
        events.append(("replace", ""))
        return real_replace(src, dst)

    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(os, "replace", replace)
    return events


def test_save_fsyncs_the_file_before_replace_and_the_directory_after(tmp_path: Path, monkeypatch) -> None:
    """The sequence IS the fix: data on disk before the name, the name durable after."""
    path = tmp_path / "config.json"
    config = Config(config_file=path)
    config.server_url = CORE_URL

    events = _record_fsync_order(monkeypatch, path)
    config.save()

    assert events == [
        ("fsync", "file"),
        ("replace", ""),
        ("fsync", "dir"),
    ], f"the save did not follow the fsync-replace-fsync shape: {events}"


def test_a_healthy_config_still_round_trips_after_the_fsync_change(tmp_path: Path, capsys) -> None:
    """The pair the fsync must not break: same keys after a reload, 0600, silent, no siblings."""
    path = tmp_path / "config.json"
    config = Config(config_file=path)
    config.server_url = CORE_URL
    config.access_token = "tok-a"
    config.save()

    reloaded = Config(config_file=path)
    assert reloaded.read is True
    assert reloaded.damaged_bytes is False
    assert reloaded.server_url == CORE_URL
    assert reloaded.access_token == "tok-a"
    assert json.loads(path.read_text()) == {"server_url": CORE_URL, "access_token": "tok-a"}
    assert stat.S_IMODE(path.stat().st_mode) == 0o600, "the 0600 mode still lands"
    assert [q.name for q in tmp_path.iterdir()] == ["config.json"], "a healthy save creates nothing"
    assert capsys.readouterr().err == "", "and a healthy save is silent"