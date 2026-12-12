# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#922 — one invalid byte in the config file takes the #810 preservation path down with it.

`Config._load` guarded with `(json.JSONDecodeError, OSError)`. `UnicodeDecodeError` is a
`ValueError`, so it is in neither member: a config carrying a single `0xff` byte escaped the
guard, `damaged_bytes` was never set, `_preserve_unreadable()` never ran, and the reader raised
a codec message instead of doing the job #810 bought. Measured at the base of this leg
(`75b3295a`, `venya config show` and `venya config set-server`, `VENYA_CONFIG` named): rc 1,
`Error: 'utf-8' codec can't decode byte 0xff …`, file untouched, no `.corrupt` sibling, and the
operator never hears the sentence that names the verb which puts the core back.

Cells, in the order the fix states them:

* the invalid-byte shape is driven through the **writer**, exactly as the #811 cells are: the read
  is marked damaged, the bytes are renamed to `<file>.corrupt` unchanged, the new file holds only
  what this process knows, and the tell reaches the operator;
* the **named** path (`VENYA_CONFIG`) is its own cell, because `config_source_problem()` reads the
  same bytes a second time and answers the pre-ceremony gate — without its own `UnicodeDecodeError`
  arm the fix moves the raise from one reader to the other instead of removing it;
* the read names its encoding, so the answer does not depend on the machine's locale.

The paired negative is the half that keeps this honest: a config that is perfectly good UTF-8,
including text outside ASCII, still loads, still round-trips key for key, creates no sibling, and
says nothing. A guard that reaches past the bytes it was written for turns every good config into
a warning.
"""

import json
from pathlib import Path

import pytest
from venya_cli.api_client import Config

CORE_URL = "https://core.example.test"
NEW_TOKEN = "tok-B"

#: invalid-UTF-8 shapes, each inside otherwise-valid JSON, so only the decode can reject them
INVALID_BYTES = {
    "lone_0xff": b'{"server_url": "https://core.example.test", "acc\xffESS": "tok-a"}',
    "truncated_sequence": b'{"server_url": "https://core.example.test", "n": "\xc3"}',
}

#: a healthy config whose text leaves ASCII — the shape a narrow or wrong encoding damages.
#: `ensure_ascii=False` is the whole point: the default escapes `é` to `\u00e9`, which is ASCII
#: bytes, and a paired negative made of ASCII bytes cannot fail under a narrow encoding.
HEALTHY_NON_ASCII = json.dumps(
    {"server_url": CORE_URL, "access_token": "tok-a", "note": "café — operator's own note"},
    ensure_ascii=False,
).encode()


def _plant(tmp_path: Path, raw: bytes) -> Path:
    """A fixture-planted session file in a fresh directory — never a real user config."""
    path = tmp_path / "config.json"
    path.write_bytes(raw)
    return path


@pytest.mark.parametrize("raw", sorted(INVALID_BYTES.values()), ids=sorted(INVALID_BYTES))
def test_one_invalid_byte_is_kept_when_the_writer_next_saves(tmp_path: Path, raw: bytes, capsys) -> None:
    """The byte the reader cannot decode is the byte the writer must not publish over."""
    config = Config(config_file=_plant(tmp_path, raw))

    assert config.read is False
    assert config.damaged_bytes is True, "the decode failure was not recognised as a damaged read"

    config.access_token = NEW_TOKEN  # what `venya login` does at the end of a ceremony

    kept = tmp_path / "config.json.corrupt"
    assert kept.exists(), "the bytes this tool could not decode were not preserved"
    assert kept.read_bytes() == raw, "the preserved copy must be the operator's own bytes, unchanged"
    assert json.loads((tmp_path / "config.json").read_text()) == {
        "access_token": NEW_TOKEN
    }, "the new file holds exactly what this process knows, and nothing read off the damaged bytes"

    err = capsys.readouterr().err
    assert "could not be read as a config" in err
    assert "config.json.corrupt" in err
    assert "venya config set-server" in err, "the tell carries the verb that puts the core back"
    assert NEW_TOKEN not in err, "and the tell still names the act, never a value"


def test_a_named_config_with_an_invalid_byte_says_why_and_still_repairs(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    """`VENYA_CONFIG` named: the second reader of the same bytes answers with a cause, not a raise.

    This is the cell that a fix confined to `_load` fails: `config_source_problem()` reads the file
    again, and without its own arm the codec error simply moves to the other reader — the pre-
    ceremony gate and `venya config show` would still die on a byte.
    """
    path = _plant(tmp_path, INVALID_BYTES["lone_0xff"])
    monkeypatch.setenv("VENYA_CONFIG", str(path))

    config = Config()  # the program's own choice of path is replaced by the operator's naming

    assert config.named_by_operator is True
    assert config.read is False
    assert config.damaged_bytes is True
    assert config.source_error is not None, "the named path was left without a cause"
    assert "is not valid UTF-8 text" in config.source_error, config.source_error
    assert str(path) in config.source_error, "the cause names the path the operator has to act on"

    config.access_token = NEW_TOKEN

    assert (tmp_path / "config.json.corrupt").read_bytes() == INVALID_BYTES["lone_0xff"]
    assert json.loads((tmp_path / "config.json").read_text()) == {"access_token": NEW_TOKEN}


# --- the paired negatives: nothing about a good config changes --------------------------------


@pytest.mark.parametrize(
    "raw",
    [json.dumps({"server_url": CORE_URL, "access_token": "tok-a"}).encode(), HEALTHY_NON_ASCII],
    ids=["ascii", "non-ascii-utf8"],
)
def test_a_valid_config_still_loads_and_saves_unchanged(
    tmp_path: Path, raw: bytes, capsys
) -> None:
    """Same keys, no sibling, not one word on stderr — the pair a too-broad guard breaks silently.

    The non-ASCII cell is the one that bars an encoding narrower than UTF-8: under one, the byte
    sequence for `é` fails to decode, the guard treats a healthy file as damaged, and a perfectly
    good config is renamed aside and replaced by a warning on every save.
    """
    path = _plant(tmp_path, raw)
    config = Config(config_file=path)
    assert config.read is True
    assert config.damaged_bytes is False

    config.access_token = NEW_TOKEN

    after = json.loads(path.read_text())
    assert after == {**json.loads(raw), "access_token": NEW_TOKEN}, "the operator's keys are untouched"
    assert [q.name for q in tmp_path.iterdir()] == ["config.json"], "no .corrupt on a good read"
    assert capsys.readouterr().err == "", "and a healthy config is silent"