# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Interlock: the bandit hook must be able to PARSE every file it scans (#736 AC5).

The hook's scanner reports what it found and says nothing about what it could not
read. ``bandit/core/manager.py`` catches ``SyntaxError`` and any other ``Exception``
per file, appends the file to ``self.skipped``, logs one line and carries on — so
the process exit code reflects FINDINGS ONLY. A scanner that cannot parse the tree
therefore reports zero issues at rc 0. That is not a hypothetical: when the pinned
rev predated the interpreter's AST, 156 of the 166 files the hook's own ``-r``/``-x``
arguments select failed to parse and the gate printed green over all of them.

Moving the pin fixed that day's blindness. This cell is the alarm for the next one.
It runs the declared bandit over the hook's own selection and asserts bandit's
machine-readable ``errors`` list is empty. That list is the instrument because it is
populated identically at every rev carrying a JSON formatter — measured at the old
pin (156 entries, reason ``exception while scanning file``) and at the current one
(empty) — so the cell reddens when the SCANNER is the broken thing, not only when a
file is. The exit code is deliberately not the signal: it is the defect.

Scope is taken from the hook rather than re-globbed, by reusing the register
generator's own parser, so this cell and ``docs/bandit-nosec-suppressions.md`` scan
one definition of "scanned source" and cannot drift apart (the refs 485 lesson).
The surface is therefore the hook's, untracked residue included — which is the point:
a stale copy under ``packages/`` that the hook would walk is a copy this cell must
walk too.

Stated rather than assumed: this cell runs the bandit the repo DECLARES. The hook
runs pre-commit's own environment at the ``rev`` in ``.pre-commit-config.yaml``. The
two are held together by the declared floor matching the pin, which is a separate
interlock and is not claimed here.
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

_CORE_PKG = Path(__file__).resolve().parents[1]
_REPO_ROOT = _CORE_PKG.parents[1]
_GEN = _CORE_PKG / "scripts" / "gen_bandit_suppressions.py"

_spec = importlib.util.spec_from_file_location("gen_bandit_suppressions", _GEN)
gen = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gen)

#: Grammar no Python parser accepts, so the negative does not depend on a rev being
#: blind: a syntax error is the one parse failure every bandit reports the same way.
_UNPARSEABLE = "def broken(:\n    pass\n"

_HOOK_CONFIG = """\
repos:
  - repo: https://github.com/PyCQA/bandit
    rev: 1.9.4
    hooks:
      - id: bandit
        args: ["-r", "packages/", "-x", "packages/demo/tests/"]
"""


def _hook_errors(root: Path) -> list[dict]:
    """bandit's ``errors`` list over the hook's own selection of ``root``."""
    recurse, excludes = gen.load_bandit_args(root)
    # shortcut: judges the declared bandit not the hook env, until a cell ties the config rev to one version
    argv = [sys.executable, "-m", "bandit", "-f", "json", "-q"]
    for target in recurse:
        argv += ["-r", target]
    if excludes:
        argv += ["-x", ",".join(excludes)]
    # check=False is the point, not an omission: the return code is bandit's
    # findings-only signal and is deliberately not what this cell judges.
    proc = subprocess.run(argv, cwd=root, capture_output=True, text=True, check=False)
    try:
        return json.loads(proc.stdout)["errors"]
    except (json.JSONDecodeError, KeyError):
        # A scanner that will not run is louder than one that will not parse, and
        # both must reach the reader rather than pass as an empty list.
        raise AssertionError(
            "bandit produced no machine-readable report; the parse alarm cannot "
            f"run. rc={proc.returncode} stdout[:200]={proc.stdout[:200]!r} "
            f"stderr[:200]={proc.stderr[:200]!r}"
        ) from None


def test_every_file_the_hook_scans_parses():
    """The alarm: zero files the hook points at went unread."""
    errors = _hook_errors(_REPO_ROOT)
    assert not errors, (
        "bandit could not parse these files the hook points at, and still exited 0 "
        "because it found nothing — the gate is reading blind: "
        + ", ".join(f"{e['filename']} ({e['reason']})" for e in errors)
    )


def test_the_alarm_reddens_on_an_unparseable_file(tmp_path):
    """Paired negative: a green that cannot redden is not evidence.

    A temp tree whose only in-scope file has grammar no parser accepts. The cell
    above cannot pass while the scanner is broken, and this cell cannot pass while
    the alarm is wired to anything but bandit's own report.
    """
    (tmp_path / "packages" / "demo").mkdir(parents=True)
    (tmp_path / "packages" / "demo" / "unparseable.py").write_text(_UNPARSEABLE, encoding="utf-8")
    (tmp_path / ".pre-commit-config.yaml").write_text(_HOOK_CONFIG, encoding="utf-8")

    errors = _hook_errors(tmp_path)

    assert [e["filename"] for e in errors] == ["packages/demo/unparseable.py"], (
        "the planted unparseable file was not reported — the alarm is wired to "
        f"something other than bandit's parse failures: {errors}"
    )
