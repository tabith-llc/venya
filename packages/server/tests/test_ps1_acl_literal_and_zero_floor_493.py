# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#493 — the zero-enumeration floor of the ps1 protected-DACL gate, pinned by its existence.

The gate at the tail of ``install-venya-cli.ps1`` has three independent floors in one block, and
this file owns the middle one: ``if ($verified -eq 0 -and (Test-Path -LiteralPath $Base))`` must
``Fail``, because a run that enumerated nothing under an existing install root has verified nothing
and must not read as a pass. That is the failure the ticket is titled for.

Why it needed its own file rather than a line in the 400 family. ``test_ps1_acl_honesty_400.py``
pins the disclosure ORDER and the ``-ErrorVariable``/per-item catch plumbing;
``test_ps1_testpath_literal_628.py`` tripwires the positional-``Test-Path`` revert;
``test_ps1_hash_literal_reads_642.py`` sweeps the verbs. All three read GREEN against a copy with
this floor inverted — measured, not inferred — so a silent revert of the floor alone regressed
green until this file existed. It deliberately does not re-sweep the verbs the siblings already
cast: a second net over the same sites is drift-bait, and by #642's own doctrine a verb-scope change
belongs in the owning family file, in the open.

The two floors beside this one are pinned elsewhere and are named here so the block is not half-read
by anyone: ``$notChecked -gt 0`` by ``test_ps1_acl_honesty_400.py``, and ``$protected -gt 0`` by the
same file's ``_protected_floor`` (#679). A leg that closes one floor and leaves the others covered by
prose has left the class re-openable.

STATIC CELL, the #642 Linux limit verbatim: no pwsh, no execution, no product byte moved; green means
the shipped TEXT keeps the floor. Behavioural proof remains a win11 run, which needs a person at the
machine and a boot agreed in advance. The repo root is resolved from this file's own location and from
nothing else, so no environment can point the gate at a copy of its own choosing.
"""

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SRC = (REPO_ROOT / "install-venya-cli.ps1").read_text(encoding="utf-8")


def _zero_floor(text: str) -> str | None:
    """The #493 floor branch — `$verified -eq 0` tested in an `if` whose body FAILs — or None.

    Textual window in the #400 idiom (locate, then bound the body), because the condition carries a
    nested `)` and a single regex over parens would either miss it or vacuously match prose. The
    `if\\s*\\(` anchor is what stops a comment naming the variable from reading as the gate.
    """
    m = re.search(r"if\s*\(\s*\$verified\s*-eq\s*0\b", text)
    if not m:
        return None
    window = text[m.start() : m.start() + 1200]
    end = window.find("\n    }")
    body = window[: end if end != -1 else len(window)]
    return body if re.search(r"\bFail\b", body) else None


def test_zero_enumeration_fails_loudly() -> None:
    """POSITIVE: the floor branch ships, keyed on `$verified -eq 0`, and its body Fails."""
    assert _zero_floor(SRC) is not None, (
        "#493's zero-enumeration floor is gone or inverted: a run that verified 0 files under an "
        "existing $Base must Fail — 'verifies zero files and passes' is the row's titled defect"
    )


def test_floor_refusal_names_the_remedy() -> None:
    """The refusal text tells the operator what to report (shipped string, pinned as a decision)."""
    assert "report this message with the install directory" in SRC


def test_planted_inverted_floor_goes_red() -> None:
    """NEGATIVE half: the measured silent regression — floor inverted — must fail THIS cell."""
    inverted = SRC.replace(
        "if ($verified -eq 0 -and (Test-Path -LiteralPath $Base)) {",
        "if ($verified -gt 0 -and (Test-Path -LiteralPath $Base)) {",
    )
    assert inverted != SRC, "the planted form must exist to be planted against (site renamed? update this cell visibly)"
    assert _zero_floor(inverted) is None, "an inverted zero-floor must read RED — absence/inversion IS caught"


def test_planted_removed_floor_goes_red() -> None:
    """NEGATIVE half, deletion face: the branch lifted out entirely must read RED, not vacuous-green."""
    removed = re.sub(
        r"    # Zero-enumeration guard \(#493\)[\s\S]*?\n    \}\n",
        "",
        SRC,
        count=1,
    )
    assert removed != SRC, "the floor block's shape moved — re-pin this planting to the live text"
    assert _zero_floor(removed) is None, "a deleted floor must fail the existence cell"


def test_positive_control_the_detector_can_pass() -> None:
    """The detector is not an always-hit: a hand-written kept form reads CLEAN through it."""
    kept = 'if ($verified -eq 0 -and (Test-Path -LiteralPath $Base)) {\n    Fail "x"\n}\n'
    assert _zero_floor(kept)
