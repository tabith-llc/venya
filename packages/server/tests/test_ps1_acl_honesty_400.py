# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Static honesty cells for the ps1 protected-DACL gate (ticket #400, condition pin #679).

No pwsh runner on the Linux dev box — execution UNVERIFIED, riding the #328 win11
window; static review cells mirror the ps1 idiom in
test_installer_origin_pin_posture.py. The gate counts files under the install
root for protected DACLs; it must never print a bare PASS over a
SilentlyContinue-blinded (unverified) count. The pass claim is reachable only
on the zero-not-checked branch; the disclosure branch names the not-checked
count. Truth table: positive = clean full-coverage tree passes; negative =
unreadable items force the INCOMPLETE disclosure, never a bare "passed".

#679 added the enforcement CONDITION pin. This gate has three independent floors
in one block, and before #679 only one of them was pinned as logic: the coverage
condition ``$notChecked -gt 0`` was pinned by its own text below, the zero-floor
condition ``$verified -eq 0`` has its own family file
(``test_ps1_acl_literal_and_zero_floor_493.py``), and the protected-DACL
condition ``$protected -gt 0`` was covered only by a substring of the ``Fail``
MESSAGE — which survives any change to the operator, the constant, or what the
branch does. ``_protected_floor`` keys on the shape instead, and the three
planted forms below prove it reddens on each.
"""

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SRC = (REPO_ROOT / "install-venya-cli.ps1").read_text(encoding="utf-8")


def _acl_block() -> str:
    m = re.search(
        r"Verifying no file was left with a protected DACL.*?(?=\n\s*# --- Machine PATH)",
        SRC,
        re.DOTALL,
    )
    assert m, "ACL gate block not found — re-anchor by symbol before editing"
    return m.group(0)


def test_pass_claim_gated_on_full_coverage() -> None:
    block = _acl_block()
    # the not-checked disclosure is tested BEFORE the pass claim prints
    assert "$notChecked -gt 0" in block
    assert block.index("$notChecked -gt 0") < block.index("ACL check passed")
    # the disclosure names what was NOT checked and what was verified
    assert "NOT checked" in block
    assert "$verified" in block
    # errors are collected, not swallowed: enumeration via -ErrorVariable,
    # ACL reads via per-item try/catch under -ErrorAction Stop
    assert "-ErrorVariable enumErr" in block
    assert "Get-Acl -LiteralPath $_.FullName -ErrorAction Stop" in block
    assert re.search(r"\} catch \{\s*\$notChecked\+\+", block), "catch must count"
    # the Fail path for real protected hits stays intact
    assert "carry a protected DACL" in block


def test_no_silentlycontinue_blinding_in_gate() -> None:
    # paired negative: the blinded pattern that motivated #400 must not return
    assert "Get-Acl -LiteralPath $_.FullName -ErrorAction SilentlyContinue" not in SRC


#: The protected-DACL gate's condition, keyed by SHAPE — ``if ($protected <op> <literal>) {``.
#: Operator and literal are CAPTURED rather than assumed, so a planted ``-le 0`` or ``-gt 1`` is a
#: shape this family can NAME instead of a substring that quietly stops matching.
_PROTECTED_IF = re.compile(r"if\s*\(\s*\$protected\s+(?P<op>-\w+)\s+(?P<lhs>[^\s)]+?)\s*\)\s*\{")


def _protected_floor(text: str) -> tuple[str | None, str | None]:
    """``(reason, body)`` for the protected-DACL ``Fail`` branch; ``reason`` is None when it is sound.

    Shape, not message. Three things must hold: exactly one condition compares ``$protected``
    against zero, it uses a greater-than operator, and the branch it opens ``Fail``s. Each break
    produces a named reason instead of a green cell, which is what makes the negatives below
    readable rather than merely red.

    ``text`` is a parameter and not this module's ``SRC``, so a plant supplies its own copy: a check
    whose inputs its caller cannot set is not a check.
    """
    hits = list(_PROTECTED_IF.finditer(text))
    if not hits:
        return "no `if ($protected <op> <literal>)` condition is present", None
    if len(hits) > 1:
        return f"{len(hits)} conditions compare $protected; the gate must have exactly one", None
    m = hits[0]
    if m.group("op") != "-gt":
        return f"the operator is {m.group('op')!r}, not '-gt'", None
    if m.group("lhs") != "0":
        return f"the constant is {m.group('lhs')!r}, not 0", None
    window = text[m.start() : m.start() + 1200]
    end = window.find("\n    }")
    body = window[: end if end != -1 else len(window)]
    if not re.search(r"\bFail\b", body):
        return "the branch does not Fail", None
    return None, body


def test_protected_dacl_fail_is_gated_on_its_condition() -> None:
    """#679 AC1 + AC2: the enforcement branch, pinned by the shape of its condition.

    Why this is green on the shipped form, in three named properties — a substring assertion on the
    ``Fail`` message would miss every one of them:

    1. the counter exists: ``$protected`` is incremented for each file whose ACL reports
       ``AreAccessRulesProtected``;
    2. the polarity is right: the branch's condition compares that counter against zero with
       ``-gt``, so a protected file enters the branch and a clean tree does not;
    3. the refusal is the enforcement: the branch the condition opens calls ``Fail``.
    """
    block = _acl_block()
    assert re.search(r"\$protected\+\+", block), "the counter this condition reads stopped counting"
    assert "AreAccessRulesProtected" in block, "the ACL property the counter reads is gone"
    reason, body = _protected_floor(block)
    assert reason is None, "the protected-DACL gate is not in the shape this guard pins: " + (reason or "unknown")
    assert "Fail" in body, "the condition pins a branch that no longer refuses"


def test_planted_protected_inversion_goes_red() -> None:
    """#679 AC2 negative 1: ``-gt 0`` → ``-le 0``, the census's proven-green inversion."""
    block = _acl_block()
    inverted = block.replace("if ($protected -gt 0) {", "if ($protected -le 0) {")
    assert inverted != block, "the planted form must exist to be planted against — the site moved"
    reason, _body = _protected_floor(inverted)
    assert reason is not None, "an inverted protected-DACL condition must read RED"
    assert "-le" in reason, reason


def test_planted_protected_deletion_goes_red() -> None:
    """#679 AC2 negative 2: the whole branch lifted out. Absence is not a vacuous green."""
    block = _acl_block()
    removed = re.sub(r"    if \(\$protected -gt 0\) \{\n.*?\n    \}\n", "", block, count=1, flags=re.DOTALL)
    assert removed != block, "the branch's shape moved — re-pin this planting to the live text"
    reason, _body = _protected_floor(removed)
    assert reason is not None, "a deleted protected-DACL branch must fail the condition cell"


def test_a_changed_constant_or_branch_target_also_goes_red() -> None:
    """#679 AC1's other two faces: the constant, and what the branch does with the count."""
    block = _acl_block()
    other_constant = block.replace("if ($protected -gt 0) {", "if ($protected -gt 1) {")
    assert other_constant != block, "the planted form must exist to be planted against"
    reason, _body = _protected_floor(other_constant)
    assert reason is not None and "'1'" in reason, reason

    no_refusal = block.replace('        Fail "$protected file(s)', '        Info "$protected file(s)')
    assert no_refusal != block, "the Fail call moved — re-pin this planting to the live text"
    reason, _body = _protected_floor(no_refusal)
    assert reason is not None and "Fail" in reason, reason


def test_protected_detector_positive_control() -> None:
    """#679 AC3: the detector is not an always-hit — a hand-written sound form reads CLEAN.

    The census recorded two false zeros in this family before this cell existed: an unproven
    pathspec glob, and a spaced English pattern that cannot match an underscored identifier. A
    control beside the assertion is what turns a zero into a measured absence.
    """
    kept = "    if ($protected -gt 0) {\n" '        Fail "$protected file(s) carry a protected DACL."\n' "    }\n"
    reason, body = _protected_floor(kept)
    assert reason is None, reason
    assert body is not None and "Fail" in body
