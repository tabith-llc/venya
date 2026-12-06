# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#680 + #681 — the executor installer's two rc gates, pinned by CONDITION shape.

Both gates are CORRECT as shipped, and this file changes nothing about them. What was missing is a
test that would notice if either stopped being correct: the build gate's ``$BUILD_RC`` and the
registration gate's ``$REG_EXIT`` each decide whether an install aborts, and before this file neither
condition appeared anywhere in the test plane. ``REG_EXIT``'s single mention was a docstring in
``test_installer_key_mode_pin_verified_457.py`` naming the house pattern while asserting nothing about
the registration block — re-derive: ``git grep -nF -- 'REG_EXIT' <rev> -- 'packages/*/tests/*'``.

**Why shape and not message.** Each ticket's own proof is that inverting the operator keeps the
covering set green: ``-ne 0`` becomes ``-eq 0``, the abort is now armed on the success path, and every
cell still passes. A substring assertion on the ``error`` text survives any change to the operator, the
constant, or what the branch does. So each gate here is pinned on four properties: the rc capture
exists and sits between the step and the gate; there is exactly one comparison; its operator and
constant are the shipped ones; and the branch it opens actually aborts.

**#681 also pins the guidance ladder's reachability**, because half that row's title is "the
class-guidance ladder never prints". An operator-only pin would not catch a ladder detached from the
gate — the matchers could sit outside the branch, unreachable, while the operator stayed ``-ne 0``. The
reachability cell reads the ladder from INSIDE the gate's branch body and not from the file, so moving
it out reddens.

The instrument lesson this family paid for twice is honoured by the detectors: they take ``text`` as a
parameter rather than reading the module's copy, so every plant below supplies its own and no product
edit can turn a plant green or red by accident; and each detector refuses ambiguity instead of taking
the first match, so a duplicated gate is a red cell and not a silent choice.

STATIC CELLS. No pwsh, no guest, no cargo, no daemon — this file reads one shell script as text. The
rc SEMANTICS (that a stub's exit code reaches ``$?`` through the ``&&`` chain and the log redirect, and
that ``set -e`` kills a bare assignment but not the ``|| RC=$?`` capture) were proved separately by
stubbed runs recorded in the leg report; what these cells guard is the shipped TEXT that keeps them.
"""

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
INSTALLER = REPO_ROOT / "install-venya-executor.sh"

#: #680 — the build invocation's own tail, already pinned as an ordering anchor by
#: test_installer_dial_contract_order_745.py; reused here so the two files cannot drift apart.
#: Measured at this face it occurs exactly once, which is what makes it an anchor and not prose.
BUILD_CHAIN = "&& cargo build --release"

#: #681 — the registration invocation line. The bare words ``exec register`` occur FOUR times in this
#: script (:730 writes them into a generated config comment, :909 and :916 are prose), so the anchor
#: is the invocation itself; ``_rc_gate`` refuses an anchor that is not unique rather than guessing.
REG_CHAIN = 'venya" exec register'

LADDER_MATCHERS = (
    "Enrollment token has expired",
    "must never be stored unencrypted",
    "does not resolve",
)

_BUILD_IF = re.compile(r"if\s*\[\s+\$BUILD_RC\s+(?P<op>-\w+)\s+(?P<lhs>\S+?)\s*\]")
_REG_IF = re.compile(r'if\s*\[\s+"\$REG_EXIT"\s+(?P<op>-\w+)\s+(?P<lhs>\S+?)\s*\]')

#: The two rc captures, matched on a line that is NOT a comment. Both literals also appear inside
#: explanatory comments — `REG_EXIT=$?` names itself at the comment above its own site — so a plain
#: substring count reads two and calls a working gate ambiguous. `[^#]*` before the `||` is the rule.
_BUILD_CAPTURE = re.compile(r"^[^#\n]*\bBUILD_RC=\$\?[ \t]*$", re.MULTILINE)
_REG_CAPTURE = re.compile(r"^[^#\n]*\|\|[ \t]*REG_EXIT=\$\?[ \t]*$", re.MULTILINE)


def _source() -> str:
    return INSTALLER.read_text(encoding="utf-8")


def _branch(text: str, start: int, closer: str) -> str:
    """The body of the `if` opening at ``start``, up to ``closer`` at the same indent.

    The closer is matched WITH its newline and its exact indent, which is what keeps a nested `fi`
    from closing the outer branch early — the registration ladder's own `fi` sits four spaces deeper.
    """
    end = text.find(closer, start)
    return text[start : end if end != -1 else len(text)]


def _rc_gate(
    text: str,
    comparison: re.Pattern[str],
    capture: re.Pattern[str],
    before: str,
    closer: str,
) -> tuple[str | None, str | None]:
    """``(reason, body)`` for one rc gate; ``reason`` is None when the gate is sound.

    Five properties, checked in order, each with its own words: the step anchor is unique, so a
    comment naming the step cannot stand in for the step; the rc capture appears exactly once outside
    comments; it sits after the anchor and before the comparison; exactly one comparison exists and
    reads ``-ne 0``; and the branch it opens contains ``exit 1``.
    """
    anchors = text.count(before)
    if anchors != 1:
        return f"the step anchor {before!r} occurs {anchors} times; an anchor must be unique", None
    caps = list(capture.finditer(text))
    if len(caps) != 1:
        return f"the rc capture appears {len(caps)} times outside comments; it must appear once", None
    hits = list(comparison.finditer(text))
    if not hits:
        return "no rc-gate comparison is present", None
    if len(hits) > 1:
        return f"{len(hits)} comparisons guard this gate; there must be exactly one", None
    m = hits[0]
    if not (text.index(before) < caps[0].start() < m.start()):
        return f"the rc capture does not sit between {before!r} and the comparison", None
    if m.group("op") != "-ne":
        return f"the operator is {m.group('op')!r}, not '-ne'", None
    if m.group("lhs") != "0":
        return f"the constant is {m.group('lhs')!r}, not 0", None
    body = _branch(text, m.start(), closer)
    if not re.search(r"\bexit\s+1\b", body):
        return "the branch does not exit 1", None
    return None, body


def _build_gate(text: str) -> tuple[str | None, str | None]:
    """#680's gate: does a FAILED cargo build stop the install?"""
    return _rc_gate(text, _BUILD_IF, _BUILD_CAPTURE, BUILD_CHAIN, "\nfi\n")


def _reg_gate(text: str) -> tuple[str | None, str | None]:
    """#681's gate: does a FAILED registration stop the install?"""
    return _rc_gate(text, _REG_IF, _REG_CAPTURE, REG_CHAIN, "\n        fi\n")


# --- #680 ---------------------------------------------------------------------------------------


def test_build_gate_is_gated_on_its_condition() -> None:
    """#680 AC1: the abort is pinned by the shape of its condition, not by its message.

    Why this is green on the shipped form, in the order the properties hold: ``BUILD_RC=$?`` is
    captured once, after the ``cargo build --release`` chain it reports on; exactly one comparison
    guards the gate; it reads ``-ne 0``, so a non-zero build enters the branch and a clean build does
    not; and the branch it opens runs ``exit 1``.
    """
    text = _source()
    reason, body = _build_gate(text)
    assert reason is None, "the build gate is not in the shape this guard pins: " + (reason or "unknown")
    assert "Rust build failed" in body, "the branch lost the message that names the log to read"


def test_planted_build_inversion_goes_red() -> None:
    """#680 AC2 negative 1: ``-ne 0`` → ``-eq 0``, the census's proven-green inversion."""
    text = _source()
    inverted = text.replace("if [ $BUILD_RC -ne 0 ]; then", "if [ $BUILD_RC -eq 0 ]; then", 1)
    assert inverted != text, "the planted form must exist to be planted against — the site moved"
    reason, _body = _build_gate(inverted)
    assert reason is not None, "an inverted build gate must read RED"
    assert "-eq" in reason, reason


def test_planted_build_deletion_goes_red() -> None:
    """#680 AC2 negative 2: the whole branch lifted out. Absence is not a vacuous green."""
    text = _source()
    removed = re.sub(r"if \[ \$BUILD_RC -ne 0 \]; then\n.*?\nfi\n", "", text, count=1, flags=re.DOTALL)
    assert removed != text, "the branch's shape moved — re-pin this planting to the live text"
    reason, _body = _build_gate(removed)
    assert reason is not None, "a deleted build gate must fail the condition cell"


def test_planted_build_constant_and_target_go_red() -> None:
    """#680 AC1's other two faces: the constant, and what the branch does with the status."""
    text = _source()
    other_constant = text.replace("if [ $BUILD_RC -ne 0 ]; then", "if [ $BUILD_RC -ne 1 ]; then", 1)
    assert other_constant != text, "the planted form must exist to be planted against"
    reason, _body = _build_gate(other_constant)
    assert reason is not None and "'1'" in reason, reason

    no_abort = text.replace('    error "Rust build failed. See $RUST_LOG"', '    warn "Rust build failed"', 1)
    no_abort = no_abort.replace('    cat "$RUST_LOG"\n    exit 1\nfi', "fi", 1)
    assert no_abort != text, "the branch's shape moved — re-pin this planting to the live text"
    reason, _body = _build_gate(no_abort)
    assert reason is not None and "exit 1" in reason, reason


def test_planted_build_capture_moved_before_the_chain_goes_red() -> None:
    """The capture is the whole trick: ``$?`` read too early reports the wrong command's status.

    The plant moves the capture ABOVE the build invocation, where it is still exactly one capture and
    still a valid shell line — it simply reports whatever the previous command left behind. Deleting
    it would be caught by the count; this is the shape a careless edit actually produces.
    """
    text = _source()
    moved = text.replace(
        "BUILD_RC=$?\nif [ $BUILD_RC -ne 0 ]; then",
        "if [ $BUILD_RC -ne 0 ]; then",
        1,
    )
    assert moved != text, "the planted form must exist to be planted against"
    moved = moved.replace(
        '    bash -c \'cd "$1/packages/executor"',
        'BUILD_RC=$?\n    bash -c \'cd "$1/packages/executor"',
        1,
    )
    assert moved != text, "the capture could not be re-planted above the chain"
    reason, _body = _build_gate(moved)
    assert reason is not None, "a capture ahead of the chain it reports on must read RED"
    assert "does not sit between" in reason, reason


def test_build_gate_positive_control() -> None:
    """AC3: the detector is not an always-hit — a hand-written sound form reads CLEAN."""
    kept = (
        "    bash -c 'cd x && cargo build --release >log 2>&1 && cp a b' \\\\\n"
        '        _ "$INSTALL_DIR"\n'
        "BUILD_RC=$?\n"
        "if [ $BUILD_RC -ne 0 ]; then\n"
        '    error "Rust build failed. See $RUST_LOG"\n'
        "    exit 1\n"
        "fi\n"
    )
    reason, body = _build_gate(kept)
    assert reason is None, reason
    assert body is not None and "exit 1" in body


# --- #681 ---------------------------------------------------------------------------------------


def test_registration_gate_is_gated_on_its_condition() -> None:
    """#681 AC1: the same shape, on the registration's exit status."""
    text = _source()
    reason, body = _reg_gate(text)
    assert reason is None, "the registration gate is not in the shape this guard pins: " + (reason or "unknown")
    assert "Executor registration failed" in body, "the branch lost the message that names the exit code"


def test_registration_ladder_is_reachable_from_the_gate() -> None:
    """#681's second half: the class guidance lives INSIDE the gate's branch, so it can print.

    Each of the three class matchers and the generic ``else`` arm must sit between the gate's opening
    line and its own ``fi``, and ``exit 1`` must be in that same span. A ladder left outside the
    branch keeps the operator correct and still never prints — which is why this cell reads the body
    and not the file.
    """
    text = _source()
    reason, body = _reg_gate(text)
    assert reason is None, reason or "unknown"
    missing = [m for m in LADDER_MATCHERS if m not in body]
    assert not missing, f"the guidance ladder lost these class matchers from inside the gate: {missing}"
    assert re.search(r"^\s*else\s*$", body, re.MULTILINE), "the ladder lost its generic fallback arm"
    assert re.search(r"\bexit\s+1\b", body), "the gate no longer aborts after the guidance"


def test_planted_registration_inversion_goes_red() -> None:
    """#681 AC2 negative 1: ``-ne 0`` → ``-eq 0``, the inversion the census proved green."""
    text = _source()
    inverted = text.replace('if [ "$REG_EXIT" -ne 0 ]; then', 'if [ "$REG_EXIT" -eq 0 ]; then', 1)
    assert inverted != text, "the planted form must exist to be planted against — the site moved"
    reason, _body = _reg_gate(inverted)
    assert reason is not None, "an inverted registration gate must read RED"
    assert "-eq" in reason, reason


def test_planted_registration_deletion_goes_red() -> None:
    """#681 AC2 negative 2: the gate lifted out entirely."""
    text = _source()
    start = text.index('        if [ "$REG_EXIT" -ne 0 ]; then')
    removed = text[:start] + text[start + len('        if [ "$REG_EXIT" -ne 0 ]; then\n') :]
    removed = re.sub(r"\n        fi\n", "", removed, count=1)
    assert removed != text, "the branch's shape moved — re-pin this planting to the live text"
    reason, _body = _reg_gate(removed)
    assert reason is not None, "a deleted registration gate must fail the condition cell"


def test_planted_ladder_detached_from_the_gate_goes_red() -> None:
    """The negative an operator-only pin cannot see: the matcher still in the file, out of the branch."""
    text = _source()
    detached = text.replace(
        '            if printf \'%s\' "$REG_OUTPUT" | grep -qiF "Enrollment token has expired"; then',
        "            if false; then",
        1,
    )
    assert detached != text, "the planted form must exist to be planted against — the ladder moved"
    reason, body = _reg_gate(detached)
    assert reason is None, f"the gate itself is still sound, so this plant must fail the OTHER cell: {reason}"
    assert "Enrollment token has expired" not in (body or ""), "the matcher is still inside the branch"


def test_registration_gate_positive_control() -> None:
    """AC3: a hand-written sound form reads CLEAN through the same detector."""
    kept = (
        '            "$INSTALL_DIR/.venv/bin/venya" exec register \\\n'
        "            2>&1) || REG_EXIT=$?\n"
        '        if [ "$REG_EXIT" -ne 0 ]; then\n'
        '            error "Executor registration failed (exit $REG_EXIT)"\n'
        '            if printf \'%s\' "$REG_OUTPUT" | grep -qiF "Enrollment token has expired"; then\n'
        '                error "CLASS: enrollment token EXPIRED."\n'
        "            else\n"
        '                error "Check that the token is valid."\n'
        "            fi\n"
        "            exit 1\n"
        "        fi\n"
    )
    reason, body = _reg_gate(kept)
    assert reason is None, reason
    assert body is not None and "exit 1" in body
