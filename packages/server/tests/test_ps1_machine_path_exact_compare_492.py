# Copyright (c) 2026 Tabith LLC.
# Use of this file is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#492 — the Machine PATH membership test decides per entry, exactly, never by wildcard.

The installer's Machine PATH block asked `if ($machinePath -notlike "*$BinDir*")`. `-like` and
`-notlike` are WILDCARD operators and `$BinDir` is interpolated into the pattern, so a bin
directory whose path carries brackets has them read as a character class: the test can match a
DIFFERENT existing PATH entry, the installer prints "already contains", skips the addition, and
the shim is unreachable in new terminals; an unbalanced bracket throws a pattern error instead of
comparing. The uninstaller already decides membership for the same directory the right way —
split on `;`, compare each entry — and this file pins the installer to that shape.

STATIC CELLS, the #642 Linux limit verbatim: no pwsh, no execution, no installer run; green means
the shipped TEXT decides membership per entry with an exact comparison, appends `$BinDir` to the
trimmed existing value, and keeps both message strings. Behavioural proof (AC4) is a win11 run
and is DO-NOT-RUN in this leg — it joins the physical queue. The repo root is resolved from this
file's own location and from nothing else, so no environment can point the gate at a copy of its
own choosing.

Truth table, in the #493/#642 idiom. POSITIVE: the shipped block carries the per-entry exact
membership test, the unchanged append expression, and both verbatim messages. NEGATIVE: the
wildcard form as it shipped at the unfixed face, and a whole-string `-notcontains` variant that
skips the split, are planted through the same detectors and must read RED — a check that cannot
fail is not a guard.
"""

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SRC = (REPO_ROOT / "install-venya-cli.ps1").read_text(encoding="utf-8")

#: The wildcard predicate exactly as it shipped at the unfixed face (pinned by string, never line).
WILDCARD_FORM = 'if ($machinePath -notlike "*$BinDir*") {'

#: The two message strings the block must keep verbatim (acceptance: the refusal and
#: remediation paths keep their text; nothing else moves).
ADDED_MSG = 'Info "Added $BinDir to the MACHINE PATH (effective in new terminals)."'
PRESENT_MSG = 'Info "Machine PATH already contains $BinDir"'

#: The append expression — what gets written when the directory is absent. Pinned verbatim so
#: the fix moves the TEST, never the VALUE.
APPEND_EXPR = "($machinePath.TrimEnd(';') + ';' + $BinDir)"


def _machine_path_block(text: str) -> str | None:
    """The Machine PATH block — from its section marker to the `$env:Path` line that ends it —
    or None when the section is gone. Textual window in the #400 idiom (locate, then bound)."""
    m = re.search(r"# --- Machine PATH", text)
    if not m:
        return None
    window = text[m.start(): m.start() + 2000]
    end = window.find("$env:Path =")
    return window[: end if end != -1 else len(window)]


def _code_lines(block: str) -> str:
    """The block without whole-line `#` comments — prose, not calls (the #642 idiom).
    The fix's own comment names the wildcard form it replaces; a detector that read the
    comment would fail the fix and pass the defect."""
    return "\n".join(l for l in block.splitlines() if not l.strip().startswith("#"))


def _wildcard_membership(block: str) -> bool:
    """True when the block still decides membership with a wildcard operator on $BinDir."""
    return re.search(r"-(?:not)?like\s*\"\*?\$BinDir", _code_lines(block)) is not None


def _per_entry_exact_membership(block: str) -> bool:
    """True when the block splits the PATH and compares each entry exactly: a `-split ';'`
    feeding a per-entry test (`-contains`/`-notcontains`/`-ne`/`-eq` on `$BinDir`). A
    whole-string `-notcontains $BinDir` without the split is NOT this shape — it is always
    true, so every re-run duplicates the entry."""
    code = _code_lines(block)
    if "-split ';'" not in code:
        return False
    return re.search(r"-(?:no)?tcontains\s+\$BinDir|\$(?:\w+|_)\s+-(?:not)?(?:eq|ne)\s+\$BinDir", code) is not None


def test_membership_is_per_entry_exact_not_wildcard() -> None:
    """POSITIVE (the paired negative's green half): the shipped block decides per entry."""
    block = _machine_path_block(SRC)
    assert block is not None, "the Machine PATH section is gone — rename the marker visibly, do not re-point this gate at a copy"
    assert not _wildcard_membership(block), (
        "#492: the membership test is still a wildcard `-like \"*$BinDir*\"` — brackets in $BinDir "
        "read as a character class, a different entry can match, and the add is skipped"
    )
    assert _per_entry_exact_membership(block), (
        "#492: membership must be decided per PATH entry (split on ';' then an exact comparison, "
        "the uninstaller's shape) — no split means no per-entry decision"
    )


def test_add_appends_the_bin_dir_to_the_trimmed_existing_value() -> None:
    """POSITIVE: the value written when the directory is absent is the unchanged append —
    the fix moves the TEST, never the VALUE, and the Added message keeps its text."""
    block = _machine_path_block(SRC)
    assert block is not None
    assert APPEND_EXPR in block, "the append expression moved — acceptance 5: nothing but the membership test moves"
    assert ADDED_MSG in block, "the Added message text moved — acceptance 5"
    # The write is gated by the membership decision: one SetEnvironmentVariable('Path', …) in the
    # block, inside the membership branch, never unconditional.
    writes = re.findall(r"\[Environment\]::SetEnvironmentVariable\('Path'", block)
    assert len(writes) == 1, f"expected exactly one Machine PATH write in the block, found {len(writes)}"


def test_present_entry_skips_without_duplicating() -> None:
    """POSITIVE cell (acceptance 3): an already-present entry answers with the unchanged
    'already contains' message and writes nothing — the else branch, not a second append."""
    block = _machine_path_block(SRC)
    assert block is not None
    assert PRESENT_MSG in block, "the 'already contains' message text moved — acceptance 5"
    m = re.search(r"\}\s*else\s*\{([^}]*)\}", block)
    assert m is not None, "the membership decision lost its else branch"
    assert "SetEnvironmentVariable" not in m.group(1), (
        "the else branch writes — an already-present entry must skip, not duplicate"
    )


def test_planted_wildcard_form_goes_red() -> None:
    """NEGATIVE half 1: the wildcard predicate exactly as it shipped at the unfixed face,
    planted back into the fixed text, must read RED through the same detectors."""
    block = _machine_path_block(SRC)
    assert block is not None
    planted = block.replace(
        [l for l in block.splitlines() if re.match(r"\s*if\s*\(.*\$BinDir.*\)\s*\{", l)][0].strip(),
        WILDCARD_FORM,
    )
    assert planted != block, "the planted form must exist to be planted against (site renamed? update this cell visibly)"
    assert _wildcard_membership(planted), "the wildcard form must read RED — a planted revert IS caught"
    assert not _per_entry_exact_membership(planted), (
        "the wildcard form carries no split — the per-entry detector must also miss it"
    )


def test_planted_whole_string_notcontains_goes_red() -> None:
    """NEGATIVE half 2: a `-notcontains $BinDir` on the WHOLE string (no split) is the
    shape that looks fixed and duplicates on every re-run — the detector must refuse it."""
    block = _machine_path_block(SRC)
    assert block is not None
    split_line = [l for l in block.splitlines() if "-split ';'" in l][0]
    if_line = [l for l in block.splitlines() if re.match(r"\s*if\s*\(.*\$BinDir.*\)\s*\{", l)][0]
    planted = block.replace(split_line + "\n", "").replace(if_line.strip(), "if ($machinePath -notcontains $BinDir) {")
    assert planted != block, "the planted form must exist to be planted against"
    assert "-split ';'" not in _code_lines(planted), "the plant must remove the split to be the whole-string shape"
    assert not _per_entry_exact_membership(planted), (
        "a whole-string -notcontains with no split must read RED — it is always true and "
        "duplicates the entry on every re-run"
    )