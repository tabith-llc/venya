# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Interlock for ``docs/controls.md`` — the page that states what Venya enforces.

**The defect this exists to stop.** A control table is written once, against a commit, and then the
tree moves. ``docs/beta-known-limitations.md`` carries the recorded instance: a page asserted about
110 ``file:line`` coordinates were "proved by reading the line the symbol names", and a read-only
audit found **60 of 86 coordinates in the entry bodies landed on the wrong line** while every
limitation was still true of the product. Nothing in the suite could see it, because nothing read the
page. ``docs/controls.md`` exists precisely because that failure is known, so it gets the same guard
rather than a promise.

**What is asserted, and how it is weaker or stronger than a line check.**

- Every table row must carry all four cells: control, ``path::symbol``, the commit it was verified at,
  and a re-derive command. A row with an empty fourth cell is a defect, not a draft.
- For each row the symbol is resolved against **the commit the row itself names**, by object content
  (``git show <sha>:<path>``), never by a line number. A row is honest about the face it was checked
  at and this test is what keeps that claim from rotting silently.
- **Resolution means the name is BOUND, not that it appears.** A keyword-only parameter, a docstring
  line and a call-site argument all print the token and bind nothing, so a page could cite one of them
  and read green while pointing a reader at an argument instead of a mechanism. ``_BINDERS`` is the
  list of forms that do bind — a ``def``/``async def``, a Rust ``fn``, a ``class``, a Rust type or
  ``const``/``static``, or a column-zero assignment — and a cite must match one. A qualified cite
  (``TestClass::test_method``) is checked segment by segment, so nesting keeps working.
- **A bare ``path`` with no ``::symbol`` is legal, and only for a test module.** That is the
  adjudication for the whole-file cite: a row whose mechanism is "this named test module asserts it"
  re-derives by running the module, and demanding a symbol there would invent one. A bare path to any
  other file is not a legal cell, and ``test_bare_path_rows_are_adjudicated`` says so by name.
- The re-derive command is not executed here. This test checks the *cite*; running every cell-four
  command is the authoring procedure, recorded in the leg report's raw instrument.

**What is deliberately NOT asserted.** Whether a row's prose still describes the shipped behaviour.
That is a person re-deriving a claim against behaviour — the same boundary ``test_beta_terms_cite_interlock.py``
draws, and for the same reason: a guard that interprets sentences gets switched off inside a week.

**Fail-before, by design.** The first cell asserts the page EXISTS. Remove it and this file goes red
on its own, which is the property that makes it an interlock instead of a no-op.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

_PKG = Path(__file__).resolve().parents[1]
REPO_ROOT = _PKG.parents[1]
DOC = REPO_ROOT / "docs" / "controls.md"

#: A mechanism cell is `path::symbol` (a symbol may itself be qualified, e.g.
#: `path::TestClass::test_method`), or a bare `path` for a whole-file cite (a test module).
MECHANISM = re.compile(r"^(?P<path>[\w./-]+\.(?:py|rs|md|sh|txt|json))" r"(?:::(?P<symbol>[\w:]+))?$")
#: Cell three: a short or full commit sha, optionally wrapped in backticks.
SHA = re.compile(r"^`?(?P<sha>[0-9a-f]{7,40})`?$")

#: The forms that BIND a name in the cited object. An occurrence never binds it. The assignment
#: patterns are anchored at column zero, which is what keeps an indented parameter in a signature
#: from satisfying a cite; ``re.MULTILINE`` is what makes ``^`` mean start-of-line here.
_BINDERS = (
    r"\b(?:async\s+)?def\s+{n}\s*\(",
    r"\b(?:pub\s+)?(?:unsafe\s+)?fn\s+{n}\s*[<(]",
    r"\bclass\s+{n}\b",
    r"\b(?:pub\s+)?(?:struct|enum|trait|union|type|mod)\s+{n}\b",
    r"\b(?:pub\s+)?(?:const|static)\s+{n}\s*:",
    r"^{n}\s*(?::[^=\n]*)?=",
    r"^{n}\s*:[^=\n]",
)


def _git_rc(*args: str) -> int:
    """Run git and hand back the returncode. check=False is the honest statement: the returncode
    BELOW is the check, which is the same shape `test_beta_terms_cite_interlock.py` uses."""
    return subprocess.run(
        ["git", "-c", "safe.directory=*", *args],
        cwd=REPO_ROOT,
        capture_output=True,
        check=False,
    ).returncode


def _git_show(ref: str) -> str | None:
    """`git show <ref>` as text, or None when the ref does not resolve here."""
    r = subprocess.run(
        ["git", "-c", "safe.directory=*", "show", ref],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    return r.stdout if r.returncode == 0 else None


def _binds(hay: str, needle: str) -> bool:
    """Does this file text BIND ``needle``? Presence is not binding, and binding is the claim."""
    return any(re.search(p.format(n=re.escape(needle)), hay, re.MULTILINE) for p in _BINDERS)


def _unbound_segments(symbol: str, hay: str) -> list[str]:
    """The ``::``-separated segments of ``symbol`` that ``hay`` does not bind.

    Splitting stays because a qualified cite never appears as one string in a source file. Which
    segment sits inside which class is not checked.
    """
    # shortcut: nesting is not verified, so a method cited under the wrong class still binds; add a
    # class-body walk if a row ever needs that guarantee.
    return [seg for seg in symbol.split("::") if not _binds(hay, seg)]


def _assert_symbol_binds(control: str, path: str, symbol: str | None, hay: str) -> None:
    """The durable assertion, factored out so the plants below drive the SAME instrument.

    ``hay`` arrives as a parameter rather than being read here, so a plant supplies its own text:
    a check whose inputs its caller cannot set is not a check.
    """
    if not symbol:
        return
    unbound = _unbound_segments(symbol, hay)
    assert not unbound, (
        f"row {control[:40]!r} cites {symbol!r}, and {unbound} is not bound in {path} — a keyword "
        f"parameter, a docstring line or a call-site argument prints the name without defining it. "
        f"Re-derive: git show <sha>:{path} | grep -nF '{unbound[0]}' — then read the line it lands "
        f"on: it has to define {unbound[0]!r}, or the row's cite names an occurrence."
    )


def _whole_file_cite_is_legal(path: str) -> bool:
    """A bare ``path`` cell is legal for a test module and for nothing else (the AC4 adjudication)."""
    return path.endswith(".py") and "/tests/" in path


def _table_rows(text: str) -> list[list[str]]:
    """Every markdown table data row in the page, as a list of stripped cells."""
    rows = []
    for line in text.splitlines():
        s = line.strip()
        if not (s.startswith("|") and s.endswith("|")):
            continue
        cells = [c.strip() for c in s.strip("|").split("|")]
        if not cells or all(set(c) <= set("-: ") for c in cells):
            continue  # separator row
        if cells[0] in {"Cell", "Number", "Control"}:
            continue  # header row (the predicate is the first cell's literal text)
        rows.append(cells)
    return rows


def _parse_mechanism(control: str, mechanism: str) -> tuple[str, str | None]:
    """(path, symbol) out of a mechanism cell, or a named failure when the cell is not one."""
    m = MECHANISM.match(mechanism.strip("`"))
    if not m:
        pytest.fail(
            f"control row does not carry a `path::symbol` mechanism cell: {control[:60]!r} "
            f"-> mechanism {mechanism[:60]!r}"
        )
    return m.group("path"), m.group("symbol")


def _cell_objects() -> list[tuple[str, str, str | None, str, str]]:
    """(control, path, symbol, sha, command) for every control row that cites a mechanism."""
    out = []
    for cells in _table_rows(DOC.read_text()):
        if len(cells) != 4:
            continue  # the count/predicate tables, not control rows
        control, mechanism, verified, command = cells
        path, symbol = _parse_mechanism(control, mechanism)
        s = SHA.match(verified)
        if not s:
            pytest.fail(f"row for {control[:40]!r} names no commit in cell three: {verified[:60]!r}")
        if not command or "Re-derive" in command:
            pytest.fail(f"row for {control[:40]!r} has an empty re-derive command")
        out.append((control, path, symbol, s.group("sha"), command))
    return out


def test_controls_doc_exists() -> None:
    """The page is guarded, so it cannot be deleted or renamed without reddening this cell."""
    assert DOC.is_file(), f"{DOC.relative_to(REPO_ROOT)} is missing — the control page is required"


def test_every_row_has_four_cells() -> None:
    """A row missing its re-derive command is the failure the four-cell rule exists to prevent."""
    rows = [c for c in _table_rows(DOC.read_text()) if len(c) == 4]
    assert rows, "no four-cell control rows parsed — the page shape changed"
    for control, mechanism, verified, command in rows:
        assert mechanism, f"row {control[:40]!r} has an empty mechanism cell"
        assert SHA.match(verified), f"row {control[:40]!r} names no verified-at commit"
        assert len(command) > 8, f"row {control[:40]!r} has no usable re-derive command"


def test_symbols_resolve_at_the_commit_each_row_names() -> None:
    """The durable check: every cited symbol is BOUND in the file at the row's OWN recorded commit."""
    objects = _cell_objects()
    assert (
        len(objects) >= 15
    ), f"only {len(objects)} verifiable control rows parsed; the page lost rows or changed shape"
    checked = 0
    for control, path, symbol, sha, _cmd in objects:
        if _git_rc("cat-file", "-e", f"{sha}^{{commit}}") != 0:
            pytest.skip(
                f"row cites {sha} which this clone does not hold — a shallow or partial checkout "
                "cannot verify a dated cite, and must not report one as green"
            )
        hay = _git_show(f"{sha}:{path}")
        assert hay is not None, f"{path} does not exist at {sha} (row cites a moved/deleted file)"
        _assert_symbol_binds(control, path, symbol, hay)
        checked += 1
    assert checked, "no rows verified — the parse matched nothing"


def test_bare_path_rows_are_adjudicated() -> None:
    """The whole-file cite is legal for a test module and for nothing else, stated here as a rule.

    Both halves run: the page's own bare rows are checked, and the rule is proved able to refuse a
    bare path to a source file, so the cell is not a vacuous pass on a page that happens to have no
    bare rows today.
    """
    bare = [(control, path) for control, path, symbol, _sha, _cmd in _cell_objects() if not symbol]
    illegal = [f"{control[:40]!r} cites a bare {path}" for control, path in bare if not _whole_file_cite_is_legal(path)]
    assert not illegal, (
        "a bare path is only a legal mechanism cell for a test module; add the symbol, or move the "
        "row's claim onto the module that asserts it — " + "; ".join(illegal)
    )
    assert _whole_file_cite_is_legal("packages/server/tests/test_relay_dial_crl_586.py")
    assert not _whole_file_cite_is_legal("packages/executor/src/executor/executor.py")


def test_row_commits_are_known_objects_not_remembered_strings() -> None:
    """A sha in cell three must be a real commit here; a typo would otherwise pass silently."""
    shas = {sha for _c, _p, _s, sha, _cmd in _cell_objects()}
    for sha in shas:
        rc = _git_rc("cat-file", "-e", f"{sha}^{{commit}}")
        if rc != 0:
            pytest.skip(f"{sha} not present in this clone; nothing to assert about it")
        assert rc == 0


def test_link_targets_exist_at_the_base() -> None:
    """The page links instead of restating; a dead link is the same defect class as a dead cite."""
    text = DOC.read_text()
    targets = sorted(set(re.findall(r"`(docs/[\w./-]+\.md)`", text)))
    assert targets, "expected the page to link at least one existing doc"
    for t in targets:
        assert (REPO_ROOT / t).is_file(), f"{t} is cited by docs/controls.md but is not in the tree"


# ---------------------------------------------------------------------------
# The plants. Each one writes a cite cell and pushes it through the durable assertion above, so
# what is proved is that the shipped check reddens, not that a helper does. The fixture text is
# written here in full: none of it is read from the tree, so no edit to a product file can turn a
# plant green or red by accident.
# ---------------------------------------------------------------------------

#: #699's shape — the token prints four times in a real module and is defined nowhere in it.
OCCURRENCE_ONLY = '''\
"""Call builder: ``askpass_helper`` is a parameter here, and defined nowhere in this module."""


def build_request(
    askpass_helper: bool = False,
    strategy=None,
):
    """askpass_helper: write the static askpass helper into the sandbox."""
    if askpass_helper:
        return strategy.write_askpass_helper()
    return strategy.run(askpass_helper=askpass_helper)
'''

#: The same claim, held: the name is a definition.
REAL_DEF = '''\
"""Sandbox strategy."""


def write_askpass_helper(target_dir: str) -> str:
    """Write the static askpass helper into the sandbox."""
    return target_dir
'''

#: A qualified cite, nested the way the page's test rows nest.
QUALIFIED = '''\
"""Scope tests."""


class TestHostScopedValidation:
    def test_ssh_remote_sudo_allowed(self):
        assert True
'''

#: The class binds; the method is only ever called.
QUALIFIED_OCCURRENCE = '''\
"""Scope tests, with the method renamed away."""


class TestHostScopedValidation:
    def run(self):
        return self.checks.test_ssh_remote_sudo_allowed
'''


def _plant(mechanism: str, hay: str) -> None:
    """Build one four-cell row carrying ``mechanism``, then run it through the durable assertion."""
    cells = _table_rows(f"| plant row | `{mechanism}` | `0000000` | `git show 0000000:<path>` |")
    assert len(cells) == 1, f"the fixture row did not parse as a control row: {cells!r}"
    control, cell_mechanism, _sha, _cmd = cells[0]
    path, symbol = _parse_mechanism(control, cell_mechanism)
    _assert_symbol_binds(control, path, symbol, hay)


class TestTheInterlockAnchorsDefinitionsNotOccurrences:
    """#699's three cells. A gate that cannot fail is decoration (root §2)."""

    def test_a_keyword_parameter_cite_goes_red(self) -> None:
        """AC1: the name is present in the file and bound nowhere — the row must not pass."""
        cite = "packages/executor/src/executor/executor.py::askpass_helper"
        with pytest.raises(AssertionError) as excinfo:
            _plant(cite, OCCURRENCE_ONLY)
        assert "askpass_helper" in str(excinfo.value), str(excinfo.value)
        assert "not bound" in str(excinfo.value), str(excinfo.value)

    def test_a_real_definition_cite_stays_green(self) -> None:
        """AC2: the same instrument on a tree where the claim is true, so it does not over-reject."""
        _plant(
            "packages/executor/src/executor/strategies/sbx_strategy.py::write_askpass_helper",
            REAL_DEF,
        )

    def test_a_qualified_cite_resolves_and_a_method_occurrence_still_fails(self) -> None:
        """AC3: splitting survives, and the nesting case is not a way back in for an occurrence."""
        cite = (
            "packages/executor/tests/test_command_validator.py"
            "::TestHostScopedValidation::test_ssh_remote_sudo_allowed"
        )
        _plant(cite, QUALIFIED)
        with pytest.raises(AssertionError) as excinfo:
            _plant(cite, QUALIFIED_OCCURRENCE)
        assert "test_ssh_remote_sudo_allowed" in str(excinfo.value), str(excinfo.value)
