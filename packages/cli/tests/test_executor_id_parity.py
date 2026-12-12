# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Parity guard for the two executor_id validation copies.

`validate_executor_id` exists in both `venya_cli.executor_id` (client-side
pre-send validation) and `server.utils.executor_id` (server-side trust
boundary). The copies are deliberate (server must not depend on the CLI
package; CLI must stay standalone) but they MUST NOT diverge: a loosened
server copy would accept IDs the client never sends, a tightened one would
reject valid enrollments. Any change to either module must be applied to
both — this test fails otherwise.

Ticket: executor-id-dual-copy-drift.
"""

import inspect
import textwrap
from types import CodeType

import pytest
from server.utils import executor_id as server_mod
from venya_cli import executor_id as cli_mod

# The identity space the two copies share: the instruction stream, the constants
# it embeds, and the four name spaces it draws from. `co_names` was missing from
# this set until leg 5245, which left the cell blind to a drift that renames a
# symbol in one copy only — the rename lands in no instruction and no constant,
# so `co_code` and `co_consts` stayed byte-identical while the copies stopped
# referring to the same things.
#
# Left out on purpose, each for a reason measured against the live pair rather
# than assumed: `co_filename` and `co_firstlineno` differ between two files by
# construction, `co_qualname` may embed a module path, and the position tables
# (`co_positions`, `co_linetable`, `co_exceptiontable`) track where source sits
# on the page rather than what it means. Argument shape is already pinned by
# `test_inspect_signature_matches` below.
IDENTITY_ATTRS = (
    "co_code",
    "co_consts",
    "co_names",
    "co_varnames",
    "co_freevars",
    "co_cellvars",
)


def _identity_drift(one, other):
    """The identity attributes on which two code objects disagree."""
    return [name for name in IDENTITY_ATTRS if getattr(one, name) != getattr(other, name)]


def _drifted_server_code(old, new):
    """Compile the live server copy with one substitution applied.

    A substitution that does not apply is refused rather than quietly compiled:
    an unapplied drift would hand the negatives an identical pair and they would
    pass on a source they never changed.
    """
    source = textwrap.dedent(inspect.getsource(server_mod))
    assert source.count(old), f"drift target absent from the server copy: {old!r}"
    drifted = source.replace(old, new)
    assert drifted != source, f"drift substitution was a no-op: {old!r} -> {new!r}"
    module = compile(drifted, "<drifted-server-copy>", "exec")
    found = [
        const for const in module.co_consts if isinstance(const, CodeType) and const.co_name == "validate_executor_id"
    ]
    assert len(found) == 1, f"expected one function definition in the drifted copy, found {len(found)}"
    return found[0]


# Shared case table: (value, expect_valid)
CASES = [
    ("ab", True),
    ("a-b", True),
    ("venya-exec-1", True),
    ("jump-1", True),
    ("a1", True),
    ("x" * 64, True),  # max length, all-alnum
    ("a" + "-b" * 31 + "c", True),  # exactly 64 chars with hyphens
    ("a", False),  # too short
    ("x" * 65, False),  # too long
    ("-ab", False),  # leading hyphen
    ("ab-", False),  # trailing hyphen
    ("Ab", False),  # uppercase
    ("a_b", False),  # underscore
    ("a.b", False),  # dot
    ("a b", False),  # space
    # The $-anchor defect's own shapes (leg 5237, review finding 2): re.match + $
    # matches BEFORE a trailing newline, so the anchor let these through while the
    # pattern read as whole-string. fullmatch at both copies closes it; the
    # non-trailing row was always refused and stays pinned against anchor-dropping
    # "fixes".
    ("ab\n", False),  # trailing newline — the defect's shape, one character
    ("ab\nbeta7", False),  # newline not trailing — never the $ semantics
    ("", False),  # empty
]


class TestExecutorIdParity:
    def test_constants_identical(self):
        assert cli_mod.EXECUTOR_ID_PATTERN == server_mod.EXECUTOR_ID_PATTERN
        assert cli_mod.EXECUTOR_ID_MIN_LENGTH == server_mod.EXECUTOR_ID_MIN_LENGTH
        assert cli_mod.EXECUTOR_ID_MAX_LENGTH == server_mod.EXECUTOR_ID_MAX_LENGTH

    def test_function_bytecode_identical(self):
        """Every identity attribute must match (docstrings may differ; code may not)."""
        drift = _identity_drift(cli_mod.validate_executor_id.__code__, server_mod.validate_executor_id.__code__)
        assert not drift, f"the two copies of validate_executor_id differ in: {drift}"

    @pytest.mark.parametrize(
        "old,new,expected",
        [
            # A changed instruction: an operand swap that compiles to different
            # bytecode while drawing on the same names and constants.
            (
                "    return executor_id",
                "    executor_id = executor_id\n    return executor_id",
                ["co_code"],
            ),
            # A changed constant: a reworded message, same instruction stream.
            (
                '"Invalid executor_id: must be a non-empty string"',
                '"Invalid executor_id: must be a NON-EMPTY string"',
                ["co_consts"],
            ),
            # A changed name: the dimension this cell could not see before 5245.
            # Renamed at both sites, as a real one-copy refactor would, so the
            # drift is the name and nothing else.
            ("_EXECUTOR_ID_RE", "_EXECUTOR_ID_RE_SRV", ["co_names"]),
        ],
    )
    def test_one_copy_drift_reddens_exactly_one_dimension(self, old, new, expected):
        """Each dimension of the identity set has a negative that reddens it.

        The expectation is the exact set, not a member of it: a drift that
        reddened two dimensions at once would not be evidence that the third is
        watched.
        """
        drift = _identity_drift(cli_mod.validate_executor_id.__code__, _drifted_server_code(old, new))
        assert drift == expected, f"drift {old!r} reddened {drift}, expected {expected}"

    @pytest.mark.parametrize("value,valid", CASES)
    def test_shared_case_table(self, value, valid):
        for mod in (cli_mod, server_mod):
            if valid:
                assert mod.validate_executor_id(value) == value
            else:
                with pytest.raises(ValueError):
                    mod.validate_executor_id(value)

    @pytest.mark.parametrize("value,valid", CASES)
    def test_error_messages_identical(self, value, valid):
        """Both copies must raise byte-identical error messages."""
        if valid:
            return
        msgs = []
        for mod in (cli_mod, server_mod):
            try:
                mod.validate_executor_id(value)
                msgs.append(None)
            except ValueError as e:
                msgs.append(str(e))
            except TypeError:
                msgs.append("TypeError")
        assert msgs[0] == msgs[1], f"message drift for {value!r}: {msgs}"

    def test_non_string_rejected_identically(self):
        for mod in (cli_mod, server_mod):
            with pytest.raises(ValueError):
                mod.validate_executor_id(None)

    def test_sources_differ_only_in_docstring(self):
        """Tripwire for structural drift beyond the constants/bytecode checks."""

        def strip_doc(src: str) -> str:
            lines = [ln for ln in src.splitlines() if ln.strip() and not ln.strip().startswith("#")]
            out, in_doc = [], False
            for ln in lines:
                if not in_doc and ln.startswith(('"""', "'''")):
                    if ln.count('"""') >= 2 or ln.count("'''") >= 2:
                        continue
                    in_doc = True
                    continue
                if in_doc:
                    if '"""' in ln or "'''" in ln:
                        in_doc = False
                    continue
                out.append(ln)
            return "\n".join(out)

        assert strip_doc(inspect.getsource(cli_mod)) == strip_doc(inspect.getsource(server_mod))

    def test_inspect_signature_matches(self):
        assert inspect.signature(cli_mod.validate_executor_id) == inspect.signature(server_mod.validate_executor_id)
