# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#924 C4 (narrowed): the contract suite's OWN cells for ``render_command``.

The renderer is the one raw-emission path in the frozen contract: its docstring
rules that an ACCEPTED redirect pair crosses the ``sh -c`` payload RAW while every
other element is quoted. Until this file, the contract suite exercised the renderer
only DOWNSTREAM (the executor package's pipeline and audit cells). The two sibling
findings of C4 are NOT re-added here — ``redirect_pair`` and ``bound_secret_paths``
carry their own contract cells already (re-derived at leg start: 28 hits in
``test_relay_contract.py`` for the two names, zero for ``render_command``).

MIRRORED CLAIMS, read from the downstream reference cells and re-stated here
directly against the contract function (the harness is not mirrored — the claims
are):

1. ``test_executor_pipeline.py::test_accepted_pair_renders_raw_string`` —
   an ACCEPTED pair renders RAW: the ``<`` and its bound path cross unquoted, and
   the result is not what ``shlex.join`` would produce.
2. ``test_audit_record_single_rendering_733.py`` (the single-rendering cells) —
   a REFUSED pair renders QUOTED: an unbound ``<`` is not an accepted pair, so it
   is quoted like any other element, and the raw `` < `` form never appears.
3. the same file's plain-argv cell — a command carrying NO pair renders
   byte-identically to ``shlex.join``: the common path has zero drift.

The quoted cell DISCRIMINATES (criterion 2): it asserts the raw form is ABSENT and
the quoted form PRESENT, so it fails under a renderer that routes a refused pair
raw — and the raw cell fails under one that routes an accepted pair through
``shlex.join``. A cell that passed under either rendering would not be a negative.
"""

from __future__ import annotations

import shlex

from venya_contract import render_command

# The bound path shape the contract's own boundary builds (bound_secret_paths):
# CONTAINER_SECRET_DIR + the decimal PK. Used as an opaque string here — the
# renderer judges membership, never the path's meaning.
BOUND = "/run/secrets/venya/2"
UNBOUND = "/run/secrets/venya/999999"  # same shape, NOT in the allowed set


class TestTheAcceptedPairRendersRaw:
    def test_an_accepted_pair_crosses_unquoted(self):
        """Mirrors test_accepted_pair_renders_raw_string (executor pipeline)."""
        argv = ["/usr/bin/sort", "<", BOUND]
        rendered = render_command(argv, frozenset({BOUND}))
        # The ruled text: the pair RAW.
        assert rendered == "/usr/bin/sort < /run/secrets/venya/2"
        # The discrimination: NOT the shlex.join form — a renderer that routed
        # the accepted pair through shlex.join fails HERE ('<' quoted).
        assert rendered != shlex.join(argv)
        assert "'<'" not in rendered
        assert f"'{BOUND}'" not in rendered

    def test_an_accepted_pair_among_other_tokens_renders_raw_in_place(self):
        """The raw emission is IN PLACE: the tokens around the pair keep the
        renderer's quoting, and the pair itself stays raw."""
        argv = ["sh", "-c", "echo", "a b", "<", BOUND]
        rendered = render_command(argv, frozenset({BOUND}))
        assert "<" in rendered and "'<'" not in rendered
        assert f"'{BOUND}'" not in rendered
        # The surrounding element that NEEDS quoting keeps it — the renderer is
        # not "quote nothing", it is "quote everything but the accepted pair".
        assert "'echo a b'" not in rendered  # "echo a b" is one token below, quoted
        assert render_command(["echo", "a b", "<", BOUND], frozenset({BOUND})) == (
            "echo 'a b' < /run/secrets/venya/2"
        )


class TestTheRefusedPairRendersQuoted:
    def test_a_refused_pair_is_quoted_like_any_other_element(self):
        """Mirrors the 733 single-rendering cells' refused-command claim.

        The discrimination runs the OTHER direction from the raw cell: this cell
        fails under a renderer that emits a refused pair RAW — the raw form must
        be absent and the quoted form present.
        """
        argv = ["/usr/bin/sudo", "-S", "/usr/bin/apt", "install", "-y", "<", UNBOUND]
        allowed = frozenset({BOUND})  # the pair's path is NOT bound: refused
        rendered = render_command(argv, allowed)
        # The raw '<' form never appears for a refused pair: shlex.join's own
        # output quotes it, and the renderer for a refused command IS the join.
        assert " < " not in rendered
        # The quoted form is what a refused pair renders as.
        assert rendered == shlex.join(argv)
        assert "'<'" in rendered


class TestTheNoPairPathHasZeroDrift:
    def test_a_command_with_no_pair_renders_byte_identical_to_shlex_join(self):
        """Mirrors the 733 plain-argv cell: the common path is the join, byte
        for byte — including the elements that need quoting."""
        for argv in (
            ["ls", "-la", "/tmp"],
            ["echo", "a b"],
            ["sh", "-c", "cat /etc/hosts"],
            ["/usr/bin/sort", "<", "not-a-pair-at-all"],  # no '<' adjacency either
            ["grep", "-i", "it's", 'say "hi"'],
            [],
        ):
            assert render_command(argv, frozenset({BOUND})) == shlex.join(argv), argv
            assert render_command(argv, frozenset()) == shlex.join(argv), argv