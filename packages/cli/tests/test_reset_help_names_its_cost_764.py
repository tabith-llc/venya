# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#764 (CLI half) — the reset flag's own words say what the wipe costs, and `--help` is where an operator meets them.

Three operator-facing surfaces carried the advice and none of them carried the price:

* `venya init --help` described the flag as "only allowed when no users are enrolled", which is the
  bootstrap case and not the case the server's own `409` is steering people into — on an initialized core
  the wipe is admin-authorized and total (`require_admin_when_initialized`, ticket 450).
* the line printed immediately before the reset call said "Resetting core to pre-initialization state…"
  and nothing else, at the one moment the operator is about to lose every identity on the core.
* the pending-enrollment hint told people to reach for the flag to "clear it" — a pending row — without
  saying the same command also wipes credentials, tokens, memberships, sessions and the roles.

The help text is the generator's source, so `docs/cli-reference.md` is regenerated from it rather than
edited (the page is generated and drift-tested). The delete set itself is pinned against the server
commit in `packages/server/tests/test_wipe_text_names_its_cost_764.py`.

**What this leg did NOT do.** No prompt, no second confirmation, no new refusal: the flag still runs on
the same request in the same order. A cell below asserts exactly that, because the cheap way to make a
destructive path "say what it costs" is to change its behavior, and that is a different leg.
"""

import argparse
import re
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from venya_cli.cli import create_parser
from venya_cli.commands import cmd_init
from venya_cli.fido2_client import Fido2ClientError

_ROOT = Path(__file__).resolve().parents[3]
_DOC = _ROOT / "docs" / "cli-reference.md"

#: The sets the wipe removes, in the words the server commit is the authority for.
SETS = ("credential", "enrollment token", "role membership", "session", "except system", "admin and user roles")


def _init_action() -> argparse.Action:
    parser = create_parser()
    sub = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    init_parser = sub.choices["init"]
    return next(a for a in init_parser._actions if "--installation-reset" in a.option_strings)


class TestHelpNamesTheCost:
    """AC2 — the flag's condition as the gate enforces it, plus the delete set."""

    def test_the_help_lists_what_the_wipe_removes(self):
        help_text = _init_action().help or ""
        missing = [words for words in SETS if words not in help_text]
        assert not missing, f"venya init --help names none of {missing}"

    def test_the_help_states_both_arms_of_the_gate(self):
        """Ticket 450's authority, in the operator's words: unattended while nothing is enrolled, admin-only
        once there is an identity to protect."""
        help_text = _init_action().help or ""
        assert "nothing is enrolled" in help_text
        assert "signed-in admin" in help_text

    def test_the_wrong_condition_is_not_still_on_the_page(self):
        """The claim that was replaced, so it cannot be quietly re-added beside the true one."""
        assert "only allowed when no users are enrolled" not in (_init_action().help or "")

    def test_the_generated_page_carries_the_same_words(self):
        doc = _DOC.read_text(encoding="utf-8")
        row = next(line for line in doc.splitlines() if line.startswith("| `--installation-reset`"))
        missing = [words for words in SETS if words not in row]
        assert not missing, f"docs/cli-reference.md is stale or was hand-edited: {missing}"

    def test_the_example_under_init_names_the_wipe(self):
        doc = _DOC.read_text(encoding="utf-8")
        example = next(line for line in doc.splitlines() if "venya init" in line and "--installation-reset" in line)
        assert "signed-in admin" in example, example
        assert "deletes" in example, example


def _args(**overrides):
    base = {"installation_reset": True, "skip_migrations": False, "user_id": "alice"}
    base.update(overrides)
    return SimpleNamespace(**base)


def _client(*, post_error: Exception | None = None):
    return SimpleNamespace(
        config=SimpleNamespace(server_url="https://core.example.test", ca_path=None, access_token=None),
        post=MagicMock(return_value={"message": "ok"}, side_effect=post_error),
        close=MagicMock(),
    )


class TestTheResetItselfSaysItBeforeItRuns:
    """The two CLI prints on the destructive road, driven through `cmd_init` with a stub transport."""

    def test_the_line_before_the_call_names_the_wipe(self, capsys):
        class _Fido:
            def __init__(self, *a, **k):
                pass

            def register(self, **kwargs):
                raise Fido2ClientError("stub: no authenticator on this box")

        client = _client()
        with patch("venya_cli.fido2_client.Fido2Auth", _Fido):
            rc = cmd_init(client, _args())
        out = capsys.readouterr().out
        assert rc == 1, out
        assert client.post.call_args is not None
        assert client.post.call_args[0][0] == "/api/v1/init/reset", client.post.call_args
        missing = [words for words in SETS if words not in out]
        assert not missing, f"the pre-reset line names none of {missing}: {out!r}"

    def test_the_pending_enrollment_hint_names_the_wipe(self, capsys):
        """The hint that points at the flag for a single pending row is the same advice, so it carries the
        same sentence — otherwise the page and the CLI disagree in exactly the way issue 853 was filed for."""

        class _Fido:
            def __init__(self, *a, **k):
                pass

            def register(self, **kwargs):
                raise Fido2ClientError("A pending enrollment exists for this user")

        client = _client()
        with patch("venya_cli.fido2_client.Fido2Auth", _Fido):
            rc = cmd_init(client, _args())
        captured = capsys.readouterr()
        assert rc == 1
        assert "--installation-reset" in captured.err, captured.err
        assert "enrollment token" in captured.err and "session" in captured.err, captured.err
        assert "signed-in admin" in captured.err, captured.err


class TestNothingElseMoved:
    """F-2's instrument: everywhere a surface names the sets, it also names that they do not come back.

    The review counted six surfaces stating the delete set and only two stating the finality, which is the
    same uneven-text defect this row exists to remove, one clause late instead of one sentence early.
    """

    FINALITY = ("no undo short of restoring a backup", "nothing brings them back short of restoring")

    def _init_source(self) -> str:
        return (_ROOT / "packages/server/src/server/routes/init.py").read_text(encoding="utf-8")

    def _commands_source(self) -> str:
        return (_ROOT / "packages/cli/src/venya_cli/commands.py").read_text(encoding="utf-8")

    def test_all_four_http_arms_use_the_shared_finality_constant(self):
        src = self._init_source()
        # Four since #670: the initialized-core arm, the stale-gate re-check, the
        # bootstrap arm, and the supersede-churn lock — each names the sets AND the cost.
        assert src.count("{RESET_WIPE_FINALITY}") == 4, "a reset refusal names the sets without naming the cost"
        assert 'RESET_WIPE_FINALITY = "with no undo short of restoring a backup"' in src

    def test_the_cli_prints_state_it_too(self):
        src = self._commands_source()

        def _literal(anchor):
            """The print's text, with argparse-style source line-continuations collapsed so the assertion
            reads the sentence an operator sees rather than the quoting a formatter chose."""
            chunk = src[src.index(anchor) :][:700]
            return " ".join(re.sub(r'"\s*\n\s*"', " ", chunk).split())

        for anchor in (
            "Resetting core to pre-initialization state",
            "A pending enrollment already exists",
            "The pending-admin slot is locked",
        ):
            body = _literal(anchor)
            assert "no undo short of restoring a backup" in body, body[:300]

    def test_the_help_and_the_generated_page_state_it_too(self):
        help_text = _init_action().help or ""
        example = next(
            line
            for line in _DOC.read_text(encoding="utf-8").splitlines()
            if "venya init" in line and "--installation-reset" in line
        )
        assert any(words in help_text for words in self.FINALITY), help_text
        assert any(words in example for words in self.FINALITY), example

    def test_the_wipes_and_deletes_split_is_still_there(self):
        """The bound, not an oversight: 511's banned-token rule is why the wire sentences say `wipes` and the
        CLI text says `deletes`. Anyone tempted to harmonize the verb must clear that list first."""
        assert "and wipes {RESET_WIPE_SCOPE}" in self._init_source()
        assert "this deletes every credential" in self._commands_source()

    def test_the_flag_still_posts_the_reset_once_and_with_no_prompt(self, capsys):
        class _Fido:
            def __init__(self, *a, **k):
                pass

            def register(self, **kwargs):
                raise Fido2ClientError("stub: stop here")

        client = _client()
        with patch("venya_cli.fido2_client.Fido2Auth", _Fido), patch("builtins.input") as prompt:
            rc = cmd_init(client, _args())
        capsys.readouterr()
        assert rc == 1
        assert client.post.call_count == 1, "the reset was moved, split, or held behind a second step"
        prompt.assert_not_called()

    def test_no_reset_means_no_reset_call(self, capsys):
        client = _client()

        class _Fido:
            def __init__(self, *a, **k):
                pass

            def register(self, **kwargs):
                raise Fido2ClientError("stub: stop here")

        with patch("venya_cli.fido2_client.Fido2Auth", _Fido):
            cmd_init(client, _args(installation_reset=False))
        assert client.post.call_args is None, "the wipe now runs for someone who did not ask for it"

    def test_the_server_still_carries_the_authority_it_carried(self):
        """AC4's fence, read where it lives: the gate is a dependency on the route, not a new wording."""
        source = (_ROOT / "packages/server/src/server/routes/init.py").read_text(encoding="utf-8")
        assert "auth_user: dict = Depends(require_admin_when_initialized)" in source
        assert "def require_admin_when_initialized(" in source


@pytest.mark.parametrize("words", SETS)
def test_every_set_reaches_an_operator_in_at_least_two_places(words):
    """The class defect was one surface knowing what another did not; a set named only once is a set that
    will drift again."""
    hits = [
        words in (_init_action().help or ""),
        words in (_DOC.read_text(encoding="utf-8")),
        words in (_ROOT / "packages/server/src/server/routes/init.py").read_text(encoding="utf-8"),
    ]
    assert sum(hits) >= 2, f"{words!r} is named in {sum(hits)} surface(s): {hits}"
