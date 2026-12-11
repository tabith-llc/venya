# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#778: the generated CLI reference names the admin-gate outcome.

The row's silence: `git grep -n 403 docs/cli-reference.md` read ZERO hits
tree-wide, the `venya admin list` section documented only `--json`, and the
exec-list docstring named no admin-gate outcome — an operator who hits the
403 found no page that said so.

The cure rides the docstrings/generator, never a hand edit: the parser
description, the generator's path note for `("admin", "list")`, and the
`cmd_admin_list` / `executor_list` docstrings all NAME the outcome family.
This cell pins all three faces, and the strings it greps for are DERIVED:
the outcome is 403 because the server's admin middleware answers
HTTP_403_FORBIDDEN at its tip (read from the live module, not retyped), and
the page wording is checked against the live parser description rather than
a hardcoded sentence.

Paired negatives: (1) a fabricated outcome — the admin-gate outcome appears
ONLY in the `venya admin list` section, never on a path that is not
admin-gated; (2) DRIFT — regenerate-in-memory equals the committed document,
so a hand edit reddens this cell. PLANT (remove the wording, regenerate, see
this cell RED, restore) is a manual act recorded in the leg report.
"""

import argparse
import importlib.util
import inspect
import re
from pathlib import Path

from venya_cli.cli import create_parser

_REPO_ROOT = Path(__file__).resolve().parents[3]
_DOC = _REPO_ROOT / "docs" / "cli-reference.md"
_GEN = _REPO_ROOT / "packages" / "cli" / "scripts" / "gen_cli_reference.py"

_spec = importlib.util.spec_from_file_location("gen_cli_reference", _GEN)
gen = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gen)


def _admin_list_parser() -> argparse.ArgumentParser:
    root = create_parser()
    for action in root._actions:
        if isinstance(action, argparse._SubParsersAction):
            admin = action.choices.get("admin")
            if admin is not None:
                break
    else:
        raise AssertionError("no 'admin' parser")
    for action in admin._actions:
        if isinstance(action, argparse._SubParsersAction):
            return action.choices["list"]
    raise AssertionError("no 'admin list' parser")


def _doc_section(path_marker: str) -> str:
    """One rendered section of the committed page, bounded by the next heading."""
    text = _DOC.read_text(encoding="utf-8")
    marker = f"### `{path_marker}`\n"
    start = text.index(marker) + len(marker)
    rest = text[start:]
    end = len(rest)
    for heading in ("\n## ", "\n### "):
        idx = rest.find(heading)
        if idx != -1:
            end = min(end, idx)
    return rest[:end]


def _gate_outcome_status() -> str:
    """Derive the outcome from the gate itself, never from memory: the server's
    admin middleware must answer 403 with a named-cause detail family at THIS
    tip — read from the live module source, so a gate that stopped answering
    403 reddens this cell instead of letting the page claim a stale outcome."""
    from server import middleware as _mw  # noqa: F401  (package present)
    from server.middleware import auth as admin_auth

    source = inspect.getsource(admin_auth)
    assert "HTTP_403_FORBIDDEN" in source, "admin middleware no longer answers 403 — the page wording is stale"
    assert admin_auth.ADMIN_ALLOWLIST_403_DETAIL, "the named-cause allow-list detail is gone"
    return "403"


class TestHelpAndPageNameTheOutcome:
    def test_parser_description_names_the_outcome(self):
        status = _gate_outcome_status()
        description = _admin_list_parser().description
        assert description, "admin list parser carries no description"
        assert status in description, "admin list --help does not name the gate outcome"
        assert "allow-list" in description, "admin list --help does not name the allow-list refusal"

    def test_generated_section_carries_the_description_verbatim(self):
        """The page IS the generator's output of the face that names the outcome."""
        description = _admin_list_parser().description
        section = _doc_section("venya admin list")
        assert description in section, "generated section does not carry the parser description"
        assert _gate_outcome_status() in section, "generated 'venya admin list' section does not name the outcome"

    def test_command_docstrings_name_the_outcome(self):
        from venya_cli.commands import cmd_admin_list, executor_list

        status = _gate_outcome_status()
        for fn in (cmd_admin_list, executor_list):
            doc = fn.__doc__ or ""
            assert status in doc, f"{fn.__name__} docstring does not name the gate outcome"
            assert "allow-list" in doc, f"{fn.__name__} docstring does not name the allow-list refusal"


class TestOutcomeNamedOnlyWhereTheGateLives:
    def test_no_fabricated_outcome_on_a_non_admin_path(self):
        """Negative: the gate outcome appears ONLY in the admin-list section.
        A page that smeared '403' across paths the admin gate does not guard
        would be a fabricated outcome — this cell reddens."""
        text = _DOC.read_text(encoding="utf-8")
        admin_section = _doc_section("venya admin list")
        outside = text.replace(admin_section, "")
        assert "403" not in outside, "the gate outcome appears outside the 'venya admin list' section"


class TestDrift:
    def test_regeneration_equals_the_committed_document(self):
        """DRIFT paired negative: the committed page IS the generator's output.
        A hand edit (or a docstring change without a regen) reddens this cell."""
        committed = _DOC.read_text(encoding="utf-8")
        assert gen.generate() == committed, "docs/cli-reference.md drifted from the generator — regenerate it"


def test_the_outcome_sentence_names_no_fabricated_env_input():
    """The added wording must not smuggle an environment input the path does
    not read — the #742 derived set still holds with the new sentence present."""
    description = _admin_list_parser().description
    found = set(re.findall(r"\b(?:VENYA|SSL)_[A-Z0-9_]+\b", description))
    assert found == {
        "VENYA_SERVER_URL",
        "VENYA_ADMIN_CERT",
        "VENYA_ADMIN_KEY",
        "SSL_CERT_FILE",
        "VENYA_CA_CERT",
    }, f"admin list description env-name set drifted: {found}"
