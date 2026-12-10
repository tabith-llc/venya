# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#742: `venya admin list` names the environment inputs it reads.

The path to the core reads four environment inputs (VENYA_SERVER_URL at the
run_command chokepoint, the VENYA_ADMIN_CERT/VENYA_ADMIN_KEY pair in
APIClient.__init__, SSL_CERT_FILE in _resolve_tls_anchor) and the address
falls back to a built-in default. Both operator-facing surfaces must say so:
the parser's --help (description=) and the generated reference section.

Paired negatives: fabricated input names the path does NOT read appear on
neither surface, and the exact set of environment-variable-shaped names on
each surface is the derived set — a name added or dropped reddens a cell.
"""

import argparse
import re
from pathlib import Path

from venya_cli.cli import create_parser

# The derived set, read from the code path — not from memory:
#   commands.py run_command: os.environ.get("VENYA_SERVER_URL")
#   api_client.py APIClient.__init__: VENYA_ADMIN_CERT / VENYA_ADMIN_KEY
#   api_client.py APIClient._resolve_tls_anchor: VENYA_CA_CERT, then
#     SSL_CERT_FILE (#912 — the installer-advertised var the door honors)
ENV_NAMES = {"VENYA_SERVER_URL", "VENYA_ADMIN_CERT", "VENYA_ADMIN_KEY", "SSL_CERT_FILE", "VENYA_CA_CERT"}
DEFAULT_ADDRESS = "http://localhost:8000"
FABRICATED = (
    "VENYA_CORE_URL",
    "VENYA_ADMIN_TOKEN",
    "VENYA_MTLS_CERT",
    "VENYA_CA_BUNDLE",
    "SSL_CERT_PATH",
)
_ENV_RE = re.compile(r"\b(?:VENYA|SSL)_[A-Z0-9_]+\b")

_REPO_ROOT = Path(__file__).resolve().parents[3]
_DOC = _REPO_ROOT / "docs" / "cli-reference.md"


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


def _help_text() -> str:
    return _admin_list_parser().format_help()


def _doc_section() -> str:
    text = _DOC.read_text(encoding="utf-8")
    marker = "### `venya admin list`\n"
    start = text.index(marker) + len(marker)
    rest = text[start:]
    end = len(rest)
    for heading in ("\n## ", "\n### "):
        idx = rest.find(heading)
        if idx != -1:
            end = min(end, idx)
    return rest[:end]


class TestHelpNamesItsInputs:
    def test_help_names_all_four_inputs_and_the_default(self):
        """Positive: every input the path reads, and the address default."""
        help_text = _help_text()
        for name in sorted(ENV_NAMES):
            assert name in help_text, f"admin list --help does not name {name}"
        assert DEFAULT_ADDRESS in help_text, "admin list --help does not name the address default"

    def test_help_names_no_fabricated_input(self):
        """Negative: a name the path does not read appears nowhere in the help."""
        help_text = _help_text()
        for name in FABRICATED:
            assert name not in help_text, f"fabricated {name} leaked into admin list --help"

    def test_help_env_name_set_is_exactly_the_derived_set(self):
        """Drift guard: the derived set, no more and no less, in --help."""
        found = set(_ENV_RE.findall(_help_text()))
        assert found == ENV_NAMES, f"admin list --help env-name set drifted: {found ^ ENV_NAMES}"


class TestGeneratedSectionNamesItsInputs:
    def test_section_names_all_four_inputs_and_the_default(self):
        section = _doc_section()
        for name in sorted(ENV_NAMES):
            assert name in section, f"generated 'venya admin list' section does not name {name}"
        assert DEFAULT_ADDRESS in section, "generated section does not name the address default"

    def test_section_names_no_fabricated_input(self):
        section = _doc_section()
        for name in FABRICATED:
            assert name not in section, f"fabricated {name} leaked into the generated section"

    def test_section_env_name_set_is_exactly_the_derived_set(self):
        found = set(_ENV_RE.findall(_doc_section()))
        assert found == ENV_NAMES, f"generated section env-name set drifted: {found ^ ENV_NAMES}"

    def test_section_carries_the_parser_description_verbatim(self):
        """The generated surface cannot drift from the parser it is generated from."""
        description = _admin_list_parser().description
        assert description, "admin list parser carries no description"
        assert description in _doc_section(), "generated section does not carry the parser description"
