# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of the repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#866 — the generated reference names both spellings of the revoke serial in one place.

The ticket's AC1/AC2: the revoke request field (``serial``) and the durable audit-row
field (``serial_number``) must appear beside each other, in one sentence, in the place an
operator reads the request shape — the generated ``revoke-admin-cert`` section. The
sentence lives in the generator's ``_PATH_NOTES`` (the hand-written surface) and rides
into ``docs/cli-reference.md`` on regen; the drift interlock
(``test_cli_reference_doc.py``) already ties the committed file to the generator, so this
file adds the CONTENT guarantee the interlock cannot see, plus the plant proof:

- cell 1: the committed section carries one line naming both spellings, saying which is
  which (the request field is ``serial``, the audit rows spell ``serial_number``);
- cell 2 (the plant): regenerate in memory with the note removed — the pre-fix face the
  ticket's control measured at 544d5ef7 (zero ``serial_number`` hits in the whole file) —
  and the section carries none. Plant the old split and cell 1 reddens; that is the pair.
"""

import importlib.util
from pathlib import Path

_CLI_PKG = Path(__file__).resolve().parents[1]
_REPO_ROOT = _CLI_PKG.parents[1]
_DOC = _REPO_ROOT / "docs" / "cli-reference.md"
_GEN = _CLI_PKG / "scripts" / "gen_cli_reference.py"

_SECTION_START = "### `venya admin revoke-admin-cert`"


def _section_text(text: str) -> str:
    start = text.index(_SECTION_START)
    rest = text[start + len(_SECTION_START) :]
    end = rest.find("\n### ")
    return rest[:end] if end != -1 else rest


def _pair_lines(section: str) -> list[str]:
    return [line for line in section.splitlines() if "`serial`" in line and "`serial_number`" in line]


def test_revoke_section_names_both_spellings_in_one_sentence():
    section = _section_text(_DOC.read_text(encoding="utf-8"))
    pair_lines = _pair_lines(section)
    assert len(pair_lines) == 1, (
        "the revoke-admin-cert section must carry exactly one line naming both spellings "
        f"of the same value; got {len(pair_lines)}"
    )
    line = pair_lines[0]
    # Which is which: the sentence must say the REQUEST field is `serial` and the AUDIT
    # rows spell `serial_number` — the ticket asks for the mapping, not just two names.
    assert "request field is `serial`" in line, line
    assert "spell `serial_number`" in line, line


def test_planting_the_split_renders_no_serial_number_in_the_section():
    """The plant proof: drop the note, regenerate in memory, and the section is the pre-fix face."""
    spec = importlib.util.spec_from_file_location("gen_cli_reference_866", _GEN)
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    key = ("admin", "revoke-admin-cert")
    note = gen._PATH_NOTES.pop(key)
    try:
        planted = gen.generate()
    finally:
        gen._PATH_NOTES[key] = note
    assert _pair_lines(_section_text(planted)) == []
    assert "serial_number" not in _section_text(planted), "the planted section must be the pre-fix face"
