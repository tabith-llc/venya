# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#599 interlock: every key the executor installer emits into executor.toml has a field on the
config model that reads it.

The defect this exists to stop: ``extra="ignore"`` makes an emitted-but-absent key invisible —
the installer shipped ``injection_method = "sbx"`` while ``ExecutorConfig`` carried no such
field, so the file advertised a control that does not exist and an operator editing the line got
silence. The interlock diffs the installer's emitted key set — both of its declarations (the
``MANAGED_TOML_KEYS`` list and the printf writer block) and the ``MANAGED_TOML_TABLE_KEYS``
table list — against the LIVE model's field set, and fails loudly on any emitted-but-absent key.

Scope: the executor plane — the only TOML loader the 598 sweep measured.
"""

import re
from pathlib import Path

from executor.config import AuditForwarderConfig, ExecutorConfig, MtlsConfig

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPT = REPO_ROOT / "install-venya-executor.sh"

#: The table sections the installer emits, and the model each one's keys belong to.
TABLE_MODELS = {"mtls": MtlsConfig, "audit": AuditForwarderConfig}

#: The four adjacent live keys the cure must not eat (AC2): each is emitted AND read.
ADJACENT_LIVE_KEYS = ("server_url", "executor_id", "dns_resolver", "secret_base_fd")


def _script_text() -> str:
    return SCRIPT.read_text(encoding="utf-8")


def _writer_block(text: str) -> str:
    """The printf writer block, from its own comment to the redirect that closes it."""
    start = text.index("printf writer")
    end = text.index("} > /etc/venya/executor.toml")
    assert start < end, "the writer block markers are out of order"
    return text[start:end]


def _emitted_top_keys(text: str) -> set[str]:
    """The top-level keys the writer emits: every `printf 'key = ` line BEFORE the first
    table header. Table-member printfs are not top-level keys."""
    writer = _writer_block(text)
    top = writer[: writer.index("printf '[mtls]")]
    return set(re.findall(r"printf '([A-Za-z_][A-Za-z0-9_]*) = ", top))


def _managed_top_keys(text: str) -> set[str]:
    """The installer's own declaration of the top-level keys it owns."""
    m = re.search(r'^MANAGED_TOML_KEYS="([^"]*)"', text, re.MULTILINE)
    assert m, "MANAGED_TOML_KEYS not found in the installer"
    return set(m.group(1).split())


def _emitted_table_keys(text: str) -> set[tuple[str, str]]:
    m = re.search(r'^MANAGED_TOML_TABLE_KEYS="([^"]*)"', text, re.MULTILINE)
    assert m, "MANAGED_TOML_TABLE_KEYS not found in the installer"
    out = set()
    for entry in m.group(1).split():
        table, sep, key = entry.partition(":")
        assert sep and table and key, f"malformed table-key entry {entry!r}"
        out.add((table, key))
    return out


def _emitted_but_absent(emitted: set[str], fields) -> set[str]:
    """The interlock's diff: emitted keys with no field to read them."""
    return {key for key in emitted if key not in fields}


def _assert_table_keys_have_fields(text: str) -> None:
    """The table-key check, with its non-vacuity precondition (finding 2 of leg 2452).

    The per-key assertions are the cell's own, unchanged. The precondition ahead of them is
    what makes the cell red-capable: an EMPTY table-key declaration would run the loop zero
    times and pass green on nothing, so the declaration is asserted non-empty first — clearing
    MANAGED_TOML_TABLE_KEYS reddens the cell instead of hiding behind an empty loop.
    """
    emitted = _emitted_table_keys(text)
    assert emitted, (
        "MANAGED_TOML_TABLE_KEYS carries no entries — the table-key check would pass "
        "vacuously; the declaration is the diff's input and must be non-empty"
    )
    for table, key in sorted(emitted):
        model = TABLE_MODELS.get(table)
        assert model is not None, f"emitted table {table!r} has no model in the interlock"
        assert (
            key in model.model_fields
        ), f"the installer emits {table}:{key} but {model.__name__} has no such field (#599)"


class TestEmittedKeysHaveReaders:
    def test_writer_block_was_found(self):
        """Non-vacuity control: the extraction found the writer it is meant to diff.
        A shape change that leaves the scans empty reddens HERE, not silently green
        in the subset cells below."""
        text = _script_text()
        assert _emitted_top_keys(text), "no top-level emitted keys found — the walker is blind"
        assert _managed_top_keys(text), "no managed keys found — the walker is blind"

    def test_every_emitted_top_key_has_a_field(self):
        """THE GATE: a key the installer emits but ExecutorConfig does not carry is a RED,
        naming the key — extra="ignore" no longer hides it."""
        text = _script_text()
        emitted = _emitted_top_keys(text) | _managed_top_keys(text)
        absent = _emitted_but_absent(emitted, ExecutorConfig.model_fields)
        assert not absent, (
            f"the installer emits key(s) no ExecutorConfig field reads: {sorted(absent)} — "
            "either the model gains the field or the emitter drops the key (#599)"
        )

    def test_the_two_installer_declarations_agree(self):
        """The MANAGED list and the printf writer are the installer's two declarations of
        the same top-level key set; a gap between them is where an emitted-but-absent key
        hides, so they are pinned equal."""
        text = _script_text()
        assert _managed_top_keys(text) == _emitted_top_keys(text), (
            "MANAGED_TOML_KEYS and the printf writer disagree — the installer owns two " "different top-level key sets"
        )

    def test_every_emitted_table_key_has_a_field(self):
        _assert_table_keys_have_fields(_script_text())

    def test_emptied_table_declaration_reddens_the_check(self):
        """The control's own proof (finding 2, leg 2452): the same check fed a text whose
        MANAGED_TOML_TABLE_KEYS is cleared REJECTS it. A check that cannot fail on an empty
        declaration is decoration; this cell fails if the precondition is ever removed."""
        text = _script_text()
        emptied = re.sub(
            r'^(MANAGED_TOML_TABLE_KEYS=)"[^"]*"',
            r'\1""',
            text,
            count=1,
            flags=re.MULTILINE,
        )
        assert emptied != text, "the plant did not change the declaration — the control is blind"
        try:
            _assert_table_keys_have_fields(emptied)
        except AssertionError as exc:
            assert "vacuously" in str(exc), f"the rejection is not the vacuity guard: {exc}"
        else:
            raise AssertionError("the emptied declaration was accepted — the cell passes vacuously")


class TestTheDeadKeyIsGoneAndTheLiveKeysLand:
    def test_injection_method_is_emitted_nowhere(self):
        """The cured state, pinned: the dead key is in neither declaration nor the writer."""
        text = _script_text()
        for emitted in (_emitted_top_keys(text), _managed_top_keys(text)):
            assert "injection_method" not in emitted, "injection_method is emitted again — the #599 dead key is back"

    def test_adjacent_live_keys_still_land_with_readers(self):
        """AC2 paired positive: the cure did not eat the live neighbours — each named key
        is emitted AND has a field on the model."""
        text = _script_text()
        emitted = _emitted_top_keys(text)
        for key in ADJACENT_LIVE_KEYS:
            assert key in emitted, f"live key {key} is no longer emitted"
            assert key in ExecutorConfig.model_fields, f"live key {key} lost its field"

    def test_interlock_fails_on_an_emitted_but_absent_key(self):
        """Self-contained negative: the diff catches a planted emitted-but-absent key.
        A check that cannot fail is decoration."""
        planted = {"server_url", "fake_dead_key"}
        assert _emitted_but_absent(planted, ExecutorConfig.model_fields) == {"fake_dead_key"}
