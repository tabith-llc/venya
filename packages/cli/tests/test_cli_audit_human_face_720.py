# Copyright (c) 2026 Tabith LLC.
# Use of this file is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#720 — the human face of `venya audit` shows the row's id and executor_id, read safely.

The human face printed the timestamp, the event type and the user — not the row's
identifying and outcome data. The sibling `venya exec audit` (``executor_audit`` in
``venya_cli.commands``) already does it right and carries the shipped null-safe form
``event.get("fields") or {}``: a NULL column arrives as ``None``, and
``.get("fields", {})`` would hand that ``None`` to the read below and crash the whole
listing. This file pins ONE cell per shape the ``fields`` column can hold — a
well-formed dict, ``None``, a JSON string, a JSON list (the column is ``Text``, and the
route's ``json.loads`` yields all four) — plus a static pin that the human face keeps
the shipped form and the sibling still carries it (the row's STOP condition).

Measured at the authoring face, for the record: the served route types ``fields`` as
``dict | None`` on its response model, so a string- or list-shaped column is refused at
construction (ValidationError) — the four shapes below are what the COLUMN can hold and
what the human face must survive if the wire ever carries them; the cell set is the four
named shapes and is not widened here.

STATIC + unit cells; no server, no schema, no guest. The repo/module paths resolve from
the imported package, so no environment can point the gate at a copy of its own choosing.
"""

import inspect
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import venya_cli.commands as commands_mod
from venya_cli.commands import cmd_audit


def _args(**over):
    base = {
        "user": None,
        "key": None,
        "start_date": None,
        "end_date": None,
        "days": None,
        "hours": None,
        "event_type": None,
        "limit": 100,
        "offset": 0,
        "json": False,
    }
    base.update(over)
    return SimpleNamespace(**base)


def _event(fields):
    return {
        "id": 7,
        "event_type": "secret_read",
        "user_id": "admin1",
        "fields": fields,
        "timestamp": "2026-12-09T12:00:00+00:00",
    }


def _run(fields, capsys):
    client = MagicMock()
    client.get.return_value = {"events": [_event(fields)], "total": 1, "limit": 100, "offset": 0}
    rc = cmd_audit(client, _args())
    out = capsys.readouterr().out
    return rc, out


def test_well_formed_dict_fields_show_id_and_executor_id(capsys):
    """Shape 1 — the dict the route serves today: the row's id AND the executor_id the
    fields carry, beside the timestamp/type/user the face already printed."""
    rc, out = _run({"executor_id": "exec-1", "session_id": "s-1"}, capsys)
    assert rc == 0
    assert "id: 7" in out
    assert "executor: exec-1" in out
    # Nothing else moves: the pre-existing fields are still on the line.
    assert "(user: admin1)" in out
    assert "secret_read" in out


def test_null_fields_show_id_and_dash_executor(capsys):
    """Shape 2 — the NULL column, served as None: no crash, the row's own id shows, and
    the executor shows "-" because there is no fields payload to read it from. THIS is
    the cell that reddens when the null-safe read is reverted to ``.get("fields", {})``:
    None reaches the read and the listing dies."""
    rc, out = _run(None, capsys)
    assert rc == 0
    assert "id: 7" in out
    assert "executor: -" in out


def test_json_string_fields_do_not_crash(capsys):
    """Shape 3 — the TEXT column holding a JSON string: no crash, what the row itself
    carries shows, the executor shows "-" rather than an AttributeError on a str."""
    rc, out = _run("not-a-dict", capsys)
    assert rc == 0
    assert "id: 7" in out
    assert "executor: -" in out


def test_json_list_fields_do_not_crash(capsys):
    """Shape 4 — the TEXT column holding a JSON list: same contract as shape 3."""
    rc, out = _run([1, 2], capsys)
    assert rc == 0
    assert "id: 7" in out
    assert "executor: -" in out


def _function_source(name: str) -> str:
    src = inspect.getsource(getattr(commands_mod, name))
    return src


def test_human_face_carries_the_shipped_null_safe_form_and_the_sibling_still_does():
    """STATIC pin, the house idiom: the human face (``cmd_audit``) carries
    ``event.get("fields") or {}`` and does NOT carry the crash shape
    ``event.get("fields", {})``; the sibling (``executor_audit``) still carries the
    shipped form — the row's STOP condition, pinned so a silent revert of either site
    reddens here and not only in a mutation run."""
    human = _function_source("cmd_audit")
    assert 'event.get("fields") or {}' in human, (
        "#720: the human face lost the shipped null-safe read — a NULL column arrives "
        "as None and the crash shape .get(\"fields\", {}) hands it to the executor read"
    )
    assert 'event.get("fields", {})' not in human, "the crash shape is back in cmd_audit"
    sibling = _function_source("executor_audit")
    assert 'event.get("fields") or {}' in sibling, (
        "#720 STOP condition: the sibling `venya exec audit` no longer carries the "
        "null-safe form — report, do not proceed on a sibling that moved"
    )


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))