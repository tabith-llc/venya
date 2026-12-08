# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#785 — the roster's 'active' is qualified where the operator meets the word.

An executor that enrolled but never booted (a Docker-gate abort on a first
install leaves exactly this shape: the row exists, no unit ever ran) renders as
STATUS 'active' with ONLINE 'offline' and LAST_HEARTBEAT 'never'. The first two
cells of that row are honest; 'active' is an enrollment word, and before this
row nothing qualified it — a reader takes it as "this machine runs Venya".

The note is warn-only display on the availability verb: presence stays
single-sourced in the server (#549's window is not recomputed here), the table
is untouched, and --json is a byte-exact passthrough that never grows a note.
The paired negative: a row that HAS heartbeat never triggers the note, so the
check cannot fire on a healthy roster.
"""

from types import SimpleNamespace
from unittest.mock import MagicMock

from venya_cli.commands import executor_availability

NEVER_BOOTED = {
    "id": "exec-fresh",
    "hostname": "exec-fresh.example",
    "online": False,
    "last_heartbeat": None,
    "enrolled_at": "2026-12-08T00:00:00Z",
    "status": "active",
    "version": None,
}
HEALTHY = {
    "id": "exec-live",
    "hostname": "exec-live.example",
    "online": True,
    "last_heartbeat": "2026-12-08T19:00:00Z",
    "enrolled_at": "2026-09-01T00:00:00Z",
    "status": "active",
    "version": "0.2.0",
}


def _client(*rows):
    client = MagicMock()
    client.get.return_value = {"executors": list(rows)}
    return client


class TestAvailabilityStatusWord785:
    """#785 — the never-booted row is named, the healthy row is silent."""

    def test_a_never_booted_active_row_gets_the_enrollment_word_note(self, capsys):
        rc = executor_availability(_client(NEVER_BOOTED), SimpleNamespace(json=False))
        assert rc == 0
        captured = capsys.readouterr()
        assert "enrollment word" in captured.err
        assert "exec-fresh" in captured.err
        # The table itself is untouched: the row still renders as it always did.
        assert "exec-fresh" in captured.out and "offline" in captured.out and "never" in captured.out

    def test_a_healthy_row_gets_no_note(self, capsys):
        """The paired negative: heartbeat present → the note never fires."""
        rc = executor_availability(_client(HEALTHY), SimpleNamespace(json=False))
        assert rc == 0
        captured = capsys.readouterr()
        assert captured.err == ""

    def test_a_mixed_roster_names_only_the_never_booted(self, capsys):
        rc = executor_availability(_client(HEALTHY, NEVER_BOOTED), SimpleNamespace(json=False))
        assert rc == 0
        captured = capsys.readouterr()
        assert "exec-fresh" in captured.err and "exec-live" not in captured.err

    def test_json_passthrough_never_grows_a_note(self, capsys):
        rc = executor_availability(_client(NEVER_BOOTED), SimpleNamespace(json=True))
        assert rc == 0
        captured = capsys.readouterr()
        assert captured.err == ""
        assert "enrollment word" not in captured.out
