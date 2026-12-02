# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#874 — `venya audit --event-type <type>` puts `event_type` on the wire, and the route's
answer is what prints.

The server half already filters (`server/routes/audit.py`, the `if event_type is not None`
branch); this leg plumbs the client half. The two ways a plumb fails silently are both pinned
here: a flag that parses but never reaches the request, and an empty value that does reach it
and narrows the operator's view to nothing. Every namespace is built by the live parser, so a
`dest` rename reddens these cells instead of quietly disabling the filter.
"""

import json
from unittest.mock import MagicMock

from venya_cli.cli import create_parser
from venya_cli.commands import cmd_audit

# Two event types a real log holds, and one nobody writes.
LOGIN = "user_login"
DISCLOSED = "secret_value_disclosed"
NO_SUCH_TYPE = "definitely_not_an_event_type"

_ROWS = [
    {"id": 1, "event_type": LOGIN, "user_id": "alice", "timestamp": "2026-10-13T12:00:01+00:00"},
    {"id": 2, "event_type": DISCLOSED, "user_id": "bob", "timestamp": "2026-10-13T12:00:02+00:00"},
]


def _audit_args(argv):
    return create_parser().parse_args(["audit", *argv])


def _client():
    """Stand-in for `GET /api/v1/audit` that applies the route's own predicate: a declared
    param present on the request filters, a param absent does not."""
    client = MagicMock()

    def get(path, params=None):
        if "event_type" in params:
            rows = [r for r in _ROWS if r["event_type"] == params["event_type"]]
        else:
            rows = list(_ROWS)
        return {"events": rows, "total": len(rows), "limit": params["limit"], "offset": params["offset"]}

    client.get.side_effect = get
    return client


def test_event_type_flag_parses():
    """T1: the flag exists on the `audit` subparser and lands on `dest=event_type`, which is
    the name `cmd_audit` reads."""
    args = _audit_args(["--event-type", DISCLOSED])
    assert args.event_type == DISCLOSED


def test_event_type_param_is_a_declared_route_query():
    """T2 interlock: the name the CLI sends is a Query parameter the route declares, so the
    strict-query guard cannot refuse it and a rename on either side is caught here."""
    import inspect

    from server.routes.audit import audit_list

    assert "event_type" in inspect.signature(audit_list).parameters


def test_event_type_flag_reaches_request_params(capsys):
    """T3 P: `--event-type secret_value_disclosed` is served as one row, and `--json` passes
    that answer through untouched."""
    client = _client()

    rc = cmd_audit(client, _audit_args(["--event-type", DISCLOSED, "--json"]))

    assert rc == 0
    params = client.get.call_args.kwargs["params"]
    assert params["event_type"] == DISCLOSED
    assert [e["event_type"] for e in json.loads(capsys.readouterr().out)["events"]] == [DISCLOSED]


def test_no_event_type_flag_sends_no_param(capsys):
    """T4 N: with the flag omitted the key is absent, so the route's filter branch never fires
    and the whole (visibility-scoped) log stays in view. `{"event_type": None}` on the wire
    would be the bug: requests carry `?event_type=None` and every row filters away."""
    client = _client()

    rc = cmd_audit(client, _audit_args(["--json"]))

    assert rc == 0
    params = client.get.call_args.kwargs["params"]
    assert "event_type" not in params, params
    assert len(json.loads(capsys.readouterr().out)["events"]) == len(_ROWS)


def test_empty_event_type_behaves_like_an_omitted_flag(capsys):
    """T5 N: `--event-type ""` must not become a filter. The route compares for equality, so an
    empty value on the wire selects the events whose type is the empty string — none — and the
    operator reads an empty log believing it was unfiltered."""
    client = _client()

    rc = cmd_audit(client, _audit_args(["--event-type", "", "--json"]))

    assert rc == 0
    params = client.get.call_args.kwargs["params"]
    assert "event_type" not in params, params
    assert len(json.loads(capsys.readouterr().out)["events"]) == len(_ROWS)


def test_wrong_event_type_serves_no_rows_and_says_so(capsys):
    """T6 N: a value that matches nothing returns no rows, not all rows, and it is
    distinguishable from a filter that was not applied — the request carries the parameter,
    which is what an empty-but-filtered page has to look like."""
    client = _client()

    rc = cmd_audit(client, _audit_args(["--event-type", NO_SUCH_TYPE, "--json"]))

    assert rc == 0
    params = client.get.call_args.kwargs["params"]
    assert params["event_type"] == NO_SUCH_TYPE
    envelope = json.loads(capsys.readouterr().out)
    assert envelope["events"] == []

    # Same command shape, filter absent: the two pages differ, so "no rows" is not the shape of
    # a request that never filtered.
    unfiltered = _client()
    cmd_audit(unfiltered, _audit_args(["--json"]))
    assert "event_type" not in unfiltered.get.call_args.kwargs["params"]
