# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Tests for #596: the sbx v0.56.0 answer carrying allow records under `allowed` is readable.

The hole: sbx v0.56.0 (2b954326) answers `sbx policy log <name> --json` with the top-level keys
`allowed` and `blocked`; a run that refused nothing carries an empty `blocked` beside the
runtime's ALLOW records under `allowed`, and the reader answered `unrecognised` —
"an empty refusal list, but rows sit under unrecognised name(s) 'allowed'" — on every run.

The ruled mechanism: `allowed` is a KNOWN name that is not a refusal list. It joins the
recognised-key set the stray alarm reads (`POLICY_LOG_ALLOW_KEYS`), and it deliberately does
NOT join `POLICY_LOG_LIST_KEYS`, because that tuple feeds the refusal scan — an allow row read
as a refusal would be the one false claim this reader must never make. The two keys have
different semantics and the tests say so: refusal rows stay under the list keys and keep
reading exactly as before; allow rows are never scanned as refusals.

Payloads are constructed in the cell, per the fixtures README rule — a capture in
`tests/fixtures/` is the vendor's own bytes and none of the v0.56.0 face exists on this pen;
the measured shape is the five field instances quoted in the #596 record, and the row schema
below is the v0.50.1 capture's own.
"""

import json
from datetime import UTC, datetime
from pathlib import Path

from executor import egress_filter as ef

FIXTURES = Path(__file__).parent / "fixtures"
FACE_0460 = FIXTURES / "sbx-policy-log-f2-1440-denyprobe-v0.46.0.json"
FACE_0501 = FIXTURES / "sbx-policy-log-f2-1440-denyprobe-b501-v0.50.1.json"
SANDBOX = "f2-596-allowedprobe"
WINDOW = datetime(2026, 12, 10, 21, 0, 0, tzinfo=UTC)

# One refusal row and one allow row in the captures' own names — the vendor's schema, not an
# invention. Both fall inside WINDOW, so the only thing deciding the outcome is WHICH list a
# row sits under.
DENIAL_ROW = {
    "sandbox_id": SANDBOX,
    "host": "example.com:80",
    "proxy_type": "forward",
    "rule": "no applicable policies for op(action=net:connect:tcp, resource=net:domain:example.com:80)",
    "reason": "No matching allow rule (default deny)",
    "count": 1,
    "first_seen": "2026-12-10T21:57:13.66900777Z",
    "last_seen": "2026-12-10T21:57:13.66900777Z",
}
ALLOW_ROW = {
    "sandbox_id": SANDBOX,
    "host": "allowed.example.com:443",
    "proxy_type": "forward",
    "rule": "policy 1: allow net:domain:allowed.example.com:443",
    "count": 2,
    "first_seen": "2026-12-10T21:57:14.100000000Z",
    "last_seen": "2026-12-10T21:57:14.200000000Z",
}


def _read(payload) -> ef.ProxyEgressLogOutcome:
    return ef.proxy_egress_log_outcome(json.dumps(payload), sandbox_name=SANDBOX, started_at=WINDOW)


class TestMeasured0560Face:
    """The five field instances: an empty refusal list beside allow records reads clean."""

    def test_empty_blocked_beside_allowed_rows_reads_clear(self):
        outcome = _read({"allowed": [ALLOW_ROW], "blocked": []})
        assert (
            outcome.shape == ef.EGRESS_LOG_CLEAR
        ), f"the measured 0.56.0 shape still reads unreadable: {outcome.detail}"
        assert outcome.denial is None

    def test_allow_rows_inside_the_window_are_never_read_as_refusals(self):
        # The row names THIS sandbox and its stamp is inside the window — the exact row a
        # conflating reader would promote into a denial.
        outcome = _read({"allowed": [ALLOW_ROW], "blocked": []})
        assert outcome.shape == ef.EGRESS_LOG_CLEAR
        assert outcome.denial is None

    def test_a_refusal_beside_allow_rows_still_reads_denied_from_the_refusal_list(self):
        # Non-conflation, both directions: with a real refusal present, the denial is the
        # blocked row — the allow row for the same sandbox is not what gets reported.
        outcome = _read({"allowed": [ALLOW_ROW], "blocked": [DENIAL_ROW]})
        assert outcome.shape == ef.EGRESS_LOG_DENIED
        assert outcome.denial is not None
        assert outcome.denial.host == "example.com:80"

    def test_allowed_rows_for_another_sandbox_only_stay_clear(self):
        other = {**ALLOW_ROW, "sandbox_id": "some-other-sandbox"}
        outcome = _read({"allowed": [other], "blocked": []})
        assert outcome.shape == ef.EGRESS_LOG_CLEAR
        assert outcome.denial is None


class TestAllowedPresentEmptyAbsent:
    """The spec's three cells for the `allowed` key, against the refusal-list keys."""

    def test_allowed_present(self):
        assert _read({"allowed": [ALLOW_ROW], "blocked": []}).shape == ef.EGRESS_LOG_CLEAR

    def test_allowed_empty(self):
        outcome = _read({"allowed": [], "blocked": []})
        assert outcome.shape == ef.EGRESS_LOG_CLEAR
        assert outcome.denial is None

    def test_allowed_absent_the_old_shape_reads_exactly_as_before(self):
        outcome = _read({"blocked": []})
        assert outcome.shape == ef.EGRESS_LOG_CLEAR
        assert outcome.denial is None

    def test_old_refusal_names_keep_reading_refusals(self):
        for name in ef.POLICY_LOG_LIST_KEYS:
            outcome = _read({name: [DENIAL_ROW]})
            assert outcome.shape == ef.EGRESS_LOG_DENIED, f"{name} no longer reads as before"
            assert outcome.denial is not None
            assert outcome.denial.host == "example.com:80"


class TestTheAlarmStillFiresWhereItMust:
    """Paired negatives: knowing `allowed` widens nothing else."""

    def test_a_genuinely_unknown_name_beside_allowed_still_alarms(self):
        outcome = _read({"blocked": [], "allowed": [ALLOW_ROW], "refusals": [DENIAL_ROW]})
        assert outcome.shape == ef.EGRESS_LOG_UNRECOGNISED
        assert "'refusals'" in outcome.detail
        assert "'allowed'" not in outcome.detail, "the known name must not be reported as stray"

    def test_allow_rows_without_any_refusal_list_stay_unrecognised(self):
        # The boundary the fix does NOT move: an answer carrying no refusal-list name at all
        # is still not one this build can read, and is never claimed as a clean run.
        outcome = _read({"allowed": [ALLOW_ROW]})
        assert outcome.shape == ef.EGRESS_LOG_UNRECOGNISED


class TestCapturedFacesUnchanged:
    """Both captured fixture faces keep answering EXACTLY what they answered before."""

    def test_v0460_face_still_reads_denied(self):
        outcome = ef.proxy_egress_log_outcome(
            FACE_0460.read_text(encoding="utf-8"),
            sandbox_name="f2-1440-denyprobe",
            started_at=datetime(2026, 11, 16, 21, 0, 0, tzinfo=UTC),
        )
        assert outcome.shape == ef.EGRESS_LOG_DENIED
        assert outcome.denial is not None
        assert outcome.denial.host == "example.com:80"

    def test_v0501_face_still_reads_denied(self):
        outcome = ef.proxy_egress_log_outcome(
            FACE_0501.read_text(encoding="utf-8"),
            sandbox_name="f2-1440-denyprobe-b501",
            started_at=datetime(2026, 11, 16, 21, 0, 0, tzinfo=UTC),
        )
        assert outcome.shape == ef.EGRESS_LOG_DENIED
        assert outcome.denial is not None
        assert outcome.denial.host == "example.com:80"
