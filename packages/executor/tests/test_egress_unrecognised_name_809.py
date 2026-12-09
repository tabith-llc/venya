# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Tests for #809: an empty refusal list beside rows under an unrecognised name is not a clean run.

The hole: a payload with a recognised name PRESENT AND EMPTY (`blocked_hosts` or `blocked`) while
rows sit under a name the build does not read (`refusals`, `denied`, `blockedHosts`, …) answered
`clear` — a positive claim that nothing was refused, while `egress_denied` and the audit event
stay unset. The pure-unknown-name payload (no recognised name at all) already answered
`unrecognised` correctly; the hole is only the combination.

The ruled mechanism: never answer `clear` from a payload that carries rows under a name the build
does not read. The answer stays the honest three-way, the name tuple is NOT widened to guess
vendor spellings, and the unrecognised detail names the keys it saw.

The payloads here are constructed in the cell, per the fixtures README rule — no new file in
`tests/fixtures/`. The paired controls are the point: a genuinely empty answer still answers
`clear`, an empty list under an unrecognised name holds no rows and does not alarm, and both
captured fixture faces keep answering exactly what they answered before.
"""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from executor import egress_filter as ef

FIXTURES = Path(__file__).parent / "fixtures"
FACE_0460 = FIXTURES / "sbx-policy-log-f2-1440-denyprobe-v0.46.0.json"
FACE_0501 = FIXTURES / "sbx-policy-log-f2-1440-denyprobe-b501-v0.50.1.json"
SANDBOX_0460 = "f2-1440-denyprobe"
SANDBOX_0501 = "f2-1440-denyprobe-b501"

# A window that opens before every row in both captures, so the fixtures read as THIS run's
# denial and not as history.
WINDOW = datetime(2026, 11, 16, 21, 0, 0, tzinfo=UTC)

# One row in the v0.50.1 capture's own names — the vendor's shape, not an invention.
ROW = {
    "sandbox_id": SANDBOX_0501,
    "host": "example.com:80",
    "reason": "No matching allow rule (default deny)",
    "count": 1,
    "first_seen": "2026-11-16T21:57:13.66900777Z",
    "last_seen": "2026-11-16T21:57:13.66900777Z",
}

LIST_KEYS = ef.POLICY_LOG_LIST_KEYS


def _read(payload, sandbox: str = SANDBOX_0501) -> ef.ProxyEgressLogOutcome:
    return ef.proxy_egress_log_outcome(json.dumps(payload), sandbox_name=sandbox, started_at=WINDOW)


class TestEmptyRecognisedListBesideUnrecognisedRows:
    """#809: the combination the ticket names — recognised name empty, rows under an unknown one."""

    @pytest.mark.parametrize("name", LIST_KEYS)
    @pytest.mark.parametrize("stray", ["refusals", "denied", "blockedHosts"])
    def test_rows_under_an_unrecognised_name_are_never_clear(self, name, stray):
        outcome = _read({name: [], stray: [ROW]})
        assert (
            outcome.shape == ef.EGRESS_LOG_UNRECOGNISED
        ), f"{name}: [] with rows under {stray!r} still reads as a clean run"
        assert outcome.denial is None, "and it is never promoted into a refusal either"
        assert repr(stray) in outcome.detail, "the sentence names the key the rows sat under"

    def test_every_unrecognised_key_is_named(self):
        outcome = _read({"blocked": [], "refusals": [ROW], "denied": [ROW]})
        assert outcome.shape == ef.EGRESS_LOG_UNRECOGNISED
        assert "'refusals'" in outcome.detail and "'denied'" in outcome.detail

    def test_a_pure_unknown_name_payload_stays_unrecognised_and_names_the_key(self):
        # The combination's simpler half — already correct at the filing face, kept as a control.
        outcome = _read({"refusals": [ROW]})
        assert outcome.shape == ef.EGRESS_LOG_UNRECOGNISED
        assert "refusals" in outcome.detail


class TestTheControlsThatMustNotAlarm:
    """The paired negatives run the other way: what still answers `clear` after the fix."""

    @pytest.mark.parametrize("name", LIST_KEYS)
    def test_a_genuinely_empty_answer_stays_clear(self, name):
        outcome = _read({name: [], "allowed": []})
        assert outcome.shape == ef.EGRESS_LOG_CLEAR
        assert outcome.denial is None

    @pytest.mark.parametrize("stray", ["refusals", "denied", "blockedHosts"])
    def test_an_empty_list_under_an_unrecognised_name_holds_no_rows(self, stray):
        # The predicate is "carries ROWS", not "carries a list": an empty unknown list is the
        # empty answer, not a rename this build has not met.
        outcome = _read({"blocked": [], stray: []})
        assert outcome.shape == ef.EGRESS_LOG_CLEAR
        assert outcome.denial is None

    def test_a_scalar_under_an_unknown_name_is_not_rows(self):
        outcome = _read({"blocked": [], "warning": "none"})
        assert outcome.shape == ef.EGRESS_LOG_CLEAR


class TestCapturedFacesUnchanged:
    """Both captured fixture faces keep answering EXACTLY what they answered before the fix."""

    @pytest.mark.parametrize(
        ("face", "sandbox"),
        [(FACE_0460, SANDBOX_0460), (FACE_0501, SANDBOX_0501)],
    )
    def test_captured_denial_face_still_reads_denied(self, face, sandbox):
        outcome = ef.proxy_egress_log_outcome(face.read_text(encoding="utf-8"), sandbox_name=sandbox, started_at=WINDOW)
        assert outcome.shape == ef.EGRESS_LOG_DENIED
        assert outcome.denial is not None
        assert outcome.denial.host == "example.com:80"
        assert outcome.denial.reason == "No matching allow rule (default deny)"
