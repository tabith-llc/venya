# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#562 parse-hardening cells: the boot gate reads the CLI version BY NAME from
`sbx version --json` (client.version); the plain form — the one face the vendor
does not document — is the fallback, anchored to its `sbx version[:]` label so
a daemon or runtime number cannot feed the floor. Shapes pinned here are the
measured ones on 0.56.0 (2b95432640d336c41dba1c8fe465a6d10d05468d).

Raw material: wave78-specs-20261207/flash3-report-5139-562-parse-shape-20261210.md
(§2 verbatim captures, §3 the RED planted cell against the shipped first-match
parser) and flash4-sbx-verification-report-20261209.md §4 (both layouts, the
0.38.0 downgrade). The missing-token fail side is already pinned by
tests/test_sbx_version_floor_430.py (test_unparseable_output_refuses). Door
OFF, no guest: every cell feeds captured bytes through the patched probe.
"""

import json
from unittest.mock import MagicMock, patch

import pytest

from executor.strategies.sbx_strategy import (
    SBX_MIN_VERSION,
    SbxVersionError,
    _parse_sbx_version,
    _sbx_cli_version_from_json,
    require_supported_sbx,
)

# Verbatim stdout of `sbx version` on 0.56.0 (report §4), the 0.38.0 colon form
# (§3/§4), and the `--json` layout (§4). The revision is the vendor's own build
# revision — `sbx version` prints it on every machine; not a credential.
REVISION_0560 = "2b95432640d336c41dba1c8fe465a6d10d05468d"  # pragma: allowlist secret
PLAIN_0560 = f"sbx version v0.56.0 {REVISION_0560} (build 48147773567.1)\n"
COLON_0380 = "sbx version: v0.38.0 c022b14634c4bea846ca12870d1d5e97d5868b54\n"
JSON_0560 = json.dumps(
    {
        "client": {
            "version": "v0.56.0",
            "revision": REVISION_0560,
            "build_id": "48147773567.1",
        },
        "server": {
            "state": "running",
            "version": "v0.56.0",
            "revision": REVISION_0560,
            "build_id": "48147773567.1",
            "api_version": "0.61.0",
        },
    },
    indent=2,
)


def _completed(stdout: str = "", stderr: str = "") -> MagicMock:
    m = MagicMock()
    m.stdout = stdout
    m.stderr = stderr
    return m


class TestParseGateOutcome:
    def test_observed_plain_output_passes_the_gate(self):
        """Positive pin: the installed version's real plain output — the first
        token is the CLI version and the build token does not match the pattern
        (report §4)."""
        with patch(
            "executor.strategies.sbx_strategy.subprocess.run",
            return_value=_completed(PLAIN_0560),
        ):
            out = require_supported_sbx()
        assert "0.56.0" in out
        assert _parse_sbx_version(PLAIN_0560) == (0, 56, 0)

    def test_observed_0380_colon_form_fails_the_gate(self):
        """Paired negative on real bytes: the pre-floor colon form parses
        first-match (§3/§4) and the gate refuses it — the regex is not pinned
        to one vendor phrasing."""
        assert _parse_sbx_version(COLON_0380) == (0, 38, 0)
        with patch(
            "executor.strategies.sbx_strategy.subprocess.run",
            return_value=_completed(COLON_0380),
        ):
            with pytest.raises(SbxVersionError, match="below the required 0.56.0"):
                require_supported_sbx()

    def test_daemon_first_print_no_longer_feeds_the_floor(self):
        """The resolution of report 5139 §3's RED cell: an UNLABELED
        multi-version plain print no longer hands the gate a number to read.
        Before the hardening the first token won regardless of label — a
        daemon-first print at a HIGH version passed the floor on the daemon's
        number. Now the plain fallback only accepts the labeled `sbx version`
        token, so both orderings of the planted print refuse; the JSON face
        (cells below) is how a server/runtime version is read, by name."""
        for planted in (
            "server v0.38.0 client v0.56.0\n",
            "server v0.61.0 client v0.38.0\n",
        ):
            with patch(
                "executor.strategies.sbx_strategy.subprocess.run",
                return_value=_completed(planted),
            ):
                with pytest.raises(SbxVersionError, match="cannot read sbx version from output"):
                    require_supported_sbx()

    def test_json_face_selects_the_client_version_by_name(self):
        """The JSON face carries client.version AND the server/runtime fields
        (observed 0.56.0: client v0.56.0, server.api_version 0.61.0 — report
        5139 §2). The gate reads client.version by name; a differing server
        number never feeds the floor."""
        with patch(
            "executor.strategies.sbx_strategy.subprocess.run",
            return_value=_completed(JSON_0560),
        ):
            out = require_supported_sbx()
        assert _sbx_cli_version_from_json(JSON_0560) == (0, 56, 0)
        # The pinned floor (R-3354) is 0.56.0, so this captured face sits exactly
        # ON the floor and the gate reads it green by name.
        assert SBX_MIN_VERSION == (0, 56, 0)
        assert "0.56.0" in out

    def test_json_client_below_floor_refuses_despite_higher_server(self):
        """Paired negative on the primary face: client.version below the floor
        REFUSES even though the server number is above it — selection by name,
        not by max and not by ordering."""
        json_below = json.dumps(
            {
                "client": {"version": "v0.38.0"},
                "server": {"state": "running", "version": "v0.61.0", "api_version": "0.61.0"},
            }
        )
        with patch(
            "executor.strategies.sbx_strategy.subprocess.run",
            return_value=_completed(json_below),
        ):
            with pytest.raises(SbxVersionError, match="below the required 0.56.0"):
                require_supported_sbx()

    def test_json_garbage_with_no_labeled_plain_refuses(self):
        """A `--json` call whose stdout is not usable JSON falls back to the
        anchored plain form; with no labeled token anywhere the gate refuses
        rather than guessing — a check that cannot fail is not a check."""
        with patch(
            "executor.strategies.sbx_strategy.subprocess.run",
            return_value=_completed("not json at all\nv0.99.0\n"),
        ):
            with pytest.raises(SbxVersionError, match="cannot read sbx version from output"):
                require_supported_sbx()
