# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#562 AC3 paired-negative cell: the boot gate rides the PLAIN `sbx version`
output shape the vendor does not document, so these cells guard the OUTCOME —
which outputs must fail the gate — with the shapes measured on 0.56.0
(2b95432640d336c41dba1c8fe465a6d10d05468d).

Raw material: wave78-specs-20261207/flash4-sbx-verification-report-20261209.md
§4 (both layouts verbatim) and §3 (the 0.38.0 downgrade). The missing-token
fail side is already pinned by tests/test_sbx_version_floor_430.py
(test_unparseable_output_refuses); this file adds the label cell AC3 asks for
and pins the observed faces. Door OFF, no guest: every cell feeds captured
bytes through the patched probe.
"""

import json
from unittest.mock import MagicMock, patch

import pytest

from executor.strategies.sbx_strategy import (
    SBX_MIN_VERSION,
    SbxVersionError,
    _parse_sbx_version,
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
            with pytest.raises(SbxVersionError, match="below the required 0.39.0"):
                require_supported_sbx()

    def test_daemon_first_print_below_floor_fails_not_passes(self):
        """#562 AC3's cell: a planted multi-version stdout whose FIRST version
        is the daemon's must fail the floor rather than pass it — the gate reads
        the first token and refuses; it does not reach for a passing CLI token
        behind the daemon's. The mirror hazard — daemon first at a HIGH version
        ("server v0.61.0 client v0.38.0", which first-match reads as (0, 61, 0)
        and the gate passes) — is measured in report §4 and is the
        order-dependency an --json move must fix by selecting the CLI field by
        name; it is named here, not asserted, because asserting it would
        launder the hazard into doctrine."""
        planted = "server v0.38.0 client v0.56.0\n"
        assert _parse_sbx_version(planted) == (0, 38, 0)
        with patch(
            "executor.strategies.sbx_strategy.subprocess.run",
            return_value=_completed(planted),
        ):
            with pytest.raises(SbxVersionError) as exc:
                require_supported_sbx()
        assert "v0.38.0" in str(exc.value)

    def test_json_face_reads_the_client_version_by_ordering(self):
        """Characterization pin, report §4: raw --json bytes through the current
        first-match regex read client.version — (0, 56, 0) — ONLY because client
        is ordered first; server.api_version (0.61.0) is a third version in play
        and is not what the gate reads. An --json move must select the CLI field
        by name; this cell going red when that change lands is the point — the
        dependency is named, not inherited."""
        assert _parse_sbx_version(JSON_0560) == (0, 56, 0)
        assert SBX_MIN_VERSION == (0, 39, 0)
