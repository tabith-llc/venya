# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""The agent-seat marker, MCP mirror — the local, no-round-trip check of ticket 625 on the
MCP client's act path.

Deliberate copy of ``venya_cli.agent_seat``: the mcp package does not depend on venya-cli
(see packages/mcp/pyproject.toml), so product code must not import the CLI module — the
same arrangement as ``default_config_dir`` in ``config.py``. The two copies are pinned
together by ``tests/test_agent_seat_mirror_625.py``, which runs both against identical
inputs and requires identical refusal wording, so they cannot drift.

The mechanism, in one paragraph: ``venya agent renew`` on an agent host writes an
``agent-seat.json`` marker beside the platform config (agent id, credential file path,
timestamp — no secret). While the marker exists, an act must present the token held in the
named credential file; anything else is refused before the request rides. No marker
(workstation) means inert. A marker that exists but cannot be read is a refusal, never an
inert absence. The honest limit is the CLI copy's: client-side enforcement binds honest
carriers, not a rooted hostile host — the server-side proof-of-possession is the
companion's work.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from .config import default_config_dir

#: The marker file, beside the platform config. A FIXED location on purpose: an operator
#: override (``VENYA_CONFIG``) moves the config, not the marker, so pointing the CLI at a
#: different config can never switch this seat's enforcement off.
MARKER_FILENAME = "agent-seat.json"


def agent_seat_marker_path() -> Path:
    """Where this host records (or does not record) that it is an agent seat."""
    return default_config_dir() / MARKER_FILENAME


def write_agent_seat_marker(*, agent_id: str, credential_file: Path) -> None:
    """Record this box as an agent seat bound to ``credential_file``.

    Called by ``venya agent renew`` AFTER the renewed token has landed in the credential
    file — the moment the host provably holds its own credential. No secret rides the file.
    """
    payload = {
        "agent_id": agent_id,
        "credential_file": str(credential_file),
        "written_at": datetime.now(UTC).isoformat(),
    }
    path = agent_seat_marker_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _load_marker(marker_path: Path) -> tuple[dict | None, str | None]:
    """Read the marker. Returns ``(marker, None)`` when it parsed, ``(None, reason)`` when
    the file is absent (``reason`` None — absence is inert) or present but unreadable."""
    if not marker_path.exists():
        return None, None
    try:
        loaded = json.loads(marker_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
        return None, f"unreadable ({type(e).__name__})"
    if not isinstance(loaded, dict) or not isinstance(loaded.get("credential_file"), str):
        return None, "present but not a marker document (no credential_file key)"
    return loaded, None


def agent_seat_refusal(*, marker_path: Path, presented_token: str | None) -> str | None:
    """The 625 check, as one pure function both client families call.

    Returns ``None`` when the act may proceed — no marker on this host (the workstation
    case, inert), or the presented token IS this seat's agent credential. Returns the
    refusal sentence (naming the credential file, the resolved principal class, and the
    repair) when the host is an agent seat and the act would present anything else.
    """
    marker, damage = _load_marker(marker_path)
    if damage is not None:
        return (
            f"this host's agent-seat marker {marker_path} is {damage}; an agent seat acts "
            "only under its own credential and a damaged marker cannot answer that, so the "
            "act is refused. Repair: run `venya agent renew --credential <the credential "
            "file>` on this host, which rewrites the marker."
        )
    if marker is None:
        return None  # No marker: not an agent seat. Inert — the workstation case.
    cred_file = Path(marker["credential_file"])
    try:
        cred_token = cred_file.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return (
            f"this host is an agent seat (marker {marker_path}), but the credential file the "
            f"marker names ({cred_file}) cannot be read; the act bearer cannot be resolved to "
            "this seat's credential, so the act is refused. Repair: restore the credential "
            "file or re-run `venya agent renew --credential <file>`."
        )
    if cred_token and presented_token is not None and presented_token.strip() == cred_token:
        return None  # The act presents this seat's own agent credential. Proceed.
    return (
        f"this host is an agent seat (marker {marker_path}); the bearer this act would "
        f"present is not the agent credential named there ({cred_file}). Resolved principal "
        "class: NOT-AGENT — a human session bearer or a foreign credential would ride the act "
        "unattributed to this seat (ticket 625: act authority rode a human bearer). Repair: "
        f"make the agent credential the act bearer — put the token held in {cred_file} into "
        "the config's access_token (or point VENYA_CONFIG at a config that holds it); the "
        f"credential is kept alive by `venya agent renew --credential {cred_file}`."
    )
