# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""The agent-seat marker: the local, no-round-trip answer to "is this host an agent seat,
and which credential is its act bearer?" (ticket 625).

Before 625, act authority was "whatever ``access_token`` sits in the config"
(``api_client.py``, ``APIClient._get_headers``) and nothing enforced or attributed the
difference between an agent act and a human act that rode a human session bearer. This
module adds the local half of the fix:

* ``venya agent renew`` runs on the agent's OWN host and is the product moment that knows
  both facts at once — the agent's registry id (from the renew response) and the credential
  file the renewed token lands in — so it records an ``agent-seat.json`` marker beside the
  platform config. The marker carries no secret: an agent id, a path, a timestamp.
* Every act path then checks the marker: while it exists, the bearer the act presents MUST
  be the token held in the named credential file. Anything else — a human session bearer, a
  foreign credential, no token — is refused BEFORE the request rides, naming the credential
  file, the resolved principal class, and the repair.

The check is deliberately local: no server round trip, and no decode of the opaque bearer.
The marker names the seat's own credential; a presented token that is not that token is not
this seat's act, whatever class it happens to belong to. On a host with no marker (a
workstation) every act path is inert and behaves exactly as before.

A marker that exists but cannot be read is a REFUSAL, not an inert absence: an agent seat
acts only under its own credential, and a damaged marker cannot answer that question. The
repair it names is the one command that rewrites the marker.

Honest limit (stated in the ticket as well): client-side enforcement binds honest carriers,
not a determined hostile host with root on the box — such a host can delete the marker or
swap the file. Closing that is the companion's server-side proof-of-possession, at the
doors that already call ``_c1_agent_admission``.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from .api_client import default_config_dir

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
