"""The agent-seat marker, MCP mirror — the local, no-round-trip check of ticket 625 at
the MCP client's TOKEN SELECTION (``client._headers``), the one place this family builds
an ``Authorization`` header. One check therefore covers every authenticated call the MCP
server makes on an agent-bound host: act tools, secrets reads, status reads, the refresh
path — not only the act verb.

Deliberate copy of ``venya_cli.agent_seat``: the mcp package does not depend on venya-cli
(see packages/mcp/pyproject.toml), so product code must not import the CLI module — the
same arrangement as ``default_config_dir`` in ``config.py``. The two copies are pinned
together by ``tests/test_agent_seat_625.py``, which runs both against identical inputs and
requires identical verdicts and identical refusal wording, so they cannot drift.

The mechanism, in one paragraph: ``venya agent renew`` on an agent host writes an
``agent-seat.json`` marker beside the platform config (agent id, credential file path,
timestamp — no secret). While the marker exists, a call must present the token held in the
named credential file; anything else is refused before the request rides. No marker
(workstation) means inert. A marker that exists but cannot be read is a refusal, never an
inert absence — fail-closed, no "unknown, proceed" path. Named exemptions: the pre-redeem
bootstrap (no marker yet) and the ceremony verbs (they run on the operator's box).

Honest limit (stated in the ticket as well): client-side enforcement binds honest carriers,
not a determined hostile host with root on the box — the server-side proof-of-possession is
the companion's work, at the doors that already call ``_c1_agent_admission``. The 624
interaction line lives in the CLI copy's docstring: the renew gate's "some bearer in
config" must be satisfied by the agent credential itself, never by a re-introduced human
bearer.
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


def agent_seat_refusal(*, marker_path: Path, presented_token: str | None, server_url: str | None = None) -> str | None:
    """The 625 check, as one pure function both client families call at token selection.

    Returns ``None`` when the call may proceed — no marker on this host (the workstation
    case, inert), or the presented token IS this seat's agent credential. Returns the
    refusal sentence (naming the credential file, the resolved principal class, and a
    paste-clean ``VENYA_CONFIG=`` repair line) when the host is an agent seat and the call
    would present anything else.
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
        return None  # The call presents this seat's own agent credential. Proceed.
    # The refusal names the three things the operator needs (third-reviewer #6): the credential
    # file, the resolved principal class, and ONE paste-clean line — the carriers are
    # scripts, so the repair is an env assignment they prepend, not prose they parse.
    suggested = cred_file.with_name(cred_file.stem + "-config.json")
    head = (
        "this call carries no bearer"
        if not (presented_token and presented_token.strip())
        else f"the bearer this call would present is not the agent credential named there ({cred_file})"
    )
    url_clause = (
        f' holding "server_url": {server_url!r} and "access_token": the token in {cred_file}'
        if server_url
        else f' holding this core\'s "server_url" and "access_token": the token in {cred_file}'
    )
    return (
        f"this host is an agent seat (marker {marker_path}); {head}. Resolved principal "
        "class: NOT-AGENT (ticket 625: act authority rode a human bearer and the trail "
        "recorded the act as a human act). Repair: write "
        f"{suggested} as a JSON config{url_clause}, then prefix the act command with the "
        f"paste-clean line: VENYA_CONFIG={suggested}"
    )
