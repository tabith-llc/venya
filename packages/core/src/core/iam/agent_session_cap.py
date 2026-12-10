# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Where the agent session cap lives (PB-367 R1.6) — the store, not the value's enforcement.

THE RULING, AND WHAT FOLLOWS FOR THIS FILE. R1.6 rules the agent session cap a HARD STOP with no
renewal path of any kind, default four hours, and configurable per deployment. Its HOME is
``VenyaConfig`` — the DB-backed key/value relation — and expressly NOT an environment variable.
The reason is in the ruling and is worth restating because it decides the shape: a ``VENYA_*`` env
var is per-host and invisible to the audit trail, and the ``VENYA_*`` surface is deployment inputs
(paths, URLs, a debug flag), not policy. A cap that cannot be read from the database cannot be
centrally checked either.

SO ENFORCEMENT IS NOT HERE, ON PURPOSE. This module owns the knob's HOME: the literal key name, the
default, the read, the write, and the one structural validation that can be made at write time.
Refusing an admission past the cap is the C-1 admission check, which is its own leg and its own
reviewer — the ceiling is computed at ceremony and enforced at the door, and neither of those acts
happens in this file. A reader that expects a gate here is looking in the wrong place.

THE RELATION, AND WHERE THE UPPER BOUND IS ENFORCED. R1.6 states
``skew tolerance <= cap <= credential lifetime``. The lower bound is checkable at write time and is
checked on every write. The UPPER bound became checkable when #743 introduced the agent credential
type with a real lifetime: ``AgentCredential.expires_at`` is the credential's OWN clock —
``issued_at`` + the lifetime constant, set at issuance and re-set at every renewal (PB-367
agent-renew un-chained it from the owning session's expiry; R-3334 Decision 4's derived-lifetime
wording is superseded for this attribute, the anchor columns staying as grant evidence). Because
that lifetime is derived
PER CREDENTIAL rather than a deployment constant, the upper bound is enforced at the door, not at
write time: the C-1 admission check
(``packages/server/src/server/routes/executors.py``) refuses an agent admission unless
``binding verified AND owning-session row present AND grantor active AND now < the credential's
own expiry AND now < cap`` — the effective ceiling is
``min(cap, own lifetime)``, so a credential past its own clock is refused at that expiry even while
the cap still has hours left, and the cap never silently widens a
credential's own lifetime.

THE READ IS FAIL-CLOSED, AND THE DIRECTION IS DELIBERATE. An absent row is the normal pre-ceremony
state, so it answers the default. A row whose bytes will not decode, or whose value is not a positive
integer, is a corrupted or hand-edited policy store: that raises rather than falling back to the
default, because silently reading four hours out of a row that says something else is how a policy
disagreement becomes invisible. THE DIRECTION agrees with the shipped ``_read_cap`` on the relay
side; THE MECHANISM DOES NOT, and the difference is worth naming rather than blurring. ``_read_cap``
(``relay_listener.py``) logs a warning and returns 1, and the daemon keeps running — there, the
fallback is the strictest value the knob admits, so degrading loses nothing. This read raises and the
caller refuses to proceed — here, falling back to the default would assert a policy number the
operator never set, which is exactly the invisibility the sentence above is about. What the two share
is the direction: a malformed value never quietly widens the thing it bounds. Where they part is what
happens next — one degrades and continues, this one stops.

THE UNIT IS SECONDS, STORED AS TEXT. ``VenyaConfig.value`` is ``LargeBinary`` because the row that
predates this one holds an Argon2 salt. A duration is not key material; it is stored as its decimal
seconds in ASCII so an operator reading the table with ``convert_from(value,'UTF8')`` sees a number
and not an opaque blob, and so the value is auditable without this module in the path.
"""

from __future__ import annotations

from datetime import timedelta

from sqlalchemy.orm import Session as OrmSession

from core.iam.session_manager import SessionConfig as _CoreSessionConfig

from .models import VenyaConfig

#: The single key under which the deployment's agent session cap is stored. One literal, one
#: read-site, one write-site — the drift class this exists to avoid was a config-driven server
#: reading one value while a hardcoded CLI literal read another.
AGENT_SESSION_CAP_KEY = "agent_session_cap_seconds"

#: R1.6's default: four hours. Named, so no caller ever restates the number.
DEFAULT_AGENT_SESSION_CAP = timedelta(hours=4)

#: The lower bound's source, read from the shipped gate rather than retyped here. Importing it is
#: what makes the comparison mean "the same tolerance the expiry checks use" instead of a second
#: constant that can drift out of agreement with the first.


class AgentSessionCapError(ValueError):
    """Raised when the stored agent session cap is not a usable policy value."""


def _skew_floor_seconds() -> int:
    """The clock-skew tolerance the cap must never fall below."""
    return _CoreSessionConfig().clock_skew_tolerance_seconds


def encode_agent_session_cap(cap: timedelta) -> bytes:
    """Validate and encode a cap for storage. Refuses a cap below the skew floor, or a non-positive one."""
    seconds = int(cap.total_seconds())
    if seconds <= 0:
        msg = f"agent session cap must be a positive number of seconds, got {seconds}"
        raise AgentSessionCapError(msg)
    floor = _skew_floor_seconds()
    if seconds < floor:
        msg = (
            f"agent session cap {seconds}s is below the clock-skew tolerance {floor}s it is checked "
            f"with; the R1.6 relation requires skew tolerance <= cap"
        )
        raise AgentSessionCapError(msg)
    return str(seconds).encode("ascii")


def read_agent_session_cap(session: OrmSession) -> timedelta:
    """The deployment's agent session cap: the stored value, or the four-hour default when unset."""
    row = session.query(VenyaConfig).filter(VenyaConfig.key == AGENT_SESSION_CAP_KEY).first()
    if row is None:
        return DEFAULT_AGENT_SESSION_CAP
    try:
        seconds = int(row.value.decode("ascii"))
    except (UnicodeDecodeError, ValueError) as exc:
        msg = (
            f"{AGENT_SESSION_CAP_KEY} does not hold a decimal seconds value; refusing to guess. "
            f"Repair it with the write path, not by reading past it."
        )
        raise AgentSessionCapError(msg) from exc
    if seconds <= 0:
        msg = f"{AGENT_SESSION_CAP_KEY} must be a positive number of seconds, got {seconds}"
        raise AgentSessionCapError(msg)
    return timedelta(seconds=seconds)


def write_agent_session_cap(session: OrmSession, cap: timedelta) -> None:
    """Set the deployment's agent session cap. Does not commit — the caller's transaction owns that."""
    payload = encode_agent_session_cap(cap)
    row = session.query(VenyaConfig).filter(VenyaConfig.key == AGENT_SESSION_CAP_KEY).first()
    if row is None:
        session.add(VenyaConfig(key=AGENT_SESSION_CAP_KEY, value=payload))
    else:
        row.value = payload
