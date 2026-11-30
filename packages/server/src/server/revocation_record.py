# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""The durable revocation record — revocation truth that survives the database (iid 751).

WHY THIS EXISTS. Every revocation the product ships lives in the database
(``AdminCertRevocation``, ``ExecutorCertRevocation``, ``CoreRelayCredential.revoked_at``) while the
trust anchor lives in ``/var/lib/venya``. The fleet's own documented reinstall drops the database
and keeps that directory, so every credential revoked before the act comes back valid against a CA
that still verifies it. The guards already on the plane — the 90-day retention floor, the #685 purge
exemption, the bounded read — are all guards on the lifetime of a row WITHIN the database. None of
them survives the loss of the database itself.

THE SHAPE: one append-only record on the host filesystem beside the anchor, written by every
credential-revoke verb, consulted at admission ALONGSIDE the database as a **union of refusals** — a
serial refused by either store is refused. No primacy rule and no reconciliation protocol are
needed, because divergence between the two stores is only ever reachable in the refusing direction.

THREE BONDS THIS MODULE HOLDS, each a clause of the behaviour spec
(``features/revocation-durability-spec-20261130.md``):

* **SERIAL-KEYED, never CN-keyed** (REQ-1). The key is ``core.utils.cert_serial.canonical_serial``,
  the form every read side already matches on, so a name can never decide a verdict here — a
  CN-shaped key would import the allowlist weakness of iid 2080's class into this mechanism.
* **Retention by expiry, never by count** (REQ-5, C7/N7). An entry leaves the record when the
  certificate it names reaches its ``notAfter``, and not one moment earlier. There is no size cap,
  no newest-K window and no "prune above N" anywhere in this module by design; the served CRL's
  ``routes/executors.py`` ``MAX_CRL_ENTRIES`` is a presentation cap on a different artifact and must
  not be read as one here.
* **A failure is never an all-clear** (REQ-3, C8/N8). A write failure propagates out of the revoke
  verb, which answers the error shape it already ships and leaves no committed database row the
  record does not know about. A read failure raises ``RevocationReadUnavailable`` — the availability
  fault the tree already names — so each door's existing arm answers the shared list-state 503 and
  no door had to learn a fourth claim.

CUSTODY. Directory ``0700``, file ``0600``, the anchor's own style, because the reason CA-adjacent
state lives outside the database's reach is the reason ``/var/lib/venya`` exists.

ENVELOPE. Line-oriented JSON, one entry per line: an append costs no read-modify-write, so a lost
write is a lost line rather than a lost file, and ``grep`` works on it during an incident. Entries
are matched on ``serial_match_key``, so an entry stored under another spelling of the same serial
still refuses the credential it names.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from core.utils.cert_serial import canonical_serial, serial_match_key

from .revocation_read import RevocationReadUnavailable

logger = logging.getLogger("venya.server")

#: One record file per core. A second name would be a second record to keep in step.
RECORD_FILE_NAME = "revocations.jsonl"

#: Anchor for an entry whose leaf lifetime was unknown at the write site. It prunes with the same
#: floor ``config.CRLConfig._retention_covers_revoked_population_lifetime`` holds the revocation
#: tables to, so an unknown expiry costs a bounded stay in the record instead of a forgotten
#: revocation.
UNKNOWN_NOT_AFTER_DAYS = 90

#: How long a consult may reuse the last read of the record. One admission burst, not a policy:
#: short enough that a revoke made by any route (including one that never came through this
#: module) is visible on the next request after it, long enough that a page of admin calls does
#: not open the file per request.
_CACHE_TTL_SECONDS = 0.25

_WRITE_FLAGS = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW
_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW

#: ``(expiry_mono, path, match_keys)`` — see ``_CACHE_TTL_SECONDS``. Cleared by ``clear_cache``.
_cache: tuple[float, str, frozenset[str]] | None = None
_cache_lock = threading.Lock()

#: Serials already journalled at a door. Cleared by ``reset_refusal_latch``.
_refused: set[str] = set()
_refused_lock = threading.Lock()


def now_utc() -> datetime:
    """The record's one clock: offset-aware UTC (root ``AGENTS.md`` §13 — never a naive read)."""
    return datetime.now(UTC)


def record_path(dir_path: str | os.PathLike[str] | None) -> Path:
    """The record file for a record directory. An empty/None directory means no record."""
    if not dir_path:
        return Path()
    return Path(dir_path) / RECORD_FILE_NAME


def clear_cache() -> None:
    """Drop the memoized read so the next consult opens the file again."""
    global _cache
    with _cache_lock:
        _cache = None


def reset_refusal_latch() -> None:
    """Forget which serials have been journalled, so the next refusal logs again."""
    with _refused_lock:
        _refused.clear()


def _aware_utc(value: Any, *, field: str) -> datetime:
    """Coerce a timestamp to offset-aware UTC, refusing a naive one.

    A naive value in the record would be pruned against a clock it cannot be compared to, which is
    a silent forget — so it raises, and the write site (for a stamp) or the read (for a corrupt
    line) surfaces it as the fault it is.
    """
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)
        except ValueError as exc:
            raise ValueError(f"record {field} is not an ISO-8601 timestamp: {value!r}") from exc
    if not isinstance(value, datetime):
        raise TypeError(f"record {field} is not a datetime: {value!r}")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"record {field} is naive — the record stores offset-aware UTC only")
    return value.astimezone(UTC)


def _pin_dir_mode(path: Path) -> None:
    """Keep the record directory at 0700 or narrower. Never widens."""
    try:
        mode = path.stat().st_mode & 0o777
    except OSError:
        return
    if mode & 0o077:
        path.chmod(0o700)


def append(
    dir_path: str | os.PathLike[str] | None,
    serial: Any,
    *,
    not_after: Any = None,
    revoked_at: Any = None,
    plane: str | None = None,
) -> dict[str, str] | None:
    """Append one revocation entry. Returns the entry, or ``None`` when no record is configured.

    Called by the three credential-revoke verbs BEFORE their ``db.commit()``, so a raise from here
    means the verb fails and the database never commits a row the record does not know about
    (REQ-3). Whatever the write raises propagates: ``OSError`` on a directory that cannot be
    created or a path that is not a real file, ``ValueError`` on a naive timestamp.

    Args:
        dir_path: The record directory (``RevocationRecordConfig.dir``).
        serial: The revoked certificate serial, in any stored spelling — written as
            ``canonical_serial``, matched on the key.
        not_after: The certificate's ``notAfter``, aware UTC or ISO text. ``None`` — an unknown
            leaf lifetime — anchors to ``UNKNOWN_NOT_AFTER_DAYS`` from the revoke moment.
        revoked_at: The revoke moment; defaults to ``now_utc()``.
        plane: ``admin`` / ``executor`` / ``relay``, for the journal and for an operator reading
            the file. Advisory only: no read here branches on it, so a wrong value can mislead a
            log line but can never admit or refuse a credential.
    """
    path = record_path(dir_path)
    if not str(path):
        return None

    serial = canonical_serial(serial)
    stamp = now_utc() if revoked_at is None else _aware_utc(revoked_at, field="revoked_at")
    expiry = (
        stamp + timedelta(days=UNKNOWN_NOT_AFTER_DAYS)
        if not_after is None
        else _aware_utc(not_after, field="not_after")
    )
    entry = {"serial": serial, "not_after": expiry.isoformat(), "revoked_at": stamp.isoformat()}
    if plane:
        entry["plane"] = plane
    line = (json.dumps(entry, separators=(",", ":"), sort_keys=True) + "\n").encode()

    parent = path.parent
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    _pin_dir_mode(parent)

    # O_NOFOLLOW is the uninstaller's own #755 discipline applied to the state this script guards:
    # a symlinked record is not this core's record, and writing through one would put revocation
    # truth wherever a planted link pointed.
    fd = os.open(path, _WRITE_FLAGS, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, line)
        os.fsync(fd)
    finally:
        os.close(fd)

    clear_cache()
    logger.info(
        "Durable revocation record: appended serial %s (%s) to %s",
        serial,
        plane or "credential",
        path,
    )
    return entry


def _read_lines(path: Path, timeout_s: float) -> list[str]:
    """Read the record whole, refusing a read that cannot answer inside ``timeout_s``.

    A record that is not there yet is an EMPTY record, not a fault: the first revoke a core ever
    performs is the act that creates the file. Anything else that stops this read from answering —
    a permission refusal, a symlink, an I/O error, a deadline it blew — raises
    ``RevocationReadUnavailable``, which every door already answers as the list-state 503.
    """
    started = time.monotonic()
    try:
        fd = os.open(path, _READ_FLAGS)
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise RevocationReadUnavailable(f"durable revocation record unreadable ({exc})") from exc
    try:
        chunks: list[bytes] = []
        while True:
            if time.monotonic() - started > timeout_s:
                raise RevocationReadUnavailable(
                    f"durable revocation record did not answer inside its {timeout_s * 1000:.0f} ms deadline"
                )
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
    except OSError as exc:
        raise RevocationReadUnavailable(f"durable revocation record unreadable ({exc})") from exc
    finally:
        os.close(fd)
    return b"".join(chunks).decode("utf-8", errors="replace").splitlines()


def _parse_entry(line: str, *, now: datetime) -> dict[str, Any]:
    """One line of the record, or a raise. A line this core cannot read says nothing about safety.

    ``_not_after`` is the compare value and stays out of the re-written envelope.
    """
    try:
        raw = json.loads(line)
        serial = canonical_serial(raw["serial"])
        not_after = _aware_utc(raw["not_after"], field="not_after")
        revoked_at = _aware_utc(raw.get("revoked_at") or now.isoformat(), field="revoked_at")
    except (ValueError, KeyError, TypeError) as exc:
        raise RevocationReadUnavailable(
            f"durable revocation record line is unreadable ({exc.__class__.__name__}: {exc})"
        ) from exc
    entry: dict[str, Any] = {
        "serial": serial,
        "not_after": not_after.isoformat(),
        "revoked_at": revoked_at.isoformat(),
        "_not_after": not_after,
    }
    if raw.get("plane"):
        entry["plane"] = str(raw["plane"])
    return entry


def _prune_expired(entries: list[dict[str, Any]], *, now: datetime, path: Path) -> list[dict[str, Any]]:
    """Rewrite the record without its dead entries, and return the survivors.

    The test is EXPIRY and nothing else (REQ-5): no position, no count. The rewrite carries the
    surviving lines through verbatim, so an entry this core read is an entry this core keeps.
    shortcut: a prune racing a concurrent append on the same file can drop that append (the read
    happened before the replace); single-writer by design, upgrade if a second writer is added.
    """
    survivors = [e for e in entries if e["_not_after"] > now]
    if len(survivors) == len(entries):
        return survivors
    body = "".join(
        json.dumps(
            {k: v for k, v in e.items() if not k.startswith("_")},
            separators=(",", ":"),
            sort_keys=True,
        )
        + "\n"
        for e in survivors
    )
    tmp = path.with_name(path.name + ".new")
    fd = os.open(tmp, _WRITE_FLAGS, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, body.encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    logger.info(
        "Durable revocation record: pruned %d expired entr%s from %s",
        len(entries) - len(survivors),
        "y" if len(entries) - len(survivors) == 1 else "ies",
        path,
    )
    return survivors


def revoked_match_keys(
    dir_path: str | os.PathLike[str] | None,
    *,
    timeout_ms: int | None = None,
    now: datetime | None = None,
    use_cache: bool = True,
) -> frozenset[str]:
    """The serials the record refuses right now, as ``serial_match_key`` values.

    Expired entries leave both the answer and the file (REQ-5, prune by expiry). Raises
    ``RevocationReadUnavailable`` when the record is present but unreadable, or when the read
    cannot answer inside ``timeout_ms`` — C8/N8's availability fault, never an all-clear.
    """
    global _cache

    path = record_path(dir_path)
    if not str(path):
        return frozenset()

    key = str(path)
    mono = time.monotonic()
    if use_cache:
        cached = _cache
        if cached is not None and cached[0] > mono and cached[1] == key:
            return cached[2]

    deadline = (timeout_ms or 1000) / 1000.0
    stamp = now_utc() if now is None else _aware_utc(now, field="now")
    entries = [_parse_entry(line, now=stamp) for line in _read_lines(path, deadline) if line.strip()]
    survivors = _prune_expired(entries, now=stamp, path=path)
    keys = frozenset(serial_match_key(e["serial"]) for e in survivors)

    if use_cache:
        with _cache_lock:
            _cache = (time.monotonic() + _CACHE_TTL_SECONDS, key, keys)
    return keys


def is_revoked(
    dir_path: str | os.PathLike[str] | None,
    serial: Any,
    *,
    timeout_ms: int | None = None,
    now: datetime | None = None,
) -> bool:
    """True when the record refuses ``serial``. Any spelling of a stored serial answers the same."""
    return serial_match_key(serial) in revoked_match_keys(dir_path, timeout_ms=timeout_ms, now=now, use_cache=True)


def note_admission_refusal(dir_path: str | os.PathLike[str] | None, serial: Any) -> None:
    """Journal one durable-record refusal at a door, ONCE per serial per process.

    Admission is a request path and the record is durable, so an unthrottled line here repeats for
    every attempt made with a credential that stays revoked — the pattern #657 settled for the
    stale-snapshot warning. The serial is the only load-bearing word: it is what an operator
    correlates against the revoke verb, and no certificate content, path or identity rides it.
    """
    key = serial_match_key(serial)
    with _refused_lock:
        if key in _refused:
            return
        _refused.add(key)
    logger.warning(
        "Admission refused by the durable revocation record: serial %s is revoked, and no database "
        "row was needed to say so (#751).",
        key,
    )
