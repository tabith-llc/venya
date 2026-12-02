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
  the form every read side already matches on, so a name can never decide whether a CREDENTIAL is
  admitted — a CN-shaped key would import the CN-allowlist weakness of the class filed as iid 846
  into this mechanism. One name-shaped read exists on this table and it is not an admission verdict:
  an admin entry may also carry the identity it was revoked under (advisory ``identity``, the same
  standing as ``plane``), which the admin MINT gate consults under ``R-3199``/``R-3217`` so a
  revocation survives a re-mint. No door's admit/refuse answer on a presented certificate keys on it.
* **Retention by expiry, never by count** (REQ-5, C7/N7). An entry leaves the record when the
  certificate it names reaches its ``notAfter``, and not one moment earlier. There is no size cap,
  no newest-K window and no "prune above N" anywhere in this module by design; the served CRL's
  ``routes/executors.py`` ``MAX_CRL_ENTRIES`` is a presentation cap on a different artifact and must
  not be read as one here.
* **A failure is never an all-clear** (REQ-3, C8/N8). A write failure propagates out of the revoke
  verb, which answers the error shape it already ships and leaves no committed database row the
  record does not know about. A read failure — or a rewrite that cannot be completed — raises
  ``RevocationReadUnavailable``, the availability fault the tree already names, so each door's
  existing arm answers the shared list-state 503 and no door had to learn a fourth claim.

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
import tempfile
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from core.utils.cert_serial import canonical_serial, serial_match_key

from .revocation_read import RevocationReadUnavailable

logger = logging.getLogger("venya.server")

#: What a durable-record refusal is called in the shipped admin sentence
#: ``"Admin route %s: certificate serial %s is revoked (reason: %s)"``. The SENTENCE is the shipped
#: one (C4 adds no fourth claim); this fills only the reason slot, and it says which store refused,
#: because after a database act there is no row to go and find.
RECORD_REFUSAL_REASON = "durable revocation record (#751)"

#: One record file per core. A second name would be a second record to keep in step.
RECORD_FILE_NAME = "revocations.jsonl"

#: Anchor for an entry whose leaf lifetime was unknown at the write site. It prunes with the same
#: floor ``config.CRLConfig._retention_covers_revoked_population_lifetime`` holds the revocation
#: tables to, so an unknown expiry costs a bounded stay in the record instead of a forgotten
#: revocation.
UNKNOWN_NOT_AFTER_DAYS = 90

#: The field a line carries when it RELEASES a name's hold on the mint door instead of revoking a
#: credential (`iid 846`, ``R-3221``). A release line is appended beside the revocation it answers and
#: never replaces it, so the record keeps its history and the revoked serial stays revoked for
#: admission: the three serial-keyed reads skip these lines, and only the admin mint gate's name-shaped
#: read honours them. Same standing as ``plane`` — a value an operator reads, never a key.
RESTORED_AT_FIELD = "restored_at"
RESTORED_BY_FIELD = "restored_by"

#: How long a consult may reuse the last read of the record. One admission burst, not a policy:
#: short enough that a revoke made by any route (including one that never came through this
#: module) is visible on the next request after it, long enough that a page of admin calls does
#: not open the file per request.
_CACHE_TTL_SECONDS = 0.25

#: Clock seam, the same one ``revocation_read`` carries: product code calls it directly and a
#: cell may patch THIS name to pin an elapsed read without reaching into the stdlib ``time``
#: module that every other seat in the process shares.
_monotonic = time.monotonic

_WRITE_FLAGS = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW
_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW

#: The temp name a prune used before this module gave every writer its own (#751).
#: Nothing writes it now, but a core that ran the earlier shape can still carry the file a killed
#: rewrite left, and that body is dead data sitting beside the live record — so the prune clears
#: the name rather than leaving it, and refuses if the name will not clear.
LEGACY_TEMP_SUFFIX = ".new"

#: ``(expiry_mono, path, live entries)`` — see ``_CACHE_TTL_SECONDS``. Cleared by ``reset``.
_cache: tuple[float, str, list[dict[str, Any]]] | None = None
_cache_lock = threading.Lock()

#: Serials already journalled at a door. Cleared by ``reset_refusal_latch``.
_refused: set[str] = set()
_refused_lock = threading.Lock()

#: Process state installed once at startup by ``app.py``'s lifespan wiring, and per cell by the
#: suite's autouse fixture. It is the FALLBACK surface, not the authority: the two doors resolve the
#: config in hand first, so a second app with its own config never reads a stale path. The five
#: revoke verbs and the two config-less consumers (``relay_revocation_populations`` and the relay
#: boot upsert) read the INSTALLED value, which is the same answer on the one-process-one-config
#: face a core runs — a second app in-process would have to install its own before its verbs wrote.
DEFAULT_ENABLED = True
DEFAULT_DIR = "/var/lib/venya/revocation"
DEFAULT_READ_TIMEOUT_MS = 1000
_ENABLED = DEFAULT_ENABLED
_DIR = DEFAULT_DIR
_TIMEOUT_MS = DEFAULT_READ_TIMEOUT_MS


def configure(
    *, record_dir: str | None = None, read_timeout_ms: int | None = None, enabled: bool | None = None
) -> None:
    """Install the record's process-wide settings from a loaded config.

    Called by the server's startup wiring (``app.py``, beside ``configure_lock_timeout``) before the
    first boot ingest consults the record, and by the test suite's per-cell fixture. A field absent
    or the wrong type leaves the shipped default in place rather than installing ``None``: a mock
    config must not turn the
    record off, and a config that omits a key keeps the shipped posture — the same rule
    ``revocation_read.configure_lock_timeout`` follows. ``enabled=False`` clears the directory, which
    is how "no record" reaches every caller through one value.
    """
    global _ENABLED, _DIR, _TIMEOUT_MS
    if enabled is not None:
        _ENABLED = bool(enabled)
    if isinstance(record_dir, str) and record_dir.strip():
        _DIR = record_dir.strip()
    if isinstance(read_timeout_ms, int) and read_timeout_ms > 0:
        _TIMEOUT_MS = read_timeout_ms
    if not _ENABLED:
        _DIR = ""
    reset()


def reset() -> None:
    """Drop the memoized read and the refusal latch, so the next consult opens the file again.

    Every mutation of the record — an append, a prune, a config install — goes through here. The
    short window inside ``revoked_match_keys`` is what keeps an admission burst off the disk, and a
    cell that rewrote the file behind this module's back gets the same guarantee.
    """
    global _cache
    with _cache_lock:
        _cache = None


def defaults() -> None:
    """Restore the shipped values. For the cell that needs the pre-#751 face, not for production."""
    global _ENABLED, _DIR, _TIMEOUT_MS
    _ENABLED, _DIR, _TIMEOUT_MS = DEFAULT_ENABLED, DEFAULT_DIR, DEFAULT_READ_TIMEOUT_MS
    reset()
    reset_refusal_latch()


def settings(config: Any = None) -> tuple[str | None, int]:
    """``(dir, read_timeout_ms)`` for this call — the config in hand, else the installed default.

    A ``None`` dir means no record is consulted and nothing is written: the plane is off, or nothing
    names a directory. A config object that is not a loaded ``ServerConfig`` — a mock, a namespace,
    a harness that never reached the install validator — resolves to the installed default instead
    of raising, because the doors reach this on every request and a wrong type there must not become
    either an all-clear or a 500. The discriminator is the TYPE of ``dir``, the same rule #603 AC2
    applies to ``get_liveness_session``: a MagicMock answers any attribute name.
    """
    section = getattr(config, "revocation_record", None) if config is not None else None
    if section is not None and isinstance(getattr(section, "dir", None), str):
        if not getattr(section, "enabled", True):
            return None, _TIMEOUT_MS
        timeout = getattr(section, "read_timeout_ms", None)
        timeout_ms = timeout if isinstance(timeout, int) and timeout > 0 else _TIMEOUT_MS
        return (section.dir.strip() or None), timeout_ms
    return (_DIR if _ENABLED else None), _TIMEOUT_MS


def is_enabled(config: Any = None) -> bool:
    """True when a record is configured for this call."""
    return settings(config)[0] is not None


def record_revocation(
    dir_path: str | os.PathLike[str] | None,
    serial: Any,
    *,
    not_after: Any = None,
    revoked_at: Any = None,
    plane: str | None = None,
    identity: str | None = None,
    timeout_ms: int | None = None,
) -> bool:
    """Make one revocation durable, once. Returns True when a line was written.

    The revoke verbs call this. It is the deduplicating front door to :func:`append`: a repeat
    revoke of the same serial (an idempotent arm of every verb) must not add a second line, and
    "already recorded here" is decided on the match key, so a row stored under another spelling
    of the serial counts as recorded. A re-mint or a re-issued leaf whose ``not_after`` is LATER
    than the stored entry DOES rewrite it, because keeping the shorter lifetime would prune the
    revocation while the credential is still inside its own window — that is C7's defect, not an
    optimization.

    Raises whatever :func:`append` and the read raise. A record this core cannot read is not a
    record it may skip: the read failure propagates and the verb fails, which is REQ-3.

    ``identity`` rides through to :func:`append` unchanged and decides nothing here: it exists for the
    admin mint gate (:func:`unexpired_revocations_for_identity`), which is a different door from admission.
    """
    if record_path(dir_path) is None:
        return False
    existing = revocation_for(dir_path, serial, timeout_ms=timeout_ms)
    if existing is not None:
        stored = existing["not_after"]
        proposed = (
            revoked_at if not_after is None else not_after
        )  # an unknown new expiry never shortens a known stored one
        if not_after is None or _aware_utc(stored, field="not_after") >= _aware_utc(proposed, field="not_after"):
            return False
    append(dir_path, serial, not_after=not_after, revoked_at=revoked_at, plane=plane, identity=identity)
    return True


def record_name_restoration(
    dir_path: str | os.PathLike[str] | None,
    identity: Any,
    entries: Any,
    *,
    restored_by: str | None = None,
    restored_at: Any = None,
) -> list[dict[str, str]]:
    """Release a NAME's hold on the admin mint door, durably and visibly (`iid 846`, ``R-3221``).

    The ruling keeps the refusal and permits exactly one early exit: an operator's deliberate
    re-admission of a revoked name before ``notAfter``, with its own audit trail. This is where that
    trail becomes durable. One line is appended per held entry, carrying that entry's own serial and
    expiry beside ``restored_at`` and ``restored_by``, so:

    * **nothing is deleted** — the revocation line stays in the file, and a reader can still see what
      was revoked, when it was revoked, and who lifted the hold;
    * **admission is untouched** — the revoked serial is still refused on its serial, because the three
      serial-keyed reads skip a release line by name (``RESTORED_AT_FIELD``). A restore re-admits a
      NAME to the mint door; it never resurrects a credential;
    * **one table, never two** (`iid 838` AC4) — the release rides the record the gate already reads, so
      no side file, no registry row and no config value can carry this decision;
    * **it is bounded and re-armable** — any revocation written under the same name AFTER this act is a
      fresh line with no release beside it, so the name is held again by the next revoke.

    Returns the entries written: empty when no record is configured or nothing was held. Raises what
    :func:`append` raises — a record this core cannot read restores nothing, which is REQ-3's shape read
    from the other side.
    """
    if not isinstance(identity, str) or not identity.strip():
        return []
    name = identity.strip()
    stamp = now_utc() if restored_at is None else _aware_utc(restored_at, field="restored_at")
    written: list[dict[str, str]] = []
    for entry in entries or []:
        if not isinstance(entry, dict):
            continue
        serial = entry.get("serial")
        if not serial:
            continue
        line = append(
            dir_path,
            serial,
            not_after=entry.get("not_after"),
            revoked_at=entry.get("revoked_at"),
            plane=entry.get("plane") or "admin",
            identity=name,
            restored_at=stamp,
            restored_by=restored_by,
        )
        if line is not None:
            written.append(line)
    return written


def warn_on_disabled_record(config: Any = None) -> bool:
    """Say it out loud when a record is on disk but nothing is consulting it.

    ``enabled=False`` is the pre-#751 face, and on that face a revoked credential that lives only in
    the record reads as unrevoked. The state is legitimate — a seat reproducing that face asked for
    it — so it is journalled once rather than refused, and the return value is what a cell asserts.

    The path is read from the CONFIG, not from the installed default: ``configure`` clears the
    installed directory when it is told the plane is off (that is how "no record" reaches every
    caller through one value), so a startup call that looked at the installed value could never see
    the file it exists to report. A config that is not a loaded ``ServerConfig`` answers False — the
    same type rule ``settings`` applies, because a mock must not be journalled as a disabled plane.
    """
    section = getattr(config, "revocation_record", None) if config is not None else None
    if section is None or getattr(section, "enabled", True) or not isinstance(getattr(section, "dir", None), str):
        return False
    # Built directly rather than through `record_path`: this function writes one journal line and
    # decides nothing, and a boot must not fail because a configured path is a link. The first
    # consult to REACH that path refuses it, in the availability class, where a verdict rides on it.
    path = Path(section.dir) / RECORD_FILE_NAME
    if not path.is_file():
        return False
    logger.warning(
        "Durable revocation record: %s is on disk while the record is DISABLED, so the doors are not "
        "consulting it and a serial named only there reads as unrevoked. Set "
        "VENYA_REVOCATION_RECORD__ENABLED=yes, or remove the file deliberately (#751).",
        path,
    )
    return True


def now_utc() -> datetime:
    """The record's one clock: offset-aware UTC (root ``AGENTS.md`` §13 — never a naive read)."""
    return datetime.now(UTC)


def record_path(dir_path: str | os.PathLike[str] | None) -> Path | None:
    """The record file for a record directory, or ``None`` when no record is configured.

    ``None`` rather than ``Path()``: an empty string renders as ``"."`` through ``Path``, and a
    caller that tested the string would find it truthy and open the working directory instead of
    the record. Every read and write in this module branches on ``is None`` for that reason.

    A record DIRECTORY that is itself a link is refused here, not resolved: ``O_NOFOLLOW`` guards
    the last component of an ``open``, so every read and write below would happily go through a
    planted link and consult — or write — revocation truth wherever it pointed. This is the one
    place every door, every revoke verb and the relay boot resolves its path, so the check sits
    here rather than at each of them. The check is on the configured directory, the component the
    config owns; ``install-venya-core.sh`` creates it 0700 root:venya and the uninstaller refuses a
    symlinked state path under #755, so the exposure needs a host an operator already misconfigured.
    """
    if dir_path is None or not str(dir_path).strip():
        return None
    if os.path.islink(dir_path):
        raise RevocationReadUnavailable(
            f"durable revocation record directory is a symlink ({dir_path}) — refusing to follow it"
        )
    return Path(dir_path) / RECORD_FILE_NAME


def clear_cache() -> None:
    """Deprecated alias of ``reset`` — kept so a caller written against either name works."""
    reset()


def reset_refusal_latch() -> None:
    """Forget which serials have been journalled, so the next refusal logs again."""
    with _refused_lock:
        _refused.clear()


def _aware_utc(value: Any, *, field: str) -> datetime:
    """One aware-UTC reading of a timestamp, accepting the driver artifact and refusing garbage.

    The product WRITES offset-aware UTC everywhere (root ``AGENTS.md`` §13), but a
    ``DateTime(timezone=True)`` column comes back NAIVE off SQLite, which is what every unit suite
    runs on — so a naive ``datetime`` here is the driver's spelling of a UTC instant, normalized the
    way ``routes/executors.py`` already normalizes ``ExecutorCert.not_after``. That is a read-side
    coercion, not a stored naive value: what leaves this module is always aware, and the envelope on
    disk always carries an offset. A value that is not a timestamp at all raises, so a corrupt entry
    surfaces as the fault it is instead of being pruned against a clock it cannot be compared to.
    """
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.strip())
        except ValueError as exc:
            raise ValueError(f"record {field} is not an ISO-8601 timestamp: {value!r}") from exc
    if not isinstance(value, datetime):
        raise TypeError(f"record {field} is not a datetime: {value!r}")
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=UTC)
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
    identity: str | None = None,
    restored_at: Any = None,
    restored_by: str | None = None,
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
        identity: the admin identity (CN) the revoked credential was minted under, written by the
            admin revoke verb only. Advisory in the same standing as ``plane`` for every verdict THIS
            module answers — the entry is still keyed, matched and pruned on the serial — and read by
            exactly one consumer, the admin mint gate (iid 846, ``R-3199``/``R-3217``), which asks
            whether a NAME holds unexpired revocations. An entry written before this field existed
            carries nothing, which is why that gate's answer for a legacy revocation is a pass.
    """
    path = record_path(dir_path)
    if path is None:
        return None

    serial = canonical_serial(serial)
    # Same rule as ``not_after`` below: a stamp that is not a timestamp (a nullable column, a
    # harness double that answers any attribute) is an UNKNOWN moment, and the safe substitute is
    # now — retention is keyed on ``not_after``, never on this field, so a fresh stamp can only ever
    # keep the entry longer, and the journal says when the revoke was recorded rather than a time
    # nobody observed.
    if revoked_at is not None and not isinstance(revoked_at, (datetime, str)):
        revoked_at = None
    stamp = now_utc() if revoked_at is None else _aware_utc(revoked_at, field="revoked_at")
    # A ``not_after`` that is neither a timestamp nor ISO text is treated as UNKNOWN, not as a
    # write failure: the registry columns are nullable and a harness double answers any attribute
    # name, and the safe direction for an unknown leaf lifetime is the bounded anchor — staying in
    # the record LONGER than necessary rather than skipping the write and forgetting a revocation.
    if not_after is not None and not isinstance(not_after, (datetime, str)):
        not_after = None
    expiry = (
        stamp + timedelta(days=UNKNOWN_NOT_AFTER_DAYS)
        if not_after is None
        else _aware_utc(not_after, field="not_after")
    )
    entry = {"serial": serial, "not_after": expiry.isoformat(), "revoked_at": stamp.isoformat()}
    if plane:
        entry["plane"] = plane
    if identity and isinstance(identity, str) and identity.strip():
        entry["identity"] = identity.strip()
    # A release line rides the same envelope as the revocation it answers — same serial, same expiry —
    # so one table holds both facts and the history is appended to, never rewritten.
    if restored_at is not None:
        entry[RESTORED_AT_FIELD] = _aware_utc(restored_at, field=RESTORED_AT_FIELD).isoformat()
    if restored_by and isinstance(restored_by, str) and restored_by.strip():
        entry[RESTORED_BY_FIELD] = restored_by.strip()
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
    started = _monotonic()
    try:
        fd = os.open(path, _READ_FLAGS)
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise RevocationReadUnavailable(f"durable revocation record unreadable ({exc})") from exc
    try:
        chunks: list[bytes] = []
        while True:
            if _monotonic() - started > timeout_s:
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
    if raw.get("identity"):
        entry["identity"] = str(raw["identity"])
    if raw.get(RESTORED_AT_FIELD):
        entry[RESTORED_AT_FIELD] = str(raw[RESTORED_AT_FIELD])
    if raw.get(RESTORED_BY_FIELD):
        entry[RESTORED_BY_FIELD] = str(raw[RESTORED_BY_FIELD])
    return entry


def _rewrite(path: Path, body: str) -> None:
    """Replace the record with ``body``, through a staging file only this writer owns.

    The staging file comes from ``mkstemp``: same directory, a fresh random name, created with
    ``O_CREAT | O_EXCL`` at mode 0600. One shared name opened ``O_APPEND`` was the defect — two
    prunes at once (a door read and the snapshot publisher, which is shipped) raced on the rename,
    and a dead rewrite's leftovers were appended to rather than replaced, which walked entries the
    record had already dropped back into the live file (#751).

    The name the shared shape used is cleared first: nothing writes it any more, so a file there is
    the corpse of a rewrite that died mid-flight and it is dead data beside the live record. A name
    that will NOT clear (a directory, a mode drift, something else owning the path) is a store fault
    and raises the availability class rather than being written around.

    Every ``OSError`` out of this function is ``RevocationReadUnavailable``, which is the class both
    doors already answer with the shared list-state 503. A rewrite that did not happen is never
    reported as one that did (REQ-3): the caller gets no survivors back.
    """
    dead = path.with_name(path.name + LEGACY_TEMP_SUFFIX)
    tmp: str | None = None
    try:
        try:
            dead.unlink()
        except FileNotFoundError:
            pass
        fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=path.name + ".", suffix=LEGACY_TEMP_SUFFIX)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, body.encode())
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, path)
        tmp = None
    except OSError as exc:
        if tmp is not None:
            try:
                os.unlink(tmp)
            except OSError:
                pass
        raise RevocationReadUnavailable(f"durable revocation record could not be rewritten ({exc})") from exc


def _prune_expired(entries: list[dict[str, Any]], *, now: datetime, path: Path) -> list[dict[str, Any]]:
    """Rewrite the record without its dead entries, and return the survivors.

    The test is EXPIRY and nothing else (REQ-5): no position, no count. The rewrite carries the
    surviving lines through verbatim, so an entry this core read is an entry this core keeps.
    shortcut: a prune racing a concurrent append on the same file can drop that append (the read
    happened before the replace); the second writer is already shipped — the snapshot publisher
    reads through here off the event loop (``revocation_snapshot.py:556``) — so the limit is a
    dropped append a later revoke re-seeds, upgrade to a held lock or a compare-and-swap on the
    file when a dropped append stops being survivable by re-run.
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
    _rewrite(path, body)
    logger.info(
        "Durable revocation record: pruned %d expired entr%s from %s",
        len(entries) - len(survivors),
        "y" if len(entries) - len(survivors) == 1 else "ies",
        path,
    )
    return survivors


def _live_entries(
    dir_path: str | os.PathLike[str] | None,
    *,
    timeout_ms: int | None = None,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Every entry the record refuses right now, expired ones gone from the file as well.

    This is the one read; :func:`revoked_match_keys`, :func:`revoked_serials`,
    :func:`revocation_for` and :func:`unexpired_revocations_for_identity` are four views of it, so no
    path through this module reads the file twice. Prune happens here and only here, and the test is
    EXPIRY alone (REQ-5, C7/N7).
    Raises ``RevocationReadUnavailable`` when the record is present but unreadable or the read
    cannot answer inside ``timeout_ms`` — C8/N8's availability fault, never an all-clear.
    """
    path = record_path(dir_path)
    if path is None:
        return []
    deadline = (timeout_ms or _TIMEOUT_MS) / 1000.0
    stamp = now_utc() if now is None else _aware_utc(now, field="now")
    entries = _parse_all(_read_lines(path, deadline), now=stamp)
    return _prune_expired(entries, now=stamp, path=path)


def _cached_live_entries(
    dir_path: str | os.PathLike[str] | None,
    *,
    timeout_ms: int | None = None,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """:func:`_live_entries`, memoized for ``_CACHE_TTL_SECONDS`` per path.

    The window is one admission burst rather than a policy, and every write through this module
    clears it. A caller that passes its own ``now`` is a cell pinning a clock, so it is never
    served from a cache entry made against a different one.
    """
    global _cache

    path = record_path(dir_path)
    if path is None or now is not None:
        return _live_entries(dir_path, timeout_ms=timeout_ms, now=now)

    key = str(path)
    cached = _cache
    if cached is not None and cached[0] > _monotonic() and cached[1] == key:
        return cached[2]
    entries = _live_entries(dir_path, timeout_ms=timeout_ms, now=now)
    with _cache_lock:
        _cache = (_monotonic() + _CACHE_TTL_SECONDS, key, entries)
    return entries


def revoked_match_keys(
    dir_path: str | os.PathLike[str] | None,
    *,
    timeout_ms: int | None = None,
    now: datetime | None = None,
) -> frozenset[str]:
    """The serials the record refuses right now, as ``serial_match_key`` values — what a door wants."""
    return frozenset(
        serial_match_key(e["serial"])
        for e in _cached_live_entries(dir_path, timeout_ms=timeout_ms, now=now)
        if RESTORED_AT_FIELD not in e
    )


def revoked_serials(
    dir_path: str | os.PathLike[str] | None,
    *,
    timeout_ms: int | None = None,
    now: datetime | None = None,
) -> list[str]:
    """The live entries' serials in the canonical WRITE form, sorted — what a population wants.

    Same spelling the revocation tables store, so a snapshot population gains the record's serials
    without changing the vocabulary its readers already parse. A record that cannot be read raises
    rather than answering an empty population: the publisher keeps its last good snapshot and the
    freshness ceiling does the refusing, which is the shipped shape for a failed revocation read.
    """
    return sorted(
        e["serial"]
        for e in _cached_live_entries(dir_path, timeout_ms=timeout_ms, now=now)
        if RESTORED_AT_FIELD not in e
    )


def revocation_for(
    dir_path: str | os.PathLike[str] | None,
    serial: Any,
    *,
    timeout_ms: int | None = None,
    now: datetime | None = None,
) -> dict[str, str] | None:
    """The live record entry naming ``serial``, or None when the record does not refuse it.

    Returns the entry rather than a bare bool because the relay boot path has to CARRY a
    revocation forward with its own timestamp: inventing a revoke time there would put a false
    fact in the registry. Raises ``RevocationReadUnavailable`` on an unreadable record or a read
    that cannot answer inside ``timeout_ms`` (C8/N8) — a boot or a door that cannot read the
    record never treats that as "not revoked".
    """
    keys = revoked_match_keys(dir_path, timeout_ms=timeout_ms, now=now)
    key = serial_match_key(serial)
    if key not in keys:
        return None
    for entry in _cached_live_entries(dir_path, timeout_ms=timeout_ms, now=now):
        if RESTORED_AT_FIELD in entry:
            continue
        if serial_match_key(entry["serial"]) == key:
            return {k: v for k, v in entry.items() if not k.startswith("_")}
    return None


def unexpired_revocations_for_identity(
    dir_path: str | os.PathLike[str] | None,
    identity: Any,
    *,
    timeout_ms: int | None = None,
    now: datetime | None = None,
) -> list[dict[str, str]]:
    """The live entries naming ``identity`` — the admin mint gate's one question (iid 846).

    ``R-3199`` leaves admission exactly as shipped (the name is on the allow-list AND the serial is not
    revoked) and moves the durability to the MINT door: a credential revoked under a name is refused a
    fresh mint until that entry's own ``notAfter`` passes. This is the only name-shaped read on the
    record, it consults this ONE table — no allow-list read, no registry join, no second store — and it
    answers nothing about whether a credential is admitted.

    An empty answer means the record holds no live entry under this name, which covers two cases the
    caller must not conflate: nothing was ever revoked under it, or the revocation was recorded before
    this field existed (a legacy line carries no name). The second is a bounded fail-open, stated in
    ``docs/revocation-table-operations-runbook.md`` and pinned by a cell in
    ``tests/test_mint_gate_revocation_record_846.py``; admission still refuses that serial on the key it
    does carry.

    No cap, no newest-K, no limit: the same retention rule as the rest of the module (REQ-5) — an entry
    is here until its certificate's ``notAfter`` says otherwise. Raises ``RevocationReadUnavailable``
    when the record is present but unreadable (C8/N8) — a mint door that cannot read the record does not
    mint.
    """
    if not isinstance(identity, str) or not identity.strip():
        return []
    name = identity.strip()
    live = _cached_live_entries(dir_path, timeout_ms=timeout_ms, now=now)
    # A release line names the serial it frees. One released serial lifts the whole hold for that
    # serial, so the answer stays a property of this table alone — no registry join, no second store.
    released = {entry["serial"] for entry in live if RESTORED_AT_FIELD in entry}
    return [
        {k: v for k, v in entry.items() if not k.startswith("_")}
        for entry in live
        if entry.get("identity") == name and RESTORED_AT_FIELD not in entry and entry["serial"] not in released
    ]


def _parse_all(lines: list[str], *, now: datetime) -> list[dict[str, Any]]:
    """Every line of the record, or a raise on the first one this core cannot read."""
    return [_parse_entry(line, now=now) for line in lines if line.strip()]


def is_revoked(
    dir_path: str | os.PathLike[str] | None,
    serial: Any,
    *,
    timeout_ms: int | None = None,
    now: datetime | None = None,
) -> bool:
    """True when the record refuses ``serial``. Any spelling of a stored serial answers the same."""
    return serial_match_key(serial) in revoked_match_keys(dir_path, timeout_ms=timeout_ms, now=now)


def note_admission_refusal(dir_path: str | os.PathLike[str] | None, serial: Any) -> None:
    """Journal one durable-record refusal at a door, ONCE per serial per process.

    Admission is a request path and the record is durable, so an unthrottled line here repeats for
    every attempt made with a credential that stays revoked — the pattern #657 settled for the
    stale-snapshot warning. The serial is the only load-bearing word: it is what an operator
    correlates against the revoke verb, and no certificate content, path or identity rides it.
    """
    # Latched on the match key (so any spelling of one credential logs once) and PRINTED as the
    # canonical serial, because that is the spelling an operator greps for in the revocation table,
    # in the revoke verb's own line, and in venya-cli's output.
    key = serial_match_key(serial)
    with _refused_lock:
        if key in _refused:
            return
        _refused.add(key)
    logger.warning(
        "Admission refused by the durable revocation record: serial %s is revoked, and no database "
        "row was needed to say so (#751).",
        canonical_serial(serial),
    )
