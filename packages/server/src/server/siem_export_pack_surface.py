# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Governance Export Pack — the operator surface's three owned facts: the roster, the row source, the ceiling.

(`O1473`'s anchor, `R-2951`'s "rendering, not a parallel pipeline", leg 1829's cell 2.)

The renderer (`core.siem_export_pack`, leg 1821) and the signing close (`siem_export_sign`, leg 1825) both
shipped without anything that could ask them for their work, and both take an argument nothing in the
product could answer: `anchor_generation` names which CA generation a pack was signed under, which is a
fact about a deployment's history and not about a request — a caller cannot know which generation its
fingerprint IS. This module is where that fact is kept, plus the row source the renderer asks its caller to
supply. **It holds no signing code**: no leaf, no key, no signature, no digest of its own;
`sign_export_pack` stays the product's one signing path (`R-2951` cl.1), and a cell greps this file for that
absence rather than trusting the sentence.

The roster is `<ca_dir>/anchor-roster.json`, `{fingerprint_hex: generation}`, created `0600` inside the
`0700` CA directory and **append-only**: a fingerprint that has a number keeps it, and a rotated or
re-issued CA mints the next one. It lives beside `ca.key` because that is the lifetime it describes — a
reinstall that regenerates the key takes the roster with it, and the fresh CA honestly stamps `1`
(drafter §4, `O1373`). The verifier never reads it: pack verification stays self-contained and
host-state-free as leg 1825 built it, and this is a write-side record only.

The row source is one keyset page per turn of the renderer's walk (`id > cursor ORDER BY id LIMIT
page_rows`) — the same total-order-on-the-primary-key paging `routes/audit.py` uses, with no `COUNT(*)`,
because `R-3040` Q6's total is span-derived from the boundaries the walk itself sees. The ceiling read
beside it (`ledger_ceiling`, `#824`) is that posture with the direction reversed — one row backwards on the
primary key, `ORDER BY id DESC LIMIT 1` — and the number it answers is what the manifest states as
`ledger_ceiling_at_capture`. The revocation read
the build also performs is not this module's business: `CAManager.generate_crl` runs it inside
`revocation_read.bounded_read`, under the `siem/export-pack-mint` label the caller's scope carries.

Datetimes: the column is `DateTime(timezone=True)` and PostgreSQL answers offset-aware, while the same row
read back off SQLite is naive and `siem_stream.utc_iso` refuses naive on principle (root §13). The row
source stamps UTC the way every other ledger read site already does (`utils/time.py:38`,
`middleware/auth.py:1122`), so one artifact shape serves both gate faces.
"""

from __future__ import annotations

import json
import logging
import os
import tempfile
import time
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from core.siem_export_pack import PACK_DIR_MODE, PACK_FILE_MODE, RowFetch

from .ca import CAManager
from .siem_export_sign import capture_export_anchor, sign_export_pack

logger = logging.getLogger("venya.server")

#: The roster's one file, and the sidecar that serializes appends to it. Both are created at
#: `PACK_FILE_MODE` (0600) inside the CA directory's existing 0700; nothing in this module chmods a path.
ANCHOR_ROSTER_NAME = "anchor-roster.json"
ANCHOR_ROSTER_CLAIM_NAME = "anchor-roster.json.claim"

#: How long a build waits for a claim another process holds, and when it stops treating the claim as live.
#: The claim is held across two local file writes, so the wait is milliseconds in the working case; the
#: staleness bound exists so a build killed mid-write cannot wedge every later pack forever — the `#478`
#: lesson about an exclusive temp that outlives its writer, applied to a lock instead.
#: What it guarantees, stated exactly: the sidecar's age is its own `mtime` (the create's stamp, which no
#: code here rewrites) measured against the READING process's wall clock by `_claim_is_stale`, so a live
#: claim is honoured and a claim abandoned by a dead build is retired after this many seconds, after which
#: the pack still lands. Where that stops holding: the two clocks have to be the same clock. If one CA
#: directory were ever shared between hosts whose clocks disagree, a reader far behind would never break a
#: dead claim (the caller gets the bounded refusal, and removing the file is the repair), and a reader far
#: ahead could break a live one and lose an append. The shipped posture is a CA directory on its own host,
#: so one clock stamps and reads and neither case is reachable; a shared-CA deployment shape would need the
#: storage's clock or a lock id carried in the claim, which is a ruling to make, not a number to raise.
ROSTER_CLAIM_POLL_SECONDS = 0.005
ROSTER_CLAIM_ATTEMPTS = 40
ROSTER_CLAIM_STALE_SECONDS = 30.0

#: Where packs land when the request names no destination: a sibling of the CA directory, the same
#: placement `routes/executors.py` gives the dial CRL store (`ca_dir.parent / name`). The directory holding
#: one pack is created by `render_export_pack` at `PACK_DIR_MODE`, so this module states no mode anywhere.
PACK_ROOT_NAME = "export-packs"


def pack_root(ca_dir: str | os.PathLike[str]) -> Path:
    """The parent directory packs are written under. Deriving a path is all this does."""
    return Path(ca_dir).parent / PACK_ROOT_NAME


def ensure_pack_root(root: Path) -> Path:
    """Create the pack root at the shipped directory mode when it is not there yet.

    Why this exists at all: `render_export_pack` makes its own destination with `mkdir(parents=True)` and
    states the mode on the LEAF only, so the root above it would otherwise land at whatever the process
    umask left — under a `umask 000` core that is a world-writable directory holding audit disclosures. The
    mode is stated only on a directory this call created: an incumbent root belongs to the operator, and
    re-pinning a path this build did not make is the `0700`/`0644` change the CA posture forbids.
    """
    if root.is_dir():
        return root
    root.mkdir(parents=True, exist_ok=True)
    os.chmod(root, PACK_DIR_MODE)
    return root


def read_anchor_roster(ca_dir: str | os.PathLike[str]) -> dict[str, int]:
    """The roster as written: `{fingerprint_hex: generation}`; empty when there is no roster yet.

    An absent file is the pre-roster state and answers `{}` (clause 1's self-heal). A file that exists and
    does not parse REFUSES rather than answering empty — reading a damaged roster as no roster is how a
    deployment starts minting generation 1 twice.
    """
    path = Path(ca_dir) / ANCHOR_ROSTER_NAME
    try:
        payload = path.read_bytes()
    except FileNotFoundError:
        return {}
    try:
        raw = json.loads(payload)
    except ValueError as exc:
        raise ValueError(
            f"{path}: the anchor roster does not parse ({exc}) — refusing to renumber generations"
        ) from None
    if not isinstance(raw, dict):
        # A refusal the admin route maps, not a `TypeError` it does not: this file is host state on disk, so
        # a truncated write or a hand edit reaches the pack build without an unusual caller, and the answer
        # has to name the file the operator is going to fix. The parse arm above already states `ValueError`;
        # this arm was the one arm deep of the asymmetry (leg 1877, F-1 source B).
        raise ValueError(  # noqa: TRY004 — pack input validation; ValueError → 409 at the admin route
            f"{path}: the anchor roster is a {type(raw).__name__}, not an object mapping each "
            "anchor fingerprint to its generation — refusing to renumber generations"
        )
    roster: dict[str, int] = {}
    for fingerprint, generation in raw.items():
        if isinstance(generation, bool) or not isinstance(generation, int) or generation < 1:
            raise ValueError(
                f"{path}: anchor {fingerprint!r} carries generation {generation!r}, which is not an "
                "integer >= 1 — a roster row is a published fact and this build does not guess at one"
            )
        roster[str(fingerprint)] = generation
    return roster


def anchor_generation_for(ca: CAManager, fingerprint: str) -> int:
    """The generation this anchor holds, stamping the next free one if it holds none yet.

    The five ruled behaviours, each with a cell in `packages/server/tests/test_siem_export_pack_surface_1402.py`:

    1. no roster at all, or a roster with no row for this fingerprint and no rows beside it → `1`, so a CA
       minted before this code existed is answered with no install step;
    2. fingerprint present → its stored number, and nothing is written: repeated packs agree forever;
    3. fingerprint absent beside other rows → `max(existing) + 1`, appended; retired numbers are never
       renumbered or rewritten, which is what makes an old pack in an auditor's hands keep verifying;
    4. two builds stamping at once → ONE number, decided by an `O_CREAT|O_EXCL` claim on the sidecar: the
       winner writes, the loser re-reads and answers the winner's row instead of minting a second one;
    5. a reinstall that regenerated `ca.key` took the roster with it, so the fresh CA is case 1 again —
       this is the drafter's §4 answer recorded as a consequence of placement, not a new mechanism.
    """
    ca_dir = Path(ca.ca_dir)
    seen = read_anchor_roster(ca_dir)
    if fingerprint in seen:
        return seen[fingerprint]

    claim = ca_dir / ANCHOR_ROSTER_CLAIM_NAME
    for _attempt in range(ROSTER_CLAIM_ATTEMPTS):
        fd = _take_claim(claim)
        if fd is None:
            time.sleep(ROSTER_CLAIM_POLL_SECONDS)
            published = read_anchor_roster(ca_dir)
            if fingerprint in published:
                return published[fingerprint]
            continue
        try:
            # Re-read UNDER the claim: a row added since the read above would be rewritten by an append
            # computed from the stale view, and rewriting a held generation is the defect this file exists
            # not to commit.
            current = read_anchor_roster(ca_dir)
            if fingerprint in current:
                return current[fingerprint]
            generation = max(current.values(), default=0) + 1
            current[fingerprint] = generation
            _publish_roster(ca_dir / ANCHOR_ROSTER_NAME, current)
            return generation
        finally:
            _release_claim(claim, fd)
    raise ValueError(
        f"export pack refused: another pack build has held the anchor roster claim for "
        f"{ROSTER_CLAIM_ATTEMPTS * ROSTER_CLAIM_POLL_SECONDS:.1f}s, so no generation could be stamped and "
        f"no pack was written. Re-send the request; if it repeats, a build died holding {claim} and "
        "removing that one file is the whole repair."
    )


def ledger_row_source(db: Any) -> RowFetch:
    """The caller's answer to the renderer's `fetch(cursor, page_rows)`: one keyset page at a time.

    Bounded by construction — the statement carries the `LIMIT` the walk asked for, the order is the
    primary key alone (the walk is id-ascending, so it needs none of the review route's timestamp
    tie-breaker), and nothing counts the table. A source that ignores the cursor is refused by the walk
    itself (`iter_id_range` raises rather than repeating rows forever), which is why this one can be short.
    """
    from core.iam.models import AuditEvent

    def fetch(after_id: int | None, limit: int) -> list[dict[str, Any]]:
        query = db.query(AuditEvent)
        if after_id is not None:
            query = query.filter(AuditEvent.id > after_id)
        return [
            {
                "id": row.id,
                "event_type": row.event_type,
                "user_id": row.user_id,
                "fields": row.fields,
                "timestamp": _as_aware(row.timestamp),
            }
            for row in query.order_by(AuditEvent.id.asc()).limit(limit).all()
        ]

    return fetch


def ledger_ceiling(db: Any) -> int | None:
    """How far the ledger has gone: the highest `audit_events.id`, one row, backwards on the primary key.

    `#824`'s number. It is read HERE, in `build_export_pack`, on the SAME `db_session` the close mints the
    pack's CRL on and the renderer's walk pages through. The route's own disclosure row still rides the one
    transaction that ends at `routes/admin.py`'s `db.commit()`, while the mint row this build writes is
    committed at the seam (`siem_export_sign.sign_export_pack`, `R-3137` C4) — either way the read happens
    BEFORE either insert, before the renderer writes a byte. The shipped engine declares no isolation level
    (`core/src/core/engine/backend.py:490`), so PostgreSQL answers at its own default READ COMMITTED and
    every statement takes its own snapshot — the claim here is therefore same-transaction and
    ordered-before-this-build-writes, NOT same-snapshot, and two cells hold that line as an ordering and an
    arithmetic fact (`test_the_ceiling_read_rides_the_road_and_precedes_the_disclosure_row`,
    `test_the_stated_ceiling_excludes_the_disclosure_row_the_pack_itself_writes`) rather than a comment: a
    ceiling read at response time would count the `export_pack_built` row this very request writes, and
    every pack would overstate the ledger by one. The same arithmetic holds against the leaf row the seam
    commits — `test_the_ceiling_excludes_the_issuance_row_the_seam_commits` — which is why the walk takes
    the ceiling as its bound and not an open end.

    Stated as `ORDER BY id DESC LIMIT 1`, not `max(id)`: the pack road's booked read census
    (`test_the_surface_and_the_route_add_no_query_of_their_own`, and the engine-level statement watcher
    beside it) refuses any SELECT that carries no bound, and an aggregate carries none.
    """
    from core.iam.models import AuditEvent

    head = db.query(AuditEvent.id).order_by(AuditEvent.id.desc()).limit(1).all()
    return None if not head else int(head[0][0])


def build_export_pack(
    *,
    ca: CAManager,
    db_session: Any,
    out_dir: Path | str,
    selected_classes: tuple[str, ...],
    actor_user_id: str | None,
    first_id: int | None = None,
    last_id: int | None = None,
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Resolve the generation, then hand the shipped close everything it already took. Returns the manifest.

    `environ` rides down to the renderer and the settings read, so the page bound and the capture window
    are both the environment's live values at this decision (`R-3040` cl.4) — nothing here snapshots a
    setting at import.

    `actor_user_id` is required (`R-3137` C4): the mint writes a `security` issuance row, and this is the
    one place the identity can still be handed down un-reconstructed. The route holds it from the door
    (`require_admin`), so it passes `auth_user.get("user_id")` here and this passes it to the close. A
    defaulted actor on this signature would let the seam be reached by a caller that never said who.
    """
    anchor = capture_export_anchor(ca)
    ceiling = ledger_ceiling(db_session)
    # `R-3137` C4: the bound the walk takes is this ceiling, read BEFORE the mint. An empty ledger answers
    # `None` for the ceiling — which is not "no bound" but "no id existed", so the bound is below every id,
    # and the issuance row this close writes stays outside its own pack (`render_bound_id=0`).
    manifest = sign_export_pack(
        ca=ca,
        db_session=db_session,
        fetch=ledger_row_source(db_session),
        out_dir=out_dir,
        anchor_generation=anchor_generation_for(ca, anchor.sha256),
        actor_user_id=actor_user_id,
        selected_classes=selected_classes,
        first_id=first_id,
        last_id=last_id,
        environ=environ,
        ledger_ceiling=ceiling,
        render_bound_id=0 if ceiling is None else ceiling,
    )
    logger.info(
        "export pack built: span %s..%s classes %s total %d generation %d at %s",
        first_id,
        last_id,
        ",".join(selected_classes),
        manifest["total"],
        manifest["anchor_generation"],
        out_dir,
    )
    return manifest


def _as_aware(value: datetime) -> datetime:
    """Ledger instants go to the serializer offset-aware (root §13); see the module docstring."""
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def _take_claim(claim: Path) -> int | None:
    """`O_CREAT|O_EXCL` on the claim sidecar; None when another build holds it, or it was broken as stale."""
    try:
        return os.open(claim, os.O_CREAT | os.O_EXCL | os.O_WRONLY, PACK_FILE_MODE)
    except FileExistsError:
        if not _claim_is_stale(claim):
            return None
        logger.warning(
            "export pack: breaking the anchor-roster claim at %s, older than %.0fs — a build died holding "
            "it. The roster is the authority and that build left it untouched.",
            claim,
            ROSTER_CLAIM_STALE_SECONDS,
        )
        claim.unlink(missing_ok=True)
        return None


def _claim_is_stale(claim: Path) -> bool:
    """The claim's age on THIS process's clock: `time.time()` minus its `mtime`, against the bound above."""
    try:
        return (time.time() - claim.stat().st_mtime) > ROSTER_CLAIM_STALE_SECONDS
    except OSError:
        # Gone between the open and the stat: that is a release, not a stale claim. The next attempt wins.
        return False


def _release_claim(claim: Path, fd: int) -> None:
    try:
        os.close(fd)
    except OSError:
        logger.warning("export pack: the roster claim descriptor at %s would not close", claim, exc_info=True)
    claim.unlink(missing_ok=True)


def _publish_roster(path: Path, roster: Mapping[str, int]) -> None:
    """Write the roster to a temp in its own directory and move it into place at `0600`.

    `mkstemp` creates at 0600 and `os.fchmod` pins it against a permissive umask (the `#499`/`#478`
    create-time idiom this repo uses for everything secret-adjacent), so no observer ever sees a half-written
    roster and no mode is ever wider than the shipped file mode. A torn roster is a roster that renumbers
    somebody's anchor.
    """
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(handle.fileno(), PACK_FILE_MODE)
            handle.write(json.dumps(dict(sorted(roster.items())), indent=1).encode("utf-8"))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        # The temp is ours to clean; the roster at `path` is untouched, which is the point of the dance.
        try:
            os.unlink(tmp_name)
        except FileNotFoundError:
            pass
        raise
