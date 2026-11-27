# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Governance Export Pack — a rendering of the ledger, not a parallel pipeline.

(`R-2951` cl.1/operative 1, `R-3040` Q4=A · Q5=A · Q6, `R-2950`'s span vocabulary, `R-2943` cl.1.)

What this module is, and the two things it deliberately is not:

* **A rendering.** Rows reach it through a caller-supplied fetch over the same audit ledger the review
  route reads, so there is one set of rows in this product and this artifact is a second *view* of it.
  No model, no table, no migration, no writer, and no SQLAlchemy import (`R-2951` cl.1; a cell greps
  this file for the absence rather than trusting the claim).
* **One serializer, two framings, and here a third framing of the SAME object** (`R-3040` Q4=A): each
  ndjson line is the canonical event object `serialize_event_object` returns — the exact bytes that sit
  in the MSG part of a syslog line and in a webhook body for the same row. Nothing here re-serializes a
  row, adds a pack-only field, or selects a class: selection and the field decode happen once, at
  `SiemEmitter.offer` (`R-3040` Q5=A), so a pack, a syslog line and a webhook body cannot disagree about
  what left the building. The manifest states that the selection was emitter-side.
* **NOT a signature.** `export_pack_manifest_bytes` returns the manifest's canonical bytes unsigned and
  says so at the seam. Signing is the follow-on leg and is gated on `O1386` (was-valid-then proof) and on
  the anchor-reachiness choice; no key is minted, read or wrapped here, and no half-crypto is staged.
* **NOT an operator surface.** There is no route, CLI flag or settings section in this file: the surface
  lands as its own leg so the all-six gate runs against a route change deliberately.

Span, not count (`R-3138`, on `R-2950`'s span vocabulary): a pack's `total` is derived from the id
**span** it rendered — `last_id - first_id + 1` — and never from a `COUNT(*)` of a filtered page. The two
numbers differ whenever an id inside the range is not a row, and the span is the half a receiver can act
on, which is the same reason `R-2950` made the id span the durable half of the gap promise and
`counter_scope` the process-lifetime half. The field names are `R-2950`'s (`first_id` / `last_id`); a second
vocabulary is not invented beside them. A cell mutates a fixture so a count and a span disagree and requires
the span.

Settings, never constants (`R-3040` cl.3 rider, `R-3058` cl.1): the walk's page bound is read from the
`VENYA_SIEM_*` block **at every page decision**, so an operator changing it changes what the next page
fetch asks for on a render already in progress. The default is the shipped batch bound, matched rather
than chosen (the `Q3(a)` discipline the webhook arm follows). A malformed value refuses by name; a value
that parsed-but-unreadable falling back silently is the inert-knob class this clause exists to end.

Datetimes are offset-aware UTC throughout and the ISO form is `siem_stream.utc_iso` — reached only
through the serializer, so this module cannot introduce a second timestamp shape (root §13).
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from .siem_stream import (
    APP_NAME,
    DEFAULT_SELECTED_CLASSES,
    EVENT_CLASSES,
    SIEM_ENV_PREFIX,
    SiemEmitter,
    classify_event_type,
    serialize_event_object,
)
from .version import build_identity

#: The pack's one index file. A reader gets this name from the fetch of the pack directory; nothing
#: else in the pack points at it, so a pack without a manifest is an incomplete pack, not a valid one.
MANIFEST_NAME = "manifest.json"

#: The detached signature over `manifest.json`'s canonical bytes. It is exempt from the digest walk
#: by necessity — a file cannot cover its own list — and it is the ONLY exempt name besides the
#: manifest itself, so no other artifact rides the pack unindexed (`verify_export_pack` still refuses
#: an undeclared file anywhere in the tree, at any depth).
MANIFEST_SIGNATURE_NAME = "manifest.sig"

#: Custody modes, stated rather than inherited (`R-2950`'s discipline; F-1823-a). `mkdir(mode=…)` and
#: `open()` both answer to the process umask, so a build that happens to run under `umask 002` would
#: otherwise ship a group-writable pack. The posture matches the shipped audit-spool writes
#: (`packages/executor/src/executor/audit.py`: the spool file at 0600, its directory 0700) and the
#: deployment CA's own `0700`/`0600` pair — a pack carries the anchor and a signature, so it gets the
#: same stated modes whatever the machine it was built on believes.
PACK_DIR_MODE = 0o700
PACK_FILE_MODE = 0o600

#: One ndjson file per class (`R-3040` Q6). The class name is the whole file name: it carries no id,
#: no timestamp and no machine, so a pack directory holds nothing a `R-3020` cl.4 sweep would flag.
CLASS_FILE_SUFFIX = ".ndjson"

#: The page bound's name, in the arm's own one-underscore namespace. It sits OUT of `SIEM_ENV_KEYS`
#: deliberately: that table maps `SiemDeliverySettings`' fields, and `from_env` builds the dataclass
#: from exactly its own keys, so a pack key added there would raise on every delivery-settings read.
#: `VENYA_SIEM__*` (two underscores) is the config section's namespace and is not touched either.
SIEM_EXPORT_PACK_ENV_KEYS: dict[str, str] = {"page_rows": SIEM_ENV_PREFIX + "EXPORT_PAGE_ROWS"}


@dataclass(frozen=True)
class SiemExportPackSettings:
    """The walk's one bound, as a documented default an operator can change.

    `page_rows` bounds how many rows one fetch answers, which bounds the render's memory and the size
    of the emitter buffer that a page is drained into. Its default is **matched to the shipped batch
    bound** — `AuditForwarderConfig.max_batch_lines` in
    `packages/executor/src/executor/config.py`, itself a `Field` default and not a constant — because an
    inherited number is auditable against its source and a chosen one is folklore. A cell asserts the
    two still agree, in the same way the webhook arm's suite pins the base and the cap it inherits.
    """

    page_rows: int = 500

    def __post_init__(self) -> None:
        key = SIEM_EXPORT_PACK_ENV_KEYS["page_rows"]
        if self.page_rows < 1:
            raise ValueError(f"{key} must be >= 1, got {self.page_rows!r} — a zero-page walk never terminates")

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> SiemExportPackSettings:
        """Read the block from a LIVE mapping (default: this process's environment).

        Present-and-unparseable RAISES with the key named rather than falling back to a default an
        operator would read as their own setting (`R-3040` cl.3).
        """
        env = os.environ if environ is None else environ
        raw: dict[str, Any] = {}
        for field_name, env_key in SIEM_EXPORT_PACK_ENV_KEYS.items():
            value = env.get(env_key)
            if value is None or not value.strip():
                continue
            try:
                raw[field_name] = int(value)
            except ValueError:
                raise ValueError(
                    f"{env_key}={value!r} is not an integer — refusing to fall back to a default the "
                    "operator would read as their own setting"
                ) from None
        return cls(**raw)


#: A row source: hand it the id the walk has reached (None = from the beginning) and the bound, and it
#: answers the next rows, id-ascending, as ledger-shaped mappings — the same five keys
#: `SiemEmitter.offer` documents (id, event_type, user_id, fields, timestamp). The audit review route's
#: own query is the shipped caller's answer; this module asks for rows and never builds a query.
RowFetch = Callable[[int | None, int], Sequence[Mapping[str, Any]]]


@dataclass(frozen=True)
class ExportArtifacts:
    """What a signing step hands the renderer to carry inside the pack (`O1473`, drafter §1–§2).

    `files` is the pack material — the anchor copy, the captured CRL, the leaf — keyed by the relative
    name it is written under (`anchor/ca.crt`, `certs/crl-at-T.der`). Every one of them joins the
    existing per-file digest walk, so a signature over the manifest covers them exactly as it covers a
    class file, and `verify_export_pack` refuses any of them missing, altered, or present but undeclared.

    `manifest` is the set of extra manifest fields (`anchor_cert_sha256`, `anchor_generation`, the
    capture instant, and so on). It cannot overwrite a ruled key and cannot collide with a file name:
    the four keys `R-3040` Q6 owns stay the renderer's, and a signing step adds beside them.

    This is the whole hook. The renderer still does no crypto and reads no key: it writes bytes it was
    given and states their digests.
    """

    files: Mapping[str, bytes]
    manifest: Mapping[str, Any]


def class_file_name(event_class: str) -> str:
    return f"{event_class}{CLASS_FILE_SUFFIX}"


def _class_names(name: str, value: Any) -> list[str]:
    """Read a disclosed class list as the sorted names it means, or refuse it as a `ValueError`.

    The disclosure guard below compares two class lists with `sorted()`, and `sorted()` is the wrong tool
    for a value that is not a sequence of names: on `None`, an `int` or a `float` it raises `TypeError`,
    which the admin route does not map, so an operator reads a 500 where the product intends a 409 in its
    own words; on a `set` it sorts and then fails later, when the manifest is serialized; and on a bare
    string it returns the string's characters, which is what a refusal message would then print.

    Refusing here keeps one exception class on the whole road. The message names the key and quotes the
    value as it arrived, so the reader sees `5` rather than a character census of a class name.
    """
    if not isinstance(value, (list, tuple)) or not all(isinstance(entry, str) for entry in value):
        raise ValueError(
            f"export pack: {name}={value!r} is not a list of class names — the pack is refused rather than "
            f"compared, because a disclosure has to name classes for its files to be checked against"
        )
    return sorted(value)


def span_total(first_id: int | None, last_id: int | None) -> int:
    """How many ids the span covers — `R-3040` Q6's total, and `R-2950`'s ordered-boundary rule.

    An empty span is declared, not invented: no boundary means zero, and a boundary that runs backwards
    is refused rather than silently widened. Nothing here counts rows.
    """
    if first_id is None or last_id is None:
        return 0
    if last_id < first_id:
        raise ValueError(f"span boundary is ordered: last_id {last_id} precedes first_id {first_id}")
    return last_id - first_id + 1


def iter_id_range(
    fetch: RowFetch,
    *,
    first_id: int | None = None,
    last_id: int | None = None,
    environ: Mapping[str, str] | None = None,
) -> Iterator[Mapping[str, Any]]:
    """Walk the ledger by id, one page at a time, newest id last.

    The page bound is read **per page** (`R-3040` cl.3), so changing the key between two pages changes
    the size of the second fetch — that is the property a cell observes rather than asserts.

    `fetch` is held to its contract: strictly ascending ids, and every id past the cursor it was given.
    A source that ignores the cursor would otherwise spin here forever, so it raises instead.
    """
    cursor = None if first_id is None else first_id - 1
    while True:
        page_rows = SiemExportPackSettings.from_env(environ).page_rows
        page = list(fetch(cursor, page_rows))
        if not page:
            return
        for row in page:
            rid = int(row["id"])
            if cursor is not None and rid <= cursor:
                raise ValueError(
                    f"row source returned id {rid} at or behind the cursor {cursor} — the walk needs "
                    "strictly ascending ids past the cursor, or it repeats rows forever"
                )
            cursor = rid
            if last_id is not None and rid > last_id:
                return
            yield row
        if len(page) < page_rows:
            return


def render_export_pack(
    *,
    fetch: RowFetch,
    out_dir: Path | str,
    selected_classes: tuple[str, ...] = DEFAULT_SELECTED_CLASSES,
    first_id: int | None = None,
    last_id: int | None = None,
    environ: Mapping[str, str] | None = None,
    artifacts: ExportArtifacts | None = None,
) -> dict[str, Any]:
    """Write the pack — one ndjson file per selected class, plus `manifest.json` — and return the manifest.

    `out_dir` is created if it is not there. Files are opened once and hashed as they are written, so
    the manifest describes the bytes that landed rather than a recomputation of what was intended.

    A class the operator did not select gets **no file**, which is the emitter's own zero-bytes rule
    (`R-2943` cl.1) and not an empty file: an empty file for an unselected class would tell a receiver
    "there was nothing of that kind" when the truth is "you did not ask for it". A selected class with no
    rows in the range gets an empty file and a declared empty span.
    """
    unknown = [c for c in selected_classes if c not in EVENT_CLASSES]
    if unknown:
        raise ValueError(
            f"selected class(es) {unknown} are not in EVENT_CLASSES {list(EVENT_CLASSES)} — the class "
            "enumeration's home is docs/siem-audit-stream-schema.md §5, and a pack cannot render a class "
            "the schema does not name"
        )
    if not selected_classes:
        raise ValueError("a pack with no selected class is not a pack: pass at least one class to render")

    dest = Path(out_dir)
    dest.mkdir(parents=True, exist_ok=True)
    # The mode is stated after the mkdir because `mkdir(mode=…)` is masked by the process umask, and a
    # umask the build never chose is not a security decision (F-1823-a).
    os.chmod(dest, PACK_DIR_MODE)
    artifact_files = _checked_artifacts(artifacts, selected_classes)

    # The emitter is the ONLY place a row is selected, decoded and serialized (R-3040 Q5=A). Its
    # constructor wants the syslog framing host, which frames a string a pack never writes; APP_NAME is
    # that discarded string's host field, and a cell pins that it appears in no pack byte.
    #
    # `page_bound` is read ONCE, on purpose: it is the emitter's buffer allocation, and the drain
    # threshold below has to equal it or the drop-oldest rule could fire mid-render. The bound the
    # OPERATOR moves is the fetch page, which `iter_id_range` re-reads at every page (`R-3040` cl.3);
    # the `dropped_total` guard at the end is what proves the two never got out of step.
    page_bound = SiemExportPackSettings.from_env(environ).page_rows
    emitter = SiemEmitter(
        selected_classes=selected_classes,
        max_buffer_size=page_bound,
        source_host=APP_NAME,
    )

    files: dict[str, dict[str, Any]] = {
        c: {
            "class": c,
            "name": class_file_name(c),
            "sha256": hashlib.sha256(),
            "first_id": None,
            "last_id": None,
            "row_count": 0,
        }
        for c in selected_classes
    }
    handles = {c: (dest / class_file_name(c)).open("w", encoding="utf-8") for c in selected_classes}
    for handle in handles.values():
        os.chmod(handle.name, PACK_FILE_MODE)
    try:
        for row in iter_id_range(fetch, first_id=first_id, last_id=last_id, environ=environ):
            if emitter.offer(dict(row)) is None:
                continue  # the emitter's selection spoke: zero bytes, this row is not in the pack
            buffered = emitter.take_pending()
            if len(buffered) >= page_bound:
                _drain(buffered, handles, files)
                emitter.confirm_clear(buffered)
        remaining = emitter.take_pending()
        _drain(remaining, handles, files)
        emitter.confirm_clear(remaining)
    finally:
        for handle in handles.values():
            handle.close()

    # A pack is a complete rendering or it is a refusal: the drop-oldest buffer the stream uses must
    # never have dropped here, because a silently short file is the blindness R-2950 exists to end.
    if emitter.dropped_total:
        raise RuntimeError(f"export pack render dropped {emitter.dropped_total} buffered row(s); refusing to ship")

    per_class = [
        {
            "class": entry["class"],
            "name": entry["name"],
            "sha256": entry["sha256"].hexdigest(),
            "first_id": entry["first_id"],
            "last_id": entry["last_id"],
            "row_count": entry["row_count"],
        }
        for entry in files.values()
    ] + [
        # A carried artifact has no ledger span: it is not a rendering of rows, it is pack material, and
        # it is declared here so the digest walk — and so the signature over the manifest — cover it.
        {
            "class": None,
            "name": name,
            "sha256": hashlib.sha256(data).hexdigest(),
            "first_id": None,
            "last_id": None,
        }
        for name, data in artifact_files.items()
    ]
    # The pack-wide span is the span of the ids rendered, taken across every class file: the walk is
    # id-ascending, so the earliest first_id and the latest last_id bound it.
    bounds = [b for entry in files.values() for b in (entry["first_id"], entry["last_id"]) if b is not None]
    manifest = {
        "build_identity": build_identity(),
        "class_selection": "emitter-side",
        "total": span_total(min(bounds) if bounds else None, max(bounds) if bounds else None),
        # `R-3138`: a second number, beside `total` and never in place of it. `total` is the id SPAN
        # (`span_total` counts ids, not rows — its own docstring says so); `row_count` is how many ledger
        # rows were actually rendered, summed from the per-class entries above. Carried artifacts are
        # excluded by construction here: they enter `per_class`, not `files`, and hold no row_count.
        # Both numbers are stated because both are true, and after a row type joins the ledger the gap
        # between them is the fact a reader needs — see docs/siem-audit-stream-schema.md §5.
        "row_count": sum(entry["row_count"] for entry in files.values()),
        "files": per_class,
    }
    # A disclosure that contradicts the classes just rendered is a manifest claim about files that are
    # not in the pack, so the merge loop refuse-checks it (leg 1870, F-2). The derivation is the one the
    # signing step already runs: selected is what the caller asked for, omitted is every class not asked
    # for. Compared as a sorted list, so the check is about membership and not about how a caller
    # happened to order or box the tuple.
    contradiction = {
        "selected_classes": list(selected_classes),
        "omitted_classes": [c for c in EVENT_CLASSES if c not in selected_classes],
    }
    for name, value in (artifacts.manifest if artifacts else {}).items():
        if name in manifest:
            raise ValueError(
                f"export pack: a signing step tried to overwrite the ruled manifest key {name!r} — the "
                "four keys R-3040 Q6 owns stay the renderer's answer, and extra fields ride beside them"
            )
        if name in contradiction:
            disclosed = _class_names(name, value)
            if disclosed != _class_names(name, contradiction[name]):
                raise ValueError(
                    f"export pack: a signing step disclosed {name}={disclosed!r} but this render wrote "
                    f"{contradiction[name]!r} — a pack cannot sign a class list that disagrees with its files"
                )
        manifest[name] = value
    for name, data in artifact_files.items():
        _pack_file(dest, name, data)
    _pack_file(dest, MANIFEST_NAME, export_pack_manifest_bytes(manifest))
    return manifest


def _checked_artifacts(
    artifacts: ExportArtifacts | None,
    selected_classes: tuple[str, ...],
) -> dict[str, bytes]:
    """Accept only pack material that can be named, written and verified — refuse the rest by name.

    The four refusals are the ways a signing step could otherwise write outside the pack or hide a
    file from the digest walk: an absolute or traversing name, a name that shadows the index or a class
    file, a duplicate name after normalisation, and an empty name.
    """
    if artifacts is None:
        return {}
    reserved = {class_file_name(c) for c in selected_classes} | {MANIFEST_NAME, MANIFEST_SIGNATURE_NAME}
    checked: dict[str, bytes] = {}
    for name, data in artifacts.files.items():
        rel = PurePosixPath(name)
        if not name or rel.is_absolute() or ".." in rel.parts or "." in rel.parts:
            raise ValueError(f"export pack artifact {name!r} is not a relative path inside the pack")
        normalised = rel.as_posix()
        if normalised in reserved:
            raise ValueError(f"export pack artifact {name!r} would shadow a ruled pack name")
        if normalised in checked:
            raise ValueError(f"export pack artifact {name!r} is named twice")
        if not isinstance(data, bytes):
            raise TypeError(f"export pack artifact {name!r} must be bytes, got {type(data).__name__}")
        checked[normalised] = data
    return checked


def _pack_file(dest: Path, name: str, data: bytes) -> Path:
    """Write one pack file at the stated mode, never inheriting an incumbent inode (`#381` idiom)."""
    path = dest / name
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, PACK_DIR_MODE)
    path.unlink(missing_ok=True)
    path.write_bytes(data)
    os.chmod(path, PACK_FILE_MODE)
    return path


def _drain(
    rows: Sequence[Any],
    handles: Mapping[str, Any],
    files: dict[str, dict[str, Any]],
) -> None:
    """Write buffered rows to their class files and extend each file's span.

    The class a row belongs to is read off the row's own `event_type` with the emitter's own classifier:
    the emitter already refused every unselected class, so this is file placement — framing — and not a
    second decision about what ships.
    """
    for siem_row in rows:
        payload = json.loads(siem_row.event_object)
        event_class = classify_event_type(str(payload["event_type"]))
        if event_class is None or event_class not in files:
            # Unreachable by construction: the emitter serialized this object, so its class is selected
            # and in `files`. It is written out because "unreachable" is a claim, and a KeyError here
            # would be a pack half-written with no explanation.
            raise RuntimeError(f"export pack: the emitter shipped class {event_class!r}, which was not asked for")
        line = f"{siem_row.event_object}\n"
        handles[event_class].write(line)
        files[event_class]["sha256"].update(line.encode("utf-8"))
        files[event_class]["row_count"] += 1
        if files[event_class]["first_id"] is None:
            files[event_class]["first_id"] = siem_row.event_id
        files[event_class]["last_id"] = siem_row.event_id


def export_pack_manifest_bytes(manifest: Mapping[str, Any]) -> bytes:
    """The manifest's canonical bytes — and the signature seam, named rather than left as a gap.

    Sorted keys and the serializer's compact separators, so the bytes are reproducible from the content
    and a verifier is not at the mercy of dict order. This is the exact object a signature would cover.

    # shortcut: manifest ships unsigned; signing rides the follow-on leg gated on O1386 + anchor choice

    Nothing here mints, reads, wraps or hashes-with-a-key. A detached signature needs `O1386`'s
    was-valid-then proof and the anchor-reachiness ruling, and until both are answered a signature over
    these bytes would be a crypto shape invented by a lane.
    """
    return (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def write_pack_signature(pack_dir: Path | str, signature: bytes) -> Path:
    """Write the detached signature over the manifest's canonical bytes, at the pack's own mode.

    This is the signing step's only file-write hook into the renderer, and it exists so the custody
    modes stay in one place: a signature written by hand at the caller's mercy would inherit whatever
    umask the build ran under (F-1823-a). The name is reserved in `_checked_artifacts`, so a signature
    can never arrive disguised as an artifact and be skipped by the digest walk it is meant to cover.
    """
    return _pack_file(Path(pack_dir), MANIFEST_SIGNATURE_NAME, signature)


def read_manifest(pack_dir: Path | str) -> dict[str, Any]:
    """The pack's own index, as written. Raises if the pack has none — an absent manifest is a refusal."""
    path = Path(pack_dir) / MANIFEST_NAME
    if not path.is_file():
        raise FileNotFoundError(f"{pack_dir}: no {MANIFEST_NAME} — an unpackaged directory is not a pack")
    return json.loads(path.read_text(encoding="utf-8"))


def verify_export_pack(pack_dir: Path | str) -> list[str]:
    """Every way this directory fails its own manifest, as a list; empty means it matches.

    Three refusals, each with the failure it exists to make impossible:

    * a **tampered body** — the file's sha256 no longer matches what the manifest declared;
    * a **missing file** — the manifest names a file the pack does not hold;
    * an **undeclared file** — the pack holds bytes the manifest never named, which is how a payload
      rides out inside a directory someone else indexed.

    It re-reads what is on disk rather than trusting an in-memory manifest, because the check a receiver
    can run is the one that reads the artifact they were handed.
    """
    root = Path(pack_dir)
    problems: list[str] = []
    manifest = read_manifest(root)
    declared = {entry["name"]: entry for entry in manifest["files"]}
    for name, entry in declared.items():
        path = root / name
        if not path.is_file():
            problems.append(f"{name}: the manifest names it and the pack does not hold it")
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if digest != entry["sha256"]:
            problems.append(f"{name}: sha256 {digest} does not match the manifest's {entry['sha256']}")
    present = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()} - {
        MANIFEST_NAME,
        MANIFEST_SIGNATURE_NAME,
    }
    for name in sorted(present - set(declared)):
        problems.append(f"{name}: present in the pack and named by no manifest entry")
    return problems


def pack_event_object(row: Mapping[str, Any]) -> str:
    """The one object a pack line carries, for a caller that needs to compare against it.

    This is `serialize_event_object` with the row's own five keys and nothing added — it exists so a
    test or a reader can name the byte-identity claim without reaching past the emitter, and it is the
    only place outside `siem_stream.py` that calls the serializer directly.
    """
    wire_fields = row.get("fields")
    if isinstance(wire_fields, str):
        wire_fields = json.loads(wire_fields) if wire_fields else None
    return serialize_event_object(
        event_id=row["id"],
        event_type=row["event_type"],
        user_id=row.get("user_id"),
        fields=wire_fields,
        timestamp=row["timestamp"],
    )
