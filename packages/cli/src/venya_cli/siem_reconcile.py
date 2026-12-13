# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""`venya siem reconcile` — the SIEM delivery question, answered off-band (iid 882, `R-3240` A3).

Leg 2242 measured the wire: the sender holds no socket-side observable that separates a collector
which stored a batch from one which dropped it, because the peer kernel acknowledges the bytes into its
receive queue whether or not its application reads them and RFC 5425 defines nothing above that. The
question survives, so it moves to where both sides are actually visible: the core's own ledger on one
hand, the collector's own report on the other, and this command between them. It reads two files and
prints a diff. No listener, no credential, no setting key, no schedule.

**The one question it answers**: which `(id, timestamp)` pairs does the claim side carry that the
census side does not report holding.

**The ceiling on a clean answer**, stated here because the surface has to say it: *no claimed pair is
absent from what the collector reports holding* — never *all rows delivered*. A census is whatever the
operator's collector chose to report, and a collector that lost rows and says so looks exactly like one
that lost rows and says nothing.

**Three states, not two.** `reconciled`, `mismatch` (with the pairs named), and `inconclusive` — the
last is what an unreadable input, an unusable line, a declared count that disagrees with the bytes, or
an empty side produces. An incomplete census can therefore never read as a clean one, which is the
failure mode this family keeps running into. Each state carries its own exit code (0 / 1 / 2) so a
script can tell "there is a gap" from "it could not answer".

The pair is the shipped deduplication rule (`core.siem_stream.DEDUP_KEY`, schema §4, iid 881): both
names, never either alone. `R-3223` AC2 rules that pair as *an audit id plus a per-incarnation
discriminator*, with the mechanism left to the builder, and the mechanism that shipped is the row's own
write instant (leg 2171, landed in merge 549) — no restore epoch, generation marker or core instance id
exists in the payload today — measured, and the command is on the note below. A restored core
can hand a new event an id this stream already carried, and a genuine repeat keeps the pair byte-identical
— so the pair separates the reuse while still collapsing the duplicate. Nothing here invents a second key
rule: a collector that re-wrote the instant so it no longer matches byte-for-byte is *named as such*
(`id-held-at-another-instant`) rather than silently matched, because that is how a restored bed would
otherwise manufacture a gap nobody lost.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

#: The pair a receiver keys on: **both names, never either alone**. This is the shipped comparison, not
#: a second rule — `core.siem_stream.DEDUP_KEY` at `siem_stream.py:624`, pinned by
#: `packages/core/tests/test_siem_event_pair_881.py`, which is the implementation of `R-3223` AC2 ("an
#: audit id plus a per-incarnation discriminator, dedup keyed on the pair, mechanism the builder's
#: call"). AC2's mechanism choice was taken at leg 2171 and landed in merge 549: the discriminator is
#: the row's own **write instant**, chosen over a restore epoch / generation marker / core instance id
#: because those are per-incarnation and go blind on a reload into the same database, while the instant
#: is per event and every row already carries it. Nothing in `packages/*/src` defines such a marker
#: today, and the census is a **definition** search, not a name search. This note names all six, so the
#: bare form `git grep -l <name> <face> -- packages | grep /src/` answers 1 for each of `restore_epoch`,
#: `generation_marker`, `instance_id`, `incarnation_id`, `boot_id`, `db_epoch` and the one file it finds
#: is this paragraph — a sentence about a word cannot measure the absence of that word, so that shape is
#: no longer quoted as evidence here. What was run instead anchors each name to an assignment,
#: annotation or call, which is a check that can fail someday:
#:
#:     NAMES='restore_epoch|generation_marker|instance_id|incarnation_id|boot_id|db_epoch'
#:     git grep -nE "($NAMES)\s*[:=(]" <face> -- packages | grep /src/
#:
#: 0 lines at `b467ea43`, at `12e63f00`, at `3bc61e40` and at `433fa211`, and 0 again with this paragraph in
#: the tree: the six names appear here as words, never as definitions. The paired negative, run in a throwaway
#: worktree and then removed: add one assignment of `boot_id` to a tracked file under `src/` and the same
#: command answers 1, while a comment naming `db_epoch` in prose adds nothing — the shape separates a marker
#: from a mention of one. Track the plant, though: `git grep` reads tracked content, so a brand-new untracked
#: file holding that assignment answers 0 and reads as a guard that never was. `git add -N` the file, commit it
#: in the throwaway worktree, or pass `--untracked`, and the same plant answers 1. Positive controls on the
#: same shape: 2 lines for `DEDUP_KEY`, 47 for `timestamp`.
#:
#: One neighbour to keep apart, since this command's own claim input carries the word:
#: `anchor_generation` in `packages/server/src/server/siem_export_pack_surface.py` — stamped by
#: `anchor_generation_for`, kept in the roster as `{fingerprint_hex: generation}`, printed when a pack is
#: built — is a CA key **generation per rotation, on the pack**. It is not a per-incarnation marker on
#: the row: a restored core keeps its CA, so an event it hands out anew is signed under the same
#: generation, and nothing in the pack says which boot wrote the row.
#:
#: `R-3223` AC2 rules two things, and this paragraph reaches only the first. The dedup **pair** this command
#: compares stays `(id, timestamp)`; AC2's other half — a per-incarnation discriminator *in the payload*, its
#: mechanism the builder's call — was settled at leg 2171, where the write instant was chosen, and it lives
#: where a row is written rather than in a read-side note. A pack-level CA generation answers neither half,
#: which is why the two are kept apart here.
#:
#: The bare word, by contrast, is everywhere, and a count of it is a weak instrument. Run it with this file
#: excluded:
#:
#:     grep -ri generation packages/*/src --include='*.py' | grep -v siem_reconcile | wc -l
#:
#: 82 lines at `433fa211`, 22 of them in that pack-surface file. The exclusion is deliberate: a count that
#: includes the sentence printing it moves whenever that sentence is edited — the same scan read 85 at
#: `3bc61e40` and 91 at `433fa211` for no reason but prose — so the figure above is one that survives an edit
#: of this note. The census names a definition predicate for the same reason.
#:
#: The CLI does not depend on the core package, so the names are re-declared here and held to the
#: shipped ones by `test_the_pair_rule_is_the_shipped_one_not_a_second_rule`.
DEDUP_KEY = ("id", "timestamp")

#: The claim source the product already writes — a Governance Export Pack directory
#: (`core.siem_export_pack.MANIFEST_NAME`, `CLASS_FILE_SUFFIX`). Named here, and the agreement is
#: pinned by a cell in `packages/cli/tests/test_siem_reconcile_cli_882.py`.
MANIFEST_NAME = "manifest.json"
ROWS_SUFFIX = ".ndjson"

RECONCILED = "reconciled"
MISMATCH = "mismatch"
INCONCLUSIVE = "inconclusive"

#: One exit code per state: a gap and a non-answer are different facts, and an operator's script
#: should not have to parse prose to tell them apart.
RC_BY_STATE = {RECONCILED: 0, MISMATCH: 1, INCONCLUSIVE: 2}

CEILING_SENTENCE = (
    "What this does NOT prove: a clean reconciliation means no claimed (id, timestamp) pair is absent "
    "from what the collector reports holding. It is not a delivery proof, and it is not a promise that "
    "every row arrived: the census is what the collector said about itself, and a collector that lost "
    "rows and reports them looks the same as one that lost rows and reports nothing."
)


@dataclass
class Side:
    """One input, read as the pair list it is, with everything unusable named rather than dropped."""

    label: str
    path: str
    files: list[str] = field(default_factory=list)
    rows: int = 0
    pairs: dict[tuple[int, str], int] = field(default_factory=dict)
    unusable: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def duplicates(self) -> int:
        """Rows that collapsed onto a pair already seen — at-least-once doing its job."""
        return sum(n - 1 for n in self.pairs.values() if n > 1)

    @property
    def ids(self) -> list[int]:
        return sorted({pid for pid, _ in self.pairs})

    def span(self) -> str:
        ids = self.ids
        return f"ids {ids[0]}..{ids[-1]}" if ids else "no ids"


def _pair(raw: Any, stamp: Any) -> tuple[int, str] | None:
    """The pair as the ledger wrote it, or ``None`` when this line cannot be paired at all.

    The id is the ledger primary key: an integer, and accepted as an all-digit **canonical** string
    too, because several collector stacks stringify numbers on export. The string is gated on that
    documented shape before it is coerced — ASCII digits and nothing else, and no leading zero, since
    `"007"` and `"7"` are the same id printed two ways and a coercion that reads one as a match on the
    other is the coercion this helper exists to refuse. `str.isdigit()` alone is not the gate: it is
    True for fullwidth and non-ASCII digits, and `int()` reads `"1_0"`, `" 7 "`, `"+7"`, `"７"` and
    `"7\n"` as numbers. A shape outside the contract is an unusable line — it names itself and lands on
    `inconclusive`, never on a manufactured pair. The instant is compared as the string the
    serializer emitted (`utc_iso` is a pure function of the stored value) and is NOT re-parsed — a
    collector that turned it into an epoch or dropped the offset yields an unusable line, which lands
    on `inconclusive` rather than quietly missing a pair.
    """
    if isinstance(raw, bool) or not isinstance(raw, int | str):
        return None
    if isinstance(raw, str):
        if not (raw.isascii() and raw.isdigit()):
            return None
        event_id = int(raw)
        if str(event_id) != raw:  # a zero-padded id is not the id it prints as; refuse rather than collide
            return None
    else:
        event_id = raw
    if not isinstance(stamp, str) or not stamp.strip():
        return None
    return event_id, stamp


def _read_text(path: Path, side: Side) -> str | None:
    """Read a whole input, and turn every way it can fail into a named problem rather than a traceback.

    `UnicodeDecodeError` is a `ValueError`, not an `OSError`, so a binary or mis-encoded export — a
    signature carried in the pack, a census written by a Windows tool in UTF-16 — would otherwise escape
    as a crash. An operator's unreadable census answers `inconclusive`, the same as any other input that
    cannot be trusted.
    """
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        why = "not valid UTF-8 text" if isinstance(exc, UnicodeDecodeError) else (exc.strerror or type(exc).__name__)
        side.problems.append(f"{path}: unreadable ({why})")
        return None


def read_side(label: str, path: str) -> Side:
    """Read one side. A directory is read as an export pack (every `*.ndjson` in it, manifest checked)."""
    side = Side(label=label, path=path)
    root = Path(path)
    manifest_texts: dict[str, str | None] = {}
    if root.is_dir():
        try:
            files = sorted(f for f in root.glob(f"*{ROWS_SUFFIX}") if f.is_file())
        except OSError as exc:
            side.problems.append(f"{path}: directory unreadable ({exc.strerror or type(exc).__name__})")
            return side
        if not files:
            side.problems.append(f"{path} is a directory with no {ROWS_SUFFIX} rows file in it")
            return side
        side.files = [str(f) for f in files]
        # #922 #11: the manifest check already reads every declared rows file to
        # count its lines; hand its texts back so the parse loop below reuses the
        # read instead of doing it a second time.
        manifest_texts = _check_manifest(side, root)
    elif root.is_file():
        side.files = [path]
    else:
        side.problems.append(f"{path}: no such file or directory")
        return side
    for name in side.files:
        # A file the manifest already read is reused; anything else is read once, here.
        text = manifest_texts[name] if name in manifest_texts else _read_text(Path(name), side)
        if text is None:
            continue
        for lineno, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            side.rows += 1
            try:
                obj = json.loads(line)
            except ValueError:
                side.unusable.append(f"{Path(name).name}:{lineno}: not a JSON value")
                continue
            if not isinstance(obj, dict):
                side.unusable.append(f"{Path(name).name}:{lineno}: not a JSON object")
                continue
            missing = [k for k in DEDUP_KEY if k not in obj]
            if missing:
                side.unusable.append(
                    f"{Path(name).name}:{lineno}: no {' and '.join(missing)} field — the pair is the key (schema §4)"
                )
                continue
            pair = _pair(obj[DEDUP_KEY[0]], obj[DEDUP_KEY[1]])
            if pair is None:
                side.unusable.append(
                    f"{Path(name).name}:{lineno}: {DEDUP_KEY} present but not pairable "
                    f"(id {obj[DEDUP_KEY[0]]!r}, timestamp {obj[DEDUP_KEY[1]]!r})"
                )
                continue
            side.pairs[pair] = side.pairs.get(pair, 0) + 1
    return side


def _check_manifest(side: Side, root: Path) -> dict[str, str | None]:
    """Where a pack manifest is present, its declared row counts must agree with the bytes on disk.

    Returns the text of every declared file it read, keyed by path (``None`` for a
    file it could not read), so ``read_side`` reuses the read instead of performing
    it twice (#922 #11): before, every declared file was read once to count its
    lines and again to parse them — 2x the I/O and 2x the peak string memory of
    the whole pack. Early returns answer ``{}``: no manifest, no files list, or an
    unreadable manifest means nothing was read here, and the parse loop reads
    everything once.
    """
    manifest = root / MANIFEST_NAME
    if not manifest.is_file():
        side.notes.append("no manifest.json beside the rows: declared spans are not cross-checked")
        return {}
    per_file_rows: dict[str, int] = {}
    read_texts: dict[str, str | None] = {}
    try:
        doc = json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        side.problems.append(f"{manifest}: unreadable manifest ({type(exc).__name__})")
        return {}
    classes = doc.get("files") if isinstance(doc, dict) else None
    if not isinstance(classes, list):
        side.notes.append("manifest carries no `files` list: declared row counts are not cross-checked")
        return {}
    for entry in classes:
        if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
            continue
        declared = entry.get("row_count")
        located = root / entry["name"]
        if not located.is_file():
            side.problems.append(f"manifest names {entry['name']}, which is not in {side.path}")
            continue
        if not isinstance(declared, int):
            continue  # a carried artifact declares no row count and may be binary: nothing to compare
        text = _read_text(located, side)
        read_texts[str(located)] = text
        if text is None:
            continue
        rows = sum(1 for line in text.splitlines() if line.strip())
        per_file_rows[entry["name"]] = rows  # summed across the class files the manifest declared
        if declared != rows:
            side.problems.append(f"{entry['name']}: the manifest declares {declared} row(s), the file holds {rows}")

    declared_pack_total = doc.get("row_count") if isinstance(doc, dict) else None
    if isinstance(declared_pack_total, int):
        seen = sum(per_file_rows.values())
        if declared_pack_total != seen:
            side.problems.append(
                f"{side.path}: the manifest declares {declared_pack_total} row(s) across the pack, "
                f"the files hold {seen}"
            )
    return read_texts


def reconcile(claim: Side, census: Side) -> dict[str, Any]:
    """Pair the two sides and decide the state. Order matters: a side that cannot be trusted answers nothing."""
    blockers = [f"{s.label}: {p}" for s in (claim, census) for p in s.problems]
    blockers += [
        f"{s.label}: {len(s.unusable)} line(s) could not be paired, first is {s.unusable[0]}"
        for s in (claim, census)
        if s.unusable
    ]
    if not claim.pairs:
        blockers.append("claim: no pairable rows — an empty claim answers nothing")
    if not census.pairs:
        blockers.append(
            "census: no pairable rows — either the collector stored nothing, or this export came from "
            "the wrong store, index or time window; the two are not distinguishable from a census"
        )
    if blockers:
        return {"state": INCONCLUSIVE, "reasons": blockers, "absent": [], "id_elsewhere": []}

    absent = sorted(pair for pair in claim.pairs if pair not in census.pairs)
    if not absent:
        return {"state": RECONCILED, "reasons": [], "absent": [], "id_elsewhere": []}
    census_ids = {pid for pid, _ in census.pairs}
    id_elsewhere = sorted({pid for pid, _ in absent if pid in census_ids})
    return {"state": MISMATCH, "reasons": [], "absent": absent, "id_elsewhere": id_elsewhere}


#: The bound on the absent-pair list (#922 #12): a pack-scale mismatch — the wrong
#: store or time window — is 10^5-10^6 pairs, and printing every one fills the
#: terminal and `venya.log` through the tee. The first N print, then the true
#: total, then a pointer that is REAL under the ruling pins: the iid 882 cells
#: pin the parser surface (two inputs) and bar any setting key in this module, so
#: the pointer names the inputs and the rule — the full list is the claim's
#: pairs minus the census's, stable across reruns of the same inputs.
ABSENT_LIST_BOUND = 20


def render(claim: Side, census: Side, verdict: dict[str, Any], all_absent: bool = False) -> list[str]:
    """The report: counts, the pair list, the state word, and the sentence naming the ceiling."""
    out = ["SIEM delivery reconciliation — paired on (id, timestamp), schema §4"]
    for side in (claim, census):
        out.append(
            f"  {side.label:<7} {side.path}: {side.rows} row(s), {len(side.pairs)} distinct pair(s), "
            f"{side.span()}; duplicates collapsed: {side.duplicates}"
        )
        if len(side.files) > 1:
            out.append(f"          from {len(side.files)} file(s): {', '.join(Path(f).name for f in side.files)}")
        for note in side.notes:
            out.append(f"          note: {note}")
    out.append(f"  state   {verdict['state']}")
    if verdict["state"] == INCONCLUSIVE:
        for reason in verdict["reasons"]:
            out.append(f"          why not: {reason}")
        if claim.pairs and not census.pairs:
            out.append(
                f"          unaccounted: {len(claim.pairs)} claimed pair(s) ({claim.span()}) are not in the "
                "census at all — the census is SILENT rather than contradictory, which is why the state "
                "above is inconclusive and not mismatch"
            )
    if verdict["absent"]:
        total = len(verdict["absent"])
        out.append(f"  absent  {total} pair(s) the claim carries and the census does not:")
        shown = verdict["absent"] if all_absent else verdict["absent"][:ABSENT_LIST_BOUND]
        for event_id, stamp in shown:
            out.append(f"          id {event_id} at {stamp}")
        if not all_absent and total > ABSENT_LIST_BOUND:
            out.append(
                f"          bound   showing the first {ABSENT_LIST_BOUND} of {total} pair(s) — "
                "display-only: the full absent list is the claim's pairs minus the census's "
                "(both inputs above); a rerun of the same inputs gives the same list"
            )
    if verdict["id_elsewhere"]:
        listed = ", ".join(str(i) for i in verdict["id_elsewhere"])
        out.append(
            f"  id-held-at-another-instant  {len(verdict['id_elsewhere'])} of those ids (or their timestamps) "
            f"differ, not the id alone — pair check first: a re-written instant or a restored sequence "
            f"looks like a gap here: {listed}"
        )
    out.append(f"  ceiling {CEILING_SENTENCE}")
    return out


def cmd_siem_reconcile(args: Any) -> int:
    """`venya siem reconcile --claim PATH --census PATH` — two inputs, one report, three states."""
    claim = read_side("claim", args.claim)
    census = read_side("census", args.census)
    verdict = reconcile(claim, census)
    for line in render(claim, census, verdict):
        print(line)
    if verdict["state"] == INCONCLUSIVE:
        print(
            "  note    inconclusive is not reconciled: fix the named input and run it again — each census row needs "
            "`id` and `timestamp` at its top level — see docs/siem/collectors/fluentd/venya-audit.conf.",
            flush=True,
        )
    return RC_BY_STATE[verdict["state"]]
