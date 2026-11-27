# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Leg 1821 — the Governance Export Pack renders the ledger (`R-2951`, `R-3040` Q4/Q5/Q6, #1402).

Groups, each naming the failure it exists to make impossible:

1. **the renderer** — one ndjson file per SELECTED class, inside the id range it was given. The paired
   negative is the refusal shape: a row of an unselected class reaches no file, and an unselected class
   gets no empty file either, because an empty file says "there were none of those" where the truth is
   "you did not ask for it" (`R-2943` cl.1).
2. **the manifest** — per-file sha256, per-file `first_id`/`last_id` span, build identity, span total,
   and the statement that selection happened at the emitter (`R-3040` Q5=A · Q6). Three refusals, each its
   own cell: a tampered body, a file the manifest names that the pack does not hold, and bytes in the pack
   no manifest entry declares.
3. **the total cannot be a count** (`R-3040` Q6) — a fixture in which a `COUNT(*)` and the span DISAGREE,
   varied in both directions, because a single-fixture cell passes under a counting implementation.
4. **byte-identity with the stream** (Q4=A) — a pack line is the byte-for-byte object the syslog MSG part
   and the webhook body carry for the same row, and the field set is pinned to the five ruled names so a
   pack-only field cannot land without reddening this.
5. **no second pipeline** (`R-2951` cl.1) — the module imports no query layer, holds no model and no
   session, takes rows only from the caller's fetch, and refuses a source that ignores the cursor rather
   than walking it forever.
6. **the seam** — the manifest ships unsigned, its bytes are canonical and reproducible, no crypto is
   staged, and the `# shortcut:` line that names the ruling the follow-on waits on is pinned.
7. **settings and surface** — the page bound moves a render already in flight (`R-3040` cl.4's acceptance
   shape), a malformed value refuses by name, the default is the inherited shipped number matched by AST,
   and no fleet hostname, path or guest name rides any shipped byte (`R-3020` cl.4).

Claim vocabulary is `R-2942` cl.5 / `R-2674` cl.5: at-least-once, id-keyed, duplicates documented, gaps
named. No exactly-once wording appears here or in the module.
"""

from __future__ import annotations

import ast
import hashlib
import itertools
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
from core.siem_export_pack import (
    CLASS_FILE_SUFFIX,
    MANIFEST_NAME,
    SIEM_EXPORT_PACK_ENV_KEYS,
    SiemExportPackSettings,
    class_file_name,
    export_pack_manifest_bytes,
    iter_id_range,
    pack_event_object,
    read_manifest,
    render_export_pack,
    span_total,
    verify_export_pack,
)
from core.siem_stream import (
    APP_NAME,
    EVENT_CLASSES,
    SIEM_ENV_PREFIX,
    frame_webhook_batch,
    serialize_event,
    serialize_event_object,
)
from core.version import BUILD_COMMIT_ENV, build_identity

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "scripts"))
import private_literals

PACK_SRC = REPO / "packages" / "core" / "src" / "core" / "siem_export_pack.py"
EXECUTOR_CONFIG = REPO / "packages" / "executor" / "src" / "executor" / "config.py"
ALEMBIC_VERSIONS = REPO / "packages" / "core" / "alembic" / "versions"

TS = datetime(2026, 11, 22, 9, 0, 0, tzinfo=UTC)


# Class membership is read from the emitter's own map, never restated here: `R-2943` cl.1 puts the
# enumeration's home in the schema doc, and a test constant that drifts from it is a lying fixture.
def _one_class(event_class: str) -> str:
    """Any event type the shipped classifier puts in this class — the fixture derives, it does not recall."""
    from core.siem_stream import _EVENT_TYPE_CLASS  # the map the shipped classifier reads

    return next(n for n, c in _EVENT_TYPE_CLASS.items() if c == event_class)


ADMIN = _one_class("administrative")
SECURITY = _one_class("security")
INFO = _one_class("informational")


def row(event_id: int, event_type: str | None = None, *, fields: dict | None = None) -> dict:
    return {
        "id": event_id,
        "event_type": event_type or SECURITY,
        "user_id": "u-7f3a",
        "fields": fields if fields is not None else {"credential_id": "c-9f2a"},
        "timestamp": TS,
    }


class _Source:
    """A ledger stand-in with a memory: it records the (cursor, bound) of every fetch it was asked for."""

    def __init__(self, rows: list[dict]) -> None:
        self.rows = sorted(rows, key=lambda r: int(r["id"]))
        self.calls: list[tuple[int | None, int]] = []

    def __call__(self, after_id: int | None, limit: int) -> list[dict]:
        self.calls.append((after_id, limit))
        return [r for r in self.rows if after_id is None or int(r["id"]) > after_id][:limit]


def _render(tmp_path: Path, rows: list[dict], **kw) -> dict:
    return render_export_pack(fetch=_Source(rows), out_dir=tmp_path, **kw)


def _lines(tmp_path: Path, event_class: str) -> list[str]:
    path = tmp_path / class_file_name(event_class)
    return path.read_text(encoding="utf-8").splitlines() if path.is_file() else []


@pytest.fixture(autouse=True)
def _identity_is_a_stamp_not_a_guess(monkeypatch):
    """Pin the one input the manifest states about the build: the shipped answer, from the shipped
    priority order (`VENYA_BUILD_COMMIT` → installed stamp → git → `unknown`)."""
    monkeypatch.setenv(BUILD_COMMIT_ENV, "test-stamp")


# -------------------------------------------------------------------------------------------
# 1. the renderer
# -------------------------------------------------------------------------------------------


class TestPackRenderer:
    def test_SIEM_PACK_writes_one_file_per_selected_class(self, tmp_path):
        manifest = _render(
            tmp_path,
            [row(1, ADMIN), row(2, SECURITY), row(3, INFO)],
            selected_classes=("administrative", "security"),
        )
        assert sorted(p.name for p in tmp_path.iterdir()) == sorted(
            [class_file_name("administrative"), class_file_name("security"), MANIFEST_NAME]
        ), "a pack directory holds its class files and its index, and nothing else"
        assert [e["class"] for e in manifest["files"]] == ["administrative", "security"]
        assert [json.loads(x)["id"] for x in _lines(tmp_path, "administrative")] == [1]
        assert [json.loads(x)["id"] for x in _lines(tmp_path, "security")] == [2]

    def test_SIEM_PACK_an_unselected_rows_class_reaches_no_file(self, tmp_path):
        """The negative that IS the point (`R-2943` cl.1): selection is the emitter's, and here it holds."""
        _render(
            tmp_path, [row(1, ADMIN), row(2, SECURITY), row(3, INFO)], selected_classes=("administrative", "security")
        )
        shipped = {json.loads(line)["id"] for cls in ("administrative", "security") for line in _lines(tmp_path, cls)}
        assert shipped == {1, 2}, "a row of a class nobody selected reached the pack"

    def test_SIEM_PACK_an_unselected_class_gets_no_file_at_all(self, tmp_path):
        _render(tmp_path, [row(1, ADMIN)], selected_classes=("administrative",))
        assert not (tmp_path / class_file_name("informational")).exists()
        assert not (tmp_path / class_file_name("security")).exists()

    def test_SIEM_PACK_a_selected_class_with_no_rows_is_an_empty_file_and_a_declared_span(self, tmp_path):
        manifest = _render(tmp_path, [row(1, ADMIN)], selected_classes=("administrative", "security"))
        entry = next(e for e in manifest["files"] if e["class"] == "security")
        assert (tmp_path / class_file_name("security")).read_bytes() == b""
        assert entry["first_id"] is None and entry["last_id"] is None, "the empty span is undeclared"
        assert entry["sha256"] == hashlib.sha256(b"").hexdigest()
        assert verify_export_pack(tmp_path) == [], "a declared-empty class must still verify"

    def test_SIEM_PACK_the_id_range_bounds_the_walk_at_both_ends(self, tmp_path):
        _render(tmp_path, [row(i, ADMIN) for i in range(1, 11)], first_id=4, last_id=7)
        assert [json.loads(line)["id"] for line in _lines(tmp_path, "administrative")] == [4, 5, 6, 7]

    def test_SIEM_PACK_a_class_the_schema_does_not_name_is_refused(self, tmp_path):
        """The enumeration's home is the schema doc; a pack cannot render a class it does not define."""
        assert "compliance" not in EVENT_CLASSES
        with pytest.raises(ValueError, match="not in EVENT_CLASSES"):
            _render(tmp_path, [row(1, ADMIN)], selected_classes=("administrative", "compliance"))

    def test_SIEM_PACK_an_empty_selection_is_refused_not_shipped(self, tmp_path):
        with pytest.raises(ValueError, match="no selected class"):
            _render(tmp_path, [row(1, ADMIN)], selected_classes=())

    def test_SIEM_PACK_rows_past_the_page_bound_are_all_present_and_none_repeats(self, tmp_path):
        """The emitter's buffer drops oldest under its bound; a pack must never lose a row.

        12 rows over a page of 5 is the shape that silently shortens a file if the drain is tied to the
        fetch instead of to the buffer, or if `take_pending` (which does not clear) is mistaken for a
        cleared take.
        """
        env = {SIEM_EXPORT_PACK_ENV_KEYS["page_rows"]: "5"}
        manifest = render_export_pack(
            fetch=_Source([row(i, ADMIN) for i in range(1, 13)]),
            out_dir=tmp_path,
            selected_classes=("administrative",),
            environ=env,
        )
        ids = [json.loads(line)["id"] for line in _lines(tmp_path, "administrative")]
        assert ids == list(range(1, 13)), "a row was dropped or reordered"
        assert len(ids) == len(set(ids)), "a row reached the file twice"
        assert manifest["total"] == span_total(1, 12)


# -------------------------------------------------------------------------------------------
# 2. the manifest
# -------------------------------------------------------------------------------------------


class TestPackManifest:
    def test_SIEM_PACK_declares_every_file_its_digest_its_span_and_the_build(self, tmp_path):
        manifest = _render(tmp_path, [row(1, ADMIN), row(2, SECURITY), row(9, ADMIN)])
        assert set(manifest) == {
            "build_identity",
            "class_selection",
            "total",
            "row_count",
            "files",
        }, "the manifest carries what R-3040 Q6 names plus the R-3138 pack-level row_count; a field nobody ruled is a new surface"
        admin = next(e for e in manifest["files"] if e["class"] == "administrative")
        assert admin["name"] == class_file_name("administrative")
        assert (
            admin["sha256"] == hashlib.sha256((tmp_path / admin["name"]).read_bytes()).hexdigest()
        ), "the digest does not describe the bytes that landed"
        # leg 1858: row_count is present and correct on each class entry
        assert admin["row_count"] == 2, "row_count must match the rows actually written"
        security = next(e for e in manifest["files"] if e["class"] == "security")
        assert security["row_count"] == 1
        # `R-3138`, C5(6): the pack-level count is the SUM of the class counts, and on this fixture it is a
        # different number from `total` — ids 1, 2 and 9 span 9 while 3 rows were rendered. The divergence is
        # stated by the manifest itself, not inferred by a reader comparing files against a span.
        assert manifest["row_count"] == admin["row_count"] + security["row_count"] == 3
        assert manifest["total"] == span_total(1, 9) == 9, "total keeps its SPAN meaning (R-2950)"
        assert manifest["row_count"] != manifest["total"], (
            "rows-below-total must be visible in the manifest; equal here means the fixture stopped "
            "exercising the two meanings"
        )
        assert (admin["first_id"], admin["last_id"]) == (1, 9)
        assert manifest["build_identity"] == "test-stamp"
        assert manifest["class_selection"] == "emitter-side", "Q5=A must be STATED, not merely obeyed"

    def test_SIEM_PACK_a_tampered_body_fails_the_check(self, tmp_path):
        _render(tmp_path, [row(1, ADMIN), row(2, SECURITY)])
        target = tmp_path / class_file_name("administrative")
        target.write_text(target.read_text(encoding="utf-8").replace('"id":1', '"id":77'), encoding="utf-8")
        problems = verify_export_pack(tmp_path)
        assert len(problems) == 1, problems
        assert class_file_name("administrative") in problems[0] and "sha256" in problems[0]

    def test_SIEM_PACK_a_manifest_naming_a_file_the_pack_does_not_hold_fails(self, tmp_path):
        _render(tmp_path, [row(1, ADMIN), row(2, SECURITY)])
        (tmp_path / class_file_name("security")).unlink()
        assert verify_export_pack(tmp_path) == [
            f"{class_file_name('security')}: the manifest names it and the pack does not hold it"
        ]

    def test_SIEM_PACK_bytes_the_manifest_never_declared_fail(self, tmp_path):
        _render(tmp_path, [row(1, ADMIN)])
        (tmp_path / ("extra" + CLASS_FILE_SUFFIX)).write_text('{"id":999}\n', encoding="utf-8")
        problems = verify_export_pack(tmp_path)
        assert (
            len(problems) == 1 and "named by no manifest entry" in problems[0]
        ), "an undeclared file rode the pack out unmentioned"

    def test_SIEM_PACK_a_directory_with_no_manifest_is_a_refusal(self, tmp_path):
        (tmp_path / class_file_name("administrative")).write_text("", encoding="utf-8")
        with pytest.raises(FileNotFoundError, match="no manifest.json"):
            read_manifest(tmp_path)

    def test_SIEM_PACK_a_pack_as_written_verifies_clean(self, tmp_path):
        _render(tmp_path, [row(1, ADMIN), row(2, SECURITY), row(3, INFO)])
        assert verify_export_pack(tmp_path) == []


# -------------------------------------------------------------------------------------------
# 3. the total is a span, never a count
# -------------------------------------------------------------------------------------------


class TestPackSpanTotal:
    def test_SIEM_PACK_a_hole_inside_the_range_makes_count_and_span_disagree(self, tmp_path):
        """`R-3040` Q6 in one fixture: ids 1,2,4,5 — four rows, a span of five.

        A count of what was written answers 4; the span answers 5, and 5 is the number that tells a
        receiver an id is missing. If the code switched to counting, this cell reddens.
        """
        manifest = _render(tmp_path, [row(i, ADMIN) for i in (1, 2, 4, 5)])
        counted = len(_lines(tmp_path, "administrative"))
        assert counted == 4, "the fixture no longer disagrees with itself and proves nothing"
        assert manifest["total"] == 5, "the total counted rows instead of spanning them"
        assert manifest["total"] != counted

    def test_SIEM_PACK_the_span_tracks_its_boundaries_not_the_row_count(self, tmp_path):
        """The second direction: the same row count with a different far boundary, and vice versa."""
        with_hole = _render(tmp_path / "a", [row(i, ADMIN) for i in (1, 2, 4, 5)])
        short_span = _render(tmp_path / "b", [row(i, ADMIN) for i in (1, 2, 4)])
        assert (with_hole["total"], short_span["total"]) == (5, 4)
        wide_but_fewer = _render(tmp_path / "c", [row(i, ADMIN) for i in (1, 9)])
        assert wide_but_fewer["total"] == 9, "two rows spanned nine ids only if the span is the source"
        assert len(_lines(tmp_path / "c", "administrative")) == 2

    def test_SIEM_PACK_an_empty_pack_declares_zero_and_a_backwards_span_refuses(self):
        assert span_total(None, None) == 0
        assert span_total(7, 7) == 1
        with pytest.raises(ValueError, match="ordered"):
            span_total(9, 8)

    def test_SIEM_PACK_the_total_is_written_by_the_span_helper_alone(self):
        """Source shape, so a refactor to `len(rows)` is caught even where the fixture agrees with it."""
        tree = ast.parse(PACK_SRC.read_text(encoding="utf-8"))
        fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "render_export_pack")
        build = next(
            n for n in ast.walk(fn) if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "manifest"
        )
        total_value = next(
            v
            for k, v in zip(build.value.keys, build.value.values, strict=True)
            if isinstance(k, ast.Constant) and k.value == "total"
        )
        assert (
            isinstance(total_value, ast.Call) and getattr(total_value.func, "id", "") == "span_total"
        ), "the manifest's total is no longer span-derived"


# -------------------------------------------------------------------------------------------
# 4. byte-identity with the stream
# -------------------------------------------------------------------------------------------


class TestPackByteIdentity:
    def test_SIEM_PACK_a_line_is_the_stream_object_and_the_syslog_MSG_part(self, tmp_path):
        target = row(4242, SECURITY)
        _render(tmp_path, [target], selected_classes=("security",))
        line = _lines(tmp_path, "security")[0]
        expected = serialize_event_object(
            event_id=4242,
            event_type=SECURITY,
            user_id="u-7f3a",
            fields={"credential_id": "c-9f2a"},
            timestamp=TS,
        )
        assert line == expected, "the pack serialized the row its own way"
        assert line == pack_event_object(target)
        assert serialize_event(
            event_id=4242,
            event_type=SECURITY,
            user_id="u-7f3a",
            fields=target["fields"],
            timestamp=TS,
            source_host="core-a",
        ).endswith(line), "the pack line is not the MSG part of the shipped syslog line"
        assert frame_webhook_batch([line]) == (line + "\n").encode("utf-8"), "the pack is not the webhook framing"

    def test_SIEM_PACK_the_object_carries_exactly_the_ruled_field_set(self, tmp_path):
        """The cell a pack-only field reddens on (Q4=A: one schema, no per-transport field set)."""
        _render(tmp_path, [row(5, ADMIN)])
        assert sorted(json.loads(_lines(tmp_path, "administrative")[0])) == [
            "event_type",
            "fields",
            "id",
            "timestamp",
            "user_id",
        ]

    def test_SIEM_PACK_the_framing_host_appears_in_no_pack_byte(self, tmp_path):
        """`source_host` exists for the syslog envelope the emitter also builds; a pack discards it."""
        _render(tmp_path, [row(1, ADMIN), row(2, SECURITY)])
        blob = b"".join(p.read_bytes() for p in sorted(tmp_path.iterdir()))
        assert APP_NAME.encode() not in blob

    def test_SIEM_PACK_the_fields_object_survives_the_ledgers_text_column(self, tmp_path):
        """The ledger stores fields as JSON text; the emitter decodes it once and the pack ships an object."""
        _render(tmp_path, [dict(row(6, ADMIN), fields=json.dumps({"credential_id": "c-1"}))])
        assert json.loads(_lines(tmp_path, "administrative")[0])["fields"] == {"credential_id": "c-1"}

    def test_SIEM_PACK_a_naive_timestamp_refuses_rather_than_stamping_a_local_hour(self, tmp_path):
        # An ISO string with no offset is what a naive writer actually hands over; the product's answer
        # is a refusal, not a local hour (`utc_iso`, root §13).
        with pytest.raises(ValueError, match="offset-aware"):
            _render(tmp_path, [dict(row(7, ADMIN), timestamp=datetime.fromisoformat("2026-11-22T09:00:00"))])


# -------------------------------------------------------------------------------------------
# 5. no second pipeline
# -------------------------------------------------------------------------------------------


class TestPackIsARendering:
    def test_SIEM_PACK_the_module_imports_no_query_layer_and_holds_no_model(self):
        """`R-2951` cl.1 as a source fact: rows arrive here, they are not fetched from here."""
        tree = ast.parse(PACK_SRC.read_text(encoding="utf-8"))
        imports: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports.add(node.module.split(".")[0])
        allowed = {
            "__future__",
            "hashlib",
            "json",
            "os",
            "collections",  # `from collections.abc import …` resolves to the top package
            "dataclasses",
            "pathlib",
            "typing",
            "siem_stream",
            "version",
        }
        assert imports <= allowed, f"the pack reached for something new: {sorted(imports - allowed)}"
        text = PACK_SRC.read_text(encoding="utf-8")
        for banned in ("sqlalchemy", "alembic", "AuditEvent", "create_engine", "Session", "db.query"):
            assert banned not in text, f"the pack carries a query of its own: {banned}"

    def test_SIEM_PACK_no_migration_names_this_artifact(self):
        """A migration file in this leg's face is a scope violation, checked rather than promised."""
        assert ALEMBIC_VERSIONS.is_dir(), "the versions dir moved; the cell would pass by vacancy"
        hits = [
            p.name
            for p in ALEMBIC_VERSIONS.glob("*.py")
            if "export_pack" in p.read_text(encoding="utf-8") or "siem_export" in p.name
        ]
        assert hits == [], f"the pack grew a table: {hits}"

    def test_SIEM_PACK_the_rows_come_from_the_callers_fetch_and_ask_for_a_bounded_page(self, tmp_path):
        source = _Source([row(i, ADMIN) for i in (1, 2, 3)])
        render_export_pack(fetch=source, out_dir=tmp_path, selected_classes=("administrative",))
        assert source.calls[0] == (
            None,
            SiemExportPackSettings().page_rows,
        ), "the walk did not ask the caller's source for a bounded page"
        assert len(_lines(tmp_path, "administrative")) == 3

    def test_SIEM_PACK_a_source_that_ignores_the_cursor_is_refused_not_looped(self):
        """The walk terminates on a caller bug instead of spinning: a repeated id is a refusal.

        The 50-row ceiling is the cell's own brake — with the guard removed the source would yield
        forever, and a test that hangs the suite on a regression is not a test.
        """
        env = {SIEM_EXPORT_PACK_ENV_KEYS["page_rows"]: "1"}
        calls: list[int] = []

        def stubborn(after_id: int | None, limit: int) -> list[dict]:
            calls.append(1)
            return [row(1, ADMIN)]  # never moves past id 1, whatever the cursor says

        with pytest.raises(ValueError, match="at or behind the cursor"):
            for _ in itertools.islice(iter_id_range(stubborn, environ=env), 50):
                pass
        assert len(calls) == 2, "the guard did not run on a second page, so it never saw the repeat"

    def test_SIEM_PACK_a_source_that_returns_a_backwards_page_is_refused(self):
        def backwards(after_id: int | None, limit: int) -> list[dict]:
            return [row(9, ADMIN), row(4, ADMIN)]

        with pytest.raises(ValueError, match="at or behind the cursor"):
            list(iter_id_range(backwards))


# -------------------------------------------------------------------------------------------
# 6. the seam
# -------------------------------------------------------------------------------------------


class TestPackSignatureSeam:
    def test_SIEM_PACK_the_manifest_bytes_are_canonical_and_unsigned(self, tmp_path):
        manifest = _render(tmp_path, [row(1, ADMIN), row(2, SECURITY)])
        blob = export_pack_manifest_bytes(manifest)
        assert json.loads(blob) == manifest, "the bytes do not round-trip the manifest they carry"
        assert blob.endswith(b"\n") and blob.count(b"\n") == 1
        assert blob == export_pack_manifest_bytes(json.loads(blob.decode("utf-8"))), "not deterministic"
        assert (tmp_path / MANIFEST_NAME).read_bytes() == blob
        for absent in ("signature", "sig", "signer", "algorithm", "key_id"):
            assert absent not in manifest, f"an unsigned artifact declares {absent!r}"

    def test_SIEM_PACK_the_seam_is_named_and_no_crypto_is_staged(self):
        source = PACK_SRC.read_text(encoding="utf-8")
        assert (
            "# shortcut: manifest ships unsigned; signing rides the follow-on leg gated on O1386 "
            "+ anchor choice" in source
        ), "the seam lost the note naming the ruling it waits on"
        for banned in ("cryptography", "hmac", "rsa", "ecdsa", "private_key", "nacl", "ed25519"):
            assert banned not in source.lower(), f"the pack staged {banned} ahead of its ruling"

    def test_SIEM_PACK_the_build_identity_is_the_shipped_answer(self, tmp_path, monkeypatch):
        monkeypatch.setenv(BUILD_COMMIT_ENV, "9a8b7c6")
        manifest = _render(tmp_path, [row(1, ADMIN)])
        assert manifest["build_identity"] == build_identity(), "the pack re-derived its own identity"
        monkeypatch.delenv(BUILD_COMMIT_ENV, raising=False)
        unstamped = _render(tmp_path / "u", [row(1, ADMIN)])
        assert (
            unstamped["build_identity"] == build_identity()
        ), "with no stamp the pack must state what the shipped resolver can prove, and nothing prettier"
        assert unstamped["build_identity"], "the manifest shipped an empty identity"


# -------------------------------------------------------------------------------------------
# 7. settings, and a surface that names no machine
# -------------------------------------------------------------------------------------------


class TestPackSettings:
    def test_SIEM_PACK_changing_the_page_key_moves_the_next_fetch(self):
        """`R-3040` cl.4's shape: the bound is read at the decision, so a walk already running obeys it."""
        env: dict[str, str] = {SIEM_EXPORT_PACK_ENV_KEYS["page_rows"]: "2"}
        rows = [row(i, ADMIN) for i in range(1, 9)]
        bounds: list[int] = []

        def fetch(after_id: int | None, limit: int) -> list[dict]:
            bounds.append(limit)
            if len(bounds) == 1:
                env[SIEM_EXPORT_PACK_ENV_KEYS["page_rows"]] = "5"  # the operator moves it mid-walk
            return [r for r in rows if after_id is None or int(r["id"]) > after_id][:limit]

        assert len(list(iter_id_range(fetch, environ=env))) == 8
        assert bounds[0] == 2, "the first page did not obey the key"
        assert bounds[1] == 5, "the bound was captured once and is inert from here on"

    def test_SIEM_PACK_the_paired_negative_a_key_nobody_reads_cannot_pass(self):
        """An UNdeclared key moves nothing — which is what makes the cell above a measurement."""
        env: dict[str, str] = {"VENYA_SIEM_NOT_A_REAL_KEY": "9"}
        bounds: list[int] = []

        def fetch(after_id: int | None, limit: int) -> list[dict]:
            bounds.append(limit)
            env["VENYA_SIEM_NOT_A_REAL_KEY"] = "7"
            return []

        list(iter_id_range(fetch, environ=env))
        assert bounds == [SiemExportPackSettings().page_rows], "a key outside the table steered the walk"

    def test_SIEM_PACK_a_malformed_page_value_refuses_by_name(self):
        with pytest.raises(ValueError, match=SIEM_EXPORT_PACK_ENV_KEYS["page_rows"]):
            SiemExportPackSettings.from_env({SIEM_EXPORT_PACK_ENV_KEYS["page_rows"]: "many"})

    def test_SIEM_PACK_a_zero_page_refuses_rather_than_spinning(self):
        with pytest.raises(ValueError, match=SIEM_EXPORT_PACK_ENV_KEYS["page_rows"]):
            SiemExportPackSettings(page_rows=0)

    def test_SIEM_PACK_an_absent_key_leaves_the_default_in_force(self):
        assert SiemExportPackSettings.from_env({}).page_rows == SiemExportPackSettings().page_rows
        blank = {SIEM_EXPORT_PACK_ENV_KEYS["page_rows"]: "   "}
        assert SiemExportPackSettings.from_env(blank).page_rows == SiemExportPackSettings().page_rows

    def test_SIEM_PACK_the_page_default_is_the_inherited_shipped_number_matched_not_read(self):
        """The Q3(a) discipline: inherit the shipped figure, then assert the two still agree."""
        tree = ast.parse(EXECUTOR_CONFIG.read_text(encoding="utf-8"))
        defaults: dict[str, object] = {}
        for node in tree.body:
            if isinstance(node, ast.ClassDef) and node.name == "AuditForwarderConfig":
                for stmt in node.body:
                    if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value:
                        for kw in getattr(stmt.value, "keywords", []):
                            if kw.arg == "default" and isinstance(kw.value, ast.Constant):
                                defaults[stmt.target.id] = kw.value.value
        assert defaults.get("max_batch_lines") is not None, "the AST reader stopped finding the shipped bound"
        assert SiemExportPackSettings().page_rows == defaults["max_batch_lines"]

    def test_SIEM_PACK_the_key_stays_in_the_arms_namespace_not_the_sections(self):
        """`VENYA_SIEM_*` one underscore; the two-underscore form belongs to the config section."""
        key = SIEM_EXPORT_PACK_ENV_KEYS["page_rows"]
        assert key.startswith(SIEM_ENV_PREFIX) and not key.startswith(SIEM_ENV_PREFIX + "_")
        assert key == "VENYA_SIEM_EXPORT_PAGE_ROWS"

    def test_SIEM_PACK_no_private_identifier_in_the_shipped_source(self):
        """`R-3020` cl.4, run through the repo's ONE vocabulary rather than a list typed here.

        Spelling the refused tokens into this file would make the test itself a hit on the same guard
        (measured: 6), so the classes come from `scripts/private_literals.py` — the module the pre-tag
        scrubber loads. A new private shape therefore reaches this cell without an edit to it.
        """
        self._assert_clean(PACK_SRC.read_text(encoding="utf-8"), "the pack source")

    def test_SIEM_PACK_a_pack_directory_names_no_machine(self, tmp_path):
        manifest = _render(tmp_path, [row(1, ADMIN), row(2, SECURITY)])
        blob = b"".join(p.read_bytes() for p in sorted(tmp_path.iterdir())).decode("utf-8")
        assert manifest["build_identity"] == "test-stamp"
        self._assert_clean(blob, "the pack bytes as a receiver gets them")

    @staticmethod
    def _assert_clean(text: str, where: str) -> None:
        for name, pattern in private_literals.PRIVATE_CLASSES.items():
            if name in private_literals.SHIPPED_MD_ONLY:
                continue  # ticket-cite prose is scoped to shipped Markdown, not to a file body
            hit = pattern.search(text)
            assert hit is None, f"{where} names a {name}: {hit.group(0)!r}"

    def test_SIEM_PACK_the_file_names_are_the_classes_and_nothing_else(self, tmp_path):
        _render(tmp_path, [row(1, ADMIN)], selected_classes=tuple(EVENT_CLASSES))
        assert sorted(p.name for p in tmp_path.iterdir()) == sorted(
            [class_file_name(c) for c in EVENT_CLASSES] + [MANIFEST_NAME]
        ), "a file name leaked an id, a timestamp or a machine"
