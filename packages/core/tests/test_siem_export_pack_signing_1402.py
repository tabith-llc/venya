# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Leg 1825 — the render face's signing hooks and custody modes (#1402, `O1473`, F-1823-a/c).

What is tested here is only what the signing step needs from `siem_export_pack.py`, plus the two refusals
leg 1823 found uncelled and the mode rule it found missing (F-1823-a): a pack directory is a custody
artifact, so its modes are stated by the code that writes it and never inherited from whatever umask the
build happened to run under.

The renderer stays crypto-free: it accepts bytes, names them, digests them, and refuses a name that would
hide one. The signing itself lives in `packages/server/src/server/siem_export_sign.py`, and its cells —
anchor capture, the CRL at `T`, the ephemeral half, the offline verifier — are in
`packages/server/tests/test_siem_export_pack_signing_1402.py`.
"""

from __future__ import annotations

import ast
import hashlib
import stat
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
from core.siem_export_pack import (
    MANIFEST_NAME,
    MANIFEST_SIGNATURE_NAME,
    PACK_DIR_MODE,
    PACK_FILE_MODE,
    ExportArtifacts,
    _class_names,
    class_file_name,
    read_manifest,
    render_export_pack,
    verify_export_pack,
    write_pack_signature,
)
from core.siem_stream import DEFAULT_SELECTED_CLASSES

REPO = Path(__file__).resolve().parents[3]
PACK_SRC = REPO / "packages" / "core" / "src" / "core" / "siem_export_pack.py"
TS = datetime(2026, 11, 22, 9, 0, 0, tzinfo=UTC)


def row(event_id: int, event_type: str = "credential_revoked") -> dict:
    return {
        "id": event_id,
        "event_type": event_type,
        "user_id": "u-7f3a",
        "fields": {"credential_id": "c-9f2a"},
        "timestamp": TS,
    }


def _fetch(rows: list[dict]):
    """A row source in the shape the renderer specifies: id-ascending past the cursor."""
    state = {"cursor": None}

    def fetch(after_id, limit):
        pool = [r for r in rows if state["cursor"] is None or r["id"] > state["cursor"]]
        page = pool[:limit]
        if page:
            state["cursor"] = page[-1]["id"]
        return page

    return fetch


def _render(tmp_path: Path, rows: list[dict] | None = None, **kw) -> dict:
    return render_export_pack(
        fetch=_fetch(rows if rows is not None else [row(1)]),
        out_dir=tmp_path,
        **{"selected_classes": DEFAULT_SELECTED_CLASSES, **kw},
    )


class TestPackArtifacts:
    """Cell 1's renderer half: pack material joins the digest walk, or it is not in the pack."""

    def test_SIEM25_an_artifact_is_written_declared_and_digested(self, tmp_path):
        payload = b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
        manifest = _render(tmp_path, artifacts=ExportArtifacts(files={"anchor/ca.crt": payload}, manifest={}))
        assert (tmp_path / "anchor" / "ca.crt").read_bytes() == payload
        entry = next(e for e in manifest["files"] if e["name"] == "anchor/ca.crt")
        assert entry["sha256"] == hashlib.sha256(payload).hexdigest()
        assert entry["class"] is None and entry["first_id"] is None, "an artifact is not a row rendering"
        assert entry in read_manifest(tmp_path)["files"], "the index does not name the file on disk"

    def test_SIEM25_class_files_and_artifacts_share_one_walk(self, tmp_path):
        """A file the index does not name is a file the signature never covered."""
        manifest = _render(
            tmp_path,
            [row(1), row(2, "elevation_granted")],
            artifacts=ExportArtifacts(
                files={"certs/crl-at-T.der": b"\x30\x00", "certs/leaf.der": b"\x30\x01"}, manifest={}
            ),
        )
        assert {e["name"] for e in manifest["files"]} == {
            class_file_name("administrative"),
            class_file_name("security"),
            "certs/crl-at-T.der",
            "certs/leaf.der",
        }, "the digest walk and the pack directory have come apart"

    def test_SIEM25_manifest_additions_ride_beside_the_ruled_keys(self, tmp_path):
        manifest = _render(
            tmp_path, artifacts=ExportArtifacts(files={"anchor/ca.crt": b"x"}, manifest={"anchor_generation": 4})
        )
        assert manifest["anchor_generation"] == 4
        assert {"build_identity", "class_selection", "total", "files"} <= set(manifest)

    def test_SIEM25_a_signing_step_cannot_overwrite_a_ruled_key(self, tmp_path):
        """The four `R-3040` Q6 keys stay the renderer's answer; additions ride beside them or refuse."""
        with pytest.raises(ValueError, match="overwrite the ruled manifest key"):
            _render(tmp_path, artifacts=ExportArtifacts(files={}, manifest={"total": 99}))

    def test_SIEM25_an_artifact_cannot_shadow_a_ruled_pack_name(self, tmp_path):
        for shadow in (MANIFEST_NAME, MANIFEST_SIGNATURE_NAME, class_file_name("security")):
            with pytest.raises(ValueError, match="would shadow a ruled pack name"):
                _render(tmp_path, artifacts=ExportArtifacts(files={shadow: b"x"}, manifest={}))

    def test_SIEM25_an_artifact_cannot_escape_the_pack_directory(self, tmp_path):
        for bad in ("/etc/passwd", "../sibling.crt", "certs/../secrets/one", ""):
            with pytest.raises(ValueError, match="not a relative path inside the pack"):
                _render(tmp_path, artifacts=ExportArtifacts(files={bad: b"x"}, manifest={}))

    def test_SIEM25_a_duplicate_artifact_name_refuses(self, tmp_path):
        with pytest.raises(ValueError, match="named twice"):
            _render(
                tmp_path,
                artifacts=ExportArtifacts(files={"anchor/ca.crt": b"a", "anchor/./ca.crt": b"b"}, manifest={}),
            )

    def test_SIEM25_artifact_bytes_only_or_typeerror(self, tmp_path):
        with pytest.raises(TypeError, match="must be bytes"):
            _render(tmp_path, artifacts=ExportArtifacts(files={"anchor/ca.crt": "pem text"}, manifest={}))


class TestPackCustodyModes:
    """F-1823-a — the modes are stated, so they do not follow the machine."""

    def test_SIEM25_the_pack_dir_is_0700_and_every_file_0600_under_a_group_writable_umask(self, tmp_path):
        """The negative that IS the point: `umask 002` must not reach a single byte of the pack.

        Built in a child process, because calling `os.umask` in this process would leak into every
        later cell's fixture files.
        """
        out = tmp_path / "pack"
        child = tmp_path / "build.py"
        child.write_text(_CHILD_BUILDER.format(core_src=str(REPO / "packages" / "core" / "src"), out=str(out)))
        # check=False is the cell's shape, not an omission: a nonzero build IS the observation the
        # assertion below reports, so raising CalledProcessError would hide the child's stderr.
        done = subprocess.run([sys.executable, str(child)], capture_output=True, text=True, check=False)
        assert done.returncode == 0, done.stderr
        assert stat.S_IMODE(out.stat().st_mode) == PACK_DIR_MODE == 0o700, "the directory followed the umask"
        written = [p for p in sorted(out.rglob("*")) if p.is_file()]
        assert len(written) == 2, [p.name for p in written]  # one class file + the manifest
        for path in written:
            assert stat.S_IMODE(path.stat().st_mode) == PACK_FILE_MODE == 0o600, f"{path.name} followed the umask"

    def test_SIEM25_every_pack_write_goes_through_the_one_mode_stating_helper(self):
        """One writer, so there is one place a mode could be forgotten — and it is not forgotten."""
        tree = ast.parse(PACK_SRC.read_text(encoding="utf-8"))
        helpers = {n.name for n in tree.body if isinstance(n, ast.FunctionDef)}
        assert {"_pack_file", "write_pack_signature"} <= helpers
        writes = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "attr", "") == "write_bytes"]
        assert len(writes) == 1, f"{len(writes)} bare write_bytes sites — a second one escapes the mode"
        owner = next(
            f.name for f in ast.walk(tree) if isinstance(f, ast.FunctionDef) and any(w in ast.walk(f) for w in writes)
        )
        assert owner == "_pack_file", f"the only write_bytes lives in {owner}"
        chmod_modes = {
            ast.unparse(a)
            for c in ast.walk(tree)
            if isinstance(c, ast.Call) and getattr(c.func, "attr", "") == "chmod"
            for a in c.args[1:]
        }
        assert {"PACK_FILE_MODE", "PACK_DIR_MODE"} <= chmod_modes, chmod_modes

    def test_SIEM25_write_pack_signature_lands_at_the_pack_mode(self, tmp_path):
        _render(tmp_path)
        path = write_pack_signature(tmp_path, b"\x30\x06\x02\x01\x00")
        assert path.name == MANIFEST_SIGNATURE_NAME
        assert stat.S_IMODE(path.stat().st_mode) == PACK_FILE_MODE

    def test_SIEM25_a_second_signature_overwrites_and_never_inherits(self, tmp_path):
        _render(tmp_path)
        write_pack_signature(tmp_path, b"first")
        (tmp_path / MANIFEST_SIGNATURE_NAME).chmod(0o666)  # a planted widening between the two writes
        write_pack_signature(tmp_path, b"second")
        path = tmp_path / MANIFEST_SIGNATURE_NAME
        assert path.read_bytes() == b"second"
        assert stat.S_IMODE(path.stat().st_mode) == PACK_FILE_MODE, "the rewrite inherited the incumbent mode"


class TestPackUncelledRefusals:
    """F-1823-c — the two refusals leg 1823 found with no cell on them."""

    def test_SIEM25_the_dropped_buffer_tripwire_fires_and_writes_no_manifest(self, tmp_path, monkeypatch):
        """`siem_export_pack.py:259`. Forced, not hypothetical: the buffer is never cleared.

        Left alone the render never drops a row, so the cell provokes the drop by handing back the same
        buffered rows every page — which is what a future edit that mistakes `take_pending` (it does not
        clear) for a cleared take would do. The refusal must fire AND leave no index behind.
        """
        import core.siem_export_pack as pack

        real = pack.SiemEmitter

        class _NeverCleared(real):
            def confirm_clear(self, rows):
                return 0  # the drain lies: nothing leaves the buffer

        monkeypatch.setattr(pack, "SiemEmitter", _NeverCleared)
        try:
            with pytest.raises(RuntimeError, match="refusing to ship"):
                _render(
                    tmp_path,
                    [row(i) for i in (1, 2, 3, 4)],
                    selected_classes=("security",),
                    environ={"VENYA_SIEM_EXPORT_PAGE_ROWS": "1"},
                )
            assert not (tmp_path / MANIFEST_NAME).exists(), "a refused pack still wrote its index"
        finally:
            monkeypatch.setattr(pack, "SiemEmitter", real)

    def test_SIEM25_the_tripwire_can_say_no(self, tmp_path):
        """The paired bar: the same fixture with a working drain ships, so the cell above measured the bug."""
        manifest = _render(
            tmp_path,
            [row(i) for i in (1, 2, 3, 4)],
            selected_classes=("security",),
            environ={"VENYA_SIEM_EXPORT_PAGE_ROWS": "1"},
        )
        assert manifest["total"] == 4
        assert len(read_manifest(tmp_path)["files"]) == 1

    def test_SIEM25_a_shipped_class_the_pack_never_opened_refuses(self, tmp_path, monkeypatch):
        """`siem_export_pack.py:303`. The emitter answered with a class the pack has no file for."""
        import core.siem_export_pack as pack

        monkeypatch.setattr(pack, "classify_event_type", lambda _t: "compliance")
        with pytest.raises(RuntimeError, match="which was not asked for"):
            _render(tmp_path, [row(1)], selected_classes=("security",))
        assert not (tmp_path / MANIFEST_NAME).exists()

    def test_SIEM25_both_tripwires_still_raise_in_the_shipped_source(self):
        """Source shape: neither refusal was quietly downgraded to a comment or a log line."""
        source = PACK_SRC.read_text(encoding="utf-8")
        assert "refusing to ship" in source and "which was not asked for" in source
        assert source.count("raise RuntimeError") == 2, "a third RuntimeError appeared in the render face"


class TestPackVerifyExtension:
    def test_SIEM25_an_undeclared_file_under_a_subdirectory_fails(self, tmp_path):
        """The recursive walk is what makes `certs/` a place nobody can leave a spare file in."""
        _render(tmp_path, artifacts=ExportArtifacts(files={"certs/leaf.der": b"\x30"}, manifest={}))
        (tmp_path / "certs" / "spare.der").write_bytes(b"\x30\x99")
        assert any("named by no manifest entry" in p for p in verify_export_pack(tmp_path))

    def test_SIEM25_the_signature_is_the_one_exempt_name_besides_the_index(self, tmp_path):
        _render(tmp_path)
        write_pack_signature(tmp_path, b"sig")
        assert verify_export_pack(tmp_path) == [], "a detached signature made the pack look undeclared"

    def test_SIEM25_an_artifact_that_changes_fails_the_walk(self, tmp_path):
        _render(tmp_path, artifacts=ExportArtifacts(files={"anchor/ca.crt": b"real"}, manifest={}))
        (tmp_path / "anchor" / "ca.crt").write_bytes(b"substituted")
        problems = verify_export_pack(tmp_path)
        assert len(problems) == 1 and "anchor/ca.crt" in problems[0]


_CHILD_BUILDER = """\
import os
import sys
from datetime import UTC, datetime

sys.path.insert(0, {core_src!r})
from core.siem_export_pack import render_export_pack

os.umask(0o002)  # the group-writable default a shared build machine is often running under
rows = [
    {{
        "id": i,
        "event_type": "credential_revoked",
        "user_id": "u",
        "fields": {{}},
        "timestamp": datetime.now(UTC),
    }}
    for i in (1, 2)
]
cursor = [None]


def fetch(after, limit):
    pool = [r for r in rows if cursor[0] is None or r["id"] > cursor[0]]
    page = pool[:limit]
    if page:
        cursor[0] = page[-1]["id"]
    return page


render_export_pack(fetch=fetch, out_dir={out!r}, selected_classes=("security",))
"""


def test_SIEM25_no_machine_name_in_the_hook_surface():
    """The hooks add no host, path or lane to shipped text (`R-3020` cl.4), by the repo's one register."""
    sys.path.insert(0, str(REPO / "scripts"))
    import private_literals

    source = PACK_SRC.read_text(encoding="utf-8")
    for name, pattern in private_literals.PRIVATE_CLASSES.items():
        if name in private_literals.SHIPPED_MD_ONLY:
            continue
        hit = pattern.search(source)
        assert hit is None, f"the render face names a {name}: {hit.group(0)!r}"


def _info_row(event_id: int) -> dict:
    return {
        "id": event_id,
        "event_type": "session_started",
        "user_id": "u-7f3a",
        "fields": {"mode": "interactive", "token_id": "t-1"},
        "timestamp": TS,
    }


class TestManifestDisclosure1858:
    """Leg 1858 — a signed pack must state what it left out (withheld vs lost)."""

    def test_default_face_omitted_classes_names_informational(self, tmp_path):
        rows = [row(1), row(2), _info_row(3)]
        manifest = _render(
            tmp_path,
            rows,
            artifacts=ExportArtifacts(
                files={},
                manifest={
                    "selected_classes": list(DEFAULT_SELECTED_CLASSES),
                    "omitted_classes": ["informational"],  # informational not in DEFAULT_SELECTED_CLASSES
                },
            ),
        )
        assert "informational" in manifest["omitted_classes"], "the default pack must name the class it did not ship"
        assert "administrative" not in manifest["omitted_classes"]
        assert "security" not in manifest["omitted_classes"]

    def test_all_classes_face_omitted_classes_is_empty(self, tmp_path):
        """Paired negative: an all-classes pack names no omissions."""
        all_classes = ("administrative", "security", "informational")
        rows = [row(1), row(2), _info_row(3)]
        manifest = _render(
            tmp_path,
            rows,
            selected_classes=all_classes,
            artifacts=ExportArtifacts(
                files={},
                manifest={
                    "selected_classes": list(all_classes),
                    "omitted_classes": [
                        c for c in ("administrative", "security", "informational") if c not in all_classes
                    ],
                },
            ),
        )
        assert manifest["omitted_classes"] == [], "an all-classes pack ships every class; nothing is omitted"

    def test_selected_classes_matches_the_classes_used(self, tmp_path):
        rows = [row(1), row(2), _info_row(3)]
        manifest = _render(
            tmp_path,
            rows,
            artifacts=ExportArtifacts(
                files={},
                manifest={"selected_classes": list(DEFAULT_SELECTED_CLASSES), "omitted_classes": ["informational"]},
            ),
        )
        assert manifest["selected_classes"] == list(DEFAULT_SELECTED_CLASSES)
        assert "informational" not in manifest["selected_classes"]

    def test_a_disclosure_that_contradicts_the_classes_rendered_is_refused(self, tmp_path):
        """Leg 1870 (F-2): the renderer refuses a manifest that names classes its files do not carry.

        The reviewer's probe handed `selected_classes=("security",)` a manifest claiming
        `["administrative"]` and the pack wrote without complaint. The values on today's one caller are
        derived from the same tuple two lines up, so this is the guard's absence rather than a shipped
        defect — and a guard nobody can see fail is not a guard.
        """
        with pytest.raises(ValueError, match="a class list that disagrees with its files"):
            _render(
                tmp_path,
                [row(1)],
                selected_classes=("security",),
                artifacts=ExportArtifacts(
                    files={},
                    manifest={"selected_classes": ["administrative"], "omitted_classes": ["security"]},
                ),
            )

    def test_the_matching_disclosure_still_writes(self, tmp_path):
        """Paired negative of the refusal above: an agreeing disclosure is not refused."""
        manifest = _render(
            tmp_path,
            [row(1)],
            selected_classes=("security",),
            artifacts=ExportArtifacts(
                files={},
                manifest={"selected_classes": ["security"], "omitted_classes": ["administrative", "informational"]},
            ),
        )
        assert manifest["selected_classes"] == ["security"]

    def test_row_count_in_files_matches_actual_lines_written(self, tmp_path):
        """row_count must equal the number of lines in the class file — not just be present."""
        rows = [row(1), row(2), row(3)]  # three security rows
        manifest = _render(tmp_path, rows, selected_classes=("security",))
        entry = next(e for e in manifest["files"] if e["class"] == "security")
        assert entry["row_count"] == 3, "row_count must describe the bytes that landed"
        actual = len((tmp_path / entry["name"]).read_text(encoding="utf-8").splitlines())
        assert entry["row_count"] == actual, f"row_count {entry['row_count']} != file lines {actual}"

    def test_info_face_row_count_appears_when_informational_selected(self, tmp_path):
        """On an info-selected face, the informational file entry carries its own row_count."""
        rows = [row(1), _info_row(2), _info_row(3)]
        all_classes = ("administrative", "security", "informational")
        manifest = _render(tmp_path, rows, selected_classes=all_classes)
        info = next(e for e in manifest["files"] if e["class"] == "informational")
        assert info["row_count"] == 2, "informational class rows must be counted"


class TestDisclosureRefusalClass1877:
    """Leg 1877 (F-1, carried from F-1870-1) — a malformed disclosure is a refusal the route maps.

    The guard compares a signing step's declared class list with the classes this render wrote, and it
    reached that comparison with `sorted(value)`. A value that is not iterable therefore raised
    `TypeError` from inside a check meant to answer `ValueError`, and `routes/admin.py` maps refusals
    through `except ValueError` only — so the unmapped exception reaches an operator as an HTTP 500 where
    a clean 409 in the product's own words is meant. A `set` is the sibling case: it sorts, then fails
    later, at JSON serialization of the manifest.

    Today's one shipped caller passes `list(...)` comprehensions, so no caller reaches this road: these
    cells close the refusal class at the seam, they do not fix a live defect. Each shape is asserted as
    `ValueError` — the class the route already handles — and the message is asserted to name the value it
    was handed, not the characters a bare string sorts into.
    """

    @pytest.mark.parametrize("bad", [None, 5, 3.4, {"security"}], ids=["none", "int", "float", "set"])
    def test_a_non_sequence_or_non_str_disclosure_refuses_as_value_error(self, tmp_path, bad):
        with pytest.raises(ValueError) as caught:
            _render(
                tmp_path,
                [row(1)],
                selected_classes=("security",),
                artifacts=ExportArtifacts(
                    files={},
                    manifest={"selected_classes": bad, "omitted_classes": ["administrative", "informational"]},
                ),
            )
        assert "selected_classes" in str(caught.value), "the refusal has to name the key it refused"
        assert not (tmp_path / MANIFEST_NAME).exists(), "a refused pack writes no index"

    def test_a_string_disclosure_refuses_naming_the_value_not_its_characters(self, tmp_path):
        """`sorted('security')` is a list of letters; an operator reads a key name, not a char census."""
        with pytest.raises(ValueError) as caught:
            _render(
                tmp_path,
                [row(1)],
                selected_classes=("security",),
                artifacts=ExportArtifacts(
                    files={},
                    manifest={"selected_classes": "security", "omitted_classes": ["administrative", "informational"]},
                ),
            )
        assert "'security'" in str(caught.value), str(caught.value)
        assert "['c'" not in str(caught.value), "the refusal printed the string's characters"

    def test_a_malformed_counterpart_is_refused_by_the_normaliser(self):
        """The derived side goes through the same shape check as the disclosed side.

        Driven on the helper, not on `render_export_pack`: the counterpart is built from
        `selected_classes`, which the renderer already checks against `EVENT_CLASSES` before the guard
        runs, so no render call can hand the guard a malformed counterpart. The check stays symmetric on
        purpose, so a future caller cannot make one side sortable and the other not.
        """
        assert _class_names("selected_classes", ["security"]) == ["security"]
        assert _class_names("selected_classes", ("security",)) == ["security"]
        with pytest.raises(ValueError, match="not a list of class names"):
            _class_names("selected_classes", {"security"})
        with pytest.raises(ValueError, match="not a list of class names"):
            _class_names("omitted_classes", None)
        with pytest.raises(ValueError, match="not a list of class names"):
            _class_names("omitted_classes", ["security", 5])

    def test_the_agreeing_lists_still_write_after_the_shape_check(self, tmp_path):
        """Paired negative of the guard itself: a well-formed agreeing disclosure is not refused.

        Without this cell a shape check that refused everything — or one that refused the tuple form the
        product's own `selected_classes` parameter carries — would still read green above.
        """
        manifest = _render(
            tmp_path,
            [row(1)],
            selected_classes=("security",),
            artifacts=ExportArtifacts(
                files={},
                manifest={
                    "selected_classes": ("security",),
                    "omitted_classes": ["administrative", "informational"],
                },
            ),
        )
        assert list(manifest["selected_classes"]) == ["security"]
