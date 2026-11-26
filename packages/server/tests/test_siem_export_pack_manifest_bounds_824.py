# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Leg 1914 — the signed manifest names its span and its ceiling (ticket #824, estate 1911 BUG C).

Measured on the estate (`F-1911-bugC-export-pack-attests-a-span-the-ledger-never-reached-20261126`): at
`tvc` with `max(audit_events.id) = 727`, `POST /admin/export-pack {"first_id":900000,"last_id":900001}`
answered **201** with both class files at the empty-string SHA, and the manifest stated nothing that told
a reader holding only the pack whether the range was empty or did not exist. Three additive keys inside the
object the product already signs close that gap; nothing here adds a refusal, renames a key, or changes how
bytes are hashed.

Groups, each naming the failure it exists to make impossible:

1. **the three shapes read differently** — above the ceiling, inside it and empty, inside it with rows, and
   the open-ended ask that must be echoed as it was given.
2. **the addition is additive** (paired negative, root §2): the base manifest's key set is a SUBSET of the
   new set, and an OLD pack — built with the base key set, signed, and read back by the shipped verifier at
   this tip — still verifies. The digest's canonicalization is untouched, and a cell holds that too.
3. **the ceiling is captured, not fetched later** (paired negative): the read rides the capture's own
   session and is issued BEFORE the route writes this pack's disclosure row, so no pack can count itself.
4. **the refusal roads #824 pinned elsewhere are unchanged** — an inverted span is still 422, an escaping
   destination is still 422, and an above-ceiling span is still a 201 with a pack at the end of it.

Harness note: the CA, the SQLite ledger and the armed core are the shipped surface's own
(`test_siem_export_pack_surface_1402`), imported rather than restated, so a pack built here travels the same
road the operator walks and the same road that file's statement census counts.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from core.siem_export_pack import (
    MANIFEST_NAME,
    ExportArtifacts,
    export_pack_manifest_bytes,
    read_manifest,
    render_export_pack,
    write_pack_signature,
)
from core.siem_stream import EVENT_CLASSES, utc_iso
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from server import siem_export_pack_surface as SURF
from server.ca import CAManager
from server.siem_export_sign import capture_export_revocations, verify_export_pack_at_T

from tests.test_siem_export_pack_surface_1402 import (  # the shipped harness, not a copy of it
    CA_PASSPHRASE,
    _build_app,
    _post,
    _seed_ledger,
)

#: The manifest keys a pack built at `b5160933` carried — the estate measurement's own list.
BASE_MANIFEST_KEYS = {
    "anchor_cert_sha256",
    "anchor_generation",
    "build_identity",
    "capture_instant",
    "class_selection",
    "crl_last_update",
    "crl_sha256",
    "files",
    "omitted_classes",
    "revoked_population",
    "revoked_population_complete",
    "selected_classes",
    "total",
}

#: The three this leg adds inside that same signed object.
NEW_MANIFEST_KEYS = {"requested_first_id", "requested_last_id", "ledger_ceiling_at_capture"}

#: `sha256(b"")` — the value the estate measured on both class files of the empty pack. Computed rather
#: than typed, so the constant states its own derivation and no reader has to trust a hex blob.
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()

SURFACE_SRC = Path(SURF.__file__)


@pytest.fixture
def ca(tmp_path, monkeypatch) -> CAManager:
    """A real throwaway deployment CA, minted by the shipped generator in a 0700 temp directory.

    Declared here rather than imported from the surface file: a fixture imported into a test module is a
    name no statement reads, so the repo's `ruff --fix` hook drops it as unused and the cells then die at
    setup with `fixture 'ca' not found` — which is exactly what the first cut of this file did.
    """
    monkeypatch.setenv("VENYA_CA_KEY_PASSPHRASE", CA_PASSPHRASE)
    manager = CAManager(str(tmp_path / "ca"))
    manager.initialize()
    return manager


@pytest.fixture
def core(tmp_path, ca, monkeypatch):
    """An armed core whose ledger holds ids 3, 6 and 9: the ceiling is 9, three administrative rows."""
    monkeypatch.setenv("VENYA_SIEM_EXPORT_ENABLED", "true")
    factory = _seed_ledger(tmp_path)
    return SimpleNamespace(
        client=_build_app(ca, factory, gate=False),
        ca=ca,
        factory=factory,
        tmp=tmp_path,
        pack_root=SURF.pack_root(ca.ca_dir),
    )


# -------------------------------------------------------------------------------------------
# 1. the three shapes read differently
# -------------------------------------------------------------------------------------------


class TestManifestSpanAndCeiling:
    def test_a_span_entirely_above_the_ledger_states_the_span_and_the_ceiling(self, core):
        """The estate's 900000/900001-at-727 shape, reproduced at ceiling 9: 201, and now self-explaining.

        The pack is still built — this leg adds no refusal — and the manifest answers what the response
        could not: `total: 0` beside `ledger_ceiling_at_capture: 9` says the range does not exist.
        """
        resp = _post(core.client, destination="above", first_id=900000, last_id=900001)
        assert resp.status_code == 201, resp.text
        manifest = read_manifest(core.pack_root / "above")

        assert manifest["requested_first_id"] == 900000, "the echo is the ask, never the answer"
        assert manifest["requested_last_id"] == 900001
        assert manifest["ledger_ceiling_at_capture"] == 9, "the ceiling is max(audit_events.id) at capture"
        assert manifest["total"] == 0, "nothing rendered, so the span the walk saw is empty"
        for entry in manifest["files"]:
            if entry["class"] is not None:
                assert entry["sha256"] == EMPTY_SHA256, entry
                assert (entry["first_id"], entry["last_id"]) == (None, None), entry
        # The reader's own discrimination, stated as the arithmetic this leg exists to make available.
        assert manifest["requested_first_id"] > manifest["ledger_ceiling_at_capture"]

    def test_an_empty_range_inside_the_ledger_reads_differently_from_one_above_it(self, core):
        """The paired shape: same `total: 0`, a different answer, and the manifest separates the two."""
        assert _post(core.client, destination="gap", first_id=4, last_id=5).status_code == 201
        gap = read_manifest(core.pack_root / "gap")
        assert gap["total"] == 0, "ids 4 and 5 hold no rows (the ledger holds 3, 6, 9)"
        assert (gap["requested_first_id"], gap["requested_last_id"]) == (4, 5)
        assert gap["ledger_ceiling_at_capture"] == 9
        # Inside the ledger: the range exists and is empty. The above-ceiling pack fails exactly this line.
        assert gap["requested_last_id"] <= gap["ledger_ceiling_at_capture"]

    def test_a_normal_pack_echoes_the_request_and_states_the_real_max(self, core):
        """In-range: the new keys ride beside unchanged per-file values."""
        resp = _post(core.client, destination="normal", first_id=3, last_id=9)
        assert resp.status_code == 201, resp.text
        manifest = read_manifest(core.pack_root / "normal")
        assert (manifest["requested_first_id"], manifest["requested_last_id"]) == (3, 9)
        assert manifest["ledger_ceiling_at_capture"] == 9
        assert manifest["total"] == 7, "R-3040 Q6's span total is untouched by this leg"

        admin = next(e for e in manifest["files"] if e["class"] == "administrative")
        assert (admin["first_id"], admin["last_id"], admin["row_count"]) == (3, 9, 3), admin
        assert admin["sha256"] != EMPTY_SHA256, "a pack that carries rows does not ship an empty file"

    def test_an_unbounded_request_echoes_open_ends_rather_than_the_resolved_span(self, core):
        """No clamp, no rewrite: the pair is the ask, and the pack's own bounds stay in `files[]`."""
        assert _post(core.client, destination="open").status_code == 201
        manifest = read_manifest(core.pack_root / "open")
        assert manifest["requested_first_id"] is None and manifest["requested_last_id"] is None
        assert manifest["ledger_ceiling_at_capture"] == 9
        admin = next(e for e in manifest["files"] if e["class"] == "administrative")
        assert (admin["first_id"], admin["last_id"]) == (3, 9), "the resolved bounds live here, as before"

    def test_an_empty_ledger_states_a_null_ceiling_and_still_ships(self, tmp_path, ca, monkeypatch):
        """The boundary the estate never reached: no rows at all, stated as null, not as zero.

        A `0` would be a false bound — ids start at 1 and the request's `first_id` is `ge=1`, so zero names
        no row that exists. Null says the ledger had no farthest id to state.
        """
        monkeypatch.setenv("VENYA_SIEM_EXPORT_ENABLED", "true")
        factory = _seed_ledger(tmp_path, ids=())
        client = _build_app(ca, factory, gate=False)
        assert _post(client, destination="bare").status_code == 201
        manifest = read_manifest(SURF.pack_root(ca.ca_dir) / "bare")
        assert manifest["ledger_ceiling_at_capture"] is None
        assert manifest["total"] == 0


# -------------------------------------------------------------------------------------------
# 2. the addition is additive: an old pack still parses and verifies
# -------------------------------------------------------------------------------------------


class TestOldPacksStillVerify:
    def test_the_base_manifest_key_set_is_a_strict_subset_of_the_new_set(self, core):
        """A reader of an old pack loses nothing; a reader of a new one gains exactly three names."""
        assert _post(core.client, destination="subset").status_code == 201
        keys = set(read_manifest(core.pack_root / "subset"))
        assert BASE_MANIFEST_KEYS <= keys, f"ruled keys vanished: {sorted(BASE_MANIFEST_KEYS - keys)}"
        assert NEW_MANIFEST_KEYS <= keys, f"the new keys are absent: {sorted(NEW_MANIFEST_KEYS - keys)}"
        assert keys - BASE_MANIFEST_KEYS == NEW_MANIFEST_KEYS, sorted(keys - BASE_MANIFEST_KEYS)

    def test_a_pack_signed_with_the_base_key_set_still_verifies_at_this_tip(self, tmp_path, ca):
        """The negative root §2 asks for: the shipped verifier accepts a pack that never heard of #824.

        The old manifest is rebuilt by name — the base key set, the base artifact layout — signed with a
        hand leaf, then read back through `verify_export_pack_at_T`. What is tested is the shipped
        verification road, not a restatement of its predicates.
        """
        anchor = SURF.capture_export_anchor(ca)
        cert, ca_key = ca.load_ca()
        now = datetime.now(UTC)
        leaf_key = ec.generate_private_key(ec.SECP256R1())
        leaf_cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "siem-export-pack-g1")]))
            .issuer_name(cert.subject)
            .public_key(leaf_key.public_key())
            .serial_number(0x0BADC0DE)
            .not_valid_before(now - timedelta(hours=1))
            .not_valid_after(now + timedelta(days=30))
            .sign(ca_key, hashes.SHA256())
        )
        leaf_der = leaf_cert.public_bytes(serialization.Encoding.DER)
        crl_der = capture_export_revocations(ca, _NoRevocationSession()).der
        instant = utc_iso(x509.load_der_x509_crl(crl_der).last_update_utc)

        out = tmp_path / "old-pack"
        manifest = render_export_pack(
            fetch=_no_rows(),
            out_dir=out,
            selected_classes=("administrative",),
            artifacts=ExportArtifacts(
                files={
                    "anchor/ca.crt": anchor.cert_pem,
                    "certs/crl-at-T.der": crl_der,
                    "certs/leaf.der": leaf_der,
                },
                manifest={
                    "anchor_cert_sha256": anchor.sha256,
                    "anchor_generation": 1,
                    "capture_instant": instant,
                    "crl_sha256": hashlib.sha256(crl_der).hexdigest(),
                    "crl_last_update": instant,
                    "revoked_population": 0,
                    "revoked_population_complete": True,
                    # The base signing step disclosed these two beside the anchor fields (leg 1870), so a
                    # pack built at `b5160933` carries them: this is that pack, not a leaner one.
                    "selected_classes": ["administrative"],
                    "omitted_classes": [c for c in EVENT_CLASSES if c != "administrative"],
                },
            ),
        )
        write_pack_signature(out, leaf_key.sign(export_pack_manifest_bytes(manifest), ec.ECDSA(hashes.SHA256())))

        assert set(manifest) == BASE_MANIFEST_KEYS, sorted(manifest)
        assert verify_export_pack_at_T(out, trusted_anchor_sha256=anchor.sha256) == []

    def test_the_canonical_bytes_are_still_the_same_canonical_bytes(self, core):
        """The versioning question #824 is not: sorted keys, compact separators, one trailing newline."""
        assert _post(core.client, destination="canonical").status_code == 201
        manifest = read_manifest(core.pack_root / "canonical")
        blob = export_pack_manifest_bytes(manifest)
        assert blob.endswith(b"\n") and blob.count(b"\n") == 1
        assert blob == export_pack_manifest_bytes(dict(reversed(list(manifest.items()))))
        assert (core.pack_root / "canonical" / MANIFEST_NAME).read_bytes() == blob


# -------------------------------------------------------------------------------------------
# 3. the ceiling is captured at the capture, not fetched afterwards
# -------------------------------------------------------------------------------------------


class TestCeilingIsCaptured:
    def test_the_ceiling_read_rides_the_road_and_precedes_the_disclosure_row(self, core):
        """Ordering, measured at the engine: the ceiling read comes before this build's own ledger write.

        Read at response time the number would be one higher than the ledger held at capture, because the
        `export_pack_built` disclosure row this request writes IS a ledger row. The claim is therefore not
        "the largest id anyone can find later" — it is the largest id that existed when the pack was made.
        """
        from sqlalchemy import event as sa_event

        engine = core.factory().get_bind()
        seen: list[str] = []

        def _watch(conn, cursor, statement, *args):
            seen.append(" ".join(statement.split()))

        sa_event.listen(engine, "before_cursor_execute", _watch)
        try:
            assert _post(core.client, destination="ordered", first_id=3, last_id=9).status_code == 201
        finally:
            sa_event.remove(engine, "before_cursor_execute", _watch)

        ceiling_reads = [
            i for i, st in enumerate(seen) if "ORDER BY audit_events.id DESC" in st and "LIMIT" in st.upper()
        ]
        assert ceiling_reads, f"no bounded ceiling read on the road: {seen}"
        inserts = [i for i, st in enumerate(seen) if "INSERT INTO audit_events" in st]
        assert inserts, "the disclosure row was never written, so the ordering proved nothing"
        assert min(ceiling_reads) < min(inserts), "the ceiling was read AFTER this build wrote its own row"

    def test_the_stated_ceiling_excludes_the_disclosure_row_the_pack_itself_writes(self, core):
        """The arithmetic face of the same fact: after the request the ledger has reached 10; the pack says 9."""
        from core.iam.models import AuditEvent

        assert _post(core.client, destination="selfrow", first_id=3, last_id=9).status_code == 201
        manifest = read_manifest(core.pack_root / "selfrow")
        session = core.factory()
        try:
            now_max = max(row.id for row in session.query(AuditEvent).all())
        finally:
            session.close()
        assert manifest["ledger_ceiling_at_capture"] == 9
        assert now_max > 9, "the request wrote its own disclosure row, so the ledger moved"

    def test_the_ceiling_rides_the_session_the_walk_rides(self, core, monkeypatch):
        """Which session, answered by instrument rather than by prose (#824: same session, same transaction).

        A second session is the same honesty bug in a new coat — it snapshots a ledger the pack never read,
        and on a busy core the two numbers can be a whole write apart. So the cell asks both readers which
        object they were handed and requires one answer, and it requires the read to happen once per build.
        """
        seen: dict[str, int] = {}
        counts: dict[str, int] = {"ceiling": 0}
        real_ceiling = SURF.ledger_ceiling
        real_source = SURF.ledger_row_source

        def ceiling_spy(db):
            counts["ceiling"] += 1
            seen["ceiling"] = id(db)
            return real_ceiling(db)

        def source_spy(db):
            seen["walk"] = id(db)
            return real_source(db)

        monkeypatch.setattr(SURF, "ledger_ceiling", ceiling_spy)
        monkeypatch.setattr(SURF, "ledger_row_source", source_spy)
        assert _post(core.client, destination="session").status_code == 201

        assert counts["ceiling"] == 1, f"the road read the ceiling {counts['ceiling']} times"
        assert seen["ceiling"] == seen["walk"], "the ceiling was read on a different session than the rows"
        manifest = read_manifest(core.pack_root / "session")
        assert manifest["ledger_ceiling_at_capture"] == 9

    def test_the_surface_states_the_ceiling_with_a_bound_and_never_as_an_aggregate(self):
        """The house read discipline, extended to the new statement rather than excused by it."""
        source = SURFACE_SRC.read_text(encoding="utf-8")
        block = source.split("def ledger_ceiling", 1)[1].split("def build_export_pack", 1)[0]
        assert ".count(" not in block, "a count is an unbounded read"
        assert ".limit(" in block, "the ceiling read carries no bound"
        assert "func.max" not in block, "an aggregate carries no LIMIT and this road counts its SELECTs"


# -------------------------------------------------------------------------------------------
# 4. the roads #824 pinned elsewhere are unchanged
# -------------------------------------------------------------------------------------------


class TestNoNewRefusal:
    @pytest.mark.parametrize(
        ("body", "expected"),
        [
            pytest.param({"first_id": 9, "last_id": 3}, 422, id="inverted-span"),
            pytest.param({"destination": "../escape"}, 422, id="destination-escape"),
        ],
    )
    def test_the_schema_roads_still_refuse_as_they_did(self, core, body, expected):
        """Neither road became a 201 or a new 4xx because the manifest now echoes bounds."""
        resp = _post(core.client, **body)
        assert resp.status_code == expected, resp.text

    def test_an_above_ceiling_span_is_not_refused(self, core):
        """The rejected alternative, kept rejected: a silent success with a named ceiling beats a new class."""
        assert _post(core.client, destination="notrefused", first_id=10, last_id=20).status_code == 201


# -------------------------------------------------------------------------------------------
# harness pieces this file owns
# -------------------------------------------------------------------------------------------


def _no_rows():
    """The renderer's contract with a source: a page, and it is empty."""

    def fetch(after_id, limit):
        return []

    return fetch


class _NoRevocationSession:
    """A session that answers the CRL mint's one fetch with an empty population."""

    def query(self, _model):
        return self

    def order_by(self, *_args):
        return self

    def limit(self, n):
        self._n = n
        return self

    def all(self):
        return []
