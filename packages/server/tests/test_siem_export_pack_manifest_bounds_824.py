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

Group 5 puts the ceiling claim of groups 1 and 3 on a live PostgreSQL as well. The road reads through
`revocation_read.bounded_read` at the `siem/export-pack-mint` site, and root §9 is explicit that a door-OFF
count is not evidence at that seam: the SQLite cells above hold the claim for one engine only, while the
estate dogfood is being asked to treat `ledger_ceiling_at_capture` as an auditor fact. The class skips when
`VENYA_TEST_PG_URL` is unset, and the #650 pre-flight fails it loudly when the door was asked for and this
host cannot answer it.
"""

from __future__ import annotations

import hashlib
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from core.iam.models import AuditEvent, Base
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
from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import sessionmaker

from tests.test_siem_export_pack_surface_1402 import (  # the shipped harness, not a copy of it
    CA_PASSPHRASE,
    TS,
    _build_app,
    _export_pack_rows,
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

#: The four names this line of the product adds inside that same signed object: the three #824 states
#: (`R-2950`'s echoed span plus the captured ceiling), and the pack-level row count `R-3138` rules beside
#: `total` — `total` counting ids, `row_count` counting rows, and a census that named three stopped being
#: true the day the fourth landed.
NEW_MANIFEST_KEYS = {
    "requested_first_id",
    "requested_last_id",
    "ledger_ceiling_at_capture",
    "row_count",
}

#: `sha256(b"")` — the value the estate measured on both class files of the empty pack. Computed rather
#: than typed, so the constant states its own derivation and no reader has to trust a hex blob.
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()

#: The opt-in PostgreSQL door. Naming it here is what makes the class below a door cell for the #650
#: pre-flight and a scan target for the #614 timeout interlock, both by design.
PG_URL_ENV = "VENYA_TEST_PG_URL"

#: The house deadline, byte-identical to every other gated file — #614's
#: `test_the_shared_deadline_is_the_only_one` refuses a second value, and an unbounded test connection
#: is a hang with a passing-looking cell attached.
_PG_DEADLINE = {"options": "-c lock_timeout=5000 -c statement_timeout=60000"}

#: The PostgreSQL ledger's rows: 2, 5 and 8, so 3, 4, 6 and 7 are absent by construction. The ceiling is
#: 8; the SQLite `core` ledger above reaches 9, which is why the two doors are compared by shape.
PG_LEDGER_IDS = (2, 5, 8)
PG_CEILING = max(PG_LEDGER_IDS)
SQLITE_CEILING = 9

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


def _pg_stack(ca):
    """The same armed core over a PostgreSQL ledger holding 2, 5 and 8.

    One function because the #614 interlock walks what a `*Postgresql` class calls, and an engine opened
    one frame away from the cell that uses it is the shape that row was written to catch. The database is
    the door's own scratch: the table is dropped and rebuilt, so a repeated run states the same numbers.
    The sequence is reset to the ledger's own high water, which is what leaves id 9 for the disclosure row
    this build writes — the same arithmetic the SQLite ledger above has.
    """
    engine = create_engine(os.environ[PG_URL_ENV], connect_args=_PG_DEADLINE)
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    session = factory()
    for rid in PG_LEDGER_IDS:
        session.add(AuditEvent(id=rid, event_type="user_created", user_id="u-1", fields={"n": rid}, timestamp=TS))
    session.execute(
        text("SELECT setval(pg_get_serial_sequence('audit_events', 'id'), :water)"),
        {"water": PG_CEILING},
    )
    session.commit()
    session.close()
    return engine, _build_app(ca, factory, gate=False)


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
        """A reader of an old pack loses nothing; a reader of a new one gains exactly four names."""
        assert _post(core.client, destination="subset").status_code == 201
        keys = set(read_manifest(core.pack_root / "subset"))
        assert BASE_MANIFEST_KEYS <= keys, f"ruled keys vanished: {sorted(BASE_MANIFEST_KEYS - keys)}"
        assert NEW_MANIFEST_KEYS <= keys, f"the new keys are absent: {sorted(NEW_MANIFEST_KEYS - keys)}"
        assert keys - BASE_MANIFEST_KEYS == NEW_MANIFEST_KEYS, sorted(keys - BASE_MANIFEST_KEYS)

    def test_a_pack_signed_with_the_base_key_set_still_verifies_at_this_tip(self, tmp_path, ca):
        """The negative root §2 asks for: the shipped verifier accepts a pack that never heard of #824.

        The old manifest is rebuilt by name — the base key set, the base artifact layout — signed with a
        hand leaf, then read back through `verify_export_pack_at_T`. What is tested is the shipped
        verification road, not a restatement of its predicates. And because `R-3138` moved the renderer's own
        key set, the base-era bytes are re-laid from the stripped dict before the signature is taken; see
        the note below, since a beta3 pack on an estate host carries no `row_count` and must still verify.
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
        # `R-3138` put a pack-level `row_count` into the dict `render_export_pack` RETURNS and wrote into
        # `manifest.json`, so the object above is no longer a base-era manifest even though it was assembled
        # from base-era fields — the renderer injects the key, and a caller's `artifacts.manifest` cannot
        # suppress it. This fixture's whole purpose is to hand the verifier a pack that never heard of #824,
        # because every beta3 pack on an estate host is one. So the ruled-away keys come off the returned
        # dict, and BOTH the manifest bytes and the signature are rewritten from THAT dict: the file keeps
        # the mode the renderer gave it (`write_bytes` truncates, it does not recreate), and the signature
        # is taken over exactly the bytes that land. What the verifier is handed is one artifact, one key
        # set, one signature over those bytes — not a file carrying a key this census denies. That denial is
        # this fixture's own assert below and nothing more: the shipped verifier ignores a manifest key it has
        # never heard of, so a pack carrying `row_count` is refused here, not by `verify_export_pack_at_T`.
        base_era = {k: v for k, v in manifest.items() if k not in NEW_MANIFEST_KEYS}
        assert set(base_era) == BASE_MANIFEST_KEYS, sorted(set(base_era) - BASE_MANIFEST_KEYS)
        base_bytes = export_pack_manifest_bytes(base_era)
        (out / MANIFEST_NAME).write_bytes(base_bytes)
        write_pack_signature(out, leaf_key.sign(base_bytes, ec.ECDSA(hashes.SHA256())))

        on_disk = read_manifest(out)
        assert set(on_disk) == BASE_MANIFEST_KEYS, sorted(on_disk)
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

    def test_a_caller_ask_past_the_ceiling_still_stops_at_the_ceiling(self, core):
        """F-1 (leg 2000 review), closed: an ask that reaches past the ceiling does not drag the walk with it.

        Ledger seeded 3/6/9, so the bound the surface reads before the mint is 9 and the issuance row this
        build writes lands at 10. Asked for 10..20, the walk used to take the ASK as its bound, which meant a
        pack that shipped nothing at base now shipped exactly its own issuance row — self-inclusion by the
        back door. The bound is now the smaller of the two, so the pack is empty again, the row is still
        written, and the echo still states the ask as it was given (`R-2950`, no clamp on the STATED span).
        Drop the `stated`/`min` pair in `sign_export_pack` back to the caller's `last_id` and the three
        artifact asserts below go red.
        """
        from core.iam.models import AuditEvent

        resp = _post(core.client, destination="past", first_id=10, last_id=20)
        assert resp.status_code == 201, resp.text
        manifest = read_manifest(core.pack_root / "past")

        assert manifest["total"] == 0, f"the walk ran past the ceiling: total {manifest['total']}"
        assert manifest["row_count"] == 0, f"the pack rendered its own issuance row: {manifest['row_count']}"
        assert manifest["requested_last_id"] == 20, "the echo is the ask, and the fix must not clamp it"
        assert manifest["requested_first_id"] == 10
        assert manifest["ledger_ceiling_at_capture"] == 9
        for entry in manifest["files"]:
            if entry["class"] is None:
                continue
            assert entry["sha256"] == EMPTY_SHA256, f"{entry['name']} is not the empty file"
            assert (core.pack_root / "past" / entry["name"]).read_bytes() == b"", entry["name"]

        # The issuance record is a fact about the mint, not a member of the span: bounding the walk must not
        # remove it. One row, stated at the bound the walk actually took, and its id sits above the span.
        leaf_rows = _export_pack_rows(core.factory, "export_pack_leaf_issued")
        assert len(leaf_rows) == 1, f"{len(leaf_rows)} issuance rows for one build — the seam's write moved"
        assert leaf_rows[0].fields["render_bound_id"] == 9, leaf_rows[0].fields

        session = core.factory()
        try:
            leaf_id = max(row.id for row in session.query(AuditEvent).all())
        finally:
            session.close()
        assert leaf_id > 9, f"the ledger high water is {leaf_id}, inside the span the bounded walk refused"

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
# 5. the ceiling claim on the PostgreSQL door (root §9: a door-OFF count is not evidence here)
# -------------------------------------------------------------------------------------------


@pytest.mark.skipif(
    not os.environ.get(PG_URL_ENV),
    reason=f"these cells need a scratch PostgreSQL in {PG_URL_ENV} (the door-ON face; #614, #650)",
)
class TestLedgerCeilingPostgresql:
    """Groups 1 and 3 again, on the engine the estate runs.

    The pack road reads through `revocation_read.bounded_read` under the `siem/export-pack-mint` site
    label, so at this seam the SQLite cells are one face of a two-face claim: the ceiling statement, the
    bound it is read under, and the number's relationship to the row this build writes all have to hold
    where `LIMIT` is answered by PostgreSQL rather than by SQLite.

    The ledger is deliberately built so the ceiling (8) is NOT one of the two ids a cell asks for (1 and
    6): a manifest field that carried the request would say 6 or 1 here, and a field computed by the
    capture says 8.
    """

    @pytest.fixture
    def pg(self, tmp_path, ca, monkeypatch):
        """The armed core on the door, and the paths a cell looks at afterwards. Teardown disposes."""
        monkeypatch.setenv("VENYA_SIEM_EXPORT_ENABLED", "true")
        engine, client = _pg_stack(ca)
        try:
            yield SimpleNamespace(
                client=client,
                ca=ca,
                engine=engine,
                pack_root=SURF.pack_root(ca.ca_dir),
                tmp=tmp_path,
            )
        finally:
            engine.dispose()

    def _mint(self, pg, destination, first_id, last_id):
        """One build, with every statement it sent to PostgreSQL kept beside it.

        The witness is the engine's own `before_cursor_execute` hook — the shape F-6's hand run used — so
        what a cell reads is the statement the driver received, not the ORM call that asked for it.
        """
        seen: list[str] = []

        def _watch(conn, cursor, statement, *args):
            seen.append(" ".join(statement.split()))

        event.listen(pg.engine, "before_cursor_execute", _watch)
        try:
            resp = _post(pg.client, destination=destination, first_id=first_id, last_id=last_id)
        finally:
            event.remove(pg.engine, "before_cursor_execute", _watch)
        return resp, seen

    def test_the_door_computes_the_ceiling_and_the_mint_lands(self, pg):
        """(a) the mint succeeds and (b) the stated ceiling is the capture's own number.

        Both facts come from the artifact, not from the caller: `requested_last_id` is the ask (6) and
        `ledger_ceiling_at_capture` is the engine's high water (8). Group 1's empty-ledger null and
        above-ceiling shapes are the SQLite face of the same field, held there unchanged.
        """
        resp, _seen = self._mint(pg, "pg-computed", 1, 6)
        assert resp.status_code == 201, resp.text
        manifest = read_manifest(pg.pack_root / "pg-computed")

        assert manifest["ledger_ceiling_at_capture"] == PG_CEILING, manifest["ledger_ceiling_at_capture"]
        assert (manifest["requested_first_id"], manifest["requested_last_id"]) == (1, 6)
        assert manifest["ledger_ceiling_at_capture"] not in (1, 6), "a stated ceiling of 8 is the engine's answer"
        admin = next(e for e in manifest["files"] if e["class"] == "administrative")
        assert (admin["first_id"], admin["last_id"], admin["row_count"]) == (2, 5, 2), admin

    def test_the_ceiling_is_read_under_a_bound_and_before_this_build_writes(self, pg):
        """(c) the read is bounded, observed as a statement, and (b again) excludes its own disclosure row.

        Under READ COMMITTED every statement takes its own snapshot, so this is the face where
        "captured, not fetched later" is a live risk rather than a phrase: the row this request writes
        reaches id 9, and a ceiling read after it would state 9 instead of 8.
        """
        resp, seen = self._mint(pg, "pg-bounded", 1, 6)
        assert resp.status_code == 201, resp.text
        manifest = read_manifest(pg.pack_root / "pg-bounded")

        ceiling_reads = [s for s in seen if "ORDER BY audit_events.id DESC" in s]
        assert ceiling_reads, f"the ceiling never reached PostgreSQL as a statement: {seen}"
        for statement in ceiling_reads:
            assert "LIMIT" in statement.upper(), statement
            assert "OFFSET" not in statement.upper(), f"a paging offset on the ceiling read: {statement}"

        inserts = [s for s in seen if "INSERT INTO audit_events" in s]
        assert inserts, "this build wrote no disclosure row, so the ordering proved nothing"
        assert min(i for i, s in enumerate(seen) if s in ceiling_reads) < min(
            i for i, s in enumerate(seen) if "INSERT INTO audit_events" in s
        ), "the ceiling was read after this build's own row"
        assert manifest["ledger_ceiling_at_capture"] == PG_CEILING
        with pg.engine.connect() as probe:
            farthest = probe.execute(text("SELECT max(id) FROM audit_events")).scalar()
        assert farthest > PG_CEILING, "the pack's own row did not land past the stated ceiling"

    def test_a_span_beyond_the_ledger_is_answered_as_the_sqlite_door_answers_it(self, pg):
        """The paired negative (root §2), on the door and against the SQLite face beside it.

        The shipped posture for a range past the farthest row is not a new 4xx: it is a completed pack
        that states its own ceiling and a zero total (`test_an_above_ceiling_span_is_not_refused`,
        `test_a_span_entirely_above_the_ledger_states_the_span_and_the_ceiling`). This cell requires the
        same named answer here — 201, `total: 0`, class files at the empty-string digest, and the
        stated ceiling still the engine's high water. If the two doors ever disagree, the mismatch is
        reported rather than reconciled: that is a finding, not something to write around.
        """
        resp, _seen = self._mint(pg, "pg-beyond", 900000, 900001)
        assert resp.status_code == 201, resp.text
        at_the_door = read_manifest(pg.pack_root / "pg-beyond")

        assert at_the_door["ledger_ceiling_at_capture"] == PG_CEILING
        assert at_the_door["total"] == 0
        assert at_the_door["requested_first_id"] > at_the_door["ledger_ceiling_at_capture"]
        for entry in at_the_door["files"]:
            if entry["class"] is not None:
                assert entry["sha256"] == EMPTY_SHA256, entry
                assert (entry["first_id"], entry["last_id"]) == (None, None), entry

        # The same ask on the SQLite face, in the same cell, so a divergence cannot be filed as trivia.
        lite_dir = pg.tmp / "lite-same-ask"
        lite_dir.mkdir()
        lite_client = _build_app(pg.ca, _seed_ledger(lite_dir), gate=False)
        sqlite_resp = _post(lite_client, destination="lite-beyond", first_id=900000, last_id=900001)
        assert sqlite_resp.status_code == resp.status_code, (
            f"the doors answered an above-ceiling span differently: PostgreSQL {resp.status_code} vs "
            f"SQLite {sqlite_resp.status_code}"
        )
        at_sqlite = read_manifest(SURF.pack_root(pg.ca.ca_dir) / "lite-beyond")
        assert at_sqlite["ledger_ceiling_at_capture"] == SQLITE_CEILING, at_sqlite["ledger_ceiling_at_capture"]
        assert at_sqlite["total"] == at_the_door["total"], (at_sqlite["total"], at_the_door["total"])
        assert (at_sqlite["requested_first_id"] > at_sqlite["ledger_ceiling_at_capture"]) == (
            at_the_door["requested_first_id"] > at_the_door["ledger_ceiling_at_capture"]
        ), "one door called the span above its ledger and the other did not"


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

    def get_bind(self):
        # #921 H3: bounded_read refuses a bind that cannot answer its dialect — the stub
        # answers the way a real unit-suite session answers: SQLite, the inert clean
        # negative, which changes nothing this cell asserts.
        return SimpleNamespace(dialect=SimpleNamespace(name="sqlite"))

    def query(self, _model):
        return self

    def order_by(self, *_args):
        return self

    def limit(self, n):
        self._n = n
        return self

    def all(self):
        return []
