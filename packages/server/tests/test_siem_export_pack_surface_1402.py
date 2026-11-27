# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Leg 1829 — the Governance Export Pack's operator surface: the enable knob, the route, the roster (#1402).

The renderer (leg 1821) and the signing close (leg 1825) both shipped unreachable; this file is the arm's
last unbuilt piece and the gate that says so. Groups, each naming the failure it exists to make impossible:

1. **the enable knob is a live setting** (`O1480`, `R-3040` cl.4). The class-killing cell is
   `test_flipping_the_enable_key_changes_what_the_same_running_core_answers`: one client, one app, the
   environment varied BETWEEN requests, and both answers required. A suite that never varies the value
   proves nothing — that is how `max_retries` sat inert while green.
2. **the route, and the door it rides**. An armed build writes a signed pack the offline verifier accepts;
   a disabled one refuses with a reason and writes NO bytes (`R-2943` cl.1); an over-ceiling population
   reaches the caller in the shipped sentence, verbatim; and a caller the `require_admin` door refuses never
   reaches the handler at all — the negative is proven by an instrument that would have raised, not by a
   status code that a deleted gate would also produce.
3. **the anchor roster** (leg 1829's cell-2 amendment). Five behaviours, one per cell: self-heal to `1`,
   stable across repeats, `max+1` on rotation with retired rows untouched, ONE number under a concurrent
   first-write, and an honest `1` again where the key and its roster were regenerated together. Plus the
   posture the file must never change: `0600` roster inside the `0700` CA directory, and no mode widened.
4. **bounded reads, and a label that is load-bearing** (`R-3040` Q6, #603/#656, F-1826-e). Every page the
   build fetches carries the bound the walk asked for; the diff adds no `COUNT(*)` and no unbounded scan;
   and the mint arrives at `CAManager.generate_crl` labelled `siem/export-pack-mint` — the closure of the
   gap leg 1827 named, where the vocabulary entry stayed green with nothing passing it.
5. **docs agree with the parser** (`O1474`, `O1480`). Both approved key names are on the reference page in
   the spelling the parser actually reads, and the drift guard now reads both key tables.

No route in this file reaches a network, a guest or a real `/var/lib/venya`: the CA is a real throwaway
deployment CA minted by the shipped generator in a `tmp_path`, the ledger is SQLite, and the pack root is a
sibling of that temp CA directory.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import stat
import threading
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from core.siem_export_pack import MANIFEST_NAME, read_manifest, verify_export_pack
from cryptography.x509 import load_pem_x509_certificate
from fastapi import FastAPI
from fastapi.testclient import TestClient
from server import siem_export_pack_surface as SURF
from server import siem_export_sign as S
from server.ca import CAManager
from server.config import ServerConfig
from server.dependencies import get_backend, get_current_user, require_admin
from server.routes import admin as AL
from server.routes import admin as admin_routes
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

REPO = Path(__file__).resolve().parents[3]
ADMIN_SRC = REPO / "packages" / "server" / "src" / "server" / "routes" / "admin.py"
SURFACE_SRC = REPO / "packages" / "server" / "src" / "server" / "siem_export_pack_surface.py"
DEPLOYMENT_CONFIG = REPO / "docs" / "deployment-config.md"
SCHEMA_DOC = REPO / "docs" / "siem-audit-stream-schema.md"

ENABLE_KEY = S.SIEM_EXPORT_SIGN_ENV_KEYS["enabled"]
WINDOW_KEY = S.SIEM_EXPORT_SIGN_ENV_KEYS["capture_window_seconds"]

#: `R-2951` leaves `sign_export_pack` the product's one signing path, so neither the route nor the surface
#: may reach the step itself. Every entry is a bare identifier, because that is the shape `ast` stores:
#: `ast.Attribute.attr` and `ast.Name.id` hold one dot-free name, so the dotted literal `".sign("` this
#: guard used to carry could not match a single legal Python file (F-1830-1).
BANNED_SIGNING_NAMES = (
    "write_pack_signature",
    "export_pack_manifest_bytes",
    "generate_private_key",
    "sign_csr",
    "mint_ephemeral_signing_leaf",
)
#: The signing METHOD, matched on any read of that attribute name, whether or not the value is then
#: called. `EphemeralSigningLeaf.sign` is shipped in `siem_export_sign.py`, so `leaf.sign(payload)` is the
#: bypass this refuses — and so is `handle = leaf.sign` followed by `handle(payload)`, which hands the
#: signing step to a name the call site does not show (F-1832-1). A `manifest.sig` or `pack.signature` read
#: is a digest field under a different name, and stays legal.
#: Marked residual: a name built from a string, `getattr(leaf, "sign")(b"x")`, is not an attribute read, so
#: no attribute match sees it. That hole is left open on purpose — the guard is an AST match, not a prose
#: grep, and a prose grep is the F-1830-1 shape this file exists to avoid.
BANNED_SIGNING_METHODS = ("sign",)

#: One plant per entry — the reach as a later leg would really write it — plus the vocabulary the guard
#: must leave alone. F-1830-1 is what six entries with zero plant proofs looks like (root §2).
PLANTED_SIGNING_REACHES = (
    ("write_pack_signature", "def _trap(manifest, leaf):\n    return write_pack_signature(manifest, leaf)\n"),
    ("export_pack_manifest_bytes", "def _trap(manifest):\n    return export_pack_manifest_bytes(manifest)\n"),
    ("generate_private_key", "def _trap(keys):\n    return keys.generate_private_key()\n"),
    ("sign_csr", "def _trap(ca, request):\n    return ca.sign_csr(request)\n"),
    ("mint_ephemeral_signing_leaf", "def _trap(ca, anchor):\n    return mint_ephemeral_signing_leaf(ca, anchor)\n"),
    ("sign", "def _trap(leaf):\n    return leaf.sign(b'planted')\n"),
    ("sign", "def _trap(leaf):\n    handle = leaf.sign\n    return handle(b'x')\n"),
    ("sign", "def _trap(key):\n    fn = key.sign\n    return fn(b'y')\n"),
)
PLANTED_LEGAL_VOCABULARY = (
    ("the shipped close, by name", "def _close(manifest, leaf):\n    return sign_export_pack(manifest, leaf)\n"),
    ("public digest fields", "def _digest(manifest, pack):\n    return manifest.sig, pack.signature\n"),
    ("the banned words as prose", "def _prose():\n    return \"leaf.sign(b'x') is prose here\"\n"),
)


def _signing_reaches(source: str) -> list[str]:
    """Which banned signing reaches `source` makes, read off its AST and never off its prose."""
    tree = ast.parse(source)
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    attrs = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    hits = [name for name in BANNED_SIGNING_NAMES if name in names or name in attrs]
    return hits + [method for method in BANNED_SIGNING_METHODS if method in attrs]


CA_PASSPHRASE = "test-pack-surface-passphrase-" + "x" * 24  # synthetic dev-test literal, never a live value
TS = datetime(2026, 11, 23, 1, 0, 0, tzinfo=UTC)

ADMIN_CALLER = {"user_id": "surface-admin", "caller": "admin", "plane": "machine"}


# -------------------------------------------------------------------------------------------
# harness
# -------------------------------------------------------------------------------------------


@pytest.fixture
def ca(tmp_path, monkeypatch) -> CAManager:
    """A REAL throwaway deployment CA, minted by the shipped generator, in a 0700 directory."""
    monkeypatch.setenv("VENYA_CA_KEY_PASSPHRASE", CA_PASSPHRASE)
    manager = CAManager(str(tmp_path / "ca"))
    manager.initialize()
    return manager


def _seed_ledger(tmp_path, ids: tuple[int, ...] = (3, 6, 9), event_type: str = "user_created"):
    """SQLite ledger with the given ids, and a session factory the harness can hand out freely."""
    from core.iam.models import AuditEvent, Base

    engine = create_engine(f"sqlite:///{tmp_path / 'surface.db'}")

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _rec):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    session = factory()
    for rid in ids:
        session.add(AuditEvent(id=rid, event_type=event_type, user_id="u-1", fields={"n": rid}, timestamp=TS))
    session.commit()
    session.close()
    return factory


def _build_app(ca, factory, *, gate: bool):
    """The admin router on a temp core. `gate=True` leaves `require_admin` REAL.

    With the gate left in place the only thing a request can be is refused by the door, which is what the
    refusal cell needs: an overridden `require_admin` cannot distinguish "the door refused" from "the route
    was never guarded".
    """
    app = FastAPI()
    backend = MagicMock()
    backend.get_session.side_effect = lambda: factory()
    app.state.backend = backend
    app.state.ca_manager = ca
    app.state.config = ServerConfig(recovery_code_pepper="test-pepper-unused", ca_dir=str(ca.ca_dir))
    app.include_router(admin_routes.router, prefix="/api/v1")
    if not gate:
        app.dependency_overrides[require_admin] = lambda: ADMIN_CALLER
        app.dependency_overrides[get_current_user] = lambda: ADMIN_CALLER
        app.dependency_overrides[get_backend] = lambda: backend
    return TestClient(app, raise_server_exceptions=False)


@pytest.fixture
def core(tmp_path, ca, monkeypatch):
    """An armed core with a three-row ledger, and the paths a cell wants to look at afterwards."""
    monkeypatch.setenv(ENABLE_KEY, "true")
    factory = _seed_ledger(tmp_path)
    return SimpleNamespace(
        client=_build_app(ca, factory, gate=False),
        ca=ca,
        factory=factory,
        tmp=tmp_path,
        ca_dir=Path(ca.ca_dir),
        pack_root=SURF.pack_root(ca.ca_dir),
    )


def _post(client, **body):
    payload = {"selected_classes": ["administrative", "security"]}
    payload.update(body)
    return client.post("/api/v1/admin/export-pack", json=payload)


def _modes(root: Path) -> dict[str, int]:
    return {str(p): stat.S_IMODE(p.stat().st_mode) for p in (root, root / "ca.crt", root / "ca.key")}


def _export_pack_rows(factory, event_type: str = "export_pack_built") -> list:
    """The disclosure rows the route wrote, with `fields` decoded.

    The column is `Text` and the model holds a `@validates` hook that `json.dumps` a dict on assignment, so
    setting `row.fields = json.loads(...)` would re-serialize it straight back to a string. The sibling
    lifecycle suite reads without mutating for the same reason (`test_lifecycle_audit_events._f`); this
    helper returns plain decoded views instead of ORM objects.
    """
    from core.iam.models import AuditEvent

    session = factory()
    try:
        found = session.query(AuditEvent).filter(AuditEvent.event_type == event_type).all()
        return [
            SimpleNamespace(
                event_type=e.event_type,
                user_id=e.user_id,
                fields=json.loads(e.fields) if isinstance(e.fields, str) else e.fields,
            )
            for e in found
        ]
    finally:
        session.close()


def _ledger_count(factory) -> int:
    from core.iam.models import AuditEvent

    session = factory()
    try:
        return session.query(AuditEvent).count()
    finally:
        session.close()


# -------------------------------------------------------------------------------------------
# 1. the enable knob is a setting, not a constant and not an import-time snapshot
# -------------------------------------------------------------------------------------------


class TestEnableKnob:
    def test_the_arm_ships_disabled_and_the_block_holds_both_approved_names(self):
        assert S.SiemExportSignSettings().enabled is False, "the pack arm must not be armed by default"
        assert ENABLE_KEY == "VENYA_SIEM_EXPORT_ENABLED"
        assert WINDOW_KEY == "VENYA_SIEM_EXPORT_CAPTURE_WINDOW_SECONDS"

    def test_flipping_the_enable_key_changes_what_the_same_running_core_answers(self, tmp_path, ca, monkeypatch):
        """`R-3040` cl.4's class-killing cell, run against the route rather than asserted in prose.

        One client, one app object, one database: the ONLY thing varied is the environment between two
        identical requests. Disabled answers 409 and writes nothing; armed, the same request writes a pack.
        A build that read `enabled` at import would answer the same both times, and this cell is red —
        which is the whole reason `max_retries` is named in the law.
        """
        factory = _seed_ledger(tmp_path)
        client = _build_app(ca, factory, gate=False)
        monkeypatch.delenv(ENABLE_KEY, raising=False)
        first = _post(client, destination="live-knob")
        assert first.status_code == 409, first.text
        assert not (SURF.pack_root(ca.ca_dir) / "live-knob").exists(), "a disabled arm wrote bytes anyway"

        monkeypatch.setenv(ENABLE_KEY, "true")
        second = _post(client, destination="live-knob")
        assert second.status_code == 201, second.text
        assert (SURF.pack_root(ca.ca_dir) / "live-knob" / MANIFEST_NAME).is_file()

    def test_the_capture_window_is_read_at_the_build_too(self, core, monkeypatch):
        """The other `O1480` name, varied on a running core: a window nothing can satisfy refuses every pack.

        The value is read inside the shipped close, so the change takes effect on the NEXT request with no
        restart — and a stale-window refusal arrives in the product's own words, not a route paraphrase.
        """
        assert _post(core.client, destination="window-open").status_code == 201
        monkeypatch.setenv(WINDOW_KEY, "-1")
        refused = _post(core.client, destination="window-negative")
        assert refused.status_code == 503, refused.text
        assert WINDOW_KEY in refused.text, "the refusal has to name the key the operator set"
        assert not (core.pack_root / "window-negative" / MANIFEST_NAME).exists()

    @pytest.mark.parametrize(
        "spelling",
        ["1", "true", "TRUE", "Yes", " on "],
    )
    def test_the_accepted_on_spellings_arm_it(self, core, monkeypatch, spelling):
        monkeypatch.setenv(ENABLE_KEY, spelling)
        assert _post(core.client, destination=f"on-{abs(hash(spelling))}").status_code == 201

    def test_a_value_the_parser_cannot_read_refuses_by_name_rather_than_guessing(self, core, monkeypatch):
        """The inert-knob half #2: a typo'd value must not silently mean the default, and must not be a 500.

        A settings fault is a deployment fault — the shipped class for those is 503 with the reason, the
        same split `routes/admin_certs.py` draws between "this core cannot serve it" and "you asked badly".
        """
        monkeypatch.setenv(ENABLE_KEY, "maybe")
        refused = _post(core.client, destination="typo")
        assert refused.status_code == 503, refused.text
        assert (
            ENABLE_KEY in refused.text and "maybe" in refused.text
        ), "the refusal must name the key the operator mistyped"
        assert not (core.pack_root / "typo").exists()

    def test_the_capture_window_default_is_the_shipped_ceiling_imported_not_restated(self):
        from server.revocation_snapshot import REVOCATION_SNAPSHOT_MAX_AGE_SECONDS

        assert S.SiemExportSignSettings().capture_window_seconds == float(REVOCATION_SNAPSHOT_MAX_AGE_SECONDS)


# -------------------------------------------------------------------------------------------
# 2. the route
# -------------------------------------------------------------------------------------------


class TestRoute:
    def test_an_armed_build_writes_a_signed_pack_the_offline_verifier_accepts(self, core):
        from server.siem_export_sign import verify_export_pack_at_T

        resp = _post(core.client, destination="armed")
        assert resp.status_code == 201, resp.text
        body = resp.json()
        assert body["total"] == 7, "span 3..9 is 7 ids (R-3040 Q6: span, never a row count)"
        assert body["first_id"] == 3 and body["last_id"] == 9
        assert body["anchor_generation"] == 1
        assert body["revoked_population_complete"] is True
        pack = core.pack_root / "armed"
        assert verify_export_pack(pack) == [], verify_export_pack(pack)
        anchor = load_pem_x509_certificate((pack / S.ANCHOR_FILE).read_bytes())
        assert (
            verify_export_pack_at_T(pack, trusted_anchor_sha256=CAManager.compute_fingerprint(anchor)) == []
        ), "a pack the route built must verify at T with the fingerprint the operator recorded"

    def test_the_response_names_no_key_material(self, core):
        """The body is digests and a path: nothing here can carry a private half or a DER blob.

        The leaf and the CRL ride INSIDE the pack as files the manifest covers; the response states where
        they are and what they hash to, and a cell holds that line because a future 'convenience' field
        that inlines the bytes would be a disclosure at a new surface.
        """
        body = _post(core.client, destination="shape").json()
        text = json.dumps(body)
        assert "PRIVATE KEY" not in text and "BEGIN " not in text
        assert set(body) == {
            "pack_path",
            "total",
            "first_id",
            "last_id",
            "anchor_cert_sha256",
            "anchor_generation",
            "capture_instant",
            "revoked_population",
            "revoked_population_complete",
            "files",
        }, f"the response grew a field: {sorted(body)}"
        for entry in body["files"]:
            assert set(entry) == {"name", "sha256", "event_class", "first_id", "last_id"}, entry
            assert len(entry["sha256"]) == 64, "a digest field stopped being a digest"

    def test_a_disabled_build_refuses_with_a_reason_and_writes_no_bytes(self, core, monkeypatch):
        monkeypatch.delenv(ENABLE_KEY)
        resp = _post(core.client, destination="dark")
        assert resp.status_code == 409, resp.text
        assert admin_routes.REFUSE_PACK_DISABLED in resp.text
        assert ENABLE_KEY in resp.text, "the refusal has to name the knob to turn"
        assert not (core.pack_root / "dark").exists(), "zero bytes is never an answer, and here not even a directory"

    def test_the_pack_lands_at_the_stated_modes_through_the_route(self, core, monkeypatch):
        """F-1823-a must not return through a route path: the modes are stated, not inherited.

        The build is run under `umask 0o000`, the shape that turns any `mkdir(mode=…)`/`open(mode=…)`
        into a wider artifact, and the CA directory's own posture is checked before and after — the pack
        surface gets 0700/0600 and the CA keeps what it already had.
        """
        before = _modes(core.ca_dir)
        old_umask = os.umask(0o000)
        try:
            assert _post(core.client, destination="modes").status_code == 201
        finally:
            os.umask(old_umask)
        pack = core.pack_root / "modes"
        assert stat.S_IMODE(pack.stat().st_mode) == 0o700
        for path in pack.rglob("*"):
            if path.is_file():
                assert stat.S_IMODE(path.stat().st_mode) == 0o600, path
        assert _modes(core.ca_dir) == before, "a pack build touched the CA directory's posture"

    def test_an_over_ceiling_population_is_refused_in_the_shipped_words(self, core, monkeypatch):
        """The close's ceiling refusal reaches the caller verbatim — no softer route sentence (`R-2943` cl.1)."""
        monkeypatch.setattr("server.routes.executors.MAX_CRL_ENTRIES", 1)
        session = core.factory()
        from core.iam.models import ExecutorCertRevocation

        for serial in (0x11, 0x22, 0x33):
            session.add(ExecutorCertRevocation(serial_number=f"{serial:016X}", reason="probe", revoked_at=TS))
        session.commit()
        session.close()

        resp = _post(core.client, destination="ceiling")
        assert resp.status_code == 409, resp.text
        detail = resp.json()["detail"]
        assert "export pack refused" in detail and "ceiling" in detail, detail
        assert not (core.pack_root / "ceiling" / MANIFEST_NAME).exists(), "a truncation is not a pack"

    def test_a_non_admin_caller_is_refused_by_the_door_and_the_handler_never_runs(self, tmp_path, ca, monkeypatch):
        """The paired negative root §2 asks for, on the REAL gate with the handler instrumented.

        A cell that only asserts `403` would also pass on a route that had no gate at all and returned 403
        for some other reason, so this asserts the door's own shipped sentence AND that the build function
        was never entered.
        """
        monkeypatch.setenv(ENABLE_KEY, "true")
        factory = _seed_ledger(tmp_path)
        client = _build_app(ca, factory, gate=True)  # require_admin is live; no admin role row exists
        calls: list[str] = []

        def _spy(**kwargs):
            calls.append("reached")
            raise AssertionError("the handler ran behind the door")

        # Patched on the SURFACE module, not on `admin_routes`: the handler imports it at call time (see
        # the note in the pack block), so an attribute on the route module would not be the one reached.
        monkeypatch.setattr(SURF, "build_export_pack", _spy)
        resp = client.post(
            "/api/v1/admin/export-pack",
            json={"selected_classes": ["administrative"]},
            headers={"X-Not-A-Credential": "1"},
        )
        assert resp.status_code in (401, 403), resp.text
        # The DOOR's own sentences, imported from neither: these are the shipped strings, so a route that
        # refused for an invented reason would not satisfy this cell.
        assert resp.json()["detail"] in {
            "Missing authentication token",
            "Invalid or expired token",
            "Admin permission required",
            "Admin role not found",
        }, resp.text
        assert calls == [], "the build ran for a caller the gate should have stopped"

    def test_the_only_way_in_is_the_door(self):
        """Structural half: the mounted route's dependency tree carries `require_admin`, nothing else.

        The behavioural cell above can be satisfied by an accident; this one cannot — it reads the mounted
        dependants and fails the moment the guard is dropped from the signature, which is precisely how a
        later "make it callable from the CLI too" edit would open the surface.
        """
        from fastapi.routing import APIRoute

        def _guards(dependants):
            found = []
            for dep in dependants:
                marker = getattr(dep.call, "_venya_guard", None)
                if marker:
                    found.append(marker)
                found.extend(_guards(dep.dependencies))
            return found

        route = next(
            r for r in admin_routes.router.routes if isinstance(r, APIRoute) and r.path == "/admin/export-pack"
        )
        assert "admin" in _guards(route.dependant.dependencies), "the pack route lost the admin door"

    def test_the_request_accepts_no_generation_and_the_surface_supplies_the_number(self, core):
        """Cell 2's amendment, both halves: the field does not exist, and a body carrying it dies at the schema.

        A caller that could name its own generation could stamp a pack under a number its fingerprint does
        not hold, and the auditor's cross-check would be reading a claim the request invented.
        """
        assert set(admin_routes.AdminExportPackRequest.model_fields) == {
            "selected_classes",
            "first_id",
            "last_id",
            "destination",
        }
        resp = _post(core.client, destination="injected", anchor_generation=99)
        assert resp.status_code == 422, resp.text
        assert not (core.pack_root / "injected").exists()
        # And the number the pack carries came from the roster, not from anywhere else:
        body = _post(core.client, destination="from-roster").json()
        assert body["anchor_generation"] == SURF.read_anchor_roster(core.ca_dir)[body["anchor_cert_sha256"]]

    def test_a_destination_taken_refusal_records_its_own_refusal_row(self, core):
        """Estate bug 2: the 409 the caller read was invisible in the trail.

        The refusal helper's docstring names `REFUSE_PACK_DESTINATION_TAKEN` among the reasons it records,
        but at `4529cebd` this road raised `HTTPException` straight from `_export_pack_destination` and never
        reached the helper, so the ledger kept no sign an officer asked for a pack and was refused. This cell
        is the estate shape — a completed pack at a destination, one POST at the same destination —
        and its assertion is the NEW row, not the answer the caller already gets.
        """
        assert _post(core.client, destination="recorded").status_code == 201
        before = _ledger_count(core.factory)
        refused_before = len(_export_pack_rows(core.factory, "export_pack_refused"))

        resp = _post(core.client, destination="recorded")
        assert resp.status_code == 409, resp.text
        assert admin_routes.REFUSE_PACK_DESTINATION_TAKEN in resp.text

        rows = _export_pack_rows(core.factory, "export_pack_refused")
        assert len(rows) == refused_before + 1, (
            f"the destination-taken 409 wrote {len(rows) - refused_before} refusal rows; the trail cannot "
            f"answer whether an officer asked, because the road bypassed _export_pack_refusal"
        )
        fields = rows[-1].fields
        assert fields["reason"] == admin_routes.REFUSE_PACK_DESTINATION_TAKEN, fields
        assert fields["outcome"] == "refused", fields
        assert fields["pack_written"] is False, fields
        assert fields["destination"] == "recorded", fields
        assert _ledger_count(core.factory) == before + 1, "the refusal wrote other rows than its own"

    def test_the_destination_taken_answer_stays_the_bytes_it_shipped(self, core):
        """Negative A: the fix is the row, never the response the operator reads.

        The 409 body is the sentence an officer acts on, and it names the destination and the manifest, so a
        rewrite here would be a second change nobody asked for. Pinned as the whole detail string, at the two
        destination arms that reach this road: an explicit name and the span-derived default.
        """
        manifest = f"{admin_routes.REFUSE_PACK_DESTINATION_TAKEN}: "
        assert _post(core.client, destination="pinned").status_code == 201
        taken = _post(core.client, destination="pinned")
        assert taken.status_code == 409, taken.text
        detail = taken.json()["detail"]
        assert detail.startswith(manifest), detail
        assert "its manifest.json is on disk" in detail, detail
        assert "Name another destination" in detail, detail

        # The default destination is the span directory, and it is refused by the same road with the same
        # shape: same status, same constant, same three sentences.
        assert _post(core.client, first_id=1, last_id=2).status_code == 201
        default_taken = _post(core.client, first_id=1, last_id=2)
        assert default_taken.status_code == 409, default_taken.text
        default_detail = default_taken.json()["detail"]
        assert default_detail.startswith(manifest), default_detail
        assert "Name another destination" in default_detail, default_detail

    def test_each_refusal_road_writes_exactly_one_row(self, core, monkeypatch):
        """Negative C: routing one more road through the helper must not double-row any road.

        Two arms in one process: the knob-off refusal (already routed through the helper before this leg) and
        this leg's destination-taken refusal. Each answers once, each records once, and the reasons stay
        distinct — a road that wrote its neighbour's name would make the trail answer the wrong question.
        """
        assert _post(core.client, destination="counted").status_code == 201
        monkeypatch.delenv(ENABLE_KEY)
        disabled = _post(core.client, destination="counted")
        assert disabled.status_code == 409, disabled.text
        monkeypatch.setenv(ENABLE_KEY, "true")
        taken = _post(core.client, destination="counted")
        assert taken.status_code == 409, taken.text

        rows = _export_pack_rows(core.factory, "export_pack_refused")
        reasons = [row.fields["reason"] for row in rows]
        assert reasons == [
            admin_routes.REFUSE_PACK_DISABLED,
            admin_routes.REFUSE_PACK_DESTINATION_TAKEN,
        ], f"the two roads wrote {reasons!r}: expected one row each, in the order they were asked"
        assert not _export_pack_rows(core.factory, "export_pack_built")[
            1:
        ], "a refusal rode a disclosure row: the build above is the only success here"

    def test_repeating_a_destination_is_refused_rather_than_overwriting_a_signed_pack(self, core):
        pack = core.pack_root / "twice"
        assert _post(core.client, destination="twice").status_code == 201
        digest = hashlib.sha256((pack / MANIFEST_NAME).read_bytes()).hexdigest()
        resp = _post(core.client, destination="twice")
        assert resp.status_code == 409, resp.text
        assert admin_routes.REFUSE_PACK_DESTINATION_TAKEN in resp.text
        assert (
            hashlib.sha256((pack / MANIFEST_NAME).read_bytes()).hexdigest() == digest
        ), "the refusal rewrote it anyway"

    def test_a_malformed_disclosure_from_a_signing_step_is_a_409_in_its_own_words(self, core, monkeypatch):
        """F-1 at the HTTP face: an unmapped exception class is a 500, and a 500 is not a refusal.

        The route's own signing step passes `list(...)` comprehensions, so this is driven by replacing
        `ExportArtifacts` in `siem_export_sign` with one that hands the renderer `selected_classes=None` —
        the shape a future signing step could supply. Everything downstream is shipped: the real route, the
        real `render_export_pack` guard, the real `except ValueError` mapping.

        Before leg 1877 the guard called `sorted(None)`, raised `TypeError`, and the caller read an
        unmapped 500. The paired assertion is that no manifest was written: a refusal the reader can act
        on leaves no half-signed pack behind.
        """
        real = S.ExportArtifacts

        def bad_manifest(files, manifest):
            return real(files=files, manifest={**manifest, "selected_classes": None})

        monkeypatch.setattr(S, "ExportArtifacts", bad_manifest)
        resp = _post(core.client, destination="malformed")
        assert resp.status_code == 409, f"{resp.status_code}: {resp.text}"
        assert "is not a list of class names" in resp.json()["detail"], resp.text
        assert not (core.pack_root / "malformed" / MANIFEST_NAME).exists(), "a refusal wrote an index"

    def test_a_wrong_shape_roster_from_disk_is_a_409_and_not_a_500(self, core):
        """Source B at the HTTP face, and this shape IS reachable from shipped code.

        The roster is a file the build reads from the CA directory, so a damaged one needs no unusual
        caller: the route reaches it through `anchor_generation_for`. A `TypeError` from there escapes the
        route's `except ValueError` and the operator reads an unmapped 500 that names nothing; the repair
        is a file path, so the refusal has to state it.
        """
        (core.pack_root.parent / SURF.ANCHOR_ROSTER_NAME).write_text('["stale"]')
        (Path(core.ca_dir) / SURF.ANCHOR_ROSTER_NAME).write_text('["stale"]')
        resp = _post(core.client, destination="roster-shape")
        assert resp.status_code == 409, f"{resp.status_code}: {resp.text}"
        assert SURF.ANCHOR_ROSTER_NAME in resp.json()["detail"], resp.text
        assert not (core.pack_root / "roster-shape" / MANIFEST_NAME).exists()

    def test_a_successful_pack_writes_one_disclosure_row(self, core):
        """Leg 1880: taking a pack out is a disclosure, and a disclosure is an audit event.

        Ultra's dogfood run measured the shipped face: `POST /admin/export-pack` answered 201 and wrote
        321 rows out while `audit_events` stayed 623→623. Nothing recorded that an officer removed a
        signed copy of the ledger. This cell asserts the row exists, and that it carries the five things
        a later reader needs to answer who took what: actor, destination, classes, span bounds, count.
        """
        before = _ledger_count(core.factory)
        assert _post(core.client, destination="disclosed").status_code == 201
        rows = _export_pack_rows(core.factory)
        assert len(rows) == 1, f"a successful pack wrote {len(rows)} disclosure rows, expected exactly 1"
        row = rows[0]
        assert row.user_id == ADMIN_CALLER["user_id"], "the row must name the officer, not a service identity"
        assert row.fields["destination"] == "disclosed"
        assert row.fields["selected_classes"] == ["administrative", "security"]
        # 7, not 3: `manifest["total"]` is span-derived from the boundaries (`span_total(3, 9)`), while the
        # seeded ledger holds three rows. Asserting the span figure keeps this row reconcilable against the
        # pack it describes; leg 1877 item 3 is the open ruling question about that field's name, and the
        # audit row deliberately states the same value the manifest carries rather than inventing a third.
        assert row.fields["pack_total"] == 9 - 3 + 1, f"pack_total read {row.fields['pack_total']}"
        # The bounds are recorded AS GIVEN, which is the whole point of the row: an open request states an
        # open request rather than echoing the pack's own resolved span back as if the caller had asked for it.
        assert (
            row.fields["first_id"] is None and row.fields["last_id"] is None
        ), f"an unbounded request recorded {row.fields['first_id']}..{row.fields['last_id']}"
        bounded = _post(core.client, destination="bounded", first_id=3, last_id=9)
        assert bounded.status_code == 201
        bound_row = _export_pack_rows(core.factory)[-1]
        assert (bound_row.fields["first_id"], bound_row.fields["last_id"]) == (3, 9), bound_row.fields
        # 5 index entries = 2 rendered classes + the anchor, CRL and leaf the signing step carries; 2 is the
        # class count. Both are recorded because they answer different reconciliation questions.
        assert row.fields["class_files"] == 2, row.fields
        assert row.fields["files"] == 5, row.fields
        # Two successful builds above. Before `R-3137` a pack wrote exactly one ledger row, its disclosure
        # row; now each build also writes the issuance record for the signing leaf it minted, so the count is
        # four and it is still true that a pack writes nothing beyond its own two rows — never one per class
        # file, never one per page of the walk. The split is asserted by name so a third kind cannot hide in
        # a bare total.
        assert len(_export_pack_rows(core.factory)) == 2
        assert len(_export_pack_rows(core.factory, "export_pack_leaf_issued")) == 2
        assert _ledger_count(core.factory) == before + 4, (
            f"two packs wrote {_ledger_count(core.factory) - before} rows; each owes exactly its disclosure "
            "row and its issuance row (`R-3137`), and no other row at all"
        )

    def test_the_issuance_row_survives_the_route_rollback_on_the_dropped_buffer_road(self, core, monkeypatch):
        """`R-3137` C4c at the HTTP face: the record outlives the road that refuses it.

        The unit face proves the seam WROTE; only a real session proves it SURVIVED. This road raises
        `RuntimeError` (`siem_export_pack.py:323`), which the admin route does not catch — so `get_db`
        reaches its shipped `except Exception: session.rollback()` (`dependencies.py:101-103`). Before the
        seam commit the issuance row rode that transaction and was discarded with the pack; now the seam
        has already committed it, and the row is in the table whatever the caller reads. The status is
        asserted as it ships (500, an unmapped class) and NOT repaired: closing that 500 is `O1509`-shaped
        work for another leg, and this leg's claim is only that the key is recorded.

        The paired arm below is the same POST with the plant removed, so a refusal that deleted the row
        cannot pass here as an empty-table coincidence: the success road leaves two rows, the refusal road
        leaves exactly one.
        """
        import core.siem_export_pack as pack

        real_init = pack.SiemEmitter.__init__

        def _one_line_buffer(self, *, selected_classes, max_buffer_size, source_host):
            real_init(self, selected_classes=selected_classes, max_buffer_size=1, source_host=source_host)

        monkeypatch.setattr(pack.SiemEmitter, "__init__", _one_line_buffer)
        before = _ledger_count(core.factory)
        refused = _post(core.client, destination="dropped-at-http")
        assert refused.status_code == 500, f"{refused.status_code}: {refused.text}"
        assert not (core.pack_root / "dropped-at-http" / MANIFEST_NAME).exists(), "the refusal shipped bytes"

        rows = _export_pack_rows(core.factory, "export_pack_leaf_issued")
        assert len(rows) == 1, f"the rollback took the mint record with it: {len(rows)} rows survived"
        assert rows[0].user_id == ADMIN_CALLER["user_id"], rows[0]
        assert len(rows[0].fields["serial"]) == 16, rows[0].fields
        assert not _export_pack_rows(core.factory, "export_pack_built"), "a refused build wrote a disclosure row"
        assert _ledger_count(core.factory) == before + 1, "the refusal left other rows behind"

        # Restored by name, NOT `monkeypatch.undo()`: the `core` fixture armed the knob on this same
        # monkeypatch instance, so a full undo would also unset `VENYA_SIEM_EXPORT_ENABLED` and the paired
        # arm below would read 409 `REFUSE_PACK_DISABLED` — a refusal the cell would mistake for its own.
        monkeypatch.setattr(pack.SiemEmitter, "__init__", real_init)
        assert _post(core.client, destination="not-dropped").status_code == 201
        ok = _export_pack_rows(core.factory, "export_pack_leaf_issued")
        assert len(ok) == 2, f"the success road wrote {len(ok)} issuance rows; the plant was not the only mover"
        assert (
            len(_export_pack_rows(core.factory, "export_pack_built")) == 1
        ), "the paired arm never built a pack, so the cell above proves an empty table, not a refusal"

    def test_the_issuance_row_names_the_admin_the_door_admitted(self, core):
        """§1's instrument at the face that has an actor: the row's principal is the admin, never NULL.

        A unit test on `sign_export_pack` cannot catch a defaulted parameter, because the test itself
        supplies the argument. Only the route proves the identity travelled the whole way: door → route →
        `build_export_pack` → the seam. `ADMIN_CALLER["user_id"]` is the identity the fixture overrides
        `require_admin` with, so a row written with `NULL` here is a thread that dropped the actor.
        """
        assert _post(core.client, destination="who").status_code == 201
        rows = _export_pack_rows(core.factory, "export_pack_leaf_issued")
        assert len(rows) == 1, f"{len(rows)} issuance rows for one build"
        assert (
            rows[0].user_id == ADMIN_CALLER["user_id"]
        ), f"the issuance row named {rows[0].user_id!r}, not the officer the door admitted"
        fields = rows[0].fields
        assert set(fields) == {
            "serial",
            "not_after",
            "anchor_generation",
            "pack_dir",
            "render_bound_id",
            "ledger_ceiling_at_capture",
        }, f"the row grew a field: {sorted(fields)}"
        blob = json.dumps(fields)
        for forbidden in ("BEGIN ", "PRIVATE KEY", "ndjson"):
            assert forbidden not in blob, "pack material reached the issuance record"

    def test_the_issuance_row_sits_outside_the_pack_it_belongs_to(self, core):
        """C4c-2 on a real ledger: committing the row early must not move the pack's own span.

        The fixture seeds ids 3, 6 and 9, so the ceiling the surface reads before the mint is 9. The
        issuance row this build writes lands at a HIGHER id — and the walk, bounded by that ceiling, never
        sees it. `total` therefore stays 7 (span 3..9) exactly as it read before this leg, and the row's id
        is above every bound the manifest states. This is the same arithmetic
        `test_the_stated_ceiling_excludes_the_disclosure_row_the_pack_itself_writes` holds for the build
        row, re-run for the leaf row, because that posture has to be a property of the seam and not of one
        lucky row kind.
        """
        from core.iam.models import AuditEvent

        assert _post(core.client, destination="outside", first_id=3, last_id=9).status_code == 201
        manifest = read_manifest(core.pack_root / "outside")
        assert manifest["total"] == 7, f"the mint row entered its own pack's span: total {manifest['total']}"
        assert manifest["row_count"] == 3, manifest["row_count"]
        assert manifest["ledger_ceiling_at_capture"] == 9

        session = core.factory()
        try:
            leaf_row = session.query(AuditEvent).filter(AuditEvent.event_type == "export_pack_leaf_issued").one()
        finally:
            session.close()
        assert leaf_row.id > 9, f"the issuance row id {leaf_row.id} is inside the seeded span the pack read"
        for entry in manifest["files"]:
            if entry["last_id"] is not None:
                assert entry["last_id"] < leaf_row.id, entry
        body_rows = json.dumps(manifest["files"])
        assert "export_pack_leaf_issued" not in body_rows, "the issuance row rendered into its own pack"

    def test_the_revoke_path_still_refuses_a_pack_leaf_serial_by_membership(self, core):
        """C5(3), the no-op-200 criterion in the negative: `R-3137` stop list 1 held.

        The issuance row is a ledger row, not a credential, and the revoke route's default-deny is a
        MEMBERSHIP test against `admin_credentials` (`routes/admin.py`'s `#684` posture). This drives the
        real verb with the serial the seam just recorded and requires the shipped 403 — the same answer a
        serial the ledger says nothing about gets. A record home the revoke path could mistake for a
        revocable one is the defect stop list 1 names, and a 200 here would be that defect arriving.

        The paired arm revokes a serial that appears NOWHERE in the ledger, and must read identically: same
        status, same refusal constant. If the leaf row had become revocable, only the first arm would
        change, and the comparison is what catches it.
        """
        assert _post(core.client, destination="leaf-vs-revoke").status_code == 201
        leaf = _export_pack_rows(core.factory, "export_pack_leaf_issued")[0]
        minted = leaf.fields["serial"]

        minted_refusal = core.client.post("/api/v1/admin/certs/revoke", json={"serial": minted})
        unknown_refusal = core.client.post("/api/v1/admin/certs/revoke", json={"serial": "0badc0ffee000011"})
        assert minted_refusal.status_code == 403 == unknown_refusal.status_code, (
            minted_refusal.status_code,
            minted_refusal.text,
        )
        assert admin_routes.REFUSE_UNREGISTERED_ADMIN_CERT in minted_refusal.text
        assert minted_refusal.json()["detail"] == unknown_refusal.json()["detail"].replace(
            "0badc0ffee000011", minted
        ), "a pack leaf now revokes differently from an unknown serial: the home reads as revocable"

        # Nothing was written and nothing was audited — the route's own default-deny posture, unchanged.
        assert _export_pack_rows(core.factory, "admin_cert_revoked") == [], "the issuance row drove a revocation audit"
        session = core.factory()
        try:
            from core.iam.models import AdminCertRevocation

            assert session.query(AdminCertRevocation).count() == 0, "a revocation row for a pack leaf"
        finally:
            session.close()
        again = _export_pack_rows(core.factory, "export_pack_leaf_issued")
        assert len(again) == 1 and again[0].fields["serial"] == minted, "the revoke path altered the mint record"

    def test_the_truncation_refusal_and_its_ceiling_are_untouched_by_this_leg(self, core, monkeypatch):
        """C5(4), stop list 6: the cap and the refusal the pack road already shipped are byte-for-byte the same.

        `R-3137` adds a record at the mint and forbids widening the revocation road, so what proves the
        boundary is not a comment but the shipped answer: the same sentence, the same status, the same
        absence of a pack, and the ceiling still read from its one home rather than a second number this leg
        invented. The issuance row IS the one new fact on that road, asserted beside it so a reader sees the
        leg added a record and changed no refusal.
        """
        monkeypatch.setattr("server.routes.executors.MAX_CRL_ENTRIES", 1)
        session = core.factory()
        from core.iam.models import ExecutorCertRevocation

        for serial in (0x11, 0x22, 0x33):
            session.add(ExecutorCertRevocation(serial_number=f"{serial:016X}", reason="probe", revoked_at=TS))
        session.commit()
        session.close()

        resp = _post(core.client, destination="cap-unchanged")
        assert resp.status_code == 409, resp.text
        detail = resp.json()["detail"]
        assert "export pack refused" in detail and "ceiling" in detail and "truncation" in detail, detail
        assert "absence from a truncation is not absence of revocation" in detail, "the ruled sentence moved"
        assert not (core.pack_root / "cap-unchanged" / MANIFEST_NAME).exists(), "a truncation is not a pack"
        assert len(_export_pack_rows(core.factory, "export_pack_leaf_issued")) == 1
        assert not _export_pack_rows(core.factory, "export_pack_built")

    def test_the_issuance_record_is_written_before_the_build_row_on_the_road(self, core, monkeypatch):
        """The coverage boundary the ruling names, measured at the engine rather than asserted in a doc.

        Ordering claim: the mint is recorded BEFORE the render, so any road out of the build — including the
        ones that never reach the disclosure row — has already left the record behind. Statements are read
        off the engine, and the first `INSERT INTO audit_events` on a refused build is the leaf row.
        """
        from sqlalchemy import event as sa_event

        engine = core.factory().get_bind()
        statements: list[str] = []
        monkeypatch.setattr("server.routes.executors.MAX_CRL_ENTRIES", 1)
        session = core.factory()
        from core.iam.models import ExecutorCertRevocation

        for serial in (0x11, 0x22, 0x33):
            session.add(ExecutorCertRevocation(serial_number=f"{serial:016X}", reason="probe", revoked_at=TS))
        session.commit()
        session.close()

        def _watch(conn, cursor, statement, *args):
            statements.append(" ".join(statement.split()))

        sa_event.listen(engine, "before_cursor_execute", _watch)
        try:
            refused = _post(core.client, destination="order-truncation")
        finally:
            sa_event.remove(engine, "before_cursor_execute", _watch)
        assert refused.status_code == 409, refused.text
        inserts = [st for st in statements if st.startswith("INSERT INTO audit_events")]
        assert inserts, "no audit row was written, so the ordering proved nothing"
        leaf = _export_pack_rows(core.factory, "export_pack_leaf_issued")
        assert len(leaf) == 1, f"the truncation road recorded {len(leaf)} mints; expected 1"
        assert not _export_pack_rows(core.factory, "export_pack_built"), "a 409 wrote a disclosure row"
        assert len(_export_pack_rows(core.factory, "export_pack_refused")) == 1, "the refusal row is missing"

    def test_the_disclosure_row_is_enumerated_so_the_stream_carries_it(self):
        """The failure class this cell exists to make impossible.

        An event type that is not in `_EVENT_TYPE_CLASS` is SUPPRESSED by the emitter and only counted in
        the summary row, so a disclosure record that skips the enumeration would be written, verified by
        every route test above, and still never reach the collector. The doc/code agreement cell in
        `test_siem_class_map_1402.py` holds the whole vocabulary; this one names the two rows this leg adds
        and the class it rules for them: `security`, beside the other disclosure and refusal names.
        """
        from core.siem_stream import _EVENT_TYPE_CLASS

        assert _EVENT_TYPE_CLASS.get(AL.EXPORT_PACK_BUILT) == "security", "the disclosure row must ship on"
        assert _EVENT_TYPE_CLASS.get(AL.EXPORT_PACK_REFUSED) == "security", "a refusal is a security row"

    @pytest.mark.parametrize(
        ("setup", "expected_reason"),
        [
            pytest.param("disabled", admin_routes.REFUSE_PACK_DISABLED, id="knob-off"),
            pytest.param("dark-ca", "no_ca", id="ca-absent"),
        ],
    )
    def test_a_refused_pack_writes_the_refusal_shaped_row(self, core, monkeypatch, setup, expected_reason):
        """Failure arms write the row the sibling lifecycles write, not a third posture.

        The shape comes from `CORE_RESET_REFUSED`: `outcome: refused`, a reason, and the fact that no
        action rode the event. Refusals are recorded because "an officer asked for a disclosure and was
        refused" is the question a Security Officer answers during an incident, and the arm's own reason is
        what distinguishes a deployment that has not enabled the knob from a CA that is missing.
        """
        if setup == "disabled":
            monkeypatch.delenv(ENABLE_KEY)
            resp = _post(core.client, destination="dark")
            assert resp.status_code == 409
        else:
            core.client.app.state.ca_manager = None
            resp = _post(core.client, destination="noca")
            assert resp.status_code == 503
        rows = _export_pack_rows(core.factory, "export_pack_refused")
        assert len(rows) == 1, f"the refusal wrote {len(rows)} rows, expected 1"
        fields = rows[0].fields
        assert fields["outcome"] == "refused"
        if expected_reason is not None:
            assert expected_reason in str(fields["reason"]), fields
        assert not _export_pack_rows(core.factory, "export_pack_built"), "a refusal is not a disclosure"

    def test_the_disclosure_row_is_value_free(self, core):
        """Paired negative the R-3027 rule requires: the row names the disclosure, never its contents.

        The pack holds ledger rows, anchor bytes and a CRL; the audit row states ids, a name and counts.
        Copying a row value or a digest body into the trail would put the very material the pack carries
        into a table that is itself exported by the next pack.
        """
        assert _post(core.client, destination="quiet").status_code == 201
        fields = _export_pack_rows(core.factory)[0].fields
        assert set(fields) == {
            "destination",
            "selected_classes",
            "pack_total",
            "first_id",
            "last_id",
            "files",
            "class_files",
        }, f"the row grew a field: {sorted(fields)}"
        assert fields["first_id"] is None and fields["last_id"] is None
        blob = json.dumps(fields)
        for forbidden in ("BEGIN ", "PRIVATE KEY", "ndjson\n{"):
            assert forbidden not in blob, "pack material reached the audit trail"

    def test_an_interrupted_destination_is_rewritten_by_the_next_build(self, core):
        """The paired positive of the cell above: the guard is against replacing a PACK, not against retrying."""
        pack = core.pack_root / "half"
        (pack / "security.ndjson").parent.mkdir(parents=True, exist_ok=True)
        (pack / "security.ndjson").write_text('{"stale":true}\n')
        assert _post(core.client, destination="half").status_code == 201
        assert verify_export_pack(pack) == [], "the rebuild left an orphan row behind"

    @pytest.mark.parametrize("bad", ["../escape", "a/b", ".hidden", "-lead", "x" * 65])
    def test_a_destination_is_one_safe_directory_name(self, core, bad):
        resp = _post(core.client, destination=bad)
        assert resp.status_code == 422, f"{bad!r} was accepted"
        assert not any(p.exists() for p in [core.tmp / "escape"])

    def test_a_class_the_enumeration_does_not_name_is_refused_before_any_directory_exists(self, core):
        resp = _post(core.client, destination="bogus", selected_classes=["secuity"])
        assert resp.status_code == 422, resp.text
        assert "administrative" in resp.text, "the refusal should name the classes there are"
        assert not (core.pack_root / "bogus").exists()

    def test_a_backwards_span_dies_at_the_schema(self, core):
        resp = _post(core.client, destination="backwards", first_id=9, last_id=3)
        assert resp.status_code == 422, resp.text
        assert not (core.pack_root / "backwards").exists()

    def test_the_surface_holds_no_second_signing_path(self):
        """`R-2951`: one close. Grepped, because the claim is exactly the kind a later leg quietly breaks.

        The route and the surface may READ the anchor (it is public) and must not sign, mint a key, or
        write a signature; `sign_export_pack` stays the product's only signing path. F-1830-1 moved the
        refusal onto the AST shapes those steps actually have, and every entry answers for itself in
        `test_each_banned_word_reddens_when_planted` — an entry nobody has reddened is not a guard.
        """
        for path in (SURFACE_SRC, ADMIN_SRC):
            hits = _signing_reaches(path.read_text(encoding="utf-8"))
            assert not hits, f"{path.name} reached for the signing step directly: {hits}"
        surface = SURFACE_SRC.read_text(encoding="utf-8")
        assert "sign_export_pack(" in surface, "the surface stopped calling the shipped close at all"
        assert "render_export_pack(" not in surface, "a second render call would be a second pipeline"

    @pytest.mark.parametrize("scanned", ("surface", "route"))
    @pytest.mark.parametrize(("entry", "plant"), PLANTED_SIGNING_REACHES)
    def test_each_banned_word_reddens_when_planted(self, entry, plant, scanned):
        """The can-fail proof, one row per banned word — and one row per scanned file, as the cell runs.

        Nothing here writes to the venue: the plant is appended to the file's own text in memory and
        judged by the same function the cell above runs, which is what makes "it reddens" a measurement
        rather than an intention.
        """
        path = SURFACE_SRC if scanned == "surface" else ADMIN_SRC
        planted = path.read_text(encoding="utf-8") + plant
        assert _signing_reaches(planted) == [entry], f"{entry} planted in {path.name} stayed green"

    @pytest.mark.parametrize(("label", "plant"), PLANTED_LEGAL_VOCABULARY)
    def test_the_guard_leaves_the_shipped_vocabulary_alone(self, label, plant):
        """The other direction, so the repair is a call match and not a prose grep.

        `sign_export_pack` is the close the surface MUST call (asserted above), `sig` and `signature` are
        public digest fields, and a banned word named in a sentence is documentation. Reddening any of
        these would trade one dead entry for a dead file, which is how guards get deleted.
        """
        for path in (SURFACE_SRC, ADMIN_SRC):
            planted = path.read_text(encoding="utf-8") + plant
            assert _signing_reaches(planted) == [], f"{label} reddened {path.name}: {plant!r}"

    def test_the_pack_the_route_writes_is_the_pack_the_verifier_reads(self, core, monkeypatch):
        """End-to-end at the face a customer gets: route → bytes → offline verification, then a tamper."""
        from server.siem_export_sign import verify_export_pack_at_T

        body = _post(core.client, destination="tamper").json()
        pack = Path(body["pack_path"])
        anchor = load_pem_x509_certificate((pack / S.ANCHOR_FILE).read_bytes())
        trusted = CAManager.compute_fingerprint(anchor)
        assert verify_export_pack_at_T(pack, trusted_anchor_sha256=trusted) == []
        (pack / "administrative.ndjson").write_text('{"id":999,"event_type":"user_created"}\n')
        problems = verify_export_pack_at_T(pack, trusted_anchor_sha256=trusted)
        assert any("administrative.ndjson" in p and "sha256" in p for p in problems), problems


# -------------------------------------------------------------------------------------------
# 3. the anchor roster
# -------------------------------------------------------------------------------------------


class TestAnchorRoster:
    def fingerprint(self, ca) -> str:
        return S.capture_export_anchor(ca).sha256

    def test_a_ca_with_no_roster_stamps_generation_one(self, ca):
        """Clause 1 — the self-heal. A CA minted before this code existed gets an answer, not a task."""
        assert not (Path(ca.ca_dir) / SURF.ANCHOR_ROSTER_NAME).exists()
        assert SURF.anchor_generation_for(ca, self.fingerprint(ca)) == 1
        assert SURF.read_anchor_roster(ca.ca_dir) == {self.fingerprint(ca): 1}

    def test_an_empty_roster_object_also_stamps_one(self, ca):
        (Path(ca.ca_dir) / SURF.ANCHOR_ROSTER_NAME).write_text("{}")
        assert SURF.anchor_generation_for(ca, self.fingerprint(ca)) == 1

    def test_the_number_is_stable_across_repeated_packs_and_writes_nothing_after_the_first(self, ca):
        """Clause 2."""
        fp = self.fingerprint(ca)
        first = SURF.anchor_generation_for(ca, fp)
        roster_path = Path(ca.ca_dir) / SURF.ANCHOR_ROSTER_NAME
        bytes_after_first = roster_path.read_bytes()
        for _ in range(3):
            assert SURF.anchor_generation_for(ca, fp) == first
        assert roster_path.read_bytes() == bytes_after_first, "a read of the roster rewrote it"

    def test_a_rotated_ca_mints_the_next_number_and_never_touches_the_retired_row(self, ca, tmp_path, monkeypatch):
        """Clause 3: append-only. Rotation adds a generation; it does not renumber the old one."""
        old_fp = self.fingerprint(ca)
        assert SURF.anchor_generation_for(ca, old_fp) == 1
        # A re-issued CA in the same directory — what #505's re-issue path and a rotation both leave.
        monkeypatch.setenv("VENYA_CA_KEY_PASSPHRASE", CA_PASSPHRASE)
        Path(ca.ca_key_path).unlink()
        Path(ca.ca_cert_path).unlink()
        rotated = CAManager(str(tmp_path / "ca"))
        rotated.initialize()
        rotated_fp = self.fingerprint(rotated)
        assert rotated_fp != old_fp
        assert SURF.anchor_generation_for(rotated, rotated_fp) == 2
        roster = SURF.read_anchor_roster(tmp_path / "ca")
        assert roster == {old_fp: 1, rotated_fp: 2}, roster

    def test_two_builds_stamping_at_once_resolve_to_one_number(self, ca):
        """Clause 4, and the reason a plain open-for-append is not enough: both must answer `1`.

        A barrier puts both threads on the empty roster in the same instant; the `O_CREAT|O_EXCL` claim
        decides the writer and the loser re-reads. One row, one number, and no claim file left behind.
        """
        fp = self.fingerprint(ca)
        barrier = threading.Barrier(4)
        answers: list[int] = []
        lock = threading.Lock()

        def worker():
            barrier.wait()
            value = SURF.anchor_generation_for(ca, fp)
            with lock:
                answers.append(value)
            barrier.wait()

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        assert set(answers) == {1}, answers
        assert SURF.read_anchor_roster(ca.ca_dir) == {fp: 1}
        assert not (Path(ca.ca_dir) / SURF.ANCHOR_ROSTER_CLAIM_NAME).exists(), "the claim outlived its writer"

    def test_a_fresh_key_with_no_roster_honestly_stamps_one(self, ca, tmp_path, monkeypatch):
        """Clause 5: the roster is beside `ca.key`, so where the key dies the roster dies with it.

        A reinstall that regenerates the CA re-lays `/var/lib/venya/ca` (`O1373`), and the drafter's answer
        is that the fresh CA is a new generation-1 story rather than a re-anchored old one. This asserts the
        placement that makes it true, not just the number: the roster's directory IS the CA directory.
        """
        roster = Path(ca.ca_dir) / SURF.ANCHOR_ROSTER_NAME
        assert roster.parent == Path(ca.ca_dir)
        assert Path(ca.ca_key_path).parent == roster.parent, "the roster moved away from the key it describes"
        before = self.fingerprint(ca)
        assert SURF.anchor_generation_for(ca, before) == 1
        # A reinstall that regenerates the key re-lays the whole CA directory (drafter §4, `O1373`): the
        # roster goes with it, and the fresh anchor is a generation-1 story, not a renumbered old one.
        roster.unlink()
        Path(ca.ca_key_path).unlink()
        Path(ca.ca_cert_path).unlink()
        monkeypatch.setenv("VENYA_CA_KEY_PASSPHRASE", CA_PASSPHRASE)
        reinstalled = CAManager(str(tmp_path / "ca"))
        reinstalled.initialize()
        after = self.fingerprint(reinstalled)
        assert after != before
        assert SURF.anchor_generation_for(reinstalled, after) == 1
        assert SURF.read_anchor_roster(tmp_path / "ca") == {after: 1}, "the resurrected roster kept a dead anchor"

    def test_the_roster_is_owner_only_and_no_mode_is_widened_on_the_way(self, ca, monkeypatch):
        before = _modes(Path(ca.ca_dir))
        assert before[str(Path(ca.ca_dir))] == 0o700
        old_umask = os.umask(0o000)
        try:
            SURF.anchor_generation_for(ca, self.fingerprint(ca))
            SURF.anchor_generation_for(ca, "d" * 64)
        finally:
            os.umask(old_umask)
        roster = Path(ca.ca_dir) / SURF.ANCHOR_ROSTER_NAME
        assert stat.S_IMODE(roster.stat().st_mode) == 0o600, "the roster carries the deployment's anchor history"
        assert stat.S_IMODE(Path(ca.ca_dir).stat().st_mode) == 0o700
        assert _modes(Path(ca.ca_dir)) == {
            **before,
            str(Path(ca.ca_dir)): 0o700,
        }, "a stamp changed a mode it does not own"

    def test_the_roster_road_states_modes_only_at_create_and_touches_no_other_path(self):
        """The copy-out rule extended to the roster: a chmod here could widen the CA directory as easily
        as narrow a temp, and nothing on this road owns another path's mode.

        `ensure_pack_root` is the one allowed chmod, and it is narrow in both senses: it runs only on the
        branch that CREATED the directory, and it targets the pack root, which is this feature's own path —
        never the CA directory. The cell therefore walks the AST per function rather than blanket-banning,
        because a blanket ban would have been satisfied by deleting the mode-statement that keeps a
        `umask 000` core from publishing a world-writable disclosure directory.
        """
        tree = ast.parse(SURFACE_SRC.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.FunctionDef):
                continue
            calls = {
                getattr(n.func, "attr", None) or getattr(n.func, "id", None)
                for n in ast.walk(node)
                if isinstance(n, ast.Call)
            }
            if node.name == "ensure_pack_root":
                assert calls & {"chmod"}, "the pack root stopped stating its own mode"
                assert not calls & {"chown", "umask"}
                continue
            assert not calls & {"chmod", "lchmod", "chown", "umask"}, f"{node.name} touches a mode it does not own"
        whole = {
            getattr(n.func, "attr", None) or getattr(n.func, "id", None)
            for n in ast.walk(tree)
            if isinstance(n, ast.Call)
        }
        assert "fchmod" in whole, "the create-time pin is gone, so umask would own the roster mode"

    @pytest.mark.parametrize("damaged", ["not json", '["a", 1]', '{"aa": 0}', '{"aa": true}', '{"aa": "1"}'])
    def test_a_roster_that_cannot_be_read_refuses_rather_than_starting_the_numbering_again(self, ca, damaged):
        """The negative that keeps clause 1 honest: absent answers 1, UNREADABLE refuses.

        Treating a damaged roster as no roster is how two CAs end up both claiming generation 1, which is
        the one thing the append-only roster exists to make impossible.

        Leg 1877 narrowed the expected class to `ValueError`. This cell used to read
        `pytest.raises((ValueError, TypeError), …)`, which is why the wrong-shape roster could raise a
        class the admin route never maps and still leave the suite green: a negative that accepts either
        answer cannot see the difference, and the difference is the defect.
        """
        (Path(ca.ca_dir) / SURF.ANCHOR_ROSTER_NAME).write_text(damaged)
        with pytest.raises(ValueError, match="roster"):
            SURF.anchor_generation_for(ca, self.fingerprint(ca))

    @pytest.mark.parametrize("shape", ['["a", 1]', "5", '"aabb"', "null"], ids=["array", "int", "string", "null"])
    def test_a_roster_of_the_wrong_shape_refuses_naming_the_file_in_a_mapped_class(self, ca, shape):
        """Source B of F-1, leg 1877: a parsed-but-wrong-shape roster is a refusal the route can map.

        `anchor-roster.json` is host state on disk, not an argument a tidy caller controls — a truncated
        write, a hand edit, or an array-shaped file reaches the pack build. The sibling arm one line above
        already converts a roster that will not PARSE into a `ValueError` naming the path; only the
        parsed-but-not-an-object case escaped, as a `TypeError` the admin route does not catch. Each shape
        here asserts the refusal is a `ValueError` and states the path, because the path is the repair.
        """
        roster = Path(ca.ca_dir) / SURF.ANCHOR_ROSTER_NAME
        roster.write_text(shape)
        with pytest.raises(ValueError) as caught:
            SURF.anchor_generation_for(ca, self.fingerprint(ca))
        assert str(roster) in str(caught.value), "the refusal has to name the file to fix"
        assert not isinstance(caught.value, TypeError)

    def test_a_claim_another_build_still_holds_refuses_naming_the_file(self, ca, monkeypatch):
        """The stuck-lock face, and it refuses rather than minting a second number.

        A fresh claim (mtime now) is a live writer, not residue, so nothing is broken and nothing is
        stamped: after the bound the caller gets the claim path, which is the whole repair.
        """
        (Path(ca.ca_dir) / SURF.ANCHOR_ROSTER_NAME).write_text("{}")
        (Path(ca.ca_dir) / SURF.ANCHOR_ROSTER_CLAIM_NAME).write_text("")
        monkeypatch.setattr(SURF, "ROSTER_CLAIM_ATTEMPTS", 2)
        monkeypatch.setattr(SURF, "ROSTER_CLAIM_POLL_SECONDS", 0)
        with pytest.raises(ValueError, match=re.escape(SURF.ANCHOR_ROSTER_CLAIM_NAME)):
            SURF.anchor_generation_for(ca, self.fingerprint(ca))
        assert SURF.read_anchor_roster(ca.ca_dir) == {}, "the refusal still appended a row"

    def test_a_stale_claim_is_broken_and_the_stamp_still_succeeds(self, ca):
        """The other half: a claim left by a killed build must not wedge the arm forever (#478's lesson)."""
        claim = Path(ca.ca_dir) / SURF.ANCHOR_ROSTER_CLAIM_NAME
        claim.write_text("")
        os.utime(claim, (0, 0))
        assert SURF.anchor_generation_for(ca, self.fingerprint(ca)) == 1
        assert not claim.exists()


# -------------------------------------------------------------------------------------------
# 4. bounded reads, and the mint label that must stay alive
# -------------------------------------------------------------------------------------------


class TestBoundedReadDiscipline:
    def test_every_page_the_walk_asks_for_is_a_bounded_keyset_read(self, tmp_path):
        """No `COUNT(*)`, no unbounded scan, and the bound is the one the renderer asked for."""
        factory = _seed_ledger(tmp_path, ids=tuple(range(1, 26)))
        session = factory()
        seen: list[tuple[int | None, int]] = []
        source = SURF.ledger_row_source(session)

        def fetch(after_id, limit):
            seen.append((after_id, limit))
            return source(after_id, limit)

        from core.siem_export_pack import render_export_pack

        out = tmp_path / "walk"
        render_export_pack(fetch=fetch, out_dir=out, selected_classes=("administrative",))
        assert seen, "the walk never asked for a page"
        assert all(limit > 0 for _, limit in seen), seen
        cursors = [cursor for cursor, _ in seen]
        assert cursors[0] is None and cursors[1:] == sorted(cursors[1:]), "the walk must advance its cursor"
        assert read_manifest(out)["total"] == 25, "the walk lost or invented rows"
        session.close()

    def test_the_route_itself_issues_no_statement_beyond_the_walk_and_the_mint(self, core, monkeypatch):
        """The whole road, counted: a build is the page walk, the CRL read, and nothing else.

        Statements are captured at the engine, so this measures the route's road rather than a reading of
        it. The bound is asserted ON the statements, which is what makes it a test and not a comment: a
        future "just fetch the actors too" query with no LIMIT shows up here red.
        """
        from sqlalchemy import event as sa_event

        engine = core.factory().get_bind()
        statements: list[str] = []

        def _watcher(conn, cursor, statement, *args):
            statements.append(statement)

        sa_event.listen(engine, "before_cursor_execute", _watcher)
        try:
            assert _post(core.client, destination="counted").status_code == 201
        finally:
            sa_event.remove(engine, "before_cursor_execute", _watcher)
        reads = [st for st in statements if st.strip().lower().startswith("select") and "pragma" not in st.lower()]
        assert reads, "the build read nothing, so the harness proved nothing"
        # Every row-set the pack road reads arrives bounded: the ledger page carries the LIMIT the walk
        # asked for, and so does the revocation fetch inside the shipped seam. `sqlite_master`/`PRAGMA`
        # chatter is the driver's own bookkeeping, not a product read.
        unbounded = [st for st in reads if "LIMIT" not in st.upper() and "sqlite_" not in st.lower()]
        assert not unbounded, f"an unbounded read is on the pack road: {unbounded[:1]}"
        assert any("audit_events" in st for st in reads), "the ledger page was not read at all"
        assert any("executor_cert_revocations" in st for st in reads), "the CRL mint did not ride its seam"

    def test_the_surface_and_the_route_add_no_query_of_their_own(self):
        """Grep-your-own-diff, stated as a cell so it re-runs at the next tip instead of living in a report.

        `db.query(` may appear here only inside the paged source (which carries the `limit`), and the
        aggregate functions that make a review route expensive must not appear at all.
        """
        for path in (SURFACE_SRC, ADMIN_SRC):
            source = path.read_text(encoding="utf-8")
            if path == ADMIN_SRC:
                source = source[source.index("# --- Governance Export Pack (#1402") :]
            assert ".count(" not in source, f"{path.name}: a count is an unbounded read"
            for match in re.finditer(r"\.all\(\)", source):
                window = source[max(0, match.start() - 400) : match.start()]
                assert ".limit(" in window, f"{path.name}: an .all() with no bound in sight"

    def test_the_mint_reaches_the_seam_under_the_pack_site_label(self, core, monkeypatch):
        """F-1826-e's liveness gap, closed: the vocabulary entry must have a caller that passes it.

        Leg 1827 found that deleting the `for_site(...)` scope from the mint road left the whole suite
        green, because nothing shipped reached it. This route does reach it, so the label is now observable
        where the read happens — and removing the scope reddens THIS cell rather than nothing.
        """
        from server import revocation_read

        seen: list[str] = []

        real_generate_crl = CAManager.generate_crl

        def spy(self, db_session, *args, **kwargs):
            seen.append(revocation_read.current_site())
            return real_generate_crl(self, db_session, *args, **kwargs)

        monkeypatch.setattr(CAManager, "generate_crl", spy)
        assert _post(core.client, destination="label").status_code == 201
        assert seen == [S.SIEM_EXPORT_PACK_MINT_SITE], seen

    def test_the_label_is_not_merely_a_string_in_a_closed_vocabulary(self):
        """The other half of the same gap: the call site passes the CONSTANT, and the constant is the label.

        A cell on the string alone survives a rename of the constant; this one does not.
        """
        assert S.SIEM_EXPORT_PACK_MINT_SITE == "siem/export-pack-mint"
        source = S.__file__ and Path(S.__file__).with_name(Path(__file__).name)  # noqa: F841 (docstring pin)
        sign_src = (REPO / "packages" / "server" / "src" / "server" / "siem_export_sign.py").read_text()
        assert f"with for_site({S.SIEM_EXPORT_PACK_MINT_SITE.split('/')[-1]!r})" not in sign_src
        assert "for_site(SIEM_EXPORT_PACK_MINT_SITE)" in sign_src, "the mint road stopped naming the constant"


# -------------------------------------------------------------------------------------------
# 5. docs and parser agree (O1474, O1480)
# -------------------------------------------------------------------------------------------


class TestDocsAgreeWithParser:
    def test_both_approved_keys_are_on_the_reference_in_the_spelling_the_parser_reads(self):
        page = DEPLOYMENT_CONFIG.read_text()
        assert ENABLE_KEY in page, "VENYA_SIEM_EXPORT_ENABLED is not on the configuration reference"
        assert WINDOW_KEY in page, "VENYA_SIEM_EXPORT_CAPTURE_WINDOW_SECONDS is not on the reference"

    def test_the_reference_names_no_arm_key_the_parser_does_not_read(self):
        """The widened drift guard, stated as its own cell: the read set now covers BOTH key tables.

        `F-docs-drift-cell-blocks-the-capture-window-naming-act-20261122` is the booked fact this obeys —
        the guard used to read only `SIEM_EXPORT_PACK_ENV_KEYS`, so naming the capture window reddened it.
        The check is not weakened: an unknown `VENYA_SIEM_*` name on the page still fails.
        """
        from core.siem_export_pack import SIEM_EXPORT_PACK_ENV_KEYS

        page = DEPLOYMENT_CONFIG.read_text()
        documented = set(re.findall(r"VENYA_SIEM_[A-Z][A-Z_]*", page))
        read = set(SIEM_EXPORT_PACK_ENV_KEYS.values()) | set(S.SIEM_EXPORT_SIGN_ENV_KEYS.values())
        assert documented <= read, f"the page lists names no parser reads: {sorted(documented - read)}"

    def test_the_guard_still_fires_on_a_name_nothing_reads(self):
        """Positive control for the cell above: the predicate can return nonzero, and does on one fake name."""
        page = DEPLOYMENT_CONFIG.read_text() + "\nVENYA_SIEM_EXPORT_NOT_A_KEY\n"
        from core.siem_export_pack import SIEM_EXPORT_PACK_ENV_KEYS

        documented = set(re.findall(r"VENYA_SIEM_[A-Z][A-Z_]*", page))
        read = set(SIEM_EXPORT_PACK_ENV_KEYS.values()) | set(S.SIEM_EXPORT_SIGN_ENV_KEYS.values())
        assert documented - read == {"VENYA_SIEM_EXPORT_NOT_A_KEY"}

    def test_both_pack_refusals_are_named_on_the_reference(self):
        """`F-1830-3`: the arm has two refusals and an operator meets both on one page.

        The census reads the shipped constants rather than retyping them, and the planted name beside them
        is the paired negative: a row nobody wrote still shows up as missing, so the page cannot drift back
        to half its vocabulary.
        """
        page = DEPLOYMENT_CONFIG.read_text()
        named = set(re.findall(r"REFUSE_PACK_[A-Z_]+", page))
        in_code = {v for k, v in vars(admin_routes).items() if k.startswith("REFUSE_PACK_")}
        assert named == in_code, named
        # And the predicate can come back short: the same census over a page with the sibling row deleted
        # names one refusal, which is exactly the state F-1830-3 was booked for.
        stripped = "\n".join(
            line for line in page.splitlines() if admin_routes.REFUSE_PACK_DESTINATION_TAKEN not in line
        )
        assert set(re.findall(r"REFUSE_PACK_[A-Z_]+", stripped)) == {admin_routes.REFUSE_PACK_DISABLED}

    def test_a_third_refusal_in_code_with_no_page_row_reddens_the_census(self, monkeypatch):
        """Direction A, the way F-1830-3 arrived: code gains a refusal the page does not name.

        The planted name lives only in this cell's copy of the module object — nothing is written to the
        venue — and the census over the UNMUTATED page must then fail its equality. A negative that cannot
        fail is the F-1830-1 shape (root §2).
        """
        monkeypatch.setattr(admin_routes, "REFUSE_PACK_PLANTED", "REFUSE_PACK_PLANTED", raising=False)
        page = DEPLOYMENT_CONFIG.read_text()
        named = set(re.findall(r"REFUSE_PACK_[A-Z_]+", page))
        in_code = {v for k, v in vars(admin_routes).items() if k.startswith("REFUSE_PACK_")}
        assert named != in_code, "a third refusal in code with no page row stayed green"
        assert in_code - named == {"REFUSE_PACK_PLANTED"}, in_code

    def test_the_page_states_the_two_defaults_as_defaults_not_constants(self):
        page = " ".join(DEPLOYMENT_CONFIG.read_text().lower().split())
        assert "enabled = false" in page or "`false`" in page, "the enable default is missing"
        assert "default" in page and "constant" in page, "the page lost the defaults-not-constants sentence"

    def test_the_schema_doc_carries_a_factual_pointer_to_the_shipped_route_and_no_release_prose(self):
        """Cell 4's note: `R-2753` reserves release-note prose, so this line is a pointer, not a pitch."""
        page = " ".join(SCHEMA_DOC.read_text().split())
        assert "POST /api/v1/admin/export-pack" in page, "the schema page does not point at the shipped route"
        changelog = (REPO / "CHANGELOG.md").read_text()
        assert "export pack" not in changelog.lower().split("[unreleased]")[1][:4000].replace(
            "-", " "
        ), "release-note prose about the pack landed in this leg; R-2753 reserves that channel"
