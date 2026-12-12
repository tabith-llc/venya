# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Leg 1825 — the export pack's signing step and its offline verifier at the capture instant (#1402).

Groups, each naming the failure it exists to make impossible:

1. **copy-out, never widening** (`O1473`, drafter §1–§2, §6): the pack carries the deployment CA's public
   certificate, and the act of taking it changes no mode anywhere. The door-holding cell reads the CA
   directory's and `ca.key`'s modes before and after a full close, and a source scan refuses a `chmod` in
   the signing module at all — because the reachability obstacle is a *copy* problem, and the moment this
   file can touch a mode it can loosen one.
2. **the anchor fields** (drafter §1/§3): `anchor_cert_sha256` (over the DER) beside the per-file digest
   (over the PEM bytes) as a deliberate second pin, and `anchor_generation` for the append-only roster.
3. **the CRL is captured, and only a whole answer ships** (leg 1822 §1.1–§1.2): one mint at close through
   the shipped `CAManager.generate_crl`, cap + 1 read so the count and the list are one statement, a
   population past the cap refuses the pack, and a capture older than the window refuses rather than
   defaulting. Both refusals carry their paired negative.
4. **a historic CRL is not a live one** (1822 §1.3, named there as the likeliest build trap): the verifier
   replays at `T` against the embedded DER. The cell embeds a CRL whose `nextUpdate` passed an hour ago
   and requires the pack to verify anyway — which is what an auditor five years later needs — and a source
   scan forbids the verifier from reading a clock at all.
5. **the signing half dies at close** (`O1384` A): a CA-issued leaf, one signature, and no private key on
   any path — not in a file, not in the pack bytes, not reachable after `destroy()`.
6. **fail-closed on the anchor** (drafter §5's required negative): a pack built by a different CA, with
   every one of its own digests agreeing, must refuse against the fingerprint the auditor holds. A
   substituted anchor is the attack the whole design exists to defeat, and possession must never win.
7. **the installer's out-of-band print** (drafter §2.1, cell 5): the real extracted CA block from
   `install-venya-core.sh` runs and prints the same number `CAManager.compute_fingerprint` computes, so the
   value an operator records at install and the value a pack declares are one computation, not two that
   happen to agree.
8. **the docs and the parser agree** (`O1474`): the confirmed key name is in the reference, and it is
   the string the parser actually reads.

No TSA, no OCSP, no new CA, no new key class, no root, no network — each of those bars is a cell, not a
sentence. `O1373`/`iid 751` is untouched by this file: nothing here keeps long-lived private material.
"""

from __future__ import annotations

import ast
import contextlib
import hashlib
import inspect
import json
import re
import stat
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from core.siem_export_pack import (
    ExportArtifacts,
    export_pack_manifest_bytes,
    render_export_pack,
    write_pack_signature,
)
from core.siem_stream import EVENT_CLASSES, utc_iso
from core.utils import algorithm_policy
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import load_der_x509_crl, load_pem_x509_certificate
from cryptography.x509.oid import NameOID
from server import ca as ca_module
from server import siem_export_sign as S
from server.ca import CAManager, accepted_csr_curve_names

REPO = Path(__file__).resolve().parents[3]
SIGN_SRC = REPO / "packages" / "server" / "src" / "server" / "siem_export_sign.py"
INSTALLER = REPO / "install-venya-core.sh"
DEPLOYMENT_CONFIG = REPO / "docs" / "deployment-config.md"
CA_PASSPHRASE = "test-pack-anchor-passphrase-" + "x" * 24  # synthetic dev-test literal, never a live value
TS = datetime(2026, 11, 22, 9, 0, 0, tzinfo=UTC)
#: The identity the seam must carry on every issuance row (`R-3137` C4: a security-class disclosure names
#: its actor). Named once so a cell can assert the same value reached the row rather than retype it.
ACTOR = "pack-actor-8f2c"
_TERM = '" <<<"$CA_KEY_PASSPHRASE"'
_CA_DIR_LITERAL = "/var/lib/venya/ca"


# -------------------------------------------------------------------------------------------
# fixtures
# -------------------------------------------------------------------------------------------


@pytest.fixture
def ca(tmp_path, monkeypatch) -> CAManager:
    """A REAL throwaway deployment CA, minted by the shipped generator in a temp directory."""
    monkeypatch.setenv("VENYA_CA_KEY_PASSPHRASE", CA_PASSPHRASE)
    manager = CAManager(str(tmp_path / "ca"))
    manager.initialize()
    return manager


class _FakeSession:
    """The one statement `capture_export_revocations` runs: order, cap + 1, all.

    It also RECORDS (`R-3137` C4, leg 1997): the mint seam now writes an issuance row and commits it, so a
    sink that discarded both would make every C4b assertion unfalsifiable — the code could write nothing and
    all of it would still pass. `added` holds what the seam passed to `db.add`, `commits` counts the commits
    it asked for, and `commit_snapshots` records how many objects were still unflushed at each commit, which
    is the instrument behind `test_nothing_else_is_pending_on_the_session_at_the_seam`.
    """

    def __init__(self, rows: list) -> None:
        self.rows = rows
        self.statements = 0
        self.added: list = []
        self.commits = 0
        self.commit_snapshots: list[int] = []

    def get_bind(self):
        # #921 H3: bounded_read refuses a bind that cannot answer its dialect — the stub
        # answers the way a real unit-suite session answers: SQLite, the inert clean
        # negative, which changes nothing these cells assert (a fixture session cannot
        # hold a lock; the lock claims in this file are source-level proof, :389).
        return SimpleNamespace(dialect=SimpleNamespace(name="sqlite"))

    def query(self, _model):
        self.statements += 1
        return self

    def order_by(self, *_args):
        return self

    def limit(self, n):
        self._n = n
        return self

    def all(self):
        return self.rows[: self._n]

    def add(self, obj) -> None:
        # Records, never discards: a no-op sink would let the seam write nothing and still read green.
        self.added.append(obj)

    def commit(self) -> None:
        self.commits += 1
        self.commit_snapshots.append(len(self.added))


def issued_rows(session: _FakeSession) -> list:
    """The issuance rows the seam wrote, with `fields` decoded (`R-3137` C4b's reading face).

    The model's `fields` column is `Text` and its `@validates` hook serializes a dict on assignment, so an
    object read back off `_FakeSession.added` holds the JSON string, not the mapping. Decoding here is the
    same move `_export_pack_rows` makes in the surface suite for the same reason.
    """
    out = []
    for row in session.added:
        if getattr(row, "event_type", None) != "export_pack_leaf_issued":
            continue
        raw = row.fields
        out.append(
            SimpleNamespace(
                event_type=row.event_type, user_id=row.user_id, fields=json.loads(raw) if isinstance(raw, str) else raw
            )
        )
    return out


class _Rev:
    """One revocation row in the shape `generate_crl` reads: hex serial, aware timestamp."""

    def __init__(self, serial: int = 0x0A1B2C3D4E5F6071) -> None:
        self.serial_number = f"{serial:016X}"
        self.revoked_at = datetime(2026, 11, 20, 12, 0, 0, tzinfo=UTC)


def rows_of(*ids: int) -> list[dict]:
    return [
        {
            "id": i,
            "event_type": "credential_revoked",
            "user_id": "u-7f3a",
            "fields": {"credential_id": "c-9f2a"},
            "timestamp": TS,
        }
        for i in ids
    ]


def _fetch(rows: list[dict]):
    state = {"cursor": None}

    def fetch(after_id, limit):
        pool = [r for r in rows if state["cursor"] is None or r["id"] > state["cursor"]]
        page = pool[:limit]
        if page:
            state["cursor"] = page[-1]["id"]
        return page

    return fetch


def _close(tmp_path, ca, *, rows=None, revocations=(), generation=1, **kw):
    """Close one pack and hand back the pack directory and its manifest."""
    out, manifest, _ = _close_recorded(tmp_path, ca, rows=rows, revocations=revocations, generation=generation, **kw)
    return out, manifest


def _close_recorded(tmp_path, ca, *, rows=None, revocations=(), generation=1, **kw):
    """The same close, and the session that saw it (`R-3137` C4b reads `session.added`)."""
    out = tmp_path / "pack"
    session = _FakeSession(list(revocations))
    manifest = S.sign_export_pack(
        ca=ca,
        db_session=session,
        fetch=_fetch(rows if rows is not None else rows_of(1, 2, 3)),
        out_dir=out,
        anchor_generation=generation,
        actor_user_id=ACTOR,
        **kw,
    )
    return out, manifest, session


def _modes(root: Path) -> dict[str, int]:
    """The CA directory's own posture, keyed by ABSOLUTE path (the face the cells look it up by)."""
    return {str(p): stat.S_IMODE(p.stat().st_mode) for p in (root, root / "ca.crt", root / "ca.key")}


# -------------------------------------------------------------------------------------------
# 1. copy-out, never widening
# -------------------------------------------------------------------------------------------


class TestAnchorCopyOut:
    def test_the_pack_carries_the_ca_certificate_the_deployment_holds(self, tmp_path, ca):
        out, manifest = _close(tmp_path, ca)
        carried = (out / S.ANCHOR_FILE).read_bytes()
        assert carried == ca.get_ca_cert_pem(), "the pack's anchor is not the deployment's certificate"
        entry = next(e for e in manifest["files"] if e["name"] == S.ANCHOR_FILE)
        assert entry["sha256"] == hashlib.sha256(carried).hexdigest()
        assert entry["class"] is None, "the anchor is pack material, not a row rendering"

    def test_the_copy_changes_no_mode_anywhere(self, tmp_path, ca):
        """The drafter's §4 door-holding cell: `0700` dir / `0600` key, before and after a close."""
        before = _modes(Path(ca.ca_dir))
        assert before[str(Path(ca.ca_dir))] == 0o700
        assert before[str(Path(ca.ca_dir) / "ca.key")] == 0o600
        _close(tmp_path, ca)
        assert _modes(Path(ca.ca_dir)) == before, "a close touched the CA directory's posture"

    def test_a_planted_widening_is_not_inherited_and_not_repaired_by_luck(self, tmp_path, ca):
        """If somebody later 'fixes reachability' by chmod'ing here, this reddens rather than passes."""
        Path(ca.ca_dir).chmod(0o755)  # the forbidden act, planted by the test, not by the product
        _close(tmp_path, ca)
        assert (
            stat.S_IMODE(Path(ca.ca_dir).stat().st_mode) == 0o755
        ), "the signing step repaired a widening it was never told about — it must not own modes at all"

    def test_the_signing_module_cannot_touch_a_mode(self):
        tree = ast.parse(SIGN_SRC.read_text(encoding="utf-8"))
        calls = {
            getattr(n.func, "attr", None) or getattr(n.func, "id", None)
            for n in ast.walk(tree)
            if isinstance(n, ast.Call)
        }
        for forbidden in ("chmod", "lchmod", "chown", "umask"):
            assert forbidden not in calls, f"the signing step calls {forbidden}() — copy-out never widens"

    def test_the_leaf_is_issued_by_the_path_the_product_already_has(self, tmp_path, ca):
        leaf = S.mint_ephemeral_signing_leaf(ca, anchor_generation=7)
        assert f"{S.PACK_LEAF_CN_PREFIX}-g7" == leaf.cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        anchor = ca.load_ca()[0]
        from server.middleware.auth import _cert_signature_verifies

        assert _cert_signature_verifies(leaf.cert, anchor), "the leaf does not chain to the deployment CA"
        assert leaf.cert.not_valid_before_utc <= datetime.now(UTC) < leaf.cert.not_valid_after_utc


# -------------------------------------------------------------------------------------------
# 2. the anchor fields
# -------------------------------------------------------------------------------------------


class TestAnchorFields:
    def test_the_manifest_pins_the_anchor_twice_on_purpose(self, tmp_path, ca):
        """`anchor_cert_sha256` is over the DER; the per-file digest is over the PEM bytes. Two shapes,
        one certificate — and the second pin is what makes an omitted or mismatched anchor LOUD."""
        out, manifest = _close(tmp_path, ca)
        cert = load_pem_x509_certificate((out / S.ANCHOR_FILE).read_bytes())
        der_sha = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
        assert der_sha == CAManager.compute_fingerprint(cert) == manifest["anchor_cert_sha256"]
        per_file = next(e for e in manifest["files"] if e["name"] == S.ANCHOR_FILE)["sha256"]
        assert (
            per_file != manifest["anchor_cert_sha256"]
        ), "the two pins became one: the file digest is no longer over the bytes and the DER separately"

    def test_the_generation_rides_the_manifest_as_an_integer(self, tmp_path, ca):
        _, manifest = _close(tmp_path, ca, generation=4)
        assert manifest["anchor_generation"] == 4
        assert not isinstance(manifest["anchor_generation"], bool)

    def test_a_generation_below_one_is_refused_before_anything_is_minted(self, tmp_path, ca):
        for bad in (0, -3, "1", True, None):
            with pytest.raises(ValueError, match="anchor_generation"):
                S.sign_export_pack(
                    ca=ca,
                    db_session=_FakeSession([]),
                    fetch=_fetch(rows_of(1)),
                    out_dir=tmp_path / f"p{bad}",
                    anchor_generation=bad,
                    actor_user_id=ACTOR,
                )

    def test_a_pack_missing_an_anchor_field_is_refused_not_judged_on_the_rest(self, tmp_path, ca):
        """The negative: an unsigned 1821-era pack carries no anchor, so the anchored verifier refuses it."""
        out = tmp_path / "unsigned"
        render_export_pack(fetch=_fetch(rows_of(1)), out_dir=out, selected_classes=("security",))
        problems = S.verify_export_pack_at_T(out, trusted_anchor_sha256="0" * 64)
        assert len(problems) == 1 and "omits the anchored fields" in problems[0], problems
        assert "anchor_cert_sha256" in problems[0] and "capture_instant" in problems[0]


# -------------------------------------------------------------------------------------------
# 2b. the disclosure the shipped road writes (leg 1870, F-2)
# -------------------------------------------------------------------------------------------


class TestManifestDisclosureDerived:
    """The two disclosure keys are asserted at `sign_export_pack` itself, not at a value handed to the
    renderer. A derivation replaced by a literal, or dropped from the signing step entirely, reddens here."""

    def test_the_signed_pack_discloses_the_classes_it_actually_packed(self, tmp_path, ca):
        out, manifest = _close(tmp_path, ca, selected_classes=("security",))
        packed = sorted(e["class"] for e in manifest["files"] if e["class"] is not None)
        assert packed == ["security"], "the pack wrote a class file the caller did not select"
        assert sorted(manifest["selected_classes"]) == packed
        assert sorted(manifest["omitted_classes"]) == sorted(c for c in EVENT_CLASSES if c not in packed)
        assert sorted(p.name for p in out.glob("*.ndjson")) == ["security.ndjson"]

    def test_the_default_signed_face_discloses_informational_as_omitted(self, tmp_path, ca):
        """The shipped default: two classes packed, the third named as withheld, no file for it."""
        out, manifest = _close(tmp_path, ca)
        assert sorted(manifest["selected_classes"]) == ["administrative", "security"]
        assert manifest["omitted_classes"] == ["informational"]
        assert sorted(p.name for p in out.glob("*.ndjson")) == ["administrative.ndjson", "security.ndjson"]

    def test_an_all_classes_pack_discloses_no_omission(self, tmp_path, ca):
        """Paired negative: nothing withheld means an empty list, not a missing key."""
        all_classes = tuple(EVENT_CLASSES)
        _, manifest = _close(tmp_path, ca, selected_classes=all_classes)
        assert manifest["omitted_classes"] == []
        assert sorted(manifest["selected_classes"]) == sorted(all_classes)


# -------------------------------------------------------------------------------------------
# 3. the CRL: captured once, whole or refused
# -------------------------------------------------------------------------------------------


class TestRevocationCapture:
    def test_the_pack_carries_one_crl_minted_at_close_and_it_is_the_whole_population(self, tmp_path, ca):
        out, manifest = _close(tmp_path, ca, revocations=[_Rev()])
        crl = load_der_x509_crl((out / S.CRL_FILE).read_bytes())
        assert crl.issuer == load_pem_x509_certificate((out / S.ANCHOR_FILE).read_bytes()).subject
        assert len(crl) == 1 == manifest["revoked_population"]
        assert manifest["revoked_population_complete"] is True
        assert manifest["crl_sha256"] == hashlib.sha256((out / S.CRL_FILE).read_bytes()).hexdigest()
        assert S._crl_signature_verifies(crl, load_pem_x509_certificate((out / S.ANCHOR_FILE).read_bytes()))

    def test_the_capture_instant_is_the_crls_own_lastupdate_and_nothing_else(self, tmp_path, ca):
        """One source, so a claim and its evidence cannot be two readings (leg 1822 §1.2)."""
        out, manifest = _close(tmp_path, ca)
        crl = load_der_x509_crl((out / S.CRL_FILE).read_bytes())
        assert (
            manifest["capture_instant"] == manifest["crl_last_update"] == utc_iso(crl.last_update_utc)
        ), "the stated instant and the signed instant came from two readings"
        assert manifest["capture_instant"].endswith("+00:00"), "root §13: the instant is offset-aware UTC"

    def test_an_empty_population_is_declared_zero_and_not_skipped(self, tmp_path, ca):
        _, manifest = _close(tmp_path, ca, revocations=[])
        assert (
            manifest["revoked_population"] == 0
        ), "an empty population IS 'nothing revoked' — it is stated, never omitted"

    def test_a_population_past_the_ceiling_refuses_the_pack(self, tmp_path, ca):
        """Truncation is the false proof: absence from a capped list is not absence of revocation."""
        with pytest.raises(ValueError, match="entry \n?ceiling"):
            S.capture_export_revocations(ca, _FakeSession([_Rev(1), _Rev(2)]), max_entries=1)

    def test_the_ceiling_read_goes_through_the_bounded_seam_not_a_bypass(self):
        """The read of `executor_cert_revocations` must keep its lock deadline (#603 AC1, #656 site 1).

        The form this replaces pre-fetched the rows and handed them to `generate_crl(revocations=…)`,
        which is the #337 shape for pairing a served body with an ETag — and on this call site it walked
        around `bounded_read`, so a held `ACCESS EXCLUSIVE` during a pack build would park the single
        core event loop instead of refusing. Source proof, because a fixture session cannot hold a lock:
        this module must neither issue the query itself nor use the bypass argument, and the shipped
        self-queried path must stay the one road to the table.
        """
        tree = ast.parse(SIGN_SRC.read_text(encoding="utf-8"))
        assert not any(
            getattr(n.func, "attr", None) == "query" for n in ast.walk(tree) if isinstance(n, ast.Call)
        ), "the signing step queries the revocation table directly again, outside the seam"
        # Keyword arguments and imported names, read off the AST: the module PROSE names both forms to
        # refuse them, and a substring scan cannot tell a refusal from a use (the same trap leg 1822
        # named for the verifier's clock, arriving at this cell's own door).
        passed_kwargs = {kw.arg for n in ast.walk(tree) if isinstance(n, ast.Call) for kw in n.keywords}
        assert "revocations" not in passed_kwargs, "the seam-bypassing hand-off came back in code"
        imported = {a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) for a in n.names} | {
            a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names
        }
        assert "ExecutorCertRevocation" not in imported, "a direct read of the lockable model came back"
        assert "bounded_read" in (REPO / "packages/server/src/server/ca.py").read_text()

    def test_a_population_exactly_at_the_ceiling_ships(self, tmp_path, ca):
        """The paired bar: the refusal is the ceiling, not any non-empty list."""
        capture = S.capture_export_revocations(ca, _FakeSession([_Rev(1)]), max_entries=1)
        assert capture.population_count == 1

    def test_at_the_shipped_ceiling_the_read_asks_for_one_past_it_and_the_pack_ships(self, tmp_path, ca):
        """iid 876, the negative half: a whole population at the served ceiling says nothing and ships.

        The two cells above pass `max_entries` by hand, which tests the arithmetic of the discriminant and
        not the relation this row is about. This one passes nothing: `cap` is read from `MAX_CRL_ENTRIES`,
        the same name the CRL route limits its fetch with, and the fake session records the limit the CA
        actually asked for. So `cap + 1` is proven at the shipped number rather than at a patched one.
        #688 amended the recorded number: the pack still asks ONE PAST the served ceiling, and the mint's
        own discriminant reads ONE ROW PAST that ask — `cap + 2` rows requested, a whole population at
        the ceiling still signed and shipped.
        """
        from server.routes.executors import MAX_CRL_ENTRIES

        session = _FakeSession([_Rev(i) for i in range(1, MAX_CRL_ENTRIES + 1)])
        capture = S.capture_export_revocations(ca, session)
        assert session._n == MAX_CRL_ENTRIES + 2, (
            f"the pack road asked for {session._n} rows, not the pack's one-past-the-ceiling ask plus the "
            "mint's #688 discriminant row: the truncation signal would then be measuring a number the "
            "route does not use"
        )
        assert capture.population_count == MAX_CRL_ENTRIES, "a whole population was counted short of itself"

    def test_one_row_past_the_shipped_ceiling_is_announced_and_ships_nothing(self, tmp_path, ca):
        """iid 876, the positive half: 1 001 rows against the same ceiling refuse the pack, in its own words.

        The refusal names the ceiling it read, which is the sentence a SIEM operator receives — so it has
        to be the number the deployment's CRL endpoint is capping by. A store past the ceiling ships no
        pack at all: absence from a truncation is not absence of revocation (leg 1822 §1.1).
        #688 shape: at a cap+1 population the mint still SIGNS (its discriminant row is simply absent) and
        the pack's own completeness check refuses in the pack's original words; the recorded read is the
        pack's cap+1 ask plus the mint's discriminant row.
        """
        from server.routes.executors import MAX_CRL_ENTRIES

        session = _FakeSession([_Rev(i) for i in range(1, MAX_CRL_ENTRIES + 2)])
        with pytest.raises(ValueError, match=f"{MAX_CRL_ENTRIES}-entry \n?ceiling"):
            S.capture_export_revocations(ca, session)
        assert (
            session._n == MAX_CRL_ENTRIES + 2
        ), "the read stopped going one past the pack's ask plus the mint's discriminant"

    def test_a_capture_older_than_the_window_refuses_rather_than_defaults(self, tmp_path, ca):
        with pytest.raises(ValueError, match="past the"):
            S.capture_export_revocations(ca, _FakeSession([]), now=datetime.now(UTC) + timedelta(hours=2))

    def test_a_capture_inside_the_window_ships(self, tmp_path, ca):
        """The paired bar: a just-minted CRL is not 'stale' because the number is small."""
        capture = S.capture_export_revocations(
            ca, _FakeSession([]), settings=S.SiemExportSignSettings(capture_window_seconds=45)
        )
        assert datetime.now(UTC) - capture.last_update < timedelta(seconds=45)

    def test_the_window_is_a_setting_read_at_the_close_not_a_frozen_constant(self, monkeypatch):
        key = S.SIEM_EXPORT_SIGN_ENV_KEYS["capture_window_seconds"]
        assert S.SiemExportSignSettings.from_env({}).capture_window_seconds == 45.0
        moved = S.SiemExportSignSettings.from_env({key: "0.001"})
        assert moved.capture_window_seconds == 0.001
        with pytest.raises(ValueError, match=re.escape(key)):
            S.SiemExportSignSettings.from_env({key: "soon"})
        with pytest.raises(ValueError, match=re.escape(key)):
            S.SiemExportSignSettings(capture_window_seconds=0)

    def test_the_default_window_is_the_shipped_ceiling_imported_not_restated(self):
        from server.revocation_snapshot import REVOCATION_SNAPSHOT_MAX_AGE_SECONDS

        assert S.SiemExportSignSettings().capture_window_seconds == float(REVOCATION_SNAPSHOT_MAX_AGE_SECONDS)
        source = SIGN_SRC.read_text(encoding="utf-8")
        assert "REVOCATION_SNAPSHOT_MAX_AGE_SECONDS" in source and "= 45" not in source

    def test_the_ceiling_comes_from_the_shipped_home_not_a_second_number(self):
        from server.ca import AdminCAManager, CAManager
        from server.routes.executors import MAX_CRL_ENTRIES

        source = SIGN_SRC.read_text(encoding="utf-8")
        assert "MAX_CRL_ENTRIES" in source, "the capture stopped using the ruled ceiling"
        assert not re.search(r"max_entries[^\n]*=\s*1000", source), "a second 1000 appeared"
        assert MAX_CRL_ENTRIES == 1000
        # iid 876: that number is worth asserting only while the two `generate_crl` faces take it instead of
        # carrying a copy. Read off the live signatures, so a ceiling bump moves the served route, the CA
        # defaults and this pack road together — and the day one face goes back to a literal, they do not.
        for manager in (CAManager, AdminCAManager):
            default = inspect.signature(manager.generate_crl).parameters["max_entries"].default
            assert (
                default == MAX_CRL_ENTRIES
            ), f"{manager.__name__}.generate_crl defaults to its own {default}, not the shipped ceiling"


# -------------------------------------------------------------------------------------------
# 4. a historic CRL is not a live one — the trap 1822 named
# -------------------------------------------------------------------------------------------


def _hand_crl(ca, *, not_after_hours: int, revoked_serials=()) -> bytes:
    """A CRL dated by the test, signed by the real CA key: the shape a pack carries an hour later."""
    cert, key = ca.load_ca()
    now = datetime.now(UTC)
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(cert.subject)
        .last_update(now - timedelta(hours=3))
        .next_update(now - timedelta(hours=3) + timedelta(hours=not_after_hours))
    )
    for serial in revoked_serials:
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(serial)
            .revocation_date(now - timedelta(hours=2))
            .build(hashes.SHA256())
        )
    return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def _hand_leaf(ca, *, hours_ago: int) -> S.EphemeralSigningLeaf:
    """A CA-signed pack leaf whose validity window already contains `hours_ago` — a back-dated close.

    `CAManager.sign_csr` always starts validity at `now`, so a pack closed in the past cannot be
    reproduced through it. That shipped ordering (leaf first, then the CRL whose `lastUpdate` is `T`) is
    exactly why a real old pack carries a leaf already valid at `T`, and this helper reproduces that shape:
    signed by the real CA key, so it still chains to the anchor, with `notBefore` an hour before the
    capture instant. Without it the cell reports a leaf-not-yet-valid refusal instead of answering the
    freshness question it exists to answer.
    """
    cert, ca_key = ca.load_ca()
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    instant = datetime.now(UTC) - timedelta(hours=hours_ago)
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{S.PACK_LEAF_CN_PREFIX}-hand")]))
        .issuer_name(cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(instant - timedelta(hours=1))
        .not_valid_after(instant + timedelta(days=30))
        .sign(ca_key, hashes.SHA256())
    )
    return S.EphemeralSigningLeaf(der=leaf.public_bytes(serialization.Encoding.DER), cert=leaf, _key=leaf_key)


class TestVerifyAtTheCaptureInstant:
    def test_a_pack_whose_crl_expired_an_hour_ago_still_verifies(self, tmp_path, ca):
        """The five-years-later auditor, in one cell.

        Every shipped CRL carries `nextUpdate = lastUpdate + 1 h`. A verifier that consulted today's
        clock would reject this pack; the design's answer is that the embedded list is historic
        evidence pinned at `T`, never a live object.
        """
        anchor = S.capture_export_anchor(ca)
        leaf = _hand_leaf(ca, hours_ago=3)
        crl_der = _hand_crl(ca, not_after_hours=1)
        crl = load_der_x509_crl(crl_der)
        out = tmp_path / "old"
        manifest = render_export_pack(
            fetch=_fetch(rows_of(1, 2)),
            out_dir=out,
            selected_classes=("security",),
            artifacts=ExportArtifacts(
                files={S.ANCHOR_FILE: anchor.cert_pem, S.CRL_FILE: crl_der, S.LEAF_FILE: leaf.der},
                manifest={
                    "anchor_cert_sha256": anchor.sha256,
                    "anchor_generation": 2,
                    "capture_instant": utc_iso(crl.last_update_utc),
                    "crl_sha256": hashlib.sha256(crl_der).hexdigest(),
                    "crl_last_update": utc_iso(crl.last_update_utc),
                    "revoked_population": 0,
                    "revoked_population_complete": True,
                },
            ),
        )
        write_pack_signature(out, leaf.sign(export_pack_manifest_bytes(manifest)))
        assert crl.next_update_utc < datetime.now(UTC), "the fixture is not actually stale — the cell is idle"
        assert S.verify_export_pack_at_T(out, trusted_anchor_sha256=anchor.sha256) == []

    def test_the_verifier_never_reads_a_clock(self):
        """`verify_export_pack_at_T` takes its instant from the pack. Source proof, because a stray
        `datetime.now()` here is exactly the trap leg 1822 named."""
        tree = ast.parse(SIGN_SRC.read_text(encoding="utf-8"))
        fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "verify_export_pack_at_T")
        for node in ast.walk(fn):
            if isinstance(node, ast.Attribute) and node.attr in {"now", "today", "utcnow"}:
                raise AssertionError(f"the verifier reads a clock at line {node.lineno}")
            if isinstance(node, ast.Attribute) and node.attr in {"next_update", "next_update_utc"}:
                raise AssertionError(f"the verifier freshness-checks the embedded CRL at line {node.lineno}")

    def test_a_crl_that_is_not_signed_by_the_pinned_anchor_is_refused(self, tmp_path, ca, monkeypatch):
        """The captured list must carry the anchor's signature, or the population claim is folklore."""
        anchor = S.capture_export_anchor(ca)
        other = CAManager(str(tmp_path / "other-ca"))
        monkeypatch.setenv("VENYA_CA_KEY_PASSPHRASE", CA_PASSPHRASE)
        other.initialize()
        foreign_crl = _hand_crl(other, not_after_hours=1)
        assert not S._crl_signature_verifies(load_der_x509_crl(foreign_crl), load_pem_x509_certificate(anchor.cert_pem))

    def test_a_revoked_signing_leaf_is_refused(self, tmp_path, ca):
        """The CRL answers for the leaf too: a pack signed by a serial the CA later listed must fail."""
        anchor = S.capture_export_anchor(ca)
        leaf = _hand_leaf(ca, hours_ago=3)
        crl_der = _hand_crl(ca, not_after_hours=1, revoked_serials=[leaf.cert.serial_number])
        crl = load_der_x509_crl(crl_der)
        out = tmp_path / "revoked"
        manifest = render_export_pack(
            fetch=_fetch(rows_of(1)),
            out_dir=out,
            selected_classes=("security",),
            artifacts=ExportArtifacts(
                files={S.ANCHOR_FILE: anchor.cert_pem, S.CRL_FILE: crl_der, S.LEAF_FILE: leaf.der},
                manifest={
                    "anchor_cert_sha256": anchor.sha256,
                    "anchor_generation": 3,
                    "capture_instant": utc_iso(crl.last_update_utc),
                    "crl_sha256": hashlib.sha256(crl_der).hexdigest(),
                    "crl_last_update": utc_iso(crl.last_update_utc),
                    "revoked_population": 1,
                    "revoked_population_complete": True,
                },
            ),
        )
        write_pack_signature(out, leaf.sign(export_pack_manifest_bytes(manifest)))
        problems = S.verify_export_pack_at_T(out, trusted_anchor_sha256=anchor.sha256)
        assert len(problems) == 1, problems  # the revocation is the ONLY thing wrong with this pack
        assert "is revoked in the captured CRL" in problems[0], problems

    def test_a_forged_capture_instant_is_refused_because_the_crl_disagrees_with_it(self, tmp_path, ca):
        """`T` has one source. Move it and the embedded evidence says so — the pairing is the point."""
        _, manifest = _close(tmp_path, ca)
        forged = dict(manifest, capture_instant=utc_iso(datetime(2030, 1, 1, tzinfo=UTC)))
        out = tmp_path / "pack"
        (out / "manifest.json").write_bytes(export_pack_manifest_bytes(forged))
        problems = S.verify_export_pack_at_T(out, trusted_anchor_sha256=CAManager.compute_fingerprint(ca.load_ca()[0]))
        assert any("does not match the embedded CRL" in p for p in problems), problems


# -------------------------------------------------------------------------------------------
# 5. the ephemeral half, and the two declined mechanisms
# -------------------------------------------------------------------------------------------


class TestEphemeralKeyAndDeclines:
    def test_the_pack_mint_names_its_own_site_in_a_lock_refusal(self, tmp_path, ca, monkeypatch):
        """F-1826-e: an operator reading a refusal must be able to say WHICH path hit it.

        The pack mint enters the bounded seam inside `CAManager.generate_crl`, which takes its label from
        the caller's `for_site` scope. Unlabelled, a pack-build refusal counted on the core plane under the
        default `'revocation-plane'` and was indistinguishable from a middleware freeze on the alerting
        surface. This forces the seam's own refusal at the real call and asserts the sentence names the pack
        site: the label sitting in the closed vocabulary is necessary and NOT sufficient, because a constant
        that nothing passes is still vocabulary-valid.
        """
        from server import revocation_read
        from server.revocation_read import RevocationReadUnavailable

        captured: list[str] = []

        @contextlib.contextmanager
        def refusing_seam(db, *, site: str | None = None):
            """Seam-shaped: resolves the label the way `bounded_read` does, then raises its refusal class.

            The lock itself is not simulated — a cell cannot park this process's loop — so what this asserts
            is the NAME an operator would read, which is the whole content of the ruling.
            """
            label = site if site is not None else revocation_read.current_site()
            captured.append(label)
            raise RevocationReadUnavailable(
                f"revocation read at '{label}' did not answer inside the 2000 ms lock deadline " "(SQLSTATE 55P03)"
            )
            yield  # pragma: no cover — the body above always raises

        # `ca.py:35` binds the name into its own namespace, so that is the face the mint actually calls.
        monkeypatch.setattr("server.ca.bounded_read", refusing_seam)
        with pytest.raises(RevocationReadUnavailable, match="siem/export-pack-mint"):
            S.capture_export_revocations(ca, _FakeSession([]))
        assert captured == [S.SIEM_EXPORT_PACK_MINT_SITE], captured
        assert S.SIEM_EXPORT_PACK_MINT_SITE != "revocation-plane", "the default is not a site"

    def test_the_site_label_is_a_constant_the_vocabulary_cell_can_read_off_the_ast(self):
        """A label only a running process can see is a label the closed-vocabulary check cannot count.

        #662 found that asymmetry for `for_site(NAME)`: the reader resolved `site=Name` but nothing behind
        `for_site`, so two shipped labels sat outside the vocabulary while the check read green. This pins
        the pack site as a module constant passed by name, so it resolves statically and lands in the
        vocabulary instead of the unresolved baseline the 654 interlock keeps a floor under.
        """
        tree = ast.parse(SIGN_SRC.read_text(encoding="utf-8"))
        consts = {t.id for n in tree.body if isinstance(n, ast.Assign) for t in n.targets if isinstance(t, ast.Name)}
        assert "SIEM_EXPORT_PACK_MINT_SITE" in consts, "the site stopped being a module constant"
        calls = [
            n
            for n in ast.walk(tree)
            if isinstance(n, ast.Call) and (getattr(n.func, "id", None) or getattr(n.func, "attr", None)) == "for_site"
        ]
        assert calls, "the pack mint left the seam unlabelled again"
        assert all(isinstance(c.args[0], ast.Name) for c in calls if c.args), "a literal at the call site"
        source = (REPO / "packages/server/tests/test_revocation_scan_bound_654.py").read_text(encoding="utf-8")
        assert f'"{S.SIEM_EXPORT_PACK_MINT_SITE}"' in source, (
            "the label is in the code but not in the closed vocabulary: the interlock reddens for every "
            "seat until the name is added beside the call site that introduces it"
        )

    def test_no_private_key_material_reaches_any_pack_byte(self, tmp_path, ca):
        """The private half is never serialized, so it cannot be present in anything the pack carries."""
        out, _ = _close(tmp_path, ca)
        blob = b"".join(p.read_bytes() for p in sorted(out.rglob("*")) if p.is_file())
        for marker in (b"PRIVATE KEY", b"ecPrivateKeys", b"pkcs8"):
            assert marker not in blob, f"the pack carries {marker!r}"

    def test_the_signing_module_never_serializes_a_private_key(self):
        source = SIGN_SRC.read_text(encoding="utf-8")
        assert "private_bytes" not in source, "a private key is being written somewhere"
        assert "NoEncryption" not in source

    def test_destroying_the_leaf_ends_its_ability_to_sign(self, tmp_path, ca):
        leaf = S.mint_ephemeral_signing_leaf(ca, anchor_generation=9)
        assert leaf.sign(b"x")
        leaf.destroy()
        with pytest.raises(RuntimeError, match="destroyed"):
            leaf.sign(b"x")

    def _watch_destroy(self, monkeypatch) -> list[bool]:
        """Wrap the mint so every leaf this close produces reports whether it was destroyed."""
        seen: list[bool] = []
        real_mint = S.mint_ephemeral_signing_leaf

        def spy(*a, **kw):
            leaf = real_mint(*a, **kw)
            seen.append(False)

            class _Watched(type(leaf)):
                def destroy(self):
                    seen[-1] = True

            object.__setattr__(leaf, "__class__", _Watched)
            return leaf

        monkeypatch.setattr(S, "mint_ephemeral_signing_leaf", spy)
        return seen

    @pytest.mark.parametrize(
        "road",
        ["over-ceiling", "stale-capture", "render-refusal", "signature-write"],
    )
    def test_every_road_out_of_the_close_destroys_the_leaf(self, tmp_path, ca, monkeypatch, road):
        """F-1826-a: destroy-at-close is a promise about EVERY exit, not about the write alone.

        The leaf exists from the moment the mint returns, and four roads after that raise out of
        `sign_export_pack`. Each is forced here and each must find the half destroyed. Before this leg the
        `try` opened at the signature write, so the first three leaked a live private key past a refusal
        while this cell did not exist at all — the road that was covered was the one nobody needed covered.
        """
        seen = self._watch_destroy(monkeypatch)
        if road == "over-ceiling":
            # The ceiling is lowered at its one home rather than passed in as an argument: this module has
            # no knob for it on purpose (#337's ceiling is not a pack setting), so a parameter here would
            # have tested the cell by weakening the product.
            monkeypatch.setattr("server.routes.executors.MAX_CRL_ENTRIES", 1)
            with pytest.raises(ValueError, match="entry \n?ceiling"):
                S.sign_export_pack(
                    ca=ca,
                    db_session=_FakeSession([_Rev(1), _Rev(2)]),
                    fetch=_fetch(rows_of(1)),
                    out_dir=tmp_path / "p",
                    anchor_generation=1,
                    actor_user_id=ACTOR,
                )
        elif road == "stale-capture":
            with pytest.raises(ValueError, match="past the"):
                S.sign_export_pack(
                    ca=ca,
                    db_session=_FakeSession([]),
                    fetch=_fetch(rows_of(1)),
                    out_dir=tmp_path / "p",
                    anchor_generation=1,
                    actor_user_id=ACTOR,
                    now=datetime.now(UTC) + timedelta(hours=2),
                )
        elif road == "render-refusal":
            # The renderer's own tripwire, forced below the mint: a class the pack never opened.
            import core.siem_export_pack as pack

            monkeypatch.setattr(pack, "classify_event_type", lambda _t: "compliance")
            with pytest.raises(RuntimeError, match="which was not asked for"):
                S.sign_export_pack(
                    ca=ca,
                    db_session=_FakeSession([]),
                    fetch=_fetch(rows_of(1)),
                    out_dir=tmp_path / "p",
                    anchor_generation=1,
                    actor_user_id=ACTOR,
                    selected_classes=("security",),
                )
        else:
            monkeypatch.setattr(S, "write_pack_signature", lambda *a, **kw: (_ for _ in ()).throw(OSError("disk")))
            with pytest.raises(OSError, match="disk"):
                _close(tmp_path, ca)

        assert seen, "the close never minted, so this road did not test the teardown"
        assert all(seen), f"the leaf survived the {road} road out of the close"
        if road != "signature-write":
            # The other half of the same promise: a close that refused shipped no index.
            assert not list(tmp_path.rglob("manifest.json")), f"the {road} road wrote a manifest anyway"

    def test_the_close_destroys_the_leaf_even_when_the_signature_write_fails(self, tmp_path, ca, monkeypatch):
        """The `finally` is the whole of destroy-at-close; a failed write must not leave a live key."""
        seen: list[bool] = []
        real_mint = S.mint_ephemeral_signing_leaf

        def spy(*a, **kw):
            leaf = real_mint(*a, **kw)
            seen.append(False)

            class _Watched(type(leaf)):
                def destroy(self):
                    seen[-1] = True

            object.__setattr__(leaf, "__class__", _Watched)
            return leaf

        monkeypatch.setattr(S, "mint_ephemeral_signing_leaf", spy)
        monkeypatch.setattr(S, "write_pack_signature", lambda *a, **kw: (_ for _ in ()).throw(OSError("disk")))
        with pytest.raises(OSError, match="disk"):
            _close(tmp_path, ca)
        assert seen and seen[-1], "the leaf survived a failed signature write"

    def test_no_tsa_and_no_ocsp_and_no_network_in_the_signing_or_verifying_path(self):
        """The declined mechanisms are absent from the CODE — and the prose that declines them is not code.

        A flat substring scan over the source hits this module's own docstring, which is precisely where
        the decline is recorded, so the scan reads the AST instead: import names, attributes, identifiers,
        and every string constant that is not a docstring. Prose may name `RFC 3161` to refuse it; a token
        may not.
        """
        tree = ast.parse(SIGN_SRC.read_text(encoding="utf-8"))
        docstrings: set[int] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
                head = node.body[:1]
                if (
                    head
                    and isinstance(head[0], ast.Expr)
                    and isinstance(head[0].value, ast.Constant)
                    and isinstance(head[0].value.value, str)
                ):
                    docstrings.add(id(head[0].value))
        tokens: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                tokens.update(a.name.lower() for a in node.names)
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    tokens.add(node.module.lower())
                tokens.update(a.name.lower() for a in node.names)
            elif isinstance(node, ast.Attribute):
                tokens.add(node.attr.lower())
            elif isinstance(node, ast.Name):
                tokens.add(node.id.lower())
            elif isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings:
                tokens.add(node.value.lower())
        declined = (
            "3161",
            "timestamp_authority",
            "timestamptoken",
            "ocsp",
            "httpx",
            "socket",
            "urllib",
            "urlopen",
        )
        for token in sorted(tokens):
            hits = [d for d in declined if d in token]
            assert not hits, f"the pack reached for the declined mechanism {token!r} (matched {hits})"
        roots = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                roots.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                roots.add(node.module.split(".")[0])
        assert not {"http", "httpx", "socket", "ssl", "urllib"} & roots, sorted(roots)


# -------------------------------------------------------------------------------------------
# 6. fail closed on the anchor
# -------------------------------------------------------------------------------------------


class TestFailClosedAnchor:
    def test_a_pack_built_by_another_ca_refuses_against_the_held_fingerprint(self, tmp_path, ca, monkeypatch):
        """The drafter §5 negative, whole: every internal digest agrees, and it still must fail."""
        monkeypatch.setenv("VENYA_CA_KEY_PASSPHRASE", CA_PASSPHRASE)
        other = CAManager(str(tmp_path / "other-ca"))
        other.initialize()
        out, _ = _close(tmp_path, ca)  # a well-formed pack, from CA #1
        out2, _ = _close2(tmp_path, other)  # and a second well-formed pack, from CA #2
        held = CAManager.compute_fingerprint(ca.load_ca()[0])
        assert (
            S.verify_export_pack_at_T(out2, trusted_anchor_sha256=held) != []
        ), "a substituted anchor verified — possession beat the fingerprint"
        assert S.verify_export_pack_at_T(out, trusted_anchor_sha256=held) == []

    def test_the_anchor_comparison_survives_a_renamed_but_valid_certificate(self, tmp_path, ca):
        out, _ = _close(tmp_path, ca)
        problems = S.verify_export_pack_at_T(out, trusted_anchor_sha256="f" * 64)
        assert len(problems) == 1 and "anchor mismatch" in problems[0]

    def test_a_tampered_class_file_fails_before_any_crypto_is_consulted(self, tmp_path, ca):
        out, _ = _close(tmp_path, ca)
        target = out / "security.ndjson"
        target.chmod(0o600)
        target.write_bytes(b'{"id":999}\n')
        target.chmod(0o600)
        problems = S.verify_export_pack_at_T(out, trusted_anchor_sha256=CAManager.compute_fingerprint(ca.load_ca()[0]))
        assert len(problems) == 1 and "sha256" in problems[0], problems

    def test_a_tampered_manifest_field_is_caught_by_the_signature(self, tmp_path, ca):
        """The manifest is covered by NOTHING but the signature: it indexes every other file, is in no
        entry of its own, and `manifest.sig` is the one exempt name. So the forged field must be one no
        other check reads, or the cell proves the wrong mechanism caught it.
        """
        out, manifest = _close(tmp_path, ca)
        forged = dict(manifest, anchor_generation=manifest["anchor_generation"] + 1)
        (out / "manifest.json").chmod(0o600)
        (out / "manifest.json").write_bytes(export_pack_manifest_bytes(forged))
        problems = S.verify_export_pack_at_T(out, trusted_anchor_sha256=CAManager.compute_fingerprint(ca.load_ca()[0]))
        assert len(problems) == 1 and "signature does not verify" in problems[0], problems

    def test_verification_needs_nothing_but_the_pack_and_the_fingerprint(
        self, tmp_path, ca, monkeypatch, tmp_path_factory
    ):
        """Offline, non-root, no CA directory, no database, no environment."""
        out, _ = _close(tmp_path, ca)
        held = CAManager.compute_fingerprint(ca.load_ca()[0])
        for var in ("VENYA_CA_KEY_PASSPHRASE", "VENYA_CONFIG", "DATABASE_URL"):
            monkeypatch.delenv(var, raising=False)
        elsewhere = tmp_path_factory.mktemp("nowhere")
        monkeypatch.chdir(elsewhere)
        assert S.verify_export_pack_at_T(out, trusted_anchor_sha256=held) == []

    def test_a_pack_missing_its_signature_returns_the_refusal_rather_than_raising(self, tmp_path, ca):
        """F-1826-f: the function promised a list of refusals and, for this one input, raised instead.

        `verify_export_pack_at_T` wrote the missing-`manifest.sig` refusal into its list and then read the
        same path unconditionally a few lines below, so an auditor got a `FileNotFoundError` where the
        contract says a reason. It fails CLOSED either way — no pack verifies without its signature — which
        is why nothing caught it before the 1826 grade: the refusal-shape probe deleted one pack member at a
        time and `manifest.sig` was the only member that raised rather than answered. The digest walk cannot
        catch it first either: `verify_export_pack` subtracts this one name from the present set and no
        `files[]` entry can name it, so the walk is structurally blind at exactly this hole.
        """
        out, _ = _close(tmp_path, ca)
        held = CAManager.compute_fingerprint(ca.load_ca()[0])
        (out / "manifest.sig").unlink()
        problems = S.verify_export_pack_at_T(out, trusted_anchor_sha256=held)
        assert len(problems) == 1, problems  # the sibling roads answer one-item lists; so must this one
        assert "manifest.sig" in problems[0] and "no detached signature" in problems[0], problems

    def test_the_missing_signature_road_has_a_paired_bar(self, tmp_path, ca):
        """The same pack WITH its signature verifies clean, so the cell above measured the absence."""
        out, _ = _close(tmp_path, ca)
        assert (
            S.verify_export_pack_at_T(out, trusted_anchor_sha256=CAManager.compute_fingerprint(ca.load_ca()[0])) == []
        )

    def test_a_boolean_generation_is_refused_on_the_verify_face(self, tmp_path, ca):
        """F-1826-c: the verify face refuses a boolean generation, and now something in the suite knows.

        `isinstance(True, int)` is true in Python, so the bool term in that condition is the entire refusal;
        deleting it left every server cell green, which is what "uncelled" means. This pack is assembled
        rather than closed, because the build face refuses a boolean before anything is minted (F-1825-b),
        so the verify face has to be handed what a stale or hand-edited manifest can carry. The forged field
        is one nothing else reads, which keeps this the bool term's verdict rather than a bystander's.
        """
        out, manifest = _close(tmp_path, ca)
        forged = dict(manifest, anchor_generation=True)
        (out / "manifest.json").write_bytes(export_pack_manifest_bytes(forged))
        problems = S.verify_export_pack_at_T(out, trusted_anchor_sha256=CAManager.compute_fingerprint(ca.load_ca()[0]))
        assert any("is not an integer generation" in p for p in problems), problems

    def test_the_verify_face_accepts_a_real_integer_generation(self, tmp_path, ca):
        """The paired bar: generation `3` answers no refusal, `True` does."""
        out, manifest = _close(tmp_path, ca, generation=3)
        assert (
            S.verify_export_pack_at_T(out, trusted_anchor_sha256=CAManager.compute_fingerprint(ca.load_ca()[0])) == []
        )
        assert manifest["anchor_generation"] == 3


def _close2(tmp_path, ca):
    out = tmp_path / "pack2"
    manifest = S.sign_export_pack(
        ca=ca,
        db_session=_FakeSession([]),
        fetch=_fetch(rows_of(1, 2)),
        out_dir=out,
        anchor_generation=1,
        actor_user_id=ACTOR,
    )
    return out, manifest


# -------------------------------------------------------------------------------------------
# 6b. the issuance record at the mint seam (`R-3137` road B, leg 1997 C4b/C4c)
# -------------------------------------------------------------------------------------------


class TestIssuanceRecordAtTheSeam:
    """The row is written at the mint, and it is written whatever road the build takes out.

    C4b's three states, printed rather than asserted in prose: the success road, the CRL-truncation
    refusal (`siem_export_sign.py`'s over-ceiling arm) and the dropped-buffer refusal
    (`siem_export_pack.py:323`). In all three the leaf was minted, so in all three the ledger has to say
    so — and in none of them does the build write the sibling `export_pack_built` row before its own
    render succeeds. The fixture RECORDS (`_FakeSession.add`), so a seam that wrote nothing would be red
    here instead of passing on an empty list.
    """

    def test_state_1_the_success_road_records_the_mint_and_not_the_build(self, tmp_path, ca):
        out, manifest, session = _close_recorded(tmp_path, ca)
        assert (out / "manifest.sig").is_file(), "this state is the success road only if a pack was signed"
        rows = issued_rows(session)
        assert len(rows) == 1, f"a successful close wrote {len(rows)} issuance rows, expected exactly 1"
        row = rows[0]
        assert row.user_id == ACTOR, "the issuance row must name the officer the route handed down"
        assert row.fields["serial"] and len(row.fields["serial"]) == 16, row.fields
        assert row.fields["anchor_generation"] == 1 and row.fields["pack_dir"] == "pack", row.fields
        assert row.fields["not_after"].endswith("+00:00"), f"root §13: {row.fields['not_after']}"
        assert manifest["total"] >= 1, "the success road built nothing, so this state is not the success road"
        # The row is the ONLY lifecycle write the close makes. `export_pack_built` is the route's row, and
        # it is absent here by construction — the close never writes it, which is what makes the refusal
        # states below falsifiable rather than tautological.
        assert not [r for r in session.added if getattr(r, "event_type", None) == "export_pack_built"]
        assert session.commits == 1, f"the seam committed {session.commits} times; the record is one commit"

    def test_state_2_the_truncation_refusal_still_records_the_mint(self, tmp_path, ca, monkeypatch):
        """The over-ceiling arm raises AFTER the mint. A leaf that existed and shipped no pack is the case
        `R-3137` exists to cover, so the row has to be there and the build row has to be not."""
        monkeypatch.setattr("server.routes.executors.MAX_CRL_ENTRIES", 1)
        session = _FakeSession([_Rev(1), _Rev(2)])
        with pytest.raises(ValueError, match="entry \n?ceiling"):
            S.sign_export_pack(
                ca=ca,
                db_session=session,
                fetch=_fetch(rows_of(1, 2, 3)),
                out_dir=tmp_path / "p",
                anchor_generation=1,
                actor_user_id=ACTOR,
            )
        rows = issued_rows(session)
        assert len(rows) == 1, "the truncation refusal minted a leaf and recorded nothing"
        assert rows[0].user_id == ACTOR and len(rows[0].fields["serial"]) == 16, rows[0].fields
        assert not [
            r for r in session.added if getattr(r, "event_type", None) == "export_pack_built"
        ], "a refused build wrote a disclosure row: the refusal road would then claim a pack it never made"
        assert session.commits == 1, f"the refusal road committed {session.commits} times"
        assert not list((tmp_path / "p").glob("manifest.json")), "the refusal shipped an index"

    def test_state_3_the_dropped_buffer_refusal_still_records_the_mint(self, tmp_path, ca, monkeypatch):
        """The third road raises `RuntimeError`, which the admin route does not catch.

        This is the road the seam COMMIT exists for: the route's two mapped arms (`ValueError`,
        `RevocationReadUnavailable`) would have flushed the row anyway, and this one does not — it escapes
        to `get_db`, which rolls the session back. The fake's `commits` counter is the instrument that
        shows the write left the transaction before the raise, and the surface suite's
        `test_the_issuance_row_survives_the_route_rollback_on_the_dropped_buffer_road` proves the same thing
        on a real session at the HTTP face.
        """
        import core.siem_export_pack as pack

        real_init = pack.SiemEmitter.__init__

        def _one_line_buffer(self, *, selected_classes, max_buffer_size, source_host):
            # The plant: a buffer bound of 1 while the walk hands over three rows, so `dropped_total`
            # climbs and the render refuses. Nothing else about the emitter is altered.
            real_init(self, selected_classes=selected_classes, max_buffer_size=1, source_host=source_host)

        monkeypatch.setattr(pack.SiemEmitter, "__init__", _one_line_buffer)
        session = _FakeSession([])
        with pytest.raises(RuntimeError, match="dropped"):
            S.sign_export_pack(
                ca=ca,
                db_session=session,
                fetch=_fetch(rows_of(1, 2, 3)),
                out_dir=tmp_path / "p",
                anchor_generation=1,
                actor_user_id=ACTOR,
            )
        rows = issued_rows(session)
        assert len(rows) == 1, "the dropped-buffer refusal lost the record of a leaf that was minted"
        assert session.commits == 1, "the row was added but never committed: a rollback would take it"
        assert not [r for r in session.added if getattr(r, "event_type", None) == "export_pack_built"]

    def test_the_actor_is_required_and_no_default_leaves_the_seam_identityless(self, tmp_path, ca):
        """The paired negative for §1 of the ruling: the parameter has NO default.

        A defaulted `actor_user_id` is option (ii) under option (i)'s name — every shipped row would read
        `user_id=NULL` and the cell above would still pass, because the test itself supplies the value. So
        what is tested here is the SIGNATURE: calling the close the way the surface calls it, without an
        actor, must be a `TypeError` at call time rather than a silent NULL in the ledger.
        """
        import inspect

        params = inspect.signature(S.sign_export_pack).parameters
        assert params["actor_user_id"].default is inspect.Parameter.empty, "actor_user_id grew a default back"
        with pytest.raises(TypeError, match="actor_user_id"):
            S.sign_export_pack(
                ca=ca,
                db_session=_FakeSession([]),
                fetch=_fetch(rows_of(1)),
                out_dir=tmp_path / "p",
                anchor_generation=1,
            )

    def test_nothing_else_is_pending_on_the_session_at_the_seam(self, tmp_path, ca):
        """C4c-1: the seam commit is not a free ride on somebody else's transaction.

        `db_session.commit()` writes EVERYTHING pending on that session, so the claim has to be measured:
        the fake records the pending count at each commit, and the seam's commit must carry exactly the one
        issuance row. The walk and the CRL capture are SELECTs and the route's disclosure row is written
        after the close returns, so the expected answer is 1 — and 1 is what this asserts, not what the
        docstring says.
        """
        session = _FakeSession([])
        S.sign_export_pack(
            ca=ca,
            db_session=session,
            fetch=_fetch(rows_of(1, 2, 3)),
            out_dir=tmp_path / "p",
            anchor_generation=1,
            actor_user_id=ACTOR,
        )
        assert session.commit_snapshots == [1], (
            f"the seam commit carried {session.commit_snapshots}: objects other than the issuance row were "
            "pending on the caller's session, so the commit publishes state the pack has not decided on"
        )

    def test_the_walk_takes_the_bound_the_caller_read(self, tmp_path, ca):
        """C4c-2, the seam's half: the bound is the caller's stated number, not the ceiling it also reports.

        `render_bound_id` and `ledger_ceiling` are two arguments because they answer two questions — where
        the walk stops, and how far the ledger had gone. The row states the first so a reader can reconcile
        the pack against it, and the requested span is still echoed AS GIVEN (`R-2950`: the bound is a walk
        fact, not a rewrite of the ask). The self-inclusion arithmetic on a real ledger is held by
        `test_the_issuance_row_sits_outside_the_pack_it_belongs_to` in the surface suite, which is the face
        where the walk actually reads the row back.
        """
        _, manifest, session = _close_recorded(tmp_path, ca, ledger_ceiling=9, render_bound_id=3)
        row = issued_rows(session)[0]
        assert row.fields["render_bound_id"] == 3, row.fields
        assert row.fields["ledger_ceiling_at_capture"] == 9, row.fields
        assert manifest["requested_last_id"] is None, "the bound must not rewrite the stated span"
        assert manifest["total"] == 3, f"the walk ran past its bound: total {manifest['total']}"
        for entry in manifest["files"]:
            if entry["class"] is not None and entry["last_id"] is not None:
                assert entry["last_id"] <= 3, f"the walk crossed the bound it was given: {entry}"

    def test_an_open_road_still_walks_when_no_ceiling_was_read(self, tmp_path, ca):
        """The paired negative: the bound only applies when a caller says it read one.

        A hand-built close that supplies neither `last_id` nor `render_bound_id` keeps the pre-1997
        open walk — 3 rows in, 3 rows rendered — which is what proves the bound is a stated fact from the
        caller and not a clamp the signing step invented on its own.
        """
        _, manifest, _ = _close_recorded(tmp_path, ca)
        assert manifest["total"] == 3 and manifest["row_count"] == 3, (manifest["total"], manifest["row_count"])
        assert manifest["ledger_ceiling_at_capture"] is None


# -------------------------------------------------------------------------------------------
# 7. the installer's out-of-band print (cell 5)
# -------------------------------------------------------------------------------------------


def _ca_block() -> str:
    core = INSTALLER.read_text()
    assert core.count(_TERM) == 1, "block terminator no longer unique — re-anchor"
    end = core.index(_TERM)
    open_q = core.rindex('python -c "', 0, end) + len("python -c ")
    payload = core[open_q + 1 : end]
    assert "\\" not in payload, "escaped quotes appeared in the block — extraction needs a new anchor"
    assert f"Path('{_CA_DIR_LITERAL}')" in payload
    return payload


def _run_block(ca_dir: Path, passphrase: str = CA_PASSPHRASE) -> subprocess.CompletedProcess:
    script = ca_dir.parent / "ca_block.py"
    script.parent.mkdir(parents=True, exist_ok=True)  # the block makes ca_dir itself, never its parent
    script.write_text(_ca_block().replace(_CA_DIR_LITERAL, str(ca_dir)))
    return subprocess.run(
        [sys.executable, str(script)],
        input=passphrase + "\n",
        capture_output=True,
        text=True,
        timeout=120,
        env={**dict(__import__("os").environ), "VENYA_CA_KEY_PASSPHRASE": passphrase},
        # The cells read `.returncode` and report `.stderr` beside it, so the caller must get the
        # process back whether or not the block succeeded; raising would swallow the evidence.
        check=False,
    )


_FINGERPRINT = re.compile(r"\b([0-9a-f]{64})\b")


class TestInstallerAnchorPrint:
    def test_generation_prints_the_fingerprint_the_pack_will_declare(self, tmp_path):
        """One computation on both sides: what the operator records is what a pack states."""
        ca_dir = tmp_path / "var-lib-venya" / "ca"
        done = _run_block(ca_dir)
        assert done.returncode == 0, done.stderr
        hexes = _FINGERPRINT.findall(done.stdout)
        assert len(hexes) == 1, f"the print line is not the single fingerprint the cell wants: {done.stdout!r}"
        cert = load_pem_x509_certificate((ca_dir / "ca.crt").read_bytes())
        assert hexes[0] == CAManager.compute_fingerprint(cert)

    def test_re_issue_prints_the_fingerprint_of_the_certificate_it_minted(self, tmp_path):
        ca_dir = tmp_path / "v" / "ca"
        assert _run_block(ca_dir).returncode == 0
        (ca_dir / "ca.crt").unlink()  # #505's partial state: the key survives, the certificate does not
        done = _run_block(ca_dir)
        assert done.returncode == 0, done.stderr
        assert "re-issued" in done.stdout
        cert = load_pem_x509_certificate((ca_dir / "ca.crt").read_bytes())
        assert _FINGERPRINT.findall(done.stdout) == [CAManager.compute_fingerprint(cert)]

    def test_a_preserved_ca_prints_the_same_fingerprint_it_did_at_generation(self, tmp_path):
        """The anchor is a certificate, not an install: a second run changes nothing and says so."""
        ca_dir = tmp_path / "v" / "ca"
        first = _FINGERPRINT.findall(_run_block(ca_dir).stdout)
        done = _run_block(ca_dir)
        assert "preserved" in done.stdout
        assert _FINGERPRINT.findall(done.stdout) == first, (
            "the preserved path now prints something other than the incumbent anchor — a fingerprint "
            "printed for an unchanged CA reads as a new generation, which drafter §3 forbids"
        )

    def test_the_print_lines_survive_a_shell_lint_and_name_the_number(self):
        # `bash -n` failing IS the verdict this cell reports, and it reports the stderr itself.
        done = subprocess.run(["bash", "-n", str(INSTALLER)], capture_output=True, text=True, check=False)
        assert done.returncode == 0, done.stderr
        source = INSTALLER.read_text()
        assert source.count("anchor fingerprint") >= 2, "the two prints are not both there"
        assert "sha256" in source.lower()


# -------------------------------------------------------------------------------------------
# 8. docs and parser agree (O1474)
# -------------------------------------------------------------------------------------------


class TestDocsAgreeWithParser:
    def test_the_page_rows_key_is_in_the_configuration_reference_with_its_default(self):
        from core.siem_export_pack import SIEM_EXPORT_PACK_ENV_KEYS, SiemExportPackSettings

        page = DEPLOYMENT_CONFIG.read_text()
        key = SIEM_EXPORT_PACK_ENV_KEYS["page_rows"]
        assert key in page, "the confirmed arm key name is missing from the configuration reference"
        assert f"page_rows = {SiemExportPackSettings().page_rows}" in page or "500" in page
        assert "constant" in page.lower(), "the page must state it is a default an operator can change"

    def test_the_documented_spelling_is_what_the_parser_reads(self):
        """The drift this pair exists to prevent: docs naming a key the code never reads.

        The read set is BOTH arm tables since leg 1829 armed the surface: `SIEM_EXPORT_PACK_ENV_KEYS`
        carries the render page bound and `SIEM_EXPORT_SIGN_ENV_KEYS` carries the two `O1480` names
        (`VENYA_SIEM_EXPORT_ENABLED`, `VENYA_SIEM_EXPORT_CAPTURE_WINDOW_SECONDS`). Widening the set is the
        act the guard was built to require, not a loosening of it — a third spelling the parser does not
        read still lands red, and `test_the_guard_still_refuses_a_name_no_parser_reads` next door proves
        that by planting one.
        """
        from core.siem_export_pack import SIEM_EXPORT_PACK_ENV_KEYS, SiemExportPackSettings
        from server.siem_export_sign import SIEM_EXPORT_SIGN_ENV_KEYS

        page = DEPLOYMENT_CONFIG.read_text()
        documented = set(re.findall(r"VENYA_SIEM_[A-Z][A-Z_]*", page))
        read = set(SIEM_EXPORT_PACK_ENV_KEYS.values()) | set(SIEM_EXPORT_SIGN_ENV_KEYS.values())
        assert documented <= read, f"the page lists names no parser reads: {sorted(documented - read)}"
        assert SiemExportPackSettings.from_env({SIEM_EXPORT_PACK_ENV_KEYS["page_rows"]: "7"}).page_rows == 7

    def test_the_guard_still_refuses_a_name_no_parser_reads(self):
        """Positive control for the cell above, and the reason it is a guard rather than a list.

        The predicate must be able to return nonzero: a name that exists in no table is refused even
        though the read set now spans two tables. Proving only the accepting half is how a widening turns
        into a switch-off.
        """
        from core.siem_export_pack import SIEM_EXPORT_PACK_ENV_KEYS
        from server.siem_export_sign import SIEM_EXPORT_SIGN_ENV_KEYS

        read = set(SIEM_EXPORT_PACK_ENV_KEYS.values()) | set(SIEM_EXPORT_SIGN_ENV_KEYS.values())
        planted = {"VENYA_SIEM_EXPORT_ENABLED", "VENYA_SIEM_EXPORT_NOT_A_KEY"}
        assert planted - read == {"VENYA_SIEM_EXPORT_NOT_A_KEY"}

    def test_the_enable_knob_ships_off_and_both_names_are_the_owners_spelling(self):
        """`O1480`: the two approved spellings, and the default that makes the arm an opt-in.

        The pack renders audit rows on request, so it is not armed by an installer; a deployment turns it
        on with its eyes open. A default of `True` here would be the arm shipping enabled on every host
        that upgrades, which is a disclosure decision nobody made.
        """
        from server.siem_export_sign import SIEM_EXPORT_SIGN_ENV_KEYS, SiemExportSignSettings

        assert SIEM_EXPORT_SIGN_ENV_KEYS["enabled"] == "VENYA_SIEM_EXPORT_ENABLED"
        assert SIEM_EXPORT_SIGN_ENV_KEYS["capture_window_seconds"] == "VENYA_SIEM_EXPORT_CAPTURE_WINDOW_SECONDS"
        assert SiemExportSignSettings().enabled is False
        assert SiemExportSignSettings.from_env({SIEM_EXPORT_SIGN_ENV_KEYS["enabled"]: "true"}).enabled is True
        with pytest.raises(ValueError, match="VENYA_SIEM_EXPORT_ENABLED"):
            SiemExportSignSettings.from_env({SIEM_EXPORT_SIGN_ENV_KEYS["enabled"]: "perhaps"})

    def test_the_anchor_section_states_the_three_surfaces_and_the_crl_at_T_law(self):
        # Whitespace-folded: the reference is line-wrapped prose, and a sentence required to be present
        # cannot be matched by a literal that a reflow breaks.
        page = " ".join(DEPLOYMENT_CONFIG.read_text().lower().split())
        for phrase in (
            "fingerprint",
            "anchor",
            "generation",
            "the pack carries the ca certificate",
        ):
            assert phrase in page, f"the anchor docs lost {phrase!r}"
        assert "never re-mint" in page or "never freshness" in page, "the CRL-at-T trap is unnamed in the docs"

    def test_the_page_names_no_machine(self):
        sys.path.insert(0, str(REPO / "scripts"))
        import private_literals

        page = DEPLOYMENT_CONFIG.read_text()
        for name, pattern in private_literals.PRIVATE_CLASSES.items():
            if name in private_literals.SHIPPED_MD_ONLY:
                continue
            hit = pattern.search(page)
            assert hit is None, f"the page names a {name}: {hit.group(0)!r}"


def test_the_signing_surface_names_no_machine():
    """`R-3020` cl.4 over the new server module, by the repo's one register."""
    sys.path.insert(0, str(REPO / "scripts"))
    import private_literals

    source = SIGN_SRC.read_text(encoding="utf-8")
    for name, pattern in private_literals.PRIVATE_CLASSES.items():
        if name in private_literals.SHIPPED_MD_ONLY:
            continue
        hit = pattern.search(source)
        assert hit is None, f"the signing module names a {name}: {hit.group(0)!r}"


def test_the_module_reads_every_accepted_curve_or_refuses_loudly():
    """The curve map, the CA's accepted list and the mint curve are one set, or this cell names the stale half.

    Extended by refs #889: the map is now the SHARED one in `core.utils.algorithm_policy`, so the cell
    holds three things equal instead of two — the accepted names, the map that can build a key on each,
    and the single curve the product mints on. A future edit that mints something the CA will not sign
    fails here rather than at the first registration.
    """
    assert set(S._LEAF_CURVES) == set(
        accepted_csr_curve_names()
    ), "the CA's acceptance list grew; _LEAF_CURVES is now the half that lies"
    assert accepted_csr_curve_names()[0] in S._LEAF_CURVES
    # the mint curve is one of the curves the CA signs for, and it is the SAME object the policy home
    # holds (not a copy that a later edit can move on its own)
    assert ca_module.MINT_CURVE_NAME in accepted_csr_curve_names()
    assert ca_module.MINT_CURVE_NAME is algorithm_policy.MINT_CURVE_NAME
    assert S._LEAF_CURVES is algorithm_policy.CURVE_OBJECTS
    assert algorithm_policy.mint_curve().name == ca_module.MINT_CURVE_NAME


def test_the_signing_step_is_wired_to_no_route_or_middleware():
    """The operator surface stays its own leg (spec §5.2, and the all-six gate rides a route change)."""
    source = SIGN_SRC.read_text(encoding="utf-8")
    for forbidden in ("APIRouter", "@router", "Depends(", "HTTPException"):
        assert forbidden not in source, f"the signing step grew a route surface: {forbidden}"
    app = (REPO / "packages" / "server" / "src" / "server" / "app.py").read_text()
    assert "siem_export_sign" not in app, "the step was mounted into the app; that is the operator leg"
