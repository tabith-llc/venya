# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#854 — the revoke road names who may drive the repair, and separates the two counts.

The runbook tells an operator who finds a serial missing from the durable record to "call the verb
again", and for a while that was the whole instruction. Two things were missing, and both of them cost
an operator time in the wrong direction:

* **the caller.** Admission reads this record before the route is reached, so the certificate that was
  just revoked is refused on its way in — the repair must be driven by a credential that is still
  admitted. A test author who reaches for the revoked one reads a working road as broken.
* **the denominator.** The repeat arm writes its audit row on every accepted call, so
  `count(*)` over `admin_cert_revoked` counts calls while one revocation stays one row in
  `admin_cert_revocations`. Three drives, two event rows, one revocation.

Half of this file pins the shipped sentences; the other half measures both claims on the real stack,
because the page's two claims are about the gate and about the audit writer, and a doc test cannot
answer either. Both behavioral cells reuse ticket 2013's harness (the shipped `SessionMiddleware`, the
real `routes/admin.py` router, one shared SQLite session) so the caller's identity arrives the way
production delivers it.

Nothing here moves a door: the `403` on the revoked credential is the enforcement, and the repeat
arm's row is deliberate (ticket 301). A fix that silenced the audit row to make the counts agree, or
that let a revoked credential through to the handler, reddens this file.
"""

import importlib.util
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[3]
_PAGE = _REPO / "docs" / "revocation-table-operations-runbook.md"
_LINES = _PAGE.read_text(encoding="utf-8").splitlines()

# The 2013 harness, loaded by path so this file drives the same shipped stack rather than a copy of it.
_HARNESS = Path(__file__).with_name("test_admin_cert_revoke_slot_scope_2013.py")
_spec = importlib.util.spec_from_file_location("revoke_harness_2013", _HARNESS)
H = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(H)

store = H.store
admin_ca = H.admin_ca


@pytest.fixture(autouse=True)
def _passphrase_env(monkeypatch):
    monkeypatch.setenv("VENYA_ADMIN_CA_KEY_PASSPHRASE", "test_passphrase")


def _window(needle: str, *, before: int = 2, after: int = 14) -> str:
    """The shipped text around a sentence, found by its own words rather than by a line number."""
    hits = [i for i, line in enumerate(_LINES) if needle in line]
    assert len(hits) == 1, f"expected exactly one line holding {needle!r}, got {len(hits)}"
    return " ".join(" ".join(_LINES[hits[0] - before : hits[0] + after]).split())


class TestTheRepairNamesItsCaller:
    """AC1 — the page says which credential can drive the re-run, and that the revoked one is refused first."""

    def test_the_re_seed_bullet_names_the_admission_door(self):
        body = _window("call the verb again")
        assert "Admission reads this record before the route" in body, f"no caller named: {body!r}"
        assert "never gets to the handler" in body, "the refusal is not placed ahead of the route"

    def test_the_re_seed_bullet_names_both_credentials_that_can_drive_it(self):
        body = _window("call the verb again")
        assert "/etc/venya/admin/" in body, "the slot's own credential is not located"
        assert "person's admin session" in body, "the human caller is not named"
        assert "_require_revoke_elevation" in body, "the cross-slot condition is left out"

    def test_the_credential_the_page_cites_exists(self):
        """A doc cite to a function is a promise: if the handler is renamed the page must go red."""
        source = (_REPO / "packages/server/src/server/routes/admin.py").read_text(encoding="utf-8")
        assert "def _require_revoke_elevation" in source

    def test_the_ceremony_it_names_is_a_ceremony_it_prices(self):
        """R-3195's pass condition on this page: a sentence that tells the reader to answer a ceremony must
        say what the ceremony costs, on the same page, not only on the one that documents the verb."""
        body = _window("call the verb again", after=18)
        assert "one security-key touch" in body, body[-500:]
        assert "single-use" in body, body[-500:]
        assert "final for that credential" in body, body[-500:]
        assert "cert-rotation-runbook.md" in body, "the price is stated with nowhere to read the whole of it"

    def test_the_page_does_not_offer_the_revoked_credential_as_a_caller(self):
        """Paired negative: the repair is not made friendlier by promising it to the credential that is gone."""
        body = _window("call the verb again")
        assert "asks nobody to route around it" in body, "the refusal was softened instead of explained"
        assert "it is not the credential you just revoked" in body


class TestTheTwoCountsAreStatedApart:
    """AC2 — per-call event rows and per-serial revocations are named as different numbers."""

    def test_the_page_states_the_event_is_written_per_call(self):
        body = _window("Two counts")
        assert "written per accepted call" in body
        assert "counts calls" in body

    def test_the_page_states_the_witness(self):
        body = _window("Two counts")
        assert "admin_cert_revocations" in body, "the per-serial table is not named"
        assert "distinct serials" in body, "no sound witness given"

    def test_the_page_keeps_the_repeat_auditing_on_purpose(self):
        """The duplicate row is ticket 301's rule; the counting fix is a sentence, not a silenced writer."""
        body = _window("Two counts")
        assert "ticket 301" in body


class TestTheCountIsMeasured:
    """The denominator, read off the real route: two accepted drives, two event rows, one revocation."""

    def test_a_repeat_revoke_writes_more_event_rows_than_revocations(self, store, admin_ca):
        client = H._app(store, admin_ca)
        cert = H._machine_cert(admin_ca, H.SLOT_A)
        serial = H.canonical_serial(cert.serial_number)
        H._enroll(store, cert)
        caller = H._as(H._machine_cert(admin_ca, H.SLOT_A))

        assert H._revoke(client, caller, serial).status_code == 200
        repeat = H._revoke(client, caller, serial, reason="second")
        assert repeat.status_code == 200 and repeat.json()["already_revoked"] is True, repeat.text

        assert len(H._revoked_rows(store)) == 2, "the repeat arm went quiet — the counts are not the road's fault"
        assert len(H._revocation_rows(store, serial)) == 1, "one drive of a revoked serial must not revoke twice"
        serials = {H.canonical_serial(r.serial_number) for r in store.query(H.AdminCertRevocation).all()}
        assert serials == {serial}, "distinct serials is the witness the page names; here it is one"


class TestTheGateStays:
    """AC3 — the revoked credential is refused ahead of the handler, which is the enforcement working."""

    def test_the_certificate_that_was_revoked_cannot_drive_its_own_repair(self, store, admin_ca):
        client = H._app(store, admin_ca)
        cert = H._machine_cert(admin_ca, H.SLOT_A)
        serial = H.canonical_serial(cert.serial_number)
        H._enroll(store, cert)

        first = H._revoke(client, H._as(cert), serial)
        assert first.status_code == 200, first.text

        again = H._revoke(client, H._as(cert), serial, reason="re-seed")
        assert again.status_code == 403, f"the revoked credential reached the road: {again.status_code} {again.text}"
        assert (
            "Admin certificate revoked" in again.text
        ), "admission did not answer this — the refusal came from somewhere else, so the page's sentence is wrong"
        assert len(H._revocation_rows(store, serial)) == 1, "a refused drive still wrote a revocation"
        assert len(H._revoked_rows(store)) == 1, "a refused drive is not a revocation (the ticket 684 lie)"

    def test_the_admission_refusal_is_its_own_sentence(self):
        """This leg changed no door: the revocation refusal is a distinct string, not the shared 403 the
        admin middleware answers for a certificate it cannot verify — so the page can name one sentence and
        an operator can tell the two conditions apart.

        #790 split that shared 403 into five arms under one stem. The cell's claim is the same and is
        now measured against the stem: the admission refusal is distinct from every arm of the
        certificate family, and the family still answers from this middleware.
        """
        middleware = (_REPO / "packages/server/src/server/middleware/auth.py").read_text(encoding="utf-8")
        assert '"Admin certificate revoked"' in middleware
        # The admission refusal is its own string, and the certificate family answers from this
        # same middleware under one stem — which is what keeps the two conditions tellable apart.
        assert (
            'ADMIN_403_STEM = "Admin access was refused by the admin certificate check"' in middleware
        ), "the certificate family no longer answers from this middleware under one stem"
