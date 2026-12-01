# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#762 — the two revoke refusals are two sentences, and each one is true of its own caller.

**The defect, in one line.** `POST /api/v1/admin/certs/revoke` answered TWO different failures with ONE
constant: the machine caller who cannot repair anything, and the person whose ceremony was simply absent.
`_require_revoke_elevation` raised `_ADMIN_CROSS_SLOT_DETAIL`, whose remedy clause reads "revoke it as a
person — a login session and the elevation token from the security-key ceremony". A bearer session IS a
person and IS a login session, so the sentence told the only caller who could act that he was a machine —
and the verb he was standing on could not send the token the sentence named (`cmd_admin_revoke_admin_cert`
carried no `extra_headers`), so the repair was unperformable from inside the refusal that named it.

| arm | caller | body (after this leg) | who can act |
|---|---|---|---|
| membership | anyone | `REFUSE_UNREGISTERED_ADMIN_CERT` — shipped, unmoved | nobody: the serial names nothing |
| cross-slot | machine-plane certificate | `REFUSE_CROSS_SLOT_ADMIN_CERT` — shipped text, byte-for-byte | no ceremony exists behind a machine credential |
| elevation | person (session, or human-plane leaf), no token | **`REFUSE_MISSING_ELEVATION_ADMIN_CERT` — this row** | the person, with one touch |
| elevation | person, token spent/foreign | `Invalid or expired elevation token` (401) — shipped | the person, with a fresh one |

The pairing is the point, and it cuts both ways: a cell asserts the elevation body carries NONE of the
accusation-shaped words, and a cell asserts the cross-slot body still carries BOTH. Merging them behind one
string with a conditional adjective is how this happened, so the census cell refuses that shape too.

**Disclosure bound (`iid 839`, held on both faces).** The new sentence interpolates nothing — no serial, no
slot, no identity, no count — so the bound is stated against the constant rather than against a rendered
body, which is the stronger form: it cannot be satisfied by a caller who happens to carry a clean serial.
The cross-slot sentence names its serial and slot because the machine arm needs the operator to see WHICH
credential it would not touch; that is shipped text and this leg does not edit it.

**Harness.** The sibling suite's doubles, imported by name (house precedent: #658, #836, #684, #839), so the
arms are measured through the same builder that already proves the neighbouring refusals.
"""

from __future__ import annotations

from pathlib import Path

import pytest

try:
    from .test_admin_cert_revoke_slot_scope_2013 import (
        HUMAN,
        SLOT_A,
        SLOT_B,
        _app,
        _as,
        _as_session,
        _enroll,
        _fields,
        _machine_cert,
        _refusal_rows,
        _revoke,
        admin_ca,
        canonical_serial,
        store,
    )
except ImportError:  # pytest rootdir/tests-path import mode
    from test_admin_cert_revoke_slot_scope_2013 import (  # noqa: F401
        HUMAN,
        SLOT_A,
        SLOT_B,
        _app,
        _as,
        _as_session,
        _enroll,
        _fields,
        _machine_cert,
        _refusal_rows,
        _revoke,
        admin_ca,
        canonical_serial,
        store,
    )

from core.iam.models import ElevationToken
from server.routes import admin as admin_routes

#: The accusation-shaped words: true of a machine credential reaching outside its slot, false of a person
#: whose ceremony is simply missing. Pinned as a set so a reintroduced shared string trips both cells.
ACCUSATION_SHAPE = ("belongs to the admin slot", "this certificate's slot does not cover")

ADMIN_SRC = Path(__file__).resolve().parents[1] / "src" / "server" / "routes" / "admin.py"


@pytest.fixture(autouse=True)
def _passphrase_env(monkeypatch):
    """The sibling module's autouse fixture is module-local, so this file re-arms it.

    `admin_ca` initializes a real AdminCAManager, which refuses to write an unencrypted CA key
    (`src/server/ca.py:1409`) — the same test literal the sibling suite sets.
    """
    monkeypatch.setenv("VENYA_ADMIN_CA_KEY_PASSPHRASE", "test_passphrase")


class TestArmsToldApart762:
    def test_the_elevation_refusal_names_the_ceremony_and_not_the_slot(self, store, admin_ca):
        """AC2, first half: the arm whose caller CAN touch a key says so, and never accuses his credential."""
        client = _app(store, admin_ca, mtls=False)
        other = _machine_cert(admin_ca, SLOT_B)
        other_serial = canonical_serial(other.serial_number)
        _enroll(store, other)

        resp = _revoke(client, _as_session(), other_serial, reason="no-ceremony")

        assert resp.status_code == 403, resp.text
        detail = resp.json()["detail"]
        assert admin_routes.REFUSE_MISSING_ELEVATION_ADMIN_CERT in detail, detail
        for phrase in ACCUSATION_SHAPE:
            assert phrase not in detail, f"the elevation arm is back to the cross-slot accusation: {phrase!r}"
        assert admin_routes.REFUSE_CROSS_SLOT_ADMIN_CERT not in detail, detail
        assert "X-Elevation-Token" in detail, f"the body must name the header that answers it: {detail}"
        # The refusal is still a refusal: the ledger names the arm, and nothing was revoked.
        rows = _refusal_rows(store)
        assert len(rows) == 1 and _fields(rows[0])["reason"] == "elevation_required", [_fields(r) for r in rows]

    def test_the_cross_slot_refusal_still_carries_both_accusations(self, store, admin_ca):
        """AC2, second half: the machine arm keeps its shipped text, accusation and all.

        Without this cell the first one is unfalsifiable — deleting the cross-slot wording would satisfy
        an absence-only assertion, which is the widening #839's AC3 keeps shut at the sibling seam.
        """
        client = _app(store, admin_ca)
        other = _machine_cert(admin_ca, SLOT_B)
        other_serial = canonical_serial(other.serial_number)
        _enroll(store, other)

        resp = _revoke(client, _as(_machine_cert(admin_ca, SLOT_A)), other_serial, reason="silence-neighbour")

        assert resp.status_code == 403, resp.text
        detail = resp.json()["detail"]
        assert admin_routes.REFUSE_CROSS_SLOT_ADMIN_CERT in detail, detail
        for phrase in ACCUSATION_SHAPE:
            assert phrase in detail, f"the cross-slot arm lost its own sentence: {phrase!r}"
        assert other_serial in detail and SLOT_B in detail, detail
        assert admin_routes.REFUSE_MISSING_ELEVATION_ADMIN_CERT not in detail, detail
        rows = _refusal_rows(store)
        assert len(rows) == 1 and _fields(rows[0])["reason"] == "cross_slot", [_fields(r) for r in rows]

    def test_the_two_arms_are_two_distinct_strings(self):
        """The shape of the defect: one constant, two meanings. They may not collapse back."""
        assert admin_routes._ADMIN_CROSS_SLOT_DETAIL != admin_routes._ADMIN_ELEVATION_REQUIRED_DETAIL
        assert admin_routes._ADMIN_ELEVATION_INVALID_DETAIL != admin_routes._ADMIN_ELEVATION_REQUIRED_DETAIL

    def test_the_elevation_arm_survives_the_same_person_then_touch_pair(self, store, admin_ca):
        """The refusal the body describes is the one that clears: 403 with no token, 200 after the ceremony.

        This is the accept half of the pair — it proves the new sentence describes a repair that EXISTS,
        which is what the shipped sentence did not.
        """
        from datetime import UTC, datetime, timedelta
        from hashlib import sha256

        client = _app(store, admin_ca, mtls=False)
        other = _machine_cert(admin_ca, SLOT_B)
        other_serial = canonical_serial(other.serial_number)
        _enroll(store, other)

        refused = _revoke(client, _as_session(), other_serial)
        assert refused.status_code == 403, refused.text
        assert admin_routes.REFUSE_MISSING_ELEVATION_ADMIN_CERT in refused.json()["detail"]

        token = "elev-2143-fresh"
        store.add(
            ElevationToken(
                token_hash=sha256(token.encode()).hexdigest(),
                user_id=HUMAN,
                expires_at=datetime.now(UTC) + timedelta(seconds=60),
                used=False,
            )
        )
        store.commit()

        accepted = _revoke(client, _as_session(), other_serial, elevation=token)
        assert accepted.status_code == 200, accepted.text
        assert accepted.json()["revoked"] is True
        rows = _refusal_rows(store)
        assert len(rows) == 1, f"the ceremony answered the refusal, so exactly one refusal row stands: {len(rows)}"


class TestTokenNotBurnedAheadOfTheGate762:
    """The paired negative the leg's design call rests on: the verb now offers a token on EVERY revoke, so
    every arm that refuses BEFORE the consume mechanism must leave that token whole.

    Up-front elevation is only fair if a refusal that has nothing to do with the ceremony costs the caller
    nothing: the token is single-use, and one spent on a typo is a second ceremony for a retry. The route's
    shipped order (400 format, then the idempotent arm, then `REFUSE_UNREGISTERED_ADMIN_CERT`, then slot
    scope, then the consume) is what makes that true, so both early arms are measured against the stored row
    and not against the response text.
    """

    def _token(self, store, name="elev-2143-unburned"):
        from datetime import UTC, datetime, timedelta
        from hashlib import sha256

        store.add(
            ElevationToken(
                token_hash=sha256(name.encode()).hexdigest(),
                user_id=HUMAN,
                expires_at=datetime.now(UTC) + timedelta(seconds=120),
                used=False,
            )
        )
        store.commit()
        return name

    def test_a_malformed_serial_leaves_the_offered_token_unused(self, store, admin_ca):
        client = _app(store, admin_ca, mtls=False)
        token = self._token(store)

        resp = _revoke(client, _as_session(), "not-hex-at-all", elevation=token)

        assert resp.status_code == 400, resp.text
        row = store.query(ElevationToken).one()
        assert row.used is False, "the 400 arm spent a ceremony it never consulted"
        assert _refusal_rows(store) == [], "the shipped face audits nothing here either"

    def test_an_unregistered_serial_leaves_the_offered_token_unused(self, store, admin_ca):
        client = _app(store, admin_ca, mtls=False)
        token = self._token(store)

        resp = _revoke(client, _as_session(), "0badc0ffee000031", reason="probe", elevation=token)

        assert resp.status_code == 403, resp.text
        assert admin_routes.REFUSE_UNREGISTERED_ADMIN_CERT in resp.json()["detail"], resp.json()
        assert (
            store.query(ElevationToken).one().used is False
        ), "membership refused AFTER the ceremony was burned — the order is the contract"
        assert _refusal_rows(store) == []

    def test_the_cross_slot_machine_refusal_leaves_the_offered_token_unused(self, store, admin_ca):
        """The arm no touch answers: the token the CLI sent anyway is not spent on it either."""
        client = _app(store, admin_ca)
        other = _machine_cert(admin_ca, SLOT_B)
        other_serial = canonical_serial(other.serial_number)
        _enroll(store, other)
        token = self._token(store)

        resp = _revoke(client, _as(_machine_cert(admin_ca, SLOT_A)), other_serial, elevation=token)

        assert resp.status_code == 403, resp.text
        assert admin_routes.REFUSE_CROSS_SLOT_ADMIN_CERT in resp.json()["detail"], resp.json()
        assert store.query(ElevationToken).one().used is False
        rows = _refusal_rows(store)
        assert len(rows) == 1 and _fields(rows[0])["reason"] == "cross_slot", [_fields(r) for r in rows]

    def test_the_accept_arm_is_the_one_that_spends_it(self, store, admin_ca):
        """The control: the same row, the same writer, one arm that DOES consume. Without this the three
        cells above could be satisfied by a consume path that never runs at all."""
        client = _app(store, admin_ca, mtls=False)
        other = _machine_cert(admin_ca, SLOT_B)
        other_serial = canonical_serial(other.serial_number)
        _enroll(store, other)
        token = self._token(store)

        resp = _revoke(client, _as_session(), other_serial, elevation=token)

        assert resp.status_code == 200, resp.text
        assert store.query(ElevationToken).one().used is True, "the crossing spends the ceremony"


class TestDisclosureBound762:
    """AC2's bound, stated on the constant so no caller shape can hide behind it."""

    def test_the_elevation_sentence_names_no_identity_no_at_no_digit(self):
        detail = admin_routes._ADMIN_ELEVATION_REQUIRED_DETAIL
        for identity in (HUMAN, SLOT_A, SLOT_B, "dusty-admin"):
            assert identity not in detail, f"the body names an identity: {identity!r}"
        assert "@" not in detail, f"an identity-shaped string is in the sentence: {detail!r}"
        assert not any(char.isdigit() for char in detail), f"the sentence carries a digit: {detail!r}"
        assert "known_admin_ids" not in detail, "the body reaches toward the allow-list"

    def test_the_elevation_refusal_body_carries_no_target_slot(self, store, admin_ca):
        """The rendered body, too: a person refused for lack of a ceremony is not told WHICH slot the
        registry names, because that answer is the registry's and the caller is not entitled to it."""
        client = _app(store, admin_ca, mtls=False)
        other = _machine_cert(admin_ca, SLOT_B)
        other_serial = canonical_serial(other.serial_number)
        _enroll(store, other)

        resp = _revoke(client, _as_session(), other_serial)

        detail = resp.json()["detail"]
        assert SLOT_B not in detail, f"the refusal echoed the target slot: {detail!r}"
        assert other_serial not in detail, f"the refusal echoed the serial: {detail!r}"
        assert "@" not in detail and not any(c.isdigit() for c in detail), detail


class TestCensus762:
    """Each sentence sits where it belongs, and a third arm cannot be quietly welded to either."""

    def _text(self) -> str:
        return ADMIN_SRC.read_text()

    def test_the_cross_slot_sentence_now_has_one_use(self):
        text = self._text()
        assert (
            text.count("_ADMIN_CROSS_SLOT_DETAIL.format(") == 1
        ), "the elevation arm is back on the cross-slot sentence, or a third arm joined one of them"

    def test_the_elevation_sentence_has_exactly_one_use(self):
        text = self._text()
        assert text.count("detail=_ADMIN_ELEVATION_REQUIRED_DETAIL,") == 1, text.count(
            "detail=_ADMIN_ELEVATION_REQUIRED_DETAIL,"
        )

    def test_the_new_name_is_defined_once_and_used_once(self):
        text = self._text()
        assert text.count('REFUSE_MISSING_ELEVATION_ADMIN_CERT = "REFUSE_MISSING_ELEVATION_ADMIN_CERT"') == 1
        assert text.count('f"{REFUSE_MISSING_ELEVATION_ADMIN_CERT}:') == 1

    def test_the_gate_order_is_untouched(self, store, admin_ca):
        """AC4: the membership refusal still answers first, so an unnamed serial never reaches this text."""
        client = _app(store, admin_ca)
        other = _machine_cert(admin_ca, SLOT_B)
        _enroll(store, other)

        resp = _revoke(client, _as(_machine_cert(admin_ca, SLOT_A)), "0badc0ffee000021", reason="probe")

        assert resp.status_code == 403, resp.text
        assert admin_routes.REFUSE_UNREGISTERED_ADMIN_CERT in resp.json()["detail"], resp.json()
        assert admin_routes.REFUSE_MISSING_ELEVATION_ADMIN_CERT not in resp.json()["detail"]
        assert _refusal_rows(store) == [], "an unnamed serial audits nothing, exactly as shipped"
