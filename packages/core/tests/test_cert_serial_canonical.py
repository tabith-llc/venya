# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Unit cells for the ONE canonical certificate-serial representation (#481).

Ticket ``cert-serial-canonicalization-mismatch``: the same logical serial was
written zero-padded and presented unpadded, and every revocation lookup compared
the two by exact string equality — so ~1/16 of certificates (those whose serial
has a zero leading nibble) could be revoked with the revoke call reporting
success, and the revocation never took effect.

These cells pin the helper the writers and readers share (acceptance criterion
3f: ``canonical_serial`` is idempotent over padded/unpadded/upper/lower — the
four forms map to one key). The enforcement halves are in
``packages/server/tests/test_admin_mtls.py`` (admin mTLS, real SQLite) and
``packages/server/tests/test_executor_revocation_identity.py`` (executor
serial-form revocation).
"""

from core.utils.cert_serial import (
    SERIAL_HEX_MIN_WIDTH,
    canonical_serial,
    parse_serial,
    serial_match_clause,
    serial_match_key,
    serials_equal,
)

# A serial whose canonical hex has a zero leading nibble — the #481 slice.
PADDED = "0a1b2c3d4e5f6071"
UNPADDED = "a1b2c3d4e5f6071"
INT_VALUE = int(PADDED, 16)

# The four spellings legacy revocation rows hold (acceptance criterion 2).
LEGACY_FORMS = (PADDED, PADDED.upper(), UNPADDED, UNPADDED.upper())

# The #862 slice: a 20-byte CA serial whose top nibble is zero. CA_39 is the value
# `openssl x509 -serial` printed for raw-15's certificate minus its leading zero,
# CA_40 is what the DER print shows. Both spellings are one serial.
CA_39 = "e206ba5020182f5a5781931698f8054918b0ef1"  # pragma: allowlist secret
CA_40 = "0" + CA_39  # pragma: allowlist secret
OTHER_CA_40 = "0e207ba5020182f5a5781931698f8054918b0ef1"  # pragma: allowlist secret
# A 40-hex serial with a non-zero top nibble: already even, must not move.
PLAIN_40 = "5803696f1234567890abcdef1234567890f69d0b"  # pragma: allowlist secret


class TestCanonicalSerial:
    def test_int_serial_renders_padded_lowercase(self):
        """The canonical form: 16-char lowercase zero-padded hex."""
        assert canonical_serial(INT_VALUE) == PADDED

    def test_every_legacy_spelling_canonicalizes_to_one_value(self):
        """3f idempotence, half one: all four stored spellings canonicalize the same."""
        for form in LEGACY_FORMS:
            assert canonical_serial(form) == PADDED, form

    def test_canonical_serial_is_idempotent(self):
        """3f idempotence, half two: re-rendering a canonical value changes nothing."""
        once = canonical_serial(INT_VALUE)
        assert canonical_serial(once) == once
        for form in LEGACY_FORMS:
            twice = canonical_serial(canonical_serial(form))
            assert twice == canonical_serial(form), form

    def test_match_key_collapses_all_four_forms(self):
        """The lookup key is what makes the mixed legacy rows matchable."""
        keys = {serial_match_key(form) for form in LEGACY_FORMS}
        assert keys == {serial_match_key(INT_VALUE)}
        assert serial_match_key(INT_VALUE) == UNPADDED.upper()

    def test_prefix_padding_counts_never_change_the_key(self):
        """Extra leading zeros (any count) key the same — the key is the integer."""
        for width in (1, 2, 5, 15):
            assert serial_match_key("0" * width + UNPADDED) == serial_match_key(INT_VALUE)

    def test_different_serials_never_share_a_key(self):
        """Truth table (negative half): padding tolerance must not become a
        prefix match — a leading-zero serial is not confused with its neighbor."""
        assert serial_match_key(PADDED) != serial_match_key("0999999999999999")
        assert serial_match_key(INT_VALUE) != serial_match_key(INT_VALUE + 1)
        assert not serials_equal(PADDED, "0999999999999999")

    def test_serials_equal_tolerates_spelling_across_types(self):
        """int-vs-string and case-vs-padding compare equal; different values do not."""
        assert serials_equal(INT_VALUE, PADDED)
        assert serials_equal(INT_VALUE, UNPADDED.upper())
        assert not serials_equal(INT_VALUE, INT_VALUE + 1)

    def test_width_is_a_minimum_not_a_mask(self):
        """A serial wider than 16 hex digits keeps every digit — no truncation."""
        wide = 0x1234567890ABCDEF1234567890ABCDEF
        assert canonical_serial(wide) == "1234567890abcdef1234567890abcdef"
        assert serial_match_key(wide) == "1234567890ABCDEF1234567890ABCDEF"

    def test_non_serial_text_keys_outside_the_serial_space(self):
        """A garbage value can never be hit by a real certificate serial, and
        never raises: enforcement paths compare it and simply find no match."""
        garbage = "cert-123"
        assert parse_serial(garbage) is None
        assert canonical_serial(garbage) == garbage
        assert serial_match_key(garbage) != serial_match_key(INT_VALUE)
        assert not serials_equal(garbage, INT_VALUE)
        # A garbage row still compares to itself (idempotent, no exception).
        assert serials_equal(garbage, garbage)

    def test_empty_and_negative_inputs_are_not_serials(self):
        """Never raises, never matches a real certificate serial."""
        for value in ("", "   ", -1, "0xzz"):
            assert parse_serial(value) is None, value
            assert serial_match_key(value) != serial_match_key(INT_VALUE), value

    def test_hex_prefix_input_is_accepted(self):
        """A 0x-prefixed spelling parses as the same serial (writers never emit
        it, but a hand-written legacy row or an operator paste must not crash)."""
        assert canonical_serial("0x" + PADDED) == PADDED
        assert serials_equal("0X" + UNPADDED, INT_VALUE)


class TestSerialMatchClause:
    def test_clause_compares_case_and_padding_insensitively_on_real_sqlite(self):
        """The SQL half of #481: ``ltrim(upper(col),'0')`` is evaluated by the
        database (SQLite here, PostgreSQL in deployment — the same two-argument
        ltrim), so mixed legacy spellings all match one certificate."""
        from core.iam.models import AdminCertRevocation, Base
        from sqlalchemy import create_engine, select
        from sqlalchemy.orm import sessionmaker

        engine = create_engine("sqlite://")
        Base.metadata.create_all(engine, tables=[AdminCertRevocation.__table__])
        Session = sessionmaker(bind=engine)
        with Session() as s:
            for form in LEGACY_FORMS:
                s.add(AdminCertRevocation(serial_number=form, reason="row-per-spelling"))
            s.add(AdminCertRevocation(serial_number="0999999999999999", reason="different-serial"))
            s.add(AdminCertRevocation(serial_number="not-a-serial", reason="garbage-row"))
            s.commit()

            # One row per spelling is stored as given (no migration rewrites them)...
            assert s.query(AdminCertRevocation).count() == 6
            # ...and all four resolve to the SAME revocation through the clause.
            hits = (
                s.query(AdminCertRevocation)
                .filter(serial_match_clause(AdminCertRevocation.serial_number, INT_VALUE))
                .all()
            )
            assert {h.reason for h in hits} == {"row-per-spelling"}
            assert len(hits) == 4  # one per spelling — all four ARE this serial

            # Negative halves: a different serial and an empty value find nothing.
            assert (
                s.query(AdminCertRevocation)
                .filter(serial_match_clause(AdminCertRevocation.serial_number, "0999999999999998"))
                .all()
                == []
            )
            assert (
                s.query(AdminCertRevocation).filter(serial_match_clause(AdminCertRevocation.serial_number, "")).all()
                == []
            )
            # A non-serial value compares to the non-serial ROW (same text) and
            # never to a certificate serial — the SQL side normalizes case and
            # padding exactly the way serial_match_key does.
            garbage_hits = (
                s.query(AdminCertRevocation)
                .filter(serial_match_clause(AdminCertRevocation.serial_number, "not-a-serial"))
                .all()
            )
            assert [g.reason for g in garbage_hits] == ["garbage-row"]
            assert serials_equal("not-a-serial", "NOT-A-SERIAL") is True

            # The clause is a plain selectable expression too (no ORM surprises).
            rows = s.execute(
                select(AdminCertRevocation.serial_number).where(
                    serial_match_clause(AdminCertRevocation.serial_number, UNPADDED.upper())
                )
            ).all()
            assert sorted(r[0] for r in rows) == sorted(LEGACY_FORMS)

    def test_a_row_stored_before_the_width_fix_is_still_found(self):
        """The upgrade seam (#862, leg 2155): the store already holds 39-hex rows
        for CA credentials whose top nibble is zero, and a reader after this fix
        presents the 40-hex form of the same serial. No migration rewrites the old
        text, so the clause has to reach BOTH — one predicate, both spellings."""
        from core.iam.models import AdminCertRevocation, Base
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker

        engine = create_engine("sqlite://")
        Base.metadata.create_all(engine, tables=[AdminCertRevocation.__table__])
        Session = sessionmaker(bind=engine)
        with Session() as s:
            s.add(AdminCertRevocation(serial_number=CA_39, reason="stored-before-fix"))
            s.add(AdminCertRevocation(serial_number=CA_40, reason="stored-after-fix"))
            s.add(AdminCertRevocation(serial_number=OTHER_CA_40, reason="neighbour"))
            s.commit()

            # The certificate integer (what a reader holds) finds both vintages...
            hits = (
                s.query(AdminCertRevocation)
                .filter(serial_match_clause(AdminCertRevocation.serial_number, int(CA_40, 16)))
                .all()
            )
            assert {h.reason for h in hits} == {"stored-before-fix", "stored-after-fix"}
            # ...and so does the 40-hex text the widened writer now emits.
            by_text = (
                s.query(AdminCertRevocation).filter(serial_match_clause(AdminCertRevocation.serial_number, CA_40)).all()
            )
            assert {h.reason for h in by_text} == {"stored-before-fix", "stored-after-fix"}
            # Negative half: the neighbour serial still finds only its own row, so
            # the tolerance has not become a prefix match at the SQL side either.
            neighbour = (
                s.query(AdminCertRevocation)
                .filter(serial_match_clause(AdminCertRevocation.serial_number, OTHER_CA_40))
                .all()
            )
            assert [n.reason for n in neighbour] == ["neighbour"]


class TestSerialWidthIsPreserved:
    """#862's root: 16 is a FLOOR, so a serial whose top nibble is zero used to be
    written one digit short of the width the certificate carries. These cells pin
    the writer against ``openssl x509 -serial`` (the DER width) and pin the two
    classes that must NOT move: the 16-hex boot/leaf serial, and a serial that is
    already even."""

    def test_a_thirtynine_digit_serial_pads_to_the_der_width(self):
        """The defect itself: raw-15's live value, the arm that refused to be found."""
        assert len(CA_39) == 39
        assert canonical_serial(CA_39) == CA_40
        assert canonical_serial(int(CA_40, 16)) == CA_40
        assert len(canonical_serial(int(CA_40, 16))) == 40

    def test_a_forty_digit_serial_does_not_grow(self):
        """Paired negative: an already-even serial is not re-padded to 42."""
        assert canonical_serial(PLAIN_40) == PLAIN_40
        assert canonical_serial(int(PLAIN_40, 16)) == PLAIN_40

    def test_a_sixteen_digit_serial_keeps_its_width(self):
        """Paired negative: the 8-byte leaf/boot class (#481's own shape) is untouched."""
        assert canonical_serial(INT_VALUE) == PADDED
        assert canonical_serial(PADDED) == PADDED
        assert len(canonical_serial(0)) == 16

    def test_the_floor_and_the_even_rule_together_below_sixteen(self):
        """Short values keep the 16 floor; the floor is already even, so no creep."""
        for value, want in ((0xABCDEF, 16), (int(UNPADDED, 16), 16), (int("f" * 15, 16), 16)):
            out = canonical_serial(value)
            assert len(out) == want, f"{value:x} -> {out!r}"
            assert int(out, 16) == value

    def test_an_odd_width_above_the_floor_pads_by_one(self):
        """37 digits -> 38, 17 -> 18: the rule is the value's own width, rounded up to even."""
        for digits in (17, 19, 21, 37, 63):
            value = int("a" + "b" * (digits - 1), 16)
            out = canonical_serial(value)
            assert len(out) == digits + 1, f"{digits} -> {len(out)}"
            assert int(out, 16) == value

    def test_canonical_serial_stays_idempotent_over_the_widened_form(self):
        """Re-rendering must not creep a second digit (the 39 -> 40 -> 42 trap)."""
        for form in (CA_39, CA_40, int(CA_40, 16), PADDED, UNPADDED, PLAIN_40, "0x" + CA_39):
            once = canonical_serial(form)
            assert canonical_serial(once) == once, form

    def test_every_spelling_of_one_serial_still_keys_the_same(self):
        """The no-migration proof: the compare key is the stripped integer, so the
        width fix moves the stored TEXT and cannot move a single lookup."""
        key = serial_match_key(int(CA_40, 16))
        assert key == CA_39.upper()
        for form in (CA_39, CA_39.upper(), CA_40, CA_40.upper(), "0" * 5 + CA_39, int(CA_40, 16)):
            assert serial_match_key(form) == key, form
            assert serials_equal(form, int(CA_40, 16)), form
        assert not serials_equal(CA_40, OTHER_CA_40)

    def test_random_draws_come_back_even_and_lossless(self):
        """The measured population, not one hand-picked value: ``x509.random_serial_number``
        draws the CA road's 20-byte serial, ~1 draw in 7 renders short of even."""
        from cryptography import x509

        for _ in range(200):
            serial = x509.random_serial_number()
            out = canonical_serial(serial)
            bare = format(serial, "x")
            assert len(out) % 2 == 0, f"{bare} -> {out!r}"
            assert len(out) >= SERIAL_HEX_MIN_WIDTH
            assert int(out, 16) == serial
            assert serial_match_key(out) == serial_match_key(serial)
