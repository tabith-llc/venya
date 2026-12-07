# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#839 — the admin 403 names the check that answered.

Measured on `venya-core-1` in leg 2034 (report 473 §3, BUG-2): a machine-plane credential that
verified against the core's admin CA, passed its plane marker, and had its identity read cleanly
enough to be named in the journal was answered on the wire with

    403 {"detail": "Admin access requires valid client certificate"}

A client certificate HAD been presented, and it was valid. One sentence covered both failure arms,
so an operator following it checks the cert, the key and the CA — the three things that were fine —
while the fix sits in a config slot.

The gate now answers with the arm it took:

| arm | status | detail |
|---|---|---|
| no certificate presented | ``403`` | the certificate family's own arm — **#790 reworded it** |
| a certificate that does not verify | ``403`` | the certificate family's own arm — **#790 reworded it** |
| verified, no SAN and no CN | ``403`` | the certificate family's own arm — **#790 reworded it** |
| verified, identity not on the allow-list | ``403`` | **the allow-list sentence — this row** |
| verified, allow-list slot EMPTY | ``403`` | **the same allow-list sentence (AC2)** |
| verified, identity listed | ``200`` | admitted — unchanged; the control below |
| revoked / stale list / gone source / other fault | ``403``/``503`` | untouched here, pinned by #658, #836 |

Same status code on both arms: this is wording, not semantics, and nothing became a pass-through.

**What #790 moved under this row.** The three certificate arms above shared one sentence with each
other and with two arms that have since moved; #790 gave each of them a sentence of its own. That
does not undo AC3's point, which was that *this* row must not widen what an anonymous caller
learns — the cells below still hold that bound, stated against the arm each caller now reads. The
retired shared sentence is measured as gone by
``test_admin_403_arms_are_distinguishable_790.py``, which owns the five-arm census.

AC4 is the half that keeps this from being a widening. The new body names the SLOT and never its
CONTENTS: no identity appears in it, including the caller's own. The journal still names the
identity, which is where an operator with host access reads it.

Cells reuse the sibling suites' doubles (house precedent: #658, #836, #684) rather than
re-implementing them, so the arms are measured through the same builder that already proves the
neighbouring refusals.
"""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from starlette.testclient import TestClient

try:
    from .conftest import ADMIN_SERIAL_HEX, forwarded_headers, make_cert_prefix
    from .test_admin_mtls import _admin_leaf, _create_admin_mtls_app, admin_ca_dir, admin_ca_security
except ImportError:  # pytest rootdir/tests-path import mode
    from conftest import ADMIN_SERIAL_HEX, forwarded_headers, make_cert_prefix
    from test_admin_mtls import (  # noqa: F401  (pytest fixtures: bound by name, not by reference)
        _admin_leaf,
        _create_admin_mtls_app,
        admin_ca_dir,
        admin_ca_security,
    )

from server.middleware.auth import (
    ADMIN_403_CHAIN_UNVERIFIED_DETAIL,
    ADMIN_403_NO_CERTIFICATE_DETAIL,
    ADMIN_ALLOWLIST_403_DETAIL,
)

AUTH_FILE = Path(__file__).resolve().parents[1] / "src" / "server" / "middleware" / "auth.py"

#: The sentence this row's certificate arms used to share, retired by #790, which gave each arm a
#: sentence of its own. Kept here as the string that must NOT come back: a cell asserting a body is
#: not it is still a real bound, and it is the one that survives the rewording untouched.
RETIRED_SHARED_403 = "Admin access requires valid client certificate"

#: A slot list with two names in it. The cells below assert NEITHER string ever reaches the wire.
_CONFIGURED_IDS = ["admin@example.com", "second-admin@example.com"]

#: The identity these cells mint: inside the admin CA's chain, outside that list.
_ABSENT_ID = "leg2037-absent@example.com"


def _forged_leaf() -> x509.Certificate:
    """A self-signed leaf naming an allowlisted identity: it never passes the chain check."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, _CONFIGURED_IDS[0])])
    now = datetime.now(UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(int(ADMIN_SERIAL_HEX, 16))
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )


class TestArmsToldApart839:
    """The two allow-list arms answer differently from the certificate arms, which answer EXACTLY as
    they did before this leg."""

    def test_no_certificate_still_answers_the_certificate_arm(self, admin_ca_dir, tmp_path):
        """AC3, first half: this leg is not a licence to widen what an anonymous caller learns.
        #790 reworded this arm; what the bound still holds is that the new wording names the cause
        and nothing about the server, and that the caller is told nothing it could not see locally."""
        prefix = make_cert_prefix(tmp_path)
        app = _create_admin_mtls_app(admin_ca_dir, known_admin_ids=list(_CONFIGURED_IDS), cert_prefix=prefix)
        client = TestClient(app, raise_server_exceptions=False)

        resp = client.get("/api/v1/admin/test")

        assert resp.status_code == 403, resp.text
        assert resp.json()["detail"] == ADMIN_403_NO_CERTIFICATE_DETAIL, resp.json()
        assert resp.json()["detail"] != RETIRED_SHARED_403, "the shared sentence is back (#790)"
        assert "@" not in resp.json()["detail"], "an identity-shaped string reached an anonymous caller"

    def test_a_certificate_that_does_not_verify_still_answers_the_certificate_arm(self, admin_ca_dir, tmp_path):
        """AC3, second half: a chain failure answers the chain arm. #790 split the shared `if` this
        row documented, so the cell now pins the arm the chain failure actually takes — and that the
        absent-pair wording is NOT what a caller holding a certificate reads."""
        prefix = make_cert_prefix(tmp_path)
        app = _create_admin_mtls_app(admin_ca_dir, known_admin_ids=list(_CONFIGURED_IDS), cert_prefix=prefix)
        client = TestClient(app, raise_server_exceptions=False)

        resp = client.get("/api/v1/admin/test", headers=forwarded_headers(prefix, _forged_leaf()))

        assert resp.status_code == 403, resp.text
        assert resp.json()["detail"] == ADMIN_403_CHAIN_UNVERIFIED_DETAIL, resp.json()
        assert (
            ADMIN_403_NO_CERTIFICATE_DETAIL != resp.json()["detail"]
        ), "a caller holding a certificate was told none was presented (#790 AC1)"

    def test_verified_identity_off_the_list_is_answered_with_the_allowlist_sentence(
        self, admin_ca_dir, admin_ca_security, tmp_path
    ):
        """The defect, inverted. This is the arm whose certificate verified, so the old body stated
        the opposite of what happened while the journal three lines up carried the truth."""
        prefix = make_cert_prefix(tmp_path)
        cert = _admin_leaf(admin_ca_dir, admin_ca_security, cn=_ABSENT_ID)
        app = _create_admin_mtls_app(admin_ca_dir, known_admin_ids=list(_CONFIGURED_IDS), cert_prefix=prefix)
        client = TestClient(app, raise_server_exceptions=False)

        resp = client.get("/api/v1/admin/test", headers=forwarded_headers(prefix, cert))

        assert resp.status_code == 403, resp.text
        detail = resp.json()["detail"]
        assert detail == ADMIN_ALLOWLIST_403_DETAIL, resp.json()
        assert detail != RETIRED_SHARED_403, "the two arms are back to one sentence (#839 AC1)"
        assert "VENYA_ADMIN_MTLS__KNOWN_ADMIN_IDS" in detail, "AC1 wants the slot named on the wire"
        assert "VENYA_ADMIN_IDENTITY" in detail, "the installer-side fix belongs on the wire too"

    def test_empty_allowlist_answers_the_allowlist_sentence_too(self, admin_ca_dir, admin_ca_security, tmp_path):
        """AC2: this arm logs `known_admin_ids is EMPTY` and must not wire a certificate claim. It
        shares the absent-identity sentence, because the slot is what refused either way — and the
        body still names no contents."""
        prefix = make_cert_prefix(tmp_path)
        cert = _admin_leaf(admin_ca_dir, admin_ca_security, cn=_ABSENT_ID)
        app = _create_admin_mtls_app(admin_ca_dir, known_admin_ids=[], cert_prefix=prefix)
        client = TestClient(app, raise_server_exceptions=False)

        resp = client.get("/api/v1/admin/test", headers=forwarded_headers(prefix, cert))

        assert resp.status_code == 403, resp.text
        assert resp.json()["detail"] == ADMIN_ALLOWLIST_403_DETAIL, resp.json()

    def test_listed_identity_is_still_admitted(self, admin_ca_dir, admin_ca_security, tmp_path):
        """The control that makes the two refusals above measure the list and not the harness: same
        builder, same anchors, identity IN the slot → 200, caller=admin. Without it the cells above
        are unfalsifiable."""
        prefix = make_cert_prefix(tmp_path)
        cert = _admin_leaf(admin_ca_dir, admin_ca_security, cn=_CONFIGURED_IDS[0])
        app = _create_admin_mtls_app(admin_ca_dir, known_admin_ids=list(_CONFIGURED_IDS), cert_prefix=prefix)
        client = TestClient(app, raise_server_exceptions=False)

        resp = client.get("/api/v1/admin/test", headers=forwarded_headers(prefix, cert))

        assert resp.status_code == 200, resp.text
        assert resp.json()["user"]["caller"] == "admin", resp.json()


class TestDisclosureBound839:
    """AC4: the refusal says an identity was not admitted. It never says what is admitted."""

    @pytest.mark.parametrize(
        "empty_slot",
        [False, True],
        ids=["identity-absent-from-a-filled-list", "slot-empty"],
    )
    def test_the_body_names_no_identity_and_no_count(self, admin_ca_dir, admin_ca_security, tmp_path, empty_slot):
        """Not a configured identity, and not the caller's own either. A body that read back the
        name it compared would turn the refusal into a checker for a string, and #790's enumeration
        door is the thing this bound exists to keep shut."""
        prefix = make_cert_prefix(tmp_path)
        cert = _admin_leaf(admin_ca_dir, admin_ca_security, cn=_ABSENT_ID)
        app = _create_admin_mtls_app(
            admin_ca_dir,
            known_admin_ids=[] if empty_slot else list(_CONFIGURED_IDS),
            cert_prefix=prefix,
        )
        client = TestClient(app, raise_server_exceptions=False)

        resp = client.get("/api/v1/admin/test", headers=forwarded_headers(prefix, cert))

        assert resp.status_code == 403, resp.text
        detail = resp.json()["detail"]
        for identity in [*_CONFIGURED_IDS, _ABSENT_ID]:
            assert identity not in detail, f"the body echoed an identity: {identity!r}"
        assert "@" not in detail, f"an identity-shaped string reached the wire: {detail!r}"
        assert not any(char.isdigit() for char in detail), f"the body carries a count: {detail!r}"


class TestCensusHeld839:
    """AC5: the certificate arms stay ONE measurement, and a new collision cannot hide.

    Read from the tracked text rather than carried in prose, so the count moves the moment a site is
    added, removed, or re-worded — which is exactly how #790's figure and this row's figure were
    drifting apart as two numbers. #790 split one shared `if` and gave every certificate arm its own
    sentence, so the count this row used to hold (four copies of one string) is now five arms each
    answering once, measured by ``test_admin_403_arms_are_distinguishable_790.py``. What stays here
    is the half this row owns: the retired string answers nothing, and the two allow-list sites are
    still exactly two.
    """

    def _block(self) -> str:
        text = AUTH_FILE.read_text()
        start = text.index("async def _validate_admin_mtls")
        return text[start : text.index("async def dispatch", start)]

    def test_the_retired_shared_sentence_answers_no_arm(self):
        """Five arms, five sentences. A sixth collision would have to reintroduce this string."""
        assert (
            RETIRED_SHARED_403 not in self._block()
        ), "the shared sentence is answering an arm again — the collision #790 removed"

    def test_the_allowlist_sentence_sits_at_the_two_allowlist_sites(self):
        assert self._block().count('content={"detail": ADMIN_ALLOWLIST_403_DETAIL}') == 2

    def test_the_new_constant_has_one_definition_and_two_uses(self):
        text = AUTH_FILE.read_text()
        assert text.count("ADMIN_ALLOWLIST_403_DETAIL = (") == 1, "a second allow-list sentence"
        assert text.count('content={"detail": ADMIN_ALLOWLIST_403_DETAIL}') == 2

    def test_the_journal_still_names_the_identity(self, admin_ca_dir, admin_ca_security, tmp_path, caplog):
        """The requirement moves words from the wire, not the cause out of the log: the journal line
        keeps naming which identity the list refused, which is what AC1 and AC4 both rest on."""
        prefix = make_cert_prefix(tmp_path)
        cert = _admin_leaf(admin_ca_dir, admin_ca_security, cn=_ABSENT_ID)
        app = _create_admin_mtls_app(admin_ca_dir, known_admin_ids=list(_CONFIGURED_IDS), cert_prefix=prefix)
        with caplog.at_level("INFO", logger="venya.server"):
            TestClient(app, raise_server_exceptions=False).get(
                "/api/v1/admin/test", headers=forwarded_headers(prefix, cert)
            )
        assert any(
            _ABSENT_ID in r.getMessage() and "known_admin_ids" in r.getMessage() for r in caplog.records
        ), "the log stopped naming the cause, so the wire and the journal went silent together (#839)"
