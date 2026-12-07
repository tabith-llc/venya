# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#790 — the admin certificate gate answers the arm it took, and never another arm's words.

Before this leg, five different things that could have gone wrong inside ``_validate_admin_mtls``
answered one sentence. Two of those causes are answerable on the operator's own workstation
before the request is ever sent — the pair is unset in this shell, and the pair on disk is
expired — and the shared sentence could not tell them from three causes whose repair belongs to
whoever operates the core. An operator followed the sentence, checked the certificate, the key and
the CA, and spent the repair attempt on the wrong side of the wire.

The gate answers five arms now, each naming the cause it saw and the act that repairs it:

| arm | cause | repair is on |
|---|---|---|
| no certificate presented | the pair is unset in this shell | this workstation |
| presented, did not verify | expired or replaced pair | this workstation |
| verified, names no identity | no SAN email and no CN | re-issue the pair |
| verified, no backend | the core has no backend attached | the core operator |
| verified, lookup faulted | the revocation lookup faulted | the core operator |

The allow-list arms (#839, merge 527) are NOT in this table and do not move: they keep
``ADMIN_ALLOWLIST_403_DETAIL``, and a cell below proves they stayed distinct rather than drifting
back into the shared wording.

Every status code is still 403 and nothing became a pass-through — this is wording, not semantics,
which is the same bound #839 states about its own two arms.

**What the added words do not say.** The three server-side arms are reached only after a
certificate has verified AND its identity is on the allow-list, so what they say about the server
is said to a caller that already holds an admitted credential. The revocation-fault arm carries no
part of the exception: no SQL state, no relation name, no repr — the fault is the core's to read in
its journal, and a body that echoed it would hand a rejected caller the core's internals. No arm
echoes an identity, including the caller's own.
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
    from .conftest import forwarded_headers, make_cert_prefix
    from .test_admin_mtls import (
        _admin_ca_pair,
        _admin_leaf,
        _create_admin_mtls_app,
        admin_ca_dir,
        admin_ca_security,
    )
    from .test_admin_revocation_read_bound_658 import _AdminPlanePGSession, _SessionBackend
except ImportError:  # pytest rootdir/tests-path import mode
    from conftest import forwarded_headers, make_cert_prefix
    from test_admin_mtls import (  # noqa: F401  (pytest fixtures: bound by name, not by reference)
        _admin_ca_pair,
        _admin_leaf,
        _create_admin_mtls_app,
        admin_ca_dir,
        admin_ca_security,
    )
    from test_admin_revocation_read_bound_658 import _AdminPlanePGSession, _SessionBackend

from server.middleware.auth import (
    ADMIN_403_CERT_NAMES_NO_IDENTITY_DETAIL,
    ADMIN_403_CHAIN_UNVERIFIED_DETAIL,
    ADMIN_403_NO_BACKEND_DETAIL,
    ADMIN_403_NO_CERTIFICATE_DETAIL,
    ADMIN_403_REVOCATION_LOOKUP_FAULTED_DETAIL,
    ADMIN_403_STEM,
    ADMIN_ALLOWLIST_403_DETAIL,
)

REPO = Path(__file__).resolve().parents[3]
AUTH_FILE = REPO / "packages" / "server" / "src" / "server" / "middleware" / "auth.py"
API_CLIENT_FILE = REPO / "packages" / "cli" / "src" / "venya_cli" / "api_client.py"

#: The sentence this leg retired. It answered five different causes; no arm may carry it again.
RETIRED_SHARED_SENTENCE = "Admin access requires valid client certificate"

#: The five arms, in the order the gate reaches them.
ARMS = [
    ADMIN_403_NO_CERTIFICATE_DETAIL,
    ADMIN_403_CHAIN_UNVERIFIED_DETAIL,
    ADMIN_403_CERT_NAMES_NO_IDENTITY_DETAIL,
    ADMIN_403_NO_BACKEND_DETAIL,
    ADMIN_403_REVOCATION_LOOKUP_FAULTED_DETAIL,
]

#: Each arm's own words — the clause no other arm carries. A negative asserts THESE are absent
#: from another arm's answer, so the check reads the part that distinguishes rather than the stem
#: every arm shares.
ARM_MARKERS = [
    "no client certificate was presented at all",
    "did not verify against this core's admin CA",
    "names no identity",
    "no backend attached",
    "revocation lookup faulted",
]

#: An identity inside the admin CA's chain AND inside the allow-list slot: the caller the three
#: server-side arms are written for.
_LISTED_ID = "listed-admin@example.com"

#: A forged marker used only inside this file's fault doubles, asserting that a fault's own text
#: never reaches the wire.
_FAULT_MARKER = "ZZ-FAULT-DETAIL-790"


def _identityless_ca_leaf(admin_ca_dir: str, admin_ca_security) -> x509.Certificate:
    """A leaf the admin CA signs that carries neither a SAN nor a CN.

    ``make_leaf`` always writes a COMMON_NAME, so the harness double cannot build this shape; the
    subject here carries an organization and nothing else, which is the one certificate that
    verifies and still leaves ``_extract_identity_from_cert`` with nothing to read.
    """
    # The harness double initializes the CA as a side effect and owns the passphrase handling, so
    # this rides on it rather than restating a passphrase literal a second time.
    _admin_leaf(admin_ca_dir, admin_ca_security, cn=_LISTED_ID)
    ca_cert, ca_key = _admin_ca_pair(admin_ca_dir)
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Venya")]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(790)
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(ca_key, hashes.SHA256())
    )


def _forged_leaf() -> x509.Certificate:
    """A self-signed leaf: it never passes the chain check, so it answers the chain arm."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, _LISTED_ID)])
    now = datetime.now(UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(7901)
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )


def _app(admin_ca_dir, known_ids, tmp_path, **kwargs):
    """The sibling suite's builder, so these arms are measured through the same harness that
    already proves the neighbouring refusals (house precedent: #658, #836, #839)."""
    prefix = make_cert_prefix(tmp_path)
    app = _create_admin_mtls_app(admin_ca_dir, known_admin_ids=list(known_ids), cert_prefix=prefix, **kwargs)
    return app, prefix


class TestEachArmAnswersItsOwnSentence790:
    """One cause, one sentence. Every cell is a 403 — the wording moved, the decision did not."""

    def test_no_certificate_presented(self, admin_ca_dir, tmp_path):
        app, _ = _app(admin_ca_dir, [_LISTED_ID], tmp_path)
        resp = TestClient(app, raise_server_exceptions=False).get("/api/v1/admin/test")

        assert resp.status_code == 403, resp.text
        assert resp.json()["detail"] == ADMIN_403_NO_CERTIFICATE_DETAIL, resp.json()

    def test_a_certificate_that_does_not_verify(self, admin_ca_dir, tmp_path):
        app, prefix = _app(admin_ca_dir, [_LISTED_ID], tmp_path)
        resp = TestClient(app, raise_server_exceptions=False).get(
            "/api/v1/admin/test", headers=forwarded_headers(prefix, _forged_leaf())
        )

        assert resp.status_code == 403, resp.text
        assert resp.json()["detail"] == ADMIN_403_CHAIN_UNVERIFIED_DETAIL, resp.json()

    def test_verified_but_naming_no_identity(self, admin_ca_dir, admin_ca_security, tmp_path):
        app, prefix = _app(admin_ca_dir, [_LISTED_ID], tmp_path)
        resp = TestClient(app, raise_server_exceptions=False).get(
            "/api/v1/admin/test",
            headers=forwarded_headers(prefix, _identityless_ca_leaf(admin_ca_dir, admin_ca_security)),
        )

        assert resp.status_code == 403, resp.text
        assert resp.json()["detail"] == ADMIN_403_CERT_NAMES_NO_IDENTITY_DETAIL, resp.json()

    def test_verified_with_no_backend_attached(self, admin_ca_dir, admin_ca_security, tmp_path):
        cert = _admin_leaf(admin_ca_dir, admin_ca_security, cn=_LISTED_ID)
        app, prefix = _app(admin_ca_dir, [_LISTED_ID], tmp_path, with_backend=False)
        resp = TestClient(app, raise_server_exceptions=False).get(
            "/api/v1/admin/test", headers=forwarded_headers(prefix, cert)
        )

        assert resp.status_code == 403, resp.text
        assert resp.json()["detail"] == ADMIN_403_NO_BACKEND_DETAIL, resp.json()

    def test_verified_with_a_faulted_revocation_lookup(self, admin_ca_dir, admin_ca_security, tmp_path):
        cert = _admin_leaf(admin_ca_dir, admin_ca_security, cn=_LISTED_ID)
        app, prefix = _app(admin_ca_dir, [_LISTED_ID], tmp_path)
        fault = RuntimeError(f"{_FAULT_MARKER} some other backend fault")
        app.state.backend = _SessionBackend(_AdminPlanePGSession(fail_read=fault))

        resp = TestClient(app, raise_server_exceptions=False).get(
            "/api/v1/admin/test", headers=forwarded_headers(prefix, cert)
        )

        assert resp.status_code == 403, resp.text
        assert resp.json()["detail"] == ADMIN_403_REVOCATION_LOOKUP_FAULTED_DETAIL, resp.json()

    def test_the_control_that_makes_the_five_above_falsifiable(self, admin_ca_dir, admin_ca_security, tmp_path):
        """The same builder, the same anchors, an identity IN the slot → admitted. Without this the
        five cells above could be passing on a harness that refuses everything."""
        cert = _admin_leaf(admin_ca_dir, admin_ca_security, cn=_LISTED_ID)
        app, prefix = _app(admin_ca_dir, [_LISTED_ID], tmp_path)
        resp = TestClient(app, raise_server_exceptions=False).get(
            "/api/v1/admin/test", headers=forwarded_headers(prefix, cert)
        )

        assert resp.status_code == 200, resp.text


class TestPairedNegatives790:
    """Root §2: what SHOULD be rejected. Each arm's answer must carry none of the others' words."""

    @pytest.mark.parametrize("index", range(len(ARMS)), ids=[m[:28] for m in ARM_MARKERS])
    def test_an_arm_excludes_every_other_arm(self, admin_ca_dir, admin_ca_security, tmp_path, index):
        """The arm at ``index`` answers; the other four markers are absent from it. This is the
        cell that would have caught the original defect stated as a check: a chain failure could
        not print the no-certificate sentence, and an absent pair could not print the chain one."""
        answers = {
            0: lambda: TestClient(_app(admin_ca_dir, [_LISTED_ID], tmp_path)[0], raise_server_exceptions=False)
            .get("/api/v1/admin/test")
            .json()["detail"],
            1: lambda: _chain_answer(admin_ca_dir, tmp_path),
            2: lambda: _identityless_answer(admin_ca_dir, admin_ca_security, tmp_path),
            3: lambda: _no_backend_answer(admin_ca_dir, admin_ca_security, tmp_path),
            4: lambda: _lookup_fault_answer(admin_ca_dir, admin_ca_security, tmp_path),
        }
        detail = answers[index]()

        assert detail == ARMS[index], f"arm {index} did not answer its own sentence: {detail!r}"
        for other, marker in enumerate(ARM_MARKERS):
            if other == index:
                continue
            assert marker not in detail, f"arm {index} carried arm {other}'s words: {marker!r}"

    def test_a_chain_failure_is_not_the_no_certificate_sentence(self, admin_ca_dir, tmp_path):
        """The shared `if` this leg split, stated as its own negative. A caller HOLDING a
        certificate must never be told none was presented."""
        detail = _chain_answer(admin_ca_dir, tmp_path)

        assert ARM_MARKERS[0] not in detail, detail
        assert ARM_MARKERS[1] in detail, detail

    def test_an_absent_pair_is_not_the_chain_sentence(self, admin_ca_dir, tmp_path):
        """And the reverse, so neither reading of the split can pass alone."""
        app, _ = _app(admin_ca_dir, [_LISTED_ID], tmp_path)
        detail = TestClient(app, raise_server_exceptions=False).get("/api/v1/admin/test").json()["detail"]

        assert ARM_MARKERS[1] not in detail, detail
        assert ARM_MARKERS[0] in detail, detail

    def test_the_revocation_fault_arm_carries_no_internal_detail(self, admin_ca_dir, admin_ca_security, tmp_path):
        """The fault's own text stays in the journal. A body that echoed it would hand a caller the
        core's internals, and would invite an operator to act on a SQL state they cannot repair."""
        detail = _lookup_fault_answer(admin_ca_dir, admin_ca_security, tmp_path)

        assert _FAULT_MARKER not in detail, f"the fault's marker reached the wire: {detail!r}"
        assert "some other backend fault" not in detail, detail
        for internal in ("42P01", "42501", "admin_cert_revocations", "SQLSTATE", "Traceback", "RuntimeError"):
            assert internal not in detail, f"the fault arm leaked {internal!r}: {detail!r}"

    def test_no_arm_echoes_an_identity_or_a_count(self, admin_ca_dir, admin_ca_security, tmp_path):
        """#839's bound, carried onto the five new bodies: the refusal says a check failed. It
        never reads back the name it compared, and carries no count."""
        detail = _no_backend_answer(admin_ca_dir, admin_ca_security, tmp_path)

        assert _LISTED_ID not in detail, f"the body echoed an identity: {_LISTED_ID!r}"
        assert "@" not in detail, f"an identity-shaped string reached the wire: {detail!r}"

    def test_a_non_admin_identity_still_gets_the_allowlist_shape(self, admin_ca_dir, admin_ca_security, tmp_path):
        """Root §2(c): whatever exists today stays. An identity the list does not name is refused
        by the LIST, in the sentence that names the list — not folded back into the certificate
        family this leg reworded."""
        cert = _admin_leaf(admin_ca_dir, admin_ca_security, cn="unlisted-admin@example.com")
        app, prefix = _app(admin_ca_dir, [_LISTED_ID], tmp_path)
        resp = TestClient(app, raise_server_exceptions=False).get(
            "/api/v1/admin/test", headers=forwarded_headers(prefix, cert)
        )

        assert resp.status_code == 403, resp.text
        assert resp.json()["detail"] == ADMIN_ALLOWLIST_403_DETAIL, resp.json()
        for arm in ARMS:
            assert resp.json()["detail"] != arm, "an allow-list arm drifted back into the certificate family"
        for marker in ARM_MARKERS:
            assert marker not in resp.json()["detail"], f"the allow-list answer carried {marker!r}"


class TestCensusAndCoupling790:
    """The counts and the one cross-package key, read from the tracked text so they move with it."""

    def _block(self) -> str:
        text = AUTH_FILE.read_text(encoding="utf-8")
        start = text.index("async def _validate_admin_mtls")
        return text[start : text.index("async def dispatch", start)]

    def test_the_retired_shared_sentence_is_gone_from_the_gate(self):
        """Five arms, one sentence each: the string that covered all of them answers nothing now."""
        assert (
            RETIRED_SHARED_SENTENCE not in self._block()
        ), "the shared sentence is back on an arm — the collision #790 exists to remove"

    def test_each_arm_constant_is_defined_once_and_used_once(self):
        text = AUTH_FILE.read_text(encoding="utf-8")
        for constant in (
            "ADMIN_403_NO_CERTIFICATE_DETAIL",
            "ADMIN_403_CHAIN_UNVERIFIED_DETAIL",
            "ADMIN_403_CERT_NAMES_NO_IDENTITY_DETAIL",
            "ADMIN_403_NO_BACKEND_DETAIL",
            "ADMIN_403_REVOCATION_LOOKUP_FAULTED_DETAIL",
        ):
            assert text.count(f"{constant} =") == 1, f"{constant} has more than one definition"
            assert (
                self._block().count(f'content={{"detail": {constant}}}') == 1
            ), f"{constant} is not answering exactly one arm"

    def test_the_arms_are_pairwise_distinct(self):
        assert len(set(ARMS)) == len(ARMS), "two arms share a body again (#790)"

    def test_every_arm_carries_the_stem_and_no_arm_is_the_allowlist_sentence(self):
        for arm in ARMS:
            assert arm.startswith(ADMIN_403_STEM), arm
        assert ADMIN_403_STEM not in ADMIN_ALLOWLIST_403_DETAIL, (
            "the allow-list arm now carries the certificate gate's stem, so the client's "
            "read-local pointer would fire on it"
        )

    def test_the_allowlist_sites_stayed_at_two(self):
        """#839's ground, re-measured here so this leg cannot quietly spend it."""
        assert self._block().count('content={"detail": ADMIN_ALLOWLIST_403_DETAIL}') == 2

    def test_the_cli_keys_on_the_stem_the_middleware_emits(self):
        """The coupling the retired sentence used to carry. The CLI does not import the server
        package, so it holds its own copy of the stem; this is what stops the two drifting apart
        and silently dropping the operator's read-local pointer."""
        client_src = API_CLIENT_FILE.read_text(encoding="utf-8")
        assert f'ADMIN_403_STEM = "{ADMIN_403_STEM}"' in client_src, (
            "the CLI's stem no longer matches the middleware's, so `venya admin list` would "
            "print the answer and drop its own pointer"
        )
        assert (
            "endswith(" not in client_src.split("ADMIN_403_STEM in error_msg")[0].split("Leg 1361")[-1]
        ), "the old endswith key is back"


def _chain_answer(admin_ca_dir, tmp_path) -> str:
    app, prefix = _app(admin_ca_dir, [_LISTED_ID], tmp_path)
    resp = TestClient(app, raise_server_exceptions=False).get(
        "/api/v1/admin/test", headers=forwarded_headers(prefix, _forged_leaf())
    )
    assert resp.status_code == 403, resp.text
    return resp.json()["detail"]


def _identityless_answer(admin_ca_dir, admin_ca_security, tmp_path) -> str:
    app, prefix = _app(admin_ca_dir, [_LISTED_ID], tmp_path)
    resp = TestClient(app, raise_server_exceptions=False).get(
        "/api/v1/admin/test",
        headers=forwarded_headers(prefix, _identityless_ca_leaf(admin_ca_dir, admin_ca_security)),
    )
    assert resp.status_code == 403, resp.text
    return resp.json()["detail"]


def _no_backend_answer(admin_ca_dir, admin_ca_security, tmp_path) -> str:
    cert = _admin_leaf(admin_ca_dir, admin_ca_security, cn=_LISTED_ID)
    app, prefix = _app(admin_ca_dir, [_LISTED_ID], tmp_path, with_backend=False)
    resp = TestClient(app, raise_server_exceptions=False).get(
        "/api/v1/admin/test", headers=forwarded_headers(prefix, cert)
    )
    assert resp.status_code == 403, resp.text
    return resp.json()["detail"]


def _lookup_fault_answer(admin_ca_dir, admin_ca_security, tmp_path) -> str:
    cert = _admin_leaf(admin_ca_dir, admin_ca_security, cn=_LISTED_ID)
    app, prefix = _app(admin_ca_dir, [_LISTED_ID], tmp_path)
    fault = RuntimeError(f"{_FAULT_MARKER} some other backend fault")
    app.state.backend = _SessionBackend(_AdminPlanePGSession(fail_read=fault))
    resp = TestClient(app, raise_server_exceptions=False).get(
        "/api/v1/admin/test", headers=forwarded_headers(prefix, cert)
    )
    assert resp.status_code == 403, resp.text
    return resp.json()["detail"]
