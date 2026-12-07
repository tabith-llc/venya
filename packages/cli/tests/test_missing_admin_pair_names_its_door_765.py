# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#765 — a workstation that cannot present an admin certificate says so itself, and says where that credential lives.

**The answer this leg implements.** Issue 765 asked whether remote administration is a supported shape at
all, and the answer recorded on the row is reading 1: **core-local only, by design**. The installer mints the
machine-plane pair under `/etc/venya/admin/` at mode `0600` inside a `0700` directory and its closing banner
says the pair is never copied off that host. A credential the product forbids from leaving the core is a
credential a workstation was never meant to present, so the CLI should stop and say so rather than dial bare
and hand back a server certificate error to someone holding a login token.

**What was added, and what was deliberately not.** One refusal, in one place, on the condition the CLI can
actually answer locally: the admin pair is configured in this environment and the file it points at is not on
this host. Nothing was removed. The read-local hint at the relayed `403` (the two causes a workstation can
check itself) still fires on exactly the one server string it is keyed to — widening it to any `403` would
tell a caller which of the admin middleware's sites answered, and that door stays shut. No new capability
appears behind the friendlier sentence: the text names no bypass, and the pair-unset shape (an install that
runs admin commands on a session) is proven below to behave exactly as it did.

Harness: the real constructor and the real `request` path with an injected stub transport (the documented
seam), so `APIClient._http` never builds a socket. Every cell is offline.
"""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import httpx2
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from venya_cli import api_client as api_client_module
from venya_cli.api_client import APIClient, APIClientError

#: The admin middleware's certificate-gate stem (#790) and the sentence its absent-pair arm adds.
#: #790 replaced the one string these cells used to share with five arms under this stem; the
#: cells' claims are unchanged, so they now key on an arm the gate answers today.
CERT_DOOR_STEM = "Admin access was refused by the admin certificate check"
CERT_DOOR_DETAIL = f"{CERT_DOOR_STEM}: no client certificate was presented at all."
#: The pair-unset / pair-missing causes are NOT this string, and this leg must not merge them.
OTHER_403_DETAIL = "Admin access requires a listed admin identity"


def _pair(tmp_path: Path, *, days_left: int = 30) -> tuple[Path, Path]:
    """A readable admin cert/key pair on disk, mode 0600 on the key (the shipped client warns on looser)."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "admin@example.com")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(11)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=days_left))
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp_path / "admin.crt", tmp_path / "admin.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    key_path.chmod(0o600)
    return cert_path, key_path


def _stub_transport(detail: str) -> SimpleNamespace:
    def _request(method, url, **kwargs):
        response = httpx2.Response(
            status_code=403,
            json={"detail": detail},
            request=httpx2.Request(method, url),
        )
        return response

    return SimpleNamespace(request=_request, is_closed=False, close=lambda: None)


def _client(tmp_path: Path, monkeypatch, *, cert: str | None = None, key: str | None = None) -> APIClient:
    for var in ("VENYA_ADMIN_CERT", "VENYA_ADMIN_KEY", "SSL_CERT_FILE"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("VENYA_CONFIG", str(tmp_path / "absent-config.json"))
    if cert:
        monkeypatch.setenv("VENYA_ADMIN_CERT", cert)
    if key:
        monkeypatch.setenv("VENYA_ADMIN_KEY", key)
    ca = tmp_path / "ca.crt"
    ca.write_bytes(b"not a real ca")  # never loaded: the stub transport bypasses the real build
    monkeypatch.setenv("SSL_CERT_FILE", str(ca))
    return APIClient(server_url="https://core.example.test")


class TestTheRefusalAnswersLocally:
    """AC1 + AC2 — the missing file is answered on this host, before any request, with its own sentence."""

    def test_no_transport_is_built_and_nothing_is_sent(self, tmp_path, monkeypatch):
        built: list[int] = []
        monkeypatch.setattr(api_client_module.httpx2, "Client", lambda *a, **k: built.append(1) or object())
        with pytest.raises(APIClientError) as excinfo:
            _client(tmp_path, monkeypatch, cert=str(tmp_path / "gone.crt"), key=str(tmp_path / "gone.key"))
        assert "which does not exist" in str(excinfo.value)
        assert built == [], "an HTTP client was constructed for a credential that is not on this host"

    def test_the_sentence_names_the_door_that_answered(self, tmp_path, monkeypatch):
        with pytest.raises(APIClientError) as excinfo:
            _client(tmp_path, monkeypatch, cert=str(tmp_path / "gone.crt"), key=str(tmp_path / "gone.key"))
        text = str(excinfo.value)
        assert "Nothing was sent" in text, text
        assert "not a core refusing you" in text, "the refusal still reads like a server answer"
        assert "workstation checking its own credential" in text, text

    def test_the_sentence_says_the_credential_is_core_local(self, tmp_path, monkeypatch):
        with pytest.raises(APIClientError) as excinfo:
            _client(tmp_path, monkeypatch, cert=str(tmp_path / "gone.crt"), key=str(tmp_path / "gone.key"))
        text = str(excinfo.value)
        assert "Admin client certificates live on the core host" in text, text
        assert "run there" in text or "is run there" in text, text

    def test_the_person_shaped_alternative_is_still_named(self, tmp_path, monkeypatch):
        """Additive, not a replacement: the ceremony road #619 pinned stays in the sentence."""
        with pytest.raises(APIClientError) as excinfo:
            _client(tmp_path, monkeypatch, cert=str(tmp_path / "gone.crt"), key=str(tmp_path / "gone.key"))
        text = str(excinfo.value)
        for fragment in ("venya setup", "venya login", "venya admin cert renew", "Do not copy"):
            assert fragment in text, fragment

    def test_the_first_sentence_stays_byte_stable(self, tmp_path, monkeypatch):
        """Issue 619's contract, restated here so this leg cannot be the one that broke it."""
        dead = str(tmp_path / "gone.crt")
        with pytest.raises(APIClientError) as excinfo:
            _client(tmp_path, monkeypatch, cert=dead, key=str(tmp_path / "gone.key"))
        assert str(excinfo.value).startswith(f"VENYA_ADMIN_CERT points at {dead!r}, which does not exist. ")

    def test_the_key_side_names_the_key_variable(self, tmp_path, monkeypatch):
        cert_path, _ = _pair(tmp_path)
        with pytest.raises(APIClientError) as excinfo:
            _client(tmp_path, monkeypatch, cert=str(cert_path), key=str(tmp_path / "gone.key"))
        assert str(excinfo.value).startswith("VENYA_ADMIN_KEY points at")


class TestNoCapabilityWasSmuggled:
    """AC4's fence — a friendlier sentence must not become a way around the gate."""

    def test_the_sentence_offers_no_bypass(self, tmp_path, monkeypatch):
        with pytest.raises(APIClientError) as excinfo:
            _client(tmp_path, monkeypatch, cert=str(tmp_path / "gone.crt"), key=str(tmp_path / "gone.key"))
        text = str(excinfo.value).lower()
        for banned in ("--force", "--insecure", "admin_mtls__enabled=false", "ssl verification", "no-verify"):
            assert banned not in text, banned

    def test_the_admin_mtls_default_is_untouched(self):
        script = (Path(__file__).resolve().parents[3] / "install-venya-core.sh").read_text(encoding="utf-8")
        assert 'ADMIN_MTLS_ENABLED="${VENYA_ADMIN_MTLS_ENABLED:-true}"' in script


class TestTheOtherCausesStillBehave:
    """Paired negatives on the arms behind the gate's stem, and on the exempt caller."""

    def test_a_present_pair_still_dials_and_relays_the_server_detail_with_the_hint(self, tmp_path, monkeypatch):
        cert_path, key_path = _pair(tmp_path)
        client = _client(tmp_path, monkeypatch, cert=str(cert_path), key=str(key_path))
        client._http = _stub_transport(CERT_DOOR_DETAIL)
        try:
            with pytest.raises(APIClientError) as excinfo:
                client.get("/api/v1/admin/executors/exec-1/enroll")
        finally:
            client.close()
        text = str(excinfo.value)
        assert f"HTTP 403: {CERT_DOOR_DETAIL}" in text, text
        assert "venya admin cert status" in text, "the read-local hint was dropped, not kept"

    def test_an_unset_pair_still_dials_and_is_not_refused_here(self, tmp_path, monkeypatch):
        """The admin-mTLS-off install runs admin commands on a session; this leg must not gate it locally."""
        client = _client(tmp_path, monkeypatch)
        assert client.has_admin_mtls is False
        client._http = _stub_transport(CERT_DOOR_DETAIL)
        try:
            with pytest.raises(APIClientError) as excinfo:
                client.get("/api/v1/admin/executors/exec-1/enroll")
        finally:
            client.close()
        assert "live on the core host" not in str(excinfo.value), "the new refusal reached the session shape"
        assert f"HTTP 403: {CERT_DOOR_DETAIL}" in str(excinfo.value)

    def test_a_different_403_gets_no_read_local_hint(self, tmp_path, monkeypatch):
        """The enumeration door stays shut: the hint is keyed to the gate's stem, not to the status
        code, and an arm outside the family gets nothing."""
        cert_path, key_path = _pair(tmp_path)
        client = _client(tmp_path, monkeypatch, cert=str(cert_path), key=str(key_path))
        client._http = _stub_transport(OTHER_403_DETAIL)
        try:
            with pytest.raises(APIClientError) as excinfo:
                client.get("/api/v1/admin/executors/exec-1/enroll")
        finally:
            client.close()
        text = str(excinfo.value)
        assert OTHER_403_DETAIL in text
        assert "venya admin cert status" not in text, "a hint fired for a site that never named a certificate"

    def test_the_renew_exempt_caller_still_constructs_with_no_pair_on_disk(self, tmp_path, monkeypatch):
        """#667's exemption is existence-only and stays: the mint writes those paths, it does not read them."""
        for var in ("VENYA_ADMIN_CERT", "VENYA_ADMIN_KEY", "SSL_CERT_FILE"):
            monkeypatch.delenv(var, raising=False)
        monkeypatch.setenv("VENYA_ADMIN_CERT", str(tmp_path / "to-be-written.crt"))
        monkeypatch.setenv("VENYA_ADMIN_KEY", str(tmp_path / "to-be-written.key"))
        monkeypatch.setenv("VENYA_CONFIG", str(tmp_path / "absent-config.json"))
        monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "ca.crt"))
        (tmp_path / "ca.crt").write_bytes(b"not a real ca")
        client = APIClient(server_url="https://core.example.test", allow_missing_admin_pair=True)
        try:
            assert client.has_admin_mtls is True
            assert client._admin_certfile is None, "an exempt client half-presented files that are not there"
            assert client._admin_keyfile is None
        finally:
            client.close()


class TestTheVerbHelpsBeforeTheRequest:
    """AC3 — the workstation shape is stated where the operator reads it, not only in an error."""

    def test_executor_enroll_help_names_the_core_local_credential(self):
        import argparse

        from venya_cli.cli import create_parser

        parser = create_parser()
        sub = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
        admin = sub.choices["admin"]
        admin_sub = next(a for a in admin._actions if isinstance(a, argparse._SubParsersAction))
        help_text = admin_sub.choices["executor-enroll"].format_help()
        assert "lives on the core host" in help_text, help_text
        assert "venya admin cert renew" in help_text, help_text

    def test_the_generated_page_carries_the_same_sentence(self):
        doc = (Path(__file__).resolve().parents[3] / "docs" / "cli-reference.md").read_text(encoding="utf-8")
        assert "lives on the core host" in doc, "docs/cli-reference.md was not regenerated"
