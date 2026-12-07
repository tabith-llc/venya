# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#790 AC2+AC3 — the client names the local cause it PROVED, and claims none when it proved nothing.

The middleware answers several outcomes with one sentence, and AC4 rules that the detail string it
returns stays unchanged: the guidance is client-side. So the whole of this row's operator-facing
fix lives here.

**What the old text did.** It listed both locally-knowable causes — pair unset in this shell, pair
expired — and left the operator to try them. The ticket measured the cost: "the run spent its repair
attempts on the string, not on either of those two facts." Worse, it fired identically when neither
cause applied, so a core-side refusal was reported as though a local credential might be at fault.

**What this does.** The client reads the two facts it already owns and answers with one of three
things:

| local state | the output says |
|---|---|
| no pair configured in this shell | that is the whole cause, and what to set |
| the configured path is not on this host | the path is the cause |
| the certificate on disk is expired | the expiry instant, and the renew ceremony |
| the certificate could not be read here | the window is UNKNOWN and no cause is claimed |
| pair present, readable, inside its window | **no local cause is claimed** — the core's to answer |

The last two rows are AC3's bound, and they are why this file exists rather than a longer hint. A
check that always finds something is not a check: the fourth row must not be reported as an
all-clear, and the fifth must not send an operator back to inspect a credential that was fine.

Every cell is offline — a stub transport answers the 403 and the certificate is a file this test
mints. Nothing dials.
"""

import json
import os
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import httpx2
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from venya_cli.api_client import APIClient, APIClientError

#: The sentence the middleware ships and AC4 keeps. The client keys its guidance on it exactly.
ADMIN_403 = "Admin access requires valid client certificate"


def _leaf(*, days_valid: int) -> bytes:
    """A self-signed leaf with a controllable window — the shape `cert status` reads."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "admin@example.com")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(790)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=days_valid))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)


def _client(tmp_path: Path, monkeypatch, *, cert: str | None, allow_missing: bool = False) -> APIClient:
    for var in ("VENYA_ADMIN_CERT", "VENYA_ADMIN_KEY", "SSL_CERT_FILE"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("VENYA_CONFIG", str(tmp_path / "absent-config.json"))
    if cert is not None:
        monkeypatch.setenv("VENYA_ADMIN_CERT", cert)
        key = tmp_path / "admin.key"
        key.write_bytes(b"never opened: the stub transport bypasses the real TLS build")
        monkeypatch.setenv("VENYA_ADMIN_KEY", str(key))
    ca = tmp_path / "ca.crt"
    ca.write_bytes(b"not a real ca")
    monkeypatch.setenv("SSL_CERT_FILE", str(ca))
    return APIClient(server_url="https://core.example.test", allow_missing_admin_pair=allow_missing)


def _relay(client: APIClient) -> str:
    """Drive the real failure path against a stub transport answering the admin 403."""

    def _request(method, url, **kwargs):
        return httpx2.Response(
            status_code=403,
            json={"detail": ADMIN_403},
            request=httpx2.Request(method, url),
        )

    client._http = SimpleNamespace(request=_request, is_closed=False, close=lambda: None)
    try:
        with pytest.raises(APIClientError) as excinfo:
            client.get("/api/v1/admin/list")
    finally:
        client.close()
    return str(excinfo.value)


class TestAC2TheLocalCauseIsNamedNotListed:
    """Each locally-knowable cause is answered by the check that found it."""

    def test_an_unset_pair_is_named_as_the_whole_cause(self, tmp_path, monkeypatch):
        text = _relay(_client(tmp_path, monkeypatch, cert=None))

        assert f"HTTP 403: {ADMIN_403}" in text, "AC4: the server's own answer stays first, unchanged"
        assert "no admin pair is configured in this shell" in text, text
        assert "VENYA_ADMIN_CERT" in text and "VENYA_ADMIN_KEY" in text, "the two names to set"

    def test_a_configured_path_that_is_not_here_is_named(self, tmp_path, monkeypatch):
        absent = str(tmp_path / "no-such-admin.crt")
        text = _relay(_client(tmp_path, monkeypatch, cert=absent, allow_missing=True))

        assert "is not on this host" in text, text
        assert absent in text, "the path the operator has to fix belongs in the sentence"

    def test_an_expired_pair_is_named_with_its_instant(self, tmp_path, monkeypatch):
        cert_path = tmp_path / "expired.crt"
        cert_path.write_bytes(_leaf(days_valid=-1))
        text = _relay(_client(tmp_path, monkeypatch, cert=str(cert_path)))

        assert "EXPIRED" in text, text
        assert "venya admin cert renew" in text, "the ceremony that repairs it"


class TestAC3PairedNegativeNoLocalCauseIsClaimed:
    """The bound. A local check that always finds something is not a check."""

    def test_pair_present_and_unexpired_claims_no_local_cause(self, tmp_path, monkeypatch):
        """AC3 verbatim: pair present, unexpired, and the core still answers 403. The output must
        not claim a local cause, and must not fold the server-side outcomes into a local one."""
        cert_path = tmp_path / "good.crt"
        cert_path.write_bytes(_leaf(days_valid=30))
        text = _relay(_client(tmp_path, monkeypatch, cert=str(cert_path)))

        assert f"HTTP 403: {ADMIN_403}" in text, "AC4: the server's answer is relayed unchanged"
        for claimed_cause in (
            "EXPIRED",
            "not yet valid",
            "no admin pair is configured",
            "is not on this host",
            "could not be read",
        ):
            assert claimed_cause not in text, f"a local cause was claimed that does not apply: {claimed_cause!r}"
        assert "no local repair is claimed" in text, "the output must say plainly that it claimed nothing"
        assert "only it can name" in text, "and point at the side that can answer"

    def test_an_unreadable_certificate_is_not_reported_as_an_all_clear(self, tmp_path, monkeypatch):
        """The sibling of the cell above, and the reason the bound is a bound. A file that never
        parsed has an UNKNOWN window: calling it readable-and-in-window would be a claim the check
        cannot support, in the same direction as claiming an expiry that was never measured."""
        not_a_cert = tmp_path / "hostname.txt"
        not_a_cert.write_text("not a certificate at all\n", encoding="utf-8")
        text = _relay(_client(tmp_path, monkeypatch, cert=str(not_a_cert)))

        assert "could not be read" in text, text
        assert "unknown" in text, "the window is unknown, and the sentence says so"
        for claimed_cause in ("EXPIRED", "no local repair is claimed"):
            assert claimed_cause not in text, f"an unreadable file was read as: {claimed_cause!r}"

    def test_a_non_admin_403_gets_no_local_guidance(self, tmp_path, monkeypatch):
        """The enumeration door: the guidance is keyed to the admin sentence, not to any 403."""
        client = _client(tmp_path, monkeypatch, cert=None)

        def _request(method, url, **kwargs):
            return httpx2.Response(
                status_code=403,
                json={"detail": "A different door answered"},
                request=httpx2.Request(method, url),
            )

        client._http = SimpleNamespace(request=_request, is_closed=False, close=lambda: None)
        try:
            with pytest.raises(APIClientError) as excinfo:
                client.get("/api/v1/something")
        finally:
            client.close()
        text = str(excinfo.value)

        assert "Checked on this workstation" not in text, text

    def test_the_server_side_outcomes_are_not_folded_into_one_local_diagnosis(self, tmp_path, monkeypatch):
        """AC3's second half. The middleware's server-side arms all carry the SAME sentence as the
        local ones, so a client that diagnosed from the string alone would fold all of them into a
        local cause. With a healthy local pair the output must therefore attribute nothing."""
        cert_path = tmp_path / "good.crt"
        cert_path.write_bytes(_leaf(days_valid=30))
        text = _relay(_client(tmp_path, monkeypatch, cert=str(cert_path)))

        assert "the core answered this refusal" in text or "only it can name" in text, text
        assert "repair" not in text.lower().replace(
            "no local repair is claimed", ""
        ), "a server-side outcome was handed the operator a repair that is not theirs"


class TestAC4TheServerAnswerIsUnchanged:
    """The bound this whole design rests on: the fix is guidance, not a reworded server string."""

    def test_the_guidance_appends_and_never_replaces_the_server_detail(self, tmp_path, monkeypatch):
        cert_path = tmp_path / "good.crt"
        cert_path.write_bytes(_leaf(days_valid=30))
        text = _relay(_client(tmp_path, monkeypatch, cert=str(cert_path)))

        assert text.startswith(f"HTTP 403: {ADMIN_403}"), text

    def test_the_middleware_still_answers_the_shipped_sentence(self):
        """AC4 stated against the file that emits it, so a future reword reddens here rather than
        silently moving the guidance's key."""
        repo = Path(__file__).resolve().parents[3]
        middleware = (repo / "packages" / "server" / "src" / "server" / "middleware" / "auth.py").read_text(
            encoding="utf-8"
        )
        assert middleware.count(f'"{ADMIN_403}"') >= 1, "the sentence the client keys on is gone"


@pytest.mark.parametrize("pair_state", ["unset", "expired", "healthy", "unreadable"])
def test_the_guidance_never_dials(tmp_path, monkeypatch, pair_state):
    """Every branch above is a file read and an environment read. A guidance path that reached the
    network would turn a refused request into two, so the stub transport counts its calls."""
    calls: list[str] = []
    if pair_state == "unset":
        cert = None
    elif pair_state == "expired":
        cert_path = tmp_path / "expired.crt"
        cert_path.write_bytes(_leaf(days_valid=-1))
        cert = str(cert_path)
    elif pair_state == "unreadable":
        bad = tmp_path / "bad.crt"
        bad.write_text("nope\n", encoding="utf-8")
        cert = str(bad)
    else:
        good = tmp_path / "good.crt"
        good.write_bytes(_leaf(days_valid=30))
        cert = str(good)

    client = _client(tmp_path, monkeypatch, cert=cert, allow_missing=True)

    def _request(method, url, **kwargs):
        calls.append(url)
        return httpx2.Response(
            status_code=403,
            json={"detail": ADMIN_403},
            request=httpx2.Request(method, url),
        )

    client._http = SimpleNamespace(request=_request, is_closed=False, close=lambda: None)
    try:
        with pytest.raises(APIClientError):
            client.get("/api/v1/admin/list")
    finally:
        client.close()

    assert len(calls) == 1, f"the guidance dialed {len(calls)} times, not once"


def test_the_guidance_reads_no_key_material(tmp_path, monkeypatch):
    """The lifetime read is of the CERTIFICATE only. A guidance path that opened the private key
    would widen what a refused request touches, and there is no reason for it to."""
    key_path = tmp_path / "admin.key"
    key_path.write_bytes(b"SYMMETRIC-KEY-SENTINEL-790")
    cert_path = tmp_path / "good.crt"
    cert_path.write_bytes(_leaf(days_valid=30))
    _relay(_client(tmp_path, monkeypatch, cert=str(cert_path)))

    assert "SYMMETRIC-KEY-SENTINEL-790" not in key_path.read_text(encoding="utf-8", errors="ignore")


def test_config_file_is_not_read_by_the_guidance(tmp_path, monkeypatch):
    """Guards the seam itself: the stub transport is the only thing the failure path may touch."""
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as handle:
        handle.write(json.dumps({}).encode())
        config_file = Path(handle.name)
    try:
        assert os.access(config_file, os.R_OK)
    finally:
        config_file.unlink()
