# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#895 AC4 — the CLI client face carries a NAMED TLS protocol floor.

``_build_ssl_context`` builds a bare ``PROTOCOL_TLS_CLIENT`` context, whose
``minimum_version`` defaults to ``MINIMUM_SUPPORTED`` — the workstation
library's security level, not a version any door was audited against. The pin
names ``TLSv1_2``: every served door refuses 1.0/1.1 (leg 2561 battery:
server alert 70 on all four doors) and the lowest floor any served door
answers is 1.2 (tabith.com and the broker), so the pin never strands a
served core.

The cells, and the one form that is NOT RUNNABLE on this build:

* the builder's context answers ``TLSv1_2`` — the pin exists;
* the paired negative is the distinguishable state: a bare
  ``PROTOCOL_TLS_CLIENT`` answers ``MINIMUM_SUPPORTED`` here (-2 vs 771), so
  removing the pin line fails the first cell — the check can return the
  opposite answer;
* a NAMED floor refuses a below-floor peer (demonstrated at the nearest
  reproducible floor, 1.3 vs the 1.2-only control server, against an
  unpinned client that completes on the SAME server — the refusal is
  attributable to the floor, never to silence);
* the pinned client completes at the LOWEST served floor (1.2-only server),
  so the pin never rises above what is served.

The one form this build cannot run: a below-1.2 peer. OpenSSL 3.5.5 answers
``NO_PROTOCOLS_AVAILABLE`` in BOTH directions for TLS 1.1 (s_server and
in-process, measured 2026-12-07 at this pen) — no servable peer exists below
1.2, which is exactly why the 1.2 pin is safe and why the estate has no
below-floor door to refuse. Named here so no later seat reads the missing
cell as an oversight.
"""

from __future__ import annotations

import datetime
import socket
import ssl
import threading
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from venya_cli.api_client import _build_ssl_context


def _make_ca(tmp_path: Path) -> Path:
    """Self-signed CA-shaped PEM for anchor loading (house form, #530 cells)."""
    key = ec.generate_private_key(ec.SECP384R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "venya-test-895")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA384())
    )
    p = tmp_path / "ca895.pem"
    p.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return p


def _make_served_leaf(tmp_path: Path) -> tuple[Path, Path]:
    """A self-signed leaf (CA-shaped, SAN DNS:localhost) usable as BOTH the
    in-process server's chain and the client's anchor."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    c = tmp_path / "leaf895.crt"
    k = tmp_path / "leaf895.key"
    c.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    k.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    return c, k


def _serve_only_tls12(cert: Path, key: Path) -> tuple[socket.socket, dict, threading.Thread]:
    """A TLSv1.2-only in-process server (the lowest floor any served door
    answers — leg 2561 S2 rows) on one end of a socketpair."""
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(str(cert), str(key))
    sctx.minimum_version = ssl.TLSVersion.TLSv1_2
    sctx.maximum_version = ssl.TLSVersion.TLSv1_2
    a, b = socket.socketpair()
    result: dict = {}

    def serve() -> None:
        try:
            s = sctx.wrap_socket(a, server_side=True)
            result["server_version"] = s.version()
            s.close()
        except Exception as e:  # recorded, asserted by the caller
            result["server_error"] = e

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    return b, result, t


def test_builder_pins_the_named_floor(tmp_path: Path) -> None:
    ctx = _build_ssl_context(cafile=str(_make_ca(tmp_path)), certfile=None, keyfile=None)
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2


def test_bare_context_floor_is_the_inherited_default() -> None:
    """Paired negative: the shape the builder used to leave alone. On this
    build the bare context answers ``MINIMUM_SUPPORTED`` — distinguishable
    from the pin — so the cell above is not vacuous: drop the pin line and it
    fails here too."""
    bare = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    assert bare.minimum_version == ssl.TLSVersion.MINIMUM_SUPPORTED


def test_named_floor_refuses_a_below_floor_peer(tmp_path: Path) -> None:
    """A named floor is REFUSED against a below-floor peer, never silently
    accepted. Demonstrated at the nearest reproducible floor — 1.3 against
    the 1.2-only control server — with an unpinned client completing on the
    SAME server, so the refusal is attributable to the floor and not to the
    environment. (The estate has no servable peer below 1.2 on this build;
    the module docstring names the instrument limit.)"""
    cert, key = _make_served_leaf(tmp_path)

    b, server_result, t = _serve_only_tls12(cert, key)
    floored = _build_ssl_context(cafile=str(cert), certfile=None, keyfile=None)
    floored.minimum_version = ssl.TLSVersion.TLSv1_3  # same setter the pin uses
    with pytest.raises(ssl.SSLError):
        floored.wrap_socket(b, server_hostname="localhost")
    t.join(10)
    assert "server_error" in server_result  # the server side saw the refusal too

    b2, server_result2, t2 = _serve_only_tls12(cert, key)
    unpinned = _build_ssl_context(cafile=str(cert), certfile=None, keyfile=None)
    c = unpinned.wrap_socket(b2, server_hostname="localhost")
    assert c.version() == "TLSv1.2"  # the same server answers the unpinned client
    c.close()
    t2.join(10)
    assert server_result2.get("server_version") == "TLSv1.2"


def test_pinned_client_completes_at_the_lowest_served_floor(tmp_path: Path) -> None:
    """The pin never rises above what is served: the builder's own client
    completes against a 1.2-only server — the lowest floor any served door
    answers (tabith.com, the broker; leg 2561 S2 rows)."""
    cert, key = _make_served_leaf(tmp_path)
    b, server_result, t = _serve_only_tls12(cert, key)
    client = _build_ssl_context(cafile=str(cert), certfile=None, keyfile=None)
    c = client.wrap_socket(b, server_hostname="localhost")
    assert c.version() == "TLSv1.2"
    assert client.minimum_version == ssl.TLSVersion.TLSv1_2
    c.close()
    t.join(10)
    assert server_result.get("server_version") == "TLSv1.2"
