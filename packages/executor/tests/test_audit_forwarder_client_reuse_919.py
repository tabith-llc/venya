# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#919 E-D — the audit forwarder builds ONE client per AuditLogger, not one per drain.

Paired negative: two successful drain cycles against a live TLS sink build
exactly ONE ``httpx2.Client``. RED without the fix — every ``_forward_once``
constructed its own client (and paid a full TLS handshake per busy spool).
The second cell pins the other half of the rule: the client IS rebuilt when
the material it is built from changes, so the cache never freezes stale
trust material.

The trust posture is unchanged by this leg: the client is still built from
``_build_forward_ssl_context()`` (#531, CA-only anchors) — same WHAT, longer
lifetime. The #531 suite (real handshakes, host-store prohibition spy) runs
unmodified beside these cells.
"""

from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization

from executor.config import AuditForwarderConfig
from tests.test_audit import make_cert_pair, read_spool
from tests.test_audit_forwarder_trust_anchor_531 import _forwarder, _TlsSink


@pytest.fixture()
def pki(tmp_path: Path):
    """The #531 suite's material, built from its own helpers (house style:
    each test file carries its fixture — see test_probe_ca_502.py)."""
    from tests.test_audit_forwarder_trust_anchor_531 import _ca, _server_leaf, _write

    venya_key, venya_cert = _ca("Venya Test CA 919")
    v_srv_key, v_srv = _server_leaf(venya_key, venya_cert)
    cli_key, cli_cert = _server_leaf(venya_key, venya_cert, hostname="test-executor")

    class _Pki:
        venya_ca = _write(tmp_path, "venya-ca", venya_cert)[0]
        venya_srv, venya_srv_key = _write(tmp_path, "srv-venya", v_srv, v_srv_key)
        client_cert, client_key = _write(tmp_path, "executor", cli_cert, cli_key)

    return _Pki


def _counting_patch(monkeypatch, built: list) -> None:
    """Wrap ``httpx2.Client`` so every construction is recorded."""
    from executor import audit as audit_mod

    real_client = audit_mod.httpx2.Client

    def _counting_client(*a, **k):
        client = real_client(*a, **k)
        built.append(client)
        return client

    monkeypatch.setattr(audit_mod.httpx2, "Client", _counting_client)


class TestForwarderClientReuse:
    def test_two_drains_build_one_client(self, tmp_path: Path, pki, monkeypatch):
        """RED-then-GREEN at the lifetime: 2 drains, 1 client. Without the
        fix this asserts against 2 constructions and fails."""
        built: list = []
        _counting_patch(monkeypatch, built)
        cert_pair = make_cert_pair(tmp_path)
        with _TlsSink(pki.venya_srv, pki.venya_srv_key) as sink:
            cfg = AuditForwarderConfig(
                remote_url=sink.url,
                ca_cert_path=pki.venya_ca,
                spool_path=str(tmp_path / "spool.jsonl"),
                max_batch_lines=10,
            )
            log = _forwarder(cfg, cert_pair)
            try:
                for _ in range(2):
                    log.emit("credential_injected", strategy="memfd")
                    assert log._forward_once() is True
                assert sink.hits == 2, "both drains reached the sink"
                assert read_spool(tmp_path) == [], "accepted batches left the spool"
                assert len(built) == 1, (
                    f"{len(built)} clients built for 2 drain cycles — " "the per-cycle handshake cost is back"
                )
                assert log._forward_client is built[0], "the drain did not use the cached client"
            finally:
                log.shutdown()
        assert log._forward_client is None, "shutdown did not release the reused client"

    def test_client_rebuilds_when_the_material_changes(self, tmp_path: Path, pki, monkeypatch):
        """The other half of the rule: a cache that never rebuilds would
        freeze stale trust material. Changing a field the client is built
        from forces one rebuild, and the drain still succeeds."""
        built: list = []
        _counting_patch(monkeypatch, built)
        cert_pair = make_cert_pair(tmp_path)
        with _TlsSink(pki.venya_srv, pki.venya_srv_key) as sink:
            cfg = AuditForwarderConfig(
                remote_url=sink.url,
                ca_cert_path=pki.venya_ca,
                spool_path=str(tmp_path / "spool.jsonl"),
                max_batch_lines=10,
            )
            log = _forwarder(cfg, cert_pair)
            try:
                log.emit("credential_injected", strategy="memfd")
                assert log._forward_once() is True
                assert len(built) == 1
                # The request timeout is part of the client's build material.
                cfg.request_timeout_seconds = cfg.request_timeout_seconds + 5
                log.emit("command_executed", strategy="memfd")
                assert log._forward_once() is True
                assert len(built) == 2, "the client did not rebuild when its build material changed"
                assert log._forward_client is built[1]
                assert sink.hits == 2
            finally:
                log.shutdown()

    def test_anchor_rotated_at_the_same_path_is_seen_and_refused(self, tmp_path: Path, pki, monkeypatch):
        """RED at 242d8d54 — the path-keyed cache kept the removed anchor's
        trust for the life of the process (5312 D-1): drain 2 ACCEPTED the
        CA-A-signed leaf after the anchor file had been replaced with a
        different CA. GREEN here: the in-place rotation changes the key's
        material, the next drain rebuilds, and the rebuilt client REFUSES the
        old CA's leaf — the handshake fails and the line stays spooled."""
        from tests.test_audit_forwarder_trust_anchor_531 import _ca

        built: list = []
        _counting_patch(monkeypatch, built)
        cert_pair = make_cert_pair(tmp_path)
        with _TlsSink(pki.venya_srv, pki.venya_srv_key) as sink:
            cfg = AuditForwarderConfig(
                remote_url=sink.url,
                ca_cert_path=pki.venya_ca,
                spool_path=str(tmp_path / "spool.jsonl"),
                max_batch_lines=10,
            )
            log = _forwarder(cfg, cert_pair)
            try:
                log.emit("credential_injected", strategy="memfd")
                assert log._forward_once() is True
                assert len(built) == 1
                # The operator rotates the anchor set IN PLACE: the same path
                # now holds a different CA, so the CA that signed the server's
                # leaf is removed from the trust set — and the server keeps
                # presenting the leaf it has.
                _rotated_key, rotated_cert = _ca("Venya Rotated-Out CA 919")
                Path(pki.venya_ca).write_bytes(rotated_cert.public_bytes(serialization.Encoding.PEM))
                log.emit("command_executed", strategy="memfd")
                assert log._forward_once() is False, (
                    "the rotated anchor's leaf was accepted — the removed CA " "is still honoured (D-1)"
                )
                assert len(built) == 2, "the in-place rotation did not force a rebuild"
                assert sink.hits == 1, "the refused leaf still reached the sink as an accepted POST"
                assert read_spool(tmp_path), "the refused line left the spool"
            finally:
                log.shutdown()
