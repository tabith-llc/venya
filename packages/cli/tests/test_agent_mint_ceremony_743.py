# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#743 — the CLI's agent mint ceremony: the signing-hash mirror, the key-out refusal,
the verified binding printed at the end of a successful ceremony, and the refusal text
when the server refuses the redemption.

The client is a fake that RECORDS what the ceremony sends and verifies the attestation
signature against the key the CLI wrote to --key-out — so the cell witnesses the real
signing path (the CLI signs the server-issued, domain-separated message with the key it
generated), not a re-implementation of it.
"""

from __future__ import annotations

import base64
import os
import stat
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from venya_cli.api_client import APIClientError
from venya_cli.commands import _MINT_CURVE_NAME, _agent_sign_hash, cmd_agent_mint


class _FakeClient:
    """Records the ceremony's calls; answers mint with a challenge and verifies the
    redemption's signature against the public half of the key the CLI wrote."""

    def __init__(self, *, redeem_ok: bool = True):
        self.calls: list[tuple[str, dict]] = []
        self.redeem_ok = redeem_ok
        self.mint_message: str | None = None

    def post(self, path: str, json: dict) -> dict:
        self.calls.append((path, json))
        if path.endswith("/agents/mint"):
            self.mint_message = "venya-agent-redemption:agent-x:challenge-nonce"
            return {
                "agent_id": "agent-x",
                "agent_name": json["agent_name"],
                "grantor_user_id": "grantor-1",
                "posture_class": json["posture_class"],
                "keypair_fingerprint": "f" * 64,
                "enrollment_token": "enroll-token-1",
                "enrollment_expires_at": "2026-12-09T23:59:00+00:00",
                "challenge": "challenge-nonce",
                "attestation_message": self.mint_message,
            }
        if path.endswith("/agents/redeem"):
            if not self.redeem_ok:
                raise APIClientError("the server refused the redemption")
            # Verify the signature the way the server does: against the message the server
            # issued, with the public half of the key that was written to --key-out.
            signature = base64.b64decode(json["signature"])
            pub = serialization.load_pem_public_key(json["public_key_pem"].encode("ascii"))
            # The CLI signs with the curve the policy names; the mirror resolves the hash.
            pub.verify(signature, self.mint_message.encode("utf-8"), ec.ECDSA(_agent_sign_hash(_MINT_CURVE_NAME)()))
            return {
                "agent_id": "agent-x",
                "agent_name": "ci-agent",
                "grantor_user_id": "grantor-1",
                "posture_class": "plain-disk",
                "keypair_fingerprint": "f" * 64,
                "attestation": {
                    "verified": True,
                    "attested_at": "2026-12-09T23:10:00+00:00",
                    "challenge": "challenge-nonce",
                    "anchor_session_id": 7,
                    "anchor_token_jti": "jti-grantor-1",
                },
                "credential": {
                    "token": "cred-token-1",
                    "issued_at": "2026-12-09T23:10:00+00:00",
                    "expires_at": "2026-12-10T00:10:00+00:00",
                    "owning_session_id": 7,
                },
            }
        raise AssertionError(f"unexpected call: {path}")


def _args(tmp_path, **over):
    base = {"name": "ci-agent", "posture": "plain-disk", "key_out": str(tmp_path / "agent-key.pem")}
    base.update(over)
    return SimpleNamespace(**base)


def test_sign_hash_mirror_refuses_an_unpaired_curve():
    """The CLI's mirror of the server's curve/hash pairing: the three paired names resolve,
    a name outside them raises — refusing to guess is the rule the mint-curve resolver keeps."""
    assert _agent_sign_hash("secp256r1") is hashes.SHA256
    assert _agent_sign_hash("secp384r1") is hashes.SHA384
    assert _agent_sign_hash("secp521r1") is hashes.SHA512
    with pytest.raises(ValueError):
        _agent_sign_hash("secp112r1")


def test_mint_refuses_an_existing_key_out_path(tmp_path, capsys):
    """Key material is not destroyed by a re-run: an existing --key-out is refused, and the
    file is left byte-identical."""
    key_path = tmp_path / "agent-key.pem"
    key_path.write_bytes(b"ORIGINAL CONTENT")
    rc = cmd_agent_mint(_FakeClient(), _args(tmp_path, key_out=str(key_path)))
    assert rc == 1
    assert "already exists" in capsys.readouterr().err
    assert key_path.read_bytes() == b"ORIGINAL CONTENT"


def test_mint_prints_the_verified_binding(tmp_path, capsys):
    """The ceremony's whole point: the key is generated HERE at 0600, the server-issued
    message is signed with it, and the verified binding prints — the evidence face beside
    the credential whose expiry is its own 15-minute clock."""
    client = _FakeClient()
    args = _args(tmp_path)
    rc = cmd_agent_mint(client, args)
    assert rc == 0
    out = capsys.readouterr().out
    assert "attestation verified: True" in out
    assert "challenge-nonce" in out
    assert "jti-grantor-1" in out
    assert "own 15-minute clock" in out
    assert "shown ONCE" in out
    # The key was written 0600 and is a real private key.
    key_path = tmp_path / "agent-key.pem"
    assert stat.S_IMODE(os.stat(key_path).st_mode) == 0o600
    private = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    assert isinstance(private, ec.EllipticCurvePrivateKey)
    # The mint call carried the public half of the key that was written; the redeem call
    # carried a signature that verifies against the message the server issued (the fake
    # verified it inline, with the curve the policy names).
    assert len(client.calls) == 2
    mint_body = client.calls[0][1]
    public = serialization.load_pem_public_key(mint_body["public_key_pem"].encode("ascii"))
    assert public.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    ) == private.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def test_refused_redemption_names_the_unattested_row(tmp_path, capsys):
    """A redemption the server refuses leaves the registry row UNATTESTED, and the command
    says so — no credential exists, and the repair is named."""
    client = _FakeClient(redeem_ok=False)
    rc = cmd_agent_mint(client, _args(tmp_path))
    assert rc == 1
    err = capsys.readouterr().err
    assert "UNATTESTED" in err
    assert "no credential was issued" in err
    assert "again" in err
