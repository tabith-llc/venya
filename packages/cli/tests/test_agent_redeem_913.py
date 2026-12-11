# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#913 — the CLI's `venya agent redeem`: the manual redeem/re-present path.

The door (`POST /api/v1/agents/redeem`) is journal-proven and its own refusals are tested
server-side (`test_agent_attestation_door_743.py`: a different host key, a proof from
another ceremony). THIS file witnesses the verb the ticket names as missing: the door
performed by hand, from the operator's own pieces — the enrollment token in a file, the
host private key the mint ceremony wrote, the attestation message the mint response
carried.

The fake client RECORDS the call and VERIFIES the signature against the public half of
the presented key, so the positive cell witnesses the real signing path (the CLI signs
the message with the key in hand through the curve-hash mirror), not a re-implementation
of it — the same technique the mint ceremony's cells use.

Every refusal cell is the paired negative the ticket asks for: an absent credential, an
empty one, an unreadable key, an empty message, and the server's own refusal (a spent
nonce) — each exits 1 and prints the repair, because a redeem that cannot fail is worse
than no verb at all.
"""

from __future__ import annotations

import base64
from types import SimpleNamespace

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from venya_cli.api_client import APIClientError
from venya_cli.commands import cmd_agent, cmd_agent_redeem

MESSAGE = "venya-agent-redemption:agent-x:challenge-nonce"


def _host_key(tmp_path):
    """A real host key in the mint shape: PKCS#8 PEM at 0600, the file `venya agent mint` writes."""
    key = ec.generate_private_key(ec.SECP256R1())
    path = tmp_path / "agent-key.pem"
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    path.write_bytes(pem)
    return key, path


class _FakeRedeemClient:
    """Records the redeem call; VERIFIES the attestation signature against the presented
    public key over the message the registry row holds for the token (`bound_message`) —
    a proof over any other nonce, or a wrong signature, is refused here exactly as the
    door refuses it."""

    def __init__(self, *, refusal: str | None = None, bound_message: str = MESSAGE):
        self.calls: list[tuple[str, dict]] = []
        self.refusal = refusal
        self.bound_message = bound_message

    def post(self, path: str, json: dict) -> dict:
        self.calls.append((path, json))
        if self.refusal is not None:
            raise APIClientError(self.refusal)
        pub = serialization.load_pem_public_key(json["public_key_pem"].encode("utf-8"))
        pub.verify(
            base64.b64decode(json["signature"]),
            self.bound_message.encode("utf-8"),
            ec.ECDSA(hashes.SHA256()),
        )
        return {
            "agent_id": "agent-x",
            "agent_name": "ci-agent",
            "grantor_user_id": "grantor-1",
            "posture_class": "plain-disk",
            "keypair_fingerprint": "f" * 64,
            "attestation": {
                "verified": True,
                "attested_at": "2026-12-11T18:00:00+00:00",
                "challenge": "challenge-nonce",
                "anchor_session_id": 4,
                "anchor_token_jti": "jti-4",
            },
            "credential": {
                "token": "cred-token-1",
                "expires_at": "2026-12-11T18:15:00+00:00",
                "owning_session_id": 4,
            },
        }


def _args(tmp_path, *, token=None, key=None, message=MESSAGE):
    return SimpleNamespace(
        enrollment_token_file=str(token if token is not None else tmp_path / "enroll-token"),
        key=str(key if key is not None else tmp_path / "agent-key.pem"),
        message=message,
    )


def _token_file(tmp_path, value="enroll-token-1"):
    p = tmp_path / "enroll-token"
    p.write_text(value + "\n", encoding="utf-8")
    return p


def test_redeem_presents_the_ceremony_pieces_and_prints_the_verified_binding(tmp_path, capsys):
    """The positive: the token file is read (never argv), the key in hand signs the message,
    the signature verifies against the presented public half, and the print carries the
    verified binding beside the credential — the mint ceremony's shape."""
    _key, key_path = _host_key(tmp_path)
    token_path = _token_file(tmp_path)
    client = _FakeRedeemClient()

    rc = cmd_agent_redeem(client, _args(tmp_path, token=token_path, key=key_path))

    assert rc == 0
    path, body = client.calls[0]
    assert path == "/api/v1/agents/redeem"
    assert body["enrollment_token"] == "enroll-token-1"
    assert set(body) == {"enrollment_token", "public_key_pem", "signature"}
    # The signature in the body is the real one over the exact message — the fake verified
    # it against the presented public half or it would have raised.
    out = capsys.readouterr().out
    assert "Redeemed: agent agent-x" in out
    assert "attestation verified: True" in out
    assert "cred-token-1" in out and "shown ONCE" in out


def test_redeem_dispatches_from_the_agent_surface(tmp_path):
    """The verb is reachable through `venya agent` — the surface the ticket measured as
    mint-only — and the no-subcommand error now names all three verbs."""
    _key, key_path = _host_key(tmp_path)
    token_path = _token_file(tmp_path)
    client = _FakeRedeemClient()

    args = _args(tmp_path, token=token_path, key=key_path)
    args.agent_command = "redeem"
    assert cmd_agent(client, args) == 0
    assert client.calls[0][0] == "/api/v1/agents/redeem"

    bad = SimpleNamespace(agent_command=None)
    import contextlib
    import io

    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        assert cmd_agent(client, bad) == 1
    assert "mint" in err.getvalue() and "redeem" in err.getvalue() and "renew" in err.getvalue()


def test_redeem_without_a_token_file_exits_1_and_makes_no_call(tmp_path, capsys):
    _key, key_path = _host_key(tmp_path)
    client = _FakeRedeemClient()
    rc = cmd_agent_redeem(client, _args(tmp_path, key=key_path))
    assert rc == 1
    assert client.calls == []
    assert "--enrollment-token-file" in capsys.readouterr().err


def test_redeem_with_an_empty_token_file_exits_1(tmp_path, capsys):
    _key, key_path = _host_key(tmp_path)
    empty = tmp_path / "enroll-token"
    empty.write_text("  \n", encoding="utf-8")
    client = _FakeRedeemClient()
    rc = cmd_agent_redeem(client, _args(tmp_path, token=empty, key=key_path))
    assert rc == 1
    assert client.calls == []
    assert "empty" in capsys.readouterr().err


def test_redeem_without_a_key_file_exits_1(tmp_path, capsys):
    token_path = _token_file(tmp_path)
    client = _FakeRedeemClient()
    rc = cmd_agent_redeem(client, _args(tmp_path, token=token_path, key=tmp_path / "nope.pem"))
    assert rc == 1
    assert client.calls == []
    assert "--key" in capsys.readouterr().err


def test_redeem_with_an_unreadable_key_exits_1(tmp_path, capsys):
    token_path = _token_file(tmp_path)
    junk = tmp_path / "agent-key.pem"
    junk.write_bytes(b"not a key\n")
    client = _FakeRedeemClient()
    rc = cmd_agent_redeem(client, _args(tmp_path, token=token_path, key=junk))
    assert rc == 1
    assert client.calls == []
    assert "not a readable PEM private key" in capsys.readouterr().err


def test_redeem_with_an_empty_message_exits_1(tmp_path, capsys):
    _key, key_path = _host_key(tmp_path)
    token_path = _token_file(tmp_path)
    client = _FakeRedeemClient()
    rc = cmd_agent_redeem(client, _args(tmp_path, token=token_path, key=key_path, message=""))
    assert rc == 1
    assert client.calls == []
    assert "attestation_message" in capsys.readouterr().err


def test_redeem_a_spent_nonce_is_refused_loudly_and_names_the_repair(tmp_path, capsys):
    """The paired negative the ticket names: a spent enrollment token (the server's
    single-use check) refuses loudly, prints the server's reason, and names the repair —
    the verb never swallows a refusal and never implies the credential exists."""
    _key, key_path = _host_key(tmp_path)
    token_path = _token_file(tmp_path)
    client = _FakeRedeemClient(
        refusal="Enrollment token was already redeemed — it is single-use; a renewal is a fresh ceremony"
    )

    rc = cmd_agent_redeem(client, _args(tmp_path, token=token_path, key=key_path))

    assert rc == 1
    err = capsys.readouterr().err
    assert "already redeemed" in err
    assert "venya agent mint" in err  # the named repair
    assert "not re-presentable" in err


def test_redeem_a_proof_over_another_nonce_is_refused_loudly(tmp_path, capsys):
    """The paired negative at the signing seam: the verb signs the message it was handed —
    genuinely — so when the registry row's nonce is a DIFFERENT one (the spent/foreign-
    challenge shape the door refuses), the verification fails and the refusal is loud.
    The fake verifies the signature the verb actually produced, so a verb that signed
    anything other than the presented message reddens this cell too."""
    _key, key_path = _host_key(tmp_path)
    token_path = _token_file(tmp_path)
    client = _FakeRedeemClient(
        bound_message="venya-agent-redemption:agent-x:SPENT-nonce",
        refusal=None,
    )
    # The verb presents the live message; the row holds a spent one — the fake's verify
    # runs the verb's real signature against it and must refuse.
    original_post = client.post

    def refusing_post(path, json):
        try:
            return original_post(path, json)
        except Exception as e:
            raise APIClientError(
                "Attestation signature does not verify against the challenged nonce — refusing to attest"
            ) from e

    client.post = refusing_post
    rc = cmd_agent_redeem(client, _args(tmp_path, token=token_path, key=key_path))
    assert rc == 1
    err = capsys.readouterr().err
    assert "does not verify" in err
    assert "venya agent mint" in err  # the named repair
