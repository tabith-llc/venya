# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#762 (2143-FIX, R-3202) — the revoke verb stops taking the headless caller to a ceremony it cannot answer.

**What the review found.** Leg 2143 put an up-front elevation ceremony in front of the only dial
`cmd_admin_revoke_admin_cert` makes. That is right for a person's session and wrong for the caller the CLI
actually serves headless: a machine-plane admin certificate with no bearer behind it. The elevation route is
bearer-required — `SessionMiddleware` attaches an identity from a verified certificate only on
`/api/v1/admin/` paths (`middleware/auth.py::_is_admin_route`), and `get_current_user`
(`dependencies.py`) answers a tokenless request `401 "Missing authentication token"` — so that caller was
spending a dial on a route it can never satisfy, returning 1, and reaching the revoke route **zero** times.
The route's own shipped truth table says `machine-plane certificate | its own slot | 200, unchanged`, so the
verb had closed a path the core still documents.

**The fix, and its one condition.** Spend the ceremony only where it can exist: gate it on
`client.config.access_token`, the same attribute `run_command` uses for the admin mTLS exemption. Everything
else about 2143 holds — header-only transport, one ceremony before one dial for a person, the named refusal
arm, and the malformed-serial path that asks for nothing. The refuse-then-retry shape stays rejected.

**Three surfaces, one commit (R-3195's cost test).** `docs/cert-rotation-runbook.md` §4, the supported-path
paragraph in `docs/revocation-table-operations-runbook.md` §6a, and this verb's own help now say the same
thing about the machine caller — it is asked for nothing and carries no token — and the last cell here reads
all three against one anchor so they cannot drift again.

Harness: the same doubles as `test_admin_revoke_elevation_2143.py` (injected `APIClient`, counted `_elevate`),
plus one cell that leaves `_elevate` real so the elevation route would show up in the dial list if the verb
asked for it. No key, no ceremony, no live bed.
"""

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

from venya_cli.cli import create_parser
from venya_cli.commands import cmd_admin_revoke_admin_cert

SERIAL = "0a1b2c3d4e5f6789"  # pragma: allowlist secret — a test cert serial, not a credential
SERVER = "https://core.test:443"
REVOKE_URL = f"{SERVER}/api/v1/admin/certs/revoke"
ELEVATE_CHALLENGE = "/api/v1/auth/elevate/challenge"
TOKEN = "elev-token-3202"  # pragma: allowlist secret — a stand-in in a test cell, never a live one

_ROOT = Path(__file__).resolve().parents[3]
_ROTATION = _ROOT / "docs" / "cert-rotation-runbook.md"
_REVOCATION = _ROOT / "docs" / "revocation-table-operations-runbook.md"

#: The clause all three operator-facing surfaces must carry about the machine caller.
ANCHOR = "asked for nothing"


def _args():
    return SimpleNamespace(serial=SERIAL, reason="key compromised", server_url=SERVER)


def _client(*, access_token, log):
    """A client that records every path it is asked to dial, in order.

    Nothing here stubs `_elevate`: if the verb reaches for a ceremony, the challenge POST shows up in
    `log`, which is the thing under test.
    """
    client = MagicMock()
    client.config.server_url = SERVER
    client.config.access_token = access_token

    def _post(path, **kwargs):
        log.append(path)
        return {"serial": SERIAL, "revoked": True, "already_revoked": False}

    client.post.side_effect = _post
    return client


class TestTheMachineCallerDialsOnceAndBare:
    """R-3202 option (a): no bearer means no ceremony is asked for, and no token is sent."""

    def test_the_elevation_route_is_never_dialled(self, capsys):
        log: list = []
        client = _client(access_token=None, log=log)

        assert cmd_admin_revoke_admin_cert(client, _args()) == 0
        assert log == [REVOKE_URL], f"the machine caller was sent somewhere else first: {log}"
        assert ELEVATE_CHALLENGE not in log

    def test_the_request_carries_no_token_header(self):
        log: list = []
        client = _client(access_token=None, log=log)

        cmd_admin_revoke_admin_cert(client, _args())
        call = client.post.call_args
        assert call.kwargs["extra_headers"] is None, call
        assert "X-Elevation-Token" not in repr(call), "a token header reached the bare caller's request"

    def test_the_screen_says_the_ceremony_was_skipped_and_why(self, capsys):
        log: list = []
        client = _client(access_token=None, log=log)
        cmd_admin_revoke_admin_cert(client, _args())
        out = capsys.readouterr().out
        assert "No login session" in out, out
        assert "carries no token" in out, out
        assert "person's session" in out, "the refusal of a ceremony is never explained"
        assert "Authenticating with security key" not in out, out

    def test_the_price_is_still_stated_before_anything_is_sent(self, capsys):
        """R-3195 holds on this shape too: the cost line is printed for the caller who spends nothing."""
        log: list = []
        client = _client(access_token=None, log=log)
        cmd_admin_revoke_admin_cert(client, _args())
        lines = capsys.readouterr().out.splitlines()
        priced = [i for i, line in enumerate(lines) if "final for that credential" in line]
        assert priced, lines
        assert client.post.call_count == 1


class TestThePersonPathIsUnmoved:
    """The other half of the pair: a session caller keeps 2143's shape exactly."""

    def test_a_bearer_still_spends_one_ceremony_before_one_dial(self, monkeypatch):
        log: list = []
        order: list = []

        def _ceremony(_client):
            order.append("ceremony")
            return TOKEN

        monkeypatch.setattr("venya_cli.commands._elevate", _ceremony)
        client = _client(access_token="bearer-3202", log=log)

        def _post(path, **kwargs):
            order.append("post")
            log.append(path)
            return {"serial": SERIAL, "revoked": True, "already_revoked": False}

        client.post.side_effect = _post

        assert cmd_admin_revoke_admin_cert(client, _args()) == 0
        assert order == ["ceremony", "post"], order
        assert client.post.call_args.kwargs["extra_headers"] == {"X-Elevation-Token": TOKEN}
        assert log == [REVOKE_URL], log

    def test_a_bad_serial_still_costs_nothing_for_either_caller(self, monkeypatch, capsys):
        """2143's gate order survives the branch: format refuses before any ceremony or dial."""
        for token in (None, "bearer-3202"):
            log: list = []
            client = _client(access_token=token, log=log)
            assert (
                cmd_admin_revoke_admin_cert(client, SimpleNamespace(serial="not-hex", reason="r", server_url=SERVER))
                == 1
            )
            assert log == [], f"a typo dialled for caller shape {token!r}: {log}"


class TestNoKnobWasAdded:
    """The cure is a condition, not a door: no flag may skip or force the ceremony."""

    def test_the_header_census_is_stated_where_it_was_understated(self):
        """Review finding R-3: 2143 said "four siblings" send this header and the file holds six at its base
        face. Counted here so the next sender is a deliberate edit rather than a second understated census.
        """
        src = Path(cmd_admin_revoke_admin_cert.__code__.co_filename).read_text(encoding="utf-8")
        senders = [line for line in src.splitlines() if '"X-Elevation-Token":' in line]
        # 7→8 at leg 2174: the restore act sends it too (`iid 846`, R-3221) — a name is re-admitted only
        # by an operator who spent a ceremony, and the ceremony is spent before the core answers anything.
        assert len(senders) == 8, f"{len(senders)} sender sites: {senders}"

    def test_the_parser_carries_no_elevation_option(self):
        import argparse

        seen: set[str] = set()

        def _walk(parser):
            for action in parser._actions:
                seen.update(action.option_strings)
                if isinstance(action, argparse._SubParsersAction):
                    for sub in action.choices.values():
                        _walk(sub)

        _walk(create_parser())
        assert not [o for o in seen if "elevat" in o.lower()], sorted(o for o in seen if "elevat" in o.lower())

    def test_the_gate_reads_the_bearer_and_nothing_else(self):
        source = Path(cmd_admin_revoke_admin_cert.__code__.co_filename).read_text(encoding="utf-8")
        start = source.index("def cmd_admin_revoke_admin_cert")
        body = source[start : start + 5000]
        # Structural, not formatting-dependent: the ceremony must sit behind the bearer check.
        assert "bearer_present" in body and "access_token" in body, body[:400]
        assert body.index("if bearer_present:") < body.index(
            "_elevate(client)"
        ), "the ceremony is no longer gated on the session bearer"


class TestThreeSurfacesAgree:
    """R-3195 sweep: the runbook block, the record's supported-path paragraph, and the verb's help."""

    def _rotation_block(self) -> str:
        text = _ROTATION.read_text(encoding="utf-8")
        rest = text[text.index("**What the verb costs you") :]
        return rest[: rest.index("\n## ")]

    def _who_writes(self) -> str:
        text = _REVOCATION.read_text(encoding="utf-8")
        rest = text[text.index("**Who writes it.**") :]
        return rest[: rest.index("\n**")]

    def _verb_help(self) -> str:
        import argparse

        parser = create_parser()
        sub = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
        admin = sub.choices["admin"]
        admin_sub = next(a for a in admin._actions if isinstance(a, argparse._SubParsersAction))
        # argparse wraps at terminal width; compare on collapsed whitespace, not on lines.
        return " ".join(admin_sub.choices["revoke-admin-cert"].format_help().split())

    def test_the_rotation_block_names_the_machine_caller(self):
        block = self._rotation_block()
        assert "machine-plane certificate" in block, block[:400]
        assert ANCHOR in block
        assert "Missing authentication token" in block, "the block must say why no ceremony is offered"

    def test_the_record_page_names_the_machine_caller(self):
        body = self._who_writes()
        assert "machine-plane certificate" in body, body[:400]
        assert ANCHOR in body

    def test_the_verb_help_names_the_machine_caller(self):
        help_text = self._verb_help()
        assert "machine-plane certificate" in help_text, help_text[:600]
        assert ANCHOR in help_text

    def test_the_person_clause_survives_in_all_three(self):
        """The fix must not answer one drift by creating another: the session's ceremony is still a ceremony."""
        for body in (self._rotation_block(), self._who_writes(), self._verb_help()):
            assert "ceremony" in body, body[:200]
