# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#762 — `admin revoke-admin-cert` can perform the repair its refusal names.

The core answers a person's cross-slot revoke with a sentence pointing at the elevation token. Before this
leg the verb never sent one: `cmd_admin_revoke_admin_cert` called `client.post` with no `extra_headers` while
six siblings in the same file send `X-Elevation-Token` — `:577`, `:2228`, `:2794`, `:2835`, `:2873` and
`:6035`, counted at the face this branch was cut from (`544d5ef7`); the leg's own commit message said four and
was wrong, and this line is the correction, because a seat told "four" mis-scopes any sweep of the header's
callers. So the refusal
described a repair that could not be made with the verb that described it, and an operator following the
shipped runbook line logged in, touched a key, and still got the 403.

**The shape is the sibling's: one ceremony, up front, header only** — the lead's design call on
`wren-3-037dcb`, made over refuse-then-retry, and these cells are arranged to prove that ordering:

| cell | asserted |
|---|---|
| accept | `_elevate` runs BEFORE the dial, and the token rides `X-Elevation-Token` on exactly ONE POST |
| price first | the line naming the touch and its finality is emitted BEFORE the ceremony is asked for |
| transport | the token appears in the header and NOWHERE else — not the URL, not the query, not the body |
| gate order | a malformed serial refuses with NO ceremony and NO dial: the operator spends nothing on a typo |
| one try | a refusal from the core buys no second ceremony and no second dial |
| shipped faces | the `already_revoked` headline and the failure exit status are unmoved |

The negatives are the pair, not decoration. An always-elevating verb that never stopped, or that asked for a
touch before rejecting your own typo, would pass the accept cell alone — and each of those costs the operator a
security-key ceremony for nothing. Both are measured against a counted stand-in: this file never touches a real
key, and the owner's ceremony stays witness rather than fixture (leg 2143 AC5). The store half of the same
claim — that an arm refusing ahead of the consume mechanism leaves the offered token whole — is in
`packages/server/tests/test_admin_revoke_elevation_detail_2143.py`.

House precedent for the doubles: #839/#850 — injected `APIClient` mocks, no live bed.
"""

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from venya_cli.api_client import APIClientError
from venya_cli.commands import cmd_admin_revoke_admin_cert

SERIAL = "0a1b2c3d4e5f6789"  # pragma: allowlist secret — a test cert serial, not a credential
SERVER = "https://core.test:443"
REVOKE_URL = f"{SERVER}/api/v1/admin/certs/revoke"
TOKEN = "elev-token-2143"  # pragma: allowlist secret — a stand-in in a test cell, never a live one

CROSS_SLOT_403 = "HTTP 403: REFUSE_CROSS_SLOT_ADMIN_CERT: serial 0a1b2c3d belongs to the admin slot"

#: The page, located by name: this leg pins doc claims by STRING, so no cell here holds a line number and
#: none of them moves when a section shifts.
RUNBOOK = Path(__file__).resolve().parents[3] / "docs" / "cert-rotation-runbook.md"


@pytest.fixture(autouse=True)
def _env_isolated(monkeypatch):
    """The handler reads VENYA_SERVER_URL when no --server-url is given; pin it off, as the sibling does."""
    monkeypatch.delenv("VENYA_SERVER_URL", raising=False)


@pytest.fixture
def log(monkeypatch):
    """One ordered record of what the verb did, with `_elevate` replaced by a counted stand-in.

    A cell asserts the SEQUENCE (`["price", "ceremony", "post"]`), not just the set, because the whole
    design call is about when the operator is asked to touch a key.
    """
    entries: list = []

    def _ceremony(_client):
        entries.append("ceremony")
        return TOKEN

    monkeypatch.setattr("venya_cli.commands._elevate", _ceremony)
    return entries


def _client(post_results, log):
    """A client that records its dial into the same `log` the ceremony writes to."""
    client = MagicMock()
    client.config.server_url = SERVER

    def _post(path, **kwargs):
        log.append("post")
        answer = post_results[len([e for e in log if e == "post"]) - 1]
        if isinstance(answer, Exception):
            raise answer
        return answer

    client.post.side_effect = _post
    return client


def _args(serial=SERIAL):
    return SimpleNamespace(serial=serial, reason="key compromised", server_url=SERVER)


def _out_lines(capsys):
    return capsys.readouterr().out.splitlines()


def test_the_ceremony_is_spent_before_the_dial(log, capsys):
    """AC1, and the cell that fails against the shipped verb: it called `_elevate` zero times.

    Up front means the operator is never sent home with a refusal whose repair the verb could have made,
    and it means the core sees the second credential on the first call, so no `admin_cert_revoke_refused`
    row is written for an ordinary rotation.
    """
    client = _client([{"serial": SERIAL, "revoked": True, "already_revoked": False}], log)

    assert cmd_admin_revoke_admin_cert(client, _args()) == 0
    assert log[0] == "ceremony", f"nothing may be dialled before the touch, got: {log}"
    assert log.count("post") == 1, f"exactly one request for one answer: {log}"
    call = client.post.call_args
    assert call.args[0] == REVOKE_URL, call
    assert call.kwargs["extra_headers"] == {"X-Elevation-Token": TOKEN}, call


def test_the_price_is_emitted_before_the_key_is_asked_for(log, capsys):
    """R-3195's test on this leg's own output: the operator reads the cost, THEN touches the key."""
    client = _client([{"serial": SERIAL, "revoked": True, "already_revoked": False}], log)

    assert cmd_admin_revoke_admin_cert(client, _args()) == 0
    lines = _out_lines(capsys)
    priced = [i for i, line in enumerate(lines) if "final for that credential" in line]
    asked = [i for i, line in enumerate(lines) if "security key" in line]
    assert priced and asked, f"one of the two lines is missing: {lines}"
    assert max(priced) < min(asked), f"the touch was requested before its price: {lines}"


def test_the_token_rides_the_header_and_nowhere_else(log):
    """The negative half of the transport, and the reason header-only is not a choice.

    The server DELETED the query-param form (`sec-auth-elevation-authz-hardening` #13) because a token in a
    URL lands in access logs (`cli-elevation-token-query-param-transport`). Asserting absence is what keeps a
    later "convenience" patch from reintroducing the leak-shaped transport and still passing the accept cell.
    """
    client = _client([{"serial": SERIAL, "revoked": True, "already_revoked": False}], log)

    assert cmd_admin_revoke_admin_cert(client, _args()) == 0
    call = client.post.call_args
    assert call.kwargs["extra_headers"] == {"X-Elevation-Token": TOKEN}, call
    assert TOKEN not in call.args[0], "the token is in the URL"
    assert TOKEN not in repr(call.kwargs.get("params") or ""), "the token is in the query string"
    assert TOKEN not in repr(call.kwargs.get("json") or ""), "the token is in the body"


def test_a_bad_serial_costs_no_ceremony_and_no_dial(log, capsys):
    """The gate order, workstation half: the verb's own format check runs ahead of the touch.

    This is the paired negative for an up-front design — always-elevate is only fair while a typo can still
    refuse for free. The core's half of the same claim (the offered token stays unused on the early arms) is
    in the sibling server file, because the burn lives there.
    """
    client = _client([{"revoked": True}], log)

    assert cmd_admin_revoke_admin_cert(client, _args(serial="not-hex-at-all")) == 1
    assert log == [], f"a malformed serial reached the ceremony or the network: {log}"
    assert "invalid serial format" in capsys.readouterr().err


def test_a_refusal_buys_no_second_ceremony_and_no_second_dial(log, capsys):
    """One try. The token is single-use, so a retry would either re-present a burned token or cost a touch.

    The cell is also the guard against the shape this leg rejected: a verb keyed on a refusal NAME would
    have dialled twice here, writing the refusal row the ledger exists to keep clean.
    """
    client = _client([APIClientError(CROSS_SLOT_403)], log)

    assert cmd_admin_revoke_admin_cert(client, _args()) == 1
    assert log.count("ceremony") == 1, log
    assert log.count("post") == 1, f"no retry dial: {log}"
    assert CROSS_SLOT_403 in capsys.readouterr().err, "the core's own sentence reaches the operator"


def test_a_ceremony_that_fails_dials_nothing(log, capsys, monkeypatch):
    """No request leaves the workstation without a token, and the ceremony's own sentence is the answer."""

    def _boom(_client):
        raise APIClientError("Elevation challenge failed: HTTP 401: no credential")

    monkeypatch.setattr("venya_cli.commands._elevate", _boom)
    client = _client([{"revoked": True}], log)

    assert cmd_admin_revoke_admin_cert(client, _args()) == 1
    assert log.count("post") == 0, f"a verb with no token dialled the revoke route: {log}"
    assert "Elevation challenge failed" in capsys.readouterr().err


def test_the_already_revoked_arm_still_reads_as_no_change(log, capsys):
    """AC4: the shipped reporting face is unmoved by the transport fix, token and all."""
    client = _client([{"serial": SERIAL, "revoked": True, "already_revoked": True}], log)

    assert cmd_admin_revoke_admin_cert(client, _args()) == 0
    out = "\n".join(_out_lines(capsys))
    assert "was already revoked (no change)" in out, out
    assert "revoked (reason: key compromised)" not in out, out


# --------------------------------------------------------------------------------------
# AC3 — the runbook page says it, and says the cost first.
# --------------------------------------------------------------------------------------


def _revoke_section() -> str:
    """The admin client-cert paragraph and the block under it, up to the next heading. No line numbers."""
    text = RUNBOOK.read_text()
    rest = text[text.index("**Admin client-cert revocation**") :]
    return rest[: rest.index("\n## ")]


class TestRunbookSaysIt762:
    def test_the_page_names_the_verb_the_code_ships(self):
        """The supported-path sentence predates this leg and still names the same verb and flag."""
        assert "venya admin revoke-admin-cert --serial <hex-serial>" in _revoke_section()

    def test_the_page_states_the_second_credential_and_who_pays_it(self):
        section = _revoke_section()
        assert "X-Elevation-Token" in section, "the runbook never names the credential or its header"
        assert "touch your key" in section, "the page never says who pays, and it is the operator"
        assert "no flag to skip it" in section, "the page must close the door a later leg would open"
        assert "no token is spent" in section, "the typo arm must say the ceremony stays whole"

    def test_the_page_prices_the_action_before_the_operator_takes_it(self):
        """R-3195 on this leg's own prose: the price is readable in the block, ahead of the steps."""
        section = _revoke_section()
        block = section[section.index("**What the verb costs you") :]
        assert block.index("FINAL for that credential") < block.index(
            "touch your key"
        ), "the page explains the touch before it says the revoke cannot be undone"
        assert "before you run it" in block, "the block must say when the price is being told"
        assert "before it dials at all" in block, "the ordering of the touch is the claim the code makes"

    def test_the_page_offers_no_flag_and_no_hand_run_ceremony(self):
        """The negative half: the cure is not a new knob and not a ceremony done by hand beforehand.

        `--no-elevation` would be a door around a gate, and telling the operator to elevate first would mint
        a token the verb is about to mint again — a burned ceremony on every revoke, which is the cost this
        leg is about.
        """
        section = _revoke_section()
        for banned in ("--no-elevation", "--elevation-token", "venya elevate", "auth/elevate", "?elevation="):
            assert banned not in section, f"the page advertises a knob or a hand-run ceremony: {banned!r}"
