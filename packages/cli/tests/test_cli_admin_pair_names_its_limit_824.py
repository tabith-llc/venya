# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#824 leg 1913 — a loaded admin pair makes the session verbs say so, instead of dialling a key ceremony.

**Measured on the estate (leg 1911 BUG B, tvc at the base face).** With the documented headless admin block
loaded (`docs/installation.md` §5) and no session bearer, `venya audit --limit 3` and `venya list` printed
`Authenticating with security key...` and then `Authentication failed: No FIDO2 devices found`, rc 1 — on a
machine with no USB and a valid admin credential in hand. The sibling verb on the same identity and the same
batch is honest: `venya exec availability` answers `HTTP 401: Missing authentication token — this verb needs a
login session (role: read); run \\`venya login\\``. Same identity, two answers, and the lie is the one that asks
an operator to hunt for a key that the machine has never held.

**The gate, and where it sits.** `commands.py:run_command` exempts `admin` verbs that carry a pair
(`admin_mtls_exempt`), and everything else with no `access_token` falls into the ceremony branch, which printed
the authenticating line BEFORE any request could reveal the 401. This file adds the branch's own refusal: a pair
is loaded, there is no bearer, and the verb needs a session — so the CLI names both planes, sends nothing and
does not ask for the key. The voice is the shipped one (`cmd_admin_cert_renew`'s "needs a login session, not an
admin certificate … nothing was sent and the security key was not asked for", and the #590 no-dial guard above
it in the same branch).

**The asymmetry this does NOT touch.** Whether a machine-plane certificate should reach `/api/v1/audit` at all is
the booked owner-facing plane question (leg 1911 minor b, off the estate artifact); the verbs still 401. This leg
changes the message, not the permission.

Harness: the #590 file's client seam (`patch("venya_cli.commands.APIClient")` with a stub whose `authenticate`
FAILS CLOSED, so a cell that lets a dial through is a cell that fails) plus one cell per shape through the REAL
`APIClient` with a real pair on disk, so `has_admin_mtls` is the shipped attribute and not a mock's. Every cell
is offline: no server, no guest, no ceremony hardware.
"""

from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from venya_cli.api_client import APIClient, APIClientAuthenticationError
from venya_cli.commands import run_command

#: Verbs the estate ran on the headless core, and the two the fix must leave alone.
SESSION_VERBS = ("audit", "list", "role", "credential")

#: The branch this leg gates must never be reached by these: they either establish auth themselves or take no
#: credential at all, and one of them (`admin cert renew`) legitimately dials the ceremony to get a bearer.
UNTOUCHED_COMMANDS = ("login", "recovery", "config", "exec")


def _ns(command: str, **overrides: object) -> SimpleNamespace:
    base: dict[str, object] = {
        "command": command,
        "admin_command": None,
        "role_command": "list",
        "credential_command": "list",
        "server_url": None,
        "user_id": None,
        "limit": 3,
    }
    base.update(overrides)
    return SimpleNamespace(**base)


@pytest.fixture(autouse=True)
def _headless_posture(tmp_path: Path, monkeypatch):
    """No server URL, no config.json, no inherited admin pair — each cell adds what it drives."""
    for var in ("VENYA_ADMIN_CERT", "VENYA_ADMIN_KEY", "VENYA_SERVER_URL", "SSL_CERT_FILE"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("VENYA_CONFIG", str(tmp_path / "absent-config.json"))
    yield


def _stub_client(*, has_mtls: bool, token: str | None = None):
    """The gate seam: a constructed client with this credential posture, and a ceremony that fails closed.

    `authenticate` raising is the whole point — with the pair loaded and no bearer the branch must refuse
    BEFORE it is called, so `assert_not_called` is the `_never_dial` proof rather than a count of requests.
    """
    patcher = patch("venya_cli.commands.APIClient")
    client_cls = patcher.start()
    inst = client_cls.return_value
    inst.has_admin_mtls = has_mtls
    inst.config.access_token = token
    inst.config.server_url = "https://core.example.test"
    inst.config.source_error = None
    inst.authenticate.side_effect = APIClientAuthenticationError("stub: ceremony refused (no key)")
    return patcher, inst


class TestSessionVerbNamesItsOwnLimit:
    """The symptom cell, per verb. Red at the base face: both halves of the lie are there."""

    @pytest.mark.parametrize("command", SESSION_VERBS)
    def test_a_loaded_pair_refuses_without_dialling(self, command, capsys):
        patcher, inst = _stub_client(has_mtls=True)
        try:
            with (
                patch("venya_cli.commands.version_advisory"),
                patch(f"venya_cli.commands.cmd_{command}", return_value=0) as dispatched,
            ):
                rc = run_command(_ns(command))
        finally:
            patcher.stop()
        out = capsys.readouterr()

        assert rc == 1, f"{command} returned {rc}: {out!r}"
        assert "Authenticating with security key" not in out.out, f"{command} still dialled: {out.out!r}"
        assert "Authentication failed" not in out.err, f"{command} still reported a key fault: {out.err!r}"
        assert "needs a login session" in out.err, out.err
        assert "not an admin certificate" in out.err, out.err
        assert "nothing was sent" in out.err and "security key was not asked for" in out.err, out.err
        assert "venya login" in out.err, f"no repair named: {out.err!r}"
        # the `_never_dial` half: no ceremony, no request, no dispatch
        inst.authenticate.assert_not_called()
        inst.get.assert_not_called()
        inst.post.assert_not_called()
        dispatched.assert_not_called()

    @pytest.mark.parametrize("command", SESSION_VERBS)
    def test_the_message_names_the_credential_that_is_loaded(self, command, capsys):
        """Truthfulness, not just politeness: the line says the pair IS there and does not carry a bearer,
        so an operator never concludes the admin block is missing and goes re-typing it."""
        patcher, _inst = _stub_client(has_mtls=True)
        try:
            with patch("venya_cli.commands.version_advisory"), patch(f"venya_cli.commands.cmd_{command}"):
                run_command(_ns(command))
        finally:
            patcher.stop()
        err = capsys.readouterr().err
        assert "VENYA_ADMIN_CERT" in err, f"the loaded credential is unnamed: {err!r}"


class TestNegativeAPairlessWorkstationStillCeremonies:
    """Negative A: with no pair the ceremony is how a human logs in — the #590/#667 shape must not move."""

    @pytest.mark.parametrize("command", SESSION_VERBS)
    def test_no_pair_keeps_the_shipped_ceremony_path(self, command, capsys):
        patcher, inst = _stub_client(has_mtls=False)
        try:
            with (
                patch("venya_cli.commands.version_advisory"),
                patch(f"venya_cli.commands.cmd_{command}", return_value=0) as dispatched,
            ):
                rc = run_command(_ns(command))
        finally:
            patcher.stop()
        out = capsys.readouterr()

        assert rc == 1, f"a pairless {command} returned {rc}; the shipped fail-closed path moved"
        assert "Authenticating with security key..." in out.out, out.out
        assert "Authentication failed: stub: ceremony refused (no key)" in out.err, out.err
        assert "needs a login session" not in out.err, f"the new line leaked into the pairless shape: {out.err!r}"
        inst.authenticate.assert_called_once()
        dispatched.assert_not_called()


class TestNegativeBSessionBearerIsUntouched:
    """Negative B: pair + bearer is the ordinary authenticated read — no new word, normal dispatch."""

    @pytest.mark.parametrize("command", SESSION_VERBS)
    def test_a_bearer_reads_normally(self, command, capsys):
        patcher, inst = _stub_client(has_mtls=True, token="sess-token")
        try:
            with (
                patch("venya_cli.commands.version_advisory"),
                patch(f"venya_cli.commands.cmd_{command}", return_value=0) as dispatched,
            ):
                rc = run_command(_ns(command))
        finally:
            patcher.stop()
        out = capsys.readouterr()

        assert rc == 0, f"{out!r}"
        dispatched.assert_called_once()
        inst.authenticate.assert_not_called()
        assert "needs a login session" not in out.err, out.err
        assert "Authenticating with security key" not in out.out, out.out


class TestNegativeCHonestSiblingIsByteInvariant:
    """Negative C: `exec availability` already tells the truth, so the fix must not harmonize it away."""

    #: The shipped sentence, verbatim from `commands.py` (the `executor_availability` failure arm).
    SHIPPED = "Availability failed: {error} — this verb needs a login session (role: read); run `venya login`."

    def test_the_shipped_string_is_still_in_source(self):
        source = (Path(__file__).resolve().parents[1] / "src" / "venya_cli" / "commands.py").read_text()
        assert self.SHIPPED.format(error="{e}") in source, "the honest sibling's wording moved"

    def test_availability_reaches_its_own_handler_with_a_pair_loaded(self, capsys):
        """The gate must be unreachable for `exec`: it is in the ceremony branch's exempt list already, and
        its own handler is what prints the honest 401 sentence."""
        patcher, inst = _stub_client(has_mtls=True)
        try:
            with (
                patch("venya_cli.commands.version_advisory"),
                patch("venya_cli.commands.executor_availability", return_value=1) as dispatched,
            ):
                rc = run_command(_ns("exec", exec_command="availability", core_url=None))
        finally:
            patcher.stop()
        out = capsys.readouterr()

        assert rc == 1, out
        dispatched.assert_called_once()
        inst.authenticate.assert_not_called()
        assert (
            "needs a login session, not an admin certificate" not in out.err
        ), f"the new refusal swallowed the verb's own honest answer: {out.err!r}"


class TestNegativeDAuthEstablishingVerbsAreUngated:
    """Negative D: the commands this branch must never refuse, named and proven one by one."""

    @pytest.mark.parametrize("command", ("login", "recovery", "config"))
    def test_setup_verbs_never_meet_the_new_line(self, command, capsys):
        patcher, inst = _stub_client(has_mtls=True)
        try:
            with (
                patch("venya_cli.commands.version_advisory"),
                patch(f"venya_cli.commands.cmd_{command}", return_value=0) as dispatched,
            ):
                rc = run_command(_ns(command, action=None, subcommand=None))
        finally:
            patcher.stop()
        out = capsys.readouterr()

        assert (
            "needs a login session, not an admin certificate" not in out.err
        ), f"`venya {command}` was refused by the new gate: {out.err!r}"
        assert rc == 0, out
        dispatched.assert_called_once()
        inst.authenticate.assert_not_called()

    def test_admin_cert_renew_still_dials_the_ceremony_with_a_pair(self, capsys):
        """RF-8b, preserved: `renew` is the one admin verb that NEEDS a session bearer, and the shipped way to
        get one is the ceremony. Gating it would make the mint unreachable on a laptop that also holds a pair."""
        patcher, inst = _stub_client(has_mtls=True)
        try:
            with patch("venya_cli.commands.version_advisory"), patch("venya_cli.commands.cmd_admin") as dispatched:
                rc = run_command(_ns("admin", admin_command="cert", admin_cert_command="renew"))
        finally:
            patcher.stop()
        out = capsys.readouterr()

        inst.authenticate.assert_called_once()
        assert "Authentication failed: stub: ceremony refused (no key)" in out.err, out.err
        assert (
            "needs a login session, not an admin certificate" not in out.err
        ), f"renew was refused by the new gate instead of being given its ceremony: {out.err!r}"
        assert rc == 1
        dispatched.assert_not_called()

    def test_admin_verbs_with_a_pair_keep_the_mtls_line(self, capsys):
        """The exemption this leg sits beside, unmoved: `admin list` on a pair prints the mTLS line and
        dispatches, and the new refusal must not appear for it."""
        patcher, inst = _stub_client(has_mtls=True)
        try:
            with (
                patch("venya_cli.commands.version_advisory"),
                patch("venya_cli.commands.cmd_admin", return_value=0) as dispatched,
            ):
                rc = run_command(_ns("admin", admin_command="list"))
        finally:
            patcher.stop()
        out = capsys.readouterr()

        assert "Using admin mTLS certificate (VENYA_ADMIN_CERT) for authentication." in out.out, out.out
        assert "needs a login session, not an admin certificate" not in out.err, out.err
        assert rc == 0, out
        dispatched.assert_called_once()
        inst.authenticate.assert_not_called()


class TestTheGateReadsTheRealAttribute:
    """One cell through the REAL client: `has_admin_mtls` is what the shipped constructor sets from the pair,
    so a stub-only proof could gate on a name the product never computes."""

    def test_a_real_pair_on_disk_is_what_the_branch_acts_on(self, tmp_path, monkeypatch, capsys):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "admin@example.com")])
        now = datetime(2026, 1, 1, tzinfo=UTC)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(7)
            .not_valid_before(now)
            .not_valid_after(now.replace(year=2036))
            .sign(key, hashes.SHA256())
        )
        cert_path = tmp_path / "admin.crt"
        key_path = tmp_path / "admin.key"
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        key_path.chmod(0o600)  # the shipped client refuses a world-readable admin key, and it is right to
        monkeypatch.setenv("VENYA_ADMIN_CERT", str(cert_path))
        monkeypatch.setenv("VENYA_ADMIN_KEY", str(key_path))
        monkeypatch.setenv("VENYA_SERVER_URL", "https://core.example.test")

        real = APIClient(server_url="https://core.example.test")
        assert real.has_admin_mtls is True, "the shipped attribute the gate reads is not the one constructed"

        patcher = patch("venya_cli.commands.APIClient", return_value=real)
        try:
            with (
                patch("venya_cli.commands.version_advisory"),
                patch("venya_cli.commands.cmd_audit", return_value=0) as dispatched,
            ):
                rc = run_command(_ns("audit"))
        finally:
            patcher.stop()
            real.close()
        out = capsys.readouterr()

        assert rc == 1, out
        assert "needs a login session" in out.err, out.err
        assert "Authenticating with security key" not in out.out, out.out
        dispatched.assert_not_called()
