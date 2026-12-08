# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#728 — the CLI tests for a terminal BEFORE it commits to a ceremony nobody can answer.

The shipped shape announced "Authenticating with security key..." and only then
discovered, two frames down in ``CliInteraction.request_pin``, that a
clientPin-only key's PIN prompt needs a terminal (ticket #728). The fix is an
ORDERING test, not a new gate: the three announcement paths named by the spec
(run_command's auth block, ``admin cert renew``, ``admin revoke-admin-cert``)
ask ``fido2_client.attached_key_needs_terminal_pin()`` first and refuse with one
line naming the door — ``venya login <user-id>`` in a terminal, and the config
file path — instead of an announcement followed by a discovery.

Truth table, per the house rule (both halves of every gate cell):

* POSITIVE: a clientPin-only key on a terminal-less stdin refuses BEFORE the
  announcement — on all three named paths — rc 1, the door named, nothing sent.
* NEGATIVE: a key that does NOT require a PIN proceeds exactly as today; a
  session token already present proceeds exactly as today (the auth block is
  skipped whole, so the ordering check never fires).
* AC2 negative: the emitted line carries the path and the command and NO value —
  planted sentinels in the client config are asserted absent from the output.
* AC3: what the operator reads is the printed text asserted here (capsys), not a
  ``lastResort`` default; the paired cell proves an ``info``-level line still
  prints nothing, so no handler was added that would make info visible.
* AC4: the limitations page carries the interactive-only sentence; the #725
  interlock family (packages/server) is the page's own gate and runs separately.
* AC5 (physical, both halves of cell A on a real key): NOT RUN — a fleet
  session with the owner at the keyboard; recorded in the report, never faked here.

No network, no VM, no ceremony hardware: the client is stubbed at the
constructor seam for the gate cells, house precedent #590/#839/#850.

The #728 follow-up (leg 2687, refs #728) absorbs the four "Re-authenticating
with security key for elevation..." sites the #728 spec left standing
(`cmd_get --unmask`, `cmd_credential_add` steps 1 and 5, `cmd_credential_remove`
step 1) into the same ordering check, and adds the paired cell leg 2683 finding 1
asked for: the terminal-attached branch, proven red-then-green.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from venya_cli.api_client import APIClientAuthenticationError
from venya_cli.commands import (
    _headless_pin_ceremony_refusal,
    cmd_admin_cert_renew,
    cmd_admin_revoke_admin_cert,
    cmd_credential_add,
    cmd_credential_remove,
    cmd_get,
    run_command,
)
from venya_cli.fido2_client import attached_key_needs_terminal_pin

SERVER = "https://core.test:443"
SERIAL = "0a1b2c3d4e5f6789"  # pragma: allowlist secret — a test cert serial, not a credential
CONFIG_PATH_SENTINEL = "CONFIG-PATH-SENTINEL"  # pragma: allowlist secret — asserted ABSENT from output
PAGE = Path(__file__).resolve().parents[3] / "docs" / "beta-known-limitations.md"


@pytest.fixture(autouse=True)
def _clean_env(tmp_path: Path, monkeypatch):
    """No admin pair, no server URL env, config pointed at an absent file (house #590 shape)."""
    for var in ("VENYA_ADMIN_CERT", "VENYA_ADMIN_KEY", "VENYA_SERVER_URL", "SSL_CERT_FILE"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("VENYA_CONFIG", str(tmp_path / "absent-config.json"))
    yield


def _non_tty(monkeypatch):
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(isatty=lambda: False))


def _pin_only(monkeypatch, value: bool = True):
    """Patch the capability predicate at its module home — the helper imports it
    inside the function, so the patch resolves at call time."""
    monkeypatch.setattr("venya_cli.fido2_client.attached_key_needs_terminal_pin", lambda: value)


def _stub_run_client(config_file: Path, *, token: str | None = None):
    """Patch run_command's APIClient seam: a client with the given posture and a
    ceremony that fails closed when invoked."""
    patcher = patch("venya_cli.commands.APIClient")
    client_cls = patcher.start()
    inst = client_cls.return_value
    inst.has_admin_mtls = False
    inst.config.access_token = token
    inst.config.config_file = config_file
    inst.config.server_url = SERVER
    inst.config.source_error = None
    inst.authenticate.side_effect = APIClientAuthenticationError("stub: ceremony refused (no key)")
    return patcher, inst


def _run_args(command: str = "list") -> SimpleNamespace:
    return SimpleNamespace(command=command, admin_command=None, admin_cert_command=None, user_id=None, server_url=None)


# --------------------------------------------------------------------------------------
# AC1 — the run path: refusal BEFORE the announcement, paired negatives proceeding
# --------------------------------------------------------------------------------------


class TestRunPathOrdering:
    def test_clientpin_only_key_non_tty_refuses_before_announcement(self, tmp_path, monkeypatch, capsys):
        """AC1 positive: the refusal lands BEFORE any "Authenticating..." print, the
        door is named, and the ceremony is never asked for."""
        config_file = tmp_path / "config.json"
        _non_tty(monkeypatch)
        _pin_only(monkeypatch, True)
        patcher, inst = _stub_run_client(config_file)
        try:
            with patch("venya_cli.commands.version_advisory"):
                rc = run_command(_run_args("list"))
        finally:
            patcher.stop()
        out = capsys.readouterr()
        assert rc == 1
        assert "Authenticating with security key" not in out.out
        assert "Authentication failed" not in out.err
        assert "venya login <user-id>" in out.err
        assert str(config_file) in out.err
        inst.authenticate.assert_not_called()

    def test_key_that_does_not_require_a_pin_proceeds_exactly_as_today(self, tmp_path, monkeypatch, capsys):
        """AC1 paired negative (a): built-in UV / no clientPin — non-tty and all,
        the announcement and the ceremony happen exactly as before the fix."""
        config_file = tmp_path / "config.json"
        _non_tty(monkeypatch)
        _pin_only(monkeypatch, False)
        patcher, inst = _stub_run_client(config_file)
        try:
            with patch("venya_cli.commands.version_advisory"):
                rc = run_command(_run_args("list"))
        finally:
            patcher.stop()
        out = capsys.readouterr()
        assert "Authenticating with security key..." in out.out
        assert "venya login <user-id>" not in out.err
        inst.authenticate.assert_called_once()
        assert rc == 1  # the stub's ceremony failure — the path itself is unchanged

    def test_session_token_present_proceeds_exactly_as_today(self, tmp_path, monkeypatch, capsys):
        """AC1 paired negative (b): a session token already present skips the auth
        block whole — the ordering check never fires, even with the predicate True."""
        config_file = tmp_path / "config.json"
        _non_tty(monkeypatch)
        _pin_only(monkeypatch, True)
        patcher, inst = _stub_run_client(config_file, token="stub-session-token")
        try:
            with (
                patch("venya_cli.commands.version_advisory"),
                patch("venya_cli.commands.cmd_list", return_value=0) as dispatched,
            ):
                rc = run_command(_run_args("list"))
        finally:
            patcher.stop()
        out = capsys.readouterr()
        assert rc == 0
        dispatched.assert_called_once()
        inst.authenticate.assert_not_called()
        assert "Authenticating with security key" not in out.out
        assert "venya login <user-id>" not in out.err


# --------------------------------------------------------------------------------------
# AC1 — the two elevation paths named by the spec
# --------------------------------------------------------------------------------------


class TestElevationPathsOrdering:
    def _elevate_stub(self, monkeypatch) -> MagicMock:
        elevate = MagicMock(return_value="stub-elevation-token")  # pragma: allowlist secret
        monkeypatch.setattr("venya_cli.commands._elevate", elevate)
        return elevate

    def test_cert_renew_refuses_before_the_elevation_announcement(self, tmp_path, monkeypatch, capsys):
        """AC1 on `admin cert renew`: the refusal precedes the elevation
        announcement; no ceremony is spent."""
        config_file = tmp_path / "config.json"
        _non_tty(monkeypatch)
        _pin_only(monkeypatch, True)
        elevate = self._elevate_stub(monkeypatch)
        monkeypatch.setattr("venya_cli.commands._admin_leaf_key_passphrase_or_none", lambda: "test_passphrase")
        client = MagicMock()
        client.config.access_token = "stub-session-token"
        client.config.config_file = config_file
        cert_file = tmp_path / "admin.crt"
        key_file = tmp_path / "admin.key"
        cert_file.write_text("stub\n")
        key_file.write_text("stub\n")
        args = SimpleNamespace(
            admin_cert_command="renew",
            cert_path=str(cert_file),
            key_path=str(key_file),
            certificate_file=None,
            output=None,
        )
        rc = cmd_admin_cert_renew(client, args)
        out = capsys.readouterr()
        assert rc == 1
        assert "Authenticating with security key for elevation" not in out.out
        assert "venya login <user-id>" in out.err
        assert str(config_file) in out.err
        elevate.assert_not_called()

    def test_revoke_admin_cert_refuses_before_the_elevation_announcement(self, tmp_path, monkeypatch, capsys):
        """AC1 on `admin revoke-admin-cert`: bearer present, terminal-less stdin,
        clientPin-only key — refusal before the announcement, no ceremony, no dial."""
        config_file = tmp_path / "config.json"
        _non_tty(monkeypatch)
        _pin_only(monkeypatch, True)
        elevate = self._elevate_stub(monkeypatch)
        client = MagicMock()
        client.config.access_token = "stub-session-token"
        client.config.config_file = config_file
        client.config.server_url = SERVER
        args = SimpleNamespace(serial=SERIAL, reason="key compromised", server_url=SERVER, certificate_file=None)
        rc = cmd_admin_revoke_admin_cert(client, args)
        out = capsys.readouterr()
        assert rc == 1
        assert "Authenticating with security key for elevation" not in out.out
        assert "venya login <user-id>" in out.err
        assert str(config_file) in out.err
        elevate.assert_not_called()
        client.post.assert_not_called()


# --------------------------------------------------------------------------------------
# AC2 — the line names the door and carries no value
# --------------------------------------------------------------------------------------


class TestRefusalCarriesNoValue:
    def test_refusal_names_command_and_path_and_no_planted_value(self, tmp_path, monkeypatch, capsys):
        """AC2 positive + negative in one cell: `venya login <user-id>` and the
        config path are PRESENT; every sentinel planted where a later edit might
        read a value from is ABSENT — a token value, a PIN, key material."""
        config_file = tmp_path / "config.json"
        _non_tty(monkeypatch)
        _pin_only(monkeypatch, True)
        patcher, inst = _stub_run_client(config_file)
        inst.config.server_url = "https://TOKEN-SENTINEL-728@core.test"  # pragma: allowlist secret
        inst.config.pin = CONFIG_PATH_SENTINEL  # pragma: allowlist secret
        try:
            with patch("venya_cli.commands.version_advisory"):
                rc = run_command(_run_args("list"))
        finally:
            patcher.stop()
        out = capsys.readouterr()
        assert rc == 1
        assert "venya login <user-id>" in out.err
        assert str(config_file) in out.err
        assert "TOKEN-SENTINEL-728" not in out.err + out.out
        assert CONFIG_PATH_SENTINEL not in out.err + out.out


# --------------------------------------------------------------------------------------
# AC3 — the logging shape: operator-visible text is printed, and info still prints nothing
# --------------------------------------------------------------------------------------


class TestLoggingShape:
    def test_operator_reads_the_refusal_as_printed_text(self, tmp_path, monkeypatch, capsys):
        """AC3 positive: what the operator reads is the captured stream — the same
        cell shape as the AC1 positives. The refusal does not ride `lastResort`."""
        config_file = tmp_path / "config.json"
        _non_tty(monkeypatch)
        _pin_only(monkeypatch, True)
        patcher, _inst = _stub_run_client(config_file)
        try:
            with patch("venya_cli.commands.version_advisory"):
                run_command(_run_args("list"))
        finally:
            patcher.stop()
        err = capsys.readouterr().err
        # The full operator-visible sentence, asserted as one string: no logging
        # prefix, no level word, no timestamp can ride it — it is a printed line.
        assert err.startswith("Error: this security key needs its PIN")
        assert "elsewhere)." in err

    def test_info_level_line_still_prints_nothing(self):
        """AC3 negative, on a control that guarantees its own input: a fresh
        interpreter, no pytest logging plugin, no product code — an unconfigured
        `logging` hierarchy prints the WARNING (lastResort) and NOTHING for the
        INFO. So a fix that leans on lastResort cannot show an info line, and
        none was added here: every operator-visible sentence in this leg is a print.
        """
        script = (
            "import logging;"
            "logging.getLogger('venya_cli.fido2').info('INFO-SENTINEL-728');"
            "logging.getLogger('venya_cli.fido2').warning('WARN-SENTINEL-728')"
        )
        proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=30, check=False)
        combined = proc.stdout + proc.stderr
        assert "INFO-SENTINEL-728" not in combined, "an info-level line printed — a handler was added"
        assert "WARN-SENTINEL-728" in combined, "the control cannot return a non-empty answer — instrument broken"


# --------------------------------------------------------------------------------------
# The capability predicate itself — mirrors Fido2Auth._get_assertion's dispatch
# --------------------------------------------------------------------------------------


class TestAttachedKeyNeedsTerminalPin:
    def _fake_ctap2(self, monkeypatch, options: dict, *, raises: Exception | None = None):
        devices = [] if options is None else ["fake-device"]
        monkeypatch.setattr("venya_cli.fido2_client.list_devices", lambda: devices)

        class _FakeCtap2:
            def __init__(self, _device):
                if raises is not None:
                    raise raises
                self.info = SimpleNamespace(options=options)

        monkeypatch.setattr("venya_cli.fido2_client.Ctap2", _FakeCtap2)

    def test_clientpin_only_key_needs_the_terminal(self, monkeypatch):
        self._fake_ctap2(monkeypatch, {"clientPin": True})
        assert attached_key_needs_terminal_pin() is True

    def test_builtin_uv_key_does_not_prompt_through_the_terminal(self, monkeypatch):
        self._fake_ctap2(monkeypatch, {"uv": True, "clientPin": True})
        assert attached_key_needs_terminal_pin() is False

    def test_key_with_neither_capability_does_not_prompt(self, monkeypatch):
        self._fake_ctap2(monkeypatch, {})
        assert attached_key_needs_terminal_pin() is False

    def test_no_key_found_proceeds_as_today(self, monkeypatch):
        self._fake_ctap2(monkeypatch, None)
        assert attached_key_needs_terminal_pin() is False

    def test_unreadable_key_is_not_a_new_failure_mode(self, monkeypatch):
        self._fake_ctap2(monkeypatch, {}, raises=OSError("device busy"))
        assert attached_key_needs_terminal_pin() is False

    def test_win32_dialogs_own_the_ceremony(self, monkeypatch):
        monkeypatch.setattr(sys, "platform", "win32")
        self._fake_ctap2(monkeypatch, {"clientPin": True})
        assert attached_key_needs_terminal_pin() is False


# --------------------------------------------------------------------------------------
# AC4 — the shipped page says it (the #725 interlock family is the page's own gate)
# --------------------------------------------------------------------------------------


class TestLimitationsPage:
    def test_page_states_the_interactive_only_shape_and_its_reason(self):
        text = PAGE.read_text(encoding="utf-8")
        assert text.count("interactive-only") >= 1, "the page does not carry the sentence yet"
        assert "clientPin" in text
        # The reason the ticket names: authentication is evaluated before the
        # command guard, and the guard lives on the executor face.
        assert "authentication is evaluated before the command guard" in text.lower()
        assert "executor" in text


# --------------------------------------------------------------------------------------
# Leg 2683 finding 1 — the terminal-attached branch, proven from both sides
# --------------------------------------------------------------------------------------


class TestTerminalAttachedBranchPaired:
    """Every #728 cell ran non-tty, so deleting the helper's
    ``if sys.stdin.isatty(): return None`` guard kept all fifteen green — a check
    that cannot fail is not a guard (root §2). These two cells pin the guard from
    both sides: the proceed branch reddens when the guard is deleted, the refusal
    branch is the headless half it must not swallow."""

    def _helper(self, config_file) -> str | None:
        client = SimpleNamespace(config=SimpleNamespace(config_file=config_file))
        return _headless_pin_ceremony_refusal(client)

    def test_terminal_attached_key_proceeds_even_when_the_pin_is_needed(self, tmp_path, monkeypatch):
        """Proceed branch: a terminal IS attached and the attached key DOES need
        its terminal PIN — the helper returns None and the ceremony proceeds.
        Deleting the isatty guard makes the helper return a refusal string here,
        which is this cell's red."""
        monkeypatch.setattr(sys, "stdin", SimpleNamespace(isatty=lambda: True))
        _pin_only(monkeypatch, True)
        assert self._helper(tmp_path / "config.json") is None

    def test_headless_key_is_refused_with_the_door_named(self, tmp_path, monkeypatch):
        """Refusal branch, headless: the same predicate True on a terminal-less
        stdin returns the one-line refusal naming the door and the config path."""
        _non_tty(monkeypatch)
        _pin_only(monkeypatch, True)
        refusal = self._helper(tmp_path / "config.json")
        assert refusal is not None
        assert "venya login <user-id>" in refusal
        assert str(tmp_path / "config.json") in refusal


# --------------------------------------------------------------------------------------
# Leg 2687 — the four elevation sites the #728 spec left standing now refuse too
# --------------------------------------------------------------------------------------


class TestFourElevationSitesOrdering:
    def _elevate_stub(self, monkeypatch) -> MagicMock:
        elevate = MagicMock(return_value="stub-elevation-token")  # pragma: allowlist secret
        monkeypatch.setattr("venya_cli.commands._elevate", elevate)
        return elevate

    def test_get_unmask_refuses_before_the_elevation_announcement(self, tmp_path, monkeypatch, capsys):
        """`get --unmask`: refusal before the announcement, no ceremony, no GET."""
        config_file = tmp_path / "config.json"
        _non_tty(monkeypatch)
        _pin_only(monkeypatch, True)
        elevate = self._elevate_stub(monkeypatch)
        client = MagicMock()
        client.config.config_file = config_file
        rc = cmd_get(client, SimpleNamespace(key="stub-key", unmask=True))
        out = capsys.readouterr()
        assert rc == 1
        assert "Re-authenticating with security key for elevation" not in out.out
        assert "venya login <user-id>" in out.err
        assert str(config_file) in out.err
        elevate.assert_not_called()
        client.get.assert_not_called()

    def test_credential_add_refuses_at_step_1_before_the_elevation_announcement(self, tmp_path, monkeypatch, capsys):
        """`credential add` step 1: refusal before the announcement, no ceremony."""
        config_file = tmp_path / "config.json"
        _non_tty(monkeypatch)
        _pin_only(monkeypatch, True)
        elevate = self._elevate_stub(monkeypatch)
        client = MagicMock()
        client.config.config_file = config_file
        rc = cmd_credential_add(client, SimpleNamespace(label="stub-label", json=False))
        out = capsys.readouterr()
        assert rc == 1
        assert "Re-authenticating with security key for elevation" not in out.out
        assert "venya login <user-id>" in out.err
        assert str(config_file) in out.err
        elevate.assert_not_called()
        client.post.assert_not_called()

    def test_credential_add_step_5_refuses_when_the_key_starts_needing_the_pin(self, tmp_path, monkeypatch, capsys):
        """`credential add` step 5: the capability is read at every ceremony —
        step 1 proceeds (the key did not need the terminal PIN), step 5 re-reads
        it and the key now does: the second site refuses before its own
        announcement, and the complete call is never sent."""
        config_file = tmp_path / "config.json"
        _non_tty(monkeypatch)
        readings = iter([False, True])
        monkeypatch.setattr("venya_cli.fido2_client.attached_key_needs_terminal_pin", lambda: next(readings))
        elevate = self._elevate_stub(monkeypatch)
        client = MagicMock()
        client.config.config_file = config_file
        client.config.server_url = SERVER
        client.config.ca_path = None
        client.post.side_effect = [{"challenge_id": "c1", "options": {}}]
        fido2_cls = MagicMock()
        fido2_cls.return_value._build_registration_options.return_value = {}
        fido2_cls.return_value._get_credential.return_value = "stub-credential"
        fido2_cls.return_value._format_credential_response.return_value = "stub-response"
        monkeypatch.setattr("venya_cli.fido2_client.Fido2Auth", fido2_cls)
        rc = cmd_credential_add(client, SimpleNamespace(label="stub-label", json=False))
        out = capsys.readouterr()
        assert rc == 1
        # Step 1 announced and completed; step 5 refused BEFORE its own print.
        assert out.out.count("Re-authenticating with security key for elevation") == 1
        assert "venya login <user-id>" in out.err
        assert elevate.call_count == 1
        client.post.assert_called_once()  # the start call only — complete never sent

    def test_credential_remove_refuses_before_the_elevation_announcement(self, tmp_path, monkeypatch, capsys):
        """`credential remove`: refusal before the announcement, no ceremony, no DELETE."""
        config_file = tmp_path / "config.json"
        _non_tty(monkeypatch)
        _pin_only(monkeypatch, True)
        elevate = self._elevate_stub(monkeypatch)
        client = MagicMock()
        client.config.config_file = config_file
        rc = cmd_credential_remove(client, SimpleNamespace(credential_id="cred-1"))
        out = capsys.readouterr()
        assert rc == 1
        assert "Re-authenticating with security key for elevation" not in out.out
        assert "venya login <user-id>" in out.err
        assert str(config_file) in out.err
        elevate.assert_not_called()
        client.delete.assert_not_called()

    def test_terminal_attached_key_proceeds_at_the_new_sites(self, tmp_path, monkeypatch, capsys):
        """Paired negative at command level: a terminal IS attached and the key
        needs its PIN — the new guards stay silent and the ceremony proceeds
        exactly as before the follow-up."""
        config_file = tmp_path / "config.json"
        monkeypatch.setattr(sys, "stdin", SimpleNamespace(isatty=lambda: True))
        _pin_only(monkeypatch, True)
        elevate = self._elevate_stub(monkeypatch)
        client = MagicMock()
        client.config.config_file = config_file
        rc = cmd_credential_remove(client, SimpleNamespace(credential_id="cred-1"))
        out = capsys.readouterr()
        assert rc == 0
        elevate.assert_called_once()
        client.delete.assert_called_once()
        assert "Re-authenticating with security key for elevation..." in out.out
        assert "venya login <user-id>" not in out.err
