# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#856 — the sender-anchor copy-out has a road a customer can run.

`docs/siem/collectors/README.md`'s deploy-time checklist told an operator to copy the sender-issuing
CA's public half out of the core's CA directory, and the shipped tree offered no command for it: the one
accessor that returns those bytes, `CAManager.get_sender_ca_cert_pem`, is called only from tests, and the
directory is `0700`. So the documented step was a root read wearing an ordinary step's clothes, and an
operator met it as `Permission denied`.

The cure is the shape the product already owns for the deployment CA's public half — a local admin verb
beside `export-ca-cert`, reading one certificate file and issuing no request. This file pins what that
road does and what it must never do.

| cell | what it stops |
|---|---|
| the certificate reaches a file, and stdout | the road not being a road: an operator still hand-copying out of `0700` |
| a missing certificate names the mint, not a permission error | the row's own symptom coming back as advice to change a mode |
| an unreadable CA directory names the read, not a missing file | #885: `exists()` answers False behind an unreadable directory, so the operator is sent to re-mint a CA to cure a permissions read |
| a key block at that path is refused | a "certificate" that is really a private half leaving the core (AC3) |
| the private half beside it never rides along | the collector ending up holding another host's credential (iid 843) |
| the file name equals the server's constant | the copy drifting from `ca.py` and exporting a path that exists nowhere |

No network, no guest, no ceremony: every cell is a file in a temporary directory and one function call.
"""

import errno
import os
from pathlib import Path
from types import SimpleNamespace

import pytest
from venya_cli import commands

#: A PEM-shaped body is enough here: this road copies bytes and refuses a key block, it does not parse
#: a chain (the parse-and-verify half lives server-side, in `CAManager`).
CERT_PEM = b"-----BEGIN CERTIFICATE-----\nTUhTZW5kZXJDQVNhbXBsZQ==\n-----END CERTIFICATE-----\n"
KEY_PEM = b"-----BEGIN PRIVATE KEY-----\nTUhQcml2YXRlS2V5\n-----END PRIVATE KEY-----\n"  # pragma: allowlist secret


def _ca_dir(tmp_path: Path, *, cert: bytes | None = CERT_PEM, key: bool = False) -> Path:
    """One CA directory, built the way the core's is laid out: the pair sits side by side."""
    ca_dir = tmp_path / "ca"
    ca_dir.mkdir()
    if cert is not None:
        (ca_dir / commands.SENDER_CA_CERT_NAME).write_bytes(cert)
    if key:
        (ca_dir / "siem-sender-ca.key").write_bytes(KEY_PEM)
    return ca_dir


def _args(ca_dir: Path, output: Path | None = None) -> SimpleNamespace:
    return SimpleNamespace(ca_dir=str(ca_dir), output=str(output) if output else None)


def _read_bytes_raising(exc: OSError, calls: list[str]):
    """Stand in for the open site, and record what was asked for — so a mocked cell still proves it was reached."""

    def _fake(self: Path) -> bytes:
        calls.append(str(self))
        raise exc

    return _fake


class TestTheRoadWorks:
    def test_export_writes_the_certificate_to_a_file(self, tmp_path, capsys):
        ca_dir = _ca_dir(tmp_path)
        out = tmp_path / "sender-ca.pem"

        assert commands.cmd_admin_export_sender_ca_cert(_args(ca_dir, out)) == 0

        assert out.read_bytes() == CERT_PEM, "what landed on disk is not the certificate"
        err = capsys.readouterr().err
        assert "fingerprint" in err, "the copy-out ships without the pin check iid 843 asks for"

    def test_export_prints_the_bytes_to_stdout(self, tmp_path, capsys):
        ca_dir = _ca_dir(tmp_path)

        assert commands.cmd_admin_export_sender_ca_cert(_args(ca_dir)) == 0

        captured = capsys.readouterr()
        assert CERT_PEM.strip() in captured.out.encode(), "stdout carried no certificate"
        assert "PRIVATE KEY" not in captured.out, "a key header reached the operator's terminal"

    def test_the_file_name_is_the_servers_name(self):
        """The CLI names this file because it cannot import the module that defines it (#481 note 3965893509).

        `ca.py`'s `SIEM_SENDER_CA_CERT_NAME` is the authority; this cell is what stops the CLI's copy from
        drifting to a spelling no deployment has ever had.
        """
        from server.ca import SIEM_SENDER_CA_CERT_NAME

        assert commands.SENDER_CA_CERT_NAME == SIEM_SENDER_CA_CERT_NAME


class TestTheRoadRefuses:
    """Paired negatives — AC3's fence, one cell per way a copy-out could go wrong."""

    def test_a_missing_certificate_names_the_mint_not_a_permission_error(self, tmp_path, capsys):
        ca_dir = _ca_dir(tmp_path, cert=None)

        assert commands.cmd_admin_export_sender_ca_cert(_args(ca_dir)) == 1

        err = capsys.readouterr().err.lower()
        assert "not found" in err
        assert "mint" in err or "arm" in err, "the remedy does not say how the file comes to exist"
        assert (
            "chmod" not in err and "permission" not in err
        ), "the answer to a missing file is advice to loosen a 0700 directory"

    def test_a_key_block_at_that_path_is_refused(self, tmp_path, capsys):
        """A certificate file that holds a private half is a corrupted install, not an export."""
        ca_dir = _ca_dir(tmp_path, cert=CERT_PEM + KEY_PEM)
        out = tmp_path / "sender-ca.pem"

        assert commands.cmd_admin_export_sender_ca_cert(_args(ca_dir, out)) == 1

        assert not out.exists(), "the refusal still wrote the bytes"
        assert b"PRIVATE KEY" not in capsys.readouterr().out.encode(), "the key reached stdout anyway"

    def test_the_private_half_beside_it_never_rides_along(self, tmp_path, capsys):
        """iid 843's custody rule: a collector gets a public half, and nothing else from that directory."""
        ca_dir = _ca_dir(tmp_path, key=True)
        out = tmp_path / "sender-ca.pem"

        assert commands.cmd_admin_export_sender_ca_cert(_args(ca_dir, out)) == 0

        assert KEY_PEM not in out.read_bytes(), "the export carried a key"
        assert "PRIVATE KEY" not in capsys.readouterr().out, "the export printed a key"

    def test_an_absolute_ca_dir_of_a_nonexistent_path_fails_closed(self, tmp_path, capsys):
        args = SimpleNamespace(ca_dir=str(tmp_path / "no-such-dir"), output=None)

        assert commands.cmd_admin_export_sender_ca_cert(args) == 1

        assert "not found" in capsys.readouterr().err.lower()

    @pytest.mark.skipif(
        hasattr(os, "geteuid") and os.geteuid() == 0,
        reason="uid 0 is not blocked by a mode (CAP_DAC_OVERRIDE); the mocked cell beside this one is that face",
    )
    def test_an_unreadable_ca_directory_names_the_read_not_a_missing_file(self, tmp_path, capsys):
        """#885, as the bed had it: the certificate is there, the `0700`/`0000` directory is not traversable.

        Mechanism, because a permission cell that passes only under a privileged uid proves nothing: the CA
        directory is `chmod 000` and read back as the same uid this suite runs as, and the cell first shows
        the operating system answering `EACCES` and `exists()` answering False. That false absence is the
        defect, so it is asserted here rather than papered over.
        """
        ca_dir = _ca_dir(tmp_path)
        target = ca_dir / commands.SENDER_CA_CERT_NAME
        ca_dir.chmod(0o000)
        try:
            with pytest.raises(PermissionError) as observed:
                target.read_bytes()
            assert observed.value.errno == errno.EACCES, "the OS did not answer EACCES, so nothing is proved"
            assert not target.exists(), "exists() stopped being the false answer this cell exists to catch"

            rc = commands.cmd_admin_export_sender_ca_cert(_args(ca_dir))
            err = capsys.readouterr().err
        finally:
            ca_dir.chmod(0o755)

        assert rc == 1
        assert "not found" not in err.lower(), "an unreadable directory printed as an absent certificate"
        assert "not readable" in err, "the permission sentence did not print"
        assert str(ca_dir) in err, "the message does not name the directory the operator has to reach"
        assert "venya init" not in err, "the run-around came back: advice to mint a CA for a read that needs none"

    def test_the_same_refusal_under_a_uid_a_mode_cannot_bind(self, tmp_path, capsys, monkeypatch):
        """The root/AppArmor face of the same rule: the fault is raised at the open site and named as itself.

        The list of paths the stand-in was asked for is the proof the verb really reached the read, so the
        mock is not asserting a shape nobody observed.
        """
        ca_dir = _ca_dir(tmp_path)
        target = ca_dir / commands.SENDER_CA_CERT_NAME
        calls: list[str] = []
        monkeypatch.setattr(
            Path, "read_bytes", _read_bytes_raising(PermissionError(errno.EACCES, "", str(target)), calls)
        )

        assert commands.cmd_admin_export_sender_ca_cert(_args(ca_dir)) == 1

        assert calls == [str(target)], "the refusal never came from the open site"
        err = capsys.readouterr().err.lower()
        assert "not readable" in err and "not found" not in err
        assert "/opt/venya/.venv/bin/venya" in err, (
            "the advice names no road the operator can walk: a per-user CLI install is not "
            "executable by the CA directory's owning user (#889)"
        )

    def test_an_unrelated_read_fault_is_not_dressed_as_a_permission_problem(self, tmp_path, monkeypatch):
        """Only EACCES/EPERM get the new sentence: a failing device stays the fault the operating system said."""
        ca_dir = _ca_dir(tmp_path)
        target = ca_dir / commands.SENDER_CA_CERT_NAME
        calls: list[str] = []
        monkeypatch.setattr(Path, "read_bytes", _read_bytes_raising(OSError(errno.EIO, "", str(target)), calls))

        with pytest.raises(OSError) as observed:
            commands.cmd_admin_export_sender_ca_cert(_args(ca_dir))

        assert observed.value.errno == errno.EIO
        assert calls == [str(target)]


class TestTheRoadIsWired:
    def test_the_verb_dispatches_to_the_handler(self, tmp_path, monkeypatch):
        """`admin export-sender-ca-cert` reaches the function, not the generic unknown-command path."""
        ca_dir = _ca_dir(tmp_path)
        seen: list[str] = []
        monkeypatch.setattr(commands, "cmd_admin_export_sender_ca_cert", lambda a: seen.append(str(a.ca_dir)) or 0)

        rc = commands.run_command(
            SimpleNamespace(command="admin", admin_command="export-sender-ca-cert", ca_dir=str(ca_dir))
        )

        assert rc == 0
        assert seen == [str(ca_dir)], "the dispatch never reached the handler"

    def test_the_verb_is_classified_local_and_needs_no_ceremony(self):
        """It issues no HTTP request, so it belongs to the family that must stay reachable without a key."""
        assert "export-sender-ca-cert" in commands._ADMIN_LOCAL_NO_REQUEST


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(pytest.main([__file__, "-q"]))
