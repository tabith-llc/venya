# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""R-3359 paired cells for the legacy pre-V2 Shamir restore path (ticket #922
finding 6): the legacy branch REFUSES — no reconstruction, one stderr line in
the R8-ADDENDUM shared-sentence shape, nonzero exit — while the V2-marked
recovery floor keeps working.

The paired negative is the refusal itself: what SHOULD be rejected (an
unverifiable legacy set). The positive is the bar the refusal must not clear:
a V2-marked set still restores, proving the gate did not become a blanket
refusal that would brick the recovery floor.
"""

from pathlib import Path
from types import SimpleNamespace

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from venya_cli.commands import cmd_admin_restore_ca_key
from venya_cli.shamir import split


def _ec_key_pem() -> bytes:
    return ec.generate_private_key(ec.SECP256R1()).private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _write_shares(tmp_path: Path, shares: list[bytes]) -> list[str]:
    paths = []
    for share in shares:
        p = tmp_path / f"share-{share[0]:02d}"
        p.write_bytes(share[1:])  # handler contract: files store data, ID from filename
        paths.append(str(p))
    return paths


def _legacy(shares: list[bytes]) -> list[bytes]:
    """Strip the V2 marker + threshold byte: the pre-V2 share shape."""
    return [s[:1] + s[4:] for s in shares]


class TestTheLegacySetIsRefused:
    def test_legacy_restore_refuses_with_one_stderr_line_and_writes_no_key(
        self, tmp_path, capsys
    ):
        secret = _ec_key_pem()
        shares = split(secret, threshold=2, shares=3)
        ca_dir = tmp_path / "ca"
        ca_dir.mkdir()
        paths = _write_shares(tmp_path, _legacy(shares))
        args = SimpleNamespace(mode="shares", shares=paths, backup_file=None, ca_dir=str(ca_dir))

        rc = cmd_admin_restore_ca_key(args)

        assert rc == 1
        captured = capsys.readouterr()
        # ONE stderr line, and nothing on stdout — the refusal is the whole answer.
        err_lines = [ln for ln in captured.err.splitlines() if ln.strip()]
        assert len(err_lines) == 1, err_lines
        assert captured.out == ""
        # No secret material: nothing was reconstructed or written.
        assert not (ca_dir / "ca.key").exists()

    def test_the_refusal_sentence_carries_both_repair_arms_and_the_urgent_duty(
        self, tmp_path, capsys
    ):
        secret = _ec_key_pem()
        shares = split(secret, threshold=2, shares=3)
        ca_dir = tmp_path / "ca"
        ca_dir.mkdir()
        paths = _write_shares(tmp_path, _legacy(shares))
        args = SimpleNamespace(mode="shares", shares=paths, backup_file=None, ca_dir=str(ca_dir))

        rc = cmd_admin_restore_ca_key(args)
        assert rc == 1
        err = capsys.readouterr().err

        # R8-ADDENDUM shape: our words, the key path substituted...
        assert str(ca_dir / "ca.key") in err
        # ...arm 1: while the primary works, the repair is a re-split.
        assert "re-split" in err
        assert "primary works" in err
        # ...arm 2: key-custody incident + the custodian, named.
        assert "key-custody incident" in err
        assert "custodian" in err
        # Migration notice: URGENT and unconditional.
        assert "URGENT" in err
        # The amended custody ladder: backup enrollment is OPTIONAL, so the
        # sentence must not imply a backup credential exists.
        assert "backup" not in err.lower()
        # No mechanism named: no library internals ride the line.
        assert "Lagrange" not in err
        assert "checksum" not in err.lower()


class TestTheV2FloorStillWorks:
    def test_v2_marked_set_still_restores(self, tmp_path):
        """The positive that proves the refusal is not a blanket refusal: the
        recovery floor — a V2-marked set — restores exactly as before."""
        secret = _ec_key_pem()
        shares = split(secret, threshold=2, shares=3)
        ca_dir = tmp_path / "ca"
        ca_dir.mkdir()
        paths = _write_shares(tmp_path, [shares[0], shares[2]])
        args = SimpleNamespace(mode="shares", shares=paths, backup_file=None, ca_dir=str(ca_dir))

        rc = cmd_admin_restore_ca_key(args)

        assert rc == 0
        restored = ca_dir / "ca.key"
        assert restored.read_bytes() == secret
        assert restored.stat().st_mode & 0o777 == 0o600