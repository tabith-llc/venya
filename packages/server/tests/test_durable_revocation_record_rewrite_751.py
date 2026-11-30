# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#751 — the durable record's REWRITE: a store fault is an availability fault, at both doors.

Ticket 751 built the record and guarded its READ. This file guards the other half — the opportunistic
rewrite a read performs when an entry has reached its ``notAfter``. There, an unwritable record
directory, the leftover temp of a rewrite that died mid-flight, or two prunes naming one temp path each
raised a bare OS error, and a door that catches only ``RevocationReadUnavailable`` answered with a
sentence about the caller's certificate (admin) or with a `500` (executor). The runbook row this branch
wrote promises the shared list-state `503` for exactly this state, so the wrong sentence fails the
ticket's own criterion even though the request stayed refused (REQ-3, C8/N8).

Three claims are run here, each with the negative that shows it has teeth:

* the rewrite refuses IN THE AVAILABILITY CLASS instead of reporting a prune it did not make, and a
  dead temp's body never walks back into the live record;
* each door answers that refusal with `503 REVOCATION_UNAVAILABLE_DETAIL` — not the chain sentence,
  not a `500` — while a LIVE listed serial still gets its `403` and a silent record still admits, so
  the new arm never became a blanket refusal that swallows real revocations;
* a record DIRECTORY that is itself a link is refused rather than followed, while a real directory
  (and one whose ANCESTOR is a link) answers normally.

Harnesses are the shipped ones, reused rather than re-implemented: the admin door from
``test_admin_mtls.py``, the executor door from ``test_session_middleware.py``, and the per-cell record
directory from ``conftest.py`` — both surfaces, because the doors resolve the config in hand and the
relay consumers read the installed value.
"""

from __future__ import annotations

import os
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from core.utils.cert_serial import canonical_serial
from fastapi.testclient import TestClient
from server import revocation_record
from server.ca import PLANE_MACHINE
from server.config import CASecurityConfig, ServerConfig
from server.revocation_read import REVOCATION_UNAVAILABLE_DETAIL, RevocationReadUnavailable

from tests.conftest import forwarded_headers, make_cert_prefix, make_leaf
from tests.test_admin_mtls import _admin_ca_pair, _admin_leaf, _create_admin_mtls_app
from tests.test_session_middleware import TestExecutorSessionPathAuth

REPO_ROOT = Path(__file__).resolve().parents[3]

EXPIRED = datetime.now(UTC) - timedelta(days=1)
FUTURE = datetime.now(UTC) + timedelta(days=30)
SERIAL = "abcd1234"
LIVE_SERIAL = "beefbeef0000"
DEAD_SERIAL = "deadbeef0001"
GHOST = "ghost00000001"

# The executor door's shipped helpers live on a test class. Instantiating it outside collection is how
# this file reaches the REAL middleware — the root CA, the forwarded-PEM transport and the mock
# backend — without copying any of it, and `_root_ca` caches per instance.
_door = TestExecutorSessionPathAuth()


@pytest.fixture(autouse=True)
def _clear_ca_passphrases():
    """Same bond the admin-mTLS suite states: the helpers below set a passphrase in the environment,
    and none of it leaks past this cell into an order-dependent green elsewhere."""
    old_admin = os.environ.pop("VENYA_ADMIN_CA_KEY_PASSPHRASE", None)
    old_exec = os.environ.pop("VENYA_CA_KEY_PASSPHRASE", None)
    yield
    os.environ.pop("VENYA_ADMIN_CA_KEY_PASSPHRASE", None)
    os.environ.pop("VENYA_CA_KEY_PASSPHRASE", None)
    if old_admin is not None:
        os.environ["VENYA_ADMIN_CA_KEY_PASSPHRASE"] = old_admin
    if old_exec is not None:
        os.environ["VENYA_CA_KEY_PASSPHRASE"] = old_exec


@pytest.fixture()
def door_dir() -> Path:
    """The per-cell record directory the shipped suite already installed, as a Path.

    Reached through the module rather than invented here, because that is what makes the doors agree:
    the suite's autouse fixture points both the env override (what the doors resolve from their config)
    and the installed value (what the relay consumers read) at this one path.
    """
    dir_path, _timeout = revocation_record.settings(None)
    revocation_record.reset()
    revocation_record.reset_refusal_latch()
    return Path(dir_path)


def _line(not_after: datetime, serial: str) -> str:
    revoke_moment = (not_after - timedelta(days=1)).isoformat()
    return f'{{"not_after":"{not_after.isoformat()}","revoked_at":"{revoke_moment}","serial":"{serial}"}}\n'


def _dead_temp(dir_path: Path) -> Path:
    """The temp name this module used to share, before every writer got its own."""
    return dir_path / (revocation_record.RECORD_FILE_NAME + ".new")


def _seed_rewrite_work(dir_path: Path) -> None:
    """One live entry plus one expired entry: the read HAS dead lines, so it must rewrite."""
    revocation_record.append(dir_path, LIVE_SERIAL, not_after=FUTURE, plane="admin")
    revocation_record.append(dir_path, DEAD_SERIAL, not_after=EXPIRED, plane="admin")
    revocation_record.reset()


# ======================================================================================
# The rewrite: a store fault is the availability class, never a bare OS error (REQ-3, C8/N8)
# ======================================================================================


def test_an_unwritable_record_dir_refuses_the_prune_in_the_availability_class(door_dir):
    """The #606/#755 mode-drift shape, fired: the directory is readable but not writable, and one
    expired entry forces a rewrite. Before the repair the `PermissionError` escaped as itself — a class
    no door catches — and the operator got a sentence about their certificate for a disk problem."""
    _seed_rewrite_work(door_dir)
    door_dir.chmod(0o500)
    try:
        with pytest.raises(RevocationReadUnavailable) as caught:
            revocation_record.revoked_serials(door_dir)
        assert "could not be rewritten" in str(caught.value), caught.value
    finally:
        door_dir.chmod(0o700)


def test_a_refused_prune_says_nothing_about_a_live_serial(door_dir):
    """The paired negative, and the half that matters on a security surface: refusing the PRUNE must
    not turn into an all-clear, and must not turn into a revocation either. While the store cannot
    answer, the read answers nothing at all; as soon as it can, the live entry is there and an
    unrelated serial still is not."""
    _seed_rewrite_work(door_dir)
    door_dir.chmod(0o500)
    try:
        with pytest.raises(RevocationReadUnavailable):
            revocation_record.is_revoked(door_dir, LIVE_SERIAL)
    finally:
        door_dir.chmod(0o700)
    assert revocation_record.is_revoked(door_dir, LIVE_SERIAL) is True, "the live entry was lost with the prune"
    assert revocation_record.is_revoked(door_dir, SERIAL) is False


def test_a_dead_temp_body_never_walks_back_into_the_record(door_dir):
    """The merge half of the finding. The old rewrite opened the shared temp name with `O_APPEND`, so the
    corpse of a killed prune was appended to and the entries the record had already dropped were
    re-promoted into the durable record — a revoked credential becoming unrevoked by a file nobody
    wrote on purpose. The rewrite now stages under a name only it owns, and clears the dead one."""
    _seed_rewrite_work(door_dir)
    _dead_temp(door_dir).write_text(_line(FUTURE, GHOST), encoding="utf-8")

    serials = revocation_record.revoked_serials(door_dir)

    assert GHOST not in serials, f"a dead temp's body re-entered the record: {serials}"
    assert canonical_serial(DEAD_SERIAL) not in serials, f"the expired entry survived: {serials}"
    assert canonical_serial(LIVE_SERIAL) in serials, "the cell's premise: there was a live entry to keep"
    body = (door_dir / revocation_record.RECORD_FILE_NAME).read_text(encoding="utf-8")
    assert GHOST not in body, body
    assert not _dead_temp(door_dir).exists(), "the dead temp stayed beside the record"


def test_a_temp_path_another_writer_holds_is_refused_not_crossed(door_dir):
    """The old shared name held by something this core may not delete — a directory, not a corpse.
    Refusing is the answer: writing around it would cross into another owner's path, and crashing
    would give the door the wrong sentence."""
    _seed_rewrite_work(door_dir)
    _dead_temp(door_dir).mkdir()

    with pytest.raises(RevocationReadUnavailable) as caught:
        revocation_record.revoked_serials(door_dir)
    assert "could not be rewritten" in str(caught.value), caught.value


def test_two_concurrent_prunes_never_die_on_one_another_s_temp_path(door_dir):
    """A door read on the event loop and the snapshot publisher off it (`revocation_snapshot.py:556`)
    reach this rewrite together. The loser of `os.replace` used to die with a `FileNotFoundError`,
    which is not a class any door catches. Neither writer may raise outside the availability class, and
    neither may delete the other's staging file. The availability class itself is tolerated on purpose:
    refusing is safe, crashing is the finding."""
    escaped: list[str] = []

    def prune_once():
        try:
            revocation_record.reset()
            revocation_record.revoked_serials(door_dir)
        except RevocationReadUnavailable:
            pass
        except BaseException as exc:
            escaped.append(f"{type(exc).__name__}: {exc}")

    for _ in range(60):
        _seed_rewrite_work(door_dir)
        threads = [threading.Thread(target=prune_once) for _ in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

    assert not escaped, f"prune races escaped the availability class: {escaped[:3]}"
    assert not [p for p in door_dir.iterdir() if p.name.endswith(".new")], "staging files were orphaned"
    body = (door_dir / revocation_record.RECORD_FILE_NAME).read_text(encoding="utf-8")
    assert canonical_serial(LIVE_SERIAL) in body, "a live entry was lost to a racing prune"


# ======================================================================================
# The admin door: the list-state 503 through the shipped arm, at the door
# ======================================================================================


def _admin_security() -> CASecurityConfig:
    # The VALUE is the env var NAME the shipped config already defaults to, not a passphrase.
    return CASecurityConfig(key_passphrase_env="VENYA_ADMIN_CA_KEY_PASSPHRASE")  # pragma: allowlist secret


def _admin_admit(ca_dir: str, security, prefix, cert):
    app = _create_admin_mtls_app(ca_dir, cert_prefix=prefix)
    return TestClient(app, raise_server_exceptions=False).get(
        "/api/v1/admin/test", headers=forwarded_headers(prefix, cert)
    )


def test_the_admin_door_answers_the_list_state_on_a_blocked_rewrite(tmp_path, door_dir):
    """The store fault, driven at the door. `middleware/auth.py:609-615` states why the order of that arm is load
    bearing: an operator who reads "bring a valid client certificate" goes and rotates a certificate
    that just verified, and the disk fault stays. A `500` is the other wrong word."""
    ca_dir = str(tmp_path / "admin-ca")
    Path(ca_dir).mkdir()
    security = _admin_security()
    prefix = make_cert_prefix(tmp_path)
    cert = _admin_leaf(ca_dir, security, serial=int(SERIAL, 16))
    _seed_rewrite_work(door_dir)
    _dead_temp(door_dir).mkdir()  # a name the rewrite may not cross: the store cannot answer

    resp = _admin_admit(ca_dir, security, prefix, cert)

    assert resp.status_code == 503, resp.text
    assert resp.json()["detail"] == REVOCATION_UNAVAILABLE_DETAIL, resp.json()
    assert "Admin access requires valid client certificate" not in resp.text


def test_the_admin_door_still_refuses_a_live_serial_and_admits_a_silent_record(tmp_path, door_dir):
    """The negative that keeps the new arm honest: the 503 is only for a store that cannot answer. A
    serial the record NAMES is still refused with the shipped revocation sentence, and a record with
    nothing to say still admits — so the fix is neither a blanket lockout nor a swallowed revocation."""
    ca_dir = str(tmp_path / "admin-ca")
    Path(ca_dir).mkdir()
    security = _admin_security()
    prefix = make_cert_prefix(tmp_path)
    listed = _admin_leaf(ca_dir, security, serial=int(LIVE_SERIAL, 16))
    # The second leaf comes off the SAME CA pair: `_admin_leaf` initializes the CA, and initializing
    # twice in one directory is a refusal, not a fixture (precedent: the #751 suite's own pair cell).
    ca_cert, ca_key = _admin_ca_pair(ca_dir)
    silent = make_leaf(ca_cert, ca_key, cn="admin@example.com", serial=int(SERIAL, 16), plane=PLANE_MACHINE)
    revocation_record.append(door_dir, LIVE_SERIAL, not_after=FUTURE, plane="admin")

    refused = _admin_admit(ca_dir, security, prefix, listed)
    admitted = _admin_admit(ca_dir, security, prefix, silent)

    assert refused.status_code == 403, refused.text
    assert refused.json()["detail"] == "Admin certificate revoked", refused.json()
    assert admitted.status_code == 200, admitted.text
    assert admitted.json()["user"]["caller"] == "admin", admitted.json()


# ======================================================================================
# The executor door: the same state on the plane that talks to the fleet
# ======================================================================================


def _executor_call(tmp_path, cert, backend):
    app = _door._create_executor_app(backend=backend, tmp_path=tmp_path)
    return TestClient(app, raise_server_exceptions=False).post(
        "/api/v1/sessions/1/filter",
        json={"stdout": "", "stderr": ""},
        headers=_door._fwd(tmp_path, cert),
    )


def test_the_executor_door_answers_the_list_state_on_a_blocked_rewrite(tmp_path, door_dir):
    """The `500` this plane used to answer. It has ONE availability arm and no generic handler on the
    path, so a bare OS error was an unhandled exception: ops read "internal bug", and the executor's
    fault tri-state filed a disk problem with the wrong counter. Not a 403 either — `daemon.py:319
    /_PERMANENT_REGISTER_STATUSES` treats 403 as permanent, so a capacity fault wearing 403 reads to
    the daemon as a revocation that never happened."""
    executor_row, _cert_row, _crl_row = _door._rows()
    backend, _db = _door._make_executor_backend(executor_row=executor_row)
    cert = _door._exec_cert(tmp_path, serial=1)
    _seed_rewrite_work(door_dir)
    _dead_temp(door_dir).mkdir()

    resp = _executor_call(tmp_path, cert, backend)

    assert resp.status_code == 503, resp.text
    assert resp.json()["detail"] == REVOCATION_UNAVAILABLE_DETAIL, resp.json()


def test_the_executor_door_still_refuses_a_live_serial_and_admits_a_silent_record(tmp_path, door_dir):
    """Both halves, one cell apart from the 503 above and on the same face: a serial the record names
    is refused with the shipped executor detail, and a record with nothing to say grants
    ``caller=executor`` with `revoked` False. This is the pair proving the new arm did not become a
    blanket refusal on the plane that talks to the fleet."""
    executor_row, _cert_row, _crl_row = _door._rows()
    backend, _db = _door._make_executor_backend(executor_row=executor_row)
    listed = _door._exec_cert(tmp_path, serial=3)
    silent = _door._exec_cert(tmp_path, serial=4)
    revocation_record.append(door_dir, "0000000000000003", not_after=FUTURE, plane="executor")

    refused = _executor_call(tmp_path, listed, backend)
    admitted = _executor_call(tmp_path, silent, backend)

    assert refused.status_code == 403, refused.text
    assert refused.json()["detail"] == "Executor mTLS authentication required", refused.json()
    assert admitted.status_code == 200, admitted.text
    assert admitted.json()["user"] == {
        "caller": "executor",
        "executor_id": "venya-exec-1",
        "presented_serial": "0000000000000004",
        "revoked": False,
    }, admitted.json()


# ======================================================================================
# The record DIRECTORY, not only the record file
# ======================================================================================


def test_a_symlinked_record_directory_is_refused_never_followed(tmp_path, door_dir):
    """`O_NOFOLLOW` guards the last component of an `open`, so a link at the DIRECTORY sent every read
    and write through it and revocation truth lived wherever the link pointed. #755 already refuses a
    symlinked state path in the uninstaller; this is the same rule on the state #751 added.

    Three negatives, because a guard that fires too wide is its own outage: the link target is not
    written through, a plain directory answers normally, and an ANCESTOR link is not refused — the
    config owns the leaf it names, not the route to it."""
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    outside_record = outside / revocation_record.RECORD_FILE_NAME
    outside_record.write_text(_line(FUTURE, GHOST), encoding="utf-8")
    link = tmp_path / "linked-record"
    link.symlink_to(outside)

    with pytest.raises(RevocationReadUnavailable):
        revocation_record.revoked_serials(link)
    with pytest.raises(RevocationReadUnavailable):
        revocation_record.append(link, SERIAL, not_after=FUTURE)
    assert outside_record.read_text(encoding="utf-8") == _line(FUTURE, GHOST), "the link target was written through"

    revocation_record.append(door_dir, SERIAL, not_after=FUTURE)
    assert revocation_record.is_revoked(door_dir, SERIAL) is True
    ancestor = tmp_path / "linked-parent"
    ancestor.symlink_to(door_dir.parent)
    assert revocation_record.is_revoked(ancestor / door_dir.name, SERIAL) is True


# ======================================================================================
# The boot's claim about a disabled plane, made by a call the product actually runs
# ======================================================================================


def _record_config(record_dir, *, enabled: bool) -> ServerConfig:
    """A loaded ``ServerConfig`` naming one record directory — the shape the boot holds."""
    return ServerConfig(
        recovery_code_pepper="test-pepper",
        revocation_record={"enabled": enabled, "dir": str(record_dir)},
    )


def test_the_boot_journals_a_disabled_plane_that_left_a_record_behind(tmp_path, caplog):
    """`docs/revocation-table-operations-runbook.md` states that a core running with the record
    disabled while the file exists says so at boot rather than passing silently. Until the repair the
    function existed and nothing called it, so the document made a claim the shipped product did not.

    It reads the CONFIG, not the installed value: installing a disabled plane clears the installed
    directory by design (that is how "no record" reaches every caller through one value), so an
    installed-value lookup could never find the file it reports. Disabled + a file is a journal line
    and a True a cell asserts; enabled, no file, and a config that is not a loaded ServerConfig are all
    False — a mock answers every attribute name, and alarming about a plane that is on would be worse
    than saying nothing."""
    record_dir = tmp_path / "kept-record"
    record_dir.mkdir()
    (record_dir / revocation_record.RECORD_FILE_NAME).write_text(_line(FUTURE, SERIAL), encoding="utf-8")
    disabled = _record_config(record_dir, enabled=False)
    live = _record_config(record_dir, enabled=True)
    empty = tmp_path / "no-record"
    empty.mkdir()

    with caplog.at_level("WARNING", logger="venya.server"):
        assert revocation_record.warn_on_disabled_record(disabled) is True
        assert revocation_record.warn_on_disabled_record(live) is False
        assert revocation_record.warn_on_disabled_record(MagicMock()) is False
        assert revocation_record.warn_on_disabled_record(_record_config(empty, enabled=False)) is False

    lines = [r.getMessage() for r in caplog.records if "Durable revocation record" in r.getMessage()]
    assert len(lines) == 1, lines
    assert str(record_dir / revocation_record.RECORD_FILE_NAME) in lines[0]
    assert "BEGIN CERTIFICATE" not in lines[0]


def test_the_startup_wiring_journals_the_disabled_plane():
    """Position, asserted the way #751's ordering row above it asserts its own: the call sits in the
    one #751 startup block, after the install that makes a config exist and before the first reader.
    A text check rather than a lifespan run, for the same reason the shipped ordering row is one: the
    physical boot face is not this suite's to fake. Removing the call reddens this."""
    src = (REPO_ROOT / "packages" / "server" / "src" / "server" / "app.py").read_text(encoding="utf-8")
    assert "from .revocation_record import warn_on_disabled_record" in src
    assert src.count("warn_on_disabled_record(config)") == 1, "a second startup site is a second journal line"
    assert src.index("configure_revocation_record(") < src.index("warn_on_disabled_record(config)")
    assert src.index("warn_on_disabled_record(config)") < src.index("ingest_relay_credential(config, backend)")
