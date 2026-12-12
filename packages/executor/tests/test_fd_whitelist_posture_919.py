# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Tests for ticket module-review-findings-executor (#919), finding H-D — the
posture of the direct path's FD whitelist.

H-D asked whether ``verify_fd_whitelist`` at the end of ``_run_command_direct``
is a gate or an observation. It is an observation: the function is a set
difference with no refusal path, and the call site logs a WARNING and proceeds.
The office ruled the posture OBSERVE, and the reason that ruling rests on is a
fact about the interpreter rather than about this file, so it is measured here
instead of being asserted in a comment.

THE MECHANISM. ``subprocess.Popen`` defaults to ``close_fds=True``
(CPython 3.14 ``subprocess.py``, ``Popen.__init__`` signature) and the direct
path's spawn does not override it, so the child receives ``{0, 1, 2} |
pass_fds`` and nothing else. Both spawn routes agree: the ``posix_spawn`` fast
path appends ``POSIX_SPAWN_CLOSEFROM 3``, and this call site does not take that
path anyway (``start_new_session=True`` disqualifies it, as would a non-empty
``pass_fds``), leaving ``_fork_exec`` with ``fds_to_keep = set(pass_fds)``. A
parent descriptor outside that set therefore cannot reach the child however the
parent's own table is arranged — which is why refusing the spawn would be
refusing a condition the child cannot be in.

WHAT EACH CELL PROVES.

* ``..._does_not_reach_the_child`` — the measurement. The parent holds a real
  descriptor above the allow-set and the CHILD lists its own table: the
  descriptor is absent, ``{0, 1, 2}`` are present, and the command still ran.
  That last clause is H-D's own point pinned: the observation changed no
  outcome.
* ``..._control_the_same_descriptor_does_reach_the_child`` — the paired
  control. The SAME descriptor, routed through ``pass_fds`` (the designed
  channel, ``InjectionResult.extra_fds``), IS seen by the child. Without this
  cell the negative above could be an artifact of a blind instrument, and a
  negative that cannot fail is not evidence.
* ``..._the_observation_still_names_the_descriptor`` — the loudness pin. The
  WARNING is emitted and names the descriptor. Detection is the observation's
  whole value; a reader who later makes it silent finds the cell that says so.

``scan_open_fds`` is pinned in every cell, as every other unit of this path
already does (see the NOTE in ``test_direct_path_timeout_470.py``): the
close-on-exec sweep runs on the numbers the scan reports, and leaving it live
would rewrite ``FD_CLOEXEC`` on this pytest process's own descriptors. The pin
cannot affect any measurement here — the spawn happens before the sweep — so it
controls the parent's bookkeeping only, never the child's table.

The cells need a real ``/proc`` and a real child; they skip rather than pass
vacuously where either is absent, and the gate run names that it did not skip.
"""

import fcntl
import os
from unittest.mock import MagicMock, patch

import pytest

from executor.executor import Executor
from executor.strategies.base import InjectionResult
from executor.strategies.sbx_strategy import SbxStrategy

#: Same base ``test_fd_scan_cloexec_toctou_535.py`` uses, for the same reason:
#: a number no child program would reach for on its own, so its presence or
#: absence in the child's table is a verdict and not a coincidence.
HIGH_FD_BASE = 600

BIN_LS = "/usr/bin/ls"
FD_DIR = "/proc/self/fd"

requires_real_child = pytest.mark.skipif(
    not os.path.isdir(FD_DIR) or not os.path.exists(BIN_LS),
    reason="the cell reads a real child's own /proc/<pid>/fd listing and needs /usr/bin/ls",
)


def _executor(session_id: str) -> Executor:
    """Direct-path harness. The strategy is a stand-in because the DIRECT path
    never touches it and the real one validates the sbx CLI at construction
    (absent in this venue)."""
    ex = Executor(
        command_validator=MagicMock(),
        session_id=session_id,
        injection_strategy=MagicMock(spec=SbxStrategy),
    )
    ex.http_client = None
    ex._injection_result = None
    return ex


def _high_fd() -> int:
    """A real descriptor numbered above the harness allow-set ``{0, 1, 2}``."""
    raw = os.open(os.devnull, os.O_RDONLY)
    try:
        return fcntl.fcntl(raw, fcntl.F_DUPFD, HIGH_FD_BASE)
    finally:
        os.close(raw)


def _child_fds(result) -> set[int]:
    """The descriptor numbers the CHILD saw, parsed from the child's own listing.

    ``ls`` on a directory prints one name per line when its stdout is a pipe,
    but splitting on whitespace reads either layout, so the cell does not depend
    on the listing's column format.
    """
    out = result.stdout.decode() if isinstance(result.stdout, bytes) else result.stdout
    return {int(token) for token in out.split() if token.isdigit()}


def _run_with_pinned_scan(ex: Executor, scan: set[int]):
    """Spawn through the real direct path with the parent's FD scan pinned.

    The pin is the parent-side bookkeeping only: ``subprocess.Popen`` has
    already fixed the child's table by the time the sweep reads these numbers,
    so no cell here can be passing because of it.
    """
    with patch("executor.executor.scan_open_fds", return_value=scan):
        return ex._run_command_direct([BIN_LS, FD_DIR], [], None, None)


@requires_real_child
class TestTheChildsTableIsFixedByTheSpawn:
    def test_a_parent_descriptor_outside_the_allow_set_does_not_reach_the_child(self):
        """The measurement: the child is already restricted when the parent looks.

        The parent holds a real descriptor outside ``{0, 1, 2}`` for the whole
        spawn. The child lists its own table and does not see it, while its own
        ``{0, 1, 2}`` are there — so the absence is the spawn's doing and not an
        empty listing. The command also still succeeds: H-D's point, that the
        observation changes no outcome, held from the other side.
        """
        extra = _high_fd()
        try:
            ex = _executor("s-919-posture")
            result = _run_with_pinned_scan(ex, {0, 1, 2, extra})

            seen = _child_fds(result)
            assert extra not in seen, f"parent fd {extra} rode into the child: {sorted(seen)}"
            assert {0, 1, 2} <= seen, f"the child's own stdio is missing from its table: {sorted(seen)}"
            assert result.exit_code == 0, f"the observation changed the outcome: {result.exit_code}"
        finally:
            os.close(extra)

    def test_control_the_same_descriptor_does_reach_the_child_when_passed(self):
        """The paired control: the instrument above is not blind.

        The same high descriptor, handed to the spawn through ``pass_fds`` — the
        channel the executor actually uses for injected secrets
        (``InjectionResult.extra_fds``) — IS in the child's table. So the
        negative cell measures the restriction rather than failing to look, and
        the allow-set is exactly ``{0, 1, 2} | pass_fds`` as the mechanism says.
        """
        extra = _high_fd()
        try:
            ex = _executor("s-919-control")
            ex._injection_result = InjectionResult(extra_fds=[extra])
            result = _run_with_pinned_scan(ex, {0, 1, 2, extra})

            assert extra in _child_fds(result), f"the control could not see a passed fd {extra}"
        finally:
            os.close(extra)

    def test_the_observation_still_names_the_descriptor_it_found(self, caplog):
        """The loudness pin: detection is the observation's whole value.

        The WARNING is emitted and names the descriptor the parent holds outside
        the allow-set. Deleting the call, or making ``verify_fd_whitelist``
        return an empty set unconditionally, reddens this cell — which is the
        failure H-D names: quieting the line to hide that it is not a gate would
        destroy the only thing the observation does.
        """
        extra = _high_fd()
        try:
            ex = _executor("s-919-loud")
            with caplog.at_level("WARNING", logger="venya.executor"):
                _run_with_pinned_scan(ex, {0, 1, 2, extra})

            assert str(extra) in caplog.text, f"the observation did not name fd {extra}: {caplog.text!r}"
        finally:
            os.close(extra)
