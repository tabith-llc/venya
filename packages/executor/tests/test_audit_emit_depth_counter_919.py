# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#919 E-B — the audit emit maintains spool depth as a counter, not a full-file recount.

The finding: every ``emit`` read the whole spool (``_count_lines``) while holding the
path-keyed process lock — 2-4 emits per command, at the shipped 10,000-line capacity a
stalled spool made every command slower AND held the lock every other ``AuditLogger``
instance on the path needs. The fix moves depth onto the path-keyed observability
record (#651's sharing shape: the shipped daemon holds two loggers over one file, so a
per-instance counter would halve the truth): an emit increments it, ``_rewrite_spool``
sets it to the rewritten line count, and a boot re-derives it from the file.

The paired negative is ``test_emit_does_not_recount_the_whole_spool``: RED without the
fix (the recount ran per emit), GREEN with it. The equivalence cells pin that the
counter never drifts from the file across append and drop-oldest, and that two
instances over one path share one depth — the shapes ``test_spool_band_drop_651``
already pins by value, now measured against the file itself.
"""

from pathlib import Path

import pytest

from executor.audit import AuditLogger

CAPACITY = 10
THRESHOLD = 0.5  # alert band starts at 5 lines, as in the #651 cells


def _config(spool_dir: Path):
    from executor.config import AuditForwarderConfig

    return AuditForwarderConfig(
        remote_url=None,
        ca_cert_path=None,
        spool_path=str(spool_dir / "spool.jsonl"),
        max_buffer_size=CAPACITY,
        alert_threshold=THRESHOLD,
        max_batch_lines=2,
    )


@pytest.fixture
def spool_dir(tmp_path: Path) -> Path:
    d = tmp_path / "spool"
    d.mkdir()
    return d


class TestTheFixIsTheFix:
    """The paired negative: what is RED without the counter and GREEN with it."""

    def test_emit_does_not_recount_the_whole_spool(self, spool_dir, monkeypatch) -> None:
        from executor import audit as audit_mod

        log = AuditLogger(_config(spool_dir), session_id="s1")
        calls: list[int] = []
        orig = audit_mod.AuditLogger._count_lines

        def counting(self):
            calls.append(1)
            return orig(self)

        monkeypatch.setattr(audit_mod.AuditLogger, "_count_lines", counting)
        for i in range(5):
            log.emit("credential_injected", n=i)
        assert calls == [], "emit read the whole spool per event — the recount IS the finding (#919 E-B)"


class TestTheCounterIsTheFile:
    """Equivalence: every move of the file moves the counter to the same number."""

    def test_depth_matches_the_file_across_emit_and_drop_oldest(self, spool_dir) -> None:
        log = AuditLogger(_config(spool_dir), session_id="s1")
        for i in range(13):  # CAPACITY is 10: three emits trip drop-oldest
            log.emit("credential_injected", n=i)
        lines = (spool_dir / "spool.jsonl").read_text(encoding="utf-8").splitlines()
        assert log.spool_depth() == len(lines) == CAPACITY

    def test_two_instances_over_one_path_share_one_depth(self, spool_dir) -> None:
        a = AuditLogger(_config(spool_dir), session_id="a")
        b = AuditLogger(_config(spool_dir), session_id="b")
        a.emit("credential_injected", n=1)
        assert a.spool_depth() == b.spool_depth() == 1

    def test_a_reboot_rederives_depth_from_the_file(self, spool_dir) -> None:
        # A counter lives in the process; a second logger over the same path re-derives
        # it from the file at boot, which is the correction path for any drift.
        first = AuditLogger(_config(spool_dir), session_id="a")
        first.emit("credential_injected", n=1)
        first.emit("credential_injected", n=2)
        second = AuditLogger(_config(spool_dir), session_id="b")
        assert second.spool_depth() == 2 == first.spool_depth()
