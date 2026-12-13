# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#919 E-A — egress registration runs concurrently, bounded, and fails loud.

THE FINDING, as re-derived at this base (``d2cdba46``): ``apply_network_policy``
ran one ``sbx policy allow network`` child PER allowlist entry, serially, each
bounded at 30 s — the strategy file's own measurement block records ~469 ms per
successful registration on the executor guest, and the sandbox is created per
command, so a 20-entry allowlist added ~9 s to every command's setup inside the
core's 300 s relay budget.

THE INVESTIGATION (step 1 of the leg; the answer travels with the report): the
vendor takes no batched rules. The finite instrument at this venue —
``command -v sbx`` rc 1, ``sbx --version`` and ``sbx policy allow network
--help`` rc 127 (the tool is a guest binary, absent here; the help probe is the
form that would have listed a batch spelling had one existed), the vendor's
usage docs (HTTP 200, zero hits for ``policy allow`` / ``allow network`` /
``--sandbox``), and this repo's own records (zero batch-form hits under
tickets/, features/, docs/) — is negative. The shipped argv
``sbx policy allow network <host> --sandbox <name>`` is the only form anyone
has recorded. So the fix parallelises the independent registrations within the
same per-rule bound (``EGRESS_REGISTRATION_CONCURRENCY`` children in flight).

WHAT THESE CELLS PIN:

1. the concurrency itself — more than one child in flight, never more than the
   named cap, measured by the children's own timestamps;
2. failure semantics unchanged — a failed entry fails the registration (no
   swallow) on the parallel path, the first failing host IN ALLOWLIST ORDER is
   the one the caller hears about, and a hung entry still hits its bound;
3. the end state — the applied rule SET equals what the serial loop applied;
4. the measured cost — a representative 20-entry allowlist, wall-clock of the
   shipped path against a stand-in sleeping the guest's measured per-call
   median (~0.45 s), beside a serial reference run of the same children.

WHAT IS NOT PINNABLE ON THIS VENUE, stated rather than smoothed over: ``sbx``
is a guest binary and no live sandbox exists here, so the per-call cost is the
stand-in's sleep at the guest's own measured median, not a live registration —
the same boundary ``test_sbx_policy_timeout_598.py`` names. The RATIO is the
finding; the absolute after-number inherits the stand-in.
"""

import os
import subprocess
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from executor.strategies.sbx_strategy import (
    EGRESS_REGISTRATION_CONCURRENCY,
    SBX_POLICY_TIMEOUT_ENV,
    SbxPolicyTimeoutError,
    SbxStrategy,
)


def _strategy() -> SbxStrategy:
    strategy = SbxStrategy(dns_resolver="192.0.2.53")
    strategy._sandbox_name = "venya-test123"
    return strategy


def _policy_hosts(*hosts: str) -> MagicMock:
    """An EgressFilter stand-in returning exactly these hosts."""
    egress = MagicMock()
    egress.get_allowed_hosts.return_value = list(hosts)
    return egress


def _standin_sbx(tmp_path: Path, delay: float, *, hang_host: str | None = None):
    """A stand-in ``sbx`` on PATH: records each invocation, optionally hangs one host.

    The argv shape the product sends is ``policy allow network <host> --sandbox
    <name>``, so the host is ``$4``. Each child appends one short ``S``/``E``
    line (an O_APPEND write of a few bytes, so concurrent children cannot tear
    a line) carrying its own nanosecond timestamp, then exits 0 like a healthy
    daemon. ``hang_host`` never returns — the bound's test subject.
    """
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    log = tmp_path / "calls.log"
    hang = f'[ "$4" = "{hang_host}" ] && exec sleep 30\n' if hang_host else ""
    script = bindir / "sbx"
    script.write_text(
        "#!/bin/sh\n"
        f"{hang}"
        f'echo "S $4 $(date +%s%N)" >> {log}\n'
        f"sleep {delay}\n"
        f'echo "E $4 $(date +%s%N)" >> {log}\n'
    )
    script.chmod(0o755)
    return bindir, log


def _peak_concurrency(log: Path) -> int:
    """The most children alive at once, from the stand-in's own S/E timestamps.

    On an exact timestamp tie the END sorts before the START, so the peak can
    never be inflated by ordering — only by children actually overlapping.
    """
    events = []
    for line in log.read_text().splitlines():
        kind, _host, ns = line.split()
        events.append((int(ns), 1 if kind == "S" else -1))
    events.sort()
    depth = peak = 0
    for _, delta in events:
        depth += delta
        peak = max(peak, depth)
    return peak


class TestRegistrationConcurrency:
    """The fix itself — concurrent, capped, and the end state intact."""

    def test_children_run_concurrently_within_the_named_cap(self, tmp_path, monkeypatch):
        hosts = [f"h{i}.example" for i in range(20)]
        bindir, log = _standin_sbx(tmp_path, 0.1)
        monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
        strategy = _strategy()
        with patch("executor.egress_filter.EgressFilter", return_value=_policy_hosts(*hosts)):
            strategy.apply_network_policy("venya-test123")
        # End state: every entry got exactly one registration child, and the
        # applied SET is the allowlist — what the serial loop would have applied.
        starts = sorted(line.split()[1] for line in log.read_text().splitlines() if line.startswith("S "))
        assert starts == sorted(hosts)
        peak = _peak_concurrency(log)
        assert peak > 1, "the registrations ran serially — the fix is not in effect"
        assert peak <= EGRESS_REGISTRATION_CONCURRENCY, f"{peak} children overlapped — above the cap"

    def test_applied_rule_set_equals_the_serial_end_state(self, tmp_path, monkeypatch):
        """The end-state requirement, measured both ways: the same stand-in
        children through a serial harness (the old shape) and through the
        shipped path apply the same SET of rules. Ordering carries no meaning
        in the vendor's rule store — rules are a union keyed by sandbox name —
        which is what makes the concurrent launch order safe to differ."""
        hosts = [f"h{i}.example" for i in range(12)]
        bindir, log = _standin_sbx(tmp_path, 0.01)
        monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
        for h in hosts:
            subprocess.run(
                ["sbx", "policy", "allow", "network", h, "--sandbox", "venya-test123"], check=False
            )
        serial_set = {line.split()[1] for line in log.read_text().splitlines() if line.startswith("S ")}
        log.write_text("")
        strategy = _strategy()
        with patch("executor.egress_filter.EgressFilter", return_value=_policy_hosts(*hosts)):
            strategy.apply_network_policy("venya-test123")
        parallel_set = {line.split()[1] for line in log.read_text().splitlines() if line.startswith("S ")}
        assert serial_set == parallel_set == set(hosts)


class TestMeasuredCost:
    """The after-number, from a real run — not a projection."""

    def test_twenty_entry_allowlist_beats_the_serial_reference(self, tmp_path, monkeypatch):
        """Before-reference: 9387 ms for 20 rules, ~469 ms each (the measurement
        block's capture, beside SBX_POLICY_TIMEOUT). After-reference: the shipped
        path against a stand-in sleeping that median, beside a serial reference
        run of the same children in this cell."""
        hosts = [f"h{i}.example" for i in range(20)]
        bindir, _log = _standin_sbx(tmp_path, 0.45)
        monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
        started = time.monotonic()
        for h in hosts:
            subprocess.run(
                ["sbx", "policy", "allow", "network", h, "--sandbox", "venya-test123"], check=False
            )
        serial = time.monotonic() - started
        strategy = _strategy()
        started = time.monotonic()
        with patch("executor.egress_filter.EgressFilter", return_value=_policy_hosts(*hosts)):
            strategy.apply_network_policy("venya-test123")
        parallel = time.monotonic() - started
        print(
            f"#919 E-A measurement: serial={serial:.2f}s parallel={parallel:.2f}s "
            f"hosts={len(hosts)} cap={EGRESS_REGISTRATION_CONCURRENCY}"
        )
        assert parallel < serial / 2, f"serial={serial:.2f}s parallel={parallel:.2f}s"


class TestFailureSemanticsUnchanged:
    """Paired negatives — the parallel path degrades nothing silently."""

    def test_a_failed_entry_fails_the_registration_no_swallow(self, tmp_path, monkeypatch):
        """The middle entry is refused, its siblings healthy: the call STILL
        raises, naming the failed host. The healthy siblings were attempted
        anyway — concurrency, not an early abort — and the failure is the end of
        the registration: no success is claimed."""
        hosts = ["a.example", "bad.example", "c.example"]
        bindir = tmp_path / "bin"
        bindir.mkdir()
        log = tmp_path / "calls.log"
        script = bindir / "sbx"
        script.write_text(
            "#!/bin/sh\n"
            f'echo "S $4" >> {log}\n'
            'if [ "$4" = "bad.example" ]; then echo "daemon said no" >&2; exit 1; fi\n'
            "exit 0\n"
        )
        script.chmod(0o755)
        monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
        strategy = _strategy()
        with patch("executor.egress_filter.EgressFilter", return_value=_policy_hosts(*hosts)):
            with pytest.raises(RuntimeError, match="Failed to register egress allow bad.example"):
                strategy.apply_network_policy("venya-test123")
        attempted = {line.split()[1] for line in log.read_text().splitlines()}
        assert attempted == set(hosts), "the healthy siblings were never attempted"

    def test_the_first_failing_host_in_allowlist_order_is_the_one_reported(self, tmp_path, monkeypatch):
        """Two refused entries: the caller hears about the first IN ALLOWLIST
        ORDER, so the reported stage is deterministic (``map`` consumes results
        in submission order) and does not depend on which child finishes first."""
        hosts = ["first.example", "second.example"]
        bindir = tmp_path / "bin"
        bindir.mkdir()
        script = bindir / "sbx"
        script.write_text('#!/bin/sh\necho "no" >&2\nexit 1\n')
        script.chmod(0o755)
        monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
        strategy = _strategy()
        with patch("executor.egress_filter.EgressFilter", return_value=_policy_hosts(*hosts)):
            with pytest.raises(RuntimeError, match="first.example") as ei:
                strategy.apply_network_policy("venya-test123")
        assert "second.example" not in str(ei.value)

    def test_a_hung_entry_still_hits_its_bound_on_the_parallel_path(self, tmp_path, monkeypatch):
        """One host's child never returns: the bound fires for IT, the call fails
        closed with the named class, and the wall time is ONE bound — the
        siblings run under theirs concurrently, not behind it."""
        hosts = ["a.example", "hang.example", "c.example"]
        bindir, _log = _standin_sbx(tmp_path, 0.05, hang_host="hang.example")
        monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
        monkeypatch.setenv(SBX_POLICY_TIMEOUT_ENV, "1")
        strategy = _strategy()
        started = time.monotonic()
        with patch("executor.egress_filter.EgressFilter", return_value=_policy_hosts(*hosts)):
            with pytest.raises(SbxPolicyTimeoutError) as ei:
                strategy.apply_network_policy("venya-test123")
        elapsed = time.monotonic() - started
        assert float(ei.value.timeout) == 1.0
        assert elapsed < 4, f"waited {elapsed:.1f}s for a 1 s bound — the bound did not fire cleanly"

    def test_an_empty_entry_launches_no_child_at_all(self):
        """Pre-validation (#919 E-A): the empty-entry refusal runs before ANY
        child is launched, so a bad file registers nothing at all. The serial
        loop this replaced could register the hosts before the empty one before
        refusing — the message said "refusing to apply policy" while having
        already applied some."""
        strategy = _strategy()
        with patch("subprocess.run") as mock_run:
            with patch(
                "executor.egress_filter.EgressFilter",
                return_value=_policy_hosts("a.example", "", "c.example"),
            ):
                with pytest.raises(RuntimeError, match="empty entry"):
                    strategy.apply_network_policy("venya-test123")
            mock_run.assert_not_called()
