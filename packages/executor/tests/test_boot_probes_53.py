# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#53 cell B5: the boot probes are the SELECTED strategy's, and nothing else.

The acceptance criterion this file exists for, verbatim from the dispatch:

    with ``strategy = microvm`` and sbx absent, the executor daemon's ``start()``
    completes without touching sbx at all — not "the probe is skipped", but no sbx
    invocation on the boot path.

Before this leg both boot probes and the #474 residue pass were sbx-specific and ran
unconditionally, so a microvm-mode daemon still invoked the vendor CLI at boot: it
refused on a missing or below-floor sbx, spent a throwaway sbx sandbox proving
isolation, and enumerated sandboxes it could never own. On an air-gapped machine with
no sbx the daemon refused to boot even in microvm mode — the vendor dependency this
runtime exists to remove, still sitting on the boot path.

The proof here is PHYSICAL, not a stub: sbx is absent on this box
(``command -v sbx`` rc 1, re-derived in the leg report), so a microvm-mode ``start()``
that reached an sbx call would fail on its own. Every ``subprocess.run`` argv the boot
path makes is recorded and asserted to carry no ``sbx``. The paired negative runs the
same instrument under ``strategy = "sbx"`` and asserts the vendor invocations DO
happen and the boot refuses on the absent CLI — a strategy-aware change that silently
disabled the sbx probes is the failure mode this file guards.

``start()`` cannot run to completion on this box for a reason that is not about sbx:
it registers with a server, and there is no server here. The cell therefore asserts
how far the boot path got and what stopped it, and the report names the same limit.
"""

from __future__ import annotations

import logging
import os
import subprocess
from pathlib import Path

import pytest

from executor.config import ExecutorConfig, MtlsConfig, ReaperConfig
from executor.daemon import ExecutorDaemon, _probe_runtime_isolation, _probe_runtime_version, _reap_orphan_runtimes
from executor.strategies import microvm_strategy as ms
from executor.strategies import sbx_strategy as sbx
from executor.strategies.sbx_strategy import SbxVersionError

QEMU_10_2_1 = "QEMU emulator version 10.2.1 (Debian 1:10.2.1+ds-1ubuntu3.4)"


def _runtime_stand_in(tmp_path: Path, name: str, line: str) -> Path:
    """A runtime stand-in on a bin dir the cell puts on PATH."""
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    script = bindir / name
    script.write_text("#!/bin/sh\nprintf '%s\\n' " + repr(line) + "\n")
    script.chmod(0o755)
    return bindir


@pytest.fixture
def boot_env(tmp_path, monkeypatch):
    """The environment a microvm boot needs on a box with no hypervisor.

    Three injections, each named: a runtime stand-in on PATH (this box has no
    ``qemu-system-x86_64``), a readable file as the KVM face (this process is not in
    the kvm group, so ``/dev/kvm`` cannot be opened here), and the workspace base
    inside the test's own directory. None of them stands in for the thing under test,
    which is whether the boot path invokes the vendor CLI.
    """
    bindir = _runtime_stand_in(tmp_path, ms.QEMU_BINARY, QEMU_10_2_1)
    monkeypatch.setenv("PATH", f"{bindir}:{os.environ['PATH']}")
    kvm = tmp_path / "kvm-face"
    kvm.write_bytes(b"")
    monkeypatch.setattr(ms, "KVM_DEVICE", str(kvm))
    workspaces = tmp_path / "workspaces"
    workspaces.mkdir()
    monkeypatch.setattr(sbx, "WORKSPACE_BASE", str(workspaces))
    allowlist = tmp_path / "allowlist.txt"
    allowlist.write_text("example.com\n")
    return tmp_path


def _config(tmp_path: Path, strategy: str) -> ExecutorConfig:
    return ExecutorConfig(
        server_url="https://127.0.0.1:9",  # a port nothing listens on: registration fails locally, fast
        executor_id="b5-boot-probe",
        strategy=strategy,
        sandbox_memory_mb=512,
        dns_resolver="192.0.2.53",
        relay_client_ids=["core-relay"],
        egress_allowlist_path=str(tmp_path / "allowlist.txt"),
        mtls=MtlsConfig(
            ca_cert=str(tmp_path / "ca.crt"),
            cert=str(tmp_path / "executor.crt"),
            key=str(tmp_path / "executor.key"),
        ),
        reaper=ReaperConfig(check_interval=0.1, secret_ttl_seconds=1),
    )


class _SbxSpy:
    """Records every argv the boot path runs, and passes it through untouched."""

    def __init__(self, monkeypatch):
        self.recorded: list[str] = []
        self._real = subprocess.run
        outer = self

        def spy(argv, *args, **kwargs):
            outer.recorded.append(argv[0] if isinstance(argv, (list, tuple)) else str(argv))
            return outer._real(argv, *args, **kwargs)

        monkeypatch.setattr(subprocess, "run", spy)

    def binaries(self) -> list[str]:
        return [Path(entry).name for entry in self.recorded]


def test_a_microvm_boot_path_invokes_no_sbx(boot_env, monkeypatch, caplog):
    """The acceptance criterion, physically.

    ``start()`` runs the whole boot path — the guards, the version probe, the workspace
    sweep, the residue pass, the isolation probe — and stops where this box stops it,
    at server registration. The instrument is every ``subprocess.run`` argv on the way:
    no ``sbx`` appears in it, and the failure that ends the run is the registration's,
    not the vendor CLI's.
    """
    spy = _SbxSpy(monkeypatch)
    daemon = ExecutorDaemon(_config(boot_env, "microvm"))
    with caplog.at_level(logging.INFO, logger="venya.executor.daemon"):
        with pytest.raises(BaseException) as excinfo:
            daemon.start()
    logged = caplog.text
    # The microvm probe ran and answered: the boot got past the version gate.
    assert "microvm runtime supported" in logged, f"the microvm version probe never ran: {logged[-800:]}"
    assert "qemu-system-x86_64" in spy.binaries(), f"the runtime probe never ran: {spy.binaries()}"
    # And it got through the WHOLE probe sequence, residue pass included: the
    # isolation line is logged after the sweep and the reap, so its presence is the
    # proof the boot reached the end of the boot path rather than stopping early.
    assert (
        "Sandbox runtime isolation verified" in logged
    ), f"the boot stopped before the isolation probe: {logged[-800:]}"
    assert "host-side facts asserted" in logged, "the isolation face never reached the log"
    # The acceptance criterion: no vendor binary anywhere on the boot path.
    assert "sbx" not in spy.binaries(), f"the microvm boot path invoked sbx: {spy.binaries()}"
    # And what stopped it is the server, not the runtime.
    assert not isinstance(excinfo.value, SbxVersionError)
    assert not isinstance(excinfo.value, ms.MicrovmVersionError)
    assert not isinstance(excinfo.value, ms.MicrovmRuntimeExposureError)
    assert not isinstance(excinfo.value, sbx.SbxRuntimeExposureError)
    print(f"\nboot path stopped at: {excinfo.value.__class__.__name__}: {str(excinfo.value)[:160]}")
    print(f"binaries the microvm boot path ran: {sorted(set(spy.binaries()))}")


def test_under_sbx_both_probes_still_fire_and_the_boot_refuses(boot_env, monkeypatch, caplog):
    """The paired negative the spec owes: the sbx probes are not disabled.

    Under ``strategy = "sbx"`` on a box with no sbx, the boot path DOES invoke the
    vendor CLI and DOES refuse — that is the guard working, and a strategy-aware
    change that made this cell silent would have removed the vendor's own boot gate
    along with the vendor dependency.
    """
    spy = _SbxSpy(monkeypatch)
    daemon = ExecutorDaemon(_config(boot_env, "sbx"))
    with caplog.at_level(logging.INFO, logger="venya.executor.daemon"):
        with pytest.raises(SbxVersionError):
            daemon.start()
    assert "sbx" in spy.binaries(), f"the sbx version probe never ran: {spy.binaries()}"
    assert "sbx CLI supported" not in caplog.text


def test_the_version_dispatch_fires_exactly_one_probe(monkeypatch):
    called: list[str] = []
    monkeypatch.setattr("executor.daemon.require_supported_sbx", lambda: called.append("sbx") or "sbx 0.56.0")
    monkeypatch.setattr(
        "executor.daemon.require_supported_qemu", lambda *a, **k: called.append("qemu") or "qemu 10.2.1"
    )
    assert _probe_runtime_version("sbx") == "sbx 0.56.0"
    assert called == ["sbx"]
    called.clear()
    assert _probe_runtime_version("microvm") == "qemu 10.2.1"
    assert called == ["qemu"]


def test_the_isolation_dispatch_fires_exactly_one_probe(monkeypatch):
    called: list[str] = []
    monkeypatch.setattr(
        "executor.daemon.require_runtime_isolated_sandbox", lambda **k: called.append("sbx") or "isolated"
    )
    monkeypatch.setattr(
        "executor.daemon.require_runtime_isolated_microvm", lambda **k: called.append("qemu") or "isolated"
    )
    assert _probe_runtime_isolation("sbx", memory_mb=512) == "isolated"
    assert called == ["sbx"]
    called.clear()
    assert _probe_runtime_isolation("microvm", memory_mb=512) == "isolated"
    assert called == ["qemu"]


def test_the_residue_pass_is_the_selected_runtime_s(monkeypatch):
    called: list[str] = []
    monkeypatch.setattr("executor.daemon.reap_orphan_sandboxes", lambda *a, **k: called.append("sbx") or 0)
    monkeypatch.setattr("executor.daemon.reap_orphan_microvms", lambda *a, **k: called.append("qemu") or 0)
    assert _reap_orphan_runtimes("sbx") == 0
    assert called == ["sbx"]
    called.clear()
    assert _reap_orphan_runtimes("microvm") == 0
    assert called == ["qemu"]


@pytest.mark.parametrize("phase", ["version", "isolation", "residue"])
def test_an_unknown_strategy_fires_no_probe_and_refuses_naming_the_set(phase, monkeypatch):
    """The fall-through negative: an unknown knob must not boot with no probe at all."""
    monkeypatch.setattr("executor.daemon.require_supported_sbx", lambda: "sbx")
    monkeypatch.setattr("executor.daemon.require_supported_qemu", lambda *a, **k: "qemu")
    monkeypatch.setattr("executor.daemon.require_runtime_isolated_sandbox", lambda **k: "isolated")
    monkeypatch.setattr("executor.daemon.require_runtime_isolated_microvm", lambda **k: "isolated")
    monkeypatch.setattr("executor.daemon.reap_orphan_sandboxes", lambda *a, **k: 0)
    monkeypatch.setattr("executor.daemon.reap_orphan_microvms", lambda *a, **k: 0)
    with pytest.raises(RuntimeError, match=r"sbx., .microvm"):
        if phase == "version":
            _probe_runtime_version("microrvm")
        elif phase == "isolation":
            _probe_runtime_isolation("microrvm", memory_mb=512)
        else:
            _reap_orphan_runtimes("microrvm")
