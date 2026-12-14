# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#312 item 3a — the executor refuses to boot a sandbox that can reach a
container runtime.

The face this pins is the estate's, measured 2026-11-12 and reported in
`reports/312`: inside a sandbox this executor creates, `id -Gn` answers
`agent sudo docker` and `/var/run/docker.sock` is present, group-writable, and
owned `root docker`. `create_sandbox` passes no group, user, socket or capability
flag, so venya neither adds the exposure nor can remove it — what it can do is
stop asserting isolation it has not checked. These cells are that refusal: what
the probe asks, what a yes costs, what cleanup still runs, and that a boot that
refuses never reaches registration.

No cell here touches a real sandbox, a real guest, or an estate box: every sbx
call is a patched `subprocess.run` in this process, per `R-2911`.
"""

import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from executor.config import CertificateRotationConfig, ExecutorConfig, MtlsConfig
from executor.daemon import ExecutorDaemon
from executor.strategies import sbx_strategy as sbx


@pytest.fixture
def config(tmp_path: Path) -> ExecutorConfig:
    return ExecutorConfig(
        strategy="sbx",  # the boot probes are the SELECTED strategy's (cell B5); these cells are the sbx face
        server_url="https://example.com",
        executor_id="test-executor",
        dns_resolver="192.0.2.53",
        relay_client_ids=["core-relay"],
        mtls=MtlsConfig(
            ca_cert=str(tmp_path / "ca.crt"),
            cert=str(tmp_path / "executor.crt"),
            key=str(tmp_path / "executor.key"),
        ),
        cert_rotation=CertificateRotationConfig(rotate_before_days=3),
    )


def _daemon(config) -> ExecutorDaemon:
    d = ExecutorDaemon(config)
    d.cert_manager = MagicMock()
    d.reaper = MagicMock()
    return d


EXPOSED_STDOUT = "agent sudo docker\nVENYA_RT W /var/run/docker.sock\n"
SOCKET_PRESENT_NOT_WRITABLE = "agent\nVENYA_RT P /var/run/docker.sock\n"
CLEAN_STDOUT = "agent\n"
CREATED = "docker: created"


def fake_sbx(
    calls: list,
    *,
    probe_stdout: str | None = CLEAN_STDOUT,
    create_rc: int = 0,
    create_stderr: str = "",
    exec_exc: Exception | None = None,
) -> callable:
    """A stand-in `subprocess.run` for the three sbx verbs the probe uses."""

    def run(cmd, **kwargs):
        calls.append(list(cmd))
        res = MagicMock()
        res.returncode = 0
        res.stdout = ""
        res.stderr = ""
        verb = cmd[1] if len(cmd) > 1 else ""
        if verb == "create":
            res.returncode = create_rc
            res.stderr = create_stderr
        elif verb == "exec":
            if exec_exc is not None:
                raise exec_exc
            if probe_stdout is None:
                raise AssertionError("exec ran although create failed")
            res.stdout = probe_stdout
        return res

    return run


class TestProbeCommand:
    """What the guard asks the sandbox. The question is legible on purpose."""

    def test_probe_asks_about_every_runtime_socket_path(self):
        joined = " ".join(sbx.rt_probe_argv())
        for path in sbx.RUNTIME_SOCKET_PATHS:
            assert path in joined, f"{path} is not asked about"
        assert "id -Gn" in joined  # the group face, for the wording of a refusal
        assert sbx._RT_TAG in joined

    def test_probe_is_read_only_by_construction(self):
        """`sh -c` over `id` and four file tests — no write, no network, and
        nothing that could consume an enrollment or alter sandbox state."""
        argv = sbx.rt_probe_argv()
        assert argv[0] == "sh" and argv[1] == "-c"
        body = argv[2]
        for forbidden in ("rm ", "mkdir", "curl", "wget", "echo >", "docker "):
            assert forbidden not in body, f"probe body contains {forbidden!r}"
        assert body.count("id -Gn") == 1

    def test_emitted_command_distinguishes_writable_from_present_for_real(self, tmp_path):
        """THE cell the others depend on: it runs the command the guard actually
        emits, against a real filesystem, with the four absolute paths swapped
        for fixtures. Every other cell here feeds canned stdout to the parser, so
        none of them can notice the EMITTED question asking about something else.
        Measured: without this cell, mutating the `-w` test to a never-true left
        all 19 others green (refs #312 item 3a).
        """
        writable = tmp_path / "runtime.sock"
        writable.write_text("")
        writable.chmod(0o660)
        present_only = tmp_path / "read-only.bin"
        present_only.write_text("")
        present_only.chmod(0o444)
        absent = tmp_path / "absent.sock"
        also_absent = tmp_path / "also-absent.sock"

        body = sbx.rt_probe_argv()[2]
        mapping = dict(zip(sbx.RUNTIME_SOCKET_PATHS, [str(writable), str(present_only), str(absent), str(also_absent)]))
        for path in mapping:
            assert path in body, f"{path} is not in the emitted command"
        # Longest first: /run/containerd/containerd.sock is a substring of
        # /var/run/containerd/containerd.sock, so a naive pass corrupts the pair.
        for path, repl in sorted(mapping.items(), key=lambda kv: -len(kv[0])):
            body = body.replace(path, repl)
        for path in mapping:
            assert path not in body, f"{path} survived the swap, so a check ran against the host"

        run = subprocess.run(["sh", "-c", body], capture_output=True, text=True, check=True)
        parsed = sbx.parse_runtime_probe(run.stdout)
        assert parsed.writable == [str(writable)], run.stdout
        assert parsed.present == [str(present_only)], run.stdout
        assert parsed.groups == run.stdout.splitlines()[0].split()

    def test_probe_timeout_default_and_env_override(self, monkeypatch):
        monkeypatch.delenv("VENYA_SBX_RT_PROBE_TIMEOUT", raising=False)
        assert sbx.rt_probe_timeout() == sbx.SBX_RT_PROBE_TIMEOUT
        monkeypatch.setenv("VENYA_SBX_RT_PROBE_TIMEOUT", "5")
        assert sbx.rt_probe_timeout() == 5.0
        # A typo or a zero must never read as "skip the check".
        for bad in ("0", "-3", "banana", ""):
            monkeypatch.setenv("VENYA_SBX_RT_PROBE_TIMEOUT", bad)
            assert sbx.rt_probe_timeout() == sbx.SBX_RT_PROBE_TIMEOUT


class TestProbeParsing:
    def test_writable_socket_is_exposure(self):
        parsed = sbx.parse_runtime_probe(EXPOSED_STDOUT)
        assert parsed.exposed is True
        assert parsed.writable == ["/var/run/docker.sock"]
        assert parsed.groups == ["agent", "sudo", "docker"]

    def test_socket_present_but_not_writable_is_not_exposure(self):
        parsed = sbx.parse_runtime_probe(SOCKET_PRESENT_NOT_WRITABLE)
        assert parsed.exposed is False
        assert parsed.present == ["/var/run/docker.sock"]
        assert parsed.writable == []

    def test_clean_sandbox_parses_clean(self):
        parsed = sbx.parse_runtime_probe(CLEAN_STDOUT)
        assert parsed.exposed is False
        assert parsed.writable == [] and parsed.present == []
        assert parsed.groups == ["agent"]

    def test_numeric_gid_line_is_parseable_and_still_not_the_test(self):
        """An image with no /etc/group names prints numbers. GIDs are
        site-specific (this estate's docker group is 1001, most images carry
        999), so the criterion stays `-w` inside the sandbox, never a number."""
        parsed = sbx.parse_runtime_probe("1000 27 1001\n")
        assert parsed.exposed is False
        assert parsed.groups == ["1000", "27", "1001"]

    def test_silence_is_not_proof_of_isolation(self):
        with pytest.raises(sbx.SbxRuntimeExposureError):
            sbx.parse_runtime_probe("")

    def test_unexpected_output_is_a_refusal_not_a_pass(self):
        with pytest.raises(sbx.SbxRuntimeExposureError):
            sbx.parse_runtime_probe("agent\nsomething else entirely $$\nVENYA_RT W /x\n")


class TestRequireRuntimeIsolatedSandbox:
    def test_refusal_message_is_truthful_and_names_the_log_to_read(self, tmp_path, monkeypatch):
        """#315 (R-2928 cl.3): the message states the observed writability and points at the
        log, and orders no knob that the measured vendor build does not have.

        The old tail told an operator to change the vendor sandbox configuration and drop
        the docker/sudo groups. On the measured vendor version those actions do not exist,
        and on the measured estate host there is no such account to change, so the sentence
        was false instruction. What replaced it is the observation plus the log to read
        (O1095 face 4: maximum truth, and when the cause cannot be named, name the log).
        """
        monkeypatch.setattr(sbx, "WORKSPACE_BASE", str(tmp_path / "wsbase"))
        calls: list = []
        with patch.object(sbx.subprocess, "run", fake_sbx(calls, probe_stdout=EXPOSED_STDOUT)):
            with pytest.raises(sbx.SbxRuntimeExposureError) as exc:
                sbx.require_runtime_isolated_sandbox(memory_mb=512)
        msg = str(exc.value)
        assert "/var/run/docker.sock" in msg
        assert "refs #312" in msg
        # Honest claim boundary: a reachable runtime is the finding; a proven
        # host escape is not, and the guard must not assert one.
        assert "escape" not in msg.lower()
        assert "another container" in msg
        # (1) the observed fact, stated as fact, with the groups kept as wording.
        assert "writable" in msg and "sandbox user" in msg
        assert "wording, not the test" in msg
        # (2) the false instruction is gone, in both of its old phrasings.
        for forbidden in (
            "docker-sbx",
            "vendor sandbox configuration",
            "do not mount",
            "drop the docker",
            "supplementary groups",
        ):
            assert forbidden not in msg, f"the refusal still orders {forbidden!r}"
        # (3) when the cause cannot be named, the message names the log to read.
        assert "journalctl -u venya-executor" in msg
        assert "venya does not name the cause" in msg
        # (4) INTERIM only: no drift-aware change statement, because the recorded face
        # R-2928 cl.4 needs does not exist. A wording that claims a change is a defect here.
        for forbidden in ("changed from", "previously reported", "the shape was"):
            assert forbidden not in msg, f"drift-aware wording before the control exists: {forbidden!r}"

    def test_probe_sandbox_is_removed_after_a_refusal(self, tmp_path, monkeypatch):
        """A refusal must not leave a live sandbox holding the probe's workspace."""
        monkeypatch.setattr(sbx, "WORKSPACE_BASE", str(tmp_path / "wsbase"))
        calls: list = []
        with patch.object(sbx.subprocess, "run", fake_sbx(calls, probe_stdout=EXPOSED_STDOUT)):
            with pytest.raises(sbx.SbxRuntimeExposureError):
                sbx.require_runtime_isolated_sandbox(memory_mb=512)
        removed = [c for c in calls if c[:2] == ["sbx", "rm"]]
        assert removed, f"no sbx rm among {calls}"
        assert removed[0][:3] == ["sbx", "rm", "--force"]
        assert removed[0][3].startswith("venya-rt-probe-")
        assert list((tmp_path / "wsbase").iterdir()) == []  # workspace collected too

    def test_passes_when_the_socket_is_not_writable(self, tmp_path, monkeypatch):
        monkeypatch.setattr(sbx, "WORKSPACE_BASE", str(tmp_path / "wsbase"))
        calls: list = []
        with patch.object(sbx.subprocess, "run", fake_sbx(calls, probe_stdout=SOCKET_PRESENT_NOT_WRITABLE)):
            face = sbx.require_runtime_isolated_sandbox(memory_mb=512)
        assert "not writable" in face
        assert [c[1] for c in calls] == ["create", "exec", "rm"]

    def test_paired_negative_the_refusal_still_raises_on_the_same_inputs(self, tmp_path, monkeypatch):
        """#315 PAIRED NEGATIVE: only the message changed, the behaviour did not.

        R-2928 cl.2 bars softening, gating, or defaulting the guard off, so this cell pins
        the three things a text edit could silently break: the predicate still answers the
        same way on the same probe stdout, the raise is still the same exception type, and
        the group names are still NOT the criterion — a numeric-gids-only face with a
        writable socket refuses exactly as the named-group face does.
        """
        # 1. predicate unchanged, at the parse face.
        parsed = sbx.parse_runtime_probe(EXPOSED_STDOUT)
        assert parsed.exposed is True and parsed.writable == ["/var/run/docker.sock"]
        assert sbx.parse_runtime_probe(SOCKET_PRESENT_NOT_WRITABLE).exposed is False
        # 2. same inputs -> same exception, unchanged type, from the real callee.
        monkeypatch.setattr(sbx, "WORKSPACE_BASE", str(tmp_path / "wsbase"))
        calls: list = []
        with patch.object(sbx.subprocess, "run", fake_sbx(calls, probe_stdout=EXPOSED_STDOUT)):
            with pytest.raises(sbx.SbxRuntimeExposureError):
                sbx.require_runtime_isolated_sandbox(memory_mb=512)
        assert [c[1] for c in calls] == ["create", "exec", "rm"]
        # 3. groups are wording: strip the names and the refusal is identical in kind.
        numeric_only = "1000 27 1001\nVENYA_RT W /var/run/docker.sock\n"
        assert sbx.parse_runtime_probe(numeric_only).exposed is True
        calls2: list = []
        with patch.object(sbx.subprocess, "run", fake_sbx(calls2, probe_stdout=numeric_only)):
            with pytest.raises(sbx.SbxRuntimeExposureError):
                sbx.require_runtime_isolated_sandbox(memory_mb=512)

    def test_boot_face_paired_negative_a_not_writable_socket_still_boots_with_its_warning(
        self, config, tmp_path, monkeypatch, caplog
    ):
        """#315 PAIRED NEGATIVE at the boot face: present-but-not-writable still STARTS.

        The message edit must not have moved the boot decision. This drives the real
        callee (no stubbed guard) with the `P` answer, and pins both halves: boot walks on
        to registration, and the warning path that says so is still emitted.
        """
        monkeypatch.setattr(sbx, "WORKSPACE_BASE", str(tmp_path / "wsbase"))
        d = _daemon(config)
        calls: list = []
        sentinel = RuntimeError("past-the-guard")
        d.cert_manager.register.side_effect = sentinel
        with (
            patch("executor.daemon.require_supported_sbx", return_value="0.46.0"),
            patch.object(sbx.subprocess, "run", fake_sbx(calls, probe_stdout=SOCKET_PRESENT_NOT_WRITABLE)),
            patch("executor.daemon.reap_orphan_sandboxes", return_value=0),
            patch("executor.daemon.sweep_workspace_base", return_value=0),
            caplog.at_level("WARNING", logger="venya.executor.strategies.sbx"),
        ):
            with pytest.raises(RuntimeError) as exc:
                d.start()
        assert exc.value is sentinel, "a non-writable socket cost the executor its boot"
        assert [c[1] for c in calls] == ["create", "exec", "rm"]
        warned = [r.getMessage() for r in caplog.records if "NOT writable" in r.getMessage()]
        assert warned, f"the warning path went silent: {[r.getMessage() for r in caplog.records]}"
        assert "/var/run/docker.sock" in warned[0]

    def test_failed_create_refuses_without_execing(self, tmp_path, monkeypatch):
        """An unanswerable question is not an answer: no create, no exec, no rm
        of a sandbox that never existed."""
        monkeypatch.setattr(sbx, "WORKSPACE_BASE", str(tmp_path / "wsbase"))
        calls: list = []
        with patch.object(
            sbx.subprocess,
            "run",
            fake_sbx(calls, create_rc=125, create_stderr="no such image: shell"),
        ):
            with pytest.raises(sbx.SbxRuntimeExposureError) as exc:
                sbx.require_runtime_isolated_sandbox(memory_mb=512)
        assert "rc=125" in str(exc.value)
        assert [c[1] for c in calls] == ["create"]
        assert list((tmp_path / "wsbase").iterdir()) == []

    def test_create_timeout_refuses_and_names_the_knob(self, tmp_path, monkeypatch):
        monkeypatch.setattr(sbx, "WORKSPACE_BASE", str(tmp_path / "wsbase"))
        calls: list = []

        def run(cmd, **kwargs):
            calls.append(list(cmd))
            raise subprocess.TimeoutExpired(cmd, 60)

        with patch.object(sbx.subprocess, "run", run):
            with pytest.raises(sbx.SbxRuntimeExposureError) as exc:
                sbx.require_runtime_isolated_sandbox(memory_mb=512)
        assert "VENYA_SBX_RT_PROBE_TIMEOUT" in str(exc.value)

    def test_missing_sbx_cli_refuses_rather_than_passes(self, tmp_path, monkeypatch):
        monkeypatch.setattr(sbx, "WORKSPACE_BASE", str(tmp_path / "wsbase"))
        calls: list = []

        def run(cmd, **kwargs):
            calls.append(list(cmd))
            raise OSError("no sbx")

        with patch.object(sbx.subprocess, "run", run):
            with pytest.raises(sbx.SbxRuntimeExposureError) as exc:
                sbx.require_runtime_isolated_sandbox(memory_mb=512)
        assert "docker-sbx" in str(exc.value)
        assert [c[1] for c in calls] == ["create"]  # one attempt, and no exec after it

    def test_exec_timeout_refuses_after_creating(self, tmp_path, monkeypatch):
        monkeypatch.setattr(sbx, "WORKSPACE_BASE", str(tmp_path / "wsbase"))
        calls: list = []
        with patch.object(
            sbx.subprocess,
            "run",
            fake_sbx(calls, exec_exc=subprocess.TimeoutExpired(["sbx", "exec"], 60)),
        ):
            with pytest.raises(sbx.SbxRuntimeExposureError):
                sbx.require_runtime_isolated_sandbox(memory_mb=512)
        assert [c[1] for c in calls] == ["create", "exec", "rm"]


class TestBootRefusalBeforeRegistration:
    """The guard is a BOOT guard: same position as the empty-allowlist and
    missing-resolver refusals, so a doomed executor never consumes the one-shot
    enrollment token (R-2910's own reasoning for the shape)."""

    def test_exposure_exits_one_before_registration(self, config):
        d = _daemon(config)
        with patch("executor.daemon.require_supported_sbx", return_value="0.46.0"):
            with patch(
                "executor.daemon.require_runtime_isolated_sandbox",
                side_effect=sbx.SbxRuntimeExposureError("the sandbox can reach a runtime"),
            ):
                with pytest.raises(SystemExit) as exc:
                    d.start()
        assert exc.value.code == 1
        d.cert_manager.register.assert_not_called()  # one-shot token not consumed
        assert d.state.running is False

    def test_clean_probe_passes_the_guard(self, config):
        """Paired negative: the refusal fires on the exposed answer and ONLY on
        it — a clean probe walks on to registration."""
        d = _daemon(config)
        sentinel = RuntimeError("past-the-guard")
        d.cert_manager.register.side_effect = sentinel
        with patch("executor.daemon.require_supported_sbx", return_value="0.46.0"):
            with patch(
                "executor.daemon.require_runtime_isolated_sandbox",
                return_value="no writable runtime socket in the sandbox view",
            ) as guard:
                with pytest.raises(RuntimeError) as exc:
                    d.start()
        assert exc.value is sentinel  # reached registration ⇒ guard passed
        assert guard.call_args.kwargs["memory_mb"] == config.sandbox_memory_mb

    def test_guard_runs_after_the_orphan_reap(self, config):
        """Ordering is load-bearing: the boot reap collects every `venya-*`
        sandbox as residue, so a probe sandbox created BEFORE that pass would be
        removed out from under the probe. Assert the observed call order."""
        d = _daemon(config)
        order: list = []
        sentinel = RuntimeError("past-the-guard")
        d.cert_manager.register.side_effect = sentinel
        with (
            patch("executor.daemon.require_supported_sbx", return_value="0.46.0"),
            patch(
                "executor.daemon.require_runtime_isolated_sandbox",
                side_effect=lambda **kw: order.append("probe") or "clean",
            ),
            patch("executor.daemon.reap_orphan_sandboxes", side_effect=lambda **kw: order.append("reap") or 0),
            patch("executor.daemon.sweep_workspace_base", side_effect=lambda **kw: order.append("sweep") or 0),
        ):
            with pytest.raises(RuntimeError):
                d.start()
        assert order == ["sweep", "reap", "probe"], order


class TestNulledCapRefusesByName:
    """A nulled `sandbox_memory_mb` must cost the operator a NAMED refusal, not a traceback.

    `ExecutorConfig.sandbox_memory_mb` is `int | None` on purpose (#578: the null
    keeps the create-time refusal reachable, and `config.py` early-returns rather
    than coercing it), and `daemon.start()` hands that field straight to this
    probe. Before this class the probe declared `memory_mb: int` and formatted it
    with `int(memory_mb)`, so the null reached a callee that could not hold it and
    boot died with a bare `TypeError` inside the guard block — before registration,
    which is the right place, but with the wrong face: root §13 asks a customer
    machine to refuse by name. Every cell here drives the REAL callee with patched
    `subprocess.run`, so nothing touches a sandbox, a guest or an estate box (R-2911).
    """

    def test_a_nulled_cap_refuses_by_name_never_by_typeerror(self, tmp_path, monkeypatch):
        monkeypatch.setattr(sbx, "WORKSPACE_BASE", str(tmp_path / "wsbase"))
        calls: list = []
        with patch.object(sbx.subprocess, "run", fake_sbx(calls)):
            with pytest.raises(sbx.SbxRuntimeExposureError) as exc:
                sbx.require_runtime_isolated_sandbox(memory_mb=None)
        msg = str(exc.value)
        assert "sandbox_memory_mb is not configured" in msg  # the field, by name
        assert "VENYA_EXECUTOR_SANDBOX_MEMORY_MB" in msg  # the knob to set it, by name
        assert "refs #312" in msg and "#578" in msg  # why the null is kept, and what refuses
        assert "TypeError" not in msg
        # The refusal comes BEFORE the sandbox: no create, no exec, no rm, no directory.
        assert calls == [], f"the probe reached sbx with a null cap: {calls}"
        assert not (tmp_path / "wsbase").exists(), "a workspace base was made for a probe that never ran"

    def test_an_int_cap_still_reaches_the_probe_argv(self, tmp_path, monkeypatch):
        """PAIRED NEGATIVE: the new refusal fires on the null and ONLY on the null.

        A guard that raised for every value would pass the cell above just as
        well, so this one drives the same callee with a real cap and pins the
        `--memory` face the vendor actually receives.
        """
        monkeypatch.setattr(sbx, "WORKSPACE_BASE", str(tmp_path / "wsbase"))
        calls: list = []
        with patch.object(sbx.subprocess, "run", fake_sbx(calls, probe_stdout=CLEAN_STDOUT)):
            face = sbx.require_runtime_isolated_sandbox(memory_mb=512)
        assert "no writable" in face or "not writable" in face, face
        create = calls[0]
        assert create[:2] == ["sbx", "create"]
        assert create[create.index("--memory") + 1] == "512m", create

    def test_boot_refuses_before_registration_on_a_nulled_cap(self, config, tmp_path, monkeypatch):
        """THE customer face: `venya executor start` with the knob nulled exits 1 on a name.

        Not a stubbed guard — the real callee runs, so this is the cell that was
        a `TypeError` traceback before the fix. Registration must stay untouched
        (the enrollment token is one-shot, R-2910) and the exit must be the
        shipped named refusal, not a Python crash.
        """
        config.sandbox_memory_mb = None
        monkeypatch.setattr(sbx, "WORKSPACE_BASE", str(tmp_path / "wsbase"))
        d = _daemon(config)
        calls: list = []
        with (
            patch("executor.daemon.require_supported_sbx", return_value="0.46.0"),
            patch.object(sbx.subprocess, "run", fake_sbx(calls)),
            patch("executor.daemon.reap_orphan_sandboxes", return_value=0),
            patch("executor.daemon.sweep_workspace_base", return_value=0),
        ):
            with pytest.raises(SystemExit) as exc:
                d.start()
        assert exc.value.code == 1, "a nulled cap did not take the shipped refusal exit"
        d.cert_manager.register.assert_not_called()
        assert calls == [], f"boot reached sbx create with a null cap: {calls}"

    def test_boot_walks_past_the_guard_with_the_shipped_default(self, config, tmp_path, monkeypatch):
        """PAIRED NEGATIVE at the boot face: the shipped 1024 MiB default still boots.

        This is what stops the fix from being read as 'null and default both
        refuse'. `SANDBOX_MEMORY_DEFAULT_MB` is the config default, so an operator
        who never touches the knob must never meet the new message.
        """
        from executor.config import SANDBOX_MEMORY_DEFAULT_MB

        assert config.sandbox_memory_mb == SANDBOX_MEMORY_DEFAULT_MB  # the field, unmodified
        monkeypatch.setattr(sbx, "WORKSPACE_BASE", str(tmp_path / "wsbase"))
        d = _daemon(config)
        calls: list = []
        sentinel = RuntimeError("past-the-guard")
        d.cert_manager.register.side_effect = sentinel
        with (
            patch("executor.daemon.require_supported_sbx", return_value="0.46.0"),
            patch.object(sbx.subprocess, "run", fake_sbx(calls, probe_stdout=CLEAN_STDOUT)),
            patch("executor.daemon.reap_orphan_sandboxes", return_value=0),
            patch("executor.daemon.sweep_workspace_base", return_value=0),
        ):
            with pytest.raises(RuntimeError) as exc:
                d.start()
        assert exc.value is sentinel, "boot stopped at a guard that had nothing to refuse"
        create = calls[0]
        assert create[create.index("--memory") + 1] == f"{SANDBOX_MEMORY_DEFAULT_MB}m", create
