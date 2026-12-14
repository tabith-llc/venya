"""Leg 5367 — the config → daemon → factory bundle-path seam (#53).

The strategy side of the bundle already had its pair (the refusal by name and
the all-present positive control in test_microvm_strategy_53.py); what was
missing was the surface ABOVE the strategy: ExecutorConfig carried no
bundle-path field, and the one live call site (ExecutorDaemon.create_executor)
never passed the paths the microVM runtime's validate() refuses when absent.
These cells are the seam's unit face — no hypervisor exists on this repo's
host shape (`command -v qemu-system-x86_64` rc 1), and nothing here needs one:

- the config surface reads the new keys from the env/toml face;
- the factory accepts the paths on the microVM face and the sbx face is
  unaffected — including the paired negative that proves WHY the daemon's
  passing must be conditional (SbxStrategy takes neither path, and the
  factory's contract makes an unaccepted option a TypeError, never a silent
  drop);
- the daemon's call face carries the paths to the microVM runtime and stays
  byte-identical on the sbx face — the exact kwarg set the pre-seam call used.
"""

from unittest.mock import MagicMock

import pytest

from executor.config import ExecutorConfig, MtlsConfig
from executor.daemon import ExecutorDaemon
from executor.strategies.factory import create_strategy
from executor.strategies.microvm_strategy import MicrovmStrategy
from executor.strategies.sbx_strategy import SbxStrategy

_KERNEL = "/tmp/venya-5367/guest-kernel"
_INITRAMFS = "/tmp/venya-5367/initramfs.cpio.gz"

# The kwarg set the pre-seam call site used — the sbx face's byte-parity face.
_STANDING_KWARGS = {"secret_base_fd", "dns_resolver", "egress_allowlist_path", "sandbox_memory_mb"}


class _StandIn:
    """Answers what Executor.__post_init__ asks of a strategy, and nothing
    else: the cells observe the CALL FACE, not a runtime."""

    def validate(self) -> None:
        return None

    def name(self) -> str:
        return "stand-in"


class _CapturingFactory:
    """Stands in for the factory at the daemon call site and records the
    method and kwargs the daemon actually passed."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []

    def __call__(self, method: str, **kwargs: object) -> _StandIn:
        self.calls.append((method, kwargs))
        return _StandIn()


def _daemon(**overrides: object) -> ExecutorDaemon:
    config = ExecutorConfig(
        server_url="https://example.com",
        executor_id="test-executor-5367",
        mtls=MtlsConfig(ca_cert="/tmp/ca.crt", cert="/tmp/executor.crt", key="/tmp/executor.key"),
        **overrides,
    )
    daemon = ExecutorDaemon(config)
    daemon.client = MagicMock()
    return daemon


class TestConfigSurface:
    def test_the_defaults_are_unset(self):
        config = ExecutorConfig()
        assert config.kernel_path is None
        assert config.initramfs_path is None

    def test_the_env_face_carries_both_keys(self):
        import os

        os.environ["VENYA_EXECUTOR_KERNEL_PATH"] = _KERNEL
        os.environ["VENYA_EXECUTOR_INITRAMFS_PATH"] = _INITRAMFS
        try:
            config = ExecutorConfig()
            assert config.kernel_path == _KERNEL
            assert config.initramfs_path == _INITRAMFS
        finally:
            del os.environ["VENYA_EXECUTOR_KERNEL_PATH"]
            del os.environ["VENYA_EXECUTOR_INITRAMFS_PATH"]

    def test_the_toml_keys_carry_both(self):
        config = ExecutorConfig.model_validate({"kernel_path": _KERNEL, "initramfs_path": _INITRAMFS})
        assert config.kernel_path == _KERNEL
        assert config.initramfs_path == _INITRAMFS


class TestFactoryShape:
    def test_microvm_accepts_the_bundle_paths(self):
        strategy = create_strategy("microvm", kernel_path=_KERNEL, initramfs_path=_INITRAMFS)
        assert isinstance(strategy, MicrovmStrategy)
        assert strategy.kernel_path == _KERNEL
        assert strategy.initramfs_path == _INITRAMFS

    def test_sbx_is_unaffected_when_the_options_are_absent(self):
        strategy = create_strategy("sbx")
        assert isinstance(strategy, SbxStrategy)
        assert strategy.name() == "sbx"

    def test_sbx_refuses_the_options_it_does_not_take(self):
        # Paired negative, and the reason the daemon's passing is conditional:
        # the factory's contract is a TypeError from the constructor, never a
        # silent drop — so an unconditional pass would break the sbx face.
        with pytest.raises(TypeError):
            create_strategy("sbx", kernel_path=_KERNEL)


class TestDaemonPassShape:
    def test_the_microvm_face_carries_the_paths(self, monkeypatch):
        capture = _CapturingFactory()
        monkeypatch.setattr("executor.daemon.create_strategy", capture)
        daemon = _daemon(kernel_path=_KERNEL, initramfs_path=_INITRAMFS)
        daemon.create_executor("session-5367")
        assert len(capture.calls) == 1
        method, kwargs = capture.calls[0]
        assert method == "microvm"
        assert kwargs["kernel_path"] == _KERNEL
        assert kwargs["initramfs_path"] == _INITRAMFS

    def test_the_sbx_face_is_byte_identical_to_before(self, monkeypatch):
        capture = _CapturingFactory()
        monkeypatch.setattr("executor.daemon.create_strategy", capture)
        daemon = _daemon(strategy="sbx")
        daemon.create_executor("session-5367")
        method, kwargs = capture.calls[0]
        assert method == "sbx"
        # The exact kwarg set the pre-seam call used — nothing added, nothing
        # dropped: the default-shape host behaves exactly as before this leg.
        assert set(kwargs) == _STANDING_KWARGS

    def test_configured_paths_on_the_sbx_face_do_not_reach_the_constructor(self, monkeypatch):
        # The shape's decision, pinned: the bundle paths ride ONLY the runtime
        # that consumes them. Configured-but-sbx is a config the sbx runtime
        # does not read; passing it would be a TypeError the factory cannot
        # swallow, for a field the face does not consume.
        capture = _CapturingFactory()
        monkeypatch.setattr("executor.daemon.create_strategy", capture)
        daemon = _daemon(strategy="sbx", kernel_path=_KERNEL, initramfs_path=_INITRAMFS)
        daemon.create_executor("session-5367")
        method, kwargs = capture.calls[0]
        assert method == "sbx"
        assert set(kwargs) == _STANDING_KWARGS
