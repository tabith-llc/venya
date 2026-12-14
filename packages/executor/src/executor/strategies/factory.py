# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Factory for creating injection strategies.

The strategy selector of #53 option 2. Both runtimes the design names are
selectable here: ``sbx`` (the sentinel implementation, whose face stays green
while the second runtime lands) and ``microvm`` (the self-managed QEMU
runtime, #53's own — design §2's selection). The daemon's ``create_executor``
reads the knob through this factory instead of constructing a concrete class
directly (design §3.2: the dormant selector stops being bypassed at the live
call site).
"""

from .base import InjectionStrategy
from .microvm_strategy import MicrovmStrategy
from .sbx_strategy import SbxStrategy

#: The strategy names this build can yield. A knob value outside this set is
#: refused at the factory (and at config load, which checks the same set), so
#: an unset or misspelled knob never silently picks a runtime.
SUPPORTED_STRATEGIES: tuple[str, ...] = ("sbx", "microvm")


def create_strategy(method: str, secret_base_fd: int = 100, **options: object) -> InjectionStrategy:
    """Create the named injection strategy.

    Args:
        method: Strategy name — a member of :data:`SUPPORTED_STRATEGIES`.
        secret_base_fd: Base FD number for injected secrets.
        **options: Runtime-specific constructor options (both runtimes take
            ``dns_resolver``, ``egress_allowlist_path`` and
            ``sandbox_memory_mb``; the microVM runtime additionally takes its
            bundle and binary knobs); an option the named strategy does not
            accept is a TypeError from the constructor, never a silent drop.

    Returns:
        An initialized strategy instance.

    Raises:
        ValueError: ``method`` is not a supported strategy — the refusal names
            the set, so a misspelled knob is a named refusal, not a fallback.
    """
    if method == "sbx":
        return SbxStrategy(secret_base_fd=secret_base_fd, **options)  # type: ignore[arg-type]
    if method == "microvm":
        return MicrovmStrategy(secret_base_fd=secret_base_fd, **options)  # type: ignore[arg-type]
    supported = ", ".join(SUPPORTED_STRATEGIES)
    raise ValueError(f"unknown strategy {method!r}; supported strategies: {supported}")
