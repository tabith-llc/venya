# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Retirement record — the installer's template warm (leg 5376, docker-sbx sweep).

This file held three cells pinning the sbx agent-template warm (ticket
sbx-cold-start-prepull). The warm block died with the vendor dependency the
sweep removed, and under AC7's first disposition — a cell whose pinned
behavior dies with sbx RETIRES, named cell by cell, never a silent deletion —
all three retire here, named:

  - ``test_installer_warms_agent_template`` — the throwaway create+rm pair,
    the named template assignment, and the mktemp-into-workspaces-base
    pattern: warm-block bytes, gone with the block.
  - ``test_installer_template_warm_is_gated_and_nonfatal`` — the degraded
    skip gate (``VENYA_SKIP_DOCKER_LOGIN``) and the warn-and-continue: the
    degraded install died with the knob; the new face refuses or completes,
    with nothing between.
  - ``test_installer_template_warm_runs_after_policy_init`` — the F7
    prerequisite order (auth -> sandboxd -> deny-all policy -> warm): the
    whole chain is gone.

The guest bundle is the install-time provision now, and its refusals and
order are pinned by the inverted cells in ``test_installer_docker_gate_order.py``
(refusal precedes registration — a refused install consumes no token) and
``test_installer_abort_fresh_host_785.py`` (the refusal names the remedy).
No cell runs here: this file IS the record.
"""
