# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Retirement record — #785's abort-guarantee cells (leg 5376, docker-sbx sweep).

#785 scoped a guarantee and named a case: on a host with no prior install the
Docker-gate abort landed before any unit step, so the refusal had to say "no
unit exists here and nothing is running" and the roster's 'active' was an
enrollment word, not a running word. The sweep retires the abort class the
cells guarded: the Docker-auth gate, its two refusal arms, and the
first-install fragment are gone. Under AC7 every cell here retires, named:

  - ``test_the_guarantee_says_where_it_holds`` — the guarantee text it pinned
    was rewritten to history in the same changeset (the #370 hardening
    comment now names the retired chain as history);
  - ``test_both_refusal_arms_name_the_first_install_case_and_the_enrollment_word`` —
    both anchors (the login-failure block, the no-credentials block) are gone
    with the auth chain;
  - ``test_the_note_runs_only_when_no_unit_exists`` — its fragment lived inside
    the no-credentials refusal block, which is gone;
  - ``test_planted_removals_redden_the_predicates`` — both plants anchored on
    the retired blocks;
  - ``test_the_seventy47_disclosure_is_intact_in_both_arms`` — the two arms are
    gone; #747's disclosure discipline survives INVERTED in
    ``test_installer_docker_gate_honesty_747.py`` (the door refusal names its
    stage, the written state, the skipped unit steps and the re-run).

The discipline that survives the abort class — a refusal names the state the
host is left in, and the install's ordering protects the token — is pinned by
the inverted families beside this file: ``test_installer_docker_gate_order.py``
(the door refusal precedes registration; a refused install spends no token)
and ``test_installer_docker_gate_honesty_747.py`` (the refusal discloses its
stage). No cell runs here: this file IS the record.
"""
