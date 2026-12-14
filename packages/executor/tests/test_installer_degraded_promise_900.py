# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#900 — the degraded-install promise (RETIRED with the contract, guard kept).

``VENYA_SKIP_DOCKER_LOGIN=yes`` promised "executor runs" in shipped places
while the boot-isolation probe could not prove isolation without Docker auth.
The sweep retires the degraded contract entirely: the installer refuses or
completes, with nothing between — there is no degraded state whose promise
could be false. Under AC7:

Retired (named cell by cell):
  - ``test_every_promise_site_states_the_honest_shape`` — the promise sites
    are gone from every face (the sweep removed the warns and error blocks;
    the doc rewrites replaced the paragraphs);
  - ``test_planted_pre_fix_usage_line_reddens_the_predicate`` — its plant
    anchored on the knob's usage line, which the sweep removed;
  - ``test_doc_face_and_installer_agree_on_remedy_and_shape`` — the remedy
    (``sudo -H -u venya sbx login``) died with the runtime the remedy served.

Kept, inverted (the discipline survives):
  - ``test_pre_fix_unqualified_claim_is_gone`` — the unqualified claim
    ("executor runs", "fail 503 until") is false on any face now: the vendor
    runtime is not provisioned at all. The guard reddens if the claim ever
    returns, which is the same sentence #900 was filed to keep true.
"""

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]

INSTALLER = REPO_ROOT / "install-venya-executor.sh"
INSTALLATION_MD = REPO_ROOT / "docs" / "installation.md"
README = REPO_ROOT / "install-scripts-README.md"
AGENTS_MD = REPO_ROOT / "docs" / "agents.md"

#: The pre-fix unqualified claim, per face — none may carry it again.
OLD_CLAIMS = ["executor runs", "fail 503 until", "fails 503 until"]

PROMISE_FILES = [INSTALLER, INSTALLATION_MD, README, AGENTS_MD]


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


class TestDegradedInstallPromise900:
    """#900's guard, inverted: the claim that was false on the degraded path
    is false on every path now, and must never return."""

    def test_pre_fix_unqualified_claim_is_gone(self):
        """Paired negative: on the shipped pre-fix text every file below held
        at least one OLD claim, so this predicate reddens there and passes
        only with the honest shape in place."""
        for path in PROMISE_FILES:
            text = _text(path)
            held = [c for c in OLD_CLAIMS if c in text]
            assert not held, f"{path.name} still carries the pre-fix claim: {held}"
