# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#900 — the degraded-install promise must match what the daemon does.

``VENYA_SKIP_DOCKER_LOGIN=yes`` promised "executor runs" in four shipped
places, but the ``#312 item 3a`` boot-isolation probe (daemon.py, before
registration) ``SystemExit(1)``s when it cannot prove isolation — which on a
from-scratch bed without Docker auth it cannot, because the degraded path
skips the only pre-pull. The install completed, the unit crash-looped, and the
promise was false. The fix is the promise side (the lead's chosen arm): every
promise site now states the honest degraded shape — the unit does not boot on
a from-scratch host until Docker auth exists — and names the pre-boot remedy
(``sudo -H -u venya sbx login`` BEFORE the first boot). The probe's refusal
semantics are NOT touched (AC2a: tree proof that the two probe files are
byte-unchanged at the tip, plus the #312 refusal suite runs green).

Cells:

1. every promise site states the honest shape and names the pre-boot remedy;
2. paired negative — the pre-fix unqualified claim ("executor runs",
   "fail 503 until") is gone from every promise file; a check that could not
   fail is not a guard, and this one reddens on the shipped pre-fix text;
3. the planted pre-fix usage line reddens cell 1's predicate;
4. doc face and installer agree (AC3): the remedy command and the honest
   shape appear on BOTH faces — they cannot drift apart silently again.
"""

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]

INSTALLER = REPO_ROOT / "install-venya-executor.sh"
INSTALLATION_MD = REPO_ROOT / "docs" / "installation.md"
README = REPO_ROOT / "install-scripts-README.md"
AGENTS_MD = REPO_ROOT / "docs" / "agents.md"

REMEDY = "sudo -H -u venya sbx login"

#: (file, honest-shape substrings, pre-boot-remedy substrings) per promise site.
SITES = [
    (INSTALLER, ["the executor unit does not boot until Docker auth"], ["BEFORE the first boot", REMEDY]),
    (INSTALLER, ["will not boot until Docker"], ["before the first boot: " + REMEDY]),
    (INSTALLER, ["unit does not boot on a from-scratch host until Docker auth is complete"], [REMEDY]),
    (INSTALLER, ["will not boot until Docker auth is complete"], ["Run before the first boot: " + REMEDY]),
    (INSTALLATION_MD, ["does not boot until Docker auth"], ["BEFORE the first boot", REMEDY]),
    (README, ["does not boot until Docker auth exists"], ["BEFORE the first boot", REMEDY]),
    (AGENTS_MD, ["does not boot until Docker auth is complete"], ["Docker auth is complete"]),
]

#: The pre-fix unqualified claim, per promise file — none may carry it again.
OLD_CLAIMS = ["executor runs", "fail 503 until", "fails 503 until"]

PROMISE_FILES = [INSTALLER, INSTALLATION_MD, README, AGENTS_MD]


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _missing(text: str, phrases: list[str]) -> list[str]:
    return [p for p in phrases if p not in text]


class TestDegradedInstallPromise900:
    """#900 — the promise sites state the honest shape; the probe stays put."""

    def test_every_promise_site_states_the_honest_shape(self):
        for path, honest, remedy in SITES:
            text = _text(path)
            missing = _missing(text, honest + remedy)
            assert not missing, f"{path.name}: promise site missing {missing}"

    def test_pre_fix_unqualified_claim_is_gone(self):
        """Paired negative: on the shipped pre-fix text every file below held
        at least one OLD claim, so this predicate reddens there and passes
        only with the honest shape in place."""
        for path in PROMISE_FILES:
            text = _text(path)
            held = [c for c in OLD_CLAIMS if c in text]
            assert not held, f"{path.name} still carries the pre-fix claim: {held}"

    def test_planted_pre_fix_usage_line_reddens_the_predicate(self):
        """The check can fail: plant the pre-fix usage line beside the shipped
        one and cell 1's predicate must find the honest phrase missing from
        the planted face."""
        shipped = _text(INSTALLER)
        planted = shipped.replace(
            '#   VENYA_SKIP_DOCKER_LOGIN - "yes" = degraded install: on a from-scratch host\n'
            "#                            the executor unit does not boot until Docker auth\n"
            "#                            exists — complete `sudo -H -u venya sbx login`\n"
            "#                            BEFORE the first boot",
            '#   VENYA_SKIP_DOCKER_LOGIN - "yes" = degraded install: executor runs, but sandbox\n'
            "#                            execution fails 503 until `sudo -H -u venya sbx login`",
        )
        assert planted != shipped, "the plant did not take — the anchor moved"
        honest, _ = SITES[0][1], SITES[0][2]
        assert _missing(planted, honest), "the planted shape still carries the honest phrase"

    def test_doc_face_and_installer_agree_on_remedy_and_shape(self):
        """AC3: the disagreement between doc and installer text is this row's
        whole subject — the remedy command and the honest shape must be
        present on both faces, so neither can move alone."""
        installer = _text(INSTALLER)
        for path in (INSTALLATION_MD, README):
            doc = _text(path)
            assert REMEDY in doc, f"{path.name} no longer names the remedy"
            assert (
                "not boot until Docker auth" in doc or "does not boot" in doc
            ), f"{path.name} no longer states the honest degraded shape"
        assert REMEDY in installer, "the installer no longer names the remedy"
