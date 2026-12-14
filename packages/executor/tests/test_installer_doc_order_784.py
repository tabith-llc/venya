# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#784 — the installation page's order clauses state the shipped order.

The page told an operator that the apt/Docker/sbx steps run **before**
registration, so a failing install could only cost wall clock. The shipped
installer registers first and runs the Docker-auth chain after it, so an install
that stops at that gate has already spent its single-use token — measured on a
guest run, recorded in the row. Three faces carried the one wrong model: the
page's ordering clause, the page's consumption sentence, and the installer's own
progress line. The ruled arm is the prose side: the page states the shipped
order, the consumption sentence is made true of it, and the progress line
matches. The code-side arm (register only after the Docker gate succeeds) is a
larger, token-handling-adjacent change and is deliberately not taken here.

Cells:

1. the page's ordering clause names the shipped order — registration between the
   package steps and the Docker chain;
2. the page's consumption sentence is true of that order: a stop at the
   Docker-auth gate leaves the token spent, and the re-run that already holds
   its certificate needs none;
3. the installer's progress line states the same position, so the two faces
   cannot drift apart again;
4. paired negative — the pre-fix ordering, progress and idempotence claims are
   gone from both files; each one reddens on the shipped pre-fix text;
5. the check can fail: the planted pre-fix clause is missing from the honest
   predicate's input, so cell 1 is not vacuously green;
6. the idempotence claim carries its condition on BOTH faces, and the condition
   is the uninstaller's own bytes — the account and its home go, with the
   toolchain, uv and the sbx credential store.
"""

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]

INSTALLER = REPO_ROOT / "install-venya-executor.sh"
INSTALLATION_MD = REPO_ROOT / "docs" / "installation.md"
UNINSTALLER = REPO_ROOT / "uninstall-venya-executor.sh"

#: What the page must say about the order, and about what a stop costs.
#: Inverted by the sweep (leg 5376): the Docker chain retired; the order clause
#: now names the guest-bundle provisioning, and the consumption sentence is
#: true of the new order — a stop AFTER registration spends the token, and the
#: door refusal that precedes registration spends none.
DOC_ORDER = [
    "The shipped order runs registration after the package steps",
    "guest-bundle provisioning first, then registration",
]
DOC_CONSUMPTION = [
    "stops after registration has spent its token",
    "needs no token at all",
]
#: What the installer's progress line must say — the same position, same words' worth.
INSTALLER_PROGRESS = ["Registration runs after the package steps"]

#: The pre-fix claims, one per face. None may survive in either file.
OLD_CLAIMS = [
    "apt/Docker/sbx steps run before",  # the page's ordering clause
    "Registration runs near the END of install",  # the installer's progress line
    "apt/Docker/sbx steps skip or cache",  # the unconditioned idempotence claim
]

#: The idempotence claim's condition, per face — an install after an uninstall.
DOC_CONDITION = ["An install following an executor", "the next run rebuilds the"]
INSTALLER_CONDITION = ["after an executor uninstall rebuilds the toolchain"]


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _missing(text: str, phrases: list[str]) -> list[str]:
    return [p for p in phrases if p not in text]


class TestInstallerDocOrder784:
    """#784 — the three faces state one order, and the fast-re-run claim is conditioned."""

    def test_page_orders_registration_after_the_package_steps(self):
        doc = _text(INSTALLATION_MD)
        missing = _missing(doc, DOC_ORDER)
        assert not missing, f"installation.md: ordering clause missing {missing}"

    def test_page_consumption_sentence_is_true_of_that_order(self):
        doc = _text(INSTALLATION_MD)
        missing = _missing(doc, DOC_CONSUMPTION)
        assert not missing, f"installation.md: consumption sentence missing {missing}"

    def test_installer_progress_line_states_the_same_position(self):
        installer = _text(INSTALLER)
        missing = _missing(installer, INSTALLER_PROGRESS)
        assert not missing, f"install-venya-executor.sh: progress line missing {missing}"

    def test_pre_fix_claims_are_gone_from_both_faces(self):
        """Paired negative: every string below is a shipped pre-fix byte, so this
        predicate reddens on the text this row was filed against and passes only
        with the settled order in place."""
        for path in (INSTALLATION_MD, INSTALLER):
            text = _text(path)
            held = [c for c in OLD_CLAIMS if c in text]
            assert not held, f"{path.name} still carries a pre-fix claim: {held}"

    def test_planted_pre_fix_clause_reddens_the_order_predicate(self):
        """The check can fail: put the pre-fix ordering clause back beside the
        settled one and cell 1's predicate must find the honest phrase absent."""
        shipped = _text(INSTALLATION_MD)
        anchor = (
            "The shipped order runs registration after the package steps: system packages\n"
            "and the guest-bundle provisioning first, then registration, then the unit\n"
            "refresh and the service start."
        )
        pre_fix = (
            "what a failing install burns is the **wall clock** "
            "(apt/Docker/sbx steps run before registration). The order is:"
        )
        planted = shipped.replace(anchor, pre_fix)
        assert planted != shipped, "the plant did not take — the anchor moved"
        assert _missing(planted, DOC_ORDER), "the planted face still carries the honest order"

    def test_fast_rerun_claim_is_conditioned_on_both_faces(self):
        """AC4's paired negative: a re-run over an install already on the host is
        the fast one; an install following an executor uninstall is not, and both
        faces say so. The condition is the uninstaller's own bytes, not prose."""
        doc, installer, uninstaller = (_text(p) for p in (INSTALLATION_MD, INSTALLER, UNINSTALLER))
        assert not _missing(doc, DOC_CONDITION), "installation.md: the re-run condition is missing"
        assert not _missing(installer, INSTALLER_CONDITION), "the installer omits the same condition"
        removed = ["userdel -r venya", "rm -rf /opt/venya"]
        assert not _missing(uninstaller, removed), (
            f"uninstall-venya-executor.sh no longer removes {removed} — the doc's "
            "condition names bytes that are not there"
        )
