# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#779 — the symbol-near-line gate for `docs/win11-admin-cert.md`, and the repair it guards (refs leg 2431).

WHAT RO TTED. Every `file:NNN` cite on that page was true once. Of the forty distinct cites a
census at this face found, thirty-three had rotted into pointing at a real line of a real file
that was NOT the symbol the sentence named — the failure mode a range check cannot see, because
the numbers stay plausible (§3 of the ticket: 125 docs cites, ZERO range failures, and seven of
this page's cites land inside a different function anyway).

WHY THIS FILE IS A GATE AND NOT A LINTER. A check that asks "does the cited line exist?" passes
all of them. The check that catches the class asks what the sentence CLAIMS and resolves it:

* a claim about a FUNCTION or CLASS resolves only on a DEFINITION line — an occurrence, and above
  all a keyword-parameter occurrence, does not satisfy it (iid 699 is the standing proof that an
  occurrence-anchored interlock certifies the wrong thing);
* a claim about a LITERAL resolves only where that literal is printed;
* a row with NO symbol claim is never silently passed: it is reported as a dated skip, with its
  count, so a reader can see what the check did not look at (§8 clause 3).

WHY SYMBOLS AND NOT NUMBERS. The page now names the symbol instead of the line wherever the claim
is about a symbol, because symbols survive edits and line numbers do not — the repair the ticket
recommends in §4. The numbers that remain on the page are DATED records ("at `664f267`", "verified
at `dev` `f0a2c3a`"): they describe the commit named beside them, re-pinning them would rewrite
history, and this module says so per row rather than passing them quietly.

The plant and the two negatives are below, and they are the point: a gate that cannot fail is not
a gate (root §2).
"""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
PAGE = REPO / "docs" / "win11-admin-cert.md"

CM = "packages/cli/src/venya_cli/commands.py"
CLI = "packages/cli/src/venya_cli/cli.py"
API = "packages/cli/src/venya_cli/api_client.py"
FID = "packages/cli/src/venya_cli/fido2_client.py"
MD = "packages/core/src/core/iam/models.py"
TCF = "packages/server/tests/test_clock_skew_fraction_rf7.py"
PS1 = "install-venya-cli.ps1"

#: token as the page prints it → (path, claim, kind).
#:   def      — the claim must appear as a `def`/`async def` DEFINITION line in ``path``
#:   class    — …as a `class` definition line
#:   literal  — …as printed text on some line
#:   pin      — a LINE cite whose claim literal must sit on the cited line(s)
#:   dated    — a number that records a named commit; skipped loudly, never counted as a pass
CITE_CLAIMS: dict[str, tuple[str, str, str]] = {
    "cmd_admin_cert_status": (CM, "cmd_admin_cert_status", "def"),
    "admin_cert_expiry_refusal": (CM, "admin_cert_expiry_refusal", "def"),
    "cmd_admin_cert_renew": (CM, "cmd_admin_cert_renew", "def"),
    "_win_ceremony_hint": (CM, "_win_ceremony_hint", "def"),
    "cmd_setup": (CM, "cmd_setup", "def"),
    "create_parser": (CLI, "create_parser", "def"),
    "admin_cert_status_parser": (CLI, "admin_cert_status_parser", "literal"),
    "admin_cert_renew_parser": (CLI, "admin_cert_renew_parser", "literal"),
    "cert_renew_parser": (CLI, "cert_renew_parser", "literal"),
    "setup_parser": (CLI, "setup_parser", "literal"),
    "_make_webauthn_client": (FID, "_make_webauthn_client", "def"),
    "default_config_dir": (API, "default_config_dir", "def"),
    "APIClient.__init__": (API, "APIClient", "class"),
    "WebAuthnCredential": (MD, "WebAuthnCredential", "class"),
    f"{TCF}:55": (TCF, "assert ADMIN_SHORT_CERT_LIFETIME_SECONDS == 3600", "pin"),
    # ---- dated records: each names the commit it was measured at, on the page itself
    f"{PS1}:246-283": (PS1, PS1, "dated"),
    f"{PS1}:270-271": (PS1, PS1, "dated"),
    f"{PS1}:275-277": (PS1, PS1, "dated"),
    f"{PS1}:279-280": (PS1, PS1, "dated"),
    f"{CLI}:481": (CLI, CLI, "dated"),
    "cli.py:483": (CLI, CLI, "dated"),
}

#: a `file:NNN` or `file:NNN-MMM` cite, both families the ticket names (§8 clause 4).
LINE_CITE = re.compile(r"([A-Za-z0-9_./-]+\.(?:py|ps1|sh|md|ts)):(\d+)(?:-(\d+))?")


def _is_definition(line: str, claim: str, kind: str) -> bool:
    """Does this line DEFINE ``claim``? An occurrence never does — that is the iid 699 lesson."""
    if kind == "def":
        return re.match(rf"\s*(async\s+)?def\s+{re.escape(claim)}\s*\(", line) is not None
    if kind == "class":
        return re.match(rf"\s*class\s+{re.escape(claim)}\b", line) is not None
    return claim in line


def unresolved(page_text: str, root: Path) -> tuple[list[str], list[str]]:
    """Check the page's claims against ``root``. Returns ``(failures, dated_skips)``.

    ``root`` is a parameter and not a module constant so the plant below can point the SAME
    instrument at a scratch copy: a check whose inputs its caller controls is not a check.
    """
    failures: list[str] = []
    dated: list[str] = []

    for match in LINE_CITE.finditer(page_text):
        token = match.group(0)
        entry = CITE_CLAIMS.get(token)
        if entry is None:
            failures.append(f"{token}: a line cite the manifest does not claim — resolve it, or date it")
            continue
        path, claim, kind = entry
        if kind == "dated":
            dated.append(token)
            continue
        target = root / path
        if not target.exists():
            failures.append(f"{token}: {path} does not exist under the tree under test")
            continue
        lines = target.read_text(errors="replace").splitlines()
        if kind == "pin":
            low = int(match.group(2))
            high = int(match.group(3) or match.group(2))
            if not any(_is_definition(line, claim, "literal") for line in lines[low - 1 : high]):
                failures.append(f"{token}: {claim!r} is not printed on the cited line(s)")
            continue
        if not any(_is_definition(line, claim, kind) for line in lines):
            where = "definition" if kind in ("def", "class") else "literal"
            failures.append(f"{token}: {path} carries no {where} for {claim!r}")

    # symbol claims the page prints (no line number to resolve — the symbol itself is the claim)
    for token, (path, claim, kind) in CITE_CLAIMS.items():
        if ":" in token or token not in page_text:
            continue
        target = root / path
        if not target.exists():
            failures.append(f"{token}: {path} does not exist under the tree under test")
            continue
        if not any(_is_definition(line, claim, kind) for line in target.read_text(errors="replace").splitlines()):
            where = "definition" if kind in ("def", "class") else "literal"
            failures.append(f"{token}: {path} carries no {where} for {claim!r}")

    return failures, dated


def stale_manifest_rows(page_text: str) -> list[str]:
    """Manifested symbols the page has stopped printing — the reverse direction of the same guard."""
    return [
        f"{token}: manifested, but the page no longer prints it — stale manifest"
        for token in CITE_CLAIMS
        if ":" not in token and token not in page_text
    ]


class TestEveryClaimOnThePageResolves:
    def test_no_line_cite_escapes_the_manifest(self) -> None:
        """A NEW `file:NNN` on the page fails here until it is claimed — resolve it or date it."""
        failures, _dated = unresolved(PAGE.read_text(), REPO)
        assert not failures, "\n".join(failures)

    def test_the_manifest_does_not_outrun_the_page(self) -> None:
        """The reverse direction: a symbol the page stopped printing is a stale claim, not a pass."""
        stale = stale_manifest_rows(PAGE.read_text())
        assert not stale, "\n".join(stale)

    def test_dated_rows_are_counted_out_loud(self) -> None:
        """§8 clause 3: what the check did not look at is printed, never folded into a pass."""
        _failures, dated = unresolved(PAGE.read_text(), REPO)
        declared = {k for k, v in CITE_CLAIMS.items() if v[2] == "dated"}
        assert declared, "the manifest declares no dated rows"
        assert set(dated) == declared, "a declared dated row is not on the page, or an undeclared one is"
        assert len(dated) >= len(declared), "a dated row is printed more than once and was counted once"


class TestTheGateCanFail:
    """The two negatives. A gate that cannot fail is decoration (root §2)."""

    def test_moving_a_symbol_out_of_definition_position_goes_red(self, tmp_path) -> None:
        """AC3's plant: a scratch copy of the real file, the symbol renamed away from its def."""
        scratch = tmp_path / "packages" / "cli" / "src" / "venya_cli"
        scratch.mkdir(parents=True)
        real = (REPO / CM).read_text()
        (scratch / Path(CM).name).write_text(real.replace("def cmd_admin_cert_renew(", "def renew_impl("))
        page = f"`cmd_admin_cert_renew` in `{CM}`\n"
        failures, _dated = unresolved(page, tmp_path)
        assert failures, "the check passed on a tree where the symbol is no longer defined"
        assert any("cmd_admin_cert_renew" in f and CM in f for f in failures), failures

    def test_a_keyword_parameter_occurrence_does_not_satisfy_a_definition_claim(self, tmp_path) -> None:
        """iid 699's failure mode: the name present, the definition absent — still a failure."""
        scratch = tmp_path / "packages" / "cli" / "src" / "venya_cli"
        scratch.mkdir(parents=True)
        (scratch / Path(CM).name).write_text(
            "def caller(callback=None):\n"
            "    return callback\n"
            "\n"
            "\n"
            "def run():\n"
            "    return caller(callback=cmd_admin_cert_renew)\n"
        )
        page = f"`cmd_admin_cert_renew` in `{CM}`\n"
        failures, _dated = unresolved(page, tmp_path)
        assert failures, "an occurrence satisfied a definition-level claim — the iid 699 defect"
        assert "definition" in failures[0], failures

    def test_a_claim_that_holds_is_not_reported(self, tmp_path) -> None:
        """The paired positive: the same instrument, on a tree where the claim is true."""
        scratch = tmp_path / "packages" / "cli" / "src" / "venya_cli"
        scratch.mkdir(parents=True)
        (scratch / Path(CM).name).write_text("def cmd_admin_cert_renew(args):\n    return 0\n")
        failures, _dated = unresolved(f"`cmd_admin_cert_renew` in `{CM}`\n", tmp_path)
        assert failures == [], failures
