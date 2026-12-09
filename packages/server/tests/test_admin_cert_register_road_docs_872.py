# Copyright (c) 2026 Tabith LLC.
# Use of this file is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#872 — the admin register road is named, with its three elements, where operators read.

The refusal `REFUSE_UNREGISTERED_ADMIN_CERT` names a credential the registry does not hold;
the remedy — `POST /api/v1/admin/certs/register` — was named nowhere an operator reads. This
cell pins the two doc sites to the shipped route: the revocation runbook
(`docs/cert-rotation-runbook.md`, the Admin client-cert revocation block) and the generated
CLI reference (`docs/cli-reference.md`, the `generate-admin-cert` note). Each site must carry
all three elements: the route, the fact that the facts are read off the presented PEM and
never off the request body, and the audit event `admin_cert_registered`.

STATIC CELLS, the #492/#642 idiom: no server run, no HTTP call — green means the shipped
TEXT names the road. The server-side paired negative (#872 AC3: a register call naming a
serial in the body is still refused, facts still come from the certificate) is covered by
`test_certs_register_enrolls_684.py` and is NOT rebuilt here. The physical cells are
DO-NOT-RUN in this leg and join the physical queue. The repo root is resolved from this file's own
location and from nothing else.

Truth table, in the #493/#642 idiom. POSITIVE: both doc sites carry the three elements.
NEGATIVE: the route string planted out of either site reads RED through the same detector —
a check that cannot fail is not a guard. The control: the neighbour road
`core-relay-cert register` keeps resolving, so the detector pins the admin road without
breaking the core-relay shape beside it.
"""

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
RUNBOOK = (REPO_ROOT / "docs" / "cert-rotation-runbook.md").read_text(encoding="utf-8")
CLI_REF = (REPO_ROOT / "docs" / "cli-reference.md").read_text(encoding="utf-8")

#: The three elements each site must carry (acceptance #872 AC1/AC2), pinned by string.
ROUTE = "POST /api/v1/admin/certs/register"
PEM_FACTS = "presented PEM"
AUDIT_EVENT = "admin_cert_registered"

#: The neighbour road the admin road must not be confused with, and must not displace.
CONTROL = "core-relay-cert register"


def _missing_elements(text: str) -> list[str]:
    """Which of the three elements the text does not name."""
    missing = []
    if ROUTE not in text:
        missing.append(ROUTE)
    if PEM_FACTS not in text:
        missing.append(PEM_FACTS)
    if AUDIT_EVENT not in text:
        missing.append(AUDIT_EVENT)
    return missing


def test_runbook_names_the_register_road_with_all_three_elements() -> None:
    """POSITIVE: the revocation runbook carries route + PEM-facts + audit event."""
    missing = _missing_elements(RUNBOOK)
    assert not missing, f"#872: the runbook lost the register road's elements: {missing}"


def test_cli_reference_names_the_register_road_with_all_three_elements() -> None:
    """POSITIVE: the generated CLI reference carries the same three elements at the
    generate-admin-cert note — the site the #868 mint-enroll sentence already lives at."""
    missing = _missing_elements(CLI_REF)
    assert not missing, f"#872: docs/cli-reference.md lost the register road's elements: {missing}"
    # The road is named at the mint site, not merely anywhere on the page: anchor on the
    # section heading (the first bare mention is the table of contents).
    site = CLI_REF.find("### `venya admin generate-admin-cert`")
    assert site != -1, "the generate-admin-cert section is gone — rename visibly, do not re-point this gate"
    window = CLI_REF[site : site + 8000]
    assert ROUTE in window, "#872: the register road is not named at the mint site it belongs to"


def test_planted_route_removal_reads_red() -> None:
    """NEGATIVE half: the route string planted out of either site reads RED through the
    same detector — a docs edit that drops the road cannot pass this gate."""
    for text, name in ((RUNBOOK, "runbook"), (CLI_REF, "cli-reference")):
        planted = text.replace(ROUTE, "the register road", 1)
        assert planted != text, f"the planted removal site is missing in the {name} (renamed? update this cell visibly)"
        assert ROUTE not in planted
        assert _missing_elements(planted), f"a planted route removal in the {name} must read RED"


def test_control_core_relay_cert_register_still_resolves() -> None:
    """The control: the neighbour road keeps its name in both docs, so pinning the admin
    road has not displaced or renamed the core-relay shape beside it."""
    assert CONTROL in RUNBOOK, "#872 control: core-relay-cert register vanished from the runbook"
    assert CONTROL in CLI_REF, "#872 control: core-relay-cert register vanished from the CLI reference"
