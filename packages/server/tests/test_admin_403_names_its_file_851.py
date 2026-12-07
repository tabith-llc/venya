# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#851 — the allow-list refusal names the file the slot lives in, and the page that explains it.

**What the row was.** An operator meeting the admin allow-list 403 was told to "add that identity to the
slot on the core". The slot has a name (`VENYA_ADMIN_MTLS__KNOWN_ADMIN_IDS`), the name sits in a file, and
neither the file nor the page that describes it appeared on the wire — so the repair started with a search.
This batch pairs them: one sentence, both carriers named, and a section in `docs/deployment-config.md`
behind them.

**Why these cells, and not only #850's.** #850 landed the two repair roads in this same constant and
pinned them (`test_admin_403_names_both_roads_850.py`); #839 pinned the disclosure bound and the two use
sites. This file pins the third thing the row claimed and nothing else did:

| cell | what it stops |
|---|---|
| wire body names the file, the page, and still carries #850's roads and #839's two names | a re-cut that pairs the path and drops a road — the failure mode of two branches editing one constant |
| wire body names **no path the caller cannot write** | the sentence growing an `/etc/venya/...` pointer, i.e. telling a workstation operator to edit a file whose mode excludes him |
| the page's mode claim equals the installer's own lines, cited by string | prose that says `0600 venya:venya` while `install-venya-core.sh` says otherwise, and a line-number cite that rots on the next edit |
| the three names are in `MANAGED_ENV_KEYS` | a page that calls a key installer-managed while the installer's own list omits it, so a re-run deletes it |
| the precedence sweep as an assertion | a future edit turning "this entry declines" into a rule about which carrier answers |

Harness note: the app, the leaf builder and the forwarded-header helper are #850's, imported by name —
house precedent (#658, #836, #684, #839) — so the body under test is the one the middleware actually
sends, not a copy of the constant read off the source.
"""

import re
from pathlib import Path

from starlette.testclient import TestClient

try:
    from .conftest import forwarded_headers, make_cert_prefix
    from .test_admin_mtls import _admin_leaf, _create_admin_mtls_app, admin_ca_dir, admin_ca_security
except ImportError:  # pytest rootdir/tests-path import mode
    from conftest import forwarded_headers, make_cert_prefix
    from test_admin_mtls import (  # noqa: F401  (pytest fixtures: bound by name, not by reference)
        _admin_leaf,
        _create_admin_mtls_app,
        admin_ca_dir,
        admin_ca_security,
    )

from server.middleware.auth import ADMIN_ALLOWLIST_403_DETAIL

REPO = Path(__file__).resolve().parents[3]
INSTALLER = REPO / "install-venya-core.sh"
PAGE = REPO / "docs" / "deployment-config.md"

#: #850's markers, restated here on purpose: two branches have now edited this one constant, and the
#: pairing must not be paid for with the road sentence.
_ROAD_MARKERS = ("minted under an identity the slot already enumerates", "no configuration change")
_WIDENING_MARKER = "widens who may call admin APIs"

#: #839's two names, which AC1 of that row put on the wire and this row did not remove.
_SLOT_NAMES = ("VENYA_ADMIN_MTLS__KNOWN_ADMIN_IDS", "VENYA_ADMIN_IDENTITY")

#: The pairing this row is about.
_PATH_MARKER = "/opt/venya/.env"
_PAGE_MARKER = "docs/deployment-config.md"

#: The carrier iid 851 declines to rank: the unit's own `EnvironmentFile`, mode `0640 root:venya`.
_UNOFFERED_PATH = "/etc/venya"

#: Words that would turn a declined question into a rule. #851's whole posture is that the shipped
#: record does not settle which carrier answers a name carried by both files.
_PRECEDENCE_WORDS = ("wins", "precedence", "outrank", "override", "takes priority", "overrules", "instead of")

_CONFIGURED_IDS = ["admin@example.com", "second-admin@example.com"]
_ABSENT_ID = "leg2149-absent@example.com"


def _section() -> str:
    """The #851 section of the page, located by its heading — never by a line number."""
    text = PAGE.read_text(encoding="utf-8")
    start = text.index("### The admin mTLS trio")
    return text[start : text.index("### Metrics scrape port")]


def _paths_in(body: str) -> list[str]:
    return re.findall(r"/[a-z0-9][a-z0-9._/-]*", body)


class TestTheWireBodyNamesItsFile:
    def test_the_refusal_on_the_wire_names_the_file_and_the_page(self, admin_ca_dir, admin_ca_security, tmp_path):
        """AC1: the 403 a person actually reads carries the file and the page, and it is the pinned constant."""
        prefix = make_cert_prefix(tmp_path)
        cert = _admin_leaf(admin_ca_dir, admin_ca_security, cn=_ABSENT_ID)
        app = _create_admin_mtls_app(admin_ca_dir, known_admin_ids=list(_CONFIGURED_IDS), cert_prefix=prefix)
        client = TestClient(app, raise_server_exceptions=False)

        resp = client.get("/api/v1/admin/test", headers=forwarded_headers(prefix, cert))

        assert resp.status_code == 403, resp.text
        detail = resp.json()["detail"]
        assert detail == ADMIN_ALLOWLIST_403_DETAIL, "the wire body drifted from the pinned constant"
        assert _PATH_MARKER in detail, f"the refusal lost the file the slot lives in: {detail!r}"
        assert _PAGE_MARKER in detail, f"the refusal lost the page an operator reads next: {detail!r}"
        for name in _SLOT_NAMES:
            assert name in detail, f"#839's name left the body: {name!r}"

    def test_the_paired_sentence_still_carries_both_roads(self):
        """The re-cut's own negative: pairing a path is not a licence to retire #850's roads.

        Both branches rewrote this one constant, so this cell is the one that fails if a merge takes one
        side's version whole — which is what makes the review's STOP on a hand-resolution worth obeying.
        """
        for marker in _ROAD_MARKERS:
            assert marker in ADMIN_ALLOWLIST_403_DETAIL, f"#850's road sentence is gone: {marker!r}"
        assert _WIDENING_MARKER in ADMIN_ALLOWLIST_403_DETAIL, "the widening repair lost its label"

    def test_the_refusal_names_no_path_the_caller_cannot_write(self):
        """AC1's bound: the only filesystem path on the wire is the installer's own.

        `/etc/venya/venya-core.env` is `0640 root:venya` (`install-venya-core.sh`), so a refusal that
        pointed a workstation operator at it would name a file he cannot edit and offer no road to it.
        """
        named = [p for p in _paths_in(ADMIN_ALLOWLIST_403_DETAIL) if p.count("/") > 1]
        assert _UNOFFERED_PATH not in ADMIN_ALLOWLIST_403_DETAIL, f"the refusal points at a root-owned carrier: {named}"
        assert named == [_PATH_MARKER], f"the body carries paths beyond the slot's own file: {named}"


class TestThePageAndTheInstallerAgree:
    def test_the_pages_mode_claim_is_the_installers_mode(self):
        """The mode is cited by string, in both directions, because a line number here would rot."""
        installer = INSTALLER.read_text(encoding="utf-8")
        mode_line = 'chmod 600 "$INSTALL_DIR/.env"'
        owner_line = 'chown venya:venya "$INSTALL_DIR/.env"'
        assert mode_line in installer, "the installer no longer sets this mode — the page's claim is now prose"
        assert owner_line in installer, "the installer no longer owns the file to the service user"
        section = _section()
        assert "chmod 600" in section and "chown venya:venya" in section, "the page stopped naming the mode"
        # The names are appended first and the mode is set after them, which is what "the re-run does
        # both" claims; the anchors are strings, because a line number here rots on the next installer edit.
        assert installer.index(mode_line) > installer.index(
            "VENYA_ADMIN_MTLS__KNOWN_ADMIN_IDS='["  # #860: the writer quotes the value; the anchor follows the shipped shape
        ), "the mode is now set before the names are written — the page's ordering claim is wrong"

    def test_all_three_names_are_installer_managed(self):
        """The page calls them installer-managed; the installer's own list is the authority."""
        installer = INSTALLER.read_text(encoding="utf-8")
        managed = re.search(r'^MANAGED_ENV_KEYS="([^"]*)"', installer, re.MULTILINE).group(1)
        for name in ("VENYA_ADMIN_MTLS__ENABLED", "VENYA_ADMIN_MTLS__CA_CERT", "VENYA_ADMIN_MTLS__KNOWN_ADMIN_IDS"):
            assert name in managed, f"{name} is not a managed key, so a re-run drops it: the page must not claim it"
            assert name in _section(), f"the page no longer names {name}"

    def test_the_page_names_both_routes(self):
        """iid 851's remaining wording gap: say which route edits the file, and which one the refusal means."""
        section = _section()
        assert "installer re-run" in section, "the page no longer names the route the wire sentence expects"
        assert "as `venya` or as root" in section, "the page no longer says who can hand-edit the file"


class TestTheDeclinedQuestionStaysDeclined:
    def test_neither_face_invents_a_carrier_rule(self):
        """The spec asked for its sweep to be shipped, not run at a pen: no precedence word on either face."""
        for label, text in (("the wire body", ADMIN_ALLOWLIST_403_DETAIL), ("the page's section", _section())):
            hits = [w for w in _PRECEDENCE_WORDS if w in text.lower()]
            assert not hits, f"{label} now ranks the two carriers: {hits}"

    def test_the_section_still_declines_in_words(self):
        """Paired negative of the cell above: the decline is a claim a future edit can quietly delete."""
        section = _section()
        assert "What this entry does not say:" in section, "the decline was deleted rather than answered"
        assert f"{_UNOFFERED_PATH}/venya-core.env" in section, "the page stopped naming the carrier it declines to rank"
