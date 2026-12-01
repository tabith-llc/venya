# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#850 — the admin 403 refusal names both repair roads.

Row 850 measured what an operator is told: the
refusal in ``ADMIN_ALLOWLIST_403_DETAIL`` carried exactly one Repair clause — add the identity to
the slot — which is the road that widens who may call admin APIs. The other road was already proven
on the test fleet: a credential minted under an identity the slot ALREADY
enumerates was admitted with HTTP 200, a registry row and an audit row, with no configuration
write. No shipped sentence named it.

This file pins the shipped words, not the mechanism:

| cell | claims |
|---|---|
| the refusal on the wire carries the road sentence | AC1 — reachable in words FROM the refusal |
| the add-to-slot repair stays labelled as widening | AC3 — the widening is named for its effect |
| a listed identity is still admitted, list unchanged | the road sentence's truth, tree-provable half |
| no mechanism word, no contents, no count | the paired negatives: #846 stays unanswered, #839's oracle-free bound holds |

AC4 (the physical re-take on a guest) is out of scope here, and the
name-versus-serial population question belongs to #846: nothing here asserts or denies it. Cells
reuse #839's doubles, house precedent (#658, #836, #839).
"""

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

#: The two identities the slot is filled with in these cells. Like #839's, they must never appear
#: in the body — the road sentence is about the slot in the abstract, not about anyone's name.
_CONFIGURED_IDS = ["admin@example.com", "second-admin@example.com"]
_ABSENT_ID = "leg2130-absent@example.com"

#: AC1's predicate, worded as the row words it: the road is stated, not hinted.
_ROAD_MARKERS = ("minted under an identity the slot already enumerates", "no configuration change")

#: AC3's predicate: the widening is labelled for what it does.
_WIDENING_MARKER = "widens who may call admin APIs"

#: Words that would answer #846 (the name-versus-serial design question) from the refusal body.
#: The refusal states a road; it takes no position on what the list is keyed on.
_MECHANISM_WORDS = ("serial", "keyed", "compares", "population")


class TestRefusalNamesBothRoads850:
    def test_the_refusal_on_the_wire_carries_the_road_sentence(self, admin_ca_dir, admin_ca_security, tmp_path):
        """AC1, the defect inverted: an unlisted identity is refused, and the body now reaches the
        second road in words. Same 403 as #839 pinned — this is wording, not semantics."""
        prefix = make_cert_prefix(tmp_path)
        cert = _admin_leaf(admin_ca_dir, admin_ca_security, cn=_ABSENT_ID)
        app = _create_admin_mtls_app(admin_ca_dir, known_admin_ids=list(_CONFIGURED_IDS), cert_prefix=prefix)
        client = TestClient(app, raise_server_exceptions=False)

        resp = client.get("/api/v1/admin/test", headers=forwarded_headers(prefix, cert))

        assert resp.status_code == 403, resp.text
        detail = resp.json()["detail"]
        assert detail == ADMIN_ALLOWLIST_403_DETAIL, "the wire body drifted from the pinned constant"
        for marker in _ROAD_MARKERS:
            assert marker in detail, f"the road sentence is not reachable from the refusal: {marker!r}"
        assert _WIDENING_MARKER in detail, "AC3: the widening repair lost its label"

    def test_a_listed_identity_is_still_admitted_with_no_config_change(self, admin_ca_dir, admin_ca_security, tmp_path):
        """The tree-provable half of the road sentence's truth — the same shape report 488 proved on
        the fleet measurement: a credential built through the shipped path under an enumerated,
        presented against an untouched slot, is admitted. Without this the sentence above is an
        unverifiable claim."""
        prefix = make_cert_prefix(tmp_path)
        slot = list(_CONFIGURED_IDS)
        cert = _admin_leaf(admin_ca_dir, admin_ca_security, cn=slot[0])
        app = _create_admin_mtls_app(admin_ca_dir, known_admin_ids=slot, cert_prefix=prefix)
        client = TestClient(app, raise_server_exceptions=False)

        resp = client.get("/api/v1/admin/test", headers=forwarded_headers(prefix, cert))

        assert resp.status_code == 200, resp.text
        assert slot == _CONFIGURED_IDS, "the presenting request mutated the slot list it reads"

    def test_the_sentence_answers_nothing_of_846_and_echoes_no_contents(self):
        """The paired negatives ARE the boundary. (a) #846's question — what the name-versus-serial
        asymmetry should mean — is neither asserted nor denied: no mechanism word appears. (b) #839's
        oracle-free bound holds on the added words: no identity, no @, no count-shaped digit."""
        lowered = ADMIN_ALLOWLIST_403_DETAIL.lower()
        for word in _MECHANISM_WORDS:
            assert word not in lowered, f"the refusal takes a position on #846: {word!r}"
        for identity in _CONFIGURED_IDS + [_ABSENT_ID]:
            assert identity not in ADMIN_ALLOWLIST_403_DETAIL, f"the body echoes {identity!r}"
        assert "@" not in ADMIN_ALLOWLIST_403_DETAIL, "an identity-shaped string entered the body"
        assert not any(char.isdigit() for char in ADMIN_ALLOWLIST_403_DETAIL), "the body carries a count"

    def test_the_empty_slot_arm_still_fails_closed_with_the_same_sentence(
        self, admin_ca_dir, admin_ca_security, tmp_path
    ):
        """AC2's other half: this leg is not a licence to soften the empty-slot arm. The slot being
        EMPTY still refuses 403 through the same constant — the road sentence names an option, it
        did not turn any arm into a pass-through."""
        prefix = make_cert_prefix(tmp_path)
        cert = _admin_leaf(admin_ca_dir, admin_ca_security, cn=_ABSENT_ID)
        app = _create_admin_mtls_app(admin_ca_dir, known_admin_ids=[], cert_prefix=prefix)
        client = TestClient(app, raise_server_exceptions=False)

        resp = client.get("/api/v1/admin/test", headers=forwarded_headers(prefix, cert))

        assert resp.status_code == 403, resp.text
        assert resp.json()["detail"] == ADMIN_ALLOWLIST_403_DETAIL, resp.json()
