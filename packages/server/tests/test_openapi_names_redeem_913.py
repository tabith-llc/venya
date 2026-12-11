# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#913 — the openapi face NAMES the redemption door with its auth requirement.

The ticket's measurement: `GET /openapi.json` anonymous -> 401, so a customer standing at
their own box could not read the schema that would name the door. That anonymous face is
LEFT AS SHIPPED — the spec bars changing the door's auth, and whether the anonymous 401 is
intended is the office's ruling, not this cell's. What this cell pins is the part the fix
owns: for every reader the schema IS open to, the redemption door is NAMED — present as an
operation, summarised, and its description carrying its auth requirement (public by design:
the enrollment token IS the one-call credential, no owner session) — and the middleware's
PUBLIC_PATHS agrees with the naming.

The paired negatives are the shape of the door's neighbours: `mint` and `renew` require the
owner's own session and must NOT be public — a leg that "fixed" discoverability by making
every agent route public reddens this cell. And the walk reads the live schema: a phantom
path is asked for and must be absent, so a filter that filtered nothing is visible.
"""

from __future__ import annotations

from server.app import create_app
from server.config import ServerConfig
from server.middleware.auth import SessionMiddleware

REDEEM = "/api/v1/agents/redeem"


def _openapi():
    holder = create_app(ServerConfig(recovery_code_pepper="test-pepper-unused"))
    app = holder.app if hasattr(holder, "app") else holder
    return app.openapi()


def test_the_schema_names_the_redeem_door_with_its_auth_requirement():
    spec = _openapi()
    assert REDEEM in spec["paths"], "the redemption door vanished from the schema it names"
    post = spec["paths"][REDEEM].get("post")
    assert post is not None, "the redemption operation is not a POST in the schema"
    assert post.get("summary"), "the operation carries no summary — the door is not NAMED"
    desc = post.get("description") or ""
    # The auth requirement: public by design, the enrollment token is the one-call credential.
    assert "Public by design" in desc, "the description does not name the door's auth posture"
    assert "enrollment token" in desc.lower(), "the description does not name what the call's credential IS"


def test_the_middleware_public_set_agrees_with_the_named_door():
    assert REDEEM in SessionMiddleware.PUBLIC_PATHS, (
        "the schema says the door is public but the middleware does not agree — the naming and "
        "the enforcement must not disagree"
    )


def test_the_neighbour_doors_stay_private():
    """PAIRED NEGATIVE: mint and renew require the owner's own session. If a future edit
    made every agent route public to 'improve discoverability', this cell reddens."""
    for neighbour in ("/api/v1/agents/mint", "/api/v1/agents/renew"):
        assert (
            neighbour not in SessionMiddleware.PUBLIC_PATHS
        ), f"{neighbour} became public — the agent grant/renew doors require the owner's session"


def test_the_walk_reads_the_live_schema_a_phantom_is_absent():
    """PAIRED NEGATIVE (instrument control): the same walk that finds the door must NOT find
    a path that was never a route — a schema walk that matches everything proves nothing."""
    spec = _openapi()
    assert "/api/v1/agents/redeem-nope" not in spec["paths"]
    assert "/api/v1/agents/nope" not in spec["paths"]
