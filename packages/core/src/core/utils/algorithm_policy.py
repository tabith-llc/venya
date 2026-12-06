# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""The curve the product mints on, and the key families it accepts — in one place (refs #889).

Before this module the same choices were restated at fourteen sites: five keygens named
the P-256 constructor outright, seven refusal guards tested ``isinstance(..., ec.EllipticCurvePublicKey)``,
and two curve maps (``server.ca._sender_leaf_curve`` and ``server.siem_export_sign._LEAF_CURVES``) each
carried their own name→curve dict. Changing the algorithm meant finding all of them; missing one would
have minted a key the CA would then refuse to sign.

This module is the single answer to three questions, and every in-product reader asks it instead of
naming a literal:

* which curve do we generate a key on — ``MINT_CURVE_NAME`` / ``mint_curve()``;
* which curve names can be turned into a curve object — ``CURVE_OBJECTS`` / ``curve_object()``;
* which public-key families do we accept — ``is_accepted_key_family()``;
* which curve names the policy names ALLOWED, and which it names EXCLUDED — ``ALLOWED_CSR_CURVE_NAMES``,
  ``REFUSED_FOR_NEW_ANCHOR_CURVE_NAMES``, ``EXCLUDED_KEY_FAMILY_NAMES`` and the refusal sentences
  (refs #892).

It lives in ``core`` because both the server and the executor mint keys and the executor depends on
``core`` but not on ``server``: a constant that only the server can see would leave the executor's
keygen as the one site nobody can move. ``server.ca`` re-exports these names beside
``ACCEPTED_CSR_CURVE_LABELS`` — the CA's own promise about which curves it will SIGN for (#503 option
A) — so a reader on the server side finds the algorithm and the promise next to each other. A cell
holds ``MINT_CURVE_NAME`` to be one of the names the CA accepts, so the two can never point at
different curves.

Nothing here chooses a new algorithm. ``MINT_CURVE_NAME`` names the curve the product has always
minted on; the named sets below NAME the advisory's excluded set as data (refs #892) — the sets the
CA's acceptance path will READ are moved together with the mint default only once the wiring step
lands, and that sequencing is the owner's (R-3283), not a seat's. Naming a set here changes no
behaviour today: the accepted set below is exactly the set the gate accepted before the naming.
"""

from __future__ import annotations

from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec, rsa

#: The curve every keypair this product generates is built on: the core CA, the sender CA, the admin
#: CA, the SIEM pack leaf and the executor's own identity key. ONE line to change the algorithm, and
#: the accepted list in ``server.ca.ACCEPTED_CSR_CURVE_LABELS`` moves with it (a cell holds the two
#: together). Read at call time through ``mint_curve()``, never snapshotted into a caller.
MINT_CURVE_NAME: str = "secp256r1"

#: Curve name → curve object, keyed by the shipped acceptance list in ``server.ca``. This is the only
#: name→curve map in the product: ``server.siem_export_sign._LEAF_CURVES`` and
#: ``server.ca._sender_leaf_curve`` both used to carry a copy of it, and copies are how a mint site
#: comes to name a curve the CA refuses to sign.
CURVE_OBJECTS: dict[str, ec.EllipticCurve] = {
    "secp256r1": ec.SECP256R1(),
    "secp384r1": ec.SECP384R1(),
    "secp521r1": ec.SECP521R1(),
}

#: The families a key the product SIGNS for must arrive as: an ECDSA public key on a curve the CA
#: accepts. A CSR carrying any other family is refused before anything is minted, with the accepted
#: curves named in the refusal text.
ACCEPTED_KEY_FAMILIES: tuple[type, ...] = (ec.EllipticCurvePublicKey,)

#: The families a TRUST ANCHOR may arrive as, read off disk from whatever generation installed it.
#: Wider than ``ACCEPTED_KEY_FAMILIES`` on purpose: the product does not mint RSA anchors, but a
#: deployment's existing anchor is not re-minted by this product, so a verifier that refused to read
#: one would fail closed on material it is meant to trust. The two lists are separate choices and are
#: never merged.
ANCHOR_KEY_FAMILIES: tuple[type, ...] = (ec.EllipticCurvePublicKey, rsa.RSAPublicKey)

# --- the named excluded-curve set (refs #892) ----------------------------------------------------
#
# Before this naming a curve entered acceptance by being PRESENT in a map: acceptance was an
# absence, and a future map edit silently changed the policy. The sets below NAME the lists — the
# allowed set and the advisory's excluded set — as code the policy readers consume, so a refusal
# can say WHICH set excluded a key instead of merely that a check missed. This step lands the
# NAMING; the enforcement wiring (the CA's acceptance path reading the named list instead of its
# own label map) and the mint-default flip are later steps whose order is the owner's (R-3283).
#
# The CONTENT is the advisory's, not a seat's (R-3263; AC4 of #892 ties the final content to the
# algorithm decision row). The advisory's not-approved set (facts row
# F-nsa-primary-source-20261206-names-no-curve-but-cnsa-2-0-excludes-curves-below-p-384-20261206)
# names EdDSA and elliptic curves other than P-384/P-521; R-3283 (iid 891) names P-256 as refused
# for new anchors, with the enforced refusal riding the mint-default flip. The committed endpoint
# is ML-DSA-87 with ML-KEM-1024 (CNSA 2.0); P-384 is interim, never a destination.

#: The curve names the policy ALLOWS: the acceptance set today, named. ``MINT_CURVE_NAME`` is one
#: of them (a cell holds the two together), and every name here has an entry in ``CURVE_OBJECTS``
#: (a cell holds that too), so the named list can never promise a curve the product cannot build.
ALLOWED_CSR_CURVE_NAMES: tuple[str, ...] = ("secp256r1", "secp384r1", "secp521r1")

#: Named refused-for-new-anchors per R-3283 (iid 891). The ENFORCED refusal of these names arrives
#: with the mint-default flip: until then the names stay in ``ALLOWED_CSR_CURVE_NAMES`` and the
#: gate accepts them, so no path that legitimately renews an existing P-256 anchor is refused by
#: this mechanism. When 891 lands it moves this content and the allowed set together — the
#: mechanism does not move with it.
REFUSED_FOR_NEW_ANCHOR_CURVE_NAMES: tuple[str, ...] = ("secp256r1",)

#: The key-family names the policy names as EXCLUDED outright: EdDSA, which the advisory's
#: not-approved set names. The product has never minted or signed one; the naming exists so a
#: family refusal can say WHICH decision excluded it, not merely that a check missed.
EXCLUDED_KEY_FAMILY_NAMES: tuple[str, ...] = ("Ed25519PublicKey", "Ed448PublicKey")


def curve_refusal_sentence(curve_name: str) -> str:
    """The sentence a gate refusal appends, naming the policy set that excluded ``curve_name``.

    The RED arm of #892: a refusal that does not name the list is indistinguishable from a check
    that missed. Built from the named sets at call time, so it cannot advertise a list that
    differs from the one the policy names.
    """
    if curve_name in REFUSED_FOR_NEW_ANCHOR_CURVE_NAMES:
        return (
            f"the algorithm policy names {curve_name} as refused for new anchors; the interim "
            "schedule moves the mint default to P-384, and P-384 is interim, never the destination "
            "— the committed endpoint is ML-DSA-87 with ML-KEM-1024 (CNSA 2.0)"
        )
    allowed = ", ".join(ALLOWED_CSR_CURVE_NAMES)
    return (
        f"the algorithm policy's named allowed set is {allowed}; {curve_name} is not named in it, "
        "and a curve enters acceptance only by being named there"
    )


def family_refusal_sentence(key_type_name: str) -> str:
    """The sentence a gate refusal appends when the KEY FAMILY (not the curve) excludes the key."""
    if key_type_name in EXCLUDED_KEY_FAMILY_NAMES:
        return (
            "the algorithm policy names EdDSA as an excluded family — the advisory's not-approved "
            "set names EdDSA, and the product has never minted or signed one"
        )
    return (
        "the algorithm policy accepts ECDSA signing keys only; the family set is named in the "
        "policy and read at the gate"
    )


def curve_object(name: str) -> ec.EllipticCurve:
    """Return the curve object a curve NAME names.

    A name is not something the key generator accepts, and refusing to guess is the point: a name
    outside ``CURVE_OBJECTS`` raises instead of quietly falling back to the mint curve, which would
    mint a key the CA's accepted list does not cover.
    """
    try:
        return CURVE_OBJECTS[name]
    except KeyError:
        raise ValueError(
            f"curve {name!r} has no entry in CURVE_OBJECTS, which names the curves this product can "
            "build a key on; add it there — refusing to pick a curve nobody chose"
        ) from None


def mint_curve() -> ec.EllipticCurve:
    """The curve this product mints keypairs on (``MINT_CURVE_NAME``), as a curve object."""
    return curve_object(MINT_CURVE_NAME)


def is_accepted_key_family(public_key: Any, families: tuple[type, ...] = ACCEPTED_KEY_FAMILIES) -> bool:
    """Is ``public_key`` one of the accepted ``families``?

    One predicate for the seven guards that used to spell out ``isinstance(key,
    ec.EllipticCurvePublicKey)`` each, so the accepted family is named once. Callers keep their own
    refusal text and their own error class — this answers the question, it does not raise.
    """
    return isinstance(public_key, families)
