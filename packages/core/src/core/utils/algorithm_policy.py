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
* which public-key families do we accept — ``is_accepted_key_family()``.

It lives in ``core`` because both the server and the executor mint keys and the executor depends on
``core`` but not on ``server``: a constant that only the server can see would leave the executor's
keygen as the one site nobody can move. ``server.ca`` re-exports these names beside
``ACCEPTED_CSR_CURVE_LABELS`` — the CA's own promise about which curves it will SIGN for (#503 option
A) — so a reader on the server side finds the algorithm and the promise next to each other. A cell
holds ``MINT_CURVE_NAME`` to be one of the names the CA accepts, so the two can never point at
different curves.

Nothing here chooses a new algorithm. ``MINT_CURVE_NAME`` names the curve the product has always
minted on; the next decision is one line here and one line in the CA's accepted list.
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
