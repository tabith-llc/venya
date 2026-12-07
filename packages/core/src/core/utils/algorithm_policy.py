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

Nothing here chooses an algorithm outside the ruling's sequence. #891 (R-3283 D1) moved the mint
default to P-384 — INTERIM, never a destination; the committed endpoint is ML-DSA-87 with
ML-KEM-1024 (CNSA 2.0) — after the ordering condition the ruling set: the bypass routing (#892's
named sets, #893's policy read at the mint sites) landed first, so the flip moves real mints.
The named base-size floor below is the policy; ``MINT_CURVE_NAME`` is one consumer of it, and the
sets the CA's acceptance path READ stay the shipped ones until their wiring step lands — that
sequencing is the owner's (R-3283), not a seat's. Naming a set here changes no behaviour today:
the accepted set below is exactly the set the gate accepted before the naming.
"""

from __future__ import annotations

from typing import Any

from cryptography.hazmat.primitives import asymmetric
from cryptography.hazmat.primitives.asymmetric import ec, rsa

#: The curve every keypair this product generates is built on: the core CA, the sender CA, the admin
#: CA, the SIEM pack leaf and the executor's own identity key. ONE line to change the algorithm, and
#: the accepted list in ``server.ca.ACCEPTED_CSR_CURVE_LABELS`` moves with it (a cell holds the two
#: together). Read at call time through ``mint_curve()``, never snapshotted into a caller.
#:
#: #891 (R-3283 D1) moved this default from secp256r1 to secp384r1 — the named base-size floor
#: below — and the ordering condition the ruling set: the bypass routing (#892's named sets, #893's
#: policy read at the mint sites) landed FIRST, so the flip moves real mints, not a decorative
#: default. P-384 is INTERIM, never a destination; the committed endpoint is ML-DSA-87 with
#: ML-KEM-1024 (CNSA 2.0), with AES-256 and SHA-384/512 — top parameter sets.
MINT_CURVE_NAME: str = "secp384r1"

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

#: Named refused-for-new-anchors per R-3283 (iid 891). The enforcement arrived with the
#: mint-default flip (#891): ``require_anchor_floor()`` below is the anchor/mint gate, and it
#: refuses these names for a NEW root/anchor key by the sentence ``curve_refusal_sentence``
#: builds. The name stays in ``ALLOWED_CSR_CURVE_NAMES`` on purpose: the floor gates NEW mints
#: and anchors, NOT verification — an install holding a P-256 anchor or leaf keeps working and
#: keeps renewing on its own curve.
REFUSED_FOR_NEW_ANCHOR_CURVE_NAMES: tuple[str, ...] = ("secp256r1",)

#: The key-family names the policy names as EXCLUDED outright: EdDSA, which the advisory's
#: not-approved set names. The product has never minted or signed one; the naming exists so a
#: family refusal can say WHICH decision excluded it, not merely that a check missed.
EXCLUDED_KEY_FAMILY_NAMES: tuple[str, ...] = ("Ed25519PublicKey", "Ed448PublicKey")

# --- the named base-size floor for new root/anchor keys (R-3283 D1, refs #891) -------------------
#
# The floor is NAMED POLICY, not an incident of ``MINT_CURVE_NAME`` (AC2): the constant below is
# the decision, and the mint default is one consumer of it. R-3283 D1: what the product mints is
# P-384, INTERIM ONLY, never a destination — the committed endpoint is ML-DSA-87 with ML-KEM-1024
# (CNSA 2.0), with AES-256 and SHA-384/512, top parameter sets. The floor gates NEW mints and
# anchors; verification is NOT gated — existing P-256 anchors keep reading, and the re-anchor
# procedure and the supported horizon for those installs are defined in the workspace carrier
# ``features/root-ca-base-size-floor-891-reanchor-and-horizon.md``.

#: The base-size floor a NEW root/anchor key must meet, in bits: P-384.
ANCHOR_BASE_SIZE_FLOOR_BITS: int = 384

#: The policy's own measurement of each named curve's base size — the floor is checked against
#: this, not against a caller's literal. A name outside the map is below the floor: an unnamed
#: curve is refused, never assumed.
CURVE_BASE_SIZE_BITS: dict[str, int] = {"secp256r1": 256, "secp384r1": 384, "secp521r1": 521}


def curve_meets_anchor_floor(curve_name: str) -> bool:
    """Does ``curve_name`` sit at or above the named base-size floor?"""
    return CURVE_BASE_SIZE_BITS.get(curve_name, 0) >= ANCHOR_BASE_SIZE_FLOOR_BITS


def require_anchor_floor(curve_name: str | None = None) -> None:
    """The anchor/mint gate: refuse a NEW root/anchor key below the named floor.

    With no argument the gate reads ``MINT_CURVE_NAME`` at CALL TIME through this module — the
    same rule ``mint_curve()`` follows, and the reason a caller must not pass its own imported
    copy of the name: a snapshot binding would let a policy move pass a gate unnoticed. An
    explicit argument names a specific curve (the cells use it to fire the gate on demand).

    The refusal names the curve and the policy set that excluded it (``curve_refusal_sentence``)
    and carries the ruling's endpoint — P-384 is interim, never presented as terminal. Existing
    anchors are NOT read through this gate: the floor gates new mints and anchors, and a P-256
    anchor already on disk keeps verifying.
    """
    name = MINT_CURVE_NAME if curve_name is None else curve_name
    if not curve_meets_anchor_floor(name):
        raise ValueError(curve_refusal_sentence(name))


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


# --- the named PQC target parameter sets: a KNOB, not a dated obligation (R-3294 D2, refs #894) ---
#
# The ruling wrote the CNSA 2.0 named sets — ML-DSA-87 for signatures, ML-KEM-1024 for key
# encapsulation — into policy as a KNOB, not a dated obligation: signatures stay classical for now,
# key exchange goes hybrid only when a door can reach it, and the doors themselves (nginx, mosquitto)
# are decoupled and out of the knob's reach. The knob changes NO default: ``MINT_CURVE_NAME`` stays
# secp384r1, and a mint path reads the PQC sets only when a caller explicitly selects them. The
# explicit classical-only pin is out of this leg too — the ruling did not name one.
#
# Reachability is fail-closed and measured, never assumed: the loaded ``cryptography`` either exposes
# the ``mldsa``/``mlkem`` modules at call time or the selection is refused by a named static sentence
# (the ``ADMIN_ALLOWLIST_403_DETAIL``-class pattern — name the state, never leak internals). A
# refusal never falls back to a classical key: a silent downgrade would mint material the CA's
# endpoint promise does not cover, which is the one outcome the knob exists to prevent.

#: The named PQC target signature set: CNSA 2.0's ML-DSA-87. A KNOB value, read through
#: ``pqc_target_sets()``; it is not the mint default and carries no date.
PQC_TARGET_SIGNATURE_ALGORITHM: str = "ML-DSA-87"

#: The named PQC target key-encapsulation set: CNSA 2.0's ML-KEM-1024. Reachable only when a door
#: can reach hybrid key exchange (R-3294 D2); the knob names it, no transport step in this leg reads
#: it.
PQC_TARGET_KEM_ALGORITHM: str = "ML-KEM-1024"

#: Both named sets, in the order the ruling names them (signature, encapsulation). One greppable
#: tuple for readers that want the policy's PQC horizon in a single line.
PQC_TARGET_SET_NAMES: tuple[str, ...] = (PQC_TARGET_SIGNATURE_ALGORITHM, PQC_TARGET_KEM_ALGORITHM)

#: The sentence the PQC selection path refuses with when the knob is NOT selected. Static and named:
#: PQC minting requires an explicit selection, and the refusal says so instead of quietly minting
#: classical material on a path that asked for post-quantum.
PQC_KNOB_NOT_SELECTED_REFUSAL: str = (
    "post-quantum minting requires the PQC knob to be selected explicitly; the mint default stays "
    "secp384r1, and a PQC selection is refused rather than fulfilled with a classical key"
)

#: The sentence the PQC selection path refuses with when the loaded ``cryptography`` does not expose
#: the target sets. Static and named: the state (this install's library) is the fact, not an
#: internal. Never a downgrade — the selection fails closed here.
PQC_FACE_UNAVAILABLE_REFUSAL: str = (
    "this install's cryptography does not expose ML-DSA or ML-KEM, so the PQC target sets cannot "
    "be minted here; the selection is refused, and no classical key is substituted"
)


def pqc_target_sets() -> tuple[str, str]:
    """The named PQC target parameter sets — (signature, key encapsulation) — as the knob's reading.

    The accessor the mint path reads when a caller has selected the PQC set. It returns the policy's
    named constants; it changes no default and picks nothing of its own.
    """
    return (PQC_TARGET_SIGNATURE_ALGORITHM, PQC_TARGET_KEM_ALGORITHM)


def pqc_face_exposes_mldsa() -> bool:
    """Does the loaded ``cryptography`` expose ML-DSA and ML-KEM, read at CALL time?

    The presence answer is per face: the same library version can be present at two installs and
    expose the modules at only one (AC1 of #894 measures the faces, and a number without its
    command is a guess). Read per call so a face that gains the modules starts passing without a
    restart of the policy — and so a test controls its own input instead of inheriting the host's.
    """
    return hasattr(asymmetric, "mldsa") and hasattr(asymmetric, "mlkem")


def require_pqc_mint(knob_selected: bool) -> None:
    """The fail-closed gate a PQC mint path calls before it produces an ML-DSA-87-signed certificate.

    Two refusals, both by a named static sentence, and no third outcome:

    * the knob is NOT selected → ``PQC_KNOB_NOT_SELECTED_REFUSAL`` — even at a face that exposes the
      modules, PQC minting is reachable only by an explicit selection, never ambiently;
    * the knob IS selected but the loaded library does not expose the modules →
      ``PQC_FACE_UNAVAILABLE_REFUSAL``.

    When both hold the gate returns without raising and the call site mints. It never downgrades: a
    refused selection raises instead of falling back to a classical key, which would mint material
    the endpoint promise does not cover.
    """
    if not knob_selected:
        raise ValueError(PQC_KNOB_NOT_SELECTED_REFUSAL)
    if not pqc_face_exposes_mldsa():
        raise ValueError(PQC_FACE_UNAVAILABLE_REFUSAL)
