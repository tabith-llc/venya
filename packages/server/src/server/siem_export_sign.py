# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Governance Export Pack — the signing step at close, and the offline verifier at the capture instant.

(`O1473` placement word, `O1384` = A, `R-3040` cl.12, the drafter's §§1–3, leg 1822's capture-and-replay
design; the pack half of `R-2951`/`R-3040` Q6 stays as leg 1821 built it.)

The one idea: **a pack states what was true at its own close, and carries everything needed to re-check
that statement without the deployment.** The verifier is handed two things — the pack directory, and one
fingerprint it obtained out-of-band — and nothing else. No fetch, no system trust store, no root on the
host that made the pack, no live CA. That is what makes the five-years-later auditor possible, and it is
the #531 ruling (the configured CA is the ONLY anchor, never anything the local store believes) extended
to an artifact instead of to a transport.

Four rules this module exists to keep, each with a cell:

1. **The anchor is compared, never possessed** (drafter §1). A certificate is public material, so a copy
   inside the pack proves only that *some* CA signed it; the trusted value is the auditor's own SHA-256
   fingerprint of the DER, recorded at install time when the operator controlled the channel. Verification
   fails closed unless the embedded cert hashes to the fingerprint it was given. `CAManager.compute_finger‐
   print` is the one computation, imported rather than restated, so the installer's printed number and the
   manifest's number cannot drift apart.
2. **The generation roster is append-only** (drafter §3). Each pack names the `anchor_generation` it was
   signed under, and a rotation mints a generation rather than replacing one, so a pack already in an
   auditor's hands keeps verifying after the deployment moves on. Nothing here deletes or rewrites a
   generation, and no host state is consulted.
3. **The revocation answer is captured, and a partial answer is refused** (leg 1822 §1.1). The pack embeds
   one CRL minted at close by the deployment's own `CAManager.generate_crl`, read through that method's
   own bounded-seam query at one slot past the ceiling, and the build refuses the pack when the signed
   list comes back that long, because absence from a truncated list is not absence of revocation. The
   manifest then names the capture instant `T` as the CRL's own `lastUpdate` — one source, so a claim and
   its evidence cannot disagree, and the population count is read off the DER the CA signed rather than
   from a second query. The pre-fetched `revocations=` hand-off that #337 ruled for the shared CRL
   endpoint is deliberately NOT used here: that form exists to pair a body with an ETag, and stepping
   around `bounded_read` on a lockable table is the #603 freeze shape (#656 site 1 bound that very read).
4. **A historic CRL is not a live one** (1822 §1.3, named there as the likeliest build trap). Every
   shipped CRL carries `nextUpdate = lastUpdate + 1 h`, so a verifier that asked today's clock would
   reject a sound pack tomorrow morning. The verifier pins the **embedded** DER, replays validity at `T`,
   and never freshness-checks, re-mints or replaces it.

What this module deliberately is not: no RFC 3161 TSA and no OCSP (1822 declined both for beta4 — a TSA
costs a build-time network dependency and a second anchor to govern, and there is no responder anywhere
in the tree), no new CA, no new key class, no long-lived private material. The signing keypair is created
at close, signs the manifest's canonical bytes once, is never serialized, and dies with the call. And no
permission is ever widened: the `0700` CA directory guards `ca.key`, and the copy-out is made by reading
(drafter §6).

Claim vocabulary is `R-2942` cl.5 / `R-2674` cl.5 as everywhere on this surface: at-least-once, id-keyed,
duplicates documented, gaps named. A signature is a proof of what was signed, never a proof of delivery.
"""

from __future__ import annotations

import hashlib
import logging
import os
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from core.siem_export_pack import (
    DEFAULT_SELECTED_CLASSES,
    MANIFEST_SIGNATURE_NAME,
    SIEM_ENV_PREFIX,
    ExportArtifacts,
    export_pack_manifest_bytes,
    read_manifest,
    render_export_pack,
    verify_export_pack,
    write_pack_signature,
)
from core.siem_stream import EVENT_CLASSES, utc_iso
from core.utils.algorithm_policy import ANCHOR_KEY_FAMILIES, CURVE_OBJECTS, is_accepted_key_family, mint_curve
from core.utils.cert_serial import canonical_serial
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509 import load_der_x509_certificate, load_der_x509_crl, load_pem_x509_certificate

from .audit_lifecycle import EXPORT_PACK_LEAF_ISSUED, audit_lifecycle
from .ca import CAManager
from .middleware.auth import _cert_signature_verifies
from .revocation_read import for_site
from .revocation_snapshot import REVOCATION_SNAPSHOT_MAX_AGE_SECONDS

logger = logging.getLogger("venya.server")

#: The refusal label for the pack build's one revocation read. `CAManager.generate_crl` takes the site
#: from the caller's `for_site` scope (`ca.py:755-758`), so without this the pack mint entered the seam
#: unlabelled and a pack-build lock refusal counted under the default `'revocation-plane'` — an operator
#: seeing a core-plane alert for what was a report build, and no way to tell the two apart on the series
#: (F-1826-e, ruled). Named as a constant in the house form (`POLL_REFUSAL_SITE`,
#: `ADMIN_MTLS_REVOCATION_SITE`) so the closed-vocabulary cell can resolve it statically: a label that
#: cannot be read off the AST lands in the unresolved baseline instead of the vocabulary.
SIEM_EXPORT_PACK_MINT_SITE = "siem/export-pack-mint"

#: Where the pack carries each piece of crypto material. The names are relative paths inside the pack
#: and they are declared in the manifest's own `files` list, so the digest walk — and therefore the
#: signature — covers them exactly like a class file (`verify_export_pack` also refuses a file at any
#: depth that no entry declares).
ANCHOR_FILE = "anchor/ca.crt"
CRL_FILE = "certs/crl-at-T.der"
LEAF_FILE = "certs/leaf.der"

#: The CN prefix of the per-pack signing leaf. The leaf is an issuance under the deployment CA's one
#: existing path (`CAManager.sign_csr`, `O1384` = A: no new CA, no new key class), so it carries that
#: path's executor-plane extensions; the prefix is what makes one identifiable in a pack as a pack leaf
#: and nothing else. Named here, never invented at a call site.
PACK_LEAF_CN_PREFIX = "siem-export-pack"

#: The manifest fields an anchored pack must state. A pack missing any one of them is refused by the
#: verifier rather than judged from whatever else is there (drafter §1's "fails LOUDLY").
ANCHORED_MANIFEST_FIELDS = (
    "anchor_cert_sha256",
    "anchor_generation",
    "capture_instant",
    "crl_sha256",
    "crl_last_update",
    "revoked_population",
    "revoked_population_complete",
)

#: The arm's settings block, spelled in its own namespace. Both names carry the owner's confirmed
#: spelling (`O1480`): the enable knob the operator surface reads at every request, and the capture
#: window the close reads at every build. Each is a setting because `R-3040` cl.3's rider says a new
#: bound, timing or on/off choice is one, and each is read fresh where the decision is made so a value
#: captured at import could not go inert the way `max_retries` did.
SIEM_EXPORT_SIGN_ENV_KEYS: dict[str, str] = {
    "enabled": SIEM_ENV_PREFIX + "EXPORT_ENABLED",
    "capture_window_seconds": SIEM_ENV_PREFIX + "EXPORT_CAPTURE_WINDOW_SECONDS",
}

#: The spellings `VENYA_SIEM_EXPORT_ENABLED` accepts. A value outside these two sets REFUSES, naming
#: the key: an operator who writes `VENYA_SIEM_EXPORT_ENABLED=maybe` and gets a pack (or gets none)
#: because a parser guessed at their intent is the inert-knob class `R-3040` cl.3 was raised to end.
TRUTHY_VALUES = frozenset({"1", "true", "yes", "on"})
FALSY_VALUES = frozenset({"0", "false", "no", "off"})


@dataclass(frozen=True)
class SiemExportSignSettings:
    """The pack arm's two operator knobs: whether it is armed, and how fresh its capture must be.

    `enabled` is the arm's enable knob and it ships **off** — a deployment gets a Governance Export
    Pack only after it asks for one, because the pack is an audit-disclosure artifact: it carries the
    ledger rows of every class it selects. `capture_window_seconds` is the capture bound: how old the
    CRL the build just minted may be before the build refuses. Its default is the shipped freshness
    ceiling, `REVOCATION_SNAPSHOT_MAX_AGE_SECONDS`, **imported** rather than restated — the same number
    the revocation-liveness snapshot refuses at, because two freshness ceilings in one product is the
    split-brain that ticket #603 exists to prevent.

    Neither number is a constant and neither is read at import: the surface reads this block per
    request (`R-3040` cl.4), so on a core whose environment already carries
    `VENYA_SIEM_EXPORT_ENABLED`, flipping it changes what the next request answers — which is the
    property the surface's own cell observes, not a claim here. Reading per request is not the same
    thing as arming per request: this key is not a `ServerConfig` field, so the pydantic env file
    never delivers it into `os.environ`, and a deployment arms through the service's own environment
    and restarts once. `docs/deployment-config.md`, `VENYA_SIEM_EXPORT_ENABLED`, is the road.
    """

    enabled: bool = False
    capture_window_seconds: float = float(REVOCATION_SNAPSHOT_MAX_AGE_SECONDS)

    def __post_init__(self) -> None:
        key = SIEM_EXPORT_SIGN_ENV_KEYS["capture_window_seconds"]
        if self.capture_window_seconds <= 0:
            raise ValueError(
                f"{key} must be > 0, got {self.capture_window_seconds!r} — a zero window refuses every pack"
            )

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> SiemExportSignSettings:
        env = os.environ if environ is None else environ
        raw: dict[str, Any] = {}
        for field_name, env_key in SIEM_EXPORT_SIGN_ENV_KEYS.items():
            value = env.get(env_key)
            if value is None or not value.strip():
                continue
            if field_name == "enabled":
                raw[field_name] = _parse_bool(env_key, value)
                continue
            try:
                raw[field_name] = float(value)
            except ValueError:
                raise ValueError(
                    f"{env_key}={value!r} is not a number — refusing to fall back to a default the "
                    "operator would read as their own setting"
                ) from None
        return cls(**raw)


def _parse_bool(env_key: str, value: str) -> bool:
    """One of the two accepted spellings, or a refusal that names the key and prints both sets."""
    spelled = value.strip().lower()
    if spelled in TRUTHY_VALUES:
        return True
    if spelled in FALSY_VALUES:
        return False
    spelled_true = ", ".join(sorted(TRUTHY_VALUES))
    spelled_false = ", ".join(sorted(FALSY_VALUES))
    raise ValueError(
        f"{env_key}={value!r} is not one of the accepted spellings ({spelled_true} for on, "
        f"{spelled_false} for off) — refusing to guess which setting the operator meant"
    )


@dataclass(frozen=True)
class ExportAnchor:
    """The deployment CA's public certificate, read for copying — the key is never touched here."""

    cert_pem: bytes
    cert: x509.Certificate
    sha256: str


@dataclass(frozen=True)
class RevocationCapture:
    """One CRL as minted at close, with the population it asserts is the whole list."""

    der: bytes
    crl: x509.CertificateRevocationList
    last_update: datetime
    population_count: int

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.der).hexdigest()


@dataclass(frozen=True)
class EphemeralSigningLeaf:
    """A leaf minted under the deployment CA and the private half that goes with it.

    `der` is what the pack carries; the key is held only in this object, is never serialized by this
    module, and stops existing when the close returns. `destroy()` drops the reference and states the
    bound in code, so a caller cannot hand the pair to someone else by accident.
    """

    der: bytes
    cert: x509.Certificate
    _key: Any

    def sign(self, payload: bytes) -> bytes:
        if self._key is None:
            raise RuntimeError(
                "this pack signing half was destroyed at close; a leaf that outlives its pack build is "
                "the long-lived key class O1384 and O1373 both refuse"
            )
        return self._key.sign(payload, ec.ECDSA(hashes.SHA256()))

    def destroy(self) -> None:
        object.__setattr__(self, "_key", None)


#: Curve name → curve object. This name is now the SHARED map, not a copy of it: the map lives in
#: `core.utils.algorithm_policy.CURVE_OBJECTS` beside `ca.ACCEPTED_CSR_CURVE_LABELS` (refs #889), because
#: a second map here was one more thing to keep equal by hand. The cell in
#: `test_siem_export_pack_signing_1402.py` still holds the two key sets equal, so the day the accepted
#: list grows this refuses to be the stale half.
_LEAF_CURVES = CURVE_OBJECTS


def capture_export_anchor(ca: CAManager) -> ExportAnchor:
    """Read the CA certificate out for the pack. Reading is the whole act — nothing is chmod'd.

    `get_ca_cert_pem` reads the file the deployment already publishes at `0644` inside a `0700`
    directory; the copy-out that `O1473` places here deliberately does not need, and must not cause, a
    mode change anywhere (drafter §6: the directory guards `ca.key` and keeps doing it).
    """
    pem = ca.get_ca_cert_pem()
    cert = load_pem_x509_certificate(pem)
    return ExportAnchor(cert_pem=pem, cert=cert, sha256=CAManager.compute_fingerprint(cert))


def capture_export_revocations(
    ca: CAManager,
    db_session: Any,
    *,
    settings: SiemExportSignSettings | None = None,
    now: datetime | None = None,
    max_entries: int | None = None,
) -> RevocationCapture:
    """Mint the pack's CRL once, and refuse rather than capture a partial answer.

    The cap is `MAX_CRL_ENTRIES`, the shipped served-population ceiling (#337), defined once in `ca.py`
    (iid 876) and read here through the route's re-export. It is deliberately NOT an operator key: raising
    it here would let a pack assert completeness over a population the deployment's own CRL endpoint
    refuses to serve, which is a second ceiling beside the ruled one rather than a setting under it.

    The read is `generate_crl`'s own, at `cap + 1`, and this function does not pre-fetch. That is
    deliberate twice over. (1) `CAManager.generate_crl` runs its self-queried fetch inside
    `revocation_read.bounded_read` (`ca.py:758`, #656 site 1), which is the ruled posture for reading
    `executor_cert_revocations`: a held `ACCESS EXCLUSIVE` there refuses inside the lock deadline
    instead of parking the single core event loop, which is the #603 AC1 freeze shape. A pre-fetched
    `revocations=` hand-off — the form #337 ruled for the SHARED endpoint's ETag pairing — would step
    around that seam for a caller that has no ETag to pair, and a pack build on a busy core would
    reproduce the freeze the seam exists to end. (2) The population is then counted from the DER the CA
    actually signed, so the number the manifest states and the list the pack carries are the same
    reading, which is the #337 law kept for the artifact instead of borrowed from the endpoint.

    `cap + 1` is the pack's discriminant: a list that long proves history exists past the ceiling, and
    absence from a truncation is not absence of revocation, so the pack is refused and nothing is embedded.
    Since #688 the mint adds its own discriminant one row further — a population past `cap + 1` makes
    `generate_crl` RAISE instead of signing — and this road catches that refusal and answers in its own
    words, so the pack's voice at the ceiling is unchanged. A lock-deadline refusal propagates as
    `RevocationReadUnavailable` — no pack, no partial claim.
    """
    from .ca import CRLPopulationExceedsCeiling
    from .routes.executors import MAX_CRL_ENTRIES

    cap = MAX_CRL_ENTRIES if max_entries is None else max_entries
    window = (settings or SiemExportSignSettings.from_env()).capture_window_seconds
    # The label is set here rather than passed down, because `generate_crl` opens the seam itself and
    # reads the surrounding scope: this is the one caller of it on the pack road (F-1826-e).
    try:
        with for_site(SIEM_EXPORT_PACK_MINT_SITE):
            der = ca.generate_crl(db_session, max_entries=cap + 1)
    except CRLPopulationExceedsCeiling as e:
        # #688: the mint itself refuses a population larger than its ceiling — past `cap + 1` there is
        # no signed list to count, so the pack's refusal speaks FOR the mint's refusal and keeps this
        # road's own words (R-2943 cl.1: the caller receives the close's refusal verbatim, in the pack's
        # voice, with the ruled sentence intact).
        raise ValueError(
            f"export pack refused: the revocation population is larger than the {cap}-entry ceiling the "
            "CA signs by, so no CRL was signed and none would be a truncation — and absence from a "
            "truncation is not absence of revocation (leg 1822 §1.1; #688: the mint refuses past its "
            "ceiling). This is a ceiling on the artifact, not a knob: the pack either states the whole "
            "population or states nothing."
        ) from e
    crl = load_der_x509_crl(der)
    if len(crl) > cap:
        raise ValueError(
            f"export pack refused: the CA signed a CRL listing {len(crl)} serials against the {cap}-entry "
            "ceiling, so the population is larger than a pack may carry and the list would be a "
            "truncation — and absence from a truncation is not absence of revocation (leg 1822 §1.1). "
            "This is a ceiling on the artifact, not a knob: the pack either states the whole population "
            "or states nothing."
        )
    last_update = crl.last_update_utc
    if last_update.tzinfo is None:
        last_update = last_update.replace(tzinfo=UTC)
    instant = now or datetime.now(UTC)
    if instant - last_update > timedelta(seconds=window):
        raise ValueError(
            f"export pack refused: the captured CRL is {instant - last_update} old, past the "
            f"{window}-second window, and a stale list embedded as current is the defaulting this build "
            "refuses rather than works around (leg 1822 §1.2, the same law "
            "REVOCATION_SNAPSHOT_MAX_AGE_SECONDS states)."
        )
    return RevocationCapture(der=der, crl=crl, last_update=last_update, population_count=len(crl))


def mint_ephemeral_signing_leaf(ca: CAManager, *, anchor_generation: int) -> EphemeralSigningLeaf:
    """One keypair and one leaf for one pack, issued under the CA path the product already has.

    `sign_csr` is the existing issuance under the deployment CA (`O1384` = A — no sub-CA, no new key
    class), so the leaf arrives with that path's 30-day validity and executor-plane EKU. Both are named
    as findings in the leg 1825 report rather than quietly accepted: a pack leaf that carries
    clientAuth/serverAuth is the shipped path's shape, and changing that shape is a ruling, not an edit
    a builder makes on the side.

    The private half never leaves this process: it is never serialized, never written to a file, and no
    argument on this function would ask for either.
    """
    # `bool` is an `int` subclass, so `True` would otherwise mint as generation 1 while
    # `verify_export_pack_at_T` refuses a boolean `anchor_generation` outright: the build side and the
    # verifier side must state the same rule, or a pack ships that cannot be verified.
    if isinstance(anchor_generation, bool) or not isinstance(anchor_generation, int) or anchor_generation < 1:
        raise ValueError(f"anchor_generation must be an integer >= 1, got {anchor_generation!r}")
    cn = f"{PACK_LEAF_CN_PREFIX}-g{anchor_generation}"
    key = ec.generate_private_key(mint_curve())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, cn)]))
        .sign(key, hashes.SHA256())
    )
    leaf = ca.sign_csr(csr, cn, crl_url=None)
    return EphemeralSigningLeaf(der=leaf.public_bytes(serialization.Encoding.DER), cert=leaf, _key=key)


def sign_export_pack(
    *,
    ca: CAManager,
    db_session: Any,
    fetch: Any,
    out_dir: Path | str,
    anchor_generation: int,
    actor_user_id: str | None,
    selected_classes: tuple[str, ...] = DEFAULT_SELECTED_CLASSES,
    first_id: int | None = None,
    last_id: int | None = None,
    environ: Mapping[str, str] | None = None,
    settings: SiemExportSignSettings | None = None,
    now: datetime | None = None,
    ledger_ceiling: int | None = None,
    render_bound_id: int | None = None,
) -> dict[str, Any]:
    """Render, capture, sign, destroy — in that order, all at close.

    `actor_user_id` is REQUIRED (`R-3137` C4, ruled at the lead pen): the issuance row is a `security`
    disclosure and it names the officer who ordered the pack, so no caller may reach the mint without
    stating whose request this is. A defaulted actor is how the seam stays reachable without an identity.
    Pass the value the door handed the route (`auth_user.get("user_id")`), carried down by
    `siem_export_pack_surface.build_export_pack`; `None` is permitted only where the shipped writer
    permits it for every lifecycle event (the migration-022 convention), never because a caller skipped it.

    `ledger_ceiling` is the highest `audit_events.id` the capture saw, read by the caller on the SAME
    `db_session` this call mints its CRL on (`siem_export_pack_surface.ledger_ceiling`, `#824`). Left at
    its default it is stated as JSON `null`, which on the shipped road means exactly one thing — the
    ledger held no rows at capture — because the road always reads it; a hand-built pack that never read
    a ledger would have to say so itself, and no cell in this repo does that.

    The leaf is minted BEFORE the CRL so the capture instant `T` (the CRL's own `lastUpdate`) is never
    earlier than the leaf's `notBefore`; both are DER-second precision and monotonic, so a verifier that
    replays at `T` cannot catch the leaf as "not yet valid" by an artifact of ordering.

    `render_bound_id` is the id the walk stops AT, stated separately from `ledger_ceiling` because after
    `R-3137` C4 this call writes a ledger row of its own and an open-ended walk would fetch it into the
    pack's own span. The shipped surface passes the ceiling it read before the mint — `0` when the ledger
    held nothing, since "no id existed" bounds the walk below every id — and a hand-built caller that
    supplies neither leaves the walk open, which is the pre-1997 posture. The road that supplies
    `last_id` alone is bounded by that ask, so a pack can still reach its own row there; no shipped
    caller takes it, since the surface always states a bound. `requested_last_id` in the
    manifest is unaffected: the echo states the ASK, this states the bound (`R-2950`).

    Returns the manifest it signed. The signature is detached, over exactly
    `export_pack_manifest_bytes(manifest)`, and lands as `manifest.sig` at the pack's own mode.

    The ephemeral half is destroyed on EVERY road out of this call, not only the success and
    failed-write roads: see the `try` below, which opens before the mint (F-1826-a).
    """
    dest = Path(out_dir)
    anchor = capture_export_anchor(ca)
    # The bound the walk takes: the SMALLER of the caller's `last_id` and the bound the caller read before
    # the mint. The ask alone is not a bound -- on the caller-supplied `last_id` road it can sit at or above
    # the id this seam is about to write, which would pull the issuance row into its own pack (F-1, leg 2000
    # review). The pre-mint bound is the one that excludes it. `None` only for a hand-built caller that
    # supplied neither, where the walk stays open exactly as it was before this leg. `requested_last_id` in
    # the manifest still echoes the ASK verbatim (`R-2950`, no clamp on the stated span).
    stated = [bound for bound in (last_id, render_bound_id) if bound is not None]
    render_last_id = min(stated) if stated else None
    # The `try` opens BEFORE the mint, not around the write. The leaf exists from the moment
    # `mint_ephemeral_signing_leaf` returns, and three roads after that raise out of this function — the
    # over-ceiling and stale-capture refusals in `capture_export_revocations` and anything `render_export_pack`
    # refuses for (both tripwires, the artifact-name checks, the ruled-key collision). A `finally` bolted to
    # the signature write alone leaves the private half of a live keypair reachable past every one of those
    # refusals, which is the long-lived-key class O1384 and O1373 both refuse. `leaf is None` keeps a mint
    # that itself raised from turning into a NameError inside the teardown and hiding the real reason.
    leaf: EphemeralSigningLeaf | None = None
    try:
        leaf = mint_ephemeral_signing_leaf(ca, anchor_generation=anchor_generation)
        # `R-3137` road B, leg 1997 C4: the issuance record is written HERE, at the mint seam, not after the
        # render. The reason is coverage. `capture_export_revocations` and `render_export_pack` both refuse
        # (over-ceiling, stale capture, dropped buffer, the tripwires), and a leaf that was minted and then
        # met by a refusal was still minted — recording it only on the success road would leave the refusal
        # roads holding a key with no trace of it, which is the hole road B exists to close. The sibling
        # `export_pack_refused` already fires on those roads, so the pair is symmetric: minted, and refused.
        #
        # Self-inclusion is excluded by the BOUND, not by moving this write later. `iter_id_range` stops only
        # on a supplied `last_id` (`siem_export_pack.py:233`), so an open walk would fetch this very row into
        # the pack's own span; the ceiling the caller already read at `siem_export_pack_surface.py:268` —
        # before the mint, before this insert, same session — is the bound that keeps it out. The posture is
        # the one `test_the_stated_ceiling_excludes_the_disclosure_row_the_pack_itself_writes` holds for the
        # build row: a pack must not count rows this request wrote. `requested_last_id` is echoed as given
        # (`R-2950`, no clamp on the STATED span); only the walk is bounded.
        audit_lifecycle(
            db_session,
            EXPORT_PACK_LEAF_ISSUED,
            actor_user_id,
            {
                "serial": canonical_serial(leaf.cert.serial_number),
                "not_after": utc_iso(leaf.cert.not_valid_after_utc),
                "anchor_generation": anchor_generation,
                "pack_dir": dest.name,
                # The bound this build renders under, so a reader can reconcile the pack's span against the
                # row this call just wrote and see that it is outside it. Value-free: ids and a count.
                "render_bound_id": render_last_id,
                "ledger_ceiling_at_capture": ledger_ceiling,
            },
        )
        # The row COMMITS here, in the caller's session, and that is the whole of `R-3137`'s claim. The
        # shipped writer only `db.add()`s (`audit_lifecycle.py:379`), so the record would be durable only
        # if some LATER write in the same session committed — and the route maps exactly two roads that do
        # (`ValueError` at `routes/admin.py:2726`, `RevocationReadUnavailable` at `:2718`, both through
        # `_export_pack_refusal`, which commits at `:2491`). The dropped-buffer refusal raises
        # `RuntimeError` (`siem_export_pack.py:323`), which no arm catches: it escapes the route and
        # `get_db` rolls the session back (`dependencies.py:101-103`), taking the mint record with it. A
        # mapped-arm list is closed only until the next raise class appears, so the seam commits instead
        # of the route growing an `except`. Nothing else is pending on this session at this point: the
        # ceiling read and the walk are SELECTs, and the route's own `export_pack_built` row is written
        # AFTER the build returns — `test_nothing_else_is_pending_on_the_session_at_the_seam` holds that
        # as a measurement, not as a sentence here.
        db_session.commit()
        capture = capture_export_revocations(ca, db_session, settings=settings, now=now)

        manifest = render_export_pack(
            fetch=fetch,
            out_dir=dest,
            selected_classes=selected_classes,
            first_id=first_id,
            last_id=render_last_id,
            environ=environ,
            artifacts=ExportArtifacts(
                files={ANCHOR_FILE: anchor.cert_pem, CRL_FILE: capture.der, LEAF_FILE: leaf.der},
                manifest={
                    "anchor_cert_sha256": anchor.sha256,
                    "anchor_generation": anchor_generation,
                    "capture_instant": utc_iso(capture.last_update),
                    "crl_sha256": capture.sha256,
                    "crl_last_update": utc_iso(capture.last_update),
                    "revoked_population": capture.population_count,
                    "revoked_population_complete": True,
                    # Leg 1858: disclosure fields so a signed pack states what it left out.
                    # withheld-by-policy and lost-in-transit are distinguishable from the manifest.
                    "selected_classes": list(selected_classes),
                    "omitted_classes": [c for c in EVENT_CLASSES if c not in selected_classes],
                    # `#824`, three more stated facts, added beside the ruled keys and covered by the
                    # signature because the signature covers this object. A span is echoed AS REQUESTED —
                    # no clamp, no rewrite, and no substitution of the pack's own rendered bounds, which is
                    # what makes "nothing here" answerable: beside `ledger_ceiling_at_capture` the reader
                    # can tell an empty range inside the ledger from a range the ledger never reached.
                    "requested_first_id": first_id,
                    "requested_last_id": last_id,
                    "ledger_ceiling_at_capture": ledger_ceiling,
                },
            ),
        )
        write_pack_signature(dest, leaf.sign(export_pack_manifest_bytes(manifest)))
    finally:
        # Destroyed at close whatever the road out was: refusal, failed write, or success. The module holds
        # the only reference and drops it.
        if leaf is not None:
            leaf.destroy()
    return manifest


def verify_export_pack_at_T(
    pack_dir: Path | str,
    *,
    trusted_anchor_sha256: str,
) -> list[str]:
    """Every way this pack fails, read from pack bytes plus the one fingerprint the auditor holds.

    The manifest also states `selected_classes`, `omitted_classes`, and `row_count` per class file, so a
    reader can tell a policy omission from a delivery loss without opening the class files. Leg 1858.

    Returns a list of refusals; empty means the pack verified. Runs offline, as a non-root reader, and
    touches no path outside `pack_dir` — there is no CA directory, no database and no socket on this
    road, which is the whole point of capture-at-close.

    The order is deliberate: integrity first (the digest walk, so nothing below is read out of a
    tampered file), then the anchor comparison (trust), then validity at `T`, then the signature
    (which is only meaningful once the key that made it is known to be the pinned one).
    """
    root = Path(pack_dir)
    problems: list[str] = list(verify_export_pack(root))
    if problems:
        return problems  # nothing below is trustworthy until the bytes match their declared digests

    manifest = read_manifest(root)
    missing = [f for f in ANCHORED_MANIFEST_FIELDS if f not in manifest]
    if missing:
        return [f"manifest omits the anchored fields {missing} — an unsigned or unanchored pack is refused"]

    if not (root / MANIFEST_SIGNATURE_NAME).is_file():
        # Returned, not just appended (F-1826-f). The signature read below is unconditional, so appending
        # this refusal and walking on raised FileNotFoundError out of a function whose whole contract is a
        # list of refusals — and the digest walk cannot catch it first, because `verify_export_pack`
        # subtracts this one name from the present set and no `files[]` entry can name it. Same posture as
        # the missing-anchor-fields road above: an anchored pack that carries no signature has nothing left
        # for the remaining checks to mean, and the auditor gets the reason rather than a traceback.
        return [f"{MANIFEST_SIGNATURE_NAME}: an anchored pack carries no detached signature"]

    # -- the anchor: compared, never merely possessed ------------------------------------------------
    anchor_pem = (root / ANCHOR_FILE).read_bytes()
    anchor_cert = load_pem_x509_certificate(anchor_pem)
    anchor_sha = CAManager.compute_fingerprint(anchor_cert)
    if anchor_sha != manifest["anchor_cert_sha256"]:
        problems.append(
            f"anchor_cert_sha256: the manifest declares {manifest['anchor_cert_sha256']!r} and the "
            f"embedded certificate is {anchor_sha!r}"
        )
    if anchor_sha != trusted_anchor_sha256:
        # The fail-closed negative the drafter §5 requires: a pack carrying somebody else's perfectly
        # valid CA does not verify, however well its own pieces agree.
        problems.append(
            f"anchor mismatch: the embedded CA certificate hashes to {anchor_sha!r}, not to the "
            f"published fingerprint {trusted_anchor_sha256!r}. Possession establishes nothing; the "
            "fingerprint recorded out-of-band is the anchor (drafter §1)."
        )
    if not isinstance(manifest["anchor_generation"], int) or isinstance(manifest["anchor_generation"], bool):
        problems.append(f"anchor_generation: {manifest['anchor_generation']!r} is not an integer generation")

    # -- the capture instant: one source, and historic rather than live ----------------------------
    try:
        instant = datetime.fromisoformat(str(manifest["capture_instant"]))
        if instant.tzinfo is None or instant.tzinfo.utcoffset(instant) is None:
            problems.append(f"capture_instant: {manifest['capture_instant']!r} is not offset-aware (root §13)")
            return problems
    except ValueError:
        problems.append(f"capture_instant: {manifest['capture_instant']!r} does not parse")
        return problems

    crl = load_der_x509_crl((root / CRL_FILE).read_bytes())
    last_update = crl.last_update_utc if crl.last_update_utc.tzinfo else crl.last_update_utc.replace(tzinfo=UTC)
    if utc_iso(last_update) != manifest["crl_last_update"] or utc_iso(last_update) != utc_iso(instant):
        problems.append(
            f"capture instant {manifest['capture_instant']!r} does not match the embedded CRL's own "
            f"lastUpdate {utc_iso(last_update)!r} — a claim and its evidence must be one reading"
        )
    if hashlib.sha256((root / CRL_FILE).read_bytes()).hexdigest() != manifest["crl_sha256"]:
        problems.append("crl_sha256 disagrees with the embedded CRL")
    if manifest.get("revoked_population_complete") is not True:
        problems.append("the pack does not assert its revocation population is complete")
    if not _crl_signature_verifies(crl, anchor_cert):
        problems.append("the embedded CRL is not signed by the pinned anchor")
    if len(crl) != manifest["revoked_population"]:
        problems.append(
            f"revoked_population declares {manifest['revoked_population']} but the embedded CRL lists {len(crl)}"
        )

    # -- the leaf: valid AT T, issued by the pinned anchor, and not revoked at T --------------------
    leaf = load_der_x509_certificate((root / LEAF_FILE).read_bytes())
    not_before = leaf.not_valid_before_utc
    not_after = leaf.not_valid_after_utc
    if not (not_before <= instant < not_after):
        problems.append(
            f"the signing leaf is not valid at the capture instant {utc_iso(instant)} "
            f"(leaf runs {utc_iso(not_before)} .. {utc_iso(not_after)})"
        )
    anchor_not_after = anchor_cert.not_valid_after_utc
    if anchor_not_after.tzinfo is None:
        anchor_not_after = anchor_not_after.replace(tzinfo=UTC)
    if instant >= anchor_not_after:
        problems.append(f"the pinned anchor had expired by the capture instant {utc_iso(instant)}")
    if not _cert_signature_verifies(leaf, anchor_cert):
        problems.append("the embedded leaf does not chain to the pinned anchor")
    # `R-3137` road B, leg 1997 C5(7) — LABELLED, not silent. This arm is defense-in-depth and cannot fire
    # today, and the reason is a ruling rather than an oversight: `CAManager.generate_crl` (`ca.py:716`, the
    # `CAManager` copy, not the admin twin at `:1446`) builds its list from `ExecutorCertRevocation`, and the
    # pack leaf is deliberately never written there — putting it there is the revocation-lookup widening
    # `R-3137` stop list 3 refuses, and it is how road B would drift into the rejected road D. The issuance
    # record this leg adds (`export_pack_leaf_issued`, a lifecycle ledger row) states that the key was minted
    # and that its private half was destroyed at close; it does not make the leaf revocable, and it must not
    # be read as doing so. Expired is not revoked: `EXECUTOR_VALIDITY_DAYS = 30` ends this key's life on its
    # own, and a verifier five years out tells the two apart from that pair of facts, not from this CRL.
    if crl.get_revoked_certificate_by_serial_number(leaf.serial_number) is not None:
        problems.append(f"the signing leaf (serial {leaf.serial_number:x}) is revoked in the captured CRL")

    # -- the signature over the manifest's canonical bytes -----------------------------------------
    signature = (root / MANIFEST_SIGNATURE_NAME).read_bytes()
    try:
        leaf.public_key().verify(signature, export_pack_manifest_bytes(manifest), ec.ECDSA(hashes.SHA256()))
    except Exception as exc:
        problems.append(f"the detached signature does not verify over the manifest bytes: {type(exc).__name__}")

    return problems


def _crl_signature_verifies(crl: x509.CertificateRevocationList, issuer: x509.Certificate) -> bool:
    """Does this CRL carry the pinned anchor's signature? Fail closed on any miss, saying which miss.

    The same two key-shape branches as the shipped leaf check
    (`middleware/auth.py::_cert_signature_verifies`), on the CRL's own `tbs_certlist_bytes`: the leaf
    check is imported, not restated, and this half exists only because that helper is written for
    certificates and a CRL's signed region is a different object.

    Both denials still answer `False` — failing closed is the direction — but they used to answer it
    through the same silent `return False`, so an anchor whose key family this check does not verify was
    indistinguishable in the log from an anchor that signed something else (refs #889, with the companion issue
    filed under leg 2321). Each branch now names its own reason at the level the surrounding capture code
    already uses.
    """
    try:
        public_key = issuer.public_key()
    except Exception as exc:
        logger.warning("CRL anchor key unreadable (%s: %s) — refusing the CRL", type(exc).__name__, exc)
        return False
    if not is_accepted_key_family(public_key, ANCHOR_KEY_FAMILIES):
        logger.warning(
            "CRL anchor key type %s is not a family this check verifies — refusing the CRL",
            type(public_key).__name__,
        )
        return False
    try:
        if isinstance(public_key, ec.EllipticCurvePublicKey):
            public_key.verify(crl.signature, crl.tbs_certlist_bytes, ec.ECDSA(crl.signature_hash_algorithm))
            return True
        if isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(crl.signature, crl.tbs_certlist_bytes, padding.PKCS1v15(), crl.signature_hash_algorithm)
            return True
    except Exception as exc:
        logger.warning(
            "CRL signature does not verify over the pinned anchor (%s) — refusing the CRL", type(exc).__name__
        )
        return False
    return False
