# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Attestation enforcement: the strict-mode allowlist (queue #2 leg 2, #1).

The posture is ruled, not designed here (R-3335 adopted the drafter's answer to
O1817; R-3336 fixed the polarity): `open` is the shipped default and
records-and-accepts, which is what leg 1 shipped; `strict` is the enterprise posture,
opt-in per deployment, and refuses at ENROLLMENT with the refusal channel named. No
credential that is already enrolled is ever re-checked or locked out — the check runs
once, inside `finish_registration`, and the store keeps the record-only shape leg 1
built.

The list is the product. An allowlisted-AAGUID set and a pinned-root set are both
data files read from disk, never a vendor constant in code: widening the set is a
vetting act (add a line, drop a PEM in), not a code change. The FIDO metadata service
is never dialed — the offline mandate bars it as a runtime dependency — so roots
arrive as files an operator pins, by the intake rule in `attestation_roots/`.

`open` reads none of it. The trust files are parsed only when a deployment asks for
`strict`, so the shipped default cannot be broken by a malformed operator file, and a
YubiKey-class key enrolls under `open` whatever the set says.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from fido2.attestation.base import (
    AttestationVerifier,
    InvalidAttestation,
    InvalidSignature,
    UnsupportedType,
    UntrustedAttestation,
    verify_x509_chain,
)
from fido2.webauthn import AttestationObject, AuthenticatorData

logger = logging.getLogger(__name__)

#: The set that ships with the package. An operator directory adds to it; it never
#: replaces it, because a silent replacement would drop the vendor vetting with it.
BUNDLED_TRUST_DIR = Path(__file__).resolve().parent / "attestation_roots"

POSTURE_OPEN = "open"
POSTURE_STRICT = "strict"
POSTURES = (POSTURE_OPEN, POSTURE_STRICT)

#: The refusal channels. Each names a different door, so a correct rejection is
#: told apart from an accidental one in the record and not only in the refusal.
CHANNEL_FMT_NONE = "fmt_none"
CHANNEL_FMT_UNSUPPORTED = "fmt_unsupported"
CHANNEL_AAGUID_NOT_ALLOWED = "aaguid_not_allowed"
CHANNEL_UNTRUSTED_ROOT = "untrusted_root"
CHANNEL_INVALID_ATTESTATION = "invalid_attestation"
#: The SELF shape's own channel (the design's N3 row, leg 5231): a packed statement
#: with no certificate carries nothing to walk, and its AAGUID is self-reported by
#: the very key it claims to name — an allowlisted claim from that shape is not a
#: vetting act. Unverifiable, named as such, never as a root's name.
CHANNEL_UNVERIFIABLE = "unverifiable"
#: The loader's own channel (N10, verdict condition on the design): under strict
#: a trust set with zero parseable pinned roots is a wiring state, not a verdict
#: about the key — every enrollment is refused under THIS name, so the cell that
#: catches a broken roots wiring cannot pass unnoticed wearing a key's name.
CHANNEL_NO_PINNED_ROOTS = "no_pinned_roots"

AAGUID_FILE = "aaguids.txt"
ROOTS_SUBDIR = "roots"


class AttestationPolicyError(RuntimeError):
    """A declared trust file could not be read. Loud, never a silent skip."""


def canonical_aaguid(value: str | bytes) -> str:
    """One AAGUID, one shape: lowercase, hyphenated in the four-8-4-4-12 groups.

    The store writes this shape (leg 1 records `str(auth_data...aaguid)`), so an
    operator file may carry the bare hex, the hyphenated form, or either case and
    all three read as the same entry. A raw AAGUID — the object the parsed attestation
    carries — reads through its hex, which is the same 32 digits.
    """
    raw = value.hex() if isinstance(value, (bytes, bytearray)) else str(value)
    digits = raw.replace("-", "").replace(" ", "").strip().lower()
    if len(digits) != 32 or any(c not in "0123456789abcdef" for c in digits):
        raise AttestationPolicyError(f"not an AAGUID: {raw!r}")
    return f"{digits[0:8]}-{digits[8:12]}-{digits[12:16]}-{digits[16:20]}-{digits[20:32]}"


@dataclass(frozen=True)
class TrustSet:
    """What `strict` reads: allowlisted AAGUIDs, pinned roots, and where they came from."""

    aaguids: frozenset[str]
    roots: tuple[bytes, ...]
    sources: tuple[str, ...]

    @property
    def empty(self) -> bool:
        return not self.aaguids and not self.roots


class _PinnedRootVerifier(AttestationVerifier):
    """The library's verifier over OUR roots.

    `ca_lookup` answers with the one pinned root that completes the statement's
    chain, or None — which the library reports as `UntrustedAttestation`. A path
    with no certificate in it is no chain to vouch for at all (the library's
    one-cert chain check is vacuous on an empty path — see the guard below), and
    the SELF shape that presents one is refused earlier and by name, in `check()`.
    """

    def __init__(self, roots: tuple[bytes, ...]) -> None:
        super().__init__()
        self._roots = roots

    def ca_lookup(self, attestation_result: object, auth_data: AuthenticatorData) -> bytes | None:
        path = list(attestation_result.trust_path)  # type: ignore[attr-defined]
        if not path:
            # An empty trust path is no chain: verify_x509_chain([root]) on a
            # one-cert chain returns clean without walking (base.py's `while
            # certs:` loop never runs), so matching a root here would vouch any
            # statement carrying no certificate. Refuse the shape; check() names
            # it under `unverifiable` before reaching here — this guard is the
            # invariant under that name.
            return None
        for root in self._roots:
            try:
                verify_x509_chain(path + [root])
            except (InvalidAttestation, ValueError):
                continue
            return root
        return None


class AttestationPolicy:
    """The posture, the list, and the one question strict asks at enrollment.

    `check` returns None for "this statement passes" and the refusal channel
    otherwise; it never raises at a caller and never mutates a counter.
    """

    def __init__(
        self,
        posture: str = POSTURE_OPEN,
        *,
        trust_dir: str | None = None,
        bundled_dir: Path | None = None,
    ) -> None:
        if posture not in POSTURES:
            raise AttestationPolicyError(f"posture must be one of {', '.join(POSTURES)}")
        self.posture = posture
        self.trust_dir = Path(trust_dir) if trust_dir else None
        self.bundled_dir = bundled_dir if bundled_dir is not None else BUNDLED_TRUST_DIR
        self._trust: TrustSet | None = None

    @property
    def strict(self) -> bool:
        return self.posture == POSTURE_STRICT

    def trust(self) -> TrustSet:
        """Read the set, once per process, from the bundled directory and the operator's.

        A file that cannot be read stops the boot naming the file: an operator who
        declared a trust directory and handed us an unreadable one gets told, not a
        posture that quietly enforces less than it was asked to.
        """
        if self._trust is not None:
            return self._trust
        aaguids: set[str] = set()
        roots: list[bytes] = []
        sources: list[str] = []
        for directory in (self.bundled_dir, self.trust_dir):
            if directory is None:
                continue
            aaguids |= self._read_aaguids(directory)
            roots.extend(self._read_roots(directory))
            sources.append(str(directory))
        self._trust = TrustSet(frozenset(aaguids), tuple(roots), tuple(sources))
        if self._trust.empty:
            logger.info(
                "the attestation trust set is empty; under strict posture every enrollment "
                "is refused until AAGUIDs and pinned roots are added (%s)",
                ", ".join(sources) or "no trust directory configured",
            )
        return self._trust

    def _read_aaguids(self, directory: Path) -> set[str]:
        path = directory / AAGUID_FILE
        if not path.is_file():
            return set()
        found: set[str] = set()
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            entry = line.split("#", 1)[0].strip()
            if entry:
                found.add(canonical_aaguid(entry))
        return found

    def _read_roots(self, directory: Path) -> list[bytes]:
        root_dir = directory / ROOTS_SUBDIR
        if not root_dir.is_dir():
            return []
        found: list[bytes] = []
        for path in sorted(root_dir.glob("*.pem")):
            try:
                cert = x509.load_pem_x509_certificate(path.read_bytes())
            except (ValueError, OSError) as e:
                raise AttestationPolicyError(f"pinned root is not a readable PEM: {path}") from e
            found.append(cert.public_bytes(Encoding.DER))
        return found

    def check(
        self,
        attestation: AttestationObject,
        aaguid: str | bytes,
        client_data_hash: bytes,
    ) -> str | None:
        """None when the statement passes; otherwise the channel that refused it.

        Under `open` — the shipped default — this is a no-op by construction: the
        posture is the only thing read, no trust file is opened, and the record-
        and-accept behavior leg 1 shipped is what the caller gets.
        """
        if not self.strict:
            return None
        if attestation.fmt == "none":
            # A stripped or unasked statement carries no vendor evidence to check.
            return CHANNEL_FMT_NONE
        trust = self.trust()
        if not trust.roots:
            # N10, fail-closed: zero parseable pinned roots across the bundled and
            # operator directories is not "no opinion about this key" — it is the
            # trust decision itself missing. Refuse every enrollment loudly under
            # its own channel, never a silent open and never a partial verdict.
            # An unreadable file never reaches here: it stopped the boot in
            # trust() already. This is the one cell a broken roots wiring would
            # otherwise pass unnoticed.
            return CHANNEL_NO_PINNED_ROOTS
        if canonical_aaguid(aaguid) not in trust.aaguids:
            return CHANNEL_AAGUID_NOT_ALLOWED
        if attestation.fmt == "packed" and not attestation.att_stmt.get("x5c"):
            # The SELF shape (design §2/§4 N3, leg 5231): no certificate to walk,
            # and the AAGUID is self-reported by the very key it claims to name —
            # an allowlisted claim from this shape is circular, so the membership
            # gate cannot vouch it. An unverifiable key is not a vendor-proven
            # key; the refusal names that, not a root's name.
            return CHANNEL_UNVERIFIABLE
        try:
            _PinnedRootVerifier(trust.roots).verify_attestation(attestation, client_data_hash)
        except UnsupportedType:
            return CHANNEL_FMT_UNSUPPORTED
        except UntrustedAttestation:
            return CHANNEL_UNTRUSTED_ROOT
        except InvalidSignature:
            return CHANNEL_INVALID_ATTESTATION
        except InvalidAttestation:
            return CHANNEL_INVALID_ATTESTATION
        return None
