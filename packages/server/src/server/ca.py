# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""CA (Certificate Authority) management for executor mTLS.

Generates CA key/cert during initialization and signs executor CSRs.
The CA keypair itself is minted on the product's one mint curve
(``core.utils.algorithm_policy.MINT_CURVE_NAME``, refs #889); a submitted CSR may carry any public
key on the accepted-curve list (``accepted_csr_curve_names()`` — P-256/P-384/P-521, refs #503
option A). Supports passphrase-based encryption for CA private key
storage.
"""

import hashlib
import logging
import os
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from core.utils import algorithm_policy
from core.utils.algorithm_policy import (
    MINT_CURVE_NAME,  # noqa: F401 — re-exported here beside the accepted list below; readers ask `server.ca`
    is_accepted_key_family,
    mint_curve,
    require_anchor_floor,
)
from core.utils.cert_serial import canonical_serial
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    PrivateFormat,
)
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from . import revocation_record
from .config import CASecurityConfig
from .revocation_read import bounded_read
from .utils.ca_key_probe import encrypted_key_is_parseable

logger = logging.getLogger("venya.ca")


class CAExistsError(RuntimeError):
    """CA keypair already exists on disk."""


# Certificate validity periods
CA_VALIDITY_DAYS = 3650  # 10 years
EXECUTOR_VALIDITY_DAYS = 30  # 30 days

# EKU for executor leaf certs. Dual-purpose: the leaf serves as a TLS client
# (registration/heartbeat toward core) AND a TLS server (relay listener :8443).
# This is the single source of truth — do not inline the OIDs elsewhere.
EXECUTOR_LEAF_EKU = [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]

# --- iid 842 / R-3171 road (iv): the SIEM sender's own issuance profile ---------------------------
#
# The core mints the credential it presents at a log sink. These three values are the whole profile and
# they are read nowhere else: one EKU constant and one lifetime constant, on the ADMIN_LEAF_EKU /
# sign_admin_csr precedent — the house form for "a leaf whose purpose is narrower than the executor's gets
# a constant and a method, not a new argument on sign_csr".

#: EKU for a sender leaf: CLIENT_AUTH only. `EXECUTOR_LEAF_EKU` carries SERVER_AUTH as well, and a sender
#: has no listener to authenticate as — that bit would let a minted leaf impersonate a core endpoint for no
#: reason the sender needs. The same least-privilege sentence the admin plane records beside ADMIN_LEAF_EKU.
SIEM_SENDER_EKU = [ExtendedKeyUsageOID.CLIENT_AUTH]

#: Validity of a sender leaf. 30 days is `R-3171` cl.2's own number held in its OWN constant: the value
#: coinciding with `EXECUTOR_VALIDITY_DAYS` is a choice, not a dependency, and moving the executor plane's
#: window must not quietly move the sender's. A cell proves it by patching the other constant.
SIEM_SENDER_VALIDITY_DAYS = 30

#: CN prefix of a sender leaf, on the pack leaf's `siem-export-pack-gN` grammar (`PACK_LEAF_CN_PREFIX` in
#: `siem_export_sign.py`): a distinct prefix on the SHARED `gN` generation suffix, so one inspection regex
#: parses pack leaves and sender leaves alike and a reader can still tell which family a leaf belongs to.
SIEM_SENDER_CN_PREFIX = "siem-sender"

# --- iid 848 road B / leg 2100: the sender's own issuing CA ---------------------------------------
#
# The collector's trust anchor is class-scoped: it admits the sender family and nothing else. While the
# deployment CA signed the sender leaf, an anchor that trusted the sender trusted every class that CA
# signs — executor, admin, pack (iid 842 road (iv)'s stated residual, `R-3171` cl.7). This CA signs ONE
# class — sender leaves, clientAuth-only — so the shipped collector example anchors on its public half
# (`siem-sender-ca.crt`) and an executor or pack leaf chains nowhere there. The private half never
# leaves the core's CA directory.

#: Names of the sender-issuing CA's files, inside the same 0700 CA directory as `ca.key`/`ca.crt`.
#: The directory is the backup unit (`docs/BACKUPS.md` item 4), so a deployment that backs up its CA
#: backs this pair up with it, under the same encrypted-at-rest rule and the same passphrase.
SIEM_SENDER_CA_KEY_NAME = "siem-sender-ca.key"
SIEM_SENDER_CA_CERT_NAME = "siem-sender-ca.crt"

#: CN of the sender-issuing CA, on the "Venya Root CA" / "Venya Admin CA" grammar, so an operator
#: reading an anchor file names which CA it is without opening the product's docs.
SIEM_SENDER_CA_CN = "Venya SIEM Sender CA"

#: Validity of the sender-issuing CA: the CA class's own number (10 years, like `ADMIN_CA_VALIDITY_DAYS`
#: and `CA_VALIDITY_DAYS` — a choice, not a shared constant). The 30-day window belongs to the LEAF
#: (`SIEM_SENDER_VALIDITY_DAYS`); the anchor outlives every leaf under it, so a collector's anchor file
#: is a copy-once thing, not a re-copy every month.
SIEM_SENDER_CA_VALIDITY_DAYS = 3650

# Accepted CSR public-key curves. The NAMED curve set the gate enforces lives in
# ``core.utils.algorithm_policy.ALLOWED_CSR_CURVE_NAMES`` (refs #892): acceptance reads that list,
# never the presence of a name in a map. This dict carries the human LABELS the hint text uses, and
# its keys are pinned to the policy's named set by the SSOT cell, so the two cannot drift apart.
# Both CAManager.sign_csr (the vault) and
# routes/executors.validate_csr_key_strength (the promise the registration
# endpoint makes in its 400 text) read accepted_csr_curve_names(), so the two
# cannot drift apart either.
ACCEPTED_CSR_CURVE_LABELS: dict[str, str] = {
    "secp256r1": "P-256",
    "secp384r1": "P-384",
    "secp521r1": "P-521",
}

#: What the CA SIGNS for, beside what the product MINTS on and the key families it accepts (refs #889).
#: The three live in ``core.utils.algorithm_policy`` because the executor mints keys too and depends on
#: ``core``, not on this package; they are re-exported here so the promise above and the algorithm it is
#: about are read in one place. A cell holds ``MINT_CURVE_NAME`` to be one of the names in
#: ``ACCEPTED_CSR_CURVE_LABELS``, so an edit that mints something this CA will not sign cannot pass.


def accepted_csr_curve_names() -> tuple[str, ...]:
    """Return the curve names a CSR public key may use — the policy's named allowed set (refs #892).

    Read at CALL time from the policy module, so the named list is the only place the set exists
    and a cell that moves the list moves every reader with it.
    """
    return algorithm_policy.ALLOWED_CSR_CURVE_NAMES


def siem_sender_cn(anchor_generation: int) -> str:
    """The CN a sender leaf carries for one roster generation (`siem-sender-gN`).

    One home for the grammar, beside the pack leaf's `PACK_LEAF_CN_PREFIX` shape, so an inspector that
    parses one parses both: the prefix names the family, the shared `gN` suffix the generation.
    """
    return f"{SIEM_SENDER_CN_PREFIX}-g{anchor_generation}"


def _sender_leaf_curve() -> ec.EllipticCurve:
    """The curve a sender keypair is generated on: the product's mint curve (#889).

    Kept as its own name because the sender's callers read it, but it is no longer its own choice: it
    asks the one place that answers "which curve do we mint on", so it carries no second copy of the
    curve map and cannot drift from the four other mints in this file.
    """
    return mint_curve()


def csr_curve_hint() -> str:
    """Return the actionable text naming every curve the CA accepts.

    Built from the same dict the signer checks, so the wording can never
    advertise a list that differs from the one the vault enforces.
    """
    labels = [f"{ACCEPTED_CSR_CURVE_LABELS[name]} ({name})" for name in accepted_csr_curve_names()]
    if len(labels) == 1:
        joined = labels[0]
    else:
        joined = ", ".join(labels[:-1]) + ", or " + labels[-1]
    return f"Use ECDSA {joined}."


# --- #573: the passphrase LENGTH floor, CA plane (carrier features/passphrase-length-floor-n15.md) ---
#
# Ruled wording, verbatim: "Deny whitespace-only passphrases and enforce a
# proper length passcode." The whitespace half shipped in #554; this is the length half,
# ruled from the research in wave14-specs-20261009/passphrase-length-flash3-s84.md and
# counted in Unicode CODE POINTS on the decoded string before any encode (NIST SP
# 800-63B-4 counts each code point as one character, so an accented phrase is never
# measured by its UTF-8 byte length).
#
# The FLOOR is enforced; the CEILING is only STATED. Research clause C2 requires verifiers
# to PERMIT at least 64 characters, and the approved wording of this clause asks
# for a plain statement of the 64-character supported maximum — no code path here refuses
# a longer passphrase, so MAX_PASSPHRASE_CODE_POINTS exists to interpolate that sentence
# and for no other reason.
MIN_PASSPHRASE_CODE_POINTS = 15  # inclusive: 15 passes, 14 refuses
MAX_PASSPHRASE_CODE_POINTS = 64  # stated in the refusal text; never a refusal door

# --- iid 876: the CRL served-population ceiling, kept at one home ------------------------------------
#
# The number was born on the CRL route (#337) and two more copies of it settled in as `generate_crl`
# defaults, one per CA class. Three literals for one rule is how a bump reaches the served face and
# stays behind on the pack face: `siem_export_sign.capture_export_revocations` reads ONE row past this
# ceiling on purpose, so a pack can tell a whole population from a truncation, and if the two faces were
# capped by different numbers the pack's completeness claim would describe a ceiling the route no longer
# obeys. It lives on the CA side because both `generate_crl` faces and the route need the same value and
# `ca.py` does not import from `routes/`; the route re-exports the name so its #337 callers are unchanged.
#
# This caps the CRL artifact only. The revocation RECORD is never capped by count — the sentence in
# `revocation_record.py` and R-3189 cl.3 (iid 688) hold that boundary, and this line does not move it.
MAX_CRL_ENTRIES = 1000

# --- #688: what happens AT the ceiling — refuse rather than omit ------------------------------------
#
# The ceiling above is a memory-and-latency bound on a PUBLIC, unauthenticated artifact; raising it
# would be "a later date on the same curve" (iid 688's own words against a number fix), and a served
# CRL must never hand a consumer a list that silently lacks the oldest revocations: absence from a
# truncation is not absence of revocation. So every CRL fetch surface obeys ONE rule — read one row
# PAST the ceiling, and if that row comes back the population is larger than the artifact can state
# truthfully and the surface REFUSES with the sentence below instead of serving a truncation. The
# export-pack face has carried this law since leg 1822 ("the pack either states the whole population
# or states nothing"); this extends the same rule to the served and dialed CRL, where a mixed shape
# across sites would be the defect class returning.
CRL_CEILING_EXCEEDED_DETAIL = (
    "CRL refused: the revocation population is larger than this artifact's ceiling, and a CRL "
    "either states the whole population or states nothing — absence from a refused list is not "
    "absence of revocation. The core's own membership gate still reads the whole population; what "
    "is refused here is a partial list."
)


class CRLPopulationExceedsCeiling(ValueError):
    """The revocation population is larger than the CRL can state truthfully (#688).

    A ValueError subclass on purpose: the export-pack road's refusal idiom is ValueError, so a mint
    that refuses past its ceiling keeps that class and every ``except ValueError`` arm keeps
    answering. Surfaces map it to their own refusal face — the served GET answers 503 with
    CRL_CEILING_EXCEEDED_DETAIL, the relay dial's established arm answers the same sentence, and a
    pack build carries the pack's own wording.
    """


def _configured_passphrase(env_var: str) -> str | None:
    """The configured CA passphrase as a DECODED string, or None when there is no real one.

    #554's decision, unchanged: unset, empty and whitespace-only all read as "no
    passphrase", and the value is returned exactly as set — DENY, never TRIM. This is the
    one place that makes that call, which is why no call site strips.

    It lives apart from ``_load_passphrase()`` because the length floor below counts
    Unicode code points, and a code point is a property of the decoded string: once the
    value is encoded, ``len()`` reports bytes and an accented passphrase would be measured
    against a number nobody typed. Encoding stays on the way out.
    """
    passphrase = os.environ.get(env_var)
    if passphrase and passphrase.strip():
        return passphrase
    return None


def _load_passphrase(env_var: str) -> bytes | None:
    """Load the configured CA passphrase from its environment variable.

    #554 (ruled 2026-10-09, verbatim: "whitespace-only passphrase should not
    be acceptable"): a value that is empty or made only of whitespace is read as
    UNSET here, exactly like no value at all. A key must not be "protected" by a
    secret that carries no material — one space opened every set-passphrase test in
    this module while protecting nothing.

    This is the ONE place that decides it, which is why no call site strips. Every
    CA decision in this module already routes through this function —
    ``CAManager.initialize``/``AdminCAManager.initialize`` (write), ``CAManager.load_ca``
    and ``AdminCAManager._load_ca_key`` (read), and ``_serialize_key_encrypted`` via the
    value returned here — so normalising once here makes all of them agree. Stripping
    at each ``if passphrase:`` instead would leave the same question answered four times
    and invite the next caller to forget one.

    The ruled shape is DENY, not TRIM: the operator's value is never rewritten. A
    passphrase that merely begins or ends with a space is delivered to the crypto
    layer byte-for-byte, so a key written before this change still opens with the
    same characters. Only an all-whitespace value changes meaning, and it changes to
    "no passphrase" — which the #537 write-side refusal already covers, word for word.

    Returns:
        Passphrase as bytes, or None if unset, empty, or whitespace-only.
    """
    passphrase = _configured_passphrase(env_var)
    if passphrase is None:
        return None
    return passphrase.encode("utf-8")


def _passphrase_is_below_floor(passphrase: str | None) -> bool:
    """True when a SUPPLIED passphrase carries material but is shorter than the floor (#573).

    The blank shapes are not this question: an unset, empty or whitespace-only value is
    "no passphrase" (the #554 answer, still given by ``_configured_passphrase``) and the
    floor runs AFTER that shape, never replaces it. Counted in code points, never bytes.
    """
    return passphrase is not None and len(passphrase) < MIN_PASSPHRASE_CODE_POINTS


def _short_passphrase_refusal(passphrase_env: str, *, read_path: bool = False) -> str:
    """Approved refusal text for a passphrase under the length floor (ticket #573).

    The wording is the approved block (the design record §6, ruled as R5(a) of that
    ruling set) with only the two authorized corrections applied: the supported maximum
    stated plainly instead of "no maximum below 64 characters", and the floor number
    interpolated from ``MIN_PASSPHRASE_CODE_POINTS`` — the same constant the check uses,
    so the sentence and the door cannot disagree.

    One builder for both doors, interpolating only the env-var NAME (never the value,
    never its length). The read door takes the same block with exactly one clause
    deleted — ``Nothing was written.`` — because that door is not writing anything; no
    other sentence is added or removed on either side.
    """
    written_clause = "" if read_path else " Nothing was written."
    return (
        f"REFUSED: {passphrase_env} is set to a passphrase shorter than Venya's minimum.{written_clause}\n"
        "Why it matters: this passphrase is the only thing between a copied key file and the root\n"
        "of trust for this deployment, and short passphrases are what an attacker tries first.\n"
        "To fix it:\n"
        f"  1. Replace the value of {passphrase_env} with a passphrase of at least "
        f"{MIN_PASSPHRASE_CODE_POINTS} characters.\n"
        "     Spaces count as characters, but a passphrase made only of spaces counts as no passphrase.\n"
        f"  2. There is no rule about which characters appear — length is the only requirement, and\n"
        f"     Passphrases longer than {MAX_PASSPHRASE_CODE_POINTS} characters are accepted too — "
        f"{MAX_PASSPHRASE_CODE_POINTS} is the length Venya guarantees to support, not a maximum it enforces.\n"
        "  3. Provide the passphrase through the environment, never as a command-line argument\n"
        "     (command-line values are visible to other processes on the machine).\n"
        "Your existing CA was not modified by this refusal.\n"
        "Reference: docs/cert-rotation-runbook.md and docs/BACKUPS.md (CA file locations and rotation)."
    )


def _refuse_if_below_floor(passphrase_env: str, *, read_path: bool = False) -> None:
    """Refuse a supplied passphrase under the floor, naming the variable this caller reads.

    Raises: RuntimeError with the blessed floor text — never the #537 "stored
    unencrypted" sentence, which is false for a passphrase that IS set but is short, and
    whose repair step would send the operator to set the same weak value again.
    """
    passphrase = _configured_passphrase(passphrase_env)
    if _passphrase_is_below_floor(passphrase):
        raise RuntimeError(_short_passphrase_refusal(passphrase_env, read_path=read_path))


def _unencrypted_key_refusal(passphrase_env: str) -> str:
    """Approved refusal text for the write path (ticket #537).

    The wording is final; only the env-var NAME interpolates, because the caller may read a
    different variable (admin CA vs root/executor CA) and the repair step must name the real one.
    """
    return (
        "REFUSED: the Venya root CA key must never be stored unencrypted. Nothing was written.\n"
        "Why it matters: anyone who can read an unencrypted root CA key can mint certificates that\n"
        "this entire deployment trusts.\n"
        "To fix it:\n"
        f"  1. Set {passphrase_env} for the venya-core service. On an installed system it lives\n"
        "     in /etc/venya/venya-core.env.\n"
        "  2. If this machine was set up with the Venya installer, the value is already there. Re-running\n"
        "     the installer reuses it and PRESERVES your existing CA key - it is not replaced.\n"
        "  3. Provide the passphrase through that file or the service environment, never as a command-line\n"
        "     argument (command-line values are visible to other processes on the machine).\n"
        "Your existing CA was not modified by this refusal.\n"
        "Reference: docs/cert-rotation-runbook.md and docs/BACKUPS.md (CA file locations and rotation)."
    )


def _serialize_key_encrypted(
    key: ec.EllipticCurvePrivateKey,
    passphrase: bytes | None,
    passphrase_env: str,
) -> bytes:
    """Serialize a private key, encrypted with a passphrase.

    Args:
        key: The private key to serialize.
        passphrase: Passphrase for encryption; None means no passphrase is configured.
        passphrase_env: Name of the env var that should carry the passphrase, used in
            the refusal text so it names the var the caller actually reads (admin vs
            executor CA differ).

    Returns:
        PEM-encoded key bytes, always encrypted.

    Raises:
        RuntimeError: If no passphrase is available (#537) — an unencrypted CA key at
            rest lets anyone who reads it mint certificates the whole deployment trusts,
            so the plaintext branch is gone: nothing is written and the caller fails.
    """
    if passphrase:
        return key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=PrivateFormat.PKCS8,
            encryption_algorithm=BestAvailableEncryption(passphrase),
        )
    else:
        raise RuntimeError(_unencrypted_key_refusal(passphrase_env))


def _ca_key_decrypt_refusal(key_path: str | Path | None) -> str:
    """#574 — the wrong-passphrase-on-a-CA-key refusal, in our words, at one home.

    The shape this refusal must take is fixed: our own words, no
    mechanism named, the key path substituted, plus a next-step pointer (#569). Exact bytes are the
    implementing lane's draft and the review's accept — "the rule is the shape, not this string".

    Two things the pointer must not do, both ruled:
      * it must not imply a backup always exists — backup enrollment is OPTIONAL (Q4-AMENDMENT), so
        the restore verbs are offered "when either was made for this key", with the always-true
        alternative (re-run the CA setup) stated next;
      * it must name machinery that exists. Both verbs are shipped at this tip — `admin split-ca-key`
        (cli.py:379) and `admin restore-ca-key` (cli.py:406, "Restore CA key from shares or encrypted
        backup"), the latter resolving ca.key / admin-ca.key inside --ca-dir (at_rest_key.py:39).

    The library's own sentence is NOT interpolated here; it stays on the chained cause, which the
    caller raises with ``from e``. Support still reads the mechanism in the traceback — it just no
    longer lands on the operator's screen behind our colon (#541's blanket rule).

    Args:
        key_path: The key file the caller tried to open, when the caller has one. None is the shape
            ``_deserialize_key`` takes when called without a path, so the fallback headline names the
            key without a path rather than printing ``None``.

    Returns:
        The refusal text: headline (path substituted or omitted) plus the conditional remedy pointer.
    """
    if key_path:
        headline = f"The CA key at {key_path} could not be decrypted — the passphrase did not match."
    else:
        headline = "The CA key could not be decrypted — the passphrase did not match."
    return (
        f"{headline} Retry with the correct passphrase; if the passphrase is lost, this key can be "
        "restored with `venya admin restore-ca-key` from Shamir shares or from an encrypted backup, "
        "when either was made for this key (`venya admin split-ca-key` creates the shares); "
        "otherwise re-run the CA setup."
    )


def _ca_key_damaged_refusal(key_path: str | Path | None) -> str:
    """#577 — the damaged-CA-key-file refusal, in our words, at one home.

    Fire this INSTEAD of the wrong-passphrase refusal above when the probe says the bytes are not a
    parseable encrypted key at all. The defect #577 filed is a blame error, not a wording error: the
    branch chose its sentence by whether a passphrase was SUPPLIED, so a truncated key file, or armor
    kept over a body that no longer decodes, was answered with "the passphrase did not match" — and an
    operator who re-types a correct passphrase forever is the outcome the refusal family exists to
    prevent. The subject of this sentence is the FILE.

    Same ruled class shape as #574 (R8-ADDENDUM, decisions.md commit dd1de4c): our own words, no
    mechanism named, the key path substituted, plus a next-step pointer (#569) that stays conditional
    under the AMENDED Q4 custody ladder (backup enrollment is OPTIONAL, so the restore verbs are
    offered "when either was made for this key") and names only machinery that ships —
    `admin split-ca-key` and `admin restore-ca-key`. The repair is deliberately different from the
    decrypt repair: nothing about a passphrase opens a damaged file, so the pointer says where an
    intact copy comes from instead of telling the operator to retry a password.

    Args:
        key_path: The key file the caller tried to open, when the caller has one. None is the shape
            ``_deserialize_key`` takes when called without a path, so the fallback headline names the
            key without a path rather than printing ``None``.

    Returns:
        The refusal text: headline (path substituted or omitted) plus the conditional repair pointer.
    """
    if key_path:
        headline = f"The CA key at {key_path} could not be read — the file is damaged."
    else:
        headline = "The CA key could not be read — the file is damaged."
    return (
        f"{headline} No passphrase can open it, so re-typing the passphrase will not help; the file is "
        "the problem, not the password. Replace the file with an intact copy, or restore this key with "
        "`venya admin restore-ca-key` from Shamir shares or from an encrypted backup, when either was "
        "made for this key (`venya admin split-ca-key` creates the shares); otherwise re-run the CA setup."
    )


def _deserialize_key(
    data: bytes,
    passphrase: bytes | None,
    key_path: str | Path | None = None,
) -> ec.EllipticCurvePrivateKey:
    """Deserialize a private key from PEM, optionally decrypting.

    Args:
        data: PEM-encoded key data.
        passphrase: Optional passphrase for decryption.
        key_path: Optional path of the key file being opened, used only to make the
            wrong-passphrase refusal name the real file (#574). Defaulted, so callers
            that do not have a path — including the #541 suite — keep working unchanged.

    Raises:
        RuntimeError: If decryption fails or key cannot be loaded. The library's sentence is
            carried as the chained cause (``from e``), never in the operator-facing text.
            A failure is blamed on the FILE when the probe says the bytes are not a parseable
            encrypted key (#577), and on the passphrase only when the file is intact and the
            passphrase did not open it (#574). The no-passphrase arm is #541's shipped text,
            untouched by this row.
    """
    try:
        return serialization.load_pem_private_key(data, password=passphrase)
    except ValueError as e:
        if passphrase:
            # #577 — the blame is chosen by whether the BYTES PARSE, not by whether an input was
            # supplied. The probe re-reads the same bytes with no password: a TypeError means the
            # structure is intact and only the secret is in question (the #574 arm below); a
            # ValueError means the file itself is broken and the passphrase sentence would send the
            # operator down the wrong repair path. Branch is on the exception CLASS, never a message.
            if not encrypted_key_is_parseable(data):
                raise RuntimeError(_ca_key_damaged_refusal(key_path)) from e
            raise RuntimeError(_ca_key_decrypt_refusal(key_path)) from e
        else:
            raise RuntimeError(
                "Failed to load CA key (may be encrypted but no passphrase provided). "
                "Set the passphrase environment variable."
            ) from e


class CAManager:
    """Manages the CA keypair, certificates, and signing operations.

    The CA is generated once during initialization and stored on disk.
    All executor certificates are signed by this CA.

    Supports passphrase-based encryption for the CA private key via
    the VENYA_CA_KEY_PASSPHRASE environment variable.
    """

    def __init__(self, ca_dir: str, ca_security: CASecurityConfig | None = None) -> None:
        self.ca_dir = Path(ca_dir)
        self.ca_key_path = self.ca_dir / "ca.key"
        self.ca_cert_path = self.ca_dir / "ca.crt"
        # The sender-issuing CA (`iid 848` road B) lives in the SAME directory as the deployment CA, so
        # the directory-level backup, ownership and 0700 custody rules cover it without a new unit.
        self.sender_ca_key_path = self.ca_dir / SIEM_SENDER_CA_KEY_NAME
        self.sender_ca_cert_path = self.ca_dir / SIEM_SENDER_CA_CERT_NAME

        # CA security config
        if ca_security is not None:
            self._key_passphrase_env = ca_security.key_passphrase_env
        else:
            self._key_passphrase_env = "VENYA_CA_KEY_PASSPHRASE"  # nosec B105 — env var name, not a password

    @property
    def has_ca(self) -> bool:
        """Check if CA key/cert pair exists on disk."""
        return self.ca_key_path.exists() and self.ca_cert_path.exists()

    def initialize(self) -> None:
        """Generate a new CA keypair and self-signed certificate.

        Creates the CA directory (if needed), generates a keypair on the product's
        mint curve (``MINT_CURVE_NAME``, refs #889), and creates a self-signed CA certificate. The key is always
        stored encrypted: the passphrase comes from VENYA_CA_KEY_PASSPHRASE
        (or the configured ``ca_security.key_passphrase_env``).

        Raises:
            RuntimeError: If no passphrase is set — nothing is created (#537).
            CAExistsError: If CA already exists.
        """
        if self.has_ca:
            raise CAExistsError(f"CA already exists at {self.ca_dir}")

        # #537: refuse before ANY filesystem work. The serializer below is the
        # backstop for the bytes, but a key it never produced still leaves the
        # 0700 CA directory behind, which would make "Nothing was written." untrue.
        # An empty value counts as unset — and since #554 so does a whitespace-only
        # one; both are decided in _load_passphrase(), not here.
        if not _load_passphrase(self._key_passphrase_env):
            raise RuntimeError(_unencrypted_key_refusal(self._key_passphrase_env))
        # #573: a passphrase that IS set but is under the length floor is a different
        # refusal, and it lands here — before the mkdir below — so "Nothing was written."
        # is true of this door rather than merely inherited from the write-side sentence.
        _refuse_if_below_floor(self._key_passphrase_env)
        # #891: the named base-size floor gates the NEW root mint, before any filesystem work —
        # the same "Nothing was written." door as the guards above. An existing anchor is not
        # read through this gate: the floor gates new mints, not verification. The gate reads the
        # policy's mint curve at call time — never a caller's imported copy of the name.
        require_anchor_floor()

        self.ca_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(str(self.ca_dir), 0o700)

        # Generate the keypair on the product's mint curve (`MINT_CURVE_NAME`, refs #889)
        private_key = ec.generate_private_key(mint_curve())

        # Load passphrase for encryption
        passphrase = _load_passphrase(self._key_passphrase_env)

        # Store private key (encrypted — see the guard above and #537)
        key_pem = _serialize_key_encrypted(private_key, passphrase, self._key_passphrase_env)
        # #499: create-time mode via os.open(..., 0o600) — the house idiom of
        # sbx_strategy.py's env-file write. write_bytes() creates the inode at
        # 0666 & ~umask and the chmod below lands only after the full key body
        # is on disk; under a permissive umask the bytes are observable at a
        # wider mode in that window. The chmod stays as the exact final-state
        # pin (unchanged outcome: 0600).
        key_fd = os.open(str(self.ca_key_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(key_fd, "wb") as key_handle:
            key_handle.write(key_pem)
        os.chmod(str(self.ca_key_path), 0o600)

        # Create self-signed CA certificate
        now = datetime.now(UTC)
        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Venya"),
                x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Venya Certificate Authority"),
                x509.NameAttribute(NameOID.COMMON_NAME, "Venya Root CA"),
            ]
        )

        # #522: SKI + self-AKI, matching the installer's root-CA block
        # (install-venya-core.sh) and the admin CA fix (#504) — every CA in
        # this product carries them, so a root minted by the server stays
        # acceptable to strict verifiers (openssl -x509_strict, error 86).
        root_ca_ski = x509.SubjectKeyIdentifier.from_public_key(private_key.public_key())
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + timedelta(days=CA_VALIDITY_DAYS))
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=None),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=False,
                    key_encipherment=False,
                    content_commitment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(root_ca_ski, critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(root_ca_ski),
                critical=False,
            )
        )

        cert = builder.sign(private_key, hashes.SHA256())

        cert_pem = cert.public_bytes(serialization.Encoding.PEM)
        self.ca_cert_path.write_bytes(cert_pem)
        os.chmod(str(self.ca_cert_path), 0o644)

        logger.info("CA initialized at %s (encrypted=%s)", self.ca_dir, passphrase is not None)

    def load_ca(self) -> tuple[x509.Certificate, Any]:
        """Load the CA certificate and private key from disk.

        If the key is encrypted, attempts to decrypt using the passphrase
        from VENYA_CA_KEY_PASSPHRASE.

        Returns:
            Tuple of (certificate, private_key).

        Raises:
            RuntimeError: If the key cannot be decrypted, if the key is encrypted
                and no passphrase is set, or — #541 — if the key on disk is
                plaintext while a passphrase is configured. That last case refuses
                with the approved #537 text instead of loading; the key is never
                re-wrapped or migrated.
        """
        passphrase = _load_passphrase(self._key_passphrase_env)
        # #573 read door: the floor asks the same question the write door asks, in the
        # read wording (the `Nothing was written.` clause dropped — this door is not
        # writing). Refusing here loads nothing, re-wraps nothing and changes no state.
        _refuse_if_below_floor(self._key_passphrase_env, read_path=True)
        try:
            key_data = self.ca_key_path.read_bytes()
        except FileNotFoundError:
            raise RuntimeError(f"CA key file not found at {self.ca_key_path}")

        # Check if key appears encrypted
        is_encrypted = b"ENCRYPTED" in key_data

        if is_encrypted and not passphrase:
            raise RuntimeError(
                f"CA key is encrypted but {self._key_passphrase_env} is not set. "
                "Set the environment variable before starting the server."
            )

        if not is_encrypted and passphrase:
            # A passphrase is configured but the key on disk is plaintext: refuse loudly (#541).
            # Handing it to the loader anyway raises TypeError ("Password was given but private
            # key is not encrypted"), which escapes the manager, the boot path and the health
            # check. This case refuses loudly and never re-wraps — nothing is loaded,
            # nothing is re-encrypted, nothing is migrated. The wording is #537's approved
            # refusal, shared, naming the variable this manager actually reads.
            raise RuntimeError(_unencrypted_key_refusal(self._key_passphrase_env))

        private_key = _deserialize_key(key_data, passphrase, self.ca_key_path)
        try:
            cert_pem = self.ca_cert_path.read_bytes()
        except FileNotFoundError:
            raise RuntimeError(f"CA cert file not found at {self.ca_cert_path}")
        cert = x509.load_pem_x509_certificate(cert_pem)
        return cert, private_key

    def ensure_sender_ca(self) -> None:
        """Create the sender-issuing CA once, and never regenerate it (`iid 848` road B, leg 2100).

        The armed stream's first mint passes through here, so a fresh install self-bootstraps the pair
        inside its existing 0700 CA directory with no install step, no new passphrase, and no operator
        act: the pair rides `docs/BACKUPS.md` item 4 the day it is born. Three faces, each on a shipped
        precedent:

        * both halves present → return; repeated calls change nothing, which is what keeps a collector's
          anchor file stable across every leaf re-mint and every core restart;
        * key present, certificate lost → re-issue the certificate FROM THE INCUMBENT KEY, the `#505`
          rule beside the deployment CA — regenerating the key would move the anchor under every
          collector that already copied it;
        * certificate present, key lost → REFUSE, and never re-forge: a fresh key under a published
          anchor would rotate the trust of every collector holding the old public half in silence;
        * key absent, no certificate → write the pair create-time-`0600` (`#499` idiom) under the same
          #537 refusal (no passphrase set, nothing is created) and the same #573 floor, with an
          `O_CREAT | O_EXCL` claim so two first-mints in one directory settle on ONE key — the loser
          reads the winner's incumbent rather than overwriting it.

        Raises:
            RuntimeError: no passphrase set, a passphrase under the floor, or unreadable key material
            (``_deserialize_key`` / ``_sender_ca_from_disk``). No half-written pair is left behind by
            the first two; the refusal is before the first byte.
        """
        if self.sender_ca_key_path.exists() and self.sender_ca_cert_path.exists():
            return
        passphrase = _load_passphrase(self._key_passphrase_env)
        if not passphrase:
            raise RuntimeError(_unencrypted_key_refusal(self._key_passphrase_env))
        _refuse_if_below_floor(self._key_passphrase_env)
        self.ca_dir.mkdir(parents=True, exist_ok=True)

        if self.sender_ca_key_path.exists():
            private_key = self._sender_key_from_disk(passphrase)
        elif self.sender_ca_cert_path.exists():
            # The certificate stands where collectors have copied it; minting a NEW key under it would
            # rotate the anchor behind every one of those copies in silence. The repair is restoring the
            # key from the deployment's backup (`docs/BACKUPS.md`), never re-forging it here.
            raise RuntimeError(
                f"SIEM sender CA certificate exists at {self.sender_ca_cert_path} but its key is gone "
                f"({self.sender_ca_key_path}). Refusing to rotate a live anchor: restore the key from "
                "the CA-directory backup (docs/BACKUPS.md item 4), or remove the certificate file "
                "deliberately and re-anchor every collector that copied it."
            )
        else:
            # #891: the named floor gates the NEW sender-CA anchor mint — a below-floor curve is
            # refused by name before any key byte exists. The gate reads the policy's mint curve
            # at call time. An incumbent key is loaded above and never re-minted; the floor gates
            # new mints, not verification.
            require_anchor_floor()
            private_key = ec.generate_private_key(mint_curve())
            key_pem = _serialize_key_encrypted(private_key, passphrase, self._key_passphrase_env)
            try:
                key_fd = os.open(str(self.sender_ca_key_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                # The other bootstrap won the claim; its key IS this deployment's sender anchor.
                private_key = self._sender_key_from_disk(passphrase)
            else:
                with os.fdopen(key_fd, "wb") as key_handle:
                    key_handle.write(key_pem)
                os.chmod(str(self.sender_ca_key_path), 0o600)

        if self.sender_ca_cert_path.exists():
            return
        cert_pem = self._build_sender_ca_cert(private_key)
        try:
            cert_fd = os.open(str(self.sender_ca_cert_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        except FileExistsError:
            return  # an incumbent anchor wins; this process adopts it
        with os.fdopen(cert_fd, "wb") as cert_handle:
            cert_handle.write(cert_pem)
        os.chmod(str(self.sender_ca_cert_path), 0o644)
        logger.info("SIEM sender CA initialized at %s", self.sender_ca_cert_path)

    def _sender_key_from_disk(self, passphrase: bytes | None) -> Any:
        """Read and decrypt ONLY the sender CA key — the half the certificate-lost branch re-issues from.

        Same three refusals as `_sender_ca_from_disk`, because the same #537/#541 rule applies to any CA
        private half in this product: an encrypted key with no passphrase set refuses, a PLAINTEXT key
        with a passphrase configured refuses loudly and is never re-wrapped, and a passphrase under the
        floor refuses on the read wording (#573). The material under this door is CA material, so it
        carries the CA key rules, not the sender leaf's in-memory rules.
        """
        key_data = self.sender_ca_key_path.read_bytes()
        is_encrypted = b"ENCRYPTED" in key_data
        if is_encrypted and not passphrase:
            raise RuntimeError(
                f"SIEM sender CA key is encrypted but {self._key_passphrase_env} is not set. "
                "Set the environment variable before starting the server."
            )
        if not is_encrypted and passphrase:
            raise RuntimeError(_unencrypted_key_refusal(self._key_passphrase_env))
        return _deserialize_key(key_data, passphrase, self.sender_ca_key_path)

    def _sender_ca_from_disk(self, passphrase: bytes | None) -> tuple[x509.Certificate, Any]:
        """The sender CA pair as it sits on disk; key doors in ``_sender_key_from_disk``."""
        private_key = self._sender_key_from_disk(passphrase)
        cert = x509.load_pem_x509_certificate(self.sender_ca_cert_path.read_bytes())
        return cert, private_key

    def _build_sender_ca_cert(self, private_key: Any) -> bytes:
        """The self-signed sender-issuing certificate: the house CA block (#522 SKI + self-AKI).

        CA:TRUE with keyCertSign/crlSign and nothing else — this key signs sender leaves and answers
        no CRL arm (the sender's refusal lives on the sending side, `R-3171` cl.6), so its usable
        surface is one class by construction, not by convention.
        """
        now = datetime.now(UTC)
        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Venya"),
                x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "SIEM Sender Certificate Authority"),
                x509.NameAttribute(NameOID.COMMON_NAME, SIEM_SENDER_CA_CN),
            ]
        )
        ski = x509.SubjectKeyIdentifier.from_public_key(private_key.public_key())
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + timedelta(days=SIEM_SENDER_CA_VALIDITY_DAYS))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=False,
                    key_encipherment=False,
                    content_commitment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(ski, critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski),
                critical=False,
            )
        )
        return builder.sign(private_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)

    def load_sender_ca(self) -> tuple[x509.Certificate, Any]:
        """Ensure the sender-issuing CA exists, then read its certificate and private key.

        The one door every sender-CA read goes through, so the bootstrap is not an install step an
        upgrade can miss. Consistency refusals are `load_ca`'s (see ``_sender_ca_from_disk``).
        """
        self.ensure_sender_ca()
        passphrase = _load_passphrase(self._key_passphrase_env)
        _refuse_if_below_floor(self._key_passphrase_env, read_path=True)
        return self._sender_ca_from_disk(passphrase)

    def get_sender_ca_cert_pem(self) -> bytes:
        """The PUBLIC half of the sender-issuing CA — the file a collector anchor is copied from.

        `sender-ca.pem` in the shipped collector example is a copy of these bytes (the public half of
        `siem-sender-ca.crt` in this core's CA directory). No private material is on this road: the
        method reads only the certificate file, and a cell proves the export carries no key header.
        """
        self.ensure_sender_ca()
        return self.sender_ca_cert_path.read_bytes()

    def sign_csr(
        self,
        csr: x509.CertificateSigningRequest,
        executor_id: str,
        crl_url: str | None = None,
    ) -> x509.Certificate:
        """Sign a CSR with the CA, producing an executor certificate.

        Args:
            csr: The certificate signing request to sign.
            executor_id: Unique executor identifier (used as CN).
            crl_url: Optional CRL Distribution Point URL for CDP extension.

        Returns:
            Signed X.509 certificate.

        Raises:
            ValueError: If the CSR self-signature does not verify, or its public
                key is not an accepted ECDSA curve. Callers map ValueError to a
                client error (400) — it is bad input, not a CA fault. A
                RuntimeError from load_ca() means the CA material itself is
                unusable and stays a service fault (503).
        """
        ca_cert, ca_key = self.load_ca()
        now = datetime.now(UTC)
        serial = int.from_bytes(secrets.token_bytes(8), "big")

        # Validate CSR
        if not csr.is_signature_valid:
            raise ValueError("CSR signature verification failed")

        pub_key = csr.public_key()
        if not is_accepted_key_family(pub_key):
            # ValueError, not TypeError (#503): this is caller-supplied CSR material, and
            # the registration route maps ValueError to a clean 400. A TypeError here was
            # the defect — it escaped the route's `except RuntimeError` block as a 500.
            raise ValueError(
                f"Unsupported CSR key type: {type(pub_key).__name__}. {csr_curve_hint()} "
                f"{algorithm_policy.family_refusal_sentence(type(pub_key).__name__)}"
            )
        if pub_key.curve.name not in accepted_csr_curve_names():
            raise ValueError(
                f"Unsupported curve: {pub_key.curve.name}. {csr_curve_hint()} "
                f"{algorithm_policy.curve_refusal_sentence(pub_key.curve.name)}"
            )

        # Extract subject from CSR, replacing CN with executor_id
        csr_name = csr.subject
        # Build new name with executor_id as CN
        common_name_oid = NameOID.COMMON_NAME
        attrs = [a for a in csr_name if a.oid != common_name_oid]
        attrs.append(x509.NameAttribute(common_name_oid, executor_id))
        subject = x509.Name(attrs)

        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_cert.subject)
            .public_key(csr.public_key())
            .serial_number(serial)
            .not_valid_before(now)
            .not_valid_after(now + timedelta(days=EXECUTOR_VALIDITY_DAYS))
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(csr.public_key()),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()),
                critical=False,
            )
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    key_encipherment=False,
                    content_commitment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.ExtendedKeyUsage(EXECUTOR_LEAF_EKU),
                critical=False,
            )
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName(executor_id)]),
                critical=False,
            )
        )

        # Add CRL Distribution Point if URL is provided
        if crl_url:
            builder = builder.add_extension(
                x509.CRLDistributionPoints(
                    [
                        x509.DistributionPoint(
                            full_name=[x509.UniformResourceIdentifier(crl_url)],
                            relative_name=None,
                            reasons=None,
                            crl_issuer=None,
                        )
                    ]
                ),
                critical=False,
            )

        cert = builder.sign(ca_key, hashes.SHA256())
        return cert

    def sign_siem_sender_csr(self, csr: x509.CertificateSigningRequest, anchor_generation: int) -> x509.Certificate:
        """Sign a SIEM sender CSR under the sender-issuing CA (`iid 842` road (v), shipped at `iid 848` road B).

        The sender's own issuance path on the sender's own anchor, not a new argument on ``sign_csr``.
        That method takes no EKU and no validity parameter today, so giving it either would let any
        executor enrolment caller move the profile of every executor leaf; the two constants this method
        reads — ``SIEM_SENDER_EKU`` and ``SIEM_SENDER_VALIDITY_DAYS`` — are where the sender's narrower
        profile lives. The CA it signs with is ``load_sender_ca`` — a CA that signs this one class — so
        the collector anchor that admits a sender is not an anchor that admits an executor or pack leaf
        (the cross-class residual `R-3171` cl.7 stated for road (iv) closes here, not in prose).

        The subject is CA-written from the roster generation the caller read off the existing append-only
        roster: ``siem-sender-gN`` beside the pack leaf's ``siem-export-pack-gN``. A request does not name
        itself (the ``sign_admin_csr`` rule, RF-6 §2.6): every attribute of the CSR subject is discarded and
        the name is rebuilt here, so the CN grammar stays inspectable from the artifact alone.

        No SAN and no CRL Distribution Point. A sender is a client of a log sink and asserts no hostname, and
        no collector example in this release carries a CRL arm — so a sink can refuse on chain and validity
        but never on serial, which is exactly why `R-3171` cl.6 puts the sender's refusal on the SENDING side
        (announced by the core, in its own audit record) instead of claiming sink-side enforcement.

        Args:
            csr: The sender CSR to sign, generated in-process by ``mint_siem_sender_leaf``.
            anchor_generation: The deployment generation this leaf names in its CN — read from the same
                append-only roster the pack leaves use, so the family grammar survives the issuer change.

        Returns:
            Signed X.509 certificate — certificate only, never a key.

        Raises:
            ValueError: If the CSR self-signature does not verify, its public key is not an accepted ECDSA
                curve, or the generation is not a usable integer. Same error-class contract as ``sign_csr``
                and ``sign_admin_csr``: this is bad input; a RuntimeError from ``load_sender_ca`` means the
                sender CA material is unusable (or no passphrase is set to open it) and stays a service
                fault.
        """
        # `bool` is an `int` subclass, so a boolean would mint as generation 1 while every reader of the CN
        # took it for a real roster row. Same rule the pack mint states.
        if isinstance(anchor_generation, bool) or not isinstance(anchor_generation, int) or anchor_generation < 1:
            raise ValueError(f"anchor_generation must be an integer >= 1, got {anchor_generation!r}")

        ca_cert, ca_key = self.load_sender_ca()
        now = datetime.now(UTC)
        serial = int.from_bytes(secrets.token_bytes(8), "big")

        if not csr.is_signature_valid:
            raise ValueError("CSR signature verification failed")

        pub_key = csr.public_key()
        if not is_accepted_key_family(pub_key):
            raise ValueError(
                f"Unsupported CSR key type: {type(pub_key).__name__}. {csr_curve_hint()} "
                f"{algorithm_policy.family_refusal_sentence(type(pub_key).__name__)}"
            )
        if pub_key.curve.name not in accepted_csr_curve_names():
            raise ValueError(
                f"Unsupported curve: {pub_key.curve.name}. {csr_curve_hint()} "
                f"{algorithm_policy.curve_refusal_sentence(pub_key.curve.name)}"
            )

        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, siem_sender_cn(anchor_generation))])

        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_cert.subject)
            .public_key(pub_key)
            .serial_number(serial)
            .not_valid_before(now)
            .not_valid_after(now + timedelta(days=SIEM_SENDER_VALIDITY_DAYS))
            # #504 placement rule, mirrored from sign_csr and sign_admin_csr: SKI from the leaf public key,
            # AKI from_issuer_public_key.
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(pub_key),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()),
                critical=False,
            )
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    key_encipherment=False,
                    content_commitment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.ExtendedKeyUsage(SIEM_SENDER_EKU),
                critical=False,
            )
        )

        return builder.sign(ca_key, hashes.SHA256())

    def mint_siem_sender_leaf(self, anchor_generation: int) -> tuple[bytes, bytes, datetime]:
        """Mint one sender keypair and its leaf in this process's memory; hand back both halves as BYTES.

        ``(cert_pem, key_pem, not_after)`` — bytes, never a path. That is the point of the method: `iid 842`
        road (iv) keeps the sender's private half in process memory, so the tree's existing
        ``tempfile.mkstemp`` shape (`routes/core_relay_certs.py`, `siem_export_pack_surface.py`) is not used
        here and a key does not reach a filesystem. The caller loads the pair through a memfd
        (`core.siem_stream.SiemSenderIdentity`), which exists because `ssl.SSLContext.load_cert_chain`
        refuses a Python file object and accepts a `/proc/self/fd/N` path. The leaf's ISSUER is the
        sender-issuing CA (`iid 848` road B), bootstrapped on first use beside the deployment CA — the
        sender's own key half stays memory-only; the CA pair on disk is CA material, owned by the same
        backup and mode rules as `ca.key`.

        The keypair is generated here rather than submitted: the process that presents the credential is the
        only process that ever holds its private half, so there is no hand-off whose name needs checking.
        `not_after` comes back beside the bytes because the re-mint rule reads it, and it is offset-aware UTC
        (`cert.not_valid_after_utc`, root §13) — the naive form is what the margin arithmetic would corrupt.

        Raises:
            ValueError: a generation this CA will not name a leaf for (`sign_siem_sender_csr`).
            RuntimeError: unusable sender CA material (`load_sender_ca`) — a caller announces that as a
                sender it cannot mint, never as an outage at the sink.
        """
        key = ec.generate_private_key(_sender_leaf_curve())
        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, siem_sender_cn(anchor_generation))]))
            .sign(key, hashes.SHA256())
        )
        cert = self.sign_siem_sender_csr(csr, anchor_generation)
        return (
            cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            ),
            cert.not_valid_after_utc,
        )

    def get_ca_cert_pem(self) -> bytes:
        """Get the CA certificate in PEM format.

        Returns:
            PEM-encoded CA certificate bytes.
        """
        return self.ca_cert_path.read_bytes()

    @staticmethod
    def compute_fingerprint(cert: x509.Certificate) -> str:
        """Compute the SHA-256 fingerprint of a certificate.

        Args:
            cert: The certificate to fingerprint.

        Returns:
            Lowercase hex fingerprint string.
        """
        der = cert.public_bytes(serialization.Encoding.DER)
        return hashlib.sha256(der).hexdigest()

    @staticmethod
    def compute_serial_hex(serial: int) -> str:
        """Convert a serial number to a hex string.

        The ONE serial representation is `core.utils.cert_serial.canonical_serial`
        (ticket cert-serial-canonicalization-mismatch #481); this is the padded
        precedent that shape was named after, kept as the server-side writer so
        call sites and this method's mocks keep working unchanged.

        Args:
            serial: The serial number integer.

        Returns:
            Lowercase hex, zero-padded to a minimum of 16 digits.
        """
        return canonical_serial(serial)

    def generate_crl(self, db_session, max_entries: int = MAX_CRL_ENTRIES, revocations=None) -> bytes:
        """Generate a DER-encoded Certificate Revocation List.

        Queries the database for revoked certificate serial numbers,
        builds a CRL signed by the CA, and returns it in DER format.

        Args:
            db_session: SQLAlchemy session for querying revocations.
            max_entries: Maximum number of revocations to include; the shipped ceiling
                `MAX_CRL_ENTRIES` is the default, so a caller that passes nothing is capped by the same
                number the CRL route limits with (iid 876). A population LARGER than the ceiling is
                not served as a truncation: the self-queried read fetches one row past the ceiling and,
                if that row comes back, this raises `CRLPopulationExceedsCeiling` (#688 — refuse rather
                than omit). A pre-fetched `revocations=` hand-off below the ceiling signs every row it
                is given; its own fetch surface owns the over-ceiling refusal.
            revocations: Pre-fetched revocation rows to embed (ticket
                crl-cap-etag-divergence #337, ruled A). The CRL endpoint fetches
                the served rows ONCE and passes them here so the served body and
                the conditional-GET ETag describe the SAME population — a second
                internal query would re-open the snapshot gap the cap fix closes.
                None keeps the self-queried behavior, with the #688 discriminant.

        Returns:
            DER-encoded CRL bytes.

        Raises:
            CRLPopulationExceedsCeiling: the self-queried population is larger than `max_entries`
                (#688). The mint refuses rather than signing a list an external validator would read
                as complete.
        """
        from core.iam.models import ExecutorCertRevocation
        from sqlalchemy import asc, desc

        ca_cert, ca_key = self.load_ca()
        now = datetime.now(UTC)

        if revocations is None:
            # #463: revoked_at is NOT unique (a bulk revoke stamps one `now` per
            # request), so ordering on it alone left the CAPPED population
            # undetermined — at the max_entries boundary a tie decides which
            # serial is listed, and a listed serial is signed into the DER.
            # asc(serial_number) makes the order total; it is the same secondary
            # key the sibling production fetch already uses
            # (routes/executors.py:1109), so this is drift-to-precedent.
            #
            # #656 site 1: this self-queried fetch reads the SAME lockable population the bounded
            # GET route reads inside `bounded_read(db, site="crl")` one function over, and until now
            # it was the one face of that read with no seam at all — a held ACCESS EXCLUSIVE here
            # parked the core's single event loop on the DIAL path, which is the #603 AC1 freeze
            # shape at a site AC1 did not bound. So the read gets the existing seam, not a second
            # one: same savepoint, same two deadlines, same shared refusal sentence, same site
            # label carried in by the caller's `for_site` scope. The mint below it stays OUTSIDE the
            # bound on purpose — `statement_timeout` bounds SQL, never the cryptography.
            #
            # #688: the fetch reads ONE ROW PAST the ceiling — the discriminant. If that row comes
            # back, the population is larger than this artifact can state truthfully and the mint
            # REFUSES rather than signing a truncation; the dial's established arm answers the
            # refusal, and the served GET refuses before it ever calls in here.
            with bounded_read(db_session):
                revocations = (
                    db_session.query(ExecutorCertRevocation)
                    .order_by(desc(ExecutorCertRevocation.revoked_at), asc(ExecutorCertRevocation.serial_number))
                    .limit(max_entries + 1)
                    .all()
                )
                if len(revocations) > max_entries:
                    raise CRLPopulationExceedsCeiling(CRL_CEILING_EXCEEDED_DETAIL)

        builder = x509.CertificateRevocationListBuilder()
        builder = builder.issuer_name(ca_cert.subject)
        builder = builder.last_update(now)
        builder = builder.next_update(now + timedelta(hours=1))

        for rev in revocations:
            revoked_cert = (
                x509.RevokedCertificateBuilder()
                .serial_number(int(rev.serial_number, 16))
                .revocation_date(rev.revoked_at)
                .build(hashes.SHA256())
            )
            builder = builder.add_revoked_certificate(revoked_cert)

        crl = builder.sign(ca_key, hashes.SHA256())
        return crl.public_bytes(serialization.Encoding.DER)

    # NO purge_expired_revocations on this manager. #685 (ruled 2026-10-20):
    # ExecutorCertRevocation is exempt from time-based purge — it is the membership
    # population for credential validity, and truth-about-state is not aged out on a
    # timer. The method and its maintenance-loop caller were REMOVED, not neutered, so
    # there is no shipped code path left that can delete an executor revocation row.
    # The `AdminCAManager.purge_expired_revocations` twin below is untouched: it is not
    # wired to the maintenance loop, and the ruling named the executor table only.
    # Defense-in-depth for a revert lives where the window is declared —
    # `config.CRLConfig._retention_covers_revoked_population_lifetime`.


# --- Admin CA constants ---

ADMIN_CA_VALIDITY_DAYS = 3650  # 10 years
ADMIN_CERT_VALIDITY_DAYS = 90  # 90 days — bootstrap/machine-plane legacy path (RF-6 §10.5)

# The ruled short-cert lifetime (RF-6 §1.2 ruling 4a — 60 minutes). The
# human-plane signer takes lifetime_seconds per request; this constant is the
# pairing value for the clock-skew fraction interlock (RF-6 §5.3): a lane that
# changes either number trips the assertion cell, never a remembered ratio.
ADMIN_SHORT_CERT_LIFETIME_SECONDS = 3600

# EKU for admin leaf certs — CLIENT_AUTH only (RF-6 §2.5: an admin leaf is a
# client credential; carrying SERVER_AUTH would let it impersonate a core
# endpoint). Single source of truth, shared by sign_admin_csr and the
# narrowed bootstrap mint (refs RF-7).
ADMIN_LEAF_EKU = [ExtendedKeyUsageOID.CLIENT_AUTH]

# --- Two-plane marker (RF-6 §3.2, refs RF-7) ---
#
# A dedicated X.509 extension carrying the credential plane, written by the
# CA's own signer and NEVER taken from a CSR. Enforcement is app-side, in
# parse_plane_marker, which reads the value whether or not the critical bit
# is set and fails closed on missing / unparseable / out-of-set.
# HISTORY: the bit shipped CRITICAL — a verifier that did not know the OID
# then refused to parse the leaf rather than silently drift past the plane
# statement (measured at the CRITICAL tip: stock ``openssl verify`` rejects
# such a leaf with error 34, and -ignore_critical is what lets the rest of
# the chain still verify). Ruled back to NON-CRITICAL in the #588 round,
# option A): our own front door — nginx verifying with stock OpenSSL — is a
# verifier we must not fail, and the edge returned 400 on the marker-carrying
# admin leaf. The external-refusal property is given up DELIBERATELY: an
# outside verifier that does not know the OID now waves marker-carrying
# certs past; the marker is still present and still enforced by the app.
# Cells: tests/test_admin_cert_ski_aki_504.py (inverted at s98).
#
# OID home: Tabith LLC's registered Private Enterprise Number. WRITE SITE AND
# THE ONLY READ SITE: 1.3.6.1.4.1.67159.1.1. Verified against fetched text at
# this landing (#601, no authority from memory): the raw IANA "Private
# Enterprise Numbers" registry
# (https://www.iana.org/assignments/enterprise-numbers/enterprise-numbers,
# fetched 5,145,254 bytes, last updated 2026-10-12) defines the prefix
# iso.org.dod.internet.private.enterprise = 1.3.6.1.4.1, decimal numbers
# assigned by IANA. The registry is BLOCK format, so the citation is a block,
# not a line: lines 268652-268653 read "67159" then "Tabith LLC" (holder and
# contact lines follow). Grep the digits, never a word like "arc".
# HISTORY OF THE OLD HOME (kept so the next reader re-derives instead of
# re-litigating): this marker formerly shipped on ANOTHER enterprise's arc,
# under a comment citing "RFC 6996 private-use experimental arc". That
# citation was measured false twice over at #601: RFC 6996 is an Autonomous
# System reservation document (fetched: 8,198 bytes, zero occurrences of
# "enterprise"), and the legacy PEN is registered to a different enterprise,
# not to us. The legacy number and that holder's name are recorded on #601 and
# are deliberately NOT repeated anywhere in this tree — released prose has no
# business carrying somebody else's registration, and the ticket is the record.
# THE WINDOW THAT USED TO LIVE HERE (#601): parse_plane_marker once read that
# legacy arc alongside the registered one so leaves minted before the move kept
# resolving while the fleet was re-minted per plane. The window is now CLOSED
# and its read branch removed, because
# nothing alpha-era is supported — no backwards compatibility with alpha, so
# there is no old-arc credential left to protect, and a read branch for a
# foreign arc is then only a foreign registration kept alive in our source plus
# a path that resolves bytes we never mint. The earlier per-plane re-mint
# precondition, the dual-arc HOW it gated, and the refusal's own sentence are on
# #601; the ticket seat holds the pen. The paired negative that pins the closure
# lives at tests/test_plane_marker_pen_arc_601.py, class
# TestAnyOtherArcIsNoLongerRead, and that class name IS the claim: a marker on
# ANY arc not ours collapses into the same missing-marker refusal. It drives the
# invented stand-in _FOREIGN_ARC (1.3.6.1.4.1.99999.1.1), not the retired
# number, whose digits and holder stay on #601 and out of this tree by the
# design named just above. The substitution is sound because nothing
# arc-specific is left to exercise: the parser reads one OID, and
# test_the_parser_source_names_one_arc_only (same class) plus
# test_the_module_declares_one_plane_marker_arc pin that structurally. No cell
# in that file names the retired arc, and none may: its digits stay out of the
# tree by the ruling above, so the closure is pinned by the arc CLASS, not by
# the retired number — which is what the class name already says.
# The comment's own original wait-condition — provisional until Tabith LLC
# holds a registered PEN — was met, and the move to the registered arc is it
# acting on that.
VENYA_PLANE_MARKER_OID = x509.ObjectIdentifier("1.3.6.1.4.1.67159.1.1")
PLANE_MACHINE = "machine"
PLANE_HUMAN = "human"
_VENYA_PLANES: tuple[str, ...] = (PLANE_MACHINE, PLANE_HUMAN)


def _plane_marker_extension(plane: str) -> x509.UnrecognizedExtension:
    """Build the signer-written plane-marker extension for one plane.

    The value is a DER-encoded UTF8String (tag 0x0C, short-form definite
    length). Only the two ruled plane values are accepted at mint time —
    a lane asking for a third plane fails loudly here.

    Args:
        plane: PLANE_MACHINE or PLANE_HUMAN.

    Returns:
        The extension value; callers add it with ``critical=False`` (s98,
        #588 option A — enforcement is app-side in ``parse_plane_marker``).
    """
    if plane not in _VENYA_PLANES:
        raise ValueError(f"Unknown credential plane {plane!r}; accepted: {_VENYA_PLANES}")
    body = plane.encode("ascii")
    return x509.UnrecognizedExtension(VENYA_PLANE_MARKER_OID, bytes([0x0C, len(body)]) + body)


def parse_plane_marker(cert: x509.Certificate) -> str:
    """Return the plane a CA-signed admin certificate carries (RF-6 §3.2).

    Fails closed — every miss raises ValueError and the caller refuses the
    certificate; nothing in this parser defaults into a plane:

    * no marker at the registered arc (a certificate predating the two-plane
      model, or one whose only marker sits on any other arc — see the window
      note at the constant above),
    * an unparseable marker value (not a short-form DER UTF8String, a length
      mismatch, or a non-ASCII body),
    * a value outside the accepted set {machine, human}.

    Single-arc read, single-arc write: the registered arc
    (1.3.6.1.4.1.67159.1.1) is the only OID this parser consults. It used to
    read a second, foreign arc as a bounded transition window for alpha-era
    leaves (#601); that window is closed and its branch removed, so plane-
    shaped bytes anywhere else are simply not ours and raise the missing-marker
    refusal. The history, the retired number and the ruled decision are on #601
    — not repeated in this tree. The parser stays criticality-blind: it reads
    the value whether or not the extension sets the CRITICAL bit (#588
    option A).

    The middleware consumption of this result is RF-7 chunk 2; the parser
    ships and is tested with the signer (chunk 1).

    Args:
        cert: The certificate to read.

    Returns:
        PLANE_MACHINE or PLANE_HUMAN.

    Raises:
        ValueError: Missing / unparseable / out-of-set marker (see above).
    """
    try:
        ext = cert.extensions.get_extension_for_oid(VENYA_PLANE_MARKER_OID)
    except x509.ExtensionNotFound:
        # The one refusal path, unchanged in wording from the dual-arc era: a
        # cert whose marker is anywhere other than the registered arc lands
        # here, which is exactly the closure this leg had to pin (#601).
        raise ValueError(
            "certificate carries no Venya plane marker — it predates the "
            "two-plane model and must be re-issued (RF-6 §3.2)"
        ) from None
    raw = ext.value
    if not isinstance(raw, x509.UnrecognizedExtension):
        # TRY004 would prefer TypeError, but this parser's contract is
        # fail-closed ValueError on every miss (§3.2) — a defensive guard for
        # a shape the library does not produce today.
        raise ValueError("plane marker is not the shipped unrecognized type — refusing")  # noqa: TRY004
    content = raw.value
    # Expect exactly one short-form DER UTF8String: tag 0x0C, definite
    # short-form length (< 0x80), no trailing bytes.
    if len(content) < 2 or content[0] != 0x0C or content[1] >= 0x80:
        raise ValueError("unparseable plane marker (not a short-form DER UTF8String)")
    if len(content) != 2 + content[1]:
        raise ValueError("unparseable plane marker (length mismatch)")
    try:
        plane = content[2:].decode("ascii")
    except UnicodeDecodeError:
        raise ValueError("unparseable plane marker (non-ASCII body)") from None
    if plane not in _VENYA_PLANES:
        raise ValueError(f"plane marker {plane!r} is outside the accepted set {_VENYA_PLANES}")
    return plane


def _build_san_for_identity(identity: str) -> x509.SubjectAlternativeName:
    """Build a SubjectAlternativeName extension for the given identity.

    Uses RFC822Name (email SAN) for email-style identities containing '@',
    and DNSName for hostname-style identities.

    Args:
        identity: The admin identity string.

    Returns:
        A SubjectAlternativeName extension value.
    """
    if "@" in identity:
        return x509.SubjectAlternativeName([x509.RFC822Name(identity)])
    else:
        return x509.SubjectAlternativeName([x509.DNSName(identity)])


#: The first words of the admin mint gate's refusal, and the handle the CLI matches on.
#: The renew road in the CLI package carries the same literal; the two are pinned to each other by a
#: cell in each package (the CLI cannot import the server).
ADMIN_MINT_REFUSAL_MARKER = "Admin mint refused:"


class AdminMintRefusedByRevocationRecord(ValueError):
    """The admin mint door refused a name that holds unexpired revocations (iid 846, ``R-3199``).

    A ``ValueError`` deliberately, and for one reason: ``routes/admin_certs.py`` already answers
    ``ValueError`` with a 400 whose detail is this text verbatim, and a raise from inside the signer is
    what rolls the elevation-token burn back with the transaction — so the operator who asked hears the
    actual reason and spends no security-key touch on it. That route is outside this leg (``R-3217``
    clause 2), so the shipped mapping is the road the sentence travels.
    """


def _refuse_mint_under_unexpired_revocation(identity: str, *, signer: str) -> None:
    """Refuse to mint an admin credential under a name the durable record still holds (iid 846).

    Admission is untouched: the name is on the allow-list AND the serial is not revoked, as shipped.
    What changes is the MINT door, so that "revoke this admin" survives a re-mint instead of being
    undone by one, and it does it with the durability ``iid 751``/``R-3169`` already established for the
    record — binding until that credential's own ``notAfter``.

    ONE table, per ``iid 838`` AC4: this reads the durable revocation record and nothing else. It never
    consults the admin allow-list and the refusal never speaks of listing, so a refusal cannot be read
    as an answer about who is enumerated. The name is advisory data on an entry whose verdicts are still
    serial-keyed; :func:`revocation_record.unexpired_revocations_for_identity` is its only reader.

    Two bounded pass-conditions, both stated rather than assumed, and both tested:

    * a record that is off or unconfigured answers nothing, so the gate is inert on exactly the
      pre-#751 face where the doors read the database alone (``warn_on_disabled_record`` journalled it
      at boot);
    * a revocation recorded before entries carried a name has no name to match, so a name whose only
      revocation is legacy mints. That credential is still refused at admission on its serial.

    A record that is present and cannot be read raises ``RevocationReadUnavailable`` out of here
    unchanged — the mint does not go ahead on an unknown answer, and the door in front of this signer
    answers that fault as a service fault (503), which is what the shipped class means.

    Args:
        identity: The admin identity the mint is about to write into the CN and the SAN.
        signer: Which mint is asking, for the journal line only. Deliberately NOT named `site`: the seam's
            site-label collector walks every ``site=`` keyword as a Prometheus label value
            (`test_revocation_scan_bound_654.py`), and a journal word must not enter that vocabulary.
    """
    record_dir, timeout_ms = revocation_record.settings(None)
    if record_dir is None:
        return

    entries = revocation_record.unexpired_revocations_for_identity(record_dir, identity, timeout_ms=timeout_ms)
    if not entries:
        return

    # Every entry the record still refuses under this name; the gate lifts on the LAST of them, because
    # one live revocation is enough to hold the name. ``not_after`` is written by ``_aware_utc``, so it
    # parses back aware — no naive read anywhere near a comparison (root AGENTS.md §13).
    release = max(datetime.fromisoformat(entry["not_after"]) for entry in entries)
    count = len(entries)
    logger.warning(
        "Admin mint refused at %s: the durable revocation record holds %d unexpired revocation%s under "
        "identity %r (serials %s), the last of them standing until %s (#846).",
        signer,
        count,
        "s" if count != 1 else "",
        identity,
        ", ".join(sorted(entry["serial"] for entry in entries)),
        release.isoformat(),
    )
    raise AdminMintRefusedByRevocationRecord(
        f"{ADMIN_MINT_REFUSAL_MARKER} the durable revocation record on this core holds {count} "
        f"unexpired revocation{'s' if count != 1 else ''} under the identity {identity!r}, so no "
        "admin certificate is issued under that name. Nothing was minted and no certificate in place "
        f"was changed. The record is the reason and it carries its own clock: the last entry stands "
        f"until {release.isoformat()}, the revoked credential's expiry, and the name mints again after "
        "that moment. Waiting is not the only way out — an operator can restore this name early with "
        f"`venya admin cert restore-name {identity!r}`, which spends its own security-key ceremony, "
        "journals who acted and when, and releases the name on this core. A restore re-admits the NAME "
        "to the mint door; the certificate that was revoked stays revoked and is still refused at "
        "admission on its serial."
    )


class AdminCAManager:
    """Manages the admin CA keypair, certificates, and signing operations.

    Separate from CAManager (executor CA). The admin CA is used exclusively
    for signing admin client certificates used in mTLS authentication of
    admin endpoints.

    The admin CA key is encrypted on disk using a passphrase from the
    VENYA_ADMIN_CA_KEY_PASSPHRASE environment variable.
    """

    def __init__(self, ca_path: Path, ca_security: CASecurityConfig | None = None) -> None:
        self.ca_path = ca_path
        self.ca_key_path = self.ca_path / "admin-ca.key"
        self.ca_cert_path = self.ca_path / "admin-ca.crt"

        if ca_security is not None:
            self._key_passphrase_env = ca_security.key_passphrase_env
        else:
            self._key_passphrase_env = "VENYA_ADMIN_CA_KEY_PASSPHRASE"  # nosec B105 — env var name, not a password

    @property
    def has_ca(self) -> bool:
        """Check if admin CA key/cert pair exists on disk."""
        return self.ca_key_path.exists() and self.ca_cert_path.exists()

    def initialize(self) -> None:
        """Generate a new admin CA keypair and self-signed certificate.

        Creates the admin CA directory (if needed), generates a keypair on the
        product's mint curve (``MINT_CURVE_NAME``, refs #889), and creates a self-signed admin CA
        certificate. The key is
        always stored encrypted: the passphrase comes from
        VENYA_ADMIN_CA_KEY_PASSPHRASE (or the configured admin passphrase env).

        Raises:
            RuntimeError: If admin CA already exists, or if no passphrase is
                set — nothing is created (#537).
        """
        if self.has_ca:
            raise RuntimeError(f"Admin CA already exists at {self.ca_path}")

        # #537: refuse before ANY filesystem work — see CAManager.initialize.
        if not _load_passphrase(self._key_passphrase_env):
            raise RuntimeError(_unencrypted_key_refusal(self._key_passphrase_env))
        # #573: floor refusal before any filesystem work — see CAManager.initialize.
        _refuse_if_below_floor(self._key_passphrase_env)
        # #891: the named base-size floor gates the NEW admin-CA mint, before any filesystem work
        # — the same "Nothing was written." door as the guards above. Call-time policy read.
        require_anchor_floor()

        self.ca_path.mkdir(parents=True, exist_ok=True)
        os.chmod(str(self.ca_path), 0o700)

        # Generate the keypair on the product's mint curve (`MINT_CURVE_NAME`, refs #889)
        private_key = ec.generate_private_key(mint_curve())

        # Load passphrase for encryption
        passphrase = _load_passphrase(self._key_passphrase_env)

        # Store private key (encrypted — see the guard above and #537)
        key_pem = _serialize_key_encrypted(private_key, passphrase, self._key_passphrase_env)
        # #499: create-time mode via os.open(..., 0o600) — see CAManager.initialize;
        # write_bytes() + chmod leaves the key body at 0666 & ~umask until the
        # chmod lands. The chmod stays as the exact final-state pin.
        key_fd = os.open(str(self.ca_key_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(key_fd, "wb") as key_handle:
            key_handle.write(key_pem)
        os.chmod(str(self.ca_key_path), 0o600)

        # Create self-signed admin CA certificate
        now = datetime.now(UTC)
        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Venya"),
                x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Admin Certificate Authority"),
                x509.NameAttribute(NameOID.COMMON_NAME, "Venya Admin CA"),
            ]
        )

        # #504: SKI + self-AKI, matching the installer's root-CA block
        # (install-venya-core.sh) — every CA in this product carries them.
        admin_ca_ski = x509.SubjectKeyIdentifier.from_public_key(private_key.public_key())
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + timedelta(days=ADMIN_CA_VALIDITY_DAYS))
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=None),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=False,
                    key_encipherment=False,
                    content_commitment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(admin_ca_ski, critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(admin_ca_ski),
                critical=False,
            )
        )

        cert = builder.sign(private_key, hashes.SHA256())

        cert_pem = cert.public_bytes(serialization.Encoding.PEM)
        self.ca_cert_path.write_bytes(cert_pem)
        os.chmod(str(self.ca_cert_path), 0o644)

        logger.info("Admin CA initialized at %s (encrypted=%s)", self.ca_path, passphrase is not None)

    def _load_ca_key(self) -> ec.EllipticCurvePrivateKey:
        """Load the admin CA private key from disk.

        Decrypts using the passphrase from VENYA_ADMIN_CA_KEY_PASSPHRASE.

        Returns:
            ECDSA private key instance.

        Raises:
            RuntimeError: If the key cannot be decrypted or passphrase not set, or
                — #541 — if the key on disk is plaintext while a passphrase is
                configured. That last case refuses with the approved #537 text
                instead of loading; the key is never re-wrapped or migrated.
        """
        passphrase = _load_passphrase(self._key_passphrase_env)
        # #573 read door, admin twin: same floor, same read wording, nothing loaded.
        _refuse_if_below_floor(self._key_passphrase_env, read_path=True)
        key_data = self.ca_key_path.read_bytes()

        is_encrypted = b"ENCRYPTED" in key_data

        if is_encrypted and not passphrase:
            raise RuntimeError(
                f"Admin CA key is encrypted but {self._key_passphrase_env} is not set. "
                "Set the environment variable before starting the server."
            )

        if not is_encrypted and passphrase:
            # Twin of CAManager.load_ca (#541): a configured passphrase against a plaintext key
            # on disk refuses loudly instead of logging and handing the passphrase to the loader,
            # which raised TypeError. Ruled: REFUSE LOUDLY, NO REWRAP — nothing is loaded,
            # re-encrypted or migrated. Shares #537's approved wording, naming the admin variable.
            raise RuntimeError(_unencrypted_key_refusal(self._key_passphrase_env))

        return _deserialize_key(key_data, passphrase, self.ca_key_path)

    def sign_admin_cert(self, admin_identity: str) -> tuple[x509.Certificate, bytes, bytes]:
        """Mint the bootstrap/machine-plane admin certificate (RF-6 §6.3, refs RF-7).

        This is the BOOTSTRAP path and nothing else. Its contract:

        * machine plane — the loopback/service credential the core uses
          against its own admin routes; no human session is involved, the
          identity is hostname-shaped (the installer's ``ADMIN_IDENTITY``),
          and the two-plane marker (RF-6 §3.2) is written at mint as
          ``machine``;
        * the keypair is generated and consumed in the same process on the
          same machine — the returned private key never crosses the network
          (ruling 4d scopes the unencrypted-on-disk question to exactly this
          key; the filesystem control is the installer's ``0600`` write);
        * what this mint OWNS is the returned bytes and nothing else: it opens
          no file, chooses no destination and sets no mode. The delivered
          leaf's destination, its enforced modes and the backup-exclusion
          statement are the caller's, and the ruled remedy for that delivery
          path is RF-10's installer commit, not this function (#565 site 1,
          ruling ``cdcde4e`` — the generation and the plaintext return stay as
          they are; tests/test_site1_destination_seam_565.py holds that line);
        * the only allowed caller is the installer bootstrap
          (``install-venya-core.sh``, the ``sign_admin_cert`` unpack). A
          caller-interlock cell asserts it — a route reaching this mint is
          a red suite, not a review finding
          (tests/test_bootstrap_mint_interlock_rf7.py);
        * the signature and return shape ``(cert, key_pem, cert_pem)`` stay
          byte-compatible with that unpack until RF-10's installer commit
          retires the key handoff. Changing the arity here breaks every
          fresh install.

        Human-plane certificates are NOT minted here — the elevation path is
        ``sign_admin_csr`` below (RF-6 §2.5b), which takes a caller-supplied
        CSR and returns a certificate and no private key.

        Args:
            admin_identity: The admin identity (used as CN and SAN DNS name).

        Returns:
            Tuple of (certificate, key_pem, cert_pem).
        """
        # iid 846: the mint gate runs before anything is drawn, so a refused name costs no serial, no
        # keypair and no CA load. Raising here leaves the caller's transaction unchanged.
        _refuse_mint_under_unexpired_revocation(admin_identity, signer="sign_admin_cert")
        ca_cert, ca_key = self._load_ca_cert_and_key()
        now = datetime.now(UTC)
        serial = int.from_bytes(secrets.token_bytes(8), "big")

        # Generate new keypair for this admin cert
        admin_key = ec.generate_private_key(mint_curve())

        subject = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Venya"),
                x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Admin"),
                x509.NameAttribute(NameOID.COMMON_NAME, admin_identity),
            ]
        )

        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_cert.subject)
            .public_key(admin_key.public_key())
            .serial_number(serial)
            .not_valid_before(now)
            .not_valid_after(now + timedelta(days=ADMIN_CERT_VALIDITY_DAYS))
            # #504: SKI + AKI referencing the admin CA — same placement and
            # from_issuer_public_key idiom as CAManager.sign_csr (executor
            # leaves), so admin leaves match the rest of the product's PKI.
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(admin_key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()),
                critical=False,
            )
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    key_encipherment=False,
                    content_commitment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.ExtendedKeyUsage(ADMIN_LEAF_EKU),
                critical=False,
            )
            .add_extension(
                _build_san_for_identity(admin_identity),
                critical=False,
            )
            # Bootstrap/machine plane, CA-written (RF-6 §3.2): this mint is
            # the marker's machine half, landed with the change itself so a
            # cert this path produces is never marker-less. Carried
            # NON-critical (s98, #588 option A): the app enforces the plane
            # in parse_plane_marker; see the module comment for the cost.
            .add_extension(
                _plane_marker_extension(PLANE_MACHINE),
                critical=False,
            )
        )

        cert = builder.sign(ca_key, hashes.SHA256())

        key_pem = admin_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        cert_pem = cert.public_bytes(serialization.Encoding.PEM)

        return cert, key_pem, cert_pem

    def sign_admin_csr(
        self,
        csr: x509.CertificateSigningRequest,
        identity: str,
        lifetime_seconds: int,
        crl_url: str | None = None,
    ) -> x509.Certificate:
        """Sign a CSR with the admin CA, producing a human-plane leaf (RF-6 §2.5b, §2.6).

        The admin variant of ``CAManager.sign_csr`` — same behavior table, with
        the two deltas that table names: EKU is CLIENT_AUTH only (an admin leaf
        is a client credential; SERVER_AUTH would let it impersonate a core
        endpoint), and the SAN comes from ``_build_san_for_identity`` (RFC822
        for ``@``-bearing identities, DNS otherwise) instead of a bare
        ``DNSName(executor_id)``. Lifetime is the caller's minutes-scale value
        — never a days-scale constant.

        The mint is not self-described (§2.6): every attribute of the CSR
        subject is discarded and the subject is rebuilt from the server-derived
        identity (O=Venya, OU=Admin, CN=identity), the SAN is built from that
        identity, and the two-plane marker (§3.2) is CA-written as ``human`` —
        a marker a CSR claims is never copied. The caller's public key is the
        only thing taken from the request.

        No private key is returned, and none is generated here — the keypair
        lives on the workstation that produced the CSR (ruling 3).

        Args:
            csr: The certificate signing request to sign (workstation-generated).
            identity: Server-derived admin identity (used as CN and SAN).
            lifetime_seconds: Leaf validity in seconds (minutes-scale by design;
                the authorization layer that chooses the value is chunk 2).
            crl_url: Optional CRL Distribution Point URL for CDP extension.

        Returns:
            Signed X.509 certificate — certificate only, never a key.

        Raises:
            ValueError: If the CSR self-signature does not verify, its public
                key is not an accepted ECDSA curve, or the identity/lifetime is
                not usable. Same error-class contract as ``sign_csr``: callers
                map ValueError to a client error (400) — it is bad input, not a
                CA fault. A RuntimeError from ``_load_ca_cert_and_key`` means
                the CA material itself is unusable and stays a service fault
                (503).
        """
        # iid 846: same gate on the human/elevation road, ahead of the CA load and the serial draw. A
        # refusal is a ValueError, so the caller answers 400 with this text and the token burn rolls
        # back with the transaction — no ceremony spent on a name the record still holds.
        _refuse_mint_under_unexpired_revocation(identity, signer="sign_admin_csr")
        ca_cert, ca_key = self._load_ca_cert_and_key()
        now = datetime.now(UTC)
        serial = int.from_bytes(secrets.token_bytes(8), "big")

        # Validate CSR — the shared contract with sign_csr, same error texts.
        if not csr.is_signature_valid:
            raise ValueError("CSR signature verification failed")

        pub_key = csr.public_key()
        if not is_accepted_key_family(pub_key):
            # ValueError, not TypeError (#503): this is caller-supplied CSR material,
            # and the caller maps ValueError to a clean 400. A TypeError here would
            # escape the route's error handling as a 500.
            raise ValueError(
                f"Unsupported CSR key type: {type(pub_key).__name__}. {csr_curve_hint()} "
                f"{algorithm_policy.family_refusal_sentence(type(pub_key).__name__)}"
            )
        if pub_key.curve.name not in accepted_csr_curve_names():
            raise ValueError(
                f"Unsupported curve: {pub_key.curve.name}. {csr_curve_hint()} "
                f"{algorithm_policy.curve_refusal_sentence(pub_key.curve.name)}"
            )

        # Server-derived identity and caller-supplied lifetime, both checked here
        # because both are part of what the mint binds (§2.6).
        if not identity:
            raise ValueError("identity must be a non-empty server-derived string")
        if lifetime_seconds <= 0:
            raise ValueError(f"lifetime_seconds must be positive, got {lifetime_seconds}")

        # Subject rebuilt from the server-supplied identity; the CSR subject
        # carries no authority (§2.6.1) — no CN passthrough, no O/OU copy.
        subject = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Venya"),
                x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Admin"),
                x509.NameAttribute(NameOID.COMMON_NAME, identity),
            ]
        )

        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_cert.subject)
            .public_key(csr.public_key())
            .serial_number(serial)
            .not_valid_before(now)
            .not_valid_after(now + timedelta(seconds=lifetime_seconds))
            # #504 placement rule, mirrored from sign_csr and sign_admin_cert:
            # SKI from the leaf public key, AKI from_issuer_public_key.
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(csr.public_key()),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()),
                critical=False,
            )
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    key_encipherment=False,
                    content_commitment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.ExtendedKeyUsage(ADMIN_LEAF_EKU),
                critical=False,
            )
            .add_extension(
                _build_san_for_identity(identity),
                critical=False,
            )
            # Human plane, CA-written (RF-6 §3.2). NON-critical (s98, #588
            # option A): enforcement is app-side in parse_plane_marker, and
            # an external verifier that does not know the OID will NOT
            # refuse the leaf — the accepted cost of that choice,
            # written into #588.
            .add_extension(
                _plane_marker_extension(PLANE_HUMAN),
                critical=False,
            )
        )

        # Add CRL Distribution Point if URL is provided (same optional wiring as
        # sign_csr; informational here — the real revocation point is the
        # in-process serial check, RF-6 §2.9).
        if crl_url:
            builder = builder.add_extension(
                x509.CRLDistributionPoints(
                    [
                        x509.DistributionPoint(
                            full_name=[x509.UniformResourceIdentifier(crl_url)],
                            relative_name=None,
                            reasons=None,
                            crl_issuer=None,
                        )
                    ]
                ),
                critical=False,
            )

        cert = builder.sign(ca_key, hashes.SHA256())
        return cert

    def _load_ca_cert_and_key(self) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
        """Load the admin CA certificate and private key.

        Returns:
            Tuple of (certificate, private_key).

        Raises:
            FileNotFoundError if a CA file is missing (pre-existing behavior —
                chunk 2's route is expected to check ``has_ca`` and map it to
                the service-fault class); RuntimeError when the key is present
                but unusable. Neither path is a ValueError: a CA that cannot
                load is never client input (RF-6 §2.5/§2.7 error-class contract).
        """
        ca_cert = x509.load_pem_x509_certificate(self.ca_cert_path.read_bytes())
        ca_key = self._load_ca_key()
        return ca_cert, ca_key

    def get_admin_ca_cert_pem(self) -> bytes:
        """Get the admin CA certificate in PEM format.

        Returns:
            PEM-encoded admin CA certificate bytes.
        """
        return self.ca_cert_path.read_bytes()

    def generate_crl(self, db_session, max_entries: int = MAX_CRL_ENTRIES) -> bytes:
        """Generate a DER-encoded Certificate Revocation List for admin certs.

        Args:
            db_session: SQLAlchemy session for querying revocations.
            max_entries: Maximum number of revocations to include; the default is the one shipped
                ceiling `MAX_CRL_ENTRIES`, shared with the executor face above (iid 876). The admin
                plane answers an over-ceiling population the same way the executor face does (#688:
                refuse rather than omit — the same rule, so the two planes never diverge in shape).

        Returns:
            DER-encoded CRL bytes.

        Raises:
            CRLPopulationExceedsCeiling: the population is larger than `max_entries` (#688).
        """
        from core.iam.models import AdminCertRevocation
        from sqlalchemy import asc, desc

        ca_cert, ca_key = self._load_ca_cert_and_key()
        now = datetime.now(UTC)

        # #463: same non-unique revoked_at class as the executor CRL above — the
        # admin family gets the identical tiebreaker, mirroring the executors.py
        # precedent so both CRL populations are determined by a total order.
        # #688: one row past the ceiling — the same discriminant as the executor face, so a
        # population larger than the artifact is refused here too, not served as a truncation.
        revocations = (
            db_session.query(AdminCertRevocation)
            .order_by(desc(AdminCertRevocation.revoked_at), asc(AdminCertRevocation.serial_number))
            .limit(max_entries + 1)
            .all()
        )
        if len(revocations) > max_entries:
            raise CRLPopulationExceedsCeiling(CRL_CEILING_EXCEEDED_DETAIL)

        builder = x509.CertificateRevocationListBuilder()
        builder = builder.issuer_name(ca_cert.subject)
        builder = builder.last_update(now)
        builder = builder.next_update(now + timedelta(hours=1))

        for rev in revocations:
            revoked_cert = (
                x509.RevokedCertificateBuilder()
                .serial_number(int(rev.serial_number, 16))
                .revocation_date(rev.revoked_at)
                .build(hashes.SHA256())
            )
            builder = builder.add_revoked_certificate(revoked_cert)

        crl = builder.sign(ca_key, hashes.SHA256())
        return crl.public_bytes(serialization.Encoding.DER)

    def purge_expired_revocations(self, db_session, retention_days: int) -> int:
        """Delete admin cert revocation records older than retention_days.

        Args:
            db_session: SQLAlchemy session.
            retention_days: Keep records for this many days.

        Returns:
            Number of deleted records.
        """
        from core.iam.models import AdminCertRevocation

        cutoff = datetime.now(UTC) - timedelta(days=retention_days)
        deleted_count = (
            db_session.query(AdminCertRevocation)
            .filter(AdminCertRevocation.revoked_at < cutoff)
            .delete(synchronize_session=False)
        )
        db_session.commit()
        return deleted_count
