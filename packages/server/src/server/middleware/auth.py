# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Session validation middleware.

Validates bearer tokens against active sessions and attaches
user info to request state. Admin and executor mTLS identity is
crypto-verified HERE (end-to-end-mtls-header-trust-removal #314): the
client certificate nginx forwards over the inner mTLS channel (extfile
path header) is re-verified against the CA the app holds itself. No
request header is ever identity — the X-Client-* header chain is
retired; no reads of those headers remain in this package (grep
interlock: tests/test_header_trust_interlock.py).
"""

import logging
import urllib.parse
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from core.utils.algorithm_policy import ANCHOR_KEY_FAMILIES, is_accepted_key_family
from core.utils.cert_serial import canonical_serial, serial_match_clause
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15
from cryptography.x509 import load_pem_x509_certificates
from cryptography.x509.oid import ExtensionOID, NameOID
from fastapi import Request, status
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import JSONResponse, Response

from .. import revocation_record
from ..ca import PLANE_MACHINE, parse_plane_marker
from ..revocation_read import (
    REVOCATION_UNAVAILABLE_DETAIL,
    RevocationReadUnavailable,
    bounded_read,
    current_lock_timeout_ms,
    for_site,
    is_missing_source,
    is_permission_lost,
    note_source_missing,
)

logger = logging.getLogger("venya.server")

#: #658 — the admin plane's own bounded-read site label. The executor plane collapses to
#: ``heartbeat`` / ``audit-ingest`` / ``executor-session`` / ``executor-mtls``, so an operator
#: reading ``venya_revocation_read_refusals_total{site=…}`` can tell *admin plane, locked* from
#: *executor plane, locked* at a glance. The refusal WORDING stays the one shared list-state
#: sentence (``REVOCATION_UNAVAILABLE_DETAIL``, pinned by
#: ``test_revocation_read_bound_603.py::TestAlerting::test_refusal_detail_is_one_constant_shared_by_both_stale_arms``),
#: because planes are told apart by this label and by the log line — never by two competing
#: sentences about the same fault.
ADMIN_MTLS_REVOCATION_SITE = "admin-mtls"

#: #839 — the admin allow-list arm's own sentence, used at BOTH allow-list sites (empty slot list
#: and an identity the list does not name). The certificate arm's sentence is a claim about a check
#: that on this path PASSED: the chain verified, the plane marker parsed, and the identity read
#: cleanly enough that the journal can name it. An operator following the old wire text checks the
#: certificate, the key and the CA — the three things that were fine — while the fix is a config
#: slot. It names the failed check, the slot that holds it and the file the slot is written in (#851),
#: and it echoes no identity and no list contents, so it cannot be read as an allow-list oracle. Same
#: 403 as before: this is wording, not semantics. Pinned by test_admin_403_names_failed_check_839.py.
#: #850 — the same sentence now names BOTH repair roads. The old Repair clause was the only one
#: written, and it is the road that widens the slot; the other road, proven on the bed (report 488
#: §2), was a credential minted under an identity the slot already enumerated, admitted with no
#: configuration change — and no shipped face said so. The added sentence names that road and
#: answers nothing of the name-versus-serial design question, which stays #846's. #839's bound
#: holds on the added words: still no identity, no list contents, no count.
#: Pinned by tests/test_admin_403_names_both_roads_850.py and tests/test_admin_403_names_its_file_851.py.
ADMIN_ALLOWLIST_403_DETAIL = (
    "Admin access requires a listed admin identity — this certificate verified against the admin "
    "CA, but its identity is not on this core's admin allow-list (VENYA_ADMIN_MTLS__KNOWN_ADMIN_IDS, "
    "the slot the installer writes in /opt/venya/.env). Repair (widens who may call admin APIs): add "
    "that identity to that slot on the core; the installer fills it from VENYA_ADMIN_IDENTITY. "
    "Non-widening road: a credential minted under an identity the slot already enumerates is admitted "
    "with no configuration change. docs/deployment-config.md names that file and the admin mTLS keys."
)


def _extract_identity_from_cert(cert: x509.Certificate) -> str:
    """Extract admin identity from a client certificate.

    Prefers SAN RFC822Name (email), then SAN DNSName, falls back to CN.

    Args:
        cert: The X.509 certificate to extract identity from.

    Returns:
        The identity string (SAN RFC822, SAN DNS, or CN value).

    Raises:
        ValueError: If certificate has neither SAN nor CN.
    """
    try:
        san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        emails = san_ext.value.get_values_for_type(x509.RFC822Name)
        if emails:
            return emails[0]
        dns_names = san_ext.value.get_values_for_type(x509.DNSName)
        if dns_names:
            return dns_names[0]
    except x509.ExtensionNotFound:
        pass
    cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if cn_attrs:
        return cn_attrs[0].value
    raise ValueError("Certificate has neither SAN nor CN")


def _inner_tls_cfg(request: Request) -> Any:
    """Return the InnerTLSConfig when fully wired for forwarded-cert reads, else None.

    An incomplete surface (no config, disabled, or no cert_pem_header) reads
    as "no certificate" everywhere — the mTLS gates then fail closed. There is
    deliberately NO header fallback (ruled Q5): a half-configured inner
    channel rejects, it does not downgrade.
    """
    config = getattr(request.app.state, "config", None)
    inner = getattr(config, "inner_mtls", None) if config is not None else None
    if inner is None or not inner.enabled or not inner.cert_pem_header:
        return None
    return inner


def _forwarded_client_cert(request: Request) -> x509.Certificate | None:
    """Read the nginx-forwarded OUTER client certificate PEM (unverified yet).

    nginx forwards the verified client cert as HEADER CONTENT: the stock
    ``ssl_client_escaped_cert`` variable (nginx >=1.13.5) emits the PEM
    URL-encoded, and the app percent-decodes it. There is NO filesystem
    read, NO path, NO prefix — the content itself is the carrier, so there
    is no traversal surface at all. Guards, each failing closed to None: the
    inner-mTLS surface must be fully wired; the header must be non-empty; the
    decoded bytes must be within the size ceiling; the payload must contain
    EXACTLY one PEM certificate block (concatenation tricks rejected); and
    the bytes must parse as a certificate.

    Why the app re-verifies the PEM even though nginx verified the chain at
    the outer TLS layer: end-to-end-mtls-header-trust-removal (#314) removes
    trust in nginx's forwarding entirely — the app's own crypto decision is
    the gate. Q6 invariant: uvicorn (0.52.1, pinned) discards the INNER peer
    certificate after verifying it, so nothing here — and nothing anywhere —
    can assert the nginx-peer identity at the app layer; the inner channel is
    an ingress seal, not an identity carrier.
    """
    inner = _inner_tls_cfg(request)
    if inner is None:
        return None
    raw = request.headers.get(inner.cert_pem_header)
    if not raw:
        return None
    data = urllib.parse.unquote_to_bytes(raw)
    if len(data) > inner.cert_max_bytes:
        logger.warning("Forwarded cert PEM exceeds size ceiling — rejected")
        return None
    if data.count(b"BEGIN CERTIFICATE") != 1:
        logger.warning("Forwarded cert PEM is not exactly one certificate block — rejected")
        return None
    try:
        return x509.load_pem_x509_certificate(data)
    except Exception:
        return None


def _admin_ca_certs(request: Request) -> list[x509.Certificate] | None:
    """Admin-plane trust anchors: startup-loaded bundle, else the configured CA file."""
    loaded = getattr(request.app.state, "admin_trusted_cas", None)
    if loaded:
        return list(loaded)
    config = getattr(request.app.state, "config", None)
    ca_cert = getattr(getattr(config, "admin_mtls", None), "ca_cert", None)
    if not ca_cert:
        return None
    try:
        return load_pem_x509_certificates(Path(ca_cert).read_bytes())
    except Exception:
        logger.exception("Cannot load admin CA bundle from %s — admin mTLS fails closed", ca_cert)
        return None


def _executor_ca_certs(request: Request) -> list[x509.Certificate] | None:
    """Executor-plane trust anchors: the Root CA the CA manager already holds."""
    ca_manager = getattr(request.app.state, "ca_manager", None)
    if ca_manager is not None:
        try:
            return load_pem_x509_certificates(ca_manager.get_ca_cert_pem())
        except Exception:
            logger.exception("Cannot read Root CA from the CA manager — executor mTLS fails closed")
            return None
    config = getattr(request.app.state, "config", None)
    ca_dir = getattr(config, "ca_dir", None)
    if not ca_dir:
        return None
    try:
        return load_pem_x509_certificates((Path(ca_dir) / "ca.crt").read_bytes())
    except Exception:
        return None


def _cert_signature_verifies(cert: x509.Certificate, issuer: x509.Certificate) -> bool:
    """Check whether a leaf's signature cryptographically verifies against a CA anchor.

    Every miss still answers `False` — the caller fails the request closed either way — but the two
    misses are no longer the same silent `False`. An anchor whose key family this check does not verify
    and an anchor that signed something else used to be indistinguishable to an operator reading a log
    (refs #889, with the companion issue filed under leg 2321); each now names its own reason.
    """
    try:
        public_key = issuer.public_key()
    except Exception as exc:
        logger.warning("Leaf issuer key unreadable (%s: %s) — the leaf fails closed", type(exc).__name__, exc)
        return False
    if not is_accepted_key_family(public_key, ANCHOR_KEY_FAMILIES):
        logger.warning(
            "Leaf issuer key type %s is not a family this check verifies — the leaf fails closed",
            type(public_key).__name__,
        )
        return False
    try:
        if isinstance(public_key, ec.EllipticCurvePublicKey):
            public_key.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))
            return True
        if isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(
                cert.signature,
                cert.tbs_certificate_bytes,
                PKCS1v15(),
                cert.signature_hash_algorithm,
            )
            return True
    except Exception as exc:
        logger.warning(
            "Leaf signature does not verify against the anchor (%s) — the leaf fails closed", type(exc).__name__
        )
        return False
    return False


def _verify_forwarded_cert(request: Request, cert: x509.Certificate, ca_certs: list[x509.Certificate]) -> bool:
    """Crypto-verify a forwarded leaf against its PLANE's CA set (per-plane binding, ruled Q4).

    Checks, every miss returning False (fail-closed): the issuer is a
    presented trust anchor whose BasicConstraints says CA; the leaf's
    validity window holds (plus the configured clock-skew tolerance — nginx
    dropped expired certs at the outer TLS layer; end-to-end the app must
    check too, since app-side verification is now the gate); and the
    signature verifies against that anchor.

    cryptography 50.0.0 (the pin) exposes NO public X.509 path builder
    (``hazmat.primitives.verification`` is absent from the wheel — verified
    against the installed version), so the leaf→single-anchor check is
    explicit. Every CA we issue (root, admin, executor leaves) is one
    signature link under a CA-flagged anchor; multi-hop chains are not an
    issued shape in this product. When a transition bundle contains multiple
    anchors with the same subject name (e.g. during CA rotation), every
    candidate anchor is evaluated until one verifies or all fail closed.
    """
    config = getattr(request.app.state, "config", None)
    tolerance = getattr(getattr(config, "clock_skew", None), "cert_tolerance_seconds", 0) or 0
    now = datetime.now(UTC)
    if now < cert.not_valid_before_utc - timedelta(seconds=tolerance):
        return False
    if now > cert.not_valid_after_utc + timedelta(seconds=tolerance):
        return False
    for issuer in ca_certs:
        if issuer.subject != cert.issuer:
            continue
        try:
            if not issuer.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                continue
        except x509.ExtensionNotFound:
            continue
        if _cert_signature_verifies(cert, issuer):
            return True
    return False


def _register_observed_admin_credential(backend: Any, cert: Any, presented_serial: str, principal: str) -> None:
    """Record a just-VERIFIED admin credential in the #684 population. Best-effort.

    Two deliberate properties, each because the wrong version of this would be worse than
    the defect it prevents:

    * **Never denies.** The caller has already passed chain, plane, allowlist and
      revocation; a registry fault is logged and the request continues. Turning an
      authorized request into an error because a bookkeeping write failed would be a new
      outage, not a fix.
    * **Never infers or clears a revocation.** This writes registration facts only, and
      the table has no ``revoked_at`` column to write. A revoked certificate cannot reach
      here at all — the ``revoked is not None`` arm refused it upstream — so nothing here
      can un-revoke anything, and ``AdminCertRevocation`` stays the single revocation
      authority the CRL builder reads.

    ``register_admin_credential`` is an insert-or-``present`` no-op keyed on the canonical serial: one
    lookup per repeat, no duplicate row, and one appearance stated — what this road ADDS rides the
    ledger as ``admin_cert_registered``, with ``principal`` as its actor. Low-volume routes; no cache.
    """
    try:
        from ..admin_registry import SOURCE_OBSERVED_ADMISSION, facts_from_certificate, register_admin_credential

        session = backend.get_session()
        try:
            register_admin_credential(session, facts_from_certificate(cert), SOURCE_OBSERVED_ADMISSION, principal)
            session.commit()
        finally:
            session.close()
    except Exception as exc:  # never a denial, never silent
        logger.warning(
            "Admin credential registry: could not record the admitted credential %s (%s) — that "
            "credential may not be revocable until it is enrolled at "
            "POST /api/v1/admin/certs/register (#684).",
            presented_serial,
            exc,
        )


class SessionMiddleware(BaseHTTPMiddleware):
    """Validates session tokens and manages token rotation.

    Accepts authentication via HttpOnly cookie (browser) or Bearer token
    (CLI). Extracts the token, looks up the session, validates it's not
    expired, and attaches user info to request.state.auth_user.
    """

    # Paths that don't require authentication
    PUBLIC_PATHS = frozenset(
        {
            "/api/v1/health",
            "/health",  # bare alias of /api/v1/health (same handler, same payload)
            "/api/v1/ready",
            "/api/v1/auth/login/start",
            "/api/v1/auth/login/complete",
            "/api/v1/auth/login/browser/challenge",
            "/api/v1/auth/login/browser/assert",
            "/api/v1/auth/refresh",
            # #341: the cookie-plane refresh twin. Public BY DESIGN — the
            # handler self-gates; #526 (browser-refresh-unreachable-for-idle-
            # expired-session) made the self-gate REAL: browser_refresh
            # resolves the cookie row and applies check_refresh_window (HARD
            # CAP only, Option A — the bearer tier's ruled semantics), so an
            # idle-expired cookie session stays refreshable until the hard
            # cap, exactly like the bearer tier. Past the cap / unknown
            # token: the uniform 401 "Invalid or expired session".
            "/api/v1/auth/refresh/browser",
            "/api/v1/init",
            "/api/v1/init/complete",
            # #450: "/api/v1/init/reset" left this set. It deletes every user,
            # credential, role and membership on the core, so it is no longer
            # reachable anonymously — see BOOTSTRAP_PATHS below for how the
            # pre-initialization bootstrap caller still reaches the handler.
            "/api/v1/recovery",
            "/api/v1/executors/register",
            "/api/v1/executors/certs/revocation-list",
            "/api/v1/executors/certs/crl",
            "/api/v1/enroll/browser/start",
            "/api/v1/enroll/browser/complete",
            "/api/v1/enroll/browser",
            # #743: agent-credential redemption. The enrollment token IS the credential for
            # this one call — single-use, hashed at rest, short-lived, bound to one registry row
            # (b1's shape: the agent host redeems remotely and never holds the owner's session).
            # Everything agent-side BEHIND this call (the door checks, C-1) is gated; the mint
            # and renew calls are NOT here — they require the owner's own session.
            "/api/v1/agents/redeem",
            # --- static HTML pages: no auth required ---
            "/",  # login page (public)
            "/enroll",  # user enrollment page (public)
            "/enroll-admin",  # admin enrollment page (public)
        }
    )

    # Bootstrap-plane paths (#450). Authentication is OPPORTUNISTIC here: an
    # identity is attached when the caller presents one (crypto-verified admin
    # mTLS certificate, or a valid bearer/cookie session), but nothing is
    # DENIED at this layer. The handler owns the decision, because on a core
    # that has never been initialized no identity can exist yet — the CLI's
    # `venya init --installation-reset` bootstrap call posts here before any
    # admin account exists (see cli/commands.py cmd_init). The route's own
    # "is the deployment initialized?" predicate is the gate.
    #
    # RF-7 chunk 2 (RF-6 §6.5, first-human chicken-and-egg):
    # /api/v1/admin/certs/issue joins this set because the credential it mints
    # IS the credential an admin-cert gate would require — a brand-new install
    # has no human cert to present. This is the #450 treatment reused as the
    # dossier recommends ("reuse an existing mechanism ... do not invent a
    # third"), not a new mechanism: opportunistic identity, handler decides.
    BOOTSTRAP_PATHS = frozenset({"/api/v1/init/reset", "/api/v1/admin/certs/issue"})

    # Prefixes that don't require authentication
    PUBLIC_PREFIXES = ("/static/",)  # static assets (CSS, JS, images)

    # Session-demanding admin paths (ticket recovery-reissue-mtls-identity-
    # collision #340, ruled A): when admin-mTLS is enabled the cert is only
    # ONE of two credentials — these routes must ALSO authenticate the
    # presented bearer/cookie session, so the admin-mTLS branch verifies the
    # cert, marks request.state.admin_cert_verified, and falls through to
    # the session branch instead of short-circuiting. Exact strings only;
    # every other admin path keeps the cert-only short-circuit byte-for-byte.
    SESSION_REQUIRED_ADMIN_PATHS = frozenset(
        {
            "/api/v1/admin/recovery-code/reissue",
            # RF-7 chunk 2: the mint path is in BOTH sets, and the two existing
            # treatments compose (see the branch in dispatch) — BOOTSTRAP makes
            # the certificate OPTIONAL, this set makes the presented session the
            # SECOND credential and the identity the mint runs as. Membership in
            # existing sets, evaluated by existing code: no third mechanism.
            # The handler still refuses a cert-only caller (routes/
            # admin_certs.py::_require_human_session) — #340-A: cert-alone
            # never mints.
            "/api/v1/admin/certs/issue",
        }
    )

    ACCESS_TOKEN_COOKIE = "venya_access_token"  # nosec B105 — cookie name, not a password

    def __init__(self, app: Any = None, max_token_age: float = 300.0) -> None:
        """
        Args:
            app: The next ASGI app.
            max_token_age: Maximum age in seconds for a bearer token before
                requiring refresh.
        """
        super().__init__(app)
        self.max_token_age = max_token_age

    def _extract_session_token(self, request: Request) -> str | None:
        """Session token from cookie (browser priority) or Bearer header (CLI)."""
        token = request.cookies.get(self.ACCESS_TOKEN_COOKIE)
        if token:
            return token
        auth_header = request.headers.get("authorization", "")
        if auth_header.startswith("Bearer "):
            return auth_header[7:]
        return None

    def _is_admin_route(self, path: str) -> bool:
        """Check if path is an admin endpoint.

        Args:
            path: The request URL path.

        Returns:
            True if this is an admin route.
        """
        return path.startswith("/api/v1/admin/")

    async def _validate_admin_mtls(
        self,
        request: Request,
        *,
        deny_on_missing_cert: bool = True,
    ) -> JSONResponse | None:
        """Validate the crypto-forwarded client certificate for admin routes.

        When admin_mtls is enabled and the path is an admin route, this
        performs the validation chain (identity read ONLY from a
        cryptographically verified certificate — #314 retired the header
        chain; ruled Q4 binds this plane to the ADMIN CA set, so a Root-CA
        cert — e.g. an executor cert — is refused at the chain check before
        any identity comparison):
        1. Read the nginx-forwarded client-cert PEM (_forwarded_client_cert
           guards) and verify it against the admin trust anchors — missing,
           unparseable, path-escaping, expired, or foreign-chain all fail
           closed 403.
        2. Extract identity from the VERIFIED certificate (SAN RFC822 → SAN
           DNS → CN, _extract_identity_from_cert), check against
           known_admin_ids — an EMPTY allowlist FAILS CLOSED (ticket
           sec-admin-mtls-allowlist-revocation #15). Both allow-list arms answer 403 with
           ``ADMIN_ALLOWLIST_403_DETAIL``, the sentence that names the list (#839): a verified
           certificate is never refused with a claim about the certificate. The body names the
           slot, never its contents.
        3. Check the verified certificate's serial against
           AdminCertRevocation — in-process revocation enforcement, under the
           bounded revocation-read deadline (#658) and through the same
           savepoint-scoped seam #603 shipped for the executor plane. THREE arms,
           all refusals: a matching row fails closed 403 "Admin certificate
           revoked" (ticket sec-admin-mtls-allowlist-revocation #16; a forwarded
           cert always carries a serial, so the former missing-header branch is
           gone); a read that cannot answer inside its lock deadline refuses 503
           with the shared list-state sentence — UNAVAILABLE, never an all-clear
           and never a revocation claim; any other lookup/backend fault fails
           closed 403 exactly as it does today.

        Args:
            request: The FastAPI request.
            deny_on_missing_cert: True (admin routes) -> a request with no
                client certificate is denied 403, exactly as before.
                False (BOOTSTRAP_PATHS, #450) -> "no certificate presented" is
                simply "no identity": the request continues unauthenticated and
                the handler decides. A certificate that IS presented still runs
                the whole chain/allowlist/revocation check below and denies 403
                on any failure — nothing about a verified-credential comparison
                is relaxed.

        Returns:
            JSONResponse with 403 if validation fails, None if all checks pass
            (or, with deny_on_missing_cert=False, if nothing was presented).
        """
        config = getattr(request.app.state, "config", None)
        if not config or not config.admin_mtls.enabled:
            return None

        path = request.url.path.rstrip("/") if request.url.path != "/" else request.url.path
        if not (self._is_admin_route(path) or path in self.BOOTSTRAP_PATHS):
            return None

        # Step 1: crypto-verified client cert against the ADMIN-plane anchors
        cert = _forwarded_client_cert(request)
        admin_cas = _admin_ca_certs(request) if cert is not None else None
        if cert is None and not deny_on_missing_cert:
            # Bootstrap plane (#450): absence of a certificate is not a denial —
            # the pre-initialization bootstrap caller has no certificate to
            # offer. Anything that IS offered falls through to the full
            # verification below and fails closed.
            logger.debug("Bootstrap path %s: no client certificate presented", path)
            return None
        if cert is None or admin_cas is None or not _verify_forwarded_cert(request, cert, admin_cas):
            logger.warning(
                "Admin route %s: no crypto-verified client certificate — failing closed. "
                "Recovery: ensure the installer regenerated the nginx site (inner mTLS channel "
                "forwards the client cert file) and both nginx and venya-core restarted in the "
                "SAME maintenance window.",
                path,
            )
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": "Admin access requires valid client certificate"},
            )

        # Step 2: identity = SAN (RFC822 → DNS) or CN of the VERIFIED cert
        try:
            identity = _extract_identity_from_cert(cert)
        except ValueError:
            logger.warning("Admin route %s: verified certificate has neither SAN nor CN", path)
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": "Admin access requires valid client certificate"},
            )

        # Step 2.5 — the credential PLANE, read from the CA's own marker
        # (RF-6 §3.2, refs RF-7 chunk 2). This runs BEFORE the static allowlist
        # because the plane is what DECIDES which policy applies: a machine cert
        # is slot-shaped and stays checked against known_admin_ids; a human cert
        # is person-shaped and the allowlist does not apply to it (§3.2). A
        # marker read placed after the allowlist could never admit a human cert
        # at all.
        #
        # Fails closed: no marker, an unparseable marker, or a value outside
        # {machine, human} all refuse 403 with the re-issue requirement named
        # (§3.2, §3.8 row 5). Nothing here defaults into a plane.
        try:
            plane = parse_plane_marker(cert)
        except ValueError as e:
            logger.warning("Admin route %s: plane marker refused — failing closed (%s)", path, e)
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={
                    "detail": (
                        "Admin certificate predates the two-plane model and must be re-issued — "
                        "it carries no credential-plane marker. Repair: sign in and pass the "
                        "security-key ceremony again for a short-lived certificate."
                    )
                },
            )

        # Allowlist FAILS CLOSED when empty (ticket
        # sec-admin-mtls-allowlist-revocation #15) and stays a defense-in-depth
        # layer ON THE MACHINE PLANE ONLY: an Admin-CA machine cert must still
        # name an enumerated identity, byte-for-byte as before this change. The
        # human plane skips the list by ruling (RF-6 §3.2) — its identity is a
        # person's user_id, which is not and must not be enumerated in a config
        # slot; what authorizes a human on EVERY use is the role lookup in
        # require_admin (§3.3), not this list.
        known_ids = config.admin_mtls.known_admin_ids  # type: ignore[union-attr]
        if plane == PLANE_MACHINE:
            if not known_ids:
                logger.warning(
                    "Admin route %s: known_admin_ids is EMPTY — failing closed. "
                    "Set VENYA_ADMIN_IDENTITY (the installer writes it); ticket "
                    "sec-admin-mtls-allowlist-revocation.",
                    path,
                )
                return JSONResponse(
                    status_code=status.HTTP_403_FORBIDDEN,
                    content={"detail": ADMIN_ALLOWLIST_403_DETAIL},
                )
            if identity not in known_ids:
                logger.warning("Admin route %s: identity '%s' not in known_admin_ids", path, identity)
                return JSONResponse(
                    status_code=status.HTTP_403_FORBIDDEN,
                    content={"detail": ADMIN_ALLOWLIST_403_DETAIL},
                )
        elif not known_ids:
            # Records that an empty slot list no longer stands between a HUMAN
            # cert and the role table. The gate moved; it did not disappear.
            logger.info(
                "Admin route %s: human-plane cert '%s' admitted with known_admin_ids EMPTY — "
                "the list does not apply to this plane (RF-6 §3.2); require_admin's "
                "role lookup is the gate.",
                path,
                identity,
            )

        # Step 3: in-process revocation check on the VERIFIED cert's serial
        # (ticket sec-admin-mtls-allowlist-revocation #16). POST
        # /admin/certs/revoke records AdminCertRevocation rows; nginx has no
        # ssl_crl, so this lookup is the enforcement point. The serial can no
        # longer be "absent" (it comes from the certificate object, not a
        # header) — the former missing-header fail-closed branch is retired by
        # construction; backend-absence and lookup-error still fail closed.
        # Serial match is case- AND padding-insensitive (ticket
        # cert-serial-canonicalization-mismatch #481): the serial is written in
        # the ONE canonical form, and the lookup compares match keys so legacy
        # rows stored unpadded/upper/lower still refuse the certificate they
        # name. (Before this, a 1/16-of-serials slice got a revocation that
        # recorded green and never took effect.)
        presented_serial = canonical_serial(cert.serial_number)

        backend = getattr(request.app.state, "backend", None)
        if backend is None:
            logger.warning("Admin route %s: backend unavailable — failing closed", path)
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": "Admin access requires valid client certificate"},
            )

        db = backend.get_session()
        try:
            from core.iam.models import AdminCertRevocation, AdminCredential

            from ..admin_registry import SOURCE_OBSERVED_ADMISSION

            # #658: this read is now BOUNDED, through the same savepoint-scoped lock deadline the
            # executor plane got in #603 — not a second implementation of it. A held
            # ACCESS EXCLUSIVE on admin_cert_revocations (its own purge path is
            # ``server/ca.py::AdminCAManager.purge_expired_revocations``) used to park this
            # synchronous SQLAlchemy call inside an ``async def``, on the ordinary pool, on the SAME
            # single-worker core event loop #603 measured freezing for 57 s. Both SELECTs below share
            # one deadline window, because the seam's ``SET LOCAL`` spans the savepoint, not the
            # statement.
            #
            # What is NOT changed: the decision. A row that matches still answers 403
            # "Admin certificate revoked" byte-for-byte, and an unrelated fault still answers the
            # shipped fail-closed 403 below it. Only the LOCK-WAIT arm is new, and it refuses too —
            # with the list-state 503, because "the server could not check" is not the same claim as
            # "this credential is not authorized", and an operator who reads the second one will go
            # and rotate a perfectly good certificate. It is never an all-clear and never a
            # pass-through: the request is REFUSED either way.
            record_dir, record_timeout_ms = revocation_record.settings(config)
            durable_hit = False
            with bounded_read(db, site=ADMIN_MTLS_REVOCATION_SITE):
                revoked = (
                    db.query(AdminCertRevocation)
                    .filter(serial_match_clause(AdminCertRevocation.serial_number, presented_serial))
                    .first()
                )
                # #751 (shape 2): the durable record is the second store, and the admission rule is
                # the UNION of refusals — a serial either store names is refused, with no primacy
                # between them. It is consulted only where the database said nothing, so a row that
                # already answers keeps its own sentence and its own reason, and it is consulted
                # BEFORE the admission logging below, because a serial the record names was never
                # "admitted as UNKNOWN-BUT-UNREVOKED" and saying so would be the false line this row
                # exists to remove. A record this door cannot read raises
                # ``RevocationReadUnavailable`` into the SAME arm the bounded database read uses, so
                # an unreadable record answers the list-state 503 and never an all-clear (C8/N8).
                if revoked is None:
                    durable_hit = revocation_record.is_revoked(
                        record_dir, presented_serial, timeout_ms=record_timeout_ms
                    )
                if revoked is None and not durable_hit:
                    # One line at the enforcement point, naming WHICH no-match this is
                    # (#481). #481's reasoning was that an empty revocation table means a
                    # FRESH INSTALL. #751 retires that premise: the documented fleet wipe
                    # drops the database and never touches /var/lib/venya, where the CA
                    # lives, so after that act the table is empty under an OLD, still
                    # trusted CA and every credential issued before the drop is CA-valid,
                    # unexpired, and named by no table this path reads — admitted, and
                    # logged as routine.
                    #
                    # What this path CAN check is registration, not table population:
                    # ``admin_credentials`` is written by the boot reader, the mint route
                    # and the operator's register verb. A row whose source is
                    # ``observed-admission`` is written by the admission further down this
                    # same function, so treating it as enrollment would be circular — the
                    # same reasoning #684 gives for not reading membership out of the
                    # revocation table. This read stays INSIDE the same ``bounded_read``
                    # as the two above it, so a lock stall here refuses (503) rather than
                    # admitting with an unverified claim (#658).
                    rows_exist = db.query(AdminCertRevocation.serial_number).first() is not None
                    enrolled = (
                        db.query(AdminCredential.serial_number)
                        .filter(
                            serial_match_clause(AdminCredential.serial_number, presented_serial),
                            AdminCredential.source != SOURCE_OBSERVED_ADMISSION,
                        )
                        .first()
                        is not None
                    )
                    rows_note = (
                        "no revocation row matched the rows on file" if rows_exist else "no revocation rows exist"
                    )
                    if enrolled:
                        logger.info(
                            "Admin route %s: serial %s admitted — enrolled credential, %s",
                            path,
                            presented_serial,
                            rows_note,
                        )
                    else:
                        logger.warning(
                            "Admin route %s: serial %s admitted as UNKNOWN-BUT-UNREVOKED — the certificate "
                            "verifies against this core's admin CA, %s, and no enrolled row in "
                            "admin_credentials names this serial. Registration is the checkable premise here, "
                            "not table population: a database dropped under a surviving CA leaves no enrolled "
                            "row for anything issued before it. This line does not say the credential is "
                            "revoked and does not say it is new — confirm it is a credential you issued, and "
                            "revoke it at POST /api/v1/admin/certs/revoke if it is not.",
                            path,
                            presented_serial,
                            rows_note,
                        )
        except RevocationReadUnavailable as e:
            # ORDER MATTERS: this arm must stay ABOVE the fail-closed ``except Exception`` below.
            # RevocationReadUnavailable is a RuntimeError, so a generic arm placed first swallows it
            # and the bounded refusal silently becomes a 403 about the credential — the collision
            # #658's truth table exists to prevent. Pinned structurally AND behaviorally by
            # tests/test_admin_revocation_read_bound_658.py.
            logger.warning(
                "Admin route %s: revocation read refused under the %d ms lock deadline — failing "
                "closed as UNAVAILABLE, not as a revocation: %s",
                path,
                current_lock_timeout_ms(),
                e,
            )
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={"detail": REVOCATION_UNAVAILABLE_DETAIL},
            )
        except Exception as exc:
            # #836: a revocation SOURCE that is gone is an availability fault, not a statement about
            # the credential. A renamed or dropped ``admin_cert_revocations`` — or a migration that
            # never landed — raises SQLSTATE 42P01 here, and the caller's certificate verified
            # minutes before and will again. So this arm answers the SAME list-state 503 the lock
            # and scan refusals answer, on the SAME counter, and names the source in the journal:
            # an operator reading "bring a valid client certificate" would rotate a good
            # certificate and the fault would stay. It is still a refusal, never an all-clear.
            # Any other fault keeps the shipped fail-closed pair below it, byte-for-byte.
            # #837: a revoked GRANT on that relation (SQLSTATE 42501) is the same availability
            # fault wearing different SQL — the relation is on disk and the SELECT was refused, so
            # the certificate that verified minutes ago is still good. One arm, one counter, one
            # 503; only the CAUSE clause in the line differs, because the repair is a GRANT and not
            # a migration.
            if is_missing_source(exc) or is_permission_lost(exc):
                note_source_missing(ADMIN_MTLS_REVOCATION_SITE, exc)
                logger.warning(
                    "Admin route %s: the revocation source is %s — failing closed as "
                    "UNAVAILABLE, not as a revocation and not as a credential fault: %r",
                    path,
                    "unreachable (its GRANT was revoked)" if is_permission_lost(exc) else "missing",
                    exc,
                )
                return JSONResponse(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    content={"detail": REVOCATION_UNAVAILABLE_DETAIL},
                )
            logger.exception("Admin route %s: revocation lookup failed — failing closed", path)
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": "Admin access requires valid client certificate"},
            )
        finally:
            db.close()

        if revoked is not None or durable_hit:
            if durable_hit and revoked is None:
                # One journalled line per serial per process, saying which store refused: after a
                # database act the row is GONE, and an operator who reads only "revoked" will go
                # looking for a row that was never the problem (#751).
                revocation_record.note_admission_refusal(record_dir, presented_serial)
            logger.warning(
                "Admin route %s: certificate serial %s is revoked (reason: %s)",
                path,
                presented_serial,
                revoked.reason if revoked is not None else revocation_record.RECORD_REFUSAL_REASON,
            )
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": "Admin certificate revoked"},
            )

        # All checks passed. The `caller` key stays for plane identification
        # (logging, audit, plane-aware route logic); what §3.3 removes is the
        # authorization BYPASS on the human plane, and that lives in
        # require_admin — plus the plane itself, so a dependency can tell the
        # two shapes apart without re-reading the certificate.
        #
        # #684 POPULATION, at the enforcement point: a credential that has just been
        # CRYPTOGRAPHICALLY VERIFIED and admitted is, by definition, a credential this
        # core vouches for, so it belongs in ``admin_credentials`` — and the revoke verb
        # can only refuse the unknown if the known is recorded. This is what makes the
        # operator's own working credential revocable on a core that never set
        # ``VENYA_ADMIN_CERT`` and never called the mint or register route: the boot
        # reader needs a path, the mint needs a ceremony, the register needs a PEM, and
        # this needs only the certificate the caller is already presenting.
        #
        # Best-effort and NON-FATAL by construction: a registry write failure must never
        # turn an authorized request into a denial (the enforcement decision above already
        # passed), and it is logged, not swallowed. ``register_admin_credential`` is an
        # insert-or-``present`` no-op keyed on the canonical serial, so the steady state
        # costs one indexed lookup per admission and rewrites nothing.
        _register_observed_admin_credential(backend, cert, presented_serial, identity)

        request.state.admin_cert_plane = plane
        request.state.auth_user = {"caller": "admin", "user_id": identity, "plane": plane}
        return None

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        # Normalize path: strip trailing slash except for root "/"
        path = request.url.path.rstrip("/") if request.url.path != "/" else request.url.path

        # Skip auth for public paths
        if path in self.PUBLIC_PATHS:
            return await call_next(request)

        # Skip auth for public path prefixes
        if any(path.startswith(prefix) for prefix in self.PUBLIC_PREFIXES):
            return await call_next(request)

        # Executor session paths (filter / secrets-revoke): require a verified
        # executor mTLS identity (ticket sec-executor-session-path-no-auth —
        # the URL regex alone used to grant caller=executor with no credential
        # check, an anonymous secret-confirmation oracle + audit-forgery hole).
        if self._is_executor_session_path(request.url.path):
            executor_result = await self._validate_executor_mtls(request)
            if executor_result is not None:
                return executor_result
            # auth_user set by _validate_executor_mtls
            return await call_next(request)

        # Heartbeat: executor mTLS as well (ticket
        # sec-endpoint-ratelimit-hardening #7 — was PUBLIC: unauthenticated
        # fleet-liveness stamping + revocation/rotation oracle). Runs with
        # reject_revoked=False: the F3 ride-along ruling makes the 200
        # {revoked:true} RESPONSE the fast cooperative-stop channel — a 403
        # here would kill it (user ruling B1 2026-09-20). The route binds
        # body executor_id to the cert CN and skips the row write for
        # revoked callers.
        if request.url.path == "/api/v1/heartbeat":
            executor_result = await self._validate_executor_mtls(request, reject_revoked=False)
            if executor_result is not None:
                return executor_result
            return await call_next(request)

        # Audit-forwarder ingest: executor mTLS (ticket
        # audit-forwarder-server-sink #307). Runs with reject_revoked=False
        # per D2 ruling (2026-10-01): a REVOKED registered executor's
        # forwarded evidence still LANDS, route-side flagged
        # fields.sender_revoked=true — pre-revocation rejections may be the
        # evidence motivating the revocation. NOTE the purpose differs from
        # the heartbeat's reject_revoked=False: there it is the advisory
        # cooperative-stop channel (ruling B1); here it is EVIDENCE
        # PRESERVATION — a 403-retry loop would end in the forwarder's
        # drop-oldest spool loss. Forged/unregistered senders still get the
        # full 401/403 refusal; the route re-checks caller == "executor".
        if request.url.path == "/api/v1/audit/ingest":
            executor_result = await self._validate_executor_mtls(request, reject_revoked=False)
            if executor_result is not None:
                return executor_result
            return await call_next(request)

        # Bootstrap plane (#450): POST /api/v1/init/reset left PUBLIC_PATHS, so
        # an anonymous caller is no longer waved through. Identity is attached
        # when one is offered — admin mTLS certificate first (the headless-core
        # CLI form), otherwise a bearer/cookie session — and the request then
        # reaches the handler either way. The handler refuses anything that did
        # not authenticate as an admin once the deployment is initialized; a
        # core with nothing to protect yet (fresh install, abandoned ceremony)
        # has no identity to require and keeps its bootstrap path.
        if path in self.BOOTSTRAP_PATHS:
            config = getattr(request.app.state, "config", None)
            if config and config.admin_mtls.enabled:
                mtls_result = await self._validate_admin_mtls(request, deny_on_missing_cert=False)
                if mtls_result is not None:
                    return mtls_result
            if getattr(request.state, "auth_user", None) is None:
                token = self._extract_session_token(request)
                if token:
                    session_user = await self._validate_token(request, token)
                    if session_user is None:
                        return JSONResponse(
                            status_code=status.HTTP_401_UNAUTHORIZED,
                            content={"detail": "Invalid or expired token"},
                        )
                    request.state.auth_user = session_user
            elif path in self.SESSION_REQUIRED_ADMIN_PATHS:
                # A path in BOTH sets (the mint): the verified certificate opened
                # the CHANNEL, so a session offered alongside it is validated and
                # BECOMES the identity — the same fall-through the admin-route
                # branch performs for the recovery-code reissue (#340-A), and the
                # only way the mint can bind a certificate-bearing caller (a
                # renewal) to the person's own session. With NO session offered,
                # the cert identity stays and the route's own session guard
                # denies: cert-alone never mints.
                request.state.admin_cert_verified = True
                session_token = self._extract_session_token(request)
                if session_token:
                    session_user = await self._validate_token(request, session_token)
                    if session_user is None:
                        return JSONResponse(
                            status_code=status.HTTP_401_UNAUTHORIZED,
                            content={"detail": "Invalid or expired token"},
                        )
                    request.state.auth_user = session_user
            return await call_next(request)

        # Admin mTLS validation (before bearer token auth)
        if (
            getattr(request.app.state, "config", None)
            and request.app.state.config.admin_mtls.enabled
            and self._is_admin_route(path)
        ):
            mtls_result = await self._validate_admin_mtls(request)
            if mtls_result is not None:
                return mtls_result
            # mTLS validation passed — _validate_admin_mtls already set auth_user with identity
            if path in self.SESSION_REQUIRED_ADMIN_PATHS:
                # #340 ruled A: the verified cert opens the CHANNEL; the
                # human session is the second credential. Mark the channel
                # and run any presented bearer/cookie token through the same
                # validation the session branch below performs, so auth_user
                # becomes the session. With NO token the cert identity stays
                # and the route's session guard denies 401 (cert-alone
                # never mints); the route additionally requires the flag
                # below, so a session-alone request never mints either.
                request.state.admin_cert_verified = True
                session_token = self._extract_session_token(request)
                if session_token:
                    session_user = await self._validate_token(request, session_token)
                    if session_user is None:
                        return JSONResponse(
                            status_code=status.HTTP_401_UNAUTHORIZED,
                            content={"detail": "Invalid or expired token"},
                        )
                    request.state.auth_user = session_user
            return await call_next(request)

        # Extract token: cookie (browser) takes priority, then bearer header (CLI)
        token = self._extract_session_token(request)

        if not token:
            return JSONResponse(
                status_code=status.HTTP_401_UNAUTHORIZED,
                content={"detail": "Missing authentication token"},
            )

        # Validate token via backend
        user_info = await self._validate_token(request, token)
        if user_info is None:
            # #743: the agent-credential plane. A bearer token that names no session is offered
            # to the agent registry before the 401: an agent credential is a distinct credential
            # type presented at the same door (AC-D — the authorization decision distinguishes
            # AGENT from OWNER at the same route, with no per-request ceremony). Identification
            # ONLY — every admission decision (grant standing, supersession, the
            # credential's own expiry, cap) belongs to the
            # C-1 check at the route, which carries the named refusal family; a credential that
            # exists is identified even when expired, so the refusal reads as EXPIRY on the
            # operator-visible face instead of a generic 401.
            user_info = await self._validate_agent_credential(request, token)
        if user_info is None:
            return JSONResponse(
                status_code=status.HTTP_401_UNAUTHORIZED,
                content={"detail": "Invalid or expired token"},
            )

        request.state.auth_user = user_info  # type: ignore[attr-defined]
        response = await call_next(request)
        # #341: if this request slid the session row forward AND the credential
        # rode the browser cookie plane, re-issue the SAME-value cookie with a
        # fresh max_age = configured session_timeout. Without this the DB row
        # slides but the browser still drops the cookie at its stale expiry.
        # Bearer (CLI/MCP) requests carry no cookie and are untouched.
        if getattr(request.state, "session_extended", False) and request.cookies.get(self.ACCESS_TOKEN_COOKIE):
            session_cfg = getattr(getattr(request.app.state, "config", None), "session", None)
            if session_cfg is not None:
                response.set_cookie(
                    key=self.ACCESS_TOKEN_COOKIE,
                    value=token,
                    httponly=True,
                    secure=True,
                    samesite="lax",
                    max_age=session_cfg.session_timeout,
                    path="/",
                )
        return response

    @staticmethod
    def _revocation_site(path: str) -> str:
        """Stable metric/log label for which executor path asked (#603 AC1).

        A fixed vocabulary of known paths, never a raw caller-supplied string: the label lands
        on a Prometheus label, and a path with an attacker-controlled segment would make that
        label unbounded. Unknown executor-session paths collapse to one name.
        """
        if path == "/api/v1/heartbeat":
            return "heartbeat"
        if path == "/api/v1/audit/ingest":
            return "audit-ingest"
        if path.startswith("/api/v1/sessions/"):
            return "executor-session"
        return "executor-mtls"

    async def _validate_executor_mtls(self, request: Request, reject_revoked: bool = True) -> JSONResponse | None:
        """Validate executor mTLS identity for executor session paths.

        Grants ``caller=executor`` ONLY on a client certificate that the APP
        cryptographically verifies against the Root CA (ruled Q4 binds this
        plane to the executor/root anchors — an Admin-CA cert presenting an
        executor-shaped CN is refused at the chain check, the former
        CN-discriminator path). Identity and serial are read from the
        verified certificate object; the X-Client-* header chain is retired
        (#314). Forwarding rides the inner mTLS channel: the direct app-port
        connect dies at the TLS handshake (uvicorn ``ssl_cert_reqs=
        CERT_REQUIRED``), and with no inner channel the forwarded cert file
        simply never arrives — both halves fail closed, no header fallback
        (ruled Q5).

        Serial handling: the presented serial now ALWAYS comes from the
        verified certificate (never "absent"). ``executor_revocation_state``
        still defines the no-serial fallback semantics for the other callers
        (dial/heartbeat/display); this path simply cannot exercise it.

        Args:
            request: The FastAPI request.
            reject_revoked: True (session paths) → a revoked identity gets
                403. False (heartbeat) → revocation is NOT rejected here; the
                route returns the revoked flag in its 200 response (the F3
                ride-along cooperative-stop channel) and skips the row write.

        Returns:
            JSONResponse (401/403) on failure, None if all checks pass
            (auth_user set with caller, executor_id, presented_serial, revoked).
        """
        detail = "Executor mTLS authentication required"
        path = request.url.path

        # Step 1: crypto-verified client cert against the EXECUTOR-plane anchors
        cert = _forwarded_client_cert(request)
        executor_cas = _executor_ca_certs(request) if cert is not None else None
        if cert is None or executor_cas is None or not _verify_forwarded_cert(request, cert, executor_cas):
            logger.warning("Executor session path %s: no crypto-verified client certificate", path)
            return JSONResponse(
                status_code=status.HTTP_401_UNAUTHORIZED,
                content={"detail": detail},
            )

        # Step 2: executor identity = SAN/CN of the VERIFIED cert
        try:
            executor_id = _extract_identity_from_cert(cert)
        except ValueError:
            logger.warning("Executor session path %s: verified certificate has neither SAN nor CN", path)
            return JSONResponse(
                status_code=status.HTTP_401_UNAUTHORIZED,
                content={"detail": detail},
            )

        # Step 3+4: allowlist (registered Executor row) + revocation, routed
        # through the single revocation source (server/revocation.py contract)
        backend = getattr(request.app.state, "backend", None)
        if backend is None:
            logger.warning("Executor session path %s: backend unavailable — failing closed", path)
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": detail},
            )

        # #603 AC2 step 1 (a′-i): the revocation read runs on the RESERVED
        # connections when the backend supplies them, so it cannot queue behind
        # ordinary command traffic for one of the shared pool's 15 slots.
        #
        # The discriminator is the CLASS, not the instance: ``getattr(backend, ...)``
        # on a test double answers any attribute name, and 60 server test files wire
        # ``MagicMock`` backends — an instance lookup would silently move those cells
        # onto a second mock session and change what they assert. ``type(backend)``
        # carries only real implementations, so a double without a reservation keeps
        # the shipped ``get_session`` path byte-for-byte (test matrix 5: zero behavior
        # delta for every caller that has no reserved pool).
        #
        # FAIL-CLOSED (a hard condition of the design): if the reserved engine cannot be
        # built, or a reserved connection cannot be checked out within
        # ``Backend.LIVENESS_POOL_TIMEOUT``, the raise below is NOT caught here — it
        # propagates through this middleware (the ``try`` at :806 has no ``except``) to
        # a 500. The request is REFUSED; revocation is never assumed. It is
        # deliberately not a 403: ``daemon.py:319/_PERMANENT_REGISTER_STATUSES`` treats
        # 403 as a permanent rejection, so answering a capacity fault with 403 would
        # read to the executor as a revocation that never happened.
        if callable(getattr(type(backend), "get_liveness_session", None)):
            db = backend.get_liveness_session()
        else:
            db = backend.get_session()
        try:
            from core.iam.models import Executor

            from ..revocation import executor_revocation_state

            row = db.query(Executor).filter(Executor.id == executor_id).first()
            if row is None:
                logger.warning("Executor session path %s: CN '%s' is not a registered executor", path, executor_id)
                return JSONResponse(
                    status_code=status.HTTP_403_FORBIDDEN,
                    content={"detail": detail},
                )

            presented_serial = canonical_serial(cert.serial_number)
            # #603 AC1: this is the read that a held ACCESS EXCLUSIVE lock on
            # executor_cert_revocations parks, and it runs inside `async def dispatch`, so on
            # the single-worker core one stalled beat froze the whole loop (measured: 57 s with
            # zero access-log lines; poll/health/ready all 000). The read now carries a bounded
            # lock deadline and, when it cannot answer in time, is REFUSED here in the shipped
            # stale class — a 503 that names the LIST STATE and never a revocation. Not a 403:
            # `_PERMANENT_REGISTER_STATUSES` (daemon.py:319) treats 403 as permanent rejection,
            # so a capacity fault wearing 403 would read to the executor as a revocation that
            # never happened. Not a 500 either: ops must be able to tell "authz unavailable"
            # from an internal bug, and the refusal is counted cumulatively at
            # `venya_revocation_read_refusals_total{site=…}`.
            try:
                with for_site(self._revocation_site(path)):
                    rev = executor_revocation_state(
                        db, executor_id, presented_serial=presented_serial, executor_row=row
                    )
                # #751 (shape 2): the union of refusals on this plane, added as ONE MORE INPUT to
                # the refusal set rather than as a second revocation source, and kept INSIDE the try
                # above so a record this door cannot read is answered by the arm that already exists
                # — the shipped list-state 503, counted, never an all-clear (C8/N8). The consult runs
                # only where the ONE source answered "not revoked", so the ruled order inside
                # ``server/revocation.py`` (identity flag, then serial history) is untouched, and the
                # answer comes back as the same ``RevocationState`` with the same ``"serial"``
                # reason, so no caller of this door — the advisory heartbeat flag included — learns a
                # new semantics or a fourth vocabulary (N5).
                durable_hit = False
                if not rev.revoked:
                    executor_record_dir, executor_record_timeout_ms = revocation_record.settings(
                        getattr(request.app.state, "config", None)
                    )
                    if revocation_record.is_revoked(
                        executor_record_dir, presented_serial, timeout_ms=executor_record_timeout_ms
                    ):
                        revocation_record.note_admission_refusal(executor_record_dir, presented_serial)
                        durable_hit = True
            except RevocationReadUnavailable as e:
                logger.warning("Executor session path %s: revocation read unavailable — refusing: %s", path, e)
                return JSONResponse(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    content={"detail": REVOCATION_UNAVAILABLE_DETAIL},
                )
            # #751: the record's answer JOINS the refusal set rather than replacing the source's
            # verdict, so every consumer below reads one boolean and the shipped reason vocabulary
            # ("identity" | "serial") — no second revocation semantics, nothing for a caller to
            # learn. A durable hit is serial-shaped by construction (the record is keyed on the
            # serial), which is why it answers with that existing word rather than a new one (N5).
            revoked_now = rev.revoked or durable_hit
            refusal_reason = rev.reason if rev.revoked else "serial"
            if revoked_now:
                if reject_revoked:
                    logger.warning(
                        "Executor session path %s: CN '%s' revoked (%s)",
                        path,
                        executor_id,
                        refusal_reason,
                    )
                    return JSONResponse(
                        status_code=status.HTTP_403_FORBIDDEN,
                        content={"detail": detail},
                    )
                # reject_revoked=False (heartbeat path): identity stays
                # verified; the ROUTE returns the revoked flag in its 200
                # response (F3 cooperative-stop channel, ruling B1) and skips
                # the row write for revoked callers.
                logger.info(
                    "Heartbeat from revoked executor CN '%s' (%s) — passing to route for the advisory flag",
                    executor_id,
                    refusal_reason,
                )

            request.state.auth_user = {
                "caller": "executor",
                "executor_id": executor_id,
                # Stash the admission inputs + verdict so downstream routes
                # (audit ingest) share ONE derivation by construction —
                # ticket audit-ingest-revoked-serial-flag-divergence, option (a).
                "presented_serial": presented_serial,
                "revoked": revoked_now,
            }  # type: ignore[attr-defined]
            return None
        finally:
            db.close()

    def _is_executor_session_path(self, path: str) -> bool:
        """Check if path is an executor session endpoint.

        These paths use mTLS auth (not bearer tokens) and should
        bypass token-based authentication.

        Args:
            path: The request URL path.

        Returns:
            True if this is an executor session path.
        """
        import re

        return bool(re.match(r"^/api/v1/sessions/[^/]+/(secrets/revoke|filter)$", path))

    async def _validate_token(self, request: Request, token: str) -> dict | None:
        """Validate a bearer token and return user info.

        Args:
            request: The FastAPI request.
            token: The bearer token string.

        Returns:
            User info dict or None if invalid.
        """
        backend = getattr(request.app.state, "backend", None)
        if backend is None:
            return None

        db = backend.get_session()
        try:
            from core.iam.models import Session as SessionModel
            from core.iam.session_manager import SessionManager, is_user_active
            from core.iam.token_hash import hash_token

            from ..session_gate_config import build_core_session_config

            config = build_core_session_config(request.app.state.config)
            manager = SessionManager(db, config)

            # Find session by access token (#920 H3: match the hash of the
            # presented bearer — the stored column is sha256, never the token).
            session = db.query(SessionModel).filter(SessionModel.token_hash == hash_token(token)).first()

            if session is None:
                return None

            if not manager.check_expiry(session):
                return None

            # #342: bearer-tier gate. The advertised access_token_ttl is
            # enforced here on the persisted expiry, immediately after the
            # session gates and before the user-status gate. FAIL-CLOSED:
            # NULL (pre-migration rows) or a past timestamp -> reject via
            # the existing 401 path. SQLite test rows arrive naive; PG is
            # aware — normalize to aware UTC before comparing.
            token_expiry = getattr(session, "access_token_expires_at", None)
            if token_expiry is None:
                logger.info("Bearer token for session %s rejected: no persisted token expiry", session.id)
                return None
            if token_expiry.tzinfo is None:
                token_expiry = token_expiry.replace(tzinfo=UTC)
            if token_expiry < datetime.now(UTC):
                return None

            # Get user info
            user = session.user

            # Surviving-session status gate (sec-auth-elevation-authz-hardening
            # #9): issuance is gated in create_session (UserNotActiveError),
            # but WITHOUT this check a disabled user's EXISTING sessions keep
            # full access until idle expiry / hard cap. Central predicate —
            # is_user_active is the single semantic source (session_manager.py).
            if not is_user_active(user):
                logger.warning("Session for user %s rejected: user is not active", session.user_id)
                return None

            user_info = {
                "user_id": user.user_id,
                "session_id": session.id,
                "roles": [],
                "exp": int(session.expires_at.timestamp()),
            }

            # Get role IDs for this user
            from core.iam.role_manager import RoleManager

            rm = RoleManager(db)
            user_roles = rm.get_user_roles(user.user_id)
            user_info["roles"] = [str(m.role_id) for m in user_roles]

            # Extend session if nearing expiry (self-debouncing: after extension,
            # expires_at resets to now + session_timeout, so the condition
            # can only re-fire >= session_timeout * 2/3 later).
            # 5-minute threshold on a 15-minute session = extend when <1/3 remains.
            now = datetime.now(UTC)
            if session.expires_at < now + timedelta(minutes=5):
                manager.extend_session(session.id)
                db.commit()
                # #341: dispatch re-issues the cookie plane's Set-Cookie when
                # the row was slid forward on this very request.
                request.state.session_extended = True

            return user_info
        finally:
            db.close()

    async def _validate_agent_credential(self, request: Request, token: str) -> dict | None:
        """Identify an AGENT credential bearer at the session plane (#743, AC-D).

        Returns a user_info dict carrying ``actor_type="agent"`` and the GRANTOR's
        ``user_id`` — the derived-authority shape: the agent acts as the grantor
        (its scope is the grantor's scope by construction, and ``require_role``
        re-reads the grantor's standing live at every call, so a grantor who lost
        the role is refused at the next admission), while the C-1 check at the
        route polices the agent-ness itself (grant standing, supersession, the
        credential's own expiry, cap)
        with the named refusal family. Returns None when the token names no agent
        credential — dispatch then answers the shipped 401, unchanged.

        IDENTIFICATION ONLY, on purpose: the credential's own expiry, the grant's standing
        and the cap are the C-1 check's decisions, and a refusal that reads as EXPIRY on the
        operator-visible face (PB-367 (c) §4.1's hard constraint) needs the
        credential to REACH the door check. A credential that exists is identified
        even when its own lifetime clock has passed; the door refuses it with the
        reason, the metric and the audit row.

        FAIL-CLOSED: any exception while consulting the registry refuses
        identification (None -> the shipped 401). A credential whose registry row
        is gone identifies nobody — the C-2 purge takes the credential with it by
        CASCADE, so this arm is defense-in-depth, and a half-readable credential
        plane is a refusal, never a pass.
        """
        backend = getattr(request.app.state, "backend", None)
        if backend is None:
            return None

        db = backend.get_session()
        try:
            from core.iam.models import Agent, AgentCredential
            from core.iam.models import User as UserModel
            from core.iam.role_manager import RoleManager
            from core.iam.token_hash import hash_token

            # #920 H3: the door matches the hash of the presented bearer.
            cred = db.query(AgentCredential).filter(AgentCredential.token_hash == hash_token(token)).first()
            if cred is None:
                return None
            agent = db.query(Agent).filter(Agent.id == cred.agent_pk).first()
            if agent is None:
                logger.warning(
                    "Agent credential %s names registry row %s which does not exist — refusing identification",
                    cred.id,
                    cred.agent_pk,
                )
                return None
            grantor = db.query(UserModel).filter(UserModel.user_id == agent.grantor_user_id).first()
            if grantor is None:
                return None

            rm = RoleManager(db)
            user_roles = rm.get_user_roles(grantor.user_id)

            # SQLite rows read back naive; the #342 normalisation, same rule: an
            # aware/naive comparison must never TypeErrors into a 500.
            expires_at = cred.expires_at
            if expires_at is not None and expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=UTC)

            return {
                "user_id": grantor.user_id,
                "session_id": cred.owning_session_id,
                "roles": [str(m.role_id) for m in user_roles],
                "exp": int(expires_at.timestamp()) if expires_at is not None else 0,
                # The AC-D discriminator: the same route now answers AGENT and
                # OWNER, and the trail separates them (C-2 columns on every write
                # the agent's act produces).
                "actor_type": "agent",
                "agent_id": agent.agent_id,
                "agent_credential_id": cred.id,
                "caller": "agent",
            }
        except Exception:
            logger.exception("Agent-credential identification failed — refusing (fail-closed)")
            return None
        finally:
            db.close()
