# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""FastAPI app factory + lifespan."""

import asyncio
import errno
import logging
import time
from typing import Any

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from . import revocation_snapshot
from .audit_lifecycle import record_validation_refusal
from .config import CASecurityConfig, ServerConfig
from .revocation_read import configure_lock_timeout, configure_scan_timeout
from .siem_stream_runtime import (
    announce_arm,
    build_siem_stream,
    deployment_sender_mint,
    install_siem_stream_feed,
    remove_siem_stream_feed,
    siem_stream_loop,
)

logger = logging.getLogger("venya.server")

#: The one environment name that opens the metrics scrape door (#653). The shipped
#: ``systemd/venya-core.service`` sets it with an ``Environment=`` line; the two spellings
#: are pinned equal by ``packages/server/tests/test_metrics_scrape_door_653.py``.
METRICS_PORT_ENV_VAR = "VENYA_METRICS_PORT"

#: Loopback, always, and not a setting. The scrape endpoint is plain unauthenticated HTTP,
#: so binding anything else would publish operator telemetry onto the routable network.
_METRICS_BIND_ADDR = "127.0.0.1"

#: The bind refusals that are a CONTENTION or a PERMISSION fact about this host, not a fact
#: about the configured value, and therefore must not take the core down (#653 follow-on:
#: the shipped ``systemd/venya-core.service`` carries ``Restart=always``, so a raise out of
#: this boot path is a crash loop over an observability surface — a customer running a
#: Prometheus pushgateway on the old default could never start a core at all).
#: ``EADDRINUSE`` is the port taken; ``EACCES`` is a port below the unprivileged floor the
#: unit's ``AmbientCapabilities`` cannot grant. Every other error — ``ValueError`` from a
#: non-numeric value, ``OverflowError`` from one outside 0-65535, ``socket.gaierror`` from a
#: negative one — still aborts, because a misconfiguration is not a contention. See
#: ``tests/test_metrics_bind_failsoft_653.py``.
_METRICS_BIND_REFUSALS = frozenset({errno.EADDRINUSE, errno.EACCES})


async def _validation_error_handler(request: Any, exc: RequestValidationError) -> JSONResponse:
    """Sanitized 422 body for request-validation failures (ticket
    argv-surrogate-executes-then-crashes-audit-write #334, posture B), plus the audit row
    that body-shaped refusals used to be missing (iid 833).

    FastAPI's DEFAULT validation error embeds the rejected input value in the
    response body — and when the payload carries a lone surrogate, encoding
    THAT response dies too: the client gets a bare 500 and the actionable
    "element N is not valid strict UTF-8" message is lost. Serve only
    ``loc``/``type``/``msg`` (our messages never echo values); ``input``/``ctx``
    are dropped by construction. Same handler is wired in ``create_app`` and
    reused by route-level test apps — one mechanism, no drift.

    The row is written HERE rather than at a route because FastAPI validates the request model
    BEFORE the handler runs: every shipped auth audit write lives inside a handler
    (`routes/auth.py:130/:138/:168/:253`), so a request that never entered one could not be audited
    at all — a refused attempt was invisible to the ledger, the stream and the collector together
    (report 449 §4, measured: 422 → 0 rows, and 2 rows from a same-socket 401 seconds later). It is
    written for auth doors only, coalesced per source per door per window, and it carries names and
    codes taken from this server's own routing table — never a body, never a key name, never a value.
    See `audit_lifecycle.record_validation_refusal`.
    """
    record_validation_refusal(request)
    return JSONResponse(
        status_code=422,
        content={
            "detail": [
                {
                    "loc": list(err.get("loc", [])),
                    "type": err.get("type", ""),
                    "msg": err.get("msg", ""),
                }
                for err in exc.errors()
            ]
        },
    )


def _admin_ca_security(config: ServerConfig) -> CASecurityConfig:
    """Build the CA security config for the *admin* CA manager.

    The admin CA key passphrase is delivered under the admin var
    (``config.admin_mtls.ca_key_passphrase_env``, default
    ``VENYA_ADMIN_CA_KEY_PASSPHRASE``) — the same var the startup enforcement
    in ``main()`` checks and the installer writes. It is NOT the executor CA
    var (``config.ca_security.key_passphrase_env``, default
    ``VENYA_CA_KEY_PASSPHRASE``).

    Wiring the admin manager to ``config.ca_security`` makes it look for the
    executor var, never find the admin passphrase, and silently write the
    admin CA key UNENCRYPTED at rest. Keep this as the single source of truth
    for the admin manager's security config so the wiring stays testable.
    """
    return CASecurityConfig(key_passphrase_env=config.admin_mtls.ca_key_passphrase_env)


def _validate_relay_mtls_config(config: ServerConfig) -> None:
    """Fail startup when the relay-client mTLS material is unset or missing.

    Without VENYA_MTLS_CERT/VENYA_MTLS_KEY the core cannot present a client
    certificate to executors: every run_command dies at REQUEST time with a
    misleading "mTLS verification failed" 503 that points at the executor's
    trust store while the actual gap is this core's own config. Refuse to boot
    instead — same fail-fast pattern as the executor deaf-boot refusal and the
    admin-CA check in lifespan (ticket refactor-1-config-consolidation
    residual, option (a) ruling 2026-09-18). Unconditional — no debug
    exemption: the relay is core function, and config-dependent exemptions
    are exactly what the structural-gate ordering rationale rejects.

    Raises:
        RuntimeError: naming the unset field or the missing file path.
    """
    from pathlib import Path

    for field_name, env_name in (("mtls_cert", "VENYA_MTLS_CERT"), ("mtls_key", "VENYA_MTLS_KEY")):
        path = getattr(config, field_name)
        if not path:
            raise RuntimeError(
                f"{env_name} is not set — the relay client cannot present mTLS to executors, "
                f"so every run_command would fail at request time. Set {env_name} to the relay "
                f"client certificate/key path (the core installer mints the pair and writes both)."
            )
        if not Path(path).expanduser().exists():
            raise RuntimeError(
                f"{env_name} points to a missing file: {path} — the relay client cannot present "
                f"mTLS to executors. Restore the file or fix {env_name}."
            )


def create_app(config: ServerConfig | None = None) -> FastAPI:
    """Create the FastAPI application.

    Args:
        config: Server configuration. If not provided, loads from defaults/env.

    Returns:
        Configured FastAPI app.
    """
    if config is None:
        config = ServerConfig()

    # Single-sourced version (feature/version-surfaces condition 1): the
    # former hardcoded literal could silently disagree with the dist.
    from .routes.health import _dist_version

    app = FastAPI(
        title="Venya",
        description="A secrets broker system for LLMs",
        version=_dist_version(),
        lifespan=lifespan,
        proxy_headers=True,
        forwarded_allow_ips=config.trusted_proxies,
    )

    # Store config on app state
    app.state.config = config  # type: ignore[attr-defined]

    # #334 posture B: sanitized validation-error responses (see
    # _validation_error_handler) — a surrogate-bearing argv must surface as a
    # clean 422, never as a 500 from the error responder itself.
    app.add_exception_handler(RequestValidationError, _validation_error_handler)

    # #603 AC1: the ONE refusal arm for a bounded revocation read that could not answer. Every
    # request-path site funnels through `executor_revocation_state` (or the two direct CRL /
    # rotation reads), and without this handler a `RevocationReadUnavailable` would escape as an
    # unlabeled 500 — the #551 defect class (an HTTP-shaped fault that unwinds the caller) in
    # new clothes. It answers the shipped stale-class 503 with the ONE imported sentence, so ops
    # read "the revocation plane is unavailable", never "this credential is revoked", and the
    # daemon's tri-state counts it as UNREACHABLE rather than as an all-clear. It is registered
    # beside the validation handler rather than per-route, because a refusal arm that has to be
    # remembered at fourteen sites is a refusal arm that will be missing at one.
    from .revocation_read import REVOCATION_UNAVAILABLE_DETAIL as _READ_UNAVAILABLE_DETAIL
    from .revocation_read import RevocationReadUnavailable as _ReadUnavailable

    # `_request` is typed `Any` to match the shipped handler beside it at :26 — `Request` is
    # not imported at module scope in this file, and a second handler must not add an import
    # just to name a parameter it never reads.
    async def _revocation_read_unavailable_handler(_request: Any, _exc: Exception) -> JSONResponse:
        return JSONResponse(status_code=503, content={"detail": _READ_UNAVAILABLE_DETAIL})

    app.add_exception_handler(_ReadUnavailable, _revocation_read_unavailable_handler)

    # Register routes at creation time (needed for OpenAPI docs)
    from .routes import (
        admin,
        admin_certs,
        audit,
        auth,
        auth_browser,
        auth_elevation,
        core_relay_certs,
        credentials,
        debug,
        enroll,
        executors,
        health,
        recovery,
        roles,
        secrets,
    )
    from .routes import filter as filter_routes
    from .routes import init as init_route
    from .routes import static as static_routes

    app.include_router(health.router, prefix="/api/v1")
    # Bare /health alias (ticket health-probe-401-installer-diagnostics scope a):
    # LB/installer probes hitting the host root reuse the SAME handler as the
    # canonical /api/v1/health — identical payload, zero new disclosure. Hidden
    # from OpenAPI; the canonical path stays the only documented surface.
    app.add_api_route("/health", health.health_check, methods=["GET"], include_in_schema=False)
    app.include_router(auth.router, prefix="/api/v1")
    app.include_router(auth_browser.router, prefix="/api/v1")
    app.include_router(auth_elevation.router, prefix="/api/v1")
    app.include_router(enroll.router, prefix="/api/v1")
    app.include_router(init_route.router, prefix="/api/v1")
    app.include_router(executors.router, prefix="/api/v1")
    app.include_router(audit.router, prefix="/api/v1")
    app.include_router(recovery.router, prefix="/api/v1")
    app.include_router(secrets.router, prefix="/api/v1")
    app.include_router(roles.router, prefix="/api/v1")
    app.include_router(admin.router, prefix="/api/v1")
    # #597: the core relay credential registry. Own module, own router — routes/admin.py
    # is another lane's live file at this seat (s134 batch, #662).
    app.include_router(core_relay_certs.router, prefix="/api/v1")
    app.include_router(admin_certs.router, prefix="/api/v1")
    app.include_router(debug.router, prefix="/api/v1/admin")
    app.include_router(credentials.router, prefix="/api/v1")
    app.include_router(filter_routes.router, prefix="/api/v1")
    app.include_router(static_routes.router)

    # Add middleware
    from .middleware import auth as auth_middleware
    from .middleware import metrics as metrics_middleware
    from .middleware import rate_limit, rate_limit_headers

    app.add_middleware(metrics_middleware.MetricsMiddleware)
    app.add_middleware(rate_limit_headers.RateLimitHeaderMiddleware)
    app.add_middleware(rate_limit.RateLimitMiddleware, config=config.rate_limit)
    app.add_middleware(auth_middleware.SessionMiddleware)

    # CORS — always register; empty origins = deny all (Starlette behavior)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=config.cors.origins,
        allow_credentials=config.cors.allow_credentials,
        allow_methods=config.cors.allow_methods,
        allow_headers=config.cors.allow_headers,
        expose_headers=config.cors.expose_headers,
        max_age=config.cors.max_age,
    )

    # Wrap with pure ASGI request size limit middleware — outermost layer,
    # runs before all FastAPI middleware so oversized requests are rejected
    # before auth/rate-limit/RBAC processing cost.
    from .middleware.request_size import RequestSizeLimitMiddleware

    app = RequestSizeLimitMiddleware(app, max_body_bytes=config.max_request_body_bytes)  # type: ignore[assignment]

    # FIDO2 manager initialized in lifespan after DB is ready
    return app


def _init_core(backend, passphrase):  # type: ignore[no-untyped-def]
    """Create the core from the backend.

    Logs a fatal, operator-actionable error and re-raises if the KEK salt is
    missing while secrets already exist (C-11, unrecoverable data loss). The
    caller (lifespan) propagates the error so startup aborts.
    """
    from core.engine.backend import KekSaltMissingError

    try:
        return backend.get_core(passphrase)
    except KekSaltMissingError:
        logger.critical(
            "Startup aborted: KEK salt missing from venya_config but secrets "
            "already exist. Previously stored secrets are unrecoverable. "
            "Restore from a pre-restart backup and retry."
        )
        raise


def _verify_kek_sentinel(backend) -> None:  # type: ignore[no-untyped-def]
    """Fail startup loudly when the configured passphrase does not match stored key material (#304).

    A wrong passphrase used to boot green: the KEK derives "successfully" from
    passphrase + persisted salt and the mismatch surfaced only at the first
    unwrap — while the wrong KEK could WRAP NEW DEKs, making those secrets
    permanently unrecoverable when the right passphrase returned. Sentinel-
    first: the stored envelope (fixed known plaintext under the KEK) is
    unwrapped at every boot. Legacy installs without a sentinel fall back to
    sampling stored DEK envelopes — the wrong-passphrase verdict requires ALL
    samples to fail (one corrupt row must not brick boot). Fresh empty
    installs: nothing to verify, nothing to corrupt — one loud WARNING.
    Follows the _init_core abort pattern: log a CRITICAL operator-actionable
    error and re-raise; lifespan propagates so uvicorn exits non-zero. Never
    logs the passphrase, the sentinel plaintext, or any key material.
    """
    from core.engine.backend import KekPassphraseMismatchError, SentinelStatus, verify_kek_sentinel

    kek_cache = backend.kek_cache
    if not kek_cache.is_populated:
        raise KekPassphraseMismatchError("no KEK at sentinel verification — bootstrap_kek must run first")

    session = backend.get_session()
    try:
        with kek_cache.view() as kek:
            check = verify_kek_sentinel(session, kek)
    finally:
        session.close()

    if check.status is SentinelStatus.MATCH:
        return
    if check.status is SentinelStatus.MISMATCH:
        logger.critical(
            "Startup aborted: configured encryption passphrase does not match stored key material "
            "(KEK sentinel unwrap failed). Set VENYA_DB__PASSPHRASE in /opt/venya/.env to the "
            "passphrase the stored key material was wrapped under and restart — booting on a "
            "wrong passphrase would wrap NEW secrets under a KEK that can never recover the "
            "existing ones."
        )
        raise KekPassphraseMismatchError("configured encryption passphrase does not match stored key material")
    if check.status is SentinelStatus.LEGACY_MISMATCH:
        logger.critical(
            "Startup aborted: configured encryption passphrase does not match stored key material — "
            "all %d sampled secret DEK envelopes failed to unwrap (no KEK sentinel yet, legacy "
            "install). Set VENYA_DB__PASSPHRASE to the passphrase the stored secrets were wrapped "
            "under and restart.",
            check.samples,
        )
        raise KekPassphraseMismatchError("configured encryption passphrase does not match stored key material")
    if check.status is SentinelStatus.LEGACY_OK:
        if check.failures:
            logger.critical(
                "KEK sentinel missing (legacy install): %d of %d sampled secret DEK envelopes failed "
                "to unwrap (possibly corrupt rows — boot continues). The sentinel is minted at the "
                "next successful store.",
                check.failures,
                check.samples,
            )
        else:
            logger.warning(
                "KEK sentinel missing (legacy install): passphrase verified against %d sampled secret "
                "DEK envelope(s); the sentinel is minted at the next successful store.",
                check.samples,
            )
        return
    logger.warning(
        "No KEK sentinel and no stored secrets (fresh install): nothing to verify the configured "
        "passphrase against, nothing to corrupt; the sentinel is minted at the first store/init."
    )


async def lifespan(app: FastAPI):  # type: ignore[no-untyped-def]
    """Lifespan context manager for FastAPI."""
    config: ServerConfig = app.state.config  # type: ignore[attr-defined]

    # CSPRNG self-test at startup
    from core.utils.entropy import csprng_self_test

    csprng_self_test()

    # Warn if CORS origins are still default in non-debug environment
    if not config.debug and config.cors.origins == ["http://localhost"]:
        logger.warning(
            "CORS origins are still default (['http://localhost']) in non-debug mode. "
            "Update VENYA_CORS__ORIGINS to allow browser clients."
        )

    # Relay-client mTLS material is functionally mandatory — validated BEFORE
    # any DB/CA work so a misconfigured core never boots "healthy but unable
    # to relay" (ticket refactor-1-config-consolidation residual, option (a)).
    _validate_relay_mtls_config(config)

    # Startup: initialize DB, core, and CA (FIDO2 is already initialized)
    from .dependencies import init_db

    backend = init_db(config.db, db_url=config.db.database_url)
    from core.utils.sensitive_log import secret

    logger.info(
        "Database connected: %s", secret(config.db.database_url) if config.db.database_url else "not configured"
    )
    app.state.backend = backend  # type: ignore[attr-defined]

    # The SIEM audit stream (`R-3082` crit 3). Built here and nowhere else, and only when the operator
    # configured the section: `build_siem_stream` returns None otherwise, so an unarmed core opens no
    # socket, attaches no session listener, starts no task, and its audit path is what it was before a
    # stream existed. Armed, this is the one place the sender and the drain meet the ledger — the
    # emitter, the transports and the arithmetic are `core.siem_stream`'s, tested by its own suite.
    # Cancelled on shutdown the same way `cleanup_task` is; the feed comes off with it, because a
    # stopped stream that kept listening would stage rows for a buffer nobody drains.
    #
    # The block sits ABOVE the boot ingests below it, not at the end of startup, and that placement is
    # the whole of the #824 boot-window fix (`R-3150`): `ingest_relay_credential`, `ingest_admin_credential`
    # and `ingest_seed_roles` each commit an audit row during startup, and a row committed on a Session
    # with no listeners reaches the ledger and no witness, with no delivery or suppression row to say so
    # (report 469 §1, estate row 1200). Built before the first writer, those rows fire this feed like any
    # other write. `build_siem_stream` needs only the config, the listeners only the Session class, and
    # the drain task only `backend.get_session` — all present here. The announcement and the task follow
    # the install in that order so a drain never exists over a buffer nobody feeds, and the feed never
    # exists over a destination the boot line has not asked once (`#824`, leg 1950).
    siem_stream = build_siem_stream(config.siem, sender_mint=deployment_sender_mint(config.ca_dir))
    siem_task = None
    if siem_stream is not None:
        app.state.siem_stream = siem_stream  # type: ignore[attr-defined]
        install_siem_stream_feed(siem_stream)
        # The armed line is a claim about a road, so the road is asked once before the claim is made
        # (`#824`, leg 1950): a destination that does not answer is named as unreachable rather than
        # printed as armed and then never mentioned again.
        announce_arm(siem_stream, config.siem.collector_host if config.siem else "-")
        siem_task = asyncio.create_task(siem_stream_loop(siem_stream, backend.get_session), name="siem-stream-drain")

    # #751: install the durable revocation record's settings from the config this process loaded,
    # before the first boot ingest can consult the record and before any request is served. Same
    # pattern as ``configure_lock_timeout``/``configure_scan_timeout`` further down (one module-level
    # value, one startup site, a config that omits a key keeps the shipped default rather than
    # removing the bound) and the same local-import idiom this lifespan uses for its other boot
    # collaborators. It sits HERE rather than beside those two calls because the block below is the
    # first reader: `relay_registry.ingest_relay_credential` consults the record so a boot cannot
    # register a revoked relay credential back to life, and it reads the installed value when it
    # holds a Session and no config — installing after that would have the first boot of every core
    # consult the default path instead of the configured one.
    from .revocation_record import configure as configure_revocation_record
    from .revocation_record import warn_on_disabled_record

    configure_revocation_record(
        record_dir=getattr(getattr(config, "revocation_record", None), "dir", None),
        read_timeout_ms=getattr(getattr(config, "revocation_record", None), "read_timeout_ms", None),
        enabled=getattr(getattr(config, "revocation_record", None), "enabled", None),
    )
    # The same block carries the one claim `docs/revocation-table-operations-runbook.md` makes about
    # a disabled plane — "if a core runs with the record disabled while the file exists, the boot says
    # so in the journal rather than passing silently" — and this is where it becomes true. It reads
    # the config in hand rather than the installed value, because installing a disabled plane clears
    # the installed directory by design. A journal line, never a refusal: the switch is legitimate for
    # reproducing the pre-#751 face, and a core that boots with the plane off is the operator's call.
    warn_on_disabled_record(config)

    # #597: register the relay CLIENT credential this core presents at executor :8443.
    # It is minted by the installer with openssl and historically entered no table, so
    # it had no revocation path. Placed here — after the DB is up, before anything can
    # serve — because the invariant is "on disk => in the store", and the process that
    # uses the credential is the one that can guarantee it. Kept non-fatal on purpose:
    # the relay mTLS material itself is already hard-validated above
    # (_validate_relay_mtls_config), so a registry write failure is a lost revocation
    # path, not a reason to take a working core down; it logs a warning naming the file
    # and the operator can see it in the boot lines.
    try:
        from .relay_registry import ingest_relay_credential

        ingest_relay_credential(config, backend)
    except Exception:
        logger.warning(
            "Relay credential registry ingest raised unexpectedly — this core's relay credential may not be "
            "revocable until the next successful boot (#597).",
            exc_info=True,
        )

    try:
        from .admin_registry import ingest_admin_credential

        ingest_admin_credential(config, backend)
    except Exception:
        logger.warning(
            "Admin credential registry ingest raised unexpectedly — this core's admin credential may not "
            "be revocable until the next successful boot (#684).",
            exc_info=True,
        )

    # #718: re-apply the two product roles on EVERY boot, not only inside the init route.
    # The get-or-create lived only in `routes/init.py` `init_core`, which is gated away by
    # `deployment_is_initialized()` on an already-initialised core — so a core whose `roles`
    # table was emptied after init had no shipped path back, while three doors (role grant
    # 400, admin gate 403, break-glass 503) refused without naming the missing row. Kept
    # non-fatal for the same reason as #597 above: a core that cannot re-apply its roles
    # still serves and still refuses loudly at those doors, which beats a startup that
    # aborts on a transient DB fault. Each role it actually creates emits `role_created`.
    from .role_seed import ingest_seed_roles

    ingest_seed_roles(backend)

    # Unconditional: a missing passphrase is a hard failure in every mode.
    # The former `not config.debug` exemption was a dead letter — init_db
    # above constructs BackendConfig(passphrase=None), which raises
    # BackendConfigurationError before this check ever ran, so debug boots
    # never actually got unencrypted storage; the exemption only suppressed
    # the actionable error message in favor of an opaque one.
    if not config.db.passphrase:
        raise RuntimeError(
            "VENYA_DB__PASSPHRASE is not set. "
            "Core secrets cannot be encrypted without a passphrase. "
            "Set VENYA_DB__PASSPHRASE in /opt/venya/.env and restart "
            "(installer input variable: VENYA_DB_PASSPHRASE)."
        )

    # Hard failure on missing recovery code pepper — prevents rainbow table attacks
    if not config.recovery_code_pepper:
        raise RuntimeError(
            "Recovery code pepper must be configured. Set VENYA_RECOVERY_CODE_PEPPER "
            "in /opt/venya/.env (installer input variable: VENYA_RECOVERY_PEPPER) "
            "or config.recovery_code_pepper. Recovery codes without a server-side "
            "pepper are vulnerable to rainbow table attacks."
        )

    # Best-effort check: verify disk encryption for PostgreSQL data directory
    from .utils.disk_encryption import check_disk_encryption

    check_disk_encryption(config.db.database_url)

    core = _init_core(backend, config.db.passphrase)
    app.state.core = core  # type: ignore[attr-defined]

    # #304: prove the configured passphrase against stored key material BEFORE
    # serving — a wrong passphrase must never wrap new DEKs under an
    # unrecoverable KEK. Loud CRITICAL + raise (uvicorn exits) on mismatch.
    _verify_kek_sentinel(backend)

    # Initialize FIDO2 manager after DB is ready
    from .fido2.manager import Fido2Manager

    app.state.fido2_manager = Fido2Manager(  # type: ignore[attr-defined]
        rp_id=config.fido2.rp_id,
        rp_name=config.fido2.rp_name,
        origins=config.fido2.origins,
        user_verification=config.fido2.user_verification,
        attestation_posture=config.fido2.attestation_posture,
        attestation_trust_dir=config.fido2.attestation_trust_dir,
        backend=backend,
    )

    # Initialize CA if not already done
    from .ca import CAManager

    ca_manager = CAManager(config.ca_dir, config.ca_security)
    if not ca_manager.has_ca:
        ca_manager.initialize()
    app.state.ca_manager = ca_manager  # type: ignore[attr-defined]

    # Initialize admin CA (required if admin_mtls is enabled)
    from pathlib import Path

    from cryptography.x509 import load_pem_x509_certificates

    from .ca import AdminCAManager

    admin_ca_dir = Path(config.ca_dir) / "admin-ca"
    admin_ca_manager = AdminCAManager(admin_ca_dir, _admin_ca_security(config))
    if config.admin_mtls.enabled and not admin_ca_manager.has_ca:
        raise RuntimeError(
            "admin_mtls.enabled but admin CA not found at admin-ca/. "
            "Set VENYA_ADMIN_CA_KEY_PASSPHRASE, then run: venya admin init-admin-ca"
        )
    app.state.admin_ca_manager = admin_ca_manager  # type: ignore[attr-defined]

    # Load admin CA PEM bundle (supports rotation — multiple certs concatenated)
    if config.admin_mtls.enabled and config.admin_mtls.ca_cert:
        try:
            admin_trusted_cas = load_pem_x509_certificates(Path(config.admin_mtls.ca_cert).read_bytes())
            app.state.admin_trusted_cas = admin_trusted_cas  # type: ignore[attr-defined]
            logger.info("Loaded %d trusted admin CA cert(s) from %s", len(admin_trusted_cas), config.admin_mtls.ca_cert)
        except Exception:
            logger.exception("Failed to load admin CA PEM bundle from %s", config.admin_mtls.ca_cert)
            raise

    # #603 AC1: install the bounded revocation-read deadline from config BEFORE the first
    # request can be served, so a stalled lock wait is bounded from the very first beat. The
    # matcher reads one module-level value (it is reached from fourteen sites, most with no
    # Request in hand), and this is the single place that value is set.
    configure_lock_timeout(getattr(config.crl, "revocation_read_lock_timeout_ms", None))
    # #654: the scan (statement) deadline beside it, installed the same way for the same reason —
    # one module-level value, one startup site, and a config that omits the key keeps the shipped
    # default rather than removing the bound. The pair itself is checked where it is declared
    # (`config.CRLConfig`), so a scan bound at or below the lock bound stops the startup, not the
    # vocabulary.
    configure_scan_timeout(getattr(config.crl, "revocation_read_scan_timeout_ms", None))

    # Periodic session cleanup
    from .maintenance import run_maintenance

    cleanup_task = None

    async def session_cleanup_loop():
        """Run session cleanup every 5 minutes."""
        while True:
            await asyncio.sleep(300)  # 5 minutes
            try:
                db = backend.get_session()
                try:
                    run_maintenance(db, config)
                except Exception:
                    db.rollback()
                    logger.exception("Session cleanup failed")
                finally:
                    db.close()
            except Exception:
                logger.exception("Session cleanup loop error")

    cleanup_task = asyncio.create_task(session_cleanup_loop(), name="session-cleanup")
    cleanup_task._created_at = time.monotonic()  # type: ignore[attr-defined]

    # #603 AC2 step 2: the revocation-liveness snapshot publisher, beside the shipped
    # cleanup-loop idiom. It owns the poll's population read from here on — the route
    # answers from the snapshot and refuses in the stale class when the snapshot is
    # missing or past the freshness ceiling, so a locked or pool-queued liveness read
    # can no longer destroy an executor's answer. It reads on the ORDINARY pool
    # (spec 7.7): step 1's reserved connection stays reserved for the request-path
    # reads that still exist, and a periodic timer must not compete with them for a
    # 1+1-slot pool. The session factory is resolved off `type(backend)` the way the
    # middleware does it, so a supply with no `get_session` never reaches a mock.
    #
    # FAIL-CLOSED ORDER: `revocation_snapshot_loop` sets the running flag BEFORE its
    # first publish, so a poll that arrives in that startup window REFUSES (503 stale
    # class) instead of falling back to a live DB read — the cold start is a refusal,
    # never an all-clear. Cancelled on shutdown the same way `cleanup_task` is.
    snapshot_task = asyncio.create_task(
        revocation_snapshot.revocation_snapshot_loop(backend.get_session), name="revocation-snapshot"
    )

    yield

    # Shutdown
    if cleanup_task is not None:
        cleanup_task.cancel()
        try:
            await cleanup_task
        except asyncio.CancelledError:
            pass
    if snapshot_task is not None:
        snapshot_task.cancel()
        try:
            await snapshot_task
        except asyncio.CancelledError:
            pass
    if siem_task is not None:
        siem_task.cancel()
        try:
            await siem_task
        except asyncio.CancelledError:
            pass
        remove_siem_stream_feed(siem_stream)  # type: ignore[arg-type]
        app.state.siem_stream = None  # type: ignore[attr-defined]
    shutdown_backend = getattr(app.state, "backend", None)
    if shutdown_backend is not None:
        shutdown_backend.dispose()
    logger.info("Server shut down")


def build_uvicorn_kwargs(app: Any, config: ServerConfig) -> dict:
    """Assemble the uvicorn.run kwargs, including the inner-mTLS guard (#314).

    Extracted from main() so the CERT_REQUIRED pin and the fail-closed
    startup guard are unit-testable without booting a server (the pinned
    uvicorn 0.52.1 default is ``ssl_cert_reqs=CERT_NONE`` — passing
    ``ssl_ca_certs`` alone does NOT require client certs; and
    ``ssl_cert_reqs`` is int-typed there, so a future signature change
    trips the verification cells rather than silently weakening the
    listener — ruled Q7 drift pin).
    """
    kwargs = {
        "app": app,
        "host": config.host,
        "port": config.port,
        "log_level": "debug" if config.debug else "info",
        # Trust X-Forwarded-* from the configured proxies so that, behind nginx,
        # request.client.host resolves to the real caller address (not the
        # 127.0.0.1 loopback peer). nginx forwards X-Forwarded-For on every
        # proxied request; the immediate peer is 127.0.0.1, which is in the
        # trusted list by default.
        "proxy_headers": True,
        "forwarded_allow_ips": config.trusted_proxies,
    }

    inner = config.inner_mtls
    if inner.enabled:
        missing = [
            name
            for name, value in (
                ("VENYA_INNER_MTLS__CERT_FILE", inner.cert_file),
                ("VENYA_INNER_MTLS__KEY_FILE", inner.key_file),
                ("VENYA_INNER_MTLS__CLIENT_CA_FILE", inner.client_ca_file),
            )
            if not value
        ]
        if missing:
            raise RuntimeError(
                "inner_mtls.enabled requires " + ", ".join(missing) + " — refusing to start "
                "with a half-wired inner mTLS channel (end-to-end-mtls-header-trust-removal)."
            )
        if config.host not in ("127.0.0.1", "::1", "localhost"):
            raise RuntimeError(
                "inner_mtls.enabled requires loopback bind address (127.0.0.1 or ::1); "
                "the inner channel is nginx→uvicorn on localhost only."
            )
        import ssl as _ssl

        kwargs["ssl_certfile"] = inner.cert_file
        kwargs["ssl_keyfile"] = inner.key_file
        kwargs["ssl_ca_certs"] = inner.client_ca_file
        # EXPLICIT: uvicorn's ssl_cert_reqs default is CERT_NONE.
        kwargs["ssl_cert_reqs"] = _ssl.CERT_REQUIRED
        logger.info("Inner mTLS listener enabled (cert: %s)", inner.cert_file)
        return kwargs

    if config.ssl_cert and config.ssl_key:
        kwargs["ssl_certfile"] = config.ssl_cert
        kwargs["ssl_keyfile"] = config.ssl_key
        logger.info("Starting server with HTTPS (SSL cert: %s)", config.ssl_cert)
    else:
        logger.info("Starting server with HTTP (no SSL configured)")
    return kwargs


def start_metrics_server(metrics_port: str | None = None) -> tuple[Any, Any] | None:
    """Open the operator-readable Prometheus scrape endpoint on loopback (#653).

    The endpoint exists only when ``VENYA_METRICS_PORT`` names a port: with no value the
    process binds nothing and the shipped counters — including the #603 refusal counter
    ``venya_revocation_read_refusals_total{site}`` — are readable by nobody outside the
    process. The shipped ``systemd/venya-core.service`` carries the ``Environment=`` line
    that sets it, which is what makes a default installed core scrapable with no operator
    step; that line and the name read here are pinned against each other by
    ``tests/test_metrics_scrape_door_653.py``, because a port named by one side and bound
    by the other is the whole defect class this row closes.

    ``addr`` is loopback and is NOT configurable: the scrape endpoint is plain HTTP with
    no auth, so a non-loopback bind would publish operator telemetry to anyone who can
    route to the core. Widening it is a separate ruling, not a setting.

    Args:
        metrics_port: the value to bind; ``None`` reads the process environment. A test
            passes a port it chose itself, so the physical cells never depend on the shipped
            default being free on the box that runs the suite.

    Returns:
        ``(httpd, thread)`` from ``prometheus_client`` when the endpoint was started, or
        ``None`` when it is dark — including when it is dark because the bind was refused.
        Callers that started it own shutting it down.

    A refused bind is LOUD and not fatal: one ``ERROR`` line names the port, the OS cause,
    what the operator loses, and the drop-in that fixes it, and the core keeps serving. A
    value that is not a usable port number still raises — see ``_METRICS_BIND_REFUSALS``
    above for exactly which errors are refused and why.
    """
    import os

    if metrics_port is None:
        metrics_port = os.environ.get(METRICS_PORT_ENV_VAR)
    if not metrics_port:
        return None

    from prometheus_client import start_http_server

    # int() is deliberately OUTSIDE the try: a non-numeric value is a misconfiguration and
    # must abort, which is the behaviour #653 shipped and the paired negative pins.
    port = int(metrics_port)
    try:
        httpd, thread = start_http_server(port, addr=_METRICS_BIND_ADDR)
    except OSError as exc:
        if exc.errno not in _METRICS_BIND_REFUSALS:
            raise
        logger.error(
            "Metrics scrape endpoint is dark: could not bind %s:%d (%s). The core is serving "
            "and its counters keep working, but no one outside this process can read them "
            "until the port is free. If another service on this host holds it, name a "
            "different one in a drop-in: `sudo systemctl edit venya-core` -> [Service] -> "
            "Environment=VENYA_METRICS_PORT=<port>, then `sudo systemctl daemon-reload && "
            "sudo systemctl restart venya-core` (docs/deployment-config.md). This refusal is "
            "logged on every boot that hits it; nothing here is latched. (refs #653)",
            _METRICS_BIND_ADDR,
            port,
            exc,
        )
        return None
    logger.info(
        "Prometheus metrics server started on %s:%d (loopback only — never expose; scrape /metrics)",
        _METRICS_BIND_ADDR,
        port,
    )
    return httpd, thread


def _build_arg_parser():
    """The server binary's argument surface (ticket version-reporting, leg 1196).

    Before this existed nothing read argv, so `venya-server --version` printed a
    traceback and `venya-server --help` started the service. Unknown flags exit 2
    with usage on stderr and never reach the boot path.
    """
    import argparse

    from core.version import VersionAction, version_line

    parser = argparse.ArgumentParser(
        prog="venya-server",
        description="Venya core server — the secrets broker backend.",
    )
    parser.add_argument(
        "--version",
        action=VersionAction,
        source=lambda: version_line("server"),
        help="Print the server version and the face it was built from, then exit.",
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    """Run the server.

    ``argv`` exists for tests and for an explicit caller; when it is ``None``
    argparse reads the process argv, which is what the console script does.
    """
    import logging
    import os

    import uvicorn

    # Parsed FIRST, on purpose: a mistyped flag must be refused here, before any
    # config is read and before the serve path starts. `--version` and `--help`
    # exit 0 inside parse_args and never reach ServerConfig().
    _build_arg_parser().parse_args(argv)

    config = ServerConfig()

    # Admin mTLS startup enforcement
    if config.admin_mtls.enabled and config.host not in ("127.0.0.1", "::1", "localhost"):
        raise RuntimeError(
            "admin_mtls.enabled requires loopback bind address (127.0.0.1 or ::1). "
            "Set VENYA_HOST=127.0.0.1 or disable admin_mtls."
        )

    passphrase_env = config.admin_mtls.ca_key_passphrase_env
    if config.admin_mtls.enabled and not os.environ.get(passphrase_env):
        raise RuntimeError(f"admin_mtls.enabled requires {passphrase_env} environment variable to be set.")

    from core.utils.sensitive_log import RedactingFormatter

    logging.basicConfig(
        level=logging.DEBUG if config.debug else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    for handler in logging.root.handlers:
        handler.setFormatter(RedactingFormatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))

    app = create_app(config)

    # Operator-readable metrics (#653): dark unless VENYA_METRICS_PORT names a port, and
    # the shipped unit does. A bind the host refuses (port taken, or privileged without the
    # capability) is logged at ERROR and the core serves anyway — this call cannot raise for
    # that reason, because `Restart=always` in the unit would turn it into a crash loop.
    # The returned handle is not kept: the process lives as long as the listener does, and
    # uvicorn.run() below never returns except at shutdown.
    start_metrics_server()

    uvicorn.run(**build_uvicorn_kwargs(app, config))
