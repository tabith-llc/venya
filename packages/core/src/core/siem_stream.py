# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""SIEM audit stream — the one emitter and the one sender, over two transports.

(`R-2940`, `R-2941`, `R-2942`, `R-2943`, `R-2950`, `R-2958`, `R-2972`, `R-3040`.)

Shape, all of it ruled and none of it invented here:

* **Envelope**: RFC 5424 with one canonical JSON object inside the MSG part — the structured-data
  parameters carry none of our fields (`R-2940` cl.1). Over TLS the MSG travels RFC 5425
  octet-counted framing, the framing the standard defines for the 6514 TLS transport `R-2941` chose.
* **Transport**: TLS 6514 ONLY for the syslog arm (`R-2941`) — the port is a constant, not a config
  key, so there is no UDP face, no plaintext TCP face, and no escape hatch to configure away. CA
  verification is mandatory at config load (the shipped precedent is ``AuditForwarderConfig``,
  packages/executor/src/executor/config.py: a remote with no CA path refuses to load).
* **Second transport**: the webhook arm (`R-3040` Q1=A) — **one sender, two transports, one cleared
  decision per row**. HTTPS with mutual authentication only (`R-3040` Q2: no per-destination auth
  choice, the HMAC destination type is off the menu for this tranche), the same mandatory CA anchor
  file as the syslog arm, and the same canonical event object — **one serializer, two framings**
  (`R-3040` Q4=A): content type and headers live at the transport, never as a fork of the object.
  A delivery failure is announced **per destination** inside the single drain, never as a
  forwarder-wide flag (`R-3040` cl.7): a collector that is down and a webhook that is broken are two
  destination states on one sender, and a shared flag lets one sink's failure silence the other's.
* **Correlation id**: the core ledger primary key, **carried, never re-minted** (`R-2942` cl.1).
* **Class control**: per-class suppression at the emitter (`R-2943` cl.1), allowlist evaluated at
  the export point. Shipped default: administrative + security selected, informational OFF and
  selectable. The class enumeration itself is pinned in docs/siem-audit-stream-schema.md — that
  document is its home (`R-2943` cl.1); this map follows it.
* **Gap event** (`R-2950`, answer B): when the bounded buffer drops its oldest lines, the stream
  carries a new event type naming **the count and the span boundary** (last id before / first id
  after). The count is a PROCESS-lifetime number and the envelope says so
  (``counter_scope="process"``); the durable half of the promise is the id span, not the counter —
  a counter that resets on restart cannot be a retention promise (`R-2950` operative 1).

* **Retry bound**: a genuinely-read attempt counter under its own name (`R-3040` Q3(b)). The dead
  ``max_retries`` field in ``packages/executor/src/executor/audit.py`` is NOT revived and NOT reused;
  ``delivery_attempt_bound`` is read at every decision point, which is the property whose absence
  left the old knob inert.

Claim vocabulary is fixed by `R-2942` cl.5 / `R-2674` cl.5: **at-least-once, id-keyed, duplicates
documented, gaps named**. No end-to-end exactly-once wording may appear in this module or its tests.
"""

from __future__ import annotations

import errno as _errno
import hashlib
import json
import logging
import os
import socket
import ssl
import threading
from collections import deque
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx2
from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, field_validator

logger = logging.getLogger("venya.siem.emitter")

#: TLS 6514 only (`R-2941`). A constant, not a knob: no UDP 514, no plaintext 514, no hatch.
SIEM_TLS_PORT = 6514

#: How long ``send_lines`` waits for the collector to close the session after it has half-closed,
#: before it calls the write accepted (`R-2958` cl.1). A module constant for the same reason the port
#: is one: a knob an operator can set to ``0`` is an escape hatch that buys back the silent-success
#: bug. It bounds the READ only — the connect timeout is the shipped 10 s, untouched.
#:
#: The bound exists because RFC 5425 defines no acknowledgement, so a collector that accepts the
#: bytes and simply keeps the session open is HEALTHY, not a failure. Measured at leg 1387: against
#: such a collector the read returns in 2.01 s instead of hanging the audit path, which is the
#: hazard leg 1387's spec §3 names.
SIEM_CONFIRM_TIMEOUT_SECONDS = 2.0

APP_NAME = "venya-core"

#: The three event classes (`R-2943` cl.1). The enumeration's home is the schema document.
EVENT_CLASSES = ("administrative", "security", "informational")

#: Shipped default (`R-2943` cl.3): administrative + security ON, informational OFF and selectable.
DEFAULT_SELECTED_CLASSES = ("administrative", "security")

#: The suppression summary's type (`R-2964` cl.2) — the ONLY new event type the class-policy ruling
#: authorises, because it is what makes a suppressed row visible to the collector instead of merely absent.
#: Like the gap event it enters the ledger as a row to write, so its correlation id is minted at insert and
#: carried (`R-2942`); it names event TYPES and counts, never payloads.
SUPPRESSION_EVENT_TYPE = "audit_suppressed"

#: The gap event's type (`R-2950`, answer B). It enters the ledger like any other event, so its
#: correlation id is minted at insert by the ledger and carried here — this module mints no ids.
GAP_EVENT_TYPE = "audit_gap"

#: The sender's own delivery statements (`R-3040` Q2, ruled both halves). The two failure classes are
#: **separately announced event types** and the two names below are the ruling's own words —
#: "handshake-failure" and "connection-failure", spelled the way this ledger spells every other name —
#: carried here rather than invented at the parser. A customer whose collector rejects our client
#: certificate is being told to register; one whose collector is down is being told to wait, and one
#: announcement for both tells neither the truth.
#: Their home is docs/siem-audit-stream-schema.md §5, like every other name on this surface.
HANDSHAKE_FAILURE_EVENT_TYPE = "audit_delivery_handshake_failure"
CONNECTION_FAILURE_EVENT_TYPE = "audit_delivery_connection_failure"

#: The bound-exhaustion statement (`R-3040` Q3(b)): when a destination's attempts reach the bound,
#: the drain says so, carrying destination, span, attempt count, last error class and the
#: lapsed-and-resume destination state. One row, both transitions, distinguished by
#: `destination_state` — the lapse is the give-up, the second row is its closure.
DELIVERY_GAVE_UP_EVENT_TYPE = "audit_delivery_gave_up"

#: The error classes `last_error_class` takes. `delivery_refusal` is the endpoint answering with a
#: status that is not an acceptance; `R-3040` cl.9 ruled exactly TWO announced failure event types, so
#: a refusal gets no new name of its own here — it is counted, logged, and named on the give-up row.
#: Widening the announced pair is a ruling, not an edit.
ERROR_CLASS_HANDSHAKE = "handshake_failure"
ERROR_CLASS_CONNECTION = "connection_failure"
ERROR_CLASS_REFUSAL = "delivery_refusal"
DESTINATION_STATES = ("lapsed", "resumed")

#: Membership per class, in the grouping the schema document uses (its §5 is the enumeration's
#: home; this map is exactly that list). Built from tuples so the event NAMES are grouped by class
#: rather than paired value-by-value — the same content, and it reads as the document reads.
_CLASS_MEMBERSHIP: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "administrative",
        (
            "admin_initialized",
            "command_executed",
            "credential_injected",
            "elevation_granted",
            "executor_registered",
            "member_added",
            "member_removed",
            "recovery_code_reissued",
            "role_created",
            "role_deleted",
            "role_updated",
            "secret_created",
            "secret_deleted",
            "secret_metadata_updated",
            "secret_replaced",
            "user_created",
            "user_deleted",
            "user_reenrolled",
            "user_updated",
        ),
    ),
    (
        "security",
        (
            "admin_cert_issued",
            "admin_cert_registered",
            "admin_cert_revoke_refused",
            "admin_cert_revoked",
            "admin_lockout_denied",
            "admin_name_restored",
            "audit_delivery_connection_failure",
            "audit_delivery_gave_up",
            "audit_delivery_handshake_failure",
            "audit_gap",
            "audit_suppressed",
            "auditor_elevation_denied",
            "auditor_secret_read_denied",
            "auditor_sod_denied",
            "break_glass_recovery_used",
            "command_policy_changed",
            "command_rejected",
            "core_relay_cert_registered",
            "core_relay_cert_revoked",
            "core_reset_refused",
            "credential_added",
            "credential_removed",
            "credential_revoked",
            "egress_denied",
            "egress_log_unreadable",
            "elevation_challenge_denied",
            "enrollment_token_issued",
            "enrollment_token_origins_nullified",
            "enrollment_token_revoked",
            "execution_session_replay_refused",
            "executor_cert_revoked",
            "executor_enrollment_token_created",
            "executor_revoked",
            "export_pack_built",
            "export_pack_leaf_issued",
            "export_pack_refused",
            "fido2_challenge_denied",
            "first_admin_enrolled",
            "key_version_deactivated",
            "key_version_revoked",
            "key_version_rolled_back",
            "key_version_rotated",
            "login_failed",
            "recovery_code_attempt",
            "recovery_code_reissue_denied",
            "relay_refused",
            "secret_value_disclosed",
            "stage2_filter_failed",
            "token_revocation_failed",
            "unmask_disclosure_refused",
        ),
    ),
    (
        "informational",
        (
            "execution_session_created",
            "session_ended",
            "session_started",
        ),
    ),
)


_EVENT_TYPE_CLASS: dict[str, str] = {
    event_type: event_class for event_class, types in _CLASS_MEMBERSHIP for event_type in types
}


def classify_event_type(event_type: str) -> str | None:
    """The class a line is suppressed by or shipped under (`R-2943` cl.1).

    An unenumerated type maps to **no class** and is therefore never selected: the control is
    allowlist-shaped, so it SUPPRESSES — zero bytes — and the emitter says so loudly in a counted
    statement (`R-2956`). Defaulting an unknown type into the shipped-on security class would
    invert the allowlist into a denylist on a new disclosure path, which `R-2674` cl.5 and root
    §2/§4 forbid. The class enumeration lives in docs/siem-audit-stream-schema.md §5, so adding a
    type is a schema-doc act FIRST and a code act second (`R-2956` cl.5).
    """
    return _EVENT_TYPE_CLASS.get(event_type)


#: How far before its own `notAfter` an armed stream re-mints its sender credential (`R-3171` cl.5). One
#: day, stated as a spec constant and read as a number nowhere else: the rule is PROACTIVE, so a delivery
#: failure is never what triggers a mint, and a margin short enough to let a leaf die mid-session would turn
#: hygiene into the outage it exists to avoid.
SIEM_SENDER_REMINT_MARGIN_SECONDS = 24 * 60 * 60


def _trust_material_identity(path: str) -> str:
    """Content identity of one trust file — the bytes at the path, not the path.

    Same shape as the executor forwarder's
    (packages/executor/src/executor/audit.py, leg 5320 / 5312 D-1): a rebuild
    key that watches PATHS is invisible to an in-place CA rotation for the life
    of the process; a sha256 of the bytes cannot be defeated that way —
    replacing the file at the same path necessarily changes the digest, and
    unlike an mtime/size pair the change cannot be hidden by a rotation tool
    that restores timestamps. Cost per batch: one read plus one hash of the
    anchor — negligible beside the TLS handshake the reuse avoids. A missing or
    unreadable file keys as a named sentinel, so the build's own loud refusal
    still names the repair instead of raising here.
    """
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError:
        return f"unreadable:{path}"


def _held_outside_margin(identity: SiemSenderIdentity, held: SiemSenderCredential) -> bool:
    """True while the held credential is OUTSIDE the re-mint margin — the same
    comparison and clock validation ``current()`` makes (leg 5330 D-1).

    Inside the margin the cache must NOT serve: the rebuild calls ``current()``,
    and the holder's proactive re-mint fires there (R-3171 cl.5). ``current()``
    is the only re-mint trigger and its only product-road call site is
    ``load_into`` — a bare cache hit skips both, so a hit that never checks the
    margin starves the re-mint for the life of the process.
    """
    now = identity._clock()
    if now.tzinfo is None or now.tzinfo.utcoffset(now) is None:
        raise ValueError("the SIEM sender clock must be offset-aware UTC (root §13)")
    return now < held.not_after - identity._margin


#: What the anonymous in-memory file carrying the presented credential is named, so `readlink` on its
#: `/proc/self/fd/N` says what it holds. Content-free on purpose: no serial, no host, no path anyone can open.
SIEM_SENDER_MEMFD_NAME = "venya-siem-sender"


class SiemSenderUnmintable(RuntimeError):
    """The stream could not put a live sender credential on its own TLS context.

    One name for the roads that are the same customer sentence: the core's CA directory is unusable (the
    sender-issuing CA it bootstraps there cannot be opened, or the deployment CA behind the roster cannot
    be read), the mint refused the generation it was given, or the credential handed back is not
    presentable. It is a
    `RuntimeError` and deliberately NOT a new announced class — `R-3040` cl.9 ruled exactly two announced
    failure types and `R-3171` cl.5 reuses the shipped terminal state. The transports surface it as the
    `SiemHandshakeFailure` it is ("a registration problem named as one, never as an outage"), so the
    destination is counted, announced, and lapses on `delivery_attempt_bound` like any other refusal.
    """


@dataclass(frozen=True)
class SiemSenderCredential:
    """One sender leaf and its private half, both held as bytes in this process's memory.

    The private half is what `load_cert_chain` reads and what `destroy()` drops. It is never a path, never a
    `tempfile`, never a filesystem object: `R-3171` cl.4 forbids the `tempfile.mkstemp` shape on this road
    because key material reaching a filesystem is `iid 843`'s defect class, and that row stays open after
    this leg — road (iv) makes its product half reachable, it does not discharge it.

    `not_after` is offset-aware UTC (root §13). A naive bound compared against `datetime.now(UTC)` raises,
    which is the right outcome and the wrong reason, so the shape is checked where it can be named.
    """

    cert_pem: bytes
    key_pem: bytes
    not_after: datetime

    def __post_init__(self) -> None:
        if not self.cert_pem or not self.key_pem:
            raise ValueError(
                "a sender credential carries a certificate half AND a key half; an empty half is no credential"
            )
        if self.not_after.tzinfo is None or self.not_after.tzinfo.utcoffset(self.not_after) is None:
            raise ValueError("siem sender notAfter must be offset-aware UTC (root §13) — refusing to hold it")


class SiemSenderIdentity:
    """The armed stream's credential holder: one mint, presented from memory, re-minted before it lapses.

    Three rules live here and nowhere else on this surface.

    1. **Custody** (`R-3171` cl.4). The credential comes from the caller's `mint` — on the shipped road the
       sender-issuing CA's own `CAManager.mint_siem_sender_leaf`, so the core signs its own sender and no CA half
       and no sender half travels between hosts — and it is presented by writing both halves into an
       anonymous memory fd and giving `load_cert_chain` the `/proc/self/fd/N` name. Both halves of that route
       are MEASURED at leg 2076 (python 3.14.4, on `PROTOCOL_TLS_CLIENT`, the purpose this arm uses):
       `load_cert_chain` refuses a Python file object and accepts a memfd path, and the fd may be CLOSED
       IMMEDIATELY AFTER THE LOAD with the context still presenting the credential to a `CERT_REQUIRED`
       listener. So the key is in memory for the length of one call and never at a path that outlives it.
       # shortcut: the memory fd is created with MFD_CLOEXEC only — no sealing and no mlock — so the pages
       holding the private half stay swappable for the length of that one call; upgrade when page-locked
       sender key custody is ruled as a product requirement (the post-beta road, `R-3164`'s road table).
    2. **Proactive re-mint** (`R-3171` cl.5). A credential inside `margin` of its own `notAfter` is replaced
       BEFORE the attempt that would have used it. A delivery failure is never the trigger: a failing send
       re-dials the same live credential on the shipped backoff, which is what keeps an outage distinguishable
       from a registration problem in the announced rows. Sink-side expiry refusal stays as it shipped — the
       margin is hygiene, not a replacement for the sink enforcing the bound.
    3. **One credential, one host** (`iid 842` C4). One holder per stream, and both transports are handed that
       one holder, so the syslog arm and the webhook arm present the same leaf and no private half goes near a
       sink. `destroy()` is the shutdown road and the cell that wants the release stated.
    """

    def __init__(
        self,
        mint: Callable[[], tuple[bytes, bytes, datetime]],
        *,
        margin_seconds: float = SIEM_SENDER_REMINT_MARGIN_SECONDS,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        """`mint` takes no argument and returns (cert_pem, key_pem, not_after): it IS the deployment's mint.

        `clock` exists so a cell can stand inside the margin and outside it without waiting 29 days. The
        product passes nothing and gets `datetime.now(UTC)`, and a caller that passed a naive clock would be
        refused by the comparison below rather than silently drifting (root §13).
        """
        if not callable(mint):
            raise TypeError("SiemSenderIdentity takes a callable mint returning (cert_pem, key_pem, not_after)")
        if margin_seconds <= 0:
            raise ValueError(f"the re-mint margin must be > 0, got {margin_seconds!r} — a zero margin is no margin")
        self._mint = mint
        self._margin = timedelta(seconds=margin_seconds)
        self._clock = clock or (lambda: datetime.now(UTC))
        self._lock = threading.Lock()
        self._credential: SiemSenderCredential | None = None
        # Mints this holder has performed. The cell grading "the margin fired a re-mint, not a lapse" reads
        # this, because the count is the only visible difference between those two roads.
        self.mint_count = 0

    @property
    def credential(self) -> SiemSenderCredential | None:
        """What is held right now, without triggering a mint. None after a failure or a destroy."""
        return self._credential

    def current(self) -> SiemSenderCredential:
        """The live credential: minted once, re-minted proactively, never carried past its own bound.

        The lock is held across the mint deliberately. Two transports reach one holder, and a check-then-mint
        with no gate would let both find the same stale credential and mint twice for one cycle — a second
        private half nobody holds and nothing destroys. A mint that fails leaves NO credential behind rather
        than carrying the old one on as a maybe-live one.
        """
        now = self._clock()
        if now.tzinfo is None or now.tzinfo.utcoffset(now) is None:
            raise ValueError("the SIEM sender clock must be offset-aware UTC (root §13)")
        held = self._credential
        if held is not None and now < held.not_after - self._margin:
            return held
        with self._lock:
            held = self._credential
            if held is not None and now < held.not_after - self._margin:
                return held
            try:
                cert_pem, key_pem, not_after = self._mint()
            except Exception as exc:
                self._credential = None
                raise SiemSenderUnmintable(
                    f"the SIEM sender credential could not be minted ({type(exc).__name__}: {exc}); "
                    "nothing is presented and no delivery is claimed"
                ) from exc
            try:
                credential = SiemSenderCredential(cert_pem=cert_pem, key_pem=key_pem, not_after=not_after)
            except ValueError as exc:
                self._credential = None
                raise SiemSenderUnmintable(f"the minted SIEM sender credential is not presentable: {exc}") from exc
            if now >= credential.not_after:
                # Inside the margin is hygiene and re-mints; past the bound at the moment of minting is a
                # refusal. The two are different sentences and only one of them is a healthy stream.
                self._credential = None
                raise SiemSenderUnmintable(
                    f"the minted SIEM sender credential is already past its own notAfter "
                    f"({credential.not_after.isoformat()}): the deployment clock and the CA disagree"
                )
            self._credential = credential
            self.mint_count += 1
            logger.info(
                "SIEM sender: minted a sender credential valid to %s (%d in this process).",
                credential.not_after.isoformat(),
                self.mint_count,
            )
            return credential

    def load_into(self, ctx: ssl.SSLContext) -> None:
        """Put the live credential on `ctx` through an anonymous memory fd, and close the fd.

        The order IS the custody claim: mint, write, load, close. `os.memfd_create` rather than
        `tempfile` because a memfd has no directory entry at all — `readlink` on the proc name answers
        `/memfd:venya-siem-sender (deleted)` — so there is no window in which a key half sits at a path
        another process could open, and `MFD_CLOEXEC` keeps even the descriptor out of any child.

        A load that fails is reported as `SiemSenderUnmintable` and never swallowed into a dial with no
        certificate: presenting nothing is the fail-open `iid 842` was filed against.
        """
        credential = self.current()
        fd: int | None = None
        try:
            fd = os.memfd_create(SIEM_SENDER_MEMFD_NAME, os.MFD_CLOEXEC)
            with os.fdopen(fd, "wb", closefd=False) as handle:
                handle.write(credential.cert_pem)
                handle.write(credential.key_pem)
                handle.flush()
            ctx.load_cert_chain(f"/proc/self/fd/{fd}")
        except (OSError, ValueError) as exc:
            self._credential = None
            raise SiemSenderUnmintable(
                f"the SIEM sender credential could not be put on the TLS context ({type(exc).__name__}: {exc}); "
                "nothing is presented and no delivery is claimed"
            ) from exc
        finally:
            if fd is not None:
                # Measured at leg 2076: the credential survives this close, so the key need not stay
                # reachable for the life of the session it was loaded for.
                os.close(fd)

    def destroy(self) -> None:
        """Drop the credential. The next `current()` mints again; nothing here can be re-loaded later."""
        with self._lock:
            self._credential = None


class SiemStreamConfig(BaseModel):
    """The emitter's transport configuration. HTTPS-precedent shape (``AuditForwarderConfig``):
    a remote without a CA path is refused at load, and a CA path that does not exist is refused too.

    Unknown keys are REFUSED, not ignored. A destination or a bound that lands in `model_extra` reads
    to its author as a configuration they set, which is the distance between a documented knob and a
    live parser that `R-3040` cl.3 forbids and the iid 771 class records.
    """

    model_config = ConfigDict(extra="forbid")

    collector_host: str = Field(min_length=1)
    ca_cert_path: str = Field(description="CA that signed the collector's leaf — mandatory (`R-2941`)")
    #: The sender's client credential is NOT configured. `iid 842` / `R-3171` cl.3 removed
    #: ``client_cert_path`` and ``client_key_path`` and their ``VENYA_SIEM__*`` spellings rather than
    #: adapting them, because the guard that read them was a conjunction: an armed stream with one name set
    #: dialled with NO client certificate and the failure still looked like a healthy session. An armed
    #: stream self-mints now, so there is no operator-supplied pair to half-set and no private half for an
    #: operator to place on a filesystem.
    #:
    #: What replaces them is WIRING, not a setting, and it is a private attribute so it cannot be mistaken
    #: for one: it is not a `model_field`, it takes no env name, it is not dumped, and the section refuses
    #: any key an operator writes in that namespace exactly as it refused the pair. See
    #: `attach_sender_identity`.
    _sender_identity: SiemSenderIdentity | None = PrivateAttr(default=None)
    #: #920 E6: one TLS context per held credential — the cache key IS the
    #: content the context presents (see `_cached_tls_context`).
    _tls_ctx_cache: tuple | None = PrivateAttr(default=None)
    #: The webhook destination (`R-3040` Q1=A: one sender, two transports). HTTPS only — a plaintext
    #: endpoint is refused at config load, the same shape as the shipped
    #: ``AuditForwarderConfig::_require_verified_https_remote`` (root §4, `R-3040` Q2: mTLS only, no
    #: per-destination auth choice: the HMAC destination type is off the menu for this tranche).
    webhook_url: str | None = None
    #: Trust anchor for the webhook endpoint. Unset means ``ca_cert_path``: Q2 removed the per-
    #: destination AUTH choice, not the per-destination CA anchor, and a customer whose webhook runs
    #: on a different CA than their collector needs the second file, not a second auth mode.
    webhook_ca_cert_path: str | None = None
    selected_classes: tuple[str, ...] = DEFAULT_SELECTED_CLASSES
    # Model default, never a number in prose (`R-2950` operative sub-clause): the buffer bound is
    # this field's default, and the gap event names what a drop above it cost.
    max_buffer_size: int = Field(default=10_000, ge=1)

    @field_validator("collector_host")
    @classmethod
    def _reject_scheme_smuggling(cls, v: str) -> str:
        """The host field names a host, not a URL: a scheme in it is how a plaintext endpoint
        sneaks back in through a config surface. The transport here is TLS 6514 and only that."""
        if "://" in v or "/" in v or ":" in v:
            raise ValueError(
                "siem.collector_host must be a bare host name (no scheme, no port) — "
                "the transport is TLS 6514 only and takes no other address form (R-2941)"
            )
        return v

    @field_validator("ca_cert_path")
    @classmethod
    def _require_existing_ca(cls, v: str) -> str:
        if not v:
            raise ValueError("siem.ca_cert_path is mandatory — refusing to verify nothing (R-2941)")
        if not Path(v).expanduser().exists():
            raise ValueError(f"siem.ca_cert_path does not exist: {v} — refusing to start")
        return v

    @field_validator("webhook_url")
    @classmethod
    def _require_verified_https_webhook(cls, v: str | None) -> str | None:
        """The webhook arm is https or nothing (`R-3040` Q2, root §4).

        Refusing here rather than downgrading later is the shipped precedent for the same decision:
        an audit sink that can be configured to travel in the clear is not a configuration, it is a
        disclosure bug waiting for a typo.
        """
        if v is None:
            return None
        if not v.strip():
            raise ValueError("siem.webhook_url is empty — name an https:// endpoint or leave it unset")
        if not v.startswith("https://"):
            raise ValueError(
                f"siem.webhook_url must use the https:// scheme, got {v!r} — the webhook arm carries "
                "the audit trail and refuses to send it unencrypted (R-3040 Q2)"
            )
        return v

    @field_validator("webhook_ca_cert_path")
    @classmethod
    def _webhook_ca_exists(cls, v: str | None) -> str | None:
        """Same refusal as the mandatory anchor: a named CA file that is not there would verify nothing."""
        if v is None:
            return None
        if not v.strip():
            raise ValueError("siem.webhook_ca_cert_path is empty — set it to a CA file or leave it unset")
        if not Path(v).expanduser().exists():
            raise ValueError(f"siem.webhook_ca_cert_path does not exist: {v} — refusing to start")
        return v

    @field_validator("selected_classes")
    @classmethod
    def _classes_exist(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        unknown = [c for c in v if c not in EVENT_CLASSES]
        if unknown:
            raise ValueError(
                f"unknown event class(es) {unknown} — the enumeration is {EVENT_CLASSES} "
                "(home: docs/siem-audit-stream-schema.md)"
            )
        return v

    def attach_sender_identity(self, identity: SiemSenderIdentity) -> SiemStreamConfig:
        """Hand the armed stream the holder that mints what it presents. Returns self, for the seam.

        One call site (`server.siem_stream_runtime.build_siem_stream`, the product's only construction
        site) and one direction: the holder is built from this core's own CA directory (it bootstraps the
        sender-issuing CA there, `iid 848` road B), never from a file an operator named, so the identity a
        stream presents is the identity this core signed and nothing else. Attaching
        twice is refused rather than last-write-wins: two holders on one config means two private halves in
        one process and no answer to which one a sink saw.
        """
        if self._sender_identity is not None:
            raise ValueError(
                "this SIEM stream already holds a sender identity; replacing it would leave the minted "
                "half of the one it presented with no owner to destroy"
            )
        self._sender_identity = identity
        return self

    def build_tls_context(self) -> ssl.SSLContext:
        """Client context with verification ON, hostname checking ON, CA file mandatory.

        There is deliberately NO parameter on this function that can turn any of that off
        (root §4: a cell that passes by disabling verification is a defect).

        The client half is presented from this core's own mint (`SiemSenderIdentity`), never from a
        configured path, and an armed stream with no identity is a bug rather than a posture: it raises
        rather than dialling unauthenticated. The failure reaches the drain as a handshake failure, which
        is the announced name for "a registration problem, never an outage", and the destination lapses on
        the shipped attempt bound (`R-3171` cl.5, cl.6).
        """
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=str(Path(self.ca_cert_path).expanduser()))
        self._require_sender_identity().load_into(ctx)
        return ctx

    def _cached_tls_context(self) -> ssl.SSLContext:
        """The client context for one send batch, built once per held credential (#920 E6).

        ``send_lines`` used to rebuild the context every batch — a CA load, a memfd and a
        ``load_cert_chain`` per cycle — for a context whose bytes change only when the
        credential or the anchor does. The cache key IS what the context presents: the held
        credential's two halves, its bound, and the CONTENT digest of the anchor file
        (leg 5330 D-2 — the 5320 shape from the executor forwarder: a path key is defeated
        by an in-place rotation; a digest of the bytes is not).

        A cache hit must not starve the holder's proactive re-mint (leg 5330 D-1, R-3171
        cl.5): ``current()`` is the only re-mint trigger and its only product-road call
        site is ``load_into`` — which a bare hit skips. So a hit serves the cached context
        only while the held credential is OUTSIDE the re-mint margin (the same comparison
        and clock validation ``current()`` makes); inside the margin the call falls through
        to the rebuild, and the rebuild calls ``current()`` — the proactive re-mint fires
        again, once per margin window, not per batch. Cost: one clock read and one anchor
        read+hash per batch.

        The held credential is read via ``.credential`` — never ``.current()`` — so the
        cache check itself cannot trigger a rotation; when the holder re-mints, the content
        differs and the next batch rebuilds, so a rotated credential is never presented
        stale. The posture is untouched: the builder below still has no parameter that
        turns anything off, and a failed build leaves the cache alone.
        """
        identity = self._require_sender_identity()
        anchor = _trust_material_identity(str(Path(self.ca_cert_path).expanduser()))
        held = identity.credential
        if held is not None:
            key = (held.cert_pem, held.key_pem, held.not_after, anchor)
            cached = self._tls_ctx_cache
            if cached is not None and cached[0] == key and _held_outside_margin(identity, held):
                return cached[1]
        ctx = self.build_tls_context()
        presented = identity.credential
        if presented is not None:
            self._tls_ctx_cache = (
                (presented.cert_pem, presented.key_pem, presented.not_after, anchor),
                ctx,
            )
        return ctx

    def build_webhook_tls_context(self) -> ssl.SSLContext:
        """The webhook arm's client context: same posture, only the anchor may differ.

        One context carries both directions (the shipped precedent is
        ``packages/executor/src/executor/audit.py::_build_forward_ssl_context``, `R-3040` cl.8), and
        there is NO parameter here that can turn verification off. One identity serves both arms: one
        core, one sender credential (`iid 842` C4).
        """
        anchor = self.webhook_ca_cert_path or self.ca_cert_path
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=str(Path(anchor).expanduser()))
        self._require_sender_identity().load_into(ctx)
        return ctx

    def _require_sender_identity(self) -> SiemSenderIdentity:
        """The armed stream's credential holder, or the refusal that says one was never attached.

        Its own method because two context builders need the same sentence, and a bare ``assert`` would
        vanish under ``python -O`` — an optimised interpreter turning "we have no credential" into "dial
        with none" is the fail-open `iid 842` exists to end.
        """
        identity = self._sender_identity
        if identity is None:
            raise SiemSenderUnmintable(
                "the SIEM stream has no sender identity to present: an armed stream self-mints its client "
                "credential (iid 842, R-3171 cl.3) and never dials without one. Attach one at the seam — "
                "server.siem_stream_runtime.build_siem_stream is that place, and it attaches a holder whose "
                "mint refuses by name when the deployment handed it none, so this arm is a wiring fault. "
                "The name is deliberate: an unarmed-by-mistake stream must reach the announced handshake "
                "road, not escape the cycle as a bare ValueError and park rows forever in silence."
            )
        return identity


def utc_iso(ts: datetime) -> str:
    """Offset-aware UTC or refuse (root §13; the property survives the wire because the shape
    JSON-in-MSG was chosen for — `R-2940` cl.1)."""
    if ts.tzinfo is None or ts.tzinfo.utcoffset(ts) is None:
        raise ValueError("SIEM stream timestamps must be offset-aware (root §13) — refusing to emit")
    return ts.astimezone(UTC).isoformat()


#: The key a receiver is told to deduplicate on: **both names, never either alone** (`iid 881`).
#: `id` is the ledger primary key, and it is unique within one database incarnation — the constraint
#: lives on one table, and a restore or a re-anchor restarts the sequence, so a later event can be
#: handed an id the stream already carried. `timestamp` is that row's own write instant, which the
#: ledger has always written and never rewrites. The pair separates a reused id from the event that
#: held it first, and it stays byte-identical for a genuine repeat, so at-least-once duplicates still
#: collapse into one. The operator-facing sentence is `docs/siem-audit-stream-schema.md` §4 and the
#: collector surfaces beside it; `packages/core/tests/test_siem_event_pair_881.py` binds the two faces.
DEDUP_KEY = ("id", "timestamp")


def serialize_event_object(
    *,
    event_id: int,
    event_type: str,
    user_id: str | None,
    fields: dict[str, Any] | None,
    timestamp: datetime,
) -> str:
    """The one canonical event object — **the serializer**, called once per row (`R-3040` Q4=A).

    Both transports frame THIS string and nothing else: the syslog arm puts it in the RFC 5424 MSG
    part, the webhook arm posts it as one ndjson line. That is what "one serializer, two framings"
    buys, and the property the paired cell proves: the object a collector parses out of a syslog line
    is byte-identical to the object the same customer's webhook endpoint is handed. There is no second
    schema, no per-transport field set, and nothing at a transport that can fork the object.

    The id is the ledger primary key **carried through** (`R-2942`) — this function takes it as an
    argument and mints nothing. Absent optional values are JSON ``null``; present-but-empty is
    ``""`` — the distinction the schema document's three recipes key on. Both names in
    :data:`DEDUP_KEY` are always emitted: a receiver's deduplication key is that pair, and a row
    missing either half would be an event a collector cannot count.
    """
    return json.dumps(
        {
            "id": event_id,
            "event_type": event_type,
            "user_id": user_id,
            "fields": fields,
            "timestamp": utc_iso(timestamp),
        },
        separators=(",", ":"),
    )


def frame_syslog_line(*, source_host: str, timestamp: datetime, event_object: str) -> str:
    """The SYSLOG FRAMING of one canonical object (`R-2940` cl.1–2, `R-3040` Q4=A).

    RFC 5424 header, `-` in PROCID, MSGID and STRUCTURED-DATA, the object verbatim in MSG. Nothing
    here re-serializes the object: it arrives as a string and leaves inside the envelope, which is
    what makes the two framings provably the same event rather than two renderings of it.
    """
    return f"<14>1 {utc_iso(timestamp)} {source_host} {APP_NAME} - - - {event_object}"


def serialize_event(
    *,
    event_id: int,
    event_type: str,
    user_id: str | None,
    fields: dict[str, Any] | None,
    timestamp: datetime,
    source_host: str,
) -> str:
    """One RFC 5424 line: the canonical object in the MSG, `-` in every structured-data slot
    (`R-2940` cl.1–2). This is the SYSLOG FRAMING of `serialize_event_object`, not a second serializer.
    """
    return frame_syslog_line(
        source_host=source_host,
        timestamp=timestamp,
        event_object=serialize_event_object(
            event_id=event_id,
            event_type=event_type,
            user_id=user_id,
            fields=fields,
            timestamp=timestamp,
        ),
    )


def frame_octet_count(line: str) -> bytes:
    """RFC 5425 transport framing for syslog over TLS: ``MSG-LEN SP MSG`` — the length prefix is
    the delimiter, so no extra newline is appended (the count bounds the parse). Decided by the
    transport ruling, not beside it (`R-2955`): octet counting is the standards-track framing for
    syslog over TLS 6514, and the trailer (non-transparent) path is deliberately NOT implemented —
    a trailer character inside a JSON body is the ambiguity this framing ends."""
    raw = line.encode("utf-8")
    return f"{len(raw)} ".encode("ascii") + raw


def frame_webhook_batch(objects: list[str]) -> bytes:
    """The webhook FRAMING of the same canonical objects: ndjson, one object per line (`R-3040` Q4=A).

    The framing is not a schema. ndjson is the shape this product already posts to an audit sink
    (`Content-Type: application/x-ndjson` at `packages/executor/src/executor/audit.py::AuditLogger._forward_once`),
    so the house pattern is followed rather than a second convention invented beside it. No wrapper
    object, no per-transport field set, no compression: a customer endpoint that cannot read a line of
    JSON is not served by making the body stranger.
    """
    if not objects:
        return b""
    return "".join(f"{obj}\n" for obj in objects).encode("utf-8")


def parse_frames(data: bytes) -> list[str]:
    """Decode RFC 5425 octet-counted frames — the read face of the shipped framing, used by
    acceptance cells and the collector-side harness, never by the sender path.

    A mis-set or undeliverable length RAISES and the stream is not resynchronised: the declared
    count is the contract, and skipping past a bad one to find the next would re-open exactly the
    trailer-style ambiguity `R-2955` closes. This is why embedded NL/CR/brackets in a JSON body
    arrive whole: the parser trusts the length, never a delimiter.
    """
    frames: list[str] = []
    pos = 0
    while pos < len(data):
        sp = data.find(b" ", pos)
        if sp == -1:
            raise ValueError(f"frame at offset {pos}: no length prefix — refusing to resynchronise")
        try:
            n = int(data[pos:sp])
        except ValueError:
            raise ValueError(
                f"frame at offset {pos}: length prefix {data[pos:sp]!r} is not a number — " "refusing to resynchronise"
            ) from None
        body = data[sp + 1 : sp + 1 + n]
        if len(body) != n:
            raise ValueError(
                f"frame at offset {pos}: declared {n}, only {len(body)} available — refusing to resynchronise"
            )
        frames.append(body.decode("utf-8"))
        pos = sp + 1 + n
    return frames


def build_gap_event_fields(*, dropped_count: int, last_id_before: int, first_id_after: int) -> dict[str, Any]:
    """The gap event's fields (`R-2950` B): the count AND the span boundary.

    ``counter_scope`` states what the count means: monotonic for the life of the PROCESS, not the
    file — the limit is stated rather than hidden, and the durable half of the promise the receiver
    can act on is the id span.
    """
    if dropped_count < 1:
        raise ValueError("a gap event names a drop of at least one line; zero is not a gap")
    if first_id_after <= last_id_before:
        raise ValueError("span boundary is ordered: first id after must exceed last id before")
    return {
        "dropped_count": dropped_count,
        "last_id_before": last_id_before,
        "first_id_after": first_id_after,
        "counter_scope": "process",
    }


#: The scope vocabulary a suppression summary may state. Named because the clause is that the row
#: SPEAKS its scope: a caller states one of these and anything else is refused, so a count can never
#: reach a collector without saying what it counts over (`R-3104` staff finding, leg 1882). The gap
#: event keeps its own `counter_scope: "process"` and carries no window, because it is built from an
#: id span and not from a report cadence.
COUNTER_SCOPES = ("process", "transaction")
WINDOW_SCOPES = ("since_previous_summary",)

#: The two suppression rules `SiemEmitter.offer` applies, stated as names so the summary can say
#: WHICH rule took the row: a class the operator did not select, or a type this document does not
#: enumerate. The two are different faults with different repairs, and one lumped count hides that.
SUPPRESSION_RULES = ("unselected_class", "unenumerated_type")


def build_suppression_summary_fields(
    *,
    suppressed_count: int,
    suppressed_types: list[str],
    counter_scope: str,
    window_scope: str,
    window_first_count: int,
    window_delta: int,
    rule_counts: dict[str, int],
    channel: str,
) -> dict[str, Any]:
    """The summary event's fields (`R-2964` cl.2): the count, the names, and what they count over.

    The finding this answers (the beta4 dogfood report, EDITION 2): the row stated a process-lifetime total
    and nothing else, so a reader could not say which window the total covers, which rule took the
    rows, or what a sum over several rows would mean — summing running totals double-counts.
    Four properties, each enforced HERE because this is the one construction point:

    * **names only, never payloads** — the argument types are event TYPE names, integers and one
      host string. Nothing here accepts a row, a field dict or a value, so a caller cannot smuggle
      content onto the wire by shape.
    * **the scope is stated, not assumed** — `counter_scope` and `window_scope` are arguments, and
      both are checked against the vocabularies above. A caller that has no scope to state gets a
      refusal, which is the paired negative this shape exists to make possible.
    * **the window is arithmetic the reader can check** — `window_first_count` is the total as of the
      previous statement, `window_delta` is what this statement adds, and the sum MUST equal the
      process-lifetime `suppressed_count`. That is what makes a per-row alert on the delta honest
      while the total keeps its restart-forgetable limit, the same split as the gap event's counter
      versus its id span (`R-2950`).
    * **the rule is named** — `rule_counts` splits this window by the two rules in
      `SUPPRESSION_RULES`, and the counts must add up to `window_delta`.

    Zero is not a statement, so a count below one, an empty name list, a blank window and an empty
    rule split are all refused: an empty summary would look like "nothing was suppressed" arriving
    as data, which is the blindness this event exists to end.
    """
    if suppressed_count < 1:
        raise ValueError("a suppression summary names at least one suppressed row; zero is not a statement")
    if not suppressed_types:
        raise ValueError("a suppression summary names which event types were suppressed; an empty list is not")
    if counter_scope not in COUNTER_SCOPES:
        raise ValueError(f"counter_scope must be one of {COUNTER_SCOPES}, got {counter_scope!r}")
    if window_scope not in WINDOW_SCOPES:
        raise ValueError(f"window_scope must be one of {WINDOW_SCOPES}, got {window_scope!r}")
    if not channel or not str(channel).strip():
        raise ValueError("a suppression summary names the channel it speaks for; a blank channel is not one")
    if window_first_count < 0 or window_delta < 1:
        raise ValueError("a summary window holds at least one row and starts at or above zero")
    if window_first_count + window_delta != suppressed_count:
        raise ValueError(
            f"window does not close: {window_first_count} + {window_delta} != {suppressed_count}; "
            "a running total and its window must add up"
        )
    unknown_rules = set(rule_counts) - set(SUPPRESSION_RULES)
    if unknown_rules:
        raise ValueError(f"unknown suppression rules: {sorted(unknown_rules)}; the vocabulary is {SUPPRESSION_RULES}")
    if sum(rule_counts.values()) != window_delta:
        raise ValueError(
            f"rule counts must add up to the window: {sorted(rule_counts.items())} sums to "
            f"{sum(rule_counts.values())}, window is {window_delta}"
        )
    return {
        "suppressed_count": suppressed_count,
        "suppressed_types": sorted(suppressed_types),
        "counter_scope": counter_scope,
        "window_scope": window_scope,
        "window_first_count": window_first_count,
        "window_last_count": window_first_count + window_delta,
        "window_delta": window_delta,
        "rule_counts": dict(sorted(rule_counts.items())),
        "channel": channel,
    }


@dataclass(frozen=True)
class SiemRow:
    """One buffered event carried in BOTH framings, because the serializer ran once (`R-3040` Q4=A).

    `syslog_line` is the RFC 5424 envelope, `event_object` is the canonical JSON inside it. A transport
    takes the one it frames and cannot reach the other: there is no second serializer here to fork.
    """

    event_id: int
    syslog_line: str
    event_object: str


class SiemEmitter:
    """Buffer + selection control + serializer: the emitter face, nothing transport-bound.

    The allowlist is evaluated AT the export point (`R-2943` cl.1): an unselected class produces
    ZERO bytes — its lines are never serialized and never enter the buffer, so the wire cannot
    carry them even by a later flush. Selection changes nothing else: the bytes of a shipped line
    do not depend on which other classes are selected (no reorder, no reformat).
    """

    def __init__(self, *, selected_classes: tuple[str, ...], max_buffer_size: int, source_host: str):
        self._selected = frozenset(selected_classes)
        self._max = max_buffer_size
        self._source_host = source_host
        self._buf: deque[SiemRow] = deque()  # buffered rows in both framings, oldest first
        self.dropped_total = 0  # PROCESS-lifetime, like the shipped spool counter it mirrors
        self._last_dropped_id: int | None = None
        #: The first id that survived AFTER the last drop, the right half of the gap span. Shipped
        #: `gap_event_row` took it as an argument and had no caller; `take_gap_event` now supplies it
        #: from what this buffer actually holds and clears the latch, so one drop window is named
        #: exactly once (`#824`, leg 1939). None means "nothing after the hole yet", which is a reason
        #: to keep the latch armed, not a reason to send a statement with a made-up span.
        self._first_after_drop: int | None = None
        #: Ids this buffer let go unsent since the last `take_evicted_ids`. The runtime needs the ids,
        #: not the count: a withheld forwarded copy is redundant only while its twin is still on the
        #: stream's books, and an evicted twin is not (`#824`, leg 1939).
        self._evicted_ids: list[int] = []
        #: PROCESS-lifetime count of rows the selection control suppressed — for EITHER reason, an
        #: unenumerated type or a class the operator did not select (`R-2964` cl.2). The count exists so
        #: "nothing on the wire" can be told apart from "something was suppressed" by the receiver, which
        #: is the half `R-2956` left to our own log.
        self.suppressed_total = 0
        #: Event type NAMES suppressed since the last summary was handed out. Names only, never a payload,
        #: and cleared on each statement so a repeat summary is not a repeat of the same list.
        self._suppressed_types: set[str] = set()
        #: Rows suppressed since the last summary, split by the rule that took them
        #: (`SUPPRESSION_RULES`), and cleared with the names. The window the summary states.
        self._window_rule_counts: dict[str, int] = {}
        self._suppression_reported = 0
        #: PROCESS-lifetime count of unenumerated types suppressed (`R-2956`): the statement is
        #: counted, and it SPEAKS PER ROW (`R-2958` cl.2). The per-type edge latch this used to carry
        #: printed "1 unenumerated line(s)" forever while this counter climbed past 500 in the same
        #: process — a durable artifact asserting a number the same process contradicts.
        #: The #651 edge discipline was earned against attacker-shaped flood load; this trigger
        #: population is a deploy fault (a type the ledger writes that the schema doc does not
        #: enumerate), which is rare, bounded, and precisely the moment a loud signal exists to be loud.
        self.unknown_suppressed_total = 0

    def offer(self, row: dict[str, Any]) -> str | None:
        """Take one ledger-shaped row (id, event_type, user_id, fields, timestamp). Returns the
        wire line if it was buffered, ``None`` if its class is not selected OR its type is
        unenumerated (both: ZERO bytes) — and an unenumerated type is also announced in a counted
        statement naming the type (`R-2956`), so suppression is never silent. A selected line that
        overflows the bound drops the OLDEST buffered line and counts it, the same discipline as
        the shipped spool (`R-2950` measured face)."""
        event_class = classify_event_type(row["event_type"])
        if event_class is None:
            self.unknown_suppressed_total += 1
            self._note_suppression(row["event_type"], rule="unenumerated_type")
            # One WARNING per suppressed row, each carrying the cumulative count (`R-2958` cl.2).
            logger.warning(
                "SIEM emitter: event type %r is not in the class enumeration (docs/siem-audit-stream"
                "-schema.md §5), so ZERO bytes were sent for it; %d unenumerated line(s) suppressed "
                "this process so far. Adding a type is a schema-doc act first, a code act second. "
                "Nothing else on the wire changed.",
                row["event_type"],
                self.unknown_suppressed_total,
            )
            return None
        if event_class not in self._selected:
            self._note_suppression(row["event_type"], rule="unselected_class")
            return None
        wire_fields = row.get("fields")
        if isinstance(wire_fields, str):
            # The ledger stores the JSON dict as Text (models.py serialize_fields); on the wire it
            # is an OBJECT again — the doc's field table says object, and json.loads is the inverse.
            wire_fields = json.loads(wire_fields) if wire_fields else None
        # #920 E1: serialize the canonical object ONCE. `serialize_event` is the
        # SYSLOG FRAMING of `serialize_event_object` and nothing else, so the old
        # shape ran the same json.dumps twice per row — once inside the framing and
        # once again for the row's event_object — for bytes identical by construction.
        # The row now carries the one string both framings share; the framed line is
        # built from it directly, which is what `serialize_event` does internally.
        event_object = serialize_event_object(
            event_id=row["id"],
            event_type=row["event_type"],
            user_id=row.get("user_id"),
            fields=wire_fields,
            timestamp=row["timestamp"],
        )
        line = frame_syslog_line(
            source_host=self._source_host,
            timestamp=row["timestamp"],
            event_object=event_object,
        )
        if len(self._buf) >= self._max:
            dropped = self._buf.popleft()
            self.dropped_total += 1
            self._evicted_ids.append(dropped.event_id)
            self._arm_gap(dropped.event_id, int(row["id"]))
        self._buf.append(
            SiemRow(
                event_id=row["id"],
                syslog_line=line,
                event_object=event_object,
            )
        )
        return line

    def gap_event_row(self, first_id_after: int) -> dict[str, Any] | None:
        """Build the gap event the buffer owes after a drop, or None if there was no drop.

        The row is ledger-shaped: it gets its id when the ledger inserts it (minted at insert,
        `R-2942`), which this module never does — so this returns the row *to write*, count and
        span included, and the caller carries the id back in on export.
        """
        if self._last_dropped_id is None:
            return None
        fields = build_gap_event_fields(
            dropped_count=self.dropped_total,
            last_id_before=self._last_dropped_id,
            first_id_after=first_id_after,
        )
        return {"event_type": GAP_EVENT_TYPE, "user_id": None, "fields": fields, "timestamp": datetime.now(UTC)}

    def _arm_gap(self, last_id_before: int, first_id_after: int | None) -> None:
        """Widen the pending gap statement to name this drop, keeping the span honest.

        Two numbers move, and both directions matter. `last_id_before` is the HIGHEST id lost, so a
        second drop in the same window widens rather than replaces what the operator is told;
        `first_id_after` is the LOWEST id that survived after it, because `build_gap_event_fields`
        refuses an unordered pair and a refusal here would be a statement silently lost. If a later
        drop eats the only survivor this latch was pointing at, the half-span goes back to None and the
        statement waits for the next row that entered after the hole — waiting is correct, inventing a
        boundary is not.
        """
        hole = max(last_id_before, self._last_dropped_id if self._last_dropped_id is not None else -1)
        self._last_dropped_id = hole
        after = self._first_after_drop
        if first_id_after is not None and first_id_after > hole and (after is None or first_id_after < after):
            self._first_after_drop = first_id_after
        # re-read, never the value taken above: a newer drop can eat the only survivor this latch was
        # pointing at, and the statement must then wait rather than name a boundary that is a lie
        current = self._first_after_drop
        if current is not None and current <= self._last_dropped_id:
            self._first_after_drop = None

    def take_gap_event(self) -> dict[str, Any] | None:
        """The gap row this buffer owes, or None, and the latch clear that makes it exactly one row.

        The shipped `gap_event_row` could be read but not spent, so a caller that offered the row back
        would re-speak the same hole on every later pass — which is why `siem_stream_runtime` reported
        the gap as a finding instead of writing it (F-1852-a, and `run_cycle`'s ordering note). Taking
        it clears `_last_dropped_id`, so one drop window is named once, by whoever carried it.
        """
        if self._last_dropped_id is None or self._first_after_drop is None:
            return None
        row = self.gap_event_row(self._first_after_drop)
        self._last_dropped_id = None
        self._first_after_drop = None
        return row

    def note_loss(self, *, ids: Sequence[int], first_id_after: int | None = None, unnamed: int = 0) -> None:
        """Record rows a CALLER dropped before they ever reached this buffer (`#824`, leg 1939).

        The runtime's staged overflow is the second drop road: those ids were journalled and will never
        be sent, and nothing on the wire says so. They join this emitter's one count and one latch,
        because `dropped_count` answers the operator's question — how many rows this stream did not
        carry — and a gap statement split across two counters would answer it twice, each too low. The
        ids go to `take_evicted_ids` as the buffer's own do, so a withheld forwarded copy whose twin was
        lost here travels instead of vanishing with it.

        `unnamed` is the part of that road the caller could not give ids for: its own memory bound cut
        the OLDEST losses off the list. A bound on a carry is not a bound on the loss, so they are still
        counted, and the caller drops the twin mapping beside each one, so no copy waits on a verdict
        this buffer can no longer reach. With no id there is no hole to name yet: the count moves and
        the latch waits, exactly as it waits for a survivor, and the next statement carries the whole
        total (leg 1939 repair; `F-1945-1`).
        """
        dropped = [int(i) for i in ids]
        unnamed = int(unnamed)
        if unnamed < 0:
            raise ValueError("a folded loss of a negative count names no loss")
        if not dropped and not unnamed:
            raise ValueError("a loss of no rows names no loss")
        self.dropped_total += len(dropped) + unnamed
        if not dropped:
            return
        self._evicted_ids.extend(dropped)
        self._arm_gap(max(dropped), first_id_after)

    def take_evicted_ids(self) -> list[int]:
        """The ids this stream let go unsent since the last call, and the clear that spends them."""
        ids, self._evicted_ids = self._evicted_ids, []
        return ids

    @property
    def drop_pending(self) -> bool:
        """Whether a gap statement is owed and cannot be built yet (a drop with no survivor named)."""
        return self._last_dropped_id is not None

    def _note_suppression(self, event_type: str, *, rule: str) -> None:
        """Record that a row produced zero bytes, by name, by rule and by count (`R-2964` cl.2).

        Called on both suppression paths, and each call NAMES the rule that took it, so the summary
        can tell an operator "you deselected that class" apart from "the ledger wrote a type nobody
        enumerated" — one count for both hides which repair is owed. It states nothing; it only keeps
        the numbers the summary row needs, so the statement is made once per send cycle instead of
        once per row.
        """
        if rule not in SUPPRESSION_RULES:
            raise ValueError(f"unknown suppression rule {rule!r}; the vocabulary is {SUPPRESSION_RULES}")
        self.suppressed_total += 1
        self._suppressed_types.add(event_type)
        self._window_rule_counts[rule] = self._window_rule_counts.get(rule, 0) + 1

    def suppression_summary_row(self) -> dict[str, Any] | None:
        """The summary the collector is owed, or None when there is nothing new to say.

        Returns a row carrying the process-lifetime count, the window this statement adds, the rule
        split for that window, the NAMES suppressed since the last statement, and the channel it
        speaks for — never a payload, never a user id, never command text (`R-2964` cl.2, and the
        self-description leg 1882 adds on top of it). Its own correlation id is minted when the
        ledger inserts it, so this module still mints nothing (`R-2942`), exactly as
        `gap_event_row` does.

        The cadence is the sender's, not a timer of its own: a caller asks once at stream start and once
        per send cycle, and this returns None when no new suppression has landed since the previous
        statement. `R-2964` cl.2 is explicit that a second independent timer would be a defect, so there is
        no interval constant here.
        """
        if self.suppressed_total <= self._suppression_reported or not self._suppressed_types:
            return None
        window_first = self._suppression_reported
        window_delta = self.suppressed_total - window_first
        fields = build_suppression_summary_fields(
            suppressed_count=self.suppressed_total,
            suppressed_types=sorted(self._suppressed_types),
            counter_scope="process",
            window_scope="since_previous_summary",
            window_first_count=window_first,
            window_delta=window_delta,
            rule_counts=dict(self._window_rule_counts),
            channel=self._source_host,
        )
        self._suppression_reported = self.suppressed_total
        self._suppressed_types.clear()
        self._window_rule_counts = {}
        return {
            "event_type": SUPPRESSION_EVENT_TYPE,
            "user_id": None,
            "fields": fields,
            "timestamp": datetime.now(UTC),
        }

    def pending_lines(self) -> list[str]:
        """The buffered lines, oldest first — order preserved regardless of selection."""
        return [row.syslog_line for row in self._buf]

    def take_pending(self) -> list[SiemRow]:
        """The buffered rows, oldest first, WITHOUT clearing them (`R-2972` cl.1).

        This is the take half of take-and-confirm-and-clear: a caller that sends and then clears by a
        count it computed before the send is the shape that charges un-forwarded lines for a batch it
        never delivered (`packages/executor/src/executor/audit.py`, `_remove_sent_lines`, #310). Nothing
        is removed here.
        """
        return list(self._buf)

    def confirm_clear(self, rows: Iterable[SiemRow]) -> int:
        """Drop the LEADING buffered rows whose ids are in `rows` — the clear half, on confirmation only.

        Matching happens at the front of the buffer and by id, never by a count, so a row offered while
        a send was in flight stays buffered and is charged to the next cycle. Returns how many left the
        buffer, which is what a caller compares against what it sent.
        """
        wanted = {row.event_id for row in rows}
        kept: deque[SiemRow] = deque()
        clearing = True
        for row in self._buf:
            if clearing and row.event_id in wanted:
                continue
            clearing = False
            kept.append(row)
        removed = len(self._buf) - len(kept)
        self._buf = kept
        return removed


def _is_refusal_shape(exc: BaseException) -> bool:
    """Is this error the peer walking away, as opposed to a timeout or a programming fault?

    The set is the measured one, at ten repetitions of the refused arm: `ECONNRESET` (a
    `ConnectionResetError`, 7 runs) and `ENOTCONN` (a bare `OSError`, 3 runs). `ssl.SSLError` is
    deliberately NOT here — that is a real TLS verdict with its own name and its own message, and the
    1330 fault-table cells assert it as itself.

    A timeout is not a refusal either, and `TimeoutError` is an `OSError` subclass, so the errno test
    is what keeps the two apart rather than a bare `except OSError` swallowing both.
    """
    if isinstance(exc, ssl.SSLError | TimeoutError):
        return False
    return isinstance(exc, ConnectionError) or getattr(exc, "errno", None) in (
        _errno.ENOTCONN,
        _errno.EPIPE,
        _errno.ECONNRESET,
    )


def _is_tls_alert(exc: BaseException) -> bool:
    """True when the exception chain contains an `ssl.SSLError` — the F-A face (leg 1843).

    `_confirm` raises `ConnectionResetError("collector answered our TLS shutdown with an alert: {exc}")
    from exc` for a real TLS alert. The inner cause is `ssl.SSLError`. A bare TCP reset from the
    kernel has no `ssl.SSLError` anywhere in the chain. Leg 1867: this distinction separates a
    genuine TLS-layer refusal from the collector's close shape.
    """
    seen: set[int] = set()
    cur: BaseException | None = exc
    while cur is not None and id(cur) not in seen:
        if isinstance(cur, ssl.SSLError):
            return True
        seen.add(id(cur))
        cur = cur.__cause__ or cur.__context__
    return False


class SiemDeliveryRefused(RuntimeError):
    """The collector refused the session AFTER our write had already gone out (`R-2958` cl.1).

    This exists so the refused face has ONE name. What the kernel hands back on that arm is not
    stable: measured over 10 runs at leg 1387 it was `ConnectionResetError` 7 times and
    ``OSError``/``ENOTCONN`` 3 times, and a test that asserted either would be right most of the
    time and wrong some of it — which is the same coin flip the defect was, wearing a different hat.

    It is a `RuntimeError`, not an `ssl.SSLError`, because nothing about the TLS layer failed: the
    handshake completed, the write completed, and the peer then rejected US. The count this call was
    about to return is named in the message, because the number was never delivered and a reader of
    the log must be able to see the size of what to retry.

    Leg 1867: a bare TCP RST or `ENOTCONN` after a completed `sendall` with no `ssl.SSLError` in the
    chain is the collector's close shape, not a refusal of the bytes. That arm claims the count and
    does NOT raise this name. The F-A face (`ssl.SSLError` in the cause chain, leg 1843) still raises
    this name — the collector sent a real TLS alert, which is a delivery refusal.
    """


class SiemSender:
    """The TLS 6514 client face: verification mandatory, hostname checking mandatory.

    ``send_lines`` opens one connection (octet-counted frames per `R-2950`/`R-2940`), writes every
    line, and then CONFIRMS before it counts (`R-2958` cl.1). The three outcomes are different and
    are not collapsed into one another:

    * a session the collector **refuses with a TLS alert** raises `SiemDeliveryRefused` — the bytes were
      written and the peer rejected them, so **no count is returned**, because a returned count is what a
      caller reads as delivery. The shipped shape was worse than a consistent wrong answer: leg 1385 measured
      one refused session returning ``1`` with 0 bytes kept, and leg 1387 re-ran that face ten times and
      got a count back 6 times and a raise 4 times. It was a race, not a rule.
    * a session the collector **takes and then closes with a bare reset**, no alert in the chain
      (`_is_tls_alert` is what separates the two), returns the count — leg 1867. The TLS 1.3 refused-
      certificate face lands here: the client half completes, `sendall` completes, and the reset arrives
      afterwards, so that arm claims the count while TLS 1.2 still fails inside the handshake and raises.
      The claim is at-least-once and the receiver deduplicates on the ledger id together with its write
      instant; it is never a delivery proof.
    * a session the collector **accepts and closes** returns the count.
    * a session the collector **accepts and holds open** also returns the count, after the bound, and
      that is NOT a confirmation: RFC 5425 defines no acknowledgement, so "the peer did not object
      within `SIEM_CONFIRM_TIMEOUT_SECONDS`" is the strongest evidence this transport can give, and
      the claim vocabulary here has always been at-least-once (`R-2950`, `R-2942` cl.5) rather than
      delivered. A caller that needs more than that needs an application-level ack, which is not
      something a syslog transport can be made to have.

    **What the confirm buys, and what it does not** (`R-2958` cl.1, read with leg 1387's
    distribution). It makes a refusal observable. It does not make either outcome a proof: a raise
    here can also be a plain network reset on a session nobody refused, and a returned count can come
    from a collector that is healthy, silent and never closes. **Neither direction is deterministic
    evidence of delivery.** And the bytes of a session the collector **refused with an alert** are gone on
    every arm, raised or not — while the bare-reset arm is the face where the collector may well have kept
    them, which is why that arm claims the count (leg 1867). So a caller that cannot afford to lose an event
    needs the ledger and its retry, not this return
    value. That is the whole reason the count stopped being the interesting part of this function.

    A handshake failure still propagates as the `ssl.SSLError` it is — that half was always true and
    is what the 1330 fault-table cells (expired leaf, wrong CA, hostname mismatch) assert. The claim
    this docstring used to make, that nothing was ever swallowed into an assume-delivered path, was
    false on the refused-after-write face and is corrected here rather than deleted.
    """

    def __init__(self, config: SiemStreamConfig):
        self._config = config
        self.host = config.collector_host
        self.port = SIEM_TLS_PORT  # constant, not config (R-2941)
        # Sessions this arm wrote to and then saw hang up with no TLS alert (`iid 875`). The count is
        # ONE per session, taken at the arm that already decides the shape below, so a batch of lines
        # or a reconnect storm inside one session cannot inflate it. It exists because the claim this
        # arm makes is at-least-once and a reader of `delivered` alone cannot tell that hop from a
        # confirmed one; the number is what the cycle line and the scrape read.
        self.accept_refused_sessions = 0

    @property
    def dial_target(self) -> tuple[str, int]:
        """The address this arm dials, in the transport's own words.

        `SiemSender.send_lines` connects here and nowhere else, so this is the same pair rather than a
        restatement of it: what the arm-time reachability probe asks at boot (`#824`, leg 1950) is the
        question the send will ask on every later cycle.
        """
        return (self.host, self.port)

    def send_lines(self, lines: list[str]) -> int:
        if not lines:
            return 0
        # #920 E6: the per-batch rebuild became one build per held credential.
        ctx = self._config._cached_tls_context()
        payload = b"".join(frame_octet_count(line) for line in lines)
        with socket.create_connection(self.dial_target, timeout=10) as sock:
            # wrap_socket is taken OUT of a `with` on purpose. Its __exit__ calls unwrap(), and on
            # the refused face that raises during exception UNWINDING — which replaced the named
            # SiemDeliveryRefused with a bare ConnectionResetError, measured at leg 1387. Closing by
            # hand, with the close's own errors ignored, keeps the exception the caller sees the one
            # that actually matters: the refusal, not the mess of shutting a dead session down.
            tls = ctx.wrap_socket(sock, server_hostname=self._config.collector_host)
            write_done = False
            try:
                tls.sendall(payload)
                write_done = True
                self._confirm(tls)
            except OSError as exc:
                if _is_refusal_shape(exc):
                    if write_done and not _is_tls_alert(exc):
                        # Leg 1867: sendall completed, the collector then sent a bare TCP RST or
                        # closed the socket (ENOTCONN/EPIPE). No TLS alert — this is the collector's
                        # close shape (measured at legs 1855/1867: rsyslog PermittedPeer, fluentd
                        # Ruby OpenSSL), not a refusal of the bytes. Claim the count at-least-once
                        # (R-2942 cl.5); the receiver deduplicates on `id` with `timestamp` (schema §4).
                        # A retry of rows the collector already stored produces duplicates bounded
                        # only by the attempt counter; the count is the smaller and more honest claim.
                        logger.info(
                            "SIEM syslog: collector closed the session after %d line(s) were written; "
                            "count claimed at-least-once (close shape, not a refusal; leg 1867).",
                            len(lines),
                        )
                        # That sentence is the claim's own words and stays byte-identical for its readers;
                        # this is the count that lets the same fact reach an operator who never reads a core
                        # INFO line (`iid 875`: report 504 §3 found the refused-at-accept hop invisible at the
                        # sender). One increment per session, never per line.
                        self.accept_refused_sessions += 1
                        return len(lines)
                    raise SiemDeliveryRefused(
                        f"SIEM collector refused the session after {len(lines)} line(s) were written; "
                        f"no delivery is claimed for them ({type(exc).__name__}: {exc})"
                    ) from exc
                raise
            finally:
                try:
                    tls.close()
                except OSError:
                    pass  # a dead peer cannot be closed twice; the outcome is already recorded
        return len(lines)

    @staticmethod
    def _confirm(tls: ssl.SSLSocket) -> None:
        """End the request with a TLS `close_notify`, then take the peer's answer (`R-2958` cl.1).

        The alert IS the half-close for anything that speaks TLS: a collector reading until EOF
        sees `close_notify` the way the standard means it, and a session that delivered everything
        is then a clean line in its log rather than a parse failure. The raw `shutdown(SHUT_WR)`
        this arm used to make is what put an error into every healthy batch — measured at leg 1835
        at both receivers: `GnuTLS error -110 ... non-properly terminated` at the relay and
        `unexpected eof while reading` at fluentd, one line per batch, forever, and at fluentd the
        reset that followed it reached the SENDER as a refusal on a delivered session. `unwrap()`
        is the only stdlib call that sends the alert; it also waits briefly for the peer's own
        alert, so each answer it can hand back is named here.

        Class order matters and is not decoration: ``ssl.SSLError``, ``TimeoutError`` and
        ``ConnectionError`` are ALL ``OSError`` subclasses, so the specific cases must be caught
        before the general one or a bound expiry gets reported as a refusal.

        The three answers stay distinct:

        * the peer completes the exchange (`unwrap` returns) or hangs up without an alert
          (`SSLEOFError`): it read our close_notify and left — the accepted face, exactly what the
          old `recv`-to-EOF return meant.
        * the peer answers a written-and-delivered request with a real alert: that is the refused
          face, and it keeps its ONE name. `_is_refusal_shape` deliberately excludes
          `ssl.SSLError` — the 1330 fault-table cells assert that class at the handshake, as
          itself — so the post-write alert is ANNOUNCED in the shape the existing classifier
          decides on rather than added to the set.
        * the peer says nothing within the bound: NOT a refusal and not a confirmation either.
          RFC 5425 defines no acknowledgement, a healthy collector may keep the session open past
          our alert, and the claim vocabulary remains at-least-once (`R-2950`, `R-2942` cl.5).
          `TimeoutError` is an `OSError` subclass, so it is named HERE, ahead of `send_lines`'
          refusal test, or a patient healthy collector gets reported as one that rejected us.

        A peer that vanished BEFORE the alert goes out still answers `ENOTCONN`/`EPIPE`, and those
        errno shapes reach `send_lines` untouched, exactly as the ``shutdown`` call raised them
        when the peer was already gone (measured at leg 1387). This function classifies nothing on
        its own: it returns, or it lets the error reach `send_lines`, which is the single place
        that decides what a refusal looks like. Two sites naming the same failure is how they
        drift apart.
        """
        tls.settimeout(SIEM_CONFIRM_TIMEOUT_SECONDS)
        try:
            tls.unwrap()
        except TimeoutError:
            return
        except ssl.SSLEOFError:
            return
        except ssl.SSLError as exc:
            raise ConnectionResetError(f"collector answered our TLS shutdown with an alert: {exc}") from exc
        # The exchange is done; drain to the peer's TCP close so neither side sits on a half socket.
        try:
            while True:
                if not tls.recv(4096):
                    return
        except TimeoutError:
            return


# -------------------------------------------------------------------------------------------
# The webhook arm: ONE sender, two transports, delivery state kept PER DESTINATION (`R-3040`).
#
# Q1=A (seq landed `1a2dae453`): the drain reads the ledger once and every configured destination
# receives the same event, so "cleared" is one decision per row and never a per-arm cursor. Q2
# (`ca14ebea0`): mutual TLS only — no per-destination auth choice, and the HMAC destination type is
# off the menu for this tranche. Q3(a): this arm INHERITS the three values the shipped loop actually
# reads (`packages/executor/src/executor/config.py` `AuditForwarderConfig`: ``retry_base_delay``,
# ``retry_max_delay``, ``request_timeout_seconds``). Q3(b): the dead ``max_retries`` stays dead under
# its own name and is replaced by a distinct, genuinely-read bound. Q4=A: one serializer, two
# framings. Q5=A: one redaction policy, evaluated at the emitter — nothing here selects a class.
# -------------------------------------------------------------------------------------------

#: The prefix every SIEM arm setting is read under (`R-3040` cl.3, binding rider: these are
#: CONFIGURABLE SETTINGS, documented as defaults, never as constants). The rider's own spelling is
#: `VENYA_SIEM_*` — one underscore, and it is the spelling used here on purpose.
#:
#: These keys must stay OUT of the `VENYA_SIEM__*` namespace, which is the config section's, not the
#: arm's: `env_nested_delimiter="__"` routes `VENYA_SIEM__<NAME>` into `SiemStreamConfig`, and that
#: model forbids unknown keys, so a live-arm name written in the section namespace would refuse the
#: whole config load as soon as the section is mounted. This block is read fresh from the environment
#: at each decision point, so it is not a section field and does not travel in the section namespace.
#:
#: The block is re-read **at each decision point** from a live mapping — never once at import and
#: never snapshotted into ``__init__``. That is the clause with the class-killing test attached to it
#: (`R-3040` cl.4): a config value read only at import is exactly how ``max_retries`` went inert, and
#: a knob nobody consults twice is a knob that lies.
SIEM_ENV_PREFIX = "VENYA_SIEM_"

#: Settings this arm reads, in the spelling the environment carries. Values live as `Field` defaults on
#: `SiemDeliverySettings` — this table maps names, it holds no numbers (`R-2950`'s discipline).
SIEM_ENV_KEYS: dict[str, str] = {
    "backoff_base_seconds": SIEM_ENV_PREFIX + "BACKOFF_BASE_SECONDS",
    "backoff_cap_seconds": SIEM_ENV_PREFIX + "BACKOFF_CAP_SECONDS",
    "request_timeout_seconds": SIEM_ENV_PREFIX + "REQUEST_TIMEOUT_SECONDS",
    "delivery_attempt_bound": SIEM_ENV_PREFIX + "DELIVERY_ATTEMPT_BOUND",
}


@dataclass(frozen=True)
class SiemDeliverySettings:
    """The webhook arm's bound and timings, and the defaults they ship with.

    Every number here is a documented DEFAULT that an operator can change, read fresh from the
    environment at each decision point (`R-3040` cl.3). Three of the four are INHERITED values,
    measured out of the shipped forwarder loop rather than chosen here (`R-3040` Q3(a)): base 2 s,
    cap 300 s, request timeout 10 s.

    ``delivery_attempt_bound`` is the fifth-attempt counter Q3(b) rules into existence. It is a
    DISTINCT name from ``max_retries`` on purpose: the shipped ``max_retries`` is clamped to 3 on the
    shutdown path (`packages/executor/src/executor/audit.py`, ``AuditLogger.shutdown``) and is never
    read by the running loop at all, so reusing its name would put a live knob on a word whose docs
    already describe a dead one. Its default of 5 is recorded as an UNMEASURED DEFAULT FOR CONTINUITY
    with that never-enforced value, not as a tuned constant — the bound's job is not to be optimal,
    it is to end the silence.
    """

    backoff_base_seconds: float = 2.0
    backoff_cap_seconds: float = 300.0
    request_timeout_seconds: float = 10.0
    delivery_attempt_bound: int = 5

    def __post_init__(self) -> None:
        """A malformed setting REFUSES, it is not ignored.

        The inert-knob class this leg exists to close is a value that is read and then thrown away;
        the second-worst is a value that is read, fails to parse, and silently falls back to the
        default while the operator believes they changed something. Both are refused here, by name.
        """
        if self.backoff_base_seconds <= 0:
            raise ValueError(f"{SIEM_ENV_KEYS['backoff_base_seconds']} must be > 0, got {self.backoff_base_seconds!r}")
        if self.backoff_cap_seconds < self.backoff_base_seconds:
            raise ValueError(
                f"{SIEM_ENV_KEYS['backoff_cap_seconds']} must be >= the base "
                f"{self.backoff_base_seconds}, got {self.backoff_cap_seconds!r}"
            )
        if self.request_timeout_seconds <= 0:
            raise ValueError(
                f"{SIEM_ENV_KEYS['request_timeout_seconds']} must be > 0, got {self.request_timeout_seconds!r} "
                "— a zero request timeout is the silent-success escape hatch R-2958 cl.1 refuses"
            )
        if self.delivery_attempt_bound < 1:
            raise ValueError(
                f"{SIEM_ENV_KEYS['delivery_attempt_bound']} must be >= 1, got {self.delivery_attempt_bound!r}"
            )

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> SiemDeliverySettings:
        """Read the block from a LIVE mapping (default: this process's environment).

        Called at each decision point, not once at import. A key that is absent leaves the default in
        force; a key that is present and unparseable raises with the key named.
        """
        env = os.environ if environ is None else environ
        raw: dict[str, Any] = {}
        for field_name, env_key in SIEM_ENV_KEYS.items():
            value = env.get(env_key)
            if value is None or not value.strip():
                continue
            try:
                raw[field_name] = int(value) if field_name == "delivery_attempt_bound" else float(value)
            except ValueError:
                raise ValueError(
                    f"{env_key}={value!r} is not a number — refusing to fall back to a default the "
                    "operator would read as their own setting"
                ) from None
        return cls(**raw)


#: TLS-shape markers in an error string, the register `packages/executor/src/executor/daemon.py`
#: already uses for the same decision (`_TLS_ERROR_KEYWORDS`). An HTTP client wraps an `ssl.SSLError`
#: in its own connect error and the cause chain is not always deep enough to reach the original, so
#: the same two tests are applied here: chain first, then the words. This package cannot import the
#: executor's constant, so the register is restated with its source named beside it.
_TLS_ERROR_KEYWORDS = ("ssl", "tls", "certificate", "handshake", "alert", "unknown ca", "wrong version")


def classify_delivery_error(exc: BaseException) -> str:
    """Which of the two announced failure classes a transport error belongs to (`R-3040` Q2).

    Handshake-failure is the TLS verdict — our client certificate was rejected, the trust chain is
    unknown, the negotiation itself was refused. Connection-failure is the endpoint not being there —
    host down, unreachable, the dial timed out. The two are announced SEPARATELY because they tell a
    customer different things: one is being told to register, the other to wait. Collapsing them
    satisfies "announced, never silent" in form while violating it in substance.

    The walk is the shipped one (`packages/executor/src/executor/daemon.py::_is_tls_handshake_failure`):
    an HTTPS client wraps ``ssl.SSLError`` in its own connect error, so the CAUSE chain is consulted
    rather than the outermost class.

    **`SSLEOFError` is tested first, and the order is the whole clause** (`iid 858`): it is an
    ``ssl.SSLError`` subclass, so a subclass-blind walk files it as a handshake failure — "register our
    credential" — when its own text says the opposite. ``[SSL: UNEXPECTED_EOF_WHILE_READING]`` is a peer
    that dropped the TCP session without ever sending a TLS alert, so no verdict about our certificate
    was given: the endpoint went away, which is the wait sentence, not the register sentence. A real
    refusal (``TLSV1_ALERT_UNKNOWN_CA``, ``CERTIFICATE_VERIFY_FAILED``, a declined handshake) is a plain
    ``ssl.SSLError`` and still lands on handshake.
    """
    node: BaseException | None = exc
    seen: set[int] = set()
    while node is not None and id(node) not in seen:
        seen.add(id(node))
        if isinstance(node, ssl.SSLEOFError):
            return ERROR_CLASS_CONNECTION
        if isinstance(node, ssl.SSLError):
            return ERROR_CLASS_HANDSHAKE
        if isinstance(node, TimeoutError):
            return ERROR_CLASS_CONNECTION
        node = node.__cause__ or node.__context__
    if _TLS_ERROR_KEYWORDS and any(k in str(exc).lower() for k in _TLS_ERROR_KEYWORDS):
        return ERROR_CLASS_HANDSHAKE
    return ERROR_CLASS_CONNECTION


def build_delivery_failure_fields(*, destination: str, attempt_count: int, last_error_class: str) -> dict[str, Any]:
    """The fields of one announced delivery-failure statement (`R-3040` Q2, cl.7).

    No address rides this row: the destination is named as the ARM (`syslog`, `webhook`), not as a
    host, because the address-bearing fields on this surface are the three the owner adopted onto
    `security` (`R-3027`) and adding a fourth is a ruling, not an edit.
    """
    if not destination:
        raise ValueError("a delivery failure names the destination it happened at")
    if attempt_count < 1:
        raise ValueError(f"an attempt count below one describes no attempt: {attempt_count}")
    if last_error_class not in (ERROR_CLASS_HANDSHAKE, ERROR_CLASS_CONNECTION, ERROR_CLASS_REFUSAL):
        raise ValueError(f"unknown delivery error class {last_error_class!r}")
    return {
        "destination": destination,
        "attempt_count": attempt_count,
        "last_error_class": last_error_class,
        "counter_scope": "lapse",
    }


def build_delivery_state_fields(
    *,
    destination: str,
    destination_state: str,
    attempt_count: int,
    last_error_class: str,
    span_first_id: int,
    span_last_id: int,
) -> dict[str, Any]:
    """The fields of the give-up statement and of its closure (`R-3040` Q3(b) cl.2, cl.7).

    Four things the ruling names, then the state: destination, span, attempt count, last error class,
    and `destination_state` ∈ {`lapsed`, `resumed`} — the ruled "lapsed-and-resume as destination
    state". The span is `R-2950` vocabulary (the lowest and highest ledger ids the batch covers — the
    hole the destination missed); a count that resets and says so is a measurement, and a span a
    receiver can query is the half that survives a restart.
    """
    if destination_state not in DESTINATION_STATES:
        raise ValueError(f"destination_state must be one of {DESTINATION_STATES}, got {destination_state!r}")
    if span_last_id < span_first_id:
        raise ValueError(
            f"span boundary is ordered: span_last_id {span_last_id} precedes span_first_id {span_first_id}"
        )
    fields = build_delivery_failure_fields(
        destination=destination, attempt_count=attempt_count, last_error_class=last_error_class
    )
    fields["destination_state"] = destination_state
    fields["span_first_id"] = span_first_id
    fields["span_last_id"] = span_last_id
    return fields


class SiemHandshakeFailure(RuntimeError):
    """The TLS layer refused us: our client certificate was rejected, the chain is unknown, or the
    negotiation itself failed. Announced as `HANDSHAKE_FAILURE_EVENT_TYPE` (`R-3040` Q2)."""


class SiemConnectionFailure(RuntimeError):
    """The endpoint was not reachable or the dial timed out. Announced as
    `CONNECTION_FAILURE_EVENT_TYPE` (`R-3040` Q2) — a different sentence to a customer than a
    handshake failure, which is the whole reason the two are separate."""


class SiemWebhookTransport:
    """The second transport on the one sender: HTTPS POST of the canonical objects, mutually authenticated.

    `send_objects` frames what the serializer produced (`R-3040` Q4=A) and adds only what belongs to a
    transport: the method, the target, and the content type. Verification is mandatory and cannot be
    turned off from here (root §4); the request timeout is a value the caller READ AT THIS DECISION
    POINT and passed in, never one captured at import (`R-3040` cl.4).

    Three outcomes, and they are not collapsed into one another: an accepted request returns the count,
    a refused one raises `SiemDeliveryRefused` (the shipped name for "the peer rejected what it
    received", `R-2958` cl.1), and a transport that could not be completed raises
    `SiemHandshakeFailure` or `SiemConnectionFailure`. At-least-once is the claim, as everywhere here:
    a returned count is what the transport saw, not proof the endpoint persisted it.
    """

    #: Content type lives at the transport (`R-3040` Q4=A). ndjson is the shape this product already
    #: posts to an audit sink (`packages/executor/src/executor/audit.py`, the forward batch headers).
    CONTENT_TYPE = "application/x-ndjson"

    def __init__(self, config: SiemStreamConfig):
        if not config.webhook_url:
            raise ValueError("SiemWebhookTransport needs siem.webhook_url — the webhook arm has no destination to dial")
        self._config = config
        self.url = config.webhook_url

    @property
    def dial_target(self) -> tuple[str, int]:
        """Where this arm dials: the URL's host, and its port, 443 when the URL names none.

        https is the only accepted scheme here (`R-3040` Q2), so 443 is the default the client would
        apply anyway. Named on the transport rather than re-derived at the arm, so a probe cannot report
        on an address the send does not use (`#824`, leg 1950).

        The default is taken on `None` only, never on falsiness: a URL that names port 0 means port 0,
        and silently dialing 443 instead would let the boot line describe a door the send never opens
        (`#824`, leg 1953 F-3). Reading an out-of-range or non-numeric port raises `ValueError` here,
        which the arm probe guards (`SiemDrain.dial_target`).
        """
        parts = urlsplit(self.url)
        return (parts.hostname or "", 443 if parts.port is None else parts.port)

    def send_rows(self, rows: list[SiemRow], *, timeout_seconds: float) -> int:
        """POST the batch. `timeout_seconds` is read by the CALLER at this decision point (`R-3040` cl.4).

        The rows arrive in both framings and this transport takes the object half — the framing that
        belongs to a transport, from the one serializer (`R-3040` Q4=A).
        """
        if not rows:
            return 0
        body = frame_webhook_batch([row.event_object for row in rows])
        try:
            ctx = self._config.build_webhook_tls_context()
        except SiemSenderUnmintable as exc:
            # `R-3171` cl.5's one clause, and it is a routing sentence rather than a new state: a sender this
            # core cannot mint is a registration problem named as one, so it enters the announced handshake
            # road the drain already counts, already announces and already lapses on the bound. No second
            # event class, no second config key, and no dial that presents nothing.
            raise SiemHandshakeFailure(f"SIEM webhook has no sender credential to present: {exc}") from exc
        try:
            with httpx2.Client(verify=ctx, timeout=timeout_seconds) as client:
                response = client.post(self.url, content=body, headers={"Content-Type": self.CONTENT_TYPE})
        except httpx2.TimeoutException as exc:
            raise SiemConnectionFailure(f"SIEM webhook dial timed out after {timeout_seconds}s: {exc}") from exc
        except httpx2.TransportError as exc:
            # MEASURED at leg 1700, not assumed: a REFUSED CLIENT CERTIFICATE does not arrive as
            # `httpx2.ConnectError`. It arrives as `httpx2.ReadError` whose cause chain bottoms out in
            # ``ssl.SSLError`` (`[SSL: TLSV1_ALERT_UNKNOWN_CA]`), while a reset on a session nobody
            # refused arrives as the same ReadError over a bare ConnectionResetError. So the two ruled
            # classes are told apart by walking the chain, not by matching the wrapper class.
            kind = classify_delivery_error(exc)
            if kind == ERROR_CLASS_HANDSHAKE:
                raise SiemHandshakeFailure(
                    f"SIEM webhook refused our client certificate or the TLS negotiation failed: {exc}"
                ) from exc
            raise SiemConnectionFailure(f"SIEM webhook endpoint unreachable: {exc}") from exc
        if response.status_code >= 400:
            raise SiemDeliveryRefused(
                f"SIEM webhook refused the batch of {len(rows)} object(s) with HTTP "
                f"{response.status_code}; no delivery is claimed for them"
            )
        return len(rows)


class SiemSyslogTransport:
    """The first transport, wrapped so one drain can speak to both arms alike.

    It adds nothing to `SiemSender` — the envelope, the port, the confirm bound and the refusal shape
    are the shipped ones (`R-2941`, `R-2955`, `R-2958`) — it only classifies what that sender raises
    into the two announced failure names, so a collector that is down and a collector that rejects our
    cert are told apart in the same vocabulary the webhook arm uses (`R-3040` Q2).
    """

    def __init__(self, sender: SiemSender):
        self._sender = sender

    @property
    def sender(self) -> SiemSender:
        """The shipped sender, still reachable: this wrapper adds classification and nothing else."""
        return self._sender

    @property
    def accept_refused_sessions(self) -> int:
        """The sender's own tally, read through the wrapper so one drain can watch one object.

        Delegation only: this class mints no counter of its own, which is what keeps the number
        identical to the arm that decides it (`iid 875`).
        """
        return self._sender.accept_refused_sessions

    @property
    def dial_target(self) -> tuple[str, int]:
        """The sender's own address, so the wrapper cannot name a different one from the one it dials."""
        return self._sender.dial_target

    def send_rows(self, rows: list[SiemRow], *, timeout_seconds: float) -> int:
        """`timeout_seconds` is INHERITED BY THE WEBHOOK ARM, not applied here: the syslog arm's bounds
        are the shipped ones and `R-2958` cl.1 rules its confirm bound a constant, not a knob."""
        try:
            return self._sender.send_lines([row.syslog_line for row in rows])
        except (SiemHandshakeFailure, SiemConnectionFailure, SiemDeliveryRefused):
            raise  # already in the announced vocabulary
        except SiemSenderUnmintable as exc:
            # The same one clause as the webhook arm (`R-3171` cl.5): unmintable is the sending side naming a
            # registration problem, and the shipped `lapsed` road is where it belongs. Deliberately ABOVE the
            # OSError branch in intent, though the classes do not overlap — `SiemSenderUnmintable` is a
            # `RuntimeError`, so without this arm it would escape the cycle uncounted and unannounced, which
            # is silence on the one road C6 refuses.
            raise SiemHandshakeFailure(f"SIEM collector has no sender credential to present: {exc}") from exc
        except ssl.SSLEOFError as exc:
            # `iid 858`, and it must sit ABOVE the SSLError arm because this class is a subclass: the peer
            # closed the socket with no TLS alert at all, so it refused nothing — there was no verdict to
            # read. Announcing that as a handshake failure sends an operator to the registration page for
            # a collector that is simply not answering, which is the sentence `R-3040` Q2 keeps apart.
            raise SiemConnectionFailure(
                f"SIEM collector closed the connection before the TLS handshake: {exc}"
            ) from exc
        except ssl.SSLError as exc:
            # The shipped fault table's own three states — expired leaf, wrong CA, hostname mismatch —
            # arrive here as the `ssl.SSLError` they are (`R-2958` cl.1 says so explicitly), and that is
            # the handshake half of the ruled pair.
            raise SiemHandshakeFailure(f"SIEM collector refused the TLS handshake: {exc}") from exc
        except (ConnectionError, TimeoutError, OSError) as exc:
            # MEASURED at leg 1700, and it is why this wrapper does NOT re-run `_is_refusal_shape`:
            # `SiemSender.send_lines` has already made that discrimination, and it raises
            # `SiemDeliveryRefused` itself for the post-write refusal. What reaches THIS branch is a
            # dial that never completed — `[Errno 111] Connection refused` is a `ConnectionError`, and
            # treating it as a refusal would announce "the collector rejected our bytes" when nobody was
            # home, which is the substance of the defect Q2 exists to keep apart.
            raise SiemConnectionFailure(f"SIEM collector unreachable: {exc}") from exc


@dataclass
class SiemDestinationState:
    """Delivery state for ONE destination (`R-3040` cl.7, binding).

    Never a forwarder-wide flag: a shared flag lets one sink's failure silence the other's, and that
    is the defect this shape exists to prevent. Each arm carries its own attempt count, its own
    lapse, its own last error class and its own skipped span.
    """

    name: str
    attempts: int = 0
    lapsed: bool = False
    last_error_class: str | None = None
    span_first_id: int | None = None
    span_last_id: int | None = None
    #: Sessions this destination wrote and then saw hang up without a TLS alert (`iid 875`). Kept
    #: beside `lapsed` rather than instead of it: a refused-at-accept hop is NOT a lapse — the batch
    #: completed and the count was claimed — so the two answers must be able to disagree.
    accept_refused_sessions: int = 0


@dataclass(frozen=True)
class SiemDeliveryOutcome:
    """What one destination saw in one drain cycle, and what the cycle has to say about it.

    `next_wait_seconds` is the wait this destination should see before its next attempt, computed here,
    at the cycle that just ran, from the settings that cycle read. The drain performs no sleeping: handing
    the number out is the whole of its side of the cadence, and sleeping it is the caller's act.
    """

    destination: str
    delivered: int
    attempts: int
    lapsed: bool
    last_error_class: str | None
    next_wait_seconds: float
    announcements: tuple[dict[str, Any], ...] = ()
    #: Sessions in THIS cycle that took the close-shape arm (`iid 875`). Non-zero means the batch was
    #: written and the peer then hung up without giving a verdict: at-least-once, never a delivery proof.
    accept_refused: int = 0


@dataclass(frozen=True)
class SiemDrainResult:
    """One cycle of the single drain: per-destination outcomes, what cleared, what to announce.

    `cleared_ids` is the same decision as `cleared_rows`, in the ids rather than the count: the leading
    buffered rows that every armed destination confirmed (`confirm_clear` clears a prefix and stops at
    the first row it must keep, so the prefix of the taken batch IS the delivered set). A caller that
    has to tell "the collector holds this run" from "the collector never got it" needs the ids
    (`#824`, leg 1939).
    """

    cleared_rows: int
    outcomes: tuple[SiemDeliveryOutcome, ...]
    cleared_ids: tuple[int, ...] = ()

    @property
    def announcements(self) -> list[dict[str, Any]]:
        return [row for outcome in self.outcomes for row in outcome.announcements]


class SiemDrain:
    """The single drain `R-2972` defined, widened to two transports and kept per destination.

    One take, one confirm, one clear (`R-3040` Q1=A): the buffered rows are read once and cleared once
    per cycle, so a row cannot be cleared by one arm while still pending for the other. The cleared
    decision is therefore made over the ARMED destinations together — a row leaves the buffer only when
    every armed arm confirmed it, which is what makes at-least-once mean the same thing on both arms
    (duplicates are documented; divergence is not).

    A destination that exhausts its attempts LAPSES: it stops holding the shared buffer back and it is
    still dialed on every cycle, because that dial is how its recovery gets seen. The surviving arm keeps
    flowing, and the ids the lapsed arm missed are recorded as a span. The first cycle in which it accepts
    again RESUMES it and announces the span it skipped — so the lapse is a named hole, never a silence, on
    either side of it.

    The bound and the timings are read from `settings_provider` AT EVERY CYCLE, which is the property
    the acceptance test varies (`R-3040` cl.4). Redaction is not this class's subject: selection was
    evaluated once at the emitter and both arms see the same rows (`R-3040` Q5=A).
    """

    def __init__(
        self,
        *,
        emitter: SiemEmitter,
        transports: Mapping[str, Any],
        settings_provider: Any = SiemDeliverySettings.from_env,
    ):
        if not transports:
            raise ValueError("SiemDrain needs at least one destination — a drain with nowhere to send is a buffer")
        self._emitter = emitter
        self._transports = dict(transports)
        self._settings_provider = settings_provider
        self._state: dict[str, SiemDestinationState] = {
            name: SiemDestinationState(name=name) for name in self._transports
        }

    @property
    def destinations(self) -> tuple[str, ...]:
        return tuple(self._transports)

    def dial_target(self, name: str) -> tuple[str, int]:
        """Where one named destination is dialled, read off the transport that dials it.

        The single-name form is what the arm probe uses: a destination whose own address cannot be read
        then costs that destination only, and never its neighbour's answer (`#824`, leg 1953 F-2).
        """
        return self._transports[name].dial_target

    def state(self, name: str) -> SiemDestinationState:
        return self._state[name]

    def next_wait_seconds(self, name: str, settings: SiemDeliverySettings | None = None) -> float:
        """How long this destination should wait before its next attempt.

        Computed from the settings passed IN — which the caller read at this decision point — never
        from a snapshot taken at construction. That is what makes the cap and the base observable
        instead of decorative. `cycle()` is that caller for every destination on every pass and carries
        the number out on `SiemDeliveryOutcome.next_wait_seconds`; a caller that sleeps what the cycle
        handed it is obeying the configuration without reading it a second time.
        """
        s = settings or self._settings_provider()
        state = self._state[name]
        if state.lapsed:
            return s.backoff_cap_seconds
        if state.attempts == 0:
            return 0.0
        return min(s.backoff_base_seconds * (2 ** (state.attempts - 1)), s.backoff_cap_seconds)

    def cycle(self) -> SiemDrainResult:
        """One take, one confirm, one clear, over every destination (`R-2972`, `R-3040` Q1=A).

        The settings are read HERE, at this decision point, so a bound an operator changes is a bound
        the running drain obeys on its next cycle (`R-3040` cl.4). Each destination's next wait is
        computed here from that same read and handed out on its outcome — the base and the cap are read
        at this loop; sleeping them belongs to the caller.
        """
        settings = self._settings_provider()
        rows = self._emitter.take_pending()
        if not rows:
            return SiemDrainResult(cleared_rows=0, outcomes=())

        outcomes: list[SiemDeliveryOutcome] = []
        confirmed: set[str] = set()
        #: The span an announcement names is the hole the batch covers, and a batch is not always in id
        #: order: releasing a parked copy appends its older row BELOW the newer ones already staged
        #: (`#824`, leg 1959). min/max, read once — the skipped-span accumulator at the foot of this
        #: method has always read it this way; the positional reads did not, and a positional read of an
        #: out-of-order batch hands `build_delivery_state_fields` a `last` that precedes its `first`.
        batch_first, batch_last = min(row.event_id for row in rows), max(row.event_id for row in rows)

        for name, transport in self._transports.items():
            state = self._state[name]
            announced: list[dict[str, Any]] = []
            # Read the arm's own tally before the send so what this cycle adds is what this cycle did
            # (`iid 875`); a transport without the attribute (the webhook arm) reads 0 and stays 0.
            refused_before = getattr(transport, "accept_refused_sessions", 0)

            try:
                delivered = transport.send_rows(rows, timeout_seconds=settings.request_timeout_seconds)
            except SiemHandshakeFailure as exc:
                delivered, kind = None, ERROR_CLASS_HANDSHAKE
                logger.warning("SIEM drain: destination %r handshake failure: %s", name, exc)
            except SiemConnectionFailure as exc:
                delivered, kind = None, ERROR_CLASS_CONNECTION
                logger.warning("SIEM drain: destination %r connection failure: %s", name, exc)
            except SiemDeliveryRefused as exc:
                # A refused batch is counted and logged, and it is NOT announced under a third name:
                # `R-3040` cl.9 ruled exactly two announced failure event types. It reaches the
                # customer inside the give-up row's `last_error_class` instead.
                delivered, kind = None, ERROR_CLASS_REFUSAL
                logger.warning("SIEM drain: destination %r refused a batch: %s", name, exc)

            if delivered is not None:
                if state.lapsed:
                    # The hole closes. The span named is the ids it missed while it was lapsed; if
                    # nothing cleared without it, the closure names the batch that proved it alive, so
                    # the resume is announced either way and is never a silent flag flip.
                    first = state.span_first_id if state.span_first_id is not None else batch_first
                    last = state.span_last_id if state.span_last_id is not None else batch_last
                    announced.append(
                        _announcement(
                            DELIVERY_GAVE_UP_EVENT_TYPE,
                            build_delivery_state_fields(
                                destination=name,
                                destination_state="resumed",
                                attempt_count=state.attempts,
                                last_error_class=state.last_error_class or ERROR_CLASS_CONNECTION,
                                span_first_id=first,
                                span_last_id=last,
                            ),
                        )
                    )
                    state.span_first_id = state.span_last_id = None
                state.lapsed = False
                state.attempts = 0
                state.last_error_class = None
                confirmed.add(name)
                # The refused-at-accept count is carried HERE, at the arm that already distinguished the
                # shape, so nothing downstream has to re-read a log line or re-decide anything (#603).
                refused_this_cycle = max(getattr(transport, "accept_refused_sessions", 0) - refused_before, 0)
                state.accept_refused_sessions += refused_this_cycle
                outcomes.append(
                    SiemDeliveryOutcome(
                        destination=name,
                        delivered=delivered,
                        attempts=state.attempts,
                        lapsed=state.lapsed,
                        last_error_class=state.last_error_class,
                        next_wait_seconds=self.next_wait_seconds(name, settings),
                        announcements=tuple(announced),
                        accept_refused=refused_this_cycle,
                    )
                )
                continue

            state.last_error_class = kind
            if not state.lapsed:
                # Armed and failing: count it, say what kind of failure it was, and give up at the bound.
                state.attempts += 1
                if kind != ERROR_CLASS_REFUSAL:
                    announced.append(
                        _announcement(
                            (
                                HANDSHAKE_FAILURE_EVENT_TYPE
                                if kind == ERROR_CLASS_HANDSHAKE
                                else CONNECTION_FAILURE_EVENT_TYPE
                            ),
                            build_delivery_failure_fields(
                                destination=name, attempt_count=state.attempts, last_error_class=kind
                            ),
                        )
                    )
                if state.attempts >= settings.delivery_attempt_bound:
                    state.lapsed = True
                    announced.append(
                        _announcement(
                            DELIVERY_GAVE_UP_EVENT_TYPE,
                            build_delivery_state_fields(
                                destination=name,
                                destination_state="lapsed",
                                attempt_count=state.attempts,
                                last_error_class=kind,
                                span_first_id=batch_first,
                                span_last_id=batch_last,
                            ),
                        )
                    )
                    logger.warning(
                        "SIEM drain: destination %r gave up after %d attempt(s) and is lapsed — it no "
                        "longer holds the buffer, and the span it misses is announced when it resumes. "
                        "(docs/siem-audit-stream-schema.md §7)",
                        name,
                        state.attempts,
                    )
            outcomes.append(
                SiemDeliveryOutcome(
                    destination=name,
                    delivered=0,
                    attempts=state.attempts,
                    lapsed=state.lapsed,
                    last_error_class=state.last_error_class,
                    next_wait_seconds=self.next_wait_seconds(name, settings),
                    announcements=tuple(announced),
                )
            )

        # ONE cleared decision per row: the batch leaves the buffer only when every destination that
        # is still armed has confirmed it. A lapsed destination is not armed — it no longer holds the
        # other arm back, and the rows that clear without it are recorded as its skipped span, which is
        # what the resume announcement names (`R-3040` Q1=A, cl.7).
        armed = [name for name, state in self._state.items() if not state.lapsed]
        cleared = 0
        # `armed` must be non-empty: with every destination lapsed nothing is confirmed, so nothing may
        # clear. An empty `all()` would read as success and forget rows nobody delivered.
        cleared_ids: tuple[int, ...] = ()
        if armed and all(name in confirmed for name in armed):
            cleared = self._emitter.confirm_clear(rows)
            cleared_ids = tuple(row.event_id for row in rows[:cleared])
            for name, state in self._state.items():
                if name in confirmed:
                    continue
                first, last = batch_first, batch_last
                state.span_first_id = first if state.span_first_id is None else min(state.span_first_id, first)
                state.span_last_id = last if state.span_last_id is None else max(state.span_last_id or last, last)
        return SiemDrainResult(cleared_rows=cleared, outcomes=tuple(outcomes), cleared_ids=cleared_ids)


def _announcement(event_type: str, fields: dict[str, Any]) -> dict[str, Any]:
    """A ledger-shaped statement row: this module mints no ids (`R-2942`), the caller writes the row.

    Same discipline as `SiemEmitter.gap_event_row` and `suppression_summary_row` — the row goes back
    through the ledger, the ledger mints the correlation id at insert, and the stream carries it out on
    whichever arm is alive. That is how a lapse on one sink becomes news on the other.
    """
    return {
        "event_type": event_type,
        "user_id": None,
        "fields": fields,
        "timestamp": datetime.now(UTC),
    }
