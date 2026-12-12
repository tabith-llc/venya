# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""The read-local admin-certificate surface: the lifetime parse, the ONE expiry
refusal wording, and the `admin cert status` readout (#922 finding 9).

This is a LEAF module: it imports nothing from `venya_cli` — not `commands`, not
`api_client`. The two read-local verbs dispatch from `cli.py` through this module
so `venya admin cert status` completes with `venya_cli.commands` never loaded:
the crypto stack a network verb is built to avoid must not be paid by a verb that
reads one certificate file on a host that cannot reach the core at all (the RF-8a
premise). `commands.py` re-exports the parse names and keeps its own delegating
defs, so every existing caller, patch target and cite pin keeps working.
"""

from __future__ import annotations

import os
import sys
from datetime import UTC
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    # mypy resolves the module-scope annotations below; at runtime this branch
    # never executes, and the cryptography import stays INSIDE the functions
    # that need it — the read-local cold path loads no crypto stack, which is
    # the leaf's stated design (#922 finding 9). A module-scope import would
    # satisfy the checker and pay the design's whole point at every invocation.
    from cryptography import x509


def _padded_serial_hex(value: int) -> str:
    """Hex of a serial at the value's own even width, never below the 16-digit floor.

    This is the ONE place `venya_cli` states the width rule (#862); core's
    `canonical_serial` carries the same two lines and
    `packages/cli/tests/test_executor_list_serial_width_682.py` compares them on
    every spelling, because capability isolation bars this package from importing
    core, so a mirror is the only form available and a test is the only guard.
    """
    width = max(len(format(value, "x")), 16)
    return format(value, f"0{width + (width % 2)}x")


def _canonical_serial_text(value: Any) -> str:
    """Render a serial in the ONE canonical form the revoke verbs match on (refs #682, #481, #862).

    Deliberately RE-TYPED, not imported: ``test_capability_isolation.test_no_core_imports_in_source``
    bars ``venya_cli`` sources from ``core.*``, and ``core.utils.cert_serial``'s own docstring records
    that standing exception for the CLI's serial writer. The body mirrors ``parse_serial`` +
    ``canonical_serial`` on every input the guard crosses, and a cell in
    ``packages/cli/tests/test_executor_list_serial_width_682.py`` asserts that parity against the
    SHIPPED function, so this copy cannot drift silently: lowercase hex at the width the VALUE
    occupies, rounded up to even and never below a MINIMUM of 16 digits — a floor, never a mask —
    which is the width ``openssl x509 -serial`` prints for a serial this product can carry (#862),
    while a value that is not a hex serial comes back as its own casefolded text, which is what no
    real serial ever renders as. Absent/empty keeps the empty cell it printed before; that is the
    ONE deliberate difference from ``canonical_serial(None)`` (which casefolds to ``"none"``), because
    a display column must not invent a word where the store held nothing.
    """
    if value is None:
        return ""
    if isinstance(value, int):
        return _padded_serial_hex(value) if value >= 0 else str(value).strip().casefold()
    text = str(value).strip()
    if not text:
        return ""
    body = text[2:] if text[:2].lower() == "0x" else text
    if text.startswith("-"):
        return text.casefold()
    try:
        parsed = int(body, 16)
    except ValueError:
        return text.casefold()
    return _padded_serial_hex(parsed)


# --- Admin certificate: read-local parse + the ONE expiry refusal wording (RF-8a) ---
#
# Rule (RF-8a): one helpful expiry refusal, and one read-local lifetime check. Both
# halves read ONE file — the admin CERTIFICATE — and never the private key, never the
# network. The wording lives here, beside `_https_refusal`, because one wording is
# reused rather than copied: `venya admin cert status` and the pre-dial guard in
# `APIClient._http` print the SAME sentence rather than hand-copying two variants
# that would rot apart, and a copied pair is how the two halves would drift. The
# refusal is advice; the decision stays on the core side of the dial.


def _admin_cert_info(cert: x509.Certificate) -> dict[str, Any]:
    """The lifetime/identity readout of a parsed admin certificate.

    Split out of `_parse_admin_cert` for RF-8b: a freshly minted certificate exists
    as PEM bytes in the handler's memory before it exists as a file, and the renewal
    printout has to read the SAME fields the core just signed. One parse path, two
    carriers — never a second implementation that can rot apart from the first.
    """
    from datetime import datetime

    from cryptography import x509

    now = datetime.now(UTC)
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    # Floor division keeps "42 minutes remaining" honest while those minutes are
    # actually still left; a cert with 90 seconds reports 1, not 2.
    minutes_remaining = int((not_after - now).total_seconds() // 60)
    delta = now - not_after
    expired = now > not_after
    future = now < not_before

    cn = "unknown"
    for attr in cert.subject:
        if attr.oid == x509.oid.NameOID.COMMON_NAME:
            cn = attr.value
            break

    # Canonical serial form — the value an operator pastes into
    # `venya admin revoke-admin-cert --serial`. core.utils.cert_serial.canonical_serial defines it;
    # the CLI is barred from importing core (tests/test_capability_isolation.py), so this package
    # keeps its own writer `_canonical_serial_text`, and the width rule lives in one place here
    # rather than in a repeated literal. Byte-identical to the admin mint print further down, which
    # calls the same function.
    serial_hex = _canonical_serial_text(cert.serial_number)

    return {
        "identity": cn,
        "serial": serial_hex,
        "subject": cert.subject.rfc4514_string(),
        "not_before": not_before,
        "not_after": not_after,
        "minutes_remaining": minutes_remaining,
        # Whole minutes PAST not_valid_after, ceiling so a cert that died 10 seconds
        # ago does not read as "0 minutes ago". Zero when not expired.
        "minutes_expired": int((delta.total_seconds() + 59) // 60) if expired else 0,
        # Whole minutes UNTIL not_valid_before, floored. Zero when already valid.
        "minutes_until_valid": int((not_before - now).total_seconds() // 60) if future else 0,
        "expired": expired,
        "not_yet_valid": future,
    }


def _parse_admin_cert(cert_path: str) -> dict[str, Any] | None:
    """Parse the admin certificate at `cert_path` and return its lifetime metadata.

    Mirrors the shape of `_parse_executor_cert` (read-local, parse, report) with
    MINUTES replacing DAYS: the short-lived admin cert can live about an hour, so a
    `days_remaining` figure rounds to 0 and tells the operator nothing (dossier §4.5,
    ruled). Returns None when the file is missing, unreadable or not a PEM
    certificate — the caller decides how loudly to be, and an unreadable file is NOT
    an expired file, so this helper never guesses at a validity window.

    Reads ONLY the certificate. The private key is never opened: `status` must work
    with the cert file alone, and a lifetime readout has no business touching key
    material (ruled zero-mutation half of RF-8a).
    """

    path = Path(cert_path)
    if not path.is_file():
        return None

    # The crypto import sits BELOW the existence check: the "no certificate here"
    # answer is the cold path the read-local verb exists for (#9), and it owes the
    # operator nothing but the sentence — no stack loaded to say it.
    from cryptography.x509 import load_pem_x509_certificate

    try:
        cert = load_pem_x509_certificate(path.read_bytes())
    except Exception:
        return None

    return _admin_cert_info(cert)


def admin_cert_expiry_refusal(cert_path: str, *, site: str) -> str | None:
    """The ONE expiry-refusal sentence for the admin cert on disk, or None if usable.

    Built like `_https_refusal`: one wording, every caller reuses it. Returns the
    text when the certificate is past `not_valid_after` (EXPIRED) or before
    `not_valid_before` (NOT YET VALID) as measured on THIS workstation's clock, and
    None for everything else — including a file that cannot be parsed, because an
    unreadable certificate is not an expired one and the existing TLS load path is
    the honest place for THAT error to surface (never silenced, never invented here).

    Carries the six ruled properties of dossier §4.4:
    1. names `venya admin cert renew` — the exact command, not "refresh credentials";
    2. names the file, the instant in ISO-8601 with its offset, and how long ago;
    3. expired and not-yet-valid are DIFFERENT sentences with different repairs;
    4. says nothing about what the core thinks (the server's own window is wider by
       its clock-skew tolerance on purpose — §5.7; the CLI is advising, not deciding);
    5. this function only returns text — the caller routes it to stderr and exits
       non-zero, so a script's captured stdout never changes shape;
    6. it is a refusal, not a prompt: no question, no ceremony offer, no retry.
    """
    info = _parse_admin_cert(cert_path)
    if info is None:
        return None

    not_before = info["not_before"]
    not_after = info["not_after"]

    if info["expired"]:
        return (
            f"Error: the admin certificate at {cert_path} EXPIRED at {not_after.isoformat()} "
            f"({info['minutes_expired']} minutes ago by this workstation's clock) — refusing "
            f"{site} without contacting the core. Repair: run `venya admin cert renew`, then "
            "re-run this command. On Windows that ceremony opens only from an interactive "
            "desktop session, not from a remote or scheduled shell. Order matters: renew the "
            "pair BEFORE any passphrase guidance applies — while this certificate is expired "
            "the refusal happens before the key is presented, so the passphrase door is never "
            "reached and no passphrase variable can help yet. The ceremony is interactive on "
            "every platform: a security key and, when the key needs its PIN, a terminal to "
            "type the prompt into — on Linux and macOS that terminal must be attached, "
            "because a headless or piped shell stops at 'No TTY available — cannot "
            "prompt for PIN.'"
        )

    if info["not_yet_valid"]:
        return (
            f"Error: the admin certificate at {cert_path} is NOT YET VALID — it becomes valid "
            f"at {not_before.isoformat()}, {info['minutes_until_valid']} minutes from now on "
            "this workstation's clock — refusing "
            f"{site} without contacting the core. A freshly minted certificate that is 'not yet "
            "valid' locally almost always means CLOCK SKEW: fix the clock (NTP sync) FIRST; the "
            "core judges the window by its own clock. Only once the clock is right, if this is "
            "the wrong certificate, run `venya admin cert renew`."
        )

    return None


def cmd_admin_cert_status(args: Any) -> int:
    """`venya admin cert status` — the readable lifetime of the local admin certificate.

    Dossier §4.5 (ruled addition to ruling 4b): a headless job must be able to
    pre-flight its own credential without hiding a ceremony inside the check. So this
    command reads ONE file — the admin CERTIFICATE named by ``--cert-path`` or
    ``VENYA_ADMIN_CERT`` — prints its remaining lifetime in MINUTES (the ruled unit: at
    short-cert lifetimes a `days` figure rounds to 0 and lies), and stops.

    Zero mutation, stated as three things the code never does: no HTTP request of any
    kind (the caller dispatches this BEFORE an APIClient exists — see the gate in
    ``run_command``), no FIDO2 ceremony, and no read of the private key. That last one
    is why the command works with ``VENYA_ADMIN_KEY`` unset, which is also the shape a
    locked-out operator is in: the key may be present, absent or on another machine,
    and the lifetime readout must not care.

    Three answers, per the ruled three-answers law:
      * no readable certificate -> say so, name the mint/renew path, exit non-zero;
      * readable but dying inside ``--within MINUTES`` -> "renew before starting", exit 0
        (an advisory is information, not a failure);
      * readable and comfortably valid -> print the lifetime, exit 0.
    A certificate already OUTSIDE its validity window is the first case wearing the
    second one's clothes: it prints the ONE refusal wording and exits non-zero.

    Honesty clause: every number here is computed against THIS workstation's clock, and
    the core is the authority on the real window (§5). The output says so in one line
    rather than lecturing, and a future-dated certificate is labelled as likely clock
    skew instead of printing a silently negative lifetime.

    Windows carrier line: on Windows the renew ceremony this command points at opens
    only from an interactive desktop session, not from a remote or scheduled shell.
    """
    cert_path = getattr(args, "cert_path", None) or os.environ.get("VENYA_ADMIN_CERT")
    within = getattr(args, "within", None)

    if within is not None and within < 0:
        print(
            f"Error: --within must be a non-negative number of minutes (got {within}).",
            file=sys.stderr,
        )
        return 1

    if not cert_path:
        print(
            "Error: no admin certificate to read — pass --cert-path or set VENYA_ADMIN_CERT. "
            "Repair: mint/renew one with `venya admin cert renew` (or the workstation mint path "
            "in the installer banner), then re-run this command.",
            file=sys.stderr,
        )
        return 1

    info = _parse_admin_cert(cert_path)
    if info is None:
        print(
            f"Error: no admin certificate readable at {cert_path} — the file is missing, empty "
            "or not a PEM certificate. Repair: run `venya admin cert renew`, or point "
            "VENYA_ADMIN_CERT at the certificate this workstation actually holds.",
            file=sys.stderr,
        )
        return 1

    refusal = admin_cert_expiry_refusal(cert_path, site="the certificate readout")
    if refusal is not None:
        # Expired / not-yet-valid: the ONE wording, on stderr, stdout left clean, and
        # still no network. Same sentence the pre-dial guard prints.
        print(refusal, file=sys.stderr)
        return 1

    print("Admin certificate")
    print(f"  File:             {cert_path}")
    print(f"  Identity:         {info['identity']}")
    print(f"  Serial:           {info['serial']}")
    print(f"  Subject:          {info['subject']}")
    print(f"  Valid from:       {info['not_before'].isoformat()}")
    print(f"  Expires:          {info['not_after'].isoformat()}")
    print(f"  Minutes remaining: {info['minutes_remaining']}")
    print("  Clock:            local — computed on this workstation's clock, not the core's")

    if within is not None and info["minutes_remaining"] < within:
        print(
            f"  ADVISORY: fewer than {within} minutes left — run `venya admin cert renew` "
            "before starting the job. (Advisory only: exit code is unchanged.)",
            file=sys.stderr,
        )
    print("  STATUS: OK")
    return 0
