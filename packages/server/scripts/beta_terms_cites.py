# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Curated cite manifest for docs/beta-known-limitations.md.

**Why a manifest and not prose inference.** The generator was first written to read the symbol off the
sentence beside each coordinate, because that is how a human audits it. Measured on this page it
resolved **10 of 105** cites: names like ``_build_relay_ssl_context`` occur as both the ``def`` and a
call site, so "nearest literal that exists in the file" either picks the wrong line or, when the tool
is made honest and refuses ambiguity, refuses almost everything. A guessed resolution is worse than a
missing one — it publishes a NEW wrong coordinate under a passing check, which is precisely the defect
this leg exists to end.

So each cite carries three human-decided facts here, and only these:

``symbol``
    The literal the page's claim is about. Verified present in ``path`` or the cite is refused.
``occurrence``
    Which matching line, counting matches from 1, when the symbol legitimately occurs more than
    once. This is the part no prose reader can recover and no machine should guess.
``kind``
    ``pin`` (re-pin the number at the cut), ``dated`` (a historical record — the number is part of
    what was measured then, and re-pinning it would destroy the observation), or ``exempt`` (no
    symbol is claimed, e.g. a page-docstring quote or a line RANGE whose endpoints are the claim).

The maintenance/anchor block at the foot of the page is ``dated`` as a rule: it records "moved :622
to :628 at b92bb00", and rewriting those digits to today's lines turns a dated observation into a
false claim about a commit that never had them. That is the provenance law, not a convenience.
"""

from __future__ import annotations

E = "packages/server/src/server/routes/executors.py"
R = "packages/executor/src/executor/relay_listener.py"
D = "packages/executor/src/executor/daemon.py"
C = "packages/server/src/server/ca.py"
A = "packages/server/src/server/middleware/auth.py"
M = "packages/core/src/core/iam/models.py"
L = "packages/cli/src/venya_cli/cli.py"
CM = "packages/cli/src/venya_cli/commands.py"
AR = "packages/cli/src/venya_cli/at_rest_key.py"
KP = "packages/executor/src/executor/key_passphrase.py"
CFG = "packages/executor/src/executor/config.py"
AC = "packages/server/src/server/routes/admin_certs.py"
AD = "packages/server/src/server/routes/admin.py"
HL = "packages/server/src/server/routes/health.py"
T586 = "packages/server/tests/test_relay_dial_crl_586.py"
TCF = "packages/server/tests/test_clock_skew_fraction_rf7.py"
HC = "install-venya-core.sh"
HE = "install-venya-executor.sh"

#: key = the token exactly as the page prints it. value = (path, symbol, occurrence, kind).
#: ``symbol`` must be a verbatim literal of ``path``. ``occurrence`` is 1-based among lines
#: containing that literal. Kinds: pin | dated | exempt.
MANIFEST: dict[str, tuple[str, str, int, str]] = {
    # ---- #586 entry: the dial door
    'packages/server/src/server/routes/executors.py:788': (E, "def _build_relay_ssl_context", 1, "pin"),
    'packages/server/src/server/routes/executors.py:842-843': (E, "VERIFY_CRL_CHECK_LEAF", 1, "pin"),
    'packages/server/src/server/routes/executors.py:868': (E, "def _ensure_dial_crl_store", 1, "pin"),
    # #725 pruned the two keys that stood here (f"{E}:1979" and f"{E}:1994"): the page no longer
    # prints those coordinates — :1979's named symbol was renamed and moved off the line, the
    # record of that move lives in the maintenance block as dated text. f"{E}:789" (the old face
    # of the revoked-certificate wording, superseded by the :901 pin) and f"{E}:775" (superseded
    # by :887) went with them, as f"{E}:1987" did (superseded by :2183).
    # The `f"{E}:699"` entry that stood here was an ORPHAN: it pinned
    # "_STALE_LIST_DETAIL = REVOCATION_UNAVAILABLE_DETAIL" at a coordinate the page never printed
    # (the only `:699` on the page is a bare dated-record digit below the boundary), while the
    # symbol's LIVE pin is the `:776` entry below — same symbol, same occurrence. A one-sided
    # re-key of the `:692` entry landed ON the orphan's coordinate and the re-key audit (correctly)
    # refused the clobber (leg 2550, #688): the orphan is removed, no live pin is lost, and the
    # duplicate-key audit read 92/92 with no conflicting pair at that face.
    # ---- the `.../executors.py:N` short forms the #586 entry prints
    'packages/server/src/server/routes/executors.py:2474': (
        E,
        "crl_capath = await _dial_crl_store_offloaded(request, db)",
        1,
        "pin",
    ),
    'packages/server/src/server/routes/executors.py:2495': (E, "ssl_ctx = _build_relay_ssl_context", 1, "pin"),
    'packages/server/src/server/routes/executors.py:990': (E, "Executor certificate revoked", 1, "pin"),
    'packages/server/src/server/routes/executors.py:865': (
        E,
        "_STALE_LIST_DETAIL = REVOCATION_UNAVAILABLE_DETAIL",
        1,
        "pin",
    ),
    'packages/server/src/server/routes/executors.py:2488': (E, "Server TLS misconfiguration", 1, "pin"),
    'packages/server/src/server/routes/executors.py:2498': (E, "Server TLS misconfiguration", 2, "pin"),
    'packages/server/src/server/routes/executors.py:823': (E, "VERIFY_X509_STRICT", 1, "pin"),
    'packages/server/src/server/routes/executors.py:872-877': (
        E,
        "refuse everything until a properly refreshed list arrives",
        1,
        "pin",
    ),
    'packages/server/src/server/routes/executors.py:2463-2465': (E, "Scope note (ruled boundary)", 1, "pin"),
    'packages/server/src/server/routes/executors.py:1843': (
        E,
        "is_online = 0.0 <= delta.total_seconds() < 60",
        1,
        "pin",
    ),
    # ---- #586 entry: the listener door
    'packages/executor/src/executor/relay_listener.py:735': (R, "def _build_ssl_context", 1, "pin"),
    'packages/executor/src/executor/relay_listener.py:750-761': (
        R,
        "context.verify_mode = ssl.CERT_REQUIRED",
        1,
        "pin",
    ),
    "packages/executor/src/executor/relay_listener.py:414": (R, "def revocation_accept_reason", 1, "pin"),
    'packages/executor/src/executor/relay_listener.py:588': (
        R,
        "reason = revocation_accept_reason(self.revocation_state)",
        1,
        "pin",
    ),
    "packages/executor/src/executor/relay_listener.py:423": (R, "the EXECUTOR-serial list never describes", 1, "pin"),
    f"{R}:116": (R, "peer_cn not in self.server.allowed_client_ids", 1, "pin"),
    f"{R}:46": (R, "RELAY_PORT = 8443", 1, "pin"),
    'packages/executor/src/executor/relay_listener.py:692': (R, 'host: str = "0.0.0.0"', 1, "pin"),
    "packages/executor/src/executor/relay_listener.py:373-395": (R, "ConnectionRefusedError(reason)", 1, "pin"),
    'packages/executor/src/executor/relay_listener.py:756-761': (R, "relay_client_ids is empty", 1, "pin"),
    'packages/executor/src/executor/relay_listener.py:812': (R, "def reload_ssl_context", 1, "pin"),
    # ---- #586 entry: the daemon state machine
    "packages/executor/src/executor/daemon.py:266": (D, "self.revoked = False", 1, "pin"),
    "packages/executor/src/executor/daemon.py:272": (D, "self.revocation_answered = False", 1, "pin"),
    'packages/executor/src/executor/daemon.py:2262': (D, "self.state.revoked = True", 1, "pin"),
    'packages/executor/src/executor/daemon.py:2274': (D, "self.state.revocation_answered = True", 1, "pin"),
    'packages/executor/src/executor/daemon.py:2298': (D, "if self.state._consecutive_revocation_failures >=", 1, "pin"),
    'packages/executor/src/executor/daemon.py:2243': (D, "self.relay.reload_ssl_context()", 1, "pin"),
    'packages/executor/src/executor/daemon.py:2313': (D, "self._shutdown_event.wait(30.0)", 1, "pin"),
    'packages/executor/src/executor/daemon.py:1987': (D, "relay_client_ids is empty", 1, "pin"),
    'packages/executor/src/executor/daemon.py:1444': (D, "CA certificate expired", 1, "pin"),
    # ---- installers and CA
    "install-venya-core.sh:1531": (HC, "-CA /var/lib/venya/ca/ca.crt -CAkey /var/lib/venya/ca/ca.key", 2, "pin"),
    # #835 (R-3159): the installer's own sign call and the marker line the CLI mint now
    # mirrors — both cited by the corrected beta-terms workaround, both live coordinates.
    "install-venya-core.sh:818": (HC, "cert, key_pem, cert_pem = cm.sign_admin_cert(sys.argv[1])", 1, "pin"),
    "packages/server/src/server/ca.py:1812": (C, "_plane_marker_extension(PLANE_MACHINE)", 1, "pin"),
    "install-venya-core.sh:1533": (HC, '-CAcreateserial -out "$RELAY_DIR/relay-client.crt" -days 365', 1, "pin"),
    "install-venya-core.sh:1524": (HC, '-subj "/O=Venya/CN=${CORE_HOSTNAME}-relay"', 1, "pin"),
    "install-venya-core.sh:1516": (HC, '-out "$RELAY_DIR/relay-client.key"', 1, "pin"),
    "install-venya-core.sh:1476": (HC, "-out /etc/venya/tls/server.key", 1, "pin"),
    # The four bare-coordinate installer keys (#725) are re-keyed to the full-path tokens the
    # live TLS-key entry now prints; the numbers are the resolver's answers at this face, and the
    # curated facts (symbol, occurrence) are the dead keys' own. The page's `:1005` had no key —
    # its coordinate is the relay-key write, already pinned as the :1516 entry the page prints
    # twice now.
    "install-venya-core.sh:1478": (HC, "chmod 600 /etc/venya/tls/server.key", 1, "pin"),
    "install-venya-core.sh:1518": (HC, 'chmod 600 "$RELAY_DIR/relay-client.key"', 1, "pin"),
    "install-venya-core.sh:1574": (HC, '-out "$INNER_DIR/inner.key"', 1, "pin"),
    "install-venya-core.sh:1576": (HC, 'chmod 600 "$INNER_DIR/inner.key"', 1, "pin"),
    # #725: the 900 merge added two lines above this pin; the resolver's answer at the #725 face
    # is 733, so the key and the page's token moved together.
    'install-venya-executor.sh:762': (HE, "printf 'relay_client_ids = ", 1, "pin"),
    "packages/server/src/server/ca.py:524": (C, 'self.ca_cert_path = self.ca_dir / "ca.crt"', 1, "pin"),
    "packages/server/src/server/ca.py:933": (
        C,
        "not_valid_after(now + timedelta(days=EXECUTOR_VALIDITY_DAYS))",
        1,
        "pin",
    ),
    "packages/server/src/server/ca.py:1171": (
        C,
        "def generate_crl(self, db_session, max_entries: int = MAX_CRL_ENTRIES, revocations=None)",
        1,
        "pin",
    ),
    "packages/server/src/server/ca.py:1231": (C, "db_session.query(ExecutorCertRevocation)", 1, "pin"),
    "packages/server/src/server/ca.py:1242": (C, "builder = builder.next_update(now + timedelta(hours=1))", 1, "pin"),
    "packages/server/src/server/ca.py:2058": (C, "builder = builder.next_update(now + timedelta(hours=1))", 2, "pin"),
    "packages/server/src/server/ca.py:56": (C, "EXECUTOR_VALIDITY_DAYS = 30", 1, "pin"),
    "packages/server/src/server/ca.py:61": (C, "EXECUTOR_LEAF_EKU", 1, "pin"),
    "packages/server/src/server/ca.py:1276": (C, "ADMIN_SHORT_CERT_LIFETIME_SECONDS = 3600", 1, "pin"),
    "packages/server/src/server/ca.py:55": (C, "CA_VALIDITY_DAYS = 3650", 1, "pin"),
    "packages/server/src/server/ca.py:617": (C, "not_valid_after(now + timedelta(days=CA_VALIDITY_DAYS))", 1, "pin"),
    "packages/server/src/server/ca.py:1269": (C, "ADMIN_CA_VALIDITY_DAYS = 3650", 1, "pin"),
    "packages/server/src/server/ca.py:1632": (
        C,
        "not_valid_after(now + timedelta(days=ADMIN_CA_VALIDITY_DAYS))",
        1,
        "pin",
    ),
    "packages/server/src/server/ca.py:1702": (C, "def sign_admin_cert", 1, "pin"),
    f"{C}:1822-1825": (C, "encryption_algorithm=serialization.NoEncryption()", 1, "pin"),
    # ---- models, middleware, cli
    'packages/core/src/core/iam/models.py:421': (M, "Revoked executor certificate serial numbers", 1, "pin"),
    # #725 pruned f"{M}:379" and f"{M}:613": the page prints the full-path forms of neither;
    # the b92bb00 "did not move" roster in the maintenance block carries the roster's own tokens.
    "packages/server/src/server/middleware/auth.py:1017": (A, "async def _validate_executor_mtls", 1, "pin"),
    "packages/server/src/server/middleware/auth.py:1132": (A, "rev = executor_revocation_state(", 1, "pin"),
    "packages/server/src/server/middleware/auth.py:612": (
        A,
        "ssl_crl, so this lookup is the enforcement point",
        1,
        "pin",
    ),
    f"{A}:203-206": (A, "dropped expired certs at the outer TLS layer", 1, "exempt"),
    'packages/cli/src/venya_cli/cli.py:586': (L, '"split-ca-key"', 1, "pin"),
    'packages/executor/src/executor/config.py:439': (CFG, "relay_client_ids: list[str] = Field(", 1, "pin"),
    # ---- the two live NoEncryption() writers and the four comments
    'packages/cli/src/venya_cli/commands.py:2376': (CM, "NoEncryption(): an admin private key in the clear", 1, "pin"),
    'packages/core/src/core/iam/models.py:783': (M, "class CoreRelayCredential", 1, "pin"),
    'packages/cli/src/venya_cli/commands.py:3730': (
        CM,
        "NoEncryption(), an executor private key in the clear beside the cert",
        1,
        "pin",
    ),
    'packages/cli/src/venya_cli/commands.py:4162': (
        CM,
        "the renew path wrote NoEncryption(): an executor private key",
        1,
        "pin",
    ),
    f"{KP}:10": (KP, "serialization.NoEncryption()", 1, "pin"),
    f"{AR}:55": (AR, "def unwrap_at_rest", 1, "pin"),
    f"{AR}:89-92": (AR, "encryption_algorithm=NoEncryption()", 1, "pin"),
    # ---- tests and admin routes
    "packages/server/tests/test_relay_dial_crl_586.py:23-26": (
        T586,
        "no venya executor code runs on either side",
        1,
        "pin",
    ),
    # The quoted value is a keyword-argument literal in product source, cited verbatim because the
    # page's claim is about that exact text. Not a credential — the pragma must sit on the flagged
    # line itself, which an earlier attempt here got wrong by commenting the line ABOVE instead.
    "packages/server/src/server/routes/admin_certs.py:322": (
        AC,
        "lifetime_seconds=ADMIN_SHORT_CERT_LIFETIME_SECONDS",  # pragma: allowlist secret
        1,
        "pin",
    ),
    f"{TCF}:55": (TCF, "assert ADMIN_SHORT_CERT_LIFETIME_SECONDS == 3600", 1, "pin"),
    'packages/server/src/server/routes/admin.py:1113': (AD, "executor's next heartbeat (~30 s)", 1, "pin"),
    f"{HL}:78": (HL, "def _check_ca", 1, "pin"),
    'packages/server/src/server/routes/executors.py:976': (E, "def _dial_crl_verdict_for", 1, "pin"),
    # #725 pruned the three basename-only keys that stood here (executors.py:702, :628, :1571):
    # the page prints their coordinates in abbreviated form on maintenance lines the parser never
    # reads, and neither spelling has a live entry — the full-path pins of the same symbols are
    # the :779, :699 and :1754 entries above. The reverse cell now reddens if any of them returns.
    # Two entries used to sit at the foot of this dict —
    # `packages/executor/src/executor/relay_listener.py:116` and `.../daemon.py:2148` — duplicating
    # `f"{R}:116"` and `f"{D}:2148"` above with byte-identical VALUES. Python resolves a repeated dict
    # key last-wins at import time and raises nothing, so source keys (98) outnumbered runtime keys (96)
    # and the two later entries were dead code the moment the file loaded. They are removed rather than
    # kept-and-keyed-by-line: the lookup key IS the coordinate as the page prints it, so a line number
    # cannot join it without changing what `parse_cites()` matches, and nothing was gained because the
    # duplicated meanings were the same. #675 (a prior worker lane) added `audit_keys()` in the generator, which
    # counts keys in the SOURCE before the dict collapses them; it is now the thing that keeps a
    # re-pin from clobbering a cite's meaning, so do not re-introduce a duplicate to satisfy it.
}

#: The maintenance/anchor block below the entries. Every coordinate there is a RECORD of what was
#: measured at a named past commit — re-pinning it would assert that commit had today's lines.
#: ``dated`` means: the guard checks the SYMBOL still exists (so the record stays about a real
#: thing), but the number is never rewritten.
#:
#: The value is the first line of the page's own maintenance heading, `## How to read an entry, and
#: how this list is maintained`, and the interlock's boundary cell re-derives it from the page on
#: every run — so a re-flow that moves the heading reddens a cell instead of silently mis-scoping
#: the region. It read 660 until the #675 scope leg: that line sits inside a live entry, and the
#: only coordinate in the 414 lines between there and here was a live carrier whose digits the old
#: value exempted from re-pinning. The exemption started too early, in the file's own ordering.
#: The #738 narrowing of the executor-config entry moved it 1074 -> 1062, and the leg-1060
#: rework of that same entry moved it again, 1062 -> 1064: two lines added above the heading. The
#: leg-1915 non-event entry (a client-local `--unmask` refusal, ticket 602) is a live entry above the
#: heading and added 28 lines, so the boundary re-derived from the page reads 1092. The leg-2183
#: entries (the CRL ceiling row in `Revocation`, and the two bring-up/boot-refusal rows in `Installing and
#: upgrading`) are live entries above the heading and added 94 lines, so it re-derives to 1191. The
#: leg-2550 CRL-ceiling entry (#688's refusal shape) is a live entry above the heading and added 6
#: lines; the reconciliation with dev merges both entry sets above the heading, so the merged page
#: re-derives it to 1228. The #725 leg expanded the abbreviated TLS-key cites of the live entry
#: above to full paths and re-wrapped that sentence across one more line, so the heading sits at
#: 1229 — read from the page, the heading's own line, never from a message. The 1237 below was
#: measured while the live body above the heading ran 20 lines longer than the page that ships now:
#: the heading has sat at 1217 through the compaction that followed, so this reads 1217, taken off
#: the page itself (`grep -n '^## How to read an entry' docs/beta-known-limitations.md`) rather than
#: off any failure message.
DATED_BLOCK_FIRST_PAGE_LINE = 1217

#: Tokens deliberately outside the pin set, with the reason. Anything else that is neither
#: manifest nor dated makes the guard RED rather than being quietly skipped.
DATED_OVERRIDES: dict[str, str] = {
    f"{HC}:1385-1389": "b92bb00 pass record: what that commit shipped, not what the reader should open",
    "config.py:149-152": "90f2bcb pass record",
    "auth.py:731": "90f2bcb pass record (`:731`→`:748`)",
    "middleware/auth.py:493": "583d902/7b055e4 pass record",
    "executors.py:690": "583d902 pass record",
    "executors.py:687": "583d902 pass record",
    "daemon.py:2163": "583d902 pass record",
    "ca.py:758": "583d902 pass record",
    "ca.py:803": "583d902 pass record",
    "ca.py:45": "b92bb00 'did not move' roster",
    "ca.py:1470": "pre-move face in the old→new record",
    "routes/admin_certs.py:317": "583d902 pass record",
    # #725 pruned the five keys that stood among these — the page no longer prints any of them:
    # tests/test_clock_skew_fraction_rf7.py:55, models.py:380, routes/executors.py:1525,
    # middleware/auth.py:731 and install-venya-core.sh:965. Their roster twins (the basename
    # forms, still printed) stay; the reverse cell reddens if any pruned key returns.
    "test_clock_skew_fraction_rf7.py:55": "b92bb00 'did not move' roster",
    "routes/admin.py:1064": "old face in an old→new pair",
    "admin.py:1064": "old face in an old→new pair",
    "models.py:379": "b92bb00 'did not move' roster",
    "executors.py:1525": "90f2bcb pass record",
    "install-venya-executor.sh:558": "b92bb00 'did not move' roster",
    "test_relay_dial_crl_586.py:21-24": "b92bb00 'did not move' roster",
}
