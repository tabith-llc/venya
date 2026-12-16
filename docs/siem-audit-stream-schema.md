# SIEM Audit Stream Schema

**Status: schema contract, beta4 feature (`R-2694`).** The emitter face (serializer, envelope,
class control, gap-event arithmetic, TLS 6514 transport) is ruled code in
`packages/core/src/core/siem_stream.py` (leg 1381) and the beta4 release carries it to a deployed
collector. `docs/controls.md` states the shipping side.

## 1. What the stream is, and what it is not

- The stream is the core's audit trail forwarded to a customer collector as **RFC 5424 syslog over TLS,
  with one canonical JSON event inside the MSG part** (`R-2940` cl.1). Structured-data parameters are
  **not** the transport of our fields (`R-2940` cl.1–2) — the consequence is one emitter on our side
  and three parse recipes on yours, section 6.
- Transport is **port 6514 over TLS with mutual authentication and mandatory CA verification. There is
  no UDP 514, no plaintext TCP 514, and no escape hatch** (`R-2941`). The precedent in shipped
  configuration is the executor's forwarder: a remote audit sink must be `https://` with an existing
  CA path or the daemon refuses to start (`packages/executor/src/executor/config.py`,
  `AuditForwarderConfig::_require_verified_https_remote` — the `ca_cert_path` field is at
  `packages/executor/src/executor/config.py:205`, read at the tip named in Sources).
- The sender is **core, as sole sender** (`R-2942`): executors forward to core today; the customer-facing
  stream is one outbound flow from core, so a receiver sees one emitter, not many. The core-side
  emitter face is `packages/core/src/core/siem_stream.py` (leg 1381); the executor→core forwarder
  (`packages/executor/src/executor/audit.py`) is the in-tree pattern it follows, not the SIEM sender.
- Store of record: **append-only relational store at the core; forwarded events are copies, not proofs**
  (`O1120` answer, quoted by ruling). What is out of tranche 1: no field-level masking, no UDP, no
  plaintext fallback, no hash chain. Field-level redaction was ruled out in favour of per-class
  suppression at the emitter (`R-2943` cl.1) — see section 5.

## 2. The envelope, byte-shaped

One worked example (values illustrative; the field set is normative):

```
<14>1 2026-11-15T09:31:49.123456+00:00 core-1 venya-core - - - {"id":4821,"event_type":"command_executed","user_id":"u-7f3a","fields":{"secret":"db/prod/password","executor":"<executor>"},"timestamp":"2026-11-15T09:31:49.123456+00:00"}
```

Header fields follow RFC 5424: PRI, VERSION (`1`), TIMESTAMP, HOSTNAME, APP-NAME, PROCID, MSGID,
STRUCTURED-DATA (here `-` — remember, no fields ride in structured-data). The MSG part is exactly one
JSON object. Of the header, only three parts vary: the timestamp, the hostname, and the MSG. PRI is
the constant `14`, APP-NAME is the constant `venya-core` (`APP_NAME`), and PROCID and MSGID are always
`-` — `packages/core/src/core/siem_stream.py`, `serialize_event`, and the two suite cells that pin the
prefix (`packages/core/tests/test_siem_emitter_1381.py`, `test_siem_class_map_1402.py`). A collector
rule should not key on a PROCID value, because nothing sets one.

**Transport framing is RFC 5425 octet-counting (`R-2955`): `MSG-LEN SP MSG`, the length prefix
being the delimiter — no trailer/newline ("non-transparent") framing is implemented, and none is
configured.** That follows from the transport ruling (`R-2941`: TLS 6514 only): octet-counting is
the standards-track framing for syslog over TLS, and a trailer character inside a JSON body is
exactly the ambiguity no suppression control should ever have to reason about. Consequences a
receiver can rely on: a body containing NL, CR, or bracket bytes arrives **whole and
length-counted**, and a mis-set length is **refused loudly, never resynchronised** — cells for both
in `packages/core/tests/test_siem_emitter_1381.py`. Any other framing enters only as its own
sub-ruling.

Timestamps are **offset-aware UTC** end to end (`2026-11-15T09:31:49.123456+00:00`), preserved through
the JSON on purpose: the ledger column stores offset-aware datetimes
(`packages/core/src/core/iam/models.py:184`, `AuditEvent.timestamp`, default
`datetime.now(UTC)`), and choosing JSON inside MSG is what lets that shape survive a syslog parse
without re-encoding (`R-2940` cl.1–2).

**The column name to query is `timestamp`, not `created_at`.** In the core ledger model
(`packages/core/src/core/iam/models.py`), 13 of the 29 tables name their time column
`created_at`; `audit_events` is the exception — its time column is `timestamp`, the row's own
write instant described in section 4. A query written against `created_at` is refused on this
table as an unknown column. The model is correct as it stands; the note exists so a
receiver's first SQL does not have to learn the shape from an error message.

## 3. Field table

Sourced from the core ledger model `AuditEvent` (`packages/core/src/core/iam/models.py:167`, class
declaration; column lines below were read at the tip in Sources). The emitted JSON mirrors the ledger
row; nothing in this table is invented. The wire MSG is produced by
`packages/core/src/core/siem_stream.py::serialize_event` (leg 1381).

| JSON name | Type | Optionality | Absent versus empty | Source (read at tip) |
|---|---|---|---|---|
| `id` | integer | always present | never absent, never empty — primary key minted at insert; unique within one database incarnation, and a restore restarts that sequence (section 4) | `models.py:172` (`id = Column(Integer, primary_key=True)`) |
| `event_type` | string (≤64) | always present | never absent, never empty | `models.py:173` (`nullable=False`) |
| `user_id` | string (≤64) | **optional** | `null` when the ledger value is NULL; `""` is a stored value, not an absence. No FK is intentional: the column stores the auth principal verbatim, including mTLS CNs, and is preserved on user deletion (`models.py:174–181`, comment at `:180`) | `models.py:174` (`nullable=True`) |
| `fields` | object | **optional** | `null` when the ledger value is NULL (`models.py:183`); when present it is a JSON object — the column serializes dicts with `json.dumps` (`serialize_fields`, same class) | `models.py:183` (`fields = Column(Text, nullable=True)`) |
| `timestamp` | string, RFC 3339 offset-aware | always present | never absent, never empty | `models.py:184` |

Per-event payload content inside `fields` varies by `event_type`; the class mapping lives in
section 5 (its home is this document, and the emitter follows it). The `audit_gap` event's `fields`
are named in full in section 7.

### What the core adds to a row an executor forwarded (ticket 461, ruling D2/Q4)

The emitter sends the ledger value verbatim and adds nothing of its own: `serialize_event_object`
takes `fields` as handed to it (`packages/core/src/core/siem_stream.py`, `serialize_event_object`).
A row that arrived over the executor's forwarder is nevertheless **not** the row the executor wrote,
because the core's ingest writes provenance beside the payload. Those four names are added by the
sink, not by any writer, and every forwarded row carries all four:

| Added name | Value | Why it is there |
|---|---|---|
| `executor_id` | the sending executor's identity, the same value the row's `user_id` column holds | provenance: who sent this copy, and it is the key the audit GET filters on (`packages/server/src/server/routes/audit.py`, `_write_forwarded_events`) |
| `sender_revoked` | boolean — whether the sender's serial was revoked when the batch was taken | evidence preservation: a revoked sender's rows stay in the trail, flagged rather than dropped |
| `forwarded` | the literal `true` | marks the row as a forwarded copy rather than one the core wrote itself, so a rule can tell the two roads apart |
| `timestamp_skewed` | boolean, **always present** — false when the supplied stamp was inside the band | the flag is the answer to "was this clock trusted?", and its presence is constant so a receiver never has to guess whether the key is missing or false |

Two more arrive only when the sender's timestamp fell outside the band and was clamped to its edge:
`client_timestamp` (the claim preserved verbatim) and `client_skew_seconds` (signed, rounded).
An honest stamp adds neither, so nothing is invented for a well-behaved sender
(`packages/server/src/server/routes/audit.py`, `bound_to_server_clock`, with `INGEST_MAX_TIMESTAMP_SKEW`
and `SPOOL_ENVELOPE_KEYS` beside it: the spool line's own `event_type` and `timestamp` are not
copied into `fields`, because a payload restating its own envelope is a second event nested inside
the first, and the column is the clock-bounded answer).

Re-derive the whole set without reading this table — call the shipped writer and print the keys:

```
.venv/bin/python - <<'PY'
import json, sys
from datetime import UTC, datetime
sys.path[:0] = ["packages/server/src", "packages/core/src"]
from server.routes import audit as r

class Cap:
    def __init__(self): self.rows = []
    def add(self, o): self.rows.append(o)

line = {"event_type": "command_executed", "session_id": "s-1",
        "timestamp": datetime.now(UTC).isoformat(), "command": "uptime"}
cap = Cap()
r._write_forwarded_events(cap, "exec-1", False, [(line["event_type"], datetime.now(UTC), line, {})])
body = cap.rows[0].fields
print(sorted(json.loads(body) if isinstance(body, str) else body))
PY
```

which prints `['command', 'executor_id', 'forwarded', 'sender_revoked', 'session_id',
'timestamp_skewed']` — the payload the writer sent, plus those four. Section 5's per-type disclosure
reasons describe what a **writer** chose to put in `fields`; this subsection describes what the
collector receives on top of it, and the two together are the whole row.

## 4. Id carriage and duplicates

- The correlation key is **the core ledger primary key** (`R-2942`), the `id` column above, minted at
  insert. A receiver deduplicates on `id` **together with `timestamp`** — the pair, not the id alone.
- **The id is unique within one database incarnation.** That is what the primary-key constraint
  guarantees, and it is a constraint on one table: it says nothing about a table restored from an older
  backup. A restore or a re-anchor restarts the sequence — nothing in the product repairs it (no `setval`,
  no `pg_get_serial_sequence`, no `ALTER SEQUENCE ... RESTART` anywhere in `packages/*/src`; the command is
  in Sources) — so the next row after a rewind can be handed an id this stream already carried,
  describing a different event.
- **Why the pair answers that without a new field.** `timestamp` is the row's own write instant, always
  present and never rewritten (`models.py:184`, `AuditEvent.timestamp`), so a post-restore event carries
  an id the stream has seen at a moment it has not. A genuine repeat of one event carries both halves
  byte-identical — `utc_iso` is a pure function of the stored value — so the pair still collapses the
  duplicates this section is about. The core already reads its own ledger this way: the audit API pages on
  `(timestamp DESC, id ASC)` (`packages/server/src/server/routes/audit.py:301`, with the same pair as its
  keyset cursor at `:295-300`), and the note at `:272-274` records that `timestamp` alone is not unique. The
  two names are complements: the instant separates a reused id, the id separates two rows at one instant.
- **What the pair does not promise.** No continuity of the id across an incarnation, and it should not:
  one shape stays indistinguishable to these two names, a reused id at the **identical microsecond** —
  the mark of a restored clock, not of any write this product makes. Add `event_type` beside them if a
  rule wants a third name to lean on.
- Duplicates are **expected**: the permitted delivery claim is "at-least-once, id-keyed, duplicates
  documented, gaps named" (`R-2942`); an end-to-end *exactly-once* sentence is refused
  (`R-2942` cl.5, wording rule `R-2674` cl.5). "id-keyed" names the column the stream is ordered by; the
  key a receiver builds its counts on is the pair above.
- Measured duplicate face: at leg 1372, killing a forwarding sender immediately after TCP accept gave
  **80 arrivals / 40 distinct, zero loss** — the duplicate class is real, counted, and bounded by the
  pair above (row 6A of the vendor's internal test record for this release).
- Gaps are named, not hidden: the spool drop face is section 7, and the drop counter's visibility
  limits are stated there with their source.

## 5. Event classes, the selection control, and command text

Redaction is **per-class suppression at the emitter** — not field-level masking (`R-2943` cl.1). This
enumeration is the authoritative home of the class list; it is deliberately kept out of sales copy
(`R-2943` cl.1).

| Class | Shipped default | What belongs here |
|---|---|---|
| administrative | **on** | a change to who or what is allowed to act — identities, role membership, registrations |
| security | **on** | a change to a credential, key, certificate, trust path or policy, and every refusal or override |
| informational | **off, and selectable** | the chatty per-session rows, whose signal is low at their volume |

Defaults are per `R-2943` cl.3 ("administrative + security classes on, informational off and
selectable"). The class a name sits in **is** the ship decision, because both shipped-on classes leave the
building for every deployment that configures a collector, and `informational` leaves only when an operator
asks for it. That is why volume-shaped rows go to `informational` rather than to a fourth class: the shipped
control already has an off-and-selectable setting, and a name needs exactly one class.

The full map, every event type the audit ledger can hold, is below. It is generated from one table and
checked by `R-2963`: **no new event type merges without a class assignment and a one-line disclosure reason
in the same leg**, and an unreasoned assignment counts as the defect. The generator and the checker are the
same file, so the prose on this page and the code in `_CLASS_MEMBERSHIP` cannot drift apart — see
*Keeping this section true* at the end of it.

### What a field value may be (`R-3027`)

The `fields` object of a row is governed by two named classes, and the classes are the law rather than an
exception list attached to one event: **secret material** — tokens, codes, hashes, passphrases, public keys — is
never a field value, on any type, and stays pinned negative; **origin attribution** — the address and user-agent
of the request that acted, and the peer address a refusal names — is permitted on credential-lifecycle events,
which is where a reader asks which principal acted, from where, and when. Names carried by the attribution class
on the shipped-on types are `created_from_ip` and `created_from_user_agent` on
`executor_enrollment_token_created` (`packages/server/src/server/routes/admin.py`, `admin_enroll_executor`), and
`peer_host` on `relay_refused` (`packages/executor/src/executor/relay_listener.py`, `_record_refusal`).
`peer_port` and every id, name, boolean and count ship as they always did. A class permits and never compels, so
a type whose own pinned negative bans an identifier still bans it — `login_failed` carries no principal and no
address (`R-2963`'s pinned pair).

**administrative** — 19 names, shipped on

| Event type | Class | What it discloses (the one-line reason, `R-2963` cl.1) |
|---|---|---|
| `admin_initialized` | `administrative` | the outcome of first-admin setup and which roles were seeded |
| `command_executed` | `administrative` | the full command text, session_id and executor_id of a run that executed |
| `credential_injected` | `administrative` | the command text of a run that injected secrets, the strategy, an fd count, secret ids and env var NAMES |
| `elevation_granted` | `administrative` | a step-up succeeded: mode and endpoint, nothing about the assertion |
| `executor_registered` | `administrative` | which executor joined, by id and cert identity |
| `member_added` | `administrative` | which principal joined which role: role_id and target_user_id |
| `member_removed` | `administrative` | which principal left which role: role_id and target_user_id |
| `recovery_code_reissued` | `administrative` | which account got a fresh recovery code; never the code |
| `role_created` | `administrative` | role_id, role_name and the role's full permissions list |
| `role_deleted` | `administrative` | role_id, role_name and a members_affected count |
| `role_updated` | `administrative` | role_id, role_name and which fields changed, by name |
| `secret_created` | `administrative` | a store entry created: secret id, key NAME, allowed role names, endpoint |
| `secret_deleted` | `administrative` | a store entry deleted: secret id, key NAME, endpoint |
| `secret_metadata_updated` | `administrative` | metadata changed: secret id, key NAME, which fields, endpoint |
| `secret_replaced` | `administrative` | a store entry replaced: secret id, key NAME, role names, endpoint |
| `user_created` | `administrative` | target user_id, the roles requested, and that an enrollment token was created |
| `user_deleted` | `administrative` | target user_id and counts of memberships, sessions, tokens and credentials removed |
| `user_reenrolled` | `administrative` | target user_id plus credentials_deactivated and tokens_revoked counts |
| `user_updated` | `administrative` | an account edited: target user_id and which fields changed |

**security** — 50 names, shipped on

| Event type | Class | What it discloses (the one-line reason, `R-2963` cl.1) |
|---|---|---|
| `admin_cert_issued` | `security` | an administrator certificate minted: serial, identity and validity window |
| `admin_cert_registered` | `security` | a serial named to the administrator-allowed set: serial, common name, and which of the three things the call did — added the row, enrolled one the store had only observed, or found the row already enrolled and changed nothing. **Once per credential, not once per presentation**: `register_admin_credential` returns on its `enrolled` and `present` arms before its single emit site, so a credential already seen lands no second row while the core's journal prints its `UNKNOWN-BUT-UNREVOKED` admission line again on every presentation — the two lists are allowed to disagree, so count rows and not log lines (ticket 852). `user_id` on the row says whose credential it was: the presenting identity for an admission row, `null` for the boot row that records this machine's own pair |
| `admin_cert_revoke_refused` | `security` | a revoke attempt this core refused on scope, not a revocation: the serial, the slot `admin_credentials` names for it, the caller's own identity and which arm refused it — cross-slot for a machine certificate, or a person reaching across a slot without spending the ceremony (the O1582 consult). **A third refusal arm writes no row at all**: a serial the admin-credential population does not name is refused 403 ``REFUSE_UNREGISTERED_ADMIN_CERT`` with nothing written and nothing audited (ticket 684 default-deny) — a documented non-event the entry in ``docs/beta-known-limitations.md`` names, so a reader never counts less than happened |
| `admin_cert_revoked` | `security` | an administrator certificate revoked: serial and the admin's free-text reason |
| `admin_lockout_denied` | `security` | a lockout action refused: admin identity and target |
| `admin_name_restored` | `security` | an operator re-admitted a revoked admin NAME to the mint door before its expiry (`iid 846`): the name, how many durable-record entries the release covers, their serials, who acted and when. The certificate that was revoked stays revoked — this row names no credential returning, only a name allowed to mint again |
| `audit_delivery_connection_failure` | `security` | a destination could not be reached: which arm, which attempt, and the failure class — no endpoint address and no batch content |
| `audit_delivery_gave_up` | `security` | a destination lapsed at the attempt bound and later resumed: arm, attempt count, last error class, and the ledger id span it missed |
| `audit_delivery_handshake_failure` | `security` | a destination refused our client certificate or the TLS negotiation: which arm and which attempt — a registration problem named as one, never as an outage |
| `audit_gap` | `security` | the emitter's own drop: count and id span, no line content |
| `audit_suppressed` | `security` | the suppression summary: counts, the window they cover, the rule that withheld, and the NAMES of suppressed event types, never payloads |
| `auditor_elevation_denied` | `security` | an auditor step-up refused: actor id and endpoint |
| `auditor_secret_read_denied` | `security` | a secret read refused: actor id and secret key name |
| `auditor_sod_denied` | `security` | a separation-of-duties action refused: actor id and role names |
| `break_glass_recovery_used` | `security` | the human override taken: which account it landed on and whether the code was consumed |
| `command_policy_changed` | `security` | the command policy itself: preset, the full allowed-command list and the full dangerous-pattern list |
| `command_rejected` | `security` | the refused command text plus the validator's reason |
| `core_relay_cert_registered` | `security` | a serial the executor relay will accept: serial, common name, created flag |
| `core_relay_cert_revoked` | `security` | that relay trust path removed: serial, common name and reason |
| `core_reset_refused` | `security` | a refused destructive reset: outcome, reason and that no wipe ran |
| `credential_added` | `security` | a new authenticator bound to an account: credential id and the elevated flag |
| `credential_removed` | `security` | an authenticator unbound: credential id |
| `credential_revoked` | `security` | which session's credential was revoked, by id |
| `egress_denied` | `security` | a sandbox dial-out refused: the refused destination as the runtime named it, the command text, the session and executor ids and the exit code |
| `egress_log_unreadable` | `security` | the egress instrument could not be read: the command text, the session and executor ids and the exit code, and no destination because none was ever named |
| `elevation_challenge_denied` | `security` | an elevation challenge refused: actor id and outcome, no challenge id |
| `enrollment_token_issued` | `security` | a credential path opened: target user_id, token id, count of prior tokens revoked |
| `enrollment_token_origins_nullified` | `security` | the retention pass nulled origin fields on expired enrollment tokens: rows touched, the column names, the cutoff — no address and no agent string rides it |
| `enrollment_token_revoked` | `security` | a credential path closed: token id and a revoked flag |
| `execution_session_replay_refused` | `security` | a replayed execution session refused: executor id and session id |
| `executor_cert_revoked` | `security` | an executor certificate revoked: executor id and serial |
| `executor_enrollment_token_created` | `security` | an executor enrollment token minted: executor id, token id, expiry, creating session id, the origin-attribution pair — the minting request's address and user-agent (`R-3027`) — and, when the mint replaced previous active tokens for the same executor id (ticket 753), the count and the ids it revoked |
| `executor_revoked` | `security` | an executor identity revoked or removed: executor id, form and whether it was already revoked |
| `export_pack_built` | `security` | a signed Governance Export Pack left the core: destination name, the classes rendered, the id bounds and the row count — never pack bytes |
| `export_pack_leaf_issued` | `security` | the one signing certificate minted for a pack build: its serial, its `not_after`, the anchor generation, the pack directory, and the id bound the walk took — written at the mint, so a build that refused after minting still names the key it made; an issuance record, never a revocable credential (`R-3137`, `R-3138`) |
| `export_pack_refused` | `security` | a requested export pack was refused: outcome, the reason the arm stated, and that no bytes were written |
| `fido2_challenge_denied` | `security` | a WebAuthn ceremony refused: actor id and reason, no credential id |
| `first_admin_enrolled` | `security` | the moment the premise gained its first admin: outcome, auth mode, whether a recovery code issued |
| `key_version_deactivated` | `security` | a key version taken out of use: its id and whether it was active |
| `key_version_revoked` | `security` | the key version revoked: its id |
| `key_version_rolled_back` | `security` | a previous key version re-activated: job id and the reactivated version id |
| `key_version_rotated` | `security` | the old and new key version ids and the rotation job id |
| `login_failed` | `security` | a failed login: outcome, mode and reason only; user_id is NULL and a pinned negative bans username, user id, IPv4 and IPv6 |
| `recovery_code_attempt` | `security` | a break-glass code refused at the door: that an attempt was made, which account name the caller tried to mint (untrusted text, never the principal), and that no code was consumed — the principal is NULL and no code, hash or pepper rides the row (ticket 824) |
| `recovery_code_reissue_denied` | `security` | a recovery-code reissue refused: actor id and reason |
| `relay_refused` | `security` | a relay dial-out refused: `peer_host`, `peer_port` and the reason — the peer address rides the origin-attribution class (`R-3027`) |
| `secret_value_disclosed` | `security` | a secret value was read: key name, endpoint and session id |
| `stage2_filter_failed` | `security` | a command ran with Stage-1 masking only because the Stage-2 masker could not complete (ticket 919): the row says WHICH runs were filtered by which instrument, and carries `error_class` — the exception's class NAME — and nothing else. No message, no arguments, no response body: an exception raised by a bad Stage-2 reply can echo raw output material, so the writer emits the class and the trail keeps the fact that a run went unfiltered (leg 5435). What a collector additionally receives on this row — the provenance family the core's ingest adds to every forwarded row — is named in section 3, and is not emitted by this writer |
| `token_revocation_failed` | `security` | a revocation that did not take: session id and the secret ids left live |
| `unmask_disclosure_refused` | `security` | an unmask request refused before any value left the server: actor id, key NAME, endpoint, session id and which elevation arm refused it — never the value, never the token, never a digest of either (ticket 602) |

**informational** — 3 names, off by default and selectable

| Event type | Class | What it discloses (the one-line reason, `R-2963` cl.1) |
|---|---|---|
| `execution_session_created` | `informational` | a session opened: executor id and session id |
| `session_ended` | `informational` | a session closed: mode, token id, and whether it was revoked or expired |
| `session_started` | `informational` | a session opened: mode and the session's token id |

### What `fields.session_id` holds, per event type

One name, four faces, and the face is a property of the writer rather than of the field: the audit
ledger has no `session_id` column, so each writer puts its own session identity in the JSON object and
nothing normalises it on the way in. A rule that compares `session_id` across two event types is
therefore comparing two different things. The types below are read from the writers, not inferred from
the names — `ExecutionSession.id` is `Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))`
(`packages/core/src/core/iam/models.py:429`), `Session.id` is `Column(Integer, primary_key=True)`
(`models.py:147`), and the executor's spool line carries whatever `AuditLogger` was constructed with
(`packages/executor/src/executor/audit.py`, `AuditEvent.to_dict`; `session_id` merged into `fields` at
ingest, `packages/server/src/server/routes/audit.py`, `_write_forwarded_events`).

| Event types carrying it | Shape of `fields.session_id` | Where that value is picked up |
|---|---|---|
| `command_executed`, `command_rejected`, `credential_injected`, `egress_denied`, `egress_log_unreadable`, `token_revocation_failed` | UUID string — the execution session | the executor's per-session `AuditLogger`, and the core's own relay arms (`packages/server/src/server/routes/executors.py`) |
| `execution_session_created`, `execution_session_replay_refused`, `credential_revoked` | UUID string — the execution session | `ExecutionSession.id` in the core route that writes the row |
| `secret_value_disclosed` | integer — the browser login session, unquoted | `user_info["session_id"]`, which is `Session.id` (`packages/server/src/server/middleware/auth.py:1140`) |
| `command_policy_changed` | the same login-session integer, **written as a decimal string** | the writer calls `str(...)` on it (`packages/server/src/server/routes/admin.py`) |
| `relay_refused` | the literal string `boot-forwarder` | the session-less spool sink signs its own rows (`BOOT_FORWARDER_SESSION_ID`, `packages/executor/src/executor/daemon.py:97`) |

Read together: an execution-session id is a UUID string on every path that has one; a login-session id
is an integer, and on one event type it arrives quoted; and a row written with no session at all names
the boot forwarder instead of being empty. Nothing here is a renaming or a re-typing — this is the
current shipped face, stated so a collector rule can be written against the face it will actually see.

### The rule for a type named nowhere (`R-2956`, `R-2964` cl.1)

An event type not named above is on **no** list, and the control is an allowlist, so it produces **zero bytes**
on the wire and never defaults into the shipped-on `security` class. Defaulting an unknown type into `security`
would invert the allowlist into a denylist on a new disclosure path (`R-2674` cl.5), which the production mandate
forbids. Adding a type is a **schema-doc act first, a code act second** (`R-2956` cl.5) — this document owns the
enumeration (`R-2943` cl.1), so a new type without a change here is a defect in the type, not a reason to ship it.

Suppression stays the wire behaviour, and it is **not** refused: `POST /audit/ingest` accepts any valid event
type of at most 64 characters and lands it (`packages/server/src/server/routes/audit.py`,
"Unknown-but-valid event types LAND (String(64) no-CHECK forward compatibility is deliberate)"), so coupling an
open ingest surface to a fail-closed sender would let one unknown type stop the customer-facing stream. A
stopped stream is a stopped trail (`R-2964` cl.1).

### Suppression is visible to the collector (`R-2964` cl.2)

Zero bytes alone is a hole a customer cannot see: a collector that receives nothing cannot tell "nothing
happened" from "everything happened and was suppressed". So the stream carries **one summary event**, type
`audit_suppressed`, class `security`, whose fields are:

- `suppressed_count` — the process-lifetime count of suppressed rows (the same number the emitter's counted
  WARNING carries, `R-2958` cl.2),
- `suppressed_types` — the **distinct event type names** suppressed since the last statement,
- `counter_scope` — one of `process` or `transaction`, stating what `suppressed_count` counts over. The
  emitter states `process`; the value is an argument the writer must supply, never a default it can omit,
- `window_scope` — `since_previous_summary`: the range the names, the rule split and `window_delta` cover,
- `window_first_count` / `window_last_count` / `window_delta` — where the running total stood when the last
  statement went out, where it stands now, and what this statement adds. The three close on each other
  (`first + delta == last == suppressed_count`), which is what makes "what vanished in THIS window" a read
  rather than an inference — see the note below on why a reader must never sum `suppressed_count`,
- `rule_counts` — this window split by the two rules the emitter applies: `unselected_class` (a class the
  operator did not select) and `unenumerated_type` (a type this document does not assign). They are different
  faults with different repairs, and one lumped count hid which repair was owed,
- `channel` — the host the emitter speaks for, the same string that stands in the RFC 5424 HOSTNAME field.
  It names the SOURCE channel: suppression is decided once at the emitter (`R-2943` cl.1), so a withheld row
  is absent from every arm of this core's stream, and the per-destination news a reader may still need lives
  in the `audit_delivery_*` rows, which do name the arm.

**Why the row must self-describe, and what a reader must not do with it.** Before this the row carried a
process-lifetime total and a list of names from a different range, and said nothing about either. A reader who
summed two consecutive rows got double the truth (total 1 after a login, 2 after one command — the same number
counting two different things), and a reader who asked "what vanished in this window" could not answer it at
all. That is the shape `R-3104` cl.1 closed, and the reason the scope, window, rule and channel are arguments
the builder REFUSES to do without: `build_suppression_summary_fields` raises on an out-of-vocabulary scope, a
blank channel, a window that does not close on the total, and a rule split that does not sum to the window
(`packages/core/src/core/siem_stream.py`; each arm has a paired negative in
`packages/core/tests/test_siem_class_map_1402.py`). **Alert on `window_delta`; never sum `suppressed_count`.**

The feed's forwarded-copy gate (`siem_stream_runtime.FORWARDED_DUPLICATE_TYPES`, leg 1895, widened to
the refused road at leg 1905) is the one withhold on this seam that never reaches `offer`, and it is
gated rather than assumed: a forwarded `command_executed` or `command_rejected` is dropped only once
this stream has itself handed over the core row for the SAME `session_id` (memory
`SEEN_RUN_MEMORY_ROWS`), and a copy whose twin has not landed is parked
(`FORWARD_PENDING_MAX_CYCLES` drain cycles) and then travels as its run's only line. A collector
therefore never loses a run silently on this arm, and no per-row summary notice is owed: where a
copy is dropped the run's line is already on the wire, and where it is not, the line is this row.
The core writes its own rejection row on two lanes (`routes/executors.py`, `_record_rejection_audit`
for the relay's 422 and `_record_relay_refusal_audit` for a refused dial), so a refusal counts once
on the wire exactly like a run that executed.

**Names only, never payloads.** The summary says which types were suppressed and how many rows; it carries no
field values, no user ids and no command text — the row's whole content is the vocabulary of what is absent,
and the widened field set keeps that property: every value is an integer, a host string or an event-type name.
It is emitted **once at stream start** and **once per send cycle in which a suppression was observed and not
yet reported** — edge-latched, so it cannot become one line per suppressed row.

The cadence is the **same one the gap event uses**: the sender's own send cycle decides when both statements
are made, and the suppression summary does not own a timer of its own. `R-2964` cl.2 is explicit that a second
independent timer would be a defect against it, so there is none. Both events are produced by the emitter and
carried into the ledger like any other row, with their correlation ids minted at insert (`R-2942`); the
interval itself is a property of the caller. The caller now exists: `packages/server/src/server/siem_stream_runtime.py`
builds the sender and the drain when a deployment configures the stream, feeds the buffer from one listener on
the audit insert, and sleeps the wait `SiemDrain` hands out (`R-3049` cl.1). Two of these statements are
journalled but do not travel that buffer: the delivery rows named below are excluded at the feed, because a
drain that offered its own news would retry its own failure report forever on a collector that is down. The
suppression summary does travel, and it is excluded only on a deployment that unselected the class it belongs
to, where offering it would suppress it. The gap event stays in the ledger: `SiemEmitter` carries no
reset for its drop latch, so a caller cannot state one drop exactly once, and repeating the sentence would
report worse than leaving it for the reconciliation this seam still owes.

### Why the quiet list is safe, and what licenses it (`R-2964` cl.3)

`login_failed` **ships** (`security`): brute-force and credential-stuffing detection is one of the primary
reasons a buyer takes the feed at all, and shipping the successes while suppressing the failures would invert
the threat model. Its row carries no principal — `user_id` is NULL and a parametrized negative bans username,
user id, IPv4 and IPv6 (`packages/server/tests/test_lifecycle_audit_events.py`, `R-2963`'s pinned pair) — so it
ships aggregate signal, not an enumeration oracle. Note one consequence worth stating: a refused **token
refresh** is written as a `login_failed` row with `reason: "refresh_status_gate"`
(`packages/server/src/server/routes/auth.py`, `auth_browser.py`), so refresh denials reach the collector inside
this type. There is no separate refresh event type in the vocabulary.

Role writes **ship** (`administrative`): a role modification is privilege-change evidence, and it is the thing a
compliance reviewer asks for after a grant finding.

Session begin/end **stay quiet** (`informational`, off and selectable). **This half of the policy is licensed by
the visibility mechanism above and is not standalone.** Their suppression surfaces as a count and two names in
the `audit_suppressed` row, so an operator who turns the feed on and does not see session rows is told so by the
stream rather than left to infer it. A leg that ships the quiet list without `audit_suppressed` has shipped
silence, and that combination is the defect this section exists to prevent.

### Disclosure, stated explicitly because the ruling requires it (`R-2943` cl.3)

Command text rides the wire wherever its class is selected. Selecting the class that carries executed commands
sends the command text itself to your collector; suppression works by class, not by field, so no per-field mask
will remove it. Three more disclosures earn the same sentence, because they are the kind of thing an operator
does not expect from a line that reads "audit export":

- `role_created` ships the role's **full permissions list** — the shape of your authorization model.
- `command_policy_changed` ships the **preset, the full allowed-command list and the full dangerous-pattern
  list** — your command policy, verbatim.
- `admin_cert_revoked`, `core_relay_cert_revoked` and `role_deleted`/`user_deleted` carry admin-supplied
  **free-text reason** and counts, which is your own operators' prose on someone else's collector.

The same classes govern the **Governance Export Pack**: `POST /api/v1/admin/export-pack` renders the ledger
over an id span you name, selects classes through this emitter and serializes each row through
`serialize_event_object`, so a pack line is byte-identical to the syslog MSG and the webhook body carrying
that event. It is one more way the selected rows leave the building, and it is off until you arm it
(`VENYA_SIEM_EXPORT_ENABLED`, `docs/deployment-config.md`).

The pack manifest states `selected_classes` and `omitted_classes` alongside the ruled `total` and `files`
fields, and each **class** entry in `files` carries a `row_count` — the artifact entries (`anchor/ca.crt`,
`certs/crl-at-T.der`, `certs/leaf.der`) carry none, because they are pack material rather than rendered
rows (leg 1858) — and the CRL artifact is EXECUTOR-plane pack material: it witnesses executor
revocations and no admin surface (the admin witness list is `docs/cert-rotation-runbook.md` §4). A reader holding the pack bytes and the one anchor fingerprint can therefore tell a policy
omission from a delivery loss without opening the class files.

Beside the ruled `total` the manifest now carries a **pack-level `row_count`** (`R-3138`), and the two numbers
mean different things on purpose. `total` is an **id span** — `last_id - first_id + 1` across the rendered
class entries, in `R-2950`'s vocabulary — and it counts ids, not rows: its own helper says *"Nothing here
counts rows."* `row_count` is the **number of ledger rows actually rendered**, the sum of the per-class
counts, artifacts excluded. Kept apart rather than reconciled because both facts are true: the span is what
tells a reader how far the pack reached into the ledger, and the row count is what tells a reader how many
lines are in it. A pack whose `row_count` is lower than its `total` states that divergence instead of
hiding it, which is what the reader needs after a row type is added to the ledger — an issuance record such
as `export_pack_leaf_issued` takes an id on every pack build, and `total` is measured from the ids the pack
actually rendered, so that row widens the span only when it ships in the pack: an id it occupies above the
walk's bound leaves `total` where it was. No rename of `total` would change that. Neither field is a row count
of the other, and `total` keeps its ruled meaning.

A pack also states **what was asked for and how far the ledger went**. `requested_first_id` and
`requested_last_id` are the span the request named, echoed as it was given; `ledger_ceiling_at_capture` is
the highest ledger id at the moment the pack was captured. So a `total` of zero now answers its own
question: an empty range inside the ledger reads differently from a range the ledger never reached, and a
reader holding the pack bytes alone can tell the two apart without asking the deployment that made them.

### The pack's signing leaf: `export_pack_leaf_issued`

A pack is signed by a key that exists for one build. `mint_ephemeral_signing_leaf` creates a keypair, the
deployment CA issues one certificate under it (`O1384` = A: no sub-CA, no new key class, and
`CAManager.sign_csr` unchanged because the CA primitive stays dumb and its caller persists), the manifest is
signed once, and the private half is destroyed in the close's `finally` on every road out. Before
`R-3137` nothing in the ledger said any of that had happened: `export_pack_built` names the pack, not the
key that signed it, and a refusal road named neither.

The record carries six fields, and each is here because the manifest cannot hold it. `serial` and
`not_after` — which key, until when; the manifest carries a digest of the leaf's DER, which names no serial
a later reader can look anything up by. `anchor_generation` and `pack_dir` — which deployment anchor minted
it and which build directory it signed, the two facts that tie the row back to a pack somebody may be
holding; the manifest states its own generation, so the row is what lets you ask the ledger the question
rather than the artifact. `render_bound_id` and `ledger_ceiling_at_capture` — the id bound the walk took and
the height of the ledger when it was read, which is how a reader reconciles the pack's span against a row
this very request wrote. None of them is pack material: no DER, no digest body, no key.

**What the record covers, and where it stops.** It is written at the mint seam, before the render, so a
build that mints and then refuses — the CRL over its ceiling, a capture older than the window, a render that
dropped a buffered row — still leaves the key on record while writing no `export_pack_built` row. The
revocation road is not part of it: this row is an issuance record and the leaf is never written to
`ExecutorCertRevocation`, so `expired` and `revoked` stay two different answers and the revoke path cannot
read this home as something it can revoke (`R-3137` stop list 1). The residual limit, named rather than
left to be found: a mint whose record could not be written at all — a session fault at the seam — is a 500
road and leaves no trail. The trigger to close it is an audit-write failure class that reaches the caller;
until then the claim this row supports is "every leaf whose mint committed is recorded", not "every leaf
that was minted is recorded". And the six leaves minted on the estate before this record existed stay
absent from it — `R-3137` makes that a named gap, not a back-filled one.

### The names this section does not map

Four names are parked at this tip — all four arrived with ticket 743, the agent attestation door, and all four wait
on the same decision: which class an authorization ceremony or a door refusal ships. Parking was never a class:
a parked name ships no bytes, no operator can select it, and moving one onto a shipped-on class is a ruling and
not an edit (`R-2963` cl.1 keeps an assignment and its reason together). The operator-alerting half of the
refusal row does not wait on that ruling — `venya_agent_admission_refusals_total{site, actor_type, reason}`
carries it from this leg.

- `agent_minted` — the grantor's own session opened the agent binding and captured its anchor (ticket 743 Decision 4); a ceremony row, parked until its class is ruled.
- `agent_credential_renewed` — a renewal re-issued the credential the agent presented and stamped it superseded (PB-367 agent-renew; the writer arrived with ticket 743 as `agent_renewal_challenged`); parked with its mint sibling.
- `agent_credential_issued` — a credential was issued over a verified attestation, evidence face and all (ticket 743 Decisions 1–2); parked with its ceremony siblings.
- `agent_admission_refused` — the C-1 door check refused an agent admission, fail-closed, named reason (ticket 743 Decision 3); parked until its class is ruled.

Three names sat here before — `relay_refused`, `egress_denied` and `egress_log_unreadable` — each waiting on the same decision about an address in a field table, and `R-3027` answered it for all three: they take the `security` class and appear in the table above with their disclosure reasons. That rule is what this section serves: a ledger name that arrives with no class lands here as a bullet, named, until it is ruled — and `packages/core/tests/test_siem_class_map_1402.py` reddens if the page and the test constant disagree in either direction.

The `audit_gap` and `audit_suppressed` types are the emitter's own statements, and they reach the ledger the
way every other row does: the runtime journals them (`siem_stream_runtime.py`, `SIEM_STREAM_STATEMENT_TYPES`)
and the ledger mints each one's correlation id at insert — §7 says this of `audit_gap`, and §9 says it of the
delivery statements below. The three `audit_delivery_*` types join them there: the webhook arm's announcements
(`R-3040` Q2 and Q3(b)), arriving as rows to write with ids the ledger mints (`R-2942`). A reader reconciling
by id should expect all five names among the ledger's rows, in the ordinary way. The two
failure names are the ruling's own words — handshake-failure and connection-failure — spelled the way this ledger
spells every other name, and they are NOT collapsed into one statement because they tell a customer different
things: one is being told to register a certificate, the other to wait for an endpoint.

The control's two obligations (`R-2943` cl.2), pinned by paired cells in
`packages/core/tests/test_siem_emitter_1381.py`: an unselected class produces **ZERO bytes** — its lines are
never serialized, never buffered, never on the wire; and selection changes **nothing else** — the bytes and order
of shipped lines are identical whether or not other classes are selected. `R-2964` cl.3 adds three named cells to
the same discipline: login failures ship, role writes ship, and session begin/end stay quiet **while the summary
event still names them** — the pairing is the clause tested, not either half alone.

### Keeping this section true

`_EVENT_TYPE_CLASS` in `packages/core/src/core/siem_stream.py` is the code half of the table above, and this page
is checked against it in the suite: `packages/core/tests/test_siem_class_map_1402.py` parses the class table out
of this section and fails on any disagreement with the map, on a name whose row carries no disclosure reason, on
a class outside the three, and on a vocabulary name that is neither mapped nor namedly parked. The reader that
derives the vocabulary walks the product's own source — the lifecycle writer's accepted set resolved to the
strings it writes, `executor/audit.py`'s `EVENT_TYPES` tuple read through the AST, and every `event_type` literal
at a ledger writer — because a regex over that tuple stops at the `)` inside a comment in it and silently loses a
type (measured at leg 1399: 55 reported for 56). One cell asserts that reader's own floor, so an under-counting
check reddens instead of passing quietly.

The floor is a measurement, not a remembered number. Read it at any tip with:

```bash
.venv/bin/python -c "import sys; sys.path.insert(0, 'packages/core/tests'); import test_siem_class_map_1402 as t; from core.siem_stream import classify_event_type; v = t._ledger_vocabulary(); print(len(v), len(t._lifecycle_names()), sorted(n for n in v if classify_event_type(n) is None))"
```

which at this tip prints `71 47 ['agent_admission_refused', 'agent_credential_issued', 'agent_credential_renewed', 'agent_minted']`. The 70-to-71 step is leg 5435: the Stage-2 degradation row (`stage2_filter_failed`, ticket 919) took a class ruling and joined the accepted set on `security` — it had been reading one high since that writer landed with no class assigned. The 66-to-70 step is ticket 743: the agent attestation door gained four ledger writers — the ceremony pair (`agent_minted`, and the renewal writer, `agent_renewal_challenged` at the time and renamed `agent_credential_renewed` by PB-367 agent-renew when renewal became credential-borne), the issuance row (`agent_credential_issued`) and the C-1 admission refusal (`agent_admission_refused`) — all four parked above pending the class ruling, so the accepted set reads 47 unchanged. The 58-to-59 step is one lifecycle writer: the enrollment-token retention
pass now records its own counted row (`enrollment_token_origins_nullified`), so the accepted set reads 40. The
59-to-61 step is leg 1880: a Governance Export Pack is a disclosure that leaves the deployment, and it now
writes `export_pack_built` on the success road and `export_pack_refused` on the refusal arms, so the accepted set
reads 42. The 65-to-66 step is leg 2174: the mint gate's one early exit is an operator act an admin reads afterwards, so `admin_name_restored` journals on `security` beside the revoke rows — and it is deliberately not one of them, because a restore releases a name and revokes no credential. The accepted set reads 47. The 61-to-63 step is leg 1915: two roads that rated themselves the most serious event in the log and
wrote nothing — an invalid break-glass code (`recovery_code_attempt`, ticket 824) and a refused human-unmask
(`unmask_disclosure_refused`, ticket 602) — so the accepted set reads 44. Both are refusals of a disclosure, which is
why both land on `security` beside the rows they pair with (`break_glass_recovery_used`,
`secret_value_disclosed`), and both are value-free by the same pin as their success halves. The 63-to-64 step is leg
1997 under `R-3137`: the certificate a pack is signed with is minted, used once and destroyed, and until now nothing
in the ledger said so — `export_pack_built` names the pack, not the key that signed it. So `export_pack_leaf_issued`
joins the accepted set (45) beside its sibling, on `security` for the same reason the sibling is there: a key was
minted. It is an issuance record and not a revocation one; its home is this ledger, never `admin_credentials` and
never `ExecutorCertRevocation`, so the revoke path cannot mistake it for something it can revoke, and a reader
holding the row can tell "this key existed and is now unusable" from "this key was withdrawn before its time"
(`R-3138`). The 64-to-65 step is leg 2013 under the O1582 consult: revoking an admin certificate is now scoped to
the slot the caller presents, and a refusal on that scope is the signal an operator asks about afterwards — "did
someone reach for a credential that was not theirs?" The row is NOT the revocation record: nothing was revoked,
so naming it `admin_cert_revoked` would be the same false statement ticket 684 exists to stop. It is value-free by the
pin its success half carries (serial, the slot named in the registry, the caller's own identity, which arm
refused), and it never carries the caller's free-text reason, because a refusal is not the place to publish prose
about someone else's credential.
The third element is empty because no name sits on no class: the three names that used to print there are in the
`security` table above (`R-3027`). Two of them arrived after this section was first ruled, which is why the floor
moved from 56 to 58. A floor that reads higher than the cell expects means the product grew a writer; a floor that
reads lower means the reader lost one, and only the second is a defect in the check. A name that appears in that
third element is a name awaiting a ruling, and the fix is that ruling, not a bullet here.

One refusal on the human-unmask road is a **documented non-event**, not a name this section forgot: the refusal an
operator actually hits is decided on the workstation, where `request_pin()` finds stdin is not a TTY, logs
`No TTY available — cannot prompt for PIN.` and returns nothing (`packages/cli/src/venya_cli/fido2_client.py:93`),
so no request crosses the core's boundary and there is no server-side event to select. A row the caller wrote about
a fact the core never observed would make an unattested assertion authoritative inside a signed Governance Export
Pack, whose value is that the core itself attests what crossed its boundary; the question an auditor asks — did
plaintext leave — is answered here by `secret_value_disclosed` beside `unmask_disclosure_refused`.

**The reader reads source, so it catches a new writer but not a value
that arrives through a variable or an ingest-supplied string** — that half is closed only by the doc-first rule
above, which depends on a human, and this document does not claim otherwise.

## 6. Three parse recipes, one emitter

`R-2940` cl.2 predicts that syslog parsers disagree about the MSG part; the disagreement is handled
here, in documentation, not by forking the emitter. All three read the same bytes: RFC 5424 header,
one JSON object in MSG. Each recipe states its **absent-versus-empty convention** — how the parser
surfaces the two JSON states `null` (absent) and `""` (present but empty), so a SIEM rule can key on
one convention instead of discovering the other at incident time.

### 6.1 logstash — grok then json

```
filter {
  grok { match => { "message" => "<%{POSINT:syslog_pri}>%{NONNEGINT:syslog_ver} %{TIMESTAMP_ISO8601:syslog_ts} %{HOSTNAME:syslog_host} %{DATA:syslog_app} %{DATA:syslog_proc} %{DATA:syslog_msgid} (?:%{DATA:syslog_sd}|-) %{GREEDYDATA:venya_event_json}" } }
  json { source => "venya_event_json" target => "venya_event" }
}
```

Convention: after the `json` filter, an absent optional field is **JSON null, preserved as null** in
the target, and a present-but-empty string is `""`. Distinguish with a null check (`venya_event.user_id
== null`), never with an emptiness test alone. A grok element that matches nothing writes no tag —
treat a missing `venya_event_json` as a parse failure and route to the failure tag, not as an absent
field.

### 6.2 fluentd — `in_syslog` + `parser_json` on the MSG part

Convention: `@label @VENYA_AUDIT` receives the MSG as the record body; parse it with the JSON parser
and an absent optional field surfaces as **null in the parsed record**, while `""` surfaces as an
empty string. In/fluentd Ruby terms, test `.nil?` for absent and `.empty?` for present-but-empty —
they are different states and the emitter guarantees they stay different.

### 6.3 splunk — RFC 5424 sourcetype, `spath` on the MSG

Convention: extract with `spath input=...` on the JSON in the MSG part; **`spath` treats a JSON null
and a missing key alike in its extraction**, so when the distinction between absent (`null`) and empty
(`""`) matters to an alert, evaluate it against the raw JSON text of the MSG (for example via
`rex` on the quoted key) rather than trusting the extracted field alone. This is a documented parser
property, not a product fork — and the emitter-side guarantee is that both states are emitted
distinctly, so the distinction is recoverable from the wire bytes.

The three recipes state the **convention this document pins**: the emitter writes `null` for absent
and `""` for empty in every recipe's input, and each recipe names how to test which one you got.
They answer one question: how the JSON gets out of the MSG part.
The other half of receiving this stream is deciding where a message ends — the octet-count framing of
section 2 — and the three collectors are not equal there. Worked configurations for each, with their
framing lines and their verification states named file by file, are in
[`docs/siem/collectors/`](siem/collectors/README.md): fluentd frames the count natively
(`frame_type octet_count`), Logstash needs a count-aware stage in front of it because no shipped
Logstash plugin can express a byte count as a delimiter, and Splunk frames by regular expression and
therefore has to re-check the declared length per event.

The sentence this one replaces barred physical captures of these faces while `R-2674` cl.6 stood; that
clause was discharged on 2026-11-15, and legs 1379 and 1388 have since run real Logstash and real
fluentd instances. What those runs fed the collectors was newline-framed, so they hold as evidence for
the parse recipes above and not for the framing, and the collector directory says which is which.

## 7. Delivery semantics — ruled by `R-2950` (answer B), closed 2026-11-15

> Leg 1376 cut this region as a hole awaiting a ruling. The answer is **option B —
> at-least-once PLUS named gap events**. This section states the ruling as implemented; it is no
> longer a hole. The sentence that survives, unchanged in force: **a count that resets on restart
> cannot be a retention promise** — that is the reason B was chosen over A.

The stream is **at-least-once, id-keyed, duplicates documented, gaps named** — `R-2942` cl.5's
permitted claim and the only permitted claim; no exactly-once sentence appears on this surface.

**The gap event** (`R-2950` operative 1): when the emitter's bounded buffer drops its oldest lines,
the stream carries a new event type, `audit_gap`, whose `fields` name:

- `dropped_count` — how many lines were lost,
- `last_id_before` / `first_id_after` — the **span boundary** of ledger ids the drop sits between,
- `counter_scope: "process"` — stated, not hidden: the count is monotonic for the life of the
  PROCESS, not the file (`packages/executor/src/executor/audit.py`, `_SpoolObservability`
  docstring — "a restart forgets it, and that limit is stated rather than hidden"). The **durable
  half of the promise the receiver can act on is the id span, not the counter**.

The `audit_gap` row enters the ledger like any other event — its correlation id is minted at
insert by the ledger and carried, never re-minted (`R-2942`); its class is **security**, so the
shipped defaults always ship it and a receiver cannot be configured, accidentally, back into
blindness. Implementation: `packages/core/src/core/siem_stream.py` (`GAP_EVENT_TYPE`,
`build_gap_event_fields`, `SiemEmitter.gap_event_row`); cells in
`packages/core/tests/test_siem_emitter_1381.py`.

**The buffer bound is a model default, never a number in this document**: the emitter's bound is
`SiemStreamConfig.max_buffer_size` (a `Field` default, re-read the symbol), mirroring the shipped
spool bound `AuditForwarderConfig.max_buffer_size` (`packages/executor/src/executor/config.py`,
re-read the symbol for the current default). Anyone who needs the number reads it from the model,
not from prose (`R-2950` operative sub-clause).

**Measured drop face** (why the gap event exists): above the bound the forwarder drops its OLDEST
lines (`packages/executor/src/executor/audit.py`, the drop-oldest clause) and counted them only
internally — the receiver was blind. Legs 1330 and 1372 are those measurements; the gap event
closes the hole.

**The refused-session face, named beside it and NOT covered by the gap event (`R-2958` cl.1)**: the
drop face above is the emitter's own buffer choosing to forget. A session the collector **refuses**
is a different event — nothing was dropped by us, the peer rejected what it received, and it keeps
nothing. The gap event is deliberately **not widened** to cover it: a promise defined over one path
stops being a measurement the moment it is stretched over another.

What the emitter does instead, and the honest limit of it: `SiemSender.send_lines` half-closes after
writing and reads until the collector closes the session or a short bound expires
(`SIEM_CONFIRM_TIMEOUT_SECONDS`, a module constant beside the port, not a configurable — a timeout an
operator can set to zero re-buys the silent answer). A session the collector refuses with a TLS alert
therefore **raises and returns no count**, so a caller cannot read a number as delivery of bytes the peer
threw away. Measured over ten repetitions of the refused arm at leg 1387: before that change, a count came
back 6 times in 10 with 0 bytes kept by the collector; after it, **no run returned a count** on either
TLS 1.3 or TLS 1.2.
Leg 1867 then split the half that is not a refusal: when `sendall` completed and the collector then answered
with a bare reset or an already-closed socket — no TLS alert in the chain — the sender claims the count, so
on the TLS 1.3 refused certificate that arm now returns a count in every run while TLS 1.2, failing inside
the handshake, still raises. The two faces are told apart by the alert, not by the protocol band
(`SiemSender._is_tls_alert`).

That is as far as this transport can see, and the sentence that matters is the one nobody wants to
write: **a raise is not proof of refusal** (an ordinary network reset looks identical here), and **a
returned count is not proof of delivery** (a healthy collector that stays quiet and never closes also
returns a count, because RFC 5425 defines no acknowledgement). What the change buys is that a
refusal becomes **observable** instead of a coin flip. The bytes of a refused session are lost either
way, so a receiver that must not miss an event relies on the ledger and its retry — the same
at-least-once, id-keyed promise section 4 already makes — not on this return value.

Implementation: `packages/core/src/core/siem_stream.py` (`SiemSender.send_lines`, `SiemSender._confirm`,
`SiemDeliveryRefused`); cells in `packages/core/tests/test_siem_tls13_send_confirm_1387.py`, which drive
real TLS peers with real certificates and assert over ten repetitions rather than one.

**What the operator can watch now.** The close-shape arm above claims its count, so before this
row a hop refused at the accept and a hop admitted printed the same thing at the sender and moved nothing
on the scrape face. The arm now carries a number with it: the cycle that sees the shape says so once on the
console (`SIEM stream: … closed the session without giving a TLS verdict …`, `siem_stream_runtime.py`), and
`venya_siem_no_tls_verdict_sessions_total{destination="…"}` counts those sessions since process start —
absent while no stream is configured, `0` per destination while an arm has never seen the shape, the same
absent-is-not-zero rule as `venya_siem_destination_lapsed` (`iid 832` AC 9 — the coordinate
`metrics.py` words, and the rule `docs/deployment-config.md` states for all four families). Neither the
line nor the counter is a delivery failure claim in either direction and neither is announced as an audit
row: `R-3040` cl.9 keeps exactly two announced delivery failure types, and a refused-at-accept session is
not a third.

**Scope, so a cliff is read correctly.** The counter lives inside one process — its own help text reads
`since process start` (`packages/server/src/server/metrics.py:296`, in the help block that begins at `:293`) — so
the series steps **down** at every deploy, and a fall there means the core restarted rather than that events were
lost. It is the same
`counter_scope: "process"` statement the gap event makes above: what a receiver can act on durably is the id
span and the collector's own census, and `venya siem reconcile` (next section) is how an operator settles the
delivery question off-band, without reading a restart as a gap.

### What a stopped delivery says in the log (`iid 873`)

An operator working a stream that has gone quiet greps the core's journal, so the three sentences the
shipped code prints when delivery stops are written here exactly as the code spells them — placeholders
included, because that is the text the operator matches against. They are the log face of the state this
section already defines and they promise nothing new: `venya_siem_destination_lapsed` remains the metric
for the same posture, and its absence from a scrape on a deployment with no configured stream is still
the finding stated in `docs/deployment-config.md`. These lines make a lapse readable in the journal; they
do not make it observable on a face where it is not. The console line named just above this subsection is not a
fourth stop sentence: it prints on a session the collector wrote to and then closed, so delivery did not stop and
the count was claimed. This table is the stop census, not the whole of what the stream prints.

| The line, as the code prints it | Where it comes from | What it means, and what to do |
|---|---|---|
| `SIEM drain: destination %r gave up after %d attempt(s) and is lapsed — it no longer holds the buffer, and the span it misses is announced when it resumes. (docs/siem-audit-stream-schema.md §7)` | `core.siem_stream.SiemDrain.cycle`, at the `delivery_attempt_bound` | This destination stopped holding the shared buffer back. The rows are still in the ledger; the collector is the missing half. Repair the route or the sink, then watch for that destination's `resumed` statement, which names the id span it missed. |
| `SIEM stream: %d event(s) left the stream unsent because its buffer was full with a send in flight (%d this process). The ledger holds every one of them; the wire does not. Raise siem.max_buffer_size, or read this as the collector slower than the core. (docs/siem-audit-stream-schema.md §7)` | `server.siem_stream_runtime.SiemStream.stage` | The core is producing faster than this destination drains. Nothing left the ledger; what is missing is the copy on the sink. Raise `siem.max_buffer_size`, or treat the collector as the slow side. |
| `SIEM stream armed: %s to %s is armed and currently unreachable (%s). Classes: %s. The core starts and serves as normal, the audit ledger holds every row, and this destination is dialed again as soon as the stream has rows to send. Read the collector as incomplete until it answers. (docs/siem-audit-stream-schema.md §7)` | `server.siem_stream_runtime.announce_arm`, once per destination at boot | One connect per destination at boot, not a health check: the address answered the door or it did not. The core is healthy either way, and the arm dials again on the next batch. Read the collector as incomplete until it answers. |

Cells binding these three strings to the code that prints them:
`packages/server/tests/test_siem_stop_lines_documented_873.py`.

### What the sender cannot see is asked off-band (`iid 882`, `R-3240` A3)

How far this transport can see is stated above, and leg 2242 measured the limit rather than asserting it.
Driven through one real TLS listener, a collector that stores every row and hangs up and a collector that
takes none of them answer the sender identically — the same `unwrap()` outcome, the same `recv()` answer,
the same count claimed, the same counter moved — and a collector that reads the batch and throws it away
while closing tidily looks like a healthy one. The reason is one layer down: the peer kernel acknowledges
the bytes into its receive queue whether or not its application reads them, and RFC 5425 defines nothing
above that. Measurement: the core discard-is-unobservable test recorded with this section — the test
is not in the tree, so it is named here in words rather than by a path that would not resolve. No announced event
type can be derived from a signal the wire does not carry, so the announced vocabulary stays the ruled
pair (`R-3040` cl.9) and the question moves to where both sides are visible.

`venya siem reconcile --claim PATH --census PATH` (`packages/cli/src/venya_cli/siem_reconcile.py`) reads
two files and prints one report. The claim side is the Governance Export Pack directory described below —
the product's own rendering of its own ledger — or any file of JSON rows in the shape section 1 defines.
The census side is the same row shape, exported from the collector's own store by whatever the operator's
stack already offers: a Splunk `outputjson`, a Logstash file output, `jq` over the relay's spool, an index
query written to a file. No listener, no credential, no setting key, and no request: like
`admin cert status`, the verb is read-local, so it answers on a host whose core is down.

**The census file's shape, before it is pointed at `--census`.** The collectors store the pair under a prefixed
key while the tool reads a row's own `id` and `timestamp`
(`packages/cli/src/venya_cli/siem_reconcile.py:227`): the fluentd example writes FLAT keys literally named
`venya_event.id` / `venya_event.timestamp` (`docs/siem/collectors/fluentd/venya-audit.conf`, its
`inject_key_prefix venya_event.` line), and Logstash nests them as `[venya_event][id]`
(`docs/siem/collectors/logstash/venya-audit.conf:93-94`, `target => "venya_event"`). The shipped fluentd
example now also **lifts the pair to the top level** of every row it writes — a `record_transformer` beside that
prefix line, keeping both copies — so a bucket produced by the current example goes into `--census` directly and the
prefixed names stay readable to the alert at the foot of that file. What still needs the hop is a bucket written
**before** it, and any store that holds only the prefixed or nested form. Such a file answers
`no id and timestamp field — the pair is the key` on every line and the verb exits **`inconclusive` (RC 2)** — which
is the tool refusing to guess, not a reconciled result, and the report says what to do about it on its inconclusive
`note` line (`packages/cli/src/venya_cli/siem_reconcile.py`, the `note` printed when the state is `inconclusive`).
Transform that file first: for the fluentd shape
`jq -c '{id: .["venya_event.id"], timestamp: .["venya_event.timestamp"]}'`, for a nested one
`jq -c '{id: .venya_event.id, timestamp: .venya_event.timestamp}'`, and where the MSG was the canonical JSON
`jq -c '.message | fromjson | {id, timestamp}'`. The forms do not port between collectors, which is the point of
naming all three; each one was run again against `venya siem reconcile` at this face and answered `reconciled`.

Pairs are `(id, timestamp)`, both names, never either alone — section 4's rule, and the shipped
comparison that implements `R-3223` AC2 (*an audit id plus a per-incarnation discriminator, dedup keyed on
the pair, the mechanism the builder's call*, leg 2171 landed in merge 549): `DEDUP_KEY` at
`packages/core/src/core/siem_stream.py`, with `test_siem_event_pair_881.py` holding the code, the page and
the collector surfaces to the same pair. The discriminator that shipped is the row's own write instant,
chosen over a restore epoch, a generation marker or a core instance id because those are per-incarnation
and go blind on the ordinary restore shape — a reload into the same database — while the instant is per
event and every row already carries it. No such marker exists in the payload today, so this command does
not key on one it cannot have.

That is what keeps a restored bed from lying in either direction: a row claimed twice collapses to one
pair and cannot manufacture a gap, while a new event handed an id the stream already carried stays a
distinct pair and cannot be covered by the older row. A census whose instant no longer matches
byte-for-byte is named separately as an id held at another instant — the reader is told to check it, not
silently matched and not silently missed. The residual the pair does not close, stated in section 4: a
reused id at the identical microsecond, which is the mark of a restored clock rather than of any write
this product makes.

Three states, each with its own exit code, because a gap and a non-answer are different facts:

| State | Exit | What it says, and the ceiling on it |
|---|---|---|
| `reconciled` | 0 | No claimed `(id, timestamp)` pair is absent from what the collector reports holding. It is not a proof that every row arrived: a census is what the collector said about itself, and a collector that lost rows and reports them reads the same as one that lost rows and reports nothing. |
| `mismatch` | 1 | These pairs are claimed and not reported held, named by id and by instant. Where the id appears at a different instant, the report separates that line — a re-written instant or a restarted sequence looks like a gap here and is not one. |
| `inconclusive` | 2 | The comparison could not be made: an input missing or unreadable, a line that cannot be paired, a pack whose bytes disagree with its manifest, or either side empty. The claimed span and how much of it is unaccounted for are printed, and the state is still not `mismatch`, because a silent census is as consistent with a failed export as with a collector that stored nothing. |

The shape `iid 882` was filed on — a collector that accepted the session and kept nothing — arrives here as
`inconclusive` with the unaccounted span named, not as a count of lost rows. That is the ceiling, stated
plainly: this turns a silence into a question an operator can put to their collector, and it does not make
the sender able to see what the wire never carried. Cells: `packages/cli/tests/test_siem_reconcile_cli_882.py`.

**The pack, later (`R-2951`)**: the Governance Export Pack becomes a *rendering of the ledger
derived from this schema* — not a parallel pipeline. One schema of record governs both artifacts;
that derivation scope lives here, in this document, because `R-2951` operative 4 put it here.
Sequence posture (`R-2951` operative 3): Professional does not open for sale before the stream
ships — a product posture, not a lane's editorial.

## 8. What is not promised

- **No hash chain and no cryptographic proof** a forwarded event matches the store — forwarded events
  are copies, not proofs (`O1120` answer, section 1).
- **No exactly-once**, end to end (`R-2942` cl.5; section 4).
- **No id continuity across a database incarnation.** A restore or a re-anchor restarts the ledger
  sequence, so `id` names an event within one incarnation only; the pair with `timestamp` is what a
  receiver deduplicates on (section 4).
- **No proof of delivery from a send count.** A session the collector refused **with a TLS alert** raises and
  returns no count; a session it closes down with a bare reset after taking the write claims the count
  (leg 1867, section 7). A clean close is confirmation as far as this transport can see — but RFC 5425 defines no
  acknowledgement, so a returned number means "written, and the peer did not object", never "the
  receiver stored it" (`R-2958` cl.1; section 7). What the count cannot say is asked off-band instead,
  against the collector's own report: `venya siem reconcile` (section 7).
- **No field-level masking** — suppression is per-class at the emitter (`R-2943` cl.1; section 5).
- **No UDP or plaintext fallback** (`R-2941`; section 1).
- **No durable drop counter across process restarts** — the gap event's count is
  `counter_scope: "process"`, and the durable half of the promise is the id **span** (section 7).
- **No hard-coded buffer number.** The spool bound is a model default, currently
  `max_buffer_size = Field(default=10_000)` (`packages/executor/src/executor/config.py:209–211`, read
  at the tip below) — a configuration value with a default, not a constant, and the documented figure
  is that default, never a promise about someone's deployed config.

## 9. The webhook arm — one sender, two transports (`R-3040`)

Webhook push is a **second transport on the one sender**, not a second sender (Q1=A, `O1376`): the drain
reads the ledger once, every configured destination receives the same event, and **one row carries one
cleared decision** so a row can never be cleared by one arm and left pending for the other. Delivery
semantics are inherited from `R-2972` unchanged — take, confirm, clear — and the claim stays
at-least-once, id-keyed, duplicates documented, gaps named.

**Authentication is mutual TLS, and there is no per-destination choice to make** (Q2, `O1377`). One
context carries both directions, exactly as the shipped executor→core forwarder does; the anchor is the
mandatory CA file and a webhook endpoint whose leaf does not chain to it is refused at the handshake. A
route-scoped or per-destination **redaction** demand is refused in the same shape as the HMAC destination
type: not this tranche, and if it is ever wanted it arrives as a named requirement with its own leg
(Q5=A — **one redaction policy for all arms, evaluated once at the emitter**, so a pack, a syslog line
and a webhook body can never disagree about what left the building).

**One serializer, two framings** (Q4=A). The canonical event object is serialized once
(`serialize_event_object`) and each transport frames *that string*: the syslog arm wraps it in the RFC
5424 MSG and octet-counts it (section 2), the webhook arm posts it newline-delimited, one object per
line. The content type and the headers belong to the transport, never to the object, so there is no
second schema page and no per-transport field set. A webhook body line is byte-identical to the MSG part
of the syslog line carrying the same event — that equality is a cell, not a claim.

**Failures are announced per destination, never as one forwarder-wide flag** (cl.7, binding). A collector
that is down and a webhook that is broken are two destination states on one sender, and a shared flag
lets one sink's failure silence the other's. Three statements carry the state, all in the `security`
class so the shipped defaults always ship them:

| Statement | When | Fields |
|---|---|---|
| `audit_delivery_handshake_failure` | an attempt failed at the TLS layer | `destination`, `attempt_count`, `last_error_class` |
| `audit_delivery_connection_failure` | an attempt failed to reach the endpoint | `destination`, `attempt_count`, `last_error_class` |
| `audit_delivery_gave_up` | the bound was reached (`destination_state: "lapsed"`), and again when that destination takes batches once more (`destination_state: "resumed"`) | `destination`, `destination_state`, `attempt_count`, `last_error_class`, `span_first_id`, `span_last_id` |

The span is `R-2950` vocabulary: the lowest and highest ledger ids the batch covers, which is the hole the
destination missed — min and max, not position, because a released park joins the batch below the rows that
landed while it waited, so a resumed arm can name a span starting below the batch's first row and that row is
right. A lapsed destination stops holding the shared buffer back — that is what the give-up *buys* — and every batch
that clears without it widens the span, so its resume names the hole instead of pretending it filled itself.
These rows enter the ledger as rows to write, so their correlation ids are minted at insert like every
other event (`R-2942`); this surface mints none. A batch an endpoint answered with a refusal status is
counted and logged and is **not** announced under a third name — the two failure types above are the
ruled vocabulary, and a refusal reaches a receiver inside `last_error_class` on the give-up row.

**These are configurable settings, never constants** (cl.3, binding rider). The bound and the timings are
read as a `VENYA_SIEM_*` block **at each decision point** — re-read from the environment on every drain
cycle, not captured at import and not frozen at construction. That is the property whose absence left the
shipped `max_retries` dead: it is clamped on the shutdown path and never read by the running loop, so it
stays dead under its own name and is **not** revived by this arm. The live replacement is a distinctly
named attempt bound whose default is recorded as an **unmeasured default for continuity**, not a tuned
constant. Four settings and their shipped defaults, with the names held in the parser:

| Setting | Default | Source of the number |
|---|---|---|
| backoff base | read by `SiemDrain.cycle()` on every pass and handed out as `SiemDeliveryOutcome.next_wait_seconds`; performing the sleep is the caller's act | `SiemDeliverySettings.backoff_base_seconds` — its default EQUALS `AuditForwarderConfig.retry_base_delay` (Q3(a) inherits the number, never the read; the arm's own suite asserts the two still agree) |
| backoff cap | as the base, and it is also the wait handed to a destination while it is lapsed | `SiemDeliverySettings.backoff_cap_seconds` — default EQUALS `AuditForwarderConfig.retry_max_delay`, matched, not read |
| request timeout | read by `SiemDrain.cycle()` on every pass and handed to each transport call | `SiemDeliverySettings.request_timeout_seconds` — default EQUALS `AuditForwarderConfig.request_timeout_seconds`, matched, not read |
| delivery attempt bound | 5 attempts | ruled default, unmeasured, Q3(b) |

The names themselves are in `packages/core/src/core/siem_stream.py::SIEM_ENV_KEYS`, and the values are the
`Field` defaults on `SiemDeliverySettings` — this page states **where** a number lives rather than
repeating it, per `R-2950`'s discipline. Key spellings route to the owner before they enter the
configuration reference, so he can confirm the docs match what the parser actually reads. That word has
landed for both blocks: the four timings were accepted as derived at `R-3058` cl.1, and the destination
names at `R-3098`, so `docs/deployment-config.md` now carries the section names
`VENYA_SIEM__COLLECTOR_HOST` and `VENYA_SIEM__CA_CERT_PATH`. The two client-credential names that
`R-3098` also accepted — `VENYA_SIEM__CLIENT_CERT_PATH` and `VENYA_SIEM__CLIENT_KEY_PATH` — are **removed**
rather than deprecated: `iid 842` at `R-3171` puts the sender's credential in the core's own memory, minted
under the core's own sender-issuing CA (`iid 848` road B — a CA the product bootstraps beside the deployment
CA, whose public half is the collector's anchor) and presented from there, so an armed stream has no pair to
configure and no key for an operator to place on a filesystem. A cell in
`packages/server/tests/test_siem_stream_runtime_1852.py` fails if that page grows a section name the
acceptance does not cover, or drops one it does; `REMOVED_SENDER_ENV_NAMES` in
`packages/server/src/server/siem_stream_runtime.py` is the record of the two that went, and a cell beside it
holds that the model refuses both spellings.

Implementation: `packages/core/src/core/siem_stream.py` (`SiemWebhookTransport`, `SiemSyslogTransport`,
`SiemDrain`, `SiemDeliverySettings`, `SIEM_ENV_KEYS`, `SiemSenderIdentity`, `build_delivery_failure_fields`,
`build_delivery_state_fields`, `classify_delivery_error`); cells in
`packages/core/tests/test_siem_webhook_arm_1402.py`, which drive a real HTTPS listener with real
certificates for every claim about what the transport accepts or refuses.

## Sources

Section 5's class map was landed at `f08043bcb246b6340bdbdc537dae7a6d8e3b8c6a`
(`fix/siem-tls13-send-confirm-1381`), the branch that carries the emitter, under `R-2964` and `R-2965` (the
latter superseded by `R-3027`, which moved the field-table contract and this page's parked list); the
earlier cites in this document were read at the `feature/siem` branch tip
`fc6b8abea5be80d3a79f6ce3b74060f5a41132e3` on 2026-11-15, and that tip is an ancestor of the one above, so the
line numbers still resolve — but a bare line number at any other tip may point elsewhere, so re-derive by
symbol.

- `R-2674` (cl.5 wording rule, cl.6 code-leg bar — discharged 2026-11-15 when all seven asks
  closed), `R-2694` (beta4 assignment), `R-2940` (canonical event shape, one emitter / three
  recipes, schema doc bound), `R-2941` (TLS 6514 only), `R-2942` (correlation key, sole sender,
  permitted claim), `R-2943` (per-class suppression, class home, command-text disclosure,
  both-negative obligations), `R-2950` (delivery semantics — B: gap events, count + span, model
  default bound), `R-2951` (stream first, pack derived from this schema, sequence posture),
  `R-2955` (octet-counting framing, the trailer path not implemented), `R-2956` (an unenumerated
  type suppresses to zero bytes with a counted statement), `R-2958` (a returned count is not a
  delivery confirmation; cl.2, the suppression statement speaks per row), `R-3027` (origin attribution is its own
  field class; supersedes `R-2965`) —
  rulings in `fleet-db`.
- `O1120` (answer quoted in section 1); `O1119` and `O1121` are ANSWERED by `R-2950` / `R-2951`
  and no longer hold this surface.
- Legs: 1330 and 1372 (measured drop/duplicate faces; §4 and §7), 1371 (vendor tooling face,
  referenced only via 1372's rig), 1376 (this document as a bound deliverable), 1381 (the emitter
  face this document now describes). The specification it was written to is held in the vendor's
  internal test record for this release.
- Source files: `packages/core/src/core/iam/models.py` (`AuditEvent`, `:167`), `:172`, `:173`,
  `:174–181`, `:183`, `:184`; `packages/executor/src/executor/config.py:205` (`ca_cert_path`),
  `:209–211` (`max_buffer_size`), `AuditForwarderConfig::_require_verified_https_remote`;
  `packages/executor/src/executor/audit.py:126–145` (`_SpoolObservability`), `:201` (drop-oldest).
  Section 4's incarnation bound and its pair were read at the current `dev` tip
  `747731dd13636ad18d2237e1f4fee9603d515c7e`: `packages/server/src/server/routes/audit.py:272-274` and
  `:295-301`, and the grep for any shipped sequence repair —
  `git grep -nE 'setval|pg_get_serial_sequence|restart identity' <tip> -- packages/*/src/*`, which returns
  nothing. The pathspec is load-bearing: `-- 'packages/*/src'` matches no file at all at a rev, so it reads
  empty whatever the tree holds. One use of those words does exist elsewhere in the tree,
  `packages/server/tests/test_siem_export_pack_manifest_bounds_824.py:172`, where a fixture pushes the
  `audit_events` sequence up to a chosen watermark — a test moving the counter forward, not shipped code
  repairing a rewind.
- Fleet rule: offset-aware UTC datetimes everywhere (root engineering rule, root `AGENTS.md` §13).
