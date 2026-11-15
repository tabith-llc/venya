# SIEM Audit Stream Schema

**Status: schema contract, beta4 feature (`R-2694`).** The emitter face (serializer, envelope,
class control, gap-event arithmetic, TLS 6514 transport) exists as ruled code on
`feature/siem-sender-envelope` (leg 1381, `packages/core/src/core/siem_stream.py`); nothing ships
to a deployed collector until the beta4 release lands it. `docs/controls.md` states the shipping
side: nothing ships today.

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
<13>1 2026-11-15T09:31:49.123456+00:00 core-1 venya-core audit - - {"id":4821,"event_type":"command_executed","user_id":"u-7f3a","fields":{"secret":"db/prod/password","executor":"venya-exec-2"},"timestamp":"2026-11-15T09:31:49.123456+00:00"}
```

Header fields follow RFC 5424: PRI, VERSION (`1`), TIMESTAMP, HOSTNAME, APP-NAME, PROCID, MSGID,
STRUCTURED-DATA (here `-` — remember, no fields ride in structured-data). The MSG part is exactly one
JSON object.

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

## 3. Field table

Sourced from the core ledger model `AuditEvent` (`packages/core/src/core/iam/models.py:167`, class
declaration; column lines below were read at the tip in Sources). The emitted JSON mirrors the ledger
row; nothing in this table is invented. The wire MSG is produced by
`packages/core/src/core/siem_stream.py::serialize_event` (leg 1381).

| JSON name | Type | Optionality | Absent versus empty | Source (read at tip) |
|---|---|---|---|---|
| `id` | integer | always present | never absent, never empty — primary key minted at insert | `models.py:172` (`id = Column(Integer, primary_key=True)`) |
| `event_type` | string (≤64) | always present | never absent, never empty | `models.py:173` (`nullable=False`) |
| `user_id` | string (≤64) | **optional** | `null` when the ledger value is NULL; `""` is a stored value, not an absence. No FK is intentional: the column stores the auth principal verbatim, including mTLS CNs, and is preserved on user deletion (`models.py:174–181`, comment at `:180`) | `models.py:174` (`nullable=True`) |
| `fields` | object | **optional** | `null` when the ledger value is NULL (`models.py:183`); when present it is a JSON object — the column serializes dicts with `json.dumps` (`serialize_fields`, same class) | `models.py:183` (`fields = Column(Text, nullable=True)`) |
| `timestamp` | string, RFC 3339 offset-aware | always present | never absent, never empty | `models.py:184` |

Per-event payload content inside `fields` varies by `event_type`; the class mapping lives in
section 5 (its home is this document, and the emitter follows it). The `audit_gap` event's `fields`
are named in full in section 7.

## 4. Id carriage and duplicates

- The correlation key is **the core ledger primary key** (`R-2942`), the `id` column above, minted at
  insert. A receiver deduplicates on `id`.
- Duplicates are **expected**: the permitted delivery claim is "at-least-once, id-keyed, duplicates
  documented, gaps named" (`R-2942`); an end-to-end *exactly-once* sentence is refused
  (`R-2942` cl.5, wording rule `R-2674` cl.5).
- Measured duplicate face: at leg 1372, killing a forwarding sender immediately after TCP accept gave
  **80 arrivals / 40 distinct, zero loss** — the duplicate class is real, counted, and bounded by the
  `id` key (`wave63-specs-20261115/flash3-sender-harness-1372-20261115.md` §row 6A).
- Gaps are named, not hidden: the spool drop face is section 7, and the drop counter's visibility
  limits are stated there with their source.

## 5. Event classes, the selection control, and command text

Redaction is **per-class suppression at the emitter** — not field-level masking (`R-2943` cl.1). This
enumeration is the authoritative home of the class list; it is deliberately kept out of sales copy
(`R-2943` cl.1).

| Class | Shipped default |
|---|---|
| administrative | **on** |
| security | **on** |
| informational | **off, and selectable** |

Defaults are per `R-2943` cl.3 ("administrative + security classes on, informational off and
selectable"). The per-event-type mapping, completed here by the emitter leg (`R-2940` cl.3 bound
deliverable — the mapping belongs to this document; the emitter implements exactly this map, see
`packages/core/src/core/siem_stream.py`, `_EVENT_TYPE_CLASS` / `classify_event_type`):

- **administrative**: `command_executed`, `executor_registered`, `recovery_code_reissued`
- **security**: `admin_lockout_denied`, `auditor_elevation_denied`, `auditor_secret_read_denied`,
  `auditor_sod_denied`, `command_rejected`, `credential_revoked`, `elevation_challenge_denied`,
  `execution_session_replay_refused`, `fido2_challenge_denied`,
  `recovery_code_reissue_denied`, `audit_gap` (the gap event, section 7)
- **informational**: `execution_session_created`
- **rule for unenumerated types (`R-2956`)**: an event type not named above is on **no** list, and
  the control is an allowlist — it produces **ZERO bytes** on the wire and never defaults into the
  shipped-on security class. Suppression is never silent: the emitter says it **loudly in a counted
  statement** naming the type — **one statement per suppressed row, each carrying the cumulative
  count for the process** (`R-2958` cl.2, which replaces the earlier per-type latch: a line that
  reported "1" forever beside a counter climbing past 500 was an artifact contradicting its own
  process). Adding a type is a **schema-doc act first, a code act second** —
  this document owns the enumeration (`R-2943` cl.1), so a new type without a change here is a
  defect in the type, not a reason to ship it.

The control's two obligations (`R-2943` cl.2), pinned by paired cells in
`packages/core/tests/test_siem_emitter_1381.py`: an unselected class produces **ZERO bytes** — its
lines are never serialized, never buffered, never on the wire; and selection changes **nothing
else** — the bytes and order of shipped lines are identical whether or not other classes are
selected.

**Disclosure, stated explicitly because the ruling requires it** (`R-2943` cl.3): command text rides
the wire wherever its class is selected. Selecting the class that carries executed commands sends the
command text itself to your collector; suppression works by class, not by field, so no per-field
mask will remove it.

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
Version-pinned physical captures of these three faces are emitter-leg work, barred until
`R-2674` cl.6 lifts; until then these are the reading rules, not tested artifacts.

## 7. Delivery semantics — ruled by `R-2950` (answer B), closed 2026-11-15

> Leg 1376 cut this region as `PENDING OWNER — NOT A DESIGN`. `O1119` is answered: **option B —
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
operator can set to zero re-buys the silent answer). A refused session therefore **raises and returns
no count**, so a caller cannot read a number as delivery of bytes the peer threw away. Measured over
ten repetitions of the refused arm: before the change, a count came back 6 times in 10 with 0 bytes
kept by the collector; after it, **no run returns a count** on either TLS 1.3 or TLS 1.2.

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

**The pack, later (`R-2951`)**: the Governance Export Pack becomes a *rendering of the ledger
derived from this schema* — not a parallel pipeline. One schema of record governs both artifacts;
that derivation scope lives here, in this document, because `R-2951` operative 4 put it here.
Sequence posture (`R-2951` operative 3): Professional does not open for sale before the stream
ships — the owner's posture, not a lane's editorial.

## 8. What is not promised

- **No hash chain and no cryptographic proof** a forwarded event matches the store — forwarded events
  are copies, not proofs (`O1120` answer, section 1).
- **No exactly-once**, end to end (`R-2942` cl.5; section 4).
- **No proof of delivery from a send count.** A session the collector refused raises and returns no
  count, and a clean close is confirmation as far as this transport can see — but RFC 5425 defines no
  acknowledgement, so a returned number means "written, and the peer did not object", never "the
  receiver stored it" (`R-2958` cl.1; section 7).
- **No field-level masking** — suppression is per-class at the emitter (`R-2943` cl.1; section 5).
- **No UDP or plaintext fallback** (`R-2941`; section 1).
- **No durable drop counter across process restarts** — the gap event's count is
  `counter_scope: "process"`, and the durable half of the promise is the id **span** (section 7).
- **No hard-coded buffer number.** The spool bound is a model default, currently
  `max_buffer_size = Field(default=10_000)` (`packages/executor/src/executor/config.py:209–211`, read
  at the tip below) — a configuration value with a default, not a constant, and the documented figure
  is that default, never a promise about someone's deployed config.

## Sources

Cites were read at the `feature/siem` branch tip `fc6b8abea5be80d3a79f6ce3b74060f5a41132e3` on
2026-11-15; a bare line number at any other tip may point elsewhere — re-derive by symbol.

- `R-2674` (cl.5 wording rule, cl.6 code-leg bar — discharged 2026-11-15 when all seven asks
  closed), `R-2694` (beta4 assignment), `R-2940` (canonical event shape, one emitter / three
  recipes, schema doc bound), `R-2941` (TLS 6514 only), `R-2942` (correlation key, sole sender,
  permitted claim), `R-2943` (per-class suppression, class home, command-text disclosure,
  both-negative obligations), `R-2950` (delivery semantics — B: gap events, count + span, model
  default bound), `R-2951` (stream first, pack derived from this schema, sequence posture),
  `R-2955` (octet-counting framing, the trailer path not implemented), `R-2956` (an unenumerated
  type suppresses to zero bytes with a counted statement), `R-2958` (a returned count is not a
  delivery confirmation; cl.2, the suppression statement speaks per row) —
  rulings in `fleet-db`.
- `O1120` (answer quoted in section 1); `O1119` and `O1121` are ANSWERED by `R-2950` / `R-2951`
  and no longer hold this surface.
- Legs: 1330 and 1372 (measured drop/duplicate faces; §4 and §7), 1371 (vendor tooling face,
  referenced only via 1372's rig), 1376 (this document as a bound deliverable), 1381 (the emitter
  face this document now describes). Spec:
  `/tabith/wave63-specs-20261115/wren-leg1381-siem-sender-envelope-spec-flash3-20261115.md`.
- Source files: `packages/core/src/core/iam/models.py` (`AuditEvent`, `:167`), `:172`, `:173`,
  `:174–181`, `:183`, `:184`; `packages/executor/src/executor/config.py:205` (`ca_cert_path`),
  `:209–211` (`max_buffer_size`), `AuditForwarderConfig::_require_verified_https_remote`;
  `packages/executor/src/executor/audit.py:126–145` (`_SpoolObservability`), `:201` (drop-oldest).
- Fleet rule: offset-aware UTC datetimes everywhere (root engineering rule, root `AGENTS.md` §13).
