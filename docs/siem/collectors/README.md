# Collector configs for the Venya audit stream — what was measured, and what was not

Worked configurations for forwarding the Venya audit stream to a customer SIEM, against the schema
contract in [`../../siem-audit-stream-schema.md`](../../siem-audit-stream-schema.md). `R-2674` cl.3 names
this set as a deliverable — Logstash, Fluentd and Splunk, each carrying its paired negative — because a
template nobody has watched fail is a support ticket waiting for an incident.

## What ships, and what is your act

Venya ships the wire contract and the worked examples in this directory. The installer deliberately
places no collector config — no install script writes, generates or edits one — so placing and running
the collector is your responsibility. Copy one example from below, edit its certificate paths, anchor
it on your core's sender CA, and start the daemon yourself; the deploy-time checklist walks that same
ground step by step.

**One collector per host.** These examples are alternatives, not a stack, and the ports do not move.
Fluentd listens on 6514 by itself; Logstash and Splunk each listen on 6515 and each need the relay in
front of them, and the relay listens on 6514. So every pair of these arms collides on one of those two
ports — fluentd against the relay on 6514, Logstash against Splunk on 6515 — and running the set means
choosing one arm, not installing four files. The ports stay where they are written: the sender dials TLS
6514 as a module constant (`R-2941`; see "Transport is TLS on 6514 only" below), so 6514 is not ours to
renumber and the relay's input has to keep it. If you start a second arm on a host that already has one,
what you get is the second daemon's own bind failure — "address already in use" for that port, in words
the daemon prints as it refuses to take it — while the first arm keeps running and keeps receiving. No
leg of this fleet has run two arms on one guest to record those lines for you: leg 1725 read the
collision out of these four files (§6.7) and reported the trio as impossible to demonstrate side by side,
and leg 1748 accepted that reading and left the triad un-run. So this sentence is the port arithmetic in
the files, not a measurement, and the plain rule is one collector per host.

| file | collector | what it configures | state |
|---|---|---|---|
| [`fluentd/venya-audit.conf`](fluentd/venya-audit.conf) | Fluentd | `in_syslog` TLS listener on 6514, `frame_type octet_count`, rfc5424 parse, JSON lift, error routing | transport+parse stanzas run against real fluentd 1.19.4 (legs 1379, 1388), and these same bytes were booted again on fluentd 1.19.4 at leg 1748: six frames of one batch delivered whole, every `venya_event.*` field present, `null` and `""` kept apart. What that run added is the lied-count face — see the framing table below |
| [`logstash/venya-audit.conf`](logstash/venya-audit.conf) | Logstash | TLS input, grok-then-json recipe (schema §6.1), dead-letter routing | filter/output recipe run against real Logstash 9.0.4 (legs 1379, 1388) on newline-framed input; not re-run in this shape |
| [`relay-rsyslog.conf`](relay-rsyslog.conf) | rsyslog, in front of Logstash **and** Splunk | RFC 5425 octet-counted listener on 6514, byte-preserving forward to the collector's own input | **Run on rsyslog 8.2512.0 at leg 1685**, which returned five corrections to the names, scopes and sizes this file had read out of the vendor references; four of them were carried into the file at that time. The four `omfwd` parameters leg 1748 refused were corrected by leg 1780, whose committed bytes validate `rsyslogd -N 1` at rc 0. **Forward-proven at leg 1835**: the same daemon started on these parameter lines — the shipped file and the file that run staged differ in comment text only — took one batch end to end and returned `lines_offered=6 send_lines_returned=6`, and all six arrived: six envelope headers read out of the collector's new hot bucket `hot_v1_2` by a `rawdata/0` census, ids 1-6 with their JSON intact. The census form is the point to read: leg 1748 obtained the `search index=venya_audit \| stats count` face and its number was cumulative, while this run counted per-bucket before and after lists, so what it proves is the six records this batch sent and nothing older; the search face was not re-taken by that run, because the interactive credential it needs was asked for and not had. What that run also measured is what this stage does with a count that lies, and it is asymmetric — see item 7 of "What the measurement settled" |
| [`splunk/inputs.conf`](splunk/inputs.conf) + [`splunk/props.conf`](splunk/props.conf) + [`splunk/indexes.conf`](splunk/indexes.conf) | Splunk | `[tcp-ssl:6515]` listener fed by the relay, the index it writes into, envelope extraction, the size bound, the two alert queries | The listener **was put in front of a real Splunk 9.4.0 at leg 1685**: four of its keys came back refused or ignored as shipped and no SSL port opened, and once the input was opened by hand every event was discarded for want of a declared index — which is why `indexes.conf` is now part of the set. Leg 1748 then settled who refuses which of those four: the checker (`splunk btool check --debug`) refuses two of them while `splunkd` at runtime reads them silently and opens the port anyway, so `splunk/inputs.conf` names the face beside each key rather than crediting the daemon with both. **Leg 1748 started the corrected bytes**: `splunkd` booted with `splunk/indexes.conf` in place, `[tcp-ssl:6515]` opened, one batch indexed, and every row read `sourcetype=venya:siem:audit` — see "What this directory does not promise". Not measured, either way: that a dispatch happens. `props.conf` carries no alert object to dispatch — `grep -c 'alert_condition\|alert_type'` over it returns **0**, and it cannot: Splunk 9.4.0's own `props.conf.spec` has no alert keys and its checker refuses them by name (`Invalid key in stanza … alert_condition`), so alerts live in `savedsearches.conf`, which this set does not ship. What leg 1835 read as stanzas were ones that run staged on the guest, not bytes in this directory — see "What this directory does not promise" |
| [`splunk/server.conf.example`](splunk/server.conf.example) | Splunk, instance level | the `[sslConfig]` trust anchor for the relay's client certificate | An **example**, inert to `splunkd` by name: it does its job only when its one anchor setting is copied or merged into the instance's own `server.conf`. 1748 measured `rootCA` in the `[tcp-ssl:6515]` stanza, which is what `inputs.conf` ships and what indexed; this file is where the daemon's own deprecation warning says the anchor belongs |

## The frame, byte-shaped

One line as the shipped emitter writes it, and one frame as it goes out — measured at this pen at
`06ba0a69bf47341eeebb47a108fd69c850ef5dee` by importing `core.siem_stream` from that tree and calling
`SiemEmitter.offer` → `SiemSender.send_lines` against a TLS listener on 127.0.0.1:6514:

```
279 <14>1 2026-11-19T15:56:12.123456+00:00 core-1 venya-core - - - {"id":1,"event_type":"command_executed",… }
└┬┘ └──────────────────────── MSG-LEN says 279 bytes follow the single space ────────────────────────┘
```

* **Framing is RFC 5425 octet counting** (`R-2955`): `MSG-LEN SP MSG`, no trailer. The four-line batch
  is 1037 bytes and contains **zero newline bytes** — `frame_octet_count` appends none, and the JSON
  serializer escapes control characters, so a command text carrying a real newline arrives as `\n`
  inside the count. The whole batch arrived at the listener byte-identical to what the emitter built,
  and `parse_frames` read it back as 4 messages.
* **PRI is the constant `<14>`**, APP-NAME is `venya-core`, and PROCID, MSGID and STRUCTURED-DATA are
  each `-` — `packages/core/src/core/siem_stream.py`, `serialize_event`, and pinned by
  `packages/core/tests/test_siem_emitter_1381.py` and `test_siem_class_map_1402.py`. The schema
  document's illustrative example in §2 shows `<13>` and a PROCID of `audit`; the example says the
  values are illustrative and the code is the contract, so nothing in these files keys on either.
* **Transport is TLS on 6514 only** (`R-2941`). The port is a module constant, not a setting, and the
  sender's `SSLContext` is built with `check_hostname = True` and `verify_mode = CERT_REQUIRED` with
  no parameter that turns either off. `ca_cert_path` is mandatory and the file must exist, or the
  config object refuses to construct.
* **One connection per send batch**: `send_lines` connects, writes the whole batch, half-closes, and
  reads until the collector closes or `SIEM_CONFIRM_TIMEOUT_SECONDS` expires. A collector will see
  repeated short sessions, not one long one, and must flush what it buffered at each close.
* **Some collectors end that close with a reset instead of an alert.** A collector that has already
  taken the records can answer our `close_notify` with a TCP reset rather than a TLS close alert, and
  the dogfood run's diagnosis (leg 1855, verdict `R1`, with the intervening-gateway alternative ruled
  out in the same read) names two ways to get there: a fluentd collector whose Ruby OpenSSL closes with
  a reset, and an rsyslog relay whose `PermittedPeer` names a certificate it does not recognise — see
  the comment beside that line in `relay-rsyslog.conf`. Our sender splits that close from a real refusal
  (leg 1867): when the write completed and the collector then answered with a bare reset, it claims the
  line count, because the bytes went and the receiver is expected to deduplicate on the
  `venya_event.id` + `venya_event.timestamp` pair (no example in this directory does it for them — see the
  last bullet; schema §4: the id is unique within one database incarnation only); when the collector
  answers with a TLS alert, it reports `SiemDeliveryRefused` and claims nothing. Either way that is the
  at-least-once vocabulary `R-2958` cl.1 names, working as designed, not a proven loss: the records may
  well be sitting in your collector. Check the collector — count the `venya_event.id` +
  `venya_event.timestamp` pairs that arrived — rather than reading the exception as the outcome, and
  expect a retry to duplicate what the first attempt already stored, because that duplication is the same promised face.
* **What the no-verdict counter counts, and what it does not.** `venya_siem_no_tls_verdict_sessions_total`
  rises on every session this core wrote to and then saw close without a TLS verdict — and at the
  fluentd example in this directory that close is the ordinary end of a healthy send, so the counter
  moves on traffic that lost nothing. A rising value is not by itself an incident. The discriminator
  is the collector's own census: count the `venya_event.id` values it stored, and compare that with
  what the core says it sent.
* **The fluentd example says this about itself** where an operator is already editing it: the
  `<transport tls>` block of `fluentd/venya-audit.conf` carries the same fact beside the parameters that
  produce it, so the number can be read for what it means without leaving the collector's own file.
* **Frame sizes are not bounded by the product.** The `fields` column is free-form and command text,
  role permission lists and command-policy lists ship verbatim (schema §5, disclosure). Measured
  serialisations at this pen: typical `command_executed` 262 B; `role_created` with 200 permissions
  2328 B; `command_executed` with an 8 KB command **8201 B**; `command_policy_changed` with 500+500
  list entries **9012 B**. Every one of the three collectors has a default below "largish": fluentd's
  `message_length_limit` is 8192, Splunk's `TRUNCATE` is 10000, and rsyslog's `global(maxMessageSize)`
  is what bounds the record it forwards — measured at leg 1685, an 8388-byte frame arrived as 8096
  bytes under the shipped settings, truncated and forwarded, because the frame-size parameter on the
  input does not raise that cap. Size them from your own widest event — that is why the number is in
  each file and not left to a default.

## Why two arms share one count-aware stage, and it is not taste

Receivers disagree about where a message ends, and venya's answer is a byte count.

| collector | reads the count? | what the arm does |
|---|---|---|
| fluentd | **yes** — `in_syslog` `frame_type octet_count` (since 1.3.0; `delimiter` is ignored under it. A prefix that lies does not resynchronise and does not close either: at fluentd 1.19.4 the frame is dropped and the session stays open, measured at leg 1748 — see item 7 of "What the measurement settled") | one file, framing stated explicitly |
| rsyslog | **yes** — `SupportOctetCountedFraming` on `imtcp` | the count-aware stage in front of Logstash, and it preserves the line byte for byte (`%RAWMSG%`) |
| Logstash | **no** — `logstash-input-tcp` 7.x has no framing option; `logstash-codec-line` 3.1.1 declares `delimiter` as a **string** (`config :delimiter, :validate => :string, :default => "\n"`); `logstash-input-syslog` 3.7.1 has no TLS at all and and its RFC 6587 support is upstream pull request 83 in logstash-plugins/logstash-input-syslog, unmerged as this was read | so the count is enforced one hop upstream. The digits sit immediately before `<14>1 `, which means **no literal delimiter can mark a frame boundary** without eating the RFC 5424 header or gluing the next frame's count onto the previous JSON — a one-file Logstash config is not a thing today |
| Splunk | **no** — events are broken by `LINE_BREAKER`, a regular expression, and no length-counted framing appears in the inputs.conf or props.conf reference | so it shares the relay stage above. `props.conf` ships no custom breaker: the relay's one-line-per-record output makes the documented default the correct one, and a second, weaker answer to a settled question is how two answers drift |

The limit has a concrete shape, measured rather than argued. `command_executed` carries the full
command text, so a user can type a frame boundary into their own audit row: the row this rig sent
carries `echo 42 <14>1 forged-boundary`, and

* a count-aware read returns **4 messages**, the forged text intact inside one JSON string;
* a regex reader breaking on the frame head returns **5**, splitting that row in two — and it is not
  even a stable 5: the same pattern with no `(?<!\d)` guard, which reads as if it were anchored,
  returned **14** events from the same 1037 bytes, most of them one byte long.

That is why the relay is the answer for both arms rather than an explanation attached to each. A
count-keeping breaker plus a per-event length comparison can make the split *visible* (279 read
against 148 bytes, 42 against 128, where every honest frame reads equal) — and the count-aware stage
makes it impossible, which is the difference the ruling in `R-2674` cl.3 is pointing at.

Rsyslog's own forwarding reference states the situation without embarrassment: *"few syslog
implementations support 'octet-counted' framing. As such, 'traditional' framing is the default,
despite its defects."* That is the fact a customer should learn here rather than during an incident.

## Which arm is live on 6514, and how to prove it

Both arms above want 6514 and exactly one of them has it, so ask the socket:

```bash
sudo ss -ltnp 'sport = :6514'
```

sudo is what names the holder: run as a non-root user and the same filter prints the `LISTEN` row with
an empty `Process` column. The service manager does not. An rsyslog that loses the bind logs `Could not
create tcp listener, ignoring port 6514` and keeps `ActiveState=active`, so `systemctl is-active rsyslog`
is no evidence that the relay arm is receiving. The boot read is `systemctl is-enabled rsyslog`, and the
arm you did not choose has to be disabled, not stopped, or it re-arms at boot and races the other one for
the socket.

## Before the arm: the Ubuntu `syslog.socket` refusal (iid 908)

On Ubuntu 26.04 the relay face can be held at the platform's socket before rsyslog is involved at all.
`rsyslog.service` carries `Requires=syslog.socket` and `Alias=syslog.service`, but the alias symlink
never materialized, so starting the socket refuses with the platform's own line — verbatim from the
measuring guest's journal:

```
syslog.socket: Socket service syslog.service not loaded, refusing.
```

That is Ubuntu's packaging face — the rsyslog package's alias symlink is simply absent — and NOT a venya
misconfiguration. The recognition criterion is that journal string, read from `journalctl -u
syslog.socket`; it fails on a healthy face: after the fix below, the same read carries zero hits for
`not loaded` (both directions measured on the same guest, refused face and fixed face).

The proven one-line fix — the alias symlink only, no boot-enable. Derive the real unit path on the box
(`readlink -f /lib/systemd/system/rsyslog.service`; on the measured face it reads
`/usr/lib/systemd/system/rsyslog.service`), then:

```bash
sudo ln -s /usr/lib/systemd/system/rsyslog.service /etc/systemd/system/syslog.service && sudo systemctl daemon-reload
sudo systemctl start syslog.socket    # then: systemctl is-active syslog.socket → active
```

To undo it: stop the socket, remove the symlink, `sudo systemctl daemon-reload`, and
`sudo systemctl reset-failed syslog.socket` — the socket returns to the refusing face it started from.

## The two-arm stream: both named destinations of one armed stream

Every file above configures one destination — the syslog collector. The same armed stream can name a
second: a webhook endpoint you run. The runtime arms one transport or two from the one section — the
syslog transport is always built, and the webhook transport is built only when `webhook_url` is set
(`build_siem_stream` in `packages/server/src/server/siem_stream_runtime.py`, whose own docstring says
"one section arms one or two"). One sender credential serves both arms (`R-3040` Q1=A: one sender, two
transports), and both read one buffer with one cleared decision per row, so at-least-once means the same
thing on both arms and one destination being down does not silence the other.

The section is the `[siem]` block in the core's environment file. The collector arm — the receiving end
of the files in this directory — is named by the two accepted section spellings the configuration
reference lists (`docs/deployment-config.md`, "SIEM Audit Stream"):

```bash
VENYA_SIEM__COLLECTOR_HOST=siem-collector.example.com
VENYA_SIEM__CA_CERT_PATH=/etc/venya/sender-ca.pem
```

The webhook arm is the same section's `webhook_url` field — an `https://` endpoint or nothing; a
plaintext URL refuses to load (`R-3040` Q2) — and its optional `webhook_ca_cert_path` trust anchor,
unset meaning `ca_cert_path`. The reference page carries those two as field spellings and states why
they are not environment names there: the destination acceptance (`R-3098`) covers the two section
names above and no others, so the webhook environment spelling is not a listed knob until it lands.
The mount parses that spelling mechanically today — the two-arm bed of leg 2517 armed both arms from
it and its webhook stand-in answered a delivered batch with a 202 — but an example here does not turn
a pending name into an accepted one; until the word lands, the field spellings are the ones a shipped
page carries.

**What arrives at each destination.** The collector arm receives the octet-counted RFC 5424 frames of
"The frame, byte-shaped" above, over TLS 6514 — this directory's files are that face. The webhook arm
receives the same events as newline-delimited JSON: an HTTPS POST of `application/x-ndjson` objects,
mutually authenticated — the sender presents its own `siem-sender-g<N>` leaf, so an endpoint that
verifies client certificates anchors on the sender CA's public half, the same export the checklist's
step 2 already walks. A response below 400 is accepted; 400 and above is refused and the sender claims
no delivery for those rows (`SiemDeliveryRefused`). The returned count is what the transport saw, not
proof the endpoint persisted the rows — the same at-least-once vocabulary the collector arm carries
(`R-2958` cl.1).

**Why this is the lapse case, and the one the single-arm files never show.** The stream also sends
statements about its own destinations — `audit_delivery_handshake_failure`,
`audit_delivery_connection_failure`, `audit_delivery_gave_up`, and `audit_gap` — and a statement about
one arm is carried by the other (`_carry_statements`, ticket 824). On a stream with only one destination
there is no other arm to carry it: the only arm that could take the row is the arm that wrote it, which
is the self-feeding road the seam ruling closed (`R-3114` cl.3), so the carry refuses — the lapse row
never reaches the wire. One named exception: an arm's own `resumed` row is carried even on a
single-arm stream, because that row exists only in a cycle whose send returned. Arm both destinations
and the news stops being silent: when the collector lapses, your webhook endpoint receives the row
that says so, and the closure row follows when it resumes. That is the wire-visible lapse case ticket
875 files — not a defect in the single-arm shape, whose refusal is load-bearing loop protection, but
the shape a deployment must choose if it wants delivery news on the wire at all.

The port arithmetic above is unchanged by the webhook arm: it is an outbound HTTPS POST to an endpoint
you run, not a fourth listener on your collector hosts, so the one-collector-per-host rule and the
6514/6515 collisions are about the syslog arms alone. The webhook endpoint's port is yours to choose;
the sender dials the URL's host and its port, 443 when the URL names none
(`SiemWebhookTransport.dial_target`). No webhook receiver ships in this directory: the endpoint is
yours, and what it owes is the paragraph above.

## Who signs the sender, and what that admission covers

Read this before widening any anchor here, because what an anchor admits follows from how the sender
credential is made and is not a property of these files.

The core mints the client certificate it presents on this stream itself, under a **dedicated sender CA**
(sender-issuing) that the product bootstraps on first use beside the deployment CA (`iid 842` road (v),
shipped at `iid 848` road B, leg 2100; the mint is `CAManager.mint_siem_sender_leaf`, the holder is
`core.siem_stream.SiemSenderIdentity`, and the pair is `siem-sender-ca.key` / `siem-sender-ca.crt` in the
core's CA directory). The `sender-ca.pem` this directory's files anchor on is a copy of that CA's PUBLIC
half — nothing else leaves the core, no private half is ever copied, and no ceremony runs on either side.
An anchor admits a chain, and this chain reaches exactly one leaf class: the sender's. An executor leaf,
an admin leaf or a Governance Export Pack leaf is signed by the deployment CA and chains nowhere here.

That is not the state of the release before this change: road (iv) minted the sender under the deployment
CA, and a deployment that anchored a sink on that CA to let the sender through traded a working stream for
a wider door — at an intake that verifies chains rather than purposes, any leaf the deployment CA signs
chains, so the thing this posture creates is a cross-class admission. The shipped example does not take
that trade anymore, and where an existing bed still anchors on the deployment CA, these are the grounds
that make it survivable — not a claim that nothing changed:

- **The privilege a presented leaf buys is a bounded one: posting to a log sink.** Nothing in the venya API
  admits a caller to a vault read, a command execution or an admin plane on the strength of a certificate
  this sink saw; the executor plane and the admin plane each check their own thing, and the sender's leaf is
  not one of them.
- **The leaf says what it is, twice.** Its common name is `siem-sender-g<N>` — the same generation suffix
  the pack leaves carry, with a prefix that names the family, so one inspection command over the anchor tells
  a reader which class a leaf belongs to — and its extended key usage is client authentication ONLY. An
  executor leaf carries server authentication as well; a sender leaf never does, so it cannot present itself
  as an endpoint even to an intake that looks at chains.
- **Every credential in that family is short-lived.** 30 days, re-minted ahead of the bound by the sender and
  ending on its own for the others. A forgeable window shrinks instead of sitting open until someone rotates
  it.
- **The anchor outlives the leaves under it.** The sender CA is a 10-year CA and its leaves are 30-day
  credentials, so a collector's copied anchor file is a copy-once thing, and a deployment-CA rotation moves
  the CN's generation number without moving the chain — no sink re-anchor is implied by a leaf re-mint.

So the admission is stated rather than inherited: mutual TLS on this stream is real authentication against a
log sink, and the shipped anchor bounds it to the sender class. If a deployment instead keeps the
deployment CA as its sink anchor, the residual above is its live trade, stated per `R-3171` cl.7 — and the
cure is this release's sender-issuing CA, not a widened bundle here, and not a disabled verification
(root §4).

## What the measurement settled (and who measured it)

Legs 1379 and 1388 ran real Logstash 9.0.4 and real fluentd 1.19.4 on a disposable guest with
throwaway certificates and recorded the following. Their rig fed the collectors a **newline-framed**
stream, which is what the relay stage emits and not what a bare venya sender emits, so read each row
for the face it describes.

1. **Absent versus empty survives, on both collectors, identically.** The emitter writes JSON `null`
   for an absent optional value and `""` (or `{}`) for a present-but-empty one; both collectors keep
   the two states apart. A rule keyed on "no principal on this record" is a **null test, never an
   emptiness test**. Splunk is the documented exception — `spath` collapses the two — which is why
   section 4 of `splunk/props.conf` exists. Re-measured at this pen with the shipped sender: ids 2 and
   3 of the batch arrive as `user_id:null` and `user_id:""` and read back as `None` and `''`.
2. **A duplicate is kept, not collapsed — on both.** Neither collector deduplicates (Logstash retained
   4 arrivals for 1 distinct id; fluentd 2 for 1). That is the at-least-once, id-keyed face of
   `R-2942` seen from the receiving end: deduplication is the SIEM's duty, and a rule that counts
   events double-counts until it keys on `id` together with `timestamp`. Keying on `id` alone is the one
   shape that can quietly merge two different events: the id is unique within one database incarnation,
   and a restore or a re-anchor restarts the sequence, so a later event can be handed an id this stream
   already carried. The pair separates them, because the write instant cannot be the same twice.
3. **Event-time resolution differs from the wire's.** Logstash `@timestamp` is millisecond-resolution,
   so microseconds survive only inside `[venya_event][timestamp]`; fluentd is configured above to take
   event time from the JSON field with `%N`. Order by the JSON field.
4. **The mis-typed config that fails loudly, and the one that cannot.** Three behaviours, measured:
   * *Loud and retained* — a typo in the parsed field's name puts records in the dead-letter file with
     a tag that names the fault (Logstash `_venya_no_parsed_event`; fluentd dumps to
     `venya-audit.error`). Fluentd's `filter_parser` error events keep their tag, so a failed record
     lands in **both** files — nothing is lost, and the parsed file is not a clean stream, which is
     why the pairing alert is written as a pair.
   * *Loud at start* — Logstash with `ssl_verification_mode` set in **server** mode refuses at register
     (`must not be configured when mode is server, use ssl_client_authentication instead`), while
     `--config.test_and_exit` reports `Configuration OK` for the same file. **The only trustworthy
     check is a start.** A missing certificate file is likewise refused at start, by name.
   * *Silent, and no collector config catches it* — renaming both sides of a field consistently
     (`inject_key_prefix venya_evt.`, `target => "venya_evt"`) parses cleanly, lands normally, raises
     nothing, and leaves every existing rule keyed on `venya_event.*` matching nothing. The floor is
     the paired alert: *records received > 0* **and** *zero records with `venya_event.id` set*.
5. **TLS refusals, verification ON in every arm.** Re-measured at this pen with the **shipped**
   `SiemStreamConfig`/`SiemSender` (legs 1379/1388 used a test emitter and left the sender's own face
   open). Verbatim, each against a live TLS peer, each with a valid-pair control in the same run:

   | face | what the sender says | bytes the collector kept |
   |---|---|---|
   | collector leaf from an unknown CA | `SSLCertVerificationError: certificate verify failed: self-signed certificate in certificate chain` | 0 |
   | collector leaf expired | `SSLCertVerificationError: certificate verify failed: certificate has expired` | 0 |
   | collector leaf for the wrong hostname | `SSLCertVerificationError: certificate verify failed: Hostname mismatch, certificate is not valid for 'localhost'.` | 0 |
   | collector listening without TLS | `SSLEOFError: [SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred in violation of protocol` — and the plaintext peer received only a ClientHello, no audit bytes | 0 |
   | nothing listening on 6514 (a collector bound elsewhere) | `ConnectionRefusedError: [Errno 111] Connection refused` | — |
   | sender with no client certificate vs a `requireClientCert` collector | `SiemDeliveryRefused: SIEM collector refused the session after 4 line(s) were written; no delivery is claimed for them` | 0 |
   | valid pair (control) | `send_lines` returns 4 | 1037 |

   A config object that would weaken any of that cannot be constructed: an empty `ca_cert_path` raises
   `siem.ca_cert_path is mandatory — refusing to verify nothing (R-2941)`, a path that does not exist
   raises `refusing to start`, and a `collector_host` carrying a scheme or a port is refused, because
   a URL in that field is how a plaintext endpoint smuggles itself back in.
6. **The last row above is the sentence a runbook has to carry.** Under TLS 1.2 a collector that
   refuses the sender's certificate fails the handshake and the sender says so; under TLS 1.3 the
   client half completes before the peer judges the certificate, so the same refusal may or may not
   surface at the sender — leg 1387 measured ten refused runs, six returning a count and four raising,
   with **0 bytes kept in all ten**. Leg 1867 moved that face: on TLS 1.3 the reset now arrives after the
   write with no TLS alert in the chain, so the sender claims the count in ten runs out of ten, and the
   row above (`sender with no client certificate`) is the alert arm that still raises. Read a returned
   count as an attempt, never as a delivery
   (`R-2958` cl.1). No arm of either protocol band proves your SIEM has the event.
7. **A length prefix that lies stops our stream; it does not stop fluentd's.** `parse_frames` — the
   read face of the same ruling — refuses rather than skipping ahead: `frame at offset 0: declared 9999,
   only 7 available — refusing to resynchronise`, and the same for a non-numeric or missing prefix, and
   that half holds on the transport `R-2941` names. Fluentd's `octet_count` framing does not behave that
   way. At leg 1748 the product's own `SiemStreamConfig.build_tls_context()` fed fluentd 1.19.4 a frame
   declaring 9000 over 168 bytes sent: nothing was written, the connection stayed open, the collector
   logged nothing and the sender saw nothing. The opposite arm — a frame declaring 5 — lost that one
   record and let the following honest frame through, again with no close. So at fluentd a lying count
   costs you frames quietly, inside a session that looks alive, and you cannot lean on the transport to
   announce it. What an operator can do is what the relay stage is for, and the hop's own face is now
   measured at the committed bytes (leg 1835): `relay-rsyslog.conf` reads the counts and forwards whole
   lines, and it answers a lying count two different ways depending on which way the count lies. An
   **under**-declared count is loud — the relay logs `imtcp: Framing Error in received TCP message from
   peer: … delimiter is not SP but has ASCII value 58`, delivers that frame truncated at the length it
   claimed, and resynchronises on the frames after it. An **over**-declared count is silent: no framing
   line appears in the relay log at all, the next record's syslog header is appended inside the previous
   record (so one event survives only as a headerless JSON fragment), the stream resynchronises after
   it, and the sender sees an orderly close and returns rc 0 — the loss is undetectable from the sending
   side. So put the count-aware hop in front, and keep counting arrivals by the `venya_event.id` +
   `venya_event.timestamp` pair against what the sender returned: that census is not belt-and-suspenders, it is the only check that catches
   the over-declared direction, where a run returns a count and an event is gone. A receiver that *did*
   resynchronise would be resuming mid-record, which is the ambiguity `R-2955`
   exists to end; fluentd 1.19.4 drops rather than resynchronises, and leg 1748 measured the drop.
8. **A suppressed class is visible, not merely absent.** `R-2964` cl.2: the stream carries an
   `audit_suppressed` row with the counts, the window they cover, the rule that withheld, and the *names*
   of what was suppressed — and never a payload (leg 1882 widened the row so it states its own scope:
   alert on `window_delta`, and never sum `suppressed_count`, which is a process-lifetime total; the field
   table is section 5 of `docs/siem-audit-stream-schema.md`), and
   an unenumerated event type produces zero bytes plus a counted WARNING naming the type. Measured at
   this pen: five rows offered, four lines on the wire, `suppressed_total=2`, and the summary row
   arrives as `{"id":900,"event_type":"audit_suppressed",… }`. A collector that receives nothing can
   therefore be told apart from a stream that had nothing to say — except by a rule that reads that
   row, so write one.
9. **And a buffer drop tells you so.** Above `max_buffer_size` the emitter drops the oldest lines and
   the stream carries an `audit_gap` row with `dropped_count`, `last_id_before`, `first_id_after` and
   `counter_scope:"process"`. Measured at this pen with a bound of 2:

   ```
   {"id":901,"event_type":"audit_gap","user_id":null,"fields":{"dropped_count":1,"last_id_before":1,"first_id_after":3,"counter_scope":"process"},…}
   ```

   The counter is process-lifetime and forgotten at a restart; the durable half of the promise is the
   **id span**, so an alert on `audit_gap` should record the span and a retention claim must not quote
   the counter.

## Lineage

These files are the forward correction of `docs/siem/collectors/` as authored on
the branch `feature/siem-collector-configs` (this fleet's product remote) at tip
`7bd5ddf93ddd25708b6c4b47675b5e41ddc7e669` (legs 1379, 1388, 1392) — a branch that carries real Logstash 9.0.4 and real fluentd 1.19.4 measurements and was never
merged to `dev`. Nothing measured there is re-typed as this leg's own finding: the absent-versus-empty
table, the duplicate face, the millisecond-resolution face, the three mis-typed-config behaviours, the
`ca_path`-not-`ca_cert_path` trap, the rename-both-sides silent class, and the TLS-band asymmetry are
their readings, cited by leg and sha. What this leg added is the wire contract re-derived from the shipped
sender at `06ba0a69` (which closed the question those legs left open: whether the product's own sender
produces the bytes a test emitter had been feeding them), the framing corrections that follow from it, the
relay stage, and the Splunk arm leg 1379 withheld. The instrument that shows one against the other, line
by line:

```bash
git diff 7bd5ddf93ddd25708b6c4b47675b5e41ddc7e669..ae50a1e4 -- docs/siem/collectors
```

## Deploy-time checklist

1. Replace the certificate paths. Logstash honours `${ENV}` defaults in its config; **fluentd does
   not expand them in a `.conf`** (measured at leg 1379 — the placeholder resolves as text), so those
   paths are literal and need editing or a config manager.
2. Point the *sender*-CA parameter at the CA that signed the certificate the **core** presents — since
   `iid 848` road B that is this core's **sender-issuing CA**, the one whose public half is
   `siem-sender-ca.crt` in the CA directory (`/var/lib/venya/ca` at the shipped path), bootstrapped by
   the product itself at the armed stream's first mint — the core mints the sender leaf it presents
   instead of being handed a pair, and the anchor admits the sender family and nothing else. Copy that
   public half to the collector; no private half moves, and there is no sender key on the core to copy.

   **The road is a command, run on the core:**

   ```bash
   # on the core — prints the PEM, or writes it with -o
   sudo venya admin export-sender-ca-cert -o /secure/sender-ca.pem
   # then copy that file to the collector, and compare the fingerprint on both ends
   openssl x509 -noout -fingerprint -sha256 -in /secure/sender-ca.pem
   openssl x509 -noout -fingerprint -sha256 -in /etc/fluent/certs/sender-ca.pem   # on the collector
   ```

   Two things worth knowing about that step. It is a read on the core host, not a download: the
   certificate file sits in the CA directory at `0644`, inside a directory that is `0700`, so the command
   needs root there (or the account that owns `/var/lib/venya/ca`) — a plain copy by a login user answers
   `Permission denied`, which is the directory behaving, not a broken install. And the fingerprint check
   is the point of the copy, not a courtesy: the two numbers agreeing is what makes the file you anchored
   on the bytes your core signed, rather than whatever arrived. Nothing here reaches the collector by
   itself, and no collector should fetch an anchor over the network — a pinned file is the design.

   A core that has never armed a SIEM stream has no sender CA to export yet, and the command says so: the
   product writes the pair the first time that stream mints a sender leaf.

   The leaf's CN is `siem-sender-g<N>`, its extended key
   usage is client authentication only, and it is valid 30 days, so the name you permit here is a family
   name with a generation number on it — read it off the running core with
   `openssl x509 -noout -subject -dates` at the descriptor the stream loads, not from this page.
   `ssl_certificate_authorities` (Logstash), `ca_path` (fluentd — measured trap: `ca_cert_path` is not
   read for peer verification and every legitimate sender gets refused), `rootCA` in the `[tcp-ssl:<port>]`
   stanza (Splunk — `inputs.conf` carries both faces of 9.4.0 and says which program speaks: the runtime
   daemon takes `rootCA` there with a deprecation warning that points at `server.conf/[sslConfig]`, while
   `splunk btool check --debug` calls that same accepted line invalid and asks for `sslRootCAPath`, which
   that stanza refuses and which `splunkd` then reads silently with no anchor in effect),
   `StreamDriver.CAFile` with `StreamDriver.AuthMode="x509/name"` on the relay's input and
   `StreamDriverCAFile` with `StreamDriverAuthMode="x509/name"` on its forward (the two objects spell the
   family differently).

   **Installed is not trusted.** A copy of the CA sitting in `/etc/ssl/certs`, inside an image, or in any
   consumer's own database does nothing for a program that was never pointed at it, and each collector here
   is its own consumer. Two shipped pages already say so, in opposite directions: `docs/installation.md`
   needs no `-k` on the core host, because `install-venya-core.sh` ran its `Venya CA installed to system
   trust store` step there; and the same page requires `VENYA_CA_CERT` at startup — fail-closed, in its
   words, because that CA is "not in the system trust store" — for a consumer that keeps its own trust
   database. A browser that keeps its own store decides the same way. So the answer to "is it trusted?" is
   never a listing of what is present. It is the refusals arriving on both sides: our sender's `certificate
   verify failed: self-signed certificate in certificate chain` for a collector its named anchor does not
   cover (§5), and the collector's refusal of a client that presents nothing (checklist step 4) — then a real
   batch counted at the collector (ticket 824).
3. **On the Splunk arm, move the trust anchor where the daemon says it lives.**
   [`splunk/server.conf.example`](splunk/server.conf.example) is the anchor as an **example**, and its
   name is why it is safe: `splunkd` never reads a file called `server.conf.example`, and you do not
   rename it over your instance's real `server.conf` either, because that file holds your
   admin and management-plane settings and this one holds a single line. Copy or merge its
   `[sslConfig]` `rootCA` setting into your instance's own `server.conf`, restart, and then either delete
   the `rootCA` line from `[tcp-ssl:6515]` in `inputs.conf` or keep it and know that the checker will
   call that per-port line invalid while the runtime takes it. An example nobody applies is not a
   configuration: the check that it worked is a client that presents no certificate being refused, and a
   real batch counted at the collector.
4. Confirm the listener is on **6514 over TLS** and that a client presenting nothing is refused. The
   last row of the table in §5 is that test, from the sender's side. On the Splunk arm, check that the SSL
   port opened at all: `splunkd` logs a refusal and carries on running.
5. **Create the index `splunk/inputs.conf` names.** `index = venya_audit` is a destination, not a
   declaration, and an undeclared index does not exist: the events are discarded, one WARN line in
   `splunkd.log` is all you get, and a search over the index returns nothing. `splunk/indexes.conf`
   declares `venya_audit` for the file-based route; the Manager UI or `POST /services/data/indexes` does
   the same, and either route wants a restart and a count before you believe it. At leg 1748 this file
   booted clean and the six rows of one batch counted in, so the count you print should be split by
   `_indextime` — the index is cumulative, and a bare number describes somebody else's send as well.
6. **Size the frame bound deliberately** — fluentd `message_length_limit`, Splunk `TRUNCATE`, rsyslog
   `global(maxMessageSize)` — from the widest event your deployment can produce, not from a default. The
   measured serialisations are in "The frame, byte-shaped", and the rsyslog parameter is one this set
   did not name at all until the leg 1685 run.
7. Wire the dead-letter destination and both alert QUERIES into something that pages — on Splunk that
   means creating each one as a saved search first, because `props.conf` holds no alert object to enable
   (see the `splunk/props.conf` row above). An alert nobody receives
   is documentation, and the silent class in §4 cannot be caught any other way.
8. Do not "temporarily" set any of these to accept anonymous or unverified peers: `insecure` (fluentd),
   `ssl_client_authentication => "none"` (Logstash), `requireClientCert = false` (Splunk),
   `StreamDriver.AuthMode="anon"` (rsyslog). Each is a documented knob; none is a Venya audit input.
9. Pin versions when you upgrade. The Logstash option names in these files are input-tcp 7.x; the 6.x
   spellings (`ssl_enable`, `ssl_cert`, `ssl_verify`) are obsolete there and the instance refuses them
   by name. The fluentd framing parameter arrived in 1.3.0. The Splunk names are 9.4.0's, and that build
   disagrees with the reference page about two of them — see `splunk/inputs.conf`.

## What this directory does not promise

* **What has been started since those corrections, and what has not.** Leg 1685 did put the shipped
  sender's frames in front of real collectors on a guest — fluentd 1.19.4 took them on its own
  octet-count listener, Logstash 9.0.4 took them behind the real rsyslog relay, and a Splunk 9.4.0 input
  accepted the session and then discarded the events — so the wire contract in "The frame, byte-shaped"
  is no longer an unexercised claim. Leg 1748 started the corrected Splunk bytes and got the cell 1685
  never did: `splunkd` booted with `splunk/indexes.conf` in place, `[tcp-ssl:6515]` opened on the
  corrected keys, and one batch was counted into `venya_audit` — 6 rows at that run's own `_indextime`
  beside 1685's 6, every row `sourcetype=venya:siem:audit`. Leg 1835 then closed the **relay** question
  this page used to keep open: the committed `relay-rsyslog.conf` parameter lines were started on the
  guest — this file and the staged one differ in comment text only — and carried a batch end to end,
  `lines_offered=6 send_lines_returned=6`, with six envelope headers counted in the collector's new hot
  bucket `hot_v1_2` and ids 1-6 arriving as whole JSON. That number is a `rawdata/0` census taken as a
  before-and-after bucket delta, not an interactive `| stats count` — the two faces are different claims
  and leg 1748 had taken only the cumulative search face, so this run's number describes its own batch
  and nothing older. So "validated but not forwarded" is no longer a fair
  disclaimer, and what replaces it is narrower: that same run measured what the hop does with a count
  that lies, and an over-declared count is absorbed there without a log line (item 7 above), so the
  check an operator owes is the `venya_event.id` + `venya_event.timestamp` census, not a start.
* **What is still not proven about the two alert queries: that they dispatch.** They are queries in
  comments, not alert objects — `props.conf` cannot hold an alert on this build (see the table row
  above), and no `savedsearches.conf` ships here. Leg 1835 put both searches from `splunk/props.conf`
  in as on-disk `savedsearches.conf` stanzas on the guest and the
  engine read them completely — `btool savedsearches list --debug` prints the schedule, the `logevent`
  action and the search line verbatim, with no complaint left about those keys in the staged file — and it
  fed both
  trigger-data faces into the same index the searches read: three `audit_gap` rows and three
  envelope-valid non-JSON rows, counted in a hot bucket, so the condition each alert is written to catch
  was present. The dispatch face did not follow. No dispatch line for either saved search appeared in
  `splunkd.log` across at least three cron minutes per boot, no `search_state` entry, no `search_name`
  events in any bucket. On this build an on-disk stanza is read but never scheduler-registered unless the
  saved search is created through the REST or Manager-UI path, which needs the Splunk admin credential a
  lane cannot derive. So: read, fed, not registered, not observed firing. Create them through the UI or
  `POST /services/saved/searches` and check `dispatch` for yourself before you count on either page.
  The measurement this section describes is the run that produced the findings, not a
  proof of the fix.
* **No gap visibility you have to infer.** `audit_gap` and `audit_suppressed` are on the wire by
  ruling, and the sender that calls them has no caller in the tree yet (`R-2962` settled the seam and
  built nothing) — so `docs/controls.md` still says nothing ships, and this directory changes no
  shipping claim.
* **No exactly-once, and no delivery proof from a send count** (`R-2942` cl.5, `R-2958` cl.1).
* **No deduplication, retention, or alert design.** This directory does not deduplicate: each example
  forwards what arrives, so every repeat reaches your index as its own record, and that is deliberate — a
  collector that quietly dropped records would be indistinguishable from a broken pipeline. What you add is
  a rule on the receiving side, keyed on the (`id`, `timestamp`) pair named in
  [`../../siem-audit-stream-schema.md`](../../siem-audit-stream-schema.md) §4 — the pair, because the id is
  unique within one database incarnation and a restore or a re-anchor restarts that sequence.
