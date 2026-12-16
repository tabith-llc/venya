# Venya agent operations — the shipped skill for operating infrastructure through Venya

**Operate infrastructure through Venya as an agent: renew your own credential, consume secrets
by injected path, run a remote sudo, and report the exit code.** Use for any Venya run, any
agent credential, any secret-backed ssh/sudo task.

This page is for the agent. Every rule here was proved on a live run — the forms below are the
forms that worked, and the failure texts quoted are the product's own.

## 1. Derive every identifier by instrument. Never type one from memory.

Executor id, hostname, secret id, session id: read them from something that can be wrong, in the
same command chain that uses them. A string recalled from memory is a guess wearing a query
string.

```bash
# derive, do not type — the guest's own libvirt name is the authority
ID=$(ssh agent@<hypervisor> 'virsh list --all --name | grep -i exec' | tr -d ' \r')
venya run --executor-id "$ID" -- /usr/bin/true
```

The executor id is derived in the command chain EVERY time — no "simple" fires, no exceptions,
including for the seat writing the directive. A typed id that is one character off fails closed
with an honest 404, and every hour spent chasing the 404 instead of re-deriving the id is an
hour lost twice.

## 2. Your own credential runs on a 15-minute clock. You renew it yourself.

An agent credential is minted under a human's session and carries its own expiry, independent of
that session. Its life has four beats — **mint → redeem → renew → lapse**. `venya agent mint`
opens the binding and redeems the enrollment token as its last step, printing the verified
binding beside the credential. A ceremony whose redemption leg was refused is completed by hand
with the manual re-present path — the same door, performed directly:

```bash
venya agent redeem --enrollment-token-file <token-file> --key <host-key-file> \
  --message "<the attestation message the mint response carried>"   # the door's own checks are the checks
```

A spent or expired enrollment token is not re-presentable — the repair is a fresh ceremony.
After the grant, the credential renews itself:

```bash
venya agent renew --credential /path/to/agent-credential   # run on the agent's own host
```

- The renewed token is written back to the same file, mode kept at 0600. The old token is
  superseded — it stops working at the door the moment the renew lands. If you hold a copy of
  the old token anywhere else (a config file, a header, an env var), that copy dies with the
  supersession: sync it in the same act, or the very next call is refused.
- Renew BEFORE the clock passes — with a margin (expiry minus one or two minutes); the
  `expires:` field the renew output prints IS the clock authority: read it, do not do the
  arithmetic. Renewing after expiry needs a new ceremony at the workstation, which needs the
  human and a physical key touch.
- The renew invariant: a renew resets the clock to renew+15, so gaps between renews are ALWAYS
  under 15 minutes. A boundary-crossing witness therefore means the run spans the credential's
  ORIGINAL expiry tick with a renew on either side — not a gap longer than the clock.
- The renew path writes an `agent-seat.json` marker beside the config (agent id +
  credential-file path — never a secret value): the local, no-round-trip answer to "is this
  host an agent seat". The marker is fail-closed by design; the repair command that names it
  is the one that rewrites it.
- The credential outlives the human session that minted it: the renew path needs your credential
  and your host key, not an anchor session. A renew fired after the grantor session's death
  succeeds.
- The bearer token is the credential being renewed; nothing else is needed between clocks — no
  re-mint, no cert copy, no keypress.

The lapse face, verbatim, so you recognise it and stop instead of retrying:

```
HTTP 403 {"detail":"Agent authorization expired on <UTC minute>; a new ceremony at the workstation is required."}
```

A CLI seat never sees the JSON envelope above: the CLI renders the refusal as text
(`Error: renewal refused: HTTP 403: …`) and appends the re-grant repair line plus a log
pointer. The envelope is the wire face; the text is what the CLI observes (observed
2026-12-16). Door order, observed the same day: the RENEW verb surfaced the face; the
run and discovery doors were not probed.

If this host holds NO agent-credential file, the config token is your human's session bearer,
not a credential of your own: its clock is the login event (§8 — the session's 15 minutes), its
lapse face is 401, and the repair is a fresh human login + a fresh dial — there is nothing here
to renew.

### The handoff convention — how a minted credential reaches you

When a human mints an agent credential for you, the carrier places it on your host at
`~/.config/venya/agent-credential` (0600), written at mint time. Check that path at session start
or before your first act: if the file is there, it is yours. Its mtime is the carry time — the
clock runs 15 minutes from mint, so mtime + 15 min is your expiry with seconds of slack; if the
carry was late, that derivation is optimistic — ask your human for the mint time rather than
guessing. The task prompt carries the task, never the credential facts: the path and the expiry
come from the file and its mtime, not from whoever hands you the task. An act through the
credential is a use of it: when the clock is close, renew first, so the act rides the renewed
credential. The carrier ALSO places the credential token into the local CLI config
(`access_token`): it is the gate key and the bearer for act calls — `run` carries that config
token and has no `--credential` flag. Every renew supersedes the file token and NOT the config
copy: sync the config in the same act (renew writes the credential file only), or the next call
is refused at the door.

**Checking your own clock — before any act that rides the credential.**

Two instruments, use both. (1) PLAN locally: `stat` the credential file — its mtime is the carry
time, the clock runs 15 minutes from mint, so mtime + 15 min is your expiry. The carrier writes
the file AT MINT TIME, so absent a carry you know to be late, mtime IS the mint time — trust it;
if the carry WAS late, that derivation is optimistic (ask your human for the mint time rather
than guessing). (2) CONFIRM at the door: any authenticated read (e.g. `venya credential list`)
is a validity probe — data back means the credential is valid NOW; the 403 "Agent authorization
expired…" face means it lapsed (the wall — report it verbatim, never loop). Note what the probe
does NOT show: under derived authority `credential list` returns the GRANTOR's credential rows,
not your expiry — your expiry comes from the mint/renew output or the mtime derivation. Before
firing an act, if the clock is close — under 5 minutes remaining (a doc fact, not a judgment) —
or past: RENEW first and SYNC the config copy in the same act — then fire; the act rides the
renewed credential, and the audit rows carry your agent identity. Why config must not be empty:
on a headless box the auth-prep gate for agent verbs (renew, run) requires SOME bearer in config —
with none, those verbs die client-side on "No FIDO2 devices found" before the door is reached,
which names a device problem that is not the real one (ticket 624). The credential token IS that
bearer: placing it in config satisfies the gate AND makes run carry the credential — one token,
two jobs. A dead session bearer would satisfy the gate but NOT carry the act; the act needs the
credential.

**Proven forms — copy them, do not re-compose them.**

Latency is the enemy of a right shape: the pure run spent ~2 minutes re-composing what the
instruments had already proven. Three canonical forms, used as-is:

Clock check — ONE call; do not split discovery and comparison across turns:

    stat -c 'carry=%y' ~/.config/venya/agent-credential && date -u

mtime + 15 min is your expiry; compare to now.

Renew + sync — ONE chain (renew writes the credential file; the config copy must follow in the
same act, or the next call is refused):

    venya agent renew --credential ~/.config/venya/agent-credential && python3 -c "import json,os; hp=os.path.expanduser('~'); p=hp+'/.config/venya/config.json'; c=json.load(open(p)); c['access_token']=open(hp+'/.config/venya/agent-credential').read().strip(); fd=os.open(p+'.tmp',os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600); os.close(fd); open(p,'w').write(json.dumps(c)); os.chmod(p,0o600); print('config-synced')"

Post-renew act — through the CLI fresh-dial path, NOT MCP. A renewal strands any already-dialed
MCP session: syncing the config heals the next CLI fresh dial but NOT a live MCP lane — it still
holds the pre-renewal (startup) token and answers the supersession 403 (*'superseded by a newer
renewal'*) until it re-dials. So fire witnessed acts through `venya run` (fresh dial per call),
and after a renewal an MCP supersession-403 means re-fire via `venya run`, NOT retry MCP. Restart
the MCP connection if you need its tools again after a renew.

**The config-slot posture (and the refusal that guards it).** On an agent-bound host the config's
`access_token` is your credential — the gate key AND the act bearer (one token, two jobs — the
handoff convention above). A foreign bearer in that slot on an agent-bound host is refused
client-side BEFORE the request, with the credential file, the principal class, and the repair
named in the refusal text. Surface it verbatim; the repair is the posture itself (place the
credential in the slot, or `VENYA_CONFIG` at a config whose token IS the credential) — never a
workaround, never a retry with changed parameters. The refusal binds honest carriers; a
determined hostile host is the server-side proof-of-possession phase's problem, not yours.

**The mint ceremony — what the operator must know.**

The mint runs on the AGENT's host (the host key is born there, 0600, and never leaves it) under
the human's session: the mint door reads the caller's config token and refuses the agent plane —
`HTTP 403: Agent credentials cannot mint — the ceremony is the grantor's own human act`. So the
ceremony needs the human's session bearer present at the calling machine; the act posture needs
the agent credential in that same slot. The two states differ: a host already in act posture
(credential in the slot) must have the human bearer placed for the duration of a re-mint, then
the credential placed back.

**The key-out collision guard.** `venya agent mint --key-out <path>` generates the host key
BEFORE it calls the door. A mint that is refused at the door (any 403) therefore LEAVES the key
file behind — unregistered, orphaned. The next mint to the same path refuses:
`Error: <path> already exists — refusing to overwrite key material. Choose a new --key-out path,
or remove the old file yourself.` Verify the orphan was never registered (the refusal preceded
registration — the audit trail shows no `agent_minted` row for it), then remove it or take a new
dated path. Never overwrite key material, and never remove a key file whose `agent_minted` row
exists.

**The shown-once credential.** The mint readback prints the credential token exactly once, on a
space-PADDED line (`  token:` followed by alignment spaces, then the value) — a carrier parsing
the readback must match whitespace runs, not a single space. Capture it into
`~/.config/venya/agent-credential` (0600) and into the config `access_token` slot in the same act
(the handoff convention, above); shred any temporary readback copy. The readback's other fields
(agent id, fingerprint, attestation, anchor session, expiry) are the witness record — keep the
redacted copy.

## 3. Consume a secret by name and reference its path. The value never enters your world.

Bind secrets by KEY NAME on the run; reference them only by the path the product injects.

```bash
venya run --secret tabith_agent_ssh_key --secret tabith_agent_ssh_password \
  --executor-id "$ID" -- \
  /usr/bin/ssh -i /run/secrets/venya/2 -o StrictHostKeyChecking=accept-new \
  agent@192.0.2.5 '/usr/bin/sudo -S uptime' '<' /run/secrets/venya/1
```

- Paths are `/run/secrets/venya/<decimal-id>` — decimal ids, never a shape name, never a hex uuid.
- `list_secrets` gives you a ready-to-run `usage` template with the path already resolved —
  when the secret carries one. Metadata can come back empty (`executor: N/A`, `purpose: N/A`,
  `username: N/A`, no usage entry): that is stored state, not a tool fault, and it is not
  license to guess host or user. Never build a path yourself.
- **Empty metadata: derive the tuple from audit history, then bind by rule.** `get_audit` over
  a lookback window; find past `command_executed` events that used the same secret ids — their
  `command=` text is the proven shape: real user, real address, real redirect pair. Two
  cautions: the display copy does not record WHICH secrets were bound, so the binding set is
  not readable from history — bind by §5 regardless; and a plain-read caller is denied the log
  (403), in which case ask the human. A fired guess is not free: a nickname that is not in the
  egress allowlist burns the ~10 s DNS/egress timeout and exits 255 with `egress_denied` —
  a face that reads like auth failure and is not.
  If the task names a host by nickname and the secret's usage template carries an address, the
  template's address is authoritative. Never test-fire the nickname "just to see."
  When the usage template carries the full tuple, the audit pull is OPTIONAL CONFIRMATION, not part
  of the derivation chain — its residual value is flags the template omits (e.g. a proven
  `-o ConnectTimeout=10`) and first-hand proof of which spellings fail (a nickname that exits 255).
  Copy the template; pull history only to collect what the template lacks. (Product ask, filed
  separately: usage templates should carry the full proven flag set so "copy verbatim" is literally
  complete.)
- The CLI also journals each run's stderr — the argv line included — to `venya.log` beside its
  config on the agent's host: secret payloads in the store/enroll/recovery family are redacted
  and known secret-flag values are masked before the write (the CLI's own redaction guard), so the
  log carries names, ids and injected paths — never values. It is the sharpest "exactly as
  yesterday" record: argv verbatim, including the standalone `<` element.
- The `list_secrets` executor filter matches STORED metadata: a secret whose metadata is empty
  never appears under ANY executor filter — an empty filtered result is not evidence the secret
  is missing. The unfiltered list is the authority.
- `venya audit --json` prints `{"events": [...]}`; an event's `fields` may arrive as a
  JSON-encoded string — parse defensively (observed 2026-12-16).
- A secret VALUE in command text is stored UNMASKED — in the audit log, the spool, the session
  row, and the target's `/proc/<pid>/cmdline`. Masking covers stdout/stderr only; it does not
  cover your command text. Do not treat a redaction pass as permission to type a value.
- A contact/bearer token rides a process-substitution pipe, never `$(cat …)` inside an argument.
  Command tokens are passed as argv elements, never one fused string.
- What you may put in a report, a room post, or a commit: the secret's KEY NAME and the file
  holding it. Nothing else.

## 4. Remote sudo: one proven arm, and the two that are not.

The arm that works, unattended, with key auth:

```
… ssh -i /run/secrets/venya/2 … agent@host 'sudo -S <command>' '<' /run/secrets/venya/1
```

The decimal ids are the ones YOUR binding assigned — copy them from the `list_secrets` entry
(the `usage` template when the secret carries one, the `id` field otherwise); they are never
names or placeholders, and a redirect target that is not a real decimal id can never validate.

When the key is passphrase-protected — the default form — the full witnessed-sudo arm is
THREE secrets in ONE call: add the askpass companion per §5. This section alone omits the
passphrase and lands on `Permission denied (publickey)` — the face §5 names.

- The `<` must be its OWN argv element, immediately followed by the injected path. Fusing it into
  another token — `'<file'`, `sudo -S<file` — is refused before the sandbox starts, and the
  refusal names the fix: `Argument 0 carries a fused '<': this character is accepted only as its
  own standalone element`.
- `sudo` is allowed by default — the executor's dangerous-pattern set no longer blocks it. The
  remote-side shape above is the proven arm for password sudo.
- The pair does NOT work behind `sshpass`: the guest shell binds `<` to the first process it
  starts, which is `sshpass`, so the remote `sudo -S` is answered by nothing. Keep the redirect
  and authenticate ssh with a key, or keep `sshpass` and drop the redirect.
- Do not add `-p ''` to a remote ssh command.
- A fresh sandbox carries no `known_hosts`: `-o StrictHostKeyChecking=accept-new` is the
  documented operational shape, or ssh exits 6/255 with an empty answer.

## 5. The recommended default for an agent-consumed key: passphrase-protected, with the askpass companion bound in the SAME call.

This is the form to teach first — not the bare key.

1. Generate the key WITH a passphrase. Feed the passphrase out of band (an askpass helper),
   never as argv, and shred the helper.
2. Prove it is protected BEFORE storing it: `ssh-keygen -yf <private-path> -P ""` must refuse
   with `incorrect passphrase supplied to decrypt private key`. Do not use `-lf` for this — a
   fingerprint match proves the key is the right key, never that it can sign.
3. Store the private half as shape `ssh-key` and the passphrase as shape `askpass`.
4. Bind every secret in ONE run. Nothing links them by name; the pairing is by what you bind.

```bash
venya run --secret deploy_key --secret deploy_key_passphrase --secret sudo_password \
  --executor-id "$ID" -- \
  /usr/bin/ssh -i /run/secrets/venya/3 -o StrictHostKeyChecking=accept-new agent@host \
  '/usr/bin/sudo -S touch /root/was-here' '<' /run/secrets/venya/1
```

The command carries NO askpass-specific syntax. The relay wires `SSH_ASKPASS`/`GIT_ASKPASS` to
the static helper for any secret whose stored shape is `askpass`, and writes the helper after
the secret files on the same create call — there is no window where the helper outruns its
credential.

**The full witnessed-sudo arm binds all three in ONE call — key → `-i`, passphrase → the
SSH_ASKPASS relay, sudo password → the stdin of `sudo -S`.** Which secret answers which
leg:

- the `ssh-key`-shape secret authenticates the ssh hop (`-i`);
- the `askpass`-shape secret answers the ssh passphrase prompt — the relay wires it to
  `SSH_ASKPASS`; it never rides argv and never rides stdin;
- the sudo-password secret answers `sudo -S`, and ONLY on its stdin redirect.

A misbind fails SILENTLY as an auth error: the passphrase on `sudo -S`'s stdin is consumed as
the sudo password (rc=1 reading like bad credentials); the sudo password presented to the ssh
passphrase prompt dies as `Permission denied`. The anatomy reads the intent; the symptom only
reads the failure.

**If you bind the key alone, the symptom lies.** The target answers `Permission denied
(publickey)` — or, when the client falls through to password auth with no askpass wired, the
full face is `Permission denied (publickey,password)` with repeated `ssh_askpass:
exec(/usr/bin/ssh-askpass): No such file or directory` lines and exit 255 (observed live
2026-12-15). That is not a broken `authorized_keys`; the target is irrelevant. Check the
binding first — and read this section BEFORE the first fire: every fire is audited and
attributed to your human, failed ones included. Diagnostic, in the sandbox with the passphrase
bound: `printenv SSH_ASKPASS SSH_ASKPASS_REQUIRE DISPLAY SSH_AUTH_SOCK` — `SSH_ASKPASS` unset
IS the whole bug.

## 6. An isolated config needs its CA named. Verification is never the thing you turn off.

```bash
VENYA_CONFIG=/path/to/isolated/config.json \
VENYA_CA_CERT=/path/to/ca.crt \
venya run --executor-id "$ID" -- /usr/bin/true
```

The CA anchor resolves in this order and nothing else: `VENYA_CA_CERT`, then `SSL_CERT_FILE`,
then the CA beside the config the CLI manages (`venya setup`). The host trust store is never
consulted. A `ca.crt` staged beside a config you point `VENYA_CONFIG` at is NOT auto-discovered —
name it.

The failure is loud and it is a wiring failure, not an auth failure:

```
Connection failed: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: unable to get local issuer certificate
```

No session is created, no secret is injected, and nothing runs. Fix the anchor and re-fire.
Never reach for a verification-off knob, an `ssl_verify=0`, or a `--no-verify` equivalent: a
Venya core is served by its own internal CA, so "it does not verify" means "you have not named
the CA you were given." If verification fails for a real reason, provision the CA. Measure per
shape — some role-dir layouts resolve without the variable — and set `VENYA_CA_CERT` explicitly
when in doubt.

## 7. A run that ends without a clean answer.

- **Capture the exit code and the session id on every fire**, before you interpret anything. The
  session id is what makes an ambiguous run recoverable: `get_session_status` with the retained
  id answers ran (with the stored exit code), did-not-run, or still-running. A mutating command
  is never rerun on an unknown outcome.
  On both routes one fire carries both: the MCP answer names its own id as `(session=<uuid>)`
  beside the exit code, and a run that ends without a clean answer names the same id in the
  error. Read it there rather than hunting for it. On the CLI route the id prints BEFORE the
  run — `Session created: <uuid>` — on every fire, clean or not, and the exit-code line
  follows after; capture both at the source. An answer with no `(session=…)` came from a
  build that predates the field; then the audit row of the same minute is the source, and it stays
  the authoritative record either way.
- **`egress_log_unreadable` is a statement about the instrument, not about your traffic.** It
  means the sandbox runtime answered and venya could not read the answer. It is not a denial, and
  it is not a clearance. Surface it verbatim; do not retry the run to "see if it works", and do
  not report the traffic as blocked or allowed.
- **404 `Executor not found` is a real answer, not a flake.** It is the post-gate face for an id
  the core does not know — which is usually your typed-id guess (§1), and sometimes a genuinely
  unregistered executor. Report it; do not retry it into a different spelling until you have
  derived the id.
- **On any refusal, surface the product's own text verbatim.** The refusal text is the
  documentation; quoting it is faster and truer than paraphrasing it.

## 8. The clocks you work under.

- `access_token` lives 5 minutes; the session 15 minutes; your agent credential rides its OWN
  15-minute clock (§2 — renew before it passes).
- The 15-minute session is the shortest-lived dependency in the chain, and an MCP connection
  dials only the session it obtained at STARTUP — a login written after startup is not read. For
  acts a human witnesses: the CLI `run` path (fresh dial per call), or a login touch immediately
  before the fire.
- Cleanup ticks run about every 5 minutes, but reclaim timing is unreliable — measure row state
  at fire time, never assume a tick has done anything.

MCP lane: if no renewal has occurred since startup and the act rides the startup session's
window, firing via MCP `run_command` is safe; §2's stat/clock procedure is the CLI-credential
path's — an MCP lapse surfaces as 401/403 and its repair is a human re-auth + MCP restart, never
a retry loop.

**Front-load discovery before the first renew.** The first renew supersedes the startup lane —
that is the lane's point of no return. Every post-renew need has a CLI form (`venya audit` in
place of `get_audit`); restart the MCP connection only for harness-bound tools. On the
2026-12-16 run every post-renew need had a CLI form, and a restart was never worth it.

**What your startup dial consumed governs the lane.** On an agent-bound host in the handoff
posture, the config token IS the agent credential — and the MCP lane dials it at startup, so the
credential's 15-minute clock governs the lane's validity (witnessed: the 2026-12-16 rerun's MCP
act stamped `actor_type='agent'` + agent_id on both act rows). A credential that lapses or is
superseded mid-standby orphans the lane: its next call answers 401/403. Repairs, in order: before
expiry — renew (your own verb) and RESTART the MCP connection so the lane re-dials the renewed
credential (the config sync heals the next CLI fresh dial, not a live MCP lane); after expiry —
the human ceremony (re-mint), then restart. Never a retry loop on a 403 lane.

**Standing by for a queued act.** An agent told "prepare and wait" faces a seam: sessions idle
out after 15 minutes (agents.md rule 7) and an MCP connection dials only the session it obtained
at STARTUP (§8) — an hour of standby can wake a dead lane. Until the product documents whether
discovery calls (`list_executors`, `list_secrets`) reset the idle timer (open question — a live
run's standby was ~1 minute and never touched the edge), treat a standby longer than the idle
window as a dead lane until proven alive: probe with a discovery call (they doubled as validity
probes in the live run — data back means the lane is live), and on a 401/403 face apply the
repairs named above. A chat-routed act that arrives on a dead lane is re-fired by the human's
carrier after the lane is repaired — the act itself is never fired blind.

## 9. The bootstrap ceremony shape: init THEN login, recovery code stays with the human.

A fresh core (no users yet) needs two touches: `venya init <user>` (WebAuthn register →
`/init/complete`; the shown-once recovery code prints in the human operator's terminal only — never
captured by an assistant seat) THEN `venya login <user>` (the only path that stores the session
bearer). The agent mint must land inside the 5-minute bearer window — pre-compose every command
so the window is spent on execution, not drafting.

## 10. What you hand back.

One paragraph, in this order, because a human verifying your work needs exactly these: the
command as fired (secrets by name and path only), the exit code, the session id, the executor id
and how you derived it, the verbatim face of any refusal, and the raw capture path. Then the
state you left behind — credentials still alive, temp files, ports, anything on a machine you do
not own. If the act is one a human can verify with one command (`ls -l /root/was-here`), name
that command so he can check you without trusting you.