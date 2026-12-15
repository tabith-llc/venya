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
- Renew BEFORE the clock passes. Renewing after expiry needs a new ceremony at the workstation,
  which needs the human and a physical key touch.
- The credential outlives the human session that minted it: the renew path needs your credential
  and your host key, not an anchor session. A renew fired after the grantor session's death
  succeeds.
- The bearer token is the credential being renewed; nothing else is needed between clocks — no
  re-mint, no cert copy, no keypress.

The lapse face, verbatim, so you recognise it and stop instead of retrying:

```
HTTP 403 {"detail":"Agent authorization expired on <UTC minute>; a new ceremony at the workstation is required."}
```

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
4. Bind BOTH in one run. Nothing links them by name; the pairing is by what you bind.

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