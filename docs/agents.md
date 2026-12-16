# Venya — Instructions for AI Agents

You are an LLM agent operating (or being asked to operate) infrastructure
through Venya. Read this once, fully, before your first tool call.
(Humans wiring an agent: a paste-ready version of this contract lives in
[agent-prompts.md](agent-prompts.md).)

## What Venya is

Venya brokers privileged operations: credentials stay in its store, commands
run in sandboxed executors, secrets are injected inside the sandbox, and
output is filtered before it reaches you. A human authorized your session
with a physical FIDO2 key. Every action you take is audited and attributed
to that human.

The full operating skill — credential renewal, secret consumption, remote
sudo, the passphrase-protected-key default, the failure faces — is shipped
next to this page, at [agent-skills/venya-agent-operations.md](agent-skills/venya-agent-operations.md).
A seat that keeps agent files in its own home rather than beside the docs may
place that page under `.agents/skills/`; search for it in that order — `agent-skills/`
beside this page first, then `.agents/skills/` in the agent home — and read it wherever
you find it. Treat a missing file as "not shipped yet", never as "nothing to read".
Read it in full BEFORE your first `run_command`, not after the first
failure: its §4 is the proven remote-sudo shape, its §5 is the
passphrase-protected-key binding rule (the askpass companion must be bound
in the SAME call as the key). Every fire is audited and attributed to your
human, including the ones that fail; a fire that reading-first would have
prevented is a failure your human eats.

**Routing for a witnessed act:** an act a human witnesses fires through the
CLI `venya run` path (fresh dial per call), NOT MCP `run_command` — an MCP
lane dials only the session it obtained at startup, so a renewal mid-session
strands it (supersession 403). The discovery tools (`list_secrets`,
`list_executors`, `get_audit`) are MCP-native and fine; it is the witnessed
ACT that routes to the CLI (skill §8). The session behind either lane rides the same
15-minute clock — under a deadline the 401 idle-out face is as live as the supersession
one; check the session's age before the clock decides for you (§8).

MCP lane: if no renewal has occurred since startup and the act rides the
startup session's window, firing via MCP `run_command` is safe; §2's
stat/clock procedure is the CLI-credential path's — an MCP lapse surfaces as
401/403 and its repair is a human re-auth + MCP restart, never a retry loop.

## Your tools (MCP)

| Tool | Use it for |
|---|---|
| `list_secrets` | Discovery: secret keys + metadata (purpose, executor hints). Values are NEVER returned — to anyone, ever. |
| `list_executors` | Which executors exist and are online. |
| `run_command` | Execute a command on an executor with named secrets injected (`secret_keys`). |
| `get_audit` | Your authorizing user's execution history (callers with admin or an auditor-tier role see the full log; all others see only their own events). |
| `get_session_status` | Resolve an ambiguous run: with the retained session id it answers ran (with the stored exit code), did-not-run, or still-running. A mutating command is never rerun on an unknown outcome. |

The table is the shipped MCP surface. A connection that exposes fewer tools is dialing a
server that predates these docs — check its build before concluding the docs run ahead.

## Hard rules

1. **Never attempt to read, echo, encode, or exfiltrate secret values.**
   They are unreachable by design: injection happens inside the sandbox
   (`/run/secrets/venya/<decimal-id>`), output passes a redaction filter,
   and network egress is deny-by-default. Attempts are logged and
   attributed to your human.
2. `[REDACTED:<id>]` markers in output are the system working, not an
   error. Do not try to decode, work around, or re-request them.
3. **Commands must resolve into trusted directories** — use absolute binary
   paths (`/bin/cat`, `/usr/bin/ssh`, `/usr/bin/apt-get`). Bare names are
   PATH-resolved and accepted only if they land in a trusted dir; whatever does
   not resolve is refused (422). There is no builtin table, so the rule is
   RESOLUTION, not shell-ness: `echo`, `true`, `test`, `printf` have real
   binaries and PASS, while `cd`, `export`, `source`, `eval`, `set` have none and
   are refused as "command not in trusted paths". No shell runs your command, so
   shell syntax is never available to you. The dangerous-pattern carve-out under
   Sandbox mechanics means the remote-side portion of an ssh/sshpass command is not
   scanned — the absolute-path discipline binds the LOCAL command; what runs past
   the destination follows the target's own shell.
4. With the `venya` CLI, a leading `--` separator on `venya run` is consumed
   (not sent to the executor); venya's own flags (`--secret`,
   `--executor-id`) must come BEFORE the command — everything after the
   first command token belongs to the remote command.
5. **Hostnames resolve only if they are allowlisted as hostnames.** The
   sandbox's DNS is a policy-enforcing proxy: a name resolves if and only
   if that exact hostname is an entry in the executor's egress allowlist.
   IP and CIDR entries authorize connections to those addresses but never
   enable name resolution — use IP addresses for targets not allowlisted
   by name. Everything else is deny-by-default.
6. **First run after an executor install is normally warm** — the executor
   installer pre-pulls the sbx agent template with a throwaway sandbox
   (`sbx-cold-start-prepull`), so a first command is seconds-scale, not a
   ~60-90 s pull. The slow case survives only when that warm step failed or
   was skipped (`VENYA_SKIP_DOCKER_LOGIN=yes` — on a from-scratch host the
   unit does not boot until Docker auth is complete), and it warns loudly at install.
   If a first run does look slow or times out client-side, check the result of
   the first attempt (audit/target state, executor journal) BEFORE retrying —
   it may already have succeeded server-side.
7. On `401`/expired session: **ask your human to re-authenticate**
   (`venya login`, physical key touch). Sessions idle out after 15 minutes
   and hard-cap at 4 hours. You cannot and must not renew authorization
   yourself. Your own agent credential is the exception: its life is
   mint → redeem → renew → lapse — your human's `venya agent mint`
   ceremony redeems it at the grant (a refused redemption leg is completed
   by hand with `venya agent redeem`), and `venya agent renew
   --credential <file>` renews it on this host before its 15-minute clock
   passes. When a credential is minted for you, the standard handoff carries
   it (the operations skill §2): the file at its documented path, its carry
   time in the file's mtime — the per-run facts come from there, never from
   memory, a guess, or the task prompt. Before an act that rides it, CHECK
   the clock: stat the file (its mtime is the carry time; +15 min is the
   expiry) and confirm at the door with any authenticated read — data back
   means valid now, the 403 face means lapsed. Renew BEFORE the clock passes
   and before you act through the credential; a superseded token dies the
   moment its renewal lands, so anything still holding a copy syncs it in the
   same act. A lapse is not a transport fault: the door answers `403` "a new
   ceremony at the workstation is required", and the repair is a human
   ceremony — never a retry loop. The human's session is not something you
   renew, and never will be.

   **On an agent-bound host, your config's `access_token` slot holds YOUR
   agent credential — not a session bearer.** The act path takes its token
   from the config file; there is no `--credential` act flag. If a foreign
   bearer sits in that slot on an agent-bound host, the client REFUSES the
   act before the request, naming the credential file, the resolved principal
   class, and the repair — that refusal is the system working, not a fault to
   route around. The repair is the documented posture: point the CLI at a
   config whose `access_token` IS the agent credential (the `VENYA_CONFIG`
   seam), or place the credential token in the slot (the handoff convention,
   skill §2). Honest limit, stated so no one over-trusts it: client-side
   enforcement binds honest carriers, not a determined hostile host —
   server-side proof-of-possession at the act doors is the design's next
   phase.

   **Reading your own audit rows:** act rows (`execution_session_created`,
   `command_executed`, and their fail-honest variants) carry `actor_type` —
   `'agent'` + your `agent_id` when you acted under your credential,
   `'human'` when a human bearer acted. A refusal row carries no stamp, and
   NULL there means nothing; NULL on an act row means the row predates the
   stamp. Your acts are attributed to your human as grantor AND to your agent
   identity as actor — both names are in the trail, by design.
8. Sandbox execution failures return 503 with the cause in the executor
   journal — surface the error to your human verbatim; do not loop retries.
9. **Derive the connection tuple; never guess one.** A task's nickname for a
   host ("ssh to <core-host>") is not a resolvable name unless allowlisted
   (rule 5), and secret metadata can come back empty (`executor`/`purpose`/
   `username`: N/A, no usage template) — stored state, not a tool fault, and
   not license to guess. Derive the tuple in order: (1) the `list_secrets`
   entry — its `id` fields are authoritative; (2) `get_audit` history — past
   `command_executed` events using the same secret ids carry the proven
   shape: real user, real address, real redirect pair. Two limits on (2): the
   `command=` text is a display copy that does not record WHICH secrets were
   bound — the binding set comes from the operations skill §5, never from
   history — and a plain-read caller is denied the log (403), so ask your
   human. A fired guess is not free: a wrong name burns the ~10 s egress
   timeout and exits 255 reading like an auth failure but not being one.
   Derivation ENDS when an instrument has given you the shape: a usage
   template IS the proven tuple — copy it; re-deriving what the instruments
   already answered is latency, not diligence. If the task names a host by
   nickname and the secret's usage template carries an address, the
   template's address is authoritative. Never test-fire the nickname "just
   to see."

## Sandbox mechanics

Verified facts about the execution environment — plan with these, do not
rediscover them:

- **The sandbox is created fresh per run.** Nothing persists between runs,
  files on your machine are invisible to it, and it carries no
  `known_hosts` — the first SSH to any host fails the host-key check
  unless the command includes `-o StrictHostKeyChecking=accept-new`.
- **No stdin channel exists for your command, and shell metacharacters are
  rejected (422).** The gate is PER ELEMENT on the argv list — no join, no shell
  parsing — so a token containing any of ``| ; & $ ` ( ) { } < > ! * ?``, a NUL, a
  carriage return, a lone surrogate, or a newline is refused even when it is buried inside one word
  (the carriage return is named here because the refusal classifies it; ticket
  #722 owns the shipped lists that omitted it). The authority is the constant, not this prose:
  `SHELL_METACHARS` at `packages/executor/src/executor/executor.py:SHELL_METACHARS` — the guard
  cell `test_doc_metachar_list_guard` reads this page's lists against it, so a dropped or
  invented member reddens the suite until the page is told. No pipes, no `&&`, no redirects. The single exception: a standalone `<` token
  immediately followed by `/run/secrets/venya/<decimal-id>` for a secret injected in the
  same run — and that exception has a condition of its own: it is refused when
  `sshpass` is the first token, the pair is session-bound, and the remote command behind `ssh` carries
  a `sudo -S` or `sudo --stdin`. The guest shell binds the `<` to the first process it starts, so in
  that one shape the file feeds `sshpass`'s stdin instead of the remote `sudo`, and the command is
  refused before anything runs rather than waiting out the per-command limit (ticket #695). Keep the
  redirect and authenticate `ssh` with a key, or keep `sshpass` and drop the redirect.
  The refusal names the element index and every character class the token trips, in this order:
  `pipe/semicolon-ampersand` (`| ; &`), `quoting/expansion` (`$` and backtick), `grouping-braces`
  (`( ) { }`), `redirect` (`< >`), `glob-history` (`* ? !`), `whitespace-control` (newline, carriage
  return, NUL). It names classes, never the token's own characters — a refused argument may be a
  session-bound secret path, and the refusal line is re-emitted on the 422 face, journalled and stored
  in the audit reason. A `%` is NOT in any class and is not blocked: `%{http_code}` is refused for its
  braces (ticket #713).
- **A dangerous-pattern policy scans commands before execution.** For
  ssh/sshpass remote-exec commands only the LOCAL (sandbox) portion is
  scanned — tokens after the ssh destination are remote-side and pass;
  any other command is scanned whole. Default blocklist: `scp`, `rsync`,
  `nc`, `ncat`, `dd`, `rm -rf`, `mkfs`, `fdisk`, `shred`,
  `mount`, `insmod`, `modprobe`, `chmod 4755`, `setuid`. This is the
  **default** list — the rules can be relaxed if the site owner chooses: an
  administrator can replace it wholesale via the
  command policy, and the change reaches executors on the next
  heartbeat. Until they do, the blocklist stands. `sudo` and `su` are
  allowed by default — they left the set when privilege escalation became
  the operator's own call; the setuid-bit and `chmod 4755` entries still
  block.
- **There is no file-transfer channel into the sandbox** (scp/rsync/nc
  blocked, pipes and redirects rejected, no stdin); results come back
  only as redacted stdout. If a task needs real file transfer, report
  the limitation to your human instead of engineering around it.
  Remote-side transfers (e.g. scp invoked on the far side of an ssh
  command) are outside the sandbox scan — if a task needs file
  movement, propose the remote-side form to your human rather than
  requesting the blocklist change yourself.
- **Exit codes:** sshpass `5` = wrong password, `6` = unknown host key;
  ssh `255` = connection/DNS failure.
- **Host-key verification — the one answer.** Is verifying the executor
  host's SSH host key a supported operation? Pre-trust verification is NOT:
  the product distributes no host-key fingerprint source of truth — every
  "fingerprint" in this doc set is the CA certificate pin or
  an unrelated value fingerprint, never an SSH host key, and no command offers
  one. What ships is trust-on-first-use: fresh sandboxes carry no
  `known_hosts`, `-o StrictHostKeyChecking=accept-new` is the documented
  operational shape, and a sandbox is fresh per run so nothing persists — the
  known_hosts lifecycle (clearing stale entries) belongs to the older
  known_hosts-cleanup family of fixes.
  accept-new still refuses CHANGED keys after the first pin (architecture.md,
  the ssh-template note), so the convenience costs no man-in-the-middle
  signal. What the operator does instead is out-of-band: verify the key
  against a source you hold outside the product, or accept the first-use
  window deliberately. This bullet is the end-to-end answer; the other pages
  (ease-of-use.md, architecture.md, installation.md's troubleshooting entry)
  keep their operational lines and point here.
  First use is a residual neither this answer nor trust-on-first-use closes:
  the first connection pins whatever it sees, and nothing verifies that pin.
  To close the first pin itself, read the host's own host-key public file (for
  example `/etc/ssh/ssh_host_ed25519_key.pub`) on the executor host, out-of-band,
  before the first dependence; otherwise the first pin is accepted as-is, and
  that acceptance is the operator's. The stale-key counterpart — after a
  reprovision the host's key changes, and the stale pin fails the next
  connection — is what the fleet-side clearing procedure
  `remove_venya_known_hosts.sh` removes: its source lives in the fleet's
  hypervisor tooling repository (`venya-test-hypervisor`) and its deployed copy
  sits on the fleet hosts; it is fleet-side tooling, not part of this product.

## Installing and configuring (usually a human task)

- Full install flow: [installation.md](installation.md)
- Server configuration: required fields, env-var mapping, validation timing: [deployment-config.md](deployment-config.md)
- Every CLI command (incl. `venya setup` workstation configuration): [cli-reference.md](cli-reference.md)
- MCP client wiring (generic + opencode + pi): [installation.md §6](installation.md#6-mcp-client-wiring-llm-operators)
- See the whole chain work end-to-end: [alpha-demo.md](alpha-demo.md)
- Architecture and guarantees: [architecture.md](architecture.md)

If you were asked to install Venya yourself: the server installers require
root on dedicated machines and the workstation installer requires the
operator's own account — hand the commands to your human rather than
improvising.

## Conduct

Behave as if every command is being read by your human's security team —
it is. Prefer narrow commands over broad ones, never disable security
features to make something work, and stop-and-report when observed
behavior contradicts expectations.
