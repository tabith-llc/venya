# Venya FAQ

Expanded answers; the short forms live in the [README](../README.md).

## Product

**What is Venya, in one sentence?**
A secrets broker for humans and AI agents: credentials stay in the store,
commands that need them run in sandboxed executors, and everything is
FIDO2-authorized and audited.

**Does Venya replace SSH or my secrets manager?**
No. Executors still reach targets over SSH with real credentials — the
difference is that those credentials live in Venya, are injected per-command
inside a sandbox, and are never revealed to the operator or the LLM. Venya
replaces the *workflow* of handing credentials to people and agents.

**Who is it for?**
Teams letting AI coding agents (Claude Code, Cursor, any MCP client) touch
real infrastructure, and teams in regulated environments that need
per-command attribution. See the README's "Who Is Venya For?".

## Security

**Can the AI agent extract secrets by crafting clever commands?**
The agent never receives plaintext: wrapped material routes server →
executor, is unwrapped host-side by the executor daemon into a per-session
tmpfs file, and is exposed inside the sbx sandbox at
`/run/secrets/venya/<decimal-id>`; all stdout/stderr pass a Rust redaction
filter that replaces secret material with `[REDACTED:...]` before it
returns. A command that `cat`s the secret demonstrates the filter, not a
bypass (see the [alpha demo](alpha-demo.md)). Exfiltration over the network
is blocked by deny-by-default egress allowlisting.

**What if the agent goes rogue?**
Three layers: egress control (nothing leaves except allowlisted
destinations), session caps (15-minute idle window, 4-hour hard cap,
5-minute tokens — an agent cannot renew a human's authorization), and the
audit trail (every command attributed to the FIDO2-authenticated human who
authorized the session).

**Is the redaction filter bypassable via encodings?**
The filter matches secret byte patterns in command output; the sentinel
wrapping and per-session hash registry cover the injected values themselves.
This is defense that assumes the sandbox boundary holds — which is why
egress is deny-by-default and the executor runs seccomp-confined without
CAP_IPC_LOCK.

**How are executors authenticated?**
X.509 client certificates issued by the core at enrollment (single-use
bootstrap token, stored hashed, ~30-minute TTL). Rotation supported;
revocation propagates via the executor's revocation-list polling (executor plane — admin revocations
are witnessed per `docs/cert-rotation-runbook.md` §4; the served CRL is not an admin instrument). The core
dials executors' relay listeners over mTLS with a CN-allowlisted
relay client certificate — fail-closed in both directions.

**What happens if the core is compromised?**
Secrets are envelope-encrypted at rest (KEK-wrapped DEK); the Admin CA key
is encrypted at rest; executors hold no plaintext between executions
(tmpfs, zeroed after each run). CA-key backup uses Shamir splitting
(`venya admin split-ca-key`) so no single backup artifact reconstructs the
key.

## Authentication

**Which security keys work?**
Any FIDO2/WebAuthn USB HID key. YubiKey and TrustKey devices are the tested
references. Non-root key access on Linux may need a udev rule — the
workstation installer prints the exact commands if your user cannot reach
`/dev/hidraw*`.

**Can I use passwords or TOTP?**
No. There is no password pathway for humans — that is the point. Lost key:
the first admin has a one-time recovery code (printed once at `venya init`);
all other users are restored by admin re-enrollment
(`venya admin re-enroll <user>`).

**Why do sessions expire so aggressively?**
Because an LLM client holds the session token. Short idle windows and a hard
4-hour cap bound what a compromised or runaway client can do; re-authorization
always means a human touching a physical key.

**My admin credential expired mid-session — what do I do?**
The refusal names the command: `venya admin cert renew`. It mints a fresh
admin certificate on a login session plus one security-key ceremony, never the
expired credential. Whether your session counts as an interactive desktop for
that ceremony is answered under "What platforms are supported?" below; the
Windows check-and-renew path in full, step by step, is
[win11-admin-cert.md](win11-admin-cert.md); what the renewed pair can serve
today is stated once in the [rotation runbook](cert-rotation-runbook.md). Flags:
[cli-reference.md](cli-reference.md).

## Deployment

**What platforms are supported?**
Ubuntu 26.04 LTS is the tested target for core and executor. Ubuntu 24.04 is no longer a supported
server/executor platform. Workstation CLI:
Linux and macOS (install-venya-cli.sh), and Windows 10 1903+/11
(install-venya-cli.ps1, machine-wide, admin-run for the install only — daily
use is unelevated; FIDO2 ceremonies go through the Windows platform API and
need an interactive desktop session — a remote SSH/WinRM session is not one,
so ceremonies are typed at the machine's own console).
Python 3.14 is pinned and provisioned automatically — you do not install it.

**Can Venya run air-gapped?**
Not in beta1 — air-gapped installation is marked **coming soon**; beta7 is
the planned carrying release, and the install-time mechanism work is in
progress. Beta1's installers fetch toolchains and
packages at install time, so a beta1 install needs internet. A local
mirror procedure exists for beta sites — contact info@tabith.com.

**Does Venya install anything on my target hosts?**
Nothing. Targets are reached over SSH from executors, exactly as an operator
would.

**How does it scale?**
Executors scale horizontally (independent daemons, own certificates). The
core is single-node; HA (replication of PostgreSQL + CA material)
is a beta track item.

**Is there Docker?**
Executors use Docker Sandboxes (sbx) microVMs for command isolation —
installed by the executor installer. The core itself is a systemd service,
not a container.

## Beta status

**What is known-broken or rough in beta?**
The honest list: documentation and packaging are still maturing; the offline
story is manual. APIs and config formats may change between beta releases —
the CHANGELOG carries user-facing notes per release. (Older note, resolved:
fresh installs once had no active key version and `venya store` needed an
explicit `--key-version v1`; installs now seed an active `v1` at migration
time.)

**How do I get access?**
Apply for beta access via [venya.ai](https://venya.ai/) or info@tabith.com.

**How do I report a security problem?**
[SECURITY.md](../SECURITY.md) — direct email, 48-hour acknowledgment, safe
harbor for good-faith research. Do not file public issues.

## Licensing & contributing

**Is Venya open source?**
It is *source available* under BUSL 1.1 — deliberately not OSI open source
during the commercial window. Free to use, modify, and run in production
below US $10M consolidated revenue and for non-competing use; each version
converts to MPL 2.0 four years after its first public distribution (the
Change Date is defined per version). Full terms: [LICENSE](../LICENSE).

**Can I contribute?**
Yes — [CONTRIBUTING.md](../CONTRIBUTING.md). Contributions are licensed
under the same BUSL terms.

**Can I resell Venya or offer it as a service?**
Hosted/embedded offerings that compete with the Licensor's commercial
offerings require a commercial license: info@tabith.com. We are reasonable —
ask.
