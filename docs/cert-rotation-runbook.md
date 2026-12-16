# Venya Certificate & Key Rotation Runbook

> **Provenance:** rewritten 2026-09-19 against the working tree at dev `b197735`
> (full evidence register: venya-dev `testing/results-2026-09-19-1755.md`). The previous
> version of this document described a pre-nginx deployment (TLS on :8080, CA under
> `/etc/venya/ca`, users `venya-core`/`venya-executor`, a nonexistent
> `venya-executor generate-csr` command) and was largely unrunnable as written.
> Every path, command, and behavior below cites its source. Open defects that affect
> procedures are flagged with ⚠ and their ticket IDs.

## 0. Key material inventory — what rotates, and where it lives

**Break-glass: recovering a CA passphrase.** If you arrived here from the end of an
installer run, this section is the index, not the procedure. A CA passphrase is *stored*
in the root-only EnvironmentFile named in the two CA rows below; the recovery procedure is
§5 (root CA backup and restore, break-glass), and the one place this runbook shows reading
the stored passphrase back is §7 step 0. Neither the banner nor this page prints that read
as a copyable line — recovering a secret is an operator act performed on the host, not an
installer echo. If the EnvironmentFile itself is gone, §5's encrypted-export and Shamir
paths are the custody route, and they do not depend on that file.

| Material | Location | Validity / rotation | Notes |
|---|---|---|---|
| Root CA keypair | core: `/var/lib/venya/ca/ca.key` (0600), `ca.crt` | manual break-glass only (§5) | key ENCRYPTED at rest since fix `bc08030` (ticket `root-ca-key-plaintext-at-rest`, CLOSED 2026-09-20); passphrase `VENYA_CA_KEY_PASSPHRASE` in `/etc/venya/venya-core.env` (0640 root:venya), reused on re-run — an explicit wrong value fails loudly at decrypt |
| Admin CA keypair | core: `/var/lib/venya/ca/admin-ca/` | manual (§7) | key ENCRYPTED; passphrase in `/etc/venya/venya-core.env` (0640 root:venya) |
| Server TLS leaf | core: `/etc/venya/tls/server.crt\|.key` | 365 days; re-signed on every installer run (`install-venya-core.sh`, the `Server TLS certificate signed with Venya CA` block) | CN + SAN DNS = `CORE_HOSTNAME` |
| Relay client cert | core: `/etc/venya/relay/relay-client.crt\|.key` | regenerated on installer run (the `Relay client certificate signed and verified` block) | CN `<core-hostname>-relay`; must appear in executors' `relay_client_ids`. Registered in `core_relay_credentials` at core boot and revocable — see § Revoking the core's relay client credential (#597) |
| Executor client cert | executor: `/etc/venya/executor/executor.crt\|.key` (ca.crt alongside) | 30 days (`EXECUTOR_VALIDITY_DAYS = 30`, server `ca.py`); auto-rotation attempted 3 days before expiry (`rotate_before_days`, executor `config.py`) | Auto-rotation persistence FIXED 2026-09-19 (ticket `executor-cert-rotation-erofs`, §1); pre-fix hosts need the unit refresh; manual path: §2 |
| Admin client certs | core (machine plane): `/etc/venya/admin/admin.crt\|.key` · person (human plane): a workstation path you choose | core pair: 90 days (`ADMIN_CERT_VALIDITY_DAYS`, `server/ca.py`), re-minted every installer run · person's certificate: 60 minutes, minted by ceremony (note below) | manual rotation: §7; the two credentials are different things and rotate differently |
| Secret-encryption KEK + key versions | core: database + server config | `venya admin rotate-key` (§6) | independent of the TLS CA hierarchy |

**Admin client certificates also have a renewal path of their own.** The row
above covers the installer-driven re-issue; routine expiry is minted on the
workstation with `venya admin cert renew`, which generates a fresh keypair
locally and writes the new certificate and its private key to the configured
pair. The mint rides a login session plus one security-key ceremony and never
presents the old certificate, so an expired leaf does not block the request.
Renewal is one ceremony, and what it mints is short-lived by design — the
person's certificate lives 60 minutes (the note below is the ruling).
`venya admin cert renew` also stores a new session token in
`~/.config/venya/config.json`, replacing the session credential a running MCP
session or an agent holds from an earlier read — that process must reconnect
on its own to pick up the new one.
One fact travels with every successful renewal: the private key is written
encrypted at rest, and the CLI opens it with the same variable when it dials —
`VENYA_ADMIN_CA_KEY_PASSPHRASE` must be set in the environment of every admin
command that presents the renewed pair, or the dial refuses before anything is
sent (#565 Part B). Exact flags: `cli-reference.md` (generated). What an interactive
desktop ceremony requires, including on Windows, is covered in `faq.md` and
`installation.md` and is deliberately not restated here.

### 0.1 The age-out date for the MACHINE-PLANE admin pair an installer used to hand to a workstation (installer-handed bootstrap credential — NOT a person's renewed certificate)

**Which plane this date governs: the MACHINE PLANE only — the admin pair the installer mints and used to hand to a workstation.** It is computed, not chosen, and the inputs are these: **read the next line before you use the date below, because it is not your credential's expiry.**

**A person's renewed admin certificate does NOT age out on this schedule — it lives 60 minutes.** `ADMIN_SHORT_CERT_LIFETIME_SECONDS = 3600` is the human-plane lifetime (RF-6 §1.2 ruling 4a), applied by `routes/admin_certs.py`, `admin_issue_cert` → `sign_admin_csr(lifetime_seconds=ADMIN_SHORT_CERT_LIFETIME_SECONDS)`. **So an operator who ran `venya admin cert renew` and then read `2027-01-10` as their own expiry was reading a date 80 days past the credential actually in their hand.**

| Input | Value | Where it was read |
|---|---|---|
| Lifetime of the pair the installer mints | 90 days | `ADMIN_CERT_VALIDITY_DAYS = 90`, `packages/server/src/server/ca.py` (Admin CA constants block; consumed by `AdminCAManager.sign_admin_cert`) |
| Cut-over — the run of the installer that stopped printing the copy instruction | 2026-10-12 | `2b70210` 11:35:25 -0600, merged into `dev` as `832c11c` 11:36:13 -0600 (RF-10) |
| Sum | **2027-01-10** | `date -u -d "2026-10-12 + 90 days"` → 2027-01-10 |

**Measured absent, stated as absence and not as presence.** On a re-installed guest of this fleet the 90-day class was **not present to measure**: on the core guest (read 2026-10-21 16:42–16:46Z, seat a prior lane, leg 316, source `origin/dev = 001e181d`) the served `:443` leaf expired **2027-10-18** (365 d), the root CA **2036-09-29** (3,650 d), and the admin credential in service `CN=venya-adm3` carried a span of **3,600 SECONDS** — **three lifetimes, none of them `2027-01-10`** — with exactly **one** `admin_credentials` row, `source=issue-route`. **A mint was deliberately not performed to manufacture the missing class.** **So treat the table below as the arithmetic of a bootstrap plane that this guest does not carry, not as a fleet-wide inventory of live 90-day credentials, and do not re-derive a date from `ADMIN_CERT_VALIDITY_DAYS` for any credential a person renewed.**

**Which number is enforced where**, because two of these lifetimes are one hour apart
in name only and a third number nearby is not a lifetime at all:

- **90 days** — `ADMIN_CERT_VALIDITY_DAYS = 90`, `packages/server/src/server/ca.py` (the Admin CA
  constants block), enforced in `AdminCAManager.sign_admin_cert` as
  `not_valid_after(now + timedelta(days=ADMIN_CERT_VALIDITY_DAYS))`. This is the machine-plane pair
  the installer mints, and it is the input to the date above.
- **60 minutes** — `ADMIN_SHORT_CERT_LIFETIME_SECONDS = 3600`, same block, enforced by the
  human-plane mint: `routes/admin_certs.py`, `admin_issue_cert` calls `sign_admin_csr` with
  `lifetime_seconds=ADMIN_SHORT_CERT_LIFETIME_SECONDS`. A person's certificate, not the core's.
- **Not a lifetime:** the `next_update(now + timedelta(hours=1))` stamps in `CAManager.generate_crl`
  and `AdminCAManager.generate_crl` are how often a **revocation list** goes stale. They read like
  an hour and mean something else entirely — never cite them as a credential lifetime.

The clock starts at the cut-over because the age-out is about the **handoff**: an
install made with an installer that still told you to copy the pair mints a
credential that lives 90 days from *that* install. So the published date is a floor,
not a guarantee, and one fact about the cut-over matters to it: the banner change
(`2b70210`, subject "installer: the admin banner points at the ceremony, not a copied
key") landed on the development branch — that branch has since been rewritten, so read
it by subject rather than trusting the number — and when this file was written the
newest published tag (`v0.1.0alpha16`, 2026-09-27) still printed the old copy
instruction. That alpha line is withdrawn, so the sentence
above is a dated reading of a release being retired, and `v0.1.0beta1` is the first
release to be published that carries the new banner. Until an operator installs from a
release that carries it, an install still mints an old-shape pair,
and that install's own closure date is its install day plus 90 days — readable, not
guessable, on the core that holds it:

```bash
sudo openssl x509 -in /etc/venya/admin/admin.crt -noout -enddate
```

**This section was to be re-anchored on `v0.1.0beta1`, the first published release carrying the new banner — that tag exists (`git tag -l v0.1.0beta1` answers it), but the re-anchor never landed in it, and the full line-cite re-anchor is deferred to the release after beta8 unless the owner names it sooner (the same deferral the `docs/beta-known-limitations.md` face records).** Until that re-anchor lands, the date above stays a computed floor and not a measured fleet face.

- **What the date means:** up to it, a credential minted by a pre-cut-over installer
  — including one copied to a workstation — is still valid on its own schedule. Past
  it, nothing such an installer minted can still authenticate anywhere.
- **What it does NOT mean: this is not a revocation mechanism.** Under the two-plane
  ruling, lifetime stopped being the revocation mechanism and became purely the theft
  window. Removing a person's administrator role takes effect on their next request;
  revoking a certificate serial is what closes an exposure early, and it costs a
  lockout if you pick the wrong serial — the same serial may be the core's own
  machine-plane credential.
- **The honest limit:** nothing in the product knows where copies were made. A copy
  taken before the cut-over dies on the date above unless its serial is revoked; a
  copy made from an older build dies 90 days after that build's own mint.
- **The skew tail:** a certificate is admitted until `not_valid_after` plus the
  deployment's `VENYA_CLOCK_SKEW__CERT_TOLERANCE_SECONDS` (default 60 s,
  `ClockSkewConfig.cert_tolerance_seconds`, `packages/server/src/server/config.py`),
  so the last usable instant is the date above plus that tolerance — read the
  deployment's value rather than assuming the default.

nginx terminates TLS on :443 and proxies to the backend over the inner-mTLS
channel: uvicorn serves TLS on the loopback bind only and nginx authenticates to it
with the **inner keypair** — `proxy_ssl_certificate /etc/venya/tls/inner.crt`, both
`location` blocks of the generated site config (`install-venya-core.sh`). That leaf is
minted per run with `CN=<core-hostname>-inner` and `extendedKeyUsage=serverAuth,clientAuth`,
because the same keypair is uvicorn's server certificate and nginx's client certificate on
this one channel; its SAN names the loopback path only, and no application-layer identity is
taken from it. The **relay** client certificate is a different credential — see the
section below. The port is unreachable from other hosts; all verification curls below go
through `https://<core-host>/…`.

## Revoking the core's relay client credential (#597)

The relay client certificate is the core's credential at one door — it is what the core
presents when it **dials an executor's :8443** listener
(`routes/executors.py`, inside `execute_command_on_executor` — the dial URL is
`https://<executor-hostname>:8443/execute`). The loopback hop above does NOT use it; that
hop carries the inner keypair, so revoking a relay credential never disturbs
nginx→uvicorn. Losing this one means a stolen credential can keep relaying commands, so it
now has a revocation path.

It did not used to. The credential is minted by `install-venya-core.sh` with `openssl`
and historically entered no table, so there was nothing to revoke it *in* — a
compromised core relay credential had no kill switch, and no list could name it at the
executor door.

1. **See what the deployment holds.** The registry is populated by the core itself at
   boot (`server/relay_registry.py`, the function `ingest_relay_credential`), which
   registers the certificate the process actually presents:

   ```
   venya admin core-relay-cert list
   ```

   The serial printed there is what you revoke. Do not copy a serial out of `openssl x509
   -serial` off a disk file and assume it is registered — if the core has not booted since
   the file changed, it will not be.

   One value, two widths: the product's canonical form is lowercase hex at a MINIMUM of 16
   characters (`SERIAL_HEX_MIN_WIDTH` in `packages/core/src/core/utils/cert_serial.py` — a
   natural 39-digit value stays 39), while `openssl x509 -serial` prints the DER integer
   width, so the same credential whose high nibble is zero — roughly 1 credential in 16 —
   prints 40 hex digits there. The two spellings are ONE serial: matching is
   width-insensitive (`serial_match_key` trims leading zeros on both sides — the ruling
   that made it so is issue 481), so the two compare equal — never zero-pad one to match
   the other, and never read the leading-zero difference as a different credential.

2. **Revoke it, by serial or straight off the file:**

   ```
   venya admin core-relay-cert revoke --serial <hex-serial> --reason "host decommissioned"
   venya admin core-relay-cert revoke --cert-file /etc/venya/relay/relay-client.crt
   ```

   The second form reads the serial off the certificate, which is the safer one when you
   are standing on the core.

3. **A serial the registry does not name is REFUSED**, with `REFUSE_UNREGISTERED` and the
   remedy in the message. This is deliberate: accepting a revocation for a credential the
   store cannot name would let "revoked" mean nothing, and an empty store must never act
   as an allowlist. Register it first (`venya admin core-relay-cert register --cert-file
   <path>`) or restart the core, then revoke.

4. **Propagation is not instantaneous.** The executor learns revoked peers from the
   revocation poll it already runs (~30 s, `REVOCATION_LIST_PATH` in `executor/daemon.py`),
   and the refusal lands on **new** connections only — a relay call already in flight is
   not terminated. That boundary is not a knob.

5. **Where the refusal actually lands, and what that proves.** The peer check runs in the
   listener's connection-accept path (`packages/executor/src/executor/relay_listener.py`, the
   `peer_revocation_refusal` function, called from `_RelayHTTPServer.get_request`), so it fires
   **before** the application-layer `relay_client_ids` CN test in `ExecuteHandler.do_POST`. Measured, not inferred: one scratch credential, same leaf and same key on the same
   two listeners, only the registry row changed — before the revoke it drew `403 … peer CN … not
   allowed` (188 bytes, the CN layer answering), after the revoke it drew **zero application bytes
   and no HTTP status**, with the journal line `Relay :8443 refused a new connection … 403 REVOKED
   — the peer's core relay credential is revoked (registry membership, #597)`. The raw capture is held in
   the vendor's internal test record for this release. **Scope of that proof — read
   this before you tell a customer the credential is dead end-to-end: it is the LISTENER door only.**
   The other arm, the core's own **dial-out** verification when it presents a revoked executor leaf
   (`routes/executors.py`, the CRL block inside `_build_relay_ssl_context`, which sets
   `verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF`),
   is code-present and unit-asserted, and **has not been observed as a core-side journal line on a
   served fleet.** If you need that guarantee for a decommission, run the arm you can see: revoke at
   the registry and confirm the refusal in the **executor's** journal, which is where the evidence lives.

6. **Revocation is terminal.** There is no un-revoke; the credential's row keeps its
   `revoked_at` across a reboot, and re-minting the file (a fresh installer run) creates a
   row for the NEW serial and leaves the revoked one revoked. **The revoked row is the
   record — nothing deletes it, and there is no delete verb to reach for.** Keep it: it is
   the only thing that says this serial was killed and why (`revoke_reason`). The same
   row is also what a backup restores, so a **stale** database dump un-revokes a revoked
   credential — see `BACKUPS.md` § *The relay credential registry* for the post-restore
   check. Re-enrolment means a new credential, same law as an executor identity.

## 1. Executor certificate auto-rotation (design + deployment caveat)

Design (daemon `CertificateManager`, `packages/executor/src/executor/daemon.py` — the
class, with `needs_rotation()` and `rotate()` on it):

1. Every main-loop iteration (~30 s) checks `needs_rotation()`: cert expires within
   `rotate_before_days` (default 3), or is already expired.
2. `rotate()` generates a fresh ECDSA P-256 keypair + CSR and POSTs it to
   `/api/v1/executors/register` (same endpoint as enrollment; server replaces the cert
   record and returns `cert_pem` + `ca_cert_pem` + serial + expiry).
3. The daemon validates the new cert against the CA, then writes cert/key/ca to disk.

**Deployment caveat (FIXED 2026-09-19, ticket `executor-cert-rotation-erofs`):** units
installed BEFORE the fix set `ReadOnlyPaths=/etc/venya` without the identity dir in
`ReadWritePaths`, so step 3 died EROFS *after* the server had already replaced the cert
record — retries every ~30 s burned server state and lost each fresh keypair, and the
executor died unrecoverably at day 30 (an expired cert cannot even `renew` — the mTLS
handshake fails first; only §3 re-registration works). The fix: the unit now carries
`ReadWritePaths=... /etc/venya/executor`; `rotate()` refuses BEFORE contacting the server
when the cert dir is unwritable; and the in-memory serial adopts the new cert only after
all disk writes succeed. **Pre-fix deployed hosts** need the corrected unit: re-run the
executor installer (refreshes the unit) or add a drop-in:

```bash
sudo systemctl edit venya-executor   # add: [Service] / ReadWritePaths=/etc/venya/executor
sudo systemctl daemon-reload && sudo systemctl restart venya-executor
```

Watch for the historical failure signature on un-upgraded hosts:

```bash
sudo journalctl -u venya-executor | grep -i "rotation failed"
```

Residual structural note (ticket `executor-revocation-by-identity` — CLOSED by
the hybrid identity model): if a write fails between the register POST and
persistence (e.g. ENOSPC), the server record and the on-disk cert diverge.
Since the identity rulings (2026-09-20) this no longer defeats revocation:
replacing the record serial AUTO-REVOKES the predecessor in the same
transaction (the diverged daemon dies within one poll), identity-level
revocation matches regardless of which serial the daemon presents, and the
dial gates refuse a revoked identity/record-serial server-side. The pre-check
from the EROFS fix remains as the availability narrowing.

**require_token (default TRUE since ticket `executor-rotation-require-token-400`,
Phases 1+2, 2026-09-20):** the register endpoint rejects tokenless POSTs by default.
Since Phase 2, `rotate()` is EXEMPT: a tokenless rotation is accepted only if the caller
presents a verified mTLS client cert whose revocation state is clean (the shared
`executor_revocation_state` — identity flag first, then serial history) AND whose serial
equals the current `ExecutorCert` record serial for that executor_id (ruled order:
revocation check FIRST). New identities and bootstrap installs still require a token. A
rotation 400 under the exemption means the presented cert is not the record credential
(revoked, diverged, or replaced) — re-register with a fresh token per §3 before expiry.
**Trust boundary:** the exemption consumes the outer client certificate that nginx
forwards as HEADER CONTENT (`X-Client-Cert-PEM`, URL-encoded PEM via the stock
`$ssl_client_escaped_cert` variable, #314 — the former `X-Client-Verified` /
`X-Client-Subject` / `X-Client-Serial` header chain is retired); nginx verifies the
client chain against `/etc/nginx/ssl/client-ca-bundle.crt` (Root CA + Admin CA), and the
app percent-decodes the PEM and re-verifies it cryptographically — identity and serial
are read from the verified certificate object, no forwarded header is trusted as
identity, and with no client cert the exemption simply never applies. The CN match is a
discriminator, not the authorization: the authorization is the Root-CA-issued record
serial (random 64-bit at signing, no serial-chooser API exists), which an Admin-CA cert
— even one shaped with an executor CN — cannot carry. Both phases ship in the same
release (tag-cut gate); never run Phase-1-only bytes in production past a 30-day cert
lifetime. Do NOT set `VENYA_EXECUTOR_ENROLLMENT__REQUIRE_TOKEN=false` in production
(open enrollment — physically proven to mint executor identities from ANY host reaching
the core).

## 2. Manual executor cert operations (working path)

Run ON the executor host. The CLI is installed in the executor venv; writes need root
(the unit's read-only mount does not apply to manual shells):

```bash
sudo /opt/venya/.venv/bin/venya exec cert status                 # expiry + remaining days
sudo /opt/venya/.venv/bin/venya exec cert renew                  # CSR via existing mTLS identity, atomic write
sudo /opt/venya/.venv/bin/venya exec cert renew --cert-path /etc/venya/executor/executor.crt
```

**The executor key is encrypted at rest (#565), so both `renew` and `register` need
the passphrase.** `cert renew` reads the incumbent key to authenticate the renewal and
then writes the new one as an encrypted envelope, so the process must see
`VENYA_EXECUTOR_KEY_PASSPHRASE` — the same variable the `venya-executor` service reads
from the installer's root-only `EnvironmentFile`. The CLI takes it from the process
environment only: `venya exec cert renew --help` lists `--cert-path`, `--key-path` and
`--ca-bundle`, and no passphrase option. So the value has to arrive as an environment
variable, and the two forms below keep it out of the command line — a word typed after
`sudo` becomes part of that running process's own command line, which other local
accounts can read for as long as the command runs. Two forms, both root shells:

```bash
# Type it in a root shell — the form for when you hold the passphrase and not the file.
# Open a root shell, read the passphrase from the keyboard with echo off, and pass it as an
# assignment in front of the command. The value reaches the CLI in that process's
# environment — never an argument of anything, never a line of shell history.
sudo -i
read -rs -p 'Executor key passphrase: ' VENYA_EXECUTOR_KEY_PASSPHRASE; printf '\n' >&2
VENYA_EXECUTOR_KEY_PASSPHRASE="$VENYA_EXECUTOR_KEY_PASSPHRASE" \
  /opt/venya/.venv/bin/venya exec cert renew
```

The form below pulls the stored passphrase out of the service's own env file instead of asking
for it, and it runs in a root shell like the one above. The `-E` handoff is deliberately not
published here: it is host-conditional, and this release names the host where it fails. Ubuntu
26.04 — the tested target this release names — ships `sudo-rs 0.2.13`, whose stock rule is
`Defaults env_reset` and which refuses `-E` outright with
`sudo: preserving the entire environment is not supported, '-E' is ignored`; an assignment written
in front of `sudo` there reaches the CLI as nothing at all, and the command refuses and writes
nothing. Classic `sudo` allows `-E` where its rule matches the command `ALL` (the SETENV tag is
implied there) and refuses it — "sorry, you are not allowed to preserve the environment" — where
the rule names specific commands or carries `NOSETENV`. Moving the passphrase after `sudo` is not
the remedy either: an argument of the `sudo` process stays readable in its command line for the
whole run (`#756`).

A one-line shape does exist — `sudo sh -c '…'`, with the `sed` read inside the quoted script so
the value never appears in it — and this page still does not publish one. Nested quoting around a
secret is exactly where a stray quote turns the value into an argument, and the operator gets no
warning when they get it wrong. Two lines in a root shell is the form that is hard to write badly.

```bash
# Already root, so the read needs no `sudo` either: the value is captured into the assignment in
# front of the CLI and never becomes an argument of anything, and only the sed expression (not the
# passphrase) is what the shell history keeps. `head -n1` matches the installer's own re-run read
# (`install-venya-executor.sh:623`), so a hand-added duplicate line cannot join two values.
sudo -i
VENYA_EXECUTOR_KEY_PASSPHRASE="$(sed -n 's/^VENYA_EXECUTOR_KEY_PASSPHRASE=//p' /etc/venya/venya-executor.env | head -n1)" \
  /opt/venya/.venv/bin/venya exec cert renew
```

The command also prompts on its own when the variable is unset and the terminal is
yours, but that prompt covers the key being **written**; the incumbent encrypted key the
renewal dials with is read from the environment alone, so answering it is not a way to
renew an encrypted-key host.

Without either, the command refuses and writes NOTHING — no directory, no staged temp,
no half-renewed key, and no request sent (a renewal that POSTed first would replace the
server-side certificate record before discovering it cannot store the key). A key
written by an EARLIER release is plaintext on disk and still reads normally; the
requirement applies to the next write, so set the passphrase once and rotate.

This is disk protection by a file passphrase, **not** hardware-key custody: the
passphrase lives on the host, delivered through the service environment. The shape is
interim: it retires when a production-capable fleet host has authenticator attachment
(USB passthrough), or when a CSR-shaped lifecycle means private material never lands on
the host.

`renew` authenticates with the CURRENT cert — run it while the cert is still valid
(the same 3-day window the daemon uses). If the cert already expired, re-register
instead (§3).

Revoke (admin action, on the core with its machine-plane pair — with admin mTLS
enabled, which is the default, an admin request that carries no client certificate is
refused 403, so a session alone is not a path here; the session arm applies only on an
install made with admin mTLS off):

```bash
VENYA_ADMIN_CERT=/etc/venya/admin/admin.crt VENYA_ADMIN_KEY=/etc/venya/admin/admin.key \
  venya admin revoke-executor <executor-id>
# or, targeting the executor's own cert from the executor host:
sudo /opt/venya/.venv/bin/venya exec cert revoke --executor-id <executor-id>
```

## 3. Re-registering an executor (lost/expired cert, or after CA rotation)

**Terminal identities:** if the executor was revoked with the IDENTITY form
(`revoke-executor <id>`, no `--serial`), it can NEVER re-register — even with a
valid fresh token (the 403 fires after token validation; the token's
consumption rolls back with the request, so it expires unused rather than
burning). Re-enroll under a NEW executor_id. Serial-form revocation does not
block re-registration (it kills one credential, not the identity).

Runtime (daemon-side) registration cannot write `/etc/venya/executor` either
(`daemon.py:118-136` fails closed), and since ticket
`executor-rotation-require-token-400` Phase 1 the server additionally rejects
tokenless registration by default (bootstrap/new identities — incumbent
rotation is exempt, §1) — an empty-token install now exits 1 at boot
with an actionable journal error naming `executor_enrollment.require_token`
(no crash-loop; the historical EROFS variant is ticket
`executor-ero-fs-crash-loop-on-empty-token`). The supported path is install-time
registration with a bootstrap token:

```bash
# 1. On the core (that is where the machine-plane admin pair lives — §0.1):
venya admin executor-enroll <executor-id> --output-dir /secure/enroll
#    (token TTL default 1800 s, single-use, stored hashed — server config.py,
#     `ExecutorEnrollmentConfig.token_ttl_seconds`)

# 2. Transfer /secure/enroll to the executor host, then re-run the executor installer.
#    Control variables go to sudo itself: on Ubuntu 26.04 (sudo-rs 0.2.13, Defaults
#    env_reset, '-E' refused outright) an assignment written in front of sudo is dropped and
#    the installer aborts on its own missing-variable check, while the same assignment placed
#    after sudo arrives — but that position puts the value in the sudo process's command line,
#    which is allowed for a name that holds no secret and not allowed for one that does:
curl -fsSL <origin>/install-venya-executor.sh | \
  sudo VENYA_SKIP_PROMPT=yes \
       VENYA_SERVER_URL=https://<core-host> \
       VENYA_EXECUTOR_ID=<executor-id> \
       bash -s
```

A fresh executor needs its enrollment token, and that token has no hidden-prompt path in the
installer — it is required in the environment before anything is written. Open a root shell and
read it from the 0600 file `venya admin executor-enroll --output-dir` writes, so the value never
sits in any command line and never has to be typed:

```bash
sudo -i
VENYA_SKIP_PROMPT=yes VENYA_SERVER_URL=https://<core-host> VENYA_EXECUTOR_ID=<executor-id> \
  VENYA_EXECUTOR_ENROLLMENT_TOKEN="$(cat /path/from/the/enroll/command/token-file)" \
  bash /tmp/install-venya-executor.sh   # fetch it first: curl -fsSL <origin>/install-venya-executor.sh -o /tmp/install-venya-executor.sh
```

The installer fetches the current CA from `/.well-known/venya-ca.crt`, updates system
trust (the `Venya CA installed to system trust store` block of
`install-venya-executor.sh`), writes `/etc/venya/executor/`, and
registers at install time (the `Register mTLS certificate (if enrollment token provided)` block). The SSH user on provisioned hosts is `bot`
(there are no `venya-executor`/`venya-core` user accounts; the service account is
`venya`, nologin).

## 4. Revocation behavior (identity + serial, hybrid model)

Revocation state has ONE source (`server/revocation.py`,
`executor_revocation_state`): the IDENTITY flag (`Executor.revoked_at`) is
checked FIRST, then serial history (presented serial, else the current
`ExecutorCert` record serial).

**Two admin forms** (`venya admin revoke-executor <id> [--serial <hex>]`):

- **Identity form** (no `--serial`): sets `revoked_at` — **TERMINAL for alpha**
  (no un-revoke exists; re-enrollment requires a NEW executor_id, §3) — and
  CRLs the current record serial. Dial gates
  (`create_execution_session`/`execute`) refuse immediately with 403 — this is
  the control that stops an UNCOOPERATIVE daemon (command routing is
  core→executor push; nothing else can). The relay dial adds two operational
  refusals beside it (#586): no registered certificate, or an expired record, is a
  503, not a 403 — the credential is unusable, not killed. Registration under a
  revoked identity
  403s even with a valid fresh token (the token is NOT burned — the 403 rolls
  back its consumption; it expires unused).
- **Serial form** (`--serial <hex>`): CRLs ONE credential without touching the
  identity — the incident tool for orphaned/predecessor serials (e.g. a serial
  replaced by an admin-side re-register). A serial form on the CURRENT RECORD
  SERIAL also refuses dial (the shared state checks the record serial when none
  is presented); a serial form on a stale/off-record serial does not.

**Auto-revoke on replacement:** every re-registration/rotation CRLs the
REPLACED serial in the same transaction — normal operation no longer mints
off-record chain-valid orphans, and a daemon diverged onto a predecessor cert
dies within one poll.

**Executor-side detection:**
- Poll of the public list every main-loop iteration (~30 s): matches own
  serial (`revoked_serials`) OR own executor_id (`revoked_identities` —
  distinct TERMINAL warning naming the new-executor_id remedy). Endpoint (no
  auth): `curl -sS https://<core-host>/api/v1/executors/certs/revocation-list`
  (executor plane — this endpoint answers for executor and relay revocations and is not an admin
  witness; the admin list is "Scoring an admin-plane revocation" below)
  (on the core or an executor host — both carry the Venya CA in their system trust store)
- Heartbeat response `revoked` flag is consumed too (fast stop between polls;
  advisory — the poll stays authoritative).
- On detection: the daemon logs, sets `revoked`, and performs an ORDERLY stop —
  in-flight commands are NOT force-aborted and injected secrets are NOT
  immediately zeroed by this path; the tmpfs reaper (TTL, default 300 s) and
  the next daemon start's sweep clean up.
- Fail-loud: 3 consecutive unreachable-server revocation checks
  (`max_revocation_failures`, `config.py`, `CertificateRotationConfig`, valid range 1-1000) → the executor STOPS as an
  operational fault. #603: this is not a self-revocation — the core asserted
  nothing about the credential, and the refusal it produces is the 503 class
  below, never `403 REVOKED`.

**Relay-listener accept gate (#586).** The listener on :8443
consults the ONE revocation answer this side holds (`DaemonState.revoked`, plus a
boot-scope "has the core answered?" flag) on every NEW connection, after the TLS
handshake and before a single request byte is read. It holds no copy of the
revocation list and does no serial matching of its own — `server/revocation.py` is
the one rulebook and a second implementation is the split-brain its contract comment
forbids. Three states, two of them refusals:

| State at accept | Outcome | Journal line (grep-able) |
|---|---|---|
| core answered, credential live | admitted, `/execute` runs as before | `Executor relay listener started …` |
| `revoked` (poll answer, or heartbeat flag — a server assertion ONLY) | connection closed, no HTTP response | `Relay :8443 refused a new connection from <ip>:<port> — 403 REVOKED …` |
| no answer yet this boot / fault-threshold stop / no state wired | connection closed, no HTTP response | `… — 503 OPERATIONAL FAULT — no revocation answer received …` |

**Read the two refusals apart.** `403 REVOKED` means an admin killed this
credential. `503 OPERATIONAL FAULT` means this daemon has not been able to ASK —
the remedy is core reachability, not re-enrollment. The bootstrap window is short by
construction: the relay binds and the FIRST revocation poll runs in the same
main-loop entry, so the refused window is one HTTP round trip, and a core that stays
unreachable ends the process at the failure threshold above anyway — as a fault, and
it is refused and journalled in the 503 class, not as a revocation (#603).

**What this does NOT claim.** Enforcement is post-handshake: a revoked peer
credential completes the TLS handshake and is refused at accept, so the honest
sentence is "a revoked credential is refused when the connection is admitted, before
any request is served" — not "refused at the handshake". Connection-layer CRL
consultation (at the proxy or in the TLS stack) is a different, unadopted option; and
no CRL Distribution Point is published by default (`crl_url` defaults to None and no
installer sets `VENYA_CRL__CRL_URL`), so nothing in this runbook should be read as
saying one exists.

**Lifecycle:** the identity flag dies only with the Executor row — never via a timer.
The CRL table (`executor_cert_revocations`) is append-only serial history + advisory
broadcast, and since #685 it is EXEMPT from time-based purge:
the maintenance-loop pass that used to delete rows older than `crl_retention_days` is
removed, so a revoked serial stays listed. Purge-dropped serial rows are no longer
"expected" — if a row disappears, that is an incident, not aging. The served CRL carries
its own presentation ceiling (`MAX_CRL_ENTRIES`, one home in
`packages/server/src/server/ca.py`): past it the CRL faces REFUSE rather than serve a
truncated list — the served GET, the per-dial mint and the admin mint all answer the same
one-sentence refusal, and the core's membership gate, which reads the whole population,
is unchanged — a revoked serial is never dropped from the record; it means the published
list cannot state everything until the population is retired. (`crl_retention_days`
is still declared and is still startup-validated: the core refuses to boot on a value
below `EXECUTOR_VALIDITY_DAYS`, so no config value can age out a credential that could
still be valid even if the exemption is ever reverted. See
`docs/revocation-table-operations-runbook.md` §2a.)

**Admin client-cert revocation** (separate table, `admin_cert_revocations`):
the supported path is `venya admin revoke-admin-cert --serial <hex-serial>` — the serial
is a flag, not a bare argument, and the command names it `--serial` in its own help
(ORM — sets `revoked_at` automatically). The table has NO server-side default for
`revoked_at` (Python-side lambda only): a raw-SQL INSERT omitting the column
violates NOT NULL — supply `revoked_at` explicitly (e.g. `now()`) in any
manual insert (ticket delta-b-run-low-bundle O6; ruled runbook-note, not
migration — raw SQL is not a supported revocation path).

**What the verb costs you, before you run it.** A revoke is FINAL for that credential:
the serial stays listed, nothing ages it out, and bringing the identity back means minting a new
certificate — another ceremony. What it asks of you besides the call depends on who is calling:

- **A person's session** — a login bearer in this shell — is asked to **touch your key once**
  before it dials at all: reaching a credential in another admin slot takes a second credential besides
  your session, an elevation token from that touch, and the workstation cannot know from here which slot the
  serial sits in, so it spends the touch first and sends the token in the `X-Elevation-Token` header. That is
  the same shape as `venya admin cert renew` and `venya get --unmask`; there is no flag to skip it, no query
  parameter that carries it (the server stopped reading one), and no hand-run ceremony to do beforehand.
- **A machine-plane certificate with no session behind it** — the shape the core installer documents on the
  core itself — is asked for nothing and carries no token. It is not a shortcut: the elevation route answers a
  certificate alone with `401 Missing authentication token`, so there is no ceremony that caller could spend.
  Its own slot revokes as the route's table says; reaching another slot is refused, and no ceremony answers
  that either.

What the core does with those two credentials:

- **A credential in your own slot**, reached as a person: 200. Your session identity is the slot the
registry names, so the token is never consumed and stays spendable until it expires.
- **A credential in another slot**, reached as a person: 200, and the ceremony is spent by the accept.
Without the token the same call answers `403 REFUSE_MISSING_ELEVATION_ADMIN_CERT`.
- **A machine certificate reaching another slot**: `403 REFUSE_CROSS_SLOT_ADMIN_CERT`, and **no ceremony
answers it** — there is no person behind that credential. Work from a login session. The slot's own
rotation stays drivable: a machine credential revoking a serial in its OWN slot needs no token, and the
verb asks it for no touch.
- **A serial the registry does not name**: `403 REFUSE_UNREGISTERED_ADMIN_CERT`, ahead of any ceremony
work, so **no token is spent** on a typo — and nothing is revoked, and nothing is recorded as revoked.
  The remedy is the register road: `POST /api/v1/admin/certs/register`
  (`admin_certs.py::admin_register_admin_cert`). It reads every fact
  (serial, common name) off the presented PEM — never off the request body — so it cannot enrol an
  arbitrary serial, and records the decision in the audit log as `admin_cert_registered`.
  A certificate minted before the registry existed, or on a host the boot never read, is enrolled
  by presenting the certificate itself.

One touch revokes one certificate: a token that is already spent, expired, or bound to someone else gets
`401 Invalid or expired elevation token` and revokes nothing. A refusal never burns your next ceremony, and
a second attempt needs a fresh touch rather than a replay of the old one.

### Scoring an admin-plane revocation — the witness list, stated once (R-3330)

An admin-plane revocation report states whether it came out CLEAN with these instruments, and these
only. The CRL arm of the original R-3146 list is WITHDRAWN for admin-plane scoring: the served CRL
answers the executor plane only — it is populated from `ExecutorCertRevocation` alone (the fact
`docs/beta-known-limitations.md` carries by the string "populated from"), the admin builder
(`AdminCAManager.generate_crl`) has no product caller, and the served route is the executor route —
so no CRL read can witness an admin revocation, and a seat scoring an admin revoke through it scores
an unmet cell no work can meet.

1. The row in `AdminCertRevocation` — read from `admin_cert_revocations` via the revoke verb.

2. The population row's state after the revoke.

3. The audit event the revoke verb writes (`admin_cert_revoked`), or explicitly does not.

4. The durable record under the revocation directory (`/var/lib/venya/revocation`).

5. The live 403 refusal at the mTLS door — mandatory wherever an otherwise-valid handshake against
   the door can be run, and N/A-with-reason where it cannot (no live admin credential in the
   scenario, door unreachable, or the door changed since the revocation), never an unmet.

**Residual, recorded not covered:** none of these instruments checks that the *serial*, not merely
some serial, is the one refused at the door; the row + 403 pair makes this nearly unreachable
without deliberate corruption. Ticking this list does not cover the residual, and no later seat
should count it as covered.

**The absence of an admin CRL route is the fact to state, not a gap to re-derive:** iid 662 records
the admin-CRL distribution path as unwritten — the first live consequence of the same absence; this
runbook cites it rather than restating it.

**On the executor plane the ruling is unchanged in every respect:** a completed executor revocation
report still names the serial in the served CRL built from `ExecutorCertRevocation`, read from the
polled endpoint (`/executors/certs/revocation-list` — the poll described in "Executor-side
detection" above), as its CRL instrument. The executor CRL is the correct witness exactly here, and
on no admin surface.

## 5. Root CA backup and restore (break-glass)

The CLI's `--ca-dir` defaults to `/var/lib/venya/ca` (matches the server; fixed 2026-09-19
under ticket `cli-ca-dir-default-mismatch` — pre-fix CLIs defaulted to a nonexistent
`/etc/venya/ca`, so on older workstations pass `--ca-dir /var/lib/venya/ca` explicitly).
The examples below pass it explicitly anyway — harmless and version-independent.

```bash
# Encrypted export of the CA key (prompts for a passphrase, hidden input —
# fixed 2026-09-19 under ticket export-ca-key-echoed-passphrase; pre-fix CLIs
# ECHOED the prompt):
venya admin export-ca-key --output /secure/venya-ca.key.enc --ca-dir /var/lib/venya/ca

# Shamir K-of-N split (writes share-01..share-NN):
venya admin split-ca-key -t 2 -s 3 -d /secure/shares --ca-dir /var/lib/venya/ca

# Public cert export (what executors/workstations hold):
venya admin export-ca-cert --output /secure/venya-ca.crt --ca-dir /var/lib/venya/ca

# Restore — from shares:
venya admin restore-ca-key --mode shares --shares share-01 share-02 --ca-dir /var/lib/venya/ca
# Restore — from encrypted backup:
venya admin restore-ca-key --mode backup --backup-file /secure/venya-ca.key.enc --ca-dir /var/lib/venya/ca
```

**Threshold + integrity enforcement (fixed 2026-09-19, ticket
`shamir-combine-no-threshold-verification`):** V2 share files carry the threshold K
and a checksum — restore with fewer than K shares, corrupt files, or files from
different splits now fails loudly instead of silently writing a corrupt key.
PRE-V2 share files (split before the fix) restore with the old unverified behavior
(the CLI warns) — for those, and as general practice after ANY shares-restore, verify
before trusting:

```bash
# restored ca.key must pair with the surviving ca.crt:
openssl pkey -in /var/lib/venya/ca/ca.key -pubout -out /tmp/k.pub
openssl x509 -in /var/lib/venya/ca/ca.crt -pubkey -noout -out /tmp/c.pub
diff /tmp/k.pub /tmp/c.pub && echo "PAIRING OK" || echo "CORRUPT RESTORE — do not proceed"
```

## 6. KEK / secret-encryption rotation (independent of the TLS CA)

```bash
venya admin rotate-key                      # server generates the new KEK
venya admin key-version rotate-status       # rotation job progress
venya admin key-version rollback <job-id>   # roll back a FAILED rotation job
venya admin key-version list --json         # versions + active flag
venya admin key-version deactivate <id>
venya admin key-version revoke <id>
```

Fresh installs seed one active `v1` key version (migration
`027_bootstrap_active_key_version.py`), so `venya store` never needs `--key-version`.

## 7. Full root-CA rotation (compromise) — the honest procedure

There is NO in-place CA-rotation command. The supported mechanism is the installer's
create-if-absent behavior: the CA is generated only when BOTH `ca.key` and `ca.crt` are
absent from `/var/lib/venya/ca` — `key_exists`/`cert_exists` gate each branch and
`if key_exists and cert_exists: print('CA already exists - preserved')`,
`install-venya-core.sh`; a key that survives without its certificate gets the certificate
RE-ISSUED from the incumbent key, never a new key, while the server TLS cert, relay cert,
system trust, well-known copy, and nginx client-CA bundle are rebuilt on EVERY run
(the server-TLS, relay/inner, trust-store, well-known, and bundle blocks that follow).
Rotating the root CA therefore means: remove it, re-run the installer,
then re-enroll every executor.

**Impact:** ALL executor client certs signed by the old CA become unverifiable — every
executor must re-register (§3). The admin CA under `/var/lib/venya/ca/admin-ca/` can be
PRESERVED (installer re-creates it only if absent — the `if not cm.has_ca` /
`Admin CA already exists - preserved` branch) — preserving it keeps
existing admin client certs valid for mTLS. Note what the installer does to the
core's own pair each run: it RE-ISSUES `/etc/venya/admin/admin.crt|.key` (the
machine-plane mint), and that pair is not copied anywhere — a person's certificate
comes from the workstation ceremony (`venya admin cert renew`), so there is no
workstation copy left to refresh after a re-run. The database (users, secrets, KEK,
sessions) is untouched — secret encryption does not depend on the TLS CA.

```bash
# --- 0. Prepare: one enrollment token per executor (§3 step 1). Note the env vars
#        used at the original install (CORE_HOSTNAME, DB password, passphrases).
#        The admin CA passphrase is auto-reused from the EnvironmentFile on re-run
#        (post-fix); read it anyway if you plan to wipe admin-ca/ too — read that one
#        key, not the whole file, so the other values in it never reach the screen:
sudo sed -n 's/^VENYA_ADMIN_CA_KEY_PASSPHRASE=//p' /etc/venya/venya-core.env

# --- 1. Stop the core service (nginx may stay up):
sudo systemctl stop venya-core

# --- 2. Back up, then remove the root CA keypair (KEEP admin-ca/ to preserve admin identity):
sudo cp -a /var/lib/venya/ca /secure/ca-backup-$(date +%F)
sudo rm -f /var/lib/venya/ca/ca.key /var/lib/venya/ca/ca.crt

# --- 3. Re-run the core installer with the SAME env vars as the original install.
#        Since the installer-rerun-admin-ca-passphrase-mismatch fix (2026-09-19),
#        On a re-run none of the three secrets has to be passed at all: the installer reuses
#        the stored DB password and passphrase from /opt/venya/.env (0600 root:root) and the
#        admin CA passphrase from /etc/venya/venya-core.env (0640 root:venya) when the admin CA
#        is preserved. Passing one explicitly still wins, and is REQUIRED if that env file was
#        lost or if admin-ca/ is wiped to rotate the admin CA — do it in a root shell, not after
#        sudo, so the value is never an argument of anything:
curl -fsSL <origin>/install-venya-core.sh | sudo VENYA_SKIP_PROMPT=yes CORE_HOSTNAME=<original> bash -s
#        If an explicit value is needed, fetch and run it from a root shell instead:
#        curl -fsSL <origin>/install-venya-core.sh -o /tmp/install-venya-core.sh && sudo -i
#        VENYA_SKIP_PROMPT=yes VENYA_DB_PASSWORD='<original>' VENYA_DB_PASSPHRASE='<original>' \
#          CORE_HOSTNAME=<original> bash /tmp/install-venya-core.sh
# New CA generated; server + relay certs re-signed; system trust, well-known copy,
# and nginx bundle (root + admin) rebuilt; the core's machine-plane admin pair is
# re-minted on that core (it is not copied to any workstation — §0.1).

# --- 4. Verify the core:
curl -sS https://<core-host>/api/v1/health
# expect: {"status":"ok","checks":{"ca":"ok","admin_ca":"ok"}}

# --- 5. Every executor: re-install with a fresh token (§3). Runtime re-registration
#        is not possible (read-only /etc/venya).

# --- 6. Every workstation: refresh the CA it dials, then re-establish a session:
venya setup <core-host>    # re-fetch the NEW CA (fingerprint printed for out-of-band verification)
venya login <user-id>   # FIDO2 touch
# Then, for administrator certificate work: `venya admin cert renew` mints this
# workstation's own short-lived certificate by ceremony. The core's
# `/etc/venya/admin/` pair is NOT copied to workstations (§0.1).

# --- 7. Smoke-test end to end:
venya run --executor-id <executor-id> -- /usr/bin/true
```

If the old CA private key was compromised, treat all material it signed as compromised:
prefer wiping `admin-ca/` too (fresh admin CA + fresh admin certs everywhere) over
preserving it, and rotate the KEK (§6) if secret ciphertext exposure is in scope.

## 8. Verification quick table

| Check | Command | Expected |
|---|---|---|
| Core health | `curl -sS https://<core-host>/api/v1/health` | `{"status":"ok","version":"<server-version>","checks":{"ca":"ok","admin_ca":"ok"}}` |
| Revocation list reachable (EXECUTOR plane only — it witnesses executor/relay revocations, never admin ones; admin scoring: §4) | `curl -sS https://<core-host>/api/v1/executors/certs/revocation-list` (on the core or an executor host) | JSON list (public endpoint) |
| Executor cert expiry | `sudo /opt/venya/.venv/bin/venya exec cert status` (on executor) | remaining days > 3 |
| Executor registered/ONLINE | `venya admin list` / `venya exec status` | executor ONLINE |
| CA keypair pairing after restore | §5 openssl diff | `PAIRING OK` |
| Rotation not failing silently | `journalctl -u venya-executor \| grep -i "rotation failed"` | no hits (on pre-fix units, hits near expiry mean the RO-mount bug — upgrade the unit, §1) |

When a check compares a serial printed by the product against `openssl x509 -serial`, the two
spellings are ONE value: the canonical form is a minimum-16 rendering, openssl prints the DER
width, and they differ by exactly one leading zero for roughly 1 credential in 16. Matching is
width-insensitive (`serial_match_key`; issue 481) — never zero-pad one side to match the other.

**If `venya admin list` answers `403 Admin access requires valid client certificate`.** That one
sentence covers more than one outcome: it is what the core's admin gate returns for anything from an
absent client certificate to a core-side fault that has nothing to do with your credential. So run
the read-local check FIRST — `venya admin cert status` reads the certificate at the configured path
and reports its expiry without contacting the core. Admin certificates are short-lived by design, so
an expired pair is the common case, and `venya admin cert renew` mints a current one. Only when that
check comes back clean is the cause on the core's side, and it is worth asking whoever operates it
rather than rotating a certificate that was never the problem.

## 9. The credential-plane marker: what rotation re-issues and what it does not (#601)

Every administrator leaf the core mints carries a plane marker — an X.509
extension identifying it as machine-plane or human-plane. The middleware reads
that marker to decide which admin policy applies, and refuses a certificate
with no readable marker (fail-closed, `packages/server/src/server/middleware/auth.py`,
the `parse_plane_marker` step).

The marker's OID moved to **Tabith LLC's registered Private Enterprise Number
(`1.3.6.1.4.1.67159.1.1`)**, and that arc is now the only one the product
reads. The bounded transition window that also read an earlier arc — a
registration belonging to a different enterprise, recorded on ticket #601 and
deliberately not printed in this runbook — has been **closed and its read
branch removed**: nothing alpha-era is supported.
`parse_plane_marker` consults the registered arc only, and new mints write it.
The constant is `VENYA_PLANE_MARKER_OID`, `packages/server/src/server/ca.py`; a
certificate whose marker sits anywhere else is refused at the marker leg with
the named re-issue text, exactly as a certificate with no marker is.

**What this means for an operator:** there is no window to be inside any more.
Rotation re-issues some copies onto the registered arc and never touches
others, so a copy that was minted before the move — above all a hand-copied
leaf — now fails closed rather than being admitted while you decide. Treat
retiring those copies as part of rotation, not as an optional follow-up.

| Copy | Rotation re-issues it onto the registered arc? | Mechanism, or why not |
|---|---|---|
| Core machine-plane pair `/etc/venya/admin/admin.crt\|.key` | **Yes** | every core installer run re-issues the pair (`sign_admin_cert`) |
| Workstation human-plane short certificate | **Yes, when it is minted next** | the CSR/login-ceremony signer (`sign_admin_csr`) mints it and the mint is an explicit act — `venya admin cert renew`; there is no automatic re-mint loop in the CLI, and the leaf lives about an hour (`ADMIN_SHORT_CERT_LIFETIME_SECONDS`, `packages/server/src/server/ca.py`), so the copy in hand keeps the arc it was minted on until it is renewed |
| Admin leaf an operator **copied by hand** off a core (the `admin-cert/admin.crt` pair the pre-RF-10 copy step used to write — that step is retired from both §7 step 6 here and [installation.md](installation.md) §2; the copies it left behind are what this row is about — a copy kept for a second host, a break-glass copy on removable media) | **No** | nothing re-writes a file that lives outside the product; with the window closed a copy minted before the move is **refused**, so retire it (see the paragraph after this table) |
| Admin leaf **cached by a peer** (a workstation's on-disk `admin.crt`) | **No**, not by the core | the core never writes to another host's copy; that file changes only when the workstation mints its own replacement (`venya admin cert renew`). `venya login` alone stores a session token, not a certificate |
| `/etc/nginx/ssl/client-ca-bundle.crt` (Root + Admin CA, §1 trust boundary) | **Not applicable** | a bundle of CA certificates, and CA certificates carry no plane marker; no arc migration is owed here |
| Revocation records (`AdminCertRevocation` serials) | **Not applicable** | serial-keyed and arc-independent; a revoked serial on any arc stays revoked |

**The window is closed — what that costs you.** The legacy read was a loan with
a named exit: it was to close once every plane-bearing credential path had been
re-minted per plane (machine = installer/bootstrap mint, human = CSR/login-
ceremony signer — separate proofs). No alpha-era credential is supported, so the read
branch came out and the exit is now. A
hand-copied pre-#601 leaf **fails closed** with the named re-issue refusal, not
a silent plane default. If you hold such a copy, do not refresh it from the
core — retire it: mint your own short-lived certificate on the workstation
(`venya admin cert renew`, §0), and revoke the old serial if you cannot wait
for it to age out (§0.1). The per-plane re-mint census that the earlier
precondition asked for is recorded on #601; the refusal above is the behavior
either way.

## 10. Known issues affecting this runbook (tickets)

- `executor-cert-rotation-erofs` (H) — FIXED 2026-09-19 (unit RW path + rotate() ordering; pre-fix hosts need the unit refresh, §1); physical probe OPEN with trigger: lands with the next executor deployment or before any fleet is expected to live 30 days
- `executor-revocation-by-identity` (M) — serial-match revocation can miss a diverged identity after a failed persist (§1 residual note)
- `cli-ca-dir-default-mismatch` — FIXED 2026-09-19 (default now `/var/lib/venya/ca`; pre-fix CLIs need explicit `--ca-dir`, §5)
- `shamir-combine-no-threshold-verification` — FIXED 2026-09-19 (V2 shares carry K + checksum; below-threshold/corrupt/mixed sets fail loudly; pre-V2 files restore unverified with a CLI warning — still run the §5 pairing check)
- `export-ca-key-echoed-passphrase` — FIXED 2026-09-19 (all secret prompts now getpass; pre-fix CLIs echoed)
- `executor-dead-rotation-config` — FIXED 2026-09-19 (dead fields removed; legacy executor.toml keys still load, ignored)
- `root-ca-key-plaintext-at-rest` — FIXED (close confirmed against the shipped installer): root CA key is encrypted at rest (`bc08030`; see §0)
- `executor-ero-fs-crash-loop-on-empty-token` (H) — never deploy an executor without an install-time token (§3)
