# Deployment Configuration Requirements

Critical configuration fields that must be set before deployment. Missing these values causes hard failure at startup.

---

## Required Fields

### `recovery_code_pepper`

**Config key:** `recovery_code_pepper` (top-level field; env `VENYA_RECOVERY_CODE_PEPPER`)

**Requirement:** MUST be set to a non-empty value. A wholly missing value fails with a Pydantic `ValidationError` when `ServerConfig()` is constructed in `create_app()`; an empty value fails unconditionally (not debug-gated) during `lifespan()` startup.

**Purpose:** Server-side secret used to hash break-glass recovery codes before storing them in the database. Without a pepper, recovery code hashes are vulnerable to rainbow table attacks — an attacker with database access can precompute hashes for common recovery codes and match them against stored values.

**Error on missing (empty value; verbatim from `app.py`):**
```
RuntimeError: Recovery code pepper must be configured. Set VENYA_RECOVERY_CODE_PEPPER
in /opt/venya/.env (installer input variable: VENYA_RECOVERY_PEPPER)
or config.recovery_code_pepper. Recovery codes without a server-side
pepper are vulnerable to rainbow table attacks.
```

**Generation:** Use a CSPRNG to generate at least 32 bytes of randomness, encoded as hex or base64:
```bash
python3 -c "import secrets; print(secrets.token_hex(32))"
```

**Key rotation limitation:** Currently only one pepper version is supported. If the pepper is rotated, old recovery codes hashed under the previous pepper will no longer verify. Future key rotation will require storing multiple peppers and trying them during recovery code verification.

---

### `db.passphrase` (production only)

**Config key:** `db.passphrase` (env `VENYA_DB__PASSPHRASE` — note the DOUBLE underscore: `db` is a nested config section)

**Requirement:** MUST be set, in every mode. The missing-passphrase check in `app.py` is unconditional — the former `not config.debug` exemption was a dead letter and was removed (`ae35ae3`, 2026-09-20): `init_db()` constructs `BackendConfig` earlier in `lifespan()`, and that raises `BackendConfigurationError` on a missing passphrase before any request is served. There is NO unencrypted-storage fallback path.

**Purpose:** Passphrase used to derive the Key Encryption Key (KEK) for encrypting secrets at rest (envelope encryption: KEK wraps a per-secret DEK via AES-256-KW; values are ChaCha20-Poly1305).

**Error on missing (production; verbatim from `app.py`):**
```
RuntimeError: VENYA_DB__PASSPHRASE is not set.
Core secrets cannot be encrypted without a passphrase.
Set VENYA_DB__PASSPHRASE in /opt/venya/.env and restart
(installer input variable: VENYA_DB_PASSPHRASE).
```

**Length floor (the installer input `VENYA_DB_PASSPHRASE`, and this server key with it):** a supplied passphrase carries a minimum of **15 characters**. Below the floor the core refuses at boot: `BackendConfig` (`packages/core/src/core/engine/backend.py`, `MIN_PASSPHRASE_CODE_POINTS`) raises `BackendConfigurationError` with that refusal on the write door and on the read door. `install-venya-core.sh` asks the identical question of its `VENYA_DB_PASSPHRASE` input and refuses **before it mutates anything**, including a re-run that would reuse a stored value under the floor — repairing such an install is a deliberate reinstall, never a silent rotation. Unset, empty and whitespace-only are NOT this rule: they answer the earlier "was a passphrase supplied?" test as *not supplied*, so the length door never runs on a blank. The 64-character length is the value Venya guarantees to support and is not enforced as a maximum — a longer passphrase is accepted and used.

---

### `dns_resolver` (executor)

**Config key:** `dns_resolver` (top-level field on the EXECUTOR config; toml key `dns_resolver` in `/etc/venya/executor.toml`; env `VENYA_EXECUTOR_DNS_RESOLVER` — read only when the file does not carry the key. Precedence is `file > env > default`, see [Executor configuration precedence](#executor-configuration-precedence-file--env--default), #598)

**Requirement:** MUST be set to a valid IPv4 address. With no value the executor daemon **refuses to start** — the check runs in `ExecutorDaemon.start()` before registration, so the one-shot enrollment token is never consumed on a doomed boot. This is a named, loud failure by design — Venya never guesses your
network; there is no built-in default.

**Purpose:** The DNS resolver IP that is always allowed for sandbox egress. Hostname targets resolve only when the hostname itself is listed in the egress allowlist — the sandbox DNS proxy authorizes per domain. Without the resolver the egress policy cannot be built, so the executor refuses to start.

**Error on missing (named ERROR log then `exit 1`; verbatim from `daemon.py` `start()`):**
```
dns_resolver is not configured — refusing to start: the sandbox egress policy cannot be built without it. The resolver IP is always allowed for sandbox egress; hostname targets resolve only when the hostname itself is in the egress allowlist. Set `dns_resolver` in /etc/venya/executor.toml — that file's value is the one this daemon uses whenever the file carries the key, including as an empty value; VENYA_EXECUTOR_DNS_RESOLVER in the service environment is read only when the file does not carry `dns_resolver` at all (precedence: file > env > default, #598; find your resolver: resolvectl status or grep nameserver /etc/resolv.conf).
```

The instruction names the file first because on an installer-served host the file carries this key, so the environment
spelling cannot win there — including in the empty-value case, where the daemon refuses to start *and* the env form is
inert at once. Before #598 the sentence offered the two spellings as equals, which was true only on a host whose file
omits the key.

**How to find the value:** `resolvectl status` or `grep nameserver /etc/resolv.conf`.

**Installer knob:** `VENYA_DNS_RESOLVER` (required on fresh installs; re-runs reuse the stored `/etc/venya/executor.toml` value).

---

## Configuration Loading

The server config is a pydantic-settings `BaseSettings` class (`packages/server/src/server/config.py`). There is NO TOML config file for the server (the inert `/etc/venya/server.toml` written by old installers is actively removed; the sole file source is the env file). Sources, in precedence order:

1. Process environment variables — format `VENYA_<SECTION>__<KEY>` (single underscore after the `VENYA` prefix, DOUBLE underscore between section and key; top-level fields use `VENYA_<KEY>`)
2. The env file `$VENYA_ENV_DIR/.env` (default `/opt/venya/.env`, written by the installer)
3. Field defaults (where defined)

Unknown `VENYA_*` names are silently ignored (`extra="ignore"`) — a misspelled var is a no-op, so verify names against `config.py`.

### Executor configuration precedence (`file > env > default`)

The executor plane is **not** the server plane: it has a TOML file, `/etc/venya/executor.toml`, and that file is the
first source. Ruled 2026-10-13 (#598); stated in code at `ExecutorConfig.from_file`, which passes the parsed TOML as
explicit init arguments — the position in `pydantic-settings`' own order that makes the file outrank the environment.

Sources, in precedence order, for the executor daemon:

1. **The config file** `/etc/venya/executor.toml` — for every key it carries.
2. **Process environment variables** — format `VENYA_EXECUTOR_<KEY>` for a top-level field, `VENYA_EXECUTOR_<SECTION>__<KEY>`
   for a field inside a table. One exception is pinned: the concurrency group is reached as
   `VENYA_EXECUTOR__MAX_CONCURRENT_COMMANDS`, because that section's field carries an alias pair; the
   `VENYA_EXECUTOR_EXECUTOR__…` and `VENYA_EXECUTOR_MAX_CONCURRENT_COMMANDS` shapes are **not** read.
3. **The env file `$VENYA_ENV_DIR/.env`** (default `/etc/venya/.env`, where the installer's root-owned config lives)
   — read below the process environment (an absolute `env_file`, so it is not
   `/etc/venya/venya-executor.env`, which is a systemd `EnvironmentFile` and therefore arrives as source 2).
   The door is absolute and operator-named (ticket 919): a `.env` planted in the daemon's working directory is NOT read —
   the identity-minting daemon takes no config source from a directory any process that can write it can reach.
4. **Field defaults**, where one is defined.

**A key carried by both the file and the environment is announced at every start.** One WARNING line per key, naming the
key, both sources and which one won, before any command is served:

```
Config precedence: dns_resolver: set in the executor config file AND in the environment, to different values — file > env > default, so the file value is in use and the environment spelling is ignored (#598)
```

The line names no values, because this plane's key classes include certificate and enrollment material and the line is
emitted by the daemon, where it lands in the journal. Two spellings that ask for the **same** value produce no line:
nothing is defeated in that case, and a warning on every boot is how a real one stops being read.

**What that means for an operator:** to change a setting on an installer-served executor, edit
`/etc/venya/executor.toml`. The `VENYA_EXECUTOR_*` spelling is the way to set a key the file does **not** carry — which
is the normal shape of a container or a hand-written unit override — and it will not override a key the installer
already wrote. Read the boot lines after a restart: if the daemon reports a precedence conflict for the key you just
set, the file still owns it.

**A re-run keeps what you added.** The installer rebuilds this file on every run, and the rebuild owns the keys it
writes — `server_url`, `executor_id`, `log_level`, `daemonize`, `secret_base_fd`, `ca_bundle`,
`dns_resolver`, `relay_client_ids`, and the `[mtls]` and `[audit]` tables. Anything else you put in the file is read
back before the rebuild and written again where TOML still reads it at that level: a top-level key like
`sandbox_memory_mb = 2048` is emitted ahead of the first table header, so it stays a top-level value and still wins
over the environment, and a `[network]` or `[cert_rotation]` table you added is written after the installer's own
tables. So `[executor] max_concurrent_commands = 4` is still 4 after you upgrade. The run names each setting it
carried: `Preserved 2 operator-added executor.toml key(s) across regeneration: sandbox_memory_mb [executor]`. The
service environment file `/etc/venya/venya-executor.env` follows the same rule — only `VENYA_EXECUTOR_KEY_PASSPHRASE`
is installer-owned there — and that file is a flat key list, so placement cannot change what a line means (#738).
One case is not carried, and the run says so: a key placed **inside** one of the installer's own tables (`[mtls]`,
`[audit]`) is replaced by the installer's version of that table, and its name is printed as a drop.

For the collector-side reading of the forwarded audit stream configured under `[audit]`, see
`docs/siem-audit-stream-schema.md` — the transport, field table and delivery semantics ship in
this release; the webhook arm's environment spelling is the part that awaits its ruling (see
*SIEM Audit Stream* below).

| Key class | File wins? | Environment spelling the daemon reads | Announced when both are set |
|---|---|---|---|
| top-level field (`dns_resolver`, `log_level`, `server_url`, `sandbox_memory_mb`, …) | yes | `VENYA_EXECUTOR_<KEY>` | yes, one line per key |
| `log_level` when `--log-level` is also on the command line | no — the flag wins (the built-in default no longer counts as given, so an unset flag leaves the file in charge — #647) | `VENYA_EXECUTOR_LOG_LEVEL`, still read below the file | yes — when the file and the environment differ, one further line names the flag as the actual winner |
| key inside a table (`[mtls] cert`, `[audit] remote_url`, …) | yes | `VENYA_EXECUTOR_<TABLE>__<KEY>` | yes |
| `[executor] max_concurrent_commands` (RF-3) | yes | `VENYA_EXECUTOR__MAX_CONCURRENT_COMMANDS` — the aliased form only | yes |
| key the file does not carry | n/a | environment (then `.env`, then default) | no — nothing is being overridden |

The concurrency knob above has a floor and **no** ceiling: the code refuses `max_concurrent_commands` below 1 at config
load (`ConcurrencyConfig._at_least_one_slot`, `packages/executor/src/executor/config.py`) and checks no upper bound at
all, so nothing in the executor stops a large value — the first real wall is the **core's** shared database pool, 5
connections plus 10 overflow, in a process the executor cannot see, and each relayed command in flight can hold one of
those 15 for as long as its own relay timeout allows (the relay route dials with `timeout=300`, so up to 300 seconds:
`execute_command_on_executor`, `packages/server/src/server/routes/executors.py`). Setting the knob above that wall does
not damage correctness; it moves latency and throughput, because would-be queries then wait on the pool instead of
running. Re-derive both numbers rather than trusting this sentence, which is a snapshot of the tree at your checkout:

```bash
# the core's shared pool: expect pool_size=5 and max_overflow=10 in _create_engine
git -C <venya-dev> show origin/dev:packages/core/src/core/engine/backend.py | grep -n 'pool_size=\|max_overflow='
# and that the executor carries no pool of its own: expect zero
grep -rn 'pool_size' <venya-dev>/packages/executor/src | wc -l
```

### Environment Variable Mapping (examples)

**Every row in this table is a core/server-plane field**, read by the core's `ServerConfig`
(`packages/server/src/server/config.py`) from the process environment under the `VENYA_` prefix with the `__` section
delimiter, or from `$VENYA_ENV_DIR/.env` (default `/opt/venya/.env`). None of them is an executor setting: the executor is
a separate plane with its own model (`ExecutorConfig`), its own file (`/etc/venya/executor.toml`) and its own prefix
(`VENYA_EXECUTOR_`), so setting one of these names on an executor box does not change the value recorded here. Two rows
read as executor settings and are not — mapped below the table.

| Config field | Environment Variable |
|-----------|---------------------|
| `recovery_code_pepper` | `VENYA_RECOVERY_CODE_PEPPER` |
| `db.passphrase` | `VENYA_DB__PASSPHRASE` |
| `db.database_url` | `VENYA_DB__DATABASE_URL` |
| `session.session_timeout` | `VENYA_SESSION__SESSION_TIMEOUT` |
| `fido2.enrollment_token_ttl` (minutes) | `VENYA_FIDO2__ENROLLMENT_TOKEN_TTL` |
| `fido2.user_verification` (discouraged\|preferred\|required) | `VENYA_FIDO2__USER_VERIFICATION` |
| `fido2.attestation_posture` (open\|strict) | `VENYA_FIDO2__ATTESTATION_POSTURE` |
| `fido2.attestation_trust_dir` (path) | `VENYA_FIDO2__ATTESTATION_TRUST_DIR` |
| `executor_enrollment.token_ttl_seconds` | `VENYA_EXECUTOR_ENROLLMENT__TOKEN_TTL_SECONDS` |
| `executor_enrollment.require_token` | `VENYA_EXECUTOR_ENROLLMENT__REQUIRE_TOKEN` |

`fido2.user_verification` defaults to **discouraged** on this release, and the
shipped default stays discouraged (ruling `R-2857`). The validator accepts
exactly three values — `discouraged`, `preferred`, `required` — and refuses
any other. Request behaviour: the assertion path continues to enforce the UV
flag only when a ceremony stores `required`, so the stricter setting binds the
assertion path to the flag the ceremony stored. The PIN-less cost sits beside
that choice and is taken on knowingly, in the ruling's words: "a PIN-less
authenticator, and any passkey, reaches the admin plane on a touch alone --
the PIN barrier on an admin key is that key's own policy, not venya's, and no
per-plane (admin-vs-user) distinction exists in code or docs."

`fido2.attestation_posture` defaults to **open** and stays there on this release.
Open records the attestation and accepts; strict is the enterprise posture and is
opt-in per deployment. Under strict, enrollment asks the authenticator for a packed
statement and checks it against a trust set: an allowlisted AAGUID plus the pinned
roots its certificate chains to. Both halves are data files (`aaguids.txt` and
`roots/*.pem`), read from the package's own `attestation_roots/` directory and from
the directory `VENYA_FIDO2__ATTESTATION_TRUST_DIR` names, which ADDS to the bundle
and never replaces it. A refusal names its channel — `fmt_none`, `fmt_unsupported`,
`aaguid_not_allowed`, `untrusted_root`, `unverifiable` (a SELF attestation: no
certificate to walk, and its AAGUID is self-reported by the very key it claims to
name, so the list cannot vouch it), `invalid_attestation` or `no_pinned_roots`
(the last is the fail-closed loader's own: strict with zero parseable pinned roots
refuses every enrollment under that name, never a silent open) — and changes nothing
about a credential that is already enrolled. The bundled set ships empty until a root
is intaken by the rule in that directory's README, so a deployment that turns strict
on without pinning anything refuses every enrollment loudly rather than passing it.
An unreadable trust file stops startup naming the file. The FIDO metadata service is
never dialed: roots arrive as files an operator pins.

**Corpus bias, one honest sentence:** under `open` the fleet's measured AAGUID corpus
(what a `strict` allowlist is grown from) accrues only from **CLI** enrollments — a
browser strips the attestation per spec, so a browser-heavy fleet's corpus can read a
Yubico model as absent when it is merely unrecorded. Absence from the corpus is not
evidence of "not Yubico"; widen the allowlist from a recorded CLI registration or an
intaken root, never from a model's silence.

`executor_enrollment.require_token` defaults to **true** (landed at `f1a6486`,
2026-09-20; the pre-GitLab ticket slug was `executor-rotation-require-token-400`,
which is **not** issue #400): `POST /api/v1/executors/register`
without a valid enrollment token is rejected 400. Setting it `false` restores open
enrollment — any host reaching the core can mint an executor identity (physically
proven); do not disable outside deliberately open test networks. Rotation interaction:
see `cert-rotation-runbook.md` §1 (tokenless `rotate()` is exempt for the verified
incumbent credential — clean revocation state plus serial == current record).
| `cors.origins` (JSON list) | `VENYA_CORS__ORIGINS` |

**Plane map for the two rows an operator misreads as executor settings:**

| Row above | What it actually is | Why the spelling misleads |
|---|---|---|
| `executor_enrollment.token_ttl_seconds`, `executor_enrollment.require_token` | **Core/server plane.** `ExecutorEnrollmentConfig` is a section of `ServerConfig`; it governs how the CORE admits executors (`POST /api/v1/executors/register`). | `VENYA_EXECUTOR_ENROLLMENT__*` is the core's `VENYA_` prefix plus the `EXECUTOR_ENROLLMENT__` section — not the executor's `VENYA_EXECUTOR_` prefix. The executor model has no `executor_enrollment` field; its own registration secret is the separate `bootstrap.enrollment_token`. |
| `session.session_timeout` | **Core/session plane.** A `ServerConfig` section field, enforced by the session manager (`core/iam/session_manager.py`) and the auth middleware (`server/middleware/auth.py`), both fed from `server_config.session` by `build_core_session_config` (`server/session_gate_config.py`). | **Core-only.** The executor plane carries no session fields: #620 removed them, so `VENYA_EXECUTOR_SESSION__SESSION_TIMEOUT` and a `[session]` block in `/etc/venya/executor.toml` are unknown keys that load and change nothing (`ExecutorConfig.model_config` uses `extra="ignore"`; pinned by `packages/executor/tests/test_config.py`, which asserts `not hasattr(cfg, "session")`). What an operator CAN set is the core spelling above — `VENYA_SESSION__SESSION_TIMEOUT` in the server env file — read by the core's `ServerConfig` and fed to the two enforcers named in the middle column. Nothing on the executor side changes it: the two planes are read by different processes from different models, and no executor path feeds `build_core_session_config`. |

Installer-level input variables (e.g. `VENYA_DB_PASSWORD`, `VENYA_DB_PASSPHRASE`, `VENYA_RECOVERY_PEPPER`, `CORE_HOSTNAME`) are consumed by `install-venya-core.sh`, which writes the correctly-named server variables into `/opt/venya/.env`. Setting an installer var in the server's environment does nothing. `VENYA_DB_PASSPHRASE` is checked on the way in: the installer refuses a value under the **15-character floor** named in [`db.passphrase`](#dbpassphrase-production-only) before it mutates anything, so a short passphrase never reaches `.env`.

### The admin mTLS trio — the three names, and the file that holds them

An operator who meets `VENYA_ADMIN_MTLS__KNOWN_ADMIN_IDS` on a refusal — the 403 sentence
`ADMIN_ALLOWLIST_403_DETAIL` in `packages/server/src/server/middleware/auth.py` prints it — is
looking for these three names. All three are fields of the `admin_mtls` section of `ServerConfig`
(the `AdminMTLSConfig` model in `packages/server/src/server/config.py`), so all three are read the
same way as every row in the mapping table above.

| Config field | Environment Variable | What it holds |
|---|---|---|
| `admin_mtls.enabled` | `VENYA_ADMIN_MTLS__ENABLED` | Whether admin endpoints require mTLS at all. Default `false`. |
| `admin_mtls.ca_cert` | `VENYA_ADMIN_MTLS__CA_CERT` | The path of the admin CA certificate used to verify a presented client certificate. |
| `admin_mtls.known_admin_ids` | `VENYA_ADMIN_MTLS__KNOWN_ADMIN_IDS` | The allowed admin identities (SAN DNS or CN values), written as a JSON list. Empty refuses every admin certificate. |

**The file is `$VENYA_ENV_DIR/.env` — default `/opt/venya/.env`** (source 2 of the loading list
above). The core installer writes all three there when admin mTLS is on: the block in
`install-venya-core.sh` that appends `VENYA_ADMIN_MTLS__ENABLED`, `VENYA_ADMIN_MTLS__CA_CERT` and
`VENYA_ADMIN_MTLS__KNOWN_ADMIN_IDS` to `$INSTALL_DIR/.env`, the last of them seeded from
`VENYA_ADMIN_IDENTITY`. The same three names are installer-managed keys, so a re-run rewrites them —
`UPGRADE.md` carries which keys a template owns (`MANAGED_ENV_KEYS` in `install-venya-core.sh` lists all
three).

**Two routes reach that file, and this entry names both.** The route the refusal expects is the
installer re-run: the block that writes `VENYA_ADMIN_MTLS__ENABLED`, `VENYA_ADMIN_MTLS__CA_CERT` and
`VENYA_ADMIN_MTLS__KNOWN_ADMIN_IDS` into `$INSTALL_DIR/.env` is followed by `chmod 600` and
`chown venya:venya` on that file, so the file belongs to the service user. The other route is a hand
edit, and it runs as `venya` or as root — not as the operator who met the 403 from a workstation,
which is why the wire sentence points at the installer rather than at an editor.

**What this entry does not say:** which value answers if one of these names also sits in the unit's
`EnvironmentFile`, `/etc/venya/venya-core.env`. Nothing in the shipped record settles that question
and this page does not guess at it. What `architecture.md` states is the mechanism split — the unit's
`EnvironmentFile` arrives in the service's own environment, the `.env` file is loaded by the settings
model — and `UPGRADE.md` states which keys a re-run owns. Which carrier answers a name carried by both
files is a runtime question, it is not answered anywhere in this repo today, and it is not answered
here. What this entry settles is only where the three names are written and where they are read.

### Metrics scrape port — `VENYA_METRICS_PORT` (not a `ServerConfig` field)

One core-side name is deliberately **outside** the table above: `VENYA_METRICS_PORT`. It is read
straight off the process environment by `start_metrics_server` in
`packages/server/src/server/app.py` (`os.environ.get(METRICS_PORT_ENV_VAR)`), not by
`ServerConfig`, and that difference is what decides where you set it.

| Field | Value |
|---|---|
| What it opens | The Prometheus scrape endpoint that publishes the shipped `venya_*` counters, histograms and gauge. Without it the metrics exist in the process and no one outside can read them. |
| Shipped default | **`10011`**, set by `Environment=VENYA_METRICS_PORT=10011` in `systemd/venya-core.service` (#653), so a freshly installed core answers a scrape with no operator step. The number is derived, not habitual: it is unprivileged, it is unassigned on both tcp and udp in the IANA port registry, it sits below the Linux ephemeral floor, and it is outside the Prometheus/Grafana/Kubernetes bands a co-tenant on a monitoring host is likely to hold. The earlier default was `9091`, which is a Prometheus pushgateway's own port. |
| Bind address | **`127.0.0.1` only, hardcoded.** The endpoint is plain unauthenticated HTTP; it is listed with the other localhost-only listens in [FIREWALL.md](FIREWALL.md). |
| Reachable from | The core host itself. A remote Prometheus scrapes it by running on that host or through a collector placed there — not by opening the port. |
| Read the counters | On the core: `curl -s http://127.0.0.1:10011/metrics` (pipe to `grep venya_` to see the families). |
| Change the port | `sudo systemctl edit venya-core` and set a different `Environment=VENYA_METRICS_PORT=<port>` in the `[Service]` drop-in, then `sudo systemctl daemon-reload && sudo systemctl restart venya-core`. Never edit `/etc/systemd/system/venya-core.service` by hand: the core installer rewrites that file from the shipped template on every re-run, and your edit is gone the next time it runs. |
| Close the door | Same drop-in, set it empty (`Environment=VENYA_METRICS_PORT=`). An empty or absent value binds nothing and logs nothing — the pre-#653 default, kept working on purpose. |

**The SIEM stream's own counters live here too** — the loss face the audit-stream reports asked for:
`venya_siem_buffer_dropped_total` (lines the emitter buffer shed at its bound),
`venya_siem_stream_overflow_total` (lines the staged handoff shed while a send was in flight),
`venya_siem_destination_lapsed{destination="…"}` (1 while an arm is in its give-up state), and
`venya_siem_no_tls_verdict_sessions_total{destination="…"}` (sessions this core wrote to and then saw the
collector hang up with no TLS verdict, so the count was claimed at-least-once rather than confirmed). All
four are read from the running stream at scrape time — the surface holds no copy of the numbers — and while a stream is bound all four are present: zero with no loss, a per-destination `0` while
an arm is armed and has never seen that shape. With the section not configured the two counters still read
`0` (that is what they mean since process start), while `venya_siem_destination_lapsed` and
`venya_siem_no_tls_verdict_sessions_total` are **absent** — no line for either at all, no `# TYPE` header.
Absence there is *no data because nothing is configured*, not *no loss*: an alert keyed on the name
finds the deployment unconfigured rather than healthy, and the healthy idle face is what a `0` sample
means. Before this row the drop counts existed only in process memory and the WARNING lines; an
operator watching a stream that was silently shedding rows had nothing to watch.

The refused-at-accept name counts a shape the other three cannot see: a collector that takes the TLS
session, lets the write finish, and then closes without sending an alert is a healthy-looking batch to
`delivered`, to `lapsed`, and to the log line the sender prints — which is why an operator reading only
those could watch a stream lose rows for minutes and see nothing move. A non-zero value is
not a delivery failure claim in either direction: the rows may be held by the collector, or they may not.
What it says is that this core cannot prove it, that the same batch is retried only while it stays
buffered, and that the collector's client-certificate trust list is the thing to check. The matching
sentence is on the console as one WARNING per cycle that sees the shape, and
`docs/siem-audit-stream-schema.md` §7 carries the vocabulary.

**Do not put this name in `$VENYA_ENV_DIR/.env`.** A `pydantic-settings` env file is loaded into
the model, never into `os.environ`, so `VENYA_METRICS_PORT` sitting in `/opt/venya/.env` is read
by nobody: the variable has to be in the service's actual environment, which is what the unit's
`Environment=` line (or a drop-in) provides. A port set in a file nothing binds to looks
configured and is not (#653 is exactly that failure — the code path was always there, and until
the unit carried the name no default install ever opened it).

**A value that is not a usable port number aborts startup.** `int()` on the variable is not
wrapped, and an out-of-range or negative one raises before the bind: a typo in the drop-in makes
the service exit rather than serve quietly without telemetry. That is the shipped posture, not a
bug, and `packages/server/tests/test_metrics_bind_failsoft_653.py` pins it from both sides.

**A port the host will not give up does NOT abort startup.** Two failures are a fact about the
machine, not about your value — `EADDRINUSE` (something else already holds the port) and `EACCES`
(a port below 1024, which the unit cannot grant because it adds only `CAP_IPC_LOCK`) — and the
service carries `Restart=always`, so a refused bind that raised would put the whole core into a
crash loop over an observability surface. It is instead logged at `ERROR` on every boot that hits
it, naming the port, the OS reason, what you lose (`venya_*` counters unreadable) and the drop-in
above that fixes it, and the core serves with the door dark. `packages/server/tests/test_metrics_bind_failsoft_653.py`
pins the loud-and-serving half; the cell that drives a negative value pins that the `except` was
not widened to swallow the misconfiguration with it.

The executor plane has **no** equivalent endpoint: nothing in `packages/executor/src` reads
`VENYA_METRICS_PORT` and `systemd/venya-executor.service` sets none. This asymmetry is a recorded
scope boundary (#653 AC5), pinned by that same test, not an oversight to fill in quietly.

---

## SIEM Audit Stream — the section that arms the stream, and the two names it reads

**Config key:** `[siem]` section in the core's environment file (`/opt/venya/.env` under
`VENYA_ENV_DIR`), read by `ServerConfig.siem` as `SiemStreamConfig`.

**The posture first, because it is the reassuring half: an installation that never writes this section
sends nothing.** No emitter is built, no transport is constructed, no socket is opened, no background task
is started, and the audit write path behaves exactly as it did before a stream existed. Nothing in this
section defaults to on, and no installer writes it today — the two names below are operator-written, so a
deployment turns the stream on with its eyes open.

| Name | Required | Shipped default | What it does |
|---|---|---|---|
| `VENYA_SIEM__COLLECTOR_HOST` | yes | none — a section without it refuses to load | The collector this core sends to, as a bare host name. A scheme, a port or a slash in the value is refused at load: the transport is TLS 6514 only and takes no other address form (`R-2941`). |
| `VENYA_SIEM__CA_CERT_PATH` | yes | none — required, and the file must exist | The CA that signed the collector's leaf. A path that does not exist refuses to load rather than starting a stream that verifies nothing (`R-2941`). |

**The certificate this core presents is not a setting.** Mutual TLS is the shipped posture on both arms, and
the credential that makes it true is minted by this core, under its own sender-issuing CA, when the stream
needs it: minted in memory, presented from memory, dropped there. `VENYA_SIEM__CLIENT_CERT_PATH` and
`VENYA_SIEM__CLIENT_KEY_PATH` are therefore **removed**, not deprecated — an armed stream always self-mints,
so there is no pair left to point at, no half-set combination, and no key for an operator to place on a
filesystem. Two consequences in the operator's own terms:

- **The leaf states a window you can read.** Its common name is `siem-sender-g<N>`, carrying the same
  generation number the Governance Export Pack leaves carry, so one inspection command names both families;
  it is valid for 30 days; and it carries the client-authentication purpose alone, never server
  authentication. The core re-mints it before that window closes — a day of margin, checked ahead of an
  attempt rather than after a failure — so a long-running core never presents an expired credential, and a
  restart mints a fresh one. Nothing is stored for the LEAF to come back from: no sender key exists on disk
  anywhere, on this host or on the sink's. What is on disk is CA material: the sender-issuing pair
  (`siem-sender-ca.key` encrypted, `siem-sender-ca.crt` public) that the product bootstraps in this core's
  own `0700` CA directory at the armed stream's first mint — the certificate a collector anchors on is a
  copy of that public half, and its CN is `Venya SIEM Sender CA`.
- **A stream that cannot mint says so.** If the core's CA directory is unusable — the sender CA unreadable,
  or the passphrase behind it missing — the destination is announced as a
  handshake failure — a registration problem named as one, never as an outage — and it lapses on the shipped
  attempt bound like any other unreachable sink. It does not dial with no certificate, which is what the
  removed pair made possible: one name set and the other unset sent the audit trail unauthenticated while
  looking healthy.

**Read at load, and only at load, on purpose.** These two name the destination and its trust anchor, and
an installer step that swaps a certificate is a restart event, so the section is validated once when the
core starts and a bad value stops the process instead of running with a degraded posture. The four values an
operator changes while the stream runs — the backoff base and cap, the request timeout and the delivery
attempt bound — are a different block: they are read fresh from the live environment on every cycle, and
they are spelled `VENYA_SIEM_*` with one underscore, because the `[siem]`-section namespace belongs to
these two destination names and the model refuses unknown keys. Both blocks are listed here so the
spelling difference is visible where an operator reads it: the section keys configure the destination, the
one-underscore keys configure the retry behaviour, and a name in the wrong namespace refuses the config
load by naming itself.

**What a working section then does:** the core's audit trail is forwarded to the collector as RFC 5424
syslog over TLS 6514. The same section also carries a webhook destination — the `webhook_url` field, and
optionally its own trust anchor `webhook_ca_cert_path` — and when those are set the same events are posted
there as newline-delimited JSON objects, `https://` only. Those two field names are written here rather
than as environment names on purpose: `R-3098` accepted the destination spellings above and no others,
so the webhook environment spelling awaits the same word and is not listed as a knob until it lands. Both
destinations read one buffer and one
cleared decision per row, so at-least-once means the same thing on both arms; one of them being down does
not silence the other (`R-3040` Q1=A, cl.7). The field table, the class enumeration and the delivery
statements are `docs/siem-audit-stream-schema.md`; the control claims are `docs/controls.md`.

**Out of scope for this section, and worth saying plainly so nobody hunts for it:** there is no plaintext
port, no UDP, no per-destination authentication choice, and no enable flag — the section is the enable. A
deployment that wants the stream writes the section and restarts the core.

---

## Governance Export Pack — the enable knob, the page bound, the capture window, and the anchor an auditor holds

### `VENYA_SIEM_EXPORT_PAGE_ROWS` — how many ledger rows one page of a pack render answers

**Config key:** none. Like `VENYA_METRICS_PORT` above, this name sits deliberately **outside** the
`[siem]`-style section namespace: `env_nested_delimiter="__"` routes `VENYA_SIEM__<NAME>` into
`SiemStreamConfig`, which forbids unknown keys, so a one-underscore arm name written into the
section form would refuse the whole config load. The pack reads its block straight off the process
environment at every page decision (`SIEM_EXPORT_PACK_ENV_KEYS` in
`packages/core/src/core/siem_export_pack.py`).

| | |
|---|---|
| Field | `SiemExportPackSettings.page_rows` |
| Shipped default | **`page_rows = 500`** — a default an operator can change, never a constant. The number is inherited, not chosen: it equals `AuditForwarderConfig.max_batch_lines`, the shipped forwarder's own batch bound, and a cell asserts the two still agree. |
| Read | Once per page of the id-range walk, from the live environment — so a value raised between two pages changes the size of the second fetch. A key captured at import is the failure class this posture exists to prevent. |
| Malformed value | Refuses, naming the key. A present-but-unparseable value that quietly fell back to 500 would leave an operator believing they had changed something. |
| Absent value | The default stands, silently and correctly. |

### `VENYA_SIEM_EXPORT_ENABLED` — whether this deployment answers a pack request at all

**Config key:** none — same placement rule as `VENYA_SIEM_EXPORT_PAGE_ROWS` just above: these are the
arm's own `VENYA_SIEM_*` names, read off the live process environment, not `[siem]`-section fields.

| | |
|---|---|
| Field | `SiemExportSignSettings.enabled` (`packages/server/src/server/siem_export_sign.py`) |
| Shipped default | **`enabled = false`** — a default an operator changes, not a constant, and the change is theirs to make. The arm is off at install because a pack is an audit-disclosure artifact: it renders every ledger row of each class the request selects. |
| Read | **At the decision, once the process holds the key.** The route reads the block on every request, so a core whose environment carries the name answers differently from the next request on — no value is snapshotted at import (`R-3040` cl.4). Arming it is still a deployment act, and the road is the one `VENYA_METRICS_PORT` above uses: this name is not one of `ServerConfig`'s declared fields, so a `pydantic-settings` env file cannot deliver it — set it in the service's own environment (`sudo systemctl edit venya-core`, `Environment=VENYA_SIEM_EXPORT_ENABLED=true` in the `[Service]` drop-in), then `sudo systemctl daemon-reload && sudo systemctl restart venya-core`. After that, changing the value and re-sending is the whole act. A green cell that flips the key between two requests injects it into the process it is testing: it proves the per-request read, not the deployment road. |
| Accepted spellings | `1` / `true` / `yes` / `on` to arm, `0` / `false` / `no` / `off` to stand down. Anything else REFUSES with the key named: a typo that silently meant the default is the inert-knob class this table exists to end. |
| **Not at** `$VENYA_ENV_DIR/.env` | Writing this name into `/opt/venya/.env` looks configured and is not: that file reaches the server only as `ServerConfig`'s `env_file`, and pydantic loads it into the model, never into `os.environ` — and this key is not a declared field of that model. Same reason as `VENYA_METRICS_PORT` above; the same measurement answered it there (ticket 653). The two files the core installer owns are not durable places either: a completing re-run rewrites `/etc/venya/venya-core.env` with the names it owns — `VENYA_CA_KEY_PASSPHRASE` always, and on an admin-mTLS run also `VENYA_ADMIN_CA_KEY_PASSPHRASE`, `VENYA_ADMIN_CERT` and `VENYA_ADMIN_KEY`, one passphrase and three names rather than four secrets (ticket 845 moved the admin passphrase onto the face that writes it, so a run with that gate off carries it instead) — and rewrites the unit from the shipped template, so a hand-added line in either is gone next time. The drop-in survives both. |
| While off | `POST /api/v1/admin/export-pack` answers `409` with `REFUSE_PACK_DISABLED` and the key name, and writes **no bytes at all** — not an empty pack, not a destination directory. |
| While a destination is taken | `POST /api/v1/admin/export-pack` answers `409` with `REFUSE_PACK_DESTINATION_TAKEN` and the path, and again writes no pack bytes: a completed pack is a signed artifact someone may have copied off, so the build will not replace it. The refusal is journalled as `export_pack_refused` with that reason, as every other refusal arm is. Two roads finish the request — name another destination, or remove that directory yourself once you are sure no auditor holds the pack. A destination interrupted mid-write is a different case and is rewritten by the next build. |
| Reachability | The route rides the existing admin door (`require_admin`) at `/api/v1/admin/export-pack`; it is a human-admin endpoint and nothing on this road is unauthenticated. |
| What a pack states about the span | The signed manifest carries `requested_first_id` and `requested_last_id` — the span the request named, echoed as it was given — beside `ledger_ceiling_at_capture`, the highest ledger id when the pack was captured. A pack that rendered nothing therefore says which kind of nothing it is: an empty range inside the ledger, or a range the ledger never reached (ticket 824; the export-pack paragraph of `docs/siem-audit-stream-schema.md` §5). No new request field, no new refusal: an above-ceiling span is still answered with a pack. |

### `VENYA_SIEM_EXPORT_CAPTURE_WINDOW_SECONDS` — how fresh the CRL a pack embeds must be

**Config key:** none, same reason as above.

| | |
|---|---|
| Field | `SiemExportSignSettings.capture_window_seconds` |
| Shipped default | The value of `REVOCATION_SNAPSHOT_MAX_AGE_SECONDS`, **imported** rather than restated — the same freshness ceiling the revocation-liveness snapshot refuses at. Two freshness ceilings in one product is the split-brain ticket 603 exists to prevent, so this default
is inherited and auditable against its source. |
| Read | At every pack close, from the live environment. |
| Effect | The build mints one CRL at close and refuses the pack when that list is older than the window: a stale list embedded as current is the defaulting this arm refuses rather than works around. A value ≤ 0 refuses at the settings layer, naming the key, because a zero window would reject every pack while reading like a tuning knob. |
| Malformed value | Refuses, naming the key. |

### The pack's anchor: what the auditor holds, and what a pack carries

A Governance Export Pack is verified by someone who may be nowhere near the machine that made it, so
the artifact carries its own evidence and the trust comes from one number recorded elsewhere.

- **The trusted value is a fingerprint, not a file.** At CA generation, at re-issue, and at a preserved
  re-install, `install-venya-core.sh` prints the CA certificate's SHA-256 fingerprint. Record it where
  you keep your recovery material. Anyone can copy a public certificate, so **the pack carries the CA
  certificate** as the verifiable value while your recorded fingerprint stays the trusted one;
  verification compares them and fails closed. Possession of a fetched certificate establishes nothing —
  do not bootstrap the anchor by downloading it from the very host whose signature you are checking.
- **A generation, not "the current CA".** Each pack names the `anchor_generation` it was signed under,
  and rotating the CA mints a new generation instead of replacing the old one. Old packs in an
  auditor's hands keep verifying; retirement of a generation is a published act, never a silent one.
- **The revocation answer is captured, and only a whole answer ships.** The build mints one CRL at
  close and embeds it, and it refuses the pack when the revocation population is larger than the list
  the pack is allowed to carry — absence from a truncated list is not absence of revocation. The
  manifest names the capture instant `T` as that CRL's own `lastUpdate`, so the claim and the evidence
  are one reading.
- **Verify at `T`, and never re-mint the CRL.** Shipped CRLs carry `nextUpdate` one hour after
  `lastUpdate`, so a verifier that asked today's clock would reject a sound pack tomorrow morning. The
  verifier replays path validation **at `T`** against the certificate and the list **inside the pack**:
  it never re-mints, never freshness-checks the embedded list, never consults the deployment's current
  CA, and never uses the system trust store. Offline, as a non-root reader, with two inputs: the pack
  directory and the fingerprint you recorded.
- **Nothing long-lived is left behind.** The signing keypair exists only for one build, signs the
  manifest once, and is destroyed at close — no key file, no directory-mode change anywhere. The
  deployment CA's `0700` directory keeps guarding `ca.key`, and the copy-out is done by reading.

Both names in the two tables above carry the owner's confirmed spelling (`O1480`, ticket 1402), and the
documentation guard reads the arm's two key tables — `SIEM_EXPORT_PACK_ENV_KEYS` and
`SIEM_EXPORT_SIGN_ENV_KEYS` — so a reference row that no parser reads fails the suite instead of shipping
as a knob nobody honours.

---

## Bounded Executor Knobs

### `cert_rotation.max_revocation_failures` (executor)

**Config key:** `[cert_rotation] max_revocation_failures` in `/etc/venya/executor.toml`; env
`VENYA_EXECUTOR_CERT_ROTATION__MAX_REVOCATION_FAILURES` (read only when the file does not carry the key — precedence is
`file > env > default`, #598). Field: `CertificateRotationConfig.max_revocation_failures` in
`packages/executor/src/executor/config.py`.

| | |
|---|---|
| Shipped default | **`3`** — consecutive revocation checks that get no answer before the executor stops serving. A fault, never a revocation: the core has neither confirmed nor revoked the credential (#442, #603). |
| Valid range | **`1`–`1000`, inclusive.** Set by `ge=1` / `le=1000` on the field (#660). |
| Out of range | **Refused at config load** with a Pydantic `ValidationError` naming the field and the bound it broke — for either spelling, the TOML file and the environment. Never clamped, never silently accepted, never a traceback at the daemon. |

**Why a floor at 1.** The daemon's threshold test is `>=` (`packages/executor/src/executor/daemon.py`, in `_main_loop`)
against a failure counter that starts at `0`. A setting of `0` therefore trips that comparison on a **healthy**
executor's very first tick, before any revocation answer has had a chance to arrive — the outage stop becomes a
self-stop, and the fleet halts with a core that is answering fine. Before #660 nothing refused that value.

**Why a ceiling at 1000.** The same main loop beats once every 30 s, so 1000 unanswered checks is roughly **8.3 hours**
of serving on an credential nobody has confirmed — long past the point where the ruled outage stop means anything. An
operator who needs more than that does not have a tuning request, they have a typo, a copy-paste, or a hostile TOML.

**Pinned by:** `packages/executor/tests/test_config.py`, `TestCertificateRotationConfig` — both bounds loadable, both
ends refused, and the refusal reached through `ExecutorConfig.from_file` on a real TOML shape, not only by building the
model in a test.

---

## Validation Timing

Two layers:

- **Construction time** (`ServerConfig()` inside `create_app()`): fields declared without defaults — `recovery_code_pepper` — raise a Pydantic `ValidationError` before the app exists.
- **`lifespan()` startup** (before the first request is served): empty-pepper and missing-passphrase checks raise `RuntimeError`.

Together these ensure:

- Developers learn about misconfiguration early (during local deployment)
- Production deployments never start with missing critical config
- Failed startups exit immediately with a clear error message (no partial initialization)

---

## Database Identity

The core server holds **two** PostgreSQL roles, split by trust boundary:

| Role | Identity | Authentication | Rights |
|------|----------|----------------|--------|
| `venya` | **owner / ops / migrations** | password (SCRAM, TCP loopback) — installer `VENYA_DB_PASSWORD` | full DDL + DML, database owner |
| `venya_audit` | **server runtime** | **peer over the local Unix socket, no password** | DML on all tables **except** `UPDATE, DELETE` on `audit_events` |

**How it works.** The installer creates `venya_audit LOGIN` with **no password** and maps the OS service user to it: a `pg_ident.conf` line (`venya_map venya venya_audit`) plus a `pg_hba.conf` line (`local venya venya_audit peer map=venya_map`). The server's runtime `VENYA_DB__DATABASE_URL` is the socket URL `postgresql://venya_audit@/venya?host=/var/run/postgresql` — it carries **no password**, so `/opt/venya/.env` holds no credential for the runtime DB identity. Migrations and ops work still connect as the owner role `venya` over TCP with the installer password.

**What that socket URL also carries.** The startup disk-encryption assurance reads this same value (`packages/server/src/server/utils/disk_encryption.py`), so an empty authority with a `?host=` socket path means *this machine*, and the directory it inspects is the **running** cluster's: resolved from `pg_lsclusters` first, then the server's own `SHOW data_directory`, then a cluster directory under `/var/lib/postgresql`. It never selects a cluster by sort order — the rule issue #496 set for the installer's writer applies to this read too, because the wrong cluster here would mean an encryption statement about the wrong volume — and a DSN naming a host on another machine still answers "could not determine", rather than inspecting this box (#740).

**Trust boundary:** authentication relies on the OS kernel verifying the `venya` user identity — the connection is trusted exactly as far as "this process runs as the `venya` service account on this host". There is no stored secret to steal, rotate, or leak: removing the trust anchor means changing the OS user, which changes the whole service.

**Failure mode:** if the application runs as the wrong OS user, it will fail to start (peer authentication refuses the connection). This is a security feature, not a bug — a misconfigured identity must not silently fall back to a weaker one.

**Audit trail:** because every server connection presents as `venya_audit`, PostgreSQL's own logs attribute each statement to the runtime role, making it easy to trace actions back to the specific service instance. The owner role's activity (ops, migrations) is distinctly visible as `venya`.

**Append-only enforcement.** Migration `031_audit_append_only_grants` grants `venya_audit` `SELECT, INSERT, UPDATE, DELETE, REFERENCES` on all current tables (REFERENCES is mandatory — the schema is FK-dense and INSERTs into a referencing table check REFERENCES on the referenced table), and sets `ALTER DEFAULT PRIVILEGES` so tables/sequences created by future migrations are granted automatically. It finishes with `REVOKE UPDATE, DELETE ON audit_events` — the app can INSERT audit events (logging) and SELECT them (audit API) but can never modify or delete them; only the owner role can. This is what makes the published "append-only audit log" guarantee a database-enforced property rather than a code convention (issue #66, G9). The grant surface is pinned by `packages/core/tests/test_migration_031_audit_append_only.py`; the behavioral proof is the post-deploy bench (INSERT/SELECT allowed, UPDATE/DELETE refused for `venya_audit`; both allowed for the owner).

**Upgrading an existing install:** re-run the installer — it creates the role, appends the peer-map lines (marker-guarded), rewrites the runtime URL, and the 031 migration applies the grants. The uninstaller drops the role and removes the pg config lines.

---

## Related

- `cli-reference.md` — complete CLI command/argument reference (generated from the parser)
- `cert-rotation-runbook.md` — Executor certificate rotation procedures
- `bandit-nosec-suppressions.md` — Security scanner suppression list
