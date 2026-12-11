# Venya CLI Reference

<!-- GENERATED FILE — DO NOT HAND-EDIT.
     Source of truth: packages/cli/src/venya_cli/cli.py create_parser().
     Regenerate (from the repository root): uv run -p 3.14 python packages/cli/scripts/gen_cli_reference.py
     Enforced by packages/cli/tests/test_cli_reference_doc.py (drift = RED,
     every example argv is parse-validated, every leaf command has >=1 example). -->

Complete reference for the `venya` workstation CLI. Every command, argument, default, and
constraint below is generated from the live argument parser — it cannot disagree with the
shipped binary. Examples use placeholder values and are parse-validated by the test suite.

**Global options** (before the command): `-v` / `--verbose` (tracebacks on error), `-h` / `--help`.

**Exit codes:** `0` success · `1` runtime/command error (details also tee'd to `venya.log` in the
config dir) · `2` argparse usage error (bad/missing arguments). No command given prints help
and exits `1`.

**Config:** `venya config show|set-server|clear-token` manage the per-user config file
(server URL, access token) under `~/.config/venya` (Linux), `~/Library/Application Support/venya` (macOS), `%APPDATA%\venya` (Windows).
`VENYA_CONFIG` overrides that location and must name the config **file** — not the directory holding it.
When it is set, the file it names is the one read; a path that yields no readable file stops the command with
the path named, and no built-in server URL is printed in its place.

## Contents

- [`venya init`](#venya-init)
- [`venya store`](#venya-store)
- [`venya get`](#venya-get)
- [`venya list`](#venya-list)
- [`venya delete`](#venya-delete)
- [`venya update-metadata`](#venya-update-metadata)
- [`venya audit`](#venya-audit)
- [`venya siem`](#venya-siem) *(group)*
  - [`venya siem reconcile`](#venya-siem-reconcile)
- [`venya admin`](#venya-admin) *(group)*
  - [`venya admin enroll`](#venya-admin-enroll)
  - [`venya admin remove`](#venya-admin-remove)
  - [`venya admin configure-user`](#venya-admin-configure-user)
  - [`venya admin list`](#venya-admin-list)
  - [`venya admin create-user`](#venya-admin-create-user)
  - [`venya admin set-command-policy`](#venya-admin-set-command-policy)
  - [`venya admin get-command-policy`](#venya-admin-get-command-policy)
  - [`venya admin add-allowed-command`](#venya-admin-add-allowed-command)
  - [`venya admin key-version`](#venya-admin-key-version) *(group)*
    - [`venya admin key-version list`](#venya-admin-key-version-list)
    - [`venya admin key-version deactivate`](#venya-admin-key-version-deactivate)
    - [`venya admin key-version revoke`](#venya-admin-key-version-revoke)
    - [`venya admin key-version rotate-status`](#venya-admin-key-version-rotate-status)
    - [`venya admin key-version rollback`](#venya-admin-key-version-rollback)
  - [`venya admin rotate-key`](#venya-admin-rotate-key)
  - [`venya admin core-relay-cert`](#venya-admin-core-relay-cert) *(group)*
    - [`venya admin core-relay-cert list`](#venya-admin-core-relay-cert-list)
    - [`venya admin core-relay-cert revoke`](#venya-admin-core-relay-cert-revoke)
    - [`venya admin core-relay-cert register`](#venya-admin-core-relay-cert-register)
  - [`venya admin revoke-executor`](#venya-admin-revoke-executor)
  - [`venya admin remove-executor`](#venya-admin-remove-executor)
  - [`venya admin executor-enroll`](#venya-admin-executor-enroll)
  - [`venya admin list-executor-tokens`](#venya-admin-list-executor-tokens)
  - [`venya admin list-tokens`](#venya-admin-list-tokens)
  - [`venya admin issue-token`](#venya-admin-issue-token)
  - [`venya admin revoke-token`](#venya-admin-revoke-token)
  - [`venya admin re-enroll`](#venya-admin-re-enroll)
  - [`venya admin export-ca-cert`](#venya-admin-export-ca-cert)
  - [`venya admin export-sender-ca-cert`](#venya-admin-export-sender-ca-cert)
  - [`venya admin export-ca-key`](#venya-admin-export-ca-key)
  - [`venya admin split-ca-key`](#venya-admin-split-ca-key)
  - [`venya admin restore-ca-key`](#venya-admin-restore-ca-key)
  - [`venya admin init-admin-ca`](#venya-admin-init-admin-ca)
  - [`venya admin generate-admin-cert`](#venya-admin-generate-admin-cert)
  - [`venya admin revoke-admin-cert`](#venya-admin-revoke-admin-cert)
  - [`venya admin reissue-recovery-code`](#venya-admin-reissue-recovery-code)
  - [`venya admin cert`](#venya-admin-cert) *(group)*
    - [`venya admin cert status`](#venya-admin-cert-status)
    - [`venya admin cert renew`](#venya-admin-cert-renew)
    - [`venya admin cert restore-name`](#venya-admin-cert-restore-name)
- [`venya role`](#venya-role) *(group)*
  - [`venya role create`](#venya-role-create)
  - [`venya role list`](#venya-role-list)
  - [`venya role get`](#venya-role-get)
  - [`venya role delete`](#venya-role-delete)
  - [`venya role members`](#venya-role-members)
  - [`venya role add-member`](#venya-role-add-member)
  - [`venya role remove-member`](#venya-role-remove-member)
- [`venya recovery`](#venya-recovery)
- [`venya run`](#venya-run)
- [`venya exec`](#venya-exec) *(group)*
  - [`venya exec register`](#venya-exec-register)
  - [`venya exec cert`](#venya-exec-cert) *(group)*
    - [`venya exec cert status`](#venya-exec-cert-status)
    - [`venya exec cert renew`](#venya-exec-cert-renew)
    - [`venya exec cert revoke`](#venya-exec-cert-revoke)
  - [`venya exec heartbeat`](#venya-exec-heartbeat)
  - [`venya exec audit`](#venya-exec-audit)
  - [`venya exec status`](#venya-exec-status)
  - [`venya exec list`](#venya-exec-list)
  - [`venya exec availability`](#venya-exec-availability)
- [`venya config`](#venya-config) *(group)*
  - [`venya config show`](#venya-config-show)
  - [`venya config set-server`](#venya-config-set-server)
  - [`venya config clear-token`](#venya-config-clear-token)
- [`venya agent`](#venya-agent) *(group)*
  - [`venya agent mint`](#venya-agent-mint)
  - [`venya agent renew`](#venya-agent-renew)
  - [`venya agent redeem`](#venya-agent-redeem)
- [`venya credential`](#venya-credential) *(group)*
  - [`venya credential list`](#venya-credential-list)
  - [`venya credential add`](#venya-credential-add)
  - [`venya credential remove`](#venya-credential-remove)
- [`venya enroll`](#venya-enroll)
- [`venya login`](#venya-login)
- [`venya setup`](#venya-setup)

---

## `venya init`

Bootstrap the core

```
venya init <USER_ID> [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `USER_ID` (positional) | **yes** | string | — | User ID for first admin |
| `--installation-reset` | no | flag | false (flag) | Reset core to pre-initialization state before starting: deletes every credential, enrollment token, role membership and session, every user except system, and the admin and user roles. Runs unattended while nothing is enrolled; on a core that already has an admin it takes a signed-in admin, and the wipe has no undo short of restoring a backup — every key has to be enrolled again. |

*Hidden / deprecated (accepted but not shown in `--help`):*

- `--skip-migrations` — deprecated no-op, accepted for compatibility (prints a warning). Hidden via `argparse.SUPPRESS`.

**Examples**

```bash
venya init jsmith  # bootstrap the core; jsmith becomes the first admin
venya init jsmith --installation-reset  # start over on a core that already has an admin: needs a signed-in admin, and the wipe deletes every credential, enrollment token, role membership and session, every user except system, and the admin and user roles, with no undo short of restoring a backup
```

## `venya store`

Store a secret

```
venya store <KEY> [VALUE] --roles ROLES [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `KEY` (positional) | **yes** | string | — | Secret key |
| `VALUE` (positional, nargs=?) | no | string | — | Secret value; '-' or omitted reads stdin BYTE-EXACT, incl. any trailing newline (interactive TTY: hidden prompt; use 'printf %s' when piping single-line values) |
| `--roles` | **yes** | repeatable/space-separated list | — | Role(s) to scope the secret to (comma- and/or space-separated) |
| `--key-version` | no | string | — | Key version ID to encrypt with (default: server's active key version) |
| `--metadata`, `-m` | no | repeatable (accumulates) | — | Metadata key=value pair (can be specified multiple times) |
| `--shape` | no | string | — | How this secret is consumed (ssh-password, ssh-key, http-netrc, http-header-file, mysql-defaults, ipmi-passfile, askpass, sudo-stdin, env:NAME, or a custom name) |
| `--usage` | no | string | — | Command template for humans/agents; reference the secret only via {secret_path} (e.g. 'sshpass -f {secret_path} ssh user@host cmd') |

**Examples**

```bash
venya store db/password --roles app  # value omitted -> read from stdin (hidden prompt on a TTY)
venya store db/password sekrit --roles app readers  # value inline, scoped to two roles
venya store db/password - --roles app -m purpose=ci  # '-' also reads stdin; -m adds metadata
```

## `venya get`

Retrieve a secret

```
venya get <KEY> [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `KEY` (positional) | **yes** | string | — | Secret key |
| `--unmask` | no | flag | false (flag) | Return plaintext (requires re-authentication) |

**Examples**

```bash
venya get db/password  # masked value (secrets are masked by default)
venya get db/password --unmask  # plaintext — requires re-authentication with a security key
```

## `venya list`

List secrets

```
venya list [PREFIX] [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `PREFIX` (positional, nargs=?) | no | string | — | Optional key prefix filter |
| `--user-id` | no | string | — | User ID for authentication (required if no token stored) |
| `--executor` | no | string | — | Filter by executor metadata field |
| `--purpose` | no | string | — | Filter by purpose metadata field |
| `--username` | no | string | — | Filter by username metadata field |
| `--json` | no | flag | false (flag) | Output in JSON format |

**Examples**

```bash
venya list  # all secrets visible to you
venya list db/  # keys under the db/ prefix
venya list --purpose ci  # filter by a metadata field
venya list --json  # machine-readable result
```

## `venya delete`

Delete a secret

```
venya delete <KEY>
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `KEY` (positional) | **yes** | string | — | Secret key to delete |

**Examples**

```bash
venya delete db/password  # delete a secret (fails if still referenced by an execution session)
```

## `venya update-metadata`

Update metadata for a secret

```
venya update-metadata <KEY> [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `KEY` (positional) | **yes** | string | — | Secret key to update |
| `--metadata`, `-m` | no | repeatable (accumulates) | — | Metadata key=value pair (can be specified multiple times) |
| `--shape` | no | string | — | How this secret is consumed (ssh-password, ssh-key, http-netrc, http-header-file, mysql-defaults, ipmi-passfile, askpass, sudo-stdin, env:NAME, or a custom name) |
| `--usage` | no | string | — | Command template for humans/agents; reference the secret only via {secret_path} (e.g. 'sshpass -f {secret_path} ssh user@host cmd') |

**Examples**

```bash
venya update-metadata db/password -m purpose=ci -m owner=team-a  # replace metadata key=value pairs
```

## `venya audit`

Query audit log (command text is the stored display copy; execution_sessions.command_argv is the authoritative argument list, which is not part of this response)

```
venya audit [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `--user` | no | string | — | Filter by user ID |
| `--key` | no | string | — | Filter by secret key |
| `--start-date` | no | string | — | Start date (ISO format) |
| `--end-date` | no | string | — | End date (ISO format) |
| `--days` | no | int | — | Query last N days |
| `--hours` | no | int | — | Query last N hours |
| `--event-type` | no | string | — | Filter by event type, exact match (e.g. secret_value_disclosed) |
| `--limit` | no | int | `100` | Max results (default 100) |
| `--offset` | no | int | `0` | Result offset |
| `--json` | no | flag | false (flag) | Output in JSON format |

**Examples**

```bash
venya audit --days 7  # last 7 days of audit events
venya audit --key db/password --json  # events for one secret, machine-readable
venya audit --user jsmith --limit 50  # filter by user, cap results
```

## `venya siem`

SIEM stream operations

```
venya siem
```

Subcommands:

- [`venya siem reconcile`](#venya-siem-reconcile) — Report which (id, timestamp) pairs the ledger claims that the collector's census does not hold

### `venya siem reconcile`

Report which (id, timestamp) pairs the ledger claims that the collector's census does not hold

```
venya siem reconcile --claim CLAIM --census CENSUS
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `--claim` | **yes** | string | — | Path to the core's claim: a Governance Export Pack directory, or a file of JSON rows |
| `--census` | **yes** | string | — | Path to the collector's report: JSON rows carrying the same id and timestamp names |

**Examples**

```bash
venya siem reconcile --claim /var/lib/venya/export/pack --census /srv/siem/collector.ndjson  # which (id, timestamp) pairs the ledger claims that the collector does not report holding
venya siem reconcile --claim claim.ndjson --census census.ndjson  # two files of JSON rows; exit 0 reconciled, 1 mismatch, 2 inconclusive
```

## `venya admin`

Admin operations

```
venya admin
```

Subcommands:

- [`venya admin enroll`](#venya-admin-enroll) — Enroll a new user
- [`venya admin remove`](#venya-admin-remove) — Remove a user
- [`venya admin configure-user`](#venya-admin-configure-user) — Configure user settings
- [`venya admin list`](#venya-admin-list) — List all registered users
- [`venya admin create-user`](#venya-admin-create-user) — Create a new user and issue an enrollment token
- [`venya admin set-command-policy`](#venya-admin-set-command-policy) — Set executor command policy
- [`venya admin get-command-policy`](#venya-admin-get-command-policy) — Get current executor command policy
- [`venya admin add-allowed-command`](#venya-admin-add-allowed-command) — Add a command to the strict allowlist
- [`venya admin key-version`](#venya-admin-key-version) — Key version management
- [`venya admin rotate-key`](#venya-admin-rotate-key) — Rotate the key encryption key
- [`venya admin core-relay-cert`](#venya-admin-core-relay-cert) — Manage the core relay client credentials (the certificate the core presents at executor :8443)
- [`venya admin revoke-executor`](#venya-admin-revoke-executor) — Revoke an executor certificate
- [`venya admin remove-executor`](#venya-admin-remove-executor) — Remove an executor row (revokes its current certificate; refused while execution sessions are retained)
- [`venya admin executor-enroll`](#venya-admin-executor-enroll) — Generate an enrollment token for an executor — the admin certificate this road answers to lives on the core host, so run it there
- [`venya admin list-executor-tokens`](#venya-admin-list-executor-tokens) — List enrollment-token occupancy for one executor — states and timestamps, never token material
- [`venya admin list-tokens`](#venya-admin-list-tokens) — List all enrollment tokens for a user
- [`venya admin issue-token`](#venya-admin-issue-token) — Revoke old tokens and issue a new enrollment token
- [`venya admin revoke-token`](#venya-admin-revoke-token) — Revoke one enrollment token by its plane-tagged id
- [`venya admin re-enroll`](#venya-admin-re-enroll) — Deactivate credentials and issue a new enrollment token
- [`venya admin export-ca-cert`](#venya-admin-export-ca-cert) — Export the CA certificate (for distribution to executors)
- [`venya admin export-sender-ca-cert`](#venya-admin-export-sender-ca-cert) — Export the sender-issuing CA certificate (the public half a collector anchor is copied from)
- [`venya admin export-ca-key`](#venya-admin-export-ca-key) — Export the CA private key (encrypted with passphrase)
- [`venya admin split-ca-key`](#venya-admin-split-ca-key) — Split CA key using Shamir's Secret Sharing
- [`venya admin restore-ca-key`](#venya-admin-restore-ca-key) — Restore CA key from shares or encrypted backup
- [`venya admin init-admin-ca`](#venya-admin-init-admin-ca) — Initialize the admin CA (create key/cert pair; requires VENYA_ADMIN_CA_KEY_PASSPHRASE)
- [`venya admin generate-admin-cert`](#venya-admin-generate-admin-cert) — Sign an admin client certificate
- [`venya admin revoke-admin-cert`](#venya-admin-revoke-admin-cert) — Revoke an admin certificate by serial number (final for that credential; a person's session spends one ceremony)
- [`venya admin reissue-recovery-code`](#venya-admin-reissue-recovery-code) — Reissue your own break-glass recovery code (session + elevation + admin mTLS)
- [`venya admin cert`](#venya-admin-cert) — Admin certificate management (status, renew)

### `venya admin enroll`

Enroll a new user

```
venya admin enroll <USER_ID>
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `USER_ID` (positional) | **yes** | string | — | User ID to enroll |

**Examples**

```bash
venya admin enroll jsmith  # issue an enrollment token for a new user
```

### `venya admin remove`

Remove a user

```
venya admin remove <USER_ID>
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `USER_ID` (positional) | **yes** | string | — | User ID to remove |

**Examples**

```bash
venya admin remove jsmith  # remove a user
```

### `venya admin configure-user`

Configure user settings

```
venya admin configure-user <USER_ID>
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `USER_ID` (positional) | **yes** | string | — | User ID to configure |

**Examples**

```bash
venya admin configure-user jsmith  # this build offers no user setting, so the command refuses and names why (#625)
```

### `venya admin list`

List all registered users

```
venya admin list [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `--json` | no | flag | false (flag) | Output in JSON format |

**Examples**

```bash
venya admin list  # all registered users
venya admin list --json  # machine-readable
```

Reaches the core and lists every registered user. Five environment inputs are read: the address is resolved in the order VENYA_SERVER_URL, then config.json (managed by `venya config`), then the built-in default http://localhost:8000 — this verb has no --server-url flag, so with nothing set the default is dialed. VENYA_ADMIN_CERT and VENYA_ADMIN_KEY name the admin certificate pair: when both are set and readable the command authenticates with the certificate and no ceremony is needed, otherwise it asks for a security key. VENYA_CA_CERT names the CA bundle used to verify the core's TLS certificate (the variable the installer advertises); SSL_CERT_FILE names it too and is read when VENYA_CA_CERT is unset; when neither is set the CA installed by `venya setup` is used, and when neither resolves the dial is refused. --json changes only the output format. The admin-gate outcome, named here and in the generated reference — the core's admin gate answers this path with 403 when the admin certificate is missing or does not verify against the admin CA, when it is revoked, or when the certificate's identity is not on this core's admin allow-list; the refusal detail names the failed check, and docs/deployment-config.md names the allow-list slot and the admin mTLS keys.

### `venya admin create-user`

Create a new user and issue an enrollment token

```
venya admin create-user <USERNAME> [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `USERNAME` (positional) | **yes** | string | — | User ID (e.g. 'jsmith') |
| `--display-name` | no | string | — | Human-readable display name |
| `--roles` | no | string | — | Comma-separated list of role names to assign |
| `--json` | no | flag | false (flag) | Output in JSON format |

**Examples**

```bash
venya admin create-user jsmith --display-name 'Jane Smith' --roles app,devs  # create a user, assign roles, and issue an enrollment token
venya admin create-user jsmith --json  # machine-readable (token included)
```

### `venya admin set-command-policy`

Set executor command policy

```
venya admin set-command-policy {strict|balanced|permissive} [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `PRESET` (positional) | **yes** | one of: `strict`, `balanced`, `permissive` | — | Policy preset |
| `--custom-allowed` | no | repeatable/space-separated list | — | Allowed-commands list (comma- and/or space-separated); REPLACES the stored list |
| `--custom-dangerous` | no | repeatable/space-separated list | — | Dangerous-patterns list (comma- and/or space-separated); REPLACES the stored list |

**Examples**

```bash
venya admin set-command-policy strict  # allowlist-only execution policy
venya admin set-command-policy balanced  # default middle tier
venya admin set-command-policy permissive --custom-dangerous 'sudo, su'  # replace the dangerous-pattern list (CSV; --custom-allowed for the allowlist)
```

### `venya admin get-command-policy`

Get current executor command policy

```
venya admin get-command-policy [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `--json` | no | flag | false (flag) | Output in JSON format |

**Examples**

```bash
venya admin get-command-policy  # show the active executor command policy
```

### `venya admin add-allowed-command`

Add a command to the strict allowlist

```
venya admin add-allowed-command <COMMAND_PATH>
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `COMMAND_PATH` (positional) | **yes** | string | — | Full path to allowed command |

**Examples**

```bash
venya admin add-allowed-command /usr/sbin/apache2ctl  # add a binary to the strict allowlist
```

### `venya admin key-version`

Key version management

```
venya admin key-version
```

Subcommands:

- [`venya admin key-version list`](#venya-admin-key-version-list) — List all key versions
- [`venya admin key-version deactivate`](#venya-admin-key-version-deactivate) — Deactivate a key version
- [`venya admin key-version revoke`](#venya-admin-key-version-revoke) — Revoke a key version
- [`venya admin key-version rotate-status`](#venya-admin-key-version-rotate-status) — Show rotation job progress
- [`venya admin key-version rollback`](#venya-admin-key-version-rollback) — Roll back a failed rotation job

#### `venya admin key-version list`

List all key versions

```
venya admin key-version list [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `--json` | no | flag | false (flag) | Output in JSON format |

**Examples**

```bash
venya admin key-version list --json  # all key-encryption-key versions and their states
```

#### `venya admin key-version deactivate`

Deactivate a key version

```
venya admin key-version deactivate <VERSION_ID>
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `VERSION_ID` (positional) | **yes** | string | — | Version ID |

**Examples**

```bash
venya admin key-version deactivate 3  # deactivate a version (existing secrets stay decryptable until re-encrypted)
```

#### `venya admin key-version revoke`

Revoke a key version

```
venya admin key-version revoke <VERSION_ID>
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `VERSION_ID` (positional) | **yes** | string | — | Version ID |

**Examples**

```bash
venya admin key-version revoke 3  # revoke a key version by ID (compromise path; irreversible)
```

#### `venya admin key-version rotate-status`

Show rotation job progress

```
venya admin key-version rotate-status
```

*Takes no arguments.*

**Examples**

```bash
venya admin key-version rotate-status  # progress of the running rotation job
```

#### `venya admin key-version rollback`

Roll back a failed rotation job

```
venya admin key-version rollback <JOB_ID>
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `JOB_ID` (positional) | **yes** | string | — | Rotation job ID |

**Examples**

```bash
venya admin key-version rollback JOB_ID  # roll back a failed rotation job by ID
```

### `venya admin rotate-key`

Rotate the key encryption key

```
venya admin rotate-key
```

*Takes no arguments.*

**Examples**

```bash
venya admin rotate-key  # rotate the key-encryption key (server generates the new KEK)
```

### `venya admin core-relay-cert`

Manage the core relay client credentials (the certificate the core presents at executor :8443)

```
venya admin core-relay-cert
```

Subcommands:

- [`venya admin core-relay-cert list`](#venya-admin-core-relay-cert-list) — List registered core relay credentials
- [`venya admin core-relay-cert revoke`](#venya-admin-core-relay-cert-revoke) — Revoke a core relay credential by serial
- [`venya admin core-relay-cert register`](#venya-admin-core-relay-cert-register) — Register a core relay credential from its certificate

#### `venya admin core-relay-cert list`

List registered core relay credentials

```
venya admin core-relay-cert list [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `--json` | no | flag | false (flag) | Output in JSON format |

**Examples**

```bash
venya admin core-relay-cert list  # every registered core relay credential and whether it is revoked
```

#### `venya admin core-relay-cert revoke`

Revoke a core relay credential by serial

```
venya admin core-relay-cert revoke [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `--serial` | no | string | — | Hex serial of the relay credential to revoke (up to 64 chars, any case/padding). Give this OR --cert-file. A serial the registry does not name is REFUSED, not accepted. |
| `--reason` | no | string | `unspecified` | Revocation reason (default: unspecified) |
| `--cert-file` | no | string | — | Revoke the serial READ from this certificate instead of typing one. Mutually exclusive with --serial; one of the two is required. |

**Examples**

```bash
venya admin core-relay-cert revoke --serial 000000000000abcd  # revoke one relay credential by serial; a serial the registry does not name is REFUSED, not accepted
venya admin core-relay-cert revoke --cert-file /etc/venya/relay/relay-client.crt  # revoke the credential READ from that file, so no serial is hand-typed
```

#### `venya admin core-relay-cert register`

Register a core relay credential from its certificate

```
venya admin core-relay-cert register --cert-file CERT_FILE
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `--cert-file` | **yes** | string | — | Path to the relay client certificate (PEM) |

**Examples**

```bash
venya admin core-relay-cert register --cert-file /etc/venya/relay/relay-client.crt  # add the core's own relay credential to the registry from its certificate
```

### `venya admin revoke-executor`

Revoke an executor certificate

```
venya admin revoke-executor <EXECUTOR_ID> [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `EXECUTOR_ID` (positional) | **yes** | string | — | Executor ID to revoke |
| `--serial` | no | string | — | Revoke ONLY this certificate serial (hex, up to 64 chars) without revoking the executor identity — for orphaned/predecessor credentials. Omit for the identity form (terminal: re-enrollment then requires a NEW executor_id). |

**Examples**

```bash
venya admin revoke-executor venya-exec-1  # revoke an executor certificate; the server then refuses to relay to it
```

### `venya admin remove-executor`

Remove an executor row (revokes its current certificate; refused while execution sessions are retained)

```
venya admin remove-executor <EXECUTOR_ID>
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `EXECUTOR_ID` (positional) | **yes** | string | — | Executor ID to remove |

**Examples**

```bash
venya admin remove-executor venya-exec-1  # remove an executor row (revokes its current certificate; refused while execution sessions are retained)
```

### `venya admin executor-enroll`

Generate an enrollment token for an executor — the admin certificate this road answers to lives on the core host, so run it there

```
venya admin executor-enroll <EXECUTOR_ID> [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `EXECUTOR_ID` (positional) | **yes** | string | — | Executor ID to enroll |
| `--output-dir` | no | string | — | Directory to write token and CA certs (creates token, core-server-ca.crt, admin-ca.crt) |

**Examples**

```bash
venya admin executor-enroll venya-exec-1  # print a bootstrap enrollment token for an executor
venya admin executor-enroll venya-exec-1 --output-dir /secure/enroll  # write token + CA certs to a directory for transfer
```

### `venya admin list-executor-tokens`

List enrollment-token occupancy for one executor — states and timestamps, never token material

```
venya admin list-executor-tokens <EXECUTOR_ID>
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `EXECUTOR_ID` (positional) | **yes** | string | — | Executor ID to inspect |

**Examples**

```bash
venya admin list-executor-tokens venya-exec-1  # enrollment-token occupancy for one executor — states and timestamps, never token material (ticket 753's read path)
```

### `venya admin list-tokens`

List all enrollment tokens for a user

```
venya admin list-tokens <USER_ID> [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `USER_ID` (positional) | **yes** | string | — | User ID |
| `--json` | no | flag | false (flag) | Output in JSON format |

**Examples**

```bash
venya admin list-tokens jsmith  # all enrollment tokens for a user
```

### `venya admin issue-token`

Revoke old tokens and issue a new enrollment token

```
venya admin issue-token <USER_ID> [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `USER_ID` (positional) | **yes** | string | — | User ID |
| `--json` | no | flag | false (flag) | Output in JSON format |

**Examples**

```bash
venya admin issue-token jsmith  # revoke old tokens and issue a fresh one
```

### `venya admin revoke-token`

Revoke one enrollment token by its plane-tagged id

```
venya admin revoke-token <TOKEN_ID>
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `TOKEN_ID` (positional) | **yes** | string | — | Plane-tagged token id: 'user:<id>' or 'exec:<id>'. A bare integer names a row in both token planes and the server refuses it. |

**Examples**

```bash
venya admin revoke-token TOKEN_ID  # revoke a single enrollment token
```

### `venya admin re-enroll`

Deactivate credentials and issue a new enrollment token

```
venya admin re-enroll <USER_ID> [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `USER_ID` (positional) | **yes** | string | — | User ID to re-enroll |
| `--json` | no | flag | false (flag) | Output in JSON format |

**Examples**

```bash
venya admin re-enroll jsmith  # deactivate a user's credentials and issue a new enrollment token (lost-key path)
```

### `venya admin export-ca-cert`

Export the CA certificate (for distribution to executors)

```
venya admin export-ca-cert [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `--output`, `-o` | no | string | — | Output file path (default: stdout) |
| `--ca-dir` | no | string | — | CA directory path (default: /var/lib/venya/ca) |

**Examples**

```bash
venya admin export-ca-cert  # CA certificate to stdout (distribute to executors)
venya admin export-ca-cert -o /secure/venya-ca.crt  # write to a file
```

### `venya admin export-sender-ca-cert`

Export the sender-issuing CA certificate (the public half a collector anchor is copied from)

```
venya admin export-sender-ca-cert [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `--output`, `-o` | no | string | — | Output file path (default: stdout) |
| `--ca-dir` | no | string | — | CA directory path (default: /var/lib/venya/ca) |

**Examples**

```bash
venya admin export-sender-ca-cert  # sender-issuing CA certificate to stdout (the collector anchor)
venya admin export-sender-ca-cert -o /secure/sender-ca.pem  # write to a file
```

A per-user CLI install is usually not executable by the user that owns the core's CA directory, so run the CLI from the core's own environment: the installer's default puts it at `/opt/venya/.venv/bin/venya`, and a custom `VENYA_INSTALL_DIR` moves that path.

### `venya admin export-ca-key`

Export the CA private key (encrypted with passphrase)

```
venya admin export-ca-key --output OUTPUT [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `--output`, `-o` | **yes** | string | — | Output file path for encrypted key |
| `--ca-dir` | no | string | — | CA directory path (default: /var/lib/venya/ca) |

**Examples**

```bash
venya admin export-ca-key -o /secure/admin-ca.key.enc  # export the CA key, encrypted with the CA passphrase
```

### `venya admin split-ca-key`

Split CA key using Shamir's Secret Sharing

```
venya admin split-ca-key --threshold THRESHOLD --shares SHARES --output-dir OUTPUT_DIR [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `--threshold`, `-t` | **yes** | int | — | Minimum shares needed to reconstruct (K) |
| `--shares`, `-s` | **yes** | int | — | Total number of shares to create (N) |
| `--output-dir`, `-d` | **yes** | string | — | Directory to write share files |
| `--ca-dir` | no | string | — | CA directory path (default: /var/lib/venya/ca) |

**Examples**

```bash
venya admin split-ca-key -t 2 -s 3 -d /secure/shares  # Shamir split: any 2 of 3 shares reconstruct the key
```

### `venya admin restore-ca-key`

Restore CA key from shares or encrypted backup

```
venya admin restore-ca-key --mode {shares|backup} [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `--mode` | **yes** | one of: `shares`, `backup` | — | Restore mode: from shares (SSS) or from encrypted backup file |
| `--shares` | no | repeatable/space-separated list | — | Share files for SSS restore (e.g., share-1 share-2 share-3) |
| `--backup-file` | no | string | — | Encrypted backup file for backup restore mode |
| `--ca-dir` | no | string | — | CA directory path (default: /var/lib/venya/ca) |

**Examples**

```bash
venya admin restore-ca-key --mode shares --shares share-1 share-2  # reconstruct from SSS shares
venya admin restore-ca-key --mode backup --backup-file /secure/admin-ca.key.enc  # restore from the encrypted backup
```

### `venya admin init-admin-ca`

Initialize the admin CA (create key/cert pair; requires VENYA_ADMIN_CA_KEY_PASSPHRASE)

```
venya admin init-admin-ca --output-dir OUTPUT_DIR
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `--output-dir` | **yes** | string | — | Directory to create admin CA key/cert in |

**Examples**

```bash
venya admin init-admin-ca --output-dir /var/lib/venya/ca/admin-ca  # create the admin CA key/cert pair (VENYA_ADMIN_CA_KEY_PASSPHRASE must be set; #547)
```

### `venya admin generate-admin-cert`

Sign an admin client certificate

```
venya admin generate-admin-cert <IDENTITY> --output-dir OUTPUT_DIR [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `IDENTITY` (positional) | **yes** | string | — | Admin identity (used as CN and SAN DNS name) |
| `--ca-dir` | no | string | — | Admin CA directory path (default: $VENYA_ADMIN_CA_DIR or /var/lib/venya/ca/admin-ca) |
| `--output-dir` | **yes** | string | — | Directory to write admin cert/key to |
| `--machine-plane` | no | flag | false (flag) | Mark the minted certificate for the machine credential plane. Opt-in: without this flag the command refuses and writes nothing — the admin gate admits only plane-marked credentials (two-plane model, RF-6). Human-plane certificates come from the sign-in security-key ceremony, never from this command. |

**Examples**

```bash
venya admin generate-admin-cert admin1 --output-dir /etc/venya/admin --machine-plane  # sign an admin client certificate marked for the machine plane (identity = CN + SAN DNS name; the flag is opt-in — without --machine-plane the command refuses and writes nothing, ticket 835). A marked mint is not admission: the admin gate also requires this identity to be on the server's admin allow-list (VENYA_ADMIN_MTLS__KNOWN_ADMIN_IDS), and the command says nothing about whether it is, because it cannot read the server's configuration (ticket 838)
```

`venya admin generate-admin-cert` writes the leaf on this workstation and sends nothing to the core, so a freshly minted credential is **not** in the core's `admin_credentials` population until something enrolls it: restart the core with `VENYA_ADMIN_CERT` pointing at the certificate it presents, or enroll it explicitly at `POST /api/v1/admin/certs/register`, which reads the serial and common name off the presented PEM — never off the request body — so it cannot enroll an arbitrary serial, and records the decision in the audit log as `admin_cert_registered`. Until then a revoke for it comes back `REFUSE_UNREGISTERED_ADMIN_CERT`, and once the certificate exists nowhere the product cannot prove the CA issued the serial and cannot record the revocation at all. Revocability is also per slot: a machine-plane leaf revokes only its own slot (`REFUSE_CROSS_SLOT_ADMIN_CERT`), so a leaf whose CN belongs to another slot needs a person — a login session plus the elevation token from the security-key ceremony — to revoke it.

### `venya admin revoke-admin-cert`

Revoke an admin certificate by serial number (final for that credential; a person's session spends one ceremony)

```
venya admin revoke-admin-cert --serial SERIAL [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `--serial` | **yes** | string | — | Hex serial number of certificate to revoke |
| `--reason` | no | string | `unspecified` | Revocation reason (default: unspecified) |
| `--certificate-file` | no | string | — | PEM file of the certificate whose serial is being revoked. Only needed when the core's registry holds no row for that serial (a registry restore can lose one): the CA signature on the certificate is the proof the CA issued it, verified by the core against its admin anchors. The certificate is public material — the private half is never read, never asked for. |
| `--server-url` | no | string | — | Core server URL (default: VENYA_SERVER_URL, then config.json) |

**Examples**

```bash
venya admin revoke-admin-cert --serial 1A2B3C  # revoke by hex serial; mTLS bundle then rejects it
```

The request field is `serial` — the one value the durable audit rows for this act (`admin_cert_revoked`, already-revoked arm included, and `admin_cert_revoke_refused`) spell `serial_number`, as does the `admin_cert_revocations` registry column too — so a field name copied off the audit trail and posted back as a revoke request is refused by the strict model with 422: read `serial_number` in the ledger to see what happened, and post `serial` to act. The serial itself prints at two widths — the canonical form is lowercase hex at a minimum of 16 characters (`SERIAL_HEX_MIN_WIDTH`), `openssl x509 -serial` prints the DER integer width, and the two differ by one leading zero for roughly 1 credential in 16 — ONE value: matching is width-insensitive (`serial_match_key`; issue 481), so never zero-pad one side to match the other.

### `venya admin reissue-recovery-code`

Reissue your own break-glass recovery code (session + elevation + admin mTLS)

```
venya admin reissue-recovery-code
```

*Takes no arguments.*

**Examples**

```bash
venya admin reissue-recovery-code  # reissue your own break-glass code (session bearer + elevation touch + admin mTLS); the new code prints ONCE and the old one dies immediately
```

### `venya admin cert`

Admin certificate management (status, renew)

```
venya admin cert
```

Subcommands:

- [`venya admin cert status`](#venya-admin-cert-status) — Show the admin certificate's remaining lifetime (read-local, no network)
- [`venya admin cert renew`](#venya-admin-cert-renew) — Mint a fresh short-lived admin certificate (session + security-key ceremony)
- [`venya admin cert restore-name`](#venya-admin-cert-restore-name) — Re-admit a revoked admin name to the mint door (one ceremony; the certificate stays revoked)

#### `venya admin cert status`

Show the admin certificate's remaining lifetime (read-local, no network)

```
venya admin cert status [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `--cert-path` | no | string | — | Path to the admin certificate (default: $VENYA_ADMIN_CERT). The private key is never read — a lifetime check needs only the certificate. |
| `--within` | no | int | — | Also advise renewing if the certificate dies inside MINUTES of job-window minutes (the advisory never changes the exit code) |

**Examples**

```bash
venya admin cert status  # remaining lifetime of $VENYA_ADMIN_CERT (read-local; no request, no ceremony, no key read)
venya admin cert status --within 15  # also advise renewing if it dies inside a 15-minute job window
venya admin cert status --cert-path /opt/venya/admin/admin.crt  # explicit certificate path
```

#### `venya admin cert renew`

Mint a fresh short-lived admin certificate (session + security-key ceremony)

```
venya admin cert renew [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `--cert-path` | no | string | — | Where to write the new certificate (default: $VENYA_ADMIN_CERT). This is an OUTPUT path — `renew` writes it and never reads a certificate from it. |
| `--key-path` | no | string | — | Where to write the new private key, mode 0600 (default: $VENYA_ADMIN_KEY). Unlike `admin cert status`, the key path is an OUTPUT: the keypair is generated on this workstation and the private key never leaves it. |
| `--server-url` | no | string | — | Core server URL (default: VENYA_SERVER_URL, then config.json) |
| `--user-id` | no | string | — | User ID to authenticate as for the login session (default: from config) |

**Examples**

```bash
venya admin cert renew  # mint a fresh short-lived admin certificate at the configured pair (login session + security-key ceremony)
venya admin cert renew --cert-path /opt/venya/admin/admin.crt --key-path /opt/venya/admin/admin.key  # name both output paths explicitly
venya admin cert renew --server-url https://core.example.com --user-id jsmith  # dial a named core and authenticate as a named user for the session
```

`venya admin cert renew` also stores a new session token in `~/.config/venya/config.json`, replacing the session credential a running MCP session or an agent holds from an earlier read — that process must reconnect on its own to pick up the new one.

#### `venya admin cert restore-name`

Re-admit a revoked admin name to the mint door (one ceremony; the certificate stays revoked)

```
venya admin cert restore-name --identity IDENTITY [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `--identity` | **yes** | string | — | Admin identity (common name) to re-admit to the mint door |
| `--server-url` | no | string | — | Core server URL (default: VENYA_SERVER_URL, then config.json) |
| `--user-id` | no | string | — | User ID to authenticate as for the login session (default: from config) |

**Examples**

```bash
venya admin cert restore-name --identity admin@example.com  # re-admit a revoked admin NAME to the mint door (one security-key ceremony); the revoked certificates stay revoked and only a new mint is affected
```

## `venya role`

Role management

```
venya role
```

Subcommands:

- [`venya role create`](#venya-role-create) — Create a role
- [`venya role list`](#venya-role-list) — List all roles
- [`venya role get`](#venya-role-get) — Get role details
- [`venya role delete`](#venya-role-delete) — Delete a role
- [`venya role members`](#venya-role-members) — List role members
- [`venya role add-member`](#venya-role-add-member) — Add user to role
- [`venya role remove-member`](#venya-role-remove-member) — Remove user from role

### `venya role create`

Create a role

```
venya role create <NAME> [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `NAME` (positional) | **yes** | string | — | Role name |
| `--permissions` | no | one of: `read`, `read-write`, `auditor` | `read` | Permission tier ('auditor' = full audit-log visibility, no secret values; exclusive — cannot combine with other tiers) |
| `--description` | no | string | — | Role description |

**Examples**

```bash
venya role create app  # read-only role (default tier)
venya role create app --permissions read-write --description 'App secrets'  # read-write tier with a description
```

### `venya role list`

List all roles

```
venya role list [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `--json` | no | flag | false (flag) | Output in JSON format |

**Examples**

```bash
venya role list  # all roles
```

### `venya role get`

Get role details

```
venya role get <ROLE_ID> [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `ROLE_ID` (positional) | **yes** | string | — | Role ID or name |
| `--json` | no | flag | false (flag) | Output in JSON format |

**Examples**

```bash
venya role get app  # role details by name or ID
```

### `venya role delete`

Delete a role

```
venya role delete <ROLE_ID>
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `ROLE_ID` (positional) | **yes** | string | — | Role ID or name |

**Examples**

```bash
venya role delete app  # delete a role
```

### `venya role members`

List role members

```
venya role members <ROLE_ID> [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `ROLE_ID` (positional) | **yes** | string | — | Role ID or name |
| `--json` | no | flag | false (flag) | Output in JSON format |

**Examples**

```bash
venya role members app  # users and executors in the role
```

### `venya role add-member`

Add user to role

```
venya role add-member <ROLE_ID> <USER_ID>
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `ROLE_ID` (positional) | **yes** | string | — | Role ID or name |
| `USER_ID` (positional) | **yes** | string | — | User ID to add |

**Examples**

```bash
venya role add-member app jsmith  # grant a user the role
```

### `venya role remove-member`

Remove user from role

```
venya role remove-member <ROLE_ID> <USER_ID>
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `ROLE_ID` (positional) | **yes** | string | — | Role ID or name |
| `USER_ID` (positional) | **yes** | string | — | User ID to remove |

**Examples**

```bash
venya role remove-member app jsmith  # revoke the role from a user
```

## `venya recovery`

Break-glass recovery

```
venya recovery <CODE> <NEW_USER_ID>
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `CODE` (positional) | **yes** | string | — | Recovery code |
| `NEW_USER_ID` (positional) | **yes** | string | — | New user ID |

**Examples**

```bash
venya recovery RECOVERY-CODE newadmin  # break-glass: restore admin access with the one-shot recovery code
```

## `venya run`

Execute a command via executor (Stage 1 + Stage 2 filtering)

```
venya run [-- <command> ...] [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `COMMAND_ARGS` (positional, remainder) | no | remainder (see note) | — | Command to execute (a leading -- separator is consumed, not sent to the executor) |
| `--secret` | no | repeatable (accumulates) | — | Secret key to inject (can be specified multiple times) |
| `--executor-id` | no | string | — | Executor ID to target (default: executor_id from /etc/venya/executor.toml; the command is refused if neither is set) |
| `--server-url` | no | string | — | Server URL override (default: from config) |

> **REMAINDER semantics (`run` only):** everything after the first command token belongs to
> the remote command — including tokens that look like venya flags (`venya run ssh -o ...` sends
> `-o` to ssh, not to venya). A leading `--` separator is accepted and stripped before sending
> (`venya run -- /usr/bin/true`). Venya's own options (`--secret`, `--executor-id`,
> `--server-url`) must come BEFORE the command.

**Examples**

```bash
venya run -- /usr/bin/true  # smoke-test an executor round trip (id from --executor-id or executor.toml)
venya run --secret db/password -- /usr/bin/ssh tier1@t1 systemctl status apache2  # inject a secret into a sandboxed remote command; the agent never sees the value
venya run --executor-id venya-exec-1 -- /bin/echo hello  # target a specific executor
```

## `venya exec`

Executor lifecycle operations

```
venya exec
```

Subcommands:

- [`venya exec register`](#venya-exec-register) — Register this machine as an executor with the core
- [`venya exec cert`](#venya-exec-cert) — Certificate management
- [`venya exec heartbeat`](#venya-exec-heartbeat) — Send heartbeat to core
- [`venya exec audit`](#venya-exec-audit) — View executor audit log
- [`venya exec status`](#venya-exec-status) — Show executor registration status
- [`venya exec list`](#venya-exec-list) — List registered executors with heartbeat-reported versions (admin)
- [`venya exec availability`](#venya-exec-availability) — Show which executors are online (session, role: read — no client certificate)

### `venya exec register`

Register this machine as an executor with the core

```
venya exec register [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `--executor-id` | no | string | — | Executor ID (default: executor_id from /etc/venya/executor.toml) |
| `--core-url`, `--server-url` | no | string | — | Core server URL (default: VENYA_SERVER_URL, then config.json) |
| `--output-dir` | no | string | `/etc/venya/executor` | Directory to save cert and key (default: /etc/venya/executor) |
| `--enrollment-token` | no | string | — | Enrollment token for bootstrap registration (from admin executor-enroll; falls back to VENYA_EXECUTOR_ENROLLMENT_TOKEN env) |
| `--ca-bundle` | no | string | — | Path to CA bundle for verifying core server TLS |

**Examples**

```bash
venya exec register  # register this machine as an executor (mTLS cert from config)
venya exec register --executor-id venya-exec-1 --enrollment-token TOKEN --core-url https://venya-core-1  # bootstrap registration with an enrollment token from admin executor-enroll
```

### `venya exec cert`

Certificate management

```
venya exec cert
```

Subcommands:

- [`venya exec cert status`](#venya-exec-cert-status) — Show certificate expiry status
- [`venya exec cert renew`](#venya-exec-cert-renew) — Renew executor certificate
- [`venya exec cert revoke`](#venya-exec-cert-revoke) — Revoke an executor certificate (admin action)

#### `venya exec cert status`

Show certificate expiry status

```
venya exec cert status [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `--cert-path` | no | string | `/etc/venya/executor/executor.crt` | Path to executor certificate (default: /etc/venya/executor/executor.crt) |

**Examples**

```bash
venya exec cert status  # expiry status of the local executor certificate
venya exec cert status --cert-path /etc/venya/executor/executor.crt  # explicit cert path
```

#### `venya exec cert renew`

Renew executor certificate

```
venya exec cert renew [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `--cert-path` | no | string | `/etc/venya/executor/executor.crt` | Path to executor certificate (default: /etc/venya/executor/executor.crt) |
| `--key-path` | no | string | — | Path to executor private key (default: derive from --cert-path) |
| `--ca-bundle` | no | string | — | Path to CA bundle for verifying core server TLS (default: config-dir CA, then ca_bundle in executor.toml, then the certificate-sibling ca.crt) |

**Examples**

```bash
venya exec cert renew  # renew the executor certificate before expiry
```

#### `venya exec cert revoke`

Revoke an executor certificate (admin action)

```
venya exec cert revoke [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `--executor-id` | no | string | — | Executor ID to revoke (default: read from local cert file) |
| `--cert-path` | no | string | `/etc/venya/executor/executor.crt` | Path to executor certificate file (used for ID fallback, default: /etc/venya/executor/executor.crt) |

**Examples**

```bash
venya exec cert revoke  # revoke own cert (ID read from the local cert file)
venya exec cert revoke --executor-id venya-exec-1  # admin action against another executor
```

### `venya exec heartbeat`

Send heartbeat to core

```
venya exec heartbeat [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `--core-url`, `--server-url` | no | string | — | Core server URL (default: VENYA_SERVER_URL, then config.json) |
| `--cert-path` | no | string | `/etc/venya/executor/executor.crt` | Path to executor certificate (default: /etc/venya/executor/executor.crt) |
| `--key-path` | no | string | — | Path to executor private key (default: derive from --cert-path) |
| `--ca-bundle` | no | string | — | Path to CA bundle for verifying core server TLS (default: config-dir CA, then ca_bundle in executor.toml, then the certificate-sibling ca.crt) |

**Examples**

```bash
venya exec heartbeat  # one heartbeat to the core (the daemon sends these automatically)
```

### `venya exec audit`

View executor audit log

```
venya exec audit [EXECUTOR_ID] [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `EXECUTOR_ID` (positional, nargs=?) | no | string | — | Executor ID to audit (default: read from local cert file) |
| `--cert-path` | no | string | `/etc/venya/executor/executor.crt` | Path to executor certificate file (used for ID fallback, default: /etc/venya/executor/executor.crt) |
| `--core-url`, `--server-url` | no | string | — | Core server URL (default: VENYA_SERVER_URL, then config.json, then executor.toml) |
| `--hours` | no | int | — | Query last N hours |
| `--days` | no | int | — | Query last N days |
| `--limit` | no | int | `100` | Max results (default: 100) |
| `--offset` | no | int | `0` | Result offset (default: 0) |
| `--json` | no | flag | false (flag) | Output in JSON format |

**Examples**

```bash
venya exec audit  # audit trail for this executor (ID from the local cert)
venya exec audit venya-exec-1 --days 7 --json  # another executor, last 7 days, machine-readable
```

### `venya exec status`

Show executor registration status

```
venya exec status
```

*Takes no arguments.*

**Examples**

```bash
venya exec status  # registration status of this executor
```

### `venya exec list`

List registered executors with heartbeat-reported versions (admin)

```
venya exec list [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `--json` | no | flag | false (flag) | Output raw JSON |
| `--core-url`, `--server-url` | no | string | — | Core server URL (default: VENYA_SERVER_URL, then config.json, then executor.toml) |

**Examples**

```bash
venya exec list  # registered executors with heartbeat-reported versions (NULL renders 'unknown (pre-B daemon)')
venya exec list --json  # same listing as raw JSON
```

### `venya exec availability`

Show which executors are online (session, role: read — no client certificate)

```
venya exec availability [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `--json` | no | flag | false (flag) | Output raw JSON |
| `--core-url`, `--server-url` | no | string | — | Core server URL (default: VENYA_SERVER_URL, then config.json, then executor.toml) |

**Examples**

```bash
venya exec availability  # which executors are ONLINE right now — precondition: a login session (role: read), no client certificate
venya exec availability --json  # the raw availability envelope, machine-readable
```

## `venya config`

Manage CLI configuration

```
venya config
```

Subcommands:

- [`venya config show`](#venya-config-show) — Show current configuration
- [`venya config set-server`](#venya-config-set-server) — Set the server URL
- [`venya config clear-token`](#venya-config-clear-token) — Clear stored access token (forces re-auth)

### `venya config show`

Show current configuration

```
venya config show
```

*Takes no arguments.*

**Examples**

```bash
venya config show  # current CLI config (server URL, stored token state)
```

### `venya config set-server`

Set the server URL

```
venya config set-server <URL>
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `URL` (positional) | **yes** | string | — | Server URL |

**Examples**

```bash
venya config set-server https://venya-core-1  # point the CLI at a core server
```

### `venya config clear-token`

Clear stored access token (forces re-auth)

```
venya config clear-token
```

*Takes no arguments.*

**Examples**

```bash
venya config clear-token  # drop the stored access token (forces re-auth on next call)
```

## `venya agent`

Agent principal ceremonies (authorise a named agent to act under your session)

```
venya agent
```

Subcommands:

- [`venya agent mint`](#venya-agent-mint) — Authorise a named agent: generate its host key, answer the attestation challenge, print the verified binding
- [`venya agent renew`](#venya-agent-renew) — Renew this agent's own credential from core — run on the agent's host; the new token lands here
- [`venya agent redeem`](#venya-agent-redeem) — Complete a ceremony's redemption by hand: present the enrollment token, the host key, and the attestation message the mint response carried

### `venya agent mint`

Authorise a named agent: generate its host key, answer the attestation challenge, print the verified binding

```
venya agent mint --name NAME --posture {plain-disk|encrypted-volume|hardware-backed-tpm|hardware-backed-vtpm} --key-out KEY_OUT
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `--name` | **yes** | string | — | The agent name being authorised (bar 3 'named') |
| `--posture` | **yes** | one of: `plain-disk`, `encrypted-volume`, `hardware-backed-tpm`, `hardware-backed-vtpm` | — | The declared key-persistence shape (R1.3 — the declaration is the durable artifact) |
| `--key-out` | **yes** | string | — | Where to write the generated host private key (0600). The key is generated on this machine (d1) and never leaves it; only its public half is registered in the binding |

**Examples**

```bash
venya agent mint --name backup-bot --posture plain-disk --key-out agent-key.pem  # authorise a named agent: generate its host key on this machine, answer the attestation challenge, print the verified binding
```

### `venya agent renew`

Renew this agent's own credential from core — run on the agent's host; the new token lands here

```
venya agent renew --credential CREDENTIAL
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `--credential` | **yes** | string | — | The file holding the agent credential token; the renewed token is written back to it (0600) |

**Examples**

```bash
venya agent renew --credential agent-cred  # renew this agent's own credential from core — run on the agent's host; the new token is written back to the credential file (0600)
```

### `venya agent redeem`

Complete a ceremony's redemption by hand: present the enrollment token, the host key, and the attestation message the mint response carried

```
venya agent redeem --enrollment-token-file ENROLLMENT_TOKEN_FILE --key KEY --message MESSAGE
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `--enrollment-token-file` | **yes** | string | — | The file holding the single-use enrollment token the mint response carried (the token never rides the command line) |
| `--key` | **yes** | string | — | The host private key file the mint ceremony wrote (0600) — its public half must BE the registered key |
| `--message` | **yes** | string | — | The attestation message the mint response carried (the `attestation_message` field) — the host key signs that exact string |

**Examples**

```bash
venya agent redeem --enrollment-token-file enroll-token --key agent-key.pem --message 'venya-agent-redemption:<agent-id>:<challenge>'  # complete a ceremony's redemption by hand: present the enrollment token (file), the host key the mint wrote, and the attestation message the mint response carried — the door's own checks are the checks, and a spent or expired token is not re-presentable
```

## `venya credential`

Manage credentials (security keys)

```
venya credential
```

Subcommands:

- [`venya credential list`](#venya-credential-list) — List own credentials
- [`venya credential add`](#venya-credential-add) — Add a new credential (requires security key)
- [`venya credential remove`](#venya-credential-remove) — Remove a credential (requires security key)

### `venya credential list`

List own credentials

```
venya credential list [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `--json` | no | flag | false (flag) | Output in JSON format |

**Examples**

```bash
venya credential list  # your registered security-key credentials
```

### `venya credential add`

Add a new credential (requires security key)

```
venya credential add <LABEL> [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `LABEL` (positional) | **yes** | string | — | Label for the new credential |
| `--json` | no | flag | false (flag) | Output in JSON format |

**Examples**

```bash
venya credential add yubikey-office  # register an additional security key (touch required)
```

### `venya credential remove`

Remove a credential (requires security key)

```
venya credential remove <CREDENTIAL_ID>
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `CREDENTIAL_ID` (positional) | **yes** | string | — | Credential ID to remove |

**Examples**

```bash
venya credential remove 3  # remove a credential by ID (touch required)
```

## `venya enroll`

Enroll with a security key using an enrollment token

```
venya enroll <TOKEN> [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `TOKEN` (positional) | **yes** | string | — | Enrollment token |
| `--label` | no | string | — | Label for the new credential |
| `--json` | no | flag | false (flag) | — |

**Examples**

```bash
venya enroll TOKEN  # enroll with an enrollment token; binds your security key
venya enroll TOKEN --label yubikey-office  # label the new credential
```

## `venya login`

Authenticate with a security key

```
venya login <USER_ID> [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `USER_ID` (positional) | **yes** | string | — | User ID to authenticate as |
| `--json` | no | flag | false (flag) | — |

**Examples**

```bash
venya login jsmith  # authenticate with your security key; stores a session token
venya login jsmith --json  # machine-readable result
```

## `venya setup`

Save the server URL and install the core's CA certificate

```
venya setup <CORENAME> [OPTIONS]
```

| Argument | Required | Type / choices | Default | Description |
|----------|----------|----------------|---------|-------------|
| `CORENAME` (positional) | **yes** | string | — | Core server hostname (https assumed) or full https:// URL (e.g. venya-core-1); plaintext http is refused |
| `--ca-sha256` | no | string | — | Pin the expected CA certificate fingerprint — the SHA-256 of the certificate's DER encoding, not the sha256sum of the PEM file (hex; colons, spaces, and case are ignored) |

**Examples**

```bash
venya setup venya-core-1  # save the server URL and install the core's CA certificate (one-command workstation bootstrap)
venya setup venya-core-1 --ca-sha256 AA:BB:CC  # strictly pin the expected CA certificate fingerprint (SHA-256 of the DER encoding; hex; colons/spaces/case ignored)
```
