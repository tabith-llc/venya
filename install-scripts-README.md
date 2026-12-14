# Venya HTTP Install Scripts

Installation scripts for Venya components, published as GitHub release assets (https://github.com/tabith-llc/venya/releases).

## Scripts

### `install-venya-core.sh`

Installs the Venya Core server on a fresh VM. Includes:

- **venya** service account (nologin + locked; no password)
- System packages: `curl`, `sudo`
- **Nginx** reverse proxy (installed first for TLS)
- **PostgreSQL** (user, database, trust auth for localhost)
- Python virtual environment + core/server packages
- Code fixes: a source-shape check on the DB-URL wiring plus the imports /
  admin-role flush / heartbeat timezone patches — any fix whose anchor is
  absent from the installed source is an error and stops the install there
- Configuration: `.env`, Nginx site config
- Nginx CA trust installation
- Database migrations
- `venya-core.service` systemd unit

**Usage:**
```bash
# At a terminal — the usual first run. The installer asks for the DB password and the
# server encryption passphrase with hidden input, so neither is ever typed on a command line.
curl -fsSL https://github.com/tabith-llc/venya/releases/latest/download/install-venya-core.sh -o /tmp/install-venya-core.sh
sudo bash /tmp/install-venya-core.sh
```

```bash
# No terminal (provisioning, a serial console, a re-run): open a root shell and assign the
# variables there. Run from `sudo -i`, this shape needs no `-E` at all.
curl -fsSL https://github.com/tabith-llc/venya/releases/latest/download/install-venya-core.sh -o /tmp/install-venya-core.sh
sudo -i
VENYA_SKIP_PROMPT=yes VENYA_DB_PASSWORD='<strong-db-password>' \
  VENYA_DB_PASSPHRASE='<server-encryption-passphrase>' bash /tmp/install-venya-core.sh
```

**Where a variable goes depends on what it is.**

*Control variables* — `VENYA_SKIP_PROMPT`, `VENYA_SERVER_URL`, `VENYA_EXECUTOR_ID`, `VENYA_TARBALL`,
`VENYA_TARBALL_SHA256`, `VENYA_EGRESS_ALLOW`, `VENYA_PURGE_*` and the rest of the switches in the tables
below — hold no secret, so assign them to `sudo` itself and pipe:

```bash
curl -fsSL https://github.com/tabith-llc/venya/releases/latest/download/install-venya-core.sh | \
  sudo VENYA_SKIP_PROMPT=yes bash -s
```

That piped shape is a **re-run** shape for a core: an existing install supplies its stored secrets, and a fresh
one stops at the installer's own missing-variable line until they arrive from a terminal or a root shell, as at
the top of this section.

That is the shape Ubuntu 26.04 — the tested target this release names — actually delivers. Its `sudo` is
`sudo-rs 0.2.13`, the stock rule is `Defaults env_reset`, and `-E` is refused outright:
`sudo: preserving the entire environment is not supported, '-E' is ignored`. An assignment written *in front of*
`sudo` therefore reaches the installer as nothing at all there, and the installer stops with its own
missing-variable error (measured on the 26.04 guests; finding 245 §2 counts the value arriving 0 times for
`VAR=… sudo -E` and `VAR=… sudo`, 1 time for `sudo VAR=…`). The same command also works on hosts with classic
`sudo`, so it is the form this document publishes. Classic `sudo` accepts the other position too when its rule
matches `ALL` (the manual states the SETENV tag is implied there) and refuses `-E` with
`sorry, you are not allowed to preserve the environment` where the rule names specific commands or carries
`NOSETENV`.

*Secret-bearing variables* — `VENYA_DB_PASSWORD`, `VENYA_DB_PASSPHRASE`, `VENYA_ADMIN_CA_KEY_PASSPHRASE`,
`VENYA_CA_KEY_PASSPHRASE`, `VENYA_RECOVERY_CODE_PEPPER`, `VENYA_EXECUTOR_ENROLLMENT_TOKEN` — do **not** go after `sudo`. Written there, each one is an argument of the `sudo`
process and stays readable in its command line for the whole install, which is what `#756` removed; that is why
the two shapes above put them in a terminal prompt or in a root shell instead. A re-run needs neither: the
installer reuses what it stored — `VENYA_DB__PASSPHRASE=` in `/opt/venya/.env` (created delete-then-create with
a final `chmod 600`, root:root, `#381`) and `VENYA_ADMIN_CA_KEY_PASSPHRASE=` / `VENYA_CA_KEY_PASSPHRASE=` in
`/etc/venya/venya-core.env` (`0640 root:venya`) — and an explicit value that disagrees with the stored one stops
the run rather than rotating the key quietly. Anything else in that file is the operator's and is carried across
the rewrite, named in the run's summary (ticket 824); a carrier this run cannot read — a symlink, or a line that is
neither an assignment nor a comment — stops it instead. See `docs/UPGRADE.md`. Two things a fresh install does not have today, stated plainly so
nobody looks for them: the installers accept no flag that takes a secret (`--yes` and `--env-file` are not
implemented; the only `_FILE` names they read are paths to cert and key material), and they never read a token
back from the file they write — that file, `/var/lib/venya/executor/bootstrap-token` (`0600 venya:venya`), is for
the executor daemon's deferred registration, not for a re-run of the installer. So on a host with no terminal,
the values are typed once in the root shell above and land in that shell's history — which is the reason the
terminal prompt is the recommended shape.

**Environment variables:**

| Variable | Default | Description |
|---|---|---|
| `VENYA_INSTALL_DIR` | `/opt/venya` | Install location |
| `VENYA_SKIP_PROMPT` | (empty) | Set to `yes` to skip confirmation prompts |
| `VENYA_DB_PASSWORD` | (prompt) | PostgreSQL venya user password |
| `VENYA_DB_PASSPHRASE` | (reuse / prompt) | Server encryption passphrase (15+ chars) — no default. Re-run: reused from `$INSTALL_DIR/.env`; an explicit value must match the stored one or the install aborts. Fresh install: prompted (interactive) or required (unattended). *No silent rotation: the 15-code-point floor is enforced on the STORED value too — a re-run reusing a passphrase under it refuses at the installer's pre-mutation gate, and the path forward is a deliberate reinstall or a deliberate rotation.* |
| `VENYA_RECOVERY_PEPPER` | (reuse / random) | Recovery-code pepper — reused from `.env` on re-run (mismatch aborts); strong random when unset on a fresh install |
| `VENYA_TARBALL` | `https://github.com/tabith-llc/venya/releases/latest/download/venya-core-install.tar.gz` | Tarball URL |
| `VENYA_TARBALL_SHA256` | (optional) | Pin expected sha256 (strict integrity). Unset: fetched from `<tarball>.sha256` on the same origin (corruption guardrail); fail-closed. Required (no sidecar fallback, abort before any fetch/write) when the tarball source is NOT https — file:// or plain http:// (#375, extending #327) |
| `CORE_HOSTNAME` | `$(hostname)` | Hostname for TLS/Nginx (auto-detected by default) |
| `TLS_MODE` | `internal` | Nginx TLS mode (internal = self-signed, manual = provide certs) |
| `VENYA_ADMIN_MTLS_ENABLED` | `true` | Enforce admin mTLS (admin client cert required) |
| `VENYA_ADMIN_IDENTITY` | (empty) | Admin CN identity for the admin CA |
| `VENYA_ADMIN_CA_PASSPHRASE` | (empty) | Passphrase protecting the admin CA key |
| `VENYA_WHEELHOUSE_DIR` | (empty) | Air-gapped install (#5): a directory of wheels/sdists staged inside the enclave. When set, the requirements install runs `uv pip install --find-links <dir> --no-index` — no registry request fires. Unset: today's registry install, unchanged |
| `UV_PYTHON_INSTALL_MIRROR` | (empty) | uv's own variable, forwarded through the installer's sudo boundary (#5). When set, `uv python install 3.14` takes the interpreter from this mirror (`file://` path or enclave URL) instead of the internet. No-download alternative: pre-stage a uv-managed 3.14 under `$INSTALL_DIR/.local/share/uv/python` — the install finds it and fetches nothing |
| `VENYA_LOCAL_DEB_DIR` | (empty) | Air-gapped install (#5): a directory of `.deb` files staged inside the enclave. When set, `apt-get update` is skipped and the package plan is the staged set, installed once per run with `dpkg -i` (dependency-ordered; every dependency must be in the directory). Unset: today's apt path, unchanged |
| `VENYA_UV_LOCAL_BIN` | (empty) | Air-gapped install (#5, option B): a staged `uv` binary (the bundle's `uv/uv`). When set, uv is installed from there and the `astral.sh` bootstrap does not run; a set path that is not a file is refused fail-closed naming the class. Unset: today's bootstrap path, unchanged |
| `VENYA_PYTHON_STAGED_DIR` | (empty) | Air-gapped install (#5, option B): a directory holding a pre-staged uv-managed `cpython-3.14` tree (the bundle's `python/`). When set, the tree is copied into `UV_PYTHON_INSTALL_DIR` and `uv python install 3.14` finds it and fetches nothing; a set path that is not a directory, or holds no 3.14 tree, is refused fail-closed naming the class. Unset: today's path, unchanged |

**Air-gapped installs (#5).** The variables above are the mechanism doors for an
enclave-staged install: stage the `.deb` set, the wheels, the interpreter and the
`uv` binary inside the gap, set the variables, and the system-package, venv,
Python and uv-bootstrap steps resolve from the staged material with no outbound
fetch for those classes. Each door is independent and unset-by-default: with
every door unset every install path is the one shipped today. The Rust toolchain
class is covered on the executor by its own door pair (see its table below), and
the CLI installer reads `VENYA_UV_LOCAL_BIN` too (the same uv class, per-user).
The bundle builder `scripts/build-airgap-bundle.sh` stages all of these beside
the install tarballs from a committed ref — `build <ref> <outdir>` writes the
wheelhouse, deb set (with a named, leg-5189-owned QEMU slot), cached uv binary,
pre-staged CPython, Rust toolchain + vendor tree, the microVM guest bundle (the
kernel, rootfs and initramfs images, each with the pin record it was built
against), the tarballs with sha256 sidecars, and a MANIFEST naming every version
resolved; `verify <outdir>` re-checks the whole bundle by sha256 and names the
class of any hole. No class is retired-and-uncarried: the docker-sbx vendor
deb and the sbx runtime retired with the removal sweep (leg 5376) — the QEMU
slot and the guest-bundle class are the runtime this ships.

One of the builder's knobs is not a door, and it is worth understanding before a
build fails on it: `VENYA_BUNDLE_GUEST_KERNEL_URI` names the archive URL of the
pinned guest kernel deb. It arrives by knob rather than by derivation because the
pin record beside the builder (`scripts/guest-kernel-pin.txt`) carries the deb's
filename, version and sha256 — the proof of *what* the artifact is — and carries
no URL. The pool path is a fact about a mirror, not about the package, so a
builder that guessed one would fetch from a place nobody pinned. With the knob
unset the guest-bundle class refuses by name before it fetches anything, and the
build stops rather than producing a bundle with no kernel in it.

### `install-venya-executor.sh`

Installs the Venya Executor daemon on a fresh VM. Includes:

- **venya** service account (nologin + locked; no password)
- System packages: `curl`, `sudo`, `build-essential`, `sshpass`
- **Rust** toolchain (venya user)
- Python virtual environment + executor/core packages
- Rust extension build (`venya_filter.so`)
- Code fixes (same as core, including the dead-anchor stop)
- the microVM runtime: QEMU from the distro (or the roll-up's QEMU slot) plus the guest bundle — staged from the roll-up when `VENYA_GUEST_BUNDLE_DIR` is set, built on the target when `VENYA_BUNDLE_GUEST_KERNEL_URI` is set
- Configuration: `executor.toml` — a re-run keeps the settings you added there (and in
  `venya-executor.env`) and names each one it carries; the installer's own keys still take the
  installer's value (#738)
- `venya-executor.service` systemd unit

**Usage:**
```bash
# A fresh executor. The enrollment token has no prompt path in this installer — it is required in the
# environment before anything is written — so a root shell is the shape that carries it without putting the
# token in sudo's command line. Mint the token immediately before the run: single-use, ~30 minutes.
curl -fsSL https://github.com/tabith-llc/venya/releases/latest/download/install-venya-executor.sh -o /tmp/install-venya-executor.sh
sudo -i
VENYA_SKIP_PROMPT=yes VENYA_SERVER_URL=https://<core-host> VENYA_EXECUTOR_ID=<executor-id> \
  VENYA_EXECUTOR_ENROLLMENT_TOKEN='<token>' bash /tmp/install-venya-executor.sh
```

`VENYA_SERVER_URL` is required on a fresh install and is not a secret; an unattended re-run over an existing
install reads the stored value back from `/etc/venya/executor.toml` instead of stopping (ticket 822).
`VENYA_EXECUTOR_ID` may be left out only when
there is a terminal to answer the confirmation with: unattended, it defaults to the host's own name and prints
that it did (`#745`). Typing the token in the root shell leaves it in that shell's history, which is the cost of
the shape; there is no hidden prompt for a token today.

```bash
# Re-run of an executor that already holds its client certificate — no token needed, and the installer asks
# for what it does need with hidden input (the executor key passphrase).
curl -fsSL https://github.com/tabith-llc/venya/releases/latest/download/install-venya-executor.sh -o /tmp/install-venya-executor.sh
sudo VENYA_SERVER_URL=https://<core-host> bash /tmp/install-venya-executor.sh
```

```bash
# Control variables only, piped — this is the position Ubuntu 26.04 delivers. It carries no token, so it is
# the re-run shape for an executor that already holds its client certificate; a fresh one needs the root-shell
# shape above.
curl -fsSL https://github.com/tabith-llc/venya/releases/latest/download/install-venya-executor.sh | \
  sudo VENYA_SKIP_PROMPT=yes VENYA_SERVER_URL=https://<core-host> VENYA_EXECUTOR_ID=<executor-id> bash -s
```

The microVM runtime needs a guest bundle, and the installer refuses to complete
on a host whose guest cannot boot. Two doors reach the same end state: point
`VENYA_GUEST_BUNDLE_DIR` at the air-gap roll-up's `guest-bundle/` directory
(staging face — the pieces are sha-verified against the bundle's MANIFEST
before anything is staged), or set `VENYA_BUNDLE_GUEST_KERNEL_URI` to the
archive URL the distro's index states for the pinned kernel deb (build-on-target
face — QEMU from the distro, the kernel fetched pin-verified,
the initramfs built on the target). With neither door set, the microVM face
stops with the named refusal. The vendor Docker path is retired (leg 5376): no
Docker credentials are asked for or needed.

**Environment variables:**

| Variable | Default | Description |
|---|---|---|
| `VENYA_INSTALL_DIR` | `/opt/venya` | Install location |
| `VENYA_SKIP_PROMPT` | (empty) | Set to `yes` to skip confirmation prompts |
| `VENYA_TARBALL` | `https://github.com/tabith-llc/venya/releases/latest/download/venya-executor-install.tar.gz` | Tarball URL |
| `VENYA_TARBALL_SHA256` | (optional) | Pin expected sha256 (strict integrity). Unset: fetched from `<tarball>.sha256` on the same origin (corruption guardrail); fail-closed. Required (no sidecar fallback, abort before any fetch/write) when the tarball source is NOT https — file:// or plain http:// (#375, extending #327) |
| `VENYA_EXECUTOR_ID` | this host's own name (`hostname`; `venya-exec-1` only if that answers nothing) | Executor identifier — CONTRACT: used as the relay dial hostname + client-cert SAN; must be resolvable from every core. Unset on a TTY the installer confirms the derived name; unset unattended it prints what it chose and why (#745), and an unattended re-run over an existing install that would CHANGE the installed ID refuses, names both values and writes nothing — name the ID you want to consent to either outcome (#746). The local resolvability look runs in the parameter region — before the toolchain install, the venv and the Rust build — and stays non-fatal by ruling, because a core-side-only `/etc/hosts` entry is a valid strategy |
| `VENYA_SERVER_URL` | (required — no default; re-runs reuse the stored toml value) | Core server URL; unset with no `/etc/venya/executor.toml` to read back from aborts with an actionable error (the server hostname cannot be guessed). An unset re-run prints "read back from /etc/venya/executor.toml"; an explicit value wins and names the stored value it replaced (ticket 822). Accepted form: the value must carry a host component, checked on every road — typed or read back. `https://core.example`, `https://core.example:8443` and a bare `core.example:8443` are all accepted; the scheme is optional. A value with no host (`https://`, `https://:8443`) stops the install and names this variable, because `CORE_HOSTNAME` is derived from it and an empty host would write `relay_client_ids = ["-relay"]` (ticket 828) |
| `VENYA_EXECUTOR_ENROLLMENT_TOKEN` | (empty) | Bootstrap enrollment token — enables mTLS cert registration and heartbeat bootstrap at install time |
| `VENYA_GUEST_BUNDLE_DIR` | (empty) | The air-gap roll-up's `guest-bundle/` directory: vmlinuz / rootfs.cpio.gz / initramfs.cpio.gz are sha-verified against the bundle's MANIFEST, staged under `/var/lib/venya/microvm`, and the runtime's two config keys are written. A bundle missing any piece REFUSES the install by name |
| `VENYA_BUNDLE_GUEST_KERNEL_URI` | (empty) | The archive URL the distro's index states for the pinned guest kernel deb. On the networked face the installer fetches it pin-verified and builds the initramfs on the target; with no guest-bundle door set the microVM face REFUSES the install rather than completing on a host whose guest cannot boot |
| `VENYA_EGRESS_ALLOW` | (empty) | Optional seed for `/etc/venya/egress-allowlist.txt` — comma/space-separated IPs, CIDRs, hostnames (e.g. `203.0.113.0/24,nas.example.com`). Unset: file written empty by design (fail-closed: all sandbox egress blocked except DNS; edit it, effective on the next command run). Any invalid entry aborts the install — never half-applied |
| `VENYA_DNS_RESOLVER` | (required, no default; re-runs reuse the stored toml value) | Resolver IP always allowed for sandbox egress — strict IPv4, validated before any write; find it via `resolvectl status` / `/etc/resolv.conf` |
| `VENYA_WHEELHOUSE_DIR` | (empty) | Air-gapped install (#5): a directory of wheels/sdists staged inside the enclave. When set, the requirements install runs `uv pip install --find-links <dir> --no-index` — no registry request fires. Unset: today's registry install, unchanged |
| `UV_PYTHON_INSTALL_MIRROR` | (empty) | uv's own variable, forwarded through the installer's sudo boundary (#5). When set, `uv python install 3.14` takes the interpreter from this mirror (`file://` path or enclave URL) instead of the internet. No-download alternative: pre-stage a uv-managed 3.14 under `$INSTALL_DIR/.local/share/uv/python` — the install finds it and fetches nothing |
| `VENYA_LOCAL_DEB_DIR` | (empty) | Air-gapped install (#5): a directory of `.deb` files staged inside the enclave. When set, `apt-get update` is skipped and the package plan is the staged set, installed once per run with `dpkg -i` (dependency-ordered; every dependency must be in the directory). Unset: today's apt path, unchanged |
| `VENYA_UV_LOCAL_BIN` | (empty) | Air-gapped install (#5, option B): a staged `uv` binary (the bundle's `uv/uv`). When set, uv is installed from there and the `astral.sh` bootstrap does not run; a set path that is not a file is refused fail-closed naming the class. Unset: today's bootstrap path, unchanged |
| `VENYA_PYTHON_STAGED_DIR` | (empty) | Air-gapped install (#5, option B): a directory holding a pre-staged uv-managed `cpython-3.14` tree (the bundle's `python/`). When set, the tree is copied into `UV_PYTHON_INSTALL_DIR` and `uv python install 3.14` finds it and fetches nothing; a set path that is not a directory, or holds no 3.14 tree, is refused fail-closed naming the class. Unset: today's path, unchanged |
| `VENYA_RUST_HOME_DIR` | (empty) | Air-gapped install (#5, option B): the staged Rust toolchain pair — the bundle's `rust/` directory (`rustup/` + `cargo-home/` + `cargo-config.toml`). A door PAIR with `VENYA_CARGO_VENDOR_DIR`: both set stages the toolchain from the bundle (no `rustup.rs` fetch) and builds the filter extension `--frozen` (--locked --offline) against the vendor tree; set apart, or pointing at a missing artifact, refused fail-closed naming the class. Unset: today's rustup path, unchanged |
| `VENYA_CARGO_VENDOR_DIR` | (empty) | Air-gapped install (#5, option B): the vendored crate tree — the bundle's `rust/vendor`. The PAIR companion of `VENYA_RUST_HOME_DIR` (see its row). Unset: today's path, unchanged |

### `install-venya-cli.sh`

Installs the Venya workstation client bundle for the current operator user. **No sudo** — refuses to run as root, and the refusal names the shape to use instead: on screen it reads `Do not run as root. The CLI installs per-user (uv tool, ~/.local/bin).` followed by `Run as the operator user: bash install-venya-cli.sh`. Includes:

- **uv** (if missing, into `~/.local/bin`)
- `venya-cli` via `uv tool install` (isolated venv, `venya` shim in `~/.local/bin`)
- `venya-mcp` via `uv tool install` (isolated venv, `venya-mcp` shim; `VENYA_INSTALL_MCP=no` skips)
- FIDO2 access check scoped to security-key devices (HID usage page `0xF1D0`): a keyboard or joystick on the same bus is not reported as a key, a host with no HID devices says nothing, and any remedy printed names the one device found

**Usage (on the operator workstation):**
```bash
curl -fsSL https://github.com/tabith-llc/venya/releases/latest/download/install-venya-cli.sh | VENYA_SKIP_PROMPT=yes bash
```

**Environment variables:**

| Variable | Default | Description |
|---|---|---|
| `VENYA_SKIP_PROMPT` | (empty) | Set to `yes` to skip confirmation prompt |
| `VENYA_INSTALL_MCP` | `yes` | Set to `no` to install only the CLI (skip `venya-mcp`) |
| `VENYA_TARBALL` | `https://github.com/tabith-llc/venya/releases/latest/download/venya-cli-install.tar.gz` | Tarball URL (workstation bundle: `packages/cli` + `packages/mcp`) |
| `VENYA_TARBALL_SHA256` | (optional) | Pin expected sha256 (strict integrity). Unset: fetched from `<tarball>.sha256` on the same origin (corruption guardrail); fail-closed. Required (no sidecar fallback, abort before any fetch/write) when the tarball source is NOT https — file:// or plain http:// (#375, extending #327) |

### `install-venya-cli.ps1` (Windows)

Windows equivalent of `install-venya-cli.sh`, for PowerShell 5.1 and later.
Installs the same bundle **machine-wide — run from an Administrator terminal**
(a standard user cannot create the install root or the uv Python junction;
ticket `windows-uv-junction-standard-user`). Standard users need no rights to
USE the CLI afterward. The two elevation classes are deliberate and separate:
**elevated to install, unelevated to use** — run `venya` from a standard
(non-elevated) terminal; an elevated CLI session is not needed for any command,
ceremonies included.

- **uv** (pinned, sha256-verified) + a uv-managed CPython 3.14, under the install root (default `C:\Program Files\Venya`; override with `VENYA_INSTALL_DIR`)
- `venya-cli` and `venya-mcp` as isolated `uv tool` venvs under the install root, with `venya` / `venya-mcp` shims on the machine `PATH`
- Per-user state (server URL, access token, CA cert) in `%APPDATA%\venya\`
- Uses the built-in `curl.exe` and `tar.exe` (bsdtar) — no extra tooling, no compiler

**Usage (on the operator workstation):**
```powershell
powershell -ExecutionPolicy Bypass -File install-venya-cli.ps1
```

Same environment variables as `install-venya-cli.sh`, set PowerShell-style:
```powershell
$env:VENYA_TARBALL = "http://<build-host>:8080/venya-cli-install.tar.gz"
$env:VENYA_TARBALL_SHA256 = "<sha256>"
$env:VENYA_SKIP_PROMPT = "yes"
.\install-venya-cli.ps1
```

> **FIDO2 on Windows.** `venya init`, `venya login`, `venya enroll` and
> `venya credential add` go through the Windows platform WebAuthn API and work
> for **standard (non-admin) users** — but only in an **interactive desktop
> session**: never over SSH/WinRM, because the platform API needs a foreground
> window handle. Only the machine-wide installer/uninstaller are admin-run
> (ticket `windows-fido2-requires-elevation`, CLOSED — the platform-API path
> shipped in alpha.10).
>
> Authenticator **reset** and **PIN management** are out of scope on Windows; the
> platform API exposes only `make_credential` / `get_assertion`. Customer IT owns
> those steps via the vendor's own tool.

*Serving note:* `create-tarball-and-serve.sh` serves both `.ps1` files when the
built ref contains them, and omits them (with a `WARN`, removing any stale copy)
for older refs. They are GitHub release assets from the 15-asset manifest on
(`v0.1.0-alpha.10`; pre-Windows tags legitimately carry 13). That manifest sits on the
pre-beta alpha line, which is withdrawn — the tags and their releases come down
separately, so an alpha asset may still resolve until
it runs. For a current install use the beta tag (`v0.1.0beta1`, created when the cut
lands).

*Beta-line note (`#690`):* from `v0.1.0beta1` the manifest is **16 assets**, not 15 — the
16th is `venya-common.sh.sha256`, the sidecar all three install scripts fetch at run time on
a piped (`curl | sudo bash`) install, because `${TARBALL_URL%/*}` collapses their three
defaults onto one release-directory URL. A pre-Windows tag on the beta line carries 14.

### Uninstallers

Each artifact has a matching uninstaller (served from the same origin).
Uninstallers are **self-contained** — they embed their own helper functions and
fetch nothing at runtime (ticket `uninstaller-fetch-origin-lan-default`), so
they work offline and after the serving origin is gone:

| Script | Runs as | Removes | Keeps |
|---|---|---|---|
| `uninstall-venya-core.sh` | root (on core VM) | service+unit, nginx site, /opt/venya, /etc/venya, /var/log/venya, /var/backups/venya, the rest of /var/lib/venya, well-known CA, trust entries, PostgreSQL db+role, venya user; `/var/lib/venya/ca` only with `VENYA_PURGE_CA=yes` | **`/var/lib/venya/ca` by default** (the estate CA the rest of the estate was enrolled against, `#749`), nginx/postgresql OS packages, uv/Python installed for other users |
| `uninstall-venya-executor.sh` | root (on executor VM) | service+mount+seccomp units, /opt/venya, /etc/venya (mTLS key), /var/log/venya, trust entries, venya user (Rust/uv); `/var/lib/venya` only with `VENYA_PURGE_STATE=yes` | **`/var/lib/venya` by default** (executor CA + enrollment state, `#757`), docker-sbx packages from a pre-sweep install (yours to remove: `dpkg -r docker-sbx`), /etc/hosts (provisioning-owned); revoke the cert on the core separately |
| `uninstall-venya-cli.sh` | operator user (no sudo) | uv tools `venya-cli` + `venya-mcp` and shims; optionally `~/.config/venya` (`VENYA_PURGE_CONFIG=yes`) | uv itself |
| `uninstall-venya-cli.ps1` | Administrator (Windows, machine-wide) | the install root (pinned uv, uv-managed Python, both tool venvs, shims), its bin dir from the MACHINE PATH; optionally the invoking user's `%APPDATA%\venya` (`VENYA_PURGE_CONFIG=yes`) | other users' per-profile config (a find-command is printed, not run) |

**Usage:**
```bash
# Core VM / Executor VM
curl -fsSL https://github.com/tabith-llc/venya/releases/latest/download/uninstall-venya-core.sh | sudo VENYA_SKIP_PROMPT=yes bash
curl -fsSL https://github.com/tabith-llc/venya/releases/latest/download/uninstall-venya-executor.sh | sudo VENYA_SKIP_PROMPT=yes bash

# Operator workstation (no sudo)
curl -fsSL https://github.com/tabith-llc/venya/releases/latest/download/uninstall-venya-cli.sh | VENYA_SKIP_PROMPT=yes VENYA_PURGE_CONFIG=yes bash
```

## Deployment

### Build and serve

```bash
cd /path/to/venya-installer
./create-tarball-and-serve.sh --ref <tag-or-commit>   # deterministic: builds from the git ref
./create-tarball-and-serve.sh                         # DEPRECATED working-tree mode (rollback only)
```

This creates three tarballs (`venya-core-install.tar.gz`, `venya-executor-install.tar.gz`, and the minimal `venya-cli-install.tar.gz` — `packages/cli` + `packages/mcp`), copies the install scripts **and the shared `venya-common.sh` library** to the serving directory, and starts an HTTP server on port 8080. In `--ref` mode every served byte (tarballs, scripts, `venya-common.sh`, this README) comes from the committed ref — the working tree is never consulted.

The piped install one-liners below work because the install scripts self-fetch `venya-common.sh` from the same origin as `VENYA_TARBALL` when it is not next to the script (no-`$0` case, i.e. `curl | sudo bash`).

### Deterministic rebuild from a published tag

Release tarballs are `git archive` outputs — **byte-reproducible from any clone of
the tag**. That property arrived with `v0.1.0-alpha.6`, on the pre-beta alpha line
since withdrawn, so treat the alpha names as the dated record of how the
recipe was proven and pin the example below to a tag you know resolves. Anyone can
verify a published asset:

```bash
git clone git@github.com:tabith-llc/venya.git && cd venya
TAG=v0.1.0beta1   # the release tag you are rebuilding from (created when the cut lands)
cd /tmp
git -C venya archive --format=tar --prefix=./ "$TAG" | gzip -n > venya-core-install.tar.gz
git -C venya archive --format=tar --prefix=./ "$TAG" packages/cli packages/mcp | gzip -n > venya-cli-install.tar.gz
BASE=https://github.com/tabith-llc/venya/releases/download/$TAG
curl -fsSLO $BASE/venya-core-install.tar.gz.sha256
curl -fsSLO $BASE/venya-cli-install.tar.gz.sha256
sha256sum -c venya-core-install.tar.gz.sha256 venya-cli-install.tar.gz.sha256
```

Notes: the executor tarball is byte-identical to the core tarball by design (whole-tree archive; component choice happens at install time). Byte-stability requires `gzip -n` (strips the timestamp) and the same git major version. `--prefix=./` is load-bearing: the installers extract with `tar --strip-components=1`, which consumes the `./` component — an unprefixed archive loses every top-level file; that is how `v0.1.0-alpha.5` shipped
(a dated record on the withdrawn pre-beta alpha line: its assets match the recipe
without `--prefix=./`). Local `git archive` output carries no `pax_global_header` entry (that record appears only in GitHub-generated tarballs).

### Install from a local build mirror (override the GitHub defaults)

The build script serves the tag-built tarballs + scripts on the build host's
network. Point installs at that mirror with `VENYA_TARBALL` (the scripts
self-fetch `venya-common.sh` from the same origin). The serve script prints
the hashes; non-https origins require the pin (#375, #328):

```bash
MIRROR=http://<build-host>:8080

# Core VM
curl -fsSL $MIRROR/install-venya-core.sh | sudo \
  VENYA_SKIP_PROMPT=yes VENYA_TARBALL=$MIRROR/venya-core-install.tar.gz \
  VENYA_TARBALL_SHA256=<sha256> bash

# Executor VM
curl -fsSL $MIRROR/install-venya-executor.sh | sudo \
  VENYA_SKIP_PROMPT=yes VENYA_TARBALL=$MIRROR/venya-executor-install.tar.gz \
  VENYA_TARBALL_SHA256=<sha256> bash

# Operator workstation (no sudo)
curl -fsSL $MIRROR/install-venya-cli.sh | \
  VENYA_SKIP_PROMPT=yes VENYA_TARBALL=$MIRROR/venya-cli-install.tar.gz \
  VENYA_TARBALL_SHA256=<sha256> bash

# Stop the mirror server (on the build host)
pkill -f 'python3 -m http.server 8080'
```

## Dependency Summary

| Dependency | Core | Executor |
|---|---|---|
| `curl` | Yes | Yes |
| `sudo` | Yes | Yes |
| `build-essential` | No | Yes |
| `Rust / cargo` | No | Yes |
| `Nginx` | Yes | No |
| `PostgreSQL` | Yes | No |
| `QEMU` (qemu-system-x86, the microVM runtime) | No | Yes |

## Post-Install

### Core

```bash
sudo systemctl start venya-core
curl -sS https://<core-hostname>/api/v1/health
# Expected: {"status":"ok","version":"<server-version>","checks":{...}}
# (bare /health serves the identical payload as an alias)
```

### Executor

```bash
# mTLS registration happens AT INSTALL TIME when VENYA_EXECUTOR_ENROLLMENT_TOKEN
# was provided (admin mints one on a core: venya admin executor-enroll <executor-id>).
# The installer writes /etc/venya/executor/{executor.crt,executor.key,ca.crt}.
sudo systemctl start venya-executor      # already started by the installer; use after a manual stop
journalctl -u venya-executor -n 20       # heartbeat POST ... 200 OK
```

Deferred registration (no token at install time, or core unreachable → CA not
installed): the token is written to `/var/lib/venya/executor/bootstrap-token`
and the daemon registers automatically at service start once the core is
reachable — retry with `sudo systemctl restart venya-executor`.

### Service account (both)

`venya` is a **locked, nologin service account** — no interactive login (ssh/console/PAM) and no password is set. Root operates it with `sudo -u venya <cmd>` or an interactive `sudo -u venya bash` (break-glass; the account's own shell is nologin, so `su - venya` is refused by design).
