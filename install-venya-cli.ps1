# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

<#
.SYNOPSIS
    Venya Workstation CLI Installer (Windows, machine-wide)

.DESCRIPTION
    Installs the Venya workstation client bundle ONCE FOR THE WHOLE MACHINE:
      - a pinned uv binary (verified by sha256) under the install root
      - a uv-managed CPython 3.14
      - venya-cli and venya-mcp as isolated uv tool venvs
      - `venya` and `venya-mcp` shims on the MACHINE PATH

    REQUIRES ADMINISTRATOR RIGHTS. This is deliberate, not an oversight:
    Windows 10 1903+ refuses to let a standard (Medium integrity) user traverse a
    junction that a standard user created, and uv needs a junction for its Python
    minor-version alias. An admin-created junction IS traversable by standard
    users, so a machine-wide admin install works for everyone while a per-user
    install cannot. See ticket windows-uv-junction-standard-user.

    Standard users need no rights to USE the CLI. Per-user state (server URL,
    access token) still lives in each user's own %APPDATA%\venya\config.json.

    Environment variables:
      VENYA_SKIP_PROMPT     - "yes" skips the confirmation prompt
      VENYA_INSTALL_MCP     - "no" installs only the CLI (default: both)
      VENYA_INSTALL_DIR     - install root (default: C:\Program Files\Venya)
      VENYA_UV_VERSION      - pinned uv version (default: 0.12.17)
      VENYA_TARBALL         - URL of the venya-cli tarball (default: latest
                              GitHub release asset)
      VENYA_TARBALL_SHA256  - Pin the expected sha256 (recommended: strict
                              integrity). If unset, the installer fetches
                              <tarball-url>.sha256 from the same origin as a
                              corruption guardrail; fail-closed.
                              REQUIRED (no sidecar fallback) when the tarball source
                              is NOT https (file:/// or plain http://) — #375/#328.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File install-venya-cli.ps1
#>

#Requires -Version 5.1

$ErrorActionPreference = 'Stop'

# PowerShell 5.1 on older Windows 10 can default below TLS 1.2, which GitHub
# rejects. Explicit, so the failure class cannot occur.
[Net.ServicePointManager]::SecurityProtocol =
    [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

function Info([string]$m) { Write-Host "[INFO]  $m" -ForegroundColor Green }
function Warn([string]$m) { Write-Host "[WARN]  $m" -ForegroundColor Yellow }
function Fail([string]$m) { Write-Host "[ERROR] $m" -ForegroundColor Red; exit 1 }

# Native executables do not raise on failure, and their stderr becomes a
# PowerShell ErrorRecord under $ErrorActionPreference='Stop'. Both are handled
# here so no step can fail silently.
function Invoke-Native {
    param(
        [Parameter(Mandatory)][string]$Exe,
        [string[]]$Arguments = @(),
        [Parameter(Mandatory)][string]$What
    )
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { & $Exe @Arguments } finally { $ErrorActionPreference = $prev }
    if ($LASTEXITCODE -ne 0) { Fail "$What failed (exit $LASTEXITCODE)." }
}

function Get-SystemTool([string]$name) {
    $p = Join-Path $env:SystemRoot "System32\$name"
    if (-not (Test-Path -LiteralPath $p)) { Fail "Required Windows component not found: $p" }
    return $p
}

# --- Elevation is a hard requirement ---
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Fail @"
Administrator rights are REQUIRED to install the Venya CLI on Windows.
This installs machine-wide (once per machine, by IT), not per user.
Reason: Windows 10 1903+ will not let a standard user traverse a junction that a
standard user created, and uv needs one for its Python minor-version alias.
Re-run from an elevated terminal: right-click PowerShell -> Run as administrator.
"@
}

$curl = Get-SystemTool 'curl.exe'
$tar  = Get-SystemTool 'tar.exe'

# Every path below is derived from an operator-set variable. Test-Path's
# positional parameter is -Path, which resolves wildcards, so a directory named
# with [ and ] (a test root called C:\temp[gate], for instance) matches nothing
# and a file that exists reads as missing. -LiteralPath does not parse
# wildcards, so every existence check in this script uses it (#628 - the same
# class #493 fixed inside the ACL gate, whose upstream checks stayed positional).
$Base      = if ($env:VENYA_INSTALL_DIR) { $env:VENYA_INSTALL_DIR } else { 'C:\Program Files\Venya' }
$UvDir     = Join-Path $Base 'uv'
$UvExe     = Join-Path $UvDir 'uv.exe'
$BinDir    = Join-Path $Base 'bin'
$ToolDir   = Join-Path $Base 'uv-tools'
$PyDir     = Join-Path $Base 'python'

$UvVersion = if ($env:VENYA_UV_VERSION) { $env:VENYA_UV_VERSION } else { '0.12.17' }
# Checksum of the PUBLIC uv release artifact, not a credential. detect-secrets
# flags any 64-char hex run; the pragma is the tool's own false-positive marker
# and matches existing repo precedent (tests/e2e/test_rbac_secrets.py).
$UvSha256  = 'a252121d5b59398fcb137c6ea448176459a44010f33f67e0072305a637119ca7'  # pragma: allowlist secret

$DefaultTarballUrl = 'https://github.com/tabith-llc/venya/releases/latest/download/venya-cli-install.tar.gz'
$tarballUrl = if ($env:VENYA_TARBALL) { $env:VENYA_TARBALL } else { $DefaultTarballUrl }

# --- CLI tarball stamp: one embed site, the #368 house form ------------------------------------
# A serve run that builds the tarball substitutes this placeholder with the hash it just computed,
# the same value it writes beside the tarball, so a served copy carries its own integrity anchor.
# The operator pin wins over the stamp. An unstamped copy — a raw checkout, or a ref that predates
# this site — keeps the placeholder, and the next line reads that as NO STAMP. The comparison is
# spelled in two pieces on purpose: the serve-time substitution is anchored to the contiguous form
# at the assignment site, so this line stays invisible to it and the stamp can never write itself
# into the guard that judges it.
$CliSha256 = if ($env:VENYA_TARBALL_SHA256) { $env:VENYA_TARBALL_SHA256 } else { '__VENYA_CLI_SHA256__' }
if ($CliSha256 -eq ('__VENYA_' + 'CLI_SHA256__')) { $CliSha256 = '' }
$CliSha256IsHash = [bool]($CliSha256 -match '^[0-9a-fA-F]{64}$')

# --- #375/#328 integrity boundary: the same-origin sidecar is trusted ONLY over
# https. On file:/// or plain-http sources the .sha256 would be fetched from the
# SAME (unauthenticated or attacker-writable) origin - self-attesting, not
# integrity. Require the operator-pinned hash out-of-band. Guard runs BEFORE the
# confirmation prompt, workDir creation, and any download: zero-state abort.
# One pass-side widening, nothing else in the predicate moves: a plain-http source is also accepted
# when it IS the default URL of this copy and this copy carries a substituted stamp. The anchor then
# is the script the operator staged, not the server answering the fetch, so no hash crossed the
# unauthenticated origin this guard exists to refuse.
$StampedDefaultSource = ($tarballUrl -eq $DefaultTarballUrl) -and $CliSha256IsHash
$StampWitness = if ($CliSha256IsHash) {
    "This copy is stamped for '$DefaultTarballUrl', and that stamp does not vouch for a different source."
} else {
    'This copy carries no substituted stamp, so an unstamped checkout refuses its own plain-http path.'
}
if (($tarballUrl -notmatch '^https://') -and (-not $env:VENYA_TARBALL_SHA256) -and (-not $StampedDefaultSource)) {
    Fail @"
Tarball source '$tarballUrl' is not an https URL and no integrity anchor came with it.
The .sha256 sidecar would be fetched from the SAME origin (self-attesting, #375/#328).
$StampWitness
Two ways through:
  1. set VENYA_TARBALL_SHA256 to the operator-pinned hash - the pin wins over any stamp, or
  2. run the copy a serve run staged: it stamps its own default URL with the hash of the tarball
     it built, and that path needs no pin.

To get the value from where you are: read the sidecar yourself -
  curl -fsSL "$tarballUrl.sha256"
and treat it as a CORRUPTION check only: it crosses the same unauthenticated origin
this guard refuses to self-attest, so corroborate it out-of-band (the serve run prints
the same hash on the build host's terminal, not on this machine).

Refusing to install unverified - nothing was fetched from '$tarballUrl', no tarball
content was written, and this abort runs before the prompt, the install directory and
the uv download, so there is nothing to clean up.
"@
}

Info "Installing Venya CLI machine-wide into $Base"
Info "Administrator: $($identity.Name)"

if ($env:VENYA_SKIP_PROMPT -ne 'yes') {
    $answer = Read-Host "Install venya CLI machine-wide into $Base? [Y/n]"
    if ($answer -match '^[Nn]') { Info 'Aborted.'; exit 0 }
}

$workDir = Join-Path $env:TEMP ("venya-cli-install-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $workDir | Out-Null

try {
    # --- uv (machine-wide, pinned, sha256-verified) ---
    if ((Test-Path -LiteralPath $UvExe) -and ((& $UvExe --version 2>&1) -match [regex]::Escape($UvVersion))) {
        Info "uv $UvVersion already present at $UvExe"
    } else {
        Info "Fetching uv $UvVersion..."
        New-Item -ItemType Directory -Force -Path $UvDir | Out-Null
        $uvZip = Join-Path $workDir 'uv.zip'
        $uvUrl = "https://github.com/astral-sh/uv/releases/download/$UvVersion/uv-x86_64-pc-windows-msvc.zip"
        Invoke-Native -Exe $curl -Arguments @('-fsSL', '-o', $uvZip, $uvUrl) -What "uv download from $uvUrl"

        # Fail-closed, same discipline as the tarball. A pinned hash also replaces
        # the old `Invoke-Expression` of a remote script with a verified binary.
        $uvActual = (Get-FileHash -LiteralPath $uvZip -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($uvActual -ne $UvSha256) {
            Fail @"
uv archive SHA-256 mismatch!
  Expected: $UvSha256
  Actual:   $uvActual
Refusing to run an unverified binary. Aborting.
"@
        }
        Info 'uv SHA-256 verified.'
        Invoke-Native -Exe $tar -Arguments @('-xf', $uvZip, '-C', $UvDir) -What 'uv archive extraction'
        Remove-Item -LiteralPath $uvZip -Force
        if (-not (Test-Path -LiteralPath $UvExe)) { Fail "uv.exe missing after extraction into $UvDir" }
    }

    # Machine-wide locations, so nothing depends on the installing admin's profile.
    # The uv cache is deliberately TEMPORARY and outside the install root: uv writes
    # its built-wheel cache entries with an explicit protected DACL that names the
    # invoking admin (measured: SYSTEM + Administrators + <admin>, inherited=False).
    # Those files are never read at runtime, so keeping them out of $Base means the
    # delivered tree is entirely inheritance-based, the install does not record who
    # performed it, and ~50 MB is not left behind.
    $CacheDir = Join-Path $workDir 'uv-cache'
    $env:UV_PYTHON_INSTALL_DIR = $PyDir
    $env:UV_TOOL_DIR           = $ToolDir
    $env:UV_TOOL_BIN_DIR       = $BinDir
    $env:UV_CACHE_DIR          = $CacheDir
    New-Item -ItemType Directory -Force -Path $BinDir, $CacheDir | Out-Null

    # --- Download + verify the tarball (pin, else same-origin sidecar; fail-closed) ---
    $tarballFile = Join-Path $workDir 'venya-cli-install.tar.gz'
    Info "Downloading tarball from $tarballUrl..."
    Invoke-Native -Exe $curl -Arguments @('-fsSL', '-o', $tarballFile, $tarballUrl) -What "Download of $tarballUrl"

    $expected = $env:VENYA_TARBALL_SHA256
    $anchor = 'the operator pin'
    if (-not $expected) {
        if ($CliSha256IsHash) {
            # The stamp is the decision here: the origin is not consulted for integrity, so the
            # same-origin sidecar cannot attest to what it also delivered.
            $expected = $CliSha256
            $anchor = 'the stamp carried by this script'
            Info 'VENYA_TARBALL_SHA256 not set - verifying against the stamp in this script; the origin sidecar takes no part in this decision.'
        } else {
            $anchor = 'the same-origin sidecar (this copy carries no stamp)'
            Info 'VENYA_TARBALL_SHA256 not set and this copy carries no stamp - fetching checksum sidecar from origin...'
            $sidecarFile = Join-Path $workDir 'tarball.sha256'
            Invoke-Native -Exe $curl -Arguments @('-fsSL', '-o', $sidecarFile, "$tarballUrl.sha256") -What "Sidecar fetch ${tarballUrl}.sha256 - refusing to install without integrity verification (set VENYA_TARBALL_SHA256 to pin)"
            $line = Get-Content -LiteralPath $sidecarFile -TotalCount 1
            $expected = ($line -split '\s+')[0]
            if (-not $expected) { Fail "Sidecar ${tarballUrl}.sha256 contained no hash. Aborting." }
        }
    }

    Info "Verifying tarball SHA-256 against $anchor..."
    # Get-FileHash emits uppercase and the sidecar is lowercase; normalise both.
    $actual = (Get-FileHash -LiteralPath $tarballFile -Algorithm SHA256).Hash.ToLowerInvariant()
    $expectedNorm = $expected.Trim().ToLowerInvariant()
    if ($actual -ne $expectedNorm) {
        Fail @"
Tarball SHA-256 mismatch!
  Expected: $expectedNorm
  Actual:   $actual
Possible MITM or corrupted download. Aborting.
"@
    }
    Info 'SHA-256 verified.'

    # --- Extract (archive is built with `git archive --prefix=./`: no strip) ---
    $extractDir = Join-Path $workDir 'src'
    New-Item -ItemType Directory -Force -Path $extractDir | Out-Null
    Invoke-Native -Exe $tar -Arguments @('xzf', $tarballFile, '-C', $extractDir) -What 'Tarball extraction'
    Remove-Item -LiteralPath $tarballFile -Force

    if (-not (Test-Path -LiteralPath (Join-Path $extractDir 'packages\cli\pyproject.toml'))) {
        Fail 'Tarball layout unexpected: packages/cli/pyproject.toml not found.'
    }

    # --- Python + tools ---
    Info 'Installing uv-managed Python 3.14...'
    Invoke-Native -Exe $UvExe -Arguments @('python', 'install', '3.14') -What 'uv python install 3.14'

    # --link-mode copy is LOAD-BEARING. uv defaults to hardlinking wheels out of its
    # cache; a hardlink shares one security descriptor with the cached original,
    # which carries a PROTECTED DACL and no Users ACE, so standard users get
    # PermissionError on import. Measured: 1982 of 4278 files protected in hardlink
    # mode, 0 of 4277 in copy mode. Do not "optimise" this back to the default.
    Info 'Installing venya-cli via uv tool (copy link mode)...'
    Invoke-Native -Exe $UvExe -Arguments @('tool', 'install', '--force', '--python', '3.14', '--link-mode', 'copy', (Join-Path $extractDir 'packages\cli')) -What 'uv tool install venya-cli'

    $installMcp = if ($env:VENYA_INSTALL_MCP) { $env:VENYA_INSTALL_MCP } else { 'yes' }
    if ($installMcp -ne 'no') {
        if (-not (Test-Path -LiteralPath (Join-Path $extractDir 'packages\mcp\pyproject.toml'))) {
            Fail 'Tarball layout unexpected: packages/mcp/pyproject.toml not found (VENYA_INSTALL_MCP != no).'
        }
        Info 'Installing venya-mcp via uv tool (copy link mode)...'
        Invoke-Native -Exe $UvExe -Arguments @('tool', 'install', '--force', '--python', '3.14', '--link-mode', 'copy', (Join-Path $extractDir 'packages\mcp')) -What 'uv tool install venya-mcp'
    }

    # --- Regression guard for the hardlink/protected-DACL class ---
    # Cheap enough to always run, and it is the only thing standing between a
    # silent revert to hardlink mode and an install standard users cannot read.
    Info 'Verifying no file was left with a protected DACL...'
    # Coverage tracking (#400): a SilentlyContinue-blinded count must never print
    # a bare PASS. Count what was actually enumerated and ACL-read; anything that
    # errored is disclosed as NOT checked.
    $protected = 0
    $verified = 0
    $notChecked = 0
    $enumErr = @()
    # -LiteralPath, not the positional -Path: -Path parses wildcards, so an
    # install directory containing brackets matches nothing and this gate then
    # counts zero files and reports a pass (#493).
    Get-ChildItem -LiteralPath $Base -Recurse -Force -File -ErrorAction SilentlyContinue -ErrorVariable enumErr | ForEach-Object {
        try {
            $a = Get-Acl -LiteralPath $_.FullName -ErrorAction Stop
            if ($a.AreAccessRulesProtected) { $protected++ }
            $verified++
        } catch {
            $notChecked++
        }
    }
    $notChecked += @($enumErr).Count
    if ($protected -gt 0) {
        Fail "$protected file(s) under $Base carry a protected DACL and would be unreadable by standard users. Likely cause: --link-mode copy was dropped. Refusing to leave a broken install."
    }
    # Zero-enumeration guard (#493): a gate that read no file has verified
    # nothing, so it must not read as a pass. An install that reached this step
    # always has files under $Base; zero means the path was not enumerated.
    if ($verified -eq 0 -and (Test-Path -LiteralPath $Base)) {
        Fail "ACL check could not verify any file: 0 file(s) enumerated under an existing $Base, so this check proved nothing. Refusing to report a pass - report this message with the install directory."
    }
    if ($notChecked -gt 0) {
        Warn "ACL check INCOMPLETE: $notChecked item(s) could not be enumerated or read and were NOT checked; $verified file(s) verified with 0 protected DACLs."
    } else {
        Info "ACL check passed: $verified file(s) enumerated and ACL-read, 0 protected DACLs."
    }

    # --- Machine PATH (idempotent; never clobbers the existing value) ---
    $machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    # #492: membership is decided per PATH entry, exactly — the shape the uninstaller
    # already uses for this same directory. `-like "*$BinDir*"` is a wildcard test: a
    # bracket in $BinDir reads as a character class, so the test can match a DIFFERENT
    # entry (the add is skipped and the shim stays unreachable in new terminals), and an
    # unbalanced bracket throws a pattern error instead of comparing.
    $pathEntries = @($machinePath -split ';' | Where-Object { $_ })
    if ($pathEntries -notcontains $BinDir) {
        [Environment]::SetEnvironmentVariable('Path', ($machinePath.TrimEnd(';') + ';' + $BinDir), 'Machine')
        Info "Added $BinDir to the MACHINE PATH (effective in new terminals)."
    } else {
        Info "Machine PATH already contains $BinDir"
    }
    $env:Path = "$BinDir;$env:Path"

    # --- Verify ---
    $venyaExe = Join-Path $BinDir 'venya.exe'
    if (-not (Test-Path -LiteralPath $venyaExe)) { Fail "venya shim not found at $venyaExe after install." }
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    & $venyaExe --help *> $null
    $helpExit = $LASTEXITCODE
    $ErrorActionPreference = $prev
    if ($helpExit -ne 0) { Fail "venya --help failed (exit $helpExit)." }
    Info "venya CLI installed: $venyaExe"

    if ($installMcp -ne 'no') {
        $mcpExe = Join-Path $BinDir 'venya-mcp.exe'
        if (-not (Test-Path -LiteralPath $mcpExe)) { Fail "venya-mcp shim not found at $mcpExe after install." }
        # No --help probe: venya-mcp is a stdio server and would block. Import check.
        # Windows venvs put the interpreter in Scripts\, not bin/.
        $mcpPython = Join-Path $ToolDir 'venya-mcp\Scripts\python.exe'
        if (Test-Path -LiteralPath $mcpPython) {
            Invoke-Native -Exe $mcpPython -Arguments @('-c', 'import venya_mcp.server') -What 'venya-mcp server module import'
            # #396 contract: claims gate on verification — the installed claim
            # prints only after the import check actually ran (and passed;
            # Invoke-Native fails loud otherwise).
            Info "venya-mcp installed: $mcpExe"
        } else {
            # Absent interpreter = NOT installed: disclose degraded, no claim.
            Warn "venya-mcp import check SKIPPED - interpreter missing at $mcpPython; venya-mcp install is UNVERIFIED."
        }
    }
} finally {
    Remove-Item Env:\UV_PYTHON_INSTALL_DIR, Env:\UV_TOOL_DIR, Env:\UV_TOOL_BIN_DIR, Env:\UV_CACHE_DIR -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $workDir) {
        # #401: the sweep discloses its result instead of silently leaving
        # venya-cli-install-<guid> scratch dirs behind.
        $sweepErr = @()
        Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue -ErrorVariable sweepErr
        if (@($sweepErr).Count -gt 0) {
            Warn "Could not fully remove scratch dir $workDir ($(@($sweepErr).Count) error(s)) - safe to delete manually."
        } else {
            Info "Removed scratch dir $workDir."
        }
    }
}

# --- FIDO2 access check ---
# Ceremonies route through the Windows platform WebAuthn API
# (fido2.client.windows.WindowsClient) - the supported non-elevated path since
# Windows 10 1903. No admin rights needed to USE the CLI; the OS owns the PIN
# dialog and touch prompt. Ticket: windows-fido2-requires-elevation.
Info 'FIDO2 works for standard (non-admin) users via the Windows platform WebAuthn API.'
Info 'The OS shows its own PIN/touch dialog - no driver setup, no libusb, no Zadig.'
Warn 'FIDO2 ceremonies require an INTERACTIVE DESKTOP session:'
Warn '    venya init / venya login / venya credential add'
Warn 'They cannot run over SSH or WinRM (the platform API needs a foreground window).'
Warn 'Authenticator reset and PIN set/change are out of scope for the CLI on'
Warn 'Windows - customer IT performs them with the vendor tool (e.g. ykman).'
Info 'Plug in the security key before the first venya login/enroll.'

Write-Host ''
Write-Host '============================================'
Write-Host '  Venya CLI installed machine-wide'
Write-Host "  $Base"
Write-Host '============================================'
Write-Host ''
Write-Host 'For EACH operator (standard user, no admin needed to run these):'
Write-Host '  Run venya from a STANDARD (non-elevated) terminal - the elevated terminal is for the install above only.'
Write-Host '  open a NEW terminal so the machine PATH refreshes, then:'
Write-Host '  venya setup <core-host>    # save the server URL + install the core CA cert (fingerprint printed for verification)'
Write-Host '  venya init <user-id>       # create the first admin account (FIDO2 key required)'
Write-Host '  venya login <user-id>'
Write-Host ''
Write-Host '  Per-user config/token: %APPDATA%\venya\config.json'
if ($installMcp -ne 'no') {
    Write-Host ''
    Write-Host 'MCP (LLM clients) - point the client at the venya-mcp shim and provide:'
    Write-Host '  VENYA_CONFIG=%APPDATA%\venya\config.json  (server_url + access_token from venya login)'
    Write-Host '  VENYA_CA_CERT=%APPDATA%\venya\ca.crt  (installed by venya setup; required at startup)'
}
Write-Host ''
