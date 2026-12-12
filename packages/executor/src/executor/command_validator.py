# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Command whitelist and dangerous pattern blocking.

Enforces an allowlist of permitted commands on the jump host.
Policy is configurable at initialization and changeable by an admin.
"""

import os
import re
import shlex
import shutil
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class CommandPolicy:
    """Immutable command execution policy."""

    preset: str  # strict | balanced | permissive
    allowed_commands: frozenset[str]  # explicit allowlist (strict mode)
    trusted_paths: frozenset[str]  # trusted directories (balanced mode)
    dangerous_patterns: frozenset[str]  # blocked patterns (all modes)
    match_word_boundaries: bool = True  # use \b regex matching for dangerous patterns
    allowed_hosts: list[dict[str, Any]] = field(default_factory=list)  # network allow rules (sbx)


# Default dangerous patterns (all presets block these)
DEFAULT_DANGEROUS_PATTERNS: tuple[str, ...] = (
    # Destructive
    "rm -rf",
    "rm -rf ",
    "dd ",
    "dd if=",
    "mkfs",
    "fdisk",
    "shred",
    # Network exfiltration
    " nc ",
    " ncat ",
    "scp ",
    "rsync ",
    # Privilege escalation
    # #917: the sudo/su entries were removed from this set — the product
    # decision (O1835) is that sudo is allowed by default for the venya agent
    # operator, sudo's own built-in safeguards being the guard. The
    # setuid-bit and chmod-4755 entries stay, and so does everything above.
    "chmod 4755",
    "setuid",
    # Device access
    "mount",
    "insmod",
    "modprobe",
    # NOTE: no "shell chaining" patterns belong here — chaining/injection
    # metacharacters are blocked STRUCTURALLY by the whole-string
    # `_validate_command_structure` gate in executor.execute() (step 1a),
    # which runs before this policy layer. Do not add a second, pattern-based
    # gate for them (ruled 2026-09-16, ticket
    # executor-sbx-skips-shell-metachar-validation condition 3).
)

# Trusted paths for balanced mode
DEFAULT_TRUSTED_PATHS: tuple[str, ...] = (
    "/usr/bin",
    "/usr/sbin",
    "/bin",
    "/sbin",
)

# Strict mode allowlist (empty by default — admin must populate)
STRICT_DEFAULT_COMMANDS: tuple[str, ...] = ()

# SSH options that consume the next token as their value.
SSH_OPTS_WITH_VALUE: frozenset[str] = frozenset(
    {
        "-B",
        "-b",
        "-c",
        "-D",
        "-E",
        "-F",
        "-I",
        "-i",
        "-J",
        "-L",
        "-l",
        "-m",
        "-O",
        "-o",
        "-P",
        "-p",
        "-R",
        "-S",
        "-W",
        "-e",
        "-s",
    }
)


# Wrappers that carry the real command in a later token (#919). A trusted
# interpreter is one token away from its payload, so the balanced-mode
# trusted-paths check walks the chain and judges the INNER command; the
# wrapper's own path is judged too, so the walk closes the bypass rather than
# moving it. Maps wrapper name -> the flags that consume the next token.
WRAPPER_OPTS_WITH_VALUE: dict[str, frozenset[str]] = {
    "env": frozenset({"-u", "--unset", "-C", "--chdir", "-S", "--split-string"}),
    "nohup": frozenset(),
    "nice": frozenset({"-n", "--adjustment"}),
    "timeout": frozenset({"-k", "--kill-after", "-s", "--signal"}),
    "xargs": frozenset(
        {
            "-I",
            "--replace",
            "-n",
            "--max-args",
            "-P",
            "--max-procs",
            "-s",
            "--max-chars",
            "-L",
            "--max-lines",
            "-E",
            "--eof",
            "-d",
            "--delimiter",
        }
    ),
}

# Shells whose ``-c`` argument is a command string to walk into.
SHELL_WRAPPERS: frozenset[str] = frozenset({"sh", "bash", "zsh", "dash", "ksh"})

# sudo/su keep their historical shape: the wrapper itself is not path-checked
# (it is the operator's privilege boundary, not the command), the chain after
# it is.
SUDO_WRAPPERS: frozenset[str] = frozenset({"sudo", "su"})
SUDO_OPTS_WITH_VALUE: frozenset[str] = frozenset(
    {
        "-u",
        "--user",
        "-g",
        "--group",
        "-C",
        "-D",
        "--chdir",
        "-R",
        "--root",
        "-h",
        "--host",
        "-t",
        "--type",
    }
)

# ``timeout 30 <cmd>`` — the duration is an argument, not a command (#919).
_TIMEOUT_DURATION = re.compile(r"^\d+(?:\.\d+)?[smhd]?$")
_ENV_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_SHELL_C_FLAG = re.compile(r"^-[^-]*c[a-zA-Z]*$")
# Bounded so a crafted chain cannot spin the walk; past it the command is
# refused, never assumed trusted.
_MAX_WRAPPER_DEPTH = 8


def _pattern_regex(pattern: str) -> str:
    r"""Build the word-boundary regex for one dangerous/custom pattern.

    A ``\b`` only ever matches BETWEEN a word and a non-word character, so
    pinning it on both ends of a pattern makes the pattern vacuous whenever
    it starts or ends with a non-word character (e.g. ``\bdd\ if=\b`` can
    never match ``dd if=/dev/sda``). Anchor each end only when the adjacent
    pattern character is a word character (#318).

    ``match_word_boundaries`` call sites keep their existing handling of
    surrounding spaces (the dangerous-pattern loop strips; the custom loop
    does not) — this helper only fixes the boundary anchors (#318 scope).
    """
    regex = re.escape(pattern)
    if pattern and re.match(r"\w", pattern[0]):
        regex = r"\b" + regex
    if pattern and re.match(r"\w", pattern[-1]):
        regex = regex + r"\b"
    return regex


def _load_default_policy() -> CommandPolicy:
    """Load the default command policy (balanced preset)."""
    return CommandPolicy(
        preset="balanced",
        allowed_commands=frozenset(STRICT_DEFAULT_COMMANDS),
        trusted_paths=frozenset(DEFAULT_TRUSTED_PATHS),
        dangerous_patterns=frozenset(DEFAULT_DANGEROUS_PATTERNS),
        match_word_boundaries=True,
    )


@dataclass
class CommandValidator:
    """Validates commands against the current policy."""

    policy: CommandPolicy = field(default_factory=_load_default_policy)
    custom_patterns: frozenset[str] = frozenset()

    def validate(self, command: str) -> tuple[bool, str]:
        """Validate a command against the current policy.

        Args:
            command: The command string to validate.

        Returns:
            (is_valid, reason) — reason is empty if valid.
        """
        if not command or not command.strip():
            return False, "Empty command"

        # Strip --no-network flag from command for validation
        command = self._strip_flag(command, "--no-network")

        # Host-scoped validation: for ssh/sshpass remote-exec commands,
        # only the local (jump-host) portion is scanned for dangerous patterns.
        split = self._split_local_remote(command)
        local_part = split[0] if split else command

        # Check dangerous patterns first (applies to all presets)
        matched, reason = self._matches_dangerous_pattern(local_part)
        if matched:
            return False, reason

        # Check custom patterns
        matched, reason = self._matches_custom_pattern(local_part)
        if matched:
            return False, reason

        # Preset-specific checks
        if self.policy.preset == "strict":
            return self._validate_strict(command)
        elif self.policy.preset == "balanced":
            return self._validate_balanced(command)
        elif self.policy.preset == "permissive":
            return True, ""
        else:
            return False, f"Unknown preset: {self.policy.preset!r}"

    def _strip_flag(self, command: str, flag: str) -> str:
        """Remove a flag from the command string.

        Args:
            command: The full command string.
            flag: The flag to remove (e.g., '--no-network').

        Returns:
            Command string with the flag removed.
        """
        import re

        # Remove the flag and any trailing whitespace
        pattern = rf"\s*{re.escape(flag)}\s*"
        return re.sub(pattern, " ", command).strip()

    def _split_local_remote(self, command: str) -> tuple[str, str] | None:
        """Split an ssh/sshpass command into (local_part, remote_part).

        Returns None if the command is not an ssh/sshpass remote-exec command.
        The local part contains everything that runs on the jump host.
        The remote part contains the command that runs on the target host.

        D3: local_part is a token-rejoin, not an original string slice.
        Equivalent under word-boundary matching (production default).
        """
        try:
            tokens = shlex.split(command)
        except ValueError:
            return None  # D2: fail-closed, flat matcher applies

        if not tokens:
            return None

        first = os.path.basename(tokens[0])
        if first == "ssh":
            ssh_idx: int = 0
        elif first == "sshpass":
            found: int | None = None
            for i in range(1, len(tokens)):
                if os.path.basename(tokens[i]) == "ssh":
                    found = i
                    break
            if found is None:
                return None
            ssh_idx = found
        else:
            return None  # D1: gate on first token

        # Find destination (first non-option arg to ssh)
        dest_idx = None
        i = ssh_idx + 1
        while i < len(tokens):
            token = tokens[i]
            if token in SSH_OPTS_WITH_VALUE:
                i += 2  # skip flag + value
            elif token.startswith("-"):
                i += 1  # boolean flag, --, or concatenated form
            else:
                dest_idx = i
                break

        if dest_idx is None:
            return None

        local_part = " ".join(tokens[: dest_idx + 1])
        remote_part = " ".join(tokens[dest_idx + 1 :])
        return local_part, remote_part

    def _matches_dangerous_pattern(self, command: str) -> tuple[bool, str]:
        """Check if command matches any dangerous pattern.

        Args:
            command: The command string to check.

        Returns:
            (is_match, reason) — reason is empty if no match.
        """
        import re

        for pattern in self.policy.dangerous_patterns:
            stripped = pattern.strip()  # scope-note #318: strip kept as-is (default-set preserving)
            if self.policy.match_word_boundaries:
                if re.search(_pattern_regex(stripped), command):
                    return True, f"Dangerous pattern blocked: {pattern!r}"
            else:
                if stripped in command:
                    return True, f"Dangerous pattern blocked: {pattern!r}"
        return False, ""

    def _matches_custom_pattern(self, command: str) -> tuple[bool, str]:
        """Check if command matches any custom pattern.

        Args:
            command: The command string to check.

        Returns:
            (is_match, reason) — reason is empty if no match.
        """
        import re

        for pattern in self.custom_patterns:
            if self.policy.match_word_boundaries:
                if re.search(_pattern_regex(pattern), command):
                    return True, f"Custom pattern blocked: {pattern!r}"
            else:
                if pattern in command:
                    return True, f"Custom pattern blocked: {pattern!r}"
        return False, ""

    def _validate_strict(self, command: str) -> tuple[bool, str]:
        """Strict mode: only explicitly allowed commands.

        The ruling is made on the same chain walk balanced mode uses
        (``_extract_judged_path``), with the allowlist as the judge: the
        innermost command-carrying path is checked, so an allowlisted
        interpreter cannot carry an unlisted payload past the gate (#919).
        A command the walk cannot judge — untokenizable, or a chain deeper
        than ``_MAX_WRAPPER_DEPTH`` — is refused: strict mode admits only
        what is explicitly allowed, and an unjudgeable command is not.
        """
        allowed = self.policy.allowed_commands
        cmd_path, wrapped = self._extract_judged_path(command, allowed.__contains__)
        if not cmd_path:
            return False, "Cannot judge command: untokenizable or chain deeper than the wrapper bound"
        if cmd_path not in allowed:
            # The refusal names where the judged path came from, so an operator
            # can tell a wrapped payload from a bare unlisted command (#919).
            channel = " (behind a wrapper)" if wrapped else ""
            return False, f"Command not in allowlist{channel}: {cmd_path!r}"
        return True, ""

    def _validate_balanced(self, command: str) -> tuple[bool, str]:
        """Balanced mode: trusted paths + dangerous pattern blocking."""
        cmd_path, wrapped = self._extract_balanced_path(command)
        if not cmd_path:
            return False, "Cannot extract command path"
        if self._in_trusted_paths(cmd_path):
            return True, ""
        # The refusal names where the judged path came from, so an operator
        # can tell a wrapped payload from a bare untrusted command (#919).
        channel = " (behind a wrapper)" if wrapped else ""
        return False, f"Command not in trusted paths{channel}: {cmd_path!r}"

    def _in_trusted_paths(self, path: str) -> bool:
        """True when ``path`` sits under one of the policy's trusted paths."""
        for trusted_path in self.policy.trusted_paths:
            # Component-boundary compare (#318): exact match or a real
            # path-component prefix — "/usr/bin" must not trust "/usr/binfoo".
            if path == trusted_path or path.startswith(trusted_path + os.sep):
                return True
        return False

    def _extract_balanced_path(self, command: str) -> tuple[str, bool]:
        """The path the trusted-paths gate must judge, plus whether it was wrapped."""
        return self._extract_judged_path(command, self._in_trusted_paths)

    def _extract_judged_path(self, command: str, judge) -> tuple[str, bool]:
        """The path the gate must judge, plus whether it was wrapped.

        Walks past the wrappers that take a command in a later token (sudo/su,
        env, nohup, nice, timeout, xargs, and ``sh -c`` forms) so one trusted
        interpreter token cannot carry an untrusted payload past the gate (#919).
        A wrapper's own path is judged as it is passed, so an untrusted wrapper
        is still refused where it stands. ``judge`` is the preset's admission
        predicate (trusted paths in balanced mode, the allowlist in strict
        mode) — one walk, one set of wrapper semantics, so the presets cannot
        drift about what a chain means. An empty path — an untokenizable
        command or a chain deeper than ``_MAX_WRAPPER_DEPTH`` — is a refusal.
        """
        try:
            tokens = shlex.split(command)
        except ValueError:
            return "", False
        wrapped = False
        for _ in range(_MAX_WRAPPER_DEPTH + 1):
            if not tokens:
                return "", wrapped
            base = os.path.basename(tokens[0])
            if base in SHELL_WRAPPERS:
                payload = self._shell_c_payload(tokens)
                if payload is None:
                    # No ``-c``: the script body is not in the command string,
                    # so this stays the unchanged first-token ruling.
                    return self._resolve_path(tokens[0]), wrapped
                try:
                    tokens = shlex.split(payload)
                except ValueError:
                    return "", wrapped
                wrapped = True
                continue
            if base in SUDO_WRAPPERS:
                opts = SUDO_OPTS_WITH_VALUE
            elif base in WRAPPER_OPTS_WITH_VALUE:
                opts = WRAPPER_OPTS_WITH_VALUE[base]
            else:
                return self._resolve_path(tokens[0]), wrapped
            inner = self._skip_wrapper_options(tokens, base, opts)
            if inner >= len(tokens):
                if base in SUDO_WRAPPERS:
                    return "", wrapped  # a bare sudo holds no command (refs #596)
                return self._resolve_path(tokens[0]), wrapped
            if base in SUDO_WRAPPERS:
                # sudo/su parse options with getopt, which permutes: a second
                # `-c` anywhere in the token list can override the first, so
                # every command-carrying payload is judged, not just the one
                # the walk lands on (#919).
                for payload in self._sudo_payloads(tokens):
                    inner_tokens = self._retokenize(payload)
                    if inner_tokens is None:
                        return "", True
                    judged = self._resolve_path(inner_tokens[0])
                    if not judge(judged):
                        return judged, True
            else:
                wrapper_path = self._resolve_path(tokens[0])
                if not judge(wrapper_path):
                    return wrapper_path, True
            # A sudo/su payload is one command string, so it is tokenized
            # again; every other wrapper carries the command as the tokens
            # after its options, which are already tokens.
            if base in SUDO_WRAPPERS:
                retokenized = self._retokenize(tokens[inner])
                if retokenized is None:
                    return "", True
                tokens = retokenized
            else:
                tokens = tokens[inner:]
            wrapped = True
        return "", wrapped

    def _sudo_payloads(self, tokens: list[str]) -> list[str]:
        """Every command string a sudo/su command-carrying flag holds."""
        payloads: list[str] = []
        for i, token in enumerate(tokens):
            if _SHELL_C_FLAG.match(token) and i + 1 < len(tokens):
                payloads.append(tokens[i + 1])
        return payloads

    def _retokenize(self, text: str) -> list[str] | None:
        """Tokenize a payload string, or None when it cannot be tokenized."""
        try:
            return shlex.split(text)
        except ValueError:
            return None

    def _shell_c_payload(self, tokens: list[str]) -> str | None:
        """The command string a ``sh -c`` form carries, or None without ``-c``."""
        for i, token in enumerate(tokens[1:], start=1):
            if _SHELL_C_FLAG.match(token):  # covers -c and the -lc forms
                return tokens[i + 1] if i + 1 < len(tokens) else None
        return None

    def _skip_wrapper_options(self, tokens: list[str], base: str, opts: frozenset[str]) -> int:
        """Index of the token that carries the wrapped command."""
        i = 1
        while i < len(tokens):
            token = tokens[i]
            if token in opts:
                i += 2
            elif token.startswith("-"):
                i += 1
            elif base == "timeout" and _TIMEOUT_DURATION.match(token):
                i += 1  # the duration is an argument, not the command
            elif base == "env" and _ENV_ASSIGNMENT.match(token):
                i += 1  # VAR=value sets the environment, it is not a command
            else:
                break
        return i

    def _resolve_path(self, token: str) -> str:
        """Normalise an absolute token, or resolve a bare name through PATH."""
        if token.startswith("/"):
            return os.path.normpath(token)
        return shutil.which(token) or token

    def _extract_command_path(self, command: str) -> str:
        """Extract the base command path from a command string."""
        # Strip leading sudo/su if present
        cmd = command.strip()
        for prefix in ("sudo ", "su "):
            cmd = cmd.removeprefix(prefix)

        # Take the first NON-flag token: `sudo -S <cmd>` wraps the stdin-password flag
        # between the wrapper and the command, and the flag token is not a path (refs #596).
        # A bare `sudo -S` holds no command token and stays a refusal.
        first_word = next((t for t in cmd.split() if not t.startswith("-")), "")
        if not first_word:
            return ""

        # If it's an absolute path, normalize (handles ".": "/usr/bin/./ls" -> "/usr/bin/ls")
        if first_word.startswith("/"):
            return os.path.normpath(first_word)

        # Otherwise, resolve via PATH (e.g., "ls" -> "/usr/bin/ls")
        resolved = shutil.which(first_word)
        return resolved if resolved else first_word

    def update_policy(self, policy: CommandPolicy) -> None:
        """Update the current command policy.

        Args:
            policy: New command policy.
        """
        self.policy = policy

    def add_custom_pattern(self, pattern: str) -> None:
        """Add a custom dangerous pattern.

        Args:
            pattern: Pattern to block.
        """
        self.custom_patterns = frozenset(self.custom_patterns) | {pattern}

    def remove_custom_pattern(self, pattern: str) -> None:
        """Remove a custom dangerous pattern.

        Args:
            pattern: Pattern to unblock.
        """
        self.custom_patterns = frozenset(self.custom_patterns - {pattern})


def make_strict_policy(allowed_commands: list[str] | None = None) -> CommandPolicy:
    """Create a strict mode policy.

    Args:
        allowed_commands: Explicit allowlist of command paths.

    Returns:
        CommandPolicy in strict mode.
    """
    return CommandPolicy(
        preset="strict",
        allowed_commands=frozenset(allowed_commands or STRICT_DEFAULT_COMMANDS),
        trusted_paths=frozenset(),
        dangerous_patterns=frozenset(DEFAULT_DANGEROUS_PATTERNS),
        match_word_boundaries=True,
    )


def make_balanced_policy() -> CommandPolicy:
    """Create a balanced mode policy.

    Returns:
        CommandPolicy in balanced mode.
    """
    return CommandPolicy(
        preset="balanced",
        allowed_commands=frozenset(),
        trusted_paths=frozenset(DEFAULT_TRUSTED_PATHS),
        dangerous_patterns=frozenset(DEFAULT_DANGEROUS_PATTERNS),
        match_word_boundaries=True,
    )


def make_permissive_policy() -> CommandPolicy:
    """Create a permissive mode policy.

    Returns:
        CommandPolicy in permissive mode.
    """
    return CommandPolicy(
        preset="permissive",
        allowed_commands=frozenset(),
        trusted_paths=frozenset(),
        dangerous_patterns=frozenset(DEFAULT_DANGEROUS_PATTERNS),
        match_word_boundaries=True,
    )
