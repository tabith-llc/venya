# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#351 ruling A — argv redaction in the support-log session header.

Secret-bearing subcommands (store/enroll/recovery) log positionals that carry
secret material as <redacted>; known secret flag VALUES are masked; everything
else stays verbatim (paired negatives: non-secret commands keep forensic value).
"""

import sys

import pytest
from venya_cli.cli import _install_stderr_tee


class TestArgvRedaction:
    def _header(self, tmp_path, monkeypatch, argv):
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setattr(sys, "argv", ["venya", *argv])
        log_path = _install_stderr_tee()
        assert log_path is not None
        return log_path.read_text()

    def test_store_value_redacted_key_kept(self, tmp_path, monkeypatch):
        content = self._header(tmp_path, monkeypatch, ["store", "MYKEY", "hunter2secret"])
        assert "MYKEY" in content
        assert "hunter2secret" not in content
        assert "<redacted>" in content

    def test_enroll_token_redacted(self, tmp_path, monkeypatch):
        content = self._header(tmp_path, monkeypatch, ["enroll", "enrl_abc123XYZ"])
        assert "enrl_abc123XYZ" not in content
        assert "<redacted>" in content

    def test_recovery_code_redacted_new_user_kept(self, tmp_path, monkeypatch):
        content = self._header(tmp_path, monkeypatch, ["recovery", "BREAKGLASSCODE", "newadmin"])
        assert "BREAKGLASSCODE" not in content
        assert "newadmin" in content

    def test_secret_flag_value_redacted(self, tmp_path, monkeypatch):
        content = self._header(tmp_path, monkeypatch, ["exec", "register", "--enrollment-token", "enrl_secret_token"])
        assert "enrl_secret_token" not in content
        content2 = self._header(tmp_path, monkeypatch, ["admin", "rotate-key", "--new-key", "/root/kek-file"])
        assert "/root/kek-file" not in content2

    def test_secret_flag_equals_form_redacted(self, tmp_path, monkeypatch):
        content = self._header(tmp_path, monkeypatch, ["exec", "register", "--enrollment-token=enrl_eq_secret"])
        assert "enrl_eq_secret" not in content

    def test_nonsecret_ops_logged_verbatim(self, tmp_path, monkeypatch):
        # paired negative: the non-secret path keeps its forensic value intact
        content = self._header(tmp_path, monkeypatch, ["run", "--executor-id", "exec-1", "ls", "-la"])
        assert "['run', '--executor-id', 'exec-1', 'ls', '-la']" in content
        content2 = self._header(tmp_path, monkeypatch, ["login", "alice"])
        assert "['login', 'alice']" in content2


class TestFlagBeforeTheSecret922:
    """#922 — a value-taking flag typed before the secret shifted the mask one slot right.

    Every cell above puts the secret positional first, which is the one ordering the
    raw-argv index arithmetic happened to get right. A flag's value does not start with
    "-", so counting every non-dash token as a positional moved each real positional one
    slot right and the mask landed on the harmless neighbor while the secret went into
    venya.log verbatim. These cells assert on the RENDERED log string — what the tee
    writes — never on an internal, because the log is the artifact that ships.
    """

    def _header(self, tmp_path, monkeypatch, argv):
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setattr(sys, "argv", ["venya", *argv])
        log_path = _install_stderr_tee()
        assert log_path is not None
        return log_path.read_text()

    @pytest.mark.parametrize(
        "argv,secret,neighbor",
        [
            # nargs='+' — the shape the store help text and the parser's own usage line
            # exist to accommodate
            (["store", "--roles", "admins", "mykey", "SUP3RSECRET"], "SUP3RSECRET", "mykey"),
            # a single-value option: a different nargs shape, the same shift
            (["store", "--key-version", "v1", "mykey", "SUP3RSECRET"], "SUP3RSECRET", "mykey"),
            # two value-taking options in a row before the positionals
            (
                ["store", "--roles", "admins", "--shape", "ssh-password", "mykey", "SUP3RSECRET"],
                "SUP3RSECRET",
                "mykey",
            ),
            (["enroll", "--label", "laptop", "ENROLLTOKEN123"], "ENROLLTOKEN123", "laptop"),
        ],
    )
    def test_secret_masked_when_a_flag_precedes_it(self, tmp_path, monkeypatch, argv, secret, neighbor):
        content = self._header(tmp_path, monkeypatch, argv)
        assert secret not in content, "the secret reached venya.log verbatim"
        assert "<redacted>" in content
        # the harmless neighbor keeps its forensic value: masking IT instead of the
        # secret is the pre-fix behavior, and it is what made the leak look deliberate
        assert neighbor in content, "the mask landed on the neighbor again"

    def test_the_index_shift_is_real_and_the_trusted_reading_lands_on_the_secret(self):
        """The control that returns the opposite, re-run at the tip.

        Without it the cells above could pass for a reason other than the fix. The naive
        reading is the pre-fix arithmetic: every token lacking a leading dash counts as a
        positional. The trusted reading skips the values of options whose argparse action
        consumes a token, so on the same input the two index lists differ and only the
        trusted one points at the secret.
        """
        from venya_cli.cli import _positional_indexes, _value_taking_options

        argv = ["store", "--roles", "admins", "mykey", "SUP3RSECRET"]
        value_options = _value_taking_options()
        assert value_options is not None, "the parser could not be introspected"
        naive = [i for i, tok in enumerate(argv) if not tok.startswith("-")]
        trusted = _positional_indexes(argv, value_options)
        assert naive != trusted, "the two readings agree — this control no longer discriminates"
        assert argv[naive[2]] == "mykey"  # naive counts the flag's value, so it lands here
        assert argv[trusted[2]] == "SUP3RSECRET"  # trusted lands on the secret

    def test_the_predicate_reads_declarations_not_assumptions(self):
        """Paired negative for the predicate itself: a flag that takes NOTHING stays out.

        ``--json`` is store_true (nargs=0) and consumes no token. If the predicate
        assumed every option ate a value, ``list --json secrets`` would skip "secrets"
        and the positional count would shift the same way #922 describes.
        """
        from venya_cli.cli import _positional_indexes, _value_taking_options

        value_options = _value_taking_options()
        assert "--roles" in value_options and "--key-version" in value_options and "--label" in value_options
        assert "--json" not in value_options and "--verbose" not in value_options
        argv = ["list", "--json", "secrets"]
        assert argv[_positional_indexes(argv, value_options)[1]] == "secrets"


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
