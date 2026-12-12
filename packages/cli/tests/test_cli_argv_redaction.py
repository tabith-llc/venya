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

    Two shapes shift the index, and the masker has to close both. The first is a
    value-taking option written in full. The second is the same option ABBREVIATED:
    argparse accepts a unique prefix of an option string (``allow_abbrev`` defaults
    True and this parser does not disable it), so ``--lab`` names ``--label`` and
    consumes a value while never appearing in the declared-string set a membership test
    would read. Resolving the prefix is the work argparse does before it consumes
    anything, which is what keeps the masker and the parser agreeing about which token
    is a value.

    Reachability is measured, not assumed: ``test_reachability_is_measured_not_assumed``
    below runs the real parser over the cells, because an ordering that cannot parse
    never reaches the tee — ``main()`` parses before it installs the log — and a leak
    half that cannot be reached is a different finding from one that can.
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
            # --- the abbreviated shapes: same option, prefix instead of the full string ---
            (["store", "--roles", "admins", "--key-ver", "v1", "mykey", "SUP3RSECRET"], "SUP3RSECRET", "mykey"),
            (["enroll", "--lab", "laptop", "ENROLLTOKEN123"], "ENROLLTOKEN123", "laptop"),
            (["store", "--rol", "admins", "mykey", "SUP3RSECRET"], "SUP3RSECRET", "mykey"),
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
        from venya_cli.cli import _option_index, _positional_indexes

        argv = ["store", "--roles", "admins", "mykey", "SUP3RSECRET"]
        option_index = _option_index()
        assert option_index is not None, "the parser could not be introspected"
        naive = [i for i, tok in enumerate(argv) if not tok.startswith("-")]
        trusted = _positional_indexes(argv, option_index)
        assert naive != trusted, "the two readings agree — this control no longer discriminates"
        assert argv[naive[2]] == "mykey"  # naive counts the flag's value, so it lands here
        assert argv[trusted[2]] == "SUP3RSECRET"  # trusted lands on the secret

    def test_an_abbreviation_resolves_to_the_option_it_names(self):
        """The control for the second shape: a prefix is not a declared string.

        ``--lab`` and ``--key-ver`` are not in the declared set, so a membership test
        alone reads them as options that consume nothing and their values count as
        positionals — the shift re-entering through the abbreviation door. Resolved by
        prefix they name options that DO consume, and the trusted index lands on the
        secret where the declared-only reading lands on the neighbor.
        """
        from venya_cli.cli import _option_index, _positional_indexes, _takes_a_value

        option_index = _option_index()
        every, values = option_index
        for abbreviation, full in (("--lab", "--label"), ("--key-ver", "--key-version"), ("--rol", "--roles")):
            assert abbreviation not in every, f"{abbreviation} is a declared string, so this control is void"
            assert full in every and full in values
            assert (
                _takes_a_value(abbreviation, option_index) is True
            ), f"{abbreviation} resolved to a non-consuming option"

        argv = ["enroll", "--lab", "laptop", "ENROLLTOKEN123"]
        declared_only = [i for i, tok in enumerate(argv) if not tok.startswith("-") or tok in values]
        trusted = _positional_indexes(argv, option_index)
        assert argv[trusted[-1]] == "ENROLLTOKEN123", "the trusted index does not end on the secret"
        assert declared_only != trusted, "the declared-only reading agrees — this control is void"

    def test_the_predicate_reads_declarations_not_assumptions(self):
        """Paired negative for the predicate itself: a flag that takes NOTHING stays out.

        ``--json`` is store_true (nargs=0) and consumes no token. If the predicate
        assumed every option ate a value, ``list --json secrets`` would skip "secrets"
        and the positional count would shift the same way #922 describes. The abbreviated
        form of a non-consuming flag is held to the same rule: ``--vers`` names
        ``--version``, consumes nothing, and must not eat its neighbor.
        """
        from venya_cli.cli import _option_index, _positional_indexes, _takes_a_value

        every, values = _option_index()
        assert "--roles" in values and "--key-version" in values and "--label" in values
        assert "--json" in every and "--json" not in values
        assert "--verbose" in every and "--verbose" not in values
        assert _takes_a_value("--json", _option_index()) is False
        assert _takes_a_value("--vers", _option_index()) is False
        argv = ["list", "--json", "secrets"]
        assert argv[_positional_indexes(argv, _option_index())[1]] == "secrets"

    @pytest.mark.parametrize(
        "argv,reaches_the_log",
        [
            # reachable: a single-value option before the positionals
            (["enroll", "--label", "laptop", "ENROLLTOKEN123"], True),
            # reachable: the abbreviated forms, which are the shapes the first fix missed
            (["enroll", "--lab", "laptop", "ENROLLTOKEN123"], True),
            (["store", "--roles", "admins", "--key-ver", "v1", "mykey", "SUP3RSECRET"], True),
            # NOT reachable: a leading nargs='+' list greedily consumes the positionals,
            # so argparse refuses for a missing key and main() exits before the tee
            # exists. The masker still has to handle them — a unit-level assertion above
            # covers that — but they are not production-reachability evidence, and
            # counting them as such is what overstated the first report's framing.
            (["store", "--roles", "admins", "mykey", "SUP3RSECRET"], False),
            (["store", "--rol", "admins", "mykey", "SUP3RSECRET"], False),
            # NOT reachable: --roles is required, so this ordering is refused too
            (["store", "--key-version", "v1", "mykey", "SUP3RSECRET"], False),
        ],
    )
    def test_reachability_is_measured_not_assumed(self, argv, reaches_the_log):
        """Which of these orderings can actually put a secret in venya.log.

        ``main()`` parses before it installs the tee, so a refused ordering never reaches
        the argv= header line and its leak half is unreachable in production. This cell
        asks the parser rather than reading the help text, and it asserts BOTH answers:
        the reachable orderings parse, and the three refused ones raise SystemExit. A
        cell that only asserted the True half would pass on a parser that accepted
        anything, which is the same uninstrumented "clean" the review rules out.
        """
        from venya_cli.cli import create_parser

        if reaches_the_log:
            assert create_parser().parse_args(argv) is not None
        else:
            with pytest.raises(SystemExit):
                create_parser().parse_args(argv)


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
