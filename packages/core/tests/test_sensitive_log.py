# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Dedicated cells for the two-layer redaction surface (#920 H2).

The module had NO test file before this one (`grep -rln sensitive_log
packages/core/tests/` returned nothing), so neither layer gap had a paired
negative. The carrier cells are the core review's MEASURED input shape and its
controls:

- the marker-preservation cells assert character POSITIONS on the output string
  — the pre-fix face corrupted them (the measured input's mid-line marker moved
  to the tail); the control that could have returned the opposite answer is a
  message with NO markers, where offsets never shifted and the output was
  correct, which is why no test saw the defect;
- the repr-path cells assert the masked form per render shape — the pre-fix
  control emitted the dataclass repr, which carries `.value`;
- the no-marker control cell keeps the always-passing case passing: a message
  the regex passes cannot match renders byte-identically.
"""

import logging

import pytest
from core.utils.sensitive_log import RedactingFormatter, secret, token

# The core review's measured input: layer 1 fires on the wrapped arg, layer 2
# fires on the two unwrapped credentials, and a pre-existing typed marker sits
# mid-line. Pre-fix output moved the marker to the tail:
#   "A [REDACTED:ENROLL] B [REDACTED] C  D [REDACTED] E[REDACTED:X]"
MEASURED_INPUT = "A %s B enrl_exec_deadbeef C [REDACTED:X] D token=zzz9 E"
MEASURED_EXPECTED = "A [REDACTED:ENROLL] B [REDACTED] C [REDACTED:X] D [REDACTED] E"


def _fmt(**kwargs) -> RedactingFormatter:
    return RedactingFormatter("%(message)s", **kwargs)


def _render(fmt: RedactingFormatter, msg: str, args=None) -> str:
    record = logging.LogRecord("test", logging.INFO, __file__, 1, msg, args, None)
    return fmt.format(record)


class TestMarkerPositionsSurviveTheRegexPasses:
    """The H2 defect class: markers must land where they started, on character
    positions, whenever the regex passes change the string length."""

    def test_measured_input_keeps_every_marker_at_its_original_position(self):
        fmt = _fmt()
        out = _render(fmt, MEASURED_INPUT, (token("deadbeef-deadbeef", "enroll"),))
        assert out == MEASURED_EXPECTED
        # Position assertion, not just membership: the typed marker sits exactly
        # where the input put it — after "C ", before " D".
        assert out.index("[REDACTED:X]") == out.index("C ") + len("C ")

    def test_two_markers_survive_two_length_changing_rewrites(self):
        out = _render(_fmt(), "x enrl_exec_a [REDACTED:API] y token=q [REDACTED:SECRET] z")
        assert out == "x [REDACTED] [REDACTED:API] y [REDACTED] [REDACTED:SECRET] z"
        # Both typed markers keep their relative order and their segments.
        assert out.index("[REDACTED:API]") < out.index("[REDACTED:SECRET]")

    def test_a_marker_at_the_line_end_stays_at_the_line_end(self):
        out = _render(_fmt(), "leak enrl_exec_x tail [REDACTED:API]")
        assert out == "leak [REDACTED] tail [REDACTED:API]"
        assert out.endswith("[REDACTED:API]")

    def test_marker_boundaries_are_not_eaten_by_an_adjacent_pattern(self):
        """A pattern whose match would span a marker boundary sees only the
        non-marker half and matches nothing there — the marker text survives."""
        assert _render(_fmt(), "token=[REDACTED:SECRET] tail") == "token=[REDACTED:SECRET] tail"

    def test_no_marker_message_renders_byte_identically(self):
        """The control that always passed stays passing: no over-eager
        rewriting of a message the regex passes cannot match."""
        assert _render(_fmt(), "plain hello world") == "plain hello world"
        assert _render(_fmt(), "enrollment complete for user jsmith") == "enrollment complete for user jsmith"

    def test_regex_fallback_still_fires_without_markers(self):
        assert _render(_fmt(), "leak enrl_exec_secret123 end") == "leak [REDACTED] end"
        assert _render(_fmt(), "auth Bearer abc.def-123 ok") == "auth [REDACTED] ok"
        assert _render(_fmt(), "password=hunter2 set") == "[REDACTED] set"

    def test_fallback_disabled_leaves_both_layers_off(self):
        fmt = _fmt(use_regex_fallback=False)
        assert _render(fmt, "leak enrl_exec_x [REDACTED:X]") == "leak enrl_exec_x [REDACTED:X]"


class TestReprPathIsMasked:
    """The layer-1 bypass: the wrappers protected %s interpolation only; every
    other render shape emitted the dataclass repr, which carries .value."""

    def test_f_string_emits_the_masked_form(self):
        assert f"{secret('hunter2-plaintext')}" == "[REDACTED]"
        assert f"{token('abc123', 'api')}" == "[REDACTED:API]"

    def test_percent_r_emits_the_masked_form(self):
        # __repr__ returns the mask string directly — repr() adds no quotes.
        # The % shape IS the subject here: rewriting to a format specifier
        # would grade the wrong render path.
        assert "%r" % secret("hunter2-plaintext") == "[REDACTED]"  # noqa: UP031
        assert "%r" % token("abc123", "api") == "[REDACTED:API]"  # noqa: UP031

    def test_bang_r_format_emits_the_masked_form(self):
        assert "{!r}".format(secret("hunter2-plaintext")) == "[REDACTED]"
        assert "{!r}".format(token("abc123", "api")) == "[REDACTED:API]"

    def test_dict_printing_emits_the_masked_form(self):
        rendered = str({"password": secret("hunter2-plaintext"), "tok": token("abc123", "api")})
        assert "hunter2-plaintext" not in rendered
        assert "abc123" not in rendered
        assert "[REDACTED]" in rendered and "[REDACTED:API]" in rendered

    def test_plain_repr_carries_no_value(self):
        """The direct assertion on the type: repr() of either wrapper contains
        the mask and none of .value — the pre-fix control emitted
        Secret(value='hunter2-plaintext')."""
        for wrapper, value in ((secret("hunter2-plaintext"), "hunter2-plaintext"), (token("abc123", "api"), "abc123")):
            r = repr(wrapper)
            assert value not in r, r
            assert "value=" not in r, r
            assert r.startswith("[REDACTED")

    def test_value_stays_reachable_for_non_log_use(self):
        """The mask is the LOGGING surface only: .value still carries the
        original for the callers that need the real secret."""
        assert secret("hunter2-plaintext").value == "hunter2-plaintext"
        assert token("abc123", "api").value == "abc123"


class TestLayerOneInterpolation:
    """The original layer-1 contract, re-pinned now that the file exists."""

    def test_wrapped_args_interpolate_as_markers(self):
        out = _render(_fmt(), "Using token %s", (token("enrl_exec_abc123", "enrollment"),))
        assert out == "Using token [REDACTED:ENROLLMENT]"

    def test_dict_args_are_redacted(self):
        """Dict-style args on the REAL logger path: a direct LogRecord(...)
        construction with a single-key dict raises inside 3.14's own
        LogRecord.__init__ before any formatter runs, so the cell drives the
        logger end to end — which is the shape production uses."""
        import io

        buf = io.StringIO()
        handler = logging.StreamHandler(buf)
        handler.setFormatter(_fmt())
        log = logging.getLogger("test_sensitive_log_dict_args")
        log.handlers = [handler]
        log.propagate = False
        log.setLevel(logging.INFO)
        log.info("cfg %(pw)s", {"pw": secret("hunter2")})
        assert buf.getvalue().strip() == "cfg [REDACTED]"

    def test_original_args_are_restored_after_format(self):
        """The formatter swaps record.args for the redacted set and must put
        the caller's originals back — a leaked swap would corrupt the next
        handler's view of the record."""
        fmt = _fmt()
        record = logging.LogRecord("t", logging.INFO, __file__, 1, "%s", (secret("v"),), None)
        original = record.args
        fmt.format(record)
        assert record.args is original


@pytest.mark.parametrize(
    "msg",
    [MEASURED_INPUT, "x %s enrl_exec_a [REDACTED:API] y token=q [REDACTED:SECRET] z"],
)
def test_the_record_args_are_restored_after_format(msg):
    """format() swaps record.args for the redacted set and must put the
    caller's originals back — a leaked swap would corrupt the next handler's
    view of the record. These inputs render clean, so the cell grades the
    restore directly: a raise here fails the cell on its own merit."""
    fmt = _fmt()
    record = logging.LogRecord("t", logging.INFO, __file__, 1, msg, ("arg",), None)
    original = record.args
    fmt.format(record)
    assert record.args is original
