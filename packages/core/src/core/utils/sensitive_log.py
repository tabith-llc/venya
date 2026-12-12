# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Sensitive value logging with automatic redaction.

Two-layer protection against credential leakage in logs:

1. Wrapper types (primary): Mark sensitive values explicitly at call sites.
   Wrappers override ``__str__`` so that when the logging formatter calls
   ``str()`` during ``%s`` interpolation, the redaction marker is emitted.

2. Regex fallback (defense-in-depth): Pattern matching for legacy or
   third-party log lines that don't use wrappers.

Usage::

    from core.utils.sensitive_log import token, secret, RedactingFormatter

    logger.info("Using token %s", token("enrl_exec_abc123", "enrollment"))
    # Output: "Using token [REDACTED:ENROLLMENT]"

    logger.info("Password: %s", secret("hunter2"))
    # Output: "Password: [REDACTED]"

Wrappers are lightweight dataclasses — the original value is preserved
on ``.value`` for non-log use (e.g. passing the actual token to an API).
"""

import logging
import re
from dataclasses import dataclass
from typing import Any, ClassVar, Literal

# ---------------------------------------------------------------------------
# Wrapper types
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Secret:
    """Marks a value as sensitive for log redaction.

    ``str(Secret(...))`` returns ``"[REDACTED]"``.
    The original value is accessible via ``.value``.
    """

    value: Any

    def __str__(self) -> str:
        return "[REDACTED]"

    def __repr__(self) -> str:
        # The repr path is a logging path: f-strings, %r, {!r} and dict printing
        # all render the dataclass repr, which carried .value in plaintext (#920
        # H2 layer-1 bypass). The masked form is the only form this type emits.
        return self.__str__()


@dataclass(frozen=True)
class Token:
    """Marks a token value for log redaction with type metadata.

    ``str(Token(...))`` returns ``"[REDACTED:<TYPE>]"``.
    The original value is accessible via ``.value``.
    """

    value: Any
    token_type: str = "UNKNOWN"

    def __str__(self) -> str:
        return f"[REDACTED:{self.token_type.upper()}]"

    def __repr__(self) -> str:
        # Masked repr — see Secret.__repr__ (#920 H2).
        return self.__str__()


def secret(value: Any) -> Secret:
    """Wrap a sensitive value."""
    return Secret(value)


def token(value: Any, token_type: str = "UNKNOWN") -> Token:  # nosec B107 — not a password, just a type label
    """Wrap a token value with a type identifier."""
    return Token(value, token_type)


# ---------------------------------------------------------------------------
# RedactingFormatter
# ---------------------------------------------------------------------------


class RedactingFormatter(logging.Formatter):
    """Logging formatter with two-layer credential redaction.

    Layer 1 — Wrapper detection (primary):
        Before formatting, inspect ``LogRecord.args`` for ``Secret`` /
        ``Token`` instances.  Because these classes override ``__str__``,
        the normal ``%s`` interpolation will emit the redaction marker.

    Layer 2 — Regex safety-net (fallback):
        After formatting, apply compiled regex patterns to catch unwrapped
        credentials in legacy ``%s`` messages or third-party library logs.

    Attributes:
        REGEX_PATTERNS: Compiled patterns for common Venya credential formats.
    """

    REGEX_PATTERNS: ClassVar[list[re.Pattern[str]]] = [
        # Enrollment tokens
        re.compile(r"enrl_exec_[a-zA-Z0-9_\-]+"),
        re.compile(r"enrl_[a-zA-Z0-9_\-]+"),
        # Bearer tokens
        re.compile(r"Bearer [a-zA-Z0-9._\-]+"),
        # URL query parameters
        re.compile(r"password=[^\s&]+", re.IGNORECASE),
        re.compile(r"token=[^\s&]+", re.IGNORECASE),
        re.compile(r"api[-_]?key=[^\s&]+", re.IGNORECASE),
    ]

    def __init__(
        self,
        fmt: str | None = None,
        datefmt: str | None = None,
        style: Literal["%", "{", "$"] = "%",
        validate: bool = True,
        *,
        use_regex_fallback: bool = True,
    ) -> None:
        super().__init__(fmt, datefmt, style, validate)
        self.use_regex_fallback = use_regex_fallback

    # -- public API --------------------------------------------------------

    @classmethod
    def get_patterns(cls) -> list[re.Pattern[str]]:
        """Return a shallow copy of the compiled regex patterns."""
        return cls.REGEX_PATTERNS.copy()

    @classmethod
    def add_pattern(cls, pattern: str) -> None:
        """Add a new regex pattern at runtime.

        Warning: modifies the class attribute — all instances are affected.
        """
        cls.REGEX_PATTERNS.append(re.compile(pattern))

    # -- Formatter override ------------------------------------------------

    def format(self, record: logging.LogRecord) -> str:
        # Layer 1: replace wrappers in args so %s interpolation emits markers
        original_args = record.args
        try:
            if original_args:
                record.args = self._redact_args(original_args)
            message = super().format(record)
        finally:
            record.args = original_args

        # Layer 2: regex safety-net on the final message
        if self.use_regex_fallback:
            # Protect already-redacted markers from regex over-matching by
            # SPLIT/JOIN, not offset arithmetic (#920 H2): the message splits
            # into alternating non-marker/marker segments, the regex passes run
            # on the non-marker segments only, and the pieces rejoin as they
            # came. Markers rejoin verbatim at the structure's own positions —
            # no offset is ever computed, so the length changes the regex passes
            # cause cannot shift a marker. The old shape recorded (start, end)
            # on the PRE-substitution message and spliced them into the
            # POST-substitution string, landing every marker after the first
            # rewrite at the wrong offset. A pattern whose match would span a
            # marker boundary sees only the non-marker half (e.g. "token="
            # with nothing after it) and matches nothing there — markers stay
            # untouched either way.
            import re as _re

            parts = _re.split(r"(\[REDACTED(?::[A-Z_]+)?\])", message)
            for i in range(0, len(parts), 2):
                for pattern in self.REGEX_PATTERNS:
                    parts[i] = pattern.sub("[REDACTED]", parts[i])
            message = "".join(parts)

        return message

    # -- Internal helpers --------------------------------------------------

    def _redact_args(self, args: Any) -> Any:
        if isinstance(args, dict):
            return {k: self._redact_value(v) for k, v in args.items()}
        if isinstance(args, tuple):
            return tuple(self._redact_value(v) for v in args)
        return self._redact_value(args)

    def _redact_value(self, value: Any) -> Any:
        if isinstance(value, (Secret, Token)):
            return value  # __str__ returns the redaction marker
        if isinstance(value, dict):
            return {k: self._redact_value(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            result = [self._redact_value(v) for v in value]
            return type(value)(result)
        return value
