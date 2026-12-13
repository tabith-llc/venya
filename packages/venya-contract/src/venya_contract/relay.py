# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Relay wire models for the server<->executor ``POST /execute`` hop.

See the package ``__init__`` docstring for the freeze policy. These models are the
frozen spec: both ends import them, neither re-declares them, and ``extra="forbid"``
makes any one-sided field change a loud ``ValidationError`` instead of a silent drop.
"""

import shlex
from collections.abc import Iterable

from pydantic import BaseModel, ConfigDict, Field, model_validator

# Sandbox path of the askpass helper script (ticket secret-shape-askpass-helpers).
# The executor stages it on the host at 0555 and copies it in with ``sbx cp``
# when ``askpass_helper`` is set; the server references it in literal env
# entries (GIT_ASKPASS/SSH_ASKPASS). Shared constant so both ends of the wire
# agree on the path without a stringly-typed duplicate.
#
# It lives under /usr/local/bin, NOT /run/secrets: a helper there could be
# read but not exec'd and the git/ssh clone shape died rc=128 (ticket
# askpass-helper-noexec-mount-conflict). The mount behind that is OUR
# observation on 0.56.0 (2b95432640d336c41dba1c8fe465a6d10d05468d), not a
# vendor interface — the vendor publishes no mount table: /run/secrets is in
# the image by default (1777 tmpfs), mounted rw,nosuid,noexec, the executor
# passes no mount flag, and a file placed there and chmod 755 fails to exec
# with rc 126 (#559; cell: wave78-specs-20261207/flash4-sbx-verification-report-20261209.md §2).
# /usr/local/bin is exec-capable and root-owned, so the uid-1000 sandbox
# agent cannot write or replace the file; the secret VALUE stays in
# /run/secrets and the helper reads it at exec time via VENYA_ASKPASS_SECRET.
ASKPASS_HELPER_PATH = "/usr/local/bin/venya-askpass"


# ---------------------------------------------------------------------------
# The ONE rendering of a gate-validated argv (tickets #332, #374, #733)
# ---------------------------------------------------------------------------
#
# Why this lives in the FROZEN CONTRACT and not in the executor: three shipped
# surfaces of the same run store the command TEXT — the executor's own
# `command_executed` audit row, the server's `command_executed` row, and
# `execution_sessions.command`, which is what the MCP `get_audit` line prints.
# While the renderer sat inside the executor package the server could not see it
# and re-derived the text with `shlex.join`, which QUOTES the ruled session-bound
# redirect pair — so one run stored two different commands, and the pair the
# ruling says must reach the guest shell raw was shown to operators as inert
# (ticket audit-record-single-rendering-for-ruled-redirect-pair #733). Neither
# end may re-declare this: the #332 ruling states the pair condition has exactly
# one home because two copies drifting is the second-order bug class, and #374
# extended that discipline from the pair CONDITION to the path TEMPLATE.

#: Where an injected secret appears INSIDE the sandbox. The last component is the
#: secret's DECIMAL database primary key, never its key name — the accept set below
#: is built from ids the boundary itself validates (decimal Integer PK or an
#: ASCII-digit string), so a name-shaped target can never validate and never reach
#: the renderer (ticket redirect-target-refusal-names-index-and-bound #732;
#: boundary enforcement added by #924 C1 — the safety premise used to be a CALLER
#: guarantee the signature did not enforce).
CONTAINER_SECRET_DIR = "/run/secrets/venya"  # nosec


def _canonical_secret_id(secret_id: str | int) -> str:
    """One id, one safe shape: the decimal PK as its canonical string.

    The boundary, not the caller: a bool (renders "True" — a name, not a PK) or any
    non-str/int id raises `TypeError`; a negative int or a string that is not ASCII
    digits raises `ValueError`. Either way the id never reaches `render_command`, so
    it can never be emitted RAW into the ``sh -c`` payload. A digit STRING is admitted
    because shipped callers and cells pass one (executor pipeline test `{"1"}`); it
    renders identically to the int, so the accept set is unchanged.
    """
    if isinstance(secret_id, bool):
        raise TypeError(f"secret id must be a decimal PK, not a bool: {secret_id!r}")
    if isinstance(secret_id, int):
        if secret_id < 0:
            raise ValueError(f"secret id must be a non-negative decimal PK: {secret_id!r}")
        return str(secret_id)
    if isinstance(secret_id, str):
        # isascii() first: the Arabic-Indic digit form passes .isdigit() and would
        # render non-PK bytes.
        if secret_id.isascii() and secret_id.isdigit():
            return secret_id
        raise ValueError(f"secret id must be a decimal PK, never a name or shell text: {secret_id!r}")
    raise TypeError(f"secret id must be a decimal PK, not a {type(secret_id).__name__}: {secret_id!r}")


def bound_secret_paths(secret_ids: Iterable[str | int]) -> frozenset[str]:
    """The session-bound allowed-redirect path set for a command's own secret ids.

    Both structural-gate call sites in the executor and the server's audit display
    derive their allowed set HERE, so the gate's acceptance decision and every stored
    rendering of the same run compute no result but the identical ruled one (#374
    ALIGN, #733).

    Every id passes `_canonical_secret_id` FIRST (#924 C1): a non-decimal id raises
    and is never rendered — the safe shape is the only shape the contract admits,
    which is the contract package's whole job. A type change inside the frozen
    models' HELPER surface, not a wire-field change: the models on the wire are
    untouched and both ends still parse the same payload.
    """
    return frozenset(f"{CONTAINER_SECRET_DIR}/{_canonical_secret_id(secret_id)}" for secret_id in secret_ids)


def redirect_pair(command: list[str], i: int, allowed_redirect_paths: frozenset[str]) -> bool:
    """The ONE shared condition for the ruled session-bound redirect pair
    (secret-shape-sudo-remote option (a), user ruling 2026-09-21): element i is
    EXACTLY ``<`` and element i+1 is EXACTLY a session-bound secret path.

    SINGLE SOURCE (ticket redirect-allowance-neutralized-by-quoting #332):
    the structural gate calls this to decide acceptance, and
    ``render_command`` calls it to re-emit accepted pairs raw — two copies
    of this condition drifting is the second-order bug class, so there is
    exactly one.

    TOTAL over the public surface (#924 C5): an index outside the list —
    negative or past the end — returns False, never IndexError. ``render_command``
    only ever calls it in range; this is the direct-call shape, and the module's
    ruling culture is the total one.
    """
    if not (0 <= i < len(command)):
        return False
    if command[i] != "<":
        return False
    nxt = command[i + 1] if i + 1 < len(command) else None
    return nxt is not None and nxt in allowed_redirect_paths


def render_command(command: list[str], allowed_redirect_paths: frozenset[str] = frozenset()) -> str:
    """Reconstitute a gate-validated argv list into the ``sh -c`` payload.

    Every element is ``shlex.quote``'d EXCEPT a redirect pair accepted by the
    shared ``redirect_pair`` helper: its ``<`` and bound secret path are
    emitted RAW so the guest shell performs a real redirect
    (hunt-wave2 FIND-1: the plain ``shlex.join`` re-quoted the ruled pair into
    inertness, silently killing sudo-remote option (a)). Inputs that contain
    no accepted pair render byte-identically to ``shlex.join`` — the common
    path has zero drift.

    The renderer mirrors the gate's condition, never a broader one. Its normal
    caller is a list the gate accepted; it is also called on a list the gate
    REFUSED, to render the audit row for that refusal (#733) — the function is
    total, raises nothing, and quotes every element it is handed, so the refused
    view is as inert as the accepted one and no command reaches a shell from here.
    It is the audit display text on both ends of the relay: one rendering, the
    text an operator must see, never a cheaper join of the same list.
    """
    tokens: list[str] = []
    i = 0
    n = len(command)
    while i < n:
        if redirect_pair(command, i, allowed_redirect_paths):
            tokens.append(command[i])
            tokens.append(command[i + 1])
            i += 2
        else:
            tokens.append(shlex.quote(command[i]))
            i += 1
    return " ".join(tokens)


class RelayEnvVar(BaseModel):
    """One environment variable to set inside the sandbox (env/askpass shapes).

    Exactly ONE source:

    - ``secret_id``: the value is the unwrapped plaintext of that secret, which
      MUST also appear in ``secrets`` — env never replaces the file injection,
      it references it (the output filter's fingerprints come from the secrets
      list; an env-only secret would be unmasked).
    - ``literal_value``: a non-secret constant (helper paths, sandbox file
      paths, usernames).

    Transport (ticket secret-shape-env-injection, spike-ruled option ii):
    the executor writes ``KEY=VALUE`` lines to a 0600 file in the session
    tmpfs and passes ``sbx exec --env-file`` — values NEVER ride host argv
    (``-e K=V`` would expose them in ``/proc/<pid>/cmdline``). The env-file
    format is line-based: values containing CR/LF are rejected loudly by both
    ends. ``var_name`` is pinned to a shell identifier so a crafted name can
    never forge extra env-file lines.
    """

    model_config = ConfigDict(extra="forbid")

    var_name: str = Field(pattern=r"^[A-Za-z_][A-Za-z0-9_]*$")
    secret_id: int | None = None
    literal_value: str | None = None

    @model_validator(mode="after")
    def _exactly_one_source(self) -> RelayEnvVar:
        if (self.secret_id is None) == (self.literal_value is None):
            raise ValueError("set exactly one of secret_id or literal_value")
        return self

    @model_validator(mode="after")
    def _value_shape(self) -> RelayEnvVar:
        # The env-file format is line-based, so a CR/LF/NUL inside literal_value
        # forges extra env-file lines. The executor's `_resolve_env_vars` rejects
        # them downstream and STAYS — defense in depth — but the contract is the
        # shape layer every consumer serializes through, so a forged-line defense
        # that lives in ONE consumer must not have to be rebuilt by the next
        # (#924 C2). Secret values are unwrapped post-wire, so the wire-side value
        # is the literal one: the literal is the only side the shape can judge.
        if self.literal_value is not None and any(c in self.literal_value for c in ("\r", "\n", "\0")):
            raise ValueError("literal_value must not contain CR, LF, or NUL")
        return self


class RelaySecret(BaseModel):
    """One wrapped secret as it crosses the relay wire.

    ``secret_id`` is the integer primary key of the ``secrets`` table
    (``core.iam.models.Secret.id`` / ``SessionSecret.secret_id``, both
    ``Column(Integer)``) — the server relays it as a JSON number, so it is typed
    ``int`` here, not ``str``. ``wrapped_value`` is the sentinel-wrapped string
    ``[VENYA:<hash8>]base64(plaintext)[/VENYA]`` (``SessionSecret.wrapped_value``,
    ``Column(Text)``). Both fields are gated at the boundary (#924 C3): the id is
    ``gt=0`` (the ``secrets`` PK is autoincrement and never 0 or negative), and the
    envelope is pinned to the shape the SHIPPED encoder produces —
    ``wrap_with_sentinel`` in ``server/routes/secrets.py`` and
    ``executor/injector.py`` emit ``[VENYA:`` + 8 lowercase hex chars (the sha256
    prefix) + standard base64 + ``][/VENYA]``, and nothing else. A corrupted or
    hostile payload is refused HERE, at the boundary every consumer parses through,
    instead of failing deep in the engine's ``strip_sentinel()``; the executor's
    sentinel machinery stays as defense in depth. HONESTY NOTE (ticket sec-secret-redaction-log-leaks #10 —
    the former docstring claimed "ciphertext ... never plaintext", which was
    FALSE): base64 is PLAINTEXT-EQUIVALENT, not encryption. Confidentiality at
    rest and on this hop rests on the surrounding controls — the mTLS-only
    relay transport, the 10-minute TTL purge of ``execution_session_secrets``,
    and host disk protections — NEVER on the encoding. Never logged (see the
    Stage-2 sign-off invariant). The executor encodes it to bytes for the
    engine's ``strip_sentinel()`` — that str->bytes mapping is an
    executor-internal concern, not part of the wire shape.
    """

    model_config = ConfigDict(extra="forbid")

    # #924 C3: the gate mirrors the encoder exactly — 8 lowercase hex chars are
    # sha256().hexdigest()[:8], the data arm is base64.b64encode's alphabet with
    # its 0..2 '=' padding, and the empty-plaintext envelope (empty data arm)
    # parses. Proven against both shipped encoders over every padding class
    # before the pattern landed; a pattern stricter than the encoder would be a
    # break, not a hardening.
    secret_id: int = Field(gt=0)
    wrapped_value: str = Field(
        pattern=r"^\[VENYA:[a-f0-9]{8}\][A-Za-z0-9+/]*={0,2}\[/VENYA\]$"
    )


class RelayRequest(BaseModel):
    """Server -> executor relay request body for ``POST /execute``.

    ``secrets`` defaults to empty so a command with no injected secrets is valid;
    the server always sends the key (possibly an empty list).

    ``env`` / ``askpass_helper`` (ticket secret-shape-env-injection /
    secret-shape-askpass-helpers) are OPTIONAL additions: a payload without
    them is byte-identical to the pre-env wire shape, and new executors parse
    both forms. A server MUST NOT send a non-empty ``env`` (or
    ``askpass_helper=true``) to an executor older than 0.1.0a13 — old daemons
    run ``extra="forbid"`` and would reject the field; the server version-gates
    on the heartbeat-reported ``executors.version`` before dialing.

    ``command`` is an argv ``list[str]`` (ticket execution-command-wire-unstructured-
    string #322, ruling Q1=A1): argument boundaries cross the wire as structured
    data, the string field is REMOVED — a coordinated breaking change (server +
    executor + contract land together; no compat shim, stale peers fail loud
    BY RULING).
    """

    model_config = ConfigDict(extra="forbid")

    session_id: str
    command: list[str]
    secrets: list[RelaySecret] = Field(default_factory=list)
    env: list[RelayEnvVar] = Field(default_factory=list)
    askpass_helper: bool = False


class RelayResponse(BaseModel):
    """Executor -> server relay response body for ``POST /execute``.

    Also reused as the server -> client FastAPI ``response_model`` for the
    ``/executors/{id}/execute`` endpoint: the field set is identical, so the server
    does not re-declare a local copy (the previous ``ExecuteResponse`` was exactly
    such a copy and is removed).

    ``egress_denied`` / ``egress_denied_host`` carry the sandbox proxy's own refusal,
    read from the runtime's policy log by the executor. Both are DEFAULTED, so a body
    written by an executor that predates them still parses (direction 1 of the
    compatibility matrix, pinned in ``test_relay_contract``). The pair exists because a
    refused egress arrives as a completed HTTP 403: ``exit_code`` is the caller's own
    client judging a response it did receive, so it reads 0 for a plain ``curl`` and 22
    for ``curl --fail`` over the same refusal, and no exit code can separate the two
    outcomes. The host is ``host:port`` as the proxy named it, or empty when the runtime
    refused without naming one.

    ``egress_log_unreadable`` is DEFAULTED for the same reason and carries the third answer the
    executor's own read of that log can give: the runtime replied and this build could not parse
    the reply (#805). It is a claim about the instrument, so it never travels as
    ``egress_denied`` — an unreadable record is not evidence that traffic was refused — and the
    core needs it as a field, not as prose in ``stderr``, because the core is what writes the
    operator's trail row for the run.
    """

    model_config = ConfigDict(extra="forbid")

    exit_code: int
    stdout: str
    stderr: str
    masked_count: int = Field(default=0, description="Number of [REDACTED:...] markers in output")
    egress_denied: bool = Field(default=False, description="Sandbox policy refused this run's egress")
    egress_denied_host: str = Field(default="", description="host:port the sandbox proxy refused, or empty")
    egress_log_unreadable: bool = Field(
        default=False,
        description="the sandbox egress record came back and this build could not read it",
    )
