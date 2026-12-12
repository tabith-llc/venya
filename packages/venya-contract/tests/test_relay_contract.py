# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""RED-first contract tests for venya-contract.

Three disjoint failure modes, per the refactor-2 acceptance:

1. IDENTITY — both consumers import THE SAME model objects. This is the strongest
   check: it catches a local re-declaration on either side (the drift this package
   exists to kill), which neither ``extra="forbid"`` nor mypy catches. A one-sided
   re-declaration breaks the ``is`` even when the field set looks identical.
2. EXTRA=FORBID — an unknown/renamed field is a loud ``ValidationError``, not a
   silent drop. This is the negative half: it proves the ``masked_count``
   silent-data-loss class (pydantic ignoring an extra key, defaulted field silently
   zeroed) is gone.
3. ROUND-TRIP — the wire shape serializes and parses symmetrically, so the server's
   ``model_dump()`` payload is exactly what the executor's ``RelayRequest(**body)``
   accepts.
"""

import json

import pytest
from pydantic import ValidationError
from venya_contract import (
    ASKPASS_HELPER_PATH,
    RelayEnvVar,
    RelayRequest,
    RelayResponse,
    RelaySecret,
    redirect_pair,
)


def _envelope(secret_id: str, plaintext: bytes) -> str:
    """The envelope the SHIPPED encoder produces: the same two expressions as
    ``wrap_with_sentinel`` in ``server/routes/secrets.py`` and
    ``executor/injector.py`` (proved byte-identical to both, over every padding
    class, at leg 5279 before the gate landed)."""
    import base64
    import hashlib

    hash_prefix = hashlib.sha256(secret_id.encode()).hexdigest()[:8]
    encoded = base64.b64encode(plaintext).decode("ascii")
    return f"[VENYA:{hash_prefix}]{encoded}[/VENYA]"


def test_identity_server_and_executor_share_the_same_model_objects():
    """Server and executor must import THE SAME objects, not local copies."""
    import executor.relay_listener as rl
    import server.routes.executors as srv

    # Server side: constructs all three (RelaySecret in the secrets comprehension).
    assert srv.RelayResponse is RelayResponse
    assert srv.RelayRequest is RelayRequest
    assert srv.RelaySecret is RelaySecret
    # Executor side: parses RelayRequest (which nests RelaySecret) and builds RelayResponse.
    assert rl.RelayResponse is RelayResponse
    assert rl.RelayRequest is RelayRequest


def test_response_forbids_extra_field():
    """A one-sided rename of a DEFAULTED field is a loud error, not a silent drop.

    Pre-contract, renaming masked_count->redacted_count on the server only meant the
    executor's still-sent ``masked_count`` was silently ignored and ``redacted_count``
    defaulted to 0 — data loss with no error. extra=forbid makes it a ValidationError.
    """
    with pytest.raises(ValidationError):
        RelayResponse(exit_code=0, stdout="ok", stderr="", masked_count=1, redacted_count=1)


def test_response_forbids_renamed_required_field():
    """A one-sided rename of a REQUIRED field is rejected, not silently accepted."""
    with pytest.raises(ValidationError):
        RelayResponse(exit_code=0, output="ok", stderr="")  # type: ignore[call-arg]


def test_request_forbids_extra_field():
    with pytest.raises(ValidationError):
        RelayRequest(session_id="s", command=["echo", "hi"], bogus="x")


def test_secret_forbids_extra_field():
    # The envelope is well-formed (#924 C3), so the extra field is the ONLY violation.
    with pytest.raises(ValidationError):
        RelaySecret(secret_id=1, wrapped_value=_envelope("1", b"v"), extra="x")


def test_secret_rejects_non_integer_id():
    """secret_id is the Integer secrets PK — a str id is a wire-type error."""
    # The envelope is well-formed, so the id type is the ONLY violation.
    with pytest.raises(ValidationError):
        RelaySecret(secret_id="sec1", wrapped_value=_envelope("7", b"x"))  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "bad",
    [
        pytest.param("VENYA:abcdef01]c2VjcmV0[/VENYA]", id="missing-open-sentinel"),
        pytest.param("[VENYA:abcdef01]c2VjcmV0", id="missing-close-sentinel"),
        pytest.param("[VENYA:abcdef1]c2VjcmV0[/VENYA]", id="hash-seven-chars"),
        pytest.param("[VENYA:abcdef012]c2VjcmV0[/VENYA]", id="hash-nine-chars"),
        pytest.param("[VENYA:ABCDEF01]c2VjcmV0[/VENYA]", id="hash-uppercase"),
        pytest.param("[VENYA:0000000g]c2VjcmV0[/VENYA]", id="hash-not-hex"),
        pytest.param("[VENYA:abcdef01]c2Vj c2Vj[/VENYA]", id="junk-space-in-data"),
        pytest.param("[VENYA:abcdef01]c2Vj#c2Vj[/VENYA]", id="junk-hash-in-data"),
        pytest.param("[VENYA:abcdef01][VENYA:12345678]x[/VENYA]", id="nested-sentinel-junk"),
        pytest.param("[VENYA:abcdef01]c2Vj===[/VENYA]", id="padding-three-equals"),
        pytest.param("", id="empty-string"),
        pytest.param(_envelope("7", b"x") + "\n", id="trailing-newline"),
    ],
)
def test_secret_refuses_a_malformed_envelope_naming_the_field(bad):
    """#924 C3 negative: a corrupted or hostile wrapped_value is refused at the
    boundary — the field every consumer parses through — with the field named,
    instead of riding the wire to fail deep in the engine's strip_sentinel().
    Each shape here is one the shipped encoder cannot produce."""
    with pytest.raises(ValidationError) as ei:
        RelaySecret(secret_id=7, wrapped_value=bad)
    assert any("wrapped_value" in err["loc"] for err in ei.value.errors()), ei.value.errors()


@pytest.mark.parametrize("bad_id", [0, -1])
def test_secret_refuses_a_non_positive_id_naming_the_field(bad_id):
    """#924 C3 negative: the secrets PK is autoincrement and never 0 or negative;
    a non-positive id is refused at the boundary with the field named."""
    with pytest.raises(ValidationError) as ei:
        RelaySecret(secret_id=bad_id, wrapped_value=_envelope("7", b"x"))
    assert any("secret_id" in err["loc"] for err in ei.value.errors()), ei.value.errors()


def test_a_well_formed_envelope_and_valid_id_parse_byte_identically():
    """#924 C3 positive (the paired negative): the envelope the shipped encoder
    produces, and a valid id, parse to the same bytes and round-trip — the gate
    admits every well-formed value, so it cannot pass by refusing everything.
    The empty-plaintext arm (empty base64 data) is included: the encoder
    produces it and the boundary must accept it."""
    for sid, plaintext in (("42", b"a real secret value"), ("7", b"")):
        envelope = _envelope(sid, plaintext)
        secret = RelaySecret(secret_id=int(sid), wrapped_value=envelope)
        assert secret.wrapped_value == envelope
        assert secret.secret_id == int(sid)
        assert RelaySecret(**secret.model_dump()) == secret


def test_response_round_trip():
    r = RelayResponse(exit_code=0, stdout="ok", stderr="", masked_count=2)
    assert RelayResponse(**r.model_dump()) == r


def test_request_round_trip_with_secrets():
    env = _envelope("1", b"wrapped")
    req = RelayRequest(
        session_id="s1",
        command=["echo", "hi"],
        secrets=[RelaySecret(secret_id=1, wrapped_value=env)],
    )
    parsed = RelayRequest(**req.model_dump())
    assert parsed == req
    assert parsed.secrets[0].wrapped_value == env


def test_request_secrets_default_empty():
    req = RelayRequest(session_id="s1", command=["echo", "hi"])
    assert req.secrets == []


def test_response_masked_count_defaults_zero():
    r = RelayResponse(exit_code=0, stdout="ok", stderr="")
    assert r.masked_count == 0


# --- env/askpass additions (ticket secret-shape-env-injection) --------------
# Coordinated contract change: both directions of the compatibility matrix are
# pinned (precedent: the ca-key format pins — re-founded single-package at the
# CLI layer after b7d814d retired the server twin; #609).


def test_old_wire_payload_parses_with_env_defaults():
    """Compat direction 1: a payload WITHOUT the optional env keys (exactly the
    three pre-env keys) parses on the NEW model with inert defaults."""
    old_payload = {"session_id": "s1", "command": ["echo", "hi"], "secrets": []}
    req = RelayRequest(**old_payload)
    assert req.env == []
    assert req.askpass_helper is False


# --- argv wire (ticket execution-command-wire-unstructured-string #322) ------
# Ruling Q1=A1: command is a list[str]; the string field is REMOVED. Stale
# peers fail loud BY RULING — both halves of that truth table are pinned.


def test_string_command_rejected():
    """Negative half of the A1 freeze: the old str wire fails loud."""
    with pytest.raises(ValidationError):
        RelayRequest(session_id="s1", command="echo hi")  # type: ignore[arg-type]


def test_argv_boundaries_survive_round_trip():
    """Positive half: args with spaces/quotes round-trip as exact tokens."""
    argv = ["grep", "-i", "error message", "it's", 'say "hi"', "app.log"]
    req = RelayRequest(session_id="s1", command=argv)
    parsed = RelayRequest(**json.loads(json.dumps(req.model_dump())))
    assert parsed.command == argv


def test_env_var_requires_exactly_one_source():
    with pytest.raises(ValidationError):
        RelayEnvVar(var_name="A")  # neither source
    with pytest.raises(ValidationError):
        RelayEnvVar(var_name="A", secret_id=1, literal_value="x")  # both


def test_env_var_name_pattern_pinned():
    """A crafted var_name must never be able to forge env-file lines."""
    for bad in ("BAD NAME", "1LEADING", "A\nB", "A=B", ""):
        with pytest.raises(ValidationError):
            RelayEnvVar(var_name=bad, literal_value="x")
    for good in ("GOOD_1", "_x", "AWS_SECRET_ACCESS_KEY"):
        RelayEnvVar(var_name=good, literal_value="x")


def test_env_var_forbids_extra_field():
    with pytest.raises(ValidationError):
        RelayEnvVar(var_name="A", literal_value="x", surprise=1)


@pytest.mark.parametrize("bad", ["a\nb", "a\rb", "a\0b", "\n", "\r", "\0"],
                         ids=["lf-in-value", "cr-in-value", "nul-in-value", "lf-only", "cr-only", "nul-only"])
def test_env_var_literal_value_rejects_line_breakers(bad):
    """#924 C2: the env-file format is line-based, so CR/LF/NUL in the wire-side
    literal value would forge extra env-file lines. The contract refuses them;
    the executor's downstream check stays as defense in depth."""
    with pytest.raises(ValidationError):
        RelayEnvVar(var_name="A", literal_value=bad)


def test_env_var_literal_value_accepts_plain():
    """Positive half of #924 C2: a normal value still parses."""
    RelayEnvVar(var_name="A", literal_value="plain value")


def test_redirect_pair_out_of_range_returns_false():
    """#924 C5: the public helper is total — an index outside the list refuses
    with False, never IndexError. The in-range pair still rules the same."""
    allowed = frozenset({"/run/secrets/venya/7"})
    assert redirect_pair(["echo", "hi"], 5, allowed) is False
    assert redirect_pair(["echo", "hi"], -1, allowed) is False
    assert redirect_pair([], 0, allowed) is False
    # Positive half: an in-range pair still works, unchanged.
    assert redirect_pair(["sh", "<", "/run/secrets/venya/7"], 1, allowed) is True
    assert redirect_pair(["sh", "<", "/unbound/path"], 1, allowed) is False


def test_request_round_trip_with_env():
    req = RelayRequest(
        session_id="s1",
        command=["printenv", "TOKEN"],
        secrets=[RelaySecret(secret_id=7, wrapped_value=_envelope("7", b"w"))],
        env=[
            RelayEnvVar(var_name="TOKEN", secret_id=7),
            RelayEnvVar(var_name="GIT_ASKPASS", literal_value=ASKPASS_HELPER_PATH),
        ],
        askpass_helper=True,
    )
    parsed = RelayRequest(**req.model_dump())
    assert parsed == req
    assert parsed.env[0].secret_id == 7
    assert parsed.env[1].literal_value == ASKPASS_HELPER_PATH
    assert parsed.askpass_helper is True


# --- egress-denial additions (leg 1424, iid #798) ----------------------------
# Coordinated contract change, same discipline as the env/askpass pair above: both
# directions of the compatibility matrix are pinned. The pair is DEFAULTED because a
# refused egress arrives as a completed HTTP 403 from the sandbox proxy, so `exit_code`
# is the caller's own client grading that answer and cannot separate a delivered request
# from a denied one — 0 for plain `curl`, 22 for `curl --fail`, over the same refusal.


def test_old_relay_payload_parses_with_egress_defaults():
    """Compat direction 1: a body WITHOUT the new keys (exactly the four pre-#798 keys)
    parses on the NEW model with inert defaults — an un-updated executor is not a denial."""
    old_payload = {"exit_code": 0, "stdout": "ok", "stderr": "", "masked_count": 0}
    resp = RelayResponse(**old_payload)
    assert resp.egress_denied is False
    assert resp.egress_denied_host == ""


def test_egress_denial_round_trips_exactly():
    """The refused destination crosses as structured data, not as prose to be parsed."""
    resp = RelayResponse(
        exit_code=0,
        stdout="",
        stderr="venya: the sandbox proxy refused this run's egress",
        egress_denied=True,
        egress_denied_host="example.com:80",
    )
    parsed = RelayResponse(**json.loads(json.dumps(resp.model_dump())))
    assert parsed == resp
    assert parsed.egress_denied is True and parsed.egress_denied_host == "example.com:80"


def test_renamed_egress_field_is_refused_not_dropped():
    """Direction 2, the loud half: a one-sided rename on either peer fails instead of
    silently reading as a clean run — the failure direction this pair must never take."""
    with pytest.raises(ValidationError):
        RelayResponse(exit_code=0, stdout="", stderr="", egress_denied=True, egress_host="example.com:80")


# --- bound_secret_paths boundary (#924 C1) ---------------------------------
# The accept set is built HERE from the id alone, so the boundary — not the caller —
# decides what is safe to render RAW into the sh -c payload. These cells are the
# paired negative (a metacharacter id is refused) and the paired positive (the int
# path is byte-for-byte what it always was).


def test_bound_secret_paths_refuses_a_shell_metacharacter_id():
    """PAIRED NEGATIVE: a str id carrying shell metacharacters is refused at the
    boundary, never rendered. Pre-fix the signature admitted str and f-string'd it
    straight into the raw redirect path — the exact injection this narrows."""
    from venya_contract.relay import bound_secret_paths

    with pytest.raises(ValueError, match="decimal PK"):
        bound_secret_paths(["a > /tmp/x"])


def test_bound_secret_paths_refuses_a_non_ascii_digit_id():
    """The isdigit() trap, closed: "\u0661\u0662\u0663".isdigit() is True but it is not an
    ASCII decimal PK and must not render."""
    from venya_contract.relay import bound_secret_paths

    with pytest.raises(ValueError, match="decimal PK"):
        bound_secret_paths(["\u0661\u0662\u0663"])


def test_bound_secret_paths_refuses_a_bool_id():
    """bool is an int subclass that stringifies to "True" — a name, not a PK.
    A type complaint, so the boundary answers TypeError (ruff TRY004)."""
    from venya_contract.relay import bound_secret_paths

    with pytest.raises(TypeError, match="not a bool"):
        bound_secret_paths([True])


def test_bound_secret_paths_refuses_a_non_str_int_id():
    """A float id is not the shape at all — TypeError, never a rendered "1.0"."""
    from venya_contract.relay import bound_secret_paths

    with pytest.raises(TypeError, match="not a float"):
        bound_secret_paths([1.0])


def test_bound_secret_paths_refuses_a_negative_id():
    from venya_contract.relay import bound_secret_paths

    with pytest.raises(ValueError, match="non-negative"):
        bound_secret_paths([-1])


def test_bound_secret_paths_int_and_digit_string_render_identically():
    """PAIRED POSITIVE: the int path is unchanged, and a digit STRING renders to the
    same bound path as its int — shipped callers/cells pass both shapes."""
    from venya_contract.relay import CONTAINER_SECRET_DIR, bound_secret_paths

    assert bound_secret_paths([12]) == frozenset({f"{CONTAINER_SECRET_DIR}/12"})
    assert bound_secret_paths(["12"]) == bound_secret_paths([12])
    assert bound_secret_paths([1, 2, "3"]) == frozenset(
        {f"{CONTAINER_SECRET_DIR}/1", f"{CONTAINER_SECRET_DIR}/2", f"{CONTAINER_SECRET_DIR}/3"}
    )
