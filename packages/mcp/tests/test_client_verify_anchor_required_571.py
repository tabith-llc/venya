# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#571 — the VenyaClient constructor requires an anchored CA; the host store is not a default.

``VenyaClient.__init__`` used to ship ``verify: bool | str = True``, and in httpx2 ``True`` is the
HOST trust store, not our CA. The venue quote from this repo's own installed transport,
``httpx2/_config.py`` (``create_ssl_context``, httpx2 2.12.0 as installed in this venue), is what
makes the close honest:

    if verify is True:
        ...
        else:
            # Default case: rely on the system trust store via `truststore`.
            ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    elif verify is False:
        ...
    elif isinstance(verify, str):
        ...
        return ssl.create_default_context(cafile=verify)

So a caller that took the old default — or takes it again after a re-widening — trusts whatever the
machine trusts, silently, and a core served by our CA either fails to verify or (worse) verifies
against a public CA issued cert for the same hostname. The posture now is anchored-or-refuse at the
constructor seam, the same close #530/#533/#536 landed on the CLI bearer dial and the FIDO2
ceremony dial: no trust default, and a refusal that names ``VENYA_CA_CERT`` before any transport
exists.

#540's ruled alpha debug escape is GONE from the product path (ruled, TLS knob (A), leg 5197):
``VENYA_TLS_VERIFY=false`` no longer reaches ``False``, and the constructor refuses ``False`` like
any other unanchored value. This file now asserts that close — the escape's teeth are planted as
a paired negative, not preserved as a posture.

R9 RE-PASS (decisions.md 135337e): the mechanism quoted above is
DEVELOPER evidence, not operator wording. The refusal sentence itself now names no mechanism —
``UNANCHORED_REFUSAL``, "names a trust store that is not the Venya CA" — because that claim is
true for both refused shapes (``True`` lands on the machine's store, an omitted value lands on the
transport's built-in default bundle), while naming one of them is a detail the operator cannot
reproduce. ``test_refusal_names_the_ruled_claim_and_no_mechanism`` pins the ruled bytes and the
absence; a re-narrowing of the sentence turns it red.
"""

from __future__ import annotations

import inspect
import json
import os
import ssl
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from venya_mcp.client import (
    ANCHORED_ONLY_REFUSAL,
    UNANCHORED_REFUSAL,
    VenyaClient,
    _bootstrap_tls_verify,
)
from venya_mcp.config import MCPConfig


def _config(tmp_path: Path) -> MCPConfig:
    config_file = tmp_path / "config.json"
    config_file.write_text(
        json.dumps({"server_url": "https://venya-core-1", "access_token": "test-token"}),
        encoding="utf-8",
    )
    return MCPConfig(config_file)


def _ca_bundle(tmp_path: Path) -> Path:
    ca = tmp_path / "ca-bundle.crt"
    ca.write_text("fake-ca-material", encoding="utf-8")
    return ca


def _spy_transport() -> MagicMock:
    """A stand-in ``httpx2.AsyncClient`` so we can see what the seam handed the transport."""
    return MagicMock(name="AsyncClient")


# --- positive halves: the anchored value reaches the transport ---


def test_ca_path_reaches_the_transport(tmp_path: Path) -> None:
    """A CA bundle path is handed straight to the transport — anchored, as intended."""
    ca = _ca_bundle(tmp_path)
    spy = _spy_transport()

    with patch("venya_mcp.client.httpx2.AsyncClient", spy):
        VenyaClient(_config(tmp_path), verify=str(ca))

    assert spy.call_count == 1, "the constructor built the transport a different number of times"
    assert spy.call_args.kwargs["verify"] == str(ca), (
        f"the transport was handed verify={spy.call_args.kwargs['verify']!r}, not the CA bundle "
        f"{str(ca)!r} the caller named"
    )


def test_false_escape_is_refused_and_no_transport_exists(tmp_path: Path) -> None:
    """The knob's teeth, planted (refs leg 5197, ruled TLS knob (A)).

    The escape is gone from the product path: ``False`` is refused before any transport
    exists like any other unanchored value, and the startup resolver with
    ``VENYA_TLS_VERIFY=false`` set and no CA names the ignored knob and REFUSES — it no
    longer returns ``False`` with a warning. A production-shaped install with the knob
    set must not honor it, and must not warn-and-honor either.
    """
    spy = _spy_transport()
    with patch("venya_mcp.client.httpx2.AsyncClient", spy):
        with pytest.raises(RuntimeError) as excinfo:
            VenyaClient(_config(tmp_path), verify=False)

    assert spy.call_count == 0, (
        f"verify=False still constructs a transport ({spy.call_count} call(s)) — the escape "
        "is gone from the product path (ruled, TLS knob (A))"
    )
    message = str(excinfo.value)
    assert "VENYA_CA_CERT" in message, f"the refusal must name the CA env var, got: {message}"
    assert ANCHORED_ONLY_REFUSAL in message, f"the refusal drifted from the shipped wording: {message}"

    with patch.dict(os.environ, {"VENYA_TLS_VERIFY": "false"}, clear=True):
        with pytest.raises(RuntimeError) as resolver_error:
            _bootstrap_tls_verify()
    assert "VENYA_TLS_VERIFY is ignored" in str(
        resolver_error.value
    ), f"the resolver no longer names the ignored knob: {resolver_error.value}"


# --- negative halves: a host-store-shaped value is refused, and nothing dials ---


def test_true_is_refused_before_any_transport_exists(tmp_path: Path) -> None:
    """``verify=True`` — the old default — is the host store, so the seam refuses it."""
    spy = _spy_transport()

    with patch("venya_mcp.client.httpx2.AsyncClient", spy):
        with pytest.raises(RuntimeError) as excinfo:
            VenyaClient(_config(tmp_path), verify=True)

    assert spy.call_count == 0, (
        f"a refused client still constructed a transport ({spy.call_count} call(s)) — the "
        "refusal must land BEFORE httpx2.AsyncClient exists"
    )
    message = str(excinfo.value)
    assert "VENYA_CA_CERT" in message, f"the refusal must name the CA env var, got: {message}"
    assert ANCHORED_ONLY_REFUSAL in message, f"the refusal drifted from the shipped anchored-only wording: {message}"


def test_omitted_verify_is_refused_before_any_transport_exists(tmp_path: Path) -> None:
    """The second shape: nothing passed at all — the sentinel, not a Python TypeError.

    Omission is the case a future caller reaches by accident, so it carries the same CA-naming
    refusal rather than a bare ``TypeError``: an operator reading the traceback learns the repair.
    """
    spy = _spy_transport()

    with patch("venya_mcp.client.httpx2.AsyncClient", spy):
        with pytest.raises(RuntimeError) as excinfo:
            VenyaClient(_config(tmp_path))

    assert spy.call_count == 0, "an omitted verify still built a transport — the seam is not first"
    message = str(excinfo.value)
    assert "VENYA_CA_CERT" in message, f"the refusal must name the CA env var, got: {message}"
    assert ANCHORED_ONLY_REFUSAL in message, f"the refusal drifted from the shipped anchored-only wording: {message}"


# --- the seam itself, pinned (the #568 discipline: a check whose failure mode is silence) ---


def test_constructor_carries_no_trust_default() -> None:
    """No re-widening: ``verify`` must never default to a value the transport can read as trust.

    Derived from the live signature AND from the shipped source line, so the two cannot drift
    apart. ``= True`` coming back is exactly what turns this cell red — and the suite does not go
    silent when it does.
    """
    param = inspect.signature(VenyaClient.__init__).parameters["verify"]
    assert param.default in (None, inspect.Parameter.empty), (
        f"VenyaClient.__init__ defaults verify to {param.default!r}; the seam takes no trust "
        "default (a host-store-shaped value must be refused, never assumed) — #571"
    )

    source_lines = Path(inspect.getfile(VenyaClient)).read_text(encoding="utf-8").splitlines()
    widened = [
        line.strip()
        for line in source_lines
        if line.strip().startswith("verify:") and "= True" in line.replace("=True", "= True")
    ]
    assert not widened, f"the shipped signature widened back to a trust default: {widened}"


def test_a_hand_built_ssl_context_is_refused_too(tmp_path: Path) -> None:
    """Third negative shape: an ``ssl.SSLContext`` is not the seam's contract.

    The narrow surface this leg ships is "name the Venya CA bundle" — the ``False`` escape is
    gone (ruled, TLS knob (A)). A
    context object would be anchored only if its caller loaded the right CA, and nothing at this
    seam can see that — so it is refused rather than trusted by shape. No shipped site passes one
    (``build_client`` passes the ``bool | str`` from ``_bootstrap_tls_verify``), so this is a wall,
    not a regression.
    """
    spy = _spy_transport()
    with patch("venya_mcp.client.httpx2.AsyncClient", spy):
        with pytest.raises(RuntimeError) as excinfo:
            VenyaClient(_config(tmp_path), verify=ssl.create_default_context())

    assert spy.call_count == 0, "a refused value still built a transport"
    assert "VENYA_CA_CERT" in str(excinfo.value), f"refusal must name the CA var: {excinfo.value}"


def test_refusal_names_the_ruled_claim_and_no_mechanism(tmp_path: Path) -> None:
    """R9 pin: the ruled sentence, byte-equal from its one home, and no mechanism named.

    Both refused shapes carry the same claim, so the cell walks them together (ruled as ONE
    sentence, not a per-shape split). The negative half bans the mechanism words the ruling removed
    — a future edit that re-narrows the sentence to one store fails here instead of shipping a claim
    an operator cannot reproduce.
    """
    banned = ("host's OS", "OS trust store", "truststore", "certifi", "machine's CA", "system trust")

    for label, build in (
        ("verify=True", lambda: VenyaClient(_config(tmp_path), verify=True)),
        ("verify omitted", lambda: VenyaClient(_config(tmp_path))),
    ):
        with pytest.raises(RuntimeError) as excinfo:
            build()
        message = str(excinfo.value)

        assert f"which {UNANCHORED_REFUSAL}" in message, (
            f"{label}: the refusal no longer carries the ruled R9 sentence byte-for-byte "
            f"({UNANCHORED_REFUSAL!r}): {message}"
        )
        named = [word for word in banned if word in message]
        assert not named, (
            f"{label}: the refusal names a mechanism {named} — R9 ruled the operator-facing "
            f"sentence stay mechanism-free: {message}"
        )


def test_refusal_wording_is_the_anchored_only_one_the_tree_already_ships(tmp_path: Path) -> None:
    """Derive-both-sides on the operator text (#553's lesson, sibling of the #568 interlock).

    Two seams — the constructor and the startup resolver — tell an operator the same thing. The
    resolver's own RAISED text is captured by running it, and the constant the seam refuses with
    must be contained in it; nothing here re-types a third copy of the sentence to compare.
    """
    with patch.dict(os.environ, {}, clear=True):
        with pytest.raises(RuntimeError) as resolver_error:
            _bootstrap_tls_verify()
    shipped = str(resolver_error.value)
    assert ANCHORED_ONLY_REFUSAL in shipped, (
        f"the seam's constant is no longer the startup resolver's own wording — two seams teach "
        f"two repairs now. resolver says: {shipped}"
    )

    with pytest.raises(RuntimeError) as seam_error:
        VenyaClient(_config(tmp_path), verify=True)
    assert ANCHORED_ONLY_REFUSAL in str(
        seam_error.value
    ), "the constructor refusal no longer carries the shipped anchored-only sentences"
