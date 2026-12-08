# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#870 — the installer's trust-store promise and the CLI's anchor must not meet halfway.

The core installer's next-steps block tells an operator the CA is in the system trust
store. That is true of the HOST and false of the CLI: ``_resolve_tls_anchor`` reads
``SSL_CERT_FILE`` and then the CA ``venya setup`` writes beside ``config.json``, and
never the host store. Issues 533 and 536 exist to keep it that way, and root law §4
forbids assuming a host store in air-gap-capable code — so the repair for this row is
the SENTENCE, never a wider resolution order.

Three cells, and the middle one is the sharp one:

1. the resolver's source consults exactly two inputs and carries no host-store token,
   so a repair that widens the order reddens here rather than shipping quietly;
2. the paired negative — a store-shaped directory holding a real CA file still does NOT
   satisfy the resolver, while the same CA at the config path does. ``load_default_certs``
   is patched to raise, so a resolver that ever reached for the host store would explode
   instead of passing;
3. the installer's next-steps text and the resolver's own docstring agree about what the
   CLI reads, which is the tree-provable half of the ticket.
"""

from __future__ import annotations

import inspect
import ssl
from pathlib import Path

import pytest
from venya_cli.api_client import APIClient, APIClientError

_CLI_PKG = Path(__file__).resolve().parents[1]
_REPO_ROOT = _CLI_PKG.parents[1]
_INSTALLER = _REPO_ROOT / "install-venya-core.sh"

#: Tokens that would mean the resolver reached for a host store. None of them may appear
#: in its body: a public-CA certificate for this hostname is not proof the dial reached
#: the operator's core, which is the whole reason 533/536 closed the way they did.
_HOST_STORE_TOKENS = (
    "load_default_certs",
    "create_default_context",
    "set_default_verify_paths",
    "/etc/ssl",
    "certifi",
)


def _no_host_store(monkeypatch: pytest.MonkeyPatch) -> None:
    """Arm the host store so that touching it is loud rather than silent."""

    def _boom(*args, **kwargs):
        raise AssertionError("the resolver consulted the host trust store (#533/#536)")

    monkeypatch.setattr(ssl.SSLContext, "load_default_certs", _boom)
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)


def _client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> APIClient:
    return APIClient(server_url="https://venya-core-1", config_file=tmp_path / "config.json")


class TestTheResolutionOrderIsExactlyTwoInputs:
    """AC3 — the order is SSL_CERT_FILE, then the setup-installed CA. Nothing else."""

    def test_the_resolver_reads_two_inputs_and_no_host_store_token(self):
        source = inspect.getsource(APIClient._resolve_tls_anchor)
        assert "SSL_CERT_FILE" in source, "the first input is the env anchor"
        assert "ca_path" in source, "the second input is the config-dir CA"
        for token in _HOST_STORE_TOKENS:
            assert token not in source, f"the resolver grew a host-store read: {token!r}"

    def test_a_store_shaped_ca_still_does_not_satisfy_it(self, tmp_path: Path, monkeypatch):
        """The paired negative: a host store holding the CA is NOT an anchor.

        The directory is shaped like a system store and holds a CA file. The resolver
        refuses it, names the config path it actually looked in, and the armed
        ``load_default_certs`` proves it never went looking at the store.
        """
        _no_host_store(monkeypatch)
        store = tmp_path / "etc-ssl-certs"
        store.mkdir()
        (store / "ca.crt").write_text("-----BEGIN CERTIFICATE-----\nnot-parsed-here\n")

        anchor, searched = _client(tmp_path, monkeypatch)._resolve_tls_anchor()

        assert anchor is None, "a host-store-shaped CA satisfied the resolver"
        assert "SSL_CERT_FILE" in searched and "ca.crt" in searched
        assert str(store) not in searched, "the resolver reported a store path it never reads"

    def test_the_same_ca_at_the_config_path_does_satisfy_it(self, tmp_path: Path, monkeypatch):
        """The positive half of the pair, so the negative above cannot pass on a stub."""
        _no_host_store(monkeypatch)
        # `ca_path` IS `config_file.parent / "ca.crt"` (api_client.py:815), so the CA the
        # setup path writes beside config.json is simply the file beside it — no stub.
        ca = tmp_path / "ca.crt"
        ca.write_text("-----BEGIN CERTIFICATE-----\nnot-parsed-here\n")

        anchor, searched = _client(tmp_path, monkeypatch)._resolve_tls_anchor()

        assert anchor == str(ca), "the CA beside config.json did not satisfy the resolver"
        # The searched string names the path it looked in; with no env anchor set it is the
        # config-dir line, and it carries the path that WAS found. Asserted on the path, not
        # on the phrase, because the phrase names SSL_CERT_FILE while reporting it unset.
        assert str(ca) in searched

    def test_the_env_anchor_wins_and_is_reported(self, tmp_path: Path, monkeypatch):
        _no_host_store(monkeypatch)
        monkeypatch.setenv("SSL_CERT_FILE", "/var/lib/venya/ca/ca.crt")
        anchor, searched = _client(tmp_path, monkeypatch)._resolve_tls_anchor()

        assert anchor == "/var/lib/venya/ca/ca.crt"
        assert "SSL_CERT_FILE" in searched

    def test_a_refusal_names_the_repair_that_works_from_a_fresh_install(self, tmp_path, monkeypatch):
        """AC1's CLI side already ships: the refusal names ``venya setup`` and the env anchor."""
        _no_host_store(monkeypatch)
        with pytest.raises(APIClientError) as excinfo:
            _ = _client(tmp_path, monkeypatch)._http
        text = str(excinfo.value)
        assert "venya setup" in text
        assert "SSL_CERT_FILE" in text


class TestTheInstallerSentenceAndTheResolverAgree:
    """AC2 — tree-provable: the next-steps text and the resolver's docstring say one thing."""

    def test_the_next_steps_point_at_the_repair_and_scope_the_trust_store(self):
        text = _INSTALLER.read_text(encoding="utf-8")
        block = text[text.index('echo "Next steps:"') :]
        assert "venya setup" in block, "the next steps must name the product's own answer"
        assert "SSL_CERT_FILE" in block, "and name the anchor the CLI actually reads"
        assert (
            "never reads a system trust store" in block
        ), "the sentence must stop implying the CLI can use the host store"

    def test_the_resolver_docstring_says_the_same_thing(self):
        doc = APIClient._resolve_tls_anchor.__doc__ or ""
        assert "SSL_CERT_FILE" in doc, "the docstring must name the first input"
        assert "host trust store" in doc, "and the face it must not be read as covering"
        # A denial, not an omission: the sentence carrying "host trust store" negates it.
        carrying = [s for s in doc.split(".") if "host trust store" in s]
        assert carrying, "no sentence in the docstring mentions the host trust store"
        assert any(
            word in sentence.lower() for sentence in carrying for word in ("never", "nothing", "not ", "no ")
        ), f"the docstring mentions the host store without denying it: {carrying}"
