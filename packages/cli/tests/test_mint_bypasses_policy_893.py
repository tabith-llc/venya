# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""refs #893 — the nine literal mint bypasses route through the policy module.

Before this leg the product minted key material with LITERAL curve parameters at nine sites,
and they would have kept minting the old curve no matter what the policy named: five
workstation keygens in ``packages/cli/src/venya_cli/commands.py`` and four sites in
``install-venya-core.sh`` (the embedded-python CA key, and three ``openssl ecparam`` lines).

The routing, by face:

* the CLI package is standalone and may not import the policy home
  (``test_capability_isolation.py::test_no_core_imports_in_source`` keeps it so), so the five
  keygens ask ``_mint_curve()`` — a mirror of ``MINT_CURVE_NAME`` + a resolver, the same
  pattern ``ADMIN_CSR_CURVE_NAMES`` already uses — and the parity cell below holds the mirror
  to the authority. When the policy names another curve, the parity cell is RED and the
  mirror + resolver move in ONE place: the proven exit path a default flip needs.
* the installer's venv carries core (``venya-core-requirements.txt`` exports it), so the CA
  key's mint imports ``mint_curve()`` from the policy module directly, and the three
  ``ecparam`` lines read ``MINT_CURVE_NAME`` once and map it to the OpenSSL name
  (prime256v1 for secp256r1; the other two share their names). A policy name the installer
  has no OpenSSL name for is a refusal, never a guess.

What these cells hold:

* ZERO-LITERALS — the routed paths carry no literal mint parameter. Shown fail-able by the
  mutation cell: a literal planted into a COPY of each scanned path reddens the SAME
  predicate (the plant-and-restore proof, automated so it runs in CI instead of by hand).
* PARITY — the CLI mirror equals the authority's name and curve object.
* NEUTRALITY — a keypair through the routed resolver is the same shape class the literal
  produced before. The in-situ proof for one real routed site is
  ``test_cli_admin_cert_renew_rf8b.py::test_csr_curve_is_admin_accepted``, which drives the
  cert-renew keygen end to end and stays green unedited.
* INSTALLER READ — the exact python read the installer's derivation runs resolves to the
  policy's curve under this interpreter, and the case map carries an arm for it. The full
  installer is root-run and writes /etc, so its runtime behaviour is not unit-testable here;
  these cells pin the read and the mapping it feeds, and ``bash -n`` pins the syntax.
"""

from __future__ import annotations

import re
import subprocess  # nosec B404 — fixed argv, own interpreter, bounded by timeout
import sys
from pathlib import Path

from core.utils import algorithm_policy
from cryptography.hazmat.primitives.asymmetric import ec
from venya_cli.commands import _MINT_CURVE_NAME, _mint_curve

REPO = Path(__file__).resolve().parents[3]  # packages/cli/tests -> repo root
CLI_SRC = REPO / "packages" / "cli" / "src" / "venya_cli" / "commands.py"
INSTALLER = REPO / "install-venya-core.sh"

#: The literal mint shapes the routed paths must no longer carry — a curve constructor inside
#: a generate_private_key call, and an ecparam line naming a curve outright.
_LITERAL_KEYGEN = re.compile(r"generate_private_key\(\s*ec\.SECP\w+\(\)\s*\)")
_LITERAL_ECPARAM = re.compile(r"ecparam\s+-genkey\s+-name\s+[A-Za-z][A-Za-z0-9]*")

#: The routed shapes the cells pin are present (a zero-count on the literals alone would also
#: pass on a file that simply stopped minting).
_ROUTED_KEYGEN_CALL = "generate_private_key(_mint_curve())"
_POLICY_IMPORTS = (
    "from core.utils.algorithm_policy import mint_curve",
    "from core.utils.algorithm_policy import MINT_CURVE_NAME",
)


def _cli_text() -> str:
    return CLI_SRC.read_text(encoding="utf-8")


def _installer_text() -> str:
    return INSTALLER.read_text(encoding="utf-8")


class TestTheRoutedPathsCarryNoLiteralMint:
    def test_cli_keygens_name_no_curve_outright(self):
        text = _cli_text()
        hits = _LITERAL_KEYGEN.findall(text)
        assert not hits, f"literal mint constructor back in the CLI: {hits}"
        # 5→6 at #743: the agent mint ceremony generated the host keypair at redemption (d1),
        # routed through _mint_curve() like every other keygen — the census moved with the
        # product, and the no-literal assert above is the check that still binds.
        assert text.count(_ROUTED_KEYGEN_CALL) == 6, (
            "the six keygens must all ask _mint_curve(); " f"found {text.count(_ROUTED_KEYGEN_CALL)} routed calls"
        )

    def test_installer_mint_lines_name_no_curve_outright(self):
        text = _installer_text()
        keygen_hits = _LITERAL_KEYGEN.findall(text)
        ecparam_hits = _LITERAL_ECPARAM.findall(text)
        assert not keygen_hits, f"literal mint constructor back in the installer: {keygen_hits}"
        assert not ecparam_hits, f"literal ecparam curve back in the installer: {ecparam_hits}"
        for imp in _POLICY_IMPORTS:
            assert imp in text, f"the installer's policy read is gone: {imp!r}"
        assert (
            text.count('-name "$MINT_CURVE_OSSL"') == 3
        ), "all three ecparam lines must ride the policy-derived variable"

    def test_a_planted_literal_reddens_the_same_predicates(self):
        """The mutation half of the pair, automated: plant one literal back into a COPY of
        each routed path and show the SAME predicate fires. A zero-count guard that cannot
        fail is decoration."""
        cli_copy = _cli_text().replace(_ROUTED_KEYGEN_CALL, "generate_private_key(ec.SECP256R1())", 1)
        assert _LITERAL_KEYGEN.findall(cli_copy), "the planted CLI literal did NOT fire the predicate"
        assert not _LITERAL_KEYGEN.findall(_cli_text()), "the plant leaked into the real file"

        installer_copy = _installer_text().replace('-name "$MINT_CURVE_OSSL"', "-name prime256v1", 1)
        assert _LITERAL_ECPARAM.findall(installer_copy), "the planted installer literal did NOT fire the predicate"
        assert not _LITERAL_ECPARAM.findall(_installer_text()), "the plant leaked into the real file"


class TestTheMirrorMatchesTheAuthority:
    def test_mirror_name_equals_the_policy_name(self):
        assert _MINT_CURVE_NAME == algorithm_policy.MINT_CURVE_NAME, (
            "the CLI mirror and the policy authority disagree — the parity this mirror exists "
            "for is broken; move the mirror in ONE place, here and the resolver"
        )

    def test_resolver_yields_the_same_curve_the_authority_yields(self):
        assert type(_mint_curve()) is type(algorithm_policy.mint_curve())
        assert _mint_curve().name == algorithm_policy.mint_curve().name

    def test_routed_keygen_shape_is_unchanged(self):
        """The neutrality proof: the routed keygen produces the shape the POLICY names — the
        literal it replaced is gone, and #891's flip moved the default with the constant."""
        key = ec.generate_private_key(_mint_curve())
        assert isinstance(key.curve, type(algorithm_policy.mint_curve()))
        assert key.curve.name == algorithm_policy.MINT_CURVE_NAME
        assert isinstance(key.public_key(), ec.EllipticCurvePublicKey)


class TestTheInstallerReadResolves:
    def test_the_policy_read_the_installer_runs_resolves_here(self):
        """The exact one-liner the installer's derivation runs, under this interpreter."""
        proc = subprocess.run(  # nosec B603 B607 — fixed argv, bounded
            [sys.executable, "-c", "from core.utils.algorithm_policy import MINT_CURVE_NAME; print(MINT_CURVE_NAME)"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        assert proc.stdout.strip() == algorithm_policy.MINT_CURVE_NAME

    def test_the_case_map_carries_an_arm_for_the_policy_curve(self):
        """The mapping the derivation feeds: whatever curve the policy names today must have
        an OpenSSL name the installer can pass to ecparam."""
        text = _installer_text()
        case = re.search(r'case "\$MINT_CURVE_NAME" in(.*?)esac', text, re.DOTALL)
        assert case, "the installer's curve-name mapping is gone"
        arms = case.group(1)
        policy_name = algorithm_policy.MINT_CURVE_NAME
        # An arm carries the policy name at its head (``secp384r1)``) or inside an alternation
        # (``secp384r1|secp521r1)``) — both spellings put the name on an OpenSSL arm.
        assert re.search(
            rf"(^|\||\s){re.escape(policy_name)}([|)])", arms
        ), f"the policy names {policy_name!r} and the installer's case map has no arm for it"
