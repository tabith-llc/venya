# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#922 finding 4: a challenge with no rpId refuses instead of defaulting one.

The normalizer preserves the ABSENCE of rpId on purpose
(``test_browser_shape_without_rp_id_stays_absent``), so a browser-shaped
challenge reaches the consumer with no relying party named. Answering that with
``"localhost"`` manufactured a binding that looks correct and binds to a name
nobody configured — the rpId/origin check is what stops an assertion minted for
one relying party being replayed at another. These cells pin the consumer
failing closed, each with its pair: the same challenge WITH an rpId still
proceeds through the identical path.

Every cell here is red-able against the pre-fix consumer: remove the refusal and
the NEGATIVE half answers with a default and the ceremony continues.
"""

from unittest.mock import MagicMock, patch

import pytest
from venya_cli.fido2_client import Fido2Auth, Fido2ClientError

CHALLENGE = "dGVzdC1jaGFsbGVuZ2U="  # base64url("test-challenge")
RP_ID = "venya-core-1"
SERVER = "https://venya-core-1"


def _auth() -> Fido2Auth:
    return Fido2Auth(server_url=SERVER)


def _assertion_options(auth: Fido2Auth, *, with_rp_id: bool):
    challenge = {"challenge": CHALLENGE, "timeout": 60000}
    if with_rp_id:
        challenge["rp_id"] = RP_ID
    return auth._build_request_options(challenge)


def _registration_options(auth: Fido2Auth, *, with_rp_id: bool):
    rp = {"name": "Venya"}
    if with_rp_id:
        rp = {"id": RP_ID, "name": "Venya"}
    return auth._build_registration_options(
        {
            "challenge": CHALLENGE,
            "rp": rp,
            "user": {"id": "dXNlcjEyMw==", "name": "jsmith", "displayName": "jsmith"},
            "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
            "timeout": 60000,
        }
    )


def _pin_only_ctap2() -> MagicMock:
    """A clientPin-only key whose protocol negotiation succeeds, so a cell that
    expects the rpId refusal is not answered by the earlier negotiation refusal."""
    ctap2 = MagicMock()
    ctap2.info.options = {"clientPin": True, "up": True, "rk": True}
    # PinProtocolV1's version, the value the house pin-only cells advertise — a
    # cell testing the rpId refusal must not be answered by the earlier
    # protocol-negotiation refusal instead.
    ctap2.info.pin_uv_protocols = [1]
    return ctap2


class TestAssertionRpIdRefusal:
    """The assertion consumer (``_get_assertion``) and its pin-only twin."""

    @patch("venya_cli.fido2_client.list_devices")
    @patch("venya_cli.fido2_client.DefaultClientDataCollector")
    def test_challenge_without_rp_id_refuses_before_any_device(self, mock_collector_cls, mock_list_devices):
        """NEGATIVE: no rpId → Fido2ClientError, and the refusal lands BEFORE
        device enumeration and before the client-data collector exists. A
        defaulting consumer would enumerate the key and carry on."""
        auth = _auth()
        options = _assertion_options(auth, with_rp_id=False)

        with pytest.raises(Fido2ClientError) as excinfo:
            auth._get_assertion(options, timeout=10.0)

        message = str(excinfo.value)
        assert "rpId" in message
        assert "localhost" not in message, "the refusal must not name an invented default"
        mock_list_devices.assert_not_called()
        mock_collector_cls.assert_not_called()

    @patch("venya_cli.fido2_client.httpx2")
    @patch("venya_cli.fido2_client.list_devices")
    @patch("venya_cli.fido2_client.Fido2Client")
    @patch("venya_cli.fido2_client.DefaultClientDataCollector")
    @patch("venya_cli.fido2_client.Ctap2")
    def test_challenge_with_rp_id_proceeds_and_verifies_the_dialled_core(
        self, mock_ctap2_cls, mock_collector_cls, mock_fido2_client_cls, mock_list_devices, mock_httpx2
    ):
        """POSITIVE pair: the same challenge WITH an rpId proceeds unchanged, and
        the origin the collector verifies against is the dialled core — the one
        shape the origin build now has (``__init__`` refuses any non-https URL,
        so the old ``startswith("http")`` branch could never be taken)."""
        mock_list_devices.return_value = ["fake_device"]
        mock_ctap2_cls.return_value.info.options = {"uv": True, "up": True, "rk": True}
        auth = _auth()
        options = _assertion_options(auth, with_rp_id=True)

        auth._get_assertion(options, timeout=10.0)

        assert mock_collector_cls.call_args[0][0] == auth.server_url == SERVER
        mock_fido2_client_cls.assert_called_once()

    def test_pin_only_assertion_without_rp_id_refuses_before_the_pin_prompt(self):
        """NEGATIVE at the pin-only consumer: the refusal precedes the PIN
        prompt, so a missing rpId never costs the operator a PIN retry."""
        auth = _auth()
        options = _assertion_options(auth, with_rp_id=False)
        interaction = MagicMock()

        with pytest.raises(Fido2ClientError) as excinfo:
            auth._get_assertion_pin_only(_pin_only_ctap2(), options.public_key, interaction)

        assert "rpId" in str(excinfo.value)
        interaction.request_pin.assert_not_called()

    @patch("venya_cli.fido2_client.ClientPin")
    def test_pin_only_assertion_with_rp_id_prompts_for_the_pin(self, mock_clientpin_cls):
        """POSITIVE pair for the cell above: with an rpId the same call reaches
        the PIN prompt with that rpId named."""
        mock_clientpin_cls.return_value.get_pin_token.return_value = b"\x00" * 32
        auth = _auth()
        options = _assertion_options(auth, with_rp_id=True)
        ctap2 = _pin_only_ctap2()
        ctap2.get_assertion.return_value = MagicMock()
        interaction = MagicMock()
        interaction.request_pin.return_value = "1234"

        class MockProtocol:
            VERSION = 1

            def authenticate(self, token, message):
                return b"\xaa" * 16

        mock_clientpin_cls.PROTOCOLS = [MockProtocol]
        client_data = MagicMock()
        client_data.hash = b"x" * 32
        collector = MagicMock()
        collector.collect_client_data.return_value = (client_data, RP_ID)

        with patch("venya_cli.fido2_client.DefaultClientDataCollector", return_value=collector):
            auth._get_assertion_pin_only(ctap2, options.public_key, interaction)

        interaction.request_pin.assert_called_once()
        assert interaction.request_pin.call_args[0][1] == RP_ID


class TestRegistrationRpIdRefusal:
    """The registration consumer (``_get_credential_pin_only``), whose rpId is
    read from the ``rp`` object rather than the scalar."""

    def test_registration_challenge_without_rp_id_refuses_before_the_pin_prompt(self):
        """NEGATIVE: an ``rp`` object with a name and no id refuses."""
        auth = _auth()
        options = _registration_options(auth, with_rp_id=False)
        interaction = MagicMock()

        with pytest.raises(Fido2ClientError) as excinfo:
            auth._get_credential_pin_only(_pin_only_ctap2(), options, interaction)

        message = str(excinfo.value)
        assert "rpId" in message
        assert "localhost" not in message
        interaction.request_pin.assert_not_called()

    def test_registration_challenge_with_rp_id_reaches_make_credential(self):
        """POSITIVE pair: the same challenge WITH ``rp.id`` registers, and the
        client-data origin is built from the rpId the challenge carried."""
        auth = _auth()
        options = _registration_options(auth, with_rp_id=True)
        ctap2 = _pin_only_ctap2()
        ctap2.make_credential.return_value = MagicMock()
        interaction = MagicMock()
        interaction.request_pin.return_value = "1234"

        class MockProtocol:
            VERSION = 1

            def authenticate(self, token, message):
                return b"\xaa" * 16

        client_data = MagicMock()
        client_data.hash = b"x" * 32
        collector = MagicMock()
        collector.collect_client_data.return_value = (client_data, RP_ID)

        with (
            patch("venya_cli.fido2_client.ClientPin") as mock_cp_cls,
            patch("venya_cli.fido2_client.DefaultClientDataCollector", return_value=collector) as mock_collector_cls,
            patch.object(Fido2Auth, "_wrap_attestation_response"),
        ):
            mock_cp_cls.PROTOCOLS = [MockProtocol]
            mock_cp_cls.return_value.get_pin_token.return_value = b"\x00" * 32
            auth._get_credential_pin_only(ctap2, options, interaction)

        ctap2.make_credential.assert_called_once()
        assert ctap2.make_credential.call_args[0][1]["id"] == RP_ID
        assert mock_collector_cls.call_args[0][0] == f"https://{RP_ID}"
