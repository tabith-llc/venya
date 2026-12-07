# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Leg 1700 — the SIEM webhook arm: one sender, two transports, state per destination (`R-3040`).

Seven groups, each naming the failure it exists to make impossible:

1. **settings are read live** (`R-3040` cl.4 — the pass condition). The bound and the timings are varied
   on a forwarder that is ALREADY RUNNING and the behaviour moves. The paired negative varies a key the
   parser does NOT read and the behaviour does NOT move, which is how the first cell is known to have
   measured the knob rather than the fixture. ``max_retries`` went inert exactly because nothing read
   it twice, so a green suite that never varies a value proves nothing about a knob.
2. **state is per destination** (cl.7). A collector that is down and a webhook that is broken are two
   destination states on one sender; a forwarder-wide flag would let one sink's failure silence the
   other's, and a cell asserts the two states are NOT equal and that the live arm kept working.
3. **one cleared decision per row** (Q1=A): a row leaves the buffer only when every armed arm confirmed
   it. The duplicate this buys is asserted, not hidden, because at-least-once is the claim.
4. **one serializer, two framings** (Q4=A) and **one redaction policy at the emitter** (Q5=A): the object
   a syslog receiver parses and the object a webhook endpoint is posted are byte-identical, and a class
   the operator did not select reaches NEITHER arm.
5. **the transport faces, physically**: one real HTTPS listener on an ephemeral port, real throwaway
   certificates, verification ON at both ends — a batch accepted, a client certificate the peer refuses,
   an endpoint that is not there, and a peer that answers 503. Root §2: unit-green is necessary and
   insufficient for a transport.
6. **the refusals**: an unencrypted webhook URL, a second anchor that is not on disk, a key nobody reads
   (refused, not swallowed), a malformed setting, a drain with nowhere to send.
7. **the announcement shapes**: the four fields the ruling names, the R-3027 boundary that keeps an
   address off this surface, and the class assignment that makes the statements ship by default.

Claim vocabulary is fixed by `R-2942` cl.5 / `R-2674` cl.5: at-least-once, id-keyed, duplicates
documented, gaps named. No end-to-end exactly-once wording appears here or in the module.
"""

from __future__ import annotations

import ast
import inspect
import ipaddress
import json
import pathlib
import socket
import ssl
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from core.siem_stream import (
    CONNECTION_FAILURE_EVENT_TYPE,
    DEFAULT_SELECTED_CLASSES,
    DELIVERY_GAVE_UP_EVENT_TYPE,
    ERROR_CLASS_CONNECTION,
    ERROR_CLASS_HANDSHAKE,
    ERROR_CLASS_REFUSAL,
    HANDSHAKE_FAILURE_EVENT_TYPE,
    SIEM_ENV_KEYS,
    SIEM_ENV_PREFIX,
    SiemConnectionFailure,
    SiemDeliveryRefused,
    SiemDeliverySettings,
    SiemDrain,
    SiemEmitter,
    SiemHandshakeFailure,
    SiemSender,
    SiemSenderIdentity,
    SiemStreamConfig,
    SiemSyslogTransport,
    SiemWebhookTransport,
    build_delivery_failure_fields,
    build_delivery_state_fields,
    classify_delivery_error,
    classify_event_type,
    frame_webhook_batch,
    serialize_event,
)
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from pydantic import ValidationError

REPO = Path(__file__).resolve().parents[3]
EXECUTOR_CONFIG = REPO / "packages" / "executor" / "src" / "executor" / "config.py"
EXECUTOR_AUDIT = REPO / "packages" / "executor" / "src" / "executor" / "audit.py"
SCHEMA_DOC = REPO / "docs" / "siem-audit-stream-schema.md"

TS = datetime(2026, 11, 19, 12, 0, 0, tzinfo=UTC)


def row(event_id: int, event_type: str = "credential_revoked", fields: dict | None = None) -> dict:
    return {
        "id": event_id,
        "event_type": event_type,
        "user_id": "u-7f3a",
        "fields": fields if fields is not None else {"credential_id": "c-9f2a", "executor": "<executor-host>"},
        "timestamp": TS,
    }


class _Collector(SiemEmitter):
    """The shipped emitter, with a convenience the cells use to add rows mid-run."""

    def add(self, r: dict) -> None:
        self.offer(r)


def new_emitter(rows: list[dict], *, selected_classes: tuple[str, ...] = DEFAULT_SELECTED_CLASSES) -> _Collector:
    e = _Collector(selected_classes=selected_classes, max_buffer_size=100, source_host="core.test")
    for r in rows:
        e.offer(r)
    return e


class _ScriptedTransport:
    """A destination whose per-cycle outcome is scripted.

    The PEER is scripted; the code under test is not. `SiemDrain`'s attempt counts, lapse transitions,
    announcements and clearing are the real ones — the same division leg 1381 draws with its fault
    peers, where a real listener replaces the network and nothing replaces the logic.
    """

    def __init__(self, script: list, *, name: str = "dest"):
        self._script = list(script)
        self.name = name
        self.batches: list[list[str]] = []
        self.timeouts: list[float] = []

    def send_rows(self, rows, *, timeout_seconds: float) -> int:
        self.batches.append([r.event_object for r in rows])
        self.timeouts.append(timeout_seconds)
        outcome = self._script.pop(0) if self._script else 0
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


def _conn_fail() -> SiemConnectionFailure:
    return SiemConnectionFailure("endpoint unreachable")


def _handshake_fail() -> SiemHandshakeFailure:
    return SiemHandshakeFailure("client certificate rejected")


def _refusal() -> SiemDeliveryRefused:
    return SiemDeliveryRefused("webhook refused the batch with HTTP 503")


def new_drain(emitter: SiemEmitter, transports: dict, env: dict | None = None) -> SiemDrain:
    source = env if env is not None else {}
    return SiemDrain(
        emitter=emitter, transports=transports, settings_provider=lambda: SiemDeliverySettings.from_env(source)
    )


def outcomes_of(result) -> dict:
    return {o.destination: o for o in result.outcomes}


def announcements_of(result, event_type: str) -> list[dict]:
    return [a for a in result.announcements if a["event_type"] == event_type]


class TestSettingsAreReadLive:
    """`R-3040` cl.4 — the acceptance test the ruling names as the pass condition."""

    def test_SIEM_ARM_changing_the_bound_on_a_running_drain_changes_when_it_gives_up(self):
        """Set A, drive the forwarder, change to B at runtime, show the behaviour move.

        One `SiemDrain`, one settings source, nothing rebuilt between the two lapses. Bound 2 gives up
        on attempt 2; the bound raised to 4 while it runs gives up on attempt 4. A bound captured at
        import or in `__init__` stops at 2 both times, which is the exact shape `max_retries` shipped
        in — read once, in the wrong place, forever.
        """
        env = {SIEM_ENV_KEYS["delivery_attempt_bound"]: "2"}
        webhook = _ScriptedTransport(
            [
                _conn_fail(),  # attempt 1
                _conn_fail(),  # attempt 2 -> lapsed at the bound of 2
                1,  # the endpoint is back; the lapsed arm was still tried, so this closes the hole
                _conn_fail(),  # 1 of 4
                _conn_fail(),  # 2 of 4
                _conn_fail(),  # 3 of 4
                _conn_fail(),  # 4 of 4 -> lapsed at the NEW bound
            ]
        )
        e = new_emitter([row(1)])
        drain = new_drain(e, {"webhook": webhook}, env)

        assert not drain.cycle().outcomes[0].lapsed, "attempt 1 of a bound of 2 already gave up"
        lapse_one = drain.cycle()
        assert lapse_one.outcomes[0].lapsed, "the bound of 2 did not lapse the destination"
        gave_up = announcements_of(lapse_one, DELIVERY_GAVE_UP_EVENT_TYPE)
        assert [g["fields"]["attempt_count"] for g in gave_up] == [2], gave_up
        assert gave_up[0]["fields"]["destination_state"] == "lapsed"

        # The operator raises the bound on the live process. No object is rebuilt.
        env[SIEM_ENV_KEYS["delivery_attempt_bound"]] = "4"
        e.add(row(2))
        resumed = drain.cycle()
        assert not resumed.outcomes[0].lapsed, "the arm did not come back"
        closure = announcements_of(resumed, DELIVERY_GAVE_UP_EVENT_TYPE)
        assert [c["fields"]["destination_state"] for c in closure] == ["resumed"], closure

        e.add(row(3))
        lapsed_on = None
        for i in range(1, 6):
            out = drain.cycle()
            if out.outcomes[0].lapsed:
                lapsed_on = i
                break
        assert lapsed_on == 4, f"the running drain gave up at {lapsed_on} attempt(s) after bound 4 was set"
        assert [g["fields"]["attempt_count"] for g in announcements_of(out, DELIVERY_GAVE_UP_EVENT_TYPE)] == [
            4
        ], "the give-up did not report the raised bound"

    def test_SIEM_ARM_the_dead_max_retries_key_changes_no_behaviour(self):
        env = {SIEM_ENV_KEYS["delivery_attempt_bound"]: "3", "VENYA_SIEM_MAX_RETRIES": "1"}
        settings = SiemDeliverySettings.from_env(env)
        assert settings.delivery_attempt_bound == 3, "the dead key moved the live bound"
        assert "max_retries" not in settings.__dataclass_fields__, "max_retries came back as a field"

        webhook = _ScriptedTransport([_conn_fail(), _conn_fail(), _conn_fail()])
        drain = new_drain(new_emitter([row(1)]), {"webhook": webhook}, env)
        assert not drain.cycle().outcomes[0].lapsed
        assert not drain.cycle().outcomes[0].lapsed
        assert drain.cycle().outcomes[0].lapsed, "the planted dead key changed when the drain gives up"

    def test_SIEM_ARM_changing_the_backoff_settings_moves_the_wait(self):
        """Base and cap are settings with an observable consequence, not prose (`R-3040` cl.3)."""
        env: dict[str, str] = {}
        webhook = _ScriptedTransport([_conn_fail(), _conn_fail()])
        drain = new_drain(new_emitter([row(1)]), {"webhook": webhook}, env)
        drain.cycle()
        assert drain.next_wait_seconds("webhook") == 2.0, "base 2 s is the inherited shipped value"
        drain.cycle()
        assert drain.next_wait_seconds("webhook") == 4.0, "the doubling the shipped loop does is absent"

        env[SIEM_ENV_KEYS["backoff_base_seconds"]] = "9"
        assert drain.next_wait_seconds("webhook") == 18.0, "the base was captured at construction, not read"

        env[SIEM_ENV_KEYS["backoff_cap_seconds"]] = "12"
        assert drain.next_wait_seconds("webhook") == 12.0, "the cap is not the ceiling it claims to be"

    def test_SIEM_ARM_the_cycle_hands_out_the_wait_it_just_read(self):
        """F-1719-b under ruling (i): base and cap are read AT the drain's loop and handed out.

        `cycle()` performs no sleeping — the number it puts on the outcome is the whole of its side of
        the cadence, and sleeping it is the caller's act — so what makes the schema row true is that the
        handed-out value moves with the block on a drain nobody rebuilds. The page is read in the same
        cell: a refactor that drops the read reddens the value assertions, and a page that goes back to
        crediting some other loop with the read reddens these.
        """
        env: dict[str, str] = {}
        drain = new_drain(
            new_emitter([row(51), row(52), row(53), row(54)]),
            {"webhook": _ScriptedTransport([_conn_fail(), _conn_fail(), _conn_fail(), _conn_fail()])},
            env,
        )

        # the default path an existing install sees, unchanged: the inherited base, then the doubling
        assert drain.cycle().outcomes[0].next_wait_seconds == 2.0, "the cycle did not hand out the base"
        assert drain.cycle().outcomes[0].next_wait_seconds == 4.0, "the doubling the method claims is absent"
        env[SIEM_ENV_KEYS["backoff_base_seconds"]] = "9"
        assert drain.cycle().outcomes[0].next_wait_seconds == 36.0, "the base was read at construction, not here"

        page = SCHEMA_DOC.read_text()
        assert "read at the loop" not in page, "the page credits a loop that performs no wait"
        assert "SiemDeliveryOutcome.next_wait_seconds" in page, "the row no longer names the field it means"

    def test_SIEM_ARM_a_lapsed_destination_is_handed_the_cap_and_the_clamp_holds(self):
        """The lapse wait and the ceiling, because both are settings with an observable consequence.

        A lapsed destination is handed the cap, not a doubling of a base — that is what makes the lapse
        quiet instead of busy — and the cap must still be the ceiling when a configured base runs past
        it. Neither number is captured at construction: the second drain re-reads the block live.
        """
        env = {SIEM_ENV_KEYS["delivery_attempt_bound"]: "2"}
        drain = new_drain(
            new_emitter([row(61), row(62), row(63)]),
            {"webhook": _ScriptedTransport([_conn_fail(), _conn_fail(), _conn_fail()])},
            env,
        )
        drain.cycle()
        lapsed = drain.cycle()
        assert lapsed.outcomes[0].lapsed, "the bound of 2 did not lapse the destination"
        assert lapsed.outcomes[0].next_wait_seconds == 300.0, "a lapsed arm was not handed the cap"

        env[SIEM_ENV_KEYS["backoff_cap_seconds"]] = "45"
        assert drain.cycle().outcomes[0].next_wait_seconds == 45.0, "the cap was read once and kept"

        tight = {SIEM_ENV_KEYS["backoff_base_seconds"]: "5", SIEM_ENV_KEYS["backoff_cap_seconds"]: "7"}
        clamp = new_drain(
            new_emitter([row(71), row(72), row(73)]),
            {"webhook": _ScriptedTransport([_conn_fail(), _conn_fail(), _conn_fail()])},
            tight,
        )
        waits = [clamp.cycle().outcomes[0].next_wait_seconds for _ in range(3)]
        assert waits == [5.0, 7.0, 7.0], f"the configured cap did not clamp the doubling: {waits}"

    def test_SIEM_ARM_the_request_timeout_reaches_the_transport_every_cycle(self):
        """The timeout is handed to the dial at the call, so the next dial uses the new value."""
        env = {SIEM_ENV_KEYS["request_timeout_seconds"]: "3"}
        webhook = _ScriptedTransport([_conn_fail(), _conn_fail()])
        e = new_emitter([row(1)])
        drain = new_drain(e, {"webhook": webhook}, env)
        drain.cycle()
        assert webhook.timeouts == [3.0]
        env[SIEM_ENV_KEYS["request_timeout_seconds"]] = "7"
        e.add(row(2))
        drain.cycle()
        assert webhook.timeouts == [3.0, 7.0], "the timeout was frozen at construction"

    def test_SIEM_ARM_the_inherited_values_are_the_ones_the_shipped_loop_reads(self):
        """Q3(a): the three inherited numbers are read out of the loop's own source, not this sheet."""
        defaults = _forwarder_defaults()
        for key in ("retry_base_delay", "retry_max_delay", "request_timeout_seconds"):
            assert key in defaults, f"the shipped forwarder no longer carries {key} — re-derive this cell"

        s = SiemDeliverySettings()
        assert s.backoff_base_seconds == defaults["retry_base_delay"], "backoff base drifted from the loop"
        assert s.backoff_cap_seconds == defaults["retry_max_delay"], "backoff cap drifted from the loop"
        assert s.request_timeout_seconds == defaults["request_timeout_seconds"], "timeout drifted from the loop"

    def test_SIEM_ARM_the_dead_max_retries_is_still_dead_and_still_named(self):
        """Q3(b): this leg REPLACES the dead knob — it neither revives it nor retires the name."""
        src = EXECUTOR_AUDIT.read_text()
        assert (
            "min(self._config.max_retries, 3)" in src
        ), "the shutdown clamp moved; retiring a shipped name is its own decision, not this leg's"
        loop = src[src.index("    def _forward_loop") : src.index("    def _build_forward_ssl_context")]
        assert "max_retries" not in loop, "the running loop now reads max_retries; it was to stay unread"

    def test_SIEM_ARM_a_malformed_setting_refuses_instead_of_silently_defaulting(self):
        """A value that fails to parse and quietly falls back is an inert knob with a config file."""
        with pytest.raises(ValueError, match="BACKOFF_BASE_SECONDS"):
            SiemDeliverySettings.from_env({SIEM_ENV_KEYS["backoff_base_seconds"]: "soon"})
        with pytest.raises(ValueError, match="DELIVERY_ATTEMPT_BOUND"):
            SiemDeliverySettings.from_env({SIEM_ENV_KEYS["delivery_attempt_bound"]: "0"})
        with pytest.raises(ValueError, match="BACKOFF_CAP_SECONDS"):
            SiemDeliverySettings.from_env(
                {SIEM_ENV_KEYS["backoff_base_seconds"]: "300", SIEM_ENV_KEYS["backoff_cap_seconds"]: "2"}
            )
        with pytest.raises(ValueError, match="REQUEST_TIMEOUT_SECONDS"):
            SiemDeliverySettings.from_env({SIEM_ENV_KEYS["request_timeout_seconds"]: "0"})
        assert SiemDeliverySettings.from_env({}).delivery_attempt_bound == 5, "an absent key must leave the default"

    def test_SIEM_ARM_the_settings_are_settings_not_module_constants(self):
        """cl.3's rider checked structurally: no bound or timing was promoted into a module constant."""
        import core.siem_stream as m

        numeric = [
            n for n, v in vars(m).items() if n.isupper() and isinstance(v, (int, float)) and not isinstance(v, bool)
        ]
        drifted = [n for n in numeric if any(k in n for k in ("BACKOFF", "ATTEMPT", "REQUEST_TIMEOUT"))]
        assert drifted == [], f"a ruled setting became a constant: {drifted}"
        # the two shipped constants this leg must NOT widen into a knob are still there and still alone
        assert {"SIEM_TLS_PORT", "SIEM_CONFIRM_TIMEOUT_SECONDS"} <= set(numeric)

    def test_SIEM_ARM_the_setting_names_stay_out_of_the_config_section_namespace(self):
        """A key in the section namespace would refuse the config load it means to tune.

        `env_nested_delimiter="__"` sends `VENYA_SIEM__<NAME>` into `SiemStreamConfig`, and that model
        carries `extra="forbid"`, so an arm key written there is a startup refusal once the section is
        mounted (`packages/server/src/server/config.py`, the `siem` field). The arm's keys are read
        straight from the environment, so they keep the rider's one-underscore spelling and the section
        keeps its own. Negative control: a name carrying the nested delimiter is refused by the model
        that owns that namespace, so this guard is measuring the boundary and not an empty set.
        """
        for field_name, key in SIEM_ENV_KEYS.items():
            assert key.startswith(SIEM_ENV_PREFIX), (field_name, key)
            assert "__" not in key, f"{key} sits in the config section namespace and would refuse the load"
        assert SIEM_ENV_PREFIX == "VENYA_SIEM_", SIEM_ENV_PREFIX

        live_name = SIEM_ENV_KEYS["backoff_base_seconds"].removeprefix(SIEM_ENV_PREFIX)
        with pytest.raises(ValidationError, match=live_name):
            SiemStreamConfig(
                collector_host="collector.example.test",
                ca_cert_path="/etc/ssl/certs/ca-certificates.crt",
                **{live_name: "3"},
            )


class TestPerDestinationState:
    """`R-3040` cl.7: per destination inside the one drain, never a forwarder-wide flag."""

    def test_SIEM_ARM_a_down_collector_and_a_broken_webhook_are_two_states(self):
        """Both arms fail in one cycle and BOTH announce, each naming itself and its own class."""
        env = {SIEM_ENV_KEYS["delivery_attempt_bound"]: "1"}
        drain = new_drain(
            new_emitter([row(11), row(12)]),
            {"syslog": _ScriptedTransport([_conn_fail()]), "webhook": _ScriptedTransport([_handshake_fail()])},
            env,
        )
        out = drain.cycle()
        assert all(o.lapsed for o in out.outcomes), out.outcomes
        gave_up = announcements_of(out, DELIVERY_GAVE_UP_EVENT_TYPE)
        assert sorted(g["fields"]["destination"] for g in gave_up) == ["syslog", "webhook"]
        by_dest = {g["fields"]["destination"]: g["fields"]["last_error_class"] for g in gave_up}
        assert by_dest == {"syslog": ERROR_CLASS_CONNECTION, "webhook": ERROR_CLASS_HANDSHAKE}, by_dest
        kinds = sorted(a["event_type"] for a in out.announcements if a["event_type"] != DELIVERY_GAVE_UP_EVENT_TYPE)
        assert kinds == sorted([CONNECTION_FAILURE_EVENT_TYPE, HANDSHAKE_FAILURE_EVENT_TYPE]), kinds

    def test_SIEM_ARM_paired_negative_one_sink_s_failure_does_not_silence_the_other(self):
        """The shared-flag defect, stated as an instrument that can fail.

        If the lapse were one forwarder-wide flag, the syslog arm would read lapsed too, or would stop
        being tried, or would inherit the other one's attempt count — and each of those is asserted
        against here rather than assumed.
        """
        env = {SIEM_ENV_KEYS["delivery_attempt_bound"]: "1"}
        webhook = _ScriptedTransport([_conn_fail(), _conn_fail()])
        syslog = _ScriptedTransport([2, 1])
        e = new_emitter([row(21), row(22)])
        drain = new_drain(e, {"syslog": syslog, "webhook": webhook}, env)

        out = drain.cycle()
        states = outcomes_of(out)
        assert states["webhook"].lapsed is True
        assert states["syslog"].lapsed is False, "one arm's lapse reached the other — a forwarder-wide flag"
        assert states["syslog"].delivered == 2
        assert len(syslog.batches) == 1, "the live arm was skipped because another one failed"
        assert drain.state("syslog").attempts == 0, "the healthy arm inherited the failed arm's count"
        assert out.cleared_rows == 2, "a lapsed arm kept the live arm's rows buffered"

        e.add(row(23))
        out2 = drain.cycle()
        assert outcomes_of(out2)["syslog"].delivered == 1, "the live arm went quiet after the other one lapsed"
        assert out2.cleared_rows == 1
        assert len(webhook.batches) == 2, "a lapsed arm stopped being tried, so it could never resume"

    def test_SIEM_ARM_a_lapsed_destination_is_still_dialed_and_the_source_says_so(self):
        """F-1719-a: the claim and the cycle are one contract, so this cell guards both halves.

        The dial during a lapse is not wasted work — it is the only thing that notices the endpoint came
        back. A build that skipped lapsed destinations would never announce a resume, and a docstring
        that says such a build is what ships is a false statement in shipped source. The cycle count and
        the sentence that describes it are therefore asserted together: change one without the other and
        this reddens.
        """
        env = {SIEM_ENV_KEYS["delivery_attempt_bound"]: "2"}
        webhook = _ScriptedTransport([_conn_fail(), _conn_fail(), 1])
        e = new_emitter([row(31)])
        drain = new_drain(e, {"webhook": webhook}, env)

        drain.cycle()
        assert drain.cycle().outcomes[0].lapsed, "the bound of 2 did not lapse the destination"

        # the batch is still buffered — a lapsed arm never confirmed it, so this dial has work to do
        out = drain.cycle()
        assert len(webhook.batches) == 3, "the lapsed arm was skipped, so its recovery could not be seen"
        assert not out.outcomes[0].lapsed, "the dial made during the lapse did not close the span"
        closure = announcements_of(out, DELIVERY_GAVE_UP_EVENT_TYPE)
        assert [c["fields"]["destination_state"] for c in closure] == ["resumed"], closure

        doc = SiemDrain.__doc__ or ""
        assert "is not sent to" not in doc, "the class still claims a lapsed arm is not dialed"
        assert "still dialed on every cycle" in doc, "the shipped words no longer describe this cycle"

    def test_SIEM_ARM_a_lapsed_arm_that_works_again_names_the_span_it_missed(self):
        """lapsed-and-resume is destination STATE, and the resume closes a hole by id span."""
        env = {SIEM_ENV_KEYS["delivery_attempt_bound"]: "1"}
        webhook = _ScriptedTransport([_conn_fail(), 1])
        syslog = _ScriptedTransport([1, 1])
        e = new_emitter([row(31)])
        drain = new_drain(e, {"syslog": syslog, "webhook": webhook}, env)
        first = drain.cycle()
        assert first.cleared_rows == 1, "the row should have cleared on the live arm alone"
        assert drain.state("webhook").span_first_id == 31, "the lapse did not record the span it skipped"

        e.add(row(32))
        resumed = drain.cycle()
        events = announcements_of(resumed, DELIVERY_GAVE_UP_EVENT_TYPE)
        assert events, "the arm came back and nothing was announced"
        f = events[0]["fields"]
        assert f["destination"] == "webhook" and f["destination_state"] == "resumed", f
        assert (f["span_first_id"], f["span_last_id"]) == (31, 31), f
        assert drain.state("webhook").lapsed is False
        assert drain.state("webhook").span_first_id is None, "the closed hole was not forgotten"

    def test_SIEM_ARM_the_healthy_arm_is_told_about_the_sick_one(self):
        """The announcements are ledger-shaped rows, so the OTHER arm carries them (`R-2942`, `R-2972`)."""
        env = {SIEM_ENV_KEYS["delivery_attempt_bound"]: "1"}
        webhook = _ScriptedTransport([_handshake_fail()])
        syslog = _ScriptedTransport([1])
        e = new_emitter([row(401)])
        drain = new_drain(e, {"syslog": syslog, "webhook": webhook}, env)
        out = drain.cycle()
        rows_to_write = list(out.announcements)
        assert rows_to_write, "a lapse produced nothing for the ledger"
        for i, r in enumerate(rows_to_write, start=900):
            assert "id" not in r, "this module mints ids — it must not (`R-2942`)"
            assert e.offer({**r, "id": i}) is not None, f"{r['event_type']} is not in a shipped-on class"
        shipped = e.pending_lines()
        assert len(shipped) == len(rows_to_write), shipped
        assert all("audit_delivery" in line for line in shipped), shipped

    def test_SIEM_ARM_the_two_states_are_held_in_a_mapping_keyed_by_destination(self):
        """The instrument that could have failed: a shared boolean would pass the prose but not this."""
        webhook = _ScriptedTransport([_conn_fail()])
        syslog = _ScriptedTransport([1])
        drain = new_drain(new_emitter([row(1)]), {"syslog": syslog, "webhook": webhook})
        drain.cycle()
        assert drain.state("syslog") is not drain.state("webhook")
        assert drain.destinations == ("syslog", "webhook")
        assert drain.state("webhook").attempts == 1
        assert drain.state("syslog").attempts == 0


class TestOneClearedDecision:
    """Q1=A: one take, one confirm, one clear. A row is never cleared by one arm and pending for the other."""

    def test_SIEM_ARM_a_row_is_not_cleared_while_an_armed_arm_is_failing(self):
        e = new_emitter([row(41), row(42)])
        drain = new_drain(e, {"syslog": _ScriptedTransport([2]), "webhook": _ScriptedTransport([_conn_fail()])})
        out = drain.cycle()
        assert out.cleared_rows == 0, "the confirming arm cleared rows the other never received"
        assert len(e.pending_lines()) == 2

    def test_SIEM_ARM_the_lapsing_arm_stops_holding_the_shared_buffer(self):
        """What the give-up buys: a dead sink stops stalling a live one, and the bound ends the stall."""
        env = {SIEM_ENV_KEYS["delivery_attempt_bound"]: "2"}
        e = new_emitter([row(51)])
        drain = new_drain(
            e,
            {"syslog": _ScriptedTransport([1, 1, 1]), "webhook": _ScriptedTransport([_conn_fail(), _conn_fail(), 1])},
            env,
        )
        assert drain.cycle().cleared_rows == 0, "the first failure should not have cleared"
        second = drain.cycle()
        assert outcomes_of(second)["webhook"].lapsed is True
        assert second.cleared_rows == 1, "the lapse did not release the buffer"
        assert e.pending_lines() == []

    def test_SIEM_ARM_at_least_once_the_live_arm_sees_a_retried_batch_again(self):
        """The cost Q1=A takes is stated, not hidden: a retry re-delivers, and duplicates are documented."""
        env = {SIEM_ENV_KEYS["delivery_attempt_bound"]: "3"}
        syslog = _ScriptedTransport([1, 1, 1])
        webhook = _ScriptedTransport([_conn_fail(), _conn_fail(), 1])
        drain = new_drain(new_emitter([row(61)]), {"syslog": syslog, "webhook": webhook}, env)
        drain.cycle()
        drain.cycle()
        assert len(syslog.batches) == 2, "the healthy arm was not re-offered the batch"
        assert syslog.batches[0] == syslog.batches[1], "the retry sent different bytes"

    def test_SIEM_ARM_nothing_clears_when_every_arm_is_lapsed(self):
        """All arms down: no destination confirmed, so no row may leave the buffer."""
        env = {SIEM_ENV_KEYS["delivery_attempt_bound"]: "1"}
        e = new_emitter([row(71)])
        drain = new_drain(
            e,
            {"syslog": _ScriptedTransport([_conn_fail()] * 3), "webhook": _ScriptedTransport([_conn_fail()] * 3)},
            env,
        )
        drain.cycle()
        out = drain.cycle()
        assert out.cleared_rows == 0, "rows left the buffer while every destination was down"
        assert len(e.pending_lines()) == 1

    def test_SIEM_ARM_the_buffer_bound_still_bounds_when_both_arms_are_down(self):
        """The overflow path is the shipped one and is unchanged by two transports: drop-oldest, counted."""
        env = {SIEM_ENV_KEYS["delivery_attempt_bound"]: "1"}
        e = _Collector(selected_classes=DEFAULT_SELECTED_CLASSES, max_buffer_size=2, source_host="core.test")
        for i in (1, 2):
            e.offer(row(i))
        drain = new_drain(
            e,
            {"syslog": _ScriptedTransport([_conn_fail()] * 3), "webhook": _ScriptedTransport([_conn_fail()] * 3)},
            env,
        )
        drain.cycle()
        drain.cycle()
        e.offer(row(3))
        assert e.dropped_total == 1, "the buffer bound moved or the drop stopped being counted"
        assert e.gap_event_row(4) is not None


class TestOneSerializerTwoFramings:
    """Q4=A and Q5=A."""

    def test_SIEM_ARM_the_webhook_object_is_the_syslog_msg_byte_for_byte(self):
        """The equality a receiver can rely on, and the fork this cell makes impossible."""
        r = row(81, "command_executed", {"command": "systemctl restart ssh", "note": "a - b - c"})
        line = serialize_event(
            event_id=r["id"],
            event_type=r["event_type"],
            user_id=r["user_id"],
            fields=r["fields"],
            timestamp=r["timestamp"],
            source_host="core.test",
        )
        msg_part = line.split(" ", 7)[7]  # MSG is everything after the seven header fields
        body = frame_webhook_batch([x.event_object for x in new_emitter([r]).take_pending()])
        assert body.decode("utf-8") == msg_part + "\n", "the webhook carries a different object than syslog"
        assert json.loads(body)["id"] == 81

    def test_SIEM_ARM_the_content_type_lives_at_the_transport(self):
        """Content type and headers belong to a transport, never to a field set on the object."""
        assert SiemWebhookTransport.CONTENT_TYPE == "application/x-ndjson"
        body = frame_webhook_batch(['{"a":1}', '{"b":2}'])
        assert body == b'{"a":1}\n{"b":2}\n'
        assert frame_webhook_batch([]) == b""
        assert [json.loads(line) for line in body.decode().splitlines()] == [{"a": 1}, {"b": 2}]

    def test_SIEM_ARM_an_unselected_class_reaches_neither_arm(self):
        """Q5=A: the policy is evaluated once at the emitter, so no arm can carry what the other lacks."""
        e = new_emitter(
            [row(90, "command_executed"), row(91, "session_started")],
            selected_classes=("administrative",),
        )
        pending = e.take_pending()
        assert [x.event_id for x in pending] == [90], "an unselected class entered the buffer"
        webhook = _ScriptedTransport([1])
        syslog = _ScriptedTransport([1])
        new_drain(e, {"syslog": syslog, "webhook": webhook}).cycle()
        assert webhook.batches[0] == syslog.batches[0] == [pending[0].event_object]
        summary = e.suppression_summary_row()
        assert summary and "session_started" in summary["fields"]["suppressed_types"]

    def test_SIEM_ARM_both_arms_receive_the_same_batch_in_one_cycle(self):
        webhook = _ScriptedTransport([1])
        syslog = _ScriptedTransport([1])
        new_drain(new_emitter([row(101)]), {"syslog": syslog, "webhook": webhook}).cycle()
        assert len(webhook.batches) == len(syslog.batches) == 1
        assert webhook.batches[0] == syslog.batches[0]

    def test_SIEM_ARM_the_serializer_is_called_once_per_row(self):
        """One serializer, not two: the object in the buffer is the one inside the envelope."""
        e = new_emitter([row(111)])
        stored = e.take_pending()[0]
        assert stored.syslog_line.endswith(stored.event_object)
        assert stored.event_object.count('"id":111') == 1


class TestWebhookTransportFaces:
    """The physical half: one real HTTPS listener, real certificates, verification ON at both ends."""

    def test_SIEM_ARM_an_endpoint_that_accepts_our_cert_returns_the_count(self, rig):
        cfg = rig.config(client="ok")
        transport = SiemWebhookTransport(cfg)
        sent = transport.send_rows(new_emitter([row(201), row(202)]).take_pending(), timeout_seconds=10.0)
        assert sent == 2
        assert rig.peer.received_objects_count == 2, rig.peer.body
        assert rig.peer.content_type == SiemWebhookTransport.CONTENT_TYPE
        assert rig.peer.saw_client_cert is True, "the peer never demanded a client certificate: not mTLS"

    def test_SIEM_ARM_a_refused_client_certificate_is_a_handshake_failure(self, rig):
        """The 1385 face on the new arm, against a peer that will not accept who we present."""
        cfg = rig.config(client="refused")
        transport = SiemWebhookTransport(cfg)
        with pytest.raises(SiemHandshakeFailure):
            transport.send_rows(new_emitter([row(211)]).take_pending(), timeout_seconds=10.0)

    def test_SIEM_ARM_a_missing_endpoint_is_a_connection_failure(self, rig):
        """Host down or unreachable is announced as itself, never as a certificate problem."""
        cfg = rig.config(port=rig.dead_port)
        transport = SiemWebhookTransport(cfg)
        with pytest.raises(SiemConnectionFailure) as excinfo:
            transport.send_rows(new_emitter([row(221)]).take_pending(), timeout_seconds=2.0)
        assert classify_delivery_error(excinfo.value) == ERROR_CLASS_CONNECTION

    def test_SIEM_ARM_an_endpoint_that_answers_503_is_a_refusal_with_no_count(self, rig):
        rig.peer.refuse_with = 503
        transport = SiemWebhookTransport(rig.config(client="ok"))
        with pytest.raises(SiemDeliveryRefused):
            transport.send_rows(new_emitter([row(231)]).take_pending(), timeout_seconds=10.0)

    def test_SIEM_ARM_empty_input_never_dials(self, rig):
        transport = SiemWebhookTransport(rig.config(client="ok"))
        assert transport.send_rows([], timeout_seconds=10.0) == 0
        assert rig.peer.requests == 0, "an empty batch still opened a session"

    def test_SIEM_ARM_the_drain_over_a_real_endpoint_delivers_and_clears(self, rig):
        """The whole arm, unwrapped: emitter -> drain -> real HTTPS peer -> cleared buffer."""
        cfg = rig.config(client="ok")
        e = new_emitter([row(241), row(242)])
        drain = new_drain(e, {"webhook": SiemWebhookTransport(cfg), "syslog": _ScriptedTransport([2])})
        out = drain.cycle()
        assert out.cleared_rows == 2, out
        assert rig.peer.received_objects_count == 2
        assert [json.loads(line)["id"] for line in rig.peer.body.splitlines()] == [241, 242]

    def test_SIEM_ARM_a_wrong_ca_anchor_is_refused_before_any_bytes(self, rig, tls_files):
        """Verification cannot be configured away: an anchor that did not sign the leaf means no send."""
        cfg = SiemStreamConfig(
            collector_host="127.0.0.1",
            ca_cert_path=tls_files["ca_other"],
            webhook_url=f"https://127.0.0.1:{rig.peer.port}/sink",
        )
        cfg.attach_sender_identity(_identity(*tls_files["client_ok"]))
        transport = SiemWebhookTransport(cfg)
        with pytest.raises(SiemHandshakeFailure):
            transport.send_rows(new_emitter([row(251)]).take_pending(), timeout_seconds=5.0)
        assert rig.peer.requests == 0 or rig.peer.received_objects_count == 0


class TestRefusedConfigurations:
    """Root §4 and Q2 both live here: the shapes that must refuse."""

    def test_SIEM_ARM_a_plaintext_webhook_is_refused_at_config_load(self, tls_files):
        with pytest.raises(ValueError, match="https://"):
            SiemStreamConfig(collector_host="127.0.0.1", ca_cert_path=tls_files["ca"], webhook_url="http://siem/h")

    def test_SIEM_ARM_an_empty_webhook_url_is_refused_rather_than_treated_as_unset(self, tls_files):
        with pytest.raises(ValueError, match="empty"):
            SiemStreamConfig(collector_host="127.0.0.1", ca_cert_path=tls_files["ca"], webhook_url="   ")

    def test_SIEM_ARM_a_second_anchor_that_is_not_on_disk_is_refused(self, tls_files):
        with pytest.raises(ValueError, match="webhook_ca_cert_path"):
            SiemStreamConfig(
                collector_host="127.0.0.1",
                ca_cert_path=tls_files["ca"],
                webhook_url="https://siem.example.test/h",
                webhook_ca_cert_path="/no/such.pem",
            )

    def test_SIEM_ARM_a_key_the_parser_does_not_read_is_refused_not_swallowed(self, tls_files):
        """The silent-swallow class, closed at this model: an unknown key is a refusal.

        A field that is ignored reads as a configuration an operator set, which is how a documented
        knob and a live parser part company (`R-3040` cl.3's reason, and the iid 771 lesson).
        """
        with pytest.raises(ValidationError, match="auth_mode"):
            SiemStreamConfig(
                collector_host="127.0.0.1", ca_cert_path=tls_files["ca"], webhook_url="https://x/y", auth_mode="hmac"
            )

    def test_SIEM_ARM_no_per_destination_auth_field_exists(self, tls_files):
        offending = [
            f
            for f in SiemStreamConfig.model_fields
            if any(k in f.lower() for k in ("hmac", "auth_mode", "verify", "token", "secret", "scheme"))
        ]
        assert offending == [], sorted(offending)

    def test_SIEM_ARM_the_transport_refuses_a_config_with_no_webhook(self, tls_files):
        cfg = SiemStreamConfig(collector_host="127.0.0.1", ca_cert_path=tls_files["ca"])
        with pytest.raises(ValueError, match="webhook_url"):
            SiemWebhookTransport(cfg)

    def test_SIEM_ARM_the_drain_refuses_a_destination_list_with_nothing_in_it(self):
        with pytest.raises(ValueError, match="at least one destination"):
            SiemDrain(emitter=new_emitter([row(1)]), transports={})


class TestAnnouncementShapes:
    """The four fields the ruling names, and the refusals that keep them honest."""

    def test_SIEM_ARM_the_give_up_row_carries_destination_span_attempts_and_error_class(self):
        f = build_delivery_state_fields(
            destination="webhook",
            destination_state="lapsed",
            attempt_count=5,
            last_error_class=ERROR_CLASS_CONNECTION,
            span_first_id=12,
            span_last_id=40,
        )
        assert f["destination"] == "webhook"
        assert (f["span_first_id"], f["span_last_id"]) == (12, 40)
        assert f["attempt_count"] == 5
        assert f["last_error_class"] == ERROR_CLASS_CONNECTION
        assert f["destination_state"] == "lapsed"

    def test_SIEM_ARM_no_address_rides_the_delivery_statements(self):
        """The `R-3027` boundary: the destination is named as the ARM, never as a host or address."""
        f = build_delivery_failure_fields(destination="syslog", attempt_count=1, last_error_class=ERROR_CLASS_HANDSHAKE)
        assert set(f) == {"destination", "attempt_count", "last_error_class", "counter_scope"}, f
        assert f["counter_scope"] == "lapse", "a per-lapse count must say so (R-2950 discipline)"

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"destination": "webhook", "attempt_count": 0, "last_error_class": ERROR_CLASS_CONNECTION},
            {"destination": "", "attempt_count": 1, "last_error_class": ERROR_CLASS_CONNECTION},
            {"destination": "webhook", "attempt_count": 1, "last_error_class": "dns"},
        ],
        ids=["zero-attempt", "no-destination", "unknown-class"],
    )
    def test_SIEM_ARM_an_announcement_that_describes_no_attempt_is_refused(self, kwargs):
        with pytest.raises(ValueError):
            build_delivery_failure_fields(**kwargs)

    @pytest.mark.parametrize(
        "kwargs",
        [
            {
                "destination": "webhook",
                "destination_state": "retired",
                "attempt_count": 1,
                "last_error_class": ERROR_CLASS_CONNECTION,
                "span_first_id": 3,
                "span_last_id": 9,
            },
            {
                "destination": "webhook",
                "destination_state": "lapsed",
                "attempt_count": 1,
                "last_error_class": ERROR_CLASS_CONNECTION,
                "span_first_id": 9,
                "span_last_id": 3,
            },
        ],
        ids=["unruled-state", "unordered-span"],
    )
    def test_SIEM_ARM_a_state_statement_outside_the_ruled_shape_is_refused(self, kwargs):
        with pytest.raises(ValueError):
            build_delivery_state_fields(**kwargs)

    def test_SIEM_ARM_a_refusal_is_counted_and_not_announced_as_a_third_event_type(self):
        """cl.9 ruled exactly TWO announced failure types; a refused batch stays outside that pair."""
        env = {SIEM_ENV_KEYS["delivery_attempt_bound"]: "1"}
        webhook = _ScriptedTransport([_refusal()])
        out = new_drain(new_emitter([row(301)]), {"webhook": webhook}, env).cycle()
        announced = [a["event_type"] for a in out.announcements]
        assert HANDSHAKE_FAILURE_EVENT_TYPE not in announced
        assert CONNECTION_FAILURE_EVENT_TYPE not in announced
        gave_up = announcements_of(out, DELIVERY_GAVE_UP_EVENT_TYPE)
        assert gave_up and gave_up[0]["fields"]["last_error_class"] == ERROR_CLASS_REFUSAL

    def test_SIEM_ARM_the_new_names_are_enumerated_and_shipped_by_default(self):
        """`R-2963`: every new type lands with a class, and on a class the shipped defaults carry."""
        for name in (HANDSHAKE_FAILURE_EVENT_TYPE, CONNECTION_FAILURE_EVENT_TYPE, DELIVERY_GAVE_UP_EVENT_TYPE):
            assert classify_event_type(name) == "security", name
            assert "security" in DEFAULT_SELECTED_CLASSES

    def test_SIEM_ARM_a_handshake_error_reaching_the_drain_announces_handshake(self):
        """The two names are chosen by the exception, and the classification is one predicate."""
        wrapped = SiemConnectionFailure("boom")
        cause = ssl.SSLError(1, "[SSL:SSLV3_ALERT_HANDSHAKE_FAILURE] certificate required")
        wrapped.__cause__ = cause
        assert classify_delivery_error(wrapped) == ERROR_CLASS_HANDSHAKE
        assert classify_delivery_error(ConnectionRefusedError("nobody home")) == ERROR_CLASS_CONNECTION
        assert classify_delivery_error(TimeoutError("dial timed out")) == ERROR_CLASS_CONNECTION

    def test_SIEM_ARM_the_syslog_arm_keeps_the_shipped_sender_and_uses_the_same_two_names(self, rig):
        """The first transport is wrapped, not rewritten — and a collector that is not there is a
        connection failure in the SAME vocabulary the webhook arm uses, so one drain can speak to both.

        The port is the one nothing listens on, and the anchor is the fixture's real CA: the shipped
        `SiemSender` is the object doing the dialing, unchanged.
        """
        cfg = SiemStreamConfig(collector_host="127.0.0.1", ca_cert_path=rig.tls_files["ca"])
        cfg.attach_sender_identity(_identity(*rig.tls_files["client_ok"]))
        sender = SiemSender(cfg)
        transport = SiemSyslogTransport(sender)
        assert transport.sender is sender, "the wrapper replaced the shipped sender"
        rows = new_emitter([row(501)]).take_pending()
        with pytest.raises(SiemConnectionFailure) as excinfo:
            transport.send_rows(rows, timeout_seconds=1.0)
        assert classify_delivery_error(excinfo.value) == ERROR_CLASS_CONNECTION
        assert rig.peer.requests == 0, "the syslog face touched the webhook peer; wrong instrument"


# -------------------------------------------------------------------------------------------
# fixtures: real throwaway PKI, one real HTTPS listener on an ephemeral port
# -------------------------------------------------------------------------------------------


def _forwarder_defaults() -> dict[str, object]:
    """The shipped loop's own defaults, read out of the executor's config source by AST."""
    tree = ast.parse(EXECUTOR_CONFIG.read_text())
    out: dict[str, object] = {}
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == "AuditForwarderConfig":
            for stmt in node.body:
                if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value:
                    for kw in getattr(stmt.value, "keywords", []):
                        if kw.arg == "default" and isinstance(kw.value, ast.Constant):
                            out[stmt.target.id] = kw.value.value
    return out


def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _cert(ca_key=None, ca_cert=None, cn="venya-test", is_ca=False):
    """Throwaway RSA-2048 certificate with SAN 127.0.0.1, so hostname checking passes legitimately."""
    key = _key()
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subj)
        .issuer_name(ca_cert.subject if ca_cert else subj)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(UTC) - timedelta(days=1))
        .not_valid_after(datetime.now(UTC) + timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
    )
    if is_ca:
        builder = builder.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    return key, builder.sign(ca_key or key, hashes.SHA256())


def _write(tag, key, cert, d):
    kp, cp = d / f"{tag}.key", d / f"{tag}.crt"
    kp.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return str(cp), str(kp)


@pytest.fixture(scope="module")
def tls_files(tmp_path_factory):
    """Two CAs that do not trust each other: the accepted face and the refused-anchorage face."""
    d = tmp_path_factory.mktemp("siem1700")
    ca_ok_k, ca_ok_c = _cert(cn="ca-ok", is_ca=True)
    ca_other_k, ca_other_c = _cert(cn="ca-other", is_ca=True)
    srv_k, srv_c = _cert(ca_ok_k, ca_ok_c, cn="webhook-endpoint")
    ok_k, ok_c = _cert(ca_ok_k, ca_ok_c, cn="sender-accepted")
    refused_k, refused_c = _cert(ca_other_k, ca_other_c, cn="sender-refused")
    (d / "ca_ok.crt").write_bytes(ca_ok_c.public_bytes(serialization.Encoding.PEM))
    (d / "ca_other.crt").write_bytes(ca_other_c.public_bytes(serialization.Encoding.PEM))
    return {
        "ca": str(d / "ca_ok.crt"),
        "ca_other": str(d / "ca_other.crt"),
        "server": _write("server", srv_k, srv_c, d),
        "client_ok": _write("okclient", ok_k, ok_c, d),
        "client_refused": _write("badclient", refused_k, refused_c, d),
    }


class _HttpsPeer:
    """A real HTTPS listener that DEMANDS a client certificate: mTLS is exercised, not asserted."""

    def __init__(self, tls_files):
        cert, key = tls_files["server"]
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(cert, key)
        self.ctx.verify_mode = ssl.CERT_REQUIRED
        self.ctx.load_verify_locations(cafile=tls_files["ca"])
        self.body = ""
        self.content_type: str | None = None
        self.saw_client_cert = False
        self.requests = 0
        self.refuse_with: int | None = None
        self._listener = socket.socket()
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(("127.0.0.1", 0))
        self.port = self._listener.getsockname()[1]
        self._listener.listen(8)
        self._stop = threading.Event()
        self._t = threading.Thread(target=self._serve, daemon=True)
        self._t.start()

    @property
    def received_objects_count(self) -> int:
        return len([line for line in self.body.splitlines() if line.strip()])

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._listener.accept()
            except OSError:
                return
            try:
                with self.ctx.wrap_socket(conn, server_side=True) as tls:
                    self.saw_client_cert = tls.getpeercert() is not None
                    self._handle(tls)
            except (OSError, ssl.SSLError):
                pass  # a refused handshake IS the face under test
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def _handle(self, tls) -> None:
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = tls.recv(4096)
            if not chunk:
                return
            buf += chunk
        head, _, rest = buf.partition(b"\r\n\r\n")
        headers = head.decode("latin-1")
        length = 0
        for line in headers.split("\r\n"):
            if line.lower().startswith("content-length:"):
                length = int(line.split(":", 1)[1].strip())
        while len(rest) < length:
            chunk = tls.recv(4096)
            if not chunk:
                break
            rest += chunk
        self.requests += 1
        self.body += rest.decode("utf-8")
        for line in headers.split("\r\n"):
            if line.lower().startswith("content-type:"):
                self.content_type = line.split(":", 1)[1].strip()
        status = self.refuse_with or 200
        reason = "OK" if status == 200 else "Refused"
        tls.sendall(f"HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\n\r\n".encode())

    def close(self):
        self._stop.set()
        try:
            self._listener.close()
        except OSError:
            pass
        self._t.join(timeout=2)


def _identity(cert_path, key_path):
    """The fixture pair presented the way the product presents its own: from memory, never a path.

    `iid 842` / `R-3171` cl.3 removed `client_cert_path` and `client_key_path`, so a cell that wants a
    particular client half hands over the two PEMs and the stream loads them through a memfd. A pytest
    fixture has no deployment CA to mint against, hence the read; on a running core the pair comes from
    `CAManager.mint_siem_sender_leaf` and is never read from a file at all.
    """
    cert_pem = pathlib.Path(cert_path).read_bytes()
    key_pem = pathlib.Path(key_path).read_bytes()
    not_after = x509.load_pem_x509_certificate(cert_pem).not_valid_after_utc
    return SiemSenderIdentity(lambda: (cert_pem, key_pem, not_after))


class _Rig:
    """One live peer, one port nothing listens on, and configs that point at either."""

    def __init__(self, tls_files):
        self.tls_files = tls_files
        self.peer = _HttpsPeer(tls_files)
        dead = socket.socket()
        dead.bind(("127.0.0.1", 0))
        self.dead_port = dead.getsockname()[1]
        dead.close()

    def config(self, *, client: str = "ok", port: int | None = None) -> SiemStreamConfig:
        cert, key = self.tls_files[f"client_{client}"]
        config = SiemStreamConfig(
            collector_host="127.0.0.1",
            ca_cert_path=self.tls_files["ca"],
            webhook_url=f"https://127.0.0.1:{port if port is not None else self.peer.port}/sink",
        )
        config.attach_sender_identity(_identity(cert, key))
        return config

    def close(self):
        self.peer.close()


@pytest.fixture
def rig(tls_files):
    r = _Rig(tls_files)
    yield r
    r.close()


class TestTheSpanIsTheBatchNotTheOrderItArrivedIn:
    """`F-flash1-1939R-1`, leg 1959. A parked copy released after newer rows landed is APPENDED below
    them, so the batch the drain works is not in id order. The span half of the delivery statements was
    read from POSITION (`rows[0]`, `rows[-1]`) at three sites, and a positional read of `[2, 3, 4, 1]`
    hands `build_delivery_state_fields` a `last` that precedes its `first`: it raises, `run_cycle`
    contains it, nothing clears, the batch is re-offered forever and the resume statement is never
    journalled. min/max is the fix, and it is the read the skipped-span accumulator already used.
    """

    #: The batch of the repro: ids 2, 3, 4 staged, then the released park 1 appended last.
    OUT_OF_ORDER = (2, 3, 4, 1)

    def _two_arm_drain(self, script_webhook, script_syslog, rows):
        """A real drain over two scripted arms and a real emitter, with the give-up bound at one attempt."""
        env = {SIEM_ENV_KEYS["delivery_attempt_bound"]: "1"}
        e = new_emitter(list(rows))
        drain = new_drain(
            e, {"syslog": _ScriptedTransport(script_syslog), "webhook": _ScriptedTransport(script_webhook)}, env
        )
        return drain, e

    def test_an_out_of_order_batch_that_resumes_is_announced_and_clears(self):
        """The repro itself, and the claim it was built to fail: ONE resume row, a 1..4 span, empty buffer."""
        drain, e = self._two_arm_drain(
            [_conn_fail(), len(self.OUT_OF_ORDER)], [len(self.OUT_OF_ORDER), 1], [row(i) for i in self.OUT_OF_ORDER]
        )
        first = drain.cycle()
        assert drain.state("webhook").lapsed is True, "the arm was expected to lapse on pass one"
        assert [a["fields"]["span_first_id"] for a in announcements_of(first, DELIVERY_GAVE_UP_EVENT_TYPE)] == [
            1
        ], "the lapsed statement named a span that starts above where it ends"

        e.add(row(5))
        second = drain.cycle()  # raises before this leg's fix; the raise IS the defect
        resumed = announcements_of(second, DELIVERY_GAVE_UP_EVENT_TYPE)
        f = [a["fields"] for a in resumed if a["fields"]["destination_state"] == "resumed"]
        assert f, [a["fields"] for a in resumed]
        assert (f[0]["span_first_id"], f[0]["span_last_id"]) == (1, 4), f[0]
        assert drain.state("webhook").lapsed is False
        assert e.take_pending() == [], "a contained failure left the batch in the buffer forever"

    def test_the_give_up_statement_names_min_and_max_of_the_batch_it_failed(self):
        """Face B of the same read: with BOTH arms down the lapsed statement is minted from the batch, and
        a positional read of `[2, 3, 4, 1]` raises on the way out of the cycle."""
        drain, _e = self._two_arm_drain([_conn_fail()], [_conn_fail()], [row(i) for i in self.OUT_OF_ORDER])
        out = drain.cycle()
        gave_up = announcements_of(out, DELIVERY_GAVE_UP_EVENT_TYPE)
        assert gave_up, out
        for a in gave_up:
            assert (a["fields"]["span_first_id"], a["fields"]["span_last_id"]) == (1, 4), a["fields"]

    def test_an_in_order_batch_announces_what_position_always_named(self):
        """The paired negative that keeps this a stall fix, not a semantics change: for a batch already in
        id order, min/max and `rows[0]`/`rows[-1]` are the same two numbers."""
        drain, e = self._two_arm_drain([_conn_fail(), 1], [4, 1], [row(i) for i in [1, 2, 3, 4]])
        first = drain.cycle()
        assert [a["fields"]["span_first_id"] for a in announcements_of(first, DELIVERY_GAVE_UP_EVENT_TYPE)] == [1]
        e.add(row(5))
        second = drain.cycle()
        f = [a["fields"] for a in second.announcements if a["fields"].get("destination_state") == "resumed"]
        assert f and (f[0]["span_first_id"], f[0]["span_last_id"]) == (1, 4), f

    def test_a_batch_of_one_is_legal_and_travels(self):
        """`first == last` is the ordinary case, and it must not be reframed as a hole of width two."""
        # Both arms down on pass one: nothing clears, so the resume on pass two names the span from the
        # BATCH (the state carries no hole), which is the other half of the positional read.
        drain, _e = self._two_arm_drain([_conn_fail(), 1], [_conn_fail(), 1], [row(7)])
        drain.cycle()
        second = drain.cycle()
        f = [a["fields"] for a in second.announcements if a["fields"].get("destination_state") == "resumed"]
        assert f and (f[0]["span_first_id"], f[0]["span_last_id"]) == (7, 7), f

    def test_the_span_is_read_once_per_batch_not_once_per_destination(self):
        """Where the numbers come from, pinned so a future edit cannot put the positional read back in one
        site only: one min/max pair per cycle, and no `rows[0]`/`rows[-1]` span read left in the drain."""
        src = inspect.getsource(SiemDrain.cycle)
        assert src.count("batch_first") >= 3 and src.count("batch_last") >= 3, src.count("batch_first")
        for stale in ("rows[0].event_id", "rows[-1].event_id"):
            assert stale not in src, f"the positional span read is back at {stale}"
