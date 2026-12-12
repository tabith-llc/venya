# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""`venya siem reconcile` — the collector-side reconciliation on iid 882 (`R-3240` A3).

The wire cannot answer this question (leg 2242 measured why: the peer kernel acknowledges the batch
whether or not the collector's application reads it, and RFC 5425 defines nothing above that), so the
detector moves off-band: two files in — the core's claim, the collector's census — one report out. The
cells below are the three the ruling names, plus the halves that show each can answer the other way.

Acceptance shape, carried from leg 2227's two arms one step removed (the real-collector drives at a live
rsyslog belong to the seat that holds that bed (`R-2687`), and are named as follow-up cells in the leg report):

* **control arm** — a census holding what the ledger claims answers `reconciled`;
* **mismatch arm** — a census missing rows answers `mismatch` and **names the pairs**;
* **benign negative** — a well-mannered collector whose census agrees is charged nothing, and the
  surface still says in its own words what a clean run does not prove.

The three-state law is the point of the file: `inconclusive` must never read as `reconciled`. So the
total-loss shape (a census with nothing in it), a truncated export, a pack whose bytes disagree with its
manifest, and an input that is not there are each `inconclusive`, and each names why — an empty census
is as consistent with a failed export as with a collector that stored nothing, and a tool that picked
the cheerful reading would be the new iid 886.

Key rule, carried unchanged: pairs on `(id, timestamp)`, both names, never either alone
(`core.siem_stream.DEDUP_KEY` at `siem_stream.py:624`, schema §4, iid 881). `R-3223` AC2 rules that pair
as an audit id plus a per-incarnation discriminator with the mechanism left to the builder, and the
mechanism that shipped is the row's write instant (leg 2171, merge 549) — `R-3223` AC2 is implemented,
not restated, and two cells below drive both directions of it. No restore epoch / generation marker /
instance id exists in the payload at this face, which `test_no_per_incarnation_marker_exists_in_the_shipped_payload`
shows from the serializer A restored bed that hands a new event an id the
stream already carried must not read as delivered, and a row claimed twice must not read as two rows.
One cell pins the two modules' names together so a rename on either side reddens here rather than in a
customer's diff.

Read-local: the verb opens files and prints. It dispatches before the API client is constructed, and
every cell runs under a patch that raises if anything builds one — no request, no session, no ceremony
hidden inside a check.
"""

from __future__ import annotations

import io
import json
import pathlib
from contextlib import redirect_stderr, redirect_stdout
from datetime import UTC, datetime
from unittest.mock import patch

from core.siem_export_pack import CLASS_FILE_SUFFIX, MANIFEST_NAME, class_file_name, render_export_pack
from core.siem_stream import DEDUP_KEY as SHIPPED_DEDUP_KEY
from core.siem_stream import serialize_event_object
from venya_cli import siem_reconcile
from venya_cli.cli import create_parser
from venya_cli.commands import APIClient, run_command
from venya_cli.siem_reconcile import INCONCLUSIVE, MISMATCH, RECONCILED, read_side, reconcile

TS = datetime(2026, 11, 15, 18, 40, 0, tzinfo=UTC)
LATER = datetime(2026, 11, 16, 9, 0, 0, tzinfo=UTC)
EVENT_TYPE = "credential_revoked"  # class `security`, so a single-class pack is a real pack
CLASS = "security"


def _line(event_id: int, stamp: datetime = TS) -> str:
    """One row in the shape the product writes it — the serializer, not a hand-built dict."""
    return serialize_event_object(
        event_id=event_id, event_type=EVENT_TYPE, user_id="u-7f3a", fields={"k": "v"}, timestamp=stamp
    )


def _file(tmp_path, name: str, lines: list[str]):
    path = tmp_path / name
    path.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
    return path


def _raw(tmp_path, name: str, text: str):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def _ledger_rows(*ids):
    return [{"id": i, "event_type": EVENT_TYPE, "user_id": "u-7f3a", "fields": {"k": 1}, "timestamp": TS} for i in ids]


def _source(rows):
    """A ledger source in the shape `iter_id_range` holds a fetch to: ascending ids past the cursor."""

    def fetch(after_id, limit):
        return [r for r in rows if after_id is None or int(r["id"]) > after_id][:limit]

    return fetch


def _pack(tmp_path, *ids):
    out = tmp_path / "pack"
    render_export_pack(fetch=_source(_ledger_rows(*ids)), out_dir=out, selected_classes=(CLASS,))
    return out


def _run(claim, census) -> dict:
    """Drive the verb as an operator does — argv in, report and exit code out — proving no client."""
    args = create_parser().parse_args(["siem", "reconcile", "--claim", str(claim), "--census", str(census)])
    buffer = io.StringIO()
    with patch.object(APIClient, "__init__", side_effect=AssertionError("reconcile built an APIClient")) as built:
        with redirect_stdout(buffer):
            rc = run_command(args)
    built.assert_not_called()
    return {"rc": rc, "text": buffer.getvalue()}


# -----------------------------------------------------------------------------------------
# The three states, on the two inputs — leg 2227's arms, one step removed
# -----------------------------------------------------------------------------------------


def test_the_control_arm_reconciles_clean(tmp_path) -> None:
    """Arm 2's shape: the collector holds what the ledger claims, and the answer is a plain clean."""
    claim = _file(tmp_path, "claim.ndjson", [_line(i) for i in (1, 2, 3)])
    census = _file(tmp_path, "census.ndjson", [_line(i) for i in (1, 2, 3)])
    out = _run(claim, census)
    assert out["rc"] == 0, out["text"]
    assert f"state   {RECONCILED}" in out["text"]
    assert "\n  absent" not in out["text"], out["text"]  # the absent section is not printed at all


def test_the_mismatch_arm_names_the_missing_pairs(tmp_path) -> None:
    """Arm 1's shape one step removed: rows the ledger claims that the collector does not report."""
    claim = _file(tmp_path, "claim.ndjson", [_line(i) for i in (1, 2, 3, 4)])
    census = _file(tmp_path, "census.ndjson", [_line(1), _line(4)])
    out = _run(claim, census)
    assert out["rc"] == 1, out["text"]
    assert f"state   {MISMATCH}" in out["text"]
    assert "2 pair(s) the claim carries and the census does not" in out["text"]
    for missing in (2, 3):
        assert f"id {missing} at 2026-11-15T18:40:00+00:00" in out["text"], out["text"]


def test_total_loss_is_inconclusive_and_never_reads_reconciled(tmp_path) -> None:
    """The empty census — the case iid 882 was filed on — answers `inconclusive`, not a cheerful clean.

    A census with nothing in it is as consistent with a failed export, a wrong index or a window that
    matched nothing as with a collector that discarded every row, and an off-band tool cannot see which.
    Naming the whole claim as absent would be a guess wearing a count; `reconciled` would be the failure
    mode of this whole family.
    """
    claim = _file(tmp_path, "claim.ndjson", [_line(7), _line(8)])
    census = _file(tmp_path, "census.ndjson", [])
    out = _run(claim, census)
    assert out["rc"] == 2, out["text"]
    assert f"state   {INCONCLUSIVE}" in out["text"]
    assert "the two are not distinguishable from a census" in out["text"], out["text"]
    # the stakes are still named: the ids at issue, without a diagnosis the census cannot support
    assert "unaccounted: 2 claimed pair(s) (ids 7..8)" in out["text"], out["text"]
    assert "SILENT rather than contradictory" in out["text"], out["text"]
    assert "inconclusive is not reconciled" in out["text"]
    assert out["text"].count(f"state   {RECONCILED}") == 0


def test_a_truncated_export_is_inconclusive_not_a_short_census(tmp_path) -> None:
    """A census that stopped mid-line is an incomplete census, and it says so by file and line number."""
    claim = _file(tmp_path, "claim.ndjson", [_line(i) for i in (1, 2, 3)])
    census = tmp_path / "census.ndjson"
    census.write_text(_line(1) + "\n" + _line(2)[:40] + "\n", encoding="utf-8")
    out = _run(claim, census)
    assert out["rc"] == 2, out["text"]
    assert "could not be paired" in out["text"]
    assert "census.ndjson:2" in out["text"], out["text"]


def test_a_non_utf8_census_is_inconclusive_and_not_a_crash(tmp_path) -> None:
    """A binary or UTF-16 export answers the state word, because a traceback is not an answer an operator can act on."""
    claim = _file(tmp_path, "claim.ndjson", [_line(1)])
    census = tmp_path / "census.ndjson"
    census.write_bytes('[{"id": 1, "timestamp": "2026-11-15T18:40:00+00:00"}]'.encode("utf-16"))
    side = read_side("census", str(census))
    assert side.pairs == {} and side.problems and "not valid UTF-8" in side.problems[0], side
    out = _run(claim, census)
    assert out["rc"] == 2, out["text"]
    assert "not valid UTF-8" in out["text"], out["text"]


def test_a_missing_input_is_inconclusive(tmp_path) -> None:
    """`collector unreachable`, in the only form an off-band tool can meet it: the file is not there."""
    claim = _file(tmp_path, "claim.ndjson", [_line(1)])
    out = _run(claim, tmp_path / "never-exported.ndjson")
    assert out["rc"] == 2
    assert "no such file or directory" in out["text"]


# -----------------------------------------------------------------------------------------
# The claim side is the shipped pack, read as the product writes it
# -----------------------------------------------------------------------------------------


def test_a_real_export_pack_directory_is_a_usable_claim(tmp_path) -> None:
    """No bespoke reader was invented for the claiming side: these are `render_export_pack`'s own bytes."""
    pack = _pack(tmp_path, 20, 21, 22)
    side = read_side("claim", str(pack))
    assert [pathlib.Path(f).name for f in side.files] == [class_file_name(CLASS)]
    assert len(side.pairs) == 3
    out = _run(pack, _file(tmp_path, "census.ndjson", [_line(i) for i in (20, 21, 22)]))
    assert out["rc"] == 0, out["text"]
    assert f"state   {RECONCILED}" in out["text"]


def test_a_pack_that_lost_rows_from_its_class_file_is_inconclusive(tmp_path) -> None:
    """A half-written pack cannot answer a question about loss: the manifest's counts must match the bytes."""
    pack = _pack(tmp_path, 30, 31, 32)
    target = pack / class_file_name(CLASS)
    target.write_text(target.read_text(encoding="utf-8").splitlines()[0] + "\n", encoding="utf-8")
    out = _run(pack, _file(tmp_path, "census.ndjson", [_line(30)]))
    assert out["rc"] == 2, out["text"]
    assert "declares 3 row(s), the file holds 1" in out["text"]
    assert "declares 3 row(s) across the pack" in out["text"], out["text"]


def test_the_pack_names_the_reconciler_reads_are_the_pack_writer_s_names() -> None:
    """The claim layout is shared, not assumed — a rename on either side reddens here, not at a customer's."""
    assert siem_reconcile.MANIFEST_NAME == MANIFEST_NAME
    assert siem_reconcile.ROWS_SUFFIX == CLASS_FILE_SUFFIX


# -----------------------------------------------------------------------------------------
# iid 881's pair rule, carried unchanged
# -----------------------------------------------------------------------------------------


def test_the_pair_rule_is_the_shipped_one_not_a_second_rule() -> None:
    """`DEDUP_KEY` is imported truth: the tool pairs on the two names schema §4 names."""
    assert tuple(siem_reconcile.DEDUP_KEY) == tuple(SHIPPED_DEDUP_KEY) == ("id", "timestamp")


def test_a_row_claimed_twice_is_counted_once(tmp_path) -> None:
    """At-least-once doing its job: the same pair twice collapses, so a re-send cannot manufacture a gap."""
    claim = read_side("claim", str(_file(tmp_path, "claim.ndjson", [_line(5), _line(5)])))
    census = read_side("census", str(_file(tmp_path, "census.ndjson", [_line(5)])))
    assert len(claim.pairs) == 1
    assert claim.duplicates == 1  # two rows, one pair — the dedup is measured, not asserted
    assert census.duplicates == 0
    assert reconcile(claim, census)["state"] == RECONCILED


def test_a_reused_id_at_a_new_instant_is_not_covered_by_the_old_row(tmp_path) -> None:
    """The restored-bed case: id 5 at a second instant is a different event, and the pair says so."""
    claim = read_side("claim", str(_file(tmp_path, "claim.ndjson", [_line(5, LATER)])))
    census = read_side("census", str(_file(tmp_path, "census.ndjson", [_line(5, TS)])))
    verdict = reconcile(claim, census)
    assert verdict["state"] == MISMATCH, verdict
    assert verdict["absent"] == [(5, LATER.astimezone(UTC).isoformat())], verdict
    assert verdict["id_elsewhere"] == [5], verdict  # the id matched, the instant did not


def test_a_reused_id_across_an_incarnation_boundary_is_not_a_mismatch_when_both_are_held(tmp_path) -> None:
    """The ruled half of `R-3223` AC2, run the other way: one id, two incarnations, both kept.

    A restore restarts the ledger sequence, so id 5 can be handed to a second event at a later instant.
    The census that holds both rows answers `reconciled` — the tool does not collapse the two into one id
    and then complain, and it does not read the second event as a duplicate of the first. Keyed on the id
    alone (the pre-881 posture, which `test_siem_event_pair_881.py` exists to catch) this would have read
    clean on one row and hidden the other.
    """
    claim = _file(tmp_path, "claim.ndjson", [_line(5, TS), _line(5, LATER)])
    census = _file(tmp_path, "census.ndjson", [_line(5, TS), _line(5, LATER)])
    claim_side, census_side = read_side("claim", str(claim)), read_side("census", str(census))
    assert len(claim_side.pairs) == 2 and claim_side.duplicates == 0
    verdict = reconcile(claim_side, census_side)
    assert verdict["state"] == RECONCILED, verdict
    assert verdict["absent"] == [] and verdict["id_elsewhere"] == [], verdict
    # and the same claim against a census that kept only the older incarnation is a named gap, not clean
    thin = read_side("census", str(_file(tmp_path, "thin.ndjson", [_line(5, TS)])))
    later_verdict = reconcile(claim_side, thin)
    assert later_verdict["state"] == MISMATCH, later_verdict
    assert [pid for pid, _ in later_verdict["absent"]] == [5], later_verdict
    assert later_verdict["id_elsewhere"] == [5], later_verdict


def test_no_per_incarnation_marker_exists_in_the_shipped_payload(tmp_path) -> None:
    """The finding the corrected constraint (c) asks for, stated as a measurement.

    AC2 leaves the discriminator mechanism to the builder; the one that shipped is the write instant.
    So the reconciliation has no restore epoch / generation marker / core instance id to key on, and it
    does not invent one: the emitted object carries exactly the five names the serializer writes.
    """
    from core.siem_stream import serialize_event_object

    emitted = set(
        json.loads(serialize_event_object(event_id=1, event_type=EVENT_TYPE, user_id="u", fields=None, timestamp=TS))
    )
    assert emitted == {"id", "event_type", "user_id", "fields", "timestamp"}, emitted
    assert set(siem_reconcile.DEDUP_KEY) <= emitted


def test_the_report_separates_a_rewritten_instant_from_a_lost_row(tmp_path) -> None:
    """The false-mismatch guard on the printed surface, where an operator actually reads it."""
    claim = _file(tmp_path, "claim.ndjson", [_line(5, TS), _line(5, LATER), _line(6, TS)])
    census = _file(tmp_path, "census.ndjson", [_line(5, TS), _line(6, TS)])
    out = _run(claim, census)
    assert out["rc"] == 1, out["text"]
    assert "id-held-at-another-instant" in out["text"]
    assert "looks like a gap here" in out["text"], out["text"]


def test_a_collector_that_rewrote_the_instant_yields_unusable_lines_not_a_guess(tmp_path) -> None:
    """An epoch-valued timestamp is refused, because matching it would be a second key rule."""
    census = _raw(
        tmp_path,
        "census.ndjson",
        '{"id": 5, "timestamp": 1763203200}\n{"id": 6, "timestamp": "2026-11-15T18:40:00Z"}\n',
    )
    side = read_side("census", str(census))
    assert set(side.pairs) == {(6, "2026-11-15T18:40:00Z")}  # the string is kept byte-for-byte: that is the pair
    assert len(side.unusable) == 1 and "census.ndjson:1" in side.unusable[0], side.unusable


def test_a_line_missing_either_half_of_the_pair_is_unusable(tmp_path) -> None:
    """The negative half of the pair rule: id alone, instant alone, or an empty instant cannot be paired."""
    census = _raw(
        tmp_path,
        "census.ndjson",
        '{"id": 5}\n{"timestamp": "2026-11-15T18:40:00+00:00"}\n{"id": 7, "timestamp": ""}\n',
    )
    side = read_side("census", str(census))
    assert side.pairs == {}
    assert len(side.unusable) == 3, side.unusable


def test_the_inconclusive_note_names_the_remedy_and_not_only_the_rule(tmp_path) -> None:
    """A prefixed census is told what to change, not only what the key is.

    The row is a fluentd bucket written before the shipped example lifted the pair to the top level — the shape
    `docs/siem-audit-stream-schema.md` still gives a `jq` recipe for. The rule half of that output lives in
    `test_a_line_missing_either_half_of_the_pair_is_unusable`; this cell holds the remedy half, and the page points
    at this phrase rather than at a line number, because wrapping a long line moves the number.
    """
    census = _raw(
        tmp_path,
        "census.ndjson",
        '{"venya_event.id": 5, "venya_event.timestamp": "2026-11-15T18:40:00+00:00"}\n',
    )
    out = _run(_file(tmp_path, "claim.ndjson", [_line(5)]), census)
    assert out["rc"] == 2, out["text"]
    assert "`id` and `timestamp` at its top level" in out["text"], out["text"]


def test_an_all_digit_string_id_is_the_same_pair_as_the_number(tmp_path) -> None:
    """Stacks that stringify numbers still reconcile: the id is the ledger key, whichever way it prints."""
    claim = read_side("claim", str(_file(tmp_path, "claim.ndjson", [_line(9)])))
    census = read_side(
        "census", str(_raw(tmp_path, "census.ndjson", '{"id":"9","timestamp":"2026-11-15T18:40:00+00:00"}'))
    )
    assert set(claim.pairs) == set(census.pairs) == {(9, "2026-11-15T18:40:00+00:00")}
    assert reconcile(claim, census)["state"] == RECONCILED


def test_the_gate_refuses_the_shapes_int_would_have_read_as_a_number(tmp_path) -> None:
    """The negative half of the id rule: `int()` is looser than the documented shape, so the shape is gated.

    Each value below is one `int()` reads as a number and the pair contract does not carry: a digit
    separator, padding, a sign, a trailing newline, and fullwidth digits (`str.isdigit()` is True for
    those, which is why the gate names `isascii` too). None of them may pair. The last three lines are
    the same rule's other half — the ids a stringifying collector really does write still pair, and a
    zero-padded form is refused rather than collapsed onto the id it prints as.
    """
    refused = ("1_0", " 7 ", "+7", "\uff11\uff12", "7\n", "007", "0x7", "")
    census = _raw(
        tmp_path,
        "census.ndjson",
        "".join(f'{{"id": {json.dumps(v)}, "timestamp": "2026-11-15T18:40:00+00:00"}}\n' for v in refused),
    )
    side = read_side("census", str(census))
    assert side.pairs == {}, side.pairs
    assert len(side.unusable) == len(refused), side.unusable
    assert "census.ndjson:6" in side.unusable[5], side.unusable  # the padded id names its own line


def test_a_coerced_id_does_not_manufacture_a_match_end_to_end(tmp_path) -> None:
    """The collision the review measured, driven the way an operator drives it: claim `10`, census `"1_0"`.

    A bare `int()` read those two as the same id and the run answered `reconciled` — a coercion
    manufacturing a match is the one failure this command's ceiling sentence cannot survive. Gated,
    the census line is unusable and names itself, and the answer is the incomplete-census state rather
    than a clean one.
    """
    claim = _file(tmp_path, "claim.ndjson", [_line(10)])
    census = _raw(
        tmp_path,
        "census.ndjson",
        '{"id": "1_0", "timestamp": "2026-11-15T18:40:00+00:00"}\n'
        '{"id": 11, "timestamp": "2026-11-15T18:40:00+00:00"}\n',
    )
    claim_side = read_side("claim", str(claim))
    census_side = read_side("census", str(census))
    assert set(census_side.pairs) == {(11, "2026-11-15T18:40:00+00:00")}, census_side.pairs
    verdict = reconcile(claim_side, census_side)
    assert verdict["state"] == INCONCLUSIVE, verdict
    assert verdict["absent"] == [], verdict
    assert any("census.ndjson:1" in r and "1_0" in r for r in verdict["reasons"]), verdict["reasons"]
    out = _run(claim, census)
    assert out["rc"] == 2, out["text"]
    assert f"state   {INCONCLUSIVE}" in out["text"]
    assert f"state   {RECONCILED}" not in out["text"]


# -----------------------------------------------------------------------------------------
# What the surface promises, and what the path refuses to touch
# -----------------------------------------------------------------------------------------


def test_the_ceiling_sentence_is_printed_on_every_state(tmp_path) -> None:
    """reconciled, mismatch and inconclusive each carry the sentence naming what a clean run is not."""
    claim = _file(tmp_path, "claim.ndjson", [_line(1), _line(2)])
    for census, expect in (
        (_file(tmp_path, "ok.ndjson", [_line(1), _line(2)]), 0),
        (_file(tmp_path, "bad.ndjson", [_line(1)]), 1),
        (tmp_path / "gone.ndjson", 2),
    ):
        out = _run(claim, census)
        assert out["rc"] == expect, (census, out["text"])
        assert "What this does NOT prove" in out["text"]
        assert "It is not a delivery proof" in out["text"].split("What this does NOT prove", 1)[1]


def test_the_verb_is_read_local_no_client_and_no_request(tmp_path) -> None:
    """The dispatch lands before `APIClient` exists, so a check cannot be gated behind a ceremony."""
    claim = _file(tmp_path, "claim.ndjson", [_line(1)])
    census = _file(tmp_path, "census.ndjson", [_line(1)])
    assert _run(claim, census)["rc"] == 0


def test_a_bare_siem_verb_is_refused_locally_without_a_client() -> None:
    """`venya siem` with no subcommand says so, and still never reaches the transport."""
    args = create_parser().parse_args(["siem"])
    buffer, errors = io.StringIO(), io.StringIO()
    with patch.object(APIClient, "__init__", side_effect=AssertionError("built a client")) as built:
        with redirect_stdout(buffer), redirect_stderr(errors):
            assert run_command(args) == 1
    built.assert_not_called()
    assert "needs a subcommand" in errors.getvalue(), (buffer.getvalue(), errors.getvalue())


def test_the_verb_reads_no_setting_key() -> None:
    """Two path arguments and nothing else: no `VENYA_*` key, no config field, no knob (`R-3240` A3)."""
    src = pathlib.Path(siem_reconcile.__file__).read_text(encoding="utf-8")
    assert "os.environ" not in src and "getenv" not in src, "the reconciler must read its inputs from argv only"


def test_the_parser_exposes_two_inputs_and_no_format_option() -> None:
    """One command, two inputs, one output: the surface is exactly the shape the ruling drew."""
    parser = create_parser()
    args = parser.parse_args(["siem", "reconcile", "--claim", "a", "--census", "b"])
    assert (args.command, args.siem_command, args.claim, args.census) == ("siem", "reconcile", "a", "b")
    leaf = parser._subparsers._group_actions[0].choices["siem"]._subparsers._group_actions[0].choices["reconcile"]
    flags = sorted(a.dest for a in leaf._actions if a.dest not in ("help",))
    assert flags == ["census", "claim"], flags
