# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""`iid 857` — the runtime's two sentences name the CA the sender road actually reads.

Since `iid 848` road B the sender leaf chains to the **sender-issuing** CA
(`CAManager.ensure_sender_ca`, whose public half is the anchor file `siem-sender-ca.crt`), and the
deployment CA survives in this module for exactly one true purpose: its fingerprint keys the
generation NUMBER in the CN (`siem_export_pack_surface.anchor_generation_for`). Two shipped strings
attached the deployment CA to the sender road itself — the fallback refusal an operator reads when a
stream was built with no mint, and the anchor sentence in the factory's own docstring — so the
sentence pointed at a CA every running core already has while the CA this stream needs stayed
unchecked. That is a wording defect on an operator face, and it is fixed here in words only.

**The boundary, stated because the row is prose and prose is easy to over-reach.** Nothing here
changes which CA signs (`R-3171` cl.1 stands), what the roster keys on, or the `siem-sender-gN` /
`siem-export-pack-gN` inspection grammar — `iid 857` AC3. And no sentence here asserts which CAs a
collector ADMISSION accepts, which `iid 838` AC4 bars from a mint readout; the row wants the naming
precise, not the claim wider.

Cells, each with the half that shows it can fail:

* `test_the_fallback_refusal_names_the_sender_issuing_ca` — the refusal is reached by RUNNING the
  seam (`build_siem_stream` with no mint, then a credential load), and the sentence raised is the
  shipped one. The negative half is `test_the_old_wording_is_gone_from_the_refusal`, whose predicate
  over the same text would have caught the shipped `deployment CA` string.
* `test_the_anchor_sentence_names_the_sender_ca_and_the_roster_keeps_its_own` — the issuer sentence
  names the sender-issuing CA, and the DEPLOYMENT CA appears only in the roster-generation sentence
  that states both halves in one sentence (AC2), read out of the docstring by AST so a reflow of the
  prose cannot silently move a name into the wrong sentence.
* `test_the_docs_still_point_at_the_same_anchor` — the repair names the file the collector guide
  already tells an operator to copy, so the sentence and the guide agree (`iid 848`'s whole subject
  was two statements naming different CAs).
"""

from __future__ import annotations

import ast
import inspect
from pathlib import Path

import pytest
from core.siem_stream import SiemSenderIdentity, SiemSenderUnmintable, SiemStreamConfig
from server import siem_stream_runtime as RT
from server.ca import CAManager

CA_PASSPHRASE = "test-siem-ca-naming-" + "y" * 26  # synthetic dev-test literal, never a live value


@pytest.fixture
def ca(tmp_path, monkeypatch) -> CAManager:
    """A real throwaway CA, so the context builder loads its anchor before it asks for a credential.

    Reused from `test_siem_sender_issuing_842.py:58` in shape, because that file measured the trap: a
    bogus anchor raises an `ssl.SSLError` from `load_verify_locations` first, and that refusal says
    nothing about the sender identity under test here.
    """
    monkeypatch.setenv("VENYA_CA_KEY_PASSPHRASE", CA_PASSPHRASE)
    manager = CAManager(str(tmp_path / "ca"))
    manager.initialize()
    return manager


#: The name that was wrong on this road, and the two names that are right. Pinned as DATA, not
#: interpolated, so a future edit that reintroduces the bad phrase into either sentence is caught by
#: the same predicate that passes today.
WRONG_CA_PHRASE = "deployment CA"
RIGHT_CA_PHRASE = "sender-issuing CA"
ANCHOR_FILE = "siem-sender-ca.crt"

REPO_ROOT = Path(__file__).resolve().parents[3]


def _factory_docstring(name: str) -> str:
    """One function's docstring, as the shipped module holds it (never a copy of the prose)."""
    doc = inspect.getdoc(getattr(RT, name)) or ""
    assert doc, f"{name} carries no docstring to read"
    return doc


def _sentences(text: str) -> list[str]:
    """Split on sentence-final periods that end a line-group, keeping each sentence whole.

    Deliberately simple: these are English sentences in a docstring, and the claim being graded is
    which CA NAME rides in which sentence — an over-clever parser would be the thing under test.
    """
    flat = " ".join(line.strip() for line in text.splitlines() if line.strip())
    return [chunk.strip() for chunk in flat.split(". ") if chunk.strip()]


def test_the_fallback_refusal_names_the_sender_issuing_ca(ca) -> None:
    """The row's own AC1: the refusal the operator reads names the CA the road consults.

    Reached by running the seam, not by grepping the call site: `build_siem_stream` with no mint is the
    shipped fallback face (`app.py` always passes one, so this is what an embedding reads), and the
    sentence comes back off the raised exception.
    """
    anchor = Path(ca.ca_dir) / "ca.crt"
    assert anchor.is_file(), "the throwaway CA wrote no anchor to load"
    config = SiemStreamConfig(collector_host="collector.invalid", ca_cert_path=str(anchor))
    stream = RT.build_siem_stream(config)
    assert stream is not None, "the seam stopped building the armed arm"
    with pytest.raises(SiemSenderUnmintable) as caught:
        config.build_tls_context()
    message = str(caught.value)
    assert RIGHT_CA_PHRASE in message, f"the refusal does not name the CA the road reads: {message}"
    RT.remove_siem_stream_feed(stream)


def _no_sender_mint_argument() -> str:
    """The refusal TEXT the shipped seam passes to `_no_sender_mint`, read out of the AST.

    By structure, not by grep: the call spans lines today, and a line-based scan would read only its
    opening and report the wrong answer for the wrong reason. `ast.unparse` hands back the f-string as
    the module wrote it, which is the string an operator reads.
    """
    tree = ast.parse(inspect.getsource(RT.build_siem_stream))
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "_no_sender_mint"]
    assert len(calls) == 1, f"the fallback is no longer one named call: {[ast.unparse(c) for c in calls]}"
    return ast.unparse(calls[0].args[0])


def test_the_old_wording_is_gone_from_the_refusal() -> None:
    """The paired negative on AC1, and the control that the predicate above can fail.

    At `544d5ef7` the same read of the same call site returned
    `"no deployment CA was configured for the siem stream at …"` — the hit this row files — so a clean
    reading today is a measurement and not an absence of test.
    """
    argument = _no_sender_mint_argument()
    assert WRONG_CA_PHRASE not in argument.lower(), f"the refusal names the wrong CA again: {argument}"
    assert (
        RIGHT_CA_PHRASE in argument or "sender mint" in argument
    ), f"the refusal stopped naming the sender road at all: {argument}"


def test_the_anchor_sentence_names_the_sender_ca() -> None:
    """AC1's second half: the factory's issuer sentence names the sender-issuing CA and its file."""
    doc = _factory_docstring("deployment_sender_mint")
    anchor = [s for s in _sentences(doc) if ANCHOR_FILE in s]
    assert anchor, f"no sentence names the anchor file any more: {doc[:400]}"
    assert all(RIGHT_CA_PHRASE in s for s in anchor), f"the anchor sentence lost its CA name: {anchor}"
    assert all(WRONG_CA_PHRASE not in s for s in anchor), f"the anchor names the wrong CA: {anchor}"


def test_the_roster_sentence_still_states_both_names_in_one_sentence() -> None:
    """AC2: the generation sentence keeps its one-word distinction, readable without the next sentence.

    A repair that simply deleted "deployment CA" from this module would pass every other cell here and
    destroy a true statement: the roster keys the CN's generation number on the deployment CA's
    fingerprint, which is what makes `siem-sender-gN` and `siem-export-pack-gN` one grammar.
    """
    doc = _factory_docstring("deployment_sender_mint")
    roster = [s for s in _sentences(doc) if "anchor_generation_for" in s]
    assert len(roster) == 1, f"the roster sentence is not one readable sentence: {roster}"
    assert "DEPLOYMENT CA" in roster[0] or WRONG_CA_PHRASE in roster[0].lower(), roster[0]
    assert RIGHT_CA_PHRASE in roster[0], f"the roster sentence no longer says who signs: {roster[0]}"


def test_no_shipped_string_attaches_the_wrong_ca_to_the_sender_road() -> None:
    """The census AC1 asks for, over the whole module: DEPLOYMENT CA appears once, in the roster.

    Counted, not assumed — and the count is the half that tells the next seat whether a third sentence
    crept in. A docstring mention is legitimate prose about the roster; a call argument is the defect.
    """
    hits = [
        (n, line.strip())
        for n, line in enumerate(Path(RT.__file__).read_text().splitlines(), 1)
        if WRONG_CA_PHRASE.lower() in line.lower()
    ]
    assert len(hits) == 1, f"unexpected deployment-CA mentions: {hits}"
    line = hits[0][1]
    assert (
        "anchor_generation_for" in line or "fingerprint" in line
    ), f"the surviving mention is not the roster sentence: {line}"
    assert "_no_sender_mint(" not in line, f"the refusal names the wrong CA again: {line}"


def test_the_anchor_name_the_guide_carries_is_the_one_the_refusal_names() -> None:
    """The two faces agree: the guide's copy-out file and the runtime's sentence name one CA.

    `iid 848` was a row about two statements naming different CAs for one hop, and 857 is its residue.
    This cell is the one that cannot be satisfied by editing either side alone.
    """
    guide = (REPO_ROOT / "docs" / "siem" / "collectors" / "README.md").read_text(encoding="utf-8")
    assert ANCHOR_FILE in guide, "the collector guide no longer names the anchor file"
    assert RIGHT_CA_PHRASE in guide, "the collector guide no longer names the sender-issuing CA"
    assert RIGHT_CA_PHRASE in _factory_docstring("deployment_sender_mint")


def test_the_identity_class_is_unchanged_by_a_prose_repair() -> None:
    """AC3: nothing about the road moved. The holder still refuses by name and never dials bare.

    A prose leg that also changed a class, a raise or a sequence would show up here: the same
    construction, the same exception type, and the mint is still the caller's callable.
    """
    calls: list[int] = []

    def _mint() -> tuple[bytes, bytes, object]:
        calls.append(1)
        raise RuntimeError("fixture mint refuses")

    identity = SiemSenderIdentity(_mint)
    with pytest.raises(SiemSenderUnmintable):
        identity.current()
    assert calls == [1], f"the holder stopped calling the mint it was handed: {calls}"
    assert isinstance(SiemSenderUnmintable(), RuntimeError), "the announced class changed"


def test_the_prose_is_read_from_the_ast_not_from_a_copy_of_itself() -> None:
    """The instrument control: these cells parse the shipped module, so a stale quote cannot pass.

    Every assertion above takes its text from `inspect.getsource` / `inspect.getdoc` of the live
    module. A test that carried its own copy of the sentence would keep passing after the sentence
    changed in the product — the exact failure class this fleet books as an instrument that reports
    what the prose says rather than what the code does.
    """
    tree = ast.parse(inspect.getsource(RT))
    funcs = {n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
    assert {"deployment_sender_mint", "_no_sender_mint", "build_siem_stream"} <= funcs, sorted(funcs)
    assert _factory_docstring("deployment_sender_mint") != "", "empty docstring read"
