# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Interlock: a release-page URL the shipped installer prints must match the docs face (#856, F-2230-a).

`venya-common.sh` prints an operator-facing note telling a customer how to bring the CLI onto a
build — a `curl … releases/latest/download/<script>` line. The same command is published in
`README.md`, `docs/installation.md` and `install-scripts-README.md`. A shipped note that disagrees
with the published route sends a customer to a page that does not exist, and nothing in the suite
noticed: agreement was convention, not a guard. Review of the #885 cure (leg 2230, §F-2230-a) asked
for the test.

Both sides are read from the working tree and compared by derived value, so this file carries no
third copy of the URL — a mirror-face or repo-name change reddens the cell that names the pair it
drifted, and a doc that stops publishing a route the script prints reddens too (the pairing is
declared, not inferred from what the docs happen to still say).

The note composes its route at run time (#856: the base is this install's own source face, falling
back to the release page), so the scan resolves `${VAR}/<artifact>` against the literal
`VAR="https://…/releases/latest/download"` assignments in the same file rather than requiring a
spelled-out URL. The artifact list the pair cells are parametrized from is **declared**, not
scanned: a scan that goes blind now reddens the cells by name instead of deleting them (leg 2252,
the merge 558 × 559 semantic conflict, where an empty scan collapsed three cells into one skip).

Cells: the printed note against each docs carrier, each installer's default tarball origin against
its documented `VENYA_TARBALL` row, one repo/ref-path identity across both faces, and a census
control so a filter matching nothing cannot pass as green (root §2).
"""

import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]

# The note this leg interlocks, and the carriers that publish the same commands (spec leg 2234).
_NOTE = "venya-common.sh"
_INSTALLERS = ("install-venya-core.sh", "install-venya-executor.sh", "install-venya-cli.sh")
# The note's own route is composed at run time, so the artifact the interlock must keep alive is
# named here as a fact about the shipped text; see _NOTE_ROUTE_ARTIFACTS below.
_DOCS = ("README.md", "docs/installation.md", "install-scripts-README.md")
# The carrier that documents each installer's default tarball origin.
_TARBALL_DOC = "install-scripts-README.md"
# shortcut: the shell face only, per the leg's census command; upgrade when a Windows leg edits
# $DefaultTarballUrl in install-venya-cli.ps1 and that origin needs the same interlock.

# One release-page URL: <repo>/<ref-path>/<artifact>. The artifact segment is what the faces are
# matched on; everything before it is the route a customer has to be able to reach.
_RELEASE_BASE = r"https://[A-Za-z0-9.-]+/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+/releases/latest/download"
_ARTIFACT = r"[A-Za-z0-9._-]+"
_URL_RE = re.compile(_RELEASE_BASE + r"/" + _ARTIFACT)
# A variable assigned the release-page base in the same file, and the run-time composition that
# uses it. `local` is optional; a base built from another variable (`face_base="${face_src%/*}"`)
# matches neither pattern, so a LAN serve is never mistaken for the release face.
_BASE_ASSIGN_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)=\"(" + _RELEASE_BASE + r")\"")
_COMPOSED_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}/(" + _ARTIFACT + r")")


def _urls(path: str) -> dict[str, set[str]]:
    """artifact name -> every distinct release-page URL that file spells for it.

    Two spellings count as spelling: a literal URL, and `${VAR}/<artifact>` whose `VAR` is assigned
    the release-page base in the same file. shortcut: same-file literal assignments only; upgrade
    when a shipped note composes its base from a value assigned outside the file it prints from.
    """
    text = (REPO_ROOT / path).read_text(encoding="utf-8")
    found: dict[str, set[str]] = {}
    for url in _URL_RE.findall(text):
        found.setdefault(url.rsplit("/", 1)[1], set()).add(url)
    bases = dict(_BASE_ASSIGN_RE.findall(text))
    for name, artifact in _COMPOSED_RE.findall(text):
        if bases.get(name):
            found.setdefault(artifact, set()).add(f"{bases[name]}/{artifact}")
    return found


def _artifact_routes(shell_path: str, label: str) -> dict[str, str]:
    """The single release-page route per artifact a shell file prints, named for the red."""
    routes = _urls(shell_path)
    assert routes, f"{shell_path} prints no releases/latest/download route — the {label} census is empty"
    for artifact, urls in routes.items():
        assert len(urls) == 1, f"{shell_path} prints {artifact} as {sorted(urls)} — one route per artifact"
    return {artifact: next(iter(urls)) for artifact, urls in routes.items()}


def _doc_route(doc_path: str, artifact: str, carrier: str) -> str:
    """The route a docs carrier publishes for one artifact, or a named red saying it publishes none."""
    routes = _urls(doc_path)
    assert artifact in routes, f"{doc_path} publishes no releases/latest/download route for {artifact} ({carrier})"
    assert len(routes[artifact]) == 1, f"{doc_path} publishes {artifact} as {sorted(routes[artifact])} ({carrier})"
    return next(iter(routes[artifact]))


# Declared, not scanned: the scripts the shipped note routes a customer to. Derived from the scan
# was the defect — an unquoted run-time base emptied this list, the parametrize below collected one
# skipped cell, and the interlock could not fail on the shell side at all (leg 2252).
_NOTE_ROUTE_ARTIFACTS = ("install-venya-cli.sh",)
_CELLS = [(artifact, doc) for artifact in _NOTE_ROUTE_ARTIFACTS for doc in _DOCS]


def test_release_route_census_answers_on_both_faces() -> None:
    """Control: the scans above found routes to compare, so no cell below is green by silence."""
    scanned = _urls(_NOTE)
    for artifact in _NOTE_ROUTE_ARTIFACTS:
        assert scanned.get(artifact), (
            f"{_NOTE} prints no release-page route for {artifact} — the note scan went blind, so "
            f"{len(_CELLS)} declared pair cells have nothing to compare ({sorted(scanned) or 'no artifact found'})"
        )
    for installer in _INSTALLERS:
        assert _artifact_routes(installer, "tarball default"), f"{installer} prints no release-page route"
    for doc in _DOCS:
        assert _urls(doc), f"{doc} publishes no release-page route — the docs face went dark"


@pytest.mark.parametrize("artifact,doc", _CELLS, ids=[f"{a}-in-{d}" for a, d in _CELLS])
def test_operator_note_route_matches_the_docs_carrier(artifact: str, doc: str) -> None:
    """The route the shipped note prints is the route that carrier publishes for the same script."""
    printed = _artifact_routes(_NOTE, "operator note")[artifact]
    published = _doc_route(doc, artifact, "operator note")
    assert printed == published, (
        f"{_NOTE} prints {printed} but {doc} publishes {published} for {artifact} — "
        "a shipped note must not disagree with the published route"
    )


@pytest.mark.parametrize("installer", _INSTALLERS, ids=_INSTALLERS)
def test_installer_default_tarball_matches_its_documented_row(installer: str) -> None:
    """A default tarball origin in an installer equals the `VENYA_TARBALL` row documenting it."""
    for artifact, default in _artifact_routes(installer, "tarball default").items():
        documented = _doc_route(_TARBALL_DOC, artifact, "tarball default")
        assert (
            default == documented
        ), f"{installer} defaults to {default} but {_TARBALL_DOC} documents {documented} for {artifact}"


def test_both_faces_name_one_repo_on_one_ref_path() -> None:
    """One owner/repo/ref-path across shell and docs — a mirror face renamed on one side reddens here."""
    bases = set()
    for path in (_NOTE, *_INSTALLERS, *_DOCS):
        for urls in _urls(path).values():
            for url in urls:
                bases.add(url.rsplit("/", 1)[0])
    assert len(bases) == 1, f"release pages split across routes {sorted(bases)} — one repo, one ref path"
