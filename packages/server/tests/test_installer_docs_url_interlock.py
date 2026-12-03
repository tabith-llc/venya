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
_DOCS = ("README.md", "docs/installation.md", "install-scripts-README.md")
# The carrier that documents each installer's default tarball origin.
_TARBALL_DOC = "install-scripts-README.md"
# shortcut: the shell face only, per the leg's census command; upgrade when a Windows leg edits
# $DefaultTarballUrl in install-venya-cli.ps1 and that origin needs the same interlock.

# One release-page URL: <repo>/<ref-path>/<artifact>. The artifact segment is what the faces are
# matched on; everything before it is the route a customer has to be able to reach.
_URL_RE = re.compile(r"https://[A-Za-z0-9.-]+/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+/releases/latest/download/[A-Za-z0-9._-]+")


def _urls(path: str) -> dict[str, set[str]]:
    """artifact name -> every distinct release-page URL that file spells for it."""
    found: dict[str, set[str]] = {}
    for url in _URL_RE.findall((REPO_ROOT / path).read_text(encoding="utf-8")):
        found.setdefault(url.rsplit("/", 1)[1], set()).add(url)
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


# Declared pairings, so a docs carrier that drops a route fails a cell instead of dropping it. This
# scan is deliberately assertion-free: an empty shell face must reach the control cell by name, not
# take the module down as a collection error.
_NOTE_ROUTE_ARTIFACTS = sorted(_urls(_NOTE))
_CELLS = [(artifact, doc) for artifact in _NOTE_ROUTE_ARTIFACTS for doc in _DOCS]


def test_release_route_census_answers_on_both_faces() -> None:
    """Control: the scans above found routes to compare, so no cell below is green by silence."""
    assert _NOTE_ROUTE_ARTIFACTS, f"{_NOTE} prints no release-page route to interlock"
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
