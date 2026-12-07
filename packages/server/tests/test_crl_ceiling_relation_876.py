# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""Leg 2182 — the CRL served-population ceiling is one number with one home (#876).

**What the row is about.** The ceiling shipped as three copies of `1000`: the constant the public CRL route
limits its fetch with (`routes/executors.py`), and a second and third sitting as the `max_entries` default on
each `generate_crl` face (`ca.py`, one per CA class). The export-pack road reads ONE row past the ceiling on
purpose (`siem_export_sign.capture_export_revocations`, `max_entries=cap + 1`) so it can tell a whole population
from a truncation and say which it found. Three copies of one rule is how that promise breaks quietly: bump one
number and the served face and the pack face are capped by different values, so the integrity claim an auditor
receives over SIEM describes a ceiling the route no longer obeys. Nothing fails loudly, which is the problem.

**So the guard reads the relation, not the number.** A test asserting `MAX_CRL_ENTRIES == 1000` passes happily
while three literals drift apart, and it also passes for a change that bumped all three to match. The cells here
read the shipped tree's own syntax:

- exactly one module-level definition of the name in `packages/`, with a planted second one reported by the same
  predicate;
- every `generate_crl` default for `max_entries` is the NAME, never a number — a planted literal is reported, and
  the face count reddens if a third CRL generator arrives unpinned;
- the route re-exports the ceiling it limits by instead of defining it;
- the direction that forced the move stays closed: `ca.py` imports nothing from `routes/`.

Behavior at the shipped number — the `cap + 1` read, the refusal past it and the silence at it — is pinned in
`tests/test_siem_export_pack_signing_1402.py::TestRevocationCapture`; the route's truncation headers live in
`tests/test_crl.py`. `docs/beta-known-limitations.md` discloses the ceiling and the cite manifest pins the
signature that carries it, so a bump is a disclosure act and these faces move together or something reddens.
"""

from __future__ import annotations

import ast
import importlib
import inspect
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
CA_SRC = REPO / "packages" / "server" / "src" / "server" / "ca.py"
ROUTE_SRC = REPO / "packages" / "server" / "src" / "server" / "routes" / "executors.py"
CEILING = "MAX_CRL_ENTRIES"
#: The shipped value, stated once in the suite on purpose: the beta-terms page discloses this number and the
#: cite manifest pins the signature text that carries it, so raising the ceiling is a disclosure act.
SHIPPED_CEILING = 1000


def _module_level_definitions(source: str, name: str = CEILING) -> list[int]:
    """Every module-level `name = <int literal>` in `source`, as the numbers they bind."""
    found: list[int] = []
    for node in ast.parse(source).body:
        if not isinstance(node, (ast.Assign, ast.AnnAssign)):
            continue
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        if not any(isinstance(t, ast.Name) and t.id == name for t in targets):
            continue
        value = node.value
        if isinstance(value, ast.Constant) and isinstance(value.value, int):
            found.append(value.value)
    return found


def _generate_crl_defaults(source: str) -> list[ast.expr | None]:
    """The `max_entries` default node of every `def generate_crl` in `source`, in line order."""
    out: list[ast.expr | None] = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.FunctionDef) or node.name != "generate_crl":
            continue
        args = [a.arg for a in node.args.args]
        paired = dict(zip(args[len(args) - len(node.args.defaults) :], node.args.defaults))
        out.append(paired.get("max_entries"))
    return out


def _named_ceiling(node: ast.expr | None) -> bool:
    return isinstance(node, ast.Name) and node.id == CEILING


def _import_levels(source: str) -> dict[str, int]:
    """`{imported name: relative-import level}` for every `from . import …` in `source`."""
    return {a.name: n.level for n in ast.walk(ast.parse(source)) if isinstance(n, ast.ImportFrom) for a in n.names}


def test_the_ceiling_is_defined_exactly_once_in_the_shipped_tree() -> None:
    """One home, and the whole tree is searched so a second one cannot arrive unremarked.

    The negative half runs the same predicate over a copy carrying an extra definition: a scan that cannot
    report a second home would make the positive assertion a formality.
    """
    sources = {p: p.read_text(encoding="utf-8") for p in REPO.glob("packages/*/src/**/*.py")}
    homes = {p: vals for p, vals in ((p, _module_level_definitions(t)) for p, t in sources.items()) if vals}
    assert list(homes) == [CA_SRC], (
        f"the ceiling is defined in {len(homes)} file(s): {'; '.join(str(p) for p in homes)}. One home is what "
        "lets the route, both generate_crl defaults and the export pack's cap+1 read agree by construction."
    )
    assert homes[CA_SRC] == [SHIPPED_CEILING], f"the one home binds {homes[CA_SRC]}, not the shipped ceiling"

    planted = _module_level_definitions(sources[CA_SRC] + f"\n{CEILING} = 7\n")
    assert planted == [SHIPPED_CEILING, 7], "the definition scan missed a planted second home"


def test_every_generate_crl_default_names_the_ceiling_instead_of_a_number() -> None:
    """The relation as syntax: each CRL face defaults to the NAME, so it cannot carry its own value.

    Both faces are required to appear in the walk. A third `generate_crl` would be a third ceiling to pin, and
    an unnoticed one is the drift this row exists to end — so the count is asserted, not assumed.
    """
    text = CA_SRC.read_text(encoding="utf-8")
    defaults = _generate_crl_defaults(text)
    assert len(defaults) == 2, f"found {len(defaults)} generate_crl faces, expected the executor and admin pair"
    assert all(_named_ceiling(d) for d in defaults), (
        "a CRL face defaults to something other than the ceiling name: "
        f"{[ast.dump(d) for d in defaults if not _named_ceiling(d)]}"
    )

    # Paired negative: the literal shape this leg removed, planted back into a copy of the same text.
    planted_text = text.replace(f"max_entries: int = {CEILING}", "max_entries: int = 1000", 1)
    assert planted_text != text, "the negative half planted nothing: the signature shape moved"
    planted = _generate_crl_defaults(planted_text)
    offenders = [d for d in planted if not _named_ceiling(d)]
    assert len(offenders) == 1, "a restated literal would pass this guard, so the guard cannot be trusted"


def test_the_route_reexports_the_ceiling_it_limits_by_instead_of_defining_it() -> None:
    """`server.routes.executors.MAX_CRL_ENTRIES` is #337's import face — `siem_export_sign.py` and four
    existing cells read it there — so the name stays, and after iid 876 it arrives from below."""
    text = ROUTE_SRC.read_text(encoding="utf-8")
    tree = ast.parse(text)
    assert not _module_level_definitions(text), "the route defines the ceiling again, making a bump two edits"

    levels = _import_levels(text)
    assert levels.get(CEILING) == 2, f"the route must import the ceiling from ..ca, saw level {levels.get(CEILING)}"

    limits = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "attr", None) == "limit"]
    assert any(
        any(isinstance(x, ast.Name) and x.id == CEILING for x in ast.walk(n)) for n in limits
    ), "no fetch limits itself by the ceiling name any more, so the cap and the disclosure can drift apart"
    # #688: the route's fetch limits by `MAX_CRL_ENTRIES + 1` — the discriminant is arithmetic ON the
    # name, so the walk reads the whole call's subtree, not just a bare first argument. A literal cap
    # still fails this cell: the name must be the thing being limited.

    # Paired negative: the same reading of a copy where the route stops importing the name. The drop is
    # written against the name, not the line, because the order inside the import is the formatter's.
    dropped = re.sub(rf",\s*{CEILING}\b|{CEILING}\b,\s", "", text, count=1)
    assert dropped != text, "the negative half planted nothing: the route's import moved"
    ast.parse(dropped)  # the plant has to stay valid Python, or it proves nothing about the real file
    assert _import_levels(dropped).get(CEILING) is None, "a route that stopped importing it passes anyway"
    assert _module_level_definitions(dropped + f"\n{CEILING} = 2000\n") == [
        2000
    ], "a route-local ceiling would pass this cell unreported"


def test_the_ca_layer_still_never_imports_from_the_route() -> None:
    """The reason the constant moved rather than being referenced: `ca.py` may not import from `routes/`.

    Kept as a cell because the ceiling now lives on the CA side and the next reader is one keystroke from
    putting it back. The negative half plants the forbidden import and shows the walk names it.
    """
    tree = ast.parse(CA_SRC.read_text(encoding="utf-8"))
    upward = [
        n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and (n.module or "").startswith("routes")
    ]
    assert not upward, f"ca.py imports from routes/ ({upward}); the ceiling cannot live above its reader"

    planted = ast.parse("from ..routes.executors import MAX_CRL_ENTRIES\n")
    seen = [
        n.module for n in ast.walk(planted) if isinstance(n, ast.ImportFrom) and (n.module or "").startswith("routes")
    ]
    assert seen == ["routes.executors"], "this walk cannot see the inversion it exists to refuse"


@pytest.mark.parametrize("module", ["server.ca", "server.routes.executors"])
def test_both_shipped_faces_hand_out_the_one_number(module: str) -> None:
    """Runtime agreement beside the syntax proof, and the CA default beside it.

    A default binds at import, so this is where an `== 1000` restatement still shows up as agreement — which is
    precisely why the cells above read the tree rather than trusting these numbers.
    """
    home = importlib.import_module(module)
    assert getattr(home, CEILING) == SHIPPED_CEILING, f"{module} reads a different ceiling"
    ca = importlib.import_module("server.ca")
    for manager in (ca.CAManager, ca.AdminCAManager):
        default = inspect.signature(manager.generate_crl).parameters["max_entries"].default
        assert default == SHIPPED_CEILING, f"{manager.__name__}.generate_crl defaults to {default}"
