# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#764 — the reset hint says what the wipe costs, and the set it names is the set the code deletes.

**The condition, as filed.** An operator on an already-initialized core is refused by `POST /init` with a
detail that names `--installation-reset` and a purpose ("start over"). Following that advice on an
initialized core is an admin-authorized, total delete: the handler's own commit removes every credential,
enrollment token, role membership, session, every user except `system`, and the `admin`/`user` roles. The
sentence said none of it, so the same words read as a no-op to someone who had just been refused and as a
wipe to someone who had not.

**The reconciliation, and which face won.** Three shipped texts described that one commit and none of them
matched it: the handler docstring named five of six sets (sessions were missing), the CLI help named none
and asserted a condition the gate does not enforce ("only allowed when no users are enrolled"), and the
409 named the flag with no cost at all. The code is the authority: the delete statements in `init_reset`
are the list, and one constant now carries that sentence into both `409`s so they cannot drift from each
other. This file reads the delete statements out of the source with `ast` and compares them to every
sentence, so the next person who adds a `db.query(...).delete()` to that commit is stopped by a red cell
rather than by a reader.

**What is NOT changed here (AC3, AC4).** The bootstrap case — nothing enrolled, no credential row — keeps
its unauthenticated path, its 400-shape for a pending row, and its wording of the refusal that follows a
completed enrollment; `require_admin_when_initialized` is the gate for an initialized core and the
re-check inside the bootstrap lock from ticket 511 still runs. Those are pinned below by reading the
guard and the route's dependency list, not by re-running the race cells that 450/511 already own.

Every cell is a source read or an in-process call on the shipped router: no guest, no server, no ceremony.
"""

from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace
from typing import ClassVar
from unittest.mock import MagicMock

from fastapi import FastAPI
from fastapi.testclient import TestClient
from server.routes import init as init_routes

_REPO = Path(__file__).resolve().parents[3]
_INIT = _REPO / "packages/server/src/server/routes/init.py"
_TREE = ast.parse(_INIT.read_text(encoding="utf-8"))

#: The six sets the wipe deletes, keyed on the model the code names and valued by the words the
#: operator-facing sentences must use for it.
WIPE_SETS = {
    "WebAuthnCredential": "credential",
    "EnrollmentToken": "enrollment token",
    "RoleMember": "role membership",
    "SessionModel": "session",
    "User": "every user except system",
    "Role": "admin and user roles",
}


def _delete_targets() -> dict[str, bool]:
    """Models deleted inside ``init_reset``, and whether that delete is filtered.

    Read from the handler body rather than from prose, so the instrument answers "what does the wipe
    remove" and not "what did the last author say it removes".
    """
    fn = next(n for n in _TREE.body if isinstance(n, ast.AsyncFunctionDef) and n.name == "init_reset")
    found: dict[str, bool] = {}
    for node in ast.walk(fn):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "delete"):
            continue
        receiver = node.func.value
        attrs = [
            a.func.attr for a in ast.walk(receiver) if isinstance(a, ast.Call) and isinstance(a.func, ast.Attribute)
        ]
        models = {n.id for n in ast.walk(receiver) if isinstance(n, ast.Name)} - {"db"}
        assert len(models) == 1, f"a wipe delete names {sorted(models)}; this cell reads one model per delete"
        found[next(iter(models))] = "filter" in attrs
    return found


def _sentence() -> str:
    return init_routes.RESET_WIPE_SCOPE


class TestTheDeleteSetIsTheCode:
    """AC5 — every set the text names is deleted, and every delete is named."""

    def test_the_code_deletes_exactly_the_six_sets(self):
        targets = set(_delete_targets())
        assert targets == set(WIPE_SETS), f"the wipe changed shape: {sorted(targets ^ set(WIPE_SETS))}"

    def test_each_named_set_appears_in_the_refusal_sentence(self):
        missing = [words for words in WIPE_SETS.values() if words not in _sentence()]
        assert not missing, f"the 409 sentence does not name {missing}"

    def test_the_filtered_deletes_keep_their_conditions(self):
        """`system` survives and only the two product roles go — the sentence may not flatten either."""
        filtered = {model for model, has_filter in _delete_targets().items() if has_filter}
        assert {"User", "Role"} <= filtered, f"a filter disappeared from the wipe: {sorted(filtered)}"
        assert "except system" in _sentence()
        assert "admin and user roles" in _sentence()

    def test_the_handler_docstring_says_the_same_thing_as_the_code(self):
        doc = ast.get_docstring(next(n for n in _TREE.body if getattr(n, "name", "") == "init_reset")) or ""
        missing = [words for words in WIPE_SETS.values() if words.split()[0] not in doc]
        assert not missing, f"the docstring no longer names {missing} — the class this row is about"


class TestTheFortyNineNamesItsCost:
    """AC1 — the `409`s that point at the flag also say what taking the advice costs. Three point at it
    since #670: the initialized-core arm, the stale-gate re-check, and the supersede-churn lock."""

    #: Module-level string constants the route file may bind a detail to (#670's lock sentence is
    #: one). The scan reads the SENTENCE, not the name that carries it — a detail behind an
    #: indirection is the blind spot this class of cell exists to close.
    _MODULE_SENTENCES: ClassVar[dict[str, str]] = {
        name: value
        for name, value in ((n, getattr(init_routes, n)) for n in dir(init_routes))
        if isinstance(value, str) and name.isupper()
    }

    def _details(self) -> list[str]:
        fns = [
            next(n for n in _TREE.body if isinstance(n, ast.AsyncFunctionDef) and n.name == name)
            for name in ("init_reset", "init_core", "init_complete")
        ]
        out = []
        for fn in fns:
            for node in ast.walk(fn):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and node.func.id == "HTTPException"
                    and any(k.arg == "status_code" and "409" in ast.dump(k.value) for k in node.keywords)
                ):
                    detail = next((k.value for k in node.keywords if k.arg == "detail"), None)
                    untyped = ast.unparse(detail) if detail is not None else ""
                    out.append(self._MODULE_SENTENCES.get(untyped, untyped))
        return out

    def test_the_re_check_refusal_names_the_wipe_too(self):
        """The stale-gate refusal (ticket 511's re-check) sends the reader off to sign in as an admin and
        run the same wipe, so it carries the same sentence — the one place the arithmetic of #511 is
        restated to a human."""
        recheck = [d for d in self._details() if "unauthenticated reset was refused" in d]
        assert len(recheck) == 1, self._details()
        assert "RESET_WIPE_SCOPE" in recheck[0], recheck[0]

    def test_the_wire_sentences_carry_no_internals_token(self):
        """Ticket 511's bound, taken as a premise of the wording rather than discovered at the gate: that
        suite refuses `insert` / `select` / `delete` / `unique` / `constraint` / `psycopg` / `traceback` in
        a reset refusal, so these three sentences say `wipes` where the CLI-side text says `deletes`. A
        reword back to `delete` reddens 511's own cell — this is the reason it is `wipes` here."""
        banned = ("insert", "select", "delete", "unique", "constraint", "psycopg", "traceback")
        for untyped in self._details():
            if "installation-reset" not in untyped and "unauthenticated reset" not in untyped:
                continue
            spoken = untyped.replace("RESET_WIPE_SCOPE", init_routes.RESET_WIPE_SCOPE).lower()
            hits = [tok for tok in banned if tok in spoken]
            assert not hits, f"{hits} in a reset refusal: {untyped}"

    def test_every_reset_hint_names_a_delete(self):
        hints = [d for d in self._details() if "installation-reset" in d]
        # Three since #670: the initialized-core arm, the stale-gate re-check, and the
        # supersede-churn lock — each names the reset, and each must name what it costs.
        assert len(hints) == 3, f"expected the three shipped reset hints, found {len(hints)}"
        for detail in hints:
            assert "RESET_WIPE_SCOPE" in detail or "credential" in detail, detail

    def test_the_word_the_cli_matches_on_survives(self):
        """`commands.py` maps each refusal by substring; renaming a sentence out from under its map
        would turn a refusal into a generic FIDO2 failure. Two maps ship (#670 added the lock's): a
        409 detail must carry one of the mapped phrases, and the CLI source must carry the map."""
        commands_src = (Path(__file__).resolve().parents[2] / "cli" / "src" / "venya_cli" / "commands.py").read_text(
            encoding="utf-8"
        )
        mapped = ("already initialized", "step 1 locked")
        for phrase in mapped:
            assert phrase.lower() in commands_src.lower(), f"commands.py no longer maps on {phrase!r}"
        for detail in self._details():
            assert any(phrase in detail.lower() for phrase in mapped), detail

    def test_an_admin_is_named_as_the_caller_on_an_initialized_core(self):
        assert "signed-in admin" in _sentence() or "signed-in admin" in " ".join(self._details())


class TestNoDoorMoved:
    """AC3 + AC4 — the bootstrap arm and the authority gate are the ruled shape, restated in bytes."""

    def test_the_gate_is_still_admin_when_initialized(self):
        assert init_routes.require_admin_when_initialized._venya_guard == "admin"

    def test_the_reset_route_still_depends_on_that_gate(self):
        reset = next(r for r in init_routes.router.routes if r.path == "/init/reset")

        def _names(dep, out):
            for sub in dep.dependencies:
                out.append(getattr(sub.call, "__name__", ""))
                _names(sub, out)
            return out

        assert "require_admin_when_initialized" in _names(reset.dependant, [])

    def test_the_bootstrap_condition_is_still_read_from_identity_rows(self):
        """AC3's paired negative in source form: the unenrolled core stays openable by the bootstrap, so the
        friendlier sentence did not buy safety by gating the pre-init window."""
        source = _INIT.read_text(encoding="utf-8")
        assert "if not deployment_is_initialized(db):" in source
        assert 'return {"caller": "bootstrap", "user_id": None}' in source

    def test_the_401_arm_is_unchanged(self):
        source = _INIT.read_text(encoding="utf-8")
        assert "Authentication required to reset an initialized core" in source


class TestTheOperatorSeesItAtTheRoute:
    """The same sentence, read off a live 409 rather than off the source text.

    Same DB double the shipped `test_init.py::test_init_already_initialized` uses — one enrolled admin, one
    admin role — so the response this cell asserts on is the route's own answer and not a string literal.
    """

    def test_a_reset_hint_on_an_initialized_core_names_the_wipe(self):
        admin_role = SimpleNamespace(id=1, name="admin")
        admin_user = SimpleNamespace(user_id="alice", enrolled_at="2026-01-01", recovery_code_hash=None)

        class MockQuery:
            def __init__(self) -> None:
                self._calls = 0

            def filter(self, *args, **kwargs):
                return self

            def join(self, *model):
                return self

            def first(self):
                self._calls += 1
                return admin_role if self._calls == 1 else admin_user

            def count(self):
                return 1

        db = MagicMock()
        db.query.return_value = MockQuery()
        backend = MagicMock()
        backend.get_session.return_value = db

        app = FastAPI()
        app.state.backend = backend
        app.state.fido2_manager = MagicMock()
        app.include_router(init_routes.router, prefix="/api/v1")
        client = TestClient(app, raise_server_exceptions=False)

        resp = client.post("/api/v1/init", json={"user_id": "bob"})
        assert resp.status_code == 409, resp.text
        detail = resp.json()["detail"]
        assert "--installation-reset" in detail, detail
        for words in ("credential", "enrollment token", "role membership", "session", "except system"):
            assert words in detail, f"the live hint no longer names {words!r}: {detail!r}"
        assert "signed-in admin" in detail, f"the live hint does not name the caller: {detail!r}"
