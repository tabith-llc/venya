# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""`R-3189` clause 3 — the durable record's CI tripwire: a cap to the record reddens here.

**What is being guarded, and why it is worth a file.** `R-3169` clause 4 reads, in its amended form,
that an entry leaves the durable revocation record (``server/revocation_record.py``, iid 751) when
the certificate it names reaches its ``notAfter`` — and that nothing else removes one. That
amendment is CONDITIONAL: `R-3189` cl.3 says if a size cap, a newest-K window or a prune-above-N
ever lands on the record, clause 4 reverts to its literal cap-pressure form and `R-3169` re-gates.
So the clause's own truth depends on a property of the code that nothing in the repo currently
checks. The doc office holds a shell probe for it (``fleet-db/r3189-record-cap-tripwire.sh``), which
answers only when somebody remembers to run it. This file is the same claim living in the product's
own suites, so the next merge that adds a cap fails a test instead of quietly rewriting a ruling.

**Why the check is STRUCTURAL and not a text scan.** The module's docstring states the absence it is
meant to prove — "There is no size cap, no newest-K window and no 'prune above N' anywhere in this
module by design" — and it names ``MAX_CRL_ENTRIES`` while saying so. A grep over the file therefore
matches its own disclaimer and reports a cap on unchanged code; that is the defect the shell probe
worked around by cutting everything before the first import line. Reading the AST instead removes
the workaround: a docstring is a ``Constant``, never a ``Name``, a ``Slice`` or a ``Call``, so the
scan below is blind to prose by construction. ``test_a_cap_described_only_in_prose_is_not_a_hit`` is
the paired control that says so out loud rather than assuming it.

**What counts as a cap here**, on the population path only (the functions that can add, drop, filter
or rewrite an entry — derived by call-graph from ``append`` and ``_rewrite``, never hard-coded, and
``test_the_population_path_is_what_it_claims_to_be`` is the guard that the derivation still reaches
the code it is supposed to reach):

* a positional window — any ``[a:b]`` subscript, which is how newest-K is written;
* a bounded container or trimmer — ``deque(maxlen=)``, ``islice``, ``nlargest``/``nsmallest``,
  ``.pop``/``.remove``/``.truncate``, a SQLAlchemy ``.limit(``/``.offset(``, a SQL ``LIMIT`` clause;
* a count comparison — an ordering test involving ``len(...)``, or one against an integer literal of
  two digits or more (the two benign ``len() == len()`` short-circuits in the module are equalities,
  not bounds, and stay untouched);
* a count-bound NAME — any identifier, parameter or attribute in the cap vocabulary, and any
  module-level constant in it, since a constant is where a cap is defined before it is used;
* a second removal trigger — every function that replaces the record file must filter survivors on
  ``not_after`` and on nothing else, one conjunct at a time.

**Both arms carry their own negative.** The structural arm is run against injected cap shapes, each
of which must be named (``test_the_scan_names_every_injected_cap_shape``). The behavioral arm — 1001
still-valid entries through one read-path prune tick, oldest first — is run against a spliced copy of
THIS module's own source in the cell's tmp dir, imported as a second module object, so the same
assertion that passes on the product source is shown FAILING on a product source that carries
``survivors = survivors[-MAX_RECORD_ENTRIES:]``. The injection is a copy; no product file is touched
and no cap exists on any face the customer gets.

Real SQLite-free harness: the record is a file, and the shipped per-cell record directory from
``conftest.py`` is the only fixture used. All datetimes are offset-aware UTC (root §13).
"""

from __future__ import annotations

import ast
import importlib.util
import inspect
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from server import revocation_record

RECORD_SOURCE = inspect.getsource(revocation_record)


@pytest.fixture()
def record():
    """The cell's own record directory, installed by the suite's autouse fixture (#751).

    Resolved through the module rather than invented here, and the module state is reset, because a
    cached read from another cell would otherwise answer this one. Same helper shape as
    ``test_durable_revocation_record_751.py:120``.
    """
    dir_path, _timeout = revocation_record.settings(None)
    revocation_record.reset()
    revocation_record.reset_refusal_latch()
    assert dir_path is not None, "the suite fixture did not install a record directory"
    return Path(dir_path)


#: One entry more than the served CRL's presentation cap (``routes/executors.py``
#: ``MAX_CRL_ENTRIES``), so a cap borrowed from that artifact trips the behavioral arm too. The cap
#: being tested against is a PRESENTATION limit on a different artifact — reading it as a record
#: limit is the defect iid 688 is open for.
POPULATION = 1001

#: The first serial appended, and the first casualty of a newest-K window. Kept as a name because the
#: sentence in the failure message is the whole point of the cell.
OLDEST_SERIAL = format(0, "016x")

LIVE_ISO = (datetime.now(UTC) + timedelta(days=400)).isoformat()
DEAD_ISO = (datetime.now(UTC) - timedelta(days=1)).isoformat()

#: The cap vocabulary — the shell probe's own arms, kept identical so the two instruments cannot
#: disagree about what a cap is named like: a ``MAX_`` bound, a ``_CAP``/``_LIMIT``/``_MAX_ENTRIES``/
#: ``_ENTR_LIMIT`` suffix, ``prune_above``, or ``newest``. Matched against IDENTIFIERS only — never
#: against a string (so the module's own disclaimer cannot trip it) and never against a bare
#: ``ENTRIES`` / ``COUNT`` / ``KEEP`` token, which would flag ``entries`` and ``_live_entries``.
_BOUND_NAME = re.compile(
    r"MAX_[A-Z0-9_]*(CAP|LIMIT|SIZE|LEN|ENTR|COUNT|KEEP|WINDOW|ENTRIES)"
    r"|_(CAP|LIMIT|MAX_ENTRIES|ENTR_LIMIT|KEEP_LIMIT|WINDOW|THRESHOLD)\b"
    r"|prune_above|newest",
    re.IGNORECASE,
)

#: Call names that mean "throw part of the population away".
_TRIMMERS = frozenset({"pop", "remove", "truncate", "limit", "offset", "islice", "nlargest", "nsmallest"})

#: A SQL ``LIMIT``/``TOP n`` inside these calls is a cap on the read, wherever the rows come from.
_SQL_CALLS = frozenset({"text", "execute", "scalar", "scalars", "query"})

_SQL_LIMIT = re.compile(r"\b(LIMIT|TOP)\b", re.IGNORECASE)


# ---------------------------------------------------------------------------
# the instrument
# ---------------------------------------------------------------------------


def _module_functions(tree: ast.Module) -> dict[str, ast.FunctionDef]:
    return {n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}


def _call_names(func: ast.FunctionDef) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(func):
        if isinstance(node, ast.Call):
            names.add(getattr(node.func, "id", None) or getattr(node.func, "attr", None) or "")
    return names


def _population_path(tree: ast.Module) -> set[str]:
    """Every module function that can reach an entry: add one, drop one, or replace the file.

    Derived, not declared. The seeds are the two functions that actually touch the record —
    ``append`` (the only writer of a new entry) and ``_rewrite`` (the only writer of the whole file)
    — and the set closes over both directions, so a reader that filters the population is in it
    whether or not anyone remembered to list it. A cap in a function nobody thought to name is
    therefore still in scope, which is the reason this is not a tuple of literals.
    """
    funcs = _module_functions(tree)
    forward = {name: _call_names(node) for name, node in funcs.items()}
    backward: dict[str, set[str]] = {name: set() for name in funcs}
    for caller, callees in forward.items():
        for callee in callees:
            if callee in backward:
                backward[callee].add(caller)

    path: set[str] = set()
    pending = [name for name in ("append", "_rewrite") if name in funcs]
    while pending:
        name = pending.pop()
        if name in path:
            continue
        path.add(name)
        pending.extend(forward.get(name, ()))
        pending.extend(backward.get(name, ()))
    return path


def _conjuncts(test: ast.expr) -> list[ast.expr]:
    """One filter split on ``and``/``or``, because a second removal trigger hides as a conjunct."""
    if isinstance(test, ast.BoolOp):
        out: list[ast.expr] = []
        for value in test.values:
            out.extend(_conjuncts(value))
        return out
    return [test]


def _len_bound_operand(node: ast.expr) -> bool:
    """Is this the right-hand side of a ``len(...) > BOUND`` test? A name, not a literal."""
    if not isinstance(node, (ast.Name, ast.Attribute)):
        return False
    return _is_bound_name(getattr(node, "id", None) or getattr(node, "attr", None) or "")


def _sql_bound(node: ast.expr) -> bool:
    """A SQL ``LIMIT``/``TOP`` clause carried as a string argument (the SQLAlchemy ``text()`` form)."""
    return isinstance(node, ast.Constant) and isinstance(node.value, str) and bool(_SQL_LIMIT.search(node.value))


def _is_bound_name(value: str) -> bool:
    return bool(value) and bool(_BOUND_NAME.search(value))


def _references_expiry(expr: ast.expr) -> bool:
    """Does this one conjunct test an expiry? By the field name — the record has no other clock."""
    for node in ast.walk(expr):
        label = getattr(node, "id", None) or getattr(node, "attr", None)
        if label is None and isinstance(node, ast.Constant) and isinstance(node.value, str):
            label = node.value
        if isinstance(label, str) and re.search(r"not_after|notAfter", label):
            return True
    return False


def cap_shapes(source: str, *, scope: str = "path") -> list[str]:
    """Every count-based retention shape in ``source``. Empty list means no cap.

    ``scope="path"`` judges the population path; ``scope="module"`` judges every function in the
    source (used by the injected shapes, which are single functions and need to be seen).
    """
    tree = ast.parse(source)
    path = _population_path(tree)
    hits: list[str] = []

    def take(node: ast.AST, arm: str, detail: str = "") -> None:
        hits.append(f"{arm}@{getattr(node, 'lineno', 0)} {detail}".strip())

    def judges(func: ast.FunctionDef) -> bool:
        if scope == "module":
            return True
        # A spliced one-function snippet has no seeds, so nothing is on the path; judge it anyway.
        return not path or func.name in path

    for func in _module_functions(tree).values():
        if not judges(func):
            continue
        for node in ast.walk(func):
            if isinstance(node, ast.Slice):
                take(node, "window-slice")
            elif isinstance(node, ast.Delete):
                take(node, "delete")
            elif isinstance(node, ast.Compare):
                for op, comp in zip(node.ops, node.comparators, strict=True):
                    if not isinstance(op, (ast.Lt, ast.LtE, ast.Gt, ast.GtE)):
                        continue
                    rendered = ast.unparse(node)
                    if isinstance(comp, ast.Constant) and isinstance(comp.value, int) and abs(comp.value) >= 10:
                        take(node, "int-threshold", rendered)
                    if "len(" in rendered and _len_bound_operand(comp):
                        take(node, "len-vs-bound", rendered)
            elif isinstance(node, ast.Call):
                callee = getattr(node.func, "attr", None) or getattr(node.func, "id", None) or ""
                if callee in _TRIMMERS:
                    take(node, f"trimmer:{callee}")
                if callee in _SQL_CALLS:
                    for arg in node.args:
                        if _sql_bound(arg):
                            take(node, "sql-limit")
                for kw in node.keywords:
                    if kw.arg == "maxlen":
                        take(node, "deque-maxlen")
            elif isinstance(node, ast.keyword) and _is_bound_name(node.arg or ""):
                take(node, "bound-kwarg", node.arg or "")
            elif isinstance(node, ast.arg) and _is_bound_name(node.arg):
                take(node, "bound-param", node.arg)
            elif isinstance(node, ast.Name) and _is_bound_name(node.id):
                take(node, "bound-name", node.id)
            elif isinstance(node, ast.Attribute) and _is_bound_name(node.attr):
                take(node, "bound-attr", node.attr)

    # A module-level constant is where a cap gets DEFINED, and it is checked in either scope.
    for node in tree.body:
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, ast.AnnAssign):
            targets = [node.target]
        else:
            targets = []
        for target in targets:
            label = getattr(target, "id", None)
            if label and _is_bound_name(label):
                hits.append(f"bound-constant@{node.lineno} {label}")
    return hits


def removal_triggers(source: str) -> list[str]:
    """Every way this module can take an entry away. Anything but expiry is a finding."""
    tree = ast.parse(source)
    funcs = _module_functions(tree)
    writers = {name for name, func in funcs.items() if "_rewrite" in _call_names(func)}
    findings: list[str] = []
    if not writers:
        return ["no-rewrite-caller@0 the record file has no writer in this source"]
    if len(writers) > 1:
        findings.append(f"second-removal-path@0 {sorted(writers)} replace the record file")
    for name in sorted(writers):
        comps = [
            n
            for n in ast.walk(funcs[name])
            if isinstance(n, (ast.ListComp, ast.SetComp, ast.GeneratorExp)) and any(g.ifs for g in n.generators)
        ]
        if not comps:
            findings.append(f"no-survivor-filter@{funcs[name].lineno} {name} rewrites the record unfiltered")
            continue
        for comp in comps:
            for clause in [i for g in comp.generators for i in g.ifs]:
                for part in _conjuncts(clause):
                    if not _references_expiry(part):
                        findings.append(f"non-expiry-test@{getattr(part, 'lineno', 0)} {name} `{ast.unparse(part)}`")
    return findings


# ---------------------------------------------------------------------------
# arm 1 — the product source carries no cap
# ---------------------------------------------------------------------------


def test_the_record_module_carries_no_cap_shape() -> None:
    """`R-3169` cl.4 keeps its expiry form: nothing count-based reaches the record's population."""
    hits = cap_shapes(RECORD_SOURCE)
    assert not hits, (
        "the durable revocation record now carries a count-based retention shape. `R-3189` cl.3: "
        "`R-3169` clause 4 REVERTS to its literal cap-pressure form and `R-3169` re-gates. Report it "
        "— do not edit this cell. hits: " + "; ".join(hits)
    )


def test_the_only_removal_trigger_is_expiry() -> None:
    """The record's one removal path filters on ``not_after``, one conjunct at a time."""
    findings = removal_triggers(RECORD_SOURCE)
    assert not findings, "the durable record learned a removal trigger that is not expiry: " + "; ".join(findings)


def test_the_population_path_is_what_it_claims_to_be() -> None:
    """The scope derivation must still reach the code it is supposed to judge.

    Without this cell the pass above could be an empty set: if ``append`` or ``_rewrite`` were
    renamed, the path would shrink, the scan would find nothing, and the tripwire would report a
    clean record while being blind to it. A guard that cannot fail is not a guard.
    """
    path = _population_path(ast.parse(RECORD_SOURCE))
    for expected in ("append", "_rewrite", "_prune_expired", "_live_entries", "_read_lines", "record_revocation"):
        assert expected in path, f"the cap scan no longer reaches {expected}; path={sorted(path)}"

    # And the scan is not vacuous: the wider module scope, which judges every function and not only
    # the ones on the path, still finds nothing. A difference between the two would mean a cap-shaped
    # name is sitting just outside the derived path, and the pass above would be a scope artifact.
    assert cap_shapes(RECORD_SOURCE, scope="module") == []


def test_the_record_holds_a_thousand_and_one_live_entries_through_a_prune_tick(record) -> None:
    """The behavioral half: under cap pressure the OLDEST still-valid entry is the one that dies.

    1001 serials, all inside validity, one read — which is the tick that prunes. The population must
    come back whole, the oldest serial (first casualty of any newest-K window) must still refuse, and
    the file itself must not have shrunk, because a population that survives while the record is
    rewritten shorter is the same defect with a delayed fuse.
    """
    for i in range(POPULATION):
        revocation_record.append(record, format(i, "016x"), not_after=LIVE_ISO)

    serials = revocation_record.revoked_serials(record, now=datetime.now(UTC))
    assert len(serials) == POPULATION, f"{POPULATION - len(serials)} entries lost under cap pressure"
    assert serials[0] == OLDEST_SERIAL, "the oldest still-valid entry was dropped — that is newest-K"
    assert revocation_record.is_revoked(record, OLDEST_SERIAL, now=datetime.now(UTC))

    lines = (record / revocation_record.RECORD_FILE_NAME).read_text(encoding="utf-8").splitlines()
    assert len(lines) == POPULATION, f"the record on disk shrank to {len(lines)} under cap pressure"


def test_expiry_still_removes_and_a_live_entry_stays(record) -> None:
    """The pairing that keeps the cell above from passing by never pruning anything.

    An instrument that reports "nothing was removed" is indistinguishable from one that reports
    "nothing can be removed" unless a dead entry is shown leaving. So: one dead serial, one live
    serial, and the dead one is gone from the file while the live one stays.
    """
    revocation_record.append(record, "00000000dead0001", not_after=DEAD_ISO)
    revocation_record.append(record, "00000000beef0002", not_after=LIVE_ISO)

    serials = revocation_record.revoked_serials(record, now=datetime.now(UTC))
    assert serials == ["00000000beef0002"], f"expiry is not the only removal shape anymore: {serials}"
    lines = (record / revocation_record.RECORD_FILE_NAME).read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1, lines


# ---------------------------------------------------------------------------
# arm 2 — the paired negatives: the instrument must answer RED
# ---------------------------------------------------------------------------

#: The cap, in the shape it would actually arrive in: a constant and a newest-K slice on the
#: survivor list, inside the module's own filter.
_CAP_NEEDLE = '    survivors = [e for e in entries if e["_not_after"] > now]\n'
_CAP_REPLACEMENT = _CAP_NEEDLE + "    survivors = survivors[-MAX_RECORD_ENTRIES:]  # injected newest-K, never shipped\n"
_CAP_CONSTANT = "MAX_RECORD_ENTRIES = 1000\n"

_INJECTED = {
    "newest-k-slice": (
        (
            "def _prune_expired(entries, *, now, path):\n"
            "    survivors = [e for e in entries if e['_not_after'] > now][:1000]\n"
            "    _rewrite(path, survivors)\n"
        ),
        {"window-slice"},
    ),
    "bounded-container": (
        ("def _live(entries):\n" "    from collections import deque\n" "    return list(deque(entries, maxlen=100))\n"),
        {"deque-maxlen"},
    ),
    "islice-window": (
        ("def _live(entries):\n" "    import itertools\n" "    return list(itertools.islice(entries, 1000))\n"),
        {"trimmer:islice"},
    ),
    "count-comparison": (
        (
            "def _prune_expired(entries, *, now, path):\n"
            "    survivors = entries\n"
            "    if len(entries) > 500:\n"
            "        survivors = entries[-500:]\n"
            "    _rewrite(path, survivors)\n"
        ),
        {"int-threshold", "window-slice"},
    ),
    "len-against-a-named-bound": (
        (
            "MAX_RECORD_COUNT = 900\n\n"
            "def _prune_expired(entries, *, now, path):\n"
            "    survivors = entries\n"
            "    if len(entries) > MAX_RECORD_COUNT:\n"
            "        survivors = entries[-MAX_RECORD_COUNT:]\n"
            "    _rewrite(path, survivors)\n"
        ),
        {"len-vs-bound", "bound-name", "window-slice", "bound-constant"},
    ),
    "sql-limit": (
        (
            "def _read_lines(conn):\n"
            "    return conn.execute(text('SELECT serial FROM revocations LIMIT 1000')).fetchall()\n"
        ),
        {"sql-limit"},
    ),
    "bound-parameter": (
        ("def _prune_expired(entries, *, now, path, max_entries=1000):\n" "    _rewrite(path, entries)\n"),
        {"bound-param"},
    ),
    "second-removal-path": (
        (
            "def _rewrite(path, body):\n"
            "    pass\n\n"
            "def _prune_expired(entries, *, now, path):\n"
            "    survivors = [e for e in entries if e['_not_after'] > now]\n"
            "    _rewrite(path, survivors)\n\n"
            "def _flush_old(entries, path):\n"
            "    _rewrite(path, entries[1:])\n"
        ),
        {"second-removal-path", "window-slice"},
    ),
    "non-expiry-conjunct": (
        (
            "def _rewrite(path, body):\n"
            "    pass\n\n"
            "def _prune_expired(entries, *, now, path):\n"
            "    survivors = [e for e in entries if e['_not_after'] > now and e['revoked_at'] > now]\n"
            "    _rewrite(path, survivors)\n"
        ),
        {"non-expiry-test"},
    ),
}


@pytest.mark.parametrize("shape", sorted(_INJECTED))
def test_the_scan_names_every_injected_cap_shape(shape: str) -> None:
    """Root §2, the paired negative: of the shapes a cap can take, each one IS rejected.

    This cell is the evidence that the pass above means something. A scan that reports nothing on
    the product and nothing on an injected newest-K window is not a clean record, it is a broken
    probe — exactly the vacuous gate root §2 refuses.
    """
    source, expected = _INJECTED[shape]
    found = {h.split("@")[0] for h in cap_shapes(source, scope="module")}
    found |= {f.split("@")[0] for f in removal_triggers(source)}
    missing = expected - found
    assert not missing, f"the tripwire is blind to {shape}: {sorted(missing)} not reported ({sorted(found)})"


def test_a_cap_described_only_in_prose_is_not_a_hit() -> None:
    """The control that makes this a structural instrument and not a grep.

    The shipped module docstring SAYS "no size cap, no newest-K window and no 'prune above N'" and
    names ``MAX_CRL_ENTRIES`` while denying it. A text scan matches that and reports a cap on
    unchanged code — the trap the shell probe had to cut around. So the same source, prose and all,
    must answer clean, and a source whose ONLY cap-shaped word is inside a string must too.
    """
    assert cap_shapes(RECORD_SOURCE) == []
    prose_only = (
        '"""There is no size cap, no newest-K window and no prune above N, and no MAX_RECORD_ENTRIES."""\n'
        "RECORD_NOTE = 'MAX_RECORD_ENTRIES is named in this string only'\n\n"
        "def _prune_expired(entries, *, now, path):\n"
        "    # MAX_RECORD_ENTRIES would be a cap if it existed\n"
        '    return [e for e in entries if e["_not_after"] > now]\n'
    )
    # Every cap-shaped word in that source is inside a docstring, a string value or a comment, and the
    # filter is the shipped expiry shape. Zero hits is the proof the scan reads structure: the shell
    # probe needed an awk cut to get this answer, and an AST needs none because prose is a Constant.
    assert cap_shapes(prose_only, scope="module") == [], cap_shapes(prose_only, scope="module")
    # ``removal_triggers`` answers "no-rewrite-caller" on a seedless snippet — that is its own claim
    # about a WHOLE module, and the shipped-source cell above is where it is made properly.


def test_the_injected_cap_is_shown_red_by_the_behavioral_cell_too(tmp_path, record) -> None:
    """The other negative: the 1001-entry claim is proven to FAIL on a capped build.

    Splices a newest-K window into this module's own source, imports the copy as a second module
    object (its relative import resolves through ``server``), and drives the same population through
    it. The capped copy loses the OLDEST entries and rewrites the file shorter, so the assertion
    that holds above would have failed here — which is what makes it a check.

    The copy lives in ``tmp_path`` and is never imported by the product; no product file is spliced.
    """
    if _CAP_NEEDLE not in RECORD_SOURCE:
        pytest.fail("the needle this negative injects into is gone from the module — re-derive it, do not skip")
    capped_source = RECORD_SOURCE.replace(_CAP_NEEDLE, _CAP_REPLACEMENT, 1).replace(
        "RECORD_FILE_NAME = ", _CAP_CONSTANT + "RECORD_FILE_NAME = ", 1
    )
    assert "MAX_RECORD_ENTRIES" in capped_source
    capped_path = tmp_path / "revocation_record_capped.py"
    capped_path.write_text(capped_source, encoding="utf-8")

    spec = importlib.util.spec_from_file_location("server._f3_capped_record", capped_path)
    assert spec is not None and spec.loader is not None
    capped = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(capped)  # __package__ resolves `from .revocation_read import ...`

    for i in range(POPULATION):
        capped.append(str(record), format(i, "016x"), not_after=LIVE_ISO)

    serials = capped.revoked_serials(str(record), now=datetime.now(UTC))
    assert len(serials) == 1000, f"the injected cap did not bite: {len(serials)} of {POPULATION} survived"
    assert OLDEST_SERIAL not in serials, "a newest-K window that keeps the oldest entry is not a window"

    lines = (record / revocation_record.RECORD_FILE_NAME).read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1000, f"the capped copy shrank the file to {len(lines)} lines"


def test_the_tripwire_reds_on_a_cap_added_to_the_product_source_not_only_on_a_snippet() -> None:
    """The splice arm: the scan reads the WHOLE capped module, seeds and all.

    A one-function snippet has no ``_rewrite``/``append`` seeds, so it is judged in ``module`` scope.
    This cell proves the narrower default ``path`` scope still sees the cap when it sits inside a
    real population path — the shape a merge would actually take — and that the same instrument
    reports nothing on the unspliced face beside it. A one-sided test ("it fired!") would also fire
    on a probe that always reports something.
    """
    capped_source = RECORD_SOURCE.replace(_CAP_NEEDLE, _CAP_REPLACEMENT, 1).replace(
        "RECORD_FILE_NAME = ", _CAP_CONSTANT + "RECORD_FILE_NAME = ", 1
    )
    clean = cap_shapes(RECORD_SOURCE)
    capped = cap_shapes(capped_source)
    assert clean == [], f"the base is not clean, so the comparison proves nothing: {clean}"
    arms = {h.split("@")[0] for h in capped}
    assert any("window-slice" in arm for arm in arms), f"the newest-K slice was invisible: {capped}"
    assert any("bound-name" in arm for arm in arms), f"the cap constant was invisible: {capped}"
    assert any("bound-constant" in arm for arm in arms), f"the module-level bound was invisible: {capped}"
