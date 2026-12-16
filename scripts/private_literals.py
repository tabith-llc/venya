# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""THE one vocabulary of private identifiers, the surface that carries them, and
the fixtures that prove the vocabulary can fire.

Written once (ticket #689, leg 298) inside
``packages/executor/tests/test_installer_no_private_literals.py`` and pulled out here
by #702 (leg 306) because a SECOND consumer arrived — ``scripts/pre_tag_scrub.py``,
the executable pre-commit/pre-tag guard. Two pattern sets for one rule is how
vocabulary drifts, and the drift is not hypothetical: the 2026-10 sweep applied the
IP rule and shipped the site names. Both consumers import THIS module, and each suite
carries a cell asserting they loaded the same objects.

**This file is the only place in the repo that writes the refused tokens, plus the
pytest interlock that already did** — which is why those two names are the whole
exclusion list (``VOCABULARY_BEARERS``, exact filenames, no directory, no glob, no
prefix). The guard's fixtures live HERE rather than in the test files so that adding
negative coverage never grows the exclusion list and never puts another private token
in an ordinary source file.

The standing constraint is *"no subnets, agent names, personal info in venya
code, must be completely site-agnostic."* These classes answer it:

* ``rfc1918-address`` — a private-range literal. The original defect: the executor
  installer once seeded the dev-fleet subnet into every customer's egress allowlist.
* ``dev-hostname`` — a development or estate HOST NAME. The IP regex was structurally
  blind to this class, and that blindness is why a sweep "cleaned the guard" while
  shipping the hostnames.
* ``fleet-hostname`` — the dev-fleet GUEST shape ``venya-<role>-<N>`` (#716): a SHAPE,
  not a list, because ``dev-hostname`` enumerates names and cannot see a guest that did
  not exist when the list was written. The two documented example identities the product
  carries as contract values (``venya-exec-1``, ``venya-core-1``) are sanctioned in
  ``SANCTIONED_EXAMPLES``; every other guest of the shape matches.
* ``serve-origin`` — the address a service answers on, in the two shapes the hostname and
  address classes cannot see together: a wildcard-DNS name (``*.xip.io`` and its two
  siblings — a resolver that turns the NAME into an address, so it is an address wearing a
  label) and a private-range address carrying a ``:port``. Use ``<core-host>:<port>``, or an
  RFC 5737 documentation range.
* ``overlay-network`` — the estate's virtual-network name. Use ``<overlay-network>``: the
  deployed name identifies a topology the customer has no part in.
* ``operator-identity`` — a personal local part before ``@``, in any domain. The
  sanctioned fixture forms (``admin@example.com``, ``admin-bot@workstation``) are NOT
  matched, so the guard does not eat its own replacement.
* ``workspace-path`` — a developer workspace mount. Deliberately scoped to three
  private mounts plus the volume label, NOT to "any absolute path":
  ``/tmp/tabichat/…`` is the sanctioned fleet scratch root, and a guard that refused it
  would block its own test harness.
* ``unreachable-issue-ref`` — a ``#<digits>`` ticket cite, which does not resolve for a
  reader of the shipped docs. This one is scoped to the shipped Markdown surface by
  ``SHIPPED_MD_ONLY`` and is grandfathered file-by-file by ``SHIPPED_REFS_BASELINE``;
  read both before widening anything.

Three more live in ``PRIVATE_CLASSES`` with their boundary reasoning beside each pattern:
``bare-operator-name`` (the local part with no ``@`` after it), ``lane-identity`` (the seat
roster) and ``owner-attribution`` (an attribution phrased as a fiat). The table is the
census — eleven entries — and ``test_pre_tag_scrub_702.py::TestClassNameSetIsPinned`` holds
those eleven names literally, so removing one reddens instead of shrinking the parameter
list of the detection cells.

BOUNDARY LAW, because an unbounded word class eats ordinary prose. Each name is
guarded on both sides: ``(?<![\\w-])`` so a longer word does not CONTAIN it, and
``(?![\\w])`` — NOT ``(?![\\w-])`` — so the shipped relay CN shape ``<host>-relay``
still matches. That asymmetry is load-bearing and ``DETECTION_FIXTURES`` pins both
directions: ``core-1-relay`` greens as the sanctioned example, ``idahox`` greens as a
lookalike, and a real ``idaho-relay`` reds.

RESIDUAL, NAMED NOT BURIED (recorded here, not a defect to fix here): this file
names the hostnames it refuses, it is tracked, and tracked files ship in the release
bundle. A guard cannot refuse what it cannot name, so the tokens appear in the
artifact as REFUSED TERMS in a pattern table — a different exposure from #689, where
they identified live infrastructure inside customer-facing docs and product source. If
the tokens were wanted absent from the bundle as well, the act is to ship the
vocabulary as a build-time-only file, which is a packaging change outside this leg's
bar; the option is recorded in the leg report rather than taken.
"""

from __future__ import annotations

import re
from pathlib import Path

# --------------------------------------------------------------------------
# The classes
# --------------------------------------------------------------------------

#: The private-range alternation, spelled ONCE and composed into both patterns that use
#: it: ``RFC1918`` judges the bare literal, ``SERVE_ORIGIN`` the same range wearing a port.
#: A second copy of these three arms would be the drift this module exists to prevent.
RFC1918_SRC = (
    r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}" r"|192\.168\.\d{1,3}\.\d{1,3}" r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
)

#: Any RFC1918 literal (superset of the dev-topology 10.27.27.x / 10.27.28.x
#: ranges). Lookarounds keep version strings and longer numerics out.
RFC1918 = re.compile(rf"(?<![\d.])(?:{RFC1918_SRC})(?![\d.])")

#: Development / estate host names. See BOUNDARY LAW in the module docstring.
DEV_HOSTNAME = re.compile(r"(?<![\w-])(?:montana|idaho|wyoming|colorado|utah|texas|venya-test-workstation)(?![\w])")

#: The dev-fleet GUEST shape ``venya-<role>-<N>`` — a SHAPE, not a list (#716).
#: ``DEV_HOSTNAME`` enumerates estate names, so the next guest (``venya-exec-6``) was
#: invisible again; a shape matches any digit-suffixed guest, named or not yet built.
#:
#: The AC2 disposition, stated: the two documented EXAMPLE identities the product itself
#: carries stay green — ``venya-exec-1`` is the installer's contract default for
#: ``VENYA_EXECUTOR_ID``, and ``venya-core-1`` is the example identity the shipped help
#: text and the sanctioned ``ssh bot@venya-core-1`` form carry. Both live in
#: ``SANCTIONED_EXAMPLES``, and the ``(?!1\b)`` arms below ARE the exclusion: they hold
#: the sanctioned ``-1`` names out of the shape and nothing else, so every other guest of
#: the shape matches — including multi-digit runs (``venya-core-10``) and guests that do
#: not exist yet. A guard that reddens the product's own vocabulary is a guard that gets
#: switched off.
#:
#: Boundary law as ``DEV_HOSTNAME``: the relay CN suffix keeps matching through the guest
#: name (``venya-exec-2-relay`` reddens), and a name inside a longer word does not
#: (``xvenya-core-3`` stays green — pinned in ``LOOKALIKE_EXAMPLES``).
FLEET_HOSTNAME = re.compile(r"(?<![\w-])venya-(?:core-(?!1\b)\d+|exec-(?!1\b)\d+|target-\d+)(?![\w])")

#: The wildcard-DNS suffixes that turn a hostname into an address at the resolver. A name
#: of this shape is not a name: the resolver answers with whatever address the label spells,
#: so ``core.xip.io`` is a private host wearing a public-looking label. ``DEV_HOSTNAME`` is
#: an ENUMERATED list of estate names and cannot see a domain that did not exist when it
#: was written — measured at leg 2300, a file holding a wildcard-DNS host, a port-bearing
#: private address and the network name below reported ONE hit between them.
WILDCARD_DNS_SUFFIXES: tuple[str, ...] = ("xip", "nip", "sslip")

#: Where a service answers, in the two shapes neither of the classes above can see alone:
#: a wildcard-DNS host, or a private-range address carrying a ``:port`` (the port is the
#: half that says "this is a service endpoint", and the address alone is already refused).
#:
#: The hostname arm keys on the literal ``.<suffix>.io`` and requires a label character
#: before the dot, rather than matching a run of labels up to it. Same strings match, and
#: it is measurably cheaper on a surface this guard re-reads on every commit: the run-of-
#: labels form backtracks over every line that does not end in a wildcard suffix (0.75s
#: against 0.44s over one 298k-line tree, measured at leg 2300 with both patterns).
SERVE_ORIGIN = re.compile(
    rf"(?<=[\w-])\.(?:{'|'.join(WILDCARD_DNS_SUFFIXES)})\.io\b" rf"|(?<![\d.])(?:{RFC1918_SRC}):[0-9]{{1,5}}\b"
)

#: The estate's virtual-network name. A boundary law of its own: ``venya-network`` and
#: ``venya-netdump`` are other words and stay green, while ``venya-net.xml`` — the deployed
#: network's own config file — is refused, because a ``.`` is not part of a name.
OVERLAY_NETWORK = re.compile(r"(?<![\w-])venya-net(?![\w-])")

#: The operator's local parts, in ONE place. The rule is that a test file
#: carries no operator identity, and this module is the guard's own vocabulary bearer — it must
#: keep the words in order to refuse them. So the names live HERE, once, and both the detection
#: pattern and the self-test fixture are BUILT from this tuple. That is composition in one place
#: with a reason, not a hand-mangled string split across the file: a reader who sees `"dus" + "ty"`
#: somewhere is looking at obfuscation, and this is not that.
OPERATOR_LOCAL_PARTS: tuple[str, ...] = ("dust", "dusty", "dustin")

#: A personal local part before ``@``. Domain-agnostic on purpose: the local part IS
#: the identity, and re-homing it to another domain does not un-name it.
OPERATOR_IDENTITY = re.compile(rf"(?<![\w.-])(?:{'|'.join(OPERATOR_LOCAL_PARTS)})@")

#: A developer workspace mount. Three mounts + the volume label, not "any absolute
#: path" — see the module docstring.
WORKSPACE_PATH = re.compile(r"/(?:media/dust|home/dust|home/opencode)\b|dust-ext1")

#: The operator local part WITHOUT the ``@``. This is the named hole: the
#: ``operator-identity`` class needs an ``@`` right after the name, so a test that writes
#: ``user_id="dusty"`` — no domain anywhere — was invisible to it. Same path discipline as
#: LANE_IDENTITY below: ``dust/venya-installer.git`` and ``/media/dust`` are a repo remote and a
#: mount, and ``workspace-path`` already owns the mount, so neither reddens here.
BARE_OPERATOR_NAME = re.compile(rf"(?<![\w./-])(?:{'|'.join(OPERATOR_LOCAL_PARTS)})(?![\w./-])")

#: The lane roster. Whole-surface, like the other classes, because the scope
#: is that agent names are out of venya-dev and not merely out of test files.
#: ``checker`` is DELIBERATELY ABSENT. It is a lane nick AND an ordinary word in this tree: the
#: shipped source binds ``checker = require_role("auditor")`` as a variable
#: (``packages/server/tests/test_dependencies.py:277``, asserted on ``:278``) and two files say
#: "the SAME approved element checker #537 ships" meaning a validator, not a seat. A word-boundary
#: pattern cannot tell those apart, so including it reddens real code — and a guard that reddens
#: correct code gets switched off, which is the failure this file keeps re-learning. The sweep
#: still rewrote the three places where ``checker`` meant the seat; only the class is narrower.
#: ``lead`` is absent for the same reason: it is an ordinary noun in English prose.
LANE_IDENTITY = re.compile(r"(?<![\w./-])(?:flash[1-7]|ultra|wren|clerk|courier|steward|librarian)(?![\w./-])")

#: An issue reference that a reader of the shipped documentation cannot resolve: ``#`` +
#: two to four digits, bounded so ordinary Markdown prose survives. The lookbehind keeps
#: a heading anchor (``## 5``) and an intra-word ``x#565`` out; the lookahead caps the
#: digit run — a six- or nine-digit hex colour is not a cite — and stops at ``-``, so an
#: in-page anchor ``(#12-setting-up)`` stays green.
#:
#: A ``-`` BEFORE the hash is not excluded, and that is a correction rather than a
#: widening. The first shipped form of this class carried ``-`` in the lookbehind and
#: three real cites walked past it: ``post-#587 build at the time of writing``
#: (``docs/UPGRADE.md:143``), ``hand-copied pre-#601 leaf``
#: (``docs/cert-rotation-runbook.md:701``) and the ``pre-#`` cite at
#: ``docs/deployment-config.md:215``. A hyphen is how this project writes ``pre-#`` and
#: ``post-#`` in prose; refusing to see it made the guard's own green line report a
#: residual smaller than the page carries, while the lead's gate-row census (``CITE_CENSUS_ERE``
#: below) read three lines more. Pinned by ``ISSUE_REF_HYPHEN_POSITIVES``, and the two
#: forms that ARE noise behind a hyphen — ``pre-#release`` (``#`` + a letter) and
#: ``my-post-#1`` (one digit) — stay in ``ISSUE_REF_BOUNDARY_NEGATIVES``.
#:
#: Deliberately does NOT exclude ``)``: the dominant cite form in the changelog is
#: ``(#565)``, and a pattern that skips it reports green while protecting nothing.
UNREACHABLE_ISSUE_REF = re.compile(r"(?<![\w#])#[1-9][0-9]{1,3}(?![\w-])")

#: The lead's gate-row census predicate, translated into Python rather than copied: POSIX
#: ``[:alnum:]`` inside a Python bracket expression means "one of the literal characters
#: ``:alnum_/#``" and matches almost nothing — measured at leg 1636 it returns 0 on the very
#: file it was counted against, which is the trap the spec names. So ``[^[:alnum:]_/#]``
#: becomes ``(?<![A-Za-z0-9_/#])`` and the rest is kept as the row wrote it.
#:
#: This is a REPORTING instrument, never the enforcing one: ceilings, refusals and the
#: baseline are decided by ``UNREACHABLE_ISSUE_REF``. It exists because the two predicates
#: disagree at the edges (a four-digit run, or a hyphen after the digits), and a guard that
#: prints one number while a different instrument prints another teaches a reader to trust
#: whichever one they happened to see. ``scripts/pre_tag_scrub.py`` prints both.
CITE_CENSUS_ERE = re.compile(r"(?<![A-Za-z0-9_/#])#[0-9]{2,4}\b")

#: Loopback, as a REPORTING instrument and nothing else. ``127.0.0.0/8`` is not a private
#: identifier this rule refuses — that posture is the owner's word, and this class list is
#: not where it gets decided — but a green run that never mentions loopback cannot be told
#: apart from a green run that never looked. So the count prints beside every verdict and
#: refuses nothing. Same reason ``CITE_CENSUS_ERE`` lives here: one vocabulary home, and
#: the number a reviewer reads is produced by the module that owns the rule.
LOOPBACK_ADDRESS = re.compile(r"(?<![\w.])127\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![\d.])")


#:
#: Shipped text never names the person the product belongs to and never cites his decision
#: as the reason a rule exists — `R-3010`. The class fires on FIAT ATTRIBUTION (a ruling,
#: word, blessing, order or instruction attributed to him) and never on a role, a mode bit,
#: a grant or a stored value, so the vocabulary is ENUMERATED twice below rather than
#: matching `owner's <anything>`: the generic possessive is the shape that reddens
#: `the owner's row`, `the owner's session` and `the owner's uid`, and a guard that reddens
#: correct prose is a guard that gets switched off. A missed line is the smaller failure.
OWNER_FIAT_NOUNS: tuple[str, ...] = (
    "ruling",
    "rule",
    "ruled",
    "order",
    "ordered",
    "word",
    "call",
    "decision",
    "decided",
    "directive",
    "fiat",
    "mandate",
    "approval",
    "approve",
    "approved",
    "blessing",
    "blessed",
    "commission",
    "commissioned",
    "posture",
    "stance",
    "say",
    "says",
    "chose",
    "sentence",
    "condition",
    "option",
    "batch",
    "assessment",
    "reversal",
    "denial",
    "sign-off",
    "keystroke",
    "hand",
    "machine",
    "board",
    "window",
    "desk",
    "workstation",
    "terminal",
    "byte",
    "acceptance",
    "accepted",
    "bar",
    "plaintext",
    "scope",
    "standing",
    "eye",
    "caveat",
    "naming",
    "reading",
    "boundary",
    "split",
    "plan",
    "pin",
    "pinned",
    "retained",
    "require",
    "required",
    "ask",
    "asked",
    "named",
    "want",
    "wants",
    "reworded",
    "picked",
    "declined",
    "barred",
    "withdrew",
    "scheduled",
    "ok",
    "okay",
    "gated",
    "present",
    "sitting",
    "extension",
    "wording",
    "rider",
    "part",
    "constraint",
    "exact",
)

#: The verbs that appear after the bare article — `the owner pinned`, `the owner ruled`.
#: `did`, `does` and `never` are deliberately absent: `the owner does not have the bit` is
#: filesystem prose, and the one real line that shape would have caught is already covered
#: by the noun list beside it. Past tense is the safe dress for a refusal: `deny` is NOT in
#: the noun list, because `cross-owner deny` names a relationship between two roles and the
#: bare bigram would redden it; the person-shaped forms stay covered by this list and by
#: `owner-denied` in the pattern below.
OWNER_FIAT_VERBS: tuple[str, ...] = (
    "rules",
    "ruled",
    "withdrew",
    "scheduled",
    "picked",
    "declined",
    "barred",
    "approved",
    "ran",
    "runs",
    "gave",
    "said",
    "asked",
    "named",
    "wants",
    "holds",
    "held",
    "retained",
    "pinned",
    "required",
    "reworded",
    "denied",
)

#: The subset that names a DECISION and nothing else, for the one shape where his citation
#: sits between the possessive and the noun (`the owner's RF-2 ruling`, `the owner's #442
#: posture`). The wider list above cannot be used here: with an intervening word in play it
#: reads `the owner's meta byte-identical` and `two owners may hold the same key` as
#: attributions, and both are shipped text that is correct as it stands.
OWNER_FIAT_DECISIONS: tuple[str, ...] = (
    "ruling",
    "rule",
    "order",
    "word",
    "call",
    "decision",
    "directive",
    "fiat",
    "mandate",
    "approval",
    "approved",
    "blessing",
    "commission",
    "posture",
    "stance",
    "sentence",
    "condition",
    "option",
    "batch",
    "assessment",
    "reversal",
    "denial",
    "acceptance",
    "accepted",
    "plan",
    "scope",
    "standing",
    "wording",
    "extension",
    "constraint",
    "boundary",
    "reading",
    "naming",
    "caveat",
    "bar",
    "split",
    "exact",
)

_FIAT_ALT = "|".join(sorted(OWNER_FIAT_NOUNS))
_DECISION_ALT = "|".join(OWNER_FIAT_DECISIONS)
_VERB_ALT = "|".join(OWNER_FIAT_VERBS)
OWNER_ATTRIBUTION = re.compile(
    # Prefix-factored, because this runs on every commit and a flat six-branch spelling
    # costs about double over the same surface. Three shapes hang off `owner`: the fiat
    # word beside it (`owner ruling`, `owner-approved`, `owner part 2`), the fiat word
    # after his citation (`the owner's RF-2 ruling`, `the owner's #442 posture`), or a
    # bare number he set (`the owner's 15`).
    #
    # Finite verbs are NOT hung off the bare prefix: they keep the article. `owner holds`,
    # `owner runs` and `owner says` are things a record owner, a process owner and an
    # operator do in ordinary shipped prose, and the corpus cannot be re-checked every
    # time someone widens that sense. `the owner held` is a different act and is read.
    rf"(?<![\w./-])owner(?:['\u2019]s)?[- ](?:{_FIAT_ALT})s?\b"
    rf"|(?<![\w./-])owner['\u2019]s [^ ]{{1,14}} (?:{_DECISION_ALT})s?\b"
    # The number he set is a citation, so it appears alone or as a date; a number that qualifies a
    # following word is a count or a measure and belongs to the row, not to the person. Bare `\d{1,4}`
    # here reddened `the owner's 2 rows` and `the owner's 30-day retention window` — a row count and a
    # duration, both senses this class must never touch — so the tail is bounded to a date, a `#`-cite,
    # or digits that carry no noun after them. All three strings are pinned in LOOKALIKE_EXAMPLES.
    #
    # Three tails close the remaining measure shapes (F-1713-a), each refusing the match only when the
    # digits CONTINUE into something that is not a number he set: `12:30` is a clock (a `:` followed by
    # a digit, so `the owner's 15:` introducing his words still reads), `50%` is a unit, and `2 #312`
    # is a count OF the citation that follows it rather than the citation itself. The date and
    # lone-`#NNN` arms above are untouched, and `the owner's #689 scrub plan` still reads through the
    # `#\d+` arm — the three green pins and the three red ones are in NUMERIC_POSSESSIVE_KEEPS_RED and
    # NUMERIC_POSSESSIVE_READS_GREEN beside this pattern.
    rf"|(?<![\w./-])owner['\u2019]s (?:\d{{4}}-\d{{2}}-\d{{2}}|#\d+|\d{{1,4}}(?!\s*[\w-])(?!:\d)(?!\s*%)(?!\s*#\d))"
    # The article-anchored verbs, and the two compound forms the prefix cannot carry.
    rf"|(?<![\w./-])the owner (?:{_VERB_ALT})\b"
    r"|(?<![\w./-])owner-denied\b"
    r"|\bpending owner\b"
    r"|\bby (?:the )?owner\b",
    re.IGNORECASE,
)


#
#: Every class shipped text must be free of, NAMED so a failure says WHICH hole
#: reopened rather than just printing a line. This table is the single vocabulary.
PRIVATE_CLASSES: dict[str, re.Pattern[str]] = {
    "rfc1918-address": RFC1918,
    "dev-hostname": DEV_HOSTNAME,
    "fleet-hostname": FLEET_HOSTNAME,
    "serve-origin": SERVE_ORIGIN,
    "overlay-network": OVERLAY_NETWORK,
    "operator-identity": OPERATOR_IDENTITY,
    "workspace-path": WORKSPACE_PATH,
    "bare-operator-name": BARE_OPERATOR_NAME,
    "lane-identity": LANE_IDENTITY,
    "unreachable-issue-ref": UNREACHABLE_ISSUE_REF,
    "owner-attribution": OWNER_ATTRIBUTION,
}

# --------------------------------------------------------------------------
# Scope — which STAGE each class reaches, then which files it reaches
# --------------------------------------------------------------------------

#: The classes that judge a RELEASE ARTIFACT and not a working tree. They are not weaker
#: and they are not optional anywhere a release passes: they run at every stage that gates
#: bytes on their way to a customer — ``pre-tag``, ``--stage scan`` and the ``--bundle`` face
#: — and nowhere else.
#
#: The reason is cost, measured rather than assumed. A per-commit hook pays for every class
#: on every line of the tree, forever, for every seat; the two classes above catch five lines
#: tree-wide and none of them in an installer, a docroot or a tarball member. Best-of-3 on one
#: 848-file / 302,953-line corpus: ten classes 4.13s, eight 3.43s, against a hook ceiling of
#: 4.0s. Withholding them at pre-commit is what clears it; withholding them anywhere an
#: artifact is judged would be the coverage loss this module exists to prevent, so the stage
#: list is the whole mechanism and there is no second copy of it in either consumer.
#:
#: ``fleet-hostname`` joins this set for a different reason than the two above, and the
#: reason is measured rather than assumed: at ``da2e7176`` the shipped surface carries 107
#: files in the guest shape, and what happens to that text is a separate staffed act
#: (#716 AC6). Judging the class at the per-commit face would refuse every commit on the
#: tree until that act lands, and a guard that blocks the tree is a guard that gets
#: switched off. At the artifact faces the class runs in full — pre-tag, scan and bundle
#: all judge it — which is where the release recipe and the #716 after-face live.
RELEASE_ONLY_CLASSES: frozenset[str] = frozenset({"serve-origin", "overlay-network", "fleet-hostname"})

#: The stages that judge an artifact, and therefore the whole table. ``bundle`` names the
#: ``--bundle`` face of ``scripts/pre_tag_scrub.py``, which replaces a stage's tree walk with
#: an archive's members; it is named here so a caller cannot pass a tree stage by accident and
#: quietly hand an artifact the smaller table.
ARTIFACT_STAGES: frozenset[str] = frozenset({"pre-tag", "scan", "bundle"})


def classes_for(stage: str) -> dict[str, re.Pattern[str]]:
    """The classes ``stage`` judges: the whole table at an artifact face, minus the deferred ones.

    One table, one authority, read by import from both consumers — the executable guard and the
    pytest interlock. A per-call-site list of names would be the #689 shape again: a rule
    written in one place and applied in another, free to disagree a week later.

    The returned dict is the module's own value at an artifact face (object identity holds,
    which a cell asserts), and a fresh dict when a class is withheld.
    """
    if stage in ARTIFACT_STAGES:
        return PRIVATE_CLASSES
    return {name: pattern for name, pattern in PRIVATE_CLASSES.items() if name not in RELEASE_ONLY_CLASSES}


def deferred_classes(stage: str) -> tuple[str, ...]:
    """The classes ``stage`` does NOT judge, named so the run can say so out loud.

    A shorter class count in a verdict line reads as the whole rule unless the run says which
    classes live at the other faces. This is that sentence's source.
    """
    return tuple(sorted(RELEASE_ONLY_CLASSES - set(classes_for(stage))))


# --------------------------------------------------------------------------
# Scope — which files each class reaches
# --------------------------------------------------------------------------

#: Classes that reach ONLY the shipped Markdown surface. The rule this serves is scoped
#: to "the shipped ``*.md`` surface of the product repository"; source and test files
#: cite their own tickets as working prose (``test_beta_terms_cite_interlock.py`` opens
#: with two of them), and measured at ``1b682ec9`` an unscoped version of this class
#: reddens 514 Python files — every commit that touches one, for every lane, forever.
#: That is not a check, that is an outage, so the scope is pinned here by name rather
#: than left to whichever surface a caller happens to pass.
SHIPPED_MD_ONLY: frozenset[str] = frozenset({"unreachable-issue-ref"})

#: The suffixes ``SHIPPED_MD_ONLY`` classes reach, inside the shipped-text surface.
SHIPPED_MD_SUFFIXES: tuple[str, ...] = (".md",)

#: A path that IS in scope, for the one question that has no real file to name: "does
#: this class fire at all?" A fixture line is not a file, so a caller that wants to ask
#: about a scoped class passes this instead of passing nothing.
MD_SCOPE_PROBE: str = "CHANGELOG.md"


def in_scope(cls: str, path: Path | str | None) -> bool:
    """Whether class ``cls`` reaches the file ``path`` names.

    ``path`` is ``None`` for text with no file behind it — a fixture line, a snippet.
    A class that names a surface cannot claim a file it was not given, so it stays quiet
    there and the unrestricted classes answer; that is why a scan that wants the whole
    rule passes the path and why ``MD_SCOPE_PROBE`` exists.
    """
    if cls not in SHIPPED_MD_ONLY:
        return True
    if path is None:
        return False
    return Path(str(path)).suffix in SHIPPED_MD_SUFFIXES


# --------------------------------------------------------------------------
# The grandfather baseline for ``SHIPPED_MD_ONLY`` classes
# --------------------------------------------------------------------------

#: One JSON document, ``{"results": {"<file>": <cite-line count>}}``, holding the cites
#: that ship today in text nobody has authorised cleaning yet. Its whole purpose is to
#: be a floor under the residual: the guard refuses any file whose cites exceed its
#: recorded number, AND refuses any recorded number the tree no longer supports, so the
#: ceiling can only ever come down. Mechanism copied from
#: ``scripts/detect_secrets_baseline_guard.py`` (entries may only be removed, never
#: added); the faces, and the rule that a fresh baseline must equal the census exactly,
#: live in ``scripts/pre_tag_scrub.py``.
SHIPPED_REFS_BASELINE = ".shipped-refs-baseline"

#: The descriptor prefix for a baseline that no longer matches the tree. Named apart
#: from the class so a reader can tell "a new cite appeared" from "the recorded number
#: is stale" — they want opposite fixes.
BASELINE_STALE = "unreachable-issue-ref-baseline"


def parse_scrub_baseline(text: str | None) -> dict[str, int] | None:
    """The recorded per-file counts, or ``None`` when there is no baseline to read.

    ``None`` and ``{}`` are different answers and the caller branches on them: ``None``
    is "no baseline at this face" — the first one, or a fixture tree — and ``{}`` is "a
    baseline that grandfathered nothing", which makes every cite a new one. Malformed
    content raises so a guard never reports a clean run on a file it could not read.
    """
    if text is None:
        return None
    import json

    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:  # fail loud, never silently "nothing recorded"
        raise ValueError(f"{SHIPPED_REFS_BASELINE} is not valid JSON: {exc}") from exc
    results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(results, dict):
        raise TypeError(f"{SHIPPED_REFS_BASELINE} has no 'results' object")
    for filename, count in results.items():
        if not isinstance(count, int) or isinstance(count, bool) or count < 0:
            raise ValueError(f"{SHIPPED_REFS_BASELINE} count for {filename!r} is not a non-negative integer")
    return {str(k): int(v) for k, v in results.items()}


def cite_lines(text: str, path: Path | str | None) -> list[tuple[int, str]]:
    """(line-number, stripped-line) for every unreachable issue reference ``path`` holds."""
    return (
        [
            (lineno, line.strip())
            for lineno, line in enumerate(text.splitlines(), 1)
            if UNREACHABLE_ISSUE_REF.search(line)
        ]
        if in_scope("unreachable-issue-ref", path)
        else []
    )


def census_cite_lines(text: str, path: Path | str | None) -> list[tuple[int, str]]:
    """The same lines counted by ``CITE_CENSUS_ERE`` — the reporting predicate, never the enforcing one.

    Printed beside the class count so a divergence between the two is visible in the run
    instead of being discovered later by whoever sized a gate row. Grandfathering, ceilings
    and refusals read ``cite_lines``; nothing in a verdict is decided here.
    """
    return (
        [(lineno, line.strip()) for lineno, line in enumerate(text.splitlines(), 1) if CITE_CENSUS_ERE.search(line)]
        if in_scope("unreachable-issue-ref", path)
        else []
    )


# --------------------------------------------------------------------------
# Fixtures — the paired negatives, kept with the patterns they exercise
# --------------------------------------------------------------------------

#: One fixture per class that MUST redden it. Keyed by class so a new class without
#: a negative is a KeyError at import time in the test, not a silent green.
#: The two shapes ``serve-origin`` refuses, one per line, so the paired negative can judge
#: each arm on its own and prove the OLD table saw neither: a wildcard-DNS host reddens
#: ``serve-origin`` while ``DEV_HOSTNAME`` and ``RFC1918`` are both silent, and the same is
#: true of the port-bearing address beside the address class that does fire.
SERVE_ORIGIN_ARMS: tuple[str, ...] = (
    "the console answers at core.xip.io",
    "the API answers at http://10.27.27.64:8080",
)

DETECTION_FIXTURES: dict[str, str] = {
    "rfc1918-address": "seeded 10.27.28.0/24 in the allowlist",
    "dev-hostname": "read over SSH as win on montana (rc=0)",
    # The fleet-guest fixture carries a guest that does not exist yet on purpose: the
    # class is a shape, and a fixture of a current name would not prove the shape sees
    # the next guest (#716). The sanctioned example identities stay green in
    # SANCTIONED_EXAMPLES — both halves of the pair, proven by the interlock's cells.
    "fleet-hostname": "guests venya-exec-3 and venya-exec-6 both answer on the relay",
    "serve-origin": SERVE_ORIGIN_ARMS[0],
    "overlay-network": "the guest joins venya-net at boot",
    "operator-identity": f"identity: {OPERATOR_LOCAL_PARTS[0]}@montana",
    "workspace-path": "copies live in /media/dust/dust-ext1/tabith/reference-docs/",
    # The two new classes each get a fixture that MUST redden, keyed by class name — a class
    # without one is a KeyError in the test, by design, not a silent green.
    "bare-operator-name": 'user_id="' + OPERATOR_LOCAL_PARTS[1] + '", auth_mode="security-key"',
    "lane-identity": "the failure `flash5` explicitly guarded against on the sibling class",
    "unreachable-issue-ref": "the shape was ruled in (#565) and shipped in the beta3 notes",
    # Built FROM the vocabulary, not hand-typed beside it: a fixture copied by hand drifts
    # away from the pattern it is supposed to prove, and the cell would then guard nothing.
    # The tail carries the numeric-citation shape too, so the class's own fixture proves the fiat noun,
    # the bare number AND `#NNN` before his noun each time the guard is exercised — the last of those is
    # the arm that had to survive the measure-shape cure, and it is here rather than only in a test so a
    # hand-run of the guard proves it.
    "owner-attribution": (
        f"refused per owner {OWNER_FIAT_NOUNS[0]}, the shipped value is the owner's 15, "
        'and the owner\'s #689 scrub plan part 3 read: "Release workflow hook"'
    ),
}

#: The prose this class must NOT touch. Every line here is ordinary Markdown or shell
#: text a shipped page carries: an in-page anchor (reachable, ours, and the most common
#: false positive), a hex colour, a longer digit run, a spaced hash, a shebang, a hash
#: language tag, a version and a port. Each is a paired negative for one boundary choice
#: in ``UNREACHABLE_ISSUE_REF`` — the boundaries are pinned by these lines, not by the
#: comment above them.
ISSUE_REF_BOUNDARY_NEGATIVES: tuple[str, ...] = (
    "[jump](#4-user-registration) and (#12-setting-up)",
    "the swatch is #123456, the longer run is #123456789",
    "v0.1.0beta3 · 1.2.3 · listen on :8080",
    "C# scripts start with #!/bin/sh, carry # TODO, and # 472 with a space",
    "## 565 is a heading, x#565 is not a cite, and ticket 565 is the human form",
    # The hyphen half of the boundary, added with the lookbehind correction: what sits
    # before a ``#`` stopped being a reason to look away, so these two say what still is.
    "pre-#release notes and my-post-#1 are not cites",
)

#: The forms the first shipped predicate was blind to. Each must redden — measured at
#: 614e9418 these three lines were on the shipped surface, seen by the lead's census and
#: invisible to the class, which is how a green run printed 218 for a surface of 221.
ISSUE_REF_HYPHEN_POSITIVES: tuple[str, ...] = (
    "built from the post-#587 build at the time of writing",
    "a hand-copied pre-#601 leaf fails closed with the named re-issue refusal",
    "see the pre-#640 note in the metrics section (deployment-config.md:215)",
)

#: The same token in the two file kinds the scope law tells apart. ``.py`` is not shipped
#: prose and must stay green; ``.md`` on the shipped surface is the thing being refused.
ISSUE_REF_SCOPE_PROBES: tuple[tuple[str, bool], ...] = (("scripts/whatever.py", False), ("docs/page.md", True))

#: The shipped relay CN shape, and the historical defect string the IP-only guard
#: was written for. Both must redden SOMETHING: one is the class the guard could not
#: see (hostname), the other the class it always could (address).
RELAY_CN_FIXTURE = "comment=\"Subject CN as presented, e.g. 'idaho-relay'\""
HISTORICAL_ADDRESS_FIXTURE = "hardcoded resolver IP (`10.27.28.1` — a development-fleet address)"

#: The blindness proof for class hole 1: this line reddens the hostname class and is
#: INVISIBLE to the pre-#689 IP-only pattern. If that ever stops being true, the
#: premise of the #689 finding is false and the test says so out loud rather than
#: letting the proof go quietly.
IP_BLIND_FIXTURE = DETECTION_FIXTURES["dev-hostname"]

#: Forms the ruling SANCTIONS as replacements — plus the shapes that must NOT redden a
#: new class, which is where the paired negatives for `bare-operator-name` and `lane-identity`
#: live. A repo remote named ``dust/venya-installer.git``, a mount named ``/media/dust``, a
#: bound variable named ``checker`` and a prose ``lead`` all stay green, and the test says so.
SANCTIONED_EXAMPLES: tuple[str, ...] = (
    "#: git remote, dust/venya-installer.git master). NOT a bare hash",
    'checker = require_role("auditor")',
    "the SAME approved element tuple and the SAME element checker the ticket 537 suite",
    "the lead's ruling in room dispatch 37",
    "192.0.2.0/24",
    "192.0.2.1",
    "198.51.100.7",
    "203.0.113.0/24",
    # The sanctioned forms for the two serve/overlay classes: a placeholder, and a
    # documentation range that is allowed to carry a port because it is not private.
    "the API listens on <core-host>:<port>",
    "192.0.2.10:8443",
    "<overlay-network>",
    "admin@example.com",
    "admin-bot@workstation",
    "core-1-relay",
    "ssh bot@venya-core-1",
    # The two documented example identities the product carries as contract values
    # (#716 AC2): the installer's default VENYA_EXECUTOR_ID, and the example core guest
    # the shipped help text and the ssh form above use. Sanctioned by name —
    # FLEET_HOSTNAME excludes exactly these, and every other guest of the shape reddens.
    "venya-exec-1",
    "venya-core-1",
    "/tmp/tabichat/leg306/report.md",
    'dns_resolver = "<your resolver IP>"',
    # The four senses `owner-attribution` must never touch. Each is a boundary choice in
    # that pattern, pinned here so a widening gets caught rather than shipped.
    "An owner exec bit (0700) grants read to NOBODY but the owner",  # POSIX mode bits
    "migrations run as the owner role, and default privileges follow it",  # PostgreSQL role
    "the duplicate is attributed to the owner the revocation row names",  # a stored value
    "a memoryview is not the owner of the buffer it views",  # the owning object
    "the saving setter consumed the owner's session, and no ruling was named",  # the role's own
)

#: Lookalikes: a word that merely CONTAINS a name, or a name inside a longer word.
#: These must stay green, or the boundary law is decoration and ordinary prose burns.
LOOKALIKE_EXAMPLES: tuple[str, ...] = (
    "hostname idahox relay",
    "the montanahauser case",
    "/tmp/media/dustings/ is a lane path",
    "austin@example.com",
    "version 1.10.27",
    "wyomingish",
    # The three lookalikes the serve/overlay classes must NOT eat: a longer name that
    # CONTAINS the network name, an address-shaped label that is a public name, and a
    # domain that merely resembles a wildcard-DNS one.
    "the venv is .venv and the compose network is venya-network",
    "10.27.27.64.example.com is a name, not an origin",
    "xipio.com is a different domain",
    # ``owner`` inside ``ownership``: the word that matched a phrase-grep and means
    # something else entirely.
    "CA material left with the ownership and modes intact",
    # A refusal between two roles, not a fiat: the measured instance behind the `deny`
    # boundary above, and the reason that word is not a bare bigram in the noun list.
    "the shape the cross-owner deny imitates",
    # A quantity beside the possessive is a count, a duration, or a workload — the numeric tail reads
    # citations only, and these three are the sentences that made that boundary worth drawing. The last
    # one is reworded from the review's example because a lookalike must stay green under EVERY class
    # and the review's sentence named a lane, which `lane-identity` is right to refuse.
    "the owner's 2 rows are the only ones it may purge",
    "the owner's 30-day retention window is the default",
    "raise it and the owner's 3 tickets move to the backlog",
    # A clock and a unit are measures the row carries, not a number he set. The third measure shape
    # from the same finding — `the owner's 2 #312 tickets`, a count whose next token is a citation —
    # cannot sit on this list: `#312` reddens `unreachable-issue-ref` on the Markdown surface, which is
    # that class doing its job, and it is pinned against THIS class in NUMERIC_POSSESSIVE_READS_GREEN.
    "the owner's 12:30 deadline stands",
    "the owner's 50% cache target is the default",
    # The fleet-guest shape's boundary, both directions (#716): a guest name inside a
    # longer word, and a number that runs past the sanctioned example guest.
    "xvenya-core-3 is a longer word, and venya-core-1x is a lookalike",
)

#: The digits-branch boundary, both directions, judged by this class alone (F-1713-a).
#:
#: `NUMERIC_POSSESSIVE_READS_GREEN` is what a measure looks like to the digits arm: a clock time, a
#: percentage, and a count of a citation that follows it. `NUMERIC_POSSESSIVE_KEEPS_RED` is what the
#: arm exists for: a bare number he set, one carried into a parenthetical, a date, and a citation
#: spelled `#NNN` before his noun. The last is the one this leg could have eaten while curing the third
#: green shape — the count arm looks only at what follows DIGITS, so `owner's #689 plan` still reads —
#: and a cell that asserts both lists is the only way that stays visible.
NUMERIC_POSSESSIVE_READS_GREEN: tuple[str, ...] = (
    "the owner's 12:30 deadline stands",
    "the owner's 50% cache target",
    "the owner's 2 #312 tickets",
    "the owner's 3 #442 rows are all he left",
)

NUMERIC_POSSESSIVE_KEEPS_RED: tuple[str, ...] = (
    "the shipped value is the owner's 15 (or a wider number, at his word)",
    "the owner's 15",
    "the owner's 2026-11-19 note",
    'the owner\'s #689 scrub plan part 3 read: "Release workflow hook"',
    "as the owner's #442 has it",
)

# --------------------------------------------------------------------------
# The shipped-text surface
# --------------------------------------------------------------------------

#: Top levels the release bundle carries, counted from the live served
#: ``venya-core-install.tar.gz`` (packages 610 · docs 42 · tests 10 · scripts 7 ·
#: systemd 5 paths) plus the root ``*.md`` files. Deriving the surface from what a
#: customer fetches — not from what a scan happened to walk — is the correction #689
#: forced: ``("packages","docs")`` never opened the root ``CHANGELOG.md``, the file
#: holding the most identifiable values.
BUNDLE_SCAN_ROOTS: tuple[str, ...] = ("packages", "docs", "tests", "scripts", "systemd")

#: Root-level shipped documents, GLOBBED (not enumerated) so a new root page is
#: covered the day it lands rather than needing someone to remember a list.
BUNDLE_SCAN_ROOT_GLOBS: tuple[str, ...] = ("*.md", "*.sh", "*.ps1")

#: Generated build output: gitignored, absent from every bundle
#: (``tar tzf <bundle> | grep -c '/target/|/build/'`` -> 0 across all three), and a
#: lane's own absolute workspace path lands inside it the moment it builds the Rust
#: extension (measured: 596 offender lines across 51 files in one venue). NOT a source
#: class exclusion — the interlock's
#: ``test_generated_output_exclusion_cannot_hide_source`` proves a same-named file
#: elsewhere still reddens.
EXCLUDED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "__pycache__",
        ".pytest_cache",
        "node_modules",
        ".mypy_cache",
        ".ruff_cache",
        "target",
        "build",
    }
)

#: Lockfiles: generated, machine-written, not a human text surface.
EXCLUDED_SUFFIXES: tuple[str, ...] = (".lock",)

#: The files that must carry the vocabulary in order to refuse it. EXACT FILENAMES —
#: no directory, no glob, no prefix — and the pre-tag script proves the narrowness by
#: planting the same token in an un-named file and demanding it redden.
PRIVATE_LITERALS_FILENAME = "private_literals.py"
INTERLOCK_FILENAME = "test_installer_no_private_literals.py"
VOCABULARY_BEARERS: tuple[str, ...] = (PRIVATE_LITERALS_FILENAME, INTERLOCK_FILENAME)

#: The pre-#689 surface, kept named so the paired negative can PROVE the old scan was
#: blind rather than asserting it in prose: two roots, and no root-level documents.
LEGACY_SURFACE: tuple[tuple[str, ...], tuple[str, ...]] = (("packages", "docs"), ())
SHIPPED_SURFACE: tuple[tuple[str, ...], tuple[str, ...]] = (BUNDLE_SCAN_ROOTS, BUNDLE_SCAN_ROOT_GLOBS)


def is_excluded(path: Path) -> bool:
    """True when ``path`` is not part of the shipped-text surface."""
    if not path.is_file():
        return True
    if any(part in EXCLUDED_DIRS for part in path.parts):
        return True
    if path.suffix in EXCLUDED_SUFFIXES:
        return True
    return path.name in VOCABULARY_BEARERS


def offending_lines(
    text: str, path: Path | str | None = None, classes: dict[str, re.Pattern[str]] | None = None
) -> list[tuple[str, int, str]]:
    """``(class, line-number, stripped-line)`` for every private literal in one file.

    ``path`` is the file the text came from, and it is what the scope law reads: pass it
    from any scan that walks real files, or a ``SHIPPED_MD_ONLY`` class goes quietly
    blind. The class name comes first because that is what a report should carry. The
    line text is here for a human staring at a failed commit; a caller that PUBLISHES a
    finding prints the descriptor and not the line — these are the bytes this rule
    exists to keep out of artifacts, and a report that quotes them reopens the ticket.

    ``classes`` is the stage's view of the table (``classes_for(stage)``); ``None`` is the whole
    rule, which is what a caller judging the vocabulary itself — a test, a hand-run — wants.
    """
    found: list[tuple[str, int, str]] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for cls, pattern in (PRIVATE_CLASSES if classes is None else classes).items():
            if in_scope(cls, path) and pattern.search(line):
                found.append((cls, lineno, line.strip()))
    return found


def scan_offenders(
    rel: str, text: str, recorded: dict[str, int] | None = None, classes: dict[str, re.Pattern[str]] | None = None
) -> list[str]:
    """Refusal descriptors for ONE file, in the ``class: file:line`` shape consumers print.

    Every class is judged the same way except the Markdown-scoped ones, which are
    measured against the grandfather baseline: a file whose cites exceed its recorded
    number is reported line by line (the ceiling is a floor, never a licence to add),
    and a recorded number the tree no longer supports is reported as ``BASELINE_STALE``
    so the stale ceiling gets lowered in the same commit that cleaned the text. Without
    that second half the baseline would stay generous forever and re-tolerate work that
    is already done.

    Both halves live here, once, because the executable hook and the pytest interlock
    judge the same rule; two implementations of one grandfather decision is how a rule
    written in one place gets applied in another.

    ``classes`` is the stage's view, passed straight through to ``offending_lines``; ``None`` is
    the whole rule. Both consumers keep calling the same function object, so a change to how a
    hit is judged lands in both at once.
    """
    scoped: dict[str, list[tuple[int, str]]] = {cls: [] for cls in SHIPPED_MD_ONLY if in_scope(cls, rel)}
    out: list[str] = []
    for cls, lineno, line in offending_lines(text, rel, classes):
        if cls in SHIPPED_MD_ONLY:
            scoped[cls].append((lineno, line))
        else:
            out.append(f"{cls}: {rel}:{lineno}")
    if not scoped:
        return out
    ceiling = (recorded or {}).get(rel, 0)
    found = len({lineno for hits in scoped.values() for lineno, _line in hits})
    if found > ceiling:
        for cls, hits in scoped.items():
            out.extend(f"{cls}: {rel}:{lineno}" for lineno, _line in hits)
        out.append(f"{rel} holds {found} unreachable issue reference(s); {SHIPPED_REFS_BASELINE} covers {ceiling}")
    elif found < ceiling:
        out.append(f"{BASELINE_STALE}: {rel} records {ceiling}, the tree holds {found} — lower the number")
    return out


def surface_files(root: Path, surface: tuple[tuple[str, ...], tuple[str, ...]] = SHIPPED_SURFACE) -> list[str]:
    """Repo-relative paths of the shipped text surface, sorted.

    Paths as STRINGS, not ``Path`` objects, because the pre-tag stage enumerates the
    same surface from a git REF via ``ls-tree``. Both modes must judge the identical
    file set or one rule quietly reads two trees, so one function returns the list and
    the other two read it.
    """
    scan_roots, root_globs = surface
    names: set[str] = set()
    for scan_root in scan_roots:
        base = root / scan_root
        if not base.is_dir():
            continue
        for path in base.rglob("*"):
            if not is_excluded(path):
                names.add(path.relative_to(root).as_posix())
    for glob in root_globs:
        for path in root.glob(glob):
            if not is_excluded(path):
                names.add(path.relative_to(root).as_posix())
    return sorted(names)


# --------------------------------------------------------------------------
# The reference-resolution class (#693 AC3): path tokens in docs/** that must resolve
# --------------------------------------------------------------------------

#: The roots whose path tokens this class judges: the shipped surface's own roots, plus
#: ``features`` — the workspace doc-repo directory #693 is about. ``features/`` paths can
#: never resolve in the product tree (the ticket rules against dumping them in), so every
#: ``features/…`` citation in shipped docs is a dangling pointer to a workspace the
#: customer does not have, and this class is what keeps the next one out of the page.
REFERENCE_RESOLUTION_ROOTS: tuple[str, ...] = BUNDLE_SCAN_ROOTS + ("features",)

#: A repo-relative path token in shipped text: a run under one of the roots above, with at
#: least one directory segment and a final segment carrying an extension. Built from the
#: root tuple so a root added to the surface widens the class the day it lands, not when
#: someone remembers this regex.
#:
#: What the shape EXCLUDES, each with the reason the tree's real cites give it:
#:
#: * URLs and external hosts — the lookbehind refuses any token whose left neighbour is a
#:   word, dot, slash or hyphen character, so ``https://…/docs/x.md`` and any other
#:   scheme-prefixed or host-prefixed form carry no token; measured at the dev face, every
#:   URL-shaped cite in docs/** is excluded and every bare repo path is still found.
#: * ``./``-prefixed forms — same lookbehind; a relative-from-cwd citation names no
#:   repo path and reads differently per reader, so it is not this class's token.
#: * Extension-less mentions — "the docs/ directory", "packages/mcp/tests": a directory or
#:   area mention is not a pointer to a file that must exist, and reddening them would be
#:   the over-broad enforcement #693 AC2 names as a regression dressed as hygiene.
#: * Paths under any other top level (``skills/…``, ``.github/…``, ``venya-dev-dusty/…``)
#:   — no root in the shipped surface claims them, so a token there points at nothing this
#:   rule governs.
#:
#: A HISTORICAL path — a measurement record citing where a test lived when it was taken —
#: is the one form the shape cannot tell from a live stale pointer by regex alone: the
#: tree proves they are the same bytes (``docs/design-secure-memory-kek.md``'s
#: observed-at cite and ``docs/beta-known-limitations.md``'s interlock cite have the same
#: shape and mean different things). So the shape does not guess: every dangling token is
#: reported, and the ones that ship today are credited by the descent-only residual below,
#: which prints on every verdict and may only ever shrink. The historical/live call is the
#: sweep's, made per cite — not the regex's.
REFERENCE_TOKEN = re.compile(
    r"(?<![\w./-])((?:"
    + "|".join(REFERENCE_RESOLUTION_ROOTS)
    + r")/(?:[\w.-]+/)*[\w.-]+\.[A-Za-z]{1,10})(?![A-Za-z0-9_])"
)

#: The descent-only residual for the class above: the (file, token) pairs whose cite ships
#: dangling today and is credited until the sweep cleans it. Seeded with the six pairs
#: measured at the dev face when the class landed; it has since been lowered as cites were
#: cleaned, and it may only ever come DOWN. This is the same
#: grandfather law ``.shipped-refs-baseline`` holds for unreachable issue refs: the pairs
#: may only ever come DOWN, each lowered in the commit that cleans its cite, and the
#: interlock cell asserts set equality with the tree in BOTH directions — a tree with
#: fewer danglers than this list is a stale list (shrink it), a tree with more is a new
#: dangling pointer (the class reddens). Adding a pair here to make a run pass is exactly
#: the exclusion the guard's own voice forbids; the cell makes that addition red.
REFERENCE_RESOLUTION_RESIDUAL: frozenset[tuple[str, str]] = frozenset({})
