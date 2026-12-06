# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed in that file, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#859 — one run gives one statement per key: the carried-key warning never names a key the same run drops.

The defect: a carrier holding `export VENYA_SIEM__CLIENT_KEY_PATH=...` got TWO opposite sentences —
"Carried as found" from the inert pass (which matched every export-prefixed line) and, fifteen
lines later, "Removed ... from the carried keys" from the drop pass (which excludes the refused
set). The drop behaviour was right; the sentences were not, and the first sentence's advice
(re-spell it NAME=value) pointed at the act that makes a refused key refuse the section at boot —
the condition iid 849 exists to prevent.

Harness idiom (the #587/#375 family): extract the REAL shell blocks from `install-venya-core.sh`
by string markers and run them against a stubbed `warn`/`chown` with the carrier paths redirected
into a tmpdir. The decision logic is the shipped code; only the file locations and the root-only
`chown` are stubbed. Three things must hold together (AC1 + AC3 both halves + AC2):

- a refused export-prefixed name is NOT announced as carried, and a NON-refused export line STILL
  is — a cure that quiets either pass re-opens iid 826 and fails here;
- the refused name is STILL named in the removed statement and its line STILL lands in
  `/etc/venya/venya-core-refused-keys.env` (redirected here);
- a name refused in BOTH carriers prints ONCE in the removed statement (the sources string names
  the carriers; the names list states each distinct name once).

The census binding `ENV_KEYS_REFUSED` to `server.siem_stream_runtime.REMOVED_SENDER_ENV_NAMES`
lives in `test_installer_probe_and_alive_843.py` and is not restated here.
"""

import os
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
CORE = REPO_ROOT / "install-venya-core.sh"

_CORE_SRC = CORE.read_text(encoding="utf-8")

#: The refused pair, read from the script's own declaration — the census cell owns the product-code
#: binding; this file only needs the same list the shipped pass consumes.
REFUSED = (
    next(ln for ln in _CORE_SRC.splitlines() if ln.startswith("ENV_KEYS_REFUSED="))
    .split("=", 1)[1]
    .strip()
    .strip('"')
    .split()
)
REFUSED_CERT, REFUSED_KEY = REFUSED[0], REFUSED[1]
NON_REFUSED_EXPORT = "export VENYA_SESSION__TUNING=1"


def _block(start: str, end: str) -> str:
    """The real shell text between two string pins, inclusive of the end."""
    i = _CORE_SRC.index(start)
    j = _CORE_SRC.index(end, i) + len(end)
    return _CORE_SRC[i:j]


# The inert pass + its warning, and the dropped-names statement block — both verbatim from the
# shipped script, carrier path redirected to an env var so the harness tmpdir is the carrier.
_INERT_BLOCK = _block('CORE_ENV_INERT="$(awk', "\n    fi\n").replace("/etc/venya/venya-core.env", '"$CARRIER"')
_DROPPED_BLOCK = _block('if [ -n "${ENV_KEYS_DROPPED:-}" ]; then', "\nfi\n").replace(
    "$ENV_KEYS_DROPPED_FILE", "$DROPPED_FILE"
)

_HARNESS = """\
set -euo pipefail
warn() { echo "[WARN] $*"; }
chown() { :; }
"""


def _run(tmp: Path, carrier: str, dropped: str, sources: str = "/etc/venya/venya-core.env") -> str:
    """Run the two shipped blocks against a carrier file; return their combined stdout."""
    carrier_file = tmp / "venya-core.env"
    carrier_file.write_text(carrier, encoding="utf-8")
    dropped_file = tmp / "refused-keys.env"
    script = _HARNESS + _INERT_BLOCK + "\n" + _DROPPED_BLOCK
    env = {
        **os.environ,
        "CARRIER": str(carrier_file),
        "DROPPED_FILE": str(dropped_file),
        "ENV_KEYS_REFUSED": " ".join(REFUSED),
        "ENV_KEYS_DROPPED": dropped,
        "ENV_KEYS_DROPPED_SOURCES": sources,
    }
    proc = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env, timeout=30, check=False)
    assert proc.returncode == 0, proc.stderr
    return proc.stdout


class TestCarriedKeyWarning859:
    def test_refused_export_is_not_announced_as_carried(self, tmp_path):
        """AC1: the key the same run drops is not announced as carried."""
        out = _run(
            tmp_path,
            f"export {REFUSED_KEY}=/old/key.pem\n{NON_REFUSED_EXPORT}\n",
            f"export {REFUSED_KEY}=/old/key.pem\n",
        )
        carried = [ln for ln in out.splitlines() if "Carried as found" in ln]
        assert carried, f"the non-refused export line must still be announced: {out}"
        assert REFUSED_KEY not in carried[0], out
        assert REFUSED_CERT not in out, out

    def test_non_refused_export_still_gets_the_inert_warning(self, tmp_path):
        """AC3 first half: the cure does not quiet the pass that iid 826 opened."""
        out = _run(tmp_path, f"{NON_REFUSED_EXPORT}\n", "")
        assert "Carried as found" in out, out
        assert NON_REFUSED_EXPORT.replace("export ", "") in out, out

    def test_refused_name_is_still_named_and_copied(self, tmp_path):
        """AC3 second half: the drop still names the key and still keeps the operator's line."""
        line = f"export {REFUSED_KEY}=/old/key.pem"
        out = _run(tmp_path, f"{line}\n", f"{line}\n")
        removed = [ln for ln in out.splitlines() if "Removed" in ln and "carried keys" in ln]
        assert removed, out
        assert REFUSED_KEY in removed[0], out
        dropped_file = tmp_path / "refused-keys.env"
        assert dropped_file.read_text(encoding="utf-8").strip() == line, dropped_file

    def test_removed_names_print_once_per_distinct_name(self, tmp_path):
        """AC2: a name refused in BOTH carriers states once, with both carriers named."""
        both = f"{REFUSED_KEY}=/stored.pem\nexport {REFUSED_KEY}=/carrier.pem\n"
        out = _run(
            tmp_path,
            f"export {REFUSED_KEY}=/carrier.pem\n",
            both,
            sources="/stored/.env /etc/venya/venya-core.env",
        )
        removed = [ln for ln in out.splitlines() if "Removed" in ln and "carried keys" in ln]
        assert removed, out
        assert removed[0].count(REFUSED_KEY) == 1, out
        assert "/stored/.env" in removed[0] and "/etc/venya/venya-core.env" in removed[0], out
