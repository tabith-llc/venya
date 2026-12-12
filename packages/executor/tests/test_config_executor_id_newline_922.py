# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1

"""#922 (leg 5240) — the executor config's own id validation refuses a newline.

``ExecutorConfig.model_post_init`` judges ``executor_id`` with the pattern
``^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]$``. CPython's ``re`` gives ``$`` the
before-trailing-newline meaning, so ``re.match`` admitted ``'ab\\n'`` while
``re.fullmatch`` refuses it. Revert this site's ``fullmatch`` to ``match`` and the
two negative cells below go red; nothing else in the suite does.

The length gate does NOT cover this: it runs first, and ``'ab\\n'`` is 3 characters,
inside the 2-64 bound, so the newline rides past it into the pattern.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from executor.config import ExecutorConfig


@pytest.mark.parametrize(
    "bad",
    [
        "ab\n",  # the defect's own shape: trailing newline, 3 chars, inside the length bound
        "ab\nbeta7",  # an interior newline, always refused
        "web-server-3\n",  # an otherwise good id with a newline the pattern must still refuse
    ],
)
def test_executor_id_carrying_a_newline_is_refused(bad: str) -> None:
    with pytest.raises(ValidationError):
        ExecutorConfig(executor_id=bad)


def test_a_legitimate_executor_id_is_accepted() -> None:
    cfg = ExecutorConfig(executor_id="web-server-3")
    assert cfg.executor_id == "web-server-3"
