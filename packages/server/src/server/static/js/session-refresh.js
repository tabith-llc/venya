// Copyright (c) 2026 Tabith LLC.
// Use of this source code is governed by the Business Source License 1.1
// included in the LICENSE file at the root of this repository. As of the
// Change Date listed there, the work is available under MPL 2.0.
// SPDX-License-Identifier: BUSL-1.1

/**
 * The browser plane's session-refresh hook (#458). The direction the ticket
 * rules is REFRESH: the browser plane renews its access token, and the
 * implementation the ticket carries with that ruling must be rock solid and
 * secure.
 *
 * One session row rides two expiry clocks: `expires_at` slides per request,
 * `access_token_expires_at` advances only via refresh — and nothing in the
 * shipped browser used to call the refresh route, so an active session was
 * condemned by the bearer gate a few minutes after login while the cookie
 * plane kept calling it alive. The server half shipped ahead of this file:
 * `/api/v1/auth/refresh/browser` self-gates on the HARD CAP only (#526),
 * rotates the token on the SAME row, re-sets the cookie with unchanged
 * flags, and its own comment names this file's job — "that 401 is what
 * triggers the client refresh path" (core/iam/session_manager.py,
 * check_refresh_window docstring).
 *
 * The ruled semantics, one by one:
 *
 * - Retry-once, replay-once, then re-auth — never a retry loop: a 401 from a
 *   bearer-gated call triggers exactly one refresh and at most one replay of
 *   the original call; if the replay 401s again the response passes through
 *   untouched.
 * - Single-flight: `refresh_token` ROTATES the token value, so a second
 *   concurrent refresh carrying the old cookie would fail the row lookup.
 *   Concurrent 401 callers share ONE in-flight refresh (`inflightRefresh`)
 *   and every one of them replays with the new cookie.
 * - The hard-cap failure path told honestly: past `max_session_duration` the
 *   refresh route 401s and there is no faking a live session — the page goes
 *   to re-login (`window.location.href = "/"`).
 * - Auth routes are never refreshed: a 401 from `/api/v1/auth/...` (login,
 *   logout, /auth/me, the refresh route itself) is not a stale-token signal,
 *   and refreshing on one would be the loop this file exists to refuse.
 *
 * `startSessionRefresh`/`stopSessionRefresh` arm and disarm the plane; the
 * module self-arms on load, and the logout button (nav.js) stops it so no
 * refresh fires while a session is being torn down.
 *
 * Usage: pages that show the nav load this file through nav.js and route
 * their bearer-gated calls through `window.venyaFetch(url, init)` instead of
 * bare `fetch` — the wrapper adds the refresh-once/replay-once behaviour and
 * nothing else.
 *
 * shortcut: no served page loads this module yet — routes/static.py serves
 * three pages and all three are pre-session (login, user enrollment,
 * bootstrap admin enrollment on the public /api/v1/init endpoints); the
 * post-login pages nav.js names (/dashboard, /credentials, /admin/*) are not
 * served from this tree, so no page has a live session for the plane to
 * heal. wire it from the first session-carrying served page when that
 * frontend ships, and replace the current-state cell in
 * test_dual_expiry_clocks_458.py with a true reachability cell then.
 */

(function () {
    "use strict";

    var REFRESH_URL = "/api/v1/auth/refresh/browser";
    var AUTH_PATH = "/api/v1/auth/";
    var RELOGIN_URL = "/";

    var armed = true;
    var inflightRefresh = null;

    window.startSessionRefresh = function () {
        armed = true;
    };

    window.stopSessionRefresh = function () {
        armed = false;
    };

    function isAuthPath(url) {
        return String(url).indexOf(AUTH_PATH) !== -1;
    }

    // One refresh in flight; every concurrent caller gets the same promise.
    function refreshOnce() {
        if (!inflightRefresh) {
            inflightRefresh = fetch(REFRESH_URL, {
                method: "POST",
                credentials: "include",
            })
                .then(function (resp) {
                    return resp.ok;
                })
                .catch(function () {
                    return false;
                })
                .finally(function () {
                    inflightRefresh = null;
                });
        }
        return inflightRefresh;
    }

    window.venyaFetch = function (input, init) {
        return fetch(input, init).then(function (resp) {
            if (resp.status !== 401 || !armed || isAuthPath(input)) {
                return resp;
            }
            return refreshOnce().then(function (refreshed) {
                if (!refreshed) {
                    // Hard cap or a refused refresh: re-login, honestly. The
                    // original response still passes through for the caller
                    // that is mid-await.
                    window.location.href = RELOGIN_URL;
                    return resp;
                }
                // Replay ONCE with the rotated cookie. A second 401 here is
                // not retried — the response passes through, and the page
                // decides what to show.
                return fetch(input, init);
            });
        });
    };
})();