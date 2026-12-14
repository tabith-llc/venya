#!/usr/bin/env bash
# Copyright (c) 2026 Tabith LLC.
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1
#
# The #53 guest kernel artifact (R-3380): the kernel the bundle carries is a
# distro-signed package, pinned by version AND hash — not a stock image
# borrowed from a test guest. This script owns the kernel's pin record and the
# checks that keep the trust anchor the distro's.
#
# The chain, in the order it is proven:
#   1. At FETCH time (while the network is up — the build happens before the
#      air-gap unplug): the deb comes from the distro's archive, and the pins
#      record beside it (scripts/guest-kernel-pin.txt, same shape the closure
#      pins use) carries the version and the SHA256 the distro's own index
#      states. The index itself is signature-verified at fetch: the InRelease
#      manifest that carries the pin was checked with gpgv against the host's
#      Ubuntu archive keyring (the act and its output are in the leg report;
#      this script does not re-run it, because the air-gap build has no
#      indexes to re-check against — the pin record IS the fetch-time proof,
#      carried forward).
#   2. At BUILD time (offline, in the cleanroom): `verify` compares the
#      vendored deb against the pin record — hash, version, and the presence
#      of the vmlinuz it claims — and refuses by name on any mismatch. A
#      check nobody has seen fail is a check nobody has measured: `selftest`
#      runs the paired negatives (tampered deb, wrong version, missing vmlinuz,
#      missing deb) and each must redden.
#   3. `extract` hands the vmlinuz to the bundle build, which takes it by
#      --kernel and measures it against the §7.1 bar.
#
# Usage:
#   fetch-guest-kernel.sh fetch <destdir> <uri>
#       Fetch the pinned kernel deb from <uri> (the archive URL the index
#       states at fetch time) and verify it against the pin record. NETWORK
#       VERB: the pre-air-gap fetch act only; everything else is offline.
#   fetch-guest-kernel.sh verify <destdir> [--pins <file>]
#       Offline: the vendored deb matches the pin record (default
#       scripts/guest-kernel-pin.txt) by hash, version, and content.
#   fetch-guest-kernel.sh extract <destdir> <outfile> [--pins <file>]
#       Verify first, then write the deb's vmlinuz to <outfile>.
#   fetch-guest-kernel.sh selftest
#       Synthetic debs in a scratch dir: the happy path, and every paired
#       negative — each refusal must name the file it refused.
#
# Finite by construction: set -eu, no daemons, every step a command that
# returns, the fetch bounded by an explicit timeout.
set -eu

REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
PIN_FILE="$REPO_ROOT/scripts/guest-kernel-pin.txt"

die() { printf 'refused: %s\n' "$1" >&2; exit 1; }

# The pin record: "<deb-filename> <version> <sha256>", the shape the closure
# pins use. One kernel deb rides the bundle; the record carries one line.
read_pin() {
    local pins_file=${1:-$PIN_FILE} line
    [ -f "$pins_file" ] || die "the pin record does not exist: $pins_file"
    line=$(grep -v '^#' "$pins_file" | grep -v '^[[:space:]]*$' | head -1)
    [ -n "$line" ] || die "the pin record carries no pin: $pins_file"
    PIN_FN=$(printf '%s\n' "$line" | cut -d' ' -f1)
    PIN_VER=$(printf '%s\n' "$line" | cut -d' ' -f2)
    PIN_SHA=$(printf '%s\n' "$line" | cut -d' ' -f3)
    [ -n "$PIN_FN" ] && [ -n "$PIN_VER" ] && [ -n "$PIN_SHA" ] \
        || die "the pin record is malformed (want filename, version, sha256): $pins_file"
}

verify() {
    local destdir=$1 pins_file=${2:-$PIN_FILE}
    read_pin "$pins_file"
    local deb="$destdir/$PIN_FN"
    [ -f "$deb" ] || die "vendored kernel deb missing: $PIN_FN"
    local actual
    actual=$(sha256sum "$deb" | cut -d' ' -f1)
    [ "$actual" = "$PIN_SHA" ] \
        || die "hash mismatch: $PIN_FN (vendored $actual, pinned $PIN_SHA)"
    command -v dpkg-deb >/dev/null 2>&1 || die "dpkg-deb is not on this host; the deb cannot be inspected"
    local ver
    ver=$(dpkg-deb -f "$deb" Version)
    [ "$ver" = "$PIN_VER" ] || die "version mismatch: $PIN_FN (vendored $ver, pinned $PIN_VER)"
    # The artifact the bundle consumes must be inside: a signed image deb that
    # carries no vmlinuz is not the kernel.
    local members
    members=$(dpkg-deb -c "$deb" | grep -c 'boot/vmlinuz')
    [ "$members" -ge 1 ] || die "the deb carries no vmlinuz: $PIN_FN"
    printf 'verified: %s version %s sha256 %s\n' "$PIN_FN" "$PIN_VER" "$PIN_SHA"
}

fetch() {
    local destdir=$1 uri=${2:-}
    read_pin
    [ -n "$uri" ] || die "usage: fetch <destdir> <uri> — the archive URL the index states at fetch time"
    command -v curl >/dev/null 2>&1 || die "curl is not on this host; the fetch cannot run"
    mkdir -p "$destdir"
    # Bounded: the fetch is the one network act, and it returns or it fails.
    timeout 600 curl -fsS -o "$destdir/$PIN_FN" "$uri" || die "the fetch of $uri did not complete"
    verify "$destdir"
    printf 'fetched and verified: %s\n' "$destdir/$PIN_FN"
}

extract() {
    local destdir=$1 outfile=${2:-} pins_file=${3:-$PIN_FILE}
    [ -n "$outfile" ] || die "usage: extract <destdir> <outfile> [--pins <file>]"
    verify "$destdir" "$pins_file"
    local scratch
    scratch=$(mktemp -d)
    # shellcheck disable=SC2064  # expand now: the trap must name THIS scratch dir
    trap "rm -rf '$scratch'" RETURN
    dpkg-deb -x "$destdir/$PIN_FN" "$scratch"
    local vmlinuz
    vmlinuz=$(find "$scratch/boot" -name 'vmlinuz-*' -type f | head -1)
    [ -n "$vmlinuz" ] || die "extract: the deb's vmlinuz could not be located"
    mkdir -p "$(dirname -- "$outfile")"
    cp "$vmlinuz" "$outfile"
    chmod 644 "$outfile"
    printf 'extracted: %s -> %s (%s bytes)\n' "$PIN_FN" "$outfile" "$(wc -c <"$outfile" | tr -d ' ')"
}

# The synthetic kernel deb the selftest builds: a control and a fake vmlinuz,
# the same shape the real deb carries. dpkg-deb builds it; nothing here is
# fetched or guessed.
make_synthetic_deb() {
    local dir=$1 version=$2 with_vmlinuz=${3:-yes}
    local stage="$dir/stage-$version-$$"
    rm -rf "$stage"
    mkdir -p "$stage/DEBIAN"
    [ "$with_vmlinuz" = "yes" ] && mkdir -p "$stage/boot" && echo "fake-vmlinuz-$version" >"$stage/boot/vmlinuz-$version"
    cat >"$stage/DEBIAN/control" <<EOF
Package: linux-image-test
Version: $version
Architecture: amd64
Maintainer: Tabith test <test@tabith.invalid>
Description: synthetic kernel deb for the selftest
EOF
    dpkg-deb --build --root-owner-group "$stage" "$dir/linux-image-test_${version}_amd64.deb" >/dev/null
    rm -rf "$stage"
    printf 'linux-image-test_%s_amd64.deb %s %s\n' "$version" "$version" \
        "$(sha256sum "$dir/linux-image-test_${version}_amd64.deb" | cut -d' ' -f1)"
}

selftest() {
    local scratch
    scratch=$(mktemp -d)
    # shellcheck disable=SC2064  # expand now: the trap must name THIS scratch dir
    trap "rm -rf '$scratch'" EXIT

    make_synthetic_deb "$scratch" 0-test >"$scratch/pin-good.txt"
    cp "$scratch/linux-image-test_0-test_amd64.deb" "$scratch/debs/" 2>/dev/null || { mkdir -p "$scratch/debs"; cp "$scratch/linux-image-test_0-test_amd64.deb" "$scratch/debs/"; }

    # Happy path: verify passes, extract produces the vmlinuz.
    verify "$scratch/debs" "$scratch/pin-good.txt" >/dev/null
    extract "$scratch/debs" "$scratch/vmlinuz-out" "$scratch/pin-good.txt" >/dev/null
    [ -s "$scratch/vmlinuz-out" ] || die "selftest: extract produced no vmlinuz"

    # Paired negative (root §2): a tampered deb — one byte appended — reddens,
    # and the refusal names the file.
    cp "$scratch/debs/linux-image-test_0-test_amd64.deb" "$scratch/tampered-dir/" 2>/dev/null || { mkdir -p "$scratch/tampered-dir"; cp "$scratch/debs/linux-image-test_0-test_amd64.deb" "$scratch/tampered-dir/"; }
    printf 'x' >>"$scratch/tampered-dir/linux-image-test_0-test_amd64.deb"
    if ( verify "$scratch/tampered-dir" "$scratch/pin-good.txt" ) >/dev/null 2>&1; then
        die "selftest: a tampered deb was accepted — the pin check has no teeth"
    fi

    # Paired negative: a wrong-version pin reddens on the version, by name.
    # The realistic shape: the bytes match the pin (the vendored deb is what
    # it says) but the version field disagrees — a stale or mistyped version
    # in the record. Right sha, wrong version string: the hash passes, the
    # version check must catch it.
    mkdir -p "$scratch/wrongver-dir"
    cp "$scratch/debs/linux-image-test_0-test_amd64.deb" "$scratch/wrongver-dir/"
    awk -v sha="$(cut -d' ' -f3 "$scratch/pin-good.txt")" '{print $1, "9.9-wrong", sha}' "$scratch/pin-good.txt" >"$scratch/pin-wrongver.txt"
    if ( verify "$scratch/wrongver-dir" "$scratch/pin-wrongver.txt" ) >/dev/null 2>&1; then
        die "selftest: a wrong-version pin was accepted"
    fi

    # Paired negative: a deb with no vmlinuz reddens, by name.
    make_synthetic_deb "$scratch" 0-novm no >/dev/null
    mkdir -p "$scratch/novm-dir"
    cp "$scratch/linux-image-test_0-novm_amd64.deb" "$scratch/novm-dir/"
    printf 'linux-image-test_0-novm_amd64.deb 0-novm %s\n' \
        "$(sha256sum "$scratch/novm-dir/linux-image-test_0-novm_amd64.deb" | cut -d' ' -f1)" >"$scratch/pin-novm.txt"
    if ( verify "$scratch/novm-dir" "$scratch/pin-novm.txt" ) >/dev/null 2>&1; then
        die "selftest: a deb with no vmlinuz was accepted"
    fi

    # Paired negative: a missing deb reddens, by name.
    if ( verify "$scratch/empty-dir" "$scratch/pin-good.txt" ) >/dev/null 2>&1; then
        die "selftest: a missing deb was accepted"
    fi

    printf 'selftest: PASS\n'
}

case "${1:-}" in
    fetch)
        shift
        fetch "${1:-}" "${2:-}"
        ;;
    verify)
        shift
        destdir=${1:-}
        shift || true
        pins_file=$PIN_FILE
        if [ "${1:-}" = "--pins" ]; then pins_file=${2:-}; [ -n "$pins_file" ] || die "--pins needs a path"; fi
        verify "$destdir" "$pins_file"
        ;;
    extract)
        shift
        destdir=${1:-}
        outfile=${2:-}
        shift 2 || true
        pins_file=$PIN_FILE
        if [ "${1:-}" = "--pins" ]; then pins_file=${2:-}; [ -n "$pins_file" ] || die "--pins needs a path"; fi
        extract "$destdir" "$outfile" "$pins_file"
        ;;
    selftest)
        selftest
        ;;
    *)
        die "usage: fetch-guest-kernel.sh {fetch <destdir> <uri> | verify <destdir> [--pins <file>] | extract <destdir> <outfile> [--pins <file>] | selftest}"
        ;;
esac