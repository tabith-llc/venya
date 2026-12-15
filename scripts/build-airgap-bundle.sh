#!/usr/bin/env bash
# Copyright (c) 2026 Tabith LLC.
# Use of this source code is governed by the Business Source License 1.1
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1
#
# build-airgap-bundle.sh — the option-B artifact bundler for air-gapped
# installation (#5 / O39). Stages beside the install tarballs every artifact
# class the installers need but the network cannot deliver: the OS deb set
# (class 1), a cached uv binary (class 2), a pre-staged uv-managed CPython
# (class 3), the pinned-wheel wheelhouse (class 4), and the Rust toolchain +
# vendored crate tree for the executor filter extension (class 5). Classes 7
# and 8 are offline-capable as shipped and are not rebuilt here. The classes
# this header once cited and no longer carries: the docker-sbx vendor deb
# (leg 5138) and the sbx runtime (#53) — retired by the docker-sbx removal
# sweep (leg 5376): the vendor dependency is gone from the installers, and
# the microVM runtime is what ships. The QEMU deb #53 routes through the deb
# class and gets a NAMED SLOT (debs-qemu/) that this script folds into the
# install set when populated — that slot is the runtime now — but the artifact
# itself belongs to leg 5189.
#
# Committed-state rule: every product input (requirements, Cargo.lock, the
# tarballs) is read from a resolved git ref via `git archive` / the extracted
# tree — never from a working tree. Third-party fetches (apt archives, PyPI,
# astral.sh, rustup) happen on the BUILD host, which is allowed to have
# network; the gap binds the INSTALL side. The MANIFEST records every version
# the build resolved, so a rebuild on the same inputs and ref is comparable.
#
# Fail-closed: every step names its class and refuses a missing or empty
# artifact. `verify` re-checks the whole bundle against the MANIFEST by
# sha256 and names the class of any missing or altered file.
#
# Usage:
#   scripts/build-airgap-bundle.sh build <ref> <outdir>
#   scripts/build-airgap-bundle.sh verify <outdir>
#   scripts/build-airgap-bundle.sh selftest
#
# Env knobs (all optional): VENYA_BUNDLE_UV_VERSION (pin the uv fetch),
# VENYA_BUNDLE_RUST_TOOLCHAIN (default 1.100.0 — the toolchain that builds the
# filter extension at this face), VENYA_BUNDLE_PYTHON (default 3.14),
# VENYA_BUNDLE_QEMU_DEB_DIR (a directory of QEMU debs to fold into the named
# slot — leg 5189's artifact; absent means the slot ships empty),
# VENYA_BUNDLE_GUEST_KERNEL_URI (the archive URL the distro's own index states
# for the pinned guest kernel deb — leg 5365's artifact; REQUIRED for the guest
# bundle class, which refuses by name without it rather than guessing a pool
# path).
#
# The guest bundle class (#53, cell B6) stages the microVM guest as one named
# class under guest-bundle/: vmlinuz, rootfs.cpio.gz, initramfs.cpio.gz and the
# two pins records the install side re-verifies against. The staged
# initramfs.cpio.gz is the BOOT image (#5403): the rootfs tree overlaid onto
# the busybox/agent/init tree and repacked as one archive by the bundle
# builder's --rootfs, so the runtime's existing -initrd loads the distro
# userspace with no argv change. Its userspace is a
# BUILD-HOST fetch act, the shape classes 2/3/5 already use: the closure is
# resolved with apt-get --print-uris against an empty status file, downloaded,
# and every sha256 compared against the COMMITTED record
# scripts/guest-rootfs-pins.txt. The debs themselves are never committed; the
# pins record is text, and a deb whose bytes do not match the record is refused
# BY NAME — the record is the fetch-time proof carried forward (R1/R2).

set -euo pipefail

# This checkout's own root — where the committed pins records live. The product
# tree the build reads is still the ref's archive ($src); the records are inputs
# to the build, not products of it.
REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)

CORE_PKGS=(curl sudo nginx postgresql)
EXECUTOR_PKGS=(curl sudo build-essential sshpass)
RUST_TOOLCHAIN_PIN="${VENYA_BUNDLE_RUST_TOOLCHAIN:-1.100.0}"
PY_VERSION="${VENYA_BUNDLE_PYTHON:-3.14}"

info() { printf '[bundle] %s\n' "$*"; }
die() { printf '[bundle] REFUSED: %s\n' "$*" >&2; exit 1; }

usage() {
    sed -n '2,45p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
}

# ---------------------------------------------------------------------------
# Class 4 — the wheelhouse: every third-party pin the two requirement files
# name, resolved for THIS host's platform (the build host is the tested
# target shape; the MANIFEST records it). Marker-guarded pins (win32,
# emscripten) are evaluated by pip itself and skipped — the installers' own
# `uv pip install -r` skips them on Linux the same way, so the wheelhouse and
# the install agree by construction.
# ---------------------------------------------------------------------------
step_wheelhouse() {
    local src="$1" out="$2" work="$3"
    info "class 4: building the wheelhouse from the pinned requirements"
    cat "$src/venya-core-requirements.txt" "$src/venya-executor-requirements.txt" \
        | grep -E '^[A-Za-z0-9]' | sort -u > "$work/pins.txt"
    local npins
    npins=$(wc -l < "$work/pins.txt")
    [ "$npins" -gt 0 ] || die "class 4: the requirement files yielded zero pins — committed state is wrong"
    uv venv --seed --python "$PY_VERSION" "$work/whvenv" > /dev/null
    mkdir -p "$out/wheelhouse"
    # shellcheck disable=SC2086
    "$work/whvenv/bin/pip" download -r "$work/pins.txt" -d "$out/wheelhouse"
    # A pin with no environment marker MUST have an artifact: anything else is
    # a silent hole the install would hit with --no-index. Marker-guarded pins
    # (a ';' on the line) are platform-skipped by pip and by the installer alike.
    local missing=0 line pkg
    while IFS= read -r line; do
        case "$line" in *';'*) continue ;; esac
        pkg="${line%%==*}"
        local under="${pkg//-/_}"
        if ! ls "$out/wheelhouse" | grep -qi "^${under}-"; then
            info "class 4: NO ARTIFACT for unmarked pin: $line"
            missing=1
        fi
    done < "$work/pins.txt"
    [ "$missing" -eq 0 ] || die "class 4: wheelhouse is incomplete — pins above have no artifact"
    # Build backends: the requirements files carry the workspace's own projects as
    # path entries, and uv builds each from source under --no-index — the build
    # environment resolves through the SAME find-links, so every [build-system]
    # requires across the workspace must be in the wheelhouse too (measured at
    # the gate: "hatchling was not found in the provided package locations").
    local pyproj reqs
    : > "$work/buildreqs.txt"
    for pyproj in "$src"/pyproject.toml "$src"/packages/*/pyproject.toml; do
        [ -f "$pyproj" ] || continue
        reqs=$(awk '/^\[build-system\]/{f=1;next} /^\[/{f=0} f' "$pyproj" | grep '^requires' | grep -oE '"[^"]+"' | tr -d '"' || true)
        [ -n "$reqs" ] && printf '%s\n' "$reqs" >> "$work/buildreqs.txt"
    done
    sort -u "$work/buildreqs.txt" -o "$work/buildreqs.txt"
    # uv resolves `editables` ALONGSIDE hatchling when it builds the workspace's
    # directory entries (measured at the gate: the build-environment resolution
    # names `hatchling`, `editables~=0.3` together, and editables is not among
    # hatchling's base dependencies, so the sweep above skips it and uv's build
    # environment then cannot find it under --no-index).
    printf '%s\n' 'editables~=0.3' >> "$work/buildreqs.txt"
    sort -u "$work/buildreqs.txt" -o "$work/buildreqs.txt"
    if [ -s "$work/buildreqs.txt" ]; then
        info "class 4: staging the workspace build backends: $(tr '\n' ' ' < "$work/buildreqs.txt")"
        # shellcheck disable=SC2086
        "$work/whvenv/bin/pip" download -r "$work/buildreqs.txt" -d "$out/wheelhouse"
    fi
    info "class 4: $(ls "$out/wheelhouse" | wc -l) artifacts staged"
}

# ---------------------------------------------------------------------------
# Class 1 — the deb set: the transitive closure of the packages the two
# installers ask for, on THIS host's distro (the MANIFEST records it; the
# gate guest must match — a deb set is distro-shaped). `apt-get download`
# needs no root and ignores install state, so the set is complete on any host
# with the distro's package lists; <virtual> dependency names are excluded
# (their providers are real packages inside the closure — a dpkg -i that
# misses one fails loudly at install, which is the fail-closed posture).
# ---------------------------------------------------------------------------
step_debs() {
    local out="$1"
    info "class 1: resolving the deb closure for: ${CORE_PKGS[*]} + ${EXECUTOR_PKGS[*]}"
    mkdir -p "$out/debs"
    local closure
    closure=$(apt-cache depends --recurse \
        --no-recommends --no-suggests --no-conflicts --no-breaks --no-replaces --no-enhances \
        "${CORE_PKGS[@]}" "${EXECUTOR_PKGS[@]}" 2>/dev/null \
        | awk '/^[^ ]/{print}' | sed 's/:$//' \
        | grep -v '^<' | sed 's/:any$//;s/:amd64$//' | sort -u)
    [ -n "$closure" ] || die "class 1: the apt closure came back empty — package lists stale? run apt-get update on the build host"
    printf '%s\n' "$closure" > "$out/debs/.closure"
    ( cd "$out/debs" && printf '%s\n' "$closure" | xargs apt-get download ) || die "class 1: apt-get download failed — the set is incomplete"
    local count
    count=$(ls "$out/debs" | grep -c '\.deb$' || true)
    [ "$count" -gt 0 ] || die "class 1: the deb set is EMPTY — refusing to stage an empty class"
    # Every requested package name must itself be present among the debs.
    local pkg found
    for pkg in "${CORE_PKGS[@]}" "${EXECUTOR_PKGS[@]}"; do
        found=$(ls "$out/debs" | grep -c "^${pkg}_" || true)
        [ "$found" -gt 0 ] || die "class 1: no deb for the requested package '$pkg' — the closure is wrong"
    done
    info "class 1: $count debs staged (closure of ${#CORE_PKGS[*]}+${#EXECUTOR_PKGS[*]} requested names)"
}

# The named QEMU slot (#53 design §4): leg 5189 owns the artifact; this
# script ships the place and the fold mechanism. A populated slot (via
# VENYA_BUNDLE_QEMU_DEB_DIR) lands in debs-qemu/ AND is folded into the flat
# debs/ set, so the installer's existing dpkg path serves it with no door
# change; an empty slot ships with its README naming the owner.
# ---------------------------------------------------------------------------
# The guest bundle class (#53, cell B6). Three artifacts and the two pin
# records, staged as one named class. The userspace closure is fetched here —
# the build host may fetch, the gap binds the install side — and checked
# against the committed pins record; the kernel arrives through
# fetch-guest-kernel.sh, which verifies the pin on arrival; the two images are
# built by the builders that own them. Nothing here invents an input: a deb the
# archive no longer carries, or one whose bytes disagree with the record, is a
# named refusal.
# ---------------------------------------------------------------------------
GUEST_ROOTFS_PINS="$REPO_ROOT/scripts/guest-rootfs-pins.txt"

# The floor the rootfs builder refuses without. Duplicated here on purpose —
# that file is not this leg's to edit — and the duplication is guarded, not
# trusted: build-guest-rootfs.sh runs its own floor check during build, so a
# list that drifts fails the build by name rather than shipping a thin rootfs.
# sshpass and sudo ride the three shapes the product must serve (ssh-password,
# sudo password, ssh passphrase); the closure record beside this list carries
# them and their dependencies (libssl3t64/libcrypto.so.3, libnghttp2-14) so
# curl and ssh load.
GUEST_FLOOR_PKGS="ca-certificates coreutils curl dash git openssh-client sshpass sudo"

# The name the bytes arrive under is the URL's last segment, percent-DECODED:
# the archive serves `libzstd1_1.5.7%2bdfsg-…` while the pins record and the
# rootfs builder both speak the real name `libzstd1_1.5.7+dfsg-…`. Decoding here
# is what makes the two faces one face.
url_tail_decode() {
    printf '%b' "$(printf '%s' "$1" | sed 's/%\([0-9A-Fa-f]\{2\}\)/\\x\1/g')"
}

# The closure check, on its own so the selftest can drive it with synthetic debs
# and no network: every pinned deb present with the recorded bytes, and nothing
# on disk outside the record. Both directions name the file.
verify_closure_pins() {
    local debdir=$1 record=$2 got=0
    [ -f "$record" ] || die "guest bundle: the pins record does not exist: $record"
    [ -s "$record" ] || die "guest bundle: the pins record is empty: $record"
    local pin_file pin_version pin_sha actual missing=0 fn
    while read -r pin_file pin_version pin_sha; do
        [ -n "$pin_file" ] || continue
        if [ ! -f "$debdir/$pin_file" ]; then
            info "guest bundle: NO ARTIFACT for a pinned deb: $pin_file"
            missing=1
            continue
        fi
        actual=$(sha256sum "$debdir/$pin_file" | cut -d' ' -f1)
        if [ "$actual" != "$pin_sha" ]; then
            die "guest bundle: $pin_file does not match the pins record (recorded $pin_sha, fetched $actual) — the archive has moved or the bytes are not the distro's"
        fi
        got=$((got + 1))
    done < "$record"
    [ "$missing" -eq 0 ] || die "guest bundle: the closure is incomplete — pinned debs above were not fetched"
    [ "$got" -gt 0 ] || die "guest bundle: the pins record yielded zero debs"
    for fn in "$debdir"/*.deb; do
        [ -e "$fn" ] || continue
        want=$(basename "$fn")
        grep -q "^$want " "$record" \
            || die "guest bundle: $want is on disk but the pins record does not name it — an unrecorded byte would ride the bundle"
    done
    info "guest bundle: $got deb(s) verified against $(wc -l < "$record") pins"
}

# The class's own MANIFEST, in the SAME shape the bundle's carries — a `[files]`
# section of `sha256sum` lines, written from inside the directory. The bundle-level
# MANIFEST records every file too, but it sits one level up and the install-side
# knob points AT guest-bundle/, so the recorded shas of the pieces the installer
# verifies have to ride with them. Same format, same reader (`sha256sum -c`); no
# second record format exists. A function rather than a line, so the selftest can
# drive the real writer instead of a hand-built copy of its output.
write_guest_manifest() {
    local dir=$1
    {
        printf '# air-gap bundle manifest — the microVM guest class (#53, B6)\n'
        printf '\n[files]\n'
        ( cd "$dir" && find . -type f ! -name MANIFEST -print0 | sort -z | xargs -0 sha256sum )
    } > "$dir/MANIFEST"
}

step_guest_bundle() {
    local src="$1" out="$2" work="$3"
    info "guest bundle: staging the microVM guest (vmlinuz + rootfs + initramfs)"

    [ -f "$GUEST_ROOTFS_PINS" ] || die "guest bundle: the pins record is absent: $GUEST_ROOTFS_PINS"
    [ -s "$GUEST_ROOTFS_PINS" ] || die "guest bundle: the pins record is empty: $GUEST_ROOTFS_PINS"
    [ -n "${VENYA_BUNDLE_GUEST_KERNEL_URI:-}" ] \
        || die "guest bundle: VENYA_BUNDLE_GUEST_KERNEL_URI is not set — the archive URL the distro's index states for the pinned kernel deb; this class refuses rather than guessing a pool path"

    # (1) The userspace closure: resolve, download, and verify every byte
    # against the committed record. The record's filename is the POOL's
    # basename — the name the bytes arrive under; apt's own Filename field
    # carries the epoch ("git_1:2.53…"), which is a relation name, not a file.
    local debdir="$work/guest-debs"
    mkdir -p "$debdir"
    local uris="$work/guest-uris.txt"
    apt-get install --print-uris --no-install-recommends --yes \
        -o "Dir::State::status=$work/empty.status" $GUEST_FLOOR_PKGS 2>/dev/null \
        | grep "^'" > "$uris" || true
    [ -s "$uris" ] || die "guest bundle: the closure resolved to zero URIs — package lists stale, or the floor names a package this distro does not carry"
    local url fn got=0
    local want have
    while IFS= read -r line; do
        url=${line#\'}; url=${url%%\'*}
        fn=$(url_tail_decode "$(basename "${url%%\?*}")")
        timeout 300 curl -fsS -o "$debdir/$fn" "$url" \
            || die "guest bundle: the fetch of $fn did not complete"
    done < "$uris"

    # Every pinned deb must be on disk with the recorded bytes, and nothing on
    # disk may be outside the record. Both directions name the file.
    verify_closure_pins "$debdir" "$GUEST_ROOTFS_PINS"

    # (2) The kernel: fetch (verified against its own pin on arrival), then
    # extract the image the bundle carries.
    local kerndir="$work/guest-kernel"
    bash "$src/scripts/fetch-guest-kernel.sh" fetch "$kerndir" "$VENYA_BUNDLE_GUEST_KERNEL_URI" \
        || die "guest bundle: the pinned kernel deb could not be fetched and verified"
    mkdir -p "$out/guest-bundle"
    bash "$src/scripts/fetch-guest-kernel.sh" extract "$kerndir" "$out/guest-bundle/vmlinuz" \
        || die "guest bundle: the vmlinuz could not be extracted from the verified kernel deb"
    [ -s "$out/guest-bundle/vmlinuz" ] || die "guest bundle: the extracted vmlinuz is empty"

    # (3) The two images, by the builders that own them. Each refuses its own
    # holes by name: the rootfs builder for a missing or mismatched package, the
    # bundle builder for a rootfs with no agent in it — and, with --rootfs, for
    # a rootfs that would replace /agent or /init, carries no loader, or carries
    # no shell (#5403, R-3378). The initramfs built WITH --rootfs is the boot
    # image: the rootfs overlaid, repacked as one archive.
    bash "$src/scripts/build-guest-rootfs.sh" build "$work/guest-rootfs" \
        --packages "$debdir" --pins "$GUEST_ROOTFS_PINS" > /dev/null \
        || die "guest bundle: the rootfs build was refused — see the refusal above"
    [ -s "$work/guest-rootfs/rootfs.cpio.gz" ] || die "guest bundle: the rootfs build produced no image"
    install -m 0644 "$work/guest-rootfs/rootfs.cpio.gz" "$out/guest-bundle/rootfs.cpio.gz"

    bash "$src/scripts/build-microvm-bundle.sh" build "$work/guest-initramfs" \
        --rootfs "$work/guest-rootfs/rootfs.cpio.gz" > /dev/null \
        || die "guest bundle: the initramfs build was refused — see the refusal above"
    [ -s "$work/guest-initramfs/initramfs.cpio.gz" ] || die "guest bundle: the initramfs build produced no image"
    install -m 0644 "$work/guest-initramfs/initramfs.cpio.gz" "$out/guest-bundle/initramfs.cpio.gz"

    # (4) The pin records ride the bundle: the install side re-verifies what it
    # was given against the record the build was held to.
    install -m 0644 "$GUEST_ROOTFS_PINS" "$out/guest-bundle/guest-rootfs-pins.txt"
    install -m 0644 "$REPO_ROOT/scripts/guest-kernel-pin.txt" "$out/guest-bundle/guest-kernel-pin.txt"

    # (5) The recorded shas ride with the pieces (see write_guest_manifest above).
    write_guest_manifest "$out/guest-bundle"

    info "guest bundle: vmlinuz + rootfs.cpio.gz + initramfs.cpio.gz (the boot image: the rootfs overlaid, #5403) + 2 pin records staged"
}

step_qemu_slot() {
    local out="$1"
    mkdir -p "$out/debs-qemu"
    if [ -n "${VENYA_BUNDLE_QEMU_DEB_DIR:-}" ]; then
        [ -d "$VENYA_BUNDLE_QEMU_DEB_DIR" ] || die "QEMU slot: VENYA_BUNDLE_QEMU_DEB_DIR is not a directory"
        cp "$VENYA_BUNDLE_QEMU_DEB_DIR"/*.deb "$out/debs-qemu/" 2>/dev/null || true
    fi
    local n
    n=$(ls "$out/debs-qemu" 2>/dev/null | grep -c '\.deb$' || true)
    if [ "$n" -gt 0 ]; then
        cp "$out/debs-qemu"/*.deb "$out/debs/"
        info "QEMU slot: $n deb(s) folded into the install set (leg 5189's artifact)"
    else
        info "QEMU slot: shipping EMPTY — named place, artifact owned by leg 5189 (#53)"
    fi
}

# ---------------------------------------------------------------------------
# Class 2 — the uv binary: staged from the official installer into a scratch
# HOME, then copied out. The version rides in the MANIFEST; an operator pin
# goes through VENYA_BUNDLE_UV_VERSION (astral's own variable).
# ---------------------------------------------------------------------------
step_uv() {
    local out="$1" work="$2"
    info "class 2: staging the uv binary"
    mkdir -p "$out/uv" "$work/uvhome"
    if [ -n "${VENYA_BUNDLE_UV_VERSION:-}" ]; then
        HOME="$work/uvhome" UV_VERSION="$VENYA_BUNDLE_UV_VERSION" \
            sh -c 'curl -LsSf https://astral.sh/uv/install.sh | sh' > /dev/null 2>&1 \
            || die "class 2: the uv fetch failed (pinned version $VENYA_BUNDLE_UV_VERSION)"
    else
        HOME="$work/uvhome" sh -c 'curl -LsSf https://astral.sh/uv/install.sh | sh' > /dev/null 2>&1 \
            || die "class 2: the uv fetch failed"
    fi
    [ -f "$work/uvhome/.local/bin/uv" ] || die "class 2: the uv fetch produced no binary"
    install -m 0755 "$work/uvhome/.local/bin/uv" "$out/uv/uv"
    info "class 2: $("$out/uv/uv" --version) staged"
}

# ---------------------------------------------------------------------------
# Class 3 — the interpreter: uv's OWN managed install tree, staged under
# out/python. The installer door (VENYA_PYTHON_STAGED_DIR) copies it into
# UV_PYTHON_INSTALL_DIR before `uv python install` runs, and uv finds the
# existing managed install and fetches nothing — the same shape A's commit
# message names ("a pre-staged managed 3.14 under UV_PYTHON_INSTALL_DIR needs
# no variable at all"), with the staging done here instead of by hand.
# ---------------------------------------------------------------------------
step_python() {
    local out="$1"
    info "class 3: staging the managed CPython $PY_VERSION"
    mkdir -p "$out/python"
    UV_PYTHON_INSTALL_DIR="$out/python" UV_NO_PROGRESS=1 uv python install "$PY_VERSION" > /dev/null \
        || die "class 3: uv python install $PY_VERSION failed"
    local n
    n=$(find "$out/python" -maxdepth 1 -type d -name "cpython-*" | wc -l)
    [ "$n" -gt 0 ] || die "class 3: no cpython tree staged — class 3 is empty"
    info "class 3: $(find "$out/python" -maxdepth 1 -type d -name 'cpython-*' -printf '%f ')"
}

# ---------------------------------------------------------------------------
# Class 5 — the Rust toolchain + vendor tree. A fresh RUSTUP_HOME at the
# pinned toolchain (minimal profile) plus its CARGO_HOME shim bin — the pair
# rustup-init actually produces (the `rustup`/`cargo`/`rustc` shims land in
# $CARGO_HOME/bin, the real binaries in $RUSTUP_HOME/toolchains — a staged
# home without the shim bin is a toolchain nothing can invoke). Then
# `cargo vendor --locked` from the COMMITTED tree so the crate set is exactly
# Cargo.lock's. cargo vendor's own config snippet becomes
# rust/cargo-config.toml; the installer door copies the pair + vendor tree +
# config into the install and builds with --frozen (--locked --offline): a
# crate the lock names but the vendor tree lacks is a loud refusal, never a
# silent fetch.
# ---------------------------------------------------------------------------
step_rust() {
    local src="$1" out="$2"
    info "class 5: staging the Rust toolchain (pin $RUST_TOOLCHAIN_PIN) + vendor tree"
    mkdir -p "$out/rust"
    local RUSTUP_HOME="$out/rust/rustup"
    local CARGO_HOME="$src/.cargo-home-bundle"
    mkdir -p "$RUSTUP_HOME" "$CARGO_HOME"
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
        | env RUSTUP_HOME="$RUSTUP_HOME" CARGO_HOME="$CARGO_HOME" \
          sh -s -- -y --no-modify-path --profile minimal --default-toolchain "$RUST_TOOLCHAIN_PIN" \
        > /dev/null 2>&1 || die "class 5: the rustup fetch failed (toolchain pin $RUST_TOOLCHAIN_PIN)"
    # The shim bin is the invocable face: without it nothing can run the
    # toolchain. Refuse a home without it (the check that caught the first
    # draft of this step placing the pair wrongly).
    [ -x "$CARGO_HOME/bin/rustup" ] && [ -x "$CARGO_HOME/bin/cargo" ] \
        || die "class 5: the staged rustup produced no shim bin — the toolchain is uncallable"
    mkdir -p "$out/rust/cargo-home"
    cp -a "$CARGO_HOME/bin" "$out/rust/cargo-home/bin"
    ( cd "$src/packages/executor" && env RUSTUP_HOME="$RUSTUP_HOME" CARGO_HOME="$CARGO_HOME" \
        "$CARGO_HOME/bin/cargo" vendor --locked ) > "$out/rust/.vendor-stdout" \
        || die "class 5: cargo vendor --locked failed — Cargo.lock and the manifests disagree"
    mv "$src/packages/executor/vendor" "$out/rust/vendor"
    # cargo vendor prints the source-replacement config to stdout; keep the
    # snippet only (everything from the first '[' line), refusing anything
    # that does not carry the [source] table — an empty config would build
    # online, which is the one outcome this class must never produce.
    sed -n '/^\[/,$p' "$out/rust/.vendor-stdout" > "$out/rust/cargo-config.toml"
    grep -q '^\[source' "$out/rust/cargo-config.toml" \
        || die "class 5: cargo vendor produced no [source] config — refusing a bundle that would build online"
    rm -f "$out/rust/.vendor-stdout"
    local ncrates
    ncrates=$(ls "$out/rust/vendor" | wc -l)
    [ "$ncrates" -gt 0 ] || die "class 5: the vendor tree is empty"
    local pin_used
    pin_used=$(grep -o 'default_toolchain = "[^"]*"' "$RUSTUP_HOME/settings.toml" 2>/dev/null | cut -d'"' -f2)
    info "class 5: toolchain ${pin_used:-$RUST_TOOLCHAIN_PIN}, $ncrates vendored crate dirs"
}

# ---------------------------------------------------------------------------
# The serving scripts themselves: the installers and the shared library, from
# the committed ref, staged flat beside the tarballs — the serving-directory
# shape. A direct run sources the library from beside the script (no fetch);
# the sidecar is generated anyway so the piped shape's verification has a
# local origin to read.
# ---------------------------------------------------------------------------
step_scripts() {
    local sha="$1" out="$2"
    info "scripts: staging the serving set from the ref"
    # Names are derived from the ref's own tree listing, never typed: the
    # serving set is exactly the root-level install scripts plus the shared
    # library the installers source from beside themselves.
    local s common
    while IFS= read -r s; do
        git show "$sha:$s" > "$out/$s"
        chmod +x "$out/$s"
    done < <(git ls-tree --name-only "$sha" | awk -F/ '/^install-[^/]*\.sh$/ {print $1}')
    common=$(git ls-tree --name-only "$sha" | awk -F/ '/common\.sh$/ {print $1; exit}')
    [ -n "$common" ] || die "scripts: the shared library is not in the ref"
    git show "$sha:$common" > "$out/$common"
    chmod +x "$out/$common"
    ( cd "$out" && sha256sum "$common" > "$common.sha256" )
    info "scripts: serving set + the common-library sidecar staged"
}

# ---------------------------------------------------------------------------
# The tarballs themselves: git archive at the ref, gzip -n, prefix ./ — the
# byte-reproducible recipe install-scripts-README.md names. The executor
# tarball is byte-identical to the core tarball by design (whole-tree
# archive; component choice happens at install time).
# ---------------------------------------------------------------------------
step_tarballs() {
    local ref="$1" out="$2"
    info "tarballs: archiving $ref"
    git archive --format=tar --prefix=./ "$ref" | gzip -n > "$out/venya-core-install.tar.gz"
    cp "$out/venya-core-install.tar.gz" "$out/venya-executor-install.tar.gz"
    ( cd "$out" && sha256sum venya-core-install.tar.gz venya-executor-install.tar.gz > tarballs.sha256 )
    info "tarballs: staged with sha256 sidecars (the installer's non-https pin, #375/#327)"
}

# ---------------------------------------------------------------------------
# MANIFEST — the bundle's own record: git ref, host shape, every class's
# version and count, and a sha256 line per file. `verify` re-checks all of it.
# ---------------------------------------------------------------------------
write_manifest() {
    local ref="$1" sha="$2" out="$3"
    local os_preset
    os_preset=$(. /etc/os-release && echo "$PRETTY_NAME")
    {
        printf '# air-gap bundle manifest — built by scripts/build-airgap-bundle.sh\n'
        printf 'git_ref=%s\n' "$ref"
        printf 'git_sha=%s\n' "$sha"
        printf 'built_utc=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        printf 'build_host=%s\n' "$(hostname)"
        printf 'build_distro=%s\n' "$os_preset"
        printf 'build_arch=%s\n' "$(uname -m)"
        printf 'class1_deb_count=%s\n' "$(ls "$out/debs" | grep -c '\.deb$')"
        printf 'class1_deb_requested=%s\n' "${CORE_PKGS[*]} ${EXECUTOR_PKGS[*]}"
        printf 'class2_uv_version=%s\n' "$("$out/uv/uv" --version | awk '{print $2}')"
        printf 'class3_python_dirs=%s\n' "$(find "$out/python" -maxdepth 1 -type d -name 'cpython-*' -printf '%f ')"
        printf 'class4_wheel_count=%s\n' "$(ls "$out/wheelhouse" | wc -l)"
        printf 'class5_rust_toolchain=%s\n' "$(grep -o 'default_toolchain = "[^"]*"' "$out/rust/rustup/settings.toml" 2>/dev/null | cut -d'"' -f2 || echo "$RUST_TOOLCHAIN_PIN")"
        printf 'class5_vendor_dirs=%s\n' "$(ls "$out/rust/vendor" | wc -l)"
        printf 'qemu_slot_deb_count=%s\n' "$(ls "$out/debs-qemu" 2>/dev/null | grep -c '\.deb$' || true)"
        printf 'guest_bundle_kernel_pin=%s\n' "$(grep -v '^#' "$out/guest-bundle/guest-kernel-pin.txt" 2>/dev/null | head -1)"
        printf 'guest_bundle_rootfs_pins=%s\n' "$(wc -l < "$out/guest-bundle/guest-rootfs-pins.txt" 2>/dev/null || echo 0)"
        printf 'tarball_core_sha256=%s\n' "$(sha256sum "$out/venya-core-install.tar.gz" | cut -d' ' -f1)"
        printf 'tarball_executor_sha256=%s\n' "$(sha256sum "$out/venya-executor-install.tar.gz" | cut -d' ' -f1)"
        printf '\n[files]\n'
        ( cd "$out" && find . -type f ! -name MANIFEST -print0 | sort -z | xargs -0 sha256sum )
    } > "$out/MANIFEST"
    info "MANIFEST written"
}

write_readme() {
    local out="$1"
    cat > "$out/README.md" <<'EOF'
# Venya air-gap bundle (option B, #5/O39)

Staged beside the install tarballs. Every artifact class below closes one of
the scoping report's NO rows; classes 7 (CA material) and 8 (tarball + shared
library) are offline-capable as shipped and are not restaged here. The
docker-sbx vendor deb (leg 5138) and the sbx runtime (#53) retired with the
docker-sbx removal sweep (leg 5376); the QEMU deb #53 routes through the deb
class has its named slot in `debs-qemu/` (artifact owned by leg 5189; a
populated slot folds into `debs/` at build time).

| dir | class | installer door |
|---|---|---|
| `debs/` | 1 — OS packages | `VENYA_LOCAL_DEB_DIR=<bundle>/debs` |
| `uv/uv` | 2 — the uv binary | `VENYA_UV_LOCAL_BIN=<bundle>/uv/uv` |
| `python/` | 3 — CPython, uv-managed | `VENYA_PYTHON_STAGED_DIR=<bundle>/python` |
| `wheelhouse/` | 4 — pinned wheels | `VENYA_WHEELHOUSE_DIR=<bundle>/wheelhouse` |
| `rust/rustup` + `rust/cargo-home` | 5 — Rust toolchain | `VENYA_RUST_HOME_DIR=<bundle>/rust` |
| `rust/vendor` + `rust/cargo-config.toml` | 5 — crates, offline build | `VENYA_CARGO_VENDOR_DIR=<bundle>/rust/vendor` |
| `guest-bundle/` | the microVM guest (#53, B6): vmlinuz, rootfs, initramfs, pin records | `VENYA_GUEST_BUNDLE_DIR=<bundle>/guest-bundle` |
| `install-*.sh` + `venya-common.sh` (+ sidecar) | the serving set | run directly from beside the tarballs |

With all doors set and the tarballs local (`VENYA_TARBALL=file://...` +
`VENYA_TARBALL_SHA256`), the core and executor installers make zero outbound
connections. Place the bundle where the `venya` user can TRAVERSE it — a
directory under a 750 home (the usual `/home/<user>` shape) blocks the venv
step, which runs uv as venya and reads the wheelhouse path itself (measured:
os error 13 on `--find-links`). `/tmp` or `/opt` are fine; a home-directory
bundle needs the home made traversable first. The MANIFEST names every version
the build resolved; `verify` re-checks the whole bundle by sha256 and names
the class of any hole.
EOF
    info "README written"
}

# ---------------------------------------------------------------------------
# verify — the bundle's own paired negative: a missing class, an altered file,
# or an empty directory is refused, naming the class.
# ---------------------------------------------------------------------------
# The bundle's byte check, on its own so the selftest can drive it with a
# one-file bundle: every file the MANIFEST names is re-hashed, and a member whose
# bytes moved is refused with the file name sha256sum itself prints.
verify_manifest_files() {
    local out=$1
    [ -f "$out/MANIFEST" ] || die "verify: no MANIFEST in $out — this is not a built bundle"
    ( cd "$out" && sed -n '/^\[files\]/,$p' MANIFEST | tail -n +2 | sha256sum -c --quiet ) \
        || die "verify: sha256 mismatch — a file was altered or truncated (see sha256sum -c above)"
}

cmd_verify() {
    local out="$1"
    [ -f "$out/MANIFEST" ] || die "verify: no MANIFEST in $out — this is not a built bundle"
    local classdir
    for classdir in debs wheelhouse uv python rust/rustup rust/cargo-home/bin rust/vendor guest-bundle; do
        [ -d "$out/$classdir" ] || die "verify: MISSING CLASS — $classdir is absent"
    done
    local n_scripts
    n_scripts=$(ls "$out" | grep -c '^install-.*\.sh$' || true)
    [ "$n_scripts" -ge 3 ] || die "verify: MISSING — the serving scripts"
    ls "$out" | grep -q 'common\.sh$' || die "verify: MISSING — the shared library"
    ls "$out" | grep -q 'common\.sh\.sha256$' || die "verify: MISSING — the library sidecar"
    [ -x "$out/rust/cargo-home/bin/rustup" ] || die "verify: MISSING CLASS — the rust shim bin is absent"
    [ -f "$out/rust/cargo-config.toml" ] || die "verify: MISSING CLASS — rust/cargo-config.toml is absent"
    [ -f "$out/venya-core-install.tar.gz" ] || die "verify: MISSING — the core tarball"
    [ -f "$out/venya-executor-install.tar.gz" ] || die "verify: MISSING — the executor tarball"
    ls "$out/debs" | grep -q '\.deb$' || die "verify: MISSING CLASS — debs/ holds no .deb"
    ls "$out/wheelhouse" | grep -q . || die "verify: MISSING CLASS — wheelhouse/ is empty"
    ls "$out/uv" | grep -q '^uv$' || die "verify: MISSING CLASS — uv/uv is absent"
    find "$out/python" -maxdepth 1 -type d -name 'cpython-*' | grep -q . \
        || die "verify: MISSING CLASS — python/ holds no cpython tree"
    ls "$out/rust/vendor" | grep -q . || die "verify: MISSING CLASS — rust/vendor is empty"
    # The guest bundle class (#53, B6). Each piece is named on its own line, so
    # a hole says WHICH artifact went missing rather than only that a class did.
    local piece
    for piece in vmlinuz rootfs.cpio.gz initramfs.cpio.gz guest-rootfs-pins.txt guest-kernel-pin.txt MANIFEST; do
        [ -s "$out/guest-bundle/$piece" ] \
            || die "verify: MISSING CLASS — guest-bundle/$piece is absent or empty"
    done
    verify_manifest_files "$out"
    info "verify: bundle at $out is complete — every class present, every sha256 matches"
}

# ---------------------------------------------------------------------------
# selftest — the class's own paired negatives, offline. No network, no guest:
# synthetic debs stand in for the closure, so every refusal below is a check the
# suite has actually seen fail. A check nobody has seen fail is a check nobody
# has measured.
# ---------------------------------------------------------------------------
selftest() {
    local scratch
    scratch=$(mktemp -d)
    # shellcheck disable=SC2064  # expand now: the trap must name THIS scratch dir
    trap "rm -rf '$scratch'" EXIT

    local stage="$scratch/stage/payload"
    mkdir -p "$stage/DEBIAN"
    printf 'Package: payload\nVersion: 1-1\nArchitecture: all\nMaintainer: Tabith LLC <info@tabith.com>\nDescription: synthetic closure member for the selftest\n' > "$stage/DEBIAN/control"
    echo payload > "$stage/payload"
    mkdir -p "$scratch/debs"
    dpkg-deb --build --root-owner-group "$stage" "$scratch/debs/payload_1-1_all.deb" > /dev/null

    local record="$scratch/pins.txt"
    printf 'payload_1-1_all.deb 1-1 %s\n' "$(sha256sum "$scratch/debs/payload_1-1_all.deb" | cut -d' ' -f1)" > "$record"

    # Cell 1: the happy path — the record and the bytes agree.
    verify_closure_pins "$scratch/debs" "$record"

    # The refusal is asserted BY NAME, not by exit status alone. A cell that only
    # checks "nonzero" passes for the wrong reason: measured by planting, the
    # record-existence cell stayed green with the check deleted, because the shell
    # redirection error downstream also exits nonzero. Naming the reason is what
    # makes the cell point at the check it claims to guard.
    refuses() {
        local want=$1; shift
        local out rc=0
        out=$("$@" 2>&1) || rc=$?
        [ "$rc" -ne 0 ] || return 1
        printf '%s' "$out" | grep -qF "$want" || return 1
        return 0
    }

    # Cell 2 (negative): an absent pins record is refused, by name.
    refuses "the pins record does not exist" \
        verify_closure_pins "$scratch/debs" "$scratch/no-such-pins" \
        || die "selftest: an absent pins record was not refused BY NAME — the record check has no teeth"

    # Cell 3 (negative): an empty pins record is refused, by name.
    : > "$scratch/empty-pins"
    refuses "the pins record is empty" \
        verify_closure_pins "$scratch/debs" "$scratch/empty-pins" \
        || die "selftest: an empty pins record was not refused BY NAME"

    # Cell 4 (negative): a pinned deb that is not on disk is refused, by name.
    # The name in the assertion is the DEB's, not the word "incomplete": an
    # operator has to be told which artifact is missing. The record here carries
    # TWO pins and only one is on disk, on purpose — with a single missing pin the
    # zero-debs guard fires first and this check is masked (measured by planting:
    # deleting the completeness check left the cell green until the record grew a
    # second, present pin).
    local stage2="$scratch/stage2/payload2"
    mkdir -p "$stage2/DEBIAN"
    printf 'Package: payload2\nVersion: 2-2\nArchitecture: all\nMaintainer: Tabith LLC <info@tabith.com>\nDescription: second synthetic closure member\n' > "$stage2/DEBIAN/control"
    echo payload2 > "$stage2/payload"
    dpkg-deb --build --root-owner-group "$stage2" "$scratch/debs/payload2_2-2_all.deb" > /dev/null
    {
        printf 'payload_1-1_all.deb 1-1 %s\n' "$(sha256sum "$scratch/debs/payload_1-1_all.deb" | cut -d' ' -f1)"
        printf 'payload2_2-2_all.deb 2-2 %s\n' "$(sha256sum "$scratch/debs/payload2_2-2_all.deb" | cut -d' ' -f1)"
    } > "$record"
    mkdir -p "$scratch/debs-one"
    cp "$scratch/debs/payload_1-1_all.deb" "$scratch/debs-one/"
    refuses "NO ARTIFACT for a pinned deb: payload2_2-2_all.deb" \
        verify_closure_pins "$scratch/debs-one" "$record" \
        || die "selftest: a closure missing a pinned deb was not refused BY NAME — the completeness check has no teeth"

    # Cell 5 (negative): bytes that disagree with the record are refused, and the
    # refusal carries BOTH hashes — a mismatch that only says "mismatch" sends an
    # operator looking at the wrong artifact. Derived from the COMPLETE set, so
    # the completeness check cannot fire first and mask this one.
    mkdir -p "$scratch/complete"
    cp "$scratch/debs/payload_1-1_all.deb" "$scratch/debs/payload2_2-2_all.deb" "$scratch/complete/"
    mkdir -p "$scratch/tampered-debs"
    cp "$scratch/complete"/*.deb "$scratch/tampered-debs/"
    printf 'x' >> "$scratch/tampered-debs/payload_1-1_all.deb"
    refuses "does not match the pins record" \
        verify_closure_pins "$scratch/tampered-debs" "$record" \
        || die "selftest: a deb whose bytes disagree with the record was not refused BY NAME — the pin check has no teeth"

    # Cell 6 (negative): a deb on disk that the record does not name is refused.
    # Without this the class could carry an unrecorded byte and still pass.
    mkdir -p "$scratch/extra"
    cp "$scratch/complete"/*.deb "$scratch/extra/"
    cp "$scratch/complete/payload_1-1_all.deb" "$scratch/extra/unrecorded_9-9_all.deb"
    refuses "the pins record does not name it" \
        verify_closure_pins "$scratch/extra" "$record" \
        || die "selftest: an unrecorded deb was not refused BY NAME — the record is not the whole story"

    # Cell 7 (negative): the bundle's own byte check reddens on one altered
    # member, and names it. This is the MANIFEST's paired negative.
    mkdir -p "$scratch/bundle"
    echo original > "$scratch/bundle/member.txt"
    {
        printf 'git_ref=selftest\n'
        printf '\n[files]\n'
        ( cd "$scratch/bundle" && sha256sum member.txt )
    } > "$scratch/bundle/MANIFEST"
    verify_manifest_files "$scratch/bundle"
    echo altered > "$scratch/bundle/member.txt"
    refuses "sha256 mismatch" verify_manifest_files "$scratch/bundle" \
        || die "selftest: an altered bundle member was not refused BY NAME — the MANIFEST check has no teeth"

    # Cell 8 (negative): the recorded sha the class writes actually catches an
    # altered guest member, read back the way the install side reads it. The
    # installer verifies the pieces against the MANIFEST that rides inside
    # guest-bundle/; this cell proves that record is readable and that it bites —
    # a MANIFEST whose bytes do not match the files is worse than none, because it
    # looks like a check. The extraction is the installer's own awk form, so a
    # change to the record's shape reddens here too.
    #
    # The split, named: this cell guards the RECORD the class writes. The install
    # side's refusal is proved separately, by driving that block in isolation with
    # a mismatched member — the two scripts never source each other, so one
    # implementation cannot be shared, and each end is proved at its own end.
    mkdir -p "$scratch/gb"
    printf 'kernel-bytes\n' > "$scratch/gb/vmlinuz"
    printf 'rootfs-bytes\n' > "$scratch/gb/rootfs.cpio.gz"
    printf 'initramfs-bytes\n' > "$scratch/gb/initramfs.cpio.gz"
    write_guest_manifest "$scratch/gb"

    guest_recorded() { awk -v f="./$1" '$2 == f { print $1 }' "$scratch/gb/MANIFEST" | head -n1; }
    local piece rec act
    for piece in vmlinuz rootfs.cpio.gz initramfs.cpio.gz; do
        rec=$(guest_recorded "$piece")
        [ -n "$rec" ] || die "selftest: the class's MANIFEST carries no recorded sha for $piece"
        act=$(sha256sum "$scratch/gb/$piece" | cut -d' ' -f1)
        [ "$act" = "$rec" ] || die "selftest: $piece does not match the recorded sha the class wrote"
    done

    printf 'tampered\n' >> "$scratch/gb/vmlinuz"
    rec=$(guest_recorded vmlinuz)
    act=$(sha256sum "$scratch/gb/vmlinuz" | cut -d' ' -f1)
    [ "$act" != "$rec" ] \
        || die "selftest: an altered guest member still matched its recorded sha — the record has no teeth"

    # And a piece the record does not name is detected as unrecorded, which is the
    # installer's other refusal.
    printf 'surprise\n' > "$scratch/gb/unrecorded.bin"
    [ -z "$(guest_recorded unrecorded.bin)" ] \
        || die "selftest: an unrecorded member read back a sha — the record is not the whole story"

    printf 'selftest: PASS\n'
}

# ---------------------------------------------------------------------------

main_build() {
    local ref="$1" out="$2"
    git rev-parse --verify "${ref}^{commit}" > /dev/null || die "build: '$ref' is not a commit"
    local sha
    sha=$(git rev-parse "${ref}^{commit}")
    mkdir -p "$out"
    # WORK is a GLOBAL, not a local: the EXIT trap below outlives main_build, and a
    # local is out of scope at script exit — the trap would fire unbound and the
    # cleanup would silently fail (seen as "line 1: work: unbound variable").
    WORK=$(mktemp -d "${TMPDIR:-/tmp}/venya-bundle-XXXXXX")
    info "work area: $WORK (removed on exit; re-run to diagnose a refusal)"
    trap 'rm -rf "$WORK"' EXIT
    # Committed state only: the product tree the build reads is the ref's
    # archive, never this working tree.
    mkdir -p "$WORK/src"
    git archive "$sha" | tar -x -C "$WORK/src"
    step_wheelhouse "$WORK/src" "$out" "$WORK"
    step_debs "$out"
    step_qemu_slot "$out"
    step_guest_bundle "$WORK/src" "$out" "$WORK"
    step_uv "$out" "$WORK"
    step_python "$out"
    step_rust "$WORK/src" "$out"
    step_scripts "$sha" "$out"
    step_tarballs "$sha" "$out"
    write_manifest "$ref" "$sha" "$out"
    write_readme "$out"
    info "bundle staged at $out — next: carry it to the enclave, set the doors named in README.md"
}

main() {
    local mode="${1:-}"
    case "$mode" in
        build)
            [ $# -eq 3 ] || usage
            main_build "$2" "$3"
            ;;
        verify)
            [ $# -eq 2 ] || usage
            cmd_verify "$2"
            ;;
        selftest)
            selftest
            ;;
        *) usage ;;
    esac
}

main "$@"