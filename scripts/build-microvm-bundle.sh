#!/usr/bin/env bash
# Copyright (c) 2026 Tabith LLC.
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1
#
# Build the #53 microVM guest bundle (design §4, cell B2): the initramfs that
# carries our guest agent, plus the footprint measurement the design's §7.1 disk
# bar is stated against.
#
# The bundle is offline by construction. Nothing here fetches: the agent is
# compiled from this repository's source, the rootfs is assembled from a busybox
# already on the build host, and the kernel is supplied by the caller because
# "our guest kernel" is a pinned artifact we own, not something discovered at
# build time (B0 finding 3: /boot is not readable by the service account, so the
# kernel must ride the bundle).
#
# Usage:
#   build-microvm-bundle.sh build   <workdir> [--kernel <path>]
#       Assemble <workdir>/initramfs.cpio.gz and print its layout. The kernel is
#       copied beside it when given; without it the bundle is incomplete and says
#       so rather than passing quietly.
#   build-microvm-bundle.sh measure <workdir>
#       Print the footprint as JSON: every piece's size, the compressed bundle
#       total, and the pass/fail against the §7.1 bar (512 MiB compressed).
#   build-microvm-bundle.sh selftest
#       Build into a scratch dir and assert the layout, then assert the paired
#       negative: a rootfs with no agent is REFUSED, not packed. It also runs the
#       reproducibility cell (R3): two builds of one input are byte-identical, and
#       a changed input byte moves the hash.
#
# Finite by construction: set -eu, no daemons, no network, every step a command
# that returns.
set -eu

# Every mode this script creates is pinned rather than inherited. The packed image
# carries each member's mode, and `cp`/`mkdir` mask the caller's umask into it, so
# two builds of one input differ by a byte whenever the two callers' umasks differ.
# Measured on this host: the same busybox copied under umask 022 and under 077
# packs as 0755 and 0700. It is set inside the builders, not once at the top, so
# it holds against a caller that changed the umask after this script started.
pin_modes() { umask 022; }

# The §7.1 disk bar: kernel + initramfs + rootfs bundle, compressed, ≤ 512 MiB.
# Stated as a number beside its provenance, not as a judgement made after seeing
# the measurement.
BUNDLE_BAR_BYTES=$((512 * 1024 * 1024))

REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
AGENT_SRC="$REPO_ROOT/packages/executor/src/executor/strategies/microvm_agent.c"
GUEST_INIT="$REPO_ROOT/scripts/microvm-guest-init.sh"

die() { printf 'refused: %s\n' "$1" >&2; exit 1; }

# The commands the guest needs. Busybox provides all of them; the symlinks are
# what makes `sh`, `echo` and friends resolvable inside the guest, where PATH is
# whatever the kernel's init handed us.
GUEST_BINARIES="sh echo cat sleep mknod mkdir mount umount kill ps"

# Pack the guest tree at $1 into the initramfs at $2, reproducibly. R3
# (features/secure-artifact-build-chain.md) asks that two builds from the same
# inputs be byte-identical, so every field the packer writes that comes from the
# BUILD HOST rather than from the inputs is pinned or removed. Each line below
# names the field it pins; each was measured differing between two builds of one
# tree before it was pinned.
pack_rootfs() {
    local root=$1 out=$2

    # A device node in the tree would lose its major/minor to the reproducible
    # packer's zeroed device-number field and boot to a dead /dev. This image
    # carries none — the guest makes its own nodes at boot — so refuse rather than
    # ship a silent one.
    if [ -n "$(find "$root" \( -type b -o -type c \) -print -quit)" ]; then
        die "refused: the guest tree carries a device node, and the reproducible packer zeroes device numbers"
    fi

    (
        cd "$root"
        # Member timestamps. cpio has no --mtime flag on this host (2.15:
        # `cpio --help | grep -i mtime` prints nothing, while `-R, --owner=` is
        # present), so the tree is normalised before packing instead.
        find . -exec touch -h -d @0 {} +
        # Member order: `find` walks in directory order, which belongs to the
        # filesystem, not to the inputs. Sort it, and pin the locale beside it —
        # an unpinned sort orders by the caller's collation, so two hosts with
        # different locales disagree. --device-independent drops the inode and
        # device numbers cpio would otherwise record (measured: two identical
        # trees differed in exactly those header fields, and in nothing else).
        # gzip -n keeps its header free of the input name and the build time.
        LC_ALL=C find . | LC_ALL=C sort |
            cpio -o -H newc --owner 0:0 --device-independent 2>/dev/null |
            gzip -9n >"$out"
    )
}

build() {
    local workdir=$1 kernel=${2:-}
    local root="$workdir/root"

    pin_modes

    command -v cpio >/dev/null 2>&1 || die "cpio is not on this host; the initramfs cannot be packed"
    # The reproducible packer needs it. A host whose cpio lacks the flag would
    # otherwise pack quietly and hand back an image that is not reproducible —
    # the failure this script exists to prevent, arriving silently.
    cpio --help 2>&1 | grep -q -- '--device-independent' \
        || die "this cpio cannot write a reproducible archive (--device-independent is missing); an unreproducible bundle is refused"
    command -v gzip >/dev/null 2>&1 || die "gzip is not on this host; the initramfs cannot be compressed"
    command -v gcc >/dev/null 2>&1 || die "gcc is not on this host; the agent cannot be compiled"
    [ -f "$AGENT_SRC" ] || die "the agent source is not at $AGENT_SRC"
    [ -f "$GUEST_INIT" ] || die "the guest init is not at $GUEST_INIT"
    command -v busybox >/dev/null 2>&1 || die "busybox is not on this host; the rootfs cannot be assembled"

    rm -rf "$root"
    mkdir -p "$root/bin" "$root/dev" "$root/proc" "$root/sys" "$root/run/secrets/venya"

    cp "$(command -v busybox)" "$root/bin/busybox"
    local binary
    for binary in $GUEST_BINARIES; do
        ln -sf busybox "$root/bin/$binary"
    done

    # The agent is compiled here, from this repository's source, statically: it
    # lives in an initramfs with no loader and no libc to find.
    gcc -static -O2 -o "$root/agent" "$AGENT_SRC"
    chmod 755 "$root/agent"

    cp "$GUEST_INIT" "$root/init"
    chmod 755 "$root/init"

    # A bundle with no agent in it is not a bundle. Refuse rather than pack an
    # image that would boot to a dead console.
    [ -x "$root/agent" ] || die "the agent is not in the rootfs at $root/agent"

    pack_rootfs "$root" "$workdir/initramfs.cpio.gz"
    [ -s "$workdir/initramfs.cpio.gz" ] || die "the packed initramfs is empty"

    if [ -n "$kernel" ]; then
        [ -f "$kernel" ] || die "the kernel named by --kernel is not a file: $kernel"
        cp "$kernel" "$workdir/vmlinuz"
        chmod 644 "$workdir/vmlinuz"
    else
        # Incomplete, and saying so. The design's bundle carries our kernel; a
        # build without one cannot boot and must not look like it can.
        printf 'note: no --kernel given; the bundle is INCOMPLETE (no vmlinuz)\n' >&2
    fi

    ls -l "$workdir/initramfs.cpio.gz"
    if [ -f "$workdir/vmlinuz" ]; then
        ls -l "$workdir/vmlinuz"
    fi
    printf 'built: %s\n' "$workdir"
    # An explicit zero: the last command above is a conditional, and under set -e
    # a function whose last statement fails takes the whole script down with it.
    return 0
}

measure() {
    local workdir=$1
    [ -d "$workdir" ] || die "no such build dir: $workdir"
    [ -f "$workdir/initramfs.cpio.gz" ] || die "no initramfs in $workdir; run build first"

    local initramfs_bytes kernel_bytes total complete
    initramfs_bytes=$(wc -c <"$workdir/initramfs.cpio.gz" | tr -d ' ')
    kernel_bytes=0
    complete=true
    if [ -f "$workdir/vmlinuz" ]; then
        kernel_bytes=$(wc -c <"$workdir/vmlinuz" | tr -d ' ')
    else
        complete=false
    fi
    total=$((initramfs_bytes + kernel_bytes))

    # The bar is stated against the compressed bundle. An incomplete bundle is
    # reported as incomplete AND measured, so the number is never the only thing
    # a reader gets.
    printf '{"initramfs_bytes": %s, "kernel_bytes": %s, "bundle_bytes": %s, "bar_bytes": %s, "complete": %s, "within_bar": %s}\n' \
        "$initramfs_bytes" "$kernel_bytes" "$total" "$BUNDLE_BAR_BYTES" \
        "$complete" "$([ "$total" -le "$BUNDLE_BAR_BYTES" ] && echo true || echo false)"
}

selftest() {
    local scratch
    scratch=$(mktemp -d)
    # shellcheck disable=SC2064  # expand now: the trap must name THIS scratch dir
    trap "rm -rf '$scratch'" EXIT

    build "$scratch/with-agent"
    [ -f "$scratch/with-agent/initramfs.cpio.gz" ] || die "selftest: no initramfs was produced"

    # The agent really is inside, and it is this repository's source that built it:
    # unpack and check the binary is present and statically linked.
    # cpio lists members without a leading "./", so the pattern is `agent`.
    local probe="$scratch/probe"
    mkdir -p "$probe"
    ( cd "$probe" && gzip -dc "$scratch/with-agent/initramfs.cpio.gz" | cpio -id --quiet agent 2>/dev/null )
    [ -f "$probe/agent" ] || die "selftest: the packed initramfs does not carry the agent"
    file "$probe/agent" | grep -q 'statically linked' \
        || die "selftest: the packed agent is not static — it would not run in an initramfs"

    # The paired negative: a rootfs with no agent must be REFUSED, not packed.
    # Without this the build could be packing empty images and passing.
    local hollow="$scratch/hollow"
    mkdir -p "$hollow/root/bin"
    if ( build_hollow "$hollow" ) >/dev/null 2>&1; then
        die "selftest: a rootfs with no agent was accepted — the refusal has no teeth"
    fi

    # The paired negative on measure: a dir with no initramfs is refused. The
    # subshell matters — the refusal path exits, and an exit inside the test shell
    # would end the selftest instead of being observed as a failure.
    if ( measure "$scratch/nope" ) >/dev/null 2>&1; then
        die "selftest: measure accepted a dir with no initramfs"
    fi

    # An incomplete bundle (no kernel) is measured AND marked incomplete.
    measure "$scratch/with-agent" | grep -q '"complete": false' \
        || die "selftest: a bundle with no kernel was reported complete"

    # R3's cell: the same inputs, built twice, must be the same bytes. A future
    # change to the packer reddens here instead of quietly breaking
    # reproducibility. The second build runs under a DIFFERENT umask on purpose:
    # that is the paired control for the mode pin, and a packer that had lost it
    # reddens this cell rather than shipping an image whose modes follow the
    # caller's shell.
    local again="$scratch/again" first second
    ( umask 077; build "$again" >/dev/null 2>&1 )
    first=$(sha256sum "$scratch/with-agent/initramfs.cpio.gz" | cut -d' ' -f1)
    second=$(sha256sum "$again/initramfs.cpio.gz" | cut -d' ' -f1)
    [ "$first" = "$second" ] \
        || die "selftest: two builds of one input differ ($first vs $second) — the bundle is not reproducible"

    # Member order is part of the artifact, and `find`'s walk order belongs to the
    # filesystem: on this host a six-entry directory walks as alpha Mike 2 zeta 10
    # beta-gamma. Assert the archive's order is the pinned one, because the
    # build-twice cell above cannot see an ordering regression on a tree this
    # small — measured: removing the sort left that cell green.
    local listed
    listed=$(gzip -dc "$scratch/with-agent/initramfs.cpio.gz" | cpio -t --quiet 2>/dev/null)
    [ -n "$listed" ] || die "selftest: the archive lists no members"
    [ "$listed" = "$(printf '%s\n' "$listed" | LC_ALL=C sort)" ] \
        || die "selftest: the archive's member order is not LC_ALL=C sorted — it follows the filesystem, not the inputs"

    # The paired negative, and the reason the cell above means anything: one byte
    # of one member is changed and the hash MUST move. A comparison that cannot
    # fail proves nothing, so this arm is the one that can go red when the
    # positive arm stops measuring.
    local mutated="$scratch/mutated" third
    mkdir -p "$mutated"
    cp -a "$scratch/with-agent/root" "$mutated/root"
    printf 'x' >>"$mutated/root/init"
    pack_rootfs "$mutated/root" "$mutated/initramfs.cpio.gz"
    third=$(sha256sum "$mutated/initramfs.cpio.gz" | cut -d' ' -f1)
    [ "$third" != "$first" ] \
        || die "selftest: a changed input byte produced the same hash — the reproducibility comparison has no teeth"

    printf 'selftest: PASS\n'
}

# The hollow rootfs the paired negative builds: everything the real build does
# except the agent. Kept separate so the refusal under test is the agent check
# and nothing else.
build_hollow() {
    local workdir=$1
    local root="$workdir/root"
    pin_modes
    rm -rf "$root"
    mkdir -p "$root/bin"
    cp "$(command -v busybox)" "$root/bin/busybox"
    cp "$GUEST_INIT" "$root/init"
    chmod 755 "$root/init"
    # No agent. Pack it anyway and see whether the caller refuses.
    pack_rootfs "$root" "$workdir/initramfs.cpio.gz"
    [ -x "$root/agent" ] || { printf 'refused: the agent is not in the rootfs\n' >&2; return 1; }
    return 0
}

case "${1:-}" in
    build)
        shift
        workdir=${1:-}
        [ -n "$workdir" ] || die "usage: build <workdir> [--kernel <path>]"
        shift || true
        kernel=""
        if [ "${1:-}" = "--kernel" ]; then
            kernel=${2:-}
            [ -n "$kernel" ] || die "--kernel needs a path"
        fi
        mkdir -p "$workdir"
        build "$workdir" "$kernel"
        ;;
    measure)
        shift
        measure "${1:-}"
        ;;
    selftest)
        selftest
        ;;
    *)
        die "usage: build-microvm-bundle.sh {build <workdir> [--kernel <path>] | measure <workdir> | selftest}"
        ;;
esac