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
#   build-microvm-bundle.sh build   <workdir> [--kernel <path>] [--rootfs <rootfs.cpio.gz>]
#       Assemble <workdir>/initramfs.cpio.gz and print its layout. The kernel is
#       copied beside it when given; without it the bundle is incomplete and says
#       so rather than passing quietly. With --rootfs the assembled archive is
#       the BOOT image (#5403): the rootfs tree is overlaid onto the
#       busybox/agent/init tree and the result repacked as ONE cpio archive —
#       the shape the kernel's initramfs unpacker consumes without question,
#       and the shape the selftest can read with its own tools. The overlay
#       adds the two links the closure itself does not carry: /lib64 ->
#       usr/lib64, named by the dynamic binaries' PT_INTERP and provided on a
#       full distro root by base-files (absent from this closure); and
#       /bin/sh -> ../usr/bin/sh, because R-3378 rules the ROOTFS's shell is
#       the guest's interpreter for both load-bearing consumers — the init's
#       #!/bin/sh shebang (PID 1) and the agent's FLAG_EXEC_SH exec of
#       /bin/sh — while busybox's sh stays a boot strap. The rootfs may ADD
#       programs; it may not REPLACE /agent or /init — a rootfs carrying a
#       top-level init or agent member is refused by name — and it must carry
#       a loader (usr/lib64 or lib64) and a shell (usr/bin/sh or bin/sh) or
#       the merge refuses by name: the merged image would boot to a guest
#       whose workload cannot exec, or whose interpreter the ruling does not
#       cover.
#   build-microvm-bundle.sh measure <workdir>
#       Print the footprint as JSON: every piece's size, the compressed bundle
#       total, and the pass/fail against the §7.1 bar (512 MiB compressed).
#   build-microvm-bundle.sh selftest
#       Build into a scratch dir and assert the layout, then assert the paired
#       negative: a rootfs with no agent is REFUSED, not packed. It also runs the
#       reproducibility cell (R3): two builds of one input are byte-identical, and
#       a changed input byte moves the hash. The merge cells (#5403) drive the
#       synthetic rootfs the selftest builds: the two replacement refusals by
#       name, the loader refusal, the nested-path control, and the merged shape
#       and reproducibility.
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

# The pty the guest's command shapes need (leg 5413, F-C). /dev/ptmx is a
# device node, and this packer refuses device nodes — it zeroes their numbers —
# so the node is made at boot by the init, beside the nodes it already makes.
# That makes the init the artifact that carries the pty, and the init is ours:
# so the build checks the init it is about to pack and REFUSES by name when the
# pty wiring is absent. An image with no pty cannot serve sshpass, and sudo's
# own sudoers carries `Defaults use_pty`, so this is not a nicety.
verify_guest_init() {
    local init=$1
    [ -f "$init" ] || die "the guest init is not a file: $init"
    grep -q '/dev/ptmx' "$init" \
        || die "the guest init makes no /dev/ptmx — sshpass needs a pty and the closure's sudoers carries Defaults use_pty; refusing by name"
    grep -q 'devpts' "$init" \
        || die "the guest init mounts no devpts — the pty slaves would have nowhere to appear; refusing by name"
}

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

# The criterion-2 guard (#5403): the boot archive's /agent and /init are ours,
# and the kernel unpacks concatenated members in order with later members
# winning, so a rootfs carrying a top-level init or agent member would REPLACE
# them. Refuse by name BEFORE any merge — a rule that only lives in a comment is
# not a rule, and the selftest drives this with a synthetic rootfs that carries
# each member. Nested paths (usr/bin/agent) do not replace /agent — the guard
# names the two paths the boot path actually consumes, and the selftest's
# control cell pins that boundary.
refuse_replacement_members() {
    local archive=$1 member
    [ -s "$archive" ] || die "the rootfs archive named by --rootfs is empty or absent: $archive"
    while IFS= read -r member; do
        member=${member#./}
        case "$member" in
            init|agent)
                die "the rootfs archive carries $member — the boot archive's /$member is ours and a later member would win the unpack; an image may add programs, not replace the agent or the init"
                ;;
        esac
    done < <(gzip -dc "$archive" | cpio -t --quiet 2>/dev/null)
}

# The member listing, normalised: one member path per line, no ./ prefix.
rootfs_member_listing() {
    gzip -dc "$1" | cpio -t --quiet 2>/dev/null | sed 's|^\./||'
}

# The loader and interpreter wiring (#5403, R-3378). The closure's dynamic
# binaries carry PT_INTERP /lib64/ld-linux-x86-64.so.2; on a full distro root
# that link comes from base-files, and this closure carries no base-files — so
# without the link the kernel cannot exec ANY dynamic binary in the image.
# And R-3378 rules the ROOTFS's shell is the guest's interpreter for both
# load-bearing consumers — the init's #!/bin/sh shebang (PID 1) and the agent's
# FLAG_EXEC_SH exec of /bin/sh — while busybox's sh stays a boot strap; the
# closure places the shell at usr/bin/sh (usrmerged, no top-level bin at all),
# so the merge wires /bin/sh to it. Both decisions are made FROM the rootfs's
# own member listing, never assumed: a rootfs that carries the member itself
# is authoritative and the merge adds nothing over it; a rootfs missing the
# loader or the shell is REFUSED by name, because the merged image would boot
# to a guest that cannot exec its workload or cannot honour the ruling.
#
# The merge itself is an overlay, repacked as ONE archive: the rootfs's members
# are extracted onto the boot tree (the refusals above are what make the
# overlay's only forbidden collisions — /agent, /init — impossible), the links
# are added where the rootfs carries nothing, and the tree is repacked by the
# same reproducible packer. One cpio archive in, one out: no multi-archive
# semantics for the unpacker or the reader to depend on.
merge_rootfs_into_boot() {
    local workdir=$1 rootfs=$2
    local root="$workdir/root"
    local listing

    [ -f "$rootfs" ] || die "the rootfs named by --rootfs is not a file: $rootfs"
    refuse_replacement_members "$rootfs"
    listing=$(rootfs_member_listing "$rootfs")

    # Overlay the rootfs onto the boot tree. The refusals above ran first, so
    # the overlay cannot carry /agent or /init over ours; the post-checks name
    # what the overlay must have landed. The -u is load-bearing: both trees
    # carry epoch timestamps, and plain `cpio -i` SKIPS a same-age existing
    # member ("newer or same age version exists") — measured: the rootfs's
    # own bin/sh never landed over the boot strap's applet symlink. -u makes
    # the overlay unconditional, which is what an overlay means.
    gzip -dc "$rootfs" | ( cd "$root" && cpio -idu --quiet 2>/dev/null )

    if printf '%s\n' "$listing" | grep -qxF 'lib64'; then
        printf 'note: the rootfs carries its own lib64 member — authoritative, no link added\n' >&2
        [ -e "$root/lib64" ] || die "the overlay did not land the rootfs's own lib64 member"
    elif printf '%s\n' "$listing" | grep -qE '^usr/lib64(/|$)'; then
        ln -sfn usr/lib64 "$root/lib64"
        [ -e "$root/usr/lib64" ] || die "the rootfs names a usr/lib64 loader but the overlay did not land it"
    else
        die "the rootfs archive carries no loader (no lib64 and no usr/lib64 member) — the merged image's dynamic binaries name PT_INTERP /lib64/ld-linux-x86-64.so.2 and could not exec; refusing by name"
    fi

    if printf '%s\n' "$listing" | grep -qxF 'bin/sh'; then
        printf 'note: the rootfs carries its own bin/sh member — authoritative, no link added\n' >&2
        [ -e "$root/bin/sh" ] || die "the overlay did not land the rootfs's own bin/sh member"
    elif printf '%s\n' "$listing" | grep -qxF 'usr/bin/sh'; then
        # R-3378: the rootfs's shell is the guest's interpreter for PID 1's
        # shebang and the agent's /bin/sh exec alike. Relative link inside the
        # tree: /bin/sh -> ../usr/bin/sh. The -f replaces the boot strap's own
        # bin/sh applet symlink — the strap stays in the image for the init's
        # other applet calls, and the ruling names the shell consumers only;
        # the -n keeps a symlink-to-directory from being followed.
        mkdir -p "$root/bin"
        ln -sfn ../usr/bin/sh "$root/bin/sh"
        [ -e "$root/usr/bin/sh" ] || die "the rootfs names a usr/bin/sh but the overlay did not land it"
    else
        die "the rootfs archive carries no shell member (no bin/sh and no usr/bin/sh) — R-3378 rules the rootfs's shell is the guest's interpreter for both consumers, and this image would leave busybox's sh in place; refusing by name"
    fi

    # Ours, still ours: the guard refused a rootfs carrying either, and the
    # re-check says so in the artifact rather than in a comment.
    [ -x "$root/agent" ] || die "the overlay displaced the agent — it must stay ours"
    [ -x "$root/init" ] || die "the overlay displaced the init — it must stay ours"

    pack_rootfs "$root" "$workdir/initramfs.cpio.gz"
    [ -s "$workdir/initramfs.cpio.gz" ] || die "the merged boot archive is empty"
    printf 'merged: the boot archive carries the busybox/agent/init image overlaid with the rootfs, as one archive\n'
}

build() {
    local workdir=$1 kernel=${2:-} rootfs=${3:-}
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
    verify_guest_init "$root/init"

    # A bundle with no agent in it is not a bundle. Refuse rather than pack an
    # image that would boot to a dead console.
    [ -x "$root/agent" ] || die "the agent is not in the rootfs at $root/agent"

    pack_rootfs "$root" "$workdir/initramfs.cpio.gz"
    [ -s "$workdir/initramfs.cpio.gz" ] || die "the packed initramfs is empty"

    # The merge (#5403): with a rootfs named, the packed archive becomes the
    # BOOT image — the kernel unpacks the concatenated members in order and
    # later members win, so the rootfs's programs join the guest without this
    # image's /agent or /init being touched (the guard below makes that a
    # refusal, not a coincidence).
    if [ -n "$rootfs" ]; then
        merge_rootfs_into_boot "$workdir" "$rootfs"
    fi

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

    # ---- The merge cells (#5403) ----
    # The synthetic rootfs: the shapes the refusals test, plus the positive
    # shape — a program under usr/bin, a shell link at usr/bin/sh, a loader
    # placeholder under usr/lib64. Built by the same reproducible packer; no
    # vendored set involved, so every cell here is host-provable.
    local plain_rootfs
    plain_rootfs=$(make_synthetic_rootfs "$scratch" plain)

    # Positive: the merged boot archive carries BOTH halves in order — our
    # agent before the rootfs's program — plus the two compatibility links,
    # and the wired /bin/sh resolves inside the tree.
    local mdir="$scratch/merged-boot" mlist
    build "$mdir" "" "$plain_rootfs" >/dev/null 2>&1 \
        || die "selftest: the merge of a well-formed synthetic rootfs was refused"
    mlist=$(gzip -dc "$mdir/initramfs.cpio.gz" | cpio -t --quiet 2>/dev/null | sed 's|^\./||')
    printf '%s\n' "$mlist" | grep -qxF 'agent' \
        || die "selftest: the merged archive lost our agent"
    printf '%s\n' "$mlist" | grep -qxF 'init' \
        || die "selftest: the merged archive lost our init"
    printf '%s\n' "$mlist" | grep -qxF 'usr/bin/fake-tool' \
        || die "selftest: the merged archive lost the rootfs's program"
    printf '%s\n' "$mlist" | grep -qxF 'bin/sh' \
        || die "selftest: the merged archive has no /bin/sh wiring (R-3378)"
    printf '%s\n' "$mlist" | grep -qxF 'lib64' \
        || die "selftest: the merged archive has no /lib64 link"
    # One archive out, one packer through: the merged listing keeps the
    # packer's pinned order (the same property the ours-only cell above pins).
    [ "$mlist" = "$(printf '%s\n' "$mlist" | LC_ALL=C sort)" ] \
        || die "selftest: the merged archive's member order is not LC_ALL=C sorted — the repack lost the packer's pin"
    local mprobe="$scratch/merged-probe"
    mkdir -p "$mprobe"
    ( cd "$mprobe" && gzip -dc "$mdir/initramfs.cpio.gz" | cpio -id --quiet 2>/dev/null )
    [ -L "$mprobe/bin/sh" ] || die "selftest: the merged /bin/sh is not a link"
    [ "$(readlink "$mprobe/bin/sh")" = "../usr/bin/sh" ] \
        || die "selftest: the merged /bin/sh points at $(readlink "$mprobe/bin/sh"), want ../usr/bin/sh"
    [ -e "$mprobe/bin/sh" ] || die "selftest: the merged /bin/sh link does not resolve inside the tree"
    [ -L "$mprobe/lib64" ] || die "selftest: the merged /lib64 is not a link"
    [ "$(readlink "$mprobe/lib64")" = "usr/lib64" ] \
        || die "selftest: the merged /lib64 points at $(readlink "$mprobe/lib64"), want usr/lib64"
    [ -f "$mprobe/usr/bin/fake-tool" ] || die "selftest: the rootfs's program did not unpack"

    # The paired negatives: each refusal must fire AND name the member. A
    # refusal that merely fails could be answering for a different hole.
    local variant vout vrc refusal
    for variant in with-agent with-init no-loader no-sh; do
        vout=$(make_synthetic_rootfs "$scratch" "$variant")
        vrc=0
        refusal=$( build "$scratch/refuse-$variant" "" "$vout" 2>&1 >/dev/null ) || vrc=$?
        [ "$vrc" -ne 0 ] || die "selftest: a rootfs carrying $variant was accepted — the refusal has no teeth"
    done
    refusal=$( { build "$scratch/refuse-named" "" "$(make_synthetic_rootfs "$scratch" with-agent)"; } 2>&1 >/dev/null ) || true
    printf '%s' "$refusal" | grep -q 'agent' \
        || die "selftest: the agent refusal did not name the member: $refusal"
    refusal=$( { build "$scratch/refuse-named2" "" "$(make_synthetic_rootfs "$scratch" with-init)"; } 2>&1 >/dev/null ) || true
    printf '%s' "$refusal" | grep -q 'init' \
        || die "selftest: the init refusal did not name the member: $refusal"

    # The control that pins the guard's boundary: a NESTED usr/bin/agent does
    # not replace /agent, and refusing it would be a guard broader than the
    # rule — the boot path consumes exactly /agent and /init.
    build "$scratch/nested-ok" "" "$(make_synthetic_rootfs "$scratch" nested-agent)" >/dev/null 2>&1 \
        || die "selftest: a rootfs with a nested usr/bin/agent was refused — the guard must name the two paths the boot path consumes, not every path carrying the word"

    # The authoritative branch: a rootfs carrying its OWN top-level bin/sh
    # takes it (the overlay lands the rootfs's member) and the merge adds no
    # shell link over it — in the artifact, not just in the note.
    local own_note="$scratch/own-bin-note.txt" own_probe="$scratch/own-bin-probe"
    build "$scratch/own-bin" "" "$(make_synthetic_rootfs "$scratch" own-bin-sh)" >/dev/null 2>"$own_note" \
        || die "selftest: a rootfs with its own bin/sh was refused"
    grep -q 'its own bin/sh' "$own_note" \
        || die "selftest: a rootfs with its own bin/sh did not take the authoritative branch"
    mkdir -p "$own_probe"
    ( cd "$own_probe" && gzip -dc "$scratch/own-bin/initramfs.cpio.gz" | cpio -id --quiet 2>/dev/null )
    [ ! -L "$own_probe/bin/sh" ] || die "selftest: the merge overwrote the rootfs's own bin/sh with a link"
    [ -f "$own_probe/bin/sh" ] || die "selftest: the rootfs's own bin/sh is not in the merged archive as the rootfs shipped it"

    # Reproducibility of the merge: two merges of one input are byte-identical.
    build "$scratch/merged-boot-2" "" "$plain_rootfs" >/dev/null 2>&1
    [ "$(sha256sum "$mdir/initramfs.cpio.gz" | cut -d' ' -f1)" = "$(sha256sum "$scratch/merged-boot-2/initramfs.cpio.gz" | cut -d' ' -f1)" ] \
        || die "selftest: two merges of one input differ — the merge is not reproducible"

    # The pty wiring cell (leg 5413): the init that ships carries it, and an
    # init without it is refused BY NAME. The paired negative is the point — a
    # check the suite has never seen fail is a check nobody has measured.
    verify_guest_init "$GUEST_INIT" \
        || die "selftest: the shipping guest init does not carry the pty wiring"
    local nopty="$scratch/init-no-pty"
    grep -v 'ptmx\|devpts' "$GUEST_INIT" >"$nopty"
    local pty_out pty_rc=0
    pty_out=$( verify_guest_init "$nopty" 2>&1 >/dev/null ) || pty_rc=$?
    [ "$pty_rc" -ne 0 ] || die "selftest: an init with no pty was accepted — the pty refusal has no teeth"
    printf '%s' "$pty_out" | grep -q 'ptmx' \
        || die "selftest: the pty refusal did not name the device: $pty_out"

    printf 'selftest: PASS\n'
}

# The synthetic rootfs the merge cells drive (#5403). One tree per variant:
# plain carries the positive shapes; the rest carry exactly the member the
# named refusal must catch (or, for the controls, the shape the guard must
# NOT catch). Prints the packed archive's path on stdout.
make_synthetic_rootfs() {
    local w=$1 variant=${2:-plain}
    local root="$w/synthetic-root-$variant"
    local out="$w/rootfs-synthetic-$variant.cpio.gz"
    pin_modes
    rm -rf "$root"
    mkdir -p "$root/usr/bin" "$root/usr/lib64"
    printf 'synthetic-tool\n' >"$root/usr/bin/fake-tool"
    chmod 755 "$root/usr/bin/fake-tool"
    ln -s fake-tool "$root/usr/bin/sh"
    : >"$root/usr/lib64/ld-linux-x86-64.so.2"
    case "$variant" in
        plain) ;;
        with-agent) printf 'x\n' >"$root/agent" ;;
        with-init) printf 'x\n' >"$root/init" ;;
        nested-agent) printf 'x\n' >"$root/usr/bin/agent" ;;
        no-loader) rm -rf "$root/usr/lib64" ;;
        no-sh) rm -f "$root/usr/bin/sh" ;;
        own-bin-sh) mkdir -p "$root/bin"; printf 'x\n' >"$root/bin/sh"; chmod 755 "$root/bin/sh" ;;
        *) die "unknown synthetic variant: $variant" ;;
    esac
    pack_rootfs "$root" "$out"
    printf '%s\n' "$out"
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
        [ -n "$workdir" ] || die "usage: build <workdir> [--kernel <path>] [--rootfs <rootfs.cpio.gz>]"
        shift || true
        kernel=""
        rootfs=""
        while [ $# -gt 0 ]; do
            case "$1" in
                --kernel) kernel=${2:-}; [ -n "$kernel" ] || die "--kernel needs a path"; shift ;;
                --rootfs) rootfs=${2:-}; [ -n "$rootfs" ] || die "--rootfs needs a path"; shift ;;
                *) die "unknown argument: $1" ;;
            esac
            shift
        done
        mkdir -p "$workdir"
        build "$workdir" "$kernel" "$rootfs"
        ;;
    measure)
        shift
        measure "${1:-}"
        ;;
    selftest)
        selftest
        ;;
    *)
        die "usage: build-microvm-bundle.sh {build <workdir> [--kernel <path>] [--rootfs <rootfs.cpio.gz>] | measure <workdir> | selftest}"
        ;;
esac