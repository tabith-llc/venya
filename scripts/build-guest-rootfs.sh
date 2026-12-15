#!/usr/bin/env bash
# Copyright (c) 2026 Tabith LLC.
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1
#
# Build the #53 guest rootfs (design §4, cell B2; base ruled R-3376): the
# distro-package userspace that lets the guest run the workload. Today the
# guest's only userspace is busybox, which provides neither curl nor ssh —
# the executor's own tests exercise both (facts row, 2026-12-13).
#
# The base is distro packages, pinned by version AND hash, the same way the
# QEMU closure is pinned: every package is consumed from the vendored set on
# disk (R2 — this script fetches nothing, ever; a missing package is named and
# the build REFUSES), and each file's sha256 is compared against the pin
# record the vendoring step took from the distro's own index at fetch time
# (R1 — the signature verification happens at fetch; the assembly verifies
# the recorded bytes, and a mismatch names the file and refuses).
#
# The workload floor is ca-certificates, coreutils, curl, dash, git,
# openssh-client, sshpass, sudo.
# The build refuses when any of them is absent from the vendored set. Nothing
# else is filtered: the vendored set carries the closure (libc6 and friends)
# and the owner extends the floor, not this script.
#
# Reproducible from the start (R3), on the shape leg 5360 landed in
# scripts/build-microvm-bundle.sh: extraction order is sorted under a pinned
# locale, every file timestamp is pinned to the epoch before packing, modes are
# pinned against the caller's umask, members are packed in sorted order with
# fixed owner and device-independent inode/dev numbers, and gzip carries no
# name or timestamp header. Two builds from the same inputs are byte-identical;
# the selftest proves it rather than claiming it, under two different umasks.
#
# Usage:
#   build-guest-rootfs.sh build <workdir> --packages <debdir> --pins <pinsfile> [--kernel <path>]
#       Assemble <workdir>/rootfs.cpio.gz from the vendored debs and print
#       the layout. The kernel is copied beside it when given; without it the
#       bundle is incomplete and says so rather than passing quietly.
#   build-guest-rootfs.sh measure <workdir>
#       Print the footprint as JSON: every piece's size, the compressed total,
#       and the pass/fail against the §7.1 bar (512 MiB compressed, kernel +
#       initramfs + rootfs).
#   build-guest-rootfs.sh shell-check <workdir>
#       Run the packed rootfs's OWN /bin/sh — through the rootfs's own loader,
#       never the host's — and prove the two consumers R-3378 names: the shell
#       works, and it satisfies the agent's FLAG_EXEC_SH string posture (the
#       ruled sudo-redirect case: the guest shell performs the redirect) with
#       its exit status propagating. Run it, do not test -x it.
#   build-guest-rootfs.sh selftest
#       Build a synthetic floor closure in a scratch dir and assert the layout,
#       byte-identical rebuilds, and the paired negatives: a tampered deb, an
#       absent floor package, and a missing pins file are all REFUSED, by name.
#
# Finite by construction: set -eu, no daemons, no network, every step a command
# that returns.
set -eu

# The §7.1 disk bar: kernel + initramfs + rootfs bundle, compressed, ≤ 512 MiB.
# Stated as a number beside its provenance, not as a judgement made after
# seeing the measurement.
BUNDLE_BAR_BYTES=$((512 * 1024 * 1024))

# The workload floor (R-3376 as extended by R-3378, and by the three shapes
# the product must serve — ssh-password, sudo password, ssh passphrase): what
# the executor's own tests exercise, plus the shell the guest boots on, plus
# the tools those shapes name. The list is the owner's to
# extend; this script only refuses when one is missing.
FLOOR_PKGS="ca-certificates coreutils curl dash git openssh-client sshpass sudo"

die() { printf 'refused: %s\n' "$1" >&2; exit 1; }

# ---------------------------------------------------------------------------
# Leg 5413 — the postinst effects this assembly never runs.
#
# The assembly extracts with `dpkg-deb -x` and runs no maintainer script, so
# everything a postinst does is absent from the image. Two of the owner's
# command shapes die on that: bare `sudo` is an alternatives link the sudo
# postinst creates, and the user database is what base-passwd's postinst
# installs from the masters the package already ships.
#
# THE CHOICE, AND WHY: create the artifacts and verify them, rather than run
# the maintainer scripts. Running them means executing package maintenance code
# inside the build — a larger trust surface than extracting files, for the same
# two results — and these particular scripts are not runnable here anyway:
# base-passwd's prompts on a terminal, and sudo's calls update-alternatives and
# systemd-tmpfiles, neither of which this image carries. So nothing below
# executes package code; it wires data the closure already ships, the way the
# distro wires it, and then REFUSES the build when an artifact is absent. A
# guest missing sudo, or a resolvable user, or a pty is not shipped quietly.
#
# The pty is the third shape and it is not a file: /dev/ptmx is a device node,
# and this packer refuses device nodes (it zeroes their numbers), so the node is
# made at boot by scripts/microvm-guest-init.sh and refused there by the
# bundler's own check.
# ---------------------------------------------------------------------------
wire_postinst_effects() {
    local root=$1

    # sudo's bare name. The package ships /usr/bin/sudo.ws and its postinst runs
    # update-alternatives to link /usr/bin/sudo at it; the executor invokes sudo
    # by bare name, so the link is what the guest needs. Relative, inside the
    # tree, and only when the package's own binary is there to point at.
    if [ -e "$root/usr/bin/sudo.ws" ] && [ ! -e "$root/usr/bin/sudo" ]; then
        ln -s sudo.ws "$root/usr/bin/sudo"
        printf 'wired: /usr/bin/sudo -> sudo.ws (the alternatives link the sudo postinst creates)\n' >&2
    fi

    # The user database. base-passwd ships the masters under
    # /usr/share/base-passwd/ and its postinst runs update-passwd, whose act on
    # a system with no /etc/passwd is to install those masters. The masters are
    # the distro's own base accounts — no user is added here, and the guest's
    # identity model is unchanged: the agent still runs as root, and root is now
    # resolvable, which is what ssh and sudo ask for.
    if [ -f "$root/usr/share/base-passwd/passwd.master" ] && [ ! -e "$root/etc/passwd" ]; then
        mkdir -p "$root/etc"
        cp "$root/usr/share/base-passwd/passwd.master" "$root/etc/passwd"
        cp "$root/usr/share/base-passwd/group.master" "$root/etc/group"
        chmod 644 "$root/etc/passwd" "$root/etc/group"
        printf 'wired: /etc/passwd and /etc/group from the closure base-passwd masters\n' >&2
    fi
}

# The refusal, by name. Structural on purpose: a guest-side run would answer
# with the BUILD host's own /etc/passwd, which is exactly the inherited input a
# check may not take. What is checked here is the artifact; what proves the
# artifact resolves is the guest run the report pastes.
verify_shapes() {
    local root=$1

    [ -e "$root/usr/bin/sudo" ] || [ -e "$root/bin/sudo" ] \
        || die "the assembled guest carries no bare sudo — the executor invokes sudo by name and the sudo postinst's alternatives link was never created"
    [ -s "$root/etc/passwd" ] \
        || die "the assembled guest carries no /etc/passwd — ssh and sudo cannot resolve a uid without a user database"
    cut -d: -f3 "$root/etc/passwd" | grep -qx 0 \
        || die "the guest's user database resolves no uid 0 — root is not resolvable in it"
}

# Every mode this script creates is pinned rather than inherited: `mkdir` and
# `cp` mask the caller's umask into the tree, and the packed image carries each
# member's mode, so two builds under different umasks would differ by a byte.
# Set inside the builders, not once at the top, so it holds against a caller
# that changed the umask after this script started (the shape leg 5360 landed).
pin_modes() { umask 022; }

# The pins file: one line per package, "<filename> <version> <sha256>", taken
# from the distro's index at vendoring time and verified against the bytes at
# build time. Sorted by filename; the build re-sorts anyway, so the order the
# file happens to carry never reaches the artifact.
read_pins() {
    local pins_file=$1
    [ -f "$pins_file" ] || die "the pins file does not exist: $pins_file"
    [ -s "$pins_file" ] || die "the pins file is empty: $pins_file"
    sort "$pins_file"
}

build() {
    local workdir=$1 pkgdir=$2 pins_file=$3 kernel=${4:-}
    local root="$workdir/rootfs"

    pin_modes

    command -v dpkg-deb >/dev/null 2>&1 || die "dpkg-deb is not on this host; the debs cannot be unpacked"
    command -v cpio >/dev/null 2>&1 || die "cpio is not on this host; the rootfs cannot be packed"
    command -v gzip >/dev/null 2>&1 || die "gzip is not on this host; the rootfs cannot be compressed"
    command -v sha256sum >/dev/null 2>&1 || die "sha256sum is not on this host; the pins cannot be verified"
    [ -d "$pkgdir" ] || die "the vendored package directory does not exist: $pkgdir"

    rm -rf "$root"
    mkdir -p "$root"

    # Verify every pin against the bytes, then unpack in sorted order. Nothing
    # is extracted before the whole set has verified: a half-verified tree is
    # not a rootfs.
    local pins fn pinned_ver pinned_sha actual_sha name ver
    local names="" table=""
    while IFS=' ' read -r fn pinned_ver pinned_sha; do
        [ -n "${fn:-}" ] || continue
        [ -f "$pkgdir/$fn" ] || die "vendored package missing: $fn"
        actual_sha=$(sha256sum "$pkgdir/$fn" | cut -d' ' -f1)
        [ "$actual_sha" = "$pinned_sha" ] \
            || die "hash mismatch: $fn (vendored $actual_sha, pinned $pinned_sha)"
        name=$(dpkg-deb -f "$pkgdir/$fn" Package)
        ver=$(dpkg-deb -f "$pkgdir/$fn" Version)
        [ -n "$name" ] || die "the deb $fn carries no Package field; it is not a package"
        [ "$ver" = "$pinned_ver" ] \
            || die "version mismatch: $fn (vendored $ver, pinned $pinned_ver)"
        names="$names $name"
        table="$table$name $ver $fn
"
        dpkg-deb -x "$pkgdir/$fn" "$root"
    done < <(read_pins "$pins_file")

    # The floor must be present: a rootfs that cannot run the workload is not
    # the artifact this leg exists to build. Named, not guessed.
    local p
    for p in $FLOOR_PKGS; do
        case " $names " in
            *" $p "*) ;;
            *) die "floor package absent from the vendored set: $p" ;;
        esac
    done

    # The postinst effects, then the refusal that makes their absence impossible
    # to ship (leg 5413).
    wire_postinst_effects "$root"
    verify_shapes "$root"

    # Pin every timestamp to the epoch (R3): dpkg-deb -x carries the archive's
    # own mtimes, which are fixed per deb but must not vary with anything the
    # host did. -h touches the link itself, never the target.
    find "$root" -exec touch -h -d '@0' {} +

    # A device node in the tree would lose its major/minor to the reproducible
    # packer's zeroed device-number field. The distro debs carry none; refuse
    # rather than ship a silent one (the shape leg 5360 landed).
    if [ -n "$(find "$root" \( -type b -o -type c \) -print -quit)" ]; then
        die "the guest tree carries a device node, and the reproducible packer zeroes device numbers"
    fi

    # Sorted member order under a pinned locale, fixed owner, device-independent
    # inode/dev numbers, no name or timestamp in the gzip header: two builds
    # from the same inputs are byte-identical. The locale is pinned beside the
    # sort — an unpinned sort orders by the caller's collation. The inode field
    # is the one the first selftest caught — cpio stores each file's st_ino,
    # which follows the directory, and without --device-independent two builds
    # of equal content differ by that field alone.
    (
        cd "$root"
        LC_ALL=C find . | LC_ALL=C sort |
            cpio -o -H newc --owner 0:0 --device-independent 2>/dev/null |
            gzip -9n >"$workdir/rootfs.cpio.gz"
    )
    [ -s "$workdir/rootfs.cpio.gz" ] || die "the packed rootfs is empty"
    chmod 644 "$workdir/rootfs.cpio.gz"

    if [ -n "$kernel" ]; then
        [ -f "$kernel" ] || die "the kernel named by --kernel is not a file: $kernel"
        cp "$kernel" "$workdir/vmlinuz"
        chmod 644 "$workdir/vmlinuz"
    else
        # Incomplete, and saying so. The design's bundle carries our kernel; a
        # build without one cannot boot and must not look like it can.
        printf 'note: no --kernel given; the bundle is INCOMPLETE (no vmlinuz)\n' >&2
    fi

    # The layout, printed: what went in, what came out.
    printf 'packages:\n%s' "$table"
    printf 'files: %s\n' "$(find "$root" | wc -l)"
    ls -l "$workdir/rootfs.cpio.gz"
    if [ -f "$workdir/vmlinuz" ]; then
        ls -l "$workdir/vmlinuz"
    fi
    printf 'built: %s\n' "$workdir"
    return 0
}

measure() {
    local workdir=$1
    [ -d "$workdir" ] || die "no such build dir: $workdir"
    [ -f "$workdir/rootfs.cpio.gz" ] || die "no rootfs in $workdir; run build first"

    local rootfs_bytes initramfs_bytes kernel_bytes total complete
    rootfs_bytes=$(wc -c <"$workdir/rootfs.cpio.gz" | tr -d ' ')
    initramfs_bytes=0
    [ -f "$workdir/initramfs.cpio.gz" ] && initramfs_bytes=$(wc -c <"$workdir/initramfs.cpio.gz" | tr -d ' ')
    kernel_bytes=0
    kernel_bytes=$( [ -f "$workdir/vmlinuz" ] && wc -c <"$workdir/vmlinuz" | tr -d ' ' || echo 0 )
    total=$((rootfs_bytes + initramfs_bytes + kernel_bytes))
    # The bar binds when all three pieces are present; an incomplete bundle is
    # reported as incomplete AND measured, so the number is never the only
    # thing a reader gets.
    complete=true
    { [ -f "$workdir/initramfs.cpio.gz" ] && [ -f "$workdir/vmlinuz" ]; } || complete=false

    printf '{"rootfs_bytes": %s, "initramfs_bytes": %s, "kernel_bytes": %s, "bundle_bytes": %s, "bar_bytes": %s, "complete": %s, "within_bar": %s}\n' \
        "$rootfs_bytes" "$initramfs_bytes" "$kernel_bytes" "$total" "$BUNDLE_BAR_BYTES" \
        "$complete" "$([ "$total" -le "$BUNDLE_BAR_BYTES" ] && echo true || echo false)"
}

# The R-3378 consumers, proved by running the rootfs's own shell. The office
# ruled the ROOTFS's /bin/sh is the guest's interpreter; the initramfs busybox
# sh stays a boot strap and is relied on for neither consumer. So the check
# resolves sh inside the tree, runs it through the tree's own loader and
# library path (the host's libc must not answer for it), and drives the same
# string posture the agent does: /bin/sh -c <the command string>, the ruled
# sudo-redirect case where the guest shell performs the `<` redirect itself.
shebang_resolve() {
    local root=$1
    [ -d "$root" ] || die "no such rootfs tree: $root"
    [ -x "$root/bin/sh" ] || die "the rootfs carries no /bin/sh"
    [ -f "$root/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2" ] \
        || die "the rootfs carries no dynamic loader; the check would answer for the host"
}

run_tree_sh() {
    local root=$1 libdir=$2
    shift 2
    "$root/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2" \
        --library-path "$libdir" "$root/bin/sh" "$@"
}

shell_check() {
    local workdir=$1
    local root="$workdir/rootfs"
    local libdir="$root/usr/lib/x86_64-linux-gnu"
    shebang_resolve "$root"

    # What the tree's /bin/sh actually resolves to — printed, not assumed.
    printf 'sh resolves to: %s\n' "$(readlink -f "$root/bin/sh")"

    # Consumer (a): the shell works. Run it; do not test -x it.
    local alive status=0
    alive=$(run_tree_sh "$root" "$libdir" -c 'echo shell-alive') || status=$?
    [ "$status" -eq 0 ] || die "shell-check: the rootfs /bin/sh did not run a command (status $status)"
    [ "$alive" = "shell-alive" ] || die "shell-check: the rootfs /bin/sh did not run a command"

    # Consumer (b): the agent's string posture. The agent execs
    # /bin/sh -c <command string> (microvm_agent.c, FLAG_EXEC_SH path); the
    # ruled case is the session-bound sudo-redirect, where the GUEST shell
    # performs the `<` redirect. Drive the same shape: a marker file, a string
    # that redirects it through the shell, and the shell's own exit status
    # carried back out (the strategy decodes it from the agent's EXIT frame).
    local scratch
    scratch=$(mktemp -d)
    # shellcheck disable=SC2064  # expand now: the trap must name THIS scratch dir
    trap "rm -rf '$scratch'" RETURN
    echo "redirect-payload" >"$scratch/payload-marker"
    local out
    status=0
    out=$( cd "$scratch" && run_tree_sh "$root" "$libdir" -c 'cat < payload-marker' ) || status=$?
    [ "$status" -eq 0 ] || die "shell-check: the redirect posture exited $status"
    [ "$out" = "redirect-payload" ] || die "shell-check: the redirect posture did not perform the redirect"
    status=0
    run_tree_sh "$root" "$libdir" -c 'exit 7' || status=$?
    [ "$status" -eq 7 ] || die "shell-check: the exit status did not propagate ($status, want 7)"

    # The control the spec asks for: would busybox's sh have passed the same
    # posture? Run the identical string through the host's busybox sh when one
    # is present, so the report can say whether the guest's independence from
    # the merge ordering is a behaviour gain or a dependency gain.
    if command -v busybox >/dev/null 2>&1; then
        if ( cd "$scratch" && busybox sh -c 'cat < payload-marker' ) | grep -q 'redirect-payload'; then
            printf 'control: busybox sh passes the same posture — the gain is the dependency, not the behaviour\n'
        else
            printf 'control: busybox sh does NOT pass the posture — dash is load-bearing for it\n'
        fi
    fi

    printf 'shell-check: PASS — the rootfs serves the interpreter and the string posture on its own\n'
}

# ---------------------------------------------------------------------------
# The selftest builds a SYNTHETIC floor closure — five debs carrying one
# marker file each — so every cell here is host-provable and none of them
# depends on a vendored set that may not exist on this host. The guest-side
# cells (the workload actually executing inside the guest) need a hypervisor
# and ride the dogfood slot; they are never simulated. See the report.
# ---------------------------------------------------------------------------
# The pins record for a set of debs already on disk: filename, version, sha256 —
# the same shape the vendoring step writes. Cells that build a VARIANT set use
# this rather than filtering the main record, because rebuilding a deb from its
# stage dir does not reproduce the original bytes (the packer carries a time),
# and a stale sha would make the cell fail on the hash instead of the property
# it exists to drive.
pins_for() {
    local debdir=$1 out=$2 fn
    : >"$out"
    for f in "$debdir"/*.deb; do
        fn=$(basename "$f")
        printf '%s %s %s\n' "$fn" "$(dpkg-deb -f "$f" Version)" \
            "$(sha256sum "$f" | cut -d' ' -f1)" >>"$out"
    done
}

make_fake_deb() {
    local dir=$1 name=$2
    local stage="$dir/stage-$name"
    rm -rf "$stage"
    mkdir -p "$stage/DEBIAN" "$stage/marker-$name"
    cat >"$stage/DEBIAN/control" <<EOF
Package: $name
Version: 0-$name
Architecture: all
Maintainer: Tabith test <test@tabith.invalid>
Description: synthetic floor package for the selftest
EOF
    echo "$name" >"$stage/marker-$name/payload"
    # The two packages whose postinst effects the assembly now wires carry the
    # same shapes the real ones do, so the wiring cells below drive the real
    # code path rather than a special case (leg 5413).
    case "$name" in
        sudo)
            mkdir -p "$stage/usr/bin"
            printf 'synthetic-sudo-ws\n' >"$stage/usr/bin/sudo.ws"
            chmod 755 "$stage/usr/bin/sudo.ws"
            ;;
        base-passwd)
            mkdir -p "$stage/usr/share/base-passwd"
            printf 'root:*:0:0:root:/root:/bin/sh\n' >"$stage/usr/share/base-passwd/passwd.master"
            printf 'root:*:0:\n' >"$stage/usr/share/base-passwd/group.master"
            ;;
    esac
    dpkg-deb --build --root-owner-group "$stage" "$dir/$name.deb" >/dev/null
}

selftest() {
    local scratch
    scratch=$(mktemp -d)
    # shellcheck disable=SC2064  # expand now: the trap must name THIS scratch dir
    trap "rm -rf '$scratch'" EXIT

    local p
    for p in $FLOOR_PKGS base-passwd; do
        make_fake_deb "$scratch/debs" "$p"
    done
    # The pins record for the synthetic set: filename, version, sha256 — the
    # same shape the vendoring step writes from the distro's index.
    : >"$scratch/pins.txt"
    for p in $FLOOR_PKGS base-passwd; do
        printf '%s 0-%s %s\n' "$p.deb" "$p" "$(sha256sum "$scratch/debs/$p.deb" | cut -d' ' -f1)" >>"$scratch/pins.txt"
    done

    # Cell 1: the build produces a rootfs carrying every floor package.
    build "$scratch/out" "$scratch/debs" "$scratch/pins.txt" \
        || die "selftest: the synthetic floor closure was refused — the build has no happy path"
    [ -f "$scratch/out/rootfs.cpio.gz" ] || die "selftest: no rootfs was produced"

    # The marker files really are inside, and the layout names all five.
    local probe="$scratch/probe"
    mkdir -p "$probe"
    ( cd "$probe" && gzip -dc "$scratch/out/rootfs.cpio.gz" | cpio -id --quiet 2>/dev/null )
    for p in $FLOOR_PKGS; do
        [ -f "$probe/marker-$p/payload" ] || die "selftest: the packed rootfs does not carry $p"
    done

    # Cell 2 (R3): two builds from the same inputs are byte-identical — and a
    # third under a different umask still matches, because the builder pins its
    # modes instead of inheriting the caller's.
    build "$scratch/out2" "$scratch/debs" "$scratch/pins.txt" >/dev/null
    local h1 h2 h3
    h1=$(sha256sum "$scratch/out/rootfs.cpio.gz" | cut -d' ' -f1)
    h2=$(sha256sum "$scratch/out2/rootfs.cpio.gz" | cut -d' ' -f1)
    [ "$h1" = "$h2" ] || die "selftest: two builds differ — the artifact is not reproducible"
    ( umask 077; build "$scratch/out3" "$scratch/debs" "$scratch/pins.txt" >/dev/null )
    h3=$(sha256sum "$scratch/out3/rootfs.cpio.gz" | cut -d' ' -f1)
    [ "$h1" = "$h3" ] || die "selftest: a build under a foreign umask differs — the mode pin does not hold"

    # Cell 3 (paired negative, R6): a tampered deb is REFUSED, by name. A
    # check nobody has seen fail is a check nobody has measured.
    printf 'x' >>"$scratch/debs/curl.deb"
    if ( build "$scratch/tampered" "$scratch/debs" "$scratch/pins.txt" ) >/dev/null 2>&1; then
        die "selftest: a tampered deb was accepted — the pin check has no teeth"
    fi

    # Cell 4 (paired negative): an absent floor package is REFUSED, by name.
    # The set is rebuilt from the untouched stage dirs, not copied from
    # $scratch/debs: cell 3 tampers curl.deb in place, and a copy of a tampered
    # deb would make this cell pass on the hash refusal instead of the floor
    # refusal it exists to drive.
    local thin="$scratch/thin"
    mkdir -p "$thin"
    for p in $FLOOR_PKGS; do
        [ "$p" = "git" ] && continue
        dpkg-deb --build --root-owner-group "$scratch/debs/stage-$p" "$thin/$p.deb" >/dev/null
    done
    pins_for "$thin" "$scratch/thin-pins.txt"
    if ( build "$scratch/hollow" "$thin" "$scratch/thin-pins.txt" ) >/dev/null 2>&1; then
        die "selftest: a closure with no git was accepted — the floor check has no teeth"
    fi

    # Cell 5 (paired negative): a missing pins file is refused.
    if ( build "$scratch/nopins" "$scratch/debs" "$scratch/no-such-pins" ) >/dev/null 2>&1; then
        die "selftest: a missing pins file was accepted"
    fi

    # Cell 6 (paired negative): measure refuses a dir with no rootfs.
    if ( measure "$scratch/nope" ) >/dev/null 2>&1; then
        die "selftest: measure accepted a dir with no rootfs"
    fi

    # Cell 7 (paired negative): shell-check refuses a dir with no rootfs tree.
    if ( shell_check "$scratch/nope" ) >/dev/null 2>&1; then
        die "selftest: shell-check accepted a dir with no rootfs"
    fi

    # Cell 8 (paired negative): a rootfs that carries a shell but NO dynamic
    # loader is refused BY NAME. The loader check existed and was proved by
    # direct run only; a check the suite has never seen fail is a check nobody
    # has measured. The NAME is the assertion, not just the exit status: a
    # refusal that merely fails could be answering with the HOST's loader, and
    # then the check would be answering a different question than the one it
    # asks. This cell reddens if the loader check in shebang_resolve is removed.
    local noloader="$scratch/noloader/rootfs" loader_out loader_rc=0
    mkdir -p "$noloader/bin" "$noloader/usr/lib/x86_64-linux-gnu"
    printf '#!/bin/sh\n' >"$noloader/bin/sh"
    chmod 755 "$noloader/bin/sh"
    loader_out=$(shell_check "$scratch/noloader" 2>&1) || loader_rc=$?
    [ "$loader_rc" -ne 0 ] \
        || die "selftest: a rootfs with no dynamic loader was accepted — the loader check has no teeth"
    printf '%s' "$loader_out" | grep -q 'dynamic loader' \
        || die "selftest: the loader refusal did not name the loader: $loader_out"

    # Cell 9 (leg 5413, positive): the two postinst effects are wired into the
    # packed rootfs — the alternatives link and the user database — and the
    # database it carries resolves uid 0.
    local wired="$scratch/wired"
    mkdir -p "$wired"
    ( cd "$wired" && gzip -dc "$scratch/out/rootfs.cpio.gz" | cpio -id --quiet 2>/dev/null )
    [ -L "$wired/usr/bin/sudo" ] || die "selftest: the packed rootfs carries no bare sudo link"
    [ "$(readlink "$wired/usr/bin/sudo")" = "sudo.ws" ] \
        || die "selftest: the bare sudo link does not point at the package's own binary"
    [ -e "$wired/usr/bin/sudo" ] || die "selftest: the bare sudo link does not resolve"
    [ -s "$wired/etc/passwd" ] || die "selftest: the packed rootfs carries no user database"
    cut -d: -f3 "$wired/etc/passwd" | grep -qx 0 \
        || die "selftest: the wired user database resolves no uid 0"

    # Cell 10 (paired negative, the sudo wiring refusal): sudo is a floor
    # package so the closure passes the floor check, but the package carries no
    # binary for the alternatives link to point at — the build refuses and NAMES
    # sudo. Without this cell the wiring is a comment.
    local hollow_sudo="$scratch/debs-nosudo-ws" sudo_stage="$scratch/stage-sudo-nows"
    mkdir -p "$hollow_sudo" "$sudo_stage/DEBIAN" "$sudo_stage/marker-sudo"
    cat >"$sudo_stage/DEBIAN/control" <<EOF
Package: sudo
Version: 0-sudo
Architecture: all
Maintainer: Tabith test <test@tabith.invalid>
Description: synthetic floor package with no binary to link
EOF
    echo sudo >"$sudo_stage/marker-sudo/payload"
    dpkg-deb --build --root-owner-group "$sudo_stage" "$hollow_sudo/sudo.deb" >/dev/null
    for p in $FLOOR_PKGS base-passwd; do
        [ "$p" = "sudo" ] && continue
        dpkg-deb --build --root-owner-group "$scratch/debs/stage-$p" "$hollow_sudo/$p.deb" >/dev/null
    done
    pins_for "$hollow_sudo" "$scratch/nosudo-ws-pins.txt"
    local sudo_out sudo_rc=0
    sudo_out=$( build "$scratch/nosudo-ws-out" "$hollow_sudo" "$scratch/nosudo-ws-pins.txt" 2>&1 >/dev/null ) || sudo_rc=$?
    [ "$sudo_rc" -ne 0 ] || die "selftest: a closure with no bare sudo was accepted — the sudo wiring refusal has no teeth"
    printf '%s' "$sudo_out" | grep -q 'sudo' \
        || die "selftest: the sudo refusal did not name it: $sudo_out"

    # Cell 11 (paired negative, the user-database wiring refusal): base-passwd
    # is not a floor package, so the closure passes the floor and reaches the
    # wiring refusal, which names the database.
    local hollow="$scratch/debs-hollow" wout wrc=0
    mkdir -p "$hollow"
    for p in $FLOOR_PKGS; do
        dpkg-deb --build --root-owner-group "$scratch/debs/stage-$p" "$hollow/$p.deb" >/dev/null
    done
    pins_for "$hollow" "$scratch/hollow-pins.txt"
    # base-passwd is not a floor package, so the closure passes the floor and
    # reaches the wiring refusal.
    wout=$( build "$scratch/hollow-out" "$hollow" "$scratch/hollow-pins.txt" 2>&1 >/dev/null ) || wrc=$?
    [ "$wrc" -ne 0 ] || die "selftest: a closure with no user database was accepted — the wiring refusal has no teeth"
    printf '%s' "$wout" | grep -q 'passwd' \
        || die "selftest: the user-database refusal did not name it: $wout"

    # An incomplete bundle (no kernel, no initramfs) is measured AND marked
    # incomplete.
    measure "$scratch/out" | grep -q '"complete": false' \
        || die "selftest: a rootfs-only bundle was reported complete"

    printf 'selftest: PASS\n'
}

case "${1:-}" in
    build)
        shift
        workdir=${1:-}
        [ -n "$workdir" ] || die "usage: build <workdir> --packages <debdir> --pins <pinsfile> [--kernel <path>]"
        shift || true
        pkgdir="" pins_file="" kernel=""
        while [ $# -gt 0 ]; do
            case "$1" in
                --packages) pkgdir=${2:-}; [ -n "$pkgdir" ] || die "--packages needs a path"; shift ;;
                --pins) pins_file=${2:-}; [ -n "$pins_file" ] || die "--pins needs a path"; shift ;;
                --kernel) kernel=${2:-}; [ -n "$kernel" ] || die "--kernel needs a path"; shift ;;
                *) die "unknown argument: $1" ;;
            esac
            shift
        done
        [ -n "$pkgdir" ] || die "--packages is required"
        [ -n "$pins_file" ] || die "--pins is required"
        mkdir -p "$workdir"
        build "$workdir" "$pkgdir" "$pins_file" "$kernel"
        ;;
    measure)
        shift
        measure "${1:-}"
        ;;
    shell-check)
        shift
        shell_check "${1:-}"
        ;;
    selftest)
        selftest
        ;;
    *)
        die "usage: build-guest-rootfs.sh {build <workdir> --packages <debdir> --pins <pinsfile> [--kernel <path>] | measure <workdir> | shell-check <workdir> | selftest}"
        ;;
esac