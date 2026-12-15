#!/bin/sh
# Copyright (c) 2026 Tabith LLC.
# included in the LICENSE file at the root of this repository. As of the
# Change Date listed there, the work is available under MPL 2.0.
# SPDX-License-Identifier: BUSL-1.1
#
# The #53 guest init (design §4: the agent rides the initramfs). This is PID 1
# inside the microVM and it is deliberately the smallest thing that can be:
# bring up the devices the agent needs, make the secret directory, then hand the
# console to the agent and get out of the way.
#
# No shell is left running after this: `exec` replaces this process, so there is
# no interactive shell inside the isolation boundary and nothing here can be
# talked into one. No package manager, no daemon, no network configuration — the
# VM has no network device by default (design §5), so there is nothing to
# configure and nothing to fetch.
#
# Finite by construction: every step is a command that returns, failures of the
# device nodes are tolerated because the kernel may already have made them
# (devtmpfs), and the last line replaces this process.

# The agent reads and writes /dev/console. A kernel with devtmpfs has already
# made it; mknod is the fallback for one without, and a node that already exists
# makes mknod fail, which is not an error worth stopping for.
/bin/mknod -m 600 /dev/console c 5 1 2>/dev/null || true
/bin/mknod -m 666 /dev/null c 1 3 2>/dev/null || true
/bin/mknod -m 666 /dev/zero c 1 5 2>/dev/null || true
/bin/mknod -m 666 /dev/urandom c 1 9 2>/dev/null || true

# The guest's command shapes need a pty: sshpass drives ssh through one, and
# the closure's own sudoers carries `Defaults use_pty`. /dev/ptmx is the clone
# device and /dev/pts is where its slaves appear. The packed image carries no
# device nodes by construction (the reproducible packer zeroes their numbers),
# so both are made here, at boot, beside the nodes above.
/bin/mknod -m 666 /dev/ptmx c 5 2 2>/dev/null || true
/bin/mkdir -p /dev/pts 2>/dev/null || true
/bin/mount -t devpts devpts /dev/pts 2>/dev/null || true

# The agent writes secrets here at 0400 (design §3, copy_secrets_into_sandbox).
# The directory exists before the agent starts so the agent never has to create
# a path it will hold secret bytes in.
mkdir -p /run/secrets/venya 2>/dev/null || true
chmod 700 /run/secrets/venya 2>/dev/null || true

# The kernel and the rootfs are ours and pinned; /proc and /sys are what a
# running command needs to introspect itself. Mounting them is not a network
# path and fetches nothing.
/bin/mount -t proc proc /proc 2>/dev/null || true
/bin/mount -t sysfs sysfs /sys 2>/dev/null || true

# Hand the console to the agent. From here the channel is the only control path
# into this guest, and the grammar on it is the one in microvm_protocol.py.
exec /agent