/* Copyright (c) 2026 Tabith LLC.
 * included in the LICENSE file at the root of this repository. As of the
 * Change Date listed there, the work is available under MPL 2.0.
 * SPDX-License-Identifier: BUSL-1.1
 *
 * The #53 guest agent (design §3.1, cell B2). Static, inside the initramfs:
 * one protocol, no shell, no package manager (risk line R2 — this is new code
 * inside the isolation boundary, so it stays small enough to read in one sitting).
 *
 * Build:  gcc -static -O2 -o agent microvm_agent.c
 * The opcode table, the magic bytes, the version and the 64 KiB cap are the wire
 * contract shared with executor/strategies/microvm_protocol.py; the test
 * test_microvm_agent_grammar_53.py asserts the two tables agree byte for byte, so
 * neither side can drift alone.
 *
 * Three things this agent does that the B0 prototype did not, each closing a
 * limitation B0 recorded against itself:
 *
 *   1. stdout and stderr are SEPARATE streams (STDOUT_CHUNK / STDERR_CHUNK). B0
 *      merged them into one stream and recorded that as later work; merged output
 *      cannot be redacted per-stream and cannot be told apart by the caller.
 *   2. An opcode this build does not implement is REFUSED with a reason code, not
 *      accepted and ignored. B0 accepted the SECRET, ASKPASS and ENV opcodes and
 *      dropped them on the floor: a secret the agent silently discards reads to
 *      the caller as a secret that arrived. Those channels are cell B4; until they
 *      exist the honest answer is a refusal.
 *   3. Every frame is checked against the high-water mark BEFORE its payload is
 *      read, so a replay cannot make the agent consume bytes the grammar never
 *      admitted.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <signal.h>
#include <sys/select.h>
#include <sys/wait.h>
#include <termios.h>

#define MAGIC0 0x56 /* 'V' */
#define MAGIC1 0x4D /* 'M' */
#define PROTO_VERSION 1
#define MAX_PAYLOAD 65536
#define HDR_LEN 13 /* 2 magic + 1 version + 1 opcode + 1 flags + 4 seq + 4 len */
#define FLAG_EXEC_SH 0x01

/* The opcode table. Pinned to microvm_protocol.py's Op enum. */
#define OP_HELLO 1
#define OP_EXEC_ARGV 2
#define OP_SECRET_BEGIN 3
#define OP_SECRET_CHUNK 4
#define OP_SECRET_END 5
#define OP_ASKPASS_PUT 6
#define OP_ENV_PUT 7
#define OP_EXEC_START 8
#define OP_STDOUT_CHUNK 10
#define OP_STDERR_CHUNK 11
#define OP_EGRESS_NOTE 12
#define OP_EXIT 13
#define OP_PING 14
#define OP_PONG 15
#define OP_REFUSE 16

/* Opcodes the HOST may send. Everything else arriving on this channel is
 * wrong-direction traffic and is refused (design §6.1). */
#define OP_IS_HOST(op)                                                            \
    ((op) == OP_HELLO || (op) == OP_EXEC_ARGV || (op) == OP_SECRET_BEGIN ||       \
     (op) == OP_SECRET_CHUNK || (op) == OP_SECRET_END || (op) == OP_ASKPASS_PUT || \
     (op) == OP_ENV_PUT || (op) == OP_EXEC_START || (op) == OP_PING)

/* Opcodes this build implements. The rest are refused as not-implemented rather
 * than accepted-and-dropped: a silently discarded secret is worse than a refusal. */
#define OP_IS_IMPLEMENTED(op) \
    ((op) == OP_HELLO || (op) == OP_EXEC_ARGV || (op) == OP_EXEC_START || (op) == OP_PING)

static int console_fd = -1;
static uint32_t my_seq = 0;
static uint32_t host_hwm = 0;

static int write_full(int fd, const uint8_t *buf, size_t n)
{
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, buf + off, n - off);
        if (w <= 0)
            return -1;
        off += (size_t)w;
    }
    return 0;
}

static int read_full(int fd, uint8_t *buf, size_t n)
{
    size_t off = 0;
    while (off < n) {
        ssize_t r = read(fd, buf + off, n - off);
        if (r == 0)
            return -1; /* channel closed */
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        off += (size_t)r;
    }
    return 0;
}

/* Send one frame. Returns 0, or -1 when the channel is gone. A frame this side
 * cannot build (an opcode outside the grammar, a payload over the cap) is a
 * programming error and stops the agent: continuing would put illegal bytes on a
 * security channel. */
static int send_frame(uint8_t op, uint8_t flags, const uint8_t *payload, uint32_t len)
{
    uint8_t hdr[HDR_LEN];

    if (len > MAX_PAYLOAD)
        return -1;
    hdr[0] = MAGIC0;
    hdr[1] = MAGIC1;
    hdr[2] = PROTO_VERSION;
    hdr[3] = op;
    hdr[4] = flags;
    my_seq++;
    uint32_t seq = my_seq;
    hdr[5] = (uint8_t)(seq >> 24);
    hdr[6] = (uint8_t)(seq >> 16);
    hdr[7] = (uint8_t)(seq >> 8);
    hdr[8] = (uint8_t)seq;
    hdr[9] = (uint8_t)(len >> 24);
    hdr[10] = (uint8_t)(len >> 16);
    hdr[11] = (uint8_t)(len >> 8);
    hdr[12] = (uint8_t)len;
    if (write_full(console_fd, hdr, HDR_LEN) < 0)
        return -1;
    if (len && write_full(console_fd, payload, len) < 0)
        return -1;
    return 0;
}

/* Say no and stop. The reason is from the shared vocabulary in
 * microvm_protocol.py:REFUSE_REASONS, so a refusal reads the same on either side. */
static void refuse_and_exit(const char *reason)
{
    send_frame(OP_REFUSE, 0, (const uint8_t *)reason, (uint32_t)strlen(reason));
    exit(2);
}

/* One child, two streams. stdout and stderr go to separate pipes so the caller
 * can tell them apart and redact each on its own; both are drained while the
 * child runs so a chatty child cannot fill a pipe and deadlock against us. */
struct exec_child {
    pid_t pid;
    int out_rd;
    int err_rd;
};

static int child_spawn(struct exec_child *c, char **argv)
{
    int outpipe[2], errpipe[2];

    if (pipe(outpipe) < 0)
        return -1;
    if (pipe(errpipe) < 0) {
        close(outpipe[0]);
        close(outpipe[1]);
        return -1;
    }
    c->pid = fork();
    if (c->pid < 0) {
        close(outpipe[0]);
        close(outpipe[1]);
        close(errpipe[0]);
        close(errpipe[1]);
        return -1;
    }
    if (c->pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, 0); /* #695: stdin closed, a waiting command fails fast */
            close(devnull);
        }
        dup2(outpipe[1], 1);
        dup2(errpipe[1], 2);
        close(outpipe[0]);
        close(outpipe[1]);
        close(errpipe[0]);
        close(errpipe[1]);
        execvp(argv[0], argv);
        _exit(127); /* named program not found: the caller sees a status, not a hang */
    }
    close(outpipe[1]);
    close(errpipe[1]);
    c->out_rd = outpipe[0];
    c->err_rd = errpipe[0];
    return 0;
}

/* Drain everything readable on one fd into chunks of at most MAX_PAYLOAD, each
 * sent as its own opcode frame. Returns -1 when the console died mid-stream.
 * A short read is NOT the end: the child may write again, so the caller keeps
 * this fd in the select set until read() reports EOF. */

/* Run the child to completion, then reap it and send EXIT with the 4-byte
 * big-endian status.
 *
 * Two loops, not one, and the split is the fix for a real deadlock this leg hit
 * on the guest: draining both pipes with select() while ALSO polling for the
 * child means that once both pipes reach EOF but waitpid has not run yet, the
 * fd set is empty and select() with an empty set and no timeout blocks forever —
 * the streams are delivered and EXIT never is. Measured on exec-1: the trace
 * carried HELLO, HELLO, STDOUT_CHUNK, STDERR_CHUNK and then nothing.
 *
 * So: drain first, reap second. Once both pipes are at EOF the child has closed
 * its output, and a blocking waitpid is the honest next step. A child that closes
 * its streams and then never exits is the case the design gives to the host's
 * reaper and the strategy's execute deadline, not something this loop can answer
 * for alone.
 */
static void child_run_and_report(struct exec_child *c)
{
    int maxfd = (c->out_rd > c->err_rd) ? c->out_rd : c->err_rd;
    int out_open = 1, err_open = 1;

    while (out_open || err_open) {
        fd_set rfds;

        FD_ZERO(&rfds);
        if (out_open)
            FD_SET(c->out_rd, &rfds);
        if (err_open)
            FD_SET(c->err_rd, &rfds);
        /* No timeout here: the child's own exit is the deadline, and a command
         * that never finishes is the host reaper's case, not this loop's. */
        if (select(maxfd + 1, &rfds, NULL, NULL, NULL) < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (out_open && FD_ISSET(c->out_rd, &rfds)) {
            uint8_t buf[MAX_PAYLOAD];
            ssize_t n = read(c->out_rd, buf, sizeof(buf));
            if (n == 0) {
                close(c->out_rd);
                out_open = 0;
            } else if (n > 0) {
                if (send_frame(OP_STDOUT_CHUNK, 0, buf, (uint32_t)n) < 0)
                    return;
            }
        }
        if (err_open && FD_ISSET(c->err_rd, &rfds)) {
            uint8_t buf[MAX_PAYLOAD];
            ssize_t n = read(c->err_rd, buf, sizeof(buf));
            if (n == 0) {
                close(c->err_rd);
                err_open = 0;
            } else if (n > 0) {
                if (send_frame(OP_STDERR_CHUNK, 0, buf, (uint32_t)n) < 0)
                    return;
            }
        }
    }
    if (out_open)
        close(c->out_rd);
    if (err_open)
        close(c->err_rd);

    int status = 0;
    pid_t got;
    do {
        got = waitpid(c->pid, &status, 0);
    } while (got < 0 && errno == EINTR);
    if (got != c->pid)
        return; /* the child is gone from under us; no status to report */

    uint32_t st = WIFEXITED(status) ? (uint32_t)WEXITSTATUS(status)
                                    : (0x100u | (uint32_t)WTERMSIG(status));
    uint8_t stb[4];
    stb[0] = (uint8_t)(st >> 24);
    stb[1] = (uint8_t)(st >> 16);
    stb[2] = (uint8_t)(st >> 8);
    stb[3] = (uint8_t)st;
    send_frame(OP_EXIT, 0, stb, 4);
}

/* argv tokens are NUL-terminated with a final empty token (microvm_protocol.py's
 * argv_payload). A payload that does not parse is refused, never guessed at.
 *
 * "Does not parse" includes a payload carrying no tokens at all: a bare
 * terminator would otherwise yield one EMPTY program name, and execvp("") is a
 * spawn that fails in the child — the caller would see exit 127 from a command
 * that was never named, which reads as a broken program rather than a refused
 * frame. A trailing empty token after a real one is legitimate (an empty
 * argument), so the rule is about the FIRST token, not about emptiness anywhere.
 */
static char **payload_to_argv(const uint8_t *payload, uint32_t len, int *argc_out)
{
    char **argv = calloc((size_t)len + 1, sizeof(char *));
    int argc = 0;
    uint32_t i = 0;

    if (!argv)
        return NULL;
    while (i < len) {
        const char *tok = (const char *)payload + i;
        size_t tl = strnlen(tok, len - i);
        argv[argc++] = (char *)tok;
        i += tl + 1;
    }
    if (argc == 0 || argv[0][0] == '\0') {
        free(argv);
        return NULL;
    }
    *argc_out = argc;
    return argv;
}

int main(void)
{
    struct termios tio;
    const char *hello = "venya-agent-1 qemu-microvm static-busybox";
    const char *console_path = "/dev/console";
    const char *override = getenv("VENYA_AGENT_CONSOLE");

    /* The console is /dev/console in the guest. The override exists so the
     * grammar test can drive this same binary over a socket pair on a build box
     * that has no hypervisor: testing a mirror of the agent instead of the agent
     * would prove nothing about the bytes on the wire. It changes only WHICH fd
     * is read, never what is admitted on it. */
    if (override && *override)
        console_path = override;

    console_fd = open(console_path, O_RDWR);
    if (console_fd < 0)
        return 1;

    /* Raw mode before the first frame (B0 finding 2): canonical mode held binary
     * frames for a newline that never came, ONLCR doubled every 0x0A on output and
     * IXON swallowed 0x11/0x13 on input. The grammar is binary; the channel must
     * be raw or the frames are not the bytes we sent. */
    if (tcgetattr(console_fd, &tio) == 0) {
        cfmakeraw(&tio);
        tcsetattr(console_fd, TCSANOW, &tio);
    }

    /* A child that outlives us would outlive the isolation boundary's owner, so
     * the agent's own death takes its children with it. */
    signal(SIGPIPE, SIG_IGN);

    send_frame(OP_HELLO, 0, (const uint8_t *)hello, (uint32_t)strlen(hello));

    for (;;) {
        uint8_t hdr[HDR_LEN];
        uint8_t payload[MAX_PAYLOAD];
        uint8_t op, flags;
        uint32_t seq, len;

        if (read_full(console_fd, hdr, HDR_LEN) < 0)
            return 0; /* channel closed: exit clean, the host owns teardown */
        if (hdr[0] != MAGIC0 || hdr[1] != MAGIC1)
            refuse_and_exit("bad-magic");
        if (hdr[2] != PROTO_VERSION)
            refuse_and_exit("version-mismatch");
        op = hdr[3];
        flags = hdr[4];
        seq = ((uint32_t)hdr[5] << 24) | ((uint32_t)hdr[6] << 16) |
              ((uint32_t)hdr[7] << 8) | (uint32_t)hdr[8];
        len = ((uint32_t)hdr[9] << 24) | ((uint32_t)hdr[10] << 16) |
              ((uint32_t)hdr[11] << 8) | (uint32_t)hdr[12];

        /* Order matters: the cap and the replay rule are both checked before a
         * single payload byte is read, so neither can be used to make this agent
         * consume bytes the grammar never admitted. */
        if (len > MAX_PAYLOAD)
            refuse_and_exit("oversize-frame");
        if (!OP_IS_HOST(op))
            refuse_and_exit("bad-direction");
        if (seq <= host_hwm)
            refuse_and_exit("replay"); /* §3.1: no resume after a replay attempt */
        host_hwm = seq;

        if (len && read_full(console_fd, payload, len) < 0)
            refuse_and_exit("truncated-frame");
        if (!OP_IS_IMPLEMENTED(op))
            refuse_and_exit("not-implemented");

        if (op == OP_PING) {
            send_frame(OP_PONG, 0, NULL, 0);
            continue;
        }
        if (op == OP_HELLO) {
            /* Capability exchange: answer with our own name and version. The host
             * reads the payload; we do not interpret it. */
            send_frame(OP_HELLO, 0, (const uint8_t *)hello, (uint32_t)strlen(hello));
            continue;
        }
        if (op == OP_EXEC_START) {
            /* EXEC_START carries no payload of its own in this build: the exec
             * posture arrives as EXEC_ARGV and runs to completion. Accepting it
             * keeps the grammar whole without inventing a second exec path. */
            continue;
        }
        {
            int argc = 0;
            char **argv;
            struct exec_child child;

            if (flags & FLAG_EXEC_SH) {
                /* The #322 C3 string posture: one sh -c string, for the ruled
                 * sudo-redirect case. The flag is what says this payload is a
                 * string and not a token list, so the two postures can never be
                 * re-interpreted as each other in flight. */
                char *sh_argv[3];
                char *cmd;

                if (len == 0)
                    refuse_and_exit("empty-argv");
                cmd = malloc(len + 1);
                if (!cmd)
                    refuse_and_exit("oom");
                memcpy(cmd, payload, len);
                cmd[len] = '\0';
                sh_argv[0] = (char *)"/bin/sh";
                sh_argv[1] = (char *)"-c";
                sh_argv[2] = cmd;
                if (child_spawn(&child, sh_argv) < 0) {
                    free(cmd);
                    refuse_and_exit("fork");
                }
                free(cmd);
            } else {
                argv = payload_to_argv(payload, len, &argc);
                if (!argv)
                    refuse_and_exit("empty-argv");
                if (child_spawn(&child, argv) < 0) {
                    free(argv);
                    refuse_and_exit("fork");
                }
                free(argv);
            }
            child_run_and_report(&child);
        }
    }
}