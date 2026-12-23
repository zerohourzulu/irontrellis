/* Only for a single-threaded native client, after an authorized local
 * selection or a complete hand-back and after closing any guard connection.
 * No verdict handling here. Exactly one feeder. The original process execs
 * the timed front. It alone retains the host outputs and hook authority.
 * On Linux enable _XOPEN_SOURCE=700 before any system header. */
#ifndef IRONTRELLIS_GUARD_FEEDER_H
#define IRONTRELLIS_GUARD_FEEDER_H

#include <dirent.h>
#include <signal.h>
#include "guard-entry.h"
#include "guard-input-frame.h"
#include "guard-refusal.h"

typedef struct { int *fds; size_t used; } itfeed_extra;

/* Snapshot our own open descriptors in the single-threaded parent. Do
 * not guess a maximum from the current soft limit. Only the original
 * input and the dedicated writer may survive in the feeder's copy. */
static inline int itfeed_list(itfeed_extra *extra, const int ends[2]) {
#if defined(__APPLE__)
    DIR *dir = opendir("/dev/fd");
#else
    DIR *dir = opendir("/proc/self/fd");
#endif
    if (!dir) return 0;
    int here = dirfd(dir);
    int ok = 0;
    size_t capacity = 0;
    while (here >= 0) {
        errno = 0;
        struct dirent *e = readdir(dir);
        if (!e) { ok = errno == 0; break; }
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        char *end;
        long n = strtol(e->d_name, &end, 10);
        if (errno || *end || end == e->d_name || n < 0 || n > INT_MAX) break;
        if (n <= STDERR_FILENO || n == ends[0] || n == ends[1] || n == here) continue;
        if (extra->used == capacity) {
            if (capacity > SIZE_MAX / sizeof(int) / 2) break;
            capacity = capacity ? 2 * capacity : 16;
            int *more = realloc(extra->fds, capacity * sizeof(int));
            if (!more) break;
            extra->fds = more;
        }
        extra->fds[extra->used++] = (int)n;
    }
    return !closedir(dir) && ok;
}

static inline int itfeed_close(int fd) {
    return close(fd) == 0 || errno == EBADF;
}

/* Child only. No allocations, logging, exec, wait, helper, host output
 * or post-exchange actions. An incomplete stream has no terminator. */
static inline _Noreturn void itfeed_copy(iti_input *in, itb_budget *clock, const int ends[2], const itfeed_extra *extra) {
    if (!itfeed_close(STDOUT_FILENO) || !itfeed_close(STDERR_FILENO) || !itfeed_close(ends[0])) _exit(2);
    for (size_t i = 0; i < extra->used; i++) {
        if (!itfeed_close(extra->fds[i])) _exit(2);
    }
    struct sigaction ignore = {0};
    ignore.sa_handler = SIG_IGN;
    if (sigemptyset(&ignore.sa_mask) || sigaction(SIGPIPE, &ignore, NULL)) _exit(2);
    iti_result result = itp_send_close(in, clock, STDIN_FILENO, ends[1]);
    _exit(result == ITI_FINISHED ? 0 : 2);
}

/* Transfer ownership of the sole input to a single feeder. A true
 * readiness result concerns the pipe only. The consumer must independently
 * validate lengths, the terminal and its bounded observation before use. */
static inline iti_result itfeed_pipe(iti_input *in, itb_budget *clock) {
    if (in->state != ITI_LOCAL && in->state != ITI_COMPLETE) return ITI_UNREADABLE;
    int ends[2];
    if (pipe(ends)) return ITI_UNREADABLE;
    itfeed_extra extra = {0};
    iti_result failure = ITI_UNREADABLE;
    pid_t child = -1;
    if (ends[0] > STDERR_FILENO && ends[1] > STDERR_FILENO && itfeed_list(&extra, ends)) {
        int ms;
        iti_result remaining = iti_remaining(clock, in->limit_ms, 0, &ms);
        if (remaining == ITI_COMPLETE) {
            /* Capture before fork. The parent keeps this PID through exec. */
            pid_t parent = getpid();
            child = fork();
            if (!child) {
                in->feeder_parent = parent;
                itfeed_copy(in, clock, ends, &extra);
            }
        } else {
            failure = remaining;
        }
    }
    in->state = ITI_UNREADABLE; /* the child owns the only replay */
    free(extra.fds);
    int closed = close(ends[1]) == 0;
    if (child < 0 || !closed || dup2(ends[0], STDIN_FILENO) < 0) {
        (void)close(ends[0]);
        return failure;
    }
    if (close(ends[0])) return ITI_UNREADABLE;
    return ITI_LOCAL;
}

/* A return always requires one local refusal. No retry, no ordinary
 * fallback. The data pipe is not a completion side channel. */
static inline itf_reason itfeed_handoff(ite_call *call, iti_input *in, const char *const args[2]) {
    int limit = itq_tool_limit_ms(2, args);
    if (!limit || limit != call->limit_ms || in->limit_ms != limit ||
        (in->state != ITI_LOCAL && in->state != ITI_COMPLETE)) return ITF_LAUNCH;
    itl_launcher pair;
    if (!itl_pair(&pair, getenv("IRONTRELLISD_FALLBACK")) ||
        strcmp(call->launcher.paired, pair.paired)) return ITF_LAUNCH;

    iti_result feed = itfeed_pipe(in, &call->clock);
    if (feed == ITI_CLOCK) return ITF_CLOCK;
    if (feed == ITI_EXPIRED) return ITF_LIMIT;
    if (feed != ITI_LOCAL) return ITF_LAUNCH;
    char word[64];
    itb_result ready = itb_word(&call->clock, 2, args, word, sizeof word);
    if (ready != ITB_READY) return ready == ITB_SPENT ? ITF_LIMIT : ITF_CLOCK;
    execl(pair.paired, pair.paired, args[0], args[1], word, (char *)NULL);
    return ITF_LAUNCH;
}
#endif
