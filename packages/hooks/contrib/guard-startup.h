/* Fixed pre-exec tool refusals. This is the terminal path only before a
 * guard send or after a confirmed hand-back. Never use it to classify a
 * response after an uncertain send, or after any host output. The caller
 * exits with the returned code. No helper or persistent diagnostic. */
#ifndef IRONTRELLIS_GUARD_STARTUP_H
#define IRONTRELLIS_GUARD_STARTUP_H

#include "guard-feeder.h"

typedef struct {
    int exit_code, delivered;
    const char *local_reason;
} its_result;

typedef struct {
    itb_budget attempt;
    ite_call *call;
    int timed;
} its_window;

/* One shared second across both streams, clipped by the host deadline
 * and the same 250 ms exit reserve as the front. A failed clock permits
 * no wait. Still make the initial nonblocking attempt for each stream. */
static inline int its_left(its_window *window) {
    if (!window->timed) return 0;
    double span = itb_elapsed(&window->attempt);
    double age = itb_elapsed(&window->call->clock);
    if (!isfinite(span) || !isfinite(age)) {
        window->timed = 0;
        return 0;
    }
    double host = (double)window->call->limit_ms * 1.25 - age - 250.0;
    double left = 1000.0 - span;
    if (host < left) left = host;
    if (left < 1.0) { window->timed = 0; return 0; }
    return (int)left;
}

static inline int its_stream(its_window *window, int fd, const char *text) {
    size_t left = strlen(text);
    if (!left) return 1;
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0) return 0;
    int change = !(flags & O_NONBLOCK);
    if (change && fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) return 0;
    for (;;) {
        ssize_t n = write(fd, text, left);
        if (n > 0) {
            text += (size_t)n;
            left -= (size_t)n;
            if (!left) break;
        } else {
            if (n == 0) break;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                int ms = its_left(window);
                if (!ms) break;
                struct pollfd p = { .fd = fd, .events = POLLOUT };
                int ready = poll(&p, 1, ms);
                if (ready < 0 && errno != EINTR) break;
                if (ready > 0 && (!(p.revents & POLLOUT) ||
                    (p.revents & (POLLHUP | POLLERR | POLLNVAL)))) break;
            } else if (errno != EINTR) break;
        }
        if (!its_left(window)) break;
    }
    if (change) (void)fcntl(fd, F_SETFL, flags);
    return left == 0;
}

/* The clock diagnostic is separate from the host's fixed text. A partial
 * delivery never earns another attempt at the whole answer. */
static inline its_result its_refuse(ite_call *call, const char *host, itf_reason why) {
    itf_answer answer = itf_refusal(host, why);
    its_result result = {answer.exit_code, 0, answer.local_reason};
    its_window window = { .call = call };
    window.timed = why != ITF_CLOCK && itb_start(&window.attempt);
    struct sigaction ignore = {0}, old;
    ignore.sa_handler = SIG_IGN;
    if (sigemptyset(&ignore.sa_mask) || sigaction(SIGPIPE, &ignore, &old)) return result;
    int immediate = !its_left(&window);
    int out = its_stream(&window, STDOUT_FILENO, answer.out);
    /* Match the front's short-circuit order. With no usable clock,
     * take one immediate shot per stream, with no poll or resubmission.
     * With a usable budget, do not start stderr after the cutoff. */
    int err = out && (immediate || its_left(&window)) &&
              its_stream(&window, STDERR_FILENO, answer.err);
    result.delivered = err && (immediate || its_left(&window));
    (void)sigaction(SIGPIPE, &old, NULL);
    return result;
}

/* Successful handoff execs in place. This branch is shared by the
 * pre-send local route and a previously authorized hand-back. */
static inline its_result its_local(ite_call *call, iti_input *input, const char *const args[2]) {
    itf_reason why = itfeed_handoff(call, input, args);
    return its_refuse(call, args[0], why);
}

/* Complete local path for an installed tool with no guard exchange.
 * Ordinary command startup remains the caller's responsibility. */
static inline its_result its_local_tool(ite_call *call, ite_result entry, iti_input *input,
                                        const char *const args[2]) {
    if (entry == ITE_TOOL_CLOCK) return its_refuse(call, args[0], ITF_CLOCK);
    if (entry != ITE_TOOL) return its_refuse(call, args[0], ITF_LAUNCH);
    iti_result collected = iti_collect(input, &call->clock, STDIN_FILENO, 2, args);
    if (collected == ITI_COMPLETE || collected == ITI_LOCAL) return its_local(call, input, args);
    if (collected == ITI_CLOCK) return its_refuse(call, args[0], ITF_CLOCK);
    if (collected == ITI_EXPIRED) return its_refuse(call, args[0], ITF_LIMIT);
    return its_refuse(call, args[0], ITF_LAUNCH);
}
#endif
