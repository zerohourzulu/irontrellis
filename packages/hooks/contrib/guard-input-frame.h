/* Private input transport only, after the supervisor has selected the
 * full hook. The exclusive output pipe is consumed, including on error.
 * No host streams, authority, process creation or completion signal here.
 * The terminal zero is the proof of complete input. No side pipe. */
#ifndef IRONTRELLIS_GUARD_INPUT_FRAME_H
#define IRONTRELLIS_GUARD_INPUT_FRAME_H

#include <sys/stat.h>
#include "guard-input.h"

typedef struct {
    itb_budget *clock;
    int limit, output;
    iti_result state;
} itp_writer;

/* Bound every write, including waits for space, by the original clock.
 * A successful short write advances only by the count actually taken. */
static inline int itp_write(itp_writer *w, const uint8_t *data, size_t size) {
    while (size) {
        int ms;
        w->state = iti_remaining(w->clock, w->limit, 0, &ms);
        if (w->state != ITI_COMPLETE) return 0;
        ssize_t n = write(w->output, data, size);
        if (n > 0) {
            data += (size_t)n;
            size -= (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd p = { .fd = w->output, .events = POLLOUT };
            int ready = poll(&p, 1, ms);
            if (!ready || (ready < 0 && errno == EINTR)) continue;
            if (ready > 0 && (p.revents & POLLOUT) &&
                !(p.revents & (POLLHUP | POLLERR | POLLNVAL))) continue;
        }
        w->state = ITI_UNREADABLE;
        return 0;
    }
    return 1;
}

static inline int itp_piece(void *context, const uint8_t *data, size_t n) {
    itp_writer *w = context;
    if (!n || n > ITI_PIECE) { w->state = ITI_UNREADABLE; return 0; }
    uint8_t length[4] = {0, (uint8_t)(n >> 16), (uint8_t)(n >> 8), (uint8_t)n};
    return itp_write(w, length, sizeof length) && itp_write(w, data, n);
}

/* Only a clean replay permits a zero. ITI_FINISHED additionally requires
 * a successful close and a fresh in-budget observation after the close.
 * input remains the caller's. output must be a separate dedicated end. */
static inline iti_result itp_send_close(iti_input *in, itb_budget *clock, int input, int output) {
    itp_writer w = {clock, in->limit_ms, output, ITI_COMPLETE};
    iti_result result = ITI_UNREADABLE;
    struct stat st;
    int flags = fcntl(output, F_GETFL);
    if (input != output && flags >= 0 && !fstat(output, &st) &&
        (S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode)) &&
        ((flags & O_NONBLOCK) || !fcntl(output, F_SETFL, flags | O_NONBLOCK))) {
        result = iti_replay(in, clock, input, itp_piece, &w);
        if (w.state != ITI_COMPLETE) result = w.state;
        /* The sole terminal write site. iti_replay sets eof only after
         * read returned zero on the original input. Every data write
         * must have completed before it can return ITI_FINISHED. */
        if (result == ITI_FINISHED && !in->eof) result = ITI_UNREADABLE;
        if (result == ITI_FINISHED) {
            static const uint8_t zero[4] = {0};
            if (!itp_write(&w, zero, sizeof zero)) result = w.state;
        }
    }
    if (close(output)) return ITI_UNREADABLE;
    if (result != ITI_FINISHED) return result;
    int ms;
    result = iti_remaining(clock, w.limit, 0, &ms);
    return result == ITI_COMPLETE ? ITI_FINISHED : result;
}
#endif
