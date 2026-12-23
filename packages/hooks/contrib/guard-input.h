/* MR-539 addendum 09 item 2. Single reader of the original binary input.
 * Keep iti_input off the stack. The client owns the guard decision. Neither
 * a saved prefix nor ITI_COMPLETE authorizes a hand-back after sending.
 * The eventual feeder owns the original fd and its output deadline. */
#ifndef IRONTRELLIS_GUARD_INPUT_H
#define IRONTRELLIS_GUARD_INPUT_H

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include "guard-clock.h"
#include "guard-wait.h"

enum { ITI_PIECE = 65536 };
typedef enum {
    ITI_UNREADABLE, ITI_CLOCK, ITI_EXPIRED,
    ITI_LOCAL, ITI_COMPLETE, ITI_FINISHED
} iti_result;
typedef struct {
    uint8_t data[ITQ_LIMIT];
    size_t size;
    int eof, limit_ms;
    iti_result state;
    pid_t feeder_parent; /* zero for collection and in-process replay */
} iti_input;
typedef int (*iti_sink)(void *, const uint8_t *, size_t);

/* All waits are bounded by the same clock from C entry. No per-piece
 * allowance. Only wait on descriptors in nonblocking mode. */
static inline iti_result iti_remaining(itb_budget *clock, int limit, int collecting, int *ms) {
    double age = itb_elapsed(clock);
    if (!isfinite(age)) return ITI_CLOCK;
    if (age >= limit) return ITI_EXPIRED;
    if (collecting && age >= (double)ITW_WAIT_MS) return ITI_LOCAL;
    double left = (collecting ? (double)ITW_WAIT_MS : limit) - age;
    *ms = left >= 250.0 ? 250 : (int)left;
    if (*ms < 1) *ms = 1;
    return ITI_COMPLETE;
}

static inline int iti_can_read(int fd, short events) {
#if defined(__APPLE__)
    /* Darwin reports POLLNVAL for a valid /dev/null input. Only that
     * device may proceed to the usual read. Only read can establish EOF. */
    if (events == POLLNVAL) {
        struct stat opened, device;
        return fstat(fd, &opened) == 0 && S_ISCHR(opened.st_mode) &&
               stat("/dev/null", &device) == 0 && S_ISCHR(device.st_mode) &&
               opened.st_dev == device.st_dev && opened.st_ino == device.st_ino &&
               opened.st_rdev == device.st_rdev;
    }
#else
    (void)fd;
#endif
    return !(events & (POLLERR | POLLNVAL)) && (events & (POLLIN | POLLHUP));
}

static inline iti_result iti_read(iti_input *in, itb_budget *clock, int fd,
                                   int limit, int collecting, iti_sink emit, void *ctx) {
    if (limit != ITQ_CLAUDE_CURSOR_MS && limit != ITQ_CODEX_MS) return ITI_CLOCK;
    for (;;) {
        int ms;
        iti_result left = iti_remaining(clock, limit, collecting, &ms);
        if (left != ITI_COMPLETE) return left;
        if (collecting && in->size == ITQ_LIMIT) return ITI_LOCAL;
        if (in->eof) return collecting ? ITI_COMPLETE : ITI_FINISHED;
        /* When the original source is idle there may be no next write
         * to reveal a departed reader. Recheck on each bounded poll.
         * Losing the parent cancels replay and can never establish EOF. */
        if (in->feeder_parent && getppid() != in->feeder_parent) return ITI_UNREADABLE;
        struct pollfd p = { .fd = fd, .events = POLLIN };
        int ready = poll(&p, 1, ms);
        if (ready < 0 && errno == EINTR) continue;
        if (!ready) continue;
        if (ready < 0 || !iti_can_read(fd, p.revents)) return ITI_UNREADABLE;
        if (in->feeder_parent && getppid() != in->feeder_parent) return ITI_UNREADABLE;
        left = iti_remaining(clock, limit, collecting, &ms);
        if (left != ITI_COMPLETE) return left;
        size_t offset = collecting ? in->size : 0;
        size_t room = ITQ_LIMIT - offset;
        ssize_t n = read(fd, in->data + offset, room < ITI_PIECE ? room : ITI_PIECE);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (n < 0) return ITI_UNREADABLE;
        if (n == 0) { in->eof = 1; continue; }
        if (collecting) in->size += (size_t)n;
        else {
            left = iti_remaining(clock, limit, 0, &ms);
            if (left != ITI_COMPLETE) return left;
            if (!emit(ctx, in->data, (size_t)n)) return ITI_UNREADABLE;
        }
    }
}

static inline iti_result iti_stream(iti_input *in, itb_budget *clock, int fd,
                                     int limit, int collecting, iti_sink emit, void *ctx) {
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0) return ITI_UNREADABLE;
    int change = !(flags & O_NONBLOCK);
    if (change && fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) return ITI_UNREADABLE;
    iti_result r = iti_read(in, clock, fd, limit, collecting, emit, ctx);
    if (change && fcntl(fd, F_SETFL, flags) < 0) return ITI_UNREADABLE;
    return r;
}

/* Only ITI_COMPLETE permits encoding. At the exact cap, leave any unread
 * input where it is and take the local path before making any request. */
static inline iti_result iti_collect(iti_input *in, itb_budget *clock, int fd,
                                      size_t argc, const char *const *args) {
    in->limit_ms = itq_tool_limit_ms(argc, args);
    in->size = 0;
    in->eof = 0;
    in->feeder_parent = 0;
    in->state = in->limit_ms ? iti_stream(in, clock, fd, in->limit_ms, 1, NULL, NULL) : ITI_UNREADABLE;
    return in->state;
}

/* Consume synchronously under backpressure. The sink must finish each
 * piece under the same deadline. Only ITI_FINISHED proves clean EOF.
 * The prefix storage is reused for suffix pieces once the prefix is sent. */
static inline iti_result iti_replay(iti_input *in, itb_budget *clock, int fd,
                                     iti_sink emit, void *ctx) {
    int limit = in->limit_ms;
    if (!emit || (in->state != ITI_COMPLETE && in->state != ITI_LOCAL)) return ITI_UNREADABLE;
    in->state = ITI_UNREADABLE;
    if (limit != ITQ_CLAUDE_CURSOR_MS && limit != ITQ_CODEX_MS) return ITI_CLOCK;
    int ms;
    for (size_t pos = 0; pos < in->size; ) {
        iti_result left = iti_remaining(clock, limit, 0, &ms);
        if (left != ITI_COMPLETE) return left;
        size_t size = in->size - pos;
        if (size > ITI_PIECE) size = ITI_PIECE;
        if (!emit(ctx, in->data + pos, size)) return ITI_UNREADABLE;
        pos += size;
    }
    if (!in->eof) return iti_stream(in, clock, fd, limit, 0, emit, ctx);
    iti_result left = iti_remaining(clock, limit, 0, &ms);
    return left == ITI_COMPLETE ? ITI_FINISHED : left;
}
#endif
