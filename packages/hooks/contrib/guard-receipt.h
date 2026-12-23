/* S43. One receipt per exchange. No I/O. The caller supplies checked,
 * terminated ASCII strings, independent recording intent, and the original
 * L4 result and time reading after full host delivery. Never retry a short
 * or lost write. No outcome here changes the answer or starts another hook. */
#ifndef IRONTRELLIS_GUARD_RECEIPT_H
#define IRONTRELLIS_GUARD_RECEIPT_H

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#if defined(__FAST_MATH__) || (defined(__FINITE_MATH_ONLY__) && __FINITE_MATH_ONLY__ > 0)
#error "The receipt clock requires non-finite checks"
#endif

static const double ITR_ALLOWANCE_MS = 250.0;
static const double ITR_EXIT_RESERVE_MS = 250.0;
typedef enum { ITR_CLOSED, ITR_DELIVERING, ITR_WAITING } itr_phase;
typedef enum { ITR_BLOCKING, ITR_IN_TIME, ITR_LATE_DENIAL } itr_delivery;
typedef enum { ITR_STOP, ITR_MORE, ITR_DONE } itr_input;
typedef enum { ITR_UNSENT, ITR_POSSIBLE, ITR_CONFIRMED } itr_record_state;
typedef struct {
    char written[160], done[80];
    size_t written_size, done_size, used;
    double limit, elapsed, until;
    itr_phase phase;
    itr_record_state recording;
} itr_client;

static inline void itr_close(itr_client *c) { c->phase = ITR_CLOSED; }

/* Status for an operator, never a new line on a host stream. */
static inline const char *itr_operator_line(const itr_client *c) {
    return c->recording == ITR_POSSIBLE
        ? "Some files may have been written; check the history with irontrellis status." : NULL;
}

/* Initialize once. A zero return means the binding is unusable. */
static inline int itr_init(itr_client *c, const char *id, const char *sha256, int writes, double limit) {
    itr_close(c);
    c->recording = ITR_UNSENT;
    if (!id || strlen(id) != 32 || strspn(id, "0123456789abcdef") != 32 ||
        !sha256 || strlen(sha256) != 64 || strspn(sha256, "0123456789abcdef") != 64 ||
        (writes != 0 && writes != 1) || !isfinite(limit) || limit <= 0) return 0;
    int n = snprintf(c->written, sizeof c->written,
                     "{\"v\":2,\"kind\":\"written\",\"id\":\"%s\",\"sha256\":\"%s\"}\n", id, sha256);
    if (n <= 0 || (size_t)n >= sizeof c->written) return 0;
    c->written_size = (size_t)n;
    n = snprintf(c->done, sizeof c->done, "{\"v\":2,\"kind\":\"done\",\"id\":\"%s\"}\n", id);
    if (n <= 0 || (size_t)n >= sizeof c->done) return 0;
    c->done_size = (size_t)n;
    c->used = 0;
    c->limit = limit;
    if (writes) c->phase = ITR_DELIVERING;
    return 1;
}

/* Send exactly the returned number of bytes of written, once. On partial
 * host delivery use itr_close. A zero count never permits a send. */
static inline size_t itr_delivered(itr_client *c, itr_delivery result, double tw) {
    if (c->phase != ITR_DELIVERING) return 0;
    itr_close(c);
    if (!isfinite(tw) || tw < 0) return 0;
    if (result == ITR_LATE_DENIAL) {
        const double timeout = (c->limit * 5.0) / 4.0;
        if (tw >= c->limit && isfinite(timeout) && timeout - tw > ITR_EXIT_RESERVE_MS) {
            c->recording = ITR_POSSIBLE;
            return c->written_size;
        }
        return 0;
    }
    if (result != ITR_IN_TIME || tw >= c->limit) return 0;
    c->elapsed = tw;
    c->until = tw + ITR_ALLOWANCE_MS;
    if (c->until > c->limit) c->until = c->limit;
    c->phase = ITR_WAITING;
    c->recording = ITR_POSSIBLE;
    return c->written_size;
}

static inline double itr_remaining_ms(itr_client *c, double elapsed) {
    if (c->phase != ITR_WAITING) return 0;
    if (isfinite(elapsed) && elapsed >= 0) {
        if (elapsed > c->elapsed) c->elapsed = elapsed;
        if (c->elapsed < c->until) return c->until - c->elapsed;
    }
    itr_close(c);
    return 0;
}

/* A done word can only shorten the stay. Never wait for EOF. */
static inline itr_input itr_receive(itr_client *c, const uint8_t *bytes, size_t n, double elapsed) {
    if (itr_remaining_ms(c, elapsed) <= 0 || !bytes || !n || n > c->done_size - c->used ||
        memcmp(bytes, c->done + c->used, n)) {
        itr_close(c);
        return ITR_STOP;
    }
    c->used += n;
    if (c->used < c->done_size) return ITR_MORE;
    c->recording = ITR_CONFIRMED;
    itr_close(c);
    return ITR_DONE;
}

#endif
