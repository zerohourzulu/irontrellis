/* H8. One client wait, with no I/O and no timer reset. Elapsed milliseconds
 * always count from client start. Keep the wait object off small stacks
 * (about 197 KB). Use it for one exchange only. The caller owns the timer,
 * the delivery decision and the validation of host form and recording intent. */
#ifndef IRONTRELLIS_GUARD_WAIT_H
#define IRONTRELLIS_GUARD_WAIT_H

#include <math.h>
#include "guard-verdict.h"

enum { ITW_WAIT_MS = 2000 };
typedef enum { ITW_UNSENT, ITW_SENT, ITW_READY, ITW_FAILED, ITW_FINISHED } itw_phase;
typedef enum { ITW_MORE, ITW_LINE, ITW_STOP } itw_input;
typedef enum {
    ITW_NONE, ITW_REFUSE, ITW_LOCAL_UNSENT, ITW_CHECK_VERDICT,
    ITW_CLIENT_VERSION, ITW_MALFORMED_INPUT, ITW_PROTECTIVE,
    ITW_WITNESS_POLICY, ITW_NO_VERIFIED_HANDLE, ITW_CHANGED_DURING_DECISION
} itw_result;

typedef struct {
    uint8_t line[ITV_LINE_LIMIT];
    size_t used;
    char id[33];
    itv_reply reply;
    itv_sha256 digest;
    double elapsed;
    itw_phase phase;
    itw_result candidate;
} itw_wait;

/* id is the client's own terminated ASCII string, never the received field. */
static inline int itw_init(itw_wait *w, const char *id, itv_sha256 digest) {
    w->phase = ITW_FAILED;
    w->candidate = ITW_REFUSE;
    w->elapsed = 0;
    w->used = 0;
    itv_invalid(&w->reply);
    if (!id || strlen(id) != 32 || strspn(id, "0123456789abcdef") != 32) return 0;
    memcpy(w->id, id, 33);
    w->digest = digest;
    w->phase = ITW_UNSENT;
    return 1;
}

static inline double itw_remaining_ms(itw_wait *w, double elapsed) {
    if (!isfinite(elapsed) || elapsed < 0) w->elapsed = ITW_WAIT_MS;
    else if (elapsed > w->elapsed) w->elapsed = elapsed;
    return w->elapsed < (double)ITW_WAIT_MS ? (double)ITW_WAIT_MS - w->elapsed : 0;
}

/* Call immediately before the first possible send, even if the write later fails. */
static inline int itw_begin(itw_wait *w, double elapsed) {
    if (w->phase != ITW_UNSENT || itw_remaining_ms(w, elapsed) == 0) return 0;
    w->phase = ITW_SENT;
    return 1;
}

static inline itw_result itw_hand_back(const itw_wait *w) {
    static const char decline[] = "{\"v\":2,\"kind\":\"decline\",\"id\":\"";
    static const char withdraw[] = "{\"v\":2,\"kind\":\"withdraw\",\"id\":\"";
    static const struct {
        const char *lead, *tail;
        itw_result result;
    } forms[] = {
        {decline, "\",\"reason\":\"CLIENT_VERSION\"}\n", ITW_CLIENT_VERSION},
        {decline, "\",\"reason\":\"MALFORMED_INPUT\"}\n", ITW_MALFORMED_INPUT},
        {decline, "\",\"reason\":\"PROTECTIVE\"}\n", ITW_PROTECTIVE},
        {decline, "\",\"reason\":\"WITNESS_POLICY\"}\n", ITW_WITNESS_POLICY},
        {decline, "\",\"reason\":\"NO_VERIFIED_HANDLE\"}\n", ITW_NO_VERIFIED_HANDLE},
        {withdraw, "\",\"reason\":\"CHANGED_DURING_DECISION\"}\n", ITW_CHANGED_DURING_DECISION}
    };
    for (size_t i = 0; i < sizeof forms / sizeof forms[0]; i++) {
        const size_t a = strlen(forms[i].lead), b = strlen(forms[i].tail);
        if (w->used == a + 32 + b && !memcmp(w->line, forms[i].lead, a) &&
            !memcmp(w->line + a, w->id, 32) && !memcmp(w->line + a + 32, forms[i].tail, b))
            return forms[i].result;
    }
    return ITW_NONE;
}

static inline itw_input itw_fail(itw_wait *w) {
    w->phase = ITW_FAILED;
    w->candidate = ITW_REFUSE;
    itv_invalid(&w->reply);
    return ITW_STOP;
}

/* Counted bytes, disjoint from w. LF completes the candidate without EOF.
 * Supply all further observations before the commitment to finish. */
static inline itw_input itw_receive(itw_wait *w, const uint8_t *bytes, size_t n, double elapsed) {
    if (w->phase == ITW_FINISHED || w->phase == ITW_FAILED) return ITW_STOP;
    if (w->phase == ITW_UNSENT || itw_remaining_ms(w, elapsed) == 0) return itw_fail(w);
    if (!n) return w->phase == ITW_READY ? ITW_LINE : ITW_MORE;
    if (!bytes || w->phase == ITW_READY || n > ITV_LINE_LIMIT - w->used) return itw_fail(w);
    const uint8_t *lf = memchr(bytes, '\n', n);
    if (lf && lf != bytes + n - 1) return itw_fail(w);
    memcpy(w->line + w->used, bytes, n);
    w->used += n;
    if (!lf) return w->used == ITV_LINE_LIMIT ? itw_fail(w) : ITW_MORE;
    w->candidate = itw_hand_back(w);
    if (w->candidate == ITW_NONE) {
        if (!itv_decode_verdict(w->line, w->used, w->id, w->digest, &w->reply)) return itw_fail(w);
        w->candidate = ITW_CHECK_VERDICT;
    }
    w->phase = ITW_READY;
    return ITW_LINE;
}

/* Fresh time after decoding. Only ITW_LOCAL_UNSENT and the six named
 * hand-backs may invoke the ordinary hook. Only ITW_CHECK_VERDICT passes
 * reply to host and intent validation. ITW_NONE means take no further action. */
static inline itw_result itw_finish(itw_wait *w, double elapsed) {
    itw_phase phase = w->phase;
    if (phase == ITW_FINISHED) return ITW_NONE;
    w->phase = ITW_FINISHED;
    itw_result result = ITW_REFUSE;
    if (phase == ITW_UNSENT) result = ITW_LOCAL_UNSENT;
    else if (phase == ITW_READY && itw_remaining_ms(w, elapsed) > 0) result = w->candidate;
    if (result != ITW_CHECK_VERDICT) itv_invalid(&w->reply);
    w->candidate = ITW_NONE;
    return result;
}

static inline itw_result itw_abort(itw_wait *w) { return itw_finish(w, ITW_WAIT_MS); }

/* The live caller must dispatch on the action only. A decline has no rank. */
typedef enum { ITW_IGNORE, ITW_RUN_FULL_HOOK, ITW_BLOCK, ITW_VALIDATE } itw_action;
static inline itw_action itw_finish_action(itw_wait *w, double elapsed) {
    switch (itw_finish(w, elapsed)) {
    case ITW_NONE: return ITW_IGNORE;
    case ITW_LOCAL_UNSENT:
    case ITW_CLIENT_VERSION:
    case ITW_MALFORMED_INPUT:
    case ITW_PROTECTIVE:
    case ITW_WITNESS_POLICY:
    case ITW_NO_VERIFIED_HANDLE:
    case ITW_CHANGED_DURING_DECISION: return ITW_RUN_FULL_HOOK;
    case ITW_CHECK_VERDICT: return ITW_VALIDATE;
    default: return ITW_BLOCK;
    }
}
static inline itw_action itw_abort_action(itw_wait *w) { return itw_finish_action(w, ITW_WAIT_MS); }

#endif
