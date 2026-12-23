/* Offline H8 owner for one installed native invocation. Use a fresh static
 * object, off the stack, in a single-threaded process. No installed entry,
 * connection, host writes or recording in this header. On Linux enable
 * _XOPEN_SOURCE=700 before including system headers. */
#ifndef IRONTRELLIS_GUARD_NATIVE_ROUTE_H
#define IRONTRELLIS_GUARD_NATIVE_ROUTE_H

#include "guard-entry.h"
#include "guard-client.h"
#include "guard-input.h"
#include "guard-fresh-request.h"
#include "guard-refusal.h"

typedef enum {
    ITN_NEW, ITN_CONNECT, ITN_EXCHANGE,
    ITN_ORDINARY_FAILED, ITN_LOCAL, ITN_REFUSE, ITN_NO_ANSWER, ITN_DENIAL, ITN_TAKEN
} itn_phase;

typedef struct {
    ite_call entry;
    const char *args[2];
    iti_input input;
    itd_client client;
    uint8_t *request;
    size_t count;
    itn_phase phase;
    itf_reason reason;
    itd_action result;
} itn_route;

static inline const char *itn_lookup(const char *name, void *unused) {
    (void)unused;
    return getenv(name);
}

/* Drop the encoded copy before starting the native feeder. Keep the
 * original input eligible for replay only on a full-hook selection. */
static inline itn_phase itn_select(itn_route *r, itn_phase next, itf_reason reason) {
    free(r->request);
    r->request = NULL;
    r->count = 0;
    if (next != ITN_LOCAL) r->input.state = ITI_UNREADABLE;
    r->reason = reason;
    r->phase = next;
    return next;
}

static inline itn_phase itn_local(itn_route *r) {
    double age = itb_elapsed(&r->entry.clock);
    if (!isfinite(age)) return itn_select(r, ITN_REFUSE, ITF_CLOCK);
    if (age >= r->entry.limit_ms) return itn_select(r, ITN_REFUSE, ITF_LIMIT);
    return itn_select(r, ITN_LOCAL, ITF_LAUNCH);
}

/* Only the wait/response owner can authorize a hand-back after begin. */
static inline itn_phase itn_resolve(itn_route *r, itd_action action) {
    r->result = action;
    if (action == ITD_FULL_HOOK) return itn_local(r);
    if (action == ITD_DELIVER_DENIAL) return itn_select(r, ITN_DENIAL, ITF_GUARD);
    return itn_select(r, ITN_NO_ANSWER, ITF_GUARD);
}

/* Call on any connection or exchange error, early close or cancellation.
 * Before send, abort selects local. After begin it can only refuse. */
static inline itn_phase itn_stop(itn_route *r) {
    if (r->phase != ITN_CONNECT && r->phase != ITN_EXCHANGE) return r->phase;
    return itn_resolve(r, itd_abort(&r->client));
}

/* Call before opening the connection and before EACH nonblocking I/O and
 * poll. After a wake, check again. A zero result ends transport work. */
static inline int itn_wait_ms(itn_route *r) {
    if (r->phase != ITN_CONNECT && r->phase != ITN_EXCHANGE) return 0;
    double left = itw_remaining_ms(&r->client.wait, itb_elapsed(&r->entry.clock));
    if (!(left > 0)) { itn_stop(r); return 0; }
    if (left >= 250.0) return 250;
    int whole = (int)left;
    return whole < 1 ? 1 : whole;
}

/* Invoke at main entry. Ordinary execs never return on success. The tool
 * path retains argv strings, the original clock and exactly one input. */
static inline itn_phase itn_prepare(itn_route *r, int argc, char **argv, itv_sha256 digest) {
    if (r->phase != ITN_NEW) return r->phase;
    ite_result entered = ite_enter(&r->entry, argc, argv);
    if (entered == ITE_ORDINARY_LAUNCH) return itn_select(r, ITN_ORDINARY_FAILED, ITF_LAUNCH);
    r->args[0] = argv[1];
    r->args[1] = argv[2];
    if (entered == ITE_TOOL_CLOCK) return itn_select(r, ITN_REFUSE, ITF_CLOCK);
    if (entered != ITE_TOOL) return itn_select(r, ITN_REFUSE, ITF_LAUNCH);
    iti_result intake = iti_collect(&r->input, &r->entry.clock, STDIN_FILENO, 2, r->args);
    if (intake == ITI_LOCAL) return itn_local(r);
    if (intake == ITI_CLOCK) return itn_select(r, ITN_REFUSE, ITF_CLOCK);
    if (intake == ITI_EXPIRED) return itn_select(r, ITN_REFUSE, ITF_LIMIT);
    if (intake != ITI_COMPLETE) return itn_select(r, ITN_REFUSE, ITF_LAUNCH);

    char cwd[PATH_MAX], id[33];
    if (!digest || !getcwd(cwd, sizeof cwd)) return itn_local(r);
    if (!(itb_elapsed(&r->entry.clock) < (double)ITW_WAIT_MS)) return itn_local(r);
    r->request = malloc(ITQ_LIMIT);
    if (!r->request) return itn_local(r);
    r->count = itq_fresh_request(r->request, ITQ_LIMIT, 2, r->args, r->input.data, r->input.size,
        cwd, ITL_CLIENT_VERSION, r->entry.clock.wall_ms, id, itn_lookup, NULL);
    if (!r->count || !itd_init(&r->client, id, digest, 2, r->args)) return itn_local(r);
    r->phase = ITN_CONNECT;
    (void)itn_wait_ms(r);
    return r->phase;
}

/* Only after a checked connection. Submit the returned counted line
 * immediately. Its storage expires on ANY terminal selection, including
 * a zero wait. Never send again from a previous pointer. */
static inline const uint8_t *itn_begin(itn_route *r, size_t *count) {
    *count = 0;
    if (r->phase != ITN_CONNECT) return NULL;
    if (!itw_begin(&r->client.wait, itb_elapsed(&r->entry.clock))) {
        itn_stop(r);
        return NULL;
    }
    r->phase = ITN_EXCHANGE;
    *count = r->count;
    return r->request;
}

/* Supply each observation in order after begin. Before begin no send
 * was possible. End the connection attempt with the unsent disposition.
 * After begin, a line ends at LF and requires decoding and a clock check. */
static inline itn_phase itn_receive(itn_route *r, const uint8_t *bytes, size_t n) {
    if (r->phase == ITN_CONNECT) return itn_stop(r);
    if (r->phase != ITN_EXCHANGE) return r->phase;
    itw_input result = itw_receive(&r->client.wait, bytes, n, itb_elapsed(&r->entry.clock));
    if (result == ITW_MORE) return r->phase;
    if (result != ITW_LINE) return itn_stop(r);
    return itn_resolve(r, itd_finish(&r->client, itb_elapsed, &r->entry.clock));
}

/* Transfer once to the supervisor. Only LOCAL can run its_local, and
 * only after closing the connection. REFUSE uses reason. NO_ANSWER
 * requires the possible-effect guard path. Only DENIAL transfers the
 * validated reply, the open connection and the recording receipt. */
static inline itn_phase itn_take(itn_route *r) {
    itn_phase selected = r->phase;
    switch (selected) {
    case ITN_ORDINARY_FAILED: case ITN_LOCAL: case ITN_REFUSE:
    case ITN_NO_ANSWER: case ITN_DENIAL:
        r->phase = ITN_TAKEN;
        return selected;
    default: return ITN_NEW; /* No action to take. */
    }
}
#endif
