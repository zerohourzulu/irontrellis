/* MR-539 addendum 09. Offline clock component. Initialize once at C entry.
 * The caller must refuse locally on any error. Never exec without the word.
 * Enable POSIX.1-2008 declarations on Linux only. On Darwin leave
 * _POSIX_C_SOURCE undefined so CLOCK_MONOTONIC_RAW remains visible. */
#ifndef IRONTRELLIS_GUARD_CLOCK_H
#define IRONTRELLIS_GUARD_CLOCK_H

#include <time.h>
#include <math.h>
#include "guard-request.h"

#if defined(__APPLE__)
#define ITB_MONOTONIC CLOCK_MONOTONIC_RAW
#elif defined(__linux__)
#define ITB_MONOTONIC CLOCK_MONOTONIC
#else
#error No verified monotonic clock selection for this platform
#endif

#define ITB_MS UINT64_C(1000000)
#define ITB_DIAGNOSTIC "time budget could not be established"
typedef struct {
    uint64_t first, last, wall_ms, peak_ns;
    int valid;
} itb_budget;
typedef enum { ITB_UNAVAILABLE, ITB_SPENT, ITB_READY } itb_result;

static inline int itb_ns(clockid_t id, uint64_t *out) {
    struct timespec t;
    if (clock_gettime(id, &t) != 0 || t.tv_sec < 0 || t.tv_nsec < 0 || t.tv_nsec >= 1000000000) return 0;
    uint64_t fraction = (uint64_t)t.tv_nsec;
    if ((uint64_t)t.tv_sec > (UINT64_MAX - fraction) / UINT64_C(1000000000)) return 0;
    *out = (uint64_t)t.tv_sec * UINT64_C(1000000000) + fraction;
    return 1;
}

static inline int itb_start(itb_budget *b) {
    uint64_t wall;
    *b = (itb_budget){0};
    if (!itb_ns(ITB_MONOTONIC, &b->first) || !itb_ns(CLOCK_REALTIME, &wall)) return 0;
    b->last = b->first;
    b->wall_ms = wall / ITB_MS;
    b->valid = b->wall_ms != 0;
    return b->valid;
}

/* Same callback type as itd_finish. Never let a later wall reading revive
 * a spent exchange. An unreadable clock stays unavailable. */
static inline double itb_elapsed(void *context) {
    itb_budget *b = context;
    uint64_t now, wall;
    if (!b || !b->valid) return (double)NAN;
    if (!itb_ns(CLOCK_REALTIME, &wall) || !itb_ns(ITB_MONOTONIC, &now) || now < b->last) {
        b->valid = 0;
        return (double)NAN;
    }
    b->last = now;
    uint64_t epoch = b->wall_ms * ITB_MS;
    if (wall > epoch && wall - epoch > b->peak_ns) b->peak_ns = wall - epoch;
    if (now - b->first > b->peak_ns) b->peak_ns = now - b->first;
    return (double)b->peak_ns / 1000000.0;
}

/* Final observation on an already authorized local route. The rounded
 * duration checks ordering only. Both starts cover the entire exec. */
static inline itb_result itb_word(itb_budget *b, size_t argc, const char *const *args,
                                  char *word, size_t capacity) {
    if (!word || !capacity) return ITB_UNAVAILABLE;
    word[0] = 0;
    int limit = itq_tool_limit_ms(argc, args);
    if (!limit) return ITB_UNAVAILABLE;
    double age = itb_elapsed(b);
    if (!isfinite(age)) return ITB_UNAVAILABLE;
    if (age >= limit) return ITB_SPENT;
    uint64_t duration = b->last - b->first;
    uint64_t used = duration / ITB_MS + (duration % ITB_MS != 0);
    int n = snprintf(word, capacity, "--client-clock=%" PRIu64 ".%" PRIu64 ".%" PRIu64,
                     b->first, b->wall_ms, used);
    if (n < 1 || (size_t)n >= capacity) {
        word[0] = 0;
        return ITB_UNAVAILABLE;
    }
    return ITB_READY;
}
#endif
