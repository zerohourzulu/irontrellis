/* H2/H7. One fresh request per exchange. No connection is opened here.
 * Use the output count and the matching ID together or discard both.
 * The ID correlates messages on this connection. It is not authentication. */
#ifndef IRONTRELLIS_GUARD_FRESH_REQUEST_H
#define IRONTRELLIS_GUARD_FRESH_REQUEST_H

#include "guard-request.h"
#if defined(__APPLE__) || defined(__linux__)
#include <sys/types.h>
#include <sys/random.h>
#endif

static inline size_t itq_exchange_count(uint8_t bytes[16]) {
#if defined(__APPLE__)
    return getentropy(bytes, 16) == 0 ? 16u : 0u;
#elif defined(__linux__)
    const ssize_t count = getrandom(bytes, 16, GRND_NONBLOCK);
    return count < 0 ? 0u : (size_t)count;
#else
    (void)bytes;
    return 0;
#endif
}

/* Convert a completed read only. A null result is rejected by itq_request
 * before looking up environment values or constructing a frame. */
static inline const char *itq_exchange_id(char out[33], const uint8_t *bytes, size_t count) {
    static const char hex[] = "0123456789abcdef";
    if (!out) return NULL;
    out[0] = '\0';
    if (count != 16 || !bytes) return NULL;
    for (size_t i = 0; i < count; ++i) {
        out[2 * i] = hex[bytes[i] >> 4];
        out[2 * i + 1] = hex[bytes[i] & 15];
    }
    out[32] = '\0';
    return out;
}

/* Provide a separate 33-byte destination for the terminated ID. A short
 * entropy read, interruption or encoding failure returns zero before send.
 * Check remaining time against the original start before the first write. */
static inline size_t itq_fresh_request(uint8_t *line, size_t capacity, size_t argc, const char *const *args,
        const uint8_t *input, size_t n, const char *cwd, const char *version, uint64_t started,
        char id[33], itq_env lookup, void *context) {
    uint8_t random_id[16];
    char next[33];
    if (!id) return 0;
    id[0] = '\0';
    if (!itq_tool(argc, args)) return 0;
    const size_t count = itq_exchange_count(random_id);
    const char *candidate = itq_exchange_id(next, random_id, count);
    if (!candidate) return 0;
    size_t size = itq_request(line, capacity, argc, args, input, n, cwd, version, started, candidate, lookup, context);
    if (size) memcpy(id, next, sizeof next);
    return size;
}
#endif
