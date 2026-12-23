/* Offline H8 examples. Read one bounded buffer and use synthetic elapsed times only. */
#include <stdio.h>
#include "../../contrib/guard-wait.h"
#include "step1b-digest.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "check failed at %d\n", __LINE__); return 2; } } while (0)

static int empty(const itw_wait *w) {
    const itv_reply *r = &w->reply;
    return !r->used && !r->total && !r->split && !r->sha256[0] && !r->unverified_writes && r->exit_code == -1;
}

static const char *label(itw_result r) {
    switch (r) {
    case ITW_REFUSE: return "refuse";
    case ITW_CHECK_VERDICT: return "check-verdict";
    case ITW_CLIENT_VERSION: return "CLIENT_VERSION";
    case ITW_MALFORMED_INPUT: return "MALFORMED_INPUT";
    case ITW_PROTECTIVE: return "PROTECTIVE";
    case ITW_WITNESS_POLICY: return "WITNESS_POLICY";
    case ITW_NO_VERIFIED_HANDLE: return "NO_VERIFIED_HANDLE";
    case ITW_CHANGED_DURING_DECISION: return "CHANGED_DURING_DECISION";
    default: return NULL;
    }
}

int main(int argc, char **argv) {
    static uint8_t bytes[ITV_LINE_LIMIT + 1];
    static itw_wait w;
    if (argc != 2) return 2;
    const char *id = argv[1];
    const size_t n = fread(bytes, 1, sizeof bytes, stdin);
    CHECK(!ferror(stdin) && getc(stdin) == EOF && !ferror(stdin));
    /* No input before send. Exercise the exact capacity, including the final LF,
     * and check that a fragment that does not fit is rejected before copying. */
    CHECK(itw_init(&w, id, hash_reply));
    CHECK(itw_receive(&w, bytes, n, 5) == ITW_STOP);
    CHECK(itw_finish(&w, 6) == ITW_REFUSE && empty(&w));
    static uint8_t fragment[ITV_LINE_LIMIT + 1];
    memset(fragment, 'a', sizeof fragment);
    CHECK(itw_init(&w, id, hash_reply) && itw_begin(&w, 1));
    CHECK(itw_receive(&w, fragment, ITV_LINE_LIMIT, 2) == ITW_STOP);
    CHECK(itw_finish(&w, 3) == ITW_REFUSE && empty(&w));
    for (size_t prefix = 0; prefix < ITV_LINE_LIMIT; prefix += ITV_LINE_LIMIT - 1) {
        CHECK(itw_init(&w, id, hash_reply) && itw_begin(&w, 1));
        CHECK(itw_receive(&w, fragment, prefix, 2) == ITW_MORE);
        w.line[prefix] = 0x5a;
        CHECK(itw_receive(&w, fragment, sizeof fragment - prefix, 3) == ITW_STOP);
        CHECK(w.used == prefix && w.line[prefix] == 0x5a);
        CHECK(itw_finish(&w, 4) == ITW_REFUSE && empty(&w));
    }
    CHECK(!itw_init(&w, "short", hash_reply) && !itw_begin(&w, 10));
    CHECK(itw_init(&w, id, hash_reply) && itw_abort(&w) == ITW_LOCAL_UNSENT);
    CHECK(!itw_begin(&w, 120) && itw_finish(&w, 120) == ITW_NONE);
    CHECK(itw_init(&w, id, hash_reply) && itw_begin(&w, 100));
    CHECK(itw_abort(&w) == ITW_REFUSE && itw_finish(&w, 121) == ITW_NONE);
    CHECK(itw_init(&w, id, hash_reply) && itw_begin(&w, 100));
    CHECK(itw_receive(&w, (const uint8_t *)"{", 1, 555) == ITW_MORE);
    CHECK(itw_remaining_ms(&w, 500) == 1445);
    CHECK(itw_receive(&w, (const uint8_t *)"\"", 1, 1555) == ITW_MORE);
    CHECK(itw_receive(&w, (const uint8_t *)"v", 1, 2000) == ITW_STOP);
    CHECK(itw_finish(&w, 0) == ITW_REFUSE);

    CHECK(itw_init(&w, id, hash_reply) && !itw_begin(&w, 2000));
    CHECK(itw_receive(&w, bytes, n, 2000) == ITW_STOP);
    CHECK(itw_finish(&w, 2001) == ITW_REFUSE);
    CHECK(itw_init(&w, id, hash_reply) && itw_begin(&w, 100));
    CHECK(itw_receive(&w, (const uint8_t *)"a\nx", 3, 121) == ITW_STOP);
    CHECK(itw_finish(&w, 122) == ITW_REFUSE);

    const double invalid[] = {2000, 2001, NAN, INFINITY, -1};
    for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; ++i) {
        CHECK(itw_init(&w, id, hash_reply));
        CHECK(!itw_begin(&w, invalid[i]) && !itw_begin(&w, 0));
        CHECK(itw_finish(&w, 0) == ITW_LOCAL_UNSENT);
        CHECK(itw_init(&w, id, hash_reply) && itw_begin(&w, 100));
        CHECK(itw_receive(&w, bytes, n, invalid[i]) == ITW_STOP);
        CHECK(itw_finish(&w, 0) == ITW_REFUSE && empty(&w));
        CHECK(itw_init(&w, id, hash_reply) && itw_begin(&w, 100));
        itw_receive(&w, bytes, n, 1999);
        CHECK(itw_finish(&w, invalid[i]) == ITW_REFUSE && empty(&w));
    }
    CHECK(itw_init(&w, id, hash_reply) && itw_begin(&w, 100));
    itw_receive(&w, bytes, n, 500);
    itw_receive(&w, (const uint8_t *)" ", 1, 510);
    CHECK(itw_finish(&w, 520) == ITW_REFUSE && empty(&w));

    itw_result expected = ITW_NONE;
    for (int pieces = 0; pieces < 2; pieces++) {
        CHECK(itw_init(&w, id, hash_reply) && itw_begin(&w, 121) && !itw_begin(&w, 122));
        if (!pieces) itw_receive(&w, bytes, n, 510);
        else for (size_t i = 0; i < n; ++i) itw_receive(&w, bytes + i, 1, 510);
        if (w.phase == ITW_READY) CHECK(itw_receive(&w, bytes, 0, 511) == ITW_LINE);
        itw_result result = itw_finish(&w, 1999.99);
        if (!pieces) expected = result;
        CHECK(result == expected && label(result));
        CHECK(itw_abort(&w) == ITW_NONE && itw_receive(&w, bytes, n, 520) == ITW_STOP);
        if (result != ITW_CHECK_VERDICT) CHECK(empty(&w));
    }
    CHECK(itw_init(&w, id, hash_reply) && itw_abort_action(&w) == ITW_RUN_FULL_HOOK);
    CHECK(itw_init(&w, id, hash_reply) && itw_begin(&w, 100));
    CHECK(itw_abort_action(&w) == ITW_BLOCK);
    CHECK(itw_init(&w, id, hash_reply) && itw_begin(&w, 100));
    itw_receive(&w, bytes, n, 160);
    itw_action action = itw_finish_action(&w, 170);
    CHECK(itw_abort_action(&w) == ITW_IGNORE);
    CHECK(action == (expected == ITW_REFUSE ? ITW_BLOCK :
                     expected == ITW_CHECK_VERDICT ? ITW_VALIDATE : ITW_RUN_FULL_HOOK));
    CHECK(printf("%s\n", label(expected)) > 0);
    if (expected == ITW_CHECK_VERDICT) {
        const itv_reply *r = &w.reply;
        CHECK(printf("%d %d %zu %zu %s\n", r->unverified_writes, r->exit_code,
                     r->split, r->total - r->split, r->sha256) > 0);
        CHECK(fwrite(r->streams, 1, r->total, stdout) == r->total);
    }
    CHECK(fflush(stdout) == 0);
    return 0;
}
