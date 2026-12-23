/* S43 client receipt tests. One exchange, one supplied done buffer and synthetic readings. */
#include <float.h>
#include <stdio.h>
#include "../../contrib/guard-receipt.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "check failed at %d\n", __LINE__); return 2; } } while (0)

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    const char *id = argv[1], *hash = argv[2];
    uint8_t word[256];
    const size_t n = fread(word, 1, sizeof word, stdin);
    CHECK(getc(stdin) == EOF && !ferror(stdin));
    itr_client c;
    CHECK(!itr_init(&c, "short", hash, 1, 24000));
    CHECK(!itr_init(&c, id, "short", 1, 24000));
    char bad_id[33], bad_hash[65];
    CHECK(strlen(id) == 32 && strlen(hash) == 64);
    memcpy(bad_id, id, sizeof bad_id);
    memcpy(bad_hash, hash, sizeof bad_hash);
    for (const char *ch = "Ag"; *ch; ch++) {
        bad_id[0] = bad_hash[0] = *ch;
        CHECK(!itr_init(&c, bad_id, hash, 1, 24000));
        CHECK(!itr_init(&c, id, bad_hash, 1, 24000));
    }
    CHECK(!itr_init(&c, id, hash, 2, 24000));
    CHECK(itr_delivered(&c, ITR_IN_TIME, 200) == 0);
    const double invalid[] = { -1, NAN, INFINITY };
    for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; i++) {
        CHECK(!itr_init(&c, id, hash, 1, invalid[i]));
        CHECK(itr_init(&c, id, hash, 1, 24000));
        CHECK(!itr_delivered(&c, ITR_IN_TIME, invalid[i]) && !itr_delivered(&c, ITR_IN_TIME, 5));
        CHECK(c.recording == ITR_UNSENT && !itr_operator_line(&c));
        CHECK(itr_init(&c, id, hash, 1, 24000));
        CHECK(itr_delivered(&c, ITR_IN_TIME, 1));
        CHECK(itr_remaining_ms(&c, invalid[i]) == 0 && itr_remaining_ms(&c, 2) == 0);
    }
    CHECK(!itr_init(&c, id, hash, 1, 0));
    CHECK(itr_init(&c, id, hash, 1, DBL_MAX));
    CHECK(!itr_delivered(&c, ITR_LATE_DENIAL, DBL_MAX) && !itr_delivered(&c, ITR_IN_TIME, 1));
    CHECK(itr_init(&c, id, hash, 0, 24000));
    CHECK(!itr_delivered(&c, ITR_IN_TIME, 400));
    CHECK(c.recording == ITR_UNSENT && !itr_operator_line(&c));
    CHECK(itr_init(&c, id, hash, 1, 24000));
    CHECK(!itr_delivered(&c, ITR_BLOCKING, 400) && !itr_delivered(&c, ITR_IN_TIME, 401));
    CHECK(c.recording == ITR_UNSENT && !itr_operator_line(&c));
    CHECK(itr_init(&c, id, hash, 1, 24000));
    CHECK(!itr_delivered(&c, ITR_IN_TIME, 24000));
    CHECK(c.recording == ITR_UNSENT && !itr_operator_line(&c));
    CHECK(itr_init(&c, id, hash, 1, 24000));
    CHECK(!itr_delivered(&c, ITR_LATE_DENIAL, 10));
    CHECK(c.recording == ITR_UNSENT && !itr_operator_line(&c));
    CHECK(itr_init(&c, id, hash, 1, 24000));
    CHECK(itr_delivered(&c, ITR_LATE_DENIAL, 29749.5));
    CHECK(itr_remaining_ms(&c, 29749.5) == 0);
    CHECK(c.recording == ITR_POSSIBLE && itr_operator_line(&c));
    CHECK(itr_init(&c, id, hash, 1, 24000));
    CHECK(!itr_delivered(&c, ITR_LATE_DENIAL, 29750));
    CHECK(c.recording == ITR_UNSENT && !itr_operator_line(&c));
    CHECK(!itr_delivered(&c, ITR_IN_TIME, 1));
    CHECK(itr_init(&c, id, hash, 1, 24000));
    CHECK(!itr_delivered(&c, ITR_LATE_DENIAL, 1e12));
    CHECK(itr_init(&c, id, hash, 1, 24000));
    CHECK(itr_delivered(&c, ITR_LATE_DENIAL, 24000));
    CHECK(itr_remaining_ms(&c, 24000) == 0 && !itr_delivered(&c, ITR_LATE_DENIAL, 24001));
    CHECK(itr_init(&c, id, hash, 1, 24000));
    CHECK(itr_delivered(&c, ITR_IN_TIME, 23990.5));
    CHECK(itr_remaining_ms(&c, 23990.5) == 9.5);
    CHECK(itr_remaining_ms(&c, 24000) == 0 && itr_remaining_ms(&c, 23991) == 0);
    CHECK(itr_init(&c, id, hash, 1, 24000));
    CHECK(itr_receive(&c, word, n, 2) == ITR_STOP && !itr_delivered(&c, ITR_IN_TIME, 3));

    CHECK(itr_init(&c, id, hash, 1, 24000));
    size_t count = itr_delivered(&c, ITR_IN_TIME, 200);
    CHECK(count && itr_remaining_ms(&c, 200) == 250);
    CHECK(!itr_delivered(&c, ITR_IN_TIME, 201));
    CHECK(itr_remaining_ms(&c, 449) == 1 && itr_remaining_ms(&c, 201) == 1);
    CHECK(itr_receive(&c, word, n, 450) == ITR_STOP);
    CHECK(itr_receive(&c, word, n, 201) == ITR_STOP);
    CHECK(c.recording == ITR_POSSIBLE && itr_operator_line(&c));

    CHECK(itr_init(&c, id, hash, 1, 24000));
    CHECK(itr_delivered(&c, ITR_IN_TIME, 200) == count);
    CHECK(fwrite(c.written, 1, count, stdout) == count);
    const itr_input state = itr_receive(&c, word, n, 449.5);
    if (state == ITR_MORE) CHECK(itr_remaining_ms(&c, 449.5) == 0.5);
    else CHECK(itr_remaining_ms(&c, 449.5) == 0);
    itr_close(&c);
    CHECK(itr_receive(&c, word, n, 449.75) == ITR_STOP);
    CHECK(!itr_delivered(&c, ITR_IN_TIME, 449.75));
    CHECK(c.recording == (state == ITR_DONE ? ITR_CONFIRMED : ITR_POSSIBLE));
    const char *report = itr_operator_line(&c);
    CHECK(puts(report ? report : "-") >= 0);
    if (state == ITR_DONE) {
        CHECK(n < sizeof word);
        word[n] = 0;
        for (size_t cut = 1; cut < n; cut++) {
            CHECK(itr_init(&c, id, hash, 1, 24000));
            CHECK(itr_delivered(&c, ITR_IN_TIME, 200) == count);
            CHECK(itr_receive(&c, word, cut, 300) == ITR_MORE);
            CHECK(itr_receive(&c, word + cut, n - cut + 1, 449.5) == ITR_STOP);
            CHECK(itr_remaining_ms(&c, 449.5) == 0);
            CHECK(itr_init(&c, id, hash, 1, 24000));
            CHECK(itr_delivered(&c, ITR_IN_TIME, 200) == count);
            CHECK(itr_receive(&c, word, cut, 300) == ITR_MORE);
            CHECK(itr_receive(&c, word + cut, n - cut, 449.5) == ITR_DONE);
            CHECK(itr_receive(&c, word, n, 449.5) == ITR_STOP);
        }
    }
    CHECK(puts(state == ITR_MORE ? "more" : state == ITR_DONE ? "done" : "stop") >= 0);
    const double times[] = { 200.0, 449.5, 450.0, 451.0 };
    for (size_t i = 0; i < sizeof times / sizeof times[0]; i++) {
        CHECK(itr_init(&c, id, hash, 1, 24000));
        CHECK(itr_delivered(&c, ITR_IN_TIME, 200) == count);
        const itr_input first = n ? itr_receive(&c, word, 1, 200) : ITR_MORE;
        const itr_input last = first == ITR_MORE
            ? itr_receive(&c, word + (n ? 1 : 0), n ? n - 1 : 0, times[i]) : first;
        CHECK(puts(last == ITR_MORE ? "more" : last == ITR_DONE ? "done" : "stop") >= 0);
    }
    return 0;
}
