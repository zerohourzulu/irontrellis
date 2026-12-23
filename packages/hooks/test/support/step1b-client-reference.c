/* Addendum 08. Counted input on stdin, simulated elapsed readings. */
#include <stdio.h>
#include "../../contrib/guard-client.h"
#include "step1b-digest.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "check failed at %d\n", __LINE__); return 2; } } while (0)

typedef struct { int calls; double last; } readings;
static double sample(void *context) {
    readings *clock = context;
    return clock->calls++ ? clock->last : 1100;
}

static const char *label(itd_action action) {
    switch (action) {
    case ITD_IGNORE: return "ignore";
    case ITD_FULL_HOOK: return "run-full-hook";
    case ITD_NO_VALID_RESPONSE: return "NO_VALID_RESPONSE";
    case ITD_NOT_A_DENIAL: return "NOT_A_DENIAL";
    case ITD_MISSING_INTENT: return "MISSING_INTENT";
    case ITD_EXPIRED: return "EXPIRED";
    case ITD_DELIVER_DENIAL: return "deliver-denial";
    }
    return "unknown";
}

int main(int argc, char **argv) {
    static itd_client c;
    static uint8_t buf[ITV_LINE_LIMIT+1];
    CHECK(argc == 5);
    const char *args[] = { argv[1], argv[2] };
    const char *id = argv[3];
    const char *bad[] = { "codex", "Stop" };
    CHECK(!itd_init(&c, id, hash_reply, 2, bad));
    CHECK(!itd_init(&c, id, NULL, 2, args));
    CHECK(!itd_init(&c, "", hash_reply, 2, args));
    CHECK(itd_init(&c, id, hash_reply, 2, args));
    CHECK(itd_abort(&c) == ITD_FULL_HOOK && itd_abort(&c) == ITD_IGNORE);
    CHECK(itd_init(&c, id, hash_reply, 2, args));
    CHECK(itw_begin(&c.wait, 1));
    CHECK(itd_abort(&c) == ITD_NO_VALID_RESPONSE && itd_abort(&c) == ITD_IGNORE);

    size_t n = fread(buf, 1, sizeof buf, stdin);
    CHECK(n > 3 && n < sizeof buf && !ferror(stdin) && feof(stdin));
    CHECK(itd_init(&c, id, hash_reply, 2, args));
    CHECK(itw_begin(&c.wait, 101));
    CHECK(itw_receive(&c.wait, buf, 3, 200) == ITW_MORE);
    (void)itw_receive(&c.wait, buf+3, n-3, 900);
    CHECK(!strcmp(argv[4], "1999.5") || !strcmp(argv[4], "2000"));
    readings clock = { 0, !strcmp(argv[4], "1999.5") ? 1999.5 : 2000 };
    itd_action action = itd_finish(&c, sample, &clock);
    CHECK(!itw_begin(&c.wait, 1200));
    CHECK(itw_receive(&c.wait, buf, n, 1200) == ITW_STOP);
    CHECK(itd_finish(&c, sample, &clock) == ITD_IGNORE && itd_abort(&c) == ITD_IGNORE);
    CHECK(puts(label(action)) >= 0);
    const itv_reply *r = &c.wait.reply;
    if (action == ITD_DELIVER_DENIAL) {
        CHECK(clock.calls == 2 && r->unverified_writes == 1);
        CHECK(c.receipt.limit == (!strcmp(argv[1], "codex") ? 96000 : 24000));
        CHECK(c.receipt.recording == ITR_UNSENT);
        size_t size = itr_delivered(&c.receipt, ITR_IN_TIME, 2100);
        CHECK(size && !itr_delivered(&c.receipt, ITR_IN_TIME, 2101));
        CHECK(fwrite(c.receipt.written, 1, size, stdout) == size);
        CHECK(printf("%d %zu %zu\n", r->exit_code, r->split, r->total) > 0);
        CHECK(fwrite(r->streams, 1, r->total, stdout) == r->total);
    } else {
        CHECK(c.receipt.phase == ITR_CLOSED && !c.receipt.written_size);
        CHECK(!itr_delivered(&c.receipt, ITR_IN_TIME, 2100));
        CHECK(!r->used && !r->total && !r->split && !r->sha256[0] && r->exit_code == -1);
    }
    return 0;
}
