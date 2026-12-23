/* Offline v2 request encoder. The only environment is this synthetic one.
 * No socket, host, key, file or process environment lookup. */
#include "../../contrib/guard-fresh-request.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "check failed at %d\n", __LINE__); return 2; } } while (0)
struct fixture { size_t calls; const char *mode; };
static const char *synthetic(const char *name, void *context) {
    struct fixture *f = context;
    ++f->calls;
    if (!strcmp(f->mode, "empty")) return NULL;
    if (!strcmp(f->mode, "sparse")) {
        if (!strcmp(name, "HOME")) return "line\n\"room\"\\end";
        if (!strcmp(name, "PATH")) return "";
        if (!strcmp(name, "IRONTRELLIS_CHALLENGE_PROFILE")) return "profile\tABC";
        return NULL;
    }
    return !strcmp(name, "PATH") ? "" : name;
}

int main(int argc, char **argv) {
    static uint8_t input[ITQ_LIMIT + 1], output[ITQ_LIMIT + 1];
    if (argc != 6 && argc != 7) return 2;
    const char *args[] = {argv[1], argv[2]};
    const size_t n = fread(input, 1, sizeof input, stdin);
    CHECK(!ferror(stdin) && getc(stdin) == EOF && !ferror(stdin));
    struct fixture env = {0, argc == 7 ? argv[6] : "all"};
    CHECK(!strcmp(env.mode, "all") || !strcmp(env.mode, "empty") || !strcmp(env.mode, "sparse"));
    const uint64_t started = UINT64_C(1800000000101);
    const char *cwd = argv[3], *version = argv[4], *id = argv[5];
    CHECK(!itq_request(output, sizeof output, 1, args, input, n, cwd, version, started, id, synthetic, &env));
    CHECK(!itq_request(output, sizeof output, 2, args, input, n, cwd, version, started, "invalid", synthetic, &env));
    CHECK(!itq_request(output, sizeof output, 2, args, input, n, cwd, version, 0, id, synthetic, &env));
    CHECK(!itq_request(output, sizeof output, 2, args, input, n, cwd, version, UINT64_C(8640000000000001), id, synthetic, &env));
    CHECK(env.calls == 0);
    output[ITQ_LIMIT] = 0x5a;
    const size_t size = itq_request(output, sizeof output, 2, args, input, n, cwd, version, started, id, synthetic, &env);
    CHECK(output[ITQ_LIMIT] == 0x5a && size <= ITQ_LIMIT);
    if (!size) return 0;
    CHECK(env.calls == 12 && output[size - 1] == '\n');
    CHECK(fwrite(output, 1, size, stdout) == size && fflush(stdout) == 0);
    output[size - 1] = 0x5a;
    CHECK(!itq_request(output, size - 1, 2, args, input, n, cwd, version, started, id, synthetic, &env));
    CHECK(output[size - 1] == 0x5a);
    /* A new binding on each successful call, independently reproduced by
     * the fixed-ID encoder above. Nothing random goes on the test output. */
    static uint8_t again[ITQ_LIMIT];
    char first[33], next[33];
    env.calls = 0;
    /* Exercise the byte-count boundary without changing the OS source. */
    const uint8_t sample[16] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 254, 255 };
    CHECK(itq_exchange_id(next, sample, 16) == next);
    CHECK(!strcmp(next, "000102030405060708090a0b0c0dfeff"));
    CHECK(!itq_exchange_id(next, NULL, 16) && !next[0]);
    for (size_t k = 0; k <= 17; ++k) {
        if (k == 16) continue;
        next[0] = 'a';
        again[0] = 0x5a;
        const char *candidate = itq_exchange_id(next, sample, k);
        CHECK(!candidate && !next[0]);
        CHECK(!itq_request(again, size, 2, args, input, n, cwd, version, started, candidate, synthetic, &env));
        CHECK(!env.calls && again[0] == 0x5a);
    }
    CHECK(itq_fresh_request(output, size, 2, args, input, n, cwd, version, started, first, synthetic, &env) == size);
    CHECK(env.calls == 12 && first[32] == '\0' && strspn(first, "0123456789abcdef") == 32);
    CHECK(output[size - 1] == '\n');
    CHECK(itq_request(again, size, 2, args, input, n, cwd, version, started, first, synthetic, &env) == size);
    CHECK(!memcmp(output, again, size));
    CHECK(itq_fresh_request(output, size, 2, args, input, n, cwd, version, started, next, synthetic, &env) == size);
    CHECK(next[32] == '\0' && strspn(next, "0123456789abcdef") == 32 && strcmp(next, first));
    CHECK(itq_request(again, size, 2, args, input, n, cwd, version, started, next, synthetic, &env) == size);
    CHECK(!memcmp(output, again, size));
    CHECK(!itq_fresh_request(output, size - 1, 2, args, input, n, cwd, version, started, next, synthetic, &env));
    CHECK(next[0] == '\0');
    CHECK(!itq_fresh_request(output, size, 1, args, input, n, cwd, version, started, first, synthetic, &env));
    CHECK(first[0] == '\0');
    return 0;
}
