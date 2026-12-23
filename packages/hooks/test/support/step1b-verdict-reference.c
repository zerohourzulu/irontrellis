/* Independent file-based test driver. stdin is one complete example, not a connection.
 * macOS: cc -std=c11 step1b-verdict-reference.c -o verdict
 * Linux with OpenSSL development headers: add -lcrypto after the source.
 * Only the test drivers select a digest provider. The client build is unchanged. */
#include <stdio.h>
#include "step1b-digest.h"
static int no_digest(const uint8_t *p, size_t n, uint8_t out[32]) {
    (void)p; (void)n; (void)out;
    return 0;
}
int main(int argc, char **argv) {
    if (argc != 2 && !(argc == 3 && !strcmp(argv[2], "--no-digest"))) return 2;
    static uint8_t input[ITV_LINE_LIMIT + 1];
    /* Seed stale metadata. A rejected decode must expose no usable counts or intent. */
    static itv_reply scratch = { .used = 3, .split = 1, .total = 2, .unverified_writes = 1, .sha256 = "old" };
    size_t len = fread(input, 1, sizeof input, stdin);
    if (ferror(stdin)) return 2;
    const itv_reply *r = itv_decode_verdict(input, len, argv[1], argc == 2 ? hash_reply : no_digest, &scratch);
    if (!r) return scratch.used || scratch.split || scratch.total || scratch.sha256[0] ||
                   scratch.unverified_writes || scratch.exit_code != -1 ? 2 : 1;
    /* Check the split as well as both exact byte streams, including embedded NUL. */
    if (printf("%d %d %zu %zu %s\n", r->unverified_writes, r->exit_code, r->split, r->total - r->split, r->sha256) < 0 ||
        fwrite(r->streams, 1, r->total, stdout) != r->total || fflush(stdout)) return 2;
    return 0;
}
