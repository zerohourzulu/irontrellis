/* Offline reply-object oracle. Counted output preserves embedded NUL. */
#include <stdio.h>
#include "../../contrib/guard-verdict.h"

int main(int argc, char **argv) {
    static uint8_t input[ITV_REPLY_LIMIT + 1];
    /* Seed stale metadata. A rejected decode must expose no usable counts or intent. */
    static itv_reply scratch = { .used = 3, .split = 1, .total = 2, .unverified_writes = 1, .sha256 = "old" };
    size_t size = fread(input, 1, sizeof input, stdin);
    if (ferror(stdin)) return 1;
    const itv_reply *r = itv_decode_reply(input, size, &scratch);
    if (!r) return scratch.used || scratch.split || scratch.total || scratch.sha256[0] ||
                   scratch.unverified_writes || scratch.exit_code != -1 ? 2 : 1;
    const uint8_t *p = r->canonical;
    size_t n = r->used;
    if (argc == 2 && !strcmp(argv[1], "--stdout-bytes")) { p = r->streams; n = r->split; }
    else if (argc == 2 && !strcmp(argv[1], "--stderr-bytes")) { p = r->streams + r->split; n = r->total - r->split; }
    else if (argc != 1) return 1;
    return (n && fwrite(p, 1, n, stdout) != n) || fflush(stdout) != 0;
}
