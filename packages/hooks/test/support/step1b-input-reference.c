/* Ordinary reader observation. Stdout is captured by the comparison tool.
 * No guard, worker, feeder, input file or host program is used. */
#if defined(__linux__)
#define _POSIX_C_SOURCE 200809L
#endif
#include "../../contrib/guard-input.h"
static iti_input in;

static int output(void *ctx, const uint8_t *data, size_t size) {
    return size && size <= ITI_PIECE && fwrite(data, 1, size, (FILE *)ctx) == size;
}

int main(int argc, char **argv) {
    itb_budget b;
    if (!itb_start(&b)) return 1;
    if (argc != 3) return 2;
    const char *args[] = {argv[1], argv[2]};
    int flags = fcntl(STDIN_FILENO, F_GETFL);
    iti_result r = iti_collect(&in, &b, STDIN_FILENO, 2, args);
    if (r != ITI_LOCAL && r != ITI_COMPLETE) return 2;
    if (fcntl(STDIN_FILENO, F_GETFL) != flags) return 3;
    fprintf(stderr, "%zu %s\n", in.size, r == ITI_LOCAL ? "local" : "complete");
    if (iti_replay(&in, &b, STDIN_FILENO, output, stdout) != ITI_FINISHED) return 4;
    if (fcntl(STDIN_FILENO, F_GETFL) != flags) return 5;
    return fflush(stdout) == 0 ? 0 : 6;
}
