/* Local preflight for the version 2 native client. Build with the same
 * compiler, architecture and headers as the client. No hook or guard. */
#if defined(__linux__)
#define _XOPEN_SOURCE 700
#endif
#include "guard-feeder.h"

#if defined(__APPLE__)
#define ITC_PLATFORM "darwin"
#else
#define ITC_PLATFORM "linux"
#endif
#if defined(__aarch64__) || defined(__arm64__)
#define ITC_CPU "arm64"
#elif defined(__x86_64__)
#define ITC_CPU "x64"
#else
#define ITC_CPU "unknown"
#endif

int main(int argc, char **argv) {
    itb_budget clock;
    itl_launcher pair;
    if (argc != 2) return 1;
    if (!itb_start(&clock)) return 2;
    if (!itl_pair(&pair, argv[1])) return 3;
    /* Use the same enumeration as the feeder. This check has no pipe
     * ends to exclude and closes none of the descriptors it lists. */
    const int no_pipe[2] = {-1, -1};
    itfeed_extra extra = {0};
    int listed = itfeed_list(&extra, no_pipe);
    free(extra.fds);
    if (!listed) return 4;
    const char *tool[] = {"claude-code", "PreToolUse"};
    char word[64];
    if (itb_word(&clock, 2, tool, word, sizeof word) != ITB_READY) return 2;
    if (printf("%s %s %s %" PRIu64 " %" PRIu64 " %" PRIu64 "\n",
            ITL_CLIENT_VERSION, ITC_PLATFORM, ITC_CPU,
            clock.first, clock.last, clock.wall_ms) < 0 || fflush(stdout)) return 1;
    return 0;
}
