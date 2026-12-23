/* Ordinary exec in place for a timing observation. No hook or host input. */
#if defined(__linux__)
#define _POSIX_C_SOURCE 200809L
#endif
#include <unistd.h>
#include "../../contrib/guard-clock.h"

int main(int argc, char **argv) {
    itb_budget b;
    if (!itb_start(&b) || argc != 5 || argv[1][0] != '/' || argv[2][0] != '/') return 1;
    const char *args[] = {argv[3], argv[4]};
    char word[64];
    if (itb_word(&b, 2, args, word, sizeof word) != ITB_READY) return 2;
    char limit[16];
    int n = snprintf(limit, sizeof limit, "%d", itq_tool_limit_ms(2, args));
    if (n < 1 || (size_t)n >= sizeof limit) return 2;
    execl(argv[1], argv[1], argv[2], limit, argv[3], argv[4], word, (char *)NULL);
    return 3;
}
