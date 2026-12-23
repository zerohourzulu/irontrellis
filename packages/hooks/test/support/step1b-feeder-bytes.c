/* Positive comparison. The normal data pipe becomes the input of the
 * Node byte reader. No hook, guard, helper, fallback or host response. */
#if defined(__linux__)
#define _XOPEN_SOURCE 700
#endif
#include "../../contrib/guard-feeder.h"
static iti_input in;
int main(int argc, char **argv) {
    itb_budget clock;
    if (!itb_start(&clock) || argc != 5 || argv[1][0] != '/' || argv[2][0] != '/') return 1;
    const char *args[] = {argv[3], argv[4]};
    iti_result r = iti_collect(&in, &clock, STDIN_FILENO, 2, args);
    if (r != ITI_COMPLETE && r != ITI_LOCAL) return 2;
    if (itfeed_pipe(&in, &clock) != ITI_LOCAL) return 3;
    execl(argv[1], argv[1], argv[2], (char *)NULL);
    return 4;
}
