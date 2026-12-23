/* Ordinary complete local input through the private native feeder.
 * No guard exchange. Only use in an isolated local package check. */
#if defined(__linux__)
#define _XOPEN_SOURCE 700
#endif
#include "../../contrib/guard-startup.h"

static iti_input input;
int main(int argc, char **argv) {
    if (argc != 4 || setenv("IRONTRELLISD_FALLBACK", argv[1], 1)) return 1;
    ite_call call;
    ite_result entry = ite_enter(&call, argc - 1, argv + 1);
    const char *args[] = {argv[2], argv[3]};
    its_result result = its_local_tool(&call, entry, &input, args);
    return result.exit_code;
}
