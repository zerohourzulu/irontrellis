/* Read the public installation metadata only. Do not invoke the hook. */
#if defined(__linux__)
#define _XOPEN_SOURCE 700
#endif
#include <stdio.h>
#include "../../contrib/guard-launch.h"
int main(int argc, char **argv) {
    itl_launcher entry;
    if (argc != 2 || !itl_pair(&entry, argv[1])) return 1;
    puts(ITL_CLIENT_VERSION);
    puts(entry.paired);
    return 0;
}
