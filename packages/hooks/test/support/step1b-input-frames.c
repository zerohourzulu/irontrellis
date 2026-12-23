/* Complete in-memory comparison only. This program's output is a pipe to
 * the byte comparison tool. No guard, host, worker or feeder launch. */
#if defined(__linux__)
#define _XOPEN_SOURCE 700
#endif
#include "../../contrib/guard-input-frame.h"
static iti_input input;
int main(int argc, char **argv) {
    itb_budget b;
    if (!itb_start(&b) || argc != 3) return 1;
    const char *args[] = {argv[1], argv[2]};
    iti_result r = iti_collect(&input, &b, STDIN_FILENO, 2, args);
    if (r != ITI_COMPLETE && r != ITI_LOCAL) return 2;
    return itp_send_close(&input, &b, STDIN_FILENO, STDOUT_FILENO) == ITI_FINISHED ? 0 : 3;
}
