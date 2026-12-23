/* Render the static template catalog to memory for byte comparisons.
 * No hook calls, clock reads, waits or delivery to host streams. */
#if defined(__linux__)
#define _POSIX_C_SOURCE 200809L
#endif
#include "../../contrib/guard-refusal.h"
int main(void) {
    const char *hosts[] = {"claude-code", "codex", "cursor"};
    itf_reason reasons[] = {ITF_CLOCK, ITF_LIMIT, ITF_LAUNCH, ITF_GUARD};
    for (size_t i = 0; i < sizeof hosts / sizeof hosts[0]; ++i) {
        for (size_t j = 0; j < sizeof reasons / sizeof reasons[0]; ++j) {
            itf_answer answer = itf_refusal(hosts[i], reasons[j]);
            if (printf("%s%c%zu%c%d%c%s%c%s%c%s%c", hosts[i], 0, j, 0, answer.exit_code, 0,
                       answer.out, 0, answer.err, 0, answer.local_reason ? answer.local_reason : "", 0) < 0) return 1;
        }
    }
    return fflush(stdout) ? 1 : 0;
}
