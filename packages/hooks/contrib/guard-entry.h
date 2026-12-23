/* Version 2 native entry. Call once at the start of main, before touching
 * standard input, creating any descriptor or changing the environment.
 * A successful ordinary exec does not return. No guard I/O in this file.
 * On Linux enable _XOPEN_SOURCE=700 before any system header. */
#ifndef IRONTRELLIS_GUARD_ENTRY_H
#define IRONTRELLIS_GUARD_ENTRY_H

#include "guard-clock.h"
#include "guard-launch.h"

typedef struct {
    itb_budget clock;
    int limit_ms;
    itl_launcher launcher;
} ite_call;

typedef enum {
    ITE_TOOL, ITE_TOOL_CLOCK, ITE_TOOL_LAUNCH, ITE_ORDINARY_LAUNCH
} ite_result;

/* Only ITE_TOOL can proceed to input collection. An eligible failure
 * requires the local clock or launcher refusal, never an untimed retry.
 * A failed ordinary exec remains an ordinary startup failure. */
static inline ite_result ite_enter(ite_call *call, int argc, char **argv) {
    int clock_ok = itb_start(&call->clock);
    call->limit_ms = 0;
    call->launcher.paired[0] = 0;
    if (argc < 1 || !argv || !argv[0]) return ITE_ORDINARY_LAUNCH;
    if (argc == 3) {
        const char *args[] = {argv[1], argv[2]};
        call->limit_ms = itq_tool_limit_ms(2, args);
    }
    const char *fallback = getenv("IRONTRELLISD_FALLBACK");
    if (call->limit_ms) {
        if (!clock_ok) return ITE_TOOL_CLOCK;
        if (!itl_pair(&call->launcher, fallback)) return ITE_TOOL_LAUNCH;
        return ITE_TOOL;
    }
    /* No private sibling requirement for sessions, plugins or commands.
     * Replace only argv[0]. Preserve argv[1..argc], stdin and the PID. */
    char ordinary[PATH_MAX];
    if (!itl_ordinary(ordinary, fallback, NULL)) return ITE_ORDINARY_LAUNCH;
    char *original = argv[0];
    argv[0] = ordinary;
    execv(ordinary, argv);
    argv[0] = original;
    return ITE_ORDINARY_LAUNCH;
}
#endif
