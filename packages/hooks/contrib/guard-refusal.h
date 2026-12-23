/* L2. Fixed host forms only. No allocation, host I/O, data from a request
 * or decision to fall back. The caller owns the one bounded delivery. */
#ifndef IRONTRELLIS_GUARD_REFUSAL_H
#define IRONTRELLIS_GUARD_REFUSAL_H

#include "guard-clock.h"

typedef enum { ITF_CLOCK, ITF_LIMIT, ITF_LAUNCH, ITF_GUARD } itf_reason;
typedef struct {
    const char *out, *err;
    int exit_code;
    const char *local_reason;
} itf_answer;

/* Literal copies pinned by step1b-forms-cross.mjs against the current
 * front formatter and the three protocol renderers. No variable fields. */
#define ITF_TIMEOUT(seconds) \
    "the check did not finish within the hook's time limit" seconds \
    "; the call is refused. [HOOK_TIME_LIMIT] Nothing was changed. Next: " \
    "Wait for the previous check to finish. If timeouts recur, have the operator check " \
    "the installation, system load and history. If the verified history has a long tail " \
    "since the last owner signature, the operator can consider signing the current head " \
    "with irontrellis repin in their own terminal."
#define ITF_NEXT " Next: Have the operator run irontrellis doctor in their own terminal, then make the call again."
#define ITF_START "the check gave no answer (the worker could not be started); " \
    "the call is refused. [HOOK_NO_ANSWER] Nothing was changed." ITF_NEXT
#define ITF_UNCERTAIN "the guard gave no answer that counts. The call is refused. " \
    "[HOOK_NO_ANSWER] Some files may have been written; check the history with irontrellis status." ITF_NEXT
#define ITF_CURSOR(text) "{\"permission\":\"deny\",\"user_message\":\"" text "\",\"agent_message\":\"" text "\"}\n"
#define ITF_FORM(text, note) ((itf_answer){ cursor ? ITF_CURSOR("IronTrellis: " text) : "", \
    claude ? "\nIronTrellis \xc2\xb7 DENY: " text "\n" : "IronTrellis: " text "\n", 2, note })

/* Use ITF_GUARD for an uncertain outcome after a possible send. Never use
 * the no-effect launch or clock forms to describe such an outcome. */
static inline itf_answer itf_refusal(const char *host, itf_reason reason) {
    int claude = host && !strcmp(host, "claude-code");
    int cursor = host && !strcmp(host, "cursor");
    switch (reason) {
    case ITF_CLOCK: return ITF_FORM(ITF_TIMEOUT(""), ITB_DIAGNOSTIC);
    case ITF_LIMIT:
        if (host && !strcmp(host, "codex")) return ITF_FORM(ITF_TIMEOUT(" of 96 s"), NULL);
        return ITF_FORM(ITF_TIMEOUT(" of 24 s"), NULL);
    case ITF_LAUNCH: return ITF_FORM(ITF_START, NULL);
    case ITF_GUARD: break;
    }
    return ITF_FORM(ITF_UNCERTAIN, NULL);
}

#undef ITF_FORM
#undef ITF_CURSOR
#undef ITF_UNCERTAIN
#undef ITF_START
#undef ITF_NEXT
#undef ITF_TIMEOUT
#endif
