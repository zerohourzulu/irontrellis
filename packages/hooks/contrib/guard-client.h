/* MR-539 addendum 08. Offline client boundary before Core binding.
 * One initialized client per exchange, off small stacks. Feed wait through
 * itw_begin and itw_receive. Only ITD_DELIVER_DENIAL authorizes reading
 * wait.reply or using receipt. No transport or host output is performed. */
#ifndef IRONTRELLIS_GUARD_CLIENT_H
#define IRONTRELLIS_GUARD_CLIENT_H

#include "guard-wait.h"
#include "guard-request.h"
#include "guard-receipt.h"

typedef enum { ITD_CLAUDE, ITD_CODEX, ITD_CURSOR } itd_host;
typedef struct {
    itw_wait wait;
    itr_client receipt;
    itd_host host;
} itd_client;

/* The four refusal reasons all require HOOK_NO_ANSWER, cause guard,
 * effect possible. None may invoke another hook or release a receipt. */
typedef enum {
    ITD_IGNORE, ITD_FULL_HOOK, ITD_DELIVER_DENIAL,
    ITD_NO_VALID_RESPONSE, ITD_NOT_A_DENIAL, ITD_MISSING_INTENT, ITD_EXPIRED
} itd_action;

static inline int itd_init(itd_client *c, const char *id, itv_sha256 digest, size_t argc, const char *const *args) {
    c->receipt = (itr_client){0};
    if (!digest || !itq_tool(argc, args)) {
        c->wait.phase = ITW_FAILED;
        itv_invalid(&c->wait.reply);
        return 0;
    }
    c->host = !strcmp(args[0], "codex") ? ITD_CODEX : !strcmp(args[0], "cursor") ? ITD_CURSOR : ITD_CLAUDE;
    return itw_init(&c->wait, id, digest);
}

/* ECMAScript trim on an already validated stream. Count embedded zeros. */
static inline int itd_reason(itv_parser p) {
    while (p.cursor < p.size) {
        unsigned u = p.in[p.cursor++];
        if (u >= 128 && !itv_raw(&p, u, &u)) return 0;
        if (!((u >= 9 && u <= 13) || u == 32 || u == 0xa0 || u == 0x1680 ||
              (u >= 0x2000 && u <= 0x200a) || u == 0x2028 || u == 0x2029 ||
              u == 0x202f || u == 0x205f || u == 0x3000 || u == 0xfeff)) return 1;
    }
    return 0;
}

static inline int itd_literal(itv_parser *p, const char *literal) {
    size_t n = strlen(literal);
    if (p->size - p->cursor < n || memcmp(p->in + p->cursor, literal, n)) return 0;
    p->cursor += n;
    return 1;
}

/* JSON.stringify of a single string in the host's JSON. UTF-8 has already
 * been checked by the outer decoder. The formatter emits a surrogate
 * pair as UTF-8 but spells an unpaired surrogate with a lowercase escape. */
static inline int itd_string(itv_parser *p) {
    if (!itd_literal(p, "\"")) return 0;
    int high = 0;
    while (p->cursor < p->size) {
        unsigned ch = p->in[p->cursor++];
        if (ch == '"') return 1;
        if (ch < 32) return 0;
        int previous = high;
        high = 0;
        if (ch != '\\') continue;
        if (p->cursor == p->size) return 0;
        ch = p->in[p->cursor++];
        if (ch && strchr("\"\\bfnrt", (int)ch)) continue;
        unsigned u;
        if (ch != 'u' || !itv_hex4(p, &u)) return 0;
        for (size_t i = p->cursor - 4; i < p->cursor; ++i)
            if (p->in[i] >= 'A' && p->in[i] <= 'F') return 0;
        if (u < 32) {
            if (u && strchr("\b\f\n\r\t", (int)u)) return 0;
        } else {
            if (u < 0xd800 || u > 0xdfff) return 0;
            high = u < 0xdc00;
            if (previous && !high) return 0;
        }
    }
    return 0;
}

static inline int itd_denial(itd_host host, const itv_reply *r) {
    /* Addendum 12 H2. The host's emitted replyTool streams, through LF. */
    if (host == ITD_CLAUDE) {
        if (r->exit_code != 2 || r->split != 0 || r->total == 0 || r->streams[r->total - 1] != '\n') return 0;
        itv_parser reason = { r->streams, r->total - 1, 0, NULL };
        return itd_literal(&reason, "\nIronTrellis \xc2\xb7 DENY: ") && itd_reason(reason);
    }
    if (r->exit_code != 0 || r->total != r->split) return 0;
    itv_parser p = { r->streams, r->split, 0, NULL };
    if (host == ITD_CODEX)
        return itd_literal(&p, "{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\","
                           "\"permissionDecision\":\"deny\",\"permissionDecisionReason\":") &&
               itd_string(&p) && itd_literal(&p, "}}\n") && p.cursor == p.size;
    if (host != ITD_CURSOR || !itd_literal(&p, "{\"permission\":\"deny\",\"user_message\":")) return 0;
    size_t start = p.cursor;
    if (!itd_string(&p)) return 0;
    size_t n = p.cursor - start;
    if (!itd_literal(&p, ",\"agent_message\":") || p.size - p.cursor < n ||
        memcmp(p.in + start, p.in + p.cursor, n)) return 0;
    p.cursor += n;
    return itd_literal(&p, "}\n") && p.cursor == p.size;
}

static inline itd_action itd_refuse(itd_client *c, itd_action why) {
    itv_invalid(&c->wait.reply);
    c->receipt = (itr_client){0};
    return why;
}

/* Fresh elapsed milliseconds from the same origin after decoding and
 * after host and intent validation. A NULL clock aborts a sent request. */
static inline itd_action itd_finish(itd_client *c, double (*now)(void *), void *context) {
    itw_wait *w = &c->wait;
    if (w->phase == ITW_FINISHED) return ITD_IGNORE;
    switch (itw_finish_action(w, now ? now(context) : (double)NAN)) {
    case ITW_IGNORE: return ITD_IGNORE;
    case ITW_RUN_FULL_HOOK: return ITD_FULL_HOOK;
    case ITW_VALIDATE: break;
    default: return itd_refuse(c, ITD_NO_VALID_RESPONSE);
    }
    if (!itd_denial(c->host, &w->reply)) return itd_refuse(c, ITD_NOT_A_DENIAL);
    if (w->reply.unverified_writes != 1) return itd_refuse(c, ITD_MISSING_INTENT);
    double limit = c->host == ITD_CODEX ? ITQ_CODEX_MS : ITQ_CLAUDE_CURSOR_MS;
    if (!itr_init(&c->receipt, w->id, w->reply.sha256, 1, limit)) return itd_refuse(c, ITD_NO_VALID_RESPONSE);
    if (!now || itw_remaining_ms(w, now(context)) == 0) return itd_refuse(c, ITD_EXPIRED);
    return ITD_DELIVER_DENIAL;
}

static inline itd_action itd_abort(itd_client *c) { return itd_finish(c, NULL, NULL); }
#endif
