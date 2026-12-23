/* H2/H7. One v2 request, before send, with no I/O. The caller supplies
 * disjoint storage, the installed ASCII version, 32 lowercase hex digits
 * from 16 fresh random bytes, the original start time and the raw stdin.
 * Return 0 for the local route. Never send a partial frame. Output is
 * counted bytes including LF, not a C string. Keep it off small stacks. */
#ifndef IRONTRELLIS_GUARD_REQUEST_H
#define IRONTRELLIS_GUARD_REQUEST_H

#include <inttypes.h>
#include <stdio.h>
#include "guard-verdict.h"

enum { ITQ_LIMIT = 4 * 1024 * 1024 };
typedef struct { uint8_t *out; size_t size, used; } itq_buffer;
typedef const char *(*itq_env)(const char *, void *);

static inline int itq_put(itq_buffer *q, const void *s, size_t n) {
    if (n > q->size - q->used) return 0;
    if (n) memcpy(q->out + q->used, s, n);
    q->used += n;
    return 1;
}
static inline int itq_text(itq_buffer *q, const char *s) {
    return itq_put(q, s, strlen(s));
}

/* Use the same scalar boundaries as the verdict reader. JSON.stringify
 * uses short escapes for five controls, and lower-case hex for the rest. */
static inline int itq_quote(itq_buffer *q, const uint8_t *s, size_t n) {
    if (n > q->size - q->used || !itq_text(q, "\"")) return 0;
    itv_parser p = {s, n, 0, NULL};
    size_t start = 0;
    while (p.cursor < n) {
        size_t at = p.cursor;
        unsigned c = s[p.cursor++];
        if (c >= 128) {
            unsigned value;
            if (!itv_raw(&p, c, &value) || value > 0x10ffff || (value >= 0xd800 && value <= 0xdfff)) return 0;
            continue;
        }
        if (c >= 32 && c != '"' && c != '\\') continue;
        if (!itq_put(q, s + start, at - start)) return 0;
        start = p.cursor;
        const char *escape = c == '"' ? "\\\"" : c == '\\' ? "\\\\" : c == '\b' ? "\\b" :
            c == '\f' ? "\\f" : c == '\n' ? "\\n" : c == '\r' ? "\\r" : c == '\t' ? "\\t" : NULL;
        if (escape) {
            if (!itq_put(q, escape, 2)) return 0;
        } else {
            static const char hex[] = "0123456789abcdef";
            const char u[] = {'\\', 'u', '0', '0', hex[c >> 4], hex[c & 15]};
            if (!itq_put(q, u, sizeof u)) return 0;
        }
    }
    return (start == n || itq_put(q, s + start, n - start)) && itq_text(q, "\"");
}
static inline int itq_string(itq_buffer *q, const char *s) {
    return itq_quote(q, (const uint8_t *)s, strlen(s));
}

/* Four fifths of the installed tool timeout. Checked for every entry
 * against frontLimitMs by step1b-clock-cross.mjs. */
enum { ITQ_CLAUDE_CURSOR_MS = 24000, ITQ_CODEX_MS = 96000 };
static inline int itq_tool_limit_ms(size_t argc, const char *const *args) {
    if (argc != 2 || !args || !args[0] || !args[1]) return 0;
    if (!strcmp(args[1], "PreToolUse")) {
        if (!strcmp(args[0], "claude-code")) return ITQ_CLAUDE_CURSOR_MS;
        if (!strcmp(args[0], "codex")) return ITQ_CODEX_MS;
    }
    if (!strcmp(args[0], "cursor") && (!strcmp(args[1], "beforeShellExecution") ||
        !strcmp(args[1], "beforeMCPExecution") || !strcmp(args[1], "preToolUse"))) return ITQ_CLAUDE_CURSOR_MS;
    return 0;
}
static inline int itq_tool(size_t argc, const char *const *args) {
    return itq_tool_limit_ms(argc, args) != 0;
}

/* Args exclude the executable. lookup returns NULL for an absent variable.
 * The caller must check the remaining time again before the first write. */
static inline size_t itq_request(uint8_t *line, size_t capacity, size_t argc, const char *const *args,
        const uint8_t *input, size_t n, const char *cwd, const char *version, uint64_t started,
        const char *id, itq_env lookup, void *context) {
    static const char *const names[] = {
        "CLAUDE_PROJECT_DIR", "CLAUDE_CONFIG_DIR", "CLAUDE_PLUGIN_ROOT", "CLAUDE_CODE_PLUGIN_CACHE_DIR",
        "CODEX_HOME", "HOME", "PATH", "SSH_AUTH_SOCK", "IRONTRELLIS_HOOK_CONFIG", "IRONTRELLIS_HOME",
        "IRONTRELLIS_WITNESS_POLICY", "IRONTRELLIS_CHALLENGE_PROFILE"
    };
    if (!itq_tool(argc, args) || !line || !lookup || (!input && n) || n > ITQ_LIMIT || !cwd || cwd[0] != '/' ||
        !version || !*version || !started || started > UINT64_C(8640000000000000) ||
        !id || strlen(id) != 32 || strspn(id, "0123456789abcdef") != 32) return 0;
    for (const unsigned char *p = (const unsigned char *)version; *p; ++p)
        if (*p < 33 || *p > 126) return 0;
    char when[24];
    int length = snprintf(when, sizeof when, "%" PRIu64, started);
    if (length <= 0 || (size_t)length >= sizeof when) return 0;
    itq_buffer q = {line, capacity < ITQ_LIMIT ? capacity : ITQ_LIMIT, 0};
    if (!itq_text(&q, "{\"v\":2,\"kind\":\"request\",\"id\":") || !itq_string(&q, id) ||
        !itq_text(&q, ",\"clientVersion\":") || !itq_string(&q, version) ||
        !itq_text(&q, ",\"startedAt\":") || !itq_text(&q, when) ||
        !itq_text(&q, ",\"protocol\":") || !itq_string(&q, args[0]) ||
        !itq_text(&q, ",\"event\":") || !itq_string(&q, args[1]) ||
        !itq_text(&q, ",\"stdin\":") || !itq_quote(&q, input, n) ||
        !itq_text(&q, ",\"env\":{")) return 0;
    int first = 1;
    for (size_t i = 0; i < sizeof names / sizeof names[0]; ++i) {
        const char *value = lookup(names[i], context);
        if (!value) continue;
        if ((!first && !itq_text(&q, ",")) || !itq_string(&q, names[i]) ||
            !itq_text(&q, ":") || !itq_string(&q, value)) return 0;
        first = 0;
    }
    if (!itq_text(&q, "},\"cwd\":") || !itq_string(&q, cwd) || !itq_text(&q, "}\n")) return 0;
    return q.used;
}
#endif
