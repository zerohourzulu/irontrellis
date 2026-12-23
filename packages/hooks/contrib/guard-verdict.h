/* MR-539. Decode one complete v2 verdict into counted bytes, without I/O.
 * The caller supplies scratch storage, an expected exchange ID and a SHA-256
 * provider. Only a non-NULL return exposes a usable result. The digest covers
 * the canonical reply only: it does not authenticate the sender or the writes
 * flag. Host form and recording intent must be validated separately.
 * Allow about 131 KB per scratch object. Keep it off small thread stacks.
 * A failed decode invalidates the counts. It does not erase the buffers.
 */
#ifndef IRONTRELLIS_GUARD_VERDICT_H
#define IRONTRELLIS_GUARD_VERDICT_H

#include <stdint.h>
#include <string.h>

enum { ITV_REPLY_LIMIT = 65536, ITV_LINE_LIMIT = ITV_REPLY_LIMIT + 165 };
typedef struct {
    uint8_t canonical[ITV_REPLY_LIMIT], streams[ITV_REPLY_LIMIT];
    size_t used, split, total; /* stdout: [0, split), stderr: [split, total) */
    int exit_code, unverified_writes;
    char sha256[65];
} itv_reply;
typedef struct {
    const uint8_t *in;
    size_t size, cursor;
    itv_reply *r;
} itv_parser;
typedef int (*itv_sha256)(const uint8_t *, size_t, uint8_t[32]);

static int itv_put(itv_parser *p, unsigned c) {
    if (p->r->used == ITV_REPLY_LIMIT) return 0;
    p->r->canonical[p->r->used++] = (uint8_t)c;
    return 1;
}
static int itv_take(itv_parser *p, const char *s) {
    size_t n = strlen(s);
    if (p->size - p->cursor < n || ITV_REPLY_LIMIT - p->r->used < n || memcmp(p->in + p->cursor, s, n)) return 0;
    memcpy(p->r->canonical + p->r->used, s, n);
    p->cursor += n;
    p->r->used += n;
    return 1;
}
static int itv_hex4(itv_parser *p, unsigned *u) {
    unsigned v = 0;
    for (int i = 0; i < 4; ++i) {
        if (p->cursor == p->size) return 0;
        unsigned c = p->in[p->cursor++];
        if (c >= '0' && c <= '9') v = v * 16 + c - '0';
        else if (c >= 'a' && c <= 'f') v = v * 16 + 10 + c - 'a';
        else if (c >= 'A' && c <= 'F') v = v * 16 + 10 + c - 'A';
        else return 0;
    }
    *u = v;
    return 1;
}
static int itv_raw(itv_parser *p, unsigned c, unsigned *v) {
    if (c < 0x80) { *v = c; return c >= 32; }
    if (c < 0xc2 || c > 0xf4) return 0;
    unsigned count = c < 0xe0 ? 1 : c < 0xf0 ? 2 : 3;
    unsigned code = c & (0x3fu >> count);
    for (unsigned i = 0; i < count; ++i) {
        if (p->cursor == p->size || (p->in[p->cursor] & 0xc0) != 0x80) return 0;
        code = code * 64 + (p->in[p->cursor++] & 63);
    }
    *v = code;
    return code >= (count == 1 ? 128u : count == 2 ? 2048u : 65536u);
}
static int itv_escape(itv_parser *p, unsigned *v) {
    if (p->cursor == p->size) return 0;
    unsigned c = p->in[p->cursor++];
    const char *keys = "\"\\/bfnrt";
    const char *values = "\"\\/\b\f\n\r\t";
    const char *k = c ? strchr(keys, (int)c) : NULL;
    if (k) { *v = (unsigned char)values[k - keys]; return 1; }
    if (c != 'u' || !itv_hex4(p, v)) return 0;
    if (*v >= 0xd800 && *v <= 0xdbff) {
        unsigned low = 0;
        if (p->size - p->cursor < 2 || p->in[p->cursor] != '\\' || p->in[p->cursor+1] != 'u') return 0;
        p->cursor += 2;
        if (!itv_hex4(p, &low) || low < 0xdc00 || low > 0xdfff) return 0;
        *v = 0x10000 + ((*v - 0xd800) << 10) + (low - 0xdc00);
    }
    return 1;
}
static int itv_scalar(itv_parser *p, unsigned v) {
    if (v > 0x10ffff || (v >= 0xd800 && v <= 0xdfff)) return 0;
    if (v == '"' || v == '\\') return itv_put(p, '\\') && itv_put(p, v);
    if (v < 32) {
        const char *hex = "0123456789abcdef";
        const char *special = "\b\f\n\r\t";
        const char *k = v ? strchr(special, (int)v) : NULL;
        if (!itv_put(p, '\\')) return 0;
        if (k) return itv_put(p, (unsigned char)"bfnrt"[k-special]);
        return itv_put(p, 'u') && itv_put(p, '0') && itv_put(p, '0') && itv_put(p, (unsigned char)hex[v >> 4]) &&
               itv_put(p, (unsigned char)hex[v & 15]);
    }
    if (v < 128) return itv_put(p, v);
    if (v < 2048) return itv_put(p, 192 + (v >> 6)) && itv_put(p, 128 + (v & 63));
    if (v < 65536) {
        if (!itv_put(p, 224 + (v >> 12))) return 0;
    } else if (!itv_put(p, 240 + (v >> 18)) || !itv_put(p, 128 + ((v >> 12) & 63))) return 0;
    return itv_put(p, 128 + ((v >> 6) & 63)) && itv_put(p, 128 + (v & 63));
}
static int itv_stream(itv_parser *p) {
    if (!itv_take(p, "\"")) return 0;
    while (p->cursor < p->size) {
        unsigned c = p->in[p->cursor++], v = 0;
        if (c == '"') return itv_put(p, c);
        size_t start = p->r->used;
        if (!(c == '\\' ? itv_escape(p, &v) : itv_raw(p, c, &v)) || !itv_scalar(p, v)) return 0;
        /* Non-ASCII scalars are already UTF-8 in the canonical output. Undo JSON escaping for ASCII. */
        size_t n = v < 128 ? 1 : p->r->used - start;
        if (n > ITV_REPLY_LIMIT - p->r->total) return 0;
        if (v < 128) p->r->streams[p->r->total] = (uint8_t)v;
        else memcpy(p->r->streams + p->r->total, p->r->canonical + start, n);
        p->r->total += n;
    }
    return 0;
}
static inline const itv_reply *itv_invalid(itv_reply *scratch) {
    if (scratch) {
        scratch->used = scratch->total = scratch->split = 0;
        scratch->exit_code = -1;
        scratch->unverified_writes = 0;
        scratch->sha256[0] = '\0';
    }
    return NULL;
}

/* As in the object reference, quoted streams alone permit alternative escapes. */
static inline const itv_reply *itv_decode_reply(const uint8_t *bytes, size_t len, itv_reply *scratch) {
    itv_invalid(scratch);
    if (!bytes || !scratch || len > ITV_REPLY_LIMIT) return NULL;
    itv_parser p = {bytes, len, 0, scratch};
    if (!itv_take(&p, "{\"stdout\":") || !itv_stream(&p)) return itv_invalid(scratch);
    scratch->split = scratch->total;
    if (!itv_take(&p, ",\"stderr\":") || !itv_stream(&p) || !itv_take(&p, ",\"exitCode\":")) return itv_invalid(scratch);
    if (p.cursor == len || bytes[p.cursor] < '0' || bytes[p.cursor] > '2') return itv_invalid(scratch);
    scratch->exit_code = bytes[p.cursor] - '0';
    if (!itv_put(&p, bytes[p.cursor++]) || !itv_take(&p, "}") || p.cursor != len) return itv_invalid(scratch);
    return scratch;
}

/* Expected ID is a local, terminated string. Network input is always length-delimited.
 * Pass all bytes already observed before commitment. LF completes a message without EOF. */
static inline const itv_reply *itv_decode_verdict(const uint8_t *line, size_t len, const char *expected_id,
                                                  itv_sha256 digest, itv_reply *scratch) {
    static const char lead[] = "{\"v\":2,\"kind\":\"verdict\",\"id\":\"";
    static const char field[] = "\",\"reply\":";
    static const char yes[] = ",\"writes\":true,\"sha256\":\"";
    static const char no[] = ",\"writes\":false,\"sha256\":\"";
    static const char end[] = "\"}\n";
    static const char hex[] = "0123456789abcdef";
    const size_t head = sizeof lead - 1 + 32 + sizeof field - 1;
    const size_t trailer = 64 + sizeof end - 1;
    itv_invalid(scratch);
    if (!line || !expected_id || !digest || !scratch || len > ITV_LINE_LIMIT ||
        len < head + sizeof no - 1 + trailer || strlen(expected_id) != 32 ||
        strspn(expected_id, hex) != 32) return NULL;
    if (memcmp(line, lead, sizeof lead - 1) ||
        memcmp(line + sizeof lead - 1, expected_id, 32) ||
        memcmp(line + head - (sizeof field - 1), field, sizeof field - 1) ||
        memcmp(line + len - (sizeof end - 1), end, sizeof end - 1)) return NULL;
    const size_t mark = len - trailer;
    size_t stop;
    int writes;
    if (!memcmp(line + mark - (sizeof yes - 1), yes, sizeof yes - 1)) {
        stop = mark - (sizeof yes - 1);
        writes = 1;
    } else if (!memcmp(line + mark - (sizeof no - 1), no, sizeof no - 1)) {
        stop = mark - (sizeof no - 1);
        writes = 0;
    } else return NULL;
    if (!itv_decode_reply(line + head, stop - head, scratch)) return NULL;
    uint8_t sum[32];
    if (!digest(scratch->canonical, scratch->used, sum)) return itv_invalid(scratch);
    for (size_t i = 0; i < sizeof sum; ++i) {
        scratch->sha256[2*i] = hex[sum[i] >> 4];
        scratch->sha256[2*i+1] = hex[sum[i] & 15];
    }
    scratch->sha256[64] = '\0';
    if (memcmp(line + mark, scratch->sha256, 64)) return itv_invalid(scratch);
    scratch->unverified_writes = writes;
    return scratch;
}

#endif
