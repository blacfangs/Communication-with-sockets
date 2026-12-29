#include "protocol.h"
#include <string.h>

void w_init(struct writer *w, uint8_t *buf, size_t cap)
{
    w->buf = buf; w->cap = cap; w->len = 0; w->bad = 0;
}

void w_bytes(struct writer *w, const void *p, size_t n)
{
    if (w->bad || n > w->cap - w->len) { w->bad = 1; return; }
    if (n) memcpy(w->buf + w->len, p, n);
    w->len += n;
}

static void w_be(struct writer *w, uint64_t v, int bytes)
{
    uint8_t tmp[8];
    for (int i = 0; i < bytes; i++)
        tmp[i] = (uint8_t)(v >> (8 * (bytes - 1 - i)));
    w_bytes(w, tmp, (size_t)bytes);
}

void w_u8(struct writer *w, uint8_t v)   { w_be(w, v, 1); }
void w_u32(struct writer *w, uint32_t v) { w_be(w, v, 4); }
void w_u64(struct writer *w, uint64_t v) { w_be(w, v, 8); }

void w_str(struct writer *w, const char *s)
{
    size_t n = strlen(s);
    if (n > UINT16_MAX) { w->bad = 1; return; }
    w_be(w, n, 2);
    w_bytes(w, s, n);
}

void r_init(struct reader *r, const void *p, size_t n)
{
    r->p = p; r->left = n; r->bad = 0;
}

void r_bytes(struct reader *r, void *out, size_t n)
{
    if (r->bad || n > r->left) { r->bad = 1; memset(out, 0, n); return; }
    memcpy(out, r->p, n);
    r->p += n;
    r->left -= n;
}

static uint64_t r_be(struct reader *r, int bytes)
{
    uint8_t tmp[8];
    uint64_t v = 0;
    r_bytes(r, tmp, (size_t)bytes);
    for (int i = 0; i < bytes; i++)
        v = (v << 8) | tmp[i];
    return v;
}

uint8_t r_u8(struct reader *r)   { return (uint8_t)r_be(r, 1); }
uint32_t r_u32(struct reader *r) { return (uint32_t)r_be(r, 4); }
uint64_t r_u64(struct reader *r) { return r_be(r, 8); }

void r_str(struct reader *r, char *out, size_t cap)
{
    size_t n = (size_t)r_be(r, 2);
    out[0] = '\0';
    if (r->bad || n >= cap || n > r->left || memchr(r->p, '\0', n)) {
        r->bad = 1;
        return;
    }
    r_bytes(r, out, n);
    out[n] = '\0';
}

int r_done(const struct reader *r) { return !r->bad && r->left == 0; }

void proto_pack_header(uint8_t out[PROTO_HEADER_LEN], uint8_t type,
                       const uint8_t *session, uint32_t len)
{
    static const uint8_t none[PROTO_SESSION_LEN];
    struct writer w;
    w_init(&w, out, PROTO_HEADER_LEN);
    w_u8(&w, PROTO_MAGIC >> 8);
    w_u8(&w, PROTO_MAGIC & 0xff);
    w_u8(&w, PROTO_VERSION);
    w_u8(&w, type);
    w_u32(&w, len);
    w_bytes(&w, session ? session : none, PROTO_SESSION_LEN);
}

int proto_parse(const uint8_t *buf, size_t n, struct frame *out)
{
    if (n < PROTO_HEADER_LEN)
        return 0;
    struct reader r;
    r_init(&r, buf, PROTO_HEADER_LEN);
    unsigned magic = (unsigned)r_u8(&r) << 8;
    magic |= r_u8(&r);
    uint8_t version = r_u8(&r);
    out->type = r_u8(&r);
    out->len = r_u32(&r);
    r_bytes(&r, out->session, PROTO_SESSION_LEN);
    /* The length is validated before anyone waits for or copies the payload. */
    if (magic != PROTO_MAGIC || version != PROTO_VERSION || out->len > PROTO_MAX_PAYLOAD)
        return -1;
    if (n - PROTO_HEADER_LEN < out->len)
        return 0;
    out->payload = buf + PROTO_HEADER_LEN;
    return (int)(PROTO_HEADER_LEN + out->len);
}
