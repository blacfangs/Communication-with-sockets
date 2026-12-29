#include "conn.h"

#include <openssl/err.h>
#include <stdlib.h>
#include <string.h>

int conn_init(struct conn *c, sock_t fd, SSL_CTX *ctx, int is_server)
{
    memset(c, 0, sizeof(*c));
    c->fd = fd;
    c->ssl = SSL_new(ctx);
    if (!c->ssl || SSL_set_fd(c->ssl, (int)fd) != 1) {
        SSL_free(c->ssl);
        c->ssl = NULL;
        return -1;
    }
    if (is_server)
        SSL_set_accept_state(c->ssl);
    else
        SSL_set_connect_state(c->ssl);
    c->handshaking = 1;
    c->hs_events = is_server ? POLLIN : POLLOUT;
    return 0;
}

void conn_free(struct conn *c)
{
    if (c->ssl) {
        if (!c->handshaking)
            SSL_shutdown(c->ssl);       /* best effort close_notify */
        SSL_free(c->ssl);
    }
    if (c->fd != SOCK_INVALID)
        sock_close(c->fd);
    free(c->out);
    c->ssl = NULL;
    c->out = NULL;
    c->fd = SOCK_INVALID;
}

int conn_handshake(struct conn *c)
{
    ERR_clear_error();
    int rc = SSL_do_handshake(c->ssl);
    if (rc == 1) {
        c->handshaking = 0;
        return 1;
    }
    int e = SSL_get_error(c->ssl, rc);
    if (e == SSL_ERROR_WANT_READ)  { c->hs_events = POLLIN;  return 0; }
    if (e == SSL_ERROR_WANT_WRITE) { c->hs_events = POLLOUT; return 0; }
    return -1;
}

int conn_fill(struct conn *c)
{
    c->read_wants_write = 0;
    while (c->in_len < CONN_IN_CAP) {
        ERR_clear_error();
        int n = SSL_read(c->ssl, c->in + c->in_len, (int)(CONN_IN_CAP - c->in_len));
        if (n > 0) {
            c->in_len += (size_t)n;
            continue;
        }
        int e = SSL_get_error(c->ssl, n);
        if (e == SSL_ERROR_WANT_READ)  return 0;
        if (e == SSL_ERROR_WANT_WRITE) { c->read_wants_write = 1; return 0; }
        return -1;
    }
    return 0;
}

/* TCP is a byte stream: a frame may arrive in pieces, or several at once. */
int conn_peek(const struct conn *c, struct frame *f)
{
    return proto_parse(c->in, c->in_len, f);
}

void conn_consume(struct conn *c, int n)
{
    memmove(c->in, c->in + n, c->in_len - (size_t)n);
    c->in_len -= (size_t)n;
}

size_t conn_pending(const struct conn *c) { return c->out_len - c->out_off; }

int conn_send(struct conn *c, uint8_t type, const uint8_t *session,
              const void *payload, size_t len)
{
    size_t need = PROTO_HEADER_LEN + len;
    if (len > PROTO_MAX_PAYLOAD || conn_pending(c) + need > CONN_OUT_MAX)
        return -1;
    if (c->out_off && c->out_len + need > c->out_cap) {
        memmove(c->out, c->out + c->out_off, conn_pending(c));
        c->out_len -= c->out_off;
        c->out_off = 0;
    }
    if (c->out_len + need > c->out_cap) {
        size_t cap = c->out_cap ? c->out_cap : 4096;
        while (cap < c->out_len + need)
            cap *= 2;
        uint8_t *p = realloc(c->out, cap);
        if (!p)
            return -1;
        c->out = p;
        c->out_cap = cap;
    }
    proto_pack_header(c->out + c->out_len, type, session, (uint32_t)len);
    if (len)
        memcpy(c->out + c->out_len + PROTO_HEADER_LEN, payload, len);
    c->out_len += need;
    return 0;
}

int conn_flush(struct conn *c)
{
    c->write_wants_read = 0;
    while (!c->handshaking && conn_pending(c)) {
        size_t n = conn_pending(c) > 16384 ? 16384 : conn_pending(c);
        ERR_clear_error();
        int w = SSL_write(c->ssl, c->out + c->out_off, (int)n);
        if (w > 0) {
            c->out_off += (size_t)w;
            continue;
        }
        int e = SSL_get_error(c->ssl, w);
        if (e == SSL_ERROR_WANT_WRITE) return 0;
        if (e == SSL_ERROR_WANT_READ)  { c->write_wants_read = 1; return 0; }
        return -1;
    }
    if (!conn_pending(c))
        c->out_off = c->out_len = 0;
    return 0;
}

short conn_events(const struct conn *c, int want_read)
{
    if (c->handshaking)
        return c->hs_events;
    short ev = 0;
    if (want_read || c->write_wants_read)
        ev |= POLLIN;
    if ((conn_pending(c) && !c->write_wants_read) || c->read_wants_write)
        ev |= POLLOUT;
    return ev;
}
