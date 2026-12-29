/* A non-blocking TLS connection that sends and receives whole protocol frames. */
#ifndef CONN_H
#define CONN_H

#include <openssl/ssl.h>
#include "platform.h"
#include "protocol.h"

#define CONN_IN_CAP   (PROTO_HEADER_LEN + PROTO_MAX_PAYLOAD)
#define CONN_OUT_MAX  (1024u * 1024u)   /* a peer this far behind is dropped */

struct conn {
    sock_t fd;
    SSL *ssl;
    int handshaking;
    short hs_events;                    /* what the TLS handshake is waiting for */
    int read_wants_write, write_wants_read;
    uint8_t in[CONN_IN_CAP];
    size_t in_len;
    uint8_t *out;
    size_t out_off, out_len, out_cap;
};

int conn_init(struct conn *c, sock_t fd, SSL_CTX *ctx, int is_server);
void conn_free(struct conn *c);
int conn_handshake(struct conn *c);     /* 1 done, 0 in progress, -1 failed */
int conn_fill(struct conn *c);          /* read available data; -1 on EOF/error */
int conn_peek(const struct conn *c, struct frame *f);   /* as proto_parse() */
void conn_consume(struct conn *c, int n);
int conn_send(struct conn *c, uint8_t type, const uint8_t *session,
              const void *payload, size_t len);
int conn_flush(struct conn *c);         /* -1 on error */
size_t conn_pending(const struct conn *c);
short conn_events(const struct conn *c, int want_read);

#endif
