/* Client-side file transfers: offers, chunk streaming and safe reception. */
#ifndef TRANSFER_H
#define TRANSFER_H

#include <openssl/evp.h>
#include <stdio.h>
#include "conn.h"

#define MAX_TRANSFERS 8

enum xfer_state {
    X_FREE, X_OFFERED,        /* outgoing: waiting for the recipient */
    X_SENDING, X_VERIFYING,
    X_ASKING,                 /* incoming: waiting for the user */
    X_RECEIVING,
    X_DONE, X_FAILED          /* kept for the status screen */
};

struct xfer {
    enum xfer_state state;
    int incoming;
    uint32_t id, ref;
    char peer[MAX_NAME_LEN + 1];
    char name[MAX_FILENAME_LEN + 1];
    char path[600];           /* source file, or temporary file while receiving */
    char note[MAX_REASON_LEN + 1];
    uint64_t size, done;
    int shown_pct, overwrite;
    FILE *fp;
    EVP_MD_CTX *md;
};

struct xfers {
    struct xfer x[MAX_TRANSFERS];
    struct conn *conn;
    const uint8_t *session;
    const char *dir;
    uint64_t max_size;
    uint32_t next_ref;
};

struct xfer *xfer_prepare(struct xfers *t, const char *path);   /* NULL + message on error */
int xfer_offer(struct xfers *t, struct xfer *x, const char *to);
void xfer_discard(struct xfer *x);
struct xfer *xfer_next_offer(struct xfers *t);
int xfer_target_exists(const struct xfers *t, const struct xfer *x);
int xfer_accept(struct xfers *t, struct xfer *x, int overwrite);
void xfer_reject(struct xfers *t, struct xfer *x, const char *why);
int xfer_handle(struct xfers *t, const struct frame *f);        /* 1 if consumed */
void xfer_pump(struct xfers *t);                                /* queue more chunks */
int xfer_sending(const struct xfers *t);
void xfer_status(const struct xfers *t);
void xfer_abort_all(struct xfers *t);

#endif
