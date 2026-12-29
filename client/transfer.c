#include "transfer.h"
#include "util.h"

#include <fcntl.h>
#include <openssl/crypto.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int send_msg(struct xfers *t, uint8_t type, const struct writer *w)
{
    return w->bad ? -1 : conn_send(t->conn, type, t->session, w->buf, w->len);
}

static void send_id_reason(struct xfers *t, uint8_t type, uint32_t id, const char *why)
{
    uint8_t buf[8 + MAX_REASON_LEN];
    struct writer w;
    w_init(&w, buf, sizeof(buf));
    w_u32(&w, id);
    w_str(&w, why);
    send_msg(t, type, &w);
}

/* Release resources; a partly received file is deleted. */
static void finish(struct xfer *x, enum xfer_state state, const char *note)
{
    if (x->fp) fclose(x->fp);
    x->fp = NULL;
    EVP_MD_CTX_free(x->md);
    x->md = NULL;
    if (x->incoming && x->state == X_RECEIVING && *x->path)
        unlink(x->path);
    x->state = state;
    copy_str(x->note, sizeof(x->note), note);
}

void xfer_discard(struct xfer *x)
{
    finish(x, X_FREE, "");
}

static struct xfer *new_slot(struct xfers *t)
{
    struct xfer *old = NULL;
    for (int i = 0; i < MAX_TRANSFERS; i++) {
        struct xfer *x = &t->x[i];
        if (x->state == X_FREE) { old = x; break; }
        if (x->state == X_DONE || x->state == X_FAILED) old = x;
    }
    if (old) memset(old, 0, sizeof(*old));
    return old;
}

static int start_hash(struct xfer *x)
{
    x->md = EVP_MD_CTX_new();
    return x->md && EVP_DigestInit_ex(x->md, EVP_sha256(), NULL) == 1 ? 0 : -1;
}

struct xfer *xfer_prepare(struct xfers *t, const char *path)
{
    struct stat st;
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    if (stat(path, &st) < 0) { perror(path); return NULL; }
    if (!S_ISREG(st.st_mode)) { printf("Not a regular file.\n"); return NULL; }
    if (!filename_is_safe(base) || strlen(path) >= sizeof(t->x[0].path)) {
        printf("That file name cannot be sent (hidden, too long or special characters).\n");
        return NULL;
    }
    struct xfer *x = new_slot(t);
    if (!x) { printf("Too many transfers in progress.\n"); return NULL; }
    x->fp = fopen(path, "rb");
    if (!x->fp) { perror(path); return NULL; }
    x->state = X_OFFERED;          /* reserved; sent by xfer_offer() */
    x->size = (uint64_t)st.st_size;
    copy_str(x->name, sizeof(x->name), base);
    copy_str(x->path, sizeof(x->path), path);
    return x;
}

int xfer_offer(struct xfers *t, struct xfer *x, const char *to)
{
    uint8_t buf[512];
    struct writer w;
    x->ref = ++t->next_ref;
    copy_str(x->peer, sizeof(x->peer), to);
    w_init(&w, buf, sizeof(buf));
    w_u32(&w, x->ref);
    w_str(&w, to);
    w_u64(&w, x->size);
    w_str(&w, x->name);
    if (send_msg(t, MSG_FILE_OFFER, &w) < 0) { finish(x, X_FAILED, "send failed"); return -1; }
    return 0;
}

struct xfer *xfer_next_offer(struct xfers *t)
{
    for (int i = 0; i < MAX_TRANSFERS; i++)
        if (t->x[i].state == X_ASKING) return &t->x[i];
    return NULL;
}

int xfer_target_exists(const struct xfers *t, const struct xfer *x)
{
    char path[600];
    struct stat st;
    snprintf(path, sizeof(path), "%s/%s", t->dir, x->name);
    return lstat(path, &st) == 0;
}

void xfer_reject(struct xfers *t, struct xfer *x, const char *why)
{
    send_id_reason(t, MSG_FILE_REJECT, x->id, why);
    finish(x, X_FAILED, why);
}

int xfer_accept(struct xfers *t, struct xfer *x, int overwrite)
{
    mkdir(t->dir, 0700);
    int n = snprintf(x->path, sizeof(x->path), "%s/.part-XXXXXX", t->dir);
    int fd = n > 0 && (size_t)n < sizeof(x->path) ? mkstemp(x->path) : -1;
    if (fd >= 0) {
        x->fp = fdopen(fd, "wb");
        if (!x->fp) { close(fd); unlink(x->path); }
    }
    if (!x->fp || start_hash(x) < 0) {
        perror("cannot create file in receive directory");
        if (x->fp) unlink(x->path);
        xfer_reject(t, x, "recipient could not create the file");
        return -1;
    }
    x->overwrite = overwrite;
    x->state = X_RECEIVING;
    uint8_t buf[4];
    struct writer w;
    w_init(&w, buf, sizeof(buf));
    w_u32(&w, x->id);
    return send_msg(t, MSG_FILE_ACCEPT, &w);
}

/* Move the verified temporary file into place. link() never replaces an
 * existing file, so without permission we pick "name (n).ext" instead. */
static int publish(const struct xfers *t, struct xfer *x, char *out, size_t cap)
{
    snprintf(out, cap, "%s/%s", t->dir, x->name);
    if (x->overwrite)
        return rename(x->path, out);
    const char *dot = strrchr(x->name, '.');
    int stem = dot ? (int)(dot - x->name) : (int)strlen(x->name);
    for (int i = 1; i <= 1000; i++) {
        if (link(x->path, out) == 0) { unlink(x->path); return 0; }
        if (errno != EEXIST) {               /* filesystem without hard links */
            struct stat st;
            if (lstat(out, &st) == 0) return -1;
            return rename(x->path, out);
        }
        snprintf(out, cap, "%s/%.*s (%d)%s", t->dir, stem, x->name, i, dot ? dot : "");
    }
    return -1;
}

static void complete_incoming(struct xfers *t, struct xfer *x, const uint8_t *want)
{
    uint8_t got[SHA256_LEN];
    char final_path[600];
    const char *err = NULL;
    int closed = fclose(x->fp);
    x->fp = NULL;

    if (closed != 0) err = "could not write the file";
    else if (x->done != x->size) err = "file is incomplete";
    else if (EVP_DigestFinal_ex(x->md, got, NULL) != 1 ||
             CRYPTO_memcmp(got, want, SHA256_LEN)) err = "checksum mismatch";
    else if (publish(t, x, final_path, sizeof(final_path)) < 0) err = "could not save the file";

    uint8_t buf[16 + MAX_REASON_LEN];
    struct writer w;
    w_init(&w, buf, sizeof(buf));
    w_u32(&w, x->id);
    w_u8(&w, err == NULL);
    w_str(&w, err ? err : "received and verified");
    send_msg(t, MSG_FILE_RESULT, &w);

    if (err) {
        printf("\n[file] %s from %s failed: %s\n", x->name, x->peer, err);
        finish(x, X_FAILED, err);
    } else {
        printf("\n[file] Saved %s (SHA-256 verified)\n", final_path);
        x->state = X_DONE;            /* temporary file already moved */
        finish(x, X_DONE, "verified");
    }
}

static struct xfer *by_id(struct xfers *t, uint32_t id)
{
    for (int i = 0; i < MAX_TRANSFERS; i++) {
        struct xfer *x = &t->x[i];
        if (x->id == id && id && x->state >= X_OFFERED && x->state <= X_RECEIVING)
            return x;
    }
    return NULL;
}

static void progress(struct xfer *x)
{
    int pct = x->size ? (int)(x->done * 100 / x->size) : 100;
    if (pct / 10 == x->shown_pct / 10 && pct != 100) return;
    if (pct == x->shown_pct) return;
    x->shown_pct = pct;
    printf("\r[file] %s %s: %3d%%", x->incoming ? "receiving" : "sending", x->name, pct);
    if (pct == 100) printf("\n");
    fflush(stdout);
}

static void on_offer(struct xfers *t, struct reader *r)
{
    uint32_t id = r_u32(r);
    char from[MAX_NAME_LEN + 1], name[MAX_FILENAME_LEN + 1];
    r_str(r, from, sizeof(from));
    uint64_t size = r_u64(r);
    r_str(r, name, sizeof(name));
    if (!r_done(r) || !id) return;
    struct xfer *x = new_slot(t);
    const char *why = !x ? "recipient is busy"
                    : !filename_is_safe(name) || !name_is_valid(from) ? "invalid file name"
                    : size > t->max_size ? "file is too large for the recipient" : NULL;
    if (why) {
        send_id_reason(t, MSG_FILE_REJECT, id, why);
        if (x) x->state = X_FREE;
        return;
    }
    x->incoming = 1;
    x->state = X_ASKING;
    x->id = id;
    x->size = size;
    copy_str(x->peer, sizeof(x->peer), from);
    copy_str(x->name, sizeof(x->name), name);
}

static void on_pending(struct xfers *t, struct reader *r)
{
    uint32_t ref = r_u32(r), id = r_u32(r);
    char why[MAX_REASON_LEN + 1];
    r_str(r, why, sizeof(why));
    if (!r_done(r)) return;
    sanitize_text(why);
    for (int i = 0; i < MAX_TRANSFERS; i++) {
        struct xfer *x = &t->x[i];
        if (x->incoming || x->state != X_OFFERED || x->ref != ref || x->id) continue;
        if (id) {
            x->id = id;
            printf("\n[file] Waiting for %s to accept %s...\n", x->peer, x->name);
        } else {
            printf("\n[file] Cannot send %s: %s\n", x->name, why);
            finish(x, X_FAILED, why);
        }
    }
}

int xfer_handle(struct xfers *t, const struct frame *f)
{
    struct reader r;
    r_init(&r, f->payload, f->len);
    if (f->type == MSG_FILE_OFFER)   { on_offer(t, &r); return 1; }
    if (f->type == MSG_FILE_PENDING) { on_pending(t, &r); return 1; }
    if (f->type < MSG_FILE_ACCEPT || f->type > MSG_FILE_CANCEL) return 0;

    struct xfer *x = by_id(t, r_u32(&r));
    if (!x || r.bad) return 1;           /* late frame for a finished transfer */
    char why[MAX_REASON_LEN + 1];

    switch (f->type) {
    case MSG_FILE_ACCEPT:
        if (x->incoming || x->state != X_OFFERED) break;
        if (start_hash(x) < 0) {
            send_id_reason(t, MSG_FILE_CANCEL, x->id, "sender error");
            finish(x, X_FAILED, "hash error");
            break;
        }
        x->state = X_SENDING;
        printf("\n[file] %s accepted %s\n", x->peer, x->name);
        break;
    case MSG_FILE_REJECT:
    case MSG_FILE_CANCEL:
        r_str(&r, why, sizeof(why));
        sanitize_text(why);
        printf("\n[file] %s %s: %s\n", x->name,
               f->type == MSG_FILE_REJECT ? "was rejected" : "cancelled", why);
        finish(x, X_FAILED, why);
        break;
    case MSG_FILE_DATA:
        if (!x->incoming || x->state != X_RECEIVING) break;
        if (r.left > x->size - x->done || fwrite(r.p, 1, r.left, x->fp) != r.left ||
            EVP_DigestUpdate(x->md, r.p, r.left) != 1) {
            printf("\n[file] Error while receiving %s\n", x->name);
            send_id_reason(t, MSG_FILE_CANCEL, x->id, "recipient could not write the data");
            finish(x, X_FAILED, "write error");
            break;
        }
        x->done += r.left;
        progress(x);
        break;
    case MSG_FILE_COMPLETE:
        if (x->incoming && x->state == X_RECEIVING && r.left == SHA256_LEN)
            complete_incoming(t, x, r.p);
        break;
    case MSG_FILE_RESULT: {
        if (x->incoming || x->state != X_VERIFYING) break;
        uint8_t ok = r_u8(&r);
        r_str(&r, why, sizeof(why));
        sanitize_text(why);
        printf("\n[file] %s to %s: %s\n", x->name, x->peer,
               ok ? "delivered and verified" : why);
        finish(x, ok ? X_DONE : X_FAILED, why);
        break;
    }
    }
    return 1;
}

int xfer_sending(const struct xfers *t)
{
    for (int i = 0; i < MAX_TRANSFERS; i++)
        if (t->x[i].state == X_SENDING) return 1;
    return 0;
}

/* Keep the output queue small so only a few chunks are ever held in memory. */
void xfer_pump(struct xfers *t)
{
    uint8_t buf[4 + PROTO_CHUNK];
    for (int i = 0; i < MAX_TRANSFERS; i++) {
        struct xfer *x = &t->x[i];
        if (x->state != X_SENDING || conn_pending(t->conn) > 4 * PROTO_CHUNK) continue;
        struct writer w;
        w_init(&w, buf, sizeof(buf));
        w_u32(&w, x->id);
        uint64_t left = x->size - x->done;
        size_t want = left < PROTO_CHUNK ? (size_t)left : PROTO_CHUNK;
        if (want) {
            if (fread(buf + 4, 1, want, x->fp) != want ||
                EVP_DigestUpdate(x->md, buf + 4, want) != 1 ||
                conn_send(t->conn, MSG_FILE_DATA, t->session, buf, 4 + want) < 0) {
                printf("\n[file] Error reading %s (did it change?)\n", x->name);
                send_id_reason(t, MSG_FILE_CANCEL, x->id, "sender could not read the file");
                finish(x, X_FAILED, "read error");
                continue;
            }
            x->done += want;
            progress(x);
        }
        if (x->done == x->size) {
            uint8_t hash[SHA256_LEN];
            if (EVP_DigestFinal_ex(x->md, hash, NULL) != 1) {
                finish(x, X_FAILED, "hash error");
                continue;
            }
            w_bytes(&w, hash, sizeof(hash));
            send_msg(t, MSG_FILE_COMPLETE, &w);
            x->state = X_VERIFYING;
        }
    }
}

void xfer_status(const struct xfers *t)
{
    static const char *label[] = { "", "waiting for recipient", "sending", "verifying",
                                   "waiting for you", "receiving", "complete", "failed" };
    int any = 0;
    printf("\n--- Transfers ---\n");
    for (int i = 0; i < MAX_TRANSFERS; i++) {
        const struct xfer *x = &t->x[i];
        if (x->state == X_FREE) continue;
        char size[32];
        format_size(x->size, size);
        int pct = x->state == X_DONE ? 100 : x->size ? (int)(x->done * 100 / x->size) : 0;
        printf("%s %-20s %s %s  %s %d%% %s\n", x->incoming ? "IN " : "OUT", x->name,
               x->incoming ? "from" : "to", x->peer, label[x->state], pct,
               x->state == X_FAILED ? x->note : size);
        any = 1;
    }
    if (!any) printf("(none)\n");
}

void xfer_abort_all(struct xfers *t)
{
    for (int i = 0; i < MAX_TRANSFERS; i++)
        if (t->x[i].state != X_FREE && t->x[i].state < X_DONE)
            finish(&t->x[i], X_FAILED, "disconnected");
}
