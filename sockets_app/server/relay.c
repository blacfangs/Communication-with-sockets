/* File transfers are relayed chunk by chunk; the server never stores files. */
#include "internal.h"
#include "util.h"
#include <stdio.h>
#include <string.h>

static struct transfer *find_transfer(struct server *s, uint32_t id)
{
    for (int i = 0; id && i < s->cfg->max_transfers; i++)
        if (s->transfers[i].id == id)
            return &s->transfers[i];
    return NULL;
}

/* Send a message of the form {u32 transfer_id, str reason}. */
static void send_id_reason(struct client *c, uint8_t type, uint32_t id, const char *reason)
{
    uint8_t buf[8 + MAX_REASON_LEN];
    struct writer w;
    w_init(&w, buf, sizeof(buf));
    w_u32(&w, id);
    w_str(&w, reason);
    if (!w.bad) srv_send(c, type, buf, w.len);
}

static void cancel(struct transfer *t, const char *reason, const struct client *skip)
{
    if (t->from != skip) send_id_reason(t->from, MSG_FILE_CANCEL, t->id, reason);
    if (t->to != skip)   send_id_reason(t->to, MSG_FILE_CANCEL, t->id, reason);
    t->id = 0;
}

static void offer(struct server *s, struct client *c, const struct frame *f)
{
    struct reader r;
    char to[MAX_NAME_LEN + 1], file[MAX_FILENAME_LEN + 1];
    r_init(&r, f->payload, f->len);
    uint32_t ref = r_u32(&r);
    r_str(&r, to, sizeof(to));
    uint64_t size = r_u64(&r);
    r_str(&r, file, sizeof(file));
    if (!r_done(&r)) { srv_strike(c, "malformed file offer"); return; }

    struct client *dst = srv_find(s, to);
    struct transfer *slot = NULL;
    int mine = 0;
    for (int i = 0; i < s->cfg->max_transfers; i++) {
        if (!s->transfers[i].id) slot = &s->transfers[i];
        else if (s->transfers[i].from == c) mine++;
    }
    const char *why = NULL;
    if (!filename_is_safe(file))           why = "invalid file name";
    else if (size > s->cfg->max_file_size) why = "file exceeds the server size limit";
    else if (!dst)                         why = "recipient is not connected";
    else if (dst == c)                     why = "cannot send a file to yourself";
    else if (!slot || mine >= s->cfg->max_transfers_per_user)
        why = "too many pending transfers";

    uint8_t buf[512];
    struct writer w;
    if (why) {
        /* Transfer id 0 plus the sender's reference: the offer was refused. */
        w_init(&w, buf, sizeof(buf));
        w_u32(&w, ref);
        w_u32(&w, 0);
        w_str(&w, why);
        srv_send(c, MSG_FILE_PENDING, buf, w.len);
        return;
    }
    if (++s->next_id == 0) s->next_id = 1;
    *slot = (struct transfer){ .id = s->next_id, .from = c, .to = dst,
                               .size = size, .touched = now_ms() };

    w_init(&w, buf, sizeof(buf));
    w_u32(&w, ref);
    w_u32(&w, slot->id);
    w_str(&w, "");
    srv_send(c, MSG_FILE_PENDING, buf, w.len);

    w_init(&w, buf, sizeof(buf));
    w_u32(&w, slot->id);
    w_str(&w, c->name);
    w_u64(&w, size);
    w_str(&w, file);
    srv_send(dst, MSG_FILE_OFFER, buf, w.len);
    printf("[transfer %u] %s offers %s to %s\n", slot->id, c->name, file, dst->name);
}

void relay_handle(struct server *s, struct client *c, const struct frame *f)
{
    if (f->type == MSG_FILE_OFFER) { offer(s, c, f); return; }

    struct reader r;
    r_init(&r, f->payload, f->len);
    uint32_t id = r_u32(&r);
    if (r.bad) { srv_strike(c, "malformed transfer message"); return; }
    struct transfer *t = find_transfer(s, id);
    /* A just-cancelled transfer may still have frames in flight: ignore them,
     * but never let a client touch someone else's transfer. */
    if (!t) {
        /* Tolerate what was in flight, but not an endless stream of junk. */
        if (++c->stray > 256) srv_kick(c, "too many stray transfer packets");
        return;
    }
    c->stray = 0;
    int sender = t->from == c;
    if (!sender && t->to != c) { srv_strike(c, "not your transfer"); return; }

    switch (f->type) {
    case MSG_FILE_ACCEPT:
        if (sender || t->accepted || f->len != 4) break;
        t->accepted = 1;
        t->touched = now_ms();
        srv_send(t->from, f->type, f->payload, f->len);
        return;
    case MSG_FILE_REJECT:
        if (sender || t->accepted) break;
        srv_send(t->from, f->type, f->payload, f->len);
        t->id = 0;
        return;
    case MSG_FILE_DATA: {
        uint64_t n = f->len - 4;
        if (!sender || !t->accepted || t->completed || n == 0 || n > PROTO_CHUNK) break;
        if (n > t->size - t->relayed) {
            cancel(t, "sender exceeded the declared size", NULL);
            srv_strike(c, "oversized transfer");
            return;
        }
        t->relayed += n;
        t->touched = c->last_active = t->to->last_active = now_ms();
        srv_send(t->to, f->type, f->payload, f->len);
        return;
    }
    case MSG_FILE_COMPLETE:
        if (!sender || !t->accepted || t->completed || f->len != 4 + SHA256_LEN) break;
        if (t->relayed != t->size) { cancel(t, "incomplete transfer", NULL); return; }
        t->completed = 1;
        t->touched = now_ms();
        srv_send(t->to, f->type, f->payload, f->len);
        return;
    case MSG_FILE_RESULT:
        if (sender || !t->completed) break;
        srv_send(t->from, f->type, f->payload, f->len);
        printf("[transfer %u] finished\n", t->id);
        t->id = 0;
        return;
    case MSG_FILE_CANCEL:
        srv_send(sender ? t->to : t->from, f->type, f->payload, f->len);
        t->id = 0;
        return;
    }
    srv_strike(c, "unexpected transfer message");
}

void relay_drop_client(struct server *s, struct client *c)
{
    for (int i = 0; i < s->cfg->max_transfers; i++) {
        struct transfer *t = &s->transfers[i];
        if (t->id && (t->from == c || t->to == c))
            cancel(t, "the other user disconnected", c);
    }
}

void relay_expire(struct server *s, uint64_t now)
{
    for (int i = 0; i < s->cfg->max_transfers; i++) {
        struct transfer *t = &s->transfers[i];
        if (!t->id) continue;
        int limit = t->accepted ? s->cfg->stall_timeout : s->cfg->offer_timeout;
        if (now > t->touched && now - t->touched > (uint64_t)limit * 1000)
            cancel(t, t->accepted ? "transfer stalled" : "offer expired", NULL);
    }
}

/* Backpressure: stop reading a sender while its recipient has a long queue. */
int relay_paused(const struct server *s, const struct client *c)
{
    for (int i = 0; i < s->cfg->max_transfers; i++) {
        const struct transfer *t = &s->transfers[i];
        if (t->id && t->from == c && conn_pending(&t->to->conn) > HIGH_WATER)
            return 1;
    }
    return 0;
}
