/* Single-threaded poll() server: no locks, small footprint on a Raspberry Pi. */
#include "server.h"
#include "internal.h"
#include "tls.h"
#include "users.h"
#include "util.h"

#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void srv_send(struct client *c, uint8_t type, const void *p, size_t len)
{
    if (c->dead || c->closing) return;
    if (conn_send(&c->conn, type, c->session, p, len) < 0) {
        printf("[%s] send queue overflow, dropping\n", c->addr);
        c->dead = 1;
    }
}

static void send_reason(struct client *c, uint8_t type, const char *reason)
{
    uint8_t buf[2 + MAX_REASON_LEN];
    struct writer w;
    w_init(&w, buf, sizeof(buf));
    w_str(&w, reason);
    if (!w.bad) srv_send(c, type, buf, w.len);
}

void srv_error(struct client *c, const char *reason) { send_reason(c, MSG_ERROR, reason); }

void srv_kick(struct client *c, const char *reason)
{
    if (c->closing || c->dead) return;
    printf("[%s %s] disconnecting: %s\n", c->addr, c->name, reason);
    if (c->conn.handshaking) { c->dead = 1; return; }
    send_reason(c, MSG_DISCONNECT, reason);
    c->closing = 1;
    c->close_deadline = now_ms() + 2000;
}

void srv_strike(struct client *c, const char *reason)
{
    srv_error(c, reason);
    if (++c->strikes >= MAX_STRIKES)
        srv_kick(c, "too many protocol violations");
}

struct client *srv_find(struct server *s, const char *name)
{
    for (int i = 0; i < s->cfg->max_clients; i++) {
        struct client *c = s->clients[i];
        if (c && c->state == ST_READY && !c->closing && !c->dead && !strcmp(c->name, name))
            return c;
    }
    return NULL;
}

static void handle_auth(struct server *s, struct client *c, const struct frame *f)
{
    struct reader r;
    char name[MAX_NAME_LEN + 1], pass[MAX_PASSWORD_LEN + 1];
    r_init(&r, f->payload, f->len);
    r_str(&r, name, sizeof(name));
    r_str(&r, pass, sizeof(pass));
    int ok = r_done(&r) && users_verify(s->cfg->users_file, name, pass);
    OPENSSL_cleanse(pass, sizeof(pass));
    OPENSSL_cleanse(c->conn.in, PROTO_HEADER_LEN + f->len);

    if (!ok) {
        ip_auth_failed(&s->ips, c->ip, now_ms());
        printf("[%s] failed login\n", c->addr);
        send_reason(c, MSG_AUTH_FAIL, "wrong username or password");
        if (++c->auth_tries >= 3) srv_kick(c, "too many failed logins");
        return;
    }
    if (srv_find(s, name)) {
        send_reason(c, MSG_AUTH_FAIL, "that user is already connected");
        return;
    }
    if (RAND_bytes(c->session, PROTO_SESSION_LEN) != 1) { c->dead = 1; return; }
    copy_str(c->name, sizeof(c->name), name);
    c->state = ST_READY;
    c->last_active = now_ms();
    uint8_t buf[64];
    struct writer w;
    w_init(&w, buf, sizeof(buf));
    w_str(&w, c->name);
    srv_send(c, MSG_AUTH_OK, buf, w.len);
    printf("[%s] %s logged in\n", c->addr, c->name);
}

static void handle_text(struct server *s, struct client *c, const struct frame *f)
{
    struct reader r;
    char to[MAX_NAME_LEN + 1], text[MAX_TEXT_LEN + 1];
    r_init(&r, f->payload, f->len);
    r_str(&r, to, sizeof(to));
    r_str(&r, text, sizeof(text));
    if (!r_done(&r) || !*text) { srv_strike(c, "malformed text message"); return; }

    uint8_t buf[MAX_TEXT_LEN + 64];
    struct writer w;
    w_init(&w, buf, sizeof(buf));
    w_str(&w, c->name);            /* the server, not the client, names the sender */
    w_u8(&w, *to != '\0');
    w_str(&w, text);

    if (*to) {
        struct client *dst = srv_find(s, to);
        if (dst) srv_send(dst, MSG_TEXT, buf, w.len);
        else srv_error(c, "recipient is not connected");
        return;
    }
    for (int i = 0; i < s->cfg->max_clients; i++) {
        struct client *d = s->clients[i];
        if (d && d != c && d->state == ST_READY)
            srv_send(d, MSG_TEXT, buf, w.len);
    }
}

static void handle_users(struct server *s, struct client *c)
{
    uint8_t buf[PROTO_MAX_PAYLOAD];
    struct writer w;
    w_init(&w, buf, sizeof(buf));
    for (int i = 0; i < s->cfg->max_clients; i++) {
        const struct client *d = s->clients[i];
        if (d && d->state == ST_READY && !d->closing)
            w_str(&w, d->name);
    }
    if (!w.bad) srv_send(c, MSG_USERS, buf, w.len);
}

static void dispatch(struct server *s, struct client *c, const struct frame *f)
{
    uint64_t now = now_ms();
    if (f->type != MSG_PING && f->type != MSG_PONG)
        c->last_active = now;
    /* File data is bounded by backpressure and declared size instead. */
    if (f->type != MSG_FILE_DATA &&
        !bucket_take(&c->bucket, s->cfg->msg_rate, s->cfg->msg_burst, now)) {
        srv_kick(c, "rate limit exceeded");
        return;
    }
    if (f->type == 0 || f->type >= MSG_TYPE_END) { srv_strike(c, "unsupported message type"); return; }
    if (c->state == ST_READY && CRYPTO_memcmp(f->session, c->session, PROTO_SESSION_LEN)) {
        srv_kick(c, "bad session identifier");
        return;
    }
    if (f->type == MSG_PING) { srv_send(c, MSG_PONG, NULL, 0); return; }
    if (f->type == MSG_DISCONNECT) { c->dead = 1; return; }

    if (c->state == ST_HELLO) {
        if (f->type != MSG_HELLO || f->len) { srv_kick(c, "expected HELLO"); return; }
        c->state = ST_AUTH;
        srv_send(c, MSG_HELLO, NULL, 0);
        return;
    }
    if (c->state == ST_AUTH) {
        if (f->type == MSG_AUTH) handle_auth(s, c, f);
        else srv_kick(c, "authentication required");
        return;
    }
    switch (f->type) {
    case MSG_TEXT:      handle_text(s, c, f); break;
    case MSG_USERS_REQ: handle_users(s, c); break;
    case MSG_FILE_OFFER: case MSG_FILE_ACCEPT: case MSG_FILE_REJECT:
    case MSG_FILE_DATA: case MSG_FILE_COMPLETE: case MSG_FILE_RESULT:
    case MSG_FILE_CANCEL:
        relay_handle(s, c, f);
        break;
    default:            srv_strike(c, "unexpected message");
    }
}

static void accept_client(struct server *s, sock_t lfd)
{
    struct sockaddr_in sa;
    socklen_t len = sizeof(sa);
    sock_t fd = accept(lfd, (struct sockaddr *)&sa, &len);
    if (fd == SOCK_INVALID) return;

    uint64_t now = now_ms();
    int slot = -1, unauth = 0;
    for (int i = 0; i < s->cfg->max_clients; i++) {
        if (!s->clients[i]) slot = i;
        else if (s->clients[i]->state != ST_READY) unauth++;
    }
    /* Refused before any TLS work, which is the expensive part. */
    if (slot < 0 || unauth >= s->cfg->max_unauth ||
        !ip_allow_connect(&s->ips, sa.sin_addr.s_addr, s->cfg->conn_per_10s,
                          s->cfg->auth_fail_per_min, now) ||
        sock_nonblock(fd) < 0) {
        printf("Refused a connection (limit reached)\n");
        sock_close(fd);
        return;
    }
    struct client *c = calloc(1, sizeof(*c));
    if (!c || conn_init(&c->conn, fd, s->ctx, 1) < 0) {
        free(c);
        sock_close(fd);
        return;
    }
    c->ip = sa.sin_addr.s_addr;
    inet_ntop(AF_INET, &sa.sin_addr, c->addr, sizeof(c->addr));
    c->connected = c->last_rx = c->last_active = c->bucket.last = now;
    c->bucket.tokens = s->cfg->msg_burst;
    s->clients[slot] = c;
    printf("[%s] connected\n", c->addr);
}

/* Handle every complete frame already buffered, unless backpressure applies. */
static void process_input(struct server *s, struct client *c)
{
    struct frame f;
    while (!c->dead && !c->closing && !relay_paused(s, c)) {
        int n = conn_peek(&c->conn, &f);
        if (n == 0) break;
        if (n < 0) { srv_kick(c, "invalid packet header or length"); break; }
        dispatch(s, c, &f);
        conn_consume(&c->conn, n);
    }
}

static void service(struct server *s, struct client *c, short revents)
{
    if (c->dead) return;
    if (c->conn.handshaking) {
        if (revents && conn_handshake(&c->conn) < 0) {
            printf("[%s] TLS handshake failed\n", c->addr);
            c->dead = 1;
        }
        return;
    }
    if ((revents & (POLLERR | POLLHUP)) && relay_paused(s, c)) {
        c->dead = 1;                  /* gone while we were not reading it */
        return;
    }
    int eof = 0;
    if (!c->closing && !relay_paused(s, c) &&
        (revents || SSL_pending(c->conn.ssl) > 0)) {
        size_t before = c->conn.in_len;
        eof = conn_fill(&c->conn) < 0;
        if (c->conn.in_len > before) c->last_rx = now_ms();
    }
    process_input(s, c);
    if (conn_flush(&c->conn) < 0 || eof) c->dead = 1;
}

static void check_timeouts(const struct server *s, struct client *c, uint64_t now)
{
    const struct config *cfg = s->cfg;
    if (c->closing) {
        if (!conn_pending(&c->conn) || now > c->close_deadline) c->dead = 1;
    } else if (c->state != ST_READY) {
        if (now - c->connected > (uint64_t)cfg->auth_timeout * 1000)
            srv_kick(c, "authentication timeout");
    } else if (relay_paused(s, c)) {
        c->last_rx = c->last_active = now;    /* we are the ones not reading */
    } else if (now > c->last_rx && now - c->last_rx > (uint64_t)cfg->heartbeat_timeout * 1000) {
        srv_kick(c, "connection timed out (no heartbeat)");
    } else if (cfg->idle_timeout && now > c->last_active &&
               now - c->last_active > (uint64_t)cfg->idle_timeout * 1000) {
        srv_kick(c, "idle timeout");
    }
}

static sock_t listen_on(const char *addr, int port)
{
    struct addrinfo hints = { .ai_family = AF_INET, .ai_socktype = SOCK_STREAM,
                              .ai_flags = AI_PASSIVE }, *res;
    char service_name[16];
    snprintf(service_name, sizeof(service_name), "%d", port);
    int rc = getaddrinfo(addr, service_name, &hints, &res);
    if (rc) {
        fprintf(stderr, "Bad bind address '%s': %s\n", addr, gai_strerror(rc));
        return SOCK_INVALID;
    }
    sock_t fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    int one = 1;
    if (fd != SOCK_INVALID)
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (fd == SOCK_INVALID || bind(fd, res->ai_addr, res->ai_addrlen) < 0 ||
        listen(fd, 16) < 0 || sock_nonblock(fd) < 0) {
        perror("listen");
        if (fd != SOCK_INVALID) sock_close(fd);
        fd = SOCK_INVALID;
    }
    freeaddrinfo(res);
    return fd;
}

static void reap(struct server *s)
{
    for (int i = 0; i < s->cfg->max_clients; i++) {
        struct client *c = s->clients[i];
        if (!c || !c->dead) continue;
        relay_drop_client(s, c);
        printf("[%s %s] closed\n", c->addr, c->name);
        conn_free(&c->conn);
        free(c);
        s->clients[i] = NULL;
    }
}

static void event_loop(struct server *s, sock_t lfd, struct pollfd *pfd)
{
    int n = s->cfg->max_clients;
    while (!g_stop) {
        int wait = 200;
        pfd[0] = (struct pollfd){ .fd = lfd, .events = POLLIN };
        for (int i = 0; i < n; i++) {
            struct client *c = s->clients[i];
            pfd[i + 1] = (struct pollfd){ .fd = SOCK_INVALID };
            if (!c) continue;
            int reading = !c->closing && !relay_paused(s, c);
            pfd[i + 1].fd = c->conn.fd;
            pfd[i + 1].events = conn_events(&c->conn, reading);
            /* Data already buffered in user space will not wake poll(). */
            struct frame f;
            if (reading && !c->conn.handshaking &&
                (SSL_pending(c->conn.ssl) > 0 || conn_peek(&c->conn, &f) != 0))
                wait = 0;
        }
        if (sock_poll(pfd, (nfds_t)n + 1, wait) < 0) {
            if (errno == EINTR) continue;
            perror("poll");
            break;
        }
        for (int i = 0; i < n; i++)
            if (s->clients[i]) service(s, s->clients[i], pfd[i + 1].revents);
        if (pfd[0].revents & POLLIN) accept_client(s, lfd);

        uint64_t now = now_ms();
        relay_expire(s, now);
        for (int i = 0; i < n; i++) {
            struct client *c = s->clients[i];
            if (!c || c->dead) continue;
            check_timeouts(s, c, now);
            if (!c->dead && conn_flush(&c->conn) < 0) c->dead = 1;
        }
        reap(s);
    }
}

int server_run(const struct config *cfg)
{
    struct server *s = calloc(1, sizeof(*s));
    if (!s) return -1;
    s->cfg = cfg;
    s->clients = calloc((size_t)cfg->max_clients, sizeof(*s->clients));
    s->transfers = calloc((size_t)cfg->max_transfers + 1, sizeof(*s->transfers));
    struct pollfd *pfd = calloc((size_t)cfg->max_clients + 1, sizeof(*pfd));
    s->ctx = tls_server_ctx(cfg->cert_file, cfg->key_file);
    sock_t lfd = SOCK_INVALID;
    int rc = -1;

    if (s->clients && s->transfers && pfd && s->ctx)
        lfd = listen_on(cfg->bind_addr, cfg->port);
    if (lfd != SOCK_INVALID) {
        printf("Server listening on %s:%d (Ctrl+C to stop)\n", cfg->bind_addr, cfg->port);
        event_loop(s, lfd, pfd);
        printf("\nShutting down...\n");
        for (int i = 0; i < cfg->max_clients; i++)
            if (s->clients[i]) {
                srv_kick(s->clients[i], "server is shutting down");
                conn_flush(&s->clients[i]->conn);
                s->clients[i]->dead = 1;
            }
        reap(s);
        sock_close(lfd);
        rc = 0;
    }
    SSL_CTX_free(s->ctx);
    free(pfd);
    free(s->transfers);
    free(s->clients);
    free(s);
    return rc;
}
