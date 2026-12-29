/* One poll() loop watches both the keyboard and the server, so messages and
 * file offers arrive while the user is at a prompt. */
#include "client.h"
#include "conn.h"
#include "tls.h"
#include "transfer.h"
#include "util.h"

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CONNECT_TIMEOUT_MS 10000

enum ui { UI_MENU, UI_TEXT_TO, UI_TEXT, UI_PATH, UI_FILE_TO, UI_SEND_CONFIRM,
          UI_OFFER, UI_OVERWRITE };

struct client {
    struct conn conn;
    struct xfers xfers;
    uint8_t session[PROTO_SESSION_LEN];
    char name[MAX_NAME_LEN + 1];
    char to[MAX_NAME_LEN + 1];
    enum ui ui;
    struct xfer *outgoing, *incoming;
    uint32_t incoming_id;    /* slots get reused: remember which offer we showed */
    int quit;
};

static void show_menu(void)
{
    printf("\nSelect operation:\n"
           "1. Send message\n2. Send file\n3. View transfer status\n"
           "4. List online users\n5. Disconnect\n\nSelection: ");
    fflush(stdout);
}

static void to_menu(struct client *c) { c->ui = UI_MENU; show_menu(); }

static void ask(struct client *c, enum ui next, const char *prompt)
{
    c->ui = next;
    printf("%s", prompt);
    fflush(stdout);
}

/* Offers wait until the user is back at the menu, so typing is not hijacked. */
static void show_offer(struct client *c)
{
    if (c->ui != UI_MENU || !(c->incoming = xfer_next_offer(&c->xfers))) return;
    c->incoming_id = c->incoming->id;
    char size[32];
    format_size(c->incoming->size, size);
    printf("\n\n========================================\n"
           "       INCOMING FILE TRANSFER\n"
           "========================================\n\n"
           "Sender: %s\nFilename: %s\nSize: %s\n\n",
           c->incoming->peer, c->incoming->name, size);
    ask(c, UI_OFFER, "Do you want to accept this file? (y/n): ");
}

static int still_offered(const struct client *c)
{
    return c->incoming && c->incoming->state == X_ASKING &&
           c->incoming->id == c->incoming_id;
}

static void send_text(struct client *c, const char *text)
{
    uint8_t buf[MAX_TEXT_LEN + 64];
    struct writer w;
    w_init(&w, buf, sizeof(buf));
    w_str(&w, c->to);
    w_str(&w, text);
    if (w.bad || conn_send(&c->conn, MSG_TEXT, c->session, buf, w.len) < 0)
        printf("Could not send the message.\n");
    else
        printf("[you -> %s] %s\n", *c->to ? c->to : "everyone", text);
}

static void handle_line(struct client *c, const char *line)
{
    int yes = !strcmp(line, "y") || !strcmp(line, "Y");
    int no = !strcmp(line, "n") || !strcmp(line, "N");

    switch (c->ui) {
    case UI_MENU:
        if (!strcmp(line, "1"))
            ask(c, UI_TEXT_TO, "To (username, blank for everyone): ");
        else if (!strcmp(line, "2"))
            ask(c, UI_PATH, "Enter file path:\n");
        else if (!strcmp(line, "3")) { xfer_status(&c->xfers); show_menu(); }
        else if (!strcmp(line, "4")) {
            conn_send(&c->conn, MSG_USERS_REQ, c->session, NULL, 0);
        } else if (!strcmp(line, "5")) c->quit = 1;
        else show_menu();
        break;
    case UI_TEXT_TO:
        if (*line && !name_is_valid(line)) { printf("Invalid username.\n"); to_menu(c); break; }
        copy_str(c->to, sizeof(c->to), line);
        ask(c, UI_TEXT, "Message: ");
        break;
    case UI_TEXT:
        if (*line) send_text(c, line);
        to_menu(c);
        break;
    case UI_PATH: {
        c->outgoing = *line ? xfer_prepare(&c->xfers, line) : NULL;
        if (!c->outgoing) { to_menu(c); break; }
        ask(c, UI_FILE_TO, "Send to (username): ");
        break;
    }
    case UI_FILE_TO: {
        if (!name_is_valid(line)) {
            printf("Invalid username.\n");
            xfer_discard(c->outgoing);
            to_menu(c);
            break;
        }
        char size[32];
        copy_str(c->to, sizeof(c->to), line);
        format_size(c->outgoing->size, size);
        printf("\nFile: %s\nSize: %s\n\n", c->outgoing->name, size);
        ask(c, UI_SEND_CONFIRM, "Send this file? (y/n): ");
        break;
    }
    case UI_SEND_CONFIRM:
        if (yes) xfer_offer(&c->xfers, c->outgoing, c->to);
        else if (no) xfer_discard(c->outgoing);
        else { ask(c, UI_SEND_CONFIRM, "Please answer y or n: "); break; }
        to_menu(c);
        break;
    case UI_OFFER:
    case UI_OVERWRITE:
        if (!still_offered(c)) { printf("That offer is no longer available.\n"); to_menu(c); break; }
        if (!yes && !no) { ask(c, c->ui, "Please answer y or n: "); break; }
        if (c->ui == UI_OFFER && no) {
            xfer_reject(&c->xfers, c->incoming, "declined by recipient");
        } else if (c->ui == UI_OFFER && xfer_target_exists(&c->xfers, c->incoming)) {
            ask(c, UI_OVERWRITE,
                "That file exists. Overwrite it? (y = overwrite, n = keep both): ");
            break;
        } else {
            xfer_accept(&c->xfers, c->incoming, c->ui == UI_OVERWRITE && yes);
        }
        to_menu(c);
        break;
    }
    show_offer(c);
}

static void on_frame(struct client *c, const struct frame *f)
{
    if (xfer_handle(&c->xfers, f)) return;

    struct reader r;
    r_init(&r, f->payload, f->len);
    char name[MAX_NAME_LEN + 1], text[MAX_TEXT_LEN + 1];

    switch (f->type) {
    case MSG_TEXT: {
        r_str(&r, name, sizeof(name));
        int private = r_u8(&r);
        r_str(&r, text, sizeof(text));
        if (!r_done(&r)) break;
        sanitize_text(name);
        sanitize_text(text);
        printf("\n>> [%s%s] %s\n", name, private ? ", private" : "", text);
        break;
    }
    case MSG_USERS:
        printf("\nOnline:");
        while (r.left && !r.bad) {
            r_str(&r, name, sizeof(name));
            sanitize_text(name);
            printf(" %s", name);
        }
        printf("\n");
        if (c->ui == UI_MENU) show_menu();
        break;
    case MSG_PING:
        conn_send(&c->conn, MSG_PONG, c->session, NULL, 0);
        break;
    case MSG_DISCONNECT:
    case MSG_ERROR:
        r_str(&r, text, MAX_REASON_LEN + 1);
        sanitize_text(text);
        printf("\n%s: %s\n", f->type == MSG_ERROR ? "Server error" : "Disconnected by server", text);
        if (f->type == MSG_DISCONNECT) c->quit = 1;
        break;
    default:
        break;
    }
    fflush(stdout);
}

/* One round of network I/O, waiting at most `wait` ms. -1 if the link is gone. */
static int pump(struct client *c, int wait, int *keyboard)
{
    struct pollfd p[2] = {
        { .fd = c->conn.fd, .events = conn_events(&c->conn, 1) },
        { .fd = keyboard ? 0 : -1, .events = POLLIN },
    };
    if (sock_poll(p, 2, wait) < 0)
        return errno == EINTR ? 0 : -1;
    if (keyboard) *keyboard = (p[1].revents & (POLLIN | POLLHUP)) != 0;
    int eof = 0;
    if (p[0].revents) eof = conn_fill(&c->conn) < 0;
    if (conn_flush(&c->conn) < 0) eof = 1;
    return eof ? -1 : 0;
}

/* Wait for the next frame during login. Returns its length, or -1. */
static int wait_frame(struct client *c, struct frame *f)
{
    uint64_t end = now_ms() + CONNECT_TIMEOUT_MS;
    while (!g_stop && now_ms() < end) {
        int n = conn_peek(&c->conn, f);
        if (n) return n;
        if (pump(c, 100, NULL) < 0) {
            n = conn_peek(&c->conn, f);
            return n ? n : -1;
        }
    }
    return -1;
}

static sock_t tcp_connect(const char *host, int port)
{
    struct addrinfo hints = { .ai_family = AF_INET, .ai_socktype = SOCK_STREAM }, *res, *a;
    char service[16];
    snprintf(service, sizeof(service), "%d", port);
    int rc = getaddrinfo(host, service, &hints, &res);
    if (rc) {
        fprintf(stderr, "Cannot resolve %s: %s\n", host, gai_strerror(rc));
        return SOCK_INVALID;
    }
    sock_t fd = SOCK_INVALID;
    int err = 0;
    for (a = res; a; a = a->ai_next) {
        fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
        if (fd == SOCK_INVALID || sock_nonblock(fd) < 0) { err = errno; }
        else if (connect(fd, a->ai_addr, a->ai_addrlen) == 0) break;
        else if (!sock_would_block()) { err = errno; }
        else {
            struct pollfd p = { .fd = fd, .events = POLLOUT };
            socklen_t len = sizeof(err);
            if (sock_poll(&p, 1, CONNECT_TIMEOUT_MS) != 1) err = ETIMEDOUT;
            else if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) < 0) err = errno;
            if (!err) break;
        }
        if (fd != SOCK_INVALID) sock_close(fd);
        fd = SOCK_INVALID;
    }
    freeaddrinfo(res);
    if (fd == SOCK_INVALID)
        fprintf(stderr, "Connection to %s:%d failed: %s\n", host, port, strerror(err));
    return fd;
}

static int handshake(struct client *c)
{
    uint64_t end = now_ms() + CONNECT_TIMEOUT_MS;
    while (!g_stop && now_ms() < end) {
        int rc = conn_handshake(&c->conn);
        if (rc == 1) return 0;
        if (rc < 0) break;
        struct pollfd p = { .fd = c->conn.fd, .events = c->conn.hs_events };
        sock_poll(&p, 1, 100);
    }
    long v = SSL_get_verify_result(c->conn.ssl);
    if (v != X509_V_OK)
        fprintf(stderr, "Server certificate rejected: %s\n", X509_verify_cert_error_string(v));
    else
        fprintf(stderr, "TLS handshake failed (the server may be full or rate limiting).\n");
    return -1;
}

static int login(struct client *c, const char *user, const char *pass)
{
    struct frame f;
    uint8_t buf[256];
    struct writer w;
    int n;

    if (conn_send(&c->conn, MSG_HELLO, NULL, NULL, 0) < 0) return -1;
    if ((n = wait_frame(c, &f)) <= 0 || f.type != MSG_HELLO) goto lost;
    conn_consume(&c->conn, n);

    w_init(&w, buf, sizeof(buf));
    w_str(&w, user);
    w_str(&w, pass);
    int rc = w.bad ? -1 : conn_send(&c->conn, MSG_AUTH, NULL, buf, w.len);
    OPENSSL_cleanse(buf, sizeof(buf));
    if (rc < 0) return -1;
    if ((n = wait_frame(c, &f)) <= 0) goto lost;

    if (f.type == MSG_AUTH_OK) {
        struct reader r;
        r_init(&r, f.payload, f.len);
        r_str(&r, c->name, sizeof(c->name));
        memcpy(c->session, f.session, PROTO_SESSION_LEN);
        conn_consume(&c->conn, n);
        return 0;
    }
    if (f.type == MSG_AUTH_FAIL || f.type == MSG_DISCONNECT) {
        struct reader r;
        char why[MAX_REASON_LEN + 1];
        r_init(&r, f.payload, f.len);
        r_str(&r, why, sizeof(why));
        sanitize_text(why);
        fprintf(stderr, "Login failed: %s\n", why);
        return -1;
    }
lost:
    fprintf(stderr, "The server closed the connection during login.\n");
    return -1;
}

static void session_loop(struct client *c, int ping_interval)
{
    uint64_t next_ping = now_ms();
    char line[MAX_TEXT_LEN + 1];
    int lost = 0;
    show_menu();
    while (!c->quit && !g_stop) {
        struct frame f;
        int n;
        while ((n = conn_peek(&c->conn, &f)) > 0) {
            on_frame(c, &f);
            conn_consume(&c->conn, n);
        }
        if (n < 0) { printf("\nInvalid data from server.\n"); break; }
        if (c->quit || lost) break;
        show_offer(c);

        if (now_ms() >= next_ping) {
            conn_send(&c->conn, MSG_PING, c->session, NULL, 0);
            next_ping = now_ms() + (uint64_t)ping_interval * 1000;
        }
        xfer_pump(&c->xfers);

        int keyboard = 0;
        int busy = xfer_sending(&c->xfers) && !conn_pending(&c->conn);
        int wait = busy || SSL_pending(c->conn.ssl) > 0 ? 0 : 200;
        if (SSL_pending(c->conn.ssl) > 0) conn_fill(&c->conn);
        /* Parse what was read before acting on EOF: it may say why. */
        if (pump(c, wait, &keyboard) < 0) lost = 1;
        if (keyboard && input_fill() < 0) c->quit = 1;
        while (!c->quit && !lost && input_line(line, sizeof(line)))
            handle_line(c, line);
    }
    if (lost && !c->quit) printf("\nConnection lost.\n");
    if (!lost) {
        conn_send(&c->conn, MSG_DISCONNECT, c->session, NULL, 0);
        conn_flush(&c->conn);
    }
}

int client_run(const struct config *cfg)
{
    char user[MAX_NAME_LEN + 1], pass[MAX_PASSWORD_LEN + 1];
    if (prompt_line("Username: ", user, sizeof(user)) < 0 ||
        prompt_password("Password: ", pass, sizeof(pass)) < 0)
        return -1;

    int rc = -1;
    struct client *c = calloc(1, sizeof(*c));
    SSL_CTX *ctx = c ? tls_client_ctx(cfg->ca_file) : NULL;
    if (!ctx) goto out;

    printf("Connecting to %s:%d...\n", cfg->host, cfg->port);
    sock_t fd = tcp_connect(cfg->host, cfg->port);
    if (fd == SOCK_INVALID) goto out;
    if (conn_init(&c->conn, fd, ctx, 0) < 0) { sock_close(fd); goto out; }

    if (tls_expect_host(c->conn.ssl, cfg->host) == 0 && handshake(c) == 0 &&
        login(c, user, pass) == 0) {
        OPENSSL_cleanse(pass, sizeof(pass));
        printf("Connected securely (%s). Logged in as %s.\n",
               SSL_get_version(c->conn.ssl), c->name);
        c->xfers = (struct xfers){ .conn = &c->conn, .session = c->session,
                                   .dir = cfg->receive_dir, .max_size = cfg->max_file_size };
        session_loop(c, cfg->ping_interval);
        xfer_abort_all(&c->xfers);
        printf("Disconnected.\n");
        rc = 0;
    }
    conn_free(&c->conn);
out:
    OPENSSL_cleanse(pass, sizeof(pass));
    SSL_CTX_free(ctx);
    free(c);
    return rc;
}
