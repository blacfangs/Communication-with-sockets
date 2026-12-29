/* State shared between the server's connection loop and its file relay. */
#ifndef SERVER_INTERNAL_H
#define SERVER_INTERNAL_H

#include <openssl/evp.h>
#include "config.h"
#include "conn.h"
#include "ratelimit.h"

#define HIGH_WATER   (256u * 1024u)
#define MAX_STRIKES  3

enum client_state { ST_HELLO, ST_AUTH, ST_READY };

struct client {
    struct conn conn;
    enum client_state state;
    char name[MAX_NAME_LEN + 1];
    char addr[INET_ADDRSTRLEN];
    uint32_t ip;
    uint8_t session[PROTO_SESSION_LEN];
    struct bucket bucket;
    uint64_t connected, last_rx, last_active, close_deadline;
    int strikes, auth_tries;
    int stray;            /* transfer frames that matched no transfer */
    int closing;          /* flush the DISCONNECT, then drop */
    int dead;             /* drop now */
};

struct transfer {
    uint32_t id;          /* 0 = free slot */
    struct client *from, *to;
    uint64_t size, relayed, touched;
    int accepted, completed;
};

struct server {
    const struct config *cfg;
    SSL_CTX *ctx;
    struct client **clients;   /* cfg->max_clients slots */
    struct transfer *transfers;
    uint32_t next_id;
    struct ip_table ips;
};

void srv_send(struct client *c, uint8_t type, const void *p, size_t len);
void srv_kick(struct client *c, const char *reason);
void srv_strike(struct client *c, const char *reason);
void srv_error(struct client *c, const char *reason);
struct client *srv_find(struct server *s, const char *name);

void relay_handle(struct server *s, struct client *c, const struct frame *f);
void relay_drop_client(struct server *s, struct client *c);
void relay_expire(struct server *s, uint64_t now);
int relay_paused(const struct server *s, const struct client *c);

#endif
