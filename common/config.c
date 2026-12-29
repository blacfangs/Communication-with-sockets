#include "config.h"
#include "util.h"

#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void config_defaults(struct config *c)
{
    memset(c, 0, sizeof(*c));
    copy_str(c->bind_addr, sizeof(c->bind_addr), "127.0.0.1");
    copy_str(c->cert_file, sizeof(c->cert_file), "certs/server.crt");
    copy_str(c->key_file, sizeof(c->key_file), "certs/server.key");
    copy_str(c->users_file, sizeof(c->users_file), "config/users.db");
    copy_str(c->host, sizeof(c->host), "127.0.0.1");
    copy_str(c->ca_file, sizeof(c->ca_file), "certs/ca.crt");
    copy_str(c->receive_dir, sizeof(c->receive_dir), "received");
    c->port = 8443;
    c->max_clients = 16;
    c->max_unauth = 4;
    c->max_transfers = 16;
    c->max_transfers_per_user = 4;
    c->auth_timeout = 15;
    c->heartbeat_timeout = 45;
    c->idle_timeout = 600;
    c->offer_timeout = 60;
    c->stall_timeout = 60;
    c->msg_rate = 10;
    c->msg_burst = 20;
    c->conn_per_10s = 20;
    c->auth_fail_per_min = 5;
    c->ping_interval = 10;
    c->max_file_size = 4ULL << 30;
}

#define S(f) { #f, offsetof(struct config, f), sizeof(((struct config *)0)->f), 0, 0 }
#define I(f, lo, hi) { #f, offsetof(struct config, f), 0, lo, hi }

static const struct key { const char *name; size_t off, str_cap; long lo, hi; } keys[] = {
    S(bind_addr), S(cert_file), S(key_file), S(users_file),
    S(host), S(ca_file), S(receive_dir),
    I(port, 1, 65535), I(max_clients, 1, 1000), I(max_unauth, 1, 1000),
    I(max_transfers, 0, 1000), I(max_transfers_per_user, 0, 8),
    I(auth_timeout, 1, 600), I(heartbeat_timeout, 2, 86400), I(idle_timeout, 0, 86400),
    I(offer_timeout, 1, 3600), I(stall_timeout, 1, 3600),
    I(msg_rate, 1, 10000), I(msg_burst, 1, 10000),
    I(conn_per_10s, 1, 100000), I(auth_fail_per_min, 1, 100000),
    I(ping_interval, 1, 3600),
};

static int set_key(struct config *c, const char *k, const char *v)
{
    char *end;
    errno = 0;
    if (!strcmp(k, "max_file_size")) {
        unsigned long long n = strtoull(v, &end, 10);
        if (errno || *end || end == v || *v == '-') return -1;
        c->max_file_size = n;
        return 0;
    }
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
        if (strcmp(k, keys[i].name)) continue;
        char *field = (char *)c + keys[i].off;
        if (keys[i].str_cap) {
            if (!*v || strlen(v) >= keys[i].str_cap) return -1;
            copy_str(field, keys[i].str_cap, v);
            return 0;
        }
        long n = strtol(v, &end, 10);
        if (errno || *end || end == v || n < keys[i].lo || n > keys[i].hi) return -1;
        int iv = (int)n;
        memcpy(field, &iv, sizeof(iv));
        return 0;
    }
    return -1;
}

static char *trim(char *s)
{
    while (*s == ' ' || *s == '\t') s++;
    size_t n = strlen(s);
    while (n && strchr(" \t\r\n", s[n - 1])) s[--n] = '\0';
    return s;
}

int config_load(struct config *c, const char *path, int required)
{
    FILE *fp = fopen(path, "r");
    if (!fp) {
        if (!required && errno == ENOENT) return 0;
        perror(path);
        return -1;
    }
    char line[512];
    int lineno = 0, rc = 0;
    while (fgets(line, sizeof(line), fp)) {
        lineno++;
        char *s = trim(line);
        if (!*s || *s == '#') continue;
        char *eq = strchr(s, '=');
        if (eq) *eq = '\0';
        if (!eq || set_key(c, trim(s), trim(eq + 1)) < 0) {
            fprintf(stderr, "%s:%d: invalid setting\n", path, lineno);
            rc = -1;
            break;
        }
    }
    fclose(fp);
    return rc;
}
