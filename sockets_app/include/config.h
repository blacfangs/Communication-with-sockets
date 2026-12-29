#ifndef CONFIG_H
#define CONFIG_H

#include <stdint.h>

struct config {
    /* server */
    char bind_addr[64];
    char cert_file[256], key_file[256], users_file[256];
    int max_clients, max_unauth, max_transfers, max_transfers_per_user;
    int auth_timeout, heartbeat_timeout, idle_timeout;        /* seconds */
    int offer_timeout, stall_timeout;                         /* seconds */
    int msg_rate, msg_burst, conn_per_10s, auth_fail_per_min;
    /* client */
    char host[256], ca_file[256], receive_dir[256];
    int ping_interval;
    /* both */
    int port;
    uint64_t max_file_size;
};

void config_defaults(struct config *c);
/* Reads key=value lines. Returns 0, or -1 on a bad file; missing optional file is fine. */
int config_load(struct config *c, const char *path, int required);

#endif
