#ifndef RATELIMIT_H
#define RATELIMIT_H

#include <stdint.h>

struct bucket { double tokens; uint64_t last; };
int bucket_take(struct bucket *b, int rate, int burst, uint64_t now); /* 1 = allowed */

#define IP_SLOTS 256
struct ip_entry {
    uint32_t ip;
    uint64_t conn_window, fail_window, last;
    int conns, fails;
};
struct ip_table { struct ip_entry e[IP_SLOTS]; };

/* Per-address limits on new connections and failed logins. */
int ip_allow_connect(struct ip_table *t, uint32_t ip, int per_10s, int max_fails, uint64_t now);
void ip_auth_failed(struct ip_table *t, uint32_t ip, uint64_t now);

#endif
