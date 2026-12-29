#include "ratelimit.h"
#include <string.h>

int bucket_take(struct bucket *b, int rate, int burst, uint64_t now)
{
    b->tokens += (double)(now - b->last) * rate / 1000.0;
    b->last = now;
    if (b->tokens > burst) b->tokens = burst;
    if (b->tokens < 1) return 0;
    b->tokens -= 1;
    return 1;
}

/* Fixed-size table: the least recently seen address is recycled when full. */
static struct ip_entry *find(struct ip_table *t, uint32_t ip, uint64_t now)
{
    struct ip_entry *oldest = &t->e[0];
    for (int i = 0; i < IP_SLOTS; i++) {
        if (t->e[i].last && t->e[i].ip == ip) {
            t->e[i].last = now;
            return &t->e[i];
        }
        if (t->e[i].last < oldest->last) oldest = &t->e[i];
    }
    memset(oldest, 0, sizeof(*oldest));
    oldest->ip = ip;
    oldest->last = oldest->conn_window = oldest->fail_window = now;
    return oldest;
}

static void roll(struct ip_entry *e, uint64_t now)
{
    if (now - e->conn_window >= 10000) { e->conn_window = now; e->conns = 0; }
    if (now - e->fail_window >= 60000) { e->fail_window = now; e->fails = 0; }
}

int ip_allow_connect(struct ip_table *t, uint32_t ip, int per_10s, int max_fails, uint64_t now)
{
    struct ip_entry *e = find(t, ip, now);
    roll(e, now);
    if (e->fails >= max_fails || e->conns >= per_10s) return 0;
    e->conns++;
    return 1;
}

void ip_auth_failed(struct ip_table *t, uint32_t ip, uint64_t now)
{
    struct ip_entry *e = find(t, ip, now);
    roll(e, now);
    if (e->fails++ == 0) e->fail_window = now;
}
