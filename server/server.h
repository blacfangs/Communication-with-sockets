#ifndef SERVER_H
#define SERVER_H

#include "config.h"

/* Serve until SIGINT/SIGTERM. Returns 0 on clean shutdown. */
int server_run(const struct config *cfg);

#endif
