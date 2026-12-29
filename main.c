/* Entry point: menus and configuration. Usage: sockets_app [-c config_file] */
#include "client.h"
#include "config.h"
#include "platform.h"
#include "protocol.h"
#include "server.h"
#include "users.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Returns the chosen number, or -1 on end of input. */
static int choose(const char *menu, int max)
{
    char line[32];
    for (;;) {
        printf("\n%s\n", menu);
        if (prompt_line("Select an option: ", line, sizeof(line)) < 0) return -1;
        if (strlen(line) == 1 && line[0] >= '1' && line[0] <= '0' + max)
            return line[0] - '0';
        printf("Please enter a number from 1 to %d.\n", max);
    }
}

/* Prompt with a default that Enter keeps. */
static int ask_value(const char *label, char *value, size_t cap)
{
    char prompt[400], line[256];
    snprintf(prompt, sizeof(prompt), "%s [%s]: ", label, value);
    if (prompt_line(prompt, line, sizeof(line)) < 0 || strlen(line) >= cap) return -1;
    if (*line) copy_str(value, cap, line);
    return 0;
}

static int ask_port(int *port)
{
    char text[16], *end;
    for (;;) {
        snprintf(text, sizeof(text), "%d", *port);
        if (ask_value("Port", text, sizeof(text)) < 0) return -1;
        long v = strtol(text, &end, 10);
        if (!*end && v > 0 && v < 65536) { *port = (int)v; return 0; }
        printf("Ports are 1-65535.\n");
    }
}

static void start_server(struct config cfg)
{
    int mode = choose("Select server mode:\n\n1. Localhost\n2. LAN\n3. Custom configuration", 3);
    if (mode < 0) return;
    if (mode == 1) copy_str(cfg.bind_addr, sizeof(cfg.bind_addr), "127.0.0.1");
    if (mode == 2) copy_str(cfg.bind_addr, sizeof(cfg.bind_addr), "0.0.0.0");
    if (mode == 3 && ask_value("Bind address", cfg.bind_addr, sizeof(cfg.bind_addr)) < 0) return;
    if (ask_port(&cfg.port) < 0) return;
    if (mode == 2)
        printf("LAN mode: run 'hostname -I' for this machine's address, and allow "
               "TCP port %d through the firewall.\n", cfg.port);
    server_run(&cfg);
}

static void start_client(struct config cfg)
{
    int mode = choose("Select connection type:\n\n1. Localhost\n2. LAN\n3. Enter IP manually", 3);
    if (mode < 0) return;
    if (mode == 1) copy_str(cfg.host, sizeof(cfg.host), "127.0.0.1");
    else if (ask_value(mode == 2 ? "Server's LAN IP address" : "Server IP or host name",
                       cfg.host, sizeof(cfg.host)) < 0) return;
    if (ask_port(&cfg.port) < 0 ||
        ask_value("CA certificate", cfg.ca_file, sizeof(cfg.ca_file)) < 0 ||
        ask_value("Receive directory", cfg.receive_dir, sizeof(cfg.receive_dir)) < 0)
        return;
    client_run(&cfg);
}

static void add_user(const struct config *cfg)
{
    char name[64], pass[MAX_PASSWORD_LEN + 1], again[MAX_PASSWORD_LEN + 1];
    if (prompt_line("New username: ", name, sizeof(name)) < 0 ||
        prompt_password("Password (8+ characters): ", pass, sizeof(pass)) < 0 ||
        prompt_password("Repeat password: ", again, sizeof(again)) < 0)
        return;
    if (strcmp(pass, again)) printf("Passwords do not match.\n");
    else if (users_add(cfg->users_file, name, pass) == 0) printf("User '%s' added.\n", name);
}

int main(int argc, char **argv)
{
    struct config cfg;
    setvbuf(stdout, NULL, _IOLBF, 0);
    config_defaults(&cfg);
    const char *path = "config/app.conf";
    int required = 0;
    if (argc == 3 && !strcmp(argv[1], "-c")) { path = argv[2]; required = 1; }
    else if (argc != 1) {
        fprintf(stderr, "Usage: %s [-c config_file]\n", argv[0]);
        return 2;
    }
    if (config_load(&cfg, path, required) < 0 || net_init() < 0) return 1;

    for (;;) {
        g_stop = 0;
        int op = choose("========================================\n"
                        "        SOCKETRY - COMMUNICATION\n"
                        "========================================\n\n"
                        "1. Start as Server\n2. Start as Client\n"
                        "3. Add a user (server machine)\n4. Exit", 4);
        if (op < 0 || op == 4) break;
        if (op == 1) start_server(cfg);
        else if (op == 2) start_client(cfg);
        else add_user(&cfg);
    }
    net_cleanup();
    return 0;
}
