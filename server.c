#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define PORT 8080
#define BUFFER_SIZE 4096
#define OUTPUT_FILE "received_file"

static int send_all(int sock, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(sock, p + sent, len - sent, 0);
        if (n <= 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

static int recv_all(int sock, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t received = 0;
    while (received < len) {
        ssize_t n = recv(sock, p + received, len - received, 0);
        if (n <= 0) return -1;
        received += (size_t)n;
    }
    return 0;
}

int main(void) {
    int server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) {
        perror("socket");
        return 1;
    }

    int opt = 1;
    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(PORT);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

    if (bind(server_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(server_fd);
        return 1;
    }

    if (listen(server_fd, 4) < 0) {
        perror("listen");
        close(server_fd);
        return 1;
    }

    printf("Server listening on 127.0.0.1:%d...\n", PORT);

    while (1) {
        int client_fd = accept(server_fd, NULL, NULL);
        if (client_fd < 0) {
            perror("accept");
            continue;
        }

        uint64_t net_size = 0;
        if (recv_all(client_fd, &net_size, sizeof(net_size)) < 0) {
            fprintf(stderr, "Failed to read file size header\n");
            close(client_fd);
            continue;
        }

        uint64_t file_size = be64toh(net_size);
        FILE *fp = fopen(OUTPUT_FILE, "wb");
        if (!fp) {
            perror("fopen");
            close(client_fd);
            continue;
        }

        uint8_t buf[BUFFER_SIZE];
        uint64_t remaining = file_size;
        int ok = 1;

        while (remaining > 0) {
            size_t to_read = remaining < sizeof(buf) ? (size_t)remaining : sizeof(buf);
            ssize_t n = recv(client_fd, buf, to_read, 0);
            if (n <= 0) {
                ok = 0;
                break;
            }
            if (fwrite(buf, 1, (size_t)n, fp) != (size_t)n) {
                perror("fwrite");
                ok = 0;
                break;
            }
            remaining -= (uint64_t)n;
        }

        fclose(fp);

        if (ok) {
            printf("Received %llu bytes -> %s\n",
                   (unsigned long long)file_size, OUTPUT_FILE);
            uint8_t ack = 1;
            send_all(client_fd, &ack, 1);
        } else {
            fprintf(stderr, "Transfer incomplete\n");
        }

        close(client_fd);
    }

    close(server_fd);
    return 0;
}
