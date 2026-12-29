#include <arpa/inet.h>
#include <endian.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define SERVER_IP "127.0.0.1"
#define PORT 8080
#define BUFFER_SIZE 4096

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

int main(int argc, char *argv[]) {
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <file_path>\n", argv[0]);
        return 1;
    }

    const char *path = argv[1];
    struct stat st;
    if (stat(path, &st) < 0 || !S_ISREG(st.st_mode)) {
        perror("stat");
        return 1;
    }

    FILE *fp = fopen(path, "rb");
    if (!fp) {
        perror("fopen");
        return 1;
    }

    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        perror("socket");
        fclose(fp);
        return 1;
    }

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(PORT);
    inet_pton(AF_INET, SERVER_IP, &addr.sin_addr);

    if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("connect");
        close(sock);
        fclose(fp);
        return 1;
    }

    uint64_t file_size = (uint64_t)st.st_size;
    uint64_t net_size = htobe64(file_size);
    if (send_all(sock, &net_size, sizeof(net_size)) < 0) {
        perror("send header");
        close(sock);
        fclose(fp);
        return 1;
    }

    uint8_t buf[BUFFER_SIZE];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), fp)) > 0) {
        if (send_all(sock, buf, n) < 0) {
            perror("send body");
            close(sock);
            fclose(fp);
            return 1;
        }
    }

    uint8_t ack = 0;
    if (recv(sock, &ack, 1, 0) == 1 && ack == 1) {
        printf("Sent %llu bytes successfully.\n", (unsigned long long)file_size);
    } else {
        fprintf(stderr, "No confirmation received from server.\n");
    }

    close(sock);
    fclose(fp);
    return 0;
}
