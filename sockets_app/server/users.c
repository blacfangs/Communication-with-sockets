#include "users.h"
#include "protocol.h"
#include "util.h"

#include <fcntl.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define SALT_LEN 16
#define HASH_LEN 32
#define LINE_LEN 160

static int derive(const char *pw, const uint8_t *salt, uint8_t *out)
{
    /* scrypt N=2^14, r=8, p=1: about 16 MB per check */
    return EVP_PBE_scrypt(pw, strlen(pw), salt, SALT_LEN, 1 << 14, 8, 1,
                          64u << 20, out, HASH_LEN) == 1 ? 0 : -1;
}

static void to_hex(const uint8_t *p, size_t n, char *out)
{
    for (size_t i = 0; i < n; i++)
        snprintf(out + 2 * i, 3, "%02x", p[i]);
}

static int from_hex(const char *s, uint8_t *out, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

/* Find `name`; fills salt and hash when found. */
static int lookup(const char *path, const char *name, uint8_t *salt, uint8_t *hash)
{
    FILE *fp = fopen(path, "r");
    if (!fp) return 0;
    char line[LINE_LEN];
    size_t n = strlen(name);
    int found = 0;
    while (!found && fgets(line, sizeof(line), fp)) {
        if (strncmp(line, name, n) || line[n] != ':') continue;
        const char *s = line + n + 1;
        if (strlen(s) < 2 * SALT_LEN + 1 + 2 * HASH_LEN || s[2 * SALT_LEN] != ':') continue;
        found = from_hex(s, salt, SALT_LEN) == 0 &&
                from_hex(s + 2 * SALT_LEN + 1, hash, HASH_LEN) == 0;
    }
    fclose(fp);
    return found;
}

int users_add(const char *path, const char *name, const char *password)
{
    uint8_t salt[SALT_LEN], hash[HASH_LEN], old[HASH_LEN];
    char salt_hex[2 * SALT_LEN + 1], hash_hex[2 * HASH_LEN + 1];

    if (!name_is_valid(name)) {
        fprintf(stderr, "Names are 1-%d letters, digits, '_' or '-'.\n", MAX_NAME_LEN);
        return -1;
    }
    if (strlen(password) < 8 || strlen(password) > MAX_PASSWORD_LEN) {
        fprintf(stderr, "Password must be 8-%d characters.\n", MAX_PASSWORD_LEN);
        return -1;
    }
    if (lookup(path, name, salt, old)) {
        fprintf(stderr, "User already exists (edit %s to remove it).\n", path);
        return -1;
    }
    if (RAND_bytes(salt, SALT_LEN) != 1 || derive(password, salt, hash) < 0)
        return -1;
    to_hex(salt, SALT_LEN, salt_hex);
    to_hex(hash, HASH_LEN, hash_hex);

    int fd = open(path, O_WRONLY | O_APPEND | O_CREAT, 0600);
    if (fd < 0) { perror(path); return -1; }
    int ok = dprintf(fd, "%s:%s:%s\n", name, salt_hex, hash_hex) > 0;
    if (close(fd) != 0) ok = 0;
    return ok ? 0 : -1;
}

int users_verify(const char *path, const char *name, const char *password)
{
    uint8_t salt[SALT_LEN] = {0}, want[HASH_LEN] = {0}, got[HASH_LEN];
    int found = name_is_valid(name) && lookup(path, name, salt, want);
    /* Derive even for unknown users so timing does not reveal valid names. */
    if (derive(password, salt, got) < 0)
        return 0;
    return (CRYPTO_memcmp(got, want, HASH_LEN) == 0) & found;
}
