#ifndef USERS_H
#define USERS_H

/* Password database: one "name:salt_hex:scrypt_hex" line per user. */
int users_add(const char *path, const char *name, const char *password);
int users_verify(const char *path, const char *name, const char *password); /* 1 = ok */

#endif
