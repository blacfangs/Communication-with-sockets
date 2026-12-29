#ifndef TLS_H
#define TLS_H

#include <openssl/ssl.h>

SSL_CTX *tls_server_ctx(const char *cert, const char *key);
SSL_CTX *tls_client_ctx(const char *ca_file);
/* Require the certificate to match the host name or IP the user typed. */
int tls_expect_host(SSL *ssl, const char *host);

#endif
