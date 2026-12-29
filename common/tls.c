#include "tls.h"
#include "platform.h"

#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <stdio.h>

static SSL_CTX *new_ctx(const SSL_METHOD *method)
{
    SSL_CTX *ctx = SSL_CTX_new(method);
    if (ctx) {
        SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
        SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE |
                              SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    }
    return ctx;
}

static SSL_CTX *fail(SSL_CTX *ctx, const char *what, const char *path)
{
    fprintf(stderr, "TLS: cannot load %s '%s' (run scripts/gen_certs.sh?)\n", what, path);
    ERR_print_errors_fp(stderr);
    SSL_CTX_free(ctx);
    return NULL;
}

SSL_CTX *tls_server_ctx(const char *cert, const char *key)
{
    SSL_CTX *ctx = new_ctx(TLS_server_method());
    if (!ctx)
        return NULL;
    if (SSL_CTX_use_certificate_chain_file(ctx, cert) != 1)
        return fail(ctx, "certificate", cert);
    if (SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1)
        return fail(ctx, "private key", key);
    return ctx;
}

SSL_CTX *tls_client_ctx(const char *ca_file)
{
    SSL_CTX *ctx = new_ctx(TLS_client_method());
    if (!ctx)
        return NULL;
    if (SSL_CTX_load_verify_locations(ctx, ca_file, NULL) != 1)
        return fail(ctx, "CA certificate", ca_file);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    return ctx;
}

int tls_expect_host(SSL *ssl, const char *host)
{
    struct in_addr ip;
    if (inet_pton(AF_INET, host, &ip) == 1)
        return X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), host) == 1 ? 0 : -1;
    if (SSL_set1_host(ssl, host) != 1 || SSL_set_tlsext_host_name(ssl, host) != 1)
        return -1;
    return 0;
}
