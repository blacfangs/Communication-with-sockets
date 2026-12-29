/* SKP/1: the application protocol carried inside TLS. See docs/PROTOCOL.md. */
#ifndef PROTOCOL_H
#define PROTOCOL_H

#include <stddef.h>
#include <stdint.h>

#define PROTO_MAGIC        0x534Bu   /* "SK" */
#define PROTO_VERSION      1
#define PROTO_HEADER_LEN   24
#define PROTO_MAX_PAYLOAD  32768u
#define PROTO_SESSION_LEN  16
#define PROTO_CHUNK        16384u    /* file bytes per FILE_DATA */

#define MAX_NAME_LEN       31
#define MAX_PASSWORD_LEN   128
#define MAX_TEXT_LEN       4096
#define MAX_FILENAME_LEN   200
#define MAX_REASON_LEN     200
#define SHA256_LEN         32

enum msg_type {
    MSG_HELLO = 1, MSG_AUTH, MSG_AUTH_OK, MSG_AUTH_FAIL,
    MSG_TEXT, MSG_USERS_REQ, MSG_USERS,
    MSG_FILE_OFFER, MSG_FILE_PENDING, MSG_FILE_ACCEPT, MSG_FILE_REJECT,
    MSG_FILE_DATA, MSG_FILE_COMPLETE, MSG_FILE_RESULT, MSG_FILE_CANCEL,
    MSG_PING, MSG_PONG, MSG_DISCONNECT, MSG_ERROR,
    MSG_TYPE_END
};

struct frame {
    uint8_t type;
    uint8_t session[PROTO_SESSION_LEN];
    const uint8_t *payload;
    uint32_t len;
};

/* Bounds-checked payload writer; any overflow latches `bad`. */
struct writer { uint8_t *buf; size_t cap, len; int bad; };
void w_init(struct writer *w, uint8_t *buf, size_t cap);
void w_u8(struct writer *w, uint8_t v);
void w_u32(struct writer *w, uint32_t v);
void w_u64(struct writer *w, uint64_t v);
void w_bytes(struct writer *w, const void *p, size_t n);
void w_str(struct writer *w, const char *s);

/* Bounds-checked payload reader; any short or invalid read latches `bad`. */
struct reader { const uint8_t *p; size_t left; int bad; };
void r_init(struct reader *r, const void *p, size_t n);
uint8_t r_u8(struct reader *r);
uint32_t r_u32(struct reader *r);
uint64_t r_u64(struct reader *r);
void r_bytes(struct reader *r, void *out, size_t n);
void r_str(struct reader *r, char *out, size_t cap);  /* rejects NUL and overlong */
int r_done(const struct reader *r);                   /* valid and fully consumed */

void proto_pack_header(uint8_t out[PROTO_HEADER_LEN], uint8_t type,
                       const uint8_t *session, uint32_t len);
/* Returns bytes consumed, 0 if more data is needed, -1 if the stream is invalid. */
int proto_parse(const uint8_t *buf, size_t n, struct frame *out);

#endif
