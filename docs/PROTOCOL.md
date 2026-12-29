# SKP/1 wire protocol

Runs inside TLS over TCP. All integers are big-endian (network byte order).

## Frame

| Offset | Size | Field |
|---|---|---|
| 0 | 2 | magic `0x534B` |
| 2 | 1 | version `1` |
| 3 | 1 | message type |
| 4 | 4 | payload length, at most 32768 |
| 8 | 16 | session id (zero before login) |
| 24 | n | payload |

A TCP read may hold part of a frame or several; receivers buffer until `24 + n`
bytes are present. A wrong magic, version or length is fatal, because the stream
cannot be resynchronised.

`str` = u16 length followed by that many bytes, without NUL. Payloads must be
consumed exactly by their fields.

## Messages

| # | Type | Direction | Payload |
|---|---|---|---|
| 1 | HELLO | both | empty |
| 2 | AUTH | C to S | str user, str password |
| 3 | AUTH_OK | S to C | str user (header carries the new session id) |
| 4 | AUTH_FAIL | S to C | str reason |
| 5 | TEXT | C to S | str recipient (empty = all), str text (1-4096 bytes) |
| 5 | TEXT | S to C | str sender, u8 private, str text |
| 6 | USERS_REQ | C to S | empty |
| 7 | USERS | S to C | str name, repeated |
| 8 | FILE_OFFER | C to S | u32 ref, str recipient, u64 size, str name |
| 8 | FILE_OFFER | S to C | u32 id, str sender, u64 size, str name |
| 9 | FILE_PENDING | S to C | u32 ref, u32 id (0 = refused), str reason |
| 10 | FILE_ACCEPT | relayed | u32 id |
| 11 | FILE_REJECT | relayed | u32 id, str reason |
| 12 | FILE_DATA | relayed | u32 id, 1-16384 bytes |
| 13 | FILE_COMPLETE | relayed | u32 id, 32-byte SHA-256 |
| 14 | FILE_RESULT | relayed | u32 id, u8 ok, str message |
| 15 | FILE_CANCEL | both | u32 id, str reason |
| 16 | PING | both | empty |
| 17 | PONG | both | empty |
| 18 | DISCONNECT | both | str reason (empty payload from client) |
| 19 | ERROR | S to C | str reason |

## Sequence

    TLS handshake (server authenticated by certificate)
    HELLO -> / <- HELLO
    AUTH  -> / <- AUTH_OK or AUTH_FAIL       (client authenticated by password)
    ... messages, carrying the session id ...

File transfer (the server assigns `id` and checks who may send each message):

    sender             server              recipient
    FILE_OFFER   ->                  ->    FILE_OFFER
                 <-    FILE_PENDING
                 <-                  <-    FILE_ACCEPT (or FILE_REJECT)
    FILE_DATA... ->                  ->
    FILE_COMPLETE->                  ->    verify size and hash
                 <-                  <-    FILE_RESULT

## Errors and limits

- Before login only HELLO, AUTH, PING and DISCONNECT are accepted.
- Unsupported or out-of-place messages earn ERROR; three strikes disconnect.
- A wrong session id, an invalid header or exceeding the rate limit disconnects
  immediately. FILE_DATA is exempt from the rate limit, being bounded by the
  declared size and backpressure.
- Clients send PING every 10 s. Silence beyond `heartbeat_timeout` disconnects;
  `idle_timeout` counts only non-heartbeat activity.
