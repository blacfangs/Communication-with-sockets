/* Socket portability shim. Only the Linux/POSIX branch is built and tested;
 * the Winsock branch is a starting point for a future port. */
#ifndef PLATFORM_H
#define PLATFORM_H

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET sock_t;
#define SOCK_INVALID INVALID_SOCKET
#define sock_close closesocket
#define sock_poll WSAPoll
#define sock_would_block() (WSAGetLastError() == WSAEWOULDBLOCK)
#else
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int sock_t;
#define SOCK_INVALID (-1)
#define sock_close close
#define sock_poll poll
#define sock_would_block() (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINPROGRESS)
#endif

int net_init(void);      /* WSAStartup, or SIGPIPE/SIGINT setup */
void net_cleanup(void);
int sock_nonblock(sock_t s);

#endif
