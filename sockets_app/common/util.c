#include "util.h"
#include "platform.h"
#include "protocol.h"

#include <ctype.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <termios.h>
#include <time.h>

volatile sig_atomic_t g_stop;

static void on_signal(int sig) { (void)sig; g_stop = 1; }

int net_init(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;          /* no SA_RESTART: interrupt blocking reads */
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);
    return 0;
}

void net_cleanup(void) {}

int sock_nonblock(sock_t s)
{
    int f = fcntl(s, F_GETFL, 0);
    return f < 0 ? -1 : fcntl(s, F_SETFL, f | O_NONBLOCK);
}

uint64_t now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000u + (uint64_t)t.tv_nsec / 1000000u;
}

void sanitize_text(char *s)
{
    unsigned char *p = (unsigned char *)s;
    for (; *p; p++) {
        if (*p < 0x20 || *p == 0x7f) {
            *p = '?';
        } else if (*p == 0xc2 && p[1] >= 0x80 && p[1] <= 0x9f) {  /* UTF-8 C1 */
            p[0] = '?';
            p[1] = '?';
        }
    }
}

int name_is_valid(const char *s)
{
    size_t n = strlen(s);
    if (n == 0 || n > MAX_NAME_LEN)
        return 0;
    for (size_t i = 0; i < n; i++)
        if (!isalnum((unsigned char)s[i]) && s[i] != '_' && s[i] != '-')
            return 0;
    return 1;
}

int filename_is_safe(const char *s)
{
    size_t n = strlen(s);
    if (n == 0 || n > MAX_FILENAME_LEN || s[0] == '.')   /* also "." and ".." */
        return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c == 0x7f || strchr("/\\:*?\"<>|", c) ||
            (c == 0xc2 && (unsigned char)s[i + 1] >= 0x80 && (unsigned char)s[i + 1] <= 0x9f))
            return 0;
    }
    return 1;
}

void format_size(uint64_t n, char out[32])
{
    static const char *unit[] = { "B", "KB", "MB", "GB", "TB" };
    double v = (double)n;
    int u = 0;
    while (v >= 1024 && u < 4) { v /= 1024; u++; }
    snprintf(out, 32, u ? "%.1f %s" : "%.0f %s", v, unit[u]);
}

void copy_str(char *dst, size_t cap, const char *src)
{
    snprintf(dst, cap, "%s", src);
}

static char in_buf[MAX_TEXT_LEN + 2];
static size_t in_len;
static int in_eof, in_overflow;

int input_fill(void)
{
    if (in_len == sizeof(in_buf)) {       /* overlong line: discard it all */
        in_len = 0;
        in_overflow = 1;
    }
    ssize_t n = read(0, in_buf + in_len, sizeof(in_buf) - in_len);
    if (n > 0) { in_len += (size_t)n; return 0; }
    if (n < 0 && errno == EINTR) return 0;
    in_eof = 1;
    return -1;
}

int input_line(char *out, size_t cap)
{
    char *nl = memchr(in_buf, '\n', in_len);
    if (!nl)
        return 0;
    size_t n = (size_t)(nl - in_buf), used = n + 1;
    if (n && in_buf[n - 1] == '\r')
        n--;
    if (in_overflow || n >= cap) {
        printf("(input too long, ignored)\n");
        n = 0;
        in_overflow = 0;
    }
    memcpy(out, in_buf, n);
    out[n] = '\0';
    memmove(in_buf, in_buf + used, in_len - used);
    in_len -= used;
    return 1;
}

int prompt_line(const char *prompt, char *out, size_t cap)
{
    printf("%s", prompt);
    fflush(stdout);
    while (!input_line(out, cap))
        if (g_stop || in_eof || input_fill() < 0)
            return -1;
    return 0;
}

int prompt_password(const char *prompt, char *out, size_t cap)
{
    struct termios old, quiet;
    int tty = tcgetattr(0, &old) == 0;
    if (tty) {
        quiet = old;
        quiet.c_lflag &= ~(tcflag_t)ECHO;
        tcsetattr(0, TCSANOW, &quiet);
    }
    int rc = prompt_line(prompt, out, cap);
    if (tty) {
        tcsetattr(0, TCSANOW, &old);
        printf("\n");
    }
    return rc;
}
