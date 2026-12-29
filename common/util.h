#ifndef UTIL_H
#define UTIL_H

#include <signal.h>
#include <stddef.h>
#include <stdint.h>

extern volatile sig_atomic_t g_stop;   /* set by SIGINT/SIGTERM */

uint64_t now_ms(void);
void sanitize_text(char *s);                    /* strip terminal control codes */
int name_is_valid(const char *s);               /* usernames */
int filename_is_safe(const char *s);            /* a bare, portable file name */
void format_size(uint64_t n, char out[32]);
void copy_str(char *dst, size_t cap, const char *src);

/* Line input on fd 0 without stdio buffering, so it can be mixed with poll(). */
int input_fill(void);                           /* one read(); -1 on EOF */
int input_line(char *out, size_t cap);          /* 1 if a full line was copied */
int prompt_line(const char *prompt, char *out, size_t cap);  /* blocking; -1 on EOF */
int prompt_password(const char *prompt, char *out, size_t cap);

#endif
