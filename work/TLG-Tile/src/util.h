#ifndef TLG_UTIL_H
#define TLG_UTIL_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <pthread.h>

#define TLG_MAX_PATH 1024
#define TLG_SMALL_STACK (256U * 1024U)

/* Growable byte buffer. Always kept NUL terminated once data is added. */
typedef struct {
    char *bytes;
    size_t len;
    size_t cap;
    int failed;
} tlg_buf;

void tlg_buf_init(tlg_buf *b);
void tlg_buf_free(tlg_buf *b);
void tlg_buf_push(tlg_buf *b, const void *src, size_t n);
void tlg_buf_puts(tlg_buf *b, const char *s);
void tlg_buf_putc(tlg_buf *b, char c);
void tlg_buf_printf(tlg_buf *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

int tlg_make_dirs(const char *path, mode_t mode);
int tlg_is_dir(const char *path);
int tlg_is_file(const char *path);
int tlg_write_atomic(const char *path, const void *data, size_t len, mode_t mode);

int64_t tlg_monotonic_ms(void);
void tlg_delay_ms(unsigned ms);

int tlg_decode_component(char *dst, size_t cap, const char *src, size_t n);
int tlg_query_param(const char *query, const char *key, char *out, size_t cap);

int tlg_spawn(pthread_t *joinable, void *(*entry)(void *), void *arg);
void tlg_copy_str(char *dst, size_t cap, const char *src);
int tlg_valid_title_id(const char *s);

#endif
