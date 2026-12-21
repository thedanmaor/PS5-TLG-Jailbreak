#include "util.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static int buf_reserve(tlg_buf *b, size_t extra)
{
    if (b->failed)
        return -1;
    if (b->len + extra + 1 <= b->cap)
        return 0;

    size_t want = b->cap ? b->cap : 128;
    while (want < b->len + extra + 1) {
        if (want > (size_t)-1 / 2) {
            b->failed = 1;
            return -1;
        }
        want *= 2;
    }
    char *grown = realloc(b->bytes, want);
    if (!grown) {
        b->failed = 1;
        return -1;
    }
    b->bytes = grown;
    b->cap = want;
    return 0;
}

void tlg_buf_init(tlg_buf *b)
{
    b->bytes = NULL;
    b->len = 0;
    b->cap = 0;
    b->failed = 0;
}

void tlg_buf_free(tlg_buf *b)
{
    free(b->bytes);
    b->bytes = NULL;
    b->len = 0;
    b->cap = 0;
    b->failed = 0;
}

void tlg_buf_push(tlg_buf *b, const void *src, size_t n)
{
    if (n == 0)
        return;
    if (buf_reserve(b, n) != 0)
        return;
    memcpy(b->bytes + b->len, src, n);
    b->len += n;
    b->bytes[b->len] = '\0';
}

void tlg_buf_puts(tlg_buf *b, const char *s)
{
    tlg_buf_push(b, s, strlen(s));
}

void tlg_buf_putc(tlg_buf *b, char c)
{
    tlg_buf_push(b, &c, 1);
}

void tlg_buf_printf(tlg_buf *b, const char *fmt, ...)
{
    va_list ap;
    va_list probe;
    va_start(ap, fmt);
    va_copy(probe, ap);
    int n = vsnprintf(NULL, 0, fmt, probe);
    va_end(probe);
    if (n < 0) {
        va_end(ap);
        return;
    }
    if (buf_reserve(b, (size_t)n) != 0) {
        va_end(ap);
        return;
    }
    vsnprintf(b->bytes + b->len, (size_t)n + 1, fmt, ap);
    b->len += (size_t)n;
    va_end(ap);
}

static int nibble(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

int tlg_decode_component(char *dst, size_t cap, const char *src, size_t n)
{
    if (!cap)
        return -1;
    size_t out = 0;
    for (size_t i = 0; i < n; i++) {
        char c = src[i];
        if (c == '%' && i + 2 < n) {
            int hi = nibble(src[i + 1]);
            int lo = nibble(src[i + 2]);
            if (hi >= 0 && lo >= 0) {
                c = (char)((hi << 4) | lo);
                i += 2;
            }
        } else if (c == '+') {
            c = ' ';
        }
        if (out + 1 >= cap)
            return -1;
        dst[out++] = c;
    }
    dst[out] = '\0';
    return (int)out;
}

int tlg_query_param(const char *query, const char *key, char *out, size_t cap)
{
    if (!query || !key || !cap)
        return -1;
    size_t key_len = strlen(key);
    const char *cursor = query;

    while (*cursor) {
        const char *amp = strchr(cursor, '&');
        size_t span = amp ? (size_t)(amp - cursor) : strlen(cursor);
        if (span > key_len && cursor[key_len] == '=' &&
            memcmp(cursor, key, key_len) == 0) {
            const char *value = cursor + key_len + 1;
            size_t value_len = span - key_len - 1;
            if (tlg_decode_component(out, cap, value, value_len) < 0) {
                out[0] = '\0';
                return -1;
            }
            return 0;
        }
        if (!amp)
            break;
        cursor = amp + 1;
    }
    out[0] = '\0';
    return -1;
}

int tlg_make_dirs(const char *path, mode_t mode)
{
    char scratch[TLG_MAX_PATH];
    tlg_copy_str(scratch, sizeof(scratch), path);
    size_t len = strlen(scratch);
    while (len > 1 && scratch[len - 1] == '/')
        scratch[--len] = '\0';
    if (!len)
        return -1;

    for (size_t i = 1; i <= len; i++) {
        if (scratch[i] != '/' && scratch[i] != '\0')
            continue;
        char saved = scratch[i];
        scratch[i] = '\0';
        if (mkdir(scratch, mode) != 0 && errno != EEXIST)
            return -1;
        scratch[i] = saved;
    }
    return tlg_is_dir(path) ? 0 : -1;
}

int tlg_is_dir(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0)
        return 0;
    return S_ISDIR(st.st_mode) ? 1 : 0;
}

int tlg_is_file(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0)
        return 0;
    return S_ISREG(st.st_mode) ? 1 : 0;
}

static int write_everything(int fd, const unsigned char *ptr, size_t left)
{
    while (left) {
        ssize_t rc = write(fd, ptr, left);
        if (rc < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (rc == 0)
            return -1;
        ptr += (size_t)rc;
        left -= (size_t)rc;
    }
    return 0;
}

static void sync_directory(const char *file_path)
{
    char dir[TLG_MAX_PATH];
    tlg_copy_str(dir, sizeof(dir), file_path);
    char *slash = strrchr(dir, '/');
    if (!slash)
        tlg_copy_str(dir, sizeof(dir), ".");
    else if (slash == dir)
        dir[1] = '\0';
    else
        *slash = '\0';

    int fd = open(dir, O_RDONLY | O_DIRECTORY);
    if (fd >= 0) {
        (void)fsync(fd);
        close(fd);
    }
}

static int temp_path_for(const char *final_path, char *out, size_t cap)
{
    static const char hex[] = "0123456789abcdef";
    unsigned char noise[8];
    char token[17];
    arc4random_buf(noise, sizeof(noise));
    for (size_t i = 0; i < sizeof(noise); i++) {
        token[i * 2] = hex[noise[i] >> 4];
        token[i * 2 + 1] = hex[noise[i] & 0x0f];
    }
    token[16] = '\0';

    const char *slash = strrchr(final_path, '/');
    int n;
    if (slash)
        n = snprintf(out, cap, "%.*s/.tlg-%s.tmp", (int)(slash - final_path), final_path, token);
    else
        n = snprintf(out, cap, ".tlg-%s.tmp", token);
    return n > 0 && (size_t)n < cap ? 0 : -1;
}

int tlg_write_atomic(const char *path, const void *data, size_t len, mode_t mode)
{
    char temp[TLG_MAX_PATH];
    if (temp_path_for(path, temp, sizeof(temp)) != 0)
        return -1;

    int fd = open(temp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode);
    if (fd < 0)
        return -1;

    int result = write_everything(fd, (const unsigned char *)data, len);
    if (result == 0)
        result = fsync(fd);
    if (close(fd) != 0)
        result = -1;
    if (result == 0)
        result = chmod(temp, mode);
    if (result == 0)
        result = rename(temp, path);
    if (result != 0) {
        unlink(temp);
        return -1;
    }
    sync_directory(path);
    return 0;
}

int64_t tlg_monotonic_ms(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return (int64_t)time(NULL) * 1000;
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

void tlg_delay_ms(unsigned ms)
{
    struct timespec pause;
    pause.tv_sec = ms / 1000;
    pause.tv_nsec = (long)(ms % 1000) * 1000000L;
    while (nanosleep(&pause, &pause) != 0 && errno == EINTR) {
    }
}

int tlg_spawn(pthread_t *joinable, void *(*entry)(void *), void *arg)
{
    pthread_attr_t attr;
    if (pthread_attr_init(&attr) != 0)
        return -1;
    pthread_attr_setstacksize(&attr, TLG_SMALL_STACK);
    pthread_t id;
    pthread_t *target = joinable ? joinable : &id;
    if (!joinable)
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    int rc = pthread_create(target, &attr, entry, arg);
    pthread_attr_destroy(&attr);
    return rc;
}

void tlg_copy_str(char *dst, size_t cap, const char *src)
{
    if (!cap)
        return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= cap)
        len = cap - 1;
    memcpy(dst, src, len);
    dst[len] = '\0';
}

int tlg_valid_title_id(const char *s)
{
    if (!s || strlen(s) != 9)
        return 0;
    for (int i = 0; i < 4; i++) {
        if (s[i] < 'A' || s[i] > 'Z')
            return 0;
    }
    for (int i = 4; i < 9; i++) {
        if (s[i] < '0' || s[i] > '9')
            return 0;
    }
    return 1;
}
