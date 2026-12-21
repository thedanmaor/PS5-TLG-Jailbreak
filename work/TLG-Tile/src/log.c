#include "log.h"
#include "tlg.h"

#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

void tlg_log_init(void)
{
}

void tlg_log_write(const char *fmt, ...)
{
    char message[896];
    char record[1024];
    va_list args;

    va_start(args, fmt);
    int got = vsnprintf(message, sizeof(message), fmt, args);
    va_end(args);
    if (got < 0)
        return;

    int total = snprintf(record, sizeof(record), "%lld tlg-tile: %s\n",
                         (long long)time(NULL), message);
    if (total <= 0)
        return;
    if ((size_t)total >= sizeof(record))
        total = (int)sizeof(record) - 1;

    (void)write(STDERR_FILENO, record, (size_t)total);

    int fd = open(TLG_LOG_PATH, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd >= 0) {
        ssize_t n = write(fd, record, (size_t)total);
        (void)n;
        close(fd);
    }
}
