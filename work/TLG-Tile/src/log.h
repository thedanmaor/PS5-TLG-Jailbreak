#ifndef TLG_LOG_H
#define TLG_LOG_H

void tlg_log_init(void);
void tlg_log_write(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

#endif
