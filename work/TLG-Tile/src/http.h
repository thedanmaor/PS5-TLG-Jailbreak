#ifndef TLG_HTTP_H
#define TLG_HTTP_H

#include <stddef.h>

int http_start(int port);
void http_stop(void);
int http_cache_seeded(void);
void http_fail_reason(char *out, size_t cap);

#endif
