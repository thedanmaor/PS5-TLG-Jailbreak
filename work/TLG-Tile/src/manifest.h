#ifndef TLG_MANIFEST_H
#define TLG_MANIFEST_H

#include "util.h"

int tlg_fw_from_ua(const char *ua, char *out, size_t cap);
void tlg_manifest_filter(const char *src, size_t len, const char *fw, tlg_buf *out);

#endif
