#ifndef TLG_ASSETS_H
#define TLG_ASSETS_H

#include <stddef.h>

typedef struct {
    const char *path;
    const char *mime;
    const unsigned char *data;
    unsigned len;
} page_asset;

extern const page_asset g_page_assets[];
extern const int g_page_assets_count;

extern const unsigned char tlg_icon0_png[];
extern const unsigned int tlg_icon0_png_len;

#endif
