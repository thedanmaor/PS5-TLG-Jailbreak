#ifndef TLG_TILE_H
#define TLG_TILE_H

int tile_write_files(void);
int tile_register(void);
int tile_files_present(void);
void tile_browser_cache_repair(void);
int tile_open_browser(const char *url);
void tile_notify(const char *msg);

#endif
