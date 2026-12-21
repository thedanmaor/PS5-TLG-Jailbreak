/* TLG's Jailbreak standalone Home-screen tile installer.
 *
 * Prepares the TLGJ14101 tile files, registers the tile with the system
 * AppInstUtil service, fixes browser cache file ownership, serves the
 * embedded offline page briefly on 127.0.0.1:18193, seeds the browser
 * AppCache, writes /data/TLG-Tile/ready, and exits.
 */
#include "assets.h"
#include "http.h"
#include "log.h"
#include "tile.h"
#include "tlg.h"
#include "util.h"

#include <errno.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define CACHE_WAIT_MS 90000

static char g_nonce[96] = "none";

static void clean_nonce(const char *raw)
{
    size_t out = 0;
    for (const char *p = raw; p && *p && out + 1 < sizeof(g_nonce); p++) {
        char c = *p;
        int safe = (c >= 'a' && c <= 'z') ||
                   (c >= 'A' && c <= 'Z') ||
                   (c >= '0' && c <= '9') ||
                   c == '-' || c == '_';
        if (safe)
            g_nonce[out++] = c;
    }
    if (out == 0)
        tlg_copy_str(g_nonce, sizeof(g_nonce), "none");
    else
        g_nonce[out] = '\0';
}

static void publish_ready(const char *status, const char *reason,
                          int registered, int cached, int bootstrapper)
{
    tlg_buf marker;
    tlg_buf_init(&marker);
    tlg_buf_printf(&marker,
                   "status=%s\n"
                   "version=%s\n"
                   "title_id=%s\n"
                   "port=%d\n"
                   "deeplink=%s\n"
                   "nonce=%s\n"
                   "registered=%d\n"
                   "cached=%d\n"
                   "bootstrapper=%d\n"
                   "updated=%lld\n"
                   "reason=%s\n",
                   status, TLG_VERSION, TLG_TITLE_ID, TLG_PORT, TLG_DEEPLINK,
                   g_nonce, registered ? 1 : 0, cached ? 1 : 0,
                   bootstrapper ? 1 : 0, (long long)time(NULL),
                   reason ? reason : "");
    if (marker.failed) {
        tlg_buf_free(&marker);
        return;
    }
    if (tlg_write_atomic(TLG_READY_PATH, marker.bytes, marker.len, 0644) != 0) {
        tlg_log_write("tile: failed to write %s (errno %d)", TLG_READY_PATH, errno);
    } else {
        tlg_log_write("tile: marker written status=%s cached=%d nonce=%s",
                      status, cached ? 1 : 0, g_nonce);
    }
    tlg_buf_free(&marker);
}

static int abort_with_error(const char *reason, int registered, int bootstrapper)
{
    tlg_log_write("tile: error: %s", reason);
    publish_ready("error", reason, registered, 0, bootstrapper);
    tile_notify("TLG's Jailbreak tile install failed");
    return 1;
}

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    syscall(SYS_thr_set_name, -1, "tlg-tile.elf");

    for (int i = 1; i < argc; i++) {
        if (strncmp(argv[i], "--nonce=", 8) == 0)
            clean_nonce(argv[i] + 8);
    }

    if (tlg_make_dirs(TLG_DATA_DIR, 0755) != 0) {
        fprintf(stderr, "tlg-tile: cannot create %s (errno %d)\n", TLG_DATA_DIR, errno);
        return 1;
    }
    tlg_log_init();
    unlink(TLG_READY_PATH);
    tlg_log_write("tile: installer starting version=%s nonce=%s", TLG_VERSION, g_nonce);

    int bootstrapper = tlg_is_file(TLG_BOOTSTRAPPER_PATH) ? 1 : 0;
    if (!bootstrapper)
        tlg_log_write("tile: note: %s is not present", TLG_BOOTSTRAPPER_PATH);

    if (tile_write_files() != 0)
        return abort_with_error("tile_write_failed", 0, bootstrapper);
    tlg_log_write("tile: wrote /user/app/%s/sce_sys/param.json + icon0.png", TLG_TITLE_ID);

    int rc = tile_register();
    if (rc != 0) {
        char reason[64];
        snprintf(reason, sizeof(reason), "tile_register_failed_0x%08x", (unsigned)rc);
        return abort_with_error(reason, 0, bootstrapper);
    }

    int registered = tile_files_present() ? 1 : 0;
    tlg_log_write("tile: registered %s (files=%d)", TLG_TITLE_ID, registered);

    tile_browser_cache_repair();

    if (http_start(TLG_PORT) != 0)
        return abort_with_error("http_bind_failed", registered, bootstrapper);

    char seed_url[160];
    snprintf(seed_url, sizeof(seed_url), "http://127.0.0.1:%d/seed.html?v=%s",
             TLG_PORT, TLG_VERSION);
    if (tile_open_browser(seed_url) != 0) {
        http_stop();
        return abort_with_error("browser_launch_failed", registered, bootstrapper);
    }

    tlg_log_write("tile: waiting up to %ds for WebBrowser AppCache marker...",
                  CACHE_WAIT_MS / 1000);
    int64_t deadline = tlg_monotonic_ms() + CACHE_WAIT_MS;
    while (!http_cache_seeded() && tlg_monotonic_ms() < deadline)
        tlg_delay_ms(100);

    int cached = http_cache_seeded();
    char reason[256] = "";
    if (!cached)
        http_fail_reason(reason, sizeof(reason));
    http_stop();

    if (!cached) {
        if (!reason[0])
            tlg_copy_str(reason, sizeof(reason), "cache_timeout");
        tlg_log_write("tile: cache seeding did not complete: %s", reason);
        publish_ready("timeout", reason, registered, 0, bootstrapper);
        tile_notify("TLG's Jailbreak tile saved, but offline cache did not confirm");
        return 1;
    }

    tlg_log_write("tile: ready; tile registered and offline cache saved");
    publish_ready("ready", "ok", registered, 1, bootstrapper);
    tile_notify("TLG's Jailbreak tile ready");
    return 0;
}
