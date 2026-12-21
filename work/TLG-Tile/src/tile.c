#include "tile.h"
#include "assets.h"
#include "log.h"
#include "tlg.h"
#include "util.h"

#include <dirent.h>
#include <errno.h>
#include <pthread.h>
#include <ps5/kernel.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    char reserved[45];
    char text[3075];
} notification_packet;

int sceKernelSendNotificationRequest(int, notification_packet *, size_t, int);
int sceAppInstUtilInitialize(void);
int sceAppInstUtilAppUnInstall(const char *);
int sceAppInstUtilAppInstallAll(void *);

static intptr_t resolve_sprx_symbol(const char *sprx, const char *nid, const char *symbol)
{
    uint32_t handle = 0;
    if (kernel_dynlib_handle(-1, sprx, &handle) != 0)
        return 0;
    intptr_t address = 0;
    if (nid)
        address = kernel_dynlib_resolve(-1, handle, nid);
    if (!address && symbol)
        address = kernel_dynlib_dlsym(-1, handle, symbol);
    return address;
}

typedef int (*install_dir_callback)(const char *, const char *, void *);

static int install_title_directory(const char *title_id, const char *directory)
{
    install_dir_callback fn = (install_dir_callback)(uintptr_t)resolve_sprx_symbol(
        "libSceAppInstUtil.sprx", "Wudg3Xe3heE", "sceAppInstUtilAppInstallTitleDir");
    if (fn)
        return fn(title_id, directory, NULL);
    return sceAppInstUtilAppInstallAll(NULL);
}

enum {
    INSTALLER_UNINITIALIZED = 0,
    INSTALLER_STARTING = 1,
    INSTALLER_READY = 2,
};

#define INIT_TIMEOUT_MS 10000
#define CALL_TIMEOUT_MS 60000
#define SETTLE_DELAY_MS 200

static pthread_once_t g_sync_once = PTHREAD_ONCE_INIT;
static pthread_mutex_t g_state_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_state_cv;
static clockid_t g_state_clock = CLOCK_REALTIME;
static int g_sync_ok;
static int g_init_state = INSTALLER_UNINITIALIZED;
static int g_init_result;
static int g_job_active;
static int g_job_result;
static pthread_mutex_t g_api_mu = PTHREAD_MUTEX_INITIALIZER;

static void setup_condition(void)
{
    pthread_condattr_t attr;
    if (pthread_condattr_init(&attr) != 0)
        return;
    clockid_t clk = CLOCK_REALTIME;
    if (pthread_condattr_setclock(&attr, CLOCK_MONOTONIC) == 0)
        clk = CLOCK_MONOTONIC;
    if (pthread_cond_init(&g_state_cv, &attr) == 0) {
        g_state_clock = clk;
        g_sync_ok = 1;
    }
    pthread_condattr_destroy(&attr);
}

static void wait_until_locked(int64_t deadline)
{
    int64_t remaining = deadline - tlg_monotonic_ms();
    if (remaining <= 0)
        return;
    if (remaining > 3600000)
        remaining = 3600000;

    struct timespec ts;
    clock_gettime(g_state_clock, &ts);
    ts.tv_sec += (time_t)(remaining / 1000);
    ts.tv_nsec += (long)(remaining % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec++;
        ts.tv_nsec -= 1000000000L;
    }
    pthread_cond_timedwait(&g_state_cv, &g_state_mu, &ts);
}

static void *initialize_worker(void *unused)
{
    (void)unused;
    int rc = sceAppInstUtilInitialize();
    pthread_mutex_lock(&g_state_mu);
    g_init_result = rc;
    g_init_state = (rc == 0) ? INSTALLER_READY : INSTALLER_UNINITIALIZED;
    pthread_cond_broadcast(&g_state_cv);
    pthread_mutex_unlock(&g_state_mu);
    return NULL;
}

static int ensure_installer_ready(void)
{
    pthread_once(&g_sync_once, setup_condition);
    if (!g_sync_ok)
        return -1;

    pthread_mutex_lock(&g_state_mu);
    if (g_init_state == INSTALLER_UNINITIALIZED) {
        g_init_state = INSTALLER_STARTING;
        if (tlg_spawn(NULL, initialize_worker, NULL) != 0) {
            g_init_state = INSTALLER_UNINITIALIZED;
            pthread_mutex_unlock(&g_state_mu);
            return -1;
        }
    }

    int64_t deadline = tlg_monotonic_ms() + INIT_TIMEOUT_MS;
    while (g_init_state == INSTALLER_STARTING) {
        if (tlg_monotonic_ms() >= deadline)
            break;
        wait_until_locked(deadline);
    }

    int result;
    if (g_init_state == INSTALLER_READY)
        result = 0;
    else if (g_init_state == INSTALLER_STARTING)
        result = -2;
    else
        result = g_init_result ? g_init_result : -1;
    pthread_mutex_unlock(&g_state_mu);
    return result;
}

typedef struct {
    char title[16];
    int install;
} appinst_job;

static void *job_worker(void *opaque)
{
    appinst_job *job = (appinst_job *)opaque;
    int rc = job->install
                 ? install_title_directory(job->title, "/user/app/")
                 : sceAppInstUtilAppUnInstall(job->title);
    free(job);
    tlg_delay_ms(SETTLE_DELAY_MS);

    pthread_mutex_lock(&g_state_mu);
    g_job_result = rc;
    g_job_active = 0;
    pthread_cond_broadcast(&g_state_cv);
    pthread_mutex_unlock(&g_state_mu);
    return NULL;
}

static int run_appinst_job(const char *title_id, int install)
{
    pthread_mutex_lock(&g_api_mu);

    pthread_mutex_lock(&g_state_mu);
    int busy = g_job_active;
    pthread_mutex_unlock(&g_state_mu);
    if (busy) {
        pthread_mutex_unlock(&g_api_mu);
        return -4;
    }

    int rc = ensure_installer_ready();
    if (rc != 0) {
        pthread_mutex_unlock(&g_api_mu);
        return rc;
    }

    appinst_job *job = (appinst_job *)calloc(1, sizeof(*job));
    if (!job) {
        pthread_mutex_unlock(&g_api_mu);
        return -1;
    }
    tlg_copy_str(job->title, sizeof(job->title), title_id);
    job->install = install;

    pthread_mutex_lock(&g_state_mu);
    g_job_active = 1;
    if (tlg_spawn(NULL, job_worker, job) != 0) {
        g_job_active = 0;
        pthread_mutex_unlock(&g_state_mu);
        free(job);
        pthread_mutex_unlock(&g_api_mu);
        return -1;
    }

    int64_t deadline = tlg_monotonic_ms() + CALL_TIMEOUT_MS;
    while (g_job_active) {
        if (tlg_monotonic_ms() >= deadline)
            break;
        wait_until_locked(deadline);
    }
    rc = g_job_active ? -3 : g_job_result;
    pthread_mutex_unlock(&g_state_mu);
    pthread_mutex_unlock(&g_api_mu);
    return rc;
}

static void write_tile_descriptor(tlg_buf *out)
{
    tlg_buf_printf(out,
                   "{\n"
                   "    \"titleId\": \"%s\",\n"
                   "    \"applicationCategoryType\": 65536,\n"
                   "    \"deeplinkUri\": \"%s\",\n"
                   "    \"localizedParameters\": {\n"
                   "        \"defaultLanguage\": \"en-US\",\n"
                   "        \"en-US\": {\n"
                   "            \"titleName\": \"%s\"\n"
                   "        }\n"
                   "    }\n"
                   "}\n",
                   TLG_TITLE_ID, TLG_DEEPLINK, TLG_TITLE_NAME);
}

int tile_write_files(void)
{
    if (!tlg_valid_title_id(TLG_TITLE_ID)) {
        tlg_log_write("tile: bad title id %s", TLG_TITLE_ID);
        return -1;
    }
    if (tlg_make_dirs("/user/app/" TLG_TITLE_ID "/sce_sys", 0755) != 0) {
        tlg_log_write("tile: cannot create /user/app/%s/sce_sys (errno %d)",
                      TLG_TITLE_ID, errno);
        return -1;
    }

    tlg_buf descriptor;
    tlg_buf_init(&descriptor);
    write_tile_descriptor(&descriptor);
    if (descriptor.failed || descriptor.len == 0) {
        tlg_buf_free(&descriptor);
        return -1;
    }
    int rc = tlg_write_atomic("/user/app/" TLG_TITLE_ID "/sce_sys/param.json",
                              descriptor.bytes, descriptor.len, 0644);
    tlg_buf_free(&descriptor);
    if (rc != 0) {
        tlg_log_write("tile: cannot write param.json (errno %d)", errno);
        return -1;
    }

    if (tlg_write_atomic("/user/app/" TLG_TITLE_ID "/sce_sys/icon0.png",
                         tlg_icon0_png, tlg_icon0_png_len, 0644) != 0) {
        tlg_log_write("tile: cannot write icon0.png (errno %d)", errno);
        return -1;
    }
    return 0;
}

int tile_files_present(void)
{
    return tlg_is_file("/user/app/" TLG_TITLE_ID "/sce_sys/param.json") &&
           tlg_is_file("/user/app/" TLG_TITLE_ID "/sce_sys/icon0.png");
}

int tile_register(void)
{
    if (!tlg_valid_title_id(TLG_TITLE_ID))
        return -1;
    int rc = run_appinst_job(TLG_TITLE_ID, 1);
    if (rc != 0)
        tlg_log_write("tile: register %s failed 0x%08x", TLG_TITLE_ID, (unsigned)rc);
    else
        tlg_log_write("tile: register %s ok", TLG_TITLE_ID);
    return rc;
}

int tile_open_browser(const char *url)
{
    typedef int (*browser_callback)(const char *);
    browser_callback launch = (browser_callback)(uintptr_t)resolve_sprx_symbol(
        "libSceSystemService.sprx", NULL, "sceSystemServiceLaunchWebBrowser");
    int rc = launch ? launch(url) : -1;
    tlg_log_write("tile: LaunchWebBrowser(%s) rc=0x%08x", url, (unsigned)rc);
    return rc;
}

void tile_notify(const char *msg)
{
    notification_packet packet;
    memset(&packet, 0, sizeof(packet));
    tlg_copy_str(packet.text, sizeof(packet.text), msg);
    sceKernelSendNotificationRequest(0, &packet, sizeof(packet), 0);
}

static int browser_owner_for(const char *shell_dir, struct stat *owner)
{
    static const char *const sample_entries[] = {
        "local", "NKCookie.jar.db", "resourceloadstatistics"
    };
    char path[TLG_MAX_PATH];
    for (size_t i = 0; i < sizeof(sample_entries) / sizeof(sample_entries[0]); i++) {
        snprintf(path, sizeof(path), "%s/%s", shell_dir, sample_entries[i]);
        if (lstat(path, owner) == 0 && !S_ISLNK(owner->st_mode) && owner->st_uid != 0)
            return 0;
    }
    return -1;
}

static int user_dir_name_ok(const char *name)
{
    size_t len = strlen(name);
    if (len == 0 || len > 8)
        return 0;
    int nonzero = 0;
    for (size_t i = 0; i < len; i++) {
        char c = name[i];
        if (c >= '0' && c <= '9') {
            if (c != '0')
                nonzero = 1;
        } else if ((c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
            nonzero = 1;
        } else {
            return 0;
        }
    }
    return nonzero;
}

void tile_browser_cache_repair(void)
{
    static const char *const webkit_files[] = {
        "ApplicationCache.db",
        "ApplicationCache.db-wal",
        "ApplicationCache.db-shm",
        "ApplicationCache.db-journal",
    };

    DIR *home = opendir("/user/home");
    if (!home) {
        tlg_log_write("tile: no /user/home (errno %d)", errno);
        return;
    }

    struct dirent *entry;
    while ((entry = readdir(home)) != NULL) {
        if (!user_dir_name_ok(entry->d_name))
            continue;

        char shell[TLG_MAX_PATH];
        snprintf(shell, sizeof(shell), "/user/home/%s/webkit/shell", entry->d_name);
        struct stat owner;
        if (browser_owner_for(shell, &owner) != 0)
            continue;

        for (size_t i = 0; i < sizeof(webkit_files) / sizeof(webkit_files[0]); i++) {
            char file_path[TLG_MAX_PATH];
            snprintf(file_path, sizeof(file_path), "%s/appcache/%s", shell, webkit_files[i]);
            struct stat st;
            if (lstat(file_path, &st) != 0 || !S_ISREG(st.st_mode))
                continue;
            if (st.st_uid == owner.st_uid && st.st_gid == owner.st_gid)
                continue;

            if (lchown(file_path, owner.st_uid, owner.st_gid) == 0) {
                tlg_log_write("tile: repaired browser storage %s/%s (uid %u)",
                              entry->d_name, webkit_files[i], (unsigned)owner.st_uid);
            } else {
                tlg_log_write("tile: could not repair browser storage %s/%s (errno %d)",
                              entry->d_name, webkit_files[i], errno);
            }
        }
    }
    closedir(home);
}
