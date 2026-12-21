#include "http.h"
#include "assets.h"
#include "log.h"
#include "manifest.h"
#include "tlg.h"
#include "util.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define REQ_LIMIT 8192
#define CONN_LIMIT 64
#define IO_TIMEOUT_SEC 10

static atomic_int g_serving;
static atomic_int g_open_connections;
static atomic_int g_marker_seen;
static int g_socket = -1;
static pthread_t g_accept_thread;
static pthread_mutex_t g_reason_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_failure_reason[256];

static int put_all(int fd, const void *buf, size_t len)
{
    const char *cursor = (const char *)buf;
    while (len) {
        ssize_t n = send(fd, cursor, len, 0);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            return -1;
        cursor += (size_t)n;
        len -= (size_t)n;
    }
    return 0;
}

static const char *status_text(int code)
{
    switch (code) {
    case 200:
        return "OK";
    case 404:
        return "Not Found";
    case 409:
        return "Conflict";
    default:
        return "Status";
    }
}

static void reply(int fd, int code, const char *mime, const void *body,
                  size_t body_len, const char *cache_header, int head_only)
{
    char header[1024];
    int n = snprintf(header, sizeof(header),
                     "HTTP/1.1 %d %s\r\n"
                     "Content-Type: %s\r\n"
                     "Content-Length: %zu\r\n"
                     "Connection: close\r\n"
                     "X-Content-Type-Options: nosniff\r\n"
                     "Referrer-Policy: no-referrer\r\n"
                     "%s\r\n",
                     code, status_text(code), mime, body_len,
                     cache_header ? cache_header : "");
    if (n <= 0 || (size_t)n >= sizeof(header))
        return;
    if (put_all(fd, header, (size_t)n) != 0)
        return;
    if (!head_only && body_len)
        (void)put_all(fd, body, body_len);
}

static int request_header(const char *raw, const char *field, char *out, size_t cap)
{
    size_t field_len = strlen(field);
    const char *line = strchr(raw, '\n');

    while (line) {
        line++;
        const char *eol = strchr(line, '\n');
        size_t len = eol ? (size_t)(eol - line) : strlen(line);
        if (len > field_len && strncasecmp(line, field, field_len) == 0 && line[field_len] == ':') {
            const char *value = line + field_len + 1;
            size_t vlen = len - field_len - 1;
            while (vlen && (*value == ' ' || *value == '\t')) {
                value++;
                vlen--;
            }
            while (vlen && (value[vlen - 1] == '\r' || value[vlen - 1] == ' ' || value[vlen - 1] == '\t'))
                vlen--;
            if (vlen >= cap)
                vlen = cap - 1;
            memcpy(out, value, vlen);
            out[vlen] = '\0';
            return 0;
        }
        line = eol;
    }
    if (cap)
        out[0] = '\0';
    return -1;
}

static const page_asset *asset_by_path(const char *path)
{
    for (int i = 0; i < g_page_assets_count; i++) {
        if (strcmp(g_page_assets[i].path, path) == 0)
            return &g_page_assets[i];
    }
    return NULL;
}

static void serve_request(int fd)
{
    char request[REQ_LIMIT + 1];
    size_t used = 0;
    const char *headers_done = NULL;
    struct timeval timeout = {IO_TIMEOUT_SEC, 0};

    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

    while (used < REQ_LIMIT) {
        ssize_t got = recv(fd, request + used, REQ_LIMIT - used, 0);
        if (got <= 0)
            break;
        used += (size_t)got;
        request[used] = '\0';
        headers_done = strstr(request, "\r\n\r\n");
        if (headers_done)
            break;
    }
    if (!headers_done)
        return;

    char method[16] = "";
    char target[2048] = "";
    if (sscanf(request, "%15s %2047s", method, target) != 2)
        return;

    int head_only = strcmp(method, "HEAD") == 0;
    if (strcmp(method, "GET") != 0 && !head_only)
        return;

    char *question = strchr(target, '?');
    const char *query = "";
    if (question) {
        *question = '\0';
        query = question + 1;
    }

    if (target[0] != '/' || strstr(target, "..") != NULL)
        return;

    char path[1024];
    if (tlg_decode_component(path, sizeof(path), target, strlen(target)) < 0)
        return;
    if (path[0] != '/')
        return;
    if (strcmp(path, "/") == 0)
        tlg_copy_str(path, sizeof(path), "/seed.html");

    char agent[512];
    request_header(request, "User-Agent", agent, sizeof(agent));

    static const char no_cache[] = "Cache-Control: no-cache\r\n";
    static const char json_ok[] = "{\"ok\":true}";
    static const char json_no[] = "{\"ok\":false}";

    if (strcmp(path, "/cache.appcache") == 0) {
        const page_asset *manifest = asset_by_path("/cache.appcache");
        if (!manifest) {
            reply(fd, 404, "application/json", json_no, strlen(json_no), no_cache, head_only);
            return;
        }
        char fw[16] = "";
        if (tlg_fw_from_ua(agent, fw, sizeof(fw)) != 0)
            fw[0] = '\0';
        tlg_buf filtered;
        tlg_buf_init(&filtered);
        tlg_manifest_filter((const char *)manifest->data, manifest->len, fw, &filtered);
        const void *payload = filtered.bytes ? (const void *)filtered.bytes : "";
        size_t payload_len = filtered.bytes ? filtered.len : 0;
        reply(fd, 200, "text/cache-manifest", payload, payload_len, no_cache, head_only);
        tlg_buf_free(&filtered);
        return;
    }

    if (strcmp(path, "/cached") == 0) {
        char version[64] = "";
        if (tlg_query_param(query, "v", version, sizeof(version)) == 0 &&
            strcmp(version, TLG_VERSION) == 0) {
            atomic_store(&g_marker_seen, 1);
            tlg_log_write("http: browser reported cache saved (version %s)", version);
            reply(fd, 200, "application/json", json_ok, strlen(json_ok), no_cache, head_only);
        } else {
            tlg_log_write("http: /cached bad version '%s'", version);
            reply(fd, 409, "application/json", json_no, strlen(json_no), no_cache, head_only);
        }
        return;
    }

    if (strcmp(path, "/failed") == 0) {
        char why[200] = "";
        (void)tlg_query_param(query, "why", why, sizeof(why));
        for (char *p = why; *p; p++) {
            unsigned char c = (unsigned char)*p;
            if (c < 0x20 || c > 0x7e)
                *p = '?';
        }
        const char *shown = why[0] ? why : "unknown";
        tlg_log_write("http: browser reported cache failure: %s", shown);
        pthread_mutex_lock(&g_reason_mu);
        tlg_copy_str(g_failure_reason, sizeof(g_failure_reason), why[0] ? why : "cache_failed");
        pthread_mutex_unlock(&g_reason_mu);
        reply(fd, 200, "application/json", json_ok, strlen(json_ok), no_cache, head_only);
        return;
    }

    if (strcmp(path, "/version") == 0) {
        reply(fd, 200, "text/plain; charset=utf-8", TLG_VERSION, strlen(TLG_VERSION),
              no_cache, head_only);
        return;
    }

    const page_asset *asset = asset_by_path(path);
    if (asset) {
        reply(fd, 200, asset->mime, asset->data, asset->len, no_cache, head_only);
        return;
    }

    reply(fd, 404, "application/json", json_no, strlen(json_no), no_cache, head_only);
}

typedef struct {
    int client_fd;
} client_job;

static void *client_worker(void *opaque)
{
    client_job *job = (client_job *)opaque;
    int fd = job->client_fd;
    free(job);
    serve_request(fd);
    close(fd);
    atomic_fetch_sub(&g_open_connections, 1);
    return NULL;
}

static void accept_client(int fd)
{
    struct timeval timeout = {IO_TIMEOUT_SEC, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

    if (atomic_fetch_add(&g_open_connections, 1) >= CONN_LIMIT) {
        atomic_fetch_sub(&g_open_connections, 1);
        static const char busy[] =
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        (void)put_all(fd, busy, sizeof(busy) - 1);
        close(fd);
        return;
    }

    client_job *job = (client_job *)malloc(sizeof(*job));
    if (!job) {
        atomic_fetch_sub(&g_open_connections, 1);
        close(fd);
        return;
    }
    job->client_fd = fd;
    if (tlg_spawn(NULL, client_worker, job) != 0) {
        free(job);
        atomic_fetch_sub(&g_open_connections, 1);
        close(fd);
    }
}

static void *accept_loop(void *unused)
{
    (void)unused;
    while (atomic_load(&g_serving)) {
        struct pollfd watched = {g_socket, POLLIN, 0};
        int ready = poll(&watched, 1, 500);
        if (!atomic_load(&g_serving))
            break;
        if (ready <= 0)
            continue;
        int client = accept(g_socket, NULL, NULL);
        if (client < 0)
            continue;
        accept_client(client);
    }
    return NULL;
}

int http_start(int port)
{
    atomic_store(&g_serving, 1);
    atomic_store(&g_open_connections, 0);
    atomic_store(&g_marker_seen, 0);
    pthread_mutex_lock(&g_reason_mu);
    g_failure_reason[0] = '\0';
    pthread_mutex_unlock(&g_reason_mu);

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;

    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons((uint16_t)port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (bind(fd, (struct sockaddr *)&address, sizeof(address)) != 0 || listen(fd, 32) != 0) {
        tlg_log_write("http: bind/listen 127.0.0.1:%d failed (errno %d)", port, errno);
        close(fd);
        atomic_store(&g_serving, 0);
        return -1;
    }

    g_socket = fd;
    if (tlg_spawn(&g_accept_thread, accept_loop, NULL) != 0) {
        tlg_log_write("http: cannot start accept thread");
        close(fd);
        g_socket = -1;
        atomic_store(&g_serving, 0);
        return -1;
    }

    tlg_log_write("http: listening on 127.0.0.1:%d", port);
    return 0;
}

void http_stop(void)
{
    if (g_socket < 0)
        return;
    atomic_store(&g_serving, 0);
    shutdown(g_socket, SHUT_RDWR);
    pthread_join(g_accept_thread, NULL);
    close(g_socket);
    g_socket = -1;

    for (int i = 0; i < 40 && atomic_load(&g_open_connections) > 0; i++)
        tlg_delay_ms(50);
}

int http_cache_seeded(void)
{
    return atomic_load(&g_marker_seen);
}

void http_fail_reason(char *out, size_t cap)
{
    pthread_mutex_lock(&g_reason_mu);
    tlg_copy_str(out, cap, g_failure_reason);
    pthread_mutex_unlock(&g_reason_mu);
}
