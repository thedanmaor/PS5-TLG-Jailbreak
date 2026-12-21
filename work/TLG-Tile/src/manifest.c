#include "manifest.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Extract the firmware version from a User-Agent substring beginning with
 * "PlayStation". Returns "major.minor" with the minor part parsed as hex,
 * matching the firmware labels used by the bundled offset scripts. */
static int decode_fw_after_platform(const char *marker, char *out, size_t cap)
{
    const char *p = marker + 11;
    while (*p == ' ')
        p++;
    while (*p >= '0' && *p <= '9')
        p++;
    if (*p != '/' && *p != ' ')
        return -1;
    p++;

    char *tail = NULL;
    long major = strtol(p, &tail, 10);
    if (tail == p || *tail != '.' || major < 0 || major > 99)
        return -1;
    p = tail + 1;

    long minor = strtol(p, &tail, 16);
    if (tail == p || minor < 0 || minor > 0xff)
        return -1;

    int written = snprintf(out, cap, "%ld.%02lx", major, minor);
    return written > 0 && (size_t)written < cap ? 0 : -1;
}

int tlg_fw_from_ua(const char *ua, char *out, size_t cap)
{
    if (!ua || !out || !cap)
        return -1;
    const char *hit = strstr(ua, "PlayStation");
    while (hit) {
        if (decode_fw_after_platform(hit, out, cap) == 0)
            return 0;
        hit = strstr(hit + 11, "PlayStation");
    }
    return -1;
}

static int find_offsets_suffix(const char *line, size_t len,
                               const char **suffix, size_t *suffix_len)
{
    static const char marker[] = "/offsets/";
    const size_t marker_len = sizeof(marker) - 1;
    if (len < marker_len)
        return 0;
    for (size_t pos = 0; pos + marker_len <= len; pos++) {
        if (memcmp(line + pos, marker, marker_len) == 0) {
            *suffix = line + pos + marker_len;
            *suffix_len = len - pos - marker_len;
            return 1;
        }
    }
    return 0;
}

static int line_mentions(const char *line, size_t len, const char *needle)
{
    size_t needle_len = strlen(needle);
    if (!needle_len || len < needle_len)
        return 0;
    for (size_t pos = 0; pos + needle_len <= len; pos++) {
        if (memcmp(line + pos, needle, needle_len) == 0)
            return 1;
    }
    return 0;
}

static size_t next_line(const char *src, size_t total, size_t at,
                        size_t *line_len, int *has_newline)
{
    const char *nl = memchr(src + at, '\n', total - at);
    if (nl) {
        *line_len = (size_t)(nl - (src + at));
        *has_newline = 1;
        return at + *line_len + 1;
    }
    *line_len = total - at;
    *has_newline = 0;
    return total;
}

void tlg_manifest_filter(const char *src, size_t len, const char *fw, tlg_buf *out)
{
    char wanted[48] = "";
    int fw_supported = 0;

    if (fw && fw[0]) {
        snprintf(wanted, sizeof(wanted), "%s.js", fw);
        size_t wlen = strlen(wanted);
        for (size_t pos = 0; pos < len;) {
            size_t ll;
            int nl;
            size_t next = next_line(src, len, pos, &ll, &nl);
            const char *name;
            size_t name_len;
            if (find_offsets_suffix(src + pos, ll, &name, &name_len) &&
                name_len == wlen && memcmp(name, wanted, wlen) == 0)
                fw_supported = 1;
            pos = next;
        }
    }

    int pre_m14_firmware = fw_supported && atoi(fw) < 14;
    size_t wlen = strlen(wanted);
    int line_index = 0;

    for (size_t pos = 0; pos < len;) {
        size_t ll;
        int nl;
        size_t next = next_line(src, len, pos, &ll, &nl);
        const char *line = src + pos;
        const char *suffix = NULL;
        size_t suffix_len = 0;
        int tagged = find_offsets_suffix(line, ll, &suffix, &suffix_len);

        int keep = 1;
        if (fw_supported && tagged) {
            keep = (suffix_len == wlen && memcmp(suffix, wanted, wlen) == 0);
        }
        if (keep && fw_supported && pre_m14_firmware && line_mentions(line, ll, "/m14/"))
            keep = 0;

        if (keep) {
            tlg_buf_push(out, line, ll);
            if (fw_supported && line_index == 1)
                tlg_buf_printf(out, " fw %s", fw);
            if (nl)
                tlg_buf_putc(out, '\n');
        }
        line_index++;
        pos = next;
    }
}
