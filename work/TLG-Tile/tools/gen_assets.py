#!/usr/bin/env python3
"""Embed the built page tree as a C table of path/mime/data assets."""
import os
import sys

CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".txt": "text/plain; charset=utf-8",
    ".appcache": "text/cache-manifest",
    ".bin": "application/octet-stream",
    ".elf": "application/octet-stream",
    ".license": "text/plain; charset=utf-8",
}


def collect(root):
    records = []
    for base, dirs, names in os.walk(root):
        dirs.sort()
        for name in sorted(names):
            full = os.path.join(base, name)
            rel = "/" + os.path.relpath(full, root).replace(os.sep, "/")
            if name in ("__complete__", "LICENSE"):
                mime = "text/plain; charset=utf-8"
            else:
                ext = os.path.splitext(name)[1].lower()
                mime = CONTENT_TYPES.get(ext, CONTENT_TYPES[".txt"] if not ext else None)
            if mime is None:
                continue
            with open(full, "rb") as fh:
                records.append((rel, mime, fh.read()))
    return records


def c_string(value):
    return value.replace("\\", "\\\\").replace('"', '\\"')


def render(records, symbol):
    lines = ['#include "assets.h"', ""]
    for index, (_, _, payload) in enumerate(records):
        lines.append("static const unsigned char asset_blob_%d[] = {" % index)
        for offset in range(0, len(payload), 24):
            chunk = payload[offset:offset + 24]
            lines.append("    " + ",".join(str(byte) for byte in chunk) + ",")
        lines.append("    0};")
    lines.append("")
    lines.append("const page_asset %s[] = {" % symbol)
    for index, (rel, mime, payload) in enumerate(records):
        lines.append('    {"%s", "%s", asset_blob_%d, %du},' % (
            c_string(rel), c_string(mime), index, len(payload)))
    lines.append("};")
    lines.append("const int %s_count = %d;" % (symbol, len(records)))
    return "\n".join(lines) + "\n"


def write_atomic(path, text):
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.replace(tmp, path)


def main():
    if len(sys.argv) != 4:
        sys.stderr.write("usage: gen_assets.py <page-dir> <out.c> <symbol>\n")
        return 2
    page_dir, output_path, symbol = sys.argv[1], sys.argv[2], sys.argv[3]
    records = collect(page_dir)
    write_atomic(output_path, render(records, symbol))
    print("gen_assets: %d assets -> %s" % (len(records), os.path.relpath(output_path)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
