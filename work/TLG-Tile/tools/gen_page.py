#!/usr/bin/env python3
"""Assemble build/page from page/ with __complete__ and cache.appcache."""
import hashlib
import os
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCE = os.path.join(ROOT, "page")
TARGET = os.path.join(ROOT, "build", "page")


def read_version():
    with open(os.path.join(ROOT, "VERSION"), "r", encoding="utf-8") as fh:
        return fh.read().strip()


def walk_sorted(root):
    for base, dirs, names in os.walk(root):
        dirs.sort()
        for name in sorted(names):
            yield os.path.join(base, name)


def main():
    version = read_version()
    if os.path.isdir(TARGET):
        shutil.rmtree(TARGET)
    shutil.copytree(SOURCE, TARGET)

    for path in list(walk_sorted(TARGET)):
        if os.path.basename(path).startswith("."):
            os.unlink(path)

    marker_path = os.path.join(TARGET, "__complete__")
    with open(marker_path, "w", encoding="utf-8") as fh:
        fh.write(version + "\n")

    entries = []
    digest = hashlib.sha256()
    for path in walk_sorted(TARGET):
        rel = "/" + os.path.relpath(path, TARGET).replace(os.sep, "/")
        if rel in ("/seed.html", "/cache.appcache"):
            continue
        entries.append(rel)
        with open(path, "rb") as fh:
            digest.update(rel.encode("utf-8") + b"\0" + fh.read())

    output = ["CACHE MANIFEST", "# %s %s" % (version, digest.hexdigest()[:16]), "CACHE:"]
    output.extend(sorted(entries))
    output.extend(["NETWORK:", "*", ""])
    with open(os.path.join(TARGET, "cache.appcache"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(output))

    print("gen_page: %d files, version %s" % (len(entries), version))
    return 0


if __name__ == "__main__":
    sys.exit(main())
