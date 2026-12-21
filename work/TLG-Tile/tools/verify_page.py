#!/usr/bin/env python3
"""Static checks for the built TLG-Tile offline page and embedded manifest."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILT = ROOT / "build" / "page"
PAGE = ROOT / "page"


def fail(message):
    print("verify_page: " + message)
    return 1


def read(path):
    return path.read_text(encoding="utf-8")


def check_manifest(version):
    manifest_path = BUILT / "cache.appcache"
    if not manifest_path.is_file():
        return fail("missing %s (run tools/gen_page.py first)" % manifest_path), None

    lines = read(manifest_path).splitlines()
    if not lines or lines[0] != "CACHE MANIFEST":
        return fail("bad manifest header"), None
    if len(lines) < 2 or not lines[1].startswith("# " + version + " "):
        return fail("manifest version comment mismatch"), None

    entries = []
    in_cache = False
    for line in lines[1:]:
        if line == "CACHE:":
            in_cache = True
            continue
        if line == "NETWORK:":
            in_cache = False
            continue
        if in_cache and line.startswith("/"):
            entries.append(line)
    if not entries:
        return fail("manifest has no entries"), None

    for entry in entries:
        if not (BUILT / entry.lstrip("/")).is_file():
            return fail("manifest entry missing: %s" % entry), None

    actual = sorted(
        "/" + str(path.relative_to(BUILT)).replace("\\", "/")
        for path in BUILT.rglob("*")
        if path.is_file() and path.name not in ("seed.html", "cache.appcache")
    )
    if sorted(entries) != actual:
        return fail("manifest/file tree mismatch"), None

    required = [
        "/__complete__",
        "/app/index.html",
        "/app/i18n.js",
        "/app/net.js",
        "/app/menu.js",
        "/app/style.css",
        "/app/icon.svg",
        "/app/1.1.0/__complete__",
        "/app/1.1.0/m14/index.html",
        "/app/1.1.0/m14/src/main.js",
        "/app/1.1.0/m14/src/poc/offline.js",
        "/app/1.1.0/m14/src/poc/payload.js",
        "/app/1.1.0/m14/src/poc/probe757_payload.elf",
        "/app/1.1.0/m14/src/poc/probe757_payload.LICENSE",
    ]
    missing = [item for item in required if item not in entries]
    if missing:
        return fail("required asset missing: %s" % ", ".join(missing)), None

    if read(BUILT / "__complete__").strip() != version:
        return fail("root __complete__ version mismatch"), None
    if read(BUILT / "app" / "1.1.0" / "__complete__").strip() != "1.1.0":
        return fail("launcher __complete__ version mismatch"), None
    return 0, entries


def check_firmware_filter(entries):
    wanted = "/app/1.1.0/m14/src/firmware/offsets/14.10.js"
    if wanted not in entries:
        return fail("missing 14.10 offsets entry")
    kept = [line for line in entries if "/offsets/" not in line or line == wanted]
    if wanted not in kept:
        return fail("firmware filter dropped 14.10 offsets")
    for line in kept:
        if "/offsets/" in line and line != wanted:
            return fail("firmware filter kept non-14.10 offsets: %s" % line)
    return 0


def check_launcher():
    index = read(PAGE / "app" / "index.html")
    for needle in (
        "<title>TLG's Jailbreak</title>",
        "<h1>TLG's Jailbreak</h1>",
        'id="fw"',
        'id="status"',
        'id="pick"',
        'id="pick-label"',
        'id="method"',
        'id="jb"',
        'id="open"',
        'class="box"',
        'class="logo"',
        'class="pick"',
        'class="actions"',
        'class="primary"',
        "/app/icon.svg",
    ):
        if needle not in index:
            return fail("launcher index.html missing %r" % needle)

    order = [
        index.find('src="/app/i18n.js"'),
        index.find('src="/app/net.js"'),
        index.find('src="/app/menu.js"'),
    ]
    if any(pos < 0 for pos in order) or order != sorted(order):
        return fail("launcher script order changed")

    i18n = read(PAGE / "app" / "i18n.js")
    for needle in (
        'base: "/app/1.1.0/"',
        'version: "1.1.0"',
        'self: "/data/homebrew/TLG-Tile/bootstrapper.elf"',
        'page: "m14/index.html"',
    ):
        if needle not in i18n:
            return fail("i18n.js missing %r" % needle)

    seed = read(PAGE / "seed.html")
    if 'manifest="/cache.appcache"' not in seed or "TLG's Jailbreak" not in seed:
        return fail("seed.html lost TLG AppCache wiring")

    offline = read(PAGE / "app" / "1.1.0" / "m14" / "src" / "poc" / "offline.js")
    for needle in (
        "/data/homebrew/TLG-Tile/bootstrapper.elf",
        "launchHen()",
        "HEN READY",
    ):
        if needle not in offline:
            return fail("exploit offline.js missing %r" % needle)
    for bad in ("launchHenAndTools", "127.0.0.1:8090"):
        if bad in offline:
            return fail("exploit offline.js still has %r" % bad)
    return 0


def check_hygiene():
    foreign_name = "PS5" + "-" + "Tools"
    launcher_files = [
        PAGE / "seed.html",
        PAGE / "app" / "index.html",
        PAGE / "app" / "i18n.js",
        PAGE / "app" / "net.js",
        PAGE / "app" / "menu.js",
        PAGE / "app" / "style.css",
        PAGE / "app" / "icon.svg",
    ]
    for path in launcher_files:
        content = read(path)
        if foreign_name in content:
            return fail("third-party name in launcher asset %s" % path.relative_to(ROOT))

    for path in PAGE.rglob("*"):
        if not path.is_file():
            continue
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        for bad in ("192.168.", "/Users/"):
            if bad in content:
                return fail("private/LAN string %r in %s" % (bad, path.relative_to(ROOT)))

    for folder in (ROOT / "src", ROOT / "tools"):
        for path in folder.rglob("*"):
            if path.is_file():
                content = path.read_text(encoding="utf-8", errors="ignore")
                if foreign_name in content:
                    return fail("third-party name in %s" % path.relative_to(ROOT))
    return 0


def main():
    version = read(ROOT / "VERSION").strip()
    rc, entries = check_manifest(version)
    if rc:
        return rc
    rc = check_firmware_filter(entries)
    if rc:
        return rc
    rc = check_launcher()
    if rc:
        return rc
    rc = check_hygiene()
    if rc:
        return rc
    print("verify_page: OK - %d manifest entries, firmware filter 14.10, clean launcher" % len(entries))
    return 0


if __name__ == "__main__":
    sys.exit(main())
