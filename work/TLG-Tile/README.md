# TLG-Tile — standalone offline Home tile + HEN loader

A standalone ELF that installs a second Home-screen tile for the offline
PS5 14.10 jailbreak / HEN loading flow. The installer, embedded page server,
manifest generator and launcher page are TLG-authored clean-room code.

## Decisions

| Item | Value |
| --- | --- |
| Tile title ID | `TLGJ14101` |
| Tile name | `TLG's Jailbreak` |
| Local launcher port | `18194` (loopback only) |
| Tile deeplink | `http://127.0.0.1:18194/app/index.html` |
| Page seed URL | `http://127.0.0.1:18194/seed.html?v=1.0.3` |
| Console data dir | `/data/TLG-Tile/` (`tile.log`, `ready`) |
| Installer path on console | `/data/homebrew/TLG-Tile/tile-installer.elf` |
| Bootstrapper path on console | `/data/homebrew/TLG-Tile/bootstrapper.elf` |
| Installer build output | `work/TLG-Tile/dist/tlg-tile-installer.elf` |
| Launcher version marker | `/app/1.1.0/__complete__` contains `1.1.0` |
| Installer version marker | `/__complete__` and `/cached?v=1.0.3` use `1.0.3` |

`assets/icon0.png` / `assets/icon0.svg` and `page/app/icon.svg` are TLG's own
red TLG logo. The launcher page under `page/app/` (HTML/CSS/JS plus icon) and
the seed page `page/seed.html` are TLG-authored clean-room assets. The frozen
exploit bundle lives under `page/app/1.1.0/m14/` and must not be edited: its
file layout is heap-layout sensitive.

## How it works

1. `tools/gen_page.py` copies `page/` to `build/page/`, writes the root
   `/__complete__` marker from `VERSION`, and builds `cache.appcache` from all
   built assets except `seed.html` and the manifest itself. `tools/gen_assets.py`
   embeds `build/page/` as C arrays; `tools/gen_icon.py` embeds the tile icon.
2. On the console, `main.c`:
   - writes `/user/app/TLGJ14101/sce_sys/param.json` and `icon0.png`
     atomically (`titleName` is `TLG's Jailbreak`, `deeplinkUri` is
     `http://127.0.0.1:18194/app/index.html`);
   - registers the tile through the system AppInstUtil service
     (`sceAppInstUtilInitialize` on a short-lived worker thread, then
     `sceAppInstUtilAppInstallTitleDir` resolved from `libSceAppInstUtil.sprx`
     with an `sceAppInstUtilAppInstallAll` fallback);
   - repairs WebBrowser `ApplicationCache.db*` ownership with `lchown` by
     copying the owning uid/gid from the browser shell's existing storage
     files;
   - starts a loopback HTTP server on `127.0.0.1:18194` serving the embedded
     assets. `/cache.appcache` is filtered for the requesting firmware from the
     User-Agent: lines for other `/offsets/*.js` files are removed, the
     matching offset is kept, and pre-14 firmware also drops `/m14/` entries.
     Other routes are `/seed.html`, `/cached?v=1.0.3`, `/failed`,
     `/__complete__`, `/version`, and the page assets themselves;
   - opens the PS5 browser at `/seed.html?v=1.0.3`; `seed.html` waits for the
     AppCache `cached`/`noupdate`/`updateready` event, fetches
     `/__complete__`, then calls `/cached?v=<version>`;
   - waits up to 90 s for that cache marker, stops the server and writes
     `/data/TLG-Tile/ready`
     (`status=ready|cached=1|registered=1|nonce=...`) or an error/timeout
     marker, then exits.
3. The launcher page `/app/index.html` loads `/app/i18n.js`, `/app/net.js` and
   `/app/menu.js` in that order. It checks the local app/loader endpoints and
   the `/app/1.1.0/__complete__` cache marker, shows the `Jailbreak` button
   when offline/unexploited, and navigates to
   `/app/1.1.0/m14/index.html`. The page renders the red TLG logo, the title
   `TLG's Jailbreak`, firmware line, status line, method picker and action
   buttons with the original box layout and DOM ids/classes.
4. Subsequent reboots: the Home tile opens the cached launcher page from
   WebBrowser AppCache while the local server is not running. The exploit page
   runs the validated chain, loads stock elfldr/socksrv on 9021, requests
   `/data/homebrew/TLG-Tile/bootstrapper.elf?pipe=0`, waits for HEN health on
   5055 (and lets 9048 settle), and stops on a green `HEN READY` overlay.
5. `run_1410_hen.py` (repo root):
   - default run: after `verify_hen()` / `save_orch_state('success')`, calls the
     tile phase, then existing host/dns teardown runs;
   - tile phase: via HEN API 5055 (`X-AK: 1` + `Origin`) creates
     `/data/homebrew/TLG-Tile`, deletes first / refuses overwrite, uploads the
     46 MB bootstrapper (skipped when already present with the same size),
     the installer ELF and the kstuff payload, launches the installer via socksrv 9021
     `GET /data/homebrew/TLG-Tile/tile-installer.elf?pipe=0&args=--nonce=...`,
     polls `/data/TLG-Tile/ready` and reports high-level `[OK]`/`[DONE]` (raw
     log only with `--verbose`);
   - `--tile-only`: same tile phase when HEN is already up; does not start/stop
     host.py/fakedns.py and does not run the exploit chain.

## Build

Requires the PS5 Payload SDK (`PS5_PAYLOAD_SDK`, tested with the local SDK in
the `ps5t-build` container at `/opt/ps5-payload-sdk`). The build links
`third_party/sdk-crt`, the startup code vendored from `ps5-payload-sdk`
(GPL-3.0; see `third_party/sdk-crt/LICENSE` and
`third_party/sdk-crt/README.md`).

```sh
# Linux/container with the SDK (for example /opt/ps5-payload-sdk):
PYTHON=python3 PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk make -j4
# outputs: build/tlg-tile-installer.elf (unstripped), dist/tlg-tile-installer.elf (stripped)
```

Local host checks (no console access):

```sh
python3 tools/gen_page.py
python3 tools/verify_page.py
node --check page/app/i18n.js
node --check page/app/net.js
node --check page/app/menu.js
node --check page/app/1.1.0/m14/src/poc/offline.js
node --check page/app/1.1.0/m14/src/main.js
node --check page/app/1.1.0/m14/src/poc/payload.js
```

## Clean-room verification

The installer sources, tools and launcher page assets contain no third-party
launcher implementation, headers or copied comments. The vendored
`third_party/sdk-crt` is intentionally retained from `ps5-payload-sdk` under
its own GPL-3.0 license; it is not part of the launcher rewrite. The frozen
exploit bundle under `page/app/1.1.0/m14/` is unchanged.

```sh
# Expected: no output from src/, tools/ and launcher page assets
grep -RIn --exclude-dir=third_party -e 'PS5-Tools' \
  src tools page/seed.html page/app/index.html page/app/i18n.js \
  page/app/net.js page/app/menu.js page/app/style.css page/app/icon.svg
# Expected: no output (launcher assets are not byte-identical to any build copy)
shasum -a 256 page/app/index.html page/app/i18n.js page/app/net.js \
  page/app/menu.js page/app/style.css
```

The exploit bundle remains frozen for heap-layout stability. If the launcher
or installer is changed, only the files outside `page/app/1.1.0/m14/` should
be touched.

## Console test steps (not run by this build task)

1. Build the installer ELF and ensure
   `work/aniketoshen-1400-assets/bootstrapper.elf` is present locally.
2. On a console with AniketosHEN already running (5055/9048, and socksrv 9021
   open from the exploit chain), run from the repo root:
   `python3 run_1410_hen.py --tile-only --ps5 <console-ip>`
   - expected high-level output: `[OK] tile TLGJ14101 installed and offline page
     cached` and `[DONE] offline tile ready`.
   - inspect `http://<console-ip>:5055/api/v1/files/text?path=/data/TLG-Tile/ready`
     and `/data/TLG-Tile/tile.log` if needed (`--verbose` shows the installer
     log lines).
3. Confirm the new `TLG's Jailbreak` tile appears on the PS5 Home screen.
4. Fresh default run (`python3 run_1410_hen.py ...`) should also auto-install
   the tile after HEN verify; existing host/dns teardown still runs.
5. Reboot (or unload HEN) and launch the `TLG's Jailbreak` Home tile with no
   Mac host/DNS running: it should open the cached exploit page, run the chain,
   launch the bootstrapper from `/data/homebrew/TLG-Tile/bootstrapper.elf`,
   and stop at the green `HEN READY` overlay. Verify 5055/9048 are up from the
   Mac, then reopen the tile after another reboot to confirm the cached page
   persists.

## Licences / attribution

- TLG-Tile original source: `src/`, `tools/`, `page/app/index.html`,
  `page/app/i18n.js`, `page/app/net.js`, `page/app/menu.js`,
  `page/app/style.css`, `page/app/icon.svg`, `page/seed.html` and
  `assets/icon0.*` are authored by thelogicalgate (TLG) and are released under
  GPL-3.0 (see root `LICENSE`); this is compatible with the GPL-3.0 startup
  code linked into the combined ELF.
- `third_party/sdk-crt/`: startup code from
  [ps5-payload-sdk](https://github.com/ps5-payload-dev/sdk) v0.43/v0.44 with
  v0.45 kernel offsets, GPL-3.0; retain `third_party/sdk-crt/LICENSE` and
  `third_party/sdk-crt/README.md` (including `ps5upload.patch`).
- `page/app/1.1.0/m14/`: the frozen TLG/galberik-userland offline exploit
  bundle and probe757/AniketosHEN assets are MIT-licensed; see
  `LICENSES/tlg-offline-MIT.txt`, `page/app/1.1.0/m14/LICENSE` and
  `page/app/1.1.0/m14/src/poc/probe757_payload.LICENSE`.
- Combined ELF distribution: the built `tlg-tile-installer.elf` links GPL-3.0
  `sdk-crt` and embeds the MIT-licensed exploit page; the combined binary is
  distributed under GPL-3.0, with the MIT notices and license texts retained.
  The corresponding source for the ELF is this directory (`src/`, `tools/`,
  `page/`, `assets/`, `Makefile`, `VERSION`, `LICENSES/` and
  `third_party/sdk-crt/`).
