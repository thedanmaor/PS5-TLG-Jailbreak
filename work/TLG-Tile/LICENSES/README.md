# TLG-Tile licensing summary

TLG-Tile contains several original and third-party components:

- **TLG-authored source** — `src/`, `tools/`, the launcher page assets
  (`page/app/index.html`, `page/app/i18n.js`, `page/app/net.js`,
  `page/app/menu.js`, `page/app/style.css`, `page/app/icon.svg`), the seed
  page (`page/seed.html`) and the tile artwork (`assets/icon0.png`,
  `assets/icon0.svg`) are authored by thelogicalgate (TLG) and released under
  GPL-3.0. The license text is the root `LICENSE` file.
- **PS5 payload SDK startup code** — `third_party/sdk-crt/` is vendored from
  `ps5-payload-sdk` (v0.43/v0.44 with v0.45 kernel offsets), licensed under
  GPL-3.0. Its own `third_party/sdk-crt/LICENSE` and
  `third_party/sdk-crt/README.md` retain the upstream attribution and patch
  description.
- **Frozen offline exploit bundle** — `page/app/1.1.0/m14/` contains
  galberik-userland / probe757 / AniketosHEN release assets and TLG packaging
  under the MIT License; see `LICENSES/tlg-offline-MIT.txt`,
  `page/app/1.1.0/m14/LICENSE` and
  `page/app/1.1.0/m14/src/poc/probe757_payload.LICENSE`. This bundle is kept
  unchanged for heap-layout stability.

The built installer ELF links GPL-3.0 `sdk-crt` and embeds the MIT-licensed
exploit page, so the combined binary is distributed under GPL-3.0. The
corresponding source is this `TLG-Tile` directory: `src/`, `tools/`, `page/`,
`assets/`, `Makefile`, `VERSION`, `LICENSES/` and `third_party/sdk-crt/`.
No MIT license is claimed for the GPL-linked binary.
