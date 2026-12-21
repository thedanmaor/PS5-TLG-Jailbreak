# Credits

TLG's Jailbreak builds on the PS5 homebrew and security research community.
Thank you to all of the repository owners and contributors whose work was used
for research and runtime components:

## Exploit, kernel and tooling research

- **[Andrew-dll](https://github.com/Andrew-dll)** (`@Andriushkajs`) —
  original [galberik-userland](https://github.com/Andrew-dll/galberik-userland)
  WebKit exploit chain.
- **[MotoSquid](https://github.com/MotoSquid)** — PS5 14.00 Debug Menu, 14.10
  research/probe work, and the source-rebuilt AniketosHEN release assets.
- **[marion909](https://github.com/marion909)** — 14.10 debug-menu fork / PR
  work reviewed alongside this path.
- **[mja00](https://github.com/mja00)** — public PS5 stale-GPU-PTE / PF_ROUTE
  KASLR leak writeup and stability ideas.
- **[ZigZagBoi1](https://github.com/ZigZagBoi1)** — PS5 14.10 / 13.60 /
  14.00-v14.23 research repositories and syscall/offset notes.
- **[ntfargo](https://github.com/ntfargo)** — CSSFontFace exploit prior work.
- **[arg0WAK](https://github.com/arg0WAK)** — WAK1360-Relapse research.
- **[buzzer-re](https://github.com/buzzer-re)** — NineS ShellUI injection.
- **[drakmor](https://github.com/drakmor)** — ShadowMountPlus.
- **[EchoStretch](https://github.com/EchoStretch)** — kstuff-lite / etaHEN
  ecosystem work.
- **[mja00](https://github.com/mja00)** — `kstuff-ng` no-TF branch for 14.xx
  (no-debug-register startup path and experimental P2 FPKG hook); also the
  kstuff-ng project by EchoStretch, Drakmor, Pharaoh2k, ArkSama and Fuuko.
- **[LightningMods](https://github.com/LightningMods)** — etaHEN and PS5
  kernel/plugin research.
- **[astrelsky](https://github.com/astrelsky)** — libhijacker.
- **[zecoxao](https://github.com/zecoxao)** — PS5 PUP unpack/decrypt research.
- **[darkxex](https://github.com/darkxex)**, **[devravik](https://github.com/devravik)**,
  **[rawgame4](https://github.com/rawgame4)**, **[GoldHEN](https://github.com/GoldHEN)**,
  **[ChendoChap](https://github.com/ChendoChap)**, **[PS5Dev](https://github.com/PS5Dev)**,
  **[idlesauce](https://github.com/idlesauce)**,
  **[TheOfficialFloW](https://github.com/TheOfficialFloW)**,
  **[Gezine](https://github.com/Gezine)**, **[1nk1](https://github.com/1nk1)**,
  **[Cryptogenic](https://github.com/Cryptogenic)**,
  **[aydencharles](https://github.com/aydencharles)**,
  **[blackbearreloaded](https://github.com/blackbearreloaded)**,
  **[hammer-83](https://github.com/hammer-83)**,
  **[terrafirma2021](https://github.com/terrafirma2021)**,
  **[wooolu](https://github.com/wooolu)**,
  **[X-F1REBALL-X](https://github.com/X-F1REBALL-X)**,
  **[itsPLK](https://github.com/itsPLK)**, **[DuskFal1](https://github.com/DuskFal1)**,
  **[Helloyunho](https://github.com/Helloyunho)**,
  **[jordyidk](https://github.com/jordyidk)**,
  **[shahrilnet](https://github.com/shahrilnet)**,
  **[pastawithpesto](https://github.com/pastawithpesto)**,
  **[cobrajet302gt](https://github.com/cobrajet302gt)**,
  **[Crypt0s](https://github.com/Crypt0s)** — additional PS5 research/tools
  and infrastructure referenced during the project.

## HEN stack and loaders

- **[xS3Cx / AniketosHEN](https://github.com/xS3Cx/AniketosHEN)** — AniketosHEN
  (AlexZero, Andriushka.exe / `negus_fire`, and contributors), built on
  OnionHEN, etaHEN and GoldHEN.
- **[maxjivi05 / PS5-Tools](https://github.com/maxjivi05/PS5-Tools)** — home-screen
  tile and cached-page architecture that demonstrated the idea of an offline,
  untethered launcher on PS5. The standalone TLG-Tile in this repository is a
  clean-room implementation of that idea; no PS5-Tools code is included.
- **[ps5-payload-dev](https://github.com/ps5-payload-dev)** — `elfldr` and
  PS5 Payload SDK (John Törnblom and contributors).
- **[Crypt0s](https://github.com/Crypt0s)** — FakeDNS base used by `scripts/fakedns.py`.

## Bundled / related components

- **kstuff-lite**, **ShadowMountPlus**, **libhijacker**, **NineS** and
  **AniketosHEN** components are part of the AniketosHEN bootstrapper release.

See also [UPSTREAM.md](UPSTREAM.md) and [LICENSE](LICENSE).
