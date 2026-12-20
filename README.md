```text
  ████████╗██╗      ██████╗       ██╗ █████╗ ██╗██╗     ██████╗ ██████╗ ███████╗ █████╗ ██╗  ██╗
  ╚══██╔══╝██║     ██╔════╝       ██║██╔══██╗██║██║     ██╔══██╗██╔══██╗██╔════╝██╔══██╗██║ ██╔╝
     ██║   ██║     ██║  ███╗      ██║███████║██║██║     ██████╔╝██████╔╝█████╗  ███████║█████╔╝
     ██║   ██║     ██║   ██║ ██   ██║██╔══██║██║██║     ██╔══██╗██╔══██╗██╔══╝  ██╔══██║██╔═██╗
     ██║   ███████╗╚██████╔╝ ╚█████╔╝██║  ██║██║███████╗██████╔╝██║  ██║███████╗██║  ██║██║  ██╗
     ╚═╝   ╚══════╝ ╚═════╝   ╚════╝ ╚═╝  ╚═╝╚═╝╚══════╝╚═════╝ ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝
                                TLG's Jailbreak
                (x.com/thelogicalgate/github.com/thelogicalgate)
  Research credits: Andriushkajs, Andrew-dll, MotoSquid, marion909,
    pastawithpesto, cobrajet302gt, xS3Cx, ps5-payload-dev, ZigZagBoi1,
    mja00, ntfargo, arg0WAK, buzzer-re, drakmor, EchoStretch, LightningMods,
    astrelsky, zecoxao, darkxex, devravik, rawgame4, GoldHEN, ChendoChap,
    PS5Dev, idlesauce, TheOfficialFloW, Gezine, 1nk1, Cryptogenic,
    aydencharles, blackbearreloaded, hammer-83, terrafirma2021, wooolu,
    X-F1REBALL-X, itsPLK, DuskFal1, Helloyunho, jordyidk, shahrilnet,
    Crypt0s, sleirsgoevy
```

# TLG's Jailbreak — PS5 14.10

## How is this different from Kraken Jailbreak?

Both projects start from the PS5 WebKit entry point and finish at
**AniketosHEN**, but the kernel stage and how the exploit is driven are
different:

| | TLG's Jailbreak (this repo) | Kraken / Inkjet |
|---|---|---|
| **Firmware** | **PS5 14.10 only**, validated on retail 14.10 | PS5 **14.00 and 14.10**, auto-selected (`probe757` / `probe1410`) |
| **Control flow** | Mac-side CLI runner (`run_1410_hen.py`) starts host + fake DNS, waits for a fresh User's Guide page, and drives a page-side command console through `/beacon/cn.js` (`zkOCmd` / `zkOJob`) | In-page **Inkjet web launcher** with **Jailbreak** and **Load HEN** buttons; host handles the HEN handoff automatically |
| **Kernel stage** | After the `galberik` CSSFontFace userland ARW, builds a **parked-thread / stale-kernel-stack kernel-call session** (`seq64.sh`, `fd16`/`fd18`, `run65.py`). Each named stale page performs one kernel call (`copyout`/`memcpy`); `kprep757.py` builds `payload_args` (pipe2 + IPv6 UDP socket overlap) and applies the root/JIT credential caps. | **`probe757` / `probe1410`** stale-GPU-PTE / GPU-vmid and fd-table tail-reclaim kernel R/W path: patches security flags/Debug Settings, unlocks `jitshm`, and runs the ELF loader. |
| **KASLR / slide** | `slide.py` uses the PF_ROUTE routing-socket leak, then applies the 14.10 offsets. | Kraken's probe performs its own KASLR/slide handling and kernel write path. |
| **ELF loader / HEN** | `fulljit.py` maps stock `elfldr-v0.28` into `jitshm`, calls its entry with the constructed `payload_args`, waits for TCP 9021, then the runner sends the bundled AniketosHEN `bootstrapper.elf` and verifies 5055/9048. | Leaves stock `elfldr-v0.28` on TCP 9021; Inkjet/host sends or pulls the bootstrapper to start AniketosHEN. |
| **Distribution** | Narrower 14.10 research path: CLI with high-level progress/ETA, compressed bootstrapper unpacked on first use. | Broader community distribution: in-page UI, 14.00+14.10 support, Tester server. |

Shared foundations: both use the `galberik-userland` CSSFontFace WebKit chain
(Andrew-dll), stock `elfldr` (ps5-payload-dev), and the source-rebuilt
AniketosHEN bootstrapper. Neither provides cold-boot persistence; both are
per-boot after the exploit runs.

---

## What is this?

A one-command macOS runner for a **PS5 14.10** jailbreak path:

```text
User's Guide WebView (PS5 14.10)
  └─ galberik WebKit chain (userland ARW + native primitives)
       └─ beacon command console (zkOCmd / zkOJob)
            └─ Mac runner drives:
                 seq64.sh → fd16/fd18 parked-thread kernel calls
                 kprep757.py prepare/readchain/write/caps
                 fulljit.py + elfldr-v0.28 entry
                 TCP 9021 → AniketosHEN bootstrapper.elf
                 verify HTTP 5055 / control 9048
```

**Use only on hardware you own and are authorised to test.** Keep the PS5 off
PSN, use a throw-away profile, and disable automatic updates.

---

## Quick start

Requirements: macOS, Python 3, `openssl`, and a PS5 on **14.10** on the same
LAN. The host needs TCP 443 and UDP 53; if macOS refuses those ports, run the
runner with `sudo` (or use your own network redirect).

```sh
git clone https://github.com/thelogicalgate/PS5-TLG-Jailbreak.git
cd PS5-TLG-Jailbreak

python3 run_1410_hen.py --check       # banner + preflight + host/DNS status
python3 run_1410_hen.py --setup-only  # start host + fake DNS, print PS5 steps
python3 run_1410_hen.py               # full run (waits for a fresh Guide page)
```

You can also double-click `run_1410_hen.command`.

Useful options:

```sh
python3 run_1410_hen.py --ps5 <console-ip>
python3 run_1410_hen.py --host-ip <mac-lan-ip>
python3 run_1410_hen.py --attempts 1 --max-extra-batches 4
python3 run_1410_hen.py --page-timeout 1800
python3 run_1410_hen.py --verbose       # include raw driver/boot output
```

By default the runner prints only high-level progress lines with the current
time and an ETA remaining; full driver output still goes to the orchestrator
log under `working-set/v19/work/`.

### On the PS5

1. Unload any running AniketosHEN from Toolbox before a full run.
2. Set the console DNS to manual:
   - **Primary DNS:** the Mac LAN IP printed by the runner
   - **Secondary DNS:** `0.0.0.0`
3. Open **Settings → User's Guide** and leave it open. Accept the self-signed
   certificate once (`Advanced → Proceed once`).
4. The runner detects the fresh page, runs the kernel chain, loads
   `elfldr-v0.28`, sends the AniketosHEN bootstrapper over TCP 9021, and
   verifies ports 5055 / 9048.

Do not close, reload, or navigate the Guide while the runner is working. The
runner always resets `beacon/cn.js` to idle before exiting.

---

## Notes / limitations

- **PS5 14.10 only** in the current public package.
- **No cold-boot persistence.** Rest Mode preserves the HEN daemon/ShellUI on
  the tested path; if the Connect web server on 5055 does not answer after
  resume, toggle the Connect/Toolbox web server once. A cold reboot requires
  re-running this exploit path.
- `services.kstuff=true` in `/api/v1/console` is an AniketosHEN ready marker;
  it can be set even when kstuff autoload is disabled or skipped. It is not by
  itself proof that kstuff is running.
- The runner keeps page-pipe writes at `<= 0x800` bytes and uses kernel
  virtual addresses for kernel copyout; do not feed user/XOM virtual addresses
  to kernel `copyout`.
- Logs and state are written under `working-set/v19/work/`; treat them as
  private to your console.

---

## Repository layout

| Path | Purpose |
|---|---|
| `run_1410_hen.py` / `.command` | Mac-side orchestrator |
| `host.py` | Restricted HTTPS host + fake DNS + dynamic host-IP endpoint |
| `scripts/fakedns.py` | Fake DNS server |
| `document/en/ps5/` | User's Guide exploit page and runtime payload |
| `artifacts/aniketoshen-1400/` | LZMA-compressed AniketosHEN bootstrapper + SHA-1 |
| `working-set/v19/` | Parked-thread/kernel-call drivers and channel helpers |
| `certs/README.md` | Certificate generation note (no private key shipped) |
| `14.10.md` | 14.10-specific flow and caveats |
| `AGENTS.md` | Safe step-by-step instructions for AI assistants to set up and guide a run |
| `CREDITS.md` | Research and component credits |
| `UPSTREAM.md` | Upstream sources and vendored files |

## AI-assisted setup

Point your AI assistant at [`AGENTS.md`](AGENTS.md) for safe, step-by-step
setup instructions: prerequisite checks, starting the local host/DNS, guiding
the PS5 DNS/User's Guide steps, and running the chain only after you confirm
the console is ready.

---

## Credits and license

See [CREDITS.md](CREDITS.md) for the full research and component credits, and
[UPSTREAM.md](UPSTREAM.md) for vendored sources.

MIT — see [LICENSE](LICENSE).

Follow: `(x.com/thelogicalgate/github.com/thelogicalgate)`
