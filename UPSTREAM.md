# Upstream and vendored runtime

This repository is the public distribution of **TLG's Jailbreak** for PS5
14.10. It contains the runtime pieces needed by the Mac-side runner; the full
private research logs and console dumps are intentionally not included.

## Main upstream pieces

- `document/en/ps5/src/**` and `host.py`: based on
  [Andrew-dll/galberik-userland](https://github.com/Andrew-dll/galberik-userland)
  (MIT), with 14.10 calibration/runtime changes, the parked-thread command
  console, dynamic host-IP injection, and host path restrictions from this
  project's research fork.
- `document/en/ps5/src/poc/probe757_payload.elf`: stock `elfldr-v0.28` from
  [ps5-payload-dev/elfldr](https://github.com/ps5-payload-dev/elfldr), as
  distributed in [MotoSquid/PS5-14.00-Debug-Menu](https://github.com/MotoSquid/PS5-14.00-Debug-Menu).
  License notice: `document/en/ps5/src/poc/probe757_payload.LICENSE`.
- `artifacts/aniketoshen-1400/bootstrapper.elf.lzma`: LZMA-compressed
  source-rebuilt AniketosHEN bootstrapper from the MotoSquid
  `14.00-aniketoshen-source` release assets. It is unpacked automatically to
  `bootstrapper.elf` on first send. SHA-1 is recorded in
  `artifacts/aniketoshen-1400/bootstrapper.elf.sha1`.
- `scripts/fakedns.py`: FakeDNS by Crypt0s (with the project's local patches).
- `working-set/v19/**`: the parked-thread/stale-page kernel-call drivers and
  `kprep757`/`fulljit`/`elfldr` loader chain used for PS5 14.10.

## Not included

Private research notes (`STATE.md`, `SESSION_HANDOFF.md`), console dumps,
host logs, personal LAN/console identifiers, and local certificate private keys
are not part of this repository.
