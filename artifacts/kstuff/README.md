# kstuff (14.10 no-TF experimental build)

`kstuff-ng-14.10-notf-fpkgp2.elf` is a prebuilt experimental kstuff-ng payload
for PS5 14.10, built from the `mja00/kstuff-ng` branch `feat/14.00-no-tf`
(commit `ceb9959`) with:

```sh
make -j"$(nproc)" \
  KSTUFF_KELF_NO_TF=1 \
  FPKG_FW_14_PLUS=1 \
  KSTUFF_FPKG_P2=1
```

It is loaded by the standalone TLG-Tile offline page after AniketosHEN starts.
It implements the no-TF 14.xx startup path (avoiding ring-0 single-step/debug
registers) and the experimental P2 FPKG `verifyImage` hook. This is an
experimental payload: no-TF mode intentionally omits the normal
debug-register/crypto hooks, so full upstream kstuff feature parity is not
claimed.

Upstream project: <https://github.com/EchoStretch/kstuff-ng>  
Experiment branch: <https://github.com/mja00/kstuff-ng/tree/feat/14.00-no-tf>

License: GPL-3.0 (see `LICENSE` in this directory). The corresponding source
is available from the upstream branch above; build fixes/notes are documented
in the docs-only PR to `mja00/kstuff-ng`.
