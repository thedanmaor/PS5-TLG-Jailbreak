//#region 14.10
const GEOMETRY = {
  firmware: '14.10',
  calibrated: true,
  early_string_index: 1509,
  // Research fork 2026-12-06: dash offset is bucket-dependent. Current
  // buckets 0x3620/0x3800 measure dash == string plan (EDI 1509); the
  // negative-shift bucket 0x3940 measured string+1 (would need 1510) but
  // hasn't recurred post-reboot. Reverted to 1509 for the current heap;
  // if 0x3940 reappears, gate the +1 on shift < 0.
  early_dash_index: 1509,
  stage_bias_cells: 11,
  winner_anchor: 41,
  expected: null,
};
//#endregion
