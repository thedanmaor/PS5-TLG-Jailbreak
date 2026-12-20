#!/usr/bin/python3 -I
# -*- coding: utf-8 -*-
# kwalk.py — THE SYSCTL TREE OF THE CONSOLE THROUGH THE CONSOLE PAGES (the Mac side; 2026-12-18).
#   One console page stays loaded; every question to the kernel is ONE job: a chain of sysctl calls (syscall 202) with the name buffers,
#   the length words and the rooms laid out in the page's block before the chain and read back after it. The errno comes from every
#   call the job asks about (the page reads libkernel's error word after the call).
#   ask FROM TO [PREFIX …]     for every child FROM..TO: sysctl(prefix + child, oldp 0, &size) — exists? leaf (errno 0, its size), inner, refused
#   names OID …                sysctl.name of each oid ([0, 1] + oid): the dotted name
#   value OID [SIZE]           sysctl(oid, room, &len): the value; longer than the block: a mapping at the hint, shipped in pieces
#   next                       the kernel's own walker tried five ways ([0,2]; [0,2,0]; [0,2,1]; [0,2,1,1]; name2oid of kern.ostype)
#   walk                       the whole tree by asking: the root as [N, K] for second numbers K (a one-number name answers EINVAL for
#                              a real node and for a missing one alike — measured 17:13), then every node's children 0.. until a block
#                              of a hundred is empty at its end; a child that is no leaf is asked for children itself — has it none, it
#                              is a REFUSED node; then the names of all and
#                              the values of the leaves (up to 2000 bytes each in the block; --long-to N reads longer ones through a mapping)
#   selftest                   the same walk against a stand-in for the page and the kernel's sysctl: every offset, length and parse
#   It writes nothing but its own results (/tmp/v19/work/console/). Every job and its answer is also in console-<date>.log (cn.py).
import argparse, importlib.util, json, os, struct, sys, time

SPEC = importlib.util.spec_from_file_location('cn', '/tmp/v19/merge/cn.py')
cn = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cn)
SYS = 202      # the syscall number of sysctl, from the source's own table: the pages of v60 call poc_syscall(202, …); check62's set holds '202'
ENOENT = 2
EPERM = 1
EINVAL = 22
EISDIR = 21
ENOTDIR = 20
ERR_CALLS = 13   # calls a job may carry when every call's errno is wanted: the page of v62 groups forty CALLS a chain, a chain takes forty
                 # ENTRIES, and a call with its errno is three — the thirteenth call is the thirty-ninth entry (a bigger job is refused, not lethal)
OUT = '/tmp/v19/work/console'


class Refused(Exception):
    pass


for _k, _v in (('CN_LOG', 'LOG'), ('CN_CMD', 'CMD'), ('CN_DIR', 'CDIR')):     # the stand-in points every driver at its own log and command file
    if os.environ.get(_k):
        setattr(cn, _v, os.environ[_k])
_PIPE = [False]


def _send(o, label, timeout):
    """a job object goes as JSON; a string is already the source of the function the page is to run (seen on the console 17:04: a
       function source put through json.dumps arrived as a string and the page said 'undefined is not an object (o.c.length)')"""
    a = cn.send(o if isinstance(o, str) else json.dumps(o, separators=(',', ':')), timeout, label)
    if not a.get('ok'):
        raise Refused('the page answered with an error: %s' % a.get('er'))
    return a['v']


def fix_pipe():
    """after every page load. v62's page takes the pipe's write end from the high half of the pipe result, and that half is empty on the
       console (seen 2026-12-18 16:57: "the pipe is 15 and 0"): the write end is the read end + 1, as v60's page had it — proven on the
       console at 16:59: fds 15 and 16 both answer fcntl F_GETFL with 2, 17 is closed. Sets the page's zkOWf from the Mac and proves both ends."""
    v = _send('function () { return [zkORf, zkOWf]; }', 'the pipe', 20.0)
    r, w = int(v[0]), int(v[1])
    if w != r + 1:
        _send('function () { zkOWf = zkORf + 1; return zkOWf; }', 'the pipe set from the Mac', 20.0)
    g = _send(dict(c=[[92, [r, 3, 0, 0, 0, 0]], [92, [r + 1, 3, 0, 0, 0, 0]]], e=[]), 'the pipe proved', 20.0)
    _PIPE[0] = int(g['r'][0]) != -1 and int(g['r'][1]) != -1
    return r, r + 1, _PIPE[0]


def real_send(o, label, timeout=40.0):
    if not _PIPE[0]:
        fix_pipe()
    return _send(o, label, timeout)


def pack_oid(oids):
    """the ints of an oid as the kernel takes them (32 bit, little endian), padded to whole 8-byte words; at most six (a slot of 24 bytes)"""
    assert 1 <= len(oids) <= 6, ('an oid of more than six numbers does not fit its slot', oids)
    b = struct.pack('<%di' % len(oids), *oids)
    return b + b'\0' * (-len(b) % 8)


def word(hx):
    b = bytes.fromhex(hx or '')
    return struct.unpack('<Q', b + b'\0' * (8 - len(b)))[0]


def ask_many(send, queries, label=''):
    """{(prefix, child): (errno, size)} — sysctl(prefix + child, oldp 0, &size); one job ERR_CALLS questions; errno 0 = a leaf"""
    out = {}
    for k in range(0, len(queries), ERR_CALLS):
        part = queries[k:k + ERR_CALLS]
        pre, po, calls = [], [], []
        for j, (prefix, ch) in enumerate(part):
            at = 0x100 + 0x20 * j
            pre += [[at, pack_oid(list(prefix) + [ch]).hex()], [at + 0x18, '0' * 16]]
            calls.append([SYS, ['q+0x%x' % at, len(prefix) + 1, 0, 'q+0x%x' % (at + 0x18), 0, 0]])
            po.append([at + 0x18, 8])
        v = send(dict(c=calls, e=list(range(len(calls))), pre=pre, po=po), label or 'ask %s.%s …' % ('.'.join(map(str, part[0][0])), part[0][1]))
        err = dict(zip(v['ei'], v['e']))
        for j, q in enumerate(part):
            out[q] = (0 if int(v['r'][j]) == 0 else err.get(j, -1), word(v['p'].get(str(0x100 + 0x20 * j + 0x18))))
    return out


ROOT_WIDE, ROOT_NARROW = 32, 128      # the root: numbers below 32 are asked with second numbers 0..127, the rest with 0..31


def root_children(send, log):
    """the top level: {N: (EISDIR, size)}. A one-number name answers EINVAL for a real node and for a missing number alike (the
       console, 17:13: [1], [2], [999] and [0..12] all 22, with every pointer shape), so N exists iff some second number K makes
       [N, K] answer something other than ENOENT ([1,999] -> 2, [999,999] -> 2, [1,14] -> 21, [1,1] -> 0)"""
    out, asked = {}, 0
    plan = [(n, ROOT_NARROW if n < ROOT_WIDE else 32) for n in range(1, 2 * ROOT_WIDE)]      # not 0: the magic namespace
    for k in range(0, len(plan), ERR_CALLS):
        part = plan[k:k + ERR_CALLS]
        got = ask_many(send, [((n,), c) for n, w in part for c in range(w)])
        asked += sum(w for _, w in part)
        for n, w in part:
            hit = [c for c in range(w) if got[((n,), c)][0] != ENOENT]
            if hit:
                out[n] = (EISDIR, got[((n,), hit[0])][1])
        log('   the root: top-level numbers %d..%d asked (%d questions so far): %d exist' % (part[0][0], part[-1][0], asked, len(out)))
    return out


def children_of(send, prefix, log):
    """{child: (errno, size)} of every child of the node prefix: blocks of a hundred until the last twenty of a block hold nothing.
       Two levels down and deeper a missing number answers ENOENT, a node EISDIR, a leaf 0 with its size (the console, 17:12)."""
    if not prefix:
        return root_children(send, log)
    out, base = {}, 0
    while base < 2000:
        got = ask_many(send, [(prefix, c) for c in range(base, base + 100)])
        hits = [c for (p, c) in got if got[(p, c)][0] not in (ENOENT, ENOTDIR)]        # ENOTDIR: a number below a leaf (the console, 17:40)
        answers = set(got[(prefix, c)][0] for c in hits)
        if len(hits) == 100 and len(answers) == 1 and answers != {0} and answers != {EISDIR}:
            log('   %s answers errno %d to every number: a node that wants a parameter, not scanned' % ('.'.join(map(str, prefix)), answers.pop()))
            return {}
        out.update(dict((c, got[(prefix, c)]) for c in hits))
        log('   asked %s children %d..%d: %d there' % ('.'.join(map(str, prefix)) or 'the root', base, base + 99, len(hits)))
        if not hits or max(hits) < base + 80:
            return out
        base += 100
    return out


def names(send, oids, timeout=40.0):
    """{oid: (errno, name)} — sysctl.name = sysctl([0, 1] + oid, 2 + len, a room of 64 bytes, &len); ERR_CALLS a job"""
    out = {}
    oids = [tuple(o) for o in oids]
    base = 0x100 + ERR_CALLS * 0x28       # the rooms begin where the last name slot ends
    for k in range(0, len(oids), ERR_CALLS):
        part = oids[k:k + ERR_CALLS]
        pre, po, calls = [], [], []
        for j, oid in enumerate(part):
            at, room = 0x100 + 0x28 * j, base + 64 * j
            pre += [[at, pack_oid([0, 1] + list(oid)).hex()], [at + 0x20, (64).to_bytes(8, 'little').hex()]]
            calls.append([SYS, ['q+0x%x' % at, 2 + len(oid), 'q+0x%x' % room, 'q+0x%x' % (at + 0x20), 0, 0]])
            po += [[at + 0x20, 8], [room, 64]]
        v = send(dict(c=calls, e=list(range(len(calls))), pre=pre, po=po), 'names %d..%d' % (k, k + len(part) - 1), timeout)
        err = dict(zip(v['ei'], v['e']))
        for j, oid in enumerate(part):
            if int(v['r'][j]) != 0:
                out[oid] = (err.get(j, -1), None)
            else:
                n = min(word(v['p'][str(0x100 + 0x28 * j + 0x20)]), 64)
                out[oid] = (0, bytes.fromhex(v['p'][str(base + 64 * j)])[:n].split(b'\0')[0].decode('latin1'))
    return out


def values(send, wanted, timeout=40.0):
    """{oid: (errno, size, bytes | None)} — sysctl(oid, room of its size, &len); as many leaves a job as the block and the page's
       grouping hold (ERR_CALLS names at 0x100, their rooms from 0x300 up to 0xe00, at most 2300 bytes read back); longer than 2000
       bytes: (0, size, None)"""
    out, todo, skipped = {}, list(wanted), []
    while todo:
        pre, po, calls, take, rest = [], [], [], [], []
        pipe, top, j = 0, 0xe00, 0
        for oid, size in todo:
            rs = max(16, -(-size // 16) * 16)
            if rs > 2000:
                skipped.append((oid, size))
            elif j >= ERR_CALLS or top - rs < 0x308 or pipe + rs + 8 > 2300:   # 0x308: where the thirteenth name slot ends
                rest.append((oid, size))
            else:
                at, room = 0x100 + 0x28 * j, top - rs
                top, pipe = room, pipe + rs + 8
                pre += [[at, pack_oid(list(oid)).hex()], [at + 0x20, rs.to_bytes(8, 'little').hex()]]
                calls.append([SYS, ['q+0x%x' % at, len(oid), 'q+0x%x' % room, 'q+0x%x' % (at + 0x20), 0, 0]])
                po += [[at + 0x20, 8], [room, rs]]
                take.append((oid, size, at, room, rs))
                j += 1
        todo = rest
        for oid, size in skipped:
            out[oid] = (0, size, None)
        skipped = []
        if not take:
            break
        v = send(dict(c=calls, e=list(range(len(calls))), pre=pre, po=po), 'values %d' % len(take), timeout)
        err = dict(zip(v['ei'], v['e']))
        for j, (oid, size, at, room, rs) in enumerate(take):
            n = word(v['p'].get(str(at + 0x20)))
            if int(v['r'][j]) != 0:
                out[oid] = (err.get(j, -1), n, None)
            else:
                out[oid] = (0, n, bytes.fromhex(v['p'][str(room)])[:min(n, rs)])
    return out


def long_value(send, oid, size, timeout=90.0):
    """(errno, size, bytes | None) of a leaf too long for the block: a mapping at the hint (pages, at least 64 KiB) takes the value; then
       pieces of 2300 bytes through the pipe, a job each"""
    ln = max(0x10000, -(-max(size, 1) // 0x1000) * 0x1000)
    v = send(dict(c=[[SYS, ['q+0x100', len(oid), 'ma', 'q+0x118', 0, 0]]], e=[0],
                  pre=[[0x100, pack_oid(list(oid)).hex()], [0x118, ln.to_bytes(8, 'little').hex()]], po=[[0x118, 8]], mm=[ln]),
             'long ' + '.'.join(map(str, oid)), timeout)
    en = 0 if int(v['r'][0]) == 0 else dict(zip(v['ei'], v['e'])).get(0, -1)
    n = min(word(v['p'].get(str(0x118))), ln)      # never read past the mapping, whatever the length word says
    if en:
        return en, n, None
    out = b''
    while len(out) < n:
        spec = 'ma+0x%x' % len(out)
        piece = bytes.fromhex(send(dict(c=[], pa=[[spec, min(2300, n - len(out))]]), 'piece %d' % len(out), timeout)['pa'][spec])
        if not piece:
            raise Refused('piece %d of the long value came back empty: the pipe moved nothing (stopped after %d of %d bytes)' % (len(out), len(out), n))
        out += piece
    return 0, n, out


def next_probe(send, timeout=40.0):
    """the kernel's own walker: sysctl([0,2] …) four ways and name2oid — (r, errno, the length word, the room as ints) a call"""
    asks = [([0, 2], None), ([0, 2, 0], None), ([0, 2, 1], None), ([0, 2, 1, 1], None), ([0, 3], b'kern.ostype\0')]
    pre, po, calls = [], [], []
    for j, (oid, newp) in enumerate(asks):
        at, room = 0x100 + 0x30 * j, 0x400 + 128 * j
        pre += [[at, pack_oid(oid).hex()], [at + 0x20, (128).to_bytes(8, 'little').hex()]]
        args = ['q+0x%x' % at, len(oid), 'q+0x%x' % room, 'q+0x%x' % (at + 0x20), 0, 0]
        if newp:
            pre.append([0x300, newp.hex()])
            args[4], args[5] = 'q+0x300', len(newp)
        calls.append([SYS, args])
        po += [[at + 0x20, 8], [room, 128]]
    v = send(dict(c=calls, e=list(range(len(calls))), pre=pre, po=po), 'sysctl.next five ways', timeout)
    err = dict(zip(v['ei'], v['e']))
    out = []
    for j, (oid, newp) in enumerate(asks):
        at, room = 0x100 + 0x30 * j, 0x400 + 128 * j
        blob = bytes.fromhex(v['p'][str(room)])
        out.append((oid, int(v['r'][j]) == 0, err.get(j, 0) if int(v['r'][j]) != 0 else 0, word(v['p'][str(at + 0x20)]),
                    list(struct.unpack('<32i', blob))))
    return out


def show(b):
    """a value as text: a string when it is one, an int when it is 1, 2, 4 or 8 bytes, else hex"""
    if b.endswith(b'\0') and b[:-1] and all(32 <= x < 127 for x in b[:-1]):
        return repr(b[:-1].decode('latin1'))
    if len(b) in (1, 2, 4, 8):
        return '%d (int%d)' % (int.from_bytes(b, 'little', signed=True), 8 * len(b))
    return b.hex() + ' (%d bytes)' % len(b)


def walk(send, log=lambda s: None, want_names=True, want_values=True, long_to=0, max_nodes=400):
    t0 = time.time()
    nodes, leaves, refused, err = [], [], [], {}
    todo = [((), 0)]
    while todo and len(nodes) < max_nodes:
        oid, size = todo.pop(0)
        kids = children_of(send, oid, log)
        if kids or oid == ():
            nodes.append(oid)
        else:
            refused.append((oid, size))
            continue
        cand = []
        for ch in sorted(kids):
            en, s = kids[ch]
            err[oid + (ch,)] = en
            (leaves if en == 0 else cand).append((oid + (ch,), s))
        todo += cand
    log('   %d nodes, %d leaves, %d refused (%d ms)' % (len(nodes), len(leaves), len(refused), round((time.time() - t0) * 1000)))
    res = dict(nodes=['.'.join(map(str, o)) or '<root>' for o in nodes], leaves=[], refused=[], ms=0)
    if want_names:
        nm = names(send, [o for o, _ in leaves] + [o for o, _ in refused] + [o for o in nodes if o])
    else:
        nm = {}
    name = lambda o: (nm.get(o, (0, None))[1]) or ('.'.join(map(str, o)) + ' (no name: errno %d)' % nm.get(o, (-1,))[0])
    vals = values(send, [w for w in leaves]) if want_values and leaves else {}
    for o, size in leaves:
        en, n, b = vals.get(o, (0, size, None))
        if b is None and n > 2000 and long_to and n <= long_to:
            en, n, b = long_value(send, o, n)
        res['leaves'].append(dict(oid='.'.join(map(str, o)), name=name(o), errno=en, size=n, hex=(b.hex() if b is not None else None)))
    for o, size in refused:
        res['refused'].append(dict(oid='.'.join(map(str, o)), name=name(o), errno=err.get(o, -1), size=size))
    res['ms'] = round((time.time() - t0) * 1000)
    return res, nm


def listing(res):
    L = []
    for x in sorted(res['leaves'], key=lambda x: [int(p) for p in x['oid'].split('.')]):
        b = bytes.fromhex(x['hex']) if x['hex'] is not None else None
        tail = show(b) if b is not None else ('NOT READ: %d bytes' % x['size'] if x['errno'] == 0 else 'REFUSED errno %d %s (the size word says %d)' % (x['errno'], cn.ERRNO.get(x['errno'], '?'), x['size']))
        L.append('%s %s () = %s' % (x['oid'], x['name'], tail))
    for x in sorted(res['refused'], key=lambda x: [int(p) for p in x['oid'].split('.')]):
        L.append('%s %s () = REFUSED NODE errno %d %s (the size word says %d)' % (x['oid'], x['name'], x['errno'], cn.ERRNO.get(x['errno'], '?'), x['size']))
    L.append('==== nodes: %s' % ', '.join(res['nodes']))
    return L


class Fake(object):
    """a stand-in for the page AND for the kernel's sysctl, for selftest: the block, the mapping, the errno word, ENOENT, ENOMEM, EPERM"""

    def __init__(self, tree):
        self.tree, self.blk, self.ma, self.stale = tree, bytearray(0x2e00), bytearray(0x40000), 0

    def buf(self, a):
        if a in (0, '0x0', '0', None):
            return None
        if isinstance(a, str):
            base, _, plus = a.partition('+')
            return (self.blk if base == 'q' else self.ma, int(plus, 16) if plus else 0)
        return None

    def put(self, oldp, oldlp, s):
        lb, lo = self.buf(oldlp)
        room = struct.unpack_from('<Q', lb, lo)[0]
        if self.buf(oldp) is None:
            struct.pack_into('<Q', lb, lo, len(s))
            return 0
        if room < len(s):
            struct.pack_into('<Q', lb, lo, len(s))
            return 12
        ob, oo = self.buf(oldp)
        ob[oo:oo + len(s)] = s
        struct.pack_into('<Q', lb, lo, len(s))
        return 0

    def sysctl(self, args):
        nb, no = self.buf(args[0])
        oid = struct.unpack_from('<%di' % int(args[1]), nb, no)
        if int(args[1]) == 1:
            return -1, EINVAL                       # a one-number name: EINVAL, real node or not (the console, 17:13)
        if oid[:2] == (0, 2) and self.buf(args[4]) is not None:
            return -1, EPERM                        # the "next" operator is gated (the console, 17:11)
        if oid[:2] == (0, 1):
            t = self.tree.get(tuple(oid[2:]))
            return (-1, ENOENT) if t is None else (self.put(args[2], args[3], t[2].encode() + b'\0'), 0)
        if oid[:2] == (0, 3):
            if self.buf(args[4]) is None:
                return -1, EINVAL                    # the name lookup without a name (the root scan asks [0, 3] so)
            sb, so = self.buf(args[4])
            want = bytes(sb[so:so + int(args[5])]).split(b'\0')[0].decode()
            for o, t in self.tree.items():
                if t[2] == want:
                    return self.put(args[2], args[3], struct.pack('<%di' % len(o), *o)), 0
            return -1, ENOENT
        t = self.tree.get(tuple(oid))
        if t is None:
            parent = self.tree.get(tuple(oid[:-1])) if len(oid) > 2 else None
            if parent is not None and parent[0] != 'node':
                return -1, ENOTDIR                  # a number below a leaf (the console, 17:40: [1,37,x] -> 20 for every x)
            return -1, ENOENT
        if t[0] == 'node':
            return -1, EISDIR
        if t[0] == 'refused':
            return -1, EPERM
        return self.put(args[2], args[3], t[1]), 0

    def send(self, o, label='', timeout=0):
        sizes = [3 if k in o.get('e', []) else 1 for k in range(len(o['c']))]      # the page's grouping as it is: forty CALLS a chain
        for k in range(0, len(sizes), 40):
            if sum(sizes[k:k + 40]) > 40:
                raise Refused('calls must be an array of one to forty calls')
        for off, hx in o.get('pre', []):
            b = bytes.fromhex(hx)
            self.blk[off:off + len(b)] = b
        r, e, ei = [], [], []
        for k, (n_, args) in enumerate(o['c']):
            res, en = self.syscall(n_, args)
            r.append(str(res))
            if k in o.get('e', []):
                ei.append(k)
                e.append(en if res == -1 else self.stale)
            if res == -1:
                self.stale = en
        return dict(r=r, e=e, ei=ei, p=dict((str(off), bytes(self.blk[off:off + ln]).hex()) for off, ln in o.get('po', [])),
                    pa=dict((spec, bytes(self.ma[self.buf(spec)[1]:self.buf(spec)[1] + ln]).hex()) for spec, ln in o.get('pa', [])),
                    ma='0x30004000' if o.get('mm') else '0x0')

    def syscall(self, n, args):
        return self.sysctl(args) if n == SYS else (-1, 78)      # every other number: ENOSYS, as the stand-in knows no other call


def fake_tree():
    t = {(): ('node', None, ''), (1,): ('node', None, 'kern'), (6,): ('node', None, 'hw'), (9,): ('node', None, 'vfs'),
         (1, 14): ('node', None, 'kern.cpus'), (1, 30): ('node', None, 'kern.sysv'), (1, 45): ('node', None, 'kern.proc')}

    def leaf(oid, name, val, kind='leaf'):
        t[oid] = (kind, val, name)
    leaf((1, 1), 'kern.ostype', b'FreeBSD\0')
    leaf((1, 2), 'kern.osrelease', b'0.0-prototype\0')
    leaf((1, 3), 'kern.osrevision', struct.pack('<i', 199506))
    leaf((1, 4), 'kern.version', b'r230171/releases/14.10 Sep 28 2026 02:18:33\0')
    leaf((1, 10), 'kern.hostname', b'\0')
    leaf((1, 8), 'kern.maxfiles', struct.pack('<i', 262144))
    leaf((1, 50), 'kern.a.long.one', bytes(range(256)) * 9)
    leaf((1, 51), 'kern.a.very.long.one', b'\xa5' * 70000)
    leaf((1, 21), 'kern.some.struct', bytes.fromhex('0f82206b000000007f680b00000000'))
    for c in (5, 6, 7, 11, 12, 13, 15, 16, 17, 18, 19):
        leaf((1, c), 'kern.ep%d' % c, b'x', 'refused')
    leaf((1, 14, 1), 'kern.cpus.id', struct.pack('<i', 7))
    leaf((1, 30, 1), 'kern.sysv.max', struct.pack('<i', 1))
    leaf((1, 45, 2), 'kern.proc.pid', struct.pack('<i', 2))
    leaf((6, 1), 'hw.machine', b'amd64\0')
    leaf((9, 1), 'vfs.magic', struct.pack('<i', 99999))
    return t


def selftest():
    tree = fake_tree()
    f = Fake(tree)
    bad = []
    res, nm = walk(f.send, lambda s: None, long_to=100000)
    got_nodes = sorted(tuple(int(p) for p in n.split('.')) if n != '<root>' else () for n in res['nodes'])
    want_nodes = sorted(o for o, t in tree.items() if t[0] == 'node')
    if got_nodes != want_nodes:
        bad.append('nodes %s != %s' % (got_nodes, want_nodes))
    got_ref = sorted(tuple(int(p) for p in x['oid'].split('.')) for x in res['refused'])
    want_ref = sorted(o for o, t in tree.items() if t[0] == 'refused')
    if got_ref != want_ref:
        bad.append('refused %s != %s' % (got_ref, want_ref))
    leaves = dict((tuple(int(p) for p in x['oid'].split('.')), x) for x in res['leaves'])
    want_leaves = sorted(o for o, t in tree.items() if t[0] == 'leaf')
    if sorted(leaves) != want_leaves:
        bad.append('leaves %s != %s' % (sorted(leaves), want_leaves))
    for o in want_leaves:
        x = leaves.get(o)
        t = tree[o]
        if not x:
            continue
        if x['name'] != t[2]:
            bad.append('name of %s: %r != %r' % (o, x['name'], t[2]))
        if x['errno'] != 0 or x['size'] != len(t[1]) or (x['hex'] is not None and bytes.fromhex(x['hex']) != t[1]):
            bad.append('value of %s: errno %s size %s (want %d) read %s' % (o, x['errno'], x['size'], len(t[1]), x['hex'] is not None))
    for x in res['refused']:
        if x['errno'] != EPERM:
            bad.append('errno of refused %s: %s' % (x['oid'], x['errno']))
    for r in listing(res)[:3]:
        print('   ' + r[:150])
    p = next_probe(f.send)
    print('   next probe on the stand-in: ' + '; '.join('%s -> r %s errno %d len %d ints %s' % ('.'.join(map(str, q[0])), 'ok' if q[1] else '-1', q[2], q[3], q[4][:4]) for q in p))
    print('KWALK SELFTEST: %d nodes, %d leaves, %d refused — %s' % (len(res['nodes']), len(res['leaves']), len(res['refused']), 'EVERY OFFSET AND VALUE AS EXPECTED' if not bad else 'FAILED: ' + ' | '.join(bad[:6])))
    return 0 if not bad else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('cmd', choices=['ask', 'names', 'value', 'next', 'walk', 'selftest'])
    ap.add_argument('args', nargs='*')
    ap.add_argument('--timeout', type=float, default=40.0)
    ap.add_argument('--no-values', action='store_true')
    ap.add_argument('--no-names', action='store_true')
    ap.add_argument('--long-to', type=int, default=0)
    ap.add_argument('--out', default='')
    a = ap.parse_args()
    send = lambda o, label, timeout=None: real_send(o, label, timeout or a.timeout)
    if a.cmd == 'selftest':
        return selftest()
    if a.cmd == 'ask':
        fr, to = int(a.args[0]), int(a.args[1])                      # ask FROM TO [PREFIX …]: the documented order
        prefix = tuple(int(x) for x in a.args[2:])
        if to < fr or to - fr > 200:
            raise SystemExit('ask FROM TO [PREFIX …] with TO at most 200 above FROM (got %d..%d)' % (fr, to))
        got = ask_many(send, [(prefix, c) for c in range(fr, to + 1)])
        for (p, c), (en, size) in sorted(got.items()):
            print('%s%d: %s' % ('.'.join(map(str, p)) + '.' if p else '', c, 'LEAF size %d' % size if en == 0 else 'errno %d %s (the size word says %d)' % (en, cn.ERRNO.get(en, '?'), size)))
        return 0
    if a.cmd == 'names':
        for oid, (en, name) in sorted(names(send, [tuple(int(x) for x in s.split('.')) for s in a.args]).items()):
            print('%s: %s' % ('.'.join(map(str, oid)), name if en == 0 else 'errno %d %s' % (en, cn.ERRNO.get(en, '?'))))
        return 0
    if a.cmd == 'value':
        oid = tuple(int(x) for x in a.args[0].split('.'))
        size = int(a.args[1]) if len(a.args) > 1 else ask_many(send, [(oid[:-1], oid[-1])])[(oid[:-1], oid[-1])][1]
        if size <= 2000:
            en, n, b = values(send, [(oid, size)])[oid]
        else:
            en, n, b = long_value(send, oid, size)
        print('%s: %s, %d bytes: %s' % (a.args[0], 'ok' if en == 0 else 'errno %d %s' % (en, cn.ERRNO.get(en, '?')), n, show(b) if b is not None else 'NOT READ'))
        return 0 if en == 0 else 2
    if a.cmd == 'next':
        for oid, ok, en, n, ints in next_probe(send):
            print('%-12s r %s errno %d %-9s length word %d; the room: %s' % ('.'.join(map(str, oid)) + (' + newp' if oid == [0, 3] else ''), '0' if ok else '-1', en, cn.ERRNO.get(en, '') if not ok else '', n, ints[:max(1, n // 4)] if ok else ''))
        return 0
    t0 = time.time()
    res, nm = walk(send, lambda s: print(s), not a.no_names, not a.no_values, a.long_to)
    os.makedirs(OUT, exist_ok=True)
    base = a.out or OUT + '/sysctl-walk-%s' % time.strftime('%Y%m%d-%H%M%S')
    text = '\n'.join(listing(res)) + '\n'
    open(base + '.json', 'w', encoding='utf8').write(json.dumps(res, ensure_ascii=False) + '\n')
    open(base + '.txt', 'w', encoding='utf8').write(text)
    assert open(base + '.txt', encoding='utf8').read() == text
    print(text[-1800:])
    print('KWALK: %d nodes, %d leaves (%d read, %d refused), %d refused nodes; %d ms; written %s.txt and .json' % (
        len(res['nodes']), len(res['leaves']), sum(1 for x in res['leaves'] if x['hex'] is not None), sum(1 for x in res['leaves'] if x['errno']),
        len(res['refused']), res['ms'], base))
    return 0


if __name__ == '__main__':
    sys.exit(main())
