#!/usr/bin/python3 -I
# -*- coding: utf-8 -*-
# cn.py — THE SHELL OF THE CONSOLE (the Mac side of v62, 2026-12-18). The console page (one load of the guide = one session) loads
#   galberik/beacon/cn.js four times a second by a script tag and runs the JavaScript it finds. This writes ONE command there —
#   zkOCmd(id, expiry, fn) — waits for the answer (beacon CNR id|part|parts|json, in parts of 1200 characters) in host.log, and prints it.
#   It never writes host.log and never touches host.py or the served tree; it writes one file, the command file, and puts it back to idle
#   once the answer is in (a page also refuses an id it has already run and a command past its expiry, so a stale file cannot run twice).
#   The page holds the means only (chains, the pipe, the errno, mmap at the hint, zkOJob the generic executor): the intelligence is here.
#   COMMANDS   ping | call SYS A0 … [; SYS A0 …] [+err 0,2] [+pre OFF HEX] [+post OFF LEN] [+mmap LEN] [+keep] | job '{json}' | js 'CODE' |
#              bar 'TEXT' | mmap [LEN] | rd ADDR LEN | wr ADDR HEX | reload | wait [--after T] [--timeout S] | watch | plan FILE
#   ARGUMENTS  of a call: a number (decimal or 0x…), q+N (the page's block + N), ma+N (the mapping at the hint + N), or a path (/…):
#              its bytes go into the block at 0x100 and the argument becomes q+0x100. +err: the calls whose errno is wanted;
#              +pre/+post: bytes of the block written before the chain / read after it; +mmap: a fresh mapping first; +keep: the pipe
#              is not drained first (bytes the job before wrote are read).
#   OPTIONS    --log PATH (default <repo>/host.log) --cmd PATH (default <repo>/beacon/cn.js)
#              --timeout S (15) --json (the answer as it came) --force (send without asking first whether a session answers)
#   Every command and its answer is appended to /tmp/v19/work/console/console-<date>.log as one JSON line each (the record of a session).
#   Exit codes: 0 answered; 2 the page answered with an error; 3 no session answered; 4 the shell could not send.
import argparse, json, os, re, sys, time
import fcntl
# realpath: this module is loaded through the /tmp/v19 symlink by kwalk.py
PROJ = os.path.abspath(os.path.join(os.path.dirname(os.path.realpath(__file__)), '..', '..', '..'))
LOG = PROJ + '/host.log'
CMD = PROJ + '/beacon/cn.js'
CDIR = '/tmp/v19/work/console'
IDLE = '/* none */\n'
ERRNO = {1: 'EPERM', 2: 'ENOENT', 3: 'ESRCH', 4: 'EINTR', 5: 'EIO', 6: 'ENXIO', 7: 'E2BIG', 8: 'ENOEXEC', 9: 'EBADF', 10: 'ECHILD', 11: 'EDEADLK', 12: 'ENOMEM', 13: 'EACCES', 14: 'EFAULT',
         15: 'ENOTBLK', 16: 'EBUSY', 17: 'EEXIST', 18: 'EXDEV', 19: 'ENODEV', 20: 'ENOTDIR', 21: 'EISDIR', 22: 'EINVAL', 23: 'ENFILE', 24: 'EMFILE', 25: 'ENOTTY', 26: 'ETXTBSY', 27: 'EFBIG',
         28: 'ENOSPC', 29: 'ESPIPE', 30: 'EROFS', 31: 'EMLINK', 32: 'EPIPE', 33: 'EDOM', 34: 'ERANGE', 35: 'EAGAIN', 36: 'EINPROGRESS', 37: 'EALREADY', 38: 'ENOTSOCK', 39: 'EDESTADDRREQ',
         40: 'EMSGSIZE', 41: 'EPROTOTYPE', 42: 'ENOPROTOOPT', 43: 'EPROTONOSUPPORT', 44: 'ENOTCONN', 45: 'EISCONN', 46: 'ENAMETOOLONG', 47: 'ELOOP', 48: 'EHOSTUNREACH', 49: 'ENOTEMPTY',
         50: 'EPROCLIM', 51: 'EUSERS', 52: 'EDQUOT', 53: 'ESTALE', 54: 'EREMOTE', 55: 'EBADRPC', 56: 'RPCMISMATCH', 57: 'EPROCUNAVAIL', 58: 'EPROCLIM', 59: 'ENOENT', 60: 'ENOSPC', 61: 'ECONNREFUSED',
         62: 'ELOOP', 63: 'ENAMETOOLONG', 64: 'EHOSTDOWN', 65: 'EHOSTUNREACH', 66: 'ENOTEMPTY', 67: 'EPROCLIM', 68: 'EUSERS', 69: 'EDQUOT', 70: 'ESTALE', 71: 'EBADMSG', 72: 'ECANCELED', 73: 'EIDRM',
         74: 'ENOENT', 75: 'EILSEQ', 76: 'ENOATTR', 77: 'EDOOFUS', 78: 'ENOSYS', 79: 'ENOTCAPABLE', 80: 'EPWOF', 81: 'EINTEGRITY', 82: 'EACCES'}
RX = re.compile(r'\[LOG\] beacon (CN|CNR) (.*?)\|@(-?\d+)\|T(\d+)\s*$')
RX_ALIVE = re.compile(r'^(\S+) ALIVE after the plan; run (\S+); the module (\S+); the stage (\S+); errno_fn (\S+) \((\d+) ms since the plan\)$')
RX_CNR = re.compile(r'^(\d+)\|(\d+)\|(\d+)\|(.*)$', re.S)


def fail(msg, code):
    print(msg, file=sys.stderr)
    raise SystemExit(code)


def logsize():
    try:
        return os.path.getsize(LOG)
    except OSError:
        return 0


def tail_text(nbytes):
    """the last nbytes of the log as text (lines are split on \\n only: the log holds bare carriage returns)"""
    try:
        with open(LOG, 'rb') as f:
            f.seek(max(0, logsize() - nbytes))
            return f.read().decode('utf8', 'replace')
    except OSError:
        return ''


def new_lines(off):
    """(offset after, [lines]) of what the log holds beyond off: whole lines, split on \\n only"""
    try:
        size = os.path.getsize(LOG)
    except OSError:
        return 0, []   # no log yet
    if size < off:
        off = 0   # the log was made anew
    try:
        with open(LOG, 'rb') as f:
            f.seek(off)
            data = f.read()
    except OSError:
        return off, []
    cut = data.rfind(b'\n')
    if cut < 0:
        return off, []
    return off + cut + 1, [l for l in data[:cut].decode('utf8', 'replace').split('\n') if l]


def next_id():
    os.makedirs(CDIR, exist_ok=True)
    p = CDIR + '/next-id.txt'
    old = 0
    if os.path.isfile(p):
        try:
            old = int(open(p).read().strip() or 0)
        except ValueError:
            old = 0
    i = max(old + 1, int(time.time() * 1000) % 1000000000)
    open(p, 'w').write('%d\n' % i)
    return i


def record(kind, obj):
    os.makedirs(CDIR, exist_ok=True)
    with open(CDIR + '/console-%s.log' % time.strftime('%Y%m%d'), 'a', encoding='utf8') as f:
        f.write(json.dumps(dict(kind=kind, wall=time.strftime('%H:%M:%S'), **obj), ensure_ascii=False) + '\n')


def put_cmd(text):
    os.makedirs(os.path.dirname(CMD), exist_ok=True)
    tmp = CMD + '.tmp'
    with open(tmp, 'w', encoding='utf8') as f:
        f.write(text)
    os.replace(tmp, CMD)
    assert open(CMD, encoding='utf8').read() == text, 'the command file does not read back as written'


def console_now():
    """the console's clock as it stands now, in ms — its clock is NOT the Mac's (seen on the console 2026-12-18: ahead by more than a
       command's validity, so every command "came too late"). The page's newest line says T (its load, by the console's clock) and @ms
       (the line's age by the same clock); the age of the log's last write is added. No line yet: the Mac's clock."""
    newest = None
    for l in reversed(tail_text(300000).split('\n')):
        m = RX.search(l)
        if m and m.group(1) in ('CN', 'CNR'):
            newest = m
            break
    if newest is None:
        return int(time.time() * 1000)
    try:
        age = max(0, int(time.time() * 1000) - int(os.path.getmtime(LOG) * 1000))
    except OSError:
        age = 0
    return int(newest.group(4)) + int(newest.group(3)) + age


def send(fn_src, timeout=15.0, label='', quiet=False):
    """writes zkOCmd(id, expiry, fn) into the command file and waits for the answer; returns the answer object, or raises SystemExit.
       ONLY ONE DRIVER SPEAKS AT A TIME (seen on the console 2026-12-18 17:28: two drivers wrote the one command file within one
       poll, the first command was overwritten before the page polled it, and its driver waited a minute): an exclusive flock on
       work/console/send.lock is held from the id to the answer; a second driver waits for it."""
    os.makedirs(CDIR, exist_ok=True)
    lock = open(CDIR + '/send.lock', 'a')
    fcntl.flock(lock, fcntl.LOCK_EX)
    try:
        return send_locked(fn_src, timeout, label, quiet)
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()


def send_locked(fn_src, timeout=15.0, label='', quiet=False):
    i = next_id()
    off = logsize()
    exp = console_now() + int(timeout * 1000) + 5000
    put_cmd('zkOCmd(%d, %d, %s);\n' % (i, exp, fn_src))
    t0 = time.time()
    parts, n, said = {}, None, []
    while time.time() - t0 < timeout + 2:
        off, lines = new_lines(off)
        for l in lines:
            m = RX.search(l)
            if not m:
                continue
            tag, data = m.group(1), m.group(2)
            if tag == 'CN' and ('command %d ' % i) in data:
                said.append(data)
            if tag == 'CNR':
                mm = RX_CNR.match(data)
                if mm and int(mm.group(1)) == i:
                    n = int(mm.group(3))
                    parts[int(mm.group(2))] = mm.group(4)
        if n is not None and len(parts) == n:
            text = ''.join(parts[k] for k in range(n))
            put_cmd(IDLE)
            try:
                a = json.loads(text)
            except ValueError:
                fail('the answer of %d does not parse as JSON: %s' % (i, text[:200]), 4)
            a['_ms'] = round((time.time() - t0) * 1000)
            record('answer', dict(id=i, label=label, answer=a))
            return a
        time.sleep(0.05)
    put_cmd(IDLE)
    record('no-answer', dict(id=i, label=label, said=said))
    if said:
        fail('the page said: %s' % ' | '.join(said), 3)
    fail('NO ANSWER to %d (%s) in %.0f s: no console page is polling, or the page is dead or busy' % (i, label or 'command', timeout), 3)


def js_body(code):
    return 'async function () {\n%s\n}' % code


def num(s):
    s = s.strip()
    return int(s, 16) if s.lower().startswith('0x') else int(s, 0)


def argify(tok, pre, at):
    """a call argument as the page takes it: a number, q+N, ma+N; a path goes into the block"""
    if tok.startswith('/'):
        b = tok.encode('latin1') + b'\0'
        pre.append([at, b.hex()])
        a = 'q+0x%x' % at
        return a, at + len(b)
    if re.match(r'^(q|ma)(\+0x[0-9a-fA-F]+|\+\d+)?$', tok):
        base, _, plus = tok.partition('+')
        return '%s+0x%x' % (base, num(plus) if plus else 0), at
    return num(tok), at


def show_job(a, out):
    v = a.get('v') if a.get('ok') else None
    if not a.get('ok'):
        out('ERROR from the page: %s' % a.get('er'))
        return 2
    r, e, ei = v.get('r', []), v.get('e', []), v.get('ei', [])
    for k, x in enumerate(r):
        n = int(x)
        line = '  call %d: %s (%s)' % (k, x, '0x%x' % (n & 0xffffffffffffffff))
        if k in ei:
            en = e[ei.index(k)]
            line += '  errno %d %s' % (en, ERRNO.get(en, '?'))
        out(line)
    for key, name in (('p', 'the block'), ('pa', 'absolute')):
        for where, hx in (v.get(key) or {}).items():
            out('  %s %s (%d bytes):' % (name, where, len(hx) // 2))
            dump(bytes.fromhex(hx) if hx else b'', out)
    for k, w in enumerate(v.get('w', [])):
        out('  absolute write %d: write %s, read %s' % (k, w[0], w[1]))
    if v.get('pw'):
        out('  pipe writes of the absolute reads: %s' % ', '.join(v['pw']))
    if v.get('cut'):
        out('  CUT: the pipe held more than was read back')
    if v.get('ma') and v.get('ma') != '0x0':
        out('  the mapping at the hint: %s' % v['ma'])
    out('  (%d ms in the page, %d ms the round trip)' % (v.get('ms', 0), a.get('_ms', 0)))
    return 0


def dump(b, out):
    for o in range(0, len(b), 16):
        c = b[o:o + 16]
        out('    %04x  %-47s  %s' % (o, ' '.join('%02x' % x for x in c), ''.join(chr(x) if 32 <= x < 127 else '.' for x in c)))


def last_session():
    """(tag, run, T) of the newest ALIVE line of the log, or None"""
    for l in reversed(tail_text(400000).split('\n')):
        m = RX.search(l)
        if m and m.group(1) == 'CN':
            a = RX_ALIVE.match(m.group(2))
            if a:
                return a.group(1), a.group(2), m.group(4)
    return None


def wait_session(after=None, timeout=120.0, quiet=False):
    off = logsize()
    t0 = time.time()
    seen = last_session()
    while time.time() - t0 < timeout:
        off, lines = new_lines(off)
        for l in lines:
            m = RX.search(l)
            if m and m.group(1) == 'CN':
                a = RX_ALIVE.match(m.group(2))
                if a and m.group(4) != after:
                    print('CONSOLE UP: page %s, run %s, module %s, %s ms after the plan (session T%s)' % (a.group(1), a.group(2), a.group(3), a.group(6), m.group(4)))
                    return a.group(1), a.group(2), m.group(4)
        time.sleep(0.2)
    if not quiet:
        print('NO CONSOLE CAME UP in %.0f s%s' % (timeout, (' (the session before was %s)' % (seen[0],)) if seen else ''))
    return None


def run(argv=None):
    global LOG, CMD, CDIR
    ap = argparse.ArgumentParser(add_help=True, description='the shell of the console (v65)')
    ap.add_argument('--log', default=LOG)
    ap.add_argument('--cmd', default=CMD)
    ap.add_argument('--timeout', type=float, default=15.0)
    ap.add_argument('--json', action='store_true')
    ap.add_argument('--force', action='store_true')
    ap.add_argument('--quiet', action='store_true')
    ap.add_argument('--dir', default=CDIR, help='where the ids and the record of the shell live (default %s)' % CDIR)
    ap.add_argument('command', nargs='?')
    ap.add_argument('args', nargs='*')
    a = ap.parse_args(argv)
    LOG, CMD, CDIR = a.log, a.cmd, a.dir
    out = (lambda s: None) if a.quiet else print
    c = a.command or 'ping'
    if c in ('-h', '--help', 'help'):
        ap.print_help()
        return 0
    if c == 'wait':
        after = a.args[0] if a.args else (last_session() or (None, None, None))[2]
        return 0 if wait_session(after, a.timeout, a.quiet) else 3
    if c == 'watch':
        off = logsize()
        t0 = time.time()
        last = time.time()
        while time.time() - t0 < a.timeout:
            off, lines = new_lines(off)
            for l in lines:
                m = RX.search(l)
                if m:
                    out('%s %s %s' % (time.strftime('%H:%M:%S'), m.group(1), m.group(2)[:160]))
                    last = time.time()
            if time.time() - last > 20:
                out('%s THE PAGE HAS BEEN SILENT FOR 20 s — it is dead or gone: reload the guide' % time.strftime('%H:%M:%S'))
                return 3
            time.sleep(0.2)
        return 0
    # ---- is a session there? one ping answers that (a dead page cannot, a busy page answers late)
    if c != 'ping' and not a.force:
        try:
            send('zkOPing', timeout=min(a.timeout, 6.0), label='the ping before ' + c, quiet=True)
        except SystemExit as e:
            print('NO CONSOLE SESSION ANSWERS A PING (no console page is polling, or the page is dead or busy): reload the guide once to start one' + (' [%s]' % e if str(e) else ''))
            return 3
    if c == 'ping':
        an = send('zkOPing', a.timeout, 'ping')
        if a.json:
            print(json.dumps(an, ensure_ascii=False))
        else:
            v = an.get('v') or {}
            print('PONG from page %s (run %s): %s ms after the plan; polls %s (ok %s, failed %s); commands done %s; pipe %s; block %s; module %s; mapping %s; round trip %s ms' % (
                v.get('tag'), v.get('run'), v.get('ms'), v.get('polls'), v.get('ok'), v.get('failed'), v.get('done'), v.get('pipe'), v.get('block'), v.get('module'), v.get('ma'), an.get('_ms')))
        return 0
    if c == 'call':
        errs, pre, post, mm, at, keep = [], [], [], None, 0x100, False
        rest, k = list(a.args), 0
        while k < len(rest):   # the options of a call carry a plus and may stand anywhere: argparse would take a double dash for its own
            tok = rest[k]
            if not tok.startswith('+'):
                k += 1
                continue
            if tok == '+keep':
                keep = True
                del rest[k:k + 1]
            elif tok == '+err' and k + 1 < len(rest):
                errs = [int(x) for x in rest[k + 1].split(',')]
                del rest[k:k + 2]
            elif tok in ('+pre', '+post') and k + 2 < len(rest):
                if tok == '+pre':
                    pre.append([num(rest[k + 1]), rest[k + 2]])
                else:
                    post.append([num(rest[k + 1]), num(rest[k + 2])])
                del rest[k:k + 3]
            elif tok == '+mmap' and k + 1 < len(rest):
                mm = [num(rest[k + 1])]
                del rest[k:k + 2]
            else:
                raise SystemExit('unknown option of call: ' + tok)
        calls = []
        for group in ' '.join(rest).split(';'):
            toks = group.split()
            if not toks:
                continue
            args = []
            for t in toks[1:]:
                x, at = argify(t, pre, at)
                args.append(x if isinstance(x, str) else ('0x%x' % x if x >= 0 else str(x)))
            calls.append([num(toks[0]), args])
        o = dict(c=calls, e=errs, pre=pre, po=post)
        if keep:
            o['nd'] = 1
        if mm:
            o['mm'] = mm
        return job(o, a, out)
    if c == 'job':
        return job(json.loads(' '.join(a.args)), a, out)
    if c == 'js':
        an = send(js_body(' '.join(a.args)), a.timeout, 'js')
        if a.json:
            print(json.dumps(an, ensure_ascii=False))
            return 0 if an.get('ok') else 2
        if an.get('ok'):
            v = an.get('v')
            print('js: %s' % (json.dumps(v, ensure_ascii=False)[:4000] if not isinstance(v, str) else v[:4000]))
            return 0
        print('ERROR from the page: %s' % an.get('er'))
        return 2
    if c == 'bar':
        an = send('function () { zkOBar(%s); return "shown"; }' % json.dumps(' '.join(a.args)), a.timeout, 'bar')
        out('bar: %s' % json.dumps(an.get('v'), ensure_ascii=False))
        return 0 if an.get('ok') else 2
    if c == 'mmap':
        return job(dict(c=[], mm=[num(a.args[0]) if a.args else 0x10000]), a, out)
    if c == 'rd':
        return job(dict(c=[], pa=[[' '.join(a.args[:1]) or 'ma', num(a.args[1]) if len(a.args) > 1 else 64]]), a, out)
    if c == 'wr':
        return job(dict(c=[], wa=[[a.args[0], a.args[1].replace(' ', '')]]), a, out)
    if c == 'pipe':
        # after every page load: the page of v62 takes the write end from the high half of the pipe result (empty on the console);
        # the write end is the read end + 1 (proven 2026-12-18 16:59) — set from the Mac, then both ends proved by fcntl F_GETFL (92)
        an = send('function () { return [zkORf, zkOWf]; }', a.timeout, 'the pipe')
        r, w = int(an['v'][0]), int(an['v'][1])
        if w != r + 1:
            send('function () { zkOWf = zkORf + 1; return zkOWf; }', a.timeout, 'the pipe set from the Mac')
        ag = send(json.dumps(dict(c=[[92, [r, 3, 0, 0, 0, 0]], [92, [r + 1, 3, 0, 0, 0, 0]]], e=[])), a.timeout, 'the pipe proved')
        out('the pipe: read end %d, write end %d (%s); fcntl F_GETFL on both: %s and %s' % (r, r + 1, 'set from the Mac' if w != r + 1 else 'the page had it', ag['v']['r'][0], ag['v']['r'][1]))
        return 0
    if c == 'slow':
        # the page polls every 250 ms by a new TLS connection each time (seen on the console 2026-12-18: 1.2 failed handshakes a poll,
        # 993 polls in 257 s): this replaces its loop by one that polls every N ticks (the default 2 = 500 ms); the page's own pending
        # timer calls the new loop at its next tick
        n = max(1, int(a.args[0]) if a.args else 2)
        an = send('function () { var k = 0; var loop = function () { if (zkOStop) return; if (!zkOBusy) { if (zkOQueue.length) zkOKick(); else if (zkOIn < 2) { if (k %% %d === 0) zkOPoll(); } else if (!zkOHung) { zkOHung = Date.now(); } } k++; if (zkOHung && Date.now() - zkOHung > 5000) { zkOIn = 0; zkOHung = 0; } if (Date.now() - zkOHb > 10000) { zkOHb = Date.now(); zkOSay("BEAT " + (Date.now() - zkO0) + " ms since the plan; polls " + zkOP + " (ok " + zkOOk + ", failed " + zkOBad + "); commands done " + zkON + "; pipe " + zkORf + "," + zkOWf); } setTimeout(loop, 250); }; zkOLoop = loop; return "the loop polls every " + (%d * 250) + " ms"; }' % (n, n), a.timeout, 'slow')
        out('slow: %s' % json.dumps(an.get('v'), ensure_ascii=False))
        return 0 if an.get('ok') else 2
    if c == 'reload':
        # NOT at once: on the console (2026-12-18 17:01) a reload 150 ms after the answer started the next page while the old page's
        # process was still going out — the console showed "there is not enough free memory". Four seconds later the old process is gone.
        an = send('function () { setTimeout(function () { location.reload(); }, 4000); return "reloading in four seconds"; }', a.timeout, 'reload')
        out('the page answered and reloads itself four seconds later: the next console page comes up by itself')
        return 0 if an.get('ok') else 2
    if c == 'reload_old':
        out('the page answered and is reloading itself: the next console page comes up by itself')
        return 0 if an.get('ok') else 2
    if c == 'plan':
        steps = json.load(open(a.args[0], encoding='utf8'))
        bad = 0
        for k, st in enumerate(steps):
            label = st.pop('_label', None) or ('step %d' % k)
            an = send(js_body(st.pop('_js')) if '_js' in st else json.dumps(st, ensure_ascii=False), a.timeout, label)
            ok = bool(an.get('ok'))
            print('--- step %d %s: %s' % (k, label, 'ok' if ok else 'ERROR ' + str(an.get('er'))))
            if ok:
                show_job(an, out)
            else:
                bad += 1
                break
        return 2 if bad else 0
    raise SystemExit('unknown command: %s (ping, call, job, js, bar, mmap, rd, wr, reload, wait, watch, plan)' % c)


def job(o, a, out):
    an = send(json.dumps(o, ensure_ascii=False, separators=(',', ':')), a.timeout, a.command)
    if a.json:
        print(json.dumps(an, ensure_ascii=False))
        return 0 if an.get('ok') else 2
    return show_job(an, out)


if __name__ == '__main__':
    sys.exit(run())
