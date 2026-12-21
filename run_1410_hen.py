#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""run_1410_hen.py — one host-side runner for our validated PS5 14.10 AniketosHEN path.

Runs on macOS, Linux, WSL, or inside the Docker wrapper in scripts/docker_run.py.

What it does on one fresh User's Guide WebContent page:
  0. starts the local HTTPS host + fake DNS if they are not already running,
     prints the exact PS5 DNS settings and how to open User's Guide,
  1. waits for a live CN page (or uses an already-open fresh page),
  2. runs seq64.py (slide, fd16/fd18 victim + parked threads + scan/whoami),
  3. adds extra tspray/scan/whoami batches on the same page until enough named
     stale pages are available (19 needed for kprep + root/JIT caps),
  4. runs kprep757.py prepare -> readchain -> write -> caps (and verifies ids),
  5. loads stock elfldr-v0.28 with fulljit, runs the stub, enters elfldr,
  6. waits for TCP 9021, sends bootstrapper.elf (keeping the log socket open),
  7. waits for AniketosHEN web API 5055 / control 9048 and reports status,
  8. installs/uploads the standalone offline TLG tile + kstuff payload via the
     HEN API and socksrv 9021, then waits for the offline cache marker.

Prerequisites on the host:
  * this repository checked out locally (the runner creates /tmp/v19 -> working-set/v19)
  * artifacts/aniketoshen-1400/bootstrapper.elf.lzma (auto-unpacked on first use)
  * document/en/ps5/src/poc/probe757_payload.elf (elfldr-v0.28)
  * AniketosHEN NOT already running (unload it via Toolbox first if needed)
  * PS5 off PSN / throw-away profile / automatic updates disabled.
  The script starts host.py and its fake DNS child automatically (using the
  detected host LAN IP, or --host-ip), and prints the PS5 DNS + Guide steps.

Usage:
  python3 run_1410_hen.py                 # setup host/DNS, wait for Guide page, run HEN
  python3 run_1410_hen.py --ps5 <console-ip>
  python3 run_1410_hen.py --host-ip <host-lan-ip>
  python3 run_1410_hen.py --attempts 1 --max-extra-batches 4
  python3 run_1410_hen.py --check         # preflight + host/DNS status only
  python3 run_1410_hen.py --setup-only    # start host/DNS + print PS5 steps, exit
  python3 run_1410_hen.py --verbose       # also print driver/boot output (default: high-level)

The script never calls cn.py reload, never reboots or unloads the console, and
always resets galberik/beacon/cn.js to idle before exiting.
"""
import argparse
import json
import lzma
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
WORK = ROOT / 'working-set' / 'v19' / 'work'
MERGE = ROOT / 'working-set' / 'v19' / 'merge'
GAL = ROOT
HOST_LOG = ROOT / 'host.log'
CMD_FILE = ROOT / 'beacon' / 'cn.js'
BOOTSTRAPPER = ROOT / 'artifacts' / 'aniketoshen-1400' / 'bootstrapper.elf'
BOOTSTRAPPER_LZMA = Path(str(BOOTSTRAPPER) + '.lzma')
TILE_ROOT = ROOT / 'work' / 'TLG-Tile'
TILE_ELF = TILE_ROOT / 'dist' / 'tlg-tile-installer.elf'
TILE_TITLE_ID = 'TLGJ14101'
TILE_PORT = 18194
TILE_REMOTE_DIR = '/data/homebrew/TLG-Tile'
TILE_INSTALLER_REMOTE = TILE_REMOTE_DIR + '/tile-installer.elf'
TILE_BOOTSTRAPPER_REMOTE = TILE_REMOTE_DIR + '/bootstrapper.elf'
TILE_KSTUFF = ROOT / 'artifacts' / 'kstuff' / 'kstuff-ng-14.10-notf-fpkgp2.elf'
TILE_KSTUFF_REMOTE = TILE_REMOTE_DIR + '/kstuff.elf'
TILE_DATA_DIR = '/data/TLG-Tile'
TILE_READY_REMOTE = TILE_DATA_DIR + '/ready'
TILE_LOG_REMOTE = TILE_DATA_DIR + '/tile.log'
HOST_PY = ROOT / 'host.py'
DNS_SCRIPT = ROOT / 'scripts' / 'fakedns.py'
DNS_CONF = ROOT / 'config' / 'dns.conf'
ORCH_STATE = WORK / 'orchestrator-state.json'
IDLE = '/* none */\n'
REQUIRED_PAGES = 19                 # 12 readchain + 3 write + 4 caps
TARGET_PAGES = 20                   # one spare where possible

try:
    TILE_VERSION = (TILE_ROOT / 'VERSION').read_text(encoding='utf8').strip() or '1.0.0'
except Exception:
    TILE_VERSION = '1.0.0'

ALIVE_RE = re.compile(r'\[LOG\] beacon CN (\S+) ALIVE after the plan; run (\S+);')
PONG_RE = re.compile(r'PONG from page (\S+) \(run (\S+)\)')

# Nominal seconds per high-level phase; reconciled against actual time as each phase ends.
ETA_PLAN = [
    ('seq64', 120),
    ('stale', 90),
    ('kprep', 240),
    ('elfldr', 40),
    ('tcp9021', 20),
    ('boot', 60),
    ('verify', 30),
    ('tile', 45),
]

BANNER = r"""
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
"""


def print_banner():
    print(BANNER, flush=True)


# ---- high-level ETA tracker -------------------------------------------------
ETA = {
    'active': False,
    'left': 0.0,
    'last': 0.0,
    'start': 0.0,
    'phase': None,
    'phase_start': 0.0,
    'phase_budget': 0.0,
}


def fmt_secs(sec):
    sec = max(0, int(round(sec)))
    if sec >= 3600:
        return '%dh %02dm' % (sec // 3600, (sec % 3600) // 60)
    if sec >= 60:
        return '%dm %02ds' % (sec // 60, sec % 60)
    return '%ds' % sec


def eta_reset(plan):
    now_ts = time.time()
    ETA.update(active=True, left=float(sum(sec for _, sec in plan)),
               last=now_ts, start=now_ts, phase=None,
               phase_start=0.0, phase_budget=0.0)
    return ETA['left']


def eta_stop():
    ETA['active'] = False
    ETA['phase'] = None


def eta_tick():
    if not ETA['active']:
        return
    now_ts = time.time()
    dt = max(0.0, now_ts - ETA['last'])
    ETA['last'] = now_ts
    ETA['left'] = max(0.0, ETA['left'] - dt)


def eta_begin(name, budget=None):
    if not ETA['active']:
        return
    eta_tick()
    ETA['phase'] = name
    ETA['phase_start'] = time.time()
    ETA['phase_budget'] = float(budget if budget is not None else 0.0)


def eta_add_seconds(sec):
    if not ETA['active']:
        return
    eta_tick()
    ETA['left'] += float(sec)


def eta_done(name=None):
    if not ETA['active']:
        return
    eta_tick()
    now_ts = time.time()
    if ETA['phase'] and (name is None or ETA['phase'] == name):
        actual = max(0.0, now_ts - ETA['phase_start'])
        # Reconcile this phase's budget with what it actually took.
        ETA['left'] = max(0.0, ETA['left'] + actual - ETA['phase_budget'])
    ETA['phase'] = None
    ETA['phase_start'] = 0.0
    ETA['phase_budget'] = 0.0
    ETA['last'] = now_ts


def eta_text():
    if not ETA['active']:
        return ''
    eta_tick()
    return '  [ETA ~%s left]' % fmt_secs(ETA['left'])


def relpath(p):
    """Display paths relative to the checkout so normal output has no home path."""
    try:
        return str(Path(p).resolve().relative_to(ROOT))
    except Exception:
        return str(p)


def resolve_bootstrapper():
    """Unpack the bundled bootstrapper.elf.lzma on first use; verify SHA-1 if recorded."""
    if BOOTSTRAPPER.is_file():
        return BOOTSTRAPPER
    if not BOOTSTRAPPER_LZMA.is_file():
        return None
    say('unpacking bundled bootstrapper (%s) ...' % BOOTSTRAPPER_LZMA.name)
    tmp = Path(str(BOOTSTRAPPER) + '.tmp')
    BOOTSTRAPPER.parent.mkdir(parents=True, exist_ok=True)
    with lzma.open(BOOTSTRAPPER_LZMA, 'rb') as src, open(tmp, 'wb') as dst:
        shutil.copyfileobj(src, dst)
    sha_file = BOOTSTRAPPER_LZMA.with_name('bootstrapper.elf.sha1')
    if sha_file.is_file():
        import hashlib
        want = sha_file.read_text(encoding='utf8').strip().lower()
        h = hashlib.sha1()
        with open(tmp, 'rb') as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b''):
                h.update(chunk)
        if want and h.hexdigest() != want:
            tmp.unlink(missing_ok=True)
            raise RuntimeError('bootstrapper SHA-1 mismatch: got %s want %s' % (h.hexdigest(), want))
    os.replace(tmp, BOOTSTRAPPER)
    try:
        os.chmod(BOOTSTRAPPER, 0o755)
    except OSError:
        pass
    return BOOTSTRAPPER


def bootstrapper_display():
    if BOOTSTRAPPER.is_file():
        return BOOTSTRAPPER
    if BOOTSTRAPPER_LZMA.is_file():
        return BOOTSTRAPPER_LZMA
    return BOOTSTRAPPER


def now():
    return time.strftime('%H:%M:%S')


_ACTIVE_LOG = None


def attach_log(stream):
    global _ACTIVE_LOG
    _ACTIVE_LOG = stream


def detach_log(stream):
    global _ACTIVE_LOG
    if _ACTIVE_LOG is stream:
        _ACTIVE_LOG = None


def say(msg):
    line = '[%s] %s%s' % (now(), msg, eta_text())
    if _ACTIVE_LOG:
        try:
            _ACTIVE_LOG.write(line + '\n')
            _ACTIVE_LOG.flush()
        except Exception:
            pass
    print(line, flush=True)


class Runner:
    def __init__(self, args):
        self.args = args
        self.log_path = WORK / ('orchestrator-%s.log' % time.strftime('%Y%m%d-%H%M%S'))
        self.logf = None
        self.ps5 = args.ps5
        self.attempted_runs = set()
        self.current_run = None
        self.current_tag = None
        self.host_proc = None
        self.dns_proc = None
        self.tile_ok = True
        self.tile_error = ''

    def log_raw(self, text):
        if self.logf:
            self.logf.write(text)
            self.logf.flush()

    def run(self, argv, label, timeout, quiet=False):
        """Run a driver script from WORK; log full output, print high-level progress."""
        say('RUN %s (timeout %ss)' % (label, timeout))
        start = time.time()
        cmd = [str(x) for x in argv]
        self.log_raw('\n$ %s\n' % ' '.join(cmd))
        try:
            p = subprocess.Popen(cmd, cwd=str(WORK), stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, text=True,
                                 encoding='utf-8', errors='replace', bufsize=1)
        except Exception as e:
            raise RuntimeError('could not start %s: %s' % (label, e))
        out = []
        last_note = time.time()
        verbose = bool(getattr(self.args, 'verbose', False))
        try:
            while True:
                if time.time() - start > timeout:
                    p.kill()
                    p.wait()
                    raise RuntimeError('%s timed out after %ss' % (label, timeout))
                line = p.stdout.readline()
                if line:
                    out.append(line)
                    self.log_raw(line)
                    if verbose and not quiet:
                        s = line.rstrip('\n')
                        if s and not s.startswith('--- peek') and not s.startswith('--- copyout') and not s.startswith('--- poke'):
                            print('    ' + s[:220], flush=True)
                elif p.poll() is not None:
                    # one last nonblocking drain
                    rest = p.stdout.read()
                    if rest:
                        out.append(rest)
                        self.log_raw(rest)
                        if verbose and not quiet:
                            for s in rest.splitlines():
                                if s and not s.startswith('--- '):
                                    print('    ' + s[:220], flush=True)
                    break
                else:
                    time.sleep(0.05)
                if time.time() - last_note >= 20.0:
                    last_note = time.time()
                    say('  ... still running %s (%s elapsed)' % (label, fmt_secs(time.time() - start)))
        finally:
            try:
                p.stdout.close()
            except Exception:
                pass
        rc = p.returncode
        say('DONE %s rc=%s in %.1fs' % (label, rc, time.time() - start))
        return rc, ''.join(out)

    def ping(self, timeout=30):
        try:
            r = subprocess.run([sys.executable, '-I', str(MERGE / 'cn.py'), 'ping'],
                               cwd=str(WORK), stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True, timeout=timeout)
        except Exception:
            return None
        if r.returncode != 0:
            return None
        m = PONG_RE.search(r.stdout or '')
        if not m:
            return None
        return {'tag': m.group(1), 'run': m.group(2), 'text': (r.stdout or '').strip()}

    def read_tail(self, n=512 * 1024):
        try:
            with open(HOST_LOG, 'rb') as f:
                size = os.fstat(f.fileno()).st_size
                f.seek(max(0, size - n))
                return f.read().decode('utf8', 'replace')
        except OSError:
            return ''

    def latest_alive(self):
        txt = self.read_tail()
        last = None
        for line in txt.splitlines():
            m = ALIVE_RE.search(line)
            if m:
                last = {'tag': m.group(1), 'run': m.group(2)}
        return last

    def load_orch_state(self):
        try:
            st = json.load(open(ORCH_STATE))
            self.attempted_runs = set(st.get('attempted_runs', []))
        except Exception:
            self.attempted_runs = set()

    def save_orch_state(self, status):
        st = {'attempted_runs': sorted(self.attempted_runs)[-50:],
              'last_status': status, 'last_tag': self.current_tag,
              'last_run': self.current_run, 'updated': time.time()}
        tmp = str(ORCH_STATE) + '.tmp'
        json.dump(st, open(tmp, 'w'), indent=1)
        os.replace(tmp, str(ORCH_STATE))

    def reset_cmd(self):
        try:
            CMD_FILE.parent.mkdir(parents=True, exist_ok=True)
            CMD_FILE.write_text(IDLE, encoding='utf8')
        except Exception as e:
            say('WARN: could not reset cn.js: %s' % e)

    def port_open(self, port, timeout=1.5):
        if not self.ps5:
            return False
        s = socket.socket()
        s.settimeout(timeout)
        try:
            s.connect((self.ps5, port))
            return True
        except Exception:
            return False
        finally:
            s.close()

    def detect_ps5(self):
        if self.ps5:
            return self.ps5
        env = (os.environ.get('PS5_CONSOLE_IP') or os.environ.get('PS5_IP') or '').strip()
        if env:
            self.ps5 = env
            return env
        txt = self.read_tail(1024 * 1024)
        ips = re.findall(r'tls handshake with (\d{1,3}(?:\.\d{1,3}){3}):', txt)
        if ips:
            # choose the most recent console address
            self.ps5 = ips[-1]
        return self.ps5

    def preflight(self):
        problems = []
        for f in ('seq64.py', 'slide.py', 'kprep757.py', 'elfldrrun.py',
                  'call_elfldr_saved.py', 'fulljit.py', 'fd12.py', 'fd13.py',
                  'fd14.py', 'fd15.py', 'fd16.py', 'fd18.py', 'fd4.py',
                  'fdlib.py', 'run65.py'):
            if not (WORK / f).is_file():
                problems.append('missing %s' % relpath(WORK / f))
        for f in ('cn.py', 'kwalk.py'):
            if not (MERGE / f).is_file():
                problems.append('missing %s' % relpath(MERGE / f))
        if not HOST_PY.is_file():
            problems.append('missing %s' % relpath(HOST_PY))
        if not DNS_SCRIPT.is_file():
            problems.append('missing %s' % relpath(DNS_SCRIPT))
        if not CMD_FILE.parent.is_dir():
            problems.append('missing beacon directory %s' % relpath(CMD_FILE.parent))
        if not BOOTSTRAPPER.is_file() and not BOOTSTRAPPER_LZMA.is_file():
            problems.append('missing bootstrapper %s(.lzma) (MotoSquid/AniketosHEN 14.00-aniketoshen-source release asset)' % relpath(BOOTSTRAPPER))
        probe_elf = ROOT / 'document' / 'en' / 'ps5' / 'src' / 'poc' / 'probe757_payload.elf'
        if not probe_elf.is_file():
            problems.append('missing %s (elfldr-v0.28)' % relpath(probe_elf))
        # The helper drivers use /tmp/v19; point it at this checkout.
        # On Windows, Python resolves "/tmp/v19" to C:\tmp\v19 and os.symlink needs
        # admin or Developer Mode, so use a directory junction instead (no admin).
        tmp_v19 = Path('/tmp/v19')
        target_v19 = (ROOT / 'working-set' / 'v19').resolve()
        if os.name == 'nt':
            try:
                tmp_v19.parent.mkdir(parents=True, exist_ok=True)
                current = None
                if tmp_v19.exists() or tmp_v19.is_symlink():
                    try:
                        current = Path(os.path.realpath(str(tmp_v19)))
                    except Exception:
                        current = None
                if current == target_v19:
                    pass
                else:
                    if tmp_v19.exists() or tmp_v19.is_symlink():
                        subprocess.check_call(['cmd', '/c', 'rmdir', str(tmp_v19)])
                    subprocess.check_call(['cmd', '/c', 'mklink', '/J', str(tmp_v19), str(target_v19)],
                                          stdout=subprocess.DEVNULL)
                    say('created junction %s -> %s' % (tmp_v19, relpath(target_v19)))
                if not (tmp_v19 / 'work').exists():
                    problems.append('/tmp/v19 junction exists but has no work/ directory')
            except Exception as e:
                problems.append('could not create junction %s -> %s: %s' % (tmp_v19, relpath(target_v19), e))
        elif tmp_v19.is_symlink():
            try:
                if tmp_v19.resolve() != target_v19:
                    tmp_v19.unlink()
                    tmp_v19.symlink_to(target_v19)
                    say('repointed symlink /tmp/v19 -> %s' % relpath(target_v19))
            except Exception as e:
                problems.append('could not point /tmp/v19 at %s: %s' % (relpath(target_v19), e))
        elif not tmp_v19.exists():
            try:
                tmp_v19.symlink_to(target_v19)
                say('created symlink /tmp/v19 -> %s' % relpath(target_v19))
            except Exception as e:
                problems.append('missing /tmp/v19 symlink and could not create it: %s' % e)
        elif not (tmp_v19 / 'work').exists():
            problems.append('/tmp/v19 exists but has no work/ directory')
        try:
            (WORK / 'console').mkdir(parents=True, exist_ok=True)
        except Exception as e:
            problems.append('could not create %s: %s' % (relpath(WORK / 'console'), e))
        for x in self.preflight_tile(strict=False):
            problems.append(x)
        if not HOST_LOG.exists():
            say('NOTE: %s does not exist yet; it will be created when host.py starts.' % relpath(HOST_LOG))
        if problems:
            print('PREFLIGHT FAILED:', flush=True)
            for p in problems:
                print('  - ' + p, flush=True)
            raise SystemExit(2)

    def preflight_tile(self, strict=True):
        problems = []
        if not TILE_ELF.is_file():
            problems.append('missing tile installer %s (build work/TLG-Tile: make)' % relpath(TILE_ELF))
        if not TILE_KSTUFF.is_file():
            problems.append('missing kstuff payload %s' % relpath(TILE_KSTUFF))
        if not BOOTSTRAPPER.is_file() and not BOOTSTRAPPER_LZMA.is_file():
            problems.append('missing bootstrapper %s(.lzma)' % relpath(BOOTSTRAPPER))
        if problems and strict:
            print('TILE PREFLIGHT FAILED:', flush=True)
            for x in problems:
                print('  - ' + x, flush=True)
            raise SystemExit(2)
        return problems

    def resolve_host_ip_quiet(self):
        """For --check only: show host/DNS status without starting anything."""
        try:
            ip = self.read_dns_conf()
            hosts = self.find_procs('host.py')
            dns = self.find_procs('fakedns.py')
            if hosts:
                return ip or self.detect_mac_ip(), True, bool(dns)
            return ip, False, bool(dns)
        except Exception:
            return None, False, False

    def hen_up(self):
        """True when HEN already appears loaded (web 5055 or control 9048)."""
        return bool(self.ps5 and (self.port_open(5055, 1.0) or self.port_open(9048, 1.0)))

    def find_procs(self, needle):
        if os.name == 'nt':
            # Windows has no pgrep/ps; query command lines via CIM.
            # Use EncodedCommand (UTF-16LE base64) so subprocess quoting can't mangle it.
            import base64
            # Double-quoted "`t" is required for PS to emit a real tab (single quotes keep it literal).
            ps_src = 'Get-CimInstance Win32_Process | ForEach-Object { "{0}`t{1}" -f $_.ProcessId, ([string]$_.CommandLine) }'
            enc = base64.b64encode(ps_src.encode('utf-16le')).decode('ascii')
            try:
                r = subprocess.run(['powershell', '-NoProfile', '-NonInteractive', '-EncodedCommand', enc],
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   text=True, timeout=15)
            except Exception:
                return []
            pids = []
            for line in (r.stdout or '').splitlines():
                if '\t' not in line:
                    continue
                pid_s, cmd = line.split('\t', 1)
                pid_s = pid_s.strip()
                if not pid_s.isdigit():
                    continue
                pid = int(pid_s)
                if pid == os.getpid():
                    continue
                cmd = cmd or ''
                if needle in cmd and 'run_1410_hen' not in cmd:
                    pids.append((pid, cmd))
            return pids
        try:
            r = subprocess.run(['pgrep', '-f', needle], stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, text=True)
        except Exception:
            return []
        pids = []
        for tok in (r.stdout or '').split():
            if not tok.isdigit():
                continue
            pid = int(tok)
            if pid == os.getpid():
                continue
            try:
                cmd = subprocess.run(['ps', '-o', 'command=', '-p', str(pid)],
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                     text=True, timeout=3).stdout.strip()
            except Exception:
                cmd = ''
            if needle in cmd and 'run_1410_hen' not in cmd:
                pids.append((pid, cmd))
        return pids

    def stop_host_dns(self):
        """Stop the repo's host.py and fakedns.py processes."""
        targets = []
        for needle in ('host.py', 'fakedns.py'):
            for pid, cmd in self.find_procs(needle):
                if pid not in targets:
                    targets.append(pid)
        for proc in (self.dns_proc, self.host_proc):
            if proc is not None and proc.poll() is None and proc.pid not in targets:
                targets.append(proc.pid)
        if not targets:
            self.host_proc = None
            self.dns_proc = None
            return
        say('STEP: Stopping host.py + fakedns.py...')
        for pid in targets:
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            except Exception:
                pass
        deadline = time.time() + 2.0
        alive = list(targets)
        while time.time() < deadline:
            still = []
            for pid in alive:
                try:
                    os.kill(pid, 0)
                    still.append(pid)
                except OSError:
                    pass
            alive = still
            if not alive:
                break
            time.sleep(0.1)
        for pid in alive:
            try:
                os.kill(pid, signal.SIGKILL)
            except Exception:
                pass
        for proc in (self.dns_proc, self.host_proc):
            if proc is None:
                continue
            try:
                proc.wait(timeout=1)
            except Exception:
                pass
        self.host_proc = None
        self.dns_proc = None
        say('  [OK] host.py + fakedns.py stopped')

    def read_dns_conf(self):
        try:
            for line in DNS_CONF.read_text(encoding='utf8', errors='replace').splitlines():
                p = line.split()
                if len(p) >= 3 and p[0].upper() == 'A' and p[1] == 'manuals.playstation.net':
                    return p[2]
        except Exception:
            pass
        return None

    def detect_mac_ip(self):
        if self.args.host_ip:
            self.mac_ip = self.args.host_ip
            return self.mac_ip
        # existing fakedns config is authoritative while host is already running
        existing = self.read_dns_conf()
        hosts = self.find_procs('host.py')
        if hosts:
            for pid, cmd in hosts:
                m = re.search(r'--ip\s+(\S+)', cmd)
                if m:
                    self.mac_ip = m.group(1)
                    return self.mac_ip
            if existing:
                self.mac_ip = existing
                return self.mac_ip
        ip = None
        target = (self.ps5, 80) if self.ps5 else ('1.1.1.1', 80)
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(1.0)
            s.connect(target)
            ip = s.getsockname()[0]
            s.close()
            if ip and ip.startswith('127.'):
                ip = None
        except Exception:
            try:
                s.close()
            except Exception:
                pass
        if not ip:
            # Linux fallback
            try:
                out = subprocess.run(['ip', '-4', 'route', 'get', '1.1.1.1'], stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, text=True).stdout
                m = re.search(r'\bsrc\s+(\d+\.\d+\.\d+\.\d+)', out)
                if m:
                    ip = m.group(1)
            except Exception:
                pass
        if not ip:
            # macOS fallback
            try:
                out = subprocess.run(['route', '-n', 'get', 'default'], stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, text=True).stdout
                m = re.search(r'interface:\s*(\S+)', out)
                if m:
                    ip = subprocess.run(['ipconfig', 'getifaddr', m.group(1)],
                                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                        text=True).stdout.strip() or None
            except Exception:
                pass
        if not ip:
            raise RuntimeError('could not detect host LAN IP; pass --host-ip <your-lan-ip>')
        self.mac_ip = ip
        return ip

    def ensure_host_dns(self):
        say('STEP: Setting up the local host + fake DNS...')
        self.detect_mac_ip()
        hosts = self.find_procs('host.py')
        new_host = False
        host_port = None
        if hosts:
            pid, cmd = hosts[0]
            say('  host.py already running (pid %d)' % pid)
            conf_ip = self.read_dns_conf()
            if conf_ip:
                self.mac_ip = conf_ip
            # try to read actual serving port from recent host.log
            txt = self.read_tail(200000)
            for m in re.finditer(r'\[LOG\] serving\[([^\]]+)\]:(\d+)', txt):
                host_port = int(m.group(2))
        else:
            if not HOST_PY.is_file():
                raise RuntimeError('missing %s' % HOST_PY)
            say('  starting host.py --ip %s ...' % self.mac_ip)
            before = HOST_LOG.stat().st_size if HOST_LOG.exists() else 0
            lf = open(HOST_LOG, 'ab')
            try:
                p = subprocess.Popen([sys.executable, '-u', str(HOST_PY), '--ip', self.mac_ip],
                                     cwd=str(ROOT), stdout=lf, stderr=subprocess.STDOUT,
                                     start_new_session=True)
            finally:
                lf.close()
            self.host_proc = p
            new_host = True
            deadline = time.time() + 10
            tail = ''
            while time.time() < deadline:
                time.sleep(0.5)
                if p.poll() is not None:
                    raise RuntimeError('host.py exited during startup (rc=%s); see %s' % (p.returncode, HOST_LOG))
                try:
                    with open(HOST_LOG, 'rb') as f:
                        f.seek(before)
                        tail = f.read().decode('utf8', 'replace')
                except OSError:
                    tail = ''
                if 'FakeDNS is listening' in tail and re.search(r'\[LOG\] serving\[', tail):
                    break
            if p.poll() is not None:
                raise RuntimeError('host.py exited during startup; see %s' % HOST_LOG)
            say('  host.py started (pid %d)' % p.pid)
            for m in re.finditer(r'\[LOG\] serving\[([^\]]+)\]:(\d+)', tail):
                host_port = int(m.group(2))
            conf_ip = self.read_dns_conf()
            if conf_ip:
                self.mac_ip = conf_ip
        # verify fakedns is alive; if host was pre-existing but dns child missing, start it
        dns = self.find_procs('fakedns.py')
        if not dns:
            if not DNS_SCRIPT.is_file():
                raise RuntimeError('fake DNS missing and %s not found' % DNS_SCRIPT)
            if not DNS_CONF.is_file():
                DNS_CONF.parent.mkdir(parents=True, exist_ok=True)
                DNS_CONF.write_text('A manuals.playstation.net %s\n' % self.mac_ip, encoding='utf8')
            say('  fake DNS not running; starting fakedns.py...')
            lf = open(HOST_LOG, 'ab')
            try:
                dns_args = [sys.executable, '-u', str(DNS_SCRIPT), '-c', str(DNS_CONF),
                            '-p', os.environ.get('PS5_DNS_PORT', '53')]
                if os.name == 'nt':
                    dns_args += ['-i', self.mac_ip]
                p2 = subprocess.Popen(dns_args,
                                      cwd=str(ROOT), stdout=lf, stderr=subprocess.STDOUT,
                                      start_new_session=True)
            finally:
                lf.close()
            self.dns_proc = p2
            time.sleep(1.0)
            if p2.poll() is not None:
                raise RuntimeError('fakedns.py exited during startup; see %s' % HOST_LOG)
            dns = [(p2.pid, 'fakedns.py')]
        # ensure dns record matches detected Mac IP when we own the setup
        if not DNS_CONF.exists():
            DNS_CONF.parent.mkdir(parents=True, exist_ok=True)
            DNS_CONF.write_text('A manuals.playstation.net %s\n' % self.mac_ip, encoding='utf8')
        elif self.read_dns_conf() != self.mac_ip:
            # update config file; a running fakedns reads it at start, so restart only if
            # we can safely replace the existing dns child? keep existing IP instead.
            conf_ip = self.read_dns_conf()
            if conf_ip:
                self.mac_ip = conf_ip
        say('  [OK] host: %s:%s' % (self.mac_ip, host_port or 443))
        say('  [OK] fake DNS (pid %s): manuals.playstation.net -> %s (UDP 53)' % (dns[0][0] if dns else '?', self.mac_ip))
        return self.mac_ip

    def print_console_instructions(self):
        ip = self.mac_ip
        print('\n' + '=' * 68)
        print('  PS5 14.10 AniketosHEN runner')
        print('=' * 68)
        print('  Host LAN IP (DNS host): %s' % ip)
        print('')
        print('  ON THE PS5 — set the DNS once:')
        print('    Settings -> Network -> Settings -> Set Up Internet Connection')
        print('      -> your connection -> Advanced Settings -> DNS Settings -> Manual')
        print('         Primary DNS:   %s' % ip)
        print('         Secondary DNS: 0.0.0.0')
        print('      -> Save / Test Internet Connection.')
        print('')
        print('  THEN open User\'s Guide and leave it open:')
        print('    Settings -> User\'s Guide (or the User\'s Guide tile on Home).')
        print('    If asked about the untrusted certificate, choose Advanced -> Proceed once.')
        print('    Do not close or reload the Guide while this script works.')
        print('=' * 68 + '\n', flush=True)

    def wait_for_page(self, wait_new, baseline_run=None):
        """Return dict page {tag,run} when a live CN page is ready."""
        # 1) if a live page already answers and is not an already-used run, use it
        latest = self.latest_alive()
        if latest and latest.get('run') not in self.attempted_runs:
            say('checking current Guide page %s (run %s)...' % (latest['tag'], latest['run']))
            pong = self.ping(25)
            if pong:
                if not self.ps5:
                    self.detect_ps5()
                if not self.ps5:
                    raise RuntimeError('could not detect console IP from host.log; pass --ps5 <console-ip>')
                return pong
        say('Waiting for a fresh User\'s Guide page. Open User\'s Guide on the PS5 and leave it open...')
        if self.mac_ip:
            say('  reminder: PS5 DNS primary should be %s (secondary 0.0.0.0)' % self.mac_ip)
        # 2) watch host.log for a new CN ALIVE line
        offset = os.path.getsize(HOST_LOG) if HOST_LOG.exists() else 0
        deadline = time.time() + (self.args.page_timeout if self.args.page_timeout > 0 else 10 ** 9)
        seen = set()
        last_note = time.time()
        while True:
            if time.time() > deadline:
                raise RuntimeError('timed out waiting for a fresh console page')
            if time.time() - last_note > 15:
                last_note = time.time()
                say('still waiting for Guide page (DNS primary %s; open Settings -> User\'s Guide)...' % (self.mac_ip or '?'))
            try:
                size = os.path.getsize(HOST_LOG)
                if size < offset:
                    offset = 0
                if size > offset:
                    with open(HOST_LOG, 'rb') as f:
                        f.seek(offset)
                        data = f.read()
                        offset = f.tell()
                    txt = data.decode('utf8', 'replace')
                    for line in txt.splitlines():
                        m = ALIVE_RE.search(line)
                        if not m:
                            continue
                        tag, run = m.group(1), m.group(2)
                        if run in self.attempted_runs or run in seen:
                            continue
                        seen.add(run)
                        say('saw new CN page %s (run %s); pinging...' % (tag, run))
                        pong = self.ping(25)
                        if pong and pong.get('run') == run:
                            if not self.ps5:
                                self.detect_ps5()
                            if not self.ps5:
                                raise RuntimeError('could not detect console IP from host.log; pass --ps5 <console-ip>')
                            return pong
            except OSError:
                pass
            time.sleep(1.0)

    def free_named_count(self):
        try:
            st = json.load(open(WORK / 'fd18-state.json'))
            used = set(json.load(open(WORK / 'run65-state.json'))['used'])
        except Exception:
            return 0, []
        ours = {t.get('tid') for t in st.get('threads', {}).values() if t.get('tid')}
        rows = sorted((int(p), v) for p, v in st.get('named', {}).items()
                      if v.get('tid') in ours)
        free = [p for p, v in rows if p not in used]
        return len(free), free

    def backup_and_reset_state(self):
        tag = self.current_tag or 'page'
        run = (self.current_run or 'run').replace(':', '-')
        backup = WORK / ('orchestrator-backup-%s-%s' % (tag, run))
        backup.mkdir(exist_ok=True)
        for f in ('fd16-state.json', 'fd18-state.json', 'run65-state.json',
                  'boot.json', 'kprep-state.json', 'elfldrrun-state.json'):
            src = WORK / f
            if src.exists():
                shutil.copy2(src, backup / f)
        json.dump({'used': []}, open(WORK / 'run65-state.json', 'w'), indent=1)
        json.dump({}, open(WORK / 'kprep-state.json', 'w'), indent=1)
        say('state backed up to %s; run65/kprep reset' % relpath(backup))

    def hen_api(self, method, path, obj=None, raw_data=None, headers=None, timeout=30):
        if not self.ps5:
            raise RuntimeError('console IP unknown; pass --ps5 <console-ip>')
        url = 'http://%s:5055%s' % (self.ps5, path)
        h = {
            'Origin': 'http://%s:5055' % self.ps5,
            'Referer': 'http://%s:5055/' % self.ps5,
            'User-Agent': 'run_1410_hen.py',
        }
        if headers:
            h.update(headers)
        if method not in ('GET', 'HEAD'):
            h.setdefault('X-AK', '1')
        data = raw_data
        if data is None and obj is not None:
            data = json.dumps(obj).encode('utf8')
            h.setdefault('Content-Type', 'application/json')
        req = urllib.request.Request(url, data=data, headers=h, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                body = r.read()
        except urllib.error.HTTPError as e:
            body = e.read()
            detail = 'HTTP %s' % e.code
            try:
                j = json.loads(body.decode('utf8', 'replace'))
                err = j.get('error') if isinstance(j, dict) else None
                if isinstance(err, dict):
                    detail += ' %s: %s' % (err.get('code', ''), err.get('message', ''))
            except Exception:
                pass
            self.log_raw('\n$ HEN %s %s -> %s\n' % (method, path, detail))
            raise RuntimeError(detail)
        except Exception as e:
            self.log_raw('\n$ HEN %s %s -> error %s\n' % (method, path, e))
            raise RuntimeError(str(e))
        self.log_raw('\n$ HEN %s %s -> %d bytes\n' % (method, path, len(body)))
        if not body:
            return {}
        try:
            return json.loads(body.decode('utf8', 'replace'))
        except Exception as e:
            raise RuntimeError('bad JSON response from HEN API: %s' % e)

    def hen_stat(self, path, timeout=10):
        q = urllib.parse.quote(path, safe='')
        try:
            j = self.hen_api('GET', '/api/v1/files/stat?path=' + q, timeout=timeout)
        except RuntimeError as e:
            if 'HTTP 404' in str(e) or 'not_found' in str(e):
                return None
            raise
        d = j.get('data') if isinstance(j, dict) else None
        return d if isinstance(d, dict) else None

    def hen_get_text(self, path, maxlen=16384, timeout=8):
        q = urllib.parse.quote(path, safe='')
        try:
            j = self.hen_api('GET', '/api/v1/files/text?path=%s&max=%d' % (q, maxlen), timeout=timeout)
        except RuntimeError as e:
            if 'HTTP 404' in str(e) or 'not_found' in str(e):
                return ''
            raise
        d = j.get('data') if isinstance(j, dict) else None
        return d.get('text', '') if isinstance(d, dict) else ''

    def hen_delete_paths(self, paths):
        j = self.hen_api('POST', '/api/v1/files/delete', obj={'paths': paths}, timeout=30)
        d = j.get('data') if isinstance(j, dict) else None
        job = d.get('job') if isinstance(d, dict) else None
        if not job:
            return
        deadline = time.time() + 30
        while time.time() < deadline:
            stj = self.hen_api('GET', '/api/v1/files/jobs/' + urllib.parse.quote(str(job), safe=''))
            sd = stj.get('data') if isinstance(stj, dict) else {}
            state = str(sd.get('state', '') if isinstance(sd, dict) else '')
            if state == 'ok':
                return
            if state in ('error', 'failed', 'cancelled'):
                raise RuntimeError('delete job %s failed: %s' % (job, sd))
            time.sleep(0.4)
        raise RuntimeError('delete job %s timed out' % job)

    def hen_delete_if_exists(self, path):
        if self.hen_stat(path) is None:
            return False
        self.hen_delete_paths([path])
        for _ in range(10):
            if self.hen_stat(path) is None:
                return True
            time.sleep(0.3)
        raise RuntimeError('refusing overwrite: could not delete existing %s' % path)

    def hen_ensure_dir(self, path):
        cur = ''
        for part in [p for p in path.split('/') if p]:
            cur += '/' + part
            if self.hen_stat(cur) is not None:
                continue
            try:
                self.hen_api('POST', '/api/v1/files/mkdir', obj={'path': cur}, timeout=20)
            except RuntimeError as e:
                if 'exists' in str(e).lower():
                    continue
                raise

    def hen_upload(self, local_path, remote_dir, remote_name):
        remote_path = remote_dir.rstrip('/') + '/' + remote_name
        self.hen_ensure_dir(remote_dir)
        if self.hen_stat(remote_path) is not None:
            self.hen_delete_if_exists(remote_path)
        data = local_path.read_bytes()
        q = urllib.parse.quote
        upath = '/api/v1/files/upload?dir=%s&name=%s' % (q(remote_dir, safe=''), q(remote_name, safe=''))
        headers = {
            'Content-Type': 'application/octet-stream',
            'X-Filename': q(remote_name, safe=''),
        }
        say('  uploading %s (%d bytes) -> %s' % (local_path.name, len(data), remote_path))
        j = self.hen_api('POST', upath, raw_data=data, headers=headers, timeout=180)
        self.log_raw('  upload response: %s\n' % json.dumps(j)[:500])
        st = self.hen_stat(remote_path)
        if st is None:
            for _ in range(10):
                time.sleep(0.3)
                st = self.hen_stat(remote_path)
                if st is not None:
                    break
        if st is None:
            raise RuntimeError('uploaded %s is not visible on the console' % remote_path)
        size = st.get('size')
        if isinstance(size, int) and size != len(data):
            raise RuntimeError('uploaded %s size mismatch: console=%s local=%d' % (remote_path, size, len(data)))

    def launch_socksrv(self, remote_path, extra_args=''):
        if not self.ps5:
            raise RuntimeError('console IP unknown; pass --ps5 <console-ip>')
        if not self.port_open(9021, 1.5):
            raise RuntimeError('TCP 9021 (ELF loader) is not open; cannot launch %s' % remote_path)
        target = remote_path + '?pipe=0'
        if extra_args:
            target += '&args=' + urllib.parse.quote(extra_args, safe='=-')
        s = socket.socket()
        s.settimeout(5)
        chunks = []
        try:
            s.connect((self.ps5, 9021))
            req = ('GET %s HTTP/1.1\r\nHost: %s:9021\r\nConnection: close\r\n\r\n' % (target, self.ps5)).encode('ascii')
            s.sendall(req)
            s.settimeout(3)
            total = 0
            while total < 4096:
                try:
                    chunk = s.recv(1024)
                except socket.timeout:
                    break
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
        except Exception as e:
            raise RuntimeError('socksrv 9021 launch failed: %s' % e)
        finally:
            try:
                s.close()
            except Exception:
                pass
        resp = b''.join(chunks).decode('utf8', 'replace')
        self.log_raw('\n$ socksrv GET %s -> %r\n' % (target, resp[:400]))
        if '[elfldr.elf] Error' in resp or 'Unknown payload format' in resp:
            raise RuntimeError('socksrv rejected %s: %s' % (remote_path, resp.strip()[:160]))

    @staticmethod
    def parse_kv(text):
        out = {}
        for line in (text or '').splitlines():
            if '=' in line:
                k, v = line.split('=', 1)
                out[k.strip()] = v.strip()
        return out

    def install_tile_phase(self):
        try:
            problems = self.preflight_tile(strict=False)
            if problems:
                raise RuntimeError('; '.join(problems))
            if not self.ps5:
                self.detect_ps5()
            if not self.ps5:
                raise RuntimeError('console IP unknown; pass --ps5 <console-ip>')
            if not self.port_open(5055, 1.5):
                raise RuntimeError('HEN API 5055 is not reachable')
            say('STEP: Installing standalone offline tile (%s on 127.0.0.1:%d)...' % (TILE_TITLE_ID, TILE_PORT))
            self.hen_ensure_dir(TILE_REMOTE_DIR)
            self.hen_delete_if_exists(TILE_READY_REMOTE)
            boot_path = resolve_bootstrapper()
            local_boot_size = boot_path.stat().st_size
            boot_stat = self.hen_stat(TILE_BOOTSTRAPPER_REMOTE)
            if boot_stat is not None and isinstance(boot_stat.get('size'), int) and \
                    boot_stat.get('size') == local_boot_size:
                say('  bootstrapper already present at %s (%d bytes)' % (TILE_BOOTSTRAPPER_REMOTE, local_boot_size))
            else:
                self.hen_upload(boot_path, TILE_REMOTE_DIR, 'bootstrapper.elf')
            self.hen_upload(TILE_ELF, TILE_REMOTE_DIR, 'tile-installer.elf')
            self.hen_upload(TILE_KSTUFF, TILE_REMOTE_DIR, 'kstuff.elf')
            nonce = os.urandom(8).hex()
            self.launch_socksrv(TILE_INSTALLER_REMOTE, '--nonce=' + nonce)
            say('  installer launched; waiting for offline page cache marker...')
            timeout = getattr(self.args, 'tile_timeout', 120)
            deadline = time.time() + timeout
            started = time.time()
            last_note = time.time()
            marker = {}
            while time.time() < deadline:
                text = self.hen_get_text(TILE_READY_REMOTE, 8192)
                marker = self.parse_kv(text)
                if marker.get('nonce') == nonce and marker.get('status') in ('ready', 'error', 'timeout'):
                    break
                if time.time() - last_note > 10:
                    last_note = time.time()
                    say('  ... waiting for tile installer (%s elapsed)' % fmt_secs(time.time() - started))
                time.sleep(2)
            else:
                marker = {}
            log_tail = ''
            try:
                log_tail = self.hen_get_text(TILE_LOG_REMOTE, 16384)
            except Exception:
                pass
            if log_tail:
                self.log_raw('\n--- tile.log ---\n' + log_tail + '\n')
                if getattr(self.args, 'verbose', False):
                    for line in log_tail.splitlines()[-20:]:
                        print('    tile| ' + line[:220], flush=True)
            if not marker:
                raise RuntimeError('tile installer did not report ready within %ss' % timeout)
            if marker.get('status') != 'ready' or marker.get('cached') != '1':
                raise RuntimeError('tile installer status=%s cached=%s reason=%s' % (
                    marker.get('status'), marker.get('cached'), marker.get('reason')))
            if marker.get('registered') != '1':
                raise RuntimeError('tile registered flag is %s' % marker.get('registered'))
            say('  [OK] tile %s installed and offline page cached (v%s)' % (TILE_TITLE_ID, TILE_VERSION))
            if marker.get('bootstrapper') != '1':
                say('  WARN: bootstrapper was not present at %s when the installer ran' % TILE_BOOTSTRAPPER_REMOTE)
            return True
        except Exception as e:
            self.tile_error = str(e)
            return False

    def attempt(self):
        pong = self.wait_for_page(False)
        self.current_tag = pong['tag']
        self.current_run = pong['run']
        self.attempted_runs.add(self.current_run)
        self.save_orch_state('started')
        eta_reset(ETA_PLAN)
        say('[OK] Fresh Guide page detected: %s (run %s)' % (self.current_tag, self.current_run))
        self.reset_cmd()
        self.backup_and_reset_state()

        # 1. base stack setup
        eta_begin('seq64', 120)
        say('STEP: Building exploit/kernel-call session (seq64.py)...')
        rc, out = self.run([sys.executable, '-I', 'seq64.py'], 'seq64.py', timeout=900)
        if rc != 0 or 'SEQ DONE' not in out:
            raise RuntimeError('seq64.py failed (rc=%s)' % rc)
        eta_done('seq64')
        say('  [OK] base session ready')

        # 2. top up named stale pages on the SAME page until enough
        eta_begin('stale', 90)
        free_n, free_p = self.free_named_count()
        say('STEP: Checking stale pages for kernel calls... %d free (need %d)' % (free_n, REQUIRED_PAGES))
        say('named stale pages after seq64: %d free %s' % (free_n, free_p))
        batch = 0
        while free_n < TARGET_PAGES and batch < self.args.max_extra_batches:
            batch += 1
            eta_add_seconds(40)
            say('extra tspray batch %d (have %d, target %d)' % (batch, free_n, TARGET_PAGES))
            rc, out = self.run([sys.executable, '-I', 'fd18.py', 'tspray', '48'],
                               'tspray extra batch %d' % batch, timeout=180)
            if rc != 0:
                raise RuntimeError('extra tspray failed')
            rc, out = self.run([sys.executable, '-I', 'fd16.py', 'scan'],
                               'fd16 scan extra batch %d' % batch, timeout=180)
            if rc != 0:
                raise RuntimeError('extra scan failed')
            rc, out = self.run([sys.executable, '-I', 'fd18.py', 'whoami'],
                               'fd18 whoami extra batch %d' % batch, timeout=240, quiet=True)
            if rc != 0:
                raise RuntimeError('extra whoami failed')
            free_n, free_p = self.free_named_count()
            say('named stale pages now: %d free' % free_n)
        if free_n < REQUIRED_PAGES:
            raise RuntimeError('only %d free named pages (need %d)' % (free_n, REQUIRED_PAGES))
        eta_done('stale')
        say('  [OK] enough stale pages (%d free)' % free_n)

        # 3. kprep: sockets before caps, reads/writes, then caps
        eta_begin('kprep', 240)
        say('STEP: Kernel chain + payload_args setup (kprep757)...')
        steps = [
            ([sys.executable, '-u', '-I', 'kprep757.py', 'prepare'], 'kprep prepare', 120, 'prepared:'),
            ([sys.executable, '-u', '-I', 'kprep757.py', 'readchain'], 'kprep readchain', 420, 'CHAIN_OK'),
            ([sys.executable, '-u', '-I', 'kprep757.py', 'write'], 'kprep write', 240, 'WRITE_OK'),
            ([sys.executable, '-u', '-I', 'kprep757.py', 'caps'], 'kprep caps', 240, 'CAPS_OK'),
        ]
        for argv, label, timeout, marker in steps:
            rc, out = self.run(argv, label, timeout)
            if rc != 0 or marker not in out:
                raise RuntimeError('%s failed (rc=%s, marker %r)' % (label, rc, marker))

        rc, out = self.run([sys.executable, '-I', 'fd18.py', 'ids'], 'fd18 ids check', 90, quiet=True)
        if rc != 0 or 'uid 0' not in out:
            raise RuntimeError('root ids check failed')
        eta_done('kprep')
        say('  [OK] root/JIT caps verified (uid/euid/gid/egid = 0)')

        # 4. ELF loader + stock elfldr
        eta_begin('elfldr', 40)
        say('STEP: Loading stock elfldr-v0.28 and calling its entry...')
        rc, out = self.run([sys.executable, '-u', '-I', 'elfldrrun.py', '--prepare', '--stub'],
                           'elfldr load + stub', 150)
        if rc != 0 or 'stub result: 0x41414141' not in out or 'readback OK' not in out:
            raise RuntimeError('elfldr load/stub failed')
        say('  [OK] ELF loader + stub verified')
        rc, out = self.run([sys.executable, '-u', '-I', 'call_elfldr_saved.py'],
                           'elfldr entry (payload_init)', 180)
        if rc != 0 or 'signed=0' not in out:
            raise RuntimeError('elfldr entry failed')
        eta_done('elfldr')
        say('  [OK] elfldr entry returned payloadout=0')

        # 5. wait for socksrv 9021
        eta_begin('tcp9021', 20)
        self.detect_ps5()
        say('STEP: Checking for the ELF loader listener on TCP 9021...')
        say('console IP: %s; waiting for TCP 9021...' % self.ps5)
        deadline = time.time() + 40
        while time.time() < deadline:
            if self.port_open(9021, 1.5):
                say('  [OK] TCP 9021 is open')
                break
            time.sleep(1)
        else:
            raise RuntimeError('TCP 9021 did not open')
        eta_done('tcp9021')

        # 6. send bootstrapper, keep socket open until HEN reports done
        eta_begin('boot', 60)
        say('STEP: Sending AniketosHEN bootstrapper over TCP 9021...')
        self.send_bootstrapper()
        eta_done('boot')
        eta_begin('verify', 30)
        say('STEP: Verifying AniketosHEN services...')
        self.verify_hen()
        eta_done('verify')
        self.save_orch_state('success')
        eta_begin('tile', 45)
        self.tile_ok = self.install_tile_phase()
        eta_done('tile')
        if self.tile_ok:
            say('[DONE] offline tile ready — reopen TLG\'s Jailbreak on Home after reboot')
        else:
            say('[WARN] tile install failed: %s' % (self.tile_error or 'unknown'))
            say('       HEN is running; fix the issue and rerun with --tile-only')
        elapsed = time.time() - ETA['start']
        eta_stop()
        say('[DONE] total elapsed: %s' % fmt_secs(elapsed))

    def poll_boot_state(self):
        if not self.ps5:
            return ''
        url = 'http://%s:5055/api/v1/files/text?path=/data/AniketosHEN/.boot_state&max=500' % self.ps5
        try:
            with urllib.request.urlopen(url, timeout=3) as r:
                j = json.load(r)
            return j.get('data', {}).get('text', '') if isinstance(j, dict) else ''
        except Exception:
            return ''

    def send_bootstrapper(self):
        path = resolve_bootstrapper()
        if path is None:
            raise RuntimeError('bootstrapper missing: %s or .lzma' % relpath(BOOTSTRAPPER))
        data = path.read_bytes()
        say('sending %s (%d bytes) to %s:9021' % (path.name, len(data), self.ps5))
        s = socket.socket()
        s.settimeout(10)
        s.connect((self.ps5, 9021))
        t0 = time.time()
        try:
            s.sendall(data)
        except Exception as e:
            s.close()
            raise RuntimeError('bootstrapper send failed: %s' % e)
        say('  sent in %.2fs; keeping socket open for logs/boot' % (time.time() - t0))
        say('  waiting for AniketosHEN boot (usually ~10-15s; ~60s if kstuff autoload is enabled)...')
        s.settimeout(1.0)
        deadline = time.time() + self.args.boot_timeout
        last_state = ''
        last_log = 0.0
        last_note = time.time()
        while time.time() < deadline:
            try:
                chunk = s.recv(65536)
                if chunk:
                    txt = chunk.decode('utf8', 'replace')
                    self.log_raw(txt)
                    if getattr(self.args, 'verbose', False):
                        for line in txt.splitlines():
                            if line.strip():
                                print('    boot| ' + line[:220], flush=True)
                    if 'HEN READY' in txt:
                        pass
                else:
                    # socket EOF: bootstrapper may still be finishing children
                    pass
            except socket.timeout:
                pass
            except Exception:
                pass
            # poll boot state/ports every ~2s without closing the socket
            if time.time() - last_log > 2.0:
                last_log = time.time()
                if time.time() - t0 > 3.0:
                    st = self.poll_boot_state()
                    if st:
                        last_state = st.replace('\n', ' ')
                    if time.time() - last_note > 10 and last_state:
                        last_note = time.time()
                        say('  still booting: %s' % last_state)
                    if (('step=done' in st or 'phase=done' in st) and
                            self.port_open(9048, 1.0) and self.port_open(5055, 1.0)):
                        say('  [OK] bootstrapper reports done and 5055/9048 are open')
                        break
            time.sleep(0.05)
        else:
            say('WARN: bootstrapper timeout after %ss (boot_state=%s)' % (self.args.boot_timeout, last_state))
        try:
            s.close()
        except Exception:
            pass

    def get_json(self, path, timeout=10):
        url = 'http://%s:5055%s' % (self.ps5, path)
        try:
            with urllib.request.urlopen(url, timeout=timeout) as r:
                return json.load(r)
        except Exception as e:
            return None

    def verify_hen(self):
        say('  checking HTTP 5055 / control 9048 and daemon/Toolbox state...')
        deadline = time.time() + 60
        c = None
        while time.time() < deadline:
            ok5055 = self.port_open(5055, 1.5)
            ok9048 = self.port_open(9048, 1.5)
            if ok5055 and ok9048:
                h = self.get_json('/api/v1/health')
                c = self.get_json('/api/v1/console')
                if h and c and c.get('data', {}).get('shellui') and \
                        c.get('data', {}).get('services', {}).get('daemon'):
                    say('  [OK] 5055 health + 9048 control + ShellUI/daemon active')
                    break
            time.sleep(2)
        if not c:
            raise RuntimeError('HEN did not become ready on 5055/9048')
        d = c.get('data', {})
        say('[DONE] HEN READY on %s: firmware=%s services=%s shellui=%s' % (
            self.ps5, d.get('firmware'), d.get('services'), d.get('shellui')))
        try:
            imgs = self.get_json('/api/v1/images') or {}
            sm = imgs.get('data', {}).get('shadowmount_running')
            cfg = self.get_json('/api/v1/files/text?path=/data/AniketosHEN/config.ini&max=15000') or {}
            ctext = (cfg.get('data') or {}).get('text', '')
            autoload = False
            in_k = False
            for line in ctext.splitlines():
                s = line.strip()
                if s.startswith('['):
                    in_k = s == '[kstuff]'
                elif in_k and s.startswith('autoload='):
                    autoload = s.split('=', 1)[1].strip().lower() == 'true'
            no_k = self.get_json('/api/v1/files/stat?path=/data/AniketosHEN/no_kstuff') is not None
            marker = d.get('services', {}).get('kstuff')
            say('post-boot: kstuff_api_marker=%s shadowmount_running=%s kstuff.autoload=%s no_kstuff=%s' % (
                marker, sm, autoload, no_k))
            if marker and (not autoload or no_k):
                say('NOTE: kstuff_api_marker is AniketosHEN ready/kstuff marker; it is also set when kstuff is disabled/skipped, so it does NOT prove kstuff is running.')
        except Exception:
            pass
        say('ports: 5055=%s 9048=%s 9021=%s' % (
            self.port_open(5055), self.port_open(9048), self.port_open(9021)))
        say('full log: %s' % relpath(self.log_path))

    def run_all(self):
        self.logf = open(self.log_path, 'w', encoding='utf8')
        attach_log(self.logf)
        self.load_orch_state()
        self.detect_ps5()
        try:
            print('\nPS5 14.10 AniketosHEN runner — preparing everything...\n', flush=True)
            say('STEP: Checking local files/prerequisites...')
            self.preflight()
            say('  [OK] preflight checks passed (work dir, /tmp/v19, host scripts, bootstrapper)')
            if self.hen_up():
                say('AniketosHEN already appears loaded (5055/9048 reachable).')
                say('Unload it via Toolbox -> AniketosHEN -> Unload AniketosHEN, reopen User\'s Guide, then run this script again.')
                raise SystemExit(3)
            self.ensure_host_dns()
            self.print_console_instructions()
            attempts = max(1, self.args.attempts)
            for i in range(1, attempts + 1):
                say('=== attempt %d/%d ===' % (i, attempts))
                try:
                    self.attempt()
                    return 0 if self.tile_ok else 5
                except Exception as e:
                    self.reset_cmd()
                    eta_stop()
                    say('ATTEMPT FAILED: %s' % e)
                    self.save_orch_state('failed: %s' % e)
                    if i < attempts:
                        say('Waiting for a fresh User\'s Guide page for retry...')
                        try:
                            pong = self.wait_for_page(True)
                            say('new page available: %s (run %s)' % (pong['tag'], pong['run']))
                        except Exception as e2:
                            say('stopped waiting: %s' % e2)
                            return 1
                    else:
                        say('No attempts left. Log: %s' % relpath(self.log_path))
                        return 1
        finally:
            self.reset_cmd()
            self.stop_host_dns()
            if self.logf:
                detach_log(self.logf)
                self.logf.close()

    def setup_only(self):
        self.load_orch_state()
        self.detect_ps5()
        say('STEP: Checking local files/prerequisites...')
        self.preflight()
        say('  [OK] preflight checks passed')
        self.ensure_host_dns()
        self.print_console_instructions()
        return 0


    def tile_only(self):
        self.logf = open(self.log_path, 'w', encoding='utf8')
        attach_log(self.logf)
        self.load_orch_state()
        self.detect_ps5()
        try:
            say('STEP: Checking tile installer files...')
            problems = self.preflight_tile(strict=False)
            if problems:
                raise RuntimeError('; '.join(problems))
            say('  [OK] tile installer + bootstrapper present')
            if not self.ps5:
                raise RuntimeError('console IP unknown; pass --ps5 <console-ip>')
            if not self.port_open(5055, 1.5):
                raise RuntimeError('HEN API 5055 is not reachable (is AniketosHEN running?)')
            say('[OK] AniketosHEN API reachable on %s:5055' % self.ps5)
            if not self.install_tile_phase():
                say('TILE INSTALL FAILED: %s' % (self.tile_error or 'unknown'))
                say('full log: %s' % relpath(self.log_path))
                return 1
            say('[DONE] offline tile ready — reopen TLG\'s Jailbreak on Home after reboot')
            say('full log: %s' % relpath(self.log_path))
            return 0
        except Exception as e:
            say('TILE INSTALL FAILED: %s' % e)
            return 1
        finally:
            if self.logf:
                detach_log(self.logf)
                self.logf.close()


def main():
    ap = argparse.ArgumentParser(description='One-shot PS5 14.10 AniketosHEN runner (v19 parked-thread path)')
    ap.add_argument('--ps5', default=os.environ.get('PS5_CONSOLE_IP', ''), help='console IP (auto-detected from host.log/TLS if omitted)')
    ap.add_argument('--attempts', type=int, default=2, help='number of fresh-page attempts (default 2)')
    ap.add_argument('--max-extra-batches', type=int, default=4, help='extra 48-thread tspray batches per page (default 4)')
    ap.add_argument('--boot-timeout', type=int, default=240, help='seconds to wait for bootstrapper/HEN after send (default 240)')
    ap.add_argument('--host-ip', default=os.environ.get('PS5_HOST_IP', ''), help='host LAN IP for host/DNS (auto-detected if omitted)')
    ap.add_argument('--page-timeout', type=int, default=0, help='seconds to wait for a fresh Guide page (0 = unlimited)')
    ap.add_argument('--check', action='store_true', help='run preflight only and exit')
    ap.add_argument('--setup-only', action='store_true', help='start host/fake DNS and print PS5 instructions, then exit')
    ap.add_argument('--tile-only', action='store_true', help='install/update the offline Home tile on an already-HEN console, then exit')
    ap.add_argument('--tile-timeout', type=int, default=120, help='seconds to wait for tile installer ready marker (default 120)')
    ap.add_argument('--verbose', action='store_true', help='also print driver/boot output (default: high-level progress only)')
    args = ap.parse_args()
    print_banner()
    r = Runner(args)
    try:
        if args.check:
            r.preflight()
            r.detect_ps5()
            ip, host_up, dns_up = r.resolve_host_ip_quiet()
            print('PREFLIGHT OK: work=%s ps5=%s bootstrapper=%s' % (relpath(WORK), r.ps5, relpath(bootstrapper_display())))
            print('HOST/DNS: host_ip=%s host.py=%s fakedns=%s' % (ip or '?', 'running' if host_up else 'not running', 'running' if dns_up else 'not running'))
            print('TILE: installer=%s title_id=%s port=%d version=%s' % (relpath(TILE_ELF) if TILE_ELF.is_file() else 'MISSING', TILE_TITLE_ID, TILE_PORT, TILE_VERSION))
            if r.hen_up():
                print('WARNING: AniketosHEN appears already loaded on 5055/9048; unload before a full run.')
            return 0
        if args.tile_only:
            return r.tile_only()
        if args.setup_only:
            return r.setup_only()
        return r.run_all()
    except SystemExit:
        raise
    except KeyboardInterrupt:
        print('\nStopped.', flush=True)
        return 130
    except Exception as e:
        print('ERROR: %s' % e, file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
