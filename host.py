import argparse
import functools
import http.server
import json
import os
import re
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time

ROOT = os.path.dirname(os.path.realpath(__file__))
CERT = os.path.join(ROOT, "certs", "localhost.pem")
DUMP_DIR = os.path.join(ROOT, "dump")
CONFIG_DIR = os.path.join(ROOT, "config")
DNS_CONF = os.path.join(CONFIG_DIR, "dns.conf")
DNS_SCRIPT = os.path.join(ROOT, "scripts", "fakedns.py")
HOST_IP = None

# Atomic log lines: simultaneous beacon requests (page + command replies) must
# never concatenate two lines in host.log; cn.py parses line-oriented CN/CNR.
LOG_LOCK = threading.Lock()


def logline(*args, **kwargs):
    msg = " ".join(str(a) for a in args)
    with LOG_LOCK:
        sys.stdout.write(msg + "\n")
        sys.stdout.flush()



# ---- Research fork 2026-12-07 (v9): the chain's own report channel ----
# A page's kernel chain opens a plain TCP connection here and sends 64-byte
# records, one per survey entry, each followed by the entry's output buffer.
# The page gets the same information back as src/seen.js and plans only what
# is missing, so an entry that kills the page costs exactly that entry.
# Record (little-endian): magic u32, seq u16, index u16, syscall u16,
# outLen u16, build u32 | close ret, entry ret, &errno, sent, recv (u64) |
# errno u32, tail u32. Index 0xfffd = start marker (syscall = first entry
# planned, outLen = entries planned); 0xfffe / 0xffff = the socket and
# connect probes of the page that tries the channel.
K_MAGIC = b"K90\x00"
K_MAGIC_N = 0x0030394B
K_TAIL = 0x4C54394B
K_HEAD = struct.Struct("<IHHHHI")
K_BODY = struct.Struct("<QQQQQ")
K_END = struct.Struct("<II")
K_IDX_START = 0xFFFD
K_MAX_OUT = 4096
K_BUILD = 9


class KState(object):
    """What the chains have reported. Shared by the listener and seen.js."""

    def __init__(self):
        self.lock = threading.Lock()
        self.have = set()
        self.bad = {}
        self.start = None
        self.records = 0

    def seen(self):
        with self.lock:
            start = {} if self.start is None else {"seq": self.start[0], "first": self.start[1], "n": self.start[2]}
            return {
                "n": self.records,
                "have": ",".join(str(i) for i in sorted(self.have)),
                "bad": ",".join(str(i) for i in sorted(self.bad)),
                "start": start,
            }

    def feed(self, data):
        """Log every complete record at the head of `data`; return what is left."""
        pos = 0
        while True:
            i = data.find(K_MAGIC, pos)
            if i < 0:
                return b""
            if len(data) < i + 64:
                return data[i:]
            magic, seq, index, sid, outlen, build = K_HEAD.unpack_from(data, i)
            close, ret, eptr, sent, recv = K_BODY.unpack_from(data, i + 16)
            errno, tail = K_END.unpack_from(data, i + 56)
            if magic != K_MAGIC_N or tail != K_TAIL or build != K_BUILD or outlen > K_MAX_OUT:
                pos = i + 1  # the bytes merely occur: look for the next candidate
                continue
            n_out = outlen if index < K_IDX_START else 0  # the marker's and the probes' field means something else
            if len(data) < i + 64 + n_out:
                return data[i:]
            out = data[i + 64:i + 64 + n_out]
            pos = i + 64 + n_out
            self.take(seq, index, sid, outlen, close, ret, eptr, sent, recv, errno, out)

    def take(self, seq, index, sid, outlen, close, ret, eptr, sent, recv, errno, out):
        line = "seq=%d|i=%d|id=%d|ret=0x%016x|e=%d" % (seq, index, sid, ret, errno)
        if index == K_IDX_START:
            logline("[LOG] kstart seq=%d|first=%d|n=%d" % (seq, sid, outlen), flush=True)
            with self.lock:
                self.start = (seq, sid, outlen)
            return
        if index > K_IDX_START:
            logline("[LOG] kprobe %s %s|sent=%d|recv=%d" % ("socket" if index == K_IDX_START + 1 else "connect", line, sent, recv), flush=True)
            return
        why = []
        if close != 0xFFFFFFFFFFFFFFFF:
            why.append("close")
        if sent != 4:
            why.append("sent")
        if recv != 4:
            why.append("recv")
        if eptr == 0:
            why.append("eptr")
        if errno >= 0x10000:
            why.append("errno")
        with self.lock:
            self.records += 1
            if why:
                self.bad[index] = self.bad.get(index, 0) + 1
            else:
                self.have.add(index)
        logline("[LOG] krec %s|ok=%d%s" % (line, 0 if why else 1, "|why=" + ".".join(why) if why else ""), flush=True)
        if out:
            logline("[LOG] kout seq=%d|i=%d|len=%d|hex=%s" % (seq, index, len(out), out.hex()), flush=True)


K = KState()


def k_read(conn, addr):
    conn.settimeout(60)
    leftover = b""
    with conn:
        try:
            while True:
                data = conn.recv(65536)
                if not data:
                    break
                leftover = K.feed(leftover + data)
        except OSError as error:
            logline("[LOG][ERR] kport read from %s: %s" % (addr[0], error), flush=True)
    logline("[LOG] kclose from=%s|left=%d" % (addr[0], len(leftover)), flush=True)


def k_serve(port):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        server.bind(("0.0.0.0", port))
    except OSError as error:
        logline("[LOG][ERR] cannot bind kport %d: %s" % (port, error), flush=True)
        return
    server.listen(16)
    logline("[LOG] kport listening:%d" % port, flush=True)
    while True:
        try:
            conn, addr = server.accept()
        except OSError:
            break
        threading.Thread(target=k_read, args=(conn, addr), daemon=True).start()


class RequestHandler(http.server.SimpleHTTPRequestHandler):
    def log_request(self, code="-", size="-"):
        if not self.path.startswith("/beacon/"):
            logline("[LOG] %s %s %s" % (self.command, self.path, code), flush=True)

    def log_error(self, fmt, *args):
        logline("[LOG][ERR] " + (fmt % args), flush=True)

    def replace_locale(self):
        self.path = re.sub(r"^\/document\/(\w{2})\/ps5", "/document/en/ps5", self.path)

    def seen(self):
        # what the chains reported; a new answer per request, never cached
        body = ("window.__ps5seen_data=" + json.dumps(K.seen(), sort_keys=True) + ";").encode("utf-8")
        self.send_response(200)
        self.send_header("Content-type", "application/javascript")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def hostinfo(self):
        # current host LAN address for the page (never hardcode it in payload.js)
        ip = HOST_IP or local_ip() or "0.0.0.0"
        body = ("window.__TLG_HOST_IP=" + json.dumps(ip) + ";").encode("utf-8")
        self.send_response(200)
        self.send_header("Content-type", "application/javascript")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def payload(self):
        # Keep payload.js byte-for-byte the same size as the validated page
        # (the ARW heap layout is sensitive to script sizes); inject the host
        # IPv4 into the fixed-width K_HOST slot in place.
        path = os.path.join(ROOT, "document", "en", "ps5", "src", "poc", "payload.js")
        with open(path, "rb") as f:
            raw = f.read()
        ip = HOST_IP or local_ip() or "127.0.0.1"
        parts = str(ip).split(".")
        try:
            ok = (len(parts) == 4 and
                  all(p.isdigit() and 0 <= int(p) <= 255 for p in parts))
        except Exception:
            ok = False
        if not ok:
            parts = ["127", "0", "0", "1"]
        literal = ", ".join(str(int(p)) for p in parts).ljust(18)
        marker = b"192, 0, 2, 1      "
        if len(literal) != len(marker) or raw.count(marker) != 1:
            self.send_error(500, "payload host slot mismatch")
            return
        raw = raw.replace(marker, literal.encode("ascii"), 1)
        self.send_response(200)
        self.send_header("Content-type", "application/javascript")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self.replace_locale()
        clean = self.path.split("?", 1)[0]
        if clean != "/document/en/ps5/src/hostip.js" and ".." in clean:
            self.send_error(404)
            return None
        if self.path.startswith("/document/en/ps5/src/seen.js"):
            return self.seen()
        if clean == "/document/en/ps5/src/poc/payload.js":
            return self.payload()
        if clean == "/document/en/ps5/src/hostip.js":
            return self.hostinfo()
        if self.path == "/":
            self.path = "/document/en/ps5/"
            clean = self.path
        if clean == "/document/en/ps5":
            self.path = "/document/en/ps5/"
            clean = self.path
        if clean.startswith("/beacon/"):
            if clean != "/beacon/cn.js":
                self.send_error(404)
                return None
        elif not clean.startswith("/document/en/ps5/"):
            self.send_error(404)
            return None
        return super().do_GET()

    def do_POST(self):
        self.replace_locale()
        if self.path.startswith("/beacon/"):
            return self.beacon()

        tn = self.path.lstrip("/document/en/ps5/")
        logline("!POST!: tn:\n" + tn)
        fn = tn
        if not tn.startswith("T_"):
            if fn != "a.bin":
                logline("!POST!: INFO: " + str(self.rfile.read(int(self.headers["Content-length"]))), "utf-8")
                return
            fn = time.strftime("%Y%m%d-%H%M%S") + ".bin"

        os.makedirs(DUMP_DIR, exist_ok=True)
        out_path = os.path.join(DUMP_DIR, os.path.basename(fn))
        logline("!POST!: " + self.path + " -->> " + out_path)
        logline("test: %d" % int(self.headers["Content-length"]))
        data = self.rfile.read(int(self.headers["Content-length"]))
        with open(out_path, "wb") as f:
            f.write(data)

        self.send_response(200)
        self.send_header("Content-type", "text/html")
        self.end_headers()

    def beacon(self):
        tag = self.path[len("/beacon/"):]
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        logline("[LOG] beacon %s %s" % (tag, data), flush=True)
        self.send_response(204)
        self.end_headers()


# ---- 2026-12-09: the TLS handshake leaves the accept loop ----
# The listening socket was wrapped as an SSL socket, so the handshake with EVERY new connection ran
# inside accept(), in the one thread that accepts connections. A client that connects and never finishes
# the handshake held that thread for good, and nothing else was served. It happened: the console stopped
# (scenario 31, the phantom memory unit) just as its browser opened a second connection to this server,
# and from then on every request stayed unanswered — the guide's "can't connect to the server within
# the time limit" — until the host was restarted by hand. Now accept() returns a plain connection; the
# handshake runs in the connection's own thread and has a time limit, and so has one blocking step of a
# request (the record port's limit is 60 seconds as well).
TLS_SECONDS = 20
REQUEST_SECONDS = 60


class GuideServer(http.server.ThreadingHTTPServer):
    def __init__(self, address, handler, context):
        self.context = context
        super().__init__(address, handler)

    def process_request(self, request, client_address):
        def serve():
            try:
                request.settimeout(TLS_SECONDS)
                tls = self.context.wrap_socket(request, server_side=True)
                tls.settimeout(REQUEST_SECONDS)
            except OSError as error:
                # no handshake in time, or a bad one (a plain HTTP request to this port, for one)
                logline("[LOG][ERR] tls handshake with %s: %s" % (client_address[0], error), flush=True)
                self.shutdown_request(request)
                return
            try:
                self.finish_request(tls, client_address)
            except OSError:
                self.handle_error(tls, client_address)
            self.shutdown_request(tls)

        threading.Thread(target=serve, daemon=True).start()


def stop(signum, frame):
    raise KeyboardInterrupt


def local_ip():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("1.1.1.1", 80))
        return sock.getsockname()[0]
    except OSError:
        return None
    finally:
        sock.close()


def ensure_cert():
    if os.path.isfile(CERT):
        return True

    os.makedirs(os.path.dirname(CERT), exist_ok=True)
    key = os.path.join(ROOT, "certs", "key.pem")
    crt = os.path.join(ROOT, "certs", "cert.pem")
    result = subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key,
            "-out",
            crt,
            "-days",
            "3650",
            "-subj",
            "/CN=manuals.playstation.net",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if result.returncode != 0:
        logline("[LOG][ERR] failed to generate " + CERT, flush=True)
        return False

    with open(crt, "rb") as cert_file, open(key, "rb") as key_file:
        data = cert_file.read() + key_file.read()
    with open(CERT, "wb") as out:
        out.write(data)
    os.remove(key)
    os.remove(crt)
    logline("[LOG] generated self-signed certificate: " + CERT, flush=True)
    return True


def start_dns(ip, port):
    os.makedirs(CONFIG_DIR, exist_ok=True)
    with open(DNS_CONF, "w") as f:
        f.write("A manuals.playstation.net %s\n" % ip)

    # Native Windows: bind the specific host IP (not 0.0.0.0) so we can
    # coexist with a wildcard UDP:53 listener (ICS keeps 0.0.0.0:53 reserved
    # and won't stay disabled on some managed hosts). Windows routes packets
    # to the most-specific bind, and the PS5 only queries us by this IP.
    # POSIX/Docker keeps the wildcard bind: inside a Docker container the host
    # LAN IP is not a local interface, and Docker publishes UDP 53 -> 5353.
    dns_args = [sys.executable, "-u", DNS_SCRIPT, "-c", DNS_CONF, "-p", str(port)]
    if os.name == "nt":
        dns_args += ["-i", ip]
    process = subprocess.Popen(dns_args)
    time.sleep(1)
    if process.poll() is not None:
        return None
    return process


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", default=os.environ.get("PS5_HOST_PORT", "443"))
    parser.add_argument("--dns-port", default=os.environ.get("PS5_DNS_PORT", "53"))
    parser.add_argument("--kport", default=os.environ.get("PS5_KPORT", "8444"))
    parser.add_argument("--ip", default=os.environ.get("PS5_IP", ""))
    parser.add_argument("--no-dns", action="store_true")
    args = parser.parse_args()

    try:
        port = int(args.port)
        dns_port = int(args.dns_port)
        kport = int(args.kport)
    except ValueError:
        logline("[LOG][ERR] invalid port", flush=True)
        return 1

    global HOST_IP
    ip = args.ip or local_ip()
    if not ip:
        logline("[LOG][ERR] cannot detect local IP, use --ip", flush=True)
        return 1
    HOST_IP = ip

    if not ensure_cert():
        return 1

    dns_process = None
    if not args.no_dns:
        dns_process = start_dns(ip, dns_port)
        if dns_process is None:
            logline("[LOG][ERR] dns failed on port %d" % dns_port, flush=True)
            return 1

    os.makedirs(DUMP_DIR, exist_ok=True)

    handler = functools.partial(RequestHandler, directory=ROOT)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=CERT)
    try:
        httpd = GuideServer(("0.0.0.0", port), handler, context)
    except OSError as error:
        logline("[LOG][ERR] cannot bind port %d: %s" % (port, error), flush=True)
        if dns_process is not None:
            dns_process.terminate()
        return 1

    threading.Thread(target=k_serve, args=(kport,), daemon=True).start()
    signal.signal(signal.SIGTERM, stop)
    logline("[LOG] serving[%s]:%d kport=%d" % (ip, port, kport), flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        if dns_process is not None:
            dns_process.terminate()
            try:
                dns_process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                dns_process.kill()
            logline("[LOG] dns stopped", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
