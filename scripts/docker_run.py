#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Run TLG's Jailbreak (run_1410_hen.py) inside Docker.

Works from Linux, macOS, or WSL2 (with Docker Desktop / docker CLI). The
container publishes host UDP 53 -> container 5353, TCP 443 -> container 8443,
and TCP 8444 -> container 8444; the runner listens on the high ports inside
the container and the host publishes the standard ports the PS5 expects.

Examples:
  python3 scripts/docker_run.py --check
  python3 scripts/docker_run.py --setup-only
  python3 scripts/docker_run.py --host-ip 192.168.1.50
  python3 scripts/docker_run.py --ps5 192.168.1.80 --page-timeout 1800
"""
import ipaddress
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IMAGE = os.environ.get("PS5_TLG_IMAGE", "ps5-tlg-jailbreak:local")
DOCKER_PORTS = [
    "-p", "53:5353/udp",
    "-p", "443:8443/tcp",
    "-p", "8444:8444/tcp",
]


def valid_ipv4(value):
    try:
        ip = ipaddress.ip_address((value or "").strip())
        return ip.version == 4
    except ValueError:
        return False


def is_wsl():
    if platform.system() != "Linux":
        return False
    try:
        return "microsoft" in platform.release().lower() or "microsoft" in Path("/proc/version").read_text().lower()
    except OSError:
        return False


def opt_value(args, name):
    for i, a in enumerate(args):
        if a == name and i + 1 < len(args):
            return args[i + 1]
        if a.startswith(name + "="):
            return a.split("=", 1)[1]
    return None


def udp_local_ip(target):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.settimeout(1.0)
        s.connect((target, 80))
        ip = s.getsockname()[0]
        return ip if valid_ipv4(ip) and not ip.startswith("127.") else None
    except OSError:
        return None
    finally:
        s.close()


def detect_linux_ip():
    try:
        out = subprocess.run(["ip", "-4", "route", "get", "1.1.1.1"],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             text=True, timeout=3).stdout
        m = re.search(r"\bsrc\s+(\d+\.\d+\.\d+\.\d+)", out)
        if m and valid_ipv4(m.group(1)):
            return m.group(1)
    except Exception:
        pass
    return None


def detect_macos_ip():
    try:
        out = subprocess.run(["route", "-n", "get", "default"],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             text=True, timeout=3).stdout
        m = re.search(r"interface:\s*(\S+)", out)
        if m:
            ip = subprocess.run(["ipconfig", "getifaddr", m.group(1)],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                text=True, timeout=3).stdout.strip()
            if valid_ipv4(ip):
                return ip
    except Exception:
        pass
    return None


def detect_wsl_windows_ip():
    """From WSL, ask Windows for the IPv4 address of its default-route adapter."""
    ps = (
        "Get-NetIPConfiguration | "
        "Where-Object { $_.IPv4DefaultGateway -ne $null -and $_.NetAdapter.Status -eq 'Up' } | "
        "Sort-Object { $_.NetAdapter.InterfaceMetric } | "
        "Select-Object -First 1 | "
        "ForEach-Object { $_.IPv4Address[0].IPAddress }"
    )
    try:
        r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps],
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           text=True, timeout=8)
        for line in (r.stdout or "").splitlines():
            line = line.strip()
            if valid_ipv4(line) and not line.startswith("169.254."):
                return line
    except Exception:
        pass
    return None


def detect_host_ip(ps5):
    if is_wsl():
        ip = detect_wsl_windows_ip()
        if ip:
            return ip
    ip = udp_local_ip(ps5 or "1.1.1.1")
    if ip:
        return ip
    if platform.system() == "Linux":
        ip = detect_linux_ip()
    elif platform.system() == "Darwin":
        ip = detect_macos_ip()
    else:
        ip = None
    return ip


def run(cmd, **kwargs):
    return subprocess.run(cmd, **kwargs)


DOCKER_HOST_PORTS = {(53, "udp"), (443, "tcp"), (8444, "tcp")}


def published_host_ports(ports_text):
    """Return the set of (port, proto) host ports published by a docker ps line."""
    hits = set()
    for token in (ports_text or "").split(","):
        m = re.search(r"(?:^|:)(\d+)->\d+/(tcp|udp)\b", token.strip())
        if m:
            pair = (int(m.group(1)), m.group(2))
            if pair in DOCKER_HOST_PORTS:
                hits.add(pair)
    return hits


def ps_entries():
    """Return running docker containers as dicts (id, name, image, ports, command)."""
    r = run(
        ["docker", "ps", "--no-trunc", "--format",
         "{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Ports}}\t{{.Command}}"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    if r.returncode != 0:
        return []
    out = []
    for line in (r.stdout or "").splitlines():
        parts = line.split("\t")
        if len(parts) < 5:
            continue
        out.append({
            "id": parts[0],
            "name": parts[1],
            "image": parts[2],
            "ports": parts[3],
            "command": parts[4],
        })
    return out


def stop_container(entry):
    name = entry.get("name") or entry["id"]
    print("Stopping orphaned TLG container %s (%s)..." % (name, entry.get("image", "?")), flush=True)
    r = run(["docker", "stop", "-t", "5", entry["id"]],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if r.returncode != 0:
        run(["docker", "kill", entry["id"]],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    run(["docker", "rm", "-f", entry["id"]],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def cleanup_orphans_and_check_ports(image):
    """Stop stale TLG containers and refuse to start when another container
    already publishes one of the host ports the PS5 needs (DNS 53/udp, 443/tcp,
    8444/tcp). Returns True when it is safe to start our container."""
    entries = ps_entries()
    for entry in entries:
        image_name = entry.get("image", "")
        name = entry.get("name", "")
        command = entry.get("command", "")
        ours = (image_name == image or image_name.startswith("ps5-tlg-jailbreak:")
                or "ps5-tlg-jailbreak" in image_name
                or name.startswith("ps5-tlg")
                or "run_1410_hen.py" in command)
        if ours:
            stop_container(entry)
    conflicts = []
    for entry in ps_entries():
        hits = published_host_ports(entry.get("ports", ""))
        if hits:
            conflicts.append((entry, sorted(hits)))
    if conflicts:
        print("ERROR: another Docker container already publishes a port needed by the PS5 runner:", file=sys.stderr)
        for entry, hits in conflicts:
            ports = ", ".join("%d/%s" % p for p in hits)
            print("  - %s (%s) image=%s ports=%s" % (
                entry.get("name"), entry["id"][:12], entry.get("image"), ports), file=sys.stderr)
            print("    stop it first: docker stop %s" % entry.get("name"), file=sys.stderr)
        return False
    return True


def main():
    args = sys.argv[1:]
    if not shutil.which("docker"):
        print("docker CLI not found. Install Docker Desktop / Docker Engine, or run natively "
              "on Linux/macOS/WSL with: sudo python3 run_1410_hen.py", file=sys.stderr)
        return 2

    check_only = any(a in ("--check", "-h", "--help") for a in args)
    host_ip = opt_value(args, "--host-ip") or (os.environ.get("PS5_HOST_IP") or "").strip()
    ps5_ip = opt_value(args, "--ps5") or (os.environ.get("PS5_CONSOLE_IP") or "").strip()

    if not host_ip and not check_only:
        detected = detect_host_ip(ps5_ip)
        host_ip = detected.strip() if detected else ""
        if not host_ip:
            print("Could not detect the host LAN IP. Pass --host-ip <your-lan-ip> "
                  "(or set PS5_HOST_IP).", file=sys.stderr)
            return 2
        if not valid_ipv4(host_ip):
            print("Not a valid IPv4 address for --host-ip: %r" % host_ip, file=sys.stderr)
            return 2
    elif host_ip and not valid_ipv4(host_ip):
        print("Not a valid IPv4 address for --host-ip: %r" % host_ip, file=sys.stderr)
        return 2

    if not check_only:
        if not cleanup_orphans_and_check_ports(IMAGE):
            return 2

    # Build the image on first use. The repo is bind-mounted at runtime, so
    # code/state changes in the checkout are visible without rebuilding.
    inspect = run(["docker", "image", "inspect", IMAGE],
                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if inspect.returncode != 0 or os.environ.get("PS5_TLG_REBUILD") == "1":
        print("Building Docker image %s ..." % IMAGE, flush=True)
        rc = run(["docker", "build", "-t", IMAGE, "-f", str(ROOT / "Dockerfile"), str(ROOT)]).returncode
        if rc != 0:
            return rc

    cmd = ["docker", "run", "--rm", "--init"]
    if sys.stdin.isatty() and sys.stdout.isatty():
        cmd.append("-it")
    cmd += ["-v", "%s:/app" % ROOT, "-w", "/app"]
    if not check_only:
        cmd += DOCKER_PORTS
    cmd += [
        "-e", "PS5_HOST_PORT=8443",
        "-e", "PS5_DNS_PORT=5353",
        "-e", "PS5_KPORT=8444",
    ]
    if host_ip:
        cmd += ["-e", "PS5_HOST_IP=%s" % host_ip]
    if ps5_ip:
        cmd += ["-e", "PS5_CONSOLE_IP=%s" % ps5_ip]
    # On Linux/WSL keep created files owned by the invoking user; all ports
    # inside the container are unprivileged (8443/5353/8444).
    if platform.system() == "Linux":
        cmd += ["--user", "%d:%d" % (os.getuid(), os.getgid())]
    cmd.append(IMAGE)
    cmd += args
    return run(cmd).returncode


if __name__ == "__main__":
    sys.exit(main())
