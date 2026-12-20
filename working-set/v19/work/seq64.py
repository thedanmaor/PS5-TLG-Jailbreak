#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""seq64.py — portable Linux/macOS equivalent of seq64.sh.

Runs the fresh-page stack-route setup in the validated order:
slide.py, fd16.py setup/victim/free/right, fd18.py room/naptest/tspray 48,
fd16.py scan, fd18.py whoami.
"""
import os
import subprocess
import sys
import time

STEPS = [
    ["slide.py"],
    ["fd16.py", "setup"],
    ["fd16.py", "victim"],
    ["fd16.py", "free"],
    ["fd16.py", "right"],
    ["fd18.py", "room"],
    ["fd18.py", "naptest"],
    ["fd18.py", "tspray", "48"],
    ["fd16.py", "scan"],
    ["fd18.py", "whoami"],
]


def main():
    work = "/tmp/v19/work"
    try:
        os.chdir(work)
    except OSError as e:
        print("seq64.py: cannot enter %s: %s" % (work, e), flush=True)
        return 1
    for step in STEPS:
        label = " ".join(step)
        print("=== %s  %s" % (label, time.strftime("%H:%M:%S")), flush=True)
        rc = subprocess.call([sys.executable, "-I"] + step)
        if rc != 0:
            print("STOPPED at: %s  %s" % (label, time.strftime("%H:%M:%S")), flush=True)
            return 1
    print("SEQ DONE  %s" % time.strftime("%H:%M:%S"), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
