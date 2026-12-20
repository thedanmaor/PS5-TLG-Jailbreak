#!/bin/zsh
# seq64.sh — 2026-12-19 (after the clock readings 13:30:55 and 14:38:30): the setup of a stack-route session on a FRESH console page, in the
#   order that works, stopping at the first refusal: this boot's kernel shift (slide.py), the freed pages (fd16 setup, victim, free,
#   right), the destination buffer with the signal action's room (fd18 room), the one-second test of the call the parked threads live
#   in (fd18 naptest: nanosleep must sleep, or a thread would spin), forty-eight NAMED parked threads that come back and park again
#   (fd18 tspray: every id known, every one from its own context), the stale pages that hold their stacks (fd16 scan), and which
#   named thread lies on each of those pages (fd18 whoami).
#   Each step logs to /tmp/v19/work/console/fdlib-<stamp>.txt. Nothing here wakes a thread: the signal/go steps are typed by hand.
cd /tmp/v19/work || exit 1
for s in "slide.py" "fd16.py setup" "fd16.py victim" "fd16.py free" "fd16.py right" "fd18.py room" "fd18.py naptest" "fd18.py tspray 48" "fd16.py scan" "fd18.py whoami"; do
  print -- "=== $s  $(date '+%H:%M:%S')"
  /usr/bin/python3 -I ${=s} || { print -- "STOPPED at: $s  $(date '+%H:%M:%S')"; exit 1; }
done
print -- "SEQ DONE  $(date '+%H:%M:%S')"
