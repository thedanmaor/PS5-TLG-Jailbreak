#!/bin/zsh
# Double-clickable macOS launcher for the PS5 14.10 AniketosHEN runner.
cd "$(dirname "$0")" || exit 1
exec /usr/bin/env python3 run_1410_hen.py "$@"
