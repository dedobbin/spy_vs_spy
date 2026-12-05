#!/bin/sh
# Linux/macOS launcher: sets up dependencies, then runs with root so every
# process's connections can be attributed. Extra arguments go to main.py.
cd "$(dirname "$0")" || exit 1
PY=$(command -v python3 || command -v python) || { echo "Python 3 is required." >&2; exit 1; }

# Build .venv as the normal user (so it isn't owned by root).
"$PY" main.py --help >/dev/null || exit 1

RUN="$PY"
[ -x .venv/bin/python ] && RUN=.venv/bin/python

if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
    exec sudo "$RUN" main.py "$@"
fi
exec "$RUN" main.py "$@"
