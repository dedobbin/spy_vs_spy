#!/bin/sh
# Linux/macOS launcher. Installs anything missing, then runs with root so
# kernel tracing can see every connection. Extra arguments go to main.py.
cd "$(dirname "$0")" || exit 1

as_root() { if [ "$(id -u)" -eq 0 ]; then "$@"; else sudo "$@"; fi; }

install_pkgs() {
    if command -v apt-get >/dev/null 2>&1; then as_root apt-get install -y "$@"
    elif command -v dnf >/dev/null 2>&1; then as_root dnf install -y python3
    elif command -v pacman >/dev/null 2>&1; then as_root pacman -S --noconfirm python
    elif command -v zypper >/dev/null 2>&1; then as_root zypper install -y python3
    else echo "Please install Python 3 and run this again." >&2; exit 1
    fi
}

PY=$(command -v python3 || command -v python)
if [ -z "$PY" ]; then
    echo "Python 3 not found, installing it..."
    install_pkgs python3 python3-venv
    PY=$(command -v python3) || exit 1
fi

# Debian/Ubuntu ship venv separately.
if [ ! -x .venv/bin/python ] && ! "$PY" -c "import psutil" 2>/dev/null \
        && ! "$PY" -c "import ensurepip, venv" 2>/dev/null; then
    echo "Installing python3-venv..."
    install_pkgs python3-venv
fi

# Set up dependencies as the normal user, so .venv isn't owned by root.
"$PY" main.py --setup-only || exit 1

RUN="$PY"
[ -x .venv/bin/python ] && RUN=.venv/bin/python
case " $* " in *" --report "*|*" --list-known "*|*" --list-unknown "*|*" --snapshot "*|*" --reset "*) exec "$RUN" main.py "$@" ;; esac  # no root needed
if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
    exec sudo "$RUN" main.py "$@"
fi
exec "$RUN" main.py "$@"
