#!/usr/bin/env python3
"""spyvsspy - watch every network connection to or from other hosts.

Run it with plain `python main.py` (or run.sh / run.bat). On first run it
creates a private .venv next to this file, installs what it needs, and
restarts itself inside it.

With admin/root rights it uses kernel event tracing (tracefs on Linux, ETW on
Windows) so every connection is seen; without, it falls back to polling the
socket table.

Connections that stay on this machine (loopback, or to one of this machine's
own addresses) are ignored completely: not shown and not logged.
"""

from __future__ import annotations

import argparse
import datetime
import os
import queue
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
VENV_DIR = os.path.join(HERE, ".venv")
REQUIREMENTS = os.path.join(HERE, "requirements.txt")
_BOOTSTRAP_FLAG = "SPYVSSPY_BOOTSTRAPPED"


# --------------------------------------------------------------------------
# Dependency bootstrap
# --------------------------------------------------------------------------

def _venv_python() -> str:
    if os.name == "nt":
        return os.path.join(VENV_DIR, "Scripts", "python.exe")
    return os.path.join(VENV_DIR, "bin", "python")


def bootstrap() -> None:
    """Make sure psutil is importable, building .venv and re-running if not."""
    try:
        import psutil  # noqa: F401
        return
    except ImportError:
        pass

    if os.environ.get(_BOOTSTRAP_FLAG):
        sys.exit("spyvsspy: dependencies still missing after setup; "
                 f"delete {VENV_DIR} and try again.")

    py = _venv_python()
    if not os.path.exists(py):
        print("spyvsspy: first run, creating virtual environment ...", flush=True)
        try:
            subprocess.check_call([sys.executable, "-m", "venv", VENV_DIR])
        except subprocess.CalledProcessError:
            hint = ("  On Debian/Ubuntu: sudo apt install python3-venv"
                    if os.name != "nt" else "")
            sys.exit("spyvsspy: could not create a virtual environment.\n" + hint)

    if subprocess.call([py, "-c", "import psutil"],
                       stderr=subprocess.DEVNULL) != 0:
        print("spyvsspy: installing dependencies ...", flush=True)
        subprocess.check_call([py, "-m", "pip", "install", "--quiet",
                               "--disable-pip-version-check", "-r", REQUIREMENTS])

    env = dict(os.environ, **{_BOOTSTRAP_FLAG: "1"})
    try:
        code = subprocess.call([py, os.path.abspath(__file__), *sys.argv[1:]], env=env)
    except KeyboardInterrupt:
        code = 130
    sys.exit(code)


# --------------------------------------------------------------------------
# Main loop
# --------------------------------------------------------------------------

def choose_backend(args, psutil):
    from spyvsspy.backend_poll import PollBackend

    reason = "forced by --poll"
    if not args.poll:
        try:
            if sys.platform.startswith("linux"):
                from spyvsspy.backend_linux import TraceFSBackend
                return TraceFSBackend(), ""
            if os.name == "nt":
                from spyvsspy.backend_windows import EtwBackend
                return EtwBackend(), ""
            reason = "no kernel tracing support for this OS"
        except (RuntimeError, OSError) as e:
            reason = str(e)
    hint = " - use run.sh/run.bat" if not args.poll else ""
    return PollBackend(psutil, args.interval), f"note: {reason}{hint}"


def _local_addresses(psutil) -> set:
    from spyvsspy.tracker import parse_ip

    addrs = set()
    for nic_addrs in psutil.net_if_addrs().values():
        for a in nic_addrs:
            ip = parse_ip(a.address)
            if ip is not None:
                addrs.add(ip)
    return addrs


def _process_namer(psutil):
    def name(pid):
        try:
            return psutil.Process(pid).name()
        except (psutil.Error, OSError, ValueError):
            return None
    return name


def _open_log(path):
    log = open(path, "a", encoding="utf-8")
    # Under sudo, keep the log owned by the real user.
    if os.name == "posix" and os.geteuid() == 0 and os.environ.get("SUDO_UID"):
        try:
            os.chown(path, int(os.environ["SUDO_UID"]), int(os.environ.get("SUDO_GID", -1)))
        except (OSError, ValueError):
            pass
    return log


def _drain(q: queue.Queue, timeout: float, limit: int = 50000) -> list:
    """Wait up to `timeout` for the first item, then take whatever else is queued."""
    try:
        items = [q.get(timeout=timeout)]
    except queue.Empty:
        return []
    while len(items) < limit:
        try:
            items.append(q.get_nowait())
        except queue.Empty:
            break
    return items


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Show and log network connections to/from other hosts.")
    parser.add_argument("-l", "--log", default=os.path.join(HERE, "connections.log"),
                        help="log file (default: connections.log next to main.py)")
    parser.add_argument("--no-screen", action="store_true",
                        help="print events line by line instead of a live table")
    parser.add_argument("--poll", action="store_true",
                        help="don't use kernel tracing; just poll the socket table")
    parser.add_argument("-i", "--interval", type=float, default=1.0,
                        help="seconds between polls in --poll mode (default: 1)")
    parser.add_argument("--setup-only", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.setup_only:
        return 0

    import psutil
    from spyvsspy.backend_poll import PollBackend, socket_rows
    from spyvsspy.display import render
    from spyvsspy.tracker import Tracker

    if os.name == "nt":
        os.system("")  # turn on ANSI escape handling in the Windows console

    backend, note = choose_backend(args, psutil)
    mode = f"mode: {backend.description}"
    log_path = os.path.abspath(args.log)
    tracker = Tracker(_local_addresses(psutil), _process_namer(psutil))

    events: queue.Queue = queue.Queue()
    stop = threading.Event()
    errors: list = []

    def run_backend():
        try:
            backend.run(events.put, stop)
        except Exception as e:  # surface it on screen instead of dying silently
            errors.append(f"error: capture stopped: {e}")

    recent: list = []
    with _open_log(log_path) as log:
        log.write(f"# spyvsspy started {datetime.datetime.now():%Y-%m-%d %H:%M:%S}, {mode}\n")
        log.flush()
        if args.no_screen:
            print("\n".join(x for x in (mode, note) if x), flush=True)

        # Kernel tracing only sees what happens from now on, so start with
        # whatever is already connected.
        if not isinstance(backend, PollBackend):
            for ev in PollBackend(psutil).scan():
                events.put(ev)

        thread = threading.Thread(target=run_backend, daemon=True)
        thread.start()
        last_table = last_addrs = 0.0
        try:
            while True:
                lines = []
                for ev in _drain(events, timeout=0.5):
                    lines += tracker.handle(ev)

                now = time.time()
                if now - last_addrs > 30:  # DHCP, VPN, Wi-Fi changes
                    tracker.local_addrs = _local_addresses(psutil)
                    last_addrs = now
                if now - last_table > 1:
                    try:
                        lines += tracker.update_sockets(socket_rows(psutil), now)
                    except psutil.Error:
                        pass
                    last_table = now
                lines += tracker.expire(now)

                if lines:
                    log.write("\n".join(lines) + "\n")
                    log.flush()
                    recent = (recent + lines)[-50:]

                notes = [mode, note] + errors
                lost = getattr(backend, "lost", 0)
                if lost:
                    notes.append(f"warning: kernel dropped {lost} events (too much traffic)")
                if args.no_screen:
                    for line in lines + errors:
                        print(line, flush=True)
                    errors.clear()
                else:
                    sys.stdout.write("\033[H\033[J" + render(tracker.flows, recent, log_path, notes))
                    sys.stdout.flush()
        except KeyboardInterrupt:
            print()
        finally:
            stop.set()
            backend.close()
            thread.join(timeout=2)
    return 0


if __name__ == "__main__":
    bootstrap()
    sys.exit(main())
