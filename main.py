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
    return (PollBackend(psutil, args.interval, skip_already_finished=True),
            f"note: {reason}{hint}")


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


def _give_to_sudo_user(path):
    """Under sudo, keep files we create owned by the real user."""
    if os.name == "posix" and os.geteuid() == 0 and os.environ.get("SUDO_UID"):
        try:
            os.chown(path, int(os.environ["SUDO_UID"]), int(os.environ.get("SUDO_GID", -1)))
        except (OSError, ValueError):
            pass


def _exit_cleanly_on_signals():
    """Treat kill / closed terminal like Ctrl+C, so kernel tracing is cleaned up."""
    import signal

    def interrupt(signum, frame):
        raise KeyboardInterrupt

    for name in ("SIGTERM", "SIGHUP", "SIGBREAK"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), interrupt)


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


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Watch network connections to/from other hosts. By default only "
                    "programs that have never used the network before are shown; "
                    "the log always records every connection.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--complete", action="store_true",
                      help="show every connection in a live table")
    mode.add_argument("--report", action="store_true",
                      help="don't monitor; list from the log when each new program "
                           "made its first connection")
    mode.add_argument("--list-known", action="store_true",
                      help="list the programs already known (from known_programs.txt)")
    mode.add_argument("--list-unknown", action="store_true",
                      help="list every connection in the log whose program could not be identified")
    mode.add_argument("--snapshot", nargs="?", const=os.path.join(HERE, "snapshots"),
                      metavar="DIR",
                      help="copy the known programs and the log into a new timestamped "
                           "folder under DIR (default: snapshots/ next to main.py)")
    parser.add_argument("-l", "--log", default=os.path.join(HERE, "connections.log"),
                        help="log file (default: connections.log next to main.py)")
    parser.add_argument("--known", default=os.path.join(HERE, "known_programs.txt"),
                        help="known programs file (default: known_programs.txt next to main.py)")
    parser.add_argument("--no-screen", action="store_true",
                        help="with --complete: print events line by line instead of a table")
    parser.add_argument("--poll", action="store_true",
                        help="don't use kernel tracing; just poll the socket table")
    parser.add_argument("-i", "--interval", type=float, default=1.0,
                        help="seconds between polls in --poll mode (default: 1)")
    parser.add_argument("--setup-only", action="store_true", help=argparse.SUPPRESS)
    return parser.parse_args(argv)


def list_known(path: str) -> int:
    from spyvsspy.programs import KnownPrograms

    known = KnownPrograms(path)
    if not len(known):
        print(f"No known programs yet ({path}).")
        return 0
    for exe in known.programs():
        print(exe)
    print(f"\n{len(known)} known program(s) in {path}")
    return 0


def make_snapshot(args) -> int:
    from spyvsspy.programs import snapshot

    try:
        folder, copied = snapshot([os.path.abspath(args.known), os.path.abspath(args.log)],
                                  os.path.abspath(args.snapshot))
    except (FileNotFoundError, OSError) as e:
        print(f"Snapshot failed: {e}")
        return 1
    _give_to_sudo_user(folder)
    for name in copied:
        _give_to_sudo_user(os.path.join(folder, name))
    print(f"Snapshot saved to {folder}")
    for name in copied:
        print(f"  {name}")
    return 0


def list_unknown(log_path: str) -> int:
    from spyvsspy.programs import unknowns

    try:
        with open(log_path, encoding="utf-8", errors="replace") as f:
            found = unknowns(f)
    except FileNotFoundError:
        print(f"No log yet at {log_path} - run the monitor first.")
        return 1
    if not found:
        print(f"No unidentified connections in {log_path}.")
        return 0
    print(f"{'WHEN':<19}  CONNECTION")
    for when, conn in found:
        print(f"{when:<19}  {conn}")
    print(f"\n{len(found)} connection(s) whose program could not be identified")
    return 0


def show_report(log_path: str) -> int:
    from spyvsspy.programs import report

    try:
        with open(log_path, encoding="utf-8", errors="replace") as f:
            found, unknown = report(f)
    except FileNotFoundError:
        print(f"No log yet at {log_path} - run the monitor first.")
        return 1
    if not found:
        print(f"No new programs recorded in {log_path}.")
    else:
        width = max(len("PROGRAM"), *(len(exe) for _, exe, _ in found))
        print(f"{'FIRST SEEN':<19}  {'PROGRAM':<{width}}  FIRST CONNECTION")
        for when, exe, conn in found:
            print(f"{when:<19}  {exe:<{width}}  {conn}")
        print(f"\n{len(found)} new program(s)")
    if unknown:
        print(f"{unknown} connection(s) whose program could not be identified "
              "(UNKNOWN lines in the log)")
    return 0


def main(argv=None) -> int:
    args = parse_args(argv)
    if args.setup_only:
        return 0
    if args.report:
        return show_report(os.path.abspath(args.log))
    if args.snapshot:
        return make_snapshot(args)
    if args.list_unknown:
        return list_unknown(os.path.abspath(args.log))
    if args.list_known:
        return list_known(os.path.abspath(args.known))

    import psutil
    from spyvsspy.backend_poll import PollBackend, socket_rows
    from spyvsspy.display import render
    from spyvsspy.programs import ExeResolver, KnownPrograms, UnknownSummary, last_unknown
    from spyvsspy.tracker import Tracker

    if os.name == "nt":
        os.system("")  # turn on ANSI escape handling in the Windows console

    backend, note = choose_backend(args, psutil)
    resolve_exe = ExeResolver(psutil)
    backend.resolve_exe = resolve_exe
    mode = f"mode: {backend.description}"
    log_path = os.path.abspath(args.log)
    known = KnownPrograms(os.path.abspath(args.known))

    new_programs: list = []  # NEW lines not yet shown on screen
    unknown = UnknownSummary(time.time())

    def on_open(conn, now):
        lines = known.check(conn, now)
        if conn.exe:
            new_programs.extend(lines)
        else:
            unknown.add(len(lines))  # shown as a periodic summary, not one by one
        return lines

    _exit_cleanly_on_signals()
    tracker = Tracker(_local_addresses(psutil), _process_namer(psutil),
                      process_exe=resolve_exe, on_open=on_open)

    events: queue.Queue = queue.Queue()
    stop = threading.Event()
    errors: list = []

    def run_backend():
        try:
            backend.run(events.put, stop)
        except Exception as e:  # surface it on screen instead of dying silently
            errors.append(f"error: capture stopped: {e}")

    recent: list = []
    existed = os.path.exists(known.path)
    previous_unknown = last_unknown(log_path)
    with open(log_path, "a", encoding="utf-8") as log:
        _give_to_sudo_user(log_path)
        log.write(f"# spyvsspy started {datetime.datetime.now():%Y-%m-%d %H:%M:%S}, {mode}\n")
        log.flush()
        if not args.complete:
            print("spyvsspy - showing programs that have never used the network before")
            print(f"{mode}")
            if note:
                print(note)
            print(f"known programs: {len(known)} ({known.path})")
            if previous_unknown:
                when, conn = previous_unknown
                print(f"last unidentified connection: {when}  {conn}")
            else:
                print("last unidentified connection: none in the log")
            print(f"full log: {log_path}   use --complete to see everything, Ctrl+C to quit\n",
                  flush=True)
        elif args.no_screen:
            print("\n".join(x for x in (mode, note) if x), flush=True)

        # Kernel tracing only sees what happens from now on, so start with
        # whatever is already connected.
        if not isinstance(backend, PollBackend):
            seed = PollBackend(psutil, skip_already_finished=True)
            seed.resolve_exe = resolve_exe
            for ev in seed.scan():
                events.put(ev)

        thread = threading.Thread(target=run_backend, daemon=True)
        thread.start()
        last_table = last_addrs = 0.0
        shown_lost = 0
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
                if not existed and os.path.exists(known.path):
                    _give_to_sudo_user(known.path)
                    existed = True

                lost = getattr(backend, "lost", 0)
                warning = f"warning: kernel dropped {lost} events (too much traffic)" if lost else ""
                if not args.complete:
                    summary = unknown.due(now)
                    for line in new_programs + errors + ([summary] if summary else []):
                        print(line, flush=True)
                    errors.clear()
                    if lost > shown_lost:
                        print(warning, flush=True)
                        shown_lost = lost
                elif args.no_screen:
                    for line in lines + errors:
                        print(line, flush=True)
                    errors.clear()
                else:
                    notes = [mode, note, warning] + errors
                    sys.stdout.write("\033[H\033[J" + render(tracker.flows, recent, log_path, notes))
                    sys.stdout.flush()
                new_programs.clear()
        except KeyboardInterrupt:
            print()
            summary = unknown.due(time.time(), force=True)
            if summary and not args.complete:
                print(summary)
        finally:
            stop.set()
            backend.close()
            thread.join(timeout=2)
    return 0


if __name__ == "__main__":
    bootstrap()
    sys.exit(main())
