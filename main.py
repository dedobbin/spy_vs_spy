#!/usr/bin/env python3
"""spyvsspy - watch every network connection to or from other hosts.

Run it with plain `python main.py` (or run.sh / run.bat). On first run it
creates a private .venv next to this file, installs what it needs, and
restarts itself inside it.

Connections that stay on this machine (loopback, or to one of this machine's
own addresses) are ignored completely: not shown and not logged.
"""

from __future__ import annotations

import argparse
import datetime
import ipaddress
import os
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field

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
# Connection model
# --------------------------------------------------------------------------

@dataclass
class Conn:
    proto: str          # "TCP" or "UDP"
    direction: str      # "IN", "OUT" or "?"
    laddr: str
    lport: int
    raddr: str
    rport: int
    status: str
    pid: int | None
    process: str
    first_seen: float = field(default_factory=time.time)

    @property
    def key(self):
        # pid and status are deliberately left out: a socket that moves to
        # TIME_WAIT loses its owner pid but is still the same connection.
        return (self.proto, self.laddr, self.lport, self.raddr, self.rport)


def parse_ip(text: str):
    """Parse an address as psutil reports it; None if it is not an IP."""
    try:
        ip = ipaddress.ip_address(text.split("%", 1)[0])
    except ValueError:
        return None
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip


def local_addresses(psutil) -> set:
    """Every IP address that belongs to this machine."""
    addrs = set()
    for nic_addrs in psutil.net_if_addrs().values():
        for a in nic_addrs:
            ip = parse_ip(a.address)
            if ip is not None:
                addrs.add(ip)
    return addrs


def is_same_machine(remote_ip: str, local_addrs: set) -> bool:
    ip = parse_ip(remote_ip)
    if ip is None:
        return True  # not an IP endpoint (shouldn't happen for inet sockets)
    return ip.is_loopback or ip.is_unspecified or ip in local_addrs


def _process_name(psutil, pid) -> str:
    if not pid:
        return "?" if pid is None else "System Idle"
    try:
        return psutil.Process(pid).name()
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return "?"


def snapshot(psutil, local_addrs: set, known: dict | None = None) -> dict:
    """Current connections to/from other hosts, keyed by Conn.key.

    Process names are only looked up for connections not in `known`.
    """
    import socket

    known = known or {}
    raw = psutil.net_connections(kind="inet")

    listening = {
        (c.type, c.laddr.port)
        for c in raw
        if c.laddr and c.status == psutil.CONN_LISTEN
    }

    result = {}
    for c in raw:
        if not c.raddr or not c.laddr:
            continue  # listening / unconnected sockets: nothing remote yet
        if is_same_machine(c.raddr.ip, local_addrs):
            continue

        proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
        if proto == "TCP":
            direction = "IN" if (c.type, c.laddr.port) in listening else "OUT"
        else:
            direction = "?"

        laddr = str(parse_ip(c.laddr.ip) or c.laddr.ip)
        raddr = str(parse_ip(c.raddr.ip) or c.raddr.ip)
        key = (proto, laddr, c.laddr.port, raddr, c.raddr.port)
        status = c.status if c.status != psutil.CONN_NONE else ""

        prev = known.get(key)
        if prev is not None:
            prev.status = status
            if prev.pid is None and c.pid:
                prev.pid = c.pid
                prev.process = _process_name(psutil, c.pid)
            result[key] = prev
            continue

        result[key] = Conn(proto, direction, laddr, c.laddr.port, raddr,
                           c.raddr.port, status, c.pid,
                           _process_name(psutil, c.pid))
    return result


def diff(previous: dict, current: dict):
    opened = [c for k, c in current.items() if k not in previous]
    closed = [c for k, c in previous.items() if k not in current]
    return opened, closed


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------

def _endpoint(ip: str, port: int) -> str:
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def _owner(c: Conn) -> str:
    return f"{c.process} (pid {c.pid})" if c.pid else c.process


def format_event(kind: str, c: Conn, now: float) -> str:
    ts = datetime.datetime.fromtimestamp(now).strftime("%Y-%m-%d %H:%M:%S")
    arrow = "<-" if c.direction == "IN" else "->"
    line = (f"{ts}  {kind:<5}  {c.proto} {c.direction:<3}  "
            f"{_endpoint(c.laddr, c.lport)} {arrow} {_endpoint(c.raddr, c.rport)}  "
            f"{_owner(c)}")
    if kind == "CLOSE":
        line += f"  ({now - c.first_seen:.0f}s)"
    elif c.status:
        line += f"  {c.status}"
    return line


def render(conns: dict, events: list, log_path: str, warning: str) -> str:
    width, height = shutil.get_terminal_size((120, 40))
    out = [
        f"spyvsspy  {datetime.datetime.now():%H:%M:%S}  "
        f"{len(conns)} remote connection(s)   log: {log_path}   Ctrl+C to quit",
    ]
    if warning:
        out.append(warning)
    out.append("")
    rows = sorted(conns.values(), key=lambda c: (c.process.lower(), c.raddr, c.rport))
    lw = max([len("LOCAL")] + [len(_endpoint(c.laddr, c.lport)) for c in rows])
    rw = max([len("REMOTE")] + [len(_endpoint(c.raddr, c.rport)) for c in rows])
    header = f"{'PROTO':<5} {'DIR':<3} {'LOCAL':<{lw}} {'REMOTE':<{rw}} {'STATE':<12} PROCESS"
    out.append(header)
    out.append("-" * min(width, len(header) + 20))

    event_lines = min(len(events), 10)
    room = max(height - len(out) - event_lines - 4, 3)
    for c in rows[:room]:
        out.append(f"{c.proto:<5} {c.direction:<3} {_endpoint(c.laddr, c.lport):<{lw}} "
                   f"{_endpoint(c.raddr, c.rport):<{rw}} {c.status:<12} {_owner(c)}")
    if len(rows) > room:
        out.append(f"... and {len(rows) - room} more")

    if events:
        out.append("")
        out.append("Recent events:")
        out.extend(events[-event_lines:])

    return "\n".join(line[:width] for line in out)


def _privilege_warning() -> str:
    if os.name == "posix" and os.geteuid() != 0:
        return ("note: not running as root - other users' processes show as '?'. "
                "Use run.sh or sudo for full detail.")
    return ""


# --------------------------------------------------------------------------
# Main loop
# --------------------------------------------------------------------------

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Show and log network connections to/from other hosts.")
    parser.add_argument("-i", "--interval", type=float, default=1.0,
                        help="seconds between scans (default: 1)")
    parser.add_argument("-l", "--log", default=os.path.join(HERE, "connections.log"),
                        help="log file (default: connections.log next to main.py)")
    parser.add_argument("--no-screen", action="store_true",
                        help="print events line by line instead of a live table")
    args = parser.parse_args(argv)

    import psutil

    if os.name == "nt":
        os.system("")  # turn on ANSI escape handling in the Windows console

    log_path = os.path.abspath(args.log)
    warning = _privilege_warning()
    local_addrs = local_addresses(psutil)
    last_addr_refresh = time.time()
    current: dict = {}
    events: list = []

    with open(log_path, "a", encoding="utf-8") as log:
        log.write(f"# spyvsspy started {datetime.datetime.now():%Y-%m-%d %H:%M:%S}\n")
        log.flush()
        if args.no_screen and warning:
            print(warning)
        try:
            while True:
                now = time.time()
                if now - last_addr_refresh > 30:  # DHCP, VPN, Wi-Fi changes
                    local_addrs = local_addresses(psutil)
                    last_addr_refresh = now
                try:
                    latest = snapshot(psutil, local_addrs, current)
                except psutil.AccessDenied:
                    sys.exit("spyvsspy: permission denied listing connections; "
                             "run as administrator/root.")

                opened, closed = diff(current, latest)
                new_lines = ([format_event("OPEN", c, now) for c in opened]
                             + [format_event("CLOSE", c, now) for c in closed])
                current = latest

                if new_lines:
                    log.write("\n".join(new_lines) + "\n")
                    log.flush()
                    events = (events + new_lines)[-50:]

                if args.no_screen:
                    for line in new_lines:
                        print(line, flush=True)
                else:
                    sys.stdout.write("\033[H\033[J" + render(current, events, log_path, warning))
                    sys.stdout.flush()

                time.sleep(args.interval)
        except KeyboardInterrupt:
            print()
    return 0


if __name__ == "__main__":
    bootstrap()
    sys.exit(main())
