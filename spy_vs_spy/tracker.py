"""Turns raw network events from any backend into a table of live connections.

Backends report what they see as Events. The Tracker drops anything that stays
on this machine, merges repeated events into one connection, and returns the
log lines for connections that open or close.
"""

from __future__ import annotations

import datetime
import ipaddress
import ntpath
import posixpath
import time
from dataclasses import dataclass, field

# TCP states that mean the connection is already over.
DONE_STATES = frozenset({"TIME_WAIT", "CLOSE", "CLOSED", "CLOSING", "LAST_ACK"})


@dataclass
class Event:
    kind: str                 # "open", "data" or "close"
    proto: str                # "TCP" or "UDP"
    laddr: str
    lport: int
    raddr: str
    rport: int
    direction: str = "?"      # "IN", "OUT" or "?"
    pid: int | None = None    # owning process, when the backend knows it
    comm: str = ""            # backend's own name for the process (fallback)
    status: str = ""
    ts: float = field(default_factory=time.time)
    exe: str = ""             # executable path, when the backend resolved it


@dataclass
class Conn:
    proto: str
    direction: str
    laddr: str
    lport: int
    raddr: str
    rport: int
    status: str
    pid: int | None
    process: str
    first_seen: float
    last_seen: float
    exe: str = ""

    @property
    def key(self):
        return (self.proto, self.laddr, self.lport, self.raddr, self.rport)


def parse_ip(text: str):
    """Parse an address as the OS reports it; None if it is not an IP."""
    try:
        ip = ipaddress.ip_address(str(text).split("%", 1)[0])
    except ValueError:
        return None
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip


def is_same_machine(ip, local_addrs) -> bool:
    if isinstance(ip, str):
        ip = parse_ip(ip)
    if ip is None:
        return True
    return ip.is_loopback or ip.is_unspecified or ip in local_addrs


def endpoint(ip: str, port: int) -> str:
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def owner_label(c: Conn) -> str:
    return f"{c.process} (pid {c.pid})" if c.pid else c.process


def timestamp(now: float) -> str:
    return datetime.datetime.fromtimestamp(now).strftime("%Y-%m-%d %H:%M:%S")


def describe(c: Conn) -> str:
    arrow = "<-" if c.direction == "IN" else "->"
    return (f"{c.proto} {c.direction:<3}  "
            f"{endpoint(c.laddr, c.lport)} {arrow} {endpoint(c.raddr, c.rport)}")


def _basename(exe: str) -> str:
    return (ntpath if "\\" in exe else posixpath).basename(exe)


def format_event(kind: str, c: Conn, now: float, note: str = "") -> str:
    line = f"{timestamp(now)}  {kind:<5}  {describe(c)}  {owner_label(c)}"
    if kind == "CLOSE":
        line += f"  ({now - c.first_seen:.0f}s{', ' + note if note else ''})"
    elif c.status:
        line += f"  {c.status}"
    return line


class Tracker:
    CLOSED_GRACE = 5.0   # ignore stray packets for a just-closed connection
    RECONCILE_AGE = 3.0  # don't second-guess brand new connections

    def __init__(self, local_addrs, process_name=lambda pid: None, udp_idle=60.0,
                 process_exe=lambda pid: "", on_open=None):
        self.local_addrs = set(local_addrs)
        self.process_name = process_name
        self.process_exe = process_exe
        self.on_open = on_open  # (conn, now) -> extra log lines
        self.udp_idle = udp_idle
        self.flows: dict = {}
        self.owners: dict = {}       # (proto, local port) -> pid
        self.listening: set = set()  # (proto, local port)
        self._recently_closed: dict = {}

    def _local(self, ip) -> bool:
        return is_same_machine(ip, self.local_addrs)

    def _name(self, pid, comm: str, exe: str = "") -> str:
        if pid:
            name = self.process_name(pid)
            if name:
                return name
        if exe and not exe.startswith("["):
            return _basename(exe)
        return comm or "?"

    def _identify(self, conn: Conn, ev: Event) -> None:
        conn.exe = ev.exe or (self.process_exe(conn.pid) if conn.pid else "")
        conn.process = self._name(conn.pid, ev.comm, conn.exe)

    def _opened(self, conn: Conn, now: float) -> list[str]:
        return self.on_open(conn, now) if self.on_open else []

    def handle(self, ev: Event) -> list[str]:
        lip, rip = parse_ip(ev.laddr), parse_ip(ev.raddr)
        if lip is None or rip is None:
            return []
        laddr, lport, raddr, rport = str(lip), ev.lport, str(rip), ev.rport
        if self._local(rip):
            if self._local(lip):
                return []  # both ends are this machine: not interesting
            laddr, lport, raddr, rport = raddr, rport, laddr, lport
        if not lport or not rport:
            return []

        key = (ev.proto, laddr, lport, raddr, rport)
        conn = self.flows.get(key)

        if ev.kind == "close":
            if conn is None:
                return []
            return [self._close(key, ev.ts)]

        if conn is not None:
            conn.last_seen = ev.ts
            if ev.status:
                conn.status = ev.status
            if conn.pid is None and ev.pid:
                conn.pid = ev.pid
                self._identify(conn, ev)
                if conn.exe:
                    return self._opened(conn, ev.ts)
            return []

        if ev.kind == "data" and ev.ts - self._recently_closed.get(key, -1e18) < self.CLOSED_GRACE:
            return []

        direction = ev.direction
        if direction == "?" and ev.proto == "TCP":
            direction = "IN" if (ev.proto, lport) in self.listening else "OUT"
        pid = ev.pid or self.owners.get((ev.proto, lport))
        conn = Conn(ev.proto, direction, laddr, lport, raddr, rport, ev.status,
                    pid, "?", ev.ts, ev.ts)
        self._identify(conn, ev)
        self.flows[key] = conn
        return [format_event("OPEN", conn, ev.ts)] + self._opened(conn, ev.ts)

    def _close(self, key, now: float, note: str = "") -> str:
        conn = self.flows.pop(key)
        self._recently_closed[key] = now
        return format_event("CLOSE", conn, now, note)

    def expire(self, now: float) -> list[str]:
        """Close UDP flows that went quiet (UDP has no real 'close')."""
        lines = [self._close(k, now, "idle")
                 for k, c in list(self.flows.items())
                 if c.proto == "UDP" and now - c.last_seen > self.udp_idle]
        self._recently_closed = {k: t for k, t in self._recently_closed.items()
                                 if now - t < self.CLOSED_GRACE}
        return lines

    def update_sockets(self, rows, now: float) -> list[str]:
        """Sync with the OS socket table.

        `rows` are (proto, laddr, lport, raddr, rport, status, pid) tuples.
        Learns which process owns each local port (for events that arrive
        without one), and closes TCP connections the OS no longer has, in
        case the backend missed the close.
        """
        self.listening = {(r[0], r[2]) for r in rows if r[5] == "LISTEN"}
        owners, live = {}, {}
        for proto, laddr, lport, raddr, rport, status, pid in rows:
            if pid and (status == "LISTEN" or not raddr):
                owners[(proto, lport)] = pid
            if raddr and proto == "TCP" and status not in DONE_STATES:
                lip, rip = parse_ip(laddr), parse_ip(raddr)
                if lip is not None and rip is not None:
                    live[(proto, str(lip), lport, str(rip), rport)] = status
        for proto, _l, lport, raddr, _r, _s, pid in rows:
            if pid and raddr:
                owners.setdefault((proto, lport), pid)
        self.owners = owners

        lines = []
        for key, conn in list(self.flows.items()):
            if conn.proto != "TCP":
                continue
            if key in live:
                conn.status = live[key] or conn.status
            elif now - conn.first_seen > self.RECONCILE_AGE:
                lines.append(self._close(key, now))
        return lines
