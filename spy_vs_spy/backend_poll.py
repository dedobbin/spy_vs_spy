"""Fallback backend: look at the OS socket table every so often.

Works without admin/root, but a connection that opens and fully closes
between two looks is never seen.
"""

from __future__ import annotations

import socket

from .tracker import DONE_STATES, Event, parse_ip


def socket_rows(psutil) -> list[tuple]:
    """The OS socket table as (proto, laddr, lport, raddr, rport, status, pid)."""
    rows = []
    for c in psutil.net_connections(kind="inet"):
        if not c.laddr:
            continue
        proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
        status = "" if c.status == psutil.CONN_NONE else c.status
        laddr = str(parse_ip(c.laddr.ip) or c.laddr.ip)
        raddr = str(parse_ip(c.raddr.ip) or c.raddr.ip) if c.raddr else ""
        rport = c.raddr.port if c.raddr else 0
        rows.append((proto, laddr, c.laddr.port, raddr, rport, status, c.pid))
    return rows


class PollBackend:
    resolve_exe = None  # pid -> executable path; set by the caller

    def __init__(self, psutil, interval: float = 1.0, skip_already_finished: bool = False):
        self.psutil = psutil
        self.interval = interval
        # Connections already over at the first scan ended before we started
        # watching: their leftovers have no owner, so skip them.
        self._skip_finished = skip_already_finished
        self.description = (f"polling every {interval:g}s "
                            "(very short connections can be missed)")
        self._active: dict = {}   # key -> last status
        self._finished: set = set()

    def scan(self, rows=None) -> list[Event]:
        if rows is None:
            rows = socket_rows(self.psutil)
        listening = {(r[0], r[2]) for r in rows if r[5] == "LISTEN"}

        seen = {}
        for proto, laddr, lport, raddr, rport, status, pid in rows:
            if not raddr:
                continue
            seen[(proto, laddr, lport, raddr, rport)] = (status, pid)

        events = []

        def ev(kind, key, status, pid=None):
            proto, laddr, lport, raddr, rport = key
            if proto == "TCP":
                direction = "IN" if (proto, lport) in listening else "OUT"
            else:
                direction = "?"
            exe = self.resolve_exe(pid) if pid and self.resolve_exe else ""
            events.append(Event(kind, proto, laddr, lport, raddr, rport,
                                direction, pid, status=status, exe=exe))

        for key, (status, pid) in seen.items():
            done = status in DONE_STATES
            if done and self._skip_finished:
                self._finished.add(key)
            if key in self._finished:
                continue
            if key not in self._active:
                ev("open", key, status, pid)
                if done:  # caught only after it already ended
                    ev("close", key, status)
                    self._finished.add(key)
                else:
                    self._active[key] = status
            elif done:
                ev("close", key, status)
                del self._active[key]
                self._finished.add(key)
            elif status != self._active[key]:
                ev("data", key, status, pid)
                self._active[key] = status

        for key in [k for k in self._active if k not in seen]:
            ev("close", key, "")
            del self._active[key]
        self._finished &= seen.keys()
        self._skip_finished = False
        return events

    def run(self, emit, stop) -> None:
        while not stop.is_set():
            for e in self.scan():
                emit(e)
            stop.wait(self.interval)

    def close(self) -> None:
        pass
