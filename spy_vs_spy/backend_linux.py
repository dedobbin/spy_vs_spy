"""Linux backend: kernel tracepoints via tracefs (needs root, no extra software).

* sock:inet_sock_set_state  - every TCP state change: connects, accepts, closes.
* fib:fib_table_lookup and fib6:fib6_table_lookup - route lookups, done for
  every UDP datagram an unconnected socket sends (DNS, NTP, ...).

Everything runs in a private trace instance, so it doesn't disturb any other
tracing on the system, and is removed again on exit.
"""

from __future__ import annotations

import os
import re
import select
import subprocess
import time
from collections import deque
from dataclasses import replace

from .tracker import Event

INSTANCE = "spy_vs_spy"
TRACEFS_CANDIDATES = ("/sys/kernel/tracing", "/sys/kernel/debug/tracing")
LOOPBACK_IFINDEX = 1  # the kernel marks locally generated route lookups with this

# (event, kernel-side filter to cut volume, required?)
EVENTS = (
    ("sock/inet_sock_set_state", "protocol == 6", True),
    ("fib/fib_table_lookup", "proto == 17", False),
    ("fib6/fib6_table_lookup", "proto == 17", False),
)

LINE_RE = re.compile(
    r"^\s*(?P<comm>.*?)-(?P<tid>\d+)\s+"
    r"(?:\(\s*(?P<tgid>[-\d]+)\)\s+)?"
    r"\[\d+\]\s+"
    r"(?:(?P<flags>[\w.]{4,5})\s+)?"
    r"[\d.]+:\s+(?P<event>\w+):\s+(?P<body>.*)$"
)
KV_RE = re.compile(r"(\w+)=(\S+)")
FIB_RE = re.compile(
    r"\biif (?P<iif>-?\d+) proto (?P<proto>\d+) "
    r"(?P<src>\S+)/(?P<sport>\d+) -> (?P<dst>\S+)/(?P<dport>\d+)"
)
LOST_RE = re.compile(r"\[LOST (\d+) EVENTS\]")


def tgid_of(tid: int) -> int:
    """Map a thread id to its process id."""
    try:
        with open(f"/proc/{tid}/status") as f:
            for line in f:
                if line.startswith("Tgid:"):
                    return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    return tid


def parse_line(line: str, now: float | None = None, resolve_tgid=tgid_of) -> Event | None:
    m = LINE_RE.match(line)
    if not m:
        return None
    now = time.time() if now is None else now

    # In interrupt context the "current" task is just whoever was running,
    # not the owner of the packet.
    flags = m["flags"] or ""
    in_irq = len(flags) >= 3 and flags[2] in "hHs"
    comm = "" if in_irq or m["comm"] == "<...>" else m["comm"]
    pid = None
    if not in_irq:
        tgid = m["tgid"]
        pid = int(tgid) if tgid and tgid.isdigit() and int(tgid) > 0 else resolve_tgid(int(m["tid"]))

    event, body = m["event"], m["body"]
    if event == "inet_sock_set_state":
        return _parse_tcp_state(body, pid, comm, now)
    if event in ("fib_table_lookup", "fib6_table_lookup"):
        return _parse_fib(body, pid, comm, now)
    return None


def _parse_tcp_state(body, pid, comm, now):
    kv = dict(KV_RE.findall(body))
    if kv.get("protocol") != "IPPROTO_TCP":
        return None
    try:
        v6 = kv["family"] == "AF_INET6"
        laddr = kv["saddrv6" if v6 else "saddr"]
        raddr = kv["daddrv6" if v6 else "daddr"]
        lport, rport = int(kv["sport"]), int(kv["dport"])
        old, new = kv["oldstate"], kv["newstate"]
    except (KeyError, ValueError):
        return None

    status = new.removeprefix("TCP_")
    if new == "TCP_SYN_SENT":
        kind, direction = "open", "OUT"  # runs inside connect(): pid is right
    elif new == "TCP_SYN_RECV" or (old == "TCP_SYN_RECV" and new == "TCP_ESTABLISHED"):
        kind, direction, pid, comm = "open", "IN", None, ""  # owner found via listener
    elif new == "TCP_CLOSE":
        kind, direction, pid, comm = "close", "?", None, ""
    else:
        kind, direction, pid, comm = "data", "?", None, ""
    return Event(kind, "TCP", laddr, lport, raddr, rport, direction, pid, comm, status, now)


def _parse_fib(body, pid, comm, now):
    m = FIB_RE.search(body)
    if not m or m["proto"] != "17":
        return None
    sport, dport = int(m["sport"]), int(m["dport"])
    if not sport or not dport:
        return None
    if int(m["iif"]) in (0, LOOPBACK_IFINDEX):  # we are sending
        return Event("data", "UDP", m["src"], sport, m["dst"], dport, "OUT", pid, comm, "", now)
    return Event("data", "UDP", m["dst"], dport, m["src"], sport, "IN", None, "", "", now)


class PendingConnects:
    """Carry a connect()'s owner over to the events that follow it.

    The kernel reports TCP_SYN_SENT inside connect() - the only moment the
    owning process is known - but before it has picked the local port, so
    that event has sport=0. The next state change has the port but runs in
    interrupt context with no owner. Match the two by destination.
    """

    TTL = 30.0

    def __init__(self):
        self._pending: dict = {}  # (raddr, rport) -> deque of SYN_SENT events

    def fix(self, ev: Event) -> list[Event]:
        if ev.proto != "TCP":
            return [ev]
        key = (ev.raddr, ev.rport)
        if ev.kind == "open" and ev.direction == "OUT" and not ev.lport:
            self._pending.setdefault(key, deque()).append(ev)
            return []
        queue = self._pending.get(key)
        if not ev.lport or not queue or ev.direction == "IN":
            return [ev]
        start = queue.popleft()
        if not queue:
            del self._pending[key]
        opened = replace(ev, kind="open", direction="OUT", pid=start.pid,
                         comm=start.comm, exe=start.exe)
        if ev.kind == "close":  # refused / failed: still worth recording
            opened.status = "SYN_SENT"
            return [opened, ev]
        return [opened]

    def expire(self, now: float) -> None:
        for key in list(self._pending):
            queue = self._pending[key]
            while queue and now - queue[0].ts > self.TTL:
                queue.popleft()
            if not queue:
                del self._pending[key]


def find_tracefs() -> str:
    for root in TRACEFS_CANDIDATES:
        if os.path.isdir(os.path.join(root, "instances")):
            return root
    subprocess.run(["mount", "-t", "tracefs", "nodev", TRACEFS_CANDIDATES[0]],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if os.path.isdir(os.path.join(TRACEFS_CANDIDATES[0], "instances")):
        return TRACEFS_CANDIDATES[0]
    raise RuntimeError("kernel tracing (tracefs) is not available")


class TraceFSBackend:
    description = "kernel tracing (sees every connection)"
    resolve_exe = None  # pid -> executable path; set by the caller

    def __init__(self):
        if os.geteuid() != 0:
            raise RuntimeError("kernel tracing needs root")
        self.dir = os.path.join(find_tracefs(), "instances", INSTANCE)
        self.lost = 0
        if os.path.isdir(self.dir):
            # Left over from a run that was killed, or another copy is still
            # using it. Never touch its settings: just try to remove it.
            try:
                os.rmdir(self.dir)
            except FileNotFoundError:
                pass
            except OSError as e:
                raise RuntimeError(
                    "kernel tracing is in use by another running spy_vs_spy "
                    f"({e.strerror}) - stop it first, see: ps -ef | grep main.py") from e
        try:
            os.mkdir(self.dir)
        except OSError as e:
            raise RuntimeError(f"cannot create trace instance: {e}") from e

        self._write("buffer_size_kb", "4096")
        self._write("options/record-tgid", "1")
        for event, flt, required in EVENTS:
            enable = os.path.join(self.dir, "events", event, "enable")
            if not os.path.exists(enable):
                if required:
                    self._teardown()
                    raise RuntimeError(f"kernel has no {event} tracepoint (too old?)")
                continue
            self._write(f"events/{event}/filter", flt)
            if not self._write(f"events/{event}/enable", "1") and required:
                self._teardown()
                raise RuntimeError(f"cannot enable {event}")

    def _write(self, rel: str, value: str) -> bool:
        try:
            with open(os.path.join(self.dir, rel), "w") as f:
                f.write(value)
            return True
        except OSError:
            return False

    def run(self, emit, stop) -> None:
        fd = os.open(os.path.join(self.dir, "trace_pipe"), os.O_RDONLY | os.O_NONBLOCK)
        pending = b""
        connects = PendingConnects()
        try:
            while not stop.is_set():
                ready, _, _ = select.select([fd], [], [], 0.5)
                if not ready:
                    continue
                try:
                    chunk = os.read(fd, 1 << 16)
                except BlockingIOError:
                    continue
                if not chunk:
                    stop.wait(0.1)
                    continue
                *lines, pending = (pending + chunk).split(b"\n")
                now = time.time()
                for raw in lines:
                    line = raw.decode("utf-8", "replace")
                    lost = LOST_RE.search(line)
                    if lost:
                        self.lost += int(lost.group(1))
                        continue
                    ev = parse_line(line, now)
                    if ev is None:
                        continue
                    if ev.pid and self.resolve_exe:
                        ev.exe = self.resolve_exe(ev.pid)
                    for fixed in connects.fix(ev):
                        emit(fixed)
                connects.expire(now)
        finally:
            os.close(fd)

    def close(self) -> None:
        self._teardown()

    def _teardown(self) -> None:
        self._write("events/enable", "0")
        for _ in range(20):
            try:
                os.rmdir(self.dir)
                return
            except FileNotFoundError:
                return
            except OSError:
                time.sleep(0.1)  # reader still closing
