"""Which programs have used the network before.

Programs are identified by the full path of their executable, so a stray
binary that merely names itself like a known program still counts as new.
"""

from __future__ import annotations

import os
import re
import time

from .tracker import Conn, describe, owner_label, timestamp

SYSTEM = "[system]"  # kernel threads, Windows "System": no executable file


class ExeResolver:
    """pid -> executable path, cached briefly.

    Backends call this the moment they see an event, so short-lived
    programs are identified before they exit.
    """

    TTL = 10.0

    def __init__(self, psutil):
        self.psutil = psutil
        self._cache: dict = {}

    def __call__(self, pid) -> str:
        if not pid:
            return ""
        now = time.monotonic()
        hit = self._cache.get(pid)
        if hit and now - hit[1] < self.TTL:
            return hit[0]
        exe = self._lookup(pid)
        if exe:
            if len(self._cache) > 4096:
                self._cache.clear()
            self._cache[pid] = (exe, now)
        return exe

    def _lookup(self, pid) -> str:
        if os.name == "nt" and pid == 4:
            return SYSTEM
        try:
            return self.psutil.Process(pid).exe() or SYSTEM
        except (self.psutil.Error, OSError, ValueError):
            return ""  # exited or not allowed to look: unknown


class KnownPrograms:
    def __init__(self, path: str):
        self.path = path
        self._known: dict = {}  # normalized -> as written
        try:
            with open(path, encoding="utf-8") as f:
                for line in f:
                    line = line.rstrip("\n")
                    if line and not line.startswith("#"):
                        self._known[self._norm(line)] = line
        except FileNotFoundError:
            pass

    @staticmethod
    def _norm(exe: str) -> str:
        return os.path.normcase(exe)

    def __len__(self) -> int:
        return len(self._known)

    def programs(self) -> list[str]:
        """Known programs, in the order they were first seen."""
        return list(self._known.values())

    def __contains__(self, exe: str) -> bool:
        return self._norm(exe) in self._known

    def add(self, exe: str) -> None:
        if exe in self:
            return
        new_file = not os.path.exists(self.path)
        with open(self.path, "a", encoding="utf-8") as f:
            if new_file:
                f.write("# Programs spy_vs_spy has seen using the network. "
                        "Delete a line to be told about it again.\n")
            f.write(exe + "\n")
        self._known[self._norm(exe)] = exe

    def check(self, conn: Conn, now: float) -> list[str]:
        """Marker lines for a newly opened connection (empty if nothing new)."""
        if not conn.exe:
            return [f"{timestamp(now)}  UNKNOWN  {describe(conn)}  {owner_label(conn)}"
                    "  (program could not be identified)"]
        if conn.exe in self:
            return []
        self.add(conn.exe)
        return [f"{timestamp(now)}  NEW      {conn.exe}  first: {describe(conn)}  {owner_label(conn)}"]


NEW_RE = re.compile(r"^(?P<when>\S+ \S+)  NEW\s+(?P<exe>.+?)  first: (?P<conn>.+)$")


def report(lines) -> tuple[list[tuple[str, str, str]], int]:
    """(when, program, first connection) for each NEW line, plus UNKNOWN count."""
    found, unknown = [], 0
    for line in lines:
        line = line.rstrip("\n")
        m = NEW_RE.match(line)
        if m:
            found.append((m["when"], m["exe"], m["conn"]))
        elif "  UNKNOWN  " in line:
            unknown += 1
    return found, unknown


UNKNOWN_RE = re.compile(r"^(?P<when>\S+ \S+)  UNKNOWN  (?P<conn>.+?)  \(program could not be identified\)$")


def unknowns(lines) -> list[tuple[str, str]]:
    """(when, connection) for each UNKNOWN line in the log."""
    found = []
    for line in lines:
        m = UNKNOWN_RE.match(line.rstrip("\n"))
        if m:
            found.append((m["when"], m["conn"]))
    return found


def last_unknown(path: str, chunk: int = 1 << 16):
    """(when, connection) of the newest UNKNOWN line in the log, or None.

    Reads backwards from the end, so a large log costs nothing.
    """
    try:
        f = open(path, "rb")
    except FileNotFoundError:
        return None
    with f:
        f.seek(0, os.SEEK_END)
        pos, tail = f.tell(), b""
        while pos > 0:
            step = min(chunk, pos)
            pos -= step
            f.seek(pos)
            block = f.read(step) + tail
            lines = block.split(b"\n")
            tail = lines.pop(0) if pos > 0 else b""  # may be cut off: finish next round
            for raw in reversed(lines):
                found = unknowns([raw.decode("utf-8", "replace")])
                if found:
                    return found[0]
    return None


def snapshot(files, parent: str, now: float | None = None) -> tuple[str, list[str]]:
    """Copy `files` into a new timestamped folder under `parent`.

    Returns (folder, files copied). Files that don't exist yet are skipped.
    """
    import shutil

    stamp = time.strftime("%Y-%m-%d_%H%M%S", time.localtime(now))
    folder = os.path.join(parent, f"spy_vs_spy-snapshot-{stamp}")
    existing = [f for f in files if os.path.isfile(f)]
    if not existing:
        raise FileNotFoundError("nothing to snapshot yet - run the monitor first")
    os.makedirs(folder)
    for f in existing:
        shutil.copy2(f, folder)
    return folder, [os.path.basename(f) for f in existing]


class UnknownSummary:
    """Counts unidentified connections and reports them at most once a minute."""

    def __init__(self, start: float, every: float = 60.0):
        self.every = every
        self.since = start
        self.count = 0

    def add(self, n: int = 1) -> None:
        self.count += n

    def due(self, now: float, force: bool = False) -> str:
        if not self.count or (not force and now - self.since < self.every):
            return ""
        line = (f"{timestamp(now)}  {self.count} connection(s) with an unidentified program "
                f"since {timestamp(self.since)[11:]} (UNKNOWN lines in the log)")
        self.since, self.count = now, 0
        return line
