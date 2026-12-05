"""Live terminal table."""

from __future__ import annotations

import datetime
import shutil

from .tracker import endpoint, owner_label


def render(conns: dict, events: list, log_path: str, notes: list) -> str:
    width, height = shutil.get_terminal_size((120, 40))
    out = [f"spy_vs_spy  {datetime.datetime.now():%H:%M:%S}  "
           f"{len(conns)} remote connection(s)   log: {log_path}   Ctrl+C to quit"]
    out += [n for n in notes if n]
    out.append("")

    rows = sorted(conns.values(), key=lambda c: (c.process.lower(), c.raddr, c.rport))
    lw = max([len("LOCAL")] + [len(endpoint(c.laddr, c.lport)) for c in rows])
    rw = max([len("REMOTE")] + [len(endpoint(c.raddr, c.rport)) for c in rows])
    header = f"{'PROTO':<5} {'DIR':<3} {'LOCAL':<{lw}} {'REMOTE':<{rw}} {'STATE':<12} PROCESS"
    out.append(header)
    out.append("-" * min(width, len(header) + 20))

    event_lines = min(len(events), 10)
    room = max(height - len(out) - event_lines - 4, 3)
    for c in rows[:room]:
        out.append(f"{c.proto:<5} {c.direction:<3} {endpoint(c.laddr, c.lport):<{lw}} "
                   f"{endpoint(c.raddr, c.rport):<{rw}} {c.status:<12} {owner_label(c)}")
    if len(rows) > room:
        out.append(f"... and {len(rows) - room} more")

    if events:
        out.append("")
        out.append("Recent events:")
        out.extend(events[-event_lines:])

    return "\n".join(line[:width] for line in out)
