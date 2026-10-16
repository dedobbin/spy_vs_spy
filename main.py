#!/usr/bin/env python3

import ipaddress
import os
import socket

import psutil

_NO_OWNER = frozenset({psutil.CONN_TIME_WAIT, psutil.CONN_CLOSE})

_IP_FAMILIES = frozenset({socket.AF_INET, socket.AF_INET6})


def _can_see_other_pids() -> bool:
    if os.name == "posix":
        return os.geteuid() == 0
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def _hidden_pids(connections):
    return [
        conn
        for conn in connections
        if conn.pid is None and conn.status not in _NO_OWNER
    ]


def program_name(pid):
    if pid is None:
        return None
    try:
        return psutil.Process(pid).name()
    except (psutil.NoSuchProcess, psutil.ZombieProcess):
        return None


def list_all_connections(exclude=(), other_hosts_only=True):
    try:
        connections = psutil.net_connections(kind="all")
    except psutil.AccessDenied as exc:
        raise SystemExit(
            "Need more privileges to list network connections "
            f"({exc})."
        ) from exc

    exclude = tuple(token.lower() for token in exclude)
    local_ips = _local_ips() if other_hosts_only else set()
    shown = []
    for conn in connections:
        if other_hosts_only and not connects_to_other_host(conn, local_ips):
            continue
        if any(_matches_type(conn, token) for token in exclude):
            continue
        shown.append(conn)
    return shown, _hidden_pids(shown)


def _ip_key(ip: str) -> str:
    addr = ipaddress.ip_address(ip.split("%", 1)[0])
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        addr = mapped
    return addr.compressed


def _local_ips() -> set[str]:
    ips = set()
    for addrs in psutil.net_if_addrs().values():
        for addr in addrs:
            if addr.family not in _IP_FAMILIES or not addr.address:
                continue
            try:
                ips.add(_ip_key(addr.address))
            except ValueError:
                continue
    return ips


def connects_to_other_host(conn, local_ips: set[str]) -> bool:
    ip = getattr(conn.raddr, "ip", None) if conn.raddr else None
    if not ip:
        return False
    try:
        key = _ip_key(ip)
        parsed = ipaddress.ip_address(key)
    except ValueError:
        return False
    if parsed.is_loopback or parsed.is_unspecified:
        return False
    return key not in local_ips


def _family(conn) -> str:
    name = getattr(conn.family, "name", None)
    return name if name else str(conn.family)


def _sock_type(conn) -> str:
    name = getattr(conn.type, "name", None)
    return name if name else str(conn.type)


def _matches_type(conn, token: str) -> bool:
    family = _family(conn)
    sock = _sock_type(conn)
    ip = family in {"AF_INET", "AF_INET6"}
    v4 = family == "AF_INET"
    v6 = family == "AF_INET6"
    tcp = ip and sock == "SOCK_STREAM"
    udp = ip and sock == "SOCK_DGRAM"
    kinds = {
        "unix": family == "AF_UNIX",
        "af_unix": family == "AF_UNIX",
        "inet": ip,
        "inet4": v4,
        "af_inet": v4,
        "ipv4": v4,
        "inet6": v6,
        "af_inet6": v6,
        "ipv6": v6,
        "tcp": tcp,
        "udp": udp,
        "tcp4": tcp and v4,
        "tcp6": tcp and v6,
        "udp4": udp and v4,
        "udp6": udp and v6,
    }
    try:
        return kinds[token]
    except KeyError as exc:
        known = ", ".join(sorted(kinds))
        raise ValueError(f"Unknown type {token!r}. Known types: {known}.") from exc


def _format_addr(addr) -> str:
    if not addr:
        return "-"
    ip = getattr(addr, "ip", None)
    if ip is None:
        return str(addr)
    if ":" in ip:
        return f"[{ip}]:{addr.port}"
    return f"{ip}:{addr.port}"


def _print_connections(connections) -> None:
    rows = []
    denied = 0
    for conn in connections:
        pid = "-" if conn.pid is None else str(conn.pid)
        try:
            name = program_name(conn.pid) or "-"
        except psutil.AccessDenied:
            name = "-"
            denied += 1
        rows.append(
            (
                pid,
                name,
                _family(conn),
                conn.status,
                _format_addr(conn.laddr),
                _format_addr(conn.raddr),
            )
        )

    name_width = max((len(row[1]) for row in rows), default=7)
    print(
        f"{'PID':<8} {'PROGRAM':<{name_width}} {'FAMILY':<12} "
        f"{'STATUS':<15} {'LOCAL':<40} REMOTE"
    )
    for pid, name, family, status, local, remote in rows:
        print(
            f"{pid:<8} {name:<{name_width}} {family:<12} {status:<15} "
            f"{local:<40} {remote}"
        )
    if denied and not _can_see_other_pids():
        print(
            f"\n{denied} program name(s) are hidden. "
            "Need more privileges to show them."
        )


def _report_hidden_pids(hidden) -> None:
    if not hidden:
        return

    if _can_see_other_pids():
        print(
            f"\n{len(hidden)} connection(s) have no PID. "
            "This process already has full privileges, so those sockets "
            "have no userspace owner."
        )
        return

    print(
        f"\n{len(hidden)} connection(s) have no PID. "
        "Need more privileges to show the process id "
        "(rerun as root or Administrator)."
    )


def main() -> None:
    connections, hidden = list_all_connections()
    if not connections:
        print("No matching connections.")
    else:
        _print_connections(connections)
    _report_hidden_pids(hidden)


if __name__ == "__main__":
    main()
