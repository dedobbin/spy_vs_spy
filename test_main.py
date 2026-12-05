import ipaddress
import socket
from collections import namedtuple

import psutil
import pytest

import main

Addr = namedtuple("Addr", "ip port")
SConn = namedtuple("SConn", "fd family type laddr raddr status pid")
NicAddr = namedtuple("NicAddr", "family address netmask broadcast ptp")

MY_IP = "192.168.1.10"
LOCAL = {ipaddress.ip_address(MY_IP), ipaddress.ip_address("fe80::1")}


def tcp(lip, lport, rip=None, rport=None, status=psutil.CONN_ESTABLISHED,
        pid=100, family=socket.AF_INET):
    raddr = Addr(rip, rport) if rip else ()
    return SConn(-1, family, socket.SOCK_STREAM, Addr(lip, lport), raddr, status, pid)


def udp(lip, lport, rip=None, rport=None, pid=100):
    raddr = Addr(rip, rport) if rip else ()
    return SConn(-1, socket.AF_INET, socket.SOCK_DGRAM, Addr(lip, lport), raddr,
                 psutil.CONN_NONE, pid)


@pytest.fixture
def fake_net(monkeypatch):
    conns = []
    monkeypatch.setattr(psutil, "net_connections", lambda kind="inet": list(conns))
    monkeypatch.setattr(main, "_process_name", lambda _ps, pid: f"proc{pid}" if pid else "?")
    return conns


def take(conns):
    return main.snapshot(psutil, LOCAL)


# --- same-machine filtering ------------------------------------------------

@pytest.mark.parametrize("ip", [
    "127.0.0.1", "127.5.5.5", "::1", "0.0.0.0", "::",
    MY_IP, "::ffff:192.168.1.10", "::ffff:127.0.0.1", "fe80::1%eth0",
])
def test_same_machine_addresses_are_local(ip):
    assert main.is_same_machine(ip, LOCAL)


@pytest.mark.parametrize("ip", ["8.8.8.8", "192.168.1.11", "2001:db8::5", "::ffff:1.2.3.4"])
def test_other_hosts_are_not_local(ip):
    assert not main.is_same_machine(ip, LOCAL)


def test_local_addresses_reads_all_interfaces(monkeypatch):
    monkeypatch.setattr(psutil, "net_if_addrs", lambda: {
        "lo": [NicAddr(socket.AF_INET, "127.0.0.1", None, None, None)],
        "eth0": [NicAddr(socket.AF_INET, MY_IP, None, None, None),
                 NicAddr(socket.AF_INET6, "fe80::1%eth0", None, None, None),
                 NicAddr(-1, "aa:bb:cc:dd:ee:ff", None, None, None)],
    })
    assert main.local_addresses(psutil) == {
        ipaddress.ip_address("127.0.0.1"), ipaddress.ip_address(MY_IP),
        ipaddress.ip_address("fe80::1"),
    }


def test_snapshot_drops_local_and_listening_sockets(fake_net):
    fake_net += [
        tcp("0.0.0.0", 22, status=psutil.CONN_LISTEN),           # listener
        tcp("127.0.0.1", 5000, "127.0.0.1", 6000),               # loopback
        tcp(MY_IP, 5001, MY_IP, 8080),                           # to own IP
        udp("0.0.0.0", 5353),                                    # unconnected UDP
        tcp(MY_IP, 50000, "140.82.112.3", 443),                  # remote!
    ]
    snap = take(fake_net)
    assert list(snap) == [("TCP", MY_IP, 50000, "140.82.112.3", 443)]


# --- direction -------------------------------------------------------------

def test_direction_inbound_when_local_port_is_listening(fake_net):
    fake_net += [
        tcp("0.0.0.0", 22, status=psutil.CONN_LISTEN),
        tcp(MY_IP, 22, "10.0.0.7", 61000),
        tcp(MY_IP, 50000, "10.0.0.7", 22),
        udp(MY_IP, 40000, "1.1.1.1", 53),
    ]
    dirs = {(c.lport, c.proto): c.direction for c in take(fake_net).values()}
    assert dirs == {(22, "TCP"): "IN", (50000, "TCP"): "OUT", (40000, "UDP"): "?"}


# --- open/close tracking ---------------------------------------------------

def test_diff_reports_opened_and_closed(fake_net):
    fake_net.append(tcp(MY_IP, 50000, "8.8.8.8", 443))
    first = take(fake_net)
    fake_net[:] = [tcp(MY_IP, 50001, "1.1.1.1", 443)]
    second = main.snapshot(psutil, LOCAL, first)

    opened, closed = main.diff(first, second)
    assert [c.raddr for c in opened] == ["1.1.1.1"]
    assert [c.raddr for c in closed] == ["8.8.8.8"]


def test_time_wait_without_pid_is_same_connection(fake_net):
    fake_net.append(tcp(MY_IP, 50000, "8.8.8.8", 443, pid=42))
    first = take(fake_net)
    fake_net[:] = [tcp(MY_IP, 50000, "8.8.8.8", 443, status=psutil.CONN_TIME_WAIT, pid=None)]
    second = main.snapshot(psutil, LOCAL, first)

    assert main.diff(first, second) == ([], [])
    conn = next(iter(second.values()))
    assert conn.status == psutil.CONN_TIME_WAIT
    assert (conn.pid, conn.process) == (42, "proc42")


def test_ipv4_mapped_addresses_are_shown_as_ipv4(fake_net):
    fake_net.append(tcp("::ffff:192.168.1.10", 50000, "::ffff:8.8.8.8", 443,
                        family=socket.AF_INET6))
    conn = next(iter(take(fake_net).values()))
    assert (conn.laddr, conn.raddr) == (MY_IP, "8.8.8.8")


# --- formatting ------------------------------------------------------------

def test_format_event_open_and_close():
    c = main.Conn("TCP", "OUT", MY_IP, 50000, "2001:db8::5", 443,
                  "ESTABLISHED", 42, "firefox", first_seen=1000.0)
    opened = main.format_event("OPEN", c, 1000.0)
    closed = main.format_event("CLOSE", c, 1012.0)
    assert "OPEN" in opened and "TCP OUT" in opened
    assert f"{MY_IP}:50000 -> [2001:db8::5]:443" in opened
    assert "firefox (pid 42)" in opened and "ESTABLISHED" in opened
    assert "CLOSE" in closed and "(12s)" in closed


def test_format_event_inbound_arrow():
    c = main.Conn("TCP", "IN", MY_IP, 22, "10.0.0.7", 61000, "ESTABLISHED", None, "?")
    assert f"{MY_IP}:22 <- 10.0.0.7:61000" in main.format_event("OPEN", c, 0)


def test_render_lists_connections_and_events():
    c = main.Conn("TCP", "OUT", MY_IP, 50000, "8.8.8.8", 443, "ESTABLISHED", 42, "curl")
    screen = main.render({c.key: c}, ["event line"], "/tmp/x.log", "")
    assert "1 remote connection(s)" in screen
    assert "8.8.8.8:443" in screen and "curl (pid 42)" in screen
    assert "event line" in screen
