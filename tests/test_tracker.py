import ipaddress

import pytest

from spy_vs_spy.tracker import Conn, Event, Tracker, format_event, is_same_machine

MY_IP = "192.168.1.10"
LOCAL = {ipaddress.ip_address(MY_IP), ipaddress.ip_address("fe80::1")}


def tracker(**kw):
    return Tracker(LOCAL, lambda pid: f"proc{pid}", **kw)


def ev(kind="open", proto="TCP", l=MY_IP, lp=50000, r="8.8.8.8", rp=443, **kw):
    kw.setdefault("ts", 1000.0)
    return Event(kind, proto, l, lp, r, rp, **kw)


# --- what counts as "this machine" -----------------------------------------

@pytest.mark.parametrize("ip", [
    "127.0.0.1", "127.5.5.5", "::1", "0.0.0.0", "::",
    MY_IP, "::ffff:192.168.1.10", "::ffff:127.0.0.1", "fe80::1%eth0",
])
def test_same_machine_addresses_are_local(ip):
    assert is_same_machine(ip, LOCAL)


@pytest.mark.parametrize("ip", ["8.8.8.8", "192.168.1.11", "2001:db8::5", "::ffff:1.2.3.4"])
def test_other_hosts_are_not_local(ip):
    assert not is_same_machine(ip, LOCAL)


@pytest.mark.parametrize("l,r", [("127.0.0.1", "127.0.0.1"), (MY_IP, MY_IP), ("0.0.0.0", "::1")])
def test_connections_within_this_machine_are_ignored(l, r):
    t = tracker()
    assert t.handle(ev(l=l, r=r)) == []
    assert t.flows == {}


def test_open_logs_once_and_close_logs_duration():
    t = tracker()
    opened = t.handle(ev(direction="OUT", pid=42, status="SYN_SENT"))
    assert len(opened) == 1 and "OPEN" in opened[0] and "proc42 (pid 42)" in opened[0]
    assert t.handle(ev("data", status="ESTABLISHED", ts=1001.0)) == []
    assert next(iter(t.flows.values())).status == "ESTABLISHED"
    closed = t.handle(ev("close", ts=1012.0))
    assert "CLOSE" in closed[0] and "(12s)" in closed[0]
    assert t.flows == {}


def test_close_of_unknown_connection_is_ignored():
    assert tracker().handle(ev("close")) == []


def test_reversed_endpoints_are_flipped_to_local_first():
    t = tracker()
    t.handle(ev("data", "UDP", l="8.8.8.8", lp=53, r=MY_IP, rp=40000, direction="IN"))
    (conn,) = t.flows.values()
    assert (conn.laddr, conn.lport, conn.raddr, conn.rport) == (MY_IP, 40000, "8.8.8.8", 53)


def test_ipv4_mapped_addresses_are_shown_as_ipv4():
    t = tracker()
    t.handle(ev(l="::ffff:192.168.1.10", r="::ffff:8.8.8.8"))
    (conn,) = t.flows.values()
    assert (conn.laddr, conn.raddr) == (MY_IP, "8.8.8.8")


def test_zero_port_is_ignored():
    assert tracker().handle(ev(rp=0)) == []


def test_stray_packets_right_after_close_dont_reopen():
    t = tracker()
    t.handle(ev())
    t.handle(ev("close", ts=1001.0))
    assert t.handle(ev("data", ts=1002.0)) == []
    assert len(t.handle(ev("data", ts=1002.0 + Tracker.CLOSED_GRACE))) == 1


def test_missing_pid_filled_from_later_event_and_owner_table():
    t = tracker()
    t.owners = {("TCP", 22): 7}
    t.handle(ev(lp=22, direction="IN"))
    assert t.flows[("TCP", MY_IP, 22, "8.8.8.8", 443)].pid == 7

    t.handle(ev(lp=50001))
    t.handle(ev("data", lp=50001, pid=9))
    assert t.flows[("TCP", MY_IP, 50001, "8.8.8.8", 443)].process == "proc9"


def test_falls_back_to_backend_name_when_process_is_gone():
    t = Tracker(LOCAL, lambda pid: None)
    t.handle(ev(pid=5, comm="curl"))
    assert next(iter(t.flows.values())).process == "curl"


def test_unknown_tcp_direction_inferred_from_listening_ports():
    t = tracker()
    t.listening = {("TCP", 22)}
    t.handle(ev(lp=22))
    t.handle(ev(lp=50000))
    dirs = {c.lport: c.direction for c in t.flows.values()}
    assert dirs == {22: "IN", 50000: "OUT"}


def test_udp_expires_after_idle():
    t = tracker(udp_idle=60)
    t.handle(ev("data", "UDP", rp=53))
    assert t.expire(1059.0) == []
    (line,) = t.expire(1061.0)
    assert "CLOSE" in line and "idle" in line


def test_update_sockets_learns_owners_and_closes_vanished_tcp():
    t = tracker()
    t.handle(ev(lp=50000))
    t.handle(ev(lp=50001))
    t.handle(ev("data", "UDP", lp=40000, rp=53))
    rows = [
        ("TCP", "0.0.0.0", 22, "", 0, "LISTEN", 11),
        ("UDP", "0.0.0.0", 5353, "", 0, "", 12),
        ("TCP", MY_IP, 50000, "8.8.8.8", 443, "ESTABLISHED", 13),
    ]
    assert t.update_sockets(rows, 1001.0) == []  # too new to judge
    lines = t.update_sockets(rows, 1000.0 + Tracker.RECONCILE_AGE + 1)
    assert len(lines) == 1 and ":50001" in lines[0]
    assert set(k[2] for k in t.flows) == {50000, 40000}  # UDP left alone
    assert t.owners[("TCP", 22)] == 11 and t.owners[("UDP", 5353)] == 12
    assert t.listening == {("TCP", 22)}


def test_update_sockets_treats_time_wait_as_closed():
    t = tracker()
    t.handle(ev())
    rows = [("TCP", MY_IP, 50000, "8.8.8.8", 443, "TIME_WAIT", None)]
    assert len(t.update_sockets(rows, 1010.0)) == 1


def test_format_event_open_and_close():
    c = Conn("TCP", "OUT", MY_IP, 50000, "2001:db8::5", 443, "ESTABLISHED", 42, "firefox", 1000.0, 1000.0)
    opened = format_event("OPEN", c, 1000.0)
    assert f"{MY_IP}:50000 -> [2001:db8::5]:443" in opened
    assert "TCP OUT" in opened and "firefox (pid 42)" in opened and "ESTABLISHED" in opened
    assert "(12s, idle)" in format_event("CLOSE", c, 1012.0, "idle")


def test_format_event_inbound_arrow():
    c = Conn("TCP", "IN", MY_IP, 22, "10.0.0.7", 61000, "", None, "?", 0, 0)
    assert f"{MY_IP}:22 <- 10.0.0.7:61000" in format_event("OPEN", c, 0)
