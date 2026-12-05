import socket
from collections import namedtuple

import psutil

from spy_vs_spy.backend_poll import PollBackend, socket_rows

Addr = namedtuple("Addr", "ip port")
SConn = namedtuple("SConn", "fd family type laddr raddr status pid")
ME = "192.168.1.10"


def row(lport, rport=443, status="ESTABLISHED", proto="TCP", pid=1, raddr="8.8.8.8"):
    return (proto, ME, lport, raddr if rport else "", rport, status, pid)


def kinds(events):
    return [(e.kind, e.lport) for e in events]


def test_socket_rows_normalizes(monkeypatch):
    monkeypatch.setattr(psutil, "net_connections", lambda kind="inet": [
        SConn(-1, socket.AF_INET6, socket.SOCK_STREAM, Addr("::ffff:192.168.1.10", 5),
              Addr("::ffff:8.8.8.8", 443), psutil.CONN_ESTABLISHED, 9),
        SConn(-1, socket.AF_INET, socket.SOCK_DGRAM, Addr("0.0.0.0", 53), (), psutil.CONN_NONE, 3),
    ])
    assert socket_rows(psutil) == [
        ("TCP", ME, 5, "8.8.8.8", 443, "ESTABLISHED", 9),
        ("UDP", "0.0.0.0", 53, "", 0, "", 3),
    ]


def test_open_status_change_close():
    p = PollBackend(psutil)
    assert kinds(p.scan([row(1, status="SYN_SENT")])) == [("open", 1)]
    assert kinds(p.scan([row(1)])) == [("data", 1)]
    assert kinds(p.scan([row(1)])) == []
    assert kinds(p.scan([])) == [("close", 1)]


def test_time_wait_counts_as_closed_and_is_reported_once():
    p = PollBackend(psutil)
    p.scan([row(1)])
    assert kinds(p.scan([row(1, status="TIME_WAIT", pid=None)])) == [("close", 1)]
    assert kinds(p.scan([row(1, status="TIME_WAIT", pid=None)])) == []
    assert kinds(p.scan([])) == []


def test_short_connection_seen_only_in_time_wait_logs_open_and_close():
    p = PollBackend(psutil)
    assert kinds(p.scan([row(2, status="TIME_WAIT")])) == [("open", 2), ("close", 2)]
    assert kinds(p.scan([row(2, status="TIME_WAIT")])) == []


def test_direction_from_listening_ports():
    p = PollBackend(psutil)
    evs = p.scan([row(22, 0, "LISTEN"), row(22, 61000), row(50000), row(4000, 53, "", "UDP")])
    assert {(e.lport, e.direction) for e in evs} == {(22, "IN"), (50000, "OUT"), (4000, "?")}


def test_connections_already_over_at_start_can_be_skipped():
    p = PollBackend(psutil, skip_already_finished=True)
    assert kinds(p.scan([row(1, status="TIME_WAIT"), row(2)])) == [("open", 2)]
    assert kinds(p.scan([row(1, status="TIME_WAIT"), row(2)])) == []
    # after the first scan, short connections are caught again
    assert kinds(p.scan([row(2), row(3, status="TIME_WAIT")])) == [("open", 3), ("close", 3)]
