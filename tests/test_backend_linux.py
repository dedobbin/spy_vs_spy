from spy_vs_spy.backend_linux import parse_line


def no_proc(tid):
    return tid


def parse(line):
    return parse_line(line, now=1.0, resolve_tgid=no_proc)


TCP = ("family=AF_INET protocol=IPPROTO_TCP sport={sp} dport={dp} saddr={s} daddr={d} "
       "saddrv6=::ffff:{s} daddrv6=::ffff:{d} oldstate={old} newstate={new}")


def tcp_line(old, new, flags="....." , task="curl-4321    (   4300)", sp=50000, dp=443,
             s="192.168.1.10", d="93.184.216.34"):
    body = TCP.format(sp=sp, dp=dp, s=s, d=d, old=old, new=new)
    return f"            {task} [002] {flags}  1234.567890: inet_sock_set_state: {body}"


def test_outbound_connect_uses_process_id():
    e = parse(tcp_line("TCP_CLOSE", "TCP_SYN_SENT"))
    assert (e.kind, e.proto, e.direction, e.status) == ("open", "TCP", "OUT", "SYN_SENT")
    assert (e.laddr, e.lport, e.raddr, e.rport) == ("192.168.1.10", 50000, "93.184.216.34", 443)
    assert (e.pid, e.comm) == (4300, "curl")


def test_thread_resolved_to_process_without_tgid_column():
    line = tcp_line("TCP_CLOSE", "TCP_SYN_SENT", task="Socket Thread-777")
    e = parse_line(line, 1.0, resolve_tgid=lambda tid: 700)
    assert (e.pid, e.comm) == (700, "Socket Thread")


def test_inbound_accept_in_softirq_has_no_pid():
    e = parse(tcp_line("TCP_SYN_RECV", "TCP_ESTABLISHED", flags="..s1.",
                       task="<idle>-0       (-------)", sp=22, dp=61000))
    assert (e.kind, e.direction, e.pid, e.comm, e.lport) == ("open", "IN", None, "", 22)


def test_close_and_intermediate_states():
    assert parse(tcp_line("TCP_FIN_WAIT2", "TCP_CLOSE")).kind == "close"
    e = parse(tcp_line("TCP_ESTABLISHED", "TCP_FIN_WAIT1"))
    assert (e.kind, e.status, e.pid) == ("data", "FIN_WAIT1", None)


def test_ipv6_uses_v6_addresses():
    body = ("family=AF_INET6 protocol=IPPROTO_TCP sport=40000 dport=443 saddr=0.0.0.0 "
            "daddr=0.0.0.0 saddrv6=2001:db8::10 daddrv6=2606:4700::1 "
            "oldstate=TCP_CLOSE newstate=TCP_SYN_SENT")
    e = parse(f" firefox-1 (1) [000] ..... 1.0: inet_sock_set_state: {body}")
    assert (e.laddr, e.raddr) == ("2001:db8::10", "2606:4700::1")


def test_non_tcp_protocol_ignored():
    line = tcp_line("TCP_CLOSE", "TCP_SYN_SENT").replace("IPPROTO_TCP", "IPPROTO_SCTP")
    assert parse(line) is None


FIB4 = ("table 254 oif 0 iif {iif} proto {proto} {src}/{sp} -> {dst}/{dp} tos 0 scope 0 "
        "flags 0 ==> dev wlan0 gw 192.168.1.1/:: err 0")


def test_udp_send_from_route_lookup():
    body = FIB4.format(iif=1, proto=17, src="0.0.0.0", sp=40000, dst="1.1.1.1", dp=53)
    e = parse(f" systemd-resolve-512 (  512) [001] ..... 5.0: fib_table_lookup: {body}")
    assert (e.kind, e.proto, e.direction, e.pid) == ("data", "UDP", "OUT", 512)
    assert (e.laddr, e.lport, e.raddr, e.rport) == ("0.0.0.0", 40000, "1.1.1.1", 53)


def test_incoming_route_lookup_is_flipped_and_has_no_pid():
    body = FIB4.format(iif=3, proto=17, src="10.0.0.7", sp=53, dst="192.168.1.10", dp=40000)
    e = parse(f" <idle>-0 (-------) [001] ..s1. 5.0: fib_table_lookup: {body}")
    assert (e.direction, e.pid, e.laddr, e.lport, e.raddr) == ("IN", None, "192.168.1.10", 40000, "10.0.0.7")


def test_route_lookups_without_ports_or_not_udp_are_ignored():
    for iif, proto, sp, dp in [(3, 0, 0, 0), (1, 6, 50000, 443), (1, 17, 0, 53)]:
        body = FIB4.format(iif=iif, proto=proto, src="1.2.3.4", sp=sp, dst="5.6.7.8", dp=dp)
        assert parse(f" x-1 (1) [0] ..... 1.0: fib_table_lookup: {body}") is None


def test_fib6_send():
    body = ("table 254 oif 0 iif 1 proto 17 2001:db8::10/5353 -> 2606:4700::1111/53 "
            "flowlabel 0 tos 0 scope 0 flags 0 ==> dev wlan0 gw fe80::1 err 0")
    e = parse(f" dig-99 (   99) [003] ..... 7.0: fib6_table_lookup: {body}")
    assert (e.laddr, e.lport, e.raddr, e.rport, e.pid) == ("2001:db8::10", 5353, "2606:4700::1111", 53, 99)


def test_garbage_and_lost_lines_ignored():
    assert parse("CPU:2 [LOST 12 EVENTS]") is None
    assert parse("") is None
    assert parse(" x-1 (1) [0] ..... 1.0: sched_switch: prev=a next=b") is None


def test_reader_splits_chunks_counts_lost_and_stops(tmp_path):
    import os
    import threading

    from spy_vs_spy.backend_linux import TraceFSBackend

    os.mkfifo(tmp_path / "trace_pipe")
    backend = TraceFSBackend.__new__(TraceFSBackend)
    backend.dir, backend.lost = str(tmp_path), 0
    got, stop = [], threading.Event()
    reader = threading.Thread(target=backend.run, args=(got.append, stop))
    reader.start()

    line = tcp_line("TCP_CLOSE", "TCP_SYN_SENT")
    with open(tmp_path / "trace_pipe", "w") as w:
        w.write(line[:40]); w.flush()          # a line split across reads
        w.write(line[40:] + "\nCPU:1 [LOST 7 EVENTS]\n"); w.flush()
        for _ in range(50):
            if got:
                break
            stop.wait(0.05)
    stop.set()
    reader.join(timeout=3)
    assert not reader.is_alive()
    assert [e.rport for e in got] == [443] and backend.lost == 7


# --- connect() reports sport=0; the owner must be carried over -------------

def _connect_sequence(final_old, final_new, sp=50000):
    from spy_vs_spy.backend_linux import PendingConnects

    pc = PendingConnects()
    start = parse(tcp_line("TCP_CLOSE", "TCP_SYN_SENT", sp=0))
    start.exe = "/usr/bin/curl"
    assert pc.fix(start) == []  # held back until the port is known
    later = parse(tcp_line(final_old, final_new, flags="..s1.", task="<idle>-0 (-------)", sp=sp))
    return pc, pc.fix(later)


def test_connect_owner_carried_to_established():
    _, (ev,) = _connect_sequence("TCP_SYN_SENT", "TCP_ESTABLISHED")
    assert (ev.kind, ev.direction, ev.lport, ev.status) == ("open", "OUT", 50000, "ESTABLISHED")
    assert (ev.pid, ev.comm, ev.exe) == (4300, "curl", "/usr/bin/curl")


def test_failed_connect_recorded_as_attempt():
    _, (opened, closed) = _connect_sequence("TCP_SYN_SENT", "TCP_CLOSE")
    assert (opened.kind, opened.pid, opened.status) == ("open", 4300, "SYN_SENT")
    assert closed.kind == "close"


def test_later_events_pass_through_after_match():
    pc, _ = _connect_sequence("TCP_SYN_SENT", "TCP_ESTABLISHED")
    ev = parse(tcp_line("TCP_ESTABLISHED", "TCP_FIN_WAIT1"))
    assert pc.fix(ev) == [ev]


def test_pending_connects_expire():
    pc, _ = _connect_sequence("TCP_SYN_SENT", "TCP_ESTABLISHED")
    start = parse(tcp_line("TCP_CLOSE", "TCP_SYN_SENT", sp=0))
    pc.fix(start)
    pc.expire(start.ts + pc.TTL + 1)
    ev = parse(tcp_line("TCP_SYN_SENT", "TCP_ESTABLISHED", flags="..s1."))
    assert pc.fix(ev) == [ev]  # nothing left to match


def test_end_to_end_connect_is_identified():
    from spy_vs_spy.tracker import Tracker

    pc, events = _connect_sequence("TCP_SYN_SENT", "TCP_ESTABLISHED")
    t = Tracker(set(), lambda pid: None)
    for ev in events:
        t.handle(ev)
    (conn,) = t.flows.values()
    assert (conn.pid, conn.exe, conn.process) == (4300, "/usr/bin/curl", "curl")
