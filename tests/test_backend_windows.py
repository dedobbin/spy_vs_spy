import ctypes
import ipaddress
import struct

import pytest

from spy_vs_spy import backend_windows as w


def payload(pid, daddr, saddr, dport, sport, extra=8):
    d = ipaddress.ip_address(daddr).packed
    s = ipaddress.ip_address(saddr).packed
    return struct.pack("<II", pid, 100) + d + s + struct.pack(">HH", dport, sport) + b"\0" * extra


@pytest.mark.skipif(ctypes.sizeof(ctypes.c_void_p) != 8, reason="64-bit layout")
@pytest.mark.parametrize("struct_type,size", [
    (w.GUID, 16), (w.WNODE_HEADER, 48), (w.EVENT_TRACE_PROPERTIES, 120),
    (w.EVENT_TRACE_HEADER, 48), (w.EVENT_TRACE, 88), (w.TIME_ZONE_INFORMATION, 172),
    (w.TRACE_LOGFILE_HEADER, 280), (w.EVENT_TRACE_LOGFILEW, 448),
    (w.EVENT_DESCRIPTOR, 16), (w.EVENT_HEADER, 80), (w.EVENT_RECORD, 112),
])
def test_struct_sizes_match_windows_x64(struct_type, size):
    assert ctypes.sizeof(struct_type) == size


def test_guid_from_string():
    g = w.GUID.from_string(w.PROVIDER)
    assert (g.Data1, g.Data2, g.Data3) == (0x7DD42A49, 0x5329, 0x4832)
    assert bytes(g.Data4) == bytes.fromhex("8DFD43D979153A88")


def test_tcp_v4_connect():
    e = w.parse_event(12, payload(1234, "93.184.216.34", "192.168.1.10", 443, 50000), now=1.0)
    assert (e.kind, e.proto, e.direction, e.pid) == ("open", "TCP", "OUT", 1234)
    assert (e.laddr, e.lport, e.raddr, e.rport) == ("192.168.1.10", 50000, "93.184.216.34", 443)


def test_tcp_v6_accept_and_disconnect():
    e = w.parse_event(31, payload(4, "2001:db8::7", "2001:db8::10", 61000, 3389))
    assert (e.kind, e.direction, e.laddr, e.lport) == ("open", "IN", "2001:db8::10", 3389)
    assert w.parse_event(29, payload(4, "2001:db8::7", "2001:db8::10", 61000, 3389)).kind == "close"


def test_udp_send_and_receive():
    assert w.parse_event(42, payload(5, "1.1.1.1", "192.168.1.10", 53, 40000)).direction == "OUT"
    assert w.parse_event(59, payload(5, "2606:4700::1111", "2001:db8::10", 53, 40000)).direction == "IN"


def test_pid_zero_is_unknown():
    assert w.parse_event(10, payload(0, "1.1.1.1", "192.168.1.10", 443, 1)).pid is None


def test_short_payload_and_unknown_ids_ignored():
    assert w.parse_event(12, b"\0" * 10) is None
    assert w.parse_event(999, payload(1, "1.1.1.1", "2.2.2.2", 1, 2)) is None
