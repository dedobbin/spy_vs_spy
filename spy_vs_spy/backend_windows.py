"""Windows backend: ETW (Event Tracing for Windows), built into Windows.

Subscribes to the Microsoft-Windows-Kernel-Network provider, which reports
every TCP connect/accept/disconnect and every UDP send/receive together with
the owning process id. Needs administrator rights; no driver or extra
software. Talks to advapi32 directly through ctypes.
"""

from __future__ import annotations

import ctypes
import ipaddress
import os
import struct
import time
import uuid
from ctypes import POINTER, Structure, byref, c_int32, c_int64, c_uint8, c_uint16, c_uint32, c_uint64, c_void_p, c_wchar_p

from .tracker import Event

SESSION_NAME = "spy_vs_spy"
PROVIDER = "7DD42A49-5329-4832-8DFD-43D979153A88"  # Microsoft-Windows-Kernel-Network
KEYWORDS = 0x10 | 0x20                               # IPv4 | IPv6

WNODE_FLAG_TRACED_GUID = 0x00020000
EVENT_TRACE_REAL_TIME_MODE = 0x00000100
PROCESS_TRACE_MODE_REAL_TIME = 0x00000100
PROCESS_TRACE_MODE_EVENT_RECORD = 0x10000000
EVENT_CONTROL_CODE_ENABLE_PROVIDER = 1
EVENT_TRACE_CONTROL_STOP = 1
TRACE_LEVEL_INFORMATION = 4
ERROR_ALREADY_EXISTS = 183
INVALID_PROCESSTRACE_HANDLE = 0xFFFFFFFFFFFFFFFF

# event id -> (proto, kind, direction, address size)
EVENT_IDS = {
    10: ("TCP", "data", "?", 4), 11: ("TCP", "data", "?", 4),
    12: ("TCP", "open", "OUT", 4), 13: ("TCP", "close", "?", 4),
    14: ("TCP", "data", "?", 4), 15: ("TCP", "open", "IN", 4),
    16: ("TCP", "data", "?", 4), 18: ("TCP", "data", "?", 4),
    26: ("TCP", "data", "?", 16), 27: ("TCP", "data", "?", 16),
    28: ("TCP", "open", "OUT", 16), 29: ("TCP", "close", "?", 16),
    30: ("TCP", "data", "?", 16), 31: ("TCP", "open", "IN", 16),
    32: ("TCP", "data", "?", 16), 34: ("TCP", "data", "?", 16),
    42: ("UDP", "data", "OUT", 4), 43: ("UDP", "data", "IN", 4),
    58: ("UDP", "data", "OUT", 16), 59: ("UDP", "data", "IN", 16),
}


def parse_event(event_id: int, payload: bytes, now: float | None = None) -> Event | None:
    """Decode a Kernel-Network event.

    Every event we use starts with: PID u32, size u32, daddr, saddr,
    dport u16, sport u16 (addresses and ports in network byte order).
    """
    info = EVENT_IDS.get(event_id)
    if info is None:
        return None
    proto, kind, direction, alen = info
    if len(payload) < 8 + 2 * alen + 4:
        return None
    pid = struct.unpack_from("<I", payload, 0)[0]
    daddr = ipaddress.ip_address(payload[8:8 + alen])
    saddr = ipaddress.ip_address(payload[8 + alen:8 + 2 * alen])
    dport, sport = struct.unpack_from(">HH", payload, 8 + 2 * alen)
    return Event(kind, proto, str(saddr), sport, str(daddr), dport, direction,
                 pid or None, ts=time.time() if now is None else now)


# --- Win32 structures (fixed-width types so sizes match 64-bit Windows) ----

class GUID(Structure):
    _fields_ = [("Data1", c_uint32), ("Data2", c_uint16), ("Data3", c_uint16),
                ("Data4", c_uint8 * 8)]

    @classmethod
    def from_string(cls, text: str) -> "GUID":
        u = uuid.UUID(text)
        return cls(u.time_low, u.time_mid, u.time_hi_version, (c_uint8 * 8)(*u.bytes[8:]))


class WNODE_HEADER(Structure):
    _fields_ = [("BufferSize", c_uint32), ("ProviderId", c_uint32),
                ("HistoricalContext", c_uint64), ("TimeStamp", c_int64),
                ("Guid", GUID), ("ClientContext", c_uint32), ("Flags", c_uint32)]


class EVENT_TRACE_PROPERTIES(Structure):
    _fields_ = [("Wnode", WNODE_HEADER)] + [
        (name, c_uint32) for name in (
            "BufferSize", "MinimumBuffers", "MaximumBuffers", "MaximumFileSize",
            "LogFileMode", "FlushTimer", "EnableFlags", "AgeLimit",
            "NumberOfBuffers", "FreeBuffers", "EventsLost", "BuffersWritten",
            "LogBuffersLost", "RealTimeBuffersLost")
    ] + [("LoggerThreadId", c_void_p), ("LogFileNameOffset", c_uint32),
         ("LoggerNameOffset", c_uint32)]


class EVENT_TRACE_HEADER(Structure):
    _fields_ = [("Size", c_uint16), ("FieldTypeFlags", c_uint16), ("Version", c_uint32),
                ("ThreadId", c_uint32), ("ProcessId", c_uint32), ("TimeStamp", c_int64),
                ("Guid", GUID), ("ProcessorTime", c_uint64)]


class EVENT_TRACE(Structure):
    _fields_ = [("Header", EVENT_TRACE_HEADER), ("InstanceId", c_uint32),
                ("ParentInstanceId", c_uint32), ("ParentGuid", GUID),
                ("MofData", c_void_p), ("MofLength", c_uint32), ("ClientContext", c_uint32)]


class SYSTEMTIME(Structure):
    _fields_ = [(n, c_uint16) for n in ("wYear", "wMonth", "wDayOfWeek", "wDay",
                                        "wHour", "wMinute", "wSecond", "wMilliseconds")]


class TIME_ZONE_INFORMATION(Structure):
    _fields_ = [("Bias", c_int32), ("StandardName", c_uint16 * 32),
                ("StandardDate", SYSTEMTIME), ("StandardBias", c_int32),
                ("DaylightName", c_uint16 * 32), ("DaylightDate", SYSTEMTIME),
                ("DaylightBias", c_int32)]


class TRACE_LOGFILE_HEADER(Structure):
    _fields_ = [("BufferSize", c_uint32), ("Version", c_uint32),
                ("ProviderVersion", c_uint32), ("NumberOfProcessors", c_uint32),
                ("EndTime", c_int64), ("TimerResolution", c_uint32),
                ("MaximumFileSize", c_uint32), ("LogFileMode", c_uint32),
                ("BuffersWritten", c_uint32), ("LogInstanceGuid", GUID),
                ("LoggerName", c_void_p), ("LogFileName", c_void_p),
                ("TimeZone", TIME_ZONE_INFORMATION), ("BootTime", c_int64),
                ("PerfFreq", c_int64), ("StartTime", c_int64),
                ("ReservedFlags", c_uint32), ("BuffersLost", c_uint32)]


class EVENT_TRACE_LOGFILEW(Structure):
    _fields_ = [("LogFileName", c_wchar_p), ("LoggerName", c_wchar_p),
                ("CurrentTime", c_int64), ("BuffersRead", c_uint32),
                ("ProcessTraceMode", c_uint32), ("CurrentEvent", EVENT_TRACE),
                ("LogfileHeader", TRACE_LOGFILE_HEADER), ("BufferCallback", c_void_p),
                ("BufferSize", c_uint32), ("Filled", c_uint32), ("EventsLost", c_uint32),
                ("EventRecordCallback", c_void_p), ("IsKernelTrace", c_uint32),
                ("Context", c_void_p)]


class EVENT_DESCRIPTOR(Structure):
    _fields_ = [("Id", c_uint16), ("Version", c_uint8), ("Channel", c_uint8),
                ("Level", c_uint8), ("Opcode", c_uint8), ("Task", c_uint16),
                ("Keyword", c_uint64)]


class EVENT_HEADER(Structure):
    _fields_ = [("Size", c_uint16), ("HeaderType", c_uint16), ("Flags", c_uint16),
                ("EventProperty", c_uint16), ("ThreadId", c_uint32),
                ("ProcessId", c_uint32), ("TimeStamp", c_int64), ("ProviderId", GUID),
                ("EventDescriptor", EVENT_DESCRIPTOR), ("ProcessorTime", c_uint64),
                ("ActivityId", GUID)]


class ETW_BUFFER_CONTEXT(Structure):
    _fields_ = [("ProcessorNumber", c_uint8), ("Alignment", c_uint8), ("LoggerId", c_uint16)]


class EVENT_RECORD(Structure):
    _fields_ = [("EventHeader", EVENT_HEADER), ("BufferContext", ETW_BUFFER_CONTEXT),
                ("ExtendedDataCount", c_uint16), ("UserDataLength", c_uint16),
                ("ExtendedData", c_void_p), ("UserData", c_void_p), ("UserContext", c_void_p)]


# --- session --------------------------------------------------------------

def _advapi32():
    api = ctypes.WinDLL("advapi32")
    api.StartTraceW.argtypes = [POINTER(c_uint64), c_wchar_p, c_void_p]
    api.StartTraceW.restype = c_uint32
    api.ControlTraceW.argtypes = [c_uint64, c_wchar_p, c_void_p, c_uint32]
    api.ControlTraceW.restype = c_uint32
    api.EnableTraceEx2.argtypes = [c_uint64, POINTER(GUID), c_uint32, c_uint8,
                                   c_uint64, c_uint64, c_uint32, c_void_p]
    api.EnableTraceEx2.restype = c_uint32
    api.OpenTraceW.argtypes = [POINTER(EVENT_TRACE_LOGFILEW)]
    api.OpenTraceW.restype = c_uint64
    api.ProcessTrace.argtypes = [POINTER(c_uint64), c_uint32, c_void_p, c_void_p]
    api.ProcessTrace.restype = c_uint32
    api.CloseTrace.argtypes = [c_uint64]
    api.CloseTrace.restype = c_uint32
    return api


def _properties():
    size = ctypes.sizeof(EVENT_TRACE_PROPERTIES) + 2 * (len(SESSION_NAME) + 1) + 64
    buf = ctypes.create_string_buffer(size)
    props = EVENT_TRACE_PROPERTIES.from_buffer(buf)
    props.Wnode.BufferSize = size
    props.Wnode.Flags = WNODE_FLAG_TRACED_GUID
    props.Wnode.ClientContext = 1  # QueryPerformanceCounter timestamps
    props.Wnode.Guid = GUID.from_string(str(uuid.uuid4()))
    props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE
    props.FlushTimer = 1
    props.LoggerNameOffset = ctypes.sizeof(EVENT_TRACE_PROPERTIES)
    return buf


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


class EtwBackend:
    description = "kernel event tracing (sees every connection)"
    resolve_exe = None  # pid -> executable path; set by the caller

    def __init__(self):
        if os.name != "nt":
            raise RuntimeError("ETW only exists on Windows")
        if not is_admin():
            raise RuntimeError("kernel event tracing needs administrator rights")
        self.lost = 0
        self._api = _advapi32()
        self._trace = None
        self._session = c_uint64()

        rc = self._start()
        if rc == ERROR_ALREADY_EXISTS:  # left over from a crash
            self._stop_session()
            rc = self._start()
        if rc != 0:
            raise RuntimeError(f"could not start ETW session (error {rc})")

        guid = GUID.from_string(PROVIDER)
        rc = self._api.EnableTraceEx2(self._session, byref(guid), EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                                      TRACE_LEVEL_INFORMATION, KEYWORDS, 0, 0, None)
        if rc != 0:
            self._stop_session()
            raise RuntimeError(f"could not enable network events (error {rc})")

    def _start(self) -> int:
        props = _properties()  # must stay referenced during the call
        return self._api.StartTraceW(byref(self._session), SESSION_NAME, ctypes.addressof(props))

    def _stop_session(self) -> None:
        props = _properties()
        self._api.ControlTraceW(0, SESSION_NAME, ctypes.addressof(props), EVENT_TRACE_CONTROL_STOP)

    def run(self, emit, stop) -> None:
        provider_data1 = GUID.from_string(PROVIDER).Data1

        def on_event(record_ptr):
            try:
                rec = record_ptr.contents
                hdr = rec.EventHeader
                if hdr.ProviderId.Data1 != provider_data1 or not rec.UserData:
                    return
                payload = ctypes.string_at(rec.UserData, rec.UserDataLength)
                ev = parse_event(hdr.EventDescriptor.Id, payload)
                if ev is not None:
                    if ev.pid and self.resolve_exe:
                        ev.exe = self.resolve_exe(ev.pid)
                    emit(ev)
            except Exception:  # never let an exception unwind into Windows
                pass

        callback_type = ctypes.WINFUNCTYPE(None, POINTER(EVENT_RECORD))
        self._callback = callback_type(on_event)  # keep alive

        logfile = EVENT_TRACE_LOGFILEW()
        logfile.LoggerName = SESSION_NAME
        logfile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD
        logfile.EventRecordCallback = ctypes.cast(self._callback, c_void_p).value

        handle = self._api.OpenTraceW(byref(logfile))
        if handle == INVALID_PROCESSTRACE_HANDLE:
            raise RuntimeError(f"could not open ETW session (error {ctypes.GetLastError()})")
        self._trace = handle
        handles = c_uint64(handle)
        self._api.ProcessTrace(byref(handles), 1, None, None)  # blocks until close()

    def close(self) -> None:
        self._stop_session()
        if self._trace is not None:
            self._api.CloseTrace(self._trace)
            self._trace = None
