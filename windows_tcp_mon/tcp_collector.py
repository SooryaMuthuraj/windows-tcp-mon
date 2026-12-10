from __future__ import annotations

import ctypes
import json
import re
import socket
import subprocess
import sys
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path

AF_INET = 2
AF_INET6 = 23
TCP_TABLE_OWNER_PID_ALL = 5
ERROR_INSUFFICIENT_BUFFER = 122
NO_ERROR = 0
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
TH32CS_SNAPPROCESS = 0x00000002
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

TCP_STATES: dict[int, str] = {
    1: "Closed",
    2: "Listen",
    3: "SynSent",
    4: "SynReceived",
    5: "Established",
    6: "FinWait1",
    7: "FinWait2",
    8: "CloseWait",
    9: "Closing",
    10: "LastAck",
    11: "TimeWait",
    12: "DeleteTCB",
}

_SANITIZE_RE = re.compile(r'[,\s="\\]')
_APPCMD_WP_RE = re.compile(r'WP\s+"(\d+)"\s+\(applicationPool:([^)]+)\)', re.IGNORECASE)
_W3WP_AP_RE = re.compile(r'-ap\s+(?:"([^"]+)"|(\S+))', re.IGNORECASE)
_APPCMD_PATH = Path(r"C:\Windows\System32\inetsrv\appcmd.exe")


@dataclass(frozen=True)
class TcpConnection:
    state: str
    local_port: int
    owning_pid: int


class MibTcpRowOwnerPid(ctypes.Structure):
    _fields_ = [
        ("dwState", wintypes.DWORD),
        ("dwLocalAddr", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("dwRemoteAddr", wintypes.DWORD),
        ("dwRemotePort", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]


class MibTcp6RowOwnerPid(ctypes.Structure):
    _fields_ = [
        ("ucLocalAddr", ctypes.c_ubyte * 16),
        ("dwLocalScopeId", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("ucRemoteAddr", ctypes.c_ubyte * 16),
        ("dwRemoteScopeId", wintypes.DWORD),
        ("dwRemotePort", wintypes.DWORD),
        ("dwState", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]


class ProcessEntry32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


def sanitize_dimension(value: str) -> str:
    """Sanitize a metric dimension value for Dynatrace MINT ingestion."""
    cleaned = _SANITIZE_RE.sub("_", value.strip())
    return cleaned if cleaned else "unknown"


def _query_tcp_table(family: int, row_type: type[ctypes.Structure]) -> list[TcpConnection]:
    """Query Windows GetExtendedTcpTable for IPv4 or IPv6 connections."""
    iphlpapi = ctypes.WinDLL("iphlpapi")
    size = wintypes.DWORD(0)

    res = iphlpapi.GetExtendedTcpTable(
        None,
        ctypes.byref(size),
        False,
        family,
        TCP_TABLE_OWNER_PID_ALL,
        0,
    )
    if res not in (NO_ERROR, ERROR_INSUFFICIENT_BUFFER):
        raise OSError(res, f"GetExtendedTcpTable size query failed with error {res}")

    buf = (ctypes.c_byte * size.value)()
    res = iphlpapi.GetExtendedTcpTable(
        buf,
        ctypes.byref(size),
        False,
        family,
        TCP_TABLE_OWNER_PID_ALL,
        0,
    )
    if res != NO_ERROR:
        raise OSError(res, f"GetExtendedTcpTable data query failed with error {res}")

    num_entries = ctypes.cast(buf, ctypes.POINTER(wintypes.DWORD))[0]
    row_offset = ctypes.sizeof(wintypes.DWORD)
    row_size = ctypes.sizeof(row_type)

    connections: list[TcpConnection] = []
    base_addr = ctypes.addressof(buf) + row_offset
    for i in range(num_entries):
        row = row_type.from_address(base_addr + i * row_size)
        state = TCP_STATES.get(row.dwState, str(row.dwState))
        local_port = socket.ntohs(row.dwLocalPort & 0xFFFF)
        connections.append(
            TcpConnection(
                state=state,
                local_port=local_port,
                owning_pid=int(row.dwOwningPid),
            )
        )
    return connections


def _get_connections_via_netstat() -> list[TcpConnection]:
    """Fallback TCP connection collector using netstat -ano -p TCP."""
    output = subprocess.check_output(
        ["netstat", "-ano", "-p", "TCP"],
        text=True,
        stderr=subprocess.DEVNULL,
    )
    connections: list[TcpConnection] = []
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0].upper() != "TCP":
            continue
        local_endpoint = parts[1]
        state = parts[3]
        pid_str = parts[4]
        try:
            port_str = local_endpoint.rsplit(":", 1)[1]
            port = int(port_str)
            pid = int(pid_str)
        except (IndexError, ValueError):
            continue
        connections.append(TcpConnection(state=state, local_port=port, owning_pid=pid))
    return connections


def get_tcp_connections() -> list[TcpConnection]:
    """Retrieve all IPv4 and IPv6 TCP connections on Windows."""
    if sys.platform != "win32":
        return []

    try:
        ipv4 = _query_tcp_table(AF_INET, MibTcpRowOwnerPid)
        ipv6 = _query_tcp_table(AF_INET6, MibTcp6RowOwnerPid)
        return ipv4 + ipv6
    except OSError:
        return _get_connections_via_netstat()


def get_iis_app_pools() -> dict[int, str]:
    """Resolve PID -> IIS App Pool name for running w3wp.exe worker processes."""
    app_pools: dict[int, str] = {}
    if sys.platform != "win32":
        return app_pools

    if _APPCMD_PATH.exists():
        try:
            output = subprocess.check_output(
                [str(_APPCMD_PATH), "list", "wp"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
            for match in _APPCMD_WP_RE.finditer(output):
                pid = int(match.group(1))
                pool = sanitize_dimension(match.group(2))
                if pool and pool != "unknown":
                    app_pools[pid] = pool
            if app_pools:
                return app_pools
        except (OSError, subprocess.SubprocessError, ValueError):
            pass

    try:
        ps_cmd = (
            "Get-CimInstance Win32_Process -Filter \"Name='w3wp.exe'\" "
            "| Select-Object ProcessId,CommandLine | ConvertTo-Json -Compress"
        )
        output = subprocess.check_output(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=5,
        ).strip()
        if not output:
            return app_pools
        data = json.loads(output)
        rows = data if isinstance(data, list) else [data]
        for row in rows:
            pid = int(row.get("ProcessId") or 0)
            cmdline = str(row.get("CommandLine") or "")
            if pid <= 0 or not cmdline:
                continue
            match = _W3WP_AP_RE.search(cmdline)
            if match:
                pool = sanitize_dimension(match.group(1) or match.group(2) or "")
                if pool and pool != "unknown":
                    app_pools[pid] = pool
    except (OSError, subprocess.SubprocessError, ValueError, json.JSONDecodeError):
        pass

    return app_pools


def get_process_map() -> dict[int, str]:
    """Snapshot all running PID -> sanitized process name pairs without needing OpenProcess."""
    process_map: dict[int, str] = {}
    if sys.platform != "win32":
        return process_map

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel32.Process32FirstW.restype = wintypes.BOOL
    kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(ProcessEntry32W)]
    kernel32.Process32NextW.restype = wintypes.BOOL
    kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(ProcessEntry32W)]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snapshot or snapshot == INVALID_HANDLE_VALUE:
        return process_map

    try:
        entry = ProcessEntry32W()
        entry.dwSize = ctypes.sizeof(ProcessEntry32W)
        if kernel32.Process32FirstW(snapshot, ctypes.byref(entry)):
            while True:
                pid = int(entry.th32ProcessID)
                if pid > 0:
                    stem = Path(entry.szExeFile).stem or "unknown"
                    process_map[pid] = sanitize_dimension(stem)
                if not kernel32.Process32NextW(snapshot, ctypes.byref(entry)):
                    break
    finally:
        kernel32.CloseHandle(snapshot)

    if any(name.lower() == "w3wp" for name in process_map.values()):
        for pid, pool in get_iis_app_pools().items():
            if pid in process_map and process_map[pid].lower() == "w3wp":
                process_map[pid] = sanitize_dimension(f"w3wp_{pool}")

    return process_map


def get_process_name(pid: int, cache: dict[int, str]) -> str:
    """Resolve and cache a sanitized process name for a given Windows PID."""
    if pid <= 0:
        return "unknown"
    if pid in cache:
        return cache[pid]

    name = "unknown"
    if pid == 4:
        name = "System"
    elif sys.platform == "win32":
        kernel32 = ctypes.WinDLL("kernel32")
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if handle:
            try:
                buf_len = wintypes.DWORD(512)
                buf = ctypes.create_unicode_buffer(buf_len.value)
                if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(buf_len)):
                    name = Path(buf.value).stem or "unknown"
            finally:
                kernel32.CloseHandle(handle)

    sanitized = sanitize_dimension(name)
    cache[pid] = sanitized
    return sanitized
