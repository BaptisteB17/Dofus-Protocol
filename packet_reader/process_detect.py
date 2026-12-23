"""Cross-platform detection of the running Dofus process and its TCP sockets."""

from __future__ import annotations

import json
import platform
import re
import subprocess
from dataclasses import dataclass
from typing import List, Optional, Set


@dataclass(frozen=True)
class DofusConnection:
    pid: int
    process_name: str
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int

    def as_bpf_clause(self) -> str:
        return (
            f"(host {self.remote_ip} and tcp port {self.remote_port} "
            f"and tcp port {self.local_port})"
        )


def _is_dofus_name(name: str) -> bool:
    lower = name.lower()
    return "dofus" in lower and "retro" not in lower


def _is_loopback_or_empty(ip: str) -> bool:
    return not ip or ip in ("0.0.0.0", "::", "127.0.0.1", "::1")


def _detect_with_psutil(process_hint: Optional[str] = None) -> Optional[List[DofusConnection]]:
    try:
        import psutil  # type: ignore
    except ImportError:
        return None

    results: List[DofusConnection] = []
    hint = process_hint.lower() if process_hint else None
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            name = proc.info.get("name") or ""
            if hint:
                if hint not in name.lower():
                    continue
            elif not _is_dofus_name(name):
                continue
            for conn in proc.net_connections(kind="tcp"):
                if conn.status != psutil.CONN_ESTABLISHED or not conn.raddr or not conn.laddr:
                    continue
                if _is_loopback_or_empty(conn.raddr.ip):
                    continue
                results.append(
                    DofusConnection(
                        pid=proc.pid,
                        process_name=name,
                        local_ip=conn.laddr.ip,
                        local_port=conn.laddr.port,
                        remote_ip=conn.raddr.ip,
                        remote_port=conn.raddr.port,
                    )
                )
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return results


def _detect_windows_powershell(process_hint: Optional[str] = None) -> List[DofusConnection]:
    match_expr = (
        f"$_.Name -like '*{process_hint}*'"
        if process_hint
        else "$_.Name -like '*dofus*' -and $_.Name -notlike '*retro*'"
    )
    script = (
        f"$procs = Get-CimInstance Win32_Process | Where-Object {{ {match_expr} }}; "
        "$out = @(); "
        "foreach ($p in $procs) { "
        "  $conns = Get-NetTCPConnection -OwningProcess $p.ProcessId -State Established -ErrorAction SilentlyContinue; "
        "  foreach ($c in $conns) { "
        "    $out += [PSCustomObject]@{pid=$p.ProcessId; name=$p.Name; local_ip=$c.LocalAddress; "
        "      local_port=$c.LocalPort; remote_ip=$c.RemoteAddress; remote_port=$c.RemotePort} "
        "  } "
        "}; "
        "$out | ConvertTo-Json -Compress"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", script],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    raw = proc.stdout.strip()
    if not raw:
        return []
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return []
    if isinstance(data, dict):
        data = [data]
    conns: List[DofusConnection] = []
    for item in data:
        rip = str(item.get("remote_ip", ""))
        if _is_loopback_or_empty(rip):
            continue
        conns.append(
            DofusConnection(
                pid=int(item["pid"]),
                process_name=str(item.get("name", "Dofus")),
                local_ip=str(item.get("local_ip", "")),
                local_port=int(item["local_port"]),
                remote_ip=rip,
                remote_port=int(item["remote_port"]),
            )
        )
    return conns


def _detect_lsof(process_hint: Optional[str] = None) -> List[DofusConnection]:
    try:
        proc = subprocess.run(
            ["lsof", "-nP", "-iTCP", "-sTCP:ESTABLISHED"],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    hint = process_hint.lower() if process_hint else None
    conns: List[DofusConnection] = []
    # Example line: Dofus  12345 user  42u  IPv4 ...  TCP 192.168.1.5:54321->172.65.240.1:5555 (ESTABLISHED)
    pat = re.compile(
        r"^(?P<name>\S+)\s+(?P<pid>\d+)\s+.*TCP\s+(?P<lip>[^:]+|\[[^\]]+\]):(?P<lport>\d+)->(?P<rip>[^:]+|\[[^\]]+\]):(?P<rport>\d+)"
    )
    for line in proc.stdout.splitlines()[1:]:
        m = pat.match(line)
        if not m:
            continue
        name = m.group("name")
        if hint:
            if hint not in name.lower():
                continue
        elif not _is_dofus_name(name):
            continue
        rip = m.group("rip").strip("[]")
        lip = m.group("lip").strip("[]")
        if _is_loopback_or_empty(rip):
            continue
        conns.append(
            DofusConnection(
                pid=int(m.group("pid")),
                process_name=name,
                local_ip=lip,
                local_port=int(m.group("lport")),
                remote_ip=rip,
                remote_port=int(m.group("rport")),
            )
        )
    return conns


def _detect_ss_linux(process_hint: Optional[str] = None) -> List[DofusConnection]:
    try:
        proc = subprocess.run(
            ["ss", "-tnp", "state", "established"],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    hint = process_hint.lower() if process_hint else None
    conns: List[DofusConnection] = []
    proc_re = re.compile(r'\("([^"]+)",pid=(\d+)')
    addr_re = re.compile(r"^(?:\[([^\]]+)\]|([^:\s]+)):(\d+)$")
    for line in proc.stdout.splitlines()[1:]:
        pm = proc_re.search(line)
        if not pm:
            continue
        name, pid = pm.group(1), int(pm.group(2))
        if hint:
            if hint not in name.lower():
                continue
        elif not _is_dofus_name(name):
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        lm = addr_re.match(parts[2])
        rm = addr_re.match(parts[3])
        if not lm or not rm:
            continue
        lip = lm.group(1) or lm.group(2)
        rip = rm.group(1) or rm.group(2)
        if _is_loopback_or_empty(rip):
            continue
        conns.append(
            DofusConnection(
                pid=pid,
                process_name=name,
                local_ip=lip,
                local_port=int(lm.group(3)),
                remote_ip=rip,
                remote_port=int(rm.group(3)),
            )
        )
    return conns


def detect_dofus_connections(process_hint: Optional[str] = None) -> List[DofusConnection]:
    """Find established non-loopback TCP connections owned by Dofus."""
    via_psutil = _detect_with_psutil(process_hint)
    if via_psutil is not None:
        return via_psutil
    system = platform.system()
    if system == "Windows":
        return _detect_windows_powershell(process_hint)
    conns = _detect_lsof(process_hint)
    if conns:
        return conns
    if system == "Linux":
        return _detect_ss_linux(process_hint)
    return []


def build_bpf_filter(
    connections: List[DofusConnection],
    fallback_ports: List[int],
) -> str:
    """Build a BPF filter preferring Dofus's exact remote endpoints/ports."""
    if not connections:
        if len(fallback_ports) == 1:
            return f"tcp port {fallback_ports[0]}"
        return " or ".join(f"tcp port {p}" for p in fallback_ports)

    # Deduplicate (remote_ip, remote_port) and include game port 5555 so reconnects
    # or login->game transitions are captured seamlessly.
    pairs: Set[tuple[str, int]] = {(c.remote_ip, c.remote_port) for c in connections}
    clauses = [f"(host {ip} and tcp port {port})" for ip, port in sorted(pairs)]
    ports = {c.remote_port for c in connections} | set(fallback_ports)
    if 5555 in ports and not any(port == 5555 for _, port in pairs):
        clauses.append("tcp port 5555")
    return " or ".join(clauses)


def pick_interface_for_ip(local_ip: str) -> Optional[str]:
    """Best-effort lookup of the Scapy interface owning ``local_ip``."""
    if not local_ip:
        return None
    try:
        from scapy.all import conf, get_if_addr  # type: ignore
    except ImportError:
        return None
    for iface in conf.ifaces.values():
        try:
            addr = get_if_addr(iface)
        except Exception:
            continue
        if addr == local_ip:
            return getattr(iface, "name", str(iface))
    return None
