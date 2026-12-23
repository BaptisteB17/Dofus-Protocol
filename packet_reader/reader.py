"""Live passive packet reader for the Dofus 3 protobuf protocol."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from .framer import TcpStreamReassembler
from .process_detect import (
    DofusConnection,
    build_bpf_filter,
    detect_dofus_connections,
    pick_interface_for_ip,
)
from .proto_schema import ProtoSchema
from .proto_wire import UnwrappedPacket, decode_generic
from .type_map import BuildTypeMap, ResolvedType, default_repo_root, discover_builds, load_build_map

# ANSI colors (disabled on non-TTY or --no-color).
_RESET = "\033[0m"
_DIM = "\033[2m"
_CYAN = "\033[36m"
_GREEN = "\033[32m"
_YELLOW = "\033[33m"
_MAGENTA = "\033[35m"
_RED = "\033[31m"
_BOLD = "\033[1m"


class PacketReader:
    """Tracks TCP streams, unwraps Dofus frames, resolves obfuscated names, and emits output."""

    def __init__(
        self,
        active_map: BuildTypeMap,
        all_maps: List[BuildTypeMap],
        auto_build: bool = True,
        decode_payload: bool = False,
        json_output: bool = False,
        full_names: bool = False,
        show_obf: bool = True,
        show_hex: bool = False,
        show_unknown: bool = True,
        direction_filter: str = "both",
        include_pattern: Optional[re.Pattern[str]] = None,
        exclude_pattern: Optional[re.Pattern[str]] = None,
        use_color: bool = True,
        auto_layout: bool = False,
        server_ports: Optional[Set[int]] = None,
        known_connections: Optional[List[DofusConnection]] = None,
        on_packet: Optional[Callable[[Dict[str, Any]], None]] = None,
        include_raw_hex: bool = False,
        quiet: bool = False,
    ) -> None:
        self.active_map = active_map
        self.all_maps = all_maps
        self.auto_build = auto_build
        self.decode_payload = decode_payload
        self.json_output = json_output
        self.full_names = full_names
        self.show_obf = show_obf
        self.show_hex = show_hex
        self.show_unknown = show_unknown
        self.direction_filter = direction_filter
        self.include_pattern = include_pattern
        self.exclude_pattern = exclude_pattern
        self.use_color = use_color and not json_output
        self.auto_layout = auto_layout
        self.on_packet = on_packet
        self.include_raw_hex = include_raw_hex
        self.quiet = quiet
        self.server_ports: Set[int] = set(server_ports or {5555})
        self.known_client_endpoints: Set[Tuple[str, int]] = set()
        self.known_server_endpoints: Set[Tuple[str, int]] = set()
        for conn in known_connections or []:
            self.known_client_endpoints.add((conn.local_ip, conn.local_port))
            self.known_server_endpoints.add((conn.remote_ip, conn.remote_port))
            self.server_ports.add(conn.remote_port)

        self._streams: Dict[Tuple[str, int, str, int], TcpStreamReassembler] = {}
        self._schemas: Dict[str, ProtoSchema] = {}
        self._seen_unknown_builds_checked: Set[str] = set()
        self.packet_count = 0

        if self.decode_payload:
            self._get_schema(self.active_map)

    def _get_schema(self, bmap: BuildTypeMap) -> ProtoSchema:
        schema = self._schemas.get(bmap.build)
        if schema is None:
            print(
                f"[*] Loading .proto schemas for build {bmap.build}...",
                file=sys.stderr,
                flush=True,
            )
            schema = ProtoSchema(bmap.build_dir, type_map=bmap)
            self._schemas[bmap.build] = schema
        return schema

    def _resolve_type(self, pkt: UnwrappedPacket) -> Tuple[str, str, str, bool]:
        """Return ``(display_name, full_name, obf_key, known)``."""
        if pkt.protocol == "login":
            full = pkt.login_full_name or "UnknownLoginMessage"
            short = pkt.login_short_name or full
            return (full if self.full_names else short), full, "", True

        resolved: Optional[ResolvedType] = self.active_map.resolve(pkt.type_url)
        if resolved is None and self.auto_build and pkt.type_url not in self._seen_unknown_builds_checked:
            self._seen_unknown_builds_checked.add(pkt.type_url)
            for candidate in self.all_maps:
                if candidate.build == self.active_map.build:
                    continue
                alt = candidate.resolve(pkt.type_url)
                if alt is not None:
                    print(
                        f"[!] Detected key {alt.obfuscated_key!r} belongs to build "
                        f"{candidate.build} (was {self.active_map.build}); switching.",
                        file=sys.stderr,
                        flush=True,
                    )
                    self.active_map = candidate
                    resolved = alt
                    if self.decode_payload:
                        self._get_schema(candidate)
                    break

        if resolved is not None:
            disp = resolved.full_name if self.full_names else resolved.short_name
            return disp, resolved.full_name, resolved.obfuscated_key, True

        key = pkt.type_url.rsplit("/", 1)[-1]
        return f"UNKNOWN({pkt.type_url})", pkt.type_url, key, False

    def _infer_direction(
        self,
        src_ip: str,
        src_port: int,
        dst_ip: str,
        dst_port: int,
        pkt: UnwrappedPacket,
    ) -> str:
        if (src_ip, src_port) in self.known_client_endpoints or (
            dst_ip,
            dst_port,
        ) in self.known_server_endpoints:
            return "C->S"
        if (src_ip, src_port) in self.known_server_endpoints or (
            dst_ip,
            dst_port,
        ) in self.known_client_endpoints:
            return "S->C"
        if dst_port in self.server_ports and src_port not in self.server_ports:
            return "C->S"
        if src_port in self.server_ports and dst_port not in self.server_ports:
            return "S->C"
        if pkt.kind == "REQ":
            return "C->S"
        return "S->C"

    def _passes_filters(self, direction: str, display_name: str, full_name: str, known: bool) -> bool:
        if not known and not self.show_unknown:
            return False
        if self.direction_filter == "c2s" and direction != "C->S":
            return False
        if self.direction_filter == "s2c" and direction != "S->C":
            return False
        if self.include_pattern and not (
            self.include_pattern.search(display_name)
            or self.include_pattern.search(full_name)
        ):
            return False
        if self.exclude_pattern and (
            self.exclude_pattern.search(display_name)
            or self.exclude_pattern.search(full_name)
        ):
            return False
        return True

    def _c(self, text: str, color: str) -> str:
        if not self.use_color:
            return text
        return f"{color}{text}{_RESET}"

    def emit(
        self,
        timestamp: float,
        src_ip: str,
        src_port: int,
        dst_ip: str,
        dst_port: int,
        raw_frame: bytes,
        pkt: UnwrappedPacket,
    ) -> None:
        display_name, full_name, obf_key, known = self._resolve_type(pkt)
        direction = self._infer_direction(src_ip, src_port, dst_ip, dst_port, pkt)
        if not self._passes_filters(direction, display_name, full_name, known):
            return

        self.packet_count += 1
        decoded: Optional[Dict[str, Any]] = None
        if self.decode_payload:
            if known:
                schema = self._get_schema(self.active_map)
                decoded = schema.decode_message(full_name, pkt.payload)
            else:
                try:
                    decoded = decode_generic(pkt.payload)
                except Exception:
                    decoded = {"_hex": pkt.payload.hex()}

        ts_dt = dt.datetime.fromtimestamp(timestamp)
        ts_str = ts_dt.strftime("%H:%M:%S.") + f"{ts_dt.microsecond // 1000:03d}"

        if self.on_packet is not None or self.json_output:
            record: Dict[str, Any] = {
                "timestamp": ts_dt.isoformat(),
                "direction": direction,
                "protocol": pkt.protocol,
                "kind": pkt.kind,
                "build": self.active_map.build,
                "name": display_name,
                "full_name": full_name,
                "known": known,
                "size": len(raw_frame),
                "src": f"{src_ip}:{src_port}",
                "dst": f"{dst_ip}:{dst_port}",
            }
            if pkt.type_url:
                record["type_url"] = pkt.type_url
                record["obfuscated_key"] = obf_key
            if pkt.uid is not None:
                record["uid"] = pkt.uid
            if pkt.uuid is not None:
                record["uuid"] = pkt.uuid
            if decoded is not None:
                record["data"] = decoded
            if self.show_hex:
                record["hex"] = pkt.payload.hex()
            if self.include_raw_hex:
                record["payload_hex"] = pkt.payload.hex()
                record["frame_hex"] = raw_frame.hex()

            if self.on_packet is not None:
                self.on_packet(record)

            if self.json_output:
                out_rec = {
                    k: v
                    for k, v in record.items()
                    if k not in ("payload_hex", "frame_hex")
                }
                print(json.dumps(out_rec, ensure_ascii=False), flush=True)
                return

        if self.quiet:
            return

        dir_color = _CYAN if direction == "C->S" else _GREEN
        kind_color = {
            "REQ": _CYAN,
            "RSP": _YELLOW,
            "EVT": _MAGENTA,
        }.get(pkt.kind, _DIM)
        id_col = ""
        if pkt.uid is not None:
            id_col = f"#{pkt.uid:<5}"
        elif pkt.uuid is not None:
            id_col = f"{pkt.uuid[:8]:<6}"
        else:
            id_col = "      "

        name_col = (
            self._c(display_name, _BOLD)
            if known
            else self._c(display_name, _RED)
        )
        obf_suffix = ""
        if self.show_obf and obf_key and known:
            obf_suffix = " " + self._c(f"({obf_key})", _DIM)
        elif pkt.protocol == "login":
            obf_suffix = " " + self._c("(login)", _DIM)

        size_col = self._c(f"[{len(raw_frame)}B]", _DIM)
        print(
            f"{self._c(ts_str, _DIM)}  "
            f"{self._c(direction, dir_color)}  "
            f"{self._c(pkt.kind, kind_color)}  "
            f"{id_col} "
            f"{name_col}{obf_suffix}  {size_col}",
            flush=True,
        )
        if decoded:
            print(
                self._c("  " + json.dumps(decoded, ensure_ascii=False), _DIM),
                flush=True,
            )
        if self.show_hex and pkt.payload:
            hex_str = pkt.payload.hex(" ")
            if len(hex_str) > 240:
                hex_str = hex_str[:240] + " ..."
            print(self._c(f"  hex: {hex_str}", _DIM), flush=True)

    def handle_tcp_segment(
        self,
        timestamp: float,
        src_ip: str,
        src_port: int,
        dst_ip: str,
        dst_port: int,
        seq: int,
        payload: bytes,
        is_reset_or_fin: bool = False,
    ) -> None:
        flow = (src_ip, src_port, dst_ip, dst_port)
        if payload:
            stream = self._streams.get(flow)
            if stream is None:
                stream = TcpStreamReassembler(auto_detect_layout=self.auto_layout)
                self._streams[flow] = stream
            for raw_frame, pkt in stream.feed_segment(seq, payload):
                self.emit(timestamp, src_ip, src_port, dst_ip, dst_port, raw_frame, pkt)
        if is_reset_or_fin:
            self._streams.pop(flow, None)


def _extract_ip_tcp(scapy_pkt: Any) -> Optional[Tuple[float, str, int, str, int, int, bytes, bool]]:
    from scapy.layers.inet import IP, TCP  # type: ignore
    from scapy.layers.inet6 import IPv6  # type: ignore

    if TCP not in scapy_pkt:
        return None
    if IP in scapy_pkt:
        src_ip = scapy_pkt[IP].src
        dst_ip = scapy_pkt[IP].dst
    elif IPv6 in scapy_pkt:
        src_ip = scapy_pkt[IPv6].src
        dst_ip = scapy_pkt[IPv6].dst
    else:
        return None

    tcp = scapy_pkt[TCP]
    payload = bytes(tcp.payload) if tcp.payload else b""
    flags = int(tcp.flags)
    is_fin_or_rst = bool(flags & 0x05)  # FIN (0x01) or RST (0x04)
    ts = float(scapy_pkt.time)
    return ts, src_ip, int(tcp.sport), dst_ip, int(tcp.dport), int(tcp.seq), payload, is_fin_or_rst


def _list_interfaces() -> int:
    try:
        from scapy.all import conf, get_if_addr  # type: ignore
    except ImportError:
        print(
            "Error: scapy is not installed. Run: pip install -r packet_reader/requirements.txt",
            file=sys.stderr,
        )
        return 1

    print("Available network interfaces:")
    for iface in conf.ifaces.values():
        name = getattr(iface, "name", str(iface))
        desc = getattr(iface, "description", "")
        try:
            addr = get_if_addr(iface)
        except Exception:
            addr = ""
        extra = f"  [{addr}]" if addr and addr != "0.0.0.0" else ""
        desc_str = f"  ({desc})" if desc and desc != name else ""
        print(f"  {name}{extra}{desc_str}")
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="packet_reader",
        description="Passive live packet reader for Dofus 3 using Dofus-Protocol type-urls.json.",
    )
    parser.add_argument(
        "--build",
        default="auto",
        help="Protocol build folder to use (default: auto, latest first and auto-switches on mismatch).",
    )
    parser.add_argument(
        "--iface",
        help="Network interface name to sniff (auto-detected from the open Dofus socket if omitted).",
    )
    parser.add_argument(
        "--port",
        type=int,
        action="append",
        dest="ports",
        help="Fallback TCP server port to capture (default: 5555). Can be repeated.",
    )
    parser.add_argument(
        "--process",
        dest="process_hint",
        help="Optional process name substring when auto-detecting the open Dofus instance.",
    )
    parser.add_argument(
        "--no-process-detect",
        action="store_true",
        help="Skip looking up the running Dofus process and capture directly by --port / --filter.",
    )
    parser.add_argument(
        "--filter",
        dest="bpf_filter",
        help="Explicit BPF capture filter override (e.g. 'tcp port 5555').",
    )
    parser.add_argument(
        "--pcap",
        help="Read packets from an offline .pcap/.pcapng file instead of live capture.",
    )
    parser.add_argument(
        "--decode",
        action="store_true",
        help="Decode inner message payloads using the build's .proto files (no protoc required).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit newline-delimited JSON (JSONL) instead of formatted text.",
    )
    parser.add_argument(
        "--full-names",
        action="store_true",
        help="Display full protobuf package names instead of short message names.",
    )
    parser.add_argument(
        "--no-obf",
        action="store_true",
        help="Hide the original obfuscated key next to the readable packet name.",
    )
    parser.add_argument(
        "--hex",
        action="store_true",
        help="Show a hex preview of each message payload.",
    )
    parser.add_argument(
        "--hide-unknown",
        action="store_true",
        help="Hide frames whose type URL is not present in type-urls.json.",
    )
    parser.add_argument(
        "--direction",
        choices=("both", "c2s", "s2c"),
        default="both",
        help="Only show traffic in the specified direction (default: both).",
    )
    parser.add_argument(
        "--include",
        help="Only show packets whose name matches this regex (case-insensitive).",
    )
    parser.add_argument(
        "--exclude",
        help="Hide packets whose name matches this regex (case-insensitive).",
    )
    parser.add_argument(
        "--auto-layout",
        action="store_true",
        help="Auto-detect frame length prefix layout per stream instead of assuming varint.",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colors in terminal output.",
    )
    parser.add_argument(
        "--ui",
        "--gui",
        action="store_true",
        dest="ui",
        help="Launch the interactive browser-based packet inspector UI (automatically enables --decode).",
    )
    parser.add_argument(
        "--ui-host",
        default="127.0.0.1",
        help="Host interface to bind the web UI server to (default: 127.0.0.1).",
    )
    parser.add_argument(
        "--ui-port",
        type=int,
        default=8765,
        help="Preferred port for the web UI server (default: 8765; auto-picks next free port if busy).",
    )
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Do not automatically open the browser when using --ui.",
    )
    parser.add_argument(
        "--max-packets",
        type=int,
        default=5000,
        help="Maximum number of packets kept in memory for the web UI (default: 5000).",
    )
    parser.add_argument(
        "--list-interfaces",
        action="store_true",
        help="List network interfaces available for capture and exit.",
    )
    parser.add_argument(
        "--list-builds",
        action="store_true",
        help="List protocol builds available in this repository and exit.",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    repo_root = default_repo_root()
    if args.list_builds:
        for b in discover_builds(repo_root):
            print(b)
        return 0
    if args.list_interfaces:
        return _list_interfaces()

    try:
        active_map, all_maps = load_build_map(args.build, repo_root=repo_root)
    except (FileNotFoundError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    ports = args.ports if args.ports else [5555]
    include_re = re.compile(args.include, re.IGNORECASE) if args.include else None
    exclude_re = re.compile(args.exclude, re.IGNORECASE) if args.exclude else None
    use_color = (not args.no_color) and sys.stdout.isatty()

    connections: List[DofusConnection] = []
    chosen_iface = args.iface

    if not args.pcap and not args.no_process_detect and not args.bpf_filter:
        connections = detect_dofus_connections(args.process_hint)
        if connections:
            print(
                f"[*] Detected {len(connections)} active Dofus TCP connection(s):",
                file=sys.stderr,
            )
            for c in connections:
                print(
                    f"    PID {c.pid} ({c.process_name}): "
                    f"{c.local_ip}:{c.local_port} -> {c.remote_ip}:{c.remote_port}",
                    file=sys.stderr,
                )
            if not chosen_iface:
                chosen_iface = pick_interface_for_ip(connections[0].local_ip)
        else:
            print(
                f"[!] No running Dofus TCP connection auto-detected; "
                f"listening on fallback port(s): {', '.join(map(str, ports))}",
                file=sys.stderr,
            )

    try:
        from scapy.all import PcapReader, sniff  # type: ignore
    except ImportError:
        print(
            "Error: scapy is required for packet capture / pcap reading.\n"
            "Install it with:\n"
            "  pip install -r packet_reader/requirements.txt",
            file=sys.stderr,
        )
        return 1

    ui_server = None
    on_packet_cb = None
    if args.ui:
        from .web_ui import PacketStore, WebUIServer

        store = PacketStore(max_packets=args.max_packets)
        bpf_preview = args.bpf_filter or build_bpf_filter(connections, ports)
        store.update_meta(
            status="running",
            mode="pcap" if args.pcap else "live",
            build=active_map.build,
            interface=chosen_iface or "default",
            filter=str(args.pcap) if args.pcap else bpf_preview,
            connections=[
                f"{c.process_name} (PID {c.pid}): {c.local_ip}:{c.local_port}->{c.remote_ip}:{c.remote_port}"
                for c in connections
            ],
        )
        ui_server = WebUIServer(store, host=args.ui_host, port=args.ui_port)
        url = ui_server.start(open_browser=(not args.no_browser))
        print(f"[*] Packet Inspector UI running at {url}", file=sys.stderr, flush=True)
        on_packet_cb = store.add

    decode_payload = args.decode or args.ui
    reader = PacketReader(
        active_map=active_map,
        all_maps=all_maps,
        auto_build=(args.build == "auto"),
        decode_payload=decode_payload,
        json_output=args.json,
        full_names=args.full_names,
        show_obf=(not args.no_obf),
        show_hex=args.hex,
        show_unknown=(not args.hide_unknown),
        direction_filter=args.direction,
        include_pattern=include_re,
        exclude_pattern=exclude_re,
        use_color=use_color,
        auto_layout=args.auto_layout,
        server_ports=set(ports),
        known_connections=connections,
        on_packet=on_packet_cb,
        include_raw_hex=args.ui,
        quiet=(args.ui and not args.json),
    )

    print(
        f"[*] Loaded build {active_map.build} ({len(active_map)} mapped types).",
        file=sys.stderr,
        flush=True,
    )

    if args.pcap:
        pcap_path = Path(args.pcap)
        if not pcap_path.is_file():
            print(f"Error: pcap file not found: {pcap_path}", file=sys.stderr)
            if ui_server is not None:
                ui_server.stop()
            return 1
        print(f"[*] Reading {pcap_path} ...", file=sys.stderr, flush=True)
        with PcapReader(str(pcap_path)) as pcap:
            for scapy_pkt in pcap:
                parsed = _extract_ip_tcp(scapy_pkt)
                if parsed is not None:
                    reader.handle_tcp_segment(*parsed)
        print(f"[*] Done. Emitted {reader.packet_count} packet(s).", file=sys.stderr)
        if ui_server is not None:
            ui_server.store.update_meta(status="done", build=reader.active_map.build)
            print(
                f"[*] UI ready at {ui_server.url} (press Ctrl+C to exit)...",
                file=sys.stderr,
                flush=True,
            )
            try:
                while True:
                    time.sleep(0.5)
            except KeyboardInterrupt:
                print("\n[*] Stopping UI server.", file=sys.stderr)
            finally:
                ui_server.stop()
        return 0

    bpf = args.bpf_filter or build_bpf_filter(connections, ports)
    iface_msg = chosen_iface if chosen_iface else "default"
    print(
        f"[*] Capturing on interface={iface_msg!r} filter={bpf!r} (Ctrl+C to stop)...",
        file=sys.stderr,
        flush=True,
    )

    def _on_packet(scapy_pkt: Any) -> None:
        parsed = _extract_ip_tcp(scapy_pkt)
        if parsed is not None:
            reader.handle_tcp_segment(*parsed)

    try:
        sniff(
            iface=chosen_iface,
            filter=bpf,
            prn=_on_packet,
            store=False,
        )
    except KeyboardInterrupt:
        print(f"\n[*] Stopped. Emitted {reader.packet_count} packet(s).", file=sys.stderr)
    except PermissionError:
        print(
            "Error: Permission denied opening capture interface.\n"
            "  - Linux: run with sudo or grant cap_net_raw/cap_net_admin.\n"
            "  - macOS: run with sudo or join the access_bpf group.\n"
            "  - Windows: install Npcap (WinPcap API-compatible mode) and try an Administrator shell.",
            file=sys.stderr,
        )
        return 1
    except OSError as exc:
        print(f"Error starting capture: {exc}", file=sys.stderr)
        return 1
    finally:
        if ui_server is not None:
            ui_server.stop()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
