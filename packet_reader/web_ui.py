"""Localhost web UI server (stdlib only) with SSE streaming for live packet inspection."""

from __future__ import annotations

import json
import queue
import socket
import threading
import time
import webbrowser
from collections import Counter, deque
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

UI_DIR = Path(__file__).resolve().parent / "ui"


class PacketStore:
    """Thread-safe bounded ring buffer with live statistics and SSE fan-out."""

    def __init__(self, max_packets: int = 5000) -> None:
        self.max_packets = max(100, max_packets)
        self._lock = threading.Lock()
        self._next_id = 1
        self._packets: Deque[Dict[str, Any]] = deque(maxlen=self.max_packets)
        self._by_id: Dict[int, Dict[str, Any]] = {}
        self._subscribers: List[queue.Queue[Tuple[str, Any]]] = []
        self._total_seen = 0
        self._total_bytes = 0
        self._c2s_count = 0
        self._s2c_count = 0
        self._unknown_count = 0
        self._kind_counts: Counter[str] = Counter()
        self._type_counts: Counter[str] = Counter()
        self._recent_timestamps: Deque[float] = deque()
        self._started_at = time.time()
        self._meta: Dict[str, Any] = {
            "status": "starting",
            "mode": "live",
            "build": "",
            "interface": "",
            "filter": "",
            "connections": [],
            "message": "",
        }

    def update_meta(self, **kwargs: Any) -> None:
        with self._lock:
            self._meta.update(kwargs)
            meta_copy = dict(self._meta)
        self._broadcast("meta", meta_copy)

    def _stats_unlocked(self) -> Dict[str, Any]:
        now = time.time()
        cutoff = now - 5.0
        while self._recent_timestamps and self._recent_timestamps[0] < cutoff:
            self._recent_timestamps.popleft()
        window = min(5.0, max(0.5, now - self._started_at))
        rate = len(self._recent_timestamps) / window
        top_types = [
            {"name": name, "count": count}
            for name, count in self._type_counts.most_common(12)
        ]
        return {
            "total": self._total_seen,
            "buffered": len(self._packets),
            "max_packets": self.max_packets,
            "bytes": self._total_bytes,
            "c2s": self._c2s_count,
            "s2c": self._s2c_count,
            "unknown": self._unknown_count,
            "req": self._kind_counts.get("REQ", 0),
            "rsp": self._kind_counts.get("RSP", 0),
            "evt": self._kind_counts.get("EVT", 0),
            "rate": round(rate, 1),
            "top_types": top_types,
            "uptime_sec": round(now - self._started_at, 1),
        }

    @staticmethod
    def _summary_record(full_rec: Dict[str, Any]) -> Dict[str, Any]:
        """Strip heavy raw hex dumps from SSE list broadcasts; fetched on demand via /api/packets/<id>."""
        return {
            k: v
            for k, v in full_rec.items()
            if k not in ("payload_hex", "frame_hex")
        }

    def add(self, record: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            pkt_id = self._next_id
            self._next_id += 1
            entry = dict(record)
            entry["id"] = pkt_id

            if len(self._packets) == self.max_packets:
                evicted = self._packets[0]
                self._by_id.pop(evicted["id"], None)

            self._packets.append(entry)
            self._by_id[pkt_id] = entry

            self._total_seen += 1
            self._total_bytes += int(entry.get("size", 0))
            if entry.get("direction") == "C->S":
                self._c2s_count += 1
            else:
                self._s2c_count += 1
            if not entry.get("known", True):
                self._unknown_count += 1
            kind = str(entry.get("kind", ""))
            if kind:
                self._kind_counts[kind] += 1
            name = str(entry.get("name", ""))
            if name:
                self._type_counts[name] += 1
            self._recent_timestamps.append(time.time())

            summary = self._summary_record(entry)
            stats = self._stats_unlocked()
            if entry.get("build"):
                self._meta["build"] = entry["build"]

        self._broadcast("packet", summary)
        # Emit stats periodically or on first packets so UI stays crisp with minimal overhead.
        if pkt_id <= 10 or pkt_id % 10 == 0:
            self._broadcast("stats", stats)
        return entry

    def get_packet(self, pkt_id: int) -> Optional[Dict[str, Any]]:
        with self._lock:
            rec = self._by_id.get(pkt_id)
            return dict(rec) if rec is not None else None

    def get_packets(self, after_id: int = 0, limit: Optional[int] = None) -> Dict[str, Any]:
        with self._lock:
            items = [
                self._summary_record(p)
                for p in self._packets
                if p["id"] > after_id
            ]
            if limit is not None and limit > 0:
                items = items[-limit:]
            return {
                "packets": items,
                "stats": self._stats_unlocked(),
                "meta": dict(self._meta),
            }

    def get_info(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "meta": dict(self._meta),
                "stats": self._stats_unlocked(),
            }

    def export_packets(self, include_hex: bool = False) -> List[Dict[str, Any]]:
        with self._lock:
            if include_hex:
                return [dict(p) for p in self._packets]
            return [self._summary_record(p) for p in self._packets]

    def clear(self) -> None:
        with self._lock:
            self._packets.clear()
            self._by_id.clear()
            self._total_seen = 0
            self._total_bytes = 0
            self._c2s_count = 0
            self._s2c_count = 0
            self._unknown_count = 0
            self._kind_counts.clear()
            self._type_counts.clear()
            self._recent_timestamps.clear()
            self._started_at = time.time()
            stats = self._stats_unlocked()
        self._broadcast("clear", {"stats": stats})

    def subscribe(self) -> queue.Queue[Tuple[str, Any]]:
        q: queue.Queue[Tuple[str, Any]] = queue.Queue(maxsize=2000)
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue[Tuple[str, Any]]) -> None:
        with self._lock:
            try:
                self._subscribers.remove(q)
            except ValueError:
                pass

    def _broadcast(self, event: str, payload: Any) -> None:
        with self._lock:
            subs = list(self._subscribers)
        for q in subs:
            try:
                q.put_nowait((event, payload))
            except queue.Full:
                # Drop oldest event for slow consumers so capture never blocks.
                try:
                    q.get_nowait()
                    q.put_nowait((event, payload))
                except (queue.Empty, queue.Full):
                    pass


def _make_handler(store: PacketStore, html_path: Path):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return  # Keep terminal output quiet.

        def _send_json(self, obj: Any, status: int = 200, extra_headers: Optional[Dict[str, str]] = None) -> None:
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _send_html(self) -> None:
            try:
                body = html_path.read_bytes()
            except OSError:
                self.send_error(HTTPStatus.NOT_FOUND, "UI file missing")
                return
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _handle_sse(self) -> None:
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()

            q = store.subscribe()
            try:
                # Send immediate initial info snapshot.
                init_payload = json.dumps(store.get_info(), ensure_ascii=False)
                self.wfile.write(f"event: info\ndata: {init_payload}\n\n".encode("utf-8"))
                self.wfile.flush()

                last_stats_sent = time.time()
                while True:
                    try:
                        event, payload = q.get(timeout=0.5)
                    except queue.Empty:
                        now = time.time()
                        if now - last_stats_sent >= 2.0:
                            last_stats_sent = now
                            stats_json = json.dumps(store.get_info()["stats"], ensure_ascii=False)
                            self.wfile.write(f"event: stats\ndata: {stats_json}\n\n".encode("utf-8"))
                        else:
                            self.wfile.write(b": ping\n\n")
                        self.wfile.flush()
                        continue

                    if event == "packet":
                        # Drain any immediately queued packets into a single batch for smoother UI updates.
                        batch = [payload]
                        other_events: List[Tuple[str, Any]] = []
                        while len(batch) < 100:
                            try:
                                ev2, p2 = q.get_nowait()
                            except queue.Empty:
                                break
                            if ev2 == "packet":
                                batch.append(p2)
                            else:
                                other_events.append((ev2, p2))
                        data = json.dumps(batch, ensure_ascii=False)
                        self.wfile.write(f"event: packets\ndata: {data}\n\n".encode("utf-8"))
                        for ev2, p2 in other_events:
                            d2 = json.dumps(p2, ensure_ascii=False)
                            self.wfile.write(f"event: {ev2}\ndata: {d2}\n\n".encode("utf-8"))
                        self.wfile.flush()
                    else:
                        data = json.dumps(payload, ensure_ascii=False)
                        self.wfile.write(f"event: {event}\ndata: {data}\n\n".encode("utf-8"))
                        self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                pass
            finally:
                store.unsubscribe(q)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if path in ("/", "/index.html"):
                self._send_html()
                return

            if path == "/api/info":
                self._send_json(store.get_info())
                return

            if path == "/api/packets":
                try:
                    after = int(qs.get("after", ["0"])[0])
                except ValueError:
                    after = 0
                limit_raw = qs.get("limit", [None])[0]
                limit: Optional[int] = None
                if limit_raw is not None:
                    try:
                        limit = int(limit_raw)
                    except ValueError:
                        limit = None
                self._send_json(store.get_packets(after_id=after, limit=limit))
                return

            if path.startswith("/api/packets/"):
                raw_id = path.rsplit("/", 1)[-1]
                try:
                    pkt_id = int(raw_id)
                except ValueError:
                    self._send_json({"error": "Invalid packet id"}, status=400)
                    return
                pkt = store.get_packet(pkt_id)
                if pkt is None:
                    self._send_json({"error": "Packet not found"}, status=404)
                    return
                self._send_json(pkt)
                return

            if path == "/api/events":
                self._handle_sse()
                return

            if path == "/api/export":
                fmt = (qs.get("format", ["json"])[0] or "json").lower()
                include_hex = qs.get("hex", ["0"])[0] in ("1", "true", "yes")
                records = store.export_packets(include_hex=include_hex)
                ts = time.strftime("%Y%m%d-%H%M%S")
                if fmt == "jsonl":
                    body = "\n".join(
                        json.dumps(r, ensure_ascii=False) for r in records
                    ).encode("utf-8")
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "application/x-ndjson; charset=utf-8")
                    self.send_header(
                        "Content-Disposition",
                        f'attachment; filename="dofus-packets-{ts}.jsonl"',
                    )
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self._send_json(
                    records,
                    extra_headers={
                        "Content-Disposition": f'attachment; filename="dofus-packets-{ts}.json"'
                    },
                )
                return

            self._send_json({"error": "Not found"}, status=404)

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            if parsed.path == "/api/clear":
                store.clear()
                self._send_json({"ok": True})
                return
            self._send_json({"error": "Not found"}, status=404)

    return Handler


class _QuietThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def handle_error(self, request: Any, client_address: Any) -> None:
        # Ignore abrupt disconnects from browser tabs / SSE reconnects.
        return


def _find_free_port(host: str, preferred: int) -> int:
    for port in ([preferred] + list(range(preferred + 1, preferred + 20)) + [0]):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind((host, port))
                return int(s.getsockname()[1])
            except OSError:
                continue
    return 0


class WebUIServer:
    """Manages the background HTTP/SSE server for the Dofus packet inspector UI."""

    def __init__(
        self,
        store: PacketStore,
        host: str = "127.0.0.1",
        port: int = 8765,
        html_path: Optional[Path] = None,
    ) -> None:
        self.store = store
        self.host = host
        self.port = _find_free_port(host, port)
        self.html_path = html_path or (UI_DIR / "index.html")
        handler = _make_handler(store, self.html_path)
        self._server = _QuietThreadingHTTPServer((self.host, self.port), handler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name="dofus-packet-ui",
            daemon=True,
        )

    @property
    def url(self) -> str:
        display_host = "127.0.0.1" if self.host == "0.0.0.0" else self.host
        return f"http://{display_host}:{self.port}/"

    def start(self, open_browser: bool = True) -> str:
        self._thread.start()
        if open_browser:
            threading.Timer(0.25, lambda: webbrowser.open(self.url)).start()
        return self.url

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
