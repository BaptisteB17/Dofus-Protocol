"""TCP stream reassembly and Dofus 3 length-prefixed frame extraction."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from . import proto_wire

MAX_FRAME_SIZE = 1024 * 1024  # 1 MiB safety cap
MAX_BUFFER_SIZE = 2 * 1024 * 1024


@dataclass(frozen=True)
class FrameLayout:
    """Wire framing layout for a TCP stream direction."""

    kind: str = "varint"  # "varint", "u16be", "u32be"
    includes_self: bool = False
    lead_skip: int = 0

    def label(self) -> str:
        return f"{self.kind} includes_self={self.includes_self} lead_skip={self.lead_skip}"


DEFAULT_LAYOUT = FrameLayout("varint", False, 0)

CANDIDATE_LAYOUTS: Tuple[FrameLayout, ...] = (
    FrameLayout("varint", False, 0),
    FrameLayout("varint", False, 1),
    FrameLayout("u16be", False, 0),
    FrameLayout("u16be", False, 1),
    FrameLayout("u16be", True, 0),
    FrameLayout("u32be", False, 0),
    FrameLayout("u32be", False, 1),
)


def _read_header(buf: bytes, offset: int, layout: FrameLayout) -> Optional[Tuple[int, int]]:
    """Return ``(body_start, body_len)``, ``None`` if need more bytes, or ``(-1, -1)`` if invalid."""
    n = len(buf)
    if layout.kind == "varint":
        try:
            length, body_start = proto_wire.read_varint(buf, offset)
        except proto_wire.WireDecodeError as exc:
            if "Truncated" in str(exc):
                return None
            return (-1, -1)
        header_len = body_start - offset
    elif layout.kind == "u16be":
        if offset + 2 > n:
            return None
        length = struct.unpack_from(">H", buf, offset)[0]
        header_len = 2
        body_start = offset + 2
    elif layout.kind == "u32be":
        if offset + 4 > n:
            return None
        length = struct.unpack_from(">I", buf, offset)[0]
        header_len = 4
        body_start = offset + 4
    else:
        return (-1, -1)

    if layout.includes_self:
        length -= header_len
    if length < 0 or length > MAX_FRAME_SIZE:
        return (-1, -1)
    if layout.lead_skip:
        body_start += layout.lead_skip
        length -= layout.lead_skip
        if length < 0:
            return (-1, -1)
    return (body_start, length)


def score_layout(buf: bytes, layout: FrameLayout, max_frames: int = 12) -> int:
    """Count consecutive valid Dofus frames decodable from ``buf`` under ``layout``."""
    offset = 0
    n = len(buf)
    count = 0
    while count < max_frames and offset < n:
        hdr = _read_header(buf, offset, layout)
        if hdr is None:
            break
        body_start, body_len = hdr
        if body_start < 0 or body_len < 6:
            break
        body_end = body_start + body_len
        if body_end > n:
            break
        body = buf[body_start:body_end]
        if proto_wire.unwrap_dofus_frame(body) is None:
            break
        count += 1
        offset = body_end
    return count


def detect_layout(buf: bytes, min_frames: int = 3) -> Optional[FrameLayout]:
    """Return the highest-scoring candidate layout meeting ``min_frames``."""
    best_layout: Optional[FrameLayout] = None
    best_score = 0
    for layout in CANDIDATE_LAYOUTS:
        score = score_layout(buf, layout)
        if score > best_score:
            best_score = score
            best_layout = layout
    if best_layout is not None and best_score >= min_frames:
        return best_layout
    return None


class StreamFramer:
    """Buffers bytes for one TCP direction and yields unwrapped Dofus frames."""

    def __init__(
        self,
        layout: Optional[FrameLayout] = None,
        auto_detect_layout: bool = False,
    ) -> None:
        self.layout: FrameLayout = layout or DEFAULT_LAYOUT
        self.auto_detect_layout = auto_detect_layout
        self._buf = bytearray()
        self.synced: bool = False
        self.layout_locked: bool = not auto_detect_layout

    def reset_sync(self) -> None:
        self._buf.clear()
        self.synced = False

    def _try_resync(self) -> Optional[int]:
        """Search ``self._buf`` for the start offset of a valid Dofus frame."""
        buf = bytes(self._buf)
        n = len(buf)

        # Fast path: look for known type URL marker for game packets first.
        search_from = 0
        marker = b"type.ankama.com/"
        while True:
            hit = buf.find(marker, search_from)
            if hit == -1:
                break
            # The frame header usually sits 4..16 bytes before "type.ankama.com/".
            lo = max(0, hit - 32)
            for start in range(lo, hit):
                hdr = _read_header(buf, start, self.layout)
                if hdr is None or hdr[0] < 0:
                    continue
                body_start, body_len = hdr
                if body_start > hit or body_len < 6:
                    continue
                body_end = body_start + body_len
                if body_end > n:
                    continue
                if proto_wire.unwrap_game_message(buf[body_start:body_end]) is not None:
                    return start
            search_from = hit + len(marker)

        # Fallback: linear scan for either GameMessage or LoginMessage.
        for start in range(n):
            hdr = _read_header(buf, start, self.layout)
            if hdr is None or hdr[0] < 0:
                continue
            body_start, body_len = hdr
            if body_len < 4:
                continue
            body_end = body_start + body_len
            if body_end > n:
                continue
            if proto_wire.unwrap_dofus_frame(buf[body_start:body_end]) is not None:
                return start
        return None

    def feed(self, data: bytes) -> List[Tuple[bytes, proto_wire.UnwrappedPacket]]:
        """Append ``data`` and return all complete ``(raw_frame, unwrapped)`` pairs."""
        if not data:
            return []
        self._buf.extend(data)
        if len(self._buf) > MAX_BUFFER_SIZE:
            # Drop stale leading bytes so we never grow unboundedly.
            del self._buf[: len(self._buf) - (MAX_BUFFER_SIZE // 2)]
            self.synced = False

        if not self.layout_locked:
            detected = detect_layout(bytes(self._buf))
            if detected is not None:
                self.layout = detected
                self.layout_locked = True
            elif len(self._buf) > 4096:
                self.layout = DEFAULT_LAYOUT
                self.layout_locked = True
            else:
                return []

        results: List[Tuple[bytes, proto_wire.UnwrappedPacket]] = []
        while self._buf:
            hdr = _read_header(self._buf, 0, self.layout)
            if hdr is None:
                break
            body_start, body_len = hdr
            if body_start < 0 or body_len == 0:
                if self.synced:
                    self.synced = False
                resync_at = self._try_resync()
                if resync_at is not None:
                    del self._buf[:resync_at]
                    self.synced = True
                    continue
                # Discard one byte if invalid and buffer is getting large.
                if body_start < 0:
                    del self._buf[:1]
                    continue
                del self._buf[: max(1, body_start)]
                continue

            body_end = body_start + body_len
            if body_end > len(self._buf):
                # If not yet synced and the candidate length is suspiciously large,
                # check whether a valid frame starts later inside what we already have.
                if not self.synced and len(self._buf) >= 24:
                    resync_at = self._try_resync()
                    if resync_at is not None and resync_at > 0:
                        del self._buf[:resync_at]
                        self.synced = True
                        continue
                break

            body = bytes(self._buf[body_start:body_end])
            pkt = proto_wire.unwrap_dofus_frame(body)
            if pkt is not None:
                del self._buf[:body_end]
                self.synced = True
                results.append((body, pkt))
            else:
                if self.synced:
                    self.synced = False
                resync_at = self._try_resync()
                if resync_at is not None and resync_at > 0:
                    del self._buf[:resync_at]
                    self.synced = True
                    continue
                del self._buf[:1]

        return results


def _seq_diff(a: int, b: int) -> int:
    """Signed 32-bit TCP sequence delta (a - b)."""
    return ((a - b + (1 << 31)) & 0xFFFFFFFF) - (1 << 31)


class TcpStreamReassembler:
    """Sequence-aware TCP byte-stream reassembler for one direction of a flow."""

    def __init__(
        self,
        max_ooo_segments: int = 32,
        auto_detect_layout: bool = False,
    ) -> None:
        self.next_seq: Optional[int] = None
        self._ooo: Dict[int, bytes] = {}
        self.max_ooo_segments = max_ooo_segments
        self.framer = StreamFramer(auto_detect_layout=auto_detect_layout)

    def feed_segment(
        self, seq: int, payload: bytes
    ) -> List[Tuple[bytes, proto_wire.UnwrappedPacket]]:
        if not payload:
            return []
        seq &= 0xFFFFFFFF

        if self.next_seq is None:
            self.next_seq = (seq + len(payload)) & 0xFFFFFFFF
            return self.framer.feed(payload)

        diff = _seq_diff(seq, self.next_seq)
        if diff < 0:
            # Retransmission or partial overlap.
            overlap = -diff
            if overlap >= len(payload):
                return []
            payload = payload[overlap:]
            seq = self.next_seq
            diff = 0

        if diff == 0:
            chunks = [payload]
            self.next_seq = (seq + len(payload)) & 0xFFFFFFFF
            # Drain any contiguous out-of-order segments.
            while self._ooo:
                ready_seq = None
                for buffered_seq in list(self._ooo.keys()):
                    d = _seq_diff(buffered_seq, self.next_seq)
                    if d <= 0:
                        ready_seq = buffered_seq
                        break
                if ready_seq is None:
                    break
                buf_data = self._ooo.pop(ready_seq)
                d = _seq_diff(ready_seq, self.next_seq)
                if -d < len(buf_data):
                    trimmed = buf_data[-d:]
                    chunks.append(trimmed)
                    self.next_seq = (self.next_seq + len(trimmed)) & 0xFFFFFFFF
            return self.framer.feed(b"".join(chunks))

        # Out-of-order future segment.
        existing = self._ooo.get(seq)
        if existing is None or len(payload) > len(existing):
            self._ooo[seq] = payload

        if len(self._ooo) >= self.max_ooo_segments:
            # Gap likely lost permanently; jump to earliest buffered segment and resync.
            earliest = min(self._ooo.keys(), key=lambda s: _seq_diff(s, self.next_seq or 0))
            data = self._ooo.pop(earliest)
            self.next_seq = (earliest + len(data)) & 0xFFFFFFFF
            self.framer.reset_sync()
            return self.framer.feed(data)

        return []
