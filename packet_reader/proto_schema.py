"""Lightweight pure-Python proto3 schema loader for decoding Dofus payloads."""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import proto_wire
from .type_map import BuildTypeMap

_PACKAGE_RE = re.compile(r"^package\s+([A-Za-z0-9_.]+)\s*;\s*$")
_MESSAGE_RE = re.compile(r"^message\s+([A-Za-z0-9_]+)\s*\{\s*$")
_ENUM_RE = re.compile(r"^enum\s+([A-Za-z0-9_]+)\s*\{\s*$")
_ONEOF_RE = re.compile(r"^oneof\s+([A-Za-z0-9_]+)\s*\{\s*$")
_ENUM_VAL_RE = re.compile(r"^([A-Za-z0-9_]+)\s*=\s*(-?\d+)\s*;\s*$")
_MAP_RE = re.compile(
    r"^map<\s*([A-Za-z0-9_.]+)\s*,\s*([A-Za-z0-9_.]+)\s*>\s+([A-Za-z0-9_]+)\s*=\s*(\d+)\s*;\s*$"
)
_FIELD_RE = re.compile(
    r"^(repeated\s+|optional\s+)?([A-Za-z0-9_.]+)\s+([A-Za-z0-9_]+)\s*=\s*(\d+)\s*;\s*$"
)

SCALAR_TYPES = {
    "bool",
    "bytes",
    "double",
    "fixed32",
    "fixed64",
    "float",
    "int32",
    "int64",
    "sfixed32",
    "sfixed64",
    "sint32",
    "sint64",
    "string",
    "uint32",
    "uint64",
}

VARINT_SCALARS = {"bool", "int32", "int64", "uint32", "uint64", "sint32", "sint64"}
FIXED32_SCALARS = {"fixed32", "sfixed32", "float"}
FIXED64_SCALARS = {"fixed64", "sfixed64", "double"}


@dataclass
class FieldDef:
    number: int
    name: str
    type_name: str
    repeated: bool = False
    optional: bool = False
    is_map: bool = False
    map_key_type: str = ""
    map_value_type: str = ""


@dataclass
class MessageDef:
    full_name: str
    fields: Dict[int, FieldDef] = field(default_factory=dict)


class ProtoSchema:
    """In-memory index of proto3 messages and enums parsed from a build folder."""

    def __init__(self, build_dir: Path, type_map: Optional[BuildTypeMap] = None) -> None:
        self.build_dir = build_dir
        self.type_map = type_map
        self.messages: Dict[str, MessageDef] = {}
        self.enums: Dict[str, Dict[int, str]] = {}
        self._load_all()

    def _load_all(self) -> None:
        for proto_path in sorted(self.build_dir.rglob("*.proto")):
            self._parse_file(proto_path)

    def _parse_file(self, path: Path) -> None:
        text = path.read_text(encoding="utf-8")
        package = ""
        stack: List[Tuple[str, str]] = []  # (kind, full_name)

        def qualify(name: str) -> str:
            if stack:
                return f"{stack[-1][1]}.{name}"
            if package:
                return f"{package}.{name}"
            return name

        def current_message() -> Optional[MessageDef]:
            for kind, full in reversed(stack):
                if kind == "message":
                    return self.messages[full]
            return None

        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("//"):
                continue

            if line == "}":
                if stack:
                    stack.pop()
                continue

            m = _PACKAGE_RE.match(line)
            if m:
                package = m.group(1)
                continue

            m = _MESSAGE_RE.match(line)
            if m:
                full = qualify(m.group(1))
                self.messages.setdefault(full, MessageDef(full_name=full))
                stack.append(("message", full))
                continue

            m = _ENUM_RE.match(line)
            if m:
                full = qualify(m.group(1))
                self.enums.setdefault(full, {})
                stack.append(("enum", full))
                continue

            m = _ONEOF_RE.match(line)
            if m:
                stack.append(("oneof", m.group(1)))
                continue

            if not stack:
                continue

            top_kind, top_name = stack[-1]
            if top_kind == "enum":
                m = _ENUM_VAL_RE.match(line)
                if m:
                    self.enums[top_name][int(m.group(2))] = m.group(1)
                continue

            msg = current_message()
            if msg is None:
                continue

            m = _MAP_RE.match(line)
            if m:
                ktype = m.group(1).lstrip(".")
                vtype = m.group(2).lstrip(".")
                name = m.group(3)
                num = int(m.group(4))
                msg.fields[num] = FieldDef(
                    number=num,
                    name=name,
                    type_name=f"map<{ktype},{vtype}>",
                    is_map=True,
                    map_key_type=ktype,
                    map_value_type=vtype,
                )
                continue

            m = _FIELD_RE.match(line)
            if m:
                mod = (m.group(1) or "").strip()
                tname = m.group(2).lstrip(".")
                name = m.group(3)
                num = int(m.group(4))
                msg.fields[num] = FieldDef(
                    number=num,
                    name=name,
                    type_name=tname,
                    repeated=(mod == "repeated"),
                    optional=(mod == "optional"),
                )

    def _decode_scalar(self, tname: str, wire_type: int, raw: Any) -> Any:
        if tname == "bool":
            return bool(raw)
        if tname == "int32":
            return proto_wire.decode_int32(raw)
        if tname == "int64":
            return proto_wire.decode_int64(raw)
        if tname in ("uint32", "uint64"):
            return raw
        if tname in ("sint32", "sint64"):
            return proto_wire.decode_zigzag(raw)
        if tname == "float" and wire_type == proto_wire.WIRE_32BIT:
            return struct.unpack("<f", raw)[0]
        if tname == "double" and wire_type == proto_wire.WIRE_64BIT:
            return struct.unpack("<d", raw)[0]
        if tname == "fixed32" and wire_type == proto_wire.WIRE_32BIT:
            return struct.unpack("<I", raw)[0]
        if tname == "sfixed32" and wire_type == proto_wire.WIRE_32BIT:
            return struct.unpack("<i", raw)[0]
        if tname == "fixed64" and wire_type == proto_wire.WIRE_64BIT:
            return struct.unpack("<Q", raw)[0]
        if tname == "sfixed64" and wire_type == proto_wire.WIRE_64BIT:
            return struct.unpack("<q", raw)[0]
        if tname == "string" and wire_type == proto_wire.WIRE_LEN:
            return raw.decode("utf-8", errors="replace")
        if tname == "bytes" and wire_type == proto_wire.WIRE_LEN:
            return raw.hex()
        return proto_wire.decode_raw_value_generic(wire_type, raw)

    def _decode_packed(self, tname: str, raw: bytes) -> List[Any]:
        values: List[Any] = []
        pos = 0
        end = len(raw)
        if tname in VARINT_SCALARS or tname in self.enums:
            while pos < end:
                val, pos = proto_wire.read_varint(raw, pos)
                if tname in self.enums:
                    signed = proto_wire.decode_int32(val)
                    values.append(self.enums[tname].get(signed, signed))
                else:
                    values.append(
                        self._decode_scalar(tname, proto_wire.WIRE_VARINT, val)
                    )
        elif tname in FIXED32_SCALARS:
            while pos + 4 <= end:
                values.append(
                    self._decode_scalar(
                        tname, proto_wire.WIRE_32BIT, raw[pos : pos + 4]
                    )
                )
                pos += 4
        elif tname in FIXED64_SCALARS:
            while pos + 8 <= end:
                values.append(
                    self._decode_scalar(
                        tname, proto_wire.WIRE_64BIT, raw[pos : pos + 8]
                    )
                )
                pos += 8
        return values

    def _decode_any(self, raw: bytes, depth: int) -> Dict[str, Any]:
        type_url, value = proto_wire.parse_any(raw)
        resolved = self.type_map.resolve(type_url) if self.type_map else None
        if resolved is not None:
            return {
                "@type": resolved.short_name,
                "value": self.decode_message(resolved.full_name, value, depth + 1),
            }
        return {"@type": type_url, "value": proto_wire.decode_generic(value)}

    def _decode_value(
        self, tname: str, wire_type: int, raw: Any, depth: int
    ) -> Any:
        if tname in SCALAR_TYPES:
            return self._decode_scalar(tname, wire_type, raw)
        if tname in self.enums and wire_type == proto_wire.WIRE_VARINT:
            signed = proto_wire.decode_int32(raw)
            return self.enums[tname].get(signed, signed)
        if tname == "google.protobuf.Any" and wire_type == proto_wire.WIRE_LEN:
            return self._decode_any(raw, depth)
        if tname in self.messages and wire_type == proto_wire.WIRE_LEN:
            return self.decode_message(tname, raw, depth + 1)
        return proto_wire.decode_raw_value_generic(wire_type, raw)

    def decode_message(
        self, full_name: str, buf: bytes, depth: int = 0
    ) -> Dict[str, Any]:
        """Decode protobuf bytes using the schema for ``full_name``."""
        if not buf:
            return {}
        if depth > 16:
            return {"_truncated": f"{len(buf)}B"}
        msg_def = self.messages.get(full_name)
        if msg_def is None:
            return proto_wire.decode_generic(buf)

        out: Dict[str, Any] = {}
        try:
            fields = proto_wire.parse_fields(buf)
        except proto_wire.WireDecodeError as exc:
            return {"_error": str(exc), "_hex": buf[:64].hex()}

        for fnum, wtype, raw in fields:
            fdef = msg_def.fields.get(fnum)
            if fdef is None:
                key = f"field_{fnum}"
                val = proto_wire.decode_raw_value_generic(wtype, raw)
                if key in out:
                    if not isinstance(out[key], list):
                        out[key] = [out[key]]
                    out[key].append(val)
                else:
                    out[key] = val
                continue

            if fdef.is_map and wtype == proto_wire.WIRE_LEN:
                entry_map = out.setdefault(fdef.name, {})
                k: Any = None
                v: Any = None
                try:
                    for efn, ewt, eraw in proto_wire.parse_fields(raw):
                        if efn == 1:
                            k = str(
                                self._decode_value(
                                    fdef.map_key_type, ewt, eraw, depth + 1
                                )
                            )
                        elif efn == 2:
                            v = self._decode_value(
                                fdef.map_value_type, ewt, eraw, depth + 1
                            )
                except proto_wire.WireDecodeError:
                    v = raw.hex()
                if k is None:
                    k = ""
                entry_map[k] = v
                continue

            if (
                fdef.repeated
                and wtype == proto_wire.WIRE_LEN
                and (
                    fdef.type_name in VARINT_SCALARS
                    or fdef.type_name in FIXED32_SCALARS
                    or fdef.type_name in FIXED64_SCALARS
                    or fdef.type_name in self.enums
                )
            ):
                lst = out.setdefault(fdef.name, [])
                lst.extend(self._decode_packed(fdef.type_name, raw))
                continue

            val = self._decode_value(fdef.type_name, wtype, raw, depth)
            if fdef.repeated:
                out.setdefault(fdef.name, []).append(val)
            else:
                out[fdef.name] = val

        return out
