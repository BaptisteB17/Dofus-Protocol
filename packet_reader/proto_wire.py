"""Minimal, zero-dependency protobuf wire-format decoder and Dofus envelope parser."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any, List, Optional, Tuple

WIRE_VARINT = 0
WIRE_64BIT = 1
WIRE_LEN = 2
WIRE_START_GROUP = 3
WIRE_END_GROUP = 4
WIRE_32BIT = 5

# LoginMessage oneof content field mappings from connection/message.proto.
LOGIN_REQUEST_NAMES = {
    2: "Ping",
    3: "IdentificationRequest",
    4: "SelectServerRequest",
    5: "ForceAccountRequest",
    6: "ReleaseAccountRequest",
    7: "FriendListRequest",
    8: "AcquaintanceServersRequest",
}

LOGIN_RESPONSE_NAMES = {
    2: "Pong",
    3: "IdentificationResponse",
    4: "SelectServerResponse",
    5: "ForceAccountResponse",
    6: "FriendListResponse",
    7: "AcquaintanceServersResponse",
}

LOGIN_EVENT_NAMES = {
    1: "UpdateServerEvent",
}

LOGIN_PKG = "com.ankama.dofus.server.connection.protocol"


class WireDecodeError(ValueError):
    """Raised when bytes cannot be parsed as valid protobuf wire data."""


def read_varint(buf: bytes, pos: int = 0) -> Tuple[int, int]:
    """Read an unsigned base-128 varint (up to 10 bytes / 64 bits)."""
    result = 0
    shift = 0
    length = len(buf)
    while True:
        if pos >= length:
            raise WireDecodeError("Truncated varint")
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            return result, pos
        shift += 7
        if shift >= 70:
            raise WireDecodeError("Varint exceeds 10 bytes")


def decode_int64(val: int) -> int:
    """Interpret an unsigned 64-bit varint as signed two's-complement int64."""
    val &= (1 << 64) - 1
    if val >= (1 << 63):
        return val - (1 << 64)
    return val


def decode_int32(val: int) -> int:
    """Interpret a varint as signed two's-complement int32."""
    val &= (1 << 32) - 1
    if val >= (1 << 31):
        return val - (1 << 32)
    return val


def decode_zigzag(val: int) -> int:
    return (val >> 1) ^ -(val & 1)


def parse_fields(buf: bytes) -> List[Tuple[int, int, Any]]:
    """Parse all wire fields in ``buf``.

    Returns a list of ``(field_number, wire_type, raw_value)`` tuples where:
    - ``WIRE_VARINT`` -> ``int`` (unsigned)
    - ``WIRE_64BIT`` -> ``bytes`` (8 bytes)
    - ``WIRE_LEN`` -> ``bytes``
    - ``WIRE_32BIT`` -> ``bytes`` (4 bytes)
    """
    fields: List[Tuple[int, int, Any]] = []
    pos = 0
    end = len(buf)
    while pos < end:
        tag, pos = read_varint(buf, pos)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if field_num == 0:
            raise WireDecodeError("Invalid field number 0")
        if wire_type == WIRE_VARINT:
            val, pos = read_varint(buf, pos)
            fields.append((field_num, wire_type, val))
        elif wire_type == WIRE_64BIT:
            if pos + 8 > end:
                raise WireDecodeError("Truncated 64-bit field")
            fields.append((field_num, wire_type, buf[pos : pos + 8]))
            pos += 8
        elif wire_type == WIRE_LEN:
            length, pos = read_varint(buf, pos)
            if pos + length > end:
                raise WireDecodeError("Truncated length-delimited field")
            fields.append((field_num, wire_type, buf[pos : pos + length]))
            pos += length
        elif wire_type == WIRE_32BIT:
            if pos + 4 > end:
                raise WireDecodeError("Truncated 32-bit field")
            fields.append((field_num, wire_type, buf[pos : pos + 4]))
            pos += 4
        else:
            raise WireDecodeError(f"Unsupported wire type {wire_type}")
    return fields


def parse_any(buf: bytes) -> Tuple[str, bytes]:
    """Decode a ``google.protobuf.Any`` message into ``(type_url, value_bytes)``."""
    type_url = ""
    value = b""
    for field_num, wire_type, raw in parse_fields(buf):
        if field_num == 1 and wire_type == WIRE_LEN:
            try:
                type_url = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise WireDecodeError("Invalid UTF-8 in Any.type_url") from exc
        elif field_num == 2 and wire_type == WIRE_LEN:
            value = raw
        else:
            raise WireDecodeError(
                f"Unexpected field ({field_num}, wire={wire_type}) in Any"
            )
    return type_url, value


@dataclass
class UnwrappedPacket:
    protocol: str  # "game" or "login"
    kind: str  # "REQ", "RSP", "EVT"
    uid: Optional[int]  # GameRequest/GameResponse uid
    uuid: Optional[str]  # Login Request/Response uuid
    type_url: str  # e.g. "type.ankama.com/bogp" or "" for login messages
    payload: bytes  # inner message bytes
    login_full_name: Optional[str] = None
    login_short_name: Optional[str] = None


def _is_valid_type_url(type_url: str) -> bool:
    if not type_url:
        return False
    if "/" not in type_url:
        return False
    # Typical Ankama type URLs are ASCII printable without whitespace/control chars.
    return all(33 <= ord(ch) <= 126 for ch in type_url)


def unwrap_game_message(buf: bytes) -> Optional[UnwrappedPacket]:
    """Try to parse ``buf`` as a Dofus 3 ``GameMessage`` envelope."""
    if not buf:
        return None
    try:
        top = parse_fields(buf)
    except WireDecodeError:
        return None
    if len(top) != 1:
        return None
    field_num, wire_type, inner_bytes = top[0]
    if wire_type != WIRE_LEN:
        return None
    if field_num == 1:
        kind = "RSP"
    elif field_num == 2:
        kind = "REQ"
    elif field_num == 3:
        kind = "EVT"
    else:
        return None

    try:
        inner = parse_fields(inner_bytes)
    except WireDecodeError:
        return None

    uid: Optional[int] = None
    any_bytes: Optional[bytes] = None
    if kind in ("REQ", "RSP"):
        for fnum, wtype, raw in inner:
            if fnum == 1 and wtype == WIRE_VARINT:
                uid = decode_int32(raw)
            elif fnum == 2 and wtype == WIRE_LEN:
                any_bytes = raw
            else:
                return None
    else:  # EVT
        for fnum, wtype, raw in inner:
            if fnum == 1 and wtype == WIRE_LEN:
                any_bytes = raw
            else:
                return None

    if any_bytes is None:
        return None
    try:
        type_url, payload = parse_any(any_bytes)
    except WireDecodeError:
        return None
    if not _is_valid_type_url(type_url):
        return None
    # Verify payload itself is valid protobuf wire format (empty payload is valid).
    if payload:
        try:
            parse_fields(payload)
        except WireDecodeError:
            return None

    return UnwrappedPacket(
        protocol="game",
        kind=kind,
        uid=uid if uid is not None else (0 if kind in ("REQ", "RSP") else None),
        uuid=None,
        type_url=type_url,
        payload=payload,
    )


def _looks_like_uuid(raw: bytes) -> bool:
    if not raw or len(raw) > 64:
        return False
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return False
    return all(ch.isalnum() or ch in "-_" for ch in text)


def unwrap_login_message(buf: bytes) -> Optional[UnwrappedPacket]:
    """Try to parse ``buf`` as a Dofus 3 connection/login ``LoginMessage``."""
    if not buf:
        return None
    try:
        top = parse_fields(buf)
    except WireDecodeError:
        return None
    if len(top) != 1:
        return None
    field_num, wire_type, inner_bytes = top[0]
    if wire_type != WIRE_LEN:
        return None

    if field_num == 1:
        kind = "REQ"
        name_map = LOGIN_REQUEST_NAMES
    elif field_num == 2:
        kind = "RSP"
        name_map = LOGIN_RESPONSE_NAMES
    elif field_num == 3:
        kind = "EVT"
        name_map = LOGIN_EVENT_NAMES
    else:
        return None

    try:
        inner = parse_fields(inner_bytes)
    except WireDecodeError:
        return None

    uuid_val: Optional[str] = None
    content_field: Optional[int] = None
    content_bytes: bytes = b""

    for fnum, wtype, raw in inner:
        if kind in ("REQ", "RSP") and fnum == 1 and wtype == WIRE_LEN:
            if not _looks_like_uuid(raw):
                return None
            uuid_val = raw.decode("ascii")
        elif fnum in name_map and wtype == WIRE_LEN:
            if content_field is not None:
                return None
            content_field = fnum
            content_bytes = raw
        else:
            return None

    if content_field is None:
        return None
    if content_bytes:
        try:
            parse_fields(content_bytes)
        except WireDecodeError:
            return None

    short = name_map[content_field]
    return UnwrappedPacket(
        protocol="login",
        kind=kind,
        uid=None,
        uuid=uuid_val,
        type_url="",
        payload=content_bytes,
        login_full_name=f"{LOGIN_PKG}.{short}",
        login_short_name=short,
    )


def unwrap_dofus_frame(buf: bytes) -> Optional[UnwrappedPacket]:
    """Unwrap either a ``GameMessage`` or a ``LoginMessage`` frame."""
    pkt = unwrap_game_message(buf)
    if pkt is not None:
        return pkt
    return unwrap_login_message(buf)


def decode_raw_value_generic(wire_type: int, raw: Any) -> Any:
    """Best-effort generic decoding when no schema is loaded."""
    if wire_type == WIRE_VARINT:
        return raw
    if wire_type == WIRE_64BIT:
        return struct.unpack("<q", raw)[0]
    if wire_type == WIRE_32BIT:
        return struct.unpack("<i", raw)[0]
    if wire_type == WIRE_LEN:
        try:
            text = raw.decode("utf-8")
            if text and all(ch.isprintable() or ch in "\n\r\t" for ch in text):
                return text
        except UnicodeDecodeError:
            pass
        try:
            sub = parse_fields(raw)
            if sub:
                return {
                    str(fn): decode_raw_value_generic(wt, v) for fn, wt, v in sub
                }
        except WireDecodeError:
            pass
        return raw.hex()
    return repr(raw)


def decode_generic(buf: bytes) -> dict[str, Any]:
    """Decode unknown protobuf bytes into a field-numbered dictionary."""
    result: dict[str, Any] = {}
    for fn, wt, raw in parse_fields(buf):
        val = decode_raw_value_generic(wt, raw)
        key = f"field_{fn}"
        if key in result:
            if not isinstance(result[key], list):
                result[key] = [result[key]]
            result[key].append(val)
        else:
            result[key] = val
    return result
